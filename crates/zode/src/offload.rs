//! Blocking sector work moved off the network event loop.
//!
//! Handling an incoming sector request or a gossip sector append can verify
//! STARK shape proofs (about 35 ms each) and touch RocksDB, so it runs on
//! [`tokio::task::spawn_blocking`]. At most [`MAX_BLOCKING_JOBS`] run at
//! once: when every slot is taken, gossip is dropped (counted in
//! [`ZodeMetrics::gossip_dropped_busy`]) and requests are answered at once
//! with [`ErrorCode::Busy`] (counted in [`ZodeMetrics::requests_busy`]), so
//! a flood can neither stall the loop nor queue unbounded work.

use std::sync::Arc;

use grid_core::{
    ErrorCode, GossipSectorAppend, KvContainsResponse, KvDeleteResponse, KvGetResponse,
    KvPrefixScanResponse, KvPutResponse, SectorAppendResponse, SectorAppendResult,
    SectorBatchAppendResponse, SectorBatchLogLengthResponse, SectorLogLengthResponse,
    SectorReadLogResponse, SectorRequest, SectorResponse,
};
use grid_net::{ResponseChannel, ZodeId};
use grid_storage::SectorStore;
use tokio::sync::{broadcast, mpsc, Semaphore};
use tracing::{debug, error, info, warn};

use crate::metrics::ZodeMetrics;
use crate::sector_handler::{RequestOrigin, SectorRequestHandler};
use crate::types::LogEvent;

/// Concurrent blocking sector jobs (requests and gossip appends together).
pub(crate) const MAX_BLOCKING_JOBS: usize = 4;

/// A finished sector request, handed back to the event loop to answer.
pub(crate) type SectorReply = (ResponseChannel<SectorResponse>, SectorResponse);

/// Runs sector requests and gossip appends on the blocking pool.
pub(crate) struct Offload<S> {
    permits: Arc<Semaphore>,
    handler: Arc<SectorRequestHandler<S>>,
    metrics: Arc<ZodeMetrics>,
    event_tx: broadcast::Sender<LogEvent>,
    replies: mpsc::Sender<SectorReply>,
}

impl<S: SectorStore + Send + Sync + 'static> Offload<S> {
    /// The offloader and the receiver of finished requests.
    pub(crate) fn new(
        handler: Arc<SectorRequestHandler<S>>,
        metrics: Arc<ZodeMetrics>,
        event_tx: broadcast::Sender<LogEvent>,
    ) -> (Self, mpsc::Receiver<SectorReply>) {
        let (replies, rx) = mpsc::channel(MAX_BLOCKING_JOBS * 2);
        let offload = Self {
            permits: Arc::new(Semaphore::new(MAX_BLOCKING_JOBS)),
            handler,
            metrics,
            event_tx,
            replies,
        };
        (offload, rx)
    }

    /// Handle an incoming sector request in the background. Returns the
    /// busy answer to send right away when no slot is free.
    pub(crate) fn sector_request(
        &self,
        peer: ZodeId,
        request: Box<SectorRequest>,
        channel: ResponseChannel<SectorResponse>,
    ) -> Option<SectorReply> {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            self.metrics.inc_requests_busy();
            debug!(%peer, "sector request refused: busy");
            return Some((channel, busy_response(&request)));
        };
        debug!(%peer, "incoming sector request");
        let handler = Arc::clone(&self.handler);
        let event_tx = self.event_tx.clone();
        let replies = self.replies.clone();
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let response = handler.handle_sector_request(&request, RequestOrigin::Remote);
                (request, response)
            })
            .await;
            drop(permit);
            match result {
                Ok((request, response)) => {
                    emit_sector_log(&event_tx, &request, &response);
                    if replies.send((channel, response)).await.is_err() {
                        warn!("event loop gone; sector response dropped");
                    }
                }
                Err(e) => error!(error = %e, "sector request handler panicked"),
            }
        });
        None
    }

    /// Decode and store a sector gossip append in the background, or drop
    /// it when no slot is free.
    pub(crate) fn gossip_append(&self, topic: String, data: Vec<u8>, sender: String) {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            self.metrics.inc_gossip_dropped_busy();
            debug!(%topic, %sender, "sector gossip dropped: busy");
            return;
        };
        let handler = Arc::clone(&self.handler);
        let event_tx = self.event_tx.clone();
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let msg = grid_core::decode_canonical::<GossipSectorAppend>(&data);
                msg.map(|msg| {
                    let result = handler.handle_gossip_append(&msg);
                    (msg, result)
                })
            })
            .await;
            drop(permit);
            match result {
                Ok(Ok((msg, result))) => {
                    info!(
                        program_id = %msg.program_id,
                        sector_id = %msg.sector_id.to_hex(),
                        index = msg.index,
                        accepted = result.is_accepted(),
                        "gossip sector append processed"
                    );
                    let _ = event_tx.send(LogEvent::GossipSectorReceived {
                        sender: Some(sender),
                        program_id: msg.program_id.to_hex(),
                        sector_id: msg.sector_id.to_hex(),
                        result,
                    });
                }
                Ok(Err(e)) => warn!(%topic, error = %e, "failed to decode gossip message"),
                Err(e) => error!(error = %e, "gossip append handler panicked"),
            }
        });
    }
}

/// The answer to `request` when the node is at its job limit.
pub(crate) fn busy_response(request: &SectorRequest) -> SectorResponse {
    let code = Some(ErrorCode::Busy);
    match request {
        SectorRequest::Append(_) => SectorResponse::Append(SectorAppendResponse {
            ok: false,
            index: None,
            error_code: code,
        }),
        SectorRequest::BatchAppend(b) => SectorResponse::BatchAppend(SectorBatchAppendResponse {
            results: b
                .entries
                .iter()
                .map(|_| SectorAppendResult {
                    ok: false,
                    index: None,
                    error_code: code,
                })
                .collect(),
        }),
        SectorRequest::ReadLog(_) => SectorResponse::ReadLog(SectorReadLogResponse {
            entries: Vec::new(),
            writers: Vec::new(),
            error_code: code,
        }),
        SectorRequest::LogLength(_) => SectorResponse::LogLength(SectorLogLengthResponse {
            length: 0,
            error_code: code,
        }),
        SectorRequest::BatchLogLength(_) => {
            SectorResponse::BatchLogLength(SectorBatchLogLengthResponse {
                results: Vec::new(),
                error_code: code,
            })
        }
        SectorRequest::KvGet(_) => SectorResponse::KvGet(KvGetResponse {
            value: None,
            error_code: code,
        }),
        SectorRequest::KvPut(_) => SectorResponse::KvPut(KvPutResponse {
            ok: false,
            error_code: code,
        }),
        SectorRequest::KvDelete(_) => SectorResponse::KvDelete(KvDeleteResponse {
            ok: false,
            error_code: code,
        }),
        SectorRequest::KvContains(_) => SectorResponse::KvContains(KvContainsResponse {
            exists: false,
            error_code: code,
        }),
        SectorRequest::KvPrefixScan(_) => SectorResponse::KvPrefixScan(KvPrefixScanResponse {
            entries: Vec::new(),
            error_code: code,
        }),
    }
}

fn emit_sector_log(
    event_tx: &broadcast::Sender<LogEvent>,
    request: &SectorRequest,
    response: &SectorResponse,
) {
    match (request, response) {
        (SectorRequest::Append(r), SectorResponse::Append(s)) => {
            let _ = event_tx.send(LogEvent::SectorAppendProcessed {
                program_id: r.program_id.to_hex(),
                sector_id: r.sector_id.to_hex(),
                index: s.index,
                accepted: s.ok,
            });
        }
        (SectorRequest::ReadLog(r), SectorResponse::ReadLog(s)) => {
            let _ = event_tx.send(LogEvent::SectorReadLogProcessed {
                program_id: r.program_id.to_hex(),
                sector_id: r.sector_id.to_hex(),
                entries: s.entries.len(),
            });
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grid_core::{ProgramId, SectorLogLengthRequest};

    #[test]
    fn busy_response_matches_the_request_kind() {
        let req = SectorRequest::LogLength(SectorLogLengthRequest {
            program_id: ProgramId::from([1; 32]),
            sector_id: grid_core::SectorId::from_bytes(vec![2; 32]),
        });
        match busy_response(&req) {
            SectorResponse::LogLength(r) => assert_eq!(r.error_code, Some(ErrorCode::Busy)),
            other => panic!("unexpected response {other:?}"),
        }
    }
}
