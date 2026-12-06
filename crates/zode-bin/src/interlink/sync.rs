//! Background work for the open channel: finding its key, reading new
//! messages from local storage, and fetching missed entries from peers.
//!
//! Every task stops on its own once the UI drops the channel: the worker
//! when its update receiver is gone, catch-up when the worker (holding the
//! refresh receiver) has stopped.

use std::sync::Arc;
use std::time::Duration;

use grid_core::ChannelMode;
use grid_core::{
    ProgramId, SectorId, SectorLogLengthRequest, SectorReadLogRequest, SectorRequest,
    SectorResponse,
};
use grid_storage::{RocksStorage, SectorStore};
use tokio::sync::mpsc::{Receiver, Sender};
use tracing::{debug, info};
use zid::{Fingerprint, MachineKeyPair};

use super::channels::ChannelEntry;
use super::keys::{access_for, key_sector, stored_key_record, ChannelAccess};
use super::messages::{read_batch, ChannelReader};
use crate::interlink_auth::store_fetched;
use crate::state::DisplayMessage;

/// Entries decoded per poll before checking for more.
const POLL_BATCH_SIZE: usize = 8;
/// How often storage is checked without a refresh signal.
const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How often catch-up retries without a new peer.
const CATCHUP_INTERVAL: Duration = Duration::from_secs(15);
/// Entries fetched per ReadLog request in catch-up.
const CATCHUP_BATCH: u32 = 64;

/// What the worker reports to the UI.
pub(crate) enum ChannelUpdate {
    /// The user's access to an encrypted channel changed.
    Access(ChannelAccess),
    /// New messages, in log order.
    Messages {
        messages: Vec<DisplayMessage>,
        error: Option<String>,
    },
}

/// Everything the channel worker needs.
pub(crate) struct Worker {
    pub storage: Arc<RocksStorage>,
    pub program_id: ProgramId,
    pub channel: ChannelEntry,
    pub signer: Arc<MachineKeyPair>,
    /// Encrypted channels: the only creator whose records are trusted.
    pub pinned_creator: Option<Fingerprint>,
    /// First message index to read.
    pub tail_start: u64,
    pub update_tx: Sender<ChannelUpdate>,
    pub refresh_rx: Receiver<()>,
}

impl Worker {
    /// Resolve the channel key (encrypted channels), then stream new
    /// messages until the UI drops the channel.
    pub(crate) async fn run(mut self) {
        let reader = match self.channel.mode {
            ChannelMode::Public => ChannelReader::Public,
            ChannelMode::Encrypted => match self.resolve_key().await {
                Some(reader) => reader,
                None => return,
            },
        };
        self.poll_messages(&reader).await;
    }

    /// Re-check the key sector whenever it grows until the user can read
    /// the channel. Not being a member is reported and waited out: the
    /// creator may add the user later.
    async fn resolve_key(&mut self) -> Option<ChannelReader> {
        let key_sid = key_sector(&self.channel.channel_id());
        let mut checked_len = None;
        loop {
            if self.update_tx.is_closed() {
                return None;
            }
            let len = self
                .storage
                .log_length(&self.program_id, &key_sid)
                .unwrap_or(0);
            if checked_len != Some(len) {
                checked_len = Some(len);
                let access = self.check_key().await;
                let reader = ChannelReader::for_access(&access);
                if self
                    .update_tx
                    .send(ChannelUpdate::Access(access))
                    .await
                    .is_err()
                {
                    return None;
                }
                if reader.is_some() {
                    return reader;
                }
            }
            wait_for_refresh(&mut self.refresh_rx, POLL_INTERVAL * 2).await;
        }
    }

    /// Read the stored records and open the key, off the async threads
    /// (storage reads, signature checks and ML-KEM decapsulation).
    async fn check_key(&self) -> ChannelAccess {
        let storage = Arc::clone(&self.storage);
        let signer = Arc::clone(&self.signer);
        let program_id = self.program_id;
        let channel_id = self.channel.channel_id();
        let pinned = self.pinned_creator;
        let checked = tokio::task::spawn_blocking(move || {
            let record =
                stored_key_record(storage.as_ref(), &program_id, &channel_id, pinned.as_ref());
            access_for(record, &program_id, &signer)
        })
        .await;
        checked.unwrap_or_else(|e| ChannelAccess::KeyError(format!("Key check failed: {e}")))
    }

    async fn poll_messages(&mut self, reader: &ChannelReader) {
        let sector_id = self.channel.message_sector();
        let mut known = self.tail_start;
        loop {
            if self.update_tx.is_closed() {
                return;
            }
            let len = self
                .storage
                .log_length(&self.program_id, &sector_id)
                .unwrap_or(known);
            if len > known {
                let batch = read_batch(
                    self.storage.as_ref(),
                    reader,
                    &self.program_id,
                    &sector_id,
                    known,
                    POLL_BATCH_SIZE,
                );
                let next = if batch.next > known { batch.next } else { len };
                let update = ChannelUpdate::Messages {
                    messages: batch.messages,
                    error: batch.first_error,
                };
                if self.update_tx.send(update).await.is_err() {
                    return;
                }
                let full = next - known >= POLL_BATCH_SIZE as u64;
                known = next;
                // A full batch likely has more behind it: read on.
                if full {
                    continue;
                }
            }
            wait_for_refresh(&mut self.refresh_rx, POLL_INTERVAL).await;
        }
    }
}

/// Wait for a refresh signal or `timeout`, whichever comes first.
async fn wait_for_refresh(refresh_rx: &mut Receiver<()>, timeout: Duration) {
    tokio::select! {
        Some(()) = refresh_rx.recv() => {}
        _ = tokio::time::sleep(timeout) => {}
    }
}

/// Keep `sectors` caught up with the best peer, retrying on every new peer
/// connection and every [`CATCHUP_INTERVAL`] until the channel is closed.
pub(crate) async fn run_catchup(
    zode: Arc<zode::Zode>,
    program_id: ProgramId,
    sectors: Vec<SectorId>,
    refresh_tx: Sender<()>,
) {
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut event_rx = zode.subscribe_events();
    loop {
        for sector_id in &sectors {
            if refresh_tx.is_closed() {
                return;
            }
            match catchup_sector(&zode, program_id, sector_id).await {
                Ok(0) => {}
                Ok(count) => {
                    info!(count, "interlink catch-up: fetched entries");
                    let _ = refresh_tx.try_send(());
                }
                Err(e) => debug!(error = %e, "interlink catch-up deferred"),
            }
        }
        if !wait_for_peer_or_timeout(&mut event_rx, &refresh_tx).await {
            return;
        }
    }
}

/// Wait for a new peer or the retry interval. `false` when the zode's
/// event stream ended or the channel was closed.
async fn wait_for_peer_or_timeout(
    event_rx: &mut tokio::sync::broadcast::Receiver<zode::LogEvent>,
    refresh_tx: &Sender<()>,
) -> bool {
    let deadline = tokio::time::sleep(CATCHUP_INTERVAL);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            event = event_rx.recv() => match event {
                Ok(zode::LogEvent::PeerConnected(_)) => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    return !refresh_tx.is_closed();
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return false,
                _ => continue,
            },
            _ = &mut deadline => return !refresh_tx.is_closed(),
        }
    }
}

/// Fetch the entries of `sector_id` the best peer has beyond ours.
/// Returns how many were read.
async fn catchup_sector(
    zode: &Arc<zode::Zode>,
    program_id: ProgramId,
    sector_id: &SectorId,
) -> Result<u64, String> {
    let storage = zode.storage();
    let local_len = storage.log_length(&program_id, sector_id).unwrap_or(0);
    let (peer, best_len) = best_peer(zode, program_id, sector_id).await?;
    if best_len <= local_len {
        return Ok(0);
    }
    info!(local_len, peer_len = best_len, %peer, "interlink catch-up: fetching from best peer");
    let mut stored = 0u64;
    let mut cursor = local_len;
    while cursor < best_len {
        let read_request = SectorRequest::ReadLog(SectorReadLogRequest {
            program_id,
            sector_id: sector_id.clone(),
            from_index: cursor,
            max_entries: CATCHUP_BATCH,
        });
        let response = match zode.sector_request(&peer, read_request).await? {
            SectorResponse::ReadLog(r) if r.error_code.is_none() => r,
            _ => break,
        };
        if response.entries.is_empty() {
            break;
        }
        let read = store_fetched(storage.as_ref(), &program_id, sector_id, cursor, &response);
        stored += read;
        cursor += read;
    }
    Ok(stored)
}

/// The connected peer with the longest log of `sector_id`.
async fn best_peer(
    zode: &Arc<zode::Zode>,
    program_id: ProgramId,
    sector_id: &SectorId,
) -> Result<(String, u64), String> {
    let peers = zode.status().connected_peers;
    if peers.is_empty() {
        return Err("no connected peers".to_string());
    }
    let mut best: Option<(String, u64)> = None;
    for peer in peers {
        let request = SectorRequest::LogLength(SectorLogLengthRequest {
            program_id,
            sector_id: sector_id.clone(),
        });
        if let Ok(SectorResponse::LogLength(r)) = zode.sector_request(&peer, request).await {
            if r.error_code.is_none() && best.as_ref().is_none_or(|(_, len)| r.length > *len) {
                best = Some((peer, r.length));
            }
        }
    }
    best.ok_or_else(|| "no peers have sector data".to_string())
}
