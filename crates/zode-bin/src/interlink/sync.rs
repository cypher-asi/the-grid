//! Reading the Interlink sector: live polling, history paging and catch-up
//! from peers. Every entry's writer signature is checked before display.

use std::collections::HashSet;
use std::sync::Arc;

use grid_core::{
    ProgramId, SectorId, SectorLogLengthRequest, SectorReadLogRequest, SectorRequest,
    SectorResponse,
};
use grid_storage::{RocksStorage, SectorStore};
use tracing::{info, warn};

use crate::interlink_auth::{decode_writer, message_status, INTERLINK_MODE};
use crate::state::{DisplayMessage, InterlinkUpdate, SignatureStatus};

pub(super) const INITIAL_PAGE_SIZE: u64 = 50;
pub(super) const POLL_BATCH_SIZE: usize = 8;
const HISTORY_PAGE_SIZE: usize = 50;

// ---------------------------------------------------------------------------
// Entry decoding
// ---------------------------------------------------------------------------

/// Decode the entry at `index` and check it against its stored writer.
fn display_entry(
    storage: &RocksStorage,
    program_id: &ProgramId,
    sector_id: &SectorId,
    index: u64,
    entry: &[u8],
) -> Result<DisplayMessage, String> {
    let stored = storage
        .get_writer(program_id, sector_id, index)
        .map_err(|e| format!("Read writer: {e}"))?;
    let (msg, status) = match stored.as_deref().map(decode_writer) {
        None => message_status(entry, None, program_id, sector_id),
        Some(Ok(writer)) => message_status(entry, Some(&writer), program_id, sector_id),
        Some(Err(_)) => {
            let (msg, _) = message_status(entry, None, program_id, sector_id);
            (msg, SignatureStatus::Failed)
        }
    };
    let msg = msg.ok_or_else(|| format!("Entry {index} is not an Interlink message"))?;
    Ok(DisplayMessage {
        sender: msg.sender_did,
        content: msg.content,
        timestamp_ms: msg.timestamp_ms,
        signature_status: status,
    })
}

// ---------------------------------------------------------------------------
// Lazy history loading
// ---------------------------------------------------------------------------

/// Load older messages preceding `before_index`, returning them in
/// chronological order along with the new earliest index.
pub(super) fn load_older_messages(
    storage: &Arc<RocksStorage>,
    program_id: &ProgramId,
    sector_id: &SectorId,
    before_index: u64,
) -> (Vec<DisplayMessage>, u64) {
    if before_index == 0 {
        return (Vec::new(), 0);
    }
    let start = before_index.saturating_sub(HISTORY_PAGE_SIZE as u64);
    let msgs = read_range(storage, program_id, sector_id, start, before_index);
    (msgs, start)
}

fn read_range(
    storage: &RocksStorage,
    program_id: &ProgramId,
    sector_id: &SectorId,
    from: u64,
    to: u64,
) -> Vec<DisplayMessage> {
    const BATCH: usize = 64;
    let mut messages = Vec::new();
    let mut seen = HashSet::new();
    let mut cursor = from;

    while cursor < to {
        let want = usize::try_from(to - cursor).map_or(BATCH, |n| n.min(BATCH));
        let indexed = storage
            .read_log_indexed(program_id, sector_id, cursor, want)
            .unwrap_or_default();
        let Some(&(last, _)) = indexed.last() else {
            break;
        };
        for (index, entry) in &indexed {
            if *index >= to {
                break;
            }
            if let Ok(msg) = display_entry(storage, program_id, sector_id, *index, entry) {
                if seen.insert(msg.dedup_hash()) {
                    messages.push(msg);
                }
            }
        }
        cursor = last + 1;
    }
    messages
}

// ---------------------------------------------------------------------------
// Background polling
// ---------------------------------------------------------------------------

pub(super) async fn poll_new_entries(
    storage: &Arc<RocksStorage>,
    program_id: &ProgramId,
    sector_id: &SectorId,
    known_len: u64,
    update_tx: &tokio::sync::mpsc::Sender<InterlinkUpdate>,
) -> u64 {
    let current_len = storage
        .log_length(program_id, sector_id)
        .unwrap_or(known_len);
    if current_len <= known_len {
        return known_len;
    }
    let indexed = storage
        .read_log_indexed(program_id, sector_id, known_len, POLL_BATCH_SIZE)
        .unwrap_or_default();
    let Some(&(last, _)) = indexed.last() else {
        return current_len;
    };
    let new_len = last + 1;

    let mut display = Vec::new();
    let mut first_error = None;
    for (index, entry) in &indexed {
        match display_entry(storage, program_id, sector_id, *index, entry) {
            Ok(msg) => display.push(msg),
            Err(e) if first_error.is_none() => first_error = Some(e),
            Err(_) => {}
        }
    }
    let upd = InterlinkUpdate {
        new_messages: display,
        error: first_error,
        prepend_earliest: None,
    };
    let _ = update_tx.send(upd).await;
    new_len
}

// ---------------------------------------------------------------------------
// Catch-up from peers
// ---------------------------------------------------------------------------

/// Fetch entries this node is missing from the peer with the longest log.
///
/// Entries are stored only together with a writer signature that verifies
/// for them, matching what the zode accepts from gossip; the rest are
/// skipped. Returns the number of entries stored.
pub(super) async fn interlink_catchup(
    zode: &Arc<zode::Zode>,
    program_id: ProgramId,
    sector_id: &SectorId,
) -> Result<u64, String> {
    const BATCH_SIZE: u32 = 64;

    let status = zode.status();
    let peers = &status.connected_peers;
    if peers.is_empty() {
        return Err("no connected peers".to_string());
    }

    let storage = zode.storage();
    let local_len = storage.log_length(&program_id, sector_id).unwrap_or(0);

    let mut best_peer = None;
    let mut best_len: u64 = 0;

    for peer in peers {
        let len_request = SectorRequest::LogLength(SectorLogLengthRequest {
            program_id,
            sector_id: sector_id.clone(),
        });
        match zode.sector_request(peer, len_request).await {
            Ok(SectorResponse::LogLength(r)) if r.error_code.is_none() && r.length > best_len => {
                best_len = r.length;
                best_peer = Some(peer.clone());
            }
            _ => continue,
        }
    }

    let peer = best_peer.ok_or_else(|| "no peers have sector data".to_string())?;

    if best_len == 0 || best_len <= local_len {
        return Ok(0);
    }

    info!(local_len, peer_len = best_len, %peer, "interlink catch-up: fetching from best peer");

    let mut stored = 0u64;
    let mut rejected = 0u64;
    let mut cursor = local_len;
    while cursor < best_len {
        let read_request = SectorRequest::ReadLog(SectorReadLogRequest {
            program_id,
            sector_id: sector_id.clone(),
            from_index: cursor,
            max_entries: BATCH_SIZE,
        });
        let resp = match zode.sector_request(&peer, read_request).await? {
            SectorResponse::ReadLog(r) if r.error_code.is_none() => r,
            _ => break,
        };
        if resp.entries.is_empty() {
            break;
        }
        for (i, entry) in resp.entries.iter().enumerate() {
            let idx = cursor + i as u64;
            let writer = resp.writers.get(i).and_then(Option::as_ref);
            let Some(writer) = writer.filter(|w| {
                grid_crypto::verify_append(w, &program_id, sector_id, INTERLINK_MODE, entry).is_ok()
            }) else {
                rejected += 1;
                continue;
            };
            let Ok(writer_bytes) = grid_core::encode_canonical(writer) else {
                rejected += 1;
                continue;
            };
            if let Ok(true) = storage.insert_at(&program_id, sector_id, idx, entry) {
                if let Err(e) = storage.store_writer(&program_id, sector_id, idx, &writer_bytes) {
                    warn!(index = idx, error = %e, "interlink catch-up: storing writer failed");
                }
                stored += 1;
            }
        }
        cursor += resp.entries.len() as u64;
    }

    if rejected > 0 {
        warn!(
            rejected,
            %peer,
            "interlink catch-up: skipped entries without a valid writer signature"
        );
    }
    Ok(stored)
}
