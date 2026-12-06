//! Interlink tab: one shared public test channel.
//!
//! The channel is public (`ChannelMode::Public`): entries are plaintext
//! canonical-CBOR `ZMessage`s with no shape proof. Every append carries an
//! ML-DSA-87 writer signature made with the SIGN machine key, which peers
//! require before accepting it (p3-write-auth).

mod sync;
mod ui;

use std::sync::Arc;

use grid_core::{GossipSectorAppend, ProgramId, SectorId, WriterSignature};
use grid_programs_interlink::interlink::{
    ChannelId, InterlinkDescriptor, ZMessage, TEST_CHANNEL_ID,
};
use grid_storage::SectorStore;
use tracing::info;
use zid::MachineKeyCapabilities;

use crate::app::ZodeApp;
use crate::interlink_auth::INTERLINK_MODE;
use crate::state::{InterlinkState, InterlinkUpdate};

pub(crate) use ui::render_interlink;

use sync::{interlink_catchup, poll_new_entries, INITIAL_PAGE_SIZE, POLL_BATCH_SIZE};

// ---------------------------------------------------------------------------
// ZodeApp interlink lifecycle
// ---------------------------------------------------------------------------

impl ZodeApp {
    pub(crate) fn init_interlink(&mut self) {
        let real_key = self
            .identity_state
            .machine_keys
            .iter()
            .find(|mk| mk.capabilities.contains(MachineKeyCapabilities::SIGN));

        let (signing_keypair, machine_did) = match real_key {
            Some(mk) => (Arc::clone(&mk.keypair), mk.did.clone()),
            None => {
                self.interlink_state = Some(InterlinkState::error_only(
                    "No machine key with SIGN capability. Derive one on the Identity tab first.",
                ));
                return;
            }
        };

        let channel_id = ChannelId::from_str_id(TEST_CHANNEL_ID);
        let program_id = match InterlinkDescriptor::v2().program_id() {
            Ok(pid) => pid,
            Err(e) => {
                self.interlink_state = Some(InterlinkState::error_only(&format!(
                    "Interlink descriptor invalid: {e}"
                )));
                return;
            }
        };
        let sector_id = channel_id.sector_id(INTERLINK_MODE);

        let (update_tx, update_rx) = tokio::sync::mpsc::channel::<InterlinkUpdate>(16);
        let (refresh_tx, refresh_rx) = tokio::sync::mpsc::channel::<()>(4);

        // Only query log_length (fast RocksDB seek) to compute the tail
        // position. All decoding and verification happens on the background
        // updater.
        let tail_start = self
            .zode
            .as_ref()
            .map(|z| {
                let len = z.storage().log_length(&program_id, &sector_id).unwrap_or(0);
                len.saturating_sub(INITIAL_PAGE_SIZE)
            })
            .unwrap_or(0);

        if let Some(ref zode) = self.zode {
            Self::spawn_interlink_updater(
                &self.rt,
                zode,
                program_id,
                sector_id.clone(),
                update_tx,
                refresh_rx,
                tail_start,
            );
            Self::spawn_interlink_catchup(
                &self.rt,
                zode,
                program_id,
                sector_id.clone(),
                refresh_tx.clone(),
            );
        }

        self.interlink_state = Some(InterlinkState {
            messages: Vec::new(),
            seen_messages: std::collections::HashSet::new(),
            compose: String::new(),
            machine_did,
            signing_keypair: Some(signing_keypair),
            channel_id: Some(channel_id),
            program_id: Some(program_id),
            sector_id: Some(sector_id),
            earliest_loaded_index: tail_start,
            error: None,
            initialized: true,
            scroll_to_bottom: true,
            focus_compose: true,
            update_rx: Some(update_rx),
            history_rx: None,
            refresh_tx: Some(refresh_tx),
        });
    }

    fn spawn_interlink_updater(
        rt: &tokio::runtime::Runtime,
        zode: &Arc<zode::Zode>,
        program_id: ProgramId,
        sector_id: SectorId,
        update_tx: tokio::sync::mpsc::Sender<InterlinkUpdate>,
        mut refresh_rx: tokio::sync::mpsc::Receiver<()>,
        initial_known_len: u64,
    ) {
        let bg_storage = Arc::clone(zode.storage());
        rt.spawn(async move {
            let mut known_len: u64 = initial_known_len;
            loop {
                let prev = known_len;
                known_len =
                    poll_new_entries(&bg_storage, &program_id, &sector_id, known_len, &update_tx)
                        .await;
                // When a full batch was returned there are likely more
                // entries to read — loop immediately instead of sleeping.
                if known_len.saturating_sub(prev) >= POLL_BATCH_SIZE as u64 {
                    continue;
                }
                tokio::select! {
                    _ = refresh_rx.recv() => {}
                    _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                }
            }
        });
    }

    fn spawn_interlink_catchup(
        rt: &tokio::runtime::Runtime,
        zode: &Arc<zode::Zode>,
        program_id: ProgramId,
        sector_id: SectorId,
        refresh_tx: tokio::sync::mpsc::Sender<()>,
    ) {
        let zode = Arc::clone(zode);
        rt.spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;

            let mut event_rx = zode.subscribe_events();
            let mut total_stored = 0u64;
            loop {
                match interlink_catchup(&zode, program_id, &sector_id).await {
                    Ok(count) => {
                        total_stored += count;
                        if count > 0 {
                            info!(count, total_stored, "interlink catch-up: fetched entries");
                            let _ = refresh_tx.try_send(());
                        } else {
                            info!(
                                total_stored,
                                "interlink catch-up: up to date with best peer"
                            );
                        }
                        if total_stored > 0 {
                            break;
                        }
                    }
                    Err(e) => {
                        info!(error = %e, "interlink catch-up deferred, waiting for peers");
                    }
                }
                // Wait for either a new peer connection or a periodic retry.
                // The timer prevents the task from stalling indefinitely when
                // all initial dials fail and WrongPeerId corrections haven't
                // triggered PeerConnected events yet.
                loop {
                    tokio::select! {
                        event = event_rx.recv() => {
                            match event {
                                Ok(zode::LogEvent::PeerConnected(_)) => {
                                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                    break;
                                }
                                Err(_) => return,
                                _ => continue,
                            }
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {
                            break;
                        }
                    }
                }
            }
        });
    }

    pub(crate) fn send_message(&mut self) {
        let Some(ref zode) = self.zode else {
            if let Some(ref mut il) = self.interlink_state {
                il.error = Some("ZODE is not running".into());
            }
            return;
        };
        let Some(il) = self.interlink_state.as_mut() else {
            return;
        };
        let text = il.compose.trim().to_string();
        if text.is_empty() {
            return;
        }
        il.compose.clear();

        match append_signed_message(il, zode, text) {
            Ok(()) => {
                il.error = None;
                if let Some(ref tx) = il.refresh_tx {
                    let _ = tx.try_send(());
                }
            }
            Err(e) => il.error = Some(e),
        }
    }
}

/// Build, sign, store and gossip one message on the public channel.
fn append_signed_message(
    il: &InterlinkState,
    zode: &Arc<zode::Zode>,
    text: String,
) -> Result<(), String> {
    let (Some(program_id), Some(sector_id), Some(keypair)) =
        (&il.program_id, &il.sector_id, &il.signing_keypair)
    else {
        return Err("Interlink not fully initialized".into());
    };

    let msg = build_interlink_message(il, text)?;
    let entry = msg
        .encode_canonical()
        .map_err(|e| format!("Encode failed: {e}"))?;
    let writer =
        grid_crypto::sign_append(&**keypair, program_id, sector_id, INTERLINK_MODE, &entry)
            .map_err(|e| format!("Signing failed: {e}"))?;
    let writer_bytes =
        grid_core::encode_canonical(&writer).map_err(|e| format!("Encode writer failed: {e}"))?;

    let storage = zode.storage();
    let index = storage
        .append(program_id, sector_id, &entry)
        .map_err(|e| format!("Sector append failed: {e}"))?;
    storage
        .store_writer(program_id, sector_id, index, &writer_bytes)
        .map_err(|e| format!("Storing writer signature failed: {e}"))?;

    broadcast_gossip(zode, *program_id, sector_id.clone(), index, entry, writer);
    Ok(())
}

fn build_interlink_message(il: &InterlinkState, text: String) -> Result<ZMessage, String> {
    let channel_id = il
        .channel_id
        .as_ref()
        .ok_or_else(|| "No channel ID".to_string())?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    // The SIGN key signs the append itself (writer signature); the message
    // carries no inner signature. `machine_did` is that key's DID, so
    // readers can match the writer against the claimed sender.
    Ok(ZMessage {
        sender_did: il.machine_did.clone(),
        channel_id: channel_id.clone(),
        content: text,
        timestamp_ms: now_ms,
    })
}

fn broadcast_gossip(
    zode: &Arc<zode::Zode>,
    program_id: ProgramId,
    sector_id: SectorId,
    index: u64,
    entry: Vec<u8>,
    writer: WriterSignature,
) {
    let gossip = GossipSectorAppend {
        program_id,
        sector_id,
        index,
        payload: entry,
        shape_proof: None,
        mode: INTERLINK_MODE,
        writer: Some(writer),
    };
    let topic = grid_core::program_topic(&gossip.program_id);
    if let Ok(data) = grid_core::encode_canonical(&gossip) {
        zode.publish(topic, data);
    }
}
