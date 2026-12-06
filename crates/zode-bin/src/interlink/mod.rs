//! The Interlink tab: public and encrypted chat channels.
//!
//! - [`channels`]: the channel model and the saved channel list.
//! - [`keys`]: keys of encrypted channels and their membership.
//! - [`messages`]: writing and reading messages in a channel's mode.
//! - [`sync`]: background key resolution, polling and peer catch-up.
//! - [`actions`]: what the user does (create, join, add member, send).
//! - [`render`] and [`render_channels`]: the UI.

mod actions;
mod channels;
mod keys;
mod messages;
mod render;
mod render_channels;
mod state;
mod sync;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use grid_core::ChannelMode;
use grid_programs_interlink::InterlinkDescriptor;
use grid_proof_groth16::Groth16ShapeProver;
use grid_storage::SectorStore;
use tracing::info;
use zid::{Fingerprint, MachineKeyCapabilities};

pub(crate) use render::render_interlink;
pub(crate) use state::InterlinkState;

use self::channels::ChannelList;
use self::keys::{public_key_hex, ChannelAccess};
use self::state::{ActiveChannel, ChannelForms, InterlinkIdentity};
use self::sync::{run_catchup, ChannelUpdate, Worker};
use crate::app::ZodeApp;

/// Messages shown when a channel opens; older ones load on scroll.
const INITIAL_PAGE_SIZE: u64 = 50;

impl ZodeApp {
    pub(crate) fn init_interlink(&mut self) {
        let signing_key = self
            .identity_state
            .machine_keys
            .iter()
            .find(|mk| mk.capabilities.contains(MachineKeyCapabilities::SIGN));
        let Some(mk) = signing_key else {
            self.interlink_state = Some(InterlinkState::error_only(
                "No machine key with SIGN capability. Derive one on the Identity tab first.",
            ));
            return;
        };
        let identity = InterlinkIdentity {
            signer: Arc::clone(&mk.keypair),
            did: mk.did.clone(),
            public_key_hex: public_key_hex(&mk.keypair),
        };
        let program_id = match InterlinkDescriptor::v2().program_id() {
            Ok(pid) => pid,
            Err(e) => {
                self.interlink_state = Some(InterlinkState::error_only(&format!(
                    "Interlink descriptor invalid: {e}"
                )));
                return;
            }
        };
        let data_dir = PathBuf::from(&self.settings.data_dir);
        let channels = match ChannelList::load(&data_dir) {
            Ok(list) => list,
            Err(e) => {
                self.interlink_state = Some(InterlinkState::error_only(&e));
                return;
            }
        };

        self.interlink_state = Some(InterlinkState {
            identity: Some(identity),
            program_id: Some(program_id),
            channels: Some(channels),
            active: None,
            forms: ChannelForms::default(),
            compose: String::new(),
            prover: None,
            prover_rx: Some(spawn_prover_loader(data_dir)),
            error: None,
            initialized: true,
            scroll_to_bottom: true,
            focus_compose: true,
        });
        self.open_channel(0);
    }

    /// Show the channel at `index` of the list, stopping the previous
    /// channel's background work.
    pub(crate) fn open_channel(&mut self, index: usize) {
        let Some(il) = self.interlink_state.as_mut() else {
            return;
        };
        il.active = None;
        il.forms.status = None;
        il.error = None;
        let (Some(identity), Some(program_id), Some(channels)) =
            (&il.identity, il.program_id, &il.channels)
        else {
            return;
        };
        let Some(entry) = channels.channels.get(index).cloned() else {
            return;
        };
        let pinned_creator = match entry.creator_did.as_deref().map(Fingerprint::from_did) {
            None => None,
            Some(Ok(fingerprint)) => Some(fingerprint),
            Some(Err(e)) => {
                il.error = Some(format!(
                    "Saved creator of \"{}\" is invalid: {e}",
                    entry.name
                ));
                return;
            }
        };
        let access = match entry.mode {
            ChannelMode::Public => ChannelAccess::Public,
            ChannelMode::Encrypted => ChannelAccess::WaitingForKey,
        };
        let mut active = ActiveChannel {
            index,
            entry,
            access,
            messages: Vec::new(),
            seen_messages: std::collections::HashSet::new(),
            earliest_loaded_index: 0,
            update_rx: None,
            history_rx: None,
            refresh_tx: None,
        };
        if let Some(ref zode) = self.zode {
            let worker = WorkerParts {
                program_id,
                signer: Arc::clone(&identity.signer),
                pinned_creator,
            };
            spawn_channel_tasks(&self.rt, zode, &mut active, worker);
        }
        il.active = Some(active);
        il.scroll_to_bottom = true;
        il.focus_compose = true;
    }
}

/// What the channel worker needs besides the channel and the zode.
struct WorkerParts {
    program_id: grid_core::ProgramId,
    signer: Arc<zid::MachineKeyPair>,
    pinned_creator: Option<Fingerprint>,
}

/// Start the worker and catch-up of `active`, showing the latest
/// [`INITIAL_PAGE_SIZE`] messages first. Both stop when `active` is dropped.
fn spawn_channel_tasks(
    rt: &tokio::runtime::Runtime,
    zode: &Arc<zode::Zode>,
    active: &mut ActiveChannel,
    parts: WorkerParts,
) {
    let storage = Arc::clone(zode.storage());
    let entry = active.entry.clone();
    let len = storage
        .log_length(&parts.program_id, &entry.message_sector())
        .unwrap_or(0);
    let tail_start = len.saturating_sub(INITIAL_PAGE_SIZE);
    active.earliest_loaded_index = tail_start;

    let (update_tx, update_rx) = tokio::sync::mpsc::channel::<ChannelUpdate>(16);
    let (refresh_tx, refresh_rx) = tokio::sync::mpsc::channel::<()>(4);
    let mut sectors = vec![entry.message_sector()];
    if entry.mode == ChannelMode::Encrypted {
        sectors.push(keys::key_sector(&entry.channel_id()));
    }
    let program_id = parts.program_id;
    let worker = Worker {
        storage,
        program_id,
        channel: entry,
        signer: parts.signer,
        pinned_creator: parts.pinned_creator,
        tail_start,
        update_tx,
        refresh_rx,
    };
    rt.spawn(worker.run());
    rt.spawn(run_catchup(
        Arc::clone(zode),
        program_id,
        sectors,
        refresh_tx.clone(),
    ));
    active.update_rx = Some(update_rx);
    active.refresh_tx = Some(refresh_tx);
}

/// Load (or generate on first use) the Groth16 proving keys on a thread.
fn spawn_prover_loader(
    data_dir: PathBuf,
) -> tokio::sync::mpsc::Receiver<Result<Box<Groth16ShapeProver>, String>> {
    let (prover_tx, prover_rx) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        let result = load_or_generate_prover(&data_dir);
        let _ = prover_tx.blocking_send(result);
    });
    prover_rx
}

fn load_or_generate_prover(data_dir: &Path) -> Result<Box<Groth16ShapeProver>, String> {
    let key_dir = data_dir.join("proof_keys");
    grid_proof_groth16::ensure_keys(&key_dir).map_err(|e| format!("proof key setup: {e}"))?;
    let prover = Groth16ShapeProver::load(&key_dir)
        .map_err(|e| format!("failed to load proving keys: {e}"))?;
    info!("loaded Groth16 proving keys");
    Ok(Box::new(prover))
}
