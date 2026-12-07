//! UI state of the Interlink tab.

use std::collections::HashSet;
use std::sync::Arc;

use grid_core::{ChannelMode, ProgramId};
use grid_proof_groth16::Groth16ShapeProver;
use tokio::sync::mpsc::{Receiver, Sender};
use zid::MachineKeyPair;

use super::channels::{ChannelEntry, ChannelList};
use super::keys::ChannelAccess;
use super::sync::ChannelUpdate;
use crate::state::DisplayMessage;

/// Older messages loaded on request, to prepend.
pub(crate) struct HistoryPage {
    pub messages: Vec<DisplayMessage>,
    /// The new earliest loaded index.
    pub earliest: u64,
}

/// The user's signing identity on Interlink.
pub(crate) struct InterlinkIdentity {
    pub signer: Arc<MachineKeyPair>,
    pub did: String,
    /// Hex of the machine public key, for others to add the user.
    pub public_key_hex: String,
}

/// Inputs of the channel forms.
pub(crate) struct ChannelForms {
    pub name: String,
    pub mode: ChannelMode,
    pub member_key: String,
    /// Result of the last create, join or leave.
    pub status: Option<String>,
    /// Result of the last add member.
    pub member_status: Option<String>,
}

impl Default for ChannelForms {
    fn default() -> Self {
        Self {
            name: String::new(),
            mode: ChannelMode::Encrypted,
            member_key: String::new(),
            status: None,
            member_status: None,
        }
    }
}

/// The channel shown, with its messages and background updates.
pub(crate) struct ActiveChannel {
    /// Position in the channel list.
    pub index: usize,
    pub entry: ChannelEntry,
    pub access: ChannelAccess,
    pub messages: Vec<DisplayMessage>,
    pub seen_messages: HashSet<u64>,
    /// Earliest log index loaded; older history exists while it is > 0.
    pub earliest_loaded_index: u64,
    pub update_rx: Option<Receiver<ChannelUpdate>>,
    pub history_rx: Option<Receiver<HistoryPage>>,
    pub refresh_tx: Option<Sender<()>>,
}

pub(crate) struct InterlinkState {
    pub identity: Option<InterlinkIdentity>,
    pub program_id: Option<ProgramId>,
    pub channels: Option<ChannelList>,
    pub active: Option<ActiveChannel>,
    pub forms: ChannelForms,
    pub compose: String,
    pub prover: Option<Box<Groth16ShapeProver>>,
    /// Receives the prover once background loading completes.
    pub prover_rx: Option<Receiver<Result<Box<Groth16ShapeProver>, String>>>,
    pub error: Option<String>,
    pub initialized: bool,
    pub scroll_to_bottom: bool,
    pub focus_compose: bool,
}

impl InterlinkState {
    pub fn error_only(msg: &str) -> Self {
        Self {
            identity: None,
            program_id: None,
            channels: None,
            active: None,
            forms: ChannelForms::default(),
            compose: String::new(),
            prover: None,
            prover_rx: None,
            error: Some(msg.to_string()),
            initialized: true,
            scroll_to_bottom: false,
            focus_compose: false,
        }
    }
}
