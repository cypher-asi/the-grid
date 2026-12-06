use std::collections::{HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use grid_core::{ProgramId, SectorId};
use grid_crypto::SectorKey;
use grid_programs_interlink::interlink::ChannelId;
use grid_service::ServiceId;
use zeroize::Zeroize;
use zode::ZodeStatus;

use crate::vault::root_key::{
    derive_machine_key, export_shares, root_identity, MachineKeySpec, SHARE_THRESHOLD,
};
use crate::vault::{new_password_buffer, PasswordBuffer, VaultPlaintext};

pub(crate) const MAX_LOG_ENTRIES: usize = 500;

#[derive(Clone)]
pub(crate) struct LogEntry {
    pub line: String,
    pub level: zode::LogLevel,
    pub service: Option<String>,
}

pub(crate) enum PeerEvent {
    Connected(String),
    Disconnected(String),
    Discovered(String),
}

#[derive(Default)]
pub(crate) struct AppState {
    pub status: Option<ZodeStatus>,
    pub log_entries: VecDeque<LogEntry>,
    pub listen_addr: Option<String>,
    pub peer_events: VecDeque<PeerEvent>,
}

impl AppState {
    pub fn snapshot(&mut self) -> StateSnapshot {
        StateSnapshot {
            status: self.status.clone(),
            log_entries: self.log_entries.iter().cloned().collect(),
            listen_addr: self.listen_addr.clone(),
            peer_events: self.peer_events.drain(..).collect(),
        }
    }
}

pub(crate) struct StateSnapshot {
    pub status: Option<ZodeStatus>,
    pub log_entries: Vec<LogEntry>,
    pub listen_addr: Option<String>,
    pub peer_events: Vec<PeerEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Status,
    Services,
    Programs,
    Storage,
    Peers,
    Log,
    Interlink,
    Settings,
    Identity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsSection {
    General,
    Peers,
    Relay,
    Programs,
    Discovery,
    RpcServer,
    Info,
}

impl SettingsSection {
    pub const ALL: [SettingsSection; 7] = [
        Self::General,
        Self::Peers,
        Self::Relay,
        Self::Programs,
        Self::Discovery,
        Self::RpcServer,
        Self::Info,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Peers => "Peers",
            Self::Relay => "Relay",
            Self::Programs => "Programs",
            Self::Discovery => "Discovery",
            Self::RpcServer => "RPC Server",
            Self::Info => "Info",
        }
    }
}

/// Which detail side-panel is currently open (if any).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DetailSelection {
    Service(ServiceId),
    Program(ProgramId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AppPhase {
    Setup,
    ProfileSelect,
    Unlock { profile_id: String },
    Revealing,
    Running,
}

pub(crate) struct IdentityState {
    /// The identity root key for this session; the vault stores it as is.
    /// Zeroized on drop.
    pub root_key: Option<zid::NeuralKey>,
    /// Shamir shares of the export view only: split from `root_key` on
    /// demand, never persisted, and cleared when the view is hidden.
    pub shares: Vec<zid::ShamirShare>,
    pub threshold: usize,
    pub identity_id: [u8; 16],
    pub verifying_key: Option<zid::IdentityVerifyingKey>,
    pub did: Option<String>,
    pub show_shares: bool,
    pub recovery_mode: bool,
    pub recovery_inputs: Vec<String>,
    pub recovery_input: String,
    pub machine_keys: Vec<DerivedMachineKey>,
    pub error: Option<String>,
    pub pending_save: bool,
    pub save_password: PasswordBuffer,
    pub save_profile_name: String,
    pub save_status: Option<String>,
    pub setup_step: u8,
    pub setup_password_confirm: PasswordBuffer,
}

impl Default for IdentityState {
    fn default() -> Self {
        Self {
            root_key: None,
            shares: Vec::new(),
            threshold: SHARE_THRESHOLD,
            identity_id: [0u8; 16],
            verifying_key: None,
            did: None,
            show_shares: false,
            recovery_mode: false,
            recovery_inputs: Vec::new(),
            recovery_input: String::new(),
            machine_keys: Vec::new(),
            error: None,
            pending_save: false,
            save_password: new_password_buffer(),
            save_profile_name: String::from("Default"),
            save_status: None,
            setup_step: 0,
            setup_password_confirm: new_password_buffer(),
        }
    }
}

impl IdentityState {
    pub fn has_identity(&self) -> bool {
        self.root_key.is_some()
    }

    /// Split the root key into a fresh set of shares and show them.
    pub fn export_shares(&mut self) {
        let Some(root) = self.root_key.as_ref() else {
            self.error = Some("No identity to export.".into());
            return;
        };
        match export_shares(root) {
            Ok(shares) => {
                self.shares = shares;
                self.show_shares = true;
                self.error = None;
            }
            Err(e) => self.error = Some(format!("Export failed: {e}")),
        }
    }

    /// Hide the export view and drop its shares (they zeroize on drop).
    pub fn hide_shares(&mut self) {
        self.shares.clear();
        self.show_shares = false;
    }

    /// Restore the session identity from an unlocked vault: the root key,
    /// the identity DID and the stored machine key, all derived from the
    /// root key.
    pub fn load_from_vault(&mut self, plaintext: &VaultPlaintext) -> Result<(), String> {
        let root = zid::NeuralKey::from_bytes(plaintext.root_key);
        let identity = root_identity(&root, plaintext.identity_id)?;
        let spec = MachineKeySpec {
            identity_id: plaintext.identity_id,
            machine_id: plaintext.machine_id,
            epoch: plaintext.epoch,
            capabilities: zid::MachineKeyCapabilities::from_bits_truncate(plaintext.capabilities),
        };
        let machine_key = derive_machine_key(&root, spec);

        self.root_key = Some(root);
        self.identity_id = plaintext.identity_id;
        self.verifying_key = Some(identity.verifying_key);
        self.did = Some(identity.did);
        self.machine_keys.push(machine_key?);
        Ok(())
    }

    /// The vault plaintext for the session identity and `mk`, or `None`
    /// without an identity.
    pub fn vault_plaintext(
        &self,
        mk: &DerivedMachineKey,
        libp2p_keypair: Vec<u8>,
    ) -> Option<VaultPlaintext> {
        let root = self.root_key.as_ref()?;
        Some(VaultPlaintext {
            root_key: *root.as_bytes(),
            identity_id: self.identity_id,
            machine_id: mk.machine_id,
            epoch: mk.epoch,
            capabilities: mk.capabilities.bits(),
            libp2p_keypair,
        })
    }

    /// Wipe typed recovery shares.
    pub fn clear_recovery_inputs(&mut self) {
        self.recovery_inputs.zeroize();
        self.recovery_input.zeroize();
    }
}

#[allow(dead_code)]
pub(crate) struct DerivedMachineKey {
    pub machine_id: [u8; 16],
    pub epoch: u64,
    pub capabilities: zid::MachineKeyCapabilities,
    pub did: String,
    pub public_key: zid::MachinePublicKey,
    pub keypair: Arc<zid::MachineKeyPair>,
}

pub(crate) struct DisplayMessage {
    pub sender: String,
    pub content: String,
    pub timestamp_ms: u64,
    pub signature_status: SignatureStatus,
}

impl DisplayMessage {
    pub fn dedup_hash(&self) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.sender.hash(&mut h);
        self.timestamp_ms.hash(&mut h);
        self.content.hash(&mut h);
        h.finish()
    }
}

/// Writer signature status of a shown message: `None` when the entry has
/// no writer, `Failed` when it does not verify or is not the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureStatus {
    None,
    Verified,
    Failed,
}

/// Incremental update carrying newly-discovered or history messages.
pub(crate) struct InterlinkUpdate {
    pub new_messages: Vec<DisplayMessage>,
    pub error: Option<String>,
    /// When set, messages are older history that should be prepended, and
    /// `earliest_loaded_index` should be updated to this value.
    pub prepend_earliest: Option<u64>,
}

pub(crate) struct InterlinkState {
    pub messages: Vec<DisplayMessage>,
    pub seen_messages: HashSet<u64>,
    pub compose: String,
    pub sector_key: Option<SectorKey>,
    pub machine_did: String,
    pub signing_keypair: Option<Arc<zid::MachineKeyPair>>,
    pub channel_id: Option<ChannelId>,
    pub program_id: Option<ProgramId>,
    /// Per-channel sector ID (one sector per channel in append model).
    pub sector_id: Option<SectorId>,
    pub prover: Option<Box<grid_proof_groth16::Groth16ShapeProver>>,
    /// Receives the prover once background loading completes.
    pub prover_rx: Option<
        tokio::sync::mpsc::Receiver<Result<Box<grid_proof_groth16::Groth16ShapeProver>, String>>,
    >,
    /// Earliest log index that has been loaded into `messages`.
    /// When > 0 there is older history available to lazy-load.
    pub earliest_loaded_index: u64,
    pub error: Option<String>,
    pub initialized: bool,
    pub scroll_to_bottom: bool,
    pub focus_compose: bool,
    pub update_rx: Option<tokio::sync::mpsc::Receiver<InterlinkUpdate>>,
    pub history_rx: Option<tokio::sync::mpsc::Receiver<InterlinkUpdate>>,
    pub refresh_tx: Option<tokio::sync::mpsc::Sender<()>>,
}

impl InterlinkState {
    pub fn error_only(msg: &str) -> Self {
        Self {
            messages: Vec::new(),
            seen_messages: HashSet::new(),
            compose: String::new(),
            sector_key: None,
            machine_did: String::new(),
            signing_keypair: None,
            channel_id: None,
            program_id: None,
            sector_id: None,
            prover: None,
            prover_rx: None,
            earliest_loaded_index: 0,
            error: Some(msg.to_string()),
            initialized: true,
            scroll_to_bottom: false,
            focus_compose: false,
            update_rx: None,
            history_rx: None,
            refresh_tx: None,
        }
    }
}
