//! State of the Interlink tab: the channel list, the open channel and the
//! forms.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use grid_core::{ChannelMode, ProgramId, SectorId};
use grid_crypto::SectorKey;
use grid_programs_interlink::interlink::ChannelId;
use grid_programs_interlink::ChannelKeyRecord;
use tokio::sync::mpsc::{Receiver, Sender};
use zid::{Fingerprint, MachineKeyPair};

use super::channels::{ChannelEntry, ChannelList};
use super::codec::EntryCodec;
use crate::state::DisplayMessage;

/// Shown to a user who has no envelope in the channel's key record.
pub(crate) const NOT_A_MEMBER: &str =
    "You are not a member of this channel. Share your machine key with the creator.";

/// Incremental update carrying newly-discovered or history messages.
pub(crate) struct InterlinkUpdate {
    pub new_messages: Vec<DisplayMessage>,
    pub error: Option<String>,
    /// When set, messages are older history that should be prepended, and
    /// `earliest_loaded_index` should be updated to this value.
    pub prepend_earliest: Option<u64>,
}

/// Result of reading an encrypted channel's key sector.
pub(crate) enum KeyUpdate {
    /// No valid key record yet.
    NoRecord,
    /// A record exists but holds no envelope for this user.
    NotAMember {
        record: ChannelKeyRecord,
        creator: Fingerprint,
    },
    /// The channel key is open.
    Open {
        key: Arc<SectorKey>,
        record: ChannelKeyRecord,
        creator: Fingerprint,
    },
    /// The record exists but the key could not be opened.
    Error(String),
}

/// Where the open channel stands with its key.
pub(crate) enum KeyState {
    /// Public channel: no key.
    Public,
    /// Looking for the key record (locally and from peers).
    Searching,
    NotAMember,
    Open(Arc<SectorKey>),
    Error(String),
}

/// The user's SIGN machine key and the Interlink program.
pub(crate) struct InterlinkIdentity {
    pub can_encrypt: bool,
    pub keypair: Arc<MachineKeyPair>,
    pub program_id: ProgramId,
    /// Hex of `MachinePublicKey::to_bytes()`, for sharing with creators.
    pub public_key_hex: String,
}

/// The channel shown in the tab.
pub(crate) struct ChannelSession {
    pub index: usize,
    pub channel_id: ChannelId,
    pub mode: ChannelMode,
    pub sector_id: SectorId,
    pub key_state: KeyState,
    /// The key record in use (encrypted channels).
    pub record: Option<ChannelKeyRecord>,
    pub creator: Option<Fingerprint>,
    pub messages: Vec<DisplayMessage>,
    pub seen_messages: HashSet<u64>,
    /// Earliest log index loaded into `messages`; > 0 means older history.
    pub earliest_loaded_index: u64,
    pub scroll_to_bottom: bool,
    /// Live messages; dropping it stops the channel's reader tasks.
    pub update_rx: Option<Receiver<InterlinkUpdate>>,
    pub history_rx: Option<Receiver<InterlinkUpdate>>,
    pub refresh_tx: Option<Sender<()>>,
    /// Key record updates; dropping it stops the key watcher.
    pub key_rx: Option<Receiver<KeyUpdate>>,
    pub key_refresh_tx: Option<Sender<()>>,
    /// An encrypted send being sealed and proved off the UI thread.
    pub send_rx: Option<Receiver<Result<(), String>>>,
}

impl ChannelSession {
    pub(crate) fn new(index: usize, entry: &ChannelEntry) -> Self {
        let channel_id = entry.channel_id();
        let mode = entry.mode.channel_mode();
        let key_state = match mode {
            ChannelMode::Public => KeyState::Public,
            ChannelMode::Encrypted => KeyState::Searching,
        };
        Self {
            index,
            sector_id: channel_id.sector_id(mode),
            channel_id,
            mode,
            key_state,
            record: None,
            creator: entry.creator(),
            messages: Vec::new(),
            seen_messages: HashSet::new(),
            earliest_loaded_index: 0,
            scroll_to_bottom: true,
            update_rx: None,
            history_rx: None,
            refresh_tx: None,
            key_rx: None,
            key_refresh_tx: None,
            send_rx: None,
        }
    }

    /// How to read this channel's entries; `None` while an encrypted
    /// channel's key is not open, so nothing is decrypted.
    pub(crate) fn codec(&self) -> Option<EntryCodec> {
        match &self.key_state {
            KeyState::Public => Some(EntryCodec::Public),
            KeyState::Open(key) => Some(EntryCodec::Encrypted(Arc::clone(key))),
            _ => None,
        }
    }
}

/// Inputs of the channel forms.
#[derive(Default)]
pub(crate) struct ChannelForms {
    pub show_new: bool,
    pub name: String,
    pub encrypted: bool,
    /// Optional creator DID when joining an encrypted channel.
    pub creator_did: String,
    /// Hex machine public key of a member to add.
    pub member_hex: String,
    pub notice: Option<String>,
}

pub(crate) struct InterlinkState {
    pub initialized: bool,
    pub error: Option<String>,
    pub identity: Option<InterlinkIdentity>,
    pub list: ChannelList,
    pub list_path: Option<PathBuf>,
    pub session: Option<ChannelSession>,
    pub compose: String,
    pub focus_compose: bool,
    pub forms: ChannelForms,
}

impl InterlinkState {
    pub fn error_only(msg: &str) -> Self {
        Self {
            initialized: true,
            error: Some(msg.to_string()),
            identity: None,
            list: ChannelList::default(),
            list_path: None,
            session: None,
            compose: String::new(),
            focus_compose: false,
            forms: ChannelForms::default(),
        }
    }

    /// The list entry of the open channel.
    pub(crate) fn active_entry(&self) -> Option<&ChannelEntry> {
        let index = self.session.as_ref()?.index;
        self.list.channels.get(index)
    }

    /// The open channel's key record was created by this user's key.
    pub(crate) fn is_creator(&self) -> bool {
        let (Some(identity), Some(session)) = (&self.identity, &self.session) else {
            return false;
        };
        identity.can_encrypt
            && session
                .record
                .as_ref()
                .and_then(|r| r.creator_public_key().ok())
                .is_some_and(|creator| creator == identity.keypair.public_key())
    }
}
