//! The user's Interlink channel list and its file.
//!
//! A channel is a name plus a [`ChannelMode`] fixed when it is created. The
//! list is saved as JSON in the profile's data directory and holds only
//! public facts: name, mode, whether this user created the channel, and the
//! creator's DID once known. **No key material is ever written**: the key of
//! an encrypted channel is opened again from its published key record each
//! time the channel is opened.

use std::path::{Path, PathBuf};

use grid_core::ChannelMode;
use grid_programs_interlink::interlink::{ChannelId, TEST_CHANNEL_ID};
use serde::{Deserialize, Serialize};
use zid::Fingerprint;

/// File name of the channel list inside the data directory.
pub(crate) const CHANNEL_LIST_FILE: &str = "interlink_channels.json";

/// Longest channel name in bytes: the encrypted message layout holds the
/// channel id in 69 bytes.
pub(crate) const MAX_CHANNEL_NAME_BYTES: usize = 64;

/// Channel mode as written to the list file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum StoredMode {
    Public,
    Encrypted,
}

impl StoredMode {
    pub(crate) fn channel_mode(self) -> ChannelMode {
        match self {
            Self::Public => ChannelMode::Public,
            Self::Encrypted => ChannelMode::Encrypted,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Encrypted => "encrypted",
        }
    }
}

/// One channel in the user's list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChannelEntry {
    pub name: String,
    pub mode: StoredMode,
    /// This user created the channel (and its key, when encrypted).
    pub created_by_me: bool,
    /// DID of the encrypted channel's creator: only key records written by
    /// this creator are accepted. Set when creating, when given on join, or
    /// from the first valid key record seen (trust on first use).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_did: Option<String>,
}

impl ChannelEntry {
    pub(crate) fn channel_id(&self) -> ChannelId {
        ChannelId::from_str_id(&self.name)
    }

    /// The pinned creator, when set and well formed.
    pub(crate) fn creator(&self) -> Option<Fingerprint> {
        self.creator_did
            .as_deref()
            .and_then(|did| Fingerprint::from_did(did).ok())
    }
}

/// The channel list file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChannelList {
    pub channels: Vec<ChannelEntry>,
}

impl Default for ChannelList {
    /// A fresh install talks on the shared public test channel.
    fn default() -> Self {
        Self {
            channels: vec![ChannelEntry {
                name: TEST_CHANNEL_ID.to_string(),
                mode: StoredMode::Public,
                created_by_me: false,
                creator_did: None,
            }],
        }
    }
}

impl ChannelList {
    pub(crate) fn find(&self, name: &str, mode: StoredMode) -> Option<usize> {
        self.channels
            .iter()
            .position(|c| c.name == name && c.mode == mode)
    }
}

pub(crate) fn channel_list_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CHANNEL_LIST_FILE)
}

/// Load the list; the default list when the file is missing or unreadable
/// (an unreadable file is reported in the error).
pub(crate) fn load_channel_list(path: &Path) -> (ChannelList, Option<String>) {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (ChannelList::default(), None)
        }
        Err(e) => return (ChannelList::default(), Some(format!("Channel list: {e}"))),
    };
    match serde_json::from_slice::<ChannelList>(&bytes) {
        Ok(list) if !list.channels.is_empty() => (list, None),
        Ok(_) => (ChannelList::default(), None),
        Err(e) => (
            ChannelList::default(),
            Some(format!("Channel list unreadable, using defaults: {e}")),
        ),
    }
}

/// Save the list (write to a temporary file, then rename).
pub(crate) fn save_channel_list(path: &Path, list: &ChannelList) -> Result<(), String> {
    let json =
        serde_json::to_vec_pretty(list).map_err(|e| format!("Encode channel list: {e}"))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("Write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("Save {}: {e}", path.display()))
}

/// Check a channel name typed by the user.
pub(crate) fn validate_channel_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("Enter a channel name.".into());
    }
    if name.len() > MAX_CHANNEL_NAME_BYTES {
        return Err(format!(
            "Channel names are at most {MAX_CHANNEL_NAME_BYTES} bytes."
        ));
    }
    if name.chars().any(char::is_control) {
        return Err("Channel names cannot contain control characters.".into());
    }
    Ok(())
}
