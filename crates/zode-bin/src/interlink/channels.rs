//! The user's Interlink channels and the file that remembers them.
//!
//! A channel is a name and a [`ChannelMode`] chosen when it is created or
//! joined; the mode never changes, and the same name in the other mode is
//! a different channel (its sector ids are mode-bound).
//!
//! The list is stored as JSON in the profile's data directory. It holds
//! names, modes and, for encrypted channels, the DID of the creator whose
//! key records the channel trusts. It never holds key material: channel
//! keys are opened again from the published key record on every start.

use std::path::{Path, PathBuf};

use grid_core::{ChannelMode, SectorId};
use grid_programs_interlink::interlink::TEST_CHANNEL_ID;
use grid_programs_interlink::ChannelId;
use serde::{Deserialize, Serialize};

/// File name of the channel list inside the data directory.
const CHANNELS_FILE: &str = "interlink_channels.json";
/// Longest channel name, in bytes.
pub(crate) const MAX_CHANNEL_NAME_LEN: usize = 64;

/// One channel in the user's list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChannelEntry {
    /// The channel name; its bytes are the [`ChannelId`].
    pub name: String,
    /// Fixed when the channel is created or joined.
    #[serde(with = "mode_name")]
    pub mode: ChannelMode,
    /// Encrypted channels: the creator whose key records are trusted,
    /// pinned when the channel is created or its first record is seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_did: Option<String>,
}

impl ChannelEntry {
    /// A channel without a pinned creator.
    pub(crate) fn new(name: &str, mode: ChannelMode) -> Self {
        Self {
            name: name.to_string(),
            mode,
            creator_did: None,
        }
    }

    /// The default public channel every list starts with. It keeps the
    /// name of the old shared-key test channel, whose key was public.
    pub(crate) fn default_channel() -> Self {
        Self::new(TEST_CHANNEL_ID, ChannelMode::Public)
    }

    pub(crate) fn channel_id(&self) -> ChannelId {
        ChannelId::from_str_id(&self.name)
    }

    /// The sector holding this channel's messages.
    pub(crate) fn message_sector(&self) -> SectorId {
        self.channel_id().sector_id(self.mode)
    }

    /// "Public" or "Encrypted".
    pub(crate) fn mode_label(&self) -> &'static str {
        match self.mode {
            ChannelMode::Public => "Public",
            ChannelMode::Encrypted => "Encrypted",
        }
    }

    /// Whether `other` is the same channel (same name and mode).
    pub(crate) fn same_channel(&self, other: &Self) -> bool {
        self.name == other.name && self.mode == other.mode
    }
}

/// Check a channel name typed by the user and return it trimmed.
pub(crate) fn validate_channel_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Enter a channel name".into());
    }
    if name.len() > MAX_CHANNEL_NAME_LEN {
        return Err(format!(
            "Channel names are at most {MAX_CHANNEL_NAME_LEN} bytes"
        ));
    }
    Ok(name)
}

/// The user's channels, in display order, and where they are saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChannelList {
    path: PathBuf,
    pub channels: Vec<ChannelEntry>,
}

#[derive(Serialize, Deserialize)]
struct ChannelFile {
    channels: Vec<ChannelEntry>,
}

impl ChannelList {
    /// Load the list saved in `data_dir`. A missing file gives the default
    /// list; an unreadable one is an error, so it is not overwritten.
    pub(crate) fn load(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join(CHANNELS_FILE);
        let channels = match std::fs::read(&path) {
            Ok(bytes) => {
                let file: ChannelFile = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("Read {}: {e}", path.display()))?;
                file.channels
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("Read {}: {e}", path.display())),
        };
        let mut list = Self { path, channels };
        if list.channels.is_empty() {
            list.channels.push(ChannelEntry::default_channel());
        }
        Ok(list)
    }

    /// Write the list to its file (through a temporary file, so a crash
    /// never leaves a half-written list).
    pub(crate) fn save(&self) -> Result<(), String> {
        let file = ChannelFile {
            channels: self.channels.clone(),
        };
        let json = serde_json::to_vec_pretty(&file).map_err(|e| format!("Encode channels: {e}"))?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| format!("Write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("Write {}: {e}", self.path.display()))
    }

    /// Add `entry` unless the same channel is already listed. Returns its
    /// position.
    pub(crate) fn add(&mut self, entry: ChannelEntry) -> Result<usize, String> {
        if self.position(&entry).is_some() {
            return Err(format!("You already have the channel \"{}\"", entry.name));
        }
        self.channels.push(entry);
        Ok(self.channels.len() - 1)
    }

    /// Position of the channel with `entry`'s name and mode.
    pub(crate) fn position(&self, entry: &ChannelEntry) -> Option<usize> {
        self.channels.iter().position(|c| c.same_channel(entry))
    }

    /// Remove the channel at `index`; the last channel stays.
    pub(crate) fn remove(&mut self, index: usize) -> Result<ChannelEntry, String> {
        if self.channels.len() <= 1 {
            return Err("Keep at least one channel".into());
        }
        if index >= self.channels.len() {
            return Err("No such channel".into());
        }
        Ok(self.channels.remove(index))
    }

    /// Pin the creator of the channel at `index` if none is pinned yet.
    /// Returns whether the list changed.
    pub(crate) fn pin_creator(&mut self, index: usize, creator_did: &str) -> bool {
        match self.channels.get_mut(index) {
            Some(entry) if entry.creator_did.is_none() => {
                entry.creator_did = Some(creator_did.to_string());
                true
            }
            _ => false,
        }
    }
}

/// `ChannelMode` as a readable name in the JSON file.
mod mode_name {
    use grid_core::ChannelMode;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(mode: &ChannelMode, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match mode {
            ChannelMode::Encrypted => "encrypted",
            ChannelMode::Public => "public",
        })
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ChannelMode, D::Error> {
        match String::deserialize(d)?.as_str() {
            "encrypted" => Ok(ChannelMode::Encrypted),
            "public" => Ok(ChannelMode::Public),
            other => Err(serde::de::Error::custom(format!(
                "unknown channel mode {other:?}"
            ))),
        }
    }
}
