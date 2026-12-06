//! What the user does on the Interlink tab: create, join and leave
//! channels, add members, send messages, and take in background updates.

use std::sync::Arc;

use grid_core::ChannelMode;

use super::channels::{validate_channel_name, ChannelEntry};
use super::keys::{self, ChannelAccess};
use super::messages::{new_message, read_range, ChannelReader, Outgoing};
use super::state::{HistoryPage, InterlinkState};
use super::sync::ChannelUpdate;
use crate::app::ZodeApp;
use crate::interlink_auth::{publish_gossip, SignedAppend};

/// Older messages loaded per scroll to the top.
const HISTORY_PAGE_SIZE: u64 = 50;

impl ZodeApp {
    /// Create a channel from the form. An encrypted channel gets a fresh
    /// key wrapped to the user, published in its key sector.
    pub(crate) fn create_channel(&mut self) {
        let created = self.new_channel_entry(true);
        self.add_and_open(created);
    }

    /// Join a channel from the form. An encrypted channel's key is opened
    /// from its published record once it arrives.
    pub(crate) fn join_channel(&mut self) {
        let joined = self.new_channel_entry(false);
        self.add_and_open(joined);
    }

    fn new_channel_entry(&mut self, create: bool) -> Result<ChannelEntry, String> {
        let zode = self.zode.as_ref().ok_or("ZODE is not running")?;
        let il = self.interlink_state.as_mut().ok_or("Interlink is off")?;
        let name = validate_channel_name(&il.forms.name)?;
        let mut entry = ChannelEntry::new(name, il.forms.mode);
        if il
            .channels
            .as_ref()
            .is_some_and(|list| list.position(&entry).is_some())
        {
            return Err(format!("You already have the channel \"{name}\""));
        }
        if create && entry.mode == ChannelMode::Encrypted {
            let (identity, program_id) = il
                .identity
                .as_ref()
                .zip(il.program_id)
                .ok_or("Interlink not fully initialized")?;
            let storage = zode.storage().as_ref();
            let channel_id = entry.channel_id();
            if keys::stored_key_record(storage, &program_id, &channel_id, None).is_some() {
                return Err(format!(
                    "An encrypted channel \"{name}\" already exists: join it instead"
                ));
            }
            let (_, _, append) = keys::new_channel_key(&channel_id, program_id, &identity.signer)?;
            store_and_gossip(zode, append)?;
            entry.creator_did = Some(identity.did.clone());
        }
        Ok(entry)
    }

    fn add_and_open(&mut self, entry: Result<ChannelEntry, String>) {
        let Some(il) = self.interlink_state.as_mut() else {
            return;
        };
        let added = entry.and_then(|entry| {
            let list = il.channels.as_mut().ok_or("No channel list")?;
            let index = list.add(entry)?;
            list.save()?;
            Ok(index)
        });
        match added {
            Ok(index) => {
                il.forms.name.clear();
                self.open_channel(index);
            }
            Err(e) => il.forms.status = Some(e),
        }
    }

    /// Remove the channel at `index` from the list (its data stays).
    pub(crate) fn leave_channel(&mut self, index: usize) {
        let Some(il) = self.interlink_state.as_mut() else {
            return;
        };
        let removed = il
            .channels
            .as_mut()
            .ok_or("No channel list".to_string())
            .and_then(|list| {
                list.remove(index)?;
                list.save()
            });
        match removed {
            Ok(()) => self.open_channel(0),
            Err(e) => il.forms.status = Some(e),
        }
    }

    /// Wrap the open channel's key to the member key in the form and
    /// republish its record. Only the creator can.
    pub(crate) fn add_member(&mut self) {
        let result = self.try_add_member();
        if let Some(il) = self.interlink_state.as_mut() {
            il.forms.member_status = Some(match result {
                Ok(count) => {
                    il.forms.member_key.clear();
                    format!("Member added; the channel has {count} members")
                }
                Err(e) => e,
            });
        }
    }

    fn try_add_member(&mut self) -> Result<usize, String> {
        let zode = self.zode.as_ref().ok_or("ZODE is not running")?;
        let il = self.interlink_state.as_mut().ok_or("Interlink is off")?;
        let (identity, program_id) = il
            .identity
            .as_ref()
            .zip(il.program_id)
            .ok_or("Interlink not fully initialized")?;
        let member = keys::parse_member_key(&il.forms.member_key)?;
        let active = il.active.as_mut().ok_or("No channel open")?;
        let ChannelAccess::Member { key, record } = &active.access else {
            return Err("Only members of an encrypted channel can add members".into());
        };
        let (updated, append) =
            keys::with_member(record, key, program_id, &identity.signer, &member)?;
        store_and_gossip(zode, append)?;
        let count = updated.envelopes.len();
        active.access = ChannelAccess::Member {
            key: key.clone(),
            record: updated,
        };
        Ok(count)
    }

    pub(crate) fn send_message(&mut self) {
        let result = self.try_send_message();
        if let Some(il) = self.interlink_state.as_mut() {
            il.error = result.err();
        }
    }

    fn try_send_message(&mut self) -> Result<(), String> {
        let zode = self.zode.as_ref().ok_or("ZODE is not running")?;
        let il = self.interlink_state.as_mut().ok_or("Interlink is off")?;
        let text = il.compose.trim().to_string();
        if text.is_empty() {
            return Ok(());
        }
        let (identity, program_id) = il
            .identity
            .as_ref()
            .zip(il.program_id)
            .ok_or("Interlink not fully initialized")?;
        let active = il.active.as_ref().ok_or("No channel open")?;
        let outgoing = Outgoing {
            signer: &identity.signer,
            program_id,
            channel: &active.entry,
            access: &active.access,
            prover: il.prover.as_deref(),
        };
        let msg = new_message(&identity.did, active.entry.channel_id(), text);
        let append = outgoing.append(&msg)?;
        store_and_gossip(zode, append)?;
        il.compose.clear();
        if let Some(ref tx) = active.refresh_tx {
            let _ = tx.try_send(());
        }
        Ok(())
    }
}

/// Store a signed append locally and announce it by gossip.
fn store_and_gossip(zode: &Arc<zode::Zode>, append: SignedAppend) -> Result<u64, String> {
    let index = append.store(zode.storage().as_ref())?;
    publish_gossip(zode, &append.into_gossip(index));
    Ok(index)
}

/// Take in the prover, worker updates and loaded history.
pub(crate) fn drain_updates(il: &mut InterlinkState) {
    if il.prover.is_none() {
        if let Some(Ok(result)) = il.prover_rx.as_mut().map(|rx| rx.try_recv()) {
            match result {
                Ok(prover) => il.prover = Some(prover),
                Err(e) => il.error = Some(e),
            }
            il.prover_rx = None;
        }
    }
    let Some(active) = il.active.as_mut() else {
        return;
    };
    let mut pin = None;
    if let Some(rx) = active.update_rx.as_mut() {
        while let Ok(update) = rx.try_recv() {
            match update {
                ChannelUpdate::Access(access) => {
                    pin = access.record().and_then(|r| r.creator_fingerprint().ok());
                    active.access = access;
                }
                ChannelUpdate::Messages { messages, error } => {
                    if error.is_some() {
                        il.error = error;
                    }
                    for msg in messages {
                        if active.seen_messages.insert(msg.dedup_hash()) {
                            active.messages.push(msg);
                            il.scroll_to_bottom = true;
                        }
                    }
                }
            }
        }
    }
    take_history(active);
    // Trust on first sight: remember the creator of the first record seen
    // for a joined channel, so later records by anyone else are ignored.
    if let (Some(creator), Some(list)) = (pin, il.channels.as_mut()) {
        if list.pin_creator(active.index, &creator.to_did()) {
            if let Err(e) = list.save() {
                il.error = Some(e);
            }
        }
    }
}

fn take_history(active: &mut super::state::ActiveChannel) {
    let Some(page) = active.history_rx.as_mut().and_then(|rx| rx.try_recv().ok()) else {
        return;
    };
    let mut older: Vec<_> = page
        .messages
        .into_iter()
        .filter(|msg| active.seen_messages.insert(msg.dedup_hash()))
        .collect();
    older.append(&mut active.messages);
    active.messages = older;
    active.earliest_loaded_index = page.earliest;
    active.history_rx = None;
}

/// Start loading the page of messages before the earliest loaded one.
pub(crate) fn load_history(app: &mut ZodeApp) {
    let Some(storage) = app.zode.as_ref().map(|z| Arc::clone(z.storage())) else {
        return;
    };
    let Some(il) = app.interlink_state.as_mut() else {
        return;
    };
    let Some(program_id) = il.program_id else {
        return;
    };
    let Some(active) = il.active.as_mut() else {
        return;
    };
    let Some(reader) = ChannelReader::for_access(&active.access) else {
        return;
    };
    let before = active.earliest_loaded_index;
    if before == 0 || active.history_rx.is_some() {
        return;
    }
    let sector_id = active.entry.message_sector();
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    active.history_rx = Some(rx);
    std::thread::spawn(move || {
        let start = before.saturating_sub(HISTORY_PAGE_SIZE);
        let messages = read_range(
            storage.as_ref(),
            &reader,
            &program_id,
            &sector_id,
            start,
            before,
        );
        let _ = tx.blocking_send(HistoryPage {
            messages,
            earliest: start,
        });
    });
}

/// Whether the user created the open channel (and so may add members).
pub(crate) fn is_creator(il: &InterlinkState) -> bool {
    match (
        &il.identity,
        il.active.as_ref().and_then(|a| a.access.record()),
    ) {
        (Some(identity), Some(record)) => keys::is_creator(record, &identity.signer),
        _ => false,
    }
}
