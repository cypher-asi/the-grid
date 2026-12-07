//! Interlink actions: send a message, create or join a channel, add a
//! member to an encrypted channel.

use std::sync::Arc;

use grid_core::ChannelMode;
use grid_programs_interlink::interlink::ChannelId;
use grid_programs_interlink::{add_members, create_channel_key, sector_id_for_channel_keys};
use tokio::sync::mpsc;
use zid::Fingerprint;

use super::channels::{validate_channel_name, ChannelEntry, StoredMode};
use super::codec::{
    new_message, seal_message, sign_key_record, sign_public_message, store_and_publish,
};
use super::keys::{parse_member_key, read_key_entries};
use super::session::save_list;
use super::state::{InterlinkIdentity, KeyState, NOT_A_MEMBER};
use crate::app::ZodeApp;
use crate::helpers::shorten_zid;

impl ZodeApp {
    pub(crate) fn send_message(&mut self) {
        let Some(zode) = self.zode.clone() else {
            if let Some(il) = self.interlink_state.as_mut() {
                il.error = Some("ZODE is not running".into());
            }
            return;
        };
        let Some(il) = self.interlink_state.as_mut() else {
            return;
        };
        let (Some(identity), Some(session)) = (il.identity.as_ref(), il.session.as_mut()) else {
            return;
        };
        let text = il.compose.trim().to_string();
        if text.is_empty() || session.send_rx.is_some() {
            return;
        }
        let msg = new_message(
            &identity.keypair.public_key(),
            session.mode,
            &session.channel_id,
            text,
        );
        let (program_id, sector_id) = (identity.program_id, session.sector_id.clone());
        let result = match &session.key_state {
            KeyState::Public => {
                sign_public_message(&msg, &identity.keypair, &program_id, &sector_id)
                    .and_then(|signed| store_and_publish(&zode, &program_id, &sector_id, signed))
            }
            KeyState::Open(key) => {
                // Sealing proves the message's shape (STARK): keep it off
                // the UI thread.
                let (key, keypair) = (Arc::clone(key), Arc::clone(&identity.keypair));
                let (tx, rx) = mpsc::channel(1);
                session.send_rx = Some(rx);
                self.rt.spawn_blocking(move || {
                    let result = seal_message(&msg, &key, &keypair, &program_id, &sector_id)
                        .and_then(|signed| {
                            store_and_publish(&zode, &program_id, &sector_id, signed)
                        });
                    let _ = tx.blocking_send(result);
                });
                Ok(())
            }
            KeyState::NotAMember => Err(NOT_A_MEMBER.to_string()),
            KeyState::Searching => Err("The channel key has not been found yet.".to_string()),
            KeyState::Error(e) => Err(e.clone()),
        };
        match result {
            Ok(()) => {
                il.compose.clear();
                il.error = None;
                if let Some(tx) = &session.refresh_tx {
                    let _ = tx.try_send(());
                }
            }
            Err(e) => il.error = Some(e),
        }
    }

    /// Create the channel in the form: an encrypted channel gets a fresh key
    /// whose record is published to its key sector.
    pub(crate) fn create_channel(&mut self) {
        self.add_channel_from_form(true);
    }

    /// Join the channel in the form: an encrypted channel's key is looked up
    /// in its key sector once opened.
    pub(crate) fn join_channel(&mut self) {
        self.add_channel_from_form(false);
    }

    fn add_channel_from_form(&mut self, create: bool) {
        match self.try_add_channel(create) {
            Ok(index) => {
                if let Some(il) = self.interlink_state.as_mut() {
                    il.forms.name.clear();
                    il.forms.creator_did.clear();
                    il.forms.notice = None;
                    il.forms.show_new = false;
                }
                self.open_channel(index);
            }
            Err(e) => {
                if let Some(il) = self.interlink_state.as_mut() {
                    il.forms.notice = Some(e);
                }
            }
        }
    }

    fn try_add_channel(&mut self, create: bool) -> Result<usize, String> {
        let zode = self.zode.clone();
        let il = self
            .interlink_state
            .as_mut()
            .ok_or("Interlink is not initialized")?;
        let identity = il
            .identity
            .as_ref()
            .ok_or("No machine key with SIGN capability")?;
        let name = il.forms.name.trim().to_string();
        validate_channel_name(&name)?;
        let mode = if il.forms.encrypted {
            StoredMode::Encrypted
        } else {
            StoredMode::Public
        };
        if mode == StoredMode::Encrypted && !identity.can_encrypt {
            return Err("Encrypted channels require SIGN and ENCRYPT.".into());
        }
        if let Some(index) = il.list.find(&name, mode) {
            return Ok(index);
        }
        let mut entry = ChannelEntry {
            name,
            mode,
            created_by_me: create,
            creator_did: None,
        };
        if mode == StoredMode::Encrypted {
            if create {
                let zode = zode.ok_or("ZODE is not running")?;
                let creator = publish_new_channel_key(&zode, identity, &entry.channel_id())?;
                entry.creator_did = Some(creator.to_did());
            } else {
                let did = il.forms.creator_did.trim();
                if !did.is_empty() {
                    Fingerprint::from_did(did).map_err(|e| format!("Creator DID: {e}"))?;
                    entry.creator_did = Some(did.to_string());
                }
            }
        }
        il.list.channels.push(entry);
        save_list(il);
        Ok(il.list.channels.len() - 1)
    }

    /// Wrap the open channel's key to the pasted member key and republish
    /// the record (creator only; the epoch is unchanged).
    pub(crate) fn add_member(&mut self) {
        let result = self.try_add_member();
        if let Some(il) = self.interlink_state.as_mut() {
            match result {
                Ok(notice) => {
                    il.forms.member_hex.clear();
                    il.forms.notice = Some(notice);
                }
                Err(e) => il.forms.notice = Some(e),
            }
        }
    }

    fn try_add_member(&mut self) -> Result<String, String> {
        let zode = self.zode.clone().ok_or("ZODE is not running")?;
        let il = self
            .interlink_state
            .as_mut()
            .ok_or("Interlink is not initialized")?;
        if !il.is_creator() {
            return Err("Only the channel's creator can add members.".into());
        }
        let member = parse_member_key(&il.forms.member_hex)?;
        let (Some(identity), Some(session)) = (il.identity.as_ref(), il.session.as_mut()) else {
            return Err("No channel open".into());
        };
        let KeyState::Open(key) = &session.key_state else {
            return Err("The channel key is not open.".into());
        };
        let mut record = session.record.clone().ok_or("No key record")?;
        let before = record.envelopes.len();
        add_members(
            &mut record,
            key,
            &identity.program_id,
            &identity.keypair,
            [&member],
        )
        .map_err(|e| format!("Adding member failed: {e}"))?;
        let member_did = member.fingerprint().to_did();
        if record.envelopes.len() == before {
            return Ok(format!(
                "{} is already a member.",
                shorten_zid(&member_did, 8)
            ));
        }
        let (sector_id, signed) =
            sign_key_record(&record, &identity.keypair, &identity.program_id)?;
        store_and_publish(&zode, &identity.program_id, &sector_id, signed)?;
        session.record = Some(record);
        if let Some(tx) = &session.key_refresh_tx {
            let _ = tx.try_send(());
        }
        Ok(format!("Added {}.", shorten_zid(&member_did, 8)))
    }
}

/// Make a new key for `channel_id` and publish its record, unless this
/// user already published one. Refuses a name someone else created.
fn publish_new_channel_key(
    zode: &zode::Zode,
    identity: &InterlinkIdentity,
    channel_id: &ChannelId,
) -> Result<Fingerprint, String> {
    let program_id = identity.program_id;
    let key_sector = sector_id_for_channel_keys(channel_id);
    let existing = read_key_entries(zode.storage(), &program_id, &key_sector);
    let mine = identity.keypair.public_key().fingerprint();
    if let Some(creator) =
        grid_sdk::first_channel_key_creator(&existing, &program_id, &key_sector, channel_id)
    {
        let owner = grid_sdk::latest_channel_key_record_by(
            &existing,
            &program_id,
            &key_sector,
            channel_id,
            &creator,
        )
        .and_then(|record| record.creator_public_key().ok());
        if owner == Some(identity.keypair.public_key()) {
            return Ok(creator); // Keep the authenticated locator, even if it is v2.
        }
        return Err(
            "Someone else already created an encrypted channel with this name. \
                    Join it, or pick another name."
                .into(),
        );
    }
    let (_key, record) = create_channel_key(channel_id, &program_id, &identity.keypair, &[])
        .map_err(|e| format!("Creating the channel key failed: {e}"))?;
    let (sector_id, signed) = sign_key_record(&record, &identity.keypair, &program_id)?;
    debug_assert_eq!(sector_id, key_sector);
    store_and_publish(zode, &program_id, &sector_id, signed)?;
    Ok(mine)
}

/// Mode label for the UI.
pub(crate) fn mode_label(mode: ChannelMode) -> &'static str {
    match mode {
        ChannelMode::Public => "public",
        ChannelMode::Encrypted => "encrypted",
    }
}
