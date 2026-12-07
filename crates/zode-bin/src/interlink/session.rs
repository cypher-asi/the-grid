//! Interlink tab lifecycle: loading the channel list, opening a channel and
//! running its background readers.

use std::path::PathBuf;
use std::sync::Arc;

use grid_core::{ChannelMode, ProgramId, SectorId};
use grid_programs_interlink::interlink::InterlinkDescriptor;
use grid_programs_interlink::sector_id_for_channel_keys;
use grid_storage::SectorStore;
use tokio::sync::mpsc;
use tracing::info;
use zid::{Fingerprint, MachineKeyCapabilities};

use super::channels::{channel_list_path, load_channel_list, save_channel_list};
use super::codec::EntryCodec;
use super::keys::{spawn_key_watcher, KeyWatch};
use super::state::{
    ChannelForms, ChannelSession, InterlinkIdentity, InterlinkState, InterlinkUpdate, KeyState,
    KeyUpdate,
};
use super::sync::{interlink_catchup, poll_new_entries, INITIAL_PAGE_SIZE, POLL_BATCH_SIZE};
use crate::app::ZodeApp;
use crate::state::{DerivedMachineKey, IdentityState};

fn certified_signer(state: &IdentityState) -> Option<(&DerivedMachineKey, MachineKeyCapabilities)> {
    let vk = state.verifying_key.as_ref()?;
    state.machine_keys.iter().find_map(|mk| {
        let cert = &mk.certificate;
        if cert.identity_id() != zid::IdentityId::new(state.identity_id)
            || cert.machine_id() != zid::MachineId::new(mk.machine_id)
            || cert.epoch() != mk.epoch
            || mk.keypair.public_key() != mk.public_key
        {
            return None;
        }
        cert.verify(vk, &mk.public_key).ok()?;
        let caps = cert.capabilities();
        caps.contains(MachineKeyCapabilities::SIGN)
            .then_some((mk, caps))
    })
}

impl ZodeApp {
    pub(crate) fn init_interlink(&mut self) {
        let Some((mk, caps)) = certified_signer(&self.identity_state) else {
            self.interlink_state = Some(InterlinkState::error_only(
                "No machine key with SIGN capability. Derive one on the Identity tab first.",
            ));
            return;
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
        let identity = InterlinkIdentity {
            can_encrypt: caps
                .contains(MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT),
            keypair: Arc::clone(&mk.keypair),
            program_id,
            public_key_hex: hex::encode(mk.public_key.to_bytes()),
        };
        let data_dir = self.zode.as_ref().map_or_else(
            || PathBuf::from(&self.settings.data_dir),
            |z| z.data_dir().to_path_buf(),
        );
        let list_path = channel_list_path(&data_dir);
        let (list, error) = load_channel_list(&list_path);
        self.interlink_state = Some(InterlinkState {
            initialized: true,
            error,
            identity: Some(identity),
            list,
            list_path: Some(list_path),
            session: None,
            compose: String::new(),
            focus_compose: true,
            forms: ChannelForms::default(),
        });
        self.open_channel(0);
    }

    /// Show channel `index` of the list. The previous channel's readers stop
    /// when its session is dropped.
    pub(crate) fn open_channel(&mut self, index: usize) {
        let Some(il) = self.interlink_state.as_mut() else {
            return;
        };
        let Some(entry) = il.list.channels.get(index) else {
            return;
        };
        let mut session = ChannelSession::new(index, entry);
        if let (Some(zode), Some(identity)) = (&self.zode, &il.identity) {
            match session.mode {
                ChannelMode::Public => start_message_tasks(
                    &self.rt,
                    zode,
                    identity.program_id,
                    &mut session,
                    EntryCodec::Public,
                ),
                ChannelMode::Encrypted if !identity.can_encrypt => {
                    session.key_state =
                        KeyState::Error("Encrypted channels require SIGN and ENCRYPT.".into());
                }
                ChannelMode::Encrypted
                    if entry.creator_did.is_some() && session.creator.is_none() =>
                {
                    session.key_state = KeyState::Error("Invalid pinned creator DID.".into());
                }
                ChannelMode::Encrypted => start_key_tasks(&self.rt, zode, identity, &mut session),
            }
        }
        il.session = Some(session);
        il.focus_compose = true;
    }

    /// Apply key record updates of the open encrypted channel.
    pub(crate) fn drain_key_updates(&mut self) {
        let Some(il) = self.interlink_state.as_mut() else {
            return;
        };
        let (Some(session), Some(identity)) = (il.session.as_mut(), il.identity.as_ref()) else {
            return;
        };
        let mut updates = Vec::new();
        if let Some(rx) = session.key_rx.as_mut() {
            while let Ok(update) = rx.try_recv() {
                updates.push(update);
            }
        }
        let mut learned_creator = None;
        for update in updates {
            match update {
                KeyUpdate::NoRecord => {
                    if !matches!(session.key_state, KeyState::Open(_)) {
                        session.key_state = KeyState::Searching;
                    }
                }
                KeyUpdate::NotAMember { record, creator } => {
                    // Decrypt nothing: stop the readers and drop what was shown.
                    session.key_state = KeyState::NotAMember;
                    session.record = Some(record);
                    session.creator = Some(creator);
                    stop_message_tasks(session);
                    learned_creator = Some(creator);
                }
                KeyUpdate::Open {
                    key,
                    record,
                    creator,
                } => {
                    let same_key = matches!(
                        &session.key_state,
                        KeyState::Open(open) if open.as_bytes() == key.as_bytes()
                    );
                    session.key_state = KeyState::Open(Arc::clone(&key));
                    session.record = Some(record);
                    session.creator = Some(creator);
                    learned_creator = Some(creator);
                    if !same_key {
                        if let Some(zode) = &self.zode {
                            let codec = EntryCodec::Encrypted(key);
                            start_message_tasks(
                                &self.rt,
                                zode,
                                identity.program_id,
                                session,
                                codec,
                            );
                        }
                    }
                }
                KeyUpdate::Error(e) => session.key_state = KeyState::Error(e),
            }
        }
        if let Some(creator) = learned_creator {
            pin_creator(il, creator);
        }
    }

    /// Collect the result of an encrypted send proved off the UI thread.
    pub(crate) fn drain_send_results(&mut self) {
        let Some(il) = self.interlink_state.as_mut() else {
            return;
        };
        let Some(session) = il.session.as_mut() else {
            return;
        };
        let Some(rx) = session.send_rx.as_mut() else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(mpsc::error::TryRecvError::Empty) => return,
            Err(mpsc::error::TryRecvError::Disconnected) => Err("Sending was interrupted".into()),
        };
        session.send_rx = None;
        match result {
            Ok(()) => {
                il.error = None;
                if let Some(tx) = &session.refresh_tx {
                    let _ = tx.try_send(());
                }
            }
            Err(e) => il.error = Some(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zid::{IdentityId, IdentitySigningKey, MachineCertificate, MachineId};

    #[test]
    fn signer_selection_uses_only_grants_from_the_expected_identity() {
        let owner = IdentitySigningKey::from_seed(&[1; 32]);
        let (id, machine_id) = ([2; 16], [3; 16]);
        let pair = zid::testkit::derive_machine_keypair_from_seed(
            &[4; 32],
            IdentityId::new(id),
            MachineId::new(machine_id),
            7,
            MachineKeyCapabilities::FULL_DEVICE,
        )
        .unwrap();
        let pk = pair.public_key();
        let issue = |caps| {
            MachineCertificate::issue(
                &owner,
                IdentityId::new(id),
                &pk,
                MachineId::new(machine_id),
                7,
                caps,
            )
            .unwrap()
        };
        let mut state = IdentityState {
            verifying_key: Some(owner.verifying_key()),
            identity_id: id,
            machine_keys: vec![DerivedMachineKey {
                machine_id,
                epoch: 7,
                capabilities: MachineKeyCapabilities::FULL_DEVICE,
                did: pk.did(),
                public_key: pk.clone(),
                certificate: issue(MachineKeyCapabilities::SIGN),
                keypair: Arc::new(pair),
            }],
            ..IdentityState::default()
        };
        assert_eq!(
            certified_signer(&state).unwrap().1,
            MachineKeyCapabilities::SIGN
        );
        state.machine_keys[0].certificate = issue(MachineKeyCapabilities::ENCRYPT);
        assert!(certified_signer(&state).is_none());
        state.machine_keys[0].certificate = issue(MachineKeyCapabilities::FULL_DEVICE);
        state.machine_keys[0].capabilities = MachineKeyCapabilities::empty();
        assert_eq!(
            certified_signer(&state).unwrap().1,
            MachineKeyCapabilities::FULL_DEVICE
        );
        state.machine_keys[0].epoch += 1;
        assert!(certified_signer(&state).is_none());
        state.machine_keys[0].epoch -= 1;
        state.machine_keys[0].machine_id[0] ^= 1;
        assert!(certified_signer(&state).is_none());
        state.machine_keys[0].machine_id = machine_id;
        state.identity_id[0] ^= 1;
        assert!(certified_signer(&state).is_none());
        state.identity_id = id;
        state.verifying_key = Some(IdentitySigningKey::from_seed(&[5; 32]).verifying_key());
        assert!(certified_signer(&state).is_none());
    }
}

/// Remember the creator of the open channel in the list (trust on first
/// use), so later records by anyone else are ignored.
fn pin_creator(il: &mut InterlinkState, creator: Fingerprint) {
    let Some(index) = il.session.as_ref().map(|s| s.index) else {
        return;
    };
    let Some(entry) = il.list.channels.get_mut(index) else {
        return;
    };
    if entry.creator_did.is_some() {
        return;
    }
    entry.creator_did = Some(creator.to_did());
    save_list(il);
}

/// Save the channel list, reporting failures in the tab.
pub(super) fn save_list(il: &mut InterlinkState) {
    if let Some(path) = &il.list_path {
        if let Err(e) = save_channel_list(path, &il.list) {
            il.error = Some(e);
        }
    }
}

fn stop_message_tasks(session: &mut ChannelSession) {
    session.update_rx = None;
    session.history_rx = None;
    session.refresh_tx = None;
    session.messages.clear();
    session.seen_messages.clear();
    session.earliest_loaded_index = 0;
}

/// (Re)start reading the channel's messages with `codec`.
fn start_message_tasks(
    rt: &tokio::runtime::Runtime,
    zode: &Arc<zode::Zode>,
    program_id: ProgramId,
    session: &mut ChannelSession,
    codec: EntryCodec,
) {
    stop_message_tasks(session);
    let sector_id = session.sector_id.clone();
    // Only the log length (a fast seek) here; decoding, decryption and
    // verification happen on the background updater.
    let tail_start = zode
        .storage()
        .log_length(&program_id, &sector_id)
        .unwrap_or(0)
        .saturating_sub(INITIAL_PAGE_SIZE);
    let (update_tx, update_rx) = mpsc::channel::<InterlinkUpdate>(16);
    let (refresh_tx, refresh_rx) = mpsc::channel::<()>(4);
    let mode = codec.mode();
    spawn_updater(
        rt,
        zode,
        codec,
        (program_id, sector_id.clone()),
        update_tx,
        refresh_rx,
        tail_start,
    );
    spawn_catchup(rt, zode, program_id, sector_id, mode, refresh_tx.clone());
    session.earliest_loaded_index = tail_start;
    session.update_rx = Some(update_rx);
    session.refresh_tx = Some(refresh_tx);
    session.scroll_to_bottom = true;
}

/// Start looking for the encrypted channel's key record.
fn start_key_tasks(
    rt: &tokio::runtime::Runtime,
    zode: &Arc<zode::Zode>,
    identity: &InterlinkIdentity,
    session: &mut ChannelSession,
) {
    let (key_tx, key_rx) = mpsc::channel::<KeyUpdate>(4);
    let (refresh_tx, refresh_rx) = mpsc::channel::<()>(4);
    let watch = KeyWatch {
        program_id: identity.program_id,
        channel_id: session.channel_id.clone(),
        pinned_creator: session.creator,
        me: Arc::clone(&identity.keypair),
    };
    spawn_key_watcher(rt, Arc::clone(zode.storage()), watch, key_tx, refresh_rx);
    spawn_catchup(
        rt,
        zode,
        identity.program_id,
        sector_id_for_channel_keys(&session.channel_id),
        ChannelMode::Public,
        refresh_tx.clone(),
    );
    session.key_rx = Some(key_rx);
    session.key_refresh_tx = Some(refresh_tx);
}

fn spawn_updater(
    rt: &tokio::runtime::Runtime,
    zode: &Arc<zode::Zode>,
    codec: EntryCodec,
    (program_id, sector_id): (ProgramId, SectorId),
    update_tx: mpsc::Sender<InterlinkUpdate>,
    mut refresh_rx: mpsc::Receiver<()>,
    initial_known_len: u64,
) {
    let storage = Arc::clone(zode.storage());
    rt.spawn(async move {
        let mut known_len = initial_known_len;
        while !update_tx.is_closed() {
            let prev = known_len;
            known_len = poll_new_entries(
                &storage,
                &codec,
                &program_id,
                &sector_id,
                known_len,
                &update_tx,
            )
            .await;
            // A full batch means more entries are likely waiting.
            if known_len.saturating_sub(prev) >= POLL_BATCH_SIZE as u64 {
                continue;
            }
            tokio::select! {
                refresh = refresh_rx.recv() => {
                    if refresh.is_none() {
                        break;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
        }
    });
}

/// Fetch the sector's entries this node is missing from peers, retrying on
/// new connections until something was fetched or the channel is closed.
fn spawn_catchup(
    rt: &tokio::runtime::Runtime,
    zode: &Arc<zode::Zode>,
    program_id: ProgramId,
    sector_id: SectorId,
    mode: ChannelMode,
    refresh_tx: mpsc::Sender<()>,
) {
    let zode = Arc::clone(zode);
    rt.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let mut event_rx = zode.subscribe_events();
        let mut total_stored = 0u64;
        while !refresh_tx.is_closed() {
            match interlink_catchup(&zode, program_id, &sector_id, mode).await {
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
                Err(e) => info!(error = %e, "interlink catch-up deferred, waiting for peers"),
            }
            // Wait for a new peer or a periodic retry (the timer keeps the
            // task going when initial dials failed silently).
            loop {
                tokio::select! {
                    event = event_rx.recv() => match event {
                        Ok(zode::LogEvent::PeerConnected(_)) => {
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                        _ => continue,
                    },
                    _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => break,
                }
            }
        }
    });
}
