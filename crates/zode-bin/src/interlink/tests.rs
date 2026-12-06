//! Channel model tests: keys and membership, both message modes, and the
//! saved channel list. No network: everything goes through a temporary
//! RocksDB store the way the app's own appends do.

use grid_core::{ChannelMode, ProgramId, SectorAppendRequest};
use grid_crypto::{pad_to_bucket, poseidon_encrypt_sector, sign_append, SectorKey};
use grid_programs_interlink::{ChannelId, ChannelKeyError, ZMessage};
use grid_storage::{RocksStorage, StorageConfig};
use zid::testkit::derive_machine_keypair_from_seed;
use zid::{IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair};

use super::channels::{ChannelEntry, ChannelList};
use super::keys::{access_for, new_channel_key, stored_key_record, with_member, ChannelAccess};
use super::messages::{read_range, ChannelReader, Outgoing};
use crate::interlink_auth::SignedAppend;
use crate::state::SignatureStatus;

fn open_storage() -> (tempfile::TempDir, RocksStorage) {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = RocksStorage::open(StorageConfig::new(dir.path())).expect("open");
    (dir, storage)
}

fn machine_key(seed: u8) -> MachineKeyPair {
    derive_machine_keypair_from_seed(
        [seed; 32],
        IdentityId::new([seed; 16]),
        MachineId::new([seed; 16]),
        0,
        MachineKeyCapabilities::SIGN,
    )
    .expect("machine key")
}

fn pid() -> ProgramId {
    ProgramId::from([5u8; 32])
}

fn encrypted_channel() -> ChannelEntry {
    ChannelEntry::new("team", ChannelMode::Encrypted)
}

fn message(sender: &MachineKeyPair, channel: &ChannelEntry, text: &str) -> ZMessage {
    ZMessage {
        sender_did: sender.public_key().did(),
        channel_id: channel.channel_id(),
        content: text.into(),
        timestamp_ms: 1_700_000_000_000,
    }
}

/// Create `channel`'s key as `creator` and store its record.
fn create_stored(storage: &RocksStorage, creator: &MachineKeyPair) -> SectorKey {
    let (key, _, append) =
        new_channel_key(&encrypted_channel().channel_id(), pid(), creator).expect("create");
    append.store(storage).expect("store record");
    key
}

fn access(storage: &RocksStorage, creator: &MachineKeyPair, me: &MachineKeyPair) -> ChannelAccess {
    let pinned = creator.public_key().fingerprint();
    let record = stored_key_record(
        storage,
        &pid(),
        &encrypted_channel().channel_id(),
        Some(&pinned),
    );
    access_for(record, &pid(), me)
}

/// Store `msg` encrypted under `key` and signed by `writer`, as the app
/// stores its own encrypted appends (without the shape proof).
fn store_encrypted(
    storage: &RocksStorage,
    key: &SectorKey,
    writer: &MachineKeyPair,
    msg: &ZMessage,
) {
    let sector_id = encrypted_channel().message_sector();
    let mut aad = pid().as_bytes().to_vec();
    aad.extend_from_slice(sector_id.as_bytes());
    let cbor = msg.encode_canonical().expect("encode");
    let ct = poseidon_encrypt_sector(&pad_to_bucket(&cbor), key, &aad).expect("encrypt");
    let signature =
        sign_append(writer, &pid(), &sector_id, ChannelMode::Encrypted, &ct).expect("sign");
    let request = SectorAppendRequest {
        program_id: pid(),
        sector_id,
        entry: ct,
        shape_proof: None,
        mode: ChannelMode::Encrypted,
        writer: Some(signature),
    };
    let append = SignedAppend::from_request(request).expect("append");
    append.store(storage).expect("store");
}

fn read_all(
    storage: &RocksStorage,
    reader: &ChannelReader,
    channel: &ChannelEntry,
) -> Vec<(String, SignatureStatus)> {
    read_range(storage, reader, &pid(), &channel.message_sector(), 0, 100)
        .into_iter()
        .map(|m| (m.content, m.signature_status))
        .collect()
}

#[test]
fn creator_opens_the_key_of_a_new_encrypted_channel() {
    let (_dir, storage) = open_storage();
    let creator = machine_key(1);
    let key = create_stored(&storage, &creator);
    match access(&storage, &creator, &creator) {
        ChannelAccess::Member {
            key: opened,
            record,
        } => {
            assert_eq!(opened.as_bytes(), key.as_bytes());
            assert_eq!(record.envelopes.len(), 1);
        }
        _ => panic!("creator should be a member"),
    }
}

#[test]
fn added_member_decrypts_the_creators_message() {
    let (_dir, storage) = open_storage();
    let (creator, bob) = (machine_key(1), machine_key(2));
    create_stored(&storage, &creator);
    let ChannelAccess::Member { key, record } = access(&storage, &creator, &creator) else {
        panic!("creator should be a member");
    };
    let (_, append) =
        with_member(&record, &key, pid(), &creator, &bob.public_key()).expect("add bob");
    append.store(&storage).expect("republish");

    let channel = encrypted_channel();
    store_encrypted(
        &storage,
        &key,
        &creator,
        &message(&creator, &channel, "hello bob"),
    );
    let bob_access = access(&storage, &creator, &bob);
    let reader = ChannelReader::for_access(&bob_access).expect("bob is a member");
    assert_eq!(
        read_all(&storage, &reader, &channel),
        vec![("hello bob".to_string(), SignatureStatus::Verified)]
    );
}

#[test]
fn key_holder_who_was_not_added_reads_nothing() {
    let (_dir, storage) = open_storage();
    let (creator, carol) = (machine_key(1), machine_key(3));
    let key = create_stored(&storage, &creator);
    let channel = encrypted_channel();
    store_encrypted(
        &storage,
        &key,
        &creator,
        &message(&creator, &channel, "secret"),
    );

    let record = stored_key_record(&storage, &pid(), &channel.channel_id(), None).expect("record");
    assert!(matches!(
        grid_programs_interlink::open_channel_key(&record, &pid(), &carol),
        Err(ChannelKeyError::NotAMember)
    ));
    let carol_access = access(&storage, &creator, &carol);
    assert!(matches!(carol_access, ChannelAccess::NotAMember(_)));
    assert!(ChannelReader::for_access(&carol_access).is_none());
    // Carol cannot write to it either.
    let outgoing = Outgoing {
        signer: &carol,
        program_id: pid(),
        channel: &channel,
        access: &carol_access,
        prover: None,
    };
    let err = outgoing
        .append(&message(&carol, &channel, "let me in"))
        .err()
        .expect("refused");
    assert!(err.contains("not a member"), "{err}");
}

#[test]
fn only_the_creator_adds_members() {
    let (_dir, storage) = open_storage();
    let (creator, bob, carol) = (machine_key(1), machine_key(2), machine_key(3));
    create_stored(&storage, &creator);
    let ChannelAccess::Member { key, record } = access(&storage, &creator, &creator) else {
        panic!("creator should be a member");
    };
    assert!(with_member(&record, &key, pid(), &bob, &carol.public_key()).is_err());
    assert!(with_member(&record, &key, pid(), &creator, &creator.public_key()).is_err());
}

#[test]
fn record_published_by_a_stranger_is_not_trusted() {
    let (_dir, storage) = open_storage();
    let (creator, stranger) = (machine_key(1), machine_key(4));
    create_stored(&storage, &creator);
    // The stranger publishes their own record for the same channel name.
    create_stored(&storage, &stranger);
    assert!(matches!(
        access(&storage, &creator, &stranger),
        ChannelAccess::NotAMember(_)
    ));
}

#[test]
fn public_message_round_trips_with_its_writer_status() {
    let (_dir, storage) = open_storage();
    let (alice, mallory) = (machine_key(1), machine_key(5));
    let channel = ChannelEntry::new("lobby", ChannelMode::Public);
    let outgoing = Outgoing {
        signer: &alice,
        program_id: pid(),
        channel: &channel,
        access: &ChannelAccess::Public,
        prover: None,
    };
    let append = outgoing
        .append(&message(&alice, &channel, "hi all"))
        .expect("public append");
    append.store(&storage).expect("store");
    // Mallory signs a message claiming to be from Alice.
    let forged = message(&alice, &channel, "send me money")
        .encode_canonical()
        .expect("encode");
    SignedAppend::public(&mallory, pid(), &channel.message_sector(), &forged)
        .expect("sign")
        .store(&storage)
        .expect("store");

    assert_eq!(
        read_all(&storage, &ChannelReader::Public, &channel),
        vec![
            ("hi all".to_string(), SignatureStatus::Verified),
            ("send me money".to_string(), SignatureStatus::Failed),
        ]
    );
}

#[test]
fn plaintext_is_never_sent_to_an_encrypted_channel() {
    let alice = machine_key(1);
    let channel = encrypted_channel();
    let outgoing = Outgoing {
        signer: &alice,
        program_id: pid(),
        channel: &channel,
        access: &ChannelAccess::Public,
        prover: None,
    };
    assert!(outgoing.append(&message(&alice, &channel, "oops")).is_err());
}

#[test]
fn channel_list_round_trips_without_key_material() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut list = ChannelList::load(dir.path()).expect("load");
    assert_eq!(list.channels, vec![ChannelEntry::default_channel()]);
    assert_eq!(list.channels[0].mode, ChannelMode::Public);

    let creator = machine_key(1);
    let (key, record, _) =
        new_channel_key(&ChannelId::from_str_id("team"), pid(), &creator).expect("create");
    let mut team = encrypted_channel();
    team.creator_did = Some(creator.public_key().did());
    list.add(team).expect("add");
    assert!(list.add(encrypted_channel()).is_err(), "duplicate");
    list.add(ChannelEntry::new("team", ChannelMode::Public))
        .expect("same name, other mode");
    list.save().expect("save");

    let reloaded = ChannelList::load(dir.path()).expect("reload");
    assert_eq!(reloaded, list);

    let text = std::fs::read_to_string(dir.path().join("interlink_channels.json")).expect("read");
    assert!(!text.contains(&hex::encode(key.as_bytes())));
    assert!(!text.contains(&hex::encode(&record.creator_key)));
    let json: serde_json::Value = serde_json::from_str(&text).expect("json");
    for channel in json["channels"].as_array().expect("channels") {
        for field in channel.as_object().expect("object").keys() {
            assert!(
                ["name", "mode", "creator_did"].contains(&field.as_str()),
                "unexpected field {field}"
            );
        }
    }
}

#[test]
fn unreadable_channel_list_is_an_error_not_a_reset() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("interlink_channels.json"), b"{not json").expect("write");
    assert!(ChannelList::load(dir.path()).is_err());
}
