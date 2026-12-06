use grid_core::{ChannelMode, ProgramId, SectorId, SectorReadLogResponse};
use grid_crypto::{sign_append, verify_append, SectorKey};
use grid_programs_interlink::{ChannelId, ZMessage};
use grid_storage::{RocksStorage, SectorStore, StorageConfig};
use zid::testkit::derive_machine_keypair_from_seed;
use zid::{IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair};

use super::*;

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
    ProgramId::from([3u8; 32])
}

fn sid() -> SectorId {
    ChannelId::from_str_id("test").sector_id(ChannelMode::Encrypted)
}

fn sector_key() -> SectorKey {
    SectorKey::from_bytes([8u8; 32])
}

fn ciphertext() -> SectorCiphertext {
    grid_sdk::sector_encrypt(b"payload", &sector_key(), &pid(), &sid()).expect("encrypt")
}

/// Poseidon ciphertext of a message from `sender`, as Interlink stores it.
fn poseidon_message(sender: &MachineKeyPair) -> Vec<u8> {
    let msg = ZMessage {
        sender_did: sender.public_key().did(),
        channel_id: ChannelId::from_str_id("test"),
        content: "hi".into(),
        timestamp_ms: 1_700_000_000_000,
    };
    let cbor = msg.encode_canonical().expect("encode");
    let mut aad = pid().as_bytes().to_vec();
    aad.extend_from_slice(sid().as_bytes());
    grid_crypto::poseidon_encrypt_sector(&grid_crypto::pad_to_bucket(&cbor), &sector_key(), &aad)
        .expect("encrypt")
}

#[test]
fn signed_append_stores_entry_and_writer() {
    let (_dir, storage) = open_storage();
    let key = machine_key(1);
    let ct = ciphertext();
    let append = SignedAppend::sign(&key, pid(), sid(), ct.clone(), None).expect("sign");
    let index = append.store(&storage).expect("store");

    let entry = storage.get_entry(&pid(), &sid(), index).expect("get");
    assert_eq!(entry.as_deref(), Some(ct.as_bytes()));
    let writer = load_writer(&storage, &pid(), &sid(), index).expect("writer stored");
    let fingerprint = verify_append(
        &writer,
        &pid(),
        &sid(),
        ChannelMode::Encrypted,
        ct.as_bytes(),
    )
    .expect("verify");
    assert_eq!(fingerprint, key.public_key().fingerprint());
}

#[test]
fn gossip_carries_encrypted_mode_and_a_valid_writer() {
    let key = machine_key(1);
    let ct = ciphertext();
    let append = SignedAppend::sign(&key, pid(), sid(), ct.clone(), None).expect("sign");
    let gossip = append.into_gossip(7);
    assert_eq!(gossip.index, 7);
    assert_eq!(gossip.mode, ChannelMode::Encrypted);
    assert_eq!(gossip.payload, ct.as_bytes());
    let writer = gossip.writer.as_ref().expect("writer");
    assert!(verify_append(
        writer,
        &pid(),
        &sid(),
        ChannelMode::Encrypted,
        &gossip.payload
    )
    .is_ok());
}

#[test]
fn decrypt_stored_reports_the_writer_status() {
    let (_dir, storage) = open_storage();
    let sender = machine_key(1);
    let other = machine_key(2);
    let ct = poseidon_message(&sender);
    let sign = |key: &MachineKeyPair| {
        sign_append(key, &pid(), &sid(), ChannelMode::Encrypted, &ct).expect("sign")
    };
    let cases = [
        (Some(sign(&sender)), SignatureStatus::Verified),
        (Some(sign(&other)), SignatureStatus::Failed),
        (None, SignatureStatus::None),
    ];
    for (writer, expected) in cases {
        let index = storage.append(&pid(), &sid(), &ct).expect("append");
        if let Some(ref writer) = writer {
            store_writer(&storage, &pid(), &sid(), index, writer).expect("store writer");
        }
        let shown =
            decrypt_stored(&storage, &sector_key(), &pid(), &sid(), index, &ct).expect("decrypt");
        assert_eq!(shown.signature_status, expected);
        assert_eq!(shown.sender, sender.public_key().did());
        assert_eq!(shown.content, "hi");
    }
}

#[test]
fn store_fetched_keeps_each_entry_writer() {
    let (_dir, storage) = open_storage();
    let key = machine_key(1);
    let writer = sign_append(&key, &pid(), &sid(), ChannelMode::Encrypted, b"a").expect("sign");
    let response = SectorReadLogResponse {
        entries: vec![b"a".to_vec().into(), b"b".to_vec().into()],
        writers: vec![Some(writer.clone()), None],
        error_code: None,
    };
    assert_eq!(store_fetched(&storage, &pid(), &sid(), 4, &response), 2);
    assert_eq!(load_writer(&storage, &pid(), &sid(), 4), Some(writer));
    assert_eq!(load_writer(&storage, &pid(), &sid(), 5), None);
    assert_eq!(
        storage
            .get_entry(&pid(), &sid(), 5)
            .expect("get")
            .as_deref(),
        Some(b"b".as_slice())
    );

    let unsigned = SectorReadLogResponse {
        entries: vec![b"c".to_vec().into()],
        writers: Vec::new(),
        error_code: None,
    };
    assert_eq!(store_fetched(&storage, &pid(), &sid(), 6, &unsigned), 1);
    assert_eq!(load_writer(&storage, &pid(), &sid(), 6), None);
}
