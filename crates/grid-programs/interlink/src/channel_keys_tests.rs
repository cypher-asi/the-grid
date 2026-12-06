use grid_core::ProgramId;
use grid_crypto::{decrypt_sector, encrypt_sector};
use zid::testkit::derive_machine_keypair_from_seed;
use zid::{IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair};

use crate::channel_keys::{
    add_members, create_channel_key, open_channel_key, sector_id_for_channel_keys, ChannelKeyError,
    ChannelKeyRecord,
};
use crate::interlink::ChannelId;

fn machine(seed: u8) -> MachineKeyPair {
    derive_machine_keypair_from_seed(
        [seed; 32],
        IdentityId::new([seed; 16]),
        MachineId::new([seed; 16]),
        0,
        MachineKeyCapabilities::FULL_DEVICE,
    )
    .expect("machine key")
}

fn pid() -> ProgramId {
    ProgramId::from([7; 32])
}

fn channel() -> ChannelId {
    ChannelId::from_str_id("team")
}

#[test]
fn creator_and_members_open_the_same_key_and_non_members_cannot() {
    let (creator, bob, eve) = (machine(1), machine(2), machine(3));
    let (key, record) =
        create_channel_key(&channel(), &pid(), &creator, &[bob.public_key()]).expect("create");

    let opened_by_creator = open_channel_key(&record, &pid(), &creator).expect("creator");
    let opened_by_bob = open_channel_key(&record, &pid(), &bob).expect("bob");
    assert_eq!(opened_by_creator.as_bytes(), key.as_bytes());
    assert_eq!(opened_by_bob.as_bytes(), key.as_bytes());
    assert!(matches!(
        open_channel_key(&record, &pid(), &eve),
        Err(ChannelKeyError::NotAMember)
    ));
}

#[test]
fn non_member_cannot_decrypt_channel_messages() {
    let (creator, bob, eve) = (machine(1), machine(2), machine(3));
    let (key, record) =
        create_channel_key(&channel(), &pid(), &creator, &[bob.public_key()]).expect("create");
    let ciphertext = encrypt_sector(b"hello team", &key, b"aad").expect("encrypt");

    let bob_key = open_channel_key(&record, &pid(), &bob).expect("bob");
    assert_eq!(
        decrypt_sector(&ciphertext, &bob_key, b"aad").expect("decrypt"),
        b"hello team"
    );
    // Eve has no envelope; stealing Bob's envelope does not help either.
    let mut stolen = record.clone();
    for envelope in &mut stolen.envelopes {
        envelope.recipient = *eve.public_key().fingerprint().as_bytes();
    }
    assert!(open_channel_key(&stolen, &pid(), &eve).is_err());
}

#[test]
fn record_with_a_replaced_creator_key_is_rejected() {
    let (creator, bob, mallory) = (machine(1), machine(2), machine(4));
    let (_, mut record) =
        create_channel_key(&channel(), &pid(), &creator, &[bob.public_key()]).expect("create");
    record.creator_key = mallory.public_key().to_bytes();
    assert!(open_channel_key(&record, &pid(), &bob).is_err());
}

#[test]
fn envelopes_are_bound_to_the_program() {
    let (creator, bob) = (machine(1), machine(2));
    let (_, record) =
        create_channel_key(&channel(), &pid(), &creator, &[bob.public_key()]).expect("create");
    assert!(open_channel_key(&record, &ProgramId::from([8; 32]), &bob).is_err());
}

#[test]
fn add_members_skips_existing_members() {
    let (creator, bob, carol) = (machine(1), machine(2), machine(5));
    let (key, mut record) =
        create_channel_key(&channel(), &pid(), &creator, &[bob.public_key()]).expect("create");
    assert_eq!(record.envelopes.len(), 2);
    add_members(
        &mut record,
        &key,
        &pid(),
        &creator,
        [&bob.public_key(), &carol.public_key()],
    )
    .expect("add");
    assert_eq!(record.envelopes.len(), 3);
    let carol_key = open_channel_key(&record, &pid(), &carol).expect("carol");
    assert_eq!(carol_key.as_bytes(), key.as_bytes());
}

#[test]
fn record_round_trips_and_matches_its_schema() {
    let (creator, bob) = (machine(1), machine(2));
    let (_, record) =
        create_channel_key(&channel(), &pid(), &creator, &[bob.public_key()]).expect("create");
    let bytes = record.encode_canonical().expect("encode");
    assert_eq!(
        ChannelKeyRecord::decode_canonical(&bytes).expect("decode"),
        record
    );
    ChannelKeyRecord::field_schema()
        .validate_cbor(&bytes)
        .expect("schema");
    assert_eq!(
        record.creator_fingerprint().expect("fingerprint"),
        creator.public_key().fingerprint()
    );
}

#[test]
fn key_sector_is_distinct_per_channel() {
    assert_ne!(
        sector_id_for_channel_keys(&ChannelId::from_str_id("a")),
        sector_id_for_channel_keys(&ChannelId::from_str_id("b"))
    );
}
