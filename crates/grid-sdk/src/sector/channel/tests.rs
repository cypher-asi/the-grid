use grid_programs_interlink::{add_members, create_channel_key};
use zid::MachineKeyPair;

use super::*;
use crate::sector::test_support::{machine_key, pid};

fn channel() -> ChannelId {
    ChannelId::from_str_id("team")
}

fn record_by(creator: &MachineKeyPair, epoch: u64) -> ChannelKeyRecord {
    let (_, mut record) = create_channel_key(&channel(), &pid(), creator, &[]).expect("create");
    record.key_epoch = epoch;
    record
}

/// The record's entry bytes and a writer signature over them by `writer`.
fn signed(record: &ChannelKeyRecord, writer: &MachineKeyPair) -> (Vec<u8>, WriterSignature) {
    let request = channel_key_record_request(writer, &pid(), record).expect("request");
    let signature = request.writer.expect("writer");
    (request.entry, signature)
}

fn latest(entries: &[(Vec<u8>, Option<WriterSignature>)]) -> Option<ChannelKeyRecord> {
    latest_channel_key_record(
        &channel(),
        &pid(),
        None,
        entries.iter().map(|(e, w)| (e.as_slice(), w.as_ref())),
    )
}

fn entry(record: &ChannelKeyRecord, writer: &MachineKeyPair) -> (Vec<u8>, Option<WriterSignature>) {
    let (bytes, signature) = signed(record, writer);
    (bytes, Some(signature))
}

#[test]
fn request_is_a_public_append_to_the_key_sector() {
    let creator = machine_key(1);
    let record = record_by(&creator, 0);
    let request = channel_key_record_request(&creator, &pid(), &record).expect("request");
    assert_eq!(request.mode, ChannelMode::Public);
    assert!(request.shape_proof.is_none());
    assert_eq!(request.sector_id, sector_id_for_channel_keys(&channel()));
    assert_eq!(
        ChannelKeyRecord::decode_canonical(&request.entry).expect("decode"),
        record
    );
}

#[test]
fn record_signed_by_its_creator_is_accepted() {
    let creator = machine_key(1);
    let record = record_by(&creator, 0);
    assert_eq!(latest(&[entry(&record, &creator)]), Some(record));
}

#[test]
fn record_written_by_someone_other_than_its_creator_is_ignored() {
    let (creator, other) = (machine_key(1), machine_key(2));
    let record = record_by(&creator, 0);
    assert_eq!(latest(&[entry(&record, &other)]), None);
}

#[test]
fn forged_or_missing_writer_is_ignored() {
    let (creator, other) = (machine_key(1), machine_key(2));
    let record = record_by(&creator, 0);
    // Another key's signature presented under the creator's key.
    let (bytes, mut forged) = signed(&record, &other);
    forged.key = signed(&record, &creator).1.key;
    // The creator's signature over different bytes.
    let (_, mut tampered) = signed(&record, &creator);
    tampered.signature[40] ^= 0x01;
    let cases = [
        ("forged key", Some(forged)),
        ("tampered signature", Some(tampered)),
        ("no writer", None),
    ];
    for (name, writer) in cases {
        assert_eq!(latest(&[(bytes.clone(), writer)]), None, "{name}");
    }
}

#[test]
fn creator_signature_in_encrypted_mode_is_ignored() {
    let creator = machine_key(1);
    let record = record_by(&creator, 0);
    let bytes = record.encode_canonical().expect("encode");
    let writer = grid_crypto::sign_append(
        &creator,
        &pid(),
        &sector_id_for_channel_keys(&channel()),
        ChannelMode::Encrypted,
        &bytes,
    )
    .expect("sign");
    assert_eq!(latest(&[(bytes, Some(writer))]), None);
}

#[test]
fn highest_epoch_wins_in_any_order() {
    let creator = machine_key(1);
    let (old, new) = (record_by(&creator, 0), record_by(&creator, 3));
    let middle = record_by(&creator, 1);
    let forward = [
        entry(&old, &creator),
        entry(&new, &creator),
        entry(&middle, &creator),
    ];
    assert_eq!(latest(&forward), Some(new.clone()));
    let backward = [entry(&new, &creator), entry(&old, &creator)];
    assert_eq!(latest(&backward), Some(new));
}

#[test]
fn republished_record_with_more_members_wins_a_tie() {
    let (creator, bob) = (machine_key(1), machine_key(2));
    let (key, first) = create_channel_key(&channel(), &pid(), &creator, &[]).expect("create");
    let mut second = first.clone();
    add_members(&mut second, &key, &pid(), &creator, [&bob.public_key()]).expect("add");
    let entries = [entry(&first, &creator), entry(&second, &creator)];
    assert_eq!(latest(&entries), Some(second));
}

#[test]
fn records_by_another_creator_cannot_take_over_the_channel() {
    let (creator, stranger) = (machine_key(1), machine_key(2));
    let original = record_by(&creator, 0);
    let takeover = record_by(&stranger, 9);
    let entries = [entry(&original, &creator), entry(&takeover, &stranger)];
    assert_eq!(latest(&entries), Some(original.clone()));

    // A pinned creator also rejects a stranger who published first.
    let first_by_stranger = [entry(&takeover, &stranger), entry(&original, &creator)];
    let pinned = creator.public_key().fingerprint();
    let chosen = latest_channel_key_record(
        &channel(),
        &pid(),
        Some(&pinned),
        first_by_stranger
            .iter()
            .map(|(e, w)| (e.as_slice(), w.as_ref())),
    );
    assert_eq!(chosen, Some(original));
}

#[test]
fn record_of_another_channel_or_undecodable_entry_is_ignored() {
    let creator = machine_key(1);
    let (_, other_channel) =
        create_channel_key(&ChannelId::from_str_id("other"), &pid(), &creator, &[])
            .expect("create");
    // Sign it for this channel's key sector so only the channel id differs.
    let bytes = other_channel.encode_canonical().expect("encode");
    let writer = grid_crypto::sign_append(
        &creator,
        &pid(),
        &sector_id_for_channel_keys(&channel()),
        ChannelMode::Public,
        &bytes,
    )
    .expect("sign");
    let garbage = (b"not a record".to_vec(), None);
    assert_eq!(latest(&[(bytes, Some(writer)), garbage]), None);
}

#[test]
fn log_helper_pairs_entries_with_their_writers() {
    let (creator, other) = (machine_key(1), machine_key(2));
    let record = record_by(&creator, 0);
    let (good_bytes, good_writer) = signed(&record, &creator);
    let (bad_bytes, bad_writer) = signed(&record_by(&creator, 5), &other);
    let log = SectorReadLogResponse {
        entries: vec![bad_bytes.into(), good_bytes.into()],
        writers: vec![Some(bad_writer), Some(good_writer)],
        error_code: None,
    };
    assert_eq!(
        latest_channel_key_record_in_log(&channel(), &pid(), None, &log),
        Some(record)
    );
    let unsigned = SectorReadLogResponse {
        writers: Vec::new(),
        ..log
    };
    assert_eq!(
        latest_channel_key_record_in_log(&channel(), &pid(), None, &unsigned),
        None
    );
}
