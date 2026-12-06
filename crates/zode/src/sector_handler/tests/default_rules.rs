//! The standard programs' rules from `default_program_rules`: Interlink
//! accepts public messages and channel key records, and nothing else.

use grid_programs_interlink::{
    create_channel_key, sector_id_for_channel_keys, ChannelId, InterlinkDescriptor, ZMessage,
};
use zid::{MachineId, MachineKeyCapabilities};

use super::*;
use crate::config::default_program_rules;

fn interlink_v1() -> ProgramId {
    InterlinkDescriptor::v1().program_id().expect("program id")
}

fn default_handler(storage: &Arc<RocksStorage>) -> Handler {
    handler_with(storage, None, default_program_rules())
}

#[test]
fn interlink_accepts_a_public_message_and_a_channel_key_record() {
    let (storage, _dir) = open_storage();
    let h = default_handler(&storage);
    let writer = key(1);
    let channel = ChannelId::from_str_id("lobby");

    let message = ZMessage {
        sender_did: writer.did(),
        channel_id: channel.clone(),
        content: "hello".into(),
        timestamp_ms: 1,
    };
    let entry = message.encode_canonical().expect("encode");
    let sector = channel.sector_id(ChannelMode::Public);
    let append = Append::signed(&writer, interlink_v1(), sector, ChannelMode::Public, &entry);
    assert_stored_everywhere(&h, &append, "public message");

    let creator = zid::testkit::derive_machine_keypair_from_seed(
        [2; 32],
        IdentityId::new([2; 16]),
        MachineId::new([2; 16]),
        0,
        MachineKeyCapabilities::FULL_DEVICE,
    )
    .expect("machine key");
    let (_, record) =
        create_channel_key(&channel, &interlink_v1(), &creator, &[]).expect("channel key");
    let entry = record.encode_canonical().expect("encode");
    let sector = sector_id_for_channel_keys(&channel);
    let append = Append::signed(&writer, interlink_v1(), sector, ChannelMode::Public, &entry);
    assert_stored_everywhere(&h, &append, "channel key record");
}

#[test]
fn interlink_rejects_a_public_entry_matching_no_schema() {
    let (storage, _dir) = open_storage();
    let h = default_handler(&storage);
    let entry = note("not an interlink entry");
    let append = Append::signed(&key(1), interlink_v1(), sid(9), ChannelMode::Public, &entry);
    assert_rejected_everywhere(&h, &append, SCHEMA_VIOLATION, "unknown public entry");
}
