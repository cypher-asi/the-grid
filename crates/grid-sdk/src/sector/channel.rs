//! Choosing the key record of an encrypted Interlink channel.
//!
//! A channel's [`ChannelKeyRecord`]s are public, writer-signed entries in
//! its key sector (`sector_id_for_channel_keys`). A record counts only when
//! its writer signature verifies for exactly that entry (mode
//! [`ChannelMode::Public`]) and was made by the record's own `creator_key`,
//! and when it names the channel being read. Of the records that count,
//! the one with the highest `key_epoch` wins.
//!
//! Records of the same epoch carry the same key: the creator republishes
//! the record when adding members (`add_members` only ever adds envelopes).
//! Among them the record with the most envelopes wins, so the latest
//! republish takes effect and a replayed older record cannot drop members;
//! on a full tie the first valid record wins.

use grid_core::{ChannelMode, ProgramId, SectorId, WriterSignature};
use grid_programs_interlink::{ChannelId, ChannelKeyRecord};
use zid::Fingerprint;

/// The current key record of `channel_id` among `entries` (the key
/// sector's entries with their writer signatures, in log order).
///
/// Any creator is accepted, as long as the record's writer is its own
/// creator. Callers that know who created the channel should use
/// [`latest_channel_key_record_by`], so that a record another user
/// publishes for the same channel name is not taken.
pub fn latest_channel_key_record(
    entries: &[(Vec<u8>, Option<WriterSignature>)],
    program_id: &ProgramId,
    sector_id: &SectorId,
    channel_id: &ChannelId,
) -> Option<ChannelKeyRecord> {
    pick_latest(valid_records(entries, program_id, sector_id, channel_id))
}

/// Like [`latest_channel_key_record`], keeping only records created by
/// `creator`.
pub fn latest_channel_key_record_by(
    entries: &[(Vec<u8>, Option<WriterSignature>)],
    program_id: &ProgramId,
    sector_id: &SectorId,
    channel_id: &ChannelId,
    creator: &Fingerprint,
) -> Option<ChannelKeyRecord> {
    // A persisted v2 pin names only the signing key. Resolve it once in
    // log order, then rank records for that full (signing + KEM) key only.
    let mut full_pin = (creator.version() == zid::FingerprintVersion::V3).then_some(*creator);
    pick_latest(
        valid_records(entries, program_id, sector_id, channel_id).filter(|(key, _)| {
            let current = key.fingerprint();
            if full_pin.is_none() && key.fingerprint_v2() == *creator {
                full_pin = Some(current);
            }
            full_pin == Some(current)
        }),
    )
}

/// The creator of the first valid key record of `channel_id` in log
/// order: who created the channel, as far as this log shows.
pub fn first_channel_key_creator(
    entries: &[(Vec<u8>, Option<WriterSignature>)],
    program_id: &ProgramId,
    sector_id: &SectorId,
    channel_id: &ChannelId,
) -> Option<Fingerprint> {
    valid_records(entries, program_id, sector_id, channel_id)
        .next()
        .map(|(writer, _)| writer.fingerprint())
}

/// The records that count, with the creator key bound by the signed entry.
fn valid_records<'a>(
    entries: &'a [(Vec<u8>, Option<WriterSignature>)],
    program_id: &'a ProgramId,
    sector_id: &'a SectorId,
    channel_id: &'a ChannelId,
) -> impl Iterator<Item = (zid::MachinePublicKey, ChannelKeyRecord)> + 'a {
    entries.iter().filter_map(move |(entry, writer)| {
        let writer = writer.as_ref()?;
        let verified = grid_crypto::verify_append_writer(
            writer,
            program_id,
            sector_id,
            ChannelMode::Public,
            entry,
        )
        .ok()?;
        let record = ChannelKeyRecord::decode_canonical(entry).ok()?;
        if record.channel_id != *channel_id {
            return None;
        }
        // The append covers creator_key in the entry. A legacy writer proves
        // only its signing-key address; pin the full key from that signed
        // entry, not a v3 address inferred from the legacy writer header.
        let key = record.creator_public_key().ok()?;
        let expected = match verified.fingerprint().version() {
            zid::FingerprintVersion::V2
                if record.creator_key.first() == Some(&zid::MachinePublicKeyV1::VERSION) =>
            {
                key.fingerprint_v2()
            }
            _ => key.fingerprint(),
        };
        (expected == verified.fingerprint()).then_some((key, record))
    })
}

fn pick_latest(
    records: impl Iterator<Item = (zid::MachinePublicKey, ChannelKeyRecord)>,
) -> Option<ChannelKeyRecord> {
    let rank = |r: &ChannelKeyRecord| (r.key_epoch, r.envelopes.len());
    let mut best: Option<ChannelKeyRecord> = None;
    for (_, record) in records {
        if best.as_ref().is_none_or(|b| rank(&record) > rank(b)) {
            best = Some(record);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use grid_programs_interlink::{add_members, create_channel_key, sector_id_for_channel_keys};
    use zid::testkit::derive_machine_keypair_from_seed;
    use zid::{IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair};

    fn machine(seed: u8) -> MachineKeyPair {
        derive_machine_keypair_from_seed(
            &[seed; 32],
            IdentityId::new([seed; 16]),
            MachineId::new([seed; 16]),
            0,
            MachineKeyCapabilities::SIGN,
        )
        .expect("machine key")
    }

    fn pid() -> ProgramId {
        ProgramId::from([7; 32])
    }

    fn channel() -> ChannelId {
        ChannelId::from_str_id("team")
    }

    fn sid() -> SectorId {
        sector_id_for_channel_keys(&channel())
    }

    fn signed(
        record: &ChannelKeyRecord,
        writer: &MachineKeyPair,
    ) -> (Vec<u8>, Option<WriterSignature>) {
        let entry = record.encode_canonical().expect("encode");
        let sig = grid_crypto::sign_append(writer, &pid(), &sid(), ChannelMode::Public, &entry)
            .expect("sign");
        (entry, Some(sig))
    }

    fn record_of(creator: &MachineKeyPair, members: &[&MachineKeyPair]) -> ChannelKeyRecord {
        let members: Vec<_> = members.iter().map(|m| m.public_key()).collect();
        create_channel_key(&channel(), &pid(), creator, &members)
            .expect("create")
            .1
    }

    fn latest(entries: &[(Vec<u8>, Option<WriterSignature>)]) -> Option<ChannelKeyRecord> {
        latest_channel_key_record(entries, &pid(), &sid(), &channel())
    }

    #[test]
    fn record_written_by_someone_other_than_its_creator_is_ignored() {
        let (alice, mallory) = (machine(1), machine(2));
        let record = record_of(&alice, &[]);
        assert_eq!(latest(&[signed(&record, &mallory)]), None);
        assert_eq!(latest(&[signed(&record, &alice)]), Some(record));
    }

    #[test]
    fn forged_or_missing_writer_is_ignored() {
        let alice = machine(1);
        let record = record_of(&alice, &[]);
        let (entry, writer) = signed(&record, &alice);
        let mut forged = writer.clone().expect("writer");
        if let Some(byte) = forged.signature.first_mut() {
            *byte ^= 1;
        }
        // A writer signed for another sector does not verify here either.
        let other_sector = grid_crypto::sign_append(
            &alice,
            &pid(),
            &SectorId::from_bytes(vec![9; 32]),
            ChannelMode::Public,
            &entry,
        )
        .expect("sign");
        let entries = [
            (entry.clone(), Some(forged)),
            (entry.clone(), Some(other_sector)),
            (entry, None),
        ];
        assert_eq!(latest(&entries), None);
    }

    #[test]
    fn record_of_another_channel_is_ignored() {
        let alice = machine(1);
        let mut other = record_of(&alice, &[]);
        other.channel_id = ChannelId::from_str_id("other");
        assert_eq!(latest(&[signed(&other, &alice)]), None);
    }

    #[test]
    fn highest_epoch_wins() {
        let alice = machine(1);
        let first = record_of(&alice, &[]);
        let mut second = record_of(&alice, &[]);
        second.key_epoch = 3;
        let mut third = record_of(&alice, &[]);
        third.key_epoch = 2;
        let entries = [
            signed(&first, &alice),
            signed(&second, &alice),
            signed(&third, &alice),
        ];
        assert_eq!(latest(&entries), Some(second));
    }

    #[test]
    fn same_epoch_republish_with_more_members_wins_over_a_replay() {
        let (alice, bob) = (machine(1), machine(2));
        let (key, original) = create_channel_key(&channel(), &pid(), &alice, &[]).expect("create");
        let mut grown = original.clone();
        add_members(&mut grown, &key, &pid(), &alice, [&bob.public_key()]).expect("add");
        let entries = [
            signed(&original, &alice),
            signed(&grown, &alice),
            signed(&original, &alice),
        ];
        assert_eq!(latest(&entries), Some(grown));
        // Full tie: the first valid record.
        let twin = record_of(&alice, &[]);
        let entries = [signed(&original, &alice), signed(&twin, &alice)];
        assert_eq!(latest(&entries), Some(original));
    }

    #[test]
    fn creator_record_wins_over_impostor_when_pinned() {
        let (alice, mallory) = (machine(1), machine(2));
        let genuine = record_of(&alice, &[]);
        let mut impostor = record_of(&mallory, &[]);
        impostor.key_epoch = 9;
        let entries = [signed(&genuine, &alice), signed(&impostor, &mallory)];
        let creator = first_channel_key_creator(&entries, &pid(), &sid(), &channel());
        assert!(creator == Some(alice.public_key().fingerprint()));
        for pin in [
            alice.public_key().fingerprint(),
            alice.public_key().fingerprint_v2(),
        ] {
            let pinned = latest_channel_key_record_by(&entries, &pid(), &sid(), &channel(), &pin);
            assert_eq!(pinned.as_ref(), Some(&genuine));
        }
    }
}
