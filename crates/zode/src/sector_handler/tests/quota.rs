//! Per-program quotas count each entry plus its stored writer signature.

use super::*;

/// Signed remote append of `entry` to `program_id`/`sector_id`.
fn append(
    h: &Handler,
    program_id: ProgramId,
    sector_id: SectorId,
    entry: &[u8],
) -> Option<ErrorCode> {
    let append = Append::signed(
        &key(1),
        program_id,
        sector_id,
        ChannelMode::Encrypted,
        entry,
    );
    submit_single(h, &append, RequestOrigin::Remote)
}

fn gossip(h: &Handler, index: u64, payload: &[u8]) -> GossipAppendResult {
    let append = Append::signed(&key(1), pid(), sid(0xAA), ChannelMode::Encrypted, payload);
    h.handle_gossip_append(&gossip_msg(&append, index))
}

/// Bytes one stored writer signature adds to the quota: the length of its
/// canonical CBOR. ML-DSA-87 keys and signatures have fixed sizes, so this
/// does not depend on the entry; the assertion keeps that assumption honest.
fn writer_len() -> u64 {
    let encoded_len = |entry: &[u8]| {
        let writer = sign(&key(1), &pid(), &sid(0xAA), ChannelMode::Encrypted, entry);
        grid_core::encode_canonical(&writer)
            .expect("encode writer")
            .len() as u64
    };
    let len = encoded_len(b"a");
    assert_eq!(len, encoded_len(&[7u8; 300]), "writer size varies");
    len
}

#[test]
fn append_at_quota_is_rejected_and_other_programs_unaffected() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10 + 2 * w));

    assert_eq!(append(&h, pid(), sid(0xAA), b"123456"), None);
    assert_eq!(append(&h, pid(), sid(0xBB), b"1234"), None);
    assert_eq!(
        append(&h, pid(), sid(0xAA), b"1"),
        Some(ErrorCode::StorageFull)
    );
    assert_eq!(append(&h, other_pid(), sid(0xAA), b"1234567890"), None);
    assert_eq!(
        storage.program_size_bytes(&pid()).expect("size"),
        10 + 2 * w
    );
    assert_eq!(h.metrics.snapshot().limit_rejections, 1);
}

#[test]
fn writer_bytes_count_against_the_quota() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    // Room for the entry but not for the entry and its writer.
    let h = handler(&storage, Some(w + 3));

    assert_eq!(
        append(&h, pid(), sid(0xAA), b"1234"),
        Some(ErrorCode::StorageFull)
    );
    assert_eq!(append(&h, pid(), sid(0xAA), b"123"), None);
    assert_eq!(storage.program_size_bytes(&pid()).expect("size"), w + 3);
}

#[test]
fn local_writerless_appends_count_only_the_entry() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10));
    let local = |entry: &[u8]| {
        let append = Append::unsigned(pid(), sid(0xAA), ChannelMode::Encrypted, entry);
        submit_single(&h, &append, RequestOrigin::Local)
    };

    assert_eq!(local(b"123456"), None);
    assert_eq!(local(b"1234"), None);
    assert_eq!(local(b"1"), Some(ErrorCode::StorageFull));
    assert_eq!(storage.program_size_bytes(&pid()).expect("size"), 10);
}

#[test]
fn batch_append_at_quota_rejects_the_overflowing_entries() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10 + 2 * w));
    let entry = |byte: u8| {
        batch_entry(&Append::signed(
            &key(1),
            pid(),
            sid(byte),
            ChannelMode::Encrypted,
            &[byte; 4],
        ))
    };

    let codes = submit_batch_entries(
        &h,
        pid(),
        vec![entry(1), entry(2), entry(3)],
        RequestOrigin::Remote,
    );
    assert_eq!(codes, vec![None, None, Some(ErrorCode::StorageFull)]);
    assert_eq!(storage.program_size_bytes(&pid()).expect("size"), 8 + 2 * w);
}

#[test]
fn gossip_append_at_quota_is_rejected() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10 + w));

    assert!(matches!(
        gossip(&h, 0, b"12345678"),
        GossipAppendResult::Stored
    ));
    let result = gossip(&h, 1, b"123");
    assert!(
        matches!(
            result,
            GossipAppendResult::Rejected(GossipRejectReason::QuotaExceeded { used, max })
                if used == 8 + w && max == 10 + w
        ),
        "{result:?}"
    );
    assert_eq!(storage.log_length(&pid(), &sid(0xAA)).expect("len"), 1);
}

#[test]
fn duplicate_gossip_does_not_consume_quota() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10 + 2 * w));

    assert!(matches!(
        gossip(&h, 0, b"12345678"),
        GossipAppendResult::Stored
    ));
    assert!(matches!(
        gossip(&h, 0, b"12345678"),
        GossipAppendResult::Duplicate
    ));
    assert_eq!(append(&h, pid(), sid(0xAA), b"12"), None);
    assert_eq!(
        append(&h, pid(), sid(0xAA), b"1"),
        Some(ErrorCode::StorageFull)
    );
}

#[test]
fn failed_write_releases_its_reservation() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(8 + w));
    // Storage refuses sector ids that are not 32 bytes long.
    let bad_sector = SectorId::from_bytes(vec![0xCC; 16]);

    assert_eq!(
        append(&h, pid(), bad_sector, b"12345678"),
        Some(ErrorCode::InvalidPayload)
    );
    assert_eq!(append(&h, pid(), sid(0xAA), b"12345678"), None);
}

#[test]
fn quota_usage_is_reloaded_from_existing_data() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let first = handler(&storage, Some(10 + 2 * w));
    assert_eq!(append(&first, pid(), sid(0xAA), b"123456"), None);
    drop(first);

    // The restarted handler must count the stored writer too.
    let restarted = handler(&storage, Some(10 + 2 * w));
    assert_eq!(
        append(&restarted, pid(), sid(0xAA), b"12345"),
        Some(ErrorCode::StorageFull)
    );
    assert_eq!(append(&restarted, pid(), sid(0xAA), b"1234"), None);
}

#[test]
fn no_quota_means_unlimited() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, None);
    assert_eq!(append(&h, pid(), sid(0xAA), &[0u8; 4096]), None);
    assert_eq!(append(&h, pid(), sid(0xAA), &[0u8; 4096]), None);
}
