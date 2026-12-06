//! Per-program storage quotas count entries plus stored writers.

use super::*;

fn signed(program_id: ProgramId, sector_id: SectorId, entry: &[u8]) -> Append {
    Append::signed(
        &key(1),
        program_id,
        sector_id,
        ChannelMode::Encrypted,
        entry,
    )
}

fn append(
    h: &Handler,
    program_id: ProgramId,
    sector_id: SectorId,
    entry: &[u8],
) -> Option<ErrorCode> {
    submit_single(
        h,
        &signed(program_id, sector_id, entry),
        RequestOrigin::Remote,
    )
}

fn gossip_at(h: &Handler, index: u64, payload: &[u8]) -> GossipAppendResult {
    h.handle_gossip_append(&signed(pid(), sid(0xAA), payload).gossip(index))
}

#[test]
fn append_at_quota_is_rejected_and_other_programs_unaffected() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(2 * w + 10));

    assert_eq!(append(&h, pid(), sid(0xAA), b"123456"), None);
    assert_eq!(append(&h, pid(), sid(0xBB), b"1234"), None);
    assert_eq!(
        append(&h, pid(), sid(0xAA), b"1"),
        Some(ErrorCode::StorageFull)
    );
    assert_eq!(append(&h, other_pid(), sid(0xAA), b"1234567890"), None);
    assert_eq!(
        storage.program_size_bytes(&pid()).expect("size"),
        2 * w + 10
    );
    assert_eq!(h.metrics.snapshot().limit_rejections, 1);
}

#[test]
fn batch_append_at_quota_rejects_the_overflowing_entries() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(2 * w + 8));
    let appends: Vec<Append> = (1..=3u8).map(|b| signed(pid(), sid(b), &[b; 4])).collect();

    let codes = submit_batch(&h, &appends, RequestOrigin::Remote);
    assert_eq!(codes, vec![None, None, Some(ErrorCode::StorageFull)]);
    assert_eq!(storage.program_size_bytes(&pid()).expect("size"), 2 * w + 8);
}

#[test]
fn gossip_append_at_quota_is_rejected() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(w + 10));

    assert!(matches!(
        gossip_at(&h, 0, b"12345678"),
        GossipAppendResult::Stored
    ));
    match gossip_at(&h, 1, b"123") {
        GossipAppendResult::Rejected(GossipRejectReason::QuotaExceeded { used, max }) => {
            assert_eq!((used, max), (w + 8, w + 10));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(storage.log_length(&pid(), &sid(0xAA)).expect("len"), 1);
}

#[test]
fn duplicate_gossip_does_not_consume_quota() {
    let w = writer_len();
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(2 * w + 10));

    assert!(matches!(
        gossip_at(&h, 0, b"12345678"),
        GossipAppendResult::Stored
    ));
    assert!(matches!(
        gossip_at(&h, 0, b"12345678"),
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
    let h = handler(&storage, Some(w + 10));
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
    let first = handler(&storage, Some(2 * w + 10));
    assert_eq!(append(&first, pid(), sid(0xAA), b"123456"), None);
    drop(first);

    let restarted = handler(&storage, Some(2 * w + 10));
    assert_eq!(
        append(&restarted, pid(), sid(0xAA), b"12345"),
        Some(ErrorCode::StorageFull)
    );
    assert_eq!(append(&restarted, pid(), sid(0xAA), b"1234"), None);
}

#[test]
fn local_writerless_appends_count_only_the_entry() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10));
    let local = Append::unsigned(pid(), sid(0xAA), ChannelMode::Encrypted, b"1234567890");
    assert_eq!(submit_single(&h, &local, RequestOrigin::Local), None);
    assert_eq!(storage.program_size_bytes(&pid()).expect("size"), 10);
}

#[test]
fn no_quota_means_unlimited() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, None);
    assert_eq!(append(&h, pid(), sid(0xAA), &[0u8; 4096]), None);
    assert_eq!(append(&h, pid(), sid(0xAA), &[0u8; 4096]), None);
}
