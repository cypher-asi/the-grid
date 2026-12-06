use grid_core::{ProgramId, SectorId};
use tempfile::TempDir;

use crate::{RocksStorage, SectorStore, StorageConfig};

fn open_temp_db() -> (RocksStorage, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    let config = StorageConfig::new(dir.path());
    let storage = RocksStorage::open(config).expect("open");
    (storage, dir)
}

fn test_pid() -> ProgramId {
    ProgramId::from([0x11; 32])
}

fn test_sid() -> SectorId {
    SectorId::from_bytes(vec![0xAA; 32])
}

#[test]
fn append_and_read_log() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let sid = test_sid();

    assert_eq!(db.log_length(&pid, &sid).expect("len"), 0);

    let idx0 = db.append(&pid, &sid, b"entry-0").expect("append");
    assert_eq!(idx0, 0);

    let idx1 = db.append(&pid, &sid, b"entry-1").expect("append");
    assert_eq!(idx1, 1);

    assert_eq!(db.log_length(&pid, &sid).expect("len"), 2);

    let entries = db.read_log(&pid, &sid, 0, 10).expect("read");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], b"entry-0");
    assert_eq!(entries[1], b"entry-1");
}

#[test]
fn read_log_with_offset() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let sid = test_sid();

    for i in 0..5u8 {
        db.append(&pid, &sid, &[i]).expect("append");
    }

    let entries = db.read_log(&pid, &sid, 2, 10).expect("read");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0], &[2]);
    assert_eq!(entries[1], &[3]);
    assert_eq!(entries[2], &[4]);
}

#[test]
fn read_log_max_entries() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let sid = test_sid();

    for i in 0..10u8 {
        db.append(&pid, &sid, &[i]).expect("append");
    }

    let entries = db.read_log(&pid, &sid, 0, 3).expect("read");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0], &[0]);
    assert_eq!(entries[2], &[2]);
}

#[test]
fn insert_at_idempotent() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let sid = test_sid();

    assert!(db.insert_at(&pid, &sid, 0, b"first").expect("insert"));
    assert!(!db.insert_at(&pid, &sid, 0, b"dup").expect("insert"));

    let entries = db.read_log(&pid, &sid, 0, 10).expect("read");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], b"first");
}

#[test]
fn sector_stats() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let sid1 = SectorId::from_bytes(vec![0xAA; 32]);
    let sid2 = SectorId::from_bytes(vec![0xBB; 32]);

    db.append(&pid, &sid1, b"aaa").expect("append");
    db.append(&pid, &sid1, b"bbb").expect("append");
    db.append(&pid, &sid2, b"ccc").expect("append");

    let stats = db.sector_stats().expect("stats");
    assert_eq!(stats.sector_count, 2);
    assert_eq!(stats.entry_count, 3);
    assert_eq!(stats.sector_size_bytes, 9);
}

#[test]
fn list_programs_and_sectors() {
    let (db, _dir) = open_temp_db();
    let pid1 = ProgramId::from([0x11; 32]);
    let pid2 = ProgramId::from([0x22; 32]);
    let sid = test_sid();

    db.append(&pid1, &sid, b"a").expect("append");
    db.append(&pid2, &sid, b"b").expect("append");

    let programs = db.list_programs().expect("list");
    assert_eq!(programs.len(), 2);

    let sectors = db.list_sectors(&pid1).expect("list");
    assert_eq!(sectors.len(), 1);
    assert_eq!(sectors[0], sid);
}

#[test]
fn reopen_persists() {
    let dir = TempDir::new().expect("tempdir");
    let pid = test_pid();
    let sid = test_sid();

    {
        let db = RocksStorage::open(StorageConfig::new(dir.path())).expect("open");
        db.append(&pid, &sid, b"persistent").expect("append");
    }

    {
        let db = RocksStorage::open(StorageConfig::new(dir.path())).expect("reopen");
        let entries = db.read_log(&pid, &sid, 0, 10).expect("read");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], b"persistent");
    }
}

#[test]
fn rejects_non_32_byte_sector_id() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let bad_sid = SectorId::from_bytes(b"too-short".to_vec());
    assert!(db.append(&pid, &bad_sid, b"data").is_err());
}

#[test]
fn multiple_sectors_per_program() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let sid1 = SectorId::from_bytes(vec![0x01; 32]);
    let sid2 = SectorId::from_bytes(vec![0x02; 32]);

    db.append(&pid, &sid1, b"s1-e0").expect("append");
    db.append(&pid, &sid2, b"s2-e0").expect("append");
    db.append(&pid, &sid1, b"s1-e1").expect("append");

    assert_eq!(db.log_length(&pid, &sid1).expect("len"), 2);
    assert_eq!(db.log_length(&pid, &sid2).expect("len"), 1);

    let sectors = db.list_sectors(&pid).expect("list");
    assert_eq!(sectors.len(), 2);
}

#[test]
fn kv_put_then_get_round_trip() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    db.kv_put(&pid, b"counter", b"42").expect("kv_put");
    let val = db.kv_get(&pid, b"counter").expect("kv_get");
    assert_eq!(val.as_deref(), Some(b"42".as_slice()));
}

#[test]
fn kv_contains_before_and_after_insert() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    assert!(!db.kv_contains(&pid, b"key").expect("before"));
    db.kv_put(&pid, b"key", b"val").expect("put");
    assert!(db.kv_contains(&pid, b"key").expect("after"));
}

#[test]
fn kv_delete_removes_key() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    db.kv_put(&pid, b"ephemeral", b"data").expect("put");
    db.kv_delete(&pid, b"ephemeral").expect("delete");
    assert_eq!(db.kv_get(&pid, b"ephemeral").expect("get"), None);
}

#[test]
fn kv_isolated_per_program() {
    let (db, _dir) = open_temp_db();
    let pid1 = ProgramId::from([0x11; 32]);
    let pid2 = ProgramId::from([0x22; 32]);

    db.kv_put(&pid1, b"shared-key", b"p1-val").expect("put p1");
    db.kv_put(&pid2, b"shared-key", b"p2-val").expect("put p2");

    assert_eq!(
        db.kv_get(&pid1, b"shared-key").expect("get p1").as_deref(),
        Some(b"p1-val".as_slice())
    );
    assert_eq!(
        db.kv_get(&pid2, b"shared-key").expect("get p2").as_deref(),
        Some(b"p2-val".as_slice())
    );
}

#[test]
fn program_size_bytes_sums_entries_per_program() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let other = ProgramId::from([0x22; 32]);
    let below = ProgramId::from([0x10; 32]);
    assert_eq!(db.program_size_bytes(&pid).expect("size"), 0);

    db.append(&pid, &test_sid(), b"12345").expect("append");
    db.append(&pid, &SectorId::from_bytes(vec![0xBB; 32]), b"123")
        .expect("append");
    db.append(&other, &test_sid(), b"1234567890")
        .expect("append");
    db.append(&below, &test_sid(), b"12").expect("append");
    db.store_proof(&pid, &test_sid(), 0, b"proof-bytes-not-counted")
        .expect("proof");
    db.kv_put(&pid, b"k", b"kv-not-counted").expect("kv");

    assert_eq!(db.program_size_bytes(&pid).expect("size"), 8);
    assert_eq!(db.program_size_bytes(&other).expect("size"), 10);
    assert_eq!(db.program_size_bytes(&below).expect("size"), 2);
}

#[test]
fn writers_are_stored_per_entry_and_survive_reopen() {
    let dir = TempDir::new().expect("tempdir");
    let pid = test_pid();
    let sid = test_sid();
    {
        let db = RocksStorage::open(StorageConfig::new(dir.path())).expect("open");
        let index = db.append(&pid, &sid, b"entry").expect("append");
        assert_eq!(db.get_writer(&pid, &sid, index).expect("get"), None);
        db.store_writer(&pid, &sid, index, b"writer-0")
            .expect("store");
        db.store_writer(&pid, &sid, 5, b"writer-5").expect("store");
    }
    let db = RocksStorage::open(StorageConfig::new(dir.path())).expect("reopen");
    assert_eq!(
        db.get_writer(&pid, &sid, 0).expect("get"),
        Some(b"writer-0".to_vec())
    );
    assert_eq!(
        db.get_writer(&pid, &sid, 5).expect("get"),
        Some(b"writer-5".to_vec())
    );
    assert_eq!(db.get_writer(&pid, &sid, 1).expect("get"), None);
    let other_sector = SectorId::from_bytes(vec![0xBB; 32]);
    assert_eq!(db.get_writer(&pid, &other_sector, 0).expect("get"), None);
    assert!(db
        .store_writer(&pid, &SectorId::from_bytes(vec![1; 16]), 0, b"w")
        .is_err());
}

#[test]
fn program_size_bytes_counts_writers() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let other = ProgramId::from([0x22; 32]);
    db.append(&pid, &test_sid(), b"12345").expect("append");
    db.store_writer(&pid, &test_sid(), 0, b"1234567")
        .expect("writer");
    db.store_writer(&other, &test_sid(), 0, b"123")
        .expect("writer");

    assert_eq!(db.program_size_bytes(&pid).expect("size"), 12);
    assert_eq!(db.program_size_bytes(&other).expect("size"), 3);
}

#[test]
fn read_log_indexed_reports_sparse_indexes() {
    let (db, _dir) = open_temp_db();
    let pid = test_pid();
    let sid = test_sid();
    assert!(db.insert_at(&pid, &sid, 2, b"two").expect("insert"));
    assert!(db.insert_at(&pid, &sid, 7, b"seven").expect("insert"));
    let entries = db.read_log_indexed(&pid, &sid, 0, 10).expect("read");
    assert_eq!(entries, vec![(2, b"two".to_vec()), (7, b"seven".to_vec())]);
}
