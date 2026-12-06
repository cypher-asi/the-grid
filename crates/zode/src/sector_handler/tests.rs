use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use grid_core::{
    ErrorCode, GossipSectorAppend, KvContainsRequest, KvDeleteRequest, KvGetRequest,
    KvPrefixScanRequest, KvPutRequest, ProgramId, SectorAppendRequest, SectorBatchAppendEntry,
    SectorBatchAppendRequest, SectorId, SectorRequest, SectorResponse,
};
use grid_proof::ProofVerifierRegistry;
use grid_rpc::SectorDispatch;
use grid_storage::{RocksStorage, SectorStore, StorageConfig};
use tempfile::TempDir;

use super::{RequestOrigin, RpcSectorDispatch, SectorRequestHandler};
use crate::config::{SectorFilter, SectorLimitsConfig};
use crate::metrics::ZodeMetrics;
use crate::types::{GossipAppendResult, GossipRejectReason};

type Handler = SectorRequestHandler<RocksStorage>;

fn pid() -> ProgramId {
    ProgramId::from([0x11; 32])
}

fn other_pid() -> ProgramId {
    ProgramId::from([0x22; 32])
}

fn sid(byte: u8) -> SectorId {
    SectorId::from_bytes(vec![byte; 32])
}

fn open_storage() -> (Arc<RocksStorage>, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    let storage = RocksStorage::open(StorageConfig::new(dir.path())).expect("open");
    (Arc::new(storage), dir)
}

fn handler(storage: &Arc<RocksStorage>, max_per_program_bytes: Option<u64>) -> Handler {
    let limits = SectorLimitsConfig {
        max_per_program_bytes,
        ..SectorLimitsConfig::default()
    };
    SectorRequestHandler::new(
        Arc::clone(storage),
        HashSet::from([pid(), other_pid()]),
        limits,
        SectorFilter::All,
        Arc::new(ZodeMetrics::default()),
        Arc::new(ProofVerifierRegistry::new()),
        HashMap::new(),
    )
}

fn append(h: &Handler, program_id: ProgramId, sector: SectorId, entry: &[u8]) -> Option<ErrorCode> {
    let req = SectorRequest::Append(SectorAppendRequest {
        program_id,
        sector_id: sector,
        entry: entry.to_vec(),
        shape_proof: None,
        mode: grid_core::ChannelMode::Encrypted,
        writer: None,
    });
    match h.handle_sector_request(&req, RequestOrigin::Remote) {
        SectorResponse::Append(r) => r.error_code,
        other => panic!("unexpected response {other:?}"),
    }
}

fn gossip(h: &Handler, index: u64, payload: &[u8]) -> GossipAppendResult {
    h.handle_gossip_append(&GossipSectorAppend {
        program_id: pid(),
        sector_id: sid(0xAA),
        index,
        payload: payload.to_vec(),
        shape_proof: None,
        mode: grid_core::ChannelMode::Encrypted,
        writer: None,
    })
}

fn kv_requests() -> Vec<SectorRequest> {
    let program_id = pid();
    vec![
        SectorRequest::KvGet(KvGetRequest {
            program_id,
            key: b"k".to_vec(),
        }),
        SectorRequest::KvPut(KvPutRequest {
            program_id,
            key: b"k".to_vec(),
            value: b"remote".to_vec(),
        }),
        SectorRequest::KvDelete(KvDeleteRequest {
            program_id,
            key: b"k".to_vec(),
        }),
        SectorRequest::KvContains(KvContainsRequest {
            program_id,
            key: b"k".to_vec(),
        }),
        SectorRequest::KvPrefixScan(KvPrefixScanRequest {
            program_id,
            prefix: Vec::new(),
            max_entries: 10,
        }),
    ]
}

fn kv_error_code(resp: &SectorResponse) -> Option<ErrorCode> {
    match resp {
        SectorResponse::KvGet(r) => r.error_code,
        SectorResponse::KvPut(r) => r.error_code,
        SectorResponse::KvDelete(r) => r.error_code,
        SectorResponse::KvContains(r) => r.error_code,
        SectorResponse::KvPrefixScan(r) => r.error_code,
        other => panic!("not a KV response: {other:?}"),
    }
}

#[test]
fn remote_kv_requests_are_refused_and_change_nothing() {
    let (storage, _dir) = open_storage();
    storage.kv_put(&pid(), b"k", b"local").expect("seed");
    let h = handler(&storage, None);

    for req in kv_requests() {
        let resp = h.handle_sector_request(&req, RequestOrigin::Remote);
        assert_eq!(
            kv_error_code(&resp),
            Some(ErrorCode::PolicyReject),
            "{req:?}"
        );
    }
    assert_eq!(
        storage.kv_get(&pid(), b"k").expect("get"),
        Some(b"local".to_vec())
    );
    assert_eq!(h.metrics.snapshot().policy_rejections, 5);
}

#[test]
fn rpc_dispatch_is_remote_and_refuses_kv() {
    let (storage, _dir) = open_storage();
    storage.kv_put(&pid(), b"k", b"local").expect("seed");
    let rpc = RpcSectorDispatch(Arc::new(handler(&storage, None)));

    for req in kv_requests() {
        assert_eq!(
            kv_error_code(&rpc.dispatch(&req)),
            Some(ErrorCode::PolicyReject),
            "{req:?}"
        );
    }
    assert_eq!(
        storage.kv_get(&pid(), b"k").expect("get"),
        Some(b"local".to_vec())
    );
}

#[test]
fn local_kv_requests_are_served() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, None);

    for req in kv_requests() {
        let resp = h.dispatch(&req);
        assert_eq!(kv_error_code(&resp), None, "{req:?}");
    }
    // Put then delete leaves the key absent.
    assert_eq!(storage.kv_get(&pid(), b"k").expect("get"), None);
}

#[test]
fn append_at_quota_is_rejected_and_other_programs_unaffected() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10));

    assert_eq!(append(&h, pid(), sid(0xAA), b"123456"), None);
    assert_eq!(append(&h, pid(), sid(0xBB), b"1234"), None);
    assert_eq!(
        append(&h, pid(), sid(0xAA), b"1"),
        Some(ErrorCode::StorageFull)
    );
    assert_eq!(append(&h, other_pid(), sid(0xAA), b"1234567890"), None);
    assert_eq!(storage.program_size_bytes(&pid()).expect("size"), 10);
    assert_eq!(h.metrics.snapshot().limit_rejections, 1);
}

#[test]
fn batch_append_at_quota_rejects_the_overflowing_entries() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10));
    let entry = |byte: u8| SectorBatchAppendEntry {
        sector_id: sid(byte),
        entry: vec![byte; 4],
        shape_proof: None,
        mode: grid_core::ChannelMode::Encrypted,
        writer: None,
    };
    let req = SectorRequest::BatchAppend(SectorBatchAppendRequest {
        program_id: pid(),
        entries: vec![entry(1), entry(2), entry(3)],
    });

    let SectorResponse::BatchAppend(resp) = h.handle_sector_request(&req, RequestOrigin::Remote)
    else {
        panic!("unexpected response");
    };
    let codes: Vec<_> = resp.results.iter().map(|r| r.error_code).collect();
    assert_eq!(codes, vec![None, None, Some(ErrorCode::StorageFull)]);
    assert_eq!(storage.program_size_bytes(&pid()).expect("size"), 8);
}

#[test]
fn gossip_append_at_quota_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10));

    assert!(matches!(
        gossip(&h, 0, b"12345678"),
        GossipAppendResult::Stored
    ));
    assert!(matches!(
        gossip(&h, 1, b"123"),
        GossipAppendResult::Rejected(GossipRejectReason::QuotaExceeded { used: 8, max: 10 })
    ));
    assert_eq!(storage.log_length(&pid(), &sid(0xAA)).expect("len"), 1);
}

#[test]
fn duplicate_gossip_does_not_consume_quota() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10));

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
    let (storage, _dir) = open_storage();
    let h = handler(&storage, Some(10));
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
    let (storage, _dir) = open_storage();
    let first = handler(&storage, Some(10));
    assert_eq!(append(&first, pid(), sid(0xAA), b"123456"), None);
    drop(first);

    let restarted = handler(&storage, Some(10));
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
