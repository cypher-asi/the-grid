//! The service KV store is only for in-process callers.

use grid_core::{
    KvContainsRequest, KvDeleteRequest, KvGetRequest, KvPrefixScanRequest, KvPutRequest,
};
use grid_rpc::SectorDispatch;

use super::*;
use crate::sector_handler::RpcSectorDispatch;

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
fn rpc_dispatch_requires_a_writer_on_appends() {
    let (storage, _dir) = open_storage();
    let rpc = RpcSectorDispatch(Arc::new(handler(&storage, None)));
    let append = Append::unsigned(pid(), sid(0xAA), ChannelMode::Encrypted, b"entry");
    let req = SectorRequest::Append(SectorAppendRequest {
        program_id: append.program_id,
        sector_id: append.sector_id.clone(),
        entry: append.entry.clone(),
        shape_proof: None,
        mode: append.mode,
        writer: None,
    });

    let SectorResponse::Append(resp) = rpc.dispatch(&req) else {
        panic!("unexpected response");
    };
    assert_eq!(resp.error_code, Some(ErrorCode::WriterUnauthorized));
    assert_eq!(log_length(&rpc.0, &pid(), &sid(0xAA)), 0);
}
