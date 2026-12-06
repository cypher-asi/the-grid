//! Service KV operations.
//!
//! The KV store holds private state of in-process services (for example
//! Zephyr consensus state). It is never served to the network or to RPC:
//! a KV request from a [`RequestOrigin::Remote`] caller is refused with
//! [`ErrorCode::PolicyReject`] before storage is touched.

use grid_core::{
    ErrorCode, KvContainsRequest, KvContainsResponse, KvDeleteRequest, KvDeleteResponse, KvEntry,
    KvGetRequest, KvGetResponse, KvPrefixScanRequest, KvPrefixScanResponse, KvPutRequest,
    KvPutResponse,
};
use grid_storage::SectorStore;
use tracing::{debug, warn};

use super::{storage_err_to_code, RequestOrigin, SectorRequestHandler};

impl<S: SectorStore> SectorRequestHandler<S> {
    /// Refuse KV access to anything outside this process.
    fn check_kv_origin(&self, origin: RequestOrigin) -> Result<(), ErrorCode> {
        match origin {
            RequestOrigin::Local => Ok(()),
            RequestOrigin::Remote => {
                self.metrics.inc_policy_rejection();
                debug!("refused KV request from a remote origin");
                Err(ErrorCode::PolicyReject)
            }
        }
    }

    pub(super) fn handle_kv_get(&self, req: &KvGetRequest, origin: RequestOrigin) -> KvGetResponse {
        let result = self.check_kv_origin(origin).and_then(|()| {
            self.storage
                .kv_get(&req.program_id, &req.key)
                .map_err(|e| kv_failure("kv_get", &e))
        });
        match result {
            Ok(value) => KvGetResponse {
                value,
                error_code: None,
            },
            Err(code) => KvGetResponse {
                value: None,
                error_code: Some(code),
            },
        }
    }

    pub(super) fn handle_kv_put(&self, req: &KvPutRequest, origin: RequestOrigin) -> KvPutResponse {
        let result = self.check_kv_origin(origin).and_then(|()| {
            self.storage
                .kv_put(&req.program_id, &req.key, &req.value)
                .map_err(|e| kv_failure("kv_put", &e))
        });
        KvPutResponse {
            ok: result.is_ok(),
            error_code: result.err(),
        }
    }

    pub(super) fn handle_kv_delete(
        &self,
        req: &KvDeleteRequest,
        origin: RequestOrigin,
    ) -> KvDeleteResponse {
        let result = self.check_kv_origin(origin).and_then(|()| {
            self.storage
                .kv_delete(&req.program_id, &req.key)
                .map_err(|e| kv_failure("kv_delete", &e))
        });
        KvDeleteResponse {
            ok: result.is_ok(),
            error_code: result.err(),
        }
    }

    pub(super) fn handle_kv_contains(
        &self,
        req: &KvContainsRequest,
        origin: RequestOrigin,
    ) -> KvContainsResponse {
        let result = self.check_kv_origin(origin).and_then(|()| {
            self.storage
                .kv_contains(&req.program_id, &req.key)
                .map_err(|e| kv_failure("kv_contains", &e))
        });
        match result {
            Ok(exists) => KvContainsResponse {
                exists,
                error_code: None,
            },
            Err(code) => KvContainsResponse {
                exists: false,
                error_code: Some(code),
            },
        }
    }

    pub(super) fn handle_kv_prefix_scan(
        &self,
        req: &KvPrefixScanRequest,
        origin: RequestOrigin,
    ) -> KvPrefixScanResponse {
        let result = self.check_kv_origin(origin).and_then(|()| {
            self.storage
                .kv_prefix_scan(&req.program_id, &req.prefix, req.max_entries)
                .map_err(|e| kv_failure("kv_prefix_scan", &e))
        });
        match result {
            Ok(pairs) => KvPrefixScanResponse {
                entries: pairs
                    .into_iter()
                    .map(|(key, value)| KvEntry { key, value })
                    .collect(),
                error_code: None,
            },
            Err(code) => KvPrefixScanResponse {
                entries: Vec::new(),
                error_code: Some(code),
            },
        }
    }
}

fn kv_failure(op: &str, e: &grid_storage::StorageError) -> ErrorCode {
    warn!(error = %e, op, "service KV operation failed");
    storage_err_to_code(e)
}
