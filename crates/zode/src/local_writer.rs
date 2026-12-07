//! Writer signatures made with the node's own ML-DSA-87 key.
//!
//! In-process services append through [`LocalSectorDispatch`], which signs
//! every append that arrives without a writer using the node key, so local
//! appends carry a writer signature like remote ones.
//!
//! The sector handler still lets a [`RequestOrigin::Local`] append omit
//! the writer. That exception stays for tests (which drive the handler
//! directly) and for programs with [`WritePolicy::OwnerOnly`], where the
//! owner, not the node, must be the writer; it is not used by node-key
//! appends.

use std::sync::Arc;

use grid_core::{ChannelMode, ProgramId, SectorId, SectorRequest, SectorResponse, WriterSignature};
use grid_crypto::AppendSigner;
use grid_net::NodeKey;
use grid_storage::SectorStore;
use tracing::warn;
use zid::{IdentitySigningKey, Signature, SigningRole};

use crate::config::WritePolicy;
use crate::sector_handler::{RequestOrigin, SectorRequestHandler};

/// Context-signs Grid appends without changing the node's network signer.
pub(crate) struct NodeAppendSigner(IdentitySigningKey);

impl NodeAppendSigner {
    pub(crate) fn new(key: &NodeKey) -> Self {
        Self(IdentitySigningKey::from_seed(key.seed()))
    }
}

impl AppendSigner for NodeAppendSigner {
    fn writer_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes()
    }

    fn sign(&self, msg: &[u8]) -> Result<Signature, zid::CryptoError> {
        self.0
            .sign(&grid_crypto::append_context(SigningRole::Identity)?, msg)
    }
}

/// The dispatcher handed to in-process services: requests are
/// [`RequestOrigin::Local`], and appends without a writer are signed with
/// the node key.
pub(crate) struct LocalSectorDispatch<S> {
    handler: Arc<SectorRequestHandler<S>>,
    signer: NodeAppendSigner,
}

impl<S: SectorStore> LocalSectorDispatch<S> {
    pub(crate) fn new(handler: Arc<SectorRequestHandler<S>>, key: NodeKey) -> Self {
        Self {
            handler,
            signer: NodeAppendSigner::new(&key),
        }
    }

    fn sign(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        mode: ChannelMode,
        entry: &[u8],
    ) -> Option<WriterSignature> {
        if self.handler.write_policy(program_id) == WritePolicy::OwnerOnly {
            return None;
        }
        match grid_crypto::sign_append(&self.signer, program_id, sector_id, mode, entry) {
            Ok(writer) => Some(writer),
            Err(e) => {
                warn!(error = %e, "failed to sign local append with the node key");
                None
            }
        }
    }

    /// A copy of `req` with node-key writers on unsigned appends, or `None`
    /// when nothing needs signing.
    fn with_writers(&self, req: &SectorRequest) -> Option<SectorRequest> {
        match req {
            SectorRequest::Append(r) if r.writer.is_none() => {
                let mut r = r.clone();
                r.writer = self.sign(&r.program_id, &r.sector_id, r.mode, &r.entry);
                Some(SectorRequest::Append(r))
            }
            SectorRequest::BatchAppend(b) if b.entries.iter().any(|e| e.writer.is_none()) => {
                let mut b = b.clone();
                for entry in b.entries.iter_mut().filter(|e| e.writer.is_none()) {
                    entry.writer =
                        self.sign(&b.program_id, &entry.sector_id, entry.mode, &entry.entry);
                }
                Some(SectorRequest::BatchAppend(b))
            }
            _ => None,
        }
    }
}

impl<S: SectorStore + Send + Sync + 'static> grid_rpc::SectorDispatch for LocalSectorDispatch<S> {
    fn dispatch(&self, req: &SectorRequest) -> SectorResponse {
        match self.with_writers(req) {
            Some(signed) => self
                .handler
                .handle_sector_request(&signed, RequestOrigin::Local),
            None => self
                .handler
                .handle_sector_request(req, RequestOrigin::Local),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_append_uses_identity_fingerprint_and_preserves_network_id() {
        let key = NodeKey::from_seed(&[5; 32]);
        let pid = ProgramId::from([1; 32]);
        let sid = SectorId::from_bytes(vec![2; 32]);
        let writer = grid_crypto::sign_append(
            &NodeAppendSigner::new(&key),
            &pid,
            &sid,
            ChannelMode::Public,
            b"entry",
        )
        .expect("sign");
        let verified =
            grid_crypto::verify_append_writer(&writer, &pid, &sid, ChannelMode::Public, b"entry")
                .expect("verify");
        assert_eq!(
            verified.fingerprint(),
            IdentitySigningKey::from_seed(key.seed()).fingerprint()
        );
        assert_eq!(
            verified.historical_fingerprint().as_bytes(),
            key.node_id().as_bytes()
        );
    }
}
