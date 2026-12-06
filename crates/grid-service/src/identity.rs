use std::sync::Arc;

use crate::ServiceError;

/// Signs bytes with the node's ML-DSA-87 key and returns the raw signature.
pub type SigningFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, ServiceError> + Send + Sync>;

/// Read-only view of the Zode's node identity.
///
/// Provides the node's Zode id, its ML-DSA-87 verifying key and signing
/// capability so that services can identify themselves and sign data
/// without managing their own key material.
pub struct NodeIdentity {
    zode_id: String,
    node_id: [u8; 32],
    public_key: Vec<u8>,
    signing_fn: SigningFn,
}

impl NodeIdentity {
    /// Build an identity view.
    ///
    /// `node_id` is the 32-byte fingerprint of `public_key` (the encoded
    /// ML-DSA-87 verifying key, 2592 bytes).
    pub fn new(
        zode_id: String,
        node_id: [u8; 32],
        public_key: Vec<u8>,
        signing_fn: SigningFn,
    ) -> Self {
        Self {
            zode_id,
            node_id,
            public_key,
            signing_fn,
        }
    }

    /// The node's formatted ZodeId (`Zx` followed by 64 hex digits).
    pub fn zode_id(&self) -> &str {
        &self.zode_id
    }

    /// The node's 32-byte id: the fingerprint of its verifying key.
    pub fn node_id(&self) -> &[u8; 32] {
        &self.node_id
    }

    /// The encoded ML-DSA-87 verifying key (2592 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign arbitrary data with the node's ML-DSA-87 key (raw signature,
    /// empty context). Callers domain-separate `data` themselves.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, ServiceError> {
        (self.signing_fn)(data)
    }
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("zode_id", &self.zode_id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_exposes_zode_id_and_public_key() {
        let identity = NodeIdentity::new(
            "ZxTestPeer".into(),
            [7; 32],
            vec![1, 2, 3],
            Arc::new(|data: &[u8]| Ok(data.to_vec())),
        );

        assert_eq!(identity.zode_id(), "ZxTestPeer");
        assert_eq!(identity.node_id(), &[7; 32]);
        assert_eq!(identity.public_key(), &[1, 2, 3]);
    }

    #[test]
    fn sign_delegates_to_signing_fn() {
        let identity = NodeIdentity::new(
            "ZxTestPeer".into(),
            [0; 32],
            vec![],
            Arc::new(|data: &[u8]| {
                let mut sig = data.to_vec();
                sig.push(0xFF);
                Ok(sig)
            }),
        );

        let sig = identity.sign(b"hello").expect("sign");
        assert_eq!(sig, b"hello\xFF");
    }

    #[test]
    fn sign_propagates_errors() {
        let identity = NodeIdentity::new(
            "ZxTestPeer".into(),
            [0; 32],
            vec![],
            Arc::new(|_: &[u8]| Err(ServiceError::Other("no key".into()))),
        );
        assert!(identity.sign(b"hello").is_err());
    }
}
