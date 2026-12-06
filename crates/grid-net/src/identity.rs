//! The node's ML-DSA-87 identity.

use std::fmt;

use z2z::{LocalSigner, Signer};
use zeroize::Zeroizing;

use crate::{NetworkError, ZodeId};

/// The node's ML-DSA-87 signing key, kept with the 32-byte seed it was
/// derived from so the caller can persist it (for example in a vault).
///
/// The seed is zeroized on drop; the expanded key is zeroized by
/// [`z2z::LocalSigner`].
pub struct NodeKey {
    signer: LocalSigner,
    seed: Zeroizing<[u8; 32]>,
}

impl NodeKey {
    /// Generate a fresh key from OS randomness.
    pub fn generate() -> Result<Self, NetworkError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| NetworkError::Identity(e.to_string()))?;
        Ok(Self::from_seed(&seed))
    }

    /// Rebuild the key deterministically from a persisted 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signer: LocalSigner::from_seed(seed),
            seed: Zeroizing::new(*seed),
        }
    }

    /// The 32-byte seed, for persistence. Treat it as the private key.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The Zode id: the fingerprint of the verifying key.
    pub fn node_id(&self) -> ZodeId {
        self.signer.node_id()
    }

    /// The encoded ML-DSA-87 verifying key (2592 bytes).
    pub fn verifying_key(&self) -> Vec<u8> {
        self.signer.verifying_key()
    }

    /// A raw ML-DSA-87 signature (empty context) over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, NetworkError> {
        self.signer
            .sign(msg)
            .map_err(|e| NetworkError::Identity(e.to_string()))
    }
}

impl Signer for NodeKey {
    fn verifying_key(&self) -> Vec<u8> {
        self.signer.verifying_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, z2z::Error> {
        self.signer.sign(msg)
    }
}

impl Clone for NodeKey {
    fn clone(&self) -> Self {
        Self::from_seed(&self.seed)
    }
}

impl fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeKey")
            .field("node_id", &self.node_id())
            .finish_non_exhaustive()
    }
}
