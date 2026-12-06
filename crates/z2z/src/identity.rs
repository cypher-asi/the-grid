//! Node identities: ML-DSA-87 keys and their SHA3-256 fingerprints.

use std::fmt;
use std::str::FromStr;

use ml_dsa::{KeyInit, MlDsa87};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;

/// Encoded ML-DSA-87 verifying key length (FIPS 204).
pub const VERIFYING_KEY_LEN: usize = 2_592;
/// Raw ML-DSA-87 signature length (FIPS 204).
pub const SIGNATURE_LEN: usize = 4_627;

/// Domain separation label shared with `zid::Fingerprint`.
const FINGERPRINT_LABEL: &[u8] = b"zid:fingerprint:v2";
/// zid's algorithm id for ML-DSA-87.
const ML_DSA_87_ID: u8 = 1;

/// A node id: `SHA3-256("zid:fingerprint:v2" || 0x01 || vk)`.
///
/// Equal to the `zid::Fingerprint` of the same ML-DSA-87 key. Equality is
/// constant time.
#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
pub struct NodeId([u8; 32]);

impl ConstantTimeEq for NodeId {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for NodeId {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

// Hashes exactly the bytes `PartialEq` compares.
impl std::hash::Hash for NodeId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl NodeId {
    /// Fingerprint an encoded ML-DSA-87 verifying key. Does not check the
    /// encoding; use [`verify`] or [`decode_verifying_key`] for that.
    pub fn from_verifying_key(vk: &[u8]) -> Self {
        let mut h = Sha3_256::new();
        h.update(FINGERPRINT_LABEL);
        h.update([ML_DSA_87_ID]);
        h.update(vk);
        Self(h.finalize().into())
    }

    /// Wrap raw node id bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

impl FromStr for NodeId {
    type Err = Error;

    /// Parse exactly 64 lowercase hex characters (the display form).
    fn from_str(s: &str) -> Result<Self, Error> {
        if s.len() != 64 {
            return Err(Error::InvalidNodeId("expected 64 hex characters"));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::InvalidNodeId("expected lowercase hex"));
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).map_err(|_| Error::InvalidNodeId("bad hex"))?;
        Ok(Self(out))
    }
}

/// Something that holds an ML-DSA-87 signing key.
pub trait Signer: Send + Sync {
    /// The encoded ML-DSA-87 verifying key (2592 bytes).
    fn verifying_key(&self) -> Vec<u8>;
    /// A raw ML-DSA-87 signature (4627 bytes, empty context) over `msg`.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error>;
}

/// An in-memory ML-DSA-87 signer for tests and tools. The key is zeroized on
/// drop.
pub struct LocalSigner {
    key: ml_dsa::SigningKey<MlDsa87>,
}

impl LocalSigner {
    /// Build the key deterministically from a 32-byte ML-DSA seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut xi = ml_dsa::B32::from(*seed);
        let key = ml_dsa::SigningKey::<MlDsa87>::new(&xi);
        xi.zeroize();
        Self { key }
    }

    /// Generate a fresh key from OS randomness.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| Error::Randomness(e.to_string()))?;
        Ok(Self::from_seed(&seed))
    }

    /// The node id of this key.
    pub fn node_id(&self) -> NodeId {
        NodeId::from_verifying_key(&self.verifying_key())
    }

    #[cfg(test)]
    pub(crate) fn expanded(&self) -> &ml_dsa::ExpandedSigningKey<MlDsa87> {
        self.key.expanded_key()
    }
}

impl Signer for LocalSigner {
    fn verifying_key(&self) -> Vec<u8> {
        let vk: &ml_dsa::VerifyingKey<MlDsa87> = self.key.as_ref();
        vk.encode().to_vec()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rng = getrandom::SysRng;
        let sig = self
            .key
            .expanded_key()
            .sign_randomized(msg, &[], &mut rng)
            .map_err(|e| Error::Signing(e.to_string()))?;
        Ok(sig.encode().to_vec())
    }
}

impl fmt::Debug for LocalSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSigner")
            .field("node_id", &self.node_id())
            .finish_non_exhaustive()
    }
}

/// Decode an ML-DSA-87 verifying key strictly: exact length and canonical
/// encoding.
pub fn decode_verifying_key(vk: &[u8]) -> Result<ml_dsa::VerifyingKey<MlDsa87>, Error> {
    let enc =
        ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(vk).map_err(|_| Error::BadLength {
            what: "ML-DSA-87 verifying key",
            expected: VERIFYING_KEY_LEN,
            got: vk.len(),
        })?;
    let key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
    if key.encode().as_slice() != vk {
        return Err(Error::InvalidKey("non-canonical ML-DSA-87 verifying key"));
    }
    Ok(key)
}

/// Verify a raw ML-DSA-87 signature (empty context) and return the signer's
/// node id. Key and signature are decoded strictly.
pub fn verify(vk: &[u8], msg: &[u8], sig: &[u8]) -> Result<NodeId, Error> {
    let key = decode_verifying_key(vk)?;
    if sig.len() != SIGNATURE_LEN {
        return Err(Error::BadLength {
            what: "ML-DSA-87 signature",
            expected: SIGNATURE_LEN,
            got: sig.len(),
        });
    }
    let sig = ml_dsa::Signature::<MlDsa87>::try_from(sig)
        .map_err(|_| Error::BadSignature("malformed ML-DSA-87 signature"))?;
    if !key.verify_with_context(msg, &[], &sig) {
        return Err(Error::BadSignature("ML-DSA-87 verification failed"));
    }
    Ok(NodeId::from_verifying_key(vk))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_round_trip() {
        let s = LocalSigner::from_seed(&[7u8; 32]);
        let vk = s.verifying_key();
        assert_eq!(vk.len(), VERIFYING_KEY_LEN);
        let sig = s.sign(b"hello").unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert_eq!(verify(&vk, b"hello", &sig).unwrap(), s.node_id());
        assert!(matches!(
            verify(&vk, b"hellO", &sig),
            Err(Error::BadSignature(_))
        ));
    }

    #[test]
    fn verify_is_strict() {
        let s = LocalSigner::from_seed(&[7u8; 32]);
        let vk = s.verifying_key();
        let sig = s.sign(b"m").unwrap();
        assert!(verify(&vk[..VERIFYING_KEY_LEN - 1], b"m", &sig).is_err());
        assert!(verify(&vk, b"m", &sig[..SIGNATURE_LEN - 1]).is_err());
        let mut long = sig.clone();
        long.push(0);
        assert!(verify(&vk, b"m", &long).is_err());
        let mut flipped = sig;
        flipped[100] ^= 1;
        assert!(verify(&vk, b"m", &flipped).is_err());
    }

    #[test]
    fn node_id_hex_round_trip_and_strictness() {
        let id = LocalSigner::from_seed(&[1u8; 32]).node_id();
        let s = id.to_string();
        assert_eq!(s.len(), 64);
        assert_eq!(s.parse::<NodeId>().unwrap(), id);
        assert!(s.to_uppercase().parse::<NodeId>().is_err());
        assert!(s[..63].parse::<NodeId>().is_err());
        assert!(format!("{s}0").parse::<NodeId>().is_err());
        assert!(format!("g{}", &s[1..]).parse::<NodeId>().is_err());
        assert!(format!("{id:?}").contains(&s));
    }

    #[test]
    fn debug_hides_secret() {
        let dbg = format!("{:?}", LocalSigner::from_seed(&[1u8; 32]));
        assert!(dbg.starts_with("LocalSigner"));
    }
}
