//! Shamir secret sharing: split a 32-byte secret into threshold shares.

use rand_core::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// Opaque Shamir share with a 1-based index. Hex-serializable for UI display.
/// The share data is zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ShamirShare {
    index: u8,
    data: Vec<u8>,
}

impl ShamirShare {
    /// The 1-based share index.
    pub fn index(&self) -> u8 {
        self.index
    }

    /// Encode this share as raw bytes (index byte prepended).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut raw = Zeroizing::new(Vec::with_capacity(1 + self.data.len()));
        raw.push(self.index);
        raw.extend_from_slice(&self.data);
        raw
    }

    /// Encode this share as a hex string (index byte prepended).
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes().as_slice())
    }

    /// Decode a share from raw bytes produced by [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.split_first() {
            Some((&index, data)) if index != 0 && !data.is_empty() => Ok(Self {
                index,
                data: data.to_vec(),
            }),
            _ => Err(CryptoError::ShamirRecoveryFailed(
                "share must be a non-zero index byte followed by data".into(),
            )),
        }
    }

    /// Decode a share from a hex string produced by [`to_hex`](Self::to_hex).
    pub fn from_hex(h: &str) -> Result<Self, CryptoError> {
        let raw = Zeroizing::new(
            hex::decode(h)
                .map_err(|e| CryptoError::ShamirRecoveryFailed(format!("hex decode: {e}")))?,
        );
        Self::from_bytes(&raw)
    }
}

impl core::fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShamirShare")
            .field("index", &self.index)
            .field("len", &self.data.len())
            .finish()
    }
}

/// Split a 32-byte secret into `total` shares with `threshold` required for reconstruction.
pub fn split(
    secret: &[u8; 32],
    total: usize,
    threshold: usize,
    rng: &mut dyn RngCore,
) -> Result<Vec<ShamirShare>, CryptoError> {
    if threshold == 0 {
        return Err(CryptoError::ShamirSplitFailed(
            "threshold must be > 0".into(),
        ));
    }
    if threshold > total {
        return Err(CryptoError::ShamirSplitFailed(format!(
            "threshold ({threshold}) must be <= total ({total})"
        )));
    }
    let raw_shares = shamir_vault::split(secret.as_slice(), total, threshold, rng)
        .map_err(|e| CryptoError::ShamirSplitFailed(format!("{e}")))?;
    raw_shares
        .into_iter()
        .enumerate()
        .map(|(i, data)| {
            let index = u8::try_from(i + 1).map_err(|_| {
                CryptoError::ShamirSplitFailed(format!("total ({total}) must be <= 255"))
            })?;
            Ok(ShamirShare { index, data })
        })
        .collect()
}

/// Combine threshold-or-more shares back into a 32-byte secret.
pub fn combine(shares: &[ShamirShare]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if shares.is_empty() {
        return Err(CryptoError::ShamirRecoveryFailed(
            "no shares provided".into(),
        ));
    }
    let raw: Vec<Zeroizing<Vec<u8>>> = shares
        .iter()
        .map(|s| Zeroizing::new(s.data.clone()))
        .collect();
    let raw_refs: Vec<Vec<u8>> = raw.iter().map(|d| d.to_vec()).collect();
    let result = shamir_vault::combine(&raw_refs);
    for mut d in raw_refs {
        d.zeroize();
    }
    let secret = Zeroizing::new(
        result.map_err(|e| CryptoError::ShamirRecoveryFailed(format!("{e}")))?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    if secret.len() != out.len() {
        return Err(CryptoError::ShamirRecoveryFailed(format!(
            "expected 32 bytes, got {}",
            secret.len()
        )));
    }
    out.copy_from_slice(&secret);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_combine_round_trip() {
        let secret = [0x42u8; 32];
        let shares = split(&secret, 5, 3, &mut rand::thread_rng()).unwrap();
        assert_eq!(shares.len(), 5);
        assert_eq!(*combine(&shares[0..3]).unwrap(), secret);
        assert_eq!(*combine(&shares[2..5]).unwrap(), secret);
    }

    #[test]
    fn split_rejects_bad_parameters() {
        let secret = [0u8; 32];
        let mut rng = rand::thread_rng();
        assert!(split(&secret, 5, 0, &mut rng).is_err());
        assert!(split(&secret, 3, 5, &mut rng).is_err());
        assert!(split(&secret, 256, 3, &mut rng).is_err());
    }

    #[test]
    fn combine_empty_shares_rejected() {
        assert!(matches!(
            combine(&[]),
            Err(CryptoError::ShamirRecoveryFailed(_))
        ));
    }

    #[test]
    fn share_hex_round_trip() {
        let shares = split(&[0xFFu8; 32], 3, 2, &mut rand::thread_rng()).unwrap();
        for share in &shares {
            let recovered = ShamirShare::from_hex(&share.to_hex()).unwrap();
            assert_eq!(recovered.index(), share.index());
            assert_eq!(*recovered.to_bytes(), *share.to_bytes());
        }
    }

    #[test]
    fn from_hex_rejects_bad_input() {
        assert!(ShamirShare::from_hex("").is_err());
        assert!(ShamirShare::from_hex("zzzz").is_err());
        assert!(ShamirShare::from_hex("01").is_err());
        assert!(ShamirShare::from_hex("00ff").is_err());
    }
}
