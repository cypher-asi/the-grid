//! Shamir secret sharing: split a 32-byte secret into threshold shares.
//!
//! A share encodes as `index (1..=255) || shamir-vault share bytes`. Shares and
//! every reconstructed secret are zeroized when dropped.

use rand_core::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// Opaque Shamir share with a 1-based index. Hex-serializable for UI display.
///
/// The share data is secret material and is zeroized on drop.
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

    /// Encode this share as a hex string (index byte prepended).
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes().as_slice())
    }

    /// Encode this share as raw bytes (index byte prepended).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut raw = Zeroizing::new(Vec::with_capacity(1 + self.data.len()));
        raw.push(self.index);
        raw.extend_from_slice(&self.data);
        raw
    }

    /// Decode a share from raw bytes produced by [`to_bytes`](Self::to_bytes).
    ///
    /// Rejects an empty buffer, index 0 and an empty share body.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&index, data) = bytes
            .split_first()
            .ok_or_else(|| CryptoError::ShamirRecoveryFailed("share is empty".into()))?;
        if index == 0 {
            return Err(CryptoError::ShamirRecoveryFailed(
                "share index must be 1..=255".into(),
            ));
        }
        if data.is_empty() {
            return Err(CryptoError::ShamirRecoveryFailed(
                "share has no data".into(),
            ));
        }
        Ok(Self {
            index,
            data: data.to_vec(),
        })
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
    if total > 255 {
        return Err(CryptoError::ShamirSplitFailed(format!(
            "total ({total}) must be <= 255"
        )));
    }

    let raw_shares = shamir_vault::split(secret.as_slice(), total, threshold, rng)
        .map_err(|e| CryptoError::ShamirSplitFailed(format!("{e}")))?;

    // `total <= 255` was checked above, so every share gets an index.
    Ok((1..=u8::MAX)
        .zip(raw_shares)
        .map(|(index, data)| ShamirShare { index, data })
        .collect())
}

/// Combine threshold-or-more shares back into a 32-byte secret.
///
/// The secret and every intermediate buffer are zeroized when dropped.
pub fn combine(shares: &[ShamirShare]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if shares.is_empty() {
        return Err(CryptoError::ShamirRecoveryFailed(
            "no shares provided".into(),
        ));
    }
    let raw: Zeroizing<Vec<Vec<u8>>> =
        Zeroizing::new(shares.iter().map(|s| s.data.clone()).collect());
    let secret = Zeroizing::new(
        shamir_vault::combine(&raw)
            .map_err(|e| CryptoError::ShamirRecoveryFailed(format!("{e}")))?,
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
        let mut rng = rand::thread_rng();
        let shares = split(&secret, 5, 3, &mut rng).unwrap();
        assert_eq!(shares.len(), 5);
        let indices: Vec<u8> = shares.iter().map(ShamirShare::index).collect();
        assert_eq!(indices, vec![1, 2, 3, 4, 5]);

        assert_eq!(*combine(&shares[0..3]).unwrap(), secret);
        assert_eq!(*combine(&shares[2..5]).unwrap(), secret);
    }

    #[test]
    fn split_threshold_zero_rejected() {
        let err = split(&[0u8; 32], 5, 0, &mut rand::thread_rng()).unwrap_err();
        assert!(matches!(err, CryptoError::ShamirSplitFailed(_)));
    }

    #[test]
    fn split_threshold_exceeds_total_rejected() {
        let err = split(&[0u8; 32], 3, 5, &mut rand::thread_rng()).unwrap_err();
        assert!(matches!(err, CryptoError::ShamirSplitFailed(_)));
    }

    #[test]
    fn split_total_exceeds_255_rejected() {
        let err = split(&[0u8; 32], 256, 3, &mut rand::thread_rng()).unwrap_err();
        assert!(matches!(err, CryptoError::ShamirSplitFailed(_)));
    }

    #[test]
    fn combine_empty_shares_rejected() {
        let err = combine(&[]).unwrap_err();
        assert!(matches!(err, CryptoError::ShamirRecoveryFailed(_)));
    }

    #[test]
    fn share_hex_and_bytes_round_trip() {
        let shares = split(&[0xFFu8; 32], 3, 2, &mut rand::thread_rng()).unwrap();
        for share in &shares {
            let from_hex = ShamirShare::from_hex(&share.to_hex()).unwrap();
            let from_bytes = ShamirShare::from_bytes(&share.to_bytes()).unwrap();
            assert_eq!(from_hex.to_bytes(), share.to_bytes());
            assert_eq!(from_bytes.to_bytes(), share.to_bytes());
        }
    }

    #[test]
    fn malformed_shares_rejected() {
        for bad in ["", "zzzz", "00aabb", "01"] {
            let err = ShamirShare::from_hex(bad).unwrap_err();
            assert!(matches!(err, CryptoError::ShamirRecoveryFailed(_)), "{bad}");
        }
    }
}
