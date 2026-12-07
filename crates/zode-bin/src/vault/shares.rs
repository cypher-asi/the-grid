//! Shamir shares are used only to export a backup of the root key and to
//! recover it; they are never written to the vault.

use zid::{shamir_combine, shamir_split, CryptoError, NeuralKey, ShamirShare};

/// Shares required to recover the root key.
pub(crate) const SHARE_THRESHOLD: usize = 3;
/// Shares produced by an export.
pub(crate) const SHARE_COUNT: usize = 5;

/// Split the root key into a fresh set of shares for backup.
///
/// Every call uses new random coefficients, so shares from different
/// exports cannot be mixed during recovery.
pub(crate) fn export_shares(root_key: &NeuralKey) -> Result<Vec<ShamirShare>, CryptoError> {
    shamir_split(root_key.as_bytes(), SHARE_COUNT, SHARE_THRESHOLD)
}

/// Combine shares back into the root key.
pub(crate) fn recover_root_key(shares: &[ShamirShare]) -> Result<NeuralKey, CryptoError> {
    if shares.len() < SHARE_THRESHOLD {
        return Err(CryptoError::InvalidEncoding(
            "need at least three Grid shares",
        ));
    }
    let secret = shamir_combine(shares)?;
    Ok(NeuralKey::from_bytes(&secret))
}
