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
    let secret = root_key.to_bytes();
    shamir_split(
        &secret,
        SHARE_COUNT,
        SHARE_THRESHOLD,
        &mut rand::thread_rng(),
    )
}

/// Combine shares back into the root key.
pub(crate) fn recover_root_key(shares: &[ShamirShare]) -> Result<NeuralKey, CryptoError> {
    let secret = shamir_combine(shares)?;
    Ok(NeuralKey::from_bytes(*secret))
}
