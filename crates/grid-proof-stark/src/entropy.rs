//! OS-seeded randomness for keys, nonces, salts and masks.

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use rand::rngs::SysRng;

use crate::StarkError;

/// Generator behind every key, nonce, salt and mask.
pub type SecretRng = ChaCha20Rng;

/// A ChaCha20 generator seeded from the operating system.
///
/// The hiding commitments and the trace masks are only as unpredictable as
/// this seed; never replace it with `seed_from_u64` outside tests.
pub fn os_rng() -> Result<SecretRng, StarkError> {
    SecretRng::try_from_rng(&mut SysRng).map_err(|e| StarkError::Randomness(e.to_string()))
}
