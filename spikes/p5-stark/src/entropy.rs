//! OS-seeded randomness for keys, nonces, salts and masks.

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use rand::rngs::SysRng;

use crate::SpikeError;

/// Generator used everywhere the spike needs secret randomness.
pub type SecretRng = ChaCha20Rng;

/// A ChaCha20 generator seeded from the operating system.
///
/// The hiding commitments and the trace masks are only as unpredictable as
/// this seed; never replace it with `seed_from_u64` outside tests.
pub fn os_rng() -> Result<SecretRng, SpikeError> {
    SecretRng::try_from_rng(&mut SysRng).map_err(|e| SpikeError::Randomness(e.to_string()))
}
