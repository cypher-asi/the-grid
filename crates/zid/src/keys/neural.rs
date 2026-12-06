//! Root secret (NeuralKey) from which all keys are derived.

use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// Minimum Shannon entropy, in bits per byte, of a 32-byte NeuralKey.
const MIN_SHANNON_BITS_PER_BYTE: f64 = 3.5;
/// Minimum number of distinct byte values.
const MIN_UNIQUE_BYTES: usize = 16;
/// Longest allowed monotonic run.
const MAX_MONOTONIC_RUN: usize = 10;

/// A 256-bit root secret from which all identity and machine keys are derived.
///
/// Generated via CSPRNG. Must be stored securely (e.g. encrypted at rest,
/// Shamir-split for recovery). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NeuralKey([u8; 32]);

impl NeuralKey {
    /// Generate a new NeuralKey from a cryptographically secure RNG.
    pub fn generate(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut key = Self([0u8; 32]);
        rng.fill_bytes(&mut key.0);
        key
    }

    /// Access the raw key material (for HKDF derivation only).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy the raw key material into a buffer that zeroizes on drop
    /// (needed by Shamir split).
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0)
    }

    /// Reconstruct a NeuralKey from raw bytes (e.g. after Shamir recovery).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Validate that the NeuralKey has sufficient entropy.
    ///
    /// Statistical checks inspired by NIST SP 800-90B: Shannon entropy
    /// (at least 3.5 bits/byte), at least 16 distinct bytes, no monotonic
    /// run longer than 10, and no repeating 2- or 4-byte pattern. These catch
    /// broken generators, not weak-but-plausible ones.
    pub fn validate_entropy(&self) -> Result<(), CryptoError> {
        let weak = |msg: String| Err(CryptoError::InsufficientEntropy(msg));
        let [first, ..] = self.0;
        if self.0.iter().all(|&b| b == first) {
            return weak(format!("repeated single byte {first:#04x}"));
        }
        let entropy = shannon_entropy(&self.0);
        if entropy < MIN_SHANNON_BITS_PER_BYTE {
            return weak(format!(
                "Shannon entropy {entropy:.2} bits/byte (minimum {MIN_SHANNON_BITS_PER_BYTE})"
            ));
        }
        let unique = count_unique_bytes(&self.0);
        if unique < MIN_UNIQUE_BYTES {
            return weak(format!(
                "only {unique} unique bytes (minimum {MIN_UNIQUE_BYTES})"
            ));
        }
        let max_run = max_run_length(&self.0);
        if max_run > MAX_MONOTONIC_RUN {
            return weak(format!(
                "suspicious sequential pattern (run length {max_run})"
            ));
        }
        if has_repeating_pattern(&self.0) {
            return weak("short repeating pattern detected".into());
        }
        Ok(())
    }
}

impl core::fmt::Debug for NeuralKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("NeuralKey").field(&"[REDACTED]").finish()
    }
}

fn byte_counts(data: &[u8; 32]) -> [u32; 256] {
    let mut freq = [0u32; 256];
    for &b in data {
        freq[usize::from(b)] += 1;
    }
    freq
}

fn shannon_entropy(data: &[u8; 32]) -> f64 {
    let len = data.len() as f64;
    byte_counts(data)
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

fn count_unique_bytes(data: &[u8; 32]) -> usize {
    byte_counts(data).iter().filter(|&&c| c > 0).count()
}

/// Longest run of consecutive steps in the same direction (up, down or flat),
/// counted in bytes.
fn max_run_length(data: &[u8; 32]) -> usize {
    let mut max_run = 1usize;
    let mut cur = 1usize;
    let mut last_dir = None;
    for pair in data.windows(2) {
        let dir = pair.first().cmp(&pair.get(1));
        if last_dir.is_none() || last_dir == Some(dir) {
            cur += 1;
        } else {
            max_run = max_run.max(cur);
            cur = 2;
        }
        last_dir = Some(dir);
    }
    max_run.max(cur)
}

fn has_repeating_pattern(data: &[u8; 32]) -> bool {
    [2usize, 4].into_iter().any(|pat_len| {
        let pattern = &data[..pat_len];
        data.chunks(pat_len).all(|chunk| chunk == pattern)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_entropy_rejects_all_zeros() {
        assert!(NeuralKey::from_bytes([0u8; 32]).validate_entropy().is_err());
    }

    #[test]
    fn validate_entropy_rejects_repeated_byte() {
        assert!(NeuralKey::from_bytes([0x42; 32])
            .validate_entropy()
            .is_err());
    }

    #[test]
    fn validate_entropy_rejects_sequential() {
        let mut buf = [0u8; 32];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert!(NeuralKey::from_bytes(buf).validate_entropy().is_err());
    }

    #[test]
    fn validate_entropy_rejects_two_byte_pattern() {
        let mut buf = [0u8; 32];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = if i % 2 == 0 { 0xAB } else { 0xCD };
        }
        assert!(NeuralKey::from_bytes(buf).validate_entropy().is_err());
    }

    #[test]
    fn validate_entropy_accepts_random() {
        let nk = NeuralKey::generate(&mut rand::thread_rng());
        assert!(nk.validate_entropy().is_ok());
    }

    #[test]
    fn to_bytes_round_trips() {
        let nk = NeuralKey::generate(&mut rand::thread_rng());
        let bytes = nk.to_bytes();
        assert_eq!(NeuralKey::from_bytes(*bytes).as_bytes(), nk.as_bytes());
    }

    #[test]
    fn debug_redacts() {
        let nk = NeuralKey::from_bytes([0x42; 32]);
        assert_eq!(format!("{nk:?}"), "NeuralKey(\"[REDACTED]\")");
    }
}
