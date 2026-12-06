//! Shared fixtures.

use grid_proof_stark::air::ShapeAir;
use grid_proof_stark::cipher::{Key, Nonce, SectorIds};
use grid_proof_stark::params::Bucket;
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;

/// Smallest power-of-two height that fits the bucket.
pub fn min_log_height(bucket: Bucket) -> usize {
    bucket.used_rows().next_power_of_two().trailing_zeros() as usize
}

pub fn air(bucket: Bucket) -> ShapeAir {
    ShapeAir::new(bucket, min_log_height(bucket)).expect("height fits")
}

pub fn ids() -> SectorIds {
    SectorIds::from_bytes(&[0xA1; 32], &[0x5E; 32])
}

pub fn secrets(seed: u64) -> (Key, Nonce) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    (Key::random(&mut rng), Nonce::random(&mut rng))
}

pub fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}
