//! Soundness of a configuration, from Plonky3's own calculator
//! (`p3_uni_stark::StarkSecurityParams`, backed by `p3-security`).

use p3_air::AirLayout;
use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_uni_stark::{
    ConjecturedSecurity, GrindingSites, OpeningShape, ProvenSecurity, StarkSecurityParams,
};

use crate::StarkError;
use crate::air::ShapeAir;
use crate::config::{Challenge, EXT_DEGREE, FriSettings, log_height};
use crate::params::{Bucket, Val};

/// Collision resistance of Keccak-256 Merkle commitments, in bits.
pub const COLLISION_BITS: usize = 128;
/// The target security level.
pub const TARGET_BITS: usize = 128;
/// log2 of the KoalaBear modulus.
const LOG2_P: f64 = 30.988_684;

/// Security levels of one configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityLevel {
    /// Conjectured ("random words", eprint 2025/2010).
    pub conjectured: usize,
    /// Proven (best of unique- and list-decoding regimes).
    pub proven: usize,
}

/// Bits of the challenge field, rounded down.
fn modulus_bits() -> usize {
    (EXT_DEGREE as f64 * LOG2_P).floor() as usize
}

/// Security parameters of `air` under `fri`.
pub fn security_params(
    air: &ShapeAir,
    fri: &FriSettings,
) -> Result<StarkSecurityParams, StarkError> {
    let domain = TwoAdicMultiplicativeCoset::new(Val::ONE, air.log_height())
        .ok_or_else(|| StarkError::Config("trace domain exceeds two-adicity".into()))?;
    let fri_params = fri.fri_parameters(());
    let grinding = GrindingSites {
        out_of_domain: fri.ood_pow_bits,
        ..fri_params.grinding_sites()
    };
    Ok(StarkSecurityParams::from_air::<Val, Challenge, _>(
        fri_params.security_regime(),
        air,
        AirLayout::from_air::<Val>(air),
        domain,
        modulus_bits(),
        COLLISION_BITS,
        2,
        OpeningShape::hiding(EXT_DEGREE),
        grinding,
    ))
}

/// Levels for parameters at the committed (zk-padded) trace size.
pub fn level(params: &StarkSecurityParams, log_height: usize) -> SecurityLevel {
    let degree_bits = log_height + 1;
    SecurityLevel {
        conjectured: ConjecturedSecurity::compute_from_params(params, degree_bits).security_bits,
        proven: ProvenSecurity::compute_from_proof(degree_bits, params).security_bits(),
    }
}

/// The security of `bucket` under `fri`.
pub fn security_of(bucket: Bucket, fri: &FriSettings) -> Result<SecurityLevel, StarkError> {
    let lh = log_height(bucket, fri);
    let air = ShapeAir::new(bucket, lh)?;
    Ok(level(&security_params(&air, fri)?, lh))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_settings_reach_128_proven_bits() {
        for bucket in Bucket::ALL {
            let level = security_of(bucket, &FriSettings::PRODUCTION).expect("computes");
            assert!(level.proven >= TARGET_BITS, "{bucket:?}: {level:?}");
            assert!(level.conjectured >= level.proven, "{bucket:?}: {level:?}");
        }
    }
}
