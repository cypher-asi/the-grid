//! Soundness of a configuration, from Plonky3's own calculator
//! (`p3_uni_stark::StarkSecurityParams`, backed by `p3-security`).

use std::collections::HashMap;

use p3_air::AirLayout;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, ExtensionField, PrimeCharacteristicRing, TwoAdicField};
use p3_uni_stark::{
    ConjecturedSecurity, GrindingSites, OpeningShape, ProvenSecurity, StarkSecurityParams,
};

use crate::SpikeError;
use crate::air::ShapeAir;
use crate::config::{FriSettings, log_height};
use crate::params::{Bucket, Val};

/// Collision resistance of Keccak-256 Merkle commitments, in bits.
pub const COLLISION_BITS: usize = 128;
/// The target security level.
pub const TARGET_BITS: usize = 128;
/// Upper bound of the query search.
pub const MAX_QUERIES: usize = 600;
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

/// Which bound a parameter search targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Regime {
    Conjectured,
    Proven,
}

impl SecurityLevel {
    /// The level under `regime`.
    pub const fn bits(&self, regime: Regime) -> usize {
        match regime {
            Regime::Conjectured => self.conjectured,
            Regime::Proven => self.proven,
        }
    }
}

/// Bits of a degree-`d` extension of KoalaBear, rounded down.
pub fn modulus_bits(ext_degree: usize) -> usize {
    (ext_degree as f64 * LOG2_P).floor() as usize
}

/// Security parameters of `air` under `fri` with challenge field `EF`.
pub fn security_params<EF>(
    air: &ShapeAir,
    fri: &FriSettings,
) -> Result<StarkSecurityParams, SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    let degree = <EF as BasedVectorSpace<Val>>::DIMENSION;
    let domain = TwoAdicMultiplicativeCoset::new(Val::ONE, air.log_height())
        .ok_or_else(|| SpikeError::Config("trace domain exceeds two-adicity".into()))?;
    let fri_params = fri.fri_parameters(());
    let grinding = GrindingSites {
        out_of_domain: fri.ood_pow_bits,
        ..fri_params.grinding_sites()
    };
    Ok(StarkSecurityParams::from_air::<Val, EF, _>(
        fri_params.security_regime(),
        air,
        AirLayout::from_air::<Val>(air),
        domain,
        modulus_bits(degree),
        COLLISION_BITS,
        2,
        OpeningShape::hiding(degree),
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

/// The security of a concrete configuration.
pub fn security_of<EF>(bucket: Bucket, fri: &FriSettings) -> Result<SecurityLevel, SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    let degree = <EF as BasedVectorSpace<Val>>::DIMENSION;
    let lh = log_height(bucket, fri, degree);
    let air = ShapeAir::new(bucket, lh)?;
    Ok(level(&security_params::<EF>(&air, fri)?, lh))
}

/// Smallest query count reaching [`TARGET_BITS`] under `regime`, with the
/// levels it reaches. `None` when no count up to [`MAX_QUERIES`] does.
pub fn min_queries<EF>(
    bucket: Bucket,
    base: FriSettings,
    regime: Regime,
) -> Result<Option<(usize, SecurityLevel)>, SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    let degree = <EF as BasedVectorSpace<Val>>::DIMENSION;
    // The AIR shape depends on the query count only through the trace height.
    let mut by_height: HashMap<usize, StarkSecurityParams> = HashMap::new();
    for queries in 1..=MAX_QUERIES {
        let fri = FriSettings {
            num_queries: queries,
            ..base
        };
        let lh = log_height(bucket, &fri, degree);
        let params = match by_height.get(&lh) {
            Some(p) => p.clone(),
            None => {
                let p = security_params::<EF>(&ShapeAir::new(bucket, lh)?, &fri)?;
                by_height.insert(lh, p.clone());
                p
            }
        };
        let params = StarkSecurityParams {
            fri_num_queries: queries,
            ..params
        };
        let reached = level(&params, lh);
        if reached.bits(regime) >= TARGET_BITS {
            return Ok(Some((queries, reached)));
        }
    }
    Ok(None)
}
