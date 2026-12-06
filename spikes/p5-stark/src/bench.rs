//! Parameter sweep and measurements, printed as Markdown tables.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};

use crate::SpikeError;
use crate::air::ShapeAir;
use crate::cipher::{Key, Nonce, Sealed, SectorIds};
use crate::config::{
    FriSettings, encode_proof, log_height, prove_shape, stark_config, verify_shape,
};
use crate::entropy::os_rng;
use crate::params::{Bucket, Val};
use crate::security::{MAX_QUERIES, Regime, SecurityLevel, min_queries, modulus_bits, security_of};
use crate::trace::build_trace;

/// Blowups the sweep tries. Under zk the degree-3 AIR needs blowup >= 4.
pub const LOG_BLOWUPS: [usize; 4] = [2, 3, 4, 5];

fn cell(found: Option<(usize, SecurityLevel)>, best: SecurityLevel) -> String {
    match found {
        Some((q, l)) => format!("{q} ({}/{})", l.conjectured, l.proven),
        None => format!(
            "none (at {MAX_QUERIES}: {}/{})",
            best.conjectured, best.proven
        ),
    }
}

/// One sweep table section for challenge field `EF`.
pub fn sweep_ext<EF>(out: &mut String) -> Result<(), SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    let degree = <EF as BasedVectorSpace<Val>>::DIMENSION;
    for log_blowup in LOG_BLOWUPS {
        for bucket in Bucket::ALL {
            let base = FriSettings::new(log_blowup, 1);
            let conj = min_queries::<EF>(bucket, base, Regime::Conjectured)?;
            let proven = min_queries::<EF>(bucket, base, Regime::Proven)?;
            let best = security_of::<EF>(bucket, &FriSettings::new(log_blowup, MAX_QUERIES))?;
            let rows = |q: Option<(usize, SecurityLevel)>| {
                q.map_or("-".to_string(), |(q, _)| {
                    let fri = FriSettings::new(log_blowup, q);
                    format!("2^{}", log_height(bucket, &fri, degree))
                })
            };
            let _ = writeln!(
                out,
                "| {degree} ({} b) | {} | {} | {} | {} | {} | {} |",
                modulus_bits(degree),
                1 << log_blowup,
                bucket.label(),
                cell(conj, best),
                rows(conj),
                cell(proven, best),
                rows(proven),
            );
        }
    }
    Ok(())
}

/// Median of a non-empty sample.
fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples.get(samples.len() / 2).copied().unwrap_or_default()
}

/// Measurements of one configuration and bucket.
pub struct Measurement {
    pub proof_bytes: usize,
    pub blob_bytes: usize,
    pub prove: Duration,
    pub verify: Duration,
    pub level: SecurityLevel,
    pub log_height: usize,
}

/// Prove and verify `runs` times with fresh keys, nonces and RNGs.
pub fn measure<EF>(
    bucket: Bucket,
    fri: &FriSettings,
    runs: usize,
) -> Result<Measurement, SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    let degree = <EF as BasedVectorSpace<Val>>::DIMENSION;
    let lh = log_height(bucket, fri, degree);
    let air = ShapeAir::new(bucket, lh)?;
    let ids = SectorIds::from_bytes(&[0x11; 32], &[0x22; 32]);
    let content: Vec<u8> = (0..bucket.capacity_bytes()).map(|i| i as u8).collect();
    let (mut prove_t, mut verify_t, mut proof_bytes) = (Vec::new(), Vec::new(), 0);
    for _ in 0..runs.max(1) {
        let mut rng = os_rng()?;
        let (key, nonce) = (Key::random(&mut rng), Nonce::random(&mut rng));
        let config = stark_config::<EF>(fri, bucket)?;
        let start = Instant::now();
        let instance = build_trace(&air, &ids, &key, &nonce, &content)?;
        let public = instance.public_values.clone();
        let proof = prove_shape(&config, &air, instance)?;
        prove_t.push(start.elapsed());
        proof_bytes = encode_proof(&proof)?.len();
        let start = Instant::now();
        verify_shape(&config, &air, &proof, &public)?;
        verify_t.push(start.elapsed());
    }
    Ok(Measurement {
        proof_bytes,
        blob_bytes: Sealed::blob_len(bucket),
        prove: median(prove_t),
        verify: median(verify_t),
        level: security_of::<EF>(bucket, fri)?,
        log_height: lh,
    })
}

/// One measurement row in Markdown.
pub fn measure_row<EF>(fri: &FriSettings, runs: usize, out: &mut String) -> Result<(), SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    let degree = <EF as BasedVectorSpace<Val>>::DIMENSION;
    for bucket in Bucket::ALL {
        let m = measure::<EF>(bucket, fri, runs)?;
        let _ = writeln!(
            out,
            "| {degree} | {} | {} | {} | 2^{} | {}/{} | {:.1} KiB | {} B | {:.0} ms | {:.1} ms |",
            1 << fri.log_blowup,
            fri.num_queries,
            bucket.label(),
            m.log_height,
            m.level.conjectured,
            m.level.proven,
            m.proof_bytes as f64 / 1024.0,
            m.blob_bytes,
            m.prove.as_secs_f64() * 1e3,
            m.verify.as_secs_f64() * 1e3,
        );
    }
    Ok(())
}
