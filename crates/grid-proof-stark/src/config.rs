//! The zero-knowledge STARK configuration and the prove and verify entry points.
//!
//! Hiding needs four things, none checked by the type system:
//! 1. both MMCSs are `MerkleTreeHidingMmcs` (salted leaves);
//! 2. every RNG behind a salt or a mask is seeded from the OS ([`os_rng`]);
//! 3. at least `EF::DIMENSION` random codewords;
//! 4. trace height `N >= 2 * (num_queries + EF::DIMENSION * opening_points)`
//!    ([`log_height`] enforces it).
//!
//! A configuration holds single-use prover randomness, so a fresh one is
//! built for every proof ([`stark_config`]).

use std::panic::{AssertUnwindSafe, catch_unwind};

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::BasedVectorSpace;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig, prove, verify};

use crate::StarkError;
use crate::air::ShapeAir;
use crate::entropy::{SecretRng, os_rng};
use crate::params::{Bucket, Val};
use crate::trace::Instance;

/// The challenge field: KoalaBear's quintic extension (about 155 bits).
pub type Challenge = QuinticTrinomialExtensionField<Val>;
/// Degree of [`Challenge`] over the base field.
pub const EXT_DEGREE: usize = <Challenge as BasedVectorSpace<Val>>::DIMENSION;

/// Salt elements per Merkle leaf: 5 x 31 = 155 bits.
pub const SALT_ELEMS: usize = 5;
/// The main trace is opened at `zeta` and `zeta * g`.
pub const MAIN_OPENING_POINTS: usize = 2;

type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
/// Keccak-256 Merkle tree with salted leaves.
pub type ValMmcs = MerkleTreeHidingMmcs<
    [Val; VECTOR_LEN],
    [u64; VECTOR_LEN],
    FieldHash,
    Compress,
    SecretRng,
    2,
    4,
    SALT_ELEMS,
>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Keccak256Hash, 32>>;
type Dft = Radix2DitParallel<Val>;
/// The hiding PCS.
pub type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, SecretRng>;
/// The full STARK configuration.
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;
/// A STARK proof under [`Config`].
pub type StarkProof = Proof<Config>;

/// FRI and grinding parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FriSettings {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub ood_pow_bits: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
}

impl FriSettings {
    /// The production parameters: blowup 32, 50 queries, 16 bits of query
    /// proof-of-work and 10 bits on batching, for 128 bits of proven
    /// security (see [`crate::security`]).
    pub const PRODUCTION: Self = Self {
        log_blowup: 5,
        num_queries: 50,
        query_pow_bits: 16,
        batch_pow_bits: 10,
        commit_pow_bits: 0,
        ood_pow_bits: 0,
        log_final_poly_len: 0,
        max_log_arity: 1,
    };

    /// The upstream parameter struct around `mmcs`.
    pub const fn fri_parameters<M>(&self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: self.batch_pow_bits,
            commit_proof_of_work_bits: self.commit_pow_bits,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs,
        }
    }
}

/// log2 of the trace height for a bucket: large enough for the statement
/// and for the hiding budget of [`HidingFriPcs`].
pub fn log_height(bucket: Bucket, fri: &FriSettings) -> usize {
    log_height_for(bucket.used_rows(), fri)
}

/// log2 of the trace height for a statement using `used_rows` rows.
pub fn log_height_for(used_rows: usize, fri: &FriSettings) -> usize {
    let hiding = 2 * (fri.num_queries + EXT_DEGREE * MAIN_OPENING_POINTS);
    let rows = used_rows.max(hiding).next_power_of_two();
    rows.trailing_zeros() as usize
}

/// Bytes the transcript starts from, so a proof for one statement, layout,
/// bucket, version or parameter set never verifies under another.
/// `schema_hash` is the layout hash, empty without a layout.
fn domain_separator(bucket: Bucket, fri: &FriSettings, schema_hash: &[u8]) -> Vec<u8> {
    let mut out = b"GRID/stark-shape/v2".to_vec();
    out.extend_from_slice(&(schema_hash.len() as u64).to_le_bytes());
    out.extend_from_slice(schema_hash);
    let fields = [
        bucket.blocks(),
        EXT_DEGREE,
        fri.log_blowup,
        fri.num_queries,
        fri.query_pow_bits,
        fri.batch_pow_bits,
        fri.commit_pow_bits,
        fri.ood_pow_bits,
    ];
    for f in fields {
        out.extend_from_slice(&(f as u64).to_le_bytes());
    }
    out
}

/// Build the zero-knowledge configuration with fresh OS-seeded RNGs for a
/// statement about `bucket` and the layout `schema_hash` (empty for none).
pub fn stark_config(
    fri: &FriSettings,
    bucket: Bucket,
    schema_hash: &[u8],
) -> Result<Config, StarkError> {
    stark_config_with(fri, domain_separator(bucket, fri, schema_hash))
}

/// Build the zero-knowledge configuration with fresh OS-seeded RNGs and a
/// transcript that starts from `separator`.
pub fn stark_config_with(fri: &FriSettings, separator: Vec<u8>) -> Result<Config, StarkError> {
    let u64_hash = U64Hash::new(KeccakF {});
    let val_mmcs = ValMmcs::new(
        FieldHash::new(u64_hash),
        Compress::new(u64_hash),
        0,
        os_rng()?,
    );
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri.fri_parameters(challenge_mmcs),
        EXT_DEGREE,
        os_rng()?,
    );
    let challenger = Challenger::from_hasher(separator, Keccak256Hash {});
    Ok(StarkConfig::new(pcs, challenger).with_ood_proof_of_work_bits(fri.ood_pow_bits))
}

/// Prove an instance. An upstream panic is reported as an error.
pub fn prove_shape(
    config: &Config,
    air: &ShapeAir,
    instance: Instance,
) -> Result<StarkProof, StarkError> {
    let Instance {
        trace,
        public_values,
        ..
    } = instance;
    match catch_unwind(AssertUnwindSafe(|| {
        prove(config, air, trace, &public_values)
    })) {
        Ok(Ok(proof)) => Ok(proof),
        Ok(Err(e)) => Err(StarkError::Proving(format!("{e:?}"))),
        Err(_) => Err(StarkError::Proving("prover panicked".into())),
    }
}

/// Verify a proof. Upstream may panic on malformed proofs, so a panic is
/// caught and reported as a rejection.
pub fn verify_shape(
    config: &Config,
    air: &ShapeAir,
    proof: &StarkProof,
    public_values: &[Val],
) -> Result<(), StarkError> {
    if proof.degree_bits != air.log_height() + 1 {
        return Err(StarkError::Verification(format!(
            "degree bits {} for a trace of 2^{} rows",
            proof.degree_bits,
            air.log_height()
        )));
    }
    match catch_unwind(AssertUnwindSafe(|| {
        verify(config, air, proof, public_values)
    })) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(StarkError::Verification(format!("{e:?}"))),
        Err(_) => Err(StarkError::VerifierPanicked),
    }
}

/// Serialize a proof (postcard).
pub fn encode_proof(proof: &StarkProof) -> Result<Vec<u8>, StarkError> {
    postcard::to_allocvec(proof).map_err(|e| StarkError::Encoding(e.to_string()))
}

/// Deserialize a proof (postcard). A panic while decoding is a rejection.
pub fn decode_proof(bytes: &[u8]) -> Result<StarkProof, StarkError> {
    match catch_unwind(|| postcard::from_bytes(bytes)) {
        Ok(Ok(proof)) => Ok(proof),
        Ok(Err(e)) => Err(StarkError::Encoding(e.to_string())),
        Err(_) => Err(StarkError::Encoding("decoder panicked".into())),
    }
}
