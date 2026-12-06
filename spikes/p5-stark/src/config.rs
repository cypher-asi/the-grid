//! The zero-knowledge STARK configuration and the prove and verify entry points.
//!
//! Hiding needs four things, none checked by the type system:
//! 1. both MMCSs are `MerkleTreeHidingMmcs` (salted leaves);
//! 2. every RNG behind a salt or a mask is seeded from the OS ([`os_rng`]);
//! 3. at least `EF::DIMENSION` random codewords;
//! 4. trace height `N >= 2 * (num_queries + EF::DIMENSION * opening_points)`
//!    ([`log_height`] enforces it).

use std::panic::{AssertUnwindSafe, catch_unwind};

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::{BinomialExtensionField, QuinticTrinomialExtensionField};
use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig, prove, verify};

use crate::SpikeError;
use crate::air::ShapeAir;
use crate::entropy::{SecretRng, os_rng};
use crate::params::{Bucket, Val};
use crate::trace::Instance;

/// Degree-4 extension (about 124 bits): a baseline that cannot reach 128.
pub type Ext4 = BinomialExtensionField<Val, 4>;
/// Quintic extension (about 155 bits).
pub type Ext5 = QuinticTrinomialExtensionField<Val>;
/// Degree-8 extension (about 248 bits).
pub type Ext8 = BinomialExtensionField<Val, 8>;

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
type ChallengeMmcs<EF> = ExtensionMmcs<Val, EF, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Keccak256Hash, 32>>;
type Dft = Radix2DitParallel<Val>;
/// The hiding PCS.
pub type Pcs<EF> = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs<EF>, SecretRng>;
/// The full STARK configuration.
pub type Config<EF> = StarkConfig<Pcs<EF>, EF, Challenger>;
/// A shape proof.
pub type ShapeProof<EF> = Proof<Config<EF>>;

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
    /// Settings with the spike's fixed grinding and folding choices.
    pub const fn new(log_blowup: usize, num_queries: usize) -> Self {
        Self {
            log_blowup,
            num_queries,
            query_pow_bits: 16,
            batch_pow_bits: 10,
            commit_pow_bits: 0,
            ood_pow_bits: 0,
            log_final_poly_len: 0,
            max_log_arity: 1,
        }
    }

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
pub fn log_height(bucket: Bucket, fri: &FriSettings, ext_degree: usize) -> usize {
    let hiding = 2 * (fri.num_queries + ext_degree * MAIN_OPENING_POINTS);
    let rows = bucket.used_rows().max(hiding).next_power_of_two();
    rows.trailing_zeros() as usize
}

/// Bytes the transcript starts from, so a proof for one bucket, version or
/// parameter set never verifies under another.
fn domain_separator(bucket: Bucket, fri: &FriSettings, ext_degree: usize) -> Vec<u8> {
    let mut out = b"GRID/p5-shape/v1".to_vec();
    let fields = [
        bucket.blocks(),
        ext_degree,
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

/// Build the zero-knowledge configuration with fresh OS-seeded RNGs.
pub fn stark_config<EF>(fri: &FriSettings, bucket: Bucket) -> Result<Config<EF>, SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    let u64_hash = U64Hash::new(KeccakF {});
    let val_mmcs = ValMmcs::new(
        FieldHash::new(u64_hash),
        Compress::new(u64_hash),
        0,
        os_rng()?,
    );
    let challenge_mmcs = ChallengeMmcs::<EF>::new(val_mmcs.clone());
    let degree = <EF as BasedVectorSpace<Val>>::DIMENSION;
    let pcs = Pcs::<EF>::new(
        Dft::default(),
        val_mmcs,
        fri.fri_parameters(challenge_mmcs),
        degree,
        os_rng()?,
    );
    let challenger =
        Challenger::from_hasher(domain_separator(bucket, fri, degree), Keccak256Hash {});
    Ok(StarkConfig::new(pcs, challenger).with_ood_proof_of_work_bits(fri.ood_pow_bits))
}

/// Prove an instance.
pub fn prove_shape<EF>(
    config: &Config<EF>,
    air: &ShapeAir,
    instance: Instance,
) -> Result<ShapeProof<EF>, SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    prove(config, air, instance.trace, &instance.public_values)
        .map_err(|e| SpikeError::Proving(format!("{e:?}")))
}

/// Verify a proof. Upstream may panic on malformed proofs, so a panic is
/// caught and reported as a rejection.
pub fn verify_shape<EF>(
    config: &Config<EF>,
    air: &ShapeAir,
    proof: &ShapeProof<EF>,
    public_values: &[Val],
) -> Result<(), SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    if proof.degree_bits != air.log_height() + 1 {
        return Err(SpikeError::Verification(format!(
            "degree bits {} for a trace of 2^{} rows",
            proof.degree_bits,
            air.log_height()
        )));
    }
    match catch_unwind(AssertUnwindSafe(|| {
        verify(config, air, proof, public_values)
    })) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(SpikeError::Verification(format!("{e:?}"))),
        Err(_) => Err(SpikeError::VerifierPanicked),
    }
}

/// Serialize a proof (postcard).
pub fn encode_proof<EF>(proof: &ShapeProof<EF>) -> Result<Vec<u8>, SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    postcard::to_allocvec(proof).map_err(|e| SpikeError::Encoding(e.to_string()))
}

/// Deserialize a proof (postcard).
pub fn decode_proof<EF>(bytes: &[u8]) -> Result<ShapeProof<EF>, SpikeError>
where
    EF: ExtensionField<Val> + TwoAdicField,
{
    postcard::from_bytes(bytes).map_err(|e| SpikeError::Encoding(e.to_string()))
}
