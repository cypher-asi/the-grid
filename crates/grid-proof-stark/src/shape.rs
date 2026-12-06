//! The GRID-facing API: seal and prove an entry, open it, and hash it.
//!
//! Glue between GRID types and the statement:
//! - the 32-byte [`SectorKey`] is expanded into 12 field elements with
//!   HKDF-SHA-512 ([`expand_key`]);
//! - the program id (32 bytes) is bound as is; the variable-length sector
//!   id is bound through `SHA-256("grid/stark-shape/sector-id/v1" || id)`
//!   ([`sector_ids`]).

use grid_core::{
    CiphertextHash, FieldValue, FixedLayout, ProgramId, ProofSystem, SchemaHash, SectorId,
    ShapeProof,
};
use grid_crypto::SectorKey;
use hkdf::Hkdf;
use p3_field::PrimeCharacteristicRing;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

use crate::StarkError;
use crate::air::ShapeAir;
use crate::cipher::{
    Key, Nonce, Sealed, SectorIds, ciphertext_hash as hash_sealed, decrypt, elements_to_bytes,
};
use crate::config::{FriSettings, encode_proof, log_height, prove_shape, stark_config};
use crate::entropy::os_rng;
use crate::params::{Bucket, DIGEST_ELEMS, KEY_ELEMS, PUB_DIGEST, Val};
use crate::trace::build_trace;

/// HKDF `info` of the key expansion.
const KEY_INFO: &[u8] = b"grid/stark-shape/key/v1";
/// Domain prefix of the sector-id binding.
const SECTOR_DOMAIN: &[u8] = b"grid/stark-shape/sector-id/v1";
/// Length of the ciphertext hash in bytes (12 elements, 4 bytes each).
pub const CIPHERTEXT_HASH_LEN: usize = 4 * DIGEST_ELEMS;

/// Expand a sector key into the cipher's 12 field elements.
///
/// HKDF-SHA-512 (no salt) yields 12 x 8 bytes; each is reduced modulo p.
/// The bias of a 64-bit value reduced modulo a 31-bit prime is below 2^-32.
pub fn expand_key(key: &SectorKey) -> Result<Key, StarkError> {
    let hkdf = Hkdf::<Sha512>::new(None, key.as_bytes());
    let mut okm = [0u8; 8 * KEY_ELEMS];
    hkdf.expand(KEY_INFO, &mut okm)
        .map_err(|e| StarkError::Config(format!("key expansion: {e}")))?;
    let mut elems = [Val::ZERO; KEY_ELEMS];
    for (slot, chunk) in elems.iter_mut().zip(okm.as_chunks::<8>().0) {
        let mut word = *chunk;
        *slot = Val::from_u64(u64::from_le_bytes(word));
        word.zeroize();
    }
    okm.zeroize();
    Ok(Key(elems))
}

/// The public ids a proof is bound to.
pub fn sector_ids(program_id: &ProgramId, sector_id: &SectorId) -> SectorIds {
    let mut hasher = Sha256::new();
    hasher.update(SECTOR_DOMAIN);
    hasher.update(sector_id.as_bytes());
    let sector: [u8; 32] = hasher.finalize().into();
    SectorIds::from_bytes(program_id.as_bytes(), &sector)
}

/// Parse a blob, taking its bucket from its length.
pub fn parse_blob(blob: &[u8]) -> Result<(Bucket, Sealed), StarkError> {
    let bucket = Bucket::for_blob_len(blob.len())
        .ok_or(StarkError::UnknownBlobLength { len: blob.len() })?;
    Ok((bucket, Sealed::from_bytes(blob, bucket)?))
}

/// The 48-byte ciphertext hash of a blob under its program and sector.
pub fn ciphertext_hash(
    blob: &[u8],
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<CiphertextHash, StarkError> {
    let (_, sealed) = parse_blob(blob)?;
    let digest = hash_sealed(&sealed, &sector_ids(program_id, sector_id));
    Ok(CiphertextHash(elements_to_bytes(&digest)))
}

/// Encrypt `content` under `key` for one sector, without a proof.
pub fn seal(
    content: &[u8],
    key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<Vec<u8>, StarkError> {
    let bucket = bucket_for(content)?;
    let nonce = Nonce::random(&mut os_rng()?);
    let ids = sector_ids(program_id, sector_id);
    let sealed = crate::cipher::encrypt(&expand_key(key)?, &nonce, &ids, bucket, content)?;
    Ok(sealed.to_bytes())
}

/// Encrypt `content` under `key` for one sector and prove, in zero
/// knowledge, that the blob is that encryption with well-formed padding.
///
/// Returns the blob (the entry to append) and its [`ShapeProof`].
pub fn seal_and_prove(
    content: &[u8],
    key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(Vec<u8>, ShapeProof), StarkError> {
    let bucket = bucket_for(content)?;
    let air = ShapeAir::new(bucket, log_height(bucket, &FriSettings::PRODUCTION))?;
    prove_content(&air, content, key, &sector_ids(program_id, sector_id), &[])
}

/// Encode `values` in `layout`, encrypt the record and prove that the blob
/// is its encryption and that the record conforms to the layout.
///
/// The smallest bucket the record fits is used. The proof's `schema_hash`
/// is [`FixedLayout::hash`].
pub fn seal_and_prove_record(
    layout: &FixedLayout,
    values: &[FieldValue],
    key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(Vec<u8>, ShapeProof), StarkError> {
    let mut last_error = None;
    for bucket in Bucket::ALL {
        let encoded = layout
            .plan(bucket.blocks())
            .and_then(|plan| plan.encode(values));
        match encoded {
            Ok(content) => {
                let lh = log_height(bucket, &FriSettings::PRODUCTION);
                let air = ShapeAir::with_layout(bucket, lh, layout)?;
                let ids = sector_ids(program_id, sector_id);
                return prove_content(&air, &content, key, &ids, &layout.hash());
            }
            Err(e) => last_error = Some(e),
        }
    }
    Err(StarkError::Layout(
        last_error.map_or_else(|| "no bucket".into(), |e| e.to_string()),
    ))
}

fn prove_content(
    air: &ShapeAir,
    content: &[u8],
    key: &SectorKey,
    ids: &SectorIds,
    schema_hash: &[u8],
) -> Result<(Vec<u8>, ShapeProof), StarkError> {
    let bucket = air.bucket();
    let nonce = Nonce::random(&mut os_rng()?);
    let instance = build_trace(air, ids, &expand_key(key)?, &nonce, content)?;
    let blob = instance.sealed.to_bytes();
    let digest = elements_to_bytes(&instance.public_values[PUB_DIGEST..]);
    let config = stark_config(&FriSettings::PRODUCTION, bucket, schema_hash)?;
    let proof = prove_shape(&config, air, instance)?;
    let shape_proof = ShapeProof {
        proof_system: ProofSystem::Stark,
        ciphertext_hash: CiphertextHash(digest),
        proof_bytes: encode_proof(&proof)?,
        schema_hash: SchemaHash(schema_hash.to_vec()),
        size_bucket: bucket.nominal(),
    };
    Ok((blob, shape_proof))
}

/// Open a blob made by [`seal_and_prove_record`] and decode its record.
pub fn open_record(
    layout: &FixedLayout,
    blob: &[u8],
    key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<Vec<FieldValue>, StarkError> {
    let (bucket, _) = parse_blob(blob)?;
    let content = open(blob, key, program_id, sector_id)?;
    layout
        .plan(bucket.blocks())
        .and_then(|plan| plan.decode(&content))
        .map_err(|e| StarkError::Layout(e.to_string()))
}

/// Decrypt and authenticate a blob made by [`seal`] or [`seal_and_prove`],
/// and strip its padding.
pub fn open(
    blob: &[u8],
    key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<Vec<u8>, StarkError> {
    let (bucket, sealed) = parse_blob(blob)?;
    decrypt(
        &expand_key(key)?,
        &sealed,
        &sector_ids(program_id, sector_id),
        bucket,
    )
}

fn bucket_for(content: &[u8]) -> Result<Bucket, StarkError> {
    Bucket::for_content_len(content.len()).ok_or(StarkError::ContentTooLarge {
        len: content.len(),
        max: Bucket::FourK.capacity_bytes(),
    })
}
