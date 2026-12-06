//! Vault v3 on-disk header and KDF parameters.
//!
//! Layout (all integers big-endian):
//!
//! ```text
//! magic "ZVLT" (4) || version 3 (1) || kdf id (1) || m_cost_kib u32 || t_cost u32
//!   || p_cost u32 || salt (16) || XChaCha20-Poly1305 nonce (24) || AEAD ciphertext
//! ```
//!
//! The AEAD associated data is the exact header bytes, so any change to the
//! version, KDF id, cost parameters, salt or nonce makes decryption fail.
//!
//! v3 has the same header as v2; only the sealed plaintext changed (the
//! libp2p keypair was replaced by the ML-DSA-87 node key seed). v2 and v1
//! files are rejected with [`VaultError::UnsupportedVersion`], whose message
//! tells the user to recover the identity from the Shamir shares.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use super::VaultError;

/// File magic.
pub(crate) const MAGIC: [u8; 4] = *b"ZVLT";
/// Current (and only accepted) vault format version. v2 vaults held a
/// libp2p keypair and are rejected like v1.
pub(crate) const FORMAT_VERSION: u8 = 3;
/// KDF identifier for Argon2id, version 0x13.
pub(crate) const KDF_ARGON2ID_V13: u8 = 1;

/// Argon2 salt length in bytes.
pub(crate) const SALT_LEN: usize = 16;
/// XChaCha20-Poly1305 nonce length in bytes.
pub(crate) const NONCE_LEN: usize = 24;
/// Derived key length in bytes.
pub(crate) const KEY_LEN: usize = 32;
/// Poly1305 tag length in bytes.
pub(crate) const TAG_LEN: usize = 16;
/// Total header length in bytes.
pub(crate) const HEADER_LEN: usize = 4 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;

const OFF_VERSION: usize = 4;
const OFF_KDF: usize = 5;
const OFF_M_COST: usize = 6;
const OFF_T_COST: usize = 10;
const OFF_P_COST: usize = 14;
const OFF_SALT: usize = 18;
const OFF_NONCE: usize = OFF_SALT + SALT_LEN;

/// Default Argon2id memory cost: 128 MiB.
pub(crate) const DEFAULT_M_COST_KIB: u32 = 128 * 1024;
/// Default Argon2id iteration count.
pub(crate) const DEFAULT_T_COST: u32 = 3;
/// Default Argon2id parallelism.
pub(crate) const DEFAULT_P_COST: u32 = 1;

/// Smallest memory cost accepted when opening a vault: 64 MiB.
pub(crate) const MIN_M_COST_KIB: u32 = 64 * 1024;
/// Largest memory cost accepted when opening a vault: 4 GiB.
pub(crate) const MAX_M_COST_KIB: u32 = 4 * 1024 * 1024;
/// Smallest iteration count accepted when opening a vault.
pub(crate) const MIN_T_COST: u32 = 2;
/// Largest iteration count accepted when opening a vault.
pub(crate) const MAX_T_COST: u32 = 20;
/// Smallest parallelism accepted when opening a vault.
pub(crate) const MIN_P_COST: u32 = 1;
/// Largest parallelism accepted when opening a vault.
pub(crate) const MAX_P_COST: u32 = 16;

/// Argon2id cost parameters stored in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Parameters used for every newly created vault.
    pub(crate) const DEFAULT: Self = Self {
        m_cost_kib: DEFAULT_M_COST_KIB,
        t_cost: DEFAULT_T_COST,
        p_cost: DEFAULT_P_COST,
    };
}

/// Accepted parameter ranges when opening a vault. Checked before Argon2
/// runs, so a hostile header cannot make us allocate gigabytes or spin for
/// minutes, nor downgrade the vault to a cheap KDF.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KdfLimits {
    pub min_m_cost_kib: u32,
    pub max_m_cost_kib: u32,
    pub min_t_cost: u32,
    pub max_t_cost: u32,
    pub min_p_cost: u32,
    pub max_p_cost: u32,
}

impl KdfLimits {
    /// Limits applied to every vault opened by the app.
    pub(crate) const PRODUCTION: Self = Self {
        min_m_cost_kib: MIN_M_COST_KIB,
        max_m_cost_kib: MAX_M_COST_KIB,
        min_t_cost: MIN_T_COST,
        max_t_cost: MAX_T_COST,
        min_p_cost: MIN_P_COST,
        max_p_cost: MAX_P_COST,
    };

    pub(crate) fn check(&self, p: &KdfParams) -> Result<(), VaultError> {
        if p.m_cost_kib < self.min_m_cost_kib || p.m_cost_kib > self.max_m_cost_kib {
            return Err(VaultError::InvalidParams(format!(
                "memory cost {} KiB outside {}..={} KiB",
                p.m_cost_kib, self.min_m_cost_kib, self.max_m_cost_kib
            )));
        }
        if p.t_cost < self.min_t_cost || p.t_cost > self.max_t_cost {
            return Err(VaultError::InvalidParams(format!(
                "time cost {} outside {}..={}",
                p.t_cost, self.min_t_cost, self.max_t_cost
            )));
        }
        if p.p_cost < self.min_p_cost || p.p_cost > self.max_p_cost {
            return Err(VaultError::InvalidParams(format!(
                "parallelism {} outside {}..={}",
                p.p_cost, self.min_p_cost, self.max_p_cost
            )));
        }
        Ok(())
    }
}

/// Parsed vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VaultHeader {
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl VaultHeader {
    /// Encode the header; these exact bytes are the AEAD associated data.
    pub(crate) fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..OFF_VERSION].copy_from_slice(&MAGIC);
        out[OFF_VERSION] = FORMAT_VERSION;
        out[OFF_KDF] = KDF_ARGON2ID_V13;
        out[OFF_M_COST..OFF_T_COST].copy_from_slice(&self.params.m_cost_kib.to_be_bytes());
        out[OFF_T_COST..OFF_P_COST].copy_from_slice(&self.params.t_cost.to_be_bytes());
        out[OFF_P_COST..OFF_SALT].copy_from_slice(&self.params.p_cost.to_be_bytes());
        out[OFF_SALT..OFF_NONCE].copy_from_slice(&self.salt);
        out[OFF_NONCE..HEADER_LEN].copy_from_slice(&self.nonce);
        out
    }

    /// Parse and validate the header of `bytes`, returning it together with
    /// the raw header bytes and the ciphertext that follows. KDF parameters
    /// are range-checked against `limits` here, before any Argon2 work.
    pub(crate) fn parse<'a>(
        bytes: &'a [u8],
        limits: &KdfLimits,
    ) -> Result<(Self, &'a [u8], &'a [u8]), VaultError> {
        if bytes.get(..OFF_VERSION) != Some(&MAGIC[..]) {
            return Err(VaultError::UnsupportedFormat);
        }
        let version = *bytes.get(OFF_VERSION).ok_or(VaultError::Truncated)?;
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        if bytes.len() < HEADER_LEN + TAG_LEN {
            return Err(VaultError::Truncated);
        }
        let (header_bytes, ciphertext) = bytes.split_at(HEADER_LEN);
        let kdf = header_bytes[OFF_KDF];
        if kdf != KDF_ARGON2ID_V13 {
            return Err(VaultError::UnsupportedKdf(kdf));
        }
        let params = KdfParams {
            m_cost_kib: read_u32(header_bytes, OFF_M_COST)?,
            t_cost: read_u32(header_bytes, OFF_T_COST)?,
            p_cost: read_u32(header_bytes, OFF_P_COST)?,
        };
        limits.check(&params)?;
        let salt = header_bytes[OFF_SALT..OFF_NONCE]
            .try_into()
            .map_err(|_| VaultError::Truncated)?;
        let nonce = header_bytes[OFF_NONCE..HEADER_LEN]
            .try_into()
            .map_err(|_| VaultError::Truncated)?;
        Ok((
            Self {
                params,
                salt,
                nonce,
            },
            header_bytes,
            ciphertext,
        ))
    }
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, VaultError> {
    let raw: [u8; 4] = bytes
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or(VaultError::Truncated)?;
    Ok(u32::from_be_bytes(raw))
}

/// Run Argon2id v0x13 over the password.
pub(crate) fn derive_key(
    password: &[u8],
    params: &KdfParams,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::KeyDerivation(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, key.as_mut_slice())
        .map_err(|e| VaultError::KeyDerivation(e.to_string()))?;
    Ok(key)
}
