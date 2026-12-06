//! Vault file format v2: header layout, KDF parameters and their bounds.
//!
//! A vault file is the header followed by the AEAD ciphertext. All integers
//! are big-endian.
//!
//! | offset | length | field                                        |
//! |--------|--------|----------------------------------------------|
//! | 0      | 4      | magic `ZVLT`                                 |
//! | 4      | 1      | format version, `2`                          |
//! | 5      | 1      | KDF id, `1` = Argon2id (version 0x13)        |
//! | 6      | 4      | Argon2 memory cost in KiB (`m_cost_kib`)     |
//! | 10     | 4      | Argon2 passes (`t_cost`)                     |
//! | 14     | 4      | Argon2 lanes (`p_cost`)                      |
//! | 18     | 16     | Argon2 salt                                  |
//! | 34     | 24     | XChaCha20-Poly1305 nonce                     |
//! | 58     | n + 16 | ciphertext of the CBOR plaintext, then tag   |
//!
//! Invariant: the 58 header bytes, exactly as encoded by
//! [`VaultHeader::encode`], are the AEAD associated data, so changing any
//! header field makes decryption fail.

use super::VaultError;

/// File magic of every vault file since format v2.
pub(crate) const VAULT_MAGIC: [u8; 4] = *b"ZVLT";
/// The only vault format version this build reads and writes.
pub(crate) const VAULT_VERSION: u8 = 2;
/// KDF id for Argon2id, version 0x13.
pub(crate) const KDF_ARGON2ID: u8 = 1;
/// Length of the Argon2 salt.
pub(crate) const SALT_LEN: usize = 16;
/// Length of the XChaCha20-Poly1305 nonce.
pub(crate) const NONCE_LEN: usize = 24;
/// Length of the encoded header.
pub(crate) const HEADER_LEN: usize = 4 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;
/// Length of the Poly1305 tag that ends every ciphertext.
const TAG_LEN: usize = 16;

// Argon2id defaults for new vaults. The vault is opened once per session, so
// it can afford far more than an interactive login (OWASP's floor is
// 19 MiB / 2 passes): 128 MiB and 3 passes take well under a second in a
// release build on a current desktop CPU, while each offline password guess
// costs an attacker the same memory and time. One lane keeps the cost
// independent of the attacker's core count per guess.
/// Default Argon2id memory cost: 128 MiB.
pub(crate) const DEFAULT_M_COST_KIB: u32 = 128 * 1024;
/// Default Argon2id passes.
pub(crate) const DEFAULT_T_COST: u32 = 3;
/// Default Argon2id lanes.
pub(crate) const DEFAULT_P_COST: u32 = 1;

// Bounds checked before Argon2 runs on a vault read from disk. The minimum
// stops a tampered header from downgrading the KDF; the maximum stops it from
// making the app allocate gigabytes or spin for minutes.
const MIN_M_COST_KIB: u32 = 64 * 1024;
const MAX_M_COST_KIB: u32 = 4 * 1024 * 1024;
const MIN_T_COST: u32 = 2;
const MAX_T_COST: u32 = 20;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 16;

/// Argon2id cost parameters stored in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Parameters for every newly written vault.
    pub(crate) const DEFAULT: Self = Self {
        m_cost_kib: DEFAULT_M_COST_KIB,
        t_cost: DEFAULT_T_COST,
        p_cost: DEFAULT_P_COST,
    };
}

/// Accepted range of [`KdfParams`] when opening a vault.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KdfBounds {
    pub min: KdfParams,
    pub max: KdfParams,
}

impl KdfBounds {
    /// Bounds applied to every vault the app opens.
    pub(crate) const PRODUCTION: Self = Self {
        min: KdfParams {
            m_cost_kib: MIN_M_COST_KIB,
            t_cost: MIN_T_COST,
            p_cost: MIN_P_COST,
        },
        max: KdfParams {
            m_cost_kib: MAX_M_COST_KIB,
            t_cost: MAX_T_COST,
            p_cost: MAX_P_COST,
        },
    };

    /// Reject parameters outside the bounds.
    pub(crate) fn check(&self, kdf: &KdfParams) -> Result<(), VaultError> {
        check_range(
            "m_cost_kib",
            kdf.m_cost_kib,
            self.min.m_cost_kib,
            self.max.m_cost_kib,
        )?;
        check_range("t_cost", kdf.t_cost, self.min.t_cost, self.max.t_cost)?;
        check_range("p_cost", kdf.p_cost, self.min.p_cost, self.max.p_cost)
    }
}

fn check_range(name: &str, value: u32, min: u32, max: u32) -> Result<(), VaultError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(VaultError::KdfParamsOutOfRange(format!(
            "{name} = {value}, allowed {min}..={max}"
        )))
    }
}

/// The parsed vault header. Magic, version and KDF id are fixed for format
/// v2, so they are checked on parse and written on encode, not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VaultHeader {
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl VaultHeader {
    /// Canonical encoding; also the AEAD associated data.
    pub(crate) fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        let fields: [&[u8]; 8] = [
            &VAULT_MAGIC,
            &[VAULT_VERSION],
            &[KDF_ARGON2ID],
            &self.kdf.m_cost_kib.to_be_bytes(),
            &self.kdf.t_cost.to_be_bytes(),
            &self.kdf.p_cost.to_be_bytes(),
            &self.salt,
            &self.nonce,
        ];
        let mut offset = 0;
        for field in fields {
            let end = offset + field.len();
            // The field lengths add up to HEADER_LEN, so the range is in bounds.
            if let Some(slot) = out.get_mut(offset..end) {
                slot.copy_from_slice(field);
            }
            offset = end;
        }
        out
    }

    /// Parse the header at the start of `bytes` and return it with the
    /// ciphertext that follows.
    pub(crate) fn parse(bytes: &[u8]) -> Result<(Self, &[u8]), VaultError> {
        let mut reader = Reader { rest: bytes };
        let magic: [u8; 4] = reader.take().map_err(|_| VaultError::UnsupportedFormat)?;
        if magic != VAULT_MAGIC {
            return Err(VaultError::UnsupportedFormat);
        }
        let [version] = reader.take::<1>()?;
        if version != VAULT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        let [kdf_id] = reader.take::<1>()?;
        if kdf_id != KDF_ARGON2ID {
            return Err(VaultError::UnsupportedKdf(kdf_id));
        }
        let kdf = KdfParams {
            m_cost_kib: u32::from_be_bytes(reader.take()?),
            t_cost: u32::from_be_bytes(reader.take()?),
            p_cost: u32::from_be_bytes(reader.take()?),
        };
        let salt = reader.take()?;
        let nonce = reader.take()?;
        if reader.rest.len() < TAG_LEN {
            return Err(VaultError::Truncated);
        }
        Ok((Self { kdf, salt, nonce }, reader.rest))
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        let (head, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(VaultError::Truncated)?;
        self.rest = rest;
        Ok(*head)
    }
}

/// A vault as stored on disk: header plus ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultFile {
    pub header: VaultHeader,
    pub ciphertext: Vec<u8>,
}

impl VaultFile {
    /// The file bytes: encoded header, then ciphertext.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parse file bytes. Rejects anything that is not a v2 vault.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let (header, ciphertext) = VaultHeader::parse(bytes)?;
        Ok(Self {
            header,
            ciphertext: ciphertext.to_vec(),
        })
    }
}
