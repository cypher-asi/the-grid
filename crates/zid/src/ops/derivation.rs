//! HKDF-SHA-512 key derivation with v2 domain separation labels.
//!
//! - identity seed (32 B): `HKDF(nk, "zid:v2:identity" || identity_id)`
//! - machine seed (32 B): `HKDF(nk, "zid:v2:machine" || identity_id || machine_id || epoch_be)`
//! - machine sign seed (32 B): `HKDF(machine_seed, "zid:v2:machine:sign" || machine_id)`
//! - machine KEM seed (64 B, `d || z`): `HKDF(machine_seed, "zid:v2:machine:kem" || machine_id)`

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::IdentitySigningKey;
use crate::keys::machine::MachineKeyPair;
use crate::keys::neural::NeuralKey;
use crate::types::{IdentityId, MachineId};

pub(crate) const LABEL_IDENTITY: &[u8] = b"zid:v2:identity";
pub(crate) const LABEL_MACHINE: &[u8] = b"zid:v2:machine";
pub(crate) const LABEL_MACHINE_SIGN: &[u8] = b"zid:v2:machine:sign";
pub(crate) const LABEL_MACHINE_KEM: &[u8] = b"zid:v2:machine:kem";

/// Derive an [`IdentitySigningKey`] (ML-DSA-87) from a NeuralKey.
pub(crate) fn derive_identity_signing_key(
    nk: &NeuralKey,
    identity_id: IdentityId,
) -> Result<IdentitySigningKey, CryptoError> {
    let seed: Zeroizing<[u8; 32]> = hkdf_derive(
        nk.as_bytes(),
        &build_info(LABEL_IDENTITY, &[identity_id.as_bytes()]),
    )?;
    Ok(IdentitySigningKey::from_seed(&seed))
}

/// Derive a [`MachineKeyPair`] (ML-DSA-87 + ML-KEM-1024) from a NeuralKey.
///
/// Two levels: a machine seed bound to identity, machine and epoch, then
/// one seed per algorithm bound to the machine id.
pub(crate) fn derive_machine_keypair(
    nk: &NeuralKey,
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
) -> Result<MachineKeyPair, CryptoError> {
    let epoch_be = epoch.to_be_bytes();
    let machine_seed: Zeroizing<[u8; 32]> = hkdf_derive(
        nk.as_bytes(),
        &build_info(
            LABEL_MACHINE,
            &[identity_id.as_bytes(), machine_id.as_bytes(), &epoch_be],
        ),
    )?;
    let mid = machine_id.as_bytes();
    let sign_seed: Zeroizing<[u8; 32]> = hkdf_derive(
        machine_seed.as_ref(),
        &build_info(LABEL_MACHINE_SIGN, &[mid]),
    )?;
    let kem_seed: Zeroizing<[u8; 64]> = hkdf_derive(
        machine_seed.as_ref(),
        &build_info(LABEL_MACHINE_KEM, &[mid]),
    )?;
    Ok(MachineKeyPair::from_seeds(
        &sign_seed,
        &kem_seed,
        capabilities,
        epoch,
    ))
}

/// HKDF-SHA-512 extract (no salt) then expand to `N` zeroized bytes.
pub(crate) fn hkdf_derive<const N: usize>(
    ikm: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let hk = Hkdf::<Sha512>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; N]);
    hk.expand(info, out.as_mut())
        .map_err(|_| CryptoError::HkdfExpandFailed)?;
    Ok(out)
}

fn build_info(prefix: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let len = prefix.len() + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut info = Vec::with_capacity(len);
    info.extend_from_slice(prefix);
    for part in parts {
        info.extend_from_slice(part);
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_info_concatenates_prefix_and_parts() {
        assert_eq!(build_info(b"prefix:", &[b"aaa", b"bbb"]), b"prefix:aaabbb");
        assert_eq!(build_info(b"only", &[]), b"only");
    }

    #[test]
    fn hkdf_is_deterministic_and_label_separated() {
        let a: Zeroizing<[u8; 32]> = hkdf_derive(b"ikm", b"info-a").unwrap();
        let a2: Zeroizing<[u8; 32]> = hkdf_derive(b"ikm", b"info-a").unwrap();
        let b: Zeroizing<[u8; 32]> = hkdf_derive(b"ikm", b"info-b").unwrap();
        assert_eq!(*a, *a2);
        assert_ne!(*a, *b);
    }

    #[test]
    fn labels_are_distinct() {
        let labels = [
            LABEL_IDENTITY,
            LABEL_MACHINE,
            LABEL_MACHINE_SIGN,
            LABEL_MACHINE_KEM,
        ];
        for (i, a) in labels.iter().enumerate() {
            for b in &labels[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn identity_derivation_is_deterministic_and_id_bound() {
        let nk = NeuralKey::from_bytes([0xAB; 32]);
        let id_a = IdentityId::new([1; 16]);
        let id_b = IdentityId::new([2; 16]);
        let k1 = derive_identity_signing_key(&nk, id_a).unwrap();
        let k2 = derive_identity_signing_key(&nk, id_a).unwrap();
        let k3 = derive_identity_signing_key(&nk, id_b).unwrap();
        assert_eq!(k1.fingerprint(), k2.fingerprint());
        assert_ne!(k1.fingerprint(), k3.fingerprint());
    }
}
