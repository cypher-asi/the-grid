//! HKDF-SHA-512 key derivation with v2 domain separation.
//!
//! Every label carries `zid:v2:` so keys derived by zid 0.3 can never equal
//! keys derived by the v1 (Ed25519 hybrid) scheme from the same NeuralKey.
//! All seeds and intermediate outputs are zeroized when dropped.

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::IdentitySigningKey;
use crate::keys::machine::MachineKeyPair;
use crate::keys::neural::NeuralKey;
use crate::types::{IdentityId, MachineId};

const IDENTITY_LABEL: &[u8] = b"zid:v2:identity";
const MACHINE_LABEL: &[u8] = b"zid:v2:machine";
const MACHINE_SIGN_LABEL: &[u8] = b"zid:v2:machine:sign";
const MACHINE_KEM_LABEL: &[u8] = b"zid:v2:machine:kem";

/// Derive an ML-DSA-87 [`IdentitySigningKey`] from a NeuralKey.
pub fn derive_identity_signing_key(
    nk: &NeuralKey,
    identity_id: IdentityId,
) -> Result<IdentitySigningKey, CryptoError> {
    let seed = hkdf_derive::<32>(
        nk.as_bytes(),
        &build_info(IDENTITY_LABEL, &[identity_id.as_bytes()]),
    )?;
    Ok(IdentitySigningKey::from_seed(&seed))
}

/// Derive a [`MachineKeyPair`] (ML-DSA-87 signing, ML-KEM-1024 encapsulation)
/// from a NeuralKey.
///
/// Two levels: a machine seed from the NeuralKey bound to identity, machine
/// and epoch, then one seed per algorithm from the machine seed.
pub fn derive_machine_keypair(
    nk: &NeuralKey,
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
) -> Result<MachineKeyPair, CryptoError> {
    let machine_seed = hkdf_derive::<32>(
        nk.as_bytes(),
        &build_info(
            MACHINE_LABEL,
            &[
                identity_id.as_bytes(),
                machine_id.as_bytes(),
                &epoch.to_be_bytes(),
            ],
        ),
    )?;

    let mid = machine_id.as_bytes();
    let sign_seed = hkdf_derive::<32>(
        machine_seed.as_ref(),
        &build_info(MACHINE_SIGN_LABEL, &[mid]),
    )?;
    let kem_seed = hkdf_derive::<64>(
        machine_seed.as_ref(),
        &build_info(MACHINE_KEM_LABEL, &[mid]),
    )?;

    Ok(MachineKeyPair::from_seeds(
        &sign_seed,
        &kem_seed,
        capabilities,
        epoch,
    ))
}

/// HKDF-SHA-512 extract-then-expand to `N` zeroizing bytes.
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
        let info = build_info(b"prefix:", &[b"aaa", b"bbb"]);
        assert_eq!(info, b"prefix:aaabbb");
    }

    #[test]
    fn labels_are_v2() {
        for label in [
            IDENTITY_LABEL,
            MACHINE_LABEL,
            MACHINE_SIGN_LABEL,
            MACHINE_KEM_LABEL,
        ] {
            assert!(label.starts_with(b"zid:v2:"));
        }
    }

    #[test]
    fn different_labels_give_different_keys() {
        let ikm = [0x5Au8; 32];
        let part = [0x01u8; 16];
        let labels = [
            IDENTITY_LABEL,
            MACHINE_LABEL,
            MACHINE_SIGN_LABEL,
            MACHINE_KEM_LABEL,
            b"cypher:id:identity:v1".as_slice(),
        ];
        let seeds: Vec<[u8; 32]> = labels
            .iter()
            .map(|label| *hkdf_derive::<32>(&ikm, &build_info(label, &[&part])).unwrap())
            .collect();
        for (i, a) in seeds.iter().enumerate() {
            for b in &seeds[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn identity_and_machine_keys_differ() {
        let nk = NeuralKey::from_bytes([0xAB; 32]);
        let id = IdentityId::new([1; 16]);
        let isk = derive_identity_signing_key(&nk, id).unwrap();
        let caps = MachineKeyCapabilities::SIGN;
        let mk = derive_machine_keypair(&nk, id, MachineId::new([1; 16]), 0, caps).unwrap();
        assert_ne!(isk.fingerprint(), mk.public_key().fingerprint());
    }

    #[test]
    fn hkdf_derive_is_deterministic_and_info_bound() {
        let a = hkdf_derive::<32>(b"ikm", b"info-a").unwrap();
        let a2 = hkdf_derive::<32>(b"ikm", b"info-a").unwrap();
        let b = hkdf_derive::<32>(b"ikm", b"info-b").unwrap();
        assert_eq!(*a, *a2);
        assert_ne!(*a, *b);
    }

    #[test]
    fn hkdf_is_sha512_not_sha256() {
        let ours = hkdf_derive::<32>(b"ikm", b"info").unwrap();
        let sha256 = {
            let hk = Hkdf::<sha2::Sha256>::new(None, b"ikm");
            let mut out = [0u8; 32];
            hk.expand(b"info", &mut out).unwrap();
            out
        };
        assert_ne!(*ours, sha256);
    }

    #[test]
    fn identity_key_derivation_deterministic() {
        let id = IdentityId::new([0x01u8; 16]);
        let k1 = derive_identity_signing_key(&NeuralKey::from_bytes([0xAB; 32]), id).unwrap();
        let k2 = derive_identity_signing_key(&NeuralKey::from_bytes([0xAB; 32]), id).unwrap();
        assert_eq!(k1.fingerprint(), k2.fingerprint());
    }

    #[test]
    fn different_identity_ids_produce_different_keys() {
        let nk = NeuralKey::from_bytes([0xAB; 32]);
        let k1 = derive_identity_signing_key(&nk, IdentityId::new([1; 16])).unwrap();
        let k2 = derive_identity_signing_key(&nk, IdentityId::new([2; 16])).unwrap();
        assert_ne!(k1.fingerprint(), k2.fingerprint());
    }
}
