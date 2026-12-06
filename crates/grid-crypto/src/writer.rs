//! Writer signatures on sector appends.
//!
//! A writer signs [`grid_core::append_signing_bytes`] with its ML-DSA-87
//! key; the [`WriterSignature`] carries the encoded verifying key and the
//! encoded signature. Verification decodes both strictly, checks the
//! signature and returns the writer's [`Fingerprint`], which names the
//! writer (`did:zid:`) for the program's write policy.

use grid_core::{append_signing_bytes, ChannelMode, ProgramId, SectorId, WriterSignature};
use zid::{Fingerprint, IdentitySigningKey, IdentityVerifyingKey, MachineKeyPair, Signature};

use crate::CryptoError;

/// A key that can sign sector appends.
pub trait AppendSigner {
    /// The encoded `zid::IdentityVerifyingKey` (algorithm byte || ML-DSA-87
    /// verifying key) that verifies this signer's signatures.
    fn writer_key(&self) -> Vec<u8>;

    /// Sign `msg` with ML-DSA-87.
    fn sign(&self, msg: &[u8]) -> Result<Signature, zid::CryptoError>;
}

impl AppendSigner for IdentitySigningKey {
    fn writer_key(&self) -> Vec<u8> {
        self.verifying_key().to_bytes()
    }

    fn sign(&self, msg: &[u8]) -> Result<Signature, zid::CryptoError> {
        IdentitySigningKey::sign(self, msg)
    }
}

/// A machine key signs with its ML-DSA-87 key, encoded like an identity
/// key so the writer fingerprint equals `MachinePublicKey::fingerprint`.
impl AppendSigner for MachineKeyPair {
    fn writer_key(&self) -> Vec<u8> {
        self.public_key().signing_key().to_bytes()
    }

    fn sign(&self, msg: &[u8]) -> Result<Signature, zid::CryptoError> {
        MachineKeyPair::sign(self, msg)
    }
}

/// Sign one append: `entry` in `mode` at `(program_id, sector_id)`.
pub fn sign_append<S: AppendSigner + ?Sized>(
    signer: &S,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
) -> Result<WriterSignature, CryptoError> {
    let msg = append_signing_bytes(program_id, sector_id, mode, entry);
    let signature = signer.sign(&msg)?;
    Ok(WriterSignature {
        key: signer.writer_key(),
        signature: signature.to_bytes(),
    })
}

/// Verify a writer signature over one append and return the writer's
/// fingerprint.
///
/// Fails with [`CryptoError::MalformedWriter`] when the key or signature
/// does not decode strictly, and [`CryptoError::WriterSignatureInvalid`]
/// when the signature does not verify for these exact inputs.
pub fn verify_append(
    writer: &WriterSignature,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
) -> Result<Fingerprint, CryptoError> {
    let key = IdentityVerifyingKey::from_bytes(&writer.key)
        .map_err(|_| CryptoError::MalformedWriter("writer key"))?;
    let signature = Signature::from_bytes(&writer.signature)
        .map_err(|_| CryptoError::MalformedWriter("writer signature"))?;
    let msg = append_signing_bytes(program_id, sector_id, mode, entry);
    key.verify(&msg, &signature)
        .map_err(|_| CryptoError::WriterSignatureInvalid)?;
    Ok(key.fingerprint())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
    use zid::{IdentityId, MachineId, MachineKeyCapabilities};

    fn identity(seed: u8) -> IdentitySigningKey {
        derive_identity_signing_key_from_seed([seed; 32], IdentityId::new([seed; 16]))
            .expect("identity key")
    }

    fn pid(byte: u8) -> ProgramId {
        ProgramId::from([byte; 32])
    }

    fn sid(byte: u8) -> SectorId {
        SectorId::from_bytes(vec![byte; 32])
    }

    fn signed(signer: &dyn AppendSigner) -> WriterSignature {
        sign_append(signer, &pid(1), &sid(2), ChannelMode::Encrypted, b"entry").expect("sign")
    }

    #[test]
    fn round_trip_returns_the_writer_fingerprint() {
        let key = identity(1);
        let writer = signed(&key);
        let fingerprint =
            verify_append(&writer, &pid(1), &sid(2), ChannelMode::Encrypted, b"entry")
                .expect("verify");
        assert_eq!(fingerprint, key.fingerprint());
    }

    #[test]
    fn machine_key_signs_with_its_machine_fingerprint() {
        let machine = derive_machine_keypair_from_seed(
            [5; 32],
            IdentityId::new([5; 16]),
            MachineId::new([6; 16]),
            0,
            MachineKeyCapabilities::SIGN,
        )
        .expect("machine key");
        let writer = signed(&machine);
        let fingerprint =
            verify_append(&writer, &pid(1), &sid(2), ChannelMode::Encrypted, b"entry")
                .expect("verify");
        assert_eq!(fingerprint, machine.public_key().fingerprint());
    }

    #[test]
    fn any_change_is_rejected() {
        let writer = signed(&identity(1));
        let other_key = identity(2).verifying_key().to_bytes();
        let mut flipped_sig = writer.clone();
        flipped_sig.signature[20] ^= 0x01;
        let swapped_key = WriterSignature {
            key: other_key,
            signature: writer.signature.clone(),
        };
        let entry = b"entry".as_slice();
        let enc = ChannelMode::Encrypted;
        let cases: Vec<(&str, Result<Fingerprint, CryptoError>)> = vec![
            (
                "entry",
                verify_append(&writer, &pid(1), &sid(2), enc, b"entrY"),
            ),
            (
                "program",
                verify_append(&writer, &pid(9), &sid(2), enc, entry),
            ),
            (
                "sector",
                verify_append(&writer, &pid(1), &sid(9), enc, entry),
            ),
            (
                "mode",
                verify_append(&writer, &pid(1), &sid(2), ChannelMode::Public, entry),
            ),
            (
                "key",
                verify_append(&swapped_key, &pid(1), &sid(2), enc, entry),
            ),
            (
                "signature",
                verify_append(&flipped_sig, &pid(1), &sid(2), enc, entry),
            ),
        ];
        for (name, result) in cases {
            assert!(
                matches!(result, Err(CryptoError::WriterSignatureInvalid)),
                "{name}: {result:?}"
            );
        }
    }

    #[test]
    fn malformed_key_or_signature_is_rejected() {
        let writer = signed(&identity(1));
        let mut short_key = writer.clone();
        short_key.key.pop();
        let mut bad_alg = writer.clone();
        bad_alg.signature[0] = 0xFF;
        let mut long_sig = writer.clone();
        long_sig.signature.push(0);
        for bad in [short_key, bad_alg, long_sig] {
            let result = verify_append(&bad, &pid(1), &sid(2), ChannelMode::Encrypted, b"entry");
            assert!(
                matches!(result, Err(CryptoError::MalformedWriter(_))),
                "{result:?}"
            );
        }
    }
}
