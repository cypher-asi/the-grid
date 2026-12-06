//! Writer signatures on sector appends.
//!
//! A writer signs [`grid_core::append_signing_bytes`] with an ML-DSA-87 key
//! and attaches a [`WriterSignature`] (its verifying key plus the
//! signature). [`verify_append`] checks it and returns the writer's
//! fingerprint, which write policies compare against (for example the owner
//! of a ZID record).

use grid_core::{append_signing_bytes, ChannelMode, ProgramId, SectorId, WriterSignature};
use zid::{Fingerprint, IdentitySigningKey, IdentityVerifyingKey, MachineKeyPair, Signature};

use crate::CryptoError;

/// Something that can sign appends with an ML-DSA-87 key.
pub trait AppendSigner {
    /// Encoded verifying key ([`IdentityVerifyingKey::to_bytes`] format).
    fn writer_key(&self) -> Vec<u8>;
    /// Sign `msg`.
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

/// A machine key signs with its ML-DSA-87 half; its writer fingerprint is
/// the machine key's fingerprint.
impl AppendSigner for MachineKeyPair {
    fn writer_key(&self) -> Vec<u8> {
        self.public_key().signing_key().to_bytes()
    }

    fn sign(&self, msg: &[u8]) -> Result<Signature, zid::CryptoError> {
        MachineKeyPair::sign(self, msg)
    }
}

/// Sign one append.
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

    fn verify(writer: &WriterSignature) -> Result<Fingerprint, CryptoError> {
        verify_append(writer, &pid(1), &sid(2), ChannelMode::Encrypted, b"entry")
    }

    #[test]
    fn round_trip_returns_the_writer_fingerprint() {
        let key = identity(1);
        assert_eq!(verify(&signed(&key)).expect("verify"), key.fingerprint());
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
        let fingerprint = verify(&signed(&machine)).expect("verify");
        assert_eq!(fingerprint, machine.public_key().fingerprint());
    }

    #[test]
    fn any_changed_input_is_rejected() {
        let writer = signed(&identity(1));
        let cases = [
            verify_append(&writer, &pid(9), &sid(2), ChannelMode::Encrypted, b"entry"),
            verify_append(&writer, &pid(1), &sid(9), ChannelMode::Encrypted, b"entry"),
            verify_append(&writer, &pid(1), &sid(2), ChannelMode::Public, b"entry"),
            verify_append(&writer, &pid(1), &sid(2), ChannelMode::Encrypted, b"entrx"),
        ];
        for result in cases {
            assert!(matches!(result, Err(CryptoError::WriterSignatureInvalid)));
        }
    }

    #[test]
    fn another_key_or_malformed_bytes_are_rejected() {
        let mut swapped = signed(&identity(1));
        swapped.key = identity(2).verifying_key().to_bytes();
        assert!(matches!(
            verify(&swapped),
            Err(CryptoError::WriterSignatureInvalid)
        ));

        let mut short_key = signed(&identity(1));
        short_key.key.truncate(5);
        assert!(matches!(
            verify(&short_key),
            Err(CryptoError::MalformedWriter(_))
        ));

        let mut short_sig = signed(&identity(1));
        short_sig.signature.pop();
        assert!(matches!(
            verify(&short_sig),
            Err(CryptoError::MalformedWriter(_))
        ));
    }
}
