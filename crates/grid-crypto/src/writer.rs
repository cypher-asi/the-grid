//! Versioned Grid append signatures. Legacy writer keys are tagged ZID
//! identity verifying keys (first byte 1). Current keys have a Grid header
//! `0 || 2 || role`, followed by the standalone key encoding. The entire
//! header and key are signed, including a machine's encapsulation key.

use grid_core::{append_signing_bytes, ChannelMode, ProgramId, SectorId, WriterSignature};
use zid::{
    Fingerprint, IdentitySigningKey, IdentityVerifyingKey, MachineKeyPair, MachinePublicKey,
    Signature, SigningContext, SigningRole,
};

use crate::CryptoError;

/// The signer of a current-format append. `sign` uses the Grid append context
/// for the declared role. The machine role publishes the full machine key.
pub trait AppendSigner {
    fn writer_key(&self) -> Vec<u8>;
    fn role(&self) -> SigningRole {
        SigningRole::Identity
    }
    fn sign(&self, msg: &[u8]) -> Result<Signature, zid::CryptoError>;
}

/// FIPS 204 context for a current append.
pub fn append_context(role: SigningRole) -> Result<SigningContext, zid::CryptoError> {
    SigningContext::new(role, "grid-append")
}

impl AppendSigner for IdentitySigningKey {
    fn writer_key(&self) -> Vec<u8> {
        self.verifying_key().to_bytes()
    }
    fn sign(&self, msg: &[u8]) -> Result<Signature, zid::CryptoError> {
        self.sign(&append_context(self.role())?, msg)
    }
}
impl AppendSigner for MachineKeyPair {
    fn writer_key(&self) -> Vec<u8> {
        self.public_key().to_bytes()
    }
    fn role(&self) -> SigningRole {
        SigningRole::Machine
    }
    fn sign(&self, msg: &[u8]) -> Result<Signature, zid::CryptoError> {
        self.sign(&append_context(self.role())?, msg)
    }
}

fn current_message(key: &[u8], append: &[u8]) -> Vec<u8> {
    [
        b"grid:writer:v2".as_slice(),
        &(key.len() as u64).to_be_bytes(),
        key,
        append,
    ]
    .concat()
}

pub fn sign_append<S: AppendSigner + ?Sized>(
    signer: &S,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
) -> Result<WriterSignature, CryptoError> {
    let role = match signer.role() {
        SigningRole::Identity => 1,
        SigningRole::Machine => 2,
        _ => return Err(CryptoError::MalformedWriter("unknown writer role")),
    };
    let mut key = vec![0, 2, role];
    key.extend(signer.writer_key());
    let append = append_signing_bytes(program_id, sector_id, mode, entry);
    let signature = signer.sign(&current_message(&key, &append))?.to_bytes();
    Ok(WriterSignature { key, signature })
}

/// A verified signer can still address its own historical v2 data. A legacy
/// signature, which did not authenticate the role or KEM key, never proves
/// ownership of a v3 identity.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedWriter {
    primary: Fingerprint,
    historical: Fingerprint,
}
impl VerifiedWriter {
    pub fn fingerprint(self) -> Fingerprint {
        self.primary
    }
    pub fn historical_fingerprint(self) -> Fingerprint {
        self.historical
    }
    pub fn matches(self, address: Fingerprint) -> bool {
        self.primary == address || self.historical == address
    }
}

pub fn verify_append_writer(
    writer: &WriterSignature,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
) -> Result<VerifiedWriter, CryptoError> {
    let sig = Signature::from_bytes(&writer.signature)
        .map_err(|_| CryptoError::MalformedWriter("writer signature"))?;
    let append = append_signing_bytes(program_id, sector_id, mode, entry);
    let invalid = |_| CryptoError::WriterSignatureInvalid;
    let bad_key = |_| CryptoError::MalformedWriter("writer key");
    let (primary, historical) = match writer.key.as_slice() {
        [0, 2, 1, encoded @ ..] => {
            let key = IdentityVerifyingKey::from_bytes(encoded).map_err(bad_key)?;
            key.verify(
                &append_context(SigningRole::Identity)?,
                &current_message(&writer.key, &append),
                &sig,
            )
            .map_err(invalid)?;
            (key.fingerprint(), key.fingerprint_v2())
        }
        [0, 2, 2, encoded @ ..] => {
            let key = MachinePublicKey::from_bytes(encoded).map_err(bad_key)?;
            key.verify(
                &append_context(SigningRole::Machine)?,
                &current_message(&writer.key, &append),
                &sig,
            )
            .map_err(invalid)?;
            (key.fingerprint(), key.fingerprint_v2())
        }
        [1, ..] => {
            let key = IdentityVerifyingKey::from_bytes(&writer.key).map_err(bad_key)?;
            key.verify_legacy(&append, &sig).map_err(invalid)?;
            (key.fingerprint_v2(), key.fingerprint_v2())
        }
        _ => return Err(CryptoError::MalformedWriter("writer key version or role")),
    };
    Ok(VerifiedWriter {
        primary,
        historical,
    })
}

pub fn verify_append(
    writer: &WriterSignature,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
) -> Result<Fingerprint, CryptoError> {
    verify_append_writer(writer, program_id, sector_id, mode, entry)
        .map(VerifiedWriter::fingerprint)
}
#[cfg(test)]
mod tests {
    use super::*;
    use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
    use zid::{IdentityId, MachineId, MachineKeyCapabilities};

    fn identity(seed: u8) -> IdentitySigningKey {
        derive_identity_signing_key_from_seed(&[seed; 32], IdentityId::new([seed; 16]))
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
            &[5; 32],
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
    fn current_signature_cannot_be_relabelled_as_legacy() {
        let owner = identity(7);
        let mut writer = signed(&owner);
        writer.key = owner.verifying_key().to_bytes();
        assert!(matches!(
            verify(&writer),
            Err(CryptoError::WriterSignatureInvalid)
        ));
    }

    #[test]
    fn machine_writer_authenticates_the_encapsulation_key_too() {
        let machine = |byte| {
            derive_machine_keypair_from_seed(
                &[byte; 32],
                IdentityId::new([1; 16]),
                MachineId::new([2; 16]),
                1,
                MachineKeyCapabilities::SIGN,
            )
            .unwrap()
        };
        let mut writer = signed(&machine(5));
        let other = signed(&machine(6));
        let kem = writer.key.len() - zid::ML_KEM_1024_ENCAPSULATION_KEY_LEN;
        writer.key[kem..].copy_from_slice(&other.key[kem..]);
        assert!(matches!(
            verify(&writer),
            Err(CryptoError::WriterSignatureInvalid)
        ));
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
        swapped.key = signed(&identity(2)).key;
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
