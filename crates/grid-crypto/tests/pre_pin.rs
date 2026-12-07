use serde::{Deserialize, Serialize};
use zid::{IdentityId, MachineId, MachineKeyCapabilities, NeuralKey};

const RECORD: &str = include_str!("../../../tests/fixtures/pre-pin/vault-identity.txt");

fn field(name: &str) -> &str {
    RECORD
        .lines()
        .filter_map(|s| s.split_once('='))
        .find(|(k, _)| *k == name)
        .unwrap()
        .1
}

fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    assert_eq!(digits.len() % 2, 0);
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

// Consumer-side wire view. VaultPlaintext is private to the zode binary.
#[derive(Serialize, Deserialize)]
struct VaultRecord {
    root_key: [u8; 32],
    identity_id: [u8; 16],
    machine_id: [u8; 16],
    epoch: u64,
    capabilities: u32,
    node_key_seed: [u8; 32],
}

#[test]
fn historical_vault_recovers_reference_identifiers() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let bytes =
                include_bytes!("../../../tests/fixtures/pre-pin/records/vault-plaintext.cbor");
            let v: VaultRecord = grid_core::decode_canonical(bytes).unwrap();
            assert_eq!(v.root_key.as_slice(), hex(field("root_key")));
            assert_eq!(v.identity_id.as_slice(), field("identity_id").as_bytes());
            assert_eq!(v.machine_id.as_slice(), field("machine_id").as_bytes());
            assert_eq!(v.epoch, field("epoch").parse::<u64>().unwrap());
            assert_eq!(
                v.capabilities,
                field("capabilities").parse::<u32>().unwrap()
            );
            assert_eq!(v.node_key_seed.as_slice(), hex(field("node_key_seed")));
            let root = NeuralKey::from_bytes(&v.root_key);
            let id = IdentityId::new(v.identity_id);
            let identity = zid::derive_identity_signing_key(&root, id).unwrap();
            let machine = zid::derive_machine_keypair(
                &root,
                id,
                MachineId::new(v.machine_id),
                v.epoch,
                MachineKeyCapabilities::from_bits(v.capabilities).unwrap(),
            )
            .unwrap();
            // Current issuance is v3. A stored Grid locator must resolve through
            // the legacy read API, not by comparing it to a newly issued DID.
            let owner = identity.verifying_key().fingerprint_v2();
            let device = machine.public_key().fingerprint_v2();
            assert_eq!(owner.to_did(), field("identity_did"));
            assert_eq!(device.to_did(), field("machine_did"));
            assert_eq!(owner.as_bytes(), hex(field("identity_fingerprint")));
            assert_eq!(device.as_bytes(), hex(field("machine_fingerprint")));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn historical_zid_descriptor() {
    #[derive(Serialize, Deserialize)]
    struct Descriptor {
        name: String,
        version: u32,
        proof_required: bool,
    }
    let bytes = include_bytes!("../../../tests/fixtures/pre-pin/records/descriptor.cbor");
    let descriptor: Descriptor = grid_core::decode_canonical(bytes).unwrap();
    assert_eq!(descriptor.name, "zid");
    assert_eq!(descriptor.version, 1);
    assert!(!descriptor.proof_required);
}

#[test]
fn frozen_append_and_envelope_remain_readable() {
    use grid_core::{decode_canonical, ChannelMode, ProgramId, SectorId};
    use grid_crypto::{unwrap_sector_key, verify_append_writer, KeyEnvelopeEntry};
    macro_rules! record {
        ($name:literal) => {
            include_bytes!(concat!("../../../tests/fixtures/pre-pin/records/", $name))
        };
    }
    let vault: VaultRecord = decode_canonical(record!("vault-plaintext.cbor")).unwrap();
    let root = NeuralKey::from_bytes(&vault.root_key);
    let id = IdentityId::new(vault.identity_id);
    let derive = |epoch| {
        zid::derive_machine_keypair(
            &root,
            id,
            MachineId::new(vault.machine_id),
            epoch,
            MachineKeyCapabilities::from_bits(vault.capabilities).unwrap(),
        )
        .unwrap()
    };
    let recipient = derive(vault.epoch);
    let sender = derive(vault.epoch + 1);
    assert_eq!(
        zid::MachinePublicKeyV1::from_bytes(record!("machine_public_key.bin"))
            .unwrap()
            .into_key(),
        recipient.public_key()
    );
    let identity = zid::derive_identity_signing_key(&root, id).unwrap();
    assert_eq!(
        identity.verifying_key().to_bytes(),
        record!("identity_verifying_key.bin")
    );
    let program = ProgramId::from(*record!("program-id.bin"));
    let sector = SectorId::from_bytes(record!("owner-sector.bin").to_vec());
    let writer = decode_canonical(record!("append-writer.cbor")).unwrap();
    let verified = verify_append_writer(
        &writer,
        &program,
        &sector,
        ChannelMode::Public,
        record!("zid-message.cbor"),
    )
    .unwrap();
    assert_eq!(verified.fingerprint(), identity.fingerprint_v2());
    assert!(!verified.matches(identity.fingerprint()));
    let envelope: KeyEnvelopeEntry = decode_canonical(record!("envelope.cbor")).unwrap();
    let recovered = unwrap_sector_key(
        &envelope,
        &recipient,
        &sender.public_key(),
        &program,
        &sector,
    )
    .unwrap();
    assert_eq!(recovered.as_bytes(), &[0x42; 32]);
}
