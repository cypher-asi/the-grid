// One-shot producer. Compile ONLY as a test submodule of the frozen Grid
// binary's vault module (in a disposable copy). Never link the new consumer.
use super::{decrypt_vault, encrypt_vault, VaultPlaintext};
use grid_core::{encode_canonical, ChannelMode};
use grid_crypto::{sign_append, unwrap_sector_key, wrap_sector_key, SectorKey};
use grid_programs_zid::{sector_id_for_owner, ZidDescriptor, ZidMessage};
use std::{fs, io::Write, path::PathBuf};
use zid::{IdentityId, MachineId, MachineKeyCapabilities, NeuralKey};

#[test]
fn capture_frozen_grid() {
    // Refuse to replace an earlier capture, including randomized signatures.
    let out = PathBuf::from(std::env::var_os("GRID_CAPTURE_DIR").unwrap());
    fs::create_dir(&out).unwrap();
    let save = |name: &str, data: &[u8]| {
        fs::File::create_new(out.join(name))
            .unwrap()
            .write_all(data)
            .unwrap();
    };
    let plain = VaultPlaintext {
        root_key: std::array::from_fn(|i| (i * 97 + 13) as u8),
        identity_id: *b"zid-kat-identity",
        machine_id: *b"zid-kat-machine1",
        epoch: 0x0102_0304_0506_0708,
        capabilities: 0x27,
        node_key_seed: [0; 32],
    };
    let (vault, _) = encrypt_vault(&plain, "public-grid-fixture").unwrap();
    let (restored, _) = decrypt_vault(&vault, "public-grid-fixture").unwrap();
    assert_eq!(
        encode_canonical(&plain).unwrap(),
        encode_canonical(&restored).unwrap()
    );
    let root = NeuralKey::from_bytes(restored.root_key);
    let id = IdentityId::new(restored.identity_id);
    let identity = zid::derive_identity_signing_key(&root, id).unwrap();
    let derive = |epoch| {
        zid::derive_machine_keypair(
            &root,
            id,
            MachineId::new(restored.machine_id),
            epoch,
            MachineKeyCapabilities::from_bits(restored.capabilities).unwrap(),
        )
        .unwrap()
    };
    let machine = derive(restored.epoch);
    let sender = derive(restored.epoch + 1);
    // Independent expectations: legacy vectors from upstream's KAT files.
    let reference = PathBuf::from(std::env::var_os("ZID_VECTOR_DIR").unwrap());
    for (name, bytes) in [
        (
            "identity_verifying_key",
            identity.verifying_key().to_bytes(),
        ),
        ("machine_public_key", machine.public_key().to_bytes()),
    ] {
        let text = fs::read_to_string(reference.join(format!("{name}.hex"))).unwrap();
        let digits: String = text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .flat_map(str::split_whitespace)
            .collect();
        assert_eq!(bytes, hex::decode(digits).unwrap(), "{name}");
        save(&format!("{name}.bin"), &bytes);
    }
    let desc = ZidDescriptor::v1();
    let program = desc.program_id().unwrap();
    let sector = sector_id_for_owner(&identity.did());
    let msg = ZidMessage {
        owner_did: identity.did(),
        display_name: Some("Grid KAT".into()),
        owner_key: identity.verifying_key().to_bytes(),
        timestamp_ms: 1_700_000_000_000,
    };
    msg.verify_owner().unwrap();
    let record = msg.encode_canonical().unwrap();
    let writer = sign_append(&identity, &program, &sector, ChannelMode::Public, &record).unwrap();
    let key = SectorKey::from_bytes([0x42; 32]);
    let envelope =
        wrap_sector_key(&key, &sender, &machine.public_key(), &program, &sector).unwrap();
    let opened =
        unwrap_sector_key(&envelope, &machine, &sender.public_key(), &program, &sector).unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
    save("vault.zvlt", &vault);
    save("vault-plaintext.cbor", &encode_canonical(&plain).unwrap());
    save("descriptor.cbor", &desc.encode_canonical().unwrap());
    save("program-id.bin", program.as_bytes());
    save("owner-sector.bin", sector.as_bytes());
    save("zid-message.cbor", &record);
    save("append-writer.cbor", &encode_canonical(&writer).unwrap());
    save("envelope.cbor", &encode_canonical(&envelope).unwrap());
}
