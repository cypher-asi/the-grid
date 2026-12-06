use super::crypto::{open_with_key, seal_with_key};
use super::header::{KdfBounds, KdfParams, VaultHeader, HEADER_LEN};
use super::*;

/// Cheap Argon2 parameters so the tests stay fast. Far below the production
/// minimum, so they only open with [`TEST_BOUNDS`].
const TEST_KDF: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

const TEST_BOUNDS: KdfBounds = KdfBounds {
    min: KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    },
    max: KdfBounds::PRODUCTION.max,
};

fn sample_plaintext() -> VaultPlaintext {
    VaultPlaintext {
        root_key: [0xab; 32],
        identity_id: [1u8; 16],
        machine_id: [2u8; 16],
        epoch: 42,
        capabilities: 0xff,
        libp2p_keypair: vec![3u8; 68],
    }
}

fn seal_test(password: &str) -> Vec<u8> {
    let (vault, _key) =
        encrypt_vault_with_params(&sample_plaintext(), password, TEST_KDF).expect("encrypt");
    vault.to_bytes()
}

fn open_test(bytes: &[u8], password: &str) -> Result<VaultPlaintext, VaultError> {
    let vault = VaultFile::from_bytes(bytes)?;
    SessionVaultKey::open(&vault, password, &TEST_BOUNDS).map(|(plaintext, _key)| plaintext)
}

fn assert_same(a: &VaultPlaintext, b: &VaultPlaintext) {
    assert_eq!(a.root_key, b.root_key);
    assert_eq!(a.identity_id, b.identity_id);
    assert_eq!(a.machine_id, b.machine_id);
    assert_eq!(a.epoch, b.epoch);
    assert_eq!(a.capabilities, b.capabilities);
    assert_eq!(a.libp2p_keypair, b.libp2p_keypair);
}

#[test]
fn round_trip() {
    let bytes = seal_test("hunter2");
    assert_eq!(bytes.get(..4), Some(&b"ZVLT"[..]));
    assert_eq!(bytes.get(4), Some(&2));
    let recovered = open_test(&bytes, "hunter2").expect("decrypt");
    assert_same(&recovered, &sample_plaintext());
}

#[test]
fn wrong_password_fails() {
    let bytes = seal_test("correct-password");
    let err = open_test(&bytes, "wrong-password").expect_err("must fail");
    assert!(matches!(err, VaultError::DecryptionFailed), "{err:?}");
}

#[test]
fn session_key_reseals_with_fresh_nonce_and_same_password() {
    let (first, key) =
        encrypt_vault_with_params(&sample_plaintext(), "pw", TEST_KDF).expect("encrypt");
    let mut updated = sample_plaintext();
    updated.epoch = 43;
    let second = key.seal(&updated).expect("reseal");

    assert_ne!(first.header.nonce, second.header.nonce);
    assert_eq!(first.header.salt, second.header.salt);
    let recovered = open_test(&second.to_bytes(), "pw").expect("decrypt");
    assert_eq!(recovered.epoch, 43);
}

#[test]
fn tampered_header_fields_fail() {
    type Check = fn(&VaultError) -> bool;
    let decrypt_failed: Check = |e| matches!(e, VaultError::DecryptionFailed);
    let cases: [(&str, usize, Check); 9] = [
        ("magic", 0, |e| matches!(e, VaultError::UnsupportedFormat)),
        ("version", 4, |e| {
            matches!(e, VaultError::UnsupportedVersion(0))
        }),
        ("kdf id", 5, |e| matches!(e, VaultError::UnsupportedKdf(3))),
        ("m_cost_kib", 9, decrypt_failed),
        ("t_cost", 13, decrypt_failed),
        ("p_cost", 17, decrypt_failed),
        ("salt", 18, decrypt_failed),
        ("nonce", 34, decrypt_failed),
        ("ciphertext", HEADER_LEN, decrypt_failed),
    ];
    let original = seal_test("pw");
    for (field, offset, check) in cases {
        let mut bytes = original.clone();
        bytes[offset] ^= 0x02;
        let err = open_test(&bytes, "pw").expect_err(field);
        assert!(check(&err), "{field}: unexpected error {err:?}");
    }
}

#[test]
fn header_is_bound_as_associated_data() {
    let key = [7u8; 32];
    let header = VaultHeader {
        kdf: TEST_KDF,
        salt: [1; 16],
        nonce: [2; 24],
    };
    let ciphertext = seal_with_key(&key, &header, &sample_plaintext()).expect("seal");
    assert!(open_with_key(&key, &header, &ciphertext).is_ok());

    // Same key and nonce: only the associated data differs.
    let mut other = header;
    other.kdf.t_cost += 1;
    let err = open_with_key(&key, &other, &ciphertext).expect_err("aad mismatch");
    assert!(matches!(err, VaultError::DecryptionFailed));
}

fn vault_with_kdf(kdf: KdfParams) -> VaultFile {
    VaultFile {
        header: VaultHeader {
            kdf,
            salt: [1; 16],
            nonce: [2; 24],
        },
        ciphertext: vec![0; 64],
    }
}

#[test]
fn out_of_range_kdf_params_rejected_before_argon2() {
    let d = KdfParams::DEFAULT;
    // The "too high" cases would allocate up to 4 TiB or spin for a very
    // long time if Argon2 ran, so a prompt error shows it did not.
    let cases = [
        KdfParams {
            m_cost_kib: 64 * 1024 - 1,
            ..d
        },
        KdfParams { t_cost: 1, ..d },
        KdfParams { p_cost: 0, ..d },
        KdfParams {
            m_cost_kib: u32::MAX,
            ..d
        },
        KdfParams { t_cost: 21, ..d },
        KdfParams { p_cost: 17, ..d },
    ];
    for kdf in cases {
        let err = decrypt_vault(&vault_with_kdf(kdf), "pw").expect_err("out of range");
        assert!(
            matches!(err, VaultError::KdfParamsOutOfRange(_)),
            "{kdf:?}: {err:?}"
        );
    }
}

#[test]
fn production_decrypt_rejects_weak_test_vault() {
    let vault = VaultFile::from_bytes(&seal_test("pw")).expect("parse");
    let err = decrypt_vault(&vault, "pw").expect_err("below minimum");
    assert!(matches!(err, VaultError::KdfParamsOutOfRange(_)), "{err:?}");
}

#[test]
fn defaults_are_the_named_constants_and_within_bounds() {
    assert_eq!(
        KdfParams::DEFAULT,
        KdfParams {
            m_cost_kib: 131_072,
            t_cost: 3,
            p_cost: 1,
        }
    );
    KdfBounds::PRODUCTION
        .check(&KdfParams::DEFAULT)
        .expect("defaults within production bounds");
}

#[test]
fn public_encrypt_vault_uses_default_params() {
    let (vault, key) = encrypt_vault(&sample_plaintext(), "pw").expect("encrypt");
    assert_eq!(vault.header.kdf, KdfParams::DEFAULT);
    assert_eq!(key.kdf(), KdfParams::DEFAULT);
}

/// The v1 on-disk layout: a CBOR map with salt, nonce and ciphertext.
#[derive(serde::Serialize)]
struct V1VaultFile {
    argon2_salt: [u8; 16],
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

#[test]
fn v1_vault_rejected_with_recovery_hint() {
    let v1 = V1VaultFile {
        argon2_salt: [5; 16],
        nonce: [6; 24],
        ciphertext: vec![7; 200],
    };
    let mut bytes = Vec::new();
    ciborium::into_writer(&v1, &mut bytes).expect("cbor");

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vault.enc");
    std::fs::write(&path, &bytes).expect("write");

    let err = load_vault(&path).expect_err("v1 must be rejected");
    assert!(matches!(err, VaultError::UnsupportedFormat), "{err:?}");
    let message = err.to_string();
    assert!(message.contains("older ZODE version"), "{message}");
    assert!(message.contains("shards"), "{message}");
}

#[test]
fn truncated_vault_rejected() {
    let bytes = seal_test("pw");
    for len in [0, 3, 10, HEADER_LEN, HEADER_LEN + 15] {
        assert!(VaultFile::from_bytes(&bytes[..len]).is_err(), "len {len}");
    }
}

#[test]
fn plaintext_debug_redacts_secrets() {
    let shown = format!("{:?}", sample_plaintext());
    assert!(shown.contains("REDACTED"), "{shown}");
    assert!(!shown.contains("171"), "root key bytes leaked: {shown}");
    assert!(!shown.contains(&hex::encode([0xab; 4])), "{shown}");
    assert!(!shown.contains("[3, 3"), "libp2p key leaked: {shown}");

    let (_, key) = encrypt_vault_with_params(&sample_plaintext(), "pw", TEST_KDF).expect("encrypt");
    assert!(format!("{key:?}").contains("REDACTED"));
}

#[test]
fn save_and_load_round_trip_replaces_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vault.enc");
    std::fs::write(&path, b"old").expect("seed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(&path, perms).expect("chmod");
    }

    let (vault, _key) =
        encrypt_vault_with_params(&sample_plaintext(), "pw", TEST_KDF).expect("encrypt");
    save_vault(&path, &vault).expect("save");

    assert_eq!(load_vault(&path).expect("load"), vault);
    assert!(!super::file::temp_path(&path).exists());
}

#[cfg(unix)]
#[test]
fn saved_vault_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vault.enc");
    let (vault, _key) =
        encrypt_vault_with_params(&sample_plaintext(), "pw", TEST_KDF).expect("encrypt");
    save_vault(&path, &vault).expect("save");
    let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn exported_shares_recover_the_root_key() {
    use super::root_key::{export_shares, root_key_from_shares, SHARE_THRESHOLD, SHARE_TOTAL};
    let root = zid::NeuralKey::from_bytes([0x5a; 32]);

    let first = export_shares(&root).expect("export");
    let second = export_shares(&root).expect("export");
    assert_eq!(first.len(), SHARE_TOTAL);
    assert_ne!(
        first[0].to_hex(),
        second[0].to_hex(),
        "exports are independent"
    );

    let recovered = root_key_from_shares(&first[2..2 + SHARE_THRESHOLD]).expect("combine");
    assert_eq!(recovered.as_bytes(), root.as_bytes());
}
