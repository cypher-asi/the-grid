use super::format::{
    KdfLimits, VaultHeader, DEFAULT_M_COST_KIB, DEFAULT_P_COST, DEFAULT_T_COST, HEADER_LEN, MAGIC,
};
use super::*;

/// Cheap parameters so tests do not run 128 MiB Argon2 each time.
const CHEAP: KdfParams = KdfParams {
    m_cost_kib: 16,
    t_cost: 1,
    p_cost: 1,
};

/// Limits that accept [`CHEAP`] (and slightly larger values for tamper tests).
const TEST_LIMITS: KdfLimits = KdfLimits {
    min_m_cost_kib: 8,
    max_m_cost_kib: 64,
    min_t_cost: 1,
    max_t_cost: 4,
    min_p_cost: 1,
    max_p_cost: 2,
};

const PASSWORD: &str = "hunter2";

fn sample_plaintext() -> VaultPlaintext {
    VaultPlaintext {
        root_key: [0x5a; 32],
        identity_id: [1u8; 16],
        machine_id: [2u8; 16],
        epoch: 42,
        capabilities: 0xff,
        node_key_seed: [3u8; 32],
    }
}

fn sealed() -> Vec<u8> {
    let (bytes, _key) = encrypt_vault_with_params(&sample_plaintext(), PASSWORD, CHEAP).unwrap();
    bytes
}

fn open(bytes: &[u8], password: &str) -> Result<(VaultPlaintext, SessionVaultKey), VaultError> {
    decrypt_vault_with_limits(bytes, password, &TEST_LIMITS)
}

fn assert_same(a: &VaultPlaintext, b: &VaultPlaintext) {
    assert_eq!(a.root_key, b.root_key);
    assert_eq!(a.identity_id, b.identity_id);
    assert_eq!(a.machine_id, b.machine_id);
    assert_eq!(a.epoch, b.epoch);
    assert_eq!(a.capabilities, b.capabilities);
    assert_eq!(a.node_key_seed, b.node_key_seed);
}

#[test]
fn round_trip() {
    let bytes = sealed();
    let (pt, key) = open(&bytes, PASSWORD).unwrap();
    assert_same(&pt, &sample_plaintext());
    assert_eq!(key.params(), CHEAP);
}

#[test]
fn reseal_with_session_key_uses_fresh_nonce() {
    let bytes = sealed();
    let (pt, key) = open(&bytes, PASSWORD).unwrap();
    let resealed = key.seal(&pt).unwrap();
    assert_eq!(bytes[..HEADER_LEN - 24], resealed[..HEADER_LEN - 24]);
    assert_ne!(
        bytes[HEADER_LEN - 24..HEADER_LEN],
        resealed[HEADER_LEN - 24..HEADER_LEN]
    );
    let (again, _) = open(&resealed, PASSWORD).unwrap();
    assert_same(&again, &sample_plaintext());
}

#[test]
fn wrong_password_fails() {
    let bytes = sealed();
    assert!(matches!(
        open(&bytes, "wrong-password"),
        Err(VaultError::DecryptionFailed)
    ));
}

#[test]
fn tampering_each_header_field_fails() {
    let bytes = sealed();
    // (field, byte offset, replacement) — every edit stays within the test
    // limits where the field is a cost parameter, so the failure comes
    // from the AEAD (header bound as associated data) or the parser.
    let cases: &[(&str, usize, u8)] = &[
        ("magic", 0, b'X'),
        ("version", 4, 1),
        ("version v2", 4, 2),
        ("kdf id", 5, 2),
        ("m_cost", 9, 32),
        ("t_cost", 13, 2),
        ("p_cost", 17, 2),
        ("salt", 18, 0),
        ("salt end", 33, 0),
        ("nonce", 34, 0),
        ("nonce end", 57, 0),
    ];
    for &(field, off, value) in cases {
        let mut tampered = bytes.clone();
        tampered[off] = if tampered[off] == value {
            value ^ 1
        } else {
            value
        };
        let err = open(&tampered, PASSWORD).err();
        assert!(err.is_some(), "tampering {field} must fail");
        let expected_aead = matches!(err, Some(VaultError::DecryptionFailed));
        match field {
            "magic" => assert!(matches!(err, Some(VaultError::UnsupportedFormat))),
            "version" => assert!(matches!(err, Some(VaultError::UnsupportedVersion(1)))),
            "version v2" => assert!(matches!(err, Some(VaultError::UnsupportedVersion(2)))),
            "kdf id" => assert!(matches!(err, Some(VaultError::UnsupportedKdf(2)))),
            _ => assert!(expected_aead, "tampering {field}: {err:?}"),
        }
    }
    // Ciphertext tampering is caught too.
    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        open(&tampered, PASSWORD),
        Err(VaultError::DecryptionFailed)
    ));
}

fn with_params(m: u32, t: u32, p: u32) -> Vec<u8> {
    let mut bytes = sealed();
    let header = VaultHeader {
        params: KdfParams {
            m_cost_kib: m,
            t_cost: t,
            p_cost: p,
        },
        salt: [0u8; 16],
        nonce: [0u8; 24],
    }
    .encode();
    bytes[..HEADER_LEN].copy_from_slice(&header);
    bytes
}

#[test]
fn out_of_range_params_rejected_before_argon2() {
    let cases = [
        (MIN_M - 1, 3, 1),
        (MAX_M + 1, 3, 1),
        // u32::MAX KiB would need ~4 TiB if Argon2 ever ran.
        (u32::MAX, 3, 1),
        (DEFAULT_M_COST_KIB, 1, 1),
        (DEFAULT_M_COST_KIB, 21, 1),
        (DEFAULT_M_COST_KIB, u32::MAX, 1),
        (DEFAULT_M_COST_KIB, 3, 0),
        (DEFAULT_M_COST_KIB, 3, 17),
    ];
    for (m, t, p) in cases {
        let bytes = with_params(m, t, p);
        let started = std::time::Instant::now();
        let err = decrypt_vault(&bytes, PASSWORD).err();
        assert!(
            matches!(err, Some(VaultError::InvalidParams(_))),
            "m={m} t={t} p={p}: {err:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}

const MIN_M: u32 = super::format::MIN_M_COST_KIB;
const MAX_M: u32 = super::format::MAX_M_COST_KIB;

#[test]
fn truncated_vault_rejected() {
    let bytes = sealed();
    assert!(matches!(
        open(&bytes[..HEADER_LEN], PASSWORD),
        Err(VaultError::Truncated)
    ));
    assert!(matches!(
        open(&bytes[..2], PASSWORD),
        Err(VaultError::UnsupportedFormat)
    ));
}

/// The v1 on-disk layout: a CBOR map of salt, nonce and ciphertext.
#[derive(serde::Serialize)]
struct V1VaultFile {
    argon2_salt: [u8; 16],
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

#[test]
fn v1_vault_rejected_with_recovery_hint() {
    let v1 = V1VaultFile {
        argon2_salt: [7u8; 16],
        nonce: [8u8; 24],
        ciphertext: vec![9u8; 200],
    };
    let mut bytes = Vec::new();
    ciborium::into_writer(&v1, &mut bytes).unwrap();
    let err = decrypt_vault(&bytes, PASSWORD).unwrap_err();
    assert!(matches!(err, VaultError::UnsupportedFormat));
    let msg = err.to_string();
    assert!(
        msg.contains("recover your identity from your Shamir shares"),
        "{msg}"
    );

    // A ZVLT file with an older version byte gets the same advice.
    let mut old = sealed();
    old[4] = 1;
    let msg = decrypt_vault(&old, PASSWORD).unwrap_err().to_string();
    assert!(msg.contains("Shamir shares"), "{msg}");
}

#[test]
fn v2_vault_rejected_with_recovery_hint() {
    // v2 had the same header layout but sealed a libp2p keypair.
    let mut v2 = sealed();
    v2[4] = 2;
    let err = decrypt_vault(&v2, PASSWORD).unwrap_err();
    assert!(matches!(err, VaultError::UnsupportedVersion(2)));
    let msg = err.to_string();
    assert!(msg.contains("older version"), "{msg}");
    assert!(
        msg.contains("recover your identity from your Shamir shares"),
        "{msg}"
    );
}

#[test]
fn unset_node_key_seed_is_none() {
    let mut pt = sample_plaintext();
    assert_eq!(pt.node_key_seed(), Some(&[3u8; 32]));
    pt.node_key_seed = [0u8; 32];
    assert!(pt.node_key_seed().is_none());
}

#[test]
fn node_key_seed_round_trips_to_same_node_id() {
    let key = keys::generate_node_key().unwrap();
    let mut pt = sample_plaintext();
    pt.node_key_seed = *key.seed();
    let (bytes, _) = encrypt_vault_with_params(&pt, PASSWORD, CHEAP).unwrap();
    let (opened, _) = open(&bytes, PASSWORD).unwrap();
    let seed = opened.node_key_seed().unwrap();
    let rebuilt = keys::node_key_from_seed(seed).unwrap();
    assert_eq!(rebuilt.node_id(), key.node_id());
}

#[test]
fn debug_redacts_secrets() {
    let pt = sample_plaintext();
    let dbg = format!("{pt:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("90"), "root key byte 0x5a (90) leaked: {dbg}");
    assert!(!dbg.to_lowercase().contains("5a5a"), "{dbg}");
    assert!(!dbg.contains("0303") && !dbg.contains("[3, 3"), "{dbg}");
    let (_, key) = encrypt_vault_with_params(&pt, PASSWORD, CHEAP).unwrap();
    assert!(format!("{key:?}").contains("[REDACTED]"));
}

#[test]
fn public_path_writes_default_params() {
    let (bytes, key) = encrypt_vault(&sample_plaintext(), PASSWORD).unwrap();
    assert_eq!(&bytes[..4], &MAGIC);
    assert_eq!(bytes[4], 3);
    assert_eq!(bytes[5], 1);
    assert_eq!(bytes[6..10], DEFAULT_M_COST_KIB.to_be_bytes());
    assert_eq!(bytes[10..14], DEFAULT_T_COST.to_be_bytes());
    assert_eq!(bytes[14..18], DEFAULT_P_COST.to_be_bytes());
    assert_eq!(DEFAULT_M_COST_KIB, 131_072);
    assert_eq!(DEFAULT_T_COST, 3);
    assert_eq!(DEFAULT_P_COST, 1);
    assert_eq!(key.params(), KdfParams::DEFAULT);
    // Opening with the production limits succeeds via the session key path.
    let (header, header_bytes, ct) = VaultHeader::parse(&bytes, &KdfLimits::PRODUCTION).unwrap();
    let pt = key.open(header_bytes, &header.nonce, ct).unwrap();
    assert_same(&pt, &sample_plaintext());
}

#[test]
fn save_and_load_round_trip() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("vault.enc");
    let bytes = sealed();
    save_vault(&path, &bytes).unwrap();
    // Overwrite atomically.
    save_vault(&path, &bytes).unwrap();
    assert_eq!(load_vault(&path).unwrap(), bytes);
    let leftovers = std::fs::read_dir(tmp.path()).unwrap().count();
    assert_eq!(leftovers, 1, "temp files must not be left behind");
}

#[test]
fn load_rejects_oversized_file() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("vault.enc");
    std::fs::write(&path, vec![0u8; 1024 * 1024 + 1]).unwrap();
    assert!(matches!(load_vault(&path), Err(VaultError::TooLarge)));
}

#[cfg(unix)]
#[test]
fn saved_file_mode_is_0600() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("vault.enc");
    save_vault(&path, &sealed()).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn export_and_recover_root_key() {
    let nk = zid::NeuralKey::generate().unwrap();
    let shares = export_shares(&nk).unwrap();
    assert_eq!(shares.len(), SHARE_COUNT);
    let recovered = recover_root_key(&shares[..SHARE_THRESHOLD]).unwrap();
    assert_eq!(recovered.as_bytes(), nk.as_bytes());
}

#[test]
fn opens_stored_pre_pin_vault_with_original_did() {
    let bytes = include_bytes!("../../../../tests/fixtures/pre-pin/records/vault.zvlt");
    let (vault, _) = super::decrypt_vault(bytes, "public-grid-fixture").unwrap();
    let owner = zid::derive_identity_signing_key(
        &zid::NeuralKey::from_bytes(&vault.root_key),
        zid::IdentityId::new(vault.identity_id),
    )
    .unwrap();
    assert_eq!(
        owner.fingerprint_v2().to_did(),
        "did:zid:BZ2nC9N8C3UWwT27YbhiyMPhMspdcDWQhz3jwbX5UioC"
    );
}
