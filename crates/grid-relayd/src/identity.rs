//! Relay identity key storage.
//!
//! The key file holds the relay's long-term node key: exactly 32 bytes, the
//! raw ML-DSA-87 seed (`z2z::LocalSigner::from_seed`). The relay's node id
//! (and so its z2z address) follows from it. A file of any other length is
//! refused; that includes the libp2p protobuf keypairs of older releases.
//!
//! On Unix the file is kept owner-only:
//!
//! - a new key file is created with mode 0600 in the same call that creates
//!   it, so it is never readable by others, even briefly;
//! - directories created for it get mode 0700 at creation; existing
//!   directories are left alone;
//! - an existing key file with any group or other permission bits is
//!   tightened to 0600 before it is read, with a warning. If that fails (for
//!   example the file belongs to another user) startup fails.
//!
//! Modes set at creation are still subject to the process umask, which can
//! only remove bits. On other platforms the file is written with the
//! platform defaults.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use tracing::info;
use z2z::LocalSigner;
use zeroize::Zeroizing;

/// Length of the key file: one ML-DSA-87 seed.
pub(crate) const SEED_LEN: usize = 32;

/// Load the relay key from `path`, or generate a new seed and save it there
/// when the file does not exist.
pub(crate) fn load_or_generate_key(path: &Path) -> Result<LocalSigner> {
    if path.exists() {
        return load_key(path);
    }
    generate_key(path)
}

/// Load the relay key from an existing key file.
pub(crate) fn load_key(path: &Path) -> Result<LocalSigner> {
    restrict_existing_key_file(path)?;
    let seed = read_seed(path)?;
    let signer = LocalSigner::from_seed(&seed);
    info!(path = %path.display(), node_id = %signer.node_id(), "loaded relay key");
    Ok(signer)
}

fn read_seed(path: &Path) -> Result<Zeroizing<[u8; SEED_LEN]>> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("failed to open key file {}", path.display()))?;
    // Read one byte past a seed so an over-long file is caught without
    // reading all of it.
    let mut bytes = Zeroizing::new(Vec::with_capacity(SEED_LEN + 1));
    let limit = u64::try_from(SEED_LEN + 1).unwrap_or(u64::MAX);
    file.take(limit)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read key file {}", path.display()))?;
    if bytes.len() != SEED_LEN {
        let size = if bytes.len() > SEED_LEN {
            "more than 32 bytes".to_string()
        } else {
            format!("{} bytes", bytes.len())
        };
        anyhow::bail!(
            "key file {} holds {size}, not a 32-byte ML-DSA-87 seed; it is probably a \
             libp2p keypair from an older grid-relayd. Delete it and restart: the relay \
             creates a new identity, so its node id and z2z address change and zodes \
             need the new address",
            path.display()
        );
    }
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn generate_key(path: &Path) -> Result<LocalSigner> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    getrandom::fill(seed.as_mut())
        .map_err(|e| anyhow::anyhow!("failed to get OS randomness for the relay key: {e}"))?;
    if let Some(parent) = path.parent() {
        create_key_dir(parent)
            .with_context(|| format!("failed to create key directory {}", parent.display()))?;
    }
    write_new_key_file(path, seed.as_ref())
        .with_context(|| format!("failed to write key file {}", path.display()))?;
    let signer = LocalSigner::from_seed(&seed);
    info!(path = %path.display(), node_id = %signer.node_id(), "generated and saved new relay key");
    Ok(signer)
}

#[cfg(unix)]
fn create_key_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_key_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn write_new_key_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(not(unix))]
fn write_new_key_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(unix)]
fn restrict_existing_key_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = std::fs::metadata(path)
        .with_context(|| format!("failed to read permissions of {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 == 0 {
        return Ok(());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).with_context(|| {
        format!(
            "key file {} is readable by group or others and could not be restricted to 0600",
            path.display()
        )
    })?;
    tracing::warn!(
        path = %path.display(),
        old_mode = %format!("{:03o}", mode & 0o777),
        "key file was readable by group or others; restricted it to 0600"
    );
    Ok(())
}

#[cfg(not(unix))]
fn restrict_existing_key_file(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_generate_and_reload_stable_node_id() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("test-keypair");

        let k1 = load_or_generate_key(&key_path).expect("should generate key");
        assert!(key_path.exists(), "key file should be written");

        let k2 = load_or_generate_key(&key_path).expect("should reload key");
        assert_eq!(
            k1.node_id(),
            k2.node_id(),
            "node id should be stable across reloads"
        );
    }

    #[test]
    fn key_file_is_the_raw_seed() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("keypair");

        let key = load_or_generate_key(&key_path).expect("should generate key");
        let bytes = std::fs::read(&key_path).expect("read key file");
        assert_eq!(bytes.len(), SEED_LEN);
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&bytes);
        assert_eq!(LocalSigner::from_seed(&seed).node_id(), key.node_id());
    }

    #[test]
    fn existing_seed_file_is_used_as_is() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("keypair");
        std::fs::write(&key_path, [5u8; SEED_LEN]).expect("write seed");

        let key = load_or_generate_key(&key_path).expect("should load seed");
        assert_eq!(
            key.node_id(),
            LocalSigner::from_seed(&[5u8; SEED_LEN]).node_id()
        );
        assert_eq!(load_key(&key_path).expect("load").node_id(), key.node_id());
    }

    #[test]
    fn wrong_length_key_file_is_refused() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("keypair");
        // An Ed25519 libp2p protobuf keypair is 68 bytes.
        let mut old = vec![0x08, 0x01, 0x12, 0x40];
        old.extend_from_slice(&[0xab; 64]);
        for bytes in [
            old,
            vec![],
            vec![1u8; SEED_LEN - 1],
            vec![1u8; SEED_LEN + 1],
        ] {
            std::fs::write(&key_path, &bytes).expect("write key file");
            let err = load_or_generate_key(&key_path).expect_err("wrong length must fail");
            let msg = format!("{err:#}");
            assert!(msg.contains("not a 32-byte ML-DSA-87 seed"), "{msg}");
            assert!(msg.contains("Delete it and restart"), "{msg}");
            // The file is left alone for the operator.
            assert_eq!(std::fs::read(&key_path).expect("read"), bytes);
        }
    }

    #[test]
    fn load_key_does_not_create_a_file() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("missing");
        assert!(load_key(&key_path).is_err());
        assert!(!key_path.exists());
    }

    #[test]
    fn key_creates_parent_directories() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("deep").join("nested").join("keypair");

        load_or_generate_key(&key_path).expect("should create dirs and generate");
        assert!(key_path.exists());
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn new_key_file_and_created_dirs_are_owner_only() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let outer = dir.path().join("relay");
        let inner = outer.join("keys");
        let key_path = inner.join("keypair");

        load_or_generate_key(&key_path).expect("should generate key");

        assert_eq!(mode_of(&key_path), 0o600);
        assert_eq!(mode_of(&inner), 0o700);
        assert_eq!(mode_of(&outer), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn existing_parent_directory_mode_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let parent = dir.path().join("shared");
        std::fs::create_dir(&parent).expect("create parent");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))
            .expect("chmod parent");

        load_or_generate_key(&parent.join("keypair")).expect("should generate key");

        assert_eq!(mode_of(&parent), 0o755);
        assert_eq!(mode_of(&parent.join("keypair")), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_key_file_is_tightened_on_load() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("keypair");
        let k1 = load_or_generate_key(&key_path).expect("should generate key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen key file");

        let k2 = load_or_generate_key(&key_path).expect("should reload key");

        assert_eq!(mode_of(&key_path), 0o600);
        assert_eq!(k1.node_id(), k2.node_id());
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_key_file_mode_is_unchanged_on_load() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("keypair");
        load_or_generate_key(&key_path).expect("should generate key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400))
            .expect("make key read-only");

        load_or_generate_key(&key_path).expect("should reload key");

        assert_eq!(mode_of(&key_path), 0o400);
    }
}
