//! Relay identity keypair storage.
//!
//! The key file holds the relay's long-term libp2p private key. On Unix it is
//! kept owner-only:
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

use std::path::Path;

use anyhow::{Context, Result};
use libp2p::identity::Keypair;
use tracing::info;

/// Load the relay keypair from `path`, or generate and save a new Ed25519
/// keypair there when the file does not exist.
pub(crate) fn load_or_generate_keypair(path: &Path) -> Result<Keypair> {
    if path.exists() {
        return load_keypair(path);
    }
    generate_keypair(path)
}

fn load_keypair(path: &Path) -> Result<Keypair> {
    restrict_existing_key_file(path)?;
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read keypair from {}", path.display()))?;
    let kp = Keypair::from_protobuf_encoding(&bytes)
        .with_context(|| format!("failed to decode keypair from {}", path.display()))?;
    info!(path = %path.display(), peer_id = %kp.public().to_peer_id(), "loaded existing keypair");
    Ok(kp)
}

fn generate_keypair(path: &Path) -> Result<Keypair> {
    let kp = Keypair::generate_ed25519();
    if let Some(parent) = path.parent() {
        create_key_dir(parent)
            .with_context(|| format!("failed to create keypair directory {}", parent.display()))?;
    }
    let bytes = kp
        .to_protobuf_encoding()
        .context("failed to encode keypair")?;
    write_new_key_file(path, &bytes)
        .with_context(|| format!("failed to write keypair to {}", path.display()))?;
    info!(path = %path.display(), peer_id = %kp.public().to_peer_id(), "generated and saved new keypair");
    Ok(kp)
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
    std::fs::write(path, bytes)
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
            "keypair file {} is readable by group or others and could not be restricted to 0600",
            path.display()
        )
    })?;
    tracing::warn!(
        path = %path.display(),
        old_mode = %format!("{:03o}", mode & 0o777),
        "keypair file was readable by group or others; restricted it to 0600"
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
    fn keypair_generate_and_reload_stable_peer_id() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("test-keypair");

        let kp1 = load_or_generate_keypair(&key_path).expect("should generate keypair");
        assert!(key_path.exists(), "keypair file should be written");

        let kp2 = load_or_generate_keypair(&key_path).expect("should reload keypair");
        assert_eq!(
            kp1.public().to_peer_id(),
            kp2.public().to_peer_id(),
            "peer ID should be stable across reloads"
        );
    }

    #[test]
    fn keypair_creates_parent_directories() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("deep").join("nested").join("keypair");

        let kp = load_or_generate_keypair(&key_path).expect("should create dirs and generate");
        assert!(key_path.exists());
        assert!(!kp.public().to_peer_id().to_string().is_empty());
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

        load_or_generate_keypair(&key_path).expect("should generate keypair");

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

        load_or_generate_keypair(&parent.join("keypair")).expect("should generate keypair");

        assert_eq!(mode_of(&parent), 0o755);
        assert_eq!(mode_of(&parent.join("keypair")), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_key_file_is_tightened_on_load() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("keypair");
        let kp1 = load_or_generate_keypair(&key_path).expect("should generate keypair");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen key file");

        let kp2 = load_or_generate_keypair(&key_path).expect("should reload keypair");

        assert_eq!(mode_of(&key_path), 0o600);
        assert_eq!(kp1.public().to_peer_id(), kp2.public().to_peer_id());
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_key_file_mode_is_unchanged_on_load() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let key_path = dir.path().join("keypair");
        load_or_generate_keypair(&key_path).expect("should generate keypair");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400))
            .expect("make key read-only");

        load_or_generate_keypair(&key_path).expect("should reload keypair");

        assert_eq!(mode_of(&key_path), 0o400);
    }
}
