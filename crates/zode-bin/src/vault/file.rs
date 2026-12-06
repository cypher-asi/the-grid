//! Atomic, size-capped vault file I/O.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use chacha20poly1305::aead::OsRng;
use rand::RngCore;

use super::VaultError;

/// Largest vault file we will read or write (1 MiB).
pub(crate) const MAX_VAULT_FILE_LEN: u64 = 1024 * 1024;

/// Write `bytes` to `path` atomically: a fresh temp file in the same
/// directory (mode 0600 on Unix), fsync, rename over the target, then a
/// best-effort fsync of the directory.
pub(crate) fn save_vault(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if bytes.len() as u64 > MAX_VAULT_FILE_LEN {
        return Err(VaultError::TooLarge);
    }
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| VaultError::Io("vault path has no file name".into()))?;
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        file_name.to_string_lossy(),
        hex::encode(suffix)
    ));

    let result = write_synced(&tmp, bytes).and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(VaultError::Io(e.to_string()));
    }
    sync_dir(dir);
    Ok(())
}

fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
        tracing::warn!("failed to fsync vault directory {}: {e}", dir.display());
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

/// Read a vault file, refusing anything over [`MAX_VAULT_FILE_LEN`].
pub(crate) fn load_vault(path: &Path) -> Result<Vec<u8>, VaultError> {
    let file = File::open(path).map_err(|e| VaultError::Io(e.to_string()))?;
    let len = file
        .metadata()
        .map_err(|e| VaultError::Io(e.to_string()))?
        .len();
    if len > MAX_VAULT_FILE_LEN {
        return Err(VaultError::TooLarge);
    }
    let mut buf = Vec::new();
    file.take(MAX_VAULT_FILE_LEN + 1)
        .read_to_end(&mut buf)
        .map_err(|e| VaultError::Io(e.to_string()))?;
    if buf.len() as u64 > MAX_VAULT_FILE_LEN {
        return Err(VaultError::TooLarge);
    }
    Ok(buf)
}
