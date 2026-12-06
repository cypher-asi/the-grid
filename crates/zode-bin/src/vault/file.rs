//! Reading and writing vault files.
//!
//! A vault is written to a fresh owner-only (0600 on Unix) temporary file
//! next to its final path, synced, then renamed into place. Readers never see
//! a half-written vault, and a crash mid-write leaves the old vault intact.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::header::VaultFile;
use super::VaultError;

/// Largest vault file accepted on load. A real vault is a few hundred bytes.
const MAX_VAULT_FILE_LEN: u64 = 1024 * 1024;

/// Write `vault` to `path` atomically with owner-only permissions.
pub(crate) fn save_vault(path: &Path, vault: &VaultFile) -> Result<(), VaultError> {
    let io_err =
        |what: &str, e: std::io::Error| VaultError::Io(format!("{what} {}: {e}", path.display()));
    let tmp = temp_path(path);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err("remove stale temp file for", e)),
    }
    let mut file = owner_only_options()
        .open(&tmp)
        .map_err(|e| io_err("create temp file for", e))?;
    file.write_all(&vault.to_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err("write temp file for", e))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| io_err("rename temp file to", e))
}

/// Read and parse the vault at `path`.
pub(crate) fn load_vault(path: &Path) -> Result<VaultFile, VaultError> {
    let io_err = |e: std::io::Error| VaultError::Io(format!("read {}: {e}", path.display()));
    let file = std::fs::File::open(path).map_err(io_err)?;
    let mut data = Vec::new();
    file.take(MAX_VAULT_FILE_LEN + 1)
        .read_to_end(&mut data)
        .map_err(io_err)?;
    if data.len() as u64 > MAX_VAULT_FILE_LEN {
        return Err(VaultError::Io(format!(
            "{} is larger than {MAX_VAULT_FILE_LEN} bytes",
            path.display()
        )));
    }
    VaultFile::from_bytes(&data)
}

pub(super) fn temp_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    path.with_file_name(name)
}

fn owner_only_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}
