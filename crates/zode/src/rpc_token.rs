//! The RPC token file.
//!
//! Like bitcoind's cookie file: the RPC server's bearer token is written to
//! `<data_dir>/rpc.token` so that local clients run by the same user can
//! read it. The file is owner-only (0600) on Unix. It is written to a fresh
//! temporary file first and renamed into place, so it is never readable by
//! others even for a moment, and a stale file with loose permissions is
//! replaced rather than reused.

use std::io::Write;
use std::path::{Path, PathBuf};

/// File name of the RPC token inside the Zode data directory.
pub(crate) const RPC_TOKEN_FILE: &str = "rpc.token";

/// Write `token` to `path` with owner-only permissions.
pub(crate) async fn write_rpc_token(path: &Path, token: &str) -> std::io::Result<()> {
    let path = path.to_path_buf();
    let token = token.to_owned();
    tokio::task::spawn_blocking(move || write_rpc_token_blocking(&path, &token))
        .await
        .map_err(std::io::Error::other)?
}

fn write_rpc_token_blocking(path: &Path, token: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = temp_path(path);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = owner_only_options().open(&tmp)?;
    file.write_all(token.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}

fn temp_path(path: &Path) -> PathBuf {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn token_file_holds_token_and_replaces_old_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(RPC_TOKEN_FILE);
        std::fs::write(&path, "old").expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(&path, perms).expect("chmod");
        }

        write_rpc_token(&path, "secret-token").await.expect("write");

        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "secret-token"
        );
        assert!(!temp_path(&path).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
