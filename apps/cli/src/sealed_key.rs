//! The Secret Key kept in a file sealed under a passphrase of its own: for a device with no
//! keyring (a Linux server reached over SSH), and only when the person asks for it (`vault
//! remember --sealed-file`). Never the plain key.
//!
//! The file is the sealed export's layout (CRYPTO.md §3.3: Argon2id at the standard level, a
//! fresh salt, XChaCha20-Poly1305 with the header as associated data) holding the Secret Key's
//! printed form, and its passphrase must clear the same one-factor floor. It lives in
//! `<app dir>/keys/<vault id>.sealed`, 0600 in a 0700 folder on Unix. A thief of the disk
//! still needs that passphrase *and* the master password; the file only spares typing the
//! 26-character key.

use std::path::PathBuf;

use anyhow::{Context, Result};
use vault_core::{SecretKey, sealed_export, storage};
use vault_platform::paths;

use crate::{exit, session::explain};

/// Words a guesser would try first on this passphrase.
const CONTEXT: [&str; 4] = ["vault", "secret", "key", "passphrase"];

fn path(vault_id: &str) -> Result<PathBuf> {
    // A vault id is 32 hex characters: nothing else names a file here.
    anyhow::ensure!(
        vault_id.len() == 32 && vault_id.chars().all(|c| c.is_ascii_hexdigit()),
        "not a vault id"
    );
    Ok(paths::app_dir()?
        .join("keys")
        .join(format!("{vault_id}.sealed")))
}

/// Whether this device keeps the vault's Secret Key in a sealed file.
pub fn exists(vault_id: &str) -> bool {
    path(vault_id).is_ok_and(|path| path.is_file())
}

/// Whether `passphrase` may seal the Secret Key (the one-factor floor, CRYPTO.md §3.3.1).
pub fn passphrase_holds(passphrase: &str) -> bool {
    vault_core::health::holds_alone(passphrase, &CONTEXT)
}

/// Seals `key` under `passphrase` into the vault's file, replacing one there.
pub fn seal(vault_id: &str, key: &SecretKey, passphrase: &str) -> Result<PathBuf> {
    let path = path(vault_id)?;
    let text = key.to_display_string();
    let sealed = sealed_export::seal(passphrase, text.as_bytes()).map_err(explain)?;
    let dir = path.parent().context("no folder")?;
    std::fs::create_dir_all(dir).with_context(|| format!("making {}", dir.display()))?;
    storage::write_atomic(&path, &sealed).map_err(explain)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
}

/// Opens the vault's sealed file with `passphrase`.
pub fn open(vault_id: &str, passphrase: &str) -> Result<SecretKey> {
    let bytes = std::fs::read(path(vault_id)?).context("reading the Secret Key's sealed file")?;
    let text = sealed_export::open(passphrase, &bytes)
        .map_err(|_| exit::denied("wrong passphrase for the Secret Key's sealed file"))?;
    let text = std::str::from_utf8(&text).context("the sealed file is damaged")?;
    SecretKey::parse(text).map_err(explain)
}

/// Deletes the vault's sealed file (overwritten first); whether there was one.
pub fn forget(vault_id: &str) -> Result<bool> {
    let path = path(vault_id)?;
    if !path.exists() {
        return Ok(false);
    }
    vault_platform::files::wipe(&path)?;
    let _ = std::fs::remove_file(storage::backup_path(&path));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_vault_ids_name_a_file() {
        assert!(path("../../etc/passwd").is_err());
        assert!(path(&"g".repeat(32)).is_err());
        assert!(passphrase_holds("correct horse battery staple tidewater"));
        assert!(!passphrase_holds("vault key"));
    }
}
