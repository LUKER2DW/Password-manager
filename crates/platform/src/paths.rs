//! Where the app keeps its files on this device.

use std::{ffi::OsString, path::Path, path::PathBuf};

use anyhow::{Context, Result};

const APP_DIR: &str = "vault";

/// App data directory: `<local data dir>/vault`, or a portable copy's `data\` next to its
/// program (`install_mode`). `VAULT_HOME` overrides both (tests, a demo).
pub fn app_dir() -> Result<PathBuf> {
    choose_app_dir(
        std::env::var_os("VAULT_HOME"),
        crate::install_mode::running_portable_data(),
        dirs::data_local_dir(),
    )
}

/// [`app_dir`] from what it is chosen by: `VAULT_HOME`, a portable copy's `data\` folder, the
/// OS's local data folder (in that order).
pub fn choose_app_dir(
    home: Option<OsString>,
    portable: Option<PathBuf>,
    local: Option<PathBuf>,
) -> Result<PathBuf> {
    if let Some(home) = home {
        return Ok(PathBuf::from(home));
    }
    if let Some(data) = portable {
        return Ok(data);
    }
    let base = local.context("cannot determine the local data directory")?;
    Ok(base.join(APP_DIR))
}

/// Word lists the user added for passphrases (`<app dir>/wordlists`).
pub fn wordlists_dir() -> Result<PathBuf> {
    Ok(wordlists_dir_in(&app_dir()?))
}

/// [`wordlists_dir`] inside `app_dir`.
pub fn wordlists_dir_in(app_dir: &Path) -> PathBuf {
    app_dir.join("wordlists")
}

/// Where a new vault starts. Only the installed app uses the per-user installer choice.
pub fn new_vault_directory() -> Result<PathBuf> {
    #[cfg(windows)]
    if std::env::var_os("VAULT_HOME").is_none()
        && crate::install_mode::mode() == crate::install_mode::Mode::Installed
        && crate::registry::read_number(
            windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
            crate::install_mode::INSTALL_KEY,
            "DocumentsVaults",
        ) == Some(1)
    {
        let path = dirs::document_dir()
            .context("Documents is unavailable")?
            .join("Vaults");
        let meta = std::fs::symlink_metadata(&path)
            .context("the configured Vaults folder is unavailable")?;
        anyhow::ensure!(
            meta.is_dir() && !crate::files::is_link(&meta),
            "the configured Vaults folder is not a directory"
        );
        return Ok(path);
    }
    app_dir()
}

/// Default vault file: `<app dir>/default.vault`. `VAULT_FILE` overrides it.
pub fn default_vault_path() -> Result<PathBuf> {
    if let Some(file) = std::env::var_os("VAULT_FILE") {
        return Ok(PathBuf::from(file));
    }
    let preferred = default_vault_path_in(&new_vault_directory()?);
    let old = default_vault_path_in(&app_dir()?);
    if preferred != old && !preferred.try_exists()? && old.try_exists()? {
        return Ok(old);
    }
    Ok(preferred)
}

/// [`default_vault_path`] inside `app_dir`.
pub fn default_vault_path_in(app_dir: &Path) -> PathBuf {
    app_dir.join("default.vault")
}
