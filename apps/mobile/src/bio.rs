//! A vault's fingerprint unlock on this phone (`unlock-<vault id>.json`, next to the vault): the
//! vault key sealed under a device secret (`Vault::seal_for_device`, CRYPTO.md §3.1), that
//! secret sealed by the phone's secure hardware (opened only right after a fingerprint), and
//! when the master password was last typed. Nothing in it opens the vault without the
//! hardware's key. Read by the controller and by autofill (`crate::autofill`).
//!
//! When the master password was last typed is the phone's settings' to know too
//! (`Prefs::password_typed_at`): turning fingerprint unlock off and on again starts from that
//! time, never from the moment it was turned on.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::platform::files;

/// As on the desktop, the session defaults to 12 hours and can last up to 24.
pub(crate) const DEFAULT_SESSION_HOURS: u32 = 12;
pub(crate) const MAX_SESSION_HOURS: u32 = 24;

pub(crate) fn session_hours(hours: u32) -> u32 {
    hours.clamp(1, MAX_SESSION_HOURS)
}

pub(crate) fn session_seconds(hours: u32) -> i64 {
    i64::from(session_hours(hours)) * 3600
}

#[derive(Serialize, Deserialize)]
pub(crate) struct BioUnlock {
    pub(crate) sealed_key: Vec<u8>,
    pub(crate) hardware: Vec<u8>,
    /// When the master password was last typed (checked against the vault) on this phone, in
    /// Unix seconds.
    pub(crate) password_at: i64,
}

impl BioUnlock {
    /// The master password was typed within the configured session.
    pub(crate) fn fresh(&self, now: i64, hours: u32) -> bool {
        self.password_at > 0
            && self.password_at <= now
            && now.saturating_sub(self.password_at) < session_seconds(hours)
    }
}

pub(crate) fn path(folder: &Path, vault_id: &str) -> PathBuf {
    folder.join(format!("unlock-{vault_id}.json"))
}

pub(crate) fn read(folder: &Path, vault_id: &str) -> Option<BioUnlock> {
    files::read_any(&path(folder, vault_id))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

pub(crate) fn write(folder: &Path, vault_id: &str, bio: &BioUnlock) -> Result<(), String> {
    let bytes = serde_json::to_vec(bio).map_err(|e| e.to_string())?;
    files::write_atomic(&path(folder, vault_id), &bytes).map_err(|e| e.to_string())
}

/// The item lock's fingerprint copy on this phone (`item-lock-<vault id>.json`, Settings,
/// Security, "Open locked items with the fingerprint too"): the item lock's key sealed under a
/// device secret (`Vault::seal_guard_for_device`, as Windows Hello's copy on the desktop), and
/// that secret sealed by the phone's secure hardware under a key of its own
/// ([`item_lock_alias`]). It is bound to the lock's PIN or password: once they change it opens
/// nothing, and it goes.
#[derive(Serialize, Deserialize)]
pub(crate) struct ItemLockBio {
    pub(crate) sealed_guard: Vec<u8>,
    pub(crate) hardware: Vec<u8>,
}

/// The name of the hardware key behind a vault's item lock copy (the vault's own unlock uses
/// the vault id alone).
pub(crate) fn item_lock_alias(vault_id: &str) -> String {
    format!("{vault_id}.item-lock")
}

pub(crate) fn item_lock_path(folder: &Path, vault_id: &str) -> PathBuf {
    folder.join(format!("item-lock-{vault_id}.json"))
}

pub(crate) fn read_item_lock(folder: &Path, vault_id: &str) -> Option<ItemLockBio> {
    files::read_any(&item_lock_path(folder, vault_id))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

pub(crate) fn write_item_lock(
    folder: &Path,
    vault_id: &str,
    lock: &ItemLockBio,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(lock).map_err(|e| e.to_string())?;
    files::write_atomic(&item_lock_path(folder, vault_id), &bytes).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_master_password_is_asked_at_the_session_end_or_after_a_clock_rollback() {
        let now = 1_800_000_000;
        let fresh = |at, hours| {
            BioUnlock {
                sealed_key: vec![],
                hardware: vec![],
                password_at: at,
            }
            .fresh(now, hours)
        };
        assert!(fresh(now, DEFAULT_SESSION_HOURS));
        assert!(fresh(
            now - session_seconds(DEFAULT_SESSION_HOURS) + 1,
            DEFAULT_SESSION_HOURS
        ));
        assert!(!fresh(
            now - session_seconds(DEFAULT_SESSION_HOURS),
            DEFAULT_SESSION_HOURS
        ));
        assert!(fresh(now - 3599, 1));
        assert!(!fresh(now - 3600, 1));
        assert!(fresh(now - 3600, 2));
        assert_eq!(session_hours(0), 1);
        assert_eq!(session_hours(u32::MAX), 24);
        assert!(!fresh(0, DEFAULT_SESSION_HOURS));
        assert!(!fresh(now + 1, DEFAULT_SESSION_HOURS));
    }
}
