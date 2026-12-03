//! Quick unlock: open the vault after the OS verifies the user (Windows Hello today) instead of
//! typing the master password.
//!
//! How it works (spec: CRYPTO.md §3.1):
//! - The OS creates a key pair for this vault inside the security chip (TPM). The private key
//!   never leaves it and is only usable after Windows Hello verifies the user (face, fingerprint
//!   or Windows PIN).
//! - The chip signs a fixed, vault-specific challenge. The signature (RSA PKCS#1 v1.5, so the same
//!   every time) is the *device secret*; `vault-core` turns it into a key that wraps the vault key.
//! - That wrapped vault key is kept on disk (`quick-unlock-<vault id>.bin`) sealed once more with
//!   the vault key itself, so the file opens only for an app that opened the vault already: the
//!   app reads it when the master password opens the vault, and keeps the wrapped key in its own
//!   memory for the rest of that run ([`load`]). Windows Hello therefore opens the vault only
//!   after the master password did in this run of the app: a device secret caught once (a
//!   Windows Hello prompt approved for another program, which can open the credential by its
//!   name) plus the files on disk opens nothing.
//! - It is bound to the current master password: changing the password revokes it.
//! - Every [`PASSWORD_INTERVAL_DAYS`] days (the person may choose 1 to
//!   [`MAX_PASSWORD_INTERVAL_DAYS`]) the master password is asked once, so it isn't forgotten.
//!   That date is sealed with the vault key, so it cannot be pushed forward.
//!
//! The item lock's own Windows Hello key (`item-lock-<vault id>.bin`) is kept the same way.
//! Where Windows Hello only says the person is there (the extension's window, every use asking,
//! a fill while the vault is locked), [`DeviceVerifier::verify`] signs a fresh random challenge
//! instead: the answer opens nothing, and the fixed device secret is not made for it.

use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use vault_core::{Vault, storage};
use zeroize::Zeroizing;

use crate::paths;

/// How often the master password is asked even when quick unlock is on, unless the person
/// chose another interval.
pub const PASSWORD_INTERVAL_DAYS: u64 = 14;

/// The longest interval that may be chosen: a month.
pub const MAX_PASSWORD_INTERVAL_DAYS: u64 = 30;

/// The master password session (Settings → Security): for this many hours after the master
/// password opened a vault on this computer, Windows Hello may open it again, fill from the
/// browser while it is locked and approve requests; after that every path asks for the master
/// password, and an open vault locks. The person may choose 1 to [`MAX_SESSION_HOURS`].
pub const DEFAULT_SESSION_HOURS: u32 = 12;
pub const MAX_SESSION_HOURS: u32 = 24;

const LAST_PASSWORD_PURPOSE: &str = "last-password-unlock";
/// What the wrapped vault key is sealed under at rest (a subkey of the vault key, §6).
const QUICK_UNLOCK_PURPOSE: &str = "quick-unlock";
/// What the wrapped item guard key is sealed under at rest.
const ITEM_LOCK_PURPOSE: &str = "item-lock-hello";

/// Why quick unlock did not produce a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickUnlockError {
    /// The device has no Windows Hello (or equivalent) set up.
    Unavailable,
    /// The person closed the prompt or chose to use a password.
    Cancelled,
    /// This vault has no device key on this computer (anymore).
    NotEnrolled,
    /// Anything else, with the OS's description.
    Failed(String),
}

impl std::fmt::Display for QuickUnlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => f.write_str("not available on this device"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::NotEnrolled => f.write_str("not set up for this vault"),
            Self::Failed(detail) => f.write_str(detail),
        }
    }
}

/// Verifies the person at the device and then produces a stable secret for one vault.
pub trait DeviceVerifier: Send + Sync + std::fmt::Debug {
    /// Name shown to the user ("Windows Hello").
    fn name(&self) -> &'static str;
    /// Whether the device can verify the user right now (e.g. Windows Hello is set up).
    fn is_available(&self) -> bool;
    /// Creates (or replaces) this vault's device key after verifying the user; returns the secret.
    fn enroll(&self, vault_id: &str) -> Result<Zeroizing<Vec<u8>>, QuickUnlockError>;
    /// Verifies the user and returns the same secret `enroll` returned.
    fn secret(&self, vault_id: &str) -> Result<Zeroizing<Vec<u8>>, QuickUnlockError>;
    /// Verifies the user only: the person is there and passed. Opens nothing, and makes no
    /// secret that could open anything (Windows Hello signs a fresh random challenge). For
    /// what asks for the person's presence, never for what decrypts.
    fn verify(&self, vault_id: &str) -> Result<(), QuickUnlockError> {
        self.secret(vault_id).map(drop)
    }
    /// Deletes this vault's device key. Best effort.
    fn remove(&self, vault_id: &str);
}

/// The verifier for this OS, if there is one.
pub fn system_verifier() -> Option<std::sync::Arc<dyn DeviceVerifier>> {
    #[cfg(windows)]
    {
        Some(std::sync::Arc::new(windows_hello::WindowsHello))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Windows Hello's keys are this computer's: a portable copy keeps their files apart for each
/// computer (`install_mode::this_pc_dir`).
fn blob_path(vault_id: &str) -> Result<PathBuf> {
    Ok(crate::install_mode::this_pc_dir()?.join(format!("quick-unlock-{vault_id}.bin")))
}

fn last_password_path(vault_id: &str) -> Result<PathBuf> {
    Ok(paths::app_dir()?.join(format!("last-password-{vault_id}.bin")))
}

/// Whether quick unlock is set up for this vault on this device.
pub fn is_enrolled(vault_id: &str) -> bool {
    blob_path(vault_id).is_ok_and(|path| path.exists())
}

/// Writes `bytes` to `path` whole, and leaves no backup of what was there before (an earlier
/// version's file, not sealed with the vault key).
fn write_alone(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    storage::write_atomic(path, bytes)?;
    let _ = std::fs::remove_file(storage::backup_path(path));
    Ok(())
}

/// Reads a wrapped key kept for `vault` at `path`, sealed at rest with the vault's key under
/// `purpose`. A file of an earlier version (the wrapped key alone) is sealed now, in place.
/// `None` when there is none, or it can't be kept sealed.
fn load_sealed(vault: &Vault, path: &std::path::Path, purpose: &str) -> Option<Vec<u8>> {
    let bytes = std::fs::read(path).ok()?;
    if let Ok(wrapped) = vault.open_local(purpose, &bytes) {
        return Some(wrapped.to_vec());
    }
    // Written by an earlier version: what Windows Hello's fixed signature alone opened. The
    // vault is open, so it is sealed now; one that isn't this vault's simply fails at its use
    // (and is forgotten then).
    write_alone(path, &vault.seal_local(purpose, &bytes).ok()?).ok()?;
    Some(bytes)
}

/// The wrapped vault key kept for this device, opened with the open vault's own key: what the
/// app keeps in memory for the rest of its run, so that Windows Hello can open the vault again
/// after a lock (`Vault::open_with_device`). `None` when quick unlock isn't set up.
pub fn load(vault: &Vault) -> Option<Vec<u8>> {
    load_sealed(
        vault,
        &blob_path(&vault.id_hex()).ok()?,
        QUICK_UNLOCK_PURPOSE,
    )
}

/// Turns quick unlock on: wraps the vault key with the device secret, stores that sealed with
/// the vault key, and returns the wrapped key for the app to keep in memory ([`load`]).
pub fn enroll(vault: &Vault, device_secret: &[u8]) -> Result<Vec<u8>> {
    let wrapped = vault.seal_for_device(device_secret)?;
    let at_rest = vault.seal_local(QUICK_UNLOCK_PURPOSE, &wrapped)?;
    write_alone(&blob_path(&vault.id_hex())?, &at_rest)?;
    Ok(wrapped)
}

/// Turns quick unlock off on this device (the wrapped key file; the OS key is removed by the
/// verifier).
pub fn forget(vault_id: &str) {
    if let Ok(path) = blob_path(vault_id) {
        let _ = std::fs::remove_file(storage::backup_path(&path));
        let _ = std::fs::remove_file(path);
    }
}

/// After the vault key was renewed (`Vault::renew_key`): the master password just opened the
/// vault, quick unlock is turned off (its wrapped key holds the former vault key: Windows Hello
/// is asked again to turn it on), and the item lock's file is sealed again under the new key
/// (the guard key it wraps doesn't change). `true` when quick unlock was on.
pub fn renewed(vault: &Vault, former: &vault_core::FormerKey) -> bool {
    let id = vault.id_hex();
    let _ = record_password_unlock(vault);
    if let Ok(path) = item_lock_path(&id) {
        crate::files::reseal(&path, vault, former, ITEM_LOCK_PURPOSE);
    }
    let hello = is_enrolled(&id);
    forget(&id);
    hello
}

// ---- the item lock: Windows Hello in place of its PIN or password ----

/// The name of the device key that opens the item lock (apart from the one that opens the
/// vault, so turning one off leaves the other alone).
pub fn item_lock_key_id(vault_id: &str) -> String {
    format!("{vault_id}-items")
}

fn item_lock_path(vault_id: &str) -> Result<PathBuf> {
    Ok(crate::install_mode::this_pc_dir()?.join(format!("item-lock-{vault_id}.bin")))
}

/// Whether the device's user verification can open this vault's item lock here.
pub fn item_lock_enrolled(vault_id: &str) -> bool {
    item_lock_path(vault_id).is_ok_and(|path| path.exists())
}

/// The wrapped item guard key for this device, opened with the open vault's key (the item
/// lock is opened only in an open vault).
pub fn item_lock_load(vault: &Vault) -> Option<Vec<u8>> {
    load_sealed(
        vault,
        &item_lock_path(&vault.id_hex()).ok()?,
        ITEM_LOCK_PURPOSE,
    )
}

/// Wraps the item guard key (which must be open) with the device secret and stores it, sealed
/// with the vault key.
pub fn item_lock_enroll(vault: &Vault, device_secret: &[u8]) -> Result<()> {
    let wrapped = vault.seal_guard_for_device(device_secret)?;
    let at_rest = vault.seal_local(ITEM_LOCK_PURPOSE, &wrapped)?;
    write_alone(&item_lock_path(&vault.id_hex())?, &at_rest)
}

/// Forgets the wrapped item guard key on this device.
pub fn item_lock_forget(vault_id: &str) {
    if let Ok(path) = item_lock_path(vault_id) {
        let _ = std::fs::remove_file(storage::backup_path(&path));
        let _ = std::fs::remove_file(path);
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Records that the master password was just used to open this vault.
pub fn record_password_unlock(vault: &Vault) -> Result<()> {
    record_password_unlock_at(vault, now_unix())
}

fn record_password_unlock_at(vault: &Vault, now: u64) -> Result<()> {
    let sealed = vault.seal_local(LAST_PASSWORD_PURPOSE, &now.to_le_bytes())?;
    let path = last_password_path(&vault.id_hex())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    storage::write_atomic(&path, &sealed)?;
    Ok(())
}

/// Whether the master password was used in the last `days` days (1 to
/// [`MAX_PASSWORD_INTERVAL_DAYS`]), recently enough for quick unlock to be allowed. Missing,
/// unreadable or future dates count as "not recently".
pub fn password_is_recent(vault: &Vault, days: u64) -> bool {
    password_is_recent_at(vault, now_unix(), days)
}

/// `days` kept between 1 and [`MAX_PASSWORD_INTERVAL_DAYS`].
pub fn interval_days(days: u64) -> u64 {
    days.clamp(1, MAX_PASSWORD_INTERVAL_DAYS)
}

/// `hours` kept between 1 and [`MAX_SESSION_HOURS`].
pub fn session_hours(hours: u32) -> u64 {
    u64::from(hours.clamp(1, MAX_SESSION_HOURS))
}

/// When (Unix seconds) the master password last opened this vault on this computer, as sealed
/// with the vault key: `None` when never, unreadable, or sealed by another vault.
pub fn password_unlocked_at(vault: &Vault) -> Option<u64> {
    let sealed = std::fs::read(last_password_path(&vault.id_hex()).ok()?).ok()?;
    let plain = vault.open_local(LAST_PASSWORD_PURPOSE, &sealed).ok()?;
    Some(u64::from_le_bytes(
        <[u8; 8]>::try_from(plain.as_slice()).ok()?,
    ))
}

/// When the master password session of `vault` ends (Unix seconds): `hours` after the master
/// password last opened it here. `None` when there is no session (no date, or one from the
/// future).
pub fn session_ends(vault: &Vault, hours: u32) -> Option<u64> {
    session_ends_at(vault, now_unix(), hours)
}

fn session_ends_at(vault: &Vault, now: u64, hours: u32) -> Option<u64> {
    let then = password_unlocked_at(vault).filter(|&then| then <= now)?;
    Some(then + session_hours(hours) * 60 * 60)
}

/// Whether the master password opened this vault here within the session (`hours`): what
/// Windows Hello's unlock asks.
pub fn session_is_open(vault: &Vault, hours: u32) -> bool {
    let now = now_unix();
    session_ends_at(vault, now, hours).is_some_and(|end| now < end)
}

fn password_is_recent_at(vault: &Vault, now: u64, days: u64) -> bool {
    password_unlocked_at(vault)
        .is_some_and(|then| then <= now && now - then < interval_days(days) * 24 * 60 * 60)
}

#[cfg(windows)]
mod windows_hello {
    //! Windows Hello through WinRT `KeyCredentialManager` (TPM-backed when the PC has a TPM).

    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use windows::{
        Security::{
            Credentials::{
                KeyCredential, KeyCredentialCreationOption, KeyCredentialManager,
                KeyCredentialStatus,
            },
            Cryptography::CryptographicBuffer,
        },
        core::{Array, HSTRING},
    };
    use zeroize::Zeroizing;

    use super::{DeviceVerifier, QuickUnlockError};

    #[derive(Debug)]
    pub struct WindowsHello;

    fn credential_name(vault_id: &str) -> HSTRING {
        HSTRING::from(format!("vault-quick-unlock-{vault_id}"))
    }

    fn challenge(vault_id: &str) -> Vec<u8> {
        [b"vault-v0/windows-hello/".as_slice(), vault_id.as_bytes()].concat()
    }

    fn failed(err: windows::core::Error) -> QuickUnlockError {
        QuickUnlockError::Failed(err.message())
    }

    fn status_error(status: KeyCredentialStatus) -> QuickUnlockError {
        match status {
            KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => {
                QuickUnlockError::Cancelled
            }
            KeyCredentialStatus::NotFound => QuickUnlockError::NotEnrolled,
            KeyCredentialStatus::SecurityDeviceLocked => {
                QuickUnlockError::Failed("the security chip is locked for now".into())
            }
            other => QuickUnlockError::Failed(format!("Windows Hello status {}", other.0)),
        }
    }

    /// The Windows Hello dialog can open behind other windows when a desktop app asks for it
    /// (always so when the app asks for the browser extension: the browser is in front); while
    /// waiting, keep bringing it to the front until it is there. Windows lets a program do that
    /// only while it may set the foreground itself: the app in front, or one given the right by
    /// the program in front (the extension's native host hands it on before each request,
    /// `browser_link::request`). The right is handed on to the dialog's own process too.
    struct PromptFocus(Arc<AtomicBool>);

    impl PromptFocus {
        #[allow(unsafe_code)]
        fn start() -> Self {
            let done = Arc::new(AtomicBool::new(false));
            let flag = done.clone();
            std::thread::spawn(move || {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    AllowSetForegroundWindow, BringWindowToTop, FindWindowW, GetForegroundWindow,
                    GetWindowThreadProcessId, SetForegroundWindow,
                };
                let class: Vec<u16> = "Credential Dialog Xaml Host\0".encode_utf16().collect();
                // About eight seconds: the dialog may take a moment to appear.
                for _ in 0..80 {
                    if flag.load(Ordering::Relaxed) {
                        return;
                    }
                    // SAFETY: `class` is a NUL-terminated UTF-16 string that outlives the call;
                    // a null window name matches any title.
                    let hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
                    if !hwnd.is_null() {
                        // SAFETY: `hwnd` was just returned by FindWindowW; a stale handle only
                        // makes these calls fail. `pid` is a valid output for the call.
                        unsafe {
                            if GetForegroundWindow() == hwnd {
                                return;
                            }
                            let mut pid = 0u32;
                            GetWindowThreadProcessId(hwnd, &mut pid);
                            if pid != 0 {
                                AllowSetForegroundWindow(pid);
                            }
                            BringWindowToTop(hwnd);
                            SetForegroundWindow(hwnd);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            Self(done)
        }
    }

    impl Drop for PromptFocus {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// Asks the chip to sign `challenge` with `credential`, which brings up Windows Hello.
    fn sign(
        credential: &KeyCredential,
        challenge: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, QuickUnlockError> {
        let data = CryptographicBuffer::CreateFromByteArray(challenge).map_err(failed)?;
        let _focus = PromptFocus::start();
        let result = credential
            .RequestSignAsync(&data)
            .and_then(|op| op.join())
            .map_err(failed)?;
        let status = result.Status().map_err(failed)?;
        if status != KeyCredentialStatus::Success {
            return Err(status_error(status));
        }
        let buffer = result.Result().map_err(failed)?;
        let mut bytes = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&buffer, &mut bytes).map_err(failed)?;
        let secret = Zeroizing::new(bytes.to_vec());
        // The WinRT array is freed by its own allocator; wipe our view of it first.
        for byte in bytes.iter_mut() {
            *byte = 0;
        }
        Ok(secret)
    }

    /// This vault's credential (`name` as [`credential_name`] makes it), opened by its name.
    fn open(vault_id: &str) -> Result<KeyCredential, QuickUnlockError> {
        // No IsSupported round trip first: OpenAsync reports the same problems itself.
        let result = KeyCredentialManager::OpenAsync(&credential_name(vault_id))
            .and_then(|op| op.join())
            .map_err(failed)?;
        let status = result.Status().map_err(failed)?;
        if status != KeyCredentialStatus::Success {
            return Err(status_error(status));
        }
        result.Credential().map_err(failed)
    }

    impl DeviceVerifier for WindowsHello {
        fn name(&self) -> &'static str {
            "Windows Hello"
        }

        fn is_available(&self) -> bool {
            KeyCredentialManager::IsSupportedAsync()
                .and_then(|op| op.join())
                .unwrap_or(false)
        }

        fn enroll(&self, vault_id: &str) -> Result<Zeroizing<Vec<u8>>, QuickUnlockError> {
            if !self.is_available() {
                return Err(QuickUnlockError::Unavailable);
            }
            let result = {
                let _focus = PromptFocus::start();
                KeyCredentialManager::RequestCreateAsync(
                    &credential_name(vault_id),
                    KeyCredentialCreationOption::ReplaceExisting,
                )
                .and_then(|op| op.join())
                .map_err(failed)?
            };
            let status = result.Status().map_err(failed)?;
            if status != KeyCredentialStatus::Success {
                return Err(status_error(status));
            }
            let credential = result.Credential().map_err(failed)?;
            sign(&credential, &challenge(vault_id))
        }

        fn secret(&self, vault_id: &str) -> Result<Zeroizing<Vec<u8>>, QuickUnlockError> {
            sign(&open(vault_id)?, &challenge(vault_id))
        }

        /// A fresh random challenge, signed and dropped: the person passed Windows Hello, and
        /// nothing that opens anything was made. (The signature isn't checked against the
        /// key's public half: it comes from Windows inside this process, which other programs
        /// of the person can't reach into, `process::protect_memory`.)
        fn verify(&self, vault_id: &str) -> Result<(), QuickUnlockError> {
            let credential = open(vault_id)?;
            let mut nonce = Zeroizing::new([0u8; 32]);
            getrandom::fill(nonce.as_mut())
                .map_err(|_| QuickUnlockError::Failed("no randomness".into()))?;
            let fresh = [
                b"vault-v0/windows-hello/presence/".as_slice(),
                nonce.as_ref(),
            ]
            .concat();
            sign(&credential, &fresh).map(drop)
        }

        fn remove(&self, vault_id: &str) {
            let _ = KeyCredentialManager::DeleteAsync(&credential_name(vault_id))
                .and_then(|op| op.join());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{KdfParams, SecretKey};

    const PASSPHRASE: &str = "quick unlock test passphrase";

    fn new_vault() -> Vault {
        new_vault_with(&SecretKey::generate().unwrap())
    }

    fn new_vault_with(secret_key: &SecretKey) -> Vault {
        Vault::create(PASSPHRASE, secret_key, None, KdfParams::minimum().unwrap()).unwrap()
    }

    /// Asks Windows whether Hello is set up (no prompt). `cargo test -- --ignored hello`
    #[test]
    #[ignore = "depends on this machine's Windows Hello setup"]
    fn hello_availability() {
        let verifier = system_verifier().expect("a verifier on this OS");
        println!("{} available: {}", verifier.name(), verifier.is_available());
    }

    #[test]
    fn password_interval_is_enforced_and_sealed() {
        let home = tempfile::tempdir().unwrap();
        // SAFETY: tests in this crate that touch VAULT_HOME run in this one test only.
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var("VAULT_HOME", home.path());
        }
        let vault = new_vault();
        let day = 24 * 60 * 60;
        let now = 1_900_000_000;
        let every = PASSWORD_INTERVAL_DAYS;
        assert!(
            !password_is_recent_at(&vault, now, every),
            "never used: not recent"
        );

        record_password_unlock_at(&vault, now).unwrap();
        assert!(password_is_recent_at(&vault, now + day, every));
        assert!(!password_is_recent_at(&vault, now + every * day, every));
        assert!(
            !password_is_recent_at(&vault, now - day, every),
            "future date"
        );
        // Another interval chosen: a day, a month; outside those, the nearest.
        assert!(!password_is_recent_at(&vault, now + day, 1));
        assert!(password_is_recent_at(&vault, now + 29 * day, 30));
        assert!(
            !password_is_recent_at(&vault, now + day, 0),
            "at least a day"
        );
        assert!(
            !password_is_recent_at(&vault, now + 30 * day, 365),
            "at most a month"
        );

        // The master password session: hours, not days, kept between 1 and 24.
        let hour = 60 * 60;
        assert_eq!(
            session_ends_at(&vault, now + hour, 12),
            Some(now + 12 * hour)
        );
        assert_eq!(
            session_ends_at(&vault, now + hour, 0),
            Some(now + hour),
            "an hour at least"
        );
        assert_eq!(
            session_ends_at(&vault, now + hour, 99),
            Some(now + 24 * hour),
            "a day at most"
        );
        assert_eq!(
            session_ends_at(&vault, now - hour, 12),
            None,
            "a date from the future"
        );
        assert_eq!(password_unlocked_at(&vault), Some(now));

        // Another vault cannot read (or forge) this vault's date.
        let other = new_vault();
        let path = last_password_path(&vault.id_hex()).unwrap();
        std::fs::copy(&path, last_password_path(&other.id_hex()).unwrap()).unwrap();
        assert!(!password_is_recent_at(&other, now + day, every));
        assert_eq!(session_ends_at(&other, now + day, 12), None);

        // Enrollment file round trip.
        let secret = [3u8; 256];
        let wrapped = enroll(&vault, &secret).unwrap();
        assert!(is_enrolled(&vault.id_hex()));
        assert_eq!(load(&vault).as_deref(), Some(wrapped.as_slice()));
        forget(&vault.id_hex());
        assert!(!is_enrolled(&vault.id_hex()));
        assert!(load(&vault).is_none());

        // Under the same VAULT_HOME, one after the other.
        the_device_secret_and_the_files_alone_never_open_the_vault();
        an_earlier_versions_file_is_sealed_at_the_next_unlock();
        a_renewed_key_reseals_the_item_lock_and_turns_quick_unlock_off();
    }

    /// The wrapped vault key on disk is sealed with the vault key: Windows Hello's (fixed)
    /// device secret and the files together open nothing. Only an app that opened the vault
    /// already reads it, and keeps it in memory for its run.
    fn the_device_secret_and_the_files_alone_never_open_the_vault() {
        let mut vault = new_vault();
        let id = vault.id_hex();
        let secret = [4u8; 256];
        let wrapped = enroll(&vault, &secret).unwrap();
        let path = blob_path(&id).unwrap();
        let on_disk = std::fs::read(&path).unwrap();
        assert_ne!(on_disk, wrapped, "never the wrapped key as it is");
        assert!(!storage::backup_path(&path).exists());
        let file = vault.to_bytes().unwrap();
        // What a program that caught the device secret could try with the files: nothing.
        assert!(Vault::open_with_device(&file, &secret, &on_disk).is_err());
        // The app, with the vault open in this run, reads it and opens the vault with it.
        let kept = load(&vault).unwrap();
        assert!(Vault::open_with_device(&file, &secret, &kept).is_ok());
        // Another vault's key reads nothing of it.
        assert!(
            load_sealed(&new_vault(), &path, QUICK_UNLOCK_PURPOSE)
                .is_some_and(|bytes| { Vault::open_with_device(&file, &secret, &bytes).is_err() })
        );
        enroll(&vault, &secret).unwrap();

        // The item lock's file, the same way.
        vault
            .set_item_guard(
                true,
                vault_core::GuardCheck::Pin,
                Some("4821"),
                Some(PASSPHRASE),
            )
            .unwrap();
        assert!(vault.secrets_open());
        item_lock_enroll(&vault, &secret).unwrap();
        let item_path = item_lock_path(&id).unwrap();
        let on_disk = std::fs::read(&item_path).unwrap();
        vault.lock_secrets();
        assert!(
            !vault
                .unlock_secrets_with_device(&secret, &on_disk)
                .unwrap_or(false)
        );
        let kept = item_lock_load(&vault).unwrap();
        assert!(vault.unlock_secrets_with_device(&secret, &kept).unwrap());
        item_lock_forget(&id);
        assert!(item_lock_load(&vault).is_none());
    }

    /// A file of an earlier version (the wrapped key alone) still works once, from an open
    /// vault, and is sealed there and then; its backup goes too.
    fn an_earlier_versions_file_is_sealed_at_the_next_unlock() {
        let mut vault = new_vault();
        let id = vault.id_hex();
        let secret = [5u8; 256];
        let legacy = vault.seal_for_device(&secret).unwrap();
        let path = blob_path(&id).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &legacy).unwrap();
        std::fs::write(storage::backup_path(&path), &legacy).unwrap();
        assert_eq!(load(&vault).as_deref(), Some(legacy.as_slice()));
        let now = std::fs::read(&path).unwrap();
        assert_ne!(now, legacy);
        assert!(
            !storage::backup_path(&path).exists(),
            "the plain backup goes too"
        );
        assert_eq!(
            load(&vault).as_deref(),
            Some(legacy.as_slice()),
            "read sealed now"
        );

        vault
            .set_item_guard(
                true,
                vault_core::GuardCheck::Pin,
                Some("4821"),
                Some(PASSPHRASE),
            )
            .unwrap();
        let legacy = vault.seal_guard_for_device(&secret).unwrap();
        let item_path = item_lock_path(&id).unwrap();
        std::fs::write(&item_path, &legacy).unwrap();
        assert_eq!(item_lock_load(&vault).as_deref(), Some(legacy.as_slice()));
        assert_ne!(std::fs::read(&item_path).unwrap(), legacy);
    }

    /// After the vault key is renewed: quick unlock is off, and the item lock's Windows Hello
    /// file opens with the new key (sealed again), still unwrapping the same guard key.
    fn a_renewed_key_reseals_the_item_lock_and_turns_quick_unlock_off() {
        let secret_key = SecretKey::generate().unwrap();
        let mut vault = new_vault_with(&secret_key);
        let id = vault.id_hex();
        let secret = [6u8; 256];
        enroll(&vault, &secret).unwrap();
        vault
            .set_item_guard(
                true,
                vault_core::GuardCheck::Pin,
                Some("4821"),
                Some(PASSPHRASE),
            )
            .unwrap();
        item_lock_enroll(&vault, &secret).unwrap();
        let renewed_key = vault.renew_key(PASSPHRASE, &secret_key, None).unwrap();
        assert!(renewed(&vault, &renewed_key.former));
        assert!(!is_enrolled(&id));
        vault.lock_secrets();
        let kept = item_lock_load(&vault).unwrap();
        assert!(vault.unlock_secrets_with_device(&secret, &kept).unwrap());
    }
}
