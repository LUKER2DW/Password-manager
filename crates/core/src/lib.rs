//! `vault-core`: the security-critical heart of the password manager.
//!
//! This crate owns all key material and cryptography. It has no UI and no network access.
//! The specification it implements lives in `docs/spec/CRYPTO.md` and
//! `docs/spec/VAULT_FORMAT.md`.
//!
//! ```no_run
//! use vault_core::{ItemData, KdfParams, RecoveryParts, SecretKey, Unlock, Vault};
//!
//! let secret_key = SecretKey::generate()?;
//! let mut vault = Vault::create("correct horse", &secret_key, None, KdfParams::recommended()?)?;
//! vault.set_recovery_parts(&RecoveryParts::generate()?, &secret_key)?;
//! let id = vault.add_item(&ItemData::login("GitHub", "me", "s3cret", "https://github.com"))?;
//! let bytes = vault.to_bytes()?;
//!
//! let reopened = Vault::open(&bytes, Unlock::Password { password: "correct horse", secret_key: &secret_key })?;
//! assert_eq!(reopened.get_item(&id)?.password, "s3cret");
//! # Ok::<(), vault_core::Error>(())
//! ```

mod aead;
mod encoding;
mod error;
mod format;
mod guard;
mod item;
mod kdf;
mod keys;
mod kit_password;
mod padding;
mod random;
mod vault;

pub mod app_address;
pub mod attempts;
pub mod bank;
pub mod drop_box;
pub mod generator;
pub mod hardware_key;
pub mod health;
pub mod identity;
pub mod kept_key;
pub mod locked_fill;
pub mod memory;
pub mod passkey;
pub mod personal_fill;
pub mod sealed_export;
pub mod site_lists;
pub mod ssh;
pub mod storage;
pub mod sync;
pub mod totp;
mod website_icons;
pub use website_icons::{MAX_WEBSITE_ICON_BYTES, MAX_WEBSITE_ICONS};

pub mod card;
pub use error::Error;
pub use guard::{GuardCheck, GuardOpened, ItemGuard};
pub use item::{
    Attachment, CustomField, Folder, FolderBrowser, FolderId, ItemData, ItemId, ItemKind,
    ItemSummary, ItemVersion, PasswordChange, RecoveryCode, SealedSecrets, VaultSettings,
};
pub use kdf::{KdfMethod, KdfParams, KdfStrength, PasswordKdf};
pub use keys::{Keyfile, PartLabel, RecoveryKey, RecoveryPart, RecoveryParts, SecretKey};
pub use kit_password::KitPdfPassword;
pub use passkey::Passkey;
pub use vault::{FormerKey, RenewedKey, Unlock, Vault, VaultInfo, VaultSnapshot};

/// The keys no public call gives out, for the memory test of the desktop app
/// (`apps/desktop/tests/memory.rs`), which looks for them in the memory of a running copy.
/// Built only with the `memory-test` feature, which only that test turns on.
#[cfg(feature = "memory-test")]
#[doc(hidden)]
pub mod memory_test {
    use zeroize::Zeroizing;

    use crate::{Keyfile, SecretKey, Vault};

    /// The vault key.
    pub fn vault_key(vault: &Vault) -> Zeroizing<[u8; 32]> {
        vault.keys_for_memory_test().0
    }

    /// The item guard key, while guarded secrets are open.
    pub fn guard_key(vault: &Vault) -> Option<Zeroizing<[u8; 32]>> {
        vault.keys_for_memory_test().1
    }

    /// The Secret Key's 16 bytes.
    pub fn secret_key(key: &SecretKey) -> Zeroizing<[u8; 16]> {
        key.open()
    }

    /// A keyfile's digest, the 32 bytes the vault's key slot is derived from.
    pub fn keyfile(key: &Keyfile) -> Zeroizing<[u8; 32]> {
        key.open()
    }
}

/// The vault file format this build writes (VAULT_FORMAT.md). Sync merges only copies of this
/// very version: a copy of another one is refused with [`Error::UnsupportedVersion`], newer
/// when its number is higher (this app needs updating), older when lower (the other device's).
pub const FORMAT_VERSION: u16 = format::FORMAT_VERSION;

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
