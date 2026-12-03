//! Logins the browser extension may fill while the vault is locked (CRYPTO.md §3.4).
//!
//! A locked vault has no key in memory. For this one purpose the desktop app keeps, in its own
//! memory and only for as long as it runs, the passwords of the logins it may fill: each one
//! encrypted on its own (XChaCha20-Poly1305, padded like an item) under a random
//! [`LockedFillKey`] made in that run, and bound to its vault, its login and the version of the
//! login it was taken from ([`crate::Vault::item_stamp`]). Nothing of it is written anywhere.
//!
//! The key is kept by the program's key shield ([`crate::memory`]; `CryptProtectMemory` on
//! Windows), like the vault key: a dump of the process, the pagefile or a crash report holds it
//! only encrypted. It is never derived from Windows Hello: a Windows Hello answer is a fixed
//! signature, and a key made from it would open whatever it sealed for as long as the person
//! keeps Windows Hello (one prompt approved for another program was enough). The app asks
//! Windows Hello for each password as the person's presence, with a fresh challenge, and hands
//! out one password per answer; what the person must pass is the app's rule, this is what
//! keeps the passwords out of reach meanwhile.
//!
//! Earlier versions kept them in a file (`browser-locked-v2-<vault id>.bin`) under a key
//! wrapped for that fixed signature: the app deletes it.

use zeroize::Zeroizing;

use crate::{Error, Result, aead, memory::ShieldedKey, padding, random};

/// The key of the passwords kept for filling while locked, for one run of the app. Kept by the
/// key shield, wiped when dropped, never written anywhere.
pub struct LockedFillKey(ShieldedKey);

impl std::fmt::Debug for LockedFillKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LockedFillKey(<redacted>)")
    }
}

/// What a kept password's associated data starts with, before its vault, login and stamp.
const ENTRY_LABEL: &[u8] = b"vault-v0/locked-fill/entry/";

fn entry_aad(vault_id: &str, item_id: &str, stamp: &[u8; 32]) -> Vec<u8> {
    [
        ENTRY_LABEL,
        vault_id.as_bytes(),
        b"/",
        item_id.as_bytes(),
        b"/",
        stamp.as_slice(),
    ]
    .concat()
}

impl LockedFillKey {
    /// A new random key, taken in by the key shield at once.
    pub fn generate() -> Result<Self> {
        Ok(Self(ShieldedKey::new(random::secret_array::<
            { aead::KEY_LEN },
        >()?)))
    }

    /// Seals the password of login `item_id` of vault `vault_id`, as the login was when `stamp`
    /// was taken. An empty password is refused: there is nothing to fill.
    pub fn seal(
        &self,
        vault_id: &str,
        item_id: &str,
        stamp: &[u8; 32],
        password: &str,
    ) -> Result<Vec<u8>> {
        if password.is_empty() {
            return Err(Error::Malformed);
        }
        let padded = padding::pad(password.as_bytes(), padding::item_bucket)?;
        aead::seal(
            &self.0.open(),
            &padded,
            &entry_aad(vault_id, item_id, stamp),
        )
    }

    /// Opens what [`LockedFillKey::seal`] made for the same vault, login and stamp. Fails for
    /// another key (another run of the app, the other key of the same run), vault, login or
    /// version of the login: a password kept for one version is never handed out for another
    /// (another website, say).
    pub fn open(
        &self,
        vault_id: &str,
        item_id: &str,
        stamp: &[u8; 32],
        sealed: &[u8],
    ) -> Result<Zeroizing<String>> {
        let padded = aead::open(&self.0.open(), sealed, &entry_aad(vault_id, item_id, stamp))?;
        let password = padding::unpad(&padded)?;
        let text = std::str::from_utf8(password).map_err(|_| Error::Malformed)?;
        Ok(Zeroizing::new(text.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_password_opens_with_its_own_key_login_and_version_only() {
        let key = LockedFillKey::generate().unwrap();
        let stamp = [3; 32];
        let sealed = key.seal("v1", "aa", &stamp, "kept-secret").unwrap();
        assert!(!sealed.windows(4).any(|w| w == b"kept"));
        assert_eq!(
            key.open("v1", "aa", &stamp, &sealed).unwrap().as_str(),
            "kept-secret"
        );
        // Another version of the login, another login, another vault: nothing.
        assert!(key.open("v1", "aa", &[4; 32], &sealed).is_err());
        assert!(key.open("v1", "bb", &stamp, &sealed).is_err());
        assert!(key.open("v2", "aa", &stamp, &sealed).is_err());
        // Another key (the other key of the run, or the next run's) opens nothing either.
        let other = LockedFillKey::generate().unwrap();
        assert!(other.open("v1", "aa", &stamp, &sealed).is_err());
        // Tampered: refused.
        let mut broken = sealed.clone();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        assert!(key.open("v1", "aa", &stamp, &broken).is_err());
        // Nothing to keep for an empty password.
        assert!(key.seal("v1", "aa", &stamp, "").is_err());
        // Padded like an item: a short and a longer password look the same size.
        let longer = key.seal("v1", "aa", &stamp, "kept-secret-longer").unwrap();
        assert_eq!(sealed.len(), longer.len());
        assert_eq!(format!("{key:?}"), "LockedFillKey(<redacted>)");
    }
}
