//! The browser drop box: logins saved from the browser while the vault is locked.
//!
//! The locked app has no vault key, so it can't add an item. Instead each login is sealed to a
//! public key whose private half only the open vault can read (libsodium's sealed box:
//! X25519 with an ephemeral key, XSalsa20-Poly1305; spec/CRYPTO.md §3.5), and kept until the
//! next unlock, when the app opens them and adds them as items.
//!
//! - The private key is kept sealed with the vault key ([`Vault::seal_local`]): a copy of the
//!   files without the vault opens nothing.
//! - Writing needs only the public key, so the locked app asks for nothing (no PIN, no Windows
//!   Hello) and still can't read back what it wrote.
//! - Each entry carries the vault's id and is padded like an item, so entries can't be moved to
//!   another vault and their size says little about the password.
//! - The desktop app tags each entry it writes ([`EntryTagKey`]: HMAC-SHA-256 under a random
//!   key sealed with the vault key next to the private key). It takes that key, and the public
//!   key, from the open vault at an unlock and keeps them in its memory for the rest of its run
//!   (the key shield), so a program that writes the file itself can neither swap the public
//!   key the app seals to nor add an entry that passes for the app's: at the next unlock an
//!   entry without a valid tag never changes a login (CRYPTO.md §3.5).

use crypto_box::{PublicKey, SecretKey as BoxSecret, aead::OsRng};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, FormerKey, Result, Vault, aead, memory::ShieldedKey, padding, random};

const PURPOSE: &str = "browser-drop-box";
/// What the tag key is sealed under, apart from the private key's purpose.
const TAG_PURPOSE: &str = "browser-drop-box/tag";
/// What an entry's tag covers first, before the vault's id and the entry.
const TAG_LABEL: &[u8] = b"vault-v0/browser-drop-box/entry/";
/// Bytes of an entry's tag.
pub const TAG_LEN: usize = 32;
/// Bytes of a public key.
pub const PUBLIC_KEY_LEN: usize = 32;

/// The drop box's private key, read with the open vault. Wiped on drop.
pub struct DropBoxKey {
    secret: BoxSecret,
}

impl std::fmt::Debug for DropBoxKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DropBoxKey(<redacted>)")
    }
}

impl DropBoxKey {
    /// A new key pair from the OS random generator.
    pub fn generate() -> Result<Self> {
        let bytes = crate::random::secret_array::<32>()?;
        Ok(Self {
            secret: BoxSecret::from_bytes(*bytes),
        })
    }

    /// The public half, which the locked app seals entries to.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.secret.public_key().to_bytes()
    }

    /// The private key sealed with the vault key, to keep next to the vault.
    pub fn seal_with(&self, vault: &Vault) -> Result<Vec<u8>> {
        self.seal_for(vault, PURPOSE)
    }

    /// The key kept by [`DropBoxKey::seal_with`].
    pub fn open_with(vault: &Vault, sealed: &[u8]) -> Result<Self> {
        Self::open_for(vault, PURPOSE, sealed)
    }

    /// The private key of another box of the same kind (the security log's, CRYPTO.md §3.11)
    /// sealed with the vault key under its own `purpose`, so neither key opens as the other.
    pub fn seal_for(&self, vault: &Vault, purpose: &str) -> Result<Vec<u8>> {
        let bytes = Zeroizing::new(self.secret.to_bytes());
        vault.seal_local(purpose, bytes.as_ref())
    }

    /// The key kept by [`DropBoxKey::seal_for`] with the same `purpose`.
    pub fn open_for(vault: &Vault, purpose: &str, sealed: &[u8]) -> Result<Self> {
        let bytes = vault.open_local(purpose, sealed)?;
        let array: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::Malformed)?;
        let array = Zeroizing::new(array);
        Ok(Self {
            secret: BoxSecret::from_bytes(*array),
        })
    }

    /// The key [`DropBoxKey::seal_with`] sealed under `former` (the vault key before a
    /// renewal), sealed again under the vault's key now; the key itself, and so the entries
    /// sealed to it, stay the same.
    pub fn reseal_with(vault: &Vault, former: &FormerKey, sealed: &[u8]) -> Result<Vec<u8>> {
        Self::reseal_for(vault, former, PURPOSE, sealed)
    }

    /// [`DropBoxKey::reseal_with`] for a key kept by [`DropBoxKey::seal_for`].
    pub fn reseal_for(
        vault: &Vault,
        former: &FormerKey,
        purpose: &str,
        sealed: &[u8],
    ) -> Result<Vec<u8>> {
        vault.reseal_local(former, purpose, sealed)
    }

    /// Opens one entry written by [`seal_entry`] for this vault.
    pub fn open_entry(&self, vault: &Vault, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let plain = Zeroizing::new(
            self.secret
                .unseal(sealed)
                .map_err(|_| Error::DecryptionFailed)?,
        );
        let id = vault.id_hex();
        let rest = plain
            .strip_prefix(id.as_bytes())
            .ok_or(Error::DecryptionFailed)?;
        Ok(Zeroizing::new(padding::unpad(rest)?.to_vec()))
    }
}

/// Seals `data` for vault `vault_id` (its hex id) to the drop box's public key.
pub fn seal_entry(
    public_key: &[u8; PUBLIC_KEY_LEN],
    vault_id: &str,
    data: &[u8],
) -> Result<Vec<u8>> {
    let padded = padding::pad(data, padding::item_bucket)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(vault_id.len() + padded.len()));
    plain.extend_from_slice(vault_id.as_bytes());
    plain.extend_from_slice(&padded);
    PublicKey::from_bytes(*public_key)
        .seal(&mut OsRng, &plain)
        .map_err(|_| Error::Rng)
}

/// The key the desktop app tags the entries it writes with (CRYPTO.md §3.5): random, sealed
/// with the vault key in the drop file, and kept by the app (under the key shield) from an
/// unlock to the end of its run. A program that can write the file but not read the app's
/// memory or open the vault can't make an entry that verifies. Wiped when dropped.
pub struct EntryTagKey(ShieldedKey);

impl std::fmt::Debug for EntryTagKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EntryTagKey(<redacted>)")
    }
}

impl EntryTagKey {
    /// A new random key, taken in by the key shield at once.
    pub fn generate() -> Result<Self> {
        Ok(Self(ShieldedKey::new(random::secret_array::<
            { aead::KEY_LEN },
        >()?)))
    }

    /// The key sealed with the vault key, to keep in the drop file.
    pub fn seal_with(&self, vault: &Vault) -> Result<Vec<u8>> {
        vault.seal_local(TAG_PURPOSE, self.0.open().as_slice())
    }

    /// The key kept by [`EntryTagKey::seal_with`].
    pub fn open_with(vault: &Vault, sealed: &[u8]) -> Result<Self> {
        let bytes = vault.open_local(TAG_PURPOSE, sealed)?;
        let array: [u8; aead::KEY_LEN] =
            bytes.as_slice().try_into().map_err(|_| Error::Malformed)?;
        Ok(Self(ShieldedKey::new(Zeroizing::new(array))))
    }

    /// The key [`EntryTagKey::seal_with`] sealed under `former` (the vault key before a
    /// renewal), sealed again under the vault's key now; the key itself stays.
    pub fn reseal_with(vault: &Vault, former: &FormerKey, sealed: &[u8]) -> Result<Vec<u8>> {
        vault.reseal_local(former, TAG_PURPOSE, sealed)
    }

    fn mac(&self, vault_id: &str, entry: &[u8]) -> Hmac<Sha256> {
        let key = self.0.open();
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_slice())
            .expect("HMAC accepts any key length");
        mac.update(TAG_LABEL);
        mac.update(vault_id.as_bytes());
        mac.update(b"/");
        mac.update(entry);
        mac
    }

    /// The tag of `entry` (as [`seal_entry`] made it) for vault `vault_id` (its hex id).
    pub fn tag(&self, vault_id: &str, entry: &[u8]) -> [u8; TAG_LEN] {
        self.mac(vault_id, entry).finalize().into_bytes().into()
    }

    /// Whether `tag` is this key's tag of `entry` for vault `vault_id` (compared in constant
    /// time).
    pub fn verify(&self, vault_id: &str, entry: &[u8], tag: &[u8; TAG_LEN]) -> bool {
        self.mac(vault_id, entry).verify_slice(tag).is_ok()
    }
}

/// A stable item ID for an authenticated queued login. Reprocessing the same ciphertext
/// after an interrupted drain must not create a second item.
pub fn entry_id(entry: &[u8]) -> crate::ItemId {
    use sha2::{Digest, Sha256};

    let mut hash = Sha256::new();
    hash.update(b"vault-v0/drop-box-item/");
    hash.update(entry);
    let digest = hash.finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    crate::ItemId::from_bytes(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfParams, SecretKey};

    #[test]
    fn only_the_apps_tag_key_tags_an_entry() {
        let vault = new_vault();
        let key = EntryTagKey::generate().unwrap();
        let sealed = key.seal_with(&vault).unwrap();
        let id = vault.id_hex();
        let entry = b"an entry".to_vec();
        let tag = key.tag(&id, &entry);
        // Kept sealed with the vault key, and the same key once opened.
        let opened = EntryTagKey::open_with(&vault, &sealed).unwrap();
        assert!(opened.verify(&id, &entry, &tag));
        // Another entry, another vault, another key, a changed tag: refused.
        assert!(!opened.verify(&id, b"an entrx", &tag));
        assert!(!opened.verify(&new_vault().id_hex(), &entry, &tag));
        assert!(!EntryTagKey::generate().unwrap().verify(&id, &entry, &tag));
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(!opened.verify(&id, &entry, &bad));
        // Neither the drop box's private key nor another vault opens as it.
        assert!(EntryTagKey::open_with(&new_vault(), &sealed).is_err());
        let private = DropBoxKey::generate().unwrap().seal_with(&vault).unwrap();
        assert!(EntryTagKey::open_with(&vault, &private).is_err());
        assert!(DropBoxKey::open_with(&vault, &sealed).is_err());
        assert_eq!(format!("{key:?}"), "EntryTagKey(<redacted>)");
    }

    fn new_vault() -> Vault {
        Vault::create(
            "pw",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn only_the_open_vault_reads_what_was_dropped() {
        let vault = new_vault();
        let key = DropBoxKey::generate().unwrap();
        let sealed_key = key.seal_with(&vault).unwrap();
        let public = key.public_key();
        drop(key);

        // Written with the public key alone (the locked app).
        let entry = seal_entry(&public, &vault.id_hex(), b"login bytes").unwrap();
        assert!(!entry.windows(5).any(|w| w == b"login"));
        let again = seal_entry(&public, &vault.id_hex(), b"login bytes").unwrap();
        assert_ne!(entry, again, "a fresh ephemeral key each time");
        // Padded: short and long entries of one bucket have the same size.
        assert_eq!(
            entry.len(),
            seal_entry(&public, &vault.id_hex(), b"x").unwrap().len()
        );

        let key = DropBoxKey::open_with(&vault, &sealed_key).unwrap();
        assert_eq!(key.public_key(), public);
        assert_eq!(
            key.open_entry(&vault, &entry).unwrap().as_slice(),
            b"login bytes"
        );

        // Another vault can't open the key, nor take an entry meant for this one.
        let other = new_vault();
        assert!(DropBoxKey::open_with(&other, &sealed_key).is_err());
        let moved = seal_entry(&public, &other.id_hex(), b"login bytes").unwrap();
        assert!(key.open_entry(&vault, &moved).is_err());
        // Tampering is caught.
        let mut bad = entry.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(key.open_entry(&vault, &bad).is_err());
        assert!(!format!("{key:?}").contains(&format!("{:?}", &public[..4])));
    }

    #[test]
    fn a_key_sealed_for_one_purpose_doesnt_open_as_another() {
        let vault = new_vault();
        let key = DropBoxKey::generate().unwrap();
        let sealed = key.seal_for(&vault, "security-log").unwrap();
        assert!(DropBoxKey::open_with(&vault, &sealed).is_err());
        let opened = DropBoxKey::open_for(&vault, "security-log", &sealed).unwrap();
        assert_eq!(opened.public_key(), key.public_key());
        assert!(
            DropBoxKey::open_for(&vault, "security-log", &key.seal_with(&vault).unwrap()).is_err()
        );
    }
}
