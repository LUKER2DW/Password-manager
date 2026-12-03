//! Logins saved from the browser while the vault is locked (see `vault_core::drop_box` for
//! the keys and `vault_browser::locked::answer_locked_save` for what is accepted).
//!
//! One file per vault next to the app's other files, `browser-drop-<vault id>.bin`: the drop
//! box's public key, its private key and its tag key sealed with the vault key, and the logins
//! sealed to the public key since the last unlock, each with the app's tag. The locked app only
//! appends, with the public key and the tag key it took from the open vault in this run
//! ([`Keeping`], in memory); the next unlock opens the entries, adds them as items and empties
//! the list. Without an unlock in this run the app keeps nothing (the browser hears "locked").
//!
//! Any program of the person's can write the file too, so what is in it is taken for what it
//! is (CRYPTO.md §3.5):
//! - an entry with the app's tag changes a login (a new password, the old one in its history)
//!   only when it was saved after the login's password was last set, so an older entry put back
//!   changes nothing;
//! - an entry without it (an earlier version's, or anyone's) never changes a login: it is added
//!   as a login of its own, unless the vault has that very login already;
//! - a public key swapped in the file is never sealed to: the app seals to the one it took from
//!   the vault.

use std::{collections::HashMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use vault_browser::{
    locked::QueuedLogin,
    origin::{Origin, item_matches},
};
use vault_core::{
    ItemData, ItemId, ItemKind, Vault,
    drop_box::{self, DropBoxKey, EntryTagKey, PUBLIC_KEY_LEN, TAG_LEN},
    storage,
};
use vault_platform::paths;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{Controller, notice};

/// Entries kept at most while locked; later saves are refused as locked.
const MAX_ENTRIES: usize = 200;
/// What the file starts with since its entries carry tags; an earlier version's file is a bare
/// [`DropFileV1`].
const MAGIC: &[u8; 8] = b"VDROP\x00\x02\x00";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DropFile {
    public_key: [u8; PUBLIC_KEY_LEN],
    sealed_key: Vec<u8>,
    /// The tag key sealed with the vault key; empty in an earlier version's file.
    sealed_tag: Vec<u8>,
    entries: Vec<Entry>,
}

/// One login, sealed to the public key, and the app's tag of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    sealed: Vec<u8>,
    /// None for an entry an earlier version wrote (or one no app wrote).
    tag: Option<[u8; TAG_LEN]>,
}

/// The file as versions before tags wrote it.
#[derive(Deserialize)]
struct DropFileV1 {
    public_key: [u8; PUBLIC_KEY_LEN],
    sealed_key: Vec<u8>,
    entries: Vec<Vec<u8>>,
}

/// One login, as sealed in a tagged entry.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Dropped {
    url: String,
    title: String,
    username: String,
    password: String,
    /// When it was saved (Unix seconds): never applied over a password set later.
    at: i64,
}

/// One login, as an earlier version sealed it (untagged).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct DroppedV1 {
    url: String,
    title: String,
    username: String,
    password: String,
}

/// What the locked app writes with, taken from the open vault at an unlock and kept for the
/// rest of the run: the public key (never the file's, which anyone may have changed) and the
/// tag key, under the key shield.
pub(super) struct Keeping {
    vault_id: String,
    public_key: [u8; PUBLIC_KEY_LEN],
    tag: EntryTagKey,
}

impl Keeping {
    pub(super) fn vault_id(&self) -> &str {
        &self.vault_id
    }
}

fn path(vault_id: &str) -> Option<PathBuf> {
    Some(
        paths::app_dir()
            .ok()?
            .join(format!("browser-drop-{vault_id}.bin")),
    )
}

fn decode(bytes: &[u8]) -> Option<DropFile> {
    if let Some(rest) = bytes.strip_prefix(MAGIC.as_slice()) {
        return postcard::from_bytes(rest).ok();
    }
    let old: DropFileV1 = postcard::from_bytes(bytes).ok()?;
    Some(DropFile {
        public_key: old.public_key,
        sealed_key: old.sealed_key,
        sealed_tag: Vec::new(),
        entries: old
            .entries
            .into_iter()
            .map(|sealed| Entry { sealed, tag: None })
            .collect(),
    })
}

fn encode(file: &DropFile) -> Option<Vec<u8>> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(postcard::to_allocvec(file).ok()?);
    Some(bytes)
}

fn read(vault_id: &str) -> Option<DropFile> {
    decode(&std::fs::read(path(vault_id)?).ok()?)
}

fn write(vault_id: &str, file: &DropFile) -> Option<()> {
    let path = path(vault_id)?;
    std::fs::create_dir_all(path.parent()?).ok()?;
    storage::write_atomic(&path, &encode(file)?).ok()
}

/// After a renewal of the vault key: the drop box's keys sealed again under the new one (the
/// keys themselves stay, so the logins sealed and tagged while locked still open and verify).
pub(super) fn reseal(vault: &Vault, former: &vault_core::FormerKey) {
    let id = vault.id_hex();
    let Some(mut file) = read(&id) else {
        return;
    };
    let Ok(sealed_key) = DropBoxKey::reseal_with(vault, former, &file.sealed_key) else {
        return;
    };
    file.sealed_key = sealed_key;
    if !file.sealed_tag.is_empty() {
        let Ok(sealed_tag) = EntryTagKey::reseal_with(vault, former, &file.sealed_tag) else {
            return;
        };
        file.sealed_tag = sealed_tag;
    }
    if write(&id, &file).is_some()
        && let Some(path) = path(&id)
    {
        let _ = std::fs::remove_file(storage::backup_path(&path));
    }
}

pub(super) fn remove(vault_id: &str) {
    if let Some(path) = path(vault_id) {
        let _ = std::fs::remove_file(storage::backup_path(&path));
        let _ = std::fs::remove_file(path);
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Seals a login saved while the vault is locked, tags it, and keeps it for the next unlock.
/// `false` when there is no drop box for that vault (it is made at an unlock with the browser
/// extension on) or it is full.
pub(super) fn keep(keeping: &Keeping, login: QueuedLogin) -> bool {
    let id = keeping.vault_id.as_str();
    let Some(mut file) = read(id) else {
        return false;
    };
    if file.entries.len() >= MAX_ENTRIES {
        return false;
    }
    let dropped = Dropped {
        url: login.url,
        title: login.title,
        username: login.username,
        password: login.password.as_str().to_owned(),
        at: unix_now(),
    };
    let Ok(plain) = postcard::to_allocvec(&dropped).map(Zeroizing::new) else {
        return false;
    };
    let Ok(sealed) = drop_box::seal_entry(&keeping.public_key, id, &plain) else {
        return false;
    };
    let tag = keeping.tag.tag(id, &sealed);
    // The vault's public key, whatever the file says now.
    file.public_key = keeping.public_key;
    file.entries.push(Entry {
        sealed,
        tag: Some(tag),
    });
    write(id, &file).is_some()
}

impl Controller {
    /// At unlock, and again when the item lock opens: stores the logins the browser saved
    /// while the vault was locked, makes the drop box when the browser extension is on and
    /// there is none yet, and keeps in memory what the locked app writes with until the app
    /// ends.
    ///
    /// The browser was told each of them is kept, so none the app wrote is dropped unread: the
    /// drop file keeps every such entry that is not in the saved vault yet (one whose login is
    /// behind the closed item lock, or one this copy can't read), and loses only those stored
    /// now, already there, or older than the login's password.
    pub(super) fn open_drop_box(&self) {
        let wanted = self.state.borrow().settings.browser_extension;
        // The drop file is emptied only once its logins are safe in the saved vault: emptied
        // before a save that then fails, they would live only in memory.
        let mut rewrite: Option<DropFile> = None;
        let mut keeping: Option<Keeping> = None;
        let id;
        let outcome = {
            let mut state = self.state.borrow_mut();
            let lock_open = state.secrets_open;
            let Some(session) = state.session.as_mut() else {
                return;
            };
            let vault = &mut session.vault;
            id = vault.id_hex();
            let opened = read(&id).map(|file| {
                let key = DropBoxKey::open_with(vault, &file.sealed_key);
                (file, key)
            });
            match opened {
                Some((file, Ok(key))) => {
                    let tag = (!file.sealed_tag.is_empty())
                        .then(|| EntryTagKey::open_with(vault, &file.sealed_tag).ok())
                        .flatten();
                    let mut outcome =
                        add_entries(vault, &key, tag.as_ref(), &file.entries, lock_open);
                    // A public key that isn't the private key's, or a tag key that doesn't
                    // open: the file was changed by someone else.
                    outcome.file_changed = file.public_key != key.public_key()
                        || (!file.sealed_tag.is_empty() && tag.is_none());
                    // The tag key from now on: the file's, or a new one in a file without.
                    let tag = match tag {
                        Some(tag) => Some((tag, file.sealed_tag.clone())),
                        None => EntryTagKey::generate().ok().and_then(|tag| {
                            let sealed = tag.seal_with(vault).ok()?;
                            Some((tag, sealed))
                        }),
                    };
                    if let Some((tag, sealed_tag)) = tag {
                        let public_key = key.public_key();
                        let now = DropFile {
                            public_key,
                            sealed_key: file.sealed_key.clone(),
                            sealed_tag,
                            entries: outcome.kept.clone(),
                        };
                        if now != file {
                            rewrite = Some(now);
                        }
                        keeping = Some(Keeping {
                            vault_id: id.clone(),
                            public_key,
                            tag,
                        });
                    } else if outcome.kept != file.entries {
                        rewrite = Some(DropFile {
                            entries: outcome.kept.clone(),
                            ..file
                        });
                    }
                    outcome
                }
                // Another vault's key under this id, or a damaged file: start over.
                Some((_, Err(_))) => {
                    remove(&id);
                    if wanted {
                        keeping = create(vault);
                    }
                    Added {
                        file_changed: true,
                        ..Added::default()
                    }
                }
                None => {
                    if wanted {
                        keeping = create(vault);
                    }
                    Added::default()
                }
            }
        };
        if outcome.stored > 0 {
            self.state.borrow_mut().summaries_stale = true;
            if !self.save_vault() {
                // Kept in the drop file: the next unlock stores them again (what is there by
                // then with the same password is skipped, so nothing is doubled).
                self.drop_box_foreign(&outcome);
                return;
            }
            self.refresh_list();
            self.notify_long(notice::BROWSER_DROPPED, &outcome.stored.to_string());
        }
        let written = rewrite.is_none_or(|file| write(&id, &file).is_some());
        // What the locked app writes with, once the file holds the same keys.
        if written && keeping.is_some() {
            self.state.borrow_mut().drop_keeping = keeping;
        }
        if outcome.behind_lock > 0 {
            self.notify_long(
                notice::BROWSER_DROPPED_WAITING,
                &outcome.behind_lock.to_string(),
            );
        }
        // Last: what the person most needs to hear.
        self.drop_box_foreign(&outcome);
    }

    /// What someone other than the app wrote into the drop box: a line in the security log and
    /// a word to the person (nothing it held changed a login, `add_untagged`).
    fn drop_box_foreign(&self, outcome: &Added) {
        use vault_platform::security_log::{Event, foreign, kind};
        let now = super::view::now_unix();
        if outcome.file_changed {
            self.log_event(Event::new(kind::DROP_FOREIGN, now).detail(foreign::FILE));
        }
        if outcome.foreign > 0 {
            self.log_event(
                Event::new(kind::DROP_FOREIGN, now).detail(&outcome.foreign.to_string()),
            );
        }
        if outcome.file_changed || outcome.foreign > 0 {
            self.notify_long(notice::DROP_FOREIGN, &outcome.foreign.to_string());
        }
    }
}

/// What the drop box's entries became.
#[derive(Default)]
struct Added {
    /// Logins added, or updated with a new password (the old one in their history).
    stored: usize,
    /// Entries for a login behind the closed item lock: they wait for it to open.
    behind_lock: usize,
    /// The entries to keep in the drop file: every one of the app's not in the vault now.
    kept: Vec<Entry>,
    /// Entries without the app's tag in a file that has one: someone else wrote them.
    foreign: usize,
    /// The file's keys weren't the app's (a public key swapped, a sealed key or tag key that
    /// doesn't open): someone else changed or replaced it.
    file_changed: bool,
}

/// A new drop box for `vault`, written, and what the locked app writes with.
fn create(vault: &Vault) -> Option<Keeping> {
    let key = DropBoxKey::generate().ok()?;
    let tag = EntryTagKey::generate().ok()?;
    let file = DropFile {
        public_key: key.public_key(),
        sealed_key: key.seal_with(vault).ok()?,
        sealed_tag: tag.seal_with(vault).ok()?,
        entries: Vec::new(),
    };
    write(&vault.id_hex(), &file)?;
    Some(Keeping {
        vault_id: vault.id_hex(),
        public_key: file.public_key,
        tag,
    })
}

/// What one entry became.
enum Outcome {
    /// Added as a login, or a login's new password (the old one in its history).
    Stored,
    /// Nothing to do: the vault has it already (a login for that site and username with that
    /// password), or the login's password was set after the entry was saved.
    Done,
    /// A login for that site and username is behind the closed item lock: whether its
    /// password is this one is known once the lock opens.
    BehindLock,
    /// The app's entry, not storable here: kept.
    Unread,
}

/// An entry opened: the login, when it was saved (the app's entries only), and whether the
/// app's tag vouches for it.
struct Opened {
    url: String,
    title: String,
    username: String,
    password: Zeroizing<String>,
    at: i64,
    tagged: bool,
}

/// Whether `entry` carries `tag`'s tag (the app wrote it).
fn tagged(vault_id: &str, tag: Option<&EntryTagKey>, entry: &Entry) -> bool {
    match (tag, &entry.tag) {
        (Some(key), Some(tag)) => key.verify(vault_id, &entry.sealed, tag),
        _ => false,
    }
}

fn open(vault: &Vault, key: &DropBoxKey, tagged: bool, entry: &Entry) -> Option<Opened> {
    let plain = key.open_entry(vault, &entry.sealed).ok()?;
    let (url, title, username, password, at) = if tagged {
        let dropped = postcard::from_bytes::<Dropped>(&plain).ok()?;
        (
            dropped.url.clone(),
            dropped.title.clone(),
            dropped.username.clone(),
            dropped.password.clone(),
            dropped.at,
        )
    } else {
        let dropped = postcard::from_bytes::<DroppedV1>(&plain).ok()?;
        (
            dropped.url.clone(),
            dropped.title.clone(),
            dropped.username.clone(),
            dropped.password.clone(),
            0,
        )
    };
    Some(Opened {
        url,
        title,
        username,
        password: Zeroizing::new(password),
        at,
        tagged,
    })
}

/// Stores each entry. The app's (tagged) entries in the order they were saved: a login of
/// their own, or the new password of the login for that site and username (the old one goes
/// into its history) when that login's password was set before the entry. Nothing a person
/// saved is lost by being "already known": only the very same password is. A login behind the
/// item lock changes only while the lock is open here (`lock_open`), as when the browser
/// changes it. Entries without the app's tag never change a login: each is added as a login of
/// its own unless the vault has that very login; one that can't be read is dropped.
fn add_entries(
    vault: &mut Vault,
    key: &DropBoxKey,
    tag: Option<&EntryTagKey>,
    entries: &[Entry],
    lock_open: bool,
) -> Added {
    let id = vault.id_hex();
    let mut added = Added::default();
    let mut opened = Vec::new();
    for entry in entries {
        let tagged = tagged(&id, tag, entry);
        // A file with a tag key holds only the app's entries; an earlier version's file (no
        // tag key) holds untagged ones of its own.
        if tag.is_some() && !tagged {
            added.foreign += 1;
        }
        match open(vault, key, tagged, entry) {
            Some(login) => opened.push((login, entry)),
            // The app's own, unread by this copy: kept. Anyone else's: dropped.
            None if tagged => added.kept.push(entry.clone()),
            None => {}
        }
    }
    // The app's entries first, oldest first, so the newest password saved for a login is the
    // one it keeps.
    opened.sort_by_key(|(login, _)| (!login.tagged, login.at));
    // Each login's password as it was set before these entries: what an entry must be newer
    // than.
    let mut set_at: HashMap<ItemId, i64> = HashMap::new();
    for (login, entry) in opened {
        let outcome = if login.tagged {
            add_tagged(vault, &login, lock_open, &mut set_at)
        } else {
            add_untagged(vault, &login)
        };
        match outcome {
            Outcome::Stored => added.stored += 1,
            Outcome::Done => {}
            Outcome::BehindLock => {
                added.behind_lock += 1;
                added.kept.push(entry.clone());
            }
            Outcome::Unread => added.kept.push(entry.clone()),
        }
    }
    added
}

/// The logins for the entry's site and username; `None` for an address that isn't a page's.
fn matching(vault: &Vault, login: &Opened) -> Option<Vec<(ItemId, ItemData)>> {
    let origin = Origin::of_page(&login.url).ok()?;
    Some(
        vault
            .item_ids()
            .filter_map(|id| Some((id, vault.get_item(&id).ok()?)))
            .filter(|(_, item)| {
                item.kind == ItemKind::Login
                    && item.username == login.username
                    && item_matches(&item.urls, &origin)
            })
            .collect(),
    )
}

/// Whether one of `matching` is that very login (its password readable and the same).
fn has_it(matching: &[(ItemId, ItemData)], login: &Opened) -> bool {
    matching
        .iter()
        .any(|(_, item)| !item.is_locked() && item.password == *login.password)
}

fn add_login(vault: &mut Vault, login: &Opened) -> Option<ItemId> {
    let item = ItemData::login(&login.title, &login.username, &login.password, &login.url);
    vault.add_item(&item).ok()
}

fn add_tagged(
    vault: &mut Vault,
    login: &Opened,
    lock_open: bool,
    set_at: &mut HashMap<ItemId, i64>,
) -> Outcome {
    let Some(matching) = matching(vault, login) else {
        return Outcome::Unread;
    };
    if has_it(&matching, login) {
        return Outcome::Done;
    }
    // A login for it takes the new password; one behind the closed item lock might already
    // have it (and changes only with the lock open), so the entry waits for the lock rather
    // than add a second login.
    let may_change = |item: &ItemData| !item.is_locked() && (lock_open || !vault.guards(item));
    if let Some((id, item)) = matching.iter().find(|(_, item)| may_change(item)) {
        let before = *set_at.entry(*id).or_insert_with(|| item.password_set_at());
        // Set after this entry was saved (here or on another device): the entry is older.
        if login.at <= before {
            return Outcome::Done;
        }
        let mut item = item.clone();
        item.password.clone_from(&login.password);
        item.touch();
        return match vault.update_item(id, &item) {
            Ok(()) => Outcome::Stored,
            Err(vault_core::Error::SecretsLocked) => Outcome::BehindLock,
            Err(_) => Outcome::Unread,
        };
    }
    if !matching.is_empty() {
        return Outcome::BehindLock;
    }
    match add_login(vault, login) {
        Some(id) => {
            set_at.insert(id, login.at);
            Outcome::Stored
        }
        None => Outcome::Unread,
    }
}

/// An entry no app vouches for: never a change to a login, at most a login of its own.
fn add_untagged(vault: &mut Vault, login: &Opened) -> Outcome {
    match matching(vault, login) {
        Some(matching) if !has_it(&matching, login) => match add_login(vault, login) {
            Some(_) => Outcome::Stored,
            None => Outcome::Done,
        },
        _ => Outcome::Done,
    }
}

#[cfg(test)]
mod tests {
    use vault_core::{GuardCheck, KdfParams, SecretKey};

    use super::*;

    fn vault() -> Vault {
        Vault::create(
            "pw",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap()
    }

    /// An entry as the locked app writes it: sealed, tagged, saved at `at`.
    fn tagged(
        keys: (&DropBoxKey, &EntryTagKey),
        vault: &Vault,
        login: (&str, &str, &str),
        at: i64,
    ) -> Entry {
        let (url, username, password) = login;
        let dropped = Dropped {
            url: url.into(),
            title: "Shop".into(),
            username: username.into(),
            password: password.into(),
            at,
        };
        let sealed = drop_box::seal_entry(
            &keys.0.public_key(),
            &vault.id_hex(),
            &postcard::to_allocvec(&dropped).unwrap(),
        )
        .unwrap();
        Entry {
            tag: Some(keys.1.tag(&vault.id_hex(), &sealed)),
            sealed,
        }
    }

    /// An entry written without the tag key: an earlier version's, or another program's.
    fn untagged(key: &DropBoxKey, vault: &Vault, login: (&str, &str, &str)) -> Entry {
        let (url, username, password) = login;
        let dropped = DroppedV1 {
            url: url.into(),
            title: "Shop".into(),
            username: username.into(),
            password: password.into(),
        };
        Entry {
            sealed: drop_box::seal_entry(
                &key.public_key(),
                &vault.id_hex(),
                &postcard::to_allocvec(&dropped).unwrap(),
            )
            .unwrap(),
            tag: None,
        }
    }

    fn logins(vault: &Vault, username: &str) -> Vec<ItemData> {
        vault
            .item_ids()
            .map(|id| vault.get_item(&id).unwrap())
            .filter(|item| item.username == username)
            .collect()
    }

    fn find(vault: &Vault, title: &str) -> ItemData {
        vault
            .item_ids()
            .map(|id| vault.get_item(&id).unwrap())
            .find(|item| item.title == title)
            .unwrap()
    }

    fn add_github(vault: &mut Vault, password: &str) {
        vault
            .add_item(&ItemData::login(
                "GitHub",
                "octocat",
                password,
                "https://github.com",
            ))
            .unwrap();
    }

    fn keys() -> (DropBoxKey, EntryTagKey) {
        (
            DropBoxKey::generate().unwrap(),
            EntryTagKey::generate().unwrap(),
        )
    }

    #[test]
    fn dropped_logins_join_the_vault_once() {
        let mut vault = vault();
        add_github(&mut vault, "new-secret");
        let (key, tag) = keys();
        let later = unix_now() + 10;
        let unread = Entry {
            tag: Some(tag.tag(&vault.id_hex(), &[1, 2, 3])),
            sealed: vec![1, 2, 3],
        };
        let entries = vec![
            tagged(
                (&key, &tag),
                &vault,
                ("https://shop.example", "me", "new-secret"),
                later,
            ),
            tagged(
                (&key, &tag),
                &vault,
                ("https://github.com", "octocat", "new-secret"),
                later,
            ),
            unread.clone(),
        ];
        let added = add_entries(&mut vault, &key, Some(&tag), &entries, false);
        assert_eq!(
            added.stored, 1,
            "the same login with the same password is there"
        );
        let shop = find(&vault, "Shop");
        assert_eq!(
            (shop.username.as_str(), shop.password.as_str()),
            ("me", "new-secret")
        );
        // What the app wrote but this copy couldn't read is kept, never dropped unseen.
        assert_eq!(added.kept, [unread]);
        let again = add_entries(&mut vault, &key, Some(&tag), &entries, false);
        assert_eq!(again.stored, 0, "already there");
        assert_eq!(vault.item_ids().count(), 2);
    }

    #[test]
    fn a_new_password_for_a_known_login_is_never_lost() {
        let mut vault = vault();
        add_github(&mut vault, "old");
        let (key, tag) = keys();
        let entries = vec![tagged(
            (&key, &tag),
            &vault,
            ("https://github.com", "octocat", "changed"),
            unix_now() + 10,
        )];
        let added = add_entries(&mut vault, &key, Some(&tag), &entries, false);
        assert_eq!(added.stored, 1);
        assert!(added.kept.is_empty());
        let github = find(&vault, "GitHub");
        assert_eq!(github.password, "changed", "the browser's new password");
        assert_eq!(github.password_history.len(), 1);
        assert_eq!(
            github.password_history[0].password, "old",
            "kept in its history"
        );
        assert_eq!(vault.item_ids().count(), 1, "no second login");
    }

    #[test]
    fn a_new_password_for_a_locked_login_waits_for_the_item_lock() {
        let mut vault = vault();
        vault
            .add_item(&ItemData::login(
                "Bank",
                "me",
                "old",
                "https://bank.example",
            ))
            .unwrap();
        vault
            .set_item_guard(true, GuardCheck::Pin, Some("4821"), Some("pw"))
            .unwrap();
        vault.lock_secrets();
        let (key, tag) = keys();
        let entries = vec![tagged(
            (&key, &tag),
            &vault,
            ("https://bank.example", "me", "changed"),
            unix_now() + 10,
        )];
        // Closed: kept for later, nothing changed, no second login.
        let added = add_entries(&mut vault, &key, Some(&tag), &entries, false);
        assert_eq!((added.stored, added.behind_lock), (0, 1));
        assert_eq!(added.kept, entries);
        assert_eq!(vault.item_ids().count(), 1);
        // Opened: the login takes it.
        assert!(vault.unlock_secrets("4821").unwrap());
        let added = add_entries(&mut vault, &key, Some(&tag), &entries, true);
        assert_eq!((added.stored, added.behind_lock), (1, 0));
        assert!(added.kept.is_empty());
        let bank = find(&vault, "Bank");
        assert_eq!(bank.password, "changed");
        assert_eq!(bank.password_history[0].password, "old");
    }

    /// F5 (security review 2026-12-02): any program of the person's can append to the drop
    /// file. What it writes without the app's tag key never changes a login.
    #[test]
    fn entries_no_app_vouches_for_never_change_a_login() {
        let mut vault = vault();
        add_github(&mut vault, "real");
        let (key, tag) = keys();
        let forged = ("https://github.com", "octocat", "forged");
        let wrong_key = EntryTagKey::generate().unwrap();
        let entries = vec![
            // No tag at all (as an earlier version wrote them).
            untagged(&key, &vault, forged),
            // A tag made with another key.
            tagged((&key, &wrong_key), &vault, forged, unix_now() + 10),
            // The very login the vault has: nothing to add.
            untagged(&key, &vault, ("https://github.com", "octocat", "real")),
            // Garbage: dropped, not kept for ever.
            Entry {
                sealed: vec![1, 2, 3],
                tag: None,
            },
        ];
        let added = add_entries(&mut vault, &key, Some(&tag), &entries, false);
        assert!(added.kept.is_empty(), "nothing of another program's kept");
        let github = find(&vault, "GitHub");
        assert_eq!(github.password, "real", "the login itself is untouched");
        assert!(github.password_history.is_empty());
        // Each stands as a login of its own (the second is the same as the first by then).
        assert_eq!(added.stored, 1);
        let all = logins(&vault, "octocat");
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|item| item.password == "forged"));
        // Every one of them is counted as someone else's, for the security log.
        assert_eq!(added.foreign, 4);
        // A file without a tag key (an earlier version's) is read the same way, and its
        // untagged entries are its own: none counted.
        let mut vault2 = self::vault();
        add_github(&mut vault2, "real");
        let entry = tagged((&key, &tag), &vault2, forged, unix_now() + 10);
        let added = add_entries(&mut vault2, &key, None, &[entry], false);
        assert_eq!(find(&vault2, "GitHub").password, "real");
        assert_eq!(added.foreign, 0);
    }

    /// An entry of the app's own never takes the place of a password set after it was saved:
    /// a copy of an older drop file put back changes nothing, and two passwords saved for one
    /// login leave the newer one, whatever their order in the file.
    #[test]
    fn an_older_entry_never_overrides_a_newer_password() {
        let mut vault = vault();
        add_github(&mut vault, "current");
        let (key, tag) = keys();
        let login = |password| ("https://github.com", "octocat", password);
        let older = vec![tagged((&key, &tag), &vault, login("from-before"), 1)];
        let added = add_entries(&mut vault, &key, Some(&tag), &older, false);
        assert_eq!(added.stored, 0);
        assert!(added.kept.is_empty(), "nothing to wait for");
        assert_eq!(find(&vault, "GitHub").password, "current");

        let now = unix_now();
        let swapped = vec![
            tagged((&key, &tag), &vault, login("second"), now + 20),
            tagged((&key, &tag), &vault, login("first"), now + 10),
        ];
        let added = add_entries(&mut vault, &key, Some(&tag), &swapped, false);
        assert_eq!(added.stored, 2);
        let github = find(&vault, "GitHub");
        assert_eq!(github.password, "second", "the newer one stays");
        let history: Vec<&str> = github
            .password_history
            .iter()
            .map(|change| change.password.as_str())
            .collect();
        assert_eq!(history, ["current", "first"]);
    }

    #[test]
    fn an_earlier_versions_file_is_read_and_written_anew() {
        #[derive(Serialize)]
        struct V1 {
            public_key: [u8; PUBLIC_KEY_LEN],
            sealed_key: Vec<u8>,
            entries: Vec<Vec<u8>>,
        }
        let old = postcard::to_allocvec(&V1 {
            public_key: [7; PUBLIC_KEY_LEN],
            sealed_key: vec![1, 2],
            entries: vec![vec![3, 4], vec![5]],
        })
        .unwrap();
        let file = decode(&old).unwrap();
        assert_eq!(file.public_key, [7; PUBLIC_KEY_LEN]);
        assert!(file.sealed_tag.is_empty());
        assert_eq!(
            file.entries,
            [
                Entry {
                    sealed: vec![3, 4],
                    tag: None
                },
                Entry {
                    sealed: vec![5],
                    tag: None
                }
            ]
        );
        let mut now = file.clone();
        now.sealed_tag = vec![9];
        now.entries[0].tag = Some([8; TAG_LEN]);
        let bytes = encode(&now).unwrap();
        assert!(bytes.starts_with(MAGIC));
        assert!(decode(&bytes).unwrap() == now);
    }
}
