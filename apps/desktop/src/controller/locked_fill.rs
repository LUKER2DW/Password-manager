//! Filling from the browser while the vault is locked (see `vault_core::locked_fill` for the
//! key and `vault_browser::locked` for what may be answered; CRYPTO.md §3.4).
//!
//! Kept in this app's memory only, never on disk, for the vault this window opens: taken from
//! the open vault (asking nothing) when it opens, after each save, when the item lock opens or
//! closes and when the vault locks, and dropped when the master password session ends, before
//! Windows sleeps or hibernates (like the vault's keys: memory may go into the hibernation
//! file), when the setting or Windows Hello is turned off, and when the app stops. So it works
//! only after the vault was opened in this run of the app, and nothing a program could copy
//! (or open later with a Windows Hello answer it caught) is left anywhere.
//!
//! What it holds, per login the extension may get (never one kept out of the browser or kept
//! to one browser, nor one in the trash, archived or a template): its name, username and
//! websites, the stamp of the version it was taken from (`Vault::item_stamp`), and its
//! password sealed under one of two keys of this run, which the key shield keeps
//! (`vault_core::locked_fill`): logins outside the item lock under one, logins behind it under
//! the other. A login behind a closed item lock that encrypts is not readable here; the
//! password kept before stays, for that very version of the login only (changed meanwhile, on
//! another device say, it is not fillable until the item lock opens here again, and is never
//! filled with its old password on its new website).
//!
//! Each password is handed out after Windows Hello, asked as the person's presence with a fresh
//! challenge (`DeviceVerifier::verify`), one password per answer, within the master password
//! session and the hourly limit (`master_session.rs`). A login behind the item lock is handed
//! out only when the key Windows Hello verified with is one the item lock itself takes here (its
//! own key for a PIN or password, the quick unlock key for the master password): never with less
//! than the open vault asks.
//!
//! Earlier versions kept a file instead (`browser-locked-v2-<vault id>.bin`, and before it
//! `browser-locked-<vault id>.bin`), whose key Windows Hello's fixed signature unwrapped: both
//! are deleted, with their backups, whenever the vault opens.
//!
//! At the next unlock, the fills made while locked since the unlock before (the security log's
//! lines) are shown in a card with "That was me" and "Wasn't me" (U99 3): a program with the
//! extension's copied connection key, whose Windows Hello prompt the person passed, shows up
//! there. "Wasn't me" removes every browser connection (the copied key gets nothing more) and
//! names the logins whose passwords to change.

use std::{collections::HashMap, path::PathBuf};
use vault_platform::website_icons as favicon;

use slint::{ModelRc, SharedString, VecModel};
use vault_browser::locked::{LockedGate, LockedLogin};
use vault_core::{GuardCheck, ItemKind, Vault, locked_fill::LockedFillKey, storage};
use vault_platform::{
    quick_unlock,
    security_log::{Event, Line, SecurityLog, kind},
};
use zeroize::Zeroizing;

use super::{Controller, error, notice, view};
use crate::ui::SecurityLine;

/// The most fills the card lists by name; the rest are counted.
const LISTED: usize = 4;

/// The fills made while the vault was locked since the unlock before this one: the log's
/// [`kind::LOCKED_FILL`] lines (`lines` newest first, as the log reads them) between this
/// unlock's line, the newest unlock, and the one before it. Newest first.
fn fills_since_last_unlock(lines: &[Line]) -> Vec<Event> {
    let mut unlocks = 0;
    let mut fills = Vec::new();
    for line in lines {
        let Line::Event(event) = line else {
            continue;
        };
        match event.kind {
            kind::UNLOCKED => {
                unlocks += 1;
                if unlocks == 2 {
                    break;
                }
            }
            kind::LOCKED_FILL if unlocks == 1 => fills.push(event.clone()),
            _ => {}
        }
    }
    fills
}

/// The names of the logins `fills` were for, each once, in the order they came.
fn logins_of(fills: &[Event]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for fill in fills {
        let name = if fill.title.is_empty() {
            fill.site.as_str()
        } else {
            fill.title.as_str()
        };
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    names.join(", ")
}

/// One login kept for filling while locked.
struct Kept {
    login: LockedLogin,
    /// The version of the login its password was taken from.
    stamp: [u8; 32],
    /// Behind the item lock: handed out only with the key the item lock takes.
    guarded: bool,
    /// Its password, sealed under the key for its side of the item lock; `None` when there is
    /// none to fill (an empty password, or a closed item lock over a login changed since).
    sealed: Option<Vec<u8>>,
}

/// What the locked app fills from, for one vault, in this run.
pub(super) struct LockedFill {
    vault_id: String,
    /// What the item lock checks with, as the vault said when it was last open.
    guard: GuardCheck,
    /// Seals the passwords of logins outside the item lock.
    key: LockedFillKey,
    /// Seals the passwords of logins behind it.
    guarded_key: LockedFillKey,
    kept: Vec<Kept>,
    notice_icons: HashMap<String, Vec<u8>>,
}

impl std::fmt::Debug for LockedFill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedFill")
            .field("vault_id", &self.vault_id)
            .field("logins", &self.kept.len())
            .finish_non_exhaustive()
    }
}

impl LockedFill {
    /// A new one for vault `vault_id`, with two fresh keys and no login yet.
    fn new(vault_id: &str) -> Option<Self> {
        Some(Self {
            vault_id: vault_id.to_owned(),
            guard: GuardCheck::Master,
            key: LockedFillKey::generate().ok()?,
            guarded_key: LockedFillKey::generate().ok()?,
            kept: Vec::new(),
            notice_icons: HashMap::new(),
        })
    }

    /// Takes the logins of `vault` (open) as they are now. The password of a login behind a
    /// closed item lock that encrypts can't be read: the one kept before stays, only while the
    /// login is still the version it was kept for.
    fn rebuild(&mut self, vault: &Vault) {
        let id = vault.id_hex();
        let mut kept = Vec::new();
        for item_id in vault.item_ids() {
            let Ok(item) = vault.get_item(&item_id) else {
                continue;
            };
            // What is kept out of the browser, or kept to one pairing, is never here: it is
            // read while the vault is locked, by whichever extension is connected then (S18).
            if item.kind != ItemKind::Login || !vault.reaches_browser(&item, None) {
                continue;
            }
            let Some(stamp) = vault.item_stamp(&item_id) else {
                continue;
            };
            let hex = item_id.to_hex();
            let guarded = vault.guards(&item);
            let sealed = if item.is_locked() {
                self.kept
                    .iter()
                    .find(|before| before.login.id == hex && before.stamp == stamp)
                    .and_then(|before| before.sealed.clone())
            } else if item.password.is_empty() {
                None
            } else {
                let key = if guarded {
                    &self.guarded_key
                } else {
                    &self.key
                };
                key.seal(&id, &hex, &stamp, &item.password).ok()
            };
            kept.push(Kept {
                login: LockedLogin {
                    id: hex,
                    title: item.title.clone(),
                    username: item.username.clone(),
                    urls: item.urls.clone(),
                    fillable: sealed.is_some(),
                },
                stamp,
                guarded,
                sealed,
            });
        }
        self.guard = vault.item_guard().check;
        self.kept = kept;
    }

    pub(super) fn login(&self, id: &str) -> Option<&LockedLogin> {
        self.kept
            .iter()
            .map(|entry| &entry.login)
            .find(|login| login.id == id)
    }

    pub(super) fn notice_icon(&self, key: &str) -> Option<&[u8]> {
        self.notice_icons.get(key).map(Vec::as_slice)
    }

    pub(super) fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// The Windows Hello key that stands in for the item lock's check on this computer
    /// ([`guard_key`], with the keys this computer has). `None`: logins behind the item lock
    /// wait for the app.
    pub(super) fn guard_hello_key(&self) -> Option<String> {
        let id = &self.vault_id;
        guard_key(
            self.guard,
            id,
            quick_unlock::item_lock_enrolled(id),
            quick_unlock::is_enrolled(id),
        )
    }

    /// The logins the locked app may list. One behind the item lock counts as fillable only
    /// where Windows Hello stands in for the item lock's check here.
    pub(super) fn logins(&self) -> Vec<LockedLogin> {
        self.listed(self.guard_hello_key().is_some())
    }

    fn listed(&self, guard_hello: bool) -> Vec<LockedLogin> {
        self.kept
            .iter()
            .map(|kept| LockedLogin {
                fillable: kept.login.fillable && (!kept.guarded || guard_hello),
                ..kept.login.clone()
            })
            .collect()
    }

    /// The Windows Hello key to ask for login `id`'s password: the item lock's for a login
    /// behind it, any of this vault's on this computer otherwise. `None`: nothing to ask.
    pub(super) fn hello_key_for(&self, id: &str) -> Option<String> {
        let kept = self.kept.iter().find(|kept| kept.login.id == id)?;
        if kept.guarded {
            self.guard_hello_key()
        } else {
            hello_key_id(&self.vault_id)
        }
    }
}

/// The files earlier versions kept for filling while locked (this computer's folder).
fn old_files(vault_id: &str) -> Vec<PathBuf> {
    let Ok(dir) = vault_platform::install_mode::this_pc_dir() else {
        return Vec::new();
    };
    [
        format!("browser-locked-v2-{vault_id}.bin"),
        format!("browser-locked-{vault_id}.bin"),
    ]
    .into_iter()
    .map(|name| dir.join(name))
    .collect()
}

/// Deletes the files earlier versions kept, and their backups.
fn remove_old_files(vault_id: &str) {
    for path in old_files(vault_id) {
        let _ = std::fs::remove_file(storage::backup_path(&path));
        let _ = std::fs::remove_file(path);
    }
}

/// The Windows Hello key that stands in for an item lock checked with `check`, for vault
/// `vault_id`, given whether this computer has the item lock's own key (`item_lock`) and the
/// vault's quick unlock key (`quick`): the item lock's for a PIN or password, the quick unlock
/// key for the master password (as the app's own item lock takes them).
fn guard_key(check: GuardCheck, vault_id: &str, item_lock: bool, quick: bool) -> Option<String> {
    match check {
        GuardCheck::Master => quick.then(|| vault_id.to_owned()),
        GuardCheck::Pin | GuardCheck::Password => {
            item_lock.then(|| quick_unlock::item_lock_key_id(vault_id))
        }
    }
}

/// Hands out one kept password for a request Windows Hello answered.
pub(super) struct MemoryGate<'a> {
    pub(super) fill: &'a LockedFill,
    /// The Windows Hello key the person passed with, for this request (a fresh challenge).
    pub(super) verified_with: Option<String>,
    /// The key that stands in for the item lock here ([`LockedFill::guard_hello_key`]).
    pub(super) guard_key: Option<String>,
    /// The page's origin, when Windows refused its certificate.
    pub(super) untrusted: Option<String>,
    pub(super) whole_vault: bool,
}

impl LockedGate for MemoryGate<'_> {
    fn local_http(&self) -> bool {
        true
    }
    fn whole_vault(&self) -> bool {
        self.whole_vault
    }
    fn untrusted(&self, origin: &str) -> bool {
        self.untrusted.as_deref() == Some(origin)
    }

    fn password(&mut self, id: &str) -> Option<Zeroizing<String>> {
        // One password per answer.
        let with = self.verified_with.take()?;
        let fill = self.fill;
        let kept = fill.kept.iter().find(|kept| kept.login.id == id)?;
        let sealed = kept.sealed.as_ref()?;
        let key = if kept.guarded {
            // Never with less than the open vault's item lock asks.
            if self.guard_key.as_deref() != Some(with.as_str()) {
                return None;
            }
            &fill.guarded_key
        } else {
            &fill.key
        };
        key.open(&fill.vault_id, id, &kept.stamp, sealed).ok()
    }
}

/// A Windows Hello key of vault `vault_id` on this computer, to verify the person with: the
/// item lock's when it opens with Windows Hello here, else the vault's quick unlock key.
/// `None`: no Windows Hello key, and nothing is filled while locked.
pub(super) fn hello_key_id(vault_id: &str) -> Option<String> {
    if quick_unlock::item_lock_enrolled(vault_id) {
        Some(quick_unlock::item_lock_key_id(vault_id))
    } else if quick_unlock::is_enrolled(vault_id) {
        Some(vault_id.to_owned())
    } else {
        None
    }
}

impl Controller {
    /// Whether filling while locked is wanted and possible for this vault.
    fn locked_fill_wanted(&self, vault_id: &str) -> bool {
        let settings = &self.state.borrow().settings;
        settings.browser_extension
            && settings.browser_locked_fill
            && hello_key_id(vault_id).is_some()
    }

    /// Keeps what is filled while locked current from the open vault (after an unlock, a
    /// save, the item lock opened or closed, a lock). Asks nothing. Dropped when it isn't
    /// wanted, past the master password session (never taken again until the next unlock
    /// starts one), or the open vault is another one.
    pub(super) fn refresh_locked_fill(&self) {
        let Some(id) = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|s| s.vault.id_hex())
        else {
            return;
        };
        remove_old_files(&id);
        if !self.locked_fill_wanted(&id) || !self.master_session_open() {
            self.drop_locked_fill();
            return;
        }
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let Some(session) = state.session.as_ref() else {
            return;
        };
        let fill = state
            .locked_fill
            .take()
            .filter(|fill| fill.vault_id == id)
            .or_else(|| LockedFill::new(&id));
        state.locked_fill = fill.map(|mut fill| {
            fill.rebuild(&session.vault);
            fill
        });
    }

    /// Just before the open icon cache is cleared, keep only local pictures for sites
    /// eligible for a locked fill, with the same lifetime as those logins.
    pub(super) fn keep_locked_notice_icons(&self) {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let (Some(fill), Some(session)) = (&mut state.locked_fill, &state.session) else {
            return;
        };
        fill.notice_icons.clear();
        if !state.settings.website_icons {
            return;
        }
        for site in fill
            .kept
            .iter()
            .filter(|entry| entry.sealed.is_some())
            .flat_map(|entry| &entry.login.urls)
        {
            let Some(host) = favicon::host_of(site) else {
                continue;
            };
            let key = favicon::cache_key(&host);
            if fill.notice_icons.len() >= vault_core::MAX_WEBSITE_ICONS {
                break;
            }
            if !fill.notice_icons.contains_key(&key)
                && let Some(pixels) = state.icons.get_with_vault(&key, Some(&session.vault))
            {
                fill.notice_icons.insert(key, pixels.into_owned());
            }
        }
    }

    /// Nothing is filled while locked any more until the vault opens again: the session ended,
    /// Windows is going to sleep, the setting or Windows Hello was turned off.
    pub(super) fn drop_locked_fill(&self) {
        self.state.borrow_mut().locked_fill = None;
    }

    /// Settings → Browser extension → "Fill with Windows Hello while the vault is locked" turned
    /// on (or the extension's link): taken from the open vault now; said when Windows Hello
    /// isn't set up for it.
    pub(super) fn locked_fill_turned_on(&self) {
        let Some(id) = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|s| s.vault.id_hex())
        else {
            return;
        };
        self.refresh_locked_fill();
        if hello_key_id(&id).is_none() {
            self.set_error(error::LOCKED_FILL_NEEDS_HELLO, "");
        } else {
            self.notify(notice::LOCKED_FILL_ON, "");
        }
    }

    /// The vault this window would fill from while locked: its logins, when there are any
    /// (filling while locked on, the vault opened in this run and the session not over).
    pub(super) fn locked_fill_for(&self, vault_id: &str) -> bool {
        self.state
            .borrow()
            .locked_fill
            .as_ref()
            .is_some_and(|fill| fill.vault_id == vault_id)
            && self.locked_fill_wanted(vault_id)
    }

    /// At an unlock: the fills made while locked since the unlock before, in a card with
    /// "That was me" and "Wasn't me"; nothing when there were none.
    pub(super) fn tell_locked_fills(&self) {
        let fills = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            SecurityLog::for_vault(&session.vault.id_hex())
                .ok()
                .and_then(|log| log.read(&session.vault).ok())
                .map(|lines| fills_since_last_unlock(&lines))
                .unwrap_or_default()
        };
        let app = self.app();
        let offset = vault_platform::locale::utc_offset_minutes();
        let rows: Vec<SecurityLine> = fills
            .iter()
            .take(LISTED)
            .map(|fill| SecurityLine {
                kind: i32::from(fill.kind),
                at: SharedString::from(view::date_time(fill.at, offset)),
                site: SharedString::from(fill.site.as_str()),
                title: SharedString::from(fill.title.as_str()),
                detail: SharedString::from(fill.detail.as_str()),
                source: 1,
                place: SharedString::from(fill.place.as_str()),
            })
            .collect();
        app.set_locked_fills(ModelRc::new(VecModel::from(rows)));
        app.set_locked_fills_total(i32::try_from(fills.len()).unwrap_or(i32::MAX));
        app.set_locked_fills_logins(SharedString::from(logins_of(&fills)));
        app.set_locked_fills_state(i32::from(!fills.is_empty()));
        self.state.borrow_mut().locked_fills_told = fills.len();
    }

    /// "That was me": the card goes.
    pub(super) fn locked_fills_mine(&self) {
        self.app().set_locked_fills_state(0);
        self.state.borrow_mut().locked_fills_told = 0;
    }

    /// "Wasn't me": every browser connection removed (a copied connection key gets nothing
    /// more), a line in the security log, and the card names the logins to change.
    pub(super) fn locked_fills_not_mine(&self) {
        let told = std::mem::take(&mut self.state.borrow_mut().locked_fills_told);
        if told == 0 || !self.remove_every_browser_connection() {
            return;
        }
        self.log_event(
            Event::new(kind::LOCKED_FILLS_DISOWNED, view::now_unix()).detail(&told.to_string()),
        );
        self.app().set_locked_fills_state(2);
    }

    /// Tests: the logins kept for filling while locked, by title, and whether each is
    /// fillable as listed.
    #[cfg(test)]
    pub(crate) fn locked_fill_listed(&self) -> Option<Vec<(String, bool)>> {
        self.state.borrow().locked_fill.as_ref().map(|fill| {
            fill.logins()
                .into_iter()
                .map(|login| (login.title, login.fillable))
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use vault_browser::locked::LockedGate;
    use vault_core::{GuardCheck, ItemData, KdfParams, SecretKey, Vault};

    use super::{LockedFill, MemoryGate, fills_since_last_unlock, guard_key, logins_of};

    /// The fills between this unlock and the one before, newest first: never older ones (named
    /// at an earlier unlock), nor other lines.
    #[test]
    fn the_unlock_names_the_fills_made_since_the_one_before() {
        use vault_platform::security_log::{Event, Line, kind};
        let line = |kind: u16, title: &str| {
            Line::Event(
                Event::new(kind, 0)
                    .title(title)
                    .site(&format!("{}.example", title.to_lowercase())),
            )
        };
        // Newest first, as the log reads.
        let lines = [
            line(kind::UNLOCKED, ""),
            line(kind::LOCKED_FILL, "Bank"),
            line(kind::UNLOCK_FAILED, ""),
            Line::Unreadable,
            line(kind::LOCKED_FILL, "Shop"),
            line(kind::LOCKED_FILL, "Bank"),
            line(kind::UNLOCKED, ""),
            line(kind::LOCKED_FILL, "Mail"),
        ];
        let fills = fills_since_last_unlock(&lines);
        let titles: Vec<&str> = fills.iter().map(|fill| fill.title.as_str()).collect();
        assert_eq!(titles, ["Bank", "Shop", "Bank"]);
        assert_eq!(logins_of(&fills), "Bank, Shop");
        // Without an unlock before this one, all since the log began; none without any unlock.
        assert_eq!(fills_since_last_unlock(&lines[..6]).len(), 3);
        assert!(fills_since_last_unlock(&lines[1..6]).is_empty());
    }

    /// A vault with a PIN lock on one login only, and a login outside it.
    fn vault() -> (Vault, String, String) {
        let mut vault = Vault::create(
            "pw",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let mut locked = ItemData::login("Bank", "me", "bank-secret", "https://bank.example");
        locked.reprompt = true;
        let locked = vault.add_item(&locked).unwrap();
        let open = vault
            .add_item(&ItemData::login(
                "Forum",
                "me",
                "forum-pw",
                "https://forum.example",
            ))
            .unwrap();
        vault
            .set_item_guard(false, GuardCheck::Pin, Some("4821"), Some("pw"))
            .unwrap();
        (vault, locked.to_hex(), open.to_hex())
    }

    fn fill_with(fill: &LockedFill, id: &str, with: &str, guard: Option<&str>) -> Option<String> {
        let mut gate = MemoryGate {
            fill,
            verified_with: Some(with.to_owned()),
            guard_key: guard.map(str::to_owned),
            untrusted: None,
            whole_vault: false,
        };
        let password = gate.password(id).map(|p| p.as_str().to_owned());
        // One password per answer.
        assert!(gate.password(id).is_none());
        password
    }

    /// Never on disk: the passwords are sealed in memory, and a login behind the item lock
    /// (a PIN here) is handed out only with the key the item lock takes, never with the quick
    /// unlock key (CRYPTO.md §3.4; before, the quick unlock key opened them too).
    #[test]
    fn a_locked_login_needs_the_item_locks_own_windows_hello() {
        let (mut vault, locked, open) = vault();
        let id = vault.id_hex();
        let mut fill = LockedFill::new(&id).unwrap();
        fill.rebuild(&vault);
        vault.lock_secrets();
        let items = format!("{id}-items");
        // With the item lock's own Windows Hello key on this computer, that key opens it, and
        // the quick unlock key doesn't.
        let guard = guard_key(GuardCheck::Pin, &id, true, true);
        assert_eq!(guard.as_deref(), Some(items.as_str()));
        assert_eq!(
            fill_with(&fill, &locked, &items, guard.as_deref()).as_deref(),
            Some("bank-secret")
        );
        assert_eq!(
            fill_with(&fill, &locked, &id, guard.as_deref()),
            None,
            "the quick unlock key"
        );
        // Without it (only quick unlock here): the locked login waits for the app, the other
        // one fills with the person's presence.
        assert_eq!(guard_key(GuardCheck::Pin, &id, false, true), None);
        assert_eq!(
            fill_with(&fill, &open, &id, None).as_deref(),
            Some("forum-pw")
        );
        assert_eq!(
            fill_with(&fill, &locked, &id, None),
            None,
            "the quick unlock key"
        );
        assert_eq!(
            fill_with(&fill, &locked, &items, None),
            None,
            "not this computer's item lock key"
        );
        let listed = fill.listed(false);
        assert!(
            listed
                .iter()
                .any(|login| login.id == open && login.fillable)
        );
        assert!(
            listed
                .iter()
                .any(|login| login.id == locked && !login.fillable),
            "listed as waiting for the app"
        );
        // The passwords are never kept in clear.
        let dump = format!("{fill:?}");
        assert!(!dump.contains("secret") && !dump.contains("forum-pw"));
        for kept in &fill.kept {
            let sealed = kept.sealed.as_ref().unwrap();
            assert!(!sealed.windows(6).any(|w| w == b"secret" || w == b"rum-pw"));
        }
        // Nothing without Windows Hello's answer.
        let mut gate = MemoryGate {
            fill: &fill,
            verified_with: None,
            guard_key: guard,
            untrusted: None,
            whole_vault: false,
        };
        assert!(gate.password(&open).is_none());
    }

    /// Excluded logins never enter the locked fill index, including bank logins.
    #[test]
    fn a_critical_login_is_never_kept_for_filling_while_locked() {
        let mut vault = Vault::create(
            "pw",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let mut mail = ItemData::login("Mail", "me", "mail-pw", "https://mail.example");
        mail.critical = true;
        let mail = vault.add_item(&mail).unwrap().to_hex();
        let bank = vault
            .add_item(&ItemData::login(
                "Itaú",
                "me",
                "bank-pw",
                "https://www.itau.com.br",
            ))
            .unwrap()
            .to_hex();
        let forum = vault
            .add_item(&ItemData::login(
                "Forum",
                "me",
                "forum-pw",
                "https://forum.example",
            ))
            .unwrap()
            .to_hex();
        let id = vault.id_hex();
        let mut fill = LockedFill::new(&id).unwrap();
        fill.rebuild(&vault);
        for critical in [&mail, &bank] {
            assert!(fill.kept.iter().all(|entry| &entry.login.id != critical));
            assert_eq!(fill_with(&fill, critical, &id, None), None);
        }
        assert_eq!(
            fill_with(&fill, &forum, &id, None).as_deref(),
            Some("forum-pw")
        );
    }

    #[test]
    fn a_kept_password_never_follows_its_login_to_another_website() {
        let (mut vault, locked, _) = vault();
        let id = vault.id_hex();
        let mut fill = LockedFill::new(&id).unwrap();
        fill.rebuild(&vault);
        // The lock closed; kept passwords stay while the login is the same.
        vault.lock_secrets();
        fill.rebuild(&vault);
        let kept = |fill: &LockedFill| {
            let entry = fill.kept.iter().find(|k| k.login.id == locked).unwrap();
            let key = if entry.guarded {
                &fill.guarded_key
            } else {
                &fill.key
            };
            entry
                .sealed
                .as_ref()
                .and_then(|sealed| key.open(&id, &locked, &entry.stamp, sealed).ok())
                .map(|password| password.as_str().to_owned())
        };
        assert_eq!(kept(&fill).as_deref(), Some("bank-secret"));
        // The login moves to another website (as a sync from another device would bring it),
        // with the lock still closed here: its old password is not kept for the new site.
        let item_id = vault.item_ids().find(|i| i.to_hex() == locked).unwrap();
        assert!(vault.unlock_secrets("4821").unwrap());
        let mut full = vault.get_item(&item_id).unwrap();
        full.urls = vec!["https://elsewhere.example".into()];
        full.password = "new-bank-secret".into();
        full.touch();
        vault.update_item(&item_id, &full).unwrap();
        vault.lock_secrets();
        fill.rebuild(&vault);
        let entry = fill.kept.iter().find(|k| k.login.id == locked).unwrap();
        assert_eq!(entry.login.urls, ["https://elsewhere.example"]);
        assert!(
            entry.sealed.is_none(),
            "not fillable until the item lock opens here"
        );
        assert_eq!(kept(&fill), None);
        // Opened again: the new password, for the new website.
        assert!(vault.unlock_secrets("4821").unwrap());
        fill.rebuild(&vault);
        assert_eq!(kept(&fill).as_deref(), Some("new-bank-secret"));
    }

    /// The item lock with the master password as its check (a rule, not encryption): the quick
    /// unlock key is what the app takes for it, so a login behind it fills with that key only.
    #[test]
    fn a_master_password_item_lock_takes_the_quick_unlock_key() {
        let mut vault = Vault::create(
            "pw",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let mut bank = ItemData::login("Bank", "me", "bank-secret", "https://bank.example");
        bank.reprompt = true;
        let bank = vault.add_item(&bank).unwrap().to_hex();
        vault
            .set_item_guard(false, GuardCheck::Master, None, Some("pw"))
            .unwrap();
        let id = vault.id_hex();
        let mut fill = LockedFill::new(&id).unwrap();
        fill.rebuild(&vault);
        assert_eq!(fill.guard, GuardCheck::Master);
        let guard = guard_key(GuardCheck::Master, &id, true, true);
        assert_eq!(guard.as_deref(), Some(id.as_str()));
        assert_eq!(
            fill_with(&fill, &bank, &id, guard.as_deref()).as_deref(),
            Some("bank-secret")
        );
        assert_eq!(
            fill_with(&fill, &bank, &format!("{id}-items"), guard.as_deref()),
            None
        );
        // Without quick unlock here, nothing stands in for the master password.
        assert_eq!(guard_key(GuardCheck::Master, &id, true, false), None);
        assert_eq!(fill_with(&fill, &bank, &id, None), None);
    }
}
