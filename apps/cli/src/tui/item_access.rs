//! Authorization of TUI item actions. A timed grant belongs to this unlocked session.
//! Identity and bank-account details require a fresh check on every visit.

use anyhow::{Result, bail};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use vault_core::{GuardCheck, ItemGuard, ItemId, Vault, totp::Totp};
use vault_platform::{
    DeviceState,
    device::{Clock, item_lock_attempts},
    quick_unlock,
};
use zeroize::Zeroizing;

use super::{
    Copied, put_in_clipboard,
    state::{App, Focus, ItemAction, Overlay, REVEAL_FOR, Shown},
};
use crate::{
    reader,
    session::{Session, explain},
};

#[derive(Default)]
pub(super) struct Access {
    until: Option<Instant>,
    visit: Option<ItemId>,
    pub(super) lock_out: bool,
}

impl Access {
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn expire(&mut self, app: &mut App, session: Option<&mut Session>, now: Instant) {
        let ended = self.until.is_some_and(|end| now >= end);
        let left_visit = self.visit.is_some() && app.shown.is_none();
        if ended || left_visit {
            self.clear();
            if let Some(session) = session {
                session.vault.lock_secrets();
            }
            if ended && app.shown.as_ref().is_some_and(|s| s.protected) {
                app.shown = None;
                app.focus = Focus::List;
                app.say("Item verification expired.", now);
            }
        }
    }

    fn permits(&self, now: Instant, visit: bool, same_visit: bool, action: &ItemAction) -> bool {
        self.until.is_some_and(|until| now < until)
            && if visit {
                same_visit && !matches!(action, ItemAction::Open)
            } else {
                self.visit.is_none()
            }
    }

    fn verify(&mut self, session: &mut Session, answer: &str, visit: Option<ItemId>) -> Result<()> {
        let vault_id = session.vault.id_hex();
        self.clear();
        session.vault.lock_secrets();
        let legacy = session.vault.item_guard().is_legacy();
        let verified = if answer.is_empty() {
            verify_hello(&mut session.vault)?
        } else {
            verify_typed(&mut session.vault, &session.password, answer)?
        };
        if !verified {
            if !answer.is_empty() {
                let failures = item_lock_attempts::failed(&vault_id, Clock::read());
                self.lock_out = failures.failed >= ItemGuard::MAX_ATTEMPTS;
            }
            bail!("Item verification failed.");
        }
        item_lock_attempts::succeeded(&vault_id);
        if session.vault.secrets_open()
            && (session.vault.seal_pending().map_err(explain)? > 0 || legacy)
        {
            session.save()?;
        }
        let seconds = DeviceState::load()?.item_lock_open_for(&vault_id);
        if seconds > 0 {
            self.until = Some(Instant::now() + Duration::from_secs(u64::from(seconds)));
        }
        self.visit = visit;
        Ok(())
    }

    pub(super) fn use_item(
        &mut self,
        app: &mut App,
        session: Option<&mut Session>,
        copied: &mut Option<Copied>,
        id: String,
        action: ItemAction,
        answer: Option<Zeroizing<String>>,
    ) {
        let Some(session) = session else { return };
        let Some(key) = ItemId::from_hex(&id) else {
            return;
        };
        self.expire(app, Some(session), Instant::now());
        let result = (|| -> Result<()> {
            let mut item = session.vault.get_item(&key).map_err(explain)?;
            // A login marked "item locked" asks again at every visit, as a bank's does: a
            // right answer given for another item (or an earlier visit) doesn't open it.
            let visit = vault_core::bank::is_bank_item(&item) || item.reprompt;
            let whole = visit || session.vault.settings().lock_every_item;
            // An SSH key's private key: every look or copy asks, whatever else is open.
            let private_key = item.kind == vault_core::ItemKind::SshKey
                && match &action {
                    ItemAction::Reveal => true,
                    ItemAction::Copy(field) => field.eq_ignore_ascii_case("password"),
                    ItemAction::Open => false,
                };
            let protected = visit || private_key || item.is_locked() || session.vault.guards(&item);
            let same_visit =
                self.visit == Some(key) && app.shown.as_ref().is_some_and(|s| s.view.id == id);
            let cached = !item.is_locked()
                && !private_key
                && self.permits(Instant::now(), visit, same_visit, &action);
            if !whole && protected && !cached && action == ItemAction::Open {
                // Publish only the public rows. A reveal re-reads the verified item.
                let mut view = reader::view(&session.vault, &key, &item);
                let mask =
                    |length: usize| vault_platform::cli_link::Secret::new(&"•".repeat(length));
                let hints = session.vault.display_hints(&key);
                let length = if item.is_locked() {
                    hints.map_or_else(
                        || {
                            if item.sealed.as_ref().is_some_and(|s| s.has_password) {
                                4
                            } else {
                                0
                            }
                        },
                        |h| h.password_length as usize,
                    )
                } else {
                    item.password.chars().count()
                };
                view.password = mask(length);
                view.notes = mask(view.notes.as_str().chars().count());
                view.totp = None;
                for (i, f) in view
                    .fields
                    .iter_mut()
                    .enumerate()
                    .filter(|(_, f)| f.sensitive)
                {
                    f.value = mask(if item.is_locked() {
                        hints.and_then(|h| h.field_length(i)).unwrap_or(4) as usize
                    } else {
                        f.value.as_str().chars().count()
                    });
                }
                let mut shown = Shown::new(view, None);
                shown.protected = true;
                app.shown = Some(shown);
                app.focus = Focus::Item;
                return Ok(());
            }
            let public_copy = !whole
                && matches!(&action, ItemAction::Copy(field) if
                matches!(field.as_str(), "username" | "url")
                || (field == "notes" && item.kind != vault_core::ItemKind::SecureNote));
            if protected && !cached && !public_copy {
                let vault_id = session.vault.id_hex();
                let wait = item_lock_attempts::wait(&vault_id, Clock::read());
                if wait > 0 {
                    bail!("Try the item lock again in {wait} seconds.");
                }
                let check = session.vault.item_guard().check;
                let Some(answer) = answer else {
                    let label = match check {
                        GuardCheck::Master => "Master password",
                        GuardCheck::Pin => "Item PIN",
                        GuardCheck::Password => "Item password",
                    };
                    app.overlay = Some(Overlay::ItemLock {
                        id,
                        action,
                        value: Zeroizing::default(),
                        label: label.into(),
                        hello: hello_enrolled(&session.vault),
                    });
                    return Ok(());
                };
                self.verify(session, &answer, visit.then_some(key))?;
                item = session.vault.get_item(&key).map_err(explain)?;
                if self.until.is_none() {
                    session.vault.lock_secrets();
                }
            }
            if item.is_locked() && !public_copy {
                bail!("The item's secrets are locked.");
            }
            match action {
                ItemAction::Open => {
                    let totp = Totp::parse(&item.totp)
                        .ok()
                        .filter(|t| !t.is_counter_based());
                    let mut shown = Shown::new(reader::view(&session.vault, &key, &item), totp);
                    shown.protected = protected;
                    app.shown = Some(shown);
                    app.focus = Focus::Item;
                }
                ItemAction::Reveal => {
                    if let Some(shown) = app.shown.as_mut().filter(|s| s.view.id == id) {
                        shown.view = reader::view(&session.vault, &key, &item);
                        shown.totp = Totp::parse(&item.totp)
                            .ok()
                            .filter(|t| !t.is_counter_based());
                        shown.reveal_until = Some(Instant::now() + REVEAL_FOR);
                    }
                }
                ItemAction::Copy(field) => {
                    let Some(value) = vault_platform::cli_link::field_value(&item, &field) else {
                        bail!("{} has no {field}", item.title);
                    };
                    put_in_clipboard(app, copied, value, &field);
                }
            }
            Ok(())
        })();
        if let Err(err) = result {
            self.until = None;
            self.visit = None;
            session.vault.lock_secrets();
            if app.shown.as_ref().is_some_and(|s| s.protected) {
                app.shown = None;
                app.focus = Focus::List;
            }
            app.say(format!("{err:#}"), Instant::now());
        }
    }
}

fn verify_typed(vault: &mut Vault, master: &str, answer: &str) -> Result<bool> {
    if vault.item_guard().check == GuardCheck::Master {
        Ok(bool::from(master.as_bytes().ct_eq(answer.as_bytes())))
    } else {
        vault.unlock_secrets(answer).map_err(explain)
    }
}

fn hello_enrolled(vault: &Vault) -> bool {
    let id = vault.id_hex();
    match vault.item_guard().check {
        GuardCheck::Master => quick_unlock::is_enrolled(&id),
        _ => quick_unlock::item_lock_enrolled(&id),
    }
}

fn verify_hello(vault: &mut Vault) -> Result<bool> {
    if !hello_enrolled(vault) {
        return Ok(false);
    }
    let Some(verifier) = quick_unlock::system_verifier() else {
        return Ok(false);
    };
    let id = vault.id_hex();
    if vault.item_guard().check == GuardCheck::Master {
        return Ok(verifier.verify(&id).is_ok());
    }
    let Some(sealed) = quick_unlock::item_lock_load(vault) else {
        return Ok(false);
    };
    let Ok(secret) = verifier.secret(&quick_unlock::item_lock_key_id(&id)) else {
        return Ok(false);
    };
    vault
        .unlock_secrets_with_device(&secret, &sealed)
        .map_err(explain)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grants_end_at_the_deadline_and_a_detail_visit_never_opens_another_item() {
        let now = Instant::now();
        let mut access = Access::default();
        let copy = ItemAction::Copy("username".into());
        assert!(!access.permits(now, false, false, &copy));
        access.until = Some(now + Duration::from_secs(60));
        assert!(access.permits(now, false, false, &copy));
        assert!(!access.permits(now + Duration::from_secs(60), false, false, &copy));
        assert!(!access.permits(now, true, false, &ItemAction::Open));
        access.visit = ItemId::from_hex("00000000000000000000000000000001");
        assert!(access.permits(now, true, true, &copy));
        assert!(!access.permits(now, true, true, &ItemAction::Open));
        assert!(!access.permits(now, true, false, &copy));
        assert!(!access.permits(now, false, false, &copy));
    }
}
