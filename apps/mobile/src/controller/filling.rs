//! Autofill from the open vault: the Android shell asks on autofill's behalf, `crate::autofill`
//! decides who would receive a login and which ones belong there. Nothing here fills anything
//! by itself: the shell confirms with a fingerprint or the phone's lock before a password
//! leaves.

use vault_core::VaultSnapshot;
use zeroize::Zeroizing;

use crate::autofill::{self, Code, Kept, LinkOffer, Linked, Login, Recipient};

/// Seconds since 1970, for a code.
fn now_seconds() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

use super::{Controller, notice};

impl Controller {
    /// The logins of the open vault saved for `to`; `None` while the vault is locked.
    pub fn autofill_logins(&self, to: &Recipient) -> Option<Vec<Login>> {
        let state = self.state.borrow();
        let vault = state.vault.as_ref()?;
        Some(autofill::logins_for(vault, to))
    }

    /// One login of the open vault by its id, only while it still belongs to `to`.
    pub fn autofill_login(&self, id: &str, to: &Recipient) -> Option<Login> {
        let login = {
            let state = self.state.borrow();
            let vault = state.vault.as_ref()?;
            autofill::login_by_id(vault, id, to)?
        };
        self.log_event(
            super::security::kind::AUTOFILL_GAVE,
            to.name(),
            &login.title,
            super::security::gave::LOGIN,
        );
        Some(login)
    }

    /// The logins of the open vault saved for `to` with a time-based code (no code in them:
    /// an offer); `None` while the vault is locked.
    pub fn autofill_codes(&self, to: &Recipient) -> Option<Vec<Code>> {
        let state = self.state.borrow();
        let vault = state.vault.as_ref()?;
        let mut codes = autofill::codes_for(vault, to, now_seconds());
        for code in &mut codes {
            code.code = Zeroizing::new(String::new());
        }
        Some(codes)
    }

    /// The current code of one login of the open vault, only while it still belongs to `to`
    /// (the shell confirmed with the phone's check first). Filled, never copied.
    pub fn autofill_code(&self, id: &str, to: &Recipient) -> Option<Code> {
        let code = {
            let state = self.state.borrow();
            let vault = state.vault.as_ref()?;
            autofill::code_by_id(vault, id, to, now_seconds())?
        };
        self.log_event(
            super::security::kind::AUTOFILL_GAVE,
            to.name(),
            &code.title,
            super::security::gave::CODE,
        );
        Some(code)
    }

    /// "Save to Vault?" from another app, with the vault open: the login is added (or its
    /// password changed, when it isn't behind the item lock) and saved. `None` while the vault
    /// is locked or it couldn't be saved: the open vault is then as it was (the drop box keeps
    /// the login instead, and a later save doesn't bring it in a second time).
    ///
    /// A new login of an app that its site lists, beside the site's own login for the same
    /// account, is offered for linking ([`Self::autofill_link_offer`]): the shell asks the
    /// person, and only their yes changes the site's login ([`Self::autofill_link`]).
    pub fn autofill_save(&self, from: &Recipient, username: &str, password: &str) -> Option<Kept> {
        let (kept, offer, before) = {
            let mut state = self.state.borrow_mut();
            state.app_link = None;
            let vault = state.vault.as_mut()?;
            let before = vault.snapshot();
            let (kept, offer) =
                autofill::save_offering_link(vault, from, username, password).ok()?;
            (kept, offer, before)
        };
        if kept != Kept::Same {
            if !self.save() {
                self.take_out_again(before);
                return None;
            }
            self.refresh_list();
            self.notify(notice::SAVED, "");
        }
        if let Some(offer) = offer {
            let mut state = self.state.borrow_mut();
            state.app_links_made += 1;
            let number = state.app_links_made;
            state.app_link = Some((number, offer));
        }
        Some(kept)
    }

    /// The offer the last save made, if any: its number, the site, the app's package, and
    /// whether the site's login has the password the app saved.
    pub fn autofill_link_offer(&self) -> Option<(u64, String, String, bool)> {
        let state = self.state.borrow();
        state.vault.as_ref()?;
        let (number, offer) = state.app_link.as_ref()?;
        Some((
            *number,
            offer.site.clone(),
            offer.package.clone(),
            offer.same_password,
        ))
    }

    /// The person's answer to offer `number`: `link` yes or no, `take_password` when the app's
    /// password replaces the site login's. `Some(true)` once linked and saved; `None` while
    /// the vault is locked or the offer is gone. The offer is answered once.
    pub fn autofill_link(&self, number: u64, link: bool, take_password: bool) -> Option<bool> {
        let offer: LinkOffer = {
            let mut state = self.state.borrow_mut();
            state.vault.as_ref()?;
            match state.app_link.take() {
                Some((made, offer)) if made == number => offer,
                other => {
                    state.app_link = other;
                    return None;
                }
            }
        };
        if !link {
            return Some(false);
        }
        let (linked, before) = {
            let mut state = self.state.borrow_mut();
            let vault = state.vault.as_mut()?;
            let before = vault.snapshot();
            (
                autofill::link_into(vault, &offer, take_password).ok()?,
                before,
            )
        };
        if linked != Linked::Linked {
            return Some(false);
        }
        if !self.save() {
            self.take_out_again(before);
            return None;
        }
        self.log_event(
            super::security::kind::APP_LINKED,
            &offer.package,
            &offer.site,
            "",
        );
        self.refresh_list();
        self.notify(notice::SAVED, "");
        Some(true)
    }

    /// At unlock: the logins saved from other apps while the vault was locked come in (and
    /// the drop box is made when there is none yet).
    pub(super) fn add_dropped_logins(&self) {
        let folder = self.folder();
        let (items, id) = {
            let state = self.state.borrow();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            (autofill::dropped_logins(&folder, vault), vault.id_hex())
        };
        if items.is_empty() {
            return;
        }
        let (added, before) = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_mut() else {
                return;
            };
            let before = vault.snapshot();
            let added = items
                .iter()
                .filter(|item| vault.add_item(item).is_ok())
                .count();
            (added, before)
        };
        // Emptied only once they are safe in the saved vault; until then they are only there.
        if self.save() {
            autofill::empty_drop_box(&folder, &id);
            self.refresh_list();
            self.notify(notice::DROPPED, &added.to_string());
        } else {
            self.take_out_again(before);
        }
    }

    /// What another app saved couldn't be written: the open vault goes back to what it was.
    fn take_out_again(&self, before: VaultSnapshot) {
        if let Some(vault) = self.state.borrow_mut().vault.as_mut() {
            vault.roll_back(before);
        }
    }
}
