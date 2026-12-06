//! Autofill from the open vault: the Android shell asks on autofill's behalf, `crate::autofill`
//! decides who would receive a login and which ones belong there. Nothing here fills anything
//! by itself: the shell confirms with a fingerprint or the phone's lock before a password
//! leaves.

use std::rc::Rc;

use slint::{ModelRc, VecModel};
use vault_core::{ItemId, Vault, VaultSnapshot};
use zeroize::Zeroizing;

use crate::{
    asset_links::{Cached, Checked},
    autofill::{
        self, Arrival, Code, DropLink, Kept, LinkOffer, Linked, Login, LoginLabel, Recipient,
    },
    ui::LinkChoiceRow,
};

/// What fetches a site's file at the unlock's check (the tests and the browser build fetch
/// nothing: without an answer kept there, there is no proof).
#[cfg(all(not(target_arch = "wasm32"), not(test)))]
fn fetcher() -> crate::asset_links::Online {
    crate::asset_links::Online
}

#[cfg(any(target_arch = "wasm32", test))]
fn fetcher() -> crate::asset_links::Offline {
    crate::asset_links::Offline
}

/// Seconds since 1970, for a code.
fn now_seconds() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

use super::{Controller, notice};

/// Labels for the quick-unlock offers of this exact sealed vault revision.
pub(super) struct LockedLogins {
    vault_id: String,
    file_hash: [u8; 32],
    labels: Vec<LoginLabel>,
}

impl Controller {
    /// Publish labels from the persisted copy while quick unlock is still authorized. The
    /// Android service can then match a request before a new app process opens the vault.
    pub(super) fn keep_autofill_accounts(&self) {
        if !cfg!(target_os = "android") {
            return;
        }
        let labels = {
            let state = self.state.borrow();
            state
                .vault
                .as_ref()
                .zip(state.file_hash)
                .and_then(|(vault, hash)| {
                    let id = vault.id_hex();
                    let bio = self.read_bio(&id)?;
                    if !bio.fresh(
                        super::settings::unix_now(),
                        state.prefs.master_session_hours,
                    ) {
                        return None;
                    }
                    Some((id, autofill::serialize_account_labels(vault, hash, &bio)?))
                })
        };
        if let Some((id, labels)) = labels {
            self.system().keep_autofill_accounts(&id, &labels);
        }
    }

    /// With an app process still running, a lent vault or an import in progress wins over
    /// on-disk metadata. A process started only for autofill validates the file directly.
    pub fn allows_cached_autofill_accounts(&self) -> bool {
        let state = self.state.borrow();
        state.vault.is_none() && !state.lent && state.incoming.is_none()
    }

    pub(super) fn capture_locked_logins(&self) -> Option<LockedLogins> {
        let state = self.state.borrow();
        let vault = state.vault.as_ref()?;
        let vault_id = vault.id_hex();
        let file_hash = state.file_hash?;
        let bio = self.read_bio(&vault_id)?;
        bio.fresh(
            super::settings::unix_now(),
            state.prefs.master_session_hours,
        )
        .then(|| LockedLogins {
            vault_id,
            file_hash,
            labels: LoginLabel::snapshot(vault),
        })
    }

    /// Labels are offered only while quick unlock and the sealed vault revision still match.
    pub fn autofill_locked_accounts(&self, to: &Recipient, code: bool) -> Option<Vec<String>> {
        let mut state = self.state.borrow_mut();
        let kept = state.autofill_locked.as_ref()?;
        let folder = state.path.parent()?;
        let valid = state.vault.is_none()
            && !state.lent
            && state.incoming.is_none()
            && crate::bio::read(folder, &kept.vault_id).is_some_and(|bio| {
                bio.fresh(
                    super::settings::unix_now(),
                    state.prefs.master_session_hours,
                )
            })
            && super::files::read(&state.path)
                .is_ok_and(|bytes| super::fingerprint(&bytes) == kept.file_hash);
        if !valid {
            state.autofill_locked = None;
            return None;
        }
        Some(LoginLabel::for_recipient(&kept.labels, to, code))
    }

    pub fn autofill_choices(&self, field: autofill::FormField) -> Option<Vec<String>> {
        Some(field.choices(self.state.borrow().vault.as_ref()?))
    }

    pub fn autofill_value(
        &self,
        field: autofill::FormField,
        id: &str,
        to: &Recipient,
    ) -> Option<Zeroizing<String>> {
        let (title, value) = field.read(self.state.borrow().vault.as_ref()?, id)?;
        self.log_event(
            super::security::kind::AUTOFILL_GAVE,
            to.name(),
            &title,
            "personal",
        );
        Some(value)
    }

    /// The logins of the open vault saved for `to`; `None` while the vault is locked.
    pub fn autofill_logins(&self, to: &Recipient) -> Option<Vec<Login>> {
        let state = self.state.borrow();
        let vault = state.vault.as_ref()?;
        Some(autofill::logins_for(vault, to))
    }

    pub fn autofill_has_protected_login(&self, to: &Recipient) -> bool {
        self.state
            .borrow()
            .vault
            .as_ref()
            .is_some_and(|vault| autofill::has_protected_login(vault, to))
    }

    /// The app's private website picker, reached after Android authenticated the user.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn autofill_website(
        &self,
        to: &Recipient,
        choice: Option<&str>,
        remember: bool,
    ) -> Option<Vec<String>> {
        let mut state = self.state.borrow_mut();
        let vault = state.vault.as_mut()?;
        let Some(choice) = choice else {
            return Some(autofill::website_choices(vault, to));
        };
        let (id, login, facet) = autofill::chosen_website(vault, to, choice)?;
        if remember {
            let mut item = vault.get_item(&id).ok()?;
            if !item.urls.iter().any(|url| {
                vault_core::app_address::signed_identity(url)
                    == vault_core::app_address::signed_identity(&facet)
            }) {
                let before = vault.snapshot();
                item.urls.push(facet);
                vault.update_item(&id, &item).ok()?;
                drop(state);
                if !self.save() {
                    self.take_out_again(before);
                    return None;
                }
                self.refresh_list();
            } else {
                drop(state);
            }
        } else {
            drop(state);
        }
        self.log_event(
            super::security::kind::AUTOFILL_GAVE,
            to.name(),
            &login.title,
            super::security::gave::LOGIN,
        );
        Some(vec![login.username.clone(), login.password.to_string()])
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

    /// The offer the last save made, if any, with its number for the answer.
    pub fn autofill_link_offer(&self) -> Option<(u64, LinkOffer)> {
        let state = self.state.borrow();
        state.vault.as_ref()?;
        state.app_link.clone()
    }

    /// The person's answer to offer `number`: `link` yes or no, to the site's login `choice`
    /// (of the offer's choices), `take_password` when the app's password replaces that
    /// login's. `Some(true)` once linked and saved; `None` while the vault is locked or the
    /// offer is gone. The offer is answered once.
    pub fn autofill_link(
        &self,
        number: u64,
        choice: usize,
        link: bool,
        take_password: bool,
    ) -> Option<bool> {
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
        self.link_app(&offer, choice, take_password)
    }

    /// Links the app of `offer` to the site's login `choice`, as the person answered, and
    /// saves: `Some(true)` once saved, `Some(false)` when nothing changed, `None` when it
    /// couldn't be saved (the open vault is then as it was) or the vault is locked.
    fn link_app(&self, offer: &LinkOffer, choice: usize, take_password: bool) -> Option<bool> {
        let (linked, before) = {
            let mut state = self.state.borrow_mut();
            let vault = state.vault.as_mut()?;
            let before = vault.snapshot();
            (
                autofill::link_into(vault, offer, choice, take_password).ok()?,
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
    /// the drop box is made when there is none yet). One of an app whose site listed it at the
    /// save is offered that site's login, as a save with the vault open is
    /// ([`Self::offer_dropped_links`]).
    pub(super) fn add_dropped_logins(&self) {
        let folder = self.folder();
        let (waiting, id) = {
            let state = self.state.borrow();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            (autofill::dropped_logins(&folder, vault), vault.id_hex())
        };
        if waiting.is_empty() {
            return;
        }
        let (added, imported, links, before) = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_mut() else {
                return;
            };
            let before = vault.snapshot();
            let mut added = 0_usize;
            let mut imported = Vec::new();
            let mut links = Vec::new();
            for login in waiting {
                // A login already saved like it takes the password rather than a second copy.
                match autofill::bring_in(vault, &login) {
                    Ok(Arrival::Added) => {
                        added += 1;
                        if let Some(link) = login.link {
                            links.push((login.id, link));
                        }
                        imported.push(login.id);
                    }
                    Ok(Arrival::Updated) => {
                        added += 1;
                        imported.push(login.id);
                    }
                    Ok(Arrival::There) => imported.push(login.id),
                    Err(_) => continue,
                }
            }
            (added, imported, links, before)
        };
        if added == 0 {
            autofill::remove_imported(&folder, &id, &imported);
        } else if self.save() {
            autofill::remove_imported(&folder, &id, &imported);
            self.refresh_list();
            self.notify(notice::DROPPED, &added.to_string());
            self.offer_dropped_links(links);
        } else {
            self.take_out_again(before);
        }
    }

    /// The offers for the apps' logins just added from the drop box, asked in the app (the
    /// link sheet, one at a time). The site's list is the proof, as for a save with the vault
    /// open: the answer kept since the save (a day for yes), else the site's file, fetched off
    /// the UI thread. Without the proof nothing is offered, and both logins stay.
    fn offer_dropped_links(&self, links: Vec<(ItemId, DropLink)>) {
        if links.is_empty() {
            return;
        }
        let folder = self.folder();
        let now = i64::try_from(now_seconds()).unwrap_or(i64::MAX);
        let (proven, unknown): (Vec<_>, Vec<_>) = links.into_iter().partition(|(_, link)| {
            link.proven(&Cached {
                folder: &folder,
                now,
            })
        });
        self.queue_link_offers(&proven);
        if unknown.is_empty() {
            return;
        }
        let id = self.state.borrow().vault.as_ref().map(Vault::id_hex);
        self.run_quietly(
            move || {
                let checked = Checked {
                    folder: &folder,
                    now,
                    fetch: fetcher(),
                };
                let proven: Vec<_> = unknown
                    .into_iter()
                    .filter(|(_, link)| link.proven(&checked))
                    .collect();
                (id, proven)
            },
            |c, (id, proven)| {
                // Only into the vault they were found for, still open.
                if c.state.borrow().vault.as_ref().map(Vault::id_hex) == id {
                    c.queue_link_offers(&proven);
                }
            },
        );
    }

    /// Adds the offers for `links` to those the app asks, and shows the first.
    fn queue_link_offers(&self, links: &[(ItemId, DropLink)]) {
        {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            let offers: Vec<LinkOffer> = links
                .iter()
                .filter_map(|(item, link)| link.offer(vault, *item))
                .collect();
            state.link_sheet.extend(offers);
        }
        self.show_link_offer();
    }

    /// The first offer waiting for the person's answer, in the link sheet (or none).
    pub(super) fn show_link_offer(&self) {
        let app = self.app();
        let state = self.state.borrow();
        let Some(offer) = state.link_sheet.front() else {
            app.set_link_shown(false);
            app.set_link_choices(ModelRc::default());
            return;
        };
        let rows: Vec<LinkChoiceRow> = offer
            .choices
            .iter()
            .map(|choice| LinkChoiceRow {
                title: choice.title.as_str().into(),
                username: choice.username.as_str().into(),
                website: choice.website.as_str().into(),
                same: choice.same_password,
            })
            .collect();
        app.set_link_site(offer.site.as_str().into());
        app.set_link_app(offer.package.as_str().into());
        // One login: chosen already; several: the person picks one.
        app.set_link_chosen(if rows.len() == 1 { 0 } else { -1 });
        app.set_link_choices(ModelRc::from(Rc::new(VecModel::from(rows))));
        app.set_link_shown(true);
    }

    /// The answer in the link sheet: yes to the login chosen there, or "Keep them apart". The
    /// button the person tapped says whether the app's password replaces that login's: it
    /// does exactly when their passwords differ. Then the next offer, if any.
    pub(super) fn answer_link_sheet(&self, link: bool) {
        let offer = self.state.borrow_mut().link_sheet.pop_front();
        if let Some(offer) = offer {
            let chosen = usize::try_from(self.app().get_link_chosen()).ok();
            if link && let Some(choice) = chosen.filter(|i| *i < offer.choices.len()) {
                let take_password = !offer.choices[choice].same_password;
                if self.link_app(&offer, choice, take_password) == Some(false) {
                    self.notify(notice::NOT_LINKED, "");
                }
            }
        }
        self.show_link_offer();
    }

    /// What another app saved couldn't be written: the open vault goes back to what it was.
    fn take_out_again(&self, before: VaultSnapshot) {
        if let Some(vault) = self.state.borrow_mut().vault.as_mut() {
            vault.roll_back(before);
        }
    }
}
