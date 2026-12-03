//! Sealed, per-vault browser offers for the desktop review when an agent is using the browser.

use std::{
    fs::{self, File},
    io::{self, ErrorKind, Read, Write},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use vault_browser::{
    origin::{Origin, item_matches},
    protocol::Secret,
    rules,
};
use vault_core::{FormerKey, ItemId, ItemKind, Vault, storage};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{AfterUnlock, Controller, Runner, ai_agents, browser, error, notice};
use crate::ui::{Panel, PendingSaveRow};

const PURPOSE: &str = "browser-agent-save-review-v1";
const MAX_OFFERS: usize = 200;
const MAX_FILE: u64 = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    #[serde(rename = "type")]
    _kind: String,
    offer: String,
    tab: u32,
    url: String,
    username: String,
    password: Secret,
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
struct Offer {
    id: String,
    pairing: [u8; 8],
    tab: u32,
    origin: String,
    username: String,
    password: String,
    target: Option<String>,
    stamp: Option<String>,
}

fn path(id: &str) -> Option<PathBuf> {
    Some(
        vault_platform::paths::app_dir()
            .ok()?
            .join(format!("pending-saves-{id}.bin")),
    )
}

fn read(vault: &Vault) -> Option<Vec<Offer>> {
    let path = path(&vault.id_hex())?;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_FILE {
        return None;
    }
    let clear = vault.open_local(PURPOSE, &bytes).ok()?;
    let entries: Vec<Offer> = postcard::from_bytes(&clear).ok()?;
    (entries.len() <= MAX_OFFERS).then_some(entries)
}

fn write(vault: &Vault, entries: &[Offer]) -> Option<()> {
    let path = path(&vault.id_hex())?;
    let size = postcard::experimental::serialized_size(entries).ok()?;
    let mut clear = Zeroizing::new(vec![0; size]);
    let encoded = postcard::to_slice(entries, &mut clear).ok()?;
    let bytes = vault.seal_local(PURPOSE, encoded).ok()?;
    if bytes.len() as u64 > MAX_FILE {
        return None;
    }
    storage::write_atomic(&path, &bytes).ok()?;
    let _ = fs::remove_file(storage::backup_path(&path));
    Some(())
}

pub(super) fn reseal(vault: &Vault, former: &FormerKey) {
    if let Some(path) = path(&vault.id_hex()) {
        vault_platform::files::reseal(&path, vault, former, PURPOSE);
    }
}

/// Serializes borrowed fields so no intermediate JSON value owns an additional password.
#[derive(Serialize)]
struct Apply<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    url: &'a str,
    username: &'a str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stamp: Option<&'a str>,
}

pub(super) fn encode(value: &impl Serialize) -> Option<Zeroizing<Vec<u8>>> {
    #[derive(Default)]
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count::default();
    serde_json::to_writer(&mut count, value).ok()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(count.0));
    serde_json::to_writer(&mut *bytes, value).ok()?;
    Some(bytes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Review {
    Missing,
    Waiting,
    Saved,
    Updated,
}

impl Controller {
    pub(super) fn stage_agent_save(&self, request: &[u8], pairing: [u8; 8]) -> Zeroizing<Vec<u8>> {
        let reply = |bytes: &[u8]| Zeroizing::new(bytes.to_vec());
        let failed = || reply(br#"{"type":"error","code":"not_saved"}"#);
        let disabled = || reply(br#"{"type":"error","code":"turned_off"}"#);
        let Ok(offer) = serde_json::from_slice::<Submission>(request) else {
            return failed();
        };
        let Ok(origin) = Origin::of_page(&offer.url) else {
            return failed();
        };
        if ItemId::from_hex(&offer.offer).is_none()
            || origin.as_str().len() > 1024
            || offer.username.len() > 1024
            || offer.password.as_str().is_empty()
            || offer.password.as_str().len() > 1024
            || vault_browser::kit::holds_kit_key(offer.password.as_str())
        {
            return failed();
        }
        {
            let state = self.state.borrow();
            if !state.addons.mcp
                || !state.settings.ai_agents
                || !state.settings.browser_extension
                || !state.settings.browser_saves
                || rules::refused(&state.settings.site_rules, "save", &offer.url)
            {
                return disabled();
            }
            let Some(vault) = state.session.as_ref().map(|session| &session.vault) else {
                return reply(br#"{"type":"error","code":"locked"}"#);
            };
            // A submitted password may be the guarded item's current password. The queue
            // uses the vault key, so do not make a second copy outside the item lock.
            if vault.item_guard().all_items
                || vault.item_ids().any(|id| {
                    vault.get_item(&id).is_ok_and(|item| {
                        item.kind == ItemKind::Login
                            && item.username == offer.username
                            && item_matches(&item.urls, &origin)
                            && (item.is_locked() || vault.guards(&item))
                    })
                })
            {
                return reply(br#"{"type":"error","code":"item_locked"}"#);
            }
        }
        // Have the same browser service choose and stamp an existing login. The extension
        // sends the observed form only; it does not select which vault item gets updated.
        let Some(probe) = encode(&Apply {
            kind: "changed",
            url: origin.as_str(),
            username: &offer.username,
            password: offer.password.as_str(),
            id: None,
            stamp: None,
        }) else {
            return failed();
        };
        let answer = self.browser_inner(&probe, None, pairing);
        let Ok(found) = serde_json::from_slice::<serde_json::Value>(&answer) else {
            return failed();
        };
        let (target, stamp) = match found["type"].as_str() {
            Some("changed") if found["changed"] == false => {
                return reply(br#"{"type":"unchanged"}"#);
            }
            Some("changed") => match (found["id"].as_str(), found["stamp"].as_str()) {
                (Some(id), Some(stamp)) if !stamp.is_empty() => {
                    (Some(id.to_owned()), Some(stamp.to_owned()))
                }
                _ => return failed(),
            },
            Some("error") if found["code"] == "no_match" => (None, None),
            _ => return failed(),
        };

        let appended = {
            let state = self.state.borrow();
            let Some(vault) = state.session.as_ref().map(|session| &session.vault) else {
                return failed();
            };
            let Some(mut entries) = read(vault) else {
                return failed();
            };
            if entries.iter().any(|pending| {
                pending.pairing == pairing
                    && pending.origin == origin.as_str()
                    && pending.username == offer.username
                    && pending.tab == offer.tab
                    && pending.stamp == stamp
                    && pending.password == offer.password.as_str()
            }) {
                return reply(br#"{"type":"staged"}"#);
            }
            if entries.len() >= MAX_OFFERS || entries.iter().any(|entry| entry.id == offer.offer) {
                return failed();
            }
            entries.push(Offer {
                id: offer.offer.clone(),
                pairing,
                tab: offer.tab,
                origin: origin.as_str().to_owned(),
                username: offer.username,
                password: offer.password.as_str().to_owned(),
                target,
                stamp,
            });
            write(vault, &entries).is_some()
        };
        if !appended {
            return failed();
        }
        self.remember_agent_save_offer(offer.offer);
        self.refresh_pending_saves();
        self.notify(notice::PENDING_BROWSER_SAVE, "");
        self.notify_pending_saves_windows();
        reply(br#"{"type":"staged"}"#)
    }

    fn pending_offers(&self) -> Option<Vec<Offer>> {
        let state = self.state.borrow();
        let vault = &state.session.as_ref()?.vault;
        state.addons.mcp.then(|| read(vault)).flatten()
    }

    pub(super) fn refresh_pending_saves(&self) {
        let entries = self.pending_offers().unwrap_or_default();
        let mut rows: Vec<_> = entries
            .iter()
            .rev()
            .map(|offer| PendingSaveRow {
                id: offer.id.as_str().into(),
                origin: offer.origin.as_str().into(),
                username: offer.username.as_str().into(),
                update: offer.target.is_some(),
                rotation: false,
                ..Default::default()
            })
            .collect();
        {
            let state = self.state.borrow();
            if let Some(session) = state.session.as_ref().filter(|_| state.addons.mcp) {
                let vault = &session.vault;
                for id in vault.item_ids() {
                    let Ok(item) = vault.get_item(&id) else {
                        continue;
                    };
                    if !rotation_pending(vault, &item) {
                        continue;
                    }
                    let Some(site) = item.urls.iter().find_map(|url| Origin::of_page(url).ok())
                    else {
                        continue;
                    };
                    rows.push(PendingSaveRow {
                        id: format!("rotation:{id}").into(),
                        origin: site.as_str().into(),
                        username: item.username.as_str().into(),
                        update: true,
                        rotation: true,
                        ..Default::default()
                    });
                }
            }
        }
        for row in &mut rows {
            let host = super::favicon::host_of(row.origin.as_str()).unwrap_or_default();
            let visual = self.icon_for(ItemKind::Login, row.origin.as_str(), "", &host);
            row.site_icon = visual.image;
            row.has_site_icon = visual.has_image;
            row.site_initial = visual.initial;
            row.site_tint = visual.tint;
        }
        let app = self.app();
        let selected = app.get_pending_save_selected();
        if !selected.is_empty() && !rows.iter().any(|row| row.id == selected) {
            self.hide_pending_save_password();
            app.set_pending_save_selected(SharedString::new());
        }
        app.set_pending_save_count(i32::try_from(rows.len()).unwrap_or_default());
        app.set_pending_save_rows(ModelRc::new(VecModel::from(rows)));
    }

    fn notify_pending_saves_windows(&self) {
        if self.state.borrow().runner == Runner::Inline || self.app().get_pending_saves_open() {
            return;
        }
        use raw_window_handle::HasWindowHandle;
        let app = self.app();
        if let Ok(handle) = app.window().window_handle().window_handle() {
            vault_platform::os_notice::show_news(
                handle.as_raw(),
                &app.invoke_pending_notice_title(),
                &app.invoke_pending_notice_text(app.get_pending_save_count()),
            );
        }
    }

    pub(super) fn open_pending_saves(&self) {
        self.refresh_pending_saves();
        let app = self.app();
        if app.get_pending_save_count() > 0 {
            app.set_alerts_panel(false);
            app.set_pending_saves_open(true);
        }
    }

    pub(super) fn close_pending_saves(&self) {
        self.hide_pending_save_password();
        let app = self.app();
        app.set_pending_save_selected(SharedString::new());
        app.set_pending_saves_open(false);
    }

    pub(super) fn unlock_pending_save(&self, hello: bool) {
        let Some(id) = ItemId::from_hex(&self.app().get_pending_save_selected()) else {
            return;
        };
        let then = AfterUnlock::PendingBrowserSave(id);
        if hello {
            self.unlock_secrets_hello(then);
        } else {
            self.unlock_secrets(then);
        }
    }

    pub(super) fn select_pending_save(&self, id: &str) {
        self.hide_pending_save_password();
        let app = self.app();
        if self.rotation_offer(id).is_some() {
            app.set_pending_save_selected(id.into());
            app.set_pending_save_locked(false);
            app.set_pending_save_rotation(true);
            self.set_error(error::NONE, "");
            return;
        }
        let Some(offer) = self
            .pending_offers()
            .and_then(|entries| entries.into_iter().find(|offer| offer.id == id))
        else {
            return;
        };
        let guarded = self.offer_guarded(&offer) && !self.desktop_item_lock_open();
        app.set_pending_save_selected(id.into());
        app.set_pending_save_locked(guarded);
        app.set_pending_save_rotation(false);
        self.set_error(error::NONE, "");
    }

    pub(super) fn hide_pending_save_password(&self) {
        let app = self.app();
        app.set_pending_save_password(SharedString::new());
        app.set_pending_save_eye(false);
    }

    pub(super) fn toggle_pending_save_password(&self, id: &str) {
        let app = self.app();
        if !app.get_pending_saves_open() || app.get_agent_password_open() || id.is_empty() {
            return;
        }
        if app.get_pending_save_selected() == id && app.get_pending_save_eye() {
            self.hide_pending_save_password();
            return;
        }
        if app.get_pending_save_selected() != id {
            self.select_pending_save(id);
            if app.get_pending_save_selected() != id {
                return;
            }
        }
        if let Some((_, item)) = self.rotation_offer(id)
            && let Some(password) = ai_agents::pending_of(&item)
        {
            app.set_pending_save_eye(true);
            self.refresh_capture();
            app.set_pending_save_password(password.into());
            return;
        }
        let Some(offer) = self
            .pending_offers()
            .and_then(|entries| entries.into_iter().find(|offer| offer.id == id))
        else {
            return;
        };
        if self.offer_guarded(&offer) && !self.desktop_item_lock_open() {
            return;
        }
        app.set_pending_save_eye(true);
        self.refresh_capture();
        app.set_pending_save_password(offer.password.as_str().into());
    }

    fn rotation_offer(&self, id: &str) -> Option<(ItemId, vault_core::ItemData)> {
        let id = id.strip_prefix("rotation:").and_then(ItemId::from_hex)?;
        let state = self.state.borrow();
        let vault = &state.session.as_ref()?.vault;
        let item = vault.get_item(&id).ok()?;
        (state.addons.mcp && rotation_pending(vault, &item)).then_some((id, item))
    }

    pub(super) fn refresh_pending_save_lock(&self) {
        let app = self.app();
        if !app.get_pending_saves_open() || app.get_pending_save_selected().is_empty() {
            return;
        }
        self.hide_pending_save_password();
        let id = app.get_pending_save_selected();
        if let Some(offer) = self
            .pending_offers()
            .and_then(|entries| entries.into_iter().find(|offer| offer.id == id.as_str()))
        {
            app.set_pending_save_locked(
                self.offer_guarded(&offer) && !self.desktop_item_lock_open(),
            );
        }
    }

    fn desktop_item_lock_open(&self) -> bool {
        let state = self.state.borrow();
        state.secrets_open && state.browser_guard_owner.is_none()
    }

    fn offer_guarded(&self, offer: &Offer) -> bool {
        self.state.borrow().session.as_ref().is_some_and(|session| {
            match offer.target.as_deref().and_then(ItemId::from_hex) {
                Some(id) => session
                    .vault
                    .get_item(&id)
                    .is_ok_and(|item| item.is_locked() || session.vault.guards(&item)),
                None => session.vault.item_guard().all_items,
            }
        })
    }

    pub(super) fn apply_pending_save(&self, allow: bool) {
        let id = self.app().get_pending_save_selected();
        if let Some((rotation, _)) = self.rotation_offer(&id) {
            if allow {
                self.close_pending_saves();
                let app = self.app();
                app.set_category(0);
                app.set_search_text(SharedString::new());
                app.set_panel(Panel::Detail);
                self.state.borrow_mut().selected = Some(rotation);
                self.refresh_list();
                self.show_detail();
            }
            return;
        }
        let Some(offer) = self
            .pending_offers()
            .and_then(|entries| entries.into_iter().find(|offer| offer.id == id.as_str()))
        else {
            return;
        };
        if allow && self.offer_guarded(&offer) && !self.desktop_item_lock_open() {
            self.set_error(error::PENDING_BROWSER_SAVE, "");
            return;
        }
        if allow
            && !matches!(
                self.apply_offer(&offer, true),
                Review::Saved | Review::Updated
            )
        {
            self.set_error(error::PENDING_BROWSER_SAVE, "");
            return;
        }
        if !self.remove_offer(&offer.id) {
            self.set_error(error::PENDING_BROWSER_SAVE, "");
        }
        let app = self.app();
        app.set_pending_save_selected(SharedString::new());
        self.hide_pending_save_password();
        if app.get_pending_save_count() == 0 {
            self.close_pending_saves();
        }
        if allow
            && self.offer_guarded(&offer)
            && self.state.borrow().item_lock_open_for == vault_platform::device::ITEM_LOCK_EACH_USE
        {
            self.lock_secrets();
        }
    }

    fn remove_offer(&self, id: &str) -> bool {
        let removed = self.state.borrow().session.as_ref().is_some_and(|session| {
            let Some(mut entries) = read(&session.vault) else {
                return false;
            };
            entries.retain(|offer| offer.id != id);
            write(&session.vault, &entries).is_some()
        });
        if removed {
            self.forget_agent_save_offer(id);
        }
        self.refresh_pending_saves();
        removed
    }

    fn apply_offer(&self, offer: &Offer, desktop: bool) -> Review {
        if !self.open_browser_connections().is_some_and(|connections| {
            connections
                .iter()
                .any(|connection| connection.id() == offer.pairing)
        }) {
            return Review::Waiting;
        }
        let permitted = {
            let state = self.state.borrow();
            state.addons.mcp
                && state.settings.browser_extension
                && state.settings.browser_saves
                && !rules::refused(&state.settings.site_rules, "save", &offer.origin)
        };
        if !permitted || (!desktop && self.offer_guarded(offer)) {
            return Review::Waiting;
        }
        if offer.target.is_none() {
            // An account added after this was queued must be reviewed as an update instead.
            let Some(origin) = Origin::of_page(&offer.origin).ok() else {
                return Review::Waiting;
            };
            if self.state.borrow().session.as_ref().is_some_and(|session| {
                session.vault.item_ids().any(|id| {
                    session.vault.get_item(&id).is_ok_and(|item| {
                        item.kind == ItemKind::Login
                            && item.username == offer.username
                            && item_matches(&item.urls, &origin)
                    })
                })
            }) {
                return Review::Waiting;
            }
        }
        let Some(message) = encode(&Apply {
            kind: if offer.target.is_some() {
                "update"
            } else {
                "save"
            },
            url: &offer.origin,
            username: &offer.username,
            password: &offer.password,
            id: offer.target.as_deref(),
            stamp: offer.stamp.as_deref(),
        }) else {
            return Review::Waiting;
        };
        let answer = self.browser_apply(&message, None, !desktop, desktop, offer.pairing);
        match browser::request_type(&answer).as_str() {
            "saved" => Review::Saved,
            "updated" => Review::Updated,
            _ => Review::Waiting,
        }
    }

    pub(super) fn review_staged_saves(&self, origin: &Origin, tab: Option<u32>) -> Review {
        let Some(entries) = self.pending_offers() else {
            return Review::Missing;
        };
        let mut matching = entries.iter().filter(|offer| {
            offer.origin == origin.as_str() && tab.is_none_or(|tab| tab == offer.tab)
        });
        let Some(offer) = matching.next() else {
            return Review::Missing;
        };
        if matching.next().is_none()
            && self.agent_may_apply_save_offer(&offer.id)
            && self.agent_certificate_verified(origin.as_str()) == Some(true)
        {
            let result = self.apply_offer(offer, false);
            if matches!(result, Review::Saved | Review::Updated) {
                self.remove_offer(&offer.id);
                return result;
            }
        }
        self.open_pending_saves();
        if self.state.borrow().runner != Runner::Inline {
            self.show_from_tray();
            self.bring_to_front();
        }
        Review::Waiting
    }
}

fn rotation_pending(vault: &Vault, item: &vault_core::ItemData) -> bool {
    item.kind == ItemKind::Login
        && item.is_active()
        && !item.is_locked()
        && !vault.guards(item)
        && ai_agents::pending_of(item).is_some()
}
