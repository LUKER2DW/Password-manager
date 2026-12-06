//! The title bar's toolbar (app.slint, `TitleBar`): the sidebar shown or hidden (kept on this
//! computer), the search focused from anywhere, and the vault's mark: its name (the file's
//! while locked, since the vault's own is inside the encrypted body) and its icon with its
//! colours (kept in the vault since format v12, so it follows it to every device; while the
//! vault is locked, the icon last seen here), or the name's initial.

use std::time::Duration;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use vault_platform::{
    DeviceState,
    device::{ALERT_QUIET_SECONDS, AlertRead},
};

use super::{Controller, Panel, Screen, error};
use crate::view::IconLook;

/// The alerts' kinds, as app.slint's `alert-read` orders them.
const ALERT_KINDS: [&str; 7] = [
    "leaked", "weak", "reused", "expired", "sync", "key", "waiting",
];

/// The first letter of `name`, as the vault's mark shows it ("" for none).
pub(super) fn initial(name: &str) -> String {
    name.trim()
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_default()
}

impl Controller {
    /// The open vault's icon (`None`: its initial; also while no vault is open).
    fn open_vault_look(&self) -> Option<IconLook> {
        let state = self.state.borrow();
        let session = state.session.as_ref().filter(|_| state.vault_open)?;
        IconLook::of_vault(session.vault.settings())
    }

    /// The vault's mark in the title bar: the file's name, the vault's icon (the open vault's
    /// own, else the one last seen for this file here), the initial of the name shown (the
    /// vault's own once it is open).
    pub(super) fn show_vault_mark(&self) {
        let app = self.app();
        let path = self.state.borrow().path.clone();
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        app.set_vault_stem(SharedString::from(stem.as_str()));
        let name = app.get_vault_name();
        let shown = if app.get_screen() == Screen::Vault && !name.is_empty() {
            name.to_string()
        } else {
            stem
        };
        app.set_vault_initial(SharedString::from(initial(&shown)));
        let look = if self.state.borrow().vault_open {
            let look = self.open_vault_look();
            self.note_seen_icon(&path, look.as_ref());
            look
        } else {
            DeviceState::load()
                .ok()
                .and_then(|state| IconLook::parse(&state.seen_vault_icon(&path)))
        };
        let look = look.unwrap_or_default();
        app.set_vault_icon(SharedString::from(look.name.as_str()));
        app.set_vault_icon_color(look.color);
        app.set_vault_icon_bg(look.background);
    }

    /// Keeps the open vault's icon as the one last seen for its file on this computer, for the
    /// vault menu and the lock screen (only the icon's look: nothing secret).
    fn note_seen_icon(&self, path: &std::path::Path, look: Option<&IconLook>) {
        let spec = look.map(IconLook::spec).unwrap_or_default();
        let Ok(mut device_state) = DeviceState::load() else {
            return;
        };
        if device_state.seen_vault_icon(path) != spec {
            device_state.set_seen_vault_icon(path, &spec);
            let _ = device_state.save();
            self.refresh_recents();
        }
    }

    /// At the first unlock after the update to format v12: the icon an earlier version chose
    /// for this vault on this computer moves into the vault (unless the vault has one already,
    /// from another device), and is dropped from this computer's state once the vault is saved.
    pub(super) fn adopt_device_icon(&self) {
        let id = self.app().get_vault_id().to_string();
        if id.is_empty() {
            return;
        }
        // Only looked at here: the state is written once the vault is saved.
        let Ok(mut peek) = DeviceState::load() else {
            return;
        };
        let icon = peek.take_vault_icon(&id);
        if icon.is_empty() {
            return;
        }
        let has_one = self.open_vault_look().is_some();
        if !has_one {
            let look = IconLook::new(&icon, 0, 0);
            let applied = self.state.borrow_mut().session.as_mut().map(|session| {
                let settings = IconLook::into_vault(Some(&look), session.vault.settings());
                session.vault.set_settings(settings)
            });
            if !matches!(applied, Some(Ok(()))) || !self.save_vault() {
                return; // kept here, to be moved at the next unlock
            }
        }
        // Read again: the save recorded the vault's new revision in the device state.
        if let Ok(mut device_state) = DeviceState::load() {
            device_state.take_vault_icon(&id);
            let _ = device_state.save();
        }
    }

    /// Settings → This vault → Icon: the vault's icon and its colours ("" for its initial),
    /// kept in the vault and saved, so it reaches the vault's other devices with sync.
    pub(super) fn vault_icon_chosen(&self, name: &str, color: i32, background: i32) {
        let look = (!name.is_empty()).then(|| IconLook::new(name, color, background));
        let applied = {
            let mut state = self.state.borrow_mut();
            let Some(session) = state.session.as_mut() else {
                return;
            };
            let settings = IconLook::into_vault(look.as_ref(), session.vault.settings());
            if settings == *session.vault.settings() {
                return;
            }
            session.vault.set_settings(settings)
        };
        if applied.is_err() {
            return;
        }
        if self.save_vault() {
            self.set_error(error::NONE, "");
        }
        self.show_vault_mark();
    }

    /// The vault menu's "Vault icon…": Settings → This vault, where the icons are.
    pub(super) fn choose_vault_icon(&self) {
        if self.app().get_screen() != Screen::Vault {
            return;
        }
        self.open_settings();
        self.app().set_settings_section(1);
    }

    /// How many of each alert there are now (`ALERT_KINDS`), as the title bar counts them.
    fn alert_counts(&self) -> [u32; 7] {
        let app = self.app();
        let health = app.get_health_counts();
        let group = |i: usize| u32::try_from(health.row_data(i).unwrap_or(0)).unwrap_or(0);
        [
            group(0),
            group(1),
            group(2),
            group(4),
            u32::from(app.get_sync_state() == 3),
            u32::from(app.get_sync_key_renewed()),
            u32::try_from(app.get_sync_waiting()).unwrap_or(0),
        ]
    }

    /// The alerts marked as read for the open vault, followed down as they are dealt with, and
    /// whether a week has passed since (they show again then).
    pub(super) fn refresh_alerts(&self) {
        let app = self.app();
        let id = app.get_vault_id();
        let open = app.get_screen() == Screen::Vault && !id.is_empty();
        let mut read = vec![-1; ALERT_KINDS.len()];
        let mut due = vec![false; ALERT_KINDS.len()];
        if open {
            let counts = self.alert_counts();
            let pairs: Vec<(&str, u32)> = ALERT_KINDS.iter().copied().zip(counts).collect();
            let mut device_state = DeviceState::load().unwrap_or_default();
            if device_state.settle_alerts(&id, &pairs) {
                let _ = device_state.save();
            }
            let stored = device_state.alerts_read(&id);
            let now = crate::view::now_unix();
            for (i, kind) in ALERT_KINDS.iter().enumerate() {
                if let Some(AlertRead { count, at }) = stored.get(*kind).copied() {
                    read[i] = i32::try_from(count).unwrap_or(i32::MAX);
                    due[i] = now.saturating_sub(at) >= ALERT_QUIET_SECONDS;
                }
            }
        }
        app.set_alert_read(ModelRc::from(std::rc::Rc::new(VecModel::from(read))));
        app.set_alert_due(ModelRc::from(std::rc::Rc::new(VecModel::from(due))));
    }

    /// The alerts' "Mark as read": each one shown is quiet for a week, or until there are more.
    pub(super) fn mark_alerts_read(&self) {
        // What's new is read with the others.
        self.whats_new_read();
        let app = self.app();
        let id = app.get_vault_id();
        if app.get_screen() != Screen::Vault || id.is_empty() {
            return;
        }
        let counts = self.alert_counts();
        let pairs: Vec<(&str, u32)> = ALERT_KINDS.iter().copied().zip(counts).collect();
        let mut device_state = DeviceState::load().unwrap_or_default();
        device_state.mark_alerts_read(&id, &pairs, crate::view::now_unix());
        if let Err(err) = device_state.save() {
            self.set_error(error::FILE, &err.to_string());
        }
        app.set_alerts_panel(false);
        self.refresh_alerts();
    }

    /// Windows' own notification of passwords the leak watch just found in a breach (counts
    /// only: it stays in the notification centre after the vault locks).
    pub(super) fn tell_windows_of_leaks(&self, found: usize) {
        let app = self.app();
        let n = i32::try_from(found).unwrap_or(i32::MAX);
        let title = app.invoke_leak_notice_title();
        let text = app.invoke_leak_notice_text(n);
        self.tell_windows(&title, &text, true);
    }

    /// Delivery to Windows is independent of the in-app alerts and security log.
    pub(super) fn tell_windows(&self, title: &str, text: &str, warning: bool) {
        use raw_window_handle::HasWindowHandle;
        let state = self.state.borrow();
        if !state.settings.windows_notifications || state.runner == super::Runner::Inline {
            return;
        }
        drop(state);
        let app = self.app();
        if let Ok(handle) = app.window().window_handle().window_handle() {
            if warning {
                vault_platform::os_notice::show(handle.as_raw(), title, text);
            } else {
                vault_platform::os_notice::show_news(handle.as_raw(), title, text);
            }
        }
    }

    /// An alert of the title bar's panel: `kind` 0–4 is a Password health group (shown alone,
    /// as its filter does), 10 is Settings → Sync.
    pub(super) fn open_alert(&self, kind: i32) {
        let app = self.app();
        if app.get_screen() != Screen::Vault {
            return;
        }
        app.set_alerts_panel(false);
        match kind {
            0..=4 => {
                app.set_health_filter(kind);
                self.open_health();
            }
            10 => {
                self.open_settings();
                app.set_settings_section(2);
            }
            11 => self.open_pending_saves(),
            _ => {}
        }
    }

    /// The toolbar's sidebar button and Ctrl+B: the index hidden or shown, kept on this
    /// computer (that setting alone is saved).
    pub(super) fn toggle_sidebar(&self) {
        let app = self.app();
        let hidden = !app.get_sidebar_hidden();
        app.set_sidebar_hidden(hidden);
        self.state.borrow_mut().settings.sidebar_hidden = hidden;
        let mut device_state = DeviceState::load().unwrap_or_default();
        device_state.settings.sidebar_hidden = hidden;
        if let Err(err) = device_state.save() {
            self.set_error(error::FILE, &err.to_string());
        }
    }

    /// The toolbar's search and Ctrl+F: the item list's search takes the focus, the list shown
    /// first when a tool page was open.
    pub(super) fn search_now(&self) {
        let app = self.app();
        if app.get_screen() != Screen::Vault
            || app.get_panel() == Panel::Editor
            || app.get_folder_dialog() >= 0
        {
            return;
        }
        if app.get_panel() != Panel::Detail {
            self.select_category(app.get_category());
        }
        // Once the list is there (it is made when the item page shows).
        let weak = app.as_weak();
        slint::Timer::single_shot(Duration::ZERO, move || {
            if let Some(app) = weak.upgrade() {
                app.set_focus_search(app.get_focus_search().wrapping_add(1));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::initial;

    #[test]
    fn the_mark_shows_the_names_first_letter() {
        assert_eq!(initial("personal"), "P");
        assert_eq!(initial("  ärzte"), "Ä");
        assert_eq!(initial("2026 taxes"), "2");
        assert_eq!(initial("— work"), "W");
        assert_eq!(initial(""), "");
    }
}
