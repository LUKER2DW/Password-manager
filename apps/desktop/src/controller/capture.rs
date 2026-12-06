//! What the window shows when it is not being looked at: screen capture, and the moments it
//! comes back.
//!
//! **Screen capture** (Settings → Security → "Allow screenshots and screen sharing of this
//! window", off by default). The window is kept out of every capture (`WDA_EXCLUDEFROMCAPTURE`:
//! screenshots, recordings, screen sharing, most screen grabbers). With the setting on, it is
//! let in, except while a secret shows in clear: a password, hidden field or recovery code
//! shown, a field's eye open, the editor (a code's secret, hidden fields), the generator, the
//! kit's keys, the onboarding (the Secret Key) and the window's cover. Windows keeps a whole
//! window out or none of it, so the whole window goes dark in a capture meanwhile. The check
//! runs after every action of the person, at the end of every background job and twice a
//! second, and keeping out is applied before the secret is drawn.
//!
//! **Coming back** (the secure desktop, the notification area, Windows locked, minimized).
//! Windows shows a window's last frame when it comes back, before the app draws again. So,
//! before the window leaves the screen, every shown secret is hidden and every eye closed
//! (`hide_shown_secrets`) and a frame is drawn without them; for the secure desktop the window
//! is also covered (`covered` in app.slint, a plain page over everything) until the person is
//! back and the app has drawn again.

use std::time::Duration;

use slint::{ComponentHandle, Model, SharedString, TimerMode};

use super::{Controller, Panel, Screen, field};

/// How long a frame takes to be drawn, at most, before the window may leave the screen.
pub(super) const FRAME: Duration = Duration::from_millis(120);

impl Controller {
    /// Every secret shown in clear hidden, every field's eye closed (what was typed stays).
    pub(super) fn hide_shown_secrets(&self) {
        self.conceal();
        self.hide_pending_save_password();
        self.hide_editor_setup();
        for index in 0..field::COUNT {
            if self.showing.row_data(index).unwrap_or(false) {
                self.showing.set_row_data(index, false);
                self.refresh_shown(index);
            }
        }
        let app = self.app();
        app.set_editor_password_shown(SharedString::new());
        if self.state.borrow().codes_shown.is_some() {
            self.state.borrow_mut().codes_shown = None;
            app.set_detail_codes(slint::ModelRc::default());
        }
        if self.state.borrow().generated_shown.is_some() {
            self.state.borrow_mut().generated_shown = None;
            self.fill_generated_history();
        }
        // The kit's keys shown on its page (not in the onboarding, where they are being
        // written down).
        if app.get_screen() == Screen::Vault {
            super::hide_kit_keys(&app);
        }
        self.refresh_capture();
    }

    /// Covers the window (or uncovers it): a plain page over everything.
    pub(super) fn set_covered(&self, covered: bool) {
        self.app().set_covered(covered);
        self.refresh_capture();
    }

    /// The window leaves the screen (into the notification area, minimized, Windows locked):
    /// its last frame, which Windows shows when it comes back, holds no secret.
    pub(crate) fn leaving_screen(&self) {
        self.hide_shown_secrets();
        self.app().window().request_redraw();
    }

    /// Whether a secret shows in clear on the window now.
    fn secret_on_screen(&self) -> bool {
        let app = self.app();
        if app.get_covered() || app.get_screen() == Screen::Onboarding {
            return true;
        }
        let eye_open = (0..field::COUNT).any(|i| self.showing.row_data(i).unwrap_or(false));
        let documents_visible = app.get_panel() == Panel::Detail
            && app.get_has_selection()
            && app
                .get_detail_id_documents()
                .iter()
                .any(|row| row.sensitive && !row.hideable);
        let shown = documents_visible
            || !app.get_revealed_password().is_empty()
            || app.get_revealed_field() >= 0
            || app.get_revealed_version() >= 0
            || !app.get_editor_password_shown().is_empty()
            || app.get_ed_ssh_private_open()
            || app.get_pending_save_eye()
            || !app.get_kit_secret_key().is_empty()
            || self.state.borrow().codes_shown.is_some()
            || self.state.borrow().generated_shown.is_some();
        let page = app.get_screen() == Screen::Vault
            && matches!(app.get_panel(), Panel::Editor | Panel::Generator);
        eye_open || shown || page
    }

    /// Keeps the window out of captures, or lets it in: out unless Settings allows captures
    /// and no secret shows.
    pub(super) fn refresh_capture(&self) {
        let allowed = self.state.borrow().settings.allow_capture && !capture_forced_on();
        let excluded = !allowed || self.secret_on_screen();
        if self.state.borrow().capture_excluded == Some(excluded) {
            return;
        }
        if apply_capture(&self.app(), excluded)
            || self.state.borrow().runner == super::Runner::Inline
        {
            self.state.borrow_mut().capture_excluded = Some(excluded);
        }
    }

    /// Settings → Security: captures allowed or not. A check twice a second while they are,
    /// besides the one after each action.
    pub(super) fn capture_setting_changed(&self) {
        let allowed = self.state.borrow().settings.allow_capture;
        if allowed {
            let weak = self.weak();
            self.timers
                .capture
                .start(TimerMode::Repeated, Duration::from_millis(500), move || {
                    if let Some(controller) = weak.upgrade() {
                        controller.refresh_capture();
                    }
                });
        } else {
            self.timers.capture.stop();
        }
        self.refresh_capture();
    }

    /// Tests: whether the window is kept out of captures now.
    #[cfg(test)]
    pub(crate) fn capture_excluded(&self) -> Option<bool> {
        self.state.borrow().capture_excluded
    }
}

/// `VAULT_ALLOW_CAPTURE=1` (development: the window in screenshots whatever it shows) leaves
/// the window as main.rs made it.
fn capture_forced_on() -> bool {
    std::env::var_os("VAULT_ALLOW_CAPTURE").is_some_and(|value| value == "1")
}

/// Applies it to the native window; false where there is none (yet, or a test's backend).
fn apply_capture(app: &crate::ui::AppWindow, excluded: bool) -> bool {
    if capture_forced_on() {
        return false;
    }
    use raw_window_handle::HasWindowHandle;
    match app.window().window_handle().window_handle() {
        Ok(handle) => vault_platform::screen::set_excluded(handle.as_raw(), excluded),
        Err(_) => false,
    }
}
