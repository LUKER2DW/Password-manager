//! The leak watch (Settings, off until turned on): once a day while the vault is open, every
//! login's password is checked against the breach service's newest data (k-anonymous: 5 hex
//! characters of its SHA-1 leave the computer, `vault_platform::leak_check`). What was found is
//! kept sealed per vault on this computer (`leak-watch-<vault id>.bin`, a vault subkey), Password
//! health shows it, and a password that turns up in more breaches than before is told at once.

use std::{path::PathBuf, time::Duration};

use slint::ComponentHandle;
use slint::TimerMode;
use vault_platform::{
    leak_check::{Answers, Watch},
    paths,
};

use super::{Controller, error, notice, syncing::off_thread, view};

/// While the vault is open, how often the app looks whether a day has passed.
const LOOK_EVERY: Duration = Duration::from_secs(60 * 60);

fn watch_path(vault_id: &str) -> Option<PathBuf> {
    Some(
        paths::app_dir()
            .ok()?
            .join(format!("leak-watch-{vault_id}.bin")),
    )
}

/// After a renewal of the vault key: what the watch found, sealed again under the new key.
pub(super) fn reseal(vault: &vault_core::Vault, former: &vault_core::FormerKey) {
    if let Some(path) = watch_path(&vault.id_hex()) {
        vault_platform::files::reseal(
            &path,
            vault,
            former,
            vault_platform::leak_check::WATCH_PURPOSE,
        );
    }
}

impl Controller {
    /// At unlock: the watch looks now and then every hour while the vault is open.
    pub(super) fn start_leak_watch(&self) {
        let weak = self.weak();
        self.timers
            .leak_watch
            .start(TimerMode::Repeated, LOOK_EVERY, move || {
                if let Some(controller) = weak.upgrade() {
                    controller.watch_leaks();
                }
            });
        self.watch_leaks();
    }

    pub(super) fn restore_leaks(&self) {
        let mut state = self.state.borrow_mut();
        state.leak_cache = state
            .session
            .as_ref()
            .and_then(|s| Some(Watch::load(&s.vault, &watch_path(&s.vault.id_hex())?)))
            .unwrap_or_default();
        drop(state);
        self.show_cached_leaks();
    }

    pub(super) fn show_cached_leaks(&self) {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let Some(session) = state.session.as_ref() else {
            return;
        };
        state.leak_cache.retain_current(&session.vault);
        state.leaks = state.leak_cache.counts().collect();
        let app = self.app();
        app.set_leaks_checked(!state.leaks.is_empty());
        app.set_leaks_cached(state.leaks.len() as i32);
        app.set_leaks_date(
            state
                .leak_cache
                .last_update()
                .map(|at| view::date_time(at, vault_platform::locale::utc_offset_minutes()))
                .unwrap_or_default()
                .into(),
        );
    }

    pub(super) fn watch_leaks(&self) {
        if self.state.borrow().settings.leak_watch {
            self.scan_leaks(false);
        }
    }

    pub(super) fn check_leaks(&self) {
        self.scan_leaks(true);
    }

    fn scan_leaks(&self, manual: bool) {
        let app = self.app();
        if app.get_leaks_checking() {
            return;
        }
        let (scan, runner, batch) = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            (
                state
                    .leak_cache
                    .scan(&session.vault, state.secrets_open, manual, view::now_unix()),
                state.runner,
                state.leak_batch,
            )
        };
        if scan.is_empty() {
            if manual && scan.skipped > 0 {
                self.notify_long(notice::LEAKS_SKIPPED_LOCKED, &scan.skipped.to_string());
            }
            return;
        }
        if runner == super::Runner::Inline && batch.is_none() {
            return;
        }
        app.set_leaks_checking(true);
        app.set_leaks_done(0);
        app.set_leaks_total(scan.len() as i32);
        let window = (runner != super::Runner::Inline).then(|| app.as_weak());
        let ticket = self.job_ticket();
        let epoch = ticket.epoch;
        off_thread(
            runner,
            move || {
                scan.run(batch, |done| {
                    if let Some(window) = &window {
                        let _ = window.upgrade_in_event_loop(move |app| {
                            if super::CURRENT
                                .with(|c| c.borrow().upgrade())
                                .is_some_and(|c| c.state.borrow().session_epoch == epoch)
                            {
                                app.set_leaks_done(done as i32);
                            }
                        });
                    }
                })
            },
            move |c, answers| {
                if c.is_current_job(&ticket) {
                    c.leaks_finished(answers, manual);
                }
            },
        );
    }

    fn leaks_finished(&self, answers: Answers, manual: bool) {
        let app = self.app();
        app.set_leaks_checking(false);
        app.set_leaks_total(0);
        let (newly, saved) = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let Some(session) = state.session.as_ref() else {
                return;
            };
            let vault = &session.vault;
            let newly = state.leak_cache.record(vault, &answers, view::now_unix());
            let saved = watch_path(&vault.id_hex())
                .is_some_and(|p| state.leak_cache.save(vault, &p).is_ok());
            (newly, saved)
        };
        self.show_cached_leaks();
        self.show_health();
        if !saved {
            self.set_error(error::LEAK_CHECK, "");
        } else if let Some(detail) = answers.error {
            if manual {
                self.set_error(error::LEAK_CHECK, &detail);
            }
        } else if manual {
            let found = answers.positive();
            match (found, answers.skipped) {
                (_, 0) => self.notify(notice::LEAKS_CHECKED, &found.to_string()),
                (0, skipped) => {
                    self.notify_long(notice::LEAKS_SKIPPED_LOCKED, &skipped.to_string())
                }
                _ => self.notify_long(notice::LEAKS_FOUND_SOME_LOCKED, &found.to_string()),
            }
        } else if newly > 0 {
            self.notify_long(notice::LEAKS_NEW, &newly.to_string());
            self.tell_windows_of_leaks(newly);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_leak_batch(&self, lookup: vault_platform::leak_check::Batch) {
        self.state.borrow_mut().leak_batch = Some(lookup);
    }
}
