//! The leak watch on the phone (Settings → Security, off until turned on): once a day while the
//! vault is open, every login's password is checked against the breach service's newest data
//! (k-anonymous: 5 hex characters of its SHA-1 leave the phone, `vault_platform::leak_check`),
//! and the person is told as soon as one turns up in more breaches than before. What was found
//! is kept sealed with a vault subkey (`leak-watch-<vault id>.bin`); leaked logins are marked
//! in the list. Not in the browser preview, which uses no network.

#[cfg(target_arch = "wasm32")]
impl super::Controller {
    pub(super) fn watch_leaks(&self) {}
    pub(super) fn check_leaks_now(&self) {}
    pub(super) fn run_leak_check(&self, _unlocked: bool) {}
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::super::{Controller, each_use::Use, notice};
    use crate::view;
    use slint::ComponentHandle;
    use vault_platform::leak_check::{Answers, Watch};
    use web_time::Instant;

    const LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    impl Controller {
        pub(in crate::controller) fn restore_leaks(&self) {
            let folder = self.folder();
            let mut state = self.state.borrow_mut();
            state.leak_cache = state
                .vault
                .as_ref()
                .map(|v| Watch::load(v, &folder.join(format!("leak-watch-{}.bin", v.id_hex()))))
                .unwrap_or_default();
        }

        pub(in crate::controller) fn show_cached_leaks(&self) {
            let offset = self.system().utc_offset_minutes();
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            state.leak_cache.retain_current(vault);
            state.leak_counts = state.leak_cache.counts().collect();
            self.app().set_leaks_cached(state.leak_counts.len() as i32);
            self.app().set_leaks_date(
                state
                    .leak_cache
                    .last_update()
                    .map(|at| view::date_time(at, offset))
                    .unwrap_or_default()
                    .into(),
            );
        }

        pub(in crate::controller) fn watch_leaks(&self) {
            self.state.borrow_mut().watch_looked = Some(Instant::now());
            if self.state.borrow().prefs.leak_watch {
                self.scan_leaks(false, false);
            }
        }

        pub(in crate::controller) fn check_leaks_now(&self) {
            if self.app().get_health_checking() {
                return;
            }
            let (closed, open_before) = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                let open = vault.secrets_open() || state.master_checked;
                let closed = vault.item_ids().any(|id| {
                    vault.get_item(&id).is_ok_and(|item| {
                        item.kind == vault_core::ItemKind::Login
                            && item.is_active()
                            && (item.is_locked() || (!open && vault.guards(&item)))
                    })
                });
                (closed, vault.secrets_open())
            };
            if !closed {
                return self.run_leak_check(false);
            }
            self.state.borrow_mut().leak_relock = !open_before;
            self.ask_item_lock_first(Use::CheckLeaks, self.lock_check());
        }

        pub(in crate::controller) fn run_leak_check(&self, unlocked: bool) {
            self.scan_leaks(true, unlocked);
        }

        fn scan_leaks(&self, manual: bool, unlocked: bool) {
            let app = self.app();
            let (scan, session, batch, inline) = {
                let mut state = self.state.borrow_mut();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                if !manual && (app.get_health_checking() || state.leak_relock) {
                    return;
                }
                let scan = state.leak_cache.scan(
                    vault,
                    unlocked || vault.secrets_open() || state.master_checked,
                    manual,
                    view::now_unix(),
                );
                if manual
                    && std::mem::take(&mut state.leak_relock)
                    && let Some(vault) = state.vault.as_mut()
                {
                    vault.lock_secrets();
                }
                (scan, state.session, state.leak_batch, state.inline)
            };
            if app.get_health_checking() {
                return;
            }
            if scan.is_empty() {
                if manual {
                    if scan.skipped > 0 {
                        self.notify(notice::LEAKS_SKIPPED_LOCKED, &scan.skipped.to_string());
                    } else {
                        self.notify(notice::LEAKS_NONE, "");
                    }
                }
                return;
            }
            app.set_health_checking(true);
            app.set_health_done(0);
            app.set_health_total(scan.len() as i32);
            let window = (!inline).then(|| app.as_weak());
            self.run_quietly(
                move || {
                    let answers = scan.run(batch, |done| {
                        if let Some(window) = &window {
                            let _ = window.upgrade_in_event_loop(move |app| {
                                if super::super::CURRENT
                                    .with(|c| c.borrow().upgrade())
                                    .is_some_and(|c| c.state.borrow().session == session)
                                {
                                    app.set_health_done(done as i32);
                                }
                            });
                        }
                    });
                    (session, manual, answers)
                },
                |c, (session, manual, answers)| {
                    if c.state.borrow().session == session {
                        c.leaks_finished(manual, answers)
                    }
                },
            );
        }

        fn leaks_finished(&self, manual: bool, answers: Answers) {
            let app = self.app();
            app.set_health_checking(false);
            app.set_health_total(0);
            let folder = self.folder();
            let (newly, saved) = {
                let mut state = self.state.borrow_mut();
                let state = &mut *state;
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                let newly = state.leak_cache.record(vault, &answers, view::now_unix());
                let saved = state
                    .leak_cache
                    .save(
                        vault,
                        &folder.join(format!("leak-watch-{}.bin", vault.id_hex())),
                    )
                    .is_ok();
                (newly, saved)
            };
            self.show_cached_leaks();
            self.refresh_list();
            self.show_health();
            if !saved {
                self.notify(notice::LEAK_CHECK_FAILED, "");
            } else if let Some(detail) = answers.error {
                if manual {
                    self.notify(notice::LEAK_CHECK_FAILED, &detail);
                }
            } else if manual {
                let found = answers.positive();
                match (found, answers.skipped) {
                    (0, 0) => self.notify(notice::LEAKS_NONE, ""),
                    (0, skipped) => self.notify(notice::LEAKS_SKIPPED_LOCKED, &skipped.to_string()),
                    (found, 0) => self.notify(notice::LEAKS_FOUND, &found.to_string()),
                    (found, _) => self.notify(notice::LEAKS_FOUND_SOME_LOCKED, &found.to_string()),
                }
            } else if newly > 0 {
                self.notify(notice::LEAKS_NEW, &newly.to_string());
            }
        }

        /// The hourly look, from the once-a-second tick.
        pub(in crate::controller) fn watch_tick(&self) {
            let due = {
                let state = self.state.borrow();
                state.prefs.leak_watch
                    && state.vault.is_some()
                    && state
                        .watch_looked
                        .is_none_or(|at| at.elapsed() >= LOOK_EVERY)
            };
            if due {
                self.watch_leaks();
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
impl super::Controller {
    pub(super) fn watch_tick(&self) {}
    pub(super) fn restore_leaks(&self) {}
    pub(super) fn show_cached_leaks(&self) {}
}
