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
    use std::collections::HashSet;

    use vault_core::{ItemId, ItemKind, health::BreachQuery};
    use vault_platform::leak_check::LegacyWatch as Watch;
    use web_time::Instant;

    use slint::ComponentHandle;

    use super::super::{Controller, each_use::Use, notice};
    use crate::{platform::files, view};

    /// While the watch is on, how often the phone looks whether a day has passed.
    const LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    /// The vault's id, each login's question for the breach service, and how many logins the
    /// item lock kept closed.
    type LeakQueries = (String, Vec<(ItemId, BreachQuery)>, usize);

    /// How many passwords the check asks about between two progress counts.
    const PROGRESS_EVERY: usize = 10;

    /// What a check hands back: the vault it was for, each login's key and id, and the counts.
    pub(in crate::controller) struct Checked {
        vault_id: String,
        keys: Vec<(String, ItemId)>,
        found: Result<Vec<(usize, u64)>, String>,
        /// Logins the item lock kept closed, left out of a check the person asked for.
        skipped: usize,
    }

    impl Controller {
        fn watch_file(&self, vault_id: &str) -> std::path::PathBuf {
            self.folder().join(format!("leak-watch-{vault_id}.bin"))
        }

        /// Marks the logins whose password the last check found in a breach.
        fn mark_leaked(&self, watch: &Watch) {
            let leaked: HashSet<ItemId> = watch
                .counts
                .iter()
                .filter(|(_, count)| **count > 0)
                .filter_map(|(key, _)| ItemId::from_hex(key.split(':').next()?))
                .collect();
            let changed = self.state.borrow().leaked != leaked;
            self.state.borrow_mut().leaked = leaked;
            if changed {
                self.refresh_list();
            }
        }

        /// Checks when the watch is on and a day has passed since the last check; otherwise
        /// only marks what the last check found. Called at unlock and every hour while open.
        pub(in crate::controller) fn watch_leaks(&self) {
            let on = self.state.borrow().prefs.leak_watch;
            self.state.borrow_mut().watch_looked = Some(Instant::now());
            let folder = self.folder();
            let (watch, vault_id, queries) = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                if !on {
                    drop(state);
                    self.state.borrow_mut().leaked.clear();
                    return self.refresh_list();
                }
                let vault_id = vault.id_hex();
                let watch = files::read_any(&folder.join(format!("leak-watch-{vault_id}.bin")))
                    .map(|sealed| Watch::open(vault, &sealed))
                    .unwrap_or_default();
                let queries: Vec<(ItemId, BreachQuery)> = vault
                    .item_ids()
                    .filter_map(|id| {
                        let item = vault.get_item(&id).ok()?;
                        (item.kind == ItemKind::Login && !item.password.is_empty())
                            .then(|| (id, BreachQuery::new(&item.password)))
                    })
                    .collect();
                (watch, vault_id, queries)
            };
            self.mark_leaked(&watch);
            if !watch.due(view::now_unix()) || queries.is_empty() {
                return;
            }
            let keys: Vec<(String, ItemId)> = queries
                .iter()
                .map(|(id, query)| (Watch::key(&id.to_hex(), query), *id))
                .collect();
            let indexed: Vec<(usize, BreachQuery)> = queries
                .into_iter()
                .enumerate()
                .map(|(i, (_, query))| (i, query))
                .collect();
            let lookup = self.state.borrow().leak_batch;
            self.run_quietly(
                move || Checked {
                    vault_id,
                    keys,
                    found: lookup(&indexed),
                    skipped: 0,
                },
                |c, checked| c.leaks_watched(checked),
            );
        }

        fn leaks_watched(&self, checked: Checked) {
            let Ok(found) = checked.found else {
                return; // no network now: the next hour's look tries again
            };
            let mut watch = {
                let state = self.state.borrow();
                let Some(vault) = state
                    .vault
                    .as_ref()
                    .filter(|v| v.id_hex() == checked.vault_id)
                else {
                    return;
                };
                files::read_any(&self.watch_file(&checked.vault_id))
                    .map(|sealed| Watch::open(vault, &sealed))
                    .unwrap_or_default()
            };
            let counts: Vec<(String, u64)> = found
                .iter()
                .filter_map(|(i, count)| Some((checked.keys.get(*i)?.0.clone(), *count)))
                .collect();
            let newly = watch.record(&counts, view::now_unix());
            let sealed = {
                let state = self.state.borrow();
                state.vault.as_ref().and_then(|vault| watch.seal(vault))
            };
            if let Some(sealed) = sealed {
                let _ = files::write_atomic(&self.watch_file(&checked.vault_id), &sealed);
            }
            self.mark_leaked(&watch);
            if !newly.is_empty() {
                self.notify(notice::LEAKS_NEW, &newly.len().to_string());
            }
        }

        /// Password health's "Check": every saved login's password now, whether or not the
        /// watch is on or due. Logins behind the item lock need the lock's check first (the
        /// phone's own way first, `ask_item_lock_first`); turned down, the others are checked
        /// and the person hears how many weren't. What it finds is kept and marked as the
        /// watch's own findings are.
        pub(in crate::controller) fn check_leaks_now(&self) {
            if self.app().get_health_checking() {
                return;
            }
            let Some((_, _, closed)) = self.leak_queries(false) else {
                return;
            };
            if closed == 0 {
                return self.run_leak_check(false);
            }
            let open_before = self
                .state
                .borrow()
                .vault
                .as_ref()
                .is_some_and(vault_core::Vault::secrets_open);
            self.state.borrow_mut().leak_relock = !open_before;
            self.ask_item_lock_first(Use::CheckLeaks, self.lock_check());
        }

        /// Every login with a password in use, for the check, and how many the item lock keeps
        /// closed (left out); `unlocked` when its check just passed for this check.
        fn leak_queries(&self, unlocked: bool) -> Option<LeakQueries> {
            let state = self.state.borrow();
            let vault = state.vault.as_ref()?;
            let open = unlocked || vault.secrets_open() || state.master_checked;
            let mut queries = Vec::new();
            let mut closed = 0;
            for id in vault.item_ids() {
                let Ok(item) = vault.get_item(&id) else {
                    continue;
                };
                if item.kind != ItemKind::Login || !item.is_active() {
                    continue;
                }
                if item.is_locked() || (vault.guards(&item) && !open) {
                    closed += 1;
                } else if !item.password.is_empty() {
                    queries.push((id, BreachQuery::new(&item.password)));
                }
            }
            Some((vault.id_hex(), queries, closed))
        }

        /// The check itself, with the logins the item lock keeps closed (`unlocked`: its check
        /// passed just now) or without them. A lock opened only for it closes again once the
        /// passwords were read.
        pub(in crate::controller) fn run_leak_check(&self, unlocked: bool) {
            if self.app().get_health_checking() {
                return;
            }
            let found = self.leak_queries(unlocked);
            if std::mem::take(&mut self.state.borrow_mut().leak_relock)
                && let Some(vault) = self.state.borrow_mut().vault.as_mut()
            {
                vault.lock_secrets();
            }
            let Some((vault_id, queries, skipped)) = found else {
                return;
            };
            if queries.is_empty() {
                return if skipped > 0 {
                    self.notify(notice::LEAKS_SKIPPED_LOCKED, &skipped.to_string())
                } else {
                    self.notify(notice::LEAKS_NONE, "")
                };
            }
            let keys: Vec<(String, ItemId)> = queries
                .iter()
                .map(|(id, query)| (Watch::key(&id.to_hex(), query), *id))
                .collect();
            let indexed: Vec<(usize, BreachQuery)> = queries
                .into_iter()
                .enumerate()
                .map(|(i, (_, query))| (i, query))
                .collect();
            let lookup = self.state.borrow().leak_batch;
            let total = indexed.len();
            let app = self.app();
            app.set_health_checking(true);
            app.set_health_done(0);
            app.set_health_total(i32::try_from(total).unwrap_or(i32::MAX));
            // "Checking 20/200…": told after each few, on the UI thread (not in the tests,
            // which run it here).
            let window = (!self.state.borrow().inline).then(|| app.as_weak());
            self.run_quietly(
                move || {
                    let mut found = Vec::with_capacity(total);
                    for part in indexed.chunks(PROGRESS_EVERY) {
                        match lookup(part) {
                            Ok(counts) => found.extend(counts),
                            Err(detail) => {
                                return Checked {
                                    vault_id,
                                    keys,
                                    found: Err(detail),
                                    skipped,
                                };
                            }
                        }
                        let done = i32::try_from(found.len()).unwrap_or(i32::MAX);
                        if let Some(window) = &window {
                            let _ =
                                window.upgrade_in_event_loop(move |app| app.set_health_done(done));
                        }
                    }
                    Checked {
                        vault_id,
                        keys,
                        found: Ok(found),
                        skipped,
                    }
                },
                |c, checked| c.leaks_checked_now(checked),
            );
        }

        fn leaks_checked_now(&self, checked: Checked) {
            let app = self.app();
            app.set_health_checking(false);
            app.set_health_total(0);
            if let Err(detail) = &checked.found {
                return self.notify(notice::LEAK_CHECK_FAILED, detail);
            }
            let skipped = checked.skipped;
            let notices = app.get_notice_code();
            self.leaks_watched(checked);
            let leaked = self.state.borrow().leaked.len();
            if skipped > 0 {
                // Never an all-clear that leaves the locked logins out without saying so.
                if leaked == 0 {
                    self.notify(notice::LEAKS_SKIPPED_LOCKED, &skipped.to_string());
                } else {
                    self.notify(notice::LEAKS_FOUND_SOME_LOCKED, &leaked.to_string());
                }
            } else if app.get_notice_code() == notices || notices == notice::LEAKS_NEW {
                // Newly leaked ones were told already (`leaks_watched`).
                if leaked == 0 {
                    self.notify(notice::LEAKS_NONE, "");
                } else {
                    self.notify(notice::LEAKS_FOUND, &leaked.to_string());
                }
            }
            self.refresh_health();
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
}
