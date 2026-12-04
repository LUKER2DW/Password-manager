//! Settings → Password health: the desktop's check on the phone. Every login's password is
//! rated (zxcvbn), compared with the others and dated, off the UI thread; the logins that
//! need a look are listed, the worst first, with what is wrong in words (Words.health). A tap
//! opens the login. Its leak results come from the leak watch (watch.rs). A separate field
//! checks an unsaved password on demand.

use slint::{ModelRc, VecModel};
use vault_core::{
    ItemId,
    health::{self, BreachQuery},
};

use super::{Controller, field, icons, initial, tint};
use crate::{
    ui::{HealthRow, Page, PasswordCheckResult, PasswordLeak},
    view,
};

/// One year, in seconds: a password older than this is "old" (the core's rule).
const YEAR: i64 = 365 * 24 * 3600;

impl Controller {
    pub(super) fn password_check_edited(&self) {
        let result = {
            let mut state = self.state.borrow_mut();
            state.password_check_generation = state.password_check_generation.wrapping_add(1);
            let strength = health::strength(state.secrets[field::PASSWORD_TO_CHECK].as_str(), &[]);
            let (crack_unit, crack_amount) = view::crack_time(strength.bits);
            PasswordCheckResult {
                bits: strength.bits as i32,
                crack_unit,
                crack_amount,
                crack_comparison: view::crack_comparison(strength.bits),
                weakness: view::weakness_code(&strength),
                ..Default::default()
            }
        };
        self.app().set_password_check_result(result);
    }

    pub(super) fn clear_password_check(&self) {
        {
            let mut state = self.state.borrow_mut();
            state.secrets[field::PASSWORD_TO_CHECK].clear();
            state.carets[field::PASSWORD_TO_CHECK] = 0;
            state.showing[field::PASSWORD_TO_CHECK] = false;
        }
        self.publish_lengths();
        self.password_check_edited();
    }

    pub(super) fn reject_password_check_input(&self) {
        self.clear_password_check();
        self.app().set_password_check_result(PasswordCheckResult {
            leak: PasswordLeak::InvalidInput,
            ..Default::default()
        });
    }

    pub(super) fn check_one_password(&self) {
        let app = self.app();
        let mut row = app.get_password_check_result();
        if !app.get_password_check_active() || row.leak == PasswordLeak::Checking {
            return;
        }
        let (generation, query, lookup) = {
            let state = self.state.borrow();
            let password = state.secrets[field::PASSWORD_TO_CHECK].as_str();
            if password.is_empty() {
                return;
            }
            (
                state.password_check_generation,
                BreachQuery::new(password),
                state
                    .leak_batch
                    .unwrap_or(super::settings::leak_batch_default),
            )
        };
        row.leak = PasswordLeak::Checking;
        app.set_password_check_result(row);
        self.run_quietly(
            move || {
                let count = lookup(&[(0, query)])
                    .ok()
                    .and_then(|found| found.first().map(|(_, count)| *count));
                (generation, count)
            },
            Self::password_check_ready,
        );
    }

    fn password_check_ready(&self, (generation, count): (u64, Option<u64>)) {
        let app = self.app();
        if generation != self.state.borrow().password_check_generation
            || !app.get_password_check_active()
        {
            return;
        }
        let mut row = app.get_password_check_result();
        row.leak = match count {
            Some(0) => PasswordLeak::Absent,
            Some(_) => PasswordLeak::Found,
            None => PasswordLeak::Failed,
        };
        row.count = i32::try_from(count.unwrap_or(0)).unwrap_or(i32::MAX);
        app.set_password_check_result(row);
    }

    /// The health page opened (or the vault changed while it shows): checks every login.
    pub(super) fn refresh_health(&self) {
        let (input, session, key) = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            let now = view::now_unix();
            let key = (
                vault.revision(),
                vault.secrets_open(),
                now.div_euclid(86400),
            );
            if state.health_key == Some(key) {
                return;
            }
            let Ok(input) = health::collect(vault, now, view::now_month_year()) else {
                return;
            };
            state.health_key = Some(key);
            (input, state.session, key)
        };
        self.show_cached_leaks();
        self.show_health();
        self.run_quietly(
            move || (session, key, input.analyze()),
            |c, (session, key, report)| {
                {
                    let mut state = c.state.borrow_mut();
                    if state.session != session || state.health_key != Some(key) {
                        return;
                    }
                    state.health_report = Some(report);
                }
                c.show_health();
            },
        );
    }

    pub(super) fn show_health(&self) {
        let app = self.app();
        let now = view::now_unix();
        let (rows, counts) = {
            let state = self.state.borrow();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            let empty = health::HealthReport::default();
            app.set_health_ready(state.health_report.is_some());
            let report = state.health_report.as_ref().unwrap_or(&empty);
            let mut found: Vec<(u8, HealthRow, ItemId)> = Vec::new();
            let (mut weak, mut reused, mut old, mut leaked) = (0, 0, 0, 0);
            let mut logins: std::collections::BTreeMap<_, _> =
                report.logins.iter().map(|h| (h.id, Some(h))).collect();
            for &id in state.leak_counts.keys() {
                logins.entry(id).or_insert(None);
            }
            for (&id, &login) in &logins {
                let is_leaked = state.leak_counts.get(&id).is_some_and(|&n| n > 0);
                let is_weak = login.is_some_and(|h| h.strength.is_weak());
                let reused_by = login.map_or(0, |h| h.reused_by);
                let old_since = login.filter(|h| h.old).map(|h| h.set_at);
                weak += i32::from(is_weak);
                reused += i32::from(reused_by > 0);
                old += i32::from(old_since.is_some());
                leaked += i32::from(is_leaked);
                if !(is_leaked || is_weak || reused_by > 0 || old_since.is_some()) {
                    continue;
                }
                let Ok(item) = vault.get_item(&id) else {
                    continue;
                };
                let url = item.urls.first().cloned().unwrap_or_default();
                let (icon, has_icon) = self.picture(&url, &item.icon_url);
                let (glyph, glyph_color, glyph_bg) = icons::look_of(&item.icon_url);
                // The worst first: leaked, weak, reused, then old.
                let rank = if is_leaked {
                    0
                } else if is_weak {
                    1
                } else if reused_by > 0 {
                    2
                } else {
                    3
                };
                found.push((
                    rank,
                    HealthRow {
                        title: item.title.as_str().into(),
                        username: item.username.as_str().into(),
                        leaked: is_leaked,
                        weak: is_weak,
                        reused: i32::try_from(reused_by).unwrap_or(i32::MAX),
                        old_years: if let Some(at) = old_since {
                            i32::try_from(((now - at) / YEAR).max(1)).unwrap_or(1)
                        } else {
                            0
                        },
                        icon,
                        has_icon,
                        initial: initial(&item.title),
                        tint: tint(item.kind, if url.is_empty() { &item.title } else { &url }),
                        glyph,
                        glyph_color,
                        glyph_bg,
                    },
                    id,
                ));
            }
            found.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.title.to_lowercase().cmp(&b.1.title.to_lowercase()))
            });
            let rows: Vec<(HealthRow, ItemId)> =
                found.into_iter().map(|(_, row, id)| (row, id)).collect();
            (rows, (weak, reused, old, leaked, logins.len()))
        };
        let (weak, reused, old, leaked, logins) = counts;
        let problems = i32::try_from(rows.len()).unwrap_or(i32::MAX);
        app.set_health_logins(i32::try_from(logins).unwrap_or(i32::MAX));
        app.set_health_score(problems);
        app.set_health_problems(problems);
        app.set_health_weak(weak);
        app.set_health_reused(reused);
        app.set_health_old(old);
        app.set_health_leaked(leaked);
        self.state.borrow_mut().health_all = rows;
        self.show_health_rows();
    }

    /// The health page's list: every login that needs a look, or (a count tapped) only those
    /// with that problem: 0 leaked, 1 weak, 2 reused, 3 old.
    pub(super) fn show_health_rows(&self) {
        let app = self.app();
        let filter = app.get_health_filter();
        let (rows, ids): (Vec<HealthRow>, Vec<ItemId>) = {
            let state = self.state.borrow();
            state
                .health_all
                .iter()
                .filter(|(row, _)| match filter {
                    0 => row.leaked,
                    1 => row.weak,
                    2 => row.reused > 0,
                    3 => row.old_years > 0,
                    _ => true,
                })
                .map(|(row, id)| (row.clone(), *id))
                .unzip()
        };
        // A filter that matches nothing any more (all fixed) shows everything again.
        if rows.is_empty() && filter >= 0 && !self.state.borrow().health_all.is_empty() {
            app.set_health_filter(-1);
            return self.show_health_rows();
        }
        app.set_health_rows(ModelRc::new(VecModel::from(rows)));
        self.state.borrow_mut().health_ids = ids;
    }

    /// A login on the health page: its page opens, as from the list.
    pub(super) fn health_open(&self, index: i32) {
        let id = usize::try_from(index)
            .ok()
            .and_then(|index| self.state.borrow().health_ids.get(index).copied());
        let Some(id) = id else {
            return;
        };
        self.open_item_id(id);
    }

    /// Opens the item `id` on its page (from the list, the health page or the codes).
    pub(super) fn open_item_id(&self, id: ItemId) {
        self.clear_item_page();
        self.app().set_page(Page::None);
        {
            let mut state = self.state.borrow_mut();
            if std::mem::take(&mut state.detail_guard_only)
                && let Some(vault) = state.vault.as_mut()
            {
                vault.lock_secrets();
            }
            state.detail_visit = state.detail_visit.wrapping_add(1);
            state.detail_verified = None;
            state.selected = Some(id);
            state.show_password = false;
            state.show_card = false;
            state.show_card_code = false;
            state.show_note = false;
            state.each_use = None;
            state.shown_fields.clear();
            state.show_setup_key = false;
        }
        self.clear_fields(&[field::ITEM_CHECK]);
        self.set_error(super::error::NONE, "");
        self.show_item();
        self.app().set_page(Page::Item);
    }
}
