//! The rotation list (M11 U92, `vault_browser::agents` "Changing passwords"): the logins the
//! person lets the connected AI agent change, picked on Password health and allowed with the
//! master password for 1 to 8 hours.
//!
//! Within the list and its time, and only there:
//! - the agent's sign-ins on those logins need no question each time (the extension still
//!   fills only the login's own HTTPS origin, through a form that sends there);
//! - `change_password` makes a new password for one of them, **saves it in the login as its
//!   pending password (a hidden field) before anything is typed**, and hands the extension the
//!   current and the new password for the site's change form. Asked again, the same pending
//!   password is typed (a retry never makes a second one);
//! - `confirm_change` settles it as the agent saw it: `changed` makes the pending password the
//!   login's (the old one goes into its history), `failed` drops it (it stays in the generated
//!   passwords' history), `unsure` leaves both for the person.
//!
//! Never on the list: a login behind the item lock, a login without an HTTPS website. The list
//! belongs to the connection that was approved: it ends when the connection ends (Disconnect,
//! the master password session's end, closing the app), when its time is over, or on Stop
//! (Password health). The connection lasts as long as the list does. The agent learns of each
//! login only its id, its site and how far it got.

use std::{
    collections::HashMap,
    sync::mpsc,
    time::{Duration, Instant},
};

use vault_browser::{
    agents::{Answer, ChangeResult, Outcome, RotationEntry, RotationStatus, What},
    origin::{Origin, item_matches},
    resources, rules,
};
use vault_core::{CustomField, ItemData, ItemId, ItemKind, Vault, generator, health};
use vault_platform::security_log::{Event, kind};
use zeroize::Zeroizing;

use crate::ui::{Panel, StrengthEstimate};

use super::super::{Controller, JobResult, error, field, notice, view};
use super::Job;

/// The hidden field that keeps a password made for a change until the agent says how it went.
pub(in crate::controller) const PENDING_FIELD: &str = "Pending password";

/// How long the person can let an agent work through its list (the dialog's choice).
const HOURS: [u64; 4] = [1, 2, 4, 8];

/// The list being picked on Password health, and the list allowed.
#[derive(Default)]
pub(in crate::controller) struct Rotation {
    picking: Option<Vec<ItemId>>,
    scope: Option<Scope>,
    draft: Option<Draft>,
}

struct Draft {
    at: Instant,
    origin: Origin,
    tab: Option<u32>,
    item: Option<(ItemId, [u8; 32])>,
    connection: [u8; 8],
    reply: mpsc::Sender<Answer>,
}
struct Scope {
    /// The connection it was allowed for (its key's id).
    connection: [u8; 8],
    until: Instant,
    /// When the connection would have ended without the list.
    connection_until: Instant,
    logins: Vec<(ItemId, RotationStatus)>,
    /// Versions actually filled by the browser during this authorized list.
    filled: HashMap<ItemId, [u8; 32]>,
}

/// A login's pending password: made for a change, not settled yet.
pub(in crate::controller) fn pending_of(item: &ItemData) -> Option<&str> {
    item.custom_fields
        .iter()
        .find(|field| field.sensitive && field.name == PENDING_FIELD)
        .map(|field| field.value.as_str())
}

fn drop_pending(item: &mut ItemData) {
    item.custom_fields
        .retain(|field| !(field.sensitive && field.name == PENDING_FIELD));
}

/// Whether an agent may be let change this login's password: a login with an HTTPS website,
/// outside the item lock, not critical (U100).
fn rotatable(vault: &Vault, item: &ItemData) -> bool {
    item.kind == ItemKind::Login
        && item.is_active()
        && !item.template
        && !item.is_critical()
        && !item.is_locked()
        && !vault.guards(item)
        && item.urls.iter().any(|url| Origin::of_page(url).is_ok())
}

/// The login's site, as the list names it: the origin of its first HTTPS website.
fn site_of(item: &ItemData) -> Option<String> {
    item.urls
        .iter()
        .find_map(|url| Origin::of_page(url).ok())
        .map(|origin| origin.as_str().to_owned())
}

fn minutes_until(until: Instant) -> u32 {
    let left = until.saturating_duration_since(Instant::now());
    u32::try_from(left.as_secs().div_ceil(60)).unwrap_or(u32::MAX)
}

impl Controller {
    /// The connected agent's key id, while it is approved and its time not over.
    fn ai_live_connection(&self) -> Option<[u8; 8]> {
        let state = self.state.borrow();
        state
            .ai
            .connection
            .as_ref()
            .filter(|c| state.settings.ai_agents && c.approved && c.until > Instant::now())
            .map(|c| c.key.id())
    }

    /// Whether the list allowed for the connected agent holds `item`, now.
    pub(super) fn scope_covers(&self, item: &ItemId) -> bool {
        let Some(connection) = self.ai_live_connection() else {
            return false;
        };
        self.state
            .borrow()
            .ai
            .rotation
            .scope
            .as_ref()
            .is_some_and(|scope| {
                scope.connection == connection
                    && scope.until > Instant::now()
                    && scope.logins.iter().any(|(id, _)| id == item)
            })
    }

    fn set_rotation_status(&self, item: &ItemId, status: RotationStatus) {
        if let Some(scope) = self.state.borrow_mut().ai.rotation.scope.as_mut()
            && let Some(entry) = scope.logins.iter_mut().find(|(id, _)| id == item)
        {
            entry.1 = status;
        }
    }

    /// The job just queued is the list's (`scoped`); `fresh`: its pending password was made
    /// for it.
    fn mark_scoped_job(&self, fresh: bool) {
        if let Some(job) = self.state.borrow_mut().ai.job.as_mut() {
            job.scoped = true;
            job.fresh = fresh;
        }
    }

    // ---- Password health: picking the list ----

    /// A row of Password health: whether its login can go on the list (a leaked, weak or
    /// reused password, an agent connected), and whether it is picked.
    pub(in crate::controller) fn rotation_row(&self, id: &ItemId, group: i32) -> (bool, bool) {
        if !(0..=2).contains(&group) || self.ai_live_connection().is_none() {
            return (false, false);
        }
        let state = self.state.borrow();
        let Some(session) = state.session.as_ref() else {
            return (false, false);
        };
        let can = session
            .vault
            .get_item(id)
            .is_ok_and(|item| rotatable(&session.vault, &item));
        let picked = can
            && state
                .ai
                .rotation
                .picking
                .as_ref()
                .is_some_and(|picked| picked.contains(id));
        (can, picked)
    }

    /// "Let … change these": every login of the rows shown that can go on the list, picked.
    pub(in crate::controller) fn health_pick_start(&self) {
        if self.ai_live_connection().is_none() {
            return;
        }
        let ids = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            let mut ids: Vec<ItemId> = Vec::new();
            for (id, group) in state.health_ids.iter().zip(&state.health_groups) {
                if (0..=2).contains(group)
                    && !ids.contains(id)
                    && session
                        .vault
                        .get_item(id)
                        .is_ok_and(|item| rotatable(&session.vault, &item))
                {
                    ids.push(*id);
                }
            }
            ids
        };
        self.state.borrow_mut().ai.rotation.picking = Some(ids);
        self.show_health();
    }

    pub(in crate::controller) fn health_pick(&self, index: i32, on: bool) {
        let id = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().health_ids.get(i).copied());
        let Some(id) = id else {
            return;
        };
        {
            let mut state = self.state.borrow_mut();
            let Some(picked) = state.ai.rotation.picking.as_mut() else {
                return;
            };
            picked.retain(|picked| *picked != id);
            if on {
                picked.push(id);
            }
        }
        self.show_health();
    }

    pub(in crate::controller) fn health_pick_cancel(&self) {
        self.state.borrow_mut().ai.rotation.picking = None;
        self.show_health();
    }

    /// Continue: the question, with how long and the master password.
    pub(in crate::controller) fn health_pick_done(&self) {
        let picked = self
            .state
            .borrow()
            .ai
            .rotation
            .picking
            .as_ref()
            .map_or(0, Vec::len);
        if picked == 0 || self.ai_live_connection().is_none() {
            return;
        }
        self.clear_secret(field::AI_CONNECT);
        self.set_error(error::NONE, "");
        let app = self.app();
        app.set_ai_scope_count(i32::try_from(picked).unwrap_or(i32::MAX));
        app.set_ai_scope_confirm(true);
    }

    pub(in crate::controller) fn ai_scope_decided(&self, allow: bool) {
        let app = self.app();
        if !app.get_ai_scope_confirm() || app.get_busy() {
            return;
        }
        if !allow || self.ai_live_connection().is_none() {
            self.clear_secret(field::AI_CONNECT);
            self.set_error(error::NONE, "");
            app.set_ai_scope_confirm(false);
            return;
        }
        let typed = Zeroizing::new(
            self.state.borrow().secrets[field::AI_CONNECT]
                .as_str()
                .to_owned(),
        );
        if typed.is_empty() {
            self.set_error(error::WRONG_CURRENT, "");
            return;
        }
        let Some(session) = self.state.borrow_mut().session.take() else {
            return;
        };
        let path = self.state.borrow().path.clone();
        self.run_job(
            move || match super::super::verify_current(&path, &typed, &session) {
                Ok(()) => JobResult::AiScopeVerified { session },
                Err((code, detail)) => JobResult::Failed {
                    code,
                    detail,
                    session: Some(session),
                },
            },
        );
    }

    /// The master password was right: the list is allowed, and the connection lasts as long.
    pub(in crate::controller) fn ai_scope_verified(&self) {
        let app = self.app();
        if !app.get_ai_scope_confirm() {
            return;
        }
        self.clear_secret(field::AI_CONNECT);
        app.set_ai_scope_confirm(false);
        let Some(connection) = self.ai_live_connection() else {
            return;
        };
        let choice = usize::try_from(app.get_ai_scope_hours())
            .unwrap_or(1)
            .min(HOURS.len() - 1);
        let mut until = Instant::now() + Duration::from_secs(HOURS[choice] * 60 * 60);
        // Never past the master password session: its end disconnects the agent anyway.
        if let Some(left) = self.master_session_left() {
            until = until.min(Instant::now() + left);
        }
        let logins: Vec<(ItemId, RotationStatus)> = {
            let mut state = self.state.borrow_mut();
            let picked = state.ai.rotation.picking.take().unwrap_or_default();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            picked
                .into_iter()
                .filter_map(|id| {
                    let item = session.vault.get_item(&id).ok()?;
                    rotatable(&session.vault, &item).then(|| {
                        let status = if pending_of(&item).is_some() {
                            RotationStatus::Pending
                        } else {
                            RotationStatus::Todo
                        };
                        (id, status)
                    })
                })
                .collect()
        };
        if logins.is_empty() {
            self.show_health();
            return;
        }
        let count = logins.len();
        let (name, connection_end) = {
            let mut state = self.state.borrow_mut();
            let Some(c) = state.ai.connection.as_mut() else {
                return;
            };
            let connection_until = c.until;
            c.until = c.until.max(until);
            let shown = (c.name.clone(), c.until);
            state.ai.rotation.scope = Some(Scope {
                connection,
                until,
                connection_until,
                logins,
                filled: HashMap::new(),
            });
            shown
        };
        self.ai_expiry_timer(connection_end);
        self.rotation_timer(until);
        self.log_event(
            Event::new(kind::AI_ROTATION, super::super::view::now_unix())
                .title(&name)
                .detail(&count.to_string()),
        );
        self.update_ai_settings();
        self.show_health();
    }

    /// Ends the list when its time is over (checked at least every minute).
    fn rotation_timer(&self, until: Instant) {
        let weak = self.this.borrow().clone();
        let delay = until
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(60));
        slint::Timer::single_shot(delay, move || {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            let current = controller
                .state
                .borrow()
                .ai
                .rotation
                .scope
                .as_ref()
                .is_some_and(|scope| scope.until == until);
            if !current {
                return;
            }
            if Instant::now() >= until {
                controller.ai_scope_stop();
            } else {
                controller.show_rotation();
                controller.rotation_timer(until);
            }
        });
    }

    /// Stop (Password health), or the list's time is over: the agent asks again for each
    /// sign-in, and the connection ends when it would have without the list.
    pub(in crate::controller) fn ai_scope_stop(&self) {
        let Some(scope) = self.state.borrow_mut().ai.rotation.scope.take() else {
            return;
        };
        let rotating = self
            .state
            .borrow()
            .ai
            .rotation
            .draft
            .as_ref()
            .is_some_and(|draft| draft.item.is_some());
        if rotating {
            self.close_password_draft(Answer::NotInScope {});
        }
        let scoped_job = self
            .state
            .borrow()
            .ai
            .job
            .as_ref()
            .is_some_and(|job| job.scoped && !job.handed);
        if scoped_job {
            self.ai_drop_waiting(Answer::NotInScope {});
        }
        self.log_rotation_ended();
        let end = {
            let mut state = self.state.borrow_mut();
            state
                .ai
                .connection
                .as_mut()
                .filter(|c| c.key.id() == scope.connection)
                .map(|c| {
                    c.until = c.until.min(scope.connection_until);
                    c.until
                })
        };
        match end {
            Some(until) if until <= Instant::now() => self.ai_end(true),
            Some(until) => {
                self.ai_expiry_timer(until);
                self.update_ai_settings();
            }
            None => {}
        }
        self.show_rotation_page();
    }

    fn log_rotation_ended(&self) {
        let name = self
            .state
            .borrow()
            .ai
            .connection
            .as_ref()
            .map(|c| c.name.clone())
            .unwrap_or_default();
        self.log_event(
            Event::new(kind::AI_ROTATION, super::super::view::now_unix())
                .title(&name)
                .detail("ended"),
        );
    }

    /// The connection ended: so does its list, and any picking.
    pub(super) fn rotation_ended(&self) {
        self.close_password_draft(Answer::Disconnected {});
        let had = {
            let mut state = self.state.borrow_mut();
            state.ai.rotation.picking = None;
            state.ai.rotation.scope.take().is_some()
        };
        if had {
            self.log_rotation_ended();
        }
        if self.app().get_ai_scope_confirm() {
            self.clear_secret(field::AI_CONNECT);
            self.app().set_ai_scope_confirm(false);
        }
        self.show_rotation_page();
    }

    /// The vault locked: picking and the question close; the list stays (nothing is answered
    /// while locked).
    pub(super) fn rotation_on_lock(&self) {
        self.close_password_draft(Answer::Locked {});
        self.state.borrow_mut().ai.rotation.picking = None;
        if self.app().get_ai_scope_confirm() {
            self.clear_secret(field::AI_CONNECT);
            self.app().set_ai_scope_confirm(false);
        }
        self.show_rotation();
    }

    fn show_rotation_page(&self) {
        if self.app().get_panel() == Panel::Health {
            self.show_health();
        } else {
            self.show_rotation();
        }
    }

    /// Password health's picking and the list's progress.
    pub(in crate::controller) fn show_rotation(&self) {
        let (picking, picked, total, done, minutes) = {
            let state = self.state.borrow();
            let rotation = &state.ai.rotation;
            let (total, done, minutes) = rotation.scope.as_ref().map_or((0, 0, 0), |scope| {
                let done = scope
                    .logins
                    .iter()
                    .filter(|(_, status)| {
                        !matches!(status, RotationStatus::Todo | RotationStatus::Pending)
                    })
                    .count();
                (scope.logins.len(), done, minutes_until(scope.until))
            });
            (
                rotation.picking.is_some(),
                rotation.picking.as_ref().map_or(0, Vec::len),
                total,
                done,
                minutes,
            )
        };
        let app = self.app();
        app.set_health_picking(picking);
        app.set_health_picked(i32::try_from(picked).unwrap_or(i32::MAX));
        app.set_ai_scope_total(i32::try_from(total).unwrap_or(i32::MAX));
        app.set_ai_scope_done(i32::try_from(done).unwrap_or(i32::MAX));
        app.set_ai_scope_minutes(i32::try_from(minutes).unwrap_or(i32::MAX));
    }

    // ---- the agent's requests ----

    /// `rotation_list`: the list's logins by id and site, and how far each got.
    pub(super) fn ai_rotation_list(&self) -> Answer {
        let Some(connection) = self.ai_live_connection() else {
            return Answer::NotInScope {};
        };
        let state = self.state.borrow();
        let Some(scope) = state
            .ai
            .rotation
            .scope
            .as_ref()
            .filter(|scope| scope.connection == connection && scope.until > Instant::now())
        else {
            return Answer::NotInScope {};
        };
        let Some(session) = state.session.as_ref() else {
            return Answer::Locked {};
        };
        let logins = scope
            .logins
            .iter()
            .filter_map(|(id, status)| {
                let item = session.vault.get_item(id).ok()?;
                let site = site_of(&item)?;
                Some(RotationEntry {
                    id: id.to_hex(),
                    change_page: resources::change_password_url(&site).unwrap_or_default(),
                    site,
                    status: *status,
                })
            })
            .collect();
        Answer::Rotation {
            minutes_left: minutes_until(scope.until),
            logins,
        }
    }

    /// The login on the list a sign-in on `logins` (the site's) is for, when the list settles
    /// it: the one named, else the only one of the site on the list.
    pub(super) fn scoped_login(
        &self,
        logins: &[super::Login],
        named: Option<&str>,
    ) -> Option<usize> {
        let on_list: Vec<usize> = logins
            .iter()
            .enumerate()
            .filter(|(_, login)| !login.guarded && self.scope_covers(&login.id))
            .map(|(i, _)| i)
            .collect();
        match named.and_then(ItemId::from_hex) {
            Some(id) => on_list.into_iter().find(|&i| logins[i].id == id),
            None => match on_list.as_slice() {
                [only] => Some(*only),
                _ => None,
            },
        }
    }

    /// The scoped sign-in: queued for the extension without a question.
    pub(super) fn ai_queue_scoped(
        &self,
        origin: Origin,
        what: What,
        tab: Option<u32>,
        login: &super::Login,
        reply: mpsc::Sender<Answer>,
    ) {
        self.ai_queue_fill(
            origin,
            what,
            tab,
            Some((login.id, login.label())),
            reply,
            true,
            false,
        );
        self.mark_scoped_job(false);
    }

    /// `change_password`: the pending password (made and saved now, or the one saved before)
    /// typed with the current one into the site's change form.
    pub(super) fn ai_change_password(
        &self,
        id: &str,
        url: &str,
        tab: Option<u32>,
        reply: mpsc::Sender<Answer>,
    ) {
        let busy = {
            let state = self.state.borrow();
            state.ai.asking.is_some()
                || state.ai.job.is_some()
                || state.cli_pending.is_some()
                || state.ai.rotation.draft.is_some()
        };
        if busy {
            let _ = reply.send(Answer::Busy {});
            return;
        }
        let Some(item_id) = ItemId::from_hex(id).filter(|id| self.scope_covers(id)) else {
            let _ = reply.send(Answer::NotInScope {});
            return;
        };
        let Ok(origin) = Origin::of_page(url) else {
            let _ = reply.send(Answer::NotAWebsite {});
            return;
        };
        if rules::refused(&self.state.borrow().settings.site_rules, "fill", url) {
            let _ = reply.send(Answer::NeverFill {});
            return;
        }
        let item = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                let _ = reply.send(Answer::Locked {});
                return;
            };
            match session.vault.get_item(&item_id) {
                Ok(item) if rotatable(&session.vault, &item) => item,
                _ => {
                    let _ = reply.send(Answer::NotInScope {});
                    return;
                }
            }
        };
        if !item_matches(&item.urls, &origin) {
            let _ = reply.send(Answer::NoLogin {});
            return;
        }
        if pending_of(&item).is_none() {
            let stamp = self
                .state
                .borrow()
                .session
                .as_ref()
                .and_then(|session| session.vault.item_stamp(&item_id));
            let Some(stamp) = stamp else {
                let _ = reply.send(Answer::NotSaved {});
                return;
            };
            self.open_password_draft(
                origin,
                tab,
                Some((item_id, stamp, item.username.clone())),
                reply,
            );
            return;
        }
        self.queue_rotation(origin, tab, item_id, &item, reply, false);
    }

    pub(super) fn password_draft_open(&self) -> bool {
        self.state.borrow().ai.rotation.draft.is_some()
    }

    pub(super) fn open_password_draft(
        &self,
        origin: Origin,
        tab: Option<u32>,
        item: Option<(ItemId, [u8; 32], String)>,
        reply: mpsc::Sender<Answer>,
    ) {
        let Some(connection) = self.ai_live_connection() else {
            let _ = reply.send(Answer::Disconnected {});
            return;
        };
        if !self.state.borrow().settings.browser_extension
            || rules::refused(
                &self.state.borrow().settings.site_rules,
                "fill",
                origin.as_str(),
            )
        {
            let _ = reply.send(Answer::NeverFill {});
            return;
        }
        let app = self.app();
        let options = resources::generator_options(resources::password_rules_for(origin.as_str()));
        let prefs = self.current_generator_prefs();
        app.set_agent_password_mode(0);
        app.set_agent_password_length(i32::try_from(options.length).unwrap_or(24));
        app.set_agent_password_lowercase(options.lowercase);
        app.set_agent_password_uppercase(options.uppercase);
        app.set_agent_password_digits(options.digits);
        app.set_agent_password_symbols(options.symbols || !options.also_use.is_empty());
        app.set_agent_password_avoid_ambiguous(prefs.avoid_ambiguous);
        app.set_agent_password_words(i32::try_from(prefs.words).unwrap_or(6));
        app.set_agent_password_word_case(i32::from(prefs.word_case));
        app.set_agent_password_number(prefs.add_digit);
        app.set_agent_password_separator(prefs.separator.into());
        app.set_agent_password_site(origin.as_str().into());
        app.set_agent_password_login(item.as_ref().map_or("", |(_, _, username)| username).into());
        app.set_agent_password_change(item.is_some());
        let at = Instant::now();
        self.state.borrow_mut().ai.rotation.draft = Some(Draft {
            at,
            origin,
            tab,
            item: item.map(|(id, stamp, _)| (id, stamp)),
            connection,
            reply,
        });
        self.regenerate_agent_password();
        self.hide_pending_save_password();
        app.set_agent_password_open(true);
        if self.state.borrow().runner != super::super::Runner::Inline {
            self.show_from_tray();
            self.bring_to_front();
        }
        let weak = self.weak();
        slint::Timer::single_shot(vault_browser::agents::ANSWER_TIME, move || {
            if let Some(controller) = weak.upgrade()
                && controller
                    .state
                    .borrow()
                    .ai
                    .rotation
                    .draft
                    .as_ref()
                    .is_some_and(|draft| draft.at == at)
            {
                controller.close_password_draft(Answer::Denied {});
            }
        });
    }

    pub(in crate::controller) fn regenerate_agent_password(&self) {
        if !self.password_draft_open() {
            return;
        }
        let app = self.app();
        let (password, bits) = if app.get_agent_password_mode() == 1 {
            let options = self.passphrase_options(
                usize::try_from(app.get_agent_password_words().clamp(3, 20)).unwrap_or(6),
                app.get_agent_password_separator().chars().take(3).collect(),
                app.get_agent_password_word_case(),
                app.get_agent_password_number(),
            );
            (
                generator::generate_passphrase(&options),
                options.entropy_bits(),
            )
        } else {
            let site = app.get_agent_password_site();
            let mut options = resources::generator_options(resources::password_rules_for(&site));
            options.length =
                usize::try_from(app.get_agent_password_length().clamp(4, 128)).unwrap_or(24);
            options.lowercase = app.get_agent_password_lowercase();
            options.uppercase = app.get_agent_password_uppercase();
            options.digits = app.get_agent_password_digits();
            options.avoid_ambiguous = app.get_agent_password_avoid_ambiguous();
            if !app.get_agent_password_symbols() {
                options.also_use.clear();
            }
            options.symbols = app.get_agent_password_symbols() && options.also_use.is_empty();
            (
                generator::generate_password(&options),
                options.entropy_bits(),
            )
        };
        match password {
            Ok(password) => {
                self.insert_secret_text(field::AGENT_PASSWORD as i32, &password, true);
                self.update_agent_password_strength(Some(bits));
            }
            Err(_) => {
                self.clear_secret(field::AGENT_PASSWORD);
                self.set_error(error::AGENT_PASSWORD, "");
            }
        }
    }

    pub(in crate::controller) fn update_agent_password_strength(&self, generated: Option<f64>) {
        let app = self.app();
        let state = self.state.borrow();
        let password = state.secrets[field::AGENT_PASSWORD].as_str();
        if password.is_empty() {
            app.set_agent_password_strength(StrengthEstimate::default());
            return;
        }
        let (bits, weakness) = generated.map_or_else(
            || {
                let site = app.get_agent_password_site();
                let username = app.get_agent_password_login();
                let strength = health::strength(password, &[site.as_str(), username.as_str()]);
                (strength.bits.max(1.0), view::weakness_code(&strength))
            },
            |bits| (bits, 0),
        );
        let (crack_unit, crack_amount) = view::crack_time(bits);
        app.set_agent_password_strength(StrengthEstimate {
            bits: bits as i32,
            crack_unit,
            crack_amount,
            weakness,
        });
    }

    fn take_password_draft(&self) -> Option<Draft> {
        let draft = self.state.borrow_mut().ai.rotation.draft.take();
        self.clear_secret(field::AGENT_PASSWORD);
        let app = self.app();
        app.set_agent_password_open(false);
        app.set_agent_password_site(Default::default());
        app.set_agent_password_login(Default::default());
        draft
    }

    fn close_password_draft(&self, answer: Answer) {
        if let Some(draft) = self.take_password_draft() {
            let _ = draft.reply.send(answer);
        }
    }

    pub(in crate::controller) fn decide_agent_password(&self, allow: bool) {
        if !allow {
            self.close_password_draft(Answer::Denied {});
            return;
        }
        let password = Zeroizing::new(
            self.state.borrow().secrets[field::AGENT_PASSWORD]
                .as_str()
                .to_owned(),
        );
        if password.is_empty()
            || password.len() > 1024
            || vault_browser::kit::holds_kit_key(&password)
        {
            self.set_error(error::AGENT_PASSWORD, "");
            return;
        }
        let Some(draft) = self.take_password_draft() else {
            return;
        };
        if self.ai_live_connection() != Some(draft.connection) {
            let _ = draft.reply.send(Answer::Disconnected {});
            return;
        }
        let Some((item_id, stamp)) = draft.item else {
            if !self.record_generated(&password, draft.origin.as_str()) {
                let _ = draft.reply.send(Answer::NotSaved {});
                return;
            }
            self.ai_queue_fill(
                draft.origin,
                What::Generate,
                draft.tab,
                None,
                draft.reply,
                true,
                false,
            );
            if let Some(job) = self.state.borrow_mut().ai.job.as_mut() {
                job.generated = Some(password);
            }
            return;
        };
        if !self.scope_covers(&item_id) {
            let _ = draft.reply.send(Answer::NotInScope {});
            return;
        }
        let item = self.state.borrow().session.as_ref().and_then(|session| {
            let vault = &session.vault;
            let item = vault.get_item(&item_id).ok()?;
            (vault.item_stamp(&item_id) == Some(stamp)
                && rotatable(vault, &item)
                && item_matches(&item.urls, &draft.origin))
            .then_some(item)
        });
        let Some(item) = item else {
            let _ = draft.reply.send(Answer::NotSaved {});
            return;
        };
        if !self.write_item(&item_id, &item, |changed| {
            changed.custom_fields.push(CustomField {
                name: PENDING_FIELD.to_owned(),
                value: password.as_str().to_owned(),
                sensitive: true,
            });
        }) {
            let _ = draft.reply.send(Answer::NotSaved {});
            return;
        }
        self.record_generated(&password, draft.origin.as_str());
        self.queue_rotation(draft.origin, draft.tab, item_id, &item, draft.reply, true);
    }

    fn queue_rotation(
        &self,
        origin: Origin,
        tab: Option<u32>,
        item_id: ItemId,
        item: &ItemData,
        reply: mpsc::Sender<Answer>,
        fresh: bool,
    ) {
        let stamp = self
            .state
            .borrow()
            .session
            .as_ref()
            .and_then(|session| session.vault.item_stamp(&item_id));
        let Some(stamp) = stamp else {
            let _ = reply.send(Answer::NotSaved {});
            return;
        };
        self.set_rotation_status(&item_id, RotationStatus::Pending);
        let label = if item.username.is_empty() {
            item.title.clone()
        } else {
            format!("{} · {}", item.title, item.username)
        };
        self.ai_queue_fill(
            origin,
            What::Change,
            tab,
            Some((item_id, label)),
            reply,
            true,
            false,
        );
        self.mark_scoped_job(fresh);
        if let Some(job) = self.state.borrow_mut().ai.job.as_mut() {
            job.change_stamp = Some(stamp);
        }
        self.show_rotation();
        self.refresh_pending_saves();
    }

    /// The extension finished a change (`agent_done`): a password that didn't fit the site's
    /// field was never typed, so one made for this try is dropped again.
    pub(super) fn rotation_change_done(&self, job: &Job, outcome: Outcome) {
        let (Some((item_id, _)), Some(stamp)) = (job.login.as_ref(), job.change_stamp) else {
            return;
        };
        if !job.handed || !self.scope_covers(item_id) {
            return;
        }
        let current = self
            .state
            .borrow()
            .session
            .as_ref()
            .and_then(|session| session.vault.item_stamp(item_id));
        if current != Some(stamp) {
            return;
        }
        match outcome {
            Outcome::PasswordRules if job.fresh => {
                let item = self
                    .state
                    .borrow()
                    .session
                    .as_ref()
                    .and_then(|session| session.vault.get_item(item_id).ok());
                if let Some(item) = item
                    && pending_of(&item).is_some()
                    && self.write_item(item_id, &item, drop_pending)
                {
                    self.set_rotation_status(item_id, RotationStatus::Todo);
                }
            }
            Outcome::Submitted | Outcome::Filled => {
                if let Some(scope) = self.state.borrow_mut().ai.rotation.scope.as_mut() {
                    scope.filled.insert(*item_id, stamp);
                }
                self.ai_log_request(kind::AI_CHANGE, &job.origin, "sent");
            }
            _ => {}
        }
        self.show_rotation();
        self.refresh_pending_saves();
    }

    /// `confirm_change`: the change settled as the agent saw it on the site.
    pub(super) fn ai_confirm_change(&self, id: &str, result: ChangeResult) -> Answer {
        let Some(item_id) = ItemId::from_hex(id).filter(|id| self.scope_covers(id)) else {
            return Answer::NotInScope {};
        };
        // A change the extension is still typing is settled once it is done.
        let typing = self.state.borrow().ai.job.as_ref().is_some_and(|job| {
            job.login
                .as_ref()
                .is_some_and(|(login, _)| *login == item_id)
        });
        if typing {
            return Answer::Busy {};
        }
        let item = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return Answer::Locked {};
            };
            match session.vault.get_item(&item_id) {
                Ok(item) if rotatable(&session.vault, &item) => item,
                _ => return Answer::NotInScope {},
            }
        };
        let current = self
            .state
            .borrow()
            .ai
            .rotation
            .scope
            .as_ref()
            .and_then(|scope| scope.logins.iter().find(|(id, _)| *id == item_id))
            .map_or(RotationStatus::Todo, |(_, status)| *status);
        let pending = pending_of(&item).map(|password| Zeroizing::new(password.to_owned()));
        if pending.is_some() && matches!(result, ChangeResult::Changed | ChangeResult::Failed) {
            let state = self.state.borrow();
            let version = state
                .session
                .as_ref()
                .and_then(|session| session.vault.item_stamp(&item_id));
            let filled = state
                .ai
                .rotation
                .scope
                .as_ref()
                .and_then(|scope| scope.filled.get(&item_id))
                .copied();
            if filled.is_none() || filled != version {
                return Answer::ChangeUnverified {};
            }
        }
        let status = match (result, pending) {
            (ChangeResult::Changed, Some(pending)) => {
                // The old password goes into the login's history (`Vault::update_item`).
                if !self.write_item(&item_id, &item, |changed| {
                    changed.password = pending.as_str().to_owned();
                    drop_pending(changed);
                }) {
                    return Answer::NotSaved {};
                }
                RotationStatus::Changed
            }
            (ChangeResult::Failed, Some(_)) => {
                if !self.write_item(&item_id, &item, drop_pending) {
                    return Answer::NotSaved {};
                }
                RotationStatus::Failed
            }
            // Nothing pending: already settled (the vault keeps what it has).
            (ChangeResult::Changed | ChangeResult::Failed, None) => {
                return Answer::ChangeNoted { status: current };
            }
            (ChangeResult::Unsure, _) => RotationStatus::Unsure,
        };
        self.set_rotation_status(&item_id, status);
        if matches!(status, RotationStatus::Changed | RotationStatus::Failed)
            && let Some(scope) = self.state.borrow_mut().ai.rotation.scope.as_mut()
        {
            scope.filled.remove(&item_id);
        }
        if let Some(origin) = site_of(&item).and_then(|site| Origin::of_page(&site).ok()) {
            let detail = match status {
                RotationStatus::Changed => "changed",
                RotationStatus::Failed => "failed",
                _ => "unsure",
            };
            self.ai_log_request(kind::AI_CHANGE, &origin, detail);
        }
        self.show_rotation();
        self.refresh_pending_saves();
        Answer::ChangeNoted { status }
    }

    /// The item page: the person settles a pending password ("Use the new password" or "Keep
    /// the current one"). Used, it becomes the login's (the old one into its history); kept
    /// out, it is dropped (it stays in the generated passwords' history). Through
    /// `selected_item`: nothing while the item lock waits.
    pub(in crate::controller) fn settle_pending(&self, use_new: bool) {
        let Some((id, item)) = self.selected_item() else {
            return;
        };
        let Some(pending) = pending_of(&item).map(|password| Zeroizing::new(password.to_owned()))
        else {
            return;
        };
        let written = if use_new {
            self.write_item(&id, &item, |changed| {
                changed.password = pending.as_str().to_owned();
                drop_pending(changed);
            })
        } else {
            self.write_item(&id, &item, drop_pending)
        };
        if written {
            self.set_rotation_status(
                &id,
                if use_new {
                    RotationStatus::Changed
                } else {
                    RotationStatus::Failed
                },
            );
            self.show_rotation();
            self.refresh_pending_saves();
            self.notify(notice::SAVED, "");
        }
    }

    /// `item` (as read just now) changed by `change` and saved; undone in memory when the
    /// file can't be written, so nothing is typed that the vault file doesn't hold.
    fn write_item(&self, id: &ItemId, item: &ItemData, change: impl FnOnce(&mut ItemData)) -> bool {
        let unsaved = self.state.borrow().unsaved;
        if self.changed_outside() || (unsaved && !self.save_vault()) {
            return false;
        }
        let mut changed = item.clone();
        change(&mut changed);
        changed.touch();
        let before = {
            let mut state = self.state.borrow_mut();
            let Some(session) = state.session.as_mut() else {
                return false;
            };
            let before = session.vault.snapshot();
            if session.vault.update_item(id, &changed).is_err() {
                return false;
            }
            state.summaries_stale = true;
            before
        };
        if !self.save_vault() {
            let mut state = self.state.borrow_mut();
            if let Some(session) = state.session.as_mut() {
                session.vault.roll_back(before);
                state.unsaved = false;
            }
            return false;
        }
        self.refresh_list();
        if self.state.borrow().selected == Some(*id) {
            self.show_detail();
        }
        true
    }
}
