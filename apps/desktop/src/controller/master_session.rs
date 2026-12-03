//! The master password session (Settings → Security, `quick_unlock::session_ends`).
//!
//! For a few hours (12 by default, 1 to 24) after the master password opened the vault on this
//! computer, Windows Hello stands in for it: it opens the vault again, fills from the browser
//! while the vault is locked, and approves the item lock's and AI agents' requests. When the
//! session ends, every one of those paths asks for the master password again: an open vault
//! locks, the AI agent's connection ends, Windows Hello's unlock is refused, and nothing is
//! filled while locked.
//!
//! The session's end is kept in this app's memory only, taken from the date sealed with the
//! vault key when the vault opens. So after the app starts again, nothing is filled while
//! locked until the vault has been opened once in this run (U99, "never after a restart"):
//! what is filled from lives in this app's memory only (`locked_fill.rs`), and is dropped
//! when the session ends. Windows Hello's unlock waits for the master password after a
//! restart too (`quick_unlock::load`).
//!
//! Filling while locked is also limited to [`LOCKED_FILLS_PER_HOUR`] passwords or codes an
//! hour: past that, the vault is unlocked for more (a run of Windows Hello prompts approved
//! without looking can't empty what is kept).

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use vault_platform::quick_unlock;

use super::{Controller, notice};

/// Passwords or codes handed out while the vault is locked, at most, in an hour.
pub(super) const LOCKED_FILLS_PER_HOUR: usize = 10;

const HOUR: Duration = Duration::from_secs(60 * 60);

/// Unix seconds now.
fn now() -> u64 {
    u64::try_from(super::view::now_unix()).unwrap_or(0)
}

/// The session's state in the app's memory.
#[derive(Default)]
pub(super) struct MasterSession {
    /// When the session ends (Unix seconds); `None` until a vault opens in this run.
    until: Option<u64>,
    /// Bumped each time the session is armed again, so an older timer does nothing.
    epoch: u64,
    /// When each recent fill while locked was handed out.
    locked_fills: VecDeque<Instant>,
}

impl MasterSession {
    /// Tests: the app started again (the session lives in memory only).
    #[cfg(test)]
    pub(super) fn forget(&mut self) {
        self.until = None;
        self.locked_fills.clear();
    }
}

impl Controller {
    /// The vault just opened (any way): the session's end, from the date the master password
    /// last opened it here, and a timer for it.
    pub(super) fn arm_master_session(&self) {
        let until = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            quick_unlock::session_ends(&session.vault, state.settings.master_session_hours)
        };
        let epoch = {
            let mut state = self.state.borrow_mut();
            state.master.until = until;
            state.master.epoch = state.master.epoch.wrapping_add(1);
            state.master.epoch
        };
        self.master_session_timer(epoch);
    }

    /// Whether the master password session is open now.
    pub(super) fn master_session_open(&self) -> bool {
        self.state
            .borrow()
            .master
            .until
            .is_some_and(|until| now() < until)
    }

    /// How long the session has left, while it is open.
    pub(super) fn master_session_left(&self) -> Option<Duration> {
        let until = self.state.borrow().master.until?;
        let now = now();
        (now < until).then(|| Duration::from_secs(until - now))
    }

    /// Checks again at the end (at most every 10 minutes, so a changed clock is noticed).
    fn master_session_timer(&self, epoch: u64) {
        let left = {
            let state = self.state.borrow();
            match state.master.until {
                Some(until) => until.saturating_sub(now()),
                None => return,
            }
        };
        let weak = self.this.borrow().clone();
        let delay = Duration::from_secs(left.clamp(1, 600));
        slint::Timer::single_shot(delay, move || {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            if controller.state.borrow().master.epoch != epoch {
                return;
            }
            if controller.master_session_open() {
                controller.master_session_timer(epoch);
            } else {
                controller.master_session_ended();
            }
        });
    }

    /// The session ended: the AI agent's connection ends and an open vault locks. Windows
    /// Hello's unlock and filling while locked already refuse (the date is past).
    fn master_session_ended(&self) {
        self.ai_disconnect();
        self.drop_locked_fill();
        if self.state.borrow().vault_open {
            let hours = self.state.borrow().settings.master_session_hours;
            self.lock();
            self.notify_long(
                notice::MASTER_SESSION_ENDED,
                &quick_unlock::session_hours(hours).to_string(),
            );
        }
    }

    /// Settings → Security: the session's length changed. Taken at once, from the same date.
    pub(super) fn master_session_changed(&self) {
        if self.state.borrow().session.is_none() {
            // Shortened while locked: a session past its new end is over.
            return;
        }
        self.arm_master_session();
        if !self.master_session_open() {
            self.master_session_ended();
        }
    }

    /// Whether a password or code may be handed out while the vault is locked: within the
    /// session, and under the hourly limit.
    pub(crate) fn locked_fill_allowed(&self) -> bool {
        if !self.master_session_open() {
            return false;
        }
        let mut state = self.state.borrow_mut();
        let fills = &mut state.master.locked_fills;
        while fills.front().is_some_and(|at| at.elapsed() >= HOUR) {
            fills.pop_front();
        }
        fills.len() < LOCKED_FILLS_PER_HOUR
    }

    /// A password or code was handed out while the vault is locked.
    pub(crate) fn locked_fill_used(&self) {
        self.state
            .borrow_mut()
            .master
            .locked_fills
            .push_back(Instant::now());
    }

    /// Tests: the session ends now.
    #[cfg(test)]
    pub(crate) fn end_master_session_for_test(&self) {
        self.state.borrow_mut().master.until = Some(now());
        self.master_session_ended();
    }
}
