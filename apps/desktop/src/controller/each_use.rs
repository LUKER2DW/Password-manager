//! Every use asks (Settings → Security → Item lock → "One right answer lasts"): how long one
//! right answer to the item lock keeps the locked items open on this computer. One use (the
//! default for new vaults), a minute, or five minutes (what every vault had before).
//!
//! With one use, a right answer (Windows Hello, the PIN, the item password or the master
//! password) opens the locked items for that one use and closes them again right after it:
//! a copy of a password, code, hidden field, card number or recovery code closes them once
//! copied; a password or field shown closes them when it is hidden again (its eye, its
//! countdown, another page); an auto-type closes them once typed. Nothing used within
//! [`ONE_USE_OPEN_FOR`] closes them too. So an unlocked vault on a computer left alone gives
//! nothing away: each secret asks again. The browser extension asks for every use on its own
//! side (`browser_always_asks`), and with one use an item opened in the app is not open for
//! the browser.
//!
//! Wrong answers wait (`vault_core::attempts::item_wait_after`): counted in the device state
//! so that neither locking the vault nor a restart clears them, the wait counted down in the
//! lock box (`ItemLock.wait`). `ItemGuard::MAX_ATTEMPTS` wrong answers in a row still lock the
//! whole vault. Each right answer and each wrong one is written in the security log.

use std::time::{Duration, Instant};

use slint::{ComponentHandle, TimerMode};
use vault_platform::device::{
    DeviceState, ITEM_LOCK_EACH_USE, ITEM_LOCK_OPEN_CHOICES, item_lock_attempts,
};
use vault_platform::security_log::{Event, item_lock, kind};

use super::Controller;
use crate::ui::ItemLock;
use crate::view;

/// With one use, how long the opened items wait for that use before closing on their own.
pub(super) const ONE_USE_OPEN_FOR: Duration = Duration::from_secs(30);

/// Settings' choice (0 one use, 1 a minute, 2 five minutes) as seconds, and back.
pub(super) fn seconds_of(choice: i32) -> u32 {
    usize::try_from(choice)
        .ok()
        .and_then(|i| ITEM_LOCK_OPEN_CHOICES.get(i).copied())
        .unwrap_or(ITEM_LOCK_EACH_USE)
}

pub(super) fn choice_of(seconds: u32) -> i32 {
    ITEM_LOCK_OPEN_CHOICES
        .iter()
        .position(|&s| s == seconds)
        .and_then(|i| i32::try_from(i).ok())
        .unwrap_or(0)
}

impl Controller {
    /// Whether one right answer is good for one use only, for the open vault.
    pub(super) fn one_use(&self) -> bool {
        self.state.borrow().item_lock_open_for == ITEM_LOCK_EACH_USE
    }

    /// How long one right answer keeps the locked items open (the relock timer).
    pub(super) fn open_period(&self) -> Duration {
        match self.state.borrow().item_lock_open_for {
            ITEM_LOCK_EACH_USE => ONE_USE_OPEN_FOR,
            seconds => Duration::from_secs(u64::from(seconds)),
        }
    }

    /// The vault `vault_id` opened: how long its answers last here, and any wait still due.
    pub(super) fn load_each_use(&self, vault_id: &str) {
        let seconds = DeviceState::load_or_set_aside()
            .0
            .item_lock_open_for(vault_id);
        self.state.borrow_mut().item_lock_open_for = seconds;
        self.app()
            .global::<ItemLock>()
            .set_open_for(choice_of(seconds));
        self.item_lock_wait();
    }

    /// A vault made here starts with one use.
    pub(super) fn each_use_for_new_vault(&self, vault_id: &str) {
        if let Ok(mut device) = DeviceState::load() {
            device.set_item_lock_open_for(vault_id, ITEM_LOCK_EACH_USE);
            let _ = device.save();
        }
    }

    /// Settings: how long one right answer lasts (0 one use, 1 a minute, 2 five minutes).
    /// Shortening it closes what is open now.
    pub(super) fn set_each_use(&self, choice: i32) {
        let seconds = seconds_of(choice);
        let Some(id) = self.log_vault_id() else {
            return;
        };
        if let Ok(mut device) = DeviceState::load() {
            device.set_item_lock_open_for(&id, seconds);
            let _ = device.save();
        }
        let before = std::mem::replace(&mut self.state.borrow_mut().item_lock_open_for, seconds);
        self.app()
            .global::<ItemLock>()
            .set_open_for(choice_of(seconds));
        let shorter = match (before, seconds) {
            (_, ITEM_LOCK_EACH_USE) => before != ITEM_LOCK_EACH_USE,
            (ITEM_LOCK_EACH_USE, _) => false,
            (before, now) => now < before,
        };
        if shorter && self.state.borrow().secrets_open {
            self.lock_secrets();
        }
    }

    /// A secret of a locked item was used (copied, typed): with one use, the lock closes again.
    pub(super) fn spend_use(&self, guarded: bool) {
        if guarded && self.one_use() && self.state.borrow().secrets_open {
            self.lock_secrets();
        }
    }

    /// A secret of a locked item is shown: with one use, the lock closes when it is hidden.
    pub(super) fn spend_when_hidden(&self, guarded: bool) {
        if guarded && self.one_use() && self.state.borrow().secrets_open {
            self.state.borrow_mut().spend_on_conceal = true;
        }
    }

    /// Whether the selected item is behind the item lock (open or not).
    pub(super) fn selected_guarded(&self) -> bool {
        let Some((_, item)) = self.selected_item_raw() else {
            return false;
        };
        let state = self.state.borrow();
        state
            .session
            .as_ref()
            .is_some_and(|s| s.vault.guards(&item))
    }

    /// Seconds before the next answer to the item lock may be tried (0: now); the lock box
    /// counts down while there is a wait.
    pub(super) fn item_lock_wait(&self) -> i64 {
        let left = self
            .log_vault_id()
            .map_or(0, |id| item_lock_attempts::wait(&id, self.clock()));
        self.show_item_lock_wait(left);
        left
    }

    /// A wrong answer: counted on this computer, logged, and the wait it starts shown.
    pub(super) fn item_lock_failed(&self, how: &str, locked_out: bool) {
        let Some(id) = self.log_vault_id() else {
            return;
        };
        let clock = self.clock();
        let attempts = item_lock_attempts::failed(&id, clock);
        self.log_event(
            Event::new(kind::ITEM_LOCK_FAILED, view::now_unix()).detail(if locked_out {
                item_lock::LOCKED
            } else {
                how
            }),
        );
        self.show_item_lock_wait(attempts.item_wait_left(clock.now, clock.uptime));
    }

    /// A right answer: the wrong ones before it are forgotten, and it is logged with the item
    /// on screen.
    pub(super) fn item_lock_opened(&self, how: &str) {
        let Some(id) = self.log_vault_id() else {
            return;
        };
        item_lock_attempts::succeeded(&id);
        self.show_item_lock_wait(0);
        let title = self
            .selected_item_raw()
            .map(|(_, item)| item.title.clone())
            .unwrap_or_default();
        self.log_event(
            Event::new(kind::ITEM_LOCK_OPENED, view::now_unix())
                .title(&title)
                .detail(how),
        );
    }

    fn show_item_lock_wait(&self, left: i64) {
        let app = self.app();
        let lock = app.global::<ItemLock>();
        lock.set_wait(i32::try_from(left.max(0)).unwrap_or(i32::MAX));
        if left <= 0 {
            self.timers.item_lock_wait.stop();
            return;
        }
        let until = Instant::now() + Duration::from_secs(left.unsigned_abs());
        let weak = self.app.clone();
        self.timers
            .item_lock_wait
            .start(TimerMode::Repeated, Duration::from_secs(1), move || {
                if let Some(app) = weak.upgrade() {
                    let left = until
                        .saturating_duration_since(Instant::now())
                        .as_secs_f64();
                    app.global::<ItemLock>().set_wait(left.ceil() as i32);
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_round_trip() {
        for choice in 0..3 {
            assert_eq!(choice_of(seconds_of(choice)), choice);
        }
        assert_eq!(seconds_of(9), ITEM_LOCK_EACH_USE);
        assert_eq!(seconds_of(2), vault_platform::device::ITEM_LOCK_OPEN_BEFORE);
        assert_eq!(choice_of(17), 0);
    }
}
