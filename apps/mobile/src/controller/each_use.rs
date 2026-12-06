//! Settings → Security → "Ask for the fingerprint or screen lock every time" (on by default):
//! each use of a secret asks the phone's own check first, in that very action. "One right
//! answer lasts" (one use by default, a minute or five, as the desktop's item lock) says how
//! long a passed check stands for the uses after it, in the same session; with one use nothing
//! is remembered between two uses. A use is showing or copying a password (a card's PIN, an SSH
//! private key), showing or copying a one-time code (shown only until that code runs out),
//! showing or copying a card's number or its security code (each with its own eye), showing a
//! secure note, viewing or
//! saving an attached file, opening an item in the editor (which shows every field), showing
//! a hidden field in the editor (its eye, or "Hidden" turned off), and showing or copying the
//! generator's history.
//!
//! The check is Android's prompt (a strong biometric or the screen lock, `System::check_person`).
//! A phone with no screen lock can't ask it: the item lock's PIN or password is asked instead,
//! in a sheet, for that use only; with no item lock either, nothing shows until a screen lock is
//! set or the setting is turned off. A computer's window and the web preview have no such check
//! at all (`checks_person` is `None`): nothing is asked there.
//!
//! An SSH key's private key asks every time, with the setting off too: the phone's check, else
//! the item lock's PIN or password (`always_asks`). It is what signs in to servers.
//!
//! The item lock works as it did: its check ("Show the secrets") opens the item's secrets for
//! the visit. With this setting it also shows them (the password, the card's number), so that
//! one action never asks twice: every later use asks the phone again.

use std::time::Duration;

use slint::{ComponentHandle, Model};
use vault_core::{GuardCheck, ItemId, ItemKind, Vault, totp::Totp};

use super::{
    Controller, Instant, error, field, fingerprint, grouped, notice, settings::BioPending, sheet,
};
use crate::{bio, prefs::CHECK_LASTS, system::PromptWords, ui::Words, view};
use zeroize::Zeroizing;

/// Settings' choice for "One right answer lasts" (0 one use, 1 a minute, 2 five minutes).
pub(super) fn check_lasts_choice(seconds: u32) -> i32 {
    CHECK_LASTS
        .iter()
        .position(|&s| s == seconds)
        .and_then(|i| i32::try_from(i).ok())
        .unwrap_or(0)
}

/// One use of a secret that asks first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    /// The item page's eye on the password (a card's PIN, an SSH private key).
    ShowPassword,
    /// The card's number, and its security code (each its own eye).
    ShowCard,
    ShowCardCode,
    /// A secure note's text.
    ShowNote,
    /// The open item's one-time code, and one on the Codes page: shown until that code runs
    /// out (the next time step, or a counter-based code's next one).
    ShowCode,
    /// The item page's copy buttons (`copy`'s `what`: 1 password, 2 code, 5 card number,
    /// 6 security code).
    Copy(i32),
    /// One code on the Codes page. A guarded use goes through the item's own check.
    CodeOf {
        id: ItemId,
        copy: bool,
        locked: bool,
    },
    /// The item opened in the editor, every field of it on screen.
    Edit,
    /// An attached file: View, and Save (handed to the shell's "save as").
    PreviewFile(i32),
    SaveFile(i32),
    /// The generator's history unmasked, and one of its passwords copied (by its
    /// fingerprint: the list may change while the check is asked).
    ShowGenerated,
    CopyGenerated([u8; 32]),
    /// A hidden detail on the item page (its place among the item's fields): shown, copied.
    ShowField(i32),
    CopyField(i32),
    /// A code's setup key on its page.
    ShowSetupKey,
    EditSetupKey,
    ReplaceSetupKey(ItemId),
    /// Open the current identity or bank account.
    OpenSensitive,
    /// The editor's eye on an SSH key's private key.
    EditPrivateKey,
    /// The editor's eye on a hidden field (its place among the edited fields), and a hidden
    /// extra field shown in clear from now on ("Hidden" turned off, once confirmed).
    ShowEditField(i32),
    UnhideField(i32),
    /// "Show the secrets" on the page of an item that waits for the item lock.
    OpenItem,
    /// Password health's "Check" with logins behind the item lock: the lock's check first,
    /// so their passwords are asked about too.
    CheckLeaks,
}

impl Use {
    /// Whether it is about the item open on the item page (its answer is used only while that
    /// item is still the one open).
    fn on_item_page(self) -> bool {
        !matches!(
            self,
            Self::CodeOf { .. }
                | Self::ShowGenerated
                | Self::CopyGenerated(_)
                | Self::ShowEditField(_)
                | Self::UnhideField(_)
                | Self::EditSetupKey
                | Self::ReplaceSetupKey(_)
                | Self::CheckLeaks
        )
    }

    fn fresh(self) -> bool {
        matches!(
            self,
            Self::OpenSensitive
                | Self::ShowSetupKey
                | Self::EditSetupKey
                | Self::ReplaceSetupKey(_)
        )
    }

    fn is_locked_code(self) -> bool {
        matches!(self, Self::CodeOf { locked: true, .. })
    }

    /// What the check's title says it is for (app.slint `Words.use-title`).
    fn words(self) -> i32 {
        match self {
            Self::ShowPassword => 1,
            Self::Copy(1) => 2,
            Self::Copy(2) | Self::CodeOf { copy: true, .. } => 3,
            Self::ShowCard => 4,
            Self::ShowCardCode => 18,
            Self::Copy(5) => 5,
            Self::Copy(6) => 6,
            Self::ShowNote => 7,
            Self::Edit => 8,
            Self::PreviewFile(_) => 9,
            Self::SaveFile(_) => 10,
            Self::ShowGenerated => 11,
            Self::CopyGenerated(_) => 12,
            Self::ShowCode | Self::CodeOf { copy: false, .. } => 13,
            Self::ShowField(_) => 14,
            Self::CopyField(_) => 15,
            Self::ShowSetupKey | Self::EditSetupKey => 16,
            Self::OpenSensitive | Self::OpenItem => 19,
            Self::CheckLeaks => 21,
            Self::ReplaceSetupKey(_) => 20,
            Self::EditPrivateKey => 17,
            Self::ShowEditField(_) => 250,
            Self::UnhideField(_) => 251,
            Self::Copy(_) => 0,
        }
    }
}

/// What one use asks first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ask {
    /// Nothing: the setting is off, or nothing here can check (a computer's window, the web
    /// preview).
    Nothing,
    /// The phone's own check.
    Phone,
    /// No screen lock: the item lock's PIN (2) or password (3), typed in the sheet.
    ItemLock(i32),
    /// No screen lock, and no item lock with a PIN or password: nothing shows.
    Refused,
}

/// What Settings says about the setting (app.slint `ask-each-use-state`).
mod state {
    /// The phone asks its own check.
    pub const PHONE: i32 = 0;
    /// No screen lock: the item PIN is asked instead.
    pub const ITEM_PIN: i32 = 1;
    /// No screen lock: the item password is asked instead.
    pub const ITEM_PASSWORD: i32 = 2;
    /// No screen lock and no item lock to ask: secrets wait.
    pub const NOTHING_ASKS: i32 = 3;
    /// Nothing on this device can ask (a computer's window, the web preview).
    pub const NOT_HERE: i32 = 4;
}

/// An item's one-time code as the screens show it now.
pub(super) struct CodeNow {
    /// Its digits, grouped, or as many dots while it waits for its eye.
    pub(super) text: String,
    /// Seconds it has left (0 for a counter-based code, which stays until the next one).
    pub(super) left: u64,
    pub(super) period: u64,
    pub(super) hidden: bool,
}

/// Public clock details learned while the setup key is available.
#[derive(Clone, Copy)]
pub(super) struct CodeClock {
    pub(super) period: u64,
    pub(super) counter: bool,
    digits: usize,
}

impl CodeClock {
    pub(super) fn of(totp: &Totp) -> Self {
        Self {
            period: totp.period().max(1),
            counter: totp.is_counter_based(),
            digits: usize::try_from(totp.digits()).unwrap_or(6),
        }
    }

    pub(super) fn from_period(period: u64) -> Self {
        Self {
            period: period.max(1),
            counter: false,
            digits: 6,
        }
    }

    pub(super) fn left(self, now: u64) -> u64 {
        if self.counter {
            0
        } else {
            self.period - now % self.period
        }
    }

    pub(super) fn mask(clock: Option<Self>) -> String {
        dots(clock.map_or(6, |clock| clock.digits))
    }
}

/// Only the current revealed code survives reopening the item lock for one use.
pub(super) struct LockedCode {
    pub(super) id: ItemId,
    pub(super) value: Zeroizing<String>,
    clock: CodeClock,
    step: u64,
}

impl LockedCode {
    pub(super) fn current(&self, now: u64) -> bool {
        self.clock.counter || now / self.clock.period == self.step
    }
}

/// Which code of `totp` is the current one at `now` (Unix seconds): its time step, or the
/// counter of a counter-based code.
fn which_code(totp: &Totp, now: u64) -> u64 {
    totp.counter().unwrap_or(now / totp.period().max(1))
}

pub(super) fn now() -> u64 {
    u64::try_from(view::now_unix()).unwrap_or(0)
}

/// A code's place, kept: `digits` dots grouped as the digits are.
fn dots(digits: usize) -> String {
    let dots = "•".repeat(digits);
    if digits < 6 {
        return dots;
    }
    let half = digits.div_ceil(2);
    format!("{} {}", "•".repeat(half), "•".repeat(digits - half))
}

/// A use waiting for its check: what it is, the item open then, and the session it was asked
/// in (a vault locked or opened since makes it nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Waiting {
    act: Use,
    item: Option<ItemId>,
    session: u64,
    visit: u64,
    /// The check opens the closed item lock for the item page (its eye or copy), and with the
    /// phone's check, stands for the lock's master password.
    opens: bool,
}

/// The item lock's own check when it is typed (2 PIN, 3 password); `None` for one that asks
/// the master password, or no item lock.
pub(super) fn typed_check(vault: &Vault) -> Option<i32> {
    let guard = vault.item_guard();
    if !(guard.encrypts() || guard.is_legacy()) {
        return None;
    }
    match guard.check {
        GuardCheck::Pin => Some(2),
        GuardCheck::Password => Some(3),
        GuardCheck::Master => None,
    }
}

impl Controller {
    /// What a use of a secret asks first right now.
    pub(super) fn each_use_asks(&self) -> Ask {
        if !self.state.borrow().prefs.ask_each_use {
            return Ask::Nothing;
        }
        let state = self.state.borrow();
        match state.person_check {
            None => Ask::Nothing,
            Some(true) => Ask::Phone,
            Some(false) => match state.vault.as_ref().and_then(typed_check) {
                Some(check) => Ask::ItemLock(check),
                None => Ask::Refused,
            },
        }
    }

    /// What `act` asks first: a use of an SSH private key always asks (the phone's check, else
    /// the item lock's PIN or password), whatever the setting says.
    fn asks_for(&self, act: Use) -> Ask {
        if act.fresh() {
            if self.system().checks_person() == Some(true) {
                return Ask::Phone;
            }
            let state = self.state.borrow();
            return Ask::ItemLock(state.vault.as_ref().and_then(typed_check).unwrap_or(1));
        }
        if !self.private_key_use(act) {
            return self.each_use_asks();
        }
        let state = self.state.borrow();
        match state.person_check {
            None => Ask::Nothing,
            Some(true) => Ask::Phone,
            Some(false) => match state.vault.as_ref().and_then(typed_check) {
                Some(check) => Ask::ItemLock(check),
                None => Ask::Refused,
            },
        }
    }

    /// Whether `act` shows or copies an SSH key's private key.
    fn private_key_use(&self, act: Use) -> bool {
        match act {
            Use::EditPrivateKey => true,
            Use::ShowPassword | Use::Copy(1) => {
                let state = self.state.borrow();
                state
                    .vault
                    .as_ref()
                    .zip(state.selected.as_ref())
                    .and_then(|(vault, id)| vault.get_item(id).ok())
                    .is_some_and(|item| item.kind == ItemKind::SshKey)
            }
            _ => false,
        }
    }

    /// Asks the system again whether it can check the person (a screen lock set or removed
    /// meanwhile), and shows what follows: Settings → Security (the switch, and what it does on
    /// this phone now), the codes (dots or not).
    pub(super) fn refresh_each_use(&self) {
        let check = self.system().checks_person();
        let on = {
            let mut state = self.state.borrow_mut();
            state.person_check = check;
            state.prefs.ask_each_use
        };
        let shown = match check {
            None => state::NOT_HERE,
            Some(true) => state::PHONE,
            Some(false) => {
                let state = self.state.borrow();
                match state.vault.as_ref().and_then(typed_check) {
                    Some(2) => state::ITEM_PIN,
                    Some(_) => state::ITEM_PASSWORD,
                    None => state::NOTHING_ASKS,
                }
            }
        };
        let app = self.app();
        app.set_ask_each_use(on);
        app.set_ask_each_use_state(shown);
        if self.state.borrow().vault.is_some() {
            self.refresh_codes();
        }
    }

    pub(super) fn ask_each_use_changed(&self, on: bool) {
        self.change_prefs(|prefs| prefs.ask_each_use = on);
        self.refresh_each_use();
        // What waited for a check before it shows (a secure note's text) shows or waits now.
        if self.state.borrow().selected.is_some() {
            self.show_item();
        }
    }

    /// Does `act` now, or once the check it needs has passed. Nothing is remembered: the
    /// next use asks again.
    pub(super) fn ask_first(&self, act: Use) {
        let asks = self.asks_for(act);
        if matches!(asks, Ask::Phone | Ask::ItemLock(_))
            && !act.fresh()
            && !self.private_key_use(act)
            && self.check_still_counts()
        {
            return self.use_now(act);
        }
        match asks {
            Ask::Nothing => self.use_now(act),
            Ask::Phone => self.ask_phone(act, false),
            Ask::ItemLock(check) => {
                self.wait_for_check(act);
                let app = self.app();
                app.set_use_closed(false);
                app.set_use_check(check);
                app.set_use_what(act.words());
                app.invoke_ask(sheet::USE_CHECK);
            }
            Ask::Refused => {
                self.refresh_each_use();
                if self.private_key_use(act) {
                    self.notify(notice::KEY_NEEDS_CHECK, "");
                } else {
                    self.notify(notice::NO_SCREEN_LOCK, "");
                }
            }
        }
    }

    /// The phone's own check before `act` (a fingerprint, a face or the screen lock); with
    /// `opens`, passing it also stands for the item lock's master password check.
    fn ask_phone(&self, act: Use, opens: bool) {
        if self.state.borrow().person_prompt_open {
            return;
        }
        self.state.borrow_mut().person_prompt_open = true;
        self.wait_for(act, opens);
        let app = self.app();
        let (kind, title) = {
            let state = self.state.borrow();
            let item = state
                .vault
                .as_ref()
                .zip(match act {
                    Use::CodeOf { id, .. } | Use::ReplaceSetupKey(id) => Some(id),
                    Use::ShowEditField(_) | Use::UnhideField(_) | Use::EditSetupKey => {
                        state.editing
                    }
                    _ if act.on_item_page() => state.selected,
                    _ => None,
                })
                .and_then(|(vault, id)| vault.get_item(&id).ok());
            (
                item.as_ref().map_or(0, |item| super::kind_index(item.kind)),
                item.map(|item| item.title.clone()).unwrap_or_default(),
            )
        };
        let words = PromptWords {
            title: app
                .global::<Words>()
                .invoke_use_title(act.words(), kind)
                .into(),
            detail: title,
            cancel: app.get_use_cancel().into(),
        };
        if let Err(detail) = self.system().check_person(&words) {
            let mut state = self.state.borrow_mut();
            state.each_use = None;
            state.person_prompt_open = false;
            drop(state);
            self.check_failed(&detail);
        }
    }

    /// Whether a check passed recently enough to stand for this use too ("One right answer
    /// lasts" a minute or five, in the same session): never with one use.
    fn check_still_counts(&self) -> bool {
        let state = self.state.borrow();
        let lasts = Duration::from_secs(u64::from(state.prefs.check_lasts));
        !lasts.is_zero()
            && state
                .checked_at
                .is_some_and(|(at, session)| session == state.session && at.elapsed() < lasts)
    }

    /// A use's check passed: with "One right answer lasts" a minute or five, the uses after it
    /// within that time don't ask.
    fn check_passed(&self) {
        let mut state = self.state.borrow_mut();
        state.checked_at = Some((Instant::now(), state.session));
    }

    /// Settings → Security → "One right answer lasts" (0 one use, 1 a minute, 2 five minutes).
    /// A shorter time forgets the check that passed.
    pub(super) fn check_lasts_changed(&self, choice: i32) {
        let seconds = usize::try_from(choice)
            .ok()
            .and_then(|i| CHECK_LASTS.get(i).copied())
            .unwrap_or(0);
        let before = self.state.borrow().prefs.check_lasts;
        self.change_prefs(|prefs| prefs.check_lasts = seconds);
        if seconds < before {
            self.state.borrow_mut().checked_at = None;
        }
        self.app().set_check_lasts(check_lasts_choice(seconds));
    }

    fn wait_for_check(&self, act: Use) {
        self.wait_for(act, false);
    }

    fn wait_for(&self, act: Use, opens: bool) {
        let mut state = self.state.borrow_mut();
        let item = if act == Use::EditSetupKey {
            state.editing
        } else if act.on_item_page() {
            state.selected
        } else {
            None
        };
        let session = state.session;
        let visit = state.detail_visit;
        state.each_use = Some(Waiting {
            act,
            item,
            session,
            visit,
            opens,
        });
    }

    /// The shell's answer to [`crate::System::check_person`]: the person passed it, or why
    /// not ("" when cancelled, "no_lock" when the phone has no screen lock any more).
    pub fn person_checked(&self, answer: Result<(), String>) {
        self.state.borrow_mut().person_prompt_open = false;
        let Some(waiting) = self.state.borrow_mut().each_use.take() else {
            return;
        };
        match answer {
            Ok(()) => {
                if self.still_for(&waiting) {
                    if !waiting.act.fresh() {
                        self.check_passed();
                    }
                    if waiting.opens {
                        self.state.borrow_mut().master_checked = true;
                        self.show_item();
                    }
                    self.use_now(waiting.act);
                }
            }
            Err(detail) => {
                if !detail.is_empty() {
                    self.check_failed(&detail);
                }
                // Without the lock's check, the logins it keeps closed are left out.
                if waiting.act == Use::CheckLeaks && self.still_for(&waiting) {
                    self.run_leak_check(false);
                }
            }
        }
    }

    /// The check couldn't be asked, or didn't pass: nothing shows, and the person hears why.
    fn check_failed(&self, detail: &str) {
        self.refresh_each_use();
        if detail == "no_lock" {
            self.notify(notice::NO_SCREEN_LOCK, "");
        } else {
            self.notify(notice::CHECK_FAILED, detail);
        }
    }

    /// The use is still about what is on screen: the same vault, still open, and for the item
    /// page, the same item.
    fn still_for(&self, waiting: &Waiting) -> bool {
        let state = self.state.borrow();
        state.vault.is_some()
            && state.session == waiting.session
            && (!waiting.act.fresh() || state.detail_visit == waiting.visit)
            && (!waiting.act.on_item_page()
                || (state.selected == waiting.item
                    && (!waiting.act.fresh() || self.app().get_page() == super::Page::Item)))
            && match waiting.act {
                Use::EditSetupKey => {
                    state.editing == waiting.item && self.app().get_page() == super::Page::Editor
                }
                Use::ReplaceSetupKey(id) => {
                    state.link_to == Some(id) && self.app().get_page() == super::Page::Editor
                }
                Use::CodeOf { id, .. } => {
                    self.app().get_place() == super::Place::Codes && state.code_ids.contains(&id)
                }
                _ => true,
            }
    }

    /// The item lock's PIN or password typed for one use, on a phone with no screen lock
    /// (the sheet, `ask(20)`). It opens the lock just long enough for that use when it was
    /// closed.
    pub(super) fn use_lock_checked(&self) {
        if self.app().get_busy() {
            return;
        }
        let typed = self.secret(field::ITEM_CHECK);
        if typed.is_empty() {
            return self.set_error(error::WRONG_CHECK, "");
        }
        let waiting = self.state.borrow().each_use;
        if waiting.is_none_or(|waiting| !self.still_for(&waiting)) {
            return;
        }
        if self.app().get_use_check() == 1 {
            return self.verify_item_master(typed, move |c, right| {
                if !right {
                    c.set_error(error::WRONG_CHECK, "");
                    return;
                }
                let current = c.state.borrow_mut().each_use.take();
                if let (Some(waiting), Some(current)) = (waiting, current)
                    && current == waiting
                    && c.still_for(&waiting)
                {
                    c.set_error(error::NONE, "");
                    c.close_sheet(sheet::USE_CHECK);
                    if waiting.opens {
                        c.state.borrow_mut().master_checked = true;
                        c.show_item();
                    }
                    c.use_now(waiting.act);
                }
            });
        }
        let was_open = self
            .state
            .borrow()
            .vault
            .as_ref()
            .is_some_and(Vault::secrets_open);
        let right = self.open_item_lock(&typed);
        self.clear_fields(&[field::ITEM_CHECK]);
        if !right {
            // A wrong PIN closes the lock (the core forgets its key): what it showed goes.
            if was_open {
                self.show_item();
            }
            return self.set_error(error::WRONG_CHECK, "");
        }
        self.set_error(error::NONE, "");
        self.close_sheet(sheet::USE_CHECK);
        if let Some(waiting) = waiting.filter(|waiting| waiting.act.is_locked_code()) {
            self.state.borrow_mut().each_use = None;
            if self.still_for(&waiting) {
                self.check_passed();
                self.finish_locked_code(waiting.act, !was_open);
            } else if !was_open {
                self.relock_after_code();
            }
            return;
        }
        // An item the lock covers stays open for the rest of its visit, as after "Show the
        // secrets" (a wrong try before this one closed it); for anything else the lock opened
        // only for this use.
        let opens = waiting.is_some_and(|waiting| waiting.opens);
        let keeps_open = was_open || opens || {
            let state = self.state.borrow();
            state
                .vault
                .as_ref()
                .zip(state.selected)
                .and_then(|(vault, id)| vault.get_item(&id).ok().map(|item| vault.guards(&item)))
                .unwrap_or(false)
        };
        let waiting = self.state.borrow_mut().each_use.take();
        if let Some(waiting) = waiting
            && self.still_for(&waiting)
        {
            if !waiting.act.fresh() {
                self.check_passed();
            }
            if waiting.opens {
                self.show_item();
            }
            self.use_now(waiting.act);
        }
        if !keeps_open {
            if let Some(vault) = self.state.borrow_mut().vault.as_mut() {
                vault.lock_secrets();
            }
            self.publish_generated();
        }
    }

    /// The sheet of [`Controller::use_lock_checked`] closed without its check: the use waits
    /// no more.
    pub(super) fn use_check_dropped(&self) {
        let waiting = self.state.borrow_mut().each_use.take();
        if let Some(waiting) = waiting
            && waiting.act == Use::CheckLeaks
            && self.still_for(&waiting)
        {
            self.run_leak_check(false);
        }
    }

    /// What the item lock asks of this vault: 1 the master password, 2 a PIN, 3 a password.
    pub(super) fn lock_check(&self) -> i32 {
        self.state
            .borrow()
            .vault
            .as_ref()
            .and_then(typed_check)
            .unwrap_or(1)
    }

    /// The item lock's check before `act`, away from an item's page or for its "Show the
    /// secrets": the phone's own way first. A lock that asks the master password takes the
    /// phone's check (a fingerprint, a face or the screen lock); a PIN or an item password,
    /// the fingerprint's copy of the lock's key where this phone keeps one. Only without
    /// those (or when the person turns them down) the sheet asks the lock's own check.
    pub(super) fn ask_item_lock_first(&self, act: Use, check: i32) {
        if check == 1 && self.system().checks_person() == Some(true) {
            return self.ask_phone(act, act == Use::OpenItem);
        }
        self.wait_for(act, act == Use::OpenItem);
        if check != 1 && self.open_lock_with_biometrics(act, check) {
            return;
        }
        self.ask_lock_check(act, check);
    }

    /// The use itself, its check passed (or not needed).
    fn use_now(&self, act: Use) {
        match act {
            Use::ShowPassword => {
                self.state.borrow_mut().show_password = true;
                self.show_item();
            }
            Use::ShowCard => {
                self.state.borrow_mut().show_card = true;
                self.show_item();
            }
            Use::ShowCardCode => {
                self.state.borrow_mut().show_card_code = true;
                self.show_item();
            }
            Use::ShowNote => {
                self.state.borrow_mut().show_note = true;
                self.show_item();
            }
            Use::ShowCode => {
                let selected = self.state.borrow().selected;
                if let Some(id) = selected {
                    self.show_code_now(id);
                }
            }
            Use::CodeOf { locked: true, .. } => self.finish_locked_code(act, false),
            Use::CodeOf {
                id, copy: false, ..
            } => self.show_code_now(id),
            Use::Copy(what) => self.copy_now(what),
            Use::CodeOf { id, copy: true, .. } => self.copy_code_now(id),
            Use::Edit => {
                let selected = self.state.borrow().selected;
                self.open_editor(selected);
            }
            Use::PreviewFile(index) => self.preview_file_now(index),
            Use::SaveFile(index) => self.app().invoke_save_file(index),
            Use::ShowGenerated => {
                self.app().set_gen_history_shown(true);
                self.publish_generated();
            }
            Use::CopyGenerated(which) => self.copy_generated_now(&which),
            Use::ShowField(index) => self.show_field_now(index),
            Use::CopyField(index) => self.copy_field_now(index),
            Use::ShowSetupKey => self.show_setup_key_now(),
            Use::EditSetupKey => self.show_editor_setup(),
            Use::ReplaceSetupKey(id) => self.replace_code_now(id),
            Use::OpenSensitive => self.finish_sensitive_visit(),
            Use::EditPrivateKey => self.ssh_show_private_now(),
            Use::ShowEditField(index) => self.show_hidden_field_now(index),
            Use::UnhideField(index) => self.unhide_field_now(index),
            Use::OpenItem => self.item_checked(true),
            Use::CheckLeaks => self.run_leak_check(true),
        }
    }

    /// A use of the open item's secrets: asked first when the item shows them (nothing is
    /// asked, nor done, while it waits for the item lock).
    pub(super) fn use_of_item(&self, act: Use) {
        if self.selected_item().is_some() {
            self.ask_first(act);
        } else {
            self.closed_use(act);
        }
    }

    /// A use of a secret on the page of an item whose secrets wait for the item lock, while the
    /// item itself shows (its eye or copy; "Lock this item" and "Lock every item" show only the
    /// lock's card instead). The lock's check comes first: the fingerprint where it opens the
    /// lock on this phone, the phone's check for a master password lock, else the PIN, the
    /// item password or the master password in the sheet. The use follows once it passed,
    /// and the item stays open for the rest of its visit.
    fn closed_use(&self, act: Use) {
        let app = self.app();
        if !act.on_item_page() || app.get_page() != super::Page::Item || app.get_d_whole() {
            return;
        }
        let check = app.get_d_check();
        if !(1..=3).contains(&check) {
            return;
        }
        if check == 1 && self.system().checks_person() == Some(true) {
            return self.ask_phone(act, true);
        }
        self.wait_for(act, true);
        if check != 1 && self.open_lock_with_biometrics(act, check) {
            return;
        }
        self.ask_lock_check(act, check);
    }

    /// The sheet that asks the item lock's own check for a closed item's use.
    fn ask_lock_check(&self, act: Use, check: i32) {
        let app = self.app();
        // "Show the secrets": the item page's own sheet, as it always asked.
        if act == Use::OpenItem {
            self.state.borrow_mut().each_use = None;
            return app.invoke_ask(sheet::ITEM_CHECK);
        }
        app.set_use_closed(true);
        app.set_use_check(check);
        app.set_use_what(act.words());
        app.invoke_ask(sheet::USE_CHECK);
    }

    /// Asks the fingerprint for the copy of the item lock's key this phone keeps (Settings,
    /// Security, "Open locked items with the fingerprint too"); `false` when there is none.
    fn open_lock_with_biometrics(&self, act: Use, check: i32) -> bool {
        if !self.system().biometrics() || !matches!(self.state.borrow().bio, BioPending::None) {
            return false;
        }
        let Some(id) = self
            .state
            .borrow()
            .vault
            .as_ref()
            .filter(|vault| vault.item_guard().encrypts())
            .map(Vault::id_hex)
        else {
            return false;
        };
        let Some(lock) = bio::read_item_lock(&self.folder(), &id) else {
            return false;
        };
        let app = self.app();
        let on_item = act.on_item_page();
        let words = PromptWords {
            title: app
                .global::<Words>()
                .invoke_use_title(act.words(), if on_item { app.get_d_kind() } else { 0 })
                .into(),
            detail: if on_item {
                app.get_d_title().into()
            } else {
                String::new()
            },
            cancel: if check == 2 {
                app.get_use_pin().into()
            } else {
                app.get_use_item_password().into()
            },
        };
        self.state.borrow_mut().bio = BioPending::GuardOpening(id.clone());
        if self
            .system()
            .open_with_biometrics(&bio::item_lock_alias(&id), &lock.hardware, &words)
            .is_err()
        {
            self.state.borrow_mut().bio = BioPending::None;
            return false;
        }
        true
    }

    /// The fingerprint's answer for the item lock (`BioPending::GuardOpening`): the lock opens
    /// with the copy of its key kept here, and the use waiting for it follows. "Use the PIN",
    /// a key that no longer opens the lock (the PIN changed since) or a failed prompt bring
    /// the sheet that asks the PIN instead.
    pub(super) fn lock_opened_by_biometrics(
        &self,
        id: &str,
        secret: Result<Zeroizing<Vec<u8>>, String>,
    ) {
        let waiting = self.state.borrow().each_use;
        let Some(waiting) = waiting.filter(|waiting| {
            (waiting.opens || waiting.act.is_locked_code() || waiting.act == Use::CheckLeaks)
                && self.still_for(waiting)
        }) else {
            return;
        };
        let was_open = self
            .state
            .borrow()
            .vault
            .as_ref()
            .is_some_and(Vault::secrets_open);
        let opened = match secret {
            Ok(secret) => {
                let lock = bio::read_item_lock(&self.folder(), id);
                let right = {
                    let mut state = self.state.borrow_mut();
                    let vault = state.vault.as_mut().filter(|vault| vault.id_hex() == id);
                    lock.zip(vault).is_some_and(|(lock, vault)| {
                        vault
                            .unlock_secrets_with_device(&secret, &lock.sealed_guard)
                            .unwrap_or(false)
                    })
                };
                if !right {
                    self.forget_lock_biometrics(id);
                }
                right
            }
            Err(detail) => {
                if detail == "invalidated" {
                    self.forget_lock_biometrics(id);
                } else if !detail.is_empty() {
                    self.notify(notice::CHECK_FAILED, &detail);
                }
                false
            }
        };
        let check = if waiting.act.on_item_page() {
            self.app().get_d_check()
        } else {
            self.lock_check()
        };
        if !opened {
            return self.ask_lock_check(waiting.act, check);
        }
        self.state.borrow_mut().each_use = None;
        self.lock_opened();
        if !waiting.act.fresh() {
            self.check_passed();
        }
        if waiting.act.is_locked_code() {
            return self.finish_locked_code(waiting.act, !was_open);
        }
        self.show_item();
        self.use_now(waiting.act);
    }

    /// A code on the Codes page, copied after its check.
    pub(super) fn copy_code(&self, index: i32) {
        if let Ok(row) = usize::try_from(index) {
            self.use_code_at(row, true);
        }
    }

    fn use_code_at(&self, row: usize, copy: bool) {
        let selected = {
            let state = self.state.borrow();
            let Some((vault, &id)) = state.vault.as_ref().zip(state.code_ids.get(row)) else {
                return;
            };
            vault
                .get_item(&id)
                .ok()
                .map(|item| (id, self.check_for(vault, &item)))
        };
        if let Some((id, check)) = selected {
            let act = Use::CodeOf {
                id,
                copy,
                locked: check != 0,
            };
            if check == 0 {
                self.ask_first(act);
            } else {
                self.ask_item_lock_first(act, check);
            }
        }
    }

    fn relock_after_code(&self) {
        if let Some(vault) = self.state.borrow_mut().vault.as_mut() {
            vault.lock_secrets();
        }
        self.publish_generated();
    }

    /// Reads one code after its item check, then restores a lock opened just for that use.
    fn finish_locked_code(&self, act: Use, relock: bool) {
        let Use::CodeOf {
            id,
            copy,
            locked: true,
        } = act
        else {
            return;
        };
        let code = {
            let state = self.state.borrow();
            state
                .vault
                .as_ref()
                .and_then(|vault| vault.get_item(&id).ok())
                .filter(|item| item.is_active())
                .and_then(|item| Totp::parse(&item.totp).ok())
                .map(|totp| {
                    let clock = CodeClock::of(&totp);
                    let step = which_code(&totp, now());
                    LockedCode {
                        id,
                        value: totp.code_for(step),
                        clock,
                        step,
                    }
                })
        };
        if relock {
            self.relock_after_code();
        }
        if let Some(code) = code {
            self.state.borrow_mut().code_clocks.insert(id, code.clock);
            if copy {
                self.copy_secret(&code.value, notice::CODE_COPIED);
            } else {
                self.state.borrow_mut().locked_code = Some(code);
            }
            self.refresh_codes();
        }
    }

    fn copy_code_now(&self, id: ItemId) {
        let code = {
            let state = self.state.borrow();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            vault
                .get_item(&id)
                .ok()
                .filter(|item| self.check_for(vault, item) == 0)
                .and_then(|item| Totp::parse(&item.totp).ok())
                .map(|totp| totp.now().0)
        };
        if let Some(code) = code {
            self.copy_secret(&code, notice::CODE_COPIED);
        }
    }

    // ---- one-time codes ----

    /// `totp`'s code now, for the item `id`: its digits, or dots when codes `hide` (every use
    /// asks) and this one wasn't asked for since it came.
    pub(super) fn code_now(&self, id: ItemId, totp: &Totp, hide: bool) -> CodeNow {
        let now = now();
        let which = which_code(totp, now);
        let period = totp.period().max(1);
        let left = if totp.is_counter_based() {
            0
        } else {
            period - now % period
        };
        let hidden = hide && !self.code_is_shown(id);
        let text = if hidden {
            dots(usize::try_from(totp.digits()).unwrap_or(6))
        } else {
            grouped(&totp.code_for(which))
        };
        CodeNow {
            text,
            left,
            period,
            hidden,
        }
    }

    /// Whether the item's code was shown with its eye: it stays shown, code after code, until
    /// the eye hides it, the app is left or the vault locks.
    fn code_is_shown(&self, id: ItemId) -> bool {
        self.state
            .borrow()
            .codes_shown
            .iter()
            .any(|(shown, _)| *shown == id)
    }

    /// The item's code counts as asked for, until its eye hides it, the app is left or the vault
    /// locks (nothing while the item waits for the item lock, or has no code).
    pub(super) fn mark_code_shown(&self, id: ItemId) {
        let mut state = self.state.borrow_mut();
        let which = state
            .vault
            .as_ref()
            .and_then(|vault| vault.get_item(&id).ok())
            .filter(|item| !item.is_locked())
            .and_then(|item| Totp::parse(&item.totp).ok())
            .map(|totp| which_code(&totp, now()));
        if let Some(which) = which
            && !state.codes_shown.iter().any(|(shown, _)| *shown == id)
        {
            state.codes_shown.push((id, which));
        }
    }

    /// Shows the item's current code, its check passed: on its page and on the Codes page.
    fn show_code_now(&self, id: ItemId) {
        self.mark_code_shown(id);
        self.show_codes_again(id);
    }

    /// The item page (when `id` is open) and the Codes page, drawn again.
    fn show_codes_again(&self, id: ItemId) {
        if self.state.borrow().selected == Some(id) {
            self.show_item();
        }
        self.refresh_codes();
    }

    /// Codes shown after their check stay shown, the next code too, until the eye hides them,
    /// the app is left or the vault locks (the maintainer's choice: watching a code through
    /// its change is what the eye is for). Only items gone, or without a code now, leave the
    /// list.
    pub(super) fn forget_spent_codes(&self) {
        let mut state = self.state.borrow_mut();
        if state
            .locked_code
            .as_ref()
            .is_some_and(|code| !code.current(now()))
        {
            state.locked_code = None;
        }
        if state.codes_shown.is_empty() {
            return;
        }
        let state = &mut *state;
        let vault = state.vault.as_ref();
        state.codes_shown.retain(|(id, _)| {
            vault
                .and_then(|vault| vault.get_item(id).ok())
                .is_some_and(|item| Totp::parse(&item.totp).is_ok())
        });
    }

    /// The app left the screen: every code shown goes back to dots.
    pub(super) fn hide_codes_on_leaving(&self) {
        let ids = {
            let mut state = self.state.borrow_mut();
            let mut ids: Vec<_> = state.codes_shown.drain(..).map(|(id, _)| id).collect();
            ids.extend(state.locked_code.take().map(|code| code.id));
            ids
        };
        for id in ids {
            self.show_codes_again(id);
        }
    }

    /// The item page's eye on the code: shown (asked first) or hidden (never asked).
    pub(super) fn toggle_code(&self) {
        let Some(id) = self.state.borrow().selected else {
            return;
        };
        if self.app().get_d_code_hidden() {
            self.use_of_item(Use::ShowCode);
        } else {
            self.hide_code(id);
        }
    }

    /// A Codes page row's eye: that code only.
    pub(super) fn toggle_code_at(&self, index: i32) {
        let row = usize::try_from(index).ok();
        let id = row.and_then(|row| self.state.borrow().code_ids.get(row).copied());
        let (Some(row), Some(id)) = (row, id) else {
            return;
        };
        let hidden = self.app().get_codes().row_data(row).map(|row| row.hidden);
        match hidden {
            Some(true) => self.use_code_at(row, false),
            Some(false) => self.hide_code(id),
            None => {}
        }
    }

    fn hide_code(&self, id: ItemId) {
        let mut state = self.state.borrow_mut();
        state.codes_shown.retain(|(shown, _)| *shown != id);
        if state.locked_code.as_ref().is_some_and(|code| code.id == id) {
            state.locked_code = None;
        }
        drop(state);
        self.show_codes_again(id);
    }

    /// The tests: every code shown counts as one that ran out (as once its time step passed),
    /// and the screens are drawn again as each second does (a shown code stays shown).
    #[cfg(test)]
    pub(crate) fn codes_run_out(&self) {
        self.state.borrow_mut().locked_code = None;
        for (_, which) in &mut self.state.borrow_mut().codes_shown {
            *which = which.wrapping_sub(1);
        }
        self.forget_spent_codes();
        if self.state.borrow().selected.is_some() {
            self.show_item();
        }
        self.refresh_codes();
    }

    /// The generator's history, shown (the screens flipped `gen-history-shown` already) or
    /// hidden again.
    pub(super) fn gen_history_toggled(&self) {
        let app = self.app();
        if app.get_gen_history_shown() && self.each_use_asks() != Ask::Nothing {
            // Masked until the check passes.
            app.set_gen_history_shown(false);
            self.publish_generated();
            return self.ask_first(Use::ShowGenerated);
        }
        self.publish_generated();
    }

    /// A password of the generator's history, copied: asked first.
    pub(super) fn copy_generated_entry(&self, index: i32) {
        if let Some(password) = self.generated_at(index) {
            self.ask_first(Use::CopyGenerated(fingerprint(password.as_bytes())));
        }
    }

    /// Whether the open item is a secure note whose text waits for a check (with this
    /// setting, it shows only once asked for).
    pub(super) fn note_waits(&self, kind: ItemKind, asks: Ask) -> bool {
        kind == ItemKind::SecureNote && asks != Ask::Nothing && !self.state.borrow().show_note
    }
}
