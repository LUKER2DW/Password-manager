//! A question before what takes a secret away: replacing a login's saved password, removing a
//! passkey (in the editor, or because its site said it is gone), removing an attached file or
//! a hidden field, clearing a password history or the generator's. A plain yes or no in a
//! dialog (`ConfirmDialog` without the master password): the item lock and the master password
//! still guard what they guard.

use slint::SharedString;

use super::Controller;

/// What waits for the person's answer (`AppWindow.confirm-kind`).
pub(super) mod kind {
    pub const NONE: i32 = 0;
    /// Saving a login whose password was changed in the editor (the argument: its name).
    pub const SAVE_PASSWORD: i32 = 1;
    /// Taking a passkey out of the edited login (the argument: its account).
    pub const REMOVE_PASSKEY: i32 = 2;
    /// Clearing the open item's password history.
    pub const CLEAR_HISTORY: i32 = 3;
    /// Taking an attached file out of the edited item (the argument: its name).
    pub const REMOVE_FILE: i32 = 4;
    /// Removing a passkey its site said it no longer knows (the argument: its account).
    pub const FORGET_PASSKEY: i32 = 5;
    /// Taking a hidden field out of the edited item (the argument: its name).
    pub const REMOVE_FIELD: i32 = 6;
    /// Clearing the history of generated passwords.
    pub const CLEAR_GENERATED: i32 = 7;
    /// Showing a hidden extra field of the edited item in clear (the argument: its name);
    /// the item lock's check follows the yes, asked in the same question.
    pub const UNHIDE_FIELD: i32 = 8;
    /// Restoring an earlier version of the open item (the argument: when it was replaced).
    pub const RESTORE_VERSION: i32 = 9;
    /// Linking an authenticator to a login that has a setup key of its own (the argument:
    /// the login's name).
    pub const REPLACE_CODE: i32 = 10;
    /// Showing or copying an SSH key's private key (the argument: the item's name; the index:
    /// what is done with it, `KeyUse`); the item lock's check follows the yes, in the same
    /// question, every time.
    pub const PRIVATE_KEY: i32 = 11;
    pub const SETUP_KEY: i32 = 12;
    /// Saving a new login like one already in the vault (the argument: that one's name).
    pub const DUPLICATE_LOGIN: i32 = 13;
}

impl Controller {
    /// Shows the question `what` about `index` (what it is about is `arg`); the action runs only
    /// on yes ([`Controller::confirm_answered`]).
    pub(super) fn ask_confirm(&self, what: i32, index: i32, arg: &str) {
        self.state.borrow_mut().confirm_pending = Some((what, index));
        let app = self.app();
        app.set_confirm_arg(SharedString::from(arg));
        app.set_confirm_kind(what);
    }

    /// Whether the question `what` was just answered yes: the action that asked runs once
    /// without asking again.
    pub(super) fn take_confirmed(&self, what: i32) -> bool {
        let mut state = self.state.borrow_mut();
        if state.confirm_yes == Some(what) {
            state.confirm_yes = None;
            return true;
        }
        false
    }

    pub(super) fn confirm_answered(&self, yes: bool) {
        // A hidden field shown in clear needs the item lock's check too: the question stays
        // open until it passes (`Controller::unhide_field`).
        let checked = match self.state.borrow().confirm_pending {
            Some((
                kind @ (kind::UNHIDE_FIELD
                | kind::PRIVATE_KEY
                | kind::SETUP_KEY
                | kind::REPLACE_CODE),
                index,
            )) => Some((kind, index)),
            _ => None,
        };
        if let Some((what, index)) = checked {
            if yes {
                if what == kind::UNHIDE_FIELD {
                    self.unhide_check(index);
                } else if matches!(what, kind::SETUP_KEY | kind::REPLACE_CODE) {
                    self.setup_key_check();
                } else {
                    self.private_key_check(index);
                }
                return;
            }
            if matches!(what, kind::SETUP_KEY | kind::REPLACE_CODE) {
                self.state.borrow_mut().setup_request = None;
            }
            self.clear_secret(super::field::REPROMPT);
            self.set_error(super::error::NONE, "");
        }
        let pending = self.state.borrow_mut().confirm_pending.take();
        self.app().set_confirm_kind(kind::NONE);
        let Some((what, index)) = pending.filter(|_| yes) else {
            return;
        };
        self.state.borrow_mut().confirm_yes = Some(what);
        match what {
            kind::SAVE_PASSWORD | kind::DUPLICATE_LOGIN => self.save_item(),
            kind::REMOVE_PASSKEY => self.passkey_remove(index),
            kind::CLEAR_HISTORY => self.clear_history(),
            kind::REMOVE_FILE => self.file_remove(index),
            kind::FORGET_PASSKEY => self.passkey_signal(index, true),
            kind::REMOVE_FIELD => self.field_remove(index),
            kind::CLEAR_GENERATED => self.clear_generated_history(),
            kind::RESTORE_VERSION => self.restore_version(index),
            _ => {}
        }
        // Not taken (the action had nothing to do): the next one asks again.
        self.state.borrow_mut().confirm_yes = None;
    }
}
