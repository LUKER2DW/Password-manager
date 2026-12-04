//! Resume exactly the requested operation after its item check. Pending actions name
//! the selected record and its revision, or the generated value, so a changed list or
//! selection cannot redirect a delayed Hello answer.
use super::{AfterUnlock, Controller, CopyWhat, Panel, Screen, error, field, file_hash, notice};
use vault_core::ItemId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DetailAction {
    Password,
    Code,
    Field(i32),
    Edit,
    Copy(CopyWhat),
    /// "Move to the trash" on a locked item, resumed after its check.
    Trash,
    /// "Delete for good" (an item already in the trash), resumed after its check.
    DeleteForGood,
    /// Auto-type from the item's menu, its countdown started after the check.
    AutoType,
}

/// What answers an item check with Windows Hello (`Controller::item_lock_hello`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LockHello {
    None,
    ItemLock,
    Vault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SecretAction {
    Detail(ItemId, u64, [u8; 32], DetailAction),
    Code(ItemId, [u8; 32], bool),
    History(i32, [u8; 32], bool),
    Page(PageAction),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PageAction {
    CheckLeaks,
    Export(i32),
    OpenKit,
    ShowKitKeys,
    PrintKit,
    SaveKit,
    SaveParts,
    SavePartPicture,
    CopyKitPassword,
    ShowKitPassword,
}

impl PageAction {
    fn panel(self) -> Panel {
        match self {
            Self::CheckLeaks => Panel::Health,
            Self::Export(_) => Panel::Transfer,
            _ => Panel::Kit,
        }
    }
}

impl Controller {
    pub(super) fn stamp(&self, id: ItemId) -> Option<[u8; 32]> {
        self.state.borrow().session.as_ref()?.vault.item_stamp(&id)
    }

    fn current_secret_target(&self, action: SecretAction) -> bool {
        let app = self.app();
        if app.get_screen() != Screen::Vault {
            return false;
        }
        match action {
            SecretAction::Detail(id, visit, stamp, _) => {
                app.get_panel() == Panel::Detail
                    && self.state.borrow().selected == Some(id)
                    && self.state.borrow().detail_visit == visit
                    && self.stamp(id) == Some(stamp)
            }
            SecretAction::Code(id, stamp, _) => {
                app.get_panel() == Panel::Authenticator && self.stamp(id) == Some(stamp)
            }
            SecretAction::History(index, stamp, _) => {
                app.get_panel() == Panel::Generator && self.history_stamp(index) == Some(stamp)
            }
            SecretAction::Page(action) => {
                app.get_panel() == action.panel()
                    && match action {
                        PageAction::Export(format) => app.get_export_format() == format,
                        _ => true,
                    }
            }
        }
    }

    pub(super) fn secret_request_current(&self, action: SecretAction) -> bool {
        let pending = self.state.borrow().pending_secret_action;
        pending == Some(action) && self.current_secret_target(action)
    }

    pub(super) fn cancel_secret_action(&self) {
        self.state.borrow_mut().pending_secret_action = None;
        self.app().set_secret_prompt(false);
        self.clear_secret(field::REPROMPT);
    }

    pub(super) fn request_action(&self, action: SecretAction) {
        let app = self.app();
        if app.get_busy() || !self.current_secret_target(action) {
            return;
        }
        self.clear_secret(field::REPROMPT);
        self.set_error(error::NONE, "");
        self.state.borrow_mut().pending_secret_action = Some(action);
        // Windows Hello first, decided now rather than from the page's copy of it (which may
        // still say "off" when Hello's check finished after the vault opened); the typed PIN,
        // item password or master password only where Hello can't answer.
        let hello = self.item_lock_hello();
        app.set_secret_prompt(hello == LockHello::None);
        match hello {
            LockHello::ItemLock => self.unlock_secrets_hello(AfterUnlock::Action(action)),
            LockHello::Vault => self.verify_master_guard_hello(AfterUnlock::Action(action)),
            LockHello::None => {}
        }
    }

    /// How Windows Hello can open the item lock here: with the item lock's own Hello copy
    /// (`ItemLock`), or, for an item lock checked with the master password, as the person's
    /// presence through this vault's Windows Hello unlock (`Vault`), which in this run opens
    /// the whole vault anyway.
    pub(super) fn item_lock_hello(&self) -> LockHello {
        self.sync_guard_state();
        let app = self.app();
        if app.get_guard_hello_on() {
            return LockHello::ItemLock;
        }
        let master = {
            let state = self.state.borrow();
            state.quick_available
                && state.session.as_ref().is_some_and(|s| {
                    s.vault.item_guard().check == vault_core::GuardCheck::Master
                        && vault_platform::quick_unlock::is_enrolled(&s.vault.id_hex())
                })
        };
        if master {
            LockHello::Vault
        } else {
            LockHello::None
        }
    }

    pub(super) fn secret_prompt_answer(&self, yes: bool) {
        let action = self.state.borrow().pending_secret_action;
        if yes
            && self.app().get_secret_prompt()
            && let Some(action) = action
            && self.current_secret_target(action)
        {
            self.unlock_secrets(AfterUnlock::Action(action));
        } else {
            self.cancel_secret_action();
        }
    }

    pub(super) fn request_selected_action(&self, what: DetailAction) -> bool {
        let Some((id, item)) = self.selected_item_raw() else {
            return false;
        };
        if !self.detail_locked(id, &item) {
            return false;
        }
        if let Some(stamp) = self.stamp(id) {
            let visit = self.state.borrow().detail_visit;
            self.request_action(SecretAction::Detail(id, visit, stamp, what));
        }
        true
    }

    pub(super) fn request_auth_action(&self, index: i32, copy: bool) -> bool {
        let Some(i) = usize::try_from(index)
            .ok()
            .and_then(|i| self.visible_auth().get(i).copied())
        else {
            return true;
        };
        let (id, locked) = {
            let state = self.state.borrow();
            let entry = &state.auth[i];
            (entry.id, entry.totp.is_none())
        };
        if locked && let Some(stamp) = self.stamp(id) {
            self.request_action(SecretAction::Code(id, stamp, copy));
        }
        locked
    }

    fn history_stamp(&self, index: i32) -> Option<[u8; 32]> {
        self.generated_entries()
            .get(usize::try_from(index).ok()?)
            .map(|e| file_hash(e.password.as_bytes()))
    }

    pub(super) fn request_history_action(&self, index: i32, copy: bool) -> bool {
        if !self.item_lock_closed() {
            return false;
        }
        if let Some(stamp) = self.history_stamp(index) {
            self.request_action(SecretAction::History(index, stamp, copy));
        }
        true
    }

    pub(super) fn page_action(&self, action: PageAction) {
        let request = SecretAction::Page(action);
        if !self.current_secret_target(request) || self.app().get_busy() {
            return;
        }
        if self.item_lock_closed() && (action != PageAction::CheckLeaks || self.locked_logins() > 0)
        {
            self.request_action(request);
        } else {
            self.finish_secret_action(request);
        }
    }

    pub(super) fn finish_secret_action(&self, action: SecretAction) {
        if !self.current_secret_target(action) {
            return;
        }
        match action {
            SecretAction::Detail(id, _, _, what) => match what {
                DetailAction::Password => self.reveal(),
                DetailAction::Field(i) => self.reveal_field(i),
                DetailAction::Edit => {
                    self.state.borrow_mut().detail_verified = Some(id);
                    self.open_editor(Some(id));
                }
                DetailAction::Code => self.detail_toggle_code(),
                // From the item's menu too: a whole locked item (or a bank item) opens for
                // the rest of this visit, as after its own check, and its page shows it.
                DetailAction::Copy(_) | DetailAction::AutoType => {
                    if self.state.borrow().detail_verified != Some(id) {
                        self.state.borrow_mut().detail_verified = Some(id);
                        self.show_detail();
                    }
                    match what {
                        DetailAction::Copy(what) => self.copy_from_selected(what),
                        _ => self.auto_type(),
                    }
                }
                DetailAction::Trash | DetailAction::DeleteForGood => {
                    self.state.borrow_mut().detail_verified = Some(id);
                    if what == DetailAction::Trash {
                        self.trash_selected();
                    } else {
                        self.delete_selected();
                    }
                }
            },
            SecretAction::Code(id, _, copy) => {
                let index = self
                    .visible_auth()
                    .iter()
                    .position(|&i| self.state.borrow().auth[i].id == id);
                if let Some(index) = index.and_then(|i| i32::try_from(i).ok()) {
                    if copy {
                        self.auth_copy(index);
                    } else {
                        self.auth_toggle_shown(index);
                    }
                }
            }
            SecretAction::History(i, _, copy) => {
                if copy {
                    self.copy_generated_entry(i);
                } else {
                    self.reveal_generated(i);
                }
            }
            SecretAction::Page(action) => match action {
                PageAction::CheckLeaks => self.check_leaks(),
                PageAction::Export(_) => self.ask_export(),
                PageAction::OpenKit => self.show_verified_kit(),
                PageAction::ShowKitKeys => self.app().set_kit_keys_shown(true),
                PageAction::PrintKit => self.print_kit(),
                PageAction::SaveKit => self.save_kit(),
                PageAction::SaveParts => self.save_parts_apart(),
                PageAction::SavePartPicture => self.save_part_picture(),
                PageAction::CopyKitPassword => self.copy_kit_pdf_password(),
                PageAction::ShowKitPassword => self.app().set_kit_pdf_password_shown(true),
            },
        }
    }

    pub(super) fn copy_bank_header(&self, part: i32) {
        let Some((_, item)) = self.selected_item() else {
            return;
        };
        if item.kind != vault_core::ItemKind::BankAccount {
            return;
        }
        let slip = crate::view::bank_slip(&item);
        let value = match part {
            0 => slip.holder,
            1 => slip.first,
            2 => slip.second,
            3 => slip.bic,
            4 => slip.pix,
            _ => return,
        };
        if !value.is_empty() {
            self.copy(zeroize::Zeroizing::new(value), true, notice::FIELD_COPIED);
            self.spend_use(self.selected_guarded());
        }
    }
}
