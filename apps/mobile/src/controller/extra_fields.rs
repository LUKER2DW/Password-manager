//! The editor's extra fields (M11 U23), as the desktop has them: a name and a value on any
//! kind of item, in the "Notes and more" card. "+ Add a field" adds one; each can be renamed,
//! edited, marked "Hidden" and removed (asked first). A hidden one is a secret: its value is
//! typed in the one hidden field (secret field 16), drawn as dots otherwise, and its eye shows
//! it only after the phone's check (`each_use`). Turning "Hidden" off on one with a value asks
//! first, then the check. Its value never goes into the screens' model while it is hidden.
//!
//! The fields live in `edit_fields` after an identity's own details (`extra_from`); a card's
//! details and an SSH key's own fields have boxes of their own and stay out of the list.

use slint::{ModelRc, VecModel};
use vault_core::{CustomField, ItemData, ItemKind, card, identity};
use zeroize::Zeroize;

use super::{Controller, Use, field, sections, sheet};
use crate::ui::EditField;

/// The name a field typed without one is kept under (as the desktop does).
const UNNAMED: &str = "Field";

/// Whether `name` is one of `kind`'s own details, kept in boxes of their own rather than
/// among the extra fields.
pub(super) fn is_own(kind: ItemKind, name: &str) -> bool {
    match kind {
        ItemKind::Card => card::RESERVED
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved)),
        ItemKind::SshKey => sections::is_ssh_own(name),
        ItemKind::Identity => identity::is_reserved(name),
        ItemKind::BankAccount => vault_core::bank::is_reserved(name),
        _ => false,
    }
}

/// The extra fields as they are kept: one with neither a name nor a value goes, a name is
/// trimmed (and given when only a value was typed).
pub(super) fn kept(fields: &[CustomField]) -> impl Iterator<Item = CustomField> + '_ {
    fields
        .iter()
        .filter(|f| !f.name.trim().is_empty() || !f.value.is_empty())
        .map(|f| CustomField {
            name: if f.name.trim().is_empty() {
                UNNAMED.to_owned()
            } else {
                f.name.trim().to_owned()
            },
            value: f.value.clone(),
            sensitive: f.sensitive,
        })
}

/// The fields an item opens with in the editor: every one but its own details.
pub(super) fn extra_fields_of(item: &ItemData) -> Vec<CustomField> {
    item.custom_fields
        .iter()
        .filter(|f| !is_own(item.kind, &f.name))
        .cloned()
        .collect()
}

impl Controller {
    /// Where the extra fields start among the edited ones (after an identity's details).
    pub(super) fn extra_from(&self) -> usize {
        let state = self.state.borrow();
        state.id_layout.map_or(0, |kind| {
            sections::own_count(kind).min(state.edit_fields.len())
        })
    }

    /// The place of the extra field at `index` (a place among every edited field).
    fn extra_at(&self, index: i32) -> Option<usize> {
        let from = self.extra_from();
        usize::try_from(index)
            .ok()
            .filter(|&i| i >= from && i < self.state.borrow().edit_fields.len())
    }

    /// The extra fields on screen (a hidden one's value never in the model).
    pub(super) fn show_extra_fields(&self, rows: &[EditField]) {
        let from = self.extra_from().min(rows.len());
        let app = self.app();
        app.set_ed_extra_from(i32::try_from(from).unwrap_or(0));
        app.set_ed_fields(ModelRc::new(VecModel::from(rows[from..].to_vec())));
    }

    /// "+ Add a field": a new row at the end, plain, empty.
    pub(super) fn field_add(&self) {
        self.state
            .borrow_mut()
            .edit_fields
            .push(CustomField::default());
        self.show_edit_fields();
    }

    /// A field's name typed: kept in Rust at once (the field keeps its own text).
    pub(super) fn field_renamed(&self, index: i32, text: &str) {
        let Some(i) = self.extra_at(index) else {
            return;
        };
        self.state.borrow_mut().edit_fields[i].name = text.to_owned();
    }

    /// The "Hidden" switch. Turning it on hides the value at once; turning it off on a field
    /// with a value shows a secret in clear: asked first, then the phone's check
    /// (`unhide_field_now` once both passed).
    pub(super) fn field_hidden(&self, index: i32, on: bool) {
        let Some(i) = self.extra_at(index) else {
            return;
        };
        let (hidden, empty, name) = {
            let state = self.state.borrow();
            let f = &state.edit_fields[i];
            (f.sensitive, f.value.is_empty(), f.name.trim().to_owned())
        };
        if hidden == on {
            return;
        }
        if !on && !empty {
            self.ask_about_field(sheet::UNHIDE_FIELD, i, &name);
            // The switch stays on until the question and the check pass.
            return self.show_edit_fields();
        }
        if !on {
            self.unhide_field_now(index);
            return;
        }
        if self.state.borrow().hidden_active.is_some() {
            self.end_hidden_edit();
        }
        self.state.borrow_mut().edit_fields[i].sensitive = true;
        self.show_edit_fields();
    }

    /// A field's Remove: asked first, unless it is empty (nothing to lose).
    pub(super) fn field_remove(&self, index: i32) {
        let Some(i) = self.extra_at(index) else {
            return;
        };
        let (empty, name) = {
            let state = self.state.borrow();
            let f = &state.edit_fields[i];
            (
                f.name.trim().is_empty() && f.value.is_empty(),
                f.name.trim().to_owned(),
            )
        };
        if empty {
            self.remove_field_now(i);
        } else {
            self.ask_about_field(sheet::REMOVE_FIELD, i, &name);
        }
    }

    fn ask_about_field(&self, kind: i32, place: usize, name: &str) {
        self.state.borrow_mut().field_asking = Some(place);
        let app = self.app();
        app.set_ed_field_asking_name(name.into());
        app.invoke_ask(kind);
    }

    /// The question about a field was answered yes: removed, or (shown in clear) the phone's
    /// check first.
    pub(super) fn field_confirmed(&self, kind: i32) {
        let Some(i) = self.state.borrow_mut().field_asking.take() else {
            return;
        };
        if i >= self.state.borrow().edit_fields.len() {
            return;
        }
        match kind {
            sheet::REMOVE_FIELD => self.remove_field_now(i),
            sheet::UNHIDE_FIELD => {
                if let Ok(index) = i32::try_from(i) {
                    self.ask_first(Use::UnhideField(index));
                }
            }
            _ => {}
        }
    }

    fn remove_field_now(&self, i: usize) {
        // The places after it move: no hidden field is typed in any more.
        if self.state.borrow().hidden_active.is_some() {
            self.end_hidden_edit();
        }
        {
            let mut state = self.state.borrow_mut();
            if i < state.edit_fields.len() {
                let mut gone = state.edit_fields.remove(i);
                gone.value.zeroize();
            }
        }
        self.show_edit_fields();
    }

    /// The check passed: the field is no longer hidden, its value typed in clear from now on.
    pub(super) fn unhide_field_now(&self, index: i32) {
        let Some(i) = self.extra_at(index) else {
            return;
        };
        if !self.state.borrow().edit_fields[i].sensitive {
            return;
        }
        if self.state.borrow().hidden_active == Some(i) {
            self.end_hidden_edit();
        }
        self.state.borrow_mut().edit_fields[i].sensitive = false;
        self.show_edit_fields();
    }

    /// The eye inside the hidden field being typed: it shows after the phone's check.
    pub(super) fn show_hidden_field(&self) {
        let active = self.state.borrow().hidden_active;
        if let Some(index) = active.and_then(|i| i32::try_from(i).ok()) {
            self.ask_first(Use::ShowEditField(index));
        }
    }

    /// The check passed: the hidden field at `index` shows what it holds (and is the one
    /// typed in).
    pub(super) fn show_hidden_field_now(&self, index: i32) {
        let still = usize::try_from(index).ok().is_some_and(|i| {
            self.state
                .borrow()
                .edit_fields
                .get(i)
                .is_some_and(|f| f.sensitive)
        });
        if !still || self.app().get_page() != crate::ui::Page::Editor {
            return;
        }
        if self.state.borrow().hidden_active == usize::try_from(index).ok() {
            self.state.borrow_mut().showing[field::HIDDEN_FIELD] = true;
            self.publish_lengths();
        } else {
            self.hidden_edit_now(index, true);
        }
    }

    /// The item's extra fields as edited; its own details (a card's, an SSH key's) stay as
    /// they were, for their own boxes to write.
    pub(super) fn extra_fields_into(&self, item: &mut ItemData) {
        let kind = item.kind;
        item.custom_fields.retain(|f| is_own(kind, &f.name));
        let state = self.state.borrow();
        item.custom_fields.extend(kept(&state.edit_fields));
    }
}
