//! The item pages and the editor's sections (M11 U20), the desktop's design (U18) on a phone:
//! the details an item's page shows (an identity's in its boxes, a hidden one after its
//! check), the password's strength, an SSH key's connection; in the editor, the setup key
//! (secret field 15) and the code it makes, a QR code scanned into it, an identity's details
//! and the CEP look-up, an SSH key's connection and its private key (shown only after the
//! phone's check, every time), and a code linked to a login.

use std::rc::Rc;

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use vault_core::{
    CustomField, ItemData, ItemId, ItemKind, ItemSummary, health, identity, ssh,
    totp::{Totp, TotpAlgorithm},
};
use zeroize::{Zeroize, Zeroizing};

use super::{Controller, Use, editor, error, extra_fields, field, notice, sheet};
use crate::{
    platform::{
        clipboard,
        postal_code::{self, Address, LookupError},
    },
    ui::{DetailRow, EditField, ItemRow, Page},
    view,
};

/// The look-up of a CEP: ViaCEP, or a stand-in the tests give (they never reach the network).
pub(super) type PostalLookup = fn(&str) -> Result<Address, LookupError>;
pub(super) const POSTAL_LOOKUP: PostalLookup = postal_code::lookup;

/// How many logins the link search lists at once.
const LINK_ROWS: usize = 8;

/// An identity's own details first, every one of `identity::FIELDS` in its order (empty where
/// the item has none), then its other fields; whose documents they are is kept apart.
pub(super) fn identity_layout(item: &ItemData) -> Vec<CustomField> {
    let mut fields: Vec<CustomField> = identity::FIELDS
        .iter()
        .map(|(name, hidden)| {
            item.custom_fields
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(name))
                .map_or_else(
                    || CustomField {
                        name: (*name).to_owned(),
                        value: String::new(),
                        sensitive: *hidden,
                    },
                    |f| CustomField {
                        name: (*name).to_owned(),
                        value: f.value.clone(),
                        sensitive: f.sensitive || *hidden,
                    },
                )
        })
        .collect();
    fields.extend(
        item.custom_fields
            .iter()
            .filter(|f| !identity::is_reserved(&f.name))
            .cloned(),
    );
    fields
}

/// The kind whose own details lead the editor's fields, for editor kind `kind`.
pub(super) fn own_kind(kind: i32) -> Option<ItemKind> {
    match kind {
        editor::IDENTITY => Some(ItemKind::Identity),
        editor::BANK => Some(ItemKind::BankAccount),
        _ => None,
    }
}

/// How many own details `kind` has at the head of the editor's fields.
pub(super) fn own_count(kind: ItemKind) -> usize {
    match kind {
        ItemKind::Identity => identity::FIELDS.len(),
        ItemKind::BankAccount => vault_core::bank::FIELDS.len(),
        _ => 0,
    }
}

/// The item's own details first, every one its kind offers in order, then its other fields.
fn own_layout(item: &ItemData) -> Vec<CustomField> {
    match item.kind {
        ItemKind::BankAccount => vault_core::bank::layout(item),
        _ => identity_layout(item),
    }
}

pub(super) fn field_value(item: &ItemData, name: &str) -> String {
    item.custom_fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.clone())
        .unwrap_or_default()
}

/// An SSH key's own fields, shown in their boxes rather than among the other details.
pub(super) fn is_ssh_own(name: &str) -> bool {
    [
        ssh::PUBLIC_KEY_FIELD,
        ssh::FINGERPRINT_FIELD,
        ssh::KEY_TYPE_FIELD,
        ssh::HOST_FIELD,
        ssh::PORT_FIELD,
    ]
    .contains(&name)
}

fn algorithm_name(totp: &Totp) -> &'static str {
    match totp.algorithm() {
        TotpAlgorithm::Sha1 => "SHA-1",
        TotpAlgorithm::Sha256 => "SHA-256",
        TotpAlgorithm::Sha512 => "SHA-512",
    }
}

/// The page's rows of `fields`: a hidden one's value only once it was shown after its check.
pub(super) fn rows(
    fields: &[view::FieldView],
    item: &ItemData,
    shown: &[usize],
    open: bool,
) -> ModelRc<DetailRow> {
    let rows: Vec<DetailRow> = fields
        .iter()
        .map(|f| {
            let in_clear = f.sensitive && open && shown.contains(&f.index);
            DetailRow {
                label: f.label.as_str().into(),
                code: f.code,
                value: if in_clear {
                    item.custom_fields
                        .get(f.index)
                        .map(|field| SharedString::from(field.value.as_str()))
                        .unwrap_or_default()
                } else {
                    f.value.as_str().into()
                },
                secret: f.sensitive,
                shown: in_clear,
                index: i32::try_from(f.index).unwrap_or(-1),
                note: f.note.as_str().into(),
            }
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

impl Controller {
    // ---- the item page ------------------------------------------------------------------

    /// What the page shows beyond its fixed rows: the details in their boxes, an SSH key's
    /// connection, a code's settings and setup key, the password's strength.
    pub(super) fn show_item_sections(&self, item: &ItemData, id: ItemId, open: bool) {
        let app = self.app();
        let (shown, show_key) = {
            let state = self.state.borrow();
            (state.shown_fields.clone(), state.show_setup_key)
        };
        app.set_capture_shown_field(open && !shown.is_empty());
        let none = ModelRc::<DetailRow>::default;
        if item.kind == ItemKind::Identity {
            let page = view::identity_page(item);
            app.set_d_person(rows(&page.person, item, &shown, open));
            app.set_d_documents(rows(&page.documents, item, &shown, open));
            app.set_d_contact(rows(&page.contact, item, &shown, open));
            app.set_d_address(page.address.as_str().into());
            app.set_d_fields(rows(&page.others, item, &shown, open));
        } else {
            app.set_d_person(none());
            app.set_d_documents(none());
            app.set_d_contact(none());
            app.set_d_address(SharedString::new());
            let others: Vec<view::FieldView> = view::detail_fields(item, view::now_month_year())
                .into_iter()
                // A card's own details are on its face and in its rows.
                .filter(|f| f.code != -1)
                .filter(|f| item.kind != ItemKind::SshKey || !is_ssh_own(&f.label))
                .collect();
            app.set_d_fields(rows(&others, item, &shown, open));
        }
        app.set_d_documents_br(
            (item.kind == ItemKind::Identity
                && identity::get(item, identity::DOCUMENTS_OF) == "BR")
                || (item.kind == ItemKind::BankAccount && vault_core::bank::is_brazilian(item)),
        );
        self.show_bank(id, item, open);
        let (host, port) = if item.kind == ItemKind::SshKey {
            (
                field_value(item, ssh::HOST_FIELD),
                field_value(item, ssh::PORT_FIELD),
            )
        } else {
            Default::default()
        };
        app.set_d_ssh_command(if host.is_empty() {
            SharedString::new()
        } else {
            ssh::command(&item.username, &host, &port).into()
        });
        app.set_d_ssh_host(host.into());
        app.set_d_ssh_port(port.into());
        // A code on its own (a login with a setup key and no password): its page is the code.
        app.set_d_code_only(super::editor_kind(item) == editor::AUTHENTICATOR);
        let parsed = open.then(|| Totp::parse(&item.totp).ok()).flatten();
        app.set_d_code_digits(
            parsed
                .as_ref()
                .map_or(6, |t| i32::try_from(t.digits()).unwrap_or(6)),
        );
        app.set_d_code_algorithm(parsed.as_ref().map_or("", algorithm_name).into());
        app.set_d_setup_key(if open && show_key {
            item.totp.as_str().into()
        } else {
            SharedString::new()
        });
        app.set_d_asks(self.each_use_asks() != super::Ask::Nothing);
        app.set_d_strength_bits(self.item_strength_bits(item, id, open));
    }

    /// The login's estimated bits of strength, weighed once per change.
    fn item_strength_bits(&self, item: &ItemData, id: ItemId, open: bool) -> i32 {
        if item.kind != ItemKind::Login {
            return -1;
        }
        let folder = self.folder();
        let mut state = self.state.borrow_mut();
        let Some(vault) = state.vault.as_ref() else {
            return -1;
        };
        let Some(stamp) = vault.item_stamp(&id) else {
            return -1;
        };
        let cache = super::strength_cache::path(&folder, &vault.id_hex());
        if !open {
            if state.strength.is_some_and(|(item, _, _)| item == id) {
                state.strength = None;
            }
            return state
                .vault
                .as_ref()
                .and_then(|vault| super::strength_cache::get(&cache, vault, id, stamp))
                .unwrap_or(-1);
        }
        if item.password.is_empty() {
            return -1;
        }
        if let Some((weighed, version, level)) = state.strength
            && weighed == id
            && version == stamp
        {
            return level;
        }
        let bits = view::item_password_strength(item).bits as i32;
        if vault.guards(item) || vault_core::bank::is_bank_item(item) {
            super::strength_cache::remember(&cache, vault, id, stamp, bits);
        }
        state.strength = Some((id, stamp, bits));
        bits
    }

    /// A hidden detail's eye: shown after its check, or hidden again (never asked).
    pub(super) fn toggle_field(&self, index: i32) {
        let Ok(place) = usize::try_from(index) else {
            return;
        };
        if self.state.borrow().shown_fields.contains(&place) {
            self.state.borrow_mut().shown_fields.retain(|&f| f != place);
            return self.show_item();
        }
        self.use_of_item(Use::ShowField(index));
    }

    pub(super) fn show_field_now(&self, index: i32) {
        if let Ok(place) = usize::try_from(index) {
            self.state.borrow_mut().shown_fields.push(place);
            self.show_item();
        }
    }

    /// A detail's Copy: a plain one at once (it shows while the item is locked too), a hidden
    /// one after its check.
    pub(super) fn copy_field(&self, index: i32) {
        if self.selected_detail_waits() {
            return;
        }
        let Ok(place) = usize::try_from(index) else {
            return;
        };
        let plain = {
            let state = self.state.borrow();
            state
                .vault
                .as_ref()
                .zip(state.selected.as_ref())
                .and_then(|(vault, id)| vault.get_item(id).ok())
                .and_then(|item| item.custom_fields.get(place).cloned())
        };
        match plain {
            Some(field) if field.sensitive => self.use_of_item(Use::CopyField(index)),
            Some(field)
                if !field.value.is_empty() && clipboard::copy_plain(&field.value).is_ok() =>
            {
                self.notify(notice::COPIED_PLAIN, "");
            }
            _ => {}
        }
    }

    pub(super) fn copy_field_now(&self, index: i32) {
        let value = usize::try_from(index).ok().and_then(|place| {
            self.selected_item()
                .and_then(|item| item.custom_fields.get(place).map(|f| f.value.clone()))
        });
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            let value = Zeroizing::new(value);
            self.copy_secret(&value, notice::COPIED);
        }
    }

    /// A code's setup key on its page: shown after its check, or hidden again.
    pub(super) fn toggle_setup_key(&self) {
        if self.state.borrow().show_setup_key {
            self.state.borrow_mut().show_setup_key = false;
            return self.show_item();
        }
        if self
            .selected_item()
            .is_some_and(|item| !item.totp.is_empty())
        {
            self.app().invoke_ask(super::sheet::SHOW_SETUP_KEY);
        }
    }

    pub(super) fn show_setup_key_now(&self) {
        if self.app().get_page() == super::Page::Item
            && self
                .selected_item()
                .is_some_and(|item| !item.totp.is_empty())
        {
            self.state.borrow_mut().show_setup_key = true;
            self.show_item();
        }
    }

    pub(super) fn setup_key_confirmed(&self, edit: bool) {
        let app = self.app();
        if edit {
            if app.get_page() == super::Page::Editor
                && app.get_ed_setup_protected()
                && self.state.borrow().editing.is_some()
            {
                self.ask_first(Use::EditSetupKey);
            }
        } else if app.get_page() == super::Page::Item
            && self
                .selected_item()
                .is_some_and(|item| !item.totp.is_empty())
        {
            self.ask_first(Use::ShowSetupKey);
        }
    }

    pub(super) fn can_change_editor_setup(&self) -> bool {
        let app = self.app();
        app.get_page() == super::Page::Editor
            && (!app.get_ed_setup_protected() || app.get_ed_setup_open())
    }

    pub(super) fn show_editor_setup(&self) {
        self.state.borrow_mut().showing[field::SETUP_KEY] = true;
        self.publish_lengths();
        self.app().set_ed_setup_open(true);
    }

    pub(super) fn hide_editor_setup(&self) {
        self.app().set_ed_setup_open(false);
        self.state.borrow_mut().showing[field::SETUP_KEY] = false;
        self.publish_lengths();
    }

    /// An identity's address copied, as it is written on an envelope.
    pub(super) fn copy_address(&self) {
        let address = self.app().get_d_address();
        if !address.is_empty() {
            self.copy_secret(&address, notice::TEXT_COPIED);
        }
    }

    /// "Link to a login" on a code's page: its editor, the search open.
    pub(super) fn link_from_page(&self) {
        self.use_of_item(Use::Edit);
        if self.app().get_page() == Page::Editor {
            self.app().set_ed_link_folded(false);
            self.app().set_ed_link_open(true);
            self.link_search("");
        }
    }

    /// A login's password as it is typed in the editor: how strong.
    pub(super) fn editor_strength(&self) {
        let app = self.app();
        let password = self.secret(field::ITEM_PASSWORD);
        if app.get_ed_kind() != editor::LOGIN || password.is_empty() {
            app.set_ed_bits(0);
            return;
        }
        let title = app.get_ed_title();
        let username = app.get_ed_username();
        let website = app.get_ed_website();
        let strength = health::strength(
            &password,
            &[title.as_str(), username.as_str(), website.as_str()],
        );
        let (unit, amount) = view::crack_time(strength.bits);
        app.set_ed_bits((strength.bits as i32).max(1));
        app.set_ed_crack_unit(unit);
        app.set_ed_crack_amount(amount);
        app.set_ed_crack_comparison(view::crack_comparison(strength.bits));
        app.set_ed_weakness(view::weakness_code(&strength));
    }

    // ---- the setup key ------------------------------------------------------------------

    /// The setup key as typed in the editor (secret field 15).
    pub(super) fn setup_key(&self) -> Zeroizing<String> {
        Zeroizing::new(
            self.state.borrow().secrets[field::SETUP_KEY]
                .as_str()
                .trim()
                .to_owned(),
        )
    }

    pub(super) fn set_setup_key(&self, key: &str) {
        self.with_secret(i32::try_from(field::SETUP_KEY).unwrap_or(0), |buffer| {
            buffer.set(key);
        });
    }

    /// The setup key changed (typed, pasted, scanned): an empty title takes the service's
    /// name, an authenticator's account its account, and the live code follows.
    pub(super) fn setup_key_edited(&self) {
        let key = self.setup_key();
        let app = self.app();
        if let Ok(totp) = Totp::parse(&key) {
            app.set_ed_counter(totp.is_counter_based());
        }
        let names = vault_core::totp::names(&key);
        if app.get_ed_title().trim().is_empty() && !app.get_ed_linked() {
            let title = if names.issuer.is_empty() {
                names.account.as_str()
            } else {
                names.issuer.as_str()
            };
            app.set_ed_title(title.into());
        }
        if app.get_ed_username().trim().is_empty() && app.get_ed_kind() == editor::AUTHENTICATOR {
            app.set_ed_username(names.account.as_str().into());
        }
        self.note_code_names(&names);
        self.editor_site_icon();
        self.tick_editor_code();
    }

    /// An authenticator's notes keep whose code it is, as its link named them (scanned,
    /// pasted or typed): the service (issuer) and the account, one line each, in the person's
    /// language (the desktop's words, `Messages.code-note-label`). A login linked to it shows
    /// its own title and username instead, so these stay with the code. The lines written for
    /// the key as it was before are taken out first (a link typed by hand names its issuer a
    /// letter at a time), and a line already in the notes isn't added twice.
    pub(super) fn note_code_names(&self, names: &vault_core::totp::TotpNames) {
        let app = self.app();
        if app.get_ed_kind() != editor::AUTHENTICATOR {
            return;
        }
        let words = app.global::<crate::ui::Messages>();
        let lines: Vec<String> = [
            (words.invoke_code_note_label(0), names.issuer.as_str()),
            (words.invoke_code_note_label(1), names.account.as_str()),
        ]
        .iter()
        .map(|(label, value)| view::code_note_line(label, value))
        .filter(|line| !line.is_empty())
        .collect();
        let before = std::mem::take(&mut self.state.borrow_mut().code_note_lines);
        let old = app.get_ed_notes().to_string();
        let mut kept: Vec<&str> = old
            .lines()
            .filter(|line| !before.iter().any(|written| written == line.trim()))
            .collect();
        while kept.last().is_some_and(|line| line.trim().is_empty()) {
            kept.pop();
        }
        let mut notes = kept.join("\n");
        let mut written = Vec::new();
        for line in lines {
            if notes.lines().any(|existing| existing.trim() == line) {
                continue;
            }
            if !notes.is_empty() {
                notes.push('\n');
            }
            notes.push_str(&line);
            written.push(line);
        }
        self.state.borrow_mut().code_note_lines = written;
        if notes != old {
            app.set_ed_notes(notes.into());
        }
    }

    /// The code the editor's setup key makes now, with its seconds and settings (nothing
    /// while it isn't a key).
    pub(super) fn tick_editor_code(&self) {
        let app = self.app();
        let key = self.setup_key();
        let totp = (!key.is_empty()).then(|| Totp::parse(&key).ok()).flatten();
        let Some(totp) = totp else {
            app.set_ed_code(SharedString::new());
            return;
        };
        let (code, left) = totp.now();
        app.set_ed_code(super::grouped(&code).into());
        app.set_ed_code_left(if totp.is_counter_based() {
            0
        } else {
            i32::try_from(left).unwrap_or(0)
        });
        app.set_ed_code_period(i32::try_from(totp.period()).unwrap_or(30));
        app.set_ed_code_digits(i32::try_from(totp.digits()).unwrap_or(6));
        app.set_ed_code_algorithm(algorithm_name(&totp).into());
    }

    /// A key read from a QR code by the phone's scanner goes into the setup key.
    pub(super) fn code_into_editor(&self, text: &str) {
        if !self.can_change_editor_setup() {
            return;
        }
        self.set_setup_key(text);
        self.set_error(error::NONE, "");
    }

    // ---- an identity's details ----------------------------------------------------------

    /// The editor opened on `item` (or a new one): an identity's details in their places.
    pub(super) fn edit_fields_from(&self, item: Option<&ItemData>) {
        let own = own_kind(self.app().get_ed_kind());
        {
            let mut state = self.state.borrow_mut();
            state.edit_fields = match (item, own) {
                (Some(item), Some(kind)) => {
                    let mut shaped = item.clone();
                    shaped.kind = kind;
                    own_layout(&shaped)
                }
                (None, Some(kind)) => own_layout(&ItemData::new(kind, "")),
                (Some(item), None) => extra_fields::extra_fields_of(item),
                (None, None) => Vec::new(),
            };
            state.id_layout = own;
        }
        self.app().set_ed_id_concealed(ModelRc::new(VecModel::from(
            item.map_or([false; identity::FIELDS.len()], identity::hidden_details)
                .to_vec(),
        )));
        self.app().set_ed_documents_br(
            item.is_some_and(|item| identity::get(item, identity::DOCUMENTS_OF) == "BR"),
        );
        self.end_hidden_edit();
        self.show_edit_fields();
    }

    /// A new item turned into another kind: what was typed in its password field goes (it means
    /// something else in each kind); an identity gets its details (and loses them, left empty,
    /// when it turns into something else).
    pub(super) fn editor_kind_changed(&self) {
        // A secret typed for one kind never moves into another's field: the item's password
        // field is a login's password and a card's PIN.
        self.clear_fields(&[super::field::ITEM_PASSWORD]);
        self.app().set_ed_password(SharedString::new());
        let wanted = own_kind(self.app().get_ed_kind());
        let laid_out = self.state.borrow().id_layout;
        if wanted == laid_out {
            return;
        }
        self.end_hidden_edit();
        {
            let mut state = self.state.borrow_mut();
            if let Some(old) = laid_out {
                state
                    .edit_fields
                    .retain(|f| !extra_fields::is_own(old, &f.name) || !f.value.is_empty());
            }
            if let Some(kind) = wanted {
                let mut item = ItemData::new(kind, "");
                item.custom_fields = std::mem::take(&mut state.edit_fields);
                state.edit_fields = own_layout(&item);
            }
            state.id_layout = wanted;
        }
        if matches!(wanted, Some(ItemKind::Identity | ItemKind::BankAccount)) {
            // Most identities and accounts kept here are Brazilian ones; another country is
            // one tap away.
            self.app().set_ed_documents_br(true);
        }
        self.show_edit_fields();
    }

    pub(super) fn clear_edit_fields(&self) {
        self.end_hidden_edit();
        {
            let mut state = self.state.borrow_mut();
            for field in &mut state.edit_fields {
                field.value.zeroize();
            }
            state.edit_fields.clear();
            state.id_layout = None;
            state.field_asking = None;
        }
        let app = self.app();
        app.set_ed_id_fields(ModelRc::default());
        app.set_ed_fields(ModelRc::default());
    }

    /// The details on screen: a hidden one's value never goes into the screens' model.
    pub(super) fn show_edit_fields(&self) {
        let (rows, active) = {
            let state = self.state.borrow();
            let rows: Vec<EditField> = state
                .edit_fields
                .iter()
                .map(|f| EditField {
                    name: f.name.as_str().into(),
                    value: if f.sensitive {
                        SharedString::new()
                    } else {
                        f.value.as_str().into()
                    },
                    hidden: f.sensitive,
                    length: if f.sensitive {
                        i32::try_from(f.value.chars().count()).unwrap_or(i32::MAX)
                    } else {
                        0
                    },
                })
                .collect();
            let active = state
                .hidden_active
                .and_then(|i| i32::try_from(i).ok())
                .unwrap_or(-1);
            (rows, active)
        };
        self.show_extra_fields(&rows);
        let app = self.app();
        app.set_ed_id_fields(ModelRc::new(VecModel::from(rows)));
        app.set_ed_hidden_active(active);
    }

    /// A plain detail typed: kept in Rust at once (the field keeps its own text).
    pub(super) fn id_field_edited(&self, index: i32, text: &str) {
        let mut state = self.state.borrow_mut();
        if let Some(field) = usize::try_from(index)
            .ok()
            .and_then(|i| state.edit_fields.get_mut(i))
            .filter(|f| !f.sensitive)
        {
            field.value = text.to_owned();
        }
    }

    /// A hidden detail tapped (or its eye): it becomes the one typed in secret field 16; its
    /// eye shows it only after the phone's check (`each_use`).
    pub(super) fn id_hidden_edit(&self, index: i32, show: bool) {
        self.hidden_edit_now(index, false);
        if show && self.state.borrow().hidden_active == usize::try_from(index).ok() {
            self.show_hidden_field();
        }
    }

    /// The hidden detail at `index` becomes the one typed in secret field 16, shown when
    /// `show` (its check passed).
    pub(super) fn hidden_edit_now(&self, index: i32, show: bool) {
        let Some(i) = usize::try_from(index).ok().filter(|&i| {
            self.state
                .borrow()
                .edit_fields
                .get(i)
                .is_some_and(|f| f.sensitive)
        }) else {
            return;
        };
        let value = Zeroizing::new(self.state.borrow().edit_fields[i].value.clone());
        // Not yet the active one: what is set now isn't typed into the one before.
        self.state.borrow_mut().hidden_active = None;
        self.with_secret(i32::try_from(field::HIDDEN_FIELD).unwrap_or(0), |buffer| {
            buffer.set(&value);
        });
        {
            let mut state = self.state.borrow_mut();
            state.hidden_active = Some(i);
            state.showing[field::HIDDEN_FIELD] = show;
        }
        self.publish_lengths();
        self.show_edit_fields();
    }

    /// What was typed in the hidden field goes into the detail it belongs to at once.
    pub(super) fn hidden_field_typed(&self) {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let typed = state.secrets[field::HIDDEN_FIELD].as_str().to_owned();
        if let Some(field) = state
            .hidden_active
            .and_then(|i| state.edit_fields.get_mut(i))
        {
            field.value.zeroize();
            field.value = typed;
        }
    }

    pub(super) fn end_hidden_edit(&self) {
        {
            let mut state = self.state.borrow_mut();
            state.hidden_active = None;
            state.secrets[field::HIDDEN_FIELD].clear();
            state.carets[field::HIDDEN_FIELD] = 0;
            state.showing[field::HIDDEN_FIELD] = false;
        }
        self.publish_lengths();
        self.app().set_ed_hidden_active(-1);
    }

    /// The details as the identity keeps them, whose documents they are among them, then
    /// its extra fields as edited.
    pub(super) fn identity_fields_into(&self, item: &mut ItemData) {
        let from = self.extra_from();
        let fields = {
            let state = self.state.borrow();
            let mut fields = state.edit_fields[..from].to_vec();
            fields.extend(extra_fields::kept(&state.edit_fields[from..]));
            fields
        };
        item.custom_fields = fields;
        identity::set_hidden_details(item, self.app().get_ed_id_concealed().iter());
        identity::set(
            item,
            identity::DOCUMENTS_OF,
            if self.app().get_ed_documents_br() {
                "BR"
            } else {
                ""
            },
        );
        identity::tidy(item);
    }

    /// "Fill in": the CEP (and only it) asked of ViaCEP off the screen's thread.
    pub(super) fn cep_fill(&self) {
        let index = identity::FIELDS
            .iter()
            .position(|(name, _)| *name == identity::POSTAL_CODE)
            .unwrap_or(0);
        let cep = self
            .state
            .borrow()
            .edit_fields
            .get(index)
            .map(|f| f.value.clone())
            .unwrap_or_default();
        if postal_code::digits(&cep).is_none() {
            return self.set_error(error::NOT_A_CEP, "");
        }
        let lookup = self.state.borrow().postal_lookup;
        self.set_error(error::NONE, "");
        self.app().set_ed_cep_busy(true);
        self.run_quietly(move || lookup(&cep), |c, found| c.cep_found(found));
    }

    /// The address found: it fills only the empty fields, the person checks the rest.
    fn cep_found(&self, found: Result<Address, LookupError>) {
        let app = self.app();
        app.set_ed_cep_busy(false);
        if self.state.borrow().id_layout != Some(ItemKind::Identity)
            || app.get_page() != Page::Editor
        {
            return; // the editor closed or turned into another kind meanwhile
        }
        let address = match found {
            Ok(address) => address,
            Err(LookupError::NotACep) => return self.set_error(error::NOT_A_CEP, ""),
            Err(LookupError::Unknown) => return self.set_error(error::CEP_UNKNOWN, ""),
            Err(LookupError::Service(why)) => return self.set_error(error::CEP_SERVICE, &why),
        };
        {
            let mut state = self.state.borrow_mut();
            for (name, value) in [
                (identity::ADDRESS, &address.street),
                (identity::NEIGHBOURHOOD, &address.neighbourhood),
                (identity::CITY, &address.city),
                (identity::REGION, &address.state),
                (identity::COMPLEMENT, &address.complement),
            ] {
                if let Some(field) = state
                    .edit_fields
                    .iter_mut()
                    .find(|f| f.name == name)
                    .filter(|f| f.value.trim().is_empty())
                {
                    field.value = value.trim().to_owned();
                }
            }
        }
        self.end_hidden_edit();
        self.show_edit_fields();
        self.notify(notice::CEP_FILLED, "");
    }

    /// Stand-in for the CEP look-up (tests).
    #[cfg(test)]
    pub(crate) fn set_postal_lookup(&self, lookup: PostalLookup) {
        self.state.borrow_mut().postal_lookup = lookup;
    }

    // ---- an SSH key ---------------------------------------------------------------------

    /// The editor's eye on the private key: shown after the phone's check (every time), the
    /// key comes into its field to be read or edited; hidden again, what the field holds is
    /// taken in and the field emptied.
    pub(super) fn ssh_toggle_private(&self) {
        if self.app().get_ed_ssh_private_open() {
            if self.commit_private_text() {
                self.close_private_text();
            }
            return;
        }
        self.ask_first(Use::EditPrivateKey);
    }

    pub(super) fn ssh_show_private_now(&self) {
        let app = self.app();
        if app.get_page() != Page::Editor || app.get_ed_kind() != editor::SSH {
            return;
        }
        let text = self
            .state
            .borrow()
            .editor_ssh
            .as_ref()
            .map(|key| SharedString::from(key.as_str()))
            .unwrap_or_default();
        app.set_ed_ssh_private_text(text);
        app.set_ed_ssh_private_open(true);
    }

    pub(super) fn close_private_text(&self) {
        let app = self.app();
        app.set_ed_ssh_private_open(false);
        app.set_ed_ssh_private_text(SharedString::new());
    }

    /// What the private key's field holds, taken in as the key (it may be edited or pasted
    /// over). `false` when it isn't one (the error says why) or it waits for its passphrase.
    pub(super) fn commit_private_text(&self) -> bool {
        let app = self.app();
        let text = Zeroizing::new(app.get_ed_ssh_private_text().trim().to_owned());
        let shown = app.get_ed_ssh_private_open();
        if !shown && text.is_empty() {
            return true;
        }
        let same = self
            .state
            .borrow()
            .editor_ssh
            .as_ref()
            .is_some_and(|key| key.trim() == text.as_str());
        if same {
            return true;
        }
        if text.is_empty() {
            // Emptied on purpose: the item keeps no key.
            self.state.borrow_mut().editor_ssh = None;
            self.show_editor_key("", "", "");
            return true;
        }
        self.set_editor_key(text);
        app.get_error_code() == error::NONE && self.state.borrow().ssh_pending.is_none()
    }

    /// Copy beside the editor's public key (0), fingerprint (1) or `ssh` command (2).
    pub(super) fn ssh_copy(&self, which: i32) {
        let app = self.app();
        let text = match which {
            0 => app.get_ed_ssh_public().to_string(),
            1 => app.get_ed_ssh_fingerprint().to_string(),
            _ => ssh::command(
                app.get_ed_username().trim(),
                app.get_ed_ssh_host().trim(),
                app.get_ed_ssh_port().trim(),
            ),
        };
        if !text.is_empty() && clipboard::copy_plain(&text).is_ok() {
            self.notify(notice::COPIED_PLAIN, "");
        }
    }

    /// Where an SSH key connects, kept as its Host and Port fields.
    pub(super) fn connection_into(&self, item: &mut ItemData) {
        let app = self.app();
        for (name, value) in [
            (ssh::HOST_FIELD, app.get_ed_ssh_host()),
            (ssh::PORT_FIELD, app.get_ed_ssh_port()),
        ] {
            let value = value.trim();
            match item.custom_fields.iter().position(|f| f.name == name) {
                Some(at) if value.is_empty() => {
                    item.custom_fields.remove(at);
                }
                Some(at) => item.custom_fields[at].value = value.to_owned(),
                None if value.is_empty() => {}
                None => item.custom_fields.push(CustomField {
                    name: name.to_owned(),
                    value: value.to_owned(),
                    sensitive: false,
                }),
            }
        }
    }

    // ---- a code linked to a login -------------------------------------------------------

    /// A row of a list of items, as the item list shows it.
    pub(super) fn item_row(&self, item: &ItemSummary, leaked: bool) -> ItemRow {
        let detail = if view::needs_detail_check(item.kind) {
            String::new()
        } else {
            [&item.username, &item.card_hint, &item.url]
                .into_iter()
                .find(|text| !text.is_empty())
                .cloned()
                .unwrap_or_default()
        };
        let (glyph, glyph_color, glyph_bg) = super::icons::look_of(&item.icon_url);
        // A bank account: its bank's monogram in its colour.
        let bank = (item.kind == ItemKind::BankAccount)
            .then(|| view::bank_look(&item.bank))
            .flatten();
        let site = view::bank_icon_site(&item.url, bank.as_ref());
        let (icon, has_icon) = self.picture_with_apps(site, &item.icon_url, &item.signed_apps);
        ItemRow {
            brand: view::brand_mark(item.card_brand),
            glyph,
            glyph_color,
            glyph_bg,
            http: super::icons::plain_http(&item.url),
            icon,
            has_icon,
            title: item.title.as_str().into(),
            detail: detail.into(),
            initial: match &bank {
                Some(look) => look.monogram.as_str().into(),
                None if item.kind == ItemKind::BankAccount => SharedString::new(),
                None => super::initial(&item.title),
            },
            tint: match bank.as_ref().and_then(|look| look.colour) {
                Some((r, g, b)) => slint::Color::from_rgb_u8(r, g, b),
                None => super::tint(
                    item.kind,
                    if item.url.is_empty() {
                        &item.title
                    } else {
                        &item.url
                    },
                ),
            },
            kind: super::kind_index(item.kind),
            favorite: item.favorite,
            locked: item.locked,
            leaked,
        }
    }

    /// The logins that match what is typed (its name, site or username), to link the code to.
    pub(super) fn link_search(&self, text: &str) {
        let words = text.trim().to_lowercase();
        let editing = self.state.borrow().editing;
        let mut found: Vec<ItemSummary> = self
            .state
            .borrow()
            .vault
            .as_ref()
            .and_then(|vault| vault.summaries().ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|s| {
                s.kind == ItemKind::Login
                    && s.is_active()
                    && Some(s.id) != editing
                    // Another code of its own, with no password, isn't a login to link to.
                    && (s.has_password || !s.has_totp)
                    && (words.is_empty()
                        || s.title.to_lowercase().contains(&words)
                        || s.username.to_lowercase().contains(&words)
                        || s.url.to_lowercase().contains(&words))
            })
            .collect();
        found.sort_by_key(|s| s.title.to_lowercase());
        found.truncate(LINK_ROWS);
        let rows: Vec<ItemRow> = found.iter().map(|s| self.item_row(s, false)).collect();
        self.state.borrow_mut().link_rows = found.iter().map(|s| s.id).collect();
        self.app()
            .set_ed_link_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    /// A login picked from the search: the code will live in it, which gives the title, the
    /// site and the icon.
    pub(super) fn link_pick(&self, index: i32) {
        let Some(id) = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().link_rows.get(i).copied())
        else {
            return;
        };
        let login = {
            let state = self.state.borrow();
            state.vault.as_ref().and_then(|v| v.get_item(&id).ok())
        };
        let Some(login) = login else {
            return;
        };
        let app = self.app();
        {
            let mut state = self.state.borrow_mut();
            state.link_to = Some(id);
            state.replace_code = false;
        }
        app.set_ed_linked(true);
        app.set_ed_link_open(false);
        app.set_ed_linked_title(login.title.as_str().into());
        let site = login
            .urls
            .first()
            .map(|url| url.split_once("://").map_or(url.as_str(), |(_, rest)| rest))
            .map(|rest| rest.split('/').next().unwrap_or_default().to_owned())
            .unwrap_or_default();
        app.set_ed_linked_subtitle(
            match (login.username.is_empty(), site.is_empty()) {
                (false, false) => format!("{} · {site}", login.username),
                (false, true) => login.username.clone(),
                _ => site,
            }
            .into(),
        );
        let website = login.urls.first().cloned().unwrap_or_default();
        let (icon, has_icon) = self.picture_with_apps(&website, &login.icon_url, &login.urls);
        let (glyph, glyph_color, glyph_bg) = super::icons::look_of(&login.icon_url);
        app.set_ed_linked_icon(icon);
        app.set_ed_linked_has_icon(has_icon);
        app.set_ed_linked_initial(super::initial(&login.title));
        app.set_ed_linked_tint(super::tint(
            login.kind,
            if website.is_empty() {
                &login.title
            } else {
                &website
            },
        ));
        app.set_ed_linked_glyph(glyph);
        app.set_ed_linked_glyph_color(glyph_color);
        app.set_ed_linked_glyph_bg(glyph_bg);
        app.set_ed_title(login.title.as_str().into());
        app.set_ed_link_rows(ModelRc::default());
        self.editor_site_icon();
        self.set_error(error::NONE, "");
    }

    pub(super) fn link_clear(&self) {
        {
            let mut state = self.state.borrow_mut();
            state.link_to = None;
            state.link_rows.clear();
            state.replace_code = false;
        }
        let app = self.app();
        app.set_ed_linked(false);
        app.set_ed_link_open(false);
        app.set_ed_linked_title(SharedString::new());
        app.set_ed_linked_subtitle(SharedString::new());
        app.set_ed_link_search(SharedString::new());
        app.set_ed_link_rows(ModelRc::default());
    }

    /// Saving a code linked to a login: the key goes into the login (asking before it
    /// replaces the one the login has), and the code's own item, when there was one, goes to
    /// the trash. `false` when nothing was saved (asked first, or refused).
    pub(super) fn save_linked(&self, login_id: ItemId, totp: &str) {
        let editing = self.state.borrow().editing;
        let login = {
            let state = self.state.borrow();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            match vault.get_item(&login_id) {
                Ok(login)
                    if login.is_locked()
                        || vault.needs_unlock_to_store(&login)
                        || self.check_for(vault, &login) != 0 =>
                {
                    drop(state);
                    return self.set_error(error::LINK_LOCKED, "");
                }
                Ok(login) => login,
                Err(err) => {
                    drop(state);
                    return self.set_error(error::NOT_SAVED, &err.to_string());
                }
            }
        };
        let mut login = login;
        if !login.totp.trim().is_empty()
            && login.totp.trim() != totp
            && !self.state.borrow().replace_code
        {
            self.app().invoke_ask(sheet::REPLACE_CODE);
            return;
        }
        self.state.borrow_mut().replace_code = false;
        login.totp = totp.to_owned();
        login.touch();
        let stored = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_mut() else {
                return;
            };
            vault
                .update_item(&login_id, &login)
                .and_then(|()| match editing {
                    Some(id) => vault.trash_item(&id),
                    None => Ok(()),
                })
        };
        if let Err(err) = stored {
            return self.set_error(error::NOT_SAVED, &err.to_string());
        }
        if !self.save() {
            return;
        }
        {
            let mut state = self.state.borrow_mut();
            state.selected = Some(login_id);
            state.editing = Some(login_id);
            state.show_password = false;
            state.show_card = false;
            state.show_card_code = false;
            state.show_note = false;
        }
        self.close_editor();
        self.notify(notice::CODE_LINKED, &login.title);
    }

    /// Replacing another login's key needs a fresh check after confirmation.
    pub(super) fn replace_code_confirmed(&self) {
        let target = self.state.borrow().link_to;
        if let Some(id) = target {
            self.ask_first(Use::ReplaceSetupKey(id));
        }
    }

    pub(super) fn replace_code_now(&self, id: ItemId) {
        if self.state.borrow().link_to != Some(id) {
            return;
        }
        self.state.borrow_mut().replace_code = true;
        self.save_item();
        self.state.borrow_mut().replace_code = false;
    }
}
