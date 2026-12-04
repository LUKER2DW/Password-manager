//! The editor's sections (M11 U18): the setup key (secret field 22) and the code it makes, a QR
//! code read into it, an identity's own details and the CEP look-up, an SSH key's connection
//! and its private key shown to be edited, an authenticator linked to a login.

use std::rc::Rc;

use slint::{ComponentHandle, Image, Model, ModelRc, SharedString, VecModel};
use vault_core::{
    CustomField, ItemData, ItemId, ItemKind, identity, ssh,
    totp::{Totp, TotpAlgorithm},
};
use vault_platform::postal_code::{Address, LookupError};
use zeroize::Zeroizing;

use super::{Controller, JobResult, confirm, error, field, notice};
use crate::{
    ui::{ItemRow, LinkedApp},
    view,
};

/// The Android apps among a login's addresses, as the item page and the editor show them.
pub(super) fn app_rows(
    urls: &[String],
    icon: impl Fn(&str) -> Option<Image>,
) -> ModelRc<LinkedApp> {
    let rows: Vec<LinkedApp> = view::linked_apps(urls)
        .into_iter()
        .map(|row| {
            let image = icon(&row.address);
            LinkedApp {
                package: row.package.into(),
                confirmed: row.confirmed,
                address: row.address.into(),
                has_icon: image.is_some(),
                icon: image.unwrap_or_default(),
            }
        })
        .collect();
    ModelRc::from(Rc::new(VecModel::from(rows)))
}

/// How many logins the link search lists at once.
const LINK_ROWS: usize = 8;

/// The look-up of a CEP: ViaCEP, or a stand-in the tests give (they never reach the network).
pub(crate) type PostalLookup = fn(&str) -> Result<Address, LookupError>;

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

/// The kind whose own details lead the editor's fields, for editor kind `editor_kind`: an
/// identity's or a bank account's.
pub(super) fn own_kind(editor_kind: i32) -> Option<ItemKind> {
    match editor_kind {
        view::EDITOR_IDENTITY => Some(ItemKind::Identity),
        view::EDITOR_BANK => Some(ItemKind::BankAccount),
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

/// Whether `name` is one of `kind`'s own details.
fn is_own(kind: ItemKind, name: &str) -> bool {
    match kind {
        ItemKind::Identity => identity::is_reserved(name),
        ItemKind::BankAccount => vault_core::bank::is_reserved(name),
        _ => false,
    }
}

/// The item's own details first, every one its kind offers in order, then its other fields.
pub(super) fn own_layout(item: &ItemData) -> Vec<CustomField> {
    match item.kind {
        ItemKind::BankAccount => vault_core::bank::layout(item),
        ItemKind::Identity => identity_layout(item),
        _ => item.custom_fields.clone(),
    }
}

/// The details of an SSH key's connection kept as named fields.
pub(super) fn is_connection_field(name: &str) -> bool {
    name == ssh::HOST_FIELD || name == ssh::PORT_FIELD
}

impl Controller {
    /// The editor's Android app typed by package name, added to its rows (once): saved without
    /// a certificate, so the phone fills it only after a login is saved from that app there.
    /// `false` when it isn't a package name (the field says so).
    pub(super) fn editor_add_app(&self) -> bool {
        let app = self.app();
        let typed = app.get_ed_new_app();
        if typed.trim().is_empty() {
            return true;
        }
        let Some(address) = vault_core::app_address::package_only(&typed) else {
            self.set_error(error::BAD_APP_PACKAGE, "");
            return false;
        };
        let mut rows: Vec<LinkedApp> = app.get_ed_apps().iter().collect();
        let package = typed.trim();
        if !rows.iter().any(|row| row.package == package) {
            rows.push(LinkedApp {
                package: package.into(),
                confirmed: false,
                address: address.into(),
                ..LinkedApp::default()
            });
        }
        app.set_ed_apps(ModelRc::from(Rc::new(VecModel::from(rows))));
        app.set_ed_new_app(SharedString::new());
        app.set_ed_adding_app(false);
        if app.get_error_code() == error::BAD_APP_PACKAGE {
            self.set_error(error::NONE, "");
        }
        true
    }

    /// Takes one Android app out of the editor's rows (saved with the item).
    pub(super) fn editor_remove_app(&self, index: i32) {
        let app = self.app();
        let mut rows: Vec<LinkedApp> = app.get_ed_apps().iter().collect();
        if let Some(index) = usize::try_from(index).ok().filter(|i| *i < rows.len()) {
            rows.remove(index);
            app.set_ed_apps(ModelRc::from(Rc::new(VecModel::from(rows))));
        }
    }

    // ---- the setup key ----------------------------------------------------------------

    pub(super) fn can_change_editor_setup(&self) -> bool {
        let app = self.app();
        app.get_panel() == super::Panel::Editor
            && (!app.get_ed_setup_protected() || app.get_ed_setup_open())
    }

    pub(super) fn hide_editor_setup(&self) {
        self.app().set_ed_setup_open(false);
        self.showing.set_row_data(field::SETUP_KEY, false);
        self.refresh_shown(field::SETUP_KEY);
        self.refresh_capture();
    }

    pub(super) fn ask_editor_setup(&self) {
        let app = self.app();
        let id = self.state.borrow().editing.flatten();
        if app.get_panel() == super::Panel::Editor
            && app.get_ed_setup_protected()
            && !app.get_ed_setup_open()
            && let Some(id) = id
        {
            self.ask_setup_key(id, super::SetupAction::Editor, &app.get_ed_title());
        }
    }

    pub(super) fn ask_setup_key(&self, id: ItemId, action: super::SetupAction, title: &str) {
        let visit = self.state.borrow().detail_visit;
        self.state.borrow_mut().setup_request = Some(super::SetupRequest { id, visit, action });
        self.clear_secret(field::REPROMPT);
        let kind = if action == super::SetupAction::ReplaceLinked {
            confirm::kind::REPLACE_CODE
        } else {
            confirm::kind::SETUP_KEY
        };
        self.ask_confirm(kind, 0, title);
    }

    pub(super) fn cancel_setup_request(&self) {
        let pending = self.state.borrow_mut().setup_request.take().is_some();
        if pending {
            self.state.borrow_mut().confirm_pending = None;
            self.app().set_confirm_kind(super::confirm::kind::NONE);
            self.clear_secret(field::REPROMPT);
        }
    }

    pub(super) fn setup_key_check(&self) {
        let Some(request) = self.state.borrow().setup_request else {
            return;
        };
        let app = self.app();
        if app.get_guard_hello_on() {
            self.unlock_secrets_hello(super::AfterUnlock::SetupKey(request));
        } else if app.get_detail_check() == 0 && app.get_quick_unlock_on() {
            self.verify_master_guard_hello(super::AfterUnlock::SetupKey(request));
        } else if self.state.borrow().secrets[field::REPROMPT].is_empty() {
            self.set_error(error::SECRETS_LOCKED, "");
        } else {
            self.unlock_secrets(super::AfterUnlock::SetupKey(request));
        }
    }

    pub(super) fn history_value_is_setup_key(
        &self,
        item: &ItemData,
        version: i32,
        value: i32,
    ) -> bool {
        usize::try_from(version)
            .ok()
            .and_then(|index| item.versions.get(index))
            .and_then(|version| {
                usize::try_from(value).ok().and_then(|index| {
                    view::version_values(&version.item, item)
                        .into_iter()
                        .nth(index)
                })
            })
            .is_some_and(|value| value.code == 6)
    }

    pub(super) fn setup_key_unlocked(
        &self,
        mut session: super::Session,
        request: super::SetupRequest,
        upgraded: bool,
        how: &str,
    ) {
        self.clear_secret(field::REPROMPT);
        let app = self.app();
        let valid = {
            let mut state = self.state.borrow_mut();
            if !state.secrets_open && !state.detail_guard_only {
                session.vault.lock_secrets();
            }
            state.session = Some(session);
            state.guard_attempts = 0;
            state.setup_request.take() == Some(request) && state.detail_visit == request.visit
        };
        if upgraded && !self.save_vault() {
            return;
        }
        let kind = if request.action == super::SetupAction::ReplaceLinked {
            confirm::kind::REPLACE_CODE
        } else {
            confirm::kind::SETUP_KEY
        };
        if !valid || app.get_confirm_kind() != kind {
            return;
        }
        self.state.borrow_mut().confirm_pending = None;
        app.set_confirm_kind(super::confirm::kind::NONE);
        self.set_error(error::NONE, "");
        self.item_lock_opened(how);
        match request.action {
            super::SetupAction::ReplaceLinked
                if app.get_panel() == super::Panel::Editor
                    && self.state.borrow().link_to == Some(request.id) =>
            {
                self.state.borrow_mut().confirm_yes = Some(confirm::kind::REPLACE_CODE);
                self.save_item();
                self.state.borrow_mut().confirm_yes = None;
            }
            super::SetupAction::Editor
                if app.get_panel() == super::Panel::Editor
                    && self.state.borrow().editing.flatten() == Some(request.id)
                    && app.get_ed_setup_protected() =>
            {
                let length = self.state.borrow().secrets[field::SETUP_KEY].char_count() as i32;
                self.lengths.set_row_data(field::SETUP_KEY, length);
                self.carets.set_row_data(field::SETUP_KEY, length);
                self.showing.set_row_data(field::SETUP_KEY, true);
                self.refresh_shown(field::SETUP_KEY);
                app.set_ed_setup_open(true);
            }
            super::SetupAction::History { version, value }
                if app.get_panel() == super::Panel::Detail =>
            {
                if let Some((id, item)) = self.selected_item()
                    && id == request.id
                    && self.history_value_is_setup_key(&item, version, value)
                {
                    self.show_version_value(&item, version, value);
                }
            }
            _ => {}
        }
    }

    /// The setup key as typed in the editor (secret field 22).
    pub(super) fn setup_key(&self) -> Zeroizing<String> {
        Zeroizing::new(
            self.state.borrow().secrets[field::SETUP_KEY]
                .as_str()
                .trim()
                .to_owned(),
        )
    }

    pub(super) fn set_setup_key(&self, key: &str) {
        self.edit_secret(field::SETUP_KEY as i32, |buffer| {
            buffer.set(key);
        });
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
        app.set_ed_code(SharedString::from(view::group_code(&code)));
        app.set_ed_code_left(i32::try_from(left).unwrap_or(0));
        app.set_ed_code_period(i32::try_from(totp.period()).unwrap_or(30));
        app.set_ed_code_digits(i32::try_from(totp.digits()).unwrap_or(6));
        app.set_ed_code_algorithm(SharedString::from(match totp.algorithm() {
            TotpAlgorithm::Sha1 => "SHA-1",
            TotpAlgorithm::Sha256 => "SHA-256",
            TotpAlgorithm::Sha512 => "SHA-512",
        }));
    }

    /// The QR button beside the setup key: the clipboard's picture (a screenshot of the
    /// site's QR code) when it holds one, else a picture file.
    pub(super) fn editor_qr_read(&self) {
        if !self.can_change_editor_setup() {
            return;
        }
        match vault_platform::clipboard::paste_picture(8000) {
            Some((width, height, pixels)) => {
                self.use_code_found(crate::qr::key_in_pixels(width, height, &pixels), None);
            }
            None => self.code_from_picture(),
        }
    }

    /// A key read from a QR code while the editor is open goes into its setup key (and names
    /// an untitled item after its service).
    pub(super) fn code_into_editor(&self, text: &str) {
        if !self.can_change_editor_setup() {
            return;
        }
        let app = self.app();
        self.set_setup_key(text);
        let names = vault_core::totp::names(text);
        if app.get_ed_title().trim().is_empty() && !app.get_ed_linked() {
            let title = if names.issuer.is_empty() {
                names.account.as_str()
            } else {
                names.issuer.as_str()
            };
            app.set_ed_title(SharedString::from(title));
        }
        if app.get_ed_username().trim().is_empty()
            && app.get_ed_kind() == view::EDITOR_AUTHENTICATOR
        {
            app.set_ed_username(SharedString::from(names.account.as_str()));
        }
        self.note_code_names(&names);
        self.tick_editor_code();
        self.set_error(error::NONE, "");
    }

    /// An authenticator's notes keep whose code it is, as its link named them: the service
    /// (issuer) and the account, one line each, in the person's language. A login linked to it
    /// shows its own title and username instead, so these stay with the code. Lines already in
    /// the notes aren't added twice.
    pub(super) fn note_code_names(&self, names: &vault_core::totp::TotpNames) {
        let app = self.app();
        if app.get_ed_kind() != view::EDITOR_AUTHENTICATOR {
            return;
        }
        let words = app.global::<crate::ui::Messages>();
        let mut notes = app.get_ed_notes().to_string();
        for (label, value) in [
            (words.invoke_code_note_label(0), names.issuer.as_str()),
            (words.invoke_code_note_label(1), names.account.as_str()),
        ] {
            let line = view::code_note_line(&label, value);
            if line.is_empty() || notes.lines().any(|existing| existing.trim() == line) {
                continue;
            }
            if !notes.is_empty() && !notes.ends_with('\n') {
                notes.push('\n');
            }
            notes.push_str(&line);
        }
        app.set_ed_notes(SharedString::from(notes));
    }

    // ---- an identity's own details --------------------------------------------------------

    /// A new item turned into another kind: an identity or a bank account gets its details
    /// (and loses those left empty when it turns into something else).
    pub(super) fn editor_kind_changed(&self) {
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
                    .retain(|f| !is_own(old, &f.name) || !f.value.is_empty());
            }
            if let Some(kind) = wanted {
                let mut item = ItemData::new(kind, "");
                item.custom_fields = std::mem::take(&mut state.edit_fields);
                state.edit_fields = own_layout(&item);
            }
            state.id_layout = wanted;
        }
        self.show_edit_fields();
    }

    /// "Fill in from the CEP": the CEP (and only it) asked of ViaCEP off the UI thread.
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
        if vault_platform::postal_code::digits(&cep).is_none() {
            self.set_error(error::NOT_A_CEP, "");
            return;
        }
        let lookup = self.state.borrow().postal_lookup;
        self.app().set_ed_cep_busy(true);
        self.run_job(move || JobResult::CepLooked {
            result: lookup(&cep),
        });
    }

    /// The address found: it fills only the empty fields, the person checks the rest.
    pub(super) fn cep_found(&self, result: Result<Address, LookupError>) {
        let app = self.app();
        app.set_ed_cep_busy(false);
        if self.state.borrow().id_layout != Some(ItemKind::Identity) {
            return; // the editor closed or turned into another kind meanwhile
        }
        let address = match result {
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

    // ---- an SSH key -----------------------------------------------------------------------

    /// The private key's eye: shown, it comes into its field to be read or edited; hidden
    /// again, what the field holds is taken in and the field emptied.
    pub(super) fn ssh_toggle_private(&self) {
        let app = self.app();
        if app.get_ed_ssh_private_open() {
            if self.commit_private_text() {
                self.close_private_text();
            }
            return;
        }
        // A key already saved is shown only after the check, as on the item page; one being
        // made or pasted in a new item isn't yet anyone's secret.
        let saved_key = matches!(self.state.borrow().editing, Some(Some(_)));
        if self.state.borrow().editor_ssh.is_some()
            && saved_key
            && !self.private_key_may(super::key_use::EDIT)
        {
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
            if app.get_ed_ssh_private_open() {
                // Emptied on purpose: the item keeps no key.
                self.state.borrow_mut().editor_ssh = None;
                app.set_ed_ssh_has_key(false);
                app.set_ed_ssh_public(SharedString::new());
                app.set_ed_ssh_fingerprint(SharedString::new());
                app.set_ed_ssh_type(SharedString::new());
            }
            return true;
        }
        self.set_editor_key(text);
        app.get_error_code() == error::NONE && self.state.borrow().ssh_pending.is_none()
    }

    /// Copy beside an SSH key's public half (0), its fingerprint (1) or its `ssh` command (2).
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
        if !text.is_empty() {
            self.copy(Zeroizing::new(text), true, notice::TEXT_COPIED);
        }
    }

    /// An identity's address copied, as it is written on an envelope.
    pub(super) fn copy_identity_address(&self) {
        let Some((_, item)) = self.selected_item() else {
            return;
        };
        let address = view::identity_page(&item).address;
        if !address.is_empty() {
            self.copy(Zeroizing::new(address), true, notice::TEXT_COPIED);
        }
    }

    /// The item page's `ssh` command copied.
    pub(super) fn copy_ssh_command(&self) {
        let command = self.app().get_detail_ssh_command().to_string();
        if !command.is_empty() {
            self.copy(Zeroizing::new(command), true, notice::TEXT_COPIED);
        }
    }

    /// The item page's Connect: `ssh` started in a console window of its own, with the item's
    /// user, host and port as separate arguments (`ssh::connect_args`, never a shell's line).
    /// The key itself is not handed over: `ssh` signs with the app's SSH agent where it is set
    /// up (Settings → Security), else with the keys `ssh` finds on its own.
    pub(super) fn connect_ssh(&self) {
        let Some((_, item)) = self.selected_item_raw() else {
            return;
        };
        if item.kind != ItemKind::SshKey {
            return;
        }
        let field_of = |name: &str| {
            item.custom_fields
                .iter()
                .find(|f| f.name == name)
                .map(|f| f.value.clone())
                .unwrap_or_default()
        };
        let Some(args) = ssh::connect_args(
            &item.username,
            &field_of(ssh::HOST_FIELD),
            &field_of(ssh::PORT_FIELD),
        ) else {
            self.set_error(error::SSH_CONNECT, "");
            return;
        };
        match start_ssh(&args) {
            Ok(()) => self.set_error(error::NONE, ""),
            Err(why) => self.set_error(error::SSH_CONNECT, &why),
        }
    }

    // ---- an authenticator linked to a login -----------------------------------------------

    /// The logins that match what is typed (its name, site or username), to link the code to.
    pub(super) fn link_search(&self, text: &str) {
        let words = text.trim().to_lowercase();
        let editing = self.state.borrow().editing.flatten();
        let mut found: Vec<vault_core::ItemSummary> = self
            .state
            .borrow()
            .session
            .as_ref()
            .and_then(|s| s.vault.summaries().ok())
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
        let rows: Vec<ItemRow> = found
            .iter()
            .map(|s| {
                let visual = self.icon_for(s.kind, &s.url, &s.icon_url, &s.title);
                ItemRow {
                    title: SharedString::from(s.title.as_str()),
                    subtitle: SharedString::from(view::subtitle(s)),
                    kind: view::kind_to_int(s.kind),
                    favorite: s.favorite,
                    icon: visual.image,
                    has_icon: visual.has_image,
                    initial: visual.initial,
                    tint: visual.tint,
                    brand: 0,
                    glyph: visual.glyph,
                    glyph_color: visual.glyph_color,
                    glyph_bg: visual.glyph_bg,
                }
            })
            .collect();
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
        self.link_to(id);
    }

    pub(super) fn link_to(&self, id: ItemId) {
        let login = self
            .state
            .borrow()
            .session
            .as_ref()
            .and_then(|s| s.vault.get_item(&id).ok());
        let Some(login) = login else {
            return;
        };
        let app = self.app();
        self.state.borrow_mut().link_to = Some(id);
        app.set_ed_linked(true);
        app.set_ed_linked_title(SharedString::from(login.title.as_str()));
        let site = login
            .urls
            .first()
            .map(|url| url.split_once("://").map_or(url.as_str(), |(_, rest)| rest))
            .map(|rest| rest.split('/').next().unwrap_or_default().to_owned())
            .unwrap_or_default();
        app.set_ed_linked_subtitle(SharedString::from(
            match (login.username.is_empty(), site.is_empty()) {
                (false, false) => format!("{} · {site}", login.username),
                (false, true) => login.username.clone(),
                _ => site,
            },
        ));
        app.set_ed_title(SharedString::from(login.title.as_str()));
        app.set_ed_url(SharedString::from(
            login.urls.first().map(String::as_str).unwrap_or_default(),
        ));
        let look = view::IconLook::of_icon_url(&login.icon_url).unwrap_or_default();
        app.set_ed_glyph(look.name.as_str().into());
        app.set_ed_glyph_color(look.color);
        app.set_ed_glyph_bg(look.background);
        app.set_ed_icon_url(if look.name.is_empty() {
            SharedString::from(login.icon_url.as_str())
        } else {
            SharedString::new()
        });
        app.set_ed_link_rows(ModelRc::default());
        self.editor_site_icon();
        self.set_error(error::NONE, "");
    }

    pub(super) fn link_clear(&self) {
        self.state.borrow_mut().link_to = None;
        let app = self.app();
        app.set_ed_linked(false);
        app.set_ed_linked_title(SharedString::new());
        app.set_ed_linked_subtitle(SharedString::new());
        app.set_ed_link_search(SharedString::new());
        app.set_ed_link_rows(ModelRc::default());
    }

    /// Saving an authenticator linked to a login: the key goes into the login (asking before
    /// it replaces the one the login has), and the authenticator item itself goes to the
    /// trash when it was one already.
    pub(super) fn save_linked(&self, login_id: ItemId, totp: &str) {
        let editing = self.state.borrow().editing.flatten();
        let login = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            match session.vault.get_item(&login_id) {
                Ok(login) => {
                    if login.is_locked() || session.vault.needs_unlock_to_store(&login) {
                        drop(state);
                        return self.set_error(error::SECRETS_LOCKED, "");
                    }
                    login
                }
                Err(err) => {
                    drop(state);
                    let (code, detail) = self.core_error(&err);
                    return self.set_error(code, &detail);
                }
            }
        };
        let mut login = login;
        if !login.totp.trim().is_empty()
            && login.totp.trim() != totp
            && !self.take_confirmed(confirm::kind::REPLACE_CODE)
        {
            self.ask_setup_key(login_id, super::SetupAction::ReplaceLinked, &login.title);
            return;
        }
        login.totp = totp.to_owned();
        login.touch();
        let result = {
            let mut state = self.state.borrow_mut();
            let Some(session) = state.session.as_mut() else {
                return;
            };
            session
                .vault
                .update_item(&login_id, &login)
                .and_then(|()| match editing {
                    Some(id) => session.vault.trash_item(&id),
                    None => Ok(()),
                })
        };
        if let Err(err) = result {
            let (code, detail) = self.core_error(&err);
            return self.set_error(code, &detail);
        }
        if self.save_vault() {
            self.state.borrow_mut().selected = Some(login_id);
            self.close_editor();
            self.refresh_list();
            self.show_detail();
            self.notify(notice::CODE_LINKED, &login.title);
        }
    }
}

/// `ssh` in a console window of its own: Windows' OpenSSH client by its full path (System32,
/// never one found on `PATH` or in the working folder), the arguments passed as they are.
#[cfg(windows)]
fn start_ssh(args: &[String]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let program = std::path::Path::new(&root).join(r"System32\OpenSSH\ssh.exe");
    if !program.is_file() {
        return Err("OpenSSH".into());
    }
    std::process::Command::new(&program)
        .args(args)
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()
        .map(drop)
        .map_err(|err| err.to_string())
}

#[cfg(not(windows))]
fn start_ssh(_args: &[String]) -> Result<(), String> {
    Err(String::new())
}
