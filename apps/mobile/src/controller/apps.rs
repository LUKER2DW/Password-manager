//! The Android apps among a login's addresses (`vault_core::app_address`): rows of their own on
//! the item page and in the editor, never websites. Autofill requires a verified signing
//! certificate. Opening a launcher explicitly never sends credentials.

use std::rc::Rc;

use slint::{Model, ModelRc, SharedString, VecModel};

use super::{Controller, error, notice};
use crate::{platform::clipboard, ui::LinkedApp, view};

impl Controller {
    /// The apps among `urls`, as the rows show them.
    pub(super) fn linked_app_rows(&self, urls: &[String]) -> ModelRc<LinkedApp> {
        let rows: Vec<LinkedApp> = view::linked_apps(urls)
            .into_iter()
            .map(|row| {
                let icon = self.installed_icon(&row.address);
                LinkedApp {
                    package: row.package.into(),
                    confirmed: row.confirmed,
                    address: row.address.into(),
                    has_icon: icon.is_some(),
                    icon: icon.unwrap_or_default(),
                }
            })
            .collect();
        ModelRc::from(Rc::new(VecModel::from(rows)))
    }

    /// Copies the package name of one of the item's apps (it isn't secret: shown while locked).
    pub(super) fn copy_app(&self, index: i32) {
        let Some(app) = self.linked_app(index) else {
            return;
        };
        if clipboard::copy_plain(&app.package).is_ok() {
            self.notify(notice::COPIED, "");
        }
    }

    pub(super) fn open_app(&self, index: i32) {
        if let Some(app) = self.linked_app(index) {
            self.open_app_address(&app.address);
        }
    }

    pub(super) fn open_app_address(&self, address: &str) {
        use vault_core::app_address::parse;

        let opened = parse(address).is_some_and(|app| {
            let signer = verified_signer(address);
            self.system()
                .open_android_app(app.package, signer.as_ref().map(AsRef::as_ref))
        });
        if !opened {
            self.set_error(error::OPEN_ANDROID_APP, "");
        }
    }

    fn linked_app(&self, index: i32) -> Option<view::AppRow> {
        let state = self.state.borrow();
        let item = state
            .vault
            .as_ref()?
            .get_item(state.selected.as_ref()?)
            .ok()?;
        view::linked_apps(&item.urls)
            .into_iter()
            .nth(usize::try_from(index).ok()?)
    }

    /// The app typed in the editor, added to its rows (once). `false` when it isn't a package
    /// name (the field says so).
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
        let package = typed.trim();
        let mut rows: Vec<LinkedApp> = app.get_ed_apps().iter().collect();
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
        if app.get_error_code() == error::BAD_APP_PACKAGE {
            self.set_error(error::NONE, "");
        }
        true
    }

    /// Takes one app out of the editor's rows (saved with the item).
    pub(super) fn editor_remove_app(&self, index: i32) {
        let app = self.app();
        let mut rows: Vec<LinkedApp> = app.get_ed_apps().iter().collect();
        if let Some(index) = usize::try_from(index).ok().filter(|i| *i < rows.len()) {
            rows.remove(index);
            app.set_ed_apps(ModelRc::from(Rc::new(VecModel::from(rows))));
        }
    }

    /// The addresses of the apps the editor's rows keep.
    pub(super) fn editor_app_addresses(&self) -> Vec<String> {
        self.app()
            .get_ed_apps()
            .iter()
            .map(|row| row.address.to_string())
            .collect()
    }
}

/// The exact stored certificate digest. Android selects the digest algorithm by length.
pub(super) fn verified_signer(address: &str) -> Option<Vec<u8>> {
    use vault_core::app_address::{signed_identity, signed_identity_sha512};
    signed_identity(address)
        .map(|(_, hash)| hash.to_vec())
        .or_else(|| signed_identity_sha512(address).map(|(_, hash)| hash.to_vec()))
}
