//! The Android apps among a login's addresses (`vault_core::app_address`): rows of their own on
//! the item page and in the editor, never websites. An app added by package name here is saved
//! without its certificate, so autofill fills it only after a login is saved from that app
//! (Android then shows the signer, `crate::autofill`).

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
        let package = {
            let state = self.state.borrow();
            let Some(item) = state
                .vault
                .as_ref()
                .zip(state.selected.as_ref())
                .and_then(|(vault, id)| vault.get_item(id).ok())
            else {
                return;
            };
            let apps = view::linked_apps(&item.urls);
            let Some(found) = usize::try_from(index).ok().and_then(|i| apps.get(i)) else {
                return;
            };
            found.package.clone()
        };
        if clipboard::copy_plain(&package).is_ok() {
            self.notify(notice::COPIED, "");
        }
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
