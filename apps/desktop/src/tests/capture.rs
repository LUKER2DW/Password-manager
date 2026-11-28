//! Screen capture and the window leaving the screen (controller/capture.rs): kept out of
//! captures by default; with captures allowed, out again while any secret shows in clear;
//! every shown secret and open eye hidden before the window leaves the screen.

use slint::ComponentHandle;
use vault_core::{ItemData, ItemKind, KdfParams, SecretKey, Vault};
use vault_platform::secret_store;

use super::{ForgetOnDrop, PASSWORD, app_home, type_into};
use crate::{
    apply_sketches,
    controller::{Controller, Runner},
    ui::{AppWindow, Panel, Screen, Secrets},
};

const MASTER: i32 = 0;
const CURRENT: i32 = 5;

#[test]
fn captures_show_the_window_only_while_no_secret_does() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let key = SecretKey::generate().unwrap();
    let path = dir.path().join("capture.vault");
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut login = ItemData::new(ItemKind::Login, "Mail");
    login.username = "test.user".into();
    login.password = "test mail pässword".into();
    vault.add_item(&login).unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let _cleanup = ForgetOnDrop(vault.id_hex());
    secret_store::store(&vault.id_hex(), &key).unwrap();
    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    crate::i18n::apply("en");
    assert_eq!(controller.capture_excluded(), Some(true), "out by default");
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(controller.capture_excluded(), Some(true));

    // Allowed: in, as long as nothing secret shows.
    app.set_allow_capture(true);
    app.invoke_settings_changed();
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert_eq!(controller.capture_excluded(), Some(false));
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "test mail pässword");
    assert_eq!(
        controller.capture_excluded(),
        Some(true),
        "a password shown"
    );
    app.invoke_conceal();
    assert_eq!(controller.capture_excluded(), Some(false));
    // A field's eye open, in Settings: out while it is.
    app.invoke_open_settings();
    type_into(&app, CURRENT, "typed only to be shown");
    app.global::<Secrets>().invoke_toggle_shown(CURRENT);
    assert_eq!(controller.capture_excluded(), Some(true), "an eye open");
    app.global::<Secrets>().invoke_toggle_shown(CURRENT);
    assert_eq!(controller.capture_excluded(), Some(false));
    // The generator's page shows a password in clear.
    app.invoke_open_generator();
    assert_eq!(app.get_panel(), Panel::Generator);
    assert_eq!(controller.capture_excluded(), Some(true));

    // Leaving the screen (into the notification area, minimized, Windows locked): what shows
    // is hidden and every eye closed, what was typed kept.
    app.invoke_select_category(0);
    app.invoke_select(0);
    app.invoke_reveal();
    app.global::<Secrets>().invoke_toggle_shown(CURRENT);
    controller.leaving_screen();
    assert_eq!(app.get_revealed_password(), "");
    assert!(
        slint::Model::iter(&app.global::<Secrets>().get_showing()).all(|on| !on),
        "every eye closed"
    );
    assert!(
        slint::Model::row_data(&app.global::<Secrets>().get_lengths(), CURRENT as usize)
            .is_some_and(|n| n > 0),
        "what was typed stays"
    );
    assert_eq!(controller.capture_excluded(), Some(false));

    // Not allowed again: out whatever shows.
    app.set_allow_capture(false);
    app.invoke_settings_changed();
    assert_eq!(controller.capture_excluded(), Some(true));
}
