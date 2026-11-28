//! An item's earlier versions on the item page: what each held, what differs from now, secrets
//! masked behind an eye; the one equal to the item not offered; restoring asked first and not
//! growing the list when going back and forth.

use vault_core::{ItemData, KdfParams, SecretKey, Vault};
use vault_platform::secret_store;

use super::{ForgetOnDrop, PASSWORD, app_home, type_into};
use crate::{
    apply_sketches,
    controller::{Controller, Runner},
    ui::{AppWindow, Screen},
};

const MASTER: i32 = 0;
const RESTORE_VERSION: i32 = 9;

#[test]
fn versions_show_their_values_and_restore_after_a_question() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let key = SecretKey::generate().unwrap();
    let path = dir.path().join("versions.vault");
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let id = vault
        .add_item(&ItemData::login(
            "Mail",
            "me",
            "test-old-pässword",
            "https://mail.example",
        ))
        .unwrap();
    let mut item = vault.get_item(&id).unwrap();
    item.password = "test-new-pässword".into();
    item.touch();
    vault.update_item(&id, &item).unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let _cleanup = ForgetOnDrop(vault.id_hex());
    secret_store::store(&vault.id_hex(), &key).unwrap();
    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let _controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    crate::i18n::apply("en");
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_select_category(0);
    app.invoke_select(0);

    let version = |i: usize| slint::Model::row_data(&app.get_detail_versions(), i).unwrap();
    let rows = || slint::Model::row_count(&app.get_detail_versions());
    assert_eq!(rows(), 1);
    let old = version(0);
    assert!(!old.same);
    let values: Vec<_> = slint::Model::iter(&old.values).collect();
    let password = values.iter().position(|v| v.code == 3).unwrap();
    assert!(values[password].secret && values[password].differs);
    assert_eq!(values[password].value, "", "masked until its eye");
    assert!(
        values
            .iter()
            .any(|v| v.code == 1 && v.value == "Mail" && !v.differs)
    );
    // Its eye shows it, as a password's; hidden again with the rest.
    app.invoke_reveal_version_value(0, i32::try_from(password).unwrap());
    let shown = slint::Model::row_data(&version(0).values, password).unwrap();
    assert_eq!(shown.value, "test-old-pässword");
    app.invoke_conceal();
    let hidden = slint::Model::row_data(&version(0).values, password).unwrap();
    assert_eq!(hidden.value, "");

    // Restoring asks first; no: nothing changes.
    app.invoke_restore_version(0);
    assert_eq!(app.get_confirm_kind(), RESTORE_VERSION);
    app.invoke_confirm_answered(false);
    assert_eq!(rows(), 1);
    // Yes: the old password is back; the version it came from now holds what the item holds
    // (not offered), and what it replaced is a version of its own.
    app.invoke_restore_version(0);
    app.invoke_confirm_answered(true);
    assert_eq!(app.get_confirm_kind(), 0);
    assert_eq!(rows(), 2);
    assert!(version(0).same && !version(1).same);
    // Restoring the one equal to the item does nothing, not even ask.
    app.invoke_restore_version(0);
    assert_eq!(app.get_confirm_kind(), 0);
    // Back and forth: never more than these two.
    for _ in 0..3 {
        let other = (0..rows()).find(|&i| !version(i).same).unwrap();
        app.invoke_restore_version(i32::try_from(other).unwrap());
        app.invoke_confirm_answered(true);
        assert_eq!(rows(), 2, "each contents once: no growth");
    }
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "test-new-pässword");
}
