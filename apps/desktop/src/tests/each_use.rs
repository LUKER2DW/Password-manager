//! Every use asks (controller/each_use.rs): with one use, a right answer to the item lock opens
//! a locked item for one look or one copy and closes it again; wrong answers wait, the wait
//! counted down, kept in the device state and enforced (the right PIN too is refused until
//! then); both written to the security log.

use std::sync::atomic::{AtomicI64, Ordering};

use slint::{ComponentHandle, Model};
use vault_core::{GuardCheck, ItemData, ItemKind, KdfParams, SecretKey, Vault};
use vault_platform::{DeviceState, device::Clock, secret_store};

use super::{ForgetOnDrop, PASSWORD, app_home, type_into};
use crate::{
    apply_sketches,
    controller::{Controller, Runner},
    ui::{AppWindow, ItemLock, Screen},
};

const MASTER: i32 = 0;
const REPROMPT: i32 = 11;
const PIN: &str = "246813";

static NOW: AtomicI64 = AtomicI64::new(1_500_000_000);

fn test_clock() -> Clock {
    Clock {
        now: NOW.load(Ordering::SeqCst),
        uptime: None,
    }
}

#[test]
fn one_use_asks_again_and_wrong_answers_wait() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let key = SecretKey::generate().unwrap();
    let path = dir.path().join("each-use.vault");
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut login = ItemData::new(ItemKind::Login, "Bank");
    login.username = "test.user".into();
    login.password = "test bank pässword".into();
    vault.add_item(&login).unwrap();
    vault
        .set_item_guard(true, GuardCheck::Pin, Some(PIN), None)
        .unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let id = vault.id_hex();
    let _cleanup = ForgetOnDrop(id.clone());
    secret_store::store(&id, &key).unwrap();
    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    crate::i18n::apply("en");
    controller.set_clock(test_clock);
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "{}",
        app.get_error_detail()
    );
    let lock = app.global::<ItemLock>();
    assert_eq!(lock.get_open_for(), 2, "a vault from before: five minutes");

    // One use.
    app.invoke_item_lock_open_for(0);
    assert_eq!(lock.get_open_for(), 0);
    assert_eq!(
        DeviceState::load().unwrap().item_lock_open_for(&id),
        0,
        "kept on this computer"
    );
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert!(app.get_detail_locked());

    // A look: shown, then hidden, and the lock is closed again.
    type_into(&app, REPROMPT, PIN);
    app.invoke_unlock_item();
    assert!(app.get_secrets_open());
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "test bank pässword");
    app.invoke_conceal();
    assert_eq!(app.get_revealed_password(), "");
    assert!(!app.get_secrets_open(), "the look was its one use");
    assert!(app.get_detail_locked());
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "", "the next look asks again");

    // A copy: copied, and closed again.
    type_into(&app, REPROMPT, PIN);
    app.invoke_unlock_item();
    assert!(app.get_secrets_open());
    app.invoke_copy_password();
    assert!(!app.get_secrets_open(), "the copy was its one use");

    // Wrong answers: the second one starts a wait, which even the right PIN meets.
    for _ in 0..2 {
        type_into(&app, REPROMPT, "000000");
        app.invoke_unlock_item();
    }
    assert!(!app.get_secrets_open());
    assert_eq!(lock.get_wait(), 30);
    assert_eq!(
        DeviceState::load().unwrap().item_lock_attempts(&id).failed,
        2,
        "kept on this computer: locking or a restart doesn't clear it"
    );
    type_into(&app, REPROMPT, PIN);
    app.invoke_unlock_item();
    assert!(!app.get_secrets_open(), "refused during the wait, untried");
    NOW.fetch_add(31, Ordering::SeqCst);
    type_into(&app, REPROMPT, PIN);
    app.invoke_unlock_item();
    assert!(app.get_secrets_open(), "{}", app.get_error_code());
    assert_eq!(lock.get_wait(), 0);
    assert!(
        DeviceState::load()
            .unwrap()
            .item_lock_attempts(&id)
            .is_clear()
    );

    // Both kinds are in the security log, with no secret.
    app.invoke_open_settings();
    let lines: Vec<_> = slint::Model::iter(&app.get_security_log()).collect();
    assert!(lines.iter().filter(|l| l.kind == 21).count() >= 2);
    assert!(
        lines
            .iter()
            .any(|l| l.kind == 20 && l.title == "Bank" && l.detail == "typed")
    );
    assert!(lines.iter().all(|l| !l.detail.contains(PIN)));

    // Five minutes again: one answer opens the items for longer than one use.
    app.invoke_item_lock_open_for(2);
    app.invoke_select_category(0);
    app.invoke_select(0);
    type_into(&app, REPROMPT, PIN);
    app.invoke_unlock_item();
    app.invoke_copy_password();
    assert!(
        app.get_secrets_open(),
        "five minutes: still open after a copy"
    );
    drop(controller);
}

/// The health page's leak check behind an item lock checked with the master password asks
/// Windows Hello first (the vault's own Hello unlock, as presence), at the first click, and
/// never the typed master password while Hello can answer.
#[test]
fn a_check_behind_a_master_password_lock_asks_windows_hello_first() {
    use std::sync::Arc;
    use vault_platform::quick_unlock::DeviceVerifier;

    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let key = SecretKey::generate().unwrap();
    let path = dir.path().join("hello-first.vault");
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut login = ItemData::new(ItemKind::Login, "Bank");
    login.username = "test.user".into();
    login.password = "test bank pässword".into();
    vault.add_item(&login).unwrap();
    vault
        .set_item_guard(true, GuardCheck::Master, None, None)
        .unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let id = vault.id_hex();
    let _cleanup = ForgetOnDrop(id.clone());
    secret_store::store(&id, &key).unwrap();
    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let hello = Arc::new(super::FakeHello::default());
    let controller = Controller::install(
        &app,
        path.clone(),
        Runner::Inline,
        Some(hello.clone() as Arc<dyn DeviceVerifier>),
    )
    .unwrap();
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "{}",
        app.get_error_detail()
    );
    app.invoke_quick_unlock_toggled(true);
    assert!(app.get_quick_unlock_on());
    assert!(!app.get_secrets_open());
    app.invoke_open_health();

    controller.set_leak_batch(|queries| Ok(queries.iter().map(|(i, _)| (*i, 3)).collect()));
    let before = hello.prompts.load(Ordering::SeqCst);
    app.invoke_check_leaks();
    assert!(!app.get_secret_prompt(), "no typed master password first");
    assert_eq!(hello.prompts.load(Ordering::SeqCst), before + 1);
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());

    assert_eq!(app.get_leaks_cached(), 1);
    assert!(!app.get_leaks_date().is_empty());
    app.invoke_lock();
    assert!(!app.get_leaks_checked());
    controller.set_leak_batch(|_| panic!("viewing cached results contacted the service"));
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    app.invoke_open_health();
    assert!(app.get_leaks_checked());
    assert_eq!(app.get_leaks_cached(), 1);

    // Hello cancelled: nothing opens, and nothing is typed in its place.
    app.invoke_lock_secrets();
    hello.cancel.store(true, Ordering::SeqCst);
    app.invoke_check_leaks();
    assert!(!app.get_secret_prompt());
    assert!(!app.get_secrets_open());

    // Without Windows Hello for this vault, the master password is asked.
    hello.cancel.store(false, Ordering::SeqCst);
    app.invoke_quick_unlock_toggled(false);
    app.invoke_check_leaks();
    assert!(app.get_secret_prompt());
}

#[test]
fn protected_password_health_survives_reopening_and_rejects_changed_items() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("password-health.vault");
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let first = vault
        .add_item(&ItemData::login(
            "First",
            "test",
            "password123",
            "https://one.example",
        ))
        .unwrap();
    vault
        .add_item(&ItemData::login(
            "Second",
            "test",
            "password123",
            "https://two.example",
        ))
        .unwrap();
    vault
        .add_item(&ItemData::login(
            "Third",
            "test",
            "test-other",
            "https://three.example",
        ))
        .unwrap();
    vault
        .set_item_guard(true, GuardCheck::Pin, Some(PIN), None)
        .unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let id = vault.id_hex();
    let _cleanup = ForgetOnDrop(id.clone());
    secret_store::store(&id, &key).unwrap();
    let app = AppWindow::new().unwrap();
    let controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    let select_first = || {
        app.invoke_select_category(0);
        let first = app
            .get_items()
            .iter()
            .position(|row| row.title == "First")
            .unwrap();
        app.invoke_select(first as i32);
    };
    select_first();
    assert!(app.get_detail_locked());
    assert_eq!(app.get_detail_strength_bits(), -1, "never measured");
    type_into(&app, REPROMPT, PIN);
    app.invoke_unlock_item();
    let bits = app.get_detail_strength_bits();
    assert!(bits > 0);
    app.invoke_lock_secrets();
    assert!(app.get_detail_locked());
    assert_eq!(app.get_detail_strength_bits(), bits, "the last measurement");

    app.invoke_open_health();
    assert!(app.get_health_partial());
    controller.set_leak_batch(|queries| Ok(queries.iter().map(|(i, _)| (*i, 3)).collect()));
    app.invoke_check_leaks();
    assert!(app.get_secret_prompt());
    type_into(&app, REPROMPT, PIN);
    app.invoke_secret_prompt_answer(true);
    assert!(!app.get_health_partial());
    assert_eq!(app.get_health_counts().row_data(2), Some(2));
    assert!(app.get_health_counts().row_data(1).unwrap() >= 2);
    assert_eq!(app.get_leaks_cached(), 3);

    select_first();
    assert_eq!(app.get_detail_reused_by(), 1);
    app.invoke_find_reused_password();
    assert!(app.get_reuse_filter_active());
    assert_eq!(app.get_items().row_count(), 1);
    assert_eq!(app.get_items().row_data(0).unwrap().title, "Second");
    assert!(app.get_search_text().is_empty());

    app.invoke_lock();
    controller.set_leak_batch(|_| panic!("viewing saved results contacted the service"));
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    app.invoke_open_health();
    assert!(!app.get_health_partial());
    assert_eq!(app.get_leaks_cached(), 3);
    assert_eq!(app.get_health_counts().row_data(2), Some(2));
    assert!(app.get_health_counts().row_data(1).unwrap() >= 2);
    select_first();
    assert!(app.get_detail_locked());
    assert_eq!(app.get_detail_strength_bits(), bits);

    app.invoke_lock();
    let mut item = vault.get_item(&first).unwrap();
    item.password = "new test value".into();
    vault.update_item(&first, &item).unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    app.invoke_open_health();
    assert!(app.get_health_partial());
    assert_eq!(app.get_leaks_cached(), 2);
    select_first();
    assert!(app.get_detail_locked());
    assert_eq!(app.get_detail_strength_bits(), -1, "the password changed");
}

#[test]
fn a_guarded_card_asks_on_the_first_reveal_and_hides_without_asking_again() {
    use vault_core::{CustomField, card};

    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("card.vault");
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut item = ItemData::new(ItemKind::Card, "Test card");
    for (name, value) in [
        (card::NUMBER, "4111111111111111"),
        (card::SECURITY_CODE, "123"),
    ] {
        item.custom_fields.push(CustomField {
            name: name.into(),
            value: value.into(),
            sensitive: true,
        });
    }
    vault.add_item(&item).unwrap();
    vault
        .set_item_guard(true, GuardCheck::Pin, Some(PIN), None)
        .unwrap();
    let id = vault.id_hex();
    let _cleanup = ForgetOnDrop(id.clone());
    secret_store::store(&id, &key).unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let app = AppWindow::new().unwrap();
    let _controller = Controller::install(&app, path, Runner::Inline, None).unwrap();
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    app.invoke_item_lock_open_for(0);
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert!(app.get_detail_locked());
    let number = app.get_detail_card_number_index();
    let cvv = app.get_detail_card_code_index();
    assert!(number >= 0 && cvv >= 0 && number != cvv);
    for index in [number, cvv] {
        app.invoke_copy_field(index);
        assert!(
            app.get_secret_prompt(),
            "copy asks before touching the clipboard"
        );
        app.invoke_secret_prompt_answer(false);
        assert!(app.get_detail_locked());
        assert!(app.get_revealed_field_value().is_empty());
    }
    app.invoke_reveal_field(number);
    assert!(app.get_secret_prompt());
    assert!(app.get_revealed_field_value().is_empty());
    app.invoke_secret_prompt_answer(false);
    assert!(app.get_revealed_field_value().is_empty());

    for (index, expected) in [(number, "4111 1111 1111 1111"), (cvv, "123")] {
        app.invoke_reveal_field(index);
        assert!(app.get_secret_prompt());
        assert!(app.get_revealed_field_value().is_empty());
        type_into(&app, REPROMPT, PIN);
        app.invoke_secret_prompt_answer(true);
        assert_eq!(app.get_revealed_field_value(), expected);
    }
    app.invoke_reveal_field(cvv);
    assert!(app.get_revealed_field_value().is_empty());
    assert!(!app.get_secret_prompt());
    assert!(app.get_detail_locked());
}
