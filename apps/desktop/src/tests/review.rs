//! Headless tests for what the review of the 2026-11-25 audit fixes found: results of
//! background jobs bound to the vault and session they were started for, the tray's lock, an
//! item lock changed on another device, what the browser is told about writes, and filling
//! while locked (from memory only, U99).

use std::{
    cell::Cell,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

use slint::{ComponentHandle, Model};
use vault_core::{GuardCheck, ItemData, KdfParams, SecretKey, Unlock, Vault, sync::DeviceId};
use vault_platform::{
    paths,
    quick_unlock::{self, DeviceVerifier},
    secret_store,
};

use super::{FakeHello, ForgetOnDrop, PASSWORD, app_home, type_into};
use crate::{
    apply_sketches,
    controller::{Controller, Runner},
    ui::{AppWindow, ItemLock, Panel, Screen},
};

/// Field numbers (controller.rs `field`).
const MASTER: i32 = 0;
const ITEM_PASSWORD: i32 = 4;
const REPROMPT: i32 = 11;
const GUARD_NEW: i32 = 12;
const GUARD_CURRENT: i32 = 13;
const PAIRING: i32 = 14;

/// A vault file at `dir/name` with one login per `(title, password)`, its Secret Key in the
/// credential store (forgotten when the returned guard drops).
pub(super) fn vault_file(
    dir: &Path,
    name: &str,
    logins: &[(&str, &str)],
    lock: impl FnOnce(&mut Vault),
) -> (PathBuf, SecretKey, ForgetOnDrop) {
    let path = dir.join(name);
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    for (title, password) in logins {
        let site = format!("https://{}.example", title.to_lowercase());
        vault
            .add_item(&ItemData::login(title, "me", password, &site))
            .unwrap();
    }
    lock(&mut vault);
    vault.lock_secrets();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    secret_store::store(&vault.id_hex(), &key).unwrap();
    (path, key, ForgetOnDrop(vault.id_hex()))
}

pub(super) fn open_file(path: &Path, key: &SecretKey) -> Vault {
    Vault::open(
        &std::fs::read(path).unwrap(),
        Unlock::Password {
            password: PASSWORD,
            secret_key: key,
        },
    )
    .unwrap()
}

/// The app on `path`, unlocked.
pub(super) fn open_app(path: &Path, hello: Option<Arc<FakeHello>>) -> (AppWindow, Rc<Controller>) {
    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let verifier = hello.map(|hello| hello as Arc<dyn DeviceVerifier>);
    let controller =
        Controller::install(&app, path.to_path_buf(), Runner::Inline, verifier).unwrap();
    crate::i18n::apply("en");
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "{}",
        app.get_error_detail()
    );
    (app, controller)
}

fn select(app: &AppWindow, title: &str) {
    app.invoke_select_category(0);
    let index = app
        .get_items()
        .iter()
        .position(|row| row.title == title)
        .unwrap_or_else(|| panic!("{title} is listed"));
    app.invoke_select(i32::try_from(index).unwrap());
}

fn waiting(app: &AppWindow) -> i32 {
    app.global::<ItemLock>().get_waiting()
}

/// Puts `vault`'s copy as another device's in the sync folder `dir`, as that device's sync
/// would.
pub(super) fn publish(dir: &Path, vault: &mut Vault, device: DeviceId) {
    let devices = dir.join(vault.id_hex()).join("devices");
    std::fs::create_dir_all(&devices).unwrap();
    std::fs::write(
        devices.join(format!("{}.vault", device.to_hex())),
        vault.to_bytes().unwrap(),
    )
    .unwrap();
}

// ---- PM-19: a result counts only for the vault and session it was started for ----

#[test]
fn an_unlock_that_finishes_after_another_vault_was_chosen_opens_nothing() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (first, _, _forget_first) = vault_file(dir.path(), "a.vault", &[("Alpha", "a-pw")], |_| {});
    let (second, second_key, _forget_second) =
        vault_file(dir.path(), "b.vault", &[("Bravo", "b-pw")], |_| {});
    let second_bytes = std::fs::read(&second).unwrap();
    let (app, controller) = open_app(&first, None);

    // The unlock of the first vault comes back once the second one is on screen.
    controller.unlock_finishes_after_switching_to(second.clone());
    assert_eq!(
        app.get_screen(),
        Screen::Unlock,
        "the second one's lock screen"
    );
    assert_eq!(std::fs::read(&second).unwrap(), second_bytes, "untouched");

    // Opened, it is the second vault, and what it saves is its own.
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    select(&app, "Bravo");
    app.invoke_toggle_favorite();
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    let saved = open_file(&second, &second_key);
    let titles: Vec<String> = saved
        .item_ids()
        .map(|id| saved.get_item(&id).unwrap().title.clone())
        .collect();
    assert_eq!(titles, ["Bravo"]);
}

#[test]
fn the_tray_locks_a_vault_a_job_holds() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, _, _forget) = vault_file(dir.path(), "t.vault", &[("Alpha", "a-pw")], |_| {});
    let (app, controller) = open_app(&path, None);
    controller.tray_lock_while_a_job_holds_the_vault(|locked| {
        assert!(!locked, "open while the job holds it: Lock now is offered");
    });
    assert_eq!(
        app.get_screen(),
        Screen::Unlock,
        "the job's result was dropped"
    );
    assert!(!app.get_secrets_open());
    assert!(Controller::tray_status().unwrap().0, "locked");
}

#[test]
fn a_backup_is_checked_before_the_target_is_touched() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, _, _forget) = vault_file(dir.path(), "k.vault", &[("Alpha", "a-pw")], |_| {});
    let (app, controller) = open_app(&path, None);
    let vault_bytes = std::fs::read(&path).unwrap();
    // The vault file itself is never a backup's target.
    controller.save_confirmed_backup(&path);
    assert_ne!(app.get_error_code(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), vault_bytes);
    // A good backup, then a save that fails: the copy in memory is a revision ahead of the
    // file. A backup made now is refused before the good one is replaced.
    let backup = dir.path().join("backup.vault");
    controller.save_confirmed_backup(&backup);
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    let good = std::fs::read(&backup).unwrap();
    #[cfg(windows)]
    {
        let writable = std::fs::metadata(&path).unwrap().permissions();
        let mut readonly = writable.clone();
        readonly.set_readonly(true);
        std::fs::set_permissions(&path, readonly).unwrap();
        select(&app, "Alpha");
        app.invoke_toggle_favorite();
        std::fs::set_permissions(&path, writable).unwrap();
        assert_eq!(app.get_notice_code(), 23, "not saved");
        controller.save_confirmed_backup(&backup);
        assert_ne!(app.get_error_code(), 0, "not the revision open here");
        assert_eq!(
            std::fs::read(&backup).unwrap(),
            good,
            "the good backup stays"
        );
    }
}

/// Settings → Item lock: every item behind PIN `pin`, with Windows Hello. Saved with the
/// master password.
fn set_lock(app: &AppWindow, pin: &str) {
    app.invoke_open_settings();
    app.set_guard_check(1);
    app.set_guard_all(true);
    app.set_guard_hello(true);
    type_into(app, GUARD_NEW, pin);
    type_into(app, GUARD_CURRENT, PASSWORD);
}

#[test]
fn an_item_lock_change_that_comes_back_after_the_vault_locked_changes_nothing() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, _, _forget) = vault_file(dir.path(), "g.vault", &[("Bank", "bank-secret")], |_| {});
    let hello = Arc::new(FakeHello::default());
    let (app, controller) = open_app(&path, Some(hello));
    // The generator's result on screen when the lock is saved goes with what was open (it
    // may be a locked login's password now).
    app.invoke_open_generator();
    set_lock(&app, "4821");
    assert!(controller.generated_result().is_some());
    app.invoke_save_guard();
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    assert_eq!(app.get_gen_result(), "");
    assert_eq!(controller.generated_result(), None);
    let id = app.get_vault_id().to_string();
    assert!(quick_unlock::item_lock_enrolled(&id));
    let saved = std::fs::read(&path).unwrap();

    // Another PIN, whose Windows Hello prompt is answered after the vault locked.
    controller.guard_change_finishes_after_lock("9137", PASSWORD);
    assert_eq!(app.get_screen(), Screen::Unlock);
    assert_eq!(
        app.get_notice_code(),
        82,
        "the person is told it was not changed"
    );
    assert_eq!(std::fs::read(&path).unwrap(), saved, "nothing written");
    assert!(
        !quick_unlock::item_lock_enrolled(&id),
        "Windows Hello's key was made again: its copy for the earlier lock opens no more"
    );

    // The earlier PIN is still the lock.
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    select(&app, "Bank");
    type_into(&app, REPROMPT, "9137");
    app.invoke_unlock_item();
    assert_eq!(app.get_error_code(), 35, "never set");
    type_into(&app, REPROMPT, "4821");
    app.invoke_unlock_item();
    assert!(!app.get_detail_locked());
}

#[cfg(windows)]
#[test]
fn an_item_lock_change_that_cant_be_written_is_undone() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, key, _forget) =
        vault_file(dir.path(), "r.vault", &[("Bank", "bank-secret")], |_| {});
    let hello = Arc::new(FakeHello::default());
    let (app, _controller) = open_app(&path, Some(hello));
    set_lock(&app, "4821");
    app.invoke_save_guard();
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    let id = app.get_vault_id().to_string();
    assert!(quick_unlock::item_lock_enrolled(&id));

    // Another PIN, which the disk refuses.
    let writable = std::fs::metadata(&path).unwrap().permissions();
    let mut readonly = writable.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&path, readonly).unwrap();
    set_lock(&app, "9137");
    app.invoke_save_guard();
    std::fs::set_permissions(&path, writable).unwrap();
    assert_eq!(app.get_notice_code(), 23, "not saved");
    assert!(
        !quick_unlock::item_lock_enrolled(&id),
        "Windows Hello was set up for a lock never written: forgotten"
    );

    // Memory holds the lock the file holds: the earlier PIN.
    select(&app, "Bank");
    assert!(app.get_detail_locked());
    type_into(&app, REPROMPT, "9137");
    app.invoke_unlock_item();
    assert_eq!(app.get_error_code(), 35, "rolled back");
    type_into(&app, REPROMPT, "4821");
    app.invoke_unlock_item();
    assert!(!app.get_detail_locked());
    let mut on_disk = open_file(&path, &key);
    assert!(on_disk.unlock_secrets("4821").unwrap());
}

// ---- PM-13: an item lock changed on another device ----

/// A vault whose PIN lock (4821, every item) seals the login "Bank" here, and another
/// device's copy where the lock was set again with PIN 9137: another key.
fn lock_changed_elsewhere(dir: &Path) -> (PathBuf, SecretKey, ForgetOnDrop, PathBuf) {
    let (path, key, forget) = vault_file(dir, "v.vault", &[("Bank", "bank-secret")], |vault| {
        vault
            .set_item_guard(true, GuardCheck::Pin, Some("4821"), Some(PASSWORD))
            .unwrap();
    });
    let sync_dir = dir.join("sync folder");
    let mut phone = open_file(&path, &key);
    let device = DeviceId::from_bytes([0x42; 16]);
    phone.set_device(device);
    assert!(phone.unlock_secrets("4821").unwrap());
    phone
        .set_item_guard(true, GuardCheck::Master, None, None)
        .unwrap();
    phone
        .set_item_guard(true, GuardCheck::Pin, Some("9137"), Some(PASSWORD))
        .unwrap();
    phone.lock_secrets();
    publish(&sync_dir, &mut phone, device);
    (path, key, forget, sync_dir)
}

#[test]
fn a_newer_item_lock_waits_and_moves_once_both_pins_are_typed() {
    i_slint_backend_testing::init_no_event_loop();
    // The new PIN first (on a locked item), or this computer's own first (then Settings asks
    // for the new one): either way the locked items move to the new lock.
    for newer_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let _turn = app_home(&dir.path().join("home"));
        let (path, key, _forget, sync_dir) = lock_changed_elsewhere(dir.path());
        let (app, controller) = open_app(&path, None);

        // The first round runs with the item lock closed: the other copy is refused whole,
        // and that counts as waiting (it is read again once the lock opens).
        controller.sync_start(sync_dir.clone());
        assert_eq!(waiting(&app), 1, "a newer lock that opens with a PIN");
        assert_eq!(app.get_notice_code(), 80, "told once");
        assert!(app.get_sync_waiting() > 0);
        app.set_notice_code(0);
        controller.sync_round();
        assert_ne!(app.get_notice_code(), 80, "not at every round");
        assert_eq!(waiting(&app), 1);

        select(&app, "Bank");
        assert!(app.get_detail_locked());
        if newer_first {
            type_into(&app, REPROMPT, "9137");
            app.invoke_unlock_item();
            assert_eq!(
                app.get_error_code(),
                60,
                "not a wrong try: the earlier PIN next"
            );
            assert!(app.get_detail_locked() && !app.get_secrets_open());
            type_into(&app, REPROMPT, "4821");
            app.invoke_unlock_item();
        } else {
            type_into(&app, REPROMPT, "4821");
            app.invoke_unlock_item();
            assert!(app.get_secrets_open(), "this computer's own lock is open");
            assert_eq!(waiting(&app), 1, "the new lock still waits for its PIN");
            app.invoke_open_settings();
            type_into(&app, REPROMPT, "9137");
            app.invoke_unlock_item();
        }
        assert_eq!(
            app.get_notice_code(),
            81,
            "moved: {}",
            app.get_error_detail()
        );
        assert_eq!(waiting(&app), 0);
        assert!(
            !app.get_secrets_open(),
            "what the earlier lock opened is closed"
        );

        // From now on the new PIN opens it, here and in the file.
        select(&app, "Bank");
        assert!(app.get_detail_locked());
        type_into(&app, REPROMPT, "4821");
        app.invoke_unlock_item();
        assert_eq!(app.get_error_code(), 35, "the earlier PIN is wrong now");
        type_into(&app, REPROMPT, "9137");
        app.invoke_unlock_item();
        assert!(!app.get_detail_locked());
        app.invoke_reveal();
        assert_eq!(app.get_revealed_password(), "bank-secret");
        let mut saved = open_file(&path, &key);
        assert!(!saved.unlock_secrets("4821").unwrap());
        assert!(saved.unlock_secrets("9137").unwrap());
        let bank = saved.item_ids().next().unwrap();
        assert_eq!(saved.get_item(&bank).unwrap().password, "bank-secret");
        drop(controller);
    }
}

#[test]
fn taking_another_devices_lock_closes_what_the_replaced_one_opened() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    // The master password as the item lock here (nothing encrypted)...
    let (path, key, _forget) =
        vault_file(dir.path(), "m.vault", &[("Mail", "mail-secret")], |vault| {
            vault
                .set_item_guard(true, GuardCheck::Master, None, None)
                .unwrap();
        });
    // ...and a PIN lock set on the phone, which holds a login sealed under it.
    let sync_dir = dir.path().join("sync folder");
    let mut phone = open_file(&path, &key);
    let device = DeviceId::from_bytes([0x43; 16]);
    phone.set_device(device);
    phone
        .set_item_guard(true, GuardCheck::Pin, Some("9137"), Some(PASSWORD))
        .unwrap();
    phone
        .add_item(&ItemData::login(
            "Bank",
            "me",
            "bank-secret",
            "https://bank.example",
        ))
        .unwrap();
    phone.lock_secrets();
    publish(&sync_dir, &mut phone, device);

    let (app, controller) = open_app(&path, None);
    select(&app, "Mail");
    type_into(&app, REPROMPT, PASSWORD);
    app.invoke_unlock_item();
    assert!(app.get_secrets_open());
    app.invoke_edit_item();
    assert_eq!(app.get_panel(), Panel::Editor);

    controller.sync_start(sync_dir);
    assert_eq!(app.get_notice_code(), 81, "{}", app.get_error_detail());
    assert!(
        !app.get_secrets_open(),
        "the master password's opening was for the old lock"
    );
    assert_eq!(app.get_panel(), Panel::Detail, "the editor closed with it");
    // The phone's login is sealed under a key not open here: never shown or edited blank.
    select(&app, "Bank");
    assert!(app.get_detail_locked());
    app.invoke_edit_item();
    assert_eq!(app.get_panel(), Panel::Detail);
    assert_eq!(app.get_detail_check(), 1, "its PIN is asked for");
    type_into(&app, REPROMPT, "9137");
    app.invoke_unlock_item();
    assert!(!app.get_detail_locked());
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "bank-secret");
}

// ---- N-03 / PM-18: what the browser is told about writes ----

/// The connected extension: requests sealed with the connection key, as the extension seals
/// them.
struct Extension<'a> {
    controller: &'a Controller,
    key: vault_browser::pairing::PairingKey,
    counter: Cell<u64>,
}

fn raw(controller: &Controller, message: &str) -> String {
    String::from_utf8(controller.browser_request(message.as_bytes()).to_vec()).unwrap()
}

fn json_field(json: &str, name: &str) -> String {
    json.split(&format!(r#""{name}":""#))
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("{name} in {json}"))
        .to_owned()
}

impl<'a> Extension<'a> {
    /// Connects as the extension does: the key agreement (naming its version), then the code
    /// both show compared, and the master password typed in the app.
    fn pair(controller: &'a Controller, app: &AppWindow) -> Self {
        let joiner = vault_browser::pairing::Joiner::new().unwrap();
        let offer = raw(
            controller,
            &format!(
                r#"{{"type":"pair","commit":"{}","version":"{}"}}"#,
                joiner.commit_hex(),
                env!("CARGO_PKG_VERSION")
            ),
        );
        let agreed = joiner.finish(&json_field(&offer, "key")).unwrap();
        raw(
            controller,
            &format!(r#"{{"type":"pair_key","key":"{}"}}"#, joiner.public_hex()),
        );
        assert_eq!(app.get_pairing_code(), agreed.code.as_str());
        type_into(app, PAIRING, PASSWORD);
        app.invoke_pairing_decided(true);
        assert!(app.get_browser_paired(), "{}", app.get_error_detail());
        // These tests are about writes; only the item lock asks here.
        app.invoke_open_settings();
        app.set_browser_always_asks(false);
        app.invoke_settings_changed();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        Extension {
            controller,
            key: agreed.key,
            counter: Cell::new(u64::try_from(now).unwrap() * vault_browser::pairing::COUNTER_SCALE),
        }
    }

    fn ask(&self, message: &str) -> String {
        self.counter.set(self.counter.get() + 1);
        // With the extension's version around it (protocol.rs `asked`).
        let text = format!(
            r#"{{"version":"{}","request":{message}}}"#,
            env!("CARGO_PKG_VERSION")
        );
        let (request, nonce) = self
            .key
            .seal_request(self.counter.get(), text.as_bytes())
            .unwrap();
        let answer = raw(self.controller, &request);
        // Sealed to this request, as the extension opens it (pairing.rs).
        self.key
            .open_answer(self.counter.get(), &nonce, answer.as_bytes())
            .map_or(answer, |text| text.to_string())
    }
}

#[cfg(windows)]
#[test]
fn a_personal_fill_verifies_even_with_every_use_switched_off() {
    use serde_json::{Value, json};
    use vault_core::identity;
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, _, _forget) = vault_file(dir.path(), "personal.vault", &[], |vault| {
        vault
            .set_item_guard(false, GuardCheck::Pin, Some("4821"), Some(PASSWORD))
            .unwrap();
        let mut item = identity::new("Test documents");
        identity::set(&mut item, identity::PASSPORT, "T1234567");
        vault.add_item(&item).unwrap();
    });
    let (app, controller) = open_app(&path, None);
    let extension = Extension::pair(&controller, &app);
    let url = "https://shop.example";
    let ask = |request: Value| -> Value {
        serde_json::from_str(&extension.ask(&request.to_string())).unwrap()
    };
    let list = ask(json!({"type":"personal_items", "url":url, "field":"passport"}));
    assert_eq!(list["items"][0]["locked"], true);
    assert!(!list.to_string().contains("T1234567"));
    let mut request =
        json!({"type":"personal_fill", "url":url, "field":"passport", "id":list["items"][0]["id"]});
    assert_eq!(ask(request.clone())["code"], "item_locked");
    request["check"] = json!("4821");
    assert_eq!(ask(request)["value"], "T1234567");
}

#[cfg(windows)]
#[test]
fn the_browser_hears_updated_only_once_it_is_on_disk() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, key, _forget) = vault_file(dir.path(), "u.vault", &[("Shop", "old-pw")], |_| {});
    let (app, controller) = open_app(&path, None);
    let extension = Extension::pair(&controller, &app);
    let logins = extension.ask(r#"{"type":"logins","url":"https://shop.example/login"}"#);
    let id = json_field(&logins, "id");
    let update = |password: &str| {
        extension.ask(&format!(
            r#"{{"type":"update","url":"https://shop.example/login","id":"{id}","password":"{password}"}}"#
        ))
    };
    let on_disk = || {
        let vault = open_file(&path, &key);
        let id = vault.item_ids().next().unwrap();
        vault.get_item(&id).unwrap().password.clone()
    };
    let writable = std::fs::metadata(&path).unwrap().permissions();
    let mut readonly = writable.clone();
    readonly.set_readonly(true);

    // A new password the disk refuses: the browser is told, and memory goes back.
    std::fs::set_permissions(&path, readonly.clone()).unwrap();
    let refused = update("browser-pw");
    assert!(refused.contains(r#""code":"not_saved""#), "{refused}");
    select(&app, "Shop");
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "old-pw", "rolled back");
    app.invoke_conceal();

    // A change made in the app that couldn't be written stays only in memory: the browser
    // asking for that same password is not told it is there.
    app.invoke_edit_item();
    type_into(&app, ITEM_PASSWORD, "app-pw");
    app.invoke_save_item();
    assert_eq!(app.get_notice_code(), 23, "not saved");
    let refused = update("app-pw");
    assert!(refused.contains(r#""code":"not_saved""#), "{refused}");
    std::fs::set_permissions(&path, writable).unwrap();
    assert_eq!(on_disk(), "old-pw");

    // Writable again: written first, then answered.
    let updated = update("app-pw");
    assert!(updated.contains(r#""type":"updated""#), "{updated}");
    assert_eq!(on_disk(), "app-pw");

    // The generator's result saved by the browser as a login's password is not left on the
    // generator page.
    app.invoke_open_generator();
    let generated = app.get_gen_result().to_string();
    assert!(!generated.is_empty());
    let saved = extension.ask(
        &serde_json::json!({
            "type": "save",
            "url": "https://new.example/signup",
            "username": "me",
            "password": generated,
        })
        .to_string(),
    );
    assert!(saved.contains(r#""type":"saved""#), "{saved}");
    assert_eq!(app.get_gen_result(), "");
    assert_eq!(controller.generated_result(), None);
}

#[test]
fn a_browser_change_that_also_seals_a_login_is_written_once() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, key, _forget) = vault_file(dir.path(), "w.vault", &[("Shop", "old-pw")], |vault| {
        vault
            .set_item_guard(true, GuardCheck::Pin, Some("4821"), Some(PASSWORD))
            .unwrap();
    });
    let (app, controller) = open_app(&path, None);
    let extension = Extension::pair(&controller, &app);
    // A login the browser saves while the item lock is closed waits for its seal.
    let saved = extension.ask(
        r#"{"type":"save","url":"https://new.example/signup","username":"me","password":"new-pw"}"#,
    );
    assert!(saved.contains(r#""type":"saved""#), "{saved}");
    assert_eq!(controller.pending_seal(), Some(1));
    let logins = extension.ask(r#"{"type":"logins","url":"https://shop.example/login"}"#);
    let id = json_field(&logins, "id");
    let before = std::fs::read(&path).unwrap();

    // A new password with the PIN: the lock opens (the waiting login is sealed then) and the
    // password changes, in one write. Two would leave the first one as the backup, and a
    // second that failed would roll memory back behind the file.
    let updated = extension.ask(&format!(
        r#"{{"type":"update","url":"https://shop.example/login","id":"{id}","password":"new-shop-pw","check":"4821"}}"#
    ));
    assert!(updated.contains(r#""type":"updated""#), "{updated}");
    assert_eq!(controller.pending_seal(), Some(0));
    assert_eq!(
        std::fs::read(vault_core::storage::backup_path(&path)).unwrap(),
        before,
        "written once: the backup is the file as it was before"
    );
    let mut on_disk = open_file(&path, &key);
    assert!(on_disk.unlock_secrets("4821").unwrap());
    let shop = on_disk
        .item_ids()
        .map(|id| on_disk.get_item(&id).unwrap())
        .find(|item| item.title == "Shop")
        .unwrap();
    assert_eq!(shop.password, "new-shop-pw");
}

// ---- U99: filling while locked, from memory only ----

/// What earlier versions kept for filling while locked, on disk.
fn old_fill_files(id: &str) -> [PathBuf; 2] {
    let dir = paths::app_dir().unwrap();
    [
        dir.join(format!("browser-locked-v2-{id}.bin")),
        dir.join(format!("browser-locked-{id}.bin")),
    ]
}

/// Filling while the vault is locked comes from the app's memory: nothing on disk (the files
/// of earlier versions are deleted when the vault opens), Windows Hello asked as the person's
/// presence for each password, a login behind the item lock never with Windows Hello's
/// quick unlock key alone (its PIN has no Windows Hello here), and nothing after Windows
/// sleeps or the app starts again, until the vault is opened.
#[cfg(windows)]
#[test]
fn filling_while_locked_lives_in_memory_and_ends_with_sleep_and_restarts() {
    use serde_json::{Value, json};
    use std::sync::atomic::Ordering;
    use vault_platform::session_watch::SessionEvent;
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let _turn = app_home(&home);
    let (path, _, _forget) = vault_file(
        dir.path(),
        "f.vault",
        &[("Shop", "shop-pw"), ("Bank", "bank-pw")],
        |vault| {
            // The bank behind the item lock (a PIN, no Windows Hello for it here).
            let bank = vault
                .item_ids()
                .find(|id| vault.get_item(id).unwrap().title == "Bank")
                .unwrap();
            let mut item = vault.get_item(&bank).unwrap();
            item.reprompt = true;
            vault.update_item(&bank, &item).unwrap();
            vault
                .set_item_guard(false, GuardCheck::Pin, Some("4821"), Some(PASSWORD))
                .unwrap();
        },
    );
    let id = Vault::inspect(&std::fs::read(&path).unwrap())
        .unwrap()
        .id_hex;
    // What an earlier version left: deleted when the vault opens.
    std::fs::create_dir_all(paths::app_dir().unwrap()).unwrap();
    for old in old_fill_files(&id) {
        std::fs::write(&old, b"earlier version").unwrap();
    }
    let hello = Arc::new(FakeHello::default());
    let (app, controller) = open_app(&path, Some(hello.clone()));
    for old in old_fill_files(&id) {
        assert!(!old.exists(), "{} removed", old.display());
    }
    app.set_browser_extension(true);
    app.set_browser_check_certificates(false);
    app.invoke_settings_changed();
    // Windows Hello to unlock the vault (no item lock key: the PIN has none here).
    app.set_quick_unlock_on(true);
    app.invoke_quick_unlock_toggled(true);
    assert!(app.get_quick_unlock_on());
    let extension = Extension::pair(&controller, &app);
    let ask = |request: Value| -> Value {
        serde_json::from_str(&extension.ask(&request.to_string())).unwrap()
    };
    let listed = ask(json!({"type": "logins", "url": "https://shop.example/login"}));
    let shop = listed["items"][0]["id"].as_str().unwrap().to_owned();
    let listed = ask(json!({"type": "logins", "url": "https://bank.example/login"}));
    let bank = listed["items"][0]["id"].as_str().unwrap().to_owned();
    let fill = |url: &str, login: &str| {
        ask(json!({"type": "fill", "url": url, "id": login, "hello": true}))
    };

    app.invoke_lock();
    assert_eq!(app.get_screen(), Screen::Unlock);
    // Nothing for filling while locked is on disk.
    let files: Vec<String> = std::fs::read_dir(paths::app_dir().unwrap())
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    assert!(
        files.iter().all(|name| !name.starts_with("browser-locked")),
        "{files:?}"
    );
    let listed = controller.locked_fill_listed().expect("kept in memory");
    assert!(listed.contains(&("Shop".to_owned(), true)));
    assert!(
        listed.contains(&("Bank".to_owned(), false)),
        "behind the item lock, which has no Windows Hello here"
    );

    // A login outside the item lock: one Windows Hello, one password.
    let prompts = hello.prompts.load(Ordering::SeqCst);
    let named = controller.hello_asked().len();
    let filled = fill("https://shop.example/login", &shop);
    assert_eq!(filled["password"], "shop-pw", "{filled}");
    assert_eq!(hello.prompts.load(Ordering::SeqCst), prompts + 1);
    // U99 5 (F6): only a successful Windows Hello fill posts the notification.
    let asked = controller.hello_asked();
    assert_eq!(asked.len(), named + 1);
    let (what, title, _, site) = asked.last().unwrap();
    assert_eq!(
        (*what, title.as_str(), site.as_str()),
        (0, "Shop", "shop.example")
    );
    // Another site's page: refused, and Windows Hello isn't asked.
    let other = fill("https://shop.example.evil.example/", &shop);
    assert_eq!(other["code"], "no_match");
    assert_eq!(hello.prompts.load(Ordering::SeqCst), prompts + 1);
    // Behind the item lock: never with the quick unlock key (before, it opened it), and no
    // prompt comes up for it.
    let refused = fill("https://bank.example/login", &bank);
    assert_eq!(refused["code"], "item_locked", "{refused}");
    assert_eq!(refused["check"], "app");
    assert!(!refused.to_string().contains("bank-pw"));
    assert_eq!(hello.prompts.load(Ordering::SeqCst), prompts + 1);
    // No prompt, nothing named either.
    assert_eq!(controller.hello_asked().len(), named + 1);
    // Windows Hello closed: nothing.
    hello.cancel.store(true, Ordering::SeqCst);
    assert_eq!(fill("https://shop.example/", &shop)["code"], "item_locked");
    assert_eq!(
        controller.hello_asked().len(),
        named + 1,
        "no notice on cancel"
    );
    hello.cancel.store(false, Ordering::SeqCst);

    // Windows goes to sleep: what is filled from goes, like the vault's keys.
    controller.session_event(SessionEvent::Suspending);
    assert!(controller.locked_fill_listed().is_none());
    let prompts = hello.prompts.load(Ordering::SeqCst);
    assert_eq!(fill("https://shop.example/", &shop)["code"], "locked");
    assert_eq!(hello.prompts.load(Ordering::SeqCst), prompts, "no prompt");
    // Opened again (Windows Hello works in this run), it is back once the vault locks.
    app.invoke_quick_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "{}",
        app.get_error_detail()
    );
    // U99 3: the unlock names what the browser was given while locked (the shop's password,
    // the refusals not), until the person says it was them.
    assert_eq!(app.get_locked_fills_state(), 1);
    assert_eq!(app.get_locked_fills_total(), 1);
    assert_eq!(app.get_locked_fills().row_data(0).unwrap().title, "Shop");
    app.invoke_locked_fills_mine();
    assert_eq!(app.get_locked_fills_state(), 0);
    app.invoke_open_settings();
    app.set_windows_notifications(false);
    app.invoke_settings_changed();
    assert!(
        !vault_platform::DeviceState::load()
            .unwrap()
            .settings
            .windows_notifications
    );
    let notices = controller.hello_asked().len();
    app.invoke_lock();
    assert_eq!(fill("https://shop.example/", &shop)["password"], "shop-pw");
    assert_eq!(controller.hello_asked().len(), notices);

    // The app starts again: nothing until the vault is opened, and Windows Hello waits for
    // the master password first.
    controller.start_again();
    let prompts = hello.prompts.load(Ordering::SeqCst);
    assert_eq!(fill("https://shop.example/", &shop)["code"], "locked");
    app.invoke_quick_unlock();
    assert_eq!(app.get_error_code(), 142);
    assert_eq!(hello.prompts.load(Ordering::SeqCst), prompts, "no prompt");
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_lock();
    assert_eq!(fill("https://shop.example/", &shop)["password"], "shop-pw");

    // The master password session ends with the vault open: dropped, and the lock that comes
    // with it doesn't take it again.
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    controller.end_master_session_for_test();
    assert_eq!(app.get_screen(), Screen::Unlock);
    assert!(controller.locked_fill_listed().is_none());
    assert_eq!(fill("https://shop.example/", &shop)["code"], "locked");

    // Turned off in Settings (with the vault open): dropped at once.
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    app.invoke_open_settings();
    app.set_browser_locked_fill(false);
    app.invoke_settings_changed();
    assert!(controller.locked_fill_listed().is_none());
    app.invoke_lock();
    assert_eq!(fill("https://shop.example/", &shop)["code"], "locked");
}

/// U99 3 (F6, security review 2026-12-02): a fill made while locked that the person didn't
/// make (a program with the extension's copied connection key, whose Windows Hello prompt they
/// passed) is named at the next unlock; "Wasn't me" removes every browser connection, so that
/// key gets nothing more, and says so in the security log.
#[cfg(windows)]
#[test]
fn fills_made_while_locked_are_named_at_the_unlock_and_can_be_disowned() {
    use serde_json::{Value, json};
    use vault_platform::security_log::{Line, SecurityLog, kind};
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, key, _forget) = vault_file(dir.path(), "w.vault", &[("Shop", "shop-pw")], |_| {});
    let hello = Arc::new(FakeHello::default());
    let (app, controller) = open_app(&path, Some(hello));
    app.set_browser_extension(true);
    app.set_browser_check_certificates(false);
    app.invoke_settings_changed();
    app.set_quick_unlock_on(true);
    app.invoke_quick_unlock_toggled(true);
    let extension = Extension::pair(&controller, &app);
    let ask = |request: Value| -> Value {
        serde_json::from_str(&extension.ask(&request.to_string())).unwrap_or(Value::Null)
    };
    let listed = ask(json!({"type": "logins", "url": "https://shop.example/login"}));
    let shop = listed["items"][0]["id"].as_str().unwrap().to_owned();
    let fill = || {
        ask(json!({"type": "fill", "url": "https://shop.example/login", "id": shop, "hello": true}))
    };
    // Nothing was filled while locked before this run's first unlock: no card.
    assert_eq!(app.get_locked_fills_state(), 0);

    app.invoke_lock();
    assert_eq!(fill()["password"], "shop-pw");
    assert_eq!(fill()["password"], "shop-pw");
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(app.get_locked_fills_state(), 1);
    assert_eq!(app.get_locked_fills_total(), 2);
    assert_eq!(app.get_locked_fills_logins(), "Shop");
    let line = app.get_locked_fills().row_data(0).unwrap();
    assert_eq!(
        (line.title.as_str(), line.site.as_str()),
        ("Shop", "shop.example")
    );

    // "Wasn't me": every browser connection goes, and the copied key gets nothing more.
    app.invoke_locked_fills_not_mine();
    assert_eq!(app.get_locked_fills_state(), 2);
    assert!(!app.get_browser_paired());
    assert!(fill()["password"].is_null());
    app.invoke_lock();
    assert!(fill()["password"].is_null(), "nor while locked");
    // Said in the security log, and the next unlock has nothing new to name.
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_locked_fills_state(), 0);
    let vault = open_file(&path, &key);
    let id = vault.id_hex();
    let disowned = SecurityLog::for_vault(&id)
        .unwrap()
        .read(&vault)
        .unwrap()
        .into_iter()
        .any(|line| {
            matches!(line, Line::Event(event)
                if event.kind == kind::LOCKED_FILLS_DISOWNED && event.detail == "2")
        });
    assert!(disowned);
}

/// F5 (security review 2026-12-02): any program of the person's can write the drop file of
/// logins saved while locked. What it writes there changes no login (an entry without the
/// app's tag is a login of its own at most), a public key it puts there is never sealed to,
/// and after the app starts again nothing is kept until the vault is opened.
#[cfg(windows)]
#[test]
fn what_another_program_writes_into_the_drop_box_changes_no_login() {
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use vault_core::drop_box::{self, DropBoxKey};
    /// The drop file as the app writes it (`controller/drop_box.rs`), to tamper with it.
    #[derive(Serialize, Deserialize)]
    struct File {
        public_key: [u8; 32],
        sealed_key: Vec<u8>,
        sealed_tag: Vec<u8>,
        entries: Vec<(Vec<u8>, Option<[u8; 32]>)>,
    }
    /// A login as an entry without a tag holds it.
    #[derive(Serialize)]
    struct Login<'a> {
        url: &'a str,
        title: &'a str,
        username: &'a str,
        password: &'a str,
    }
    const MAGIC: &[u8] = b"VDROP\x00\x02\x00";
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (path, key, _forget) = vault_file(dir.path(), "d.vault", &[("Shop", "shop-pw")], |_| {});
    let id = Vault::inspect(&std::fs::read(&path).unwrap())
        .unwrap()
        .id_hex;
    let (app, controller) = open_app(&path, None);
    app.set_browser_extension(true);
    app.set_browser_check_certificates(false);
    app.invoke_settings_changed();
    let extension = Extension::pair(&controller, &app);
    // The drop box is made at an unlock with the extension on.
    app.invoke_lock();
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_lock();
    let drop_path = paths::app_dir()
        .unwrap()
        .join(format!("browser-drop-{id}.bin"));
    let read = || -> File {
        let bytes = std::fs::read(&drop_path).unwrap();
        postcard::from_bytes(bytes.strip_prefix(MAGIC).expect("the tagged layout")).unwrap()
    };
    let write = |file: &File| {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(postcard::to_allocvec(file).unwrap());
        std::fs::write(&drop_path, bytes).unwrap();
    };
    let save = |url: &str, password: &str| -> Value {
        serde_json::from_str(
            &extension.ask(
                &json!({"type": "save", "url": url, "username": "me", "password": password})
                    .to_string(),
            ),
        )
        .unwrap()
    };

    // Saved from the browser while locked: sealed and tagged.
    let saved = save("https://new.example/signup", "new-pw");
    assert_eq!(saved["queued"], true, "{saved}");
    let file = read();
    assert_eq!(file.entries.len(), 1);
    assert!(file.entries[0].1.is_some(), "tagged");
    let public_key = file.public_key;

    // Another program writes the file: a new password for the shop's login (the drop box's
    // public key is right there), and a public key of its own.
    let forged = drop_box::seal_entry(
        &public_key,
        &id,
        &postcard::to_allocvec(&Login {
            url: "https://shop.example",
            title: "Shop",
            username: "me",
            password: "forged-pw",
        })
        .unwrap(),
    )
    .unwrap();
    let theirs = DropBoxKey::generate().unwrap();
    let mut file = read();
    file.entries.push((forged, None));
    file.public_key = theirs.public_key();
    write(&file);
    // The next save is sealed to the vault's key, not theirs.
    let saved = save("https://other.example/signup", "other-pw");
    assert_eq!(saved["queued"], true, "{saved}");
    let file = read();
    assert_eq!(
        file.public_key, public_key,
        "the vault's own public key again"
    );
    assert_eq!(file.entries.len(), 3);
    let vault = open_file(&path, &key);
    assert!(theirs.open_entry(&vault, &file.entries[2].0).is_err());

    // Opened: the browser's two logins are in, the shop's keeps its password, and what the
    // other program wrote is a login of its own.
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    let vault = open_file(&path, &key);
    let items: Vec<ItemData> = vault
        .item_ids()
        .map(|id| vault.get_item(&id).unwrap())
        .collect();
    let shop = items
        .iter()
        .find(|item| item.password == "shop-pw")
        .expect("the shop's login, unchanged");
    assert!(shop.password_history.is_empty());
    for password in ["new-pw", "other-pw", "forged-pw"] {
        assert!(
            items.iter().any(|item| item.password == password),
            "{password}"
        );
    }
    assert_eq!(items.len(), 4);
    assert!(read().entries.is_empty());
    // Said to the person, and a line in the security log: one entry Vault didn't write.
    assert_eq!(app.get_notice_code(), 315);
    assert_eq!(app.get_notice_arg(), "1");
    let log = vault_platform::security_log::SecurityLog::for_vault(&id).unwrap();
    let foreign: Vec<String> = log
        .read(&vault)
        .unwrap()
        .into_iter()
        .filter_map(|line| match line {
            vault_platform::security_log::Line::Event(event)
                if event.kind == vault_platform::security_log::kind::DROP_FOREIGN =>
            {
                Some(event.detail)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        foreign,
        ["1"],
        "only the entry, the file holds the app's keys again"
    );

    // The app starts again: nothing is kept while locked until the vault is opened.
    app.invoke_lock();
    controller.start_again();
    let refused = save("https://late.example/signup", "late-pw");
    assert_eq!(refused["code"], "locked", "{refused}");
    assert!(read().entries.is_empty());
}
