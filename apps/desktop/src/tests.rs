//! Headless end-to-end test: the real Slint window and controller, driven through the same
//! callbacks the UI uses, with Slint's testing backend (nothing is drawn on screen).
//! Argon2id runs at the format's minimum cost here to keep the test fast.

use std::{
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use slint::{ComponentHandle, Model};
use vault_core::{
    Attachment, CustomField, GuardCheck, ItemData, ItemKind, KdfParams, Passkey, RecoveryCode,
    SecretKey, Vault, card,
};
use vault_platform::{
    quick_unlock::{DeviceVerifier, QuickUnlockError},
    secret_store::{self, MemoryChip},
    session_watch::SessionEvent,
};
use zeroize::Zeroizing;

use crate::{
    apply_sketches,
    controller::{Controller, Runner},
    ui::{AppWindow, Clip, ExportCounts, Messages, Panel, Screen, Secrets},
};

const PASSWORD: &str = "desktop test passphrase one";
const NEW_PASSWORD: &str = "desktop test passphrase two";

/// Failed unlocks: counted, the wait after five, told once at the next unlock.
mod attempts;
/// Auto-type into a desktop in memory.
mod autotype;
/// Screen capture allowed only while no secret shows; secrets hidden before the window goes.
mod capture;
/// Installed, portable and loose copies, the update service, and what's new.
mod distribution;
/// Every use asks: one use per answer to the item lock, and the wait after wrong ones.
mod each_use;
/// A new password's review: the warnings, the breach check, the protected export's floor.
mod passwords;
/// Renewing the vault key, and taking one renewed on another device.
mod renew;
/// What the review of the audit fixes found, each on a vault of its own.
mod review;
/// How the Secret Key is kept: under the (stand-in) chip, a cleared chip, one that fails.
mod secret_key;
/// The SSH agent: keys listed while open, every signature asked, the item lock respected.
mod ssh_agent;
/// An item's earlier versions: their values, what differs, restoring asked first.
mod versions;

/// The clock the main flow's item lock tries read, moved past each wait.
static ITEM_NOW: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

fn item_clock() -> vault_platform::device::Clock {
    vault_platform::device::Clock {
        now: ITEM_NOW.load(Ordering::SeqCst),
        uptime: None,
    }
}

/// Every label and value the window's accessibility tree gives out as it is now: what a screen
/// reader reads, and any program of this user asking UI Automation.
fn accessible_texts(app: &AppWindow) -> Vec<String> {
    i_slint_backend_testing::ElementQuery::from_root(app)
        .match_descendants()
        .find_all()
        .into_iter()
        .flat_map(|element| [element.accessible_label(), element.accessible_value()])
        .flatten()
        .map(|text| text.to_string())
        .collect()
}

fn type_into(app: &AppWindow, field: i32, text: &str) {
    let secrets = app.global::<Secrets>();
    secrets.invoke_clear(field);
    for c in text.chars() {
        secrets.invoke_insert(field, c.to_string().into());
    }
}

fn length(app: &AppWindow, field: usize) -> i32 {
    app.global::<Secrets>()
        .get_lengths()
        .row_data(field)
        .unwrap()
}

/// Stands in for Windows Hello: "verifies" instantly and returns a fixed secret.
#[derive(Debug, Default)]
struct FakeHello {
    cancel: AtomicBool,
    other_device: AtomicBool,
    /// Windows Hello says no (as when its chip is locked after wrong PINs).
    fail: AtomicBool,
    /// How many times its prompt came up.
    prompts: std::sync::atomic::AtomicU32,
}

impl DeviceVerifier for FakeHello {
    fn name(&self) -> &'static str {
        "Fake Hello"
    }
    fn is_available(&self) -> bool {
        true
    }
    fn enroll(&self, vault_id: &str) -> Result<Zeroizing<Vec<u8>>, QuickUnlockError> {
        self.secret(vault_id)
    }
    fn secret(&self, vault_id: &str) -> Result<Zeroizing<Vec<u8>>, QuickUnlockError> {
        self.prompts.fetch_add(1, Ordering::SeqCst);
        if self.cancel.load(Ordering::SeqCst) {
            return Err(QuickUnlockError::Cancelled);
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(QuickUnlockError::Failed(
                "the security chip is locked for now".into(),
            ));
        }
        let byte = if self.other_device.load(Ordering::SeqCst) {
            2
        } else {
            1
        };
        let mut secret = vec![byte; 256];
        secret[..vault_id.len()].copy_from_slice(vault_id.as_bytes());
        Ok(Zeroizing::new(secret))
    }
    fn remove(&self, _vault_id: &str) {}
}

/// The tests that open the app point `VAULT_HOME` (its folder: device state, caches) at a
/// folder of their own: one at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The stand-in for the security chip that keeps the Secret Keys of this binary's tests
/// (CRYPTO.md §2.2.1), so none makes a key in this computer's TPM. Every test that stores a
/// Secret Key takes its turn first (`app_home`), which puts it in place.
fn memory_chip() -> &'static Arc<MemoryChip> {
    static CHIP: OnceLock<Arc<MemoryChip>> = OnceLock::new();
    CHIP.get_or_init(|| {
        let chip = Arc::new(MemoryChip::default());
        secret_store::use_key_wrapper(Some(chip.clone()));
        chip
    })
}

/// Takes this test's turn and points `VAULT_HOME` at `home` while it is held.
fn app_home(home: &Path) -> MutexGuard<'static, ()> {
    let turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    memory_chip();
    vault_platform::clipboard::use_test_clipboard();
    // SAFETY: every test that sets the environment holds this turn while it does, and the
    // other tests of this binary never read VAULT_HOME.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("VAULT_HOME", home);
        std::env::set_var("VAULT_TEST_CREDENTIALS", home.join("credentials"));
    }
    turn
}

/// Removes the test vault's Secret Key from the OS credential store, even if the test fails.
struct ForgetOnDrop(String);

impl Drop for ForgetOnDrop {
    fn drop(&mut self) {
        let _ = secret_store::forget(&self.0);
    }
}

#[test]
fn the_desktop_displays_an_android_app_icon_from_a_synced_vault() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("desktop.vault");
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let id = vault.id_hex();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let _cleanup = ForgetOnDrop(id.clone());
    secret_store::store(&id, &key).unwrap();

    let sync = dir.path().join("sync");
    let devices = sync.join(&id).join("devices");
    std::fs::create_dir_all(&devices).unwrap();
    let phone = vault_core::sync::DeviceId::from_bytes([0x42; 16]);
    vault.set_device(phone);
    let address = format!("androidapp://{}@com.example.demo", "07".repeat(32));
    vault
        .add_item(&ItemData::login(
            "Phone login",
            "demo",
            "test-password",
            &address,
        ))
        .unwrap();
    let icon_key = vault_core::app_address::icon_key(&address).unwrap();
    let pixels = [42, 120, 190, 255].repeat(64 * 64);
    let icon = vault_platform::website_icons::synced_png(&pixels).unwrap();
    assert!(vault.remember_website_icon(&icon_key, icon));
    std::fs::write(
        devices.join(format!("{}.vault", phone.to_hex())),
        vault.to_bytes().unwrap(),
    )
    .unwrap();

    let app = AppWindow::new().unwrap();
    let controller = Controller::install(&app, path, Runner::Inline, None).unwrap();
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    controller.sync_start(sync);
    let row = app.get_items().row_data(0).unwrap();
    assert_eq!(row.title, "Phone login");
    assert!(row.has_icon);
    app.invoke_select(0);
    let linked = app.get_detail_apps().row_data(0).unwrap();
    assert_eq!(linked.package, "com.example.demo");
    assert!(linked.has_icon);
}

#[test]
fn whole_app_flow_headless() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("test.vault");

    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let hello = Arc::new(FakeHello::default());
    let controller = Controller::install(
        &app,
        path.clone(),
        Runner::Inline,
        Some(hello.clone() as Arc<dyn DeviceVerifier>),
    )
    .unwrap();
    assert!(app.get_quick_unlock_available());

    // ---- onboarding ----
    assert_eq!(app.get_screen(), Screen::Onboarding);
    type_into(&app, 0, "short");
    type_into(&app, 1, "short");
    app.invoke_create_vault();
    assert_eq!(app.get_error_code(), 5, "too short");

    type_into(&app, 0, PASSWORD);
    type_into(&app, 1, &format!("{PASSWORD}x"));
    app.invoke_create_vault();
    assert_eq!(app.get_error_code(), 4, "mismatch");
    app.global::<Secrets>().invoke_backspace(1);
    assert_eq!(length(&app, 1), PASSWORD.chars().count() as i32);

    app.invoke_suggest_passphrase();
    assert!(app.get_suggestion().split('-').count() >= 6);

    app.invoke_create_vault();
    assert_eq!(app.get_error_code(), 0);
    assert_eq!(app.get_onboarding_step(), 2, "on to the item lock");
    assert!(!path.exists(), "nothing written before the lock is chosen");
    // Suggested: a PIN on every item, with Windows Hello. A bad PIN is caught here.
    assert_eq!(app.get_onboarding_guard(), 0);
    assert!(app.get_guard_all() && app.get_guard_hello());
    type_into(&app, 12, "12ab");
    app.invoke_create_vault();
    assert_eq!(app.get_error_code(), 36, "a PIN is digits");
    assert!(!path.exists());
    // This flow tests the item lock later, from Settings: none for now.
    app.set_onboarding_guard(3);
    app.invoke_create_vault();
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_onboarding_step(), 3);
    let secret_key = app.get_kit_secret_key().to_string();
    let parts = [
        app.get_kit_part_a(),
        app.get_kit_part_b(),
        app.get_kit_part_c(),
    ]
    .map(|part| part.to_string());
    let _cleanup = ForgetOnDrop(app.get_vault_id().to_string());
    assert!(secret_key.starts_with("S0-"));
    for (part, prefix) in parts.iter().zip(["A0-", "B0-", "C0-"]) {
        assert!(part.starts_with(prefix));
    }
    app.set_kit_part_c_pictured(true);
    let printed = controller.kit_pdf_for_test(true).unwrap();
    let text = String::from_utf8_lossy(&printed);
    assert!(text.contains(&parts[0]) && text.contains(&parts[1]));
    assert!(!text.contains(&parts[2]));
    app.set_kit_leave_c_out(false);
    let printed = controller.kit_pdf_for_test(true).unwrap();
    assert!(String::from_utf8_lossy(&printed).contains(&parts[2]));
    app.set_kit_part_c_pictured(false);
    app.set_kit_leave_c_out(true);
    assert_eq!(length(&app, 0), 0, "typed password wiped after use");
    assert!(path.exists());

    app.set_kit_saved(true);
    app.invoke_finish_onboarding();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(
        app.get_kit_secret_key(),
        "",
        "kit hidden once the vault opens"
    );
    assert_eq!(app.get_total_items(), 0);

    // A pasted backup invite and a QR picture only fill the form. The pin stays separate.
    let backup = vault_sync_wire::InviteLink {
        server: format!("https://backup.example#pin={}", "ab".repeat(32)),
        vault: app.get_vault_id().to_string(),
        invite: "12".repeat(16),
        backup: None,
    };
    app.set_sync_backup_form(true);
    app.invoke_sync_backup_link_edited(backup.to_text().as_str().into());
    assert_eq!(app.get_sync_backup_address(), "https://backup.example");
    assert_eq!(app.get_sync_backup_pin().as_str(), "ab".repeat(32));
    assert_eq!(app.get_sync_backup_invite().as_str(), backup.invite);
    assert_eq!(app.get_sync_backup(), "");
    let unpinned = vault_sync_wire::InviteLink {
        server: "https://backup-other.example".into(),
        ..backup
    };
    let qr_path = dir.path().join("backup-invite.png");
    std::fs::write(&qr_path, crate::qr::tests::picture_of(&unpinned.to_text())).unwrap();
    controller.read_sync_backup_picture(&qr_path);
    assert_eq!(
        app.get_sync_backup_address(),
        "https://backup-other.example"
    );
    assert_eq!(app.get_sync_backup_pin(), "");
    assert_eq!(app.get_sync_backup(), "");
    app.invoke_sync_close_backup_form();
    assert!(!app.get_sync_backup_form());
    assert_eq!(app.get_sync_backup_invite(), "");

    // ---- add a login ----
    app.invoke_new_item();
    assert_eq!(app.get_panel(), Panel::Editor);
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 9, "title required");

    app.set_ed_title("GitHub".into());
    app.set_ed_username("octocat".into());
    app.set_ed_url("https://github.com".into());
    // The setup key is a secret field of its own (22); its code shows once it is a key.
    type_into(&app, 22, "not a secret!");
    assert_eq!(app.get_ed_code(), "", "no code from what isn't a key");
    type_into(&app, 4, "gh-item-pass");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 10, "bad TOTP rejected");
    type_into(&app, 22, "JBSWY3DPEHPK3PXP");
    assert_eq!(app.get_ed_code().len(), 7, "the code it makes now, grouped");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_panel(), Panel::Detail);
    assert_eq!(app.get_total_items(), 1);
    assert_eq!(app.get_detail_title(), "GitHub");
    assert!(app.get_detail_has_password());
    // "Change password" only for sites whose change page the bundled lists know.
    assert!(
        !app.get_detail_can_change(),
        "github.com is not in the list"
    );
    assert_eq!(app.get_totp_code().len(), 7, "grouped 6-digit code");
    assert_eq!(app.get_notice_code(), 5);

    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "gh-item-pass");
    // Drawn on screen, but not in what any program of this user reads through UI Automation:
    // neither the password nor the one-time code.
    let exposed = accessible_texts(&app);
    assert!(
        exposed.iter().all(|text| !text.contains("gh-item-pass")),
        "{exposed:?}"
    );
    let code: String = app
        .get_totp_code()
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    assert!(
        exposed
            .iter()
            .all(|text| !text.replace(' ', "").contains(&code))
    );
    app.invoke_conceal();
    assert_eq!(app.get_revealed_password(), "");
    // A note's text copied (a selection, or all of it with the button) goes through the app's
    // clipboard path; a cut gives the text without the part.
    app.global::<Clip>().invoke_copy("one".into(), 0, 3);
    assert_eq!(app.get_notice_code(), 160);
    assert_eq!(
        app.global::<Clip>().invoke_without("abcd".into(), 3, 1),
        "ad"
    );

    // ---- the same account again: asked first, nothing saved on no ----
    app.invoke_new_item();
    app.set_ed_title("GitHub again".into());
    app.set_ed_username(" OctoCat ".into());
    app.set_ed_url("https://www.github.com/login".into());
    type_into(&app, 4, "another pass");
    app.invoke_save_item();
    assert_eq!(app.get_confirm_kind(), 13, "a login like it is saved");
    assert_eq!(app.get_confirm_arg(), "GitHub");
    app.invoke_confirm_answered(false);
    assert_eq!(app.get_panel(), Panel::Editor);
    assert_eq!(app.get_total_items(), 1);
    app.invoke_cancel_edit();
    assert_eq!(app.get_total_items(), 1);

    // ---- a note, search, categories, favorites ----
    app.invoke_new_item();
    app.set_ed_kind(2);
    app.set_ed_title("Alarm code".into());
    app.set_ed_notes("1234 then #".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_total_items(), 2);
    let counts: Vec<i32> = app.get_counts().iter().collect();
    assert_eq!(counts, [2, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0]);

    // ---- sync through a folder: another computer's copy is merged in ----
    let sync_dir = dir.path().join("sync folder");
    std::fs::create_dir_all(&sync_dir).unwrap();
    let vault_id = app.get_vault_id().to_string();
    let other_device = vault_core::sync::DeviceId::from_bytes([0x42; 16]);
    {
        // The other computer: the same vault, opened with the same keys, one more item.
        let mut other = vault_core::Vault::open(
            &std::fs::read(&path).unwrap(),
            vault_core::Unlock::Password {
                password: PASSWORD,
                secret_key: &vault_core::SecretKey::parse(&secret_key).unwrap(),
            },
        )
        .unwrap();
        other.set_device(other_device);
        let mut login = ItemData::login(
            "From the laptop",
            "l",
            "laptop-pw",
            "https://laptop.example",
        );
        login.icon_url = "laptop.example".into();
        other.add_item(&login).unwrap();
        let tile = image::RgbaImage::from_pixel(64, 64, image::Rgba([42, 120, 190, 255]));
        let mut png = std::io::Cursor::new(Vec::new());
        tile.write_to(&mut png, image::ImageFormat::Png).unwrap();
        assert!(other.remember_website_icon("laptop.example", png.into_inner()));
        let devices = sync_dir.join(&vault_id).join("devices");
        std::fs::create_dir_all(&devices).unwrap();
        std::fs::write(
            devices.join(format!("{}.vault", other_device.to_hex())),
            other.to_bytes().unwrap(),
        )
        .unwrap();
    }
    app.invoke_open_settings();
    assert_eq!(app.get_sync_folder(), "", "off until a folder is chosen");
    controller.sync_start(sync_dir.clone());
    assert_eq!(app.get_total_items(), 3, "the laptop's item arrived");
    assert!(
        app.get_items()
            .iter()
            .any(|row| row.title == "From the laptop" && row.has_icon)
    );
    assert_eq!(app.get_notice_code(), 52);
    assert_eq!(app.get_sync_state(), 1, "synced: {}", app.get_sync_detail());
    assert_eq!(app.get_sync_minutes(), 0);
    assert!(
        !app.get_sync_this_device().is_empty(),
        "this computer is listed"
    );
    let own = std::fs::read_dir(sync_dir.join(&vault_id).join("devices"))
        .unwrap()
        .count();
    assert_eq!(own, 2, "this computer's copy is in the folder too");
    // Nothing new: another round changes nothing.
    app.set_notice_code(0);
    controller.sync_round();
    assert_eq!(app.get_notice_code(), 0);
    assert_eq!(app.get_total_items(), 3);

    // ---- a hostile sync folder: refused, said, and the vault file isn't written ----
    {
        let devices = sync_dir.join(&vault_id).join("devices");
        let laptop_copy = devices.join(format!("{}.vault", other_device.to_hex()));
        let merged = std::fs::read(&laptop_copy).unwrap();
        // The laptop writes again (nothing new in it): what was merged is older now.
        let newer = {
            let mut laptop = vault_core::Vault::open(
                &merged,
                vault_core::Unlock::Password {
                    password: PASSWORD,
                    secret_key: &vault_core::SecretKey::parse(&secret_key).unwrap(),
                },
            )
            .unwrap();
            laptop.set_device(other_device);
            laptop.to_bytes().unwrap()
        };
        let elsewhere = devices.join(format!("{}.vault", "ab".repeat(16)));
        let before = std::fs::read(&path).unwrap();
        let round = |place: &std::path::Path, bytes: &[u8]| {
            std::fs::write(place, bytes).unwrap();
            app.set_notice_code(0);
            controller.sync_round();
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "the vault file changed"
            );
            assert_eq!(app.get_total_items(), 3);
            // The notice names the device (the laptop and this stranger aren't in the
            // vault's list here); Settings → Sync keeps why.
            assert_eq!(app.get_notice_arg(), "");
            let why = controller.sync_problem(place).unwrap_or_default();
            (app.get_notice_code(), why)
        };
        let (code, why) = round(&laptop_copy, b"not a vault, garbage put there");
        assert_eq!((code, why.as_str()), (56, "not a vault file"));
        let (code, _) = round(&laptop_copy, &merged[..merged.len() / 2]);
        assert_eq!(code, 56, "cut short");
        std::fs::remove_file(&laptop_copy).unwrap();
        let (code, why) = round(&elsewhere, &merged);
        assert_eq!(code, 56);
        assert!(why.contains("didn't write it"), "{why}");
        std::fs::remove_file(&elsewhere).unwrap();
        assert_eq!(round(&laptop_copy, &newer).0, 0, "the laptop's real copy");
        let (code, why) = round(&laptop_copy, &merged);
        assert_eq!(code, 56);
        assert!(why.contains("older than one already seen"), "{why}");
        // Said once: the same refused copy isn't read again next round.
        app.set_notice_code(0);
        controller.sync_round();
        assert_eq!(app.get_notice_code(), 0);
        std::fs::write(&laptop_copy, &newer).unwrap();
    }
    app.invoke_sync_stop();
    assert_eq!(app.get_sync_folder(), "");
    assert_eq!(app.get_sync_state(), 0);
    app.invoke_select_category(0);
    let laptop = app
        .get_items()
        .iter()
        .position(|row| row.title == "From the laptop")
        .unwrap();
    app.invoke_select(i32::try_from(laptop).unwrap());
    app.invoke_delete_item();
    assert_eq!(app.get_total_items(), 2);

    app.set_search_text("git".into());
    app.invoke_search("git".into());
    assert_eq!(app.get_items().row_count(), 1);
    app.set_search_text("".into());
    app.invoke_search("".into());
    app.invoke_select_category(4);
    assert_eq!(app.get_items().row_count(), 1);
    app.invoke_select(0);
    assert_eq!(app.get_detail_title(), "Alarm code");
    app.invoke_toggle_favorite();
    assert!(app.get_detail_favorite());
    assert_eq!(app.get_counts().row_data(1), Some(1));

    // ---- edit keeps the password; delete ----
    app.invoke_select_category(0);
    let github = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "GitHub")
        .unwrap();
    app.invoke_select(github as i32);
    app.invoke_edit_item();
    assert_eq!(
        length(&app, 4),
        "gh-item-pass".len() as i32,
        "existing password preloaded"
    );
    app.set_ed_username("hubot".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_username(), "hubot");
    // The version before the change is kept (format v11).
    assert_eq!(app.get_detail_versions().row_count(), 1);
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "gh-item-pass");

    // A shown password is drawn one character to a cell, coloured by kind, and kept out of
    // the accessibility tree (the row says what it is).
    let exposed = accessible_texts(&app);
    assert!(
        exposed
            .iter()
            .all(|text| !text.contains("gh-item-pass") && text != "-"),
        "{exposed:?}"
    );
    app.invoke_conceal();
    assert_eq!(app.get_revealed_password(), "");

    // F17: another window taking the focus hides what is shown (Settings → Security, on by
    // default).
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "gh-item-pass");
    controller.window_left();
    assert_eq!(app.get_revealed_password(), "");

    // F29: the vault command's requests, each shown here and answered as the person chooses.
    {
        use vault_platform::cli_link::{Answer, Reference, Request};
        let program = std::path::PathBuf::from(r"C:\tools\vault.exe");
        let get = |item: &str| Request::Get {
            purpose: "run deploy".into(),
            refs: vec![Reference::parse(&format!("vault://{item}/password")).unwrap()],
        };
        let (reply, answer) = std::sync::mpsc::channel();
        app.set_cli_link(true);
        app.invoke_settings_changed();
        controller.cli_request(program.clone(), get("GitHub"), reply.clone());
        assert!(app.get_cli_asking(), "asked first");
        assert_eq!(
            app.get_cli_lines().row_data(0).unwrap(),
            "GitHub · hubot · github.com → password"
        );
        assert_eq!(app.get_cli_purpose(), "run deploy");
        assert!(
            !app.get_cli_hello(),
            "no Windows Hello for this item lock here"
        );
        app.invoke_cli_decide(1);
        assert!(app.get_cli_asking(), "not before the check");
        type_into(&app, 11, "not the password");
        app.invoke_cli_decide(1);
        assert!(app.get_cli_asking(), "a wrong password allows nothing");
        assert_ne!(app.get_error_code(), 0);
        type_into(&app, 11, PASSWORD);
        app.invoke_cli_decide(1);
        assert!(!app.get_cli_asking());
        match answer.try_recv().unwrap() {
            Answer::Values { values } => assert_eq!(values[0].as_str(), "gh-item-pass"),
            other => panic!("{other:?}"),
        }
        controller.cli_request(program.clone(), get("GitHub"), reply.clone());
        app.invoke_cli_decide(0);
        assert!(matches!(answer.try_recv().unwrap(), Answer::Denied));
        // Another invocation always needs its own approval.
        controller.cli_request(program.clone(), get("GitHub"), reply.clone());
        assert!(app.get_cli_asking());
        assert!(answer.try_recv().is_err());
        app.set_cli_link(false);
        app.invoke_settings_changed();
        controller.cli_request(program.clone(), get("GitHub"), reply.clone());
        assert!(!app.get_cli_asking());
        assert!(matches!(answer.try_recv().unwrap(), Answer::Denied));
        assert!(matches!(answer.try_recv().unwrap(), Answer::Denied));
        app.set_cli_link(true);
        app.invoke_settings_changed();
        // Another program is asked about again.
        controller.cli_request(
            std::path::PathBuf::from(r"C:\other.exe"),
            get("GitHub"),
            reply.clone(),
        );
        assert!(app.get_cli_asking());
        app.invoke_cli_decide(0);
        let _ = answer.try_recv();
        controller.cli_request(program.clone(), get("No such item"), reply.clone());
        assert!(matches!(
            answer.try_recv().unwrap(),
            Answer::NotFound { .. }
        ));
        // git's helper: the login saved for the site (a username git gives must match).
        let login = |username: Option<&str>| Request::Login {
            purpose: "git, for github.com".into(),
            url: "https://github.com".into(),
            username: username.map(str::to_owned),
        };
        controller.cli_request(
            program.clone(),
            Request::Login {
                purpose: "Git test".into(),
                url: "https://github.com:8443".into(),
                username: None,
            },
            reply.clone(),
        );
        assert!(matches!(
            answer.try_recv().unwrap(),
            Answer::NotFound { .. }
        ));
        controller.cli_request(program.clone(), login(Some("someone-else")), reply.clone());
        assert!(matches!(
            answer.try_recv().unwrap(),
            Answer::NotFound { .. }
        ));
        controller.cli_request(program.clone(), login(None), reply.clone());
        type_into(&app, 11, PASSWORD);
        app.invoke_cli_decide(1);
        match answer.try_recv().unwrap() {
            Answer::Login { username, password } => {
                assert_eq!(username.as_str(), "hubot");
                assert_eq!(password.as_str(), "gh-item-pass");
            }
            other => panic!("{other:?}"),
        }
    }

    app.invoke_select_category(4);
    app.invoke_select(0);
    app.invoke_delete_item();
    assert_eq!(app.get_total_items(), 1);
    assert_eq!(app.get_notice_code(), 125, "in the trash");
    // ---- the trash: listed apart, restored, then deleted for good ----
    // (with the login deleted earlier, "From the laptop")
    assert_eq!(app.get_counts().row_data(10), Some(2));
    app.invoke_select_category(10);
    assert_eq!(app.get_items().row_count(), 2);
    let note = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Alarm code")
        .unwrap();
    app.invoke_select(i32::try_from(note).unwrap());
    assert!(app.get_detail_trashed());
    app.invoke_restore_item();
    assert_eq!(app.get_notice_code(), 126);
    assert_eq!(app.get_total_items(), 2);
    assert_eq!(app.get_counts().row_data(10), Some(1));
    app.invoke_select_category(4);
    app.invoke_select(0);
    // Archived: out of the list, in the Archive.
    app.invoke_toggle_archive();
    assert_eq!(app.get_notice_code(), 127);
    assert_eq!(app.get_counts().row_data(4), Some(0));
    assert_eq!(app.get_counts().row_data(9), Some(1));
    app.invoke_select_category(9);
    app.invoke_select(0);
    app.invoke_delete_item();
    app.invoke_select_category(10);
    let note = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Alarm code")
        .unwrap();
    app.invoke_select(i32::try_from(note).unwrap());
    app.invoke_delete_for_good();
    assert_eq!(app.get_notice_code(), 6);
    assert_eq!(app.get_total_items(), 1);
    assert_eq!(app.get_counts().row_data(10), Some(1));

    // ---- an SSH key made here, with a file attached ----
    app.invoke_select_category(5);
    app.invoke_new_item();
    assert_eq!(app.get_ed_kind(), 4, "the SSH keys list makes SSH keys");
    app.set_ed_title("Build server".into());
    app.set_ed_username("deploy".into());
    // Where it connects: kept as the item's host and port, no website.
    app.set_ed_ssh_host("build.test".into());
    app.set_ed_ssh_port("2222".into());
    app.invoke_ssh_generate();
    assert!(app.get_ed_ssh_has_key());
    // The private key comes into its field only while its eye shows it; edited there into
    // something that isn't a key, it is refused and stays shown.
    assert!(!app.get_ed_ssh_private_open());
    assert_eq!(app.get_ed_ssh_private_text(), "");
    app.invoke_ed_ssh_toggle_private();
    assert!(app.get_ed_ssh_private_open());
    let shown_key = app.get_ed_ssh_private_text();
    assert!(shown_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    app.set_ed_ssh_private_text("not a key".into());
    app.invoke_ed_ssh_toggle_private();
    assert_eq!(app.get_error_code(), 52);
    assert!(app.get_ed_ssh_private_open());
    app.set_ed_ssh_private_text(shown_key);
    app.invoke_ed_ssh_toggle_private();
    assert!(!app.get_ed_ssh_private_open());
    assert_eq!(
        app.get_ed_ssh_private_text(),
        "",
        "nothing of it left in the page"
    );
    app.set_ed_username("deploy@test".into());
    app.invoke_ssh_generate();
    assert!(
        app.get_ed_ssh_public().starts_with("ssh-ed25519 ")
            && app.get_ed_ssh_public().ends_with(" deploy@test")
    );
    assert!(app.get_ed_ssh_fingerprint().starts_with("SHA256:"));
    // Another type chosen: a key of that type (RSA 4096 is made by Windows, tested in the
    // platform crate); then Ed25519 again for what follows.
    app.set_ed_ssh_new_type(2);
    app.invoke_ssh_generate();
    assert!(!app.get_ed_ssh_making());
    assert!(app.get_ed_ssh_public().starts_with("ecdsa-sha2-nistp384 "));
    assert_eq!(app.get_ed_ssh_type(), "ECDSA P-384");
    app.set_ed_ssh_new_type(0);
    app.invoke_ssh_generate();
    assert!(app.get_ed_ssh_public().starts_with("ssh-ed25519 "));
    let attached = dir.path().join("notes for the server.txt");
    std::fs::write(&attached, b"test attachment").unwrap();
    controller.file_add_from(&attached);
    assert_eq!(app.get_ed_files().row_count(), 1);
    assert_eq!(app.get_ed_files().row_data(0).unwrap().size, "15 B");
    let not_a_key = dir.path().join("not-a-key.pub");
    std::fs::write(&not_a_key, b"ssh-ed25519 AAAA public only").unwrap();
    controller.ssh_load_from(&not_a_key);
    assert_eq!(
        app.get_error_code(),
        52,
        "a .pub file isn't the private key"
    );
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_kind(), 4);
    assert_eq!(app.get_detail_files().row_count(), 1);
    assert_eq!(
        app.get_detail_ssh_command(),
        "ssh deploy@test@build.test -p 2222"
    );
    assert!(
        !app.get_detail_fields()
            .iter()
            .any(|f| f.label == "Host" || f.label == "Port"),
        "in the command, not repeated"
    );
    assert!(
        app.get_detail_fields()
            .iter()
            .any(|f| f.label == "Public key")
    );
    // The private key asks the item lock's check first, every time.
    app.invoke_reveal();
    assert_eq!(app.get_confirm_kind(), 11);
    type_into(&app, 11, PASSWORD);
    app.invoke_confirm_answered(true);
    assert!(
        app.get_revealed_password()
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
    );
    app.invoke_conceal();
    app.invoke_edit_item();
    assert!(app.get_ed_ssh_has_key());
    assert_eq!(
        app.get_ed_fields().row_count(),
        0,
        "the public half, the host and the port have their own places"
    );
    assert_eq!(app.get_ed_ssh_host(), "build.test");
    assert_eq!(app.get_ed_ssh_port(), "2222");
    // Removing a file asks first: no keeps it, yes takes it out.
    app.invoke_file_remove(0);
    assert_eq!(app.get_confirm_kind(), 4);
    app.invoke_confirm_answered(false);
    assert_eq!(app.get_confirm_kind(), 0);
    assert_eq!(app.get_ed_files().row_count(), 1, "kept on no");
    app.invoke_file_remove(0);
    app.invoke_confirm_answered(true);
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_files().row_count(), 0);
    app.invoke_delete_item();
    app.invoke_select_category(0);

    // ---- an identity: its own details, Brazil's documents, the CEP (a stand-in here) ----
    app.invoke_select_category(crate::view::CATEGORY_IDENTITIES);
    app.invoke_new_item();
    assert_eq!(app.get_ed_kind(), 5);
    assert_eq!(app.get_ed_id_fields().row_count(), 35);
    assert_eq!(app.get_ed_fields().row_count(), 0, "no extra field yet");
    app.set_ed_title("Me".into());
    app.set_ed_username("Test Person".into());
    app.set_ed_documents_br(true);
    app.invoke_field_edited(24, false, "01310-100".into());
    app.invoke_field_edited(29, false, "Typed city".into());
    controller.set_postal_lookup(|cep| {
        assert_eq!(cep, "01310-100", "only the CEP is asked for");
        Ok(vault_platform::postal_code::Address {
            street: "Avenida Paulista".into(),
            complement: String::new(),
            neighbourhood: "Bela Vista".into(),
            city: "Sao Paulo".into(),
            state: "SP".into(),
        })
    });
    app.invoke_ed_cep_fill();
    assert_eq!(app.get_notice_code(), 200);
    let details = app.get_ed_id_fields();
    assert_eq!(details.row_data(25).unwrap().value, "Avenida Paulista");
    assert_eq!(details.row_data(28).unwrap().value, "Bela Vista");
    assert_eq!(
        details.row_data(29).unwrap().value,
        "Typed city",
        "what was typed stays"
    );
    assert_eq!(details.row_data(30).unwrap().value, "SP");
    // The CPF, typed as a secret; an extra field after the details.
    app.invoke_field_hidden_edit(6, false);
    type_into(&app, 21, "000.000.000-00");
    app.invoke_field_add();
    assert_eq!(app.get_ed_fields().row_count(), 1);
    app.invoke_field_edited(35, true, "Library card".into());
    app.invoke_field_edited(35, false, "L-42".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_kind(), 5);
    assert!(
        !app.get_detail_locked(),
        "an unmarked identity opens its public details"
    );
    assert!(app.get_detail_documents_br());
    let fields: Vec<_> = app.get_detail_fields().iter().collect();
    let document = app.get_detail_id_documents().row_data(0).unwrap();
    assert_eq!(document.value, "000.000.000-00");
    assert!(document.sensitive && !document.hideable);
    let cpf = fields.iter().find(|f| f.code == 7).expect("the CPF");
    assert!(
        cpf.sensitive
            && cpf.heading == 2
            && cpf.value.chars().count() == 14
            && cpf.value.chars().all(|ch| ch == '•'),
        "masked until requested, and heads Documents"
    );
    assert!(
        fields
            .iter()
            .any(|f| f.label == "Library card" && f.code == 0)
    );
    assert!(
        !fields.iter().any(|f| f.label == "Documents of"),
        "how it is labelled, not a detail"
    );
    app.invoke_edit_item();
    assert!(app.get_ed_documents_br());
    assert_eq!(app.get_ed_id_fields().row_data(6).unwrap().length, 14);
    assert_eq!(app.get_ed_fields().row_count(), 1);
    app.invoke_ed_id_conceal(6, true);
    // A CEP no address has, and a service that doesn't answer, say so.
    controller.set_postal_lookup(|_| Err(vault_platform::postal_code::LookupError::Unknown));
    app.invoke_ed_cep_fill();
    assert_eq!(app.get_error_code(), 201);
    controller.set_postal_lookup(|_| {
        Err(vault_platform::postal_code::LookupError::Service(
            "no answer".into(),
        ))
    });
    app.invoke_ed_cep_fill();
    assert_eq!(app.get_error_code(), 202);
    app.invoke_field_edited(24, false, "123".into());
    app.invoke_ed_cep_fill();
    assert_eq!(app.get_error_code(), 200, "not a CEP: nothing asked");
    app.invoke_save_item();
    assert!(!app.get_detail_locked());
    let hidden = app.get_detail_id_documents().row_data(0).unwrap();
    assert!(hidden.sensitive && hidden.hideable);
    assert_eq!(hidden.value, "•".repeat(14));
    app.invoke_delete_item();
    // Out of the trash too, so the export further on holds what it held before.
    app.invoke_select_category(10);
    let trashed = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Me")
        .unwrap();
    app.invoke_select(i32::try_from(trashed).unwrap());
    if app.get_detail_fresh_check() {
        unlock_detail_with_master(&app);
    }
    app.invoke_delete_for_good();
    app.invoke_select_category(0);

    // ---- an authenticator linked to a login: the code lives in the login ----
    app.invoke_new_item();
    app.set_ed_kind(0);
    app.set_ed_title("Linked site".into());
    app.set_ed_url("https://linked.test".into());
    type_into(&app, 4, "linked-site-pass");
    app.invoke_save_item();
    yes_if_asked(&app);
    let before = app.get_total_items();
    app.invoke_new_item();
    app.set_ed_kind(3);
    type_into(&app, 22, "JBSWY3DPEHPK3PXP");
    app.invoke_ed_link_search_edited("linked".into());
    assert_eq!(app.get_ed_link_rows().row_count(), 1);
    app.invoke_ed_link_pick(0);
    assert!(app.get_ed_linked());
    assert_eq!(app.get_ed_title(), "Linked site", "named after its login");
    app.invoke_save_item();
    assert_eq!(app.get_notice_code(), 201);
    assert_eq!(app.get_detail_title(), "Linked site");
    assert_eq!(app.get_totp_code().len(), 7, "the login shows the code");
    assert_eq!(app.get_total_items(), before, "no item of its own");
    // Another key for that login asks before it replaces the one it has.
    app.invoke_new_item();
    app.set_ed_kind(3);
    type_into(&app, 22, "GEZDGNBVGY3TQOJQ");
    app.invoke_ed_link_search_edited("linked".into());
    app.invoke_ed_link_pick(0);
    app.invoke_save_item();
    assert_eq!(app.get_confirm_kind(), 10);
    type_into(&app, 11, PASSWORD);
    app.invoke_confirm_answered(true);
    assert_eq!(app.get_notice_code(), 201);
    assert_eq!(app.get_total_items(), before);
    app.invoke_edit_item();
    assert!(app.get_ed_setup_protected() && !app.get_ed_setup_open());
    app.global::<Secrets>().invoke_toggle_shown(22);
    assert!(
        app.global::<Secrets>()
            .get_shown()
            .row_data(22)
            .unwrap()
            .is_empty()
    );
    app.invoke_ed_setup_show();
    assert_eq!(app.get_confirm_kind(), 12);
    app.invoke_confirm_answered(false);
    assert!(!app.get_ed_setup_open());
    app.invoke_ed_setup_show();
    type_into(&app, 11, PASSWORD);
    app.invoke_confirm_answered(true);
    assert!(app.get_ed_setup_open());
    assert_eq!(
        app.global::<Secrets>().get_shown().row_data(22).unwrap(),
        "GEZDGNBVGY3TQOJQ"
    );
    app.invoke_cancel_edit();
    assert!(
        app.global::<Secrets>()
            .get_shown()
            .row_data(22)
            .unwrap()
            .is_empty()
    );
    app.invoke_delete_item();
    // Out of the trash too, so the export further on holds what it held before.
    app.invoke_select_category(10);
    let trashed = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Linked site")
        .unwrap();
    app.invoke_select(i32::try_from(trashed).unwrap());
    if app.get_detail_fresh_check() {
        unlock_detail_with_master(&app);
    }
    app.invoke_delete_for_good();
    app.invoke_select_category(0);

    // ---- folders and recovery codes ----
    // The folder dialog: a name is required, a picture link must look like one.
    app.invoke_new_folder();
    assert_eq!(app.get_folder_dialog(), 0);
    app.invoke_folder_dialog_save();
    assert_eq!(app.get_error_code(), 30, "a folder needs a name");
    assert_eq!(app.get_folder_dialog(), 0, "the dialog stays open");
    app.set_fd_name("Google".into());
    app.set_fd_link("not a link".into());
    app.invoke_folder_dialog_save();
    assert_eq!(app.get_error_code(), 28);
    app.set_fd_link("".into());
    app.invoke_folder_dialog_save();
    assert_eq!(app.get_folder_dialog(), -1, "closed once saved");
    assert_eq!(app.get_folders().row_count(), 1);
    assert_eq!(app.get_category(), 100, "the new folder opens");
    assert_eq!(app.get_folder_name(), "Google");
    assert_eq!(app.get_items().row_count(), 0);
    // A new item made while browsing a folder starts in it.
    app.invoke_new_item();
    assert_eq!(app.get_ed_folder(), 1);
    app.set_ed_title("Gmail".into());
    app.set_ed_recovery_codes("1. aaaa-1111\n2. bbbb-2222\n3. cccc-3333".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_items().row_count(), 1);
    assert_eq!(app.get_folders().row_data(0).unwrap().count, 1);
    assert_eq!(app.get_detail_folder(), "Google");
    assert_eq!(app.get_detail_codes_total(), 3);
    assert_eq!(
        app.get_detail_codes().row_count(),
        0,
        "codes hidden until asked"
    );
    app.invoke_show_codes();
    assert_eq!(
        app.get_detail_codes().row_data(0).unwrap().code,
        "aaaa-1111"
    );
    app.invoke_copy_code(0);
    assert_eq!(app.get_notice_code(), 18);
    app.invoke_toggle_code_used(0);
    assert_eq!(app.get_detail_codes_left(), 2);
    assert!(
        app.get_detail_codes().row_data(0).unwrap().used,
        "still shown, marked"
    );
    // Editing keeps the used mark for codes that stay.
    app.invoke_edit_item();
    assert!(app.get_ed_recovery_codes().contains("aaaa-1111"));
    app.set_ed_recovery_codes("aaaa-1111\nbbbb-2222\ndddd-4444".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(
        (app.get_detail_codes_total(), app.get_detail_codes_left()),
        (3, 2)
    );
    // Folder settings: name, icon, colour and a picture link in one go (the picture itself is
    // only downloaded by the app, not in this test).
    app.invoke_edit_folder(0);
    assert_eq!(app.get_folder_dialog(), 1);
    assert_eq!(app.get_fd_name(), "Google");
    app.set_fd_name("Google accounts".into());
    app.set_fd_icon("globe".into());
    app.set_fd_color(3);
    app.invoke_folder_dialog_save();
    assert_eq!(app.get_folder_name(), "Google accounts");
    assert_eq!(app.get_folder_icon(), "globe");
    assert_eq!(app.get_folder_color(), 3);
    let row = app.get_folders().row_data(0).unwrap();
    assert_eq!((row.icon.as_str(), row.color), ("globe", 3));
    assert!(!row.has_image);
    app.invoke_edit_folder(0);
    app.set_fd_name("".into());
    app.invoke_folder_dialog_save();
    assert_eq!(app.get_error_code(), 30, "a folder needs a name");
    app.invoke_folder_dialog_cancel();
    assert_eq!(
        app.get_folder_name(),
        "Google accounts",
        "cancel keeps the folder"
    );

    // Reordering keeps the browsed folder selected.
    app.invoke_new_folder();
    app.set_fd_name("Work".into());
    app.invoke_folder_dialog_save();
    assert_eq!(app.get_category(), 101, "the new folder opens");
    app.invoke_move_folder(1, 0);
    assert_eq!(app.get_folders().row_data(0).unwrap().name, "Work");
    assert_eq!(app.get_category(), 100, "still browsing Work");
    assert_eq!(app.get_folder_name(), "Work");
    app.invoke_ask_delete_folder(0);
    assert_eq!(app.get_folder_dialog(), 2);
    app.invoke_folder_dialog_delete();
    assert_eq!(app.get_folders().row_count(), 1);
    assert_eq!(app.get_notice_code(), 32);

    // Back and forward through the places visited.
    app.invoke_select_category(0);
    app.invoke_open_generator();
    assert!(app.get_can_go_back());
    app.invoke_go_back();
    assert_eq!(app.get_panel(), Panel::Detail);
    assert_eq!(app.get_category(), 0);
    assert!(app.get_can_go_forward());
    app.invoke_go_forward();
    assert_eq!(app.get_panel(), Panel::Generator);
    assert!(!app.get_can_go_forward());
    app.invoke_select_category(100);

    app.invoke_ask_delete_folder(0);
    app.invoke_folder_dialog_delete();
    assert_eq!(app.get_folders().row_count(), 0);
    assert_eq!(app.get_category(), 0);
    assert_eq!(app.get_total_items(), 2, "the folder's item stays");
    let gmail = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Gmail")
        .unwrap();
    app.invoke_select(gmail as i32);
    assert_eq!(app.get_detail_folder(), "");
    app.invoke_delete_item();

    // ---- cards: checked fields, no generated PIN ----
    app.invoke_new_item();
    app.set_ed_kind(1);
    app.set_ed_title("Visa".into());
    app.set_ed_username("A. Person".into());
    app.set_ed_card_number("4111 1111 1111 1112".into());
    app.invoke_card_number_edited("4111 1111 1111 1112".into());
    assert_eq!(app.get_ed_card_brand(), "Visa");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 20, "typo caught by the checksum");
    app.set_ed_card_number("4111 1111 1111 1111".into());
    app.set_ed_card_expiry("13/29".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 21);
    app.set_ed_card_expiry("8/2029".into());
    app.set_ed_card_code("12".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 22);
    app.set_ed_card_code("123".into());
    type_into(&app, 4, "12ab");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 23, "a PIN is digits");
    type_into(&app, 4, "1234");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(
        app.get_panel(),
        Panel::Detail,
        "detail: {}",
        app.get_error_code()
    );
    let fields = app.get_detail_fields();
    assert_eq!(fields.row_data(0).unwrap().value, "Visa •••• 1111");
    assert_eq!(fields.row_data(1).unwrap().value, "08/29");
    assert!(fields.row_data(2).unwrap().sensitive);
    assert_eq!(fields.row_count(), 3, "the brand is not repeated");
    // The masked number and the hidden security code can be shown, one at a time.
    assert!(fields.row_data(0).unwrap().hideable);
    assert!(!fields.row_data(1).unwrap().hideable);
    let number = fields.row_data(0).unwrap().index;
    app.invoke_reveal_field(number);
    assert_eq!(app.get_revealed_field_value(), "4111 1111 1111 1111");
    assert!(app.get_reveal_left() > 0);
    let code = fields.row_data(2).unwrap().index;
    app.invoke_reveal_field(code);
    assert_eq!(app.get_revealed_field(), code);
    assert_eq!(app.get_revealed_field_value(), "123");
    app.invoke_reveal_field(code);
    assert_eq!(app.get_revealed_field(), -1, "a second click hides it");
    assert_eq!(app.get_revealed_field_value(), "");
    let visa = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Visa")
        .unwrap();
    assert_eq!(
        app.get_items().row_data(visa).unwrap().subtitle,
        "Visa •••• 1111"
    );
    app.invoke_delete_item();

    // ---- authenticator page ----
    assert_eq!(app.get_totp_count(), 1);
    app.invoke_open_authenticator();
    assert_eq!(app.get_panel(), Panel::Authenticator);
    assert_eq!(app.get_auth_rows().row_count(), 1);
    let row = app.get_auth_rows().row_data(0).unwrap();
    assert_eq!(row.title, "GitHub");
    assert_eq!(row.code.len(), 7);
    assert!(row.left >= 1 && row.left <= 30 && row.period == 30);
    app.invoke_auth_copy(0);
    assert_eq!(app.get_notice_code(), 3);
    app.set_auth_search("zzz".into());
    app.invoke_auth_search_changed("zzz".into());
    assert_eq!(app.get_auth_rows().row_count(), 0);
    app.set_auth_search("".into());
    app.invoke_auth_search_changed("".into());
    app.invoke_auth_open(0);
    assert_eq!(app.get_panel(), Panel::Detail);
    assert_eq!(app.get_detail_title(), "GitHub");

    // ---- browser extension: logins for the exact site, a password only when picked ----
    let raw = |message: &str| {
        String::from_utf8(controller.browser_request(message.as_bytes()).to_vec()).unwrap()
    };
    let status = raw(r#"{"type":"status"}"#);
    assert!(status.contains(r#""locked":false"#));
    assert!(!status.contains("vault_id"));
    // Unconnected, nothing is answered: not plain requests, not ones signed with any key.
    let counter = std::cell::Cell::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            * vault_browser::pairing::COUNTER_SCALE,
    );
    // The extension seals each request, with its version, and reads only the answer sealed to
    // it (pairing.rs, protocol.rs `asked`); only "not connected" and its like come plain.
    let extension_version = env!("CARGO_PKG_VERSION");
    let sealed_as = |key: &[u8], text: &str| {
        counter.set(counter.get() + 1);
        let key = vault_browser::pairing::PairingKey::from_bytes(key).unwrap();
        let (request, nonce) = key.seal_request(counter.get(), text.as_bytes()).unwrap();
        assert!(!request.contains("github"), "nothing readable on the way");
        let answer = raw(&request);
        match key.open_answer(counter.get(), &nonce, answer.as_bytes()) {
            Some(text) => text.to_string(),
            None => {
                assert!(
                    !answer.contains(r#""type":"sealed""#),
                    "an answer that doesn't open: {answer}"
                );
                answer
            }
        }
    };
    // The extension's window names its token (vault_browser::window); once the gate is
    // checked below, every request here names a fresh one, as an opened window would.
    let window_auto = std::cell::Cell::new(false);
    let sealed = |key: &[u8], message: &str| {
        let window = if window_auto.get() {
            let pairing = vault_browser::pairing::PairingKey::from_bytes(key)
                .unwrap()
                .id();
            format!(r#","window":"{}""#, controller.browser_window_for(pairing))
        } else {
            String::new()
        };
        sealed_as(
            key,
            &format!(r#"{{"version":"{extension_version}"{window},"request":{message}}}"#),
        )
    };
    let logins_request = r#"{"type":"logins","url":"https://github.com/login"}"#;
    assert!(raw(logins_request).contains("bad_request"));
    assert!(sealed(&[9u8; 32], logins_request).contains("not_paired"));
    // An extension older than sealed requests signed them: whatever it signs, it hears only
    // that it is too old (plain: it can't open anything), and the app says so once.
    let old_signed = format!(
        r#"{{"type":"signed","counter":{},"body":"{{\"type\":\"status\"}}","mac":"{}"}}"#,
        counter.get(),
        "00".repeat(32)
    );
    let refused = raw(&old_signed);
    assert!(
        refused.contains(r#""code":"outdated_extension""#)
            && refused.contains(vault_browser::protocol::MIN_EXTENSION_VERSION)
            && !refused.contains("extension_version"),
        "{refused}"
    );
    assert_eq!(app.get_notice_code(), 122);
    assert_eq!(
        app.get_notice_arg(),
        vault_browser::protocol::MIN_EXTENSION_VERSION
    );
    app.set_notice_code(0);
    assert!(raw(&old_signed).contains("outdated_extension"));
    assert_eq!(app.get_notice_code(), 0, "said once a run");
    let json = |text: String| serde_json::from_str::<serde_json::Value>(&text).unwrap();
    let field = |json: &str, name: &str| {
        json.split(&format!(r#""{name}":""#))
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap()
            .to_owned()
    };
    // An extension older than the key agreement asked to be handed a key, and one that names
    // no version or an older one asks to connect: neither is, and nothing waits.
    for old in [
        r#"{"type":"pair"}"#.to_owned(),
        format!(
            r#"{{"type":"pair","commit":"{}"}}"#,
            vault_browser::pairing::Joiner::new().unwrap().commit_hex()
        ),
        format!(
            r#"{{"type":"pair","commit":"{}","version":"0.4.6"}}"#,
            vault_browser::pairing::Joiner::new().unwrap().commit_hex()
        ),
    ] {
        assert!(raw(&old).contains("outdated_extension"), "{old}");
    }
    assert_eq!(app.get_pairing_code(), "");
    // The extension asks to connect: the two agree on a key without sending it, and both show
    // the same code for the person to compare.
    let connect = || {
        let extension = vault_browser::pairing::Joiner::new().unwrap();
        let offer = raw(&format!(
            r#"{{"type":"pair","commit":"{}","version":"{extension_version}"}}"#,
            extension.commit_hex()
        ));
        let agreed = extension
            .finish(&field(&offer, "key"))
            .expect("the app's public key");
        let waiting = raw(&format!(
            r#"{{"type":"pair_key","key":"{}"}}"#,
            extension.public_hex()
        ));
        assert_eq!(waiting, r#"{"type":"pair_wait"}"#);
        agreed
    };
    // A key other than the one committed to is refused, and spends the offer.
    let committed = vault_browser::pairing::Joiner::new().unwrap();
    raw(&format!(
        r#"{{"type":"pair","commit":"{}","version":"{extension_version}"}}"#,
        committed.commit_hex()
    ));
    let stranger = vault_browser::pairing::Joiner::new().unwrap();
    for joiner in [&stranger, &committed] {
        assert!(
            raw(&format!(
                r#"{{"type":"pair_key","key":"{}"}}"#,
                joiner.public_hex()
            ))
            .contains("bad_request")
        );
    }
    assert_eq!(app.get_pairing_code(), "", "nothing waits for the person");
    let pairing = connect();
    let key = pairing.key.as_bytes().to_vec();
    // The app shows the same code as the extension, to compare.
    assert_eq!(app.get_pairing_code(), pairing.code.as_str());
    assert_eq!(app.get_error_code(), 0);
    assert!(
        sealed(&key, logins_request).contains("not_paired"),
        "the key opens nothing until it is allowed in the app"
    );
    app.invoke_pairing_decided(false);
    assert_eq!(app.get_pairing_code(), "");
    assert!(
        sealed(&key, logins_request).contains("not_paired"),
        "refused"
    );
    // Another request to connect while the first one's master password is being checked:
    // neither key is stored (the approved one was replaced), and the newer request's own
    // code is shown, said to be a new one.
    let first = connect();
    let second = controller.pair_again_while_checking(connect);
    assert!(sealed(first.key.as_bytes(), logins_request).contains("not_paired"));
    assert!(sealed(second.key.as_bytes(), logins_request).contains("not_paired"));
    assert_eq!(app.get_pairing_code(), second.code.as_str());
    assert_eq!(app.get_error_code(), 67);
    assert!(!app.get_browser_paired());
    app.invoke_pairing_decided(false);
    // A request to connect while another waits: the newer one's code is shown, and said to be
    // a new one.
    connect();
    let pairing = connect();
    let key = pairing.key.as_bytes().to_vec();
    assert_eq!(app.get_pairing_code(), pairing.code.as_str());
    assert_eq!(app.get_error_code(), 67);
    // Connecting after comparing the codes takes the master password, nothing typed from the
    // extension.
    assert!(app.get_pairing_needs_password());
    assert!(sealed(&key, logins_request).contains("not_paired"));
    type_into(&app, 14, "");
    app.invoke_pairing_decided(true);
    assert_eq!(app.get_error_code(), 11, "no password typed");
    type_into(&app, 14, "not the master password");
    app.invoke_pairing_decided(true);
    assert_eq!(app.get_error_code(), 11);
    assert_ne!(app.get_pairing_code(), "", "the dialog stays open");
    assert!(sealed(&key, logins_request).contains("not_paired"));
    type_into(&app, 14, PASSWORD);
    app.invoke_pairing_decided(true);
    assert_eq!(app.get_error_code(), 0);
    assert_eq!(app.get_pairing_code(), "");
    assert_eq!(length(&app, 14), 0);
    assert_eq!(app.get_notice_code(), 41);
    assert!(app.get_browser_paired());
    let ask = |message: &str| sealed(&key, message);
    // Every use asks by default; with no Windows Hello and no item lock PIN here yet, the
    // browser gets no password at all, and Settings says so.
    app.invoke_open_settings();
    assert!(app.get_browser_always_asks());
    assert_eq!(app.get_browser_ask_way(), 0);
    let listed = ask(logins_request);
    assert!(listed.contains(r#""always_asks":true"#), "{listed}");
    let github_id = field(&listed, "id");
    // The extension's window gets nothing of its own before the person is verified there:
    // no list, nothing shown or copied, no icons, no rule changed. What a page's fields get
    // (the logins above) asks for no token. With neither Windows Hello nor a PIN here, nothing
    // can verify the person in the browser.
    for request in [
        r#"{"type":"vault","url":"https://github.com/"}"#.to_owned(),
        format!(r#"{{"type":"reveal","id":"{github_id}"}}"#),
        format!(r#"{{"type":"copy","id":"{github_id}","what":"username"}}"#),
        r#"{"type":"icons","sites":["https://github.com"]}"#.to_owned(),
        r#"{"type":"site_rule","url":"https://github.com/","rule":{"never_fill":true}}"#.to_owned(),
    ] {
        assert_eq!(json(ask(&request))["code"], "unverified", "{request}");
    }
    assert_eq!(
        json(ask(r#"{"type":"open_window","hello":true}"#))["code"],
        "unsupported"
    );
    let made_up = format!(
        r#"{{"version":"{extension_version}","window":"{}","request":{{"type":"vault"}}}}"#,
        "0".repeat(32)
    );
    assert_eq!(json(sealed_as(&key, &made_up))["code"], "unverified");
    window_auto.set(true);
    let refused = ask(&format!(r#"{{"type":"reveal","id":"{github_id}"}}"#));
    assert!(
        refused.contains(r#""code":"item_locked","check":"app""#),
        "{refused}"
    );
    // The flows below ask only for what the item lock covers.
    app.set_browser_always_asks(false);
    app.invoke_settings_changed();
    // ---- AI agents (U92): connected with the code and the master password, each fill asked
    // here, the extension filling; the agent hears how it went and nothing else ----
    {
        use vault_browser::{
            agents::{Answer, Outcome, Refusal, Reply, Request as AiRequest, What},
            pairing::Joiner,
        };
        let program = std::path::PathBuf::from(r"C:\tools\vault.exe");
        let client = vault_platform::ssh_agent::Client {
            program: Some(program.clone()),
            parent: Some(r"C:\tools\claude.exe".into()),
        };
        let reply_of = |bytes: Vec<u8>| serde_json::from_slice::<Reply>(&bytes).unwrap();
        // Off by default: nobody connects.
        let joiner = Joiner::new().unwrap();
        assert_eq!(
            reply_of(controller.ai_connect("Claude Code", &joiner.commit_hex(), client.clone())),
            Reply::Refused {
                code: Refusal::NotConnected
            }
        );
        // This fixture calls the pipe handler directly. Enable the extension before handing
        // credentials to it, as a real installation must.
        let browser_was_on = app.get_browser_extension();
        app.set_browser_extension(true);
        app.set_ai_agents(true);
        app.invoke_settings_changed();
        assert!(!app.get_ai_agents(), "general settings cannot enable MCP");
        app.invoke_ai_setting_toggled(true);
        assert!(app.get_ai_enable_confirm());
        assert!(!app.get_ai_agents());
        assert!(
            !vault_platform::DeviceState::load()
                .unwrap()
                .settings
                .ai_agents
        );
        assert_eq!(
            reply_of(controller.ai_connect("Claude Code", &joiner.commit_hex(), client.clone())),
            Reply::Refused {
                code: Refusal::NotConnected
            }
        );
        app.invoke_ai_enable_decided(false);
        assert!(!app.get_ai_enable_confirm());
        app.invoke_ai_setting_toggled(true);
        type_into(&app, 23, "incorrect fixture password");
        app.invoke_ai_enable_decided(true);
        assert_eq!(app.get_error_code(), 11);
        assert!(app.get_ai_enable_confirm());
        assert!(!app.get_ai_agents());
        assert_eq!(length(&app, 23), 0);
        type_into(&app, 23, PASSWORD);
        app.invoke_ai_enable_decided(true);
        assert!(app.get_ai_agents());
        assert!(!app.get_ai_enable_confirm());
        assert!(
            vault_platform::DeviceState::load()
                .unwrap()
                .settings
                .ai_agents
        );
        let connect = || {
            let joiner = Joiner::new().unwrap();
            let Reply::Offer { key } = reply_of(controller.ai_connect(
                "Claude Code",
                &joiner.commit_hex(),
                client.clone(),
            )) else {
                panic!("an offer");
            };
            assert_eq!(
                reply_of(controller.ai_reveal(&joiner.public_hex(), &program)),
                Reply::Waiting {}
            );
            joiner.finish(&key).unwrap()
        };
        let ai = |request: AiRequest| {
            let (reply, answer) = std::sync::mpsc::channel();
            controller.ai_request(request, reply);
            answer.try_recv().unwrap()
        };
        let agent = connect();
        #[cfg(windows)]
        controller.set_test_site_certificate(
            "https://github.com",
            Some(vault_platform::site_check::Trust::Trusted),
        );
        assert_eq!(app.get_ai_connect_code(), agent.code.as_str());
        assert_eq!(app.get_ai_connect_name(), "Claude Code");
        assert_eq!(app.get_ai_connect_parent(), r"C:\tools\claude.exe");
        // Before the person approves: only whether it is approved.
        assert_eq!(
            ai(AiRequest::Status {}),
            Answer::Status {
                approved: false,
                vault_open: true,
                minutes_left: 0
            }
        );
        assert_eq!(
            ai(AiRequest::HasLogin {
                site: "github.com".into()
            }),
            Answer::Denied {}
        );
        // The key opens requests from the program that connected only, each counter once.
        let counter = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            * vault_browser::pairing::COUNTER_SCALE;
        let (sealed_status, _) = agent
            .key
            .seal_request(counter, br#"{"type":"status"}"#)
            .unwrap();
        let data = serde_json::from_str::<serde_json::Value>(&sealed_status).unwrap()["data"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(matches!(
            controller.ai_open(counter, &data, std::path::Path::new(r"C:\other\vault.exe")),
            Err(Refusal::NotConnected)
        ));
        assert!(controller.ai_open(counter, &data, &program).is_ok());
        assert!(
            controller.ai_open(counter, &data, &program).is_err(),
            "replayed"
        );
        // The master password connects it; a wrong one doesn't.
        type_into(&app, 23, "not the master password");
        app.invoke_ai_connect_decided(true);
        assert_eq!(app.get_error_code(), 11);
        assert_ne!(app.get_ai_connect_code(), "");
        type_into(&app, 23, PASSWORD);
        app.invoke_ai_connect_decided(true);
        assert_eq!(app.get_ai_connect_code(), "");
        assert_eq!(length(&app, 23), 0);
        assert_eq!(app.get_notice_code(), 310);
        assert_eq!(app.get_ai_connected(), "Claude Code");
        assert_eq!(
            ai(AiRequest::Status {}),
            Answer::Status {
                approved: true,
                vault_open: true,
                minutes_left: 15
            }
        );
        assert_eq!(
            ai(AiRequest::HasLogin {
                site: "github.com".into()
            }),
            Answer::HasLogin {
                found: true,
                count: 1
            }
        );
        assert_eq!(
            ai(AiRequest::HasLogin {
                site: "https://example.org/sign-in".into()
            }),
            Answer::HasLogin {
                found: false,
                count: 0
            }
        );
        assert_eq!(
            ai(AiRequest::HasLogin {
                site: "http://github.com".into()
            }),
            Answer::NotAWebsite {}
        );
        let fill = |what: What| {
            let (reply, answer) = std::sync::mpsc::channel();
            controller.ai_request(
                AiRequest::Fill {
                    url: "https://github.com/login".into(),
                    tab: Some(7),
                    what,
                    reason: "Check the open pull requests".into(),
                    id: None,
                },
                reply,
            );
            answer
        };
        // Nothing for a site with no login, nothing shown.
        let (reply, answer) = std::sync::mpsc::channel();
        controller.ai_request(
            AiRequest::Fill {
                url: "https://example.org/login".into(),
                tab: None,
                what: What::Login,
                reason: String::new(),
                id: None,
            },
            reply,
        );
        assert_eq!(answer.try_recv().unwrap(), Answer::NoLogin {});
        assert!(!app.get_ai_asking());
        // Shown with the site, the reason and the site's logins; refused.
        let answer = fill(What::Login);
        assert!(app.get_ai_asking());
        assert_eq!(app.get_ai_ask_site(), "github.com");
        assert_eq!(app.get_ai_ask_reason(), "Check the open pull requests");
        let login = app.get_ai_ask_logins().row_data(0).unwrap();
        assert_eq!(login.title, "GitHub");
        assert_eq!(login.subtitle, "hubot");
        assert_eq!(login.initial, "G");
        assert_eq!(
            fill(What::Login).try_recv().unwrap(),
            Answer::Busy {},
            "one question at a time"
        );
        app.invoke_ai_decide(false);
        assert!(!app.get_ai_asking());
        assert_eq!(answer.try_recv().unwrap(), Answer::Denied {});
        // Allowed after the check: a job for the extension, the agent still waiting.
        let answer = fill(What::Login);
        app.invoke_ai_decide(true);
        assert!(app.get_ai_asking(), "not before the check");
        type_into(&app, 11, PASSWORD);
        app.invoke_ai_decide(true);
        assert!(!app.get_ai_asking());
        assert!(answer.try_recv().is_err(), "waits for the extension");
        let job = json(ask(r#"{"type":"agent_job"}"#));
        assert_eq!(job["agents"], true);
        assert_eq!(job["job"]["origin"], "https://github.com");
        assert_eq!(job["job"]["what"], "login");
        assert_eq!(job["job"]["tab"], 7);
        let id = job["job"]["id"].as_str().unwrap().to_owned();
        assert_eq!(id.len(), 32);
        assert!(
            json(ask(r#"{"type":"agent_job"}"#))["job"].is_null(),
            "handed out once"
        );
        // The login only for a tab on that origin, and only once.
        let fill_for = |url: &str| {
            json(ask(&format!(
                r#"{{"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":"{id}","url":"{url}"}}"#
            )))
        };
        assert_eq!(
            fill_for("https://github.com.evil.example/login")["code"],
            "no_match"
        );
        assert_eq!(
            json(ask(
                r#"{"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":"0000","url":"https://github.com/"}"#
            ))["code"],
            "no_match"
        );
        let filled = fill_for("https://github.com/login");
        assert_eq!(filled["type"], "fill");
        assert_eq!(filled["username"], "hubot");
        assert_eq!(filled["password"], "gh-item-pass");
        assert_eq!(fill_for("https://github.com/login")["code"], "no_match");
        let submit_for = |document: &str| {
            json(ask(&format!(
                r#"{{"type":"agent_continue","job":"{id}","url":"https://github.com/login","document":"{document}"}}"#
            )))
        };
        assert_eq!(
            submit_for("11111111111111111111111111111111")["type"],
            "error"
        );
        assert_eq!(
            submit_for("0123456789abcdef0123456789abcdef")["type"],
            "agent_continue"
        );
        ask(&format!(
            r#"{{"type":"agent_done","job":"{id}","outcome":"submitted"}}"#
        ));
        assert_eq!(
            answer.try_recv().unwrap(),
            Answer::Filled {
                outcome: Outcome::Submitted
            }
        );
        assert_eq!(app.get_notice_code(), 312);
        // A one-time code, the same way; an outcome the app doesn't know is a failure.
        let answer = fill(What::Code);
        assert_eq!(app.get_ai_ask_what(), 1);
        type_into(&app, 11, PASSWORD);
        app.invoke_ai_decide(true);
        let job = json(ask(r#"{"type":"agent_job"}"#));
        let id = job["job"]["id"].as_str().unwrap().to_owned();
        let code = json(ask(&format!(
            r#"{{"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":"{id}","url":"https://github.com/sessions/two-factor"}}"#
        )));
        assert_eq!(code["type"], "code");
        assert_eq!(code["code"].as_str().unwrap().len(), 6);
        ask(&format!(
            r#"{{"type":"agent_done","job":"{id}","outcome":"hunter2"}}"#
        ));
        assert_eq!(
            answer.try_recv().unwrap(),
            Answer::Filled {
                outcome: Outcome::Failed
            }
        );
        // A site rule that changes after approval covers both kinds of credential delivery.
        for what in [What::Login, What::Code] {
            let answer = fill(what);
            type_into(&app, 11, PASSWORD);
            app.invoke_ai_decide(true);
            let job = json(ask(r#"{"type":"agent_job"}"#));
            let id = job["job"]["id"].as_str().unwrap();
            app.invoke_site_rule_added("github.com".into());
            app.invoke_site_rule_toggled("github.com".into(), 2, true);
            let refused = json(ask(&format!(
                r#"{{"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":"{id}","url":"https://github.com/login"}}"#
            )));
            assert_eq!(refused["code"], "no_match");
            ask(&format!(
                r#"{{"type":"agent_done","job":"{id}","outcome":"refused"}}"#
            ));
            assert_eq!(
                answer.try_recv().unwrap(),
                Answer::Filled {
                    outcome: Outcome::Refused
                }
            );
            app.invoke_site_rule_removed("github.com".into());
        }
        // Windows Hello enrolled for the vault confirms each request without an item key.
        app.invoke_quick_unlock_toggled(true);
        assert!(app.get_quick_unlock_on());
        let before = hello.prompts.load(Ordering::SeqCst);
        let approval = fill(What::Login);
        assert!(
            app.get_ai_ask_hello(),
            "the vault's Hello key can verify presence"
        );
        hello.cancel.store(true, Ordering::SeqCst);
        app.invoke_ai_decide(true);
        assert!(approval.try_recv().is_err());
        assert!(json(ask(r#"{"type":"agent_job"}"#))["job"].is_null());
        hello.cancel.store(false, Ordering::SeqCst);
        app.invoke_ai_decide(true);
        assert!(!app.get_ai_asking());
        let job = json(ask(r#"{"type":"agent_job"}"#));
        let id = job["job"]["id"].as_str().unwrap();
        ask(&format!(
            r#"{{"type":"agent_done","job":"{id}","outcome":"refused"}}"#
        ));
        assert_eq!(hello.prompts.load(Ordering::SeqCst), before + 2);
        let next = fill(What::Code);
        assert!(
            app.get_ai_asking(),
            "a completed check cannot approve the next request"
        );
        app.invoke_ai_decide(false);
        assert_eq!(next.try_recv().unwrap(), Answer::Denied {});
        app.invoke_quick_unlock_toggled(false);
        controller.expire_ai_for_test();
        assert_eq!(ai(AiRequest::Status {}), Answer::Disconnected {});

        // Reconnect to check that three consecutive denials revoke a fresh session.
        connect();
        type_into(&app, 23, PASSWORD);
        app.invoke_ai_connect_decided(true);
        for _ in 0..3 {
            let answer = fill(What::Login);
            app.invoke_ai_decide(false);
            assert_eq!(answer.try_recv().unwrap(), Answer::Denied {});
        }
        assert_eq!(app.get_notice_code(), 311);
        assert_eq!(app.get_ai_connected(), "");
        assert_eq!(ai(AiRequest::Status {}), Answer::Disconnected {});
        assert!(json(ask(r#"{"type":"agent_job"}"#))["agents"] == false);
        // Connected again and disconnected in Settings.
        connect();
        type_into(&app, 23, PASSWORD);
        app.invoke_ai_connect_decided(true);
        assert_eq!(app.get_ai_connected(), "Claude Code");
        app.invoke_ai_disconnect();
        assert_eq!(app.get_ai_connected(), "");
        // Locking preserves this vault's connection. Choosing another vault revokes it,
        // including when the first vault is already locked.
        connect();
        type_into(&app, 23, PASSWORD);
        app.invoke_ai_connect_decided(true);
        app.invoke_lock();
        assert!(matches!(
            ai(AiRequest::Status {}),
            Answer::Status {
                approved: true,
                vault_open: false,
                ..
            }
        ));
        controller.switch_vault(dir.path().join("mcp-other.vault"));
        assert_eq!(ai(AiRequest::Status {}), Answer::Disconnected {});
        assert_eq!(app.get_ai_connected(), "");
        controller.switch_vault(path.clone());
        type_into(&app, 0, PASSWORD);
        app.invoke_unlock();
        assert_eq!(app.get_screen(), Screen::Vault);

        // Turning the switch off revokes already approved work and stops new connections.
        connect();
        type_into(&app, 23, PASSWORD);
        app.invoke_ai_connect_decided(true);
        let approval = fill(What::Login);
        type_into(&app, 11, PASSWORD);
        app.invoke_ai_decide(true);
        let job = json(ask(r#"{"type":"agent_job"}"#));
        let id = job["job"]["id"].as_str().unwrap();
        app.invoke_ai_setting_toggled(false);
        assert!(
            !vault_platform::DeviceState::load()
                .unwrap()
                .settings
                .ai_agents
        );
        assert_eq!(approval.try_recv().unwrap(), Answer::Disconnected {});
        assert_eq!(ai(AiRequest::Status {}), Answer::Disconnected {});
        assert_eq!(
            ai(AiRequest::HasLogin {
                site: "github.com".into()
            }),
            Answer::Disconnected {}
        );
        assert_eq!(
            json(ask(&format!(
                r#"{{"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":"{id}","url":"https://github.com/login"}}"#
            )))["code"],
            "no_match"
        );
        app.set_browser_extension(browser_was_on);
        app.invoke_settings_changed();
    }
    // The connected extension hears which version of it this app carries (an older one
    // reloads itself from the app's folder: apps/extension/update.js).
    let version = format!(r#""extension_version":"{}""#, env!("CARGO_PKG_VERSION"));
    let status = ask(r#"{"type":"status"}"#);
    assert!(
        status.contains(r#""locked":false"#) && status.contains(&version),
        "{status}"
    );
    // So does the answer about a page's logins, asked at each sign-in field: a new version is
    // noticed at the extension's next request.
    assert!(ask(logins_request).contains(&version));
    assert!(
        !raw(r#"{"type":"status"}"#).contains("extension_version"),
        "anyone else, only locked or not"
    );
    let logins = ask(logins_request);
    assert!(
        logins.contains(r#""origin":"https://github.com""#),
        "{logins}"
    );
    // The connected extension, older than this app answers (an old copy put back in its
    // folder), or from before versions (a bare request): sealed, it hears only that, with the
    // version this app carries (a copy in the app's folder reloads itself into it).
    for old in [
        format!(r#"{{"version":"0.4.6","request":{logins_request}}}"#),
        logins_request.to_owned(),
    ] {
        let refused = json(sealed_as(&key, &old));
        assert_eq!(refused["code"], "outdated_extension", "{refused}");
        assert_eq!(refused["extension_version"], extension_version);
        assert!(refused.get("origin").is_none());
    }
    assert!(logins.contains(r#""title":"GitHub""#) && !logins.contains("password"));
    let id = logins
        .split(r#""id":""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned();
    app.set_notice_code(0);
    let phishing = ask(&format!(
        r#"{{"type":"fill","url":"https://github.com.evil.example/login","id":"{id}"}}"#
    ));
    assert!(phishing.contains("no_match"), "{phishing}");
    assert_eq!(app.get_notice_code(), 0);
    // A page that only looks like a saved site is named with it (S21), a password a page was
    // given is compared with the other sites' here (S16), and the kit's keys are refused in
    // any page (S17). Settings turns the warnings off: nothing is compared, no lookalike named.
    let fake = json(ask(r#"{"type":"logins","url":"https://g1thub.com/login"}"#));
    assert_eq!(
        fake["lookalike"],
        serde_json::json!({"site": "github.com", "page": "g1thub.com"}),
        "{fake}"
    );
    let kit_key = vault_core::SecretKey::generate()
        .unwrap()
        .to_display_string()
        .to_string();
    let elsewhere = |password: &str| {
        ask(&format!(
            r#"{{"type":"elsewhere","url":"https://evil.example/","password":"{password}"}}"#
        ))
    };
    assert_eq!(json(elsewhere(&kit_key))["kit"], true);
    assert_eq!(
        json(elsewhere("not-a-saved-password")),
        serde_json::json!({"type": "elsewhere", "page": "evil.example"})
    );
    assert!(app.get_browser_warnings(), "on by default");
    app.set_browser_warnings(false);
    app.invoke_settings_changed();
    assert!(elsewhere("not-a-saved-password").contains("turned_off"));
    let quiet = ask(r#"{"type":"logins","url":"https://g1thub.com/login"}"#);
    assert!(
        quiet.contains(r#""warns":false"#) && !quiet.contains("lookalike"),
        "{quiet}"
    );
    app.set_browser_warnings(true);
    app.invoke_settings_changed();
    // Site rules (F16): set from the extension's window for the site in front, kept in this
    // device's state, told in the app, and enforced before anything is answered.
    let ruled = json(ask(
        r#"{"type":"site_rule","url":"https://www.github.com/login","rule":{"never_fill":true}}"#,
    ));
    assert_eq!(ruled["site"], "github.com", "{ruled}");
    assert_eq!(ruled["rule"]["never_fill"], true);
    assert_eq!(app.get_notice_code(), 140);
    let kept = vault_platform::DeviceState::load()
        .unwrap()
        .settings
        .site_rules;
    assert_eq!(kept.len(), 1);
    assert!(kept[0].never_fill);
    let listed = json(ask(r#"{"type":"logins","url":"https://github.com/login"}"#));
    assert_eq!(
        listed["rule"]["never_fill"], true,
        "the extension hears the rule"
    );
    let refused = ask(&format!(
        r#"{{"type":"fill","url":"https://github.com/session","id":"{id}"}}"#
    ));
    assert!(refused.contains("site_rule"), "{refused}");
    // Settings lists it, and turning the switch off there lets the fill through again.
    assert_eq!(app.get_site_rules().row_count(), 1);
    app.invoke_site_rule_toggled("github.com".into(), 2, false);
    assert!(
        !vault_platform::DeviceState::load()
            .unwrap()
            .settings
            .site_rules[0]
            .never_fill
    );
    app.invoke_site_rule_removed("github.com".into());
    assert!(
        vault_platform::DeviceState::load()
            .unwrap()
            .settings
            .site_rules
            .is_empty()
    );
    // Added by hand: what isn't a site is refused.
    app.invoke_site_rule_added("not a site ://".into());
    assert_eq!(app.get_error_code(), 150);
    app.invoke_site_rule_added("https://shop.example/cart".into());
    assert_eq!(app.get_site_rules().row_count(), 1);
    app.invoke_site_rule_removed("shop.example".into());
    app.set_browser_warnings(true);
    app.invoke_settings_changed();
    let filled = ask(&format!(
        r#"{{"type":"fill","url":"https://github.com/session","id":"{id}"}}"#
    ));
    assert!(filled.contains(r#""username":""#) && filled.contains(r#""password":""#));
    assert_eq!(app.get_notice_code(), 40, "a fill is announced in the app");
    assert_eq!(app.get_notice_arg(), "GitHub");
    // The same request sent again is refused.
    counter.set(counter.get() + 1);
    let (again, _) = vault_browser::pairing::PairingKey::from_bytes(&key)
        .unwrap()
        .seal_request(counter.get(), logins_request.as_bytes())
        .unwrap();
    assert!(raw(&again).contains(r#""type":"sealed""#));
    assert!(
        raw(&again).contains("not_paired"),
        "the same sealed request"
    );
    // The extension's Lock button locks the vault here.
    assert!(ask(r#"{"type":"lock"}"#).contains(r#""type":"locked_now""#));
    assert_eq!(app.get_screen(), Screen::Unlock);
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);

    // ---- passkeys: made by the app for the extension, shown, and taken out in the editor ----
    // (The site discourages a check here; checks for a site that asks are tested in
    // vault-browser's service.)
    let challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let made = ask(&format!(
        r#"{{"type":"passkey_create","url":"https://github.com/settings/security","user_id":"aHVib3Q","user_name":"hubot","challenge":"{challenge}","user_verification":"discouraged"}}"#
    ));
    assert!(made.contains(r#""type":"attestation""#), "{made}");
    assert_eq!(
        app.get_notice_code(),
        68,
        "kept in the GitHub login (that page and username) and saved"
    );
    assert_eq!(app.get_notice_arg(), "GitHub");
    let github = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "GitHub")
        .unwrap();
    app.invoke_select(github as i32);
    assert_eq!(app.get_detail_passkeys().row_count(), 1);
    let row = app.get_detail_passkeys().row_data(0).unwrap();
    assert_eq!(
        (row.site.as_str(), row.user.as_str()),
        ("github.com", "hubot")
    );
    let listed = ask(r#"{"type":"passkeys","url":"https://github.com/login"}"#);
    let signed_in = ask(&format!(
        r#"{{"type":"passkey_get","url":"https://github.com/login","id":"{}","credential":"{}","challenge":"{challenge}","user_verification":"discouraged"}}"#,
        field(&listed, "id"),
        field(&listed, "credential")
    ));
    assert!(signed_in.contains(r#""type":"assertion""#), "{signed_in}");
    assert_eq!(app.get_notice_code(), 69, "a sign-in with it is told");
    app.invoke_edit_item();
    assert_eq!(app.get_ed_passkeys().row_count(), 1);
    // Removing a passkey asks first (no master password).
    app.invoke_passkey_remove(0);
    assert_eq!(app.get_confirm_kind(), 2);
    assert_eq!(
        app.get_ed_passkeys().row_count(),
        1,
        "nothing removed before the answer"
    );
    app.invoke_confirm_answered(true);
    assert_eq!(app.get_ed_passkeys().row_count(), 0);
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_passkeys().row_count(), 0, "gone once saved");
    assert!(
        ask(r#"{"type":"passkeys","url":"https://github.com/login"}"#).contains(r#""items":[]"#)
    );

    // ---- extra fields ----
    app.invoke_edit_item();
    app.invoke_field_add();
    app.invoke_field_edited(0, true, "Customer no.".into());
    app.invoke_field_edited(0, false, "C-42".into());
    app.invoke_field_hidden(0, true);
    assert!(app.get_ed_fields().row_data(0).unwrap().hidden);
    app.invoke_field_add(); // left empty: dropped on save
    app.invoke_save_item();
    yes_if_asked(&app);
    let fields = app.get_detail_fields();
    assert_eq!(fields.row_count(), 1);
    assert_eq!(fields.row_data(0).unwrap().label, "Customer no.");
    assert!(fields.row_data(0).unwrap().sensitive);
    assert_eq!(
        fields.row_data(0).unwrap().value,
        "••••",
        "only the mask enters the UI"
    );
    app.invoke_reveal_field(0);
    assert_eq!(app.get_revealed_field_value(), "C-42");
    app.invoke_reveal();
    assert_eq!(
        app.get_revealed_field(),
        -1,
        "one secret on screen at a time"
    );
    app.invoke_edit_item();
    // In the editor a hidden field is a secret too: its value stays in Rust (dots by length),
    // typed in a secret field of its own once clicked.
    let row = app.get_ed_fields().row_data(0).unwrap();
    assert_eq!((row.value.as_str(), row.length), ("", 4));
    app.invoke_field_hidden_edit(0, false);
    assert_eq!(app.get_ed_hidden_active(), 0);
    assert_eq!(length(&app, 21), 4);
    let secrets = app.global::<Secrets>();
    secrets.invoke_insert(21, "7".into());
    // A selection typed over: "C-427" with "-42" selected becomes "Cx7".
    secrets.invoke_remove_range(21, 4, 1);
    secrets.invoke_insert(21, "x".into());
    assert_eq!(length(&app, 21), 3);
    assert!(app.get_ed_fields().iter().all(|f| f.value.is_empty()));
    // Unticking "Hidden" asks, then the item lock's check (here the master password).
    app.invoke_field_hidden(0, false);
    assert_eq!(app.get_confirm_kind(), 8);
    assert!(
        app.get_ed_fields().row_data(0).unwrap().hidden,
        "hidden until checked"
    );
    type_into(&app, 11, "not the password");
    app.invoke_confirm_answered(true);
    assert!(app.get_ed_fields().row_data(0).unwrap().hidden);
    type_into(&app, 11, PASSWORD);
    app.invoke_confirm_answered(true);
    assert_eq!(app.get_confirm_kind(), 0);
    let row = app.get_ed_fields().row_data(0).unwrap();
    assert!(!row.hidden);
    assert_eq!(row.value, "Cx7");
    assert_eq!(app.get_ed_hidden_active(), -1);
    assert_eq!(length(&app, 21), 0);
    app.invoke_field_hidden(0, true);
    app.invoke_field_remove(0);
    yes_if_asked(&app);
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_fields().row_count(), 0);

    // ---- a change made outside this window is never overwritten ----
    let good = std::fs::read(&path).unwrap();
    let mut other = good.clone();
    other.push(0);
    std::fs::write(&path, &other).unwrap();
    app.invoke_toggle_favorite();
    assert_eq!(app.get_error_code(), 24);
    assert_eq!(app.get_notice_code(), 23);
    assert_eq!(std::fs::read(&path).unwrap(), other, "left untouched");
    std::fs::write(&path, &good).unwrap();
    app.invoke_toggle_favorite();
    assert_eq!(app.get_error_code(), 0, "saves again once the file matches");
    app.invoke_toggle_favorite();
    // A backup is the vault as it is open here: never a file replaced meanwhile, even an
    // older, authentic copy of this same vault.
    let backup = dir.path().join("backup.vault");
    let current = std::fs::read(&path).unwrap();
    app.invoke_toggle_favorite();
    assert_eq!(app.get_error_code(), 0);
    let newer = std::fs::read(&path).unwrap();
    std::fs::write(&path, &current).unwrap();
    controller.save_confirmed_backup(&backup);
    assert_eq!(app.get_error_code(), 24, "an older copy put back: refused");
    assert!(!backup.exists());
    std::fs::write(&path, &newer).unwrap();
    controller.save_confirmed_backup(&backup);
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(std::fs::read(&backup).unwrap(), newer);
    app.invoke_toggle_favorite();
    // The extension hears "saved" only once the login is on disk. With the file changed
    // elsewhere it is told `not_saved`, the other change stays, and nothing is kept in memory
    // to be written later; asked again once the file matches, it is saved.
    let current = std::fs::read(&path).unwrap();
    let mut elsewhere = current.clone();
    elsewhere.push(0);
    std::fs::write(&path, &elsewhere).unwrap();
    let save_request = r#"{"type":"save","url":"https://shop.example/login","username":"from-browser","password":"pw-from-browser"}"#;
    let shop_logins = r#"{"type":"logins","url":"https://shop.example/login"}"#;
    let refused = ask(save_request);
    assert!(refused.contains(r#""code":"not_saved""#), "{refused}");
    assert_eq!(std::fs::read(&path).unwrap(), elsewhere, "left untouched");
    std::fs::write(&path, &current).unwrap();
    assert!(
        !ask(shop_logins).contains("from-browser"),
        "nothing kept in memory"
    );
    // A write the disk refuses: the vault in memory goes back as it was.
    #[cfg(windows)]
    {
        let writable = std::fs::metadata(&path).unwrap().permissions();
        let mut readonly = writable.clone();
        readonly.set_readonly(true);
        std::fs::set_permissions(&path, readonly).unwrap();
        let refused = ask(save_request);
        std::fs::set_permissions(&path, writable).unwrap();
        assert!(refused.contains(r#""code":"not_saved""#), "{refused}");
        assert_eq!(std::fs::read(&path).unwrap(), current, "left untouched");
        assert!(!ask(shop_logins).contains("from-browser"), "rolled back");
    }
    let saved = ask(save_request);
    assert!(
        saved.contains(r#""type":"saved""#) && saved.contains(r#""existing":false"#),
        "{saved}"
    );
    assert_ne!(std::fs::read(&path).unwrap(), current, "on disk now");
    let shop = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "shop.example")
        .expect("listed");
    app.invoke_select(shop as i32);
    app.invoke_delete_item();
    let github = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "GitHub")
        .unwrap();
    app.invoke_select(github as i32);

    // ---- an icon taken from another website ----
    app.invoke_edit_item();
    app.set_ed_icon_url("  github.example ".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    app.invoke_edit_item();
    assert_eq!(app.get_ed_icon_url(), "https://github.example");
    app.set_ed_icon_url("".into());
    app.invoke_save_item();
    yes_if_asked(&app);

    // ---- password history: the old password is kept when it changes ----
    assert_eq!(app.get_detail_title(), "GitHub");
    assert_eq!(app.get_detail_history_count(), 0);
    assert!(app.get_detail_strength_bits() >= 1);
    app.invoke_edit_item();
    type_into(&app, 4, "password123");
    assert!(
        app.get_ed_strength_bits() > 0,
        "strength shown while typing"
    );
    assert_eq!(app.get_ed_weakness(), 3, "a very common password");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_history_count(), 1);
    assert!(app.get_detail_strength_bits() < 50);
    assert_eq!(app.get_detail_weakness(), 3);
    assert_eq!(app.get_detail_age_unit(), 0, "changed today");
    app.invoke_show_history();
    assert!(app.get_detail_history_shown());
    assert_eq!(app.get_detail_history().row_data(0).unwrap().password, "");
    app.invoke_reveal_history(0);
    assert_eq!(
        app.get_detail_history().row_data(0).unwrap().password,
        "gh-item-pass"
    );
    app.invoke_reveal_history(0);
    assert_eq!(app.get_detail_history().row_data(0).unwrap().password, "");

    // ---- password health ----
    app.invoke_open_health();
    assert_eq!(app.get_panel(), Panel::Health);
    assert!(app.get_health_logins() >= 1);
    assert!(
        app.get_health_counts().row_data(1).unwrap() >= 1,
        "a weak one"
    );
    assert!(app.get_health_score() < 100);
    app.set_health_filter(1);
    app.invoke_health_filter_changed(1);
    let weak = app.get_health_rows();
    let github_row = (0..weak.row_count())
        .find(|&i| weak.row_data(i).unwrap().title == "GitHub")
        .expect("GitHub listed as weak");
    assert_eq!(weak.row_data(github_row).unwrap().problem, 2);
    // U91: no "Change on the site" where the bundled list doesn't name the change page
    // (github.com isn't in it): a guess at /.well-known/change-password leads nowhere.
    assert!(!weak.row_data(github_row).unwrap().has_site);
    // F25: a warning ignored leaves the counts and the list, and comes back with Don't ignore.
    let weak_count = app.get_health_counts().row_data(1).unwrap();
    app.invoke_health_ignore(i32::try_from(github_row).unwrap());
    assert_eq!(app.get_health_counts().row_data(1).unwrap(), weak_count - 1);
    assert_eq!(app.get_health_ignored(), 1);
    let rows = app.get_health_rows();
    assert!((0..rows.row_count()).all(|i| rows.row_data(i).unwrap().title != "GitHub"));
    app.set_health_filter(-2);
    app.invoke_health_filter_changed(-2);
    let ignored = app.get_health_rows();
    assert_eq!(ignored.row_count(), 1);
    assert!(ignored.row_data(0).unwrap().ignored);
    assert_eq!(ignored.row_data(0).unwrap().title, "GitHub");
    app.invoke_health_unignore(0);
    assert_eq!(app.get_health_ignored(), 0);
    assert_eq!(app.get_health_counts().row_data(1).unwrap(), weak_count);
    app.set_health_filter(1);
    app.invoke_health_filter_changed(1);
    app.invoke_health_open(i32::try_from(github_row).unwrap());
    assert_eq!(app.get_panel(), Panel::Detail);
    assert_eq!(app.get_detail_title(), "GitHub");
    app.set_health_filter(-1);
    // The leak watch (off until turned on): every login checked once a day; a new leak is told
    // once and Password health shows it.
    controller.set_leak_batch(|queries| Ok(queries.iter().map(|(i, _)| (*i, 3)).collect()));
    assert!(!app.get_leaks_checked());
    app.set_notice_code(0);
    app.set_leak_watch(true);
    app.invoke_settings_changed();
    assert_eq!(app.get_notice_code(), 67, "{}", app.get_error_detail());
    assert!(app.get_leaks_checked());
    app.set_notice_code(0);
    app.invoke_settings_changed();
    assert_ne!(
        app.get_notice_code(),
        67,
        "checked today already: nothing new to tell"
    );
    app.set_leak_watch(false);
    app.invoke_settings_changed();
    app.invoke_clear_history();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_history_count(), 0);
    assert_eq!(app.get_notice_code(), 24);

    // ---- locking with Windows (on by default) ----
    app.invoke_open_settings();
    assert!(app.get_lock_with_windows());
    app.set_lock_with_windows(false);
    app.invoke_settings_changed();
    Controller::windows_session_ended(SessionEvent::Locked);
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "turned off: Windows locking leaves the vault open"
    );
    // F25: Password health's review names it, until told to stop.
    app.invoke_open_health();
    let review = app.get_health_review();
    let at = (0..review.row_count())
        .find(|&i| review.row_data(i).unwrap().code == 2)
        .expect("named in the review");
    app.invoke_review_ignore(i32::try_from(at).unwrap());
    let review = app.get_health_review();
    assert!((0..review.row_count()).all(|i| review.row_data(i).unwrap().code != 2));
    app.invoke_open_settings();
    app.set_lock_with_windows(true);
    app.invoke_settings_changed();

    // F17: hidden in the notification area, the vault stays open, unless Settings → Security
    // locks it then too.
    assert!(!app.get_lock_on_tray());
    assert!(app.get_conceal_on_blur());
    assert!(controller.close_to_tray(true));
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "off by default: still open"
    );
    app.set_lock_on_tray(true);
    app.invoke_settings_changed();
    assert!(controller.close_to_tray(true));
    assert_eq!(app.get_screen(), Screen::Unlock);
    app.set_lock_on_tray(false);
    app.invoke_settings_changed();
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    // F26: the shortcut from any program locks (pressed here by hand: tests register none),
    // and the search one shows the vault with its search ready.
    assert_eq!(app.get_quick_hotkey(), 1);
    assert_eq!(app.get_lock_hotkey(), 0);
    Controller::hotkey_pressed(2);
    assert_eq!(app.get_screen(), Screen::Unlock);
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    Controller::hotkey_pressed(1);
    assert_eq!(app.get_screen(), Screen::Vault);

    // ---- starting at sign-in (Windows keeps it; these tests keep it in memory) ----
    app.invoke_open_settings();
    assert!(!app.get_start_at_sign_in());
    assert!(
        app.get_start_in_tray(),
        "waits in the notification area by default"
    );
    app.invoke_start_at_sign_in_changed(true);
    assert!(app.get_start_at_sign_in());
    assert_eq!(app.get_error_code(), 0);
    assert!(controller.starts_in_tray());
    app.set_start_in_tray(false);
    app.invoke_settings_changed();
    assert!(!controller.starts_in_tray());
    assert!(
        !vault_platform::DeviceState::load()
            .unwrap()
            .settings
            .start_in_tray
    );
    app.invoke_open_settings();
    assert!(
        app.get_start_at_sign_in(),
        "still on when Settings opens again"
    );
    assert!(!app.get_start_in_tray());
    app.set_start_in_tray(true);
    app.invoke_settings_changed();
    app.invoke_start_at_sign_in_changed(false);
    assert!(!app.get_start_at_sign_in());
    // The entry started another program file (an older copy, or not Vault at all): said so.
    Controller::sign_in_start_moved(r"C:\Old\vault-desktop.exe");
    assert_eq!(app.get_notice_code(), 90);
    assert_eq!(app.get_notice_arg(), r"C:\Old\vault-desktop.exe");

    // ---- vault settings ----
    app.invoke_open_settings();
    assert_eq!(app.get_history_limit(), 10);
    app.set_vault_name_edit("x".repeat(61).into());
    app.invoke_vault_settings_changed();
    assert_eq!(app.get_error_code(), 27);
    app.set_vault_name_edit("Home".into());
    app.set_history_limit(3);
    app.invoke_vault_settings_changed();
    assert_eq!(app.get_vault_name(), "Home");
    assert_eq!(app.get_notice_code(), 26);
    assert_eq!((app.get_kdf_memory(), app.get_kdf_passes()), (64, 2));

    // ---- generator ----
    app.invoke_open_generator();
    assert_eq!(app.get_panel(), Panel::Generator);
    assert_eq!(app.get_gen_result().chars().count(), 24);
    app.set_gen_mode(1);
    app.invoke_regenerate();
    assert!(app.get_gen_result().split('-').count() >= 6);
    assert!(app.get_gen_bits() >= 77);
    // Word case and separator.
    app.set_gen_word_case(1);
    app.set_gen_separator(".".into());
    app.invoke_regenerate();
    let phrase = app.get_gen_result().to_string();
    assert!(phrase.split('.').count() >= 6, "{phrase}");
    assert_eq!(phrase, phrase.to_uppercase());
    // A word list of one's own.
    let list = dir.path().join("palavras.txt");
    std::fs::write(
        &list,
        (0..600)
            .map(|i| format!("palavra{i}\n"))
            .collect::<String>(),
    )
    .unwrap();
    controller.add_wordlist_file(&list);
    assert_eq!(app.get_gen_wordlist(), 1);
    assert!(app.get_gen_wordlist_removable());
    assert!(
        app.get_gen_result()
            .to_lowercase()
            .split('.')
            .all(|w| w.starts_with("palavra"))
    );
    let short = dir.path().join("short.txt");
    std::fs::write(&short, "um\ndois\n").unwrap();
    controller.add_wordlist_file(&short);
    assert_eq!(app.get_error_code(), 25);
    app.invoke_remove_wordlist();
    assert_eq!(app.get_gen_wordlist(), 0);
    app.set_gen_word_case(0);
    app.set_gen_separator("-".into());
    // Random characters: extended ASCII plus extra characters, minus excluded ones.
    app.set_gen_mode(0);
    app.set_gen_lowercase(false);
    app.set_gen_uppercase(false);
    app.set_gen_digits(false);
    app.set_gen_symbols(false);
    app.set_gen_extended(true);
    app.set_gen_also_use("xyz".into());
    app.set_gen_never_use("é".into());
    app.invoke_regenerate();
    assert_eq!(app.get_gen_alphabet(), 96);
    assert!(
        app.get_gen_result()
            .chars()
            .all(|c| "xyz".contains(c) || ('\u{a1}'..='\u{ff}').contains(&c))
    );
    app.set_gen_lowercase(true);
    app.set_gen_uppercase(true);
    app.set_gen_digits(true);
    app.set_gen_symbols(true);
    app.set_gen_extended(false);
    app.set_gen_also_use("".into());
    app.set_gen_never_use("".into());

    // ---- settings: master password and kit ----
    app.invoke_open_settings();
    type_into(&app, 5, "not the current one");
    type_into(&app, 6, NEW_PASSWORD);
    type_into(&app, 7, NEW_PASSWORD);
    app.invoke_change_password();
    assert_eq!(app.get_error_code(), 11, "wrong current password");
    type_into(&app, 5, PASSWORD);
    app.invoke_change_password();
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_notice_code(), 7);

    // ---- unlock protection: Argon2id level, checked with the current password ----
    app.invoke_open_settings();
    assert_eq!(
        app.get_kdf_current(),
        -1,
        "the test vault uses the minimum cost"
    );
    app.set_kdf_level(0);
    type_into(&app, 9, "not the current one");
    app.invoke_change_kdf();
    assert_eq!(app.get_error_code(), 11);
    assert!(app.get_kdf_failed(), "the error shows on that card");
    type_into(&app, 9, NEW_PASSWORD);
    app.invoke_change_kdf();
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_notice_code(), 30);
    assert_eq!(app.get_kdf_current(), 0);
    assert_eq!(length(&app, 9), 0, "the password field is cleared");
    assert_ne!(app.get_unlock_time(), "");
    // Other hash methods (scrypt, PBKDF2-SHA-256) and back to Argon2id.
    assert_eq!(app.get_kdf_current_method(), 0);
    for method in [1, 2, 0] {
        app.invoke_open_settings();
        app.set_kdf_method(method);
        type_into(&app, 9, NEW_PASSWORD);
        app.invoke_change_kdf();
        assert_eq!(
            app.get_error_code(),
            0,
            "detail: {}",
            app.get_error_detail()
        );
        assert_eq!(
            (app.get_kdf_current_method(), app.get_kdf_current()),
            (method, 0)
        );
        app.invoke_lock();
        type_into(&app, 0, NEW_PASSWORD);
        app.invoke_unlock();
        assert_eq!(app.get_screen(), Screen::Vault, "method {method} unlocks");
    }

    type_into(&app, 5, NEW_PASSWORD);
    app.invoke_show_kit();
    assert_eq!(app.get_kit_secret_key(), secret_key.as_str());
    app.invoke_hide_kit();

    // ---- emergency kit page: printing from memory on Windows ----
    app.invoke_open_kit();
    assert_eq!(app.get_panel(), Panel::Kit);
    assert_eq!(
        app.get_kit_secret_key(),
        "",
        "hidden until the password is typed"
    );
    app.invoke_print_kit();
    let print_dir = dir.path().join("home").join("print");
    assert!(
        !print_dir.exists(),
        "nothing to print before the kit is shown"
    );
    type_into(&app, 5, NEW_PASSWORD);
    app.invoke_show_kit();
    assert_eq!(app.get_kit_secret_key(), secret_key.as_str());
    // The PDF files' password, shown with the kit and gone with it (CRYPTO.md §3.10): four
    // words. No item lock yet, so nothing more stands before it.
    let pdf_password = app.get_kit_pdf_password().to_string();
    assert_eq!(pdf_password.split(' ').count(), 4, "{pdf_password}");
    assert!(!app.get_kit_keys_locked());
    app.invoke_copy_kit_pdf_password();
    assert_eq!(app.get_notice_code(), 123);
    app.invoke_print_kit();
    #[cfg(windows)]
    assert!(
        !print_dir.exists(),
        "native printing creates no temporary PDF"
    );
    let opened = controller.kit_pdf_for_test(true).unwrap();
    assert!(
        opened
            .windows(secret_key.len())
            .any(|w| w == secret_key.as_bytes())
    );
    assert_eq!(app.get_notice_code(), 16);
    std::fs::create_dir_all(&print_dir).unwrap();
    std::fs::write(print_dir.join("legacy-kit.pdf"), b"an old print file").unwrap();

    // ---- a new kit: new recovery parts, and the old ones stop working ----
    assert_eq!(app.get_vault_recovery(), 2);
    assert_eq!(app.get_kit_part_a(), "", "parts can't be shown again");
    type_into(&app, 5, NEW_PASSWORD);
    app.invoke_new_parts();
    assert_eq!(
        app.get_notice_code(),
        8,
        "detail: {}",
        app.get_error_detail()
    );
    let old_parts = parts;
    let parts = [
        app.get_kit_part_a(),
        app.get_kit_part_b(),
        app.get_kit_part_c(),
    ]
    .map(|part| part.to_string());
    assert!(parts[0].starts_with("A0-") && parts[0] != old_parts[0]);
    assert_eq!(app.get_kit_secret_key(), secret_key.as_str());
    let new_pdf_password = app.get_kit_pdf_password().to_string();
    assert!(
        new_pdf_password.split(' ').count() == 4 && new_pdf_password != pdf_password,
        "a new kit, a new password"
    );
    app.invoke_hide_kit();
    assert_eq!(app.get_kit_part_c(), "");
    assert_eq!(app.get_kit_pdf_password(), "");
    // Shown again, the kit's password is the same: nothing was stored for it.
    type_into(&app, 5, NEW_PASSWORD);
    app.invoke_show_kit();
    assert_eq!(app.get_kit_pdf_password(), new_pdf_password.as_str());
    app.invoke_hide_kit();

    // ---- lock (here: Windows locked the session) and unlock ----
    Controller::windows_session_ended(SessionEvent::Locked);
    assert_eq!(app.get_screen(), Screen::Unlock);
    assert_eq!(app.get_items().row_count(), 0);
    assert_eq!(
        std::fs::read_dir(&print_dir).unwrap().count(),
        0,
        "legacy print copies still cleared on lock"
    );
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_error_code(), 1, "old password no longer works");
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(app.get_total_items(), 1);

    // ---- the security log: what was done here, newest first, no secret in it ----
    app.invoke_open_settings();
    // Every page of it, ten lines each.
    let mut log: Vec<crate::ui::SecurityLine> = Vec::new();
    for _ in 0..app.get_security_log_pages() {
        log.extend(app.get_security_log().iter());
        app.invoke_security_log_turn(1);
    }
    let kinds: Vec<i32> = log.iter().map(|line| line.kind).collect();
    assert_eq!(
        kinds[..2],
        [1, 2],
        "the unlock, after the wrong password: {kinds:?}"
    );
    assert_eq!(log[0].detail, "password");
    assert!(
        kinds.contains(&15),
        "the master password changed: {kinds:?}"
    );
    assert!(kinds.contains(&9), "the kit printed: {kinds:?}");
    let fill = log
        .iter()
        .find(|line| line.kind == 3 && line.detail == "login")
        .expect("the extension's fill");
    assert_eq!(fill.site, "github.com");
    assert!(
        log.iter()
            .any(|line| line.kind == 3 && line.detail == "passkey"),
        "the passkey it signed in with"
    );
    let file = std::fs::read(
        vault_platform::security_log::SecurityLog::for_vault(
            &Vault::inspect(&std::fs::read(&path).unwrap())
                .unwrap()
                .id_hex,
        )
        .unwrap()
        .path(),
    )
    .unwrap();
    assert!(!file.windows(6).any(|w| w == b"github"), "sealed on disk");
    app.invoke_security_log_clear();
    let kinds: Vec<i32> = app
        .get_security_log()
        .iter()
        .map(|line| line.kind)
        .collect();
    assert_eq!(kinds, [13], "one line says it was cleared");

    // ---- browsers connect independently, and a selected browser can be revoked ----
    let earlier = key;
    let pairing = connect();
    let key = pairing.key.as_bytes().to_vec();
    assert_eq!(app.get_pairing_code(), pairing.code.as_str());
    type_into(&app, 14, NEW_PASSWORD);
    app.invoke_pairing_decided(true);
    assert_eq!(app.get_error_code(), 0);
    let ask = |message: &str| sealed(&key, message);
    check_browser_revocation(&app, &controller, &earlier, &key, &sealed, &sealed_as);

    // ---- item lock: secrets wait for a second check, the rest stays visible ----
    let relock = |app: &AppWindow| {
        app.invoke_lock();
        type_into(app, 0, NEW_PASSWORD);
        app.invoke_unlock();
        assert_eq!(app.get_screen(), Screen::Vault);
    };
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert_eq!(app.get_totp_count(), 1);
    app.invoke_edit_item();
    app.set_ed_reprompt(true);
    app.invoke_save_item();
    yes_if_asked(&app);
    assert!(app.get_detail_locked(), "marked: locked from now on");
    assert!(
        ask(r#"{"type":"logins","url":"https://github.com/"}"#).contains(r#""locked":true"#),
        "the extension sees the item lock too"
    );
    assert_eq!(app.get_detail_check(), 0, "the master password by default");
    assert_eq!(app.get_detail_title(), "GitHub");
    assert_eq!(
        app.get_detail_username(),
        "",
        "a whole-item lock keeps only the title"
    );
    assert_eq!(app.get_detail_urls().row_count(), 0);
    assert!(!app.get_detail_has_password());
    assert_eq!(app.get_totp_code(), "");
    assert_eq!(app.get_detail_codes_total(), 0);
    let previous_notice = app.get_notice_code();
    app.invoke_copy_username();
    assert_eq!(app.get_notice_code(), previous_notice);
    // No route reaches the secrets: reveal, copy and edit do nothing, and delete asks the
    // item's check before anything happens.
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "");
    app.invoke_copy_password();
    assert_ne!(app.get_notice_code(), 1);
    app.invoke_copy_totp();
    assert_ne!(app.get_notice_code(), 3);
    app.invoke_edit_item();
    assert_eq!(app.get_panel(), Panel::Detail);
    let trash = app.get_counts().row_data(10);
    app.invoke_delete_item();
    assert!(app.get_secret_prompt(), "the item's check is asked");
    app.invoke_secret_prompt_answer(false);
    assert_eq!(app.get_total_items(), 1, "refused: still there");
    assert_eq!(app.get_counts().row_data(10), trash, "and not in the trash");
    // The Authenticator still lists its code, masked and not copyable.
    assert_eq!(app.get_totp_count(), 1);
    app.invoke_open_authenticator();
    assert!(app.get_auth_locked() && !app.get_auth_guarded_open());
    let row = app.get_auth_rows().row_data(0).unwrap();
    assert_eq!(row.title, "GitHub");
    assert!(row.locked && row.code.is_empty());
    app.invoke_auth_copy(0);
    assert_ne!(app.get_notice_code(), 3);
    assert!(app.get_secret_prompt());
    app.invoke_secret_prompt_answer(false);
    // The kit page's keys and PDF password wait for the item lock too, and its check opens
    // them there.
    app.invoke_open_kit();
    type_into(&app, 5, NEW_PASSWORD);
    app.invoke_show_kit();
    assert_ne!(app.get_kit_pdf_password(), "");
    assert!(app.get_kit_keys_locked());
    assert!(controller.kit_pdf_for_test(false).is_none());
    assert!(controller.kit_pdf_for_test(true).is_none());
    app.invoke_copy_kit_pdf_password();
    assert_ne!(app.get_notice_code(), 123);
    type_into(&app, 11, NEW_PASSWORD);
    app.invoke_unlock_item();
    assert!(!app.get_kit_keys_locked());
    app.invoke_copy_kit_pdf_password();
    assert_eq!(app.get_notice_code(), 123);
    app.invoke_lock_secrets();
    assert!(app.get_kit_keys_locked());
    app.invoke_hide_kit();
    app.invoke_open_authenticator();
    assert!(app.get_auth_locked());
    // The check, typed there, opens every locked item at once.
    type_into(&app, 11, "not the master password");
    app.invoke_unlock_item();
    assert_eq!(app.get_error_code(), 35);
    assert_eq!(app.get_error_detail(), "4", "tries left");
    assert!(app.get_auth_locked());
    type_into(&app, 11, NEW_PASSWORD);
    app.invoke_unlock_item();
    assert_eq!(app.get_error_code(), 0);
    assert_eq!(length(&app, 11), 0, "what was typed is cleared");
    assert!(!app.get_auth_locked() && app.get_auth_guarded_open());
    let row = app.get_auth_rows().row_data(0).unwrap();
    assert!(!row.locked);
    assert_eq!(row.code.len(), 7);
    app.invoke_auth_copy(0);
    assert_eq!(app.get_notice_code(), 3);
    // A vault made here asks at every use: the copy was its one use, and the codes closed
    // again. Five minutes from here on, as vaults had before.
    assert!(app.get_auth_locked(), "one use, spent");
    app.invoke_item_lock_open_for(2);
    type_into(&app, 11, NEW_PASSWORD);
    app.invoke_unlock_item();
    assert!(!app.get_auth_locked());
    app.invoke_auth_open(0);
    assert_eq!(app.get_panel(), Panel::Detail);
    assert!(!app.get_detail_locked() && app.get_detail_guarded_open());
    assert!(app.get_detail_has_password());
    // Locked again by hand; opened from the item page this time.
    app.invoke_lock_secrets();
    assert_eq!(app.get_notice_code(), 39);
    assert!(app.get_detail_locked() && !app.get_detail_has_password());
    type_into(&app, 11, NEW_PASSWORD);
    app.invoke_unlock_item();
    assert!(!app.get_detail_locked());
    app.invoke_edit_item();
    assert_eq!(app.get_panel(), Panel::Editor);
    app.set_ed_reprompt(false);
    app.invoke_save_item();
    yes_if_asked(&app);
    assert!(!app.get_detail_guarded_open());
    app.invoke_lock_secrets();
    assert!(!app.get_detail_locked(), "no longer marked");

    // A PIN for every item, set after a master password check. From here the locked
    // secrets are encrypted under a key only the PIN opens.
    app.invoke_open_settings();
    // No lock yet: the form starts on the suggestion, a PIN on every item, with Hello.
    assert_eq!(
        (
            app.get_guard_all(),
            app.get_guard_check(),
            app.get_guard_current_check()
        ),
        (true, 1, 0)
    );
    assert!(app.get_guard_hello());
    assert!(!app.get_guard_encrypts());
    app.set_guard_check(1);
    app.set_guard_all(true);
    // Windows Hello is turned on further down, on its own.
    app.set_guard_hello(false);
    type_into(&app, 12, "12");
    type_into(&app, 13, "not the current one");
    app.invoke_save_guard();
    assert_eq!(app.get_error_code(), 11);
    assert!(app.get_guard_failed(), "the error shows on that card");
    type_into(&app, 13, NEW_PASSWORD);
    app.invoke_save_guard();
    assert_eq!(app.get_error_code(), 36, "two digits are not a PIN");
    type_into(&app, 12, "4821");
    type_into(&app, 13, NEW_PASSWORD);
    app.invoke_save_guard();
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_notice_code(), 37);
    assert_eq!(app.get_guard_current_check(), 1);
    assert!(app.get_guard_encrypts() && !app.get_secrets_open());
    assert_eq!((length(&app, 12), length(&app, 13)), (0, 0));
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert!(app.get_detail_locked(), "every item is locked now");
    assert_eq!(app.get_detail_check(), 1);
    assert!(
        !app.get_detail_fresh_check(),
        "a secret-only lock leaves public details visible"
    );
    assert!(!app.get_detail_username().is_empty());
    app.invoke_reveal();
    assert!(app.get_secret_prompt());
    assert_eq!(app.get_revealed_password(), "");
    type_into(&app, 11, "4821");
    app.invoke_secret_prompt_answer(true);
    assert!(!app.get_secret_prompt());
    assert!(!app.get_revealed_password().is_empty());
    app.invoke_lock_secrets();
    check_locked_item_removal(&app);
    // The extension: the PIN typed in its window opens the one login asked for, on the same
    // count of wrong tries.
    let listed = ask(r#"{"type":"logins","url":"https://github.com/"}"#);
    assert!(listed.contains(r#""check":"pin""#) && listed.contains(r#""locked":true"#));
    let fill = |pin: &str| {
        ask(&format!(
            r#"{{"type":"fill","url":"https://github.com/","id":"{id}","check":"{pin}"}}"#
        ))
    };
    assert!(
        ask(&format!(
            r#"{{"type":"fill","url":"https://github.com/","id":"{id}"}}"#
        ))
        .contains(r#""code":"item_locked","check":"pin""#)
    );
    let wrong = fill("0000");
    assert!(
        wrong.contains(r#""code":"wrong_check""#) && wrong.contains(r#""left":4"#),
        "{wrong}"
    );
    app.set_notice_code(0);
    let right = fill("4821");
    assert!(right.contains(r#""password":""#), "{right}");
    assert_eq!(app.get_notice_code(), 40);
    // One right answer in the browser lasts as long as one in the app (Settings → Item lock):
    // the lock stays open until its timer, or Lock, closes it.
    assert!(app.get_secrets_open());
    app.invoke_lock_secrets();
    assert!(!app.get_secrets_open());
    // The same PIN opens the extension's window, on the same count of wrong tries, and opens
    // no item: its token is good for the window's requests, until the vault locks.
    assert_eq!(
        json(ask(r#"{"type":"open_window"}"#)),
        serde_json::json!({"type": "verify", "check": "pin", "hello": false})
    );
    let wrong = json(ask(r#"{"type":"open_window","check":"0000"}"#));
    assert_eq!(
        (&wrong["code"], &wrong["left"]),
        (&"wrong_check".into(), &4.into())
    );
    let opened = json(ask(r#"{"type":"open_window","check":"4821"}"#));
    assert_eq!(opened["type"], "window_opened", "{opened}");
    // The window's right answer is the first of "one right answer lasts" (five minutes
    // here): what it opened stays open, and the window's first password asks nothing more.
    assert!(app.get_secrets_open());
    let token = opened["window"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 32);
    let in_window = |token: &str, message: &str| {
        json(sealed_as(
            &key,
            &format!(
                r#"{{"version":"{extension_version}","window":"{token}","request":{message}}}"#
            ),
        ))
    };
    let list = r#"{"type":"vault","url":"https://github.com/"}"#;
    assert_eq!(in_window(&token, list)["type"], "vault");
    // "Open in Vault": the app shows the login's page; an unknown id, nothing.
    app.set_panel(Panel::Generator);
    let show = |id: &str| in_window(&token, &format!(r#"{{"type":"show_item","id":"{id}"}}"#));
    assert_eq!(show(&"0".repeat(32))["code"], "no_match");
    assert_eq!(app.get_panel(), Panel::Generator);
    assert_eq!(show(&id)["type"], "shown");
    assert_eq!(app.get_panel(), Panel::Detail);
    assert_eq!(app.get_detail_title(), "GitHub");
    let shown = in_window(&token, &format!(r#"{{"type":"reveal","id":"{id}"}}"#));
    assert_eq!(shown["type"], "reveal", "{shown}");
    assert_eq!(
        in_window(&token, r#"{"type":"close_window"}"#)["type"],
        "window_closed"
    );
    // Lock closes it again, in the app and for the browser.
    app.invoke_lock_secrets();
    app.invoke_select(0);
    assert!(app.get_detail_locked(), "locked again in the app");
    assert!(
        app.get_detail_has_password(),
        "the masked password row remains visible"
    );
    assert_eq!(app.get_revealed_password(), "");
    // Windows Hello as the easy way in: turned on with the item lock, it opens locked items
    // in the app and for the extension, with nothing typed.
    assert!(!app.get_guard_hello_on());
    app.invoke_open_settings();
    assert!(!app.get_guard_hello());
    app.set_guard_hello(true);
    type_into(&app, 13, NEW_PASSWORD);
    app.invoke_save_guard();
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert!(app.get_detail_locked() && app.get_guard_hello_on());
    app.invoke_unlock_item_hello();
    assert!(!app.get_detail_locked() && app.get_detail_has_password());
    app.invoke_lock_secrets();
    let listed = ask(r#"{"type":"logins","url":"https://github.com/"}"#);
    assert!(listed.contains(r#""hello":true"#), "{listed}");
    let by_hello = ask(&format!(
        r#"{{"type":"fill","url":"https://github.com/","id":"{id}","hello":true}}"#
    ));
    assert!(by_hello.contains(r#""password":""#), "{by_hello}");
    // Kept open for as long as one right answer lasts, as in the app; Lock closes it.
    assert!(app.get_secrets_open());
    // Meanwhile nothing more is asked: an extension whose list of logins was taken before
    // the lock opened still says `hello`, and Windows Hello doesn't come up again, for a
    // fill, a code, a password shown or copied.
    let prompts = hello.prompts.load(Ordering::SeqCst);
    let again = ask(&format!(
        r#"{{"type":"fill","url":"https://github.com/","id":"{id}","hello":true}}"#
    ));
    assert!(again.contains(r#""password":""#), "{again}");
    let code = json(ask(&format!(
        r#"{{"type":"reveal","id":"{id}","what":"code","hello":true}}"#
    )));
    assert_eq!(code["type"], "code_shown", "{code}");
    // The code's end on the app's clock, to the millisecond: a whole period's step.
    let period = code["period"].as_u64().unwrap();
    assert_eq!(
        code["ends"].as_u64().unwrap() % (period * 1000),
        0,
        "{code}"
    );
    let revealed = json(ask(&format!(
        r#"{{"type":"reveal","id":"{id}","hello":true}}"#
    )));
    assert_eq!(revealed["type"], "reveal", "{revealed}");
    let copied = json(ask(&format!(
        r#"{{"type":"copy","id":"{id}","what":"password","hello":true}}"#
    )));
    assert_eq!(copied["type"], "copied", "{copied}");
    assert_eq!(
        hello.prompts.load(Ordering::SeqCst),
        prompts,
        "no prompt while one right answer lasts"
    );
    app.invoke_lock_secrets();
    assert!(!app.get_secrets_open());
    // Closed: the next one asks again.
    let after = ask(&format!(
        r#"{{"type":"fill","url":"https://github.com/","id":"{id}","hello":true}}"#
    ));
    assert!(after.contains(r#""password":""#), "{after}");
    assert_eq!(hello.prompts.load(Ordering::SeqCst), prompts + 1);
    app.invoke_lock_secrets();
    // Cancelled at the prompt: the extension is told to ask for the PIN instead.
    hello.cancel.store(true, Ordering::SeqCst);
    let cancelled = ask(&format!(
        r#"{{"type":"fill","url":"https://github.com/","id":"{id}","hello":true}}"#
    ));
    assert!(
        cancelled.contains(r#""code":"item_locked","check":"pin""#),
        "{cancelled}"
    );
    app.invoke_unlock_item_hello();
    assert!(app.get_detail_locked() || !app.get_secrets_open());
    hello.cancel.store(false, Ordering::SeqCst);
    // Every use asks, one right answer lasting five minutes: the PIN typed once in the
    // browser isn't asked again until then (nor is Windows Hello), and Lock ends it.
    app.invoke_lock_secrets();
    app.set_browser_always_asks(true);
    app.invoke_settings_changed();
    let plain = format!(r#"{{"type":"fill","url":"https://github.com/","id":"{id}"}}"#);
    assert!(ask(&plain).contains(r#""code":"item_locked""#));
    assert!(fill("4821").contains(r#""password":""#));
    let kept = ask(&plain);
    assert!(kept.contains(r#""password":""#), "not asked again: {kept}");
    let prompts = hello.prompts.load(Ordering::SeqCst);
    let kept = ask(&format!(
        r#"{{"type":"copy","id":"{id}","what":"code","hello":true}}"#
    ));
    assert!(kept.contains(r#""type":"copied""#), "{kept}");
    assert_eq!(hello.prompts.load(Ordering::SeqCst), prompts);
    app.invoke_lock_secrets();
    assert!(
        ask(&plain).contains(r#""code":"item_locked""#),
        "asked again"
    );
    app.set_browser_always_asks(false);
    app.invoke_settings_changed();
    assert_eq!(app.get_detail_title(), "GitHub");
    assert!(
        app.get_detail_has_password(),
        "the masked password row remains visible"
    );
    assert_eq!(app.get_revealed_password(), "");
    assert_eq!(app.get_totp_count(), 1);
    // A new item is saved without the PIN, shows as locked, and is sealed under the item
    // lock when it next opens.
    let before = app.get_total_items();
    app.invoke_new_item();
    app.set_ed_title("Sealed at birth".into());
    type_into(&app, 4, "born-locked");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_panel(), Panel::Detail);
    assert_eq!(app.get_total_items(), before + 1);
    assert!(
        app.get_detail_locked(),
        "still asks before showing its secrets"
    );
    assert_eq!(controller.pending_seal(), Some(1));
    type_into(&app, 11, "4821");
    app.invoke_unlock_item();
    assert!(app.get_secrets_open() && !app.get_detail_locked());
    assert_eq!(
        controller.pending_seal(),
        Some(0),
        "sealed once the lock opened"
    );
    app.invoke_reveal();
    assert_eq!(app.get_revealed_password(), "born-locked");
    app.invoke_conceal();
    app.invoke_delete_item();
    assert_eq!(app.get_total_items(), before);
    app.invoke_lock_secrets();
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert!(app.get_detail_locked());
    type_into(&app, 11, "4821");
    app.invoke_unlock_item();
    assert!(!app.get_detail_locked());
    assert!(app.get_detail_has_password());
    assert_eq!(app.get_totp_code().len(), 7);
    // The generator's result, once it is a locked login's password, is not left on the
    // generator page (nor in Rust, to copy) when the item lock closes.
    app.invoke_open_generator();
    let made = app.get_gen_result().to_string();
    assert!(!made.is_empty());
    app.invoke_select_category(0);
    app.invoke_select(0);
    app.invoke_edit_item();
    app.invoke_use_generated();
    assert_eq!(app.get_panel(), Panel::Editor);
    assert_eq!(
        app.get_gen_result(),
        "",
        "handed to the editor: gone from the generator"
    );
    assert_eq!(controller.generated_result(), None);
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    app.invoke_lock_secrets();
    app.invoke_open_generator();
    assert_ne!(
        app.get_gen_result(),
        made.as_str(),
        "a new one, not the item's"
    );
    assert_ne!(
        controller.generated_result().as_deref(),
        Some(made.as_str())
    );
    // The generator shows what it made, item lock or not: it belongs to no item yet.
    assert!(!app.get_secret_prompt());
    assert!(!app.get_gen_result().contains('•'));
    // Typed into an item by hand and saved: the same.
    let typed = app.get_gen_result().to_string();
    app.invoke_select_category(0);
    app.invoke_select(0);
    type_into(&app, 11, "4821");
    app.invoke_unlock_item();
    app.invoke_edit_item();
    type_into(&app, 4, &typed);
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_gen_result(), "");
    assert_eq!(controller.generated_result(), None);
    // And closing the item lock clears whatever the generator showed.
    app.invoke_open_generator();
    assert!(!app.get_gen_result().is_empty());
    app.invoke_lock_secrets();
    assert_eq!(app.get_gen_result(), "");
    assert_eq!(controller.generated_result(), None);
    app.invoke_select_category(0);
    app.invoke_select(0);
    type_into(&app, 11, "4821");
    app.invoke_unlock_item();
    assert!(!app.get_detail_locked());
    // The password the rest of this test expects back.
    app.invoke_edit_item();
    type_into(&app, 4, "password123");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    // The vault locked while an item check runs in the background: when the check comes
    // back, the vault stays locked, on screen and for the extension.
    controller.lock_while_a_job_holds_the_vault();
    assert_eq!(app.get_screen(), Screen::Unlock);
    assert!(!app.get_secrets_open());
    assert!(raw(r#"{"type":"status"}"#).contains(r#""locked":true"#));
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert!(app.get_detail_locked(), "the item lock is closed again too");
    // A forgotten PIN is replaced with the master password alone.
    relock(&app);
    app.invoke_open_settings();
    type_into(&app, 12, "777777");
    type_into(&app, 13, NEW_PASSWORD);
    app.invoke_save_guard();
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_notice_code(), 37);
    // The PIN survives a save and a reopen; five wrong tries lock the whole vault. From the
    // third, each waits first (each_use.rs): the test's clock moves past each wait.
    relock(&app);
    app.invoke_select(0);
    assert!(app.get_detail_locked());
    ITEM_NOW.store(vault_platform::device::Clock::read().now, Ordering::SeqCst);
    controller.set_clock(item_clock);
    for left in ["4", "3", "2", "1"] {
        ITEM_NOW.fetch_add(
            vault_core::attempts::LONGEST_WAIT_SECONDS + 1,
            Ordering::SeqCst,
        );
        type_into(&app, 11, "4821");
        app.invoke_unlock_item();
        assert_eq!(app.get_error_code(), 35);
        assert_eq!(app.get_error_detail(), left);
        assert_eq!(app.get_screen(), Screen::Vault);
    }
    ITEM_NOW.fetch_add(
        vault_core::attempts::LONGEST_WAIT_SECONDS + 1,
        Ordering::SeqCst,
    );
    type_into(&app, 11, "4821");
    app.invoke_unlock_item();
    assert_eq!(app.get_screen(), Screen::Unlock, "locked out");
    assert_eq!(app.get_notice_code(), 38);
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_select(0);
    // The wait those wrong tries started outlasts the lock: the right PIN waits for it too.
    type_into(&app, 11, "777777");
    app.invoke_unlock_item();
    assert!(app.get_detail_locked(), "still waiting");
    ITEM_NOW.fetch_add(
        vault_core::attempts::LONGEST_WAIT_SECONDS + 1,
        Ordering::SeqCst,
    );
    type_into(&app, 11, "777777");
    app.invoke_unlock_item();
    assert!(!app.get_detail_locked());
    app.invoke_lock_secrets();
    // Back to no lock: the master password opens the sealed secrets for good.
    app.invoke_open_settings();
    app.set_guard_check(0);
    app.set_guard_all(false);
    type_into(&app, 13, NEW_PASSWORD);
    app.invoke_save_guard();
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_notice_code(), 37);
    assert!(!app.get_guard_encrypts());
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert!(!app.get_detail_locked(), "back to no lock");
    assert!(app.get_detail_has_password());
    assert_eq!(app.get_totp_count(), 1);

    // ---- keyfile: a file needed together with the master password ----
    app.invoke_open_settings();
    assert!(!app.get_keyfile_on());
    let keyfile = dir.path().join("test.keyfile");
    app.set_keyfile_target(keyfile.to_str().unwrap().into());
    type_into(&app, 10, "not the current one");
    app.invoke_keyfile_action(0);
    assert_eq!(app.get_error_code(), 11);
    assert!(app.get_keyfile_failed(), "the error shows on that card");
    assert!(!keyfile.exists(), "nothing written before the check");
    type_into(&app, 10, NEW_PASSWORD);
    app.invoke_keyfile_action(0);
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_notice_code(), 35);
    assert!(app.get_keyfile_on());
    assert!(keyfile.is_file());
    assert_eq!(length(&app, 10), 0);
    // The master password still checks out (it now needs the keyfile behind the scenes).
    type_into(&app, 5, NEW_PASSWORD);
    app.invoke_show_kit();
    assert_eq!(app.get_kit_secret_key(), secret_key.as_str());
    app.invoke_hide_kit();

    app.invoke_lock();
    assert!(app.get_needs_keyfile());
    assert_eq!(
        app.get_keyfile_path().as_str(),
        keyfile.to_str().unwrap(),
        "this computer remembers where the file is"
    );
    app.set_keyfile_path("".into());
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_error_code(), 32, "no keyfile, no vault");
    let other = dir.path().join("other.keyfile");
    std::fs::write(&other, "vault-keyfile-v1 not the right one\n").unwrap();
    app.set_keyfile_path(other.to_str().unwrap().into());
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(
        app.get_error_code(),
        34,
        "the right password with the wrong file"
    );
    assert_eq!(app.get_screen(), Screen::Unlock);
    app.set_keyfile_path(keyfile.to_str().unwrap().into());
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);

    app.invoke_open_settings();
    assert!(app.get_keyfile_on());
    type_into(&app, 10, NEW_PASSWORD);
    app.invoke_keyfile_action(2);
    assert_eq!(
        app.get_error_code(),
        0,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_notice_code(), 36);
    assert!(!app.get_keyfile_on());
    app.invoke_lock();
    assert!(!app.get_needs_keyfile());
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(app.get_total_items(), 1);

    // ---- quick unlock (fake Windows Hello) ----
    let id = app.get_vault_id().to_string();
    let home = dir.path().join("home");
    let enable = |app: &AppWindow| {
        app.set_quick_unlock_on(true);
        app.invoke_quick_unlock_toggled(true);
    };
    assert!(!app.get_quick_unlock_on());
    hello.cancel.store(true, Ordering::SeqCst);
    enable(&app);
    assert!(!app.get_quick_unlock_on(), "cancelled prompt leaves it off");
    hello.cancel.store(false, Ordering::SeqCst);
    enable(&app);
    assert!(app.get_quick_unlock_on());
    assert_eq!(app.get_notice_code(), 12);
    assert!(home.join(format!("quick-unlock-{id}.bin")).exists());

    app.invoke_lock();
    assert!(app.get_quick_unlock_on(), "offered on the lock screen");
    app.invoke_quick_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "detail: {}",
        app.get_error_detail()
    );
    assert_eq!(app.get_total_items(), 1);

    // Cancelling at unlock is silent.
    app.invoke_lock();
    hello.cancel.store(true, Ordering::SeqCst);
    app.invoke_quick_unlock();
    assert_eq!(app.get_screen(), Screen::Unlock);
    assert_eq!(app.get_error_code(), 0);
    hello.cancel.store(false, Ordering::SeqCst);

    // The master password is required again after the interval (here: no record at all).
    std::fs::remove_file(home.join(format!("last-password-{id}.bin"))).unwrap();
    app.invoke_quick_unlock();
    assert_eq!(app.get_error_code(), 16, "password due");
    assert_eq!(app.get_screen(), Screen::Unlock);
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_lock();
    app.invoke_quick_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "works again after the password"
    );

    // The master password session: filling while locked at most 10 times an hour, and when the
    // session ends the vault locks (and says why) and nothing more is filled while locked.
    assert!(controller.locked_fill_allowed(), "within the session");
    for _ in 0..10 {
        controller.locked_fill_used();
    }
    assert!(!controller.locked_fill_allowed(), "the hourly limit");
    controller.end_master_session_for_test();
    assert_eq!(app.get_screen(), Screen::Unlock, "the session ended");
    assert_eq!(app.get_notice_code(), 313);
    assert!(
        !controller.locked_fill_allowed(),
        "nothing filled after the end"
    );
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_open_settings();
    assert_eq!(app.get_master_session_hours(), 12, "12 hours by default");

    // After the app starts again, the master password comes first: Windows Hello's copy of
    // the key on disk is sealed with the vault key, so only an app that opened the vault in
    // this run can use it (U99). Nothing is filled while locked meanwhile either.
    controller.start_again();
    assert!(
        !controller.locked_fill_allowed(),
        "nothing filled while locked after a restart, until the vault opens"
    );
    app.invoke_lock();
    assert!(
        app.get_password_at_start(),
        "the lock screen asks for the password first"
    );
    let prompts = hello.prompts.load(Ordering::SeqCst);
    app.invoke_quick_unlock();
    assert_eq!(app.get_error_code(), 142);
    assert_eq!(app.get_screen(), Screen::Unlock);
    assert_eq!(
        hello.prompts.load(Ordering::SeqCst),
        prompts,
        "Windows Hello isn't even asked"
    );
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert!(
        controller.locked_fill_allowed(),
        "a new session from the master password"
    );
    app.invoke_lock();
    assert!(!app.get_password_at_start());
    app.invoke_quick_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "Windows Hello after the password"
    );
    // The file on disk alone, with Windows Hello's answer, opens nothing.
    let on_disk = std::fs::read(home.join(format!("quick-unlock-{id}.bin"))).unwrap();
    let file = std::fs::read(&path).unwrap();
    let answer = hello.secret(&id).unwrap();
    assert!(Vault::open_with_device(&file, &answer, &on_disk).is_err());

    // A different device secret (another PC, a reset TPM) cannot open it, and it is dropped.
    app.invoke_lock();
    hello.other_device.store(true, Ordering::SeqCst);
    app.invoke_quick_unlock();
    assert_eq!(app.get_error_code(), 15);
    assert!(!app.get_quick_unlock_on());
    assert!(!home.join(format!("quick-unlock-{id}.bin")).exists());
    hello.other_device.store(false, Ordering::SeqCst);
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);

    // Turned on again, then off from Settings.
    app.invoke_open_settings();
    enable(&app);
    assert!(app.get_quick_unlock_on());
    app.set_quick_unlock_on(false);
    app.invoke_quick_unlock_toggled(false);
    assert_eq!(app.get_notice_code(), 13);
    assert!(!home.join(format!("quick-unlock-{id}.bin")).exists());

    // Changing the master password turns it off.
    enable(&app);
    type_into(&app, 5, NEW_PASSWORD);
    type_into(&app, 6, PASSWORD);
    type_into(&app, 7, PASSWORD);
    app.invoke_change_password();
    assert_eq!(
        app.get_notice_code(),
        15,
        "detail: {}",
        app.get_error_detail()
    );
    assert!(!app.get_quick_unlock_on());
    type_into(&app, 5, PASSWORD);
    type_into(&app, 6, NEW_PASSWORD);
    type_into(&app, 7, NEW_PASSWORD);
    app.invoke_change_password();
    assert_eq!(app.get_notice_code(), 7);
    enable(&app);
    assert!(app.get_quick_unlock_on());

    // ---- a new device: the Secret Key must be typed once ----
    app.invoke_lock();
    secret_store::forget(&app.get_vault_id()).unwrap();
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_error_code(), 3, "Secret Key required");
    assert!(app.get_needs_secret_key());
    type_into(&app, 2, &secret_key.to_lowercase());
    app.invoke_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "detail: {}",
        app.get_error_detail()
    );
    assert!(!app.get_needs_secret_key());

    // ---- a new device without the Secret Key: two recovery parts stand in for it ----
    app.invoke_lock();
    secret_store::forget(&app.get_vault_id()).unwrap();
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_error_code(), 3, "Secret Key required");
    assert!(app.get_can_use_parts());
    app.set_use_parts(true);
    type_into(&app, 16, &parts[0]);
    type_into(&app, 17, &parts[0]);
    app.invoke_unlock();
    assert_eq!(app.get_error_code(), 46, "the same part twice");
    type_into(&app, 17, &old_parts[2]);
    app.invoke_unlock();
    assert_eq!(app.get_error_code(), 44, "a part of the old kit");
    type_into(&app, 17, "C0-1234567");
    app.invoke_unlock();
    assert_eq!(app.get_error_code(), 45, "not a whole part");
    type_into(&app, 17, &parts[2].to_lowercase().replace('-', " "));
    // The eye shows what was typed, a part also in boxes; closed again, nothing is shown.
    let secrets = app.global::<Secrets>();
    secrets.invoke_toggle_shown(17);
    assert_eq!(
        secrets.get_shown().row_data(17).unwrap(),
        parts[2].to_lowercase().replace('-', " ")
    );
    let cells = secrets.get_shown_cells().row_data(17).unwrap();
    assert_eq!(cells.row_count(), 34);
    assert_eq!(cells.row_data(0).unwrap(), "C");
    secrets.invoke_toggle_shown(17);
    assert_eq!(secrets.get_shown().row_data(17).unwrap(), "");
    assert_eq!(
        secrets.get_shown_cells().row_data(17).unwrap().row_count(),
        0
    );
    app.invoke_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "detail: {}",
        app.get_error_detail()
    );
    assert!(!app.get_needs_secret_key() && !app.get_use_parts());
    assert_eq!((length(&app, 16), length(&app, 17)), (0, 0), "parts wiped");
    assert!(
        secret_store::load(&app.get_vault_id()).unwrap().is_some(),
        "the Secret Key the parts brought back is remembered"
    );
    // Parts work once: these stopped working, and a new kit is offered at once.
    assert!(app.get_parts_used());
    assert_eq!(app.get_vault_recovery(), 0);
    let file = std::fs::read(&path).unwrap();
    assert!(
        !vault_core::Vault::inspect(&file)
            .unwrap()
            .has_recovery_parts
    );
    app.set_parts_used(false);
    app.invoke_new_parts_now();
    assert_eq!(app.get_panel(), Panel::Kit);
    assert_eq!(app.get_vault_recovery(), 2);
    let used_parts = parts.clone();
    let parts: Vec<String> = [
        app.get_kit_part_a(),
        app.get_kit_part_b(),
        app.get_kit_part_c(),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert!(parts[0].starts_with("A0-") && parts[0] != used_parts[0]);
    // On paper: the keys, or empty boxes to fill in by hand.
    app.set_kit_filled(false);
    let blank = controller.kit_pdf_for_test(true).unwrap();
    assert!(String::from_utf8_lossy(&blank).starts_with("%PDF-1.4"));
    assert!(!String::from_utf8_lossy(&blank).contains(&parts[0]));
    app.set_kit_filled(true);
    let printed = controller.kit_pdf_for_test(true).unwrap();
    assert!(String::from_utf8_lossy(&printed).contains(&parts[0]));
    // On screen, the kit's keys and its files' password stay out of the accessibility tree.
    let exposed = accessible_texts(&app);
    let secret_key = app.get_kit_secret_key().to_string();
    let pdf_password = app.get_kit_pdf_password().to_string();
    assert_eq!(pdf_password.split(' ').count(), 4);
    assert!(
        exposed.iter().all(|text| !text.contains(&secret_key)
            && !text.contains(&pdf_password)
            && parts.iter().all(|part| !text.contains(part.as_str()))),
        "{exposed:?}"
    );
    // Saved as a file, the kit keeps the Secret Key only (the three parts together open the
    // vault without the master password), and opens only with the kit's PDF password.
    let saved = controller.kit_pdf_for_test(false).unwrap();
    let raw = String::from_utf8_lossy(&saved);
    assert!(raw.contains("/Encrypt") && !raw.contains(&secret_key));
    assert!(vault_platform::kit_pdf::open_protected(&saved, "ABCD-EFGH-JKMN-PQRS-TVWX").is_none());
    let opened = vault_platform::kit_pdf::open_protected(&saved, &pdf_password).unwrap();
    let saved = String::from_utf8_lossy(&opened);
    assert!(parts.iter().all(|part| !saved.contains(part.as_str())));
    assert!(saved.contains(&secret_key) && saved.contains("SECRET KEY"));
    assert!(
        !saved.contains(&pdf_password),
        "a saved file doesn't carry its own password"
    );

    // ---- recovery with the emergency kit ----
    app.invoke_lock();
    app.invoke_show_recovery();
    assert_eq!(app.get_screen(), Screen::Recover);
    assert!(app.get_recover_with_parts());
    // First the parts, checked; then the new password.
    assert_eq!(app.get_recover_step(), 1);
    type_into(&app, 16, &parts[0]);
    type_into(&app, 17, "B0-not-a-part");
    type_into(&app, 18, &parts[2]);
    app.invoke_check_parts();
    assert_eq!((app.get_error_code(), app.get_recover_step()), (45, 1));
    type_into(&app, 17, &old_parts[1]);
    app.invoke_check_parts();
    assert_eq!(app.get_error_code(), 44, "parts of two kits");
    type_into(&app, 17, &used_parts[1]);
    app.invoke_check_parts();
    assert_eq!(app.get_error_code(), 44, "parts already used");
    type_into(&app, 16, &used_parts[0]);
    type_into(&app, 18, &used_parts[2]);
    app.invoke_check_parts();
    assert_eq!(app.get_error_code(), 44, "a used kit opens nothing");
    type_into(&app, 16, &parts[0]);
    type_into(&app, 17, &parts[1]);
    type_into(&app, 18, &parts[2]);
    app.invoke_check_parts();
    assert_eq!((app.get_error_code(), app.get_recover_step()), (0, 2));
    type_into(&app, 0, PASSWORD);
    type_into(&app, 1, PASSWORD);
    app.invoke_recover();
    assert_eq!(
        app.get_screen(),
        Screen::Onboarding,
        "detail: {}",
        app.get_error_detail()
    );
    assert!(app.get_recovered());
    assert!(!app.get_quick_unlock_on(), "recovery sets a new password");
    assert!(!home.join(format!("quick-unlock-{id}.bin")).exists());
    let new_secret_key = app.get_kit_secret_key().to_string();
    assert!(new_secret_key.starts_with("S0-") && new_secret_key != secret_key);
    assert_eq!(app.get_kit_part_a(), "", "the used parts are gone");
    for part in [16, 17, 18] {
        assert_eq!(length(&app, part), 0, "parts wiped after use");
    }
    let file = std::fs::read(&path).unwrap();
    assert!(
        !vault_core::Vault::inspect(&file)
            .unwrap()
            .has_recovery_parts
    );
    // New ones, without typing the new password again.
    app.invoke_new_parts_now();
    assert!(app.get_kit_part_a().starts_with("A0-"));
    assert_ne!(app.get_kit_part_a(), parts[0]);
    let file = std::fs::read(&path).unwrap();
    assert!(
        vault_core::Vault::inspect(&file)
            .unwrap()
            .has_recovery_parts
    );
    app.set_kit_saved(true);
    app.invoke_finish_onboarding();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(app.get_total_items(), 1);

    // In a block of its own: its names end here, and rustfmt overflows its stack on a body
    // this long with every statement at one level.
    {
        // ---- import & export ----
        app.invoke_open_transfer();
        assert_eq!(app.get_panel(), Panel::Transfer);
        let export_file = dir.path().join("export.json");
        std::fs::write(
        &export_file,
        r#"{"encrypted": false,
            "folders": [{"id": "f1", "name": "Shopping"}],
            "items": [
              {"type": 1, "name": "Shop", "folderId": "f1",
               "login": {"username": "buyer", "password": "shop-pass", "uris": [{"uri": "https://shop.example"}]}},
              {"type": 1, "name": "GitHub",
               "login": {"username": "hubot", "password": "password123", "uris": [{"uri": "https://github.com"}]}}
            ]}"#,
    )
    .unwrap();
        controller.start_import(export_file.clone());
        assert_eq!(
            app.get_import_stage(),
            2,
            "detail: {}",
            app.get_error_detail()
        );
        // Review: every entry listed, passwords never shown, duplicates unticked.
        let rows = app.get_import_rows();
        assert_eq!(rows.row_count(), 2);
        let shop = rows.row_data(0).unwrap();
        assert_eq!(
            (shop.title.as_str(), shop.folder.as_str()),
            ("Shop", "Shopping")
        );
        assert!(shop.include && shop.has_password && !shop.duplicate);
        assert!(rows.row_data(1).unwrap().duplicate);
        assert_eq!(
            app.get_import_selected(),
            1,
            "GitHub is already in the vault"
        );
        assert_eq!(app.get_import_duplicates(), 1);
        app.invoke_import_select_all(false);
        assert_eq!(app.get_import_selected(), 0);
        app.invoke_import_toggle(0, true);
        assert_eq!(app.get_import_selected(), 1);
        app.invoke_import_confirm();
        assert_eq!(app.get_import_stage(), 3);
        assert_eq!(app.get_import_added(), 1);
        assert_eq!(app.get_notice_code(), 19);
        assert!(app.get_import_plaintext());
        assert_eq!(app.get_folders().row_count(), 1);
        app.invoke_import_wipe();
        assert!(!export_file.exists(), "plain-text export wiped");
        assert_eq!(app.get_import_stage(), 0);

        // A file that isn't an export is refused with a message.
        let junk = dir.path().join("junk.csv");
        std::fs::write(&junk, "a,b\n1,2\n").unwrap();
        controller.start_import(junk);
        assert_eq!(app.get_error_code(), 19);
        app.invoke_import_cancel();

        // Unencrypted export needs the master password, and its dialog (what the file leaves out
        // and who reads it is said there): without it nothing is made.
        app.set_export_format(1);
        type_into(&app, 5, PASSWORD);
        app.invoke_export_plain();
        assert!(!path.with_extension("export.json").exists());
        assert_eq!((app.get_error_code(), length(&app, 5)), (0, 0));
        app.invoke_export_ask();
        app.invoke_export_plain();
        assert_eq!(app.get_error_code(), 11);
        type_into(&app, 5, PASSWORD);
        app.invoke_export_plain();
        let exported = path.with_extension("export.json");
        let text = std::fs::read_to_string(&exported).unwrap();
        assert!(text.contains("\"Shop\"") && text.contains("Shopping"));
        assert_eq!(app.get_notice_code(), 21);
        std::fs::remove_file(exported).unwrap();

        // An export protected by a password of its own: unreadable as a file, and Import reads
        // it back with that password.
        app.set_export_format(3);
        app.invoke_export_ask();
        type_into(&app, 5, PASSWORD);
        type_into(&app, 6, "short");
        type_into(&app, 7, "short");
        app.invoke_export_plain();
        assert_eq!(
            app.get_error_code(),
            5,
            "too short for a file with one password"
        );
        type_into(&app, 5, PASSWORD);
        type_into(&app, 6, "a long password for the file");
        type_into(&app, 7, "another one entirely");
        app.invoke_export_plain();
        assert_eq!(app.get_error_code(), 4);
        type_into(&app, 5, PASSWORD);
        type_into(&app, 6, "a long password for the file");
        type_into(&app, 7, "a long password for the file");
        app.invoke_export_plain();
        assert_eq!(
            app.get_error_code(),
            0,
            "detail: {}",
            app.get_error_detail()
        );
        assert_eq!((length(&app, 6), length(&app, 7)), (0, 0));
        let protected = path.with_extension("export.vaultx");
        let bytes = std::fs::read(&protected).unwrap();
        assert!(!bytes.windows(4).any(|w| w == b"Shop"), "nothing readable");
        let source = vault_import::Source::ALL
            .iter()
            .position(|source| *source == vault_import::Source::ProtectedExport)
            .unwrap();
        assert_eq!(
            app.get_import_sources().row_data(source).unwrap().name,
            "Vault (.vaultx)"
        );
        app.invoke_pick_source(i32::try_from(source).unwrap());
        let mislabeled = path.with_extension("plain.vaultx");
        std::fs::write(
            &mislabeled,
            b"name,url,username,password\nDemo,https://example.com,user,test\n",
        )
        .unwrap();
        controller.start_import(mislabeled);
        assert_eq!(app.get_error_code(), 256);
        assert_eq!(app.get_import_stage(), 0);
        controller.start_import(protected.clone());
        assert_eq!(app.get_import_stage(), 1, "asks for the file's password");
        type_into(&app, 8, "not the password");
        app.invoke_import_open();
        assert_eq!(app.get_error_code(), 19);
        type_into(&app, 8, "a long password for the file");
        app.invoke_import_open();
        assert_eq!(
            app.get_import_stage(),
            2,
            "detail: {}",
            app.get_error_detail()
        );
        assert!(app.get_import_rows().row_count() >= 2);
        assert_eq!(app.get_import_selected(), 0, "everything is already here");
        app.invoke_import_cancel();
        app.invoke_pick_source(-1);
        app.set_export_format(1);
        std::fs::remove_file(protected).unwrap();

        // A KeePass database: a password of its own and a keyfile; Import reads it back with both.
        app.set_export_format(4);
        app.invoke_export_ask();
        let keyfile = dir.path().join("test.keyfile");
        std::fs::write(&keyfile, b"a keyfile made for this test").unwrap();
        controller.use_export_keyfile(Some(keyfile.clone()));
        assert_eq!(app.get_export_keyfile_name(), "test.keyfile");
        type_into(&app, 5, PASSWORD);
        type_into(&app, 6, "a long password for the database");
        type_into(&app, 7, "a long password for the database");
        app.invoke_export_plain();
        assert_eq!(
            app.get_error_code(),
            0,
            "detail: {}",
            app.get_error_detail()
        );
        assert_eq!(app.get_export_keyfile_name(), "", "forgotten once used");
        let kdbx = path.with_extension("export.kdbx");
        let bytes = std::fs::read(&kdbx).unwrap();
        assert_eq!(
            vault_import::detect_format(&bytes),
            vault_import::Format::Kdbx
        );
        let keyfile_bytes = std::fs::read(&keyfile).unwrap();
        let report = vault_import::import(
            &bytes,
            vault_import::Format::Kdbx,
            "a long password for the database",
            Some(&keyfile_bytes),
        )
        .unwrap();
        assert!(report.items.iter().any(|i| i.title == "Shop"));
        assert!(
            vault_import::import(
                &bytes,
                vault_import::Format::Kdbx,
                "a long password for the database",
                None
            )
            .is_err()
        );
        std::fs::remove_file(kdbx).unwrap();

        // Credential Exchange: unencrypted, and the dialog says the passkeys go in clear.
        app.set_export_format(5);
        app.invoke_export_ask();
        assert!(app.get_export_counts().passwords > 0);
        type_into(&app, 5, PASSWORD);
        app.invoke_export_plain();
        assert_eq!(
            app.get_error_code(),
            0,
            "detail: {}",
            app.get_error_detail()
        );
        let cxf = path.with_extension("export-cxf.json");
        let text = std::fs::read_to_string(&cxf).unwrap();
        assert!(text.contains("\"exporterRpId\"") && text.contains("\"Shop\""));
        controller.start_import(cxf.clone());
        assert_eq!(
            app.get_import_stage(),
            2,
            "detail: {}",
            app.get_error_detail()
        );
        assert!(app.get_import_rows().row_count() >= 2);
        app.invoke_import_cancel();
        std::fs::remove_file(cxf).unwrap();
        app.set_export_format(1);

        // A QR code read from a picture: a site's key opens a new code item with it; a picture
        // without one says so.
        app.set_panel(Panel::Authenticator);
        let picture = dir.path().join("code.png");
        std::fs::write(
            &picture,
            crate::qr::tests::picture_of(
                "otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            ),
        )
        .unwrap();
        controller.read_code_picture(picture.clone());
        assert_eq!(
            app.get_error_code(),
            0,
            "detail: {}",
            app.get_error_detail()
        );
        assert_eq!(app.get_ed_title(), "Example");
        assert_eq!(app.get_ed_username(), "me");
        assert_eq!(length(&app, 22), 64, "the link went into the setup key");
        app.invoke_cancel_edit();
        std::fs::write(
            &picture,
            crate::qr::tests::picture_of("https://example.com"),
        )
        .unwrap();
        app.set_panel(Panel::Authenticator);
        controller.read_code_picture(picture.clone());
        assert_eq!(app.get_error_code(), 140);
        std::fs::remove_file(picture).unwrap();
        // Paste a QR picture with text in the clipboard, not a picture: it says so.
        vault_platform::clipboard::copy_plain("not a picture").unwrap();
        controller.code_from_clipboard();
        assert_eq!(app.get_error_code(), 180);
    }
    // ---- a second vault, and back to the first ----
    let first_id = app.get_vault_id().to_string();
    assert_eq!(field(&ask(r#"{"type":"status"}"#), "vault_id"), first_id);
    app.invoke_lock();
    let pending = connect();
    let second = dir.path().join("second.vault");
    controller.switch_vault(second.clone());
    controller.switch_vault(path.clone());
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(
        app.get_pairing_code(),
        "",
        "switching away and back while locked cancelled the pending pairing"
    );
    assert!(sealed(pending.key.as_bytes(), r#"{"type":"status"}"#).contains("not_paired"));
    controller.switch_vault(second.clone());
    assert_eq!(app.get_screen(), Screen::Onboarding, "no vault there yet");
    assert_eq!(app.get_items().row_count(), 0, "the first vault was locked");
    assert!(app.get_recent_vaults().row_count() >= 2);
    type_into(&app, 0, NEW_PASSWORD);
    type_into(&app, 1, NEW_PASSWORD);
    app.invoke_create_vault();
    // This one starts with the suggested item lock: a PIN on every item.
    app.set_onboarding_guard(0);
    app.set_guard_hello(false);
    type_into(&app, 12, "482193");
    app.invoke_create_vault();
    assert_eq!(app.get_onboarding_step(), 3, "{}", app.get_error_detail());
    let _cleanup_second = ForgetOnDrop(app.get_vault_id().to_string());
    assert_eq!(length(&app, 12), 0, "PIN wiped after use");
    app.set_kit_saved(true);
    app.invoke_finish_onboarding_import();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(app.get_panel(), Panel::Transfer, "straight to the import");
    app.invoke_open_settings();
    assert_eq!(
        app.get_guard_current_check(),
        1,
        "the PIN chosen while creating it"
    );
    assert!(app.get_guard_all());
    assert_eq!(app.get_total_items(), 0);
    assert!(second.exists());
    assert!(ask(r#"{"type":"status"}"#).contains("not_paired"));
    let second_browser = connect();
    type_into(&app, 14, NEW_PASSWORD);
    app.invoke_pairing_decided(true);
    assert_eq!(app.get_error_code(), 0);
    let second_status = || sealed(second_browser.key.as_bytes(), r#"{"type":"status"}"#);
    assert_eq!(
        field(&second_status(), "vault_id"),
        app.get_vault_id().as_str()
    );
    app.invoke_switch_vault();
    assert_eq!(app.get_screen(), Screen::Unlock);
    assert!(app.get_choosing_vault());
    assert!(second_status().contains(r#""locked":true"#));
    assert!(ask(r#"{"type":"status"}"#).contains("not_paired"));
    let recent = app.get_recent_vaults();
    assert!(recent.row_data(0).unwrap().current, "most recent first");
    let first = (0..recent.row_count())
        .find(|&i| recent.row_data(i).unwrap().name == "test")
        .unwrap();
    app.invoke_pick_vault(first as i32);
    assert!(!app.get_choosing_vault());
    assert_eq!(app.get_vault_path(), path.display().to_string().as_str());
    assert_eq!(field(&ask(r#"{"type":"status"}"#), "vault_id"), first_id);
    assert!(second_status().contains("not_paired"));
    type_into(&app, 0, NEW_PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_error_code(), 1, "each vault has its own password");
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert!(app.get_total_items() >= 1);
    assert_eq!(field(&ask(r#"{"type":"status"}"#), "vault_id"), first_id);
    assert!(second_status().contains("not_paired"));

    // ---- nothing readable on disk ----
    let bytes = std::fs::read(&path).unwrap();
    for needle in [
        "GitHub",
        "hubot",
        "gh-item-pass",
        "password123",
        "github.com",
    ] {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "{needle} leaked"
        );
    }
}

/// Two browsers have separate window permissions, and disconnecting one leaves the other.
fn check_browser_revocation(
    app: &AppWindow,
    controller: &Controller,
    earlier: &[u8],
    current: &[u8],
    sealed: &impl Fn(&[u8], &str) -> String,
    sealed_as: &impl Fn(&[u8], &str) -> String,
) {
    let request = r#"{"type":"logins","url":"https://github.com/login"}"#;
    let paired = |key| !sealed(key, request).contains("not_paired");
    assert!(paired(earlier));
    assert!(paired(current));
    let earlier_id = vault_browser::pairing::PairingKey::from_bytes(earlier)
        .unwrap()
        .id();
    let token = controller.browser_window_for(earlier_id);
    let version = env!("CARGO_PKG_VERSION");
    let list_from_window = format!(
        r#"{{"version":"{version}","window":"{token}","request":{{"type":"vault","url":"https://github.com/"}}}}"#
    );
    assert!(sealed_as(current, &list_from_window).contains("unverified"));
    assert!(sealed_as(earlier, &list_from_window).contains(r#""type":"vault""#));
    let earlier_id: String = earlier_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let earlier_row = app
        .get_browser_connections()
        .iter()
        .find(|row| row.id == earlier_id.as_str())
        .unwrap();
    let disconnect_earlier = || {
        app.invoke_open_settings();
        app.invoke_disconnect_browser(earlier_row.id.clone());
        type_into(app, 20, NEW_PASSWORD);
        app.invoke_confirm_settings(9);
    };
    let unlock = || {
        type_into(app, 0, NEW_PASSWORD);
        app.invoke_unlock();
        assert_eq!(app.get_screen(), Screen::Vault);
    };
    let pairing_file = vault_platform::paths::app_dir()
        .unwrap()
        .join(format!("browser-pairing-{}.bin", app.get_vault_id()));
    let blocked_backup = vault_core::storage::backup_path(&pairing_file);
    std::fs::create_dir(&blocked_backup).unwrap();
    disconnect_earlier();
    assert_ne!(app.get_error_code(), 0, "the new list could not be written");
    assert!(paired(earlier));
    app.invoke_lock();
    assert!(!paired(earlier));
    assert!(!paired(current), "the locked copy stays absent");
    std::fs::remove_dir(&blocked_backup).unwrap();
    unlock();

    disconnect_earlier();
    assert_eq!(app.get_error_code(), 0);
    assert!(!paired(earlier));
    assert!(paired(current));
    app.invoke_lock();
    assert!(
        !paired(earlier),
        "the earlier key is refused while locked too"
    );
    assert!(paired(current));
    let status = sealed(current, r#"{"type":"status"}"#);
    let status: serde_json::Value = serde_json::from_str(&status).unwrap();
    let current_id = vault_browser::pairing::PairingKey::from_bytes(current)
        .unwrap()
        .id();
    let code: String = current_id[4..]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(status["locked"], true);
    assert_eq!(status["name"].as_str(), Some(app.get_vault_stem().as_str()));
    assert_eq!(status["connection_code"], code);
    assert_eq!(status["extension_version"], version);
    unlock();
}

/// A login with two websites, a hidden field, a one-time code, recovery codes, an attached
/// file, a passkey and an earlier password (the one in use starts like a formula); a card with
/// a PIN; a note.
fn add_what_exports_lose(vault: &mut Vault) {
    let mut mail = ItemData::login("Mail", "me", "first password", "https://mail.example");
    mail.urls.push("https://webmail.example".into());
    mail.totp = "JBSWY3DPEHPK3PXP".into();
    mail.custom_fields.push(CustomField {
        name: "Answer".into(),
        value: "blue".into(),
        sensitive: true,
    });
    mail.recovery_codes = RecoveryCode::parse_list("test-code-1\ntest-code-2");
    mail.attachments
        .push(Attachment::new("scan.txt", b"test attachment".to_vec()).unwrap());
    mail.passkeys
        .push(Passkey::new("mail.example", b"user-1", "me", "Me").unwrap());
    let id = vault.add_item(&mail).unwrap();
    let mut changed = vault.get_item(&id).unwrap();
    changed.password = "=second password".into();
    vault.update_item(&id, &changed).unwrap();
    let mut visa = ItemData::new(ItemKind::Card, "Visa");
    visa.password = "4821".into();
    visa.custom_fields.push(CustomField {
        name: card::NUMBER.into(),
        value: "4111111111111111".into(),
        sensitive: true,
    });
    vault.add_item(&visa).unwrap();
    let mut note = ItemData::new(ItemKind::SecureNote, "Wifi");
    note.notes = "router".into();
    vault.add_item(&note).unwrap();
}

#[test]
fn an_unsaved_password_check_is_masked_and_cleared_on_leaving_health() {
    use crate::ui::PasswordLeak;

    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("health.vault");
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let bytes = vault.to_bytes().unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let _cleanup = ForgetOnDrop(vault.id_hex());
    secret_store::store(&vault.id_hex(), &key).unwrap();
    let app = AppWindow::new().unwrap();
    let _controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    let bytes = std::fs::read(&path).unwrap();

    const FIELD: i32 = 24;
    app.invoke_open_health();
    slint::platform::update_timers_and_animations();
    assert!(!app.get_password_check_open());
    type_into(&app, FIELD, "ignored while collapsed");
    assert_eq!(length(&app, FIELD as usize), 0);
    app.set_password_check_open(true);
    type_into(&app, FIELD, "qwerty");
    let state = app.get_password_check_result();
    assert!(state.bits < 50 && state.weakness != 0);
    assert_eq!(state.leak, PasswordLeak::Unchecked);
    let secrets = app.global::<Secrets>();
    assert_eq!(
        state.crack_unit,
        crate::view::crack_time(vault_core::health::strength("qwerty", &[]).bits).0
    );
    assert!(
        secrets
            .get_shown()
            .row_data(FIELD as usize)
            .unwrap()
            .is_empty()
    );
    secrets.invoke_toggle_shown(FIELD);
    assert_eq!(
        secrets.get_shown().row_data(FIELD as usize).unwrap(),
        "qwerty"
    );
    secrets.invoke_toggle_shown(FIELD);
    assert!(
        secrets
            .get_shown()
            .row_data(FIELD as usize)
            .unwrap()
            .is_empty()
    );
    for (bits, bars) in [(0, 1), (34, 1), (35, 2), (49, 2), (50, 3), (69, 3), (70, 4)] {
        assert_eq!(
            app.global::<crate::ui::StrengthScale>().invoke_bars(bits),
            bars
        );
    }
    app.invoke_password_check_leaks();
    assert_eq!(app.get_password_check_result().leak, PasswordLeak::Checking);
    secrets.invoke_move_caret(FIELD, 0);
    assert_eq!(app.get_password_check_result().leak, PasswordLeak::Checking);
    secrets.invoke_insert(FIELD, "x".into());
    assert_eq!(
        app.get_password_check_result().leak,
        PasswordLeak::Unchecked
    );

    secrets.invoke_insert(FIELD, "one\ntwo".into());
    assert_eq!(
        app.get_password_check_result().leak,
        PasswordLeak::InvalidInput
    );
    assert_eq!(length(&app, FIELD as usize), 0);
    secrets.invoke_insert(FIELD, "x".repeat(1025).into());
    assert_eq!(
        app.get_password_check_result().leak,
        PasswordLeak::InvalidInput
    );
    assert_eq!(length(&app, FIELD as usize), 0);
    type_into(&app, FIELD, "valid test password");
    app.invoke_hide_password_check();
    slint::platform::update_timers_and_animations();
    assert_eq!(length(&app, FIELD as usize), 0);
    assert_eq!(app.get_password_check_result().bits, 0);
    app.set_password_check_open(true);
    type_into(&app, FIELD, "valid test password");
    app.invoke_open_settings();
    slint::platform::update_timers_and_animations();
    assert_eq!(length(&app, FIELD as usize), 0);
    assert_eq!(
        app.get_password_check_result().leak,
        PasswordLeak::Unchecked
    );
    type_into(&app, FIELD, "stale input");
    assert_eq!(length(&app, FIELD as usize), 0);

    app.invoke_open_health();
    assert!(!app.get_password_check_open());
    app.set_password_check_open(true);
    type_into(&app, FIELD, "lock test password");
    app.invoke_lock();
    assert_eq!(length(&app, FIELD as usize), 0);
    assert_eq!(
        app.get_password_check_result().leak,
        PasswordLeak::Unchecked
    );
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}

#[test]
fn mcp_automatic_saving_requires_consent_and_keeps_password_history() {
    use serde_json::{Value, json};
    use vault_browser::{
        agents::{Answer, Reply, Request, What},
        pairing::{COUNTER_SCALE, Joiner},
    };

    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("mcp-update.vault");
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let url = "https://login.example/";
    let item = vault
        .add_item(&ItemData::login(
            "Fixture",
            "mcp-user",
            "test-old-password",
            url,
        ))
        .unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let _cleanup = ForgetOnDrop(vault.id_hex());
    secret_store::store(&vault.id_hex(), &key).unwrap();
    let app = AppWindow::new().unwrap();
    let controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    #[cfg(windows)]
    controller.set_test_site_certificate(
        "https://login.example",
        Some(vault_platform::site_check::Trust::Trusted),
    );
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    app.set_browser_extension(true);
    app.invoke_settings_changed();
    app.invoke_ai_setting_toggled(true);
    type_into(&app, 23, PASSWORD);
    app.invoke_ai_enable_decided(true);

    let raw = |request: &Value| controller.browser_request(request.to_string().as_bytes());
    let joiner = Joiner::new().unwrap();
    let version = env!("CARGO_PKG_VERSION");
    let offer: Value = serde_json::from_slice(&raw(
        &json!({"type":"pair", "commit":joiner.commit_hex(), "version":version}),
    ))
    .unwrap();
    let extension = joiner.finish(offer["key"].as_str().unwrap()).unwrap();
    raw(&json!({"type":"pair_key", "key":joiner.public_hex()}));
    type_into(&app, 14, PASSWORD);
    app.invoke_pairing_decided(true);
    assert!(app.get_browser_paired());
    let counter = std::cell::Cell::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            * COUNTER_SCALE,
    );
    let ask = |request: Value| -> Value {
        counter.set(counter.get() + 1);
        let message = Zeroizing::new(json!({"version":version,"request":request}).to_string());
        let (packet, nonce) = extension
            .key
            .seal_request(counter.get(), message.as_bytes())
            .unwrap();
        let reply = controller.browser_request(packet.as_bytes());
        let plain = extension
            .key
            .open_answer(counter.get(), &nonce, &reply)
            .unwrap();
        serde_json::from_str(&plain).unwrap()
    };

    let program = std::path::PathBuf::from(r"C:\tools\vault.exe");
    let client = vault_platform::ssh_agent::Client {
        program: Some(program.clone()),
        parent: None,
    };
    let joiner = Joiner::new().unwrap();
    let response = controller.ai_connect("MCP test", &joiner.commit_hex(), client);
    assert!(matches!(
        serde_json::from_slice::<Reply>(&response).unwrap(),
        Reply::Offer { .. }
    ));
    controller.ai_reveal(&joiner.public_hex(), &program);
    type_into(&app, 23, PASSWORD);
    app.invoke_ai_connect_decided(true);

    let start = |what| {
        let (tx, rx) = std::sync::mpsc::channel();
        controller.ai_request(
            Request::Fill {
                url: url.into(),
                tab: None,
                what,
                reason: String::new(),
                id: None,
            },
            tx,
        );
        (ask(json!({"type":"agent_job"}))["job"].clone(), rx)
    };
    let done = |job: &Value, outcome: &str| {
        ask(json!({"type":"agent_done","job":job["id"],"outcome":outcome}))
    };
    let (job, denied) = start(What::Generate);
    assert!(job.is_null());
    assert!(app.get_agent_password_open());
    app.invoke_decide_agent_password(false);
    assert_eq!(denied.try_recv().unwrap(), Answer::Denied {});
    let (job, generated) = start(What::Generate);
    assert!(job.is_null());
    let original_mode = app.get_gen_mode();
    app.set_agent_password_mode(1);
    app.set_agent_password_words(5);
    app.invoke_regenerate_agent_password();
    assert!(app.get_agent_password_strength().bits >= 60);
    assert_eq!(
        app.get_gen_mode(),
        original_mode,
        "review options stay local to the request"
    );
    type_into(&app, 25, "Edited-generator-fixture-7!");
    assert!(app.get_agent_password_strength().bits > 0);
    #[cfg(windows)]
    controller.set_test_site_certificate("https://login.example", None);
    app.invoke_decide_agent_password(true);
    #[cfg(windows)]
    {
        assert!(ask(json!({"type":"agent_job"}))["job"].is_null());
        assert!(
            generated.try_recv().is_err(),
            "the pending certificate check keeps the job queued"
        );
        controller.set_test_site_certificate(
            "https://login.example",
            Some(vault_platform::site_check::Trust::Trusted),
        );
    }
    let announced = ask(json!({"type":"agent_job","peek":true}));
    let announced_id = announced["job"]["id"].as_str().unwrap();
    assert!(announced["session"].is_string());
    let premature = ask(
        json!({"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":announced_id,"url":url}),
    );
    assert_eq!(
        premature["code"], "no_match",
        "observing does not claim a fill"
    );
    assert!(ask(json!({"type":"agent_job","take":"old-job"}))["job"].is_null());
    let job = ask(json!({"type":"agent_job","take":announced_id}))["job"].clone();
    assert_eq!(job["what"], "generate");
    let fill = |site| {
        ask(
            json!({"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":job["id"],"url":site}),
        )
    };
    assert_eq!(fill("https://other.example")["code"], "no_match");
    let approved = fill(url);
    assert_eq!(approved["current"], "");
    assert_eq!(approved["new"], "Edited-generator-fixture-7!");
    assert_eq!(
        fill(url)["code"],
        "no_match",
        "the approved password is single-use"
    );
    done(&job, "filled");
    let answered = serde_json::to_string(&generated.try_recv().unwrap()).unwrap();
    assert!(!answered.contains("Edited-generator-fixture-7!"));
    #[cfg(windows)]
    {
        let (_, blocked) = start(What::Generate);
        controller.set_test_site_certificate(
            "https://login.example",
            Some(vault_platform::site_check::Trust::Unknown),
        );
        app.invoke_decide_agent_password(true);
        assert!(ask(json!({"type":"agent_job"}))["job"].is_null());
        assert_eq!(
            blocked.try_recv().unwrap(),
            Answer::Filled {
                outcome: vault_browser::agents::Outcome::CertificateUnverified,
            }
        );
        controller.set_test_site_certificate(
            "https://login.example",
            Some(vault_platform::site_check::Trust::Trusted),
        );
    }

    let compared = ask(
        json!({"type":"changed","url":url,"username":"mcp-user","password":"test-new-password"}),
    );
    let change = Zeroizing::new(json!({"type":"update","url":url,"id":item.to_hex(),"username":"mcp-user","password":"test-new-password","stamp":compared["stamp"]}).to_string());
    let update =
        |job: &Value| ask(json!({"type":"agent_save","job":job["id"],"change":change.as_str()}));
    let (job, result) = start(What::ReviewSave);
    assert_eq!(job["automatic"], false);
    assert_eq!(update(&job)["code"], "no_match");
    done(&job, "review_opened");
    assert!(matches!(result.try_recv().unwrap(), Answer::Filled { .. }));

    let stage = |id: &str, tab: u32, user: &str, password: &str| {
        ask(
            json!({"type":"stage_agent_save", "offer":id, "tab":tab, "url":url,
            "username":user, "password":password}),
        )
    };
    let queued_id = "0123456789abcdef0123456789abcdef";
    let second_id = "fedcba9876543210fedcba9876543210";
    assert_eq!(
        stage(queued_id, 3, "queued-test-user", "queued-fixture-secret")["type"],
        "staged"
    );
    assert_eq!(app.get_pending_save_count(), 1);
    assert_eq!(
        stage(second_id, 3, "second-queued-user", "second-queued-fixture")["type"],
        "staged"
    );
    assert_eq!(
        app.get_pending_save_count(),
        2,
        "one tab can submit two different accounts"
    );
    app.invoke_lock();
    assert_eq!(
        app.get_pending_save_count(),
        0,
        "the locked screen gets no queue metadata"
    );
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(
        app.get_pending_save_count(),
        2,
        "offers are restored from the sealed file"
    );
    app.invoke_ai_auto_open(true);
    type_into(&app, 23, PASSWORD);
    app.invoke_ai_auto_decided(true);
    assert!(app.get_ai_auto_save());
    let sealed = std::fs::read(
        dir.path()
            .join("home")
            .join(format!("pending-saves-{}.bin", vault.id_hex())),
    )
    .unwrap();
    assert!(
        !sealed
            .windows(b"queued-fixture-secret".len())
            .any(|window| window == b"queued-fixture-secret")
    );
    let (_, review) = start(What::ReviewSave);
    assert_eq!(
        review.try_recv().unwrap(),
        Answer::Filled {
            outcome: vault_browser::agents::Outcome::ReviewPending,
        }
    );
    assert!(app.get_pending_saves_open());
    app.invoke_select_pending_save(queued_id.into());
    assert!(app.get_pending_save_password().is_empty());
    app.invoke_toggle_pending_save_password(queued_id.into());
    assert_eq!(app.get_pending_save_password(), "queued-fixture-secret");
    app.invoke_toggle_pending_save_password(second_id.into());
    assert_eq!(app.get_pending_save_selected(), second_id);
    assert_eq!(app.get_pending_save_password(), "second-queued-fixture");
    app.invoke_toggle_pending_save_password(second_id.into());
    assert!(app.get_pending_save_password().is_empty());
    app.invoke_toggle_pending_save_password(queued_id.into());
    app.invoke_close_pending_saves();
    assert!(app.get_pending_save_password().is_empty());
    let (_, review) = start(What::ReviewSave);
    assert!(review.try_recv().is_ok());
    app.invoke_select_pending_save(queued_id.into());
    app.invoke_apply_pending_save(false);
    assert_eq!(app.get_pending_save_count(), 1);
    app.invoke_select_pending_save(second_id.into());
    app.invoke_apply_pending_save(false);
    assert_eq!(app.get_pending_save_count(), 0);

    app.invoke_ai_auto_open(true);
    assert!(!app.get_ai_auto_save());
    app.invoke_ai_auto_open(true);
    assert_eq!(app.get_ai_auto_confirm(), 2);
    type_into(&app, 23, "incorrect test password");
    app.invoke_ai_auto_decided(true);
    assert!(!app.get_ai_auto_save());
    type_into(&app, 23, PASSWORD);
    app.invoke_ai_auto_decided(true);
    assert!(app.get_ai_auto_save());
    assert!(!app.get_ai_auto_on(), "separate consent");
    let (job, _) = start(What::ReviewSave);
    assert_eq!(
        job["automatic"], false,
        "legacy offers cannot write automatically"
    );
    assert_eq!(update(&job)["code"], "no_match");
    done(&job, "review_opened");
    assert_eq!(
        stage(queued_id, 3, "mcp-user", "test-new-password")["type"],
        "staged"
    );
    let (_, updated) = start(What::ReviewSave);
    assert_eq!(
        updated.try_recv().unwrap(),
        Answer::Filled {
            outcome: vault_browser::agents::Outcome::Updated
        }
    );

    let reopened = Vault::open(
        &std::fs::read(&path).unwrap(),
        vault_core::Unlock::Password {
            password: PASSWORD,
            secret_key: &key,
        },
    )
    .unwrap();
    let saved = reopened.get_item(&item).unwrap();
    assert_eq!(saved.password, "test-new-password");
    assert_eq!(saved.password_history[0].password, "test-old-password");
    app.invoke_ai_auto_open(false);
    assert_eq!(app.get_ai_auto_confirm(), 1);
    type_into(&app, 23, PASSWORD);
    app.invoke_ai_auto_decided(true);
    assert!(app.get_ai_auto_on());
    let (fill, _) = start(What::Login);
    assert!(!app.get_ai_asking());
    assert_eq!(fill["what"], "login");
    done(&fill, "refused");
    assert_eq!(
        stage(second_id, 3, "new-test-user", "new-test-login-password")["type"],
        "staged"
    );
    let (_, saved) = start(What::ReviewSave);
    assert_eq!(
        saved.try_recv().unwrap(),
        Answer::Filled {
            outcome: vault_browser::agents::Outcome::Saved
        }
    );
    let persisted = Vault::open(
        &std::fs::read(path).unwrap(),
        vault_core::Unlock::Password {
            password: PASSWORD,
            secret_key: &key,
        },
    )
    .unwrap();
    assert!(
        persisted
            .summaries()
            .unwrap()
            .iter()
            .any(|item| item.username == "new-test-user")
    );
    assert_eq!(
        stage(queued_id, 3, "mcp-user", "staged-update-test")["type"],
        "staged"
    );
    let (_, applied) = start(What::ReviewSave);
    assert_eq!(
        applied.try_recv().unwrap(),
        Answer::Filled {
            outcome: vault_browser::agents::Outcome::Updated,
        }
    );
    assert_eq!(app.get_pending_save_count(), 0);
    let audit = vault_platform::security_log::SecurityLog::for_vault(&persisted.id_hex()).unwrap();
    let entries = audit.read(&persisted).unwrap();
    assert!(entries.iter().any(|entry| matches!(entry,
        vault_platform::security_log::Line::Event(event)
            if event.kind == vault_platform::security_log::kind::AI_SAVED
                && event.detail == "updated" && event.site == "https://login.example")));
    app.invoke_lock();
    assert!(!app.get_ai_auto_save());
    assert!(!app.get_ai_auto_on());
}

/// The rotation list (U92): picked on Password health, allowed with the master password; the
/// new password saved as pending in the vault before the extension types it, a retry typing the
/// same one, the login changed only when the agent confirms, never a login behind the item lock.
#[test]
fn an_agents_password_changes_are_saved_before_they_are_typed() {
    use serde_json::{Value, json};
    use vault_browser::{
        agents::{Answer, ChangeResult, Request, RotationStatus, What},
        pairing::{COUNTER_SCALE, Joiner},
    };

    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("mcp-rotation.vault");
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let url = "https://login.example/";
    let item = vault
        .add_item(&ItemData::login("Fixture", "mcp-user", "password1", url))
        .unwrap();
    let mut guarded = ItemData::login("Bank", "mcp-user", "abc12345", "https://bank.example/");
    guarded.reprompt = true;
    let guarded = vault.add_item(&guarded).unwrap();
    vault
        .set_item_guard(false, GuardCheck::Pin, Some("4821"), Some(PASSWORD))
        .unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let _cleanup = ForgetOnDrop(vault.id_hex());
    secret_store::store(&vault.id_hex(), &key).unwrap();
    let app = AppWindow::new().unwrap();
    let controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    #[cfg(windows)]
    controller.set_test_site_certificate(
        "https://login.example",
        Some(vault_platform::site_check::Trust::Trusted),
    );
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    app.set_browser_extension(true);
    app.invoke_settings_changed();
    app.invoke_ai_setting_toggled(true);
    type_into(&app, 23, PASSWORD);
    app.invoke_ai_enable_decided(true);

    let raw = |request: &Value| controller.browser_request(request.to_string().as_bytes());
    let joiner = Joiner::new().unwrap();
    let version = env!("CARGO_PKG_VERSION");
    let offer: Value = serde_json::from_slice(&raw(
        &json!({"type":"pair", "commit":joiner.commit_hex(), "version":version}),
    ))
    .unwrap();
    let extension = joiner.finish(offer["key"].as_str().unwrap()).unwrap();
    raw(&json!({"type":"pair_key", "key":joiner.public_hex()}));
    type_into(&app, 14, PASSWORD);
    app.invoke_pairing_decided(true);
    assert!(app.get_browser_paired());
    let counter = std::cell::Cell::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            * COUNTER_SCALE,
    );
    let ask = |request: Value| -> Value {
        counter.set(counter.get() + 1);
        let message = Zeroizing::new(json!({"version":version,"request":request}).to_string());
        let (packet, nonce) = extension
            .key
            .seal_request(counter.get(), message.as_bytes())
            .unwrap();
        let reply = controller.browser_request(packet.as_bytes());
        let plain = extension
            .key
            .open_answer(counter.get(), &nonce, &reply)
            .unwrap();
        serde_json::from_str(&plain).unwrap()
    };
    let read_vault = || {
        Vault::open(
            &std::fs::read(&path).unwrap(),
            vault_core::Unlock::Password {
                password: PASSWORD,
                secret_key: &key,
            },
        )
        .unwrap()
    };
    let pending_in_file = || {
        read_vault()
            .get_item(&item)
            .unwrap()
            .custom_fields
            .iter()
            .find(|field| field.name == "Pending password" && field.sensitive)
            .map(|field| field.value.clone())
    };

    let program = std::path::PathBuf::from(r"C:\tools\vault.exe");
    let client = vault_platform::ssh_agent::Client {
        program: Some(program.clone()),
        parent: None,
    };
    let joiner = Joiner::new().unwrap();
    controller.ai_connect("MCP test", &joiner.commit_hex(), client);
    controller.ai_reveal(&joiner.public_hex(), &program);
    type_into(&app, 23, PASSWORD);
    app.invoke_ai_connect_decided(true);
    let agent = |request: Request| {
        let (tx, rx) = std::sync::mpsc::channel();
        controller.ai_request(request, tx);
        rx
    };
    let job = || ask(json!({"type":"agent_job"}))["job"].clone();
    let done = |job: &Value, outcome: &str| {
        ask(json!({"type":"agent_done","job":job["id"],"outcome":outcome}))
    };

    // No list yet: nothing to change.
    assert_eq!(
        agent(Request::RotationList {}).try_recv().unwrap(),
        Answer::NotInScope {}
    );
    // Password health offers the list; the login behind the item lock can't be on it.
    app.invoke_open_health();
    assert_eq!(app.get_health_rotatable(), 1, "not the locked login");
    app.invoke_health_pick_start();
    assert!(app.get_health_picking());
    assert_eq!(app.get_health_picked(), 1);
    app.invoke_health_pick_done();
    assert!(app.get_ai_scope_confirm());
    type_into(&app, 23, "incorrect test password");
    app.invoke_ai_scope_decided(true);
    assert_eq!(
        app.get_ai_scope_total(),
        0,
        "a wrong master password allows nothing"
    );
    type_into(&app, 23, PASSWORD);
    app.set_ai_scope_hours(0);
    app.invoke_ai_scope_decided(true);
    assert!(!app.get_ai_scope_confirm());
    assert!(!app.get_health_picking());
    assert_eq!(app.get_ai_scope_total(), 1);
    let Answer::Rotation {
        minutes_left,
        logins,
    } = agent(Request::RotationList {}).try_recv().unwrap()
    else {
        panic!("the list");
    };
    assert!((59..=60).contains(&minutes_left), "{minutes_left}");
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].id, item.to_hex());
    assert_eq!(logins[0].site, "https://login.example");
    assert_eq!(logins[0].status, RotationStatus::Todo);

    // Its sign-ins need no question; a login outside the list still asks.
    let signed = agent(Request::Fill {
        url: url.into(),
        tab: None,
        what: What::Login,
        reason: String::new(),
        id: None,
    });
    assert!(!app.get_ai_asking());
    let fill = job();
    assert_eq!(fill["what"], "login");
    done(&fill, "submitted");
    assert!(matches!(signed.try_recv().unwrap(), Answer::Filled { .. }));
    let _bank = agent(Request::Fill {
        url: "https://bank.example/".into(),
        tab: None,
        what: What::Login,
        reason: String::new(),
        id: None,
    });
    assert!(app.get_ai_asking(), "outside the list: asked");
    app.invoke_ai_decide(false);
    assert_eq!(
        agent(Request::ChangePassword {
            id: guarded.to_hex(),
            url: "https://bank.example/account".into(),
            tab: None,
        })
        .try_recv()
        .unwrap(),
        Answer::NotInScope {}
    );

    // The change: saved as pending in the vault file before the extension gets it.
    let change = || {
        agent(Request::ChangePassword {
            id: item.to_hex(),
            url: "https://login.example/account".into(),
            tab: None,
        })
    };
    let changing = change();
    assert!(app.get_agent_password_open());
    assert!(pending_in_file().is_none(), "a draft is not yet written");
    type_into(&app, 25, "Edited-fixture-rotation-7!");
    app.invoke_decide_agent_password(true);
    let pending = pending_in_file().expect("saved before it is typed");
    assert_eq!(read_vault().get_item(&item).unwrap().password, "password1");
    let typed = job();
    assert_eq!(typed["what"], "change");
    let handed = ask(
        json!({"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":typed["id"],"url":"https://login.example/account"}),
    );
    assert_eq!(handed["type"], "change", "{handed}");
    assert_eq!(handed["current"], "password1");
    assert_eq!(handed["new"], pending.as_str());
    done(&typed, "submitted");
    assert!(matches!(
        changing.try_recv().unwrap(),
        Answer::Filled { .. }
    ));
    // A retry types the same pending password.
    let retry = change();
    let typed = job();
    let handed = ask(
        json!({"type":"agent_fill","document":"0123456789abcdef0123456789abcdef","job":typed["id"],"url":"https://login.example/account"}),
    );
    assert_eq!(handed["new"], pending.as_str(), "never a second password");
    done(&typed, "no_change_form");
    assert!(matches!(retry.try_recv().unwrap(), Answer::Filled { .. }));
    let Answer::Rotation { logins, .. } = agent(Request::RotationList {}).try_recv().unwrap()
    else {
        panic!("the list");
    };
    assert_eq!(logins[0].status, RotationStatus::Pending);

    // Confirmed: the pending password becomes the login's, the old one goes into its history.
    assert_eq!(
        agent(Request::ConfirmChange {
            id: item.to_hex(),
            result: ChangeResult::Changed,
        })
        .try_recv()
        .unwrap(),
        Answer::ChangeNoted {
            status: RotationStatus::Changed
        }
    );
    let saved = read_vault().get_item(&item).unwrap();
    assert_eq!(saved.password, pending);
    assert_eq!(saved.password_history.last().unwrap().password, "password1");
    assert!(pending_in_file().is_none());
    assert_eq!(app.get_ai_scope_done(), 1);

    // Another try the agent isn't sure of: both passwords stay, and the person settles it on
    // the item page ("Keep the current one" drops the pending one).
    let current = read_vault().get_item(&item).unwrap().password.clone();
    let unsure = change();
    assert!(app.get_agent_password_open());
    app.invoke_decide_agent_password(true);
    let typed = job();
    done(&typed, "submitted");
    assert!(matches!(unsure.try_recv().unwrap(), Answer::Filled { .. }));
    assert_eq!(
        agent(Request::ConfirmChange {
            id: item.to_hex(),
            result: ChangeResult::Changed,
        })
        .try_recv()
        .unwrap(),
        Answer::ChangeUnverified {}
    );
    assert!(pending_in_file().is_some());
    assert_eq!(
        agent(Request::ConfirmChange {
            id: item.to_hex(),
            result: ChangeResult::Unsure,
        })
        .try_recv()
        .unwrap(),
        Answer::ChangeNoted {
            status: RotationStatus::Unsure
        }
    );
    assert!(pending_in_file().is_some(), "both kept for the person");
    app.invoke_select_category(0);
    let row = app
        .get_items()
        .iter()
        .position(|row| row.title == "Fixture")
        .unwrap();
    app.invoke_select(i32::try_from(row).unwrap());
    assert!(app.get_detail_pending_change(), "the item page asks");
    app.invoke_settle_pending(false);
    assert!(!app.get_detail_pending_change());
    assert!(pending_in_file().is_none());
    assert_eq!(read_vault().get_item(&item).unwrap().password, current);

    // Stop: the list ends, and its logins ask again.
    app.invoke_ai_scope_stop();
    assert_eq!(app.get_ai_scope_total(), 0);
    assert_eq!(
        agent(Request::RotationList {}).try_recv().unwrap(),
        Answer::NotInScope {}
    );
    let _asked = agent(Request::Fill {
        url: url.into(),
        tab: None,
        what: What::Login,
        reason: String::new(),
        id: None,
    });
    assert!(app.get_ai_asking(), "asked again after Stop");
    app.invoke_ai_decide(false);
}

#[test]
fn an_export_says_first_what_it_leaves_out_and_what_anyone_could_read() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("exports.vault");
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    add_what_exports_lose(&mut vault);
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let _cleanup = ForgetOnDrop(vault.id_hex());
    secret_store::store(&vault.id_hex(), &key).unwrap();

    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let _controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    crate::i18n::apply("en");
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "{}",
        app.get_error_detail()
    );
    app.invoke_open_transfer();
    let notes = || {
        app.global::<Messages>()
            .invoke_export_notes(app.get_export_counts())
            .to_string()
    };

    // Protected by a password: every item whole, attached file and passkey included, and
    // nothing readable.
    app.set_export_format(3);
    app.invoke_export_ask();
    assert!(app.get_export_asking() && app.get_error_code() == 0);
    assert_eq!(app.get_export_counts(), ExportCounts::default());
    assert_eq!(notes(), "");
    // Cancelled: what was typed goes.
    type_into(&app, 5, PASSWORD);
    type_into(&app, 6, "a long password for the file");
    app.invoke_export_cancel();
    assert!(!app.get_export_asking());
    assert_eq!((length(&app, 5), length(&app, 6)), (0, 0));

    // JSON: the attached file, the passkey and the earlier password stay behind, and
    // everything else is in the clear.
    app.set_export_format(1);
    app.invoke_export_ask();
    let json = ExportCounts {
        attachments: 1,
        passkeys: 1,
        earlier_passwords: 1,
        passwords: 2,
        otp_secrets: 1,
        hidden_fields: 2,
        recovery_codes: 2,
        notes: 1,
        ..ExportCounts::default()
    };
    assert_eq!(app.get_export_counts(), json);
    assert_eq!(
        notes(),
        "Not in this file: 1 attached file, 1 passkey, 1 earlier password.\n\
         Readable by anyone with this file: 2 passwords, 1 one-time code secret, \
         2 hidden fields, 2 recovery codes, the notes of 1 item."
    );
    app.invoke_export_cancel();

    // CSV: what it has no place for, and no file for a spreadsheet.
    app.set_export_format(2);
    app.invoke_export_ask();
    let csv = ExportCounts {
        extra_websites: 1,
        dates: true,
        hidden_marks: 2,
        recovery_code_lists: 1,
        kinds_changed: 1,
        formula_like: 1,
        ..json.clone()
    };
    assert_eq!(app.get_export_counts(), csv);
    assert_eq!(
        notes(),
        "Not in this file: 1 attached file, 1 passkey, 1 earlier password, \
         1 website after an item's first, the dates of the items.\n\
         In another form: 2 hidden fields not marked hidden, \
         1 list of recovery codes as text, 1 item as another kind.\n\
         Readable by anyone with this file: 2 passwords, 1 one-time code secret, \
         2 hidden fields, 2 recovery codes, the notes of 1 item.\n\
         Don't open this file in a spreadsheet: 1 password or code secret starts like a \
         formula, and a spreadsheet may run it."
    );
    // Confirmed: the file holds what was said, and not what was said to stay behind.
    type_into(&app, 5, PASSWORD);
    app.invoke_export_plain();
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    assert!(!app.get_export_asking() && !app.get_export_recounted());
    let exported = path.with_extension("export.csv");
    let text = std::fs::read_to_string(&exported).unwrap();
    for (held, text_of) in [
        (true, "=second password"),
        (true, "JBSWY3DPEHPK3PXP"),
        (true, "test-code-2"),
        (true, "4111111111111111"),
        (false, "first password"),
        (false, "webmail.example"),
        (false, "test attachment"),
    ] {
        assert_eq!(text.contains(text_of), held, "{text_of}");
    }
    std::fs::remove_file(exported).unwrap();

    // The vault changes while the dialog is open (a sync, the browser): what the file would
    // hold now is shown, and confirmed again before it is made.
    app.set_export_format(1);
    app.invoke_export_ask();
    app.invoke_new_item();
    app.set_ed_title("New".into());
    type_into(&app, 4, "another password");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    type_into(&app, 5, PASSWORD);
    app.invoke_export_plain();
    let exported = path.with_extension("export.json");
    assert!(!exported.exists(), "not made with other counts shown");
    assert!(app.get_export_asking() && app.get_export_recounted());
    assert_eq!(app.get_export_counts().passwords, 3);
    app.invoke_export_plain();
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    assert!(!app.get_export_asking());
    assert!(exported.exists());
    assert_eq!(length(&app, 5), 0, "wiped after use");
    std::fs::remove_file(exported).unwrap();

    // Locked with the dialog open: it is not there at the next unlock. (The new item's save
    // left Import & export: the button is there only.)
    app.invoke_open_transfer();
    app.invoke_export_ask();
    assert!(app.get_export_asking());
    app.invoke_lock();
    assert!(!app.get_export_asking());
}

/// The security log shows ten lines a page with ‹ › past ten; a line written while Settings
/// shows the second page joins it there, the page kept and the lines moved one along.
#[test]
fn the_security_log_turns_its_pages_ten_lines_each() {
    use vault_platform::security_log::{Event, SecurityLog, kind};

    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let key = SecretKey::generate().unwrap();
    let path = dir.path().join("log.vault");
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let _cleanup = ForgetOnDrop(vault.id_hex());
    secret_store::store(&vault.id_hex(), &key).unwrap();
    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let _controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    crate::i18n::apply("en");
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "{}",
        app.get_error_detail()
    );

    // The unlock, then eleven lines after it: twelve, two pages, newest first.
    let log = SecurityLog::for_vault(&vault.id_hex()).unwrap();
    for at in 1..=11 {
        log.record(&Event::new(kind::EXPORTED, at).detail("json"))
            .unwrap();
    }
    app.invoke_open_settings();
    assert_eq!(app.get_security_log_pages(), 2);
    assert_eq!(app.get_security_log_page(), 0);
    assert_eq!(app.get_security_log().row_count(), 10);
    assert_eq!(app.get_security_log().row_data(0).unwrap().kind, 6);
    app.invoke_security_log_turn(1);
    assert_eq!(app.get_security_log_page(), 1);
    assert_eq!(app.get_security_log().row_count(), 2);
    assert_eq!(
        app.get_security_log().row_data(1).unwrap().kind,
        1,
        "the unlock, oldest"
    );
    app.invoke_security_log_turn(1);
    assert_eq!(app.get_security_log_page(), 1, "no page past the last");

    // The master password changed while page 2 shows: thirteen lines, still page 2, now
    // three lines on it (one moved there from page 1).
    type_into(&app, 5, PASSWORD);
    type_into(&app, 6, NEW_PASSWORD);
    type_into(&app, 7, NEW_PASSWORD);
    app.invoke_change_password();
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    assert_eq!(app.get_security_log_pages(), 2);
    assert_eq!(app.get_security_log_page(), 1);
    assert_eq!(app.get_security_log().row_count(), 3);
    app.invoke_security_log_turn(-1);
    assert_eq!(app.get_security_log_page(), 0);
    let first = app.get_security_log().row_data(0).unwrap();
    assert_eq!(first.kind, i32::from(kind::PASSWORD_CHANGED));
    // Opening Settings again starts at the newest page.
    app.invoke_security_log_turn(1);
    app.invoke_open_settings();
    assert_eq!(app.get_security_log_page(), 0);
}

#[test]
fn an_export_of_locked_items_is_counted_before_it_is_made() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let key = SecretKey::generate().unwrap();
    for master_opens in [true, false] {
        let path = dir.path().join(format!("locked-{master_opens}.vault"));
        let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
        add_what_exports_lose(&mut vault);
        vault
            .set_item_guard(
                true,
                GuardCheck::Pin,
                Some("2468"),
                master_opens.then_some(PASSWORD),
            )
            .unwrap();
        std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
        let _cleanup = ForgetOnDrop(vault.id_hex());
        secret_store::store(&vault.id_hex(), &key).unwrap();
        let app = AppWindow::new().unwrap();
        apply_sketches(&app);
        let _controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
        crate::i18n::apply("en");
        type_into(&app, 0, PASSWORD);
        app.invoke_unlock();
        assert_eq!(
            app.get_screen(),
            Screen::Vault,
            "{}",
            app.get_error_detail()
        );
        app.invoke_open_transfer();

        // The click asks the item lock first (whatever opens it), then the dialog counts.
        app.set_export_format(3);
        app.invoke_export_ask();
        assert!(app.get_secret_prompt() && !app.get_export_asking());
        type_into(&app, 11, "2468");
        app.invoke_secret_prompt_answer(true);
        assert!(app.get_export_asking(), "{}", app.get_error_detail());
        assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
        // A protected export keeps every item whole: nothing left out, nothing readable.
        assert_eq!(app.get_export_counts(), ExportCounts::default());
        type_into(&app, 5, PASSWORD);
        type_into(&app, 6, "a long password for the file");
        type_into(&app, 7, "a long password for the file");
        app.invoke_export_plain();
        let exported = path.with_extension("export.vaultx");
        assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
        assert!(exported.exists() && !app.get_export_asking());
        std::fs::remove_file(&exported).unwrap();

        // Cancelled at the item lock: no dialog, nothing made.
        app.invoke_lock_secrets();
        app.invoke_export_ask();
        assert!(app.get_secret_prompt());
        app.invoke_secret_prompt_answer(false);
        assert!(!app.get_export_asking() && !exported.exists());
    }
}

/// Settings → Browser extension → Add to a browser: the extension's files are written into the
/// app's own folder and the steps show (no browser is started here); while the link runs, a
/// file another program changed is put back and said.
#[test]
fn the_extension_folder_is_written_and_kept_as_the_app_wrote_it() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let _turn = app_home(&home);
    let app = AppWindow::new().unwrap();
    let controller =
        Controller::install(&app, dir.path().join("none.vault"), Runner::Inline, None).unwrap();
    let folder = home.join("browser-extension");

    // Never added: the link's checks leave everything alone.
    controller.check_extension_folder();
    assert!(!folder.exists());

    let browsers = app.get_extension_browsers();
    let index = |name: &str| {
        (0..browsers.row_count())
            .find(|&i| browsers.row_data(i).unwrap().name == name)
            .unwrap() as i32
    };
    app.invoke_add_extension(index("Edge"));
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    assert!(app.get_extension_steps());
    assert_eq!(app.get_extension_steps_browser(), "Edge");
    assert!(!app.get_extension_steps_firefox());
    assert_eq!(app.get_extension_steps_page(), "edge://extensions");
    assert_eq!(
        app.get_extension_steps_folder(),
        folder.display().to_string()
    );
    assert!(!app.get_extension_steps_started() && !app.get_extension_steps_copied());
    // What the release's zip holds, at the app's version.
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(folder.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    for name in [
        "background.js",
        "update.js",
        "_locales/en/messages.json",
        "icons/icon128.png",
    ] {
        assert!(folder.join(name).is_file(), "{name}");
    }
    for name in ["test", "package.json", "README.md"] {
        assert!(!folder.join(name).exists(), "{name}");
    }
    // Chrome and Edge read a service worker; Firefox, in a folder of its own, its event page
    // and add-on id: neither manifest has a key the other browser calls an error.
    assert!(manifest["background"].get("scripts").is_none());
    assert!(manifest.get("browser_specific_settings").is_none());
    assert!(!folder.join("manifest.firefox.json").exists());
    app.set_extension_steps(false);
    app.invoke_add_extension(index("Firefox"));
    assert!(app.get_extension_steps_firefox());
    assert_eq!(
        app.get_extension_steps_page(),
        "about:debugging#/runtime/this-firefox"
    );
    let firefox = home.join("browser-extension-firefox");
    assert_eq!(
        app.get_extension_steps_folder(),
        firefox.display().to_string()
    );
    let gecko: serde_json::Value =
        serde_json::from_slice(&std::fs::read(firefox.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(gecko["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(gecko["background"]["scripts"][0], "background.js");
    assert!(gecko["background"].get("service_worker").is_none() && gecko.get("key").is_none());
    assert!(firefox.join("background.js").is_file());
    assert_eq!(app.get_notice_code(), 0, "nothing was changed");

    // Another program changes the code the browser runs: put back at the link's next check,
    // and said.
    let worker = std::fs::read(folder.join("background.js")).unwrap();
    std::fs::write(folder.join("background.js"), b"stealPasswords();").unwrap();
    std::fs::write(folder.join("more.js"), b"stealPasswords();").unwrap();
    controller.check_extension_folder();
    assert_eq!(app.get_notice_code(), 97);
    assert_eq!(std::fs::read(folder.join("background.js")).unwrap(), worker);
    assert!(!folder.join("more.js").exists());
    app.set_notice_code(0);
    controller.check_extension_folder();
    assert_eq!(app.get_notice_code(), 0, "nothing changed since");
    // So does opening the folder (Firefox's, the browser it was last added to).
    std::fs::write(firefox.join("manifest.json"), b"{}").unwrap();
    app.invoke_open_extension_folder();
    assert_eq!(app.get_notice_code(), 97);
    assert!(std::fs::read(firefox.join("manifest.json")).unwrap().len() > 2);

    // A folder that can't be written is said on the card: here a file of it another program
    // holds open, sharing nothing.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::write(folder.join("popup.js"), b"changed").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(folder.join("popup.js"))
            .unwrap();
        app.set_extension_steps(false);
        app.invoke_add_extension(index("Chrome"));
        assert_eq!(app.get_error_code(), 70);
        assert!(app.get_error_detail().contains("popup.js"));
        assert!(!app.get_extension_steps());
        // The link's checks say it from the second failure in a row.
        app.set_notice_code(0);
        controller.check_extension_folder();
        assert_eq!(app.get_notice_code(), 0, "once is no news");
        controller.check_extension_folder();
        assert_eq!(app.get_notice_code(), 98);
        assert!(app.get_notice_arg().contains("popup.js"));
        drop(held);
        app.invoke_add_extension(index("Chrome"));
        assert_eq!(app.get_error_code(), 0);
        assert!(app.get_extension_steps());
    }
}

/// A zip of `files`, stored (not compressed), as a release's would be read.
fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let (mut zip, mut directory) = (Vec::new(), Vec::new());
    for (name, bytes) in files {
        let header = |signature: u32, central: bool| {
            let mut header = signature.to_le_bytes().to_vec();
            if central {
                header.extend_from_slice(&[20, 0]);
            }
            header.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            header.extend_from_slice(&crc32(bytes).to_le_bytes());
            header.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            header.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            header.extend_from_slice(&(name.len() as u16).to_le_bytes());
            header.extend_from_slice(&[0, 0]);
            header
        };
        let offset = zip.len() as u32;
        zip.extend(header(0x0403_4b50, false));
        zip.extend_from_slice(name.as_bytes());
        zip.extend_from_slice(bytes);
        directory.extend(header(0x0201_4b50, true));
        // Its comment's length, disk, internal and external attributes.
        directory.extend_from_slice(&[0; 10]);
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let at = zip.len() as u32;
    zip.extend_from_slice(&directory);
    zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip.extend_from_slice(&[0; 4]);
    zip.extend_from_slice(&(files.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(files.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    zip.extend_from_slice(&at.to_le_bytes());
    zip.extend_from_slice(&[0, 0]);
    zip
}

/// The extension follows the app: a new version of the app rewrites the folder as the link
/// starts, and the extension hears that version; a newer GitHub release is taken only with the
/// digest GitHub lists; a folder of the person's takes their place until they go back.
#[test]
fn the_extension_follows_the_app_its_releases_or_the_persons_folder() {
    use sha2::Digest;
    use vault_platform::{extension_folder, extension_source::Extension};

    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let _turn = app_home(&home);
    let folder = home.join("browser-extension");
    let heard = |answer: &[u8]| -> String {
        let answer: serde_json::Value = serde_json::from_slice(answer).unwrap();
        answer["extension_version"].as_str().unwrap().to_owned()
    };
    let in_folder = || -> String {
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(folder.join("manifest.json")).unwrap()).unwrap();
        manifest["version"].as_str().unwrap().to_owned()
    };

    // The previous version of the app: the link on, and its extension in the folder.
    {
        let app = AppWindow::new().unwrap();
        let _controller =
            Controller::install(&app, dir.path().join("none.vault"), Runner::Inline, None).unwrap();
        app.set_browser_extension(true);
        app.invoke_settings_changed();
    }
    let older = Extension::built_in(
        "0.0.1",
        &[
            (
                "manifest.json",
                br#"{"manifest_version":3,"version":"0.0.1"}"#,
            ),
            ("old.js", b"// before"),
        ],
    );
    extension_folder::install(&older, vault_platform::extension_source::Flavour::Chromium).unwrap();
    assert_eq!(in_folder(), "0.0.1");

    // This version starts: its extension is in the folder as the link starts (before anything
    // is answered), without a word, and the extension hears its version.
    let app = AppWindow::new().unwrap();
    let controller =
        Controller::install(&app, dir.path().join("none.vault"), Runner::Inline, None).unwrap();
    assert_eq!(in_folder(), env!("CARGO_PKG_VERSION"));
    assert!(!folder.join("old.js").exists());
    assert_eq!(app.get_notice_code(), 0);
    assert_eq!(
        heard(&controller.browser_status([0; 8])),
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(app.get_extension_source(), 0, "built into the app");
    assert_eq!(app.get_extension_version(), env!("CARGO_PKG_VERSION"));

    // A newer release on GitHub: taken only with the digest GitHub lists for it.
    let zip = stored_zip(&[
        (
            "manifest.json",
            br#"{"manifest_version":3,"version":"99.0.0"}"#,
        ),
        ("background.js", b"// 99"),
    ]);
    let sha256: String = sha2::Sha256::digest(&zip)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    controller.take_extension_release("99.0.0", &"0".repeat(64), &zip);
    assert_eq!(app.get_notice_code(), 99);
    assert!(app.get_notice_arg().starts_with("99.0.0: "));
    assert_eq!(in_folder(), env!("CARGO_PKG_VERSION"), "nothing taken");
    app.set_notice_code(0);
    controller.take_extension_release("99.0.0", &sha256, &zip);
    assert_eq!(app.get_notice_code(), 0);
    assert_eq!(in_folder(), "99.0.0");
    assert_eq!(app.get_extension_source(), 1, "from GitHub");
    assert_eq!(heard(&controller.browser_status([0; 8])), "99.0.0");
    // Kept as such: another program's change is put back and said.
    std::fs::write(folder.join("background.js"), b"stealPasswords();").unwrap();
    controller.check_extension_folder();
    assert_eq!(app.get_notice_code(), 97);
    assert_eq!(
        std::fs::read(folder.join("background.js")).unwrap(),
        b"// 99"
    );
    app.set_notice_code(0);

    // A folder of the person's instead; one without a manifest isn't one.
    let mine = dir.path().join("my-extension");
    std::fs::create_dir_all(&mine).unwrap();
    std::fs::write(mine.join("content.js"), b"// mine").unwrap();
    controller.use_extension_folder(&mine);
    assert_eq!(app.get_error_code(), 72);
    assert_eq!(in_folder(), "99.0.0");
    std::fs::write(
        mine.join("manifest.json"),
        br#"{"manifest_version":3,"version":"1.0.0"}"#,
    )
    .unwrap();
    controller.use_extension_folder(&mine);
    assert_eq!(app.get_error_code(), 0);
    assert_eq!(app.get_extension_source(), 2);
    assert_eq!(app.get_extension_local(), mine.display().to_string());
    assert_eq!(in_folder(), "1.0.0");
    assert_eq!(
        std::fs::read(folder.join("content.js")).unwrap(),
        b"// mine"
    );
    assert!(!folder.join("background.js").exists());
    assert_eq!(app.get_notice_code(), 0, "the person's own choice");
    assert_eq!(heard(&controller.browser_status([0; 8])), "1.0.0");
    // Their changes are followed without a word; another program's change of the copy isn't.
    std::fs::write(mine.join("content.js"), b"// mine, changed").unwrap();
    controller.check_extension_folder();
    assert_eq!(app.get_notice_code(), 0);
    assert_eq!(
        std::fs::read(folder.join("content.js")).unwrap(),
        b"// mine, changed"
    );
    std::fs::write(folder.join("content.js"), b"stealPasswords();").unwrap();
    controller.check_extension_folder();
    assert_eq!(app.get_notice_code(), 97);
    app.set_notice_code(0);

    // Back to GitHub's releases: the newest one there.
    app.invoke_use_extension_release();
    assert_eq!(app.get_extension_source(), 1);
    assert_eq!(in_folder(), "99.0.0");
    assert!(!folder.join("content.js").exists());
    assert_eq!(app.get_notice_code(), 0);
}

/// Check for updates: what each answer shows, with no network (the tests never ask GitHub).
#[test]
fn check_for_updates_says_what_github_answered() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let app = AppWindow::new().unwrap();
    let controller =
        Controller::install(&app, dir.path().join("none.vault"), Runner::Inline, None).unwrap();
    // Releases as `vault_platform::updates::latest` hands them back: each one's manifest
    // signed (here with a key made for this test) and checked.
    let key = vault_sync_wire::releases::testing::TestKey::new();
    let release = |version: &str| {
        vault_sync_wire::releases::testing::verified(
            version,
            &[("vault-desktop.exe", b"a test program")],
            &key,
        )
    };

    // The first screen (a new vault's) tells of the look for updates with its switch, on as
    // the setting is; the switch changes that setting alone, at once.
    assert_eq!(app.get_screen(), Screen::Onboarding);
    assert!(app.get_update_checks());
    app.invoke_first_update_checks(false);
    let saved = vault_platform::DeviceState::load().unwrap().settings;
    assert!(!saved.update_checks);
    assert_eq!(
        saved,
        vault_platform::device::Settings {
            update_checks: false,
            ..Default::default()
        },
        "nothing else changed"
    );
    app.invoke_first_update_checks(true);
    assert!(
        vault_platform::DeviceState::load()
            .unwrap()
            .settings
            .update_checks
    );

    // Inline (tests): the button asks nothing, and nothing is looked for by itself.
    app.invoke_check_updates();
    assert_eq!(app.get_update_state(), 0);
    assert!(
        vault_platform::device::Settings::default().update_checks,
        "looked for by itself unless turned off"
    );

    controller.finish_update_check(Ok(release(env!("CARGO_PKG_VERSION"))), false);
    assert_eq!(app.get_update_state(), 2, "this is the newest");

    // Told only (the install by itself is tested on its own, below).
    app.set_update_install(false);
    app.invoke_settings_changed();

    // Found on its own: said once in a notice, and in About.
    controller.finish_update_check(Ok(release("99.0.0")), true);
    assert_eq!(app.get_update_state(), 3, "a newer one is out");
    assert_eq!(app.get_update_version(), "99.0.0");
    assert_eq!(app.get_notice_code(), 89);
    assert_eq!(app.get_notice_arg(), "99.0.0");
    app.set_notice_code(0);
    controller.finish_update_check(Ok(release("99.0.0")), true);
    assert_eq!(
        app.get_notice_code(),
        0,
        "the same version isn't told twice"
    );
    // An older release handed out again (still newer than this app): the newer one told
    // stays.
    controller.finish_update_check(Ok(release("98.0.0")), false);
    assert_eq!(
        (app.get_update_state(), app.get_update_version().as_str()),
        (3, "99.0.0")
    );
    assert_eq!(app.get_notice_code(), 0);

    // A look on its own that fails says nothing; the button says why (a release without its
    // signed manifest is one: `latest` never hands it back).
    controller.finish_update_check(Err("offline".to_owned()), true);
    assert_eq!(app.get_update_state(), 3);
    controller.finish_update_check(Err("offline".to_owned()), false);
    assert_eq!(app.get_update_state(), 4);
    assert_eq!(app.get_update_detail(), "offline");
}

/// The update installing itself (no network: the steps are fed as the install thread tells
/// them), the dialog that asks to restart, and the setting that turns it off.
#[test]
fn an_update_installs_itself_and_asks_to_restart() {
    use vault_platform::self_update::{Step, UpdateError};
    use vault_sync_wire::releases::{
        DESKTOP_EXE,
        testing::{TestKey, verified},
    };
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let app = AppWindow::new().unwrap();
    let controller =
        Controller::install(&app, dir.path().join("none.vault"), Runner::Inline, None).unwrap();
    let key = TestKey::new();
    let release = |version: &str| verified(version, &[(DESKTOP_EXE, b"MZ a test program")], &key);

    // Off: only told, as before, and Install now does the rest on demand.
    assert!(app.get_update_install(), "on by default");
    app.set_update_install(false);
    app.invoke_settings_changed();
    assert!(
        !vault_platform::DeviceState::load()
            .unwrap()
            .settings
            .update_install
    );
    controller.finish_update_check(Ok(release("99.0.0")), true);
    assert_eq!(app.get_update_state(), 3);
    assert_eq!(app.get_install_step(), 0, "not installed by itself");
    assert_eq!(app.get_notice_code(), 89);
    app.set_notice_code(0);
    app.invoke_install_update();
    assert_eq!(
        app.get_install_step(),
        1,
        "on demand: the manifest checked first"
    );

    // Each step as the install thread tells it.
    controller.update_progress(Step::Download {
        done: 1024 * 1024,
        total: 4 * 1024 * 1024,
    });
    assert_eq!(
        (
            app.get_install_step(),
            app.get_install_done_kb(),
            app.get_install_total_kb()
        ),
        (2, 1024, 4096)
    );
    // Asked again while it runs: nothing more starts.
    app.invoke_install_update();
    assert_eq!(app.get_install_step(), 2);
    controller.update_progress(Step::Check);
    assert_eq!(app.get_install_step(), 3);
    controller.update_progress(Step::Install);
    assert_eq!(app.get_install_step(), 4);

    // A download that isn't what the manifest lists: said with the step it failed at, nothing
    // installed, no restart asked.
    controller.finish_install(Err(UpdateError::Refused("SHA-256 differs".into())), false);
    assert_eq!(
        (
            app.get_install_step(),
            app.get_install_failure(),
            app.get_install_failed_at()
        ),
        (6, 2, 4)
    );
    assert_eq!(app.get_install_detail(), "SHA-256 differs");
    assert!(!app.get_restart_asking());

    // A folder that can't be written: told, with the release page.
    app.invoke_install_update();
    controller.finish_install(
        Err(UpdateError::NotWritable(r"C:\Program Files\Vault".into())),
        false,
    );
    assert_eq!((app.get_install_step(), app.get_install_failure()), (6, 1));
    assert_eq!(app.get_notice_code(), 130);
    app.set_notice_code(0);

    // On by itself: a folder it can't write in isn't tried again at every look.
    app.set_update_install(true);
    app.invoke_settings_changed();
    controller.finish_update_check(Ok(release("99.0.0")), true);
    assert_eq!(app.get_install_step(), 6, "not tried again by itself");
    // Try again; the release isn't newer after all: nothing.
    app.invoke_install_update();
    assert_eq!(app.get_install_step(), 1);
    controller.finish_install(Err(UpdateError::NotNewer), false);
    assert_eq!(app.get_install_step(), 0);
    // The next look installs it by itself.
    controller.finish_update_check(Ok(release("99.0.0")), true);
    assert_eq!(app.get_install_step(), 1, "installs itself");
    assert_eq!(
        app.get_notice_code(),
        0,
        "the title bar shows it, no notice"
    );
    controller.finish_install(Err(UpdateError::NotNewer), false);
    assert_eq!(app.get_install_step(), 0);

    // Installed: the dialog asks. Later leaves it; the same version isn't installed again.
    app.invoke_install_update();
    controller.finish_install(Ok("99.0.0".into()), false);
    assert_eq!(app.get_install_step(), 5);
    assert_eq!(app.get_install_version(), "99.0.0");
    assert!(app.get_restart_asking());
    app.set_restart_asking(false);
    controller.finish_update_check(Ok(release("99.0.0")), true);
    assert_eq!(app.get_install_step(), 5);
    assert!(!app.get_restart_asking());
    // Restart (here no vault is open): the new program would start and this one quit.
    assert!(!controller.restarted());
    app.invoke_restart_now();
    assert!(controller.restarted());
}

/// The title bar's toolbar: the vault's name and mark (the file's while locked), its icon (in
/// the vault, last seen here while locked), the sidebar, the search, and Restart after an
/// update locking the vault.
#[test]
fn a_bank_account_shows_its_details_and_links_its_cards() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("bank.vault");
    let app = AppWindow::new().unwrap();
    let _controller = Controller::install(&app, path, Runner::Inline, None).unwrap();
    type_into(&app, 0, PASSWORD);
    type_into(&app, 1, PASSWORD);
    app.invoke_create_vault();
    app.set_onboarding_guard(3);
    app.invoke_create_vault();
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    let _cleanup = ForgetOnDrop(app.get_vault_id().to_string());
    app.set_kit_saved(true);
    app.invoke_finish_onboarding();
    assert_eq!(app.get_screen(), Screen::Vault);

    // ---- a bank account (Brazil's): the bank named from its code, numbers in clear, Pix keys,
    // the internet banking password; a card linked to it from both sides ----
    app.invoke_new_item();
    app.set_ed_kind(1);
    app.set_ed_title("Debit card".into());
    app.set_ed_card_number("4111 1111 1111 1111".into());
    app.invoke_card_number_edited("4111 1111 1111 1111".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_panel(), Panel::Detail, "{}", app.get_error_code());
    assert_eq!(app.get_detail_card_account(), "", "not linked yet");
    app.invoke_select_category(crate::view::CATEGORY_BANK);
    app.invoke_new_item();
    assert_eq!(app.get_ed_kind(), crate::view::EDITOR_BANK);
    assert!(
        app.get_ed_documents_br(),
        "a Brazilian account to start with"
    );
    assert_eq!(
        app.get_ed_id_fields().row_count(),
        vault_core::bank::FIELDS.len()
    );
    app.set_ed_title("Main account".into());
    app.set_ed_username("Test Holder".into());
    app.invoke_field_edited(0, false, "341".into());
    assert_eq!(
        app.get_ed_id_fields().row_data(1).unwrap().value,
        "Itaú Unibanco",
        "named from its code"
    );
    app.invoke_field_edited(2, false, "0001-9".into());
    app.invoke_field_edited(3, false, "12345-6".into());
    app.invoke_field_edited(4, false, "Checking".into());
    app.invoke_field_edited(5, false, "123".into());
    app.set_ed_pix_keys("holder@example.invalid\n\n+55 11 90000-0000".into());
    type_into(&app, 4, "bank-pass-1");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 253, "not a CPF or a CNPJ");
    app.invoke_field_edited(5, false, "529.982.247-25".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_panel(), Panel::Detail, "{}", app.get_error_code());
    assert_eq!(app.get_detail_kind(), 6);
    app.invoke_item_lock_open_for(2);
    assert!(app.get_detail_locked());
    assert!(app.get_detail_bank_slip().first.is_empty());
    unlock_detail_with_master(&app);
    assert_eq!(app.get_detail_username(), "Test Holder");
    assert!(app.get_detail_has_password());
    let blocks: Vec<_> = app.get_detail_bank_blocks().iter().collect();
    assert_eq!(blocks.len(), 2, "two Pix keys");
    assert!(
        blocks[0].main && blocks[0].what == 3,
        "the e-mail first, the main one"
    );
    let account: Vec<_> = app.get_detail_bank_account_rows().iter().collect();
    assert_eq!(account[0].value, "Itaú Unibanco", "named from its code");
    let numbers: Vec<_> = app.get_detail_bank_number_rows().iter().collect();
    assert_eq!(numbers[2].value, "529.982.247-25", "the CPF in clear");
    assert_eq!(blocks[1].what, 4, "a phone");
    let fields: Vec<_> = app.get_detail_fields().iter().collect();
    let conta = fields.iter().find(|f| f.code == 104).expect("the conta");
    assert!(!conta.sensitive && conta.value == "12345-6", "in clear");
    let cpf = fields.iter().find(|f| f.code == 112).expect("the CPF");
    assert!(!cpf.sensitive && cpf.value == "529.982.247-25", "in clear");
    assert!(!fields.iter().any(|f| f.label == "Account of"));
    // Its bank's monogram in the list.
    let row = (0..app.get_items().row_count())
        .filter_map(|i| app.get_items().row_data(i))
        .find(|row| row.title == "Main account")
        .unwrap();
    assert_eq!(row.initial, "IU");
    assert!(row.subtitle.is_empty());
    // A card linked from the account's page, then opened, then unlinked from its own page.
    app.invoke_bank_link_search("debit".into());
    assert!(app.get_detail_bank_linking());
    assert_eq!(app.get_detail_bank_link_rows().row_count(), 1);
    app.invoke_bank_card_link(0);
    assert_eq!(app.get_detail_bank_cards().row_count(), 1);
    app.invoke_bank_card_open(0);
    assert_eq!(app.get_detail_title(), "Debit card");
    assert_eq!(app.get_detail_card_account(), "Main account");
    app.invoke_open_card_account();
    assert_eq!(app.get_detail_title(), "Main account");
    assert!(app.get_detail_locked());
    assert_eq!(app.get_detail_bank_cards().row_count(), 0);
    unlock_detail_with_master(&app);
    app.invoke_bank_card_open(0);
    app.invoke_card_account_unlink();
    assert_eq!(app.get_detail_card_account(), "");
    // And linked again from the card's editor, which keeps it when the card is saved.
    app.invoke_edit_item();
    app.invoke_ed_card_account_search("main".into());
    assert_eq!(app.get_ed_card_account_rows().row_count(), 1);
    app.invoke_ed_card_account_pick(0);
    assert_eq!(app.get_ed_card_account(), "Main account");
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_detail_card_account(), "Main account");
    app.invoke_edit_item();
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(
        app.get_detail_card_account(),
        "Main account",
        "kept on a save"
    );
    app.invoke_delete_item();
    // The account's editor: its numbers as typed, its Pix keys one per line.
    app.invoke_select_category(crate::view::CATEGORY_BANK);
    let account = (0..app.get_items().row_count())
        .find(|&i| app.get_items().row_data(i).unwrap().title == "Main account")
        .unwrap();
    app.invoke_select(i32::try_from(account).unwrap());
    assert!(app.get_detail_locked());
    unlock_detail_with_master(&app);
    assert_eq!(
        app.get_detail_bank_cards().row_count(),
        0,
        "the card is in the trash"
    );
    app.invoke_edit_item();
    assert_eq!(app.get_ed_id_fields().row_data(3).unwrap().value, "12345-6");
    assert_eq!(
        app.get_ed_pix_keys(),
        "holder@example.invalid\n+55 11 90000-0000"
    );
    // Another country's: an IBAN that can't be one is refused.
    app.set_ed_documents_br(false);
    app.invoke_field_edited(6, false, "DE89 3704 0044 0532 0130 01".into());
    app.invoke_save_item();
    yes_if_asked(&app);
    assert_eq!(app.get_error_code(), 254);
    app.invoke_lock();
    assert!(app.get_ed_pix_keys().is_empty());
    assert!(app.get_detail_bank_slip().first.is_empty());
    assert_eq!(app.get_detail_bank_number_rows().row_count(), 0);
}

#[test]
fn the_toolbar_shows_the_vault_and_keeps_its_choices_here() {
    use vault_sync_wire::releases::{
        DESKTOP_EXE,
        testing::{TestKey, verified},
    };
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let path = dir.path().join("family.vault");
    let app = AppWindow::new().unwrap();
    let controller = Controller::install(&app, path.clone(), Runner::Inline, None).unwrap();
    // A new vault: the file's name, no icon yet.
    assert_eq!(app.get_vault_stem(), "family");
    assert_eq!(app.get_vault_initial(), "F");
    type_into(&app, 0, PASSWORD);
    type_into(&app, 1, PASSWORD);
    app.invoke_create_vault();
    app.set_onboarding_guard(3);
    app.invoke_create_vault();
    assert_eq!(app.get_error_code(), 0, "{}", app.get_error_detail());
    let _cleanup = ForgetOnDrop(app.get_vault_id().to_string());
    app.set_kit_saved(true);
    app.invoke_finish_onboarding();
    assert_eq!(app.get_screen(), Screen::Vault);

    // Named: the vault's own name, and its initial.
    app.set_vault_name_edit("Home".into());
    app.invoke_vault_settings_changed();
    assert_eq!(app.get_vault_name(), "Home");
    assert_eq!(app.get_vault_initial(), "H");

    // The vault's icon and its colours: kept in the vault (so sync takes it to the other
    // devices), and on this computer only as the icon last seen for the file.
    app.invoke_vault_icon_chosen("briefcase".into(), 2, 9);
    assert_eq!(app.get_vault_icon(), "briefcase");
    assert_eq!(
        (app.get_vault_icon_color(), app.get_vault_icon_bg()),
        (2, 9)
    );
    let settings = |path: &Path| {
        let bytes = std::fs::read(path).unwrap();
        let secret_key = secret_store::load(&vault_core::Vault::inspect(&bytes).unwrap().id_hex)
            .unwrap()
            .unwrap();
        vault_core::Vault::open(
            &bytes,
            vault_core::Unlock::Password {
                password: PASSWORD,
                secret_key: &secret_key,
            },
        )
        .unwrap()
        .settings()
        .clone()
    };
    let kept = settings(&path);
    assert_eq!(
        (kept.icon.as_str(), kept.icon_color, kept.icon_background),
        ("briefcase", 2, 9),
        "saved in the vault"
    );
    assert_eq!(kept.name, "Home", "the rest of the settings kept");
    assert_eq!(
        vault_platform::DeviceState::load()
            .unwrap()
            .seen_vault_icon(&path),
        "briefcase:2:9"
    );
    // The vault menu lists it with its icon.
    let row = app.get_recent_vaults().row_data(0).unwrap();
    assert_eq!(
        (row.icon.as_str(), row.icon_color, row.icon_bg),
        ("briefcase", 2, 9)
    );
    // Renaming the vault keeps its icon.
    app.set_vault_name_edit("Home vault".into());
    app.invoke_vault_settings_changed();
    assert_eq!(settings(&path).icon, "briefcase");
    // From the vault menu: Settings → This vault.
    app.invoke_choose_vault_icon();
    assert_eq!(app.get_panel(), Panel::Settings);
    assert_eq!(app.get_settings_section(), 1);

    // An alert opens where it is dealt with: a Password health group alone, or Sync.
    app.invoke_open_alert(2);
    assert_eq!(app.get_panel(), Panel::Health);
    assert_eq!(app.get_health_filter(), 2);
    app.invoke_open_alert(10);
    assert_eq!(app.get_panel(), Panel::Settings);
    assert_eq!(app.get_settings_section(), 2);
    app.set_health_filter(-1);

    // Alerts marked as read stay quiet until there are more (or a week passes); followed down
    // as they are dealt with. Kept on this computer, by count only.
    let counts = |list: [i32; 5]| {
        slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(list.to_vec())))
    };
    let read = |app: &AppWindow| app.get_alert_read().row_data(1).unwrap();
    app.set_health_counts(counts([0, 2, 0, 0, 0]));
    app.invoke_alerts_changed();
    assert_eq!(read(&app), -1, "never read");
    app.invoke_alerts_read();
    assert_eq!(read(&app), 2);
    assert!(!app.get_alert_due().row_data(1).unwrap());
    app.set_health_counts(counts([0, 3, 0, 0, 0]));
    app.invoke_alerts_changed();
    assert_eq!(read(&app), 2, "a third shows at once (3 > 2)");
    app.set_health_counts(counts([0, 1, 0, 0, 0]));
    app.invoke_alerts_changed();
    assert_eq!(read(&app), 1, "followed down");
    app.set_health_counts(counts([0, 0, 0, 0, 0]));
    app.invoke_alerts_changed();
    assert_eq!(read(&app), -1, "dealt with: forgotten");

    // Search from a tool page: back to the list.
    app.invoke_search_now();
    assert_eq!(app.get_panel(), Panel::Detail);

    // The sidebar hidden, kept on this computer.
    assert!(!app.get_sidebar_hidden());
    app.invoke_toggle_sidebar();
    assert!(app.get_sidebar_hidden());
    assert!(
        vault_platform::DeviceState::load()
            .unwrap()
            .settings
            .sidebar_hidden
    );

    // An update installed, Restart: the vault locks first, as Lock now does.
    let key = TestKey::new();
    controller.finish_update_check(
        Ok(verified(
            "99.0.0",
            &[(DESKTOP_EXE, b"MZ a test program")],
            &key,
        )),
        true,
    );
    controller.finish_install(Ok("99.0.0".into()), false);
    assert!(app.get_restart_asking());
    app.invoke_restart_now();
    assert!(controller.restarted());
    assert!(!app.get_restart_asking());
    assert_eq!(app.get_screen(), Screen::Unlock);
    assert_eq!(
        app.get_vault_name(),
        "",
        "nothing of the vault shown while locked"
    );
    // Locked: the file's name, and the icon last seen here (the vault itself can't be read).
    assert_eq!(app.get_vault_initial(), "F");
    assert_eq!(app.get_vault_icon(), "briefcase");
    assert_eq!(
        (app.get_vault_icon_color(), app.get_vault_icon_bg()),
        (2, 9)
    );
    let row = app.get_recent_vaults().row_data(0).unwrap();
    assert_eq!(row.icon.as_str(), "briefcase");

    // Back to its initial, then an icon an earlier version chose on this computer (in device
    // state): the next unlock moves it into the vault, and drops it from device state.
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_vault_icon_chosen("".into(), 4, 4);
    assert_eq!(app.get_vault_icon(), "");
    assert_eq!(settings(&path).icon_color, 0, "no colours for no icon");
    let id = app.get_vault_id().to_string();
    app.invoke_lock();
    let state_file = vault_platform::paths::app_dir().unwrap().join("state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    state["vaults"][id.as_str()]["icon"] = serde_json::Value::from("home");
    std::fs::write(&state_file, serde_json::to_vec(&state).unwrap()).unwrap();
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    assert_eq!(app.get_vault_icon(), "home");
    assert_eq!(settings(&path).icon, "home", "moved into the vault");
    let after: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    assert!(
        after["vaults"][id.as_str()].get("icon").is_none(),
        "dropped from device state"
    );
    // Once moved, it is the vault's: chosen again elsewhere (here, cleared), it stays so.
    app.invoke_vault_icon_chosen("".into(), 0, 0);
    app.invoke_lock();
    type_into(&app, 0, PASSWORD);
    app.invoke_unlock();
    assert_eq!(app.get_vault_icon(), "", "not moved a second time");
}

/// Answers yes to the question a step may now ask (controller/confirm.rs), as the person would.
fn unlock_detail_with_master(app: &AppWindow) {
    type_into(app, 11, PASSWORD);
    app.invoke_unlock_item();
    assert!(!app.get_detail_locked(), "{}", app.get_error_code());
}

fn yes_if_asked(app: &AppWindow) {
    if app.get_confirm_kind() != 0 {
        app.invoke_confirm_answered(true);
    }
}

/// With the item lock's PIN ("4821") closed over GitHub: moving it to the trash asks the PIN
/// and goes on after it, "Delete for good" asks it too, and an item outside the trash is never
/// deleted for good, only moved there. GitHub is back in the list, locked, at the end.
fn check_locked_item_removal(app: &AppWindow) {
    let select = |title: &str| {
        let row = app
            .get_items()
            .iter()
            .position(|row| row.title == title)
            .expect("listed");
        app.invoke_select(i32::try_from(row).unwrap());
    };
    let restore = || {
        app.invoke_select_category(10);
        select("GitHub");
        assert!(app.get_detail_trashed());
        app.invoke_restore_item();
        assert_eq!(app.get_notice_code(), 126);
        app.invoke_select_category(0);
        select("GitHub");
    };
    let total = app.get_total_items();
    let trash = app.get_counts().row_data(10).unwrap();
    app.invoke_select_category(0);
    select("GitHub");
    assert!(app.get_detail_locked());

    // Move to the trash: the PIN first, then the trash (never deleted).
    app.invoke_delete_item();
    assert!(app.get_secret_prompt());
    assert_eq!(app.get_total_items(), total, "nothing before the check");
    type_into(app, 11, "4821");
    app.invoke_secret_prompt_answer(true);
    assert!(!app.get_secret_prompt());
    assert_eq!(app.get_notice_code(), 125, "in the trash");
    assert_eq!(app.get_total_items(), total - 1);
    assert_eq!(app.get_counts().row_data(10), Some(trash + 1));

    // In the trash and locked again: deleting it for good asks the PIN; refused, it stays.
    app.invoke_lock_secrets();
    app.invoke_select_category(10);
    select("GitHub");
    assert!(app.get_detail_trashed() && app.get_detail_locked());
    app.invoke_delete_for_good();
    assert!(app.get_secret_prompt());
    app.invoke_secret_prompt_answer(false);
    assert_eq!(app.get_counts().row_data(10), Some(trash + 1), "kept");
    restore();
    assert_eq!(app.get_total_items(), total);

    // "Delete for good" on an item outside the trash (the list's menu used to offer it): after
    // the PIN it goes to the trash, never straight out of the vault.
    app.invoke_lock_secrets();
    assert!(app.get_detail_locked());
    app.invoke_delete_for_good();
    assert!(app.get_secret_prompt());
    type_into(app, 11, "4821");
    app.invoke_secret_prompt_answer(true);
    assert_eq!(
        app.get_notice_code(),
        125,
        "moved to the trash, not deleted"
    );
    assert_eq!(app.get_counts().row_data(10), Some(trash + 1));
    restore();
    assert_eq!(app.get_total_items(), total);
    app.invoke_lock_secrets();
    assert!(app.get_detail_locked());

    // The list's menu offers the locked login's username and password too (each asks the PIN
    // when clicked), and Edit asks it and opens the editor after it.
    assert!(app.get_detail_menu_username() && app.get_detail_menu_password());
    app.invoke_edit_item();
    assert!(app.get_secret_prompt());
    type_into(app, 11, "4821");
    app.invoke_secret_prompt_answer(true);
    assert!(!app.get_secret_prompt());
    assert_eq!(app.get_panel(), Panel::Editor);
    app.invoke_cancel_edit();
    app.invoke_lock_secrets();
    assert!(app.get_detail_locked());
}
