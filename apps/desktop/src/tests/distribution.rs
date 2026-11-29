//! How this copy runs (controller/distribution.rs): an installed copy asks the update service
//! (a stand-in: the tests hand the controller the statuses), a portable copy never installs by
//! itself and keeps its registrations per computer, and what's new after an update.

use std::rc::Rc;

use slint::{ComponentHandle, Model};

use vault_platform::{
    DeviceState,
    install_mode::Mode,
    update_service::{Command, Failure, Phase, Status},
};

use super::app_home;
use crate::{
    controller::{Controller, Runner},
    ui::AppWindow,
};

fn window(dir: &std::path::Path) -> (AppWindow, Rc<Controller>) {
    let app = AppWindow::new().unwrap();
    let controller =
        Controller::install(&app, dir.join("none.vault"), Runner::Inline, None).unwrap();
    crate::i18n::apply("en");
    (app, controller)
}

fn status(phase: Phase, newest: Option<&str>) -> Status {
    Status {
        phase,
        running: env!("CARGO_PKG_VERSION").into(),
        newest: newest.map(str::to_owned),
        auto_check: true,
        auto_install: true,
        ..Status::default()
    }
}

#[test]
fn an_installed_copy_leaves_its_updates_to_the_service() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (app, controller) = window(dir.path());
    controller.set_install_mode(Mode::Installed);
    assert_eq!(app.get_install_mode(), 1);

    // Check for updates asks the service, never GitHub.
    app.invoke_check_updates();
    assert_eq!(controller.service_asked(), vec![Command::Check]);
    assert_eq!(app.get_update_state(), 1);
    controller.service_answered(Ok(status(Phase::Idle, None)), true);
    assert_eq!(app.get_update_state(), 2, "the newest version");

    // A download under way, then ready: shown as the app's own steps, asked once.
    let mut downloading = status(Phase::Downloading, Some("99.0.0"));
    downloading.done_kb = 512;
    downloading.total_kb = 2048;
    controller.service_answered(Ok(downloading), true);
    assert_eq!(app.get_install_step(), 2);
    assert_eq!(app.get_install_total_kb(), 2048);
    controller.service_answered(Ok(status(Phase::Ready, Some("99.0.0"))), true);
    assert_eq!(app.get_install_step(), 5);
    assert_eq!(app.get_install_version(), "99.0.0");
    assert!(app.get_restart_asking());

    // Close and install: the service told, the app ends (in tests: noted).
    app.invoke_restart_now();
    assert!(!app.get_restart_asking());
    assert_eq!(controller.service_asked().last(), Some(&Command::Install));
    assert!(controller.restarted());

    // The switches are the computer's: a change goes to the service.
    app.set_update_install(false);
    app.invoke_settings_changed();
    assert_eq!(
        controller.service_asked().last(),
        Some(&Command::AutoInstall(false))
    );
    // And the service's choices show in them.
    let mut off = status(Phase::Idle, None);
    off.auto_check = false;
    controller.service_answered(Ok(off), false);
    assert!(!app.get_update_checks());

    // A failed install is told with its reason; the service not answering, when asked.
    let mut failed = status(Phase::Failed, Some("99.0.0"));
    failed.failure = Failure::Refused;
    controller.service_answered(Ok(failed), false);
    assert_eq!(app.get_install_step(), 6);
    assert_eq!(app.get_install_failure(), 2);
    controller.service_answered(Err("the update service isn't running".into()), true);
    assert_eq!(app.get_update_state(), 4);
}

#[test]
fn a_portable_copy_installs_only_on_a_click() {
    use vault_sync_wire::releases::{
        DESKTOP_EXE,
        testing::{TestKey, verified},
    };
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (app, controller) = window(dir.path());
    controller.set_install_mode(Mode::Portable);
    assert!(app.get_update_install(), "the setting is on, as by default");
    let key = TestKey::new();
    let release = verified("99.0.0", &[(DESKTOP_EXE, b"MZ a test program")], &key);
    controller.finish_update_check(Ok(release), true);
    assert_eq!(app.get_update_state(), 3, "told");
    assert_eq!(app.get_install_step(), 0, "not installed by itself");
    // Install now does it (the steps start; the tests stop before the network).
    app.invoke_install_update();
    assert_eq!(app.get_install_step(), 1);
    assert!(controller.service_asked().is_empty(), "no service here");

    // .vault files: on this computer only, when asked.
    app.invoke_vault_files_changed(true);
    assert!(app.get_vault_files_here());
    app.invoke_vault_files_changed(false);
    assert!(!app.get_vault_files_here());
}

#[test]
fn the_notice_of_how_a_copy_runs_is_told_once() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let (app, controller) = window(dir.path());
    assert_eq!(app.get_how_it_runs(), 0, "nothing in tests by itself");
    controller.tell_how_it_runs("portable");
    assert_eq!(app.get_how_it_runs(), 1);
    app.set_how_it_runs(0);
    controller.tell_how_it_runs("portable");
    assert_eq!(app.get_how_it_runs(), 0, "once");
    controller.tell_how_it_runs("loose");
    assert_eq!(app.get_how_it_runs(), 2);
}

#[test]
fn whats_new_is_told_after_an_update_until_it_is_read() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let running = env!("CARGO_PKG_VERSION");

    // The first start here: nothing new to tell.
    let (app, _controller) = window(dir.path());
    assert_eq!(app.get_whats_new_version(), "");
    drop(app);

    // An older version ran here last.
    let mut state = DeviceState::load().unwrap();
    let _ = state.note_app_version("0.0.1");
    state.save().unwrap();
    let (app, controller) = window(dir.path());
    assert_eq!(app.get_whats_new_version(), running);
    // This version's notes are in the card, from the version updated to.
    let notes = app.global::<crate::ui::WhatsNew>().get_releases();
    let first = usize::try_from(app.get_whats_new_first()).expect("notes for this version");
    assert_eq!(notes.row_data(first).unwrap().version, running);
    assert!(app.get_whats_new_count() >= 1);

    // Opened from the alert, then closed: read, for good.
    app.invoke_open_whats_new();
    assert!(app.get_whats_new_open());
    app.invoke_whats_new_read();
    assert!(!app.get_whats_new_open());
    assert_eq!(app.get_whats_new_version(), "");
    drop((app, controller));
    let (app, _controller) = window(dir.path());
    assert_eq!(app.get_whats_new_version(), "", "told once");
    // Still at hand from Settings → About.
    assert!(app.get_whats_new_first() >= 0);
}
