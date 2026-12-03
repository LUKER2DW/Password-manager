//! How this copy of the app runs (`vault_platform::install_mode`), and what follows from it:
//!
//! - **Installed** (Program Files): the update service (`apps/updater`) looks for releases and
//!   installs them; the app only asks it how it stands and passes on Check for updates,
//!   Install now and the two switches of Settings → About, which are the computer's choices
//!   then (every user's). The app never replaces its own program, and asks GitHub nothing
//!   itself (`vault_platform::update_service`).
//! - **Portable** (`portable` next to the program): everything in `data\`; updates are looked
//!   for as before but installed only on a click (Install now: `self_update` puts the new
//!   program in the folder); what changes Windows is off until turned on, and then on this
//!   computer only: the browser extension's link counts as on only where its registration
//!   names this copy, and `.vault` files open in it only once asked (Settings → Appearance).
//!   Told once, with what it means.
//! - **Loose** (a program on its own): as before; told once that the installer or the portable
//!   zip would serve better.
//!
//! And for every mode, "what's new": the app starting on a newer version than it last ran on
//! here puts an alert in the title bar, shows Windows' own notification, and its card
//! (`ui/whats_new.slint`) shows that version's notes and those since the version before.

use std::time::Duration;

use slint::{ComponentHandle, Model, SharedString, TimerMode};
use vault_platform::{
    DeviceState, file_types, files,
    install_mode::Mode,
    update_service::{self, Command, Failure, Phase, Status},
};
use vault_sync_wire::releases;

use super::{CURRENT, Controller, Runner, error, notice, updates::install};
use crate::ui::{Messages, WhatsNew};

/// How often the service is asked again while it is doing something.
const POLL: Duration = Duration::from_secs(2);
/// When Windows' notification of an update comes, after the start.
const UPDATED_NOTICE_AFTER: Duration = Duration::from_secs(3);

/// The one-time notices' names in the device state.
const PORTABLE_NOTICE: &str = "portable";
const LOOSE_NOTICE: &str = "loose";

/// The page of the newest release, where the installer and the portable zip are.
fn releases_page() -> String {
    format!(
        "https://github.com/{}/releases/latest",
        releases::REPOSITORY
    )
}

impl Controller {
    /// This copy's mode (tests set another with [`Controller::set_install_mode`]).
    pub(super) fn install_mode(&self) -> Mode {
        self.state.borrow().install_mode
    }

    /// What the tests asked of the (absent) update service.
    #[cfg(test)]
    pub(crate) fn service_asked(&self) -> Vec<Command> {
        self.state.borrow().service_asked.clone()
    }

    /// The tests run the app as an installed or portable copy.
    #[cfg(test)]
    pub(crate) fn set_install_mode(&self, mode: Mode) {
        self.state.borrow_mut().install_mode = mode;
        self.app().set_install_mode(mode.code());
    }

    /// At the start: the mode shown, a portable copy's registrations read from this computer,
    /// the one-time notice, and what's new.
    pub(super) fn start_distribution(&self) {
        let app = self.app();
        let mode = self.install_mode();
        app.set_install_mode(mode.code());
        let real = self.state.borrow().runner == Runner::Thread;
        if real
            && mode == Mode::Portable
            && let Ok(exe) = std::env::current_exe()
        {
            app.set_vault_files_here(file_types::registered_to(&exe));
        }
        let tell = match mode {
            Mode::Portable => Some(PORTABLE_NOTICE),
            // A build, a demo or a test folder isn't a copy someone downloaded.
            Mode::Loose if !cfg!(debug_assertions) && std::env::var_os("VAULT_HOME").is_none() => {
                Some(LOOSE_NOTICE)
            }
            _ => None,
        };
        if real && let Some(which) = tell {
            self.tell_how_it_runs(which);
        }
        self.note_version();
    }

    /// The one-time notice `which`, unless it was shown here already.
    pub(crate) fn tell_how_it_runs(&self, which: &str) {
        let Ok(mut device_state) = DeviceState::load() else {
            return;
        };
        if device_state.notice_shown(which) {
            return;
        }
        device_state.mark_notice_shown(which);
        if device_state.save().is_ok() {
            self.app()
                .set_how_it_runs(if which == PORTABLE_NOTICE { 1 } else { 2 });
        }
    }

    /// Get the installer, also used by Add-ons in Settings: the newest release's page.
    pub(super) fn get_installer(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return;
        }
        if vault_platform::install_mode::mode() == Mode::Installed
            && let Some(dir) = vault_platform::install_mode::install_dir()
        {
            let setup = dir.join("maintenance").join("Vault-Setup.exe");
            if setup.is_file() {
                // ShellExecute handles the installer's requested elevation.
                if let Err(err) = vault_platform::files::open_with_default_app(&setup) {
                    self.notify_long(notice::LINK_FAILED, &err.to_string());
                }
                return;
            }
        }
        let page = releases_page();
        if let Err(err) = files::open_web_link(&page) {
            self.notify_long(notice::LINK_FAILED, &format!("{page} ({err:#})"));
        }
    }

    // ---- what's new ----

    /// Notes the version that runs now; when it is newer than the one that ran before, its
    /// alert and Windows' notification. Its notes are always at hand (Settings → About).
    fn note_version(&self) {
        let running = env!("CARGO_PKG_VERSION");
        let Ok(mut device_state) = DeviceState::load() else {
            self.show_whats_new_of(running, None);
            return;
        };
        let upgraded = device_state.note_app_version(running).is_some();
        let _ = device_state.save();
        let pending = device_state
            .whats_new()
            .map(|(to, from)| (to.to_owned(), from.to_owned()));
        match pending {
            Some((to, from)) if to == running => {
                self.show_whats_new_of(running, Some(&from));
                self.app().set_whats_new_version(to.as_str().into());
                if upgraded {
                    let weak = self.weak();
                    slint::Timer::single_shot(UPDATED_NOTICE_AFTER, move || {
                        if let Some(controller) = weak.upgrade() {
                            controller.tell_windows_updated(running);
                        }
                    });
                }
            }
            _ => self.show_whats_new_of(running, None),
        }
    }

    /// Which notes the card shows: from `version`'s, and those of the versions since `from`.
    pub(crate) fn show_whats_new_of(&self, version: &str, from: Option<&str>) {
        let app = self.app();
        let releases = app.global::<WhatsNew>().get_releases();
        let versions: Vec<String> = releases.iter().map(|n| n.version.to_string()).collect();
        let (first, count) = whats_new_pages(&versions, version, from);
        app.set_whats_new_first(first);
        app.set_whats_new_count(count);
    }

    /// Windows' own notification of the update (the version only).
    fn tell_windows_updated(&self, version: &str) {
        if self.state.borrow().runner == Runner::Inline {
            return;
        }
        use raw_window_handle::HasWindowHandle;
        let app = self.app();
        let notes = app.global::<WhatsNew>();
        let title = notes.invoke_updated_title(version.into());
        let text = notes.invoke_updated_text();
        if let Ok(handle) = app.window().window_handle().window_handle() {
            vault_platform::os_notice::show_news(handle.as_raw(), &title, &text);
        }
    }

    /// The card was opened (from the alert, or Settings → About).
    pub(super) fn open_whats_new(&self) {
        let app = self.app();
        app.set_alerts_panel(false);
        app.set_whats_new_open(true);
    }

    /// The card was closed, or the alerts marked as read: the alert goes, for good.
    pub(super) fn whats_new_read(&self) {
        let app = self.app();
        app.set_whats_new_open(false);
        if app.get_whats_new_version().is_empty() {
            return;
        }
        app.set_whats_new_version(SharedString::new());
        if let Ok(mut device_state) = DeviceState::load() {
            device_state.whats_new_read();
            if let Err(err) = device_state.save() {
                self.set_error(error::FILE, &err.to_string());
            }
        }
    }

    /// The card's Release page: the running version's release.
    pub(super) fn open_whats_new_release(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return;
        }
        let page = format!(
            "https://github.com/{}/releases/tag/v{}",
            releases::REPOSITORY,
            env!("CARGO_PKG_VERSION")
        );
        if let Err(err) = files::open_web_link(&page) {
            self.notify_long(notice::LINK_FAILED, &format!("{page} ({err:#})"));
        }
    }

    // ---- a portable copy's .vault files ----

    /// Settings → Appearance (a portable copy): `.vault` files open in this copy on this
    /// computer, or no more (only while they name this copy).
    pub(super) fn vault_files_changed(&self, on: bool) {
        let app = self.app();
        if self.state.borrow().runner == Runner::Inline {
            self.state.borrow_mut().vault_files_here = on;
            app.set_vault_files_here(on);
            return;
        }
        let Ok(exe) = std::env::current_exe() else {
            app.set_vault_files_here(false);
            return;
        };
        let type_name = app.global::<Messages>().get_vault_file_type();
        let done = if on {
            file_types::register_vault_files(&exe, &type_name).map(|_| ())
        } else {
            file_types::unregister_vault_files(&exe).map(|_| ())
        };
        if let Err(err) = done {
            self.set_error(error::OTHER, &err.to_string());
        }
        app.set_vault_files_here(file_types::registered_to(&exe));
    }

    // ---- the update service (an installed copy) ----

    /// Asks the service `command` off the UI thread; `asked`: the person asked (Check for
    /// updates, Install now), so a failure is told.
    pub(super) fn ask_service(&self, command: Command, asked: bool) {
        let app = self.app();
        if asked && command == Command::Check {
            app.set_update_state(1);
        }
        if self.state.borrow().runner == Runner::Inline {
            // No service in tests: they call service_answered with the status they want.
            self.state.borrow_mut().service_asked.push(command);
            return;
        }
        std::thread::spawn(move || {
            let result = update_service::ask(command).map_err(|err| format!("{err:#}"));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
                    controller.service_answered(result, asked);
                }
            });
        });
    }

    /// The service's status, shown as the app shows its own update's steps (the title bar's
    /// button, Settings → About).
    pub(crate) fn service_answered(&self, result: Result<Status, String>, asked: bool) {
        let app = self.app();
        let status = match result {
            Ok(status) => status,
            Err(detail) => {
                if asked || app.get_update_state() == 1 {
                    app.set_update_detail(detail.as_str().into());
                    app.set_update_state(4);
                }
                return;
            }
        };
        // The computer's choices, as the switches show them (and as saved, so saving the
        // settings sends nothing that didn't change).
        app.set_update_checks(status.auto_check);
        app.set_update_install(status.auto_install);
        {
            let mut state = self.state.borrow_mut();
            state.settings.update_checks = status.auto_check;
            state.settings.update_install = status.auto_install;
        }
        if let Some(newest) = &status.newest {
            app.set_update_version(newest.as_str().into());
            self.state.borrow_mut().release_page = Some(format!(
                "https://github.com/{}/releases/tag/v{newest}",
                releases::REPOSITORY
            ));
        }
        let kb = |n: u64| i32::try_from(n).unwrap_or(i32::MAX);
        let was_ready = app.get_install_step() == install::INSTALLED;
        match status.phase {
            Phase::Checking => app.set_update_state(1),
            Phase::Idle => {
                if status.newest.is_none() {
                    if asked || app.get_update_state() == 1 {
                        app.set_update_state(2);
                    }
                    app.set_install_step(install::NONE);
                }
            }
            Phase::Downloading => {
                app.set_update_state(3);
                app.set_install_step(install::DOWNLOAD);
                app.set_install_done_kb(kb(status.done_kb));
                app.set_install_total_kb(kb(status.total_kb));
            }
            Phase::Ready => {
                app.set_update_state(3);
                if let Some(newest) = &status.newest {
                    app.set_install_version(newest.as_str().into());
                }
                app.set_install_step(install::INSTALLED);
                // Asked once as it becomes ready (looked for at the start, every hour, or on
                // the person's click): restart now to take it, or later.
                if !was_ready && !app.get_restart_asking() {
                    app.set_update_panel(false);
                    app.set_restart_asking(true);
                }
            }
            Phase::Installing => app.set_install_step(install::PUT),
            Phase::Failed => {
                if status.newest.is_none() {
                    // The look itself failed: told only when asked.
                    if asked || app.get_update_state() == 1 {
                        app.set_update_detail(SharedString::from(failure_words(status.failure)));
                        app.set_update_state(4);
                    }
                } else {
                    let (code, at) = match status.failure {
                        Failure::Network => (install::NETWORK, install::DOWNLOAD),
                        Failure::Refused => (install::REFUSED, install::CHECK),
                        _ => (install::SWAP, install::PUT),
                    };
                    app.set_update_state(3);
                    app.set_install_failure(code);
                    app.set_install_failed_at(at);
                    app.set_install_detail(failure_words(status.failure).into());
                    app.set_install_step(install::FAILED);
                }
            }
        }
        let busy = matches!(
            status.phase,
            Phase::Checking | Phase::Downloading | Phase::Installing
        );
        self.state.borrow_mut().service = Some(status);
        if busy && self.state.borrow().runner == Runner::Thread {
            let weak = self.weak();
            self.timers
                .service_poll
                .start(TimerMode::SingleShot, POLL, move || {
                    if let Some(controller) = weak.upgrade() {
                        controller.ask_service(Command::Status, asked);
                    }
                });
        }
    }

    /// Settings → About's switches changed in an installed copy: the computer's choices, sent
    /// to the service.
    pub(super) fn service_choices_changed(&self, checks_were: bool, install_was: bool) {
        let (checks, install) = {
            let state = self.state.borrow();
            (state.settings.update_checks, state.settings.update_install)
        };
        if checks != checks_were {
            self.ask_service(Command::AutoCheck(checks), false);
        }
        if install != install_was {
            self.ask_service(Command::AutoInstall(install), false);
        }
    }

    /// Close and install (an installed copy, the update ready): the service is told to
    /// install it once no copy of Vault runs, the vault locks as Lock now does, Windows'
    /// notification says to open Vault again in a moment, and the app quits.
    pub(super) fn close_and_install(&self) {
        let app = self.app();
        app.set_restart_asking(false);
        if app.get_install_step() != install::INSTALLED {
            return;
        }
        if self.state.borrow().vault_open || self.state.borrow().session.is_some() {
            self.lock();
        }
        if self.state.borrow().runner == Runner::Inline {
            self.state.borrow_mut().service_asked.push(Command::Install);
            self.state.borrow_mut().restarted = true;
            return;
        }
        let version = app.get_install_version().to_string();
        std::thread::spawn(move || {
            let result = update_service::ask(Command::Install).map_err(|err| format!("{err:#}"));
            let _ = slint::invoke_from_event_loop(move || {
                let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) else {
                    return;
                };
                match result {
                    Ok(_) => {
                        use raw_window_handle::HasWindowHandle;
                        let app = controller.app();
                        let notes = app.global::<WhatsNew>();
                        let title = notes.invoke_installing_title(version.as_str().into());
                        let text = notes.invoke_installing_text();
                        if let Ok(handle) = app.window().window_handle().window_handle() {
                            vault_platform::os_notice::show_news(handle.as_raw(), &title, &text);
                        }
                        let _ = slint::quit_event_loop();
                    }
                    Err(detail) => controller.notify_long(notice::SERVICE_REFUSED, &detail),
                }
            });
        });
    }
}

/// What a failure is called where the app shows the service's detail (English, as the other
/// details from Rust are).
fn failure_words(failure: Failure) -> &'static str {
    match failure {
        Failure::None => "",
        Failure::Network => "the update service couldn't reach GitHub",
        Failure::Refused => "what came isn't what the release's signed manifest lists",
        Failure::Folder => "the update service's download folder isn't safe to use",
        Failure::Installer => "the installer didn't run to its end",
    }
}

/// Where the card starts in `versions` (newest first: `version`'s notes, -1 when it has none)
/// and how many it shows: that one and those after it newer than `from` (at least one).
pub(crate) fn whats_new_pages(
    versions: &[String],
    version: &str,
    from: Option<&str>,
) -> (i32, i32) {
    let Some(first) = versions.iter().position(|v| v == version) else {
        return (-1, 1);
    };
    let count = match from {
        Some(from) => versions[first..]
            .iter()
            .take_while(|v| vault_sync_wire::is_newer(v, from))
            .count()
            .max(1),
        None => 1,
    };
    (
        i32::try_from(first).unwrap_or(-1),
        i32::try_from(count).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_card_shows_the_versions_since_the_one_before() {
        let versions: Vec<String> = ["0.6.0", "0.5.1", "0.5.0", "0.4.7"]
            .iter()
            .map(|v| (*v).to_owned())
            .collect();
        assert_eq!(whats_new_pages(&versions, "0.6.0", Some("0.5.0")), (0, 2));
        assert_eq!(whats_new_pages(&versions, "0.6.0", Some("0.5.1")), (0, 1));
        assert_eq!(whats_new_pages(&versions, "0.5.1", Some("0.4.0")), (1, 3));
        assert_eq!(whats_new_pages(&versions, "0.5.1", None), (1, 1));
        // A version without notes here: the release page instead.
        assert_eq!(whats_new_pages(&versions, "9.9.9", Some("0.5.0")), (-1, 1));
    }
}
