//! What the update service decides, apart from Windows: behind [`Machine`], so the tests run
//! every decision with releases signed by keys made for them, and never touch the network,
//! the registry or a real installer.
//!
//! Fail closed at every step: a release counts only with its manifest signed by one of the
//! trusted keys and naming its version; only a release newer than the running service (the
//! app's version: they are installed together) is taken, never an older or the same one; only
//! that release's installer, as the manifest lists it; downloaded at most its listed size and
//! checked by SHA-256, then checked again through a handle that keeps it unwritable while it is
//! started. Anything else leaves the computer as it was and is told as a [`Failure`].

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use vault_platform::{
    self_update::{self, Step, UpdateError},
    update_service::{AUTO_CHECK_VALUE, AUTO_INSTALL_VALUE, Command, Failure, Phase, Status},
};
use vault_sync_wire::releases::{self, Package, Release};

/// How often the service looks by itself.
pub const LOOK_EVERY: Duration = Duration::from_secs(60 * 60);
/// The first look after the service starts (the network may not be up at boot).
pub const FIRST_LOOK: Duration = Duration::from_secs(2 * 60);

/// A release as GitHub described it, with its manifest and signature as downloaded: nothing
/// in it is trusted before [`decide`].
#[derive(Debug, Clone)]
pub struct Fetched {
    pub release: Release,
    pub manifest: Vec<u8>,
    pub signature: Vec<u8>,
}

/// What the service needs from the computer.
pub trait Machine {
    /// A handle on the downloaded installer that keeps it unwritable while held.
    type Held: Read;

    /// The newest release, its manifest and signature (not checked).
    fn latest(&mut self) -> Result<Fetched, String>;
    /// The download folder, made ready (or refused: a link, someone else's).
    fn prepare_folder(&mut self) -> Result<PathBuf, String>;
    /// Downloads `package` into the new file `to`, checked (size, SHA-256).
    fn download(
        &mut self,
        package: &Package,
        to: &Path,
        progress: &mut dyn FnMut(Step),
    ) -> Result<(), UpdateError>;
    /// Opens the installer for [`Machine::Held`].
    fn hold(&mut self, path: &Path) -> std::io::Result<Self::Held>;
    /// Starts the installer at `path`, silently (its arguments are fixed, never the app's).
    fn run_installer(&mut self, path: &Path) -> Result<(), String>;
    /// Whether the installer started last still runs.
    fn installer_running(&mut self) -> bool;
    /// Whether a copy of Vault runs (the app, the `vault` command, a browser's host).
    fn copies_running(&mut self) -> bool;
    /// A machine-wide choice, as the service starts.
    fn choice(&mut self, value: &str) -> bool;
    /// Removes installers left in the folder (all but `keep`).
    fn clean(&mut self, folder: &Path, keep: Option<&Path>);
    /// Leaves the note that Vault is to be opened again once the install is done (the person
    /// closed it to take the update).
    fn mark_reopen(&mut self);
    /// Discards the note when the installer couldn't start.
    fn clear_reopen(&mut self);
    /// Opens Vault again for the person, when the note was left (taken away either way).
    fn reopen(&mut self);
}

/// Why a release isn't taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub Failure, pub String);

/// What a fetched release means for a service at version `running`: nothing to do (`None`:
/// not newer), or the installer to take; refused when its signature, version or installer
/// isn't right.
pub fn decide(
    fetched: &Fetched,
    keys: &[&str],
    running: &str,
) -> Result<Option<(String, Package)>, Refusal> {
    let refused = |why: String| Refusal(Failure::Refused, why);
    let verified = fetched
        .release
        .clone()
        .verify(&fetched.manifest, &fetched.signature, keys)
        .map_err(|err| refused(err.to_string()))?;
    if !verified.is_newer_than(running) {
        return Ok(None);
    }
    let package = verified
        .installer()
        .map_err(|err| refused(err.to_string()))?;
    Ok(Some((verified.version().to_owned(), package)))
}

/// What the service shares between its pipe and its work: the status, and what was asked.
#[derive(Debug, Default)]
pub struct Shared {
    pub status: Status,
    pub check_asked: bool,
}

/// The shared state, locked (a panic elsewhere doesn't stop the service answering).
pub fn lock(shared: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One command from the pipe (`None`: not a command): only flags and the two machine-wide
/// choices change (written by `write_choice`, apart from the machine, which a download may
/// hold for minutes); the work is done by [`Engine::tick`]. Answers the status.
pub fn answer(
    shared: &Mutex<Shared>,
    write_choice: &mut dyn FnMut(&str, bool) -> Result<(), String>,
    command: Option<Command>,
) -> Status {
    match command {
        Some(Command::Check) => lock(shared).check_asked = true,
        Some(Command::Install) => {
            let mut shared = lock(shared);
            shared.status.install_asked = true;
            // Nothing held yet: a look first, and the install once it is ready.
            if shared.status.phase != Phase::Ready {
                shared.check_asked = true;
            }
        }
        Some(Command::AutoCheck(on)) => {
            if write_choice(AUTO_CHECK_VALUE, on).is_ok() {
                lock(shared).status.auto_check = on;
            }
        }
        Some(Command::AutoInstall(on)) => {
            if write_choice(AUTO_INSTALL_VALUE, on).is_ok() {
                lock(shared).status.auto_install = on;
            }
        }
        Some(Command::Status) | None => {}
    }
    lock(shared).status.clone()
}

/// The installer downloaded and checked, waiting to run.
#[derive(Debug, Clone)]
struct Ready {
    version: String,
    path: PathBuf,
    package: Package,
}

/// The service's work.
#[derive(Debug)]
pub struct Engine<M: Machine> {
    machine: Arc<Mutex<M>>,
    shared: Arc<Mutex<Shared>>,
    keys: Vec<String>,
    running: String,
    ready: Option<Ready>,
    /// Seconds since the service started at which it looks next by itself.
    next_look: u64,
    /// A version whose installer failed: not tried again by itself until the service starts
    /// again (Install now still tries).
    failed: Option<String>,
}

impl<M: Machine> Engine<M> {
    /// A service at version `running` trusting `keys` (`releases::RELEASE_KEYS`; the tests'
    /// own keys in tests).
    pub fn new(
        machine: Arc<Mutex<M>>,
        shared: Arc<Mutex<Shared>>,
        keys: &[&str],
        running: &str,
    ) -> Self {
        {
            let mut m = machine.lock().unwrap_or_else(PoisonError::into_inner);
            let auto_check = m.choice(AUTO_CHECK_VALUE);
            let auto_install = m.choice(AUTO_INSTALL_VALUE);
            let mut shared = lock(&shared);
            shared.status.running = running.to_owned();
            shared.status.auto_check = auto_check;
            shared.status.auto_install = auto_install;
        }
        Self {
            machine,
            shared,
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            running: running.to_owned(),
            ready: None,
            next_look: FIRST_LOOK.as_secs(),
            failed: None,
        }
    }

    fn machine(&self) -> std::sync::MutexGuard<'_, M> {
        self.machine.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, change: impl FnOnce(&mut Status)) {
        change(&mut lock(&self.shared).status);
    }

    fn fail(&mut self, failure: Failure) {
        self.set(|status| {
            status.phase = Phase::Failed;
            status.failure = failure;
            status.done_kb = 0;
            status.total_kb = 0;
        });
    }

    /// One turn of the service's loop, `now` seconds after it started: a look when one is due
    /// or asked, then the install when one is ready, wanted, and no copy of Vault runs.
    pub fn tick(&mut self, now: u64) {
        let (asked, auto_check) = {
            let mut shared = lock(&self.shared);
            (
                std::mem::take(&mut shared.check_asked),
                shared.status.auto_check,
            )
        };
        if asked || (auto_check && now >= self.next_look) {
            self.next_look = now + LOOK_EVERY.as_secs();
            self.look();
        }
        let phase = lock(&self.shared).status.phase;
        if phase == Phase::Installing && !self.machine().installer_running() {
            // Still here once it ended: it didn't install (an installer that did stops and
            // replaces this service). Not tried again by itself.
            self.failed = self.ready.take().map(|ready| ready.version);
            self.set(|status| status.install_asked = false);
            self.fail(Failure::Installer);
            // The person closed Vault for it: open the version still here again.
            self.machine().reopen();
        }
        self.maybe_install();
    }

    /// Looks for a newer release and downloads its installer.
    pub fn look(&mut self) {
        self.set(|status| {
            status.phase = Phase::Checking;
            status.failure = Failure::None;
        });
        let fetched = self.machine().latest();
        let fetched = match fetched {
            Ok(fetched) => fetched,
            Err(_) => return self.fail(Failure::Network),
        };
        let keys: Vec<&str> = self.keys.iter().map(String::as_str).collect();
        let (version, package) = match decide(&fetched, &keys, &self.running) {
            Ok(Some(taken)) => taken,
            Ok(None) => {
                self.ready = None;
                let prepared = self.machine().prepare_folder();
                if let Ok(folder) = prepared {
                    self.machine().clean(&folder, None);
                }
                return self.set(|status| {
                    status.phase = Phase::Idle;
                    status.newest = None;
                    status.install_asked = false;
                });
            }
            Err(Refusal(failure, _)) => return self.fail(failure),
        };
        self.set(|status| status.newest = Some(version.clone()));
        if let Some(ready) = &self.ready
            && ready.version == version
            && ready.package == package
        {
            return self.set(|status| status.phase = Phase::Ready);
        }
        self.ready = None;
        let prepared = self.machine().prepare_folder();
        let folder = match prepared {
            Ok(folder) => folder,
            Err(_) => return self.fail(Failure::Folder),
        };
        let path = folder.join(releases::installer_name(&version));
        self.machine().clean(&folder, None);
        self.set(|status| status.phase = Phase::Downloading);
        let shared = self.shared.clone();
        let mut progress = |step: Step| {
            if let Step::Download { done, total } = step {
                let mut shared = lock(&shared);
                shared.status.done_kb = done / 1024;
                shared.status.total_kb = total / 1024;
            }
        };
        let downloaded = self.machine().download(&package, &path, &mut progress);
        if let Err(err) = downloaded {
            let _ = std::fs::remove_file(&path);
            return self.fail(match err {
                UpdateError::Network(_) => Failure::Network,
                UpdateError::NotWritable(_) | UpdateError::Install(_) => Failure::Folder,
                UpdateError::Refused(_) | UpdateError::NotNewer => Failure::Refused,
            });
        }
        self.ready = Some(Ready {
            version,
            path,
            package,
        });
        self.set(|status| {
            status.phase = Phase::Ready;
            status.done_kb = 0;
            status.total_kb = 0;
        });
    }

    /// Runs the installer held, when it is wanted (by itself, or asked) and no copy of Vault
    /// runs.
    fn maybe_install(&mut self) {
        let Some(ready) = self.ready.clone() else {
            return;
        };
        let (phase, auto, asked) = {
            let shared = lock(&self.shared);
            (
                shared.status.phase,
                shared.status.auto_install,
                shared.status.install_asked,
            )
        };
        let wanted = asked || (auto && self.failed.as_deref() != Some(ready.version.as_str()));
        if phase != Phase::Ready || !wanted || self.machine().copies_running() {
            return;
        }
        // Checked again through a handle that keeps it unwritable until it has started.
        let held = self.machine().hold(&ready.path);
        let Ok(mut held) = held else {
            self.ready = None;
            return self.fail(Failure::Installer);
        };
        if self_update::check_reader(&mut held, &ready.package).is_err() {
            drop(held);
            self.ready = None;
            let _ = std::fs::remove_file(&ready.path);
            return self.fail(Failure::Refused);
        }
        // Closed by the person to take it (Close and install): opened again afterwards, by the
        // service the installer starts.
        if asked {
            self.machine().mark_reopen();
        }
        let started = self.machine().run_installer(&ready.path);
        drop(held);
        match started {
            Ok(()) => self.set(|status| status.phase = Phase::Installing),
            Err(_) => {
                if asked {
                    self.machine().clear_reopen();
                }
                self.failed = Some(ready.version.clone());
                self.set(|status| status.install_asked = false);
                self.fail(Failure::Installer);
            }
        }
    }
}

#[cfg(test)]
mod tests;
