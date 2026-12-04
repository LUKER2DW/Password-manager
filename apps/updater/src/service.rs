//! The service on Windows: the service control manager's side (start, stop), the pipe's
//! thread, and the computer behind [`Machine`]. The Windows calls that need `unsafe` are all
//! in `vault_platform::update_service`.
//!
//! Nothing is written outside `%ProgramData%\Vault\updates`, and only once that folder was
//! checked and given its access list: no log file of the service's own (one that followed a
//! link someone put in its place would let SYSTEM write anywhere). The installer's own log
//! (`/LOG`) goes into that folder.

use std::{
    ffi::OsString,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, ExitCode, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use vault_platform::{
    self_update::{self, Step, UpdateError},
    update_service::{self, SERVICE_NAME, ServicePipe},
};
use vault_sync_wire::releases::{self, Package};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

use crate::engine::{self, Engine, Fetched, Machine, Shared};

/// `FILE_SHARE_READ`: while the service writes the installer, others may only read it.
const SHARE_READ: u32 = 0x1;
/// `FILE_FLAG_OPEN_REPARSE_POINT`: a link is opened as itself, never followed.
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// How long the loop sleeps between turns.
const TURN: Duration = Duration::from_secs(20);
/// The app, in the folder the service is installed in, opened again after an install the
/// person asked for.
const APP_PROGRAM: &str = "vault-desktop.exe";

define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the service control manager (`vault-updater service`).
pub fn run() -> ExitCode {
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("vault-updater runs as a Windows service only ({err})");
            ExitCode::from(1)
        }
    }
}

fn service_main(_arguments: Vec<OsString>) {
    let _ = run_service();
}

fn run_service() -> windows_service::Result<()> {
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = service_control_handler::register(SERVICE_NAME, handler)?;
    let status = |state, accepted| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
    ))?;
    work(&stop_rx);
    handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
    Ok(())
}

/// The loop: a turn of the engine every [`TURN`], the pipe answered on a thread of its own,
/// until the service is stopped (the installer stops it before it replaces its program).
fn work(stop: &mpsc::Receiver<()>) {
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_owned))
        .unwrap_or_default();
    let machine = Arc::new(Mutex::new(System::new(install_dir)));
    let shared = Arc::new(Mutex::new(Shared::default()));
    let mut engine = Engine::new(
        machine.clone(),
        shared.clone(),
        &releases::RELEASE_KEYS,
        env!("CARGO_PKG_VERSION"),
    );
    // Started by the installer the person asked for: Vault opened again for them.
    machine
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .reopen();
    // Installers an earlier version left (it was replaced by this one, or it failed).
    if let Ok(folder) = update_service::prepare_folder() {
        machine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clean(&folder, None);
    }
    let stopping = Arc::new(AtomicBool::new(false));
    let pipe = {
        let shared = shared.clone();
        let stopping = stopping.clone();
        std::thread::spawn(move || serve(&shared, &stopping))
    };
    let started = Instant::now();
    loop {
        engine.tick(started.elapsed().as_secs());
        match stop.recv_timeout(TURN) {
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    stopping.store(true, Ordering::Relaxed);
    update_service::wake();
    let _ = pipe.join();
}

/// The pipe's thread: one caller at a time. A name already taken (an earlier copy ending, or
/// something that shouldn't hold it) is tried again every half minute.
fn serve(shared: &Mutex<Shared>, stopping: &AtomicBool) {
    let mut write = |value: &str, on: bool| {
        update_service::write_choice(value, on).map_err(|err| err.to_string())
    };
    while !stopping.load(Ordering::Relaxed) {
        let Ok(mut pipe) = ServicePipe::bind() else {
            for _ in 0..30 {
                if stopping.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            continue;
        };
        while !stopping.load(Ordering::Relaxed) {
            let served = pipe.serve_one(|command| engine::answer(shared, &mut write, command));
            if served.is_err() {
                break;
            }
        }
    }
}

/// The computer, as the engine sees it.
#[derive(Debug)]
struct System {
    install_dir: PathBuf,
    installer: Option<Child>,
}

impl System {
    fn new(install_dir: PathBuf) -> Self {
        Self {
            install_dir,
            installer: None,
        }
    }
}

impl Machine for System {
    type Held = std::fs::File;

    fn latest(&mut self) -> Result<Fetched, String> {
        let release = vault_platform::updates::latest_unchecked()?;
        let (manifest, signature) = vault_platform::updates::manifest_files(&release)?;
        Ok(Fetched {
            release,
            manifest,
            signature,
        })
    }

    fn prepare_folder(&mut self) -> Result<PathBuf, String> {
        update_service::prepare_folder().map_err(|err| format!("{err:#}"))
    }

    fn download(
        &mut self,
        package: &Package,
        to: &Path,
        progress: &mut dyn FnMut(Step),
    ) -> Result<(), UpdateError> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(SHARE_READ)
            .custom_flags(OPEN_REPARSE_POINT)
            .open(to)
            .map_err(|err| UpdateError::Install(err.to_string()))?;
        self_update::download_checked(package, file, to, progress)
    }

    fn hold(&mut self, path: &Path) -> std::io::Result<Self::Held> {
        update_service::open_unwritable(path)
    }

    fn run_installer(&mut self, path: &Path) -> Result<(), String> {
        let folder = path.parent().ok_or("no folder")?;
        let mut log = OsString::from("/LOG=");
        log.push(folder.join(format!("install-{}.log", vault_sync_wire::new_nonce())));
        // Fixed arguments: silent, no reboot, the programs closed if one started meanwhile.
        let child = std::process::Command::new(path)
            .args([
                "/VERYSILENT",
                "/SUPPRESSMSGBOXES",
                "/NORESTART",
                "/SP-",
                "/FORCECLOSEAPPLICATIONS",
            ])
            .arg(log)
            .current_dir(folder)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| err.to_string())?;
        self.installer = Some(child);
        Ok(())
    }

    fn installer_running(&mut self) -> bool {
        match self.installer.as_mut().map(Child::try_wait) {
            Some(Ok(None)) => true,
            Some(Ok(Some(_)) | Err(_)) => {
                self.installer = None;
                false
            }
            None => false,
        }
    }

    fn copies_running(&mut self) -> bool {
        update_service::copies_running(&self.install_dir)
    }

    fn choice(&mut self, value: &str) -> bool {
        update_service::read_choice(value)
    }

    fn mark_reopen(&mut self) {
        let _ = update_service::mark_reopen();
    }

    fn clear_reopen(&mut self) {
        update_service::take_reopen();
    }

    fn reopen(&mut self) {
        if update_service::take_reopen() {
            let _ = update_service::open_for_console_user(&self.install_dir.join(APP_PROGRAM));
        }
    }

    fn clean(&mut self, folder: &Path, keep: Option<&Path>) {
        let Ok(entries) = std::fs::read_dir(folder) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            let ours = name.starts_with("vault-setup-") && name.ends_with(".exe");
            if ours
                && Some(entry.path().as_path()) != keep
                && entry.file_type().is_ok_and(|kind| kind.is_file())
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}
