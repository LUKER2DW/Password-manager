//! The update service of an installed copy (`apps/updater`, `vault-updater.exe`, a Windows
//! service running as LocalSystem), and what the app says to it.
//!
//! The service is the one part of Vault with an administrator's power, so what reaches it is
//! kept to a few fixed words ([`Command`]): the app may ask how it stands, ask it to look now,
//! to install the update it holds, and to turn its looking or installing by itself on or off
//! for the whole computer. It never takes a path, a link, a file or an argument from the app:
//! what it downloads comes from the project's newest release, taken only with its manifest
//! signed by `releases::RELEASE_KEYS`, and only that release's installer, at the size and
//! SHA-256 the manifest lists (THREAT_MODEL.md §2.2, docs/ARCHITECTURE.md).
//!
//! - The pipe (`\\.\pipe\vault-updater`) is made by the service with an access list of its own:
//!   SYSTEM and Administrators, and interactive users allowed to read and write but not to make
//!   another instance of it, owned by SYSTEM. The app checks that owner before it says anything
//!   ([`ask`]), so a program that took the name first (while the service was stopped) is never
//!   talked to as the service. One message each way, 32 bytes at most in, 1 KiB at most out.
//! - The machine-wide choices live under `HKEY_LOCAL_MACHINE\Software\Vault\Updates`, which
//!   only SYSTEM and administrators write: the service writes them on an interactive user's
//!   request; the installer writes the defaults.
//! - The installer is downloaded into `%ProgramData%\Vault\updates`, a folder the service gives
//!   an access list of its own (SYSTEM and Administrators only, nothing inherited), after
//!   checking that neither it nor `%ProgramData%\Vault` is a link and that both belong to SYSTEM
//!   or Administrators ([`prepare_folder`]). The file is checked again through a handle that
//!   lets nobody write it until the installer has started ([`open_unwritable`]).

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

use anyhow::Result;

/// The service's name for Windows (`sc.exe`, the installer).
pub const SERVICE_NAME: &str = "VaultUpdater";
/// The service's pipe.
pub const PIPE_NAME: &str = r"\\.\pipe\vault-updater";
/// The machine-wide update choices (`HKEY_LOCAL_MACHINE`).
pub const SETTINGS_KEY: &str = r"Software\Vault\Updates";
/// Whether the service looks for updates every hour (1, the default) or only when asked (0).
pub const AUTO_CHECK_VALUE: &str = "CheckAutomatically";
/// Whether it installs an update by itself once no copy of Vault runs (1, the default), or
/// waits for Install now (0).
pub const AUTO_INSTALL_VALUE: &str = "InstallAutomatically";
/// The longest command taken.
pub const MAX_COMMAND: usize = 32;
/// The longest status taken.
pub const MAX_STATUS: usize = 1024;

/// What the app may ask of the service: nothing else is understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// How it stands.
    Status,
    /// Look for a newer release now.
    Check,
    /// Install the update it holds as soon as no copy of Vault runs.
    Install,
    /// Look every hour (on) or only when asked (off), for the whole computer.
    AutoCheck(bool),
    /// Install by itself (on) or wait for Install now (off), for the whole computer.
    AutoInstall(bool),
}

const COMMANDS: [(Command, &str); 7] = [
    (Command::Status, "status"),
    (Command::Check, "check"),
    (Command::Install, "install"),
    (Command::AutoCheck(true), "auto-check on"),
    (Command::AutoCheck(false), "auto-check off"),
    (Command::AutoInstall(true), "auto-install on"),
    (Command::AutoInstall(false), "auto-install off"),
];

/// Why a message wasn't taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    TooLong,
    Unknown,
    Malformed(&'static str),
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong => f.write_str("the message is too long"),
            Self::Unknown => f.write_str("not a command of the update service"),
            Self::Malformed(why) => write!(f, "the service's status is malformed: {why}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl Command {
    /// The command's words, as sent.
    pub fn as_str(self) -> &'static str {
        COMMANDS
            .iter()
            .find(|(command, _)| *command == self)
            .map_or("status", |(_, text)| text)
    }

    /// The command `message` is: exactly one of the fixed words, nothing before or after
    /// (not even a line end), at most [`MAX_COMMAND`] bytes.
    pub fn parse(message: &[u8]) -> Result<Self, ProtocolError> {
        if message.len() > MAX_COMMAND {
            return Err(ProtocolError::TooLong);
        }
        COMMANDS
            .iter()
            .find(|(_, text)| text.as_bytes() == message)
            .map(|(command, _)| *command)
            .ok_or(ProtocolError::Unknown)
    }
}

/// Where the service stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    /// Nothing under way: up to date, or not looked yet.
    #[default]
    Idle,
    /// Asking GitHub.
    Checking,
    /// Downloading the installer.
    Downloading,
    /// The installer is downloaded and checked: it runs once no copy of Vault does (by itself,
    /// or after Install now).
    Ready,
    /// The installer was started.
    Installing,
    /// The last look or install failed ([`Status::failure`] says how).
    Failed,
}

const PHASES: [(Phase, &str); 6] = [
    (Phase::Idle, "idle"),
    (Phase::Checking, "checking"),
    (Phase::Downloading, "downloading"),
    (Phase::Ready, "ready"),
    (Phase::Installing, "installing"),
    (Phase::Failed, "failed"),
];

/// How the last look or install failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Failure {
    #[default]
    None,
    /// The network failed: tried again at the next look.
    Network,
    /// The release or the download isn't what a signed manifest lists (signature, size,
    /// SHA-256, a file missing from it): nothing was used.
    Refused,
    /// The download folder isn't safe (a link, someone else's): nothing was downloaded.
    Folder,
    /// The installer couldn't be started.
    Installer,
}

const FAILURES: [(Failure, &str); 5] = [
    (Failure::None, "none"),
    (Failure::Network, "network"),
    (Failure::Refused, "refused"),
    (Failure::Folder, "folder"),
    (Failure::Installer, "installer"),
];

/// What the service tells the app. Only versions, counts and fixed words: nothing the app
/// could be steered by beyond what it shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    pub phase: Phase,
    /// The version the service is (installed with the app, at the app's version).
    pub running: String,
    /// The newest release seen, when it is newer than the running one.
    pub newest: Option<String>,
    /// While downloading: how far.
    pub done_kb: u64,
    pub total_kb: u64,
    pub auto_check: bool,
    pub auto_install: bool,
    /// Install now was asked and waits for the copies of Vault to close.
    pub install_asked: bool,
    pub failure: Failure,
}

/// A version as the status carries it: `1.2.3`, digits and dots only.
fn is_version(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && text.split('.').count() == 3
        && text.split('.').all(|part| !part.is_empty())
}

impl Status {
    /// The status as sent: one `key=value` per line.
    pub fn encode(&self) -> Vec<u8> {
        fn word<T: PartialEq + Copy>(table: &[(T, &'static str)], value: T) -> &'static str {
            table
                .iter()
                .find(|(v, _)| *v == value)
                .map_or("", |(_, text)| *text)
        }
        let mut out = String::new();
        let _ = writeln!(out, "phase={}", word(&PHASES, self.phase));
        if is_version(&self.running) {
            let _ = writeln!(out, "running={}", self.running);
        }
        if let Some(newest) = self.newest.as_deref().filter(|v| is_version(v)) {
            let _ = writeln!(out, "newest={newest}");
        }
        let _ = writeln!(out, "done-kb={}", self.done_kb);
        let _ = writeln!(out, "total-kb={}", self.total_kb);
        let _ = writeln!(out, "auto-check={}", u8::from(self.auto_check));
        let _ = writeln!(out, "auto-install={}", u8::from(self.auto_install));
        let _ = writeln!(out, "install-asked={}", u8::from(self.install_asked));
        let _ = writeln!(out, "failure={}", word(&FAILURES, self.failure));
        out.into_bytes()
    }

    /// Reads a status the service sent: at most [`MAX_STATUS`] bytes of `key=value` lines,
    /// each known key once with a value of its kind. Unknown keys (a newer service) are
    /// skipped; `phase` must be there.
    pub fn decode(message: &[u8]) -> Result<Self, ProtocolError> {
        if message.len() > MAX_STATUS {
            return Err(ProtocolError::TooLong);
        }
        let text = std::str::from_utf8(message).map_err(|_| ProtocolError::Malformed("text"))?;
        let mut status = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        let flag = |value: &str| match value {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(ProtocolError::Malformed("a flag")),
        };
        let number = |value: &str| {
            value
                .parse::<u64>()
                .ok()
                .filter(|_| value.len() <= 12)
                .ok_or(ProtocolError::Malformed("a number"))
        };
        let version = |value: &str| {
            is_version(value)
                .then(|| value.to_owned())
                .ok_or(ProtocolError::Malformed("a version"))
        };
        for line in text.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or(ProtocolError::Malformed("a line"))?;
            if seen.contains(&key) {
                return Err(ProtocolError::Malformed("a key twice"));
            }
            seen.push(key);
            match key {
                "phase" => {
                    status.phase = PHASES
                        .iter()
                        .find(|(_, word)| *word == value)
                        .map(|(phase, _)| *phase)
                        .ok_or(ProtocolError::Malformed("the phase"))?;
                }
                "running" => status.running = version(value)?,
                "newest" => status.newest = Some(version(value)?),
                "done-kb" => status.done_kb = number(value)?,
                "total-kb" => status.total_kb = number(value)?,
                "auto-check" => status.auto_check = flag(value)?,
                "auto-install" => status.auto_install = flag(value)?,
                "install-asked" => status.install_asked = flag(value)?,
                "failure" => {
                    status.failure = FAILURES
                        .iter()
                        .find(|(_, word)| *word == value)
                        .map(|(failure, _)| *failure)
                        .ok_or(ProtocolError::Malformed("the failure"))?;
                }
                _ => {}
            }
        }
        if !seen.contains(&"phase") {
            return Err(ProtocolError::Malformed("no phase"));
        }
        Ok(status)
    }
}

/// Asks the service `command` and reads its status. Fails when the service isn't running, or
/// when the pipe's owner isn't SYSTEM (another program holds the name). Blocks for a moment
/// at most: call it off the UI thread.
pub fn ask(command: Command) -> Result<Status> {
    let answer = imp::ask(PIPE_NAME, command.as_str().as_bytes())?;
    Ok(Status::decode(&answer)?)
}

/// The service's end of the pipe (used by `apps/updater` only).
#[derive(Debug)]
pub struct ServicePipe {
    server: crate::browser_link::Server,
}

/// The pipe's access list: owned by SYSTEM; SYSTEM and Administrators may do anything,
/// interactive users read and write data only (`FILE_GENERIC_READ | FILE_WRITE_DATA`: not
/// `FILE_CREATE_PIPE_INSTANCE`, so nobody else adds an instance of it). Nothing inherited.
pub const PIPE_SDDL: &str = "O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012008b;;;IU)";

impl ServicePipe {
    /// Makes the pipe; fails when its name is taken (by an earlier copy, or by something that
    /// shouldn't be there: the service then says so in its log and tries again later).
    pub fn bind() -> Result<Self> {
        Ok(Self {
            server: crate::browser_link::Server::bind_with_access(PIPE_NAME, PIPE_SDDL)?,
        })
    }

    /// Waits for one caller and answers it: a message that isn't one of the [`Command`]s
    /// (or is too long) gets the status without anything done (`answer(None)`).
    pub fn serve_one(&mut self, answer: impl FnOnce(Option<Command>) -> Status) -> Result<bool> {
        self.server.serve_one(|message| {
            let command = Command::parse(message).ok();
            answer(command).encode()
        })
    }
}

/// Makes a waiting [`ServicePipe::serve_one`] return, so the service can stop.
pub fn wake() {
    crate::browser_link::wake(PIPE_NAME);
}

/// A machine-wide choice (`AUTO_CHECK_VALUE`, `AUTO_INSTALL_VALUE`): on when it is missing.
pub fn read_choice(value: &str) -> bool {
    imp::read_choice(value).is_none_or(|on| on)
}

/// Writes a machine-wide choice (the service, as SYSTEM; an administrator).
pub fn write_choice(value: &str, on: bool) -> Result<()> {
    imp::write_choice(value, on)
}

/// `%ProgramData%\Vault`, the service's folder: from the system's environment (the service's
/// own, which only an administrator changes), else `C:\ProgramData`.
pub fn service_folder() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("Vault")
}

/// Where the service downloads installers: `<service folder>\updates`.
pub fn download_folder() -> PathBuf {
    service_folder().join("updates")
}

/// Makes the download folder ready, or refuses (fail closed): `%ProgramData%\Vault` and its
/// `updates` must not be links (symbolic links, junctions) and must belong to SYSTEM or
/// Administrators (a user may make folders in `%ProgramData%`, and one made there before the
/// installer would be theirs); both are made when missing, and both get an access list of
/// their own, SYSTEM and Administrators only, nothing inherited.
pub fn prepare_folder() -> Result<PathBuf> {
    let parent = service_folder();
    let folder = download_folder();
    for dir in [&parent, &folder] {
        imp::make_protected(dir)?;
    }
    Ok(folder)
}

/// Opens `path` to read it while nobody (not even an administrator's program) may write,
/// delete or rename it, as long as the handle is open: checked through this handle and run
/// while it is held, the installer is what was checked. Fails when the file is already open
/// for writing, or is a link.
pub fn open_unwritable(path: &Path) -> std::io::Result<std::fs::File> {
    imp::open_unwritable(path)
}

/// Whether a copy of Vault runs from `install_dir` (the app, the `vault` command, a browser's
/// native host), in any session: an update waits until none does. A process whose program
/// can't be read counts as running.
pub fn copies_running(install_dir: &Path) -> bool {
    imp::copies_running(install_dir)
}

/// The note the service leaves before it runs an installer the person asked for (Close and
/// install): the service started after the install opens Vault again for them. In the
/// protected download folder, so nobody but SYSTEM and Administrators can leave one.
const REOPEN_NOTE: &str = "reopen";

/// Leaves the note that Vault is to be opened again after the install.
pub fn mark_reopen() -> Result<()> {
    use std::io::Write as _;

    let folder = prepare_folder()?;
    std::fs::File::create_new(folder.join(REOPEN_NOTE))?.write_all(b"1")?;
    Ok(())
}

/// Takes the note away: whether one was there.
pub fn take_reopen() -> bool {
    let Ok(folder) = prepare_folder() else {
        return false;
    };
    let note = folder.join(REOPEN_NOTE);
    note.symlink_metadata()
        .is_ok_and(|meta| meta.is_file() && !crate::files::is_link(&meta))
        && std::fs::remove_file(&note).is_ok()
}

/// Opens `exe` (the installed app, in Program Files) for the person signed in at this
/// computer's console, as that person (their own token and environment, never SYSTEM's), on
/// their desktop. Used once after an install the person asked for.
pub fn open_for_console_user(exe: &Path) -> Result<()> {
    imp::open_for_console_user(exe)
}

/// Whether the file `path` lies directly in the folder `dir` (compared as Windows compares
/// names).
pub fn is_inside(path: &Path, dir: &Path) -> bool {
    path.parent()
        .is_some_and(|parent| crate::install_mode::same_folder(parent, dir))
}

#[cfg(windows)]
mod imp {
    use std::{
        fs::File,
        os::windows::{
            fs::OpenOptionsExt,
            io::{AsRawHandle, FromRawHandle},
        },
        path::Path,
        time::{Duration, Instant},
    };

    use anyhow::{Context, Result, anyhow, bail};
    use windows_sys::Win32::{
        Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SetSecurityInfo,
            },
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid,
            OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
            WinBuiltinAdministratorsSid, WinLocalSystemSid,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        },
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            Registry::HKEY_LOCAL_MACHINE,
        },
    };

    use super::SETTINGS_KEY;

    /// The server may identify the client but not act as it.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    const ERROR_PIPE_BUSY: i32 = 231;
    /// `FILE_GENERIC_READ | FILE_WRITE_DATA`: what the pipe's access list grants users.
    const CLIENT_ACCESS: u32 = 0x0012_008b;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The owner of the object `handle` is, checked as SYSTEM or (for a folder) also
    /// Administrators.
    fn owner_is(handle: HANDLE, kind: i32, admins_too: bool) -> bool {
        let mut owner: PSID = std::ptr::null_mut();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `handle` is open for the call (READ_CONTROL); the outputs are valid; the
        // descriptor the call allocates holds `owner` and is freed exactly once below.
        #[allow(unsafe_code)]
        let status = unsafe {
            GetSecurityInfo(
                handle,
                kind,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 || owner.is_null() {
            return false;
        }
        // SAFETY: `owner` points into `descriptor`, which is alive until LocalFree below.
        #[allow(unsafe_code)]
        let ok = unsafe {
            let ok = IsWellKnownSid(owner, WinLocalSystemSid) != 0
                || (admins_too && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0);
            LocalFree(descriptor);
            ok
        };
        ok
    }

    pub(super) fn ask(name: &str, message: &[u8]) -> Result<Vec<u8>> {
        let started = Instant::now();
        let pipe = loop {
            let opened = std::fs::OpenOptions::new()
                .access_mode(CLIENT_ACCESS)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(name);
            match opened {
                Ok(pipe) => break pipe,
                Err(err)
                    if err.raw_os_error() == Some(ERROR_PIPE_BUSY)
                        && started.elapsed() < Duration::from_secs(3) =>
                {
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(err) => return Err(err).context("the update service isn't running"),
            }
        };
        // Owned by SYSTEM, or it isn't the service's: nothing is said to it.
        if !owner_is(pipe.as_raw_handle().cast(), SE_KERNEL_OBJECT, false) {
            bail!("the update service's pipe belongs to another program");
        }
        crate::browser_link::write_frame(&pipe, message)?;
        let answer = crate::browser_link::read_frame(&pipe)?
            .ok_or_else(|| anyhow!("the service hung up"))?;
        if answer.len() > super::MAX_STATUS {
            bail!("the update service's answer is too long");
        }
        Ok(answer)
    }

    pub(super) fn read_choice(value: &str) -> Option<bool> {
        crate::registry::read_number(HKEY_LOCAL_MACHINE, SETTINGS_KEY, value).map(|n| n != 0)
    }

    pub(super) fn write_choice(value: &str, on: bool) -> Result<()> {
        crate::registry::write_machine_number(SETTINGS_KEY, value, u32::from(on))
    }

    /// SYSTEM and Administrators only, nothing inherited (for files made inside too).
    const FOLDER_SDDL: &str = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    pub(super) fn make_protected(dir: &Path) -> Result<()> {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if crate::files::is_link(&meta) || !meta.is_dir() {
                    bail!("{} is a link or not a folder", dir.display());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(dir).with_context(|| format!("creating {}", dir.display()))?;
            }
            Err(err) => return Err(err).with_context(|| format!("reading {}", dir.display())),
        }
        // Opened without following a link, then checked: a folder, not a reparse point, and
        // SYSTEM's or Administrators'.
        let handle = std::fs::OpenOptions::new()
            .access_mode(0x0006_0000) // READ_CONTROL | WRITE_DAC
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
            .with_context(|| format!("opening {}", dir.display()))?;
        let meta = handle.metadata()?;
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_dir() {
                bail!("{} is a link or not a folder", dir.display());
            }
        }
        if !owner_is(handle.as_raw_handle().cast(), SE_FILE_OBJECT, true) {
            bail!(
                "{} belongs to someone other than SYSTEM or Administrators",
                dir.display()
            );
        }
        set_folder_access(&handle, dir)
    }

    fn set_folder_access(handle: &File, dir: &Path) -> Result<()> {
        let sddl = wide(FOLDER_SDDL);
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; `descriptor` receives a LocalAlloc block freed
        // below.
        #[allow(unsafe_code)]
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if converted == 0 {
            bail!("cannot build the folder's access list");
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = std::ptr::null_mut();
        // SAFETY: `descriptor` is the block made above, alive until LocalFree; `dacl` points
        // into it; `handle` is open with WRITE_DAC and identifies the directory checked above.
        #[allow(unsafe_code)]
        let status = unsafe {
            let got =
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
            let status = if got == 0 || present == 0 {
                1
            } else {
                SetSecurityInfo(
                    handle.as_raw_handle().cast(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null(),
                )
            };
            LocalFree(descriptor);
            status
        };
        if status != 0 {
            bail!(
                "setting the access list of {} failed (Windows error {status})",
                dir.display()
            );
        }
        Ok(())
    }

    pub(super) fn open_unwritable(path: &Path) -> std::io::Result<File> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        use std::os::windows::fs::MetadataExt;
        let meta = file.metadata()?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
            return Err(std::io::Error::other("the installer is a link"));
        }
        Ok(file)
    }

    /// The programs that are Vault's.
    const PROGRAMS: [&str; 2] = ["vault-desktop.exe", "vault.exe"];

    pub(super) fn open_for_console_user(exe: &Path) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::{
                Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
                RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken},
                Threading::{
                    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, PROCESS_INFORMATION,
                    STARTUPINFOW,
                },
            },
        };
        // SAFETY: a plain call.
        #[allow(unsafe_code)]
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        if session == u32::MAX {
            bail!("nobody is signed in at the console");
        }
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `token` receives a handle, closed below exactly once.
        #[allow(unsafe_code)]
        if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
            return Err(std::io::Error::last_os_error()).context("the console user's token");
        }
        let mut environment: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `environment` receives a block freed below; `token` is the user's.
        #[allow(unsafe_code)]
        let has_environment = unsafe { CreateEnvironmentBlock(&mut environment, token, 0) } != 0;
        let wide = |text: &std::ffi::OsStr| -> Vec<u16> { text.encode_wide().chain([0]).collect() };
        let application = wide(exe.as_os_str());
        let mut command_line: Vec<u16> = {
            let mut quoted = std::ffi::OsString::from("\"");
            quoted.push(exe.as_os_str());
            quoted.push("\"");
            wide(&quoted)
        };
        let mut desktop = wide(std::ffi::OsStr::new("winsta0\\default"));
        let directory = exe.parent().map(|dir| wide(dir.as_os_str()));
        // SAFETY: zeroed plain structures, sized as Windows wants.
        #[allow(unsafe_code)]
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(0);
        startup.lpDesktop = desktop.as_mut_ptr();
        // SAFETY: as above.
        #[allow(unsafe_code)]
        let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: every buffer is alive and terminated for the call; the token and the
        // environment are the user's, released below; the handles returned are closed.
        #[allow(unsafe_code)]
        let started = unsafe {
            CreateProcessAsUserW(
                token,
                application.as_ptr(),
                command_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_UNICODE_ENVIRONMENT,
                if has_environment {
                    environment
                } else {
                    std::ptr::null()
                },
                directory
                    .as_ref()
                    .map_or(std::ptr::null(), |dir| dir.as_ptr()),
                &startup,
                &mut process,
            )
        } != 0;
        let error = std::io::Error::last_os_error();
        // SAFETY: each handle and block made above, released exactly once.
        #[allow(unsafe_code)]
        unsafe {
            if has_environment {
                DestroyEnvironmentBlock(environment);
            }
            CloseHandle(token);
            if started {
                CloseHandle(process.hThread);
                CloseHandle(process.hProcess);
            }
        }
        if started {
            Ok(())
        } else {
            Err(error).context("opening Vault for the console user")
        }
    }

    pub(super) fn copies_running(install_dir: &Path) -> bool {
        // SAFETY: a plain call; the snapshot handle is checked and closed exactly once below.
        #[allow(unsafe_code)]
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return true; // not known: as if one ran
        }
        // SAFETY: `snapshot` is a valid handle owned here; File closes it once.
        #[allow(unsafe_code)]
        let snapshot = unsafe { File::from_raw_handle(snapshot.cast()) };
        let handle: HANDLE = snapshot.as_raw_handle().cast();
        // SAFETY: PROCESSENTRY32W is plain data; zero is a valid value before dwSize is set.
        #[allow(unsafe_code)]
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: `handle` is the snapshot, `entry` a valid output with its size set.
        #[allow(unsafe_code)]
        let mut more = unsafe { Process32FirstW(handle, &mut entry) } != 0;
        let mut running = false;
        while more {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
            if PROGRAMS.contains(&name.as_str()) {
                match crate::browser_link::process_image(entry.th32ProcessID) {
                    Some(image) if !super::is_inside(&image, install_dir) => {}
                    _ => {
                        running = true;
                        break;
                    }
                }
            }
            #[allow(unsafe_code)]
            {
                // SAFETY: `handle` is the snapshot, `entry` a valid output with its size set.
                more = unsafe { Process32NextW(handle, &mut entry) } != 0;
            }
        }
        drop(snapshot);
        running
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use anyhow::{Result, bail};

    /// The update service is Windows' only.
    pub(super) fn ask(_name: &str, _message: &[u8]) -> Result<Vec<u8>> {
        bail!("the update service runs on Windows only")
    }

    pub(super) fn read_choice(_value: &str) -> Option<bool> {
        None
    }

    pub(super) fn write_choice(_value: &str, _on: bool) -> Result<()> {
        bail!("the update service runs on Windows only")
    }

    pub(super) fn make_protected(_dir: &Path) -> Result<()> {
        bail!("the update service runs on Windows only")
    }

    pub(super) fn open_unwritable(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::File::open(path)
    }

    pub(super) fn copies_running(_install_dir: &Path) -> bool {
        true
    }

    pub(super) fn open_for_console_user(_exe: &Path) -> Result<()> {
        bail!("the update service runs on Windows only")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fixed_commands_are_taken() {
        for (command, text) in COMMANDS {
            assert_eq!(Command::parse(text.as_bytes()), Ok(command));
            assert_eq!(command.as_str(), text);
        }
        for refused in [
            &b""[..],
            b"status\n",
            b" status",
            b"STATUS",
            b"install C:\\evil.exe",
            b"install\0",
            b"auto-install maybe",
            b"check https://example.com/x.exe",
            b"\xff\xfe",
        ] {
            assert_eq!(
                Command::parse(refused),
                Err(ProtocolError::Unknown),
                "{refused:?}"
            );
        }
        let long = vec![b'a'; MAX_COMMAND + 1];
        assert_eq!(Command::parse(&long), Err(ProtocolError::TooLong));
    }

    #[test]
    fn a_status_goes_there_and_back() {
        let status = Status {
            phase: Phase::Downloading,
            running: "0.5.0".into(),
            newest: Some("0.6.0".into()),
            done_kb: 1200,
            total_kb: 30_000,
            auto_check: true,
            auto_install: false,
            install_asked: true,
            failure: Failure::None,
        };
        assert_eq!(Status::decode(&status.encode()).unwrap(), status);
        let failed = Status {
            phase: Phase::Failed,
            running: "0.5.0".into(),
            failure: Failure::Refused,
            ..Status::default()
        };
        assert_eq!(Status::decode(&failed.encode()).unwrap(), failed);
    }

    #[test]
    fn a_malformed_status_is_refused() {
        let good = Status {
            running: "0.5.0".into(),
            ..Status::default()
        }
        .encode();
        assert!(Status::decode(&good).is_ok());
        for bad in [
            &b""[..],
            b"running=0.5.0\n",
            b"phase=idle\nphase=ready\n",
            b"phase=whatever\n",
            b"phase=idle\nnewest=../../x\n",
            b"phase=idle\nnewest=1.2\n",
            b"phase=idle\ndone-kb=-1\n",
            b"phase=idle\nauto-install=yes\n",
            b"phase=idle\nfailure=boom\n",
            b"phase idle\n",
            b"phase=idle\n\xff\n",
        ] {
            assert!(
                Status::decode(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // A newer service's key is skipped.
        assert!(Status::decode(b"phase=idle\nsomething-new=1\n").is_ok());
        let long = vec![b'a'; MAX_STATUS + 1];
        assert_eq!(Status::decode(&long), Err(ProtocolError::TooLong));
    }

    #[test]
    fn a_status_never_carries_more_than_versions_and_words() {
        let odd = Status {
            running: "C:\\evil".into(),
            newest: Some("https://x".into()),
            ..Status::default()
        };
        let text = String::from_utf8(odd.encode()).unwrap();
        assert!(!text.contains("evil") && !text.contains("https"), "{text}");
    }

    #[test]
    fn the_pipe_gives_users_no_new_instance() {
        // FILE_CREATE_PIPE_INSTANCE (FILE_APPEND_DATA, 0x4) is not in what users get.
        assert!(PIPE_SDDL.contains("(A;;0x0012008b;;;IU)"));
        assert_eq!(0x0012_008b & 0x4, 0);
        assert!(PIPE_SDDL.starts_with("O:SY"));
        assert!(PIPE_SDDL.contains("D:P"));
    }

    #[test]
    fn the_folders_are_under_program_data() {
        assert!(download_folder().starts_with(service_folder()));
        assert!(service_folder().ends_with("Vault"));
        assert!(is_inside(
            Path::new(r"C:\Program Files\Vault\vault.exe"),
            Path::new(r"c:\program files\vault")
        ));
        assert!(!is_inside(
            Path::new(r"C:\Users\x\vault.exe"),
            Path::new(r"C:\Program Files\Vault")
        ));
    }
}
