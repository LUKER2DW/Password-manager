//! How this copy of the desktop app (and of the `vault` command) was put on the computer, which
//! decides where it keeps its files and how it is updated (docs/ARCHITECTURE.md, "Three ways to
//! run it"):
//!
//! - **Installed**: `Vault-Setup-<version>.exe` put it in `C:\Program Files\Vault` for every
//!   user of the computer and recorded that folder under
//!   `HKEY_LOCAL_MACHINE\Software\Vault` (`InstallDir`). Only an administrator writes there, so
//!   malware running as the user can't replace the program. Its files are kept for each user as
//!   a loose copy's are, and the update service (`apps/updater`) installs new versions; the app
//!   itself never swaps its program.
//! - **Portable**: a file named `portable` lies next to the program (the portable zip has it).
//!   Everything the app writes goes into `data\` next to the program ([`portable_data_dir`]),
//!   nothing elsewhere; what only works on one computer (Windows Hello's wrapped keys, what
//!   DPAPI sealed, the browser's host manifests) goes into a folder of that computer's inside
//!   it ([`this_pc_dir`]). The Secret Key stays in each computer's credential store, never on
//!   the stick. Updates are looked for, and installed on a click.
//! - **Loose**: anything else (`vault-desktop.exe` downloaded on its own, a build): files in
//!   `%LOCALAPPDATA%\vault`, and the program replaces itself with a newer release's
//!   (`self_update`).
//!
//! `VAULT_HOME` still moves the app's folder in every mode (tests, a demo); the mode itself is
//! decided by the program's place only.

use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// The marker file that makes a copy portable, next to the program.
pub const PORTABLE_MARKER: &str = "portable";
/// The folder of a portable copy's files, next to the program.
pub const PORTABLE_DATA: &str = "data";
/// The folder inside a portable copy's `data\` that holds one folder per computer.
pub const PER_PC: &str = "pc";

/// Where the installer records the folder it installed into (`HKEY_LOCAL_MACHINE`), and the
/// value's name. `apps/desktop/installer/vault.iss` writes both; its uninstaller removes them.
pub const INSTALL_KEY: &str = r"Software\Vault";
pub const INSTALL_DIR_VALUE: &str = "InstallDir";

/// Where the installer records the add-ons chosen (`HKEY_LOCAL_MACHINE`, written by
/// `vault.iss`, only an administrator can change it), and the browser extension's value.
pub const ADDONS_KEY: &str = r"Software\Vault\Addons";
pub const BROWSER_EXTENSION_VALUE: &str = "BrowserExtension";
/// The programs of the add-ons, next to the app.
pub const COMMAND_PROGRAM: &str = "vault.exe";
pub const MCP_PROGRAM: &str = "vault-mcp.exe";
/// The desktop app's program.
pub const DESKTOP_PROGRAM: &str = "vault-desktop.exe";

/// The add-ons of this copy (the installer's "Add-ons" page; a portable or loose copy has
/// what lies next to it). The app is always there; each add-on can be left out:
/// - the browser extension's link (the app answers Chrome, Edge and Firefox): recorded by the
///   installer, on unless it was left out (an install from before add-ons has it);
/// - the `vault` command (`vault.exe`) and the MCP server for AI agents (`vault-mcp.exe`):
///   there when their program lies next to the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addons {
    pub browser_extension: bool,
    pub command: bool,
    pub mcp: bool,
}

/// The add-ons of a program at `exe` run in `mode`, given the installer's record of the
/// browser extension (`None`: no record) and which files lie next to it (`present`).
pub fn addons_of(
    exe: &Path,
    mode: Mode,
    browser_recorded: Option<u32>,
    present: impl Fn(&Path) -> bool,
) -> Addons {
    let beside = |name: &str| {
        exe.parent()
            .is_some_and(|folder| present(&folder.join(name)))
    };
    Addons {
        browser_extension: mode != Mode::Installed || browser_recorded != Some(0),
        command: beside(COMMAND_PROGRAM),
        mcp: beside(MCP_PROGRAM),
    }
}

/// This copy's add-ons, read now (an install run while the app is open may change them).
pub fn addons() -> Addons {
    let Some(exe) = running_exe() else {
        return Addons {
            browser_extension: true,
            command: false,
            mcp: false,
        };
    };
    let mode = mode();
    let recorded = if mode == Mode::Installed {
        imp::browser_extension_recorded()
    } else {
        None
    };
    addons_of(&exe, mode, recorded, |path| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
    })
}

/// The MCP server add-on's program as the app accepts it: `vault-mcp.exe` in the app's own
/// folder (`C:\Program Files\Vault` when installed, where only an administrator writes).
pub fn mcp_program() -> Option<PathBuf> {
    running_exe()?
        .parent()
        .map(|folder| folder.join(MCP_PROGRAM))
}

/// Whether `program` (a pipe server's path, as Windows names it) is the desktop app of the
/// running program's own folder, signed as this program is: what `vault-mcp.exe` talks to,
/// and nothing else.
pub fn is_desktop_beside_me(program: &Path) -> bool {
    running_exe()
        .and_then(|exe| exe.parent().map(|folder| folder.join(DESKTOP_PROGRAM)))
        .is_some_and(|ours| is_program_in(program, &ours))
        && crate::signature::same_signer_as_me(program)
}

/// Whether `program` (a client's path, as Windows names it) is the app's own `vault-mcp.exe`:
/// in the app's folder, and signed as the app is (`signature::same_signer_as_me`).
pub fn is_mcp_program(program: &Path) -> bool {
    mcp_program().is_some_and(|ours| is_program_in(program, &ours))
        && crate::signature::same_signer_as_me(program)
}

/// Whether `program` is `expected`: the same file name in the same folder, as Windows compares
/// names.
pub fn is_program_in(program: &Path, expected: &Path) -> bool {
    let name = |path: &Path| path.file_name().map(|n| n.to_string_lossy().to_lowercase());
    name(program).is_some()
        && name(program) == name(expected)
        && match (program.parent(), expected.parent()) {
            (Some(a), Some(b)) => same_folder(a, b),
            _ => false,
        }
}

/// How this copy runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Installed for the computer (Program Files): the update service updates it.
    Installed,
    /// A portable copy: its files next to it, in `data\`.
    Portable,
    /// A program on its own: it replaces itself on updates.
    Loose,
}

impl Mode {
    /// The mode as the UI's `install-mode` takes it: 0 loose, 1 installed, 2 portable.
    pub fn code(self) -> i32 {
        match self {
            Self::Loose => 0,
            Self::Installed => 1,
            Self::Portable => 2,
        }
    }
}

/// The mode of a program at `exe`, given whether a regular file named [`PORTABLE_MARKER`]
/// lies next to it and the folder the installer recorded (if any). A marker wins: it can only
/// be in Program Files if an administrator put it there.
pub fn mode_of(exe: &Path, has_marker: bool, install_dir: Option<&Path>) -> Mode {
    if has_marker {
        return Mode::Portable;
    }
    match (exe.parent(), install_dir) {
        (Some(folder), Some(installed)) if same_folder(folder, installed) => Mode::Installed,
        _ => Mode::Loose,
    }
}

/// Whether two folders are the same, as Windows compares names (letters in any case, a
/// trailing separator or not). Both come from the system (the program's path, the installer's
/// record), not from the person.
pub fn same_folder(a: &Path, b: &Path) -> bool {
    let text = |path: &Path| {
        let mut text = path.to_string_lossy().replace('/', "\\");
        while text.ends_with('\\') && text.len() > 3 {
            text.pop();
        }
        text.to_lowercase()
    };
    text(a) == text(b)
}

/// Whether a regular file named [`PORTABLE_MARKER`] lies next to `exe` (a folder of that name,
/// or a link, doesn't count).
pub fn has_marker(exe: &Path) -> bool {
    exe.parent()
        .map(|folder| folder.join(PORTABLE_MARKER))
        .and_then(|marker| std::fs::symlink_metadata(marker).ok())
        .is_some_and(|meta| meta.file_type().is_file())
}

/// A portable copy's `data\` folder, when the program at `exe` is portable.
pub fn portable_data_dir(exe: &Path) -> Option<PathBuf> {
    has_marker(exe).then(|| exe.parent().map(|folder| folder.join(PORTABLE_DATA)))?
}

/// The running program, as Windows gives its path.
fn running_exe() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

/// This copy's mode (read once: the program's place doesn't change while it runs).
pub fn mode() -> Mode {
    static MODE: OnceLock<Mode> = OnceLock::new();
    *MODE.get_or_init(|| match running_exe() {
        Some(exe) => mode_of(&exe, has_marker(&exe), install_dir().as_deref()),
        None => Mode::Loose,
    })
}

/// The folder the installer recorded, if Vault is installed on this computer.
pub fn install_dir() -> Option<PathBuf> {
    imp::install_dir()
}

/// The running copy's `data\` folder, when it is portable (read once).
pub fn running_portable_data() -> Option<PathBuf> {
    static DATA: OnceLock<Option<PathBuf>> = OnceLock::new();
    DATA.get_or_init(|| running_exe().as_deref().and_then(portable_data_dir))
        .clone()
}

/// The folder for what works on this computer only, inside the app's folder `app_dir`: the
/// app's folder itself, except in a portable copy (`portable`), where it is
/// `data\pc\<this computer's id>`, so that a stick used on two computers keeps each one's
/// Windows Hello keys, DPAPI-sealed files and browser registrations apart.
pub fn this_pc_dir_in(app_dir: &Path, portable: bool, pc_id: &str) -> PathBuf {
    if portable {
        app_dir.join(PER_PC).join(pc_id)
    } else {
        app_dir.to_owned()
    }
}

/// [`this_pc_dir_in`] for the running copy. A portable copy's computer folder is made when it
/// is missing, so the files written there find it (the app's folder is made where it is
/// first written, as before).
pub fn this_pc_dir() -> anyhow::Result<PathBuf> {
    let app_dir = crate::paths::app_dir()?;
    let portable = mode() == Mode::Portable;
    let dir = this_pc_dir_in(&app_dir, portable, &this_pc_id());
    if portable {
        std::fs::create_dir_all(&dir)?;
    }
    Ok(dir)
}

/// This computer's id for [`this_pc_dir`]: 16 hex digits of the SHA-256 of Windows' own
/// machine id (`MachineGuid`, which every user may read), so that the folder's name doesn't
/// show it. `unknown` where there is none.
pub fn this_pc_id() -> String {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| match imp::machine_guid() {
        Some(guid) => pc_id_of(&guid),
        None => "unknown".to_owned(),
    })
    .clone()
}

/// [`this_pc_id`] of a machine id.
pub fn pc_id_of(machine_guid: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(machine_guid.trim().to_lowercase().as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;

    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    use super::{INSTALL_DIR_VALUE, INSTALL_KEY};

    pub(super) fn install_dir() -> Option<PathBuf> {
        crate::registry::read_text(HKEY_LOCAL_MACHINE, INSTALL_KEY, Some(INSTALL_DIR_VALUE))
            .filter(|dir| !dir.trim().is_empty())
            .map(PathBuf::from)
    }

    pub(super) fn browser_extension_recorded() -> Option<u32> {
        crate::registry::read_number(
            HKEY_LOCAL_MACHINE,
            super::ADDONS_KEY,
            super::BROWSER_EXTENSION_VALUE,
        )
    }

    pub(super) fn machine_guid() -> Option<String> {
        crate::registry::read_text(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            Some("MachineGuid"),
        )
        .filter(|guid| !guid.trim().is_empty())
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::PathBuf;

    /// Only Windows has an installer for now.
    pub(super) fn install_dir() -> Option<PathBuf> {
        None
    }

    #[allow(dead_code)]
    pub(super) fn browser_extension_recorded() -> Option<u32> {
        None
    }

    pub(super) fn machine_guid() -> Option<String> {
        std::fs::read_to_string("/etc/machine-id").ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marker_makes_a_copy_portable_and_installed_needs_the_recorded_folder() {
        let exe = Path::new(r"C:\Program Files\Vault\vault-desktop.exe");
        let installed = Path::new(r"c:\program files\vault\");
        assert_eq!(mode_of(exe, false, Some(installed)), Mode::Installed);
        assert_eq!(mode_of(exe, true, Some(installed)), Mode::Portable);
        assert_eq!(mode_of(exe, false, None), Mode::Loose);
        // Another folder than the one recorded: a loose copy, even with Vault installed.
        let elsewhere = Path::new(r"C:\Users\someone\Downloads\vault-desktop.exe");
        assert_eq!(mode_of(elsewhere, false, Some(installed)), Mode::Loose);
        // A folder whose name only starts like the installed one.
        let longer = Path::new(r"C:\Program Files\Vault2\vault-desktop.exe");
        assert_eq!(mode_of(longer, false, Some(installed)), Mode::Loose);
    }

    #[test]
    fn the_add_ons_are_what_the_installer_chose_and_what_lies_next_to_the_app() {
        let exe = Path::new(r"C:\Program Files\Vault\vault-desktop.exe");
        let only_mcp = |path: &Path| path == Path::new(r"C:\Program Files\Vault\vault-mcp.exe");
        let installed = addons_of(exe, Mode::Installed, Some(0), only_mcp);
        assert_eq!(
            installed,
            Addons {
                browser_extension: false,
                command: false,
                mcp: true,
            }
        );
        // An install from before add-ons recorded nothing: the browser extension stays.
        assert!(addons_of(exe, Mode::Installed, None, only_mcp).browser_extension);
        assert!(addons_of(exe, Mode::Installed, Some(1), only_mcp).browser_extension);
        // A portable copy has every add-on whose program it carries; no record counts there.
        assert!(addons_of(exe, Mode::Portable, Some(0), |_| true).browser_extension);
        assert!(addons_of(exe, Mode::Portable, None, |_| true).command);
    }

    #[test]
    fn only_the_mcp_server_next_to_the_app_is_ours() {
        let ours = Path::new(r"C:\Program Files\Vault\vault-mcp.exe");
        assert!(is_program_in(
            Path::new(r"c:\program files\vault\VAULT-MCP.EXE"),
            ours
        ));
        assert!(!is_program_in(
            Path::new(r"C:\Users\someone\Downloads\vault-mcp.exe"),
            ours
        ));
        assert!(!is_program_in(
            Path::new(r"C:\Program Files\Vault\vault.exe"),
            ours
        ));
        assert!(!is_program_in(
            Path::new(r"C:\Program Files\Vault2\vault-mcp.exe"),
            ours
        ));
    }

    #[test]
    fn the_marker_is_a_regular_file_next_to_the_program() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("vault-desktop.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        assert!(!has_marker(&exe));
        assert_eq!(portable_data_dir(&exe), None);
        // A folder named `portable` isn't the marker.
        std::fs::create_dir(dir.path().join(PORTABLE_MARKER)).unwrap();
        assert!(!has_marker(&exe));
        std::fs::remove_dir(dir.path().join(PORTABLE_MARKER)).unwrap();
        std::fs::write(dir.path().join(PORTABLE_MARKER), b"").unwrap();
        assert!(has_marker(&exe));
        assert_eq!(portable_data_dir(&exe), Some(dir.path().join("data")));
    }

    /// Every folder a portable copy writes to is inside its `data\`: the app's folder, the
    /// files only this computer opens, and those the other paths are made of.
    #[test]
    fn a_portable_copy_keeps_everything_in_its_data_folder() {
        let stick = Path::new(r"E:\Vault");
        let exe = stick.join("vault-desktop.exe");
        let data = stick.join(PORTABLE_DATA);
        let app_dir = crate::paths::choose_app_dir(None, Some(data.clone()), None).unwrap();
        assert_eq!(app_dir, data);
        let pc = this_pc_dir_in(&app_dir, true, &pc_id_of("1234-abcd"));
        assert!(pc.starts_with(&data), "{}", pc.display());
        for path in [
            crate::paths::wordlists_dir_in(&app_dir),
            crate::paths::default_vault_path_in(&app_dir),
            app_dir.join("state.json"),
            pc.join("quick-unlock-x.bin"),
        ] {
            assert!(path.starts_with(&data), "{}", path.display());
        }
        assert!(!exe.starts_with(&data));
        // Two computers, two folders; the id shows nothing of the machine's own.
        let other = this_pc_dir_in(&app_dir, true, &pc_id_of("5678-ef01"));
        assert_ne!(pc, other);
        assert_eq!(pc_id_of("1234-ABCD"), pc_id_of(" 1234-abcd "));
        assert_eq!(pc_id_of("x").len(), 16);
        // Not portable: the app's folder itself, as before.
        assert_eq!(this_pc_dir_in(&app_dir, false, "id"), app_dir);
    }

    #[test]
    fn vault_home_still_wins_and_the_local_folder_comes_last() {
        let home = std::ffi::OsString::from(r"D:\test-home");
        let data = PathBuf::from(r"E:\Vault\data");
        let local = PathBuf::from(r"C:\Users\x\AppData\Local");
        assert_eq!(
            crate::paths::choose_app_dir(Some(home), Some(data.clone()), Some(local.clone()))
                .unwrap(),
            PathBuf::from(r"D:\test-home")
        );
        assert_eq!(
            crate::paths::choose_app_dir(None, Some(data.clone()), Some(local.clone())).unwrap(),
            data
        );
        assert_eq!(
            crate::paths::choose_app_dir(None, None, Some(local.clone())).unwrap(),
            local.join("vault")
        );
        assert!(crate::paths::choose_app_dir(None, None, None).is_err());
    }

    #[test]
    fn folders_compare_as_windows_does() {
        assert!(same_folder(
            Path::new(r"C:\Program Files\Vault"),
            Path::new(r"c:\PROGRAM FILES\vault\")
        ));
        assert!(same_folder(Path::new(r"C:\"), Path::new(r"c:\")));
        assert!(!same_folder(
            Path::new(r"C:\Program Files\Vault"),
            Path::new(r"C:\Program Files\Vault\bin")
        ));
    }
}
