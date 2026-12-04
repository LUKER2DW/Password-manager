//! The service's decisions, each with releases signed by keys made for the test (never the
//! project's), a folder of the test's own, and no network, registry or real installer.

use std::{collections::HashMap, io::Cursor};

use vault_sync_wire::releases::{
    Asset, MANIFEST, MANIFEST_SIGNATURE,
    testing::{TestKey, manifest_of, sha256},
};

use super::*;

const RUNNING: &str = "1.0.0";

/// A release of `version` on github.com with `files`, its manifest signed by `key`, as the
/// service downloads it (not checked).
fn fetched(version: &str, files: &[(&str, &[u8])], key: &TestKey) -> Fetched {
    let manifest = manifest_of(version, files);
    let signature = key.sign_release(&manifest, version);
    let tag = format!("v{version}");
    let url = |name: &str| format!("https://github.com/o/r/releases/download/{tag}/{name}");
    let mut assets: Vec<Asset> = files
        .iter()
        .map(|(name, bytes)| Asset {
            name: (*name).to_owned(),
            size: bytes.len() as u64,
            sha256: Some(sha256(bytes)),
            url: url(name),
        })
        .collect();
    for (name, bytes) in [(MANIFEST, &manifest), (MANIFEST_SIGNATURE, &signature)] {
        assets.push(Asset {
            name: name.to_owned(),
            size: bytes.len() as u64,
            sha256: Some(sha256(bytes.as_bytes())),
            url: url(name),
        });
    }
    Fetched {
        release: Release {
            version: version.to_owned(),
            page: format!("https://github.com/o/r/releases/tag/{tag}"),
            assets,
        },
        manifest: manifest.into_bytes(),
        signature: signature.into_bytes(),
    }
}

const SETUP: &[u8] = b"MZ the 2.0.0 installer";

fn release_2(key: &TestKey) -> Fetched {
    fetched("2.0.0", &[("Vault-Setup-2.0.0.exe", SETUP)], key)
}

#[derive(Debug)]
struct Fake {
    fetched: Result<Fetched, String>,
    folder: tempfile::TempDir,
    folder_refused: bool,
    /// What the download brings (the listed installer, unless a test swaps it).
    serves: Vec<u8>,
    /// What the file holds once held, when a test changes it after the download.
    changed_after: Option<Vec<u8>>,
    started: Vec<PathBuf>,
    run_fails: bool,
    installer_running: bool,
    copies: bool,
    choices: HashMap<String, bool>,
    downloads: usize,
    /// The note that Vault is to be opened again, and how often it was.
    reopen_note: bool,
    reopened: usize,
}

impl Fake {
    fn new(fetched: Fetched) -> Self {
        Self {
            fetched: Ok(fetched),
            folder: tempfile::tempdir().unwrap(),
            folder_refused: false,
            serves: SETUP.to_vec(),
            changed_after: None,
            started: Vec::new(),
            run_fails: false,
            installer_running: false,
            copies: false,
            choices: HashMap::new(),
            downloads: 0,
            reopen_note: false,
            reopened: 0,
        }
    }
}

impl Machine for Fake {
    type Held = Cursor<Vec<u8>>;

    fn latest(&mut self) -> Result<Fetched, String> {
        self.fetched.clone()
    }

    fn prepare_folder(&mut self) -> Result<PathBuf, String> {
        if self.folder_refused {
            return Err("a link".into());
        }
        Ok(self.folder.path().to_owned())
    }

    fn download(
        &mut self,
        package: &Package,
        to: &Path,
        progress: &mut dyn FnMut(Step),
    ) -> Result<(), UpdateError> {
        self.downloads += 1;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(to)
            .map_err(|err| UpdateError::Install(err.to_string()))?;
        self_update::write_checked(Cursor::new(self.serves.clone()), package, file, progress)
    }

    fn hold(&mut self, path: &Path) -> std::io::Result<Self::Held> {
        if let Some(changed) = &self.changed_after {
            std::fs::write(path, changed)?;
        }
        Ok(Cursor::new(std::fs::read(path)?))
    }

    fn run_installer(&mut self, path: &Path) -> Result<(), String> {
        if self.run_fails {
            return Err("it didn't start".into());
        }
        self.started.push(path.to_owned());
        self.installer_running = true;
        Ok(())
    }

    fn installer_running(&mut self) -> bool {
        self.installer_running
    }

    fn copies_running(&mut self) -> bool {
        self.copies
    }

    fn choice(&mut self, value: &str) -> bool {
        self.choices.get(value).copied().unwrap_or(true)
    }

    fn mark_reopen(&mut self) {
        self.reopen_note = true;
    }

    fn clear_reopen(&mut self) {
        self.reopen_note = false;
    }

    fn reopen(&mut self) {
        if std::mem::take(&mut self.reopen_note) {
            self.reopened += 1;
        }
    }

    fn clean(&mut self, folder: &Path, keep: Option<&Path>) {
        for entry in std::fs::read_dir(folder).unwrap().flatten() {
            if Some(entry.path().as_path()) != keep {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

struct Setup {
    engine: Engine<Fake>,
    machine: Arc<Mutex<Fake>>,
    shared: Arc<Mutex<Shared>>,
}

fn setup(fake: Fake, key: &TestKey) -> Setup {
    let machine = Arc::new(Mutex::new(fake));
    let shared = Arc::new(Mutex::new(Shared::default()));
    let public = key.public();
    let engine = Engine::new(machine.clone(), shared.clone(), &[public.as_str()], RUNNING);
    Setup {
        engine,
        machine,
        shared,
    }
}

impl Setup {
    fn status(&self) -> Status {
        lock(&self.shared).status.clone()
    }
    fn fake(&self) -> std::sync::MutexGuard<'_, Fake> {
        self.machine.lock().unwrap()
    }
    fn ask(&self, command: Command) -> Status {
        let machine = self.machine.clone();
        let mut write = move |value: &str, on: bool| {
            machine.lock().unwrap().choices.insert(value.to_owned(), on);
            Ok(())
        };
        answer(&self.shared, &mut write, Some(command))
    }
}

#[test]
fn a_newer_signed_release_is_downloaded_checked_and_installed_once_vault_is_closed() {
    let key = TestKey::new();
    let mut s = setup(Fake::new(release_2(&key)), &key);
    s.fake().copies = true;
    // Not before the first look is due.
    s.engine.tick(0);
    assert_eq!(s.status().phase, Phase::Idle);
    s.engine.tick(FIRST_LOOK.as_secs());
    let status = s.status();
    assert_eq!(status.phase, Phase::Ready);
    assert_eq!(status.newest.as_deref(), Some("2.0.0"));
    let path = s.fake().folder.path().join("Vault-Setup-2.0.0.exe");
    assert_eq!(std::fs::read(&path).unwrap(), SETUP);
    // A copy of Vault runs: it waits.
    s.engine.tick(FIRST_LOOK.as_secs() + 60);
    assert!(s.fake().started.is_empty());
    s.fake().copies = false;
    s.engine.tick(FIRST_LOOK.as_secs() + 120);
    assert_eq!(s.fake().started, vec![path]);
    assert_eq!(s.status().phase, Phase::Installing);
}

#[test]
fn a_release_signed_by_another_key_is_refused() {
    let key = TestKey::new();
    let stranger = TestKey::new();
    let mut s = setup(Fake::new(release_2(&stranger)), &key);
    s.engine.look();
    assert_eq!(s.status().phase, Phase::Failed);
    assert_eq!(s.status().failure, Failure::Refused);
    assert_eq!(s.fake().downloads, 0);
}

#[test]
fn an_altered_manifest_or_signature_is_refused() {
    let key = TestKey::new();
    let mut altered = release_2(&key);
    altered.manifest.extend_from_slice(b" ");
    let mut s = setup(Fake::new(altered), &key);
    s.engine.look();
    assert_eq!(s.status().failure, Failure::Refused);

    let mut cut = release_2(&key);
    cut.signature.truncate(10);
    let mut s = setup(Fake::new(cut), &key);
    s.engine.look();
    assert_eq!(s.status().failure, Failure::Refused);
    assert_eq!(s.fake().downloads, 0);
}

#[test]
fn never_the_same_or_an_older_version() {
    let key = TestKey::new();
    for version in ["1.0.0", "0.9.9"] {
        let name = releases::installer_name(version);
        let older = fetched(version, &[(name.as_str(), SETUP)], &key);
        let mut s = setup(Fake::new(older), &key);
        s.engine.look();
        let status = s.status();
        assert_eq!(status.phase, Phase::Idle, "{version}");
        assert_eq!(status.newest, None);
        assert_eq!(s.fake().downloads, 0);
        s.ask(Command::Install);
        s.engine.tick(1);
        assert!(s.fake().started.is_empty());
    }
}

#[test]
fn a_release_without_its_installer_in_the_manifest_is_refused() {
    let key = TestKey::new();
    // Only another version's installer, and only the program.
    for files in [
        vec![("Vault-Setup-1.9.0.exe", SETUP)],
        vec![("vault-desktop.exe", SETUP)],
    ] {
        let mut s = setup(Fake::new(fetched("2.0.0", &files, &key)), &key);
        s.engine.look();
        assert_eq!(s.status().failure, Failure::Refused);
        assert_eq!(s.fake().downloads, 0);
    }
}

#[test]
fn a_download_of_another_size_or_hash_is_refused_and_removed() {
    let key = TestKey::new();
    for served in [
        b"MZ another installer!!".to_vec(), // same size, other bytes
        b"MZ short".to_vec(),
        [SETUP, b"and more"].concat(),
    ] {
        let mut fake = Fake::new(release_2(&key));
        fake.serves = served;
        let mut s = setup(fake, &key);
        s.engine.look();
        assert_eq!(s.status().phase, Phase::Failed);
        assert_eq!(s.status().failure, Failure::Refused);
        assert_eq!(
            std::fs::read_dir(s.fake().folder.path()).unwrap().count(),
            0
        );
        s.engine.tick(10_000);
        assert!(s.fake().started.is_empty());
    }
}

#[test]
fn an_installer_changed_after_its_download_never_runs() {
    let key = TestKey::new();
    let mut fake = Fake::new(release_2(&key));
    fake.changed_after = Some(b"MZ swapped in afterwards".to_vec());
    let mut s = setup(fake, &key);
    s.engine.look();
    assert_eq!(s.status().phase, Phase::Ready);
    s.engine.tick(1);
    assert!(s.fake().started.is_empty());
    assert_eq!(s.status().failure, Failure::Refused);
}

#[test]
fn an_unsafe_folder_downloads_nothing() {
    let key = TestKey::new();
    let mut fake = Fake::new(release_2(&key));
    fake.folder_refused = true;
    let mut s = setup(fake, &key);
    s.engine.look();
    assert_eq!(s.status().failure, Failure::Folder);
    assert_eq!(s.fake().downloads, 0);
}

#[test]
fn the_network_failing_is_told_and_tried_again_in_an_hour() {
    let key = TestKey::new();
    let mut fake = Fake::new(release_2(&key));
    fake.fetched = Err("no network".into());
    let mut s = setup(fake, &key);
    s.engine.tick(FIRST_LOOK.as_secs());
    assert_eq!(s.status().failure, Failure::Network);
    s.fake().fetched = Ok(release_2(&key));
    s.engine.tick(FIRST_LOOK.as_secs() + 60);
    assert_eq!(s.status().phase, Phase::Failed, "not before the hour");
    s.engine.tick(FIRST_LOOK.as_secs() + LOOK_EVERY.as_secs());
    assert_eq!(s.status().phase, Phase::Installing);
}

#[test]
fn with_installing_by_itself_off_it_waits_for_install_now() {
    let key = TestKey::new();
    let mut s = setup(Fake::new(release_2(&key)), &key);
    assert!(!s.ask(Command::AutoInstall(false)).auto_install);
    assert_eq!(
        s.fake().choices.get(AUTO_INSTALL_VALUE).copied(),
        Some(false)
    );
    s.engine.tick(FIRST_LOOK.as_secs());
    assert_eq!(s.status().phase, Phase::Ready);
    s.engine.tick(FIRST_LOOK.as_secs() + 60);
    assert!(s.fake().started.is_empty());
    let status = s.ask(Command::Install);
    assert!(status.install_asked);
    s.engine.tick(FIRST_LOOK.as_secs() + 61);
    assert_eq!(s.fake().started.len(), 1);
    // Asked by the person (Close and install): the note to open Vault again is left for the
    // service that starts after the install.
    assert!(s.fake().reopen_note);
    // An installer that ended without installing: the version still here opens again now.
    s.fake().installer_running = false;
    s.engine.tick(FIRST_LOOK.as_secs() + 62);
    assert_eq!(s.status().phase, Phase::Failed);
    assert_eq!(s.fake().reopened, 1);
}

#[test]
fn with_looking_by_itself_off_it_looks_only_when_asked() {
    let key = TestKey::new();
    let mut s = setup(Fake::new(release_2(&key)), &key);
    s.ask(Command::AutoCheck(false));
    s.engine.tick(FIRST_LOOK.as_secs() * 100);
    assert_eq!(s.status().phase, Phase::Idle);
    assert_eq!(s.fake().downloads, 0);
    s.ask(Command::Check);
    s.engine.tick(FIRST_LOOK.as_secs() * 100 + 1);
    assert_eq!(s.fake().downloads, 1);
}

#[test]
fn refusing_to_start_the_installer_clears_the_reopen_note() {
    let key = TestKey::new();
    let mut s = setup(Fake::new(release_2(&key)), &key);
    s.ask(Command::AutoInstall(false));
    s.engine.tick(FIRST_LOOK.as_secs());
    assert_eq!(s.status().phase, Phase::Ready);
    s.fake().run_fails = true;
    s.ask(Command::Install);
    s.engine.tick(FIRST_LOOK.as_secs() + 1);
    assert_eq!(s.status().phase, Phase::Failed);
    assert!(!s.fake().reopen_note);
    assert_eq!(s.fake().reopened, 0);
}

#[test]
fn install_now_before_anything_is_held_looks_first() {
    let key = TestKey::new();
    let mut s = setup(Fake::new(release_2(&key)), &key);
    s.ask(Command::AutoInstall(false));
    s.ask(Command::Install);
    s.engine.tick(1);
    assert_eq!(s.fake().started.len(), 1);
}

#[test]
fn an_installer_that_ended_without_installing_is_not_run_again_by_itself() {
    let key = TestKey::new();
    let mut s = setup(Fake::new(release_2(&key)), &key);
    s.engine.tick(FIRST_LOOK.as_secs());
    assert_eq!(s.fake().started.len(), 1);
    // It ended, and this service is still here: it didn't install.
    s.fake().installer_running = false;
    s.engine.tick(FIRST_LOOK.as_secs() + 60);
    assert_eq!(s.status().failure, Failure::Installer);
    // The next hour's look holds it again, but doesn't run it by itself.
    s.engine.tick(FIRST_LOOK.as_secs() + LOOK_EVERY.as_secs());
    assert_eq!(s.status().phase, Phase::Ready);
    assert_eq!(s.fake().started.len(), 1);
    // Install now still does.
    s.ask(Command::Install);
    s.engine
        .tick(FIRST_LOOK.as_secs() + LOOK_EVERY.as_secs() + 1);
    assert_eq!(s.fake().started.len(), 2);
}

#[test]
fn a_held_installer_is_not_downloaded_again_at_the_next_look() {
    let key = TestKey::new();
    let mut s = setup(Fake::new(release_2(&key)), &key);
    s.fake().copies = true;
    s.engine.tick(FIRST_LOOK.as_secs());
    s.engine.tick(FIRST_LOOK.as_secs() + LOOK_EVERY.as_secs());
    assert_eq!(s.fake().downloads, 1);
    assert_eq!(s.status().phase, Phase::Ready);
}

#[test]
fn whatever_the_pipe_brings_only_the_fixed_commands_act() {
    let key = TestKey::new();
    let s = setup(Fake::new(release_2(&key)), &key);
    let before = s.status();
    for message in [
        &b"install C:\\x.exe"[..],
        b"",
        b"check\n",
        b"auto-install of",
    ] {
        let command = Command::parse(message).ok();
        assert_eq!(command, None);
        let mut write = |_: &str, _: bool| -> Result<(), String> { panic!("nothing is written") };
        assert_eq!(answer(&s.shared, &mut write, command), before);
    }
    assert!(s.fake().choices.is_empty());
    assert!(!lock(&s.shared).check_asked);
}
