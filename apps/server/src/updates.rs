//! Following the project's releases on GitHub (`serve` with `VAULT_SERVER_APP_UPDATES`, or
//! `vault-server fetch-app` once): when the newest release carries a newer phone app than the
//! one here, the server downloads the release's manifest and its signature, checks them
//! against the project's release keys (`releases::RELEASE_KEYS`, CRYPTO.md §9), downloads the
//! package, checks its size and SHA-256 against that manifest, and publishes it as
//! `publish-app` would, with the manifest and the signature kept unchanged beside it. The
//! phones that sync through it then offer the update, and check it all again themselves (this
//! server is trusted with nothing there): the manifest's signature, that it lists this very
//! package, and, before Android asks to install it, that it is this app, newer, signed with the
//! same certificate. The log also says when a newer server is out.
//!
//! With `--self-update` (`VAULT_SERVER_SELF_UPDATE`) the server updates itself the same way:
//! a newer release's server program for this platform, checked against the signed manifest
//! (size and SHA-256) and asked for its version, takes the running one's place, and the server
//! stops so that its service manager starts the new one (exit code 75; systemd's
//! `Restart=always`, a Windows service's recovery). In a container nothing is swapped: the log
//! says to pull the newer image.
//!
//! What it sends: one request for the release list every [`EVERY`], two small ones for the
//! manifest and its signature, and one for a package when there is a new one; nothing about
//! the vaults or the devices. Off unless the owner sets it.

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use vault_sync_wire::{
    self as wire, AppRelease,
    releases::{self, Release, SignedManifest, Verified},
};

use crate::Store;

/// How often the release list is asked for while serving.
pub const EVERY: Duration = Duration::from_secs(6 * 60 * 60);

/// Set when a newer program was put in place while serving: the server stops, and exits with
/// [`RESTART_CODE`] for its service manager to start the new one.
pub static RESTART: AtomicBool = AtomicBool::new(false);

/// The exit code that asks for a start again (EX_TEMPFAIL).
pub const RESTART_CODE: i32 = 75;

/// What one look at the releases found.
#[derive(Debug)]
pub enum Looked {
    /// The phone app here is the newest there is (its version, or none published here yet and
    /// none in the release either).
    UpToDate(Option<String>),
    /// A newer phone app was downloaded, checked and published here.
    Published(AppRelease),
    /// The newest release has no phone app package that can be taken.
    NoPackage(String),
}

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        // github.com sends a file on to its file store.
        .max_redirects(4)
        .timeout_global(Some(timeout))
        .user_agent(concat!("vault-server/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// Asks GitHub for `repository`'s newest release and checks its manifest. Blocks.
pub fn latest(repository: &str) -> Result<Verified> {
    if !releases::is_repository(repository) {
        bail!("{repository:?} isn't a GitHub repository (owner/name)");
    }
    let mut response = agent(Duration::from_secs(30))
        .get(releases::latest_url(repository))
        .header("Accept", "application/vnd.github+json")
        .call()
        .context("asking GitHub for the newest release")?;
    let body = response
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_vec()
        .context("reading GitHub's answer")?;
    let release =
        Release::parse(&body).context("GitHub's newest release isn't one this server takes")?;
    let version = release.version.clone();
    let (manifest, signature) = release
        .manifest_assets()
        .with_context(|| format!("release {version}"))?;
    let manifest = fetch(&manifest.url, manifest.size, releases::MAX_MANIFEST_BYTES)
        .with_context(|| format!("downloading the manifest of release {version}"))?;
    let signature = fetch(
        &signature.url,
        signature.size,
        releases::MAX_SIGNATURE_BYTES,
    )
    .with_context(|| format!("downloading the signature of release {version}"))?;
    release
        .verify(&manifest, &signature, &releases::RELEASE_KEYS)
        .with_context(|| format!("release {version}"))
}

/// The file at `url`: `size` bytes, at most `max`. Blocks.
fn fetch(url: &str, size: u64, max: usize) -> Result<Vec<u8>> {
    let capacity = usize::try_from(size).context("too large")?;
    if capacity > max {
        bail!("the file is too large");
    }
    let response = agent(Duration::from_secs(15 * 60))
        .get(url)
        .call()
        .context("downloading")?;
    let mut bytes = Vec::with_capacity(capacity);
    response
        .into_body()
        .into_reader()
        .take(size + 1)
        .read_to_end(&mut bytes)
        .context("downloading")?;
    if bytes.len() != capacity {
        bail!("the file downloaded isn't the size the release lists");
    }
    Ok(bytes)
}

/// Whether `package` is `size` bytes with SHA-256 `sha256` (lowercase hex).
fn check_package(package: &[u8], size: u64, sha256: &str) -> Result<()> {
    if package.len() as u64 != size {
        bail!("the package isn't the size its release's manifest lists");
    }
    if wire::hex(&Sha256::digest(package)) != sha256 {
        bail!("the package isn't the one its release's manifest lists (SHA-256 differs)");
    }
    Ok(())
}

/// One look: the newest release's phone app published here when it is newer. Blocks.
pub fn look_once(data: &Path, repository: &str) -> Result<(Verified, Looked)> {
    let release = latest(repository)?;
    let store = Store::open(data)?;
    let here = store.app_release()?.map(|release| release.version);
    if here
        .as_deref()
        .is_some_and(|version| !release.is_newer_than(version))
    {
        return Ok((release, Looked::UpToDate(here)));
    }
    let Ok(package) = release.phone_package() else {
        let version = release.version().to_owned();
        return Ok((release, Looked::NoPackage(version)));
    };
    let bytes = fetch(&package.url, package.size, wire::MAX_APP_BYTES)
        .context("downloading the phone app")?;
    check_package(&bytes, package.size, &package.sha256)?;
    let published = store.publish_app(&bytes, release.version(), Some(release.signed()))?;
    Ok((release, Looked::Published(published)))
}

/// `publish-app --manifest`: the release's manifest at `path` and its signature beside it
/// (`manifest.json.minisig`), checked against the project's release keys, for `package` as
/// version `version`. The phones check them again.
pub fn signed_manifest_for(path: &Path, package: &[u8], version: &str) -> Result<SignedManifest> {
    signed_manifest_with(path, package, version, &releases::RELEASE_KEYS)
}

fn signed_manifest_with(
    path: &Path,
    package: &[u8],
    version: &str,
    keys: &[&str],
) -> Result<SignedManifest> {
    let read = |path: &Path, max: usize| -> Result<String> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if bytes.len() > max {
            bail!("{} is too large", path.display());
        }
        String::from_utf8(bytes).with_context(|| format!("{} isn't text", path.display()))
    };
    let mut signature_path = path.as_os_str().to_owned();
    signature_path.push(".minisig");
    let signed = SignedManifest {
        manifest: read(path, releases::MAX_MANIFEST_BYTES)?,
        signature: read(Path::new(&signature_path), releases::MAX_SIGNATURE_BYTES)?,
    };
    let release = AppRelease {
        version: version.trim().to_owned(),
        sha256: wire::hex(&Sha256::digest(package)),
        size: package.len() as u64,
        manifest: Some(signed.manifest.clone()),
        signature: Some(signed.signature.clone()),
    };
    releases::verify_app_release(&release, keys).with_context(|| {
        format!(
            "{} doesn't vouch for this package as version {version}",
            path.display()
        )
    })?;
    Ok(signed)
}

/// Says in the log what [`look_once`] found, and whether a newer server is out (left to
/// [`install_newer`] when the server updates itself).
pub fn report(found: &Result<(Verified, Looked)>, updates_itself: bool) {
    match found {
        Ok((release, looked)) => {
            match looked {
                Looked::Published(app) => eprintln!(
                    "vault-server: the phone app {} is here now ({} bytes, SHA-256 {}); the \
                     phones offer it in Settings, Updates.",
                    app.version, app.size, app.sha256
                ),
                Looked::NoPackage(version) => eprintln!(
                    "vault-server: release {version} has no phone app package this server \
                     takes."
                ),
                Looked::UpToDate(_) => {}
            }
            if !updates_itself && release.is_newer_than(env!("CARGO_PKG_VERSION")) {
                eprintln!(
                    "vault-server: version {} of the server is out ({}); this one is {}. With \
                     Docker: docker compose pull && docker compose up -d.",
                    release.version(),
                    release.page(),
                    env!("CARGO_PKG_VERSION")
                );
            }
        }
        Err(err) => eprintln!("vault-server: looking for updates failed: {err:#}"),
    }
}

/// Says in the log what [`install_newer`] did.
pub fn report_self(result: &Result<SelfUpdate>) {
    match result {
        Ok(SelfUpdate::NotNewer) => {}
        Ok(SelfUpdate::InContainer(version)) => eprintln!(
            "vault-server: version {version} of the server is out. In a container it comes with              its image: docker compose pull && docker compose up -d."
        ),
        Ok(SelfUpdate::NoProgram(version)) => eprintln!(
            "vault-server: version {version} of the server is out, without a program for this              platform in its release: build it from the source."
        ),
        Ok(SelfUpdate::Installed(version)) => eprintln!(
            "vault-server: version {version} of the server is in place of this one, checked              against the release's signed manifest; it runs from the next start."
        ),
        Err(err) => eprintln!("vault-server: updating the server failed: {err:#}"),
    }
}

/// While serving: a look a minute after the start, then every [`EVERY`]. `apps`: the phone
/// app handed on to the phones; `update_self`: this program (its path) updated, and the
/// server told to stop once the newer one is in place.
pub async fn follow(
    data: PathBuf,
    repository: String,
    apps: bool,
    update_self: Option<(PathBuf, Arc<tokio::sync::Notify>)>,
) {
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        let (data, repository) = (data.clone(), repository.clone());
        let exe = update_self.as_ref().map(|(exe, _)| exe.clone());
        let looked = tokio::task::spawn_blocking(move || {
            let found = if apps {
                look_once(&data, &repository)
            } else {
                latest(&repository).map(|release| (release, Looked::UpToDate(None)))
            };
            let updated = match (&found, &exe) {
                (Ok((release, _)), Some(exe)) => Some(install_newer(release, exe)),
                _ => None,
            };
            (found, updated)
        })
        .await;
        match looked {
            Ok((found, updated)) => {
                report(&found, update_self.is_some());
                if let Some(updated) = &updated {
                    report_self(updated);
                    if let (Ok(SelfUpdate::Installed(_)), Some((_, stop))) = (updated, &update_self)
                    {
                        RESTART.store(true, Ordering::SeqCst);
                        stop.notify_one();
                        return;
                    }
                }
            }
            Err(err) => eprintln!("vault-server: looking for updates failed: {err}"),
        }
        tokio::time::sleep(EVERY).await;
    }
}

/// The largest server program taken from a release.
const MAX_SERVER_BYTES: usize = 128 * 1024 * 1024;

/// The server's own program in a release for the platform this one runs on (the names the
/// release job gives them), or `None` where the release makes none.
pub fn server_program_name() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("vault-server-linux-x64"),
        ("linux", "aarch64") => Some("vault-server-linux-arm64"),
        ("windows", "x86_64") => Some("vault-server-windows-x64.exe"),
        _ => None,
    }
}

/// In a container the program comes with its image: a newer image is pulled, never a file
/// swapped inside it (it would be lost when the container is made again). The release's
/// Dockerfile sets `VAULT_SERVER_IN_CONTAINER`.
pub fn in_container() -> bool {
    std::env::var_os("VAULT_SERVER_IN_CONTAINER").is_some() || Path::new("/.dockerenv").exists()
}

/// What updating the server itself did.
#[derive(Debug, PartialEq, Eq)]
pub enum SelfUpdate {
    /// This server is the newest there is.
    NotNewer,
    /// A newer one is out, but this runs in a container: its image is pulled instead.
    InContainer(String),
    /// A newer one is out, without a program for this platform in its release.
    NoProgram(String),
    /// The newer program is in place of this one; it runs from the next start.
    Installed(String),
}

/// `serve --self-update` and `vault-server update`: when `release` (checked against the
/// release keys already) is newer than this server, its program for this platform is
/// downloaded, checked against the signed manifest (size and SHA-256), asked for its version,
/// and put in place of the running one at `exe` (the old one kept beside it as `….old…` until
/// the next update). Blocks.
pub fn install_newer(release: &Verified, exe: &Path) -> Result<SelfUpdate> {
    let version = release.version().to_owned();
    if !release.is_newer_than(env!("CARGO_PKG_VERSION")) {
        return Ok(SelfUpdate::NotNewer);
    }
    if in_container() {
        return Ok(SelfUpdate::InContainer(version));
    }
    let Some(name) = server_program_name() else {
        return Ok(SelfUpdate::NoProgram(version));
    };
    let Ok(package) = release.package(name, MAX_SERVER_BYTES) else {
        return Ok(SelfUpdate::NoProgram(version));
    };
    let bytes = fetch(&package.url, package.size, MAX_SERVER_BYTES)
        .with_context(|| format!("downloading the server {version}"))?;
    check_package(&bytes, package.size, &package.sha256)?;
    swap_in(exe, &bytes, &version)?;
    Ok(SelfUpdate::Installed(version))
}

/// `exe` with `tag` before its extension (`vault-server.new`, `vault-server.old.exe`): an
/// `.exe` keeps its extension, so Windows still runs it.
fn beside(exe: &Path, tag: &str) -> PathBuf {
    let stem = exe.file_stem().unwrap_or_default().to_string_lossy();
    let name = match exe.extension() {
        Some(extension) => format!("{stem}.{tag}.{}", extension.to_string_lossy()),
        None => format!("{stem}.{tag}"),
    };
    exe.with_file_name(name)
}

/// Writes `program` beside `exe`, checks that it runs and says `version`, then swaps the two
/// (a running program may be renamed on Linux and on Windows); puts the old one back when the
/// swap fails half way.
pub fn swap_in(exe: &Path, program: &[u8], version: &str) -> Result<()> {
    let old = beside(exe, "old");
    let parent = exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    builder.prefix(".vault-server-");
    if cfg!(windows) {
        builder.suffix(".exe");
    }
    let mut staged = builder
        .tempfile_in(parent)
        .context("staging the new server")?;
    staged
        .write_all(program)
        .context("writing the new server")?;
    staged
        .as_file()
        .sync_all()
        .context("flushing the new server")?;
    let new = staged.into_temp_path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))
            .context("making the new program runnable")?;
    }
    let said = std::process::Command::new(&new)
        .arg("--version")
        .output()
        .context("running the new program")?;
    ensure!(
        said.status.success(),
        "the new server exited with {}",
        said.status
    );
    let said = String::from_utf8_lossy(&said.stdout);
    if !said.split_whitespace().any(|word| word == version) {
        bail!(
            "the new program says {:?}, not version {version}",
            said.trim()
        );
    }
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old).with_context(|| format!("moving {} aside", exe.display()))?;
    if let Err(err) = new.persist(exe) {
        let _ = std::fs::rename(&old, exe);
        return Err(err).with_context(|| format!("putting the new program at {}", exe.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use vault_sync_wire::releases::testing::{TestKey, manifest_of};

    use super::*;

    /// `publish-app --manifest`: the release's own manifest for this very package, signed by a
    /// trusted key, or nothing is published.
    #[test]
    fn a_manifest_given_to_publish_app_is_checked_first() {
        let dir = tempfile::tempdir().unwrap();
        let key = TestKey::new();
        let package = b"PK\x03\x04 a test package";
        let name = releases::phone_package_name("1.2.3");
        let manifest = manifest_of("1.2.3", &[(&name, package)]);
        let path = dir.path().join("manifest.json");
        std::fs::write(&path, &manifest).unwrap();
        // No signature beside it.
        assert!(signed_manifest_with(&path, package, "1.2.3", &[&key.public()]).is_err());
        std::fs::write(
            dir.path().join("manifest.json.minisig"),
            key.sign_release(&manifest, "1.2.3"),
        )
        .unwrap();
        let signed = signed_manifest_with(&path, package, "1.2.3", &[&key.public()]).unwrap();
        assert_eq!(signed.manifest, manifest);
        // Another key, another package, another version.
        assert!(
            signed_manifest_with(&path, package, "1.2.3", &[&TestKey::new().public()]).is_err()
        );
        assert!(
            signed_manifest_with(&path, b"PK\x03\x04 another", "1.2.3", &[&key.public()]).is_err()
        );
        assert!(signed_manifest_with(&path, package, "1.2.4", &[&key.public()]).is_err());
        // Kept and handed on unchanged.
        let store = Store::open(dir.path()).unwrap();
        let published = store.publish_app(package, "1.2.3", Some(&signed)).unwrap();
        assert_eq!(published.manifest.as_deref(), Some(manifest.as_str()));
        assert_eq!(store.app_release().unwrap(), Some(published));
        assert!(
            check_package(
                package,
                package.len() as u64,
                &wire::hex(&Sha256::digest(package))
            )
            .is_ok()
        );
        assert!(check_package(package, package.len() as u64, &"0".repeat(64)).is_err());
    }
}
