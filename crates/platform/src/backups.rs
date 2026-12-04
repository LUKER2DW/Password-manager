//! Local, encrypted vault copies saved under the app's directory.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use vault_core::{Vault, storage};

const RECENT: usize = 10;
const DAYS: i64 = 30;
const MONTHS: i64 = 12;
const MILLIS_PER_DAY: u64 = 86_400_000;

/// Removes this device's automatic backups when the app removes a vault from the device.
pub fn remove(vault_id: &str) -> Result<()> {
    remove_in(&crate::paths::app_dir()?, vault_id)
}

fn remove_in(app_dir: &Path, vault_id: &str) -> Result<()> {
    ensure!(
        vault_id.len() == 32 && vault_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid vault ID"
    );
    let root = app_dir.join("backups");
    let dir = root.join(vault_id);
    if !directory_exists(&root)? {
        return Ok(());
    }
    let _lock = lock(&root)?;
    if !directory_exists(&dir)? {
        return Ok(());
    }
    erase_entries(&dir, |name| {
        parse_name(name).is_some() || is_staged_backup(name)
    })
    .context("removing encrypted backups")?;
    match fs::remove_dir(&dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn erase_entries(dir: &Path, select: impl Fn(&std::ffi::OsStr) -> bool) -> io::Result<()> {
    let mut result = Ok(());
    for entry in fs::read_dir(dir)? {
        let removed = entry.and_then(|entry| {
            if !select(&entry.file_name()) {
                return Ok(());
            }
            let path = entry.path();
            #[cfg(windows)]
            {
                use std::os::windows::fs::FileTypeExt;
                let meta = path.symlink_metadata()?;
                if meta.file_type().is_symlink_dir()
                    || (meta.is_dir() && crate::files::is_link(&meta))
                {
                    return fs::remove_dir(path);
                }
            }
            fs::remove_file(path)
        });
        if let Err(err) = removed
            && err.kind() != io::ErrorKind::NotFound
        {
            result = Err(err);
        }
    }
    result
}

/// Keeps the bytes of a successful, verified save in the app's local data folder. The
/// caller reports an archive error separately: the vault file has already been saved.
pub fn record(vault_id: &str, bytes: &[u8]) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let millis = u64::try_from(now.as_millis())?;
    record_at(&crate::paths::app_dir()?, vault_id, bytes, millis)
}

fn record_at(app_dir: &Path, vault_id: &str, bytes: &[u8], millis: u64) -> Result<()> {
    ensure!(
        Vault::inspect(bytes)?.id_hex == vault_id,
        "backup belongs to another vault"
    );
    fs::create_dir_all(app_dir).context("creating the app folder")?;
    let root = app_dir.join("backups");
    create_directory(&root)?;
    // The lock covers numbering, publishing and pruning. The operating system releases it
    // if a process stops during the operation.
    let _lock = lock(&root)?;
    let dir = root.join(vault_id);
    create_directory(&dir)?;
    let cleanup = erase_entries(&dir, is_staged_backup);
    let mut generations = generations(&dir)?;
    let number = generations.first().map_or(0, |copy| copy.number);
    let number = number
        .checked_add(1)
        .context("backup number is out of range")?;
    let path = dir.join(format!("{number:020}-{millis:020}.vault"));
    match path.symlink_metadata() {
        Ok(_) => anyhow::bail!("the backup file already exists"),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    storage::write_atomic(&path, bytes).context("writing the encrypted backup")?;
    generations.insert(
        0,
        Generation {
            path,
            number,
            millis,
        },
    );
    prune(&generations, millis).context("pruning encrypted backups")?;
    cleanup.context("removing an incomplete backup")
}

fn create_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    let created = {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    };
    #[cfg(not(unix))]
    let created = fs::create_dir(path);
    match created {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            ensure!(directory_exists(path)?, "backup directory disappeared");
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn directory_exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                meta.is_dir() && !crate::files::is_link(&meta),
                "invalid backup directory"
            );
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn lock(dir: &Path) -> Result<File> {
    let path = dir.join(".lock");
    match path.symlink_metadata() {
        Ok(meta) => ensure!(
            meta.is_file() && !crate::files::is_link(&meta),
            "invalid backup lock"
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.try_lock().context("locking the backup directory")?;
    Ok(file)
}

struct Generation {
    path: PathBuf,
    number: u64,
    millis: u64,
}

fn generations(dir: &Path) -> io::Result<Vec<Generation>> {
    let mut copies = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some((number, millis)) = parse_name(&name) else {
            continue;
        };
        let meta = entry.path().symlink_metadata()?;
        if meta.is_file() && !crate::files::is_link(&meta) {
            copies.push(Generation {
                path: entry.path(),
                number,
                millis,
            });
        }
    }
    copies.sort_unstable_by(|a, b| b.number.cmp(&a.number).then(b.millis.cmp(&a.millis)));
    Ok(copies)
}

fn parse_name(name: &std::ffi::OsStr) -> Option<(u64, u64)> {
    let (number, millis) = name.to_str()?.strip_suffix(".vault")?.split_once('-')?;
    if number.len() != 20
        || millis.len() != 20
        || !number
            .bytes()
            .chain(millis.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((number.parse().ok()?, millis.parse().ok()?))
}

fn is_staged_backup(name: &std::ffi::OsStr) -> bool {
    let Some((base, random)) = name
        .to_str()
        .and_then(|name| name.strip_suffix(".tmp"))
        .and_then(|name| name.rsplit_once('.'))
    else {
        return false;
    };
    random.len() == 12
        && random.bytes().all(|byte| byte.is_ascii_hexdigit())
        && parse_name(std::ffi::OsStr::new(base)).is_some()
}

fn utc_day(millis: u64) -> i64 {
    (millis / MILLIS_PER_DAY) as i64
}

fn month_index(day: i64) -> i64 {
    let (year, month, _) = crate::kit_pdf::civil_from_days(day);
    year * 12 + i64::from(month)
}

fn prune(copies: &[Generation], now: u64) -> io::Result<()> {
    // A clock moved back cannot make the saved history fall outside both windows.
    let latest = copies.iter().map(|copy| copy.millis).max().unwrap_or(now);
    let today = utc_day(now.max(latest));
    let this_month = month_index(today);
    let mut days = BTreeSet::new();
    let mut months = BTreeSet::new();
    let mut result = Ok(());
    for (index, copy) in copies.iter().enumerate() {
        let day = utc_day(copy.millis);
        let month = month_index(day);
        let daily = (0..DAYS).contains(&(today - day)) && days.insert(day);
        let monthly =
            day <= today && (0..MONTHS).contains(&(this_month - month)) && months.insert(month);
        if index >= RECENT
            && !daily
            && !monthly
            && let Err(err) = fs::remove_file(&copy.path)
        {
            result = Err(err);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{ItemData, KdfParams, SecretKey, Unlock};

    #[test]
    fn keeps_recent_daily_and_monthly_saves_that_open_independently() {
        let dir = tempfile::tempdir().unwrap();
        let secret_key = SecretKey::generate().unwrap();
        let mut vault = Vault::create(
            "test password",
            &secret_key,
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let id = vault
            .add_item(&ItemData::login("Test login", "test", "test password", ""))
            .unwrap();
        let copies = dir.path().join("backups").join(vault.id_hex());
        let old = 50 * 365 * MILLIS_PER_DAY;
        let today = old + 400 * MILLIS_PER_DAY;
        let mut saved = Vec::new();
        let times = [
            old,
            old + 60 * MILLIS_PER_DAY,
            today - 36 * MILLIS_PER_DAY,
            today - 29 * MILLIS_PER_DAY,
            today - 6 * MILLIS_PER_DAY,
        ];
        for millis in times.into_iter().chain((0..12).map(|i| today + i)) {
            let bytes = vault.to_bytes().unwrap();
            record_at(dir.path(), &vault.id_hex(), &bytes, millis).unwrap();
            saved.push(bytes);
        }

        let retained = generations(&copies).unwrap();
        let numbers: Vec<_> = retained.iter().map(|copy| copy.number).collect();
        assert_eq!(numbers, [17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 5, 4, 2]);
        let older = storage::read(&retained.last().unwrap().path).unwrap();
        assert_eq!(older, saved[1]);
        let restored = Vault::open(
            &older,
            Unlock::Password {
                password: "test password",
                secret_key: &secret_key,
            },
        )
        .unwrap();
        assert_eq!(restored.revision(), 2);
        assert_eq!(restored.get_item(&id).unwrap().title, "Test login");

        let staged =
            copies.join("00000000000000000018-00000000000000000000.vault.000000000000.tmp");
        fs::write(&staged, &older).unwrap();
        let bytes = vault.to_bytes().unwrap();
        record_at(dir.path(), &vault.id_hex(), &bytes, old).unwrap();
        let numbers: Vec<_> = generations(&copies)
            .unwrap()
            .iter()
            .map(|copy| copy.number)
            .collect();
        assert_eq!(numbers, [18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 5, 4, 2]);
        assert!(!staged.exists());
        fs::write(&staged, &older).unwrap();
        let unrelated = copies.join("notes.txt");
        fs::write(&unrelated, "test note").unwrap();
        remove_in(dir.path(), &vault.id_hex()).unwrap();
        remove_in(dir.path(), &vault.id_hex()).unwrap();
        assert!(generations(&copies).unwrap().is_empty());
        assert!(!staged.exists());
        assert!(unrelated.is_file());
    }

    #[test]
    fn rejects_a_vaults_copy_in_another_vaults_archive() {
        let dir = tempfile::tempdir().unwrap();
        let secret_key = SecretKey::generate().unwrap();
        let kdf = KdfParams::minimum().unwrap();
        let mut one = Vault::create("test password", &secret_key, None, kdf.clone()).unwrap();
        let other = Vault::create("test password", &secret_key, None, kdf).unwrap();
        let bytes = one.to_bytes().unwrap();
        assert!(record_at(dir.path(), &other.id_hex(), &bytes, 0).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
