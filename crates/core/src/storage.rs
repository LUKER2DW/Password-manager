//! Crash-safe file storage for vault files (spec: VAULT_FORMAT.md §6).

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::{Error, Result, Vault, format};

/// Reads a vault file.
pub fn read(path: &Path) -> Result<Vec<u8>> {
    Ok(fs::read(path)?)
}

/// What a file holds, in 32 bytes: compared before a save to notice that someone else wrote
/// the file since it was read (AGENTS.md §4.1, rule 7).
pub fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Writes `bytes` to `path` atomically:
/// 1. write and flush a new temporary file next to it (a fresh random name, created only if
///    nothing is there, so a file or link left in the folder is never written through),
/// 2. read the temporary file back and check that it holds exactly `bytes`,
/// 3. copy the current file (if any) to `<path>.bak`, as a new file in place of the old one,
/// 4. rename the temporary file over `path`.
///
/// A crash at any point leaves either the old or the new file intact.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    replace_after_verifying(
        path,
        bytes,
        |tmp| verify_written(tmp, bytes),
        || {
            if path.exists() {
                replace_backup(path)?;
            }
            Ok(())
        },
    )
}

/// [`write_atomic`], only while `path` still holds what was read from it (`expected`, its
/// [`fingerprint`]): someone else's save in the meantime is never written over (AGENTS.md
/// §4.1, rule 7).
///
/// The file is compared when the new bytes are already on disk, and once more right before
/// the rename, so the only moment left unchecked is the rename itself. The `.bak` copy is
/// made from the bytes compared, never from another writer's file.
///
/// # Errors
/// [`Error::FileChanged`](crate::Error::FileChanged) when the file holds anything else (or is
/// gone): nothing was written, and no temporary file is left.
pub fn write_atomic_if_unchanged(path: &Path, expected: &[u8; 32], bytes: &[u8]) -> Result<()> {
    write_checked(
        path,
        expected,
        bytes,
        |tmp| verify_written(tmp, bytes),
        |previous| write_backup(path, previous),
    )
}

/// Writes the bytes just produced by [`Vault::to_bytes`]. The temporary file must match
/// those bytes, authenticate with the vault key, and match the vault in memory before the
/// original or its backup is touched. With `expected`, the original is checked before it
/// is replaced, as in [`write_atomic_if_unchanged`]. Without `expected`, the destination
/// must be new. An upgrade keeps the previous encrypted bytes beside the vault.
pub fn write_vault(
    path: &Path,
    bytes: &[u8],
    vault: &Vault,
    expected: Option<&[u8; 32]>,
) -> Result<()> {
    write_vault_before_commit(path, bytes, vault, expected, || Ok(()))
}

/// Like [`write_vault`], but runs `before_commit` after verifying the staged file and
/// preparing any required backups. An error from the callback leaves the vault in
/// place. The callback must not write to the vault directory.
pub fn write_vault_before_commit(
    path: &Path,
    bytes: &[u8],
    vault: &Vault,
    expected: Option<&[u8; 32]>,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let authenticate = || {
        vault
            .check_saved_copy(bytes)
            .map_err(|_| Error::SaveVerification)
    };
    match expected {
        Some(expected) => write_checked(
            path,
            expected,
            bytes,
            |tmp| {
                verify_written(tmp, bytes)?;
                authenticate()
            },
            |previous| {
                preserve_before_upgrade(path, previous, bytes)?;
                write_backup(path, previous)?;
                before_commit()
            },
        ),
        None => write_new_verified(path, bytes, || {
            authenticate()?;
            before_commit()
        }),
    }
}

/// [`write_atomic_if_unchanged`], with a check of the staged file and a backup of the old one.
fn write_checked(
    path: &Path,
    expected: &[u8; 32],
    bytes: &[u8],
    verify: impl FnOnce(&Path) -> Result<()>,
    backup: impl FnOnce(&[u8]) -> Result<()>,
) -> Result<()> {
    let still = || -> Result<Vec<u8>> {
        let now = match fs::read(path) {
            Ok(now) => now,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(crate::Error::FileChanged);
            }
            Err(err) => return Err(err.into()),
        };
        if fingerprint(&now) != *expected {
            return Err(crate::Error::FileChanged);
        }
        Ok(now)
    };
    replace_after_verifying(path, bytes, verify, || {
        let lock = lock_vault_directory(path)?;
        let current = still()?;
        backup(&current)?;
        still()?;
        Ok(lock)
    })
}

/// Writers in the same vault directory share this lock. Keep the empty lock file in place
/// so that waiting writers always acquire the same file.
fn lock_vault_directory(path: &Path) -> Result<File> {
    let lock_path = parent_directory(path).join(".vault-write.lock");
    if let Ok(meta) = lock_path.symlink_metadata()
        && !is_plain_file(&meta)
    {
        return Err(io::Error::other("the vault write lock is not a regular file").into());
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ_WRITE: u32 = 3;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options
            .share_mode(FILE_SHARE_READ_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(lock_path)?;
    if !is_plain_file(&file.metadata()?) {
        return Err(io::Error::other("the vault write lock is not a regular file").into());
    }
    file.lock()?;
    Ok(file)
}

/// Flushes and checks a copy before publishing it at a new name. An occupied destination
/// is left alone.
pub fn write_new_copy(path: &Path, bytes: &[u8]) -> Result<()> {
    write_new_verified(path, bytes, || Ok(()))
}

fn write_new_verified(
    path: &Path,
    bytes: &[u8],
    verify: impl FnOnce() -> Result<()>,
) -> Result<()> {
    match path.symlink_metadata() {
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists).into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let mut staged = tempfile::Builder::new()
        .prefix(".vault-copy-")
        .suffix(".tmp")
        .tempfile_in(parent_directory(path))?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    verify_written(staged.path(), bytes)?;
    verify()?;
    // The published file's handle closes at the end of this statement, before the directory
    // is synced.
    staged.persist_noclobber(path).map_err(|err| err.error)?;
    // Publication has succeeded. A directory-sync error must not make a caller treat an
    // existing vault or kit as an uncommitted write.
    let _ = sync_copy_directory(path);
    Ok(())
}

fn preserve_before_upgrade(path: &Path, previous: &[u8], bytes: &[u8]) -> Result<()> {
    // A corrupt file cannot be upgraded. The ordinary backup path still preserves its
    // bytes when a caller deliberately replaces it.
    let Ok(old) = format::parse(previous) else {
        return Ok(());
    };
    if old.version == format::FORMAT_VERSION {
        return Ok(());
    }
    let new = format::parse(bytes)?;
    if old.version >= new.version || old.header.vault_id != new.header.vault_id {
        return Ok(());
    }

    let mut name = path.file_stem().unwrap_or_default().to_os_string();
    name.push(format!(".v{}", old.version));
    let snapshot = sibling(&path.with_file_name(&name), "vault");
    match keep_snapshot(&snapshot, previous) {
        Ok(()) => Ok(()),
        // If a different copy already occupies that name, keep both. The digest makes a
        // retry after an interrupted save use the same name for the same vault file.
        Err(Error::Io(err))
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) =>
        {
            let digest = crate::vault::hex(&fingerprint(previous)[..16]);
            name.push(format!(".{digest}.vault"));
            keep_snapshot(&path.with_file_name(name), previous)
        }
        Err(err) => Err(err),
    }
}

fn keep_snapshot(path: &Path, bytes: &[u8]) -> Result<()> {
    match write_new_copy(path, bytes) {
        Err(Error::Io(err)) if err.kind() == io::ErrorKind::AlreadyExists => {
            if !is_plain_file(&path.symlink_metadata()?) {
                return Err(err.into());
            }
            verify_written(path, bytes)?;
            sync_copy_directory(path)
        }
        result => result,
    }
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(unix)]
fn sync_copy_directory(path: &Path) -> Result<()> {
    match File::open(parent_directory(path))?.sync_all() {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(not(unix))]
fn sync_copy_directory(_: &Path) -> Result<()> {
    Ok(())
}

/// Removes this vault's pre-upgrade copies when the user removes it from a device.
/// Names and vault header IDs scope the removal to that vault's copies.
pub fn remove_upgrade_copies(path: &Path, vault_id: &str) -> Result<()> {
    let mut prefix = path.file_stem().unwrap_or_default().to_os_string();
    prefix.push(".v");
    let mut result = Ok(());
    for entry in fs::read_dir(parent_directory(path))? {
        let removed = (|| -> Result<()> {
            let entry = entry?;
            let name = entry.file_name();
            let Some(version) = snapshot_version(&name, &prefix) else {
                return Ok(());
            };
            if !is_plain_file(&entry.path().symlink_metadata()?) {
                return Ok(());
            }
            let bytes = fs::read(entry.path())?;
            if let Ok(parsed) = format::parse(&bytes)
                && parsed.version == version
                && crate::vault::hex(&parsed.header.vault_id) == vault_id
            {
                fs::remove_file(entry.path())?;
            }
            Ok(())
        })();
        if let Err(err) = removed
            && !matches!(&err, Error::Io(io) if io.kind() == io::ErrorKind::NotFound)
        {
            result = Err(err);
        }
    }
    result
}

fn is_plain_file(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    meta.is_file()
}

fn snapshot_version(name: &std::ffi::OsStr, prefix: &std::ffi::OsStr) -> Option<u16> {
    let tail = name
        .as_encoded_bytes()
        .strip_prefix(prefix.as_encoded_bytes())?;
    let tail = std::str::from_utf8(tail).ok()?.strip_suffix(".vault")?;
    let version = if let Some((version, digest)) = tail.split_once('.') {
        if digest.len() != 32 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        version
    } else {
        tail
    };
    if !version.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    version.parse().ok()
}

fn replace_after_verifying<T>(
    path: &Path,
    bytes: &[u8],
    verify: impl FnOnce(&Path) -> Result<()>,
    before_rename: impl FnOnce() -> Result<T>,
) -> Result<()> {
    let tmp = temp_path(path)?;
    let file = create_new(&tmp)?;
    let result = (|| -> Result<()> {
        write_and_flush(file, bytes)?;
        verify(&tmp)?;
        let _commit = before_rename()?;
        fs::rename(&tmp, path)?;
        let _ = sync_copy_directory(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Location of the previous generation kept by [`write_atomic`].
pub fn backup_path(path: &Path) -> PathBuf {
    sibling(path, "bak")
}

fn create_new(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn write_and_flush(mut file: File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

/// Compare incrementally, so the check needs no second allocation the size of the vault.
fn verify_written(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::open(path)?;
    let mut buffer = Zeroizing::new([0; 16 * 1024]);
    for expected in bytes.chunks(buffer.len()) {
        let actual = &mut buffer[..expected.len()];
        file.read_exact(actual)?;
        if actual != expected {
            return Err(read_back_mismatch());
        }
    }
    if has_trailing_bytes(&mut file)? {
        return Err(read_back_mismatch());
    }
    Ok(())
}

fn has_trailing_bytes(file: &mut File) -> io::Result<bool> {
    let mut extra = Zeroizing::new([0; 1]);
    file.read(&mut extra[..]).map(|read| read != 0)
}

fn read_back_mismatch() -> Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "temporary file read-back differs",
    )
    .into()
}

/// Stages the current file before atomically replacing `<path>.bak`.
fn replace_backup(path: &Path) -> Result<()> {
    let backup = backup_path(path);
    let mut to = tempfile::NamedTempFile::new_in(parent_directory(&backup))?;
    let mut from = File::open(path)?;
    io::copy(&mut from, &mut to)?;
    to.as_file().sync_all()?;
    to.persist(backup).map_err(|err| err.error)?;
    Ok(())
}

/// Stages and verifies the previous bytes before replacing `<path>.bak`.
fn write_backup(path: &Path, bytes: &[u8]) -> Result<()> {
    let backup = backup_path(path);
    replace_after_verifying(&backup, bytes, |tmp| verify_written(tmp, bytes), || Ok(()))
}

/// `<file>.<random>.tmp` next to `path`.
fn temp_path(path: &Path) -> Result<PathBuf> {
    let random: [u8; 6] = crate::random::array()?;
    let tag: String = random.iter().map(|b| format!("{b:02x}")).collect();
    Ok(sibling(path, &format!("{tag}.tmp")))
}

fn sibling(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(extension);
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != ".vault-write.lock")
            .collect();
        names.sort();
        names
    }

    #[test]
    fn writes_and_keeps_one_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");

        write_atomic(&path, b"first").unwrap();
        assert_eq!(read(&path).unwrap(), b"first");
        assert!(!backup_path(&path).exists());

        write_atomic(&path, b"second").unwrap();
        assert_eq!(read(&path).unwrap(), b"second");
        assert_eq!(read(&backup_path(&path)).unwrap(), b"first");

        write_atomic(&path, b"third").unwrap();
        assert_eq!(read(&backup_path(&path)).unwrap(), b"second");
        // Nothing temporary is left behind.
        assert_eq!(names(dir.path()), ["my.vault", "my.vault.bak"]);
    }

    #[test]
    fn a_file_left_at_the_old_temporary_name_is_not_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let planted = sibling(&path, "tmp");
        fs::write(&planted, b"someone else's").unwrap();

        write_atomic(&path, b"vault").unwrap();
        assert_eq!(read(&path).unwrap(), b"vault");
        assert_eq!(read(&planted).unwrap(), b"someone else's");
    }

    #[test]
    fn a_read_back_failure_keeps_the_vault_and_its_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        write_atomic(&path, b"first").unwrap();
        write_atomic(&path, b"second").unwrap();

        let bytes = vec![42; 32 * 1024 + 1];
        let truncated = &bytes[..bytes.len() - 1];
        let mut altered = bytes.clone();
        *altered.last_mut().unwrap() = 0;
        let mut extended = bytes.clone();
        extended.push(0);
        for (bad, kind) in [
            (truncated, io::ErrorKind::UnexpectedEof),
            (&altered, io::ErrorKind::InvalidData),
            (&extended, io::ErrorKind::InvalidData),
        ] {
            let result = replace_after_verifying(
                &path,
                &bytes,
                |tmp| {
                    fs::write(tmp, bad)?;
                    verify_written(tmp, &bytes)
                },
                || replace_backup(&path),
            );
            assert!(matches!(result, Err(crate::Error::Io(err)) if err.kind() == kind));
            assert_eq!(read(&path).unwrap(), b"second");
            assert_eq!(read(&backup_path(&path)).unwrap(), b"first");
            assert_eq!(names(dir.path()), ["my.vault", "my.vault.bak"]);
        }

        write_atomic(&path, &bytes).unwrap();
        assert_eq!(read(&path).unwrap(), bytes);
        assert_eq!(read(&backup_path(&path)).unwrap(), b"second");
    }

    #[test]
    fn a_new_vault_preserves_a_destination_published_during_staging() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        let result = write_new_verified(&path, b"my copy", || {
            fs::write(&path, b"other copy")?;
            Ok(())
        });
        assert!(
            matches!(result, Err(Error::Io(err)) if err.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(read(&path).unwrap(), b"other copy");
        assert_eq!(names(dir.path()), ["test.vault"]);
    }

    #[test]
    fn competing_saves_from_the_same_revision_commit_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        fs::write(&path, b"first").unwrap();
        let expected = fingerprint(b"first");
        let ready = std::sync::Barrier::new(2);
        let save = |bytes: &[u8]| {
            write_checked(
                &path,
                &expected,
                bytes,
                |tmp| {
                    verify_written(tmp, bytes)?;
                    ready.wait();
                    Ok(())
                },
                |previous| write_backup(&path, previous),
            )
        };
        let (a, b) = std::thread::scope(|scope| {
            let other = scope.spawn(|| save(b"one"));
            let b = save(b"two");
            (other.join().unwrap(), b)
        });
        let committed = match (a, b) {
            (Ok(()), Err(Error::FileChanged)) => b"one",
            (Err(Error::FileChanged), Ok(())) => b"two",
            result => panic!("{result:?}"),
        };
        assert_eq!(read(&path).unwrap(), committed);
        assert_eq!(read(&backup_path(&path)).unwrap(), b"first");
    }

    #[cfg(windows)]
    #[test]
    fn a_file_locked_against_replacement_keeps_its_contents() {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 1;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        write_atomic(&path, b"previous").unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        let expected = fingerprint(b"previous");
        assert!(matches!(
            write_atomic_if_unchanged(&path, &expected, b"next"),
            Err(Error::Io(_))
        ));
        assert_eq!(read(&path).unwrap(), b"previous");
        assert_eq!(read(&backup_path(&path)).unwrap(), b"previous");
        assert_eq!(names(dir.path()), ["test.vault", "test.vault.bak"]);
        drop(held);
        write_atomic_if_unchanged(&path, &expected, b"next").unwrap();
        assert_eq!(read(&path).unwrap(), b"next");
    }

    #[test]
    fn a_conditional_write_never_replaces_another_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        write_atomic(&path, b"first").unwrap();
        write_atomic(&path, b"as read").unwrap();
        let read = fingerprint(b"as read");

        // Saved by someone else before the write: refused, nothing touched.
        fs::write(&path, b"saved elsewhere").unwrap();
        let refused = write_atomic_if_unchanged(&path, &read, b"mine");
        assert!(matches!(refused, Err(crate::Error::FileChanged)));
        assert_eq!(read_back(&path), b"saved elsewhere");
        assert_eq!(read_back(&backup_path(&path)), b"first");
        assert_eq!(names(dir.path()), ["my.vault", "my.vault.bak"]);

        // Saved by someone else while the new file was being written, right before the
        // rename: still refused, their save stays.
        fs::write(&path, b"as read").unwrap();
        let refused = write_checked(
            &path,
            &read,
            b"mine",
            |tmp| verify_written(tmp, b"mine"),
            |previous| {
                write_backup(&path, previous)?;
                Ok(fs::write(&path, b"saved meanwhile")?)
            },
        );
        assert!(matches!(refused, Err(crate::Error::FileChanged)));
        assert_eq!(read_back(&path), b"saved meanwhile");
        assert_eq!(names(dir.path()), ["my.vault", "my.vault.bak"]);

        // A file that is gone counts as changed (it is not created).
        let missing = dir.path().join("gone.vault");
        assert!(matches!(
            write_atomic_if_unchanged(&missing, &read, b"mine"),
            Err(crate::Error::FileChanged)
        ));
        assert!(!missing.exists());

        // Unchanged: written, the backup is what was read.
        fs::write(&path, b"as read").unwrap();
        write_atomic_if_unchanged(&path, &read, b"mine").unwrap();
        assert_eq!(read_back(&path), b"mine");
        assert_eq!(read_back(&backup_path(&path)), b"as read");
        assert_eq!(names(dir.path()), ["my.vault", "my.vault.bak"]);
    }

    fn read_back(path: &Path) -> Vec<u8> {
        read(path).unwrap()
    }

    #[test]
    fn the_fingerprint_follows_the_bytes() {
        assert_eq!(fingerprint(b"a"), fingerprint(b"a"));
        assert_ne!(fingerprint(b"a"), fingerprint(b"b"));
    }
}
