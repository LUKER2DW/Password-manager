//! Opens generated sync paths relative to a selected folder. The network share can
//! change while a copy is read or written, so each operation keeps its directory identity.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    path::Path,
};

#[cfg(windows)]
use std::{fs, path::PathBuf};

pub(super) struct Directory {
    #[cfg(unix)]
    file: File,
    #[cfg(windows)]
    path: PathBuf,
    #[cfg(windows)]
    _folders: Vec<File>,
}

/// Finds the selected folder or its closest existing parent. Missing components must be
/// created from that directory down, while validating each new directory as it is opened.
#[cfg(any(unix, windows))]
fn open_existing<T>(
    mut path: &Path,
    create: bool,
    mut open: impl FnMut(&Path) -> io::Result<T>,
) -> io::Result<(T, Vec<&OsStr>)> {
    let mut missing = Vec::new();
    loop {
        let directory = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        match open(directory) {
            Ok(opened) => return Ok((opened, missing)),
            Err(err) if create && err.kind() == io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                    return Err(err);
                };
                missing.push(name);
                path = parent;
            }
            Err(err) => return Err(err),
        }
    }
}

impl Directory {
    #[cfg(unix)]
    pub(super) fn open(devices: &Path, create: bool) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags, mkdirat, open, openat};

        let vault = devices.parent().expect("vault directory");
        let selected = vault.parent().expect("selected sync directory");
        let name = vault.file_name().expect("vault id");
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let (mut root, missing) = open_existing(selected, create, |path| {
            open(path, flags, Mode::empty()).map_err(io::Error::from)
        })?;
        let open_child = |parent: &rustix::fd::OwnedFd, name: &OsStr| {
            if create {
                match mkdirat(parent, name, Mode::RWXU) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(err) => return Err(err.into()),
                }
            }
            match openat(parent, name, flags | OFlags::NOFOLLOW, Mode::empty()) {
                Ok(child) => Ok(child),
                Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the sync path contains a link or another non-directory entry",
                )),
                Err(err) => Err(err.into()),
            }
        };
        for name in missing.into_iter().rev() {
            root = open_child(&root, name)?;
        }
        let vault = open_child(&root, name)?;
        let file = open_child(&vault, OsStr::new("devices"))?.into();
        Ok(Self { file })
    }

    #[cfg(windows)]
    pub(super) fn open(devices: &Path, create: bool) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };

        fn pin(path: &Path) -> io::Result<File> {
            let file = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            let meta = file.metadata()?;
            if crate::files::is_link(&meta) || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the sync path contains a link or another non-directory entry",
                ));
            }
            Ok(file)
        }

        let vault = devices.parent().expect("vault directory");
        let selected = vault.parent().expect("selected sync directory");
        let (mut base, missing) = open_existing(selected, create, Path::canonicalize)?;
        let ancestors: Vec<_> = base.ancestors().filter(|p| p.has_root()).collect();
        let mut folders = Vec::with_capacity(ancestors.len() + missing.len() + 2);
        // Pins exclude FILE_SHARE_DELETE for the entire operation. Validate from the
        // volume or share root down so a descendant can't be redirected through a new junction.
        for parent in ancestors.into_iter().rev() {
            folders.push(pin(parent)?);
        }
        let name = vault.file_name().expect("vault id");
        for part in missing
            .into_iter()
            .rev()
            .chain([name, OsStr::new("devices")])
        {
            base.push(part);
            if create {
                match fs::create_dir(&base) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err),
                }
            }
            folders.push(pin(&base)?);
        }
        Ok(Self {
            path: base,
            _folders: folders,
        })
    }

    #[cfg(not(any(unix, windows)))]
    pub(super) fn open(_: &Path, _: bool) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no safe folder access on this platform",
        ))
    }

    pub(super) fn read_file(&self, name: &OsStr) -> io::Result<File> {
        let file = self.open_file(name, false)?;
        let meta = file.metadata()?;
        if crate::files::is_link(&meta) || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a regular vault copy",
            ));
        }
        Ok(file)
    }

    pub(super) fn create_file(&self, name: &OsStr) -> io::Result<File> {
        self.open_file(name, true)
    }

    #[cfg(unix)]
    fn open_file(&self, name: &OsStr, create: bool) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags, openat};

        let access = if create {
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL
        } else {
            OFlags::RDONLY
        };
        Ok(openat(
            &self.file,
            name,
            access | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )?
        .into())
    }

    #[cfg(windows)]
    fn open_file(&self, name: &OsStr, create: bool) -> io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        fs::OpenOptions::new()
            .read(!create)
            .write(create)
            .create_new(create)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path.join(name))
    }

    #[cfg(unix)]
    pub(super) fn names(&self) -> io::Result<Vec<OsString>> {
        use std::os::unix::ffi::OsStrExt as _;

        let mut entries = Vec::new();
        for entry in rustix::fs::Dir::read_from(&self.file)?.take(4097) {
            let entry = entry?;
            if entries.len() == 4096 {
                return Err(io::Error::other("too many entries in the sync folder"));
            }
            entries.push(OsStr::from_bytes(entry.file_name().to_bytes()).to_os_string());
        }
        Ok(entries)
    }

    #[cfg(windows)]
    pub(super) fn names(&self) -> io::Result<Vec<OsString>> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(&self.path)?.take(4097) {
            if entries.len() == 4096 {
                return Err(io::Error::other("too many entries in the sync folder"));
            }
            entries.push(entry?.file_name());
        }
        Ok(entries)
    }

    #[cfg(unix)]
    pub(super) fn replace(&self, source: &OsStr, destination: &OsStr) -> io::Result<()> {
        rustix::fs::renameat(&self.file, source, &self.file, destination)?;
        Ok(())
    }

    #[cfg(windows)]
    pub(super) fn replace(&self, source: &OsStr, destination: &OsStr) -> io::Result<()> {
        fs::rename(self.path.join(source), self.path.join(destination))
    }

    #[cfg(unix)]
    pub(super) fn remove(&self, name: &OsStr) -> io::Result<()> {
        rustix::fs::unlinkat(&self.file, name, rustix::fs::AtFlags::empty())?;
        Ok(())
    }

    #[cfg(windows)]
    pub(super) fn remove(&self, name: &OsStr) -> io::Result<()> {
        fs::remove_file(self.path.join(name))
    }
}
