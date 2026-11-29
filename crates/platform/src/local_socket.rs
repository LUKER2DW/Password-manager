//! A Unix socket that only this user reaches: where the `vault` command's agent listens while a
//! vault is unlocked for a while (`vault unlock`, docs/CLI.md, THREAT_MODEL.md §2.4).
//!
//! The socket lives in `$XDG_RUNTIME_DIR/vault/` (a folder of this user's, 0700, on a tmpfs the
//! system empties at sign-out), is itself 0600, and every connection is checked with the
//! kernel's word for who is at the other end (`SO_PEERCRED`): another user's process is turned
//! away before it can say anything, even root's (root can read the agent's memory anyway).
//! Without `XDG_RUNTIME_DIR` there is no agent: a shared `/tmp` is never used.

use std::{
    io,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command},
};

/// `$XDG_RUNTIME_DIR/vault`, or `None` when the session has no runtime folder.
pub fn runtime_dir() -> Option<PathBuf> {
    let base = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    base.is_absolute().then(|| base.join("vault"))
}

/// This process's user id.
pub fn uid() -> u32 {
    // SAFETY: getuid takes nothing and always succeeds.
    #[allow(unsafe_code)]
    unsafe {
        libc::getuid()
    }
}

/// Makes `dir` this user's alone (0700), or checks one that is there: a folder (not a link),
/// owned by this user, closed to everyone else.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} isn't a folder of this user's alone (mode 0700)",
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Listens at `path`, whose folder [`private_dir`] made: a socket left by an agent that ended
/// is replaced, the new one is 0600.
pub fn listen(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        private_dir(dir)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            // Another agent may still be there: never two for one vault.
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "an agent already listens for this vault",
                ));
            }
            std::fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} is there and isn't a socket", path.display()),
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// The user id of the process at the other end of `stream`, as the kernel says.
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    imp::peer_uid(stream)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::{io, os::fd::AsRawFd, os::unix::net::UnixStream};

    pub(super) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` and `len` outlive the call, and `len` holds the size of `cred`, which
        // is what SO_PEERCRED writes.
        #[allow(unsafe_code)]
        let done = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &raw mut len,
            )
        };
        if done != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod imp {
    use std::{io, os::fd::AsRawFd, os::unix::net::UnixStream};

    pub(super) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
        let (mut uid, mut gid) = (u32::MAX, u32::MAX);
        // SAFETY: both out-parameters outlive the call.
        #[allow(unsafe_code)]
        let done = unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) };
        if done != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

/// Starts `command` in a session of its own, away from the terminal: closing the terminal or
/// the SSH connection doesn't end it (no SIGHUP), and it has no terminal to read from.
pub fn spawn_detached(command: &mut Command) -> io::Result<Child> {
    // SAFETY: the closure runs in the child between fork and exec, where only
    // async-signal-safe calls are allowed: setsid is one, and nothing is allocated.
    #[allow(unsafe_code)]
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_user_gets_in() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault").join("agent.sock");
        let listener = listen(&path).unwrap();
        let mode = std::fs::metadata(path.parent().unwrap()).unwrap().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        // A second agent for the same socket is refused while the first listens.
        assert_eq!(listen(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        let client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert_eq!(peer_uid(&server).unwrap(), uid());
        drop((client, server, listener));
        // Left behind by an agent that ended: replaced.
        listen(&path).unwrap();
    }

    #[test]
    fn a_folder_open_to_others_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            private_dir(&open).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
