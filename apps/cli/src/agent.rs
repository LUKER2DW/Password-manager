//! The agent behind `vault unlock`: a small process of this user's that holds one vault open for
//! a while, so commands don't ask for the master password each time (THREAT_MODEL.md §2.4,
//! docs/CLI.md "Sessions").
//!
//! - `vault unlock` opens the vault here as any command does (every check of an unlock), seals
//!   the vault key under a fresh random secret (`Vault::seal_for_device`, the quick unlock's
//!   construction) and hands secret and sealed key to the agent over a pipe, never a file, an
//!   argument or the environment. The agent opens the vault with them (no second password
//!   hashing) and keeps them in memory only.
//! - Linux and other Unix systems: it listens on `$XDG_RUNTIME_DIR/vault/agent-<vault id>.sock`
//!   (0600 in a 0700 folder) and answers only processes of the same user (`SO_PEERCRED`). Its
//!   process is not dumpable: no core file, no ptrace or `/proc/<pid>/mem` by other programs of
//!   the user.
//! - Windows: it listens on the named pipe `vault-cli-agent-<user SID>-<vault id>`, whose
//!   access list lets in the signed-in user alone, with remote clients refused, and the name
//!   taken by the agent first (a program holding it already makes `vault unlock` fail). It
//!   answers only the same `vault.exe` as its own (the client's process checked by its path),
//!   and the command talks only to a pipe that program serves. Its process is closed to other
//!   programs of the user (`process::protect_memory`), and the vault key stays encrypted between
//!   uses (the key shield). It ends when Windows locks, another user takes the console, the user
//!   signs out or the computer sleeps, as the desktop app locks.
//! - It answers reads (items, values of references, the item lock's check) and, unless started
//!   with `--read-only`, the changes of `vault add`, `vault edit` and `vault rm` (to the trash).
//!   Everything about keys, the master password, recovery, the kit, the keyfile, imports, sync
//!   and deleting for good still opens the vault with the master password.
//! - It ends after the idle time (10 minutes unless `--timeout` says), on `vault lock` and
//!   `vault forget`, when the vault file goes away, when the vault no longer opens with the
//!   sealed key (the master password changed) and when the file turns out older than one this
//!   device has seen; its memory is wiped as it ends (the wiping allocator).
//! - A changed vault file (a sync, another command) is read again on the next request; a
//!   change is written only over the file it was made on (`changed_outside`).

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use vault_core::{ItemData, Vault, storage};
use vault_platform::{
    DeviceState, RollbackStatus,
    cli_link::{Reference, Secret, field_value},
    device,
};
use zeroize::Zeroizing;

use crate::{
    changes::{self, Changes},
    exit,
    prompt::Prompter,
    reader::{self, ItemView, Row},
    session::{self, Session, explain},
};

/// The longest a person may ask for.
pub const MAX_MINUTES: u64 = 8 * 60;
/// The largest message either side reads.
#[cfg(unix)]
const MAX_MESSAGE: u32 = 1 << 20;

#[derive(Debug, Serialize, Deserialize)]
struct Request<T> {
    #[serde(flatten)]
    operation: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    item_check: Option<ItemCheck>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ItemCheck {
    secret: Secret,
    revision: [u8; 32],
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Operation {
    Status,
    Rows,
    Item {
        query: String,
    },
    Values {
        refs: Vec<Reference>,
    },
    Lock,
    /// The item's id and title, nothing secret (what `vault rm` asks to confirm).
    Name {
        query: String,
    },
    Add {
        kind: String,
        title: String,
        changes: Box<Changes>,
    },
    Edit {
        query: String,
        changes: Box<Changes>,
    },
    /// The item with this id to the trash.
    Trash {
        id: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Answer {
    Status {
        vault: String,
        idle_left: u64,
        #[serde(default)]
        read_only: bool,
    },
    Rows {
        rows: Vec<Row>,
    },
    Item {
        item: Box<ItemView>,
    },
    Values {
        values: Vec<Secret>,
    },
    Named {
        id: String,
        title: String,
    },
    /// The change was saved.
    Changed {
        id: String,
        title: String,
    },
    Done,
    /// The item waits for the item lock. The retry must concern this exact vault revision.
    ItemLocked {
        revision: [u8; 32],
    },
    /// Started with `--read-only`: changes ask for the master password.
    ReadOnly,
    NotFound {
        what: String,
    },
    Denied {
        what: String,
    },
    Error {
        detail: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_check_round_trips_only_with_its_operation_and_revision() {
        let request = Request {
            operation: Operation::Item {
                query: "test item".into(),
            },
            item_check: Some(ItemCheck {
                secret: Secret::new("test proof"),
                revision: [17; 32],
            }),
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&request).unwrap());
        let decoded: Request<Operation> = serde_json::from_slice(&encoded).unwrap();
        assert!(matches!(decoded.operation, Operation::Item { query } if query == "test item"));
        assert_eq!(decoded.item_check.unwrap().revision, [17; 32]);
        assert!(serde_json::from_str::<Request<Operation>>(r#"{"type":"open_secrets"}"#).is_err());
    }
}

fn vault_id(path: &Path) -> Result<String> {
    let bytes = session::read_vault_file(path)?;
    Ok(Vault::inspect(&bytes).map_err(explain)?.id_hex)
}

// ---------------------------------------------------------------------------------------------
// Where the agent listens, and one question asked there.

#[cfg(unix)]
mod transport {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
        path::{Path, PathBuf},
        time::Duration,
    };

    use anyhow::{Result, anyhow};
    use serde::{Deserialize, Serialize};
    use vault_platform::local_socket;
    use zeroize::Zeroizing;

    use super::MAX_MESSAGE;
    use crate::exit;

    /// Where the agent of the vault `vault_id` listens.
    pub fn address(vault_id: &str) -> Result<PathBuf> {
        let dir = local_socket::runtime_dir().ok_or_else(|| {
            anyhow!(
                "XDG_RUNTIME_DIR isn't set, so there is no private place for the agent's socket \
                 (sign in through the system's login, e.g. SSH with systemd-logind)"
            )
        })?;
        Ok(dir.join(format!("agent-{vault_id}.sock")))
    }

    pub fn shown(address: &Path) -> String {
        format!("Socket: {}", address.display())
    }

    pub fn write_message(stream: &mut impl Write, message: &impl Serialize) -> Result<()> {
        let mut bytes = Zeroizing::new(serde_json::to_vec(message)?);
        let len = u32::try_from(bytes.len())?;
        anyhow::ensure!(len <= MAX_MESSAGE, "message too long");
        stream.write_all(&len.to_le_bytes())?;
        stream.write_all(&bytes)?;
        zeroize::Zeroize::zeroize(&mut *bytes);
        Ok(())
    }

    pub fn read_message<T: for<'de> Deserialize<'de>>(stream: &mut impl Read) -> Result<T> {
        let mut len = [0u8; 4];
        stream.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len);
        anyhow::ensure!(len <= MAX_MESSAGE, "message too long");
        let mut bytes = Zeroizing::new(vec![0u8; len as usize]);
        stream.read_exact(&mut bytes)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Whether something listens there at all.
    pub fn present(address: &Path) -> bool {
        address.exists()
    }

    pub fn ask<A: for<'de> Deserialize<'de>>(
        address: &Path,
        request: &impl Serialize,
    ) -> Result<A> {
        let mut stream = UnixStream::connect(address)
            .map_err(|_| exit::locked("the agent ended (locked): run `vault unlock` again"))?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        write_message(&mut stream, request)?;
        read_message(&mut stream)
    }

    pub struct Listener {
        listener: UnixListener,
        address: PathBuf,
    }

    impl Listener {
        pub fn bind(address: PathBuf) -> Result<Self> {
            let listener = local_socket::listen(&address)?;
            listener.set_nonblocking(true)?;
            Ok(Self { listener, address })
        }

        /// The next request of this user's (another user's process is turned away before it
        /// says anything) and where to answer it; `Ok(None)` when none came for a moment.
        pub fn next<R: for<'de> Deserialize<'de>>(&mut self) -> Result<Option<(R, UnixStream)>> {
            let mut stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(150));
                    return Ok(None);
                }
                Err(err) => return Err(err.into()),
            };
            if local_socket::peer_uid(&stream).ok() != Some(local_socket::uid()) {
                return Ok(None);
            }
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            Ok(read_message::<R>(&mut stream).ok().map(|r| (r, stream)))
        }

        /// Whether the socket is still there (removed: the agent ends).
        pub fn intact(&self) -> bool {
            self.address.exists()
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.address);
        }
    }
}

#[cfg(windows)]
mod transport {
    use std::{
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    use anyhow::{Context as _, Result, bail};
    use serde::{Deserialize, Serialize};
    use vault_platform::browser_link;
    use zeroize::Zeroizing;

    use crate::exit;

    /// The agent's pipe for the vault `vault_id` (the signed-in user's).
    pub fn address(vault_id: &str) -> Result<String> {
        browser_link::cli_agent_pipe_name(vault_id)
    }

    pub fn shown(address: &str) -> String {
        format!("Pipe: {address}")
    }

    fn this_program() -> Result<PathBuf> {
        std::env::current_exe().context("finding this program")
    }

    /// Opening the pipe is the only way to tell whether it is there.
    pub fn present(_address: &str) -> bool {
        true
    }

    pub fn ask<A: for<'de> Deserialize<'de>>(address: &str, request: &impl Serialize) -> Result<A> {
        let message = Zeroizing::new(serde_json::to_vec(request)?);
        let answer = browser_link::request(address, &this_program()?, &message);
        match answer {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                Ok(serde_json::from_slice(&bytes)?)
            }
            Err(err) if format!("{err:#}").contains("another program") => bail!(
                "the agent's pipe is held by another program than this vault.exe: nothing was \
                 asked there"
            ),
            Err(_) => Err(exit::locked(
                "the agent ended (locked): run `vault unlock` again",
            )),
        }
    }

    pub struct Listener {
        server: browser_link::Server,
        address: String,
        /// Set when the agent should end: `next` returns at once from then on.
        stop: Arc<AtomicBool>,
    }

    impl Listener {
        pub fn bind(address: String) -> Result<Self> {
            let server = browser_link::Server::bind(&address, &this_program()?).context(
                "the agent's pipe is taken (another agent of this vault, or a program that \
                 shouldn't hold it)",
            )?;
            Ok(Self {
                server,
                address,
                stop: Arc::new(AtomicBool::new(false)),
            })
        }

        /// The flag that ends the agent, and the call that wakes a waiting `next`.
        pub fn stopper(&self) -> (Arc<AtomicBool>, impl Fn() + Send + 'static) {
            let address = self.address.clone();
            (self.stop.clone(), move || browser_link::wake(&address))
        }

        /// Waits for the next request from this `vault.exe` and answers it with `answer`.
        /// `Ok(false)` when the agent should end (stopped, or the pipe broke).
        pub fn serve<R: for<'de> Deserialize<'de>, A: Serialize>(
            &mut self,
            answer: impl FnOnce(R) -> A,
        ) -> Result<bool> {
            if self.stop.load(Ordering::SeqCst) {
                return Ok(false);
            }
            let served = self
                .server
                .serve_one_from(|_caller: &Path, message: &[u8]| {
                    let Ok(request) = serde_json::from_slice::<R>(message) else {
                        return Vec::new();
                    };
                    serde_json::to_vec(&answer(request)).unwrap_or_default()
                });
            match served {
                Ok(_) => Ok(!self.stop.load(Ordering::SeqCst)),
                // A caller that hung up (the wake among them) breaks only its own turn.
                Err(_) if !self.stop.load(Ordering::SeqCst) => Ok(true),
                Err(err) => Err(err),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The command's side.

/// A connection to the agent of one vault.
pub struct Client {
    #[cfg(unix)]
    address: PathBuf,
    #[cfg(windows)]
    address: String,
}

/// What `vault status` shows of the agent.
pub struct Status {
    pub idle_left: u64,
    pub read_only: bool,
}

impl Client {
    /// The agent holding the vault at `path` open, when one answers.
    pub fn find(path: &Path) -> Result<Option<Self>> {
        let Ok(id) = vault_id(path) else {
            return Ok(None);
        };
        let Ok(address) = transport::address(&id) else {
            return Ok(None);
        };
        if !transport::present(&address) {
            return Ok(None);
        }
        let client = Self { address };
        Ok(client.status().ok().map(|_| client))
    }

    fn ask(&self, operation: &Operation) -> Result<Answer> {
        self.ask_checked(operation, None)
    }

    fn ask_checked(&self, operation: &Operation, item_check: Option<ItemCheck>) -> Result<Answer> {
        match transport::ask(
            &self.address,
            &Request {
                operation,
                item_check,
            },
        )? {
            Answer::NotFound { what } => Err(exit::not_found(what)),
            Answer::Denied { what } => Err(exit::denied(what)),
            Answer::Error { detail } => Err(anyhow!("the agent: {detail}")),
            answer => Ok(answer),
        }
    }

    /// The seconds left before the agent locks, and whether it takes changes.
    pub fn status(&self) -> Result<Status> {
        match self.ask(&Operation::Status)? {
            Answer::Status {
                idle_left,
                read_only,
                ..
            } => Ok(Status {
                idle_left,
                read_only,
            }),
            _ => bail!("the agent answered something else"),
        }
    }

    pub fn rows(&self) -> Result<Vec<Row>> {
        match self.ask(&Operation::Rows)? {
            Answer::Rows { rows } => Ok(rows),
            _ => bail!("the agent answered something else"),
        }
    }

    /// Asks again after the item lock's check when the item waits for it.
    fn with_lock<T>(
        &self,
        prompter: &mut Prompter,
        operation: &Operation,
        take: impl Fn(Answer) -> Option<T>,
    ) -> Result<T> {
        let take = |answer| match answer {
            Answer::ReadOnly => Err(exit::denied(
                "the agent was started with --read-only: changes ask for the master \
                 password (`vault --local …`)",
            )),
            answer => take(answer).ok_or_else(|| anyhow!("unexpected answer")),
        };
        let revision = match self.ask(operation)? {
            Answer::ItemLocked { revision } => revision,
            answer => return take(answer),
        };
        for _ in 0..3 {
            let secret = prompter.secret("Item PIN or password (the item lock)")?;
            let check = ItemCheck {
                secret: Secret::new(&secret),
                revision,
            };
            match self.ask_checked(operation, Some(check)) {
                Ok(answer) => return take(answer),
                Err(err) if exit::code_of(&err) == exit::DENIED => {
                    prompter.warn(format!("{err:#}"))
                }
                Err(err) => return Err(err),
            }
        }
        Err(exit::denied(
            "wrong three times: the item's secrets stay locked",
        ))
    }

    pub fn item(&self, query: &str, prompter: &mut Prompter) -> Result<ItemView> {
        let request = Operation::Item {
            query: query.to_owned(),
        };
        self.with_lock(prompter, &request, |answer| match answer {
            Answer::Item { item } => Some(*item),
            _ => None,
        })
    }

    pub fn values(
        &self,
        refs: &[Reference],
        prompter: &mut Prompter,
    ) -> Result<Vec<Zeroizing<String>>> {
        let request = Operation::Values {
            refs: refs.to_vec(),
        };
        self.with_lock(prompter, &request, |answer| match answer {
            Answer::Values { values } if values.len() == refs.len() => Some(
                values
                    .iter()
                    .map(|v| Zeroizing::new(v.as_str().to_owned()))
                    .collect(),
            ),
            _ => None,
        })
    }

    /// The id and title of the item `query` names (nothing secret, no item lock).
    pub fn name(&self, query: &str) -> Result<(String, String)> {
        match self.ask(&Operation::Name {
            query: query.to_owned(),
        })? {
            Answer::Named { id, title } => Ok((id, title)),
            _ => bail!("the agent answered something else"),
        }
    }

    fn changed(answer: Answer) -> Option<(String, String)> {
        match answer {
            Answer::Changed { id, title } => Some((id, title)),
            _ => None,
        }
    }

    /// Adds an item; its id and title.
    pub fn add(
        &self,
        prompter: &mut Prompter,
        kind: &str,
        title: &str,
        changes: Changes,
    ) -> Result<(String, String)> {
        let request = Operation::Add {
            kind: kind.to_owned(),
            title: title.to_owned(),
            changes: Box::new(changes),
        };
        self.with_lock(prompter, &request, Self::changed)
    }

    /// Changes the item `query` names; its id and new title.
    pub fn edit(
        &self,
        prompter: &mut Prompter,
        query: &str,
        changes: Changes,
    ) -> Result<(String, String)> {
        let request = Operation::Edit {
            query: query.to_owned(),
            changes: Box::new(changes),
        };
        self.with_lock(prompter, &request, Self::changed)
    }

    /// Puts the item with this id in the trash.
    pub fn trash(&self, prompter: &mut Prompter, id: &str) -> Result<()> {
        let request = Operation::Trash { id: id.to_owned() };
        self.with_lock(prompter, &request, Self::changed)
            .map(|_| ())
    }

    pub fn lock(&self) -> Result<()> {
        self.ask(&Operation::Lock).map(|_| ())
    }
}

/// Starts `command` away from the terminal: closing it (or the SSH connection) doesn't end it.
#[cfg(unix)]
fn spawn_detached(command: &mut Command) -> std::io::Result<std::process::Child> {
    vault_platform::local_socket::spawn_detached(command)
}

/// Starts `command` away from the console: no window, a process group of its own, and out of
/// the terminal's job where the job allows it (closing Windows Terminal then doesn't end it).
#[cfg(windows)]
fn spawn_detached(command: &mut Command) -> std::io::Result<std::process::Child> {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    // The agent inherits none of this process's own handles (a test's or a script's pipes,
    // which it would otherwise hold open as long as it runs).
    vault_platform::process::stop_inheriting_std_handles();
    let flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    command.creation_flags(flags | CREATE_BREAKAWAY_FROM_JOB);
    match command.spawn() {
        Ok(child) => Ok(child),
        // The job doesn't let its processes break away: started inside it.
        Err(_) => command.creation_flags(flags).spawn(),
    }
}

/// `vault unlock`: opens the vault here and starts its agent, unless one runs already.
pub fn unlock(
    path: &Path,
    session: impl FnOnce() -> Result<Session>,
    minutes: u64,
    read_only: bool,
) -> Result<()> {
    let minutes = minutes.clamp(1, MAX_MINUTES);
    let id = vault_id(path)?;
    let address = transport::address(&id)?;
    if let Some(client) = Client::find(path)? {
        let status = client.status()?;
        println!(
            "Already unlocked: the agent locks after {} min without use (`vault lock` now).",
            status.idle_left.div_ceil(60)
        );
        return Ok(());
    }
    let session = session()?;
    let secret = Vault::new_device_secret().map_err(explain)?;
    let sealed = session.vault.seal_for_device(&*secret).map_err(explain)?;
    drop(session);

    let program = std::env::current_exe().context("finding this program")?;
    let mut command = Command::new(program);
    command
        .arg("--vault")
        .arg(path)
        .arg("agent")
        .arg("--minutes")
        .arg(minutes.to_string());
    if read_only {
        command.arg("--read-only");
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = spawn_detached(&mut command).context("starting the agent")?;
    {
        let mut stdin = child.stdin.take().context("the agent's input")?;
        let mut handed = Zeroizing::new(Vec::with_capacity(32 + 4 + sealed.len()));
        handed.extend_from_slice(&*secret);
        handed.extend_from_slice(&u32::try_from(sealed.len())?.to_le_bytes());
        handed.extend_from_slice(&sealed);
        stdin.write_all(&handed)?;
    }
    let mut said = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.take().context("the agent's output")?),
        &mut said,
    )?;
    if said.trim() != "ready" {
        let _ = child.kill();
        bail!(
            "the agent didn't start: {}",
            said.trim().trim_start_matches("error: ")
        );
    }
    println!(
        "Unlocked for commands of this user until {minutes} min pass without one (`vault lock` \
         ends it){}. {}",
        if read_only {
            "; it answers reads only"
        } else {
            ""
        },
        transport::shown(&address)
    );
    if cfg!(windows) {
        println!(
            "The desktop app, while it runs with \"The vault command\" on, still answers \
             references first."
        );
    }
    Ok(())
}

/// `vault lock`: ends the vault's agent; whether one ran.
pub fn lock(path: &Path) -> Result<bool> {
    match Client::find(path)? {
        Some(client) => {
            client.lock()?;
            Ok(true)
        }
        None => Ok(false),
    }
}

// ---------------------------------------------------------------------------------------------
// The agent's side.

struct Agent {
    path: PathBuf,
    secret: Zeroizing<Vec<u8>>,
    sealed: Vec<u8>,
    vault: Vault,
    file_hash: [u8; 32],
    read_only: bool,
}

/// An error as the command gets it, with its exit code kept.
fn failed(err: &anyhow::Error) -> Answer {
    match exit::code_of(err) {
        exit::NOT_FOUND => Answer::NotFound {
            what: format!("{err:#}"),
        },
        exit::DENIED => Answer::Denied {
            what: format!("{err:#}"),
        },
        _ => Answer::Error {
            detail: format!("{err:#}"),
        },
    }
}

impl Agent {
    /// The vault as the file holds it now: read again when it changed, never an older file
    /// than one this device has seen.
    fn fresh(&mut self) -> Result<()> {
        let bytes = storage::read(&self.path).map_err(explain)?;
        let hash = storage::fingerprint(&bytes);
        if hash != self.file_hash {
            // The item lock, if it was open, is asked for again.
            let vault =
                Vault::open_with_device(&bytes, &self.secret, &self.sealed).map_err(explain)?;
            let mut state = DeviceState::load()?;
            if let RollbackStatus::Older {
                revision,
                highest_seen,
            } = state.check_rollback(&vault.id_hex(), vault.revision())
            {
                bail!(
                    "the vault file is OLDER than one this device has already seen (revision \
                     {revision} < {highest_seen}): the agent ended; unlock again (with \
                     --allow-rollback if you restored a backup on purpose)"
                );
            }
            state.record_revision(&vault.id_hex(), vault.revision());
            state.save()?;
            self.vault = vault;
            self.file_hash = hash;
        }
        Ok(())
    }

    /// Writes the vault, unless the file changed since it was read.
    fn save(&mut self) -> Result<()> {
        let bytes = self.vault.to_bytes().map_err(explain)?;
        session::write_unless_changed(&self.path, &self.file_hash, &bytes, Some(&self.vault))?;
        session::record_backup(&self.vault, &bytes);
        self.file_hash = storage::fingerprint(&bytes);
        device::record_revision(&self.vault.id_hex(), self.vault.revision())
    }

    fn item_answer(&self, id: &vault_core::ItemId) -> Result<ItemData, Answer> {
        let item = self.vault.get_item(id).map_err(|e| Answer::Error {
            detail: e.to_string(),
        })?;
        let lock_closed = {
            let guard = self.vault.item_guard();
            (guard.encrypts() || guard.is_legacy()) && !self.vault.secrets_open()
        };
        let protected = self.vault.guards(&item) || vault_core::bank::is_bank_item(&item);
        if protected && self.vault.item_guard().check == vault_core::GuardCheck::Master {
            return Err(Answer::Denied {
                what: "the item needs a master password check: use --local or vault ui".into(),
            });
        }
        if item.is_locked() || (lock_closed && protected) {
            return Err(Answer::ItemLocked {
                revision: self.file_hash,
            });
        }
        Ok(item)
    }

    fn found(&self, query: &str, min_id: usize, loose: bool) -> Result<vault_core::ItemId, Answer> {
        reader::find(&self.vault, query, min_id, loose).map_err(|err| match exit::code_of(&err) {
            exit::NOT_FOUND => failed(&err),
            _ => Answer::Error {
                detail: format!("{err:#}"),
            },
        })
    }

    /// Saved, or the error as an answer.
    fn saved(&mut self, id: &vault_core::ItemId, title: String) -> Answer {
        match self.save() {
            Ok(()) => Answer::Changed {
                id: id.to_hex(),
                title,
            },
            Err(err) => failed(&err),
        }
    }

    fn change(&mut self, request: Operation) -> Answer {
        if self.read_only {
            return Answer::ReadOnly;
        }
        match request {
            Operation::Add {
                kind,
                title,
                changes,
            } => {
                let kind = match changes::kind_named(&kind) {
                    Ok(kind) => kind,
                    Err(err) => return failed(&err),
                };
                let mut item = ItemData::new(kind, &title);
                if let Err(err) = changes::apply(&mut item, &changes) {
                    return failed(&err);
                }
                match self.vault.add_item(&item) {
                    Ok(id) => self.saved(&id, item.title.clone()),
                    Err(err) => failed(&explain(err)),
                }
            }
            Operation::Edit { query, changes } => {
                let id = match self.found(&query, 4, true) {
                    Ok(id) => id,
                    Err(answer) => return answer,
                };
                let mut item = match self.item_answer(&id) {
                    Ok(item) => item,
                    Err(answer) => return answer,
                };
                if let Err(err) = changes::apply(&mut item, &changes) {
                    return failed(&err);
                }
                item.touch();
                match self.vault.update_item(&id, &item) {
                    Ok(()) => self.saved(&id, item.title.clone()),
                    Err(err) => failed(&explain(err)),
                }
            }
            Operation::Trash { id } => {
                let id = match self.found(&id, 32, false) {
                    Ok(id) => id,
                    Err(answer) => return answer,
                };
                // Behind the item lock, the trash asks for it as the command does here.
                let item = match self.item_answer(&id) {
                    Ok(item) => item,
                    Err(answer) => return answer,
                };
                match self.vault.trash_item(&id) {
                    Ok(()) => self.saved(&id, item.title.clone()),
                    Err(err) => failed(&explain(err)),
                }
            }
            _ => Answer::Error {
                detail: "not a change".into(),
            },
        }
    }

    fn answer(&mut self, request: Operation) -> Answer {
        match request {
            Operation::Status | Operation::Lock => Answer::Done,
            Operation::Rows => match reader::rows(&self.vault) {
                Ok(rows) => Answer::Rows { rows },
                Err(err) => failed(&err),
            },
            Operation::Item { query } => {
                let id = match self.found(&query, 4, true) {
                    Ok(id) => id,
                    Err(answer) => return answer,
                };
                match self.item_answer(&id) {
                    Ok(item) => Answer::Item {
                        item: Box::new(reader::view(&self.vault, &id, &item)),
                    },
                    Err(answer) => answer,
                }
            }
            Operation::Name { query } => {
                let id = match self.found(&query, 4, true) {
                    Ok(id) => id,
                    Err(answer) => return answer,
                };
                match self.vault.get_item(&id) {
                    Ok(item) => Answer::Named {
                        id: id.to_hex(),
                        title: item.title.clone(),
                    },
                    Err(err) => failed(&explain(err)),
                }
            }
            Operation::Values { refs } => {
                if refs.is_empty() || refs.len() > 64 {
                    return Answer::Error {
                        detail: "between 1 and 64 references at a time".into(),
                    };
                }
                let mut values = Vec::with_capacity(refs.len());
                for reference in &refs {
                    let id = match self.found(&reference.item, 6, false) {
                        Ok(id) => id,
                        Err(answer) => return answer,
                    };
                    let item = match self.item_answer(&id) {
                        Ok(item) => item,
                        Err(answer) => return answer,
                    };
                    match field_value(&item, &reference.field) {
                        Some(value) => values.push(Secret::new(&value)),
                        None => {
                            return Answer::NotFound {
                                what: format!(
                                    "{} has no {} (or it is empty)",
                                    reference.item, reference.field
                                ),
                            };
                        }
                    }
                }
                Answer::Values { values }
            }
            change @ (Operation::Add { .. } | Operation::Edit { .. } | Operation::Trash { .. }) => {
                self.change(change)
            }
        }
    }

    fn answer_checked(&mut self, operation: Operation, check: Option<ItemCheck>) -> Answer {
        use vault_platform::device::{Clock, item_lock_attempts};

        let Some(check) = check else {
            return self.answer(operation);
        };
        if check.revision != self.file_hash {
            return Answer::Error {
                detail: "the vault changed while the item check was requested; try again".into(),
            };
        }
        let id = self.vault.id_hex();
        if item_lock_attempts::wait(&id, Clock::read()) > 0 {
            return Answer::Denied {
                what: "wait before trying the item lock again".into(),
            };
        }
        let answer = match self.vault.unlock_secrets(check.secret.as_str()) {
            Ok(true) => {
                item_lock_attempts::succeeded(&id);
                self.answer(operation)
            }
            Ok(false) => {
                item_lock_attempts::failed(&id, Clock::read());
                Answer::Denied {
                    what: "that isn't the item lock's PIN or password".into(),
                }
            }
            Err(err) => Answer::Error {
                detail: explain(err).to_string(),
            },
        };
        self.vault.lock_secrets();
        answer
    }

    /// The answer to `request`, and whether the agent ends after giving it.
    fn handle(
        &mut self,
        request: Request<Operation>,
        idle: Duration,
        last_use: &mut Instant,
    ) -> (Answer, bool) {
        let Request {
            operation,
            item_check,
        } = request;
        let lock = matches!(operation, Operation::Lock);
        let answer = if matches!(operation, Operation::Status) {
            Answer::Status {
                vault: self.path.display().to_string(),
                idle_left: idle.saturating_sub(last_use.elapsed()).as_secs(),
                read_only: self.read_only,
            }
        } else {
            *last_use = Instant::now();
            match self.fresh() {
                Ok(()) => self.answer_checked(operation, item_check),
                Err(err) => return (failed(&err), true),
            }
        };
        let ended = matches!(&answer, Answer::Error { .. }) && self.fresh().is_err();
        (answer, lock || ended)
    }
}

/// `vault agent` (hidden; started by `vault unlock`): reads the secret and the sealed key from
/// standard input, opens the vault, says "ready" on standard output and serves until idle.
pub fn serve(path: &Path, minutes: u64, read_only: bool) -> Result<()> {
    // Closed to other programs of this user in every build (the command does so in release
    // builds only, for a debugger): the agent holds the vault open for minutes.
    vault_platform::process::protect_memory();
    let mut input = std::io::stdin();
    let mut secret = Zeroizing::new(vec![0u8; 32]);
    std::io::Read::read_exact(&mut input, &mut secret)?;
    let mut len = [0u8; 4];
    std::io::Read::read_exact(&mut input, &mut len)?;
    let len = u32::from_le_bytes(len);
    anyhow::ensure!(len <= 4096, "sealed key too long");
    let mut sealed = vec![0u8; len as usize];
    std::io::Read::read_exact(&mut input, &mut sealed)?;

    let started = (|| -> Result<(Agent, transport::Listener)> {
        let bytes = storage::read(path).map_err(explain)?;
        let vault = Vault::open_with_device(&bytes, &secret, &sealed).map_err(explain)?;
        let address = transport::address(&vault.id_hex())?;
        let listener = transport::Listener::bind(address).context("listening")?;
        Ok((
            Agent {
                path: path.to_owned(),
                file_hash: storage::fingerprint(&bytes),
                secret,
                sealed,
                vault,
                read_only,
            },
            listener,
        ))
    })();
    let mut out = std::io::stdout();
    let (agent, listener) = match started {
        Ok(started) => {
            writeln!(out, "ready")?;
            started
        }
        Err(err) => {
            writeln!(out, "error: {err:#}")?;
            return Err(err);
        }
    };
    // Nothing more is said there: `vault unlock` reads this one line and returns.
    out.flush()?;
    let idle = Duration::from_secs(minutes.clamp(1, MAX_MINUTES) * 60);
    run(agent, listener, idle);
    Ok(())
}

#[cfg(unix)]
fn run(mut agent: Agent, mut listener: transport::Listener, idle: Duration) {
    let mut last_use = Instant::now();
    loop {
        if last_use.elapsed() >= idle || !agent.path.exists() || !listener.intact() {
            break;
        }
        let (request, mut stream) = match listener.next::<Request<Operation>>() {
            Ok(Some(next)) => next,
            Ok(None) => continue,
            Err(_) => break,
        };
        let (answer, end) = agent.handle(request, idle, &mut last_use);
        let _ = transport::write_message(&mut stream, &answer);
        if end {
            break;
        }
    }
}

#[cfg(windows)]
fn run(mut agent: Agent, mut listener: transport::Listener, idle: Duration) {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    let last_use = Arc::new(Mutex::new(Instant::now()));
    let (stop, wake) = listener.stopper();
    // Windows locking, another user, signing out, sleep: the agent ends as the app locks.
    let windows_said = Arc::new(AtomicBool::new(false));
    {
        let said = windows_said.clone();
        vault_platform::session_watch::watch(move |_| said.store(true, Ordering::SeqCst));
    }
    {
        let (stop, last_use, path) = (stop.clone(), last_use.clone(), agent.path.clone());
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(200));
                let idle_over = last_use.lock().map_or(true, |last| last.elapsed() >= idle);
                if stop.load(Ordering::SeqCst)
                    || idle_over
                    || windows_said.load(Ordering::SeqCst)
                    || !path.exists()
                {
                    stop.store(true, Ordering::SeqCst);
                    wake();
                    break;
                }
            }
        });
    }
    loop {
        let mut end = false;
        let served = listener.serve(|request: Request<Operation>| {
            let mut last = last_use.lock().map_or_else(|e| *e.into_inner(), |l| *l);
            let (answer, ends) = agent.handle(request, idle, &mut last);
            if let Ok(mut shared) = last_use.lock() {
                *shared = last;
            }
            end = ends;
            answer
        });
        if end {
            stop.store(true, Ordering::SeqCst);
        }
        if !matches!(served, Ok(true)) || end {
            break;
        }
    }
    stop.store(true, Ordering::SeqCst);
}
