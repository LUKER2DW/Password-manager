//! The agent behind `vault unlock` (Linux and other Unix systems): a small process of this
//! user's that holds one vault open for a while, so commands don't ask for the master password
//! each time (THREAT_MODEL.md §2.4, docs/CLI.md "Sessions").
//!
//! - `vault unlock` opens the vault here as any command does (every check of an unlock), seals
//!   the vault key under a fresh random secret (`Vault::seal_for_device`, the quick unlock's
//!   construction) and hands secret and sealed key to the agent over a pipe, never a file or
//!   an argument. The agent opens the vault with them (no second password hashing) and keeps
//!   them in memory only.
//! - It listens on `$XDG_RUNTIME_DIR/vault/agent-<vault id>.sock` (0600 in a 0700 folder) and
//!   answers only processes of the same user (`SO_PEERCRED`). Its process is not dumpable: no
//!   core file, no ptrace or `/proc/<pid>/mem` by other programs of the user.
//! - It answers reads only (items, values of references, the item lock's check); everything
//!   that changes the vault still opens it with the master password.
//! - It ends after the idle time (10 minutes unless `--timeout` says), on `vault lock`, when
//!   the vault file goes away, and when the vault no longer opens with the sealed key (the
//!   master password changed); its memory is wiped as it ends (the wiping allocator).
//! - A changed vault file (a sync, another command) is read again on the next request.

use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use vault_core::{Vault, storage};
use vault_platform::{
    cli_link::{Reference, Secret, field_value},
    local_socket,
};
use zeroize::Zeroizing;

use crate::{
    exit,
    prompt::Prompter,
    reader::{self, ItemView, Row},
    session::{Session, explain},
};

/// The longest a person may ask for.
pub const MAX_MINUTES: u64 = 8 * 60;
/// The largest message either side reads.
const MAX_MESSAGE: u32 = 1 << 20;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Request {
    Status,
    Rows,
    Item { query: String },
    Values { refs: Vec<Reference> },
    OpenSecrets { secret: Secret },
    Lock,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Answer {
    Status {
        vault: String,
        idle_left: u64,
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
    Done,
    /// The item waits for the item lock: the command asks for it and sends `OpenSecrets`.
    ItemLocked,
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

/// Where the agent of the vault `vault_id` listens.
fn socket_path(vault_id: &str) -> Result<PathBuf> {
    let dir = local_socket::runtime_dir().ok_or_else(|| {
        anyhow!(
            "XDG_RUNTIME_DIR isn't set, so there is no private place for the agent's socket \
             (sign in through the system's login, e.g. SSH with systemd-logind)"
        )
    })?;
    Ok(dir.join(format!("agent-{vault_id}.sock")))
}

fn vault_id(path: &Path) -> Result<String> {
    let bytes = crate::session::read_vault_file(path)?;
    Ok(Vault::inspect(&bytes).map_err(explain)?.id_hex)
}

fn write_message(stream: &mut impl Write, message: &impl Serialize) -> Result<()> {
    let mut bytes = Zeroizing::new(serde_json::to_vec(message)?);
    let len = u32::try_from(bytes.len())?;
    anyhow::ensure!(len <= MAX_MESSAGE, "message too long");
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(&bytes)?;
    zeroize::Zeroize::zeroize(&mut *bytes);
    Ok(())
}

fn read_message<T: for<'de> Deserialize<'de>>(stream: &mut impl Read) -> Result<T> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len);
    anyhow::ensure!(len <= MAX_MESSAGE, "message too long");
    let mut bytes = Zeroizing::new(vec![0u8; len as usize]);
    stream.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

// ---------------------------------------------------------------------------------------------
// The command's side.

/// A connection to the agent of one vault.
pub struct Client {
    socket: PathBuf,
}

impl Client {
    /// The agent holding the vault at `path` open, when one answers.
    pub fn find(path: &Path) -> Result<Option<Self>> {
        let Ok(id) = vault_id(path) else {
            return Ok(None);
        };
        let Ok(socket) = socket_path(&id) else {
            return Ok(None);
        };
        if !socket.exists() {
            return Ok(None);
        }
        let client = Self { socket };
        Ok(client.status().ok().map(|_| client))
    }

    fn ask(&self, request: &Request) -> Result<Answer> {
        let mut stream = UnixStream::connect(&self.socket)
            .map_err(|_| exit::locked("the agent ended (locked): run `vault unlock` again"))?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        write_message(&mut stream, request)?;
        match read_message(&mut stream)? {
            Answer::NotFound { what } => Err(exit::not_found(what)),
            Answer::Denied { what } => Err(exit::denied(what)),
            Answer::Error { detail } => Err(anyhow!("the agent: {detail}")),
            answer => Ok(answer),
        }
    }

    /// The vault's path and the seconds left before the agent locks.
    pub fn status(&self) -> Result<(String, u64)> {
        match self.ask(&Request::Status)? {
            Answer::Status { vault, idle_left } => Ok((vault, idle_left)),
            _ => bail!("the agent answered something else"),
        }
    }

    pub fn rows(&self) -> Result<Vec<Row>> {
        match self.ask(&Request::Rows)? {
            Answer::Rows { rows } => Ok(rows),
            _ => bail!("the agent answered something else"),
        }
    }

    /// Asks again after the item lock's check when the item waits for it.
    fn with_lock<T>(
        &self,
        prompter: &mut Prompter,
        request: &Request,
        take: impl Fn(Answer) -> Option<T>,
    ) -> Result<T> {
        for _ in 0..4 {
            match self.ask(request)? {
                Answer::ItemLocked => {
                    let secret = prompter.secret("Item PIN or password (the item lock)")?;
                    match self.ask(&Request::OpenSecrets {
                        secret: Secret::new(&secret),
                    })? {
                        Answer::Done => continue,
                        _ => prompter.warn("That isn't it."),
                    }
                }
                answer => return take(answer).ok_or_else(|| anyhow!("unexpected answer")),
            }
        }
        Err(exit::denied(
            "wrong three times: the item's secrets stay locked",
        ))
    }

    pub fn item(&self, query: &str, prompter: &mut Prompter) -> Result<ItemView> {
        let request = Request::Item {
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
        let request = Request::Values {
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

    pub fn lock(&self) -> Result<()> {
        self.ask(&Request::Lock).map(|_| ())
    }
}

/// `vault unlock`: opens the vault here and starts its agent, unless one runs already.
pub fn unlock(path: &Path, session: impl FnOnce() -> Result<Session>, minutes: u64) -> Result<()> {
    let minutes = minutes.clamp(1, MAX_MINUTES);
    let id = vault_id(path)?;
    let socket = socket_path(&id)?;
    if let Some(client) = Client::find(path)? {
        let (_, left) = client.status()?;
        println!(
            "Already unlocked: the agent locks after {} min without use (`vault lock` now).",
            left.div_ceil(60)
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
        .arg(minutes.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = local_socket::spawn_detached(&mut command).context("starting the agent")?;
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
         ends it). Socket: {}",
        socket.display()
    );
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
}

impl Agent {
    /// The vault as the file holds it now: read again when it changed.
    fn fresh(&mut self) -> Result<()> {
        let bytes = storage::read(&self.path).map_err(explain)?;
        let hash = storage::fingerprint(&bytes);
        if hash != self.file_hash {
            // The item lock, if it was open, is asked for again.
            self.vault =
                Vault::open_with_device(&bytes, &self.secret, &self.sealed).map_err(explain)?;
            self.file_hash = hash;
        }
        Ok(())
    }

    fn item_answer(&self, id: &vault_core::ItemId) -> Result<vault_core::ItemData, Answer> {
        let item = self.vault.get_item(id).map_err(|e| Answer::Error {
            detail: e.to_string(),
        })?;
        let lock_closed = {
            let guard = self.vault.item_guard();
            (guard.encrypts() || guard.is_legacy()) && !self.vault.secrets_open()
        };
        if item.is_locked() || (lock_closed && self.vault.guards(&item)) {
            return Err(Answer::ItemLocked);
        }
        Ok(item)
    }

    fn answer(&mut self, request: Request) -> Answer {
        if let Err(err) = self.fresh() {
            return Answer::Error {
                detail: format!("{err:#}"),
            };
        }
        let found = |vault: &Vault, query: &str, min_id, loose| {
            reader::find(vault, query, min_id, loose).map_err(|err| match exit::code_of(&err) {
                exit::NOT_FOUND => Answer::NotFound {
                    what: format!("{err:#}"),
                },
                _ => Answer::Error {
                    detail: format!("{err:#}"),
                },
            })
        };
        match request {
            Request::Status | Request::Lock => Answer::Done,
            Request::Rows => match reader::rows(&self.vault) {
                Ok(rows) => Answer::Rows { rows },
                Err(err) => Answer::Error {
                    detail: format!("{err:#}"),
                },
            },
            Request::Item { query } => {
                let id = match found(&self.vault, &query, 4, true) {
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
            Request::Values { refs } => {
                if refs.is_empty() || refs.len() > 64 {
                    return Answer::Error {
                        detail: "between 1 and 64 references at a time".into(),
                    };
                }
                let mut values = Vec::with_capacity(refs.len());
                for reference in &refs {
                    let id = match found(&self.vault, &reference.item, 6, false) {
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
            Request::OpenSecrets { secret } => match self.vault.unlock_secrets(secret.as_str()) {
                Ok(true) => Answer::Done,
                Ok(false) => Answer::Denied {
                    what: "that isn't the item lock's PIN or password".into(),
                },
                Err(err) => Answer::Error {
                    detail: explain(err).to_string(),
                },
            },
        }
    }
}

/// `vault agent` (hidden; started by `vault unlock`): reads the secret and the sealed key from
/// standard input, opens the vault, says "ready" on standard output and serves until idle.
pub fn serve(path: &Path, minutes: u64) -> Result<()> {
    let mut input = std::io::stdin();
    let mut secret = Zeroizing::new(vec![0u8; 32]);
    input.read_exact(&mut secret)?;
    let mut len = [0u8; 4];
    input.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len);
    anyhow::ensure!(len <= 4096, "sealed key too long");
    let mut sealed = vec![0u8; len as usize];
    input.read_exact(&mut sealed)?;

    let started = (|| -> Result<(Agent, UnixListener)> {
        let bytes = storage::read(path).map_err(explain)?;
        let vault = Vault::open_with_device(&bytes, &secret, &sealed).map_err(explain)?;
        let socket = socket_path(&vault.id_hex())?;
        let listener = local_socket::listen(&socket).context("listening")?;
        Ok((
            Agent {
                path: path.to_owned(),
                file_hash: storage::fingerprint(&bytes),
                secret,
                sealed,
                vault,
            },
            listener,
        ))
    })();
    let mut out = std::io::stdout();
    let (mut agent, listener) = match started {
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

    let socket = socket_path(&agent.vault.id_hex())?;
    let idle = Duration::from_secs(minutes.clamp(1, MAX_MINUTES) * 60);
    let mut last_use = Instant::now();
    listener.set_nonblocking(true)?;
    loop {
        if last_use.elapsed() >= idle || !agent.path.exists() || !socket.exists() {
            break;
        }
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(150));
                continue;
            }
            Err(_) => break,
        };
        // Another user's process is turned away before it says anything.
        if local_socket::peer_uid(&stream).ok() != Some(local_socket::uid()) {
            continue;
        }
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let Ok(request) = read_message::<Request>(&mut stream) else {
            continue;
        };
        let lock = matches!(request, Request::Lock);
        let status = matches!(request, Request::Status);
        let answer = if status {
            Answer::Status {
                vault: agent.path.display().to_string(),
                idle_left: idle.saturating_sub(last_use.elapsed()).as_secs(),
            }
        } else {
            last_use = Instant::now();
            agent.answer(request)
        };
        let ended = matches!(&answer, Answer::Error { .. }) && agent.fresh().is_err();
        let _ = write_message(&mut stream, &answer);
        if lock || ended {
            break;
        }
    }
    let _ = std::fs::remove_file(&socket);
    Ok(())
}
