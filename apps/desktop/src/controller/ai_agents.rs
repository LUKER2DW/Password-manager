//! AI agents signing in through this app (M11 U92, `vault_browser::agents`): `vault-mcp`
//! asks on a pipe of this user's while Settings → Security → "AI agents" is on (off by
//! default). Connecting shows the agent's code and asks for the master password; each fill
//! shows the site and the logins saved for it, and asks Windows Hello (else what the item
//! lock takes); the browser extension then fills and sends the form. Nothing secret goes back
//! to the agent.
//!
//! The connection lives in this app's memory only: 15 minutes at most, until the person
//! disconnects it, three refusals in a row, or the app stops. It belongs to the vault whose
//! master password approved it and ends when another vault is chosen. Locking keeps the
//! connection but drops pending requests and blocks access to the vault.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use slint::{ModelRc, SharedString, VecModel};
use vault_browser::{
    agents::{self, Answer, Outcome, Outer, Refusal, Reply, Request, What},
    lookalike::display_host,
    origin::{Origin, item_matches},
    pairing::{Offer, PairingKey, Replay},
    protocol::{ChangeCredentials, Credentials, OneTimeCode, Response},
    rules,
};
use vault_core::{GuardCheck, ItemId, ItemKind, totp::Totp};
use vault_platform::{
    browser_link,
    quick_unlock::{self, DeviceVerifier},
    security_log::{Event, kind},
    ssh_agent::Client,
};
use zeroize::{Zeroize, Zeroizing};

use crate::ui::ItemRow;

use super::{
    AfterUnlock, Controller, DeviceState, JobResult, Runner, error, field, notice, protection,
};

mod rotation;

pub(super) use rotation::pending_of;

/// The only program answered: the MCP server add-on, `vault-mcp.exe` in this app's own folder
/// (Program Files when installed, where only an administrator writes). A program elsewhere
/// that calls itself so is not answered.
fn is_mcp_server(program: &Path) -> bool {
    vault_platform::install_mode::is_mcp_program(program)
}

/// The agents' connection and what waits on it.
#[derive(Default)]
pub(super) struct AiState {
    listener: Option<Listener>,
    /// Step 2 of connecting answered: the app's key pair, waiting for the agent's key.
    offer: Option<(Offer, String, Client)>,
    /// The agent connected (or waiting for the person to approve it).
    connection: Option<Connection>,
    /// The question shown for a fill.
    asking: Option<Asking>,
    /// The fill approved, for the extension.
    job: Option<Job>,
    /// The logins the agent may change (Password health), and their picking.
    rotation: rotation::Rotation,
}

struct Connection {
    key: PairingKey,
    code: String,
    name: String,
    program: PathBuf,
    vault_id: String,
    /// The sole browser pairing present when the person approved this connection.
    browser: Option<[u8; 8]>,
    approved: bool,
    automatic: bool,
    automatic_save: bool,
    /// Offer IDs observed during this connection. The durable queue can outlive it.
    save_offers: HashSet<String>,
    /// Changes at every vault lock, even if the extension misses the locked poll.
    fill_epoch: u64,
    /// Until when it lasts (set when approved).
    until: Instant,
    refusals: u32,
    replay: Replay,
}

fn fill_kind(what: What) -> &'static str {
    match what {
        What::Login => "fill",
        What::Code => "code",
        What::ReviewSave => "save",
        What::Change | What::Generate => "fill",
    }
}

/// A fill shown to the person, waiting for their answer.
pub(super) struct Asking {
    reply: mpsc::Sender<Answer>,
    origin: Origin,
    what: What,
    tab: Option<u32>,
    logins: Vec<(ItemId, String)>,
    at: Instant,
    allow_presence: bool,
    checking_presence: bool,
}

enum AgentHello {
    ItemLock,
    Presence {
        verifier: Arc<dyn DeviceVerifier>,
        vault_id: String,
    },
}

/// A matching login's non-secret metadata, before its approval row is built.
struct Login {
    id: ItemId,
    title: String,
    username: String,
    url: String,
    icon_url: String,
    guarded: bool,
}

impl Login {
    fn label(&self) -> String {
        if self.username.is_empty() {
            self.title.clone()
        } else {
            format!("{} · {}", self.title, self.username)
        }
    }
}

/// A fill the person approved, for the extension to pick up.
struct Job {
    id: String,
    origin: Origin,
    login: Option<(ItemId, String)>,
    what: What,
    tab: Option<u32>,
    reply: mpsc::Sender<Answer>,
    /// The browser connection that picked it up.
    picked: Option<[u8; 8]>,
    /// The login or code was handed to the extension (once).
    handed: bool,
    document: Option<String>,
    handed_stamp: Option<[u8; 32]>,
    presence_only: bool,
    automatic: bool,
    /// For a login of the rotation list (allowed by the list, not by a question).
    scoped: bool,
    /// A change whose pending password was made for this try.
    fresh: bool,
    change_stamp: Option<[u8; 32]>,
    generated: Option<Zeroizing<String>>,
}

/// The listening thread; dropping it stops it.
pub(super) struct Listener {
    stop: Arc<AtomicBool>,
    name: String,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        browser_link::wake(&self.name);
    }
}

/// Runs `work` on the UI thread (where the vault lives) and waits for it here.
fn on_ui<T: Send + 'static>(work: impl FnOnce(&Controller) -> T + Send + 'static) -> Option<T> {
    let (reply_to, reply) = mpsc::channel();
    let _ = slint::invoke_from_event_loop(move || {
        let answer = super::CURRENT
            .with(|c| c.borrow().upgrade())
            .map(|controller| work(&controller));
        let _ = reply_to.send(answer);
    });
    reply.recv_timeout(Duration::from_secs(5)).ok().flatten()
}

fn refused(code: Refusal) -> Vec<u8> {
    serde_json::to_vec(&Reply::Refused { code }).unwrap_or_default()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// One message from `vault-mcp`, answered.
fn serve(client: &Client, message: &[u8]) -> Vec<u8> {
    let Some(program) = client.program.clone().filter(|p| is_mcp_server(p)) else {
        return refused(Refusal::BadRequest);
    };
    let Ok(outer) = serde_json::from_slice::<Outer>(message) else {
        return refused(Refusal::BadRequest);
    };
    match outer {
        Outer::Connect { name, commit } => {
            let client = client.clone();
            on_ui(move |c| c.ai_connect(&name, &commit, client))
                .unwrap_or_else(|| refused(Refusal::BadRequest))
        }
        Outer::Reveal { key } => on_ui(move |c| c.ai_reveal(&key, &program))
            .unwrap_or_else(|| refused(Refusal::BadRequest)),
        Outer::Sealed { counter, data } => {
            let opened = on_ui(move |c| c.ai_open(counter, &data, &program));
            let (key, body, nonce) = match opened {
                Some(Ok(opened)) => opened,
                Some(Err(code)) => return refused(code),
                None => return refused(Refusal::BadRequest),
            };
            let answer = match serde_json::from_slice::<Request>(&body) {
                Ok(request) => {
                    let (reply, answer) = mpsc::channel();
                    let connection_id = key.id();
                    let sent = slint::invoke_from_event_loop(move || {
                        match super::CURRENT.with(|c| c.borrow().upgrade()) {
                            Some(controller) => {
                                let current = controller
                                    .state
                                    .borrow()
                                    .ai
                                    .connection
                                    .as_ref()
                                    .is_some_and(|c| c.key.id() == connection_id);
                                if current {
                                    controller.ai_request(request, reply);
                                } else {
                                    let _ = reply.send(Answer::Disconnected {});
                                }
                            }
                            None => {
                                let _ = reply.send(Answer::Locked {});
                            }
                        }
                    });
                    if sent.is_err() {
                        Answer::Locked {}
                    } else {
                        answer
                            .recv_timeout(agents::WAIT_AT_MOST)
                            .unwrap_or(Answer::Denied {})
                    }
                }
                Err(_) => return refused(Refusal::BadRequest),
            };
            let text = serde_json::to_vec(&answer).unwrap_or_default();
            match key.seal_answer(counter, &nonce, &text) {
                Some(sealed) => sealed.to_vec(),
                None => refused(Refusal::BadRequest),
            }
        }
    }
}

fn listen() -> anyhow::Result<Listener> {
    let name = browser_link::ai_pipe_name()?;
    let mut server = browser_link::Server::bind_any(&name)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    std::thread::spawn(move || {
        while !stopping.load(Ordering::SeqCst) {
            let served = server.serve_one_from_client(serve);
            if served.is_err() && !stopping.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    });
    Ok(Listener { stop, name })
}

/// A random id for a job, 128 bits as hex.
fn job_id() -> Option<String> {
    // 32 random bytes from the system's source; half of them name the job.
    let random = PairingKey::generate()?;
    Some(random.to_hex()[..32].to_owned())
}

/// How a program is named in the questions: its file name, and its folder after it.
fn program_line(program: &Path) -> String {
    program.display().to_string()
}

impl Controller {
    /// The switch reflects the applied setting. Enabling it is a separate, verified action.
    pub(super) fn ai_setting_toggled(&self, enabled: bool) {
        let app = self.app();
        let was_enabled = self.state.borrow().settings.ai_agents;
        app.set_ai_agents(was_enabled);
        if enabled == was_enabled {
            return;
        }
        if enabled {
            // The MCP server add-on left out at install: nothing to turn on.
            if !self.state.borrow().addons.mcp {
                return;
            }
            if !app.get_busy() && self.state.borrow().session.is_some() {
                self.clear_secret(field::AI_CONNECT);
                self.set_error(error::NONE, "");
                app.set_ai_enable_confirm(true);
            }
        } else {
            self.state.borrow_mut().settings.ai_agents = false;
            app.set_ai_agents(false);
            self.apply_ai_link();
            if let Err(err) = Self::persist_ai_setting(false) {
                self.set_error(error::FILE, &err.to_string());
            }
        }
    }

    pub(super) fn ai_enable_decided(&self, allow: bool) {
        let app = self.app();
        if !app.get_ai_enable_confirm() || app.get_busy() {
            return;
        }
        if !allow {
            self.close_ai_enable();
            self.set_error(error::NONE, "");
            return;
        }
        let typed = Zeroizing::new(
            self.state.borrow().secrets[field::AI_CONNECT]
                .as_str()
                .to_owned(),
        );
        self.clear_secret(field::AI_CONNECT);
        if typed.is_empty() {
            self.set_error(error::WRONG_CURRENT, "");
            return;
        }
        let Some(session) = self.state.borrow_mut().session.take() else {
            return;
        };
        let path = self.state.borrow().path.clone();
        self.run_job(
            move || match super::verify_current(&path, &typed, &session) {
                Ok(()) => JobResult::AiEnableVerified { session },
                Err((code, detail)) => JobResult::Failed {
                    code,
                    detail,
                    session: Some(session),
                },
            },
        );
    }

    pub(super) fn ai_enable_verified(&self) {
        let app = self.app();
        if !app.get_ai_enable_confirm() {
            return;
        }
        self.close_ai_enable();
        let listener = if self.state.borrow().runner == Runner::Inline {
            None
        } else {
            match listen() {
                Ok(listener) => Some(listener),
                Err(err) => {
                    self.set_error(error::AI_LINK, &format!("{err:#}"));
                    return;
                }
            }
        };
        if let Err(err) = Self::persist_ai_setting(true) {
            self.set_error(error::FILE, &err.to_string());
            return;
        }
        let mut state = self.state.borrow_mut();
        state.settings.ai_agents = true;
        state.ai.listener = listener;
        drop(state);
        app.set_ai_agents(true);
    }

    fn close_ai_enable(&self) {
        if self.app().get_ai_enable_confirm() {
            self.clear_secret(field::AI_CONNECT);
            self.app().set_ai_enable_confirm(false);
        }
    }

    fn persist_ai_setting(enabled: bool) -> anyhow::Result<()> {
        let mut device = DeviceState::load()?;
        device.settings.ai_agents = enabled;
        device.save()
    }

    /// Settings → Security → "AI agents": the pipe listens while it is on. Turned off, the
    /// connection ends. Not in tests (they call the handlers themselves).
    pub(super) fn apply_ai_link(&self) {
        let on = self.state.borrow().settings.ai_agents && self.state.borrow().addons.mcp;
        self.state.borrow_mut().ai.listener = None;
        if !on {
            self.ai_disconnect();
            return;
        }
        if self.state.borrow().runner == Runner::Inline {
            return;
        }
        match listen() {
            Ok(listener) => self.state.borrow_mut().ai.listener = Some(listener),
            Err(err) => self.set_error(error::AI_LINK, &format!("{err:#}")),
        }
    }

    /// Step 1 of connecting: the app's half of the key agreement. Only the latest request is
    /// kept.
    pub(crate) fn ai_connect(&self, name: &str, commit: &str, client: Client) -> Vec<u8> {
        if !self.state.borrow().settings.ai_agents {
            return refused(Refusal::NotConnected);
        }
        let (Some(name), Some(offer)) = (agents::shown_name(name), Offer::new(commit)) else {
            return refused(Refusal::BadRequest);
        };
        let key = offer.public_hex();
        self.state.borrow_mut().ai.offer = Some((offer, name, client));
        serde_json::to_vec(&Reply::Offer { key }).unwrap_or_default()
    }

    /// Step 3: the agent's key, checked against its commitment. The connection then waits for
    /// the person, who compares the codes and types the master password.
    pub(crate) fn ai_reveal(&self, key: &str, program: &Path) -> Vec<u8> {
        let Some((offer, name, client)) = self.state.borrow_mut().ai.offer.take() else {
            return refused(Refusal::BadRequest);
        };
        if client.program.as_deref() != Some(program) {
            return refused(Refusal::BadRequest);
        }
        let Some(pending) = offer.finish(key) else {
            return refused(Refusal::BadRequest);
        };
        let vault_id = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|session| session.vault.id_hex());
        let Some(vault_id) = vault_id else {
            return refused(Refusal::Locked);
        };
        // Pending requests belong to the connection that opened them.
        let previous = self
            .state
            .borrow()
            .ai
            .connection
            .as_ref()
            .map(|c| c.approved);
        if previous == Some(true) {
            self.ai_disconnect();
        }
        let replaced = previous == Some(false);
        self.state.borrow_mut().ai.connection = Some(Connection {
            browser: None,
            key: pending.key,
            code: pending.code.clone(),
            name: name.clone(),
            program: program.to_owned(),
            vault_id,
            approved: false,
            automatic: false,
            automatic_save: false,
            save_offers: HashSet::new(),
            fill_epoch: 0,
            until: Instant::now(),
            refusals: 0,
            replay: Replay::default(),
        });
        self.clear_secret(field::AI_CONNECT);
        let app = self.app();
        app.set_ai_connect_name(SharedString::from(name));
        app.set_ai_connect_program(SharedString::from(program_line(program)));
        app.set_ai_connect_parent(SharedString::from(
            client
                .parent
                .as_deref()
                .map(program_line)
                .unwrap_or_default(),
        ));
        app.set_ai_connect_code_chars(super::browser::code_chars(&pending.code));
        app.set_ai_connect_code(SharedString::from(pending.code));
        // Two requests at once: one of them isn't the person's agent. The code shown is the
        // newer one's, and the dialog says so.
        self.set_error(
            if replaced {
                error::PAIRING_REPLACED
            } else {
                error::NONE
            },
            "",
        );
        self.update_ai_settings();
        if self.state.borrow().runner != Runner::Inline {
            self.show_from_tray();
            self.bring_to_front();
        }
        serde_json::to_vec(&Reply::Waiting {}).unwrap_or_default()
    }

    /// The person's answer to the connect dialog: connecting needs the master password,
    /// checked against the vault file.
    pub(super) fn ai_connect_decided(&self, allow: bool) {
        let app = self.app();
        if !allow {
            let waiting = self
                .state
                .borrow()
                .ai
                .connection
                .as_ref()
                .filter(|c| !c.approved)
                .map(|c| c.name.clone());
            if let Some(name) = waiting {
                self.state.borrow_mut().ai.connection = None;
                self.log_event(
                    Event::new(kind::AI_FAILED, super::view::now_unix())
                        .title(&name)
                        .detail("denied"),
                );
            }
            self.close_ai_connect();
            self.update_ai_settings();
            return;
        }
        let Some(code) = self
            .state
            .borrow()
            .ai
            .connection
            .as_ref()
            .filter(|c| !c.approved)
            .map(|c| c.code.clone())
        else {
            self.close_ai_connect();
            return;
        };
        let typed = Zeroizing::new(
            self.state.borrow().secrets[field::AI_CONNECT]
                .as_str()
                .to_owned(),
        );
        if typed.is_empty() {
            self.set_error(error::WRONG_CURRENT, "");
            return;
        }
        let Some(session) = self.state.borrow_mut().session.take() else {
            return;
        };
        let path = self.state.borrow().path.clone();
        app.set_busy(true);
        self.run_job(
            move || match super::verify_current(&path, &typed, &session) {
                Ok(()) => JobResult::AiConnectVerified { session, code },
                Err((code, detail)) => JobResult::Failed {
                    code,
                    detail,
                    session: Some(session),
                },
            },
        );
    }

    /// The master password was right: the connection whose code was shown is approved (not
    /// one that replaced it meanwhile).
    pub(super) fn ai_connect_verified(&self, code: &str) {
        self.app().set_busy(false);
        let browser = self.open_browser_connections().and_then(|browsers| {
            let [only] = browsers.as_slice() else {
                return None;
            };
            Some(only.id())
        });
        let accepted = {
            let mut state = self.state.borrow_mut();
            let vault_id = state.session.as_ref().map(|session| session.vault.id_hex());
            match state.ai.connection.as_mut() {
                Some(connection)
                    if !connection.approved
                        && connection.code == code
                        && vault_id.as_ref() == Some(&connection.vault_id) =>
                {
                    connection.approved = true;
                    connection.browser = browser;
                    connection.code.zeroize();
                    connection.until = Instant::now() + agents::CONNECTED_FOR;
                    Some((connection.name.clone(), connection.until))
                }
                _ => None,
            }
        };
        self.close_ai_connect();
        if let Some((name, until)) = accepted {
            self.log_event(Event::new(kind::AI_CONNECTED, super::view::now_unix()).title(&name));
            self.notify(notice::AI_CONNECTED, &name);
            self.ai_expiry_timer(until);
        }
        self.update_ai_settings();
    }

    fn close_ai_connect(&self) {
        self.clear_secret(field::AI_CONNECT);
        let app = self.app();
        app.set_busy(false);
        app.set_ai_connect_code(SharedString::new());
        app.set_ai_connect_code_chars(ModelRc::default());
        app.set_ai_connect_name(SharedString::new());
        app.set_ai_connect_program(SharedString::new());
        app.set_ai_connect_parent(SharedString::new());
        self.set_error(error::NONE, "");
    }

    /// The setting is scoped to this connection. The switch initially opens a password dialog.
    pub(super) fn ai_auto_open(&self, saving: bool) {
        let app = self.app();
        let state = self.state.borrow();
        let Some(connection) = state.ai.connection.as_ref().filter(|c| {
            state.settings.ai_agents
                && c.approved
                && c.until > Instant::now()
                && state.session.is_some()
        }) else {
            return;
        };
        let automatic = if saving {
            connection.automatic_save
        } else {
            connection.automatic
        };
        drop(state);
        if automatic {
            if saving {
                if let Some(connection) = self.state.borrow_mut().ai.connection.as_mut() {
                    connection.automatic_save = false;
                }
                self.update_ai_settings();
            } else {
                self.ai_revoke_auto();
            }
        } else {
            self.clear_secret(field::AI_CONNECT);
            self.set_error(error::NONE, "");
            app.set_ai_auto_confirm(if saving { 2 } else { 1 });
        }
    }

    pub(super) fn ai_auto_decided(&self, allow: bool) {
        let app = self.app();
        let mode = app.get_ai_auto_confirm();
        if mode == 0 || app.get_busy() {
            return;
        }
        if !allow {
            self.clear_secret(field::AI_CONNECT);
            self.set_error(error::NONE, "");
            app.set_ai_auto_confirm(0);
            return;
        }
        let (connection, typed) = {
            let state = self.state.borrow();
            let connection = state
                .ai
                .connection
                .as_ref()
                .filter(|c| state.settings.ai_agents && c.approved && c.until > Instant::now())
                .map(|c| c.until);
            let typed = Zeroizing::new(state.secrets[field::AI_CONNECT].as_str().to_owned());
            (connection, typed)
        };
        let Some(until) = connection else {
            return;
        };
        if typed.is_empty() {
            self.set_error(error::WRONG_CURRENT, "");
            return;
        }
        let Some(session) = self.state.borrow_mut().session.take() else {
            return;
        };
        let path = self.state.borrow().path.clone();
        self.run_job(
            move || match super::verify_current(&path, &typed, &session) {
                Ok(()) => JobResult::AiAutoVerified {
                    session,
                    until,
                    saving: mode == 2,
                },
                Err((code, detail)) => JobResult::Failed {
                    code,
                    detail,
                    session: Some(session),
                },
            },
        );
    }

    pub(super) fn ai_auto_verified(&self, until: Instant, saving: bool) {
        let app = self.app();
        if app.get_ai_auto_confirm() != (if saving { 2 } else { 1 }) {
            return;
        }
        self.clear_secret(field::AI_CONNECT);
        app.set_ai_auto_confirm(0);
        let agent = {
            let mut state = self.state.borrow_mut();
            let enabled = state.settings.ai_agents;
            state
                .ai
                .connection
                .as_mut()
                .filter(|c| enabled && c.approved && c.until == until && until > Instant::now())
                .map(|c| {
                    if saving {
                        c.automatic_save = true;
                    } else {
                        c.automatic = true;
                    }
                    c.name.clone()
                })
        };
        if let Some(name) = agent {
            self.log_event(
                Event::new(kind::AI_AUTO, super::view::now_unix())
                    .title(&name)
                    .detail(if saving { "save" } else { "fill" }),
            );
        }
        self.update_ai_settings();
    }

    fn ai_revoke_auto(&self) {
        self.app().set_ai_auto_confirm(0);
        let mut state = self.state.borrow_mut();
        if let Some(connection) = state.ai.connection.as_mut() {
            connection.automatic = false;
        }
        let automatic_job = state
            .ai
            .job
            .as_ref()
            .is_some_and(|job| job.automatic && job.what != What::ReviewSave);
        drop(state);
        if automatic_job {
            self.ai_drop_waiting(Answer::Denied {});
        }
        self.update_ai_settings();
    }

    /// The connection ends (Settings → Disconnect, the setting turned off, the agent's own
    /// request, three refusals): a question or a fill waiting is refused.
    pub(super) fn ai_disconnect(&self) {
        self.ai_end(false);
    }

    fn ai_end(&self, expired: bool) {
        if self.app().get_ai_auto_confirm() != 0 {
            self.clear_secret(field::AI_CONNECT);
            self.app().set_ai_auto_confirm(0);
        }
        let agent = self
            .state
            .borrow()
            .ai
            .connection
            .as_ref()
            .filter(|c| c.approved)
            .map(|c| c.name.clone());
        if let Some(name) = agent {
            let detail = if expired { "expired" } else { "disconnected" };
            self.log_event(
                Event::new(kind::AI_ENDED, super::view::now_unix())
                    .title(&name)
                    .detail(detail),
            );
        }
        let had = self.state.borrow_mut().ai.connection.take();
        self.rotation_ended();
        if self.state.borrow().ai.asking.is_some() {
            self.ai_answer_asking(None, Answer::Disconnected {});
        }
        self.ai_drop_waiting(Answer::Disconnected {});
        self.state.borrow_mut().ai.offer = None;
        if !self.app().get_ai_connect_code().is_empty() {
            self.close_ai_connect();
        }
        if had.is_some_and(|c| c.approved) {
            self.notify(notice::AI_DISCONNECTED, "");
        }
        self.update_ai_settings();
    }

    fn ai_expiry_timer(&self, until: Instant) {
        let weak = self.this.borrow().clone();
        let delay = until
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(60));
        slint::Timer::single_shot(delay, move || {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            let current = controller
                .state
                .borrow()
                .ai
                .connection
                .as_ref()
                .is_some_and(|c| c.approved && c.until == until);
            if current {
                if Instant::now() >= until {
                    controller.ai_end(true);
                } else {
                    controller.update_ai_settings();
                    controller.ai_expiry_timer(until);
                }
            }
        });
    }

    #[cfg(test)]
    pub(crate) fn expire_ai_for_test(&self) {
        self.state
            .borrow_mut()
            .ai
            .connection
            .as_mut()
            .unwrap()
            .until = Instant::now();
    }

    fn ai_log_request(&self, event: u16, origin: &Origin, detail: &'static str) {
        let name = self
            .state
            .borrow()
            .ai
            .connection
            .as_ref()
            .map(|c| c.name.clone())
            .unwrap_or_default();
        self.log_event(
            Event::new(event, super::view::now_unix())
                .site(origin.as_str())
                .title(&name)
                .detail(detail),
        );
    }

    pub(super) fn remember_agent_save_offer(&self, id: String) {
        let mut state = self.state.borrow_mut();
        let vault = state.session.as_ref().map(|session| session.vault.id_hex());
        if let Some(connection) = state.ai.connection.as_mut().filter(|connection| {
            connection.approved
                && connection.until > Instant::now()
                && vault.as_ref() == Some(&connection.vault_id)
        }) {
            connection.save_offers.insert(id);
        }
    }

    pub(super) fn forget_agent_save_offer(&self, id: &str) {
        if let Some(connection) = self.state.borrow_mut().ai.connection.as_mut() {
            connection.save_offers.remove(id);
        }
    }

    pub(super) fn agent_may_apply_save_offer(&self, id: &str) -> bool {
        self.state
            .borrow()
            .ai
            .connection
            .as_ref()
            .is_some_and(|connection| {
                connection.automatic_save && connection.save_offers.contains(id)
            })
    }

    /// Settings → Security shows the agent connected (its name and until when), if any.
    pub(super) fn update_ai_settings(&self) {
        let shown = self
            .state
            .borrow()
            .ai
            .connection
            .as_ref()
            .filter(|c| c.approved && c.until > Instant::now())
            .map(|c| {
                let left = c.until.saturating_duration_since(Instant::now());
                (
                    c.name.clone(),
                    i32::try_from(left.as_secs().div_ceil(60)).unwrap_or(i32::MAX),
                    c.automatic,
                    c.automatic_save,
                )
            });
        let app = self.app();
        let (name, minutes, automatic, automatic_save) = shown.unwrap_or_default();
        app.set_ai_connected(SharedString::from(name));
        app.set_ai_connected_minutes(minutes);
        app.set_ai_auto_on(automatic);
        app.set_ai_auto_save(automatic_save);
    }

    /// A sealed request opened with the connection's key: the key (to seal the answer), the
    /// request and its nonce. Only from the program that connected, never twice.
    #[allow(clippy::type_complexity)]
    pub(crate) fn ai_open(
        &self,
        counter: u64,
        data: &str,
        program: &Path,
    ) -> Result<(PairingKey, Zeroizing<Vec<u8>>, [u8; 12]), Refusal> {
        let mut state = self.state.borrow_mut();
        if !state.settings.ai_agents {
            return Err(Refusal::NotConnected);
        }
        let connection = state.ai.connection.as_mut().ok_or(Refusal::NotConnected)?;
        if connection.program != program {
            return Err(Refusal::NotConnected);
        }
        let opened = connection
            .key
            .open_request(counter, data)
            .ok_or(Refusal::NotConnected)?;
        if !connection.replay.accept(counter, now_ms()) {
            return Err(Refusal::NotConnected);
        }
        Ok((connection.key.clone(), opened.body, opened.nonce))
    }

    /// A request of the connected agent. Answered at once, except a fill: that waits for the
    /// person, then for the extension.
    pub(crate) fn ai_request(&self, request: Request, reply: mpsc::Sender<Answer>) {
        let (approved, expired, vault_open, vault_changed) = {
            let state = self.state.borrow();
            if !state.addons.mcp || !state.settings.ai_agents {
                let _ = reply.send(Answer::Disconnected {});
                return;
            }
            match state.ai.connection.as_ref() {
                Some(c) => (
                    c.approved,
                    c.approved && c.until <= Instant::now(),
                    state.session.is_some(),
                    state
                        .session
                        .as_ref()
                        .is_some_and(|session| session.vault.id_hex() != c.vault_id),
                ),
                None => {
                    let _ = reply.send(Answer::Disconnected {});
                    return;
                }
            }
        };
        if expired || vault_changed {
            self.ai_end(expired);
            let _ = reply.send(Answer::Disconnected {});
            return;
        }
        let answer = match request {
            Request::Status {} => {
                let minutes_left = self
                    .state
                    .borrow()
                    .ai
                    .connection
                    .as_ref()
                    .filter(|c| c.approved)
                    .map_or(0, |c| {
                        let left = c.until.saturating_duration_since(Instant::now());
                        u32::try_from(left.as_secs().div_ceil(60)).unwrap_or(u32::MAX)
                    });
                Answer::Status {
                    approved,
                    vault_open,
                    minutes_left,
                }
            }
            Request::Disconnect {} => {
                self.ai_disconnect();
                Answer::Disconnected {}
            }
            // Nothing else before the person approved the connection.
            _ if !approved => Answer::Denied {},
            _ if !vault_open => Answer::Locked {},
            Request::HasLogin { site } => {
                let url = if site.contains("://") {
                    site
                } else {
                    format!("https://{}", site.trim().trim_end_matches('/'))
                };
                match Origin::of_page(&url) {
                    Ok(origin) => {
                        let count = self.ai_logins(&origin, What::Login).len();
                        Answer::HasLogin {
                            found: count > 0,
                            count: u32::try_from(count).unwrap_or(u32::MAX),
                        }
                    }
                    Err(_) => Answer::NotAWebsite {},
                }
            }
            // A change goes only through `change_password` (the rotation list).
            Request::Fill {
                what: What::Change, ..
            } => Answer::NotInScope {},
            Request::Fill {
                url,
                tab,
                what,
                reason,
                id,
            } => return self.ai_ask_fill(&url, tab, what, &reason, id.as_deref(), reply),
            Request::RotationList {} => self.ai_rotation_list(),
            Request::ChangePassword { id, url, tab } => {
                return self.ai_change_password(&id, &url, tab, reply);
            }
            Request::ConfirmChange { id, result } => self.ai_confirm_change(&id, result),
        };
        let _ = reply.send(answer);
    }

    /// The logins saved for `origin` that reach the browser (a folder kept out of it, or kept
    /// to another browser, is not offered): with `what` a code, only those with one-time codes
    /// (not counter-based ones). Only the fields the approval dialog displays are kept.
    fn ai_logins(&self, origin: &Origin, what: What) -> Vec<Login> {
        let pairings = self.open_browser_connections().unwrap_or_default();
        let state = self.state.borrow();
        let Some(session) = state.session.as_ref() else {
            return Vec::new();
        };
        let vault = &session.vault;
        let mut found: Vec<_> = vault
            .item_ids()
            .filter_map(|id| {
                let item = vault.get_item(&id).ok()?;
                // A critical login (U100) is never offered to an agent.
                let fits = item.kind == ItemKind::Login
                    && item.is_active()
                    && !item.template
                    && !item.is_critical()
                    && (vault.reaches_browser(&item, None)
                        || pairings
                            .iter()
                            .any(|connection| vault.reaches_browser(&item, Some(connection.id()))))
                    && item_matches(&item.urls, origin);
                let has_code = item.sealed.as_ref().map_or_else(
                    || Totp::parse(&item.totp).is_ok_and(|totp| !totp.is_counter_based()),
                    |sealed| sealed.has_totp,
                );
                (fits && (what == What::Login || has_code)).then(|| Login {
                    id,
                    title: item.title.clone(),
                    username: item.username.clone(),
                    url: item.urls.first().cloned().unwrap_or_default(),
                    icon_url: item.icon_url.clone(),
                    guarded: vault.guards(&item),
                })
            })
            .collect();
        found.sort_by_cached_key(|login| login.label().to_lowercase());
        found
    }

    /// A fill asked for: refused at once when it can't be, else shown to the person.
    fn ai_ask_fill(
        &self,
        url: &str,
        tab: Option<u32>,
        what: What,
        reason: &str,
        named: Option<&str>,
        reply: mpsc::Sender<Answer>,
    ) {
        let busy = {
            let state = self.state.borrow();
            state.ai.asking.is_some() || state.ai.job.is_some() || state.cli_pending.is_some()
        };
        if busy || self.password_draft_open() {
            let _ = reply.send(Answer::Busy {});
            return;
        }
        let Ok(origin) = Origin::of_page(url) else {
            let _ = reply.send(Answer::NotAWebsite {});
            return;
        };
        if what == What::Generate {
            self.open_password_draft(origin, tab, None, reply);
            return;
        }
        if what == What::ReviewSave {
            let allowed = {
                let state = self.state.borrow();
                state.settings.browser_extension
                    && state.settings.browser_saves
                    && !rules::refused(&state.settings.site_rules, "save", url)
            };
            if allowed {
                use super::pending_saves::Review;
                let outcome = match self.review_staged_saves(&origin, tab) {
                    Review::Missing => {
                        // A legacy browser offer has no desktop proof it came from this session.
                        self.ai_queue_fill(origin, what, tab, None, reply, false, false);
                        return;
                    }
                    Review::Waiting => Outcome::ReviewPending,
                    Review::Saved => Outcome::Saved,
                    Review::Updated => Outcome::Updated,
                };
                if matches!(outcome, Outcome::Saved | Outcome::Updated) {
                    self.ai_log_request(
                        kind::AI_SAVED,
                        &origin,
                        if outcome == Outcome::Saved {
                            "saved"
                        } else {
                            "updated"
                        },
                    );
                }
                let _ = reply.send(Answer::Filled { outcome });
            } else {
                let _ = reply.send(Answer::NeverSave {});
            }
            return;
        }
        if rules::refused(
            &self.state.borrow().settings.site_rules,
            fill_kind(what),
            url,
        ) {
            let _ = reply.send(Answer::NeverFill {});
            return;
        }
        let logins = self.ai_logins(&origin, what);
        if logins.is_empty() {
            let _ = reply.send(Answer::NoLogin {});
            return;
        }
        // A login of the rotation list: allowed by the list, no question.
        if let Some(i) = self.scoped_login(&logins, named) {
            self.ai_queue_scoped(origin, what, tab, &logins[i], reply);
            return;
        }
        let allow_presence = logins.iter().all(|login| !login.guarded);
        let automatic = self
            .state
            .borrow()
            .ai
            .connection
            .as_ref()
            .is_some_and(|c| c.automatic);
        if let [login] = logins.as_slice()
            && automatic
            && !login.guarded
        {
            self.ai_queue_fill(
                origin,
                what,
                tab,
                Some((login.id, login.label())),
                reply,
                true,
                true,
            );
            return;
        }
        let check = {
            let state = self.state.borrow();
            state.session.as_ref().map_or(0, |session| {
                protection::check_code(session.vault.item_guard().check)
            })
        };
        let name = self
            .state
            .borrow()
            .ai
            .connection
            .as_ref()
            .map(|c| c.name.clone())
            .unwrap_or_default();
        let reason: String = reason
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let app = self.app();
        app.set_ai_ask_name(SharedString::from(name));
        let port = origin
            .as_str()
            .strip_prefix("https://")
            .and_then(|authority| authority.strip_prefix(origin.host()))
            .unwrap_or_default();
        app.set_ai_ask_site(SharedString::from(format!(
            "{}{port}",
            display_host(origin.host())
        )));
        app.set_ai_ask_what(i32::from(what == What::Code));
        app.set_ai_ask_reason(SharedString::from(reason.trim()));
        let (logins, rows): (Vec<_>, Vec<_>) = logins
            .into_iter()
            .map(|login| {
                let icon =
                    self.icon_for(ItemKind::Login, &login.url, &login.icon_url, &login.title);
                let line = login.label();
                let row = ItemRow {
                    title: login.title.into(),
                    subtitle: login.username.into(),
                    icon: icon.image,
                    has_icon: icon.has_image,
                    initial: icon.initial,
                    tint: icon.tint,
                    glyph: icon.glyph,
                    glyph_color: icon.glyph_color,
                    glyph_bg: icon.glyph_bg,
                    ..Default::default()
                };
                ((login.id, line), row)
            })
            .unzip();
        app.set_ai_ask_logins(ModelRc::new(VecModel::from(rows)));
        app.set_ai_ask_choice(0);
        app.set_ai_ask_hello(self.ai_hello(allow_presence).is_some());
        app.set_ai_ask_check(check);
        self.clear_secret(field::REPROMPT);
        self.set_error(error::NONE, "");
        app.set_ai_asking(true);
        let at = Instant::now();
        self.state.borrow_mut().ai.asking = Some(Asking {
            reply,
            origin,
            what,
            tab,
            logins,
            at,
            allow_presence,
            checking_presence: false,
        });
        if self.state.borrow().runner != Runner::Inline {
            self.show_from_tray();
            self.bring_to_front();
        }
        // No answer in time: no (the agent stops waiting then too).
        let weak = self.this.borrow().clone();
        slint::Timer::single_shot(agents::ANSWER_TIME, move || {
            if let Some(controller) = weak.upgrade() {
                let late = controller
                    .state
                    .borrow()
                    .ai
                    .asking
                    .as_ref()
                    .is_some_and(|asking| asking.at == at);
                if late {
                    controller.ai_decide(false);
                }
            }
        });
    }

    /// The item lock's Hello key can open the guard. The vault's ordinary Hello key proves
    /// presence only, so it can approve a fill for unguarded items without opening the lock.
    fn ai_hello(&self, allow_presence: bool) -> Option<AgentHello> {
        let state = self.state.borrow();
        if !state.quick_available {
            return None;
        }
        let verifier = state.verifier.as_ref()?;
        let vault = &state.session.as_ref()?.vault;
        let vault_id = vault.id_hex();
        if quick_unlock::item_lock_enrolled(&vault_id) {
            return Some(AgentHello::ItemLock);
        }
        (allow_presence
            && vault.item_guard().check == GuardCheck::Master
            && quick_unlock::is_enrolled(&vault_id))
        .then(|| AgentHello::Presence {
            verifier: verifier.clone(),
            vault_id,
        })
    }

    /// The person's answer to a fill, for the login chosen when they clicked Allow once.
    pub(super) fn ai_decide(&self, allow: bool) {
        let request = self
            .state
            .borrow()
            .ai
            .asking
            .as_ref()
            .map(|asking| (asking.at, asking.allow_presence));
        let Some((request, allow_presence)) = request else {
            return;
        };
        if !allow {
            self.ai_answer_asking(None, Answer::Denied {});
            return;
        }
        let app = self.app();
        let choice = usize::try_from(app.get_ai_ask_choice()).unwrap_or(usize::MAX);
        let then = AfterUnlock::AiAllow { request, choice };
        match self.ai_hello(allow_presence) {
            Some(AgentHello::ItemLock) => self.unlock_secrets_hello(then),
            Some(AgentHello::Presence { verifier, vault_id }) => {
                let mut state = self.state.borrow_mut();
                let Some(asking) = state
                    .ai
                    .asking
                    .as_mut()
                    .filter(|asking| !asking.checking_presence)
                else {
                    return;
                };
                asking.checking_presence = true;
                drop(state);
                self.run_job(move || JobResult::AiPresenceChecked {
                    request,
                    choice,
                    // The person's presence only (a fresh challenge): the secret that
                    // opens the vault isn't made for it.
                    verified: verifier.verify(&vault_id).is_ok(),
                });
            }
            None if app.get_ai_ask_hello() => app.set_ai_ask_hello(false),
            None => self.unlock_secrets(then),
        }
    }

    pub(super) fn ai_presence_checked(&self, request: Instant, choice: usize, verified: bool) {
        let current = {
            let mut state = self.state.borrow_mut();
            state
                .ai
                .asking
                .as_mut()
                .filter(|asking| asking.at == request)
                .map(|asking| {
                    asking.checking_presence = false;
                })
                .is_some()
        };
        if current && verified && matches!(self.ai_hello(true), Some(AgentHello::Presence { .. })) {
            self.ai_answer_asking(Some((choice, true)), Answer::Denied {});
        }
    }

    /// The check passed: the fill becomes a job for the extension.
    pub(super) fn ai_allowed(&self, request: Instant, choice: usize) {
        let current = self
            .state
            .borrow()
            .ai
            .asking
            .as_ref()
            .is_some_and(|asking| asking.at == request);
        if current {
            self.ai_answer_asking(Some((choice, false)), Answer::Denied {});
        }
    }

    /// Closes the question: with `chosen`, the login at that place in its list is approved
    /// (a job for the extension); else `refusal` goes back to the agent.
    fn ai_answer_asking(&self, chosen: Option<(usize, bool)>, refusal: Answer) {
        let Some(asking) = self.state.borrow_mut().ai.asking.take() else {
            return;
        };
        self.clear_secret(field::REPROMPT);
        let app = self.app();
        app.set_ai_asking(false);
        app.set_ai_ask_logins(ModelRc::default());
        let approved = chosen.and_then(|(i, presence_only)| {
            asking
                .logins
                .get(i)
                .cloned()
                .map(|(item, line)| (item, line, presence_only))
        });
        let Some((item, line, presence_only)) = approved else {
            let _ = asking.reply.send(refusal.clone());
            if matches!(refusal, Answer::Denied {}) {
                self.ai_log_request(kind::AI_FAILED, &asking.origin, "denied");
                self.ai_refused();
            }
            return;
        };
        if let Some(connection) = self.state.borrow_mut().ai.connection.as_mut() {
            connection.refusals = 0;
        }
        self.ai_queue_fill(
            asking.origin,
            asking.what,
            asking.tab,
            Some((item, line)),
            asking.reply,
            presence_only,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn ai_queue_fill(
        &self,
        origin: Origin,
        what: What,
        tab: Option<u32>,
        login: Option<(ItemId, String)>,
        reply: mpsc::Sender<Answer>,
        presence_only: bool,
        automatic: bool,
    ) {
        let Some(id) = job_id() else {
            let _ = reply.send(Answer::Denied {});
            return;
        };
        self.state.borrow_mut().ai.job = Some(Job {
            id: id.clone(),
            origin,
            login,
            what,
            tab,
            reply,
            picked: None,
            handed: false,
            document: None,
            handed_stamp: None,
            presence_only,
            automatic,
            scoped: false,
            fresh: false,
            change_stamp: None,
            generated: None,
        });
        // Not picked up in time: the extension isn't listening.
        let weak = self.this.borrow().clone();
        slint::Timer::single_shot(agents::PICKUP_TIME, move || {
            if let Some(controller) = weak.upgrade() {
                let unpicked = controller
                    .state
                    .borrow()
                    .ai
                    .job
                    .as_ref()
                    .is_some_and(|job| job.id == id && job.picked.is_none());
                if unpicked {
                    controller.ai_drop_waiting(Answer::NoExtension {});
                }
            }
        });
    }

    /// A refusal: three in a row end the connection.
    fn ai_refused(&self) {
        let end = {
            let mut state = self.state.borrow_mut();
            state.ai.connection.as_mut().is_some_and(|c| {
                c.refusals += 1;
                c.refusals >= agents::REFUSALS_TO_DISCONNECT
            })
        };
        if end {
            self.ai_disconnect();
        }
    }

    /// The fill waiting for the extension, if any, ends with `answer`.
    fn ai_drop_waiting(&self, answer: Answer) {
        let waiting = self.state.borrow_mut().ai.job.take();
        if let Some(job) = waiting {
            if matches!(
                answer,
                Answer::NoExtension {}
                    | Answer::Filled {
                        outcome: Outcome::TimedOut | Outcome::CertificateUnverified
                    }
            ) {
                self.ai_log_request(kind::AI_FAILED, &job.origin, "failed");
            }
            let _ = job.reply.send(answer);
        }
    }

    /// The vault locked: a question waiting is refused, a fill waiting is dropped. The
    /// connection stays.
    pub(super) fn ai_on_lock(&self) {
        self.close_ai_enable();
        if self.state.borrow().ai.asking.is_some() {
            self.ai_answer_asking(None, Answer::Locked {});
        }
        self.ai_drop_waiting(Answer::Locked {});
        self.rotation_on_lock();
        self.ai_revoke_auto();
        if let Some(connection) = self.state.borrow_mut().ai.connection.as_mut() {
            connection.automatic_save = false;
            connection.save_offers.clear();
            connection.fill_epoch = connection.fill_epoch.wrapping_add(1);
        }
        self.update_ai_settings();
    }

    /// The extension's side of a fill (`agent_job`, `agent_fill`, `agent_done`), answered by
    /// the app itself.
    pub(super) fn ai_extension(
        &self,
        kind: &str,
        request: &[u8],
        pairing: [u8; 8],
    ) -> Zeroizing<Vec<u8>> {
        use vault_browser::protocol::Request as Asked;
        let bad = || Zeroizing::new(br#"{"type":"error","code":"bad_request"}"#.to_vec());
        let Ok(asked) = serde_json::from_slice::<Asked>(request) else {
            return bad();
        };
        match (kind, asked) {
            ("agent_job", Asked::AgentJob { peek, take }) => {
                self.ai_job_for_extension(pairing, peek, take.as_deref())
            }
            ("agent_fill", Asked::AgentFill { job, url, document }) => {
                if document.len() == 32 && document.bytes().all(|b| b.is_ascii_hexdigit()) {
                    self.ai_fill_for_extension(&job, &url, pairing, document)
                } else {
                    bad()
                }
            }
            ("agent_continue", Asked::AgentContinue { job, url, document }) => {
                if self.ai_may_submit(&job, &url, pairing, &document) {
                    Zeroizing::new(br#"{"type":"agent_continue"}"#.to_vec())
                } else {
                    bad()
                }
            }
            ("agent_save", Asked::AgentSave { .. }) => {
                Zeroizing::new(br#"{"type":"error","code":"no_match"}"#.to_vec())
            }
            ("agent_done", Asked::AgentDone { job, outcome }) => {
                let taken = {
                    let mut state = self.state.borrow_mut();
                    match state.ai.job.as_ref() {
                        Some(waiting) if waiting.id == job && waiting.picked == Some(pairing) => {
                            state.ai.job.take()
                        }
                        _ => None,
                    }
                };
                if let Some(job) = taken {
                    let outcome = match Outcome::parse(&outcome) {
                        Outcome::Saved | Outcome::Updated => Outcome::Failed,
                        other => other,
                    };
                    if job.what == What::Change {
                        self.rotation_change_done(&job, outcome);
                    }
                    if let Some((_, title)) = &job.login
                        && job.handed
                        && matches!(
                            outcome,
                            Outcome::Submitted | Outcome::Filled | Outcome::UsernameOnly
                        )
                    {
                        self.notify(notice::AI_FILLED, title);
                    } else if !matches!(
                        outcome,
                        Outcome::ReviewOpened | Outcome::Saved | Outcome::Updated
                    ) {
                        self.ai_log_request(kind::AI_FAILED, &job.origin, "failed");
                    }
                    let _ = job.reply.send(Answer::Filled { outcome });
                }
                Zeroizing::new(br#"{"type":"agent_done"}"#.to_vec())
            }
            _ => bad(),
        }
    }

    /// `agent_job`: the fill waiting, handed to the extension once (it is then the one doing
    /// it), and whether an agent is connected at all (it asks less often when none is).
    fn ai_job_for_extension(
        &self,
        pairing: [u8; 8],
        peek: bool,
        take: Option<&str>,
    ) -> Zeroizing<Vec<u8>> {
        let (connected, session) = {
            let state = self.state.borrow();
            let connection = state
                .ai
                .connection
                .as_ref()
                .filter(|c| state.settings.ai_agents && c.approved && c.until > Instant::now());
            let session = connection
                .filter(|c| {
                    c.browser == Some(pairing)
                        && state
                            .session
                            .as_ref()
                            .is_some_and(|session| session.vault.id_hex() == c.vault_id)
                })
                .map(|c| {
                    let id: String = c
                        .key
                        .id()
                        .into_iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    format!("{id}-{}", c.fill_epoch)
                });
            (connection.is_some(), session)
        };
        let site_to_check = self
            .state
            .borrow()
            .ai
            .job
            .as_ref()
            .filter(|job| {
                !peek
                    && session.is_some()
                    && job.picked.is_none()
                    && take.is_none_or(|id| job.id == id)
                    && job.what != What::ReviewSave
            })
            .map(|job| job.origin.as_str().to_owned());
        let verified = site_to_check
            .as_deref()
            .map_or(Some(true), |site| self.agent_certificate_verified(site));
        if verified == Some(false) {
            self.ai_drop_waiting(Answer::Filled {
                outcome: Outcome::CertificateUnverified,
            });
        }
        let job = (session.is_some() && verified == Some(true))
            .then(|| {
                let mut state = self.state.borrow_mut();
                let state = &mut *state;
                let vault = state.session.as_ref().map(|session| &session.vault);
                state
                    .ai
                    .job
                    .as_mut()
                    .filter(|job| {
                        job.picked.is_none()
                            && take.is_none_or(|id| job.id == id)
                            && vault.is_some_and(|vault| {
                                job.login.as_ref().is_none_or(|(id, _)| {
                                    vault.get_item(id).is_ok_and(|item| {
                                        vault.reaches_browser(&item, Some(pairing))
                                    })
                                })
                            })
                    })
                    .map(|job| {
                        if !peek {
                            job.picked = Some(pairing);
                        }
                        serde_json::json!({
                            "id": job.id,
                            "origin": job.origin.as_str(),
                            "what": job.what,
                            "tab": job.tab,
                            "automatic": job.what == What::ReviewSave && job.automatic,
                        })
                    })
            })
            .flatten();
        if let Some(job) = job.as_ref().filter(|_| !peek) {
            // Not done in time: said so to the agent.
            let id = job["id"].as_str().unwrap_or_default().to_owned();
            let weak = self.this.borrow().clone();
            slint::Timer::single_shot(agents::FILL_TIME, move || {
                if let Some(controller) = weak.upgrade() {
                    let late = controller
                        .state
                        .borrow()
                        .ai
                        .job
                        .as_ref()
                        .is_some_and(|job| job.id == id);
                    if late {
                        controller.ai_drop_waiting(Answer::Filled {
                            outcome: Outcome::TimedOut,
                        });
                    }
                }
            });
        }
        let answer = serde_json::json!({
            "type": "agent_job",
            "job": job,
            "agents": connected,
            "session": session,
        });
        Zeroizing::new(serde_json::to_vec(&answer).unwrap_or_default())
    }

    /// `agent_fill`: the approved login or code, once, for a tab still on the job's origin.
    fn ai_fill_for_extension(
        &self,
        id: &str,
        url: &str,
        pairing: [u8; 8],
        document: String,
    ) -> Zeroizing<Vec<u8>> {
        let refused = || Zeroizing::new(br#"{"type":"error","code":"no_match"}"#.to_vec());
        let Ok(page) = Origin::of_page(url) else {
            return refused();
        };
        if let Some(generated) = self.take_generated_job(id, &page, url, pairing) {
            if let Some(job) = self.state.borrow_mut().ai.job.as_mut() {
                job.document = Some(document);
            }
            let response = Response::Change(ChangeCredentials {
                origin: page.as_str().to_owned(),
                username: String::new(),
                current: String::new(),
                new: generated.as_str().to_owned(),
            });
            self.ai_log_request(kind::AI_GAVE, &page, "generate");
            return super::pending_saves::encode(&response).unwrap_or_else(refused);
        }
        let (item_id, what, presence_only, automatic, scoped, change_stamp) = {
            let state = self.state.borrow();
            match state.ai.job.as_ref() {
                Some(job)
                    if job.id == id
                        && job.picked == Some(pairing)
                        && !job.handed
                        && job.origin == page =>
                {
                    let Some((item, _)) = job.login.as_ref() else {
                        return refused();
                    };
                    (
                        *item,
                        job.what,
                        job.presence_only,
                        job.automatic,
                        job.scoped,
                        job.change_stamp,
                    )
                }
                _ => return refused(),
            }
        };
        // The rotation list may have ended or been stopped since.
        if (scoped || what == What::Change) && !self.scope_covers(&item_id) {
            return refused();
        }
        let (item, stamp) = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return refused();
            };
            let vault = &session.vault;
            let connected = state.ai.connection.as_ref().is_some_and(|connection| {
                connection.approved
                    && connection.browser == Some(pairing)
                    && connection.until > Instant::now()
                    && connection.vault_id == vault.id_hex()
                    && (!automatic || connection.automatic)
            });
            if !connected
                || !state.settings.ai_agents
                || !state.settings.browser_extension
                || rules::refused(&state.settings.site_rules, fill_kind(what), url)
            {
                return refused();
            }
            let Ok(item) = vault.get_item(&item_id) else {
                return refused();
            };
            if what == What::Change
                && (change_stamp.is_none() || vault.item_stamp(&item_id) != change_stamp)
            {
                return refused();
            }
            // App and folder restrictions may have changed since approval.
            if item.kind != ItemKind::Login
                || item.is_locked()
                || item.is_critical()
                || (presence_only && vault.guards(&item))
                || !vault.reaches_browser(&item, Some(pairing))
                || !item_matches(&item.urls, &page)
            {
                return refused();
            }
            (item, vault.item_stamp(&item_id))
        };
        if self.agent_certificate_verified(page.as_str()) != Some(true) {
            return refused();
        }
        if automatic
            && !matches!(self.ai_logins(&page, what).as_slice(), [login] if login.id == item_id && !login.guarded)
        {
            return refused();
        }
        let response = match what {
            What::Login => Response::Fill(Credentials {
                origin: page.as_str().to_owned(),
                username: item.username.clone(),
                password: item.password.clone(),
            }),
            What::Code => match Totp::parse(&item.totp) {
                Ok(totp) if !totp.is_counter_based() => {
                    let (code, seconds) = totp.now();
                    Response::Code(OneTimeCode {
                        origin: page.as_str().to_owned(),
                        code: code.as_str().to_owned(),
                        seconds,
                    })
                }
                _ => return refused(),
            },
            What::Change => match rotation::pending_of(&item) {
                Some(new) => Response::Change(ChangeCredentials {
                    origin: page.as_str().to_owned(),
                    username: item.username.clone(),
                    current: item.password.clone(),
                    new: new.to_owned(),
                }),
                None => return refused(),
            },
            What::ReviewSave | What::Generate => return refused(),
        };
        if let Some(job) = self.state.borrow_mut().ai.job.as_mut() {
            job.handed = true;
            job.document = Some(document);
            job.handed_stamp = stamp;
        }
        self.ai_log_request(
            kind::AI_GAVE,
            &page,
            match what {
                What::Code => "code",
                What::Change => "change",
                _ => "login",
            },
        );
        super::pending_saves::encode(&response).unwrap_or_else(refused)
    }

    fn ai_may_submit(&self, id: &str, url: &str, pairing: [u8; 8], document: &str) -> bool {
        let Ok(page) = Origin::of_page(url) else {
            return false;
        };
        let state = self.state.borrow();
        let (Some(session), Some(connection), Some(job)) =
            (&state.session, &state.ai.connection, &state.ai.job)
        else {
            return false;
        };
        if !state.settings.ai_agents
            || !state.settings.browser_extension
            || !connection.approved
            || connection.browser != Some(pairing)
            || connection.until <= Instant::now()
            || connection.vault_id != session.vault.id_hex()
            || (job.automatic && !connection.automatic)
            || job.id != id
            || job.picked != Some(pairing)
            || job.origin != page
            || !job.handed
            || job.document.as_deref() != Some(document)
            || rules::refused(&state.settings.site_rules, fill_kind(job.what), url)
        {
            return false;
        }
        let Some((item, _)) = &job.login else {
            return job.what == What::Generate;
        };
        let item = *item;
        let scope = job.scoped || job.what == What::Change;
        let vault = &session.vault;
        let unchanged = job.handed_stamp.is_some() && job.handed_stamp == vault.item_stamp(&item);
        let still_reaches = vault.get_item(&item).is_ok_and(|data| {
            !data.is_critical()
                && vault.reaches_browser(&data, Some(pairing))
                && item_matches(&data.urls, &page)
        });
        drop(state);
        unchanged && still_reaches && (!scope || self.scope_covers(&item))
    }

    /// Releases a reviewed password once to the paired extension for the approved origin.
    fn take_generated_job(
        &self,
        id: &str,
        page: &Origin,
        url: &str,
        pairing: [u8; 8],
    ) -> Option<Zeroizing<String>> {
        {
            let state = self.state.borrow();
            let vault = &state.session.as_ref()?.vault;
            let connection = state.ai.connection.as_ref()?;
            let job = state.ai.job.as_ref()?;
            if job.what != What::Generate
                || job.id != id
                || job.picked != Some(pairing)
                || job.handed
                || job.origin != *page
                || !state.addons.mcp
                || !state.settings.ai_agents
                || !state.settings.browser_extension
                || !connection.approved
                || connection.browser != Some(pairing)
                || connection.until <= Instant::now()
                || connection.vault_id != vault.id_hex()
                || rules::refused(&state.settings.site_rules, "fill", url)
            {
                return None;
            }
        }
        if self.agent_certificate_verified(page.as_str()) != Some(true) {
            return None;
        }
        let mut state = self.state.borrow_mut();
        let job = state.ai.job.as_mut()?;
        job.handed = true;
        job.generated.take()
    }
}
