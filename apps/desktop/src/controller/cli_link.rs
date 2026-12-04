//! The `vault` command's requests (`vault run`, `vault inject`, `vault git-credential`), heard
//! on a pipe of this user's while Settings → Security → "The vault command" is on (off by
//! default; `vault_platform::cli_link`). Each request is shown to the person, with the program
//! that asks and what for, and answered after approval for that request. Nothing is given
//! while the vault is locked, nor from an item waiting for
//! the item lock.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use slint::{ModelRc, SharedString, VecModel};
use vault_browser::origin::Origin;
use vault_core::{ItemData, ItemId, ItemKind, site_lists};
use vault_platform::{
    browser_link,
    cli_link::{self, Answer, Request, Secret, field_value},
};

use super::{AfterUnlock, Controller, Runner, error, field, protection};

/// What a request names in the open vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Asked {
    /// Each reference's item and field, in the request's order.
    Fields(Vec<(ItemId, String)>),
    /// The login whose username and password git asks for.
    Login(ItemId),
}

/// A request shown to the person, waiting for their answer.
pub(super) struct Pending {
    asked: Asked,
    stamps: Vec<[u8; 32]>,
    reply: mpsc::Sender<Answer>,
    at: Instant,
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

fn listen() -> anyhow::Result<Listener> {
    let name = cli_link::pipe_name()?;
    let mut server = browser_link::Server::bind_any(&name)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    std::thread::spawn(move || {
        while !stopping.load(Ordering::SeqCst) {
            let served = server.serve_one_from(|program, message| {
                // Only the `vault` command (signed as this app, once the programs are signed):
                // another program of this user's can't put its own questions to the person.
                let answer = if !cli_link::is_command(program) {
                    Answer::Error {
                        detail: "only the vault command is answered here".into(),
                    }
                } else {
                    match serde_json::from_slice::<Request>(message) {
                        Ok(request) => ask_app(program.to_owned(), request),
                        Err(_) => Answer::Error {
                            detail: "a request this app can't read".into(),
                        },
                    }
                };
                serde_json::to_vec(&answer).unwrap_or_default()
            });
            if served.is_err() && !stopping.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    });
    Ok(Listener { stop, name })
}

/// Hands the request to the UI thread, then waits for the answer the person gives there.
fn ask_app(program: PathBuf, request: Request) -> Answer {
    let (reply, answer) = mpsc::channel();
    let sent = slint::invoke_from_event_loop(move || {
        match super::CURRENT.with(|c| c.borrow().upgrade()) {
            Some(controller) => controller.cli_request(program, request, reply),
            None => {
                let _ = reply.send(Answer::Locked);
            }
        }
    });
    if sent.is_err() {
        return Answer::Error {
            detail: "the app is closing".into(),
        };
    }
    answer
        .recv_timeout(cli_link::ANSWER_TIME + Duration::from_secs(5))
        .unwrap_or(Answer::Denied)
}

/// How the question names an item: its title, its login and its site
/// ("GitHub · octocat · github.com").
fn described(item: &ItemData) -> String {
    let mut parts = vec![item.title.clone()];
    if !item.username.is_empty() {
        parts.push(item.username.clone());
    }
    if let Some(host) = item.urls.first().and_then(|url| site_lists::host_of(url)) {
        parts.push(host);
    }
    parts.join(" · ")
}

impl Controller {
    /// Settings → Security → "The vault command": the pipe listens while it is on. Not in
    /// tests (they hand requests to [`Controller::cli_request`] themselves).
    pub(super) fn apply_cli_link(&self) {
        self.cli_forget();
        let on = {
            let state = self.state.borrow();
            state.settings.cli_link && state.runner != Runner::Inline
        };
        self.state.borrow_mut().cli_listener = None;
        if !on {
            return;
        }
        match listen() {
            Ok(listener) => self.state.borrow_mut().cli_listener = Some(listener),
            Err(err) => self.set_error(error::CLI_LINK, &format!("{err:#}")),
        }
    }

    /// The item the command names: the first characters of its id (6 at least), or its title
    /// (case aside), among the items in use. `Err` says why not.
    fn cli_item(&self, name: &str) -> Result<ItemId, Answer> {
        let state = self.state.borrow();
        let lower = name.to_lowercase();
        let by_id: Vec<ItemId> = state
            .summaries
            .iter()
            .filter(|s| name.len() >= 6 && s.id.to_hex().starts_with(&lower))
            .map(|s| s.id)
            .collect();
        let found: Vec<ItemId> = if by_id.is_empty() {
            state
                .summaries
                .iter()
                .filter(|s| s.title.to_lowercase() == lower)
                .map(|s| s.id)
                .collect()
        } else {
            by_id
        };
        match found.as_slice() {
            [id] => Ok(*id),
            [] => Err(Answer::NotFound {
                what: name.to_owned(),
            }),
            _ => Err(Answer::Error {
                detail: format!(
                    "\"{name}\" names more than one item: use the first characters of its id"
                ),
            }),
        }
    }

    /// The item `id` with its secrets, unless it waits for the item lock.
    fn cli_open(&self, id: &ItemId) -> Result<ItemData, Answer> {
        let item = {
            let state = self.state.borrow();
            let session = state.session.as_ref().ok_or(Answer::Locked)?;
            session.vault.get_item(id).map_err(|_| Answer::Locked)?
        };
        if !item.is_active() {
            return Err(Answer::NotFound {
                what: item.title.clone(),
            });
        }
        if self.item_locked(&item) || item.is_locked() {
            return Err(Answer::Locked);
        }
        Ok(item)
    }

    /// What a request names, the lines that say so in the question, and what for.
    fn cli_resolve(&self, request: &Request) -> Result<(Asked, Vec<String>, String), Answer> {
        match request {
            Request::Get { purpose, refs } => {
                if refs.is_empty() || refs.len() > 64 {
                    return Err(Answer::Error {
                        detail: "between 1 and 64 references at a time".into(),
                    });
                }
                let mut fields = Vec::new();
                let mut lines = Vec::new();
                for reference in refs {
                    let id = self.cli_item(&reference.item)?;
                    let item = self.cli_open(&id)?;
                    if field_value(&item, &reference.field).is_none() {
                        return Err(Answer::NotFound {
                            what: format!("{}/{}", reference.item, reference.field),
                        });
                    }
                    let line = format!("{} → {}", described(&item), reference.field);
                    if !lines.contains(&line) {
                        lines.push(line);
                    }
                    fields.push((id, reference.field.clone()));
                }
                Ok((Asked::Fields(fields), lines, purpose.clone()))
            }
            Request::Login {
                purpose,
                url,
                username,
            } => {
                let origin =
                    Origin::of_page(url).map_err(|_| Answer::NotFound { what: url.clone() })?;
                let host = origin.as_str();
                let candidates: Vec<ItemId> = self
                    .state
                    .borrow()
                    .summaries
                    .iter()
                    .filter(|s| s.kind == ItemKind::Login)
                    .filter(|s| username.as_ref().is_none_or(|u| &s.username == u))
                    .map(|s| s.id)
                    .collect();
                let mut found: Vec<(ItemId, ItemData)> = candidates
                    .into_iter()
                    .filter_map(|id| {
                        let item = self.cli_open(&id).ok()?;
                        item.urls
                            .iter()
                            .any(|saved| {
                                Origin::of_page(saved.trim()).ok().as_ref() == Some(&origin)
                            })
                            .then_some((id, item))
                    })
                    .collect();
                // Several logins for the site and no username: which one isn't guessed.
                if found.len() > 1 {
                    return Err(Answer::Error {
                        detail: format!(
                            "{} logins for {host}: specify the username in the remote's address",
                            found.len()
                        ),
                    });
                }
                let Some((id, item)) = found.pop() else {
                    return Err(Answer::NotFound {
                        what: host.to_owned(),
                    });
                };
                if item.password.is_empty() {
                    return Err(Answer::NotFound {
                        what: host.to_owned(),
                    });
                }
                Ok((
                    Asked::Login(id),
                    vec![format!("{} → username and password", described(&item))],
                    purpose.clone(),
                ))
            }
        }
    }

    /// The secrets `asked` names, read now.
    fn cli_answer(&self, asked: &Asked) -> Answer {
        match asked {
            Asked::Fields(fields) => {
                let mut values = Vec::with_capacity(fields.len());
                for (id, field) in fields {
                    let item = match self.cli_open(id) {
                        Ok(item) => item,
                        Err(answer) => return answer,
                    };
                    match field_value(&item, field) {
                        Some(value) => values.push(Secret::new(&value)),
                        None => {
                            return Answer::NotFound {
                                what: format!("{}/{field}", item.title),
                            };
                        }
                    }
                }
                Answer::Values { values }
            }
            Asked::Login(id) => match self.cli_open(id) {
                Ok(item) => Answer::Login {
                    username: Secret::new(&item.username),
                    password: Secret::new(&item.password),
                },
                Err(answer) => answer,
            },
        }
    }

    fn cli_item_stamps(&self, asked: &Asked) -> Option<Vec<[u8; 32]>> {
        let state = self.state.borrow();
        let vault = &state.session.as_ref()?.vault;
        match asked {
            Asked::Fields(fields) => fields.iter().map(|(id, _)| vault.item_stamp(id)).collect(),
            Asked::Login(id) => vault.item_stamp(id).map(|stamp| vec![stamp]),
        }
    }

    /// Shows a request from the vault command when the open vault can answer it.
    pub(crate) fn cli_request(
        &self,
        program: PathBuf,
        request: Request,
        reply: mpsc::Sender<Answer>,
    ) {
        if !self.state.borrow().settings.cli_link || self.state.borrow().cli_pending.is_some() {
            let _ = reply.send(Answer::Denied); // one question at a time
            return;
        }
        if !self.state.borrow().vault_open {
            let _ = reply.send(Answer::Locked);
            return;
        }
        let (asked, lines, purpose) = match self.cli_resolve(&request) {
            Ok(resolved) => resolved,
            Err(answer) => {
                let _ = reply.send(answer);
                return;
            }
        };
        let Some(stamps) = self.cli_item_stamps(&asked) else {
            let _ = reply.send(Answer::Locked);
            return;
        };
        let app = self.app();
        app.set_cli_program(SharedString::from(program.display().to_string()));
        app.set_cli_purpose(SharedString::from(purpose));
        app.set_cli_lines(ModelRc::new(VecModel::from(
            lines
                .into_iter()
                .map(SharedString::from)
                .collect::<Vec<_>>(),
        )));
        // What Allow asks first: Windows Hello where the item lock has it, else what the
        // item lock takes (the master password when there is none).
        let (hello, check) = {
            let state = self.state.borrow();
            let session = state.session.as_ref();
            let hello = state.quick_available
                && state.verifier.is_some()
                && session.is_some_and(|s| {
                    vault_platform::quick_unlock::item_lock_enrolled(&s.vault.id_hex())
                });
            let check = session.map_or(0, |s| protection::check_code(s.vault.item_guard().check));
            (hello, check)
        };
        self.clear_secret(field::REPROMPT);
        self.set_error(error::NONE, "");
        app.set_cli_hello(hello);
        app.set_cli_check(check);
        app.set_cli_asking(true);
        let at = Instant::now();
        self.state.borrow_mut().cli_pending = Some(Pending {
            asked,
            stamps,
            reply,
            at,
        });
        if self.state.borrow().runner != Runner::Inline {
            self.show_from_tray();
        }
        // No answer in time: no (the command stops waiting then too).
        let weak = self.this.borrow().clone();
        slint::Timer::single_shot(cli_link::ANSWER_TIME, move || {
            if let Some(controller) = weak.upgrade() {
                let late = controller
                    .state
                    .borrow()
                    .cli_pending
                    .as_ref()
                    .is_some_and(|pending| pending.at == at);
                if late {
                    controller.cli_answer_pending(false);
                }
            }
        });
    }

    /// Approve one request after the check, or deny it.
    pub(super) fn cli_decide(&self, choice: i32) {
        let Some(at) = self
            .state
            .borrow()
            .cli_pending
            .as_ref()
            .map(|pending| pending.at)
        else {
            return;
        };
        if choice != 1 {
            self.cli_answer_pending(false);
            return;
        }
        if self.app().get_cli_hello() {
            self.unlock_secrets_hello(AfterUnlock::CliAllow(at));
        } else {
            self.unlock_secrets(AfterUnlock::CliAllow(at));
        }
    }

    /// The check passed: the question is answered as allowed.
    pub(super) fn cli_allowed(&self, at: Instant) {
        let current = self
            .state
            .borrow()
            .cli_pending
            .as_ref()
            .map(|pending| pending.at);
        if current == Some(at) {
            self.cli_answer_pending(true);
        }
    }

    fn cli_answer_pending(&self, allowed: bool) {
        let Some(pending) = self.state.borrow_mut().cli_pending.take() else {
            return;
        };
        self.clear_secret(field::REPROMPT);
        let app = self.app();
        app.set_cli_asking(false);
        app.set_cli_lines(ModelRc::default());
        let answer = if allowed
            && self.state.borrow().settings.cli_link
            && pending.at.elapsed() < cli_link::ANSWER_TIME
            && self.cli_item_stamps(&pending.asked).as_ref() == Some(&pending.stamps)
        {
            self.cli_answer(&pending.asked)
        } else {
            Answer::Denied
        };
        let _ = pending.reply.send(answer);
    }

    /// Cancels the pending request when the vault locks or the connection changes.
    pub(super) fn cli_forget(&self) {
        self.cli_answer_pending(false);
    }
}
