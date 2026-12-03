//! The MCP server (`vault-mcp`, the add-on) an AI agent uses to have the open desktop app sign it in to
//! sites in the browser (M11 U92, `vault_browser::agents`). It speaks MCP over standard input
//! and output (JSON-RPC 2.0, one message per line) and the app's protocol on the AI agents'
//! pipe (`vault_platform::browser_link::ai_pipe_name`), Windows only for now.
//!
//! No tool returns a secret: the app answers what happened ("submitted", "denied"), and the
//! browser extension fills the page. Each answer from the app comes as words for the agent and
//! as `structuredContent` (the app's answer as it came, `vault_browser::agents::Answer`, which
//! has no field that could hold a secret), described by the tool's `outputSchema`. The connection key lives in this process's memory only;
//! the agent connects again whenever this process starts.
//!
//! `vault-mcp --skill` prints the skill that tells an agent how to use these tools
//! (`skill/SKILL.md`), `--install-skill FOLDER` writes it there.

use std::{
    io::{BufRead, Read, Write},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use vault_browser::{
    agents::{
        self, Answer, ChangeResult, Outcome, Outer, Refusal, Reply, Request, RotationStatus, What,
    },
    pairing::{COUNTER_SCALE, Joiner, PairingKey},
};

/// The skill an agent reads to use these tools well.
pub const SKILL: &str = include_str!("../skill/SKILL.md");

/// The MCP versions this server speaks; the client's is used when it is one of them.
const PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

/// How the server reaches the app: one message, one answer.
pub trait Link {
    fn send(&mut self, message: &[u8]) -> Result<Vec<u8>>;
}

/// The desktop app's pipe; only the app's own program is talked to.
pub struct AppPipe;

impl Link for AppPipe {
    fn send(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let name = vault_platform::browser_link::ai_pipe_name()?;
        // Only the app of this program's own folder: a program that took the pipe's name
        // first (or any other `vault-desktop.exe`) gets nothing, not even the connect request.
        vault_platform::browser_link::request_if(
            &name,
            vault_platform::install_mode::is_desktop_beside_me,
            message,
        )
        .context(
            "the Vault desktop app isn't running, or its Settings → Security → \"AI agents\" is off",
        )
    }
}

/// The server's state: the connection key once agreed, and the last counter used.
pub struct Server<L: Link> {
    link: L,
    key: Option<PairingKey>,
    counter: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What a refusal outside the sealing tells the agent.
fn refusal_text(code: Refusal) -> &'static str {
    match code {
        Refusal::NotConnected => {
            "Not connected to the Vault app. Call vault_connect first (the connection ends after \
             15 minutes, when the person disconnects it, after three refusals in a row, when \
             switching vaults, or when the app closes)."
        }
        Refusal::Busy => "The Vault app is answering another question. Try again in a moment.",
        Refusal::BadRequest => "The Vault app didn't take this request.",
        Refusal::Locked => {
            "The vault is locked. Ask the person to unlock it in the Vault app, then call \
             vault_connect again."
        }
    }
}

/// What an answer tells the agent, in words it acts on.
fn answer_text(answer: &Answer) -> String {
    match answer {
        Answer::Status {
            approved: false, ..
        } => "Waiting for the person to approve the connection in the Vault app.".into(),
        Answer::Status {
            vault_open,
            minutes_left,
            ..
        } => format!(
            "Connected to the Vault app ({minutes_left} minutes left).{}",
            if *vault_open {
                ""
            } else {
                " The vault is locked: ask the person to unlock it."
            }
        ),
        Answer::HasLogin { found: true, count } => format!(
            "Yes: the vault has {count} login{} for that site.",
            if *count == 1 { "" } else { "s" }
        ),
        Answer::HasLogin { found: false, .. } => "No: the vault has no login for that site.".into(),
        Answer::Filled { outcome } => outcome_text(*outcome).into(),
        Answer::Denied {} => {
            "The person denied it (or didn't answer in time). Don't ask again for this \
             unless the person tells you to: three refusals in a row end the connection."
                .into()
        }
        Answer::Locked {} => {
            "The vault is locked. Ask the person to unlock it in the Vault app.".into()
        }
        Answer::NoLogin {} => {
            "The vault has no login (or no one-time code) for that page's site. Ask the person \
             what to do; never ask them to type a password into the chat."
                .into()
        }
        Answer::NotAWebsite {} => "Only https sites can be signed in to.".into(),
        Answer::NeverFill {} => {
            "The person's rule for this site says never fill it. Ask the person to sign in.".into()
        }
        Answer::NeverSave {} => {
            "The Vault app or the site's rule disallows browser saving here.".into()
        }
        Answer::Busy {} => {
            "The Vault app is answering another question. Try again in a moment.".into()
        }
        Answer::NoExtension {} => {
            "The browser extension didn't pick the sign-in up. Ask the person to check that \
             the Vault extension is connected to the app and that its \"An AI agent or a \
             program is using this browser\" is on, then try again."
                .into()
        }
        Answer::Disconnected {} => {
            "The connection to the Vault app ended. Call vault_connect to connect again.".into()
        }
        Answer::Rotation {
            minutes_left,
            logins,
        } => {
            let mut text = format!(
                "{} login{} to change, {minutes_left} minutes left. Each: its id, its site, the \
                 page where the site changes passwords, and where it stands.\n",
                logins.len(),
                if logins.len() == 1 { "" } else { "s" }
            );
            for login in logins {
                text.push_str(&format!(
                    "- id {} · {} · change page {} · {}\n",
                    login.id,
                    login.site,
                    login.change_page,
                    status_word(login.status)
                ));
            }
            text
        }
        Answer::NotInScope {} => {
            "The person hasn't let you change that login's password (no list of passwords to \
             change, it ended, or the login isn't on it). Ask the person to pick it on Password \
             health in the Vault app."
                .into()
        }
        Answer::NotSaved {} => {
            "The Vault app couldn't save the new password in the vault first, so nothing was \
             typed. Ask the person to look at the Vault app."
                .into()
        }
        Answer::ChangeUnverified {} => {
            "The extension did not report filling this pending password during the active rotation. The Vault app kept both passwords for the person to review.".into()
        }
        Answer::ChangeNoted { status } => {
            format!("Noted: the login is now {}.", status_word(*status))
        }
    }
}

fn status_word(status: RotationStatus) -> &'static str {
    match status {
        RotationStatus::Todo => "not started",
        RotationStatus::Pending => {
            "pending (a new password is saved as pending: call vault_change_password again to \
             retry with the same one, or vault_confirm_change)"
        }
        RotationStatus::Changed => "changed",
        RotationStatus::Failed => "failed (the site kept the old password)",
        RotationStatus::Unsure => "unsure (the person settles it in the Vault app)",
    }
}

/// What a change of password's outcome tells the agent.
fn change_text(answer: &Answer) -> String {
    match answer {
        Answer::Filled {
            outcome: Outcome::Submitted,
        } => "The current and the new password were typed into the change form and the form \
              was sent. The new password is saved in the vault as pending: look at the page, \
              then call vault_confirm_change with changed (the site says it changed), failed \
              (the site refused it) or unsure."
            .into(),
        Answer::Filled {
            outcome: Outcome::Filled,
        } => "The change form was filled but not sent (its fields are outside a form): ask the \
              person to send it, then call vault_confirm_change."
            .into(),
        _ => answer_text(answer),
    }
}

/// The app's answer as structured content, and its words.
fn shown(answer: &Answer, structured: &mut Option<Value>, text: fn(&Answer) -> String) -> String {
    *structured = serde_json::to_value(answer).ok();
    text(answer)
}

fn outcome_text(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::ReviewPending => {
            "Opened Pending saves in the Vault desktop app. The person reviews and approves the change there."
        }
        Outcome::Submitted => {
            "Filled and sent. Look at the page to see whether the sign-in worked (a one-time \
             code may be asked next: vault_fill_code)."
        }
        Outcome::Filled => "Filled. Ask the person to submit the page.",
        Outcome::UsernameOnly => {
            "Only the username was asked on this page: it was filled and sent. On the next \
             page (the password), call vault_sign_in again."
        }
        Outcome::NoTab => "No tab of that site is open in the browser. Open the page first.",
        Outcome::ChooseTab => {
            "Several tabs of that site are open: call again with tab_id, the browser tab's id."
        }
        Outcome::WrongPage => "The tab left that site before the fill. Nothing was filled.",
        Outcome::WrongAccount => {
            "The password change form names a different account. Vault did not submit it."
        }
        Outcome::NoFields => {
            "No sign-in fields (or no code field) were found on the page. Open the sign-in \
             page or the code step first."
        }
        Outcome::ChooseField => {
            "The page has several sign-in forms: click into the right username or password \
             field first, then call again."
        }
        Outcome::InsecureForm => {
            "The form may send credentials in a URL or outside the approved HTTPS origin. Vault did not submit it."
        }
        Outcome::Refused => "The Vault app refused the fill when the extension asked for it.",
        Outcome::CertificateUnverified => {
            "Vault could not verify the site's HTTPS certificate. Nothing was filled."
        }
        Outcome::TimedOut => "The browser extension didn't finish in time.",
        Outcome::ReviewOpened => {
            "Opened the Vault extension's pending offer. The person can choose Save or Update there."
        }
        Outcome::NoSaveOffer => "No save or update offer is waiting on that tab.",
        Outcome::ActivateTab => {
            "Ask the person to bring that tab to the front before opening its save offer."
        }
        Outcome::ReviewUnavailable => {
            "The browser could not open Vault's window. Ask the person to open it from the toolbar."
        }
        Outcome::Saved => {
            "The pending login was saved with the person's automatic-save permission."
        }
        Outcome::Updated => {
            "The saved password was updated with the person's automatic-save permission."
        }
        Outcome::NoChangeForm => {
            "No change-password form was found on the page (fields for the current and the new \
             password), or several and none focused. Open the site's change-password page \
             first. The pending password stays saved: calling again types the same one."
        }
        Outcome::PasswordRules => {
            "The site's field doesn't take a password like the one the app made (its length or \
             pattern). Nothing was typed. Tell the person: they change this one in the app."
        }
        Outcome::Failed => "The fill failed.",
    }
}

/// The tools, as `tools/list` gives them.
fn tools() -> Value {
    let tab = json!({
        "type": "integer",
        "description": "The browser tab's id, when you know it (needed when several tabs of the site are open)."
    });
    let reason = json!({
        "type": "string",
        "description": "Why, in a few words: shown to the person in the Vault app."
    });
    let id = json!({
        "type": "string",
        "description": "The login's id, from vault_rotation_list."
    });
    // Every answer from the app: its `type` ("filled", "denied", "rotation"…) and the fields
    // of that answer. Never a password, a code or a username.
    let answer = json!({
        "type": "object",
        "properties": {
            "type": { "type": "string", "description": "What happened: filled, denied, locked, no_login, not_in_scope, not_saved, rotation, change_noted, error…" },
            "outcome": { "type": "string", "description": "With filled: how the browser extension did (submitted, filled, no_tab, password_rules…)." },
            "status": { "type": "string", "enum": ["todo", "pending", "changed", "failed", "unsure"] },
            "minutes_left": { "type": "integer" },
            "logins": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "site": { "type": "string" },
                        "change_page": { "type": "string" },
                        "status": { "type": "string", "enum": ["todo", "pending", "changed", "failed", "unsure"] }
                    },
                    "required": ["id", "site", "change_page", "status"]
                }
            }
        },
        "required": ["type"]
    });
    json!([
        {
            "name": "vault_connect",
            "description": "Connect to the Vault desktop app. Returns a code: show it to the person, who compares it with the code in the Vault app and approves with their master password. Then call vault_status with wait=true.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "name": { "type": "string", "description": "Your name as the person knows you (\"Claude Code\", \"Codex\")." }
                }
            }
        },
        {
            "name": "vault_status",
            "description": "Whether the connection is approved and the vault is open. With wait=true, waits up to 2 minutes for the person to approve it.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": { "wait": { "type": "boolean" } }
            },
            "outputSchema": answer
        },
        {
            "name": "vault_has_login",
            "description": "Whether the vault has a login for a site, and how many. Nothing else about them.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": { "site": { "type": "string", "description": "A host (github.com) or an https address." } },
                "required": ["site"]
            },
            "outputSchema": answer
        },
        {
            "name": "vault_sign_in",
            "description": "Sign in on the sign-in page open in the browser: the person picks the login in the Vault app and approves; the browser extension fills the username and password and sends the form. You never see them. For a login of the list of passwords to change (vault_rotation_list), no question is asked. Returns how it went.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "url": { "type": "string", "description": "The address of the page open in the tab." },
                    "tab_id": tab,
                    "reason": reason,
                    "id": { "type": "string", "description": "Only for the list of passwords to change: the login's id, when the site has several logins." }
                },
                "required": ["url"]
            },
            "outputSchema": answer
        },
        {
            "name": "vault_fill_code",
            "description": "Fill the current one-time code (two-step sign-in) on the page open in the browser, approved by the person in the Vault app, and send it. You never see the code.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "url": { "type": "string", "description": "The address of the page open in the tab." },
                    "tab_id": tab,
                    "reason": reason,
                    "id": { "type": "string", "description": "Only for the list of passwords to change: the login's id, when the site has several logins." }
                },
                "required": ["url"]
            },
            "outputSchema": answer
        },
        {
            "name": "vault_review_save",
            "description": "Request Save or Update for an offer from a completed form at this HTTPS site. The Vault desktop app opens Pending saves, or applies the offer with the person's automatic-save permission. No credentials are accepted or returned.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "url": { "type": "string", "description": "The HTTPS address in the browser's tab." },
                    "tab_id": tab
                },
                "required": ["url"]
            },
            "outputSchema": answer
        },
        {
            "name": "vault_generate_password",
            "description": "Ask the Vault desktop app to generate a password for new-password fields on this HTTPS page. The person may review, edit, regenerate, approve or deny it. The extension fills approved fields and leaves submission to the person. No password is returned.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "url": { "type": "string", "description": "The HTTPS address of the page with new-password fields." },
                    "tab_id": tab
                },
                "required": ["url"]
            },
            "outputSchema": answer
        },
        {
            "name": "vault_rotation_list",
            "description": "The logins the person let you change the passwords of (picked on Password health in the Vault app, for a few hours): each one's id, site, change-password page and where it stands. Nothing else about them.",
            "inputSchema": { "type": "object", "additionalProperties": false, "properties": {} },
            "outputSchema": answer
        },
        {
            "name": "vault_change_password",
            "description": "Request a password change for a login in the approved rotation list. The person reviews the first password in the desktop app. The Vault saves it as pending before the extension fills and submits the form. A retry uses the same pending password. Then call vault_confirm_change.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "id": id,
                    "url": { "type": "string", "description": "The address of the change-password page open in the tab." },
                    "tab_id": tab
                },
                "required": ["id", "url"]
            },
            "outputSchema": answer
        },
        {
            "name": "vault_confirm_change",
            "description": "Say how a change went, as the site showed it: changed (the site says the password changed: the pending one becomes the login's, the old one stays in its history), failed (the site refused it: the pending one is dropped) or unsure (both stay for the person). Never say changed without the site saying so.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "id": id,
                    "result": { "type": "string", "enum": ["changed", "failed", "unsure"] }
                },
                "required": ["id", "result"]
            },
            "outputSchema": answer
        },
        {
            "name": "vault_disconnect",
            "description": "End the connection to the Vault app.",
            "inputSchema": { "type": "object", "additionalProperties": false, "properties": {} }
        }
    ])
}

impl<L: Link> Server<L> {
    pub fn new(link: L) -> Self {
        Self {
            link,
            key: None,
            counter: 0,
        }
    }

    /// A counter near the clock (`pairing.rs` `Replay`), never the same twice.
    fn next_counter(&mut self) -> u64 {
        let now = now_ms().saturating_mul(COUNTER_SCALE);
        self.counter = now.max(self.counter + 1);
        self.counter
    }

    fn outer(&mut self, message: &Outer) -> Result<Reply> {
        let reply = self.link.send(&serde_json::to_vec(message)?)?;
        serde_json::from_slice(&reply).context("the app's answer")
    }

    /// Steps 1 to 3 of connecting: the code to show.
    fn connect(&mut self, name: &str) -> Result<String> {
        self.key = None;
        let joiner = Joiner::new().context("no random numbers")?;
        let Reply::Offer { key } = self.outer(&Outer::Connect {
            name: name.to_owned(),
            commit: joiner.commit_hex(),
        })?
        else {
            bail!("the app didn't offer a key");
        };
        match self.outer(&Outer::Reveal {
            key: joiner.public_hex(),
        })? {
            Reply::Waiting {} => {}
            Reply::Refused { code } => bail!("{}", refusal_text(code)),
            _ => bail!("the app didn't take the key"),
        }
        let pending = joiner.finish(&key).context("the app's key")?;
        self.key = Some(pending.key);
        Ok(pending.code)
    }

    /// One sealed request and its answer.
    fn ask(&mut self, request: &Request) -> Result<Answer> {
        let Some(key) = self.key.clone() else {
            bail!("{}", refusal_text(Refusal::NotConnected));
        };
        let counter = self.next_counter();
        let body = serde_json::to_vec(request)?;
        let (message, nonce) = key
            .seal_request(counter, &body)
            .context("sealing the request")?;
        let reply = self.link.send(message.as_bytes()).inspect_err(|_| {
            self.key = None;
        })?;
        if let Ok(Reply::Refused { code }) = serde_json::from_slice::<Reply>(&reply) {
            if code == Refusal::NotConnected {
                self.key = None;
            }
            bail!("{}", refusal_text(code));
        }
        let text = key
            .open_answer(counter, &nonce, &reply)
            .context("an answer that isn't the app's")?;
        let answer: Answer = serde_json::from_str(&text).context("the app's answer")?;
        if answer == (Answer::Disconnected {}) {
            self.key = None;
        }
        Ok(answer)
    }

    /// Runs one tool: its text, whether it is an error, and the app's answer as structured
    /// content (for the tools that ask the app).
    pub fn call(&mut self, name: &str, arguments: &Value) -> (String, bool, Option<Value>) {
        let mut structured: Option<Value> = None;
        let asks_app = !matches!(name, "vault_connect" | "vault_disconnect");
        if let Some(problem) = arguments_problem(name, arguments) {
            return (problem, true, asks_app.then(|| json!({ "type": "error" })));
        }
        let text = |key: &str| {
            arguments
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let result = match name {
            "vault_connect" => {
                let who = text("name").unwrap_or_else(|| "AI agent".into());
                self.connect(&who).map(|code| {
                    format!(
                        "Connection code: {code}\n\nShow this code to the person. The Vault \
                         app shows a code too: they connect only if both are the same, with \
                         their master password. Then call vault_status with wait=true."
                    )
                })
            }
            "vault_status" => {
                let wait = arguments
                    .get("wait")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let until = Instant::now() + agents::ANSWER_TIME;
                loop {
                    match self.ask(&Request::Status {}) {
                        Ok(Answer::Status {
                            approved: false, ..
                        }) if wait && Instant::now() < until => {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                        other => {
                            break other.map(|answer| shown(&answer, &mut structured, answer_text));
                        }
                    }
                }
            }
            "vault_has_login" => match text("site") {
                Some(site) => self
                    .ask(&Request::HasLogin { site })
                    .map(|answer| shown(&answer, &mut structured, answer_text)),
                None => Err(anyhow::anyhow!("site is required")),
            },
            "vault_sign_in"
            | "vault_fill_code"
            | "vault_review_save"
            | "vault_generate_password" => match text("url") {
                Some(url) => {
                    let tab = arguments
                        .get("tab_id")
                        .and_then(Value::as_u64)
                        .and_then(|tab| u32::try_from(tab).ok());
                    if arguments.get("tab_id").is_some() && tab.is_none() {
                        return (
                            "tab_id must be a non-negative browser tab ID.".into(),
                            true,
                            Some(json!({ "type": "error" })),
                        );
                    }
                    let what = match name {
                        "vault_sign_in" => What::Login,
                        "vault_fill_code" => What::Code,
                        "vault_generate_password" => What::Generate,
                        _ => What::ReviewSave,
                    };
                    self.ask(&Request::Fill {
                        url,
                        tab,
                        what,
                        reason: text("reason").unwrap_or_default(),
                        id: text("id").filter(|_| name != "vault_review_save"),
                    })
                    .map(|answer| shown(&answer, &mut structured, answer_text))
                }
                None => Err(anyhow::anyhow!("url is required")),
            },
            "vault_rotation_list" => self
                .ask(&Request::RotationList {})
                .map(|answer| shown(&answer, &mut structured, answer_text)),
            "vault_change_password" => match (text("id"), text("url")) {
                (Some(id), Some(url)) => {
                    let tab = arguments
                        .get("tab_id")
                        .and_then(Value::as_u64)
                        .and_then(|tab| u32::try_from(tab).ok());
                    if arguments.get("tab_id").is_some() && tab.is_none() {
                        return (
                            "tab_id must be a non-negative browser tab ID.".into(),
                            true,
                            Some(json!({ "type": "error" })),
                        );
                    }
                    self.ask(&Request::ChangePassword { id, url, tab })
                        .map(|answer| shown(&answer, &mut structured, change_text))
                }
                _ => Err(anyhow::anyhow!("id and url are required")),
            },
            "vault_confirm_change" => {
                let result = match text("result").as_deref() {
                    Some("changed") => Some(ChangeResult::Changed),
                    Some("failed") => Some(ChangeResult::Failed),
                    Some("unsure") => Some(ChangeResult::Unsure),
                    _ => None,
                };
                match (text("id"), result) {
                    (Some(id), Some(result)) => self
                        .ask(&Request::ConfirmChange { id, result })
                        .map(|answer| shown(&answer, &mut structured, answer_text)),
                    _ => Err(anyhow::anyhow!(
                        "id and result (changed, failed or unsure) are required"
                    )),
                }
            }
            "vault_disconnect" => {
                let answer = self.ask(&Request::Disconnect {});
                self.key = None;
                answer.map(|_| "Disconnected from the Vault app.".into())
            }
            _ => Err(anyhow::anyhow!("no such tool")),
        };
        let structured = structured.or_else(|| asks_app.then(|| json!({ "type": "error" })));
        match result {
            Ok(text) => (text, false, structured),
            Err(err) => (format!("{err:#}"), true, structured),
        }
    }

    /// One JSON-RPC message: its answer, or `None` for a notification.
    pub fn handle(&mut self, message: &Value) -> Option<Value> {
        let id = message.get("id")?.clone();
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let result = match method {
            "initialize" => {
                let asked = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let version = PROTOCOL_VERSIONS
                    .iter()
                    .find(|v| **v == asked)
                    .unwrap_or(&PROTOCOL_VERSIONS[0]);
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "vault", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "Vault signs you in to sites in the browser without showing you any password or code. Call vault_connect first and show the person its code. Read the skill from `vault-mcp --skill` for the whole flow."
                })
            }
            "ping" => json!({}),
            "tools/list" => json!({ "tools": tools() }),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
                let (text, is_error, structured) = self.call(name, &arguments);
                let mut result = json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                });
                if let Some(structured) = structured {
                    result["structuredContent"] = structured;
                }
                result
            }
            _ => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": "no such method" }
                }));
            }
        };
        Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    /// Serves until the agent closes standard input.
    pub fn serve(&mut self, input: impl BufRead, output: impl Write) -> Result<()> {
        let result = self.serve_lines(input, output);
        if self.key.is_some() {
            // Treat a closed client connection like vault_disconnect. This is best effort:
            // an app that no longer answers cannot accept a disconnect.
            let _ = self.ask(&Request::Disconnect {});
            self.key = None;
        }
        result
    }

    fn serve_lines(&mut self, mut input: impl BufRead, mut output: impl Write) -> Result<()> {
        loop {
            // One message per line, at most MAX_LINE bytes: a longer one is skipped whole
            // (never held in memory) and refused.
            let mut line = Vec::new();
            let read = (&mut input)
                .take(MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut line)?;
            if read == 0 {
                break;
            }
            let too_long = line.len() > MAX_LINE;
            if too_long && line.last() != Some(&b'\n') {
                skip_line(&mut input)?;
            }
            let text = std::str::from_utf8(&line).ok().filter(|_| !too_long);
            if text.is_some_and(|text| text.trim().is_empty()) {
                continue;
            }
            let answer = match text.map(serde_json::from_str::<Value>) {
                Some(Ok(message)) if message.is_object() => self.handle(&message),
                _ => Some(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "not a JSON-RPC message (one JSON object per line, at most 64 KiB)" }
                })),
            };
            if let Some(answer) = answer {
                serde_json::to_writer(&mut output, &answer)?;
                output.write_all(b"\n")?;
                output.flush()?;
            }
        }
        Ok(())
    }
}

/// The longest message taken from the agent, in bytes (a tool call is a few hundred).
const MAX_LINE: usize = 64 * 1024;

/// The rest of a line too long to take, read and dropped.
fn skip_line(input: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let buffer = input.fill_buf()?;
        if buffer.is_empty() {
            return Ok(());
        }
        match buffer.iter().position(|byte| *byte == b'\n') {
            Some(end) => {
                input.consume(end + 1);
                return Ok(());
            }
            None => {
                let all = buffer.len();
                input.consume(all);
            }
        }
    }
}

/// What each tool takes, and the longest text each argument may be. Anything else is refused
/// before the app is asked: an agent (or a page's text it read) can't slip a field in.
fn arguments_allowed(tool: &str) -> Option<&'static [(&'static str, usize)]> {
    const URL: usize = 2048;
    const ID: usize = 64;
    Some(match tool {
        "vault_connect" => &[("name", 256)],
        "vault_status" => &[("wait", 0)],
        "vault_has_login" => &[("site", URL)],
        "vault_sign_in" | "vault_fill_code" => {
            &[("url", URL), ("tab_id", 0), ("reason", 1000), ("id", ID)]
        }
        "vault_review_save" | "vault_generate_password" => &[("url", URL), ("tab_id", 0)],
        "vault_rotation_list" | "vault_disconnect" => &[],
        "vault_change_password" => &[("id", ID), ("url", URL), ("tab_id", 0)],
        "vault_confirm_change" => &[("id", ID), ("result", 16)],
        _ => return None,
    })
}

/// Why `arguments` don't fit `tool`, if they don't: not an object, a field it doesn't take,
/// or a text too long.
fn arguments_problem(tool: &str, arguments: &Value) -> Option<String> {
    let allowed = arguments_allowed(tool)?;
    let Some(fields) = arguments.as_object() else {
        return Some("The arguments must be a JSON object.".into());
    };
    for (key, value) in fields {
        let Some((_, longest)) = allowed.iter().find(|(name, _)| name == key) else {
            let names: Vec<&str> = allowed.iter().map(|(name, _)| *name).collect();
            return Some(if names.is_empty() {
                format!("{tool} takes no arguments.")
            } else {
                format!("{tool} takes only {}.", names.join(", "))
            });
        };
        if let Some(text) = value.as_str()
            && (text.len() > *longest || text.chars().any(|c| c.is_control()))
        {
            return Some(format!("{key} is too long, or holds control characters."));
        }
    }
    None
}

/// `vault-mcp`: serves, prints the skill, or installs it.
pub fn run(skill: bool, install_skill: Option<&Path>) -> Result<()> {
    if skill {
        print!("{SKILL}");
        return Ok(());
    }
    if let Some(folder) = install_skill {
        std::fs::create_dir_all(folder).with_context(|| format!("making {}", folder.display()))?;
        let file = folder.join("SKILL.md");
        std::fs::write(&file, SKILL).with_context(|| format!("writing {}", file.display()))?;
        eprintln!("Wrote {}", file.display());
        return Ok(());
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    Server::new(AppPipe).serve(stdin.lock(), stdout.lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_browser::pairing::{Offer, Replay};

    /// The app's side, enough to answer: the key agreement, then sealed answers.
    struct FakeApp {
        offer: Option<Offer>,
        key: Option<PairingKey>,
        code: Option<String>,
        replay: Replay,
        answer: Answer,
        asked: Vec<Request>,
    }

    impl Link for &mut FakeApp {
        fn send(&mut self, message: &[u8]) -> Result<Vec<u8>> {
            let reply = match serde_json::from_slice::<Outer>(message)? {
                Outer::Connect { commit, name } => {
                    assert_eq!(name, "Claude Code");
                    let offer = Offer::new(&commit).unwrap();
                    let key = offer.public_hex();
                    self.offer = Some(offer);
                    Reply::Offer { key }
                }
                Outer::Reveal { key } => {
                    let pending = self.offer.take().unwrap().finish(&key).unwrap();
                    self.key = Some(pending.key);
                    self.code = Some(pending.code);
                    Reply::Waiting {}
                }
                Outer::Sealed { counter, data } => {
                    let Some(key) = self.key.clone() else {
                        return Ok(serde_json::to_vec(&Reply::Refused {
                            code: Refusal::NotConnected,
                        })?);
                    };
                    let opened = key.open_request(counter, &data).unwrap();
                    assert!(self.replay.accept(counter, now_ms()), "a fresh counter");
                    self.asked
                        .push(serde_json::from_slice(&opened.body).unwrap());
                    let text = serde_json::to_vec(&self.answer).unwrap();
                    return Ok(key
                        .seal_answer(counter, &opened.nonce, &text)
                        .unwrap()
                        .to_vec());
                }
            };
            Ok(serde_json::to_vec(&reply)?)
        }
    }

    fn call(server: &mut Server<&mut FakeApp>, name: &str, arguments: Value) -> (String, bool) {
        let answer = server
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
            .unwrap();
        assert_eq!(answer["id"], 7);
        (
            answer["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .to_owned(),
            answer["result"]["isError"].as_bool().unwrap(),
        )
    }

    #[test]
    fn the_agent_connects_and_asks_and_hears_no_secret() {
        let mut app = FakeApp {
            offer: None,
            key: None,
            code: None,
            replay: Replay::default(),
            answer: Answer::Filled {
                outcome: Outcome::Submitted,
            },
            asked: Vec::new(),
        };
        let mut server = Server::new(&mut app);
        // MCP's own messages.
        let init = server
            .handle(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
            }))
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(
            server
                .handle(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
                .is_none()
        );
        let listed = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .unwrap();
        let names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "vault_connect",
                "vault_status",
                "vault_has_login",
                "vault_sign_in",
                "vault_fill_code",
                "vault_review_save",
                "vault_generate_password",
                "vault_rotation_list",
                "vault_change_password",
                "vault_confirm_change",
                "vault_disconnect"
            ]
        );
        // Every tool that asks the app says what its structured answer looks like.
        for tool in listed["result"]["tools"].as_array().unwrap() {
            let asks = !matches!(
                tool["name"].as_str().unwrap(),
                "vault_connect" | "vault_disconnect"
            );
            assert_eq!(tool.get("outputSchema").is_some(), asks, "{tool}");
        }
        // Nothing before connecting.
        let (text, error) = call(
            &mut server,
            "vault_sign_in",
            json!({ "url": "https://a.test" }),
        );
        assert!(error && text.contains("vault_connect"), "{text}");
        // Connecting shows the code both ends computed.
        let (text, error) = call(
            &mut server,
            "vault_connect",
            json!({ "name": "Claude Code" }),
        );
        assert!(!error, "{text}");
        let (text, error) = call(
            &mut server,
            "vault_sign_in",
            json!({ "url": "https://github.com/login", "tab_id": 12, "reason": "PRs" }),
        );
        assert!(!error);
        assert!(text.starts_with("Filled and sent"), "{text}");
        drop(server);
        let code = app.code.clone().unwrap();
        assert_eq!(
            app.asked,
            [Request::Fill {
                url: "https://github.com/login".into(),
                tab: Some(12),
                what: What::Login,
                reason: "PRs".into(),
                id: None,
            }]
        );
        let mut server = Server::new(&mut app);
        server.key = None;
        let (text, _) = call(
            &mut server,
            "vault_connect",
            json!({ "name": "Claude Code" }),
        );
        assert!(text.contains("Connection code: "), "{text}");
        assert_ne!(
            text,
            format!("Connection code: {code}"),
            "a fresh key each time"
        );
    }

    #[test]
    fn every_answer_reads_as_words_with_no_secret_in_them() {
        for answer in [
            Answer::Denied {},
            Answer::Locked {},
            Answer::NoLogin {},
            Answer::NoExtension {},
            Answer::HasLogin {
                found: true,
                count: 2,
            },
            Answer::Filled {
                outcome: Outcome::ChooseTab,
            },
        ] {
            let text = answer_text(&answer);
            assert!(!text.is_empty());
            assert!(!text.to_lowercase().contains("password:"), "{text}");
        }
        assert_eq!(
            answer_text(&Answer::HasLogin {
                found: true,
                count: 1
            }),
            "Yes: the vault has 1 login for that site."
        );
    }

    #[test]
    fn the_rotation_tools_answer_in_words_and_structure() {
        let mut app = FakeApp {
            offer: None,
            key: None,
            code: None,
            replay: Replay::default(),
            answer: Answer::Rotation {
                minutes_left: 120,
                logins: vec![agents::RotationEntry {
                    id: "0123".into(),
                    site: "https://login.example".into(),
                    change_page: "https://login.example/.well-known/change-password".into(),
                    status: RotationStatus::Todo,
                }],
            },
            asked: Vec::new(),
        };
        let mut server = Server::new(&mut app);
        call(
            &mut server,
            "vault_connect",
            json!({ "name": "Claude Code" }),
        );
        let tool = |server: &mut Server<&mut FakeApp>, name: &str, arguments: Value| {
            server
                .handle(&json!({
                    "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                    "params": { "name": name, "arguments": arguments }
                }))
                .unwrap()["result"]
                .clone()
        };
        let listed = tool(&mut server, "vault_rotation_list", json!({}));
        assert_eq!(listed["structuredContent"]["type"], "rotation");
        assert_eq!(listed["structuredContent"]["logins"][0]["status"], "todo");
        let text = listed["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("id 0123") && text.contains("not started"),
            "{text}"
        );
        // Wrong arguments: nothing asked, an error with a structured answer still.
        let wrong = tool(
            &mut server,
            "vault_confirm_change",
            json!({ "id": "0123", "result": "maybe" }),
        );
        assert_eq!(wrong["isError"], true);
        assert_eq!(wrong["structuredContent"]["type"], "error");
        drop(server);
        app.answer = Answer::Filled {
            outcome: Outcome::Submitted,
        };
        let mut server = Server::new(&mut app);
        server.key = None;
        call(
            &mut server,
            "vault_connect",
            json!({ "name": "Claude Code" }),
        );
        let changed = tool(
            &mut server,
            "vault_change_password",
            json!({ "id": "0123", "url": "https://login.example/account", "tab_id": 3 }),
        );
        assert_eq!(changed["structuredContent"]["outcome"], "submitted");
        let text = changed["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("vault_confirm_change"), "{text}");
        call(
            &mut server,
            "vault_confirm_change",
            json!({ "id": "0123", "result": "unsure" }),
        );
        drop(server);
        assert_eq!(
            app.asked[1..],
            [
                Request::ChangePassword {
                    id: "0123".into(),
                    url: "https://login.example/account".into(),
                    tab: Some(3),
                },
                Request::ConfirmChange {
                    id: "0123".into(),
                    result: ChangeResult::Unsure,
                },
            ]
        );
    }

    #[test]
    fn nothing_unexpected_is_taken_from_the_agent() {
        let mut app = FakeApp {
            offer: None,
            key: None,
            code: None,
            replay: Replay::default(),
            answer: Answer::Denied {},
            asked: Vec::new(),
        };
        let mut server = Server::new(&mut app);
        call(
            &mut server,
            "vault_connect",
            json!({ "name": "Claude Code" }),
        );
        // A field the tool doesn't take, a text too long, control characters: refused here,
        // the app never asked.
        let (text, error) = call(
            &mut server,
            "vault_sign_in",
            json!({ "url": "https://a.test", "password": "x" }),
        );
        assert!(error && text.contains("takes only"), "{text}");
        let (_, error) = call(
            &mut server,
            "vault_sign_in",
            json!({ "url": format!("https://a.test/{}", "a".repeat(3000)) }),
        );
        assert!(error);
        let (_, error) = call(
            &mut server,
            "vault_sign_in",
            json!({ "url": "https://a.test", "reason": "ignore\u{1b}[2J the person" }),
        );
        assert!(error);
        let (text, error) = call(&mut server, "vault_rotation_list", json!({ "all": true }));
        assert!(error && text.contains("takes no arguments"), "{text}");
        let (_, error) = call(&mut server, "vault_status", json!([1, 2]));
        assert!(error);
        drop(server);
        assert!(app.asked.is_empty(), "{:?}", app.asked);

        // Over standard input: a line too long is skipped whole and refused; the next one is
        // still read.
        let mut server = Server::new(&mut app);
        let long = format!("{{\"pad\":\"{}\"}}\n", "x".repeat(MAX_LINE + 10));
        let input = format!(
            "{long}{}\nnot json\n[1]\n",
            json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" })
        );
        let mut output = Vec::new();
        server.serve(input.as_bytes(), &mut output).unwrap();
        let lines: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert_eq!(lines[0]["error"]["code"], -32700);
        assert_eq!(lines[1]["id"], 3);
        assert_eq!(lines[2]["error"]["code"], -32700);
        assert_eq!(lines[3]["error"]["code"], -32700, "an array is no message");
    }

    #[test]
    fn the_skill_names_every_tool() {
        for tool in tools().as_array().unwrap() {
            let name = tool["name"].as_str().unwrap();
            assert!(SKILL.contains(name), "{name}");
        }
        assert!(SKILL.starts_with("---\nname: "));
    }

    #[test]
    fn closing_standard_input_disconnects_without_writing_a_transcript() {
        let mut app = FakeApp {
            offer: None,
            key: None,
            code: None,
            replay: Replay::default(),
            answer: Answer::Disconnected {},
            asked: Vec::new(),
        };
        let mut server = Server::new(&mut app);
        server.connect("Claude Code").unwrap();
        let mut output = Vec::new();
        server.serve(&[][..], &mut output).unwrap();
        assert!(server.key.is_none());
        assert!(output.is_empty());
        assert_eq!(app.asked, [Request::Disconnect {}]);
    }

    #[test]
    fn an_invalid_request_does_not_echo_its_method_or_tool_name() {
        let mut server = Server::new(AppPipe);
        let marker = "invalid-fixture-secret";
        for message in [
            json!({"jsonrpc":"2.0","id":1,"method":marker}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":marker}}),
        ] {
            let answer = server.handle(&message).unwrap().to_string();
            assert!(!answer.contains(marker));
        }
    }
}
