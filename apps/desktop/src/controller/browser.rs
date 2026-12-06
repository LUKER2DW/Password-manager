//! The browser extension's link: a local pipe on which the extension (through its native
//! host) asks for the logins of the page in front of the person, and for the one they pick.
//!
//! Off unless turned on in Settings. Three things stand between a caller and a password:
//! - pairing: only the extension the person connected in this window may ask
//!   (`vault_browser::pairing`), and only one of the version this app accepts or later
//!   (`vault_browser::protocol::MIN_EXTENSION_VERSION`);
//! - the rules in `vault_browser::service`: exact origin, HTTPS only, nothing while locked;
//! - the item lock: a locked login is opened for one fill by Windows Hello (asked here, with
//!   the system's prompt) or by the PIN typed in the extension's window.
//!
//! Windows Hello's answer is the item lock's own secret only where it opens the item lock of
//! the open vault; everywhere else (the extension's window, every use asking, a fill while the
//! vault is locked) it is asked as the person's presence, with a fresh challenge, and opens
//! nothing ([`Hello`]).
//!
//! And the extension's own window gets nothing of the vault (its list, a password or code
//! shown or copied) until the person was verified there: Windows Hello, or the item lock's PIN
//! or password typed in it (`vault_browser::window`). Its token lasts as long as the item
//! lock's "one right answer lasts" says, and ends when the vault locks.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use vault_browser::{
    host::NOT_RUNNING,
    pairing::{Envelope, Offer, OpenedRequest, PairingKey, Pending},
    protocol::{self, Check, CopyWhat, ErrorCode, Secret},
    rules,
    service::{self, Gate, Held, Kept, Opened},
    window,
};
use vault_core::{GuardCheck, GuardOpened, ItemData, ItemGuard, ItemId, Vault, storage};
use vault_platform::{
    browser_link,
    quick_unlock::{self, DeviceVerifier},
};
use zeroize::Zeroizing;

use super::{CURRENT, Controller, JobResult, Runner, error, field, notice};

pub(super) mod hello_ask;
mod pairings;
pub(super) use pairings::Connection;

#[cfg(windows)]
pub(super) type SiteCertificates = Arc<
    std::sync::Mutex<std::collections::HashMap<String, Option<vault_platform::site_check::Trust>>>,
>;

const PAIRING_WAIT: Duration = Duration::from_secs(5 * 60);
const LOCKED: &[u8] = br#"{"type":"error","code":"locked"}"#;
const NOT_PAIRED: &[u8] = br#"{"type":"error","code":"not_paired"}"#;
const BAD_REQUEST: &[u8] = br#"{"type":"error","code":"bad_request"}"#;
/// The browsers' registration of the host changed while the link ran: this message gets
/// nothing (the extension reads it as an answer it can't trust).
const LINK_CHANGED: &[u8] = br#"{"type":"error","code":"link_changed"}"#;
/// How long a check of that registration stands before it is read again.
const REGISTRATION_CHECKED_FOR: Duration = Duration::from_secs(5);
/// Saving logins, passkeys or the warnings about other sites turned off in Settings → Browser
/// extension.
const TURNED_OFF: &[u8] = br#"{"type":"error","code":"turned_off"}"#;
/// A login, a new password or a passkey that could not be written to the vault file: the
/// extension is told so (and may ask again), never "saved".
const NOT_SAVED: &[u8] = br#"{"type":"error","code":"not_saved"}"#;
/// A request only the extension's window makes, without a good token: the person is to be
/// verified there first (`vault_browser::window`).
const UNVERIFIED: &[u8] = br#"{"type":"error","code":"unverified"}"#;
const WINDOW_CLOSED: &[u8] = br#"{"type":"window_closed"}"#;

/// Now, in milliseconds since 1970, as the window tokens count time.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The requests that change the vault: their answer may say "saved" only once the file on
/// disk holds the change.
fn changes_vault(kind: &str) -> bool {
    matches!(kind, "save" | "update" | "passkey_create")
}

/// The `type` of a request from the extension ("" when it has none): what Settings →
/// Browser extension may have turned off is known before the request is answered.
pub(super) fn request_type(request: &[u8]) -> String {
    #[derive(serde::Deserialize)]
    struct Kind {
        #[serde(rename = "type", default)]
        kind: String,
    }
    serde_json::from_slice::<Kind>(request).map_or_else(|_| String::new(), |k| k.kind)
}

/// The page a request is about (its `url`), if it names one.
fn request_url(request: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct WithUrl {
        url: Option<String>,
    }
    serde_json::from_slice::<WithUrl>(request).ok()?.url
}

/// The person's rule for a site refused this request (`vault_browser::rules`).
const SITE_RULE: &[u8] = br#"{"type":"error","code":"site_rule"}"#;

/// The password a `save` or `update` request carries, if any (wiped on drop).
fn request_password(request: &[u8]) -> Option<Secret> {
    #[derive(serde::Deserialize)]
    struct WithPassword {
        password: Option<Secret>,
    }
    serde_json::from_slice::<WithPassword>(request)
        .ok()?
        .password
        .filter(|password| !password.as_str().is_empty())
}

/// A running link: the flag that stops its thread, and the pipe to wake it on.
#[derive(Debug)]
pub(super) struct BrowserLink {
    stop: Arc<AtomicBool>,
    pipe: String,
}

pub(super) struct PendingConnection {
    vault: String,
    since: Instant,
    code: String,
    connection: Connection,
}

/// A browser profile's verification and generated passwords. All end when the vault locks.
#[derive(Default)]
pub(super) struct Access {
    windows: window::Windows,
    generated: Vec<(String, Kept)>,
    pub(super) verified_until: Option<Instant>,
}

pub(super) fn reseal_pairing(vault: &Vault, former: &vault_core::FormerKey) {
    pairings::reseal(vault, former);
}

/// What a Windows Hello answer is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelloUse {
    /// To open the open vault's item lock: the item lock's device secret.
    Secret,
    /// To say the person is there: a fresh challenge, whose answer opens nothing.
    Presence,
}

/// What the Windows Hello prompt needs, when a request asks for it: the key, and what its
/// answer is for.
type HelloInputs = (Arc<dyn DeviceVerifier>, String, HelloUse);

/// What Windows Hello answered for a request.
pub(super) enum Hello {
    /// The item lock's device secret: it opens the item lock of the open vault.
    Secret(Zeroizing<Vec<u8>>),
    /// The person passed Windows Hello with this vault's key named here (a fresh challenge):
    /// it opens nothing.
    Present(String),
}

impl Hello {
    fn secret(self) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Self::Secret(secret) => Some(secret),
            Self::Present(_) => None,
        }
    }

    /// The key the person was verified with, when this answer opens nothing.
    fn present_with(self) -> Option<String> {
        match self {
            Self::Secret(_) => None,
            Self::Present(key) => Some(key),
        }
    }
}

type BrowserPresence = (u64, bool, Hello);

fn prompt_browser_hello(
    (epoch, open, (verifier, key, how)): (u64, bool, HelloInputs),
) -> Option<BrowserPresence> {
    let answer = match how {
        HelloUse::Secret => Hello::Secret(verifier.secret(&key).ok()?),
        HelloUse::Presence => {
            verifier.verify(&key).ok()?;
            Hello::Present(key)
        }
    };
    Some((epoch, open, answer))
}

impl Controller {
    /// Turns the link on or off: tells Chrome, Edge and Firefox where the native host is (or
    /// removes that), and starts or stops listening.
    pub(super) fn apply_browser_link(&self, on: bool) {
        // The browser extension add-on left out at install: never on.
        let on = on && self.state.borrow().addons.browser_extension;
        if self.state.borrow().runner == Runner::Inline {
            // Headless tests never touch the registry or open pipes; the extension's folder is
            // kept as when the link starts.
            if on {
                self.check_extension_folder();
            }
            return;
        }
        if let Some(link) = self.state.borrow_mut().browser_link.take() {
            link.stop.store(true, Ordering::Relaxed);
            browser_link::wake(&link.pipe);
        }
        if !on {
            self.stop_extension_checks();
            browser_link::unregister_host();
            return;
        }
        // The browsers start this same executable as the extension's native host.
        let host: Option<PathBuf> = std::env::current_exe().ok();
        let Some(host) = host.filter(|host| host.exists()) else {
            self.set_error(error::BROWSER_HOST, "");
            return;
        };
        let pipe = match browser_link::pipe_name() {
            Ok(pipe) => pipe,
            Err(err) => {
                self.set_error(error::OTHER, &err.to_string());
                return;
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        self.state.borrow_mut().browser_link = Some(BrowserLink {
            stop: stop.clone(),
            pipe: pipe.clone(),
        });
        // The extension's folder is looked at every few minutes while the link runs (and once
        // below, before anything is answered).
        self.start_extension_checks();
        std::thread::spawn(move || {
            // The extension's folder first: an extension that asks at once (and reloads when
            // this app carries a newer version) finds this version's files there.
            let (checked, in_use) = super::extension::keep_folder();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
                    controller.extension_checked(checked, in_use);
                }
            });
            // Taken already: another window of the app is answering the extension, or another
            // program holds the name. Said in the app, and this link is not kept as running.
            let Ok(mut server) = browser_link::Server::bind(&pipe, &host) else {
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
                        controller.browser_link_failed(&stop);
                    }
                });
                return;
            };
            // Only the copy of the app that holds the pipe points the browsers at its host.
            // Registered before the pipe was ours, a second copy elsewhere (that then failed
            // to bind) would leave the browsers talking to its host, which this pipe refuses.
            if let Err(err) = browser_link::register_host(&host) {
                let detail = err.to_string();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
                        controller.browser_link_failed(&stop);
                        controller.set_error(error::OTHER, &detail);
                    }
                });
                return;
            }
            /// Runs `work` on the UI thread (where the vault lives) and waits for it here.
            fn on_ui<T: Send + 'static>(
                work: impl FnOnce(&Controller) -> T + Send + 'static,
            ) -> Option<T> {
                let (reply_to, reply) = mpsc::channel();
                let _ = slint::invoke_from_event_loop(move || {
                    let answer = CURRENT
                        .with(|c| c.borrow().upgrade())
                        .map(|controller| work(&controller));
                    let _ = reply_to.send(answer);
                });
                reply.recv_timeout(Duration::from_secs(5)).ok().flatten()
            }
            // When the registration was last found intact.
            let mut intact_at: Option<Instant> = None;
            while !stop.load(Ordering::Relaxed) {
                let served = server.serve_one(|message| {
                    // While the link runs nothing of ours changes the browsers' registration
                    // (one copy of the app): a change is another program putting a host of
                    // its own between the browser and the app. It is put back, said in the
                    // app, and this message gets nothing.
                    if intact_at.is_none_or(|at| at.elapsed() > REGISTRATION_CHECKED_FOR) {
                        if browser_link::registration_intact(&host) {
                            intact_at = Some(Instant::now());
                        } else {
                            intact_at = None;
                            let _ = browser_link::register_host(&host);
                            let _ = slint::invoke_from_event_loop(|| {
                                if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
                                    controller.notify_long(notice::BROWSER_LINK_REPAIRED, "");
                                }
                            });
                            return LINK_CHANGED.to_vec();
                        }
                    }
                    let message = message.to_vec();
                    // Windows Hello is asked here, off the UI thread: its prompt may stay
                    // open for as long as the person takes.
                    let asked = message.clone();
                    let device = on_ui(move |c| c.browser_hello_inputs(&asked))
                        .flatten()
                        .and_then(prompt_browser_hello);
                    on_ui(move |c| c.browser_answer(&message, device))
                        .map_or_else(|| NOT_RUNNING.to_vec(), |answer| answer.to_vec())
                });
                if served.is_err() {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        });
    }

    /// The pipe could not be made: forget the link (if it is still this one) and say so.
    fn browser_link_failed(&self, stop: &Arc<AtomicBool>) {
        {
            let mut state = self.state.borrow_mut();
            if state
                .browser_link
                .as_ref()
                .is_some_and(|link| Arc::ptr_eq(&link.stop, stop))
            {
                state.browser_link = None;
            }
        }
        self.set_error(error::BROWSER_PIPE, "");
    }

    /// Answers one message from the extension, asking Windows Hello first when the message
    /// wants a locked login opened with it. (The app's pipe does the two steps on its own
    /// thread; this is the same thing in one call.)
    pub fn browser_request(&self, message: &[u8]) -> Zeroizing<Vec<u8>> {
        let device = self
            .browser_hello_inputs(message)
            .and_then(prompt_browser_hello);
        self.browser_answer(message, device)
    }

    /// Whether this message asks for Windows Hello, and Hello can open the item lock here (or,
    /// with the vault locked, verify the person for one of the passwords kept for the
    /// extension).
    fn browser_hello_inputs(&self, message: &[u8]) -> Option<(u64, bool, HelloInputs)> {
        // Only a fresh request from this vault's own connections may bring up Windows Hello.
        let Envelope::Sealed { counter, data } = Envelope::parse(message) else {
            return None;
        };
        if !self.state.borrow().browser_replay.fresh(counter, now_ms()) {
            return None;
        }
        let (key, opened) = self.browser_open_request(counter, &data)?;
        let state = self.state.borrow();
        let epoch = state.browser_epoch;
        let open = state.session.is_some();
        drop(state);
        let asked = protocol::asked(&opened.body).ok()?;
        let inputs = self.browser_hello_for(asked, key.id())?;
        Some((epoch, open, inputs))
    }

    fn browser_hello_for(&self, asked: &[u8], pairing: [u8; 8]) -> Option<HelloInputs> {
        if !service::wants_hello(asked) {
            return None;
        }
        // Opening the extension's window verifies the person, and opens nothing: any key of
        // this vault's on this computer does (the item lock's, else the quick unlock's).
        if request_type(asked) == "open_window" {
            return self.window_hello_inputs();
        }
        if self.state.borrow().session.is_none() {
            // Past the master password session or the hourly limit: no Windows Hello prompt
            // at all (the answer below says the vault is locked).
            if !self.locked_fill_allowed() {
                return None;
            }
            let id = self.locked_vault_id()?;
            if !self.locked_fill_for(&id) {
                return None;
            }
            let untrusted = self.untrusted_origin(asked);
            let state = self.state.borrow();
            let fill = state.locked_fill.as_ref()?;
            // Only for a password that would be handed out: the person's presence, with the
            // item lock's own key for a login behind it (`locked_fill.rs`).
            let login = vault_browser::locked::wants_password(asked, &fill.logins(), &|origin| {
                untrusted.as_deref() == Some(origin)
            })?;
            let key = fill.hello_key_for(&login)?;
            return Some((state.verifier.clone()?, key, HelloUse::Presence));
        }
        // One right answer still lasts (or the login is outside the lock): nothing to ask, and
        // no prompt comes up for an extension whose list of logins is older than that answer.
        if !self.browser_still_asks(asked, pairing) {
            return None;
        }
        let state = self.state.borrow();
        let vault = &state.session.as_ref()?.vault;
        // An unauthorised item cannot raise a genuine Windows Hello prompt either.
        if serde_json::from_slice::<serde_json::Value>(asked)
            .ok()
            .and_then(|value| value.get("id")?.as_str().and_then(ItemId::from_hex))
            .is_some_and(|id| {
                vault
                    .get_item(&id)
                    .map_or(true, |item| !vault.reaches_browser(&item, Some(pairing)))
            })
        {
            return None;
        }
        let id = vault.id_hex();
        let verifier = state.verifier.clone()?;
        if vault.item_guard().encrypts() && quick_unlock::item_lock_enrolled(&id) {
            return Some((
                verifier,
                quick_unlock::item_lock_key_id(&id),
                HelloUse::Secret,
            ));
        }
        // Every use asks, and the item lock has no Windows Hello here: the vault's quick
        // unlock key verifies the person (its prompt is Windows Hello all the same), with a
        // fresh challenge: the secret that opens the vault isn't made for it.
        ((state.settings.browser_always_asks
            || request_type(asked) == "personal_fill"
            || asks_for_critical(vault, asked))
            && quick_unlock::is_enrolled(&id))
        .then_some((verifier, id, HelloUse::Presence))
    }

    /// Whether the open vault would still ask the person before answering `asked`, as its
    /// [`AppGate::locked`] decides: every use asking and not verified within "one right
    /// answer lasts", or the item lock closed over the request's login. A passkey's request
    /// always may: a site asking for user verification is asked each time.
    fn browser_still_asks(&self, asked: &[u8], pairing: [u8; 8]) -> bool {
        if request_type(asked).starts_with("passkey") {
            return true;
        }
        let state = self.state.borrow();
        let Some(session) = state.session.as_ref() else {
            return true;
        };
        // A critical login (U100): every use asks.
        if asks_for_critical(&session.vault, asked) {
            return true;
        }
        if state.item_lock_open_for == vault_platform::device::ITEM_LOCK_EACH_USE {
            return true;
        }
        let still_verified = state
            .browser_access
            .get(&pairing)
            .and_then(|access| access.verified_until)
            .is_some_and(|until| Instant::now() < until);
        if (state.settings.browser_always_asks || request_type(asked) == "personal_fill")
            && !still_verified
        {
            return true;
        }
        if state.secrets_open
            && state
                .browser_guard_owner
                .is_none_or(|owner| owner == pairing)
        {
            return false;
        }
        let item = serde_json::from_slice::<serde_json::Value>(asked)
            .ok()
            .and_then(|value| value.get("id")?.as_str().and_then(ItemId::from_hex))
            .and_then(|id| session.vault.get_item(&id).ok());
        item.is_none_or(|item| item.is_locked() || session.vault.guards(&item))
    }

    /// What the extension can ask for when every use asks (Settings → Browser extension):
    /// 1 Windows Hello, 2 the item lock's PIN or password, 3 both, 0 nothing (the browser then
    /// gets no password at all).
    pub(super) fn browser_ask_way(&self) -> i32 {
        let state = self.state.borrow();
        let Some(session) = state.session.as_ref() else {
            return 0;
        };
        let id = session.vault.id_hex();
        let hello = state.quick_available
            && (quick_unlock::item_lock_enrolled(&id) || quick_unlock::is_enrolled(&id));
        let typed = matches!(
            session.vault.item_guard().check,
            GuardCheck::Pin | GuardCheck::Password
        );
        i32::from(hello) + 2 * i32::from(typed)
    }

    /// Answers one message. `device` is what Windows Hello answered for it, if it was asked.
    fn browser_answer(
        &self,
        message: &[u8],
        device: Option<BrowserPresence>,
    ) -> Zeroizing<Vec<u8>> {
        let fixed = |bytes: &[u8]| Zeroizing::new(bytes.to_vec());
        match Envelope::parse(message) {
            // Asked by anyone who can start the helper program: whether the vault is locked,
            // and nothing more (its name goes to the connected extension only).
            Envelope::Status => fixed(if self.state.borrow().session.is_none() {
                br#"{"type":"status","locked":true,"name":""}"#
            } else {
                br#"{"type":"status","locked":false,"name":""}"#
            }),
            Envelope::PairCommit { commit } => self.offer_pairing(&commit),
            Envelope::PairKey { key, browser } => {
                self.pairing_key_revealed(&key, browser.as_deref())
            }
            // Sealed both ways: a program between the browser and the app reads nothing and
            // can't forge an answer (pairing.rs).
            Envelope::Sealed { counter, data } => {
                let Some((key, request)) = self.browser_open_request(counter, &data) else {
                    return fixed(NOT_PAIRED);
                };
                if !self.fresh_counter(counter) {
                    return fixed(NOT_PAIRED);
                }
                let device = device.and_then(|(epoch, open, answer)| {
                    let state = self.state.borrow();
                    (state.browser_epoch == epoch && state.session.is_some() == open)
                        .then_some(answer)
                });
                let verified = device.is_some();
                let window = protocol::window_of(&request.body);
                let asked = protocol::asked(&request.body);
                let answer = match asked {
                    Ok(asked) => self.trusted_answer(asked, window.as_deref(), device, key.id()),
                    // The connected extension, but older than this app answers (an old copy
                    // put back in its folder, one loaded from elsewhere): told so, with the
                    // version this app carries, and nothing else.
                    Err(ErrorCode::OutdatedExtension) => self.outdated_extension(true),
                    Err(_) => fixed(BAD_REQUEST),
                };
                let Some(sealed) = key.seal_answer(counter, &request.nonce, &answer) else {
                    return fixed(BAD_REQUEST);
                };
                if verified
                    && let Ok(asked) = asked
                    && matches!(
                        request_type(&answer).as_str(),
                        "fill"
                            | "code"
                            | "reveal"
                            | "code_shown"
                            | "copied"
                            | "assertion"
                            | "attestation"
                            | "card_fill"
                            | "identity_fill"
                            | "personal_fill"
                            | "updated"
                            | "window_opened"
                    )
                {
                    self.tell_browser_use(asked);
                }
                sealed
            }
            // An extension older than the version floor asks to connect, or one older than
            // sealed requests signs one: refused plain (it is no connected extension of this
            // version), and said here, since it may not know the word.
            Envelope::Outdated => self.outdated_extension(false),
            Envelope::Invalid => fixed(BAD_REQUEST),
        }
    }

    /// The refusal of an extension older than this app answers. `connected`: it is the
    /// connected extension (the answer is sealed to it, and names the version this app carries,
    /// so a copy in the app's folder reloads itself into it). Said once in the app too: the
    /// extension may be older than the words for it.
    fn outdated_extension(&self, connected: bool) -> Zeroizing<Vec<u8>> {
        let carried = connected.then(|| self.state.borrow().extension_version.clone());
        if !std::mem::replace(&mut self.state.borrow_mut().outdated_told, true) {
            self.notify_long(notice::EXTENSION_OUTDATED, protocol::MIN_EXTENSION_VERSION);
        }
        Zeroizing::new(protocol::outdated(carried.as_deref()))
    }

    /// Whether a request's counter is near this clock and new (pairing.rs `Replay`).
    fn fresh_counter(&self, counter: u64) -> bool {
        self.state
            .borrow_mut()
            .browser_replay
            .accept(counter, now_ms())
    }

    /// The answer to a request from the connected extension.
    fn trusted_answer(
        &self,
        request: &[u8],
        window: Option<&str>,
        device: Option<Hello>,
        pairing: [u8; 8],
    ) -> Zeroizing<Vec<u8>> {
        let kind = request_type(request);
        // The extension's window: opened for the person only, and nothing of its own answered
        // before that (`vault_browser::window`).
        if kind == "open_window" {
            return self.browser_open_window(request, device, pairing);
        }
        if window::needs_window(&kind, request)
            && !self
                .state
                .borrow_mut()
                .browser_access
                .get_mut(&pairing)
                .is_some_and(|access| access.windows.admits(window, now_ms()))
        {
            // Locked with nothing kept for the browser: there is nothing to open the window
            // to, and the window says the vault is locked.
            if !self.locked_window_has_logins() {
                return Zeroizing::new(LOCKED.to_vec());
            }
            return Zeroizing::new(UNVERIFIED.to_vec());
        }
        if kind == "close_window" {
            if let Some(access) = self.state.borrow_mut().browser_access.get_mut(&pairing) {
                access.windows.close(window);
            }
            return Zeroizing::new(WINDOW_CLOSED.to_vec());
        }
        if kind == "show_item" {
            return self.browser_show_item(request, pairing);
        }
        // An AI agent's fill, approved in the app (`ai_agents.rs`).
        if matches!(
            kind.as_str(),
            "agent_job" | "agent_fill" | "agent_continue" | "agent_save" | "agent_done"
        ) {
            return self.ai_extension(&kind, request, pairing);
        }
        if kind == "stage_agent_save" {
            return self.stage_agent_save(request, pairing);
        }
        if let Some(refused) = self.browser_turned_off(&kind) {
            return refused;
        }
        // The person's rule for the page's site, locked or not.
        let url = request_url(request).unwrap_or_default();
        if !url.is_empty() && rules::refused(&self.state.borrow().settings.site_rules, &kind, &url)
        {
            return Zeroizing::new(SITE_RULE.to_vec());
        }
        // The same, locked or not: what the extension needs to know of the app.
        let answer = if kind == "status" {
            self.browser_status(pairing)
        } else if kind == "site_rule" {
            self.browser_site_rule(request)
        } else if kind == "weigh" {
            self.browser_weigh(request)
        } else if kind == "icons" {
            self.browser_icons(request)
        } else if self.state.borrow().session.is_none() {
            self.browser_locked(request, device, pairing)
        } else {
            self.browser_inner(request, device, pairing)
        };
        let answer = self.with_browser_settings(&kind, &url, answer);
        self.with_extension_version(&kind, answer)
    }

    /// "Open in Vault" in the extension's window: the app comes forward on the login's page
    /// (the native host gave it the right to come to the front). Only an item of the open
    /// vault; nothing of it is answered.
    fn browser_show_item(&self, request: &[u8], pairing: [u8; 8]) -> Zeroizing<Vec<u8>> {
        let Ok(protocol::Request::ShowItem { id }) =
            serde_json::from_slice::<protocol::Request>(request)
        else {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        };
        let found = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return Zeroizing::new(LOCKED.to_vec());
            };
            vault_core::ItemId::from_hex(&id).filter(|id| {
                session
                    .vault
                    .get_item(id)
                    .is_ok_and(|item| session.vault.reaches_browser(&item, Some(pairing)))
            })
        };
        let Some(id) = found else {
            return Zeroizing::new(br#"{"type":"error","code":"no_match"}"#.to_vec());
        };
        let app = self.app();
        app.set_category(0);
        app.set_search_text(SharedString::new());
        app.set_panel(crate::ui::Panel::Detail);
        self.state.borrow_mut().selected = Some(id);
        self.refresh_list();
        self.show_detail();
        self.note_place();
        self.bring_to_front();
        Zeroizing::new(br#"{"type":"shown"}"#.to_vec())
    }

    /// The Windows Hello prompt that verifies the person to open the extension's window: the
    /// item lock's key of this vault on this computer (in an open vault its answer opens the
    /// item lock too, `verify_window_open`), else its quick unlock key, asked as the person's
    /// presence only. Open or locked.
    fn window_hello_inputs(&self) -> Option<HelloInputs> {
        let id = self.window_vault_id()?;
        let verifier = self.state.borrow().verifier.clone()?;
        let open = self.state.borrow().session.is_some();
        if quick_unlock::item_lock_enrolled(&id) {
            let how = if open {
                HelloUse::Secret
            } else {
                HelloUse::Presence
            };
            return Some((verifier, quick_unlock::item_lock_key_id(&id), how));
        }
        quick_unlock::is_enrolled(&id).then_some((verifier, id, HelloUse::Presence))
    }

    /// The id of the vault the extension's window opens on: the open one, or the one this
    /// window would unlock.
    pub(super) fn window_vault_id(&self) -> Option<String> {
        let open = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|session| session.vault.id_hex());
        open.or_else(|| self.locked_vault_id())
    }

    /// Open, or locked with logins kept for the browser (filling while locked, on in Settings,
    /// within the master password session): whether the extension's window has anything to
    /// open to.
    fn locked_window_has_logins(&self) -> bool {
        if self.state.borrow().session.is_some() {
            return true;
        }
        let Some(id) = self.locked_vault_id() else {
            return false;
        };
        self.master_session_open() && self.locked_fill_for(&id)
    }

    /// Whether Windows Hello can verify the person here for the extension's window.
    fn window_hello(&self) -> bool {
        self.state.borrow().quick_available && self.window_hello_inputs().is_some()
    }

    /// `open_window`: verifies the person (Windows Hello, already asked when `device` is
    /// there; or the item lock's PIN or password, on its count of wrong answers) and hands the
    /// window its token, good for as long as the item lock's "one right answer lasts" says once
    /// the window closes (one use: until it closes). While the vault is locked only Windows
    /// Hello verifies; with nothing that can, the window hears `locked`.
    fn browser_open_window(
        &self,
        request: &[u8],
        device: Option<Hello>,
        pairing: [u8; 8],
    ) -> Zeroizing<Vec<u8>> {
        let bad = || Zeroizing::new(BAD_REQUEST.to_vec());
        let Ok(protocol::Request::OpenWindow { check, hello }) =
            serde_json::from_slice::<protocol::Request>(request)
        else {
            return bad();
        };
        let verified = hello && device.is_some();
        let refused = if self.state.borrow().session.is_none() {
            drop(device);
            if !self.locked_window_has_logins() {
                return Zeroizing::new(LOCKED.to_vec());
            }
            if verified {
                None
            } else if self.window_hello() {
                Some(protocol::Response::Verify {
                    check: Check::App,
                    hello: true,
                })
            } else {
                return Zeroizing::new(LOCKED.to_vec());
            }
        } else {
            self.verify_window_open(check, verified, device, pairing)
        };
        if let Some(response) = refused {
            return Zeroizing::new(
                serde_json::to_vec(&response).unwrap_or_else(|_| BAD_REQUEST.to_vec()),
            );
        }
        let keep_seconds = self.window_keep_seconds();
        let token = self
            .state
            .borrow_mut()
            .browser_access
            .entry(pairing)
            .or_default()
            .windows
            .open_new(now_ms(), u64::from(keep_seconds) * 1000);
        let Some(token) = token else {
            return bad();
        };
        let answer = protocol::Response::WindowOpened {
            window: token,
            keep_seconds,
        };
        Zeroizing::new(serde_json::to_vec(&answer).unwrap_or_else(|_| BAD_REQUEST.to_vec()))
    }

    /// A token for the extension's window, as if the person had been verified there (the
    /// headless tests have no Windows Hello and no PIN for most of their flows).
    #[cfg(test)]
    pub(crate) fn browser_window_for(&self, pairing: [u8; 8]) -> String {
        self.state
            .borrow_mut()
            .browser_access
            .entry(pairing)
            .or_default()
            .windows
            .open_new(now_ms(), 300_000)
            .unwrap()
    }

    /// How long a window's token outlives its window: the item lock's "one right answer lasts"
    /// for this vault on this computer (0: one use).
    fn window_keep_seconds(&self) -> u32 {
        if self.state.borrow().session.is_some() {
            return self.state.borrow().item_lock_open_for;
        }
        self.window_vault_id().map_or(0, |id| {
            vault_platform::device::DeviceState::load_or_set_aside()
                .0
                .item_lock_open_for(&id)
        })
    }

    /// The open vault's side of `open_window`: `None` once verified, else the answer (what can
    /// verify, a wrong answer, the vault locked out). The window's check is the first right
    /// answer of "one right answer lasts": unless that is one use, what it opened (the PIN,
    /// the item password, Windows Hello with the item lock's key) stays open for that long,
    /// and every use asking waits as long.
    fn verify_window_open(
        &self,
        check: Option<Secret>,
        verified: bool,
        device: Option<Hello>,
        pairing: [u8; 8],
    ) -> Option<protocol::Response> {
        let waiting = self.item_lock_wait() > 0;
        let presence = self.window_hello();
        let (result, locked_out, wrong, kept_open) = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let attempts_before = state.guard_attempts;
            // What the app had open stays open; with one use, what this check opened is
            // closed again.
            let app_open = state.secrets_open;
            let access = state.browser_access.entry(pairing).or_default();
            let one_use = state.item_lock_open_for == vault_platform::device::ITEM_LOCK_EACH_USE;
            let id = state.session.as_ref().map(|s| s.vault.id_hex());
            // Windows Hello asked with the item lock's key (`window_hello_inputs`) opens it.
            let device = device
                .and_then(Hello::secret)
                .filter(|_| id.as_deref().is_some_and(quick_unlock::item_lock_enrolled))
                .and_then(|secret| {
                    let sealed = quick_unlock::item_lock_load(&state.session.as_ref()?.vault)?;
                    Some((secret, sealed))
                });
            let mut gate = AppGate {
                attempts: &mut state.guard_attempts,
                app_open,
                preserve_open: app_open,
                waiting,
                hello: false,
                // As when every use asks: Windows Hello verifies the person, opening nothing.
                recently_verified: false,
                always: true,
                critical: false,
                presence,
                verified,
                device,
                keep_open: !one_use,
                opened: false,
                locked_out: false,
                save: false,
                clipboard_seconds: 0,
                generated: &mut access.generated,
                pairing: None,
                whole_vault: false,
                local_http: false,
                untrusted: None,
            };
            let session = state.session.as_mut()?;
            let result = service::verify_window(&mut session.vault, &mut gate, check, verified);
            let locked_out = gate.locked_out;
            let kept_open = gate.keep_open && gate.opened && !locked_out && result.is_ok();
            let save = gate.save;
            if kept_open && !state.secrets_open {
                state.secrets_open = true;
                state.browser_guard_owner = Some(pairing);
            }
            if !one_use && result.is_ok() {
                access.verified_until =
                    Some(Instant::now() + Duration::from_secs(u64::from(state.item_lock_open_for)));
            }
            let wrong = (state.guard_attempts > attempts_before)
                .then_some(true)
                .or((attempts_before > 0 && state.guard_attempts == 0).then_some(false));
            (result, locked_out, wrong, kept_open.then_some(save))
        };
        if let Some(save) = kept_open {
            self.start_relock();
            self.secrets_changed();
            if save {
                self.save_vault();
            }
        }
        match wrong {
            Some(true) => self.item_lock_failed(
                vault_platform::security_log::item_lock::EXTENSION,
                locked_out,
            ),
            Some(false) => {
                self.item_lock_opened(vault_platform::security_log::item_lock::EXTENSION)
            }
            None => {}
        }
        if locked_out {
            self.lock();
            self.notify_long(notice::GUARD_LOCKED_OUT, "");
        }
        result.err()
    }

    /// The extension's window changed the rule for the site in front (`site_rule`): kept in
    /// this device's state, told here in a notice (a rule loosened from the browser doesn't go
    /// unnoticed), and the rule as it is now answered.
    fn browser_site_rule(&self, request: &[u8]) -> Zeroizing<Vec<u8>> {
        let bad = || Zeroizing::new(BAD_REQUEST.to_vec());
        let Ok(protocol::Request::SiteRule { url, rule }) =
            serde_json::from_slice::<protocol::Request>(request)
        else {
            return bad();
        };
        // Only a page a login could be filled on: the site of the tab in front.
        if vault_browser::origin::Origin::of_page(&url).is_err() {
            return bad();
        }
        let Some(site) = rules::site_key(&url) else {
            return bad();
        };
        let now = {
            let mut state = self.state.borrow_mut();
            let mut kept = state.settings.site_rules.clone();
            let Ok(now) = rules::apply(&mut kept, &site, &rule) else {
                return bad();
            };
            state.settings.site_rules = kept;
            now
        };
        self.save_settings();
        self.show_site_rules();
        self.notify(notice::SITE_RULE_CHANGED, &site);
        let rule = now
            .as_ref()
            .and_then(|_| rules::rules_json(&self.state.borrow().settings.site_rules, &url));
        let answer = serde_json::json!({ "type": "site_rule", "site": site, "rule": rule });
        Zeroizing::new(serde_json::to_vec(&answer).unwrap_or_else(|_| BAD_REQUEST.to_vec()))
    }

    /// The website icons the app has for the extension's window, from the open vault or its
    /// sealed local cache. Nothing is fetched for this request.
    fn browser_icons(&self, request: &[u8]) -> Zeroizing<Vec<u8>> {
        use vault_platform::website_icons as favicon;
        let Ok(protocol::Request::Icons { sites }) =
            serde_json::from_slice::<protocol::Request>(request)
        else {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        };
        let state = self.state.borrow();
        let Some(session) = state.session.as_ref() else {
            return Zeroizing::new(LOCKED.to_vec());
        };
        let mut icons = serde_json::Map::new();
        if state.settings.website_icons {
            for site in sites.iter().take(40) {
                let Some(host) = favicon::host_of(site) else {
                    continue;
                };
                if let Some(url) = state
                    .icons
                    .get_with_vault(&favicon::cache_key(&host), Some(&session.vault))
                    .and_then(|pixels| favicon::data_url(&pixels))
                {
                    icons.insert(site.clone(), url.into());
                }
            }
        }
        let answer = serde_json::json!({
            "type": "icons",
            "on": state.settings.website_icons,
            "icons": icons,
        });
        Zeroizing::new(serde_json::to_vec(&answer).unwrap_or_else(|_| BAD_REQUEST.to_vec()))
    }

    /// The save card's question about a new password (F18): how many other logins have it, and
    /// how often it was found in breaches (left out while the leak watch is off; `null` while
    /// the breach service is asked: the extension asks again a moment later).
    fn browser_weigh(&self, request: &[u8]) -> Zeroizing<Vec<u8>> {
        let Ok(protocol::Request::Weigh { url, password }) =
            serde_json::from_slice::<protocol::Request>(request)
        else {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        };
        if self.state.borrow().session.is_none() {
            return Zeroizing::new(LOCKED.to_vec());
        }
        let Ok(origin) = vault_browser::origin::Origin::of_page(&url) else {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        };
        if password.as_str().len() > 1024 || vault_browser::kit::holds_kit_key(password.as_str()) {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        }
        let reused = self.reused_count(password.as_str(), None, Some(&origin));
        let mut answer = serde_json::json!({ "type": "weighed", "reused": reused });
        if let Some(leaked) = self.leak_count(password.as_str(), |_| {}) {
            answer["leaked"] = leaked.map_or(serde_json::Value::Null, Into::into);
        }
        Zeroizing::new(serde_json::to_vec(&answer).unwrap_or_else(|_| BAD_REQUEST.to_vec()))
    }

    /// What Settings → Browser extension turned off is refused before anything is read:
    /// saving logins from pages (also while locked), the vault's passkeys (the browser then
    /// uses its own), and comparing a password a page was given with other sites' (the
    /// password is not even read).
    fn browser_turned_off(&self, kind: &str) -> Option<Zeroizing<Vec<u8>>> {
        let settings = &self.state.borrow().settings;
        let off = match kind {
            "save" | "changed" | "update" => !settings.browser_saves,
            "passkeys" | "passkey_get" | "passkey_create" | "passkey_signal" => {
                !settings.browser_passkeys
            }
            "elsewhere" => !settings.browser_warnings,
            _ => false,
        };
        off.then(|| Zeroizing::new(TURNED_OFF.to_vec()))
    }

    /// The answer about a page's logins (and the status) says what the person turned off, so
    /// the extension doesn't offer it: `"saves": false`, `"passkeys": false`, `"warns": false`
    /// (and then no lookalike is named either: the extension stops sending what a page was
    /// given, and warns about no page).
    fn with_browser_settings(
        &self,
        kind: &str,
        url: &str,
        answer: Zeroizing<Vec<u8>>,
    ) -> Zeroizing<Vec<u8>> {
        if !matches!(kind, "status" | "logins") {
            return answer;
        }
        let (saves, passkeys, warns, rule, desktop_review) = {
            let state = self.state.borrow();
            let settings = &state.settings;
            (
                settings.browser_saves,
                settings.browser_passkeys,
                settings.browser_warnings,
                rules::rules_json(&settings.site_rules, url),
                state.addons.mcp && settings.ai_agents,
            )
        };
        // Names and usernames only (a status or a list of logins, never a password).
        let Ok(serde_json::Value::Object(mut reply)) = serde_json::from_slice(&answer) else {
            return answer;
        };
        reply.insert("desktop_save_review".into(), desktop_review.into());
        if kind == "status" {
            reply.insert("agent_job_peek".into(), true.into());
        }
        if !saves {
            reply.insert("saves".into(), false.into());
        }
        if !passkeys {
            reply.insert("passkeys".into(), false.into());
        }
        if !warns {
            reply.remove("lookalike");
            reply.insert("warns".into(), false.into());
        }
        // The person's rule for this site: the extension leaves out what it forbids (and the
        // app refuses it anyway, `trusted_answer`).
        if let Some(rule) = rule {
            reply.insert("rule".into(), rule);
        }
        serde_json::to_vec(&reply).map_or(answer, Zeroizing::new)
    }

    /// Answers a request that may be answered (see `vault_browser::service`). A login handed
    /// out is announced in the app, so a fill the person didn't ask for doesn't go unnoticed.
    ///
    /// A PIN typed in the extension's window is tried on the same count of wrong tries as in
    /// the app: too many lock the whole vault. Whatever opened the item lock, it opens the
    /// one login asked for and is closed again before this returns.
    ///
    /// A change (a login saved, a password updated, a passkey made) is answered as done only
    /// once it is on disk. A vault file changed elsewhere refuses it before anything is
    /// touched (the other change is kept); a write that fails puts the vault back as it was.
    /// Either way the extension hears `not_saved` and may ask again.
    /// The page's origin in a request that lists or fills there, when Windows refused its
    /// certificate. A site not looked at yet is looked at now, on a thread of its own (the
    /// answer to a page's first request doesn't wait for it; by the time the person picks a
    /// login, it is known). Nothing while Settings turned the check off.
    pub(super) fn untrusted_origin(&self, request: &[u8]) -> Option<String> {
        #[cfg(windows)]
        {
            use vault_platform::site_check::Trust;
            if !self.state.borrow().settings.browser_check_certificates {
                return None;
            }
            let kind = request_type(request);
            if !matches!(
                kind.as_str(),
                "logins" | "fill" | "personal_items" | "personal_fill" | "card_fill" | "code"
            ) {
                return None;
            }
            let url = serde_json::from_slice::<serde_json::Value>(request)
                .ok()?
                .get("url")?
                .as_str()?
                .to_owned();
            let origin = vault_browser::origin::Origin::of_page(&url).ok()?;
            let origin = origin.as_str().to_owned();
            (self.check_site_certificate(&origin) == Some(Trust::Untrusted)).then_some(origin)
        }
        #[cfg(not(windows))]
        {
            let _ = request;
            None
        }
    }

    // `None` means the check is still in flight. An inconclusive result fails closed for agents.
    #[cfg(windows)]
    fn check_site_certificate(&self, origin: &str) -> Option<vault_platform::site_check::Trust> {
        use vault_platform::site_check::{self, Trust};
        let cache = self.state.borrow().site_trust.clone();
        let Ok(mut seen) = cache.lock() else {
            return Some(Trust::Unknown);
        };
        if let Some(status) = seen.get(origin) {
            return *status;
        }
        seen.insert(origin.to_owned(), None);
        let site = origin.to_owned();
        if std::thread::Builder::new()
            .name("site-check".into())
            .spawn({
                let cache = cache.clone();
                move || {
                    let trust = site_check::check(&site);
                    if let Ok(mut seen) = cache.lock() {
                        seen.insert(site, Some(trust));
                    }
                }
            })
            .is_err()
        {
            seen.insert(origin.to_owned(), Some(Trust::Unknown));
            return Some(Trust::Unknown);
        }
        None
    }

    pub(super) fn agent_certificate_verified(&self, origin: &str) -> Option<bool> {
        #[cfg(windows)]
        {
            if self.state.borrow().settings.browser_check_certificates {
                return self
                    .check_site_certificate(origin)
                    .map(|trust| trust == vault_platform::site_check::Trust::Trusted);
            }
        }
        #[cfg(not(windows))]
        let _ = origin;
        Some(true)
    }

    #[cfg(all(test, windows))]
    pub(crate) fn set_test_site_certificate(
        &self,
        origin: &str,
        trust: Option<vault_platform::site_check::Trust>,
    ) {
        self.state
            .borrow()
            .site_trust
            .lock()
            .unwrap()
            .insert(origin.to_owned(), trust);
    }

    pub(super) fn browser_inner(
        &self,
        request: &[u8],
        device: Option<Hello>,
        pairing: [u8; 8],
    ) -> Zeroizing<Vec<u8>> {
        self.browser_apply(request, device, false, false, pairing)
    }

    pub(super) fn browser_apply(
        &self,
        request: &[u8],
        device: Option<Hello>,
        agent_save_approved: bool,
        desktop_review: bool,
        pairing: [u8; 8],
    ) -> Zeroizing<Vec<u8>> {
        // A login being changed from the app ("Change password"): its site's new-password
        // field is offered the password the app made for it.
        if request_type(request) == "generate"
            && let Some(answer) = self.pending_change_answer(request, |state, password, site| {
                hold(
                    &mut state.browser_access.entry(pairing).or_default().generated,
                    password,
                    site,
                )
            })
        {
            return answer;
        }
        let request_kind = request_type(request);
        let changes = changes_vault(&request_kind);
        if changes && self.changed_outside() {
            self.set_error(error::CHANGED_OUTSIDE, "");
            self.notify_long(notice::NOT_SAVED, "");
            return Zeroizing::new(NOT_SAVED.to_vec());
        }
        // An earlier change this window couldn't write is still only in memory: the answer
        // would be read from it ("already saved", "unchanged") with nothing written. It is
        // written first, or the extension hears that nothing is saved.
        let unsaved = self.state.borrow().unsaved;
        if changes && unsaved && !self.save_vault() {
            return Zeroizing::new(NOT_SAVED.to_vec());
        }
        let untrusted = self.untrusted_origin(request);
        // Too many wrong answers: the extension's PIN isn't tried until the wait is over.
        let waiting = self.item_lock_wait() > 0;
        let (mut answer, locked_out, save, before, wrong, kept_open) = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let id = state.session.as_ref().map(|s| s.vault.id_hex());
            let hello = state.quick_available
                && id.as_deref().is_some_and(quick_unlock::item_lock_enrolled);
            let presence = state.quick_available
                && id.as_deref().is_some_and(|id| {
                    quick_unlock::item_lock_enrolled(id) || quick_unlock::is_enrolled(id)
                });
            // A critical login (U100): every use from the browser asks, whatever Settings say.
            let critical = state
                .session
                .as_ref()
                .is_some_and(|session| asks_for_critical(&session.vault, request));
            // Windows Hello answered for this request (with whichever key it was asked).
            let verified = device.is_some();
            // Every use asks (`each_use.rs`): what the app opened for one use there is not
            // open for the browser.
            let one_use = state.item_lock_open_for == vault_platform::device::ITEM_LOCK_EACH_USE;
            let access = state.browser_access.entry(pairing).or_default();
            // One right answer in the browser lasts as long as one in the app (Settings → One
            // right answer lasts): Windows Hello asked by "every use asks" is not asked again
            // until then.
            let still_verified = !one_use
                && access
                    .verified_until
                    .is_some_and(|until| std::time::Instant::now() < until);
            let attempts_before = state.guard_attempts;
            let mut gate = AppGate {
                attempts: &mut state.guard_attempts,
                app_open: state.secrets_open
                    && (!one_use || desktop_review)
                    && state
                        .browser_guard_owner
                        .is_none_or(|owner| owner == pairing),
                preserve_open: state.secrets_open && (!one_use || desktop_review),
                waiting,
                hello,
                recently_verified: still_verified,
                // Only the MCP handler can supply this, after rechecking the separate
                // master-password consent and proving the item is outside the guard.
                always: !agent_save_approved
                    && !desktop_review
                    && state.settings.browser_always_asks
                    && !still_verified,
                presence: presence
                    && (state.settings.browser_always_asks
                        || critical
                        || matches!(request_kind.as_str(), "personal_fill" | "personal_items")),
                critical: critical && !agent_save_approved && !desktop_review,
                verified,
                keep_open: !one_use,
                opened: false,
                // Windows Hello asked with the item lock's key opens it (one asked as the
                // person's presence opens nothing).
                device: device.and_then(Hello::secret).and_then(|secret| {
                    let sealed = quick_unlock::item_lock_load(&state.session.as_ref()?.vault)?;
                    Some((secret, sealed))
                }),
                locked_out: false,
                save: false,
                clipboard_seconds: state.settings.clipboard_clear_seconds.max(5),
                generated: &mut access.generated,
                pairing: Some(pairing),
                whole_vault: state.settings.browser_whole_vault,
                local_http: !agent_save_approved && !desktop_review,
                untrusted,
            };
            let vault = state.session.as_mut().map(|session| &mut session.vault);
            let before = changes
                .then(|| vault.as_deref().map(Vault::snapshot))
                .flatten();
            let answer = service::answer(request, vault, &mut gate);
            let (locked_out, save) = (gate.locked_out, gate.save);
            // A right answer in the browser, kept for as long as Settings says: the item lock
            // stays open (the app's relock timer closes it), and every use asking waits too,
            // whichever answered: Windows Hello, the PIN or the item password.
            let kept_open = gate.keep_open && gate.opened && !locked_out;
            let right = (verified || gate.opened) && !locked_out;
            if kept_open && !state.secrets_open {
                state.secrets_open = true;
                state.browser_guard_owner = Some(pairing);
            }
            if !one_use && right {
                access.verified_until = Some(
                    std::time::Instant::now()
                        + std::time::Duration::from_secs(u64::from(state.item_lock_open_for)),
                );
            }
            // Wrong (one more), or right after wrong ones (none left).
            let wrong = (state.guard_attempts > attempts_before)
                .then_some(true)
                .or((attempts_before > 0 && state.guard_attempts == 0).then_some(false));
            (answer, locked_out, save, before, wrong, kept_open)
        };
        if kept_open {
            self.start_relock();
            self.secrets_changed();
        }
        // A wrong PIN or password typed in the extension: counted here too, for the wait.
        match wrong {
            Some(true) => self.item_lock_failed(
                vault_platform::security_log::item_lock::EXTENSION,
                locked_out,
            ),
            Some(false) => {
                self.item_lock_opened(vault_platform::security_log::item_lock::EXTENSION)
            }
            None => {}
        }
        if let Some(event) =
            super::security::extension_event(request, &answer, |id| self.title_of(id), false)
        {
            self.log_event(event);
        }
        // The extension's Lock button.
        if answer.lock {
            self.lock();
            return answer.bytes;
        }
        let changed =
            answer.saved.is_some() || answer.updated.is_some() || answer.passkey_saved.is_some();
        if locked_out {
            self.lock();
            self.notify_long(notice::GUARD_LOCKED_OUT, "");
        } else if save && !changed {
            // A change below writes this too: one write, so a second one that fails can't
            // roll memory back behind what the first already put on disk.
            self.save_vault();
        }
        if let Some(kept) = answer.kept {
            self.pending_change_used(&kept.password);
            self.record_generated(&kept.password, &kept.site);
        }
        // A site's word about passkeys (the Signal API): noted for the person.
        self.note_passkey_signals(std::mem::take(&mut answer.signals));
        if changed {
            self.state.borrow_mut().summaries_stale = true;
            if locked_out || !self.save_vault() {
                // Not on disk: the copy in memory goes back to what the file holds, so the
                // change is neither shown here nor written later behind the person's back.
                if let Some(before) = before {
                    let mut state = self.state.borrow_mut();
                    if let Some(session) = state.session.as_mut() {
                        session.vault.roll_back(before);
                        // As written last (anything unsaved was written before this request).
                        state.unsaved = false;
                    }
                }
                if !locked_out {
                    self.refresh_list();
                }
                answer.bytes = Zeroizing::new(NOT_SAVED.to_vec());
                return answer.bytes;
            }
            self.refresh_list();
            // The generator's result that just became a login's password is that login's
            // now, shown and copied only as the login allows (as through the app's editor).
            if (answer.saved.is_some() || answer.updated.is_some())
                && let Some(password) = request_password(request)
                && self
                    .state
                    .borrow()
                    .generated
                    .as_ref()
                    .is_some_and(|generated| generated.as_str() == password.as_str())
            {
                self.forget_generated_result();
            }
        }
        if let Some(title) = &answer.saved {
            self.notify(notice::BROWSER_SAVED, title);
        } else if let Some(title) = &answer.updated {
            self.notify(notice::BROWSER_UPDATED, title);
        } else if let Some(title) = &answer.passkey_saved {
            self.notify(notice::BROWSER_PASSKEY_SAVED, title);
        } else if let Some(title) = &answer.passkey_used {
            self.notify(notice::BROWSER_PASSKEY_USED, title);
        } else if let Some(copy) = answer.copy {
            // Copied here, by the app: kept out of clipboard history and cleared later, and
            // never handed to the browser.
            let (secret, code) = match copy.what {
                CopyWhat::Username => (false, notice::USERNAME_COPIED),
                CopyWhat::Password => (true, notice::PASSWORD_COPIED),
                CopyWhat::Code => (true, notice::CODE_COPIED),
            };
            self.copy(copy.value, secret, code);
        } else if let Some(title) = &answer.filled
            && self.state.borrow().settings.browser_fill_notices
        {
            self.notify(notice::BROWSER_FILLED, title);
        }
        answer.bytes
    }

    /// The id of the vault this window would unlock, read from its file's header.
    pub(super) fn locked_vault_id(&self) -> Option<String> {
        let path = self.state.borrow().path.clone();
        let bytes = storage::read(&path).ok()?;
        Some(Vault::inspect(&bytes).ok()?.id_hex)
    }

    /// Answers the extension while the vault is locked: from what was kept for it in this
    /// run, with Windows Hello for any password (see `vault_browser::locked`).
    fn browser_locked(
        &self,
        request: &[u8],
        device: Option<Hello>,
        pairing: [u8; 8],
    ) -> Zeroizing<Vec<u8>> {
        let locked = || Zeroizing::new(LOCKED.to_vec());
        // The generator needs no vault. A password used meanwhile joins the history of
        // generated passwords once the vault is open again.
        let generated = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let mut held = LockedHeld {
                generated: &mut state.browser_access.entry(pairing).or_default().generated,
                clipboard_seconds: state.settings.clipboard_clear_seconds.max(5),
            };
            vault_browser::service::answer_generator(request, &mut held)
        };
        if let Some(answer) = generated {
            if let Some(copy) = answer.copy {
                self.copy(copy.value, true, notice::PASSWORD_COPIED);
            }
            if let Some(kept) = answer.kept {
                self.record_generated(&kept.password, &kept.site);
            }
            return answer.bytes;
        }
        let Some(id) = self.locked_vault_id() else {
            return locked();
        };
        let kept = self.locked_fill_for(&id);
        let logins = if kept {
            self.state
                .borrow()
                .locked_fill
                .as_ref()
                .map(super::locked_fill::LockedFill::logins)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        // A login saved meanwhile is kept sealed for the next unlock: nothing to ask. Only with
        // what an unlock in this run left to write with (`drop_box.rs`).
        let saved = vault_browser::locked::answer_locked_save(request, &logins, &mut |login| {
            let state = self.state.borrow();
            state
                .drop_keeping
                .as_ref()
                .filter(|keeping| keeping.vault_id() == id)
                .is_some_and(|keeping| super::drop_box::keep(keeping, login))
        });
        if let Some(answer) = saved {
            return answer.bytes;
        }
        // Passwords and codes only within the master password session and the hourly limit
        // (`master_session.rs`); past them the person unlocks the app.
        if !kept || !self.locked_fill_allowed() {
            return locked();
        }
        let untrusted = self.untrusted_origin(request);
        let answer = {
            let state = self.state.borrow();
            let Some(fill) = state
                .locked_fill
                .as_ref()
                .filter(|fill| fill.vault_id() == id)
            else {
                return locked();
            };
            let mut gate = super::locked_fill::MemoryGate {
                fill,
                verified_with: device.and_then(Hello::present_with),
                guard_key: fill.guard_hello_key(),
                untrusted,
                whole_vault: state.settings.browser_whole_vault,
            };
            vault_browser::locked::answer_locked(request, &logins, &mut gate)
        };
        if answer.filled.is_some()
            || answer
                .copy
                .as_ref()
                .is_some_and(|copy| !matches!(copy.what, CopyWhat::Username))
        {
            self.locked_fill_used();
        }
        let title_of = |id: &str| {
            logins
                .iter()
                .find(|login| login.id == id)
                .map(|login| login.title.clone())
        };
        if let Some(event) = super::security::extension_event(request, &answer, title_of, true) {
            self.log_event(event);
        }
        if let Some(copy) = answer.copy {
            let (secret, code) = match copy.what {
                CopyWhat::Username => (false, notice::USERNAME_COPIED),
                CopyWhat::Password => (true, notice::PASSWORD_COPIED),
                CopyWhat::Code => (true, notice::CODE_COPIED),
            };
            self.copy(copy.value, secret, code);
        } else if let Some(title) = &answer.filled
            && self.state.borrow().settings.browser_fill_notices
        {
            self.notify(notice::BROWSER_FILLED, title);
        }
        answer.bytes
    }

    // ---- pairing ----

    /// A lock or vault switch ends every browser window, verification and pairing offer.
    pub(super) fn reset_browser_session(&self) {
        let mut state = self.state.borrow_mut();
        state.browser_epoch = state.browser_epoch.wrapping_add(1);
        state.browser_access.clear();
        state.browser_pairings = None;
        state.browser_offer = None;
        state.browser_pending = None;
        state.browser_disconnect = None;
        state.browser_guard_owner = None;
    }

    /// The open vault's connections, once per unlock from the vault-sealed file.
    pub(super) fn open_browser_connections(&self) -> Option<Vec<Connection>> {
        let (id, connections) = {
            let state = self.state.borrow();
            let vault = &state.session.as_ref()?.vault;
            if let Some(connections) = &state.browser_pairings {
                return Some(connections.clone());
            }
            (vault.id_hex(), pairings::load(vault)?)
        };
        pairings::refresh_locked(&id, &connections);
        self.state.borrow_mut().browser_pairings = Some(connections.clone());
        Some(connections)
    }

    /// An envelope can open only under a connection for the active vault, even when locked.
    fn browser_open_request(
        &self,
        counter: u64,
        data: &str,
    ) -> Option<(PairingKey, OpenedRequest)> {
        let connections = if self.state.borrow().session.is_some() {
            self.open_browser_connections()?
        } else {
            pairings::load_locked(&self.locked_vault_id()?)?
        };
        connections.into_iter().find_map(|connection| {
            let request = connection.key.open_request(counter, data)?;
            Some((connection.key, request))
        })
    }

    /// An extension asks to be connected (step 1 of the key agreement, pairing.rs): answer
    /// its commitment with a fresh key pair of the app. Only the latest request is kept.
    fn offer_pairing(&self, commit: &str) -> Zeroizing<Vec<u8>> {
        let (Some(vault), Some(offer)) = (self.window_vault_id(), Offer::new(commit)) else {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        };
        let reply = format!(
            r#"{{"type":"pair_offer","key":"{}","browser_names":true}}"#,
            offer.public_hex()
        );
        self.state.borrow_mut().browser_offer = Some((vault, Instant::now(), offer));
        Zeroizing::new(reply.into_bytes())
    }

    /// The extension reveals the key it committed to (step 3): the connection then waits for
    /// the person. A key that isn't the one committed to is refused, and the offer is spent.
    fn pairing_key_revealed(&self, key: &str, browser: Option<&str>) -> Zeroizing<Vec<u8>> {
        let offer = self.state.borrow_mut().browser_offer.take();
        let Some((vault, since, offer)) = offer else {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        };
        if since.elapsed() >= PAIRING_WAIT || self.window_vault_id().as_ref() != Some(&vault) {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        }
        let Some(Pending { key, code }) = offer.finish(key) else {
            return Zeroizing::new(BAD_REQUEST.to_vec());
        };
        self.wait_for_approval(PendingConnection {
            vault,
            since,
            code,
            connection: Connection::new(key, browser),
        });
        Zeroizing::new(br#"{"type":"pair_wait"}"#.to_vec())
    }

    /// A connection waits for the person: bring this window forward and ask them (the code
    /// the extension shows, their master password, and Connect). Until then its key opens
    /// nothing. With the vault locked, the question comes right after it is unlocked.
    fn wait_for_approval(&self, pending: PendingConnection) {
        let (open, replaced) = {
            let mut state = self.state.borrow_mut();
            let replaced = state.browser_pending.replace(pending).is_some();
            (state.session.is_some(), replaced)
        };
        if open {
            self.offer_pending_pairing(true);
            // Two requests at once: one of them isn't the person's extension. The code shown
            // is the newer one's, and the dialog says so.
            if replaced {
                self.set_error(error::PAIRING_REPLACED, "");
            }
        }
        self.bring_to_front();
    }

    /// Shows the dialog for a connection that is waiting. `needs_password` is off when the
    /// master password was typed a moment ago to unlock the vault for this.
    pub(super) fn offer_pending_pairing(&self, needs_password: bool) {
        let active = self.window_vault_id();
        let Some((code, name)) = self
            .state
            .borrow()
            .browser_pending
            .as_ref()
            .filter(|pending| {
                active.as_ref() == Some(&pending.vault) && pending.since.elapsed() < PAIRING_WAIT
            })
            .map(|pending| (pending.code.clone(), pending.connection.name()))
        else {
            return;
        };
        self.clear_secret(field::PAIRING);
        let app = self.app();
        app.set_pairing_browser(SharedString::from(name));
        app.set_pairing_needs_password(needs_password);
        app.set_pairing_code_chars(code_chars(&code));
        app.set_pairing_code(SharedString::from(code));
    }

    /// Puts the app's window in front, so the person sees what the extension asked for.
    pub(super) fn bring_to_front(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return;
        }
        use slint::winit_030::WinitWindowAccessor;
        self.app().window().with_winit_window(|window| {
            window.set_minimized(false);
            window.focus_window();
            window.request_user_attention(Some(
                slint::winit_030::winit::window::UserAttentionType::Informational,
            ));
        });
    }

    /// The person's answer to the pairing dialog, once they compared the codes. Connecting
    /// needs the master password, checked against the vault file, unless it was just typed to
    /// unlock.
    pub(super) fn pairing_decided(&self, allow: bool) {
        let app = self.app();
        if !allow {
            self.state.borrow_mut().browser_pending = None;
            self.clear_secret(field::PAIRING);
            app.set_pairing_code(SharedString::new());
            self.set_error(error::NONE, "");
            return;
        }
        // The request whose code was shown: only its key is stored, whatever asks meanwhile.
        let Some(approved) = self
            .state
            .borrow()
            .browser_pending
            .as_ref()
            .map(|pending| pending.connection.key.clone())
        else {
            return;
        };
        if !app.get_pairing_needs_password() {
            return self.finish_pairing(&approved);
        }
        let typed = Zeroizing::new(
            self.state.borrow().secrets[field::PAIRING]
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
        self.run_job(
            move || match super::verify_current(&path, &typed, &session) {
                Ok(()) => JobResult::PairingVerified { session, approved },
                Err((code, detail)) => JobResult::Failed {
                    code,
                    detail,
                    session: Some(session),
                },
            },
        );
    }

    /// The headless test's stand-in for a request to connect that arrives while the master
    /// password for the one approved is being checked: `ask` sends it, then the check ends.
    #[cfg(test)]
    pub(crate) fn pair_again_while_checking<T>(&self, ask: impl FnOnce() -> T) -> T {
        let approved = self
            .state
            .borrow()
            .browser_pending
            .as_ref()
            .map(|pending| pending.connection.key.clone())
            .expect("a request waiting");
        let second = ask();
        self.finish_pairing(&approved);
        second
    }

    /// Stores the connection: from now on requests sealed with its key are answered.
    ///
    /// `approved` is the request whose code the person compared. Another extension (or
    /// another program) may have asked to connect while the master password was being
    /// checked: its key is never the one stored. Its own question is shown instead, with its
    /// own code, said to be a new one.
    pub(super) fn finish_pairing(&self, approved: &PairingKey) {
        self.clear_secret(field::PAIRING);
        self.app().set_pairing_code(SharedString::new());
        let pending = {
            let mut state = self.state.borrow_mut();
            match state.browser_pending.take() {
                Some(pending) if pending.connection.key.as_bytes() == approved.as_bytes() => {
                    pending
                }
                other => {
                    let replaced = other.is_some();
                    state.browser_pending = other;
                    drop(state);
                    if replaced {
                        self.set_error(error::PAIRING_REPLACED, "");
                        self.offer_pending_pairing(true);
                    }
                    return;
                }
            }
        };
        if pending.since.elapsed() >= PAIRING_WAIT
            || self.window_vault_id().as_ref() != Some(&pending.vault)
        {
            self.set_error(error::PAIRING_EXPIRED, "");
            return;
        }
        let Some(mut connections) = self.open_browser_connections() else {
            self.set_error(error::BROWSER_CONNECTION_STORE, "");
            return;
        };
        if connections.len() >= pairings::MAX_CONNECTIONS {
            self.set_error(error::BROWSER_CONNECTION_LIMIT, "");
            return;
        }
        if connections
            .iter()
            .any(|existing| existing.id() == pending.connection.id())
        {
            return;
        }
        connections.push(pending.connection);
        if self.save_browser_connections(connections) {
            self.set_error(error::NONE, "");
            self.notify(notice::BROWSER_PAIRED, "");
        }
    }

    fn save_browser_connections(&self, connections: Vec<Connection>) -> bool {
        let saved = {
            let mut state = self.state.borrow_mut();
            let saved = state
                .session
                .as_ref()
                .is_some_and(|session| pairings::save(&session.vault, &connections).is_some());
            if saved {
                state.browser_pairings = Some(connections);
            }
            // On failure the open vault keeps its current list. Leave the locked copy absent
            // if it was removed, so refreshing the settings cannot restore it before unlock.
            saved
        };
        if !saved {
            self.set_error(error::BROWSER_CONNECTION_STORE, "");
        }
        self.show_browser_connections();
        saved
    }

    /// Shows the stable ID of each connection so equal browser names remain distinguishable.
    pub(super) fn show_browser_connections(&self) {
        let connections = self.open_browser_connections().unwrap_or_default();
        let rows: Vec<_> = connections.iter().map(connection_row).collect();
        let app = self.app();
        app.set_browser_paired(!rows.is_empty());
        app.set_browser_connections(ModelRc::new(VecModel::from(rows)));
    }

    pub(super) fn ask_disconnect_browser(&self, id: &str) {
        let Some(connection) = self.open_browser_connections().and_then(|connections| {
            connections
                .into_iter()
                .find(|connection| pairing_hex(connection.id()) == id)
        }) else {
            return;
        };
        self.state.borrow_mut().browser_disconnect = Some(connection.id());
        self.app().set_browser_removing(connection_row(&connection));
        self.open_settings_dialog(super::dialog::DISCONNECT);
    }

    /// Settings: revoke only the selected browser. It must be approved again to reconnect.
    pub(super) fn forget_pairing(&self) {
        let Some(id) = self.state.borrow_mut().browser_disconnect.take() else {
            return;
        };
        let Some(mut connections) = self.open_browser_connections() else {
            self.set_error(error::BROWSER_CONNECTION_STORE, "");
            return;
        };
        connections.retain(|connection| connection.id() != id);
        if self.save_browser_connections(connections) {
            self.state.borrow_mut().browser_access.remove(&id);
            if self.state.borrow().browser_guard_owner == Some(id) {
                self.lock_secrets();
            }
            self.notify(notice::BROWSER_UNPAIRED, "");
        }
    }

    /// "Wasn't me" (fills made while locked the person didn't make): every browser connection
    /// removed, its locked copy first, so a connection key copied from a browser's profile
    /// gets nothing any more. The extension connects again with a code the person compares.
    pub(super) fn remove_every_browser_connection(&self) -> bool {
        if !self.save_browser_connections(Vec::new()) {
            return false;
        }
        let owned = self.state.borrow().browser_guard_owner.is_some();
        self.reset_browser_session();
        if owned {
            self.lock_secrets();
        }
        self.show_browser_connections();
        true
    }
}

/// Whether `asked` names a critical item of `vault` (U100: every use from the browser asks the
/// person, whatever Settings say).
fn asks_for_critical(vault: &Vault, asked: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(asked)
        .ok()
        .and_then(|value| value.get("id")?.as_str().and_then(ItemId::from_hex))
        .and_then(|id| vault.get_item(&id).ok())
        .is_some_and(|item| item.is_critical())
}

pub(super) fn pairing_hex(id: [u8; 8]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn connection_row(connection: &Connection) -> crate::ui::BrowserConnection {
    let id = pairing_hex(connection.id());
    crate::ui::BrowserConnection {
        name: SharedString::from(connection.name()),
        suffix: SharedString::from(&id[8..]),
        id: SharedString::from(id),
    }
}

/// A pairing code's characters, one per box (the space between its halves left out).
pub(super) fn code_chars(code: &str) -> slint::ModelRc<SharedString> {
    let chars: Vec<SharedString> = code
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| SharedString::from(c.to_string()))
        .collect();
    slint::ModelRc::new(slint::VecModel::from(chars))
}

/// The item lock as the extension's requests meet it.
struct AppGate<'a> {
    /// Wrong tries since the last right one (shared with the app's own lock box).
    attempts: &'a mut u32,
    /// The lock was already opened in the app: nothing more is asked, nothing is closed
    /// (unless every use asks).
    app_open: bool,
    /// The application or another paired browser already opened the item lock.
    preserve_open: bool,
    /// Wrong answers wait (`each_use.rs`): a PIN or password is not tried now.
    waiting: bool,
    /// Windows Hello can open the item lock on this computer.
    hello: bool,
    /// Every password, code or passkey asks for the person, each time (Settings).
    always: bool,
    /// The request is for a critical login (U100): it asks each time, whatever `always` and
    /// a recent right answer say.
    critical: bool,
    recently_verified: bool,
    /// Windows Hello can verify the person here (a key of this vault on this computer).
    presence: bool,
    /// Windows Hello verified the person for this very request.
    verified: bool,
    /// What Windows Hello produced for this request, and the guard key it unwraps.
    device: Option<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    /// One right answer lasts a while here (not one use only): what it opens stays open.
    keep_open: bool,
    /// The item lock was opened by this request (PIN, password or Windows Hello).
    opened: bool,
    locked_out: bool,
    /// A format v5 PIN was just turned into encryption: the vault must be saved.
    save: bool,
    clipboard_seconds: u32,
    /// Generated passwords handed to the extension and not used yet.
    generated: &'a mut Vec<(String, Kept)>,
    /// The connected extension's pairing (S18: a folder kept to one browser).
    pairing: Option<[u8; 8]>,
    /// The extension's window may list the whole vault (Settings).
    whole_vault: bool,
    local_http: bool,
    /// The page's origin, when Windows refused its certificate.
    untrusted: Option<String>,
}

/// How many generated passwords wait to be used at most; older ones are dropped.
const HELD_GENERATED: usize = 8;

impl Gate for AppGate<'_> {
    fn local_http(&self) -> bool {
        self.local_http
    }
    fn pairing(&self) -> Option<[u8; 8]> {
        self.pairing
    }

    fn whole_vault(&self) -> bool {
        self.whole_vault
    }

    fn untrusted(&self, origin: &str) -> bool {
        self.untrusted.as_deref() == Some(origin)
    }

    fn check(&self, vault: &Vault) -> Check {
        match vault.item_guard().check {
            GuardCheck::Pin => Check::Pin,
            GuardCheck::Password => Check::Password,
            // The master password is typed in the app only, never in a browser.
            GuardCheck::Master => Check::App,
        }
    }

    fn locked(&self, vault: &Vault, item: &ItemData) -> bool {
        self.always
            || (self.critical && item.is_critical())
            || (!self.app_open && vault.guards(item))
    }

    fn hello(&self, vault: &Vault) -> bool {
        (self.hello && vault.item_guard().encrypts()) || self.presence
    }

    fn recently_verified(&self) -> bool {
        self.recently_verified
    }

    fn always(&self) -> bool {
        self.always
    }

    /// Opens the item lock with Windows Hello's answer, or (a login outside the lock, every
    /// use asking) takes that answer as the person verified. A login the lock covers still
    /// needs the lock itself open: read after this, it comes back locked otherwise.
    fn open_hello(&mut self, vault: &mut Vault) -> bool {
        let verified = std::mem::take(&mut self.verified);
        let Some((secret, sealed)) = self.device.take() else {
            return verified;
        };
        let opened = vault
            .unlock_secrets_with_device(&secret, &sealed)
            .unwrap_or(false);
        if opened {
            *self.attempts = 0;
            self.opened = true;
            // New items added while it was closed are sealed while it is open.
            self.save |= vault.seal_pending().unwrap_or(0) > 0;
        }
        opened || verified
    }

    fn open(&mut self, vault: &mut Vault, secret: &str) -> Opened {
        if self.waiting {
            return Opened::No {
                left: ItemGuard::MAX_ATTEMPTS.saturating_sub(*self.attempts),
            };
        }
        let legacy = vault.item_guard().is_legacy();
        match vault.unlock_guard(secret).unwrap_or(GuardOpened::Neither) {
            GuardOpened::Own => {
                *self.attempts = 0;
                self.opened = true;
                self.save = legacy || vault.seal_pending().unwrap_or(0) > 0;
                return Opened::Yes;
            }
            // The PIN of a newer item lock set on another device: not a wrong try, though it
            // opens nothing here yet (the app asks for both; `close` forgets it again).
            GuardOpened::NewerOnly => {
                return Opened::No {
                    left: ItemGuard::MAX_ATTEMPTS.saturating_sub(*self.attempts),
                };
            }
            GuardOpened::Neither => {}
        }
        *self.attempts += 1;
        if *self.attempts >= ItemGuard::MAX_ATTEMPTS {
            self.locked_out = true;
            Opened::LockedOut
        } else {
            Opened::No {
                left: ItemGuard::MAX_ATTEMPTS - *self.attempts,
            }
        }
    }

    fn close(&mut self, vault: &mut Vault) {
        // Kept open when one right answer lasts a while: the app's relock timer closes it.
        if !self.preserve_open && !(self.keep_open && self.opened) {
            vault.lock_secrets();
        }
    }

    fn clipboard_seconds(&self) -> u32 {
        self.clipboard_seconds
    }

    fn remember(&mut self, password: Zeroizing<String>, site: String) -> String {
        hold(self.generated, password, site)
    }

    fn take(&mut self, id: &str) -> Option<Kept> {
        take_held(self.generated, id)
    }
}

/// Holds a generated password for the extension; returns its id.
fn hold(generated: &mut Vec<(String, Kept)>, password: Zeroizing<String>, site: String) -> String {
    let id = PairingKey::generate()
        .map(|key| key.to_hex()[..16].to_owned())
        .unwrap_or_default();
    if generated.len() >= HELD_GENERATED {
        generated.remove(0);
    }
    generated.push((id.clone(), Kept { password, site }));
    id
}

fn take_held(generated: &mut Vec<(String, Kept)>, id: &str) -> Option<Kept> {
    let at = generated
        .iter()
        .position(|(held, _)| !held.is_empty() && held == id)?;
    Some(generated.remove(at).1)
}

/// The generated passwords held while the vault is locked.
struct LockedHeld<'a> {
    generated: &'a mut Vec<(String, Kept)>,
    clipboard_seconds: u32,
}

impl Held for LockedHeld<'_> {
    fn remember(&mut self, password: Zeroizing<String>, site: String) -> String {
        hold(self.generated, password, site)
    }

    fn take(&mut self, id: &str) -> Option<Kept> {
        take_held(self.generated, id)
    }

    fn clipboard_seconds(&self) -> u32 {
        self.clipboard_seconds
    }
}
