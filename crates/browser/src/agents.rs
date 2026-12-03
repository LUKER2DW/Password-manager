//! AI agents signing in through the open desktop app (M11 U92).
//!
//! An agent on this computer (Claude Code, Codex…) drives the browser; `vault-mcp`, the MCP
//! server add-on (`apps/mcp`, a program of its own), is how it asks the app for a login. The agent never gets a secret:
//! the app asks the person, and the browser extension fills the page and sends the form. What
//! comes back is what happened ("submitted", "denied"), never a password, a code or a username:
//! [`Answer`] has no field that could hold one.
//!
//! **Connecting.** As the extension's pairing (`pairing.rs`, the same key agreement and code):
//! 1. `vault-mcp` makes a key pair in its memory and commits to its public half
//!    ([`Outer::Connect`], with the name the agent gives itself);
//! 2. the app answers with its own public half ([`Reply::Offer`]);
//! 3. `vault-mcp` reveals its key ([`Outer::Reveal`]); the app checks it against the
//!    commitment, and both compute the connection key and the eight-character code. The app
//!    answers [`Reply::Waiting`].
//!
//! The agent shows the code to the person; the app shows the same code, the program that asks
//! and the one that started it, and connects only once the person compares the two and types
//! the master password. A program that connects at the same time makes the two codes differ.
//! The connection is kept in the app's memory only: for [`CONNECTED_FOR`] at most, until the
//! person disconnects it in the app, three refusals in a row, or the app stops. Locking the
//! vault doesn't end it (nothing is answered while the vault is locked). One agent at a time:
//! connecting another one replaces it.
//!
//! **Asking.** Each request after that is sealed with the connection key exactly as the
//! extension's are (`pairing.rs`: AES-256-GCM, a counter near the clock accepted once, the
//! answer bound to the request), so another program of the person's can neither read the
//! answers nor make a request of its own without the key, which only that `vault-mcp` holds,
//! in memory.
//!
//! **Signing in.** [`Request::Fill`] names the page the agent is on. The app finds the logins
//! saved for that page's origin (the extension's rules: exact scheme, host and port, https
//! only, never a login kept out of the browser) and asks the person which one, if any, with
//! Windows Hello (else what the item lock takes). Approved, it becomes a job the extension
//! picks up (`agent_job`): the extension finds the tab of that origin, asks for the login
//! (`agent_fill`, refused unless the tab is still on that origin), fills it, sends the form,
//! clears what it filled once the page has it, and says how it went (`agent_done`). Each
//! approval is for one fill.
//!
//! **Changing passwords** (the rotation list). The person picks logins on Password health
//! (leaked, weak, reused; never one behind the item lock) and lets the connected agent change
//! them for a few hours, with the master password. Within that list and time, and only there,
//! the agent's sign-ins on those logins' sites need no question each time, and it may ask
//! [`Request::ChangePassword`]: the app makes the new password (the site's rules when the
//! bundled list knows them), **saves it in the vault as the login's pending password before
//! anything is typed**, and the extension types the current and the new one into the site's
//! change form and sends it. The login's password stays the old one until the agent says how
//! it went ([`Request::ConfirmChange`]): `changed` makes the pending password the login's (the
//! old one goes into its history), `failed` drops it (kept in the generated passwords'
//! history), `unsure` keeps both for the person to settle. Asking again for a login with a
//! pending password types that same one (a retry never makes a second). The list's answers
//! name each login by its id and site only.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// How long a connection lasts at most.
pub const CONNECTED_FOR: Duration = Duration::from_secs(15 * 60);

/// How long the app waits for the person to answer a question before it says no.
pub const ANSWER_TIME: Duration = Duration::from_secs(120);

/// How long an approved fill waits for the extension to pick it up.
pub const PICKUP_TIME: Duration = Duration::from_secs(20);

/// How long the extension has to fill and send once it picked a job up.
pub const FILL_TIME: Duration = Duration::from_secs(30);

/// How long `vault-mcp` waits for any answer: the person, then the extension, and a margin.
pub const WAIT_AT_MOST: Duration =
    Duration::from_secs(ANSWER_TIME.as_secs() + PICKUP_TIME.as_secs() + FILL_TIME.as_secs() + 10);

/// Refusals in a row that end the connection.
pub const REFUSALS_TO_DISCONNECT: u32 = 3;

/// The longest name an agent may give itself.
pub const MAX_NAME: usize = 64;

/// The name the agent gave itself, as the app shows it: printable characters only, trimmed,
/// at most [`MAX_NAME`] of them. `None` when nothing is left.
pub fn shown_name(name: &str) -> Option<String> {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control() && !is_format(*c))
        .take(MAX_NAME)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Characters that change how text is drawn without being seen (direction marks, joiners):
/// a name could use them to look like another.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
    )
}

/// What `vault-mcp` sends, outside the sealing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outer {
    /// Step 1: the commitment to its public key (hex of the SHA-256, `pairing.rs`), and the
    /// agent's name.
    Connect { name: String, commit: String },
    /// Step 3: the public key committed to (hex, uncompressed P-256).
    Reveal { key: String },
    /// A request sealed with the connection key (`pairing.rs` `seal_request`).
    Sealed { counter: u64, data: String },
}

/// What the app answers outside the sealing: only what tells nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    /// Step 2: the app's public key (hex).
    Offer { key: String },
    /// Step 3 done: the person is asked in the app.
    Waiting {},
    /// The answer to a sealed request, sealed (`pairing.rs` `seal_answer`).
    Sealed { data: String },
    /// Refused before any trust.
    Refused { code: Refusal },
}

/// Why the app refused, outside the sealing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// No connection with this key (never made, refused, ended, or the app restarted).
    NotConnected,
    /// Another question is open in the app.
    Busy,
    /// Not a message the app reads.
    BadRequest,
    /// The vault is locked: connecting asks for the master password, so it is unlocked first.
    Locked,
}

/// What an agent may ask, sealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Whether the connection is approved yet, and whether the vault is open.
    Status {},
    /// Whether the vault has a login for the site `site` (a host or an address), and how
    /// many. Nothing else about them.
    HasLogin { site: String },
    /// Sign in on the page at `url`, in the browser tab `tab` when the agent knows its id
    /// (the browser's own tab id): with a login's username and password (`login`) or its
    /// current one-time code (`code`). `reason` is shown to the person. `review_save` asks
    /// the extension about an existing Save or Update offer for the tab.
    Fill {
        url: String,
        #[serde(default)]
        tab: Option<u32>,
        what: What,
        #[serde(default)]
        reason: String,
        /// A login of the rotation list to sign in with (its id), when the site has several.
        #[serde(default)]
        id: Option<String>,
    },
    /// End the connection.
    Disconnect {},
    /// The logins the person let this agent change, and how far each got.
    RotationList {},
    /// Change the password of the login `id` (from the rotation list) on its site's page at
    /// `url` (its change form), in the browser tab `tab` when the agent knows it.
    ChangePassword {
        id: String,
        url: String,
        #[serde(default)]
        tab: Option<u32>,
    },
    /// How a change went, as the agent saw it on the site.
    ConfirmChange { id: String, result: ChangeResult },
}

/// How a change of password went on the site, as the agent says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeResult {
    /// The site said the password changed: the pending one becomes the login's.
    Changed,
    /// The site refused it, nothing changed there: the pending one is dropped.
    Failed,
    /// It isn't clear: both stay, for the person to settle.
    Unsure,
}

/// Where a login of the rotation list stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationStatus {
    /// Not started.
    Todo,
    /// A new password is saved as pending (typed into the site, or about to be).
    Pending,
    Changed,
    Failed,
    /// The agent wasn't sure: the person settles it in the app.
    Unsure,
}

/// One login of the rotation list: its id, its site, the page where the site changes passwords
/// (when the bundled list knows it, else the site's `/.well-known/change-password`), and how
/// far it got. Nothing else about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationEntry {
    pub id: String,
    pub site: String,
    pub change_page: String,
    pub status: RotationStatus,
}

/// What the browser does for an approved session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    /// The username and password.
    Login,
    /// The current one-time code.
    Code,
    /// Review an existing save or update offer from the extension.
    ReviewSave,
    /// Type the current and the new password into the site's change form (rotation list).
    Change,
    /// Type a reviewed password into new-password fields, leaving submission to the person.
    Generate,
}

/// What the app answers an agent, sealed. Nothing here can hold a secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    Status {
        /// The person approved the connection (else it still waits for them).
        approved: bool,
        vault_open: bool,
        /// Minutes until the connection ends.
        minutes_left: u32,
    },
    HasLogin {
        found: bool,
        count: u32,
    },
    /// The extension filled the page; how it went.
    Filled {
        outcome: Outcome,
    },
    /// The person said no, or didn't answer in time.
    Denied {},
    /// The vault is locked: the person unlocks it in the app.
    Locked {},
    /// No login (or none with a one-time code) is saved for that page's site.
    NoLogin {},
    /// The page isn't an https site.
    NotAWebsite {},
    /// The person's rule for this site says never fill.
    NeverFill {},
    NeverSave {},
    /// Another question is open in the app.
    Busy {},
    /// The browser extension didn't pick the fill up: it isn't connected, or its "An AI agent
    /// or a program is using this browser" is off.
    NoExtension {},
    /// The connection ended (disconnected, or refused three times in a row).
    Disconnected {},
    /// The rotation list: until when it lasts, and its logins.
    Rotation {
        minutes_left: u32,
        logins: Vec<RotationEntry>,
    },
    /// The person hasn't let this agent change that login (no rotation list, it ended, or the
    /// login isn't on it).
    NotInScope {},
    /// The new password couldn't be saved in the vault first (the file changed elsewhere, say):
    /// nothing was typed.
    NotSaved {},
    /// This rotation has no matching browser receipt. The pending password stays for review.
    ChangeUnverified {},
    /// A change's result, noted: where the login stands now.
    ChangeNoted {
        status: RotationStatus,
    },
}

/// How a fill went, as the extension says it (`agent-jobs.js`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The Vault desktop app opened the list of pending offers.
    ReviewPending,
    /// Filled and the form sent.
    Submitted,
    /// Filled; the person finishes submitting the page.
    Filled,
    /// Only the username was asked on this page (a sign-in in two steps): filled and sent;
    /// fill again on the next page.
    UsernameOnly,
    /// No tab of that site is open.
    NoTab,
    /// Several tabs of that site are open and none was named.
    ChooseTab,
    /// The tab left the site before the fill.
    WrongPage,
    WrongAccount,
    /// No sign-in fields (or no code field) on the page.
    NoFields,
    /// Several sign-in forms and none focused.
    ChooseField,
    /// The form has a destination outside the approved HTTPS origin.
    InsecureForm,
    /// The app refused the fill when the extension asked (the job had ended, the login was
    /// locked again).
    Refused,
    /// The desktop's certificate check could not establish trust for the approved site.
    CertificateUnverified,
    /// The extension didn't finish in time.
    TimedOut,
    ReviewOpened,
    NoSaveOffer,
    ActivateTab,
    ReviewUnavailable,
    Saved,
    Updated,
    /// The change form has no field for the new password, or several forms and none focused.
    NoChangeForm,
    /// The new password doesn't fit the length the site's field allows: nothing was typed, and
    /// a pending password made for this try was dropped.
    PasswordRules,
    /// Anything else the extension said.
    #[serde(other)]
    Failed,
}

impl Outcome {
    /// What the extension said, read strictly (anything unknown is [`Outcome::Failed`]).
    pub fn parse(text: &str) -> Self {
        serde_json::from_value(serde_json::Value::String(text.to_owned()))
            .unwrap_or(Outcome::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::{Joiner, Offer, Replay};

    #[test]
    fn messages_read_as_written() {
        let fill: Request = serde_json::from_str(
            r#"{"type":"fill","url":"https://example.com/login","what":"code","tab":7}"#,
        )
        .unwrap();
        assert_eq!(
            fill,
            Request::Fill {
                url: "https://example.com/login".into(),
                tab: Some(7),
                what: What::Code,
                reason: String::new(),
                id: None,
            }
        );
        // Nothing unknown is taken: a field the app doesn't know is no request of this kind.
        assert!(
            serde_json::from_str::<Request>(r#"{"type":"has_login","site":"a.b","all":true}"#)
                .is_err()
        );
        let answer = serde_json::to_string(&Answer::HasLogin {
            found: true,
            count: 2,
        })
        .unwrap();
        assert_eq!(answer, r#"{"type":"has_login","found":true,"count":2}"#);
        let outer: Outer =
            serde_json::from_str(r#"{"type":"connect","name":"Claude Code","commit":"ab"}"#)
                .unwrap();
        assert!(matches!(outer, Outer::Connect { .. }));
        assert_eq!(
            serde_json::to_string(&Reply::Refused {
                code: Refusal::NotConnected
            })
            .unwrap(),
            r#"{"type":"refused","code":"not_connected"}"#
        );
    }

    #[test]
    fn the_rotation_messages_hold_no_secret() {
        let change: Request = serde_json::from_str(
            r#"{"type":"change_password","id":"ab","url":"https://example.com/account"}"#,
        )
        .unwrap();
        assert_eq!(
            change,
            Request::ChangePassword {
                id: "ab".into(),
                url: "https://example.com/account".into(),
                tab: None,
            }
        );
        let confirm: Request =
            serde_json::from_str(r#"{"type":"confirm_change","id":"ab","result":"unsure"}"#)
                .unwrap();
        assert!(matches!(
            confirm,
            Request::ConfirmChange {
                result: ChangeResult::Unsure,
                ..
            }
        ));
        assert!(
            serde_json::from_str::<Request>(
                r#"{"type":"confirm_change","id":"ab","result":"changed","password":"x"}"#
            )
            .is_err(),
            "no password rides along"
        );
        let list = serde_json::to_string(&Answer::Rotation {
            minutes_left: 90,
            logins: vec![RotationEntry {
                id: "ab".into(),
                site: "https://example.com".into(),
                change_page: "https://example.com/.well-known/change-password".into(),
                status: RotationStatus::Pending,
            }],
        })
        .unwrap();
        assert_eq!(
            list,
            r#"{"type":"rotation","minutes_left":90,"logins":[{"id":"ab","site":"https://example.com","change_page":"https://example.com/.well-known/change-password","status":"pending"}]}"#
        );
        assert_eq!(Outcome::parse("password_rules"), Outcome::PasswordRules);
    }

    #[test]
    fn outcomes_are_read_strictly() {
        assert_eq!(Outcome::parse("submitted"), Outcome::Submitted);
        assert_eq!(Outcome::parse("username_only"), Outcome::UsernameOnly);
        assert_eq!(Outcome::parse("hunter2"), Outcome::Failed);
        assert_eq!(Outcome::parse(""), Outcome::Failed);
    }

    #[test]
    fn names_are_shown_plainly() {
        assert_eq!(shown_name("  Claude Code ").as_deref(), Some("Claude Code"));
        assert_eq!(
            shown_name("Codex\u{202E}edoC\n").as_deref(),
            Some("CodexedoC")
        );
        assert_eq!(shown_name("\u{200B}\t"), None);
        assert_eq!(shown_name(&"x".repeat(500)).unwrap().len(), MAX_NAME);
    }

    #[test]
    fn both_ends_agree_and_seal_as_the_extension_does() {
        // `vault-mcp` commits, the app offers, `vault-mcp` reveals: the same key and code.
        let joiner = Joiner::new().unwrap();
        let offer = Offer::new(&joiner.commit_hex()).unwrap();
        let app = offer.finish(&joiner.public_hex()).unwrap();
        let agent = joiner.finish(&offer.public_hex()).unwrap();
        assert_eq!(app.code, agent.code);
        let request = serde_json::to_vec(&Request::Status {}).unwrap();
        let counter = 1_800_000_000_000 * crate::pairing::COUNTER_SCALE;
        let (sealed, nonce) = agent.key.seal_request(counter, &request).unwrap();
        let Ok(Outer::Sealed { counter: c, data }) = serde_json::from_str::<Outer>(&sealed) else {
            panic!("{sealed}");
        };
        let opened = app.key.open_request(c, &data).unwrap();
        assert_eq!(&*opened.body, request.as_slice());
        assert_eq!(opened.nonce, nonce);
        let mut replay = Replay::default();
        assert!(replay.accept(c, 1_800_000_000_000));
        assert!(!replay.accept(c, 1_800_000_000_000));
        // Another key opens nothing.
        let other = Joiner::new().unwrap();
        let stranger = Offer::new(&other.commit_hex())
            .unwrap()
            .finish(&other.public_hex())
            .unwrap();
        assert!(stranger.key.open_request(c, &data).is_none());
    }
}
