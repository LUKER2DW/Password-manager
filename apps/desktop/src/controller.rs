//! Connects the Slint window to the vault: every callback, every background job, every timer.
//!
//! Secrets typed by the user live only in `SecretBuffer`s (locked, zeroized). Slow work (Argon2id)
//! runs on a worker thread; its result comes back to the UI thread through `finish_job`.

use std::{
    cell::RefCell,
    collections::HashMap,
    path::PathBuf,
    rc::{Rc, Weak},
    sync::Arc,
    time::{Duration, Instant},
};

use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, Timer,
    TimerMode, VecModel,
};
use vault_core::{
    CustomField, Error as CoreError, FolderId, FormerKey, GuardCheck, ItemData, ItemGuard, ItemId,
    ItemKind, KdfParams, RecoveryCode, RecoveryKey, RecoveryPart, RecoveryParts, SecretKey, Unlock,
    Vault,
    card::{self, CardDetails, CardProblem},
    health::HealthReport,
    storage,
    totp::Totp,
};
use vault_import::{ExportFormat, Source};
use vault_platform::{
    DeviceState, RollbackStatus, SecretBuffer, StateFile, VersionStatus, clipboard, device, files,
    kit_pdf::{self, KitContents},
    part_picture,
    quick_unlock::{self, DeviceVerifier, QuickUnlockError},
    secret_store::{self, Kept, Loaded},
    security_log,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ui::{
        AppWindow, AuthRow, Clip, CodeRow, DetailField, EditField, ExportCounts, FolderRow,
        ItemLock, ItemRow, Panel, RecentVault, Screen, Secrets, ShownChar, Theme, VersionRow,
    },
    view,
};
use vault_platform::website_icons::{self as favicon, IconCache};

mod ai_agents;
mod attachments;
mod attempts;
mod autotype;
mod bank;
mod browser;
mod capture;
mod change;
mod cli_link;
mod confirm;
mod distribution;
mod drop_box;
mod each_use;
mod editor;
mod extension;
mod features;
mod folders;
mod generated;
mod health_cache;
mod health_ignored;
mod locked_fill;
mod master_session;
mod navigation;
mod passwords;
mod pending_saves;
mod protection;
mod secret_action;
use secret_action::{DetailAction, PageAction, SecretAction};
mod renew;
mod security;
mod signals;
mod site_rules;
mod ssh_agent;
mod syncing;
mod toolbar;
mod updates;

/// How long a copy started after an update waits for the one it replaced to end.
pub const UPDATE_HANDOVER: std::time::Duration = updates::HANDOVER;
/// How long the window waits for a frame without secrets before it leaves the screen.
pub const FRAME: std::time::Duration = capture::FRAME;
mod watch;
mod weigh;

/// What to draw next to an item.
/// A bank account's icon without a picture: its bank's monogram in its colour, or the bank
/// line icon when its bank isn't known.
fn bank_visual(visual: &mut IconVisual, look: Option<&view::BankLook>) {
    if visual.has_image || !visual.glyph.is_empty() {
        return;
    }
    match look {
        Some(look) => {
            visual.initial = SharedString::from(look.monogram.as_str());
            if let Some((r, g, b)) = look.colour {
                visual.tint = slint::Color::from_rgb_u8(r, g, b);
            }
        }
        None => visual.initial = SharedString::new(),
    }
}

struct IconVisual {
    image: Image,
    has_image: bool,
    initial: SharedString,
    tint: slint::Color,
    /// A line icon chosen for it (`glyph:` in `icon_url`, `view::IconLook`) and its colours.
    glyph: SharedString,
    glyph_color: i32,
    glyph_bg: i32,
}

/// Secure field ids (must match `Secrets` in theme.slint).
mod field {
    pub const MASTER: usize = 0;
    pub const CONFIRM: usize = 1;
    pub const SECRET_KEY: usize = 2;
    pub const RECOVERY_KEY: usize = 3;
    pub const ITEM_PASSWORD: usize = 4;
    pub const CURRENT: usize = 5;
    pub const NEW: usize = 6;
    pub const NEW_AGAIN: usize = 7;
    pub const IMPORT: usize = 8;
    /// Current master password on the "Unlock protection" card.
    pub const KDF_CURRENT: usize = 9;
    /// Current master password on the "Keyfile" card.
    pub const KEYFILE_CURRENT: usize = 10;
    /// Master password asked by a protected item.
    pub const REPROMPT: usize = 11;
    /// New PIN or password for the item lock, and the master password that allows the change.
    pub const GUARD_NEW: usize = 12;
    pub const GUARD_CURRENT: usize = 13;
    /// The master password typed to connect a browser extension.
    pub const PAIRING: usize = 14;
    /// The WebDAV password on the Sync card.
    pub const SYNC_PASSWORD: usize = 15;
    /// Recovery parts: all three on the recovery screen, or two of them on the unlock screen
    /// in place of the Secret Key.
    pub const PART_A: usize = 16;
    pub const PART_B: usize = 17;
    pub const PART_C: usize = 18;
    /// The passphrase of an SSH key brought into the editor, used once to open it.
    pub const SSH_PASSPHRASE: usize = 19;
    /// The master password a Settings dialog asks for before a sensitive change.
    pub const CONFIRM_MASTER: usize = 20;
    /// The editor's hidden extra field being typed in (one at a time; the others show dots).
    pub const HIDDEN_FIELD: usize = 21;
    /// The editor's setup key for one-time codes (a login's two-step sign-in, an
    /// authenticator's own).
    pub const SETUP_KEY: usize = 22;
    /// The master password typed to connect an AI agent (Settings → Security → AI agents).
    pub const AI_CONNECT: usize = 23;
    pub const PASSWORD_TO_CHECK: usize = 24;
    pub const AGENT_PASSWORD: usize = 25;
    pub const COUNT: usize = 26;
    /// Fields whose eye also lays the characters out in boxes, as the kit prints them.
    pub const IN_BOXES: [usize; 4] = [SECRET_KEY, PART_A, PART_B, PART_C];
}

/// Error codes (texts live in model.slint → Messages.error).
mod error {
    pub const NONE: i32 = 0;
    pub const WRONG_PASSWORD: i32 = 1;
    pub const SECRET_KEY_TYPO: i32 = 2;
    pub const SECRET_KEY_FORMAT: i32 = 3;
    pub const MISMATCH: i32 = 4;
    pub const TOO_SHORT: i32 = 5;
    pub const ROLLBACK: i32 = 6;
    pub const FILE: i32 = 7;
    pub const RECOVERY_KEY: i32 = 8;
    pub const TITLE_REQUIRED: i32 = 9;
    pub const BAD_TOTP: i32 = 10;
    pub const WRONG_CURRENT: i32 = 11;
    pub const CLIPBOARD: i32 = 12;
    pub const OTHER: i32 = 13;
    pub const HELLO_FAILED: i32 = 14;
    pub const HELLO_REVOKED: i32 = 15;
    pub const PASSWORD_DUE: i32 = 16;
    /// Windows Hello waits for the master password typed once since the app started
    /// (Settings → Security).
    pub const PASSWORD_AT_START: i32 = 142;
    /// The vault command's pipe couldn't be made (detail: why).
    pub const CLI_LINK: i32 = 144;
    pub const HELLO_UNAVAILABLE: i32 = 17;
    pub const HELLO_KEY_GONE: i32 = 18;
    pub const IMPORT: i32 = 19;
    pub const CARD_NUMBER: i32 = 20;
    pub const CARD_EXPIRY: i32 = 21;
    pub const CARD_CODE: i32 = 22;
    pub const CARD_PIN: i32 = 23;
    pub const CHANGED_OUTSIDE: i32 = 24;
    pub const WORDLIST: i32 = 25;
    pub const LEAK_CHECK: i32 = 26;
    pub const VAULT_NAME: i32 = 27;
    pub const FOLDER_LINK: i32 = 28;
    pub const FOLDER_NAME: i32 = 30;
    pub const KEYFILE_NEEDED: i32 = 32;
    pub const KEYFILE_UNREADABLE: i32 = 33;
    pub const WRONG_WITH_KEYFILE: i32 = 34;
    pub const GUARD_WRONG: i32 = 35;
    pub const GUARD_SECRET: i32 = 36;
    pub const SECRETS_LOCKED: i32 = 37;
    pub const BROWSER_HOST: i32 = 38;
    pub const GUARD_HELLO: i32 = 39;
    pub const LOCKED_FILL_NEEDS_HELLO: i32 = 40;
    pub const TOTP_REQUIRED: i32 = 41;
    pub const BROWSER_PIPE: i32 = 42;
    pub const PARTS_WRONG: i32 = 44;
    pub const PART_TYPO: i32 = 45;
    pub const PARTS_SAME: i32 = 46;
    pub const PART_PICTURE: i32 = 47;
    pub const NO_PARTS: i32 = 48;
    pub const COVER: i32 = 49;
    pub const BACKUP_CHECK: i32 = 50;
    pub const FILE_TOO_LARGE: i32 = 51;
    pub const NOT_A_KEY: i32 = 52;
    /// SSH keys: a public key brought in instead of the private one; a form of key not read
    /// here; a passphrase that doesn't open the key.
    pub const KEY_PUBLIC_ONLY: i32 = 53;
    pub const KEY_UNSUPPORTED: i32 = 54;
    pub const KEY_PASSPHRASE: i32 = 55;
    /// What was typed opened only the newer item lock set on another device: this copy's
    /// own PIN or password is asked next (not a wrong try).
    pub const GUARD_NEWER_OPENED: i32 = 60;
    /// The vault key renewed on another device: the Secret Key and master password typed open
    /// none of its copies; this computer couldn't keep the new Secret Key (nothing changed);
    /// it couldn't, and the file opens only with the new kit now.
    pub const KEY_NOT_TAKEN: i32 = 61;
    pub const KEY_NOT_KEPT: i32 = 62;
    pub const KEY_ONLY_KIT: i32 = 63;
    /// Windows didn't take the start at sign-in (Settings → Appearance), on or off.
    pub const SIGN_IN_START: i32 = 64;
    /// The kit (or a part) was to be saved in a folder a cloud copies away (the detail names
    /// the service); nothing was written.
    pub const KIT_CLOUD: i32 = 65;
    /// A recovery part was to be saved in the folder another part went to; nothing written.
    pub const PARTS_TOGETHER: i32 = 66;
    /// A second request to connect replaced the one shown: its code is a new one.
    pub const PAIRING_REPLACED: i32 = 67;
    pub const PAIRING_EXPIRED: i32 = 68;
    pub const BROWSER_CONNECTION_STORE: i32 = 69;
    /// The browser extension's folder (Settings → Browser extension → Add to a browser)
    /// couldn't be written, or opened in Explorer; the detail says why.
    pub const EXTENSION_FOLDER: i32 = 70;
    pub const EXTENSION_FOLDER_OPEN: i32 = 71;
    /// The folder chosen to take the extension from doesn't read as one (the detail says why).
    pub const EXTENSION_LOCAL: i32 = 72;
    /// A protected export's password is below the one-factor floor (CRYPTO.md §3.3.1): it
    /// alone guards the file.
    pub const WEAK_EXPORT: i32 = 73;
    /// Too many failed unlocks in a row: the next try waits (controller/attempts.rs).
    pub const UNLOCK_WAIT: i32 = 74;
    /// The Secret Key kept on this computer can't be used (CRYPTO.md §2.2.1): the security
    /// chip no longer opens it (cleared, replaced, turned off); two different ones are kept;
    /// it couldn't be read just now (the detail says why). The kit's is asked for.
    pub const SECRET_KEY_CHIP_LOST: i32 = 90;
    pub const SECRET_KEY_CONFLICT: i32 = 91;
    pub const SECRET_KEY_UNREADABLE: i32 = 92;
    /// The editor's tags or expiry date (format v11) can't be kept as typed.
    pub const BAD_TAGS: i32 = 93;
    pub const BAD_EXPIRY: i32 = 94;
    /// The secure desktop couldn't be shown (detail: what Windows said).
    pub const SECURE_DESKTOP: i32 = 95;
    /// The screen left the secure desktop before Enter (another program switched desktops,
    /// or Ctrl+Alt+Del): nothing typed was kept.
    pub const SECURE_DESKTOP_LEFT: i32 = 240;
    /// Authenticator → From a QR picture…: no QR code holding a key in the picture, or the
    /// picture couldn't be read (the detail says why).
    pub const NO_QR_KEY: i32 = 140;
    pub const PICTURE: i32 = 141;
    /// Authenticator → Paste a QR picture: the clipboard holds no picture.
    pub const NO_PICTURE_PASTED: i32 = 180;
    /// "Fill in from the CEP" without eight digits typed; a CEP no address has; the
    /// service that didn't answer (the detail says why).
    pub const NOT_A_CEP: i32 = 200;
    pub const CEP_UNKNOWN: i32 = 201;
    pub const CEP_SERVICE: i32 = 202;
    /// Settings → Security → SSH agent: SSH_AUTH_SOCK couldn't be set or taken away (detail:
    /// what Windows said).
    pub const OPENSSH_SET_UP: i32 = 181;
    /// Settings → Site rules: what was typed isn't a site (or the list is full).
    pub const SITE_RULE_ADDRESS: i32 = 150;
    /// The editor's Android app isn't a package name (`vault_core::app_address`).
    pub const BAD_APP_PACKAGE: i32 = 152;
    /// Auto-type found no window behind the app to type into.
    pub const AUTOTYPE_NO_WINDOW: i32 = 151;
    /// A bank account's number that can't be one: its bank code, agência, conta, the
    /// holder's CPF or CNPJ, its IBAN or its BIC.
    pub const BANK_CODE: i32 = 250;
    pub const BANK_BRANCH: i32 = 251;
    pub const BANK_ACCOUNT: i32 = 252;
    pub const BANK_TAX_NUMBER: i32 = 253;
    pub const BANK_IBAN: i32 = 254;
    pub const BANK_BIC: i32 = 255;
    pub const IMPORT_PROTECTED: i32 = 256;
    pub const KIT_PRINT: i32 = 257;
    pub const BROWSER_CONNECTION_LIMIT: i32 = 258;
    pub const BROWSER_CHOOSE: i32 = 259;
    /// Settings → Security → AI agents: the pipe couldn't be made (detail: why).
    pub const AI_LINK: i32 = 260;
    pub const PENDING_BROWSER_SAVE: i32 = 261;
    pub const AGENT_PASSWORD: i32 = 262;
    /// An SSH key's Connect: its host, user or port can't make an `ssh` command (detail
    /// empty), Windows' OpenSSH client is missing (detail "OpenSSH"), or it didn't start.
    pub const SSH_CONNECT: i32 = 263;
}

/// Notice codes (texts live in model.slint → Messages.notice).
mod notice {
    pub const PASSWORD_COPIED: i32 = 1;
    pub const USERNAME_COPIED: i32 = 2;
    pub const CODE_COPIED: i32 = 3;
    pub const CLIPBOARD_CLEARED: i32 = 4;
    pub const SAVED: i32 = 5;
    pub const DELETED: i32 = 6;
    pub const PASSWORD_CHANGED: i32 = 7;
    pub const PARTS_ISSUED: i32 = 8;
    pub const FIELD_COPIED: i32 = 10;
    pub const GENERATED_COPIED: i32 = 11;
    pub const HELLO_ON: i32 = 12;
    pub const HELLO_OFF: i32 = 13;
    pub const HELLO_NOT_ON: i32 = 14;
    pub const PASSWORD_CHANGED_HELLO_OFF: i32 = 15;
    pub const KIT_OPENED: i32 = 16;
    pub const KIT_SAVED: i32 = 17;
    pub const NOT_SAVED: i32 = 23;
    pub const RECOVERY_CODE_COPIED: i32 = 18;
    pub const IMPORTED: i32 = 19;
    pub const BACKUP_SAVED: i32 = 20;
    pub const AUTOMATIC_BACKUP_FAILED: i32 = 316;
    pub const EXPORTED: i32 = 21;
    pub const SOURCE_WIPED: i32 = 22;
    pub const HISTORY_CLEARED: i32 = 24;
    pub const OLD_PASSWORD_COPIED: i32 = 25;
    pub const VAULT_SETTINGS_SAVED: i32 = 26;
    pub const WORDLIST_ADDED: i32 = 27;
    pub const LEAKS_CHECKED: i32 = 28;
    pub const BROWSER_OPENED: i32 = 29;
    pub const KDF_CHANGED: i32 = 30;
    pub const KDF_CHANGED_HELLO_OFF: i32 = 31;
    pub const FOLDER_DELETED: i32 = 32;
    pub const WEBSITE_COPIED: i32 = 33;
    pub const LINK_FAILED: i32 = 34;
    pub const KEYFILE_SET: i32 = 35;
    pub const KEYFILE_REMOVED: i32 = 36;
    pub const GUARD_SAVED: i32 = 37;
    pub const GUARD_LOCKED_OUT: i32 = 38;
    pub const SECRETS_LOCKED: i32 = 39;
    pub const BROWSER_FILLED: i32 = 40;
    pub const BROWSER_PAIRED: i32 = 41;
    pub const BROWSER_UNPAIRED: i32 = 42;
    pub const BROWSER_SAVED: i32 = 43;
    pub const GENERATED_CLEARED: i32 = 44;
    pub const LOCKED_FILL_ON: i32 = 45;
    pub const BROWSER_DROPPED: i32 = 46;
    pub const DEVICE_STATE_RESET: i32 = 47;
    pub const DEVICE_STATE_NOT_SAVED: i32 = 48;
    pub const LEAKS_SKIPPED_LOCKED: i32 = 49;
    pub const LEAKS_FOUND_SOME_LOCKED: i32 = 50;
    pub const BROWSER_UPDATED: i32 = 51;
    pub const SYNC_CHANGED: i32 = 52;
    pub const SYNC_CONFLICTS: i32 = 53;
    pub const SYNC_WAITING: i32 = 54;
    pub const SYNC_UNLOCK_CHANGED: i32 = 55;
    pub const SYNC_REFUSED: i32 = 56;
    pub const SYNC_REMOVED: i32 = 57;
    pub const SYNC_JOINED: i32 = 58;
    pub const SYNC_DEVICE_REMOVED: i32 = 59;
    /// Text of a note copied through the app (out of the clipboard's history, cleared later).
    pub const TEXT_COPIED: i32 = 160;
    /// The address filled in from the CEP; an authenticator's code moved into its login.
    pub const CEP_FILLED: i32 = 200;
    pub const CODE_LINKED: i32 = 201;
    pub const SYNC_MAIN_DOWN: i32 = 62;
    pub const SYNC_MAIN_BACK: i32 = 63;
    pub const SYNC_BACKUP_DOWN: i32 = 64;
    pub const SYNC_BACKUP_BACK: i32 = 65;
    pub const SYNC_BACKUP_JOINED: i32 = 66;
    pub const LEAKS_NEW: i32 = 67;
    pub const BROWSER_PASSKEY_SAVED: i32 = 68;
    pub const BROWSER_PASSKEY_USED: i32 = 69;
    pub const SYNC_ADDRESS_CHANGED: i32 = 70;
    pub const PICTURE_SAVED: i32 = 60;
    pub const PART_READ: i32 = 61;
    /// The item lock was changed on another device; this copy waits for its own lock (and the
    /// new one) to be opened here before its locked items move to it.
    pub const SYNC_LOCK_WAITING: i32 = 80;
    /// This copy took the item lock set on another device: what was open is closed again.
    pub const GUARD_MOVED: i32 = 81;
    /// The vault locked (or another one was chosen) before a changed item lock was saved.
    pub const GUARD_NOT_CHANGED: i32 = 82;
    // 83 was "filling while locked has to be set up once more" (nothing is set up for it any
    // more: it lives in memory, taken from the open vault).
    /// Logins saved from the browser while locked wait for the item lock (a login for the
    /// same site and username is locked here).
    pub const BROWSER_DROPPED_WAITING: i32 = 84;
    /// The vault key was renewed here, or one renewed on another device taken ("1": Windows
    /// Hello was turned off with it); one was renewed on another device (Settings → Sync
    /// asks for it); renewed here, but the vault locked before the new kit showed.
    pub const KEY_RENEWED: i32 = 85;
    pub const KEY_TAKEN: i32 = 86;
    pub const SYNC_KEY_RENEWED: i32 = 87;
    pub const KEY_RENEWED_UNSEEN: i32 = 88;
    /// A newer version of the app is out (GitHub's newest release; the argument is its
    /// version).
    pub const UPDATE_OUT: i32 = 89;
    /// The start at sign-in started another program file and now starts this copy (the
    /// argument is that program).
    pub const SIGN_IN_START_MOVED: i32 = 90;
    /// The recovery parts were each saved in a file of their own (the argument: how many).
    pub const PARTS_SAVED: i32 = 91;
    /// Another program changed how the browsers reach the app while the link ran: put back.
    pub const BROWSER_LINK_REPAIRED: i32 = 92;
    /// Another program changed the browser extension's files in the app's folder: put back.
    pub const EXTENSION_PUT_BACK: i32 = 97;
    /// That folder couldn't be checked or put right, twice in a row (the argument says why).
    pub const EXTENSION_NOT_CHECKED: i32 = 98;
    /// A GitHub release's extension wasn't taken (the argument: its version and why).
    pub const EXTENSION_REFUSED: i32 = 99;
    /// The Secret Key the vault opened with couldn't be kept on this computer (the argument
    /// says why): it is asked for at the next unlock.
    pub const SECRET_KEY_NOT_KEPT: i32 = 120;
    /// A newer version of the app opened this vault on this computer before (the argument:
    /// that version): someone may have put back an older one with a known fault.
    pub const OLDER_APP: i32 = 121;
    /// The browser extension asking is older than this app answers (the argument: the oldest
    /// version it answers).
    pub const EXTENSION_OUTDATED: i32 = 122;
    pub const KIT_PDF_PASSWORD_COPIED: i32 = 123;
    /// Failed unlocks happened before this one (the argument: since when; `notice-count`: how
    /// many). Its words are `Messages.failed-unlocks`.
    pub const FAILED_UNLOCKS: i32 = 124;
    /// The program's folder can't be written, so the update can't install itself (the
    /// argument: the folder); its release page opens.
    pub const UPDATE_NOT_WRITABLE: i32 = 130;
    /// The new version is in place, but couldn't be started (the argument says why).
    pub const RESTART_FAILED: i32 = 131;
    /// Format v11: an item went to the trash, came back, was archived or taken out of the
    /// archive, an earlier version was restored.
    pub const TRASHED: i32 = 125;
    pub const RESTORED: i32 = 126;
    pub const ARCHIVED: i32 = 127;
    pub const UNARCHIVED: i32 = 128;
    pub const VERSION_RESTORED: i32 = 129;
    /// A sync copy was written by a newer Vault (this app needs updating), or an older one
    /// (that device's app does); the argument names the device.
    pub const SYNC_NEWER_FORMAT: i32 = 132;
    pub const SYNC_OLDER_FORMAT: i32 = 133;
    /// Another device's copy couldn't be read (arg: its name, empty when not in the list).
    pub const SYNC_UNREADABLE: i32 = 134;
    /// The extension's window changed a site's rule (the argument: the site).
    pub const SITE_RULE_CHANGED: i32 = 140;
    /// Settings → Site rules: a site added (the argument: the site).
    pub const SITE_RULE_ADDED: i32 = 141;
    /// A site said something of a passkey (the argument: its login's title).
    pub const PASSKEY_SIGNAL: i32 = 142;
    /// Acting on it needs the item's secrets open.
    pub const PASSKEY_SIGNAL_LOCKED: i32 = 143;
    /// "Change password": a strong password waits for the site's page (the argument: the
    /// login's name); without the browser extension, how to use it.
    pub const CHANGE_READY: i32 = 144;
    pub const CHANGE_NO_EXTENSION: i32 = 145;
    /// A program signed with an SSH key of the vault, through the SSH agent (the argument:
    /// the key's title).
    pub const SSH_KEY_USED: i32 = 150;
    /// Settings → Security: the `SSH_AUTH_SOCK` line of the agent's own pipe was copied.
    pub const SSH_AGENT_PIPE_COPIED: i32 = 151;
    /// Auto-type typed into the window (the argument: its title); stopped because the window
    /// changed or something else took the keyboard; because a key was held; because Windows
    /// refused the keys.
    pub const AUTOTYPE_DONE: i32 = 152;
    pub const AUTOTYPE_CHANGED: i32 = 153;
    pub const AUTOTYPE_KEYS_HELD: i32 = 154;
    pub const AUTOTYPE_NOT_SENT: i32 = 155;
    /// Settings → Security: OpenSSH now asks the app's agent (SSH_AUTH_SOCK set), or no more.
    pub const OPENSSH_SET_UP: i32 = 181;
    pub const OPENSSH_UNDONE: i32 = 182;
    /// Screen captures allowed (Settings → Security): at once, but never while a secret shows.
    pub const CAPTURE_ALLOWED: i32 = 270;
    /// Something that isn't a secret copied (an address, a folder's path): kept as it is.
    pub const COPIED_PLAIN: i32 = 271;
    /// An installed copy's Close and install: the update service didn't take it (detail).
    pub const SERVICE_REFUSED: i32 = 300;
    /// An AI agent was connected (the argument: its name); disconnected; a fill it asked
    /// for was approved and done (the argument: the login).
    pub const AI_CONNECTED: i32 = 310;
    pub const AI_DISCONNECTED: i32 = 311;
    pub const AI_FILLED: i32 = 312;
    /// The master password session ended (the argument: its hours): the vault locked.
    pub const MASTER_SESSION_ENDED: i32 = 313;
    pub const PENDING_BROWSER_SAVE: i32 = 314;
    /// The unlock found logins saved while locked that the app didn't write (the argument:
    /// how many, "0" when only the file itself was changed): none changed a login.
    pub const DROP_FOREIGN: i32 = 315;
}

const MIN_MASTER_PASSWORD_CHARS: usize = 12;
/// Index categories at or above this value browse a folder (100 = the first folder).
const FOLDER_CATEGORY: i32 = 100;
const REVEAL_SECONDS: i32 = 15;
const NOTICE_DURATION: Duration = Duration::from_millis(3500);
const KDF_MEMORY_KIB: u32 = 256 * 1024;
const KDF_TARGET: Duration = Duration::from_millis(1000);

/// What the notification area icon's menu asks for (see `crate::tray`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    Lock,
    Quit,
}

/// How slow jobs run: on a worker thread (the app) or inline (headless tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runner {
    Thread,
    Inline,
}

struct Session {
    vault: Vault,
    secret_key: SecretKey,
    /// Fingerprint of the exact vault bytes this session authenticated or committed.
    file_hash: [u8; 32],
    /// The keyfile the vault was opened with (or found where this device remembers it, after
    /// a Windows Hello unlock); needed to check or change the master password.
    keyfile: Option<vault_core::Keyfile>,
}

/// The dialogs Settings opens (`settings-dialog`, see SettingsPage in ui/pages.slint).
mod dialog {
    pub const NONE: i32 = 0;
    pub const STOP_SYNC: i32 = 5;
    pub const REMOVE_DEVICE: i32 = 6;
    pub const ADD_DEVICE: i32 = 7;
    pub const REMOVE_BACKUP: i32 = 8;
    pub const DISCONNECT: i32 = 9;
    /// The address of the server the vault syncs through, and of the backup server.
    pub const SERVER_ADDRESS: i32 = 12;
    pub const BACKUP_ADDRESS: i32 = 13;
    /// The new Secret Key of a vault key renewed on another device, and the master password.
    pub const TAKE_KEY: i32 = 14;
}

/// Results of background work, sent back to the UI thread.
enum JobResult {
    Created {
        session: Session,
        parts: RecoveryParts,
    },
    Unlocked {
        session: Session,
        typed_secret_key: bool,
        /// Two recovery parts brought back the Secret Key: they are retired once open.
        used_parts: bool,
        /// How long opening took (Argon2id), shown on the Settings page; `None` for Windows
        /// Hello, which skips it.
        seconds: Option<f64>,
    },
    QuickUnlockEnabled {
        session: Session,
    },
    ImportParsed {
        report: vault_import::ImportReport,
    },
    /// The address of the CEP the editor asked for.
    CepLooked {
        result:
            Result<vault_platform::postal_code::Address, vault_platform::postal_code::LookupError>,
    },
    ExportVerified {
        session: Session,
    },
    /// `reason` is `None` when the person cancelled the prompt.
    QuickUnlockNotEnabled {
        session: Session,
        reason: Option<String>,
    },
    Recovered {
        session: Session,
        read_revision: u64,
        retire_parts: bool,
    },
    /// The password slot was rewritten: a new master password, or (with `kdf_seconds`) the
    /// same one at a new Argon2id cost, which took that long to open again.
    PasswordChanged {
        session: Session,
        kdf_seconds: Option<f64>,
    },
    /// Changing the Argon2id cost (or with `keyfile`, the keyfile) failed; the error belongs
    /// on that card.
    KdfFailed {
        code: i32,
        detail: String,
        session: Session,
        /// 1 unlock protection, 2 keyfile, 3 item lock.
        card: i32,
    },
    /// The keyfile was set (`path`) or removed.
    KeyfileChanged {
        session: Session,
        path: Option<PathBuf>,
    },
    /// The check was right: locked items open. `upgraded` when this first pass turned a
    /// format v5 PIN into encryption (the vault must be saved).
    ItemUnlocked {
        session: Session,
        upgraded: bool,
        then: AfterUnlock,
        /// Windows Hello answered (not a typed PIN or password).
        hello: bool,
    },
    /// A wrong PIN or password for a guarded item (counted; too many lock the vault).
    ItemRefused {
        session: Session,
    },
    /// The master password was right and the item lock was changed in memory (its key still
    /// open): save it, then set Windows Hello for it up with `hello` (what Windows Hello's new
    /// key gave), or turn it off. `before` puts the vault back when the save fails.
    GuardVerified {
        session: Session,
        hello: Option<Zeroizing<Vec<u8>>>,
        before: Box<vault_core::VaultSnapshot>,
    },
    /// Only the newer item lock set on another device opened (`Vault::guard_waiting`): not a
    /// wrong try; this copy's own lock is still to be opened.
    ItemNewerOpened {
        session: Session,
    },
    KitVerified {
        session: Session,
    },
    /// The master password a Settings dialog asked for was right: its change goes ahead
    /// (`settings_dialog` kinds 5 to 9).
    SettingsConfirmed {
        session: Session,
        kind: i32,
    },
    /// The master password was right: the browser extension whose code was typed (`approved`)
    /// may be connected.
    PairingVerified {
        session: Session,
        approved: vault_browser::pairing::PairingKey,
    },
    /// The master password was right: the AI agent whose code was shown (`code`) may be
    /// connected.
    AiConnectVerified {
        session: Session,
        code: String,
    },
    /// The master password was verified to enable the AI agents' local listener.
    AiEnableVerified {
        session: Session,
    },
    /// The vault's Windows Hello key verified presence without opening the item lock.
    AiPresenceChecked {
        request: std::time::Instant,
        choice: usize,
        verified: bool,
    },
    AiAutoVerified {
        session: Session,
        until: std::time::Instant,
        saving: bool,
    },
    /// The master password allowed the rotation list (Password health).
    AiScopeVerified {
        session: Session,
    },
    PartsIssued {
        session: Session,
        parts: RecoveryParts,
    },
    /// The vault key was renewed here (`parts`: the new kit's) or one renewed on another
    /// device taken (`parts` is `None`); `former` opens what this computer sealed before.
    /// `not_kept` says why this computer doesn't hold the new Secret Key, when the file opens
    /// only with it all the same.
    KeyRenewed {
        session: Session,
        parts: Option<RecoveryParts>,
        former: FormerKey,
        not_kept: Option<String>,
    },
    /// A try at the unlock failed (a wrong master password or keyfile, Windows Hello): counted
    /// for vault `vault_id`, even when the window moved on (controller/attempts.rs).
    UnlockFailed {
        code: i32,
        detail: String,
        vault_id: String,
    },
    /// The breach check's answer about a new password (controller/passwords.rs).
    NewPasswordLeaks {
        place: i32,
        found: Result<u64, String>,
    },
    /// `session` is handed back when the job borrowed an open vault.
    Failed {
        code: i32,
        detail: String,
        session: Option<Session>,
    },
}

/// What a background job was started for: the session (`session_epoch`) and the vault file.
/// Its result counts only while both are still the ones open in the window (see
/// `finish_job`).
#[derive(Clone)]
struct JobTicket {
    epoch: u64,
    path: PathBuf,
}

struct State {
    path: PathBuf,
    runner: Runner,
    secrets: Vec<SecretBuffer>,
    session: Option<Session>,
    /// +1 each time the vault is locked or another vault file is chosen. A background job's
    /// result counts only when this is still what it was when the job started (see
    /// `finish_job`).
    session_epoch: u64,
    /// The vault is open: in `session`, or lent to a background job that hands it back.
    /// (`session` alone is `None` while a job holds it, and the vault is not locked then.)
    vault_open: bool,
    /// The vault in memory holds a change its file doesn't: the last save failed.
    unsaved: bool,
    /// Onboarding step 2 shows the kit; the vault opens when the user confirms.
    pending: Option<Session>,
    summaries: Vec<vault_core::ItemSummary>,
    /// How many lines of the security log Settings shows (more with "Show more").
    /// The security log's page shown (0 the newest).
    security_log_page: usize,
    /// Set whenever the vault changes; the next list refresh decrypts the summaries again.
    summaries_stale: bool,
    visible: Vec<ItemId>,
    selected: Option<ItemId>,
    /// `Some(None)` = new item, `Some(Some(id))` = editing `id`.
    editing: Option<Option<ItemId>>,
    /// A new item made from a template: what it starts as (kept for what the editor doesn't
    /// show, its other websites).
    editor_start: Option<ItemData>,
    /// The browser setting of the folder in the folder dialog, as it was (a pairing it is
    /// kept to stays that one).
    dialog_folder_browser: Option<vault_core::FolderBrowser>,
    dialog_browser_choices: Vec<[u8; 8]>,
    copied: Option<Zeroizing<String>>,
    suggestion: Option<Zeroizing<String>>,
    /// The generator's mode and number of words before the new vault's first suggestion
    /// switched it to words: put back once the vault is made.
    suggestion_restore: Option<(i32, i32)>,
    generated: Option<Zeroizing<String>>,
    totp: Option<Totp>,
    /// A file being imported: chosen, maybe parsed, waiting for confirmation.
    pending_import: Option<PendingImport>,
    /// The KeePass export's keyfile (its file name and bytes), while the export dialog is open.
    export_keyfile: Option<(String, Zeroizing<Vec<u8>>)>,
    /// SHA-256 of the vault file as this window last read or wrote it; a different file on disk
    /// means someone else changed it, and saving would silently overwrite their change.
    /// Extra fields while an item is being edited (card details excluded).
    edit_fields: Vec<CustomField>,
    /// The hidden extra field typed in field::HIDDEN_FIELD now, by its place in `edit_fields`.
    hidden_active: Option<usize>,
    /// The edited item is an identity: `edit_fields` starts with its 35 own details
    /// (`editor::identity_layout`).
    id_layout: Option<ItemKind>,
    /// How a CEP is looked up (ViaCEP; a stand-in in tests).
    postal_lookup: editor::PostalLookup,
    /// The login an authenticator in the editor is linked to, and the logins its search
    /// lists.
    link_to: Option<ItemId>,
    link_rows: Vec<ItemId>,
    /// Bank accounts (bank.rs): the cards on the account's page and those its "Link a card"
    /// lists; the account a card's editor links it to and those its search lists; the
    /// account on the card's page; the bank's name the editor filled in from its code.
    bank_cards: Vec<ItemId>,
    bank_link_rows: Vec<ItemId>,
    card_account: Option<ItemId>,
    card_account_rows: Vec<ItemId>,
    card_account_page: Option<ItemId>,
    bank_auto_name: String,
    /// The editor's files and SSH private key (attachments.rs), never in a Slint string.
    editor_files: Vec<vault_core::Attachment>,
    /// The edited login's passkeys still kept (credential ids, with their rows): one removed
    /// in the editor goes when it is saved.
    editor_passkeys: Vec<(Vec<u8>, crate::ui::PasskeyRow)>,
    editor_ssh: Option<Zeroizing<String>>,
    /// An SSH key brought into the editor that waits for its passphrase.
    ssh_pending: Option<Zeroizing<String>>,
    /// The chooser's rows, in order.
    recent_paths: Vec<PathBuf>,
    /// Items with a one-time code, while the Authenticator page is open.
    auth: Vec<AuthEntry>,
    /// Items whose one-time code the person showed with its eye: shown until the eye hides
    /// it again or the vault locks (on the Authenticator page and the item page alike).
    codes_in_clear: std::collections::HashSet<ItemId>,
    /// The item whose recovery codes are on screen.
    codes_shown: Option<ItemId>,
    settings: device::Settings,
    /// Website icons for this vault (decrypted cache) and the images built from them.
    icons: IconCache,
    icon_images: HashMap<String, Image>,
    fetching_icons: Option<Arc<()>>,
    /// Windows Hello (or a fake in tests); `quick_available` caches whether it is set up.
    verifier: Option<Arc<dyn DeviceVerifier>>,
    quick_available: bool,
    /// Word lists the user added (the bundled EFF list is not in here).
    wordlists: Vec<features::UserWordlist>,
    /// The item whose password history is on screen, and which entries are revealed.
    history_shown: Option<ItemId>,
    history_revealed: Vec<usize>,
    /// Last password health report, the items behind its rows, and leak counts from the last
    /// check (kept only while unlocked).
    health: Option<HealthReport>,
    health_partial: bool,
    reuse_filter: HashMap<ItemId, [u8; 32]>,
    health_stale: bool,
    /// Counts audits started, so a result that arrives late is recognized and dropped.
    health_generation: u64,
    health_key: Option<(u64, bool, i64)>,
    password_check_generation: u64,
    detail_visit: u64,
    detail_verified: Option<ItemId>,
    detail_guard_only: bool,
    setup_request: Option<SetupRequest>,
    pending_secret_action: Option<SecretAction>,
    health_ids: Vec<ItemId>,
    /// The group of each health row's warning and the page it links to (`health_ids`' order),
    /// and the warnings ignored for the open vault (read once per unlock).
    health_groups: Vec<i32>,
    health_links: Vec<String>,
    health_ignored: Option<health_ignored::Ignored>,
    leaks: HashMap<ItemId, u64>,
    /// The breach service's answers for the prefixes of new passwords weighed lately (the
    /// editor, the extension's save card), by prefix: `None` while asked (`weigh.rs`).
    leak_ranges: HashMap<String, Option<(Instant, String)>>,
    /// What sites said of the vault's passkeys (the Signal API), for the person to decide.
    passkey_notes: Vec<vault_browser::service::PasskeyNote>,
    /// A question waiting for its answer (`confirm.rs`): what, and about which index.
    confirm_pending: Option<(i32, i32)>,
    /// An SSH key's private key may be used once for this (`key_use`): its check just passed.
    private_key_pass: Option<i32>,
    /// The question just answered yes: the action that asked runs once without asking.
    confirm_yes: Option<i32>,
    /// A password made for changing one login's password on its site (`change.rs`).
    change_pending: Option<change::PendingChange>,
    /// The newer release Check for updates found (its page on github.com).
    release_page: Option<String>,
    /// The newer version a notice already told of (once per version while the app runs).
    update_told: Option<String>,
    /// Restart (after an update) was chosen: in tests, in place of starting the new program.
    restarted: bool,
    /// Each vault's wrapped key for Windows Hello's quick unlock, read (with the vault's own
    /// key) when the vault opened in this run: Windows Hello opens a vault only after the
    /// master password did since the app started (`quick_unlock::load`).
    quick_kept: std::collections::HashMap<String, Vec<u8>>,
    /// The shortcuts from any program, registered while the app runs (Settings → Appearance).
    hotkeys: Option<vault_platform::hotkeys::Hotkeys>,
    /// The install under way was asked for (Install now, Try again), not started on its own.
    install_asked: bool,
    /// How this copy runs (distribution.rs).
    install_mode: vault_platform::install_mode::Mode,
    /// An installed copy: the update service's status last heard.
    service: Option<vault_platform::update_service::Status>,
    /// Headless tests: what was asked of the update service, in place of asking it.
    service_asked: Vec<vault_platform::update_service::Command>,
    /// Headless tests: a portable copy's `.vault` files, in place of the registry.
    vault_files_here: bool,
    /// The leak watch's check of every login (the tests put a stand-in in its place).
    leak_cache: vault_platform::leak_check::Watch,
    leak_batch: Option<vault_platform::leak_check::Batch>,
    sync: syncing::SyncStatus,
    /// Import: the place chosen, and which reviewed entries are ticked.
    import_source: Option<vault_import::Source>,
    import_include: Vec<bool>,
    /// Profiles of the chosen browser that have a password store.
    browser_profiles: Vec<vault_import::browser::BrowserProfile>,
    /// Places visited, for back and forward.
    history: navigation::History,
    /// The folder the folder dialog is about (`None` while creating one).
    dialog_folder: Option<FolderId>,
    /// How long the last unlock took on this computer.
    unlock_seconds: Option<f64>,
    /// The item lock's check was passed: every locked item is open, until locked again.
    secrets_open: bool,
    /// Listening for the browser extension (Settings → Browser extension).
    browser_link: Option<browser::BrowserLink>,
    /// The SSH agent (Settings → Security): its pipe, questions waiting, approvals that last.
    agent: ssh_agent::AgentState,
    /// Auto-type waiting for its countdown, and the desktop it types into.
    autotype: Option<autotype::Pending>,
    desktop: Rc<dyn vault_platform::autotype::Desktop>,
    /// The vault command's pipe while Settings → Security allows it, the question shown, and
    /// what was allowed for a while (program, what, until when).
    cli_listener: Option<cli_link::Listener>,
    cli_pending: Option<cli_link::Pending>,
    /// AI agents (Settings → Security): the pipe, the connection, a question, a fill.
    ai: ai_agents::AiState,
    /// The master password session: when it ends, and the fills made while locked.
    master: master_session::MasterSession,
    /// What the browser extension fills from while the vault is locked, kept in memory only
    /// (`locked_fill.rs`).
    locked_fill: Option<locked_fill::LockedFill>,
    /// What the app writes the logins the browser saves while locked with, taken from the open
    /// vault at an unlock in this run (`drop_box.rs`): none, nothing is kept.
    drop_keeping: Option<drop_box::Keeping>,
    /// How many fills made while locked the card shown at this unlock names (0: none, or
    /// answered): what "Wasn't me" says in the security log (`locked_fill.rs`).
    locked_fills_told: usize,
    /// Tests: every request the notification named.
    #[cfg(test)]
    hello_asked: Vec<browser::hello_ask::HelloAsk>,
    /// The add-ons of this copy (`install_mode::addons`): what is left out can't be turned on.
    addons: vault_platform::install_mode::Addons,
    /// The browsers Settings → Browser extension → Add to a browser lists, in its order.
    extension_browsers: Vec<vault_platform::browsers::Browser>,
    /// The last check of the extension's folder failed (the next failure is said).
    extension_check_failed: bool,
    /// The kind of browser the extension was last added to (which folder "Open the folder" shows).
    extension_flavour: vault_platform::extension_source::Flavour,
    /// The version of the extension in use, which the extension hears; a release's extension
    /// being downloaded.
    extension_version: String,
    extension_fetching: bool,
    /// The open vault's connections, and the two stages of pairing bound to a vault.
    browser_pairings: Option<Vec<browser::Connection>>,
    browser_offer: Option<(String, Instant, vault_browser::pairing::Offer)>,
    browser_pending: Option<browser::PendingConnection>,
    browser_disconnect: Option<[u8; 8]>,
    browser_replay: vault_browser::pairing::Replay,
    browser_epoch: u64,
    browser_access: HashMap<[u8; 8], browser::Access>,
    /// The connection that opened the item lock. The app may use that unlock too.
    browser_guard_owner: Option<[u8; 8]>,
    /// An extension older than this app answers was told so in the app already (once a run).
    outdated_told: bool,
    /// What Windows said of each site's certificate, by origin, for this run of the app
    /// (`vault_platform::site_check`), filled by a thread of its own.
    #[cfg(windows)]
    site_trust: browser::SiteCertificates,
    /// The history of generated passwords, once read; the entry shown.
    generated_history: Option<Vec<generated::GeneratedEntry>>,
    /// Generated passwords the extension used while the vault was locked, with that vault's
    /// id: added to its history once it is open again.
    generated_pending: Vec<(String, Zeroizing<String>, String)>,
    /// The password Generate just put in the editor (its SHA-256) and its real entropy: the
    /// strength estimate, which reads random characters as only ~3.3 bits each, shows that
    /// instead while the password is unchanged.
    editor_generated: Option<([u8; 32], f64)>,
    generated_shown: Option<usize>,
    /// Wrong tries at a guarded item since the last right one.
    guard_attempts: u32,
    /// How long one right answer to the item lock keeps locked items open here (seconds; 0
    /// one use, `each_use.rs`), for the open vault.
    item_lock_open_for: u32,
    /// A secret of a locked item is shown with one use: hiding it closes the lock.
    spend_on_conceal: bool,
    /// Whether the window is kept out of screen captures now, as last applied (capture.rs).
    capture_excluded: Option<bool>,
    /// The clocks unlock attempts are timed by (the tests put their own in its place).
    clock: fn() -> device::Clock,
    /// The breach check of a new master password (the tests put a stand-in in its place).
    leak_count: fn(&str) -> Result<u64, String>,
    /// The new password field whose easy password the person chose to keep, and the one whose
    /// password the breach check passed (or the person went on without it): each until that
    /// field changes (controller/passwords.rs).
    weak_kept: Option<usize>,
    leaks_cleared: Option<usize>,
    /// Headless tests: the start at sign-in, kept here instead of in the registry.
    sign_in_start: bool,
}

#[derive(Default)]
struct Timers {
    reveal: Timer,
    clipboard: Timer,
    notice: Timer,
    auto_lock: Timer,
    /// Shows the "locks in …" countdown shortly before the auto-lock.
    lock_warning: Timer,
    /// Ticks that countdown.
    lock_countdown: Timer,
    totp: Timer,
    auth: Timer,
    relock: Timer,
    /// Counts down the item lock's wait after wrong answers.
    item_lock_wait: Timer,
    /// Checks twice a second whether the window may show in captures (capture.rs).
    capture: Timer,
    /// Sync: a round a moment after a save, and one every few minutes.
    sync_soon: Timer,
    sync_every: Timer,
    /// Sync: a round a minute after one where a place didn't answer.
    sync_retry: Timer,
    /// The leak watch: a look every hour whether a day has passed.
    leak_watch: Timer,
    /// Auto-type's countdown.
    autotype: Timer,
    /// Updates: a look at GitHub's releases a moment after the start, then every hour.
    update_first: Timer,
    update_every: Timer,
    /// An installed copy: the update service asked again while it works.
    service_poll: Timer,
    /// The browser extension's folder, looked at every few minutes while the link runs.
    extension_check: Timer,
    /// Ticks the unlock screen's countdown after too many failed tries.
    unlock_wait: Timer,
    /// The editor's new password, weighed against known leaks once typing pauses.
    weigh: Timer,
}

pub struct Controller {
    app: slint::Weak<AppWindow>,
    state: RefCell<State>,
    timers: Timers,
    lengths: Rc<VecModel<i32>>,
    /// Where each secret field's cursor is, in characters (`Secrets.carets`).
    carets: Rc<VecModel<i32>>,
    /// The eye on secret fields (`Secrets.showing`, `shown`, `shown-cells`), by field.
    showing: Rc<VecModel<bool>>,
    shown: Rc<VecModel<SharedString>>,
    shown_cells: Rc<VecModel<ModelRc<SharedString>>>,
    items: Rc<VecModel<ItemRow>>,
    this: RefCell<Weak<Controller>>,
    /// When the auto-lock will lock the vault (while it is open).
    lock_deadline: std::cell::Cell<Option<std::time::Instant>>,
}

thread_local! {
    /// Lets worker-thread results find the controller once they are back on the UI thread.
    static CURRENT: RefCell<Weak<Controller>> = const { RefCell::new(Weak::new()) };
}

impl Drop for Controller {
    fn drop(&mut self) {
        // A kit printed during this session must not outlive it.
        files::wipe_print_dir();
    }
}

impl std::fmt::Debug for Controller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Controller")
    }
}

impl Controller {
    /// `verifier` is the device's user verification for quick unlock
    /// (`quick_unlock::system_verifier()` in the app, a fake in tests, `None` to disable).
    pub fn install(
        app: &AppWindow,
        path: PathBuf,
        runner: Runner,
        verifier: Option<Arc<dyn DeviceVerifier>>,
    ) -> anyhow::Result<Rc<Self>> {
        let mut settings = DeviceState::load().map(|s| s.settings).unwrap_or_default();
        let install_mode = vault_platform::install_mode::mode();
        // A portable copy: the browser extension's link is on where this computer's browsers
        // were pointed at this copy (turned on here), whatever another computer did.
        if install_mode == vault_platform::install_mode::Mode::Portable && runner == Runner::Thread
        {
            settings.browser_extension = std::env::current_exe()
                .is_ok_and(|exe| vault_platform::browser_link::registration_intact(&exe));
        }
        // The add-ons chosen at install (every one in headless tests): one left out stays off.
        let addons = if runner == Runner::Inline {
            vault_platform::install_mode::Addons {
                browser_extension: true,
                command: true,
                mcp: true,
            }
        } else {
            vault_platform::install_mode::addons()
        };
        settings.browser_extension &= addons.browser_extension;
        settings.ai_agents &= addons.mcp;
        app.set_browser_addon(addons.browser_extension);
        app.set_ai_addon(addons.mcp);
        app.set_command_addon(addons.command);
        // Left over from a crash or a viewer that kept the file open last time.
        files::wipe_print_dir();
        // Asking Windows whether Hello is set up can take a moment: never on the UI thread.
        let quick_available =
            runner == Runner::Inline && verifier.as_ref().is_some_and(|v| v.is_available());
        app.set_quick_unlock_available(quick_available);
        if runner == Runner::Thread
            && let Some(verifier) = verifier.clone()
        {
            std::thread::spawn(move || {
                let available = verifier.is_available();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
                        controller.set_quick_available(available);
                    }
                });
            });
        }
        let controller = Rc::new(Self {
            app: app.as_weak(),
            state: RefCell::new(State {
                path,
                runner,
                secrets: (0..field::COUNT).map(|_| SecretBuffer::new()).collect(),
                session: None,
                pending: None,
                session_epoch: 0,
                vault_open: false,
                unsaved: false,
                summaries: Vec::new(),
                security_log_page: 0,
                summaries_stale: true,
                visible: Vec::new(),
                selected: None,
                editing: None,
                editor_start: None,
                dialog_folder_browser: None,
                dialog_browser_choices: Vec::new(),
                copied: None,
                suggestion: None,
                suggestion_restore: None,
                generated: None,
                totp: None,
                codes_shown: None,
                auth: Vec::new(),
                codes_in_clear: std::collections::HashSet::new(),
                recent_paths: Vec::new(),
                edit_fields: Vec::new(),
                hidden_active: None,
                id_layout: None,
                postal_lookup: vault_platform::postal_code::lookup,
                link_to: None,
                link_rows: Vec::new(),
                bank_cards: Vec::new(),
                bank_link_rows: Vec::new(),
                card_account: None,
                card_account_rows: Vec::new(),
                card_account_page: None,
                bank_auto_name: String::new(),
                editor_files: Vec::new(),
                editor_passkeys: Vec::new(),
                editor_ssh: None,
                ssh_pending: None,
                pending_import: None,
                export_keyfile: None,
                settings,
                icons: IconCache::default(),
                icon_images: HashMap::new(),
                fetching_icons: None,
                verifier,
                quick_available,
                wordlists: Vec::new(),
                history_shown: None,
                history_revealed: Vec::new(),
                health: None,
                health_partial: false,
                reuse_filter: HashMap::new(),
                health_stale: false,
                health_generation: 0,
                health_key: None,
                password_check_generation: 0,
                detail_visit: 0,
                detail_verified: None,
                detail_guard_only: false,
                setup_request: None,
                pending_secret_action: None,
                health_ids: Vec::new(),
                health_groups: Vec::new(),
                health_links: Vec::new(),
                health_ignored: None,
                leaks: HashMap::new(),
                leak_ranges: HashMap::new(),
                passkey_notes: Vec::new(),
                confirm_pending: None,
                private_key_pass: None,
                confirm_yes: None,
                change_pending: None,
                release_page: None,
                update_told: None,
                restarted: false,
                quick_kept: std::collections::HashMap::new(),
                hotkeys: None,
                install_asked: false,
                install_mode,
                service: None,
                service_asked: Vec::new(),
                vault_files_here: false,
                leak_cache: Default::default(),
                leak_batch: None,
                sync: syncing::SyncStatus::default(),
                import_source: None,
                import_include: Vec::new(),
                browser_profiles: Vec::new(),
                history: navigation::History::default(),
                dialog_folder: None,
                unlock_seconds: None,
                secrets_open: false,
                browser_link: None,
                agent: ssh_agent::AgentState::default(),
                autotype: None,
                desktop: autotype::system(),
                cli_listener: None,
                cli_pending: None,
                ai: ai_agents::AiState::default(),
                master: master_session::MasterSession::default(),
                locked_fill: None,
                drop_keeping: None,
                locked_fills_told: 0,
                #[cfg(test)]
                hello_asked: Vec::new(),
                addons,
                extension_browsers: Vec::new(),
                extension_check_failed: false,
                extension_flavour: vault_platform::extension_source::Flavour::Chromium,
                extension_version: extension::VERSION.to_owned(),
                extension_fetching: false,
                browser_pairings: None,
                browser_offer: None,
                browser_pending: None,
                browser_disconnect: None,
                browser_replay: Default::default(),
                browser_epoch: 0,
                browser_access: HashMap::new(),
                browser_guard_owner: None,
                outdated_told: false,
                #[cfg(windows)]
                site_trust: std::sync::Arc::default(),
                generated_history: None,
                generated_pending: Vec::new(),
                editor_generated: None,
                generated_shown: None,
                guard_attempts: 0,
                item_lock_open_for: device::ITEM_LOCK_OPEN_BEFORE,
                spend_on_conceal: false,
                capture_excluded: None,
                clock: device::Clock::read,
                leak_count: vault_platform::leak_check::count,
                weak_kept: None,
                leaks_cleared: None,
                sign_in_start: false,
            }),
            timers: Timers::default(),
            lengths: Rc::new(VecModel::from(vec![0; field::COUNT])),
            carets: Rc::new(VecModel::from(vec![0; field::COUNT])),
            showing: Rc::new(VecModel::from(vec![false; field::COUNT])),
            shown: Rc::new(VecModel::from(vec![SharedString::new(); field::COUNT])),
            shown_cells: Rc::new(VecModel::from(vec![ModelRc::default(); field::COUNT])),
            items: Rc::new(VecModel::default()),
            this: RefCell::new(Weak::new()),
            lock_deadline: std::cell::Cell::new(None),
        });
        *controller.this.borrow_mut() = Rc::downgrade(&controller);
        CURRENT.with(|current| *current.borrow_mut() = Rc::downgrade(&controller));
        if controller.state.borrow().settings.browser_extension {
            controller.apply_browser_link(true);
        } else if !addons.browser_extension
            && runner == Runner::Thread
            && std::env::current_exe()
                .is_ok_and(|exe| vault_platform::browser_link::registration_intact(&exe))
        {
            // The browser extension add-on was left out of this install: the browsers are no
            // longer told where this app is.
            vault_platform::browser_link::unregister_host();
        }
        if controller.state.borrow().settings.ssh_agent {
            controller.apply_ssh_agent(true);
        }
        controller.apply_hotkeys();
        controller.apply_cli_link();
        controller.apply_ai_link();

        let secrets = app.global::<Secrets>();
        secrets.set_lengths(ModelRc::from(controller.lengths.clone()));
        secrets.set_carets(ModelRc::from(controller.carets.clone()));
        secrets.set_showing(ModelRc::from(controller.showing.clone()));
        secrets.set_shown(ModelRc::from(controller.shown.clone()));
        secrets.set_shown_cells(ModelRc::from(controller.shown_cells.clone()));
        app.set_items(ModelRc::from(controller.items.clone()));
        app.global::<Theme>()
            .set_dark(controller.state.borrow().settings.dark_theme);
        if !controller.state.borrow().settings.backdrop {
            app.global::<Theme>().set_backdrop(0);
        }
        app.set_app_version(env!("CARGO_PKG_VERSION").into());
        // Shown with its switch on the first screen, before any vault is open.
        app.set_update_checks(controller.state.borrow().settings.update_checks);
        app.set_update_install(controller.state.borrow().settings.update_install);
        app.set_sidebar_hidden(controller.state.borrow().settings.sidebar_hidden);
        app.set_secure_desktop(controller.state.borrow().settings.secure_desktop);
        app.set_allow_capture(controller.state.borrow().settings.allow_capture);
        let language = controller.state.borrow().settings.language.clone();
        crate::i18n::apply(&language);
        app.set_language(crate::i18n::choice_of(&language));
        controller.wire(app);
        controller.capture_setting_changed();
        controller.install_shortcuts(app);
        controller.show_extension_browsers();
        controller.show_extension_source();
        controller.load_generator_prefs();
        controller.show_start_screen();
        controller.start_distribution();
        controller.start_update_checks();
        Ok(controller)
    }

    fn app(&self) -> AppWindow {
        self.app
            .upgrade()
            .expect("the window outlives the controller")
    }

    fn weak(&self) -> Weak<Controller> {
        self.this.borrow().clone()
    }

    // -----------------------------------------------------------------------------------------
    // Wiring
    // -----------------------------------------------------------------------------------------

    fn wire(self: &Rc<Self>, app: &AppWindow) {
        macro_rules! on {
            ($setter:ident, |$c:ident $(, $arg:ident)*| $body:expr) => {{
                let weak = Rc::downgrade(self);
                app.$setter(move |$($arg),*| {
                    if let Some($c) = weak.upgrade() {
                        $c.touch_activity();
                        $body;
                        // Back/forward remember wherever the action led.
                        $c.note_place();
                        // Kept out of captures before a secret it shows is drawn.
                        $c.refresh_capture();
                    }
                });
            }};
        }

        let secrets = app.global::<Secrets>();
        {
            let weak = Rc::downgrade(self);
            secrets.on_toggle_shown(move |field| {
                if let Some(c) = weak.upgrade()
                    && let Ok(index) = usize::try_from(field)
                    && index < field::COUNT
                    && (index != field::PASSWORD_TO_CHECK
                        || c.app().get_password_check_active()
                            && c.lengths.row_data(index).unwrap_or(0) > 0)
                {
                    let on = !c.showing.row_data(index).unwrap_or(false);
                    if index == field::SETUP_KEY && c.app().get_ed_setup_protected() {
                        if c.app().get_ed_setup_open() {
                            c.hide_editor_setup();
                        }
                        return;
                    }
                    c.showing.set_row_data(index, on);
                    c.refresh_shown(index);
                    c.refresh_capture();
                }
            });
        }
        {
            let weak = Rc::downgrade(self);
            secrets.on_insert(move |field, text| {
                if let Some(c) = weak.upgrade() {
                    c.insert_secret_text(field, &text, false);
                }
            });
        }
        {
            let weak = Rc::downgrade(self);
            secrets.on_backspace(move |field| {
                if let Some(c) = weak.upgrade() {
                    c.edit_secret_at(field, |buffer, caret| {
                        if *caret > 0 {
                            buffer.remove(*caret - 1, 1);
                            *caret -= 1;
                        }
                    });
                }
            });
        }
        {
            let weak = Rc::downgrade(self);
            secrets.on_delete(move |field| {
                if let Some(c) = weak.upgrade() {
                    c.edit_secret_at(field, |buffer, caret| buffer.remove(*caret, 1));
                }
            });
        }
        {
            let weak = Rc::downgrade(self);
            secrets.on_move_caret(move |field, to| {
                if let Some(c) = weak.upgrade() {
                    if field == field::PASSWORD_TO_CHECK as i32 {
                        let length = c.lengths.row_data(field::PASSWORD_TO_CHECK).unwrap_or(0);
                        c.carets
                            .set_row_data(field::PASSWORD_TO_CHECK, to.clamp(0, length));
                        return;
                    }
                    c.edit_secret_at(field, |buffer, caret| {
                        *caret = usize::try_from(to).unwrap_or(0).min(buffer.char_count());
                    });
                }
            });
        }
        {
            let weak = Rc::downgrade(self);
            secrets.on_clear(move |field| {
                if let Some(c) = weak.upgrade() {
                    c.edit_secret(field, SecretBuffer::clear);
                }
            });
        }
        {
            let weak = Rc::downgrade(self);
            secrets.on_remove_range(move |field, from, to| {
                if let Some(c) = weak.upgrade() {
                    let start = usize::try_from(from.min(to)).unwrap_or(0);
                    let end = usize::try_from(from.max(to)).unwrap_or(0);
                    c.edit_secret_at(field, |buffer, caret| {
                        buffer.remove(start, end.saturating_sub(start));
                        *caret = start.min(buffer.char_count());
                    });
                }
            });
        }
        // Each character of a text shown in clear, with what it is (its colour).
        secrets.on_split(|text| {
            let chars: Vec<ShownChar> = view::shown_chars(&text)
                .map(|(ch, kind)| ShownChar {
                    text: SharedString::from(ch.encode_utf8(&mut [0; 4]) as &str),
                    kind,
                })
                .collect();
            ModelRc::new(VecModel::from(chars))
        });
        // A note's text copied (all of it or a selection): through the app's clipboard path.
        {
            let clip = app.global::<Clip>();
            let weak = Rc::downgrade(self);
            clip.on_copy(move |text, from, to| {
                if let Some(c) = weak.upgrade()
                    && let Some(part) = view::byte_slice(&text, from, to)
                    && !part.is_empty()
                {
                    c.touch_activity();
                    c.copy(Zeroizing::new(part.to_owned()), true, notice::TEXT_COPIED);
                }
            });
            clip.on_without(|text, from, to| {
                SharedString::from(view::without_slice(&text, from, to).as_str())
            });
        }
        {
            let weak = Rc::downgrade(self);
            secrets.on_paste(move |field, replace| {
                if let Some(c) = weak.upgrade()
                    && let Some(text) = clipboard::paste_text()
                {
                    c.insert_secret_text(field, &text, replace);
                }
            });
        }

        on!(on_create_vault, |c| c.create_vault());
        {
            let review = app.global::<crate::ui::NewPassword>();
            let weak = Rc::downgrade(self);
            review.on_use_passphrase(move |field| {
                if let Some(c) = weak.upgrade() {
                    c.touch_activity();
                    c.use_passphrase(field);
                }
            });
            let weak = Rc::downgrade(self);
            review.on_keep(move || {
                if let Some(c) = weak.upgrade() {
                    c.touch_activity();
                    c.keep_reviewed_password();
                    c.note_place();
                }
            });
        }
        on!(on_suggest_passphrase, |c| c.suggest_passphrase());
        on!(on_use_suggestion, |c| c.use_suggestion());
        on!(on_finish_onboarding, |c| c.finish_onboarding());
        on!(on_gen_reveal_history, |c, index| c.reveal_generated(index));
        on!(on_gen_copy_history, |c, index| c
            .copy_generated_entry(index));
        on!(on_gen_clear_history, |c| c.clear_generated_history());
        on!(on_finish_onboarding_import, |c| {
            c.finish_onboarding();
            c.open_transfer();
        });
        on!(on_unlock, |c| c.unlock());
        on!(on_quick_unlock, |c| c.quick_unlock());
        on!(on_quick_unlock_toggled, |c, on| c.set_quick_unlock(on));
        on!(on_show_recovery, |c| c.show_recovery());
        on!(on_check_parts, |c| c.check_parts());
        on!(on_ssh_generate, |c| c.ssh_generate());
        on!(on_ssh_load, |c| c.ssh_load());
        on!(on_ssh_paste, |c| c.ssh_paste());
        on!(on_ssh_open, |c| c.ssh_open());
        on!(on_file_add, |c| c.file_add());
        on!(on_file_remove, |c, index| c.file_remove(index));
        on!(on_passkey_remove, |c, index| c.passkey_remove(index));
        on!(on_file_save, |c, index| c.file_save(index));
        on!(on_new_parts_now, |c| c.new_parts_now());
        on!(on_choose_part_picture, |c| c.choose_part_picture());
        on!(on_back_to_unlock, |c| c.show_screen(Screen::Unlock));
        on!(on_recover, |c| c.recover());

        on!(on_search, |c, _text| c.refresh_list());
        on!(on_find_reused_password, |c| c.find_reused_password());
        on!(on_select_category, |c, category| c
            .select_category(category));
        on!(on_select, |c, index| c.select(index));
        on!(on_new_item, |c| c.open_editor(None));
        // The `on!` macro counts the click as activity, which restarts the auto-lock.
        on!(on_stay_unlocked, |c| c.stop_lock_warning());
        on!(on_locked_fills_mine, |c| c.locked_fills_mine());
        on!(on_locked_fills_not_mine, |c| c.locked_fills_not_mine());
        on!(on_open_generator, |c| c.open_generator());
        on!(on_open_settings, |c| c.open_settings());
        on!(on_open_kit, |c| c.open_kit());
        on!(on_print_kit, |c| {
            if c.app().get_screen() == Screen::Onboarding {
                c.print_kit();
            } else {
                c.page_action(PageAction::PrintKit);
            }
        });
        on!(on_save_kit, |c| {
            if c.app().get_screen() == Screen::Onboarding {
                c.save_kit();
            } else {
                c.page_action(PageAction::SaveKit);
            }
        });
        on!(on_save_parts_apart, |c| {
            if c.app().get_screen() == Screen::Onboarding {
                c.save_parts_apart();
            } else {
                c.page_action(PageAction::SaveParts);
            }
        });
        on!(on_open_transfer, |c| c.open_transfer());
        on!(on_import_choose, |c| c.import_choose());
        on!(on_import_open, |c| c.parse_import());
        on!(on_import_confirm, |c| c.import_confirm());
        on!(on_import_cancel, |c| c.import_cancel());
        on!(on_import_wipe, |c| c.import_wipe());
        on!(on_export_backup, |c| c.export_backup());
        on!(on_export_ask, |c| c.page_action(PageAction::Export(
            c.app().get_export_format()
        )));
        on!(on_export_cancel, |c| c.cancel_export());
        on!(on_export_plain, |c| c.verify_then(KitAction::Export));
        on!(on_export_choose_keyfile, |c| c.choose_export_keyfile());
        on!(on_export_clear_keyfile, |c| c.use_export_keyfile(None));
        on!(on_code_from_picture, |c| c.code_from_picture());
        on!(on_code_from_clipboard, |c| c.code_from_clipboard());
        on!(on_lock, |c| c.lock());

        on!(on_edit_item, |c| {
            let selected = c.state.borrow().selected;
            if let Some(id) = selected {
                if let Some((_, item)) = c.selected_item_raw()
                    && c.detail_locked(id, &item)
                    && let Some(stamp) = c.stamp(id)
                {
                    let visit = c.state.borrow().detail_visit;
                    c.request_action(SecretAction::Detail(id, visit, stamp, DetailAction::Edit));
                } else {
                    c.open_editor(Some(id));
                }
            }
        });
        on!(on_toggle_favorite, |c| c.toggle_favorite());
        on!(on_new_folder, |c| c.new_folder());
        on!(on_edit_folder, |c, index| c.edit_folder(index));
        on!(on_ask_delete_folder, |c, index| c.ask_delete_folder(index));
        on!(on_move_folder, |c, from, to| c.move_folder(from, to));
        on!(on_folder_dialog_save, |c| c.save_folder_dialog());
        on!(on_folder_dialog_fetch, |c| c.fetch_folder_preview());
        on!(on_folder_dialog_delete, |c| c.delete_folder_dialog());
        on!(on_folder_dialog_cancel, |c| c.close_folder_dialog());
        on!(on_go_back, |c| c.go(false));
        on!(on_go_forward, |c| c.go(true));
        on!(on_reveal_field, |c, index| c.reveal_field(index));
        on!(on_open_url, |c, index| c.open_url(index));
        on!(on_copy_url, |c, index| c.copy_url(index));
        on!(on_copy_app, |c, index| c.copy_app(index));
        on!(on_ed_remove_app, |c, index| c.editor_remove_app(index));
        on!(on_ed_add_app, |c| c.editor_add_app());
        on!(on_change_kdf, |c| c.change_kdf());
        on!(on_choose_keyfile, |c| c.choose_keyfile());
        on!(on_keyfile_action, |c, what| c.keyfile_action(what));
        on!(on_unlock_item, |c| c.unlock_detail(false));
        on!(on_ed_setup_show, |c| c.ask_editor_setup());
        on!(
            on_ed_id_conceal,
            |c, index, hidden| if let Ok(i) = usize::try_from(index) {
                let model = c.app().get_ed_id_concealed();
                if i < model.row_count() {
                    model.set_row_data(i, hidden);
                }
            }
        );
        on!(on_reveal_version_value, |c, version, value| c
            .reveal_version_value(version, value));
        on!(on_item_lock_open_for, |c, choice| c.set_each_use(choice));
        on!(on_unlock_item_hello, |c| c.unlock_detail(true));
        on!(on_pairing_decided, |c, allow| c.pairing_decided(allow));
        on!(on_disconnect_browser, |c, id| c.ask_disconnect_browser(&id));
        on!(on_agent_decided, |c, approve, for_a_while| c
            .agent_decided(approve, for_a_while));
        on!(on_copy_agent_pipe, |c| c.copy_agent_pipe());
        on!(on_set_up_openssh, |c| c.set_up_openssh());
        on!(on_undo_openssh, |c| c.undo_openssh());
        on!(on_auto_type, |c| c.auto_type());
        on!(on_autotype_cancel, |c| c.autotype_cancel());
        on!(on_sync_choose, |c| c.sync_choose());
        on!(on_sync_now, |c| c.sync_round());
        on!(on_security_log_turn, |c, by| c.security_log_turn(by));
        on!(on_secure_unlock, |c| c.secure_unlock());
        on!(on_security_log_clear, |c| c.clear_security_log());
        on!(on_sync_stop, |c| c.sync_stop());
        on!(on_sync_join_server, |c| c.sync_join_server());
        on!(on_sync_use_webdav, |c| c.sync_use_webdav());
        on!(on_sync_add_device, |c| c.sync_add_device());
        on!(on_sync_join_backup, |c| c.sync_join_backup());
        on!(on_sync_backup_link_edited, |c, text| {
            if text.trim_start().starts_with("vaultsync:") {
                c.fill_sync_backup_link(&text);
            }
        });
        on!(on_sync_choose_backup_qr, |c| c.sync_choose_backup_qr());
        on!(on_sync_close_backup_form, |c| c.sync_close_backup_form());
        on!(on_sync_remove_backup, |c| c.sync_remove_backup());
        on!(on_sync_change_address, |c, backup| c
            .sync_change_address(backup));
        on!(on_window_drag, |c| c.window_drag());
        on!(on_window_resize, |c, direction| c.window_resize(direction));
        on!(on_window_minimize, |c| c.window_minimize());
        on!(on_window_toggle_maximized, |c| c.window_toggle_maximized());
        on!(on_window_close, |c| c.window_close());
        on!(on_sync_hide_invite, |c| c.sync_hide_invite());
        on!(on_sync_remove, |c, index| c.sync_remove_device(index));
        on!(on_lock_secrets, |c| {
            c.lock_secrets();
            c.notify(notice::SECRETS_LOCKED, "");
        });
        on!(on_save_guard, |c| c.save_guard());
        on!(on_show_codes, |c| c.show_codes());
        on!(on_hide_codes, |c| c.hide_codes());
        on!(on_copy_code, |c, index| c
            .copy_from_selected(CopyWhat::RecoveryCode(index)));
        on!(on_toggle_code_used, |c, index| c.toggle_code_used(index));
        on!(on_delete_item, |c| c.remove_selected(DetailAction::Trash));
        on!(on_restore_item, |c| c.change_selected(
            |vault, id| vault.restore_item(id),
            notice::RESTORED
        ));
        on!(on_delete_for_good, |c| c
            .remove_selected(DetailAction::DeleteForGood));
        on!(on_toggle_archive, |c| c.toggle_archive());
        on!(on_new_from_template, |c| c.new_from_template());
        on!(on_restore_version, |c, index| c.restore_version(index));
        on!(on_secret_prompt_answer, |c, yes| c
            .secret_prompt_answer(yes));
        on!(on_request_kit, |c| {
            if c.item_lock_in_use() {
                c.page_action(PageAction::OpenKit);
            } else {
                c.app().set_kit_asking(true);
            }
        });
        on!(on_show_kit_keys, |c| {
            if c.app().get_kit_keys_shown() {
                c.app().set_kit_keys_shown(false);
            } else {
                c.page_action(PageAction::ShowKitKeys);
            }
        });
        on!(on_toggle_kit_pdf_password, |c| {
            if c.app().get_kit_pdf_password_shown() {
                c.app().set_kit_pdf_password_shown(false);
            } else {
                c.page_action(PageAction::ShowKitPassword);
            }
        });
        on!(on_toggle_generated_history, |c| {
            let app = c.app();
            let show = !app.get_gen_history_shown();
            app.set_gen_history_shown(show);
            if !show {
                c.state.borrow_mut().generated_shown = None;
            }
            c.fill_generated_history();
        });
        on!(on_copy_bank_header, |c, n| c.copy_bank_header(n));
        on!(on_reveal, |c| c.reveal());
        on!(on_conceal, |c| c.conceal());
        on!(on_copy_username, |c| c
            .copy_from_selected(CopyWhat::Username));
        on!(on_copy_password, |c| c
            .copy_from_selected(CopyWhat::Password));
        on!(on_copy_notes, |c| c.copy_from_selected(CopyWhat::Notes));
        on!(on_copy_totp, |c| c.copy_from_selected(CopyWhat::Totp));
        on!(on_copy_field, |c, index| c
            .copy_from_selected(CopyWhat::Field(index)));

        on!(on_save_item, |c| c.save_item());
        on!(on_card_number_edited, |c, text| c.card_number_edited(&text));
        on!(on_show_history, |c| c.show_history());
        on!(on_hide_history, |c| c.hide_history());
        on!(on_reveal_history, |c, index| c.reveal_history(index));
        on!(on_copy_history, |c, index| c.copy_history(index));
        on!(on_clear_history, |c| c.clear_history());
        on!(on_open_health, |c| c.open_health());
        on!(on_health_filter_changed, |c, _filter| c.show_health());
        on!(on_check_leaks, |c| c.page_action(PageAction::CheckLeaks));
        on!(on_password_check_leaks, |c| c.check_one_password());
        on!(on_password_check_clear, |c| c
            .clear_secret(field::PASSWORD_TO_CHECK));
        on!(on_check_updates, |c| c.check_updates());
        on!(on_add_extension, |c, index| c.add_extension(index));
        on!(on_site_rule_toggled, |c, site, which, on| c
            .site_rule_toggled(&site, which, on));
        on!(on_site_rule_removed, |c, site| c.site_rule_removed(&site));
        on!(on_site_rule_added, |c, site| c.site_rule_added(&site));
        on!(on_open_extension_folder, |c| c.open_extension_folder());
        on!(on_copy_extension_step, |c, folder| c
            .copy_extension_step(folder));
        on!(on_choose_extension_folder, |c| c.choose_extension_folder());
        on!(on_use_extension_release, |c| c.use_extension_release());
        on!(on_open_release, |c| c.open_release());
        on!(on_install_update, |c| c.install_update(true));
        on!(on_restart_now, |c| c.restart_now());
        on!(on_toggle_sidebar, |c| c.toggle_sidebar());
        on!(on_search_now, |c| c.search_now());
        on!(on_vault_icon_chosen, |c, icon, color, background| c
            .vault_icon_chosen(&icon, color, background));
        on!(on_choose_vault_icon, |c| c.choose_vault_icon());
        on!(on_open_alert, |c, kind| c.open_alert(kind));
        on!(on_select_pending_save, |c, id| c
            .select_pending_save(id.as_str()));
        on!(on_close_pending_saves, |c| c.close_pending_saves());
        on!(on_unlock_pending_save, |c, hello| c
            .unlock_pending_save(hello));
        on!(on_apply_pending_save, |c, allow| c
            .apply_pending_save(allow));
        on!(on_toggle_pending_save_password, |c, id| c
            .toggle_pending_save_password(id.as_str()));
        on!(on_alerts_read, |c| c.mark_alerts_read());
        on!(on_open_whats_new, |c| c.open_whats_new());
        on!(on_whats_new_read, |c| c.whats_new_read());
        on!(on_open_whats_new_release, |c| c.open_whats_new_release());
        on!(on_get_installer, |c| c.get_installer());
        on!(on_vault_files_changed, |c, on| c.vault_files_changed(on));
        on!(on_alerts_changed, |c| c.refresh_alerts());
        on!(on_health_open, |c, index| c.health_open(index));
        on!(on_health_change, |c, index| c.health_change(index));
        on!(on_start_password_change, |c| c.start_password_change());
        on!(on_passkey_signal, |c, index, yes| c
            .passkey_signal(index, yes));
        on!(on_health_ignore, |c, index| c.health_ignore(index, true));
        on!(on_health_unignore, |c, index| c.health_ignore(index, false));
        on!(on_health_open_link, |c, index| c.health_open_link(index));
        on!(on_review_change, |c, index| c.review_change(index));
        on!(on_review_ignore, |c, index| c.review_ignore(index));
        on!(on_add_wordlist, |c| c.add_wordlist());
        on!(on_remove_wordlist, |c| c.remove_wordlist());
        on!(on_vault_settings_changed, |c| c.vault_settings_changed());
        on!(on_pick_source, |c, index| c.pick_source(index));
        on!(on_open_browser, |c| c.open_browser());
        on!(on_import_direct, |c| c.import_direct());
        on!(on_import_toggle, |c, index, on| c.import_toggle(index, on));
        on!(on_import_select_all, |c, on| c.import_select_all(on));
        on!(on_open_authenticator, |c| c.open_authenticator());
        on!(on_pick_vault, |c, index| c.pick_vault(index));
        on!(on_field_edited, |c, index, is_name, text| {
            c.edit_field(index, |f| {
                if is_name {
                    f.name = text.to_string();
                } else {
                    f.value = text.to_string();
                }
            });
            if !is_name {
                c.bank_code_typed(index);
            }
        });
        on!(on_bank_card_open, |c, index| c.bank_card_open(index));
        on!(on_bank_link_search, |c, text| c.bank_link_search(&text));
        on!(on_bank_card_link, |c, index| c.bank_card_link(index));
        on!(on_bank_card_unlink, |c, index| c.bank_card_unlink(index));
        on!(on_open_card_account, |c| c.open_card_account());
        on!(on_card_account_unlink, |c| c.card_account_unlink());
        on!(on_ed_card_account_search, |c, text| c
            .card_account_search(&text));
        on!(on_ed_card_account_pick, |c, index| c
            .card_account_pick(index));
        on!(on_ed_card_account_clear, |c| c.card_account_clear());
        on!(on_field_hidden, |c, index, on| c.field_hidden(index, on));
        on!(on_field_hidden_edit, |c, index, show| c
            .field_hidden_edit(index, show));
        on!(on_field_remove, |c, index| c.field_remove(index));
        on!(on_confirm_answered, |c, yes| c.confirm_answered(yes));
        on!(on_field_add, |c| {
            c.state
                .borrow_mut()
                .edit_fields
                .push(CustomField::default());
            c.show_edit_fields();
        });
        on!(on_forget_vault, |c, index| c.forget_vault(index));
        on!(on_open_vault_file, |c| c.open_vault_file());
        on!(on_new_vault_file, |c| c.new_vault_file());
        on!(on_switch_vault, |c| {
            c.lock();
            c.refresh_recents();
            c.app().set_choosing_vault(true);
        });
        on!(on_auth_search_changed, |c, _text| c.tick_auth());
        on!(on_auth_copy, |c, index| c.auth_copy(index));
        on!(on_auth_toggle_shown, |c, index| c.auth_toggle_shown(index));
        on!(on_auth_move, |c, from, to| c.auth_move(from, to));
        on!(on_detail_toggle_code, |c| c.detail_toggle_code());
        on!(on_auth_open, |c, index| c.auth_open(index));
        on!(on_cancel_edit, |c| c.close_editor());
        on!(on_toggle_show_password, |c| c.toggle_show_password());
        on!(on_generate_for_item, |c| c.generate_for_item());
        on!(on_cli_decide, |c, choice| c.cli_decide(choice));
        on!(on_ai_connect_decided, |c, allow| c
            .ai_connect_decided(allow));
        on!(on_ai_decide, |c, allow| c.ai_decide(allow));
        on!(on_ai_disconnect, |c| c.ai_disconnect());
        on!(on_ai_setting_toggled, |c, enabled| c
            .ai_setting_toggled(enabled));
        on!(on_ai_enable_decided, |c, allow| c.ai_enable_decided(allow));
        on!(on_ai_auto_open, |c, saving| c.ai_auto_open(saving));
        on!(on_ai_auto_decided, |c, allow| c.ai_auto_decided(allow));
        on!(on_health_pick_start, |c| c.health_pick_start());
        on!(on_health_pick, |c, index, on| c.health_pick(index, on));
        on!(on_health_pick_cancel, |c| c.health_pick_cancel());
        on!(on_health_pick_done, |c| c.health_pick_done());
        on!(on_ai_scope_decided, |c, allow| c.ai_scope_decided(allow));
        on!(on_ai_scope_stop, |c| c.ai_scope_stop());
        on!(on_decide_agent_password, |c, allow| c
            .decide_agent_password(allow));
        on!(on_regenerate_agent_password, |c| c
            .regenerate_agent_password());
        on!(on_settle_pending, |c, use_new| c.settle_pending(use_new));

        on!(on_regenerate, |c| c.regenerate());
        on!(on_copy_generated, |c| c.copy_generated());
        on!(on_use_generated, |c| c.use_generated());

        on!(on_settings_changed, |c| c.save_settings());
        on!(on_first_update_checks, |c, on| c.first_update_checks(on));
        on!(on_start_at_sign_in_changed, |c, on| c
            .set_start_at_sign_in(on));
        on!(on_ed_url_changed, |c| c.editor_site_icon());
        on!(on_ed_kind_changed, |c| c.editor_kind_changed());
        on!(on_ed_qr_read, |c| c.editor_qr_read());
        on!(on_ed_qr_paste, |c| c.code_from_clipboard());
        on!(on_ed_qr_picture, |c| c.code_from_picture());
        on!(on_ed_cep_fill, |c| c.cep_fill());
        on!(on_ed_ssh_toggle_private, |c| c.ssh_toggle_private());
        on!(on_ed_ssh_copy, |c, which| c.ssh_copy(which));
        on!(on_ed_link_search_edited, |c, text| c.link_search(&text));
        on!(on_ed_link_pick, |c, index| c.link_pick(index));
        on!(on_ed_link_clear, |c| c.link_clear());
        on!(on_copy_ssh_command, |c| c.copy_ssh_command());
        on!(on_connect_ssh, |c| c.connect_ssh());
        on!(on_copy_address, |c| c.copy_identity_address());
        on!(on_open_settings_dialog, |c, kind| c
            .open_settings_dialog(kind));
        on!(on_close_settings_dialog, |c| c.close_settings_dialog());
        on!(on_confirm_settings, |c, kind| c.confirm_settings(kind));
        on!(on_appearance_changed, |c, dark| c.set_appearance(dark));
        on!(on_language_changed, |c, choice| c.set_language(choice));
        on!(on_change_password, |c| c.change_password());
        on!(on_show_kit, |c| c.verify_then(KitAction::Show));
        on!(on_copy_kit_pdf_password, |c| {
            if c.app().get_screen() == Screen::Onboarding {
                c.copy_kit_pdf_password();
            } else {
                c.page_action(PageAction::CopyKitPassword);
            }
        });
        on!(on_hide_kit, |c| {
            let app = c.app();
            hide_kit_keys(&app);
            clear_kit_parts(&app);
        });
        on!(on_new_parts, |c| c.verify_then(KitAction::NewParts));
        on!(on_renew_key, |c| c.verify_then(KitAction::RenewKey));
        on!(on_sync_take_key, |c| c.take_new_key());
        on!(on_save_part_picture, |c| {
            if c.app().get_screen() == Screen::Onboarding {
                c.save_part_picture();
            } else {
                c.page_action(PageAction::SavePartPicture);
            }
        });
    }

    /// Changes a secret field's text as a whole (set, cleared, generated); the cursor goes to
    /// its end.
    fn edit_secret(&self, field: i32, edit: impl FnOnce(&mut SecretBuffer)) {
        self.edit_secret_at(field, |buffer, caret| {
            edit(buffer);
            *caret = buffer.char_count();
        });
    }

    /// Changes a secret field's text where its cursor is (`caret`, in characters, moved by
    /// `edit` as needed).
    fn edit_secret_at(&self, field: i32, edit: impl FnOnce(&mut SecretBuffer, &mut usize)) {
        let Some(index) = usize::try_from(field).ok().filter(|&i| i < field::COUNT) else {
            return;
        };
        if (index == field::PASSWORD_TO_CHECK && !self.app().get_password_check_active())
            || (index == field::SETUP_KEY && !self.can_change_editor_setup())
        {
            return;
        }
        let (length, caret) = {
            let mut state = self.state.borrow_mut();
            let mut caret = usize::try_from(self.carets.row_data(index).unwrap_or(0)).unwrap_or(0);
            edit(&mut state.secrets[index], &mut caret);
            let length = state.secrets[index].char_count();
            (length, caret.min(length))
        };
        self.lengths
            .set_row_data(index, i32::try_from(length).unwrap_or(i32::MAX));
        self.carets
            .set_row_data(index, i32::try_from(caret).unwrap_or(i32::MAX));
        if index == field::ITEM_PASSWORD {
            self.update_editor_strength();
        } else if index == field::AGENT_PASSWORD {
            self.update_agent_password_strength(None);
        }
        if index == field::HIDDEN_FIELD {
            self.hidden_field_typed();
        }
        if index == field::SETUP_KEY {
            self.tick_editor_code();
        }
        if index == field::PASSWORD_TO_CHECK {
            if length == 0 {
                self.showing.set_row_data(index, false);
            }
            self.password_check_edited();
        }
        self.new_password_edited(index);
        // A shown password in the editor must follow the buffer.
        if index == field::ITEM_PASSWORD && !self.app().get_editor_password_shown().is_empty() {
            let text = SharedString::from(self.state.borrow().secrets[index].as_str());
            self.app().set_editor_password_shown(text);
        }
        self.refresh_shown(index);
        self.set_error(error::NONE, "");
        self.touch_activity();
    }

    fn insert_secret_text(&self, field: i32, text: &str, replace: bool) {
        let mut complete = true;
        self.edit_secret_at(field, |buffer, caret| {
            if replace {
                buffer.clear();
                *caret = 0;
            }
            let inserted = buffer.insert_str(*caret, text);
            *caret += inserted;
            complete = field != field::PASSWORD_TO_CHECK as i32 || inserted == text.chars().count();
        });
        if !complete {
            self.clear_secret(field::PASSWORD_TO_CHECK);
            self.password_check_invalid_input();
        }
    }

    /// Empties a field and hides it again: a field opened later starts hidden.
    fn clear_secret(&self, index: usize) {
        self.new_password_edited(index);
        self.state.borrow_mut().secrets[index].clear();
        self.lengths.set_row_data(index, 0);
        self.carets.set_row_data(index, 0);
        self.showing.set_row_data(index, false);
        self.refresh_shown(index);
        if index == field::PASSWORD_TO_CHECK {
            self.password_check_edited();
        } else if index == field::AGENT_PASSWORD {
            self.update_agent_password_strength(None);
        }
    }

    /// Every field hidden again and its shown text dropped (the screen changed).
    fn clear_all_secrets(&self) {
        for index in 0..field::COUNT {
            self.showing.set_row_data(index, false);
            self.clear_secret(index);
        }
    }

    /// What a field's eye shows: its text (and boxes) while asked, nothing otherwise.
    fn refresh_shown(&self, index: usize) {
        let on = self.showing.row_data(index).unwrap_or(false);
        let text = if on {
            Zeroizing::new(self.state.borrow().secrets[index].as_str().to_owned())
        } else {
            Zeroizing::new(String::new())
        };
        if self
            .shown
            .row_data(index)
            .is_some_and(|old| old != text.as_str())
        {
            self.shown.set_row_data(index, text.as_str().into());
        }
        let cells: Vec<SharedString> = if on && field::IN_BOXES.contains(&index) {
            view::key_cells(&text, 4, 7)
                .iter()
                .map(|cell| cell.as_str().into())
                .collect()
        } else {
            Vec::new()
        };
        self.shown_cells
            .set_row_data(index, ModelRc::new(VecModel::from(cells)));
    }

    // -----------------------------------------------------------------------------------------
    // Screens, errors, notices
    // -----------------------------------------------------------------------------------------

    fn show_start_screen(&self) {
        let app = self.app();
        let path = self.state.borrow().path.clone();
        app.set_vault_path(SharedString::from(path.display().to_string()));
        self.refresh_recents();
        match storage::read(&path)
            .ok()
            .and_then(|bytes| Vault::inspect(&bytes).ok())
        {
            Some(info) => {
                // Whether a Secret Key is kept, without opening it: the chip is asked only
                // at the unlock, which says so if it no longer opens it.
                let known = secret_store::kept(&info.id_hex).ok().flatten().is_some();
                app.set_quick_unlock_on(
                    self.state.borrow().quick_available && quick_unlock::is_enrolled(&info.id_hex),
                );
                app.set_needs_keyfile(info.needs_keyfile);
                app.set_keyfile_path(SharedString::from(
                    vault_platform::keyfile::remembered_path(&info.id_hex)
                        .filter(|_| info.needs_keyfile)
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                ));
                app.set_needs_secret_key(!known);
                app.set_can_use_parts(info.has_recovery_parts);
                app.set_use_parts(false);
                self.show_screen(Screen::Unlock);
                self.unlock_wait(&info.id_hex);
                app.set_vault_id(SharedString::from(info.id_hex));
            }
            None if path.exists() => {
                app.set_vault_id(SharedString::new());
                self.show_screen(Screen::Unlock);
                self.set_error(error::FILE, "not a vault file");
            }
            None => {
                app.set_vault_id(SharedString::new());
                app.set_quick_unlock_on(false);
                app.set_needs_secret_key(false);
                app.set_onboarding_step(1);
                self.show_screen(Screen::Onboarding);
            }
        }
    }

    fn show_screen(&self, screen: Screen) {
        self.set_error(error::NONE, "");
        self.forget_review();
        let app = self.app();
        app.set_password_at_start(self.password_at_start(&app.get_vault_id()));
        app.set_screen(screen);
        self.show_vault_mark();
        self.refresh_alerts();
    }

    fn set_error(&self, code: i32, detail: &str) {
        let app = self.app();
        app.set_error_code(code);
        app.set_error_detail(SharedString::from(detail));
        // Set again by `change_kdf` / `keyfile_action` when the error is their own.
        app.set_kdf_failed(false);
        app.set_keyfile_failed(false);
        app.set_guard_failed(false);
    }

    /// A notice that stays longer (something went wrong and needs reading).
    fn notify_long(&self, code: i32, arg: &str) {
        self.notify(code, arg);
        let weak = self.app.clone();
        self.timers
            .notice
            .start(TimerMode::SingleShot, NOTICE_DURATION * 3, move || {
                if let Some(app) = weak.upgrade() {
                    app.set_notice_code(0);
                }
            });
    }

    fn notify(&self, code: i32, arg: &str) {
        let app = self.app();
        app.set_notice_code(code);
        app.set_notice_arg(SharedString::from(arg));
        let weak = self.app.clone();
        self.timers
            .notice
            .start(TimerMode::SingleShot, NOTICE_DURATION, move || {
                if let Some(app) = weak.upgrade() {
                    app.set_notice_code(0);
                }
            });
    }

    fn core_error(&self, err: &CoreError) -> (i32, String) {
        match err {
            CoreError::DecryptionFailed => (error::WRONG_PASSWORD, String::new()),
            CoreError::KeyChecksumMismatch => (error::SECRET_KEY_TYPO, String::new()),
            CoreError::InvalidKeyFormat => (error::SECRET_KEY_FORMAT, String::new()),
            CoreError::InvalidTotp => (error::BAD_TOTP, String::new()),
            CoreError::SecretsLocked => (error::SECRETS_LOCKED, String::new()),
            CoreError::FileChanged => (error::CHANGED_OUTSIDE, String::new()),
            CoreError::WeakPassword => (error::WEAK_EXPORT, String::new()),
            CoreError::Io(io) => (error::FILE, io.to_string()),
            other => (error::OTHER, other.to_string()),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Background jobs
    // -----------------------------------------------------------------------------------------

    fn run_job(&self, job: impl FnOnce() -> JobResult + Send + 'static) {
        self.app().set_busy(true);
        self.set_error(error::NONE, "");
        let runner = self.state.borrow().runner;
        let ticket = self.job_ticket();
        match runner {
            Runner::Inline => self.finish_job(job(), &ticket),
            Runner::Thread => {
                std::thread::spawn(move || {
                    let result = job();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
                            controller.finish_job(result, &ticket);
                        }
                    });
                });
            }
        }
    }

    /// The session and vault file a job starting now belongs to.
    fn job_ticket(&self) -> JobTicket {
        let state = self.state.borrow();
        JobTicket {
            epoch: state.session_epoch,
            path: state.path.clone(),
        }
    }

    fn is_current_job(&self, ticket: &JobTicket) -> bool {
        let state = self.state.borrow();
        ticket.epoch == state.session_epoch && same_path(&ticket.path, &state.path)
    }

    /// Runs a background job's result on the UI thread, if it still belongs here: the vault
    /// it was started for (`ticket`) must still be the one in the window, in the same
    /// session. A result that comes back after the vault was locked (by hand, the timer, the
    /// system) or another vault file was chosen is dropped with the vault it holds, its keys
    /// wiped. Put back, it would open the vault again behind a lock screen (where the browser
    /// extension would find it open), or open one vault under another one's file, whose next
    /// save would write the first vault's contents over the second.
    fn finish_job(&self, result: JobResult, ticket: &JobTicket) {
        self.finish_job_shown(result, ticket);
        // What the job showed is kept out of captures before it is drawn.
        self.refresh_capture();
    }

    fn finish_job_shown(&self, result: JobResult, ticket: &JobTicket) {
        let app = self.app();
        app.set_busy(false);
        app.set_quick_waiting(false);
        if !self.is_current_job(ticket) {
            self.drop_job_result(result);
            return;
        }
        match result {
            JobResult::Created { session, parts } => {
                self.forget_review();
                let restore = self.state.borrow_mut().suggestion_restore.take();
                if let Some((mode, words)) = restore {
                    app.set_gen_mode(mode);
                    app.set_gen_words(words);
                    self.remember_generator_prefs(self.current_generator_prefs());
                }
                security::started(&session.vault);
                self.each_use_for_new_vault(&session.vault.id_hex());
                self.clear_secret(field::MASTER);
                self.clear_secret(field::CONFIRM);
                self.state.borrow_mut().suggestion = None;
                app.set_suggestion(SharedString::new());
                app.set_vault_id(SharedString::from(session.vault.id_hex()));
                show_kit_keys(&app, &session.vault, &session.secret_key);
                show_kit_parts(&app, &parts);
                app.set_recovered(false);
                app.set_kit_saved(false);
                self.clear_secret(field::GUARD_NEW);
                app.set_onboarding_step(3);
                self.state.borrow_mut().pending = Some(session);
            }
            JobResult::Recovered {
                mut session,
                read_revision,
                retire_parts,
            } => {
                let id = session.vault.id_hex();
                let (state, _) = DeviceState::load_or_set_aside();
                if let RollbackStatus::Older {
                    revision,
                    highest_seen,
                } = state.check_rollback(&id, read_revision)
                {
                    self.set_error(error::ROLLBACK, &format!("{revision} < {highest_seen}"));
                    return;
                }
                let path = self.state.borrow().path.clone();
                let recovered = save_recovery(
                    &path,
                    &mut session.vault,
                    session.file_hash,
                    retire_parts,
                    || {
                        secret_store::store(&id, &session.secret_key)?;
                        anyhow::ensure!(
                            secret_store::load(&id)?.as_ref() == Some(&session.secret_key),
                            "the recovered Secret Key could not be read back"
                        );
                        Ok(())
                    },
                );
                let recovered = match recovered {
                    Ok(recovered) => recovered,
                    Err(err) => {
                        let (code, detail) = self.core_error(&err);
                        self.set_error(code, &detail);
                        return;
                    }
                };
                session.file_hash = recovered.hash;
                let _ = vault_platform::keyfile::remember_path(&id, None);
                let state_error = device::record_revision(&id, session.vault.revision()).err();
                quick_unlock::forget(&id);
                let _ = quick_unlock::record_password_unlock(&session.vault);
                security::unlocked(&session.vault, security_log::how::RECOVERY);
                self.forget_review();
                app.set_quick_unlock_on(false);
                self.clear_secret(field::MASTER);
                self.clear_secret(field::CONFIRM);
                self.clear_secret(field::RECOVERY_KEY);
                for part in [field::PART_A, field::PART_B, field::PART_C] {
                    self.clear_secret(part);
                }
                show_kit_keys(&app, &session.vault, &session.secret_key);
                clear_kit_parts(&app);
                app.set_recovered(true);
                app.set_kit_saved(false);
                app.set_onboarding_step(3);
                self.state.borrow_mut().pending = Some(session);
                self.show_screen(Screen::Onboarding);
                if let Some(detail) = state_error {
                    self.notify_long(notice::DEVICE_STATE_NOT_SAVED, &detail.to_string());
                }
                if let Some(detail) = recovered.key_error {
                    self.notify_long(notice::SECRET_KEY_NOT_KEPT, &detail);
                }
                if let Some(detail) = recovered.retire_error {
                    self.set_error(error::FILE, &detail);
                }
            }
            JobResult::Unlocked {
                mut session,
                typed_secret_key,
                used_parts,
                seconds,
            } => {
                if seconds.is_some() {
                    self.state.borrow_mut().unlock_seconds = seconds;
                }
                let id = session.vault.id_hex();
                let revision = session.vault.revision();
                // A damaged record of the newest revisions is set aside, never written over,
                // and the person is told that older copies aren't caught until then.
                let (mut device_state, state_file) = DeviceState::load_or_set_aside();
                if let RollbackStatus::Older {
                    revision,
                    highest_seen,
                } = device_state.check_rollback(&id, revision)
                {
                    self.set_error(error::ROLLBACK, &format!("{revision} < {highest_seen}"));
                    return;
                }
                if used_parts {
                    let path = self.state.borrow().path.clone();
                    let expected = session.file_hash;
                    let key = &session.secret_key;
                    let retired = session.vault.change_unlock(|vault| {
                        vault.clear_recovery_parts();
                        let bytes = vault.to_bytes()?;
                        storage::write_vault_before_commit(
                            &path,
                            &bytes,
                            vault,
                            Some(&expected),
                            || {
                                secret_store::settle(&id, key)
                                    .map_err(|err| std::io::Error::other(err.to_string()))?;
                                let kept = secret_store::load(&id)
                                    .map_err(|err| std::io::Error::other(err.to_string()))?;
                                if kept.as_ref() != Some(key) {
                                    return Err(std::io::Error::other(
                                        "the recovered Secret Key could not be read back",
                                    )
                                    .into());
                                }
                                Ok(())
                            },
                        )?;
                        Ok(file_hash(&bytes))
                    });
                    match retired {
                        Ok(hash) => session.file_hash = hash,
                        Err(err) => {
                            let (code, detail) = self.core_error(&err);
                            self.set_error(code, &detail);
                            return;
                        }
                    }
                }
                device_state.record_revision(&id, session.vault.revision());
                // A newer version of the apps opened this vault here before: this one may be
                // an old copy put back with a fault fixed since. It opens all the same (the
                // person must reach their vault), and says so once the vault is shown.
                let older = match device_state.note_version(&id, env!("CARGO_PKG_VERSION")) {
                    VersionStatus::Older { highest, .. } => Some(highest),
                    VersionStatus::Ok => None,
                };
                if state_file != StateFile::Unreadable
                    && let Err(err) = device_state.save()
                {
                    self.notify_long(notice::DEVICE_STATE_NOT_SAVED, &err.to_string());
                }
                if state_file != StateFile::Read {
                    self.notify_long(notice::DEVICE_STATE_RESET, "");
                }
                if typed_secret_key {
                    // Kept by `enter_vault`, off the UI thread (the chip may make its key).
                    app.set_needs_secret_key(false);
                }
                // An extension asked to connect while the vault was locked: the master
                // password just typed (not Windows Hello) already answers its dialog.
                let pairing_by_password = seconds.is_some();
                self.clear_secret(field::MASTER);
                self.clear_secret(field::SECRET_KEY);
                self.clear_secret(field::PART_A);
                self.clear_secret(field::PART_B);
                app.set_use_parts(false);
                self.enter_vault(session);
                if used_parts {
                    app.set_vault_recovery(0);
                    app.set_parts_used(true);
                }
                if let Some(highest) = older {
                    self.notify_long(notice::OLDER_APP, &highest);
                }
                self.offer_pending_pairing(!pairing_by_password);
            }
            JobResult::KdfFailed {
                code,
                detail,
                session,
                card,
            } => {
                self.state.borrow_mut().session = Some(session);
                self.set_error(code, &detail);
                app.set_kdf_failed(card == 1);
                app.set_keyfile_failed(card == 2);
                app.set_guard_failed(card == 3);
            }
            JobResult::KeyfileChanged { session, path } => {
                self.clear_secret(field::KEYFILE_CURRENT);
                app.set_settings_dialog(dialog::NONE);
                // Like a password change, the rewritten lock revokes the device unlock.
                let id = session.vault.id_hex();
                let had_quick_unlock = quick_unlock::is_enrolled(&id);
                self.state.borrow_mut().session = Some(session);
                if had_quick_unlock {
                    self.turn_off_quick_unlock(&id);
                }
                self.show_vault_settings();
                match path {
                    Some(path) => self.notify_long(
                        notice::KEYFILE_SET,
                        &path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    ),
                    None => self.notify_long(notice::KEYFILE_REMOVED, ""),
                }
            }
            JobResult::ItemUnlocked {
                session,
                upgraded,
                then,
                hello,
            } => {
                let how = if hello {
                    security_log::item_lock::DEVICE
                } else {
                    security_log::item_lock::TYPED
                };
                if let AfterUnlock::Detail { id, visit } = then {
                    self.detail_unlocked(session, id, visit, upgraded, how);
                    return;
                }
                if let AfterUnlock::SetupKey(request) = then {
                    self.setup_key_unlocked(session, request, upgraded, how);
                    return;
                }
                self.clear_secret(field::REPROMPT);
                {
                    let mut state = self.state.borrow_mut();
                    state.session = Some(session);
                    state.detail_guard_only = false;
                    state.secrets_open = true;
                    state.browser_guard_owner = None;
                    state.guard_attempts = 0;
                    state.summaries_stale = true;
                }
                if let AfterUnlock::Action(action) = then
                    && !self.secret_request_current(action)
                {
                    self.cancel_secret_action();
                    self.lock_secrets();
                    return;
                }
                self.set_error(error::NONE, "");
                self.start_relock();
                self.item_lock_opened(how);
                // New items added while the item lock was closed are sealed now.
                let sealed = self
                    .state
                    .borrow_mut()
                    .session
                    .as_mut()
                    .and_then(|s| s.vault.seal_pending().ok())
                    .unwrap_or(0);
                if (upgraded || sealed > 0) && !self.save_vault() {
                    return;
                }
                // Logins the browser saved while locked for a login behind this lock.
                self.open_drop_box();
                match then {
                    AfterUnlock::Show => self.secrets_changed(),
                    AfterUnlock::Action(action) => {
                        self.cancel_secret_action();
                        self.secrets_changed();
                        self.finish_secret_action(action);
                    }
                    AfterUnlock::Detail { .. } | AfterUnlock::SetupKey(_) => unreachable!(),
                    AfterUnlock::SaveItem => {
                        self.sync_guard_state();
                        self.save_item();
                    }
                    AfterUnlock::CliAllow(at) => self.cli_allowed(at),
                    AfterUnlock::AiAllow { request, choice } => self.ai_allowed(request, choice),
                    AfterUnlock::PendingBrowserSave(id) => {
                        if self.app().get_pending_saves_open()
                            && self.app().get_pending_save_selected() == id.to_hex()
                        {
                            self.select_pending_save(&id.to_hex());
                        }
                    }
                    AfterUnlock::Unhide(index) => self.unhide_field(index),
                    AfterUnlock::PrivateKey(what) => self.private_key_passed(what),
                }
                // Last: the round may take a newer item lock, which closes this one again.
                self.sync_after_unlocking_items();
            }
            JobResult::ItemRefused { session } => {
                self.state.borrow_mut().session = Some(session);
                self.item_refused();
            }
            JobResult::GuardVerified {
                session,
                hello,
                before,
            } => {
                self.state.borrow_mut().session = Some(session);
                self.apply_guard(hello, *before);
            }
            JobResult::ItemNewerOpened { session } => {
                self.state.borrow_mut().session = Some(session);
                self.newer_lock_opened();
            }
            JobResult::PasswordChanged {
                session,
                kdf_seconds,
            } => {
                self.forget_review();
                for index in [
                    field::CURRENT,
                    field::NEW,
                    field::NEW_AGAIN,
                    field::KDF_CURRENT,
                ] {
                    self.clear_secret(index);
                }
                app.set_settings_dialog(dialog::NONE);
                // The device unlock is bound to the old password slot and no longer opens the
                // vault; remove it so the switch shows the truth.
                let id = session.vault.id_hex();
                let had_quick_unlock = quick_unlock::is_enrolled(&id);
                self.state.borrow_mut().session = Some(session);
                if had_quick_unlock {
                    self.turn_off_quick_unlock(&id);
                }
                if let Some(seconds) = kdf_seconds {
                    self.state.borrow_mut().unlock_seconds = Some(seconds);
                    self.show_vault_settings();
                    let shown = format!("{seconds:.1}");
                    if had_quick_unlock {
                        self.notify(notice::KDF_CHANGED_HELLO_OFF, &shown);
                    } else {
                        self.notify(notice::KDF_CHANGED, &shown);
                    }
                } else if had_quick_unlock {
                    self.log_now(security_log::kind::PASSWORD_CHANGED, "");
                    self.notify(notice::PASSWORD_CHANGED_HELLO_OFF, "");
                } else {
                    self.log_now(security_log::kind::PASSWORD_CHANGED, "");
                    self.notify(notice::PASSWORD_CHANGED, "");
                }
            }
            JobResult::ImportParsed { report } => self.import_parsed(report),
            JobResult::CepLooked { result } => self.cep_found(result),
            JobResult::ExportVerified { session } => self.export_verified(session),
            JobResult::QuickUnlockEnabled { session } => {
                self.state.borrow_mut().session = Some(session);
                self.keep_quick_unlock();
                app.set_quick_unlock_on(true);
                // Windows Hello can stand in now: filling while locked may be possible.
                self.refresh_locked_fill();
                self.notify(notice::HELLO_ON, "");
            }
            JobResult::QuickUnlockNotEnabled { session, reason } => {
                self.state.borrow_mut().session = Some(session);
                app.set_quick_unlock_on(false);
                if let Some(reason) = reason {
                    self.notify(notice::HELLO_NOT_ON, &reason);
                }
            }
            JobResult::PairingVerified { session, approved } => {
                self.state.borrow_mut().session = Some(session);
                self.finish_pairing(&approved);
            }
            JobResult::AiConnectVerified { session, code } => {
                self.state.borrow_mut().session = Some(session);
                self.ai_connect_verified(&code);
            }
            JobResult::AiEnableVerified { session } => {
                self.state.borrow_mut().session = Some(session);
                self.ai_enable_verified();
            }
            JobResult::AiAutoVerified {
                session,
                until,
                saving,
            } => {
                self.state.borrow_mut().session = Some(session);
                self.ai_auto_verified(until, saving);
            }
            JobResult::AiScopeVerified { session } => {
                self.state.borrow_mut().session = Some(session);
                self.ai_scope_verified();
            }
            JobResult::AiPresenceChecked {
                request,
                choice,
                verified,
            } => {
                self.ai_presence_checked(request, choice, verified);
            }
            JobResult::SettingsConfirmed { session, kind } => {
                self.state.borrow_mut().session = Some(session);
                self.clear_secret(field::CONFIRM_MASTER);
                self.settings_confirmed(kind);
            }
            JobResult::KitVerified { session } => {
                self.clear_secret(field::CURRENT);
                security::note(
                    &session.vault.id_hex(),
                    &security_log::Event::new(security_log::kind::KIT_SHOWN, view::now_unix()),
                );
                show_kit_keys(&app, &session.vault, &session.secret_key);
                clear_kit_parts(&app);
                self.state.borrow_mut().session = Some(session);
                self.refresh_kit_lock();
            }
            JobResult::KeyRenewed {
                session,
                parts,
                former,
                not_kept,
            } => self.key_renewed(session, parts, former, not_kept),
            JobResult::PartsIssued { session, parts } => {
                self.clear_secret(field::CURRENT);
                security::note(
                    &session.vault.id_hex(),
                    &security_log::Event::new(security_log::kind::KIT_SHOWN, view::now_unix()),
                );
                show_kit_keys(&app, &session.vault, &session.secret_key);
                show_kit_parts(&app, &parts);
                app.set_vault_recovery(2);
                self.state.borrow_mut().session = Some(session);
                self.refresh_kit_lock();
                self.notify(notice::PARTS_ISSUED, "");
            }
            JobResult::UnlockFailed {
                code,
                detail,
                vault_id,
            } => {
                self.unlock_failed(&vault_id);
                self.set_error(code, &detail);
            }
            JobResult::NewPasswordLeaks { place, found } => self.new_password_leaks(place, found),
            JobResult::Failed {
                code,
                detail,
                session,
            } => {
                if !app.get_secret_prompt() && self.state.borrow().pending_secret_action.is_some() {
                    self.cancel_secret_action();
                }
                if session.is_some() {
                    self.state.borrow_mut().session = session;
                }
                if code == error::HELLO_REVOKED || code == error::HELLO_KEY_GONE {
                    app.set_quick_unlock_on(false);
                }
                self.set_error(code, &detail);
            }
        }
    }

    /// A job's result that no longer belongs here (see `finish_job`): dropped, keys and all.
    /// What the job already did outside the vault is undone where it would mislead.
    fn drop_job_result(&self, result: JobResult) {
        if let JobResult::UnlockFailed { vault_id, .. } = &result {
            // A failure counts wherever the window went meanwhile.
            device::unlock_attempts::failed(vault_id, self.clock());
            return;
        }
        if let JobResult::KeyRenewed {
            session, former, ..
        } = result
        {
            return self.key_renewed_unseen(session, former);
        }
        if let JobResult::GuardVerified { session, hello, .. } = result {
            // The item lock was changed only in the memory that goes now: it stays as it is
            // on disk. Windows Hello's key for it was made anew by then, so the copy of the
            // lock's key it wrapped before (and filling while locked, made with it) no longer
            // opens: forgotten, rather than failing at its next use.
            let id = session.vault.id_hex();
            if hello.is_some() {
                quick_unlock::item_lock_forget(&id);
            }
            self.notify_long(notice::GUARD_NOT_CHANGED, "");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Onboarding, unlock, recovery
    // -----------------------------------------------------------------------------------------

    /// Checks the two new-password fields; returns the password on success.
    fn new_password_from(&self, first: usize, second: usize) -> Option<Zeroizing<String>> {
        let state = self.state.borrow();
        let (a, b) = (&state.secrets[first], &state.secrets[second]);
        if a.char_count() < MIN_MASTER_PASSWORD_CHARS {
            drop(state);
            self.set_error(error::TOO_SHORT, "");
            return None;
        }
        if !a.matches(b) {
            drop(state);
            self.set_error(error::MISMATCH, "");
            return None;
        }
        Some(Zeroizing::new(a.as_str().to_owned()))
    }

    /// Onboarding's main button. On the first step it checks the master password and moves
    /// on to the item lock; on the second it creates the vault with that lock.
    fn create_vault(&self) {
        let Some(password) = self.new_password_from(field::MASTER, field::CONFIRM) else {
            return;
        };
        let app = self.app();
        if app.get_onboarding_step() == 1 {
            if !self.review_new_password(passwords::place::ONBOARDING) {
                return;
            }
            // The suggested start: a PIN on every item, and Windows Hello where it exists.
            self.set_error(error::NONE, "");
            self.clear_secret(field::GUARD_NEW);
            app.set_guard_all(true);
            app.set_guard_hello(app.get_quick_unlock_available());
            app.set_onboarding_step(2);
            return;
        }
        let lock = match app.get_onboarding_guard() {
            0 => Some(GuardCheck::Pin),
            1 => Some(GuardCheck::Password),
            2 => Some(GuardCheck::Master),
            _ => None,
        };
        let guard_secret = Zeroizing::new(
            self.state.borrow().secrets[field::GUARD_NEW]
                .as_str()
                .to_owned(),
        );
        if let Some(check) = lock
            && ItemGuard::check_secret(check, &guard_secret).is_err()
        {
            self.set_error(error::GUARD_SECRET, "");
            return;
        }
        if lock == Some(GuardCheck::Password)
            && !self.review_new_password(passwords::place::LOCK_ONBOARDING)
        {
            return;
        }
        let guard_all = app.get_guard_all();
        let want_hello = app.get_guard_hello() && app.get_quick_unlock_available();
        let verifier = self.state.borrow().verifier.clone();
        let path = self.state.borrow().path.clone();
        let fast = self.state.borrow().runner == Runner::Inline;
        self.run_job(move || {
            let result = (|| -> Result<JobResult, (i32, String)> {
                let kdf = if fast {
                    KdfParams::minimum()
                } else {
                    KdfParams::calibrate(
                        KDF_MEMORY_KIB,
                        KdfParams::default_parallelism(),
                        KDF_TARGET,
                    )
                }
                .map_err(|e| (error::OTHER, e.to_string()))?;
                let secret_key =
                    SecretKey::generate().map_err(|e| (error::OTHER, e.to_string()))?;
                let parts = RecoveryParts::generate().map_err(|e| (error::OTHER, e.to_string()))?;
                let mut vault = Vault::create(&password, &secret_key, None, kdf)
                    .map_err(|e| (error::OTHER, e.to_string()))?;
                vault
                    .set_recovery_parts(&parts, &secret_key)
                    .map_err(|e| (error::OTHER, e.to_string()))?;
                if let Some(check) = lock {
                    let secret = (check != GuardCheck::Master).then(|| guard_secret.as_str());
                    vault
                        .set_item_guard(guard_all, check, secret, Some(&password))
                        .map_err(|e| (error::GUARD_SECRET, e.to_string()))?;
                    if want_hello
                        && vault.item_guard().encrypts()
                        && let Some(verifier) = &verifier
                    {
                        let key_id = quick_unlock::item_lock_key_id(&vault.id_hex());
                        if let Ok(device) = verifier.enroll(&key_id) {
                            let _ = quick_unlock::item_lock_enroll(&vault, &device);
                        }
                    }
                    vault.lock_secrets();
                }
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| (error::FILE, e.to_string()))?;
                }
                let bytes = vault
                    .to_bytes()
                    .map_err(|e| (error::OTHER, e.to_string()))?;
                secret_store::store(&vault.id_hex(), &secret_key)
                    .map_err(|e| (error::OTHER, e.to_string()))?;
                storage::write_vault(&path, &bytes, &vault, None)
                    .map_err(|e| (error::FILE, e.to_string()))?;
                let _ = device::record_revision(&vault.id_hex(), vault.revision());
                let _ = quick_unlock::record_password_unlock(&vault);
                Ok(JobResult::Created {
                    session: Session {
                        vault,
                        secret_key,
                        keyfile: None,
                        file_hash: file_hash(&bytes),
                    },
                    parts,
                })
            })();
            result.unwrap_or_else(|(code, detail)| JobResult::Failed {
                code,
                detail,
                session: None,
            })
        });
    }

    /// The new vault's suggested master password, made with the generator's options (the same
    /// as a new login's, changed under it) and shown until "Use this one" puts it in the
    /// fields. Never one below the one-factor floor: the number of words or the length grows
    /// until it holds.
    fn suggest_passphrase(&self) {
        let app = self.app();
        if self.state.borrow().suggestion.is_none() {
            // The first suggestion is words: the easiest to learn by heart. The generator's
            // own choice comes back once the vault is made.
            if self.state.borrow().suggestion_restore.is_none() {
                self.state.borrow_mut().suggestion_restore =
                    Some((app.get_gen_mode(), app.get_gen_words()));
            }
            app.set_gen_mode(1);
            app.set_gen_words(app.get_gen_words().max(6));
        }
        for attempt in 0..60 {
            let Some(value) = self.generate() else {
                return;
            };
            if vault_core::health::holds_alone(&value, &[]) {
                app.set_suggestion(SharedString::from(value.as_str()));
                self.state.borrow_mut().suggestion = Some(value);
                return;
            }
            // Every third miss: one more word, or two more characters.
            if attempt % 3 == 2 {
                if app.get_gen_mode() == 1 {
                    app.set_gen_words((app.get_gen_words() + 1).min(20));
                } else {
                    app.set_gen_length((app.get_gen_length() + 2).min(128));
                }
            }
        }
    }

    fn use_suggestion(&self) {
        let Some(phrase) = self.state.borrow().suggestion.clone() else {
            return;
        };
        for index in [field::MASTER, field::CONFIRM] {
            self.edit_secret(index as i32, |buffer| {
                buffer.set(&phrase);
            });
        }
    }

    fn finish_onboarding(&self) {
        let Some(session) = self.state.borrow_mut().pending.take() else {
            return;
        };
        let app = self.app();
        hide_kit_keys(&app);
        clear_kit_parts(&app);
        app.set_kit_saved(false);
        app.set_needs_secret_key(false);
        self.enter_vault(session);
    }

    fn unlock(&self) {
        let path = self.state.borrow().path.clone();
        let bytes = match storage::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => {
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
                return;
            }
        };
        let info = match Vault::inspect(&bytes) {
            Ok(info) => info,
            Err(err) => {
                self.set_error(error::FILE, &err.to_string());
                return;
            }
        };
        self.app().set_can_use_parts(info.has_recovery_parts);
        if self.unlock_wait(&info.id_hex) > 0 {
            self.set_error(error::UNLOCK_WAIT, "");
            return;
        }
        let used_parts = self.app().get_use_parts();
        let (secret_key, typed) = match secret_store::load_checked(&info.id_hex) {
            Ok(Loaded::Key(key)) => (key, false),
            // None kept that opens here: the kit's Secret Key, typed or brought back by two
            // recovery parts. Why the kept one can't be used is said when nothing was typed.
            kept => {
                let why = match &kept {
                    Ok(Loaded::ChipLost) => Some((error::SECRET_KEY_CHIP_LOST, String::new())),
                    Ok(Loaded::Conflict) => Some((error::SECRET_KEY_CONFLICT, String::new())),
                    Err(err) => Some((error::SECRET_KEY_UNREADABLE, format!("{err:#}"))),
                    Ok(_) => None,
                };
                if used_parts {
                    match self.secret_key_from_parts(&bytes, info.has_recovery_parts) {
                        Ok(key) => (key, true),
                        Err(code) => {
                            self.set_error(code, "");
                            return;
                        }
                    }
                } else {
                    let nothing_typed = self.state.borrow().secrets[field::SECRET_KEY].is_empty();
                    let parsed =
                        SecretKey::parse(self.state.borrow().secrets[field::SECRET_KEY].as_str());
                    match (parsed, why) {
                        (Ok(key), _) => (key, true),
                        (Err(_), Some((code, detail))) if nothing_typed => {
                            self.app().set_needs_secret_key(true);
                            self.set_error(code, &detail);
                            return;
                        }
                        (Err(err), _) => {
                            self.app().set_needs_secret_key(true);
                            let (code, detail) = self.core_error(&err);
                            self.set_error(code, &detail);
                            return;
                        }
                    }
                }
            }
        };
        let password = Zeroizing::new(
            self.state.borrow().secrets[field::MASTER]
                .as_str()
                .to_owned(),
        );
        if password.is_empty() {
            return;
        }
        let keyfile = if info.needs_keyfile {
            match self.keyfile_for_unlock() {
                Ok(found) => Some(found),
                Err((code, detail)) => {
                    self.set_error(code, &detail);
                    return;
                }
            }
        } else {
            None
        };
        let vault_id = info.id_hex.clone();
        self.run_job(move || {
            let started = std::time::Instant::now();
            let unlock = match &keyfile {
                Some((keyfile, _)) => Unlock::PasswordAndKeyfile {
                    password: &password,
                    secret_key: &secret_key,
                    keyfile,
                },
                None => Unlock::Password {
                    password: &password,
                    secret_key: &secret_key,
                },
            };
            match Vault::open(&bytes, unlock) {
                Ok(vault) => {
                    let seconds = started.elapsed().as_secs_f64();
                    let _ = quick_unlock::record_password_unlock(&vault);
                    security::unlocked(&vault, security_log::how::PASSWORD);
                    if let Some((_, path)) = &keyfile {
                        // It worked: this device remembers where the file is.
                        let _ = vault_platform::keyfile::remember_path(&vault.id_hex(), Some(path));
                    }
                    JobResult::Unlocked {
                        session: Session {
                            vault,
                            secret_key,
                            keyfile: keyfile.map(|(key, _)| key),
                            file_hash: file_hash(&bytes),
                        },
                        typed_secret_key: typed,
                        used_parts,
                        seconds: Some(seconds),
                    }
                }
                Err(CoreError::DecryptionFailed) => {
                    security::failed(&vault_id, security_log::how::PASSWORD);
                    JobResult::UnlockFailed {
                        code: if keyfile.is_some() {
                            error::WRONG_WITH_KEYFILE
                        } else {
                            error::WRONG_PASSWORD
                        },
                        detail: String::new(),
                        vault_id,
                    }
                }
                Err(other) => JobResult::Failed {
                    code: error::OTHER,
                    detail: other.to_string(),
                    session: None,
                },
            }
        });
    }

    /// The recovery screen: with three parts, or with the Recovery Key of an older kit when
    /// the vault still has one.
    fn show_recovery(&self) {
        let path = self.state.borrow().path.clone();
        let older_key = storage::read(&path)
            .ok()
            .and_then(|bytes| Vault::inspect(&bytes).ok())
            .is_some_and(|info| info.has_recovery_key);
        self.app().set_recover_with_parts(!older_key);
        self.app().set_recover_step(1);
        self.show_screen(Screen::Recover);
    }

    /// Recovery, first step: the three parts are tried on the vault file (quick: no password
    /// hashing) before the new master password is asked for.
    fn check_parts(&self) {
        let parts = match self.typed_parts([field::PART_A, field::PART_B, field::PART_C]) {
            Ok(parts) => parts,
            Err(code) => return self.set_error(code, ""),
        };
        let path = self.state.borrow().path.clone();
        let bytes = match storage::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => return self.set_error(error::FILE, &err.to_string()),
        };
        let [a, b, c] = &parts;
        match Vault::open(&bytes, Unlock::Parts([a, b, c])) {
            Ok(_) => {
                self.set_error(error::NONE, "");
                self.app().set_recover_step(2);
            }
            Err(CoreError::NoMatchingSlot) => self.set_error(error::NO_PARTS, ""),
            Err(CoreError::DecryptionFailed) => self.set_error(error::PARTS_WRONG, ""),
            Err(other) => self.set_error(error::OTHER, &other.to_string()),
        }
    }

    /// New recovery parts without asking for the master password again: right after a
    /// recovery (the vault waiting on the kit screen) or right after unlocking with parts.
    fn new_parts_now(&self) {
        let app = self.app();
        if app.get_screen() == Screen::Onboarding {
            let made = {
                let mut state = self.state.borrow_mut();
                let path = state.path.clone();
                let Some(session) = state.pending.as_mut() else {
                    return;
                };
                session.vault.change_unlock(|vault| {
                    let parts = RecoveryParts::generate()?;
                    vault.set_recovery_parts(&parts, &session.secret_key)?;
                    let bytes = vault.to_bytes()?;
                    storage::write_vault(&path, &bytes, vault, Some(&session.file_hash))?;
                    session.file_hash = file_hash(&bytes);
                    let _ = device::record_revision(&vault.id_hex(), vault.revision());
                    Ok(parts)
                })
            };
            match made {
                Ok(parts) => {
                    show_kit_parts(&app, &parts);
                    // A new kit, a new password for its files.
                    if let Some(session) = self.state.borrow().pending.as_ref() {
                        show_kit_keys(&app, &session.vault, &session.secret_key);
                    }
                    app.set_kit_saved(false);
                }
                Err(err) => self.set_error(error::FILE, &err.to_string()),
            }
            return;
        }
        let made = {
            let mut state = self.state.borrow_mut();
            let Some(session) = state.session.as_mut() else {
                return;
            };
            let secret_key = &session.secret_key;
            RecoveryParts::generate().and_then(|parts| {
                session
                    .vault
                    .set_recovery_parts(&parts, secret_key)
                    .map(|()| parts)
            })
        };
        match made {
            Ok(parts) if self.save_vault() => {
                if let Some(session) = self.state.borrow().session.as_ref() {
                    show_kit_keys(&app, &session.vault, &session.secret_key);
                }
                self.refresh_kit_lock();
                show_kit_parts(&app, &parts);
                app.set_vault_recovery(2);
                app.set_panel(Panel::Kit);
                self.note_place();
                self.notify(notice::PARTS_ISSUED, "");
            }
            Ok(_) => {}
            Err(err) => self.set_error(error::OTHER, &err.to_string()),
        }
    }

    /// The recovery parts typed into `fields`, each a different one. `Err` is the error code
    /// for the screen.
    fn typed_parts<const N: usize>(&self, fields: [usize; N]) -> Result<[RecoveryPart; N], i32> {
        let state = self.state.borrow();
        let mut parts = Vec::with_capacity(N);
        for index in fields {
            let part =
                RecoveryPart::parse(state.secrets[index].as_str()).map_err(|_| error::PART_TYPO)?;
            if parts
                .iter()
                .any(|other: &RecoveryPart| other.label() == part.label())
            {
                return Err(error::PARTS_SAME);
            }
            parts.push(part);
        }
        parts.try_into().map_err(|_| error::OTHER)
    }

    /// The Secret Key from the two parts typed on the unlock screen (quick: no password
    /// hashing). The master password is still checked when the vault opens with it.
    fn secret_key_from_parts(&self, bytes: &[u8], has_parts: bool) -> Result<SecretKey, i32> {
        if !has_parts {
            return Err(error::NO_PARTS);
        }
        let [first, second] = self.typed_parts([field::PART_A, field::PART_B])?;
        Vault::recover_secret_key(bytes, &first, &second).map_err(|err| match err {
            CoreError::NoMatchingSlot => error::NO_PARTS,
            CoreError::DecryptionFailed => error::PARTS_WRONG,
            _ => error::OTHER,
        })
    }

    fn recover(&self) {
        enum With {
            Parts([RecoveryPart; 3]),
            Key(RecoveryKey),
        }
        let with = if self.app().get_recover_with_parts() {
            match self.typed_parts([field::PART_A, field::PART_B, field::PART_C]) {
                Ok(parts) => With::Parts(parts),
                Err(code) => {
                    self.set_error(code, "");
                    return;
                }
            }
        } else {
            match RecoveryKey::parse(self.state.borrow().secrets[field::RECOVERY_KEY].as_str()) {
                Ok(key) => With::Key(key),
                Err(_) => {
                    self.set_error(error::RECOVERY_KEY, "");
                    return;
                }
            }
        };
        let Some(password) = self.new_password_from(field::MASTER, field::CONFIRM) else {
            return;
        };
        if !self.review_new_password(passwords::place::RECOVERY) {
            return;
        }
        let path = self.state.borrow().path.clone();
        self.run_job(move || {
            let result = (|| -> Result<JobResult, (i32, String)> {
                let bytes = storage::read(&path).map_err(|e| (error::FILE, e.to_string()))?;
                let (unlock, wrong) = match &with {
                    With::Parts([a, b, c]) => (Unlock::Parts([a, b, c]), error::PARTS_WRONG),
                    With::Key(key) => (Unlock::Recovery(key), error::RECOVERY_KEY),
                };
                let mut vault = Vault::open(&bytes, unlock).map_err(|e| match e {
                    CoreError::DecryptionFailed => {
                        if let Ok(info) = Vault::inspect(&bytes) {
                            security::failed(&info.id_hex, security_log::how::RECOVERY);
                        }
                        (wrong, String::new())
                    }
                    CoreError::NoMatchingSlot if wrong == error::PARTS_WRONG => {
                        (error::NO_PARTS, String::new())
                    }
                    CoreError::NoMatchingSlot => (error::RECOVERY_KEY, String::new()),
                    other => (error::OTHER, other.to_string()),
                })?;
                let read_revision = vault.revision();
                // The old Secret Key may be lost or exposed: always issue a new one.
                let secret_key =
                    SecretKey::generate().map_err(|e| (error::OTHER, e.to_string()))?;
                let kdf = vault.kdf_params().clone();
                // The keyfile may be what was lost: the new lock is password + Secret Key.
                vault
                    .change_password(&password, &secret_key, None, &kdf)
                    .map_err(|e| (error::OTHER, e.to_string()))?;
                Ok(JobResult::Recovered {
                    session: Session {
                        vault,
                        secret_key,
                        keyfile: None,
                        file_hash: file_hash(&bytes),
                    },
                    read_revision,
                    retire_parts: matches!(with, With::Parts(_)),
                })
            })();
            result.unwrap_or_else(|(code, detail)| JobResult::Failed {
                code,
                detail,
                session: None,
            })
        });
    }

    // -----------------------------------------------------------------------------------------
    // Quick unlock (Windows Hello); see vault_platform::quick_unlock for the design
    // -----------------------------------------------------------------------------------------

    fn set_quick_available(&self, available: bool) {
        self.state.borrow_mut().quick_available = available;
        let app = self.app();
        app.set_quick_unlock_available(available);
        app.set_quick_unlock_on(available && quick_unlock::is_enrolled(&app.get_vault_id()));
        // Hello's answer may come after the vault opened: the item lock's pages follow it.
        self.sync_guard_state();
    }

    fn quick_unlock(&self) {
        let Some(verifier) = self.state.borrow().verifier.clone() else {
            return;
        };
        let app = self.app();
        let path = self.state.borrow().path.clone();
        let bytes = match storage::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => {
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
                return;
            }
        };
        let id = match Vault::inspect(&bytes) {
            Ok(info) => info.id_hex,
            Err(err) => {
                self.set_error(error::FILE, &err.to_string());
                return;
            }
        };
        // The first unlock after the app starts takes the master password: Windows Hello's
        // copy of the key is read with the vault's own key, so only an app that opened the
        // vault in this run has it (`quick_unlock::load`).
        if self.password_at_start(&id) {
            app.set_password_at_start(true);
            self.set_error(error::PASSWORD_AT_START, "");
            return;
        }
        if self.unlock_wait(&id) > 0 {
            self.set_error(error::UNLOCK_WAIT, "");
            return;
        }
        let hours = self.state.borrow().settings.master_session_hours;
        let secret_key = match secret_store::load_checked(&id) {
            Ok(Loaded::Key(key)) => key,
            kept => {
                app.set_needs_secret_key(true);
                match kept {
                    Ok(Loaded::ChipLost) => self.set_error(error::SECRET_KEY_CHIP_LOST, ""),
                    Ok(Loaded::Conflict) => self.set_error(error::SECRET_KEY_CONFLICT, ""),
                    Err(err) => self.set_error(error::SECRET_KEY_UNREADABLE, &format!("{err:#}")),
                    Ok(_) => {}
                }
                return;
            }
        };
        let kept = self.state.borrow().quick_kept.get(&id).cloned();
        let Some(sealed) = kept.filter(|_| quick_unlock::is_enrolled(&id)) else {
            self.state.borrow_mut().quick_kept.remove(&id);
            app.set_quick_unlock_on(false);
            return;
        };
        app.set_quick_waiting(true);
        self.run_job(move || {
            let failed = |code: i32, detail: String| JobResult::Failed {
                code,
                detail,
                session: None,
            };
            let secret = match verifier.secret(&id) {
                Ok(secret) => secret,
                Err(QuickUnlockError::Cancelled) => return failed(error::NONE, String::new()),
                Err(QuickUnlockError::Unavailable) => {
                    return failed(error::HELLO_UNAVAILABLE, String::new());
                }
                Err(QuickUnlockError::NotEnrolled) => {
                    quick_unlock::forget(&id);
                    return failed(error::HELLO_KEY_GONE, String::new());
                }
                Err(QuickUnlockError::Failed(detail)) => {
                    // Windows Hello said no (or its chip is locked after wrong PINs): a failed
                    // try, counted like a wrong master password.
                    security::failed(&id, security_log::how::DEVICE);
                    return JobResult::UnlockFailed {
                        code: error::HELLO_FAILED,
                        detail,
                        vault_id: id,
                    };
                }
            };
            match Vault::open_with_device(&bytes, &secret, &sealed) {
                Ok(vault) if quick_unlock::session_is_open(&vault, hours) => {
                    security::unlocked(&vault, security_log::how::DEVICE);
                    // Windows Hello holds the vault key itself; the keyfile is only needed
                    // later, to check or change the master password.
                    let keyfile = vault
                        .needs_keyfile()
                        .then(|| vault_platform::keyfile::remembered_path(&vault.id_hex()))
                        .flatten()
                        .and_then(|path| vault_platform::keyfile::read(&path).ok());
                    JobResult::Unlocked {
                        session: Session {
                            vault,
                            secret_key,
                            keyfile,
                            file_hash: file_hash(&bytes),
                        },
                        typed_secret_key: false,
                        used_parts: false,
                        seconds: None,
                    }
                }
                Ok(_) => failed(
                    error::PASSWORD_DUE,
                    quick_unlock::session_hours(hours).to_string(),
                ),
                Err(CoreError::DecryptionFailed) => {
                    // The master password changed (maybe on another device): this device
                    // unlock is dead for good.
                    quick_unlock::forget(&id);
                    verifier.remove(&id);
                    failed(error::HELLO_REVOKED, String::new())
                }
                Err(other) => failed(error::HELLO_FAILED, other.to_string()),
            }
        });
    }

    /// Whether this run of the app still waits for the master password before Windows Hello
    /// opens the vault `id`: quick unlock is set up, and the vault wasn't opened since the app
    /// started (Windows Hello's copy of the key is read with the vault's own key then).
    fn password_at_start(&self, id: &str) -> bool {
        !id.is_empty()
            && quick_unlock::is_enrolled(id)
            && !self.state.borrow().quick_kept.contains_key(id)
    }

    /// The vault just opened (any way): Windows Hello's copy of its key is read, with the vault
    /// key, and kept in memory for the rest of this run; a file of an earlier version is sealed
    /// now. Forgotten from memory when quick unlock isn't set up.
    fn keep_quick_unlock(&self) {
        let kept = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            (session.vault.id_hex(), quick_unlock::load(&session.vault))
        };
        let mut state = self.state.borrow_mut();
        match kept {
            (id, Some(wrapped)) => state.quick_kept.insert(id, wrapped),
            (id, None) => state.quick_kept.remove(&id),
        };
    }

    /// The app started again, in tests: every vault waits for its master password once more,
    /// and nothing is filled while locked until it opens.
    #[cfg(test)]
    pub(crate) fn start_again(&self) {
        let mut state = self.state.borrow_mut();
        state.quick_kept.clear();
        state.master.forget();
        state.locked_fill = None;
        state.drop_keeping = None;
    }

    fn set_quick_unlock(&self, on: bool) {
        let Some(verifier) = self.state.borrow().verifier.clone() else {
            return;
        };
        let Some(id) = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|s| s.vault.id_hex())
        else {
            return;
        };
        if !on {
            self.turn_off_quick_unlock(&id);
            self.notify(notice::HELLO_OFF, "");
            return;
        }
        let Some(session) = self.state.borrow_mut().session.take() else {
            return;
        };
        self.run_job(move || {
            let outcome = verifier.enroll(&id).and_then(|secret| {
                quick_unlock::enroll(&session.vault, &secret)
                    .map_err(|e| QuickUnlockError::Failed(e.to_string()))
            });
            match outcome {
                // The wrapped key is read back from its file once the vault is handed back
                // (`keep_quick_unlock`).
                Ok(_) => JobResult::QuickUnlockEnabled { session },
                Err(QuickUnlockError::Cancelled) => JobResult::QuickUnlockNotEnabled {
                    session,
                    reason: None,
                },
                Err(err) => JobResult::QuickUnlockNotEnabled {
                    session,
                    reason: Some(err.to_string()),
                },
            }
        });
    }

    /// Deletes the wrapped key file now and the OS key in the background.
    fn turn_off_quick_unlock(&self, id: &str) {
        quick_unlock::forget(id);
        self.state.borrow_mut().quick_kept.remove(id);
        // Without a Windows Hello key left, nothing is filled while locked.
        self.refresh_locked_fill();
        self.app().set_quick_unlock_on(false);
        let (verifier, runner) = {
            let state = self.state.borrow();
            (state.verifier.clone(), state.runner)
        };
        if let Some(verifier) = verifier {
            let id = id.to_owned();
            match runner {
                Runner::Inline => verifier.remove(&id),
                Runner::Thread => {
                    std::thread::spawn(move || verifier.remove(&id));
                }
            }
        }
    }

    fn enter_vault(&self, session: Session) {
        let app = self.app();
        let id = session.vault.id_hex();
        app.set_quick_unlock_on(
            self.state.borrow().quick_available && quick_unlock::is_enrolled(&id),
        );
        app.set_vault_id(SharedString::from(id));
        {
            let mut state = self.state.borrow_mut();
            state.session = Some(session);
            state.detail_verified = None;
            state.detail_guard_only = false;
            state.vault_open = true;
            state.unsaved = false;
            state.summaries_stale = true;
            state.selected = None;
            state.editing = None;
            state.health = None;
            state.health_key = None;
            state.reuse_filter.clear();
            state.leak_cache = Default::default();
            state.health_ignored = None;
            state.leaks.clear();
            state.secrets_open = false;
        }
        app.set_leaks_checked(false);
        app.set_leaks_checking(false);
        app.set_leaks_cached(0);
        app.set_leaks_date(SharedString::new());
        app.set_search_text(SharedString::new());
        app.set_category(0);
        app.set_panel(Panel::Detail);
        self.adopt_device_icon();
        self.show_vault_name();
        if let Ok(mut device_state) = DeviceState::load() {
            device_state.remember_vault(&self.state.borrow().path);
            let _ = device_state.save();
        }
        self.load_icon_cache();
        self.refresh_list();
        self.show_detail();
        self.show_screen(Screen::Vault);
        self.reset_history();
        self.restart_auto_lock();
        self.restore_leaks();
        self.refresh_health();
        self.arm_master_session();
        self.keep_quick_unlock();
        self.refresh_locked_fill();
        self.record_pending_generated();
        self.open_drop_box();
        self.refresh_pending_saves();
        self.start_sync();
        self.start_leak_watch();
        self.keep_secret_key();
        let id = self.app().get_vault_id().to_string();
        self.tell_failed_unlocks(&id);
        self.tell_locked_fills();
        self.load_each_use(&id);
    }

    /// Keeps the Secret Key the vault just opened with on this computer, in the strongest form
    /// it can (`secret_store::settle`): under the security chip, checked, whether it was typed
    /// from the kit or kept the older way; Settings → Security then says how. Off the UI thread:
    /// the chip makes its key the first time.
    fn keep_secret_key(&self) {
        let app = self.app();
        app.set_secret_key_kept(0);
        // A second copy for the thread, still under the key shield (never the printed text).
        let copy = {
            let state = self.state.borrow();
            state
                .session
                .as_ref()
                .map(|session| (session.vault.id_hex(), session.secret_key.duplicate()))
        };
        let Some((id, key)) = copy else {
            return;
        };
        let ticket = self.job_ticket();
        let settle = move || secret_store::settle(&id, &key).map_err(|err| format!("{err:#}"));
        let runner = self.state.borrow().runner;
        match runner {
            Runner::Inline => self.secret_key_kept(settle(), &ticket),
            Runner::Thread => {
                std::thread::spawn(move || {
                    let kept = settle();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
                            controller.secret_key_kept(kept, &ticket);
                        }
                    });
                });
            }
        }
    }

    fn secret_key_kept(&self, kept: Result<Kept, String>, ticket: &JobTicket) {
        let current = {
            let state = self.state.borrow();
            state.vault_open
                && ticket.epoch == state.session_epoch
                && same_path(&ticket.path, &state.path)
        };
        if !current {
            return;
        }
        let app = self.app();
        match kept {
            Ok(Kept::Chip) => app.set_secret_key_kept(1),
            Ok(Kept::System) => app.set_secret_key_kept(2),
            Err(detail) => self.notify_long(notice::SECRET_KEY_NOT_KEPT, &detail),
        }
    }

    /// The headless test's stand-in for a slow item check: the open vault is taken by a
    /// "job", the vault is locked meanwhile, and the job then comes back with it.
    #[cfg(test)]
    pub(crate) fn lock_while_a_job_holds_the_vault(&self) {
        let ticket = self.job_ticket();
        let session = self
            .state
            .borrow_mut()
            .session
            .take()
            .expect("an open vault");
        self.lock();
        self.finish_job(
            JobResult::ItemUnlocked {
                session,
                upgraded: false,
                then: AfterUnlock::Show,
                hello: false,
            },
            &ticket,
        );
    }

    /// The same with the notification area's "Lock now", asked while the job holds the
    /// vault; `while_held` sees the tray's status meanwhile (locked?).
    #[cfg(test)]
    pub(crate) fn tray_lock_while_a_job_holds_the_vault(&self, while_held: impl FnOnce(bool)) {
        let ticket = self.job_ticket();
        let session = self
            .state
            .borrow_mut()
            .session
            .take()
            .expect("an open vault");
        while_held(Self::tray_status().expect("installed").0);
        Self::tray_action(TrayAction::Lock);
        self.finish_job(
            JobResult::ItemUnlocked {
                session,
                upgraded: false,
                then: AfterUnlock::Show,
                hello: false,
            },
            &ticket,
        );
    }

    /// An unlock of the open vault's file (its session, as the job would hand it back) that
    /// finishes only after the person chose `other` meanwhile, from the lock screen.
    #[cfg(test)]
    pub(crate) fn unlock_finishes_after_switching_to(&self, other: PathBuf) {
        let session = self
            .state
            .borrow_mut()
            .session
            .take()
            .expect("an open vault");
        self.lock();
        // The unlock starts on this vault's lock screen...
        let ticket = self.job_ticket();
        // ...and while it runs, another vault is chosen.
        self.switch_vault(other);
        self.finish_job(
            JobResult::Unlocked {
                session,
                typed_secret_key: false,
                used_parts: false,
                seconds: Some(0.1),
            },
            &ticket,
        );
    }

    /// Whether Restart (after an update) was chosen, in tests.
    #[cfg(test)]
    pub(crate) fn restarted(&self) -> bool {
        self.state.borrow().restarted
    }

    /// The generator's current result as Rust holds it (for the headless test).
    #[cfg(test)]
    pub(crate) fn generated_result(&self) -> Option<String> {
        self.state
            .borrow()
            .generated
            .as_ref()
            .map(|value| value.as_str().to_owned())
    }

    /// How many items wait to be sealed under the item lock (for the headless test).
    #[cfg(test)]
    pub(crate) fn pending_seal(&self) -> Option<usize> {
        self.state
            .borrow()
            .session
            .as_ref()
            .and_then(|s| s.vault.pending_seal().ok())
    }

    /// What the notification area icon's menu shows: whether the vault is locked, its name,
    /// the minutes left before the auto-lock, and whether the app is dark.
    ///
    /// Open while a background job holds the vault (a Windows Hello prompt for a locked item,
    /// say): it comes back open, so "Lock now" must stay there to stop that.
    pub fn tray_status() -> Option<(bool, String, i32, bool)> {
        let controller = CURRENT.with(|c| c.borrow().upgrade())?;
        let state = controller.state.borrow();
        let name = state.session.as_ref().map_or_else(
            || controller.app().get_vault_name().to_string(),
            |s| s.vault.settings().name.clone(),
        );
        Some((
            !state.vault_open,
            name,
            controller.minutes_left().max(1),
            controller.app().global::<Theme>().get_dark(),
        ))
    }

    /// Windows locked the session, switched user, is signing out or suspending: the vault
    /// locks (Settings → Security, on by default). Also while a job holds it, as the tray's
    /// Lock does. Before a sleep or hibernation, or a sign-out, what is filled while locked goes
    /// too, like the vault's keys: memory may be written to the hibernation file.
    pub fn windows_session_ended(event: vault_platform::session_watch::SessionEvent) {
        if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
            controller.session_event(event);
        }
    }

    /// [`Controller::windows_session_ended`], on this window.
    pub(crate) fn session_event(&self, event: vault_platform::session_watch::SessionEvent) {
        use vault_platform::session_watch::SessionEvent;
        // Windows shows the window's last frame when the session comes back: none shows a
        // secret, whether the vault locks or not.
        self.leaving_screen();
        let lock = {
            let state = self.state.borrow();
            state.settings.lock_with_windows && state.vault_open
        };
        let away = matches!(event, SessionEvent::Suspending | SessionEvent::SigningOut);
        if away {
            self.drop_locked_fill();
        }
        if lock {
            self.lock();
        }
        if away {
            // (`lock` takes it again from an open vault when none is kept.)
            self.drop_locked_fill();
        }
    }

    /// The start at sign-in pointed at `before` and now starts this copy: a moved or newer
    /// copy of the app, or another program put there, so the person is told which.
    pub fn sign_in_start_moved(before: &str) {
        if let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) {
            controller.notify(notice::SIGN_IN_START_MOVED, before);
        }
    }

    /// What the notification area icon's menu asks for.
    pub fn tray_action(action: TrayAction) {
        let Some(controller) = CURRENT.with(|c| c.borrow().upgrade()) else {
            return;
        };
        match action {
            TrayAction::Open => controller.show_from_tray(),
            TrayAction::Lock => {
                // Also while a job holds the vault: its result is then dropped (`finish_job`).
                if controller.state.borrow().vault_open {
                    controller.lock();
                }
            }
            TrayAction::Quit => {
                let _ = slint::quit_event_loop();
            }
        }
    }

    /// The window's close button. Returns whether the app keeps running in the notification
    /// area (the window is then hidden); otherwise it quits.
    pub fn close_to_tray(&self, tray: bool) -> bool {
        if !(tray && self.state.borrow().settings.close_to_tray) {
            return false;
        }
        // Nothing to draw while hidden: the per-second timers stop, and a password shown
        // on screen is hidden again.
        self.timers.totp.stop();
        self.timers.auth.stop();
        // Its last frame, shown again when it comes back, holds no secret (main.rs hides the
        // window once that frame is drawn).
        self.leaving_screen();
        // Settings → Security: hidden in the notification area, the vault locks too.
        let lock = {
            let state = self.state.borrow();
            state.settings.lock_on_tray && state.vault_open
        };
        if lock {
            self.lock();
        }
        true
    }

    /// Another window took the focus: a password or hidden field shown hides again, unless
    /// Settings → Security keeps it.
    pub(crate) fn window_left(&self) {
        if self.state.borrow().settings.conceal_on_blur {
            self.conceal();
        }
    }

    /// Whether a start at sign-in waits in the notification area (Settings → Appearance).
    pub fn starts_in_tray(&self) -> bool {
        self.state.borrow().settings.start_in_tray
    }

    /// Whether Windows starts the app at sign-in. Windows keeps that (`autostart.rs`), so an
    /// entry turned off in Task Manager shows as off; headless tests keep it in memory.
    fn starts_at_sign_in(&self) -> bool {
        let state = self.state.borrow();
        if state.runner == Runner::Inline {
            state.sign_in_start
        } else {
            vault_platform::autostart::is_on()
        }
    }

    /// Settings → Appearance → "Open when I sign in to Windows". The check then shows what
    /// Windows will do, also when it refused.
    fn set_start_at_sign_in(&self, on: bool) {
        let done = if self.state.borrow().runner == Runner::Inline {
            self.state.borrow_mut().sign_in_start = on;
            Ok(())
        } else {
            std::env::current_exe()
                .map_err(anyhow::Error::from)
                .and_then(|exe| vault_platform::autostart::set(&exe, on))
        };
        match done {
            Ok(()) => self.set_error(error::NONE, ""),
            Err(err) => self.set_error(error::SIGN_IN_START, &err.to_string()),
        }
        self.app().set_start_at_sign_in(self.starts_at_sign_in());
    }

    /// Shows the window again, as it was.
    fn show_from_tray(&self) {
        let app = self.app();
        let _ = app.show();
        if self.state.borrow().session.is_some() {
            match app.get_panel() {
                Panel::Detail => self.show_detail(),
                Panel::Authenticator => self.open_authenticator(),
                _ => {}
            }
        }
        self.bring_to_front();
    }

    fn lock(&self) {
        // What is filled while locked comes from the vault as it is now: kept current after
        // each save, and taken again here when none is kept (dropped for a sleep while the
        // vault stayed open, say).
        if self.state.borrow().locked_fill.is_none() {
            self.refresh_locked_fill();
        }
        self.keep_locked_notice_icons();
        self.stop_sync();
        self.reset_browser_session();
        // Programs waiting for an SSH signature are refused, and approvals end.
        self.agent_refuse_all();
        self.autotype_cancel();
        self.cli_forget();
        self.ai_on_lock();
        self.app().set_settings_dialog(dialog::NONE);
        self.app().set_export_asking(false);
        self.stop_lock_warning();
        self.lock_deadline.set(None);
        for timer in [
            &self.timers.reveal,
            &self.timers.auto_lock,
            &self.timers.totp,
            &self.timers.auth,
            &self.timers.relock,
            &self.timers.leak_watch,
        ] {
            timer.stop();
        }
        // A secret copied a moment ago leaves the clipboard with the vault (only if it is
        // still what the clipboard holds: anything copied since is left alone).
        self.timers.clipboard.stop();
        let copied = self.state.borrow_mut().copied.take();
        if let Some(value) = copied {
            clipboard::clear_if(&value);
        }
        self.state.borrow_mut().editor_generated = None;
        {
            // The lock screen asks for the keyfile again when the vault uses one.
            let keyfile = self.state.borrow().session.as_ref().map(|s| {
                let id = s.vault.id_hex();
                (
                    s.vault.needs_keyfile(),
                    vault_platform::keyfile::remembered_path(&id),
                )
            });
            if let Some((needed, path)) = keyfile {
                let app = self.app();
                app.set_needs_keyfile(needed);
                app.set_keyfile_path(SharedString::from(
                    path.filter(|_| needed)
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                ));
            }
        }
        {
            let mut state = self.state.borrow_mut();
            // A job still holding the open vault won't hand it back (`finish_job`).
            state.session_epoch = state.session_epoch.wrapping_add(1);
            state.vault_open = false;
            state.unsaved = false;
            state.session = None;
            state.pending = None;
            state.editor_start = None;
            state.id_layout = None;
            state.edit_fields.clear();
            state.bank_cards.clear();
            state.bank_link_rows.clear();
            state.card_account_rows.clear();
            state.card_account = None;
            state.card_account_page = None;
            state.bank_auto_name.clear();
            state.summaries.clear();
            state.summaries_stale = true;
            state.visible.clear();
            state.selected = None;
            state.detail_verified = None;
            state.detail_guard_only = false;
            state.setup_request = None;
            state.pending_secret_action = None;
            self.app().set_secret_prompt(false);
            state.confirm_pending = None;
            state.editing = None;
            state.generated = None;
            state.totp = None;
            state.auth.clear();
            state.codes_in_clear.clear();
            state.icons = IconCache::default();
            state.icon_images.clear();
            state.fetching_icons = None;
            state.health = None;
            state.health_key = None;
            state.reuse_filter.clear();
            state.leak_cache = Default::default();
            state.health_ids.clear();
            state.health_ignored = None;
            state.leaks.clear();
            state.history_shown = None;
            state.history_revealed.clear();
            state.import_include.clear();
            state.history = navigation::History::default();
            state.dialog_folder = None;
            state.generated_history = None;
            state.generated_shown = None;
            state.secrets_open = false;
            state.guard_attempts = 0;
        }
        self.clear_all_secrets();
        self.sync_guard_state();
        {
            let app = self.app();
            app.set_detail_history(ModelRc::default());
            app.set_detail_history_shown(false);
            app.set_health_rows(ModelRc::default());
            app.set_import_rows(ModelRc::default());
            app.set_leaks_checked(false);
            app.set_leaks_checking(false);
            app.set_leaks_cached(0);
            app.set_leaks_date(SharedString::new());
            app.set_vault_name(SharedString::new());
            app.set_vault_menu(false);
            app.set_alerts_panel(false);
            app.set_health_counts(ModelRc::from(Rc::new(VecModel::from(vec![0; 9]))));
            app.set_health_total(-1);
            app.set_confirm_kind(confirm::kind::NONE);
            app.set_folder_dialog(-1);
            app.set_pairing_code(SharedString::new());
            app.set_can_go_back(false);
            app.set_can_go_forward(false);
        }
        files::wipe_print_dir();
        self.state.borrow_mut().pending_import = None;
        self.close_pending_saves();
        self.app().set_pending_save_count(0);
        self.app().set_pending_save_rows(ModelRc::default());
        self.app().set_import_stage(0);
        self.items.set_vec(Vec::new());
        let app = self.app();
        app.set_selected(-1);
        app.set_has_selection(false);
        app.set_revealed_password(SharedString::new());
        app.set_detail_notes(SharedString::new());
        app.set_detail_bank_slip(Default::default());
        app.set_detail_bank_blocks(Default::default());
        app.set_detail_bank_cards(Default::default());
        app.set_detail_bank_account_rows(Default::default());
        app.set_detail_bank_number_rows(Default::default());
        app.set_detail_bank_secret_rows(Default::default());
        app.set_detail_bank_link_rows(Default::default());
        app.set_detail_card_account(Default::default());
        app.set_detail_card_account_line(Default::default());
        app.set_detail_id_documents(Default::default());
        app.set_detail_id_others(Default::default());
        app.set_detail_bank_linking(false);
        clear_editor_extras(&app);
        app.set_detail_fields(ModelRc::default());
        app.set_detail_urls(ModelRc::default());
        app.set_detail_apps(ModelRc::default());
        app.set_totp_code(SharedString::new());
        app.set_gen_result(SharedString::new());
        app.set_editor_password_shown(SharedString::new());
        hide_kit_keys(&app);
        clear_kit_parts(&app);
        app.set_ed_title(SharedString::new());
        app.set_ed_username(SharedString::new());
        app.set_ed_url(SharedString::new());
        app.set_ed_apps(ModelRc::default());
        app.set_ed_new_app(SharedString::new());
        app.set_ed_adding_app(false);
        app.set_ed_notes(SharedString::new());
        app.set_ed_recovery_codes(SharedString::new());
        app.set_ed_card_number(SharedString::new());
        app.set_ed_card_expiry(SharedString::new());
        app.set_ed_card_code(SharedString::new());
        app.set_detail_codes(ModelRc::default());
        app.set_auth_rows(ModelRc::default());
        app.set_auth_search(SharedString::new());
        app.set_folders(ModelRc::default());
        app.set_folder_name(SharedString::new());
        app.set_search_text(SharedString::new());
        app.set_panel(Panel::Detail);
        self.show_screen(Screen::Unlock);
        // What key work left on this thread's stack (unlocking, reading items) goes too.
        vault_core::memory::clear_stack();
    }

    fn touch_activity(&self) {
        if self.state.borrow().session.is_some() {
            self.restart_auto_lock();
        }
    }

    fn restart_auto_lock(&self) {
        let total = u64::from(self.state.borrow().settings.auto_lock_minutes.max(1)) * 60;
        self.stop_lock_warning();
        let weak = self.weak();
        self.timers.auto_lock.start(
            TimerMode::SingleShot,
            Duration::from_secs(total),
            move || {
                if let Some(controller) = weak.upgrade() {
                    controller.lock();
                }
            },
        );
        // The last minute (half of a one-minute wait) is counted down in the corner.
        let lead = view::lock_warning_lead(total);
        let deadline = std::time::Instant::now() + Duration::from_secs(total);
        self.lock_deadline.set(Some(deadline));
        let weak = self.weak();
        self.timers.lock_warning.start(
            TimerMode::SingleShot,
            Duration::from_secs(total - lead),
            move || {
                if let Some(controller) = weak.upgrade() {
                    controller.start_lock_countdown(deadline);
                }
            },
        );
    }

    fn start_lock_countdown(&self, deadline: std::time::Instant) {
        let tick = {
            let weak = self.weak();
            move || {
                if let Some(controller) = weak.upgrade() {
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    let seconds = i32::try_from(left.as_secs().saturating_add(1)).unwrap_or(1);
                    controller.app().set_lock_warning_seconds(seconds);
                }
            }
        };
        tick();
        self.timers
            .lock_countdown
            .start(TimerMode::Repeated, Duration::from_millis(500), tick);
    }

    /// Whole minutes (rounded up) before the auto-lock; 0 when locked.
    fn minutes_left(&self) -> i32 {
        let left = self.lock_deadline.get().map_or(Duration::ZERO, |deadline| {
            deadline.saturating_duration_since(std::time::Instant::now())
        });
        i32::try_from(left.as_secs().div_ceil(60)).unwrap_or(0)
    }

    fn stop_lock_warning(&self) {
        self.timers.lock_warning.stop();
        self.timers.lock_countdown.stop();
        self.app().set_lock_warning_seconds(0);
    }

    // -----------------------------------------------------------------------------------------
    // List and detail
    // -----------------------------------------------------------------------------------------

    fn refresh_list(&self) {
        let app = self.app();
        let category = app.get_category();
        let query = app.get_search_text().to_string();
        // Decrypting every item is the expensive part; it only happens after a change, not on
        // every keystroke in the search box.
        if self.state.borrow().summaries_stale {
            let fresh = self
                .state
                .borrow()
                .session
                .as_ref()
                .map(|s| s.vault.summaries());
            match fresh {
                Some(Ok(fresh)) => {
                    let mut state = self.state.borrow_mut();
                    state.summaries = fresh;
                    state.summaries_stale = false;
                }
                Some(Err(err)) => {
                    let (code, detail) = self.core_error(&err);
                    self.set_error(code, &detail);
                    return;
                }
                None => return,
            }
        }
        let summaries = std::mem::take(&mut self.state.borrow_mut().summaries);

        // Folders: the index shows each with its count; category 100 + n browses folder n.
        let folders: Vec<(FolderId, String, String, u8, String)> = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|s| {
                s.vault
                    .folders()
                    .iter()
                    .map(|f| {
                        (
                            f.id,
                            f.name.clone(),
                            f.icon.clone(),
                            f.color,
                            f.icon_url.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut category = category;
        let mut browsing = None;
        if category >= FOLDER_CATEGORY {
            match usize::try_from(category - FOLDER_CATEGORY)
                .ok()
                .and_then(|i| folders.get(i))
            {
                Some((id, name, icon, color, link)) => {
                    browsing = Some((*id, name.clone()));
                    app.set_folder_icon(SharedString::from(icon.as_str()));
                    app.set_folder_color(i32::from(*color));
                    let picture = self.folder_picture(link);
                    app.set_folder_has_image(picture.is_some());
                    app.set_folder_image(picture.unwrap_or_default());
                }
                None => {
                    category = 0;
                    app.set_category(0);
                }
            }
        }
        let folder_rows: Vec<FolderRow> = folders
            .iter()
            .map(|(id, name, icon, color, link)| {
                let picture = self.folder_picture(link);
                FolderRow {
                    has_image: picture.is_some(),
                    image: picture.unwrap_or_default(),
                    icon: SharedString::from(icon.as_str()),
                    color: i32::from(*color),
                    name: SharedString::from(name.as_str()),
                    count: i32::try_from(
                        summaries.iter().filter(|s| s.folder == Some(*id)).count(),
                    )
                    .unwrap_or(0),
                }
            })
            .collect();
        app.set_folders(ModelRc::from(Rc::new(VecModel::from(folder_rows))));
        app.set_folder_name(SharedString::from(
            browsing
                .as_ref()
                .map(|(_, name)| name.as_str())
                .unwrap_or_default(),
        ));

        let (mut visible, counts) =
            view::filter(&summaries, category, browsing.map(|(id, _)| id), &query);
        let reuse_filter = category == view::CATEGORY_REUSED_PASSWORD;
        app.set_reuse_filter_active(reuse_filter);
        if reuse_filter {
            let state = self.state.borrow();
            if let Some(session) = state.session.as_ref() {
                visible.retain(|&index| {
                    let id = &summaries[index].id;
                    state
                        .reuse_filter
                        .get(id)
                        .is_some_and(|stamp| session.vault.item_stamp(id).as_ref() == Some(stamp))
                });
            }
        }
        let hide_all = self
            .state
            .borrow()
            .session
            .as_ref()
            .is_some_and(|s| s.vault.settings().lock_every_item);
        let guard_open = self.state.borrow().secrets_open;
        let rows: Vec<ItemRow> = visible
            .iter()
            .map(|&i| {
                let s = &summaries[i];
                let visual = self.icon_for_summary(s);
                ItemRow {
                    title: SharedString::from(s.title.as_str()),
                    subtitle: if !guard_open
                        && (hide_all
                            || s.reprompt
                            || s.kind == ItemKind::BankAccount
                            || (s.kind == ItemKind::Login
                                && vault_core::bank::bank_of_site(&s.url).is_some()))
                    {
                        SharedString::new()
                    } else {
                        SharedString::from(view::subtitle(s))
                    },
                    kind: view::kind_to_int(s.kind),
                    favorite: s.favorite,
                    icon: visual.image,
                    has_icon: visual.has_image,
                    initial: visual.initial,
                    tint: visual.tint,
                    brand: view::brand_mark(s.card_brand),
                    glyph: visual.glyph,
                    glyph_color: visual.glyph_color,
                    glyph_bg: visual.glyph_bg,
                }
            })
            .collect();
        let ids: Vec<ItemId> = visible.iter().map(|&i| summaries[i].id).collect();
        let selected_index = {
            let mut state = self.state.borrow_mut();
            state.visible = ids;
            state.summaries = summaries;
            state
                .selected
                .and_then(|id| state.visible.iter().position(|v| *v == id))
                .map_or(-1, |i| i as i32)
        };
        self.items.set_vec(rows);
        app.set_counts(ModelRc::from(Rc::new(VecModel::from(counts.to_vec()))));
        // Items in use: the trash, the archive and templates have their own lists.
        let in_use = self
            .state
            .borrow()
            .summaries
            .iter()
            .filter(|s| s.is_active())
            .count();
        app.set_total_items(i32::try_from(in_use).unwrap_or(i32::MAX));
        app.set_totp_count(
            i32::try_from(
                self.state
                    .borrow()
                    .summaries
                    .iter()
                    .filter(|s| s.has_totp && s.is_active())
                    .count(),
            )
            .unwrap_or(0),
        );
        app.set_selected(selected_index);
        let stale = std::mem::take(&mut self.state.borrow_mut().health_stale);
        if stale {
            self.refresh_health();
        }
    }

    fn select_category(&self, category: i32) {
        let app = self.app();
        app.set_category(category);
        if matches!(
            app.get_panel(),
            Panel::Generator
                | Panel::Settings
                | Panel::Kit
                | Panel::Health
                | Panel::Transfer
                | Panel::Authenticator
        ) {
            app.set_panel(Panel::Detail);
        }
        self.refresh_list();
    }

    fn select(&self, index: i32) {
        let id = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().visible.get(i).copied());
        let Some(id) = id else { return };
        self.begin_detail_visit();
        {
            let mut state = self.state.borrow_mut();
            state.selected = Some(id);
            state.editing = None;
        }
        let app = self.app();
        app.set_selected(index);
        app.set_editing_item(false);
        app.set_panel(Panel::Detail);
        self.show_detail();
    }

    /// The selected item, for showing or copying its secrets and for changing it. `None` while
    /// a guarded item still waits for its check, so nothing reaches the secrets by another
    /// route (the right-click menu, a shortcut).
    fn selected_item(&self) -> Option<(ItemId, ItemData)> {
        let (id, item) = self.selected_item_raw()?;
        (!self.detail_locked(id, &item)).then_some((id, item))
    }

    fn selected_item_raw(&self) -> Option<(ItemId, ItemData)> {
        let state = self.state.borrow();
        let id = state.selected?;
        let item = state.session.as_ref()?.vault.get_item(&id).ok()?;
        Some((id, item))
    }

    fn show_detail(&self) {
        let app = self.app();
        self.conceal();
        self.timers.totp.stop();
        app.set_notes_shown(false);
        app.set_detail_open_version(-1);
        app.set_confirming_delete(false);
        app.set_detail_locked(false);
        let Some((id, mut item)) = self.selected_item_raw() else {
            app.set_has_selection(false);
            app.set_detail_id_documents(Default::default());
            self.state.borrow_mut().totp = None;
            self.state.borrow_mut().codes_shown = None;
            app.set_detail_codes(ModelRc::default());
            return;
        };
        // Guarded and not opened yet: the page shows who the account is (title, username,
        // website, plain fields, notes) and nothing secret leaves Rust.
        let locked = self.detail_locked(id, &item);
        let private_detail = self.whole_item(&item);
        // The menu offers what the item holds, locked or not; a locked item's entries ask
        // its check first (Windows Hello, else the lock's PIN or password).
        let sealed = item.sealed.as_ref();
        app.set_detail_menu_username(!item.username.is_empty());
        app.set_detail_menu_password(
            !item.password.is_empty() || sealed.is_some_and(|sealed| sealed.has_password),
        );
        app.set_detail_menu_totp(
            !item.totp.is_empty() || sealed.is_some_and(|sealed| sealed.has_totp),
        );
        if locked && private_detail {
            let mut header = ItemData::new(item.kind, &item.title);
            header.icon_url = std::mem::take(&mut item.icon_url);
            header.favorite = item.favorite;
            header.trashed_at = item.trashed_at;
            header.archived = item.archived;
            item = header;
        }
        app.set_detail_locked(locked);
        app.set_detail_fresh_check(locked && private_detail);
        self.sync_guard_state();
        app.set_detail_guarded_open(
            !locked
                && (private_detail
                    || self
                        .state
                        .borrow()
                        .session
                        .as_ref()
                        .is_some_and(|s| s.vault.guards(&item))),
        );
        app.set_detail_check(
            self.state
                .borrow()
                .session
                .as_ref()
                .map_or(0, |s| protection::check_code(s.vault.item_guard().check)),
        );
        if locked {
            self.clear_secret(field::REPROMPT);
        }
        app.set_has_selection(true);
        app.set_detail_item_key(id.to_hex().into());
        app.set_detail_title(SharedString::from(item.title.as_str()));
        app.set_detail_kind(view::kind_to_int(item.kind));
        self.apply_detail_icon(&item);
        app.set_detail_favorite(item.favorite);
        app.set_detail_username(SharedString::from(item.username.as_str()));
        app.set_detail_has_password(
            !item.password.is_empty()
                || item
                    .sealed
                    .as_ref()
                    .is_some_and(|sealed| sealed.has_password),
        );
        // An AI agent's change of password not settled yet (its "Pending password" field).
        app.set_detail_pending_change(!locked && ai_agents::pending_of(&item).is_some());
        // A secure note's text is its secret.
        let notes_hidden = locked && item.kind == ItemKind::SecureNote;
        // Line breaks as typed, whatever the file or the import wrote them as.
        app.set_detail_notes(SharedString::from(if notes_hidden {
            String::new()
        } else {
            view::plain_line_breaks(&item.notes)
        }));
        // An Android app's address is no website: it has rows of its own.
        let urls: Vec<SharedString> = view::web_urls(&item.urls)
            .into_iter()
            .map(|u| SharedString::from(u.as_str()))
            .collect();
        app.set_detail_urls(ModelRc::from(Rc::new(VecModel::from(urls))));
        app.set_detail_apps(editor::app_rows(&item.urls, |url| {
            self.cached_app_icon(url)
        }));
        // Not for a template: it is never filled or changed on a site.
        // Only where the bundled lists know the site's change-password page: a guess at its
        // `/.well-known/change-password` leads nowhere on most sites.
        app.set_detail_can_change(
            item.kind == ItemKind::Login
                && !item.template
                && item
                    .urls
                    .iter()
                    .any(|url| vault_browser::resources::change_page_listed(url)),
        );
        let rows = |fields: Vec<view::FieldView>| -> ModelRc<DetailField> {
            let rows: Vec<DetailField> = fields
                .into_iter()
                .map(|f| DetailField {
                    label: SharedString::from(f.label),
                    value: if f.sensitive && f.hideable {
                        let length = if item.is_locked() {
                            self.state
                                .borrow()
                                .session
                                .as_ref()
                                .and_then(|s| s.vault.display_hints(&id))
                                .and_then(|h| h.field_length(f.index))
                                .map(|n| n as usize)
                        } else {
                            item.custom_fields
                                .get(f.index)
                                .map(|f| f.value.chars().count())
                        };
                        "•".repeat(length.unwrap_or(4)).into()
                    } else {
                        f.value.into()
                    },
                    sensitive: f.sensitive,
                    index: i32::try_from(f.index).unwrap_or(-1),
                    warning: f.warning,
                    icon: SharedString::from(f.icon),
                    hideable: f.hideable,
                    code: f.code,
                    heading: f.heading,
                    note: SharedString::from(f.note),
                })
                .collect();
            ModelRc::from(Rc::new(VecModel::from(rows)))
        };
        app.set_detail_fields(rows(view::detail_fields(&item, view::now_month_year())));
        // An identity's page in boxes; a card's face and rows.
        let mut identity = match item.kind {
            ItemKind::Identity => view::identity_page(&item),
            // A card's other fields, under its rows.
            ItemKind::Card => view::IdentityPage {
                others: view::detail_fields(&item, view::now_month_year())
                    .into_iter()
                    .filter(|f| f.code >= 0)
                    .collect(),
                ..view::IdentityPage::default()
            },
            _ => view::IdentityPage::default(),
        };
        app.set_detail_id_person(rows(identity.person));
        app.set_detail_id_contact(rows(identity.contact));
        if !identity.documents.is_empty()
            && let Some((_, authorized)) = self.selected_item()
        {
            let hidden = vault_core::identity::hidden_details(&authorized);
            for row in &mut identity.documents {
                let Some(place) = usize::try_from(row.code - 1).ok() else {
                    continue;
                };
                if vault_core::identity::FIELDS
                    .get(place)
                    .is_some_and(|(_, number)| *number)
                    && !hidden[place]
                    && let Some(field) = authorized.custom_fields.get(row.index)
                {
                    // Keep the protected text renderer even when a number is visible by default.
                    row.hideable = false;
                    row.value.clone_from(&field.value);
                }
            }
        }
        app.set_detail_id_documents(rows(identity.documents));
        app.set_detail_id_others(rows(identity.others));
        app.set_detail_id_address(SharedString::from(identity.address));
        let card = if item.kind == ItemKind::Card {
            view::card_page(&item, view::now_month_year())
        } else {
            view::CardPage::default()
        };
        let place = |index: Option<usize>| index.and_then(|i| i32::try_from(i).ok()).unwrap_or(-1);
        app.set_detail_card_number_index(place(card.number_index));
        app.set_detail_card_code_index(place(
            item.custom_fields
                .iter()
                .position(|f| f.name.eq_ignore_ascii_case(card::SECURITY_CODE)),
        ));
        app.set_detail_card_masked(SharedString::from(card.masked));
        app.set_detail_card_expiry(SharedString::from(card.expiry));
        app.set_detail_card_expired(card.expired);
        app.set_detail_card_expiring(card.expiring);
        let state = self.state.borrow();
        let hints = state
            .session
            .as_ref()
            .and_then(|s| s.vault.display_hints(&id));
        let mask = |length: Option<usize>| "•".repeat(length.unwrap_or(4));
        let password_len = if item.is_locked() {
            hints.map(|h| h.password_length as usize)
        } else {
            Some(item.password.chars().count())
        };
        app.set_detail_password_mask(if locked && private_detail {
            SharedString::new()
        } else {
            mask(password_len).into()
        });
        let cvv_index = item
            .custom_fields
            .iter()
            .position(|f| f.name.eq_ignore_ascii_case(card::SECURITY_CODE));
        app.set_detail_code_mask(
            mask(cvv_index.and_then(|i| {
                if item.is_locked() {
                    hints.and_then(|h| h.field_length(i)).map(|n| n as usize)
                } else {
                    Some(item.custom_fields[i].value.chars().count())
                }
            }))
            .into(),
        );
        drop(state);
        // An SSH key's `ssh` command; whose documents an identity's are; when it last changed.
        let field_of = |name: &str| {
            item.custom_fields
                .iter()
                .find(|f| f.name == name)
                .map(|f| f.value.clone())
                .unwrap_or_default()
        };
        app.set_detail_ssh_command(SharedString::from(if item.kind == ItemKind::SshKey {
            vault_core::ssh::command(
                &item.username,
                &field_of(vault_core::ssh::HOST_FIELD),
                &field_of(vault_core::ssh::PORT_FIELD),
            )
        } else {
            String::new()
        }));
        app.set_detail_documents_br(
            (item.kind == ItemKind::Identity
                && vault_core::identity::get(&item, vault_core::identity::DOCUMENTS_OF) == "BR")
                || (item.kind == ItemKind::BankAccount && vault_core::bank::is_brazilian(&item)),
        );
        self.show_bank_detail(id, &item, locked);
        let (unit, amount) = view::ago(item.updated_at, view::now_unix());
        app.set_detail_updated_unit(unit);
        app.set_detail_updated_amount(amount);
        app.set_detail_folder(SharedString::from(
            item.folder
                .and_then(|folder| self.folder_name(&folder))
                .unwrap_or_default(),
        ));
        self.show_detail_state(&item, locked);
        let codes = if locked { 0 } else { item.recovery_codes.len() };
        app.set_detail_codes_total(i32::try_from(codes).unwrap_or(0));
        self.show_detail_files(&item, locked);
        app.set_detail_codes_left(i32::try_from(item.recovery_codes_left()).unwrap_or(0));
        if !locked && self.state.borrow().codes_shown == Some(id) {
            self.fill_codes(&item);
        } else {
            self.state.borrow_mut().codes_shown = None;
            app.set_detail_codes(ModelRc::default());
        }

        if locked {
            app.set_detail_history_count(0);
            app.set_detail_brand(0);
            let bits = if item.kind == ItemKind::Login {
                self.state
                    .borrow()
                    .session
                    .as_ref()
                    .and_then(|session| health_cache::strength(&session.vault, id))
            } else {
                None
            };
            app.set_detail_strength_bits(bits.unwrap_or(-1));
            app.set_detail_weakness(0);
            app.set_detail_reused_by(0);
        } else {
            self.show_password_details(id, &item);
        }
        let totp = (!locked && !item.totp.is_empty())
            .then(|| Totp::parse(&item.totp).ok())
            .flatten();
        self.state.borrow_mut().totp = totp;
        self.tick_totp();
        if locked
            && !private_detail
            && (item.sealed.as_ref().is_some_and(|sealed| sealed.has_totp) || !item.totp.is_empty())
        {
            app.set_totp_code("••• •••".into());
            let period = self
                .state
                .borrow()
                .session
                .as_ref()
                .and_then(|s| s.vault.display_hints(&id))
                .and_then(|h| h.period)
                .and_then(|p| i32::try_from(p).ok())
                .unwrap_or(0);
            app.set_totp_period(period);
            if period > 0 {
                let tick = |c: &Controller| {
                    let p = i64::from(c.app().get_totp_period());
                    if p <= 0 {
                        return false;
                    }
                    c.app()
                        .set_totp_left((p - view::now_unix().rem_euclid(p)) as i32);
                    true
                };
                tick(self);
                self.every_second(|c| &c.timers.totp, tick);
            }
            app.set_detail_code_shown(false);
        }
        if self.state.borrow().totp.is_some() {
            self.every_second(
                |c| &c.timers.totp,
                |c| {
                    c.tick_totp();
                    true
                },
            );
        }
    }

    /// What format v11 adds to the item page: the trash, the archive, templates, kept out of
    /// the browser, tags, expiry, and the earlier versions (none while locked: they are
    /// sealed with the secrets).
    fn show_detail_state(&self, item: &ItemData, locked: bool) {
        let app = self.app();
        app.set_detail_trashed(item.trashed_at != 0);
        app.set_detail_archived(item.archived);
        app.set_detail_template(item.template);
        app.set_detail_no_browser(item.is_critical());
        app.set_detail_critical(item.is_critical());
        app.set_detail_tags(SharedString::from(item.tags.join(", ")));
        app.set_detail_tag_list(ModelRc::from(Rc::new(VecModel::from(view::tag_chips(
            &item.tags,
        )))));
        let code_shown = {
            let state = self.state.borrow();
            state
                .selected
                .is_some_and(|id| state.codes_in_clear.contains(&id))
        };
        app.set_detail_code_shown(code_shown);
        app.set_detail_expires(if item.expires_at == 0 {
            SharedString::new()
        } else {
            SharedString::from(view::date(item.expires_at))
        });
        app.set_detail_expired(item.expires_at != 0 && item.expires_at <= view::now_unix());
        let versions: Vec<VersionRow> = if locked {
            Vec::new()
        } else {
            self.version_rows(item)
        };
        if versions.is_empty() {
            app.set_detail_versions_shown(false);
        }
        app.set_detail_versions(ModelRc::from(Rc::new(VecModel::from(versions))));
    }

    /// Each earlier version: what the change that replaced it altered (against the next
    /// version, or the item as it is now), whether it holds what the item holds now (nothing
    /// to restore then), and its values, each marked when the item holds something else now.
    /// A secret value is filled only while its eye shows it (`reveal_version_value`).
    fn version_rows(&self, item: &ItemData) -> Vec<VersionRow> {
        let app = self.app();
        let shown = (app.get_revealed_version(), app.get_revealed_version_value());
        let offset = vault_platform::locale::utc_offset_minutes();
        item.versions
            .iter()
            .enumerate()
            .map(|(i, version)| {
                let after = item.versions.get(i + 1).map_or(item, |next| &next.item);
                let changes = view::version_changes(&version.item, after);
                let values: Vec<crate::ui::VersionValue> =
                    view::version_values(&version.item, item)
                        .into_iter()
                        .enumerate()
                        .map(|(j, value)| {
                            let visible = !value.secret
                                || (usize::try_from(shown.0) == Ok(i)
                                    && usize::try_from(shown.1) == Ok(j));
                            crate::ui::VersionValue {
                                code: value.code,
                                name: SharedString::from(value.name.as_str()),
                                value: if visible {
                                    SharedString::from(value.value.as_str())
                                } else {
                                    SharedString::new()
                                },
                                secret: value.secret,
                                differs: value.differs,
                            }
                        })
                        .collect();
                VersionRow {
                    date: SharedString::from(view::date_time(version.saved_at, offset)),
                    changes: ModelRc::from(Rc::new(VecModel::from(changes))),
                    same: !version.item.contents_differ(item),
                    values: ModelRc::from(Rc::new(VecModel::from(values))),
                }
            })
            .collect()
    }

    /// Shows one secret value of an earlier version (or hides it again), as a password's eye:
    /// behind the item lock's check, for the reveal's countdown, one secret at a time.
    fn reveal_version_value(&self, version: i32, value: i32) {
        let app = self.app();
        let again =
            app.get_revealed_version() == version && app.get_revealed_version_value() == value;
        self.conceal();
        if again {
            return;
        }
        let Some((id, item)) = self.selected_item() else {
            return;
        };
        if self.history_value_is_setup_key(&item, version, value) {
            self.ask_setup_key(id, SetupAction::History { version, value }, &item.title);
            return;
        }
        self.show_version_value(&item, version, value);
    }

    fn show_version_value(&self, item: &ItemData, version: i32, value: i32) {
        let app = self.app();
        app.set_revealed_version(version);
        app.set_revealed_version_value(value);
        let rows = self.version_rows(item);
        app.set_detail_versions(ModelRc::from(Rc::new(VecModel::from(rows))));
        self.start_reveal_countdown();
        self.spend_when_hidden(self.selected_guarded());
    }

    fn tick_totp(&self) {
        let app = self.app();
        if app.get_panel() == Panel::Editor {
            self.tick_editor_code();
        }
        match self.state.borrow().totp.as_ref().map(Totp::now) {
            Some((code, left)) => {
                app.set_totp_code(SharedString::from(view::group_code(&code)));
                app.set_totp_left(i32::try_from(left).unwrap_or(0));
                let period = self.state.borrow().totp.as_ref().map_or(30, Totp::period);
                app.set_totp_period(i32::try_from(period).unwrap_or(30));
            }
            None => app.set_totp_code(SharedString::new()),
        }
    }

    fn reveal(&self) {
        // Hidden first: with one use, what was shown before closes the lock (and this asks).
        self.conceal();
        if self.request_selected_action(secret_action::DetailAction::Password) {
            return;
        }
        if !self.private_key_may(key_use::SHOW) {
            return;
        }
        let Some((_, item)) = self.selected_item() else {
            return;
        };
        let app = self.app();
        app.set_revealed_password(SharedString::from(item.password.as_str()));
        self.start_reveal_countdown();
        self.spend_when_hidden(self.selected_guarded());
    }

    /// Shows one hidden extra field (a hidden custom field, a card's number or security code),
    /// or hides it again when it is the one on screen. Only one secret is visible at a time.
    fn reveal_field(&self, index: i32) {
        let app = self.app();
        let hiding = app.get_revealed_field() == index;
        self.conceal();
        if hiding || self.request_selected_action(secret_action::DetailAction::Field(index)) {
            return;
        }
        let Some((_, item)) = self.selected_item() else {
            return;
        };
        let Some(field) = usize::try_from(index)
            .ok()
            .and_then(|i| item.custom_fields.get(i))
        else {
            return;
        };
        let shown = if item.kind == ItemKind::Card && field.name.eq_ignore_ascii_case(card::NUMBER)
        {
            card::group(&card::digits(&field.value))
        } else {
            field.value.clone()
        };
        app.set_revealed_field(index);
        app.set_revealed_field_value(SharedString::from(shown.as_str()));
        self.start_reveal_countdown();
        self.spend_when_hidden(self.selected_guarded());
    }

    fn start_reveal_countdown(&self) {
        let app = self.app();
        app.set_reveal_left(REVEAL_SECONDS);
        let weak = self.weak();
        self.timers
            .reveal
            .start(TimerMode::Repeated, Duration::from_secs(1), move || {
                if let Some(controller) = weak.upgrade() {
                    let app = controller.app();
                    let left = app.get_reveal_left() - 1;
                    if left <= 0 {
                        controller.conceal();
                    } else {
                        app.set_reveal_left(left);
                    }
                }
            });
    }

    fn conceal(&self) {
        let app = self.app();
        self.timers.reveal.stop();
        if app.get_panel() == Panel::Generator {
            let history_hidden = self.state.borrow_mut().generated_shown.take().is_some();
            if history_hidden {
                self.fill_generated_history();
            }
        }
        let codes_hidden = {
            let mut state = self.state.borrow_mut();
            let shown = !state.codes_in_clear.is_empty();
            state.codes_in_clear.clear();
            shown
        };
        if codes_hidden {
            app.set_detail_code_shown(false);
            if app.get_panel() == Panel::Authenticator {
                self.tick_auth();
            }
        }
        app.set_revealed_password(SharedString::new());
        app.set_revealed_field(-1);
        app.set_revealed_field_value(SharedString::new());
        app.set_reveal_left(0);
        // An earlier version's secret shown: its rows again, without it.
        if app.get_revealed_version() >= 0 {
            app.set_revealed_version(-1);
            app.set_revealed_version_value(-1);
            let rows = self
                .selected_item()
                .map(|(_, item)| self.version_rows(&item))
                .unwrap_or_default();
            app.set_detail_versions(ModelRc::from(Rc::new(VecModel::from(rows))));
        }
        // A locked item's secret was shown for its one use: hidden, the lock closes again.
        let spent = std::mem::take(&mut self.state.borrow_mut().spend_on_conceal);
        if spent && self.state.borrow().secrets_open {
            self.lock_secrets();
        }
    }

    /// Opens one of the selected item's websites in the default browser.
    fn open_url(&self, index: i32) {
        let Some((id, item)) = self.selected_item_raw() else {
            return;
        };
        if self.whole_item(&item) && self.detail_locked(id, &item) {
            return;
        }
        let websites = view::web_urls(&item.urls);
        let Some(url) = usize::try_from(index).ok().and_then(|i| websites.get(i)) else {
            return;
        };
        if let Err(err) = files::open_web_link(url) {
            self.notify_long(notice::LINK_FAILED, &format!("{url} ({err:#})"));
        }
    }

    pub(super) fn open_change_page(&self, site: &str) {
        let Some(page) = vault_browser::resources::change_password_url(site) else {
            return;
        };
        if let Err(err) = files::open_web_link(&page) {
            self.notify_long(notice::LINK_FAILED, &format!("{page} ({err:#})"));
        }
    }

    fn copy_url(&self, index: i32) {
        let Some((id, item)) = self.selected_item_raw() else {
            return;
        };
        if self.whole_item(&item) && self.detail_locked(id, &item) {
            return;
        }
        let websites = view::web_urls(&item.urls);
        if let Some(url) = usize::try_from(index).ok().and_then(|i| websites.get(i)) {
            self.copy(
                Zeroizing::new((*url).clone()),
                false,
                notice::WEBSITE_COPIED,
            );
        }
    }

    /// Copies the package name of one of the selected item's Android apps.
    fn copy_app(&self, index: i32) {
        let Some((id, item)) = self.selected_item_raw() else {
            return;
        };
        if self.whole_item(&item) && self.detail_locked(id, &item) {
            return;
        }
        let apps = view::linked_apps(&item.urls);
        if let Some(found) = usize::try_from(index).ok().and_then(|i| apps.get(i)) {
            self.copy(
                Zeroizing::new(found.package.clone()),
                false,
                notice::COPIED_PLAIN,
            );
        }
    }

    fn copy_from_selected(&self, what: CopyWhat) {
        if matches!(what, CopyWhat::Password) && !self.private_key_may(key_use::COPY) {
            return;
        }
        let Some((id, item)) = self.selected_item_raw() else {
            return;
        };
        // What a locked item still shows can be copied; its secrets cannot until its check
        // passes, asked now. A whole locked item shows nothing, so everything asks.
        let visible = match what {
            CopyWhat::Username => true,
            // A secure note's text is its secret; other notes show while locked.
            CopyWhat::Notes => item.kind != ItemKind::SecureNote,
            CopyWhat::Field(index) => view::detail_fields(&item, view::now_month_year())
                .iter()
                .any(|f| i32::try_from(f.index) == Ok(index) && !f.hideable),
            _ => false,
        };
        if self.detail_locked(id, &item) && (!visible || self.whole_item(&item)) {
            self.request_selected_action(secret_action::DetailAction::Copy(what));
            return;
        }
        let item = if visible {
            item
        } else {
            let Some((_, verified)) = self.selected_item() else {
                return;
            };
            verified
        };
        let (value, secret, code) = match what {
            CopyWhat::Username => (
                Zeroizing::new(item.username.clone()),
                false,
                notice::USERNAME_COPIED,
            ),
            CopyWhat::Password => (
                Zeroizing::new(item.password.clone()),
                true,
                notice::PASSWORD_COPIED,
            ),
            CopyWhat::Notes => (
                Zeroizing::new(item.notes.clone()),
                true,
                notice::TEXT_COPIED,
            ),
            CopyWhat::Totp => match self.state.borrow().totp.as_ref() {
                Some(totp) => (totp.now().0, true, notice::CODE_COPIED),
                None => return,
            },
            CopyWhat::Field(index) => {
                let Some(field) = usize::try_from(index)
                    .ok()
                    .and_then(|i| item.custom_fields.get(i))
                else {
                    return;
                };
                (
                    Zeroizing::new(field.value.clone()),
                    field.sensitive || !visible,
                    notice::FIELD_COPIED,
                )
            }
            CopyWhat::RecoveryCode(index) => {
                let Some(code) = usize::try_from(index)
                    .ok()
                    .and_then(|i| item.recovery_codes.get(i))
                else {
                    return;
                };
                (
                    Zeroizing::new(code.code.clone()),
                    true,
                    notice::RECOVERY_CODE_COPIED,
                )
            }
        };
        self.copy(value, secret, code);
        // A locked item's secret copied: with one use, the lock closes again.
        if !visible {
            self.spend_use(self.selected_guarded());
        }
    }

    fn copy(&self, value: Zeroizing<String>, secret: bool, code: i32) {
        let result = if secret {
            clipboard::copy_secret(&value)
        } else {
            clipboard::copy_plain(&value)
        };
        if result.is_err() {
            self.set_error(error::CLIPBOARD, "");
            return;
        }
        let seconds = self.state.borrow().settings.clipboard_clear_seconds.max(5);
        self.notify(code, &seconds.to_string());
        if !secret {
            return;
        }
        self.state.borrow_mut().copied = Some(value);
        let weak = self.weak();
        self.timers.clipboard.start(
            TimerMode::SingleShot,
            Duration::from_secs(u64::from(seconds)),
            move || {
                if let Some(controller) = weak.upgrade() {
                    let copied = controller.state.borrow_mut().copied.take();
                    if copied.is_some_and(|value| clipboard::clear_if(&value)) {
                        controller.notify(notice::CLIPBOARD_CLEARED, "");
                    }
                }
            },
        );
    }

    fn save_vault(&self) -> bool {
        let result = {
            let mut state = self.state.borrow_mut();
            state.summaries_stale = true;
            let path = state.path.clone();
            match state.session.as_mut() {
                Some(session) => session.vault.to_bytes().and_then(|bytes| {
                    storage::write_vault(&path, &bytes, &session.vault, Some(&session.file_hash))?;
                    session.file_hash = file_hash(&bytes);
                    Ok((session.vault.id_hex(), session.vault.revision(), bytes))
                }),
                None => return false,
            }
        };
        match result {
            Ok((id, revision, bytes)) => {
                self.state.borrow_mut().unsaved = false;
                let _ = device::record_revision(&id, revision);
                // Keep the index's count of problems current (cheap: no network).
                self.state.borrow_mut().health_stale = true;
                self.refresh_locked_fill();
                if self.app().get_error_code() == error::CHANGED_OUTSIDE {
                    self.set_error(error::NONE, "");
                }
                if vault_platform::backups::record(&id, &bytes).is_err() {
                    self.notify_long(notice::AUTOMATIC_BACKUP_FAILED, "");
                }
                self.sync_after_save();
                true
            }
            Err(err) => {
                self.state.borrow_mut().unsaved = true;
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
                self.notify_long(notice::NOT_SAVED, &detail);
                false
            }
        }
    }

    /// Whether a mutation would overwrite bytes other than the open session's last save.
    fn changed_outside(&self) -> bool {
        let state = self.state.borrow();
        state
            .session
            .as_ref()
            .is_none_or(|session| !file_unchanged(&state.path, &session.file_hash))
    }

    fn toggle_favorite(&self) {
        let Some((id, mut item)) = self.selected_item_raw() else {
            return;
        };
        item.favorite = !item.favorite;
        item.touch();
        let updated = self
            .state
            .borrow_mut()
            .session
            .as_mut()
            .map(|s| s.vault.update_item(&id, &item));
        if matches!(updated, Some(Ok(()))) && self.save_vault() {
            self.refresh_list();
            self.show_detail();
        }
    }

    /// "Move to the trash" or "Delete for good" on the selected item. An item waiting for the
    /// item lock asks its check first (Windows Hello where the lock uses it, else the lock's
    /// PIN or password) and the action resumes on the same item and revision afterwards.
    fn remove_selected(&self, what: DetailAction) {
        let Some((id, item)) = self.selected_item_raw() else {
            return;
        };
        if self.detail_locked(id, &item) {
            if let Some(stamp) = self.stamp(id) {
                let visit = self.state.borrow().detail_visit;
                self.request_action(SecretAction::Detail(id, visit, stamp, what));
            }
            return;
        }
        if what == DetailAction::DeleteForGood {
            self.delete_selected();
        } else {
            self.trash_selected();
        }
    }

    /// Puts the selected item in the trash (format v11): it leaves the lists and can be
    /// restored for 30 days.
    fn trash_selected(&self) {
        let Some((id, item)) = self.selected_item() else {
            return;
        };
        let guarded = self.selected_guarded();
        let trashed = self
            .state
            .borrow_mut()
            .session
            .as_mut()
            .map(|s| s.vault.trash_item(&id));
        if matches!(trashed, Some(Ok(()))) && self.save_vault() {
            self.begin_detail_visit();
            self.state.borrow_mut().selected = None;
            self.refresh_list();
            self.show_detail();
            self.notify(notice::TRASHED, &item.title);
            // A locked item's check was spent on it: with one use, the lock closes again.
            self.spend_use(guarded);
        }
    }

    /// Runs `change` on the selected item, saves, and tells `notice` with its title.
    fn change_selected(
        &self,
        change: impl FnOnce(&mut Vault, &vault_core::ItemId) -> vault_core::Result<()>,
        notice: i32,
    ) {
        let Some((id, item)) = self.selected_item_raw() else {
            return;
        };
        let changed = self
            .state
            .borrow_mut()
            .session
            .as_mut()
            .map(|s| change(&mut s.vault, &id));
        match changed {
            Some(Ok(())) if self.save_vault() => {
                self.refresh_list();
                self.show_detail();
                self.notify(notice, &item.title);
            }
            Some(Err(vault_core::Error::SecretsLocked)) => {
                self.set_error(error::SECRETS_LOCKED, "");
            }
            _ => {}
        }
    }

    fn toggle_archive(&self) {
        let Some((_, item)) = self.selected_item_raw() else {
            return;
        };
        let archive = !item.archived;
        self.change_selected(
            |vault, id| {
                let mut item = vault.get_item(id)?;
                item.archived = archive;
                item.touch();
                vault.update_item(id, &item)
            },
            if archive {
                notice::ARCHIVED
            } else {
                notice::UNARCHIVED
            },
        );
    }

    /// Restores earlier version `index` of the selected item (its secrets must be open).
    fn restore_version(&self, index: i32) {
        let Ok(index) = usize::try_from(index) else {
            return;
        };
        let Some((_, item)) = self.selected_item() else {
            return;
        };
        let Some(version) = item.versions.get(index) else {
            return;
        };
        // Nothing to restore: it holds what the item holds now.
        if !version.item.contents_differ(&item) {
            return;
        }
        // Asked first, naming the version by its date.
        if !self.take_confirmed(confirm::kind::RESTORE_VERSION) {
            let date = view::date_time(
                version.saved_at,
                vault_platform::locale::utc_offset_minutes(),
            );
            self.ask_confirm(
                confirm::kind::RESTORE_VERSION,
                i32::try_from(index).unwrap_or(-1),
                &date,
            );
            return;
        }
        let guarded = self.selected_guarded();
        self.app().set_detail_versions_shown(false);
        self.change_selected(
            |vault, id| vault.restore_version(id, index),
            notice::VERSION_RESTORED,
        );
        // A locked item's contents changed: with one use, that was its use.
        self.spend_use(guarded);
    }

    /// Opens the editor on a new item in the shape of the selected template.
    fn new_from_template(&self) {
        let Some((_, template)) = self.selected_item() else {
            return;
        };
        if !template.template {
            return;
        }
        self.open_editor_with(None, template.from_template());
    }

    /// Deletes the selected item for good. Only an item already in the trash goes this way:
    /// anything else is moved to the trash instead, whichever control asked.
    fn delete_selected(&self) {
        let Some((id, item)) = self.selected_item() else {
            return;
        };
        if item.trashed_at == 0 {
            self.trash_selected();
            return;
        }
        let guarded = self.selected_guarded();
        let removed = self
            .state
            .borrow_mut()
            .session
            .as_mut()
            .map(|s| s.vault.remove_item(&id));
        if matches!(removed, Some(Ok(()))) && self.save_vault() {
            self.begin_detail_visit();
            self.state.borrow_mut().selected = None;
            self.refresh_list();
            self.show_detail();
            self.notify(notice::DELETED, &item.title);
            self.spend_use(guarded);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Extra fields in the editor
    // -----------------------------------------------------------------------------------------

    /// Changes one extra field as the user types. The rows are not rebuilt (that would drop the
    /// caret); `show_edit_fields` rebuilds them when a row is added, removed or toggled.
    fn edit_field(&self, index: i32, change: impl FnOnce(&mut CustomField)) {
        let mut state = self.state.borrow_mut();
        if let Some(field) = usize::try_from(index)
            .ok()
            .and_then(|i| state.edit_fields.get_mut(i))
        {
            change(field);
        }
    }

    fn show_edit_fields(&self) {
        let rows: Vec<EditField> = self
            .state
            .borrow()
            .edit_fields
            .iter()
            .map(|f| EditField {
                name: SharedString::from(f.name.as_str()),
                // A hidden field's value never goes into the UI's model.
                value: if f.sensitive {
                    SharedString::new()
                } else {
                    SharedString::from(f.value.as_str())
                },
                hidden: f.sensitive,
                length: if f.sensitive {
                    i32::try_from(f.value.chars().count()).unwrap_or(i32::MAX)
                } else {
                    0
                },
            })
            .collect();
        let active = self
            .state
            .borrow()
            .hidden_active
            .and_then(|i| i32::try_from(i).ok())
            .unwrap_or(-1);
        let app = self.app();
        // An identity's own details have their places; its other fields follow them.
        let own = self
            .state
            .borrow()
            .id_layout
            .map_or(0, |kind| editor::own_count(kind).min(rows.len()));
        let mut rows = rows;
        let extra = rows.split_off(own);
        app.set_ed_id_fields(ModelRc::from(Rc::new(VecModel::from(rows))));
        app.set_ed_fields(ModelRc::from(Rc::new(VecModel::from(extra))));
        app.set_ed_hidden_active(active);
    }

    /// Starts typing in a hidden extra field: its value goes into the secret field
    /// (field::HIDDEN_FIELD), shown there when `show`; the one typed in before shows its dots.
    fn field_hidden_edit(&self, index: i32, show: bool) {
        let Some(i) = usize::try_from(index).ok().filter(|&i| {
            self.state
                .borrow()
                .edit_fields
                .get(i)
                .is_some_and(|f| f.sensitive)
        }) else {
            return;
        };
        let value = Zeroizing::new(self.state.borrow().edit_fields[i].value.clone());
        // Not yet the active one: what is typed lands in the field it belongs to.
        self.state.borrow_mut().hidden_active = None;
        self.edit_secret(field::HIDDEN_FIELD as i32, |buffer| {
            buffer.set(&value);
        });
        self.state.borrow_mut().hidden_active = Some(i);
        self.showing.set_row_data(field::HIDDEN_FIELD, show);
        self.refresh_shown(field::HIDDEN_FIELD);
        self.show_edit_fields();
    }

    /// What was typed in the hidden field goes into the edited item's field at once.
    fn hidden_field_typed(&self) {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        if let Some(field) = state
            .hidden_active
            .and_then(|i| state.edit_fields.get_mut(i))
        {
            field.value.zeroize();
            field.value = state.secrets[field::HIDDEN_FIELD].as_str().to_owned();
        }
    }

    /// Stops typing in a hidden extra field (the rows changed, or the editor closed).
    fn end_hidden_edit(&self) {
        self.state.borrow_mut().hidden_active = None;
        self.clear_secret(field::HIDDEN_FIELD);
        self.app().set_ed_hidden_active(-1);
    }

    /// The "Hidden" tick of an extra field. Unticking it on a field with a value shows a
    /// secret in clear: it asks first, with the item lock's check (`unhide_field` once passed).
    fn field_hidden(&self, index: i32, on: bool) {
        let Some(i) = usize::try_from(index).ok() else {
            return;
        };
        let asks = {
            let state = self.state.borrow();
            let Some(field) = state.edit_fields.get(i) else {
                return;
            };
            (!on && field.sensitive && !field.value.is_empty()).then(|| field.name.clone())
        };
        if let Some(name) = asks {
            self.clear_secret(field::REPROMPT);
            self.ask_confirm(confirm::kind::UNHIDE_FIELD, index, &name);
            // The tick stays on until the check passes.
            self.show_edit_fields();
            return;
        }
        if self.state.borrow().hidden_active == Some(i) {
            self.end_hidden_edit();
        }
        self.edit_field(index, |f| f.sensitive = on);
        self.show_edit_fields();
    }

    /// The question to show a hidden field in clear was answered yes: the item lock's check
    /// (Windows Hello where it is set up, else what was typed in the question) runs, and
    /// `unhide_field` follows once it passes. The question stays open meanwhile.
    pub(super) fn unhide_check(&self, index: i32) {
        if self.app().get_guard_hello_on() {
            self.unlock_secrets_hello(AfterUnlock::Unhide(index));
        } else if self.state.borrow().secrets[field::REPROMPT].is_empty() {
            self.set_error(error::SECRETS_LOCKED, "");
        } else {
            self.unlock_secrets(AfterUnlock::Unhide(index));
        }
    }

    /// Whether the selected item's private key may be used for `what` now. An SSH key's may,
    /// once, right after its check passed (`private_key_passed`); otherwise the question and
    /// the check start and this answers no. Anything else than an SSH key may.
    pub(super) fn private_key_may(&self, what: i32) -> bool {
        let is_key = self
            .selected_item_raw()
            .is_some_and(|(_, item)| item.kind == ItemKind::SshKey);
        if !is_key || self.state.borrow_mut().private_key_pass.take() == Some(what) {
            return true;
        }
        let title = self
            .selected_item_raw()
            .map(|(_, item)| item.title.clone())
            .unwrap_or_default();
        self.clear_secret(field::REPROMPT);
        self.ask_confirm(confirm::kind::PRIVATE_KEY, what, &title);
        false
    }

    /// The question about the private key was answered yes: the item lock's check runs
    /// (Windows Hello where it is set up, else what was typed in the question).
    pub(super) fn private_key_check(&self, what: i32) {
        if self.app().get_guard_hello_on() {
            self.unlock_secrets_hello(AfterUnlock::PrivateKey(what));
        } else if self.state.borrow().secrets[field::REPROMPT].is_empty() {
            self.set_error(error::SECRETS_LOCKED, "");
        } else {
            self.unlock_secrets(AfterUnlock::PrivateKey(what));
        }
    }

    /// The check passed: the private key is shown, copied or opened in the editor, once.
    fn private_key_passed(&self, what: i32) {
        self.clear_secret(field::REPROMPT);
        self.state.borrow_mut().confirm_pending = None;
        self.app().set_confirm_kind(confirm::kind::NONE);
        self.state.borrow_mut().private_key_pass = Some(what);
        match what {
            key_use::SHOW => self.reveal(),
            key_use::COPY => self.copy_from_selected(CopyWhat::Password),
            _ => self.ssh_toggle_private(),
        }
        // Not used (the item changed meanwhile): it doesn't wait for the next time.
        self.state.borrow_mut().private_key_pass = None;
    }

    /// The check passed: the field is no longer hidden.
    fn unhide_field(&self, index: i32) {
        self.clear_secret(field::REPROMPT);
        self.state.borrow_mut().confirm_pending = None;
        self.app().set_confirm_kind(confirm::kind::NONE);
        if usize::try_from(index).ok() == self.state.borrow().hidden_active {
            self.end_hidden_edit();
        }
        self.edit_field(index, |f| f.sensitive = false);
        self.show_edit_fields();
    }

    // -----------------------------------------------------------------------------------------
    // Several vaults
    // -----------------------------------------------------------------------------------------

    /// Fills the chooser with the vaults this computer has opened (the current one included).
    fn refresh_recents(&self) {
        let current = self.state.borrow().path.clone();
        let mut paths = DeviceState::load()
            .map(|s| s.recent_vaults())
            .unwrap_or_default();
        if !paths.iter().any(|p| same_path(p, &current)) {
            paths.insert(0, current.clone());
        }
        // Each vault's icon: the open one's own, the others' as last seen here (a locked vault
        // can't be read; `DeviceState::seen_vault_icon` is a cache of icons, nothing secret).
        let device_state = DeviceState::load().unwrap_or_default();
        let open_look = {
            let state = self.state.borrow();
            state
                .session
                .as_ref()
                .filter(|_| state.vault_open)
                .map(|session| view::IconLook::of_vault(session.vault.settings()))
        };
        let look = |path: &PathBuf| {
            match open_look.as_ref().filter(|_| same_path(path, &current)) {
                Some(open) => open.clone(),
                None => view::IconLook::parse(&device_state.seen_vault_icon(path)),
            }
            .unwrap_or_default()
        };
        let rows: Vec<RecentVault> = paths
            .iter()
            .map(|path| RecentVault {
                icon: SharedString::from(look(path).name.as_str()),
                icon_color: look(path).color,
                icon_bg: look(path).background,
                name: SharedString::from(
                    path.file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ),
                location: SharedString::from(
                    path.parent()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                ),
                current: same_path(path, &current),
                missing: !path.exists() && !same_path(path, &current),
            })
            .collect();
        self.state.borrow_mut().recent_paths = paths;
        self.app()
            .set_recent_vaults(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    /// Locks whatever is open and shows `path`: its lock screen, or onboarding when there is no
    /// vault there yet. (The chooser's buttons call this; tests call it directly.)
    ///
    /// Whatever a background job still does for the vault shown before (an unlock, a
    /// Windows Hello prompt) is dropped when it comes back: it belongs to the other file.
    pub fn switch_vault(&self, path: PathBuf) {
        let (open, changing_file) = {
            let state = self.state.borrow();
            (
                state.vault_open || state.session.is_some(),
                !same_path(&path, &state.path),
            )
        };
        if changing_file {
            self.ai_disconnect();
        }
        if open {
            self.lock();
        } else if changing_file {
            self.reset_browser_session();
        }
        if changing_file {
            // Filling and saving while locked are for the vault this window shows: the other
            // file's go.
            self.drop_locked_fill();
            self.state.borrow_mut().drop_keeping = None;
        }
        self.clear_all_secrets();
        {
            let mut state = self.state.borrow_mut();
            state.session_epoch = state.session_epoch.wrapping_add(1);
            state.path = path;
            state.pending = None;
            state.suggestion = None;
        }
        let app = self.app();
        app.set_choosing_vault(false);
        app.set_suggestion(SharedString::new());
        hide_kit_keys(&app);
        clear_kit_parts(&app);
        app.set_recovered(false);
        self.show_start_screen();
    }

    /// Whether another vault may be chosen now: not while a job works for the one shown (its
    /// result would be dropped anyway, see `switch_vault`, but the person would not know why).
    fn may_switch_vault(&self) -> bool {
        !self.app().get_busy()
    }

    fn pick_vault(&self, index: i32) {
        if !self.may_switch_vault() {
            return;
        }
        let path = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().recent_paths.get(i).cloned());
        let Some(path) = path else { return };
        if same_path(&path, &self.state.borrow().path) {
            self.app().set_choosing_vault(false);
        } else {
            self.switch_vault(path);
        }
    }

    fn forget_vault(&self, index: i32) {
        let path = usize::try_from(index)
            .ok()
            .and_then(|i| self.state.borrow().recent_paths.get(i).cloned());
        let Some(path) = path else { return };
        if let Ok(mut device_state) = DeviceState::load() {
            device_state.forget_vault(&path);
            let _ = device_state.save();
        }
        self.refresh_recents();
    }

    fn open_vault_file(&self) {
        if self.state.borrow().runner == Runner::Inline || !self.may_switch_vault() {
            return;
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Open a vault")
            .add_filter("Vault", &["vault"])
            .add_filter("All files", &["*"])
            .pick_file()
        {
            self.switch_vault(path);
        }
    }

    fn new_vault_file(&self) {
        if self.state.borrow().runner == Runner::Inline || !self.may_switch_vault() {
            return;
        }
        let mut dialog = rfd::FileDialog::new();
        if let Ok(dir) = vault_platform::paths::new_vault_directory() {
            dialog = dialog.set_directory(dir);
        }
        let Some(mut path) = dialog
            .set_title("Where to keep the new vault")
            .set_file_name("My vault.vault")
            .add_filter("Vault", &["vault"])
            .save_file()
        else {
            return;
        };
        if path.extension().is_none() {
            path.set_extension("vault");
        }
        if path.exists() && Vault::inspect(&storage::read(&path).unwrap_or_default()).is_err() {
            // Never write a vault over some other file.
            self.set_error(error::FILE, &format!("{} already exists", path.display()));
            return;
        }
        self.switch_vault(path);
    }

    // -----------------------------------------------------------------------------------------
    // Authenticator page
    // -----------------------------------------------------------------------------------------

    fn open_authenticator(&self) {
        self.fill_authenticator();
        let app = self.app();
        app.set_auth_search(SharedString::new());
        app.set_panel(Panel::Authenticator);
        self.set_error(error::NONE, "");
        self.clear_secret(field::REPROMPT);
        self.tick_auth();
        // Leaving the page stops the ticks (`tick_auth`).
        self.every_second(
            |c| &c.timers.auth,
            |c| {
                c.tick_auth();
                c.app().get_panel() == Panel::Authenticator
            },
        );
    }

    /// Runs `tick` just after every whole second of the clock, on `timer`, for as long as it
    /// answers `true` and the timer isn't stopped. A one-time code changes on a whole second
    /// (its time step is `floor(unix_time / period)`): a timer started at any moment would
    /// show its seconds up to one second late.
    fn every_second(&self, timer: fn(&Controller) -> &Timer, tick: fn(&Controller) -> bool) {
        let weak = self.weak();
        timer(self).start(TimerMode::SingleShot, until_next_second(), move || {
            if let Some(controller) = weak.upgrade()
                && tick(&controller)
            {
                controller.every_second(timer, tick);
            }
        });
    }

    /// Every item with a one-time code. Locked items are listed too, without their secret:
    /// the page shows them masked until the item lock's check is passed.
    fn fill_authenticator(&self) {
        let (guard_all, open) = {
            let state = self.state.borrow();
            (
                state.session.as_ref().is_some_and(|s| {
                    s.vault.item_guard().all_items || s.vault.settings().lock_every_item
                }),
                state.secrets_open,
            )
        };
        let listed: Vec<(ItemId, bool)> = self
            .state
            .borrow()
            .summaries
            .iter()
            .filter(|s| s.has_totp && s.is_active())
            .map(|s| (s.id, guard_all || s.reprompt))
            .collect();
        let mut entries = Vec::with_capacity(listed.len());
        for (id, guarded) in listed {
            let item = {
                let state = self.state.borrow();
                let Some(session) = state.session.as_ref() else {
                    return;
                };
                match session.vault.get_item(&id) {
                    Ok(item) => item,
                    Err(_) => continue,
                }
            };
            let guarded = guarded || vault_core::bank::is_bank_item(&item);
            let totp = if guarded && !open {
                None
            } else {
                // A broken secret is reported on the item page; here it is simply left out.
                match Totp::parse(&item.totp) {
                    Ok(totp) => Some(totp),
                    Err(_) => continue,
                }
            };
            let url = item.urls.first().map(String::as_str).unwrap_or_default();
            let visual = self.icon_for(item.kind, url, &item.icon_url, &item.title);
            let host = url.split_once("://").map_or(url, |(_, rest)| rest);
            let subtitle = if item.username.is_empty() {
                host.split('/').next().unwrap_or_default().to_owned()
            } else {
                item.username.clone()
            };
            let period = if let Some(t) = &totp {
                (!t.is_counter_based()).then(|| t.period())
            } else if item.is_locked() {
                self.state
                    .borrow()
                    .session
                    .as_ref()
                    .and_then(|s| s.vault.display_hints(&id))
                    .and_then(|h| h.period)
            } else {
                Totp::parse(&item.totp)
                    .ok()
                    .filter(|t| !t.is_counter_based())
                    .map(|t| t.period())
            };
            entries.push(AuthEntry {
                period,
                id,
                title: item.title.clone(),
                subtitle,
                totp,
                guarded,
                visual,
            });
        }
        // In the order the person gave them (held and dragged, here or on another device: kept
        // in the vault), the rest after them by title.
        let order = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|s| s.vault.settings().code_order.clone())
            .unwrap_or_default();
        entries.sort_by_cached_key(|e| {
            (
                order
                    .iter()
                    .position(|id| *id == e.id)
                    .unwrap_or(usize::MAX),
                e.title.to_lowercase(),
            )
        });
        let app = self.app();
        app.set_auth_locked(entries.iter().any(|e| e.totp.is_none()));
        app.set_auth_guarded_open(entries.iter().any(|e| e.guarded && e.totp.is_some()));
        self.state.borrow_mut().auth = entries;
        self.sync_guard_state();
    }

    /// Mirrors the item lock's state for the pages that depend on it.
    fn sync_guard_state(&self) {
        let app = self.app();
        let state = self.state.borrow();
        let guard = state.session.as_ref().map(|s| s.vault.item_guard());
        app.set_secrets_open(state.secrets_open);
        app.set_guard_encrypts(guard.is_some_and(|g| g.encrypts()));
        app.set_guard_hello_on(
            state.quick_available
                && guard.is_some_and(|g| g.encrypts())
                && state
                    .session
                    .as_ref()
                    .is_some_and(|s| quick_unlock::item_lock_enrolled(&s.vault.id_hex())),
        );
        app.set_guard_current_all(guard.is_some_and(|g| g.all_items));
        app.set_detail_check(guard.map_or(0, |g| protection::check_code(g.check)));
        // A newer item lock from another device that waits here, and what opens it.
        let waiting = state
            .session
            .as_ref()
            .and_then(|s| s.vault.guard_waiting_check());
        app.global::<ItemLock>()
            .set_waiting(waiting.map_or(0, protection::waiting_code));
    }

    /// The item lock opened or closed: redraw what shows secrets.
    fn secrets_changed(&self) {
        self.conceal();
        // The item lock was opened here: the locked-fill index gets every password now.
        self.refresh_locked_fill();
        self.refresh_list();
        match self.app().get_panel() {
            Panel::Authenticator => {
                self.fill_authenticator();
                self.tick_auth();
            }
            Panel::Generator => self.fill_generated_history(),
            Panel::Health => self.refresh_health(),
            Panel::Kit => self.refresh_kit_lock(),
            _ => self.show_detail(),
        }
    }

    /// The kit page's keys and PDF password wait for the item lock while one is in use and
    /// closed: its check (PIN, password, master password or Windows Hello) shows them.
    fn refresh_kit_lock(&self) {
        let locked = self.item_lock_closed();
        self.app().set_kit_keys_locked(locked);
    }

    /// Copies the kit's PDF password (the clipboard clears itself and keeps it out of
    /// history): on the kit page once the item lock is open, as showing it.
    fn copy_kit_pdf_password(&self) {
        let app = self.app();
        let password = app.get_kit_pdf_password();
        let gated = app.get_screen() != Screen::Onboarding && self.item_lock_closed();
        if password.is_empty() || gated {
            return;
        }
        self.copy(
            Zeroizing::new(password.to_string()),
            true,
            notice::KIT_PDF_PASSWORD_COPIED,
        );
    }

    /// Closes every locked item again (the Lock button, or the time is up).
    ///
    /// The generator's result goes too: it may be the password a locked login was just given,
    /// and it would stay readable (and copyable) on the generator page after its item closed.
    fn lock_secrets(&self) {
        self.cancel_secret_action();
        self.timers.relock.stop();
        self.hide_pending_save_password();
        {
            let mut state = self.state.borrow_mut();
            state.secrets_open = false;
            state.detail_verified = None;
            state.detail_guard_only = false;
            // What the browser was verified for ends with the lock (`browser.rs`).
            state.browser_guard_owner = None;
            for access in state.browser_access.values_mut() {
                access.verified_until = None;
            }
            state.spend_on_conceal = false;
            state.summaries_stale = true;
            if let Some(session) = state.session.as_mut() {
                session.vault.lock_secrets();
            }
        }
        self.forget_generated_result();
        self.clear_secret(field::REPROMPT);
        self.refresh_pending_save_lock();
        self.secrets_changed();
    }

    /// One pass of the item lock keeps it open this long (the relock timer, from now): the
    /// period Settings chose (`each_use.rs`).
    fn start_relock(&self) {
        let weak = self.weak();
        self.timers
            .relock
            .start(TimerMode::SingleShot, self.open_period(), move || {
                if let Some(controller) = weak.upgrade() {
                    controller.relock_secrets();
                }
            });
    }

    /// The open time is up. An item being edited keeps its secrets until it is saved or
    /// closed, so nothing typed is lost.
    fn relock_secrets(&self) {
        if self.app().get_panel() == Panel::Editor {
            let weak = self.weak();
            self.timers
                .relock
                .start(TimerMode::SingleShot, Duration::from_secs(30), move || {
                    if let Some(controller) = weak.upgrade() {
                        controller.relock_secrets();
                    }
                });
            return;
        }
        if self.state.borrow().session.is_some() {
            self.lock_secrets();
        }
    }

    /// Entries matching the page's search box, in display order.
    fn visible_auth(&self) -> Vec<usize> {
        let query = self.app().get_auth_search().trim().to_lowercase();
        let state = self.state.borrow();
        (0..state.auth.len())
            .filter(|&i| {
                let e = &state.auth[i];
                query.is_empty()
                    || e.title.to_lowercase().contains(&query)
                    || e.subtitle.to_lowercase().contains(&query)
            })
            .collect()
    }

    /// Recomputes every visible code (once a second while the page is open).
    fn tick_auth(&self) {
        let app = self.app();
        if app.get_panel() != Panel::Authenticator {
            // Left the page: stop and forget the secrets.
            self.timers.auth.stop();
            self.state.borrow_mut().auth.clear();
            app.set_auth_rows(ModelRc::default());
            return;
        }
        let visible = self.visible_auth();
        let state = self.state.borrow();
        let rows: Vec<AuthRow> = visible
            .iter()
            .map(|&i| {
                let e = &state.auth[i];
                let (code, left, period) = match &e.totp {
                    Some(totp) => {
                        let (code, left) = totp.now();
                        (view::group_code(&code), left, totp.period())
                    }
                    None => {
                        let period = e.period.unwrap_or(0);
                        let left = if period > 0 {
                            period - (view::now_unix().max(0) as u64 % period)
                        } else {
                            0
                        };
                        (String::new(), left, period)
                    }
                };
                AuthRow {
                    shown: state.codes_in_clear.contains(&e.id),
                    title: SharedString::from(e.title.as_str()),
                    subtitle: SharedString::from(e.subtitle.as_str()),
                    code: SharedString::from(code),
                    locked: e.totp.is_none(),
                    left: i32::try_from(left).unwrap_or(0),
                    period: i32::try_from(period).unwrap_or(30),
                    kind: view::kind_to_int(ItemKind::Login),
                    icon: e.visual.image.clone(),
                    has_icon: e.visual.has_image,
                    initial: e.visual.initial.clone(),
                    tint: e.visual.tint,
                    glyph: e.visual.glyph.clone(),
                    glyph_color: e.visual.glyph_color,
                    glyph_bg: e.visual.glyph_bg,
                }
            })
            .collect();
        drop(state);
        // Once a second only the countdowns move (and every 30 s the codes): with the same
        // rows listed, those are changed in place. A new model would make the list build
        // every row again, icons included, each second.
        let current = app.get_auth_rows();
        let same_rows = current.row_count() == rows.len()
            && rows.iter().enumerate().all(|(i, row)| {
                current.row_data(i).is_some_and(|old| {
                    old.title == row.title
                        && old.subtitle == row.subtitle
                        && old.has_icon == row.has_icon
                        && old.initial == row.initial
                        && old.tint == row.tint
                })
            });
        if !same_rows {
            app.set_auth_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
            return;
        }
        for (i, row) in rows.into_iter().enumerate() {
            let moved = current.row_data(i).is_some_and(|old| {
                old.code != row.code
                    || old.left != row.left
                    || old.period != row.period
                    || old.locked != row.locked
                    || old.shown != row.shown
            });
            if moved {
                current.set_row_data(i, row);
            }
        }
    }

    fn auth_copy(&self, index: i32) {
        if self.request_auth_action(index, true) {
            return;
        }
        let visible = self.visible_auth();
        let code = usize::try_from(index)
            .ok()
            .and_then(|i| visible.get(i))
            .and_then(|&i| {
                let state = self.state.borrow();
                let entry = &state.auth[i];
                entry
                    .totp
                    .as_ref()
                    .map(|totp| (totp.now().0, entry.guarded))
            });
        if let Some((code, guarded)) = code {
            self.copy(code, true, notice::CODE_COPIED);
            self.spend_use(guarded);
        }
    }

    /// A code on the Authenticator page was dragged from place `from` to place `to` (the
    /// whole list shown, no search): the order is kept in the vault, so sync takes it to the
    /// vault's other devices.
    fn auth_move(&self, from: i32, to: i32) {
        let (Ok(from), Ok(to)) = (usize::try_from(from), usize::try_from(to)) else {
            return;
        };
        if !self.app().get_auth_search().trim().is_empty() {
            return;
        }
        let order = {
            let mut state = self.state.borrow_mut();
            let count = state.auth.len();
            if from >= count || from == to {
                return;
            }
            let moved = state.auth.remove(from);
            state.auth.insert(to.min(count - 1), moved);
            state.auth.iter().map(|e| e.id).collect::<Vec<_>>()
        };
        let applied = self.state.borrow_mut().session.as_mut().map(|session| {
            let mut settings = session.vault.settings().clone();
            settings.code_order = order;
            session.vault.set_settings(settings)
        });
        if !matches!(applied, Some(Ok(()))) || !self.save_vault() {
            self.fill_authenticator();
        }
        // A new model: the rows changed places.
        self.app().set_auth_rows(ModelRc::default());
        self.tick_auth();
    }

    /// The eye of a code on the Authenticator page: shows it, or hides it again.
    fn auth_toggle_shown(&self, index: i32) {
        if self.request_auth_action(index, false) {
            return;
        }
        let visible = self.visible_auth();
        let Some(id) = usize::try_from(index)
            .ok()
            .and_then(|i| visible.get(i))
            .map(|&i| self.state.borrow().auth[i].id)
        else {
            return;
        };
        self.toggle_code_in_clear(id);
        self.tick_auth();
    }

    /// The item page's code eye, for the item shown there.
    fn detail_toggle_code(&self) {
        if self.request_selected_action(secret_action::DetailAction::Code) {
            return;
        }
        let Some(id) = self.state.borrow().selected else {
            return;
        };
        self.toggle_code_in_clear(id);
        let shown = self.state.borrow().codes_in_clear.contains(&id);
        self.app().set_detail_code_shown(shown);
    }

    fn toggle_code_in_clear(&self, id: ItemId) {
        let (shown, guarded) = {
            let mut state = self.state.borrow_mut();
            let guarded = state
                .session
                .as_ref()
                .and_then(|s| {
                    s.vault
                        .get_item(&id)
                        .ok()
                        .map(|item| s.vault.guards(&item) || vault_core::bank::is_bank_item(&item))
                })
                .unwrap_or(false);
            let shown = if state.codes_in_clear.remove(&id) {
                false
            } else {
                state.codes_in_clear.insert(id);
                true
            };
            (shown, guarded)
        };
        if shown {
            self.spend_when_hidden(guarded);
        } else {
            self.spend_use(guarded);
        }
    }

    /// Opens the item behind a code on the item page.
    fn auth_open(&self, index: i32) {
        let visible = self.visible_auth();
        let Some(id) = usize::try_from(index)
            .ok()
            .and_then(|i| visible.get(i))
            .map(|&i| self.state.borrow().auth[i].id)
        else {
            return;
        };
        self.open_item_page(id);
        self.tick_auth(); // stops the page's timer
    }

    // -----------------------------------------------------------------------------------------
    // Folders
    // -----------------------------------------------------------------------------------------

    fn folder_name(&self, id: &FolderId) -> Option<String> {
        let state = self.state.borrow();
        let vault = &state.session.as_ref()?.vault;
        vault
            .folders()
            .iter()
            .find(|f| f.id == *id)
            .map(|f| f.name.clone())
    }

    /// The folder being browsed in the index, if any.
    fn browsed_folder(&self) -> Option<FolderId> {
        let index = usize::try_from(self.app().get_category() - FOLDER_CATEGORY).ok()?;
        let state = self.state.borrow();
        state
            .session
            .as_ref()?
            .vault
            .folders()
            .get(index)
            .map(|f| f.id)
    }

    // -----------------------------------------------------------------------------------------
    // Recovery codes
    // -----------------------------------------------------------------------------------------

    fn fill_codes(&self, item: &ItemData) {
        let rows: Vec<CodeRow> = item
            .recovery_codes
            .iter()
            .map(|c| CodeRow {
                code: SharedString::from(c.code.as_str()),
                used: c.used,
            })
            .collect();
        self.app()
            .set_detail_codes(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    fn show_codes(&self) {
        let Some((id, item)) = self.selected_item() else {
            return;
        };
        self.state.borrow_mut().codes_shown = Some(id);
        self.fill_codes(&item);
    }

    fn hide_codes(&self) {
        self.state.borrow_mut().codes_shown = None;
        self.app().set_detail_codes(ModelRc::default());
    }

    fn toggle_code_used(&self, index: i32) {
        let Some((id, mut item)) = self.selected_item() else {
            return;
        };
        let Some(code) = usize::try_from(index)
            .ok()
            .and_then(|i| item.recovery_codes.get_mut(i))
        else {
            return;
        };
        code.used = !code.used;
        item.touch();
        let updated = self
            .state
            .borrow_mut()
            .session
            .as_mut()
            .map(|s| s.vault.update_item(&id, &item));
        if matches!(updated, Some(Ok(()))) && self.save_vault() {
            self.show_detail();
        }
    }

    // -----------------------------------------------------------------------------------------
    // Editor
    // -----------------------------------------------------------------------------------------

    fn open_editor(&self, id: Option<ItemId>) {
        self.open_editor_from(id, None);
    }

    /// The editor on a new item that starts as `start` (one made from a template).
    fn open_editor_with(&self, id: Option<ItemId>, start: ItemData) {
        self.open_editor_from(id, Some(start));
    }

    fn open_editor_from(&self, id: Option<ItemId>, start: Option<ItemData>) {
        let app = self.app();
        self.conceal();
        if let Some(id) = id {
            let item = self
                .state
                .borrow()
                .session
                .as_ref()
                .and_then(|s| s.vault.get_item(&id).ok());
            if item.is_none_or(|item| self.detail_locked(id, &item)) {
                return; // its check first
            }
        }
        self.clear_secret(field::REPROMPT);
        self.sync_guard_state();
        let item = id.and_then(|id| {
            self.state
                .borrow()
                .session
                .as_ref()?
                .vault
                .get_item(&id)
                .ok()
        });
        let new = item.is_none();
        let from_template = start.is_some();
        let new_kind =
            view::new_item_kind(app.get_category(), app.get_panel() == Panel::Authenticator);
        let item = item.or(start).unwrap_or_else(|| {
            // A new identity starts with every detail it offers, empty.
            if new_kind == view::EDITOR_IDENTITY {
                vault_core::identity::new("")
            } else if new_kind == view::EDITOR_BANK {
                // Most accounts kept here are Brazilian ones; another country is one click away.
                vault_core::bank::new("", true)
            } else {
                ItemData::new(vault_core::ItemKind::Login, "")
            }
        });
        // A new item starts as the kind of the list (or page) it was asked for from.
        app.set_ed_kind(if new && !from_template {
            new_kind
        } else {
            view::editor_kind(&item)
        });
        app.set_ed_tags(SharedString::from(item.tags.join(", ")));
        app.set_ed_expires(if item.expires_at == 0 {
            SharedString::new()
        } else {
            SharedString::from(view::date(item.expires_at))
        });
        app.set_ed_no_browser(item.no_browser);
        app.set_ed_template(item.template);
        app.set_ed_critical(item.critical || item.no_browser);
        app.set_ed_critical_bank(vault_core::bank::is_bank_item(&item));
        self.state.borrow_mut().editor_start = from_template.then(|| item.clone());
        app.set_ed_title(SharedString::from(item.title.as_str()));
        app.set_ed_username(SharedString::from(item.username.as_str()));
        app.set_ed_url(SharedString::from(
            view::web_urls(&item.urls)
                .first()
                .map(|url| url.as_str())
                .unwrap_or_default(),
        ));
        app.set_ed_apps(editor::app_rows(&item.urls, |url| {
            self.cached_app_icon(url)
        }));
        app.set_ed_new_app(SharedString::new());
        app.set_ed_adding_app(false);
        // A line icon chosen for it (`glyph:`), else a site or picture chosen as its icon.
        let look = view::IconLook::of_icon_url(&item.icon_url).unwrap_or_default();
        app.set_ed_glyph(look.name.as_str().into());
        app.set_ed_glyph_color(look.color);
        app.set_ed_glyph_bg(look.background);
        app.set_ed_icon_url(if look.name.is_empty() {
            SharedString::from(item.icon_url.as_str())
        } else {
            SharedString::new()
        });
        self.clear_secret(field::SETUP_KEY);
        app.set_ed_setup_protected(!item.totp.is_empty());
        app.set_ed_setup_open(false);
        self.state.borrow_mut().secrets[field::SETUP_KEY].set(&item.totp);
        self.link_clear();
        self.close_private_text();
        app.set_ed_notes(SharedString::from(item.notes.as_str()));
        app.set_ed_favorite(item.favorite);
        app.set_ed_reprompt(item.reprompt);
        // Folder picker: "" (shown as "No folder") first, then every folder. A new item
        // starts in the folder being browsed.
        let folders: Vec<(FolderId, String, String, u8, String)> = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|s| {
                s.vault
                    .folders()
                    .iter()
                    .map(|f| {
                        (
                            f.id,
                            f.name.clone(),
                            f.icon.clone(),
                            f.color,
                            f.icon_url.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut options = vec![SharedString::new()];
        options.extend(
            folders
                .iter()
                .map(|(_, name, ..)| SharedString::from(name.as_str())),
        );
        app.set_ed_folder_options(ModelRc::from(Rc::new(VecModel::from(options))));
        // Each folder's look beside its name in the list ("No folder" first, plain).
        let mut looks = vec![FolderRow::default()];
        looks.extend(folders.iter().map(|(_, name, icon, color, link)| {
            let picture = self.folder_picture(link);
            FolderRow {
                has_image: picture.is_some(),
                image: picture.unwrap_or_default(),
                icon: SharedString::from(icon.as_str()),
                color: i32::from(*color),
                name: SharedString::from(name.as_str()),
                count: 0,
            }
        }));
        app.set_ed_folder_looks(ModelRc::from(Rc::new(VecModel::from(looks))));
        let current = if id.is_some() || from_template {
            item.folder
        } else {
            self.browsed_folder()
        };
        let folder_index = current
            .and_then(|folder| folders.iter().position(|(f, ..)| *f == folder))
            .map_or(0, |i| i + 1);
        app.set_ed_folder(i32::try_from(folder_index).unwrap_or(0));
        let codes: Vec<&str> = item
            .recovery_codes
            .iter()
            .map(|c| c.code.as_str())
            .collect();
        app.set_ed_recovery_codes(SharedString::from(codes.join("\n")));
        // Extra fields; a card's own details and an SSH key's public half have their own boxes.
        let is_card = item.kind == ItemKind::Card;
        let is_ssh = item.kind == ItemKind::SshKey;
        let own_kind = editor::own_kind(app.get_ed_kind());
        let fields: Vec<CustomField> = item
            .custom_fields
            .iter()
            .filter(|f| {
                (!is_card
                    || !card::RESERVED
                        .iter()
                        .any(|r| f.name.eq_ignore_ascii_case(r)))
                    && (!is_ssh
                        || (f.name != vault_core::ssh::PUBLIC_KEY_FIELD
                            && f.name != vault_core::ssh::FINGERPRINT_FIELD
                            && f.name != vault_core::ssh::KEY_TYPE_FIELD
                            && !editor::is_connection_field(&f.name)))
            })
            .cloned()
            .collect();
        // An identity's own details have places of their own (and whose documents they are, a
        // choice in the header).
        app.set_ed_id_concealed(ModelRc::new(VecModel::from(
            vault_core::identity::hidden_details(&item).to_vec(),
        )));
        app.set_ed_documents_br(
            vault_core::identity::get(&item, vault_core::identity::DOCUMENTS_OF) == "BR",
        );
        {
            let mut state = self.state.borrow_mut();
            state.id_layout = own_kind;
            state.edit_fields = match own_kind {
                Some(kind) => {
                    let mut shaped = item.clone();
                    shaped.kind = kind;
                    shaped.custom_fields = fields;
                    editor::own_layout(&shaped)
                }
                None => fields,
            };
        }
        let named = |name: &str| {
            item.custom_fields
                .iter()
                .find(|f| is_ssh && f.name == name)
                .map(|f| SharedString::from(f.value.as_str()))
                .unwrap_or_default()
        };
        app.set_ed_ssh_host(named(vault_core::ssh::HOST_FIELD));
        app.set_ed_ssh_port(named(vault_core::ssh::PORT_FIELD));
        app.set_ed_cep_busy(false);
        self.bank_editor_from(&item);
        self.card_account_from((item.kind == ItemKind::Card).then_some(&item));
        self.end_hidden_edit();
        self.show_edit_fields();
        self.editor_files_from(&item);
        let details = CardDetails::from_item(&item);
        app.set_ed_card_number(SharedString::from(card::group(&details.number)));
        app.set_ed_card_expiry(SharedString::from(
            card::parse_expiry(&details.expiry).map_or(details.expiry.clone(), card::format_expiry),
        ));
        app.set_ed_card_code(SharedString::from(details.security_code.as_str()));
        self.card_number_edited(&details.number);
        app.set_editor_password_shown(SharedString::new());
        self.edit_secret(field::ITEM_PASSWORD as i32, |buffer| {
            buffer.set(&item.password);
        });
        self.state.borrow_mut().editing = Some(id);
        app.set_ed_gen_open(false);
        app.set_editor_is_new(id.is_none());
        app.set_editing_item(true);
        self.editor_site_icon();
        app.set_panel(Panel::Editor);
        // The setup key's code counts down while the editor is open.
        self.tick_editor_code();
        self.every_second(
            |c| &c.timers.totp,
            |c| {
                c.tick_totp();
                true
            },
        );
        self.set_error(error::NONE, "");
    }

    /// The site's icon next to the editor's Website field and in its automatic preview, from
    /// what is already known (a new site's icon is asked for once the item is saved).
    fn editor_site_icon(&self) {
        let app = self.app();
        let url = app.get_ed_url();
        let is_bank = app.get_ed_kind() == view::EDITOR_BANK;
        let bank = is_bank
            .then(|| {
                view::editor_bank_look(&self.state.borrow().edit_fields, app.get_ed_documents_br())
            })
            .flatten();
        let mut visual = self.icon_for(
            ItemKind::Login,
            view::bank_icon_site(&url, bank.as_ref()),
            &app.get_ed_icon_url(),
            &app.get_ed_title(),
        );
        // A bank account's tile is its bank's, from the code or the BIC typed.
        if is_bank {
            bank_visual(&mut visual, bank.as_ref());
        }
        app.set_ed_site_icon(visual.image);
        app.set_ed_has_site_icon(visual.has_image);
        app.set_ed_tile_initial(visual.initial);
        app.set_ed_tile_tint(visual.tint);
    }

    fn close_editor(&self) {
        self.cancel_setup_request();
        self.state.borrow_mut().editing = None;
        self.state.borrow_mut().editor_start = None;
        self.clear_secret(field::ITEM_PASSWORD);
        self.clear_secret(field::SETUP_KEY);
        self.link_clear();
        self.close_private_text();
        self.state.borrow_mut().id_layout = None;
        clear_editor_extras(&self.app());
        let app = self.app();
        app.set_editor_password_shown(SharedString::new());
        app.set_ed_recovery_codes(SharedString::new());
        app.set_ed_card_number(SharedString::new());
        app.set_ed_card_expiry(SharedString::new());
        app.set_ed_card_code(SharedString::new());
        app.set_ed_fields(ModelRc::default());
        self.end_hidden_edit();
        self.state.borrow_mut().edit_fields.clear();
        self.clear_editor_files();
        app.set_editing_item(false);
        app.set_panel(Panel::Detail);
        self.show_detail();
    }

    /// Takes an extra field out of the editor; a hidden one with a value asks first.
    fn field_remove(&self, index: i32) {
        let Ok(i) = usize::try_from(index) else {
            return;
        };
        let asks = {
            let state = self.state.borrow();
            let Some(field) = state.edit_fields.get(i) else {
                return;
            };
            (field.sensitive && !field.value.is_empty()).then(|| field.name.clone())
        };
        if let Some(name) = asks
            && !self.take_confirmed(confirm::kind::REMOVE_FIELD)
        {
            self.ask_confirm(confirm::kind::REMOVE_FIELD, index, &name);
            return;
        }
        // The places after it move: no hidden field is typed in any more.
        if self.state.borrow().hidden_active.is_some() {
            self.end_hidden_edit();
        }
        {
            let mut state = self.state.borrow_mut();
            if i < state.edit_fields.len() {
                state.edit_fields.remove(i);
            }
        }
        self.show_edit_fields();
    }

    fn save_item(&self) {
        let app = self.app();
        let totp = self.setup_key();
        let mut title = app.get_ed_title().trim().to_owned();
        // An authenticator item named by nobody takes the service in its setup key, else its
        // website's name.
        if title.is_empty() && app.get_ed_kind() == view::EDITOR_AUTHENTICATOR {
            title = view::authenticator_title(&totp, &app.get_ed_url());
        }
        if title.is_empty() {
            self.set_error(
                if app.get_ed_kind() == view::EDITOR_AUTHENTICATOR && totp.is_empty() {
                    error::TOTP_REQUIRED
                } else {
                    error::TITLE_REQUIRED
                },
                "",
            );
            return;
        }
        if !totp.is_empty() && Totp::parse(&totp).is_err() {
            self.set_error(error::BAD_TOTP, "");
            return;
        }
        let Some(editing) = self.state.borrow().editing else {
            return;
        };
        let existing = editing.and_then(|id| {
            self.state
                .borrow()
                .session
                .as_ref()?
                .vault
                .get_item(&id)
                .ok()
        });
        let kind = view::editor_kind_to_kind(app.get_ed_kind());
        if app.get_ed_kind() == view::EDITOR_AUTHENTICATOR && totp.is_empty() {
            self.set_error(error::TOTP_REQUIRED, "");
            return;
        }
        // Linked to a login: the code goes into it.
        let linked = self.state.borrow().link_to;
        if app.get_ed_kind() == view::EDITOR_AUTHENTICATOR
            && let Some(login) = linked
        {
            return self.save_linked(login, &totp);
        }
        // An SSH key's private key typed or pasted in its field is taken in first.
        if app.get_ed_kind() == view::EDITOR_SSH
            && (app.get_ed_ssh_private_open() || !app.get_ed_ssh_private_text().trim().is_empty())
        {
            if !self.commit_private_text() {
                return;
            }
            self.close_private_text();
        }
        let start = self.state.borrow().editor_start.clone();
        let mut item = existing
            .or(start)
            .unwrap_or_else(|| ItemData::new(kind, &title));
        item.kind = kind;
        item.title = title;
        if item.set_tags(&app.get_ed_tags()).is_err() {
            self.set_error(error::BAD_TAGS, "");
            return;
        }
        let expires = app.get_ed_expires();
        item.expires_at = if expires.trim().is_empty() {
            0
        } else if let Some(at) = view::parse_date(&expires) {
            at
        } else {
            self.set_error(error::BAD_EXPIRY, "");
            return;
        };
        item.no_browser = app.get_ed_critical();
        item.critical = app.get_ed_critical();
        item.template = app.get_ed_template();
        item.username = app.get_ed_username().to_string();
        if item.username.trim().is_empty() && app.get_ed_kind() == view::EDITOR_AUTHENTICATOR {
            item.username = vault_core::totp::names(&totp).account;
        }
        let before = Zeroizing::new(std::mem::take(&mut item.password));
        item.password = self.state.borrow().secrets[field::ITEM_PASSWORD]
            .as_str()
            .to_owned();
        // A saved login's password replaced: asked first (the old one goes into its history).
        if editing.is_some()
            && kind == ItemKind::Login
            && !before.is_empty()
            && *before != item.password
            && !self.take_confirmed(confirm::kind::SAVE_PASSWORD)
        {
            self.ask_confirm(confirm::kind::SAVE_PASSWORD, 0, &item.title);
            return;
        }
        // An app typed but not added yet is added now (or its mistake shown).
        if !app.get_ed_new_app().trim().is_empty() && !self.editor_add_app() {
            return;
        }
        // The websites as the field says, the Android apps as the editor's rows do.
        let apps: Vec<String> = app
            .get_ed_apps()
            .iter()
            .map(|row| row.address.to_string())
            .collect();
        item.urls = view::edited_urls(&item.urls, &app.get_ed_url(), &apps);
        // A new login like one already saved (the same account on its site, or the same name
        // and username): asked first, so the vault doesn't fill up with copies of it.
        if editing.is_none() && kind == ItemKind::Login {
            let like = {
                let state = self.state.borrow();
                state.session.as_ref().and_then(|session| {
                    let id = *session.vault.similar_logins(&item, None).first()?;
                    session
                        .vault
                        .get_item(&id)
                        .ok()
                        .map(|other| other.title.clone())
                })
            };
            if let Some(like) = like
                && !self.take_confirmed(confirm::kind::DUPLICATE_LOGIN)
            {
                self.ask_confirm(confirm::kind::DUPLICATE_LOGIN, 0, &like);
                return;
            }
        }
        item.totp = totp.to_string();
        let glyph = app.get_ed_glyph();
        item.icon_url = if glyph.is_empty() {
            view::icon_site(&app.get_ed_icon_url())
        } else {
            view::IconLook::new(&glyph, app.get_ed_glyph_color(), app.get_ed_glyph_bg()).icon_url()
        };
        item.notes = app.get_ed_notes().to_string();
        item.favorite = app.get_ed_favorite();
        item.reprompt = app.get_ed_reprompt();
        item.folder = usize::try_from(app.get_ed_folder() - 1).ok().and_then(|i| {
            let state = self.state.borrow();
            state.session.as_ref()?.vault.folders().get(i).map(|f| f.id)
        });
        // Extra fields as edited (a field needs a name or a value to be kept).
        item.custom_fields = self
            .state
            .borrow()
            .edit_fields
            .iter()
            .filter(|f| !f.name.trim().is_empty() || !f.value.is_empty())
            .map(|f| CustomField {
                name: if f.name.trim().is_empty() {
                    "Field".to_owned()
                } else {
                    f.name.trim().to_owned()
                },
                value: f.value.clone(),
                sensitive: f.sensitive,
            })
            .collect();
        if kind == ItemKind::Card {
            let details = CardDetails {
                number: app.get_ed_card_number().to_string(),
                expiry: app.get_ed_card_expiry().to_string(),
                security_code: app.get_ed_card_code().to_string(),
            };
            if let Err(problem) = details.validate(&item.password) {
                self.set_error(
                    match problem {
                        CardProblem::Number => error::CARD_NUMBER,
                        CardProblem::Expiry => error::CARD_EXPIRY,
                        CardProblem::SecurityCode => error::CARD_CODE,
                        CardProblem::Pin => error::CARD_PIN,
                    },
                    "",
                );
                return;
            }
            details.apply(&mut item);
        }
        if kind == ItemKind::Identity {
            vault_core::identity::set_hidden_details(&mut item, app.get_ed_id_concealed().iter());
            vault_core::identity::set(
                &mut item,
                vault_core::identity::DOCUMENTS_OF,
                if app.get_ed_documents_br() { "BR" } else { "" },
            );
            vault_core::identity::tidy(&mut item);
        }
        if kind == ItemKind::BankAccount {
            self.bank_fields_into(&mut item);
            if self.bank_numbers_wrong(&item) {
                return;
            }
        }
        self.card_account_into(&mut item);
        self.editor_files_into(&mut item);
        if kind == ItemKind::Login {
            // Codes kept from before stay marked as used.
            let mut codes = RecoveryCode::parse_list(&app.get_ed_recovery_codes());
            for code in &mut codes {
                code.used = item
                    .recovery_codes
                    .iter()
                    .any(|old| old.used && old.code == code.code);
            }
            item.recovery_codes = codes;
        }
        item.touch();

        // A changed item the item lock covers (or one read while locked) needs its PIN or
        // password first, typed in the editor. A new item doesn't: it is sealed the next time
        // the item lock opens (`Vault::add_item`).
        let was_locked = item.is_locked();
        item.sealed = None;
        let needs_unlock = editing.is_some()
            && (was_locked
                || self
                    .state
                    .borrow()
                    .session
                    .as_ref()
                    .is_some_and(|s| s.vault.needs_unlock_to_store(&item)));
        if needs_unlock {
            if self.state.borrow().secrets[field::REPROMPT].is_empty() {
                self.set_error(error::SECRETS_LOCKED, "");
            } else {
                self.unlock_secrets(AfterUnlock::SaveItem);
            }
            return;
        }

        let result = {
            let mut state = self.state.borrow_mut();
            let Some(session) = state.session.as_mut() else {
                return;
            };
            match editing {
                Some(id) => session.vault.update_item(&id, &item).map(|()| id),
                None => session.vault.add_item(&item),
            }
        };
        // The generator's result typed or pasted in by hand is now this item's password.
        let generated = self
            .state
            .borrow()
            .generated
            .as_ref()
            .is_some_and(|value| !item.password.is_empty() && value.as_str() == item.password);
        if result.is_ok() && generated {
            self.forget_generated_result();
        }
        match result {
            Ok(id) => {
                if self.save_vault() {
                    self.state.borrow_mut().selected = Some(id);
                    self.close_editor();
                    self.refresh_list();
                    self.show_detail();
                    self.notify(notice::SAVED, "");
                    self.start_icon_fetch();
                }
            }
            Err(err) => {
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
            }
        }
    }

    fn toggle_show_password(&self) {
        let app = self.app();
        if app.get_editor_password_shown().is_empty() {
            let text =
                SharedString::from(self.state.borrow().secrets[field::ITEM_PASSWORD].as_str());
            app.set_editor_password_shown(text);
        } else {
            app.set_editor_password_shown(SharedString::new());
        }
    }

    fn generate_for_item(&self) {
        if let Some(password) = self.generate() {
            let bits = f64::from(self.app().get_gen_bits());
            self.state.borrow_mut().editor_generated = Some((file_hash(password.as_bytes()), bits));
            self.edit_secret(field::ITEM_PASSWORD as i32, |buffer| {
                buffer.set(&password);
            });
            self.app()
                .set_editor_password_shown(SharedString::from(password.as_str()));
        }
    }

    // -----------------------------------------------------------------------------------------
    // Generator
    // -----------------------------------------------------------------------------------------

    fn regenerate(&self) {
        if let Some(value) = self.generate() {
            self.app().set_gen_result(value.as_str().into());
            self.state.borrow_mut().generated = Some(value);
        }
    }

    /// The generator's current result is forgotten, on the page and in Rust (a new one is made
    /// the next time the generator opens): once it went into an item, it is that item's
    /// password, shown and copied only as the item allows.
    pub(crate) fn forget_generated_result(&self) {
        self.state.borrow_mut().generated = None;
        self.app().set_gen_result(SharedString::new());
    }

    fn open_generator(&self) {
        let app = self.app();
        app.set_panel(Panel::Generator);
        app.set_gen_history_shown(false);
        self.set_error(error::NONE, "");
        if app.get_gen_result().is_empty() {
            self.regenerate();
        }
        self.state.borrow_mut().generated_shown = None;
        self.fill_generated_history();
    }

    fn copy_generated(&self) {
        self.copy_generated_verified();
    }

    fn copy_generated_verified(&self) {
        let value = self.state.borrow().generated.clone();
        if let Some(value) = value {
            self.record_generated(&value, "");
            self.copy(value, true, notice::GENERATED_COPIED);
        }
    }

    fn use_generated(&self) {
        let value = self.state.borrow().generated.clone();
        let editing = self.state.borrow().editing.is_some();
        if let (Some(value), true) = (value, editing) {
            self.record_generated(&value, "");
            self.edit_secret(field::ITEM_PASSWORD as i32, |buffer| {
                buffer.set(&value);
            });
            // Handed to the editor: no longer the generator's to show.
            self.forget_generated_result();
            let app = self.app();
            app.set_editor_password_shown(SharedString::from(value.as_str()));
            app.set_panel(Panel::Editor);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Settings
    // -----------------------------------------------------------------------------------------

    /// A Settings dialog opens: nothing left from before (an error, what was typed).
    fn open_settings_dialog(&self, kind: i32) {
        self.set_error(error::NONE, "");
        let app = self.app();
        app.set_kdf_failed(false);
        app.set_keyfile_failed(false);
        app.set_guard_failed(false);
        app.set_sync_setup_error(SharedString::new());
        self.clear_settings_secrets();
        if kind == dialog::SERVER_ADDRESS || kind == dialog::BACKUP_ADDRESS {
            self.fill_server_address(kind == dialog::BACKUP_ADDRESS);
        }
        app.set_settings_dialog(kind);
    }

    /// A Settings dialog was closed without its change: what was typed in it is forgotten.
    fn close_settings_dialog(&self) {
        self.state.borrow_mut().browser_disconnect = None;
        self.clear_settings_secrets();
        self.set_error(error::NONE, "");
        self.app().set_settings_dialog(dialog::NONE);
    }

    fn clear_settings_secrets(&self) {
        for index in [
            field::CURRENT,
            field::NEW,
            field::NEW_AGAIN,
            field::KDF_CURRENT,
            field::KEYFILE_CURRENT,
            field::GUARD_NEW,
            field::GUARD_CURRENT,
            field::CONFIRM_MASTER,
        ] {
            self.clear_secret(index);
        }
    }

    /// A Settings dialog's action (kinds 5 to 9). Removing the backup server only asks; the
    /// others go ahead once the master password typed in the dialog opens the vault file.
    fn confirm_settings(&self, kind: i32) {
        if kind == dialog::REMOVE_BACKUP {
            return self.settings_confirmed(kind);
        }
        let typed = Zeroizing::new(
            self.state.borrow().secrets[field::CONFIRM_MASTER]
                .as_str()
                .to_owned(),
        );
        if typed.is_empty() {
            return self.set_error(error::WRONG_CURRENT, "");
        }
        let Some(session) = self.state.borrow_mut().session.take() else {
            return;
        };
        let path = self.state.borrow().path.clone();
        self.run_job(move || match verify_current(&path, &typed, &session) {
            Ok(()) => JobResult::SettingsConfirmed { session, kind },
            Err((code, detail)) => JobResult::Failed {
                code,
                detail,
                session: Some(session),
            },
        });
    }

    fn settings_confirmed(&self, kind: i32) {
        let app = self.app();
        app.set_settings_dialog(dialog::NONE);
        match kind {
            dialog::STOP_SYNC => self.sync_stop(),
            dialog::REMOVE_DEVICE => self.sync_remove_device(app.get_sync_removing()),
            // The invite shows in a dialog of its own once the server made it.
            dialog::ADD_DEVICE => self.sync_add_device(),
            dialog::REMOVE_BACKUP => self.sync_remove_backup(),
            dialog::DISCONNECT => self.forget_pairing(),
            _ => {}
        }
    }

    fn open_settings(&self) {
        let app = self.app();
        let settings = self.state.borrow().settings.clone();
        app.set_auto_lock_minutes(settings.auto_lock_minutes as i32);
        app.set_lock_with_windows(settings.lock_with_windows);
        app.set_secure_desktop(settings.secure_desktop);
        app.set_allow_capture(settings.allow_capture);
        app.set_lock_on_tray(settings.lock_on_tray);
        app.set_conceal_on_blur(settings.conceal_on_blur);
        app.set_quick_hotkey(i32::from(settings.quick_hotkey.min(2)));
        app.set_cli_link(settings.cli_link);
        app.set_ai_agents(settings.ai_agents);
        app.set_lock_hotkey(i32::from(settings.lock_hotkey.min(2)));
        app.set_master_session_hours(
            i32::try_from(quick_unlock::session_hours(settings.master_session_hours)).unwrap_or(12),
        );
        app.set_clipboard_seconds(settings.clipboard_clear_seconds as i32);
        app.set_website_icons(settings.website_icons);
        app.set_leak_watch(settings.leak_watch);
        app.set_update_checks(settings.update_checks);
        app.set_update_install(settings.update_install);
        app.set_close_to_tray(settings.close_to_tray);
        app.set_windows_notifications(settings.windows_notifications);
        app.set_start_in_tray(settings.start_in_tray);
        app.set_start_at_sign_in(self.starts_at_sign_in());
        app.set_browser_locked_fill(settings.browser_locked_fill);
        app.set_browser_extension(settings.browser_extension);
        app.set_ssh_agent(settings.ssh_agent);
        app.set_browser_saves(settings.browser_saves);
        app.set_browser_passkeys(settings.browser_passkeys);
        app.set_browser_warnings(settings.browser_warnings);
        app.set_browser_fill_notices(settings.browser_fill_notices);
        app.set_browser_check_certificates(settings.browser_check_certificates);
        app.set_browser_always_asks(settings.browser_always_asks);
        app.set_browser_whole_vault(settings.browser_whole_vault);
        app.set_browser_ask_way(self.browser_ask_way());
        app.set_backdrop_on(settings.backdrop);
        app.set_settings_dialog(dialog::NONE);
        self.show_browser_connections();
        app.set_extension_steps(false);
        self.show_extension_browsers();
        self.show_extension_source();
        self.show_site_rules();
        self.show_vault_settings();
        self.state.borrow_mut().security_log_page = 0;
        self.show_security_log();
        hide_kit_keys(&app);
        clear_kit_parts(&app);
        app.set_panel(Panel::Settings);
        self.set_error(error::NONE, "");
    }

    // -----------------------------------------------------------------------------------------
    // Import & export
    // -----------------------------------------------------------------------------------------

    fn open_transfer(&self) {
        let app = self.app();
        self.clear_secret(field::CURRENT);
        if self.state.borrow().pending_import.is_none() {
            app.set_import_stage(0);
        }
        self.show_sources();
        app.set_panel(Panel::Transfer);
        self.set_error(error::NONE, "");
    }

    fn import_choose(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return; // no dialogs in headless tests: they call start_import directly
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Import from another password manager")
            .add_filter("Password exports", self.source_extensions())
            .add_filter("All files", &["*"])
            .pick_file()
        {
            self.start_import(path);
        }
    }

    /// Reads the chosen file; protected files first ask for their password. (The "Choose a
    /// file" button calls this after its dialog; tests and the screenshot tool call it directly.)
    pub fn start_import(&self, path: PathBuf) {
        let app = self.app();
        let bytes = match files::read_limited(&path, vault_import::MAX_INPUT_BYTES) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(err) => {
                self.set_error(error::IMPORT, &err.to_string());
                return;
            }
        };
        let format = vault_import::detect_format(&bytes);
        if self.state.borrow().import_source == Some(Source::ProtectedExport)
            && format != vault_import::Format::Sealed
        {
            return self.set_error(error::IMPORT_PROTECTED, "");
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        app.set_import_file(SharedString::from(name));
        app.set_import_plaintext(!format.needs_password());
        self.set_error(error::NONE, "");
        self.state.borrow_mut().pending_import = Some(PendingImport {
            path,
            bytes,
            format,
            report: None,
        });
        if format.needs_password() {
            self.clear_secret(field::IMPORT);
            app.set_import_stage(1);
        } else {
            self.parse_import();
        }
    }

    /// Parses the pending file on a worker thread, with the file's password when required.
    fn parse_import(&self) {
        let (bytes, format) = match self.state.borrow().pending_import.as_ref() {
            Some(pending) => (pending.bytes.clone(), pending.format),
            None => return,
        };
        let password = Zeroizing::new(
            self.state.borrow().secrets[field::IMPORT]
                .as_str()
                .to_owned(),
        );
        self.run_job(move || {
            let parsed = vault_import::import(&bytes, format, &password, None);
            match parsed {
                Ok(report) => JobResult::ImportParsed { report },
                Err(err) => JobResult::Failed {
                    code: error::IMPORT,
                    detail: err.to_string(),
                    session: None,
                },
            }
        });
    }

    fn import_parsed(&self, report: vault_import::ImportReport) {
        self.clear_secret(field::IMPORT);
        let app = self.app();
        let preview = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            report.preview(&session.vault)
        };
        match preview {
            Ok(_) => {
                if !self.show_review(&report) {
                    return;
                }
                let mut warnings: Vec<&str> =
                    report.warnings.iter().take(4).map(String::as_str).collect();
                let more = report.warnings.len().saturating_sub(4);
                let more_text = format!("… and {more} more");
                if more > 0 {
                    warnings.push(&more_text);
                }
                app.set_import_warnings(SharedString::from(warnings.join("\n")));
                app.set_import_stage(2);
            }
            Err(err) => {
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
                return;
            }
        }
        if let Some(pending) = self.state.borrow_mut().pending_import.as_mut() {
            pending.report = Some(report);
        }
    }

    fn import_confirm(&self) {
        let Some(report) = self
            .state
            .borrow_mut()
            .pending_import
            .as_mut()
            .and_then(|p| p.report.take())
        else {
            return;
        };
        let target = self.import_target();
        let include = std::mem::take(&mut self.state.borrow_mut().import_include);
        let (before, was_unsaved, outcome) = {
            let mut state = self.state.borrow_mut();
            let was_unsaved = state.unsaved;
            let Some(session) = state.session.as_mut() else {
                return;
            };
            let before = session.vault.snapshot();
            let outcome = report.add_selected(&mut session.vault, &include, &target);
            (before, was_unsaved, outcome)
        };
        match outcome {
            Ok(outcome) if self.save_vault() => {
                let app = self.app();
                app.set_import_added(i32::try_from(outcome.added).unwrap_or(i32::MAX));
                app.set_import_stage(3);
                self.refresh_list();
                self.notify(notice::IMPORTED, &outcome.added.to_string());
                self.start_icon_fetch();
            }
            failed => {
                let mut state = self.state.borrow_mut();
                if let Some(session) = state.session.as_mut() {
                    session.vault.roll_back(before);
                }
                state.unsaved = was_unsaved;
                if let Some(pending) = state.pending_import.as_mut() {
                    pending.report = Some(report);
                }
                state.import_include = include;
                drop(state);
                if let Err(err) = failed {
                    let (code, detail) = self.core_error(&err);
                    self.set_error(code, &detail);
                }
            }
        }
    }

    fn import_cancel(&self) {
        self.state.borrow_mut().pending_import = None;
        self.clear_secret(field::IMPORT);
        self.app().set_import_stage(0);
        self.set_error(error::NONE, "");
    }

    /// Overwrites and deletes the unencrypted export that was just imported: the very file that
    /// was read (another one put at that path meanwhile is left alone).
    fn import_wipe(&self) {
        let read = self
            .state
            .borrow()
            .pending_import
            .as_ref()
            .map(|p| (p.path.clone(), p.bytes.clone()));
        if let Some((path, bytes)) = read {
            match files::wipe_if_same(&path, &bytes) {
                Ok(()) => self.notify(notice::SOURCE_WIPED, ""),
                Err(err) => {
                    self.set_error(error::FILE, &err.to_string());
                    return;
                }
            }
        }
        self.import_cancel();
    }

    /// A copy of the (encrypted) vault file, wherever the user wants it.
    fn export_backup(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return;
        }
        let name = format!("vault-backup-{}.vault", view::date(view::now_unix()));
        let Some(target) = rfd::FileDialog::new()
            .set_title("Save a backup copy of the vault")
            .set_file_name(&name)
            .add_filter("Vault", &["vault"])
            .save_file()
        else {
            return;
        };
        self.save_confirmed_backup(&target);
    }

    /// Writes the copy, reads it back, and calls it done only when it is the vault file byte
    /// for byte and opens with this vault's key (every byte authenticated, no password asked
    /// again). A copy that fails is deleted.
    ///
    /// The file copied must be the one this window last read or wrote, at the revision open
    /// here: a vault file replaced meanwhile (by an older copy of this same vault, still
    /// authentic) is not saved as "the backup of the vault as it is now".
    pub(crate) fn save_confirmed_backup(&self, target: &std::path::Path) {
        self.set_error(error::NONE, "");
        let source = self.state.borrow().path.clone();
        let bytes = match storage::read(&source) {
            Ok(bytes) => bytes,
            Err(err) => {
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
                return;
            }
        };
        if self
            .state
            .borrow()
            .session
            .as_ref()
            .is_none_or(|session| session.file_hash != file_hash(&bytes))
        {
            self.set_error(error::CHANGED_OUTSIDE, "");
            return;
        }
        // Everything knowable from the bytes is checked before the target is touched: a copy
        // refused after writing would be deleted, and with it a good backup it replaced, or
        // the vault file itself.
        if same_path(target, &source) {
            self.set_error(error::FILE, "that is the vault file itself");
            return;
        }
        let fit = (|| -> Result<(), String> {
            let state = self.state.borrow();
            let session = state.session.as_ref().ok_or("the vault is locked")?;
            let revision = session
                .vault
                .check_copy(&bytes)
                .map_err(|e| e.to_string())?;
            if revision != session.vault.revision() {
                return Err("the vault file is not the revision open here".into());
            }
            Ok(())
        })();
        if let Err(detail) = fit {
            self.set_error(error::OTHER, &detail);
            return;
        }
        if let Err(err) = storage::write_atomic(target, &bytes) {
            let (code, detail) = self.core_error(&err);
            self.set_error(code, &detail);
            return;
        }
        let checked = (|| -> Result<(), String> {
            let back = storage::read(target).map_err(|e| e.to_string())?;
            if storage::fingerprint(&back) != storage::fingerprint(&bytes) {
                return Err("the copy read back differs from the vault file".into());
            }
            Ok(())
        })();
        match checked {
            Ok(()) => self.notify_long(
                notice::BACKUP_SAVED,
                &backup_summary(target, bytes.len(), view::now_unix()),
            ),
            Err(detail) => {
                let _ = std::fs::remove_file(target);
                self.set_error(error::BACKUP_CHECK, &detail);
            }
        }
    }

    /// The format chosen on the page (app.slint `export-format`; 0 is the encrypted backup).
    fn export_format(&self) -> ExportFormat {
        match self.app().get_export_format() {
            5 => ExportFormat::Cxf,
            4 => ExportFormat::Kdbx,
            3 => ExportFormat::Sealed,
            2 => ExportFormat::Csv,
            _ => ExportFormat::Json,
        }
    }

    /// "Export…": the dialog, with what this vault's file leaves out and what anyone who gets
    /// it reads. Locked items can't be counted (nor exported): that is said there, and counted
    /// when the master password opens them (`export_verified`).
    fn ask_export(&self) {
        let counted = match self.state.borrow().session.as_ref() {
            Some(session) => vault_import::export_report(&session.vault, self.export_format()),
            None => return,
        };
        self.forget_export_secrets();
        let app = self.app();
        app.set_export_recounted(false);
        match counted {
            Ok(report) => {
                app.set_export_counts(export_counts(&report));
                self.set_error(error::NONE, "");
            }
            Err(err) => {
                app.set_export_counts(ExportCounts::default());
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
            }
        }
        app.set_export_asking(true);
    }

    fn cancel_export(&self) {
        self.app().set_export_asking(false);
        self.forget_export_secrets();
        self.set_error(error::NONE, "");
    }

    /// What the export dialog asks for: nothing typed for an earlier try stays.
    fn forget_export_secrets(&self) {
        for secret in [field::CURRENT, field::NEW, field::NEW_AGAIN] {
            self.clear_secret(secret);
        }
        self.use_export_keyfile(None);
    }

    /// The export dialog's "Add a keyfile…": any file of the person's (KeePass hashes it).
    fn choose_export_keyfile(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return; // no dialogs in headless tests: they call use_export_keyfile directly
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Keyfile for the KeePass database")
            .pick_file()
        {
            self.use_export_keyfile(Some(path));
        }
    }

    /// The KeePass export's keyfile: the file at `path` (read now, at most 16 MB), or none.
    pub fn use_export_keyfile(&self, path: Option<PathBuf>) {
        let app = self.app();
        let Some(path) = path else {
            self.state.borrow_mut().export_keyfile = None;
            app.set_export_keyfile_name(SharedString::new());
            return;
        };
        let read = std::fs::metadata(&path)
            .map_err(|err| err.to_string())
            .and_then(|meta| {
                if meta.len() > 16 * 1024 * 1024 {
                    Err("a keyfile of more than 16 MB".to_owned())
                } else {
                    std::fs::read(&path).map_err(|err| err.to_string())
                }
            });
        match read {
            Ok(bytes) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                app.set_export_keyfile_name(SharedString::from(name.as_str()));
                self.state.borrow_mut().export_keyfile = Some((name, Zeroizing::new(bytes)));
                self.set_error(error::NONE, "");
            }
            Err(detail) => self.set_error(error::FILE, &detail),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Authenticator: a QR code from a picture
    // -----------------------------------------------------------------------------------------

    fn code_from_picture(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return; // no dialogs in headless tests: they call read_code_picture directly
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_title("A picture of a QR code")
            .add_filter("Pictures", &["png", "jpg", "jpeg", "gif", "bmp", "webp"])
            .pick_file()
        {
            self.read_code_picture(path);
        }
    }

    /// Authenticator → Paste a QR picture, or Ctrl+V there: the clipboard's picture (a
    /// screenshot of the site's QR code) read as a picture file is. Nothing of it is kept.
    pub fn code_from_clipboard(&self) {
        let Some((width, height, pixels)) = vault_platform::clipboard::paste_picture(8000) else {
            self.set_error(error::NO_PICTURE_PASTED, "");
            return;
        };
        self.use_code_found(crate::qr::key_in_pixels(width, height, &pixels), None);
    }

    /// The QR code in the picture at `path`: a site's key opens the editor of a new code item
    /// with it; another authenticator app's transfer code goes to the import review, its keys
    /// one item each.
    pub fn read_code_picture(&self, path: PathBuf) {
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(err) => {
                self.set_error(error::PICTURE, &err.to_string());
                return;
            }
        };
        self.use_code_found(crate::qr::key_in_picture(&bytes), Some(path));
    }

    /// What a QR picture held (from the file at `path`, or pasted when `None`).
    fn use_code_found(
        &self,
        found: Result<Zeroizing<String>, crate::qr::Problem>,
        path: Option<PathBuf>,
    ) {
        let app = self.app();
        let text = match found {
            Ok(text) => text,
            Err(crate::qr::Problem::Unreadable(detail)) => {
                self.set_error(error::PICTURE, &detail);
                return;
            }
            Err(crate::qr::Problem::NoCode) => {
                self.set_error(error::NO_QR_KEY, "");
                return;
            }
        };
        if text.to_ascii_lowercase().starts_with("otpauth-migration:")
            && app.get_panel() == Panel::Editor
        {
            // Many keys at once go through the import review, not into one item.
            self.set_error(error::NO_QR_KEY, "");
            return;
        }
        if text.to_ascii_lowercase().starts_with("otpauth-migration:") {
            // The import review, as for an export file: its keys, to choose from. A pasted
            // picture leaves no file behind to delete.
            self.open_transfer();
            let name = path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            app.set_import_file(SharedString::from(name));
            app.set_import_plaintext(path.is_some());
            self.state.borrow_mut().pending_import = Some(PendingImport {
                path: path.unwrap_or_default(),
                bytes: Zeroizing::new(text.as_bytes().to_vec()),
                format: vault_import::Format::OtpLinks,
                report: None,
            });
            self.parse_import();
            return;
        }
        if Totp::parse(&text).is_err() {
            self.set_error(error::NO_QR_KEY, "");
            return;
        }
        // The editor open: the key goes into its setup key.
        if app.get_panel() == Panel::Editor && self.state.borrow().editing.is_some() {
            self.code_into_editor(&text);
            return;
        }
        let names = vault_core::totp::names(&text);
        self.open_editor(None);
        let title = if names.issuer.is_empty() {
            names.account.as_str()
        } else {
            names.issuer.as_str()
        };
        app.set_ed_title(SharedString::from(title));
        app.set_ed_username(SharedString::from(names.account.as_str()));
        self.set_setup_key(&text);
        self.note_code_names(&names);
        self.set_error(error::NONE, "");
    }

    /// The session back from an export's check. The master password opened the item lock for
    /// the export only: it closes again, unless it was open before.
    fn put_back(&self, mut session: Session) {
        if !self.state.borrow().secrets_open {
            session.vault.lock_secrets();
        }
        self.state.borrow_mut().session = Some(session);
    }

    /// After the master password check: writes the export to a file the user picks. What the
    /// file holds must be what the dialog showed: anything else (the master password opened
    /// locked items, a sync changed the vault) is shown first and confirmed again, and with
    /// no dialog there is no export.
    fn export_verified(&self, session: Session) {
        let app = self.app();
        if !app.get_export_asking() {
            self.put_back(session);
            self.forget_export_secrets();
            return;
        }
        let format = self.export_format();
        let csv = format == ExportFormat::Csv;
        // The exports protected by a password chosen for the file.
        let protected = matches!(format, ExportFormat::Sealed | ExportFormat::Kdbx);
        let counted = vault_import::export_report(&session.vault, format)
            .map(|report| export_counts(&report));
        if counted.as_ref().ok() != Some(&app.get_export_counts()) {
            self.put_back(session);
            match counted {
                Ok(counts) => {
                    app.set_export_counts(counts);
                    app.set_export_recounted(true);
                }
                Err(err) => {
                    self.clear_secret(field::CURRENT);
                    let (code, detail) = self.core_error(&err);
                    self.set_error(code, &detail);
                }
            }
            return;
        }
        self.clear_secret(field::CURRENT);
        let file_password =
            Zeroizing::new(self.state.borrow().secrets[field::NEW].as_str().to_owned());
        if protected && let Some(code) = self.export_password_problem() {
            self.put_back(session);
            self.set_error(code, "");
            return;
        }
        // What the export dialog asked is checked: it closes, and the file is made.
        self.app().set_export_asking(false);
        let sealed = session
            .vault
            .summaries()
            .is_ok_and(|all| all.iter().any(|s| s.locked));
        let text: Result<Zeroizing<Vec<u8>>, CoreError> = if sealed {
            Err(CoreError::SecretsLocked)
        } else if format == ExportFormat::Kdbx {
            let keyfile = self.state.borrow_mut().export_keyfile.take();
            vault_import::export_kdbx(
                &session.vault,
                &file_password,
                keyfile.as_ref().map(|(_, bytes)| bytes.as_slice()),
            )
        } else if protected {
            vault_import::export_sealed(&session.vault, &file_password).map(Zeroizing::new)
        } else if format == ExportFormat::Cxf {
            vault_import::export_cxf(&session.vault).map(|t| Zeroizing::new(t.as_bytes().to_vec()))
        } else if csv {
            vault_import::export_csv(&session.vault).map(|t| Zeroizing::new(t.as_bytes().to_vec()))
        } else {
            vault_import::export_json(&session.vault).map(|t| Zeroizing::new(t.as_bytes().to_vec()))
        };
        self.clear_secret(field::NEW);
        self.clear_secret(field::NEW_AGAIN);
        self.use_export_keyfile(None);
        let (runner, vault_path) = {
            let state = self.state.borrow();
            (state.runner, state.path.clone())
        };
        self.put_back(session);
        let text = match text {
            Ok(text) => text,
            Err(err) => {
                let (code, detail) = self.core_error(&err);
                self.set_error(code, &detail);
                return;
            }
        };
        let (extension, name) = match format {
            ExportFormat::Kdbx => ("kdbx", "vault-export.kdbx"),
            ExportFormat::Sealed => ("vaultx", "vault-export.vaultx"),
            ExportFormat::Csv => ("csv", "vault-export.csv"),
            ExportFormat::Cxf => ("json", "vault-export-cxf.json"),
            ExportFormat::Json => ("json", "vault-export.json"),
        };
        let target = match runner {
            // Headless tests: next to the test vault.
            Runner::Inline => Some(vault_path.with_extension(match format {
                ExportFormat::Cxf => "export-cxf.json".to_owned(),
                _ => format!("export.{extension}"),
            })),
            Runner::Thread => rfd::FileDialog::new()
                .set_title(if protected {
                    "Export protected by a password"
                } else {
                    "Export without encryption"
                })
                .set_file_name(name)
                .add_filter(
                    match format {
                        ExportFormat::Kdbx => "KeePass database",
                        ExportFormat::Sealed => "Protected export",
                        ExportFormat::Csv => "CSV",
                        ExportFormat::Cxf => "Credential Exchange (JSON)",
                        ExportFormat::Json => "JSON",
                    },
                    &[extension],
                )
                .save_file(),
        };
        let Some(target) = target else { return };
        let written = if protected {
            storage::write_new_copy(&target, text.as_slice()).map_err(anyhow::Error::from)
        } else {
            files::write_private_new(&target, text.as_slice())
        };
        match written {
            Ok(()) => {
                self.log_now(security_log::kind::EXPORTED, extension);
                self.notify(notice::EXPORTED, &target.display().to_string());
            }
            Err(err) => self.set_error(error::FILE, &err.to_string()),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Emergency kit page, printing and PDF
    // -----------------------------------------------------------------------------------------

    fn open_kit(&self) {
        let app = self.app();
        hide_kit_keys(&app);
        app.set_kit_keys_shown(false);
        clear_kit_parts(&app);
        self.clear_secret(field::CURRENT);
        app.set_panel(Panel::Kit);
        self.refresh_kit_lock();
        self.set_error(error::NONE, "");
    }

    fn show_verified_kit(&self) {
        let state = self.state.borrow();
        let Some(session) = state.session.as_ref() else {
            return;
        };
        let app = self.app();
        show_kit_keys(&app, &session.vault, &session.secret_key);
        drop(state);
        self.log_now(security_log::kind::KIT_SHOWN, "");
        self.refresh_kit_lock();
        app.set_kit_keys_shown(true);
    }

    fn kit_output_allowed(&self) -> bool {
        let state = self.state.borrow();
        match self.app().get_screen() {
            Screen::Onboarding => state.pending.is_some(),
            Screen::Vault => {
                self.app().get_panel() == Panel::Kit
                    && state.session.is_some()
                    && !self.item_lock_closed()
            }
            _ => false,
        }
    }

    /// The kit currently on screen as a PDF, with a file name. `None` until the keys are shown.
    /// Protected by the kit's PDF password (CRYPTO.md §3.10), which the PDF viewer asks for.
    /// `print`: include the recovery parts' pages. On Windows these go to the printer from
    /// memory. The viewer fallback on other platforms protects the temporary PDF with keys.
    /// Otherwise the kit to keep in a file: the Secret Key's page only (the three parts
    /// together open the vault without the master password).
    fn kit_pdf(&self, print: bool) -> Option<anyhow::Result<(String, Zeroizing<Vec<u8>>)>> {
        if !self.kit_output_allowed() {
            return None;
        }
        let app = self.app();
        let secret_key = app.get_kit_secret_key();
        let pdf_password = app.get_kit_pdf_password();
        if secret_key.is_empty() || pdf_password.is_empty() {
            return None;
        }
        let parts = [
            app.get_kit_part_a(),
            app.get_kit_part_b(),
            app.get_kit_part_c(),
        ];
        let vault_id = app.get_vault_id();
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let kit = KitContents {
            secret_key: &secret_key,
            parts: (print && !parts[0].is_empty())
                .then(|| [parts[0].as_str(), parts[1].as_str(), parts[2].as_str()]),
            vault_id: &vault_id,
            created_at,
            filled: app.get_kit_filled(),
            part_c_elsewhere: app.get_kit_part_c_pictured() && app.get_kit_leave_c_out(),
        };
        let bytes = if print && (cfg!(windows) || !kit.filled) {
            Ok(kit_pdf::render(&kit))
        } else {
            kit_pdf::render_protected(&kit, &pdf_password)
        };
        let short_id: String = vault_id.chars().take(8).collect();
        Some(bytes.map(|bytes| (format!("emergency-kit-{short_id}.pdf"), bytes)))
    }

    /// The kit as it would print (`true`) or be saved (tests).
    #[cfg(test)]
    pub(crate) fn kit_pdf_for_test(&self, print: bool) -> Option<Zeroizing<Vec<u8>>> {
        self.kit_pdf(print).map(|made| {
            let bytes = made.unwrap().1;
            if print && !cfg!(windows) && self.app().get_kit_filled() {
                kit_pdf::open_protected(&bytes, &self.app().get_kit_pdf_password()).unwrap()
            } else {
                bytes
            }
        })
    }

    /// Open the Windows print dialog first, then render and spool the kit without a disk file.
    #[cfg(windows)]
    fn print_kit(&self) {
        use raw_window_handle::HasWindowHandle;
        use vault_platform::kit_print::Printer;

        let app = self.app();
        if app.get_kit_secret_key().is_empty() || app.get_kit_printing() {
            return;
        }
        if !self.kit_output_allowed() {
            return;
        }
        let runner = self.state.borrow().runner;
        if runner == Runner::Inline {
            // Headless flows exercise the print preparation without an actual printer.
            if self.kit_pdf(true).is_some_and(|made| made.is_ok()) {
                self.log_now(security_log::kind::KIT_PRINTED, "");
                self.notify(notice::KIT_OPENED, "native");
            }
            return;
        }
        let ticket = self.job_ticket();
        let screen = app.get_screen();
        app.set_kit_printing(true);
        let handle = app.window().window_handle();
        let printer = handle
            .window_handle()
            .map_err(anyhow::Error::from)
            .and_then(|handle| Printer::choose(handle.as_raw()));
        if !self.is_current_job(&ticket) || app.get_screen() != screen {
            app.set_kit_printing(false);
            return;
        }
        let printer = match printer {
            Ok(Some(printer)) => printer,
            Ok(None) => {
                app.set_kit_printing(false);
                return;
            }
            Err(err) => {
                app.set_kit_printing(false);
                return self.set_error(error::KIT_PRINT, &format!("{err:#}"));
            }
        };
        // A modal dialog lets Windows process events. Read no keys if the vault locked or
        // changed while it was open.
        let Some(rendered) = self.kit_pdf(true) else {
            app.set_kit_printing(false);
            return;
        };
        let bytes = match rendered {
            Ok((_, bytes)) => bytes,
            Err(err) => {
                app.set_kit_printing(false);
                return self.set_error(error::KIT_PRINT, &format!("{err:#}"));
            }
        };
        self.set_error(error::NONE, "");
        syncing::off_thread(
            runner,
            move || printer.send(bytes),
            move |controller, result| {
                let app = controller.app();
                app.set_kit_printing(false);
                if !controller.is_current_job(&ticket) || app.get_screen() != screen {
                    return;
                }
                match result {
                    Ok(()) => {
                        controller.log_now(security_log::kind::KIT_PRINTED, "");
                        controller.notify(notice::KIT_OPENED, "native");
                    }
                    Err(err) => controller.set_error(error::KIT_PRINT, &format!("{err:#}")),
                }
            },
        );
    }

    /// On other platforms, open the temporary PDF in the associated viewer.
    #[cfg(not(windows))]
    fn print_kit(&self) {
        let (name, bytes) = match self.kit_pdf(true) {
            None => return,
            Some(Ok(made)) => made,
            Some(Err(err)) => {
                self.set_error(error::FILE, &format!("{err:#}"));
                return;
            }
        };
        let protected = if self.app().get_kit_filled() { "1" } else { "" };
        match files::write_for_printing(&name, &bytes) {
            Ok(path) => {
                // Headless tests stop at writing the file.
                if self.state.borrow().runner == Runner::Thread
                    && let Err(err) = files::open_with_default_app(&path)
                {
                    self.set_error(error::KIT_PRINT, &err.to_string());
                    return;
                }
                self.log_now(security_log::kind::KIT_PRINTED, "");
                self.notify(notice::KIT_OPENED, protected);
            }
            Err(err) => self.set_error(error::FILE, &err.to_string()),
        }
    }

    /// Emergency kit → Save as PDF: the Secret Key's page only (the parts go on paper, or each
    /// to a file of its own: `save_parts_apart`), never in a folder a cloud copies away.
    fn save_kit(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return; // no dialogs in headless tests
        }
        if !self.kit_output_allowed() {
            return;
        }
        let ticket = self.job_ticket();
        let screen = self.app().get_screen();
        let id = self.app().get_vault_id();
        let name = format!(
            "emergency-kit-{}.pdf",
            id.chars().take(8).collect::<String>()
        );
        let Some(path) = rfd::FileDialog::new()
            .set_title("Save emergency kit")
            .set_file_name(&name)
            .add_filter("PDF", &["pdf"])
            .save_file()
        else {
            return;
        };
        if let Some(cloud) = files::cloud_folder(&path) {
            self.set_error(error::KIT_CLOUD, cloud);
            return;
        }
        if !self.is_current_job(&ticket) || self.app().get_screen() != screen {
            return;
        }
        let (_, bytes) = match self.kit_pdf(false) {
            None => return,
            Some(Ok(made)) => made,
            Some(Err(err)) => {
                self.set_error(error::FILE, &format!("{err:#}"));
                return;
            }
        };
        match write_kit_file(&path, &bytes, &self.app().get_kit_pdf_password()) {
            Ok(()) => {
                self.log_now(security_log::kind::KIT_SAVED, "");
                self.notify(notice::KIT_SAVED, &path.display().to_string());
            }
            Err(err) => self.set_error(error::FILE, &format!("{err:#}")),
        }
    }

    /// Emergency kit → Save each part apart: one PDF per recovery part, each in a folder of its
    /// own (a USB drive, another computer…), never one a cloud copies away. Part C kept in its
    /// picture is left out when the paper kit leaves it out. Stops at the first cancel.
    fn save_parts_apart(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return; // no dialogs in headless tests
        }
        if !self.kit_output_allowed() {
            return;
        }
        let ticket = self.job_ticket();
        let screen = self.app().get_screen();
        let app = self.app();
        let parts = [
            app.get_kit_part_a(),
            app.get_kit_part_b(),
            app.get_kit_part_c(),
        ];
        let pdf_password = app.get_kit_pdf_password();
        if parts[0].is_empty() || pdf_password.is_empty() {
            return;
        }
        let leave_c_out = app.get_kit_part_c_pictured() && app.get_kit_leave_c_out();
        let vault_id = app.get_vault_id();
        let short_id: String = vault_id.chars().take(8).collect();
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut used: Vec<(char, std::path::PathBuf)> = Vec::new();
        for (label, part) in vault_core::PartLabel::ALL.into_iter().zip(parts.iter()) {
            if leave_c_out && label == vault_core::PartLabel::C {
                continue;
            }
            let letter = label.letter();
            let Some(path) = rfd::FileDialog::new()
                .set_title(format!(
                    "Save recovery part {letter}: a place of its own, apart from the others"
                ))
                .set_file_name(format!("recovery-part-{letter}-{short_id}.pdf"))
                .add_filter("PDF", &["pdf"])
                .save_file()
            else {
                break;
            };
            if !self.kit_output_allowed()
                || !self.is_current_job(&ticket)
                || app.get_screen() != screen
            {
                return;
            }
            if let Some(cloud) = files::cloud_folder(&path) {
                self.set_error(error::KIT_CLOUD, cloud);
                return;
            }
            let folder = path.parent().map(std::path::Path::to_path_buf);
            if let Some((other, _)) = used
                .iter()
                .find(|(_, earlier)| Some(earlier) == folder.as_ref())
            {
                self.set_error(error::PARTS_TOGETHER, &other.to_string());
                return;
            }
            let written = kit_pdf::render_part_protected(
                label,
                part,
                &vault_id,
                created_at,
                app.get_kit_filled(),
                &pdf_password,
            )
            .and_then(|bytes| write_kit_file(&path, &bytes, &pdf_password));
            if let Err(err) = written {
                self.set_error(error::FILE, &format!("{err:#}"));
                return;
            }
            used.push((letter, folder.unwrap_or_default()));
        }
        if !used.is_empty() {
            self.set_error(error::NONE, "");
            self.notify(notice::PARTS_SAVED, &used.len().to_string());
        }
    }

    /// Emergency kit → hide part C in a picture of the person's own: chosen, saved as a PNG
    /// with the part in its pixels, and read back before it is called done.
    fn save_part_picture(&self) {
        if !self.kit_output_allowed() {
            return;
        }
        let ticket = self.job_ticket();
        let screen = self.app().get_screen();
        let app = self.app();
        let Ok(part) = RecoveryPart::parse(&app.get_kit_part_c()) else {
            return;
        };
        if self.state.borrow().runner == Runner::Inline {
            return; // no dialogs in headless tests
        }
        let Some(cover_path) = rfd::FileDialog::new()
            .set_title("Choose a picture to hide part C in")
            .add_filter("Pictures", &["png", "jpg", "jpeg", "webp", "bmp", "gif"])
            .pick_file()
        else {
            return;
        };
        let picture = match std::fs::read(&cover_path)
            .map_err(anyhow::Error::from)
            .and_then(|cover| part_picture::make(&part, Some(&cover)))
        {
            Ok(picture) => picture,
            Err(err) => {
                self.set_error(error::COVER, &format!("{err:#}"));
                return;
            }
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let name = part_picture::suggested_name(
            cover_path.file_name().and_then(|name| name.to_str()),
            now,
        );
        let mut dialog = rfd::FileDialog::new()
            .set_title("Save the picture")
            .set_file_name(&name)
            .add_filter("PNG", &["png"]);
        if let Some(folder) = cover_path.parent() {
            dialog = dialog.set_directory(folder);
        }
        let Some(target) = dialog.save_file() else {
            return;
        };
        if !self.kit_output_allowed() || !self.is_current_job(&ticket) || app.get_screen() != screen
        {
            return;
        }
        self.write_part_picture(&target, &picture, &part);
    }

    /// Writes the picture, then reads the file back: done only when it gives the part again.
    fn write_part_picture(&self, target: &std::path::Path, picture: &[u8], part: &RecoveryPart) {
        let checked = std::fs::write(target, picture)
            .map_err(anyhow::Error::from)
            .and_then(|()| part_picture::read(&std::fs::read(target)?))
            .and_then(|back| {
                if &back == part {
                    Ok(())
                } else {
                    anyhow::bail!("the saved file gives back another part")
                }
            });
        match checked {
            Ok(()) => {
                // From now on the printed kit leaves part C out (kit page's switch).
                self.app().set_kit_part_c_pictured(true);
                self.notify(notice::PICTURE_SAVED, &target.display().to_string());
            }
            Err(err) => {
                let _ = std::fs::remove_file(target);
                self.set_error(error::COVER, &format!("{err:#}"));
            }
        }
    }

    /// Recovery screen or unlock screen → read a part from the picture that holds it.
    fn choose_part_picture(&self) {
        if self.state.borrow().runner == Runner::Inline {
            return; // no dialogs in headless tests
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose the picture that holds a recovery part")
            .add_filter("PNG", &["png"])
            .pick_file()
        {
            self.read_part_picture(&path);
        }
    }

    /// Puts the part a picture holds into the right field: its own on the recovery screen,
    /// the first empty one on the unlock screen. The field shows only its length.
    fn read_part_picture(&self, path: &std::path::Path) {
        let part = match std::fs::read(path)
            .map_err(anyhow::Error::from)
            .and_then(|file| part_picture::read(&file))
        {
            Ok(part) => part,
            Err(err) => {
                self.set_error(error::PART_PICTURE, &format!("{err:#}"));
                return;
            }
        };
        let index = if self.app().get_screen() == Screen::Recover {
            match part.label() {
                vault_core::PartLabel::A => field::PART_A,
                vault_core::PartLabel::B => field::PART_B,
                vault_core::PartLabel::C => field::PART_C,
            }
        } else if self.state.borrow().secrets[field::PART_A].char_count() == 0 {
            field::PART_A
        } else {
            field::PART_B
        };
        let text = part.to_display_string();
        self.edit_secret(index as i32, |buffer| {
            buffer.set(&text);
        });
        self.set_error(error::NONE, "");
        self.notify(notice::PART_READ, &part.label().letter().to_string());
    }

    fn set_appearance(&self, dark: bool) {
        self.app().global::<Theme>().set_dark(dark);
        self.save_settings();
    }

    /// Settings → Appearance → Language: every screen changes at once.
    fn set_language(&self, choice: i32) {
        let language = crate::i18n::setting_of(choice);
        crate::i18n::apply(&language);
        self.state.borrow_mut().settings.language = language;
        self.save_settings();
    }

    fn save_settings(&self) {
        let app = self.app();
        let settings = device::Settings {
            auto_lock_minutes: u32::try_from(app.get_auto_lock_minutes().clamp(1, 60)).unwrap_or(5),
            lock_with_windows: app.get_lock_with_windows(),
            clipboard_clear_seconds: u32::try_from(app.get_clipboard_seconds().clamp(5, 120))
                .unwrap_or(20),
            dark_theme: app.global::<Theme>().get_dark(),
            website_icons: app.get_website_icons(),
            leak_watch: app.get_leak_watch(),
            update_checks: app.get_update_checks(),
            browser_extension: app.get_browser_extension()
                && self.state.borrow().addons.browser_extension,
            ssh_agent: app.get_ssh_agent(),
            close_to_tray: app.get_close_to_tray(),
            windows_notifications: app.get_windows_notifications(),
            start_in_tray: app.get_start_in_tray(),
            browser_locked_fill: app.get_browser_locked_fill(),
            generator: self.state.borrow().settings.generator.clone(),
            language: self.state.borrow().settings.language.clone(),
            browser_saves: app.get_browser_saves(),
            browser_passkeys: app.get_browser_passkeys(),
            browser_warnings: app.get_browser_warnings(),
            browser_fill_notices: app.get_browser_fill_notices(),
            browser_check_certificates: app.get_browser_check_certificates(),
            browser_always_asks: app.get_browser_always_asks(),
            browser_whole_vault: app.get_browser_whole_vault(),
            backdrop: app.get_backdrop_on(),
            update_install: app.get_update_install(),
            sidebar_hidden: app.get_sidebar_hidden(),
            secure_desktop: app.get_secure_desktop(),
            allow_capture: app.get_allow_capture(),
            site_rules: self.state.borrow().settings.site_rules.clone(),
            // Always so now: Windows Hello opens a vault only after the master password did
            // in this run (kept for older device states).
            master_at_start: true,
            lock_on_tray: app.get_lock_on_tray(),
            conceal_on_blur: app.get_conceal_on_blur(),
            hello_master_days: self.state.borrow().settings.hello_master_days,
            master_session_hours: u32::try_from(app.get_master_session_hours().clamp(
                1,
                i32::try_from(quick_unlock::MAX_SESSION_HOURS).unwrap_or(24),
            ))
            .unwrap_or(quick_unlock::DEFAULT_SESSION_HOURS),
            review_ignored: self.state.borrow().settings.review_ignored.clone(),
            quick_hotkey: u8::try_from(app.get_quick_hotkey().clamp(0, 2)).unwrap_or(1),
            lock_hotkey: u8::try_from(app.get_lock_hotkey().clamp(0, 2)).unwrap_or(0),
            cli_link: app.get_cli_link(),
            ai_agents: self.state.borrow().settings.ai_agents,
        };
        app.global::<Theme>()
            .set_backdrop(i32::from(settings.backdrop));
        app.set_ai_agents(settings.ai_agents);
        let mut device_state = DeviceState::load().unwrap_or_default();
        device_state.settings = settings.clone();
        if let Err(err) = device_state.save() {
            self.set_error(error::FILE, &err.to_string());
        }
        let icons_were_on = self.state.borrow().settings.website_icons;
        let watch_was_on = self.state.borrow().settings.leak_watch;
        let update_checks_were_on = self.state.borrow().settings.update_checks;
        let update_install_was_on = self.state.borrow().settings.update_install;
        let browser_was_on = self.state.borrow().settings.browser_extension;
        let agent_was_on = self.state.borrow().settings.ssh_agent;
        let cli_was_on = self.state.borrow().settings.cli_link;
        let session_was = self.state.borrow().settings.master_session_hours;
        let hotkeys_were = {
            let state = self.state.borrow();
            (state.settings.quick_hotkey, state.settings.lock_hotkey)
        };
        let locked_fill_was_on = self.state.borrow().settings.browser_locked_fill;
        let capture_was = self.state.borrow().settings.allow_capture;
        self.state.borrow_mut().settings = settings.clone();
        if capture_was != settings.allow_capture {
            self.capture_setting_changed();
            if settings.allow_capture {
                self.notify(notice::CAPTURE_ALLOWED, "");
            }
        }
        if session_was != settings.master_session_hours {
            self.master_session_changed();
        }
        if hotkeys_were != (settings.quick_hotkey, settings.lock_hotkey) {
            self.apply_hotkeys();
        }
        if cli_was_on != settings.cli_link {
            self.apply_cli_link();
        }
        if agent_was_on != settings.ssh_agent {
            self.apply_ssh_agent(settings.ssh_agent);
        }
        if browser_was_on != settings.browser_extension {
            self.apply_browser_link(settings.browser_extension);
            // Turned on: the drop box for saving while locked is made now.
            if settings.browser_extension {
                self.open_drop_box();
            }
        }
        if locked_fill_was_on != settings.browser_locked_fill
            || browser_was_on != settings.browser_extension
        {
            if settings.browser_locked_fill && settings.browser_extension {
                self.locked_fill_turned_on();
            } else {
                self.refresh_locked_fill();
            }
        }
        self.restart_auto_lock();
        if !watch_was_on && settings.leak_watch {
            self.watch_leaks();
        }
        if self.install_mode() == vault_platform::install_mode::Mode::Installed {
            // The computer's choices: the update service keeps them.
            self.service_choices_changed(update_checks_were_on, update_install_was_on);
        } else if !update_checks_were_on && settings.update_checks {
            self.update_checks_turned_on();
        }
        match (icons_were_on, settings.website_icons) {
            (false, true) => {
                self.refresh_list();
                self.start_icon_fetch();
            }
            (true, false) => {
                // Turning icons off also forgets them on this device.
                self.forget_icons();
                self.refresh_list();
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------------------------
    // Website icons (opt-in; see vault_platform::website_icons for the privacy model)
    // -----------------------------------------------------------------------------------------

    /// What to draw for an item: its website's icon when there is one to show (any kind: a
    /// card's is its bank's site), else its initial on a colour. An `icon_url` chosen in an
    /// earlier version wins over `url` and is shown even when website icons are off, since
    /// the user asked for that icon.
    fn icon_for(&self, kind: ItemKind, url: &str, icon_url: &str, title: &str) -> IconVisual {
        // A line icon chosen for it (`glyph:name`, here or on the phone) isn't a site or a
        // picture to fetch: it is drawn, in its colours.
        let look = view::IconLook::of_icon_url(icon_url);
        let chosen = !icon_url.trim().is_empty() && look.is_none();
        let key = if chosen {
            favicon::IconSource::parse(icon_url).map(|source| source.key())
        } else {
            favicon::host_of(url).map(|host| favicon::cache_key(&host))
        };
        let (r, g, b) = view::tint(kind, key.as_deref().unwrap_or(title));
        let mut visual = IconVisual {
            image: Image::default(),
            has_image: false,
            initial: SharedString::from(view::initial(title)),
            tint: slint::Color::from_rgb_u8(r, g, b),
            glyph: SharedString::new(),
            glyph_color: 0,
            glyph_bg: 0,
        };
        if let Some(look) = look {
            visual.glyph = look.name.as_str().into();
            visual.glyph_color = look.color;
            visual.glyph_bg = look.background;
            return visual;
        }
        if !chosen && let Some(image) = self.cached_app_icon(url) {
            visual.image = image;
            visual.has_image = true;
            return visual;
        }
        let wanted = chosen || self.state.borrow().settings.website_icons;
        if let Some(image) = key
            .filter(|_| wanted)
            .and_then(|key| self.cached_icon(&key))
        {
            visual.image = image;
            visual.has_image = true;
        }
        visual
    }

    /// A downloaded icon from the encrypted cache, as an image (built once per key).
    fn cached_icon(&self, key: &str) -> Option<Image> {
        let mut state = self.state.borrow_mut();
        if let Some(image) = state.icon_images.get(key) {
            return Some(image.clone());
        }
        let vault = state.session.as_ref().map(|session| &session.vault);
        let pixels = state.icons.get_with_vault(key, vault)?;
        let image = Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
            &pixels,
            favicon::ICON_SIZE,
            favicon::ICON_SIZE,
        ));
        state.icon_images.insert(key.to_owned(), image.clone());
        Some(image)
    }

    fn cached_app_icon(&self, address: &str) -> Option<Image> {
        self.cached_icon(&vault_core::app_address::icon_key(address)?)
    }

    /// An item's icon in a list: as [`Controller::icon_for`], and a bank account's bank (its
    /// monogram in its colour, its website's icon while Website icons is on).
    fn icon_for_summary(&self, s: &vault_core::ItemSummary) -> IconVisual {
        if s.kind != ItemKind::BankAccount {
            return self.icon_for(s.kind, &s.url, &s.icon_url, &s.title);
        }
        let look = view::bank_look(&s.bank);
        let url = view::bank_icon_site(&s.url, look.as_ref());
        let mut visual = self.icon_for(s.kind, url, &s.icon_url, &s.title);
        bank_visual(&mut visual, look.as_ref());
        visual
    }

    fn apply_detail_icon(&self, item: &ItemData) {
        let look = (item.kind == ItemKind::BankAccount)
            .then(|| vault_core::bank::bank_of(item))
            .flatten()
            .and_then(|bank| view::bank_look(&bank.key));
        let url = match (item.urls.first(), &look) {
            (Some(url), _) => url.clone(),
            (None, Some(look)) => look.site.clone(),
            (None, None) => String::new(),
        };
        let mut visual = self.icon_for(item.kind, &url, &item.icon_url, &item.title);
        if item.kind == ItemKind::BankAccount {
            bank_visual(&mut visual, look.as_ref());
        }
        let app = self.app();
        app.set_detail_icon(visual.image);
        app.set_detail_has_icon(visual.has_image);
        app.set_detail_initial(visual.initial);
        app.set_detail_tint(visual.tint);
        app.set_detail_glyph(visual.glyph);
        app.set_detail_glyph_color(visual.glyph_color);
        app.set_detail_glyph_bg(visual.glyph_bg);
    }

    fn icon_cache_path(&self) -> Option<PathBuf> {
        let id = self.state.borrow().session.as_ref()?.vault.id_hex();
        Some(
            vault_platform::paths::app_dir()
                .ok()?
                .join(format!("icons-{id}.cache")),
        )
    }

    fn load_icon_cache(&self) {
        let loaded = self.icon_cache_path().and_then(|path| {
            let sealed = std::fs::read(path).ok()?;
            let state = self.state.borrow();
            let plain = state
                .session
                .as_ref()?
                .vault
                .open_local("icons", &sealed)
                .ok()?;
            IconCache::from_bytes(&plain)
        });
        let mut state = self.state.borrow_mut();
        state.icons = loaded.unwrap_or_default();
        state.icon_images.clear();
        state.fetching_icons = None;
    }

    fn save_icon_cache(&self) {
        let Some(path) = self.icon_cache_path() else {
            return;
        };
        let sealed = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            session.vault.seal_local("icons", &state.icons.to_bytes())
        };
        if let Ok(sealed) = sealed {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = storage::write_atomic(&path, &sealed);
        }
    }

    fn forget_icons(&self) {
        if let Some(path) = self.icon_cache_path() {
            let _ = std::fs::remove_file(storage::backup_path(&path));
            let _ = std::fs::remove_file(path);
        }
        let mut state = self.state.borrow_mut();
        state.icons = IconCache::default();
        state.icon_images.clear();
        state.fetching_icons = None;
    }

    /// Fetches icons for saved sites that don't have one yet, a few sites at a time.
    fn start_icon_fetch(&self) {
        let (work, runner) = {
            let state = self.state.borrow();
            let Some(session) = state.session.as_ref() else {
                return;
            };
            if state.fetching_icons.is_some() {
                return;
            }
            let all_sites = state.settings.website_icons;
            // Every item's website when website icons are on; the icons chosen per item and
            // per folder always (the user asked for those).
            let sources = state
                .summaries
                .iter()
                .filter_map(|s| {
                    if !s.icon_url.trim().is_empty() {
                        favicon::IconSource::parse(&s.icon_url)
                    } else if all_sites && s.kind == ItemKind::BankAccount && s.url.is_empty() {
                        // A bank account's bank: its own website, from the bundled list.
                        view::bank_look(&s.bank)
                            .and_then(|look| favicon::host_of(&look.site))
                            .map(favicon::IconSource::Site)
                    } else if all_sites {
                        favicon::host_of(&s.url).map(favicon::IconSource::Site)
                    } else {
                        None
                    }
                })
                .chain(
                    session
                        .vault
                        .folders()
                        .iter()
                        .filter_map(|folder| favicon::IconSource::parse(&folder.icon_url)),
                );
            (
                favicon::VaultIconBatch::new(&session.vault, &state.icons, sources),
                state.runner,
            )
        };
        if work.is_empty() {
            return;
        }
        let batch = Arc::new(());
        let pending = Arc::downgrade(&batch);
        self.state.borrow_mut().fetching_icons = Some(batch);
        match runner {
            Runner::Inline => {
                let results = std::sync::Mutex::new(Vec::new());
                let encoded = work.run(
                    || true,
                    |key, icon| results.lock().unwrap().push((key, icon)),
                );
                for (key, icon) in results.into_inner().unwrap() {
                    self.icon_fetched(key, icon);
                }
                self.icons_done(encoded);
            }
            Runner::Thread => {
                std::thread::spawn(move || {
                    let encoded = work.run(
                        || pending.strong_count() != 0,
                        |key, icon| {
                            let pending = pending.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if pending.strong_count() != 0
                                    && let Some(controller) = CURRENT.with(|c| c.borrow().upgrade())
                                {
                                    controller.icon_fetched(key, icon);
                                }
                            });
                        },
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        if pending.strong_count() != 0
                            && let Some(controller) = CURRENT.with(|c| c.borrow().upgrade())
                        {
                            controller.icons_done(encoded);
                        }
                    });
                });
            }
        }
    }

    fn icon_fetched(&self, key: String, icon: favicon::Fetched) {
        if self.state.borrow().session.is_none() {
            return; // locked meanwhile: drop the result
        }
        let found = {
            let mut state = self.state.borrow_mut();
            state.icon_images.remove(&key);
            state.icons.insert(key, icon)
        };
        if found {
            self.refresh_list();
            if let Some((_, item)) = self.selected_item() {
                self.apply_detail_icon(&item);
            }
        }
    }

    fn icons_done(&self, icons: Vec<(String, Vec<u8>)>) {
        self.state.borrow_mut().fetching_icons = None;
        self.save_icon_cache();
        if icons.is_empty() {
            return;
        }
        let before = {
            let mut state = self.state.borrow_mut();
            if state.unsaved {
                return;
            }
            let Some(session) = state.session.as_mut() else {
                return;
            };
            let before = session.vault.snapshot();
            let changed = icons.into_iter().fold(false, |changed, (key, png)| {
                session.vault.remember_website_icon(&key, png) | changed
            });
            if !changed {
                return;
            }
            before
        };
        if self.save_vault() {
            self.state.borrow_mut().icon_images.clear();
            self.refresh_list();
            if let Some((_, item)) = self.selected_item() {
                self.apply_detail_icon(&item);
            }
        } else {
            let mut state = self.state.borrow_mut();
            if let Some(session) = state.session.as_mut() {
                session.vault.roll_back(before);
            }
            state.unsaved = false;
        }
    }

    fn change_password(&self) {
        let Some(new_password) = self.new_password_from(field::NEW, field::NEW_AGAIN) else {
            return;
        };
        if !self.review_new_password(passwords::place::CHANGE) {
            return;
        }
        let current = Zeroizing::new(
            self.state.borrow().secrets[field::CURRENT]
                .as_str()
                .to_owned(),
        );
        let Some(session) = self.state.borrow_mut().session.take() else {
            return;
        };
        let path = self.state.borrow().path.clone();
        self.run_job(move || {
            let mut session = session;
            if let Err(failure) = verify_current(&path, &current, &session) {
                return JobResult::Failed {
                    code: failure.0,
                    detail: failure.1,
                    session: Some(session),
                };
            }
            if !file_unchanged(&path, &session.file_hash) {
                return JobResult::Failed {
                    code: error::CHANGED_OUTSIDE,
                    detail: String::new(),
                    session: Some(session),
                };
            }
            let kdf = session.vault.kdf_params().clone();
            // With the secrets open, the item lock's reset copy of its key follows the new
            // master password.
            let was_open = session.vault.secrets_open();
            let _ = session.vault.unlock_secrets_with_master(&current);
            let secret_key = &session.secret_key;
            let keyfile = session.keyfile.as_ref();
            // A failed write leaves the vault as it is on disk (the old password).
            let outcome = session.vault.change_unlock(|vault| {
                let changed = vault.change_password(&new_password, secret_key, keyfile, &kdf);
                if !was_open {
                    vault.lock_secrets();
                }
                changed?;
                let bytes = vault.to_bytes()?;
                storage::write_vault(&path, &bytes, vault, Some(&session.file_hash))?;
                Ok(file_hash(&bytes))
            });
            match outcome {
                Ok(hash) => {
                    session.file_hash = hash;
                    let _ =
                        device::record_revision(&session.vault.id_hex(), session.vault.revision());
                    JobResult::PasswordChanged {
                        session,
                        kdf_seconds: None,
                    }
                }
                Err(err) => JobResult::Failed {
                    code: error::FILE,
                    detail: err.to_string(),
                    session: Some(session),
                },
            }
        });
    }

    fn verify_then(&self, action: KitAction) {
        if matches!(action, KitAction::Export)
            && self.export_format() == ExportFormat::Sealed
            && let Some(code) = self.export_password_problem()
        {
            self.set_error(code, "");
            return;
        }
        let current = Zeroizing::new(
            self.state.borrow().secrets[field::CURRENT]
                .as_str()
                .to_owned(),
        );
        if current.is_empty() {
            self.set_error(error::WRONG_CURRENT, "");
            return;
        }
        let Some(session) = self.state.borrow_mut().session.take() else {
            return;
        };
        let path = self.state.borrow().path.clone();
        self.run_job(move || {
            let mut session = session;
            if let Err(failure) = verify_current(&path, &current, &session) {
                return JobResult::Failed {
                    code: failure.0,
                    detail: failure.1,
                    session: Some(session),
                };
            }
            match action {
                KitAction::Show => JobResult::KitVerified { session },
                KitAction::RenewKey => renew::renew(&path, &current, session),
                KitAction::Export => {
                    // The master password just typed also opens locked secrets for the
                    // export, when the item lock kept a copy of its key for it.
                    let _ = session.vault.unlock_secrets_with_master(&current);
                    JobResult::ExportVerified { session }
                }
                KitAction::NewParts => {
                    if !file_unchanged(&path, &session.file_hash) {
                        return JobResult::Failed {
                            code: error::CHANGED_OUTSIDE,
                            detail: String::new(),
                            session: Some(session),
                        };
                    }
                    // A failed write keeps the parts (or Recovery Key) the file still has.
                    let secret_key = &session.secret_key;
                    let outcome = session.vault.change_unlock(|vault| {
                        let parts = RecoveryParts::generate()?;
                        vault.set_recovery_parts(&parts, secret_key)?;
                        let bytes = vault.to_bytes()?;
                        storage::write_vault(&path, &bytes, vault, Some(&session.file_hash))?;
                        Ok((parts, file_hash(&bytes)))
                    });
                    match outcome {
                        Ok((parts, hash)) => {
                            session.file_hash = hash;
                            let _ = device::record_revision(
                                &session.vault.id_hex(),
                                session.vault.revision(),
                            );
                            JobResult::PartsIssued { session, parts }
                        }
                        Err(err) => JobResult::Failed {
                            code: error::FILE,
                            detail: err.to_string(),
                            session: Some(session),
                        },
                    }
                }
            }
        });
    }
}

/// Where a confirmed backup went, how big it is and when: `path (24 KB, 2026-11-21 14:03 UTC)`.
/// How long until just after the next whole second of the clock (15 ms after it, so a tick
/// never lands a hair before the second it is meant for).
fn until_next_second() -> Duration {
    let into = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_millis());
    Duration::from_millis(u64::from(1000 - into) + 15)
}

fn backup_summary(path: &std::path::Path, len: usize, unix: i64) -> String {
    let size = if len < 1024 * 1024 {
        format!("{} KB", len.div_ceil(1024))
    } else {
        format!("{:.1} MB", len as f64 / (1024.0 * 1024.0))
    };
    let minutes = unix.rem_euclid(86_400) / 60;
    format!(
        "{} ({size}, {} {:02}:{:02} UTC)",
        path.display(),
        view::date(unix),
        minutes / 60,
        minutes % 60
    )
}

/// Shows the kit's Secret Key and the password of its saved files (CRYPTO.md §3.10), as
/// text the kit page and the onboarding's kit step draw; [`hide_kit_keys`] clears both.
fn show_kit_keys(app: &AppWindow, vault: &vault_core::Vault, secret_key: &SecretKey) {
    app.set_kit_secret_key(SharedString::from(secret_key.to_display_string().as_str()));
    app.set_kit_pdf_password(SharedString::from(
        vault.kit_pdf_password(secret_key).as_str(),
    ));
}

fn hide_kit_keys(app: &AppWindow) {
    app.set_kit_secret_key(SharedString::new());
    app.set_kit_pdf_password(SharedString::new());
}

/// Verifies the kit's protection and publishes it only after an exact staged read-back.
fn write_kit_file(path: &std::path::Path, bytes: &[u8], pdf_password: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        kit_pdf::open_protected(bytes, pdf_password).is_some(),
        "the generated kit doesn't open with the PDF password"
    );
    storage::write_new_copy(path, bytes)?;
    Ok(())
}

/// Shows the three parts of a kit just issued (the only time they can be shown).
fn show_kit_parts(app: &AppWindow, parts: &RecoveryParts) {
    app.set_kit_part_c_pictured(false);
    app.set_kit_leave_c_out(true);
    let text = |label| SharedString::from(parts.part(label).to_display_string().as_str());
    app.set_kit_part_a(text(vault_core::PartLabel::A));
    app.set_kit_part_b(text(vault_core::PartLabel::B));
    app.set_kit_part_c(text(vault_core::PartLabel::C));
}

fn clear_kit_parts(app: &AppWindow) {
    app.set_kit_part_c_pictured(false);
    app.set_kit_part_a(SharedString::new());
    app.set_kit_part_b(SharedString::new());
    app.set_kit_part_c(SharedString::new());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyWhat {
    Username,
    Password,
    Totp,
    Field(i32),
    RecoveryCode(i32),
    /// The item's notes, all of them (through the app's clipboard path, like a secret).
    Notes,
}

/// What follows a passed item lock check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterUnlock {
    Action(SecretAction),
    /// Show the secrets where they were asked for.
    Show,
    /// Open only the current protected detail visit.
    Detail {
        id: ItemId,
        visit: u64,
    },
    SetupKey(SetupRequest),
    /// Save the item in the editor, which needed the lock open.
    SaveItem,
    /// Answer the vault command's question as allowed (1 once, 2 for 10 minutes): the
    /// person was checked for it.
    CliAllow(std::time::Instant),
    /// Approve the AI agent's fill shown (the login chosen in it): the person was checked.
    AiAllow {
        request: std::time::Instant,
        choice: usize,
    },
    PendingBrowserSave(ItemId),
    /// Show the editor's hidden extra field at this place in clear (its "Hidden" unticked).
    Unhide(i32),
    /// Do with an SSH key's private key what was asked (`KeyUse`), the check passed.
    PrivateKey(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupAction {
    Editor,
    History { version: i32, value: i32 },
    ReplaceLinked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SetupRequest {
    id: ItemId,
    visit: u64,
    action: SetupAction,
}

/// What is done with an SSH key's private key once its check passes.
pub(super) mod key_use {
    pub const SHOW: i32 = 0;
    pub const COPY: i32 = 1;
    pub const EDIT: i32 = 2;
}

#[derive(Debug, Clone, Copy)]
enum KitAction {
    Show,
    /// A new kit: new recovery parts, the old ones (or the Recovery Key) stop working.
    NewParts,
    /// A new vault key, Secret Key and kit (CRYPTO.md §3.8): older copies of the file, the old
    /// kit and the old Secret Key stop opening it.
    RenewKey,
    /// Unencrypted export (the file is chosen after the password check).
    Export,
}

/// One code on the Authenticator page.
struct AuthEntry {
    period: Option<u64>,
    id: ItemId,
    title: String,
    subtitle: String,
    /// `None` while the item's secrets are locked.
    totp: Option<Totp>,
    /// The item lock covers this item.
    guarded: bool,
    visual: IconVisual,
}

/// An import in progress. The file's bytes are wiped when this is dropped.
struct PendingImport {
    path: PathBuf,
    bytes: Zeroizing<Vec<u8>>,
    format: vault_import::Format,
    report: Option<vault_import::ImportReport>,
}

/// Windows paths compare without regard to case.
fn same_path(a: &std::path::Path, b: &std::path::Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

/// An export's counts for the dialog (numbers only: no title goes to the window).
fn export_counts(report: &vault_import::ExportReport) -> ExportCounts {
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    let (out, clear) = (&report.left_out, &report.in_clear);
    ExportCounts {
        attachments: count(out.attachments),
        passkeys: count(out.passkeys),
        earlier_passwords: count(out.earlier_passwords),
        extra_websites: count(out.extra_websites),
        dates: out.dates,
        hidden_marks: count(out.hidden_marks),
        recovery_code_lists: count(out.recovery_code_lists),
        kinds_changed: count(out.kinds_changed),
        passwords: count(clear.passwords),
        otp_secrets: count(clear.otp_secrets),
        hidden_fields: count(clear.hidden_fields),
        recovery_codes: count(clear.recovery_codes),
        notes: count(clear.notes),
        formula_like: count(clear.formula_like),
        readable_passkeys: count(clear.passkeys),
    }
}

fn file_hash(bytes: &[u8]) -> [u8; 32] {
    storage::fingerprint(bytes)
}

struct RecoverySave {
    hash: [u8; 32],
    key_error: Option<String>,
    retire_error: Option<String>,
}

/// Keeps the previous recovery kit usable across a crash or credential-store failure.
/// The recovery slot is retired only after the replacement Secret Key can be read back.
fn save_recovery(
    path: &std::path::Path,
    vault: &mut Vault,
    expected: [u8; 32],
    retire_parts: bool,
    keep_key: impl FnOnce() -> anyhow::Result<()>,
) -> vault_core::Result<RecoverySave> {
    let bytes = vault.to_bytes()?;
    storage::write_vault(path, &bytes, vault, Some(&expected))?;
    let mut saved = RecoverySave {
        hash: file_hash(&bytes),
        key_error: keep_key().err().map(|err| err.to_string()),
        retire_error: None,
    };
    if retire_parts && saved.key_error.is_none() {
        let retired = vault.change_unlock(|vault| {
            vault.clear_recovery_parts();
            let bytes = vault.to_bytes()?;
            storage::write_vault(path, &bytes, vault, Some(&saved.hash))?;
            Ok(file_hash(&bytes))
        });
        match retired {
            Ok(hash) => saved.hash = hash,
            Err(err) => saved.retire_error = Some(err.to_string()),
        }
    }
    Ok(saved)
}

#[cfg(test)]
#[test]
fn a_failed_credential_write_keeps_the_recovery_kit_usable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let original_key = SecretKey::generate().unwrap();
    let parts = RecoveryParts::generate().unwrap();
    let kdf = KdfParams::minimum().unwrap();
    let mut vault = Vault::create("old test password", &original_key, None, kdf.clone()).unwrap();
    vault.set_recovery_parts(&parts, &original_key).unwrap();
    let original = vault.to_bytes().unwrap();
    storage::write_vault(&path, &original, &vault, None).unwrap();

    let new_key = SecretKey::generate().unwrap();
    vault
        .change_password("new test password", &new_key, None, &kdf)
        .unwrap();
    let saved = save_recovery(&path, &mut vault, file_hash(&original), true, || {
        anyhow::bail!("the test credential store refused the key");
    })
    .unwrap();
    assert!(saved.key_error.is_some());
    let bytes = storage::read(&path).unwrap();
    assert_eq!(file_hash(&bytes), saved.hash);
    let unlock = || Unlock::Parts(vault_core::PartLabel::ALL.map(|label| parts.part(label)));
    assert!(Vault::open(&bytes, unlock()).is_ok());

    let saved = save_recovery(&path, &mut vault, saved.hash, true, || Ok(())).unwrap();
    assert!(saved.retire_error.is_none());
    let bytes = storage::read(&path).unwrap();
    assert_eq!(file_hash(&bytes), saved.hash);
    assert!(matches!(
        Vault::open(&bytes, unlock()),
        Err(CoreError::NoMatchingSlot)
    ));
}

/// Whether the vault file still holds what this window last read or wrote (`expected`).
/// Background jobs that write the file themselves check it too, so no path overwrites
/// someone else's save (AGENTS.md §4.1, rule 7).
fn file_unchanged(path: &std::path::Path, expected: &[u8; 32]) -> bool {
    storage::read(path).is_ok_and(|bytes| file_hash(&bytes) == *expected)
}

/// Shows a generated secret's strength: bits and the estimated time to crack it.
fn set_strength(app: &AppWindow, bits: f64) {
    app.set_gen_bits(bits as i32);
    let (unit, amount) = view::crack_time(bits);
    app.set_gen_crack_unit(unit);
    app.set_gen_crack_amount(amount);
    app.set_gen_crack_comparison(view::crack_comparison(bits));
}

/// Re-derives the key from the file with the typed password: proof the person at the keyboard
/// knows the master password, not just that the vault happens to be open.
fn verify_current(
    path: &std::path::Path,
    password: &str,
    session: &Session,
) -> Result<(), (i32, String)> {
    if password.is_empty() {
        return Err((error::WRONG_CURRENT, String::new()));
    }
    let bytes = storage::read(path).map_err(|e| (error::FILE, e.to_string()))?;
    let unlock = match &session.keyfile {
        Some(keyfile) => Unlock::PasswordAndKeyfile {
            password,
            secret_key: &session.secret_key,
            keyfile,
        },
        None => Unlock::Password {
            password,
            secret_key: &session.secret_key,
        },
    };
    Vault::open(&bytes, unlock).map(drop).map_err(|e| match e {
        CoreError::DecryptionFailed => (error::WRONG_CURRENT, String::new()),
        // Opened with Windows Hello and the keyfile isn't where this device remembers it.
        CoreError::KeyfileRequired => (error::KEYFILE_NEEDED, String::new()),
        other => (error::OTHER, other.to_string()),
    })
}

/// What the editor showed of the item it closes on.
fn clear_editor_extras(app: &AppWindow) {
    app.set_ed_pix_keys(Default::default());
    app.set_ed_card_account(Default::default());
    app.set_ed_card_account_line(Default::default());
    app.set_ed_card_account_query(Default::default());
    app.set_ed_card_account_rows(Default::default());
    app.set_ed_code(SharedString::new());
    app.set_ed_setup_protected(false);
    app.set_ed_setup_open(false);
    app.set_ed_cep_busy(false);
    app.set_ed_ssh_host(SharedString::new());
    app.set_ed_ssh_port(SharedString::new());
    app.set_ed_id_fields(ModelRc::default());
    app.set_ed_id_concealed(ModelRc::default());
}
