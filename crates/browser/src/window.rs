//! The extension's window opens only for the person (docs/THREAT_MODEL.md, "The extension's
//! window"): before the app lists the vault, shows or copies anything for that window, the
//! person is verified there (Windows Hello, or the item lock's PIN or password typed in it),
//! and the app hands the window a token of its own ([`Windows::open`]). The window names that
//! token in every request ([`crate::protocol::asked`]); [`needs_window`] says which requests
//! are refused without one that is still good ([`Windows::admits`]).
//!
//! What a page's own fields get (the card under a sign-in field, the save card, a site's
//! passkeys) asks for no token: the logins of that one site, each locked one still opened by
//! its own check, as before.
//!
//! How long a token is good, all measured by the app:
//! - it must be used within [`CLAIM_WITHIN`] of the verification (the window that asked may
//!   have closed meanwhile, as a popup does when the Windows Hello prompt takes the focus: the
//!   next one opened claims it);
//! - then for as long as the window uses it, ending [`Windows::open`]'s `keep` after the last
//!   request (the item lock's "one right answer lasts": a minute or five), and at most
//!   [`AT_MOST`] after the verification;
//! - with "one use" (`keep` zero), it ends when the window that holds it closes (the extension
//!   says so, [`Windows::close`]), or [`IDLE_ONE_USE`] after its last request;
//! - every token ends when the vault locks, the connection changes or the app stops
//!   ([`Windows::clear`]).
//!
//! Tokens are random, 128 bits, compared in constant time, and kept in the app's memory only.

/// How long a fresh token waits to be used for the first time.
pub const CLAIM_WITHIN: u64 = 60_000;
/// How long a token stays good without a request, with "one use".
pub const IDLE_ONE_USE: u64 = 5 * 60_000;
/// How long any token lasts at most after the verification.
pub const AT_MOST: u64 = 30 * 60_000;
/// How many tokens are kept at once (one per browser window's popup, roughly).
const MAX_OPEN: usize = 8;

/// Whether a request (of type `kind`, the whole request in `request`) is one only the
/// extension's window makes, and so needs its token: the whole vault's list, a password or code
/// shown or copied, a site's rules changed, the vault's icons, the window closed. Allowing a
/// payment provider's frames for a site is the one rule change the card under a field makes
/// (its "Fill there?"), and is left to it.
pub fn needs_window(kind: &str, request: &[u8]) -> bool {
    match kind {
        "vault" | "reveal" | "copy" | "icons" | "show_item" | "close_window" => true,
        "site_rule" => !card_frame_only(request),
        "logins" | "fill" => match serde_json::from_slice::<crate::protocol::Request>(request) {
            Ok(crate::protocol::Request::Logins { url })
            | Ok(crate::protocol::Request::Fill { url, .. }) => {
                crate::origin::Origin::of_local_http(&url).is_some()
            }
            _ => false,
        },
        _ => false,
    }
}

/// Whether a `site_rule` request only allows a frame's site to get cards.
fn card_frame_only(request: &[u8]) -> bool {
    match serde_json::from_slice::<crate::protocol::Request>(request) {
        Ok(crate::protocol::Request::SiteRule { rule, .. }) => {
            rule.allow_card_frame.is_some()
                && rule.never_save.is_none()
                && rule.no_card.is_none()
                && rule.never_fill.is_none()
                && rule.no_passkeys.is_none()
                && rule.forbid_card_frame.is_none()
        }
        _ => false,
    }
}

struct Open {
    token: [u8; 16],
    verified_at: u64,
    /// When it was last used; `None` while it waits for its first request.
    used_at: Option<u64>,
    /// Milliseconds it stays good after its last request (0: one use).
    keep: u64,
}

/// The tokens the app has handed out.
#[derive(Default)]
pub struct Windows {
    open: Vec<Open>,
}

impl std::fmt::Debug for Windows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Windows")
            .field("open", &self.open.len())
            .finish_non_exhaustive()
    }
}

impl Windows {
    /// A new token, the person having just been verified at `now` (milliseconds). `keep` is how
    /// long it stays good after its last request (the item lock's period, 0 for one use).
    /// Returned as hex.
    pub fn open(&mut self, token: [u8; 16], now: u64, keep: u64) -> String {
        self.expire(now);
        if self.open.len() >= MAX_OPEN {
            self.open.remove(0);
        }
        self.open.push(Open {
            token,
            verified_at: now,
            used_at: None,
            keep,
        });
        hex(&token)
    }

    /// [`Windows::open`] with a random token; `None` when the system has no randomness to give.
    pub fn open_new(&mut self, now: u64, keep: u64) -> Option<String> {
        let mut token = [0u8; 16];
        getrandom::fill(&mut token).ok()?;
        Some(self.open(token, now, keep))
    }

    /// Whether `token` (hex, as the extension sent it) is good at `now`; it counts as used.
    pub fn admits(&mut self, token: Option<&str>, now: u64) -> bool {
        self.expire(now);
        let Some(token) = token.and_then(unhex) else {
            return false;
        };
        let found = self.open.iter_mut().find(|open| same(&open.token, &token));
        match found {
            Some(open) => {
                open.used_at = Some(now);
                true
            }
            None => false,
        }
    }

    /// The window holding `token` closed: with one use, it ends now. (A token kept for a minute
    /// or five stays for the next window within that time.)
    pub fn close(&mut self, token: Option<&str>) {
        let Some(token) = token.and_then(unhex) else {
            return;
        };
        self.open
            .retain(|open| !(open.keep == 0 && same(&open.token, &token)));
    }

    /// Whether any token is good at `now` (for the app to say the extension's window is open).
    pub fn any(&mut self, now: u64) -> bool {
        self.expire(now);
        !self.open.is_empty()
    }

    /// Every token ends (the vault locked, the connection changed).
    pub fn clear(&mut self) {
        self.open.clear();
    }

    fn expire(&mut self, now: u64) {
        self.open.retain(|open| {
            let age = now.saturating_sub(open.verified_at);
            if age > AT_MOST {
                return false;
            }
            match open.used_at {
                None => age <= CLAIM_WITHIN.max(open.keep),
                Some(used) => {
                    let idle = now.saturating_sub(used);
                    idle <= if open.keep == 0 {
                        IDLE_ONE_USE
                    } else {
                        open.keep
                    }
                }
            }
        });
    }
}

/// Whether two tokens are equal, looking at every byte whatever the first difference.
fn same(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let differ = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(differ) == 0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: [u8; 16] = [7; 16];

    #[test]
    fn only_the_windows_own_requests_need_a_token() {
        for kind in [
            "vault",
            "reveal",
            "copy",
            "icons",
            "show_item",
            "close_window",
        ] {
            assert!(needs_window(kind, b"{}"), "{kind}");
        }
        // What a page's fields and the save card ask, the generator, the lock, the status.
        for kind in [
            "status",
            "logins",
            "fill",
            "code",
            "save",
            "changed",
            "update",
            "weigh",
            "elsewhere",
            "cards",
            "card_fill",
            "identities",
            "identity_fill",
            "passkeys",
            "passkey_get",
            "passkey_create",
            "generate",
            "keep",
            "lock",
            "open_window",
        ] {
            assert!(!needs_window(kind, b"{}"), "{kind}");
        }
        let rule = |rule: &str| {
            format!(r#"{{"type":"site_rule","url":"https://shop.example","rule":{rule}}}"#)
        };
        // The card's "Fill there?": a frame allowed, nothing else.
        let frame = rule(r#"{"allow_card_frame":"https://pay.example"}"#);
        assert!(!needs_window("site_rule", frame.as_bytes()));
        for other in [
            r#"{"never_fill":false}"#,
            r#"{"allow_card_frame":"https://pay.example","never_save":false}"#,
            r#"{"forbid_card_frame":"https://pay.example"}"#,
            r#"{}"#,
        ] {
            assert!(needs_window("site_rule", rule(other).as_bytes()), "{other}");
        }
        assert!(needs_window("site_rule", b"not json"));
    }

    #[test]
    fn a_token_is_good_only_as_handed_out() {
        let mut windows = Windows::default();
        let token = windows.open(T, 0, 60_000);
        assert_eq!(token.len(), 32);
        assert!(windows.admits(Some(&token), 1));
        assert!(
            windows.admits(Some(&token.to_uppercase()), 2),
            "hex either way"
        );
        assert!(!windows.admits(None, 3));
        assert!(!windows.admits(Some(""), 3));
        assert!(!windows.admits(Some(&"0".repeat(32)), 3));
        assert!(!windows.admits(Some(&token[..31]), 3));
        assert!(!windows.admits(Some(&format!("{token}0")), 3));
        assert!(!windows.admits(Some(&"zz".repeat(16)), 3));
        windows.clear();
        assert!(!windows.admits(Some(&token), 4), "locked: gone");
    }

    #[test]
    fn a_fresh_token_waits_a_minute_for_the_window_that_claims_it() {
        let mut windows = Windows::default();
        let token = windows.open(T, 0, 0);
        assert!(!windows.admits(Some(&token), CLAIM_WITHIN + 1));
        let token = windows.open(T, 0, 0);
        assert!(windows.admits(Some(&token), CLAIM_WITHIN));
    }

    #[test]
    fn with_one_use_it_ends_with_its_window() {
        let mut windows = Windows::default();
        let token = windows.open(T, 0, 0);
        assert!(windows.admits(Some(&token), 10));
        assert!(windows.admits(Some(&token), 10 + IDLE_ONE_USE));
        windows.close(Some(&token));
        assert!(!windows.admits(Some(&token), 20 + IDLE_ONE_USE));
        // Left alone: ends too.
        let token = windows.open(T, 0, 0);
        assert!(windows.admits(Some(&token), 10));
        assert!(!windows.admits(Some(&token), 11 + IDLE_ONE_USE));
    }

    #[test]
    fn kept_for_a_while_it_outlives_its_window_for_that_while() {
        let mut windows = Windows::default();
        let keep = 5 * 60_000;
        let token = windows.open(T, 0, keep);
        assert!(windows.admits(Some(&token), 1_000));
        windows.close(Some(&token));
        assert!(
            windows.admits(Some(&token), 1_000 + keep),
            "the next window"
        );
        assert!(!windows.admits(Some(&token), 2_001 + 2 * keep));
        // Never past the limit, however often it is used.
        let token = windows.open(T, 0, keep);
        let mut now = 0;
        while now < AT_MOST {
            now += 60_000;
            let good = windows.admits(Some(&token), now);
            assert_eq!(good, now <= AT_MOST, "{now}");
        }
    }

    #[test]
    fn only_a_few_are_kept() {
        let mut windows = Windows::default();
        let first = windows.open([1; 16], 0, 60_000);
        for i in 2..=u8::try_from(MAX_OPEN).unwrap() + 1 {
            windows.open([i; 16], 0, 60_000);
        }
        assert!(!windows.admits(Some(&first), 1));
        assert!(windows.admits(Some(&hex(&[2; 16])), 1));
        assert!(windows.any(1));
    }

    #[test]
    fn its_debug_names_no_token() {
        let mut windows = Windows::default();
        let token = windows.open(T, 0, 0);
        assert!(!format!("{windows:?}").contains(&token));
    }
}
