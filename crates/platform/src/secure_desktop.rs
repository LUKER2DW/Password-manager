//! The master password typed where other programs of the person's normal desktop can't watch
//! (Windows; THREAT_MODEL.md §3, the secure desktop). Two layers, tried in this order
//! ([`ask_in_order`]):
//!
//! 1. **Windows' own secure screen** (`credential_prompt.rs`): Windows' credential prompt
//!    (`CredUIPromptForWindowsCredentialsW` with `CREDUIWIN_SECURE_PROMPT`), only where the
//!    policy "Require trusted path for credential entry" is on. Without it, Windows 10 shows
//!    that prompt as a window of the calling process on the normal desktop (tried: the input
//!    desktop stayed "Default"), no better than the unlock screen's own field. With it,
//!    Windows asks for Ctrl+Alt+Del and takes the password on the system's secure desktop.
//! 2. **The app's own desktop** (`own_desktop.rs`): a desktop made for the prompt under a
//!    random name, whose access list lets in only the system and this logon session, and
//!    those without the rights to hook it, record it or list it; a small window of its own
//!    where each character typed goes from `WM_CHAR` straight into a [`SecretBuffer`]. It
//!    starts only from the normal desktop ("Default").
//!
//! Getting back is never left to chance: the thread that switched restores the desktop it
//! came from when the prompt ends, on Enter, Escape, the time limit ([`TIME_LIMIT`]) or a
//! panic (the guard's `Drop`); if the process dies, its desktop goes with its last handle and
//! Windows shows the default desktop again; and Ctrl+Alt+Del works on every desktop.

// The desktop's access list and name, and the prompt's layout and typing, are plain code
// tested on every platform but used only by the Windows prompt.
#![cfg_attr(not(windows), allow(dead_code))]

use std::time::Duration;

use anyhow::{Result, anyhow};

use crate::SecretBuffer;

/// How long the prompt waits for the password before it gives up and switches back.
pub const TIME_LIMIT: Duration = Duration::from_secs(120);

/// The prompts' words, in the person's language (the apps word them, `Messages`).
#[derive(Debug, Clone, Default)]
pub struct PromptWords {
    pub title: String,
    /// What this screen is, and that the normal desktop comes back after.
    pub lead: String,
    /// What Enter and Escape do.
    pub keys: String,
    /// Shown while Caps Lock is on.
    pub caps: String,
    /// Windows' own prompt: its title and its message (the vault's name in it).
    pub windows_caption: String,
    pub windows_message: String,
}

/// How the prompt ended.
#[derive(Debug)]
pub enum Prompted {
    /// Enter, with what was typed.
    Typed(SecretBuffer),
    /// Escape, or the time limit: nothing typed is kept.
    Cancelled,
    /// The screen left the prompt before Enter (another program switched desktops, or
    /// Ctrl+Alt+Del): nothing typed is kept, and the person is told, since what they saw
    /// afterwards may have been a look-alike.
    SwitchedAway,
}

/// Which layer took the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// Windows' credential prompt on the system's secure desktop.
    WindowsPrompt,
    /// The app's own desktop.
    OwnDesktop,
}

/// One way of asking for the master password.
pub trait Prompter {
    fn layer(&self) -> Layer;
    /// Whether it can ask on this computer, and asking there is what it says it is.
    fn available(&self) -> bool;
    fn ask(&self, words: &PromptWords) -> Result<Prompted>;
}

/// Asks with the first prompter that is available; one that fails (not one the person
/// cancelled) gives way to the next. Nothing available, or every one failing, is an error:
/// the unlock screen's own field is still there.
pub fn ask_in_order(prompters: &[&dyn Prompter], words: &PromptWords) -> Result<(Layer, Prompted)> {
    let mut failed = None;
    for prompter in prompters {
        if !prompter.available() {
            continue;
        }
        match prompter.ask(words) {
            Ok(prompted) => return Ok((prompter.layer(), prompted)),
            Err(err) => failed = Some(err),
        }
    }
    Err(failed.unwrap_or_else(|| anyhow!("no secure prompt on this computer")))
}

/// Asks for the master password: on Windows' secure screen where it really is one, else on
/// the app's own desktop.
#[cfg(windows)]
pub fn ask(words: &PromptWords) -> Result<Prompted> {
    ask_in_order(
        &[&credential_prompt::WindowsPrompt, &own_desktop::OwnDesktop],
        words,
    )
    .map(|(_, prompted)| prompted)
}

/// Which layer [`ask`] tries first on this computer.
#[cfg(windows)]
pub fn first_layer() -> Layer {
    if Prompter::available(&credential_prompt::WindowsPrompt) {
        Layer::WindowsPrompt
    } else {
        Layer::OwnDesktop
    }
}

#[cfg(windows)]
mod credential_prompt;
#[cfg(windows)]
mod own_desktop;

/// The rights this logon session gets on the app's own desktop: reading its access list,
/// nothing more. The prompt's thread works through the handle `CreateDesktopW` gave it, which
/// carries the rights it asked for; another program of this session opening the desktop by
/// name gets no window on it (no raw input), no hook, no journal, no switch, no listing, and
/// can't change the list or the owner.
pub(crate) const SESSION_RIGHTS: u32 = 0x0002_0000; // READ_CONTROL

/// The access list of the app's own desktop, in SDDL: protected (nothing inherited), full
/// access for the system, [`SESSION_RIGHTS`] for the logon session `logon_sid`, and the
/// owner's implied right to change the list taken away (`OW`, Owner Rights, may only read).
/// Nobody else: not the user's own SID, other sessions, Everyone or Administrators.
pub(crate) fn desktop_sddl(logon_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;0x{SESSION_RIGHTS:x};;;{logon_sid})(A;;RC;;;OW)")
}

/// A logon session's SID as Windows writes it (`S-1-5-5-x-y`).
pub(crate) fn is_logon_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-5-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() == 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The prompt's desktop name: 32 random hex digits and nothing else, new each time, so a
/// program waiting for it by name or by a prefix doesn't find it.
pub(crate) fn desktop_name(random: &[u8; 16]) -> String {
    use std::fmt::Write;
    random
        .iter()
        .fold(String::with_capacity(32), |mut name, b| {
            let _ = write!(name, "{b:02x}");
            name
        })
}

/// Whether the desktop the person is on is the normal one ("Default" of `WinSta0`), the only
/// one the prompt starts from: not the lock screen's, a UAC prompt's or another program's.
pub(crate) fn is_normal_desktop(name: &str) -> bool {
    name.eq_ignore_ascii_case("Default")
}

/// A rectangle on the prompt's window, in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Area {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Area {
    pub fn contains(&self, x: i32, y: i32) -> bool {
        (self.left..self.right).contains(&x) && (self.top..self.bottom).contains(&y)
    }

    #[cfg(test)]
    fn overlaps(&self, other: &Area) -> bool {
        self.left < other.right
            && other.left < self.right
            && self.top < other.bottom
            && other.top < self.bottom
    }
}

/// Where each part of the prompt goes: centred lines in the middle of the main screen
/// (`screen`, in the window's coordinates), at `scale` (DPI, 96 = 100%): the title and what
/// this is in a column, what is typed (no box: the characters and a faint line under them)
/// across a much wider line, `typed_lines` tall (a long password shown wraps instead of
/// being cut), Caps Lock's line while it is on, and the keys.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Layout {
    pub title: Area,
    pub lead: Area,
    pub typed: Area,
    /// The faint line under what is typed.
    pub rule: Area,
    pub caps: Area,
    pub keys: Area,
}

/// The most lines a shown password takes.
pub(crate) const MAX_TYPED_LINES: i32 = 4;

pub(crate) fn layout(screen: Area, scale: i32, typed_lines: i32) -> Layout {
    let px = |n: i32| n * scale / 96;
    let width = screen.right - screen.left;
    let height = screen.bottom - screen.top;
    let column = px(560).min(width - px(32));
    let wide = px(1200).min(width - px(64)).max(column);
    let lines = typed_lines.clamp(1, MAX_TYPED_LINES);
    let mut y = screen.top + height / 2 - px(150) - px(16) * (lines - 1);
    let mut row = |across: i32, tall: i32| {
        let left = screen.left + (width - across) / 2;
        let area = Area {
            left,
            top: y,
            right: left + across,
            bottom: y + tall,
        };
        y += tall;
        area
    };
    Layout {
        title: row(column, px(44)),
        lead: row(column, px(84)),
        typed: row(wide, px(32) * lines),
        rule: row(wide, px(14)),
        caps: row(column, px(28)),
        keys: row(column, px(52)),
    }
}

/// The typed block: the dots (or the characters), `text_width` wide on one line, and the eye
/// right after them, the two centred together in `row`. Text wider than the row takes all of
/// it but the eye's room (it wraps there). Answers where the text goes and the eye's
/// clickable square, in the block's middle.
pub(crate) fn typed_line(row: Area, text_width: i32, scale: i32) -> (Area, Area) {
    let px = |n: i32| n * scale / 96;
    let eye = px(28);
    let gap = if text_width > 0 { px(12) } else { 0 };
    let room = row.right - row.left - gap - eye;
    let text_width = text_width.min(room);
    let left = row.left + (room - text_width) / 2;
    let text = Area {
        left,
        right: left + text_width,
        ..row
    };
    let middle = (row.top + row.bottom) / 2;
    let eye = Area {
        left: text.right + gap,
        right: text.right + gap + eye,
        top: middle - px(16),
        bottom: middle + px(16),
    };
    (text, eye)
}

/// What one key does to the typing.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Go,
    Done,
    Cancel,
}

/// The typing, one UTF-16 unit of `WM_CHAR` at a time, into a [`SecretBuffer`].
#[derive(Default)]
struct Typing {
    buffer: SecretBuffer,
    /// The first half of a character outside the Basic Multilingual Plane.
    high: Option<u16>,
}

impl Typing {
    fn unit(&mut self, unit: u16) -> Step {
        match unit {
            0x0D => return Step::Done,
            0x1B => return Step::Cancel,
            0x08 => {
                self.high = None;
                self.buffer.backspace();
                return Step::Go;
            }
            _ => {}
        }
        let c = if (0xD800..0xDC00).contains(&unit) {
            self.high = Some(unit);
            return Step::Go;
        } else if (0xDC00..0xE000).contains(&unit) {
            let Some(high) = self.high.take() else {
                return Step::Go;
            };
            let code = 0x10000 + ((u32::from(high) - 0xD800) << 10) + (u32::from(unit) - 0xDC00);
            char::from_u32(code)
        } else {
            self.high = None;
            char::from_u32(u32::from(unit))
        };
        if let Some(c) = c.filter(|c| SecretBuffer::takes(*c)) {
            let mut bytes = [0u8; 4];
            let text = c.encode_utf8(&mut bytes);
            self.buffer.push_str(text);
            zeroize::Zeroize::zeroize(&mut bytes);
        }
        Step::Go
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(units: &[u16]) -> (String, Step) {
        let mut typing = Typing::default();
        let mut last = Step::Go;
        for &unit in units {
            last = typing.unit(unit);
            if last != Step::Go {
                break;
            }
        }
        (typing.buffer.as_str().to_owned(), last)
    }

    #[test]
    fn each_key_goes_into_the_secret_buffer() {
        let units: Vec<u16> = "pässwörd 🔑".encode_utf16().chain([0x0D]).collect();
        assert_eq!(typed(&units), ("pässwörd 🔑".to_owned(), Step::Done));
        // Backspace takes the last character; a lone half of a pair and control keys are
        // left out; Escape cancels.
        assert_eq!(
            typed(&[0x61, 0x62, 0x08, 0xDC00, 0x09, 0x63, 0x1B]).1,
            Step::Cancel
        );
        assert_eq!(typed(&[0x61, 0x62, 0x08, 0xDC00, 0x09, 0x63]).0, "ac");
        assert_eq!(typed(&[0xD83D, 0x08, 0x61]).0, "a");
    }

    /// A stand-in prompter: there or not, and what it answers.
    struct StandIn {
        layer: Layer,
        there: bool,
        answer: fn() -> Result<Prompted>,
        asked: std::cell::Cell<u32>,
    }

    impl Prompter for StandIn {
        fn layer(&self) -> Layer {
            self.layer
        }
        fn available(&self) -> bool {
            self.there
        }
        fn ask(&self, _: &PromptWords) -> Result<Prompted> {
            self.asked.set(self.asked.get() + 1);
            (self.answer)()
        }
    }

    fn stand_in(layer: Layer, there: bool, answer: fn() -> Result<Prompted>) -> StandIn {
        StandIn {
            layer,
            there,
            answer,
            asked: std::cell::Cell::new(0),
        }
    }

    fn typed_one() -> Result<Prompted> {
        let mut buffer = SecretBuffer::new();
        buffer.push_str("test-only");
        Ok(Prompted::Typed(buffer))
    }

    /// Windows' screen first where it is there, the app's own desktop otherwise or when
    /// Windows' fails; cancelling isn't failing (nothing else is asked); nothing there at all
    /// is an error.
    #[test]
    fn the_prompts_are_tried_in_order() {
        let words = PromptWords::default();
        let windows = stand_in(Layer::WindowsPrompt, true, typed_one);
        let own = stand_in(Layer::OwnDesktop, true, typed_one);
        let (layer, _) = ask_in_order(&[&windows, &own], &words).unwrap();
        assert_eq!((layer, own.asked.get()), (Layer::WindowsPrompt, 0));

        let windows = stand_in(Layer::WindowsPrompt, false, typed_one);
        let (layer, _) = ask_in_order(&[&windows, &own], &words).unwrap();
        assert_eq!((layer, windows.asked.get()), (Layer::OwnDesktop, 0));

        let windows = stand_in(Layer::WindowsPrompt, true, || Err(anyhow!("didn't open")));
        let own = stand_in(Layer::OwnDesktop, true, typed_one);
        let (layer, prompted) = ask_in_order(&[&windows, &own], &words).unwrap();
        assert_eq!(layer, Layer::OwnDesktop);
        assert!(matches!(prompted, Prompted::Typed(b) if b.as_str() == "test-only"));

        let windows = stand_in(Layer::WindowsPrompt, true, || Ok(Prompted::Cancelled));
        let own = stand_in(Layer::OwnDesktop, true, typed_one);
        let (_, prompted) = ask_in_order(&[&windows, &own], &words).unwrap();
        assert!(matches!(prompted, Prompted::Cancelled));
        assert_eq!(own.asked.get(), 0);

        let own = stand_in(Layer::OwnDesktop, true, || Err(anyhow!("no desktop")));
        assert!(ask_in_order(&[&own], &words).is_err());
        assert!(ask_in_order(&[], &words).is_err());
    }

    /// The access list: protected, the system, the logon session with the prompt's rights
    /// and no hook, journal, listing or access-list rights, the owner reading only.
    #[test]
    fn the_desktop_lets_in_only_the_system_and_this_logon_session() {
        let sddl = desktop_sddl("S-1-5-5-0-123456");
        assert_eq!(
            sddl,
            "D:P(A;;GA;;;SY)(A;;0x20000;;;S-1-5-5-0-123456)(A;;RC;;;OW)"
        );
        // Every desktop right (READOBJECTS, CREATEWINDOW, CREATEMENU, HOOKCONTROL,
        // JOURNALRECORD, JOURNALPLAYBACK, ENUMERATE, WRITEOBJECTS, SWITCHDESKTOP), WRITE_DAC,
        // WRITE_OWNER, DELETE.
        for right in [
            0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x4_0000, 0x8_0000, 0x1_0000,
        ] {
            assert_eq!(SESSION_RIGHTS & right, 0, "{right:#x}");
        }
        assert!(is_logon_sid("S-1-5-5-0-123456"));
        for not in [
            "S-1-5-21-1-2-3-1001",
            "S-1-5-5-0",
            "S-1-5-5-0-1-2",
            "S-1-5-5-x-1",
            "",
        ] {
            assert!(!is_logon_sid(not), "{not}");
        }
    }

    /// The name: 32 hex digits, nothing that says what it is, different each time.
    #[test]
    fn the_desktop_name_is_random_and_says_nothing() {
        let name = desktop_name(&[0xAB; 16]);
        assert_eq!(name, "ab".repeat(16));
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        getrandom::fill(&mut a).unwrap();
        getrandom::fill(&mut b).unwrap();
        assert_ne!(desktop_name(&a), desktop_name(&b));
        assert!(desktop_name(&a).bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(is_normal_desktop("Default") && is_normal_desktop("default"));
        assert!(!is_normal_desktop("Winlogon") && !is_normal_desktop("Screen-saver"));
        assert!(!is_normal_desktop(&desktop_name(&a)));
    }

    /// The prompt's lines on screens big and small, at 100% and 200%, with a shown password
    /// on one line or wrapped onto several: inside the screen, none over another; the typed
    /// line wider than the words above it; the eye right after what is typed, the two
    /// centred together, alone in the middle before anything is typed, inside the line
    /// whatever the length.
    #[test]
    fn the_prompt_lays_out_on_any_screen() {
        for (width, height, scale) in [
            (1920, 1080, 96),
            (1280, 720, 96),
            (3840, 2160, 192),
            (800, 600, 120),
        ] {
            let screen = Area {
                left: 0,
                top: 0,
                right: width,
                bottom: height,
            };
            for lines in 1..=MAX_TYPED_LINES + 1 {
                let places = layout(screen, scale, lines);
                let parts = [
                    places.title,
                    places.lead,
                    places.typed,
                    places.rule,
                    places.caps,
                    places.keys,
                ];
                for (i, a) in parts.iter().enumerate() {
                    assert!(
                        a.left >= 0 && a.right <= width && a.top >= 0 && a.bottom <= height,
                        "{a:?} on {width}x{height}"
                    );
                    for b in &parts[i + 1..] {
                        assert!(!a.overlaps(b), "{a:?} {b:?}");
                    }
                }
                assert!(
                    places.typed.right - places.typed.left >= places.lead.right - places.lead.left
                );
            }
            let row = layout(screen, scale, 1).typed;
            let middle = (row.left + row.right) / 2;
            let (text, eye) = typed_line(row, 200, scale);
            assert!(eye.left > text.right && eye.right <= row.right);
            assert!(((text.left + eye.right) / 2 - middle).abs() <= 1);
            assert!(!text.overlaps(&eye));
            let (_, eye) = typed_line(row, 0, scale);
            assert!(((eye.left + eye.right) / 2 - middle).abs() <= 1);
            let (text, eye) = typed_line(row, 100_000, scale);
            assert!(eye.right <= row.right && text.left >= row.left && text.right < eye.left);
        }
        // The typed line is far wider than the words: 1200 px at 100% on a wide screen.
        let wide = layout(
            Area {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1080,
            },
            96,
            1,
        );
        assert_eq!(wide.typed.right - wide.typed.left, 1200);
    }
}
