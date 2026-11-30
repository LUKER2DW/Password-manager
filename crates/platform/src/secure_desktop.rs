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
/// this is in a column, the field what is typed goes in (a line under it, wider than the
/// column so a long password fits on it, `typed_lines` tall: a longer one wraps instead of
/// being cut), Caps Lock's line while it is on, and the keys.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Layout {
    pub title: Area,
    pub lead: Area,
    /// The field's room (its line drawn along the bottom).
    pub typed: Area,
    pub caps: Area,
    pub keys: Area,
}

/// One line of what is typed, in pixels at 100%.
pub(crate) const TYPED_LINE: i32 = 30;

/// The most lines a shown password takes.
pub(crate) const MAX_TYPED_LINES: i32 = 4;

pub(crate) fn layout(screen: Area, scale: i32, typed_lines: i32) -> Layout {
    let px = |n: i32| n * scale / 96;
    let width = screen.right - screen.left;
    let height = screen.bottom - screen.top;
    let column = px(560).min(width - px(32));
    // The field: wider than the words above it, as far as a wide screen allows.
    let across = px(860).min(width - px(32)).max(column);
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
    let title = row(column, px(44));
    let lead = row(column, px(84));
    let typed = row(across, px(20) + px(TYPED_LINE) * lines);
    // The space under the field.
    row(column, px(14));
    let caps = row(column, px(28));
    let keys = row(column, px(52));
    Layout {
        title,
        lead,
        typed,
        caps,
        keys,
    }
}

/// The field's parts: its room (the line along its bottom), the text on it (as far from the
/// field's left as from its right, the eye's room kept on both sides, so what is typed sits in
/// the middle of the field and of the screen), and the eye at its right end (its clickable
/// square).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Field {
    pub frame: Area,
    pub text: Area,
    pub eye: Area,
}

/// The field in `frame` (the layout's `typed`), at `scale`.
pub(crate) fn field(frame: Area, scale: i32) -> Field {
    let px = |n: i32| n * scale / 96;
    let side = px(40);
    let middle = (frame.top + frame.bottom) / 2;
    let eye = Area {
        left: frame.right - px(6) - side,
        right: frame.right - px(6),
        top: middle - side / 2,
        bottom: middle + side / 2,
    };
    let right = eye.left - px(8);
    let text = Area {
        left: frame.left + (frame.right - right),
        right,
        top: frame.top + px(10),
        bottom: frame.bottom - px(10),
    };
    Field { frame, text, eye }
}

/// What is typed on the field's lines, `per_line` characters to a line (one cell each: the
/// font is monospaced): how many lines it takes, the first one shown (the lines shown are at
/// most [`MAX_TYPED_LINES`], the cursor's always among them), and the cursor's line and
/// column. A cursor at the end of a full line stays at that line's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Wrapped {
    pub lines: usize,
    pub first: usize,
    pub shown: usize,
    pub cursor_line: usize,
    pub cursor_column: usize,
}

pub(crate) fn wrapped(count: usize, cursor: usize, per_line: usize) -> Wrapped {
    let per_line = per_line.max(1);
    let cursor = cursor.min(count);
    let lines = count.div_ceil(per_line).max(1);
    let (cursor_line, cursor_column) =
        if cursor > 0 && cursor == count && cursor.is_multiple_of(per_line) {
            (cursor / per_line - 1, per_line)
        } else {
            (cursor / per_line, cursor % per_line)
        };
    let most = usize::try_from(MAX_TYPED_LINES).unwrap_or(4);
    let shown = lines.min(most);
    let first = cursor_line.saturating_sub(most - 1).min(lines - shown);
    Wrapped {
        lines,
        first,
        shown,
        cursor_line,
        cursor_column,
    }
}

/// Where the typed text sits, for the drawing and for a click: its area, a character cell's
/// width, a line's height, how many characters a line holds and the first line shown. Each
/// line is centred: a full one spans the field, a shorter one (the last) grows to both sides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TextGrid {
    pub text: Area,
    pub cell: i32,
    pub line: i32,
    pub per_line: usize,
    pub first: usize,
}

impl TextGrid {
    fn per_line(&self) -> usize {
        self.per_line.max(1)
    }

    /// How many characters line `line` holds when `count` are typed.
    fn line_length(&self, line: usize, count: usize) -> usize {
        count
            .saturating_sub(line * self.per_line())
            .min(self.per_line())
    }

    /// The left edge of line `line`'s first cell when `count` characters are typed (an empty
    /// line: its middle, where the cursor waits).
    pub fn line_left(&self, line: usize, count: usize) -> i32 {
        let cells = |n: usize| i32::try_from(n).unwrap_or(0) * self.cell;
        let full = cells(self.per_line());
        let start = self.text.left + (self.text.right - self.text.left - full) / 2;
        start + (full - cells(self.line_length(line, count))) / 2
    }

    /// Character `index`'s cell (of `count` typed), in the window: its left and top.
    pub fn cell_at(&self, index: usize, count: usize) -> (i32, i32) {
        let line = index / self.per_line();
        let column = i32::try_from(index % self.per_line()).unwrap_or(0);
        let row = i32::try_from(line.saturating_sub(self.first)).unwrap_or(0);
        (
            self.line_left(line, count) + column * self.cell,
            self.text.top + row * self.line,
        )
    }

    /// The place in what is typed (a character index, the cursor going before it) a click
    /// at `x`, `y` means: the nearest gap between two cells on the line clicked (its start
    /// left of it, its end right of it); below the last line, the end.
    pub fn place_at(&self, x: i32, y: i32, count: usize) -> usize {
        let cell = self.cell.max(1);
        let row = usize::try_from((y - self.text.top).max(0) / self.line.max(1)).unwrap_or(0);
        let line = self.first + row;
        let lines = count.div_ceil(self.per_line()).max(1);
        if line >= lines {
            return count;
        }
        let left = self.line_left(line, count);
        let column = usize::try_from(((x - left).max(0) + cell / 2) / cell)
            .unwrap_or(0)
            .min(self.line_length(line, count));
        (line * self.per_line() + column).min(count)
    }
}

/// A key that moves the cursor in what is typed, or deletes the character after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Move {
    Left,
    Right,
    /// Ctrl+Left: to the start of the word before.
    WordLeft,
    /// Ctrl+Right: past the word after.
    WordRight,
    Home,
    End,
    Delete,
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
    /// Where the next character goes: before character `cursor` (the end at first).
    cursor: usize,
}

impl Typing {
    fn unit(&mut self, unit: u16) -> Step {
        match unit {
            0x0D => return Step::Done,
            0x1B => return Step::Cancel,
            0x08 => {
                self.high = None;
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.buffer.remove(self.cursor, 1);
                }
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
            self.cursor = self.cursor.min(self.buffer.char_count());
            self.cursor += self.buffer.insert_str(self.cursor, text);
            zeroize::Zeroize::zeroize(&mut bytes);
        }
        Step::Go
    }

    /// The cursor moved (or the character after it deleted) by `key`.
    fn moved(&mut self, key: Move) {
        let count = self.buffer.char_count();
        let at = self.cursor.min(count);
        let space = |i: usize| {
            self.buffer
                .as_str()
                .chars()
                .nth(i)
                .is_some_and(char::is_whitespace)
        };
        self.cursor = match key {
            Move::Left => at.saturating_sub(1),
            Move::Right => (at + 1).min(count),
            Move::Home => 0,
            Move::End => count,
            Move::WordLeft => {
                let mut i = at;
                while i > 0 && space(i - 1) {
                    i -= 1;
                }
                while i > 0 && !space(i - 1) {
                    i -= 1;
                }
                i
            }
            Move::WordRight => {
                let mut i = at;
                while i < count && !space(i) {
                    i += 1;
                }
                while i < count && space(i) {
                    i += 1;
                }
                i
            }
            Move::Delete => {
                self.buffer.remove(at, 1);
                at
            }
        };
    }

    /// The cursor put before character `index` (a click).
    fn place(&mut self, index: usize) {
        self.cursor = index.min(self.buffer.char_count());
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
    /// on one line or wrapped onto several: inside the screen, none over another; the field
    /// as wide as the words above it, its text in its middle and the eye at its right end.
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
            // The field: its text in its middle (as far from either side), the eye at its
            // right end inside the box, the two apart.
            let frame = layout(screen, scale, 1).typed;
            let parts = field(frame, scale);
            assert_eq!(parts.frame, frame);
            assert!(parts.text.left > frame.left && parts.text.right < parts.eye.left);
            assert_eq!(
                parts.text.left - frame.left,
                frame.right - parts.text.right,
                "the text's room is centred on the field"
            );
            assert!(parts.eye.right < frame.right && parts.eye.right > frame.right - scale / 2);
            assert!(parts.eye.top >= frame.top && parts.eye.bottom <= frame.bottom);
        }
        // The field is wider than the words above it: 860 px at 100% on a wide screen.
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
        assert_eq!(wide.typed.right - wide.typed.left, 860);
    }

    /// Long text wraps onto the field's lines; at most four show, the cursor's among them.
    #[test]
    fn the_typed_lines_follow_the_cursor() {
        let one = wrapped(0, 0, 10);
        assert_eq!((one.lines, one.first, one.shown), (1, 0, 1));
        assert_eq!((one.cursor_line, one.cursor_column), (0, 0));
        // A full line with the cursor at its end stays one line.
        let full = wrapped(10, 10, 10);
        assert_eq!(
            (full.lines, full.cursor_line, full.cursor_column),
            (1, 0, 10)
        );
        let next = wrapped(11, 11, 10);
        assert_eq!(
            (next.lines, next.cursor_line, next.cursor_column),
            (2, 1, 1)
        );
        // Seven lines: the last four show while the cursor is at the end, the first four
        // once it is at the start.
        let end = wrapped(65, 65, 10);
        assert_eq!((end.lines, end.shown, end.first), (7, 4, 3));
        let start = wrapped(65, 0, 10);
        assert_eq!((start.shown, start.first), (4, 0));
        let middle = wrapped(65, 42, 10);
        assert!(middle.first <= 4 && middle.first + 4 > middle.cursor_line);
    }

    /// What is typed sits in the middle of the field: a short text, a full line spanning
    /// it, and the last of several lines centred under the full ones.
    #[test]
    fn the_typed_lines_are_centred() {
        let grid = TextGrid {
            text: Area {
                left: 100,
                top: 50,
                right: 305,
                bottom: 110,
            },
            cell: 10,
            line: 30,
            per_line: 20,
            first: 0,
        };
        // Nothing typed: the cursor waits in the middle (20 cells of 10 px in 205 px, 2 px
        // to spare on the left).
        assert_eq!(grid.line_left(0, 0), 202);
        // Four characters: 40 px in the middle, as far from either end.
        assert_eq!(grid.line_left(0, 4), 182);
        assert_eq!(grid.cell_at(3, 4), (212, 50));
        // A full line spans the field.
        assert_eq!(grid.line_left(0, 20), 102);
        // 26 characters: a full line, then six centred under it.
        assert_eq!(grid.line_left(0, 26), 102);
        assert_eq!(grid.line_left(1, 26), 172);
        assert_eq!(grid.cell_at(20, 26), (172, 80));
        // Scrolled down by a line: the second line is drawn first.
        let scrolled = TextGrid { first: 1, ..grid };
        assert_eq!(scrolled.cell_at(20, 26), (172, 50));
    }

    /// A click puts the cursor in the nearest gap of the line clicked; left of a centred line
    /// at its start, right of it at its end, below the last line at the end.
    #[test]
    fn a_click_places_the_cursor() {
        let grid = TextGrid {
            text: Area {
                left: 100,
                top: 50,
                right: 300,
                bottom: 110,
            },
            cell: 10,
            line: 30,
            per_line: 20,
            first: 0,
        };
        // Fifteen characters on the first line: from 125 to 275.
        assert_eq!(grid.place_at(125, 60, 15), 0);
        assert_eq!(grid.place_at(149, 60, 15), 2);
        assert_eq!(grid.place_at(151, 60, 15), 3);
        // Left of the text: its start; right of it: its end.
        assert_eq!(grid.place_at(101, 60, 15), 0);
        assert_eq!(grid.place_at(290, 60, 15), 15);
        // Below the last line: the end.
        assert_eq!(grid.place_at(130, 85, 15), 15);
        // Forty characters: two full lines; the second line.
        assert_eq!(grid.place_at(130, 85, 40), 23);
        // Thirty: the second line holds ten, from 150 to 250.
        assert_eq!(grid.place_at(150, 85, 30), 20);
        assert_eq!(grid.place_at(204, 85, 30), 25);
        assert_eq!(grid.place_at(299, 85, 30), 30);
        let scrolled = TextGrid { first: 2, ..grid };
        assert_eq!(scrolled.place_at(100, 55, 100), 40);
    }

    /// The cursor moves with the arrows, Home and End, a word at a time with Ctrl; typing
    /// and Backspace work where it is; Delete takes the character after it.
    #[test]
    fn the_cursor_moves_and_typing_goes_where_it_is() {
        let mut typing = Typing::default();
        for unit in "two words".encode_utf16() {
            typing.unit(unit);
        }
        assert_eq!(typing.cursor, 9);
        typing.moved(Move::WordLeft);
        assert_eq!(typing.cursor, 4);
        typing.moved(Move::Left);
        typing.unit(u16::from(b'!'));
        assert_eq!(typing.buffer.as_str(), "two! words");
        typing.unit(0x08);
        assert_eq!(typing.buffer.as_str(), "two words");
        typing.moved(Move::Home);
        typing.moved(Move::Delete);
        assert_eq!(typing.buffer.as_str(), "wo words");
        assert_eq!(typing.cursor, 0);
        typing.moved(Move::WordRight);
        assert_eq!(typing.cursor, 3);
        typing.moved(Move::End);
        typing.moved(Move::Right);
        assert_eq!(typing.cursor, 8);
        typing.moved(Move::Delete);
        assert_eq!(typing.buffer.as_str(), "wo words");
        typing.place(2);
        typing.unit(u16::from(b'X'));
        assert_eq!(typing.buffer.as_str(), "woX words");
        typing.place(100);
        assert_eq!(typing.cursor, 9);
    }
}
