//! The app's own secure desktop: a desktop made for the prompt, closed to everything but the
//! system and this logon session (and to hooks, journal recording and listing for them too),
//! with a plain Win32 window (Slint's windows belong to the UI thread's desktop) where each
//! character typed goes from `WM_CHAR` into a [`SecretBuffer`]. No edit control holds the
//! text; the window draws dots, or the characters only while the eye is open.

#![allow(unsafe_code)]

use std::{cell::RefCell, ptr::null, time::Duration};

use anyhow::{Result, anyhow, bail};
use windows_sys::Win32::{
    Foundation::{
        COLORREF, CloseHandle, GetLastError, HANDLE, HWND, LPARAM, LRESULT, LocalFree, RECT, WPARAM,
    },
    Graphics::Gdi::{
        BeginPaint, CreateFontW, CreatePen, CreateSolidBrush, DT_CALCRECT, DT_CENTER,
        DT_EDITCONTROL, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteObject,
        DrawTextW, Ellipse, EndPaint, FillRect, GetStockObject, HDC, HGDIOBJ, InvalidateRect,
        LineTo, MoveToEx, NULL_BRUSH, PAINTSTRUCT, PS_SOLID, SelectObject, SetBkMode, SetTextColor,
        TRANSPARENT,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TokenGroups,
    },
    System::{
        LibraryLoader::GetModuleHandleW,
        StationsAndDesktops::{
            CloseDesktop, CreateDesktopW, DESKTOP_CREATEWINDOW, DESKTOP_READOBJECTS,
            DESKTOP_SWITCHDESKTOP, DESKTOP_WRITEOBJECTS, GetThreadDesktop,
            GetUserObjectInformationW, HDESK, OpenInputDesktop, SetThreadDesktop, SwitchDesktop,
            UOI_IO, UOI_NAME,
        },
        Threading::{GetCurrentProcess, GetCurrentThreadId, OpenProcessToken},
    },
    UI::{
        HiDpi::GetDpiForSystem,
        Input::KeyboardAndMouse::{GetKeyState, SetFocus, VK_CAPITAL, VK_F8, VK_LWIN, VK_RWIN},
        WindowsAndMessaging::{
            CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DefWindowProcW, DestroyWindow,
            DispatchMessageW, GetMessageW, GetSystemMetrics, IDC_ARROW, KillTimer, LoadCursorW,
            MSG, PostMessageW, PostQuitMessage, RegisterClassExW, SM_CXSCREEN, SM_CXVIRTUALSCREEN,
            SM_CYSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
            SetForegroundWindow, SetTimer, TranslateMessage, WM_CHAR, WM_CLOSE, WM_DESTROY,
            WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_PAINT, WM_SYSKEYDOWN, WM_TIMER, WNDCLASSEXW,
            WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
        },
    },
};
use zeroize::Zeroizing;

use super::{
    Area, Layer, PromptWords, Prompted, Prompter, Step, TIME_LIMIT, Typing, desktop_name,
    desktop_sddl, is_logon_sid, is_normal_desktop, layout, typed_line,
};

const CLASS: &str = "VaultSecurePrompt";
const TIMER: usize = 1;
/// How often the prompt checks that its desktop still has the screen.
const WATCH: usize = 2;
const WATCH_MILLIS: u32 = 250;
/// After the screen was taken from the prompt (Windows locked, Ctrl+Alt+Del): how often the
/// way back is looked at, and how many times in a row switching back may fail before the
/// prompt's desktop is let go.
const RETURN_EVERY: Duration = Duration::from_millis(250);
const RETURN_PATIENCE: u32 = 40;
/// The group attribute of a logon session's SID (winnt.h).
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// The app's own desktop as a [`Prompter`]: there on every Windows.
pub(crate) struct OwnDesktop;

impl Prompter for OwnDesktop {
    fn layer(&self) -> Layer {
        Layer::OwnDesktop
    }

    fn available(&self) -> bool {
        true
    }

    fn ask(&self, words: &PromptWords) -> Result<Prompted> {
        ask(words)
    }
}

fn last_error() -> u32 {
    // SAFETY: reads this thread's last error code.
    unsafe { GetLastError() }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// What the window procedure works on: one prompt per thread, on its own desktop.
struct Prompt {
    words: PromptWords,
    typing: Typing,
    /// The eye: the characters drawn instead of dots.
    shown: bool,
    ended: Option<bool>,
    /// The prompt's desktop, when it was shown: watched, so that a switch away (another
    /// program's `SwitchDesktop`, Windows locking, Ctrl+Alt+Del) ends it at once.
    watched: Option<HDESK>,
    /// It ended that way.
    away: bool,
    /// Where the eye was last drawn, for clicks.
    eye: Area,
}

thread_local! {
    static PROMPT: RefCell<Option<Prompt>> = const { RefCell::new(None) };
}

/// The desktop the person came from, shown again when this is dropped (also on a panic), and
/// the prompt's own desktop closed.
///
/// When the switch back fails, the screen was taken from the prompt: Windows locked (Win+L,
/// the lid, a timeout) or Ctrl+Alt+Del's screen shows, and no program may switch desktops
/// until it is gone. Windows then comes back to the desktop it left, the prompt's, empty by
/// now, and Winlogon holds it open, so closing it here doesn't make it go away: the person
/// would be left on a blank screen. So both desktops are kept by a thread of their own
/// ([`keep_until_back`]) until the screen is back, then the normal one is shown again.
struct Desktops {
    back_to: HDESK,
    thread_had: HDESK,
    own: HDESK,
    switched: bool,
}

impl Drop for Desktops {
    fn drop(&mut self) {
        // SAFETY: the handles were opened by this thread and are closed once, here or by the
        // thread they are handed to; the thread's own windows are gone (the message loop
        // ended) before it leaves the desktop.
        unsafe {
            let back = !self.switched || SwitchDesktop(self.back_to) != 0;
            SetThreadDesktop(self.thread_had);
            if !back {
                let kept = Kept {
                    own: self.own,
                    back_to: self.back_to,
                };
                let handed = std::thread::Builder::new()
                    .name("secure desktop return".into())
                    .spawn(move || keep_until_back(kept, RETURN_EVERY, RETURN_PATIENCE));
                if handed.is_ok() {
                    return;
                }
            }
            CloseDesktop(self.own);
            if !self.back_to.is_null() {
                CloseDesktop(self.back_to);
            }
        }
    }
}

/// The two desktops kept after the screen was taken from the prompt.
struct Kept {
    own: HDESK,
    back_to: HDESK,
}

// SAFETY: desktop handles belong to the process, not to the thread that opened them: any
// thread may switch to one and close it. `Kept` is moved to one thread, which closes each
// handle once.
unsafe impl Send for Kept {}

/// What to do about the way back, from which desktop has the screen: the prompt's, the
/// person's, or neither (Windows locked, its secure screen, another program's desktop).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Return {
    /// The screen isn't back yet.
    Wait,
    /// Windows came back to the prompt's (empty) desktop: show the person's own again.
    SwitchBack,
    /// Windows came back to the person's desktop: nothing to do.
    Done,
}

fn next_return(own_has_it: bool, back_to_has_it: bool) -> Return {
    if own_has_it {
        Return::SwitchBack
    } else if back_to_has_it {
        Return::Done
    } else {
        Return::Wait
    }
}

/// Waits, `every` so often, until the screen is back from Windows' lock or secure screen;
/// switches back to the person's desktop if Windows came back to the prompt's, giving up
/// after `patience` failed switches in a row; then closes both desktops.
fn keep_until_back(kept: Kept, every: Duration, patience: u32) {
    let mut failed = 0;
    loop {
        match next_return(is_input(kept.own), is_input(kept.back_to)) {
            Return::Wait => {}
            Return::SwitchBack => {
                // SAFETY: a desktop handle with DESKTOP_SWITCHDESKTOP access, still open.
                if unsafe { SwitchDesktop(kept.back_to) } != 0 {
                    break;
                }
                failed += 1;
                if failed >= patience {
                    break;
                }
            }
            Return::Done => break,
        }
        std::thread::sleep(every);
    }
    // SAFETY: both handles were handed here open, and are closed once.
    unsafe {
        CloseDesktop(kept.own);
        CloseDesktop(kept.back_to);
    }
}

/// Whether `desktop` (a handle this process holds) is the one receiving the person's input.
/// Asked of the handle itself: the input desktop can't be opened to read its name while it is
/// the prompt's (its access list lets this session read nothing there), nor while Windows is
/// locked.
fn is_input(desktop: HDESK) -> bool {
    let mut receiving: i32 = 0;
    let mut needed = 0u32;
    // SAFETY: `receiving` is a writable BOOL of the size announced; `desktop` is open.
    let ok = unsafe {
        GetUserObjectInformationW(
            desktop,
            UOI_IO,
            (&raw mut receiving).cast(),
            u32::try_from(std::mem::size_of::<i32>()).unwrap_or(0),
            &raw mut needed,
        )
    };
    ok != 0 && receiving != 0
}

/// The SID of this process's logon session (`S-1-5-5-x-y`), from its token's groups.
pub(super) fn logon_sid() -> Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle of the current process is always valid; `token` receives a
    // handle closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        bail!("this process's token can't be read ({})", last_error());
    }
    let mut needed = 0u32;
    // SAFETY: asks only for the size the groups need.
    unsafe { GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &raw mut needed) };
    // 8-byte aligned: TOKEN_GROUPS holds pointers.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    let size = u32::try_from(buffer.len() * 8).unwrap_or(0);
    // SAFETY: `buffer` is writable and aligned for the `size` bytes announced; `token` is the
    // handle opened above, closed exactly once right after.
    let read = unsafe {
        let read = GetTokenInformation(
            token,
            TokenGroups,
            buffer.as_mut_ptr().cast(),
            size,
            &raw mut needed,
        );
        CloseHandle(token);
        read
    };
    if read == 0 {
        bail!("this process's groups can't be read ({})", last_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_GROUPS whose `Groups` array has
    // `GroupCount` entries, their SIDs pointing into the same buffer, which is still alive.
    let sid = unsafe {
        let groups = &*buffer.as_ptr().cast::<TOKEN_GROUPS>();
        let entries =
            std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        entries
            .iter()
            .find(|g| g.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
            .map(|g| g.Sid)
    };
    let Some(sid) = sid else {
        bail!("this process has no logon session SID");
    };
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` points into `buffer`, still alive; `text` receives a LocalAlloc string,
    // read up to its terminator and freed exactly once.
    let sid = unsafe {
        if ConvertSidToStringSidW(sid, &raw mut text) == 0 || text.is_null() {
            bail!(
                "the logon session's SID can't be written ({})",
                last_error()
            );
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        sid
    };
    if !is_logon_sid(&sid) {
        bail!("an unexpected logon session SID");
    }
    Ok(sid)
}

/// The name of desktop `desktop`.
fn desktop_name_of(desktop: HDESK) -> Option<String> {
    let mut name = [0u16; 128];
    let mut needed = 0u32;
    // SAFETY: `name` is writable for the bytes announced; `desktop` is an open handle.
    let ok = unsafe {
        GetUserObjectInformationW(
            desktop,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            u32::try_from(std::mem::size_of_val(&name)).unwrap_or(0),
            &raw mut needed,
        )
    };
    (ok != 0).then(|| {
        let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        String::from_utf16_lossy(&name[..end])
    })
}

/// Asks for the master password on a desktop of its own, then shows the person's desktop
/// again. Runs on a thread of its own (a thread with windows can't change desktops); the
/// caller waits for it, off the UI thread.
pub(crate) fn ask(words: &PromptWords) -> Result<Prompted> {
    let words = words.clone();
    std::thread::Builder::new()
        .name("secure desktop".into())
        .spawn(move || prompt(words, true, TIME_LIMIT, None))
        .map_err(|err| anyhow!("{err}"))?
        .join()
        .map_err(|_| anyhow!("the secure desktop's prompt stopped"))?
}

/// The prompt's desktop: made under a random name with its closed access list. Answers the
/// handle and the name.
fn make_desktop() -> Result<(HDESK, String)> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| anyhow!("no randomness: {e}"))?;
    let name = desktop_name(&random);
    let sddl = wide(&desktop_sddl(&logon_sid()?));
    let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: `sddl` is a NUL-terminated UTF-16 buffer; `descriptor` receives a LocalAlloc
    // block freed below, once the desktop has copied it.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if converted == 0 {
        bail!(
            "the secure desktop's access list can't be built ({})",
            last_error()
        );
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let access = DESKTOP_CREATEWINDOW
        | DESKTOP_READOBJECTS
        | DESKTOP_WRITEOBJECTS
        | DESKTOP_SWITCHDESKTOP
        | 0x0002_0000; // READ_CONTROL
    let wide_name = wide(&name);
    // SAFETY: the name and the attributes (with the descriptor they point to) are alive for
    // the call; the descriptor is freed exactly once after.
    let own = unsafe {
        let own = CreateDesktopW(
            wide_name.as_ptr(),
            null(),
            null(),
            0,
            access,
            &raw const attributes,
        );
        LocalFree(descriptor);
        own
    };
    if own.is_null() {
        bail!("no secure desktop could be made ({})", last_error());
    }
    Ok((own, name))
}

/// Messages posted to the prompt's window in tests, instead of a person typing: each one's
/// kind (`WM_CHAR`, `WM_KEYDOWN`) and its `wParam`.
pub(super) type Keys = Vec<(u32, usize)>;

/// The prompt. `switch`: show its desktop (tests leave it hidden and send `keys` to the
/// window instead of a person typing).
pub(super) fn prompt(
    words: PromptWords,
    switch: bool,
    limit: Duration,
    keys: Option<Keys>,
) -> Result<Prompted> {
    // The desktop to come back to, which must be the normal one (only needed when the
    // prompt's is shown).
    let back_to = if switch {
        // SAFETY: a plain call; the handle is checked, and closed by the guard or below.
        let back_to =
            unsafe { OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS) };
        if back_to.is_null() {
            // Another desktop has the input (a UAC prompt, the lock screen): without the way
            // back, the prompt doesn't start.
            bail!("the desktop in use can't be told apart ({})", last_error());
        }
        if !desktop_name_of(back_to).is_some_and(|name| is_normal_desktop(&name)) {
            // SAFETY: the handle opened above, closed once.
            unsafe { CloseDesktop(back_to) };
            bail!("the desktop in use isn't the normal one");
        }
        back_to
    } else {
        std::ptr::null_mut()
    };
    let (own, _) = match make_desktop() {
        Ok(made) => made,
        Err(err) => {
            if !back_to.is_null() {
                // SAFETY: the handle opened above, closed once.
                unsafe { CloseDesktop(back_to) };
            }
            return Err(err);
        }
    };
    let mut desktops = Desktops {
        back_to,
        // SAFETY: this thread's own desktop, not to be closed.
        thread_had: unsafe { GetThreadDesktop(GetCurrentThreadId()) },
        own,
        switched: false,
    };
    // SAFETY: this thread has no windows or hooks yet, so it may move to the new desktop.
    if unsafe { SetThreadDesktop(desktops.own) } == 0 {
        bail!("couldn't move to the secure desktop ({})", last_error());
    }
    if switch {
        // SAFETY: a desktop handle with DESKTOP_SWITCHDESKTOP access.
        if unsafe { SwitchDesktop(desktops.own) } == 0 {
            bail!("couldn't show the secure desktop ({})", last_error());
        }
        desktops.switched = true;
    }
    PROMPT.with(|p| {
        *p.borrow_mut() = Some(Prompt {
            words,
            typing: Typing::default(),
            shown: false,
            ended: None,
            watched: switch.then_some(own),
            away: false,
            eye: Area::default(),
        });
    });
    let shown = show_window(limit, keys);
    let prompt = PROMPT.with(|p| p.borrow_mut().take());
    drop(desktops);
    shown?;
    match prompt {
        Some(Prompt {
            typing,
            ended: Some(true),
            ..
        }) => Ok(Prompted::Typed(typing.buffer)),
        Some(Prompt { away: true, .. }) => Ok(Prompted::SwitchedAway),
        _ => Ok(Prompted::Cancelled),
    }
}

/// The window, over every screen, until Enter, Escape or the time limit.
fn show_window(limit: Duration, keys: Option<Keys>) -> Result<()> {
    let class = wide(CLASS);
    // SAFETY: the class and window are made and destroyed on this thread; the window
    // procedure only touches this thread's `PROMPT`.
    unsafe {
        let instance = GetModuleHandleW(null());
        let wc = WNDCLASSEXW {
            cbSize: u32::try_from(std::mem::size_of::<WNDCLASSEXW>()).unwrap_or(0),
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        // Registered once per process; a second time fails harmlessly.
        RegisterClassExW(&raw const wc);
        let window = CreateWindowExW(
            WS_EX_TOPMOST,
            class.as_ptr(),
            class.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            null(),
        );
        if window.is_null() {
            bail!("the prompt's window couldn't be made ({})", GetLastError());
        }
        SetForegroundWindow(window);
        SetFocus(window);
        let millis = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX);
        SetTimer(window, TIMER, millis, None);
        if PROMPT.with(|p| p.borrow().as_ref().is_some_and(|p| p.watched.is_some())) {
            SetTimer(window, WATCH, WATCH_MILLIS, None);
        }
        if let Some(keys) = keys {
            for (message, wparam) in keys {
                PostMessageW(window, message, wparam, 0);
            }
        }
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&raw mut message, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&raw const message);
            DispatchMessageW(&raw const message);
        }
    }
    Ok(())
}

fn end(window: HWND, typed: bool) {
    PROMPT.with(|p| {
        if let Some(prompt) = p.borrow_mut().as_mut() {
            prompt.ended = Some(typed);
        }
    });
    // SAFETY: the window is this thread's own.
    unsafe {
        KillTimer(window, TIMER);
        KillTimer(window, WATCH);
        DestroyWindow(window);
    }
}

fn redraw(window: HWND) {
    // SAFETY: the window is this thread's own.
    unsafe { InvalidateRect(window, null(), 1) };
}

/// The main screen in the window's coordinates (the window starts at the virtual screen's
/// corner), and the scale.
fn screen() -> (Area, i32) {
    // SAFETY: plain reads of system metrics.
    unsafe {
        let left = -GetSystemMetrics(SM_XVIRTUALSCREEN);
        let top = -GetSystemMetrics(SM_YVIRTUALSCREEN);
        let area = Area {
            left,
            top,
            right: left + GetSystemMetrics(SM_CXSCREEN),
            bottom: top + GetSystemMetrics(SM_CYSCREEN),
        };
        (area, i32::try_from(GetDpiForSystem()).unwrap_or(96))
    }
}

/// Whether the prompt's desktop still has the screen: the input desktop is the one it made.
/// Another desktop (the normal one a program switched back to, Ctrl+Alt+Del's, the lock
/// screen) means what is typed now isn't going to the prompt, and what shows may not be it.
fn still_shown() -> bool {
    PROMPT
        .with(|p| p.borrow().as_ref().and_then(|p| p.watched))
        .is_none_or(is_input)
}

fn toggle_eye(window: HWND) {
    PROMPT.with(|p| {
        if let Some(prompt) = p.borrow_mut().as_mut() {
            prompt.shown = !prompt.shown;
        }
    });
    redraw(window);
}

unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_CHAR => {
            let step = PROMPT.with(|p| {
                p.borrow_mut().as_mut().map_or(Step::Cancel, |prompt| {
                    prompt
                        .typing
                        .unit(u16::try_from(wparam & 0xFFFF).unwrap_or(0))
                })
            });
            match step {
                Step::Go => redraw(window),
                Step::Done => end(window, true),
                Step::Cancel => end(window, false),
            }
            0
        }
        // The Windows key, alone or with another: back to the person's desktop, as Escape, so
        // that Windows' own shortcuts (Win+L above all) act there.
        WM_KEYDOWN | WM_SYSKEYDOWN
            if wparam == usize::from(VK_LWIN) || wparam == usize::from(VK_RWIN) =>
        {
            end(window, false);
            0
        }
        WM_KEYDOWN if wparam == usize::from(VK_F8) => {
            toggle_eye(window);
            0
        }
        // Caps Lock's warning follows the key.
        WM_KEYDOWN | WM_KEYUP if wparam == usize::from(VK_CAPITAL) => {
            redraw(window);
            0
        }
        WM_LBUTTONDOWN => {
            // The click's position: signed 16-bit halves of `lparam`.
            let x = i32::from((lparam & 0xFFFF) as u16 as i16);
            let y = i32::from(((lparam >> 16) & 0xFFFF) as u16 as i16);
            let on_eye = PROMPT.with(|p| p.borrow().as_ref().is_some_and(|p| p.eye.contains(x, y)));
            if on_eye {
                toggle_eye(window);
            }
            0
        }
        WM_TIMER if wparam == WATCH => {
            if !still_shown() {
                PROMPT.with(|p| {
                    if let Some(prompt) = p.borrow_mut().as_mut() {
                        prompt.away = true;
                    }
                });
                end(window, false);
            }
            0
        }
        WM_TIMER | WM_CLOSE => {
            end(window, false);
            0
        }
        WM_PAINT => {
            paint(window);
            0
        }
        WM_DESTROY => {
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: what the window doesn't handle goes to Windows' own procedure.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    r as u32 | ((g as u32) << 8) | ((b as u32) << 16)
}

/// Pure black, light grey words, nothing of the vault's own look: plain and monospaced.
const BACKGROUND: COLORREF = rgb(0x00, 0x00, 0x00);
const INK: COLORREF = rgb(0xD9, 0xD9, 0xD9);
const GRAPHITE: COLORREF = rgb(0x7C, 0x7C, 0x7C);
/// The faint line under what is typed.
const RULE: COLORREF = rgb(0x2E, 0x2E, 0x2E);

/// Every line in Consolas (one width for every character, so a shown l, I and 1 differ).
const FACE: &str = "Consolas";

/// Text sizes, in pixels at 100%.
const TITLE: i32 = 22;
const LEAD: i32 = 14;
const TYPED: i32 = 20;
const SMALL: i32 = 13;

/// How a block of text is drawn: one line, or wrapped (words; a long run of characters
/// breaks where the line ends, as an edit control does).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lines {
    One,
    Wrapped,
}

/// Text drawn into this paint's device context.
struct Painter {
    dc: HDC,
    scale: i32,
}

impl Painter {
    fn px(&self, n: i32) -> i32 {
        n * self.scale / 96
    }

    /// Runs `draw` with Consolas of `size` selected, then deletes the font.
    fn with_font<T>(&self, size: i32, draw: impl FnOnce() -> T) -> T {
        let face = wide(FACE);
        // SAFETY: a font made, selected into this paint's DC, selected out and deleted.
        unsafe {
            let font = CreateFontW(
                -self.px(size),
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                face.as_ptr(),
            );
            let old = SelectObject(self.dc, font as HGDIOBJ);
            let drawn = draw();
            SelectObject(self.dc, old);
            DeleteObject(font as HGDIOBJ);
            drawn
        }
    }

    fn flags(lines: Lines) -> u32 {
        DT_NOPREFIX
            | DT_CENTER
            | match lines {
                Lines::One => DT_SINGLELINE | DT_VCENTER,
                Lines::Wrapped => DT_WORDBREAK | DT_EDITCONTROL,
            }
    }

    /// Draws UTF-16 `text` (no terminator) into `area`, centred.
    fn text(&self, text: &mut [u16], area: Area, size: i32, color: COLORREF, lines: Lines) {
        if text.is_empty() {
            return;
        }
        self.with_font(size, || {
            let mut rect = RECT {
                left: area.left,
                top: area.top,
                right: area.right,
                bottom: area.bottom,
            };
            // SAFETY: the text and the rectangle are alive for the call.
            unsafe {
                SetTextColor(self.dc, color);
                DrawTextW(
                    self.dc,
                    text.as_mut_ptr(),
                    i32::try_from(text.len()).unwrap_or(0),
                    &raw mut rect,
                    Self::flags(lines),
                );
            }
        });
    }

    /// How much room `text` takes: on one line, or wrapped within `width`.
    fn measure(&self, text: &mut [u16], size: i32, lines: Lines, width: i32) -> (i32, i32) {
        if text.is_empty() {
            return (0, 0);
        }
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: 0,
        };
        self.with_font(size, || {
            // SAFETY: measures only (DT_CALCRECT draws nothing); both are alive for the call.
            unsafe {
                DrawTextW(
                    self.dc,
                    text.as_mut_ptr(),
                    i32::try_from(text.len()).unwrap_or(0),
                    &raw mut rect,
                    Self::flags(lines) | DT_CALCRECT,
                );
            }
        });
        (rect.right - rect.left, rect.bottom - rect.top)
    }

    fn words(&self, text: &str, area: Area, size: i32, color: COLORREF, lines: Lines) {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        self.text(&mut units, area, size, color, lines);
    }

    /// A one-pixel line across `area`'s middle, `width` long, centred.
    fn rule(&self, area: Area, width: i32) {
        let middle = (area.left + area.right) / 2;
        let y = (area.top + area.bottom) / 2;
        // SAFETY: a brush made, used and deleted.
        unsafe {
            let brush = CreateSolidBrush(RULE);
            let line = RECT {
                left: middle - width / 2,
                top: y,
                right: middle + width / 2,
                bottom: y + self.px(1).max(1),
            };
            FillRect(self.dc, &raw const line, brush);
            DeleteObject(brush as HGDIOBJ);
        }
    }

    /// The eye in the middle of `area`, thin grey strokes: an almond and its pupil, crossed
    /// out while what was typed shows (a click hides it again).
    fn eye(&self, area: Area, crossed: bool) {
        let cx = (area.left + area.right) / 2;
        let cy = (area.top + area.bottom) / 2;
        let (w, h, r) = (self.px(10), self.px(6), self.px(3));
        // SAFETY: GDI objects made, selected into this paint's DC, selected out and deleted.
        unsafe {
            let pen = CreatePen(PS_SOLID, self.px(2).max(1), GRAPHITE);
            let old_pen = SelectObject(self.dc, pen as HGDIOBJ);
            let old_brush = SelectObject(self.dc, GetStockObject(NULL_BRUSH));
            Ellipse(self.dc, cx - w, cy - h, cx + w, cy + h);
            Ellipse(self.dc, cx - r, cy - r, cx + r, cy + r);
            if crossed {
                MoveToEx(self.dc, cx - w, cy + h + self.px(2), std::ptr::null_mut());
                LineTo(self.dc, cx + w, cy - h - self.px(2));
            }
            SelectObject(self.dc, old_pen);
            SelectObject(self.dc, old_brush);
            DeleteObject(pen as HGDIOBJ);
        }
    }
}

/// Pure black, and in the middle of the main screen: the title, what this is, what is typed
/// as dots (or the characters while the eye is open, wrapped onto more lines when longer
/// than the wide typed line) with the eye right after it and a faint line under it, Caps
/// Lock's line while it is on, and the keys. The eye's place is kept for clicks.
fn paint(window: HWND) {
    let (words, count, shown) = PROMPT.with(|p| {
        p.borrow()
            .as_ref()
            .map(|prompt| {
                (
                    prompt.words.clone(),
                    prompt.typing.buffer.char_count(),
                    prompt.shown,
                )
            })
            .unwrap_or_default()
    });
    let (area, scale) = screen();
    // SAFETY: painting this thread's window between BeginPaint and EndPaint.
    unsafe {
        let mut paint: PAINTSTRUCT = std::mem::zeroed();
        let dc = BeginPaint(window, &raw mut paint);
        let background = CreateSolidBrush(BACKGROUND);
        FillRect(dc, &raw const paint.rcPaint, background);
        DeleteObject(background as HGDIOBJ);
        SetBkMode(dc, TRANSPARENT as i32);
        let painter = Painter { dc, scale };
        // What is typed: the characters (from the buffer straight into a wiped copy sized
        // exactly) or one dot each, and how many lines it takes on the wide line.
        let mut typed = Zeroizing::new(Vec::new());
        if shown && count > 0 {
            PROMPT.with(|p| {
                let prompt = p.borrow();
                let text = prompt
                    .as_ref()
                    .map_or("", |prompt| prompt.typing.buffer.as_str());
                typed.reserve_exact(text.encode_utf16().count());
                typed.extend(text.encode_utf16());
            });
        } else {
            // Every character gets its dot, wrapping like the characters would (four lines hold
            // about 400; the buffer takes 1024 bytes).
            typed.extend(std::iter::repeat_n(0x25CF_u16, count.min(400)));
        }
        let wide = layout(area, scale, 1).typed;
        let (one_line, _) = painter.measure(&mut typed, TYPED, Lines::One, 0);
        let (text_room, _) = typed_line(wide, one_line, scale);
        let (lines, width) = if one_line > text_room.right - text_room.left {
            let room = text_room.right - text_room.left;
            let (_, tall) = painter.measure(&mut typed, TYPED, Lines::Wrapped, room);
            let line = painter.px(32);
            ((tall + line - 1) / line, room)
        } else {
            (1, one_line)
        };
        let places = layout(area, scale, lines);
        painter.words(&words.title, places.title, TITLE, INK, Lines::Wrapped);
        painter.words(&words.lead, places.lead, LEAD, GRAPHITE, Lines::Wrapped);
        let (text, eye) = typed_line(places.typed, width, scale);
        let wrapped = if lines > 1 {
            Lines::Wrapped
        } else {
            Lines::One
        };
        painter.text(&mut typed, text, TYPED, INK, wrapped);
        painter.eye(eye, shown);
        painter.rule(places.rule, (width + painter.px(40)).max(painter.px(320)));
        PROMPT.with(|p| {
            if let Some(prompt) = p.borrow_mut().as_mut() {
                prompt.eye = eye;
            }
        });
        if GetKeyState(i32::from(VK_CAPITAL)) & 1 != 0 {
            painter.words(&words.caps, places.caps, SMALL, GRAPHITE, Lines::One);
        }
        painter.words(&words.keys, places.keys, SMALL, GRAPHITE, Lines::Wrapped);
        EndPaint(window, &raw const paint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::{
        Security::{
            Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo,
                SE_WINDOW_OBJECT,
            },
            DACL_SECURITY_INFORMATION,
        },
        System::StationsAndDesktops::{DESKTOP_HOOKCONTROL, DESKTOP_JOURNALRECORD, OpenDesktopW},
    };

    /// `text` as the characters a person typing it would send.
    fn chars(text: &str) -> Keys {
        text.encode_utf16()
            .map(|unit| (WM_CHAR, usize::from(unit)))
            .collect()
    }

    /// The name of the desktop that has the screen, when this session may read it.
    fn input_desktop_name() -> Option<String> {
        // SAFETY: a plain call; a handle that comes back is closed at once.
        unsafe {
            let input = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
            if input.is_null() {
                return None;
            }
            let name = desktop_name_of(input);
            CloseDesktop(input);
            name
        }
    }

    /// Shows the normal desktop again when dropped, so that a test switching the real screen
    /// never leaves it on an empty desktop, even when an assertion fails.
    struct BackToDefault;

    impl Drop for BackToDefault {
        fn drop(&mut self) {
            let default = wide("Default");
            // SAFETY: a plain call; the handle is closed at once.
            unsafe {
                let normal = OpenDesktopW(default.as_ptr(), 0, 0, DESKTOP_SWITCHDESKTOP);
                if !normal.is_null() {
                    SwitchDesktop(normal);
                    CloseDesktop(normal);
                }
            }
        }
    }

    /// The way back after the screen was taken: wait while neither desktop has it (Windows
    /// locked), switch back when Windows came back to the prompt's, nothing to do when it came
    /// back to the person's.
    #[test]
    fn the_way_back_after_windows_locked() {
        assert_eq!(next_return(false, false), Return::Wait);
        assert_eq!(next_return(true, false), Return::SwitchBack);
        assert_eq!(next_return(false, true), Return::Done);
    }

    #[test]
    fn this_process_has_a_logon_session() {
        let sid = logon_sid().unwrap();
        assert!(is_logon_sid(&sid), "{sid}");
    }

    /// The desktop as made: its access list is the one written (the system, this logon
    /// session with the prompt's rights only, the owner without its implied rights), and this
    /// very process, opening it by name as another program would, gets in for what the prompt
    /// needs: none of its rights.
    #[test]
    fn the_desktop_is_closed_to_hooks_and_to_everyone_else() {
        let (own, name) = make_desktop().unwrap();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: `own` is open with READ_CONTROL; the descriptor and the string are
        // LocalAlloc blocks freed once each.
        let sddl = unsafe {
            let status = GetSecurityInfo(
                own as HANDLE,
                SE_WINDOW_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut descriptor,
            );
            assert_eq!(status, 0);
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &raw mut text,
                    std::ptr::null_mut(),
                ),
                0
            );
            let mut len = 0;
            while *text.add(len) != 0 {
                len += 1;
            }
            let sddl = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
            LocalFree(descriptor);
            sddl
        };
        let sid = logon_sid().unwrap();
        assert!(sddl.starts_with("D:P"), "{sddl}");
        assert!(sddl.contains(&format!(";;;{sid})")), "{sddl}");
        assert!(sddl.contains(";;;SY)") && sddl.contains(";;;OW)"), "{sddl}");
        // No ACE for anyone else: the user, Everyone, Administrators, other sessions.
        assert_eq!(sddl.matches("(A;").count(), 3, "{sddl}");

        let wide_name = wide(&name);
        let open = |access: u32| {
            // SAFETY: a plain call; a handle that comes back is closed at once.
            unsafe {
                let desktop = OpenDesktopW(wide_name.as_ptr(), 0, 0, access);
                let opened = !desktop.is_null();
                if opened {
                    CloseDesktop(desktop);
                }
                opened
            }
        };
        // Opening it by name, as another program of this session would, is refused for every
        // right; the prompt itself works through the handle it made the desktop with.
        assert!(!open(DESKTOP_READOBJECTS));
        assert!(!open(DESKTOP_CREATEWINDOW));
        assert!(!open(DESKTOP_SWITCHDESKTOP));
        assert!(!open(DESKTOP_HOOKCONTROL));
        assert!(!open(DESKTOP_JOURNALRECORD));
        assert!(!open(0x0004_0000)); // WRITE_DAC
        // SAFETY: the handle made above, closed once.
        unsafe { CloseDesktop(own) };
    }

    /// The window on a desktop of its own, never shown (no switch): what is sent to it as
    /// keys comes back typed, and Escape or the time limit bring nothing.
    #[test]
    fn the_prompt_window_takes_keys_on_a_desktop_of_its_own() {
        let words = PromptWords {
            title: "Master password".into(),
            lead: "What this is".into(),
            keys: "Enter, Esc".into(),
            ..PromptWords::default()
        };
        let keys = chars("correct horse\r");
        let ask = |keys: Option<Keys>, limit| {
            let words = words.clone();
            std::thread::spawn(move || prompt(words, false, limit, keys))
                .join()
                .unwrap()
        };
        match ask(Some(keys), Duration::from_secs(10)) {
            Ok(Prompted::Typed(buffer)) => assert_eq!(buffer.as_str(), "correct horse"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            ask(Some(chars("a\u{1b}")), Duration::from_secs(10)),
            Ok(Prompted::Cancelled)
        ));
        // The Windows key goes back like Escape: what follows it isn't typed, nor Enter.
        for key in [VK_LWIN, VK_RWIN] {
            let mut keys = chars("ab");
            keys.push((WM_KEYDOWN, usize::from(key)));
            keys.extend(chars("c\r"));
            assert!(matches!(
                ask(Some(keys), Duration::from_secs(10)),
                Ok(Prompted::Cancelled)
            ));
        }
        assert!(matches!(
            ask(
                Some(vec![(WM_SYSKEYDOWN, usize::from(VK_LWIN))]),
                Duration::from_secs(10)
            ),
            Ok(Prompted::Cancelled)
        ));
        assert!(matches!(
            ask(None, Duration::from_millis(200)),
            Ok(Prompted::Cancelled)
        ));
    }

    /// By hand only (`--ignored`): the real switch, from the normal desktop to the prompt's
    /// and back, with made-up keys sent instead of a person typing. The screen shows the
    /// prompt for a moment.
    #[test]
    #[ignore = "switches the real screen"]
    fn the_prompt_switches_and_comes_back() {
        let _back = BackToDefault;
        let words = PromptWords {
            title: "Master password".into(),
            ..PromptWords::default()
        };
        let keys = chars("test-only\r");
        let typed =
            std::thread::spawn(move || prompt(words, true, Duration::from_secs(5), Some(keys)))
                .join()
                .unwrap();
        match typed {
            Ok(Prompted::Typed(buffer)) => assert_eq!(buffer.as_str(), "test-only"),
            other => panic!("{other:?}"),
        }
        // SAFETY: a plain call; the handle is closed at once.
        let back = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
        assert!(!back.is_null());
        assert_eq!(desktop_name_of(back).as_deref(), Some("Default"));
        // SAFETY: the handle opened above.
        unsafe { CloseDesktop(back) };

        // Shown with nothing typed, it stays until its time limit: its watch knows its own
        // desktop has the screen.
        let words = PromptWords::default();
        let waited =
            std::thread::spawn(move || prompt(words, true, Duration::from_millis(1200), None))
                .join()
                .unwrap();
        assert!(matches!(waited, Ok(Prompted::Cancelled)), "{waited:?}");
        assert_eq!(input_desktop_name().as_deref(), Some("Default"));

        // Another program switching back to the normal desktop while the prompt shows: the
        // prompt ends at once and says so.
        let words = PromptWords::default();
        let asked = std::thread::spawn(move || prompt(words, true, Duration::from_secs(5), None));
        std::thread::sleep(Duration::from_millis(400));
        let default = wide("Default");
        // SAFETY: a plain call; the handle is closed at once.
        unsafe {
            let normal = OpenDesktopW(default.as_ptr(), 0, 0, DESKTOP_SWITCHDESKTOP);
            assert!(!normal.is_null());
            SwitchDesktop(normal);
            CloseDesktop(normal);
        }
        assert!(matches!(asked.join().unwrap(), Ok(Prompted::SwitchedAway)));

        // Windows coming back, after an unlock, to a prompt's desktop that is empty by then:
        // the desktops kept bring the normal one back.
        let (own, _) = make_desktop().unwrap();
        // SAFETY: plain calls with handles checked; both are handed to `keep_until_back`,
        // which closes them.
        let back_to = unsafe {
            let back_to = OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS);
            assert!(!back_to.is_null());
            assert_ne!(SwitchDesktop(own), 0);
            back_to
        };
        assert!(is_input(own) && !is_input(back_to));
        assert_eq!(
            input_desktop_name(),
            None,
            "the prompt's desktop can't be read by name"
        );
        keep_until_back(
            Kept { own, back_to },
            Duration::from_millis(50),
            RETURN_PATIENCE,
        );
        assert_eq!(input_desktop_name().as_deref(), Some("Default"));
    }
}
