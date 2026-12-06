//! A notification from Windows itself (a balloon, which Windows 10 and 11 show as a toast and
//! keep in the notification centre): for what can't wait for the person to look at the app,
//! such as new leaks. Browser verification banners also name the site and account; Windows
//! may keep this display metadata in its notification history.

#[cfg(windows)]
mod browser;
#[cfg(windows)]
pub use browser::browser_use;

/// The native browser notification is available on Windows.
#[cfg(not(windows))]
pub fn browser_use(_title: String, _text: String, _png: Vec<u8>) {}

use raw_window_handle::RawWindowHandle;

/// Shows `title` and `text` from the window `handle`, as a warning. Answers whether Windows
/// took it. The icon it needs beside the clock goes away again after a moment.
pub fn show(handle: RawWindowHandle, title: &str, text: &str) -> bool {
    match handle {
        RawWindowHandle::Win32(win32) => imp::show(win32.hwnd.get(), title, text, true),
        _ => false,
    }
}

/// [`show`], as news rather than a warning (the app updated: what's new).
pub fn show_news(handle: RawWindowHandle, title: &str, text: &str) -> bool {
    match handle {
        RawWindowHandle::Win32(win32) => imp::show(win32.hwnd.get(), title, text, false),
        _ => false,
    }
}

/// `text` as a NUL-terminated UTF-16 buffer of `N`, cut to fit.
pub fn wide<const N: usize>(text: &str) -> [u16; N] {
    let mut out = [0u16; N];
    let mut used = 0;
    for ch in text.chars() {
        let end = used + ch.len_utf16();
        if end >= N || ch == '\0' {
            break;
        }
        ch.encode_utf16(&mut out[used..end]);
        used = end;
    }
    out
}

#[cfg(windows)]
mod imp {
    use std::{
        sync::atomic::{AtomicU32, Ordering},
        time::Duration,
    };

    use windows_sys::Win32::UI::{
        Shell::{
            NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
            NOTIFYICONDATAW, Shell_NotifyIconW,
        },
        WindowsAndMessaging::{IDI_INFORMATION, IDI_WARNING, LoadIconW},
    };

    use super::wide;

    /// Each pending alert has its own icon so one alert does not replace another.
    static NEXT_ICON_ID: AtomicU32 = AtomicU32::new(0x5641);
    /// How long the icon stays beside the clock (Windows keeps the notification itself).
    const SHOWN_FOR: Duration = Duration::from_secs(12);

    pub(super) fn show(hwnd: isize, title: &str, text: &str, warning: bool) -> bool {
        let id = NEXT_ICON_ID.fetch_add(1, Ordering::Relaxed);
        let stock = if warning {
            IDI_WARNING
        } else {
            IDI_INFORMATION
        };
        // SAFETY: a stock icon of the system's, loaded by its id; null on failure, which
        // Shell_NotifyIconW accepts.
        #[allow(unsafe_code)]
        let icon = unsafe { LoadIconW(std::ptr::null_mut(), stock) };
        // SAFETY: NOTIFYICONDATAW is plain data; all zeros is a valid empty value.
        #[allow(unsafe_code)]
        let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        data.cbSize = u32::try_from(std::mem::size_of::<NOTIFYICONDATAW>()).unwrap_or(0);
        data.hWnd = hwnd as _;
        data.uID = id;
        data.uFlags = NIF_ICON | NIF_INFO | NIF_TIP;
        data.hIcon = icon;
        data.szTip = wide(title);
        data.szInfoTitle = wide(title);
        data.szInfo = wide(text);
        data.dwInfoFlags = if warning { NIIF_WARNING } else { NIIF_INFO };
        // SAFETY: `data` is a filled NOTIFYICONDATAW with its size set, alive for the call.
        #[allow(unsafe_code)]
        let added = unsafe { Shell_NotifyIconW(NIM_ADD, &data) } != 0;
        if added {
            let handle = hwnd;
            std::thread::spawn(move || {
                std::thread::sleep(SHOWN_FOR);
                // SAFETY: as above; NIM_DELETE needs only the window and the id.
                #[allow(unsafe_code)]
                let mut gone: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
                gone.cbSize = u32::try_from(std::mem::size_of::<NOTIFYICONDATAW>()).unwrap_or(0);
                gone.hWnd = handle as _;
                gone.uID = id;
                // SAFETY: `gone` is alive for the call.
                #[allow(unsafe_code)]
                unsafe {
                    Shell_NotifyIconW(NIM_DELETE, &gone);
                }
            });
        }
        added
    }
}

#[cfg(not(windows))]
mod imp {
    /// Only Windows for now.
    pub(super) fn show(_hwnd: isize, _title: &str, _text: &str, _warning: bool) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::wide;

    #[test]
    fn texts_are_cut_to_fit_and_end_in_nul() {
        let short: [u16; 8] = wide("abc");
        assert_eq!(&short[..4], &[97, 98, 99, 0]);
        let long: [u16; 4] = wide("abcdef");
        assert_eq!(long, [97, 98, 99, 0]);
        assert_eq!(wide::<4>("ab🔒"), [97, 98, 0, 0]);
        assert_eq!(wide::<3>("🔒"), [0xd83d, 0xdd12, 0]);
    }
}
