//! A native notification after a successful Windows Hello browser request. Each banner
//! belongs to a message-only window so it also works when the app starts hidden in the tray.

use std::ptr;
use windows_sys::Win32::UI::{
    Shell::{
        NIF_ICON, NIF_INFO, NIIF_LARGE_ICON, NIIF_RESPECT_QUIET_TIME, NIIF_USER, NIM_ADD,
        NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    },
    WindowsAndMessaging::{
        CreateIconFromResourceEx, CreateWindowExW, DestroyIcon, DestroyWindow, DispatchMessageW,
        GetMessageW, HWND_MESSAGE, MSG, SetTimer, WM_TIMER,
    },
};

/// Posts a best-effort notification. The caller can return the authenticated reply without
/// waiting for Explorer, dismissal, or the lifetime of the tray icon.
pub fn browser_use(title: String, text: String, png: Vec<u8>) {
    let _ = std::thread::Builder::new()
        .name("browser-notice".into())
        .spawn(move || {
            show(&title, &text, &png);
        });
}

fn show(title: &str, text: &str, png: &[u8]) {
    let Ok(size) = u32::try_from(png.len()) else {
        return;
    };
    // SAFETY: png is a normalized local image or the bundled logo. It is valid through
    // the call; size is its actual length. No LR_SHARED, so we destroy the returned icon.
    #[allow(unsafe_code)]
    let icon = unsafe { CreateIconFromResourceEx(png.as_ptr(), size, 1, 0x0003_0000, 0, 0, 0) };
    if icon.is_null() {
        return;
    }
    // SAFETY: STATIC is a predefined system class. This worker creates, pumps, and destroys
    // its own message-only window. The shell copies the inline UTF-16 buffers; the icon and
    // window stay alive until the notification-area entry has been removed.
    #[allow(unsafe_code)]
    unsafe {
        let hwnd = CreateWindowExW(
            0,
            windows_sys::core::w!("STATIC"),
            ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        );
        if !hwnd.is_null() {
            let data = NOTIFYICONDATAW {
                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_ICON | NIF_INFO,
                hIcon: icon,
                hBalloonIcon: icon,
                dwInfoFlags: NIIF_USER | NIIF_LARGE_ICON | NIIF_RESPECT_QUIET_TIME,
                szInfoTitle: super::wide(title),
                szInfo: super::wide(text),
                ..Default::default()
            };
            if SetTimer(hwnd, 1, 12_000, None) != 0 && Shell_NotifyIconW(NIM_ADD, &data) != 0 {
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, hwnd, 0, 0) > 0 && msg.message != WM_TIMER {
                    DispatchMessageW(&msg);
                }
                Shell_NotifyIconW(NIM_DELETE, &data);
            }
            DestroyWindow(hwnd);
        }
        DestroyIcon(icon);
    }
}
