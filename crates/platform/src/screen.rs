//! Keeping windows out of screenshots and screen recordings.

use raw_window_handle::RawWindowHandle;

/// Excludes the window from screen capture (screenshots, recordings, remote desktop capture,
/// most malware screen grabbers). Returns whether the protection is active.
pub fn exclude_from_capture(handle: RawWindowHandle) -> bool {
    set_excluded(handle, true)
}

/// Keeps the window out of screen capture (`excluded`), or lets captures show it again.
/// Windows does it for a whole window: there is no hiding a part of one. Returns whether
/// Windows took it.
#[allow(unsafe_code)]
pub fn set_excluded(handle: RawWindowHandle, excluded: bool) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
        };
        if let RawWindowHandle::Win32(win32) = handle {
            let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
            let affinity = if excluded {
                WDA_EXCLUDEFROMCAPTURE
            } else {
                WDA_NONE
            };
            // SAFETY: `hwnd` comes from a live window handle provided by the windowing backend,
            // and SetWindowDisplayAffinity only reads it; failure is reported via the return value.
            return unsafe { SetWindowDisplayAffinity(hwnd, affinity) != 0 };
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = (handle, excluded);
        false
    }
}
