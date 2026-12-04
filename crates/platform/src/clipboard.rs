//! Clipboard access that keeps secrets out of history and lets callers clear them later.

use anyhow::{Context, Result};
use zeroize::Zeroizing;

// X11 selections belong to the process serving them. Keep the writer alive until the
// application clears or replaces the copied value.
#[cfg(target_os = "linux")]
static CLIPBOARD_WRITER: std::sync::Mutex<Option<arboard::Clipboard>> = std::sync::Mutex::new(None);

#[cfg(target_os = "linux")]
fn copy_on_linux(text: &str) -> Result<()> {
    let mut writer = CLIPBOARD_WRITER
        .lock()
        .map_err(|_| anyhow::anyhow!("clipboard unavailable"))?;
    if writer.is_none() {
        *writer = Some(arboard::Clipboard::new().context("opening the clipboard")?);
    }
    writer
        .as_mut()
        .expect("clipboard writer initialized")
        .set_text(text)
        .context("copying to the clipboard")
}

/// Copies a secret. On Windows it is excluded from clipboard history, cloud clipboard and
/// clipboard monitors. The caller is responsible for calling [`clear_if`] later.
pub fn copy_secret(text: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        copy_on_linux(text)
    }
    #[cfg(windows)]
    {
        let mut clipboard = arboard::Clipboard::new().context("opening the clipboard")?;
        use arboard::SetExtWindows;
        clipboard
            .set()
            .exclude_from_history()
            .exclude_from_cloud()
            .exclude_from_monitoring()
            .text(text)
            .context("copying to the clipboard")
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        arboard::Clipboard::new()
            .and_then(|mut clipboard| clipboard.set_text(text))
            .context("copying to the clipboard")
    }
}

/// Copies non-secret text (e.g. a username) normally.
pub fn copy_plain(text: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    return copy_on_linux(text);
    #[cfg(not(target_os = "linux"))]
    arboard::Clipboard::new()
        .and_then(|mut clipboard| clipboard.set_text(text))
        .context("copying to the clipboard")
}

/// The clipboard's text, for pasting into a secure field (wiped when dropped). `None` when
/// the clipboard holds no text.
pub fn paste_text() -> Option<Zeroizing<String>> {
    let mut clipboard = arboard::Clipboard::new().ok()?;
    let text = Zeroizing::new(clipboard.get_text().ok()?);
    // A pasted password ends at the first line break (copied with a trailing newline, or
    // several lines by mistake).
    let first = text.lines().next().unwrap_or_default();
    Some(Zeroizing::new(first.to_owned()))
}

/// The clipboard's picture (a screenshot taken with Win+Shift+S, say) as RGBA pixels: width,
/// height and 4 bytes per pixel, wiped when dropped. `None` when the clipboard holds no
/// picture, or one larger than `max_side` pixels on a side.
pub fn paste_picture(max_side: usize) -> Option<(usize, usize, Zeroizing<Vec<u8>>)> {
    let mut clipboard = arboard::Clipboard::new().ok()?;
    let picture = clipboard.get_image().ok()?;
    if picture.width == 0
        || picture.height == 0
        || picture.width > max_side
        || picture.height > max_side
    {
        return None;
    }
    let bytes = Zeroizing::new(picture.bytes.into_owned());
    (bytes.len() == picture.width * picture.height * 4).then_some((
        picture.width,
        picture.height,
        bytes,
    ))
}

/// Whether the clipboard holds a picture and no text: what Ctrl+V pastes as a picture
/// without taking a text paste away from a field.
pub fn holds_picture_only() -> bool {
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return false;
    };
    clipboard.get_text().is_err() && clipboard.get_image().is_ok()
}

/// Clears the clipboard only if it still holds `expected` (the user may have copied something
/// else since). Returns whether it was cleared.
pub fn clear_if(expected: &str) -> bool {
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return false;
    };
    let still_ours = clipboard
        .get_text()
        .map(Zeroizing::new)
        .is_ok_and(|current| current.as_str() == expected);
    still_ours && clipboard.clear().is_ok()
}
