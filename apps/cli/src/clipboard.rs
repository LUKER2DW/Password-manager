//! Terminal flavor of the secure clipboard: copy, count down, clear.

use std::{
    io::{self, Write},
    thread,
    time::Duration,
};

use anyhow::{Result, bail};
use vault_platform::clipboard;

/// How long a copied secret stays: this device's setting (the apps' Settings → Clipboard),
/// 20 s unless changed, never less than 5 s or more than 10 minutes.
pub fn clear_after() -> Duration {
    let seconds = vault_platform::DeviceState::load()
        .map(|state| state.settings.clipboard_clear_seconds)
        .unwrap_or(20);
    Duration::from_secs(u64::from(seconds.clamp(5, 600)))
}

/// Says why there is no clipboard here: on Linux and other Unix systems a clipboard needs a
/// desktop session (X11 or Wayland), which a server reached over SSH doesn't have.
pub fn check_available() -> Result<()> {
    if cfg!(all(unix, not(target_os = "macos")))
        && std::env::var_os("DISPLAY").is_none()
        && std::env::var_os("WAYLAND_DISPLAY").is_none()
    {
        bail!(
            "there is no clipboard here (no desktop session: DISPLAY and WAYLAND_DISPLAY are \
             unset); use `vault read vault://<item>/<field>` instead"
        );
    }
    Ok(())
}

/// Copies `secret` (kept out of clipboard history), waits `after` with a countdown, then clears
/// the clipboard if it still holds the secret. On Linux the copy lives in this process, so it
/// keeps running until then.
pub fn copy_and_clear(secret: &str, what: &str, after: Duration) -> Result<()> {
    check_available()?;
    clipboard::copy_secret(secret)?;
    for left in (1..=after.as_secs()).rev() {
        eprint!("\r{what} copied. Clipboard clears in {left:>3} s (keep this running) ");
        io::stderr().flush().ok();
        thread::sleep(Duration::from_secs(1));
    }
    if clipboard::clear_if(secret) {
        eprintln!("\r{what} cleared from the clipboard.{:30}", "");
    } else {
        eprintln!("\rClipboard changed meanwhile; left untouched.{:20}", "");
    }
    Ok(())
}
