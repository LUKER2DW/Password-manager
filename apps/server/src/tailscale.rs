//! Tailscale on the machine that runs the server (`serve --tailscale`): the server puts
//! Tailscale's own HTTPS in front of itself (`tailscale serve`, a certificate Tailscale gets for
//! the machine's `*.ts.net` name, reachable by the tailnet's devices only), and keeps the
//! address the devices use, so `invite` makes links with it without `--address`. With
//! `serve --funnel` the same name is open to the whole internet (`tailscale funnel`): see
//! docs/SERVER.md, "Running it publicly".
//!
//! Nothing here talks to Tailscale's servers: it runs the `tailscale` command already installed
//! and signed in on this machine, as the person would.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail};

/// The file in the data folder that keeps the address `serve --tailscale` found.
const ADDRESS_FILE: &str = "tailscale-address.txt";

/// The `tailscale` command: on the PATH, else where Tailscale's installers put it.
pub fn command() -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "tailscale.exe"
    } else {
        "tailscale"
    };
    let on_path = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
    });
    on_path.or_else(|| {
        let usual: &[&str] = if cfg!(windows) {
            &[r"C:\Program Files\Tailscale\tailscale.exe"]
        } else if cfg!(target_os = "macos") {
            &["/Applications/Tailscale.app/Contents/MacOS/Tailscale"]
        } else {
            &["/usr/bin/tailscale", "/usr/local/bin/tailscale"]
        };
        usual.iter().map(PathBuf::from).find(|path| path.is_file())
    })
}

/// The machine's name on the tailnet (`machine.tailnet.ts.net`), from
/// `tailscale status --json`'s `Self.DNSName` (its final dot dropped).
pub fn dns_name(status_json: &str) -> Option<String> {
    let status: serde_json::Value = serde_json::from_str(status_json).ok()?;
    let name = status.get("Self")?.get("DNSName")?.as_str()?;
    let name = name.trim().trim_end_matches('.');
    let fine = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    fine.then(|| name.to_ascii_lowercase())
}

/// The devices' address for a server behind `tailscale serve` on port 443.
pub fn address_for(name: &str) -> String {
    format!("https://{name}")
}

/// Puts Tailscale's HTTPS in front of the server listening on `127.0.0.1:port`, and answers
/// the address the devices use: for the tailnet only (`tailscale serve`), or with `public`
/// for the whole internet too (`tailscale funnel`, `serve --funnel`).
pub fn serve(tailscale: &Path, port: u16, public: bool) -> Result<String> {
    let status = Command::new(tailscale)
        .args(["status", "--json"])
        .output()
        .context("running tailscale status")?;
    if !status.status.success() {
        bail!(
            "tailscale status failed: is Tailscale running and signed in on this machine? ({})",
            String::from_utf8_lossy(&status.stderr).trim()
        );
    }
    let name = dns_name(&String::from_utf8_lossy(&status.stdout))
        .context("Tailscale gave this machine no name: turn MagicDNS on in its admin console")?;
    let how = if public { "funnel" } else { "serve" };
    let served = Command::new(tailscale)
        .args([
            how,
            "--bg",
            "--https=443",
            &format!("http://127.0.0.1:{port}"),
        ])
        .output()
        .with_context(|| format!("running tailscale {how}"))?;
    if !served.status.success() {
        let more = if public {
            " For Funnel, the tailnet's policy must also allow it for this machine (the \
             funnel node attribute)."
        } else {
            ""
        };
        bail!(
            "tailscale {how} failed ({}). Turn HTTPS certificates on in Tailscale's admin \
             console (DNS), then try again.{more}",
            String::from_utf8_lossy(&served.stderr).trim()
        );
    }
    Ok(address_for(&name))
}

/// Keeps the devices' address in the data folder, for `invite`.
pub fn remember(data: &Path, address: &str) -> Result<()> {
    std::fs::create_dir_all(data)?;
    std::fs::write(data.join(ADDRESS_FILE), address)
        .with_context(|| format!("writing {ADDRESS_FILE}"))
}

/// The address `serve --tailscale` found last, if any.
pub fn remembered(data: &Path) -> Option<String> {
    let text = std::fs::read_to_string(data.join(ADDRESS_FILE)).ok()?;
    let text = text.trim();
    (text.starts_with("https://") && text.len() < 300).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_machine_name_comes_from_the_status() {
        let status =
            r#"{"Self": {"DNSName": "Vault-Box.tail1234.ts.net.", "HostName": "vault-box"}}"#;
        assert_eq!(
            dns_name(status).as_deref(),
            Some("vault-box.tail1234.ts.net")
        );
        assert_eq!(
            address_for("vault-box.tail1234.ts.net"),
            "https://vault-box.tail1234.ts.net"
        );
        // Nothing usable: no name, odd characters, not JSON.
        assert_eq!(dns_name(r#"{"Self": {"DNSName": ""}}"#), None);
        assert_eq!(dns_name(r#"{"Self": {"DNSName": "a b/c"}}"#), None);
        assert_eq!(dns_name("not json"), None);
    }

    #[test]
    fn the_address_is_kept_for_invites() {
        let dir = std::env::temp_dir().join(format!("vault-ts-{}", std::process::id()));
        assert_eq!(remembered(&dir), None);
        remember(&dir, "https://vault-box.tail1234.ts.net").unwrap();
        assert_eq!(
            remembered(&dir).as_deref(),
            Some("https://vault-box.tail1234.ts.net")
        );
        std::fs::write(dir.join(ADDRESS_FILE), "http://elsewhere").unwrap();
        assert_eq!(remembered(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
