//! The `vault-server` command: serve, make an invite, list or remove devices, publish an
//! update of the phone app or fetch it from the project's releases.

use std::{net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use vault_server::{Store, Tls};

#[derive(Debug, Parser)]
#[command(version, about = "Self-hosted sync server for the password manager")]
struct Cli {
    /// Where the copies, device keys and invites are kept.
    #[arg(long, env = "VAULT_SERVER_DATA", default_value = "data", global = true)]
    data: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the API. Put HTTPS in front (tailscale serve, Caddy) or use `--tls`. Best kept off
    /// the open internet; to open it anyway, `--funnel` and docs/SERVER.md ("Running it
    /// publicly").
    Serve {
        #[arg(long, env = "VAULT_SERVER_LISTEN", default_value = "127.0.0.1:8750")]
        listen: SocketAddr,
        /// HTTPS of the server's own, with a certificate the devices pin (for a home network
        /// with no domain name). It prints the addresses to give the app.
        #[arg(long, env = "VAULT_SERVER_TLS")]
        tls: bool,
        /// More names or addresses for the certificate (this computer's addresses are always
        /// in it).
        #[arg(long = "tls-name", value_name = "NAME")]
        tls_names: Vec<String>,
        /// Follow this GitHub repository's releases (owner/name, e.g. LUKER2DW/Password-manager):
        /// every 6 hours, a newer phone app there is downloaded, checked against the SHA-256
        /// GitHub lists and offered to the phones, and the log says when a newer server is out.
        /// Off when not given.
        #[arg(long, env = "VAULT_SERVER_APP_UPDATES", value_name = "OWNER/NAME")]
        app_updates: Option<String>,
        /// Put Tailscale's HTTPS in front of this server for your tailnet only (runs
        /// `tailscale serve --bg --https=443` on this machine, where Tailscale is installed
        /// and signed in), and print the `https://<machine>.<tailnet>.ts.net` address the
        /// devices use; `invite` then uses it without `--address`. Needs `--listen` on
        /// 127.0.0.1 (the default).
        #[arg(long, env = "VAULT_SERVER_TAILSCALE")]
        tailscale: bool,
        /// Like --tailscale, but open to the whole internet (`tailscale funnel --bg
        /// --https=443`): for devices that can't run Tailscale. Everyone can then reach the
        /// health check and the enrollment (an invite is still needed); see docs/SERVER.md,
        /// "Running it publicly". Turns --proxied on.
        #[arg(long, env = "VAULT_SERVER_FUNNEL")]
        funnel: bool,
        /// Only a proxy reaches this port (tailscale serve or funnel, Caddy, Docker's published
        /// port): count each client by the address the proxy puts last in X-Forwarded-For, not
        /// by the proxy's own, so one client's failures or slow requests don't hold up the
        /// others. Set it ONLY when nothing but that proxy can reach the port: a client that
        /// reaches it directly could name any address and get past the limits per address.
        /// On by itself with --tailscale and --funnel.
        #[arg(long, env = "VAULT_SERVER_PROXIED")]
        proxied: bool,
        /// Update this server by itself: every 6 hours a newer release's server program for
        /// this platform is downloaded, checked against the release's signed manifest and put
        /// in place of this one; then the server stops with exit code 75 so its service
        /// manager starts the new one (systemd: Restart=always). The releases of
        /// --app-updates' repository, else the project's. In a container it only says to
        /// pull the newer image.
        #[arg(long, env = "VAULT_SERVER_SELF_UPDATE")]
        self_update: bool,
    },
    /// Update this server's program now from the newest release (checked against its signed
    /// manifest), when it is newer; the server running from it takes it at its next start.
    Update {
        /// The repository (owner/name).
        #[arg(long, default_value = vault_sync_wire::releases::REPOSITORY)]
        from: String,
    },
    /// What this server holds and how it is set up: its version, the data folder, the vaults
    /// and devices, the phone app it hands on and its own HTTPS certificate's pin.
    Status,
    /// Make a one-time invite for a device to join a vault. Without `--vault` it starts a new
    /// vault only (the first device of a vault); a device of a vault already here joins with
    /// `--vault <id>`, or better with an invite from a device already in (Add a device).
    /// With `--address` it also prints the whole link (the address, the certificate's pin and
    /// the invite in one line) and its QR code, to paste or scan in the app.
    Invite {
        /// How long it stays good.
        #[arg(long, default_value_t = 24)]
        hours: i64,
        /// Where the devices reach this server, as the app would be given it.
        #[arg(long, env = "VAULT_SERVER_URL")]
        address: Option<String>,
        /// For this vault (its id, from `vault-server list`), which may have devices already:
        /// the link then also sets up a phone that has no vault yet.
        #[arg(long)]
        vault: Option<String>,
        /// Leave the certificate's pin out of the link (the server is reached through
        /// Tailscale or a proxy with a certificate of its own).
        #[arg(long)]
        no_pin: bool,
    },
    /// List the vaults and their devices.
    List,
    /// Take a device out of a vault: its key and its copy.
    Remove { vault: String, device: String },
    /// Put an update of the phone app here: the APK of a release, with that release's
    /// manifest.json and manifest.json.minisig. Phones that sync through this server offer it
    /// in Settings, Updates, once they have checked the manifest's signature themselves.
    /// Without the manifest, only phones from before signed releases take it.
    PublishApp {
        /// The APK.
        package: PathBuf,
        /// Its version, as in the app (`0.2.0`).
        #[arg(long)]
        version: String,
        /// The release's manifest.json (its signature is looked for beside it, as
        /// manifest.json.minisig).
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// Fetch the phone app from the newest release on GitHub now and publish it here, when it
    /// is newer than the one here (what `serve --app-updates` does every 6 hours).
    FetchApp {
        /// The repository (owner/name).
        #[arg(long, default_value = vault_sync_wire::releases::REPOSITORY)]
        from: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            listen,
            tls,
            tls_names,
            app_updates,
            self_update,
            tailscale,
            funnel,
            proxied,
        } => {
            let tailscale = tailscale || funnel;
            let proxied = proxied || tailscale;
            if proxied && tls {
                anyhow::bail!(
                    "--proxied (on with --tailscale and --funnel) is for a server behind a proxy \
                     that does HTTPS itself: leave out --tls"
                );
            }
            if tailscale {
                if !listen.ip().is_loopback() {
                    anyhow::bail!(
                        "--tailscale and --funnel put Tailscale's HTTPS in front: listen on \
                         127.0.0.1 (the default)"
                    );
                }
                let command = vault_server::tailscale::command().context(
                    "the tailscale command wasn't found: install Tailscale on this machine and \
                     sign it in (or use compose.tailscale.yaml with Docker)",
                )?;
                let address = vault_server::tailscale::serve(&command, listen.port(), funnel)?;
                vault_server::tailscale::remember(&cli.data, &address)?;
                if funnel {
                    eprintln!(
                        "vault-server: PUBLIC: Tailscale Funnel puts this server on the open \
                         internet. Anyone can reach its health check and try to enroll (an \
                         invite is still needed, and the sealed copies open only with the \
                         master password and the Secret Key). Stop it with: tailscale funnel \
                         reset. The devices reach this server at:"
                    );
                } else {
                    eprintln!(
                        "vault-server: Tailscale's HTTPS is in front, for your tailnet only. The \
                         devices reach this server at:"
                    );
                }
                println!("  {address}");
                eprintln!("vault-server: vault-server invite prints a link and a QR code with it.");
            }
            if proxied && !tailscale {
                eprintln!(
                    "vault-server: --proxied: clients are counted by the X-Forwarded-For their \
                     proxy sets. Only that proxy may reach {listen}."
                );
            }
            if !listen.ip().is_loopback() && !tls && !proxied {
                eprintln!(
                    "vault-server: listening on {listen}. Keep this port off the open internet \
                     (a Tailscale or WireGuard network, HTTPS in front)."
                );
            }
            let listener = tokio::net::TcpListener::bind(listen)
                .await
                .with_context(|| format!("listening on {listen}"))?;
            eprintln!("vault-server: serving {} on {listen}", cli.data.display());
            let apps = match app_updates.as_deref().map(str::trim) {
                None | Some("" | "off") => None,
                Some(repository) => {
                    if !vault_sync_wire::releases::is_repository(repository) {
                        anyhow::bail!(
                            "--app-updates (VAULT_SERVER_APP_UPDATES) is a GitHub repository, \
                             owner/name"
                        );
                    }
                    eprintln!(
                        "vault-server: following the releases of {repository} for the phone \
                         app's updates"
                    );
                    Some(repository.to_owned())
                }
            };
            // Told when a newer program is in place: the server stops, then exits for its
            // service manager to start the new one.
            let restart = std::sync::Arc::new(tokio::sync::Notify::new());
            let update_self = if self_update {
                let exe = std::env::current_exe().context("finding this program")?;
                eprintln!(
                    "vault-server: updating itself from the releases, checked against their \
                     signed manifest"
                );
                Some((exe, restart.clone()))
            } else {
                None
            };
            if apps.is_some() || update_self.is_some() {
                let repository = apps
                    .clone()
                    .unwrap_or_else(|| vault_sync_wire::releases::REPOSITORY.to_owned());
                tokio::spawn(vault_server::updates::follow(
                    cli.data.clone(),
                    repository,
                    apps.is_some(),
                    update_self,
                ));
            }
            let stop = async move {
                tokio::select! {
                    () = stopped() => {}
                    () = restart.notified() => {}
                }
            };
            if !tls {
                vault_server::serve_with(&cli.data, listener, proxied, stop).await?;
                return restart_if_updated();
            }
            let tls = Tls::load_or_make(&cli.data, &tls_names)?;
            eprintln!(
                "vault-server: HTTPS on. The address for the app (Settings, Sync, Use a server):"
            );
            for address in app_addresses(listen, &tls.pin) {
                println!("  {address}");
            }
            eprintln!(
                "vault-server: or, typed apart, the address before # and this pin (the app's \
                 Certificate pin field): {}",
                tls.pin
            );
            eprintln!(
                "vault-server: vault-server invite --address <one of the addresses> prints one \
                 link (address, pin and invite) and its QR code."
            );
            vault_server::serve_tls(&cli.data, listener, std::sync::Arc::new(tls), stop).await?;
            restart_if_updated()
        }
        Command::Update { from } => {
            let exe = std::env::current_exe().context("finding this program")?;
            let result = tokio::task::spawn_blocking(move || {
                let release = vault_server::updates::latest(&from)?;
                vault_server::updates::install_newer(&release, &exe)
            })
            .await?;
            if let Ok(vault_server::updates::SelfUpdate::NotNewer) = &result {
                println!(
                    "Up to date: this server is {}, the newest release.",
                    env!("CARGO_PKG_VERSION")
                );
            }
            vault_server::updates::report_self(&result);
            if let Ok(vault_server::updates::SelfUpdate::Installed(_)) = &result {
                println!(
                    "Restart the server to run it (systemctl restart vault-server, or the \
                     service's restart)."
                );
            }
            result.map(|_| ())
        }
        Command::Status => {
            let store = Store::open(&cli.data)?;
            println!("vault-server {}", env!("CARGO_PKG_VERSION"));
            println!("data folder: {}", cli.data.display());
            let vaults = store.vaults()?;
            let mut devices = 0;
            for vault in &vaults {
                devices += store.devices(vault)?.len();
            }
            println!("vaults: {}, devices: {devices}", vaults.len());
            match store.app_release()? {
                Some(app) => println!("phone app handed on: {} ({} bytes)", app.version, app.size),
                None => println!("phone app handed on: none"),
            }
            match vault_server::link_address(&cli.data, "https://x", true) {
                Ok(link) if link.contains("#pin=") => println!(
                    "own HTTPS certificate, pin: {}",
                    link.split("#pin=").nth(1).unwrap_or_default()
                ),
                _ => println!("own HTTPS certificate: none (serve --tls makes one)"),
            }
            if vault_server::updates::in_container() {
                println!("running in a container: updates come with its image");
            }
            Ok(())
        }
        Command::Invite {
            hours,
            address,
            vault,
            no_pin,
        } => {
            let (invite, expires_at) =
                vault_server::admin_invite(&cli.data, hours, vault.as_deref())?;
            println!("{invite}");
            if vault.is_none() {
                let store = Store::open(&cli.data)?;
                let here = store.vaults()?;
                if !here.is_empty() {
                    eprintln!(
                        "This invite starts a new vault. For a device of a vault already here, \
                         use Add a device on a device that syncs it, or make the invite with \
                         --vault and one of these:"
                    );
                    for id in here {
                        let names: Vec<String> =
                            store.devices(&id)?.into_iter().map(|d| d.name).collect();
                        eprintln!("  {id}  ({})", names.join(", "));
                    }
                }
            }
            // The address `serve --tailscale` found, when none is given (no pin: Tailscale's
            // certificate is a public one).
            let from_tailscale = address.is_none();
            let address = address.or_else(|| vault_server::tailscale::remembered(&cli.data));
            match address {
                Some(address) => {
                    let pin = !no_pin && !(from_tailscale && address.ends_with(".ts.net"));
                    let server = vault_server::link_address(&cli.data, &address, pin)?;
                    let link = vault_sync_wire::InviteLink {
                        server,
                        vault: vault.unwrap_or_default(),
                        invite: invite.clone(),
                        backup: None,
                    };
                    let text = link.to_text();
                    eprintln!(
                        "\nThe link: it holds the address, the certificate's pin and the invite. \
                         Paste it in the app (Settings, Sync, Use a server), or scan the code \
                         with the phone."
                    );
                    println!("{}", *text);
                    eprintln!("{}", vault_server::terminal_qr(&text));
                }
                None => eprintln!(
                    "Add --address <where the devices reach this server> for a link and a QR code \
                     that hold the address, the pin and the invite."
                ),
            }
            eprintln!(
                "Good once, until Unix time {expires_at}. Type it in the app with this \
                 server's address: Settings, Sync, Use a server."
            );
            Ok(())
        }
        Command::List => {
            let store = Store::open(&cli.data)?;
            for vault in store.vaults()? {
                println!("vault {vault}");
                for device in store.devices(&vault)? {
                    println!(
                        "  {}  {}  added {}  last seen {}",
                        device.device, device.name, device.added_at, device.seen_at
                    );
                }
            }
            Ok(())
        }
        Command::PublishApp {
            package,
            version,
            manifest,
        } => {
            let store = Store::open(&cli.data)?;
            let bytes = std::fs::read(&package)
                .with_context(|| format!("reading {}", package.display()))?;
            let signed = match &manifest {
                Some(path) => Some(vault_server::updates::signed_manifest_for(
                    path, &bytes, &version,
                )?),
                None => {
                    eprintln!(
                        "No --manifest: phones that check signed releases won't take this \
                         update. Give the release's manifest.json (with manifest.json.minisig \
                         beside it)."
                    );
                    None
                }
            };
            let release = store.publish_app(&bytes, &version, signed.as_ref())?;
            println!(
                "Published version {} ({} bytes, SHA-256 {}) in {}. A server started with this \
                 data folder offers it to the phones.",
                release.version,
                release.size,
                release.sha256,
                cli.data.display()
            );
            Ok(())
        }
        Command::FetchApp { from } => {
            let data = cli.data.clone();
            let found =
                tokio::task::spawn_blocking(move || vault_server::updates::look_once(&data, &from))
                    .await?;
            if let Ok((_, vault_server::updates::Looked::UpToDate(here))) = &found {
                println!(
                    "Up to date: the phone app here is {}.",
                    here.as_deref().unwrap_or("none")
                );
            }
            vault_server::updates::report(&found, false);
            found.map(|_| ())
        }
        Command::Remove { vault, device } => {
            let store = Store::open(&cli.data)?;
            if store.remove(&vault, &device)? {
                println!("Removed.");
            } else {
                println!("No such device in that vault.");
            }
            Ok(())
        }
    }
}

/// After serving: when a newer program was put in place, exits with the code that asks the
/// service manager to start it.
fn restart_if_updated() -> Result<()> {
    if vault_server::updates::RESTART.load(std::sync::atomic::Ordering::SeqCst) {
        eprintln!("vault-server: stopping so that the new version starts");
        std::process::exit(vault_server::updates::RESTART_CODE);
    }
    Ok(())
}

/// Ctrl+C, or (on Unix) the SIGTERM a container or service manager sends: requests under way
/// finish first, nothing new is taken.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The addresses another device reaches this server at, each with the certificate's pin:
/// every non-loopback address when listening on all of them, else the one listened on.
fn app_addresses(listen: SocketAddr, pin: &str) -> Vec<String> {
    let ips = if listen.ip().is_unspecified() {
        let mut ips: Vec<_> = vault_server::tls::local_addresses()
            .into_iter()
            .filter(|ip| !ip.is_loopback() && ip.is_ipv4() == listen.is_ipv4())
            .collect();
        ips.sort();
        ips
    } else {
        vec![listen.ip()]
    };
    ips.into_iter()
        .map(|ip| format!("https://{}#pin={pin}", SocketAddr::new(ip, listen.port())))
        .collect()
}
