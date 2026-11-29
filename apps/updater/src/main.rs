//! `vault-updater`: the update service of an installed Vault (Windows), installed by
//! `Vault-Setup-<version>.exe` as the service `VaultUpdater`, running as LocalSystem
//! (docs/ARCHITECTURE.md, "Three ways to run it"; THREAT_MODEL.md §2.2).
//!
//! Every hour (unless the computer's choice says only when asked) it reads GitHub's newest
//! release of the project, takes it only with its manifest signed by one of
//! `releases::RELEASE_KEYS` and only when it is newer than itself, downloads that release's
//! installer into `%ProgramData%\Vault\updates` (SYSTEM and Administrators only) at the size
//! and SHA-256 the manifest lists, and runs it silently once no copy of Vault runs (by itself,
//! or after Install now). The app talks to it over `\\.\pipe\vault-updater` with a few fixed
//! words (`vault_platform::update_service`); it never takes a path, link or argument.
//!
//! `vault-updater service` is what the service control manager starts; nothing else is done
//! from the command line but `--version`.

#![cfg_attr(not(windows), allow(dead_code))]

mod engine;
#[cfg(windows)]
mod service;

/// Every block of Rust's heap is wiped before it is freed (`vault_platform::wiping_alloc`).
#[global_allocator]
static ALLOCATOR: vault_platform::wiping_alloc::WipingAllocator =
    vault_platform::wiping_alloc::WipingAllocator;

fn main() -> std::process::ExitCode {
    // Before anything loads a DLL by name: System32 only, never next to the program.
    vault_platform::process::restrict_dll_search();
    vault_platform::process::apply_mitigations();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--version"] => {
            println!("vault-updater {}", env!("CARGO_PKG_VERSION"));
            std::process::ExitCode::SUCCESS
        }
        #[cfg(windows)]
        ["service"] => service::run(),
        _ => {
            eprintln!(
                "vault-updater is Vault's update service: Windows starts it (`vault-updater \
                 service`). Nothing else is done from here."
            );
            std::process::ExitCode::from(2)
        }
    }
}
