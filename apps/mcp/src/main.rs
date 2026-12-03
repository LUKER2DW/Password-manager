//! `vault-mcp`: the MCP server add-on (M11 U92). An AI agent (Claude Code, Codex) runs it as a
//! standard-input MCP server and, through it, asks the open desktop app to sign it in to sites
//! in the browser or to change the passwords the person picked for it. It never gets a secret.
//!
//! A program of its own, apart from the `vault` command, so that the process an agent starts
//! holds no vault code at all: it can't open a vault, read a Secret Key or reach the credential
//! store, and the person installs it only when they want it (the installer's add-ons; the
//! portable zip carries it). The app answers it only from its own folder (`vault-mcp.exe` next
//! to `vault-desktop.exe`, `controller/ai_agents.rs`), and only while Settings → Security →
//! AI agents is on.
//!
//! `vault-mcp` alone serves; `--skill` prints the skill that tells an agent how to use its
//! tools, `--install-skill FOLDER` writes it there.

use std::path::Path;

mod server;

/// Every block of Rust's heap is wiped before it is freed (`vault_platform::wiping_alloc`): the
/// connection key and the answers pass through here.
#[global_allocator]
static ALLOCATOR: vault_platform::wiping_alloc::WipingAllocator =
    vault_platform::wiping_alloc::WipingAllocator;

const HELP: &str = "\
vault-mcp: the Vault MCP server for AI agents (standard input and output)

Usage:
  vault-mcp                          serve (an agent starts it: claude mcp add vault -- vault-mcp)
  vault-mcp --skill                  print the skill that tells an agent how to use the tools
  vault-mcp --install-skill FOLDER   write that skill into FOLDER (SKILL.md)
  vault-mcp --version

Needs the Vault desktop app open, with Settings -> Security -> AI agents on.
";

fn main() {
    // Other programs of this user can't read this one's memory (release builds: a debugger
    // can't attach afterwards), with the mitigations the other programs apply.
    if !cfg!(debug_assertions) {
        vault_platform::process::protect_memory();
    }
    vault_platform::process::apply_mitigations();
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let flag = |i: usize| args.get(i).and_then(|arg| arg.to_str());
    let result = match (args.len(), flag(0)) {
        (0, _) => server::run(false, None),
        (1, Some("--skill")) => server::run(true, None),
        (2, Some("--install-skill")) => server::run(false, Some(Path::new(&args[1]))),
        (1, Some("--help" | "-h")) => {
            print!("{HELP}");
            Ok(())
        }
        (1, Some("--version" | "-V")) => {
            println!("vault-mcp {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            eprint!("{HELP}");
            std::process::exit(2);
        }
    };
    if let Err(error) = result {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}
