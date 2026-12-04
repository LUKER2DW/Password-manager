# `apps/cli` (vault-cli)

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


`vault` alone (or `vault ui`) is the full-screen interface; then `init | info | list | show |
read | clip | totp | add | edit | rm | generate | run | inject | git-credential | unlock | lock |
status | remember | forget | passwd | renew-key | recover | kit | part-picture | keyfile |
import | sync | completions` (docs/CLI.md has them all, the exit codes and the security notes).
**`apps/mcp`** is `vault-mcp`, a program of its own (the installer's add-on): the MCP server
AI agents use to have the open desktop app sign them in or change the passwords the person
picked (`src/server.rs`: JSON-RPC on standard input and output, one line of 64 KiB at most,
each tool's arguments checked against its list; the app's sealed protocol on its AI agents'
pipe, `vault_browser::agents`, talking only to the `vault-desktop.exe` of its own folder and
signed as it is; no tool answers a secret), and `skill/SKILL.md` the skill it prints
(`--skill`) or installs (`--install-skill`), compiled in. It depends on `vault-browser` and
`vault-platform` only: no vault code. Its tests: `cargo test -p vault-mcp`.
Windows and Linux (x64, arm64). `src/reader.rs` decides where reads come from: the open
desktop app (Windows, `src/through_app.rs`, each use approved there), the agent, else the vault
opened here once; `src/secrets.rs` is `read`, `clip`, `run` (references in the environment and
`.env` files, the program's output masked by `src/masking.rs`) and `inject`; `src/changes.rs`
what `add` and `edit` change (custom fields among it), applied here or by the agent;
`src/agent.rs` the agent of `vault unlock` (a detached process; on Unix a 0600 socket in
`$XDG_RUNTIME_DIR/vault`, same-uid peers only; on Windows a pipe of the user's alone that answers
the same `vault.exe` only, ended when Windows locks; the vault key sealed in its memory, idle
timeout, reads and `add`/`edit`/`rm` to the trash unless `--read-only`); `src/sealed_key.rs` the Secret Key sealed in a file for a server with no keyring
(`vault remember --sealed-file`); `src/session.rs` the unlock with every check, `src/prompt.rs`
the hidden prompts (and the answers the interface collected), `src/exit.rs` the exit codes.
The detached agent verifies the item proof for the requested operation and file revision,
and closes the guard before it accepts the next operation. The CLI and its agent verify a
staged vault save before replacing the file, then keep a rotating encrypted copy in the app
directory.
`src/tui/` is the interface (ratatui + crossterm): `state.rs` what it shows and what keys do,
`item_access.rs` the TUI item check and its per-vault time limit, `draw.rs` the drawing and field viewport, `mod.rs` the loop (alternate screen wiped on quit, lock and crash, idle
lock, clipboard cleared), `tests.rs` its logic and snapshots of its screens (`TestBackend`).
`sync --take-new-key` takes a vault key renewed on another device; `kit --pdf` saves the kit
protected by its PDF password, `kit --pdf-password` shows that password. Same vault and device
state as the desktop app. `tests/cli.rs` runs the binary (Windows and Linux), including sync
through a running server; `tests/scripting.rs` (Windows and Linux) references, `--json`, exit
codes, masking, custom fields, completions, the agent and, on Linux, a server with no keyring.
The tests keep the Secret Key in a folder of their own (`VAULT_TEST_CREDENTIALS`) and never ask
a running desktop app (`VAULT_TEST_NO_APP`), both read by debug builds only.
