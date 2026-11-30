# `apps/cli` (vault-cli)

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


`vault` alone (or `vault ui`) is the full-screen interface; then `init | info | list | show |
read | clip | totp | add | edit | rm | generate | run | inject | git-credential | unlock | lock |
status | remember | forget | passwd | renew-key | recover | kit | part-picture | keyfile |
import | sync | completions` (docs/CLI.md has them all, the exit codes and the security notes).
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
`src/tui/` is the interface (ratatui + crossterm): `state.rs` what it shows and what keys do,
`draw.rs` the drawing, `mod.rs` the loop (alternate screen wiped on quit, lock and crash, idle
lock, clipboard cleared), `tests.rs` its logic and snapshots of its screens (`TestBackend`).
`sync --take-new-key` takes a vault key renewed on another device; `kit --pdf` saves the kit
protected by its PDF password, `kit --pdf-password` shows that password. Same vault and device
state as the desktop app. `tests/cli.rs` runs the binary (Windows and Linux), including sync
through a running server; `tests/scripting.rs` (Windows and Linux) references, `--json`, exit
codes, masking, custom fields, completions, the agent and, on Linux, a server with no keyring.
The tests keep the Secret Key in a folder of their own (`VAULT_TEST_CREDENTIALS`) and never ask
a running desktop app (`VAULT_TEST_NO_APP`), both read by debug builds only.
