# AGENTS.md — working on this repository

For people and AI coding agents alike: what the project is, the rules that keep it safe, and how
to build and test it. Each area's details (module maps, how-tos, pitfalls) are in
[docs/agents/](docs/agents/); read the guide of the area you change first (§2.1).

## 1. What this is

A local-first, zero-knowledge password manager written in Rust.

- **Security comes first.** The design assumes a realistic attacker: malware on the user's
  computer (infostealers), stolen vault files, tampered files, leaked website databases. See
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- **Local-first.** The vault is one encrypted file. Nothing leaves the device unless the user
  asks for it (website icons, leak check, sync). Sync is optional: a folder, WebDAV or the
  project's own small server that the person runs; never a hosted service.
- **Zero-knowledge.** The vault key depends on the master password *and* a 128-bit Secret Key
  that is never stored in the vault file. A stolen file alone is useless.
- **Platforms:** Windows desktop, the browser extension (Chrome, Edge, Firefox) and Android
  (alpha), Linux (later).
- **Status:** alpha: usable, not audited yet. Never test with real passwords; the CLI is
  unfinished and Linux unsupported ([docs/ROADMAP.md](docs/ROADMAP.md)).
- **Licences:** GPL-3.0-or-later for the apps and libraries ([LICENSE](LICENSE));
  AGPL-3.0-or-later for the sync server ([apps/server/LICENSE](apps/server/LICENSE)).

## 2. Repository layout

`apps/` holds what people run, `crates/` the libraries the apps share, `tools/` what the
maintainer and the release workflow run. An app may depend on crates and, for tests, on another
app (the server); a crate never depends on an app.

```
apps/
  cli/             vault-cli: the `vault` command-line client
  mcp/             vault-mcp: the MCP server add-on AI agents use (no vault code, own program)
  desktop/         vault-desktop: the Slint desktop app (ui/ is vault-desktop-ui)
  mobile/          vault-mobile: the phone app's screens and controller (Android first)
  mobile-android/  vault-mobile-android: the phone app as an APK (cargo + Gradle, Java activity)
  mobile-web/      vault-mobile-web: the phone app in a browser page (WebAssembly), demo vault
  server/          vault-server: the self-hosted sync server (AGPL-3.0), Docker files
  updater/         vault-updater: an installed copy's update service (Windows, LocalSystem)
  extension/       the browser extension (Manifest V3, plain JavaScript; Chrome, Edge, Firefox)
  windows-version-info.rs  the version information every Windows program carries
crates/
  core/            vault-core: cryptography, file format, item model (no UI, no network)
  platform/        vault-platform: OS integration (Windows first, Android)
  import/          vault-import: import from / export to other managers and browsers
  browser/         vault-browser: what the extension may ask and get, and its native host
  sync-wire/       vault-sync-wire: device/server protocol (signed requests), signed releases
tools/
  release/         vault-release: the release manifest (write, sign, check), make-manifest-keys.ps1
  site-lists/      update.ps1: refreshes the bundled lists of sites with codes and passkeys
  test-site/       a website with every kind of form, for trying the apps and the extension by
                   hand (Python standard library, HTTP + self-signed HTTPS, in a container)
  ci-local.ps1     what CI checks, run before a push (-Tests, -Linux for more)
docs/
  agents/          the area guides (§2.1)
  spec/            CRYPTO.md, VAULT_FORMAT.md, SYNC.md (normative); SHARING.md (design, not built)
  THREAT_MODEL.md  ARCHITECTURE.md  DESIGN.md  ROADMAP.md  IMPLEMENTATION_PLAN.md (keep current)
  MOBILE.md  SERVER.md  CODE_SIGNING.md  PRIVACY.md (what each app sends)  CLI.md
fuzz/              cargo-fuzz targets (outside the workspace, nightly) and their seeds
research/          local notes, git-ignored, never committed
vendor/            third-party crates built from here with one change each (README.md):
                   Slint's Android backend, whose fields ask the keyboard not to learn
.github/           CI, security and fuzzing workflows, Dependabot, secret scanning paths
deny.toml          cargo-deny: every advisory fails the check unless listed with its reason
.gitleaks.toml     gitleaks: the test keys and test values the repository keeps on purpose
```

### 2.1 Area guides (read before changing an area)

Claude Code loads an area's guide by itself when it reads a file there (a one-line `CLAUDE.md`
imports it; none in `apps/extension`, whose files all ship); other agents open it from here.

| You change or look for… | Read |
|---|---|
| `crates/core`: keys, bytes on disk, items, vault, merge, TOTP, passkeys (with `docs/spec/`) | [core.md](docs/agents/core.md) |
| `crates/platform`: OS integration, credential store, TPM, sync targets, updates; per-device settings (`device.rs`) | [platform.md](docs/agents/platform.md) |
| `crates/import`: importers and exports, a new source or format | [import.md](docs/agents/import.md) |
| `apps/cli`: the `vault` command, its agent, the TUI; `apps/mcp`: the MCP server add-on | [cli.md](docs/agents/cli.md) |
| `crates/browser`, `apps/extension` (and the extension's own rules) | [browser-extension.md](docs/agents/browser-extension.md) |
| `apps/desktop`: a screen (`ui/*.slint`, then its handler in `controller.rs` / `controller/features.rs`), a message (`ui/model.slint`, `Messages`), a new item field, page or icon | [desktop.md](docs/agents/desktop.md) |
| `apps/mobile`, `apps/mobile-android`, `apps/mobile-web` | [mobile.md](docs/agents/mobile.md) |
| `apps/updater` | [updater.md](docs/agents/updater.md) |
| `crates/sync-wire`, `apps/server` | [sync-server.md](docs/agents/sync-server.md) |
| Any `.slint` file (desktop or phone) | [slint.md](docs/agents/slint.md) |
| Which tests guard what, fuzzing, the extension's tests, scanner findings | [testing.md](docs/agents/testing.md) |
| Anything that uses the network | [network.md](docs/agents/network.md) |
| A release, a release or APK key, a Dependabot update | [releasing.md](docs/agents/releasing.md) |

A setting stored in the vault is `VaultSettings` in `core/src/item.rs`; one stored per device is
`Settings` in `platform/src/device.rs`.

## 3. Build, run, test

The toolchain comes from `rust-toolchain.toml`. On Windows, if `cargo` is not on `PATH`, prefix
the shell with `$env:Path = "$HOME\.cargo\bin;$env:Path"` (PowerShell). Windows builds get
Control Flow Guard from `.cargo/config.toml`; a `RUSTFLAGS` variable replaces those flags, so
don't set one for a Windows build (the release refuses an exe without it,
`apps/desktop/check-exe.ps1`). Each checkout, git worktrees included, builds in its own build
folder: never point `CARGO_TARGET_DIR` or `--target-dir` at another checkout's `target/` (Cargo
names a workspace's crates by their path, so two checkouts sharing a folder overwrite each
other's builds).

```bash
cargo build --workspace
cargo test --workspace
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
# a change to apps/mobile, apps/mobile-web or a crate they use: also the browser build
# (code only the phone's sync and system calls use needs #[cfg(not(target_arch = "wasm32"))])
cargo clippy -p vault-mobile-web --target wasm32-unknown-unknown --locked -- -D warnings
```

All four must pass before a commit; clippy runs with `-D warnings`. `cargo deny check
advisories licenses` must pass too: a dependency with a known vulnerability is updated (or
replaced), not ignored, and one under a licence `deny.toml` doesn't allow is not taken. `tools/ci-local.ps1` runs what CI (`ci.yml`, `security.yml`) runs that a push could
break; `-Tests` adds the tests, `-Linux` the Linux jobs in Docker. A key or password a test
needs is made for it and kept in a test path that `.gitleaks.toml` and
`.github/secret_scanning.yml` allow (`tests/`, `tests.rs`, `crates/core/testdata/`). Scanner
findings that are no problem are reviewed in the repository (a gitleaks rule by shape, a
`// codeql[rule] reason` comment), never dismissed by hand on GitHub
([testing.md](docs/agents/testing.md)).

Run the desktop app against a **test** vault (a missing file opens the "new vault" screen);
`VAULT_HOME` moves the whole app directory (device state, caches, word lists), and the tests
set it to a temporary folder:

```powershell
$env:VAULT_FILE = "$HOME\Documents\vault-test.vault"; cargo run --release -p vault-desktop
```

Review UI through these PNGs, never by driving the real desktop; a change to a shared widget
must look right in both apps:

```bash
cargo run -p vault-desktop --example screenshots -- target/screenshots   # + index.html, demo kit PDF; SHOT_ICONS=1 fetches real icons
cargo run -p vault-mobile --example phone_screens -- target/phone-screens
cargo run -p vault-mobile        # the phone app in a phone-sized window
cargo run -p vault-cli -- --help # the `vault` command
cargo run -p vault-server -- serve   # a sync server (docs/SERVER.md)
```

The extension's tests, fuzzing, and the APK and browser builds: [testing.md](docs/agents/testing.md).

## 4. Rules

### 4.1 Security rules (non-negotiable)

1. **No home-made cryptography.** Only the primitives in [docs/spec/CRYPTO.md](docs/spec/CRYPTO.md),
   from audited crates. Any change to bytes on disk follows §5.1.
2. **Secrets are wiped.** Keys and decrypted data live in `Zeroizing` / `ZeroizeOnDrop` types.
   Serialization buffers are sized exactly (no reallocation copies). `Debug` of secret types is
   redacted. Never log, print, or put a secret in an error message. Every program installs
   `vault_platform::wiping_alloc::WipingAllocator` as its global allocator, and the desktop app
   and the CLI the key shield (`vault_platform::secure_memory::install_key_shield`) first thing
   in `main`.
3. **Typed secrets never enter Slint strings.** Password fields are `SecretField`, whose
   keystrokes go straight to Rust (`Secrets` global → `SecretBuffer`); the UI only knows the
   length. A secret is shown as text only while the user asked to see it, and cleared after.
   The Android system's autofill save dialog is an explicit exception to clearing on hide.
   It starts masked and can retain a single hidden cleartext copy of the submitted password
   until the dialog closes. The copy is created by Android and does not enter Slint.
4. **No `unsafe`** except in `platform`, `desktop` and `mobile-android` (lint level `deny`),
   each block with `#[allow(unsafe_code)]` and a `// SAFETY:` comment. Every other crate
   forbids it.
5. **No network in `core`.** Elsewhere network use is opt-in and per action, and only the uses
   listed in [network.md](docs/agents/network.md); read it before adding or changing one. Never
   a third-party service for icons; links handed to the OS are `http(s)` only
   (`vault_platform::browsers::web_link`); every updater fails closed (a release counts only
   with its manifest signed by one of `RELEASE_KEYS`, `vault_sync_wire::releases`); the browser
   extension's link is local only (a named pipe), off by default.
6. **Browser stores are read only on an explicit click**, in memory, for the signed-in user.
   Plain-text exports the app reads are offered for secure wiping afterwards.
7. **Never overwrite a vault changed by someone else.** Saves compare the file's hash with the
   one last read or written (`changed_outside`) and refuse otherwise.
8. **A locked item's secrets are reached only through `selected_item()`**, which returns
   nothing while the item waits for its check. New code that shows or copies a secret, or
   changes the item, must go through it; `selected_item_raw` is only for what a locked item
   still shows (title, username, website, plain fields). With a PIN or password guard the
   core enforces it too: `Vault::get_item` returns a locked item without its secrets
   (`ItemData::is_locked`) until `Vault::unlock_secrets`.
9. **Fail closed.** Unknown format versions, KDF parameters outside the floor/ceiling, duplicate
   ids, and any AEAD failure are errors, never fallbacks.
10. **The browser extension** holds no secrets and keeps its own rules (UI in pages only as its
    own frame, nothing in pages while an agent drives the browser, an agent's sign-ins only as
    the person approved them in the app and never a secret back to the agent, no new
    permission without a threat-model note, passwords made and decided on by the app):
    [browser-extension.md](docs/agents/browser-extension.md).

### 4.2 Project rules

- **English only** in code, comments, commit messages and docs.
- **Every user-facing string goes through `@tr(...)`** in `.slint` files. Rust sends codes, not
  text: errors are `error::*` constants and notices `notice::*` constants in `controller.rs`,
  rendered by `Messages.error` / `Messages.notice` in `ui/model.slint`. Plurals use
  `@tr("{n} item" | "{n} items" % n)`.
- **No personal data in the repository.** No real names, emails, paths with user names,
  vaults, keys, exports or screenshots of real data. Test fixtures use obvious test values and
  say so (`*.credentials.txt`). `research/` is git-ignored and stays out of commits.
- **Product names stay out of code identifiers and file names.** Importers are named by format
  (`json`, `csv`, `kdbx`). Product names appear only where the user picks a source.
- Keep [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) current, the specs exact, and
  a module's line in its area guide (docs/agents/) right when it is added, moved or changed.

### 4.3 Commits

- Small, focused, **one commit per area**: `Core: …`, `Platform: …`, `Import: …`, `CLI: …`,
  `Browser: …`, `Extension: …`, `Desktop: …`, `Mobile: …`, `Server: …`, `Docs: …`, `Build: …`.
  A short subject in the imperative-free style used in the log ("Core: format v3 (folder icon
  and colour, item icon website)"), then a body that says what changed and why.
- Run fmt, clippy and the tests first. Never commit a failing build.
- Never commit generated output (`target/`), vault files, exports or kits (see `.gitignore`).
- Commits carry the author's GitHub no-reply address, never a personal email, and no
  attribution lines.
- Dependabot's pull requests are never merged as they are: the update is redone in a `Build:`
  commit of the maintainer's and the pull request closed.
- Releases (version bump in every app, both apps' notes with their pt_BR translation,
  `CHANGELOG.md`, the signing approval) and changes of the manifest or APK key (the 7-day rule,
  `RELEASE_KEYS` pinned by id, test keys only in tests): follow
  [releasing.md](docs/agents/releasing.md) step by step.

## 5. How to do common things

### 5.1 Change the vault file format

Anything that changes the serialized bytes of the header, body, folders or items is a new
format version.

1. In `format.rs`, bump `FORMAT_VERSION` and document the new version in its comment.
2. Keep the previous layouts as `…Vn` structs (`VaultBodyV1`, `ItemDataV2`, `FolderV1`…) with an
   `upgrade()` into the current type, and extend the `match parsed.version` in
   `Vault::from_parsed` and `Vault::upgrade_items`.
3. Add `crates/core/tests/format_vN.rs` (copy the previous one), write its fixture once with
   `cargo test -p vault-core --test format_vN -- --ignored`, and commit the `.bin` and
   `.credentials.txt`. Add an "upgraded on save" test to the previous version's test file.
   **Never regenerate an older fixture.**
4. Update the version checks in the other format tests and the "from the future" test in
   `tests/vault.rs`.
5. Update [docs/spec/VAULT_FORMAT.md](docs/spec/VAULT_FORMAT.md).

The other how-tos keep their numbers (code comments cite them) and live in the area guides:
**5.2** add a field to items, **5.3** add a screen or a page, **5.5** icons →
[desktop.md](docs/agents/desktop.md); **5.4** add an import source or format →
[import.md](docs/agents/import.md); **5.6** Slint pitfalls → [slint.md](docs/agents/slint.md).

## 6. Design

Follow [docs/DESIGN.md](docs/DESIGN.md): dark theme by default, one yellow thing at a time,
hand-drawn touches only for small details, words that say what happens, a `(?)` hint only where
a field is genuinely unclear (and it says what to type), no decorative badges or filler.
