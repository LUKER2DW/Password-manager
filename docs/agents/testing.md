# Tests that matter

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


- `crates/core/tests/format_v*.rs` — known-answer tests: each committed fixture in
  `crates/core/tests/fixtures/` must keep opening forever. Never regenerate an old fixture.
- Website icons: the v15 fixture checks the sealed table, `crates/core/tests/sync.rs` checks
  bounded convergence across three devices, and the desktop and phone flows display an
  icon brought by sync. `vault_platform::website_icons` tests cover the local fallback.
- `crates/core/tests/vault.rs`, `robustness.rs` — tampering, swapping, rollback, downgrade,
  malformed input. `sync.rs` covers the merge, including separate fields, conflicting values,
  and three devices with different merge orders and a reload between copies.
  `hostile_copies.rs` — copies a hostile sync place could hand over (every byte altered,
  every length cut, garbage, another vault's, rollbacks, forks, another device's name), each
  refused with the vault left exactly as it was; `recovery_parts.rs` — the kit's three parts;
  `renew.rs` — a renewed vault key, what older copies open afterwards and other devices
  taking the new key.
- `crates/platform/src/sync/hostile.rs`, `crates/platform/tests/hostile_sync.rs` — the HTTP
  targets against a hostile server written in the test (lies, redirects, answers that never
  end, WebDAV listings that disagree, writes that fail half-way) and rounds against lying
  places; `apps/cli/tests/cli.rs` — the whole round through `vault sync` against a hostile
  folder, a tampered `vault-server` store and a lying server, the vault file compared byte for
  byte (SYNC.md §9, THREAT_MODEL §2.1).
- `apps/desktop/src/tests.rs` — the whole app flow headless (onboarding, unlock, items, cards,
  folders, history, health, generator, import, export, kit, second vault). Slow work runs inline
  there (`Runner::Inline`); dialogs and network are skipped. The desktop and phone tests use
  a per-thread test clipboard so copying and clearing do not touch the session clipboard.
- `apps/desktop/tests/memory.rs` — a running copy of the app (a process of its own, protected
  as in a release build) opens a vault with a keyfile, shows and hides a guarded item's
  password and the kit, and locks; its whole memory is read from outside at each step. Keys
  are never found in the clear, what is on screen only while it is, and after the lock no
  piece of any secret (UTF-8, UTF-16, 16-byte pieces). Windows only; also a step of its own
  in CI.
- `apps/mobile/src/tests.rs` — the phone app headless, including sync against a running server.
- `apps/server/tests/sync.rs` — two devices through a real server; strangers, replays and
  altered requests refused.
- `fuzz/` — cargo-fuzz targets for what the apps read from someone else (a copy merged into an
  open vault, the vault header, the sync protocol both ways, the extension's messages and its
  release zip, imports, invite lines, `otpauth://` links, the part C picture), each run for
  five minutes every day by `.github/workflows/fuzz.yml`. A finding becomes a regression test
  in its crate ([fuzz/README.md](../../fuzz/README.md)).

## Scanner findings (gitleaks, CodeQL)

Findings of the scanners that are no problem are reviewed in the repository, never dismissed
by hand on GitHub, so the same text found again in a later change doesn't fail anew:

- **gitleaks**: something kept on purpose is allowed by its shape in `.gitleaks.toml` (a PEM
  header code only names, the demo Secret Key, counting-byte test keys, the test paths), not
  by a commit's fingerprint in `.gitleaksignore`, which stays empty.
- **CodeQL**: an alert on code that does what it should (the CLI printing the password the
  person asked for) gets a comment right above the line, or above the call it is an argument
  of, naming the rule and saying why: `// codeql[rust/cleartext-logging] The command's
  purpose: …`. `.github/codeql/suppress.py` leaves such alerts out before the results are
  uploaded (a comment without a reason leaves its alert in) and lists them in the job's
  summary. Test code is not analysed at all (`.github/codeql/codeql-config.yml`, cfg `test`
  off); a `#[cfg(test)]` module in a file the Linux runner doesn't compile (a Windows-only
  one, read without any cfg) is left out by `suppress.py` too.

## Running fuzzing, the APK and the browser build

Fuzzing needs a nightly toolchain and `cargo install cargo-fuzz` (on Windows, see
[fuzz/README.md](../../fuzz/README.md)): `cd fuzz`, then
`cargo +nightly fuzz run --debug-assertions <target> corpus/<target> seeds/<target>`.

The APK and the browser build have their own scripts, `apps/mobile-android/build.ps1` and
`apps/mobile-web/build.ps1` (what each needs is at its top; docs/MOBILE.md §7).

The extension's tests:

```bash
node --test apps/extension/test/fill.test.mjs apps/extension/test/fields.test.mjs apps/extension/test/background.test.mjs apps/extension/test/link.test.mjs apps/extension/test/generator.test.mjs apps/extension/test/passkeys.test.mjs apps/extension/test/popup.test.mjs apps/extension/test/update.test.mjs apps/extension/test/kit.test.mjs apps/extension/test/cards.test.mjs apps/extension/test/agent-jobs.test.mjs
```

## What `tools/ci-local.ps1` and CI check

All four must pass before a commit. Clippy runs with `-D warnings`. `tools/ci-local.ps1` runs
what CI runs that a push could break (format, clippy, the WebAssembly clippy, the fuzz targets
and their lockfile, the extension's tests, cargo-deny, the workflows' linters, the phone app's
resources and Java); `-Tests` adds the tests, `-Linux` the Linux jobs in Docker. A change to
`apps/mobile`, `apps/mobile-web` or a crate they use is also checked as the browser build CI
makes of it, where the phone's sync and system calls are left out (code only they use needs
`#[cfg(not(target_arch = "wasm32"))]`):

