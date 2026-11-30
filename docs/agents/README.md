# Repository map (every top-level file and folder)

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->

AGENTS.md §2 keeps a shorter tree; this one says what each document holds.

```
Cargo.toml              workspace (edition 2024, shared lints, release profile)
rust-toolchain.toml     stable toolchain + clippy + rustfmt
apps/
  cli/                  vault-cli: the `vault` command-line client
  desktop/              vault-desktop: the Slint desktop app (ui/ is vault-desktop-ui)
  mobile/               vault-mobile: the phone app's screens and controller (Android first)
  mobile-android/       vault-mobile-android: the phone app as an APK (cargo + Gradle, Java activity)
  mobile-web/           vault-mobile-web: the phone app in a browser page (WebAssembly), demo vault
  server/               vault-server: the self-hosted sync server (AGPL-3.0), Docker files
  updater/              vault-updater: an installed copy's update service (Windows, LocalSystem)
  extension/            the browser extension (Manifest V3, plain JavaScript; Chrome, Edge, Firefox)
  windows-version-info.rs  the version information every Windows program carries (build scripts)
crates/
  core/                 vault-core: cryptography, file format, item model (no UI, no network)
  platform/             vault-platform: OS integration (Windows first, Android)
  import/               vault-import: import from / export to other managers and browsers
  browser/              vault-browser: what the extension may ask and get, and its native host
  sync-wire/            vault-sync-wire: what devices and the sync server say (signed requests),
                        and the project's releases with their signed manifest
tools/
  release/              vault-release: the release manifest (write, sign, check) and
                        make-manifest-keys.ps1, which makes its keys
  site-lists/           update.ps1: refreshes the bundled lists of sites with codes and passkeys
                        (and brand-marks.ps1, the website icons' fallback marks)
  test-site/            a website with every kind of form (sign-in, codes, passkeys, identity,
                        cards, tricky pages), for trying the apps and the extension by hand;
                        Python's standard library, HTTP and self-signed HTTPS on one port,
                        run in a container (Dockerfile)
docs/
  THREAT_MODEL.md       who we defend against and the principles that follow
  ARCHITECTURE.md       overall design and decisions
  DESIGN.md             visual system and UI rules
  ROADMAP.md            phases and where each one stands
  IMPLEMENTATION_PLAN.md  milestones and what is done (keep it current)
  MOBILE.md             the phone app: plan, screens, security on a phone, milestones
  SERVER.md             running your own sync server (Docker, Tailscale), what it can see
  CODE_SIGNING.md       code signing policy: the manifest key, the APK's key, SignPath (pending)
  PRIVACY.md            privacy policy: what each app sends, where and when
  spec/CRYPTO.md        exact cryptography (normative)
  spec/VAULT_FORMAT.md  exact file format (normative)
  spec/SYNC.md          sync: the merge, the targets, the server protocol
  spec/SHARING.md       sharing and emergency access: the design (not built yet)
fuzz/                   cargo-fuzz targets (outside the workspace, nightly) and their seeds
research/               local notes, git-ignored, never committed
vendor/                 third-party crates built from here with one change each (README.md):
                        Slint's Android backend, whose fields ask the keyboard not to learn
.github/                CI, security and fuzzing workflows, Dependabot, secret scanning paths
deny.toml               cargo-deny: every advisory fails the check unless listed with its reason
.gitleaks.toml          gitleaks: the test keys and test values the repository keeps on purpose
```

The area guides in this folder are listed in AGENTS.md §2.1.
