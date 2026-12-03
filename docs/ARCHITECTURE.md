# Architecture

> How the pieces fit and why they were chosen. The exact bytes are in
> [spec/CRYPTO.md](spec/CRYPTO.md), [spec/VAULT_FORMAT.md](spec/VAULT_FORMAT.md) and
> [spec/SYNC.md](spec/SYNC.md); who we defend against is in [THREAT_MODEL.md](THREAT_MODEL.md).

## 1. Overview

```
 apps/desktop          apps/mobile              apps/cli
 Slint, Windows        Slint, Android           the `vault`
 (tray, Hello)         (apps/mobile-android,    command
                        apps/mobile-web)
       │                     │                     │
       └──────────┬──────────┴──────────┬──────────┘
                  ▼                     ▼
        crates/platform          crates/import
        credential store,        other managers' files,
        clipboard, Hello,        browsers' own stores
        kit PDF, sync targets    (on request)
                  │                     │
                  └──────────┬──────────┘
                             ▼
                       crates/core
          crypto · vault format · items · merge
          generator · TOTP · health · SSH keys

 apps/extension ── Native Messaging ── vault-desktop.exe ── named pipe ── desktop app
 (no secrets)                          (started as the host: crates/browser's relay)

 platform's sync targets ── signed requests (crates/sync-wire) ──► apps/server
                                                                   (sealed copies only)
```

**Core rule:** all cryptography lives **only** in `crates/core`. The apps, the extension and
the server never implement crypto themselves. `apps/` holds what people run; `crates/` holds
the libraries the apps share, and a library never depends on an app.

## 2. Key hierarchy

```
Master password ──► Argon2id(salt, params ≥ floor) ──┐
                                                     ├─► HKDF ──► Key Encryption Key (KEK)
Secret Key (128 bits) ───────────────────────────────┤
Keyfile [optional] ──────────────────────────────────┘
                                                             │ unwraps (AEAD)
                                                             ▼
                                                 Vault Key (256 bits, random)
                                                             │ HKDF per purpose
                                  ┌──────────────────────────┼──────────────────────┐
                                  ▼                          ▼                      ▼
                           Item keys                  Body key               Device-local keys
                           (one per item revision)    (the sealed body)      (icon cache, …)
```

- **Random Vault Key**: changing the master password only re-wraps this key (fast, no
  re-encryption).
- **Secret Key** combined with the password (the "two-secret" model): even a mediocre master
  password can't be cracked offline from the file alone. Each device keeps it in the OS
  credential store; on Windows, where there is a TPM, under a key that never leaves the chip
  (an RSA key in the TPM wraps the key that seals it, `crates/platform/src/tpm.rs`,
  CRYPTO.md §2.2.1), so a copied disk, profile or Credential Manager doesn't carry it. Without
  a TPM it stays with DPAPI alone, which Settings → Security says is weaker.
- **Item lock**: with a PIN or a second password, the secrets of locked items are sealed under
  a guard key only that PIN or password unwraps, so an unlocked vault taken from memory still
  doesn't show them (CRYPTO.md §3.2).
- **Quick unlock** is another wrapping of the same Vault Key, done by a hardware-held key:
  - Windows ✅: Windows Hello (IR face, fingerprint or PIN), key in the TPM
    (`crates/platform/src/quick_unlock.rs`, CRYPTO.md §3.1).
  - Android ⬜: Keystore/StrongBox + `BiometricPrompt` Class 3.
  - Any platform ⬜: YubiKey touch (`hmac-secret`).
  - Policy: Windows Hello stands in for the master password only within the master password
    session (12 hours by default, 1 to 24) after it was last typed; the phone asks every 14
    days; changing it revokes every device unlock; failed attempts are rate-limited by Windows Hello / the TPM itself.
- **Secure desktop** (Windows, opt-in): the master password typed in a native window on a
  desktop of the app's own, out of reach of the normal desktop's keyboard hooks and screen
  capture (`crates/platform/src/secure_desktop.rs`, THREAT_MODEL §3).
- **Security log**: each device keeps, per vault, what was done with it there (unlocks and
  failures, the extension's and autofill's uses, exports, the kit, devices), sealed so only the
  open vault reads it (`crates/platform/src/security_log.rs`, CRYPTO.md §3.11).
- **Emergency kit**: a printable PDF with the Secret Key, room to write the master password,
  and three **recovery parts** (A, B, C), one per page, to keep in different places: any two
  bring back the Secret Key, all three open the vault so a new master password can be set,
  one alone opens nothing. No secret-sharing scheme: pairwise HKDF wraps in the header
  (CRYPTO.md §3.6). Parts work once: after one is used the app offers a new kit. Part C can
  also live inside a photo of the person's own (a PNG with it in its pixels). Every PDF of a kit
  with keys (printed or saved) is encrypted with the PDF's own AES-256 protection under four
  words derived from the vault key, the Secret Key and the kit, shown on the kit page behind
  the item lock, never printed (CRYPTO.md §3.10).
- **Renewing the Vault Key**: a new master password, Secret Key or kit leaves the Vault Key as
  it is, so whoever opened an older copy holds the key to newer ones. A renewal (desktop
  Emergency kit page, `vault renew-key`) draws a new Vault Key, Secret Key and kit and wraps
  every item key again; other devices take it once with the new Secret Key (CRYPTO.md §3.8,
  SYNC.md §4.7).

## 3. Primitives

| Purpose | Choice | Notes |
|---|---|---|
| Password hashing | **Argon2id** | Calibrated per device, with a hard floor and ceiling; scrypt and PBKDF2-SHA-256 by choice, marked weaker |
| Subkey derivation | **HKDF-SHA-256** | Domain separation by label |
| Encryption | **XChaCha20-Poly1305**, made key-committing | A fresh key and commitment per message from HKDF over a random 192-bit nonce |
| Browser drop box | libsodium sealed box (X25519), each entry tagged with HMAC-SHA-256 | Only for logins saved while the vault is locked; the tag key is sealed with the vault key and kept in the app's memory from an unlock, so another program's entries change no login (CRYPTO.md §3.5) |
| Security log | libsodium sealed box (X25519), a key pair of its own | Each entry written with the public key (also while locked), read only with the open vault (CRYPTO.md §3.11) |
| Sync server requests | **Ed25519** signatures | One key per device and vault; no password reaches the server |
| Releases | **Ed25519** in minisign's format (`minisign-verify`) | Every release's `manifest.json` (each file's size and SHA-256) signed in the release workflow after the maintainer's approval; every updater checks it against the embedded keys (CRYPTO.md §9) |
| The Secret Key kept on Windows | **RSA-2048 OAEP-SHA-256** in the TPM (NCrypt's Platform Crypto Provider) | Wraps a random key that seals the Secret Key with the AEAD above; not exportable, no prompt (CRYPTO.md §2.2.1) |
| Randomness | OS CSPRNG (`getrandom`) | |
| Memory | `zeroize`; a global allocator that wipes every block it frees; typed secrets in one area locked in RAM; the vault and guard keys encrypted between uses (`CryptProtectMemory`, Windows) | A test reads the running app's memory after it locks (THREAT_MODEL §3) |

Only audited RustCrypto crates (and `ed25519-dalek`, `crypto_box`). Sharing (later) is planned
with HPKE and a hybrid X25519 + ML-KEM-768 KEM against "harvest now, decrypt later".

## 4. Vault file

- **Envelope and header** (plaintext but **authenticated**: the exact header bytes are the
  body's associated data): magic, version, password hashing parameters, salts, the key slots
  (password, keyfile, recovery parts).
- **Body**: sealed whole and padded, so the number and size of items stay hidden. Inside it,
  each item is sealed again under its own key, bound to the vault id, the item id and its
  revision, so items can't be swapped or rolled back one by one.
- **Revision** counter in the body; each device remembers the highest revision it saw, so an
  older file is noticed (rollback).
- **Atomic writes** with one backup copy; a save never overwrites a file something else
  changed since it was read.
- Every change to the bytes is a new format version; older versions are read and upgraded,
  and a committed test vault per version must keep opening (AGENTS.md §5.1).

## 5. Browser and autofill

- WebExtension (`apps/extension/`, Manifest V3) with **no secrets and no crypto**, in plain
  JavaScript with no build step and no packages: what is reviewed is what the browser runs. It
  talks to the desktop app over **Native Messaging** (local process, no network).
- Path of a request: extension window → native host (the desktop app's own executable,
  started by the browser with our extension's id as its argument, which it checks; it then
  only relays and shows nothing) → named pipe of the signed-in user → desktop app. Each end
  checks the other is that same executable (by the path of its process). The link is off
  until turned on in Settings.
- A content script on https pages (top frame) notices sign-in fields and submitted forms; a
  background worker relays to the app. When a sign-in field is focused and the app has a
  login for the site, a small frame (the extension's own page, `inline.html`, in a
  cross-origin iframe) lists usernames; on a new-password field it offers a password made by
  the app's generator, fitted to the field's `maxlength`, `minlength`, `pattern` and
  `passwordrules`; after a sign-in it offers to save the login. Clicks in the frame count only
  while the browser reports it fully visible (IntersectionObserver v2), against extension
  clickjacking. The extension's window (button or Ctrl+Shift+L) lists the site's logins and
  the whole vault (passwords shown or copied one at a time, each through the item lock), the
  generator and a form for a new login. The app announces each fill.
- Copying from the extension is done by the app (`copy` request): the value never reaches the
  browser, and the clipboard copy is kept out of Windows clipboard history.
- With the vault locked the app still answers, from what it kept in its own memory since the
  vault was opened in this run (`vault_core::locked_fill`, `vault_browser::locked`; nothing on
  disk): logins are listed, and one password leaves per Windows Hello answer, within the master
  password session; a login behind the item lock only with the item lock's own Windows Hello.
  Gone when the session ends, Windows sleeps or the app stops. One-time codes, passkeys and
  cards wait for the vault to be unlocked. See CRYPTO.md §3.4; logins saved meanwhile go to a
  drop box (§3.5).
- Exact origin matching (scheme + host + port), decided by the app with the WHATWG URL rules
  (`crates/browser/src/origin.rs`); the top frame only; no filling over plain HTTP. A password
  leaves the app only for the one login picked, and only for a page of its origin.
- **Pairing:** the first time, the extension asks to be connected: it and the app agree on a
  key by ECDH (the key never travels), both show an eight-character code computed from the
  exchange, and the app comes forward and asks the person to compare it and type the master
  password (in the app, never in the browser). From then on every request and every answer is sealed
  with keys derived from it (AES-256-GCM, each answer bound to its request; CRYPTO.md §3.9),
  so a program that merely starts the native host gets nothing, and one put between the
  browser and the app reads nothing and can't forge an answer.
- A login behind the item lock is opened for one fill only: by **Windows Hello** (the app
  shows the system's prompt) or by the item lock's **PIN**, typed in the extension's own
  window and counted with the app's wrong tries.
- A login is used on more sites only by choice: every website saved in it counts, and
  `*.example.com` covers that site and everything under it.
- On Android: the Autofill Service for logins and the Credential Manager for passkeys
  (`CredentialProviderService`, Android 14+), both validating the app's package and signing
  certificate (defence against AutoSpill), and a web page's origin only from a browser known
  by its release certificate.

### 5.1 Programs outside the browser (M10 F9, F11)

- **SSH agent** (Settings → Security, off by default): the desktop app answers OpenSSH's
  agent protocol (`vault_platform::ssh_agent`, `controller/ssh_agent.rs`) on
  `\\.\pipe\openssh-ssh-agent`, where Windows' OpenSSH looks, or on a pipe of its own when
  Windows' agent service holds that name (Settings shows the `SSH_AUTH_SOCK` line). Only the
  signed-in user may open the pipe. It lists the vault's SSH key items while the vault is open
  and makes each signature in the app (`vault_core::ssh::agent_sign`) after the person
  approves it in a dialog that names the key, the program Windows says asked (and the one
  that started it) and what the request says it is for; "don't ask again" lasts 5 minutes for
  one key and one program and ends with the lock. A key behind the item lock signs nothing
  until the lock is open. Keys are never added, removed or handed out through the agent.
- **Auto-type** (item page and right-click menu, logins): the username, Tab, the password and
  Enter typed with `SendInput` (Unicode characters) into the window right behind the app,
  after its title is shown with a 3-second countdown, and only while that same window has
  the keyboard (`vault_platform::autotype`, `controller/autotype.rs`). Its limits are in
  THREAT_MODEL.md §3.

### 5.2 Passkeys for every Windows program (M10 F14, design only)

Windows 11 lets a password manager be a **passkey provider** for the whole system (the
"plugin passkey manager" API in `webauthnplugin.h`, Windows 11 24H2 and later with the
updates that bring it): every browser and app that asks Windows for a passkey
(`webauthn.dll`) gets the vault's, not only pages the extension sees. This computer runs
Windows 10, so nothing of it can be tried here; this is the plan, to be checked against the
SDK's headers and a Windows 11 machine before any code.

What the API needs (as documented; to be confirmed):
- **Package identity.** The provider is registered by an app with an identity: an MSIX
  package, or the unpackaged exe with a sparse package beside it (an installer's job, F12).
  `WebAuthNPluginAddAuthenticator` registers it with a name, an icon, its AAGUID and the
  CLSID of a COM class; the person then turns it on in Settings → Accounts → Passkeys →
  Advanced options.
- **A COM server** (`IPluginAuthenticator`: `MakeCredential`, `GetAssertion`,
  `CancelOperation`, `GetLockStatus`), started by Windows out of process: the desktop app's
  own executable with an argument, as the browser's native host is. Requests arrive as CTAP2
  `authenticatorMakeCredential` / `authenticatorGetAssertion` in CBOR, signed by Windows (the
  provider checks the signature with the key `WebAuthNPluginGetOperationSigningPublicKey`
  gives), with the window to show its UI over; `webauthn.dll` has helpers to decode them and
  encode answers.
- **A list of credentials** Windows keeps to show in its own picker
  (`WebAuthNPluginAuthenticatorAddCredentials` / `…RemoveCredentials`): the rp id, the
  credential id, the user's name and display name. Kept in step with the vault when it is
  unlocked and when passkeys change, and emptied when the provider is turned off.
- **User verification** through Windows (`WebAuthNPluginPerformUserVerification`: the Windows
  Hello prompt, shown for the provider), or the provider's own UI.

What we reuse:
- `vault_core::passkey`: the key pair, authenticator data (flags, no counter), the `none`
  attestation, the ES256 signature: the same bytes the extension's passkeys use.
- The Android provider's shape (`apps/mobile/src/passkeys.rs`, `apps/mobile-android`'s
  `src/passkeys.rs`): a request → the matching passkeys by rp id → the person picks one →
  the item lock and "every use asks" → sign → answer; and the browser link's rules for which
  passkeys a request may see (`vault_browser::service`), minus the page origin, which Windows
  (or the browser) has already checked.
- The browser link's process model: the exe started by Windows talks to the running app over
  the user's pipe, checked both ways by the program's path; the open vault answers, a locked
  vault reports `locked` and Windows shows the unlock UI the provider asks for.
- A CBOR reader and writer (`ciborium`, maintained) if `webauthn.dll`'s helpers don't cover
  every field; the CBOR the core writes today is small and written by hand only for output.

Risks:
- **Any program can ask.** For an app (not a browser), Windows passes the rp id the app asks
  for; a malicious program of the user's can ask for `google.com`'s passkey. Each use must
  show which program asks and for which site, and ask verification every time (no grace),
  as the SSH agent does.
- **Distribution:** package identity means a signed package or a sparse package, which the
  project doesn't ship yet (F12, code signing still pending).
- **Two providers at once:** the extension's own passkeys and Windows' would both answer in a
  browser; the extension should stand back when the system provider is on.
- **API churn:** the API is new and versioned; a version the app doesn't know is refused, and
  the feature stays off on Windows 10.
- **Sync:** Windows' credential list must never show passkeys of a vault that isn't open on
  this computer, nor keep names after the vault is removed.

## 6. Sync

Full design: [spec/SYNC.md](spec/SYNC.md). In short:

- Every device keeps a whole vault file and works offline; sync only moves sealed copies.
- A **server is optional**. The same engine syncs through a folder (OneDrive, Drive,
  Syncthing, a NAS), a WebDAV host or our own `vault-server` (Docker, reached over Tailscale or
  with its own pinned HTTPS), plus an optional backup place.
- Each device writes only its own copy (`devices/<device id>.vault`) and merges the others
  in `vault-core` (`Vault::merge`): items by lineage, deletions as tombstones, the newer edit
  wins and the other password goes into the history. Nothing is lost to a conflict.
- The other copies are opened with the vault key already in memory: the target never
  supplies a key or a password hashing parameter. Rollback, replay and forks are refused per
  writer.
- The server authenticates devices by signed requests (Ed25519 keys made on each device);
  no password or password hash reaches it. New devices join with a one-time invite.
- The browser extension does not sync: it follows the desktop app on the same computer.

### Updates

- The desktop app, the phone and the sync server (`--app-updates`) read GitHub's newest
  release with `vault_sync_wire::releases`, and take it only with its `manifest.json` signed by
  one of the two manifest keys the apps carry (`RELEASE_KEYS`): the primary, which the release
  workflow uses after the maintainer's approval, and a backup that never leaves the maintainer's
  computer. The manifest's version, its signed comment and the release's tag must agree, and a
  version not newer than the one installed is never offered.
- A file is taken only as the manifest lists it (size and SHA-256): the phone's package, the
  browser extension's zip the desktop app keeps, and the desktop app's own program
  (`vault-desktop.exe`).
- A portable or loose copy of the desktop app replaces itself (`vault_platform::self_update`,
  `controller/updates.rs`; a portable one only on a click); an installed one is updated by the
  update service instead (below, "Three ways to run it"):
  the release read again and its manifest checked again, the program downloaded into
  `vault-desktop.exe.download` next to the running one (same folder, same volume) with its size
  capped and its SHA-256 checked as it comes and again on disk, then the running program
  renamed to `vault-desktop.exe.old` and the new one renamed into its place (the first rename
  undone if the second fails). The next start deletes what is left. Restart locks the vault,
  starts the new program with `--after-update <pid>`, which waits for this one to end before
  it claims the single running copy (`single_instance`), and quits. Never a version that isn't
  newer; development builds don't install by themselves. A sync server keeps the manifest and its
  signature beside the phone app it hands on, and the phone checks them itself.
- `tools/release` (`vault-release`) writes the manifest, signs it and checks it the apps' way,
  in the release workflow; `tools/release/make-manifest-keys.ps1` makes the keys
  (docs/CODE_SIGNING.md). Windows Authenticode signing through the SignPath Foundation is
  pending; every Windows program already carries the same version information.

### Three ways to run it (Windows)

The same `vault-desktop.exe` runs three ways; `vault_platform::install_mode` tells which when
it starts, and the app (`controller/distribution.rs`) follows:

| | Installed | Portable | Loose |
|---|---|---|---|
| How it got there | `Vault-Setup-<version>.exe` (Inno Setup, `apps/desktop/installer/vault.iss`), as an administrator | `Vault-portable-<version>.zip`, unzipped anywhere | `vault-desktop.exe` downloaded on its own, or a build |
| Told by | its folder is the one the installer recorded, `HKLM\Software\Vault\InstallDir` | a file named `portable` next to the program | neither |
| Its files | `%LOCALAPPDATA%\vault` for each user | `data\` next to the program, nothing elsewhere; what only one computer opens in `data\pc\<id>` | `%LOCALAPPDATA%\vault` |
| The Secret Key | each computer's credential store (under its TPM where there is one), in every mode: never in `data\` | | |
| Updates | the update service installs them, for everyone on the computer | looked for as before; installed on a click (Install now) | the program replaces itself (`self_update`) |
| What changes Windows | as a loose copy: `.vault` files and the start at sign-in follow the program | off until turned on, then on that computer only; never takes over another copy's | `.vault` files follow the program at each start |
| Told once | | what portable means, and its warning | that the installer or the portable zip would serve better |

The installer puts the app, the `vault` command (if chosen, on by default; on PATH for every
user if chosen too) and the update service in `C:\Program Files\Vault`, where only an administrator can change them, with
a Start menu shortcut (and a desktop one if chosen), in English or Brazilian Portuguese. LZMA2
in one solid block, only those three programs and the licence. Its uninstaller stops and
removes the service, the shortcuts, the PATH entry and the HKLM keys, `%ProgramData%\Vault`
(unless it is a link), and for the user who uninstalls what the app registered for them (start
at sign-in, `.vault` files, the browser extension's host, SSH_AUTH_SOCK) when it names this
installation; other users' registrations point at a program that is gone until they turn them
off. Each user's `%LOCALAPPDATA%\vault` and every vault file are kept.

**The update service** (`apps/updater`, `vault-updater.exe`, the service `VaultUpdater`,
LocalSystem, started at boot, restarted a minute after it fails). Two threads: one answers the
pipe, the other turns every 20 seconds. Its decisions live in `engine.rs` behind a `Machine`
trait (tested with releases signed by test keys); the Windows calls that need `unsafe` are in
`vault_platform::update_service`, so the service's crate forbids `unsafe`.

1. Every hour (the first look two minutes after it starts), unless the computer's choice
   `HKLM\Software\Vault\Updates\CheckAutomatically` is 0, or when an app asks: GitHub's
   newest release, its manifest and signature (`vault_platform::updates`), checked against
   `RELEASE_KEYS`; nothing more unless that release is newer than the service (which is always
   the app's version: they are installed together).
2. `%ProgramData%\Vault\updates` checked and given its access list (`prepare_folder`), older
   installers removed, `Vault-Setup-<version>.exe` downloaded at most its listed size and
   checked by SHA-256 as it comes and on disk (`self_update::download_checked`).
3. Ready. With `InstallAutomatically` 1 (the default), or once an app asked Install now, it
   waits until no `vault-desktop.exe` or `vault.exe` runs from the install folder in any
   session, checks the file a third time through a handle that keeps it unwritable, and starts
   it: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /FORCECLOSEAPPLICATIONS /LOG=…`.
4. The installer stops the service (`net stop` in its `PrepareToInstall`; the installer, not
   in any job of the service's, goes on), replaces the programs, points the service at them
   again and starts it. The new service, now at the release's version, finds nothing newer and
   empties the folder. An installer that ended while the service still runs didn't install:
   told as a failure, and not run again by itself.

**Installing while the app runs.** The service never installs while a copy of Vault runs (a
browser's native host lasts a moment per message, and `/FORCECLOSEAPPLICATIONS` closes one
that starts during the install). In the app, an update ready shows as "Version X is downloaded
and checked", with **Close and install**: the service is told to install, the vault locks as
Lock now does, Windows' notification says to open Vault again in a minute, and the app quits.
Later leaves it to the next time no copy runs (or, with installing by itself off, to Install
now). The service doesn't start the app again afterwards: that would mean starting a program
in a user's session from SYSTEM, which it is kept from doing.

**The machine-wide choices.** In an installed copy, Settings → About's two switches ("Look for
updates by itself", "Install updates by itself") are the computer's, and say so: the app sends
`auto-check on|off` and `auto-install on|off` to the service, which writes them under
`HKLM\Software\Vault\Updates` (only SYSTEM and administrators can write there); the installer
writes the defaults (both on) and keeps them on an upgrade. Any interactive user may change
them: turning them off only delays updates, and is shown to everyone in About. The app's own
per-user settings of the same name apply to portable and loose copies only. An installed app
asks GitHub nothing itself: the newer browser extension comes with the new version of the app.

**What's new.** The device state keeps the version that last ran (`last_app_version`). A
start on a newer one keeps `whats_new` until it is read: an alert in the title bar ("Vault
updated to X"), Windows' own notification three seconds after the start, and the card
(`ui/whats_new.slint`) with that version's notes and, with Earlier, those since the version
before. Settings → About opens the card at any time. The notes are written in `.slint` through
`@tr()`, so they are translated like every other text; each release adds its own
(AGENTS.md §4.3).

## 7. User interface: native Rust with Slint

**Requirement:** passwords and other secrets must not pass through memory we cannot control.

### Why native instead of a WebView (Tauri)

| Concern | Tauri 2 (WebView) | Slint (native Rust) |
|---|---|---|
| Master password typing | Every keystroke goes through the DOM and the JS engine; strings are copied by the GC and cannot be wiped | A custom secure field captures key events in Rust and appends them to a `Zeroizing` buffer; the UI layer only knows how many bullets to draw |
| Revealing a password | The value is serialized over IPC as JSON, then lives in the JS heap and the DOM | The value is shown in one text element only while asked for, and cleared when hidden; the Rust copy is zeroized and Slint's own string is wiped when freed (the wiping allocator); what the renderer (Skia, C++) makes of it to draw it isn't |
| Copy to clipboard | Can be done in Rust (OK in both) | Done in Rust |
| Attack surface | Browser engine + JS + npm supply chain | Rust crates only |
| Design freedom | Highest (HTML/CSS ecosystem) | High: custom components, gradients, shadows, animations, custom fonts, SVG; fewer ready-made components, limited effects such as backdrop blur |
| Platforms | Windows, Linux, Android | Windows, Linux, Android (Rust) |

Note: no UI toolkit can make a secret vanish completely. The OS delivers keystrokes as events,
and a revealed password has to be in the renderer's memory while it is on screen. What native
Rust gives us is **control**: short lifetimes, no hidden copies, explicit zeroization.

### Slint details

- Declarative `.slint` markup + Rust logic; renders with its own renderer, no WebView.
- License: GPL-3.0-only OR royalty-free OR commercial. The GPL-3.0 option fits this project.
- One design for both apps: the phone imports the desktop's tokens, widgets and icons
  (`apps/desktop/ui`), with `Theme.touch` sizing them for fingers.
- Android: Slint's Android backend from Rust, with a small Java activity
  (`apps/mobile-android/java`) for what native code can't reach alone (the file picker,
  "save as", Back). Secret fields use the system keyboard through an unseen input that only
  ever holds stand-ins (MOBILE.md §6.1, §7.2). Autofill, the Credential Manager and
  BiometricPrompt are Android services in the same shell, calling the same Rust core.

### Alternatives kept on file

- **Tauri 2**: fallback if a native UI cannot reach the design we want, with a locked-down
  configuration (minimal capabilities, Isolation Pattern, strict CSP, secrets kept in Rust).
- **Iced**, **Makepad**, **Freya**, **Dioxus Native/Blitz**: looked at, not chosen.

## 8. Internationalization (i18n)

- All code, identifiers, comments, logs and docs are in **English**.
- No user-facing string is hard-coded: every UI string goes through `@tr()`, compiled from
  gettext catalogues (`apps/desktop/translations/`); the extension uses its own
  `_locales/`. The core returns error codes, never text.
- Default locale `en`; Brazilian Portuguese (`pt-BR`) is the first translation, under way.

## 9. Import / export

- Import: JSON exports in the common layout, CSV from browsers and managers (many layouts, read
  by their header), other managers' own JSON shapes (told by their keys, never by product),
  KeePass KDBX 3/4 (with a key file), the FIDO Alliance's Credential Exchange Format (CXF 1.0,
  Proposed Standard of 14 August 2025), authenticator apps' keys (`otpauth://` link lists,
  `otpauth-migration://` transfer payloads, the apps' JSON exports; on the desktop also a QR
  code read from a picture file), an export sealed under a password (`.vaultx`), and on
  Windows a browser's own store read directly on request.
- Export: JSON (also sealed under a password), CSV, a KeePass database (KDBX 4, under a
  password and optionally a keyfile, CRYPTO.md §3.12) and CXF; plain-text export only after the
  master password again, and plain-text files the app read are offered for secure wiping.
  Before a file is made the app shows what the chosen format leaves out and what it writes in
  plain text (`vault_import::export_report`), and an import names what it left out.

What each format keeps:

| What an item holds | `.vault` (vault file, backup) | `.vaultx` (sealed export) | KDBX 4 | CXF (plain) | JSON (plain) | CSV (plain) |
|---|---|---|---|---|---|---|
| Title, username, password, notes, favourite, "ask again" | kept | kept | kept ("ask again" and favourite in `vault.item`) | kept, in clear ("ask again" left out) | kept, in clear | kept, in clear |
| Websites | all | all | all (`URL`, `KP2A_URL_n`) | all (`scope.urls`) | all | the first only |
| One-time code (TOTP; a HOTP counter inside its URI) | kept | kept | kept (`otp` link) | TOTP as a `totp` credential; HOTP and five-character keys as a hidden field | kept, in clear | kept, written as is |
| Custom fields | kept, hidden mark kept | kept, hidden mark kept | kept, protected when hidden (a name KeePass keeps for itself gets a number) | kept (`custom-fields`, concealed when hidden) | kept, hidden mark kept, in clear | "name: value" lines, no hidden mark (the app hides names that look secret again); a value of several lines comes back whole unless a later line holds ": " |
| Recovery codes | codes, used marks | codes, used marks | codes, used marks (a protected field marked in `vault.item`) | codes (one hidden field each) | as `.vaultx`, in clear | one text field, hidden again by name |
| Earlier passwords | kept | kept | kept (the entry's history) | left out (counted) | left out (named on import) | left out |
| Created, changed, password set dates | kept | kept | created, changed | created, changed | kept | left out |
| Attached files | kept | kept (name, date, bytes) | kept (attachments) | left out (counted) | left out (counted, named on import) | left out |
| Passkeys | kept | kept, with their private keys (sealed under the file's password) | kept, one per entry (`KPEX_PASSKEY_*`; more become entries of their own) | kept, with their private keys in clear (counted as readable) | left out (a key in clear would sign in as you) | left out |
| Item kind | kept | kept | kept (`vault.item`) | kept | passkey items as logins | cards and SSH keys as notes, passkey items as logins |
| Folders | name, icon, colour, picture, order | names | groups | collections | names | a name per item |
| Item lock | kept | not carried (the importing vault's applies) | not carried | not carried | not carried | not carried |
| Items whose secrets are locked | sealed | export refused until they are opened | refused | refused | refused | refused |
| Protection | master password and Secret Key | its own password (Argon2id) | its own password and keyfile (Argon2id, ChaCha20) | none | none | none |

From other managers: passkeys in a JSON export are not imported and are counted in a warning;
a website rule narrower than an origin is kept for reference and not filled. KeePass
databases bring their attachments (within an item's limits), extra websites, KeePassXC
passkeys and the entry history's earlier passwords. A CXF document's credentials the vault has
no item for yet (addresses, identity documents, passports, names, Wi-Fi, API keys) become
fields of a note, said in the review; identity items will take them when they exist (F7).
Authenticator keys become logins holding the code, the issuer as the title.

## 10. Licensing

- Apps, libraries, CLI and browser extension: **GPL-3.0-or-later** ([LICENSE](../LICENSE)).
- Sync server: **AGPL-3.0-or-later** ([apps/server/LICENSE](../apps/server/LICENSE)):
  modified versions offered as a network service must share their source.
- Code from other projects is only reused when its licence is compatible, with attribution.

## 11. Development security

- Known-answer test vaults per format version, tamper, rollback and downgrade tests, property
  tests (`proptest`), headless end-to-end tests of each app, `clippy -D warnings`.
- Tests against a hostile sync place from the device's side (SYNC.md §9, THREAT_MODEL §2.1),
  and `cargo deny check advisories` in CI.
- Fuzzing (`cargo-fuzz`, `fuzz/`) of what the apps read from someone else: the vault file and
  a copy merged into an open vault, the sync protocol both ways, the extension's messages and
  release zip, imports, invite lines, `otpauth://` links and the part C picture; every target
  five minutes a day in CI (`.github/workflows/fuzz.yml`).
- Every release's manifest is signed and checked by every updater (§6, Updates; CRYPTO.md §9),
  and every released file attested by GitHub.
- Planned: reproducible builds, Authenticode-signed Windows programs (the SignPath
  Foundation, pending: docs/CODE_SIGNING.md), and an independent external audit before
  any stable release.
