# Implementation Plan

> Companion to [ROADMAP.md](ROADMAP.md) (the *what*) — this document is the *how*: repository
> layout, milestones, and the definition of done for each one. Status markers: ✅ done,
> 🚧 in progress, ⬜ not started.

## Repository layout

```
password-manager/
├── Cargo.toml                 # workspace
├── rust-toolchain.toml
├── apps/                      # what people run
│   ├── cli/                   # vault-cli: the `vault` command
│   ├── desktop/               # vault-desktop: Slint app (Windows; ui/ is vault-desktop-ui)
│   ├── mobile/                # vault-mobile: the phone's screens and controller (Slint)
│   ├── mobile-android/        # vault-mobile-android: the APK (cargo + Gradle, a Java activity)
│   ├── mobile-web/            # vault-mobile-web: the phone app in a web page (WebAssembly)
│   ├── server/                # vault-server: self-hosted sync (AGPL-3.0), Docker files
│   └── extension/             # browser extension (Manifest V3, plain JavaScript)
├── crates/                    # libraries the apps share
│   ├── core/                  # vault-core: crypto, vault format, items, merge (no I/O but storage.rs)
│   ├── platform/              # OS integration: credential store, Windows Hello, clipboard, sync targets
│   ├── import/                # vault-import: other managers' files, browsers' stores
│   ├── browser/               # vault-browser: the extension's protocol and native host
│   └── sync-wire/             # vault-sync-wire: signed requests between devices and the server
└── docs/
    └── spec/                  # crypto, file-format and sync specifications
```

Rules:
- `core` has **no UI and no network**. It is the only place that touches key material.
- Every crate forbids `unsafe` except `platform`, `desktop` and `mobile-android`, where each
  `unsafe` block carries a `// SAFETY:` comment.
- A crate in `crates/` never depends on an app in `apps/`.
- Every user-facing string lives in a UI crate; `core` returns typed errors only.

Desktop Password health restores a completed local analysis from a
sealed per-vault cache when the active password items still match. Each item can also show
its last measured strength while protected, bound to its encrypted version. Its reuse warning
opens a filtered list of matching logins without passing the password to the search field.
Browser CSV imports preserve Android facets and show the package even for certificate hashes
the app cannot use to verify a caller.

Android autofill accepts SHA-512 certificate fingerprints in browser CSV app facets by
comparing the verified Android signing history. The keyboard shows individual accounts,
generation on new-password fields, and direct account selection where needed. The Android
app has opt-in native notifications and protects capture while displaying secrets.

The browser toolbar identifies its vault and pairing. The locked and open vault obey the
same whole-vault listing setting. Local HTTP password fills are explicit and scoped to the
saved origin. Address suggestions under a field show distinct values for that field. Card
suggestions show the network and last four digits.

## Milestones

### M0 — Specification ✅
- ✅ Threat model, architecture, roadmap
- ✅ UI prototype (Slint): the secure field validated on Windows, then retired
- ✅ [Crypto spec](spec/CRYPTO.md) and [vault format v0](spec/VAULT_FORMAT.md) (drafts)

### M1 — Core: primitives ✅ (`crates/core`)
- ✅ AEAD wrapper: XChaCha20-Poly1305 with key commitment and mandatory AAD
- ✅ KDF: Argon2id with hard-coded floor and ceiling
- ✅ KDF calibration (iterations from a target duration; Argon2 lanes run in parallel)
- ✅ Secret Key and Recovery Key: generation, Crockford Base32 text form with checksum, parsing
- ✅ Key hierarchy: KEK derivation (password + Secret Key), vault-key wrapping, HKDF subkeys
- ✅ Password normalization (Unicode NFKC)
- ✅ Known-answer fixture: a committed v0 vault file must keep opening
  (`crates/core/tests/fixtures`); RFC 6238 vectors for TOTP
- **Done when:** unit tests + known-answer tests pass, tamper tests fail closed, clippy clean.

### M2 — Core: vault ✅ (`crates/core`)
- ✅ Vault header with key slots (password slot, recovery slot)
- ✅ Items encrypted individually (own random key), whole body encrypted and padded
- ✅ Create / unlock / save / add / get / update / delete / list / change password / recovery slot
- ✅ Atomic file writes verify the temporary file before replacing the vault or its `.bak`.
  Fresh vault files are also authenticated and compared with the current vault in memory.
- ✅ Local rotating encrypted backups from regular saves. Keep the latest ten generations,
  one per UTC day for thirty days and one per UTC month for twelve months. Saves that upgrade
  a format preserve the original encrypted file beside the active vault.
- ✅ Revision counter in the body (rollback *detection* needs the client-side memory from M3)
- ✅ Property tests: random and mutated files never panic and are never accepted
- ✅ `cargo-fuzz` targets for the file parser and a copy merged into an open vault, every day
  on Linux CI (`fuzz/`, `.github/workflows/fuzz.yml`; M10 S14)
- **Done when:** round-trip, tamper, downgrade, wrong-credential and corruption tests pass ✅.

### M3 — CLI 🚧 (`apps/cli`, binary `vault`)
- ✅ `init`, `info`, `list`, `add`, `show`, `edit`, `rm`, `generate`, `totp`, `passwd`,
  `recover`, `kit`, `forget`; `renew-key` and `sync --take-new-key` (M9)
- ✅ Secret Key kept in the OS credential store; typed from the kit on a new device
- ✅ Rollback detection: highest revision seen per vault is remembered on the device
- ✅ Hidden prompts, clipboard copy excluded from history with auto-clear after 20 s
- ✅ Password generator (uniform, guaranteed character classes); TOTP (RFC 6238)
- ✅ Passphrase generator (EFF large word list, vendored from eff.org with attribution,
  SHA-256 pinned in a test)
- ✅ Import (`crates/import`, `vault import`): Bitwarden JSON, KeePass KDBX 3/4 (+ key file),
  CSV from Chrome/Edge/Firefox/Bitwarden; duplicate skipping, `--dry-run`, `--delete-source`
- ✅ KeePass import keeps attachments, entry tags and groups as folders. KDBX export writes
  native tags and preserves the exact list in `vault.item` when a tag contains a delimiter.
  Tags that exceed Vault's limits are counted in the import warnings.
- ✅ Printable emergency kit (PDF): `vault kit --pdf` saves it protected by its PDF password
- **Done when:** a vault can be fully managed from the terminal ✅; import tests use fixtures ✅.

### M4 — Desktop app (Windows first) 🚧 (`apps/desktop`, design in [DESIGN.md](DESIGN.md))
- ✅ `crates/platform`: OS integration shared with the CLI (Secret Key store, device state and
  rollback, secure clipboard, capture blocking, page-locked secure input buffer)
- ✅ Visual system: "locksmith's notebook" tokens, hand-drawn strokes generated in Rust
- ✅ Onboarding (master password with confirmation, passphrase suggestion, emergency kit),
  unlock (Secret Key typed once per device), recovery with the Recovery Key
- ✅ Vault: index tabs, search, list, item page (reveal with countdown, copy with auto-clear,
  live TOTP), editor, favorites, delete with confirmation
- ✅ Generator: length slider, "use words instead" checkbox, separator, strength meter and a
  realistic crack-time estimate (≈10¹² guesses/s on leaked fast hashes) with a light comparison
- ✅ Settings (appearance, auto-lock, clipboard timeout, Windows Hello, change master password)
- ✅ Entry screens with a side panel (brand, steps, what is set up) and the form centered
- ✅ Folders (format v1): index with counts, create/rename/delete, folder picker in the editor
- ✅ Recovery codes per login (format v1): paste, show on request, copy, mark used
- ✅ Cards: number checked with Luhn and grouped as typed, brand detected (Visa, Mastercard,
  Amex, Elo, Hipercard, …), expiry validated and flagged when past, security code and PIN
  checked as digits; the PIN is never generated (the bank issues it); the list shows
  "Visa •••• 4242"
- ✅ Authenticator page: every one-time code in the vault with title, live countdown, search,
  copy and a jump to the item
- ✅ Extra fields on any item (name, value, hidden or not), stored as custom fields
- ✅ Several vaults: recent vaults remembered per device (no secrets, only the path), a chooser
  on the lock and new-vault screens, "Switch vault" in the index; the app opens the last one
- ✅ A vault file changed by something else while open (another window, a sync tool) is never
  overwritten: the save is refused with an explanation until it matches again
- ✅ Import & export page: Bitwarden/KeePass/CSV import with preview, duplicate skipping and
  wiping of the plain-text file; encrypted backup copy; unencrypted export after a password check
- ✅ Protected export import on desktop and Android. Choose Vault (.vaultx) and enter the
  export's password. The apps identify the format by content before asking for the password.
- ✅ Emergency kit page, encrypted PDF export and Windows printing from memory with the system
  printer dialog. Old temporary print copies are still cleaned up on lock, exit and start.
- ✅ Performance: optimized dependencies in dev builds, summaries decrypted once per change,
  Windows Hello availability checked off the UI thread
- ✅ Auto-lock, screen-capture blocking, every UI string through `@tr()`
- ✅ Headless end-to-end test of the whole app flow (Slint testing backend)
- ✅ Visual review with off-screen screenshots; dark theme by default (light available)
- ✅ Item icons (opt-in website icons, type glyphs, initials) and "(?)" hints
  that say what to type in each field
- ✅ Website icons travel with the encrypted vault (v15). Desktop and Android reuse a
  synced image or a sealed local download before asking the website. Up to 256 icons and
  8 KiB per PNG are kept in the vault. The sealed local cache keeps extra downloads and
  per-device fetch results.
- ✅ Manual and daily leak checks share an encrypted result cache per vault and device.
  Password health restores the results and last update time even when the watch is off.
  With the watch on, opening the page also refreshes missing, changed and day-old results
  in the background. Skipped or unreachable logins retain their last matching results.
- ✅ The extension offers explicit passkeys in a verified card centered at the top of the
  page, with the toolbar popup's site and account layout, including requests
  made before the card UI loads and vault unlock retries. Typed checks and browsers without
  verified frame visibility use the extension button's popup. Password suggestions stay
  bound to the field that requested them, and a later sign-in can offer to save again.
- ✅ Android delays saving a username-only screen until the password step and rechecks the
  signed app and web recipient before combining them. Forms that disappear can trigger
  the system save prompt while their activity remains open.
- ✅ On the desktop, the eye on a guarded card asks for the item check before showing
  its number or CVV. The Documents section shows the numbers of an open identity
  and honors fields explicitly marked to stay masked.
- ⬜ Leak checks against offline lists (the breach service's downloadable corpus, or other
  lists), with nothing sent
- ⬜ Accessibility pass
- ✅ Windows Hello quick unlock: TPM-signed device secret wraps the vault key, revoked by a
  password change, master password every 14 days (tested with a fake verifier; the real prompt
  needs a manual check)
- ⬜ YubiKey (FIDO2 `hmac-secret`) slot; optional "master password after every restart"
- ✅ Brazilian Portuguese catalogue for the desktop interface (see M4.x)
- ✅ Password history (format v2): the old password is kept when it changes, shown with its
  date, revealed and copied on request, cleared on request; how many are kept is a vault setting
- ✅ Password health page: strength (zxcvbn) with the reason a password is weak, reused
  passwords, passwords over a year old, expired cards, a score; leak check against Have I Been
  Pwned on request with k-anonymity (5 hex characters of the SHA-1 leave the device, padded
  answers)
- ✅ Sync by field (format v16). Concurrent changes to different fields of one item are
  combined. A competing value is kept in history, and a merge forwards field clocks so
  three devices can fold the edits in different orders.
- ✅ Check one unsaved password in Password health on desktop and Android. Show the estimated
  strength and feedback on the device. Run a breach lookup only on request and clear the
  password and result when leaving the page or locking the vault.
- ✅ Strength while typing in the editor; strength, reuse and age on the item page
- ✅ Generator: A–Z, a–z, 0–9, symbols, extended ASCII (Latin-1), "also use" and "never use"
  characters, 4–128 characters; passphrases of 3–20 words with word case (lower, UPPER, Title,
  MIXED), any separator up to 3 characters, a digit, and the user's own word lists (Diceware
  format accepted, at least 500 words); options remembered per device
- ✅ Vault settings stored inside the vault (format v2): name, password history size; settings
  page grouped into cards with the vault's encryption facts
- ✅ Import from browsers (Chrome, Edge, Firefox, Brave, Opera, Opera GX, Vivaldi, Safari) and
  managers (Bitwarden, 1Password, LastPass, KeePass/KeePassXC, Dashlane, Proton Pass, NordPass,
  any CSV/JSON): how to export from each one, a button that opens an installed browser's
  passwords page, then a review of every entry (passwords hidden, duplicates unticked) and the
  folder to put them in. One `import` function reads every format. On Windows a browser can
  also be read directly, on request: Chromium browsers (DPAPI-protected key, AES-GCM; Chrome's
  app-bound `v20` entries are reported and left to the CSV route) and Firefox (NSS `key4.db`,
  optional primary password), databases opened from memory, never copied to disk
- ✅ Field icons (Lucide), the network's mark for cards (Visa, Mastercard, Amex, Elo,
  Hipercard…), brand icons for import sources, icons in the index; tool pages use the full width
- ✅ Secure fields: Ctrl+A / double click selects all, typing replaces it, Ctrl+V and Shift+Insert
  paste the clipboard's first line, Ctrl+Backspace clears; copying out stays impossible
- ✅ Emergency kit PDF: the Recovery Key (fixed shape) is written into boxes on two lines, one
  character each, empty when the app doesn't have it; a box for the master password; no file
  location, the vault id only in small print
- ✅ Folders (format v3): name, icon and colour, edited from the folder's page or the pencil
  next to it in the index
- ✅ An item's icon can come from another website ("Icon from", format v3), fetched once even
  when website icons are off for the rest of the vault
- ✅ Required fields marked with a red asterisk
- ✅ Folders (format v4): created and edited in a dialog (name, icon, colour, a picture from a
  website or an image link, previewed before saving), right-click menu (open, settings, move
  up/down, delete), drag to reorder; the pencil in the index no longer flickers
- ✅ Back and forward through the places visited: arrows in the index, mouse buttons 4/5,
  Alt+Left/Right and the keyboard's Back/Forward keys; Ctrl+N new item, Ctrl+L lock
- ✅ Right-click menu on items: copy username, password or code, open the website, edit,
  favourite, delete
- ✅ Websites on the item page open in the default browser (http/https only); every hidden
  value (hidden fields, card number, security code, notes) has Show and Hide
- ✅ Unlock protection: the Argon2id level (Light, Standard, Strong, Maximum) chosen in
  Settings, applied after a master password check, with the unlock time on this computer
- ✅ Other hash methods (format v6): scrypt and PBKDF2-SHA-256 can be chosen instead of
  Argon2id, each at the four levels, with a warning that they are weaker; `vault init --hash`
- ✅ Buttons, checkboxes and dropdowns react to the first click (a focus scope on top used to
  take it)
- ✅ Keyfile (format v5): an optional third factor next to the master password and Secret Key.
  Created or chosen in Settings after a master password check, asked for on the lock screen
  (its location is remembered per device, never the key), removed the same way; `vault keyfile
  create|use|remove` and `--vault-keyfile` in the CLI. The Recovery Key still opens the vault
- ✅ Item lock (format v5): with the vault open, an item still shows its name, username,
  website, plain fields and notes, but its password, one-time code, recovery codes, hidden
  fields and history open only after a second check. Settings choose the check (master
  password, a 4–8 digit PIN, or another password) and whether it covers every item or only
  the ones marked in the editor; 5 wrong tries lock the whole vault. Edit, delete and the
  right-click menu follow the lock.
  The mark is imported from and exported to the `reprompt` field of other managers
- ✅ Item lock as encryption (format v6): with a PIN or another password, the secrets of locked
  items are sealed under a key only that PIN or password unwraps, so the vault key alone (an
  unlocked vault read from memory, or the Recovery Key) no longer shows them. One right check
  opens every locked item for 5 minutes or until "Lock"; the master password replaces a
  forgotten PIN. The CLI asks for the PIN when a command needs a locked item
- ✅ Authenticator with locked items: their codes are listed masked with Copy off, and one
  check on that page opens them all
- ✅ Faster builds and app: the Slint screens are a crate of their own (`vault-desktop-ui`), so
  a change to the controller rebuilds in about a third of the time; `vault-core` is optimized
  in debug builds; the password health audit runs off the UI thread
- ✅ Onboarding sets up the item lock (PIN on every item and Windows Hello suggested) and
  offers to import passwords, or to skip
- ✅ Tray mode: closing the window keeps the app in the notification area (nothing drawn,
  timers stopped), with Open, Lock and Quit
- ✅ Starting at sign-in (Settings → Appearance, off by default): one value in the user's
  `Run` key, what Task Manager's Startup apps shows and turns off (`autostart.rs`), started
  in the notification area unless the person wants the window; the entry follows a moved or
  newer copy of the app. One running copy: starting the app again brings its window to the
  front (`single_instance.rs`)
- ✅ `.vault` files show the app's icon and open in it (double-click, "Open with"): the
  release app registers the file type for this user at start (`file_types.rs`); ⬜ a second
  copy started by a double-click hands the file to the one already running; ⬜ `.vaultx`
  opening the import
- ✅ Attachments (format v9, see M7), tags (F8) and passkeys
- **Done when:** daily use on Windows is possible with a test vault.

### M4.x — Polish (November 2026)
- ✅ Generator: icons on the generate buttons; crack times keep growing past the age of the
  universe (in ages of the universe, then powers of ten) with comparisons that change with
  them; the passphrase separator is one row (buttons and a box)
- ✅ Editor: Generate opens the generator's options under the password (length, characters or
  words, separator); a password just generated shows its real entropy; a new item starts as
  the kind of the list it was asked from; "Authenticator" items (a login with only a setup key)
  and Add a code on the Authenticator page
- ✅ The last minute before the auto-lock is counted down in the corner, with Stay unlocked
- ✅ Website icons: the site's own port, SVG icons, web app manifests, links relative to the
  page; a site whose certificate isn't trusted (self-signed…) shows a globe with a warning
  mark instead of its own picture
- ✅ Website icons found for far more sites (0.7.0; measured with the hand-run
  `crates/platform/examples/icon_survey.rs` on 159 well-known sites): asked as a browser asks
  (Chrome's User-Agent, `en-US`, `Sec-Fetch-*`; asked again plainly where that got an
  answer without an icon, for the sites that refuse a browser's User-Agent without a browser's
  handshake), redirects followed by the fetch itself (10,
  `http://` upgraded, each address checked by `Reach`) with the site's cookies kept for that
  one fetch in memory, a `<meta refresh>` followed once, a long page's head read instead of
  the page dropped, gzip unpacked within the limits, the system's certificate check (Windows),
  the `www.` twin and the registrable domain asked when the saved host gives nothing, ICO
  files read entry by entry (a grey PNG inside), tall marks kept, dark or light see-through
  marks put on a plate, four sites at a time, a site that couldn't be reached asked again
  after a day; Simple Icons' brand marks (CC0, `crates/platform/data/brand-marks.txt`,
  `tools/site-lists/brand-marks.ps1`) for 196 well-known sites that give none. 119 → 151 of
  159 sites with their own icon, 3 more with their mark
- ✅ The notification area menu is a window of the app's own (rounded, dark, minutes left);
  the .exe carries the app's icon (Explorer, taskbar, Windows Hello prompt)
- ✅ Extension: the generator works with the vault locked; the card under a field is nearly
  opaque (a real blur would void the click protection: see `apps/extension/inline.css`)
- ✅ Saving asks for nothing: a new item is stored without the item lock's PIN and sealed under
  it the next time it opens (`Vault::seal_pending`); from the browser, a login saved while the
  vault is locked is sealed to the drop box (CRYPTO.md §3.5) and added at the next unlock
- ✅ Tray menu: thin and text-only; the card under a field: arrow with a visible rim, no item
  name next to the username, no dark box behind it on pages with another colour scheme
- ✅ Translations: catalogues compiled in (`apps/desktop/translations/`), language chosen in
  Settings → Appearance or from Windows. The Brazilian Portuguese catalogue covers every
  current entry in the desktop template, including the plural SSH approval queue notice.

### M5 — Browser extension 🚧 (`apps/extension/`, `crates/browser`)
- ✅ Native Messaging host relaying to the desktop app over a per-user named pipe; both ends
  check the other program; off until turned on in Settings, which also registers the host for
  Chrome and Edge. Since 0.4.3 the host is `vault-desktop.exe` itself (started with the
  extension's origin, it only relays), so the desktop app is one file
- ✅ Extension (Manifest V3, plain JavaScript, no packages) with no secrets
- ✅ Fill with the login chosen in the extension's own window; strict origin matching in the
  app (scheme + host + port, https only, top frame only); the item lock is respected; each fill
  is announced in the app
- ✅ Tests: origin matching and address tricks, the protocol against a vault, the pipe, the
  relay, the page-side fill function (`node --test`), a manual clickjacking page
- ✅ Pairing: the extension is connected once, with a code allowed in the app; every request
  is signed, replayed or unsigned ones are refused; Settings can disconnect it
- ✅ Locked logins: opened for one fill by Windows Hello (the item lock can now be opened by
  Hello in the app too, with its guard key wrapped by the security chip) or by the PIN typed
  in the extension's window; Ctrl+Shift+L opens the extension
- ✅ `*.example.com` as a login's website covers the site and its subdomains
- ⬜ Checked by hand in Chrome and Edge with a test vault
- ✅ Connecting is confirmed in the app: Connect in the extension brings the app forward,
  the master password is typed there (never in the browser), and the extension carries on
  by itself once connected
- ✅ Export protected by a password (`.vaultx`): every item in one file encrypted with a
  password chosen for it, whole (earlier passwords, attached files, passkeys with their
  private keys, the passkey item kind); Import (app and CLI) reads it back
- ✅ Extension 0.2: connect on first open; tabs for this site, all logins (show or copy one
  at a time, through the item lock; copying done by the app) and the generator; a form for a
  new login; a frame under sign-in fields with the site's logins; a strong password offered on
  new-password fields, made by the app and fitted to the field's rules; "Save this login?"
  after a sign-in
- ✅ History of generated passwords in the app (sealed per vault on this computer, behind the
  item lock, cleared on demand)
- ✅ Fill while the vault is locked, with Windows Hello for each password (a file only
  Windows Hello opens); the connection survives locking; replay check tolerant of requests
  sent at once
- ✅ Fill one-time codes (a card under the code field, spread over one box per digit; only
  for the login's own site); "Update the saved password?" after signing in with another
  password, the old one kept in the history
- ✅ Extension 0.3: Chrome's own "Offer to save passwords and passkeys" is off while the
  extension's setting leaves saving to Vault (the default; `privacy` permission, for that
  setting only)
- ✅ Passkeys (extension 0.4, format v10): the extension stands in front of a page's
  `navigator.credentials` (top frame, HTTPS), the person chooses in the extension's own window,
  the app makes the passkey (ES256) in the login for that site and username, or signs in with
  one; the site check uses the Public Suffix List. A site with no passkey in Vault, a closed
  app or a security key go to the browser. Listed on the item page, taken out in the editor
  (desktop); listed on the phone; a Passkeys tab (desktop) and filter (phone) list every item
  that keeps one
- ✅ Passkeys in the field's autofill list (conditional mediation): the site's request waits
  in the page, the card under a sign-in field lists the vault's passkeys for the site above
  the logins, a pick signs through the same checks as the passkey window; no passkey for the
  site or a locked vault leave the browser's list. ⬜ checked by hand in a browser
- ✅ Browser login detection uses marked usernames and passwords before field names, excludes
  one-time codes from login field matching, and captures and fills separate groups of loose
  fields. Click and Enter on a native form give way to its submit event after HTML validation.
  Conditional passkey suggestions refresh an already focused field and a choice is tied to
  both the field's offer and the WebAuthn request. ⬜ Use navigation and form changes after
  a submission to distinguish an accepted login from a failed attempt, including on sites
  that use JavaScript, and check the flows in Chrome, Edge and Firefox with a test vault.
- ✅ Passkeys from the phone (M7.5); passkeys and attached files in the protected export
- ✅ Firefox 153+ from the same folder (`background.scripts` beside the service worker, a
  gecko id; the desktop registers a Firefox host manifest with `allowed_extensions` and starts
  as the host from Firefox's arguments). No card in pages there (no IntersectionObserver v2
  to confirm a click was on an uncovered frame): fill and save from the extension's window,
  the toolbar button marks a login waiting to be saved. ⬜ checked by hand; ⬜ a signed `.xpi`
  in the release (Mozilla signs unlisted add-ons; until then a temporary add-on)
- ⬜ Installer that puts the app and the host side by side; store listing
- **Done when:** fills logins on Chromium with confirmation; clickjacking test page fails to leak.

### M6 — Sync 🚧 ([design](spec/SYNC.md))
- ✅ Design: one sealed copy per device on a folder, WebDAV or own server; merge in the core;
  the server optional and blind
- ✅ M6.1 Core: format v7 (writer, tombstones, change times, unlock and item lock revisions,
  devices, item lineage) and `Vault::merge`: items by lineage, both passwords kept on a
  conflict, rollback/fork/other-vault/removed-device copies refused; property test with
  three devices (they converge, no typed password is lost)
- ✅ M6.2 Folder target: `vault sync [FOLDER] [--stop]` in the CLI; Settings → Sync in the
  desktop app (choose a folder, last synced, computers, Sync now, Stop syncing), with a round
  at unlock, a few seconds after each save, every 5 minutes and when the item lock opens
  with edits waiting for it; notices for changes, conflicts, edits waiting for the lock, a
  new master password, refused copies and this computer removed
- ✅ Removing a device from the app (Settings → Sync → Remove) and the CLI (`--remove`)
- ✅ The desktop app watches the sync folder (a round a second after another device's copy
  lands) besides the 5-minute rounds
- ✅ M6.3 `vault-server` (`apps/server`: axum, files on disk, Docker image and Compose,
  Tailscale HTTPS in front, [setup](SERVER.md)): Ed25519-signed requests with time and nonce
  (no password at the server), one-time invites stored as digests, enrollment that proves the
  key, a device writes only its own copy, long-poll for changes, limits per device and per
  failing address. The protocol in `crates/sync-wire`. Clients in `vault-platform`: server
  and WebDAV targets, tags so unchanged copies aren't read again, `http://` only to this
  computer or Tailscale. Desktop: Use a server… / Use WebDAV…, Add a device (QR code and
  `vaultsync:` line), Remove, the server's long-poll while open. CLI: `vault sync --server
  --invite`, `--join`, `--webdav --user`, `--add-device`, `--devices`, `--remove`. End-to-end
  tests: two devices converge through a running server; strangers, replays, altered bodies,
  writing another device's copy, other vaults' keys, used invites are refused
- ✅ M6.3.1 HTTPS of the server's own for a home network (`serve --tls`): a certificate
  authority made on first start, pinned by its SHA-256 in the address (`#pin=`), fetched
  from `/v1/certificate` and checked before anything else is sent; the pin travels in
  `vaultsync:` invites. Tested: wrong or missing pin refused, the pin survives a restart
- ✅ Format v8: three recovery parts in place of the Recovery Key (CRYPTO.md §2.4, §3.6).
  Any two bring back the Secret Key, all three open the vault, one alone nothing; pairwise
  HKDF wraps of a random pair key, no new primitive. A new password or Secret Key keeps them
  working, a new kit makes the old ones useless; v0–v7 vaults keep their Recovery Key until
  a new kit. Kit PDF: a page for the Secret Key and the handwritten password, then one page
  per part (each copies whole). Part C can be hidden in a photo of one's own (PNG, the part
  in its pixels, read back to check). Desktop: recovery with three parts, unlock on a new
  computer with two parts in place of the Secret Key; CLI: `recover`, `kit --new-parts`,
  `part-picture`, a part typed where the Secret Key is asked
- ⬜ M6.6 Cloud drive APIs for the phone (Google Drive and OneDrive app folders, Dropbox),
  once OAuth apps are registered ([viability](spec/SYNC.md#11-onedrive-google-drive-and-dropbox-on-the-phone))
- ✅ M6.4 Phone sync: Settings → Sync on the phone joins the server with the `vaultsync:`
  line from Add a device, then syncs at unlock, after saves, every 5 minutes, on the
  server's news and on demand; tested headless against a running server (a computer's item
  comes in, the phone's goes out). The phone window keeps its own device state in
  `<app dir>/phone`, so it syncs as a device of its own
- ✅ WebDAV on the phone (Settings → Sync → Use WebDAV); the WebDAV target tested end to end
  against a small WebDAV server (authentication, temporary file then MOVE, ETags)
- ✅ Scanning the invite's QR code on the phone with Google's code scanner (start screen,
  Settings → Sync)
- ⬜ On the phone, fetching copies while
  the vault is locked so the merge at unlock needs no network
- ⬜ M6.5 nearby sync over the LAN
- **Done when:** two devices converge; ZK-AE-Tester style malicious-server tests pass.

### M7 — Android 🚧
Plan, screens and security decisions: [MOBILE.md](MOBILE.md).
- ✅ M7.0 Base: `apps/mobile` (vault-mobile) with the phone's screens in Slint (start,
  unlock, the list with search and filters, the item page with the item lock, editor for
  logins and notes, one-time codes, generator, settings), its own controller, a headless
  end-to-end test and off-screen screenshots
  (`cargo run -p vault-mobile --example phone_screens`). Shares the desktop's tokens, widgets
  and icons; `Theme.touch` makes text a step larger and controls 48 px tall
- ✅ The phone opens a vault made on the computer and never makes one: a chosen file
  (`Controller::bring_vault`) replaces the phone's copy only after it opens with the person's
  keys and is no older than what the phone saw; "Bring a newer copy" in Settings
- ✅ The phone app in a browser (`apps/mobile-web`, WebAssembly): the real screens and
  controller on a canvas with a demo vault, to try it on a computer (MOBILE.md §7.1)
- 🚧 M7.1 Runs on a phone: ✅ an APK (`apps/mobile-android`, cargo + Gradle, NDK 30, Slint's
  Android backend) with the system keyboard for secret fields (stand-ins only, MOBILE.md
  §7.2), setup from the sync server on the start screen, the Keystore-backed credential
  store and the system clipboard over JNI; tried on a phone; Back; ⬜ bundled fonts
- ✅ M7.2 Phone storage: the activity's Java side (`VaultActivity`, built into the APK
  by Gradle) with the system's file picker: the start screen opens a
  `.vault` file (offline; sync turned on later) or sets up from the server, "Bring a newer
  copy" takes a file, "Save a copy" saves a backup that is read back and checked; the
  launcher icon, Keystore-backed credential store, sensitive clipboard, "open with" for
  `.vault` files (U40), and `FLAG_SECURE`: MOBILE.md §6.3
- ✅ Changing the master password on the phone (checked against the file, saved, synced)
- ✅ A backup sync place (SYNC.md §5.4): read and written every round with the main one; while
  one is down the round goes on through the other and is tried every minute; the newest copy
  of each device is taken from either, older ones passed over without a false rollback
  warning; the place that comes back gets this device's copy at once. Desktop: Settings →
  Sync → Add a backup server / Remove the backup, warnings when one is down and notices when
  it is back; invites carry the backup's too (`&backup=…&backup_invite=…`), and the phone
  joins both. Tested with two places, one taken down and brought back
- ✅ Confirmed backups on the desktop and the phone: written, read back, compared with the
  vault file and opened with the vault's key (`Vault::check_copy`), deleted when they
  fail
- ✅ Recovery parts work once (CRYPTO.md §3.6): retired after use, a new kit offered at once
  (desktop, CLI); recovery in two steps (the parts checked, then the new password); an eye on
  the master password, Secret Key and parts (parts and key also in boxes, as printed); the
  kit PDF printed with the keys or with empty boxes to fill in by hand, and shorter
- ✅ Phone: Back goes one step back (the app goes to the background only at the top); the
  list's filters fit without scrolling; the doodle backdrop; a launcher icon that fits round
  masks; cards and authenticator items in the editor (an authenticator item named after
  its setup key, also on the desktop, without recovery codes); its own settings file
  (theme, lock, clipboard, backdrop, website icons, generator); website icons, opt-in, with
  the desktop's fetcher and sealed cache (now `vault_platform::website_icons`), for every
  item with a website (a card's is its bank's site; "Icon from" is gone)
- ✅ Generators: at least N capitals, small letters, digits and symbols (Advanced options,
  both apps); on the phone also word case, separator and a digit for passphrases
- ✅ Format v9 (VAULT_FORMAT.md): SSH key items (a new Ed25519 key, or one loaded or pasted;
  the public key and fingerprint read from it, `vault_core::ssh`) and files attached to items
  (5 MiB each, 10 per item, sealed with the item lock); both apps, the JSON export and import
  (type 5); v8 items upgraded on open, older sealed secrets read in either layout
- ✅ Settings in groups (Security, Autofill, Vault, Import and export, Sync, Appearance,
  Updates, About); sync as on a computer (Add a device with a QR code, change the server's
  address, a backup server, the devices, the server's copies and their size, how sync
  works); several vaults with a card on the vault's name; import of another manager's
  export; "Check this password" (strength and leak check); ✅ scanning the invite's QR code;
  ✅ scanning a one-time code's QR code
- ✅ M7.3 Fingerprint unlock (BiometricPrompt Class 3, Keystore/StrongBox, CRYPTO.md
  §3.1.1), and the phone's screen lock too; lock as soon as the app is left,
  screenshots kept out unless allowed; ⬜ the first prompt at start tried on a device
- ✅ The phone's pages rebuilt (2026-11): each page scrolls on its own with a stretch at the
  ends and a thin bar, swiping between the four places, sync and the vaults pages redone,
  "About and updates" with short notes per version, a confirmation sheet before sensitive
  actions, the vault chosen on the unlock screen, an icon per vault
- ✅ Phone items: open the website, notes in Markdown, created and last edited, a card's
  number, CVV and PIN shown and copied, preset line icons (`glyph:<name>` in `icon_url`, with
  their colour and their tile's: `glyph:<name>:<c>:<t>`; the desktop draws and chooses them
  too), previews of attached pictures, text and PDFs, counter-based one-time codes (RFC 4226,
  `otpauth://hotp/`) with Next, website icons that tell an untrusted certificate apart and try
  the bare and `www.` hosts
- ✅ Phone, the round of November 23, 2026:
  - secret fields with a cursor (a tap places it, the text edited there; both apps), a long
    password scrolling inside its field instead of widening the page
  - a stretch past the ends of every page; a held slider keeps the finger from the page
  - Codes: a card dragged either way opens its editor, the seconds next to the pie, the code's
    kind under Advanced options
  - folders: a picker with counts and a way out, the folders under All, folders inside folders
    (`Outer/Inner`), an icon colour
  - icon and tile colours for items and vaults, the choices behind a button
  - the vault renamed on the phone; adding or removing a device, stopping sync, removing the
    backup server or the vault confirmed with the master password; the generator's history
    deleted after a confirmation, with the time of each
  - icons in the page titles, a yellow Add and New, the lock screen higher (clear of Android's
    prompt), the recent apps view without the app's screen, the sync card and "How sync works"
    measured right
  - SSH keys read in every common form, a passphrase asked once and the key kept without it,
    its type kept (both apps)
  - the APK a third of its size (the library stripped and compressed)
- ✅ The round of November 24, 2026 (built and tested):
  - sync: a device removed from the vault can join again, as a new device (a new id per
    vault on each join with an invite, the old one retired from the list); a device listed
    without a copy where the vault syncs now says so; a removed device's copy and key leave
    the backup server too (both apps)
  - phone updates: every server the vault syncs through is asked, the version the server has
    is said (or that it has none), and the servers are asked once after the first sync of an
    unlock; `publish-app` says which data folder it wrote to
  - phone: a rubber-band overscroll that springs back (the timers now start), the Codes page
    (tap or drag left to copy, drag right to edit, hold to reorder, a green-to-red pie),
    password health rebuilt (a ring, filters, tags, the leak watch's switch), the site's icon
    next to the Website field (both apps), recovery with the emergency kit (three parts for a
    new master password and Secret Key, two for a missing Secret Key, each part scanned or
    typed), the vault's doodles under the lock screen's form
  - website icons: a site's wide logo (its name written out) is no icon; the next candidate
    is tried, and such an icon kept by an older version is looked for again
  - the emergency kit PDF: a QR code for the Secret Key and each recovery part (filled kits)
  - desktop Settings in categories (Security, This vault, Sync, Browser extension,
    Appearance, About); the master password, the item lock, the keyfile, the unlock
    protection, joining a server or WebDAV, a backup server, stopping sync, adding or
    removing a device and disconnecting the extension each in a dialog that asks first, with
    the master password where it matters; the extension's switches kept here (saving logins
    from pages, passkeys, a notice for each fill), refused by the app and told to the
    extension; the drawn texture behind the vault as a switch
  - the sync server hardened: uploads read only for an enrolled device, requests in flight
    and their time capped, the device and invite files changed under one lock (no lost
    changes, no invite used twice), an enrolled device's place not taken by a new
    enrollment (409), private file permissions and synced folders, headers no cache keeps,
    SIGTERM handled, the container's limits and logs
  - joining a server without typing `address#pin`: `vault-server invite --address` prints one
    link (address, pin and invite) and its QR code; the apps take the address, the pin and
    the invite in fields of their own, or the link, pasted or scanned
  - a security pass over what reaches the network: the server serves its connections itself
    (headers within 30 seconds, an answer not read for a minute ends the connection, open
    connections and TLS handshakes capped in all and per address), checks an upload's whole
    signature before reading it (the body's SHA-256 sent with the request), counts an IPv6
    /64 as one address, holds copies being sent four at a time, makes a vault's live state
    only for an enrolled device, and takes an admin invite without `--vault` for a new vault
    only; device names can't carry invisible or text-turning characters; each sync target has
    a budget of 64 copy read attempts (including failures) and 256 MiB per round; website
    icons can't be steered into the local network by
    a site's links or redirects (checked at each name lookup); the leak check follows no
    redirect
- ✅ A second round the same day (built and tested; the APK 0.4.1):
  - a monospace font built into both apps (JetBrains Mono, SIL OFL): a shown password, drawn
    one character to a box, no longer runs its letters into each other where the system has
    no such font (every phone)
  - phone: the Secret Key's boxes two groups to a line in bigger boxes (they ran off the
    screen), the scan button under the field; recovery parts scanned or read from the
    picture part C was hidden in; the servers asked for an update after unlock, after Sync
    now and every 10 minutes, a newer version offered in a sheet (Install, or later)
  - desktop: the window draws its own title bar (the system's move, resize, snap and shadow
    kept; minimize, maximize or restore and close with the usual glyphs); the server's and
    the backup server's address changed in a dialog (kept only once the server answers there
    with this vault); showing the kit, issuing new parts and exporting asked in dialogs; an
    eye on every password field; part C saved in a picture is left out of the printed kit
    (its page says it is kept apart, not where); flags in the language pickers (both apps)
- ✅ Phone generator: "Make a strong one" in the editor opens it and Use brings the password
  back, "New login with it", the history of copied passwords (sealed, masked, used ones hidden)
- ✅ M7.4 Autofill Service (exact site or app, a fingerprint or the phone's lock before every
  fill, a strong password suggested, "Save to Vault?" with a drop box while locked);
  ⬜ reported as failing on Android, investigation and device verification tracked in U94
- ✅ M7.5 Passkeys through the Credential Manager (Android 14+, `VaultCredentialService`,
  `PasskeyActivity`, `vault_mobile::passkeys`): sign-in and new passkeys for the browsers
  known by their release certificates (the page's origin, given by Android to the browsers
  listed as privileged) and for apps (their own `android:apk-key-hash:` origin), after a
  fingerprint or the phone's lock; with the vault locked, fingerprint unlock opens the file
  for the request (the passkeys read stay ready for a minute, for that caller only; a passkey
  made is written back only over the very file read). ✅ Android 16 device test in a signed
  native fixture: create, select the account, and verify the sign-in signature. Browser
  coverage is still pending. ⬜ Passwords through the Credential Manager (autofill serves them).
- ✅ Updates of the app from the project's releases on GitHub (the default) or the person's own
  server (`vault-server publish-app`, or the server following the releases), checked against
  the release, installed by Android only when signed like the app; looked for every hour
  while a vault is open (a switch turns it off)
- ✅ M7.6 Sync (M6.4)
- ✅ Brazilian Portuguese: every text of the phone (647, `apps/mobile/translations/`, with the
  desktop's shared widgets), the language from Settings → Appearance or the phone's (the browser's
  in the web preview); `cargo test -p vault-mobile i18n` checks that none is missing
- 🚧 M7.7 Parity with the desktop: ✅ cards, authenticator items, SSH keys, files, Portuguese,
  folders, password health, import, export (master password again, refused while items are
  locked), custom fields (U23), the phone's preset item icons drawn and chosen on the desktop;
  ⬜ a Portuguese word list; ⬜ counter-based codes with Next on the desktop; ⬜ folders inside
  folders shown as a tree on the desktop

### M8 — Advanced ⬜
- Secure sharing (Send-style links, HPKE hybrid X25519 + ML-KEM-768)
- ✅ SSH agent (F9) and the Linux CLI (M12). Linux desktop still needs a local link for the
  extension and platform support for capture and clipboard rules (ROADMAP.md Phase 6).
- The CLI brought level with the apps: SSH keys, attached files, folders, export, health,
  item lock settings

### M9 — Hardening and audit 🚧
- Threat model review, fuzzing campaign, dependency review, external audit, then real use.
- 🚧 Fixes from the internal security audit of 2026-11-25, each with a regression test:
  - Extension: only the form that is sent is read (N-01); a login picked in the frame goes
    into that field's own form, never over `http:` (N-02); "saved" only once the vault file
    is written (N-03); Save acts on the offer its card shows; a passkey is made or signed
    only while the very document that asked still waits, and its window names the page and
    the site; the "Vault offers to save" setting stops capture too; a page's password
    pattern can't stall the worker.
  - Desktop: locked-fill passwords behind the item lock sealed to a Windows Hello key, bound to
    the login's version (PM-03, PM-05); pairing installs the key that was approved (PM-04);
    the generator's result leaves the screen with the item lock (PM-18); a late job result
    restores nothing after a lock or a vault switch (PM-19); a backup only of the file this
    session read; an imported file wiped only if it is the one read.
  - Core and sync: a new item-lock key from another device waits until both keys are open
    here, never leaving a sealed item without its seal (PM-13).
  - Import: website rules narrower than an origin kept, not filled (N-04); duplicates only
    when an entry brings nothing new (N-07); what each export format leaves out is reported
    (`export_report`) and shown in the desktop's and the phone's export dialogs, and the phone
    shows an import's warnings; `.vaultx` carries attachments and passkeys.
  - Phone: `*.` rules over a public suffix fill nothing (N-05); the generator's history
    follows the item lock (PM-01); two recovery parts are retired before the key is kept
    (PM-07); leaving the app locks also while a job holds the vault (PM-08); phone quick unlock
    uses the master password session anchored to the last verified password (PM-09).
  - Android: who receives a login is worked out from the fields (known browsers by
    certificate, https, one web view); app logins bind the package to an Android-verified
    signer lineage, with package-only facets rebound only by an explicit save that shows the
    current signer; saving follows the item lock (PM-02, PM-06); PDF previews from memory,
    wiped over their full length, within a pixel budget (PM-15, PM-16); updates only of this
    app, newer, same certificate; the APK signed with a release key of its own
    (`make-release-key.ps1`, kept outside the repository). ⬜ tried on a device.
  - Server: a listing agrees with an admin's removal (N-06); a removed device's request
    already under way changes nothing (PM-11); admin commands and the server share one lock;
    enrollment tells nothing without a good invite.
  - Sync and CLI: WebDAV over plain http only to this computer (PM-10); folder sync writes
    under fresh names, never through a link (PM-12); recovery parts retired only over the file
    they were checked against (PM-14); `vault rm` asks for the item lock (PM-17); one-time codes
    shown only with `--reveal`, their secret can be typed at a prompt.
  - CI: CodeQL leaves test code out (`.github/codeql/codeql-config.yml`), gitleaks allows
    `Cargo.lock`, Dependabot holds jni at 0.21 until the Android code moves; if-addrs 0.15,
    notify 9, resvg 0.49 and base64 0.23 taken; the code scanning alerts triaged (false
    positives and test code dismissed with their reason).
- Local security review follow-up: authenticated upload admission and remote HTTPS, safe
  vault creation and conditional replacement, recovery that preserves access across
  credential-store failure, and approval for each CLI request. Android saves bind the
  result and any link offer to the submitting invocation. Stable release still needs
  native Windows and Android checks and validation of release protection settings.
- Pending-control remediation covers per-operation CLI proof, enrolled-writer visibility,
  anchored folder sync, retained recovery factors, decoded-size limits, and private staged
  publication. The Installer now checks the Program Files path before registering LocalSystem.
  MCP binds the browser at connection approval and rechecks the same document before submit.
- ✅ Renewing the vault key (CRYPTO.md §3.8, SYNC.md §4.7): a new vault key, Secret Key and
  kit with the master password kept, every item key wrapped again under the new key
  (`Vault::renew_key`), so that an old copy opened with old factors or an old kit no longer
  opens newer copies. Renewed on a computer: the desktop's Emergency kit page ("Renew the vault
  key…") or `vault renew-key`. Other devices tell copies still under a former key from renewed
  ones by their unlock id, and take the new key once with the new Secret Key and the master
  password (`Vault::adopt_key`): desktop Settings → Sync, `vault sync --take-new-key`, the
  phone's Settings → Sync, with no merge conflicts. Side files sealed again, Windows Hello and
  fingerprint unlock turned off; tests in `crates/core/tests/renew.rs`.
- ✅ Releases (`.github/workflows/release.yml`, `CHANGELOG.md`): each version on `main` builds
  the desktop exe, the CLI, the server (Linux x64/arm64, Windows, and its image on ghcr.io),
  the signed and checked APK and the extension, attests every file and publishes
  `v<version>`. The sync server can follow the releases and hand new phone apps to the phones
  (`--app-updates`, `vault-server fetch-app`); the desktop and the phone look for a newer
  release by themselves every hour (About), and the phone installs it from GitHub. Every
  release checks that the phone's library loads on Android (`check-library.ps1`: 0.4.2 and
  0.4.3 closed at start, Skia built with a newer NDK).
- ✅ Exploit protections on Windows: Control Flow Guard in every Windows build
  (`-Ccontrol-flow-guard` in `.cargo/config.toml`, passed on to the C that cc compiles), so the
  tests run under it; the release checks ASLR, DEP and the guard in each exe
  (`apps/desktop/check-exe.ps1`). ⬜ Authenticode signing of the exes.
- 🚧 Workflows that fail less and a key rotation (0.7.0). Done: release.yml builds the APK
  unsigned and signs it in one job, "Sign and publish", the only one with the `release`
  environment (one approval instead of two): `apps/mobile-android/sign-apk.ps1` signs it (with a
  committed proof-of-rotation lineage when there is one) and checks its certificate, its
  lineage and that a phone on the release before takes it; every run tries the same signing
  with throwaway keys, both ways; a `gh` error in the version check fails the run instead of
  skipping the release; a key change sooner than 7 days after the release that carried it is
  warned of. `RELEASE_KEYS` lists the second manifest pair beside the first (0.7.0 is still
  signed by the first primary); the phone takes an update whose signing history holds its own
  certificate (`SignerCheck.java`, tested on a JDK in CI); `tools/release/rotate-apk-key.ps1`
  makes the lineage offline. CI: the phone's resources and Java compiled on every push,
  documentation-only pushes skipped, Rust caches written by main only, the memory test once,
  retries for downloads only; CodeQL on main never cancelled (the Rust analysis hadn't finished
  on main through a day of pushes), its review comments' script tested and tightened
  (dereferences aren't comments, annotations and attributes are passed over); cargo-deny as a
  pinned binary on the repository's toolchain; one cache for the fuzz targets;
  `tools/ci-local.ps1` runs the same checks before a push. Left: 0.7.2 signed by the second keys
  (docs/CODE_SIGNING.md, "The 0.7.0 rotation": the lineage, `RELEASE_CERTIFICATE`, the first
  pair out of `RELEASE_KEYS`, the secrets swapped), at least 7 days after 0.7.0; a device test of
  an update from a 0.7.0 build to a rotated one.

### M10 — Second review: hardening first, then features ⬜

From a review of how other password managers work and how they were attacked (November
2026). Done in this order: every security item before the features; each one with its tests,
committed by area. Items marked (owner) need the maintainer's own accounts or keys.

**Security**
- ✅ S1. Lock when Windows locks the session, switches user, signs out, sleeps or
  hibernates (Settings → Security, on by default): a hidden window on a thread of its own
  hears the session and power messages (`session_watch.rs`) and waits for the lock before
  answering a suspend.
- ✅ S2. DLL loading: `/DEPENDENTLOADFLAG:0x800` in every Windows program and
  `SetDefaultDllDirectories(System32)` first thing in the desktop app and the CLI
  (`process.rs`), so a DLL dropped next to an exe run from Downloads isn't loaded;
  `check-exe.ps1` checks the flag. The C runtime stays a DLL (from System32, so the Visual
  C++ runtime must be installed: a copy beside the exe is ignored now): a static one would
  need Skia built from source, as no static-runtime Skia is published.
- ✅ S3. Process hardening: a process DACL other programs of the same user can't read or
  write memory through (with an OWNER RIGHTS entry), threads closed too (a TLS callback and
  sweeps), the mitigation policies that don't break GPU drivers (image load, extension points
  when no legacy input method needs them, heap termination), crash reports without the heap;
  also in the native-host mode and the CLI (`process.rs`). A child-process test checks that
  another program of the same user can't read the protected process.
- ✅ S4. Emergency kit: the saved PDF holds the Secret Key only; recovery parts each in a
  PDF of its own ("Save A, B and C as separate PDFs", on the Kit page and in onboarding), never two in one
  folder; neither in a folder a cloud copies away (`files::cloud_folder`).
  Both screens can save part C in a PNG. When the option to exclude it is on, the print and
  separate PDFs leave it out and the separate save action names parts A and B.
- ✅ S5. Extension: nothing offered, filled, saved or signed in a sandboxed (opaque-origin)
  document: the scripts compare the document's own origin with its address's, the worker
  ignores a page message whose browser-given origin isn't the tab's, the card shows nothing
  under a "null" ancestor, and passkey requests there stay with the browser. Tested in
  `fill`, `passkeys` and `background` tests.
- ✅ S6. Passkeys: "user verified" only after Windows Hello, the PIN or a fingerprint in that
  operation, as the site's `userVerification` asks (`required` and `preferred` verify when
  there is a way, `required` without one goes to the browser, `discouraged` never asks);
  core, the browser service, the extension and the phone.
- ✅ S7. The docs say only what the code does: what is locked in RAM and what isn't, the
  hibernation file, how far the release pipeline is trusted, the revealed password's Slint
  copy (THREAT_MODEL, ARCHITECTURE).
- ✅ S8. Releases: the Gradle wrapper's download checked against its pinned SHA-256
  (`distributionSha256Sum`); the `release` environment (then `android-release`: the APK's signing key) needs
  the maintainer's approval for each run, admins included, only `main` may use it, and only a
  run that publishes asks for it (the others build with a key made for them), so no push
  alone signs and publishes an APK the phones take within the hour.
- ✅ S9. Revealed passwords, codes and the Secret Key kept out of the accessibility tree: on
  the desktop each such text names what it is instead of its value (item page, notes,
  recovery codes, generator, authenticator, kit); the headless test walks the whole tree for
  the secrets.
- ✅ S10. The browser link: every request and answer sealed with AES-256-GCM under keys
  derived from the connection key, each answer bound to its request (`pairing.rs`
  `seal_request`/`open_request`/`seal_answer`, `link.js` `seal`/`opened`), so a relay put in
  the host's place reads nothing and can't forge answers; connecting by ECDH P-256 with a
  commitment first, an eight-character code (56 letters and digits) both sides show for the
  person to compare before typing the master password (`Offer`, `link.js` `agree`), so the key
  never travels; the host's registration (registry values and manifests) checked while
  the link runs and put back, with a notice. Known-answer vectors computed apart (Node's
  OpenSSL) are checked on both sides. An app older than this answers the new extension "not
  understood", and the extension says to update the app. The older extensions' way (signed
  requests, a key handed over at connecting with a six-digit code typed into the app) ended
  with S25: they are refused, and the code is gone from the app (`Pending::handed_over`,
  `PairingKey::verify`, the dialog's typed code); their tests are refusal tests now. Not done:
  the host checking that its parent process is a browser with a valid Authenticode signature.
  Each browser profile can connect to multiple vaults. The app accepts only keys for the
  active vault, and Settings can revoke each connection separately. Window tokens are scoped
  to a connection and expire on a vault switch. The extension sends multi-step requests
  only to the connection where they began.
  Chrome and Edge start the host through `cmd.exe` (`COMSPEC`, Chromium's
  `launch_context_win.cc`), so the parent is the command prompt and the browser the one above
  it, found by process ids that can be reused; and any program of the same user can start the
  host with a parent of its choosing (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` with a handle to
  the browser), which is the attacker the check is for. It would need new `unsafe` (a
  process snapshot, `WinVerifyTrust`, a list of the browsers' signers kept current) to stop
  no one, while the host is a relay that reads nothing: the sealed link is the defence
  (THREAT_MODEL.md).
- ✅ S11. Keys in memory: a global allocator that wipes every block before freeing it (and
  never grows one in place) in the desktop app, the CLI and the phone app
  (`wiping_alloc.rs`); typed secrets in one area of memory locked in RAM once and left out
  of crash reports (`secure_memory.rs`, where `SecretBuffer` keeps them; it used to unlock
  pages other secrets shared); the vault key, the item guard key, and the Secret Key and
  keyfile the vault was opened with kept encrypted between uses by a `KeyShield` the program
  installs (`vault_core::memory`; `CryptProtectMemory` on Windows, whole 16-byte blocks; none
  on the phone), from the moment each is made or read, and opened only into a wiped copy;
  SHA-1 and SHA-2 wiping their state, and the stack cleared after a key is hashed (its
  checksum, a keyfile's digest, the password KEK) and when the vault locks. Subkeys are
  derived for each use and wiped right after. Not covered: memory the renderer and Windows
  allocate for themselves, and the phone's keys while its vault is open (THREAT_MODEL §3).
- ✅ S12. The Secret Key on Windows kept under a key in the TPM (CRYPTO.md §2.2.1): an
  RSA-2048 key made in the chip per user and vault through NCrypt's Platform Crypto Provider
  (decrypt only, not exportable, no prompt) wraps, with OAEP-SHA-256, a random key that seals
  the Secret Key (`tpm.rs`, `vault_core::kept_key`, `secret_store.rs`). Written, read back and
  compared before it counts; a key kept the older way is moved after the next unlock
  (`settle`), the plain entry deleted only once the new one opened to the same key. Without a
  TPM, DPAPI alone, which Settings → Security says is weaker; a cleared or replaced chip asks
  once for the kit's Secret Key, an error that may pass deletes nothing; entries no longer
  roam with a domain profile. The desktop app and the CLI use it. The apps' tests use a
  stand-in chip (`MemoryChip`); the TPM's own tests an ephemeral key and a named one they
  delete (skipped in CI and without a TPM); the CLI's end-to-end test and the memory test go
  through the real chip, their keys removed with the vault's.
  Measured on a firmware TPM: the key made in 1.4–5 s once (off the UI thread), the Secret
  Key unwrapped in about 65 ms at each unlock (up to 0.9 s while the chip is still busy after
  making a key). The TPM takes only zero-terminated OAEP labels of up to about 34 bytes.
  Later: that unwrap moved into the unlock's job, off the UI thread; Windows Hello asked for
  the Secret Key too, as an option.
- ✅ S13. Android: Android 12 at least (`minSdk 31`, the native library built for it too).
  Other apps' overlays hidden over every window of the app (`setHideOverlayWindows`,
  `Shield.java`), and Android 12 blocks taps through another app's window by itself: the
  app's screen is one NativeActivity surface, whose touches skip Android's views, so
  `filterTouchesWhenObscured` can't apply (a Slint patch would be needed for that, and isn't
  with the overlays hidden); accessibility tools only on Android 14
  (`setAccessibilityDataSensitive`); no task affinity (`taskAffinity=""`; StrandHogg 2 fixed
  in every Android the app installs on); nothing in cloud backup or a copy to a new phone
  (`data_extraction_rules.xml`, every domain). `check-manifest.ps1` checks the built APK's
  merged manifest in `build.ps1` and the release: those protections, the permissions listed
  and no exported part but those meant to be. ⬜ Tried on a device (an overlay app over the
  unlock screen, `bmgr backupnow`).
- 🚧 S14. Tests: memory searched for secrets after a lock, a hostile sync target and server,
  more fuzz targets run on a schedule. Done: the memory test (`apps/desktop/tests/memory.rs`,
  a step of its own in CI): a running copy of the app opens a vault with a keyfile, shows a
  guarded item's password and hides it, shows the kit and hides it, and locks; its whole
  memory is read from outside at each of these moments. The master password, the Secret
  Key's bytes, the keyfile and the vault and guard keys may never be found in the clear, the
  Secret Key's text only while the kit shows it, the item's password only while it is shown,
  and after the lock no 16-byte piece of anything. Before S11 it found the revealed password
  in two dozen places of the heap and the keys on the stack.
  Done: a hostile sync place, from the device's side (SYNC.md §9, THREAT_MODEL §2.1). The
  copies (`crates/core/tests/hostile_copies.rs`: every byte altered, every length cut,
  garbage, another vault's, rollbacks, forks, another device's name, a removed device's, an
  old copy never seen past), the round (`crates/platform/tests/hostile_sync.rs`: a lying
  backup or main place, a target listing what it likes), the HTTP targets against a hostile
  server written in the test (`crates/platform/src/sync/hostile.rs`: lying listings, answers
  that don't fit, redirects, plain `http://` elsewhere, answers that never end or never stop,
  an invite that isn't one, a long-poll that doesn't wait, WebDAV listings that disagree with
  their files, writes that fail half-way), and the whole round through `vault sync` with the
  vault file compared byte for byte (`apps/cli/tests/cli.rs`: a hostile folder, the real
  `vault-server` with its store altered, a lying server) and the desktop's notices. Fixed on
  the way: a copy found under another device's name was merged as its writer's (now refused,
  `Vault::merge_from`, `WrongWriter`, as §4.1 always said); a server answering every long-poll
  at once had the apps ask it again without a pause (now at most once a second); an invite a
  server handed back was shown whatever it was (now only 32 hex).
  Done: fuzzing on a schedule (`fuzz/`, `.github/workflows/fuzz.yml`): seven new targets
  (`sync_copy`, `sync_requests`, `sync_answers`, `browser_link`, `extension_zip`, `otpauth`,
  `part_picture`) beside `vault_file`, `import` and `invite_link`, each run five minutes a day
  on Linux with AddressSanitizer and debug assertions, seeded from `fuzz/seeds/` and the test
  vaults. Found and fixed: a picture said to hold part C whose header named a huge size made
  the app allocate it (over 100 GB) and stop; refused at the header now.
  Done: the copies a round couldn't use, named (SYNC.md §8): the phone says when it refuses
  one, as the desktop did, and both say when a copy couldn't be read, each once, with the
  device's name; Settings → Sync shows under that device why and since when until a copy from
  it is used again (`sync::CopyProblems`, one entry per device, the item lock's and another
  vault key's said apart). Still to do: the same reading of the release exe's memory by hand
  (the renderer and UI Automation, which the test's backend doesn't have).
- 🚧 S15. A signed release manifest every updater checks, and the groundwork for Authenticode
  signing through the SignPath Foundation. Done: every release holds `manifest.json` (each
  file's name, size and SHA-256, the commit, the APK's certificate) and its signature in
  minisign's format (CRYPTO.md §9), made in the release workflow by a job that gets the manifest
  key only after the maintainer's approval (the `release` environment) and checks the
  signature with the apps' own code and keys before anything is published (`tools/release`,
  `vault-release`; keys made by `tools/release/make-manifest-keys.ps1`: a primary in the
  environment, a backup that stays on the maintainer's computer). The desktop app, the phone
  and the sync server take a release only with that signature, by one of the keys they
  carry (`RELEASE_KEYS`, pinned by id in a test), the manifest's version, its signed comment
  and the release's tag all agreeing, and never a version not newer than the one installed (a
  desktop that told of a version doesn't show an older one); the phone's package and the
  extension's zip only at the size and SHA-256 the manifest lists. A sync server keeps the
  manifest and its signature with the phone app (`publish-app --manifest`, `--app-updates`)
  and the phone checks them itself, refusing an update without them. Every Windows program
  carries the same version information (`apps/windows-version-info.rs`), checked by
  `check-exe.ps1 -Version` in the release, which has an `-Authenticode` check ready (SignPath
  Foundation's signature). The update check is told on each app's first screen with its switch.
  docs/CODE_SIGNING.md (signing policy, roles, SignPath's attribution) and docs/PRIVACY.md (what
  each app sends). Waiting for the maintainer: the real manifest keys (the stand-ins in
  `RELEASE_KEYS` replaced, the primary put in the environment with `-SetSecrets`, the public
  keys in CODE_SIGNING.md), immutable releases turned on, the SignPath Foundation's
  application, then its signing step in release.yml and `-Authenticode` turned on.
- ✅ S16. A warning when a vault password is pasted or sent on a site that isn't its own: a
  password pasted into a password field, or sent from a sign-in form, goes to the app
  (`elsewhere`) only to be compared with the other sites' logins outside the item lock, and is
  kept nowhere; the answer is that site's name at most (none for the page's own owner, a page
  whose owner has a login behind the item lock, or fewer than six characters). The frame says
  "This password is for …" under the field (Remove it / Keep it) or "You sent the password of
  …" in the corner, and no save is offered for it; Firefox marks the toolbar button and the
  window says it. Settings → Browser extension, "Warn when a page isn't the site a password
  belongs to", on by default (off: the request is refused, the answers say `warns: false`, and
  the extension reads nothing for it). Tests: `vault-browser` service, the desktop's headless
  test, the extension's `background` and `fields` tests.
- ✅ S17. The Secret Key, the recovery parts and the older Recovery Key refused in any page, no
  exception: `kit.js` in every https document, frames too, at `document_start`, recognises their
  printed shape (prefix, Crockford Base32 groups, the zero padding bits; lower case, aliases,
  spaces or no separators) and stops a paste or drop before the page's listeners, takes one
  typed by hand out of the field, and the corner says why. The app checks the same shape in
  whatever a page sends (`vault_browser::kit`) and never saves, compares or keeps one (also
  while locked). Test keys with real checksums shared by `crates/browser/tests/kit.rs` and
  `apps/extension/test/kit.test.mjs`.
- ✅ S18. What a stolen pairing reaches (format v11, THREAT_MODEL §3): an item kept out of the
  browser (`no_browser`, the editor's "Keep out of the browser"), a folder kept out or kept to
  the browser connected now (`FolderBrowser`, the folder dialog; the pairing's id, CRYPTO.md
  §3.9), the extension's window listing only the open site's logins unless the person lets it
  list the whole vault (Settings → Browser extension, off by default; `vault` names the page).
  `vault_browser::service` reads every login through `Vault::reaches_browser`, the
  locked-fill file leaves them out, and items in the trash, archived or templates never reach
  the browser.
- ✅ S19. The one-factor floor: 10^14 guesses by zxcvbn (`vault_core::health::
  ONE_FACTOR_MIN_GUESSES_LOG10`, the arithmetic in CRYPTO.md §3.3.1). A protected export's
  password below it is refused (`sealed_export::seal`, and before the slow work in each app),
  with "Use a generated passphrase" (six EFF words, shown); a KDBX export will use the same
  check. A new master password (onboarding, recovery, Settings; the phone's sheet and recovery;
  `vault init`, `passwd`, `recover`) or item lock password below it is warned about and kept
  only if the person says so; a new master password can be checked against known breaches
  first (a box, off by default; `--check-leaks`), with the leak check's k-anonymous query.
  Desktop `controller/passwords.rs` and `ui/review.slint`, phone `controller/passwords.rs`.
  The new vault's suggested master password comes from the generator's compact options (the
  same as a new login's, folded under the suggestion), words first, and never one below the
  floor: the words or the length grow until it holds (the phone never makes a vault).
- ✅ S20. Unlock attempts (`vault_core::attempts`): failed tries counted per vault in the device
  state (`device.rs`; the phone's `prefs.rs`), surviving a restart; from the fifth in a row a
  wait of 30 s doubling up to 15 min, counted down on the unlock screen and enforced in the
  controller and the CLI; timed by the wall clock (set back: the wait starts again) and the
  time since the device started (`device::uptime_seconds`), whichever says less time passed;
  told once at the next right unlock ("5 failed tries … since …"). The phone may remove its
  copy after 10 failures, only for a vault that syncs, off by default. The honest limit (an
  offline copy never meets the counter) is in THREAT_MODEL.md.
- ✅ S21. A warning for a domain that looks like a saved site, from the vault's own sites,
  offline (`vault_browser::lookalike`): registrable domains compared by skeleton (accents off,
  look-alike letters of other scripts, `0`/`1`, `rn`/`vv`), one or two edits for names of five
  letters or more, the same name under a mistyped or a hosting company's suffix, the saved
  site in the page's name or subdomains; never for a saved site's own owner. A page with no
  login of its own gets "Check the address" under its first sign-in field and in the
  extension's window, and the save card says it; the locked app answers it too. Hosts that mix
  scripts (or are all Latin-looking letters of another script) are shown in punycode. Tested
  with a table of lookalikes and of ordinary other sites that must not warn.
- ✅ S22. Android autofill against the AutoFail cases (USENIX Security 2026): a "null"
  domain (a sandboxed frame, an opaque origin) is nobody's site; a form in a frame of another
  site than the page around it (`autofill::same_site`, the registrable domain) gets no offer
  and saves nothing; the fields filled are only those of the origin the login is for (already
  so: one form per origin). The account oracle doesn't apply: an app that isn't a known
  browser sees only its own logins, and a locked vault offers the same single line to every
  app. Within one origin all of a page's fields are one form, which crosses no boundary (the
  page reads them all anyway). ⬜ Tried on a device with the paper's test pages.
- ✅ S23. Android's keyboard learns nothing typed in the vault's fields: every text field asks
  it not to (`IME_FLAG_NO_PERSONALIZED_LEARNING`), through Slint's Android backend built from
  `vendor/` with that one line added (Slint's Java side has no way to set it), a test failing
  when a Slint update leaves the copy unused (`vendor/update-slint-android.ps1` makes it
  again). ⬜ Tried on a device (Gboard's incognito mark in a note and the search).
- ✅ S24. The extension frame's address changes each session: `"use_dynamic_url": true` on
  `inline.html` (the only web-accessible resource), its address made only with
  `chrome.runtime.getURL`, so the frame's `src` carries no fixed id and a page can't probe
  `chrome-extension://<id>/inline.html` to learn that Vault is installed. Chrome (130 and
  later) serves the session's address from the extension's own (a redirect, Chromium's
  `extension_protocols.cc`), so the worker knows the frame by either (`isFrameUrl`, tested),
  and the card moving above its field loads the frame again (its click check starts over).
  Firefox has no such key (its manifest schema lists it as an unknown property: a warning on
  `about:debugging`, nothing else); its `moz-extension://` address is already a random id per
  profile, and it draws no frame in pages. ⬜ Tried in a real Chrome (the card under a field,
  moved above it, the save card).
- ✅ S25. Versions. (a) The extension names its version (its manifest's) when it connects
  (`pair`) and inside every sealed request (`{"version","request"}`, `protocol::asked`, the
  request passed on as it came); the app connects and answers only one of
  `MIN_EXTENSION_VERSION` or later and refuses any other with `outdated_extension` (sealed to
  the connected extension, with the version the app carries so a copy in its folder reloads
  into it; plain for connecting and for the old signed requests), and says so once a run in a
  notice. The extension's window says *Update the extension* and how (Settings → Browser
  extension → Add to a browser). The floor is 0.4.7: the sealed link isn't in a release yet
  and carries 0.4.7 until the next release raises every app's version, and every released
  extension up to 0.4.7 names no version, so it is refused whatever the floor; raise it when
  a release fixes a fault in the extension. (b) The device state keeps, for each vault, the
  newest version of the apps that opened it on this computer (`DeviceState::note_version`,
  never lowered; the desktop app and the CLI share it, released at one version); an older
  one opens the vault all the same and says so, every time: the desktop app in a notice after
  the unlock, the CLI on stderr, with how to get the newest. The phone: Android refuses a
  lower `versionCode` over the installed app (docs/MOBILE.md), nothing to build.
- ✅ S26. A local security log, sealed on this device (`vault_platform::security_log`,
  CRYPTO.md §3.11, THREAT_MODEL §3): unlocks and failed unlocks (master password, Windows
  Hello or fingerprint, the kit's parts), each use through the browser extension (site, item
  title, what was given: fill, copy, code, passkey, a password shown, a login saved or
  changed; while locked too), Android's autofill and passkeys on the phone, exports, the kit
  shown, saved or printed (desktop), devices joined or removed (also those a sync round brings),
  the vault key renewed or taken, the master password changed. Each entry is sealed to a key
  pair whose private half is sealed under the vault key (the drop box's construction): the
  locked app writes, only the open vault reads; no secret in it. 500 entries at most; a file
  that doesn't open, or whose key was swapped, starts again with a line saying so; clearing
  leaves one line. Settings → Security → Security log on the desktop (newest first, "Show
  older", "Clear the log…") and Settings, Security on the phone. Not in the CLI.
- ✅ S27. The master password typed on a secure desktop (Windows; Settings → Security →
  Master password, off by default): the unlock screen's "Type it on a secure desktop" makes a
  desktop of its own, switches to it and asks in a native window (`vault_platform::
  secure_desktop`), each `WM_CHAR` into a `SecretBuffer`, only dots drawn; Enter unlocks,
  Escape or two minutes go back, the switch back done by a guard whatever ends the prompt.
  What it stops and doesn't, accessibility, several screens and getting back:
  THREAT_MODEL §3. Tested: the typing and the window on a desktop of its own that isn't shown
  (keys sent to it). ⬜ Tried by hand: the switch itself, the app killed while it shows, two
  screens.
- ✅ S28. Tabs driven by an AI agent get no offers in the page, only the extension's window:
  while the browser says a program drives it (`navigator.webdriver`, read in the isolated
  world) or the person turns on "An AI agent or a program is using this browser" in the
  extension's Settings (`vaultAgent` in `chrome.storage.local`: the content scripts read it
  there, and a browser an agent drives is usually one kept for it, so it stays until turned
  off), nothing is drawn in pages: no card under fields, no save card, no warning, no passkeys
  in a field's suggestions (`agent.js`, loaded before `passkeys.js`, `content.js` and
  `inline.js`). The window fills, saves and copies with its checks; the toolbar button marks
  what waits; Vault's passkey window still answers. Unknown until read counts as on; turned
  on, the cards on screen go; the frame refuses clicks and the worker answers no frame too.
  No other standard signal of agentic browsing was found (Chrome sets `webdriver` for
  `--enable-automation`, headless, `--remote-debugging-pipe` and `--remote-debugging-port=0`
  only; agentic browsers and `chrome.debugger` set nothing; user-agent strings are not
  used). Tests in `fields.test.mjs`, `background.test.mjs`, `passkeys.test.mjs`.
- ✅ S29. The extension asks every time: by default every password, one-time code, fill,
  copy and passkey the extension uses asks for Windows Hello (the item lock's key, or the
  vault's quick unlock key) or the item lock's PIN or password in that request, with no grace
  period; Settings says when nothing here can ask. The extension's Lock button, and one-time
  codes shown in its window (`reveal` with `what: "code"`), with the redesigned window.
- ✅ S30. Emergency kit page: the Secret Key and the recovery parts drawn as dots until
  "Show the keys for 15 seconds"; the actions grouped (print; keep a copy in a file; change
  the keys), each with a line saying what it does; the pairing code shown one character per
  box.
- ✅ S31. The phone asks every time: by default every password, one-time code, card number or
  security code, secure note, attached file, the editor and the generator's history asks
  Android's own prompt (fingerprint, face or screen lock) in that action, with no grace
  period (Settings → Security, "Ask for the fingerprint or screen lock every time";
  `System::check_person`, `controller/each_use.rs`). One-time codes are dots with an eye (item
  page, and each row of the Codes page): shown after the check until that code runs out, then
  dots again. A phone with no screen lock asks the item lock's PIN or password instead, or
  shows nothing, and Settings says so; the item lock asks once per action, never twice.
  Headless tests: on by default, each use asks again, a refusal shows and copies nothing, a
  code back to dots once it runs out or the item is left, the Codes page per row, off asks
  nothing, no screen lock with and without an item PIN.
- ✅ S32. The emergency kit's PDFs protected by a password (CRYPTO.md §3.10): "Save as PDF",
  separate parts (Kit page and onboarding), the viewer fallback's filled temporary PDF, and
  `vault kit --pdf` are encrypted with the PDF standard security handler, revision 6 (AES-256;
  `kit_pdf/protect.rs`, by hand on `aes`, `cbc` and `sha2`); saved files are read back before
  they are called done. The password is four EFF words, derived, never stored or printed
  (`Vault::kit_pdf_password`: `subkey("kit-pdf")`, the Secret Key and the kit's id), opening
  with or without the spaces; the Kit page shows it next to the save actions (dots
  until shown for 15 seconds, Copy), and the keys and the password wait for the item lock's
  check when one is in use; `vault kit --pdf-password` shows it alone. Known-answer vectors
  computed apart (Python's `cryptography` for the password, pypdf's revision 6 code for the
  hash and the dictionary, `cryptography`'s AES-CBC for a string), and the files opened by
  pypdf, qpdf (pikepdf) and PDFium (pypdfium2) with either spelling, a wrong password refused.

**Features** (F2, F7 and F8 change the file format: one format version for the three)
- ✅ F1. Settings → Security → "Also ask for it the first time after the app starts" (with
  Windows Hello on): the first unlock of each vault after a start takes the master password, and
  Windows Hello only after that (`master_at_start`, the lock screen says why).
- ✅ F2. Trash (format v11): Delete puts an item in the trash (`trashed_at`), restorable for 30
  days, then deleted for good on the next save; "Delete for good" from the trash. A deletion's
  tombstone names the versions it removed (SYNC.md §4.2), so a restore or an edit elsewhere
  survives it whatever the clocks; of a trashed and an untrashed version, the untrashed wins
  (§4.3). Desktop: the Trash list, Restore and Delete for good; phone: the Trash filter.
- ✅ F3. Health without the network: tiles for websites saved with `http://` (this computer's
  own addresses aside), sites that offer one-time codes the login doesn't keep, and sites that
  take passkeys the login has none of, with each site's "How to turn it on" page
  (`health::Advice`, `vault_core::site_lists`: lists bundled from 2FA Directory and Passkeys
  Directory, refreshed by hand with `tools/site-lists/update.ps1`; never fetched by the apps).
  Expiring cards and expiry dates were there already.
- ✅ F4. Username generator: Generate next to the editor's username, with two words (and four
  digits), the person's email with a tag after a `+`, or a random name at their own catch-all
  domain (`generator::generate_username`; the choices kept with the generator's).
- ✅ F5. Cards filled in the browser (`cards`, `card_fill`): payment fields found by `cc-*`
  autofill marks and common names (`card-fill.js`, `fields.js`), the vault's cards offered
  under a payment field and in the extension's window (brand, last four, holder, expiry;
  never a number), each fill through the item lock and the per-use check, typed field by
  field (expiry joined or split, selects, two or four digits as the field shows). Frames: the
  page's own origin fills; a frame of another site (a payment provider's) only once the person
  approved that frame's site for the page's site, in the card (click check) or the window,
  kept by the app with the site's rules (`card_frames`, F16) and shown in Settings; a frame of
  a site not approved is named, never filled; sandboxed documents get nothing (`cards.js`,
  S22's rule on the extension side). Addresses: an address field (autocomplete's address
  tokens, or named like a street, city or postal code; a name, email or phone alone is not)
  gets the vault's identities (F7) under it and in the window (`identities`,
  `identity_fill`: the name, email, phone, address, city, region, postal code, country and
  company, never a document number), typed into the page's own top document only
  (`address-fill.js`; no frame of another site), through the item lock and the per-use
  check; never-fill rules hold for them too. ⬜ Tried in a real Chrome on a checkout with an
  embedded provider's frame, and on an address form.
- ⬜ F6. Unlock with a hardware key (challenge-response, or FIDO2 `hmac-secret`).
  Designed (CRYPTO.md §3.13): FIDO2 `hmac-secret` through Windows' `webauthn.dll`, each
  enrolled key wrapping one hardware factor that joins the password slot's KEK, recovery
  unchanged. Done without the format: the slot's sealing and the factor's key
  (`vault_core::hardware_key`, a known-answer HKDF vector computed apart), the `HardwareKey`
  trait with a stand-in and the API version check (`vault_platform::hardware_key`). Still to
  do: the header's fields (a format version: slot kinds, the enrolled keys, the factor
  sealed under the vault key), the two `webauthn.dll` calls tried with a real key, the
  unlock and Settings screens, the CLI and the phone.
- ✅ F7. Identity items (`ItemKind::Identity`, details as fields with fixed names,
  `vault_core::identity`, document numbers hidden; JSON import and export as the common
  layout's identities) and templates (`template`: listed apart, never filled, "New item from
  it" with no secrets, `ItemData::from_template`). Phone: identities show as items; templates
  and archived items stay on the desktop.
- ✅ F8. Tags (searched, `#tag` too) and an expiry date on items; Password health lists what
  expires within 30 days (`HealthReport::expiring`, under Expiring).
- ✅ F9. SSH agent, with approval for each use: Settings → Security (off by default); OpenSSH's
  agent protocol on `\\.\pipe\openssh-ssh-agent` or, when Windows' agent holds it, a pipe of
  its own with the `SSH_AUTH_SOCK` line to copy (`vault_platform::ssh_agent`, its access list
  the user's alone); the vault's SSH keys listed while open, every signature approved in a
  dialog naming the key, the program and its parent, and what it is for (sign-in user or
  SSHSIG namespace), "don't ask again" 5 minutes for one key and program, the item lock
  respected, everything refused at the lock, each signature in the security log
  (`controller/ssh_agent.rs`); signatures by
  `vault_core::ssh::agent_sign` (Ed25519, ECDSA P-256/P-384, RSA SHA-256/512; SHA-1 refused).
  Tests: each signature checked by its crate's verifier, the protocol cut anywhere, the real
  pipe with two test clients, the app's whole flow headless.
- ✅ F10. Credential Exchange Format (CXF) import and export. CXF 1.0, the FIDO Alliance's
  Proposed Standard of 14 August 2025 (`vault_import::cxf`): basic-auth, passkeys (PKCS#8),
  TOTP, notes, cards, SSH keys (PKCS#8, `vault_core::ssh::pkcs8_der`) and custom fields onto
  items, collections onto folders; addresses, identity documents, passports, names, Wi-Fi and
  API keys as fields of a note (identity items once F7 lands), files, links and unknown kinds
  counted in the review. The export carries passkeys with their keys (counted as readable in
  the export dialog), leaves files and earlier passwords out (counted). Desktop: Export →
  "Credential Exchange (CXF), not encrypted"; Import detects it. Still to do: the Credential
  Exchange Protocol (app to app, HPKE), when platforms offer it to third-party apps.
- ✅ F11. Auto-type into programs outside the browser: the item page's Auto-type and the
  right-click menu type username, Tab, password and Enter (`SendInput`, Unicode characters)
  into the window behind the app after its title and a 3-second countdown, only while that
  window (same handle, program and title) has the keyboard, never into the app's own, not
  with Ctrl, Alt, Shift or Win held; a locked login types nothing, the lock cancels it; each
  one in the security log with the window's title (`vault_platform::autotype`,
  `controller/autotype.rs`). Limits in THREAT_MODEL §3.
- ⬜ F12. Distribution: the extension in the stores, an installer, the desktop updating itself.
  Done: the desktop app writes the extension into a folder of its own
  (`vault_platform::extension_folder`): by default the newest GitHub release's zip, taken with
  the app's own updates when its SHA-256 is the one the release list gives and read strictly
  (`vault_platform::extension_source`), or the copy built into the exe (`build.rs`) when that is
  newer or nothing was downloaded; or a folder of the person's instead. Settings → Browser
  extension → Add to a browser offers the installed browsers with their icons (the default one
  first), starts the chosen one on its extensions page with the folder's path copied, and shows
  the steps (Developer mode and Load unpacked; Firefox: a temporary add-on), and says which
  source is in use. The folder is written again when a new version of the app starts and when
  a newer release is taken, and checked while the browser link runs (a file another program
  changed is put back, notice 97; one it can't put right on two checks in a row, notice 98; a
  release that doesn't check out, notice 99); the answers to `status` and `logins` name the
  version in use, and an extension loaded from that folder reloads itself into it at its next
  request (`apps/extension/update.js`, once per version; it waits while a save or a window is
  open).
  Still to do (owner): publishing on the Chrome Web Store, Edge Add-ons and addons.mozilla.org
  (no browser lets a program add an off-store extension by itself on a normal Windows
  computer, and Firefox keeps only signed add-ons past a restart), then the store's own
  updates; an installer.
  Done too: the desktop app replacing itself (`vault_platform::self_update`): a newer release
  found by the hourly look (or Check for updates) downloads its `vault-desktop.exe` in the
  background, checks it against the signed manifest (size and SHA-256), renames the running
  program aside and puts the new one in its place, with a rollback; the title bar's update
  button and Settings → About show each step (manifest, download with MB and %, SHA-256,
  install) and what failed; then "Version X is installed. Restart now?" (Restart locks the
  vault, starts the new program, which waits for this one to end, and quits; Later leaves it
  to the next start). Settings → About → "Install updates by itself" (on by default); off, the
  version is only told and Install now does the same. A folder that can't be written is told
  and the release page opens.
- ⬜ F13. Sharing and emergency access. The design is written (`docs/spec/SHARING.md`): sharing
  cards checked by safety words, shared folders as small vaults of their own signed by their
  owner and editors, emergency access split between the contact and the person's own sync
  server, which keeps the waiting time, and sealed notes. Its four steps are still to build.
- ⬜ F14. Passkey provider for Windows 11. Designed (ARCHITECTURE.md §5.2): the plugin
  passkey manager API, what it needs (package identity, a COM server, Windows' credential
  list), what is reused (`vault_core::passkey`, the Android provider's flow) and the risks;
  no code until it can be tried on Windows 11.
- 🚧 F15. Desktop on Linux and macOS, and the CLI level with the apps. The Linux CLI and its
  own milestone are done (M12). Feature parity with the apps remains open (M8).
- ✅ F16. Per-site rules: never offer to save, never show the card, never fill, no passkeys
  (`vault_browser::rules`), for a host and the hosts under it, the most specific winning.
  Kept per device in `state.json` (`device::SiteRule`), not in the vault: no format change in
  this batch, so they don't sync (a later format version can carry them). The app refuses what
  they forbid before answering, locked or not (`site_rule`), and names the rule in its
  `logins` answer so the extension offers nothing it forbids. Set in Settings → Browser
  extension → Site rules and from the extension's window for the site in front (`site_rule`,
  told in the app).
- ✅ F17. More lock triggers: Settings → Security locks when the window goes to the
  notification area (off by default) and hides a shown password when another window takes the
  focus (on); how many days Windows Hello opens the vault before the master password is asked
  (1 to 30, 14 by default); `vault-desktop --lock` locks the running copy and starts nothing
  (`single_instance::ask_to_lock`); a shortcut from any program locks (F26); the extension's
  Lock was there already.
- ✅ F18. The save card and the editor warn of a reused or leaked new password: reuse from the
  vault's open logins (counts only), leaks through the leak check's k-anonymous range query
  only while the leak watch is on, off the UI thread, each prefix's answer kept a few minutes
  (`controller/weigh.rs`, `weigh`). The editor weighs leaks once typing pauses.
- ✅ F19. Help changing a password: *Change password* among a login's buttons (Edit, Change
  password, Delete) makes a strong password for it and opens the site's page from the
  `password-manager-resources` list (sites that don't answer the standard address), else its
  `/.well-known/change-password` (always https). The browser extension, asked for a suggestion on a
  new-password field of that login's site, gets that very password when it fits the field
  (`controller/change.rs`, in memory only, 30 minutes at most, gone at the lock), and its
  update card saves it after the form is sent. *Change on the site* on health warnings opens
  the same page. The list's password rules feed the generator for a field that says none
  (`password_rules`).
- ✅ A yes/no question (no master password) before what takes a secret away: a login's saved
  password replaced in the editor, a passkey removed (in the editor, or because its site said
  it is gone), an attached file or a hidden field with a value removed, a password history
  or the generator's history cleared (`controller/confirm.rs`). The lists are pinned in
  `crates/browser/data/password-manager-resources/` (MIT, notice kept, commit named in its
  README), compiled in, never fetched (`vault_browser::resources`).
- ✅ F20. Authenticator: five-character codes (`encoder=steam` or `otpauth://steam/`, the
  platform's name only where the person reads it), import from other authenticator apps
  (`otpauth-migration://` transfer payloads, `otpauth://` link lists and the common apps' JSON
  exports, encrypted ones refused with how to make a plain one; `vault_import::authenticator`),
  and on the desktop a QR code read from a picture file (Authenticator → From a QR picture…,
  `rqrr`): a site's key opens a new code item, a transfer code goes to the import review.
  Still to do: the phone's own QR scanner for transfer codes; picking five-character codes in
  the editor (they come from links and imports today).
- ✅ F21. The whole item's history: every change to an item's contents keeps the version it
  replaces (`ItemData::versions`, up to the history limit, sealed with its secrets under the
  item lock), merged so that neither device's edit is lost (SYNC.md §4.3); the item page lists
  them with Restore (`Vault::restore_version`).
- ✅ F22. Archived items: out of search, filling, the authenticator and health, not deleted;
  the Archive list on the desktop.
- ✅ F23. The WebAuthn Signal API: `signalUnknownCredential`, `signalAllAcceptedCredentials`
  and `signalCurrentUserDetails` are wrapped in the page's world (the browser's own handler
  still called), relayed and bounded (`signals.js`, 10 a minute per tab), and the app notes
  them on the matching passkeys of the site the page may speak for (`passkey_signal`). The
  item page says what the site said under the passkey, with *Remove it* / *Use this name* and
  *Keep as it is*; nothing changes by itself. Notes live in memory while the app runs.
- ✅ Website icons in the extension's window from the app's sealed cache (`icons`), only while
  Website icons is on; the extension fetches nothing (the window's policy takes `data:`
  images).
- ✅ F24. A password in large type: Large type on the item page opens a dialog with each
  character in a numbered box of its own, digits and symbols coloured apart from letters and a
  space shown as ␣ (`LargeTypeDialog`). It closes with the reveal's countdown, Escape or Close,
  and its characters stay out of the accessibility tree like the revealed password.
- ✅ F25. Password health lists the settings weaker than suggested (a long auto-lock or
  clipboard, not locking with Windows, no item lock, no update checks, the extension filling
  without asking or listing the whole vault, a long Windows Hello interval), each with Change
  and Ignore; and any warning can be ignored, kept for each vault on this computer in a file
  sealed with the vault key (`controller/health_ignored.rs`), listed apart with Don't ignore.
- ✅ F26. Shortcuts from any program, chosen in Settings → Appearance: the vault's search
  (Ctrl+Shift+Space by default, or Ctrl+Alt+Space, or off) and its lock (off by default,
  Ctrl+Alt+L or Ctrl+Shift+L), a combination another program holds said so
  (`vault_platform::hotkeys`). Still to do: copying or typing from the quick search without
  the window.
- ✅ F27. Export as KDBX 4 (`vault_import::export_kdbx`, CRYPTO.md §3.12): the `keepass`
  crate, ChaCha20 and Argon2id 256 MiB / 3 passes / 4 lanes, a password of the person's (12
  characters at least) and optionally a keyfile; every item whole in KeePassXC's places
  (`KP2A_URL_n`, `otp`, `KPEX_PASSKEY_*`, attachments, history) and the rest in `vault.item`.
  Round trip tested against the importer, and opened by KeePassXC 2.7's CLI. Desktop only for
  now (Export → KeePass database); the phone's export keeps its three formats.
- ✅ F28. More import sources: other managers' JSON shapes (vaults of typed items, items of
  labelled fields, records with typed custom fields), more CSV columns (password and URL
  aliases, more websites in one cell, tags, created and modified dates, card columns), the
  KeePass reader's passkeys, files, extra websites and history, each tested with constructed
  rows. Not read: zip exports (a manager's `.1pux`, a zip of CSVs: unzip first), headerless
  CSVs, XML exports.
- ✅ F29. CLI automation through the open app: `vault run` (variables set to
  `vault://item/field` hold the secrets), `vault inject` (a template's
  `{{ vault://item/field }}`) and `vault git-credential` (git's helper, https only). The command
  never opens the vault: it asks the desktop app over a pipe of the user's
  (`vault_platform::cli_link`), which shows the program, what for and which fields, and answers
  after Allow once or for 10 minutes (Settings → Security → The vault command, off by default).

F2, F7, F8, F21, F22 and S18 are format v11. A copy of another format version is said plainly
on the desktop (which device, and whether this app or that one needs updating); the phone still
says nothing about refused copies (S14's leftover).

### M11 — The maintainer's second test round 🚧

- Vault Health opens the unsaved-password form on request and clears it when hidden.
  The form uses the generator's detailed strength meter.
  Compact indicators use the same bit thresholds. The password stays on the device
  for strength estimation and is masked again when the field is cleared.
- Identity and bank-account details require a fresh check on each visit on desktop and
  Android. The item-lock interval does not authorize this visit. Identity documents
  are visible after the check unless marked hidden in the editor. These display
  preferences use existing custom-field storage and do not change the vault format.
- Showing or replacing a saved authenticator setup key requires confirmation and a
  fresh check. An editor buffers the key securely and opens its field only after the
  check. The one-time codes remain available through the usual item and Codes pages.
- A locked payment card shows the unlock controls in place of its details. The card
  number, security code, and PIN each use their own reveal state in the details.
  Desktop detail rows align values by the widest translated label in their group.
- Android has the desktop's item lock settings (check, every secret, every item, a new PIN,
  saved after the master password). An item whose secrets wait for the lock shows with them
  masked, and the eye or copy asks the fingerprint (a copy of the lock's key under a hardware
  key of its own, made when saved) or the PIN; only whole-item locks show the lock's card.
  Password health checks every password on request, and the idle lock counts down its last
  30 seconds and says on the unlock screen why it locked.

What the maintainer found using the desktop app and the APK (November 2026), and the item page
and editor layouts chosen from mock-ups (login page in one card with the strength inside the
password's row; every editor in sections under a large icon tile).

- ✅ U1. Unlock screen: Unlock (or Unlock with password) and On a secure desktop exactly the
  same size, side by side; Windows Hello's button with a face in a frame.
- ✅ U2. New vault's master password: the page scrolls, not the card; Suggest a passphrase
  under the fields, the suggestion's card with its time to crack, Another and the options;
  the quick options go to 128 characters and 20 words; one Separator field beside "Add a
  digit to one word" in every generator.
- ✅ U3. The editor's Generate is an icon beside the eye.
- ✅ U4. A click on a one-time code copies it (item page, Authenticator).
- ✅ U5. The kit's keys and PDF password shown for 15 seconds count down beside them.
- ✅ U6. A Secret Key or recovery part shown with the eye: one square per character, centred
  under its field (one line on a computer, two groups to a line on a phone).
- ✅ U7. Real text fields: selection by drag, Shift+arrows and double click, the caret where
  the character is, a long value scrolled by dragging to an edge; a generated password can be
  selected and deleted.
- ✅ U8. Secrets are never copied by selecting them, only by the app's buttons; ordinary text
  copies, and a note's copy goes through the app's clipboard (out of history, cleared).
- ✅ U9. Large type removed: every secret shown in clear is drawn with digits and symbols in
  colours of their own (`ShownText`, both apps).
- ✅ U10. Hidden extra fields are secrets in the editor too; un-hiding one asks first, then
  the item lock's check.
- ✅ U11. Notes on the item page as typed (line breaks, blank lines), selectable, with Copy;
  the phone's notes are plain text again (Markdown joined their lines).
- ✅ U12. The phone's scrolling bounces back at once at the ends (needs a device to judge).
- ✅ U13. Authenticator → Paste a QR picture, or Ctrl+V on the page: a screenshot of the
  site's QR code in the clipboard becomes a code (a transfer code goes to the import review);
  Ctrl+V takes only a picture with no text, so pasting text into a field is untouched.
- ✅ U14. Identities with Brazil's documents and address: the details (CPF, RG with issuer,
  state and date, CNH with category and expiry, voter ID with zone and section, PIS/NIT, CNS,
  passport expiry, mobile, street number, complement, neighbourhood, job title, CNPJ) and the
  address filled in from the CEP on a click (ViaCEP, the eight digits only), with the editor
  in U18.
- ✅ U15. Set OpenSSH to use the vault's agent in one click: when Windows' own agent holds
  OpenSSH's pipe, Settings → Security → SSH agent → Set it up for me sets this user's
  `SSH_AUTH_SOCK` to the app's pipe (new terminals use it), and Undo takes it away only while
  it still names that pipe.
- ✅ U16. Every use asks: one right answer of the item lock lasts one use (new vaults), 1 or
  5 minutes (Settings → Security → Item lock); wrong answers wait from the third (30 s,
  doubling to 15 minutes, kept across restarts; 5 still lock the vault). Nothing secret on
  screen when the secure desktop hands back (secrets hidden, the window covered until the
  switch back has drawn), nor when the window goes to the tray or is minimized. Screenshots
  can be allowed (off by default), never while a secret is shown. Auto-type presses no Enter.
  Versions: each contents kept once, restoring the current contents does nothing, a version's
  values shown with what differs, restoring asks first. Change password only for sites in the
  bundled change-page list.
- ✅ U17. The vault's icon and its colours kept in the vault (format v12), so they sync; each
  vault's icon in the title bar's menu and the unlock screen's chooser (the icon last seen, for
  a vault not open); an icon kept per computer before moves into the vault at the first unlock;
  the phone shows and changes it the same way.
- ✅ U18. The chosen layouts: the login page in one card, the strength as a short bar in the
  password's row; every editor in section cards under a large icon tile, the check boxes and
  Save in one bar at the end; the website only on logins (its icon inside the field, a click
  opens the icon choices); a card's CVV and PIN small, side by side; SSH keys with user, host
  or IP and port (the `ssh` command to copy), the key type, the private key edited in its field
  and the public key and fingerprint read only; an authenticator linked to a login (the code
  lives in the login, which gives its site and icon); one name, Setup key, masked, with a QR
  button, in both places.
  Done: the item page's facts in one card of equal rows with hairlines between them; an
  identity's page in boxes (person, contact, documents in two columns, the address with Copy
  the address); a card's page as the card itself (masked until an eye shows the number; it
  turns over to its CVV while that is shown or copied) beside its rows; the setup key a secret
  field of its own (22) with its live code; an identity's details in their places with
  "Documents of" and the CEP looked up from ViaCEP on a click. New SSH keys stayed Ed25519 then
  (other types since U22). The SSH agent has no
  per-key switch, so there is no "Offer to the SSH agent" box.
- ✅ U19. The generator's extended ASCII was already off by default (a computer that turned it
  on keeps it).
- ✅ U20. The phone's item pages and editors in the chosen layouts (the desktop's U18 with the
  phone's widgets): each page one box of rows (label above value, 44 px icon buttons), the
  login's strength as four bars in its password row, the one-time code copied by a tap, notes
  as typed with Copy all; a card drawn small above its rows; an identity in boxes (person,
  documents with eyes, contact, the address with Copy the address); an SSH key's `ssh` command,
  public key and fingerprint, its private key shown or copied only after the phone's check
  every time (the setting off too, `each_use.rs`); a code on its own compact, with its setup
  key behind an eye and "Link to a login". Editors: kind tiles, a 64 px icon tile with a
  pencil, a large title, section cards, the options as switches (favorite, item lock, keep out
  of autofill, which the phone's autofill and passkeys now honour, template), tags and expiry,
  Save fixed at the bottom; identities (new on the phone) with "Documents of", the hidden
  document numbers in secure field 16 and the CEP filled from ViaCEP off the UI thread; SSH
  user, host and port; the setup key a secure field of its own (15) with its live code, "Scan
  the QR" (the phone's code scanner) or typed, and the login it is linked to. Number
  fields open the number keyboard (`LineField.digits`); the card's PIN stays a secure field on
  the password keyboard.
- ✅ U21. A stronger secure desktop for the master password (`secure_desktop.rs`, two layers
  tried in order behind the `Prompter` trait, THREAT_MODEL.md §3). Windows' own secure screen
  (`CredUIPromptForWindowsCredentialsW` with `CREDUIWIN_SECURE_PROMPT`, the user name fixed to
  "Vault", the password unpacked into wiped buffers and a `SecretBuffer`) is used only where
  the policy "Require trusted path for credential entry" is on: tried on this Windows 10 22H2
  without it, the prompt was a window of the calling process on the normal desktop, so it
  isn't offered then (with the policy on, not tried by hand yet). Otherwise the app's own
  desktop, closed down: a random 32-hex-digit name, an access list of the system and this
  logon session (reading the list only) and Owner Rights (reading only), so another program
  opening it by name gets no right at all (tested); started only from "Default"; a switch away
  ends it and says so (error 240, tested with a real switch; the watch asks of its own handle
  whether it has the input, `UOI_IO`, since its access list keeps this session from opening
  it to read its name); the Windows key goes back like
  Escape; Windows locking or Ctrl+Alt+Del meanwhile no longer leaves a blank screen after the
  unlock (as the earlier prompt did, seen by hand): the desktops are kept until the screen is
  back, then the normal one shown (`keep_until_back`). The screen as the maintainer
  chose it: pure black, all Consolas, the dots following the typing with the eye beside them
  (a click or F8) and a faint line under them, a 1200 px typed line where a long password wraps
  (up to four lines) instead of being cut, and Caps Lock's line while it is on.
- ✅ U22. SSH keys of other types made in the editor (desktop: Ed25519, ECDSA P-256, ECDSA P-384,
  RSA 4096; phone: the first three). ECDSA through the curve crates the core already has
  (`p256`, `p384`: OS randomness taken when the curve's own crate accepts it as a key).
  `ssh-key` 0.7 reads and writes the OpenSSH format with the RSA and NIST arithmetic features
  disabled. Both lockfiles resolve only RSA 0.10, which patches RUSTSEC-2023-0071. RSA 4096 is made by
  Windows' CNG (`vault_platform::ssh_keys`: `BCryptGenerateKeyPair`, exported once as a full
  private blob, read strictly, wiped) and its numbers checked by the `rsa` crate
  (`ssh::from_rsa_numbers`) before `ssh-key` writes it; `rsa` 0.10 passes `cargo deny`
  (RUSTSEC-2023-0071 is patched there) and was already used to read and sign RSA keys. Each
  type tested made, written, read back, its fingerprint, and the agent's signature verified
  (`ssh::agent_verify`).
- ✅ U23. The phone's extra fields, as the desktop has them: in the editor's "Notes and more"
  card (and an identity's "Work and notes"), "+ Add a field" adds a name and a value; each row
  is renamed, edited, marked "Hidden" with a switch and removed after a question. A hidden one's
  value is typed in secure field 16, one at a time, and never sits in the screens' model; its
  eye shows it only after the phone's check (`each_use.rs`, the item lock's PIN without a
  screen lock), and turning "Hidden" off on one with a value asks first, then that check. Rows
  keep their order; one with neither name nor value is dropped on save, one with a value only
  is kept as "Field". A card's details, an SSH key's own fields and an identity's details stay
  in their own boxes (`controller/extra_fields.rs`). An authenticator item's editor has no
  such card: its fields are kept as they are.
- ✅ U24. The extension's window opens for the person only: Windows Hello, or the item lock's
  PIN or password typed in it, before the app lists the vault or shows, copies or opens
  anything there (`crates/browser/src/window.rs`, `open_window`, the window's token in the
  sealed request; `apps/extension/popup/window.js`, `window-worker.js`). The token lasts as
  the item lock's "one right answer lasts" says (one use: until the window closes), 30 minutes
  at most, and ends at each lock. The card under a field and the save card work as before
  (THREAT_MODEL.md).
- ✅ U25. Windows Hello's prompt comes up in front when the extension asks: the native host
  hands the app the right to come forward before relaying (`browser_link::request`), and the
  app keeps the prompt forward until it is (`quick_unlock.rs`).
- ✅ U26. Chrome and Edge show no error for the extension: `manifest.json` is the Chromium
  browsers' (a service worker only), `manifest.firefox.json` Firefox's (an event page, its
  add-on id); the app writes each into a folder of its own (`browser-extension`,
  `browser-extension-firefox`) from the same signed zip, and the release also builds
  `vault-extension-firefox-<version>.zip` to load by hand.
- ✅ U27. The extension's window redrawn after the apps: a rail of places on the left (This
  site, All, Favorites, Codes, Generator; Lock and Settings), the place's name above the view,
  a login's page as one card of rows, codes as the phone draws them. A one-time code shown
  stays shown as it changes (the next five minutes of codes come with it, never the key), its
  seconds always written beside it, until hidden or the vault locks. New: Favorites (starred
  in the app), Open in Vault (`show_item`), typing anywhere searches, the words in Brazilian
  Portuguese. The frame in pages, the save card and the suggested password are unchanged.
- ✅ U28. 0.5.0 raised `vault_browser::protocol::MIN_EXTENSION_VERSION` to itself: extensions
  from before U24 (unreleased builds of 0.4.7) don't name the window's token and are refused.
- ✅ U30. The desktop's item page, third round: the tags as chips and one quiet line under
  everything ("Password changed 3 months ago · 2 earlier versions", the expiry), then the
  actions in one bar (Auto-type, Change password, Versions) with Archive and Move to the
  trash behind "…"; the earlier versions in a card of their own under the bar, a long value
  (a note) wrapping instead of running over the next rows; a secure note's note first and no
  empty card when it has no other field; a password's warnings right under it (FieldRow's
  `note`); an SSH private key shown whole, its lines as the file holds them, in the mono font;
  the one-time code hidden until its eye shows it (on the Authenticator page too), shown
  until the eye or the lock hides it; the card editor's eye inside the field, where the hidden
  value's own eye is; folder icons in the folder list; the notes field scrolling inside and
  following the cursor; a notice that screenshots are allowed (and to restart the app if one
  still comes out black).
- ✅ U31. QR codes read from screenshots that shrink them: the picture is also read in black
  and white, enlarged two and three times (smoothed), and as its negative (a light code on a
  dark page) before "no code" is said (`qr.rs`). An authenticator's notes get "Issuer: …"
  and "Account: …" from its otpauth:// link.
- ✅ U32. Password health redesigned: one band with the score in a hand-drawn ring (green,
  orange or red, never the yellow), a sentence saying how many logins need nothing and what to
  change first, and the leak check under it (yellow only before the first check); the
  problems as filter chips with their counts; "Make them stronger" for the sites' one-time
  codes and passkeys; the settings to look at after.
- ✅ U33. The security log: pages with ‹ › (25 lines a page), each line tagged with where it
  came from (this app, the browser extension, a phone, sync, the SSH agent, auto-type) and the
  device that wrote it (its name and local address, `security_log::here`, entry version 2);
  entries older than 14 days dropped at the next unlock (CRYPTO.md §3.11).
- ✅ U34. The secure desktop's field: a box with the text from its left, a blinking cursor,
  the arrows (Ctrl for words), Home, End, Delete and a click to move in what is typed, the eye
  at the box's right end drawn with Windows' own icon font (smooth), the window drawn off
  screen first so the blink doesn't flicker.
- ✅ U35. "Add to a browser" on Chrome, Edge and the other Chromium browsers: they refuse their
  own pages from another program and opened an empty window; the app now opens a new tab and
  copies the extensions page's address for it, with Copy buttons for the address and the
  folder's path in the steps.
- ✅ U36. The sync server updates itself (opt-in): `serve --self-update` every 6 hours and
  `vault-server update` once take the newest release's program for this platform, checked
  against the signed manifest and its own `--version`, put it in the running one's place and
  stop with exit code 75 for the service manager to start it; in a container they only say
  to pull the image (`VAULT_SERVER_IN_CONTAINER`). `vault-server status` says what it holds.
- ✅ U37. The phone's codes and editor: a code shown with its eye stays shown, code after code
  (a counter-based one after Next too), until the eye hides it, the app is left or the vault
  locks; the seconds left show for every code, hidden or not; no "Copied" drawn over a tapped
  code (the copy's message says it, only when it was copied); "Kind of code" removed (the
  kind comes with the key); the authenticator's "Linked login" box folded until tapped; a new
  item's kind change clears its password field (a login's password no longer becomes a card's
  PIN); the card editor's Expires and CVV side by side and the PIN on its own line.
- ✅ U40. The phone opens .vault files: a file manager's tap (or another app's "open with")
  on a .vault file offers Vault, and the file opens as "Open a vault file" does (the master
  password asked). Intent filters for VIEW of content:// and file:// data, the type a file
  manager gives an unknown file (`application/octet-stream`) with a `.vault` name, or
  `application/x-vault`; not BROWSABLE. A file:// path into the app's own folder is refused.
  `check-manifest.ps1` allows nothing more than that on the launcher screen.
- ✅ U41. RSA 4096 SSH keys on the phone: Android's own software generator
  (`KeyPairGenerator`, not the Keystore: the key must leave it) off the app's thread, its
  numbers handed over JNI, Java's byte arrays wiped, and the key checked and written by
  `vault_core::ssh::from_rsa_numbers` (`System::make_rsa_key`, a stand-in in the tests).
- ✅ U42. Authenticator items have notes on the phone: the editor's notes field, the notes on
  its page, and "Issuer: …" / "Account: …" lines written from the setup key's otpauth:// link
  (scanned, pasted or typed; the lines of a key changed again replace the first ones).
- ✅ U43. The clipboard on the phone: a copied secret leaves it after Settings' seconds also
  when the app is in the background, where Android refuses it the clipboard's contents (the
  check "still ours?" read nothing and kept the secret); and an alarm left with Android
  (`ClipboardClear.java`) clears it when the app is frozen in the background and its own
  timer can't fire.
- ✅ U44. The Codes page's sideways drag: once it is clearly sideways it holds the page's
  scroll (`Gesture.holding`) until the finger lets go, so a drift up or down no longer cancels
  it, and the card follows the finger from where the swipe began (no jump); the same for the
  pages' swipe between places.
- ✅ U45. Codes on time on the phone: the once-a-second tick runs just after each whole
  second of the clock instead of from whenever the app started it (a code changed up to a
  second late, and a repeated timer drifted later with each late wake-up).
- ✅ U46. A card on the phone as on the computer: the number, the security code and the PIN
  each have their own eye and copy, each use asking first; the card drawn turns to its back
  while the security code shows or has just been copied. Settings → Security → "One right
  answer lasts" (one use, 1 minute, 5 minutes; the phone's settings): within that time a passed
  check stands for the next uses of the same session (an SSH private key still asks each time).
- ✅ U47. Recovery with the kit's parts: each part's field has its eye, and shows what was typed
  in the kit's boxes, as the Secret Key does at the first unlock.
- ✅ U48. The phone's security log: each line's tag (this app, the phone's autofill and
  passkeys, sync) and the device that wrote it, and pages with ‹ › (ten lines a page) instead
  of "Show older".
- 🚧 U49. A portable copy (the maintainer's choice of 2026-11-29): the same
  `vault-desktop.exe` and `vault.exe` with a file named `portable` beside them keep everything
  in `data\` there (`vault_platform::install_mode`, `paths::app_dir`), what one computer only
  opens in `data\pc\<id>` (Windows Hello's wrapped keys, DPAPI-sealed files, the browser
  host's manifests), the Secret Key in each computer's credential store. Registrations off by
  default and per computer (the browser link on where its registration names this copy;
  `.vault` files on a switch in Settings → Appearance; the start at sign-in never moved to
  it). No updates by itself: looked for, installed on Install now (`self_update`). Told once
  (`HowItRunsDialog`). Release: `Vault-portable-<version>.zip` (Vault\ with both programs,
  `portable` and `README.txt`). Left: hand tests (the swap on a stick, a second computer).
- 🚧 U50. The installer and the update service: `apps/desktop/installer/vault.iss` (Inno
  Setup 6, per-machine into Program Files, LZMA2 solid, English and Brazilian Portuguese,
  Start menu and optional desktop shortcut, the `vault` command optionally on PATH, a clean
  uninstaller, a SignTool hook); `apps/updater` (`vault-updater.exe`, the service
  `VaultUpdater`, LocalSystem): signed, newer releases only, their installer downloaded into
  `%ProgramData%\Vault\updates` (checked, protected), run silently once no copy of Vault runs;
  the app asks it over a pipe of fixed words (`vault_platform::update_service`), its two
  switches the computer's choices (HKLM), Close and install. The loose program tells once that
  the installer would serve better. After an install the person asked for (Close and install), the
  service the installer starts opens Vault again for the console's user, with their own token
  (`update_service::open_for_console_user`); every start of the app looks for an update, and
  one that becomes ready asks Restart now or Later. Release: `Vault-Setup-<version>.exe`, Inno Setup pinned by
  version and SHA-256. Design and threats: ARCHITECTURE.md ("Three ways to run it"),
  THREAT_MODEL.md §2.2. Left: hand tests as an administrator (install, upgrade by the service,
  uninstall), Authenticode once SignPath signs.
- 🚧 U51. What's new after every update (all three ways): the version that last ran kept in
  the device state; a start on a newer one puts "Vault updated to X" in the title bar's
  alerts, Windows' own notification, and the card of its notes (`ui/whats_new.slint`,
  translated through `@tr()`, with Earlier for the versions since the one before); Settings →
  About opens it at any time. Each release adds its notes (AGENTS.md §4.3).

The maintainer's fourth round (2026-11-29). U49–U51 (the portable build, the installer with
its update service, what's new after an update) are a delegated batch of their own.

- ✅ U52. The secure desktop's field: a line under it again instead of a box, wider (860 px at
  100 %), and the crossed eye drawn as the open one with a stroke (the font's Hide glyph is
  missing from Windows 10's copy and showed an empty box).
- ✅ U53. Add to a browser: Chromium refuses its own pages from the command line, so after the
  blank tab opens the app types the extensions page's address into it (Ctrl+L, the address,
  Enter), only into that browser's own window showing about:blank, for five seconds at most.
- ✅ U54. Codes on the desktop: the seconds right by the code, then the pie (as on the phone),
  a line along each row's bottom shorter each second (also on the phone), and the rows held
  and dragged into the order the person wants (kept in the vault, format v13, so the phone and every device share it).
- ✅ U55. The phone's sideways drag on a code acts when the finger lets go (the handler had
  already stopped swiping by then, so the drag read as none), and 44 px is enough.
- ✅ U56. Password health rebuilt again: a tile per problem (count, icon, a red edge while an
  urgent one has any), the logins in one table with its filter named above it, the
  suggestions and settings in panels.
- ✅ U57. The extension's codes: the seconds, the pie and the line show before the code does
  (the listing carries each code's period, nothing secret), and a click on the code copies it.
- ✅ U58. One right answer lasts in the browser too: a PIN, password or Windows Hello answered
  for the extension keeps the item lock open (or every use asking quiet) for the minute or
  five Settings gives, and the app's relock timer closes it.
- ✅ U59. Filling while locked works with Windows Hello's quick unlock as well as the item
  lock's (then only logins outside the item lock are kept), the file is made at a Hello
  unlock, and asked for once after any unlock when it is missing.
- ✅ U60. Cards and addresses in the extension only where the page asks for them (payment or
  address fields), cards with their network's mark and name, identities with a person's
  picture; the security code is never filled from the vault: the person types it in the
  extension's window, and nothing of a card with a saved one is given without it (it confirms the card).
- ✅ U61. A site whose certificate Windows doesn't trust (self-signed, expired, another name):
  the app looks once per site and run (Settings → Browser extension, on by default), the
  extension warns and fills a login or a card only after "Fill anyway".
- ✅ U62. The server and Tailscale: `serve --tailscale` puts `tailscale serve` in front by
  itself and keeps the ts.net address for `invite`; `compose.tailscale.yaml` runs Tailscale
  in a container beside the server.
- ✅ U63. The Android app reviewed (security, autofill, passkeys). The passkey provider no
  longer signs a client data hash an app sends: the Credential Manager lets any app send one,
  and its client data could name another site's origin, so an app could have had an answer
  that site takes; only a listed browser, given the page's origin by Android, has its hash
  signed. An app no longer replaces a passkey in the vault (it could name any site and account
  and the site's own passkey would be gone): its passkey goes in beside. The windows autofill
  and the passkey provider show, and autofill's account list (a dialog, a window of its own),
  are always out of screenshots and hide other apps' overlays (`Shield.guardAlways`); no
  autofill service, Vault's or another manager's, sees the app's own screens.
- ✅ U64. Autofill with several password fields: "Use a strong password" fills the new
  password and confirmation. A marked current password is reserved for filling an existing
  login. Save uses the new password and checks the filled confirmations. With unmarked
  fields, the service treats a pair as signup and a set of three as a password change.
- ✅ U65. A .vault file opened by a file:// link is read only from shared storage: a link into
  the app's device-protected folder or `/proc` is refused, as one into its own folder was.
- ✅ U66. `check-manifest.ps1` refuses a debuggable or test-only APK.

The maintainer's answers to the Android review (2026-11-29).

- 🚧 U67. Autofill's offers in the keyboard's bar (Android 11 on): when the keyboard asks
  (`InlineSuggestionsRequest`), each offer is also an inline suggestion drawn with AndroidX
  Autofill's template (`androidx.autofill:autofill:1.3.0`, Apache-2.0, adds nothing to the
  manifest), the same titles and usernames as the dropdown, the unlock step while locked, the
  confirmation before anything is filled. A keyboard that draws none of its styles gets the
  dropdown. Left: hand tests with Gboard and another keyboard.
- 🚧 U68. Digital Asset Links for apps that name a website: an app's web domain (autofill) or
  a passkey request's relying party counts only when
  `https://<site>/.well-known/assetlinks.json` lists the app for
  `delegate_permission/common.get_login_creds` with its package and a certificate Android
  proved (`vault_mobile::asset_links`, the fetch in `vault_platform::asset_links`: HTTPS, no
  redirect, JSON, 128 KiB, 10 s). Asked when the field or the sign-in is tapped, off the UI
  thread; kept in the app's folder a day for yes, an hour for no; fail closed. The app then
  gets the site's logins and passkeys besides its own; what it saves stays the app's.
  PRIVACY.md, THREAT_MODEL.md. Left: hand tests with an app whose site lists it.
- 🚧 U69. One-time codes in autofill: a code's field (Android's `smsOTPCode` /
  `2faAppOTPCode` / `emailOTPCode` hints, HTML's `one-time-code`, or names such as otp, 2fa,
  "verification code", and "code" alone in a form that signs in; never a postal, promotion
  or card code) offers the logins for that place with a time-based code (their own, or the
  authenticator linked into them), by the same rules as the login: none behind the item lock,
  the phone's check before the code is made and filled, never put on the clipboard. A
  counter-based code isn't offered (each use moves its counter, which only the app saves).
  Left: hand tests (a site's code step, an app's).

The maintainer's decisions on the next Android batch (2026-11-29). Counter-based codes stay in
the app (U69 already offers time-based codes only).

- 🚧 U70. Digital Asset Links' `include`: a site's file that includes another file of
  statements is followed one level only (an included file's own includes are not), at most
  four includes per file, each fetched under the site file's rules (`fetch_include`: HTTPS on
  a plain host name, no port, user, query or IP address, no redirect, JSON, 128 KiB, 10 s) and
  counted in the site's one kept answer. Left: a hand test with a site whose file includes.
- 🚧 U71. An app linked to its site's login: a login saved from an app that its site lists,
  when the vault has one login of that site for the same username (not behind the item lock),
  is followed by "Link this app to the <site> login?" (`LinkActivity`, Android's save flow
  opening it through `onSuccess(IntentSender)`). Yes adds the app's signed address to the
  site's login, so autofill offers that login and its one-time code in the app, and moves the
  app's own login to the trash; with different passwords, the yes says it takes the app's (the
  site's old one in its history), and nothing is linked without it. No keeps both. The offer
  is kept in the app's memory, answered once, checked again before anything changes, and
  noted in the security log. No format change: the app's address is one more of the login's
  addresses. Left: hand tests (Xiaomi, test vault) with an app its site lists.
- 🚧 U72. A login's Android apps, seen and changed: the item page shows each as a row of its
  own (the package name; never a website, a link or an icon fetched), on the desktop and the
  phone; the editor removes one, or adds one by package name (saved without its
  certificate, so filled only after a login is saved from that app, which proves its
  signature); `app:` in the search finds the logins apps use (`app:` alone, every one), and a
  package name is searched like a title. An app's address is no website anywhere: no host for
  icons, health's HTTPS advice or the sites' lists (`vault_core::app_address`), never matched
  to a page by the extension or the desktop (`vault_browser::origin`, tested). Left: hand
  tests on the desktop.

The maintainer's follow-ups to the linking, for 0.6.0 (2026-11-29). No format change.

- 🚧 U73. The linking offer for a login that waited in the drop box: a login saved from an app
  while the vault was locked keeps, in its sealed entry, the site its fields named when that
  site listed the app at the save (`Dropped::site`, absent in older entries). The unlock adds
  it as before and then asks the site's list again, the same check and kept answer as autofill
  (`DropLink::proven`: the answer kept since the save, a day for yes, else the site's file
  fetched off the UI thread); with the site's yes and the site's logins for that username, the
  app asks in a sheet of its own after the unlock ("Link this app to the <site> login?",
  `LinkSheet`, one offer at a time): the same rules as the save prompt's question, nothing
  linked without the proof or the yes, "Link and update the password" when the passwords
  differ, Back or a tap outside keeps them apart. Left: a hand test (Xiaomi, test vault) with
  an app its site lists, saved while locked.
- 🚧 U74. Several logins of the site for the same username: the question lists them (title,
  username, the address that fits the site, by title) and the person picks one or keeps them
  apart, in `LinkActivity` (a list of radio buttons, the yes's words following the login
  chosen) and in the app's sheet. Logins behind the item lock are left out of the list (and
  with only those, nothing is asked): the save prompt runs outside the app, where the item
  lock's PIN or password can't be typed, and neither the unlock nor another app's save is that
  login's check; comparing its password with the app's would tell something of a secret behind
  the lock. The person adds the app to such a login in its editor, after its check. Left: a
  hand test with two logins of the site.
- 🚧 U75. An app added in the editor stays without a certificate: the editor's Android app
  field says so in its (?) hint (nothing fills in that app until a login saved from it, through
  Android's save prompt, shows its signature; from then on that login fills in that app
  only), and a test holds it (`an_app_added_in_the_editor_fills_only_after_a_save_proves_its_signer`:
  never offered before, another account's save binds nothing, the account's save binds it to
  that signer and keeps the website, another signer gets nothing).
- ✅ U76. "One right answer lasts" honoured by the extension (U58 left three holes): the app
  brought up Windows Hello for every request that said `hello`, and the extension's lists of
  logins, taken before the lock opened, still said it; now the app asks for Hello only when
  its gate would ask (every use asking and not verified within the period, or the lock closed
  over that login), for fills, codes, passwords shown or copied, cards and addresses alike.
  With every use asking, a right PIN or item password starts the period as Hello did; the
  check that opens the extension's window is its first right answer (what it opened stays
  open); the lock closing (its timer, Lock, a shorter period) ends what the browser was
  verified for. Passkeys still ask whenever the site asks for user verification. Tests in
  `apps/desktop/src/tests.rs` (Hello's prompts counted).
- ✅ U77. The extension's codes on the app's clock: a shown code's answer carries `ends`, the
  millisecond its step ends (`floor(unix / period) + 1` periods, the code, `left` and the codes
  after it read from one moment), and the window times it from that on the computer's clock
  instead of `left` whole seconds from the answer's arrival (late by up to a second plus the
  way there); an older app's `left` still works. The idle clock is computed in whole
  milliseconds. The app's own codes (Authenticator, the item page, the editor) tick just
  after each whole second instead of once a second from whenever the page opened (up to a
  second behind). Tests for 30 s and 60 s periods (`service.rs`, `popup.test.mjs`).
- ✅ U78. The extension reviewed again (popup views, worker, content scripts, inline frame,
  passkeys, link, update; the browser crate's service): a second click on an eye while its
  password or code was on its way showed it twice, and the first one's clock kept writing the
  code back after the eye hid it (and a password's timer took the eye from the second); the
  eye now ignores clicks while it asks, and what was shown goes before it shows again.
- ✅ U79. A one-time code follows U61's certificate check: on a site whose certificate Windows
  refused, the `code` request is answered `untrusted_certificate` until the person chooses
  "Fill anyway" in the extension's window (`anyway`, the same choice the password's fill
  uses); the inline frame sends the person to that window. Tests in `service.rs` and
  `background.test.mjs`.
- ✅ U80. The secure desktop's typed password in the middle of the field: what is typed grows
  to both sides from the centre, a full line spans the field and the last of several lines is
  centred under it; the cursor, a click that places it (its line's start left of the text,
  its end right of it, the end below the last line) and the eye keep working (`TextGrid`).
- ✅ U81. Codes on the desktop are moved by press and hold, as on the phone: still for 350 ms
  (6 px of play) the row lifts with a shadow, follows the pointer, the others slide to make
  room, letting go drops it there, Escape puts it back; near the list's top or bottom edge
  (40 px) the page scrolls by itself. A click on the code still copies it; Copy, the eye and
  the title's words are buttons of their own. No moving while searching.
- ✅ U82. The installer asks whether to install the `vault` command (on by default) and
  whether to put it on PATH (only with it, off by default); an install without them removes
  an earlier one's, an upgrade keeps the earlier choices (0.6.0's PATH choice taken from its
  former task name), and the uninstaller removes only what is there.
- ✅ U83. The desktop's security log shows ten lines a page, as the phone does, so its ‹ Page
  n of m › shows once the log holds more than ten; a line written while Settings shows it
  joins it on the page being read.
- ✅ U84. Security sweep for a sync server reachable from the internet. Behind a proxy
  (`tailscale serve` or `funnel`, Caddy, Docker's published port) every client reached the
  server from the proxy's address, so one stranger's 20 failed tries slowed every enrollment
  and 128 slow requests filled the connections of all. `serve --proxied`
  (`VAULT_SERVER_PROXIED`, on with `--tailscale` and `--funnel`, set in both compose files)
  counts each client by the last `X-Forwarded-For` entry (`api::client_address`) and caps the
  connections in all only; every server caps the requests in flight per client (32) and gives
  a body other than a copy's 15 seconds to arrive (then 408). Tests: `client_address`, a
  stranger behind a proxy doesn't slow another, a body that never comes. docs/SERVER.md
  "Behind a proxy".
- ✅ U85. `serve --funnel`: Tailscale Funnel in front (`tailscale funnel --bg --https=443`),
  with the public warning; `compose.tailscale.yaml` carries the `AllowFunnel` config in a
  comment. docs/SERVER.md "Running it publicly (Tailscale Funnel)", with what it exposes and
  what it doesn't; THREAT_MODEL A10.
- ✅ U86. Copies and app packages sent from their files a piece at a time (64 KiB in memory),
  no longer read whole: four downloads of 256 MiB packages could pass the compose file's
  512 MiB. The copy is tagged through the same handle it is sent from, so a copy put in place
  meanwhile is written and the reader gets the one before whole (test).
- ✅ U87. The local pipes (`browser_link::Server`: the update service's, the browser link's,
  the `vault` command's and its agent's) no longer wait with `FlushFileBuffers` for the caller
  to read the answer: a caller that never read held the one instance for good (on the update
  service's pipe, any interactive user could). They wait for the caller to hang up, 5 seconds
  at most (test).
- ✅ U88. The Tailscale container of `compose.tailscale.yaml` hardened (read-only, no
  capabilities, no new privileges, memory and process limits); Dependabot follows the compose
  files' images (`docker-compose`).
- ✅ U89. Bank accounts, an item kind of their own (format v14, `vault_core::bank`): holder,
  bank by COMPE code or BIC, IBAN, account number, branch, type, routing number, holder
  document and multiple Pix keys. Transfer details are readable. The online and ATM passwords
  stay hidden. Cards link to their accounts.
  The editor checks the IBAN (MOD 97) and BIC format. Editors, item pages and lists on the desktop
  (Bank accounts in the sidebar) and the phone (the bank filter); the JSON and protected
  exports and KDBX read them back as bank accounts, CSV and CXF as fields. CPF and CNPJ check
  digits, and the shapes of an RG, a CNH and a passport number, for the fills that follow
  (`vault_core::identity`). Fixture `vault-v14.bin`; v13's upgraded on save (tests).

- 🚧 U90. Personal autofill in the extension and on Android. A document or bank selection
  identifies one field. The desktop enforces verification before returning its value. The
  phone confirms the recipient with the system prompt and rechecks the selected item.
  Addresses include the house number, complement, neighbourhood and mobile number. The test
  forms and Android provider still need a run on a device with a test vault.
- ✅ U91. "Change on the site" only where the bundled list names the site's change-password page.
  The Security page's rows (`has_site` in `controller/features.rs`) and the item page
  (`detail_can_change`) both use `change_page_listed`. The desktop test checks that an unlisted
  site (github.com) has no button in either place.
- 🚧 U92. AI agents sign in through the app without seeing a secret (`vault-mcp`,
  `vault_browser::agents`). ✅ Phase 1: Settings → Security → AI agents, below SSH agent
  (off by default, enabled only after confirming with the master password);
  `vault-mcp` (MCP over stdio, `vault_connect`, `vault_status`, `vault_has_login` (yes or no
  and how many), `vault_sign_in`, `vault_fill_code`, `vault_disconnect`) and its skill
  (`--skill`, `--install-skill`); connecting with the extension's key agreement, the same code
  on both ends and the master password, the program and the one that started it shown; the
  connection in memory for the approved vault, 15 minutes from approval without renewal, ended by Disconnect, three
  refusals in a row, switching vaults or the app closing (a lock keeps it). Each sign-in shows
  the site, its non-default port, the reason and the site's logins and icons. The person
  approves with Windows Hello (including presence verification for unguarded logins),
  else the item lock's check. The local security log includes MCP connections, expiry,
  disconnections and credential handoffs, denials and failures for requests in the app. The
  extension picks up the approved fill while "An AI agent… is using this browser" is on,
  finds the site's tab, fills, sends the same form even if focus moves, and clears the fields
  it filled (`agent-jobs.js`, `sendFilled`). The app rechecks current site, item and folder
  restrictions before handing over a credential. Form actions and submit overrides must
  use the approved HTTPS origin before filling and before sending. The person submits
  fields outside a form.
  Tests: the protocol, the app's whole flow (connect, refuse, fill, code, three refusals),
  `vault-mcp` against a stand-in app, and the extension's tab choice and sending.
  ✅ Windows desktop and Chrome for Testing on the local HTTPS test site: extension pairing,
  the MCP connection and account count, password and TOTP submitted through the extension,
  and the site confirmed the sign-in. Both requests passed with the test vault's master
  password, and again with Windows Hello after enrolling the test vault's item lock. Locking
  kept the MCP connection but blocked lookups. Disconnect blocked further requests. The
  app's certificate check was disabled for the disposable vault's self-signed local site.
  The follow-up Chrome retest confirmed the 15-minute connection and separate Hello
  approvals for the login and TOTP using the vault's Hello enrollment on an unguarded login.
  ✅ The extension's own Save and Update confirmations were checked in Chrome for Testing.
  A form with `current-password` and `new-password` marks offers the new password when its
  confirmation agrees. The test site's new password was stored only after Update, and both
  the vault and a fresh sign-in matched it.
  `vault_review_save` routes an existing Save or Update offer to the extension's confirmation.
  Automatic fills and automatic saves are separate opt-ins tied to the connected session.
  Each requires a confirmation and the master password, and revokes on lock as well as at
  the end of the connection. Automatic fills require a unique eligible login outside the
  item lock. Automatic writes use the current offer, recipient and the item's version,
  through the existing browser save transaction. Updates keep the old password in history.
  ✅ Retested `vault_review_save` in Chrome for Testing against the local HTTPS site. Without
  automatic-save permission it opened the extension's Save offer, and the vault stayed
  unchanged until confirmation. With permission it saved a new login once and updated a
  stamped offer for an existing login. Both changes were read back from disk. The site also
  accepted the updated password on a fresh sign-in. Disconnect refused further requests.
  🚧 Phase 2: ✅ `vault_change_password` with an app-generated password (the bundled list's
  rules for the site, `resources::generator_options`), saved in the login as a pending
  password (a hidden field) before the extension types it, a retry typing the same one, and
  `vault_confirm_change` (`changed`, `failed`, `unsure`) settling it; the extension's
  `fillChange` (current, new and confirmation fields, length checked, the form's destinations
  on the approved origin). Every tool that asks the app returns `structuredContent` (the
  app's answer, which has no field for a secret) described by an `outputSchema`, and the text
  as before. ⬜ `vault_new_login` (a sign-up with an app-made password, saved first the same
  way).
  Comparison for this phase:
  Bitwarden uses a local native unlock dialog and offers direct
  vault management. 1Password for Agents shows the requesting agent and the item before
  browser autofill. Keeper Secrets Manager scopes access to a configured application.
  [Bitwarden MCP](https://github.com/bitwarden/mcp-server) ·
  [1Password for Agents](https://support.1password.com/1password-claude/) ·
  [Keeper Secrets Manager MCP](https://github.com/Keeper-Security/keeper-mcp-golang-docker) ·
  [MCP tool result schemas](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)
  ✅ Phase 3: the rotation list. Password health → "Let <agent> change these": the rows'
  leaked, weak and reused logins with an HTTPS website and outside the item lock, picked with
  checkboxes, allowed for 1, 2, 4 or 8 hours with the master password (never past the master
  password session). Within it the agent's sign-ins on those logins aren't asked about
  (`vault_sign_in` takes the login's `id` when the site has several), `vault_rotation_list`
  gives each one's id, site, change page and status, and the connection lasts as long as the
  list. Stop on Password health, Disconnect, the session's end or closing the app end it. The
  security log records the list allowed and ended and each change sent and settled. Tests:
  the whole flow in the app (pending saved before typing, retry, confirm, item lock left out,
  Stop), `vault-mcp`'s tools, the extension's `fillChange`.
   The item page settles `unsure` logins. In the visible Chrome for Testing run, two
   fixture accounts were rotated and signed in with their new passwords.
   A completed-list summary on Password health remains open.
   Desktop review (MCP add-on): the paired extension forwards submitted forms in agent
   mode. The open vault keeps them in a sealed per-vault queue on this device. Its bell
   opens Pending saves as a table of sites, usernames and masked passwords, with a
   show/hide control on each row, individual approval and discard, and
   links to unresolved rotations. Normal extension Save and Update remain available
   when the browser is not in agent mode. `vault_generate_password` and a first
   `vault_change_password` offer an editable password with the editor's generator
   controls and strength meter.
   Approval sends the password only to the paired extension for the approved HTTPS
   origin. A generation request leaves submission to the person; rotation saves its
   approved password as pending before the extension can submit.
   Agent-side fills wait for the enabled certificate check. Automatic saves use
   offers recorded in the current unlocked connection, and rotation confirmation
   requires a fill receipt for the same item version. The browser clears unedited
   fields from agent jobs when it detects the session end, lock or replacement.
   The paired extension detects an approved MCP session, hides its page cards for
   that session, and claims a job only after finding a matching local tab. Its manual
   switch keeps agent mode on between sessions.
- 🚧 U99. Filling while locked and Windows Hello's fixed secret (formerly the second U92). The
  device secret is the same each time (a signature over the fixed challenge
  `vault-v0/windows-hello/<vault id>`): captured once (a spoofed prompt approved), it opened
  `quick-unlock-<id>.bin` (the vault key) and `browser-locked-v2-<id>.bin` offline until
  Windows Hello was enrolled again, and without the item lock on Windows Hello the quick unlock
  key also opened the locked logins kept for the extension (a PIN-locked login filled or shown
  with Windows Hello alone while the vault was locked).
  ✅ Done 2026-12 (the security review of the extension and filling while locked, the
  maintainer's choices): `quick-unlock-<id>.bin` and `item-lock-<id>.bin` sealed at rest with
  the vault key, read when the vault opens and kept in memory for the run, so Windows Hello
  opens a vault only after the master password did since the app started (replacing the
  "ask at start" setting; older files sealed at the next unlock); filling while locked kept in
  memory only (no file, no setup prompt), dropped at the session's end and before Windows
  sleeps, hibernates or signs out; Windows Hello asked as presence with a fresh challenge
  wherever it only verifies the person (`DeviceVerifier::verify`), and only for a request a
  password would be given for; a login behind the item lock filled while locked only with the
  key the item lock takes; the CLI's renewal deletes the old files and reseals the item lock's.
  CRYPTO.md §3.1, §3.2, §3.4 and THREAT_MODEL ("What a Windows Hello answer is worth",
  "Filling while the vault is locked") say how.
  1. ~~A Windows Hello key of its own for filling while locked (`<vault id>-fill`), apart from
     the vault's and the item lock's.~~ Not needed: no Windows Hello secret opens it any more.
  2. ✅ A time limit: the master password session (Settings → Security, 12 hours by default,
     1 to 24, replacing "ask for the master password every N days"): Windows Hello's unlock,
     filling while locked and the AI agent's connection only within it; at its end the vault
     locks and the agent is disconnected; never after the app starts again until the vault
     is opened (`controller/master_session.rs`). ✅ A sign-out of Windows ending it (and a
     sleep or hibernation, for filling while locked).
  3. ✅ A rate limit: 10 passwords or codes an hour while locked, then a full unlock.
     ✅ At the next unlock, a card names the fills made while locked since the unlock before
     (the security log's lines) with "That was me" and "Wasn't me"; "Wasn't me" removes every
     browser connection (a copied connection key gets nothing more), writes a line
     (`LOCKED_FILLS_DISOWNED`) and names the logins whose passwords to change
     (`locked_fill.rs`).
  4. ✅ Per login, "Never fill while the vault is locked": the critical tier (U100), always for
     bank logins, suggested for the main email and account logins.
  5. ✅ The browser goes straight to Windows Hello. After successful verification and a
     successful request, Windows shows the action, account and site with its cached icon or
     Vault's logo. Notification delivery is independent of the reply and of the main window.
  6. ~~One password per Windows Hello through an NCrypt Passport key.~~ No longer needed for
     filling while locked (memory only, one password per answer); still a possible hardening
     of quick unlock within a run (a decrypt-only key instead of the fixed signature).
  THREAT_MODEL and CRYPTO.md §3 updated with each step.
- ✅ U103. The drop box's entries vouched for (the 2026-12 review's F5): any program of the
  person's could append an entry to `browser-drop-<id>.bin` (its public key is in the file)
  and, at the next unlock, replace the password of a saved login. Now the desktop app tags
  each entry it writes (HMAC-SHA-256 under a key sealed with the vault key, taken with the
  public key from the open vault at an unlock and kept in memory for the run): an untagged
  entry is a login of its own at most, an entry of the app's never overrides a password set
  after it was saved, and a public key swapped in the file is never sealed to. Without an
  unlock in this run nothing is kept while locked. Older files are read once (entries as
  untagged) and written anew. The phone's `autofill-drop-<id>.json` (in the app's own
  storage) is unchanged. CRYPTO.md §3.5, THREAT_MODEL. ✅ An unlock that finds entries without
  the app's tag, or the file's keys changed, says so and writes a line in the security log
  (`DROP_FOREIGN`).
- ⬜ U93. Security review of the device-bound secrets, for an agent to research and plan before
  the proposed changes in U99 are built. The agent reads the code and
  the specs, checks each finding below in the code, looks for others in the same area,
  researches how others do it (1Password, Bitwarden, KeePassXC, Windows Hello for Business,
  the platform docs), and writes a plan for the maintainer: each problem, its severity
  against THREAT_MODEL's attackers, options with costs, a recommendation and the questions to
  decide. Nothing is built until the maintainer has chosen; the chosen steps become U items.
  Findings so far (unconfirmed where marked "?"):
  - The locked-fill device secret is a signature over a fixed challenge
    (`quick_unlock.rs`, `challenge`): static, valid until Windows Hello is enrolled again.
  - One Windows Hello opens the whole locked-fill file in the app's memory, not one password.
  - `controller/locked_fill.rs` falls back to the quick unlock's key when the item lock isn't
    on Windows Hello, while THREAT_MODEL says filling while locked needs the item lock's
    Windows Hello: code and model disagree? Then one captured secret opens both the
    locked-fill file and the vault's quick unlock.
  - Windows Hello's prompt doesn't say who asked or for what: a prompt raised by malware
    (same user, `KeyCredentialManager::OpenAsync` by the credential's name) looks the same.
    Can another program of the user open our credentials by name?
  - Without a TPM, are Windows Hello keys software keys? Then the "offline PIN guessing is
    impossible" claim doesn't hold; the app should say so (Settings → Security) or refuse.
    ✅ Said under "Unlock with Windows Hello" when the app keeps the Secret Key without a
    chip; since U99 a copy of the disk opens nothing with it (CRYPTO.md §3.1).
  - Biometrics without Enhanced Sign-in Security can be tampered with by an administrator
    (2025 research): worth telling the person whether ESS is on?
  - While locked, logins' names, usernames and websites (DPAPI), the extension's connection
    key (DPAPI) and the drop box's public key (unauthenticated) are within reach of malware
    running as the user (documented in THREAT_MODEL; is anything better possible, e.g. the
    TPM for the connection key?).
  - Memory: `process::protect_memory` keeps other programs of the user out, except the one
    that started the app, an administrator and window hooks; the key shield
    (`CryptProtectMemory`) doesn't stop code inside the process. Check what still leaves
    secrets in clear (Slint strings, the clipboard, Skia, UI Automation) and how long.
  - The agent mode being designed (browser agents asking the app to fill) adds requests
    from programs: its connection, approvals and limits belong in the same review.
  Reviewed 2026-12 (THREAT_MODEL "What a Windows Hello answer is worth"): the static secret
  and the open-by-name prompt are confirmed by reading `quick_unlock.rs` (a fixed challenge,
  RSA PKCS#1 v1.5, an unpackaged app's credential named after the vault id); the master
  password session and the hourly limit (U99 2, 3) bound what the app hands out, the NCrypt
  key per purpose (U99 6) is what removes the reusable secret.
- ✅ U100. A "critical" tier per login, above the item lock. Decided 2026-12-02 (the
  maintainer): never filled while the vault is locked (desktop extension and Android
  autofill), never offered to an AI agent nor on its rotation list, and with the vault open
  every use from the browser asks Windows Hello (or the item lock's check) even with "Ask
  every time" off or a right answer still lasting; exports keep it. A bank's login (a website
  of a bank in the bundled lists) and a bank account are always critical; others are marked
  in the editor (desktop and phone), and Password health suggests the email and account
  logins (Google, Microsoft, Apple, email providers: `health::Advice::Critical`). Format v17
  (`ItemData::critical`, last in the item layout, sharing the browser exclusion's field
  clock; VAULT_FORMAT.md); the item lock (a key of its own) stays the cryptographic tier.
- ✅ U102. Add-ons, chosen when installing (2026-12): the installer's Add-ons page offers the
  browser extension's link (on by default, recorded under `HKLM\Software\Vault\Addons`), the
  `vault` command (on) and the MCP server for AI agents (off). The MCP server is a program of
  its own (`apps/mcp`, `vault-mcp.exe`, moved out of `vault mcp`): no vault code, so an agent
  starts a process that can't open a vault. The app answers only the `vault-mcp.exe` of its
  own folder and `vault-mcp.exe` talks only to the `vault-desktop.exe` of its own; each also
  checks the other's Authenticode signer against its own (`vault_platform::signature`,
  effective once the programs are signed; a signature that doesn't verify is refused now).
  `vault-mcp` takes one line of 64 KiB at most and only each tool's listed arguments. An
  add-on left out stays off in the app (Settings says how to add it); the rotation list comes
  with the MCP server. Settings → About lists the installed add-ons and links to the
  installer for changing them. The portable zip carries every add-on. ⬜ The same signer check for the
  `vault` command's link and the browser's native host; a check of the installer on a
  machine (`iscc`, then each add-on on and off).
- ⬜ U101. One place for every session and client: Settings → Security listing the browser
  connections, the AI agent (and its list), the `vault` command's agent, the SSH agent's
  "don't ask again" and the master password session, each with its end and a Stop, and an
  "End everything and lock" (also in the tray menu and as a shortcut). Proposed in the
  2026-12 security review; most pieces exist on their own pages.
- 🚧 U94. Android autofill reported as failing. Reproduce on a device with a test vault in
  native apps and browsers. Record the Android version, keyboard, selected provider and where
  the flow stops: suggestions in the keyboard or dropdown, account selection, confirmation,
  field filling or saving. Reviewed `AutofillService`, inline suggestions, Credential Manager,
  Chromium's virtual field metadata, Bitwarden and KeePassDX. The service now scopes offers
  to Android's focused ID, accepts Chromium's multi-token hints and select controls, and
  checks the recipient and IDs in the authentication request. A confirmed dataset is single
  use. On Android 16, the request reached Vault but package visibility blocked the signer of a
  native test app without HTTPS links. Querying launcher activities let Vault check its signer.
  The repaired build offered the login on Gboard, filled both fields on confirmation, and left
  them empty on cancellation. With the vault locked, device authentication filled the native
  login, the native address field, and the login and TOTP on a local HTTPS fixture in Chrome
  158. The fixture used a locally accepted, untrusted TLS certificate. Locked personal fields
  use the same in-place quick unlock as logins and codes. Confirmed the locked card and WebView
  address offers and the app icon in Gboard. The device matrix still needs coverage for full
  card, document and bank fills, linked WebViews, saving, and other browsers and keyboards.
  Login labels now come first and are available during in-process quick unlock. When there are
  more accounts than direct offers, the account picker shows all matches. App icons and local
  website icons brand suggestions, with the Vault icon as a fallback. Password generation is
  offered in new-password fields.
  Login and time-based code suggestions require matching account metadata, including when the
  vault is locked. Signed Android addresses from password exports use the same package and
  certificate checks as addresses created in Vault.
  On Android 16 with Gboard, a native fixture offered the two matching imported accounts and
  one time-based code. Another package with the same signer received no login suggestion.
  Chrome 158 filled the chosen username and password and the local HTTPS fixture accepted
  them. The phone also reclaimed the Vault process during a native confirmation test. After
  process death, Keystore-encrypted account labels let the service offer matching accounts
  while quick unlock and the exact vault revision are current. An in-flight offer can use
  that quick unlock to finish after device authentication. Tapping a signed Android app row
  can open its verified launcher, and its locally drawn icon syncs in the encrypted vault.
  An Android 16 test killed the demo process and then filled both native form fields after
  device authentication. The rebuilt dialog revealed and hid both the login password and
  a new password. Android marked an edited autofilled value as **Update**.
  Follow the [Android test procedure](MOBILE.md#setting-up-and-checking-android-autofill).
  The next detector revision separates HTML forms and sections, scopes competing logins to
  the view group around the requested field, uses a Material wrapper's hints for its single
  editable control, and separates current, new and confirmation fields. Android saves use
  the request IDs and fields of the original offer, and skip compatibility mode where
  Android can return masked values. When Android omits group containers, the detector pairs
  an alternating username and password sequence. On Android 16 with Gboard, the verified
  offer filled both fields of the second form and left the first empty. An Android save
  prompt showed the username from the first screen of a two-step login and saved it.
  Cancelling a native passkey creation left the test vault unchanged.
  Settings → Security sets the master password session to 1–24 hours (12 by default).
  Locked autofill data and passkey selections require a current session.
  The Authenticator list can reveal or copy a guarded code after its item check. It restores
  a lock opened just for that use, keeps only the current revealed code, and can draw the
  timer when it knows the code's period.
- ⬜ U95. Review the browser extension with the desktop vault locked. Map what the app and
  extension allow while the vault is open or locked and while the app is closed or the
  extension is disconnected. Cover login discovery and metadata, password fill and copy,
  one-time codes, passkeys, cards, identities and the save/update queue. Check the toolbar
  window, suggestions under fields, native messaging and agent mode. Compare the observed
  behavior with [THREAT_MODEL.md](THREAT_MODEL.md) §3 and list findings with evidence, impact
  and proposed fixes. Coordinate with U93 for the Windows Hello keys and on-disk data.
- ⬜ U96. Harden browser autofill across lock transitions. Use U95 to decide which approvals
  and requests should expire when the vault locks, the app disconnects, the Windows session
  locks or the destination changes. Evaluate a one-use approval scoped to the selected
  login and the intended tab, document and origin, with the destination checked again
  before filling. Review what is retained in the toolbar, in-page suggestions and pending
  requests. Add regression tests for stale approvals, same-origin navigation, tab changes,
  frames, reconnects and agent requests that overlap a lock. Verify the approved flows in
  Chrome, Edge and Firefox with a test vault.
- ⬜ U97. Design controls for using the extension with the vault locked. Evaluate a mode that
  requires unlocking the app, a mode that offers fill only from the toolbar, and a per-site
  or per-login policy for fills while locked. Compare how much account information each
  mode shows before verification and what feedback the user gets when filling is blocked
  or a save is queued. Use the review in U95 and the earlier locked-fill proposal to decide
  defaults and whether the controls belong in the desktop app or the extension.
- ⬜ U98. Research browser-extension features and propose a shortlist. Compare the current
  extension and roadmap with the official documentation for 1Password, Bitwarden, KeePassXC
  and the browsers' built-in managers. Look for gaps in everyday use, privacy and recovery.
  Candidates include resuming a fill after unlocking with an explicit confirmation,
  reviewing and removing pending saves, and local diagnostics for autofill conflicts or
  pairing failures. For each proposal, record the user problem, what Vault already does,
  the required permissions, security trade-offs and a suggested priority.

### M12 — The `vault` command, complete ✅ (`apps/cli`, [docs/CLI.md](CLI.md))

The command reviewed against other managers' (1Password's `op`, Bitwarden's `bw`,
`keepassxc-cli`, `pass`/`gopass`), made to run on Linux servers over SSH, and given a full-screen
interface.

- ✅ C1. docs/CLI.md: what the other commands do and what was taken, every command, unlocking on
  each platform, the interface, exit codes, security notes.
- ✅ C2. Linux: the Secret Key in the Secret Service keyring when one answers; without one
  (a server over SSH) typed at unlock, or sealed in a file under a passphrase of its own on
  request (`vault remember --sealed-file`, the sealed export's construction, CRYPTO.md §2.2.2);
  files 0600 and folders 0700 (mask 077); no core dumps, not dumpable; `clip` only with a
  display. Windows keeps the TPM and the app link as they were.
- ✅ C3. Secret references `vault://<item>/<field>`: `vault read`, `vault clip` (cleared after
  the device's seconds), `vault run` with references in the environment, `--env-file` `.env`
  files and `--env`, `vault inject` templates; an item named exactly (title or id), never
  guessed. From the agent, the desktop app (Windows, approved there) or the vault opened here
  once.
- ✅ C4. `--json` on `list`, `show`, `totp`, `info`, `status` (secrets only with `--reveal`);
  `--quiet`; `--local`; exit codes 0–5 (not found 3, refused 4, locked 5).
- ✅ C5. No secret as an argument: no password flags; `--totp VALUE` refused (exit code 2):
  `--totp -` asks at a hidden prompt or reads stdin, `edit --totp ""` removes a code.
- ✅ C6. Sessions on Linux: `vault unlock` starts a detached agent holding the vault key sealed
  in memory (handed over a pipe), on a 0600 socket in `$XDG_RUNTIME_DIR/vault`, same-uid peers
  only (`SO_PEERCRED`), reads only, idle timeout (10 min by default), `vault lock`, `vault
  status`; THREAT_MODEL.md §2.4. On Windows the open desktop app answers first (C9).
- ✅ C7. The full-screen interface (`vault`, `vault ui`; ratatui + crossterm): unlock (asks for
  the Secret Key, the sealed file's passphrase or a second recovery part only when needed),
  list with live search and categories (favorites, kinds, folders), the item with masked
  secrets (shown 15 s), copy with clearing, live one-time codes with a draining bar, the
  generator, password health, sync now, lock; idle lock, alternate screen wiped on quit, lock
  and crash, NO_COLOR, two panes or one by width; logic and screen snapshots tested.
- ✅ C8. CI builds and tests the command on Linux (with a keyring of the job's own); releases
  carry `vault-cli-linux-x64` and `vault-cli-linux-arm64`, listed in the signed manifest.
- ✅ C9. The agent on Windows: a named pipe of the signed-in user's alone (explicit access
  list, remote clients refused, the name taken first), answering only the same `vault.exe`
  (its process checked) and asked only where that program serves; its process closed to other
  programs of the user, the key shield, idle timeout, ended when Windows locks, another user
  takes the console, the user signs out or the computer sleeps. The desktop app still answers
  references first. On both systems the agent answers `add`, `edit` and `rm` (to the trash),
  unless `vault unlock --read-only`; `passwd`, `renew-key`, `recover`, `kit`, `part-picture`,
  `keyfile`, `remember`, `import`, `sync` and `rm --permanently` still ask for the master
  password. `vault rm` moves to the trash; `--permanently` deletes for good.
- ✅ C10. `vault run` masks each injected secret (4 bytes or more) in the program's stdout and
  stderr as `<concealed by vault>` (aho-corasick, a secret split across reads still found,
  output that can't start a secret never held back; `--no-masking`; Ctrl+C left to the
  program); `vault completions <bash|zsh|fish|powershell>` (clap_complete); `vault edit
  --field / --hidden-field / --rename-field / --hide-field / --unhide-field / --remove-field`
  (and `--field`, `--hidden-field` on `add`), a hidden value only typed or read from stdin.
- ✅ C11. `tests/cli.rs` runs on Linux too (CI's `linux-cli` job), with the tests' own
  credential folder.

## Order for the remaining work

1. Start with counter-based codes on desktop (M7.7), the five-character code option and
   Android transfer QR imports (F20). Then handle the
   desktop folder tree, file associations, and interface accessibility (M4, M7.7).
2. Check browser and Android flows with test vaults. Diagnose Android autofill (U94),
   verify the implemented provider changes (U63, U67–U75, U90), and exercise the extension
   in Chrome, Edge and Firefox (M5, S24, F5, U92). Verify the portable and installed copies
   and the release executable's memory protections separately (U49–U51, S14).
3. Review the extension's lock states and device-bound secrets (U95, U93), then work
   through lock transitions, user controls and Windows Hello hardening (U96, U97, U99).
   Compare extension features before selecting the next additions (U98).
4. Implement offline leak checks (M4), Android fonts, a Portuguese word list and Credential
   Manager passwords (M7), then CLI parity and desktop ports (M8, F15). Implement sync while
   locked and over LAN or cloud drives (M6), hardware keys, sharing, and the Windows passkey
   provider (F6, F13, F14) according to their platform dependencies. Revisit the remaining
   agent flows (U92) after reviewing the extension's approval and lock states.
5. Complete signing and store listings (M5, M9, S15, F12), the remaining release and device
   checks (M7, M9, U49–U51), and the external audit (M9) as their accounts and environments
   become available.

## Engineering practices

- Tests: unit + known-answer vectors + property tests (`proptest`) + fuzzing (`cargo-fuzz`).
- `cargo deny check advisories` passes with nothing ignored (`deny.toml`).
- CI (GitHub Actions, `.github/workflows`): `ci.yml` (fmt, clippy `-D warnings` and tests on
  Windows, the WebAssembly build, the extension's tests, the core and protocol tests on Linux,
  the server's Docker image), `security.yml` (cargo-deny every push and every day, gitleaks
  over the history, zizmor, dependency review on pull requests), `codeql.yml`, `scorecard.yml`,
  `fuzz.yml` (every fuzz target five minutes a day, a finding kept as the run's artifact);
  Dependabot for cargo, actions, Gradle and Docker. ✅ Licences in cargo-deny: every
  dependency's licence one of `deny.toml`'s, all compatible with the GPL.
- Every change to the file format bumps the format version; old versions are rejected unless an
  explicit migration exists.
- Commit messages and code in English.

The Windows installer has separate add-on and shortcut pages and keeps previous choices on upgrade. It stops the update service and closes the installed desktop, native host, CLI and MCP before replacing files. It asks the desktop to close first, then stops it if it remains in the notification area. The TUI verifies protected item visits and uses a scrolling field view for long items.

Format v18 adds a whole-item lock policy alongside secret checks. Browser and AI exclusions use both previous flags. The Windows installer can provision a private Documents/Vaults folder and includes a local maintenance installer.
