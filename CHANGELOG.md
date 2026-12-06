# Changelog

What each release brought, newest first. A version's section is the text of its GitHub
release (`.github/workflows/release.yml`), so write it for the people who install it. Alpha:
never use the apps with real passwords yet.

## [Unreleased]

## [0.7.3] - 2026-12-06

### Added
- Android can show system notifications for sync changes and problems, app updates and
  new breach results. Turn them on in **Settings → Appearance → Notifications**.
- The browser extension shows the connected vault's name, a mark, the browser name and
  the short connection code from the desktop app.
- Identity suggestions in browser forms show distinct values for the focused field.
  Selecting a value fills just that field.

### Fixed
- Android autofill recognizes app links imported from Google by their package and signing
  certificate. The keyboard offers matching accounts and opens the account picker directly
  when needed.
- The browser extension distinguishes sign-up fields from sign-in fields, fills a password
  that appears after the username in the same form, and limits the locked vault's list to
  the current site when whole-vault listing is off.
- Card suggestions show the network and last four digits. Payment fills recognize more
  expiry formats and stay within the selected form.
- Password health restores completed local results on desktop. The password strength
  display restores the last valid measurement for a protected item on desktop and Android.
  On desktop, the reuse warning opens a list of the other logins using that password.

### Security
- Android blocks screen capture while showing secrets, even when ordinary captures are
  enabled. The browser warns about HTTP and allows an explicit fill from the verified
  toolbar only for the exact saved origin on a private address or localhost.
- Both lockfiles resolve RSA 0.10, which fixes the Marvin timing advisory. New APK signing
  keys default to ECDSA P-256. This release uses the same signing keys as 0.7.2.

## [0.7.2] - 2026-12-06

This release is signed with the new manifest and Android keys. If you are on 0.6.1 or
earlier, install 0.7.1 first to receive those keys through the updater. Vault format v18
stays the same.

### Added
- Android has a master password session of 1 to 24 hours (12 by default). While it lasts,
  device authentication can confirm autofill from the locked vault.
- The desktop's **Settings → Appearance → Notifications** controls Windows alerts for
  browser use, pending saves, leaked passwords and updates.

### Fixed
- In the Android Authenticator, reveal or copy a protected code from the list and confirm
  its item lock there. After Vault reads the code's timing, the timer stays visible while
  its digits are masked.
- Android keeps competing sign-in forms separate and saves a two-step login with the
  username from the original request. It separates current, new and confirmation fields
  when a password changes.
- The browser extension waits for native form submission after validation and scopes
  script-controlled forms to their own fields. Explicit passkeys use the in-page card or
  the toolbar popup for typed checks.
- On the desktop, a protected card asks on the first click of its eye. Identity documents
  show their numbers according to each field's visibility setting.

### Changed
- Password health keeps the results of breach checks across restarts on the desktop and phone.

## [0.7.1] - 2026-12-04

Fixes for the phone's autofill, Password health and the item lock's check. Signed with the same
keys as 0.7.0. This version carries the keys used to sign 0.7.2. Same vault format as
0.7.0 (v18).

### Fixed
- **The phone's autofill offers "Fill from Vault" again while the vault is locked.** Since
  0.7.0 a locked vault offered only the account names kept for fingerprint unlock, and nothing
  at all without them, so most forms in apps and browsers got no offer. Chosen, the offer opens
  the vault with your fingerprint (or the app) and you pick the login. With the vault open, the
  offers no longer depend on the phone having a fingerprint set up.
- **Windows Hello comes first for a locked item's check on the desktop.** Password health's
  Check, an export or the kit asked for the master password or the PIN at the first click and
  only called Windows Hello at the second; an item lock checked with the master password now
  takes the vault's Windows Hello there too. What you type is asked only where Hello can't answer.
- **The phone's Password health Check** shows its progress ("Checking 40/120…") and asks the
  item lock first, so locked logins are checked too; declined, it checks the others and says
  how many it left out.
- **The phone asks your fingerprint or face before the PIN** when a locked item's secrets are
  shown, as it already did for a copy; the PIN or password comes last.

### Changed
- **A login you already have is asked about before it is saved again:** a new login with the
  same username for the same site (or, without a site, the same name) as one in the vault asks
  "Save anyway" first, on the desktop and the phone. Android's "Save to Vault?" updates the
  login you have instead of adding a copy, and so do logins saved while the vault was locked.
- The desktop's sync button turns while the vault syncs.

## [0.7.0] - 2026-12-04

The browser extension must be 0.6.0 or newer (the app hands it 0.7.0). This version saves
vaults in format v18: devices still on 0.6.1 or older stop syncing that vault until they
update. Remote sync now needs HTTPS. Install 0.7.0 or 0.7.1 before updating to 0.7.2,
which is signed by the new keys (see "New signing keys" below).

### Added
- **AI agents can sign in for you without seeing a password.** An agent that drives your
  browser (Claude Code with Claude in Chrome, Codex) asks the app through `vault-mcp.exe`, the
  new MCP server: a program of its own with no vault code in it, installed only when you
  choose it, and answered by the app only from the app's own folder. You connect it once with the code it shows and your
  master password; then each sign-in is shown in the app with the site and its logins, you
  pick one and approve with Windows Hello, and the browser extension fills the page, sends
  the form and clears what it filled. The agent only hears how it went, and whether the vault
  has a login for a site. Off by default: Settings → Security → AI agents, and "An AI agent or
  a program is using this browser" in the extension. `vault-mcp --install-skill` gives the
  agent its instructions. Connections last up to 15 minutes. The Security log records agent
  activity, and separate master-password confirmations can allow automatic fills or saves
  until the vault locks or the connection ends. `vault_review_save` uses the extension's
  existing Save or Update offer.
- **Let an AI agent change your weak passwords.** On Password health, with an agent
  connected, "Let … change these" picks the leaked, weak and reused logins (never one behind
  the item lock); you allow the list for 1 to 8 hours with your master password. The agent
  signs in to those sites and changes their passwords without asking each time: the app makes
  each new password and **saves it in the login as pending before it is typed**, so an
  interrupted run never loses one, and the login keeps its password until the agent says the
  site took the new one (the old one stays in its history). Stop it any time on Password
  health. The agent sees only each login's id, site and progress.

- **Choose the add-ons when you install.** The installer's Add-ons page offers the browser
  extension's link (on), the `vault` command (on) and the MCP server for AI agents (off); run
  it again to add or remove one. An add-on left out stays off in the app, which says how to
  add it.
- **The item lock on the phone, as on the computer.** Settings → Security → Item lock chooses
  the check (master password, PIN or another password), "Lock every secret", "Lock every item"
  and a new PIN, saved with your master password. A login behind the lock now shows on its
  page with its password and code masked; the eye or the copy asks first, with your
  fingerprint where "Open locked items with the fingerprint too" is on (a copy of the lock's
  key that only the phone's secure hardware releases), else the PIN. Only "Lock this item",
  "Lock every item" and bank items still show just the lock's card.
- **Phone: Password health checks every password on a tap.** "Check" looks all saved
  passwords up in the breach service now (beside "Check a password"), even with the daily
  watch off.
- **Phone: the vault says when it is about to lock by itself.** The last 30 seconds count
  down at the bottom of the screen, and the unlock screen says after how many minutes
  without use it locked.
- **Phone: Android autofill shows whose login it is.** Each suggestion carries its account
  and the app's own icon, with a picker when an app or site has several logins. A login is
  filled only in the app or site it belongs to (its package and signing certificate, or its
  HTTPS address), and saving one from an app names that app first.
- **KeePass import brings tags and groups.** A KeePass database's tags, attachments and groups
  (as folders) come in, and the KDBX export writes native tags.
- **The sync server can update itself.** An opt-in timer on the host installs a new release
  only after checking the release's signed manifest and the image's build attestation.

### Security
- **The master password session.** Windows Hello now stands in for your master password for
  a few hours after you type it (12 by default, 1 to 24, Settings → Security), instead of
  days. When the session ends the vault locks, an AI agent is disconnected, and Windows Hello
  and filling while locked wait for the master password. Filling while the vault is locked
  also stops after 10 passwords or codes in an hour, and after the app restarts until you
  open the vault once.
- **Windows Hello can no longer become a second way into the vault.** Its answer is the same
  every time, so a program that got one Windows Hello prompt approved could keep it and, with
  the files on your disk, open the vault without the master password or the Secret Key. Now the
  files Windows Hello opens are locked with the vault itself: after the app starts, the master
  password comes first (once), then Windows Hello works for the rest of the session. The
  "ask at start" option is gone, since this is always so.
- **Filling while the vault is locked keeps nothing on disk.** The passwords the extension may
  fill are kept, encrypted, in the app's memory from the moment you open the vault (no setup
  prompt any more), and are gone when the session ends, when Windows sleeps or when the app
  closes. Each one still asks for Windows Hello, which is no longer asked at all for a request
  the app would refuse. A login behind the item lock is filled only with the item lock's own
  Windows Hello: before, Windows Hello for unlocking the vault filled a PIN-locked login too.
- **A program on your computer can no longer change a saved password through the browser's
  drop box.** Logins the browser saves while the vault is locked wait in a file until you open
  the vault; any program could add to that file and, at the next unlock, replace the password
  of a login you have. Now the app vouches for each login it puts there with a key only the
  open vault and the app's memory hold: anything else in the file is at most added as a login
  of its own, never a change to one, and a password saved there never replaces one set later.
  Saving while locked works once the vault was opened since the app started.
- **New signing keys, taken over in two steps.** This version trusts a second pair of release
  keys besides the first, and the phone app accepts an update signed by a new certificate when
  the old one vouches for it (Android's proof of key rotation). It is still signed by the first
  keys; the next version, at least a week later, is the first one signed by the new keys. Update
  to this version before that one: a copy that skips it has to be installed again by hand.
  docs/CODE_SIGNING.md lists the new keys and certificate.
- **Fixes from the security audit of 2026-12-04.** A save is read back and checked before it
  replaces the vault file, with encrypted backups kept in the app's own folder. While the
  vault is locked, the phone's autofill offers only the account names kept for that, and never
  a critical item (marked, or a bank's). An AI agent's fill belongs to the connection that
  approved it and to that page, and is checked again before the page is sent. Imports refuse
  files over their size limit before reading them. The sync server checks an upload's signed
  digest before taking its body, and a removed device can't be enrolled again over its old
  copy.
- **Releases refuse a key change too soon.** A release signed by a new key less than 7 days
  after the one that carried it now fails instead of only warning.

### Changed
- **Website icons for nearly every site:** the icon fetch now asks each site as a browser
  does, follows its redirects and cookies for that one fetch, reads long pages, compressed and
  unusual icon files, and tries the site's main domain; a well-known site that turns it away
  shows its brand mark (Simple Icons, bundled, nothing fetched). Icons are still asked of each
  site directly, never of an icon service; four sites are asked at a time, and dark icons get
  a light tile so they show on the dark theme. Of 159 popular sites, the icons found went from
  119 to 151, and 3 more show their bundled mark.
- Releases need one approval instead of two: a single job signs the phone app and the release
  manifest, checks both the way the apps will, and publishes. The phone app is built unsigned
  and signed only there, and every build tries the signing with throwaway keys.
- Faster and steadier checks on GitHub: documentation-only changes skip the builds, the code
  scanning of main is no longer cancelled by the next push, the phone app's resources and Java
  are checked on every push, caches aren't filled by pull requests, and downloads are retried.
  `tools/ci-local.ps1` runs the same checks before a push.
- **Remote sync needs HTTPS.** Plain `http://` works only on this computer (loopback);
  a server or WebDAV elsewhere, a tailnet included, needs an `https://` address.
- **Delete moves to the trash first.** On the desktop and the phone an item outside the trash
  goes to the trash; "Delete for good" is offered only there. A locked item's actions (edit,
  move to the trash, auto-type, the menu's copies) ask its check first, and on the phone the
  item lock is asked again after an item is removed.
- **The installer installs only in Program Files.** A custom folder is refused, and the
  folder is checked before anything is copied. Moving an older install there turns off its
  old update service and takes its folder off the PATH.
- **Vault formats v15 to v18:** website icons kept in the vault, so every device shows the same
  one; sync combines changes to different fields of one item; an item can be marked critical
  (never offered to the browser or an agent); "Lock every item" saved in the vault.

## [0.6.1] - 2026-11-30

The browser extension must be 0.6.0 or newer (the app hands it 0.6.1). This version saves
vaults in format v14 (bank accounts): devices still on 0.6.0 or older stop syncing that vault
until they update.

### Added
- **Bank accounts:** a new kind of item on the desktop and the phone, with the account's
  holder, linked cards and separate passwords for online banking and the ATM. For Brazilian
  accounts, the bank code identifies the institution. You can copy the branch, account number,
  holder's CPF or CNPJ and each Pix key individually. International accounts support IBAN,
  BIC / SWIFT and routing numbers. Accounts have their own list (Bank accounts in the sidebar, the bank button on the
  phone), and the JSON export, the protected export and KeePass files bring them back whole
  (CSV and CXF keep their details as fields).
- The browser extension can fill document and bank fields after you select an item and
  verify with Windows Hello or the item lock. Address fills also include the house number,
  complement, neighbourhood and mobile number. On Android, an open vault can fill contact,
  address and payment card fields, plus recognised document and bank fields in HTTPS web
  views. Confirm with the phone before each fill. Enter the card security code yourself.
- **`vault unlock` on Windows too:** on a computer without the desktop app (or with it
  closed), `vault unlock` keeps the vault open for your next commands, through a pipe only
  you and the same `vault.exe` can use; it locks after the idle minutes, with `vault lock`,
  and when Windows locks or the computer sleeps. The open desktop app still answers first.
- **Changes without the master password while unlocked:** `vault add`, `vault edit` and
  `vault rm` go through the agent of `vault unlock` (Windows and Linux); `vault unlock
  --read-only` keeps the old behaviour. Keys, the kit, recovery and deleting for good still ask
  for the master password.
- **`vault run` hides your secrets in the program's output:** each one it injected shows as
  `<concealed by vault>` in what the program prints (`--no-masking` for the raw output).
- **Shell completions:** `vault completions bash|zsh|fish|powershell` (docs/CLI.md says where
  to put them).
- **Custom fields from the command line:** `vault edit` adds, changes, renames, hides, shows and
  removes an item's extra fields (`--field`, `--hidden-field`, `--rename-field`,
  `--hide-field`, `--unhide-field`, `--remove-field`); a hidden value is typed, never written
  on the command line.
- **The sync server on the internet, if you choose:** `vault-server serve --funnel` puts it
  behind Tailscale Funnel for devices that can't run Tailscale; docs/SERVER.md, "Running it
  publicly", says what that exposes (and that the vault's secrets stay as safe).
- **A test website** (`tools/test-site`): every kind of form the apps and the extension deal
  with (sign-in, one-time codes, passkeys, sign-up rules, password change, identity, cards,
  card frames from another origin, hidden fields, a covered page), served over plain HTTP and
  HTTPS with a self-signed certificate on one port, for trying them by hand.

### Changed
- **`vault rm` moves the item to the trash,** as the apps do (they restore it for 30 days);
  `vault rm --permanently` deletes it for good, from every device, and always asks for the
  master password.
- **`--totp VALUE` is refused:** a one-time code's secret written on the command line stays in
  the shell's history. Use `--totp -` (a hidden prompt, or standard input with
  `--password-stdin`); `vault edit --totp ""` still removes a code.
- **The installer no longer asks for a language:** it speaks Windows' own (Brazilian Portuguese
  or English); the app keeps its own language setting.
- **The installer asks about the `vault` command:** whether to install it (on by default)
  and whether to add it to PATH; installing again without them removes them, and an update
  keeps your choices.
- **Codes are moved by press and hold on the desktop:** hold a code's row for a moment and it
  lifts; drag it up or down (the page scrolls at its edges) and let go. A click on the code
  still copies it; Escape puts a held row back.
- **The secure desktop shows what you type in the middle of its field,** growing to both
  sides, each wrapped line centred.

### Fixed
- **The desktop's security log turns its pages:** ten lines a page, as on the phone, so
  ‹ › show once it holds more than ten (they needed 26 before).

- **The sync server behind a proxy counts each client apart:** behind `tailscale serve`,
  Caddy or Docker, one stranger's failed tries could slow every device's enrollment, and slow
  requests could fill the connections of all. `vault-server serve --proxied` (on with
  `--tailscale`, set in both compose files) counts clients by the address the proxy names;
  every server also limits the requests one client has in flight and the time a small body
  may take, and sends copies and phone app packages from their files instead of holding them
  in memory.
- **The app's local pipes can't be held:** a program that asked the update service (or the
  browser link) something and never read the answer kept it busy for good; now 5 seconds at
  most.
- **The browser extension honours "One right answer lasts":** with a minute or five chosen in
  Settings → Item lock, showing, copying or filling a password or code from the extension no
  longer brings up Windows Hello or the PIN every time; one right answer (also the one that
  opens the extension's window) lasts as long as it does in the app. Passkeys still ask
  whenever the site asks to verify you.
- **One-time codes keep time:** the extension's codes count down with the app's clock (they
  could be a second or more late), for every period, and the app's own codes change on the
  second instead of up to a second after it.
- **A double click on the extension's eye** no longer shows a code that keeps coming back
  after it is hidden.
- **One-time codes follow the certificate check:** on a site whose certificate Windows doesn't
  trust, the extension fills a code only after "Fill anyway", as it does a password or card.

## [0.6.0] - 2026-11-29

Vaults are saved in format v13 (the order of the Authenticator's codes, kept in the vault so
every device shares it): update every device that opens the same vault. The browser extension
must be 0.6.0 too; the app hands it its new version.

### Added
- **The `vault` command, complete, on Windows and Linux (x64, arm64), over SSH too:** run
  `vault` alone for a full-screen interface (search, categories, masked secrets shown for 15
  seconds, live one-time codes, the generator, password health, sync, lock when left idle,
  nothing left in the terminal's scrollback). For scripts: `vault read vault://item/field`,
  `vault run` with references in `.env` files, `vault inject`, `vault clip` that clears
  itself, `--json` and exit codes that say why. On a Linux server `vault unlock` keeps the
  vault open for a few minutes for your next commands, and the Secret Key can be kept sealed
  under a passphrase where there is no keyring (`vault remember --sealed-file`). See
  docs/CLI.md.
- **An installer for Windows** (`Vault-Setup-<version>.exe`): Vault in Program Files for
  everyone on the computer, where only an administrator can change it, in English or
  Brazilian Portuguese, with a Start menu shortcut, an optional desktop one and the `vault`
  command optionally on PATH. A small update service installs each new release, signed by the
  project's key, once Vault is closed or when you choose Install now; Settings → About turns
  that off for the computer.
- **A portable copy** (`Vault-portable-<version>.zip`): everything it keeps stays in its
  folder, for a USB stick; nothing changes on the computer unless you turn it on there, your
  Secret Key stays on each computer, and a new version is put in place on a click.
- **What's new:** after every update, the bell in the title bar and Windows' notification say
  what the new version brings, and Settings → About shows it at any time.
- **Updates:** every start looks for a new version, an update that is ready asks to restart now
  or later, and after Close and install the update service opens Vault again for you.
- **Phone, autofill:** logins in the keyboard's bar (Android 11+); an app that a website lists
  (its Digital Asset Links file, checked online) can use that site's login and passkey, and can
  be linked to it so it shares the password and the two-step code; the code of a login is
  offered in a site's or app's code field. Linked apps show on the item page, on the phone and
  the computer, and `app:` finds them.
- **Browser extension:** a card is filled only after you type its security code (never filled
  from the vault); a site whose certificate Windows doesn't trust is said, and filled only after
  Fill anyway; cards and addresses are offered only where the page asks for them, cards with
  their network's mark; codes show their seconds, pie and line before they are opened, and a
  click copies them.
- **Sync server:** `vault-server serve --tailscale` puts Tailscale's HTTPS in front by itself,
  and `compose.tailscale.yaml` runs Tailscale beside the server in Docker.

### Changed
- **Password health** redrawn: the leak check, what the score means and the score side by side;
  a card for each problem; the logins in one table (on the phone, each login's problems as
  tags in their colours).
- **Authenticator:** the seconds by the code, then its pie, a line along each code that runs
  out, and codes dragged into an order kept in the vault.
- **One right answer lasts** in the browser too, and **filling while locked** works with
  Windows Hello's quick unlock.
- **The secure desktop's field** is a line again, wider, and its crossed eye is drawn properly
  on Windows 10.
- **Phone:** the vault's filters keep their whole names, favourites, passkeys and the trash sit
  beside Folders, and Folders always shows (with "Create your first folder" when there is
  none); the fingerprint key works only while the phone is unlocked.

### Fixed
- Add to a browser opens the extensions page (the address is typed into the new tab).
- The phone's sideways drag on a code acts when the finger lets go.
- The passkey provider no longer signs a client data hash an app sent, and an app's new
  passkey no longer replaces a site's.
- Autofill's windows are always kept out of screenshots, and a change-password form saves the
  new password.

## [0.5.0] - 2026-11-29

The biggest release so far: the desktop app updates itself, the master password can be typed
on a secure desktop, every use of a secret can ask first, and the browser extension opens only
for you. Two rounds of the maintainer's own testing went into it.

### Added
- **The desktop app updates itself:** it looks for a new release every hour (Settings →
  About), downloads it, checks it against the release's signed manifest and swaps it in; you
  choose when it restarts. This release is the first one most people will take that way.
- **A signed release manifest:** every app takes an update only when the release's
  manifest.json carries a signature by one of the project's keys, and the package matches the
  size and SHA-256 it lists (desktop, phone, browser extension, sync server).
- **Type the master password on a secure desktop** (Windows): Windows' own secure screen where
  its policy puts the password prompt there, else a desktop of the app's own that other
  programs can't watch, now with a cursor you can move with the arrows or a click.
- **Every use can ask first:** with the item lock on, showing or copying a password, a code, a
  card's number or a hidden field asks for Windows Hello (or the fingerprint on the phone) or
  the item lock's PIN; "One right answer lasts" one use, 1 or 5 minutes.
- **A security log** of what was done with the vault on each device (unlocks, wrong
  passwords, what the browser extension was given, exports, the kit, devices), with where each
  line came from and the device's name and address; kept for two weeks.
- **Item pages and editors redesigned** on the desktop and the phone; tags, expiry dates,
  templates, an archive, a trash that empties after 30 days, and earlier versions of every
  item that you can restore (vault format v11), and a vault icon of its own (format v12).
- **Identities** with Brazilian documents and the address filled from its CEP on a click.
- **SSH keys:** make Ed25519, ECDSA or RSA 4096 keys in the editor, an SSH agent that asks
  before each signature, and OpenSSH pointed at it in one click (Windows).
- **Auto-type** of a login into the window behind the app (it never presses Enter).
- **Password health** redesigned, with checks made offline: sites that offer one-time codes or
  passkeys you don't use yet, websites saved without HTTPS, and warnings you can ignore.
- **Authenticator:** paste a screenshot of a QR code (Ctrl+V), read even when small or on a
  dark page; the issuer and the account go into the code's notes.
- **The browser extension** redrawn to match the apps, opened with Windows Hello or the item
  lock's PIN, with favourites, search from anywhere, "Open in Vault", cards and addresses
  filled from the vault, rules per site, and a manifest of its own for Firefox.
- **The `vault` command** asks the open app for secrets: `vault run`, `vault inject` and git's
  credential helper, each use approved in the app.
- **Import and export:** the Credential Exchange Format (CXF), a KeePass (KDBX 4) export, and
  other authenticator apps' exports.
- **On the phone:** Vault opens .vault files from the file manager; RSA 4096 SSH keys; notes
  on authenticator codes; a card's number, CVV and PIN shown one at a time, each after the
  fingerprint, with "One right answer lasts" so it asks less often; an eye on each of the
  kit's parts in Forgot password.
- **The sync server updates itself** when run as a program (`--self-update`, or
  `vault-server update` once), and `vault-server status` says what it holds.

### Changed
- One-time codes stay shown until you hide them again (desktop, phone and extension), with
  their seconds left always in view.
- The emergency kit's PDF can be saved protected by a password derived from your keys.
- "Add to a browser" opens a new tab in Chrome and Edge and copies the extensions page's
  address (they refuse to open it for another program).

### Security
- Unlock attempts are counted on each device, with a growing wait after the fifth wrong one
  (on the phone, optionally removing its copy after ten).
- The app's window is kept out of screenshots and screen sharing unless you allow it, and
  never while a secret is on screen.
- The extension's window gets nothing from the app until you are verified in it.

### Fixed
- The phone clears a copied secret from the clipboard even while it is in the background
  (Android refused the check it made first, so the secret often stayed).
- The phone's one-time codes no longer run up to a second late.
- The phone: a login's password no longer moves into a card's PIN when the kind changes; a
  code no longer says "Copied" when nothing was copied.

## [0.4.7] - 2026-11-27

Passkeys on the phone, in the field's suggestions and in Firefox; the protected export keeps
everything.

### Added
- **Passkeys on the phone** (Android 14 and later): turn Vault on in the phone's settings
  (passwords, passkeys and accounts), and in Chrome's autofill services. The phone's browsers
  and apps then sign in with the vault's passkeys and save new ones in it, after a
  fingerprint or the phone's lock; with the vault locked, the fingerprint opens it for that
  one request. A web page's passkeys go only through a browser known by its certificate; any
  other app's answer names that app, so a site refuses it for another site's passkey. New:
  tell us how it goes on your phone.
- **Passkeys in the field's suggestions** (Chrome, Edge): when a site offers passkeys in its
  sign-in field, the card under the field lists the vault's passkeys for that site above the
  logins; picking one signs in with the same checks as the passkey window. Sites with no
  passkey in Vault, or a locked vault, keep the browser's own suggestions.
- **Firefox** (153 and later), loaded as a temporary add-on for now: filling and saving
  happen in the extension's window, since Firefox can't confirm a card in a page is
  uncovered, and the toolbar button shows "1" while a login waits to be saved. Passkeys use
  Vault's window. The desktop app's Browser extension setting points Firefox at it too.
- **Every passkey in one place:** a Passkeys tab on the desktop and a passkey filter on the
  phone list each item that keeps one.

### Changed
- **The protected export (.vaultx) keeps every item whole:** attached files and passkeys,
  with their private keys, come back on import, and passkey items stay passkey items. Whoever
  has the file and its password can sign in with those passkeys: give it a long password.
  The plain JSON and CSV exports still leave files and passkeys out.

## [0.4.6] - 2026-11-26

The Windows apps are harder to take over through a memory bug. Nothing changes on the phone.

### Security
- **Control Flow Guard** in the desktop app, the `vault` command and the server for Windows.
  Windows stops the program when a call through a function pointer goes anywhere but the
  start of a real function, so a memory bug in C code or in `unsafe` Rust ends in a crash
  instead of handing over the program. It covers the apps' own code and the C built with
  them (ring, SQLite); the Rust standard library and Skia come precompiled without it.
- Every release checks each Windows exe for ASLR, DEP and Control Flow Guard before
  publishing it.
- The release no longer runs an install script downloaded during the build: the Linux
  server's builds use the rustup that comes with the runner (code scanning's
  Pinned-Dependencies alert).

## [0.4.5] - 2026-11-26

Updates that hold up on a network that stumbles.

### Fixed
- **An update from GitHub failed on a phone whose DNS fails for a moment** ("No address
  associated with hostname", seen for every app on that phone): the request for the release
  and the download are made again after 2 and 5 seconds when the network failed them (never
  when GitHub answered, nor after a timeout). The desktop's look for updates does the same.
- The phone's look for updates on its own, when GitHub couldn't be reached, is made again in
  5 minutes instead of the next hour.

## [0.4.4] - 2026-11-26

The phone app opens again, and every app now hears of a new version within the hour, so a fix
reaches everyone the same day.

### Fixed
- **The phone app closed as soon as it started (0.4.2 and 0.4.3).** Skia, which draws its
  screens, came built with a newer Android NDK than the one the app was built with, so Android
  couldn't load the app's library. It is built with NDK 30 now, and every release checks that
  the library loads on Android before it is signed.

### Added
- **The phone takes updates from GitHub** (Settings → About and updates → Get updates from:
  GitHub, the default, or your vault server). The package is taken only if it matches the
  SHA-256 GitHub lists for it, and Android installs it only when it is signed with the same
  key as the app already there.
- **Updates are looked for by themselves:** the phone every hour while a vault is open, the
  desktop app a moment after it starts and every hour while it runs (a notice says when a
  newer version is out). One anonymous request to GitHub each time; a switch next to Check for
  updates turns it off.

### Security
- The phone app's Java side may no longer use plain http (`usesCleartextTraffic="false"`);
  the app's own connections were never affected by it and keep refusing http:// except to the
  phone itself or a Tailscale address.

## [0.4.3] - 2026-11-26

Updates that find their own way: the sync server follows the releases and hands each new phone
app to your phones, and the desktop app is one file that checks for a newer one when you ask.

### Added
- **The sync server follows the releases** (`--app-updates LUKER2DW/Password-manager`, set in
  `apps/server/compose.yaml`): every 6 hours it asks GitHub for the newest release, downloads a
  newer phone app, checks it against the SHA-256 GitHub lists and offers it to the phones
  (Settings → Updates). Its log says when a newer server is out. `vault-server fetch-app` does
  it once, now.
- **Check for updates** in the desktop app (Settings → About): asks GitHub only when you press
  it, says whether a newer version is out and opens its page.
- **The sync server is released too:** an image on GitHub Packages
  (`ghcr.io/luker2dw/vault-server`, amd64 and arm64, so a Raspberry Pi as well) and programs
  for Linux (x64, arm64) and Windows. `compose.yaml` runs the image; `pull` then `up -d`
  updates it.

### Changed
- **The desktop app is one file**, `vault-desktop.exe`: the browsers start it as the
  extension's helper, so `vault-browser-host.exe` is gone. After updating, open the app once
  with the browser extension on, so the browsers point at the new file.
- Releases list each file on its own, with the SHA-256 GitHub shows next to it.

## [0.4.2] - 2026-11-26

The first release with every app built, signed and published by GitHub Actions: the desktop
app for Windows, the browser extension and the phone app, from the same commit.

### Added
- **Renewing the vault key.** The emergency kit page renews the vault key and prints a new
  kit; other devices take the renewed key once with the new Secret Key and the master
  password (desktop: Sync; phone: the sync settings; CLI: `vault renew-key`,
  `vault sync --take-new-key`). Copies sealed under the old key are told apart.
- The desktop app in Brazilian Portuguese, every text.
- Releases: the APK signed with the app's own release key, checked against its certificate,
  with build provenance and `SHA256SUMS` for every file.

### Changed
- Android autofill ties a login saved from an app to that app's signing certificate, not only
  its package name; a login saved before this is filled again once you save it from the app
  (Android shows the certificate first).
- The phone app is signed with a release key of its own: uninstall a copy signed with the
  debug key once (sync or export the vault first), then install this one. Later versions
  install over it.
- Every app carries the same version number.

### Fixed
- Sync: failed reads count toward a round's limit, and copies known and unchanged past the
  limit keep their place, so they aren't downloaded again.
- Fixes from the security audit of 2026-11-25 across the core, sync, the server, the browser
  link, import and the apps: the item lock follows an item across devices, WebDAV only over
  https, stricter wildcard sites in the extension, checked atomic writes.

### Security
- Dependencies on their newest releases, none with a known advisory (`cargo deny`).
- Code scanning no longer reports the made-up passwords in test code.

## [0.4.1] - 2026-11-24

Phone app only: passwords evenly spaced, the Secret Key two groups to a line, a recovery part
read from its picture, updates offered as soon as the server has them, languages with flags.
