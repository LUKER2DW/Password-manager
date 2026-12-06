# Threat Model

> Status: **draft**, reviewed as features land. This document defines what the project protects against
> and, just as honestly, what it **cannot** protect against.

Android notifications are opt-in and carry only a local event category. The fixed text
includes no vault or credential data, and tapping one opens Vault through an immutable
pending intent. Screen capture uses Android's secure window flag while a secret is shown,
including when the user has enabled capture for other screens.

On HTTP pages the browser extension inspects form structure to show the warning and sends
no entered credentials to Vault. A verified extension toolbar can explicitly fill a password
for the exact saved HTTP scheme, host and port on a loopback or private address. Any form
destinations must stay at that origin. The connection is still unencrypted. Cards, identity
data, passkeys, codes and agent operations require HTTPS.

## 1. Primary security goal

> An attacker who obtains a copy of the vault file (from disk, a backup or the sync server)
> **must not be able to extract any useful information** from it: no passwords, no site names,
> not even the approximate number of items. This must hold even with practically unlimited time
> and computing power.

This works because the vault key depends on **factors that are never in the file**:

| Factor | Where it lives | Why it matters |
|---|---|---|
| Master password | The user's memory | Something you know |
| Secret Key (128 random bits) | Enrolled devices + printed emergency kit | Makes offline brute force infeasible even with a mediocre master password |
| Hardware key (FIDO2 `hmac-secret`), optional | YubiKey or similar | Something you have; requires a physical touch |
| Keyfile, optional | Separate file | Extra factor, KeePass-style |

With the Secret Key, the search space is at least 2^128 **multiplied** by the Argon2id cost, so
the file on its own is useless.

**When a copy was opened anyway.** A stolen copy together with the kit, or with the master
password and Secret Key caught on an infected computer, opens. Whoever opened it holds that
copy's vault key, and a new master password, Secret Key or kit doesn't change the vault key
(only the slots that wrap it): with it they would open every newer copy too (a backup made
later, the sync server's copies). **Renewing the vault key** (CRYPTO.md §3.8) is the answer:

- it stops the old factors, the old kit and the vault key of any older copy from opening any
  copy written from then on; every other device takes the new key once, with the new Secret
  Key and the master password (SYNC.md §4.7);
- it can't take back what was already read: the older copy still opens with its own factors
  and kit, and the passwords in it must be changed on their websites. Other older copies
  (backups, the `.bak` next to the file until the next save, a server's old copies) still open
  the same way, and a device that hasn't taken the new key yet still writes its copy under the
  former one;
- it doesn't help while malware is still on the device: the new Secret Key is kept there and
  the master password is typed there. Clean the device first, then renew.

Renew after a kit was lost or seen, after a device with the vault was stolen, or after malware
was removed. It is done on a computer (the desktop app's Emergency kit page or
`vault renew-key`), where the new kit is printed.

## 2. Adversaries

| # | Adversary | Capability | Protected? |
|---|---|---|---|
| A1 | File/backup thief | Copy of the vault, unlimited offline brute force | **Yes**, the primary goal |
| A2 | Compromised sync server | Reads, modifies, reorders, rolls back and replays data; responds maliciously | **Yes**: the server is untrusted (lessons from the ETH Zurich 2026 study) |
| A3 | Network attacker | MITM, replay | **Yes**: end-to-end encryption plus TLS |
| A4 | Malicious website / phishing | Fake pages, iframes, clickjacking, DOM manipulation | **Yes**: autofill bound to the exact origin, confirmation outside the page DOM; on the phone nothing offered in a frame of another site than the page, nor in a sandboxed one; warnings for pages that only look like a saved site and for a password given to the wrong site, and the emergency kit's keys refused in every page (§3) |
| A5 | Malicious Android app | WebView hosting a third-party login (AutoSpill) | **Yes**: app package and signature validation |
| A6 | Physical access to a **locked** device | Stolen PC or phone | **Yes**: vault encrypted; quick unlock rate-limited by hardware (TPM/StrongBox) |
| A7 | Malware while the vault is **locked** | Reads disk, keylogger | **Partially**, see §3 |
| A8 | Malware while the vault is **unlocked**, running as the user | Reads process memory, screen, clipboard | **Mitigated only**, see §3 |
| A9 | Malware with administrator/kernel privileges | Full control of the machine | **No**, no software can defend against this |
| A10 | Someone on the network who reaches the sync server, with no device key | Floods it, opens connections and never finishes a request, sends huge or slow requests, guesses invites, races requests, uses a leaked admin invite | **Yes**: unsigned requests and failures are rate-limited per address (an IPv6 /64 counts as one), a copy is read only once its whole signature is checked (64 KiB for any other body), open connections are capped in all and per address and closed when the headers or the reading of an answer stall, requests in flight and their time are capped (also per client, and a body other than a copy's must arrive within 15 seconds), copies and app packages are sent from their files a piece at a time, behind a proxy (`tailscale serve` or `funnel`, Caddy) clients are counted by the address the proxy names (`--proxied`, only where nothing else reaches the port), invites are 128 random bits used once under one lock, an admin invite only starts a new vault, an enrolled device's place can't be taken by another enrollment (docs/SERVER.md, "How it holds up"). A server opened to the internet (`serve --funnel`, docs/SERVER.md "Running it publicly") meets this adversary from anywhere: the same holds, and a large flood from many addresses can still slow sync for a while (§4) |
| A11 | A website saved in the vault, with the website icons on | Its page links to, or redirects to, this computer or the local network (a router's page, a service on localhost) | **Yes**: the connector checks resolved addresses directly, with proxies disabled. A saved local IP or localhost grants access only to that local endpoint. Digital Asset Links allows public addresses exclusively |
| A12 | Someone who takes a token of the project's GitHub account, pushes to it, or tampers with its releases or its CI | Swaps or adds a file in a release, publishes a release of their own making, runs a workflow, hides a release | **Partially**: the apps take a release, and any file of it, only with its manifest signed by the manifest key (CRYPTO.md §9), which only a release run on `main` gets, after the maintainer's approval for that run (admins included); the workflow checks the signature with the apps' own keys before publishing, and published releases are immutable. **Not stopped**: whoever holds the whole account, approval included, or the maintainer's signing folder with its passwords, can sign a release the apps take; anyone in control of GitHub can withhold one (docs/CODE_SIGNING.md) |
| A13 | A program running as a standard user on a computer where Vault is installed | Talks to the update service's pipe, squats its name, plants files or links in `%ProgramData%`, races the installer's download, hopes for an older release | **Yes**: the service takes no path, link or argument from anyone, only a signed, newer release's own installer, into a folder only SYSTEM and Administrators can write, checked again through a handle nobody can write while it starts (§2.2) |

### 2.1 A hostile sync place (A2, A3), as tested

A sync folder, a WebDAV host or the person's own server sees only sealed copies, one per
device, and is never trusted with anything that opens or changes the vault. The tests of M10
S14 play such a place from the device's side (SYNC.md §9 lists them): every byte of a copy
altered, copies cut short, empty, garbage, another vault's, an older one served again, one
under another device's name, a removed device's; a server that lies in its listing, answers
what doesn't fit, sends the device elsewhere, hands out an invite that isn't one, never
finishes answering or sends more than any copy can be; a WebDAV host whose listing and files
disagree; a write that fails half-way. They show that:

- nothing is merged from a copy this vault's key didn't seal, nor from a copy found under
  another device's name; a copy older than one already merged from its device is refused as a
  rollback, and an old copy never seen past takes back nothing that changed since;
- the vault file is left byte for byte as it was after a refused copy, the vault in memory
  too, and an honest round afterwards still works;
- each refusal ends in an error that says what happened, never a panic or a hang: every
  request ends after 90 seconds in all, a round reads at most 64 copies and 256 MiB, nothing
  bigger than a copy is read, no redirect is followed and plain `http://` goes only where it
  may, so a WebDAV password never reaches another host.

What a hostile place keeps (SYNC.md §4.6): it can withhold, delay or delete copies, list ones
it won't hand over, keep a device reading every copy each round (a long-poll is asked at most
once a second), and, by altering a copy, make the apps say the vault key may have been renewed
on another device, which takes nothing without the master password and a typed Secret Key.
That is denial of service, out of scope (§4). Found by these tests: the phone app doesn't say
when it refuses a copy, and neither app names a copy it couldn't read (only the device's last
sync shows it).

### 2.2 The update service of an installed copy (A13)

An installed Vault (`Vault-Setup-<version>.exe`, Program Files) carries `vault-updater.exe`, a
Windows service running as **LocalSystem** (`apps/updater`). It is the only part of Vault with
that much power, so everything about it is chosen for an attacker who already runs code as a
standard user on the same computer and wants SYSTEM, or wants to keep an old, vulnerable Vault
in place.

- **What it takes.** It downloads only GitHub's newest release of the project, and takes it only
  with `manifest.json` signed by one of `RELEASE_KEYS` and naming its version (CRYPTO.md §9);
  only when that version is newer than the service's own (never the same, never older: no
  downgrade); only that release's `Vault-Setup-<version>.exe`, at the size and SHA-256 the
  manifest lists (at most 192 MiB). Anything else is refused, the computer left as it was.
- **What the app may ask.** A pipe, `\\.\pipe\vault-updater`, made by the service: owned by
  SYSTEM, open to SYSTEM and Administrators, and to interactive users for reading and writing
  data only (`FILE_GENERIC_READ | FILE_WRITE_DATA`: not `FILE_CREATE_PIPE_INSTANCE`), one
  instance, remote clients refused. A message is one of seven fixed words (`status`, `check`,
  `install`, `auto-check on|off`, `auto-install on|off`), compared byte for byte, at most 32
  bytes; anything else gets the status and does nothing. A client that connects and says
  nothing, or never reads the answer, holds the pipe's one instance 5 seconds each at most
  (not until it hangs up). **It never takes a path, a link, a file
  name or an argument from a client**, so no client can make it download, run or write anything
  of the client's choosing. The worst an interactive user can do through it is ask for a look,
  install the newest signed release now (once no copy of Vault runs), or turn the computer's
  looking or installing by itself off, which only delays an update (see "Not covered").
- **Pipe squatting.** A program that takes the pipe's name while the service is stopped could
  answer the app. The app checks the pipe's owner is SYSTEM before it says anything, which a
  standard user can't make a pipe's owner; the service creates the pipe with
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so it never shares a name someone took first (it tries again
  later). A squatter could at most lie to the app about the update's state; the app sends it
  nothing secret, and nothing it answers is run or opened.
- **The download folder.** `%ProgramData%\Vault\updates`. Users may make folders in
  `%ProgramData%`, so before every download the service checks that neither
  `%ProgramData%\Vault` nor `updates` is a link (a symbolic link or a junction: opened with
  `FILE_FLAG_OPEN_REPARSE_POINT` and its attributes read) and that both belong to SYSTEM or
  Administrators, and gives both an access list of SYSTEM and Administrators only, nothing
  inherited. A folder that fails the check is refused: nothing is downloaded (the app shows the
  failure). The installer creates `%ProgramData%\Vault` as an administrator; one a user made
  before Vault was installed stays theirs and is refused until an administrator deletes it.
- **TOCTOU.** The installer is written with a handle that lets others only read it, created new
  (never through an existing file or link), hashed as it is written and again from disk, and
  checked a third time just before it runs, through a handle that lets nobody write, delete or
  rename it (not even an administrator's program) while it is held; the installer is started
  while that handle is open, and the system's own image section keeps it unchanged afterwards.
  Only SYSTEM and Administrators can write in the folder in the first place.
- **What it runs.** Only that file, with fixed arguments (`/VERYSILENT /SUPPRESSMSGBOXES
  /NORESTART /SP- /FORCECLOSEAPPLICATIONS`, with a fresh log name in the protected folder), never anything a
  client said. An installer that ends without installing is not run again by itself (Install
  now still may), so a broken release can't loop.
- **DLL planting.** The service's program is in Program Files (administrators only); it loads
  DLLs by name from System32 only (`process::restrict_dll_search`, and the linker's
  `/DEPENDENTLOADFLAG`, checked by `check-exe.ps1`). The installer runs from the protected
  download folder, where nobody else can put a DLL beside it.
- **No files of its own elsewhere.** The service writes nothing outside the checked folder (no
  log of its own: a log file someone replaced with a link would let SYSTEM write anywhere).
- **The uninstaller** deletes `%ProgramData%\Vault` only when neither it nor `updates` is a
  link.
- **Not covered.** An administrator (A9) can do anything, the service included. Any interactive
  user can turn off the computer's looking or installing by itself (the app says the switches
  are for everyone on the computer); a release with a vulnerability stays until a newer one is
  out. Whoever holds the manifest key and the maintainer's approval (A12) can sign a release
  this service installs as SYSTEM: the same trust every updater gives its publisher, which
  Authenticode (pending, docs/CODE_SIGNING.md) will narrow further once the installer is
  signed and checked.

### 2.3 A portable copy (`portable` next to the program)

A portable copy keeps everything it writes in `data\` next to its program
(`vault_platform::install_mode`), so it can run from a USB stick. Its trade-offs, told once when
it first starts and in its `README.txt`:

- **Its program can be changed by any program of the user** (or of anyone who has the stick),
  where the installed version's can't. Malware could replace `vault-desktop.exe` with one that
  records the master password. The vault itself is as protected as anywhere (A1: the master
  password **and** the Secret Key), but typing the master password into a replaced program on a
  computer you don't trust gives it away. Don't use a portable copy on a computer you don't
  trust.
- **The Secret Key is not on the stick.** It stays in each computer's credential store (under
  the TPM where there is one), so a lost stick with the vault on it is A1, not worse. What only
  one computer can open (Windows Hello's wrapped keys, files sealed with DPAPI, the browser
  host's manifests) is kept per computer (`data\pc\<id>`); on another computer it is simply
  missing, never used.
- **No automatic updates.** It looks for releases like a loose copy, but installs one only when
  the person clicks Install now (the same signed-manifest checks as `self_update`), so a fix
  reaches it later than an installed copy.
- **Registrations are per computer and off by default**: starting at sign-in, `.vault` files,
  the browser extension's native host and SSH_AUTH_SOCK change that computer's registry for its
  user only, and only when turned on there; they never follow the stick to another computer, and
  a portable copy never moves an installed copy's start at sign-in or file type to itself.

### 2.4 The `vault` command, its agent and a server over SSH

The command opens the same vault with the same checks as the apps (failed-try waits, rollback,
keyfile, item lock), and keeps what it needs in memory only (docs/CLI.md).

- **Secrets never come as arguments** (shell history, the process list, `/proc/<pid>/cmdline`):
  hidden prompts, or standard input with `--password-stdin`. A TOTP secret or a hidden field's
  value written as an argument is refused.
- **No keyring (a Linux server over SSH).** The Secret Key is typed at each unlock, or kept only
  when the person asks (`vault remember --sealed-file`) in a file sealed under a passphrase of
  its own (the sealed export's Argon2id and XChaCha20-Poly1305, the one-factor floor, not the
  master password). A thief of that disk (A1) then needs the passphrase **and** the master
  password; one who also reads what is typed there (A7) gets both, as on any device.
- **Files are the user's alone** on Linux (mask 077: 0600 files, 0700 folders), and the process
  turns off core dumps and ptrace by other programs of the user (`PR_SET_DUMPABLE`).
- **The session (`vault unlock`).** A detached agent of the user's keeps the vault open, its
  key sealed under a random secret held only in its memory (handed over a pipe, never a file,
  an environment variable or an argument). On Linux it answers on a socket in
  `$XDG_RUNTIME_DIR/vault` (0600 in a 0700 folder), only to processes of the same user
  (`SO_PEERCRED`), its process not dumpable. On Windows it answers on a named pipe whose access
  list lets in the signed-in user alone, remote clients refused, the name taken by the agent
  first (a program squatting it makes `vault unlock` fail, and the command asks only a pipe
  served by its own `vault.exe`); it answers only that same `vault.exe` (the client's process
  checked by path), its process is closed to other programs of the user (memory, threads,
  handles) and the vault key stays encrypted between uses (the key shield); it ends when
  Windows locks, another user takes the console, the user signs out or the computer sleeps.
  On both it answers reads and `add`, `edit` and `rm` (to the trash, restorable for 30 days),
  unless started with `--read-only`; keys, the master password, recovery, the kit, the
  keyfile, imports, sync and deleting for good always ask for the master password. It ends
  after the idle minutes (10 by default), on `vault lock` and `vault forget`, when the master
  password changed, and when the vault file turns out older than one the device has seen; a
  change is written only over the file it was made on. **Accepted:** while it runs, any
  program running as that user can read every secret through it and change or trash items
  (A8 for that time; `--read-only` takes the changes away, the trash and the item history keep
  what was there), as it could with Bitwarden's session variable or `gpg-agent`; on Windows such
  a program must go through `vault.exe` itself, which it can run. Another user (root or an
  administrator aside, A9) can't. Root and administrators can read its memory, as every
  process's.
- **Windows, with the desktop app:** while the app runs with "The vault command" on, it answers
  references first (`vault read`, `run`, `inject`, `clip`), each use approved in its window, over
  a pipe of the user's that refuses remote clients; the command talks only to
  `vault-desktop.exe` there.
- **`vault run` masks** each secret it injected (4 bytes or more) in the program's output, so a
  build log or a terminal recording doesn't keep it. Exact bytes only: an encoded copy (base64,
  URL-escaped) isn't recognised, and the program itself still has the secrets (`--no-masking`
  turns the masking off).
- **The full-screen interface** draws on the terminal's alternate screen and wipes it on quit,
  lock and crash, so nothing stays in the scrollback; it locks after the idle minutes and
  clears what it copied. A terminal that logs its output (a recorded session, `script`, tmux's
  history of the alternate screen with `alternate-screen off`) can still keep what was shown
  while it was shown: secrets are masked until asked for, and shown for 15 seconds.

## 3. Malware: the most realistic scenario

Common infostealers mainly steal **passwords saved in the browser** and **session cookies**.
Moving passwords out of the browser into a well-designed vault already removes most of that risk.
On top of that:

**Vault locked (A7)**
- Nothing in plaintext on disk; no password cache on disk (what the extension fills while the
  vault is locked lives in the running app's memory only, sealed; below).
- A keylogger may capture the master password, **but it cannot open the vault on its own**: it
  also needs the Secret Key (protected by the OS) and, if configured, the hardware key with a
  physical touch.
- **The Secret Key on Windows** is kept under a key in the computer's TPM where it has one
  (CRYPTO.md §2.2.1): an RSA key made in the chip, which can't be exported, wraps the key that
  seals it. What it protects and what it doesn't:
  - A copy of the disk, of the user's profile or of Credential Manager (what an infostealer
    usually takes, or a backup) no longer carries it: opened anywhere but in this computer's
    chip it is useless, even with the user's Windows password or a domain's DPAPI backup key.
    Before, DPAPI alone protected it, and a copied profile opened with the Windows password.
  - Malware running as the same Windows user while the computer is on can still ask the chip
    to decrypt it, without a prompt, as it could ask DPAPI; with the master password caught by
    a keylogger, it opens the vault there. The chip makes it work on this computer only, not
    for this program only.
  - Without a TPM (older PCs, virtual machines without one, a TPM turned off) or with one that
    refuses the key, the Secret Key stays with DPAPI alone, and Settings → Security says this is
    weaker. A chip cleared or replaced (Clear TPM, a firmware update that resets a firmware TPM,
    a new motherboard) makes the kept key useless: the unlock says so and asks once for the
    Secret Key from the emergency kit, which is then kept again under a new chip key. An error
    that may pass (the chip busy) deletes nothing.
  - The credential store's entries are kept on this computer only, never in a domain's roaming
    profile.
- Quick unlock (Windows Hello / biometrics) avoids typing the master password day to day, which
  reduces keylogger exposure. What it does and doesn't protect:
  - The file it keeps (`quick-unlock-*.bin`) is useless when copied: it is sealed with the vault
    key itself, and what it holds needs this PC's TPM besides. The app reads it when the
    master password opens the vault and keeps its content in memory for that run only, so
    Windows Hello opens the vault only after the master password did since the app started
    (CRYPTO.md §3.1; U99). The item lock's Windows Hello file (`item-lock-*.bin`) is sealed
    the same way.
  - Malware running as the user *can* ask Windows Hello for the same signature, but Windows then
    shows its prompt and the user must pass it; an unexpected Hello prompt is a warning sign.
  - **Anyone who knows the Windows PIN can open the vault on this PC.** The TPM limits guesses,
    the master password session bounds it (below), and changing the master password revokes
    it. Users who share or reuse their PIN should leave quick unlock off.
  - **The master password session** (Settings → Security, 12 hours by default, 1 to 24;
    `quick_unlock::session_ends`, `controller/master_session.rs`): Windows Hello stands in for
    the master password only for that long after the master password last opened the vault
    on this computer (the date is sealed with the vault key, so another vault's file or a
    program without the key can't move it). When it ends, every path asks for the master
    password again: an open vault locks, an AI agent's connection (and its list of passwords
    to change) ends, Windows Hello's unlock is refused, and nothing is filled while locked.
    Filling while locked also needs the vault opened in this run of the app (never right
    after a restart, nor after Windows slept, until it is opened again) and hands out at most
    10 passwords an hour.
  - **What a Windows Hello answer is worth** (reviewed 2026-12, fixed in U99): the device
    secret is the signature of a fixed challenge by a TPM key (`KeyCredentialManager`, RSA
    PKCS#1 v1.5, deterministic), the same every time. Malware running as the person can open
    that credential by name and raise the prompt itself; if the person approves a prompt they
    didn't expect, it gets a secret that stays valid until quick unlock is turned off. Before
    U99 that secret, with the files on the disk, opened the vault key (`quick-unlock-*.bin`)
    and the passwords kept for filling while locked (`browser-locked-v2-*.bin`) offline, for
    good: a second way in that skipped both the master password and the Secret Key. Now
    nothing on disk opens with it: both Windows Hello files are sealed with the vault key, and
    what is filled while locked lives in the app's memory only (CRYPTO.md §3.1, §3.2, §3.4).
    A caught secret is worth something only together with the running app's memory, which
    other programs of the person can't read (`process::protect_memory`), and only during that
    run. Where Windows Hello only verifies the person (the extension's window, every use
    asking, a fill while locked, an AI agent's request), the app signs a fresh random
    challenge and the fixed secret isn't made at all. Still true: the prompt doesn't say who
    asked, so an unexpected Windows Hello prompt is a warning sign; a program that gets one
    approved for the app's own credential can't use it, but a program running as the person
    can also wait for the master password to be typed (a keylogger) and ask the TPM for the
    Secret Key without a prompt, as before. DPAPI (the extension's connection key) and
    `CryptProtectMemory` don't stop code running as the person; they stop other users and a
    copied disk.
  - **Filling while the vault is locked** (Settings → Browser extension, on by default): the
    passwords of the logins the extension may get are kept in the app's memory, each sealed
    under a key of this run that the key shield keeps, taken from the open vault when it opens
    and kept current; nothing is written to disk. Each password leaves after Windows Hello
    (the person's presence, a fresh challenge), only for the login's own site or the
    extension's window, one per answer, 10 an hour, within the master password session.
    Windows Hello isn't even asked for a request the app would refuse (another site's login,
    a certificate Windows refused). A login behind the item lock is handed out only with the
    key the item lock itself takes here (its own Windows Hello for a PIN or password, the
    quick unlock key for the master password): before U99 the quick unlock key opened them
    too, which let someone who knows the Windows PIN fill or show a PIN-locked login while
    the vault was locked, though the open vault asked for the PIN. It all goes when the
    session ends, before Windows sleeps, hibernates or signs out (memory may reach the
    hibernation file), when the setting or Windows Hello is turned off, and when the app
    stops. Residual risk: while it lasts, names, usernames and websites of those logins are
    in the app's memory, and a program that runs code inside the app (an administrator)
    could take the passwords too, as it could take the vault key of an open vault.

**Vault unlocked (A8)**: shrink the window and the attack surface.
- Aggressive auto-lock: after 1–60 minutes without interaction and, on by default, when
  Windows locks the session, switches user, signs out, sleeps or hibernates (the vault is
  locked before Windows is answered, within the two seconds a suspend allows:
  `session_watch.rs`); on the phone, on leaving the app.
- Secrets stay encrypted **per item** in memory; only the item in use is decrypted, and it is
  wiped right after (`zeroize`).
- What is typed into the app's secret fields (master password, PIN, Secret Key, recovery
  parts) stays in one area of memory the app locks into RAM once (`VirtualLock`: never
  written to the pagefile) and leaves out of crash reports, and is wiped after use (lesson
  from KeePass CVE-2023-32784; `secure_memory.rs`).
- The keys an open vault keeps in memory are kept encrypted between uses on Windows
  (`CryptProtectMemory`, under a key the system holds for this process): the vault key, the
  item guard key, and the Secret Key and keyfile the vault was opened with (needed again to
  check the master password, rewrite a key slot or show the kit), from the moment each is
  made or read. Each is opened into a copy that is wiped right after, for the moment it is
  used, and the stack the hashing of a key used is cleared after it: a dump of the process,
  the pagefile or a crash report holds them only encrypted. An administrator, or code
  running inside the process, can still have Windows decrypt them.
- Every block of the app's own heap is wiped before it is freed (a global allocator, in the
  desktop app, the CLI and the phone app), so what was decrypted or shown and then dropped
  (an item, a revealed password in the UI's strings, a buffer of a dependency) isn't left
  behind; and the stack the key work used is cleared when the vault locks. A test reads the
  whole memory of a running copy of the app (`apps/desktop/tests/memory.rs`, in CI), whole
  values and 16-byte pieces, in UTF-8 and UTF-16, while a password is shown, once it is
  hidden, while the kit is shown, once it is hidden, and after the lock. The master
  password, the Secret Key's bytes, the keyfile and the vault and guard keys are never
  found; the Secret Key's text only while the kit shows it; an item's password only while
  it is shown; after the lock, nothing at all (item password, one-time code secret and notes
  included). Before these changes the revealed password was still in two dozen places of
  the heap, and copies of the Secret Key and of both keys on the stack.
- What this doesn't cover: while the vault is open, the item in use and what the window
  shows are in memory as they are (wiped when hidden, and at the lock); memory C code
  allocates for itself is freed but not wiped (the renderer drawing a revealed password,
  the strings UI Automation hands out, a credential Windows returns, the key the TPM
  unwraps for the Secret Key inside NCrypt); the phone has the wiping allocator and the
  cleared stack but no key shield and no locked area, so its keys
  and the Secret Key are in memory as they are while the vault is open (Android doesn't swap
  memory to disk, and the app locks on leaving it); and nothing keeps memory out of
  the hibernation file: that is why the vault locks, and its keys are wiped, before Windows
  sleeps or hibernates.
- A custom master-password input that does not leave copies of the string in memory.
- Window excluded from screen capture (`WDA_EXCLUDEFROMCAPTURE` on Windows, `FLAG_SECURE` on Android).
  On Windows the person may allow screenshots and screen sharing of the window (Settings →
  Security, off by default); the window is still kept out while any secret shows in clear (a
  revealed password or hidden field, an open eye, the editor, the generator, the kit's keys,
  the onboarding), checked after every action and job before the secret is drawn, and twice a
  second besides. Windows hides a whole window or nothing, so the window goes dark in a
  capture meanwhile. With it allowed, any program that captures the screen sees the rest of
  the window (names, usernames, websites, notes of logins).
- **The window's last frame.** Windows shows a window's last frame when it comes back (from
  the secure desktop, the notification area, minimized, Windows' lock screen) before the app
  draws again, and in the taskbar's preview. Before the window leaves the screen every shown
  secret is hidden and every eye closed, and the window is hidden or minimized only after a
  frame without them is drawn; for the secure desktop the window is also covered by a plain
  page until the person is back and it has drawn again.
- What the window shows is also read through the accessibility tree (UI Automation), by
  screen readers and by any program of the same user. A revealed password, PIN or private
  key, a sensitive field, one-time and recovery codes, notes, a generated password, the
  kit's keys and its files' password are drawn but kept out of it: their element names what
  it is ("Password: shown
  on screen, not read aloud"), never the value. The phone's toolkit exposes no accessibility
  tree on Android at all.
- A memory bug is harder to turn into control of the app: the Windows programs have ASLR with
  a high-entropy address space, DEP and Control Flow Guard (an indirect call to anywhere but
  the start of a function stops the program; `.cargo/config.toml`), and every release checks
  each exe for them (`apps/desktop/check-exe.ps1`). Control Flow Guard covers our code and the
  C compiled with it (ring, SQLite), not the standard library or Skia, which come
  precompiled. Most of the code is safe Rust, where such bugs can't happen to begin with.
- A DLL dropped next to the exe never loads: the desktop app is one exe often run from
  Downloads, and Windows looks there first. The DLLs each program imports are looked for in
  System32 only (`/DEPENDENTLOADFLAG:0x800`, checked in every release by `check-exe.ps1`),
  and so are those loaded later by name (`SetDefaultDllDirectories` first thing in `main`,
  `vault_platform::process`). Tested by hand: with a junk `VCRUNTIME140.dll` beside it, an exe
  built without the flag fails to start, one built with it runs.
- Other programs of the same user can't reach into the app: in release builds the process and
  each of its threads carry an access list that lets them only see it run, wait for it and
  end it, from the first line of `main` (also in the browser host's mode, and in the CLI). No
  reading or writing its memory, no thread started in it, no handle taken, no thread
  suspended or steered, and no rewriting the list: an OWNER RIGHTS entry takes from the owner
  the right owners otherwise keep (a list without it is undone in two calls). Threads get the
  list as they start (a TLS callback) and from a sweep now and then. DLLs from a network share
  or a low-integrity folder are refused, the legacy extension points (AppInit DLLs, global
  hooks' DLLs) closed unless a legacy input method needs them, and crash reports carry no
  heap. Limits: the program that started the app keeps the handle it was given (Explorer, the
  browser for its host, or malware that launched it); an administrator reaches everything; a
  hook aimed at the window's own thread, a keylogger and UI Automation are other matters.
- Clipboard: automatic clearing and exclusion from Windows clipboard history and cloud sync.
- Optional re-prompt: critical items (bank, primary email, crypto) require a fresh check
  on every use. Implemented as the item lock: the master password (re-derived against the
  file), a PIN or another password, with the vault locking after five wrong tries. A PIN or
  password also encrypts the locked secrets under its own key (format v6), which keeps them
  from malware that reads an unlocked vault until the user opens them; Windows
  Hello or a hardware-key touch as the check comes later. Adding a new item asks for nothing,
  so saving a login stays one click: the new item is sealed under the item lock's key the
  next time the lock is opened, and until then a program reading the unlocked vault's memory
  could read that one item.
- **Every use asks** (Settings → Security → Item lock → "One right answer lasts", kept per
  computer; one use for vaults made from this version on, 5 minutes for older ones, 1 minute
  in between): with one use, a right answer (Windows Hello where it is set up, else the PIN,
  the item password or the master password) opens the locked items for one look, one copy or
  one auto-type, and they close again right after it (a shown secret when it is hidden, at
  the latest 30 seconds after the answer). Someone who sits down at an unlocked, unattended
  computer then gets names and usernames, never a locked secret. With one use, what the app
  opened is not open for the browser extension, which asks for each use on its own side.
  Otherwise one right answer in the browser (Windows Hello, the PIN or the item password, the
  one that opens the extension's window included) lasts as long as one in the app: until the
  period runs out, Lock is pressed or the period is shortened, the app answers the extension
  without asking and brings up no Windows Hello prompt; the decision is the app's, never the
  extension's. A passkey's sign-in still asks each time the site asks for user verification,
  period or not: that is a promise to the site about that sign-in.
  Wrong answers wait: from the third in a row 30 s, doubling up to 15 min, counted in the
  device state (no secret: a count and two clocks, as for unlocks) so that neither locking
  the vault nor restarting the app clears it, and enforced by the app, not only on screen;
  5 wrong answers in a row still lock the whole vault. Each right and each wrong answer is
  written to the security log. Residual risk: what is open is open; a program reading the
  app's memory during that one use reads that secret, and the item lock with the master
  password as its check is a rule of the app, not encryption.
- A site whose certificate Windows refuses (self-signed, expired, another name; the app looks
  once per site and run, `vault_platform::site_check`, on by default): the extension warns,
  and the app gives no password, card or one-time code for that page until the person says
  "Fill anyway" in the extension's own window (for that window only). The code is held back
  too: a page in the middle relays a code as it is typed, so it is worth as much as the
  password while it lasts.
- The browser extension stores no secrets; it asks the native app for each credential. The
  app decides whether the page's origin is the login's, and announces every fill. Logins are
  picked in the extension's own window or in a small frame under a sign-in field.
  Requests are accepted only from the extension the person connected (pairing), and a
  locked login needs Windows Hello or the item lock's PIN for each fill. To connect, the
  extension and the app agree on a key by ECDH, so the key never travels; both show an
  eight-character code computed from the exchange, and the person connects in the app with
  the master password only when the two codes are the same. A program in between gets two
  different codes and can't steer them (CRYPTO.md §3.9). A program that merely asks the app to
  connect makes it show a code the extension doesn't show: the dialog says to refuse then, and
  says so again when a second request replaces the one waiting. This rests on the person
  comparing; the earlier way (a key handed to the extension, its code typed into the app)
  went with the extensions that used it (the version floor, below).
  The browsers find the app's host through a per-user registry value and a manifest file,
  which another program of this user could point at a host of its own, sitting between the
  browser and the app. Every request and every answer is sealed (AES-256-GCM, CRYPTO.md
  §3.9) and each answer is bound to its request, so such a relay reads nothing (not the
  logins, not a password being filled or saved, not the PIN typed for a locked login) and
  can't forge an answer (a password it knows, a passkey of its own, a list of logins). Nor
  can it take the key at the next connection: it would have to agree on one key with each
  side, and the two codes the person compares then differ (the extension commits to its key
  first, so the relay can't pick keys that make the codes agree; one chance in 56^8, about
  10^14, per attempt). While the link runs the app also checks the registration every few
  seconds, puts it back when it changed, refuses that message and says so.
  **A version floor** (M10 S25): the extension names its version (its manifest's) when it
  connects and inside every sealed request, and the app connects and answers only one of
  `MIN_EXTENSION_VERSION` or later (`crates/browser/src/protocol.rs`); an older one hears
  `outdated_extension` and nothing else, and the app says so once. Someone who already runs
  as the person could put back the files of an old release with a known fault in the
  extension's folder (each release's files are genuine, so a signature on them wouldn't
  tell); that copy gets nothing from the vault. The extensions released before the sealed
  link (up to 0.4.7) sign their requests with the key itself and were handed that key when
  they connected, so a relay read their traffic: they name no version and are refused,
  connecting included, and that path is gone from the app. The floor is raised when a
  release fixes a fault in the extension that must not stay reachable. A copy loaded from
  the app's folder hears the version the app carries in the refusal and reloads itself into
  it; one loaded from elsewhere says to update it (Settings → Browser extension → Add to a
  browser writes the newest). What it doesn't stop: a program of the person's that edits
  the extension's files can write any version into them (the app puts back files changed in
  its folder every five minutes, and the code the person compares at connecting is still the
  defence against a program in the extension's place).
  **The native host's parent process is not checked** (it would be the browser, with a valid
  Authenticode signature): Chrome and Edge start the host through `cmd.exe` (`COMSPEC`), so the
  parent is the command prompt and the browser its parent in turn, by process ids that can be
  reused; and a program of the same user can start the host with any process it can open as
  its parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`), the browser included. The check would
  stop no one it is meant for, and the host is a relay that reads nothing: the sealed link is
  what keeps a host in between from reading or forging anything.
  Known limit: the extension keeps a non-extractable WebCrypto key in its origin's
  IndexedDB. Websites cannot read it, and WebCrypto does not export its bytes. The desktop's
  copy for use while locked is protected by the Windows user's DPAPI. Malware already
  running as that user can use that protection in the same user context. A valid pairing
  can ask the running app for the operations allowed for that vault, including eligible
  fills while locked after a fresh Windows Hello check. By default (Settings → Browser extension, "Ask … every time")
  every password, one-time code, fill, copy and passkey asks for Windows Hello or the item
  lock's PIN or password in that very request, so the copied key alone gets titles,
  usernames and sites, not secrets: Windows Hello's prompt can't be answered by a program,
  and a PIN typed in the extension's window is counted with the app's wrong tries. After a
  successful Windows Hello request a Windows notification identifies the action, account
  and site. The person can recognize an unexpected use after it has been authorized. Turned
  off, it gets every login outside the item lock while the vault is unlocked (each one shows a
  notice in the app). The same program could already read an unlocked vault's memory (S3
  closes the easy way to), so the link adds no new reach; asking every time keeps the link
  from being the easy way.
- **The extension's window opens for the person only** (M11 U24, `crates/browser/src/window.rs`).
  Against someone at an unlocked computer who opens the extension's window (and against
  devtools on an unpacked extension), the app answers nothing of that window's own (the
  vault's list, a password or code shown or copied, the vault's icons, a site's rules changed,
  "Open in Vault") without a token it hands the window once the person is verified there:
  Windows Hello (the system's prompt: the item lock's key, else the quick unlock key, used for
  presence only and opening nothing), or the item lock's PIN or password typed in the window,
  on the app's count of wrong answers (five lock the vault). The master password is never
  typed in the browser: with only that, the window says to turn on Windows Hello or set a PIN.
  The token rides inside the sealed request (`{"version","window","request"}`), is 128 random
  bits compared in constant time, lives in the app's memory and in the browser's session
  storage (memory only, never on disk, closed to content scripts), and lasts:
  - a minute to be claimed (the popup closes as soon as the Hello prompt takes the focus, so
    the worker keeps the answer for the window opened next);
  - after its last request, as long as the item lock's "one right answer lasts" (a minute or
    five); with one use, until the window that holds it closes (the worker sees its port
    close and ends it in the app), or five idle minutes;
  - 30 minutes at most, and never past a lock of the vault, a new connection or the app's
    restart.
  What still works without it, as before: the card under a sign-in field (the logins of that
  one site, by username), filling one (each locked login asks for its own check), the save and
  update cards, the warnings, a site's passkeys, the card and address lists for a page's own
  fields and allowing a payment frame there ("Fill there?"). Those are what the pages
  themselves get, which the maintainer keeps as they are; a program with the extension's key or
  devtools can still ask them for a site it names, which is why the item lock (on by default)
  asks again for each locked login. Opening the window is one use: showing or copying a
  locked login's secret there asks again, as in the app. While the vault is locked the window
  opens only with Windows Hello (the person's presence, a fresh challenge), and only where
  logins are kept for filling while locked in this run, within the master password session;
  otherwise it says the vault is locked (the generator still works). Limits: the token can be
  read from the browser's session storage by code running as the extension (devtools of an
  unpacked extension) while it lasts; the app ends it at the lock.
- **A one-time code shown in the extension's window** stays shown as it changes: the app hands
  the window the current code and those of the next five minutes (`ShownCode.next`), never the
  key that makes them, so it needn't ask again every 30 seconds. They go with the window, its
  eye or another view; while one is shown the window asks the app every few seconds whether
  the vault is still open and hides it when it isn't. Five minutes of codes are no more than
  the person could read off the screen meanwhile.
- **Windows Hello's prompt in front** (M11 U25): a prompt the app asks for the extension
  opened behind the browser, where the person had to find it in the taskbar, and could miss
  that it was Vault's at all. The native host, started by the browser in front, now hands the
  right to come forward to the pipe's server once it has checked that server is the app
  (`AllowSetForegroundWindow` with its process id, `browser_link::request`), and the app
  passes it on to the prompt's own process. The right lasts until the person's next input and
  is given only to the app's process, never to any other.
- **The frame shown inside pages** (since extension 0.2) brings back the risk the extension's
  own window avoided: a page can draw over it, make it see-through or move it under the
  pointer (extension clickjacking). What limits it: the frame is the extension's page in a
  cross-origin iframe, so the page can't read or script it; a click counts only once the
  browser has reported the frame fully visible, with nothing over it, for 400 ms
  (IntersectionObserver v2), and a mouse click only once the pointer has rested on the card
  for 150 ms (a frame slid under the pointer takes no click meant for the page); the card
  shows nothing inside a frame of the page (an advert, a widget), only directly in the page
  whose logins it lists; it shows usernames, never passwords; a document the site sandboxed
  (a `sandbox` frame, a `Content-Security-Policy: sandbox` header, a pop-up that inherited
  one: its own origin is opaque while its address names the site) is not the site, so
  nothing is offered, read, filled or saved there and its passkey requests stay with the
  browser (the class of CVE-2025-65203); a fill goes only into the
  site the login is saved for, top frame only, and into the field the card was shown under
  and that field's own form (each card is one offer: its id is in the frame's address, which
  the page can read, but what it stands for, the field, its form and where that form sends, is
  kept in the extension's isolated world, out of the page's reach): nothing is typed when the
  page has since moved the field into another form, changed where the form sends (its action,
  a submit button's `formaction`, the page's `<base>`) or made it send over plain `http:`;
  fields outside any form go together only when they sit next to each other; and a locked login still needs Windows Hello
  (the system's own prompt, which a page can't click) or the PIN, typed in the extension's
  window. New vaults lock every item by default for that reason. The site's icon in the frame
  comes from the browser's own cache (`favicon` permission): nothing is fetched for it.
  The card is drawn half see-through inside the frame, with no blur: a blur, clip or opacity
  on the frame itself would make the browser stop vouching for its visibility (checked:
  `isVisible` turns false), and the click check would refuse every click. Residual risk: a site with
  an XSS flaw can read what is filled into its own page, as it can read what the person types.
  **The frame's address** (M10 S24) is the browser's for this session
  (`use_dynamic_url`, Chrome 130 and later): the frame's `src` doesn't carry the extension's
  fixed id, and a page can't load `chrome-extension://<id>/inline.html` to learn, without the
  person doing anything, that Vault is installed. Chrome serves that address from the
  extension's own, which is what the worker sees as the frame's (`isFrameUrl`). Limits: a page
  where the card appears sees an extension's frame there (and that session's address, the same
  on every site until the browser restarts), and a page can still tell Vault is there from
  `navigator.credentials`, which the passkeys script stands in front of; another extension's
  redirect rules have been shown to reveal a dynamic address (Chromium issue 513184498).
  Firefox ignores the key (a warning on `about:debugging`); its extension address is already a
  random id per profile, and it shows no card in pages anyway. Chrome 127 to 129 ignore it too.
  **Tabs driven by an AI agent** (M10 S28): an agent that drives the browser through its
  debugging protocol sends input the browser marks as trusted and can wait out the click
  check, a login filled into a page stays in its fields within the agent's reach, and a page
  can carry instructions for the agent (prompt injection; agentic browsers have filled saved
  data into fake shops and helped fill phishing pages). So while the browser says a program
  drives it (`navigator.webdriver`: WebDriver, Marionette and BiDi, a headless browser, Chrome
  started with `--enable-automation`, `--remote-debugging-pipe` or `--remote-debugging-port=0`),
  or the paired app has an approved MCP session, or the person turns on
  "Keep agent mode on for this browser" in the extension's
  window, nothing is shown in pages: no card under fields, no save card, no passkeys in a
  field's suggestions (`apps/extension/agent.js`). The extension's window still fills, saves
  and copies with its usual checks, and Vault's passkey window still answers a site's
  request. Three places hold it: the content script draws nothing (and takes away what it
  drew), the frame takes no click, and the worker answers no frame while the person's choice
  is on. Limits: no other standard signal of agentic browsing exists (browsers built around an
  agent say nothing a page or an extension can read, and a user-agent string is anyone's
  claim), and an agent can hide `navigator.webdriver` (a fixed debugging port, a flag that
  turns it off, an extension driving the browser through `chrome.debugger`): the person's
  choice covers those. An agent can still use the extension's own window like a person.
  **Sign-ins an AI agent asks for** (M11 U92, `vault_browser::agents`): an agent the person
  runs (Claude Code, Codex) may have Vault sign it in without getting any secret. It asks
  through `vault-mcp.exe`, the MCP server add-on (a program of its own, chosen at install,
  off by default; it holds no vault code: compromised, it can't open a vault or read a Secret
  Key), on a pipe of the person's own, which the app opens only while the add-on is there and
  Settings → Security → "AI agents" is on (off by default). The two recognise each other: the
  app answers only the `vault-mcp.exe` of its own folder (Program Files when installed, which
  only an administrator writes) and `vault-mcp.exe` talks only to the `vault-desktop.exe` of
  its own, so a program that takes the pipe's name first, or calls itself so from elsewhere,
  is ignored; once the programs are signed, each also requires the other signed by its own
  certificate (`vault_platform::signature`, no network; a signature that doesn't verify is
  refused already). A portable copy's folder is the person's to write, so there the folder
  rule is only as strong as that folder. From the agent, `vault-mcp` takes one JSON message
  per line, 64 KiB at most, and for each tool only its listed arguments, bounded in length and
  without control characters. Enabling the setting requires confirmation with the master
  password. Disabling it closes the listener and revokes the connection immediately.
  Connecting is the extension's key agreement (`pairing.rs`): both
  ends show the same eight-character code, and the person connects only after comparing the
  code the agent shows with the app's (which names the program and the program that started
  it) and typing the master password. The connection key lives in `vault-mcp`'s memory and the
  app's only, every request and answer is sealed with it and each counter accepted once, and
  the connection is scoped to the vault whose master password was verified. It ends 15 minutes
  from approval without renewal, on Disconnect, after three refusals in a row, when switching vaults, or when the app
  stops. Locking the same vault keeps the connection and cancels pending fills. Each sign-in
  is shown in the app (the agent's name and reason, the page's site and its non-default port,
  the logins saved for that exact origin, never
  one kept out of the browser or under a "never fill" rule) and approved with Windows Hello,
  else what the item lock takes. The vault's Hello enrollment can confirm presence for
  an unguarded login and never opens the item lock. By default each fill has its own approval.
  The person may explicitly enable automatic fills or automatic saves for the current
  connection with separate master-password confirmations. Both end on lock or revocation.
  Automatic fills require a unique eligible unguarded login. An automatic update uses an
  existing extension offer with the matching origin, username and item stamp. Guarded items
  keep their own check. In agent mode the extension forwards submitted login forms through
  the paired channel. The desktop app chooses the target, keeps an offer with the vault's
  local encryption key, and rechecks the pairing, site rule, account and item version on
  approval. The queue is local to this device and survives tab closure. An offer records a
  submission, which can have failed on the site. The Windows notification carries a count.
  Guarded logins are excluded from new offers to avoid keeping a second copy outside the
  item lock.
  The MCP accepts no login values and can only request review of an existing offer.
  `vault_generate_password` asks the person to review a password on the desktop. It is saved
  to the sealed generator history before it fills the approved origin's new-password fields.
  The person submits the form. The local
  security log records the agent's name, the approved origin for a fill, credentials handed
  to the extension by type, failed or denied requests and explicit connection lifecycle events.
  It omits credential values, connection codes and free-text reasons. The extension picks
  up an approved fill in agent mode. With compatible apps the worker can observe the job
  before claiming it, so a paired browser claims it only when it finds the matching tab.
  It gets the login only for that tab's origin and only
  once. The app rechecks the active connection, the open vault, the site's fill rule and the
  item's browser and folder restrictions immediately before handing over a credential.
  The extension checks form destinations and methods, including submit overrides, before
  filling and before sending. Agent forms must use POST on the exact approved HTTPS origin
  so credentials are not placed in URLs. A rotation refuses a different account entered on
  the form. The approved site can handle form
  events in its scripts or redirect a submission. With certificate checking on, agent jobs
  also wait for a trusted Windows certificate result before releasing any password or code.
  The person submits fields outside a form.
  The extension clears what it filled a few seconds later, and at once if the page turns the
  password field into text. It also clears fills belonging to a session it sees close, lock
  or get replaced. The MCP server writes no session log. A client can keep transcripts and
  a site or browser can keep its own records. The agent hears what happened (`submitted`,
  `denied`, `no_login`) and whether the vault has logins for a site and how many: the answer
  type has no field for a secret. Limits, said in the app and in the agent's skill
  (`apps/mcp/skill/SKILL.md`): another program of the person's can start its own `vault-mcp`,
  but it needs the master password to connect (with a code that then differs from the agent's)
  and Windows Hello for each fill; an agent that runs scripts in the page can read a field in
  the moment between the fill and the form leaving (and a one-time code field is a text
  field); and once signed in, the agent acts with the person's account. Nothing about the
  login (title, username) reaches the agent, so a page's prompt injection can make it ask, but
  not learn, and the person sees each request.
  **Passwords an agent changes** (U92, the rotation list): the person picks logins on Password
  health (leaked, weak or reused passwords; never a login behind the item lock, nor one
  without an HTTPS website) and allows the connected agent to change them for 1, 2, 4 or 8
  hours with the master password, never past the master password session. Within that list
  and time only, the agent's sign-ins on those logins are not asked about each time (still
  only the login's own origin, through a form that sends there), and it may ask for a change:
  the app suggests the new password using the bundled site's rules. The person can edit or
  regenerate it. Approval **saves it in the
  login as a pending password before anything is typed** (refusing when the file can't be
  written, so nothing typed is missing from the vault), and the extension types the current
  and the new one into that origin's change form. The login's password stays as it was until
  the extension has reported filling that exact item version and the agent says the site
  took the new one. The old one goes into its history. A retry
  types the same pending password; a failure drops it (it stays in the generated passwords'
  history); "unsure" leaves both for the person. The agent learns only each login's id, site
  and status. What this trusts: the agent's word that the site changed the password (both
  passwords stay in the item, so a wrong word costs a look, not an account), and the person's
  choice of which logins and for how long. A prompt injection on a site of the list can make
  the agent sign in or change that login's password, not another's; Stop (Password health),
  Disconnect, the lock of the session or closing the app end it at once. The security log
  records the list allowed and ended, each change sent and how it was settled.
- **The `privacy` permission** (extension 0.3) is used for one browser setting only: Chrome's
  "Offer to save passwords and passkeys", turned off while the person leaves saving to Vault
  (the default, changed in the extension's Settings; Chrome's own settings show that the
  extension controls it and can take it back). It reads and changes no other setting. Two
  password managers offering to save the same login invite saving it in the browser's store,
  which an infostealer reads more easily than the vault.
- **Cards in pages** (F5): a card leaves the app only for a pick in the card under a payment
  field (its click check) or in the extension's window, after the item lock's check when it
  is locked or every use asks, and is typed only into documents the worker chose: the tab's
  own origin, and a frame of another origin only when the person approved that frame's site
  for the page's site (kept by the app with the site's rules, `card_frames`; a page can't set
  it). Each document checks its own origin before typing (`card-fill.js`), and a sandboxed one
  gets nothing. To find payment fields in frames the worker runs a reading script in all of
  the tab's frames (`scripting`, already held, with the https host permission): no new
  permission. A frame approved for a shop can read what it is given, which is why approval is
  per frame site and per shop site, and named before it is given. Limit: an approved
  provider's frame that is itself compromised gets the card, as it would get it typed.
- **Addresses** (F5 with F7): an identity's details (name, contact, address; never a
  document number, which stays behind the item lock) go only to the tab's own top document,
  after a pick in the card under an address field (its click check) or in the window, through
  the item lock and the per-use check; no frame of another site gets them.
- **Site rules** (F16) are kept in the device state (`state.json`), not in the vault: they
  name the sites given a rule, readable by anything running as the person (an infostealer
  learns those sites, not a secret). The app enforces them before answering; the extension's
  window may change them for the site in front (a stolen pairing could loosen one, but it can
  already ask for anything the rules would refuse elsewhere), and each change from the browser
  is told in the app.
- **The save card's weighing** (F18): the app compares the new password with the vault's open
  logins (counts only go back) and, only while the leak watch is on, asks the breach service
  for the password's 5-character SHA-1 prefix, padded, as the leak check does; each prefix's
  answer stays in memory a few minutes. The editor does the same once typing pauses, so a
  prefix of a password still being typed may be asked.
- **Icons in the extension's window**: handed over by the app as `data:` PNGs from the open
  vault or its sealed local cache, only while Website icons is on; the window's policy allows `data:` images for this
  (`img-src 'self' data:`), no script or network source.
- **The Signal API** (F23): what a page says of passkeys is only noted; nothing is removed or
  renamed until the person chooses on the item's page, and only passkeys of the site the page
  may speak for are concerned. A page learns nothing back. At most 10 signals a minute per
  tab reach the app.
- **Passkeys** (extension 0.4): a script in each https page's own world (top frame only)
  stands in front of `navigator.credentials` and passes a passkey request, as plain data, to the
  extension. It needs no new permission, and holds nothing of the vault: it gets back only
  what WebAuthn would give that page. What keeps a page from using another site's passkeys:
  the page's address is the tab's own, as the browser reports it; the app decides which site
  (relying party id) that page may speak for (its own host or a domain above it that is not a
  public suffix) and writes the signed client data with that origin itself; and an answer is
  handed back only while the tab still shows that origin. Nothing is made or signed until the
  person chooses in the extension's in-page card through its visibility and trusted click
  checks, or in the toolbar popup. The typed item lock check is confined to the toolbar popup.
  The answer tells the site
  "user verified" only after Windows Hello or the item lock's PIN or password in that very
  request, as the site asks (`userVerification`), never because the vault happens to be open:
  a site that trusts the flag as a second factor isn't misled. The window names the page
  that asks and, when it is another name, the site its passkey belongs to as the app checked
  it, so a subdomain can't pass for its parent (while the vault is locked the app hasn't
  checked one, and the window names the page alone, never a site the page wrote). The app is asked to make or sign only while the very document
  that asked (same tab, document and origin) still waits for that request and passkeys are
  still Vault's, and that is checked again before the answer goes back; a passkey already
  made for a page that went away stays in the vault, and the window says so (and, when it
  took the place of the account's earlier passkey, as a security key does, that the earlier
  one is gone too: the site may still expect it). A page can ask
  again and again, but only one window is open per tab, and closing it says no. A page can also see that
  something stands in front of `navigator.credentials` (that Vault is installed), as it can
  with other password managers. Residual risk: a site with an XSS flaw can ask for its own
  passkey, as it could from the browser's own passkeys, but still needs the person's click.
  A page's request for a field's suggestions (`mediation: "conditional"`) opens no window:
  Vault takes it only when it has a passkey for that site (the app lists it, as for the
  window), and the request then waits in the document that asked. The
  passkeys are listed in the frame under a sign-in field, which is the frame above, with its
  click check: names only, never a key. A pick there is signed by the same path as a pick in
  the window (the app checks the site; the very document that asked must still wait for that
  request, before the app signs and again before the answer goes back, and the answer goes to
  that document alone, by the browser's id for it); a login behind the item lock needs Windows
  Hello or the PIN typed in the extension's window. The page aborting, leaving, asking for
  another passkey, or passkeys turned off end the request. What this adds: a clickjacked pick
  (one the frame's check didn't catch) signs in to the page that asked with the person's
  passkey, as a clickjacked fill types a password into it; such a page could already ask for
  the passkey in the window. Since the background worker may be stopped while a page waits,
  the document tells it the request again when a field is focused; a request named that way
  but that the document doesn't hold is never answered (the document is asked first).
- **The extension's folder** (Settings → Browser extension → Add to a browser): the desktop app
  writes the extension's files into `<app dir>/browser-extension` (Chrome, Edge and the other
  Chromium browsers) or `<app dir>/browser-extension-firefox` (Firefox, with its own manifest:
  M11 U26), which the person loads in the
  browser (Developer mode and Load unpacked; in Firefox a temporary add-on). No browser lets a
  program add an extension from outside its store by itself on a normal Windows computer, which
  is why the person does it. An extension loaded that way runs whatever the folder holds, read
  again at each browser start and each reload, so a program that rewrites it would run its code
  inside the browser, with the extension's access to every https page. What the app does: it
  makes the folder itself, writes each file whole (a new file renamed into place) and never
  through a link (a link or junction in the folder's place, or a file's, is removed, never
  followed), removes anything that isn't one of its files, and while the browser link runs
  compares the folder with its own copy (when the link starts and every five minutes): what
  differs is put back, and when the folder already held this version it says so in a notice
  (another program changed the extension's code). A read-only mark set on a changed file doesn't
  keep it there, and a folder the app can't put right on two checks in a row (a file held open,
  say) is said too. Where the files come from: by default the newest GitHub release's
  `vault-extension-<version>.zip`, downloaded with the app's own updates (the same release list,
  over HTTPS; nothing else is sent) and taken only from a release whose manifest is signed by
  the manifest key, at the size and SHA-256 that manifest lists (CRYPTO.md §9). That catches a
  download changed on the way, a file swapped in the release and a release made without the
  maintainer's approval, but not one signed by whoever holds the whole GitHub account, approval
  included (A12; the same trust as the apps' updates, until the stores sign the extension). The
  zip is read strictly: nothing named
  outside the folder, no links, no ZIP64 or encryption, every entry's size and CRC checked, a
  few megabytes at most. The copy built into the app is used when it is newer or nothing was
  downloaded. The person may choose a folder of theirs instead: it is read with the same rules,
  and the app follows the changes made to it, so whatever writes into that folder writes the
  extension, as when it is loaded unpacked from there. The extension updates itself from the
  app's folder only when the app says, in its sealed answers (`status`, `logins`), that it has a
  newer version in use, and then only by reloading that folder: the extension itself downloads
  nothing. What this doesn't cover: a program running as the same Windows user can rewrite the
  folder between two checks (the browser may load that code meanwhile, and keeps running it
  until it reloads the extension: the notice says to restart the browser), change the browser or
  its profile, or load an extension of its own; that program could already do all of this to any
  extension and any browser. A copy loaded from anywhere else (the project's folder, the
  release's zip) is not watched. Unpacked extensions get none of the stores' review or signature
  checks; the extension in the stores (F12) will.
- **What a stolen pairing reaches** (M10 S18): a local program with a usable copy of an
  approved connection key can make the requests that pairing may make. Three limits keep that small. The extension's window lists only the open
  site's logins (`vault`, with the page's address), unless the person lets it list the whole
  vault (Settings → Browser extension, off by default): the copied key learns no more than the
  sites it asks about, by name. An item can be kept out of the browser, and so can a folder
  (format v11, `ItemData::no_browser`, `FolderBrowser::Never`): the extension never gets it,
  not listed, filled, compared, nor kept for filling while locked. A folder can be kept to one
  browser (`FolderBrowser::Only`, the pairing's id, CRYPTO.md §3.9): a pairing made again, on
  this computer or another, doesn't reach it, and what is kept for filling while locked never
  holds it. Items in the trash, archived items and templates never reach the browser either.
  The browser and AI agents exclude items carrying either historical exclusion mark and
  all bank accounts and listed bank logins, even with the vault open and a recent check.
  Each browser profile is approved separately for each vault. The app only accepts keys of
  the active vault, including while locked. Window tokens and recent verification belong to
  a single connection and end when the app locks or switches vaults. Removing one browser
  revokes that connection from both the open vault and the locked copy.
  What this doesn't cover: a program running as the person while the vault is open can still
  ask, with that key, for the logins of any site it names, and use what the person allows.
- **The vault command asking the open app** (F29: `vault run`, `vault inject`,
  `vault git-credential`; Settings → Security → The vault command, off by default): while it is
  on, the app listens on a named pipe only this Windows user may open, remote clients refused.
  Any program of the user may ask, so nothing is given without the person: each request is
  shown with the asking program's full path, what it is for and which items' fields, and
  answered once after approval for that request. Turning the connection off cancels the
  pending request. Nothing is given while the vault is locked, nor from
  an item waiting for the item lock; a counter-based code is never given. The command talks
  only to `vault-desktop.exe`, so a program that took the pipe's name first learns which items
  are asked for, not their values. What this doesn't cover: a program running as the person
  can ask while the person is in front of the screen and hope for a quick Allow, and gets what
  it is allowed; and what is handed to a program (its environment, a filled file) is that
  program's to keep.
- **An older copy of the apps put back** (M10 S25): a program running as the person could put an
  old release's `vault-desktop.exe` or `vault.exe` (genuine, signed once S15 signs them) in place
  of the newest, one with a fault fixed since. The device state (`state.json`) keeps, for each
  vault, the newest version of the apps that opened it on this computer (the desktop app and
  the CLI are released together, at one version), never lowered. An older one still opens the
  vault (the person must reach it; refusing would also lock out someone who went back on
  purpose), and says so: the desktop app in a notice after the unlock, the CLI on stderr, every
  time, with how to get the newest. It is a warning, not a lock: the program that swapped the
  exe can also edit `state.json`. On a phone, Android refuses to install a lower `versionCode`
  over the installed app (docs/MOBILE.md).
- **Firefox**: the same extension and host. Firefox doesn't report whether
  a frame in a page is covered (no IntersectionObserver v2), so there the extension draws
  nothing inside pages (no card under fields, no save card, no warning): filling and saving
  happen in the extension's own window, and the toolbar button marks a login waiting to be
  saved. A
  page therefore has nothing of Vault's to cover or click in Firefox, and never learns the
  extension's per-install address (`moz-extension://…`, which a frame's address would show
  and which could serve to recognise the browser). The warnings below aren't drawn in pages
  there either: the toolbar button shows "!" for the tab, and the extension's window says what
  it was about. Passkeys go through the window as in
  Chrome; a field's suggestions stay Firefox's own. Firefox starts the host with the path of
  its manifest and the extension's add-on id, which the host's manifest for Firefox
  (`allowed_extensions`) names alone. That id, like the Chrome id fixed by the manifest's
  public key, is no secret: a temporary add-on loaded in `about:debugging` (someone at the
  keyboard, or a program already running as the user) can claim it, as an unpacked copy can
  claim the Chrome id. It then still has to be connected in the app (the code and the master
  password), which is what the app checks on every request.
- **What a page sends when a form is submitted**: the content script reads the typed username
  and password (in the extension's isolated world) and passes them to the background worker,
  which keeps them in `chrome.storage.session` (memory only, closed to content scripts) for
  at most two minutes, until the person answers "Save this login?". The password reaches the
  app to be kept only if the person says Save (before that only to be compared with the other
  sites' and dropped, while the app's warnings are on: below); a page can't trigger the save
  by itself (same visibility check). Only
  the form the person sent is read (a help link, an eye button or a button of another form
  reads nothing), and only after the person's own act in that form: a made-up click or key
  press is ignored, and a form's `submit`, which the browser reports as the person's even when
  a page script asks for it (`requestSubmit()`), counts only within a few seconds after the
  person's click or Enter in that same form, one submit per act. Save acts on the one offer its card
  shows, for the site it was typed on, and an update only for the version of the login the
  app compared and its username (a login changed since is not overwritten). Turned off in the
  extension's Settings, nothing typed is kept or offered; with the app's warnings about other
  sites off as well, nothing typed is read or compared at all (with them on, what was sent is
  compared by the app and dropped, below). A save or an update is answered as done only once the vault file
  is written: when it can't be (the file changed elsewhere, the disk refused it), the app puts
  the open vault back as it was and says "not saved".
- **Warnings about the wrong site** (M10 S16, S21, S17). Filling only on the exact site stops
  a phishing page from being filled; what such a page counts on next is the person copying
  the password from the app and pasting it, or typing it. Three warnings, all decided by the
  app or by a fixed rule, none needing a list from anywhere or a secret in the extension:
  - *A password given to the wrong site* (S16; Settings → Browser extension, "Warn when a page
    isn't the site a password belongs to", on by default). When a password is pasted into a
    password field, or sent from a sign-in form, the content script hands it to the worker,
    which asks the app (`elsewhere`) whether it is the password of a login saved for another
    site. The app compares it with each login outside the item lock and answers with that
    site's name at most (its registrable domain), never which login: nothing when a login of
    the page's own owner has it (`mail.example.com` and `example.com` are one owner), when the
    page's owner has a login behind the item lock (its password may well be that one: such
    logins are never compared), or when it is shorter than six characters (a PIN matches by
    chance). Neither the worker nor the app keeps it. The frame then names that site, under
    the field after a paste, in the corner after a sign-in (in Firefox: the toolbar button's
    "!" and the extension's window), and a sign-in that sent another site's password is not
    offered to save. Its buttons take only clicks the browser vouches were on a fully visible
    frame, as the other cards do, so a page can't have the warning dismissed by a click meant
    for the page. The page sees whether a frame appears: it learns
    that the password it was just given is the one of some other login in the vault, not of
    which; it had the password already. Only the person's own paste counts (a paste a page
    script makes up carries nothing the browser vouches for), so a page that wants to try
    guesses must put each one on the clipboard and get the person to paste it, one bit each.
    Residual risk: the warning comes after the paste or the sign-in, and a page that reads
    every key press or the field has the password by then; what the warning buys is the
    person not sending it, or changing it on the real site at once.
  - *A page that only looks like a saved site* (S21; the same setting). The app compares the
    page's registrable domain with those of the vault's own sites (`crates/browser/src/
    lookalike.rs`): the same reading once accents are dropped and letters of other scripts
    that look Latin, `0`, `1`, `rn` and `vv` are read as the Latin letters they look like
    (`paypa1.com`, `pаypal.com` with a Cyrillic `а`, `rnicrosoft.com`); one letter off (two
    for names of ten or more) for names of five letters or more; the same name under a
    mistyped suffix or a hosting company's (`paypal.co`, `paypal.github.io`); or the saved
    site in the page's name or subdomains (`paypal-login.com`, `paypal.com.evil.example`). A
    page of a saved site's owner is never one. Such a page with no login of its own gets the
    warning under its first sign-in field, and in the extension's window, naming both, before
    anything could be pasted; a login sent there is offered to save with that said on the card.
    The page's host is shown in its ASCII form (`xn--…`) when its name mixes scripts or is made
    only of letters that look Latin, as browsers do in the address bar. Residual risk: a
    phishing site whose name is unlike every saved site's (a different domain altogether, the
    common case) gets no such warning, only the refusal to fill; and an ordinary site one
    letter from a saved one gets a warning it doesn't deserve.
  - *The emergency kit's keys* (S17; no setting, no site excepted). A script of its own
    (`kit.js`), in every https document, frames too, ahead of the page's own scripts,
    recognises the Secret Key, the recovery parts and the Recovery Key of older kits by their
    printed shape (a prefix and Crockford Base32 groups: no secret is needed) and stops a
    paste or a drop of one before the page's listeners hear of it; one typed by hand is taken
    out of the field as its last character comes. The page's frame then says that Vault never
    asks for them in a page. The app checks the same shape in whatever a page sends it (a
    login to save, a password to compare) and never saves, compares or keeps one
    (`crates/browser/src/kit.rs`). Residual risk: a page that reads key presses has a key
    typed by hand by the time it is taken out; one asked for in pieces, or read off a photo of
    the kit, is not recognised.
- **The phone's QR code scanner** is Google's (Play services' code scanner): the camera
  screen runs in Play services, the app has no camera permission and gets back only the
  code's text. That text (the invite) passes through Play services on the phone; it opens
  nothing by itself. What is read is treated like a pasted line: an invite works once,
  within an hour, and the phone still needs the master password and the Secret Key. Residual risk: someone who films the computer's screen while
  the invite is shown can use it within the hour to enroll a device, which then still can't
  open the vault without the master password and the Secret Key. A one-time code's setup key
  scanned the same way passes through Play services too, as it would through any authenticator
  app's scanner.
- **Unlocking the phone app with the phone's screen lock** (when the person turns on unlock
  with the phone): the Keystore key that opens the vault answers to a strong
  fingerprint or face, or to the phone's PIN, pattern or password. Someone who knows that PIN
  and has the phone in hand can open the vault within the master password session, 1 to 24
  hours after the last master password (12 by default). Turning fingerprint unlock off and on
  uses the same start time,
  and a clock moved back counts as too long ago. Guesses are rate-limited by the phone's secure hardware, but a 4-digit
  PIN is weaker than a master password. It is the person's choice in Settings, Security, and
  the master password always works.
- **Every use asks on the phone** (Settings, Security, "Ask for the fingerprint or screen lock
  every time", on by default): while the vault is open, each password shown or copied, each
  one-time code shown or copied (a code shows only until it runs out, then goes back to
  dots), a card's number or security code, a secure note, an attached file, the editor (which
  shows every field) and the generator's history ask Android's own prompt (a strong
  fingerprint or face, or the screen lock) in that action, with nothing remembered between
  two uses. What it protects: someone who picks up the unlocked phone, or is handed it with
  the app open, sees titles, usernames and sites, and gets no password, code, card or note
  without passing the phone's check once for each; a cancelled or failed check shows and
  copies nothing. A phone with no screen lock asks the item lock's PIN or password instead
  (for that use only); with neither, nothing shows. What it doesn't: anyone who knows the
  phone's PIN or pattern passes it (it is the same check as unlocking the phone; guesses are
  rate-limited by Android); a code shown stays readable until it runs out (its period,
  usually 30 seconds; a counter-based one until Next), and a secret already shown stays on
  screen until hidden or the item is left, as one copied stays on the clipboard until it is
  cleared; the item lock's own PIN still guards the items it covers (the phone's check never
  opens it); malware with root or a debugger reads the open vault's memory, which this prompt
  doesn't change. It is the system's prompt, not a Keystore key: the secrets are already
  decrypted in the open vault, so a key would release nothing the app needs, and the
  prompt's answer comes from Android, which another app can't forge.
- **Passkeys on the phone** (Android 14+, once the person turns Vault on as a passkey
  provider in the phone's settings): Android's Credential Manager asks the app, and the app
  answers only after a fingerprint or the phone's lock. A web page's origin counts only when
  Android vouches for it to a browser this app lists by its release certificate (the same list
  autofill trusts); the site a passkey is used or made for must then be that page's host or a
  domain above it that isn't a public suffix, as in a browser. Any other app answers for
  itself: the signed client data names the app's own origin (`android:apk-key-hash:` and its
  certificate), which the site checks against the apps it trusts, so an app that asks for
  another site's passkey gets an answer that site refuses. That holds only because the client
  data is always written by the app for such a caller: a client data hash an app sends (the
  Credential Manager lets any app send one) is ignored, since its client data could name the
  site's origin; only a browser this app lists, given the page's origin by Android, has its
  hash signed (M11 U63). Nor does an app replace a passkey already in the vault: it could name
  any site and account, and the site's own passkey would be gone; its passkey goes in beside.
  Before any of that, an app gets or makes a passkey for a site only when the site's Digital
  Asset Links file lists it (below), so a site that doesn't check the origin of an answer (a
  broken site) is no longer reached by an app it never named (M11 U68). With the vault locked, the fingerprint opens the vault file for
  that one request: the passkeys it finds stay in the app's memory for a minute at most, for
  that caller only, and a passkey made then is written into the vault file only if the file is
  still the one read. Passkeys behind the item lock are never offered.
- **Apps that name a website** (autofill and passkeys on the phone, M11 U68): a web domain in
  an app's fields, or a passkey request's relying party, is only the app's word. It counts
  when the site's own `https://<site>/.well-known/assetlinks.json` lists the app with the
  relation `delegate_permission/common.get_login_creds` (`handle_all_urls` is not enough),
  its package name and the SHA-256 of a certificate Android proved the app is signed with
  (`vault_mobile::asset_links`). The file is fetched over HTTPS only, with no redirect
  followed, as JSON, 128 KiB and 10 seconds at most (`vault_platform::asset_links`), and read
  strictly: anything else lists nobody. A statement `{"include": "https://…"}` is followed
  one level only (an included file's own includes are not), at most four per file, each
  under the same rules (HTTPS on a plain host name, no port, user, query or IP address, no
  redirect, JSON, 128 KiB, 10 s), and counted in the site's one answer (M11 U70). It is
  fetched when the person taps a field or a sign-in in that app (the autofill service's or
  the passkey provider's own thread), and the answer is kept in the app's private folder, a
  yes for 24 hours and a no or a failure for one hour; every later question of that request
  reads only what was kept. Fail closed: no network, no file, bad JSON or no match, and the
  app gets only its own logins, as before. A login saved from such an app is saved for the
  app, and changes only the app's own logins. When the vault has that site's login for the
  same username (one, not behind the item lock), the phone asks in a window of its own
  (`LinkActivity`, not exported, out of screenshots, no overlay over it) whether the app
  should use that login instead: only a yes adds the app's signed address to the site's
  login and moves the app's own to the trash, and only a yes that says so replaces the site
  login's password with the app's (the old one kept in its history); the offer lives in the
  app's memory under a number, is answered once, and both logins are checked again before
  anything changes (M11 U71). Residual risks: whoever controls the site's
  HTTPS (its host, a mis-issued certificate) can list any app; an app on the phone chooses
  which site the phone asks, so it can make the phone send one GET to a site of its choice
  (no cookie, nothing of the vault), and through an `include` up to four more GETs to
  addresses the site's file names; the answer kept for a day means an app the site stops
  listing keeps its logins up to a day, and an app linked to a login keeps it until the person
  removes it from the login (the item page lists it; the editor removes it).
- **Revealing a password in Android's save dialog**: Android uses the first filled field in
  the same order Vault uses to choose the password to save. The system transforms that one
  submitted value into a hidden view. The prompt starts masked, and the eye toggles whether
  the cleartext view is visible. The cleartext view is marked sensitive for accessibility
  on Android 14 and later and excluded from view-state saving. Hiding it leaves the
  system-owned copy in memory until the dialog closes.
  This is the exception in AGENTS.md §4.1.3. Vault does not receive the value for saving
  until the person accepts the dialog.
- **Account labels after Android restarts Vault**: when device quick unlock is current,
  Android's Keystore encrypts the local account labels under a key available only while the
  device is unlocked. The cache contains no password, code, or vault key. The exact encrypted
  vault file and quick-unlock enrollment must still match before a verified recipient gets
  names. The fill opens the vault only after the same device authentication as before.
- **Previews of attached files on the phone**: pictures and text are decoded in the app's own
  memory. Android's renderer reads an anonymous memory descriptor. If the descriptor can't
  be made, the preview stops. The app wipes the memory when drawing ends and cleans up
  files left by older versions. Nothing is handed to another app.
  Residual risk: the renderer is Android's code, run on whatever PDF was attached.
- **The phone's keyboard** sees every key typed in any field it serves, as in any app. The app
  asks it, in every field, not to learn what is typed (`IME_FLAG_NO_PERSONALIZED_LEARNING`),
  and asks for a password keyboard in the secret fields, so a keyboard that follows Android's
  rules keeps no titles, usernames, notes, card numbers or codes to suggest elsewhere.
  Residual risk: a keyboard app that ignores the flags, or sends what is typed away, gets it
  all; the item lock's PIN is typed on the app's own pad, never the keyboard.
- **Other apps on the phone** (installed by the person, with no root): one with the "display
  over other apps" permission can't draw over the app's windows (Android hides every such
  overlay while they show), so it can't lay a false unlock screen or button over them or pass
  taps through; Android 12 and later, the only versions the app installs on, block taps
  through another app's window by themselves too. No task affinity: another app's activity
  can't be slipped into the app's task to look like it (task hijacking). Nothing of the app is
  in Android's cloud backup or its copy to a new phone. On Android 14 and later, accessibility
  services other than accessibility tools can't read the app's windows or act in them.
  Residual risk: an accessibility tool the person turned on (a screen reader) sees what the
  app shows, as it must; a toast or a notification another app shows is still drawn; a phone
  with root is out of scope (§4).
- **The phone in the recent apps view** shows no picture of the app's screen (Android 13+
  turns it off for the app; before that, the secure flag is set while the app is in the
  background), so an open vault isn't on show to someone who looks over the app switcher,
  whether or not screenshots are allowed.
- **Unlock attempts** (A6, someone at the keyboard or with the phone in hand): every failed
  try at a vault (a wrong master password or keyfile, Windows Hello or the phone's fingerprint
  prompt failing in a way the app sees) is counted per vault on that device, in its device
  state (the phone's settings), holding no secret: a count and when. From the fifth failure in
  a row the next try waits, 30 s and doubling up to 15 min; the apps and the CLI refuse a try
  before then in their controller, and the count survives a restart (a limit that resets on
  restart is no limit). The next right unlock says how many failed and since when, once, and
  the count starts again. Time is read on two clocks: the wall clock, where one set back
  starts the wait again whole from the new time, and the time since the device started
  (Windows' tick count, Android's `CLOCK_BOOTTIME`), which nobody sets: of the two, the one
  that says less time has passed counts, so a clock set forward doesn't shorten a wait while
  the device hasn't restarted. Residual risk: after a restart only the wall clock is left, and
  someone who can set it forward (an administrator on Windows; anyone with an unlocked phone)
  shortens the wait, though not the count, which the owner is told; on a computer, whoever
  copies the vault file and the Secret Key (malware, A7/A8) tries passwords offline and never
  meets this counter: the wait is for someone at the keyboard, and what holds against the
  copy is the master password and Argon2id. The item lock keeps its own 5 tries (`guard.rs`),
  and its wrong answers wait from the third (`attempts::item_wait_after`, "Every use asks").
  On the phone, a vault that syncs may also choose (Settings, Security, off by default, the
  master password asked) that the 10th failure in a row removes the phone's copy: the vault
  file, its fingerprint unlock and the Keystore key behind it, the Secret Key kept there and
  the phone's sync keys for it; nothing is sent to the server, whose copies stay. It is
  offered only while the vault syncs, and done only if it still does. Residual risk: someone
  with the phone can make it delete that copy (a nuisance: the vault is elsewhere), and changes
  made there that never synced go with it.
- **Passwords that guard something alone** (A1 with the protected export; A7/A8 once the Secret
  Key or the vault key is taken): a protected export's password below the one-factor floor
  (10^14 guesses by zxcvbn, CRYPTO.md §3.3.1) is refused, with six random words offered; a new
  master password or item lock password below it is warned about, with the same offer, and
  kept only if the person says so. A new master password can be checked against known
  breaches first (a box, off by default; the CLI's `--check-leaks`), by the leak check's
  k-anonymous query. Residual risk: zxcvbn is an estimate; a password built from personal
  facts it doesn't know passes it.
- **Sensitive changes on an unlocked phone** (adding or removing a device, stopping sync,
  removing the backup server, removing the vault from the phone) ask for the master password
  again, checked against the vault file: someone who picks up the phone while the vault is
  open can read it until it locks, but can't change who syncs it.
- **SSH keys with a passphrase** are opened once, with the passphrase typed in the app (a
  secure field, never kept), and kept without it, as other managers keep them: the vault is
  their protection, and a key copied out of the app works without a passphrase. Whoever
  opens the vault can use the key, as with any password in it; the item lock can guard it.
- **Generated passwords** come from the app's generator, never from the page or the
  extension. A password the person used is kept in the app's history, sealed with the vault
  key on this computer and shown behind the item lock; "Clear history" deletes it. Copying is
  done by the app, so the clipboard copy stays out of Windows clipboard history. The phone
  keeps its own history the same way (sealed with the vault key next to its copy, masked
  until shown, the last 50).
- **Tray mode** keeps an unlocked vault in memory while the window is hidden; the idle lock
  still applies, and the tray menu locks at once, also while a background job holds the vault.
- **Starting at sign-in** (off by default) is one value in this user's `Run` key, listed in
  Task Manager's Startup apps; the app starts locked, and nothing is unlocked by itself. When
  it starts hidden, its window is still made at once and kept out of screen captures before
  it is ever shown. A program running as the same user could point that value at another
  program, as it could replace the app itself or its shortcut; the setting adds no access it
  didn't have. The next time the app runs it points the value back at itself and says which
  program it found there.
- **One running copy**: the app started again shows the running copy's window and ends (a
  named event in the sign-in session). Same-user malware could take that name first and keep
  the app from opening, which it could also do by ending the app; nothing crosses the event
  but "show yourself".
- **Background jobs** (unlock, password hashing, export, a check of the item lock): each
  result is bound to the session and the vault file it was started for. Locking, or choosing
  another vault, drops it and wipes its keys, so a late result never reopens a vault or writes
  one vault over another; the vault chooser is off while a job runs.
- **The `.vault` file type** is registered for the signed-in user (`HKEY_CURRENT_USER`), so a
  double-click opens the file in the app. A program running as the same user could point it
  at another program, as it could replace the app's shortcut; the file itself stays
  encrypted, and the app only ever asks for the master password in its own window. The
  extension is taken only when no other program has it.
- **Saving while the vault is locked**: a login the person saves from the browser is sealed to
  a public key (libsodium sealed box) whose private key only the open vault reads, and added
  at the next unlock (for a site and username already saved, it updates that login, the old
  password going to its history; behind the closed item lock it waits in the file until the
  lock opens: nothing the browser was told is kept is dropped unread). Nothing is asked for (no PIN, no Windows Hello) and the locked app can't
  read back what it wrote, so the file reveals nothing to someone who copies it. The app tags
  each entry (HMAC-SHA-256) with a key sealed with the vault key, and seals and tags with the
  public key and tag key it took from the open vault in this run (kept in its memory, closed
  to other programs): a program running as the same user that writes the file itself can't
  swap the public key the app seals to, and what it adds never changes a login (an entry
  without the app's tag is added as a login of its own at most). An entry of the app's is
  never applied over a password set after it was saved, so an older drop file put back
  changes nothing. Before an unlock in this run the app keeps nothing (the browser hears
  "locked"). The unlock tells the person, and writes in the security log, when it finds
  entries without the app's tag or the file's keys changed. Still possible for such a program:
  deleting the file (the saves are lost), and, with the extension's connection key from the
  browser's data, saving through the app as the extension does.
- **Filling while the vault is locked** (setting, on by default; needs Windows Hello): the
  passwords of the logins it may fill (never a critical one, U100: marked so, or a bank's;
  the phone's autofill fills none while locked either) are taken from the open vault and kept in the app's
  memory only (CRYPTO.md §3.4), each encrypted under a random key of this run held by the key
  shield and bound to its vault, its login and the version of the login; nothing of it is
  written to disk. Windows Hello is asked as the person's presence, with a fresh challenge,
  for each password, and only for a request that would give one; its fixed answer opens
  nothing. A login behind the item lock is handed out only with the item lock's own Windows
  Hello (never with the quick unlock's). Only within the master password session (above), at
  most 10 passwords or codes an hour; dropped when the session ends, before Windows sleeps or
  the user signs out, when the setting or Windows Hello is turned off, and when the app ends;
  after the app starts again nothing until the vault is opened with the master password.
  What changes: the app's memory holds those passwords encrypted while locked (closed to other
  programs of the user, `process::protect_memory`); the extension's connection key (DPAPI)
  and the browser's own data stay readable to malware running as the same Windows user, which
  could ask for a named site's logins and raise the app's own Windows Hello prompt. Two things
  make a successful request visible (U99 3, 5). Windows can show a notification after the
  verified request succeeds, with the account, site and action. It supplies no advance
  context for the Hello prompt and cannot undo an approved fill. The next unlock names the
  fills made while locked since the unlock before, with "Wasn't me", which removes every browser
  connection (a copied key gets nothing more) and names the passwords to change.
- **Requests are checked against replay** by counter: the sender's clock in ms × 1000 plus a
  random part; each counter is accepted once and only within two minutes of the app's clock.
  The extension never forgets its connection key by itself; it offers to connect again only
  when the app keeps refusing it.

**Programs outside the browser: the SSH agent and auto-type (M10 F9, F11)**
- **The SSH agent** (off by default) answers on a named pipe only the signed-in user may open,
  remote clients refused, and never hands out a private key: a program gets one signature at
  a time, made in the app. Any program of this user can connect and ask, so every signature
  is approved in the app's dialog, which names the key, the program Windows says connected
  (and the one that started it) and what the request says it is for. Those names are hints:
  malware can start `ssh.exe` itself, or write a sign-in request for any user name. What the
  approval buys is that nothing signs while the person isn't looking; what it doesn't is a
  person who approves a request they didn't start. "Don't ask again" (5 minutes at most, one
  key and one program path, gone when the vault locks) widens that: within it, any process
  running that program signs silently, though each signature still shows a notice and is
  written to the security log (key and program). A key behind the item lock signs nothing until the
  lock is open; a locked vault lists no keys. While the app holds `\\.\pipe\openssh-ssh-agent`
  no other agent can take it; while it doesn't run, any program of the user could take that
  name and receive the sign-in requests of `ssh` (not keys: it has none to answer with).
- **Auto-type** types the username, Tab and the password (never Enter: the person submits the
  form, having seen where it went) into the window behind the app
  as keystrokes (`SendInput`), after showing that window's title for 3 seconds, and only while
  that same window has the keyboard. It can't protect what is typed: **a keylogger or any
  program that hooks the keyboard sees every character**, exactly as if the person typed the
  password, and a program that changes its window's title to look like another can receive it
  if the person doesn't read the title. That is the trade-off of typing into programs that
  have no other way in; copying (cleared from the clipboard, out of its history) and the
  browser extension leak less. Each auto-type is written to the security log (the login and
  the window's title). Windows silently drops keys meant for a window of a program
  running as administrator (UIPI): nothing is typed there, and the app can't tell.

**Files with secrets outside the vault** (each a deliberate, visible choice):
- Windows printing: Vault renders the kit in memory and sends page images directly to the
  chosen printer's queue under a generic job name. Vault creates no temporary PDF and opens
  no viewer. The Windows spooler, the driver, a print server or the printer may retain the job
  or its pages. A virtual PDF printer can write the pages to a file under its own settings.
  Choosing blank boxes keeps recovery keys out of the print job. Existing
  entries from earlier prints can still be in the viewer's history or Windows Recent Items.
  Vault cleans its old `<app dir>/print` files on lock, exit and start. The external viewer
  fallback on other platforms uses that folder and protects filled PDFs with the kit password.
  A kit saved with "Save as PDF" holds the
  Secret Key only: infostealers sweep PDFs from Documents and the Desktop, and the three
  recovery parts together open the vault without the master password. The parts go on paper,
  or each to a PDF of its own, in different folders (the app
  refuses a folder another part went to). Neither is written to a folder a cloud copies away
  (OneDrive, its backed-up Documents and Desktop included, Dropbox, Google Drive, iCloud
  Drive: `files::cloud_folder`). A saved file is then the user's. A filled kit also carries the Secret Key and each recovery part as a QR code
  (black squares in the PDF, no picture), for the phone's scanner: whoever can photograph a
  page could already read the same key printed above its code. A kit with empty boxes, to be
  filled by hand, has no codes.
- **The kit's PDF files are protected by a password**: the filled viewer fallback, "Save
  as PDF", separate recovery-part PDFs and `vault kit --pdf` are encrypted with AES-256 by the PDF's
  own standard encryption (revision 6, which every viewer opens; CRYPTO.md §3.10). The PDF is
  for printing and may sit on the computer for a while; the paper is the kit. The password is
  four words the app derives from the vault key, the Secret Key and the kit, never stores and
  never prints, and shows on the kit page next to the save actions: dots until shown
  for 15 seconds, copyable, and behind the item lock's check (PIN, password, master password or
  Windows Hello) when one is in use, as the kit's keys are (`vault kit --pdf-password` after the
  master password). What it stops: a copy of the file (taken by an infostealer, synced by a
  folder, left in Downloads) or the file opened by someone while the person is away from the
  computer shows nothing. What it doesn't stop: four words are about 51.7 bits and the PDF's
  own password hash is quick, so someone who sets a large GPU farm on one file for a long time
  could find it (a bulk sweep won't); someone who has the password; a program that reads the
  screen while the password shows, or the open vault's memory (it could derive it, and read
  the Secret Key itself); and files made before this protection, which are plain. A new kit
  (new parts, a new Secret Key, a renewed vault key) has a new password; files made before keep
  theirs. The permissions written in the file (print and copy, no changes) are advisory. A
  kit of empty boxes holds no key and is not protected.
- Recovery on the phone: the parts are typed or scanned (Google's scanner, as for an invite:
  the text passes through Play services) into secure fields, never into the screen's text.
  With all three parts the vault gets a new master password and a new Secret Key (shown once,
  before it opens), the parts used stop working, and the phone's fingerprint unlock goes, as
  on the desktop.
- Imports: the app offers to overwrite and delete the plain-text export right after importing
  (a picture whose QR code held an authenticator's keys counts as one).
- The Credential Exchange (CXF) export holds passkeys' private keys in clear, as the format
  carries them: the export dialog counts them among what anyone with the file can read, and
  says to import it at once and delete it. The KeePass (KDBX 4) export is encrypted under a
  password of its own (at least 12 characters) and an optional keyfile (CRYPTO.md §3.12); it
  holds passkeys too, so its password is all that guards them.
- What other apps hand over is read as hostile: the CXF, KDBX and authenticator readers refuse
  or count what they can't read, an `otpauth-migration://` payload is a protocol buffer read
  field by field with every length checked, a picture is decoded within size limits before its
  QR codes are looked for, and each of these readers has a fuzz target.
- Unencrypted export: only after re-checking the master password, with a warning; the encrypted
  backup copy is offered first. The phone does the same (master password checked against the
  file, a confirmation, refused while items are behind the item lock), and offers the protected
  export first.

**The security log** (M10 S26; Settings → Security on the desktop and the phone). Each device
keeps, per vault, what was done with it there: unlocks and failed unlocks (how: the master
password, Windows Hello or the fingerprint, the kit's parts), each use through the browser
extension (which site, which item's title, what was given: a fill, a copy, a one-time code, a
passkey, a password shown, a login saved) and through Android's autofill and passkeys, exports
(their format), the kit shown, saved or printed, devices joined or removed, the vault key
renewed or taken, the master password changed (CRYPTO.md §3.11).
- What it helps with: noticing use the person didn't make. A fill on a site at 3 a.m., an
  export, a device joining, or a row of wrong master passwords stands out; so does a log that
  starts again ("its key had been replaced", "couldn't be read") or an entry that doesn't open.
- What it can't do: prove anything. Malware running as the person can delete the file, write
  entries of its own (the key it is sealed to is public, so the locked app can write), or swap
  its key (the next unlock says the log started again, and why). It can't read the log without
  the open vault, nor make an entry say what the vault didn't do without that showing to the
  person as something they didn't do. A log on one device says nothing of the others: each
  keeps its own, never synced.
- What is in it: no secret. No password, code, key or item contents, only the item's title and
  the site, both as private as the vault itself (sealed so only the open vault reads them), so
  a copy of the file tells an infostealer nothing about where the person has accounts.
- Bounded: 500 entries, the oldest go first. Clearing it leaves one line saying when.

**The master password on a secure desktop** (M10 S27, M11 U21; Windows; off by default,
Settings → Security → Master password). The unlock screen then offers "On a secure desktop",
which asks for the master password away from the person's normal desktop, in one of two
layers, the first that is there (`vault_platform::secure_desktop::ask_in_order`):

1. **Windows' own secure screen**, where the policy "Require trusted path for credential
   entry" (`EnableSecureCredentialPrompting`) is on: Windows' credential prompt
   (`CredUIPromptForWindowsCredentialsW`, `CREDUIWIN_SECURE_PROMPT`), which Windows then shows
   after Ctrl+Alt+Del on the secure desktop that belongs to the system, as it does for UAC.
   The user name in it is fixed to "Vault" (nothing personal); the password comes back in a
   buffer Windows allocated, unpacked into wiped buffers and a `SecretBuffer`, and that
   buffer wiped and freed at once.
   - What it stops: everything the app's own desktop stops, and more: no program of the
     person's can open that desktop, hook it, capture it or switch away from it, and
     Ctrl+Alt+Del (which only Windows receives) is the proof that the prompt is Windows' own,
     so a look-alike drawn by malware is told apart.
   - What it doesn't: an administrator, a driver, a kernel or hardware keylogger; malware
     that already reads the app's memory once the vault is open.
   - Where it is: only with that policy. Without it, Windows 10 shows the same prompt as a
     window of the calling process on the normal desktop (tried on Windows 10 22H2 without the
     policy: the input desktop stayed "Default" while it showed, and the prompt was a window
     of the caller): no stronger than the unlock screen's own field, so the app doesn't offer
     it then. Turning the policy on (Group Policy: Computer Configuration → Administrative
     Templates → Windows Components → Credential User Interface; it needs an administrator
     and a restart) also changes Windows' own prompts, which then all ask for Ctrl+Alt+Del.
     The prompt with the policy on hasn't been tried by hand yet.
2. **The app's own desktop**, everywhere else: a desktop made for the prompt (`CreateDesktop`),
   shown (`SwitchDesktop`) with a small native window where each `WM_CHAR` goes straight into
   a `SecretBuffer` (no edit control, no Slint string): a plain dark screen with the dots, or
   the characters only while the eye beside them is open (a click, or F8), and a line while
   Caps Lock is on.
   - Closed down: its name is 32 random hex digits, new each time, with nothing that says what
     it is. Its access list is protected (nothing inherited) and has three entries only: the
     system, full access; this logon session's SID, reading the list and nothing else; Owner
     Rights, reading only (so the owner's implied right to rewrite the list is gone). Other
     users, other sessions, the user's own SID and Administrators get no entry. The prompt's
     thread works through the handle it made the desktop with, so another program of the same
     session opening the desktop by name is refused every right: no window on it (so no raw
     input), no hook (`DESKTOP_HOOKCONTROL`), no journal, no switch to it, no listing of its
     windows (tested: `OpenDesktop` by name refused for each). It starts only from the normal
     desktop ("Default" is the input desktop), never from the lock screen, a UAC prompt or a
     desktop another program made. While it shows it checks four times a second that it still
     has the screen (asked of its own handle, `UOI_IO`: this session can't open its desktop to
     read its name); a switch away (another program's `SwitchDesktop`, Windows locking,
     Ctrl+Alt+Del) ends it at once, keeps nothing typed and tells the person, since what they
     saw afterwards may have been a look-alike (error 240).
   - What it stops: programs on the person's normal desktop reading the keys
     (`SetWindowsHookEx` keyboard hooks, raw input, `GetAsyncKeyState` polling, which only see
     their own desktop's input), sending keys or messages to the prompt, capturing it, and
     joining its desktop to do any of that there. A common infostealer's keylogger is of
     that kind.
   - What it doesn't: it lives in the person's own session, so a program running as the
     person can draw a look-alike of it on the normal desktop (only Ctrl+Alt+Del proves a
     prompt is Windows' own, which is why the first layer is the strong one), or ask the
     person to type the password somewhere else. It stops a program reaching into the app
     only as far as the process's own access list does (`process.rs`: no memory access, no
     thread started in it, no handle taken from it), which doesn't hold against the program
     that started the app or an administrator; a driver, a kernel or hardware keylogger see
     everything, as everywhere. It is a high bar for the keylogger that is already watching,
     not a wall.
- Accessibility: screen readers, the on-screen keyboard, input method editors (CJK input)
  and other programs that help with input run on the normal desktop and don't reach the
  prompt. It is therefore off by default, and the normal field stays on the unlock screen.
- Several screens: while the secure desktop shows, every screen shows it; the window covers
  all of them and asks on the main one.
- Never stuck on it: Enter unlocks, Escape or the Windows key goes back (so Windows' own
  shortcuts, Win+L above all, act on the normal desktop), and after two minutes it goes back
  by itself. The switch back is done by the thread that switched, whatever ends the prompt (a
  panic included: a guard's `Drop`). Windows locking (Win+L, which no program can block, the
  lid, a timeout) or Ctrl+Alt+Del while it shows ends it, and no program may switch desktops
  until that screen is gone; Windows then comes back to the desktop it left, the prompt's,
  empty by then, and Winlogon holds it open, so closing it doesn't make it go away. Seen by
  hand with the earlier prompt: after Win+L and the unlock, the screen stayed blank on its
  desktop. So when the switch back fails, both desktops are kept by a thread of their own
  until one of them has the screen again, and if Windows came back to the prompt's, the normal
  one is shown at once (tested by switching to an empty desktop of the app's and letting it bring
  the normal one back; the lock itself not tried by hand yet). If the app is killed or crashes
  meanwhile, its desktop goes with its last handle; Ctrl+Alt+Del works on every desktop. The prompt doesn't start unless the desktop to come back to is known (not
  while another, like the lock screen or a UAC prompt, has the input). The typed password goes
  from each `WM_CHAR` straight into a `SecretBuffer` (no edit control, no Slint string), and
  the window draws only how many characters there are. Before the switch every eye of the app
  is closed and its window covered, and the switch waits for that frame: switching back,
  Windows shows the app's last frame for a moment, which then holds nothing. Not tried by hand yet: killing the app
  while the prompt shows, and two screens of different scaling.

> **Honest limit:** malware running as the user while the vault is unlocked can, in theory, read
> whatever the app decrypts. Complementary defenses outside the vault: passkeys or 2FA on important
> accounts (so a stolen password is not enough) and general system hygiene.

**Document and banking fields.** The extension offers these through its own window or its
visibility-checked inline frame. A selection releases one validated value. The desktop checks
the HTTPS origin, site rule, item kind, browser sharing policy and verification, including
the configured lifetime of a successful check. The content script binds the selection to
the original empty control, document, form and submission destinations. It checks these
again before writing. A site can still read a value the person chooses to give it.

On Android, the system confirmation names the recipient. The service accepts native hints
for cards and addresses, and exact field names for documents and banking only in HTTPS web
controls. The activity checks the signed caller, the selected control and its web origin
again. Guarded items and items excluded from autofill are omitted. The app supplies neither
a banking password nor a saved card security code.

## 4. Out of scope

- OS compromise at administrator/kernel or firmware level (A9).
- Denial of service by a sync place or the network (A2, A3): withholding, delaying or deleting
  copies, or keeping a device busy. Every device keeps the whole vault and works offline; the
  apps show each device's last sync (§2.1, SYNC.md §4.6).
- Physical coercion of the user.
- Hardware side-channel attacks (Spectre, etc.) beyond what the libraries mitigate.
- Undetected build supply-chain compromise: reduced, not eliminated. Dependencies are
  audited (`cargo-deny`, no advisory ignored), the workflows' actions pinned, and GitHub
  attests where every released file was built; the APK is signed with a release key of its
  own, and every release's manifest with the manifest key, both only after the maintainer
  approved that run (A12). Builds aren't reproducible yet, and the Windows exes aren't
  Authenticode-signed yet (M10 S15: the SignPath Foundation, pending).

## 5. Derived principles

1. **No home-made cryptography**: only standardized primitives from audited libraries.
2. **Encrypt everything**, including titles, URLs, tags and sizes (padding). Metadata leaks information.
3. **Integrity of the whole vault**, not just per field: prevents swapping, removing, reordering
   or rolling back items.
4. **No downgrades**: minimum KDF and algorithm parameters are hard-coded in the client; no legacy modes.
5. **Untrusted server**: it only stores encrypted blobs and never dictates cryptographic parameters.
6. **Biometrics never derive keys**: they only authorize the hardware (TPM/StrongBox) to release a key.
7. **Confirmation out of the page's reach**: no clickable UI injected into the DOM.
8. **Explicit recovery**: a printed emergency kit, its recovery split into three parts kept
   apart (two bring back the Secret Key, three replace the master password, one opens
   nothing). No server-side backdoor.
9. **Network only when asked**: the app contacts nothing by default. Website icons and the leak
   check are opt-in, per action. The leak check is k-anonymous: only 5 hex characters of each
   password's SHA-1 are sent to Have I Been Pwned, with padded answers; matching happens on the
   device. Reading a browser's own password store (the infostealer technique) happens only when
   the user clicks for it, for the signed-in Windows user, in memory; otherwise the user exports
   a file and the app offers to wipe it afterwards. Icons are asked of each site directly, over
   HTTPS, on the site's own port. A site whose certificate isn't trusted (self-signed, as on
   routers and NAS boxes, expired, or for another name) gives no picture: the app only checks
   that it answers without the certificate check, uses nothing it sends, and shows a globe with
   a warning mark. A synced icon records the other device's successful fetch. A local
   certificate warning takes precedence over it, and filling still checks the site's
   certificate according to this device's settings. Every image taken (SVG included, drawn without fetching anything it links
   to) is size-limited and decoded by pure-Rust decoders. A site on the internet can't steer
   the fetch into the local network (A11). The leak check follows no redirect.
   Updates: the desktop app and the phone ask GitHub for the newest release every hour while
   they run, and when **Check for updates** is pressed (one anonymous request, no redirect
   followed; nothing about the vault or the device in it, only that someone runs the app at
   that address; a switch beside the button turns the hourly look off, and the first screen
   of each app says all this before anything is sent, with that switch; docs/PRIVACY.md). A
   release counts only with its manifest signed by one of the two manifest keys the apps carry
   (CRYPTO.md §9): no newer version is told or offered without it, and none that isn't newer
   than the one installed (a desktop app that told of a version never goes back to an older
   one). The desktop app takes its own program and the browser extension's zip, each only
   from github.com and its file store over HTTPS, at most the size the signed manifest lists
   and only when its SHA-256 is the one listed there (checked while it comes and again on disk,
   before it is used). With "Install updates by itself" on (the default), the newer program
   then replaces the running one by itself: written next to it, the running one renamed aside
   and the new one put in its place, undone if that fails, so shortcuts, the start at sign-in
   and the browser extension's native host start the new one. It runs only when the person
   restarts (the vault locks first). What protects this: the manifest's signature, made in the
   release workflow only after the maintainer approves that run (the signing environment's
   required reviewer), with a backup key that never leaves the maintainer's computer
   (docs/CODE_SIGNING.md); and GitHub's immutable releases (on), so a published release's
   files can't be swapped afterwards. Someone who can write to the program's folder could
   already replace the program; a folder the app can't write in (Program Files) is told, and
   the release page opens instead. The phone takes a package from GitHub only from github.com and its
   file store over HTTPS, only when its size and SHA-256 match what the signed manifest lists,
   and checks it is this app, newer and signed with the same certificate before Android asks
   to install it; it may take its updates from its sync server instead. A sync server follows
   the releases only when its owner turns it on (`--app-updates`): it checks the manifest's
   signature too, takes a phone app package only from github.com at the size and SHA-256 the
   manifest lists, and keeps the manifest and its signature unchanged beside it; the phone
   checks them again itself (a server, or whoever took it over, is trusted with nothing here)
   and refuses an update without them, then checks the package is this app, newer and signed
   with the same certificate. GitHub or a server can withhold an update; neither can make the
   apps take one the manifest key didn't sign (A12 says who could).
