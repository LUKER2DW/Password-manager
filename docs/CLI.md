# The `vault` command

The command-line client (`apps/cli`, binary `vault`): the same vault as the desktop and phone
apps, from a terminal on Windows or Linux, over SSH too. Run `vault` alone for the full-screen
interface; every other use is a subcommand.

> Status: alpha, as the rest of the project. Never try it with real passwords. Use
> `VAULT_FILE` (or `--vault`) to point it at a test vault and `VAULT_HOME` to move its whole
> folder.

## 1. What other managers' commands do, and what we took

How the established tools work (from each project's documentation), and what the `vault`
command does about it.

| Tool | How it unlocks | Secrets for programs | Worth taking | Left out |
|---|---|---|---|---|
| 1Password `op` | The desktop app unlocks for it (Windows Hello, Touch ID, a system prompt per terminal session); service accounts and Connect for machines | Secret references `op://vault/item/field`, `op read`, `op run` with references in the environment or an `.env` file (and its output masked), `op inject` for templates; shell plugins that wrap other CLIs | References, `read`/`run`/`inject`, the desktop app as the unlock on a desktop, approval per use | Service accounts and Connect (a hosted service; this project has none), shell plugins (later, maybe) |
| Bitwarden `bw` | `bw unlock` prints a session key that the user exports as `BW_SESSION` | `bw get password <item>`, JSON everywhere (`bw list items`), `bw serve` (a local REST API) | JSON output, scriptable reads, a session that saves typing the master password | A session key in an environment variable (any child process and `/proc/<pid>/environ` read it, shell history keeps the export) and a local HTTP API (any local program can call it) |
| KeePassXC `keepassxc-cli` | The database password (and key file, YubiKey) each command, or `open` for an interactive shell | `show -a`, `clip` with a timeout that clears, `analyze` against HIBP | An interactive mode, `clip` that clears itself, a health check | Its shell's plain prompt (we do a full-screen interface) |
| `pass` / `gopass` | GPG's agent caches the key | `pass show`, `pass -c` clears after 45 s, `gopass` has `env`, templates and JSON | The agent model (a separate process holds the key, the command asks it), `clip` that clears | A tree of GPG files: the vault stays one file with the Secret Key as a second factor |

What follows from it:

- **References** — `vault://<item>/<field>` names one secret, the way `op://` does: in `vault
  read`, in the environment and `.env` files for `vault run`, in `{{ … }}` templates for `vault
  inject`. The item is its title (exactly, case aside) or the first characters of its id.
- **No session key in the environment.** `vault unlock` starts a small agent of the user's,
  the way `gpg-agent` and `ssh-agent` work, reachable through a socket (Linux) or a pipe
  (Windows) only that user can open (§4). On Windows the open desktop app answers first when it
  runs (each use approved there, as 1Password's desktop integration does).
- **Masked output** for `vault run`, as `op run` does (§3).
- **JSON** on every listing and on `show`, with secrets only when asked (`--reveal`).
- **A full-screen interface** instead of a line-by-line shell: it works over SSH and keeps
  nothing in the terminal's scrollback (§5).
- **Exit codes** that tell a script why something failed (§6).

## 2. Commands

`vault --help` and `vault <command> --help` say the same in short.

| Command | What it does |
|---|---|
| `vault` / `vault ui [--no-mouse]` | The full-screen interface (§5) |
| `vault init` | Create a vault and print its emergency kit |
| `vault info [--json]` | The vault file's public facts (no unlock): hash settings, recovery, keyfile, how this device keeps the Secret Key |
| `vault list [search] [--json]` (`ls`) | The items in use, by title; nothing secret |
| `vault show <item> [--reveal] [--copy] [--json]` | One item; password, code, hidden fields and notes masked unless `--reveal` |
| `vault read vault://<item>/<field> [-n]` | One value alone on standard output (for `$(…)`); `<item>/<field>` works too |
| `vault clip <item> [field]` | Copy a field (the password unless named), cleared after this device's seconds (20 unless changed in the apps) |
| `vault totp <item> [--copy] [--json]` | The current one-time code and its seconds left |
| `vault add <title> …` / `vault edit <item> …` | Add or change an item, custom fields included (§3.1); through the agent when one is unlocked |
| `vault rm <item> [--yes] [--permanently]` | To the trash (the apps restore it for 30 days); `--permanently` deletes it for good, always with the master password |
| `vault generate …` | A password or passphrase, no vault needed |
| `vault run [--env NAME=vault://…] [--env-file FILE] [--no-masking] -- program args…` | Start a program with secrets in its environment, masked in its output (§3) |
| `vault inject [--in FILE] [--out FILE]` | Fill a template's `{{ vault://<item>/<field> }}` (§3) |
| `vault git-credential get` | Git's credential helper (the desktop app answers) |
| `vault-mcp [--skill \| --install-skill FOLDER]` | A program of its own, not a `vault` subcommand: the MCP server add-on an AI agent uses to have the desktop app sign it in to sites, never seeing a secret (§3.2) |
| `vault unlock [--timeout MINUTES] [--read-only]` / `vault lock` / `vault status [--json]` | The session (§4.4) |
| `vault remember [--sealed-file]` / `vault forget` | Keep or remove the Secret Key on this device (§4.3) |
| `vault passwd`, `renew-key`, `recover`, `kit`, `part-picture`, `keyfile` | The master password, the vault key, recovery and the kit |
| `vault import <file>` | Bring in another manager's or a browser's export |
| `vault sync …` | Sync through a folder, WebDAV or your own server |
| `vault completions <bash\|zsh\|fish\|powershell>` | The shell's completion script (§8.1) |

Global options: `--vault PATH` (or `VAULT_FILE`), `--vault-keyfile PATH` (or `VAULT_KEYFILE`),
`--password-stdin` (every prompt reads one line of standard input: for scripts and tests),
`--json`, `--quiet` (`-q`: only what was asked for; warnings still go to standard error),
`--local` (open the vault here even when the app or the agent could answer),
`--allow-rollback`, `--check-leaks`.

Fields a reference or `clip` can name: `password`, `username` (`user`), `totp` (`code`, `otp`:
the code now; a counter-based code is never given out, it moves on when used), `url`
(`website`: the first one), `notes`, or a custom field's name.

## 3. Secrets for programs

```sh
# One value
export PGPASSWORD="$(vault read vault://Database/password)"

# A program with secrets in its environment
cat > .env <<'EOF'
DB_PASSWORD=vault://Database/password
API_TOKEN=vault://Payments API/token
MODE=production
EOF
vault run --env-file .env -- ./deploy.sh

# A template
echo 'password = "{{ vault://Database/password }}"' > app.toml.tpl
vault inject --in app.toml.tpl --out app.toml     # creates a new private file
```

- Variables already in the environment whose value is a reference are filled too; later
  sources win (environment, then each `--env-file`, then `--env`). An `.env` file's other values
  are set as they are.
- Each reference is asked once however often it appears, and a command opens the vault at most
  once.
- Where the values come from, in this order: `--local` or `--password-stdin` open the vault
  here; else the desktop app on Windows while it answers (each use approved in its window,
  which names the program and what it asks for); else the agent when one holds this vault
  open; else the vault is opened here with the master password.
- **The program's output is masked:** each secret `vault run` gave it shows as `<concealed by
  vault>` in what it writes to standard output and standard error, as it arrives (a secret
  split across two writes is still found; output that can't be the start of a secret is
  passed on at once). Values under 4 characters aren't masked (`vault run` names their
  variables on standard error), and only the exact value is: a copy the program encodes
  (base64, URL-escaped) shows. The program writes to a pipe rather than the terminal, so some
  programs drop colours or progress bars: `--no-masking` hands it the terminal and its output
  as it is. Ctrl+C goes to the program; `vault run` stays until it ends and returns its exit
  code.

### 3.1 Custom fields

```sh
vault edit Server --field Region=eu-west          # added, or a plain field changed
vault edit Server --hidden-field "Root token"     # typed at a hidden prompt
vault edit Server --rename-field Region=Zone --hide-field Zone
vault edit Server --unhide-field "Root token" --remove-field Zone
vault add "API" --kind note --hidden-field Token  # add takes --field and --hidden-field
vault read "vault://Server/Root token"
```

- Names match case aside, as references do. A hidden field's value is never an argument: it
  is typed at a hidden prompt, or read from standard input with `--password-stdin` (one line
  each, in the order given, after the one-time code's secret and the password); `--field` on a
  hidden field is refused.
- The names a reference keeps for the item itself (`password`, `username`, `user`, `totp`,
  `code`, `otp`, `url`, `website`, `notes`) can't be given to a new or renamed field, and one
  call changes a field once. Changes apply as removed, renamed, set, then hidden or shown; any
  that can't (a field that isn't there, a name taken) leaves the item as it was.

### 3.2 AI agents: `vault-mcp` (an add-on)

An AI agent that drives your browser (Claude Code with Claude in Chrome, Codex) can have the
open desktop app sign it in to sites without ever getting a password, a one-time code or a
username. `vault-mcp.exe` is an MCP server on standard input and output (Windows, the desktop
app running). It is a program of its own, not part of `vault.exe`: it holds no vault code (it
can't open a vault or read a Secret Key) and is installed only when you choose it, as the
installer's **MCP server for AI agents** add-on (off by default; run the installer again to
add or remove it). The portable zip carries it; delete it there if you don't want it.

```sh
claude mcp add vault -- "C:\Program Files\Vault\vault-mcp.exe"       # Claude Code
"C:\Program Files\Vault\vault-mcp.exe" --install-skill ~/.claude/skills/vault-sign-in
"C:\Program Files\Vault\vault-mcp.exe" --skill                       # print that skill
```

How the two ends know each other:

- the app answers only `vault-mcp.exe` in its own folder (`C:\Program Files\Vault` when
  installed, where only an administrator can put a file), and `vault-mcp.exe` talks only to
  the `vault-desktop.exe` of its own folder: a program that took the pipe's name first, or
  one elsewhere that calls itself so, gets nothing;
- once the programs are signed (docs/CODE_SIGNING.md), each one also checks that the other is
  signed by the very certificate it is signed by (`vault_platform::signature`); a signature
  that doesn't verify is refused even now;
- everything between them is encrypted and bound to the connection: a key agreed by ECDH
  P-256 when connecting, the eight-character code you compare in the app and the agent (a
  program in between gets two different codes), each request and answer sealed with
  AES-256-GCM and its counter accepted once;
- `vault-mcp` takes from the agent one JSON message per line, 64 KiB at most, and for each
  tool only the arguments it lists (with their longest length, no control characters):
  anything else is refused before the app is asked.

Turn on Settings → Security → **AI agents** in the app and confirm with your master password.
The paired extension detects an approved MCP session through its local link. Its
**"Keep agent mode on for this browser"** option also works with older desktop builds. Then:

1. `vault_connect`: the agent shows a code; the app shows the same code, the program and the
   program that started it. Compare them and connect with your master password. The
   connection lasts 15 minutes from approval without renewal, until you disconnect it (Settings → Security), three
   refusals in a row, a switch to another vault, or the app closes. Locking the same vault
   preserves the connection and cancels pending requests.
2. `vault_has_login {site}`: yes or no and how many, nothing else.
3. `vault_sign_in {url, tab_id?, reason?}` and `vault_fill_code {url, …}`: the app shows the
   site, the agent's reason and the logins saved for that site; you pick one and approve
   with Windows Hello or the check shown in the dialog. For an unguarded login, the vault's
   Windows Hello enrollment can verify your presence. A locked item's own check is still
   required. The browser extension fills the tab of
   that site and sends a form only when its destinations use the exact approved HTTPS origin.
   For fields outside a form, you finish submitting the page. The extension clears what it
   filled, and the agent hears how it went.
4. `vault_status {wait?}`, `vault_disconnect`.

**Changing passwords for you.** With an agent connected, Password health in the app offers
"Let … change these": pick leaked, weak or reused logins (a login behind the item lock is
never offered) and allow the list for 1, 2, 4 or 8 hours with your master password. Then:

- `vault_rotation_list`: each login's id, site, change-password page and status (`todo`,
  `pending`, `changed`, `failed`, `unsure`), nothing else;
- `vault_sign_in {url, id?}` on those logins asks nothing (`id` picks one when the site has
  several);
- `vault_change_password {id, url, tab_id?}`: review, edit or regenerate the suggested
  password in Vault. On approval the app **saves it in
  the login as "Pending password" (a hidden field) before anything is typed**, and the
  extension types the current and the new one into that site's change form and sends it.
  Asking again types the same pending password;
- `vault_confirm_change {id, result}`: `changed` makes the pending password the login's (the
  old one stays in its history), `failed` drops it, `unsure` leaves both for you.
  Changing or dropping it requires the extension to have reported filling that same
  item version during the active rotation. Otherwise Vault keeps both for review.

The list ends at its time, on Stop (Password health), when the agent disconnects, when the
master password session ends, or when the app closes. Every tool that asks the app also
returns `structuredContent`: the app's answer, which has no field for a secret, described by
the tool's `outputSchema`.

`vault_generate_password {url, tab_id?}` opens the desktop generator for the HTTPS page.
Approve the password to fill its new-password fields. The person submits the page.

In browser agent mode, the extension forwards submitted forms to the open Vault over its
paired connection. Vault keeps eligible Save and Update offers in a sealed local file for
that vault. Review them from the bell (Pending saves), including after closing the tab.
`vault_review_save {url, tab_id?}` opens this review or applies an eligible matching offer
when automatic saves are enabled. The tool takes a site and optional browser tab ID.
Automatic fills and automatic saves are separate opt-in permissions in
Security. Each requires confirmation with the master password and expires with the
connection or on lock. Automatic saves apply eligible offers received since that connection
was approved and since the last lock. Older offers wait for desktop review. The normal
desktop review still handles guarded items and offers that need a check. An update
keeps the old password in the vault's history. Restoring it affects the saved copy only.

Settings → Security → Security log records approved connections, disconnections and expiry,
credentials handed to the extension, and requests denied in the app or unable to finish.
Entries contain the agent's name and, for fills, the site's origin. No credential,
connection code, or request reason is recorded.
The MCP server does not create a session log. Closing its input also requests a disconnect.
On disconnect, lock or replacement of the
session, the extension clears still-filled fields for its own jobs. The page also has a
cleanup timer for an interrupted connection. The MCP client may keep the tool transcript
and the browser may keep its own history. Vault has no control over those records.
The extension fills native forms for agent jobs only when they use POST and their form and
submit buttons send to the approved HTTPS origin. A rotation also refuses a form that
names another account.

Every message is sealed with a key agreed at connecting (the extension's pairing), kept in
memory by `vault-mcp` and the app only. What the agent can't be kept from: reading a field
with a script in the moment before the form leaves, and acting with your account once signed
in. See THREAT_MODEL.md ("Sign-ins an AI agent asks for").

## 4. Unlocking

Every command that opens the vault checks what the apps check: the wait after failed tries,
rollback (an older file than this device has seen), the keyfile, the item lock before a guarded
item's secrets. It asks for the Secret Key only when this device doesn't keep it, and for the
master password every time, unless a session answers instead.

### 4.1 Windows

- **The Secret Key** is kept by the credential store under a key in the TPM where there is one
  (CRYPTO.md §2.2.1), as the desktop app keeps it.
- **The desktop app answers unscoped references.** With its CLI connection enabled, the
  command installed beside it can ask for one invocation at a time. The app names the
  command and the requested fields before prompting. Explicit vault or keyfile options
  select the local vault. The Git helper uses the saved HTTPS origin, including its port.
- **Without the app** (a server, a computer where it isn't installed, or closed), `vault
  unlock` starts the agent (§4.4) on a named pipe of this user's; else each command asks for
  the master password.

### 4.2 Linux (and other Unix systems)

- **The Secret Key** goes to the Secret Service keyring (GNOME Keyring, KWallet, KeePassXC) when
  one answers on the session's D-Bus, the way `secret-tool` stores secrets.
- **A server reached over SSH** usually has no keyring. Then the Secret Key is typed at each
  unlock (or once per `vault unlock`), or, only when the person asks, kept in a file sealed
  under a passphrase of its own (§4.3). Never in a plain file.
- **Files** are this user's alone: the command sets the file mode creation mask to 077, so the
  vault, its backup, the device state and the agent's socket are 0600 and their folders 0700.
  The folder is `$XDG_DATA_HOME/vault` (`~/.local/share/vault`), or `VAULT_HOME`.
- **The process** turns off core dumps and is not "dumpable": other programs of the same user
  can't ptrace it or read its memory through `/proc` (root still can).
- **The clipboard** exists only in a desktop session (X11 or Wayland); without one, `clip` and
  the interface's copy say so and `vault read` is the way.

### 4.3 Keeping the Secret Key on this device

`vault remember` keeps it in the keyring (it happens by itself after the first unlock wherever a
keyring answers). `vault remember --sealed-file` seals it into
`<data dir>/vault/keys/<vault id>.sealed` under a passphrase: the sealed export's construction
(CRYPTO.md §3.3: Argon2id at the standard level, XChaCha20-Poly1305), and a passphrase that
must clear the same one-factor floor and differ from the master password. Unlocking then asks
for that passphrase (Enter alone to type the Secret Key instead). A thief of the disk still
needs the passphrase **and** the master password; the file only spares typing 26 characters
from the kit. `vault forget` deletes it (overwritten first) together with the keyring's copy.

### 4.4 Sessions: `vault unlock`

```sh
vault unlock              # the master password once; 10 minutes without a command locks it
vault read vault://Mail/password
vault status              # unlocked, and for how long
vault lock                # now
```

`vault unlock` opens the vault as any command does, then starts a small agent of this user's
that keeps it open in memory:

- The vault key is sealed under a fresh random secret (the quick unlock's construction,
  `Vault::seal_for_device`) and both are handed to the agent through a pipe. Nothing is written
  to disk or put in the environment or on a command line.
- **Linux:** the agent listens on `$XDG_RUNTIME_DIR/vault/agent-<vault id>.sock` (0600 in a
  0700 folder on the per-user tmpfs) and answers only processes of the same user, checked with
  the kernel's `SO_PEERCRED`. Without `XDG_RUNTIME_DIR` there is no agent (never a shared
  `/tmp`). Its process is hardened like the command (no core dump, not dumpable).
- **Windows:** it listens on the named pipe `\\.\pipe\vault-cli-agent-<user SID>-<vault id>`,
  whose access list lets in the signed-in user alone; remote clients are refused, and the agent
  takes the name first (if a program holds it, `vault unlock` fails rather than share it). It
  answers only the same `vault.exe` as its own, checked by the calling process's path, and the
  command asks only a pipe that program serves. Other programs of the user can't read its
  memory or steer its threads, the vault key stays encrypted between uses, and it ends when
  Windows locks, another user takes the console, the user signs out or the computer sleeps, as
  the desktop app locks.
- It answers reads (the list, an item, the values of references, the item lock's check) and
  changes: `vault add`, `vault edit` (custom fields too) and `vault rm` to the trash, each
  asking the item lock where the item has one. `vault unlock --read-only` makes it answer reads
  only. Always with the master password, never through the agent: `passwd`, `renew-key`,
  `recover`, `kit`, `part-picture`, `keyfile`, `remember`, `import`, `sync` and `rm
  --permanently`.
- It locks after the idle minutes (`--timeout`, 1 to 480, default 10), on `vault lock` or
  `vault forget`, when the vault file goes away, when the vault no longer opens with the
  sealed key (the master password changed), and when the file turns out older than one this
  device has seen. It reads the file again when it changes (a sync), and writes a change only
  over the file it made it on.
- Its process is detached from the terminal (closing the SSH connection or the terminal window
  doesn't end it).

What it doesn't stop: any program running as the same user can ask the agent for any secret,
and change or trash items, while it is unlocked (on Windows by running `vault.exe` itself), as
it could read a session key from Bitwarden's environment variable or ask `gpg-agent`. Keep the
timeout short on shared or exposed machines, use `--read-only` where nothing should change,
and `vault lock` when done (THREAT_MODEL.md §2.4).

## 5. The full-screen interface

`vault` alone at a terminal (or `vault ui`): unlock, the item list with live search, categories
(favorites, kinds, folders), the item with its secrets masked, live one-time codes with their
seconds draining, the generator, the password health summary, sync now, lock.

| Keys | |
|---|---|
| ↑ ↓, j k, PgUp PgDn, Home End | move |
| Enter | open the item; in the item, copy the selected field |
| / | search titles, usernames, sites and folders as you type |
| Tab, Shift+Tab | the next or previous category |
| c, u, t | copy the password, the username, the one-time code |
| r | show the item's secrets for 15 seconds |
| n | the generator (space: another, +/-: length, w: words, s: symbols, c: copy) |
| p | password health (here, without the network) |
| s | sync now, with the place set up before |
| l, Ctrl+L | lock |
| ?, Esc, q, Ctrl+C | help, back, quit, quit at once |

- It draws on the terminal's alternate screen and wipes it on quit, on a crash and when it
  locks: no secret is left in the scrollback. A sync leaves the full screen while it runs (it
  may ask for the item lock) and wipes its lines before coming back.
- It locks after this device's idle minutes (the apps' auto-lock, 10 unless changed); a copy
  leaves the clipboard after this device's seconds, and at once on quit or lock.
- The item lock's answer lasts as long as this device's "one right answer lasts" (as in the
  desktop app), for the items it covers. Three things ask again whatever is already open: a
  login marked "item locked" and a bank's item, at each visit (a look or a copy within that
  visit doesn't ask again), and an SSH key's private key, at each look or copy.
- Typed secrets are never echoed: the unlock screen shows a dot per character. It asks for the
  Secret Key (or the sealed file's passphrase, or a second recovery part) only when the vault
  needs it.
- The wheel and arrow keys move between fields. Page Up and Page Down scroll a wrapped
  field or move five fields, and Home and End select the first or last field. Mouse support
  is on by default. Use `--no-mouse` for the terminal's native selection.
- Bank items start a fresh verified visit. Marked items and the whole-item setting require verification before showing details. A secret-only lock prompts on reveal or copy. Other guarded actions
  follow the device's per-vault interval (one use, one minute or five minutes). In the
  item prompt, type the configured PIN or password, or press Enter on an empty field for
  enrolled Windows Hello. Timed access expires even while the item is on screen.
- It adapts to the terminal's size (two panes from 90 columns, one
  below, a notice under 40 × 10), uses the terminal's own colours with one accent, and none at
  all when `NO_COLOR` is set.

## 6. Exit codes

| Code | Meaning |
|---|---|
| 0 | Done |
| 1 | Failed (anything not below) |
| 2 | The command line was wrong |
| 3 | No such item or field |
| 4 | Refused: wrong master password, Secret Key, keyfile or item lock, a wait after failed tries, or the desktop app said no |
| 5 | Locked and nothing to ask in: no terminal, no `--password-stdin`, or the app or agent locked |
| other | `vault run`: the program's own exit code |

## 7. Security notes

- **Secrets never come as arguments.** Passwords, the Secret Key, recovery parts, the item
  lock, WebDAV passwords, TOTP secrets (`--totp -`) and hidden fields' values
  (`--hidden-field`) are typed at hidden prompts, or read from standard input with
  `--password-stdin`. A TOTP secret written after `--totp` is refused (exit code 2). Invites (`--invite`, `--join`) are one-time and expire within the hour; they never open the
  vault.
- **Output.** Secrets reach standard output only when asked: `read`, `generate`, `totp`,
  `show --reveal`, `--json --reveal`. Errors and notes never hold one.
- **Memory.** Every program installs the wiping allocator (every freed block is overwritten);
  Windows builds also keep the vault key encrypted between uses (the key shield). Secrets live in
  `Zeroizing` types.
- **One unlock per command.** Each command reads the file and hashes the master password at
  most once; `info`, `status` and `generate` need no unlock at all.
- **Network.** Only `sync`, `--check-leaks` (k-anonymous, 5 hex characters of a SHA-1) and the
  WebDAV/server targets reach the network, when asked (docs/PRIVACY.md).

## 8. Getting it

- **Windows:** the installer puts `vault.exe` beside the app and, when "Add the vault command to
  PATH" is ticked during setup, on `PATH` for every user; the portable zip and each release have
  it too.
- **Linux (x64, arm64):** download `vault-cli-linux-x64` or `vault-cli-linux-arm64` from the
  release (listed in its signed `manifest.json`), make it executable and put it on `PATH`; or
  build it: `cargo install --path apps/cli`. It needs glibc 2.35 or newer (Ubuntu 22.04, Debian
  12).

### 8.1 Shell completions

`vault completions <shell>` prints the script; put it where the shell reads completions:

| Shell | Where |
|---|---|
| bash | `vault completions bash > ~/.local/share/bash-completion/completions/vault` |
| zsh | `vault completions zsh > ~/.zfunc/_vault`, with `fpath+=~/.zfunc; autoload -U compinit; compinit` in `~/.zshrc` |
| fish | `vault completions fish > ~/.config/fish/completions/vault.fish` |
| PowerShell | `vault completions powershell \| Out-String \| Invoke-Expression` in `$PROFILE` |

They complete commands and options, not item titles (that would need the vault open).
