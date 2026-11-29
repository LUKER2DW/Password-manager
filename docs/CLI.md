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
- **No session key in the environment.** On Windows the open desktop app is the session (each
  use approved there, as 1Password's desktop integration does). On Linux `vault unlock` starts a
  small agent of the user's, the way `gpg-agent` and `ssh-agent` work, reachable through a
  socket only that user can open (§4).
- **JSON** on every listing and on `show`, with secrets only when asked (`--reveal`).
- **A full-screen interface** instead of a line-by-line shell: it works over SSH and keeps
  nothing in the terminal's scrollback (§5).
- **Exit codes** that tell a script why something failed (§6).

## 2. Commands

`vault --help` and `vault <command> --help` say the same in short.

| Command | What it does |
|---|---|
| `vault` / `vault ui [--mouse]` | The full-screen interface (§5) |
| `vault init` | Create a vault and print its emergency kit |
| `vault info [--json]` | The vault file's public facts (no unlock): hash settings, recovery, keyfile, how this device keeps the Secret Key |
| `vault list [search] [--json]` (`ls`) | The items in use, by title; nothing secret |
| `vault show <item> [--reveal] [--copy] [--json]` | One item; password, code, hidden fields and notes masked unless `--reveal` |
| `vault read vault://<item>/<field> [-n]` | One value alone on standard output (for `$(…)`); `<item>/<field>` works too |
| `vault clip <item> [field]` | Copy a field (the password unless named), cleared after this device's seconds (20 unless changed in the apps) |
| `vault totp <item> [--copy] [--json]` | The current one-time code and its seconds left |
| `vault add <title> …` / `vault edit <item> …` / `vault rm <item>` | Change the vault (always with the master password) |
| `vault generate …` | A password or passphrase, no vault needed |
| `vault run [--env NAME=vault://…] [--env-file FILE] -- program args…` | Start a program with secrets in its environment (§3) |
| `vault inject [--in FILE] [--out FILE]` | Fill a template's `{{ vault://<item>/<field> }}` (§3) |
| `vault git-credential get` | Git's credential helper (the desktop app answers) |
| `vault unlock [--timeout MINUTES]` / `vault lock` / `vault status [--json]` | The session (§4) |
| `vault remember [--sealed-file]` / `vault forget` | Keep or remove the Secret Key on this device (§4.3) |
| `vault passwd`, `renew-key`, `recover`, `kit`, `part-picture`, `keyfile` | The master password, the vault key, recovery and the kit |
| `vault import <file>` | Bring in another manager's or a browser's export |
| `vault sync …` | Sync through a folder, WebDAV or your own server |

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
vault inject --in app.toml.tpl --out app.toml     # written 0600 on Linux
```

- Variables already in the environment whose value is a reference are filled too; later
  sources win (environment, then each `--env-file`, then `--env`). An `.env` file's other values
  are set as they are.
- Each reference is asked once however often it appears, and a command opens the vault at most
  once.
- Where the values come from, in this order: `--local` or `--password-stdin` open the vault
  here; else the agent when one holds this vault open (Linux); else the desktop app on Windows
  (each use approved in its window, which names the program and what it asks for); else the
  vault is opened here with the master password.
- The program's own output isn't masked (1Password does that): a program that prints its
  secrets prints them.

## 4. Unlocking

Every command that opens the vault checks what the apps check: the wait after failed tries,
rollback (an older file than this device has seen), the keyfile, the item lock before a guarded
item's secrets. It asks for the Secret Key only when this device doesn't keep it, and for the
master password every time, unless a session answers instead.

### 4.1 Windows

- **The Secret Key** is kept by the credential store under a key in the TPM where there is one
  (CRYPTO.md §2.2.1), as the desktop app keeps it.
- **The session is the desktop app.** With the app unlocked and Settings → Security → "The
  vault command" on, `vault read`, `run`, `inject` and `clip` ask it over its pipe (this user's
  only, local only), and the app asks the person (its window names the program and the
  secrets). Nothing is kept by the command. `vault unlock` says so; there is no agent on
  Windows.
- Without the app, each command asks for the master password.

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

### 4.4 Sessions: `vault unlock` (Linux)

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
- The agent listens on `$XDG_RUNTIME_DIR/vault/agent-<vault id>.sock` (0600 in a 0700 folder on
  the per-user tmpfs) and answers only processes of the same user, checked with the kernel's
  `SO_PEERCRED`. Without `XDG_RUNTIME_DIR` there is no agent (never a shared `/tmp`).
- It answers reads only: the list, an item, the values of references, and the item lock's
  check. Adding, editing, deleting and everything about keys still open the vault with the
  master password.
- It locks after the idle minutes (`--timeout`, 1 to 480, default 10), on `vault lock` or
  `vault forget`, when the vault file goes away, and when the vault no longer opens with the
  sealed key (the master password changed). It reads the file again when it changes (a sync).
- Its process is detached from the terminal (closing the SSH connection doesn't end it) and
  hardened like the command (no core dump, not dumpable).

What it doesn't stop: any program running as the same user can ask the agent for any secret
while it is unlocked, as it could read a session key from Bitwarden's environment variable or
ask `gpg-agent`. Keep the timeout short on shared or exposed machines, and `vault lock` when
done (THREAT_MODEL.md §2.4).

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
- Typed secrets are never echoed: the unlock screen shows a dot per character. It asks for the
  Secret Key (or the sealed file's passphrase, or a second recovery part) only when the vault
  needs it.
- Keyboard first; `--mouse` lets the wheel scroll (it takes the terminal's own text selection,
  so it is off by default). It adapts to the terminal's size (two panes from 90 columns, one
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
  lock, WebDAV passwords and new TOTP secrets are typed at hidden prompts (`--totp -`), or read
  from standard input with `--password-stdin`. The one argument that could carry a secret, a
  TOTP secret written after `--totp`, still works for older scripts but prints a loud warning.
  Invites (`--invite`, `--join`) are one-time and expire within the hour; they never open the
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
