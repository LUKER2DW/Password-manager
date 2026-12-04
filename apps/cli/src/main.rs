//! `vault`: command-line client for the password manager.

mod agent;
mod changes;
mod clipboard;
mod commands;
mod exit;
mod masking;
mod prompt;
mod reader;
mod sealed_key;
mod secrets;
mod session;
mod through_app;
mod tui;

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use vault_core::generator;

/// Every block of Rust's heap is wiped before it is freed (`vault_platform::wiping_alloc`).
#[global_allocator]
static ALLOCATOR: vault_platform::wiping_alloc::WipingAllocator =
    vault_platform::wiping_alloc::WipingAllocator;

#[derive(Debug, Parser)]
#[command(
    name = "vault",
    version,
    about = "Local-first, zero-knowledge password manager",
    long_about = "Local-first, zero-knowledge password manager.\n\nRun `vault` alone (or `vault ui`) \
                  for the full-screen interface. Secrets are never taken as arguments: they are \
                  typed at hidden prompts, or read from standard input with --password-stdin.\n\n\
                  Exit codes: 0 done, 1 failed, 2 wrong command line, 3 not found, 4 refused \
                  (wrong password, key or item lock), 5 locked with nothing to ask in.",
    after_help = "Docs: docs/CLI.md in the project's repository."
)]
struct Cli {
    /// Vault file. Defaults to `<local data dir>/vault/default.vault`.
    #[arg(long, global = true, env = "VAULT_FILE", value_name = "PATH")]
    vault: Option<PathBuf>,

    /// Read every prompt (master password, confirmations, …) from stdin, one line each.
    /// Meant for scripts and tests; interactive use should type at the hidden prompt instead.
    #[arg(long, global = true)]
    password_stdin: bool,

    /// Open the vault even if it is older than a version this device has already seen.
    #[arg(long, global = true)]
    allow_rollback: bool,

    /// The vault's keyfile, when it uses one. Remembered per device after it works once.
    #[arg(long, global = true, env = "VAULT_KEYFILE", value_name = "PATH")]
    vault_keyfile: Option<PathBuf>,

    /// Check a new master password (init, passwd, recover) against known data breaches before
    /// it is used: only the first 5 characters of its SHA-1 fingerprint are sent to Have I
    /// Been Pwned, never the password. Off unless given: it uses the network.
    #[arg(long, global = true)]
    check_leaks: bool,

    /// Print machine-readable JSON (list, show, totp, info, status). Secrets only with
    /// --reveal.
    #[arg(long, global = true)]
    json: bool,

    /// Say only what was asked for: no confirmations or notes (warnings still go to stderr).
    #[arg(long, short, global = true)]
    quiet: bool,

    /// Open the vault here even when the desktop app or the agent could answer.
    #[arg(long, global = true)]
    local: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a new vault and print its emergency kit.
    Init(InitArgs),
    /// Show public information about the vault file (no unlock needed).
    Info,
    /// The full-screen interface (also `vault` alone).
    Ui {
        /// Let the mouse scroll and pick items (it takes the terminal's own text selection).
        #[arg(long)]
        mouse: bool,
        /// Leave wheel and text selection to the terminal.
        #[arg(long, conflicts_with = "mouse")]
        no_mouse: bool,
    },
    /// List items.
    #[command(alias = "ls")]
    List {
        /// Only items whose title, username or URL contains this text.
        search: Option<String>,
    },
    /// Print one secret: `vault read vault://<item>/<field>` (or `<item>/<field>`). The field
    /// is password, username, totp, url, notes or a custom field's name.
    Read {
        reference: String,
        /// No newline after the value.
        #[arg(short = 'n', long)]
        no_newline: bool,
    },
    /// Copy a field (the password unless named) to the clipboard, cleared after this device's
    /// seconds (20 unless changed). Needs a desktop session.
    Clip {
        /// Item id (prefix) or title.
        item: String,
        /// password, username, totp, url, notes or a custom field's name.
        field: Option<String>,
    },
    /// Keep the vault open for a while so the next commands don't ask for the master password:
    /// a small agent of this user's holds it in memory. It answers reads, and `add`, `edit` and
    /// `rm` (to the trash) unless --read-only. On Windows the open desktop app, when it
    /// answers, still comes first for references.
    Unlock {
        /// Lock after this many minutes without a command (1 to 480).
        #[arg(long, default_value_t = 10, value_name = "MINUTES")]
        timeout: u64,
        /// Answer reads only: changes still ask for the master password.
        #[arg(long)]
        read_only: bool,
    },
    /// End the agent of `vault unlock` now.
    Lock,
    /// Whether the vault is unlocked for commands (the agent, the desktop app) and how its
    /// Secret Key is kept here.
    Status,
    /// Keep this vault's Secret Key on this device: in the OS keyring, or with --sealed-file in
    /// a file sealed under a passphrase of its own (for a server with no keyring). `vault
    /// forget` undoes it.
    Remember {
        /// Seal it into a file instead (`<data dir>/vault/keys/`), under a passphrase.
        #[arg(long)]
        sealed_file: bool,
    },
    /// The agent started by `vault unlock`.
    #[command(hide = true)]
    Agent {
        #[arg(long)]
        minutes: u64,
        #[arg(long)]
        read_only: bool,
    },
    /// Add an item.
    Add(AddArgs),
    /// Show an item (password, notes, hidden fields and one-time code hidden unless --reveal).
    Show(ShowArgs),
    /// Change fields of an item.
    Edit(EditArgs),
    /// Move an item to the trash (the apps restore it within 30 days), or delete it for good
    /// with --permanently.
    #[command(alias = "remove")]
    Rm {
        /// Item id (prefix) or title.
        item: String,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
        /// Delete it for good, from every device the vault syncs with (also an item already in
        /// the trash). Always asks for the master password.
        #[arg(long)]
        permanently: bool,
    },
    /// Generate a random password (no vault needed).
    Generate(GenerateArgs),
    /// Show the current TOTP code of an item.
    Totp {
        item: String,
        /// Copy the code to the clipboard instead of printing it.
        #[arg(long)]
        copy: bool,
    },
    /// Change the master password.
    Passwd,
    /// Renew the vault key: a new vault key, Secret Key and emergency kit, the master password
    /// kept. An older copy of the file (a backup, an old kit) no longer opens newer ones; every
    /// other device asks once for the new Secret Key (`vault sync --take-new-key`).
    RenewKey {
        /// Don't ask to confirm.
        #[arg(long)]
        yes: bool,
    },
    /// Forgot your master password? Unlock with all three recovery parts (or the Recovery Key
    /// of an older kit) and set a new password and Secret Key.
    Recover,
    /// Print the emergency kit again (Secret Key); optionally issue new recovery parts, or
    /// save the kit as a PDF protected by a password.
    Kit {
        /// Issue new recovery parts (the old ones, or an older kit's Recovery Key, stop working)
        /// and print them.
        #[arg(long, alias = "new-recovery-key")]
        new_parts: bool,
        /// Save the kit's Secret Key page as a PDF here, protected by the kit's PDF
        /// password, available through `--pdf-password`. The output path must be new and
        /// outside folders synchronized to a cloud.
        #[arg(long, value_name = "FILE", conflicts_with = "new_parts")]
        pdf: Option<PathBuf>,
        /// Only show the password of this kit's saved PDF files, not the keys.
        #[arg(long, conflicts_with_all = ["new_parts", "pdf"])]
        pdf_password: bool,
    },
    /// Hide a recovery part inside a picture of your own, saved as a PNG that looks the same.
    PartPicture {
        /// The picture to hide it in (PNG, JPEG, WebP, BMP or GIF).
        cover: PathBuf,
        /// Where to save the PNG.
        out: PathBuf,
    },
    /// Remove this vault's Secret Key from this device (the credential store and a sealed file).
    Forget,
    /// Add, replace or remove the keyfile: a file needed together with the master password.
    Keyfile {
        #[command(subcommand)]
        action: KeyfileCommand,
    },
    /// Import an export from another password manager or a browser (JSON, CSV or KDBX).
    Import(ImportArgs),
    /// Run a program with secrets in its environment: each variable whose value is
    /// vault://<item>/<field> (in the environment, an --env-file, or --env NAME=...) holds the
    /// secret instead. From the desktop app when it answers (each use approved there), the
    /// agent, or the vault opened here.
    Run {
        /// A variable to set to a secret: NAME=vault://<item>/<field> (again for more).
        #[arg(long = "env", value_name = "NAME=REFERENCE")]
        env: Vec<String>,
        /// A .env file whose values may be vault://<item>/<field> references (again for more);
        /// its other values are set as they are.
        #[arg(long = "env-file", value_name = "FILE")]
        env_file: Vec<PathBuf>,
        /// Pass the program's output on as it is: by default each secret it was given is
        /// replaced by <concealed by vault> in what it prints (and it prints to a pipe, not the
        /// terminal).
        #[arg(long)]
        no_masking: bool,
        /// The program and its arguments, after --.
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        command: Vec<String>,
    },
    /// Fill a template's {{ vault://<item>/<field> }} with secrets (from the desktop app, the
    /// agent, or the vault opened here).
    Inject {
        /// The template (standard input when not given).
        #[arg(long = "in", short = 'i', value_name = "FILE")]
        input: Option<PathBuf>,
        /// Where to write the result (standard output when not given).
        #[arg(long = "out", short = 'o', value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Git's credential helper: `git config --global credential.helper "vault git-credential"`.
    /// Git gets the login saved for the site, from the open desktop app, approved there.
    GitCredential {
        /// What git asks: get, store or erase (store and erase change nothing).
        action: String,
    },
    /// Sync this vault with your other devices: through a folder they all see (OneDrive,
    /// Google Drive, Dropbox, Syncthing, a network share), your own vault-server, or a
    /// WebDAV folder (Nextcloud, a NAS). Each device writes only its own sealed copy there;
    /// the others' copies are merged in. The place is remembered after the first time.
    Sync(SyncArgs),
    /// Print the shell's completion script (docs/CLI.md says where each shell reads it).
    Completions {
        #[arg(value_enum)]
        shell: ShellArg,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

/// The custom field options of `vault add` and `vault edit`.
#[derive(Debug, Args)]
struct FieldSetArgs {
    /// Add a field, or change a plain one: NAME=VALUE (again for more). Never for a hidden
    /// value: that is --hidden-field.
    #[arg(long = "field", value_name = "NAME=VALUE")]
    field: Vec<String>,
    /// Add a hidden field, or change one (a plain one becomes hidden): its value is typed at a
    /// hidden prompt, or read from stdin with --password-stdin, one line each in order.
    #[arg(long = "hidden-field", value_name = "NAME")]
    hidden_field: Vec<String>,
}

#[derive(Debug, clap::Args)]
struct SyncArgs {
    /// Sync through this folder.
    #[arg(conflicts_with_all = ["server", "join", "webdav"])]
    folder: Option<PathBuf>,
    /// Sync through your own vault-server at this address (https://, or http:// on
    /// Tailscale). The first time needs --invite.
    #[arg(long, conflicts_with_all = ["join", "webdav"])]
    server: Option<String>,
    /// The one-time invite made by `vault-server invite` or by a device already in.
    #[arg(long, requires = "server")]
    invite: Option<String>,
    /// Join with the invite text another device showed (vaultsync:1?...).
    #[arg(long, conflicts_with = "webdav")]
    join: Option<String>,
    /// Sync through a WebDAV folder at this address (asks for the password once).
    #[arg(long, requires = "user")]
    webdav: Option<String>,
    /// The WebDAV user name.
    #[arg(long, requires = "webdav")]
    user: Option<String>,
    /// Print an invite another device joins the server with (good for an hour).
    #[arg(long, conflicts_with_all = ["devices", "remove", "stop"])]
    add_device: bool,
    /// List the devices that sync this vault.
    #[arg(long, conflicts_with_all = ["remove", "stop"])]
    devices: bool,
    /// Remove a device from this vault (its id, or the first characters of it): it gets
    /// nothing new from then on.
    #[arg(long, conflicts_with = "stop")]
    remove: Option<String>,
    /// Stop syncing this vault on this device (the copies there are left).
    #[arg(long, conflicts_with_all = ["folder", "server", "join", "webdav"])]
    stop: bool,
    /// The vault key was renewed on another device: ask for the new Secret Key (from the new
    /// emergency kit) and take the new key.
    #[arg(long, conflicts_with = "stop")]
    take_new_key: bool,
}

#[derive(Debug, Subcommand)]
enum KeyfileCommand {
    /// Write a new random keyfile to PATH and require it from now on.
    Create { path: PathBuf },
    /// Require an existing file from now on (it must never change).
    Use { path: PathBuf },
    /// Stop requiring a keyfile.
    Remove,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ImportFormat {
    Auto,
    /// JSON: the common layout, the Credential Exchange Format, authenticator apps' exports
    /// and other managers' own shapes (told by their keys).
    Json,
    Csv,
    Kdbx,
    /// `otpauth://` and `otpauth-migration://` links, one per line.
    OtpLinks,
}

#[derive(Debug, Args)]
struct ImportArgs {
    /// The export file.
    file: PathBuf,
    #[arg(long, value_enum, default_value_t = ImportFormat::Auto)]
    format: ImportFormat,
    /// KeePass key file, if the database uses one.
    #[arg(long, value_name = "PATH")]
    keyfile: Option<PathBuf>,
    /// Show what would be imported without changing the vault.
    #[arg(long)]
    dry_run: bool,
    /// After a successful import, overwrite the (plain-text) export file and delete it.
    #[arg(long)]
    delete_source: bool,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Do not create recovery parts (losing the password then means losing the vault).
    #[arg(long = "no-recovery", alias = "no-recovery-key")]
    no_recovery_key: bool,
    /// Target unlock time used to calibrate Argon2id.
    #[arg(long, default_value_t = 1000, value_name = "MS")]
    kdf_target_ms: u64,
    /// Argon2id memory cost.
    #[arg(long, default_value_t = 256, value_name = "MIB")]
    kdf_memory_mib: u32,
    /// How the master password is hashed. Argon2id is the recommendation; scrypt and
    /// PBKDF2-SHA-256 are weaker against guessing on graphics cards.
    #[arg(long, value_enum, default_value_t = HashArg::Argon2id)]
    hash: HashArg,
    /// Cost level for scrypt and PBKDF2-SHA-256 (Argon2id is calibrated instead).
    #[arg(long, value_enum, default_value_t = LevelArg::Standard)]
    hash_level: LevelArg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum HashArg {
    Argon2id,
    Scrypt,
    #[value(name = "pbkdf2-sha256")]
    Pbkdf2Sha256,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LevelArg {
    Light,
    Standard,
    Strong,
    Maximum,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KindArg {
    Login,
    Card,
    Note,
    Passkey,
}

#[derive(Debug, Args)]
struct AddArgs {
    /// Item title.
    title: String,
    #[arg(long, value_enum, default_value_t = KindArg::Login)]
    kind: KindArg,
    #[arg(short, long)]
    username: Option<String>,
    /// Website address (repeat for several).
    #[arg(long)]
    url: Vec<String>,
    #[arg(long)]
    notes: Option<String>,
    /// Add a one-time code: `--totp -` asks for its secret (Base32 or an otpauth:// link) at
    /// a hidden prompt, or reads it from stdin with --password-stdin. Never the secret itself:
    /// the shell's history would keep it.
    #[arg(long, value_name = "-")]
    totp: Option<String>,
    #[arg(long)]
    favorite: bool,
    #[command(flatten)]
    fields: FieldSetArgs,
    /// Generate the password instead of typing it.
    #[arg(short, long)]
    generate: bool,
    /// Length of the generated password.
    #[arg(long, default_value_t = 24)]
    length: usize,
    /// With --generate: make a passphrase of this many words instead.
    #[arg(long, requires = "generate")]
    words: Option<usize>,
}

#[derive(Debug, Args)]
struct ShowArgs {
    /// Item id (prefix) or title.
    item: String,
    /// Print the password, notes, hidden fields and the current one-time code in clear text.
    #[arg(long)]
    reveal: bool,
    /// Copy the password to the clipboard (cleared after 20 s).
    #[arg(short, long)]
    copy: bool,
}

#[derive(Debug, Args)]
struct EditArgs {
    /// Item id (prefix) or title.
    item: String,
    #[arg(long)]
    title: Option<String>,
    #[arg(short, long)]
    username: Option<String>,
    /// Replace all URLs (repeat for several).
    #[arg(long)]
    url: Vec<String>,
    #[arg(long)]
    notes: Option<String>,
    /// A new one-time code: `--totp -` asks for its secret at a hidden prompt (or reads it from
    /// stdin with --password-stdin); `--totp ""` removes it. Never the secret itself.
    #[arg(long, value_name = "-")]
    totp: Option<String>,
    #[command(flatten)]
    fields: FieldSetArgs,
    /// Rename a field: OLD=NEW (again for more).
    #[arg(long = "rename-field", value_name = "OLD=NEW")]
    rename_field: Vec<String>,
    /// Hide a field's value (shown only when asked).
    #[arg(long = "hide-field", value_name = "NAME")]
    hide_field: Vec<String>,
    /// Show a hidden field's value like any other.
    #[arg(long = "unhide-field", value_name = "NAME")]
    unhide_field: Vec<String>,
    /// Remove a field.
    #[arg(long = "remove-field", value_name = "NAME")]
    remove_field: Vec<String>,
    #[arg(long)]
    favorite: Option<bool>,
    /// Type a new password.
    #[arg(long, conflicts_with = "generate")]
    password: bool,
    /// Generate a new password.
    #[arg(short, long)]
    generate: bool,
    #[arg(long, default_value_t = 24)]
    length: usize,
    /// With --generate: make a passphrase of this many words instead.
    #[arg(long, requires = "generate")]
    words: Option<usize>,
}

#[derive(Debug, Args)]
struct GenerateArgs {
    /// Make a passphrase of this many words (EFF word list) instead of a random-character password.
    #[arg(short, long)]
    words: Option<usize>,
    /// Passphrase: text between words.
    #[arg(long, default_value = "-", requires = "words")]
    separator: String,
    /// Passphrase: capitalize every word.
    #[arg(long, requires = "words")]
    capitalize: bool,
    /// Passphrase: add one digit.
    #[arg(long, requires = "words")]
    number: bool,
    #[arg(short, long, default_value_t = 24)]
    length: usize,
    #[arg(long)]
    no_lowercase: bool,
    #[arg(long)]
    no_uppercase: bool,
    #[arg(long)]
    no_digits: bool,
    #[arg(long)]
    no_symbols: bool,
    /// Leave out look-alike characters (I l 1 O 0 o).
    #[arg(long)]
    avoid_ambiguous: bool,
    /// Copy instead of printing.
    #[arg(short, long)]
    copy: bool,
}

fn main() {
    // Before anything loads a DLL by name: System32 only, never next to the exe.
    vault_platform::process::restrict_dll_search();
    // Other programs of this user can't read, write or steer the process (Windows release
    // builds: a debugger can't attach afterwards; Linux: no core dump, no ptrace), and the
    // mitigation policies that keep it working.
    if !cfg!(debug_assertions) || cfg!(target_os = "linux") {
        vault_platform::process::protect_memory();
    }
    vault_platform::process::apply_mitigations();
    // Files made from here on are this user's alone (Unix: 0600 files, 0700 folders).
    vault_platform::process::private_new_files();
    // The vault key and the item guard key stay encrypted between uses (CryptProtectMemory).
    vault_platform::secure_memory::install_key_shield();
    let code = match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            exit::code_of(&error)
        }
    };
    std::process::exit(code);
}

fn run() -> Result<i32> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = if err.use_stderr() {
                exit::USAGE
            } else {
                exit::OK
            };
            let _ = err.print();
            return Ok(code);
        }
    };
    let command = match cli.command {
        Some(command) => command,
        // `vault` alone: the full-screen interface at a terminal, the help elsewhere.
        None if std::io::IsTerminal::is_terminal(&std::io::stdout()) => Command::Ui {
            mouse: false,
            no_mouse: false,
        },
        None => {
            let _ = <Cli as clap::CommandFactory>::command().print_help();
            return Ok(exit::USAGE);
        }
    };
    // Git's helper reads its question on standard input and asks the app alone.
    if let Command::GitCredential { action } = &command {
        through_app::git_credential(action)?;
        return Ok(exit::OK);
    }
    if cli.password_stdin && matches!(&command, Command::Inject { input: None, .. }) {
        bail!("--password-stdin reads standard input: give the template with --in FILE");
    }
    let app_references = cli.vault.is_none() && cli.vault_keyfile.is_none();
    let path = match cli.vault {
        Some(path) => path,
        None if matches!(command, Command::Init(_)) => {
            vault_platform::paths::new_vault_directory()?.join("default.vault")
        }
        None => session::default_vault_path()?,
    };
    let mut prompter = prompt::Prompter::new(cli.password_stdin)?;
    prompter.set_quiet(cli.quiet);
    let ctx = commands::Context {
        path,
        allow_rollback: cli.allow_rollback,
        keyfile: cli.vault_keyfile,
        check_leaks: cli.check_leaks,
        leak_count: vault_platform::leak_check::count,
        json: cli.json,
        quiet: cli.quiet,
        local: cli.local,
        app_references,
    };
    // A one-time code's secret as an argument would stay in the shell's history and show in
    // the list of processes: refused before anything is opened.
    let totp = match &command {
        Command::Add(args) => args.totp.as_deref().map(|t| (t, false)),
        Command::Edit(args) => args.totp.as_deref().map(|t| (t, true)),
        _ => None,
    };
    if let Some((totp, removable)) = totp
        && totp != "-"
        && !(removable && totp.is_empty())
    {
        return Err(exit::usage(
            "a TOTP secret written on the command line stays in your shell's history and is \
             visible to other programs while the command runs: use --totp - (it asks at a \
             hidden prompt, or reads standard input with --password-stdin)",
        ));
    }
    let done = match command {
        Command::Ui { no_mouse, .. } => tui::run(&ctx, !no_mouse),
        Command::Read {
            reference,
            no_newline,
        } => secrets::read(&ctx, &mut prompter, &reference, no_newline),
        Command::Clip { item, field } => {
            secrets::clip(&ctx, &mut prompter, &item, field.as_deref())
        }
        Command::Unlock { timeout, read_only } => {
            commands::unlock(&ctx, &mut prompter, timeout, read_only)
        }
        Command::Lock => commands::lock(&ctx),
        Command::Status => commands::status(&ctx),
        Command::Remember { sealed_file } => commands::remember(&ctx, &mut prompter, sealed_file),
        Command::Agent { minutes, read_only } => commands::agent(&ctx, minutes, read_only),
        Command::Run {
            env,
            env_file,
            no_masking,
            command,
        } => {
            return secrets::run(
                &ctx,
                &mut prompter,
                secrets::RunRequest {
                    env,
                    env_files: env_file,
                    masking: !no_masking,
                    command,
                },
            );
        }
        Command::Completions { shell } => {
            completions(shell);
            Ok(())
        }
        Command::Inject { input, output } => secrets::inject(&ctx, &mut prompter, input, output),
        Command::GitCredential { .. } => Ok(()),
        Command::Init(args) => commands::init(
            &ctx,
            &mut prompter,
            args.no_recovery_key,
            args.kdf_target_ms,
            args.kdf_memory_mib,
            {
                use vault_core::{KdfMethod, KdfStrength};
                let level = match args.hash_level {
                    LevelArg::Light => KdfStrength::Light,
                    LevelArg::Standard => KdfStrength::Standard,
                    LevelArg::Strong => KdfStrength::Strong,
                    LevelArg::Maximum => KdfStrength::Maximum,
                };
                match args.hash {
                    HashArg::Argon2id => None,
                    HashArg::Scrypt => Some((KdfMethod::Scrypt, level)),
                    HashArg::Pbkdf2Sha256 => Some((KdfMethod::Pbkdf2Sha256, level)),
                }
            },
        ),
        Command::Info => commands::info(&ctx),
        Command::List { search } => commands::list(&ctx, &mut prompter, search.as_deref()),
        Command::Add(args) => commands::add(
            &ctx,
            &mut prompter,
            commands::NewItem {
                title: args.title,
                kind: args.kind.into(),
                username: args.username,
                urls: args.url,
                notes: args.notes,
                totp: args.totp,
                favorite: args.favorite,
                fields: changes::FieldArgs {
                    set: args.fields.field,
                    hidden: args.fields.hidden_field,
                    ..changes::FieldArgs::default()
                },
                generate: args
                    .generate
                    .then(|| commands::Recipe::new(args.length, args.words)),
            },
        ),
        Command::Show(args) => {
            commands::show(&ctx, &mut prompter, &args.item, args.reveal, args.copy)
        }
        Command::Edit(args) => commands::edit(
            &ctx,
            &mut prompter,
            commands::ItemChanges {
                item: args.item,
                title: args.title,
                username: args.username,
                urls: args.url,
                notes: args.notes,
                totp: args.totp,
                favorite: args.favorite,
                fields: changes::FieldArgs {
                    set: args.fields.field,
                    hidden: args.fields.hidden_field,
                    rename: args.rename_field,
                    hide: args.hide_field,
                    unhide: args.unhide_field,
                    remove: args.remove_field,
                },
                new_password: args.password,
                generate: args
                    .generate
                    .then(|| commands::Recipe::new(args.length, args.words)),
            },
        ),
        Command::Rm {
            item,
            yes,
            permanently,
        } => commands::remove(&ctx, &mut prompter, &item, yes, permanently),
        Command::Generate(args) => {
            let recipe = match args.words {
                Some(words) => commands::Recipe::Passphrase(generator::PassphraseOptions {
                    words,
                    separator: args.separator,
                    case: if args.capitalize {
                        generator::WordCase::Title
                    } else {
                        generator::WordCase::Lower
                    },
                    include_number: args.number,
                    wordlist: None,
                }),
                None => commands::Recipe::Password(generator::PasswordOptions {
                    length: args.length,
                    lowercase: !args.no_lowercase,
                    uppercase: !args.no_uppercase,
                    digits: !args.no_digits,
                    symbols: !args.no_symbols,
                    avoid_ambiguous: args.avoid_ambiguous,
                    ..generator::PasswordOptions::default()
                }),
            };
            commands::generate(&recipe, args.copy)
        }
        Command::Totp { item, copy } => commands::totp(&ctx, &mut prompter, &item, copy),
        Command::Passwd => commands::passwd(&ctx, &mut prompter),
        Command::RenewKey { yes } => commands::renew_key(&ctx, &mut prompter, yes),
        Command::Recover => commands::recover(&ctx, &mut prompter),
        Command::Kit {
            new_parts,
            pdf,
            pdf_password,
        } => {
            if pdf_password {
                commands::kit_pdf_password(&ctx, &mut prompter)
            } else {
                commands::kit(&ctx, &mut prompter, new_parts, pdf.as_deref())
            }
        }
        Command::PartPicture { cover, out } => {
            let part = prompter.secret("Recovery part to hide (A0-, B0- or C0-…)")?;
            commands::part_picture(&part, &cover, &out)
        }
        Command::Forget => commands::forget(&ctx),
        Command::Keyfile { action } => commands::keyfile(
            &ctx,
            &mut prompter,
            match action {
                KeyfileCommand::Create { path } => commands::KeyfileAction::Create(path),
                KeyfileCommand::Use { path } => commands::KeyfileAction::Use(path),
                KeyfileCommand::Remove => commands::KeyfileAction::Remove,
            },
        ),
        Command::Sync(args) => commands::sync(
            &ctx,
            &mut prompter,
            commands::SyncRequest {
                folder: args.folder,
                server: args.server,
                invite: args.invite,
                join: args.join,
                webdav: args.webdav.zip(args.user),
                add_device: args.add_device,
                devices: args.devices,
                remove: args.remove,
                stop: args.stop,
                take_new_key: args.take_new_key,
            },
        ),
        Command::Import(args) => commands::import(
            &ctx,
            &mut prompter,
            commands::ImportRequest {
                file: args.file,
                format: match args.format {
                    ImportFormat::Auto => None,
                    ImportFormat::Json => Some(vault_import::Format::Json),
                    ImportFormat::Csv => Some(vault_import::Format::Csv),
                    ImportFormat::Kdbx => Some(vault_import::Format::Kdbx),
                    ImportFormat::OtpLinks => Some(vault_import::Format::OtpLinks),
                },
                keyfile: args.keyfile,
                dry_run: args.dry_run,
                delete_source: args.delete_source,
            },
        ),
    };
    done.map(|()| exit::OK)
}

/// `vault completions <shell>`: the script on standard output.
fn completions(shell: ShellArg) {
    use clap_complete::Shell;
    let shell = match shell {
        ShellArg::Bash => Shell::Bash,
        ShellArg::Zsh => Shell::Zsh,
        ShellArg::Fish => Shell::Fish,
        ShellArg::Powershell => Shell::PowerShell,
    };
    // The hidden agent left out: a person never types it.
    let full = <Cli as clap::CommandFactory>::command();
    let mut command = clap::Command::new("vault")
        .args(full.get_arguments().cloned())
        .subcommands(full.get_subcommands().filter(|c| !c.is_hide_set()).cloned());
    clap_complete::generate(shell, &mut command, "vault", &mut std::io::stdout());
}

impl From<KindArg> for vault_core::ItemKind {
    fn from(kind: KindArg) -> Self {
        match kind {
            KindArg::Login => Self::Login,
            KindArg::Card => Self::Card,
            KindArg::Note => Self::SecureNote,
            KindArg::Passkey => Self::Passkey,
        }
    }
}
