//! The `vault` binary as scripts use it: references (`read`, `run`, `inject`), `--json`, exit
//! codes, secrets refused as arguments, the masking of `vault run`, custom fields, completions,
//! the agent of `vault unlock` (and its changes); on Linux also a server with no keyring (the
//! Secret Key typed, or sealed in a file).
//!
//! Test vaults in temporary folders only (`--vault`, `VAULT_HOME`); the Secret Key goes to the
//! real OS credential store (on Linux CI, a GNOME Keyring of the job's own) and is removed
//! with `vault forget`.

#![cfg(any(windows, target_os = "linux"))]

use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const MASTER: &str = "e2e scripting master passphrase";
const ITEM_PASSWORD: &str = "scripting-item-password-1";

struct Env {
    _dir: tempfile::TempDir,
    dir: PathBuf,
    vault: PathBuf,
    home: PathBuf,
    /// Extra variables for every run (a keyring turned off, a runtime folder).
    vars: Vec<(String, String)>,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            dir: dir.path().to_owned(),
            vault: dir.path().join("test.vault"),
            home: dir.path().join("home"),
            _dir: dir,
            vars: Vec::new(),
        }
    }

    fn command(&self, args: &[&str], script: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vault"));
        command
            .args(["--vault", self.vault.to_str().unwrap()])
            .args(if script {
                &["--password-stdin"][..]
            } else {
                &[]
            })
            .args(args)
            .env("VAULT_HOME", &self.home)
            .env("VAULT_TEST_CREDENTIALS", test_credentials())
            // Never a copy of the desktop app this computer may run.
            .env("VAULT_TEST_NO_APP", "1")
            .env_remove("VAULT_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (name, value) in &self.vars {
            command.env(name, value);
        }
        command
    }

    /// Runs `vault <args>` with `--password-stdin`, one line of `stdin_lines` per prompt. One
    /// at a time: the credential store is shared by every test.
    fn run(&self, args: &[&str], stdin_lines: &[&str]) -> Output {
        self.run_as(args, stdin_lines, true)
    }

    fn run_as(&self, args: &[&str], stdin_lines: &[&str], script: bool) -> Output {
        static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let mut child = self.command(args, script).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for line in stdin_lines {
            writeln!(stdin, "{line}").unwrap();
        }
        drop(stdin);
        child.wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str], stdin_lines: &[&str]) -> String {
        let output = self.run(args, stdin_lines);
        assert!(
            output.status.success(),
            "`vault {}` failed:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// The exit code and standard error of a run that must fail.
    fn fails(&self, args: &[&str], stdin_lines: &[&str]) -> (i32, String) {
        let output = self.run(args, stdin_lines);
        assert!(
            !output.status.success(),
            "`vault {}` should have failed",
            args.join(" ")
        );
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    /// A vault with one login (password, username, site, one-time code), its Secret Key kept
    /// here as `init` keeps it. Returns the kit's Secret Key.
    fn with_mail(&self) -> String {
        let kit = self.ok(
            &["init", "--kdf-target-ms", "50", "--kdf-memory-mib", "64"],
            &[MASTER],
        );
        let secret_key = kit
            .lines()
            .find_map(|l| l.trim().strip_prefix("Secret Key:"))
            .unwrap()
            .trim()
            .to_owned();
        self.ok(
            &[
                "add",
                "Mail",
                "-u",
                "me@mail.example",
                "--url",
                "https://mail.example",
                "--totp",
                "-",
            ],
            &[MASTER, "JBSWY3DPEHPK3PXP", ITEM_PASSWORD],
        );
        secret_key
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        if self.vault.exists() {
            let _ = self.run(&["lock"], &[]);
            let _ = self.run(&["forget"], &[]);
        }
    }
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
}

#[test]
fn references_json_and_exit_codes() {
    let env = Env::new();
    env.with_mail();

    // `read`: the value alone, a newline after it unless -n.
    let read = env.ok(&["read", "vault://Mail/password"], &[MASTER]);
    assert_eq!(read, format!("{ITEM_PASSWORD}\n"));
    let read = env.ok(&["read", "-n", "Mail/username"], &[MASTER]);
    assert_eq!(read, "me@mail.example");
    let code = env.ok(&["read", "vault://Mail/totp"], &[MASTER]);
    assert!(code.trim().len() == 6 && code.trim().chars().all(|c| c.is_ascii_digit()));

    // Exit codes a script can tell apart.
    let (code, said) = env.fails(&["read", "vault://Nothing/password"], &[MASTER]);
    assert_eq!(code, 3, "{said}");
    let (code, _) = env.fails(&["read", "vault://Mail/no-such-field"], &[MASTER]);
    assert_eq!(code, 3);
    // A reference never guesses: "Mai" isn't "Mail".
    let (code, _) = env.fails(&["read", "vault://Mai/password"], &[MASTER]);
    assert_eq!(code, 3);
    let (code, said) = env.fails(&["read", "vault://Mail/password"], &["not the password"]);
    assert_eq!(code, 4, "{said}");
    assert!(!said.contains(ITEM_PASSWORD));
    let (code, _) = env.fails(&["read"], &[]);
    assert_eq!(code, 2, "a wrong command line");

    // --json: nothing secret unless --reveal.
    let list = json(&env.ok(&["list", "--json"], &[MASTER]));
    assert_eq!(list[0]["title"], "Mail");
    assert_eq!(list[0]["username"], "me@mail.example");
    assert_eq!(list[0]["has_totp"], true);
    assert!(!list.to_string().contains(ITEM_PASSWORD));
    let shown = json(&env.ok(&["show", "Mail", "--json"], &[MASTER]));
    assert_eq!(shown["password"], "hidden");
    assert_eq!(shown["totp"]["code"], "hidden");
    let shown = json(&env.ok(&["show", "Mail", "--json", "--reveal"], &[MASTER]));
    assert_eq!(shown["password"], ITEM_PASSWORD);
    let totp = json(&env.ok(&["totp", "Mail", "--json"], &[MASTER]));
    assert!(totp["seconds_left"].as_u64().unwrap() <= 30);
    let info = json(&env.ok(&["info", "--json"], &[]));
    assert_eq!(info["keyfile"], false);
    assert_eq!(info["recovery"], "parts");

    // --quiet: only what was asked for.
    let quiet = env.ok(&["add", "Quiet", "--kind", "note", "--quiet"], &[MASTER]);
    assert_eq!(quiet, "");
}

#[test]
fn run_and_inject_fill_references() {
    let env = Env::new();
    env.with_mail();
    let dotenv = env.dir.join(".env");
    std::fs::write(
        &dotenv,
        "# test\nDB_PASSWORD=vault://Mail/password\nexport DB_USER='vault://Mail/username'\nMODE=test\n",
    )
    .unwrap();
    #[cfg(windows)]
    let program = ["cmd", "/C", "echo %DB_USER%:%DB_PASSWORD%:%MODE%"];
    #[cfg(not(windows))]
    let program = ["sh", "-c", "echo \"$DB_USER:$DB_PASSWORD:$MODE\""];
    // Unmasked: the program's output is what is checked (masking has a test of its own).
    let mut args = vec![
        "run",
        "--no-masking",
        "--env-file",
        dotenv.to_str().unwrap(),
        "--",
    ];
    args.extend(program);
    let printed = env.ok(&args, &[MASTER]);
    assert_eq!(
        printed.trim(),
        format!("me@mail.example:{ITEM_PASSWORD}:test")
    );
    // The program's own exit code comes back.
    #[cfg(windows)]
    let failing = ["cmd", "/C", "exit 7"];
    #[cfg(not(windows))]
    let failing = ["sh", "-c", "exit 7"];
    let mut args = vec!["run", "--env", "X=vault://Mail/password", "--"];
    args.extend(failing);
    assert_eq!(env.run(&args, &[MASTER]).status.code(), Some(7));

    let template = env.dir.join("app.conf.tpl");
    let filled = env.dir.join("app.conf");
    std::fs::write(
        &template,
        "user = {{ vault://Mail/username }}\npass = {{vault://Mail/password}}\nother = {{ keep }}\n",
    )
    .unwrap();
    env.ok(
        &[
            "inject",
            "--in",
            template.to_str().unwrap(),
            "--out",
            filled.to_str().unwrap(),
        ],
        &[MASTER],
    );
    assert_eq!(
        std::fs::read_to_string(&filled).unwrap(),
        format!("user = me@mail.example\npass = {ITEM_PASSWORD}\nother = {{{{ keep }}}}\n")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&filled).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "written for this user alone");
    }
    std::fs::write(&filled, b"existing output").unwrap();
    let refused = env.run(
        &[
            "inject",
            "--in",
            template.to_str().unwrap(),
            "--out",
            filled.to_str().unwrap(),
        ],
        &[MASTER],
    );
    assert!(!refused.status.success());
    assert_eq!(std::fs::read(&filled).unwrap(), b"existing output");
    // --password-stdin takes standard input: the template must come from a file.
    let (code, said) = env.fails(&["inject"], &[MASTER]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("--in"), "{said}");
}

#[test]
fn secrets_written_as_arguments_are_refused() {
    let env = Env::new();
    env.with_mail();
    let before = std::fs::read(&env.vault).unwrap();
    for args in [
        &["edit", "Mail", "--totp", "JBSWY3DPEHPK3PXP"][..],
        &["add", "Other", "--totp", "JBSWY3DPEHPK3PXP"][..],
        &["add", "Other", "--totp", ""][..],
    ] {
        let (code, said) = env.fails(args, &[MASTER, "x"]);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("--totp -"), "{said}");
    }
    assert!(
        std::fs::read(&env.vault).unwrap() == before,
        "nothing written"
    );
    // `--totp ""` on edit removes the code: no secret in it.
    env.ok(&["edit", "Mail", "--totp", ""], &[MASTER]);
    let (code, _) = env.fails(&["read", "vault://Mail/totp"], &[MASTER]);
    assert_eq!(code, 3);
    // No secret flag exists for the master password or an item's password.
    for flag in ["--password=x", "--master-password=x", "--secret-key=x"] {
        let (code, _) = env.fails(&["list", flag], &[MASTER]);
        assert_eq!(code, 2, "{flag} isn't an option");
    }
}

/// Files the command makes are this user's alone (0600, folders 0700).
#[cfg(target_os = "linux")]
#[test]
fn files_are_private_on_linux() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    env.with_mail();
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&env.vault), 0o600);
    assert_eq!(mode(&env.home), 0o700);
}

/// A server reached over SSH: no keyring on the session bus. The Secret Key is typed each
/// time, or sealed in a file under a passphrase when the person asks.
#[cfg(target_os = "linux")]
#[test]
fn a_server_without_a_keyring() {
    let mut env = Env::new();
    env.vars.push((
        "DBUS_SESSION_BUS_ADDRESS".into(),
        "unix:path=/nonexistent/vault-test-bus".into(),
    ));
    let kit = env.ok(
        &["init", "--kdf-target-ms", "50", "--kdf-memory-mib", "64"],
        &[MASTER],
    );
    let secret_key = kit
        .lines()
        .find_map(|l| l.trim().strip_prefix("Secret Key:"))
        .unwrap()
        .trim()
        .to_owned();
    // Not kept: asked first, before the master password.
    let output = env.run(&["list"], &[&secret_key, MASTER]);
    assert!(output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("No keyring answers here"), "{said}");
    let (code, _) = env.fails(&["list"], &[MASTER]);
    assert_eq!(
        code, 4,
        "the master password read as a Secret Key is refused"
    );
    // `remember` without a keyring says what to do instead.
    let (_, said) = env.fails(&["remember"], &[&secret_key, MASTER]);
    assert!(said.contains("--sealed-file"), "{said}");
    // An easy passphrase is refused; a good one seals the key.
    let passphrase = "lantern quarry velvet orbit meadow";
    env.fails(
        &["remember", "--sealed-file"],
        &[&secret_key, MASTER, "short"],
    );
    env.ok(
        &["remember", "--sealed-file"],
        &[&secret_key, MASTER, passphrase],
    );
    let keys = env.home.join("keys");
    let sealed: Vec<_> = std::fs::read_dir(&keys).unwrap().collect();
    assert_eq!(sealed.len(), 1);
    let bytes = std::fs::read(sealed[0].as_ref().unwrap().path()).unwrap();
    assert!(
        !String::from_utf8_lossy(&bytes).contains(&secret_key[3..]),
        "never the plain key"
    );
    // Now the passphrase opens it; a wrong one is refused (4); empty falls back to the kit.
    env.ok(&["list"], &[passphrase, MASTER]);
    let (code, _) = env.fails(&["list"], &["wrong passphrase here", MASTER]);
    assert_eq!(code, 4);
    env.ok(&["list"], &["", &secret_key, MASTER]);
    let info = json(&env.ok(&["info", "--json"], &[]));
    assert_eq!(info["secret_key"], "sealed-file");
    env.ok(&["forget"], &[]);
    assert!(std::fs::read_dir(&keys).unwrap().next().is_none());
}

/// `vault unlock`'s agent (a socket on Linux, a pipe on Windows): later commands need no
/// password, it answers reads and `add`, `edit` and `rm` (to the trash) unless `--read-only`,
/// leaves everything about keys to the master password, and `vault lock` ends it.
#[test]
fn an_agent_keeps_the_vault_open_for_a_while() {
    #[allow(unused_mut)]
    let mut env = Env::new();
    #[cfg(target_os = "linux")]
    let runtime = {
        use std::os::unix::fs::PermissionsExt;
        let runtime = env.dir.join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        env.vars
            .push(("XDG_RUNTIME_DIR".into(), runtime.to_str().unwrap().into()));
        runtime
    };
    env.with_mail();
    let quiet = |env: &Env, args: &[&str]| env.run_as(args, &[], false);

    // Not unlocked, no terminal: refused as locked (5), nothing to type at.
    let output = quiet(&env, &["read", "vault://Mail/password"]);
    assert_eq!(output.status.code(), Some(5), "{output:?}");

    let unlocked = env.ok(&["unlock", "--timeout", "2"], &[MASTER]);
    assert!(unlocked.contains("Unlocked"), "{unlocked}");
    #[cfg(target_os = "linux")]
    let socket = {
        use std::os::unix::fs::PermissionsExt;
        let socket = std::fs::read_dir(runtime.join("vault"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&socket), 0o600);
        assert_eq!(mode(&runtime.join("vault")), 0o700);
        socket
    };

    // No password, no terminal: the agent answers.
    let output = quiet(&env, &["read", "vault://Mail/password"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{ITEM_PASSWORD}\n")
    );
    let output = quiet(&env, &["list", "--json"]);
    assert!(json(&String::from_utf8_lossy(&output.stdout))[0]["title"] == "Mail");
    let output = quiet(&env, &["status", "--json"]);
    let status = json(&String::from_utf8_lossy(&output.stdout));
    assert_eq!(status["unlocked"], true);
    assert_eq!(status["read_only"], false);
    assert!(status["locks_in_seconds"].as_u64().unwrap() <= 120);
    // A change made with the master password is seen by the agent at once.
    env.ok(
        &["add", "Later", "-u", "second", "--kind", "login"],
        &[MASTER, "later-item-password"],
    );
    let output = quiet(&env, &["read", "vault://Later/username"]);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "second\n");

    // Changes through the agent: no password asked.
    let added = quiet(
        &env,
        &[
            "add",
            "Agent note",
            "--kind",
            "note",
            "--field",
            "Region=eu",
        ],
    );
    assert!(added.status.success(), "{added:?}");
    let edited = quiet(
        &env,
        &[
            "edit",
            "Agent note",
            "--title",
            "Agent notes",
            "--rename-field",
            "Region=Zone",
        ],
    );
    assert!(edited.status.success(), "{edited:?}");
    let output = quiet(&env, &["read", "vault://Agent notes/Zone"]);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "eu\n");
    let removed = quiet(&env, &["rm", "Agent notes", "--yes"]);
    assert!(removed.status.success(), "{removed:?}");
    assert!(String::from_utf8_lossy(&removed.stdout).contains("trash"));
    let output = quiet(&env, &["read", "vault://Agent notes/Zone"]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    // What the agent never does: each asks for the master password (none to ask here).
    for args in [
        &["rm", "Later", "--yes", "--permanently"][..],
        &["passwd"][..],
        &["kit"][..],
        &["renew-key", "--yes"][..],
        &["keyfile", "remove"][..],
    ] {
        let output = quiet(&env, args);
        assert_eq!(output.status.code(), Some(5), "{args:?}: {output:?}");
    }
    // The vault opened with the master password still works beside the agent.
    assert!(env.ok(&["list"], &[MASTER]).contains("Later"));

    let locked = env.ok(&["lock"], &[]);
    assert!(locked.contains("Locked"), "{locked}");
    let output = quiet(&env, &["read", "vault://Mail/password"]);
    assert_eq!(output.status.code(), Some(5));
    #[cfg(target_os = "linux")]
    assert!(!socket.exists(), "the socket goes with the agent");

    // --read-only: reads answered, changes ask for the master password.
    let unlocked = env.ok(&["unlock", "--read-only"], &[MASTER]);
    assert!(unlocked.contains("reads only"), "{unlocked}");
    assert!(
        quiet(&env, &["read", "vault://Mail/password"])
            .status
            .success()
    );
    let output = quiet(&env, &["status", "--json"]);
    assert_eq!(
        json(&String::from_utf8_lossy(&output.stdout))["read_only"],
        true
    );
    let output = quiet(&env, &["edit", "Mail", "--title", "Changed"]);
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    // `vault forget` ends it too.
    env.ok(&["forget"], &[]);
    let output = quiet(&env, &["read", "vault://Mail/password"]);
    assert_eq!(output.status.code(), Some(5));
}

/// An item's extra fields: added, changed, renamed, hidden and removed; a hidden one's value
/// typed (here read from standard input), never an argument.
#[test]
fn custom_fields_are_edited() {
    let env = Env::new();
    env.with_mail();
    env.ok(
        &[
            "edit",
            "Mail",
            "--field",
            "Account=42",
            "--hidden-field",
            "Recovery PIN",
        ],
        &[MASTER, "4096"],
    );
    let read = |reference: &str| env.ok(&["read", reference], &[MASTER]);
    assert_eq!(read("vault://Mail/Account"), "42\n");
    assert_eq!(read("vault://Mail/recovery pin"), "4096\n");
    let shown = json(&env.ok(&["show", "Mail", "--json"], &[MASTER]));
    let fields = shown["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[1]["sensitive"], true);
    assert!(
        !shown.to_string().contains("4096"),
        "hidden unless --reveal"
    );

    // A hidden value never comes as an argument; a reserved name is refused.
    let (code, said) = env.fails(&["edit", "Mail", "--field", "Recovery PIN=1"], &[MASTER]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("--hidden-field"), "{said}");
    env.fails(&["edit", "Mail", "--field", "password=x"], &[MASTER]);
    env.fails(
        &["edit", "Mail", "--rename-field", "Account=notes"],
        &[MASTER],
    );
    let (code, _) = env.fails(&["edit", "Mail", "--remove-field", "Nothing"], &[MASTER]);
    assert_eq!(code, 3);

    env.ok(
        &[
            "edit",
            "Mail",
            "--rename-field",
            "Account=Customer number",
            "--unhide-field",
            "Recovery PIN",
        ],
        &[MASTER],
    );
    let shown = json(&env.ok(&["show", "Mail", "--json"], &[MASTER]));
    assert_eq!(shown["fields"][0]["name"], "Customer number");
    assert_eq!(shown["fields"][1]["sensitive"], false);
    env.ok(
        &["edit", "Mail", "--remove-field", "customer number"],
        &[MASTER],
    );
    let shown = json(&env.ok(&["show", "Mail", "--json"], &[MASTER]));
    assert_eq!(shown["fields"].as_array().unwrap().len(), 1);
    // `vault add` takes them too.
    env.ok(
        &[
            "add",
            "Server",
            "--kind",
            "note",
            "--hidden-field",
            "Root token",
        ],
        &[MASTER, "test-root-token"],
    );
    assert_eq!(read("vault://Server/Root token"), "test-root-token\n");
}

/// `vault run` hides each secret it gave the program in what the program prints, unless
/// `--no-masking`.
#[test]
fn run_masks_the_secrets_in_the_output() {
    let env = Env::new();
    env.with_mail();
    #[cfg(windows)]
    let program = [
        "cmd",
        "/C",
        "echo out %DB_PASSWORD% & echo err %DB_PASSWORD% 1>&2",
    ];
    #[cfg(not(windows))]
    let program = [
        "sh",
        "-c",
        "echo out $DB_PASSWORD; echo err $DB_PASSWORD >&2",
    ];
    let mut args = vec!["run", "--env", "DB_PASSWORD=vault://Mail/password", "--"];
    args.extend(program);
    let output = env.run(&args, &[MASTER]);
    assert!(output.status.success(), "{output:?}");
    let (out, err) = (
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(out.contains("out <concealed by vault>"), "{out}");
    assert!(err.contains("err <concealed by vault>"), "{err}");
    assert!(!out.contains(ITEM_PASSWORD) && !err.contains(ITEM_PASSWORD));

    let mut args = vec![
        "run",
        "--no-masking",
        "--env",
        "DB_PASSWORD=vault://Mail/password",
        "--",
    ];
    args.extend(program);
    let output = env.run(&args, &[MASTER]);
    assert!(String::from_utf8_lossy(&output.stdout).contains(ITEM_PASSWORD));
}

/// `vault completions <shell>`: a script for each shell, the hidden agent left out.
#[test]
fn completions_for_each_shell() {
    let env = Env::new();
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let script = env.ok(&["completions", shell], &[]);
        assert!(
            script.contains("unlock") && script.contains("completions"),
            "{shell}"
        );
        assert!(
            !script.contains("--minutes"),
            "{shell}: the hidden agent's options"
        );
    }
    let (code, _) = env.fails(&["completions", "tcsh"], &[]);
    assert_eq!(code, 2);
}

/// The credential store these tests share, as the computer's real one was shared before: a
/// folder of this run's own (the program reads it in a debug build only), so the tests never
/// fill the computer's store. Every device of a test sees what another wrote, as on one PC.
fn test_credentials() -> &'static std::path::Path {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    DIR.get_or_init(|| tempfile::tempdir().unwrap()).path()
}
