//! The `vault` binary as scripts use it: references (`read`, `run`, `inject`), `--json`, exit
//! codes, secrets refused as arguments; on Linux also a server with no keyring (the Secret Key
//! typed, or sealed in a file) and the agent of `vault unlock`.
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
    let mut args = vec!["run", "--env-file", dotenv.to_str().unwrap(), "--"];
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
    // --password-stdin takes standard input: the template must come from a file.
    let (code, said) = env.fails(&["inject"], &[MASTER]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("--in"), "{said}");
}

#[test]
fn secrets_written_as_arguments_are_warned_about() {
    let env = Env::new();
    env.with_mail();
    let output = env.run(&["edit", "Mail", "--totp", "JBSWY3DPEHPK3PXP"], &[MASTER]);
    assert!(output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("WARNING") && said.contains("--totp -"),
        "{said}"
    );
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

/// `vault unlock`'s agent: later commands need no password, it answers this user only, and
/// `vault lock` ends it.
#[cfg(target_os = "linux")]
#[test]
fn an_agent_keeps_the_vault_open_for_a_while() {
    use std::os::unix::fs::PermissionsExt;
    let mut env = Env::new();
    let runtime = env.dir.join("runtime");
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    env.vars
        .push(("XDG_RUNTIME_DIR".into(), runtime.to_str().unwrap().into()));
    env.with_mail();

    // Not unlocked, no terminal: refused as locked (5), nothing to type at.
    let output = env.run_as(&["read", "vault://Mail/password"], &[], false);
    assert_eq!(output.status.code(), Some(5), "{output:?}");

    let unlocked = env.ok(&["unlock", "--timeout", "2"], &[MASTER]);
    assert!(unlocked.contains("Unlocked"), "{unlocked}");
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

    // No password, no terminal: the agent answers.
    let output = env.run_as(&["read", "vault://Mail/password"], &[], false);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{ITEM_PASSWORD}\n")
    );
    let output = env.run_as(&["list", "--json"], &[], false);
    assert!(json(&String::from_utf8_lossy(&output.stdout))[0]["title"] == "Mail");
    let output = env.run_as(&["status", "--json"], &[], false);
    let status = json(&String::from_utf8_lossy(&output.stdout));
    assert_eq!(status["unlocked"], true);
    assert!(status["locks_in_seconds"].as_u64().unwrap() <= 120);
    // A change made with the master password is seen by the agent at once.
    env.ok(
        &["add", "Later", "-u", "second", "--kind", "login"],
        &[MASTER, "later-item-password"],
    );
    let output = env.run_as(&["read", "vault://Later/username"], &[], false);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "second\n");

    let locked = env.ok(&["lock"], &[]);
    assert!(locked.contains("Locked"), "{locked}");
    let output = env.run_as(&["read", "vault://Mail/password"], &[], false);
    assert_eq!(output.status.code(), Some(5));
    assert!(!socket.exists(), "the socket goes with the agent");
}

/// The credential store these tests share, as the computer's real one was shared before: a
/// folder of this run's own (the program reads it in a debug build only), so the tests never
/// fill the computer's store. Every device of a test sees what another wrote, as on one PC.
fn test_credentials() -> &'static std::path::Path {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    DIR.get_or_init(|| tempfile::tempdir().unwrap()).path()
}
