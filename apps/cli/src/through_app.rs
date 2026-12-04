//! The open desktop app answering the command (Windows; `vault_platform::cli_link`): the
//! values of `vault://` references for `vault read`, `run`, `inject` and `clip`, and git's
//! credential helper, each use approved in the app. Through the app no master password is
//! typed into, or kept by, a script.

use std::{
    collections::HashMap,
    io::{BufRead, Write},
};

use anyhow::{Result, bail};
use vault_platform::cli_link::{self, Answer, Reference, Request};
use zeroize::Zeroizing;

use crate::exit;

/// The app didn't answer at all: it isn't running, or Settings → Security → "The vault
/// command" is off. The command then opens the vault itself.
#[derive(Debug)]
pub struct Unreachable;

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the desktop app isn't running, or its Settings → Security → \"The vault command\" \
             is off",
        )
    }
}

/// Whether `error` says the app didn't answer at all.
pub fn unreachable(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Unreachable>().is_some()
}

/// Asks the app, and turns its refusals into errors that say what to do.
fn ask(request: &Request) -> Result<Answer> {
    let answer = match cli_link::ask(request) {
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Err(err.context(Unreachable));
        }
        result => result?,
    };
    match answer {
        Answer::Denied => Err(exit::denied("refused in the app")),
        Answer::Locked => Err(exit::locked(
            "the vault is locked, or the item waits for the item lock: open it in the app, then \
             try again",
        )),
        Answer::NotFound { what } => Err(exit::not_found(format!("not in the vault: {what}"))),
        Answer::Error { detail } => bail!("the app couldn't answer: {detail}"),
        other => Ok(other),
    }
}

/// The values of `refs`, in their order, approved in the app for `purpose`.
pub fn values(purpose: String, refs: Vec<Reference>) -> Result<Vec<cli_link::Secret>> {
    let count = refs.len();
    match ask(&Request::Get { purpose, refs })? {
        Answer::Values { values } if values.len() == count => Ok(values),
        _ => bail!("the app answered something else"),
    }
}

/// How a command is shown in the app's question: the program's name and its arguments, cut
/// short.
pub fn shown(program: &str, args: &[String]) -> String {
    let name = std::path::Path::new(program)
        .file_name()
        .map_or_else(|| program.to_owned(), |n| n.to_string_lossy().into_owned());
    let mut text = std::iter::once(name)
        .chain(args.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ");
    if text.chars().count() > 120 {
        text = text.chars().take(119).collect::<String>() + "…";
    }
    text
}

/// Reads git's credential description (`key=value` lines up to a blank line).
pub fn read_description(input: impl BufRead) -> Result<HashMap<String, String>> {
    let mut fields = HashMap::new();
    for line in input.lines() {
        let line = line?;
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once('=') {
            fields.insert(key.to_owned(), value.to_owned());
        }
    }
    Ok(fields)
}

/// `vault git-credential get|store|erase`: git's credential helper (`git config --global
/// credential.helper "vault git-credential"`). `get` answers with the login saved for the site
/// git asks about (https only), approved in the app; nothing found, refused or locked, it
/// answers nothing and git asks as it would without it. `store` and `erase` change nothing:
/// the vault is where a login is saved or changed.
pub fn git_credential(action: &str) -> Result<()> {
    let fields = read_description(std::io::stdin().lock())?;
    if action != "get" {
        return Ok(());
    }
    let (Some(protocol), Some(host)) = (fields.get("protocol"), fields.get("host")) else {
        return Ok(());
    };
    if protocol != "https" {
        return Ok(());
    }
    let request = Request::Login {
        purpose: format!("git, for {host}"),
        url: format!("https://{host}"),
        username: fields.get("username").cloned(),
    };
    match ask(&request) {
        Ok(Answer::Login { username, password }) => {
            let mut out = Zeroizing::new(format!(
                "username={}\npassword={}\n",
                username.as_str(),
                password.as_str()
            ));
            std::io::stdout().write_all(out.as_bytes())?;
            zeroize::Zeroize::zeroize(&mut *out);
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(err) => {
            // Git goes on without it (it asks in the terminal); the reason goes to stderr.
            eprintln!("vault: {err:#}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_descriptions_are_read_up_to_the_blank_line() {
        let fields = read_description(
            "protocol=https\nhost=example.com\nusername=me\n\nignored=1\n".as_bytes(),
        )
        .unwrap();
        assert_eq!(fields["protocol"], "https");
        assert_eq!(fields["host"], "example.com");
        assert_eq!(fields["username"], "me");
        assert!(!fields.contains_key("ignored"));
    }

    #[test]
    fn commands_are_shown_short() {
        // The program by its file name only, as this system writes paths.
        #[cfg(windows)]
        assert_eq!(
            shown(r"C:\tools\cargo.exe", &["publish".into()]),
            "cargo.exe publish"
        );
        #[cfg(not(windows))]
        assert_eq!(
            shown("/usr/local/bin/cargo", &["publish".into()]),
            "cargo publish"
        );
        let long: Vec<String> = (0..100).map(|i| i.to_string()).collect();
        assert!(shown("x", &long).chars().count() <= 120);
    }
}
