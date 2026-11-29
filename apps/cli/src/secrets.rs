//! Secrets for programs and scripts: `vault read`, `vault clip`, `vault run` (with `vault://`
//! references in the environment or in `.env` files) and `vault inject` (templates). The values
//! come from a [`Reader`]: the desktop app, the agent, or the vault opened here once.

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context as _, Result, anyhow, bail};
use vault_platform::cli_link::Reference;
use zeroize::Zeroizing;

use crate::{
    clipboard, commands::Context, masking, prompt::Prompter, reader::Reader,
    reader::parse_reference, through_app::shown,
};

/// `vault read vault://<item>/<field>`: the value alone on standard output, for `$(…)`.
pub fn read(ctx: &Context, prompter: &mut Prompter, text: &str, no_newline: bool) -> Result<()> {
    let reference = parse_reference(text)?;
    let mut reader = Reader::choose(ctx, prompter, true)?;
    let values = reader.values(
        ctx,
        prompter,
        &format!("read {}", one_line(text)),
        &[reference],
    )?;
    let mut out = Zeroizing::new(String::with_capacity(values[0].len() + 1));
    out.push_str(&values[0]);
    if !no_newline {
        out.push('\n');
    }
    // codeql[rust/cleartext-logging] `vault read`'s purpose: the value the person asked for.
    std::io::stdout().write_all(out.as_bytes())?;
    Ok(())
}

/// `vault clip <item> [field]`: copied (kept out of the clipboard's history), cleared after
/// this device's seconds unless something else was copied meanwhile.
pub fn clip(ctx: &Context, prompter: &mut Prompter, item: &str, field: Option<&str>) -> Result<()> {
    clipboard::check_available()?;
    let field = field.unwrap_or("password");
    let reference = Reference {
        item: item.to_owned(),
        field: field.to_owned(),
    };
    let mut reader = Reader::choose(ctx, prompter, true)?;
    let values = reader.values(
        ctx,
        prompter,
        &format!("copy {}", one_line(&format!("{item}/{field}"))),
        &[reference],
    )?;
    clipboard::copy_and_clear(&values[0], &capitalized(field), clipboard::clear_after())
}

fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// Control characters out, cut short: what a purpose shows of something typed.
fn one_line(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() > 80 {
        clean.chars().take(79).collect::<String>() + "…"
    } else {
        clean
    }
}

/// The variables of a `.env` file, in order: `NAME=value` lines, `export NAME=value` too,
/// values in single or double quotes taken as they are written, `#` comments and blank lines
/// skipped. A value may be a `vault://<item>/<field>` reference.
pub fn parse_env_file(text: &str) -> Result<Vec<(String, String)>> {
    let mut vars = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("line {}: write it as NAME=value", number + 1))?;
        let name = name.trim();
        if name.is_empty()
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || name.starts_with(|c: char| c.is_ascii_digit())
        {
            bail!("line {}: {name:?} isn't a variable name", number + 1);
        }
        let value = value.trim();
        let value = match value.chars().next() {
            Some(quote @ ('"' | '\'')) if value.len() >= 2 && value.ends_with(quote) => {
                &value[1..value.len() - 1]
            }
            // A comment after an unquoted value.
            _ => value.split(" #").next().unwrap_or(value).trim_end(),
        };
        vars.push((name.to_owned(), value.to_owned()));
    }
    Ok(vars)
}

/// What `vault run` was asked to do.
pub struct RunRequest {
    /// `--env NAME=vault://…`
    pub env: Vec<String>,
    pub env_files: Vec<PathBuf>,
    /// The secrets hidden in the program's output (unless `--no-masking`).
    pub masking: bool,
    /// The program and its arguments.
    pub command: Vec<String>,
}

/// `vault run [--env NAME=vault://…] [--env-file FILE] [--no-masking] -- program args…`: every
/// variable of the environment, of the `.env` files and of `--env` (later ones win) whose value
/// is a `vault://` reference holds the secret instead when the program starts, and each of
/// those secrets is concealed in what the program prints unless `masking` is off. Returns the
/// program's exit code.
pub fn run(ctx: &Context, prompter: &mut Prompter, request: RunRequest) -> Result<i32> {
    let RunRequest {
        env,
        env_files,
        masking,
        command,
    } = request;
    let (program, args) = command
        .split_first()
        .ok_or_else(|| anyhow!("give the program to run after --"))?;
    // (name, a reference, or a plain value from a file)
    let mut wanted: Vec<(String, Result<Reference, String>)> = std::env::vars_os()
        .filter_map(|(name, value)| {
            let reference = Reference::parse(value.to_str()?)?;
            Some((name.to_str()?.to_owned(), Ok(reference)))
        })
        .collect();
    let mut set = |name: String, value: Result<Reference, String>| {
        wanted.retain(|(other, _)| *other != name);
        wanted.push((name, value));
    };
    for file in &env_files {
        let text =
            std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        for (name, value) in parse_env_file(&text).with_context(|| file.display().to_string())? {
            if value.trim_start().starts_with("vault://") {
                let reference = Reference::parse(&value).ok_or_else(|| {
                    anyhow!(
                        "{}: {name}: {value} isn't a vault://item/field reference",
                        file.display()
                    )
                })?;
                set(name, Ok(reference));
            } else {
                set(name, Err(value));
            }
        }
    }
    for pair in env {
        let (name, value) = pair
            .split_once('=')
            .ok_or_else(|| anyhow!("--env {pair}: write it as NAME=vault://item/field"))?;
        let reference = Reference::parse(value)
            .ok_or_else(|| anyhow!("--env {name}: {value} isn't a vault://item/field reference"))?;
        set(name.to_owned(), Ok(reference));
    }
    let refs: Vec<Reference> = wanted
        .iter()
        .filter_map(|(_, value)| value.as_ref().ok().cloned())
        .collect();
    if refs.is_empty() {
        bail!("no vault://item/field reference in the environment, the .env files or --env");
    }
    let (unique_refs, _) = unique(&refs);
    let mut reader = Reader::choose(ctx, prompter, true)?;
    let secrets = reader.values(
        ctx,
        prompter,
        &format!("run {}", shown(program, args)),
        &unique_refs,
    )?;
    let mut child = Command::new(program);
    child.args(args);
    for (name, value) in &wanted {
        match value {
            Ok(reference) => {
                let at = unique_refs.iter().position(|u| u == reference).unwrap_or(0);
                child.env(name, secrets[at].as_str());
            }
            Err(plain) => {
                child.env(name, plain);
            }
        }
    }
    // The vault opened here isn't needed any more: closed before the program runs.
    drop(reader);
    // Ctrl+C is the program's to answer: this process stays to pass its output on and its
    // exit code back.
    vault_platform::process::outlast_interrupts();
    let masker = |prompter: &mut Prompter, warn: bool| {
        if warn {
            for (name, value) in &wanted {
                if let Ok(reference) = value {
                    let at = unique_refs.iter().position(|u| u == reference).unwrap_or(0);
                    if secrets[at].len() < masking::MIN_LEN {
                        prompter.warn(format!(
                            "note: {name} is shorter than {} characters, so the program's output \
                             isn't masked for it",
                            masking::MIN_LEN
                        ));
                    }
                }
            }
        }
        masking::Masker::new(secrets.iter().map(|s| s.as_str()))
    };
    let (Some(for_out), Some(for_err)) = (
        masking.then(|| masker(prompter, true)).flatten(),
        masking.then(|| masker(prompter, false)).flatten(),
    ) else {
        let status = child
            .status()
            .with_context(|| format!("starting {program}"))?;
        return Ok(status.code().unwrap_or(1));
    };
    child.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut running = child
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let out = running.stdout.take().context("the program's output")?;
    let err = running.stderr.take().context("the program's errors")?;
    let out = std::thread::spawn(move || masking::copy(out, std::io::stdout(), for_out));
    let err = std::thread::spawn(move || masking::copy(err, std::io::stderr(), for_err));
    let status = running.wait()?;
    let _ = out.join();
    let _ = err.join();
    Ok(status.code().unwrap_or(1))
}

/// Each reference once, in the order first named; and where each of `refs` is among them.
fn unique(refs: &[Reference]) -> (Vec<Reference>, Vec<usize>) {
    let mut unique: Vec<Reference> = Vec::new();
    let mut at = Vec::with_capacity(refs.len());
    for reference in refs {
        match unique.iter().position(|u| u == reference) {
            Some(found) => at.push(found),
            None => {
                at.push(unique.len());
                unique.push(reference.clone());
            }
        }
    }
    (unique, at)
}

/// Where `{{ vault://item/field }}` is in a template: each place's start and end (the braces
/// included) and its reference. Other `{{ … }}` are left alone (another tool's templates).
pub fn find_references(template: &str) -> Result<Vec<(usize, usize, Reference)>> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(open) = template[from..].find("{{").map(|at| from + at) {
        let Some(close) = template[open + 2..].find("}}").map(|at| open + 2 + at) else {
            break;
        };
        let inside = template[open + 2..close].trim();
        if inside.starts_with("vault://") {
            let reference = Reference::parse(inside)
                .ok_or_else(|| anyhow!("{inside}: not a vault://item/field reference"))?;
            found.push((open, close + 2, reference));
        }
        from = close + 2;
    }
    Ok(found)
}

/// `template` with each place [`find_references`] found replaced by its value.
pub fn fill(
    template: &str,
    places: &[(usize, usize, Reference)],
    values: &[&str],
) -> Zeroizing<String> {
    let extra: usize = values.iter().map(|v| v.len()).sum();
    let mut out = Zeroizing::new(String::with_capacity(template.len() + extra));
    let mut at = 0;
    for ((start, end, _), value) in places.iter().zip(values) {
        out.push_str(&template[at..*start]);
        out.push_str(value);
        at = *end;
    }
    out.push_str(&template[at..]);
    out
}

/// `vault inject [--in FILE] [--out FILE]`: the template (standard input by default) with its
/// `{{ vault://item/field }}` filled, written out (standard output by default; a file is
/// written for this user alone).
pub fn inject(
    ctx: &Context,
    prompter: &mut Prompter,
    input: Option<PathBuf>,
    output: Option<PathBuf>,
) -> Result<()> {
    let template = match &input {
        Some(path) => {
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?
        }
        None => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            text
        }
    };
    let places = find_references(&template)?;
    let filled = if places.is_empty() {
        Zeroizing::new(template.clone())
    } else {
        let refs: Vec<Reference> = places.iter().map(|(_, _, r)| r.clone()).collect();
        let (unique_refs, at) = unique(&refs);
        let what = input
            .as_ref()
            .and_then(|path| path.file_name())
            .map_or_else(
                || "a template".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
        let mut reader = Reader::choose(ctx, prompter, true)?;
        let got = reader.values(ctx, prompter, &format!("fill {what}"), &unique_refs)?;
        let ordered: Vec<&str> = at.iter().map(|&i| got[i].as_str()).collect();
        fill(&template, &places, &ordered)
    };
    match output {
        Some(path) => write_private(&path, filled.as_bytes())?,
        None => std::io::stdout().write_all(filled.as_bytes())?,
    }
    Ok(())
}

/// Writes `bytes` to `path`, readable by this user alone on Unix (0600).
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_are_filled_where_they_name_the_vault() {
        let template = "user={{ vault://Mail/username }}\npass={{vault://Mail/password}}\nkeep={{ other }}\nagain={{ vault://Mail/username }}\n";
        let places = find_references(template).unwrap();
        assert_eq!(places.len(), 3);
        assert_eq!(
            places[0].2,
            Reference::parse("vault://Mail/username").unwrap()
        );
        assert_eq!(places[1].2.field, "password");
        assert_eq!(
            fill(template, &places, &["me", "pw", "me"]).as_str(),
            "user=me\npass=pw\nkeep={{ other }}\nagain=me\n"
        );
        assert!(find_references("{{ vault://no-field }}").is_err());
        assert!(find_references("nothing {{ here").unwrap().is_empty());
        let refs: Vec<Reference> = places.into_iter().map(|p| p.2).collect();
        let (once, at) = unique(&refs);
        assert_eq!((once.len(), at), (2, vec![0, 1, 0]));
    }

    #[test]
    fn env_files_read_as_shells_write_them() {
        let vars = parse_env_file(
            "# a comment\n\nDB_PASSWORD=vault://Database/password\nexport TOKEN='vault://API token/credential'\nPLAIN=\"kept as it is\"\nMODE=dev # a note\n",
        )
        .unwrap();
        assert_eq!(
            vars,
            [
                ("DB_PASSWORD", "vault://Database/password"),
                ("TOKEN", "vault://API token/credential"),
                ("PLAIN", "kept as it is"),
                ("MODE", "dev"),
            ]
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
        );
        assert!(parse_env_file("no equals sign").is_err());
        assert!(parse_env_file("1BAD=x").is_err());
        assert!(parse_env_file("BAD NAME=x").is_err());
    }

    #[test]
    fn purposes_stay_on_one_line() {
        assert_eq!(one_line("a\nb\x1b[2J"), "ab[2J");
        assert!(one_line(&"x".repeat(200)).chars().count() <= 80);
        assert_eq!(capitalized("password"), "Password");
    }
}
