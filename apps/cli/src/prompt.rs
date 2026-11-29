//! Reading secrets and confirmations from the terminal (or from stdin in script mode, or from
//! answers the full-screen interface collected), and the notes said to the person meanwhile.

use std::{
    collections::VecDeque,
    io::{self, BufRead, Write},
};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

/// Where the answers come from.
enum Source {
    /// The terminal: hidden prompts (rpassword, which reads the terminal itself even when
    /// stdin is a pipe).
    Terminal,
    /// `--password-stdin`: every prompt takes the next line of standard input.
    Lines(VecDeque<Zeroizing<String>>),
    /// The full-screen interface's fields: each prompt is answered by the field whose label it
    /// starts with, and one it has no field for fails with [`Missing`].
    Answers(Vec<(&'static str, Zeroizing<String>)>),
}

/// A prompt the full-screen interface had no answer for (its label): it shows that field and
/// asks again.
#[derive(Debug)]
pub struct Missing(pub String);

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "this needs: {}", self.0)
    }
}

impl std::error::Error for Missing {}

/// Source of user input. In script mode (`--password-stdin`), every prompt consumes the next
/// line of standard input instead of asking interactively.
pub struct Prompter {
    source: Source,
    /// What was said meanwhile, when the full-screen interface asks (it shows them itself).
    notes: Vec<String>,
    /// `--quiet`: notes that only inform are left out (warnings still go to stderr).
    quiet: bool,
    /// In tests, what happens while a person types at each prompt (another program saving the
    /// vault, say): called with the prompt's label before it is answered.
    #[cfg(test)]
    asked: Option<Asked>,
}

/// See [`Prompter::scripted`].
#[cfg(test)]
type Asked = Box<dyn FnMut(&str)>;

impl Prompter {
    pub fn new(script_mode: bool) -> Result<Self> {
        let source = if script_mode {
            let mut lines = VecDeque::new();
            for line in io::stdin().lock().lines() {
                lines.push_back(Zeroizing::new(line.context("reading stdin")?));
            }
            Source::Lines(lines)
        } else {
            Source::Terminal
        };
        Ok(Self::with(source))
    }

    fn with(source: Source) -> Self {
        Self {
            source,
            notes: Vec::new(),
            quiet: false,
            #[cfg(test)]
            asked: None,
        }
    }

    /// Answers each prompt from `answers`: (the start of its label, the answer). For the
    /// full-screen interface's unlock screen.
    pub fn answers(answers: Vec<(&'static str, Zeroizing<String>)>) -> Self {
        Self::with(Source::Answers(answers))
    }

    /// Leaves out the notes that only inform (`--quiet`).
    pub fn set_quiet(&mut self, quiet: bool) {
        self.quiet = quiet;
    }

    /// Whether prompts come from the person at a terminal (not a script, not the interface).
    pub fn is_terminal(&self) -> bool {
        matches!(self.source, Source::Terminal)
    }

    /// Whether prompts are answered from standard input (`--password-stdin`).
    pub fn is_script(&self) -> bool {
        matches!(self.source, Source::Lines(_))
    }

    /// Answers each prompt with the next of `lines`, as `--password-stdin` does, and runs
    /// `asked` with the prompt's label first.
    #[cfg(test)]
    pub fn scripted(lines: &[&str], asked: impl FnMut(&str) + 'static) -> Self {
        let mut prompter = Self::with(Source::Lines(
            lines
                .iter()
                .map(|l| Zeroizing::new(l.to_string()))
                .collect(),
        ));
        prompter.asked = Some(Box::new(asked));
        prompter
    }

    /// Something the person should know (a warning, what was kept): to stderr, or kept for
    /// the interface to show.
    pub fn warn(&mut self, text: impl Into<String>) {
        let text = text.into();
        match self.source {
            Source::Answers(_) => self.notes.push(text),
            _ => eprintln!("{text}"),
        }
    }

    /// Something that only informs: left out with `--quiet`.
    pub fn note(&mut self, text: impl Into<String>) {
        if !self.quiet {
            self.warn(text);
        }
    }

    /// The notes kept for the interface, taken.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn scripted_answer(&mut self, label: &str) -> Option<Result<Zeroizing<String>>> {
        #[cfg(test)]
        if let Some(asked) = self.asked.as_mut() {
            asked(label);
        }
        match &mut self.source {
            Source::Terminal => None,
            Source::Lines(lines) => Some(
                lines
                    .pop_front()
                    .with_context(|| format!("stdin has no line for: {label}")),
            ),
            Source::Answers(answers) => Some(
                answers
                    .iter()
                    .position(|(start, _)| label.starts_with(start))
                    .map(|at| answers.remove(at).1)
                    .ok_or_else(|| Missing(label.to_owned()).into()),
            ),
        }
    }

    /// Hidden input (no echo).
    pub fn secret(&mut self, label: &str) -> Result<Zeroizing<String>> {
        if let Some(line) = self.scripted_answer(label) {
            return line;
        }
        // Nobody at a terminal (a script, a service, a test): refused at once rather than
        // waiting at the terminal the program may still have.
        if !terminal_attached() {
            return Err(no_terminal("no terminal is attached"));
        }
        let value = rpassword::prompt_password(format!("{label}: "))
            .map_err(|err| no_terminal(&err.to_string()))?;
        Ok(Zeroizing::new(value))
    }

    /// Hidden input typed twice; both entries must match.
    pub fn new_secret(&mut self, label: &str) -> Result<Zeroizing<String>> {
        let first = self.secret(label)?;
        if !self.is_terminal() {
            return Ok(first);
        }
        let second = self.secret(&format!("{label} (again)"))?;
        if *first != *second {
            bail!("the two entries do not match");
        }
        Ok(first)
    }

    /// Visible input.
    pub fn line(&mut self, label: &str) -> Result<String> {
        if let Some(line) = self.scripted_answer(label) {
            return line.map(|l| l.to_string());
        }
        if !terminal_attached() {
            return Err(no_terminal("no terminal is attached"));
        }
        print!("{label}: ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        Ok(answer.trim_end_matches(['\r', '\n']).to_owned())
    }
}

/// Whether a person may be at a terminal: standard input or standard error is one (`X=$(vault
/// read …)` still asks; a script with everything redirected doesn't).
fn terminal_attached() -> bool {
    use std::io::IsTerminal;
    io::stdin().is_terminal() || io::stderr().is_terminal()
}

fn no_terminal(why: &str) -> anyhow::Error {
    crate::exit::locked(format!(
        "the vault is locked and there is nowhere to ask for it ({why}): unlock it first \
         (`vault unlock`, or the desktop app on Windows), or pass --password-stdin"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_go_by_label_and_a_missing_one_is_named() {
        let mut prompter = Prompter::answers(vec![(
            "Master password",
            Zeroizing::new("typed".to_owned()),
        )]);
        let missing = prompter.secret("Secret Key (from your kit)").unwrap_err();
        assert!(missing.downcast_ref::<Missing>().is_some());
        assert_eq!(
            prompter.secret("Master password").unwrap().as_str(),
            "typed"
        );
        prompter.warn("kept");
        prompter.set_quiet(true);
        prompter.note("left out");
        assert_eq!(prompter.take_notes(), ["kept"]);
    }
}
