//! The command's exit codes (docs/CLI.md, "Exit codes"), so a script can tell why it failed.

/// 0: done.
pub const OK: i32 = 0;
/// 1: anything else that failed.
pub const FAILED: i32 = 1;
/// 2: the command line was wrong (clap's own code).
pub const USAGE: i32 = 2;
/// 3: no such item or field.
pub const NOT_FOUND: i32 = 3;
/// 4: the master password, Secret Key, keyfile or item lock was wrong, a wait after failed
/// tries isn't over, or the desktop app refused.
pub const DENIED: i32 = 4;
/// 5: the vault is locked and nothing could ask for it (no terminal, no `--password-stdin`, the
/// app or the agent locked).
pub const LOCKED: i32 = 5;

/// A failure with its own exit code, somewhere in an error's chain.
#[derive(Debug)]
pub enum Failure {
    Usage(String),
    NotFound(String),
    Denied(String),
    Locked(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(text) | Self::NotFound(text) | Self::Denied(text) | Self::Locked(text) => {
                f.write_str(text)
            }
        }
    }
}

impl std::error::Error for Failure {}

/// The command line was wrong, in a way clap can't tell (exit code 2).
pub fn usage(text: impl Into<String>) -> anyhow::Error {
    Failure::Usage(text.into()).into()
}

pub fn not_found(text: impl Into<String>) -> anyhow::Error {
    Failure::NotFound(text.into()).into()
}

pub fn denied(text: impl Into<String>) -> anyhow::Error {
    Failure::Denied(text.into()).into()
}

pub fn locked(text: impl Into<String>) -> anyhow::Error {
    Failure::Locked(text.into()).into()
}

/// The exit code for `error`.
pub fn code_of(error: &anyhow::Error) -> i32 {
    match error
        .chain()
        .find_map(|cause| cause.downcast_ref::<Failure>())
    {
        Some(Failure::Usage(_)) => USAGE,
        Some(Failure::NotFound(_)) => NOT_FOUND,
        Some(Failure::Denied(_)) => DENIED,
        Some(Failure::Locked(_)) => LOCKED,
        None => FAILED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;

    #[test]
    fn codes_are_found_anywhere_in_the_chain() {
        assert_eq!(code_of(&anyhow::anyhow!("plain")), FAILED);
        let wrapped = Err::<(), _>(not_found("no item"))
            .context("reading")
            .unwrap_err();
        assert_eq!(code_of(&wrapped), NOT_FOUND);
        assert_eq!(code_of(&denied("wrong")), DENIED);
        assert_eq!(code_of(&locked("locked")), LOCKED);
        assert_eq!(code_of(&usage("wrong")), USAGE);
        assert_eq!((OK, USAGE), (0, 2));
    }
}
