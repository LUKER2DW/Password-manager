//! `vault run`'s output masking: each secret the program was given is replaced by
//! [`CONCEALED`] in what it writes to standard output and standard error, as it arrives.
//!
//! - Exact bytes only: a secret printed encoded (base64, URL-escaped, quoted with escapes) is not
//!   recognised (docs/CLI.md says so).
//! - Values under [`MIN_LEN`] bytes are not masked: hiding every "1" or "on" would garble
//!   ordinary output. The command warns about them by variable name.
//! - A secret split across two reads is still found: the end of what arrived is held back only
//!   while it could be the start of a secret, and written as soon as the next bytes show it
//!   isn't one (or the stream ends). Output that can't start a secret is never delayed.
//! - Where secrets overlap, the longest one found at a place wins.

use std::io::{Read, Write};

use aho_corasick::{AhoCorasick, MatchKind};
use zeroize::Zeroizing;

/// What a secret becomes in the program's output.
pub const CONCEALED: &[u8] = b"<concealed by vault>";

/// The shortest value masked.
pub const MIN_LEN: usize = 4;

/// The secrets to find, and the bytes held back from one stream.
pub struct Masker {
    finder: AhoCorasick,
    secrets: Vec<Zeroizing<Vec<u8>>>,
    held: Zeroizing<Vec<u8>>,
}

impl Masker {
    /// A masker for `secrets` (those under [`MIN_LEN`] bytes left out); `None` when none is
    /// left.
    pub fn new<'a>(secrets: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let mut kept: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for secret in secrets {
            let bytes = secret.as_bytes();
            if bytes.len() >= MIN_LEN && !kept.iter().any(|k| k.as_slice() == bytes) {
                kept.push(Zeroizing::new(bytes.to_vec()));
            }
        }
        if kept.is_empty() {
            return None;
        }
        let finder = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(kept.iter().map(|k| k.as_slice()))
            .ok()?;
        Some(Self {
            finder,
            secrets: kept,
            held: Zeroizing::new(Vec::new()),
        })
    }

    /// The length of the longest end of `bytes` that is the start of a secret, shorter than
    /// that secret (it could become it with what follows).
    fn could_continue(&self, bytes: &[u8]) -> usize {
        let longest = self.secrets.iter().map(|s| s.len()).max().unwrap_or(0);
        let most = longest.saturating_sub(1).min(bytes.len());
        (1..=most)
            .rev()
            .find(|&len| {
                let end = &bytes[bytes.len() - len..];
                self.secrets
                    .iter()
                    .any(|s| s.len() > len && s.starts_with(end))
            })
            .unwrap_or(0)
    }

    /// Takes `chunk` and returns what can be written now, masked.
    pub fn feed(&mut self, chunk: &[u8]) -> Zeroizing<Vec<u8>> {
        self.held.extend_from_slice(chunk);
        let buffer = std::mem::take(&mut self.held);
        let mut safe = buffer.len() - self.could_continue(&buffer);
        let mut out = Zeroizing::new(Vec::with_capacity(buffer.len()));
        let mut at = 0;
        for found in self.finder.find_iter(buffer.as_slice()) {
            if found.end() > safe {
                // A secret that reaches the held end may still grow into a longer one.
                safe = found.start().max(at);
                break;
            }
            if found.start() >= safe {
                break;
            }
            out.extend_from_slice(&buffer[at..found.start()]);
            out.extend_from_slice(CONCEALED);
            at = found.end();
        }
        let safe = safe.max(at);
        out.extend_from_slice(&buffer[at..safe]);
        self.held = Zeroizing::new(buffer[safe..].to_vec());
        out
    }

    /// The end of the stream: what was held back, masked.
    pub fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        let buffer = std::mem::take(&mut self.held);
        let mut out = Zeroizing::new(Vec::with_capacity(buffer.len()));
        let mut at = 0;
        for found in self.finder.find_iter(buffer.as_slice()) {
            out.extend_from_slice(&buffer[at..found.start()]);
            out.extend_from_slice(CONCEALED);
            at = found.end();
        }
        out.extend_from_slice(&buffer[at..]);
        out
    }
}

/// Copies `from` to `to` until it ends, masked, writing each piece as soon as it may be.
pub fn copy(mut from: impl Read, mut to: impl Write, mut masker: Masker) {
    let mut buffer = Zeroizing::new(vec![0u8; 8192]);
    loop {
        match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let out = masker.feed(&buffer[..read]);
                if to.write_all(&out).and_then(|()| to.flush()).is_err() {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = to.write_all(&masker.finish());
    let _ = to.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked(secrets: &[&str], chunks: &[&str]) -> String {
        let mut masker = Masker::new(secrets.iter().copied()).unwrap();
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend_from_slice(&masker.feed(chunk.as_bytes()));
        }
        out.extend_from_slice(&masker.finish());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn secrets_are_concealed_wherever_they_are() {
        assert_eq!(
            masked(&["hunter22"], &["pw=hunter22 and hunter22\n"]),
            "pw=<concealed by vault> and <concealed by vault>\n"
        );
        // Split across reads, one byte at a time too.
        assert_eq!(
            masked(&["hunter22"], &["pw=hun", "ter22!"]),
            "pw=<concealed by vault>!"
        );
        let bytes: Vec<String> = "a hunter22 b".chars().map(String::from).collect();
        let chunks: Vec<&str> = bytes.iter().map(String::as_str).collect();
        assert_eq!(masked(&["hunter22"], &chunks), "a <concealed by vault> b");
    }

    #[test]
    fn the_longest_secret_wins_even_when_it_arrives_later() {
        assert_eq!(
            masked(&["abcd", "abcdefgh"], &["x abcd", "efgh y"]),
            "x <concealed by vault> y"
        );
        assert_eq!(
            masked(&["abcd", "abcdefgh"], &["x abcd", "ef y"]),
            "x <concealed by vault>ef y"
        );
        // A secret inside a longer one's start, ending where the read did.
        assert_eq!(
            masked(&["cdXY", "abcd"], &["abcd", "zz"]),
            "<concealed by vault>zz"
        );
    }

    #[test]
    fn output_that_cant_start_a_secret_is_not_held() {
        let mut masker = Masker::new(["hunter22"]).unwrap();
        assert_eq!(masker.feed(b"Password: ").as_slice(), b"Password: ");
        assert_eq!(masker.feed(b"ok hun").as_slice(), b"ok ");
        assert_eq!(masker.feed(b"gry").as_slice(), b"hungry");
        // The end of the stream lets out a start that never became a secret.
        assert_eq!(masker.feed(b" hunt").as_slice(), b" ");
        assert_eq!(masker.finish().as_slice(), b"hunt");
    }

    #[test]
    fn short_and_empty_values_are_left_alone() {
        assert!(Masker::new(["", "on", "123"]).is_none());
        assert_eq!(
            masked(&["on", "long-secret"], &["on: long-secret"]),
            "on: <concealed by vault>"
        );
    }

    #[test]
    fn a_stream_is_copied_masked() {
        let masker = Masker::new(["s3cr3t-value"]).unwrap();
        let mut out = Vec::new();
        copy(&b"token s3cr3t-value end"[..], &mut out, masker);
        assert_eq!(out, b"token <concealed by vault> end");
    }
}
