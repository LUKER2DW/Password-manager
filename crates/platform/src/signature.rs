//! Whose signature a Windows program carries (Authenticode), so that the project's programs
//! tell each other apart from look-alikes: `vault-mcp.exe` and the desktop app each check that
//! the other one, besides lying in the same folder (`install_mode::is_program_in`), is signed
//! by the very certificate they are signed by themselves.
//!
//! The rule ([`trusts`]):
//! - an invalid signature on either program (a signed file changed afterwards) closes the link;
//! - a program that is signed trusts only a peer signed by the same certificate (the SHA-256
//!   of the signer's certificate, as the release signs every program at once);
//! - a program that isn't signed (the project's builds until code signing starts,
//!   docs/CODE_SIGNING.md; a build of one's own) can't ask more than the folder: it trusts an
//!   unsigned peer or one signed by anyone.
//!
//! Nothing is fetched: revocation isn't asked of the network (`WTD_REVOKE_NONE`, and only the
//! cache for anything else), so a check never leaves the computer. Each file's answer is kept
//! while its size and time stay the same.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::SystemTime,
};

/// The signature a program carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// No signature at all.
    Unsigned,
    /// Signed, the signature verified: the SHA-256 of the signer's certificate.
    Signed([u8; 32]),
    /// A signature that doesn't verify (the file changed after signing, a broken chain), or a
    /// file that couldn't be read.
    Invalid,
}

/// Whether a program signed as `own` may trust a peer signed as `peer` (module docs).
pub fn trusts(own: Signer, peer: Signer) -> bool {
    match (own, peer) {
        (Signer::Invalid, _) | (_, Signer::Invalid) => false,
        (Signer::Signed(mine), Signer::Signed(theirs)) => mine == theirs,
        (Signer::Signed(_), Signer::Unsigned) => false,
        (Signer::Unsigned, _) => true,
    }
}

/// The running program's signature (read once).
pub fn own_signer() -> Signer {
    static OWN: OnceLock<Signer> = OnceLock::new();
    *OWN.get_or_init(|| match std::env::current_exe() {
        Ok(exe) => signer_of(&exe),
        Err(_) => Signer::Invalid,
    })
}

/// Whether the program at `peer` is signed as this one is ([`trusts`]).
pub fn same_signer_as_me(peer: &Path) -> bool {
    trusts(own_signer(), signer_of(peer))
}

/// The signature of the program at `path`, kept while the file's size and time stay the same.
pub fn signer_of(path: &Path) -> Signer {
    type Seen = HashMap<PathBuf, (u64, Option<SystemTime>, Signer)>;
    static SEEN: OnceLock<Mutex<Seen>> = OnceLock::new();
    let Ok(meta) = std::fs::metadata(path) else {
        return Signer::Invalid;
    };
    let stamp = (meta.len(), meta.modified().ok());
    let seen = SEEN.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(seen) = seen.lock()
        && let Some((len, modified, signer)) = seen.get(path)
        && (*len, *modified) == stamp
    {
        return *signer;
    }
    let signer = imp::signer_of(path);
    if let Ok(mut seen) = seen.lock() {
        seen.insert(path.to_owned(), (stamp.0, stamp.1, signer));
    }
    signer
}

#[cfg(windows)]
mod imp {
    use std::{os::windows::ffi::OsStrExt, path::Path};

    use sha2::{Digest, Sha256};
    use windows_sys::Win32::{
        Foundation::{TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN},
        Security::WinTrust::{
            WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
            WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
            WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
            WTHelperProvDataFromStateData, WinVerifyTrust,
        },
    };

    use super::Signer;

    pub(super) fn signer_of(path: &Path) -> Signer {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
            pcwszFilePath: wide.as_ptr(),
            hFile: std::ptr::null_mut(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_DATA>()).unwrap_or(0),
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: std::ptr::null_mut(),
            pwszURLReference: std::ptr::null_mut(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUIContext: 0,
            pSignatureSettings: std::ptr::null_mut(),
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `data` and `file` are filled as WinVerifyTrust wants them and outlive the
        // call; `wide` (the path, terminated) outlives both. No window is given (no UI).
        #[allow(unsafe_code)]
        let status = unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                std::ptr::from_mut(&mut data).cast(),
            )
        };
        let signer = if status == 0 {
            // SAFETY: the state data comes from the successful verify above and is closed
            // below; the provider data, the signer and its chain are owned by it and read
            // before that, each pointer checked before use.
            #[allow(unsafe_code)]
            unsafe {
                let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
                let signer = if provider.is_null() {
                    std::ptr::null_mut()
                } else {
                    WTHelperGetProvSignerFromChain(provider, 0, 0, 0)
                };
                if signer.is_null()
                    || (*signer).csCertChain == 0
                    || (*signer).pasCertChain.is_null()
                {
                    Signer::Invalid
                } else {
                    let leaf = (*(*signer).pasCertChain).pCert;
                    if leaf.is_null() || (*leaf).pbCertEncoded.is_null() {
                        Signer::Invalid
                    } else {
                        let encoded = std::slice::from_raw_parts(
                            (*leaf).pbCertEncoded,
                            (*leaf).cbCertEncoded as usize,
                        );
                        Signer::Signed(Sha256::digest(encoded).into())
                    }
                }
            }
        } else if status == TRUST_E_NOSIGNATURE
            || status == TRUST_E_SUBJECT_FORM_UNKNOWN
            || status == TRUST_E_PROVIDER_UNKNOWN
        {
            Signer::Unsigned
        } else {
            Signer::Invalid
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: closes the state the verify above opened (a no-op when it opened none).
        #[allow(unsafe_code)]
        unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                std::ptr::from_mut(&mut data).cast(),
            );
        }
        signer
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use super::Signer;

    /// Authenticode is Windows'; elsewhere the folder is the only rule.
    pub(super) fn signer_of(_path: &Path) -> Signer {
        Signer::Unsigned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signed_program_trusts_only_its_own_signer() {
        let ours = Signer::Signed([1; 32]);
        let theirs = Signer::Signed([2; 32]);
        assert!(trusts(ours, ours));
        assert!(!trusts(ours, theirs));
        assert!(
            !trusts(ours, Signer::Unsigned),
            "a signed release never takes an unsigned peer"
        );
        assert!(!trusts(ours, Signer::Invalid));
        assert!(!trusts(Signer::Invalid, ours));
        assert!(!trusts(Signer::Invalid, Signer::Unsigned));
        // Unsigned builds: the folder decides; a broken signature never passes.
        assert!(trusts(Signer::Unsigned, Signer::Unsigned));
        assert!(trusts(Signer::Unsigned, theirs));
        assert!(!trusts(Signer::Unsigned, Signer::Invalid));
    }

    #[test]
    fn a_file_without_a_signature_reads_as_unsigned_and_a_missing_one_as_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.exe");
        std::fs::write(&plain, b"MZ not really a program").unwrap();
        assert_eq!(signer_of(&plain), Signer::Unsigned);
        assert_eq!(signer_of(&dir.path().join("missing.exe")), Signer::Invalid);
    }

    /// A program the system signed (this computer's, when present): it verifies, and two reads
    /// agree.
    #[cfg(windows)]
    #[test]
    fn a_signed_program_names_its_certificate() {
        let candidates = [
            r"C:\Program Files\nodejs\node.exe",
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\Windows Defender\MsMpEng.exe",
        ];
        let Some(path) = candidates.iter().map(Path::new).find(|path| path.is_file()) else {
            return;
        };
        let first = signer_of(path);
        if let Signer::Signed(hash) = first {
            assert_ne!(hash, [0; 32]);
            assert_eq!(imp::signer_of(path), first, "the same answer, uncached");
        }
    }
}
