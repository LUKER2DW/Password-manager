//! SSH keys the operating system makes: RSA 4096 through Windows' CNG (`BCryptGenerateKeyPair`,
//! the primes found by Windows' own validated generator), exported once as a full private blob,
//! its numbers handed to `vault_core::ssh::from_rsa_numbers` (which checks them with the `rsa`
//! crate and writes the key in OpenSSH's form), and the blob wiped. The key never stays in
//! CNG: it is destroyed right after the export. The editor's other key types are made by
//! `vault_core::ssh::generate`; [`generate`] answers both.

use anyhow::{Result, anyhow};
use vault_core::ssh::{self, NewKey, SshKeyPair};

/// A new key of `kind` with `comment` in both halves: RSA 4096 from the operating system
/// (Windows only), the others from `vault_core::ssh`.
pub fn generate(kind: NewKey, comment: &str) -> Result<SshKeyPair> {
    match kind {
        NewKey::Rsa4096 => rsa_4096(comment),
        other => ssh::generate(other, comment).map_err(|err| anyhow!("{err}")),
    }
}

/// Whether this system makes RSA keys ([`generate`] with [`NewKey::Rsa4096`]).
pub fn makes_rsa() -> bool {
    cfg!(windows)
}

#[cfg(not(windows))]
fn rsa_4096(_comment: &str) -> Result<SshKeyPair> {
    anyhow::bail!("RSA keys are made on Windows only: import one made elsewhere")
}

#[cfg(windows)]
fn rsa_4096(comment: &str) -> Result<SshKeyPair> {
    let blob = cng::full_private_blob(4096)?;
    let numbers = cng::RsaNumbers::read(&blob)?;
    ssh::from_rsa_numbers(
        numbers.modulus,
        numbers.exponent,
        numbers.private_exponent,
        numbers.prime1,
        numbers.prime2,
        comment,
    )
    .map_err(|problem| anyhow!("the new RSA key didn't check out: {problem}"))
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod cng {
    use anyhow::{Result, anyhow, bail};
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, BCRYPT_RSA_ALGORITHM, BCRYPT_RSAFULLPRIVATE_BLOB,
        BCRYPT_RSAFULLPRIVATE_MAGIC, BCryptCloseAlgorithmProvider, BCryptDestroyKey,
        BCryptExportKey, BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptOpenAlgorithmProvider,
    };
    use zeroize::Zeroizing;

    /// The RSA provider and a key made in it, closed and destroyed on drop.
    struct Handles {
        algorithm: BCRYPT_ALG_HANDLE,
        key: BCRYPT_KEY_HANDLE,
    }

    impl Drop for Handles {
        fn drop(&mut self) {
            // SAFETY: each handle was opened by this thread's calls below (or is null) and is
            // released once, here; the key before its provider.
            unsafe {
                if !self.key.is_null() {
                    BCryptDestroyKey(self.key);
                }
                if !self.algorithm.is_null() {
                    BCryptCloseAlgorithmProvider(self.algorithm, 0);
                }
            }
        }
    }

    fn check(status: i32, what: &str) -> Result<()> {
        if status < 0 {
            bail!("{what} failed ({status:#x})");
        }
        Ok(())
    }

    /// A new RSA key pair of `bits` made by CNG, exported as a `BCRYPT_RSAFULLPRIVATE_BLOB`
    /// into a buffer wiped on drop; the key in CNG is destroyed before this returns.
    pub(super) fn full_private_blob(bits: u32) -> Result<Zeroizing<Vec<u8>>> {
        let mut handles = Handles {
            algorithm: std::ptr::null_mut(),
            key: std::ptr::null_mut(),
        };
        // SAFETY: plain calls with valid out-pointers; the handles are released by `Handles`.
        unsafe {
            check(
                BCryptOpenAlgorithmProvider(
                    &raw mut handles.algorithm,
                    BCRYPT_RSA_ALGORITHM,
                    std::ptr::null(),
                    0,
                ),
                "opening Windows' RSA provider",
            )?;
            check(
                BCryptGenerateKeyPair(handles.algorithm, &raw mut handles.key, bits, 0),
                "making the RSA key",
            )?;
            check(
                BCryptFinalizeKeyPair(handles.key, 0),
                "finishing the RSA key",
            )?;
        }
        let mut size = 0u32;
        // SAFETY: asks only for the size of the blob.
        let status = unsafe {
            BCryptExportKey(
                handles.key,
                std::ptr::null_mut(),
                BCRYPT_RSAFULLPRIVATE_BLOB,
                std::ptr::null_mut(),
                0,
                &raw mut size,
                0,
            )
        };
        check(status, "exporting the RSA key")?;
        let mut blob = Zeroizing::new(vec![0u8; size as usize]);
        // SAFETY: `blob` is writable for the `size` bytes announced.
        let status = unsafe {
            BCryptExportKey(
                handles.key,
                std::ptr::null_mut(),
                BCRYPT_RSAFULLPRIVATE_BLOB,
                blob.as_mut_ptr(),
                size,
                &raw mut size,
                0,
            )
        };
        check(status, "exporting the RSA key")?;
        blob.truncate(size as usize);
        drop(handles);
        Ok(blob)
    }

    /// The numbers in a full private blob, as Windows documents its layout
    /// (`BCRYPT_RSAKEY_BLOB`): a header of six little-endian `u32`s (magic, bit length, and
    /// the sizes of the public exponent, the modulus and the two primes), then big-endian:
    /// public exponent, modulus, prime 1, prime 2, exponent 1, exponent 2, coefficient,
    /// private exponent. Each piece is a slice of the (wiped) blob; every length is checked
    /// against what is there.
    pub(super) struct RsaNumbers<'a> {
        pub exponent: &'a [u8],
        pub modulus: &'a [u8],
        pub prime1: &'a [u8],
        pub prime2: &'a [u8],
        pub private_exponent: &'a [u8],
    }

    impl<'a> RsaNumbers<'a> {
        pub(super) fn read(blob: &'a [u8]) -> Result<Self> {
            let word = |at: usize| -> Result<usize> {
                let bytes = blob
                    .get(at..at + 4)
                    .ok_or_else(|| anyhow!("a short RSA blob"))?;
                let value = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                usize::try_from(value).map_err(|_| anyhow!("a bad RSA blob"))
            };
            if u32::try_from(word(0)?).ok() != Some(BCRYPT_RSAFULLPRIVATE_MAGIC) {
                bail!("not a full private RSA blob");
            }
            let (exponent, modulus, prime1, prime2) = (word(8)?, word(12)?, word(16)?, word(20)?);
            let mut at: usize = 24;
            let mut take = |len: usize| -> Result<&'a [u8]> {
                let piece = blob
                    .get(
                        at..at
                            .checked_add(len)
                            .ok_or_else(|| anyhow!("a bad RSA blob"))?,
                    )
                    .ok_or_else(|| anyhow!("a short RSA blob"))?;
                at += len;
                Ok(piece)
            };
            let numbers = RsaNumbers {
                exponent: take(exponent)?,
                modulus: take(modulus)?,
                prime1: take(prime1)?,
                prime2: take(prime2)?,
                private_exponent: {
                    // Exponent 1, exponent 2 and the coefficient come first; `ssh-key` works
                    // them out again from the rest (checked by the `rsa` crate).
                    take(prime1)?;
                    take(prime2)?;
                    take(prime1)?;
                    take(modulus)?
                },
            };
            if at != blob.len() {
                bail!("an RSA blob of unexpected length");
            }
            Ok(numbers)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each type the editor makes: made, written in OpenSSH's form, read back (public key,
    /// fingerprint and type the same), and a signature as the SSH agent makes it, which
    /// verifies with the public key (checked by each type's own crate).
    #[test]
    fn every_new_key_type_is_made_read_back_and_signs() {
        for kind in NewKey::ALL {
            if kind == NewKey::Rsa4096 && !makes_rsa() {
                continue;
            }
            let pair = generate(kind, "test@example.invalid").unwrap();
            assert_eq!(pair.key_type, kind.name());
            assert!(
                pair.private_key
                    .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
            );
            assert!(pair.public_key.ends_with(" test@example.invalid"));
            let read = ssh::import(&pair.private_key, None, "").unwrap();
            assert_eq!(read.public_key, pair.public_key);
            assert_eq!(read.fingerprint, pair.fingerprint);
            assert_eq!(read.key_type, pair.key_type);
            // The public half without its comment.
            let bare = ssh::public_key_of(&pair.private_key).unwrap();
            assert_eq!(format!("{bare} test@example.invalid"), pair.public_key);
            assert_eq!(
                ssh::fingerprint(&pair.public_key).unwrap(),
                pair.fingerprint
            );
            assert!(pair.fingerprint.starts_with("SHA256:"));
            let flags = if kind == NewKey::Rsa4096 {
                ssh::AGENT_RSA_SHA2_512
            } else {
                0
            };
            let signature = ssh::agent_sign(&pair.private_key, b"test-only data", flags).unwrap();
            assert!(ssh::agent_verify(
                &pair.public_key,
                b"test-only data",
                &signature
            ));
            assert!(!ssh::agent_verify(
                &pair.public_key,
                b"other data",
                &signature
            ));
        }
        // Two keys of a type are two different keys.
        let a = generate(NewKey::EcdsaP256, "").unwrap();
        let b = generate(NewKey::EcdsaP256, "").unwrap();
        assert_ne!(a.fingerprint, b.fingerprint);
    }

    /// The blob's layout, read strictly: a blob cut short or with bytes left over, or of
    /// another kind, isn't read.
    #[cfg(windows)]
    #[test]
    fn the_rsa_blob_is_read_strictly() {
        let blob = cng::full_private_blob(2048).unwrap();
        let numbers = cng::RsaNumbers::read(&blob).unwrap();
        assert_eq!(numbers.modulus.len(), 256);
        assert_eq!(numbers.prime1.len() + numbers.prime2.len(), 256);
        assert!(cng::RsaNumbers::read(&blob[..blob.len() - 1]).is_err());
        let mut longer = blob.to_vec();
        longer.push(0);
        assert!(cng::RsaNumbers::read(&longer).is_err());
        let mut other = blob.to_vec();
        other[0] ^= 1;
        assert!(cng::RsaNumbers::read(&other).is_err());
    }
}
