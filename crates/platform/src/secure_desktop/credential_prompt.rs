//! Windows' own secure screen: the credential prompt (`CredUIPromptForWindowsCredentialsW`
//! with `CREDUIWIN_SECURE_PROMPT`), taken only where the policy "Require trusted path for
//! credential entry" (`EnableSecureCredentialPrompting`) is on. Windows then takes the
//! password on the secure desktop that belongs to the system, after Ctrl+Alt+Del, where no
//! program of the person's can open, hook or capture it.
//!
//! Without the policy, Windows 10 draws the same prompt as a window of the calling process on
//! the normal desktop (tried on 22H2: the input desktop stayed "Default" while it showed), so
//! it isn't offered then. `CREDUIWIN_GENERIC` (a plain user name and password) can't be
//! combined with `CREDUIWIN_SECURE_PROMPT`, so the prompt asks for the Negotiate package's
//! credentials, filled in with the user name "Vault" (nothing personal shown) and only those
//! (`CREDUIWIN_IN_CRED_ONLY`); the user name that comes back is ignored. The password comes
//! back in a buffer Windows allocated: unpacked into wiped buffers, then into a
//! [`SecretBuffer`], and that buffer wiped and freed at once.

#![allow(unsafe_code)]

use anyhow::{Result, anyhow, bail};
use windows_sys::Win32::{
    Foundation::{ERROR_CANCELLED, ERROR_SUCCESS},
    Security::Credentials::{
        CRED_PACK_PROTECTED_CREDENTIALS, CREDUI_INFOW, CREDUIWIN_IN_CRED_ONLY,
        CREDUIWIN_SECURE_PROMPT, CredPackAuthenticationBufferW, CredUIPromptForWindowsCredentialsW,
        CredUnPackAuthenticationBufferW,
    },
    System::{
        Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize},
        Registry::HKEY_LOCAL_MACHINE,
    },
};
use zeroize::{Zeroize, Zeroizing};

use super::{Layer, PromptWords, Prompted, Prompter};
use crate::SecretBuffer;

/// Where Windows keeps the policy, and its value.
const POLICY_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI";
const POLICY_VALUE: &str = "EnableSecureCredentialPrompting";

/// The user name the prompt shows: the app's, never the person's.
const USER_NAME: &str = "Vault";

/// Windows' credential prompt as a [`Prompter`]: available only where it is on the secure
/// desktop.
pub(crate) struct WindowsPrompt;

impl Prompter for WindowsPrompt {
    fn layer(&self) -> Layer {
        Layer::WindowsPrompt
    }

    fn available(&self) -> bool {
        crate::registry::read_number(HKEY_LOCAL_MACHINE, POLICY_KEY, POLICY_VALUE) == Some(1)
    }

    fn ask(&self, words: &PromptWords) -> Result<Prompted> {
        let words = words.clone();
        // A thread of its own, in a single-threaded COM apartment, as the prompt expects.
        std::thread::Builder::new()
            .name("credential prompt".into())
            .spawn(move || {
                // SAFETY: COM is started on this thread and stopped on it, once each.
                let started =
                    unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
                let asked = ask(&words);
                if started >= 0 {
                    // SAFETY: pairs the successful CoInitializeEx above.
                    unsafe { CoUninitialize() };
                }
                asked
            })
            .map_err(|err| anyhow!("{err}"))?
            .join()
            .map_err(|_| anyhow!("Windows' credential prompt stopped"))?
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The credentials Windows' prompt handed back: wiped, then freed by Windows, on drop.
struct Returned {
    ptr: *mut u8,
    len: usize,
}

impl Returned {
    fn bytes(&self) -> &[u8] {
        if self.ptr.is_null() {
            return &[];
        }
        // SAFETY: `ptr` holds `len` bytes, alive while `self` is.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for Returned {
    fn drop(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` holds `len` writable bytes Windows allocated with CoTaskMemAlloc:
        // wiped, then freed once.
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
            CoTaskMemFree(self.ptr.cast());
        }
    }
}

/// Packs `user` and `password` the way the prompt reads its credentials (`flags`: 0, or
/// `CRED_PACK_PROTECTED_CREDENTIALS`), into a buffer wiped on drop.
fn pack(flags: u32, user: &str, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let user = Zeroizing::new(wide(user));
    let password = Zeroizing::new(wide(password));
    let mut size = 0u32;
    // SAFETY: the first call only reports the size the buffer needs.
    unsafe {
        CredPackAuthenticationBufferW(
            flags,
            user.as_ptr(),
            password.as_ptr(),
            std::ptr::null_mut(),
            &raw mut size,
        );
    }
    if size == 0 {
        bail!("the prompt's credentials can't be packed");
    }
    let mut packed = Zeroizing::new(vec![0u8; size as usize]);
    // SAFETY: `packed` holds `size` writable bytes.
    let ok = unsafe {
        CredPackAuthenticationBufferW(
            flags,
            user.as_ptr(),
            password.as_ptr(),
            packed.as_mut_ptr(),
            &raw mut size,
        )
    };
    if ok == 0 {
        bail!("the prompt's credentials can't be packed");
    }
    packed.truncate(size as usize);
    Ok(packed)
}

/// The password in packed credentials, decrypted if they were protected for this logon
/// session, into a [`SecretBuffer`] (characters it doesn't take are left out). Every buffer
/// it passes through is wiped.
fn unpack(packed: &[u8]) -> Result<SecretBuffer> {
    let mut user = Zeroizing::new(vec![0u16; 514]);
    let mut domain = Zeroizing::new(vec![0u16; 338]);
    let mut password = Zeroizing::new(vec![0u16; 1024]);
    let mut user_len = u32::try_from(user.len()).unwrap_or(0);
    let mut domain_len = u32::try_from(domain.len()).unwrap_or(0);
    let mut password_len = u32::try_from(password.len()).unwrap_or(0);
    // SAFETY: each output buffer is writable for the characters announced; `packed` is
    // readable for its length.
    let ok = unsafe {
        CredUnPackAuthenticationBufferW(
            CRED_PACK_PROTECTED_CREDENTIALS,
            packed.as_ptr().cast(),
            u32::try_from(packed.len()).unwrap_or(0),
            user.as_mut_ptr(),
            &raw mut user_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            password.as_mut_ptr(),
            &raw mut password_len,
        )
    };
    if ok == 0 {
        bail!("the password from Windows' prompt can't be read");
    }
    let end = password
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(password.len());
    let mut buffer = SecretBuffer::new();
    for c in char::decode_utf16(password[..end].iter().copied()).flatten() {
        if SecretBuffer::takes(c) {
            let mut bytes = [0u8; 4];
            let full = !buffer.push_str(c.encode_utf8(&mut bytes));
            bytes.zeroize();
            if full {
                bail!("the password from Windows' prompt is too long");
            }
        }
    }
    Ok(buffer)
}

/// Windows' prompt, on this thread.
fn ask(words: &PromptWords) -> Result<Prompted> {
    // codeql[rust/hard-coded-cryptographic-value] No password: only the user name filled in.
    let filled = pack(0, USER_NAME, "")?;
    let caption = wide(&words.windows_caption);
    let message = wide(&words.windows_message);
    let info = CREDUI_INFOW {
        cbSize: u32::try_from(std::mem::size_of::<CREDUI_INFOW>()).unwrap_or(0),
        hwndParent: std::ptr::null_mut(),
        pszMessageText: message.as_ptr(),
        pszCaptionText: caption.as_ptr(),
        hbmBanner: std::ptr::null_mut(),
    };
    let mut package = 0u32;
    let mut out: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut out_len = 0u32;
    // SAFETY: `info` with its strings and `filled` are alive for the call; `out` receives a
    // CoTaskMemAlloc block owned (wiped and freed) by `Returned` below.
    let status = unsafe {
        CredUIPromptForWindowsCredentialsW(
            &raw const info,
            0,
            &raw mut package,
            filled.as_ptr().cast(),
            u32::try_from(filled.len()).unwrap_or(0),
            &raw mut out,
            &raw mut out_len,
            std::ptr::null_mut(),
            CREDUIWIN_SECURE_PROMPT | CREDUIWIN_IN_CRED_ONLY,
        )
    };
    let returned = Returned {
        ptr: out.cast(),
        len: out_len as usize,
    };
    match status {
        ERROR_SUCCESS => Ok(Prompted::Typed(unpack(returned.bytes())?)),
        ERROR_CANCELLED => Ok(Prompted::Cancelled),
        other => bail!("Windows' credential prompt didn't open ({other})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the prompt hands back, read the way it is: packed plainly or protected for this
    /// logon session, the password comes out whole (made-up values, never a real one).
    #[test]
    fn a_packed_password_comes_back_into_a_secret_buffer() {
        for flags in [0, CRED_PACK_PROTECTED_CREDENTIALS] {
            let packed = pack(flags, USER_NAME, "test-only pässwörd 🔑").unwrap();
            assert!(!packed.is_empty());
            let password = unpack(&packed).unwrap();
            assert_eq!(password.as_str(), "test-only pässwörd 🔑");
        }
        let packed = pack(0, USER_NAME, "").unwrap();
        assert!(unpack(&packed).unwrap().is_empty());
    }

    /// The policy is read as Windows writes it; on a computer without it, the prompt isn't
    /// offered.
    #[test]
    fn the_prompt_is_offered_only_with_the_policy() {
        let policy = crate::registry::read_number(HKEY_LOCAL_MACHINE, POLICY_KEY, POLICY_VALUE);
        assert_eq!(WindowsPrompt.available(), policy == Some(1));
    }
}
