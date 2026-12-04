//! The passkey provider's native methods (`java/org/passwordvault/phone/Passkeys.java`): what
//! Android's Credential Manager asks of the app, through `VaultCredentialService` and
//! `PasskeyActivity` (`vault_mobile::passkeys` decides). Every question brings who asks, and who
//! that stands for is worked out here each time ([`caller`]). With the app running and its
//! vault open, the controller answers on the UI thread; with the vault locked, the vault file
//! is opened here with the device secret a fingerprint released, and the passkeys it reads for
//! one sign-in are kept for a minute at most ([`HELD`]).
//!
//! An app (not a browser with a page) gets passkeys only for a site that lists it (Digital
//! Asset Links): [`Java_org_passwordvault_phone_Passkeys_checkLinks`] asks the site, off the
//! UI thread, before anything is offered or made; every other question reads only the answer
//! kept.

use std::{
    path::PathBuf,
    ptr,
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JString},
    sys::{jboolean, jobjectArray, jstring},
};
use vault_mobile::asset_links::{self, Cached, Checked, NoLinks, Online};
use vault_mobile::passkeys::{self, Asker, Caller, Held, Made, Offer, Refusal};
use zeroize::Zeroizing;

use crate::autofill::{ask_app, now, strings, text};
use crate::shell::{bytes, string};

/// The passkeys read with a fingerprint while the vault was locked, until one is used or
/// [`Held::FOR_SECONDS`] pass.
struct HeldCache {
    entries: Vec<(Instant, Asker, Held)>,
    expiring: bool,
}

static HELD: Mutex<HeldCache> = Mutex::new(HeldCache {
    entries: Vec::new(),
    expiring: false,
});
static HELD_CHANGED: Condvar = Condvar::new();
const MAX_HELD: usize = 16;

fn expire_held() {
    let Ok(mut kept) = HELD.lock() else { return };
    loop {
        let now = Instant::now();
        kept.entries.retain(|(until, _, _)| *until > now);
        let Some(until) = kept.entries.iter().map(|(until, _, _)| *until).min() else {
            kept.expiring = false;
            return;
        };
        match HELD_CHANGED.wait_timeout(kept, until.saturating_duration_since(now)) {
            Ok((lock, _)) => kept = lock,
            Err(_) => return,
        }
    }
}

/// What the Java side's parts say of who asks.
fn asker(env: &mut JNIEnv, app: &JString, signers: &JByteArray, origin: &JString) -> Asker {
    let signers = bytes(env, signers).unwrap_or_default();
    let (digests, rest) = signers.as_chunks::<32>();
    Asker {
        app: string(env, app).unwrap_or_default(),
        // Cut short, they are nobody's.
        signers: if rest.is_empty() {
            digests.to_vec()
        } else {
            Vec::new()
        },
        origin: string(env, origin),
    }
}

/// Who the Java side's parts stand for, for one request (an app linked to the site it names
/// only when that site's list, as kept, says so); `None` when no passkey answers there.
fn caller(
    env: &mut JNIEnv,
    app: &JString,
    signers: &JByteArray,
    origin: &JString,
    request: &str,
) -> Option<Caller> {
    let asker = asker(env, app, signers, origin);
    resolved_caller(&asker, request)
}

fn resolved_caller(asker: &Asker, request: &str) -> Option<Caller> {
    match asset_links::folder() {
        Some(folder) => Caller::of_request(
            asker,
            request,
            &Cached {
                folder: &folder,
                now: now(),
            },
        ),
        None => Caller::of_request(asker, request, &NoLinks),
    }
}

/// `Passkeys.checkLinks`: for an app, asks the site its request names whether it lists the
/// app (once, kept a day for yes and an hour for no). Blocks: called off the UI thread, for
/// the sign-in or new passkey the person asked for.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_checkLinks<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    origin: JString<'local>,
    request: JString<'local>,
) -> jboolean {
    let asker = asker(&mut env, &app, &signers, &origin);
    let request = string(&mut env, &request).unwrap_or_default();
    let Some(folder) = asset_links::folder() else {
        return 0;
    };
    // A page in a browser, or nobody: nothing to ask.
    if !matches!(Caller::of(&asker), Some(Caller::App { .. })) {
        return 0;
    }
    let checked = Checked {
        folder: &folder,
        now: now(),
        fetch: Online,
    };
    jboolean::from(matches!(
        Caller::of_request(&asker, &request, &checked),
        Some(Caller::App {
            linked: Some(_),
            ..
        })
    ))
}

/// A client data hash the browser sent, or none.
fn sent_hash(env: &mut JNIEnv, hash: &JByteArray) -> Option<Vec<u8>> {
    bytes(env, hash).filter(|hash| !hash.is_empty())
}

/// item, credential, title, account name, display name of each offer.
fn offered(env: &mut JNIEnv, offers: &[Offer]) -> jobjectArray {
    let flat: Vec<&str> = offers
        .iter()
        .flat_map(|o| {
            [
                o.item.as_str(),
                o.credential.as_str(),
                o.title.as_str(),
                o.user_name.as_str(),
                o.display_name.as_str(),
            ]
        })
        .collect();
    strings(env, &flat)
}

/// {answer, title} made, or {"", refusal} not.
fn made(env: &mut JNIEnv, made: Result<Made, Refusal>) -> jobjectArray {
    match made {
        Ok(made) => strings(env, &[made.answer.as_str(), made.title.as_str()]),
        Err(refusal) => {
            let why = match refusal {
                Refusal::Exists => "exists",
                Refusal::Unsupported => "unsupported",
                Refusal::WrongSite => "wrong_site",
                Refusal::BadRequest => "bad_request",
                Refusal::NotKept => "not_kept",
            };
            strings(env, &["", why])
        }
    }
}

/// `Passkeys.privilegedBrowsers`: the browsers Android may tell a page's origin to.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_privilegedBrowsers<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    text(&mut env, &passkeys::privileged_browsers())
}

/// `Passkeys.vaultOpen`: whether the running app has its vault open.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_vaultOpen<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    jboolean::from(ask_app(|c| c.vault_open().then_some(())).is_some())
}

/// `Passkeys.caller`: the page's host or the app's package, for the prompt; null for nobody.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_caller<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    origin: JString<'local>,
) -> jstring {
    match caller(&mut env, &app, &signers, &origin, "") {
        Some(caller) => text(&mut env, caller.name()),
        None => ptr::null_mut(),
    }
}

/// `Passkeys.offers`: the open vault's passkeys for the request; null while it is locked.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_offers<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    origin: JString<'local>,
    request: JString<'local>,
) -> jobjectArray {
    let request = string(&mut env, &request).unwrap_or_default();
    let Some(to) = caller(&mut env, &app, &signers, &origin, &request) else {
        return ptr::null_mut();
    };
    match ask_app(move |c| c.passkey_offers(&to, &request)) {
        Some(offers) => offered(&mut env, &offers),
        None => ptr::null_mut(),
    }
}

/// `Passkeys.sign`: one passkey of the open vault answers, after the person confirmed.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_sign<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    origin: JString<'local>,
    item: JString<'local>,
    credential: JString<'local>,
    request: JString<'local>,
    hash: JByteArray<'local>,
) -> jstring {
    let request = string(&mut env, &request).unwrap_or_default();
    let Some(to) = caller(&mut env, &app, &signers, &origin, &request) else {
        return ptr::null_mut();
    };
    let item = string(&mut env, &item).unwrap_or_default();
    let credential = string(&mut env, &credential).unwrap_or_default();
    let hash = sent_hash(&mut env, &hash);
    let answer =
        ask_app(move |c| c.passkey_assertion(&to, &item, &credential, &request, hash.as_deref()));
    match answer {
        Some(answer) => text(&mut env, &answer),
        None => ptr::null_mut(),
    }
}

/// `Passkeys.create`: a passkey made in the open vault, after the person confirmed; null while
/// the vault is locked.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_create<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    origin: JString<'local>,
    request: JString<'local>,
    hash: JByteArray<'local>,
) -> jobjectArray {
    let request = string(&mut env, &request).unwrap_or_default();
    let Some(to) = caller(&mut env, &app, &signers, &origin, &request) else {
        return made(&mut env, Err(Refusal::WrongSite));
    };
    let hash = sent_hash(&mut env, &hash);
    match ask_app(move |c| c.passkey_create(&to, &request, hash.as_deref())) {
        Some(result) => made(&mut env, result),
        None => ptr::null_mut(),
    }
}

/// `Passkeys.hold`: the vault locked, opens it with the device secret and keeps the passkeys
/// that answer the request ready for a minute; their offers, or null when it doesn't open.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_hold<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    secret: JByteArray<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    origin: JString<'local>,
    request: JString<'local>,
    hash: JByteArray<'local>,
) -> jobjectArray {
    let home = PathBuf::from(string(&mut env, &home).unwrap_or_default());
    let Some(secret) = bytes(&mut env, &secret).map(Zeroizing::new) else {
        return ptr::null_mut();
    };
    let request = string(&mut env, &request).unwrap_or_default();
    let from = asker(&mut env, &app, &signers, &origin);
    let Some(to) = resolved_caller(&from, &request) else {
        return ptr::null_mut();
    };
    let now = now();
    let hash = sent_hash(&mut env, &hash);
    let Some((held, offers)) = Held::open(&home, &secret, &to, &request, hash.as_deref(), now)
    else {
        return ptr::null_mut();
    };
    let until = Instant::now() + Duration::from_secs(Held::FOR_SECONDS as u64);
    let Ok(mut kept) = HELD.lock() else {
        return ptr::null_mut();
    };
    // Arrange expiry before making an entry available. This also wipes the keys when a
    // chooser is abandoned and the provider receives no more callbacks.
    if !kept.expiring {
        if std::thread::Builder::new()
            .name("passkey-expiry".into())
            .spawn(expire_held)
            .is_err()
        {
            return ptr::null_mut();
        }
        kept.expiring = true;
    }
    kept.entries
        .retain(|(expires, _, h)| *expires > Instant::now() && h.fresh(now));
    if kept.entries.len() == MAX_HELD {
        kept.entries.remove(0);
    }
    kept.entries.push((until, from, held));
    HELD_CHANGED.notify_one();
    drop(kept);
    offered(&mut env, &offers)
}

/// `Passkeys.signHeld`: one matching request answers and is consumed.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_signHeld<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    origin: JString<'local>,
    item: JString<'local>,
    credential: JString<'local>,
    request: JString<'local>,
    hash: JByteArray<'local>,
) -> jstring {
    let request = string(&mut env, &request).unwrap_or_default();
    let from = asker(&mut env, &app, &signers, &origin);
    let Some(to) = resolved_caller(&from, &request) else {
        return ptr::null_mut();
    };
    let item = string(&mut env, &item).unwrap_or_default();
    let credential = string(&mut env, &credential).unwrap_or_default();
    let hash = sent_hash(&mut env, &hash);
    let now = now();
    let answer = HELD.lock().ok().and_then(|mut kept| {
        let at = Instant::now();
        kept.entries
            .retain(|(until, _, h)| *until > at && h.fresh(now));
        let (index, answer) =
            kept.entries
                .iter()
                .enumerate()
                .find_map(|(index, (_, approved, held))| {
                    if *approved != from {
                        return None;
                    }
                    held.assertion(&to, &item, &credential, &request, hash.as_deref(), now)
                        .map(|answer| (index, answer))
                })?;
        kept.entries.remove(index);
        HELD_CHANGED.notify_one();
        Some(answer)
    });
    match answer {
        Some(answer) => text(&mut env, &answer),
        None => ptr::null_mut(),
    }
}

/// Android asked providers to clear the credential state for the completed session.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_clearHeld(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    if let Ok(mut kept) = HELD.lock() {
        kept.entries.clear();
        HELD_CHANGED.notify_one();
    }
}

/// `Passkeys.createWithSecret`: the vault locked, opens the vault file with the device secret,
/// makes the passkey in it and saves the file.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Passkeys_createWithSecret<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    secret: JByteArray<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    origin: JString<'local>,
    request: JString<'local>,
    hash: JByteArray<'local>,
) -> jobjectArray {
    let home = PathBuf::from(string(&mut env, &home).unwrap_or_default());
    let Some(secret) = bytes(&mut env, &secret).map(Zeroizing::new) else {
        return made(&mut env, Err(Refusal::NotKept));
    };
    let request = string(&mut env, &request).unwrap_or_default();
    let Some(to) = caller(&mut env, &app, &signers, &origin, &request) else {
        return made(&mut env, Err(Refusal::WrongSite));
    };
    let hash = sent_hash(&mut env, &hash);
    let result =
        passkeys::create_with_secret(&home, &secret, &to, &request, hash.as_deref(), now());
    made(&mut env, result)
}
