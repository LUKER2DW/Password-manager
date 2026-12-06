# vendor/

Third-party code the workspace builds from here instead of from crates.io, each with the one
change the app needs. The root `Cargo.toml` points cargo at it (`[patch.crates-io]`) and keeps
it out of the workspace (`exclude`). Nothing else is changed in these copies: their licences
are their own (each keeps its `LICENSES/`).

## i-slint-backend-android-activity

Slint's Android backend, as published on crates.io (GPL-3.0-only, among its licences; the
app is GPL-3.0-or-later). The change, in `java/SlintAndroidJavaHelper.java`
(`onCreateInputConnection`): every text field the system keyboard serves asks it not to learn
what is typed (`EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING`, the flag Gboard's incognito
mode follows), not only the password fields. Without it the keyboard would learn the vault's
titles, usernames, notes, card numbers and recovery codes, and suggest them later in any app
(M10 S23). The secret fields already ask for a password keyboard, which learns nothing.

Slint's Java side has no way to set that flag from the app, so the change can't live in the
app's own code. A Slint update needs the copy made again, with the change:
`vendor/update-slint-android.ps1 -Version <version>` (its comment has the steps). Until then
cargo would quietly build the published crate instead of this one: `apps/mobile`'s tests fail
when the lock file doesn't take this copy, or when the copy lacks the flag.

## zxcvbn 3.1.1 (MIT)

The optimizer in `src/scoring.rs` compares floating-point guess counts. This keeps the pattern search and its logarithmic strength estimate working beyond the upstream u64 saturation point. The public integer count remains saturated for compatibility. The app bounds input length before scoring.

## keepass 0.17.0 (MIT)

The crates.io sources from archive SHA-256
`8025344cf174f72cccbac2a99640a8d1e82cf46922d57e06a45a32e49edfed16`
limit decoded database data to 64 MiB. KDBX 3 attachments compressed within the XML share
a separate 64 MiB budget. Keep these checks when updating the crate and review upstream
advisories for the pinned version.

The fixed nonce in the legacy KDBX Salsa20 inner stream comes from the file format. Each database
save generates a random protected-stream key and a separate outer IV. The app writes its KDBX
exports with ChaCha20 for the inner stream and reads older Salsa20 files.
