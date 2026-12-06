# `apps/mobile` (vault-mobile) and `apps/mobile-android`

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


The phone app (Android first), see [docs/MOBILE.md](../../docs/MOBILE.md). `ui/app.slint` is the
phone's layout and imports the desktop's `theme.slint`, `widgets.slint` and `icons.slint`
(one design for both; `Theme.touch` sizes it for fingers). `src/controller.rs` wires it to the
vault with the same rules as the desktop (secure fields, item lock, `changed_outside`-style
save check, authenticated save read-back, clipboard cleared). Regular saves on the phone keep
rotating copies in its app folder. Removing a vault there also removes its local backups.
Pre-upgrade copies beside the vault are included in removal. The phone retries failed automatic
removals when it starts again.
`src/tests.rs` runs it headless;
`examples/phone_screens.rs` renders every screen to PNG. A change to a shared widget must
look right in both apps' screenshots. The controller's submodules are `attempts.rs` (failed
unlocks, the wait, removing the copy after 10 when chosen), `passwords.rs` (a new master
password's review, the export's floor), `syncing.rs` (sync on
the phone, updates from the server), `settings.rs` (vaults on the phone, fingerprint unlock,
import, "Check this password"), `filling.rs` (autofill and device-local quick-unlock account labels),
`apps.rs` (linked packages and explicit app opening), `attachments.rs` (files and SSH keys), `preview.rs` (previews of attached pictures, text and
PDFs), `icons.rs` (verified Android app icons, website icons from the sealed vault and local cache, and the preset
`glyph:` icons), `each_use.rs` (every use of a
secret asks the phone's check first: a fingerprint, a face or the screen lock, else the item
lock's PIN; an SSH private key asks every time, and protected detail visits and setup-key access require a fresh check; on an item whose secrets wait for the item lock, the eye or copy asks the lock first: the fingerprint's copy of its key, else its PIN or password), `sections.rs` (the item page's details,
an identity's and an SSH key's sections, the setup key and its live code, the CEP look-up, a
code linked to a login), `extra_fields.rs` (the editor's extra fields: added, renamed,
hidden, removed; a hidden one typed in the secure field), `folders.rs`, `health.rs`
(the session’s password health report and the unsaved-password check), `strength_cache.rs`
(last measured protected password strength, sealed per vault and bound to the item version),
`watch.rs` (manual and daily leak checks and their sealed per-vault results), `notifications.rs`
(opt-in category-only Android alerts), `generated.rs` (the generator's sealed history) and `passkeys.rs` (passkeys
for other apps from the open vault), `security.rs` (the security log on the phone). `prefs.rs` is the
phone's own settings file, `bio.rs` a vault's fingerprint unlock file and the item lock's fingerprint copy (`item-lock-<vault id>.json`, its own hardware key; Settings → Security → Item lock, saved by `settings.rs`), `autofill.rs` which
logins belong to the app or site asking, including SHA-256 and SHA-512 signed app addresses
from password exports.
It also handles logins saved while locked and the one-time code offered to a code's field.
The drop box removes only entries committed to stable item IDs, so a retry preserves both
committed entries and later submissions.
`asset_links.rs` checks whether a site lists an app for
its sign-ins (Digital Asset Links, kept a day or an hour),
`passkeys.rs` which passkeys answer a browser's page or an app through Android's Credential
Manager and what they answer, and
`system.rs` the `System` trait: what only Android does, implemented by the Android crate. The controller reaches the system only through
`src/platform.rs` (the platform crate, or `src/platform/web.rs` in a browser), so the same
code also runs as the web preview in `apps/mobile-web` (build: `apps/mobile-web/build.ps1`).

`apps/mobile-android` is the APK: `src/lib.rs` starts Slint's Android backend with the same
screens, `src/shell.rs` talks to the activity over JNI, `src/system.rs` is the `System` the
controller asks, `src/autofill.rs` answers autofill and `src/passkeys.rs` the passkey
provider. Its locked-vault cache binds a held key to the signed caller, challenge and
client-data hash and actively expires it. The Java side is in
`java/org/passwordvault/phone/`: `VaultActivity` (Android's `NativeActivity` plus the file
picker, "save as", Back, screenshots, updates), `AppIcons` (drawing a verified installed app's icon), `Biometrics` (the Keystore key behind the
fingerprint), `VaultAutofillService`, `AutofillActivity`, `Autofill`, `Fields` and `Place`
(autofill, the Android save prompt, same-recipient two-screen logins, and who would receive a login),
`FormScope` (the local group around a focused field when logins compete), `PasswordFields`
(credential roles and separate targets for login, generation and saving), `AutofillAccounts` (local
Keystore-encrypted account labels), `VaultCredentialService`,
`PasskeyActivity` and
`Passkeys` (passkeys through the Credential Manager, Android 14+), `PdfPreview` and `Wipe`
(previews of attached PDFs), `Updates` and `InstallReceiver` (updates), `Shield` (what every
window of the app gets: other apps' overlays hidden, accessibility tools only). `res/` holds
the launcher icon and the words and layouts of autofill and the passkey provider. Build:
`apps/mobile-android/build.ps1` (docs/MOBILE.md §7.2), which runs `check-library.ps1` (the
native library loads on Android 12 and exports the Java shell's JNI entry points) and
`check-manifest.ps1` (the built APK's manifest keeps its protections and opens nothing else).
The release runs both.
