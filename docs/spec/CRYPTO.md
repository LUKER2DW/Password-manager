# Cryptographic Specification — v0

> Status: **draft**, not audited. Implemented by `crates/core` (file format v9); the labels
> have carried `vault-v0` since the first version and stay so. Any change that affects bytes
> on disk requires a new format version (see [VAULT_FORMAT.md](VAULT_FORMAT.md)).

## 1. Primitives

| Purpose | Primitive | Crate |
|---|---|---|
| Password hashing | Argon2id v1.3 (RFC 9106); by choice scrypt (RFC 7914) or PBKDF2-HMAC-SHA-256 (RFC 8018), §4.1 | `argon2`, `scrypt`, `pbkdf2` |
| Key derivation | HKDF-SHA-256 (RFC 5869) | `hkdf`, `sha2` |
| Authenticated encryption | XChaCha20-Poly1305 | `chacha20poly1305` |
| Checksums | SHA-256 | `sha2` |
| Randomness | OS CSPRNG | `getrandom` |
| Constant-time comparison | — | `subtle` |
| Sealing to a public key (browser drop box only, §3.5) | libsodium sealed box: X25519 + XSalsa20-Poly1305, nonce = BLAKE2b(eph_pk ‖ pk) | `crypto_box` |
| The browser extension's link only (§3.9) | ECDH P-256 to agree on its key; AES-256-GCM to seal its messages (the AEAD the browser's WebCrypto offers: XChaCha20-Poly1305 isn't there, and written in JavaScript it would be home-made) | `p256`, `aes-gcm` |
| The release manifest's signature only (§9, not part of the vault) | Ed25519 over BLAKE2b-512, in minisign's format | signed with `ed25519-dalek` and `blake2` (`tools/release`), checked with `minisign-verify` |
| Keeping the Secret Key on Windows only (§2.2.1) | RSA-2048 OAEP with SHA-256, the private key in the TPM | Windows NCrypt, Microsoft Platform Crypto Provider |
| The emergency kit's PDF files only (§3.10) | The PDF standard security handler, revision 6 (ISO 32000-2 §7.6.4): AES-256-CBC for the content, AES-128-CBC and SHA-256/384/512 in its password hash, AES-256 on one block for its permissions (what every PDF viewer reads; nothing else opens a PDF) | `aes`, `cbc`, `sha2` |

All labels below are ASCII byte strings and are used verbatim (no terminator).

Sync server requests (spec/SYNC.md §5.3) are signed with **Ed25519** (`ed25519-dalek`, strict
verification, weak keys refused); the key is per device and vault, kept in the OS credential
store, and never touches the vault's own keys.

SSH key items (format v9) may hold a key the app made for the person, written in OpenSSH's
own format by `ssh-key`: Ed25519 from `ed25519-dalek` (a 32-byte seed from the OS
randomness); ECDSA P-256 or P-384, the private scalar from the OS randomness, taken when
`p256` / `p384` accept it as a key (not zero, below the group order) and drawn again
otherwise; or RSA 4096, made by Windows' CNG (`BCryptGenerateKeyPair`, e = 65537), exported
once as a full private blob and its numbers checked by `rsa` (`from_components`: the primes
multiply to n, d inverts e) before `ssh-key` writes them, the blob wiped. It is data the vault keeps, like a
password, and plays no part in the vault's own keys. A key brought in is read and written
with RustCrypto's `ssh-key` (OpenSSH's form; PKCS#8, PKCS#1 and SEC1 through `rsa`, `p256`,
`p384` and `ed25519-dalek`). One with a passphrase is opened once with it (bcrypt-pbkdf and
the cipher OpenSSH used, at most 2000 bcrypt rounds: more is refused) and kept without it, as
other managers keep keys: the vault is its protection, and the passphrase is never stored.

Passkeys (format v10, §3.7) are ECDSA P-256 keys with SHA-256 (ES256, RFC 6979 nonces) from
`p256`, made by the app for websites. Like SSH keys, they are data the vault keeps and play no
part in the vault's own keys.

## 2. Secrets the user holds

### 2.1 Master password
- Normalized with Unicode **NFKC** before use, so the same password typed on different
  keyboards/OSes yields the same bytes. No trimming, no case folding.
- Must not be empty. Strength rules are enforced by the apps, not the format: at least 12
  characters, and one below the one-factor floor (§3.3.1) is warned about (the person may keep
  it), since a stolen Secret Key leaves it alone; a check against known breaches is offered.

### 2.2 Secret Key (128 bits)
- 16 random bytes generated on vault creation. Stored on enrolled devices and in the emergency kit.
- Text form: `S0-` + 4 groups of 7 characters (Crockford Base32, 26 data chars + 2 checksum chars),
  e.g. `S0-ABCDEFG-HJKMNPQ-RSTVWXY-Z012345`.
- Checksum: the top 10 bits of `SHA-256("vault-v0/key-checksum" ‖ "S0" ‖ key_bytes)`.
- Parsing is case-insensitive, ignores spaces and dashes, and accepts Crockford aliases
  (`O`→`0`, `I`/`L`→`1`).

### 2.2.1 Keeping the Secret Key on a device

Each device that knows the Secret Key keeps it in the OS credential store, never in the vault
file (`vault_platform::secret_store`): on Android in SharedPreferences encrypted under an
Android Keystore key; on Windows in Credential Manager, which is DPAPI underneath. DPAPI
answers any program of the same user, and a copy of the user's profile opens elsewhere with
the user's Windows password. So where the computer has a TPM the Windows device keeps the
Secret Key under a key that never leaves the chip:

```
device_key  = RSA-2048 key pair made in the TPM through NCrypt's "Microsoft Platform Crypto
              Provider": a user key (no machine-key flag), named
              "vault-secret-key-" ‖ vault_id_hex, usage decrypt only, export policy none,
              no UI policy (it never prompts)
KEK_kept    = 32 random bytes, new each time the Secret Key is kept
label       = "vault-v0/secret-key-at-rest" ‖ 0x00
wrapped_kek = RSA-OAEP(device_key, KEK_kept, hash and MGF1: SHA-256, label)
sealed      = seal(KEK_kept, secret_key (16 bytes), "vault-v0/secret-key-at-rest" ‖ vault_id_hex)
kept        = 0x01 ‖ wrapped_kek (256 bytes) ‖ sealed
```

- `vault_id_hex` is the vault id in lowercase hex, as the credential store names the vault.
- The label is short and ends with a zero byte because a TPM takes only zero-terminated OAEP
  labels, of at most its largest digest's size (`TPM2B_DATA`: 34 bytes on a TPM with SHA-256
  only; a 48-byte label was refused with `TPM_RC_SIZE` on the firmware TPM this was measured
  on). The vault is named by the device key (one per vault) and by `sealed`'s associated data.
- `kept` is stored base64 (standard alphabet, padded) as the entry `secret-key-tpm:<vault id>`.
  Encrypting uses only the public half (NCrypt does it in software); unwrapping is
  `NCryptDecrypt` in the TPM with the same label, silent. A version other than `0x01`, a
  `kept` too short, an unwrapped key that isn't 32 bytes or a `sealed` that doesn't open is an
  error (fail closed), and nothing is deleted for it.
- Keeping it: seal, wrap, write, then read the entry back and open it through the TPM; only
  when that gives the same Secret Key does it count as kept. The device key is made the first
  time (1.4–5 s on the firmware TPM it was measured on; unwrapping takes about 65 ms) and
  reused after; one that still encrypts but no longer decrypts is made anew once.
- The plain form (the `S0-` text, entry `secret-key:<vault id>`) is written only where there
  is no TPM, or the TPM can't make or use the key; Settings says it is weaker. A plain key kept
  before is moved after the vault opens with it: `kept` is written and read back as above, and
  only then is the plain entry deleted. A plain entry that holds another key is deleted before
  a new one is kept, so no moment leaves two different keys.
- Both entries found: the same key in both is that key (the plain one goes at the next
  unlock); two different keys are a conflict (an older app, which doesn't know the TPM form,
  kept one beside it), and the Secret Key is asked for. A `kept` the TPM can't open because the
  key is gone (the TPM cleared, reset by a firmware update or replaced, or turned off) leaves
  the plain one, if any, else asks for the Secret Key from the emergency kit. Once it opens the
  vault it is kept again, under a new device key.
- Entries are written with `CRED_PERSIST_LOCAL_MACHINE`, so they don't travel with a domain's
  roaming profile. Forgetting the Secret Key deletes both entries and the device key.

What this changes and what it doesn't:

- A copy of the disk, of the user's profile or of Credential Manager (with DPAPI's master keys
  and the user's password) no longer carries the Secret Key: the private key exists only as a
  blob the TPM's storage key encrypts, which opens in that chip only, and can't be exported.
- Malware running as the same Windows user while the computer is on can still ask the TPM to
  decrypt, without a prompt, as it could ask DPAPI. The gain is against taking the files away,
  not against code that runs here.

### 2.2.2 A device with no keyring, and the command's agent (the `vault` command)

A Linux server reached over SSH usually has no Secret Service to ask. The command then asks for
the Secret Key at each unlock, unless the person chose `vault remember --sealed-file`, which
keeps it in `<app dir>/keys/<vault_id_hex>.sealed` (0600 in a 0700 folder):

```
file = sealed_export::seal(passphrase, the Secret Key's printed form "S0-…")   (§3.3's layout)
```

- The passphrase is the person's own, must clear the one-factor floor (§3.3.1, with the words
  "vault", "secret", "key", "passphrase" as context) and must differ from the master password.
  §3.3's Argon2id at the standard level, a fresh salt and its associated data apply unchanged.
- Opening it gives the Secret Key, which still needs the master password (and keyfile) to open
  the vault: a thief of the disk needs the passphrase **and** the master password. A wrong
  passphrase and a damaged file look the same (`DecryptionFailed`). `vault forget` overwrites
  and deletes it.

`vault unlock` (Unix) hands an open vault to an agent process without hashing the password
again and without writing a key anywhere:

```
secret = 32 random bytes                   (Vault::new_device_secret)
sealed = Vault::seal_for_device(secret)    (§3.1's construction: KEK from the secret and the
                                            vault id, the vault key sealed under it, bound to
                                            the header's current password slot)
```

`secret ‖ len(sealed) (u32, little-endian) ‖ sealed` goes to the agent on its standard input
(a pipe); the agent opens the vault with `Vault::open_with_device`, again whenever the file
changes, and keeps `secret` and `sealed` in memory only, wiped when it ends. A changed master
password makes `sealed` stop opening (the slot it is bound to is gone), and the agent ends.

### 2.3 Recovery Key (256 bits, kits made before format v8)
- 32 random bytes, optional, printed in the emergency kit. Opens the vault on its own, so the kit
  must be stored offline and physically safe.
- Text form: `R0-` + 9 groups of 6 characters (52 data chars + 2 checksum chars), checksum as
  above with prefix `"R0"`.
- Still read: a vault that has one keeps it until a new kit is made, which replaces it with
  recovery parts (§2.4). New vaults get parts.

### 2.4 Recovery parts (3 × 128 bits, format v8)
- Three parts, A, B and C, each 16 random bytes, printed on separate pages of the emergency kit
  (part C may also be kept as a picture file). Keep them in three different places.
- **One part** reveals nothing. **Any two** bring back the Secret Key; the master password is
  still needed to open the vault. **All three** open the vault on their own, so a forgotten
  master password can be replaced.
- Text form: `A0-`, `B0-` or `C0-` + 4 groups of 7 characters (26 data chars + 2 checksum
  chars), checksum as above with the part's prefix, so a part typed with the wrong letter is
  caught.
- Changing the master password or the Secret Key keeps the parts working. A new kit (new parts)
  makes the old parts useless for the file from then on.

## 3. Key hierarchy

```
password_key = Argon2id(NFKC(password), salt = kdf.salt, m, t, p, out = 32)
KEK_password = HKDF-SHA-256(ikm  = password_key ‖ secret_key,
                            salt = vault_id,
                            info = "vault-v0/kek/password")            → 32 bytes
KEK_recovery = HKDF-SHA-256(ikm  = recovery_key,
                            salt = vault_id,
                            info = "vault-v0/kek/recovery")            → 32 bytes

vault_key    = 32 random bytes (generated when the vault is made, and again when it is
               renewed, §3.8)
subkey(p)    = HKDF-SHA-256(ikm = vault_key, salt = vault_id, info = "vault-v0/subkey/" ‖ p)
               p ∈ { "body", "item-wrap", "parts", "kit-pdf" (§3.10), "local/" ‖ purpose }
item_key     = 32 random bytes per item revision
```

The vault key does not change when the password, Secret Key, keyfile, Recovery Key or kit
changes; only the key slots that wrap it are rewritten. It changes only when it is renewed
(§3.8).

### 3.0 Keyfile (optional third factor)

```
keyfile_key  = SHA-256("vault-v0/keyfile" ‖ file bytes)      file: 16 bytes to 1 MiB
KEK_password = HKDF-SHA-256(ikm  = password_key ‖ secret_key ‖ keyfile_key,
                            salt = vault_id,
                            info = "vault-v0/kek/password+keyfile")   → 32 bytes
```

A vault that uses a keyfile has a `PasswordKeyfile` slot instead of the `Password` slot, wrapped
with this KEK. The different `info` and slot AAD keep the two derivations apart. Any file can be
a keyfile; one generated by the app is a line of text holding 256 random bits. The keyfile adds
entropy that never touches the device's credential store, so it is worth most on removable
storage. The Recovery Key still opens the vault on its own, and recovering resets the lock to
master password + (new) Secret Key. Setting or removing the keyfile rewrites the password slot,
which revokes device unlocks (§3.1).

### 3.2 Item guard key (format v6)

When the item guard checks a PIN or a separate password (VAULT_FORMAT.md §5), the secrets of
guarded items are sealed under a random 256-bit `guard_key` that is never stored unwrapped:

```
stretched = Argon2id(NFKC(secret), salt, 256 MiB, 3 passes, 4 lanes, out = 32)
KEK_guard = HKDF-SHA-256(ikm = stretched, salt = vault_id, info = "vault-v0/kek/guard")
wrapped   = seal(KEK_guard, guard_key, aad = "vault-v0/guard-key" ‖ vault_id ‖ slot)
sealed    = seal(guard_key, pad(ItemSecrets), aad = "vault-v0/item-secrets" ‖ vault_id ‖ item_id)
```

`slot` is 0x01 for the PIN or password and 0x02 for the copy wrapped by the master password
(so a forgotten PIN can be replaced). When the master password changes, that copy is rewrapped
under the new password if the guard key is in memory, and removed if it is not: kept as it
was, the old master password would still open guarded secrets. The apps open the guard with
the current master password before changing it, so the copy normally follows; once removed,
it comes back the next time the guard is set up with the master password. `sealed` sits inside the item, which is then sealed as usual (§5), so
tampering, swapping and rollback protection are unchanged; the AAD ties the secrets to their
item. The guard key leaves memory when the secrets are locked again.

**A new item needs no check.** When an item the guard covers is added while the guard key is
not in memory, it is stored like an unguarded item (sealed under the vault key, §5) and sealed
under the guard key the next time it is in memory (`Vault::seal_pending`, which the apps call
right after the guard opens; the item's revision goes up by one). Until then the apps still
ask for the guard's check before showing its secrets, but the core doesn't enforce it for
that item, which can also be changed and stays unsealed until then. Changing an item already
sealed under the guard key still needs that key.

**On one device, Windows Hello can stand in for the PIN.** The security chip signs a fixed
challenge after verifying the user (as in §3.1, with a key of its own), and

```
KEK_guard_device = HKDF-SHA-256(ikm = device_secret, salt = vault_id, info = "vault-v0/kek/guard-device")
sealed = seal(KEK_guard_device, guard_key,
              aad = "vault-v0/guard-device" ‖ vault_id ‖ SHA-256(wrapped check slot))
at_rest = seal_local("item-lock-hello", sealed)                  (vault-key subkey, §6)
```

`at_rest` is kept on the device (`item-lock-<vault id>.bin`), never in the vault file; the item
lock is opened only in an open vault, which reads it with its key. A new PIN or password
changes the check slot and so revokes it. Unlike a short PIN, this key cannot be guessed
offline: the chip holds it and limits tries. Renewing the vault key seals `at_rest` again under
the new key (`quick_unlock::renewed`; the guard key doesn't change). A file of an earlier
version (`sealed` alone) is sealed this way the next time the open vault reads it.

The browser extension's key, and how its requests are signed and sealed, are in §3.9.

This puts a second key between an unlocked vault and its most sensitive data. It does not
make a short PIN strong: with the vault key in hand, 10 000 four-digit PINs cost 10 000
Argon2id runs.

### 3.3 Export protected by a password

An export of every item (the JSON layout) sealed for carrying elsewhere. It has one factor
only, the password chosen for the file, so `seal` refuses one below the one-factor floor
(§3.3.1, `Error::WeakPassword`); the apps ask before the slow work and offer six random words
instead. `open` asks nothing: an export made before the floor still opens.

```
file      = "PMVEXP" ‖ 0x00 ‖ 0x01 ‖ header_len (u16 LE) ‖ header ‖ sealed
header    = postcard(KdfParams)            // Argon2id, standard level, fresh salt
stretched = Argon2id(NFKC(password), header)
key       = HKDF-SHA-256(ikm = stretched, salt = "vault-v0/export", info = "vault-v0/key/export")
sealed    = seal(key, pad(contents), aad = everything before `sealed`)
```

The header is checked against the Argon2id floor and ceiling (§4) before any hashing, and
is part of the associated data, so its cost can't be lowered. Contents are padded like the
vault body (§7).

The contents are every item whole (`vault_import::export_sealed`): earlier passwords,
attached files (base64) and passkeys with their private keys (the 32-byte P-256 scalar,
base64url), in keys only this app reads (`attachedFiles`, `passkeys`, `passkeyItem`). The plain
JSON export never holds files or passkey keys. Whoever opens the file can sign in with those
passkeys, so its password is all that guards them: the floor below.

### 3.3.1 The one-factor floor

A password that alone guards something offline (the protected export; a KDBX export when there
is one; what is left of a vault once its Secret Key is stolen; the item lock's password once
the vault key is) must need at least **10^14 guesses** by zxcvbn's estimate
(`vault_core::health::ONE_FACTOR_MIN_GUESSES_LOG10 = 14`, `health::holds_alone`; the export's
check adds `vault`, `export`, `vaultx` and `password` as words tried first). Below it the
export is refused; a new master password or item lock password is warned about.

Why 10^14: each guess at the export costs Argon2id at the standard level (256 MiB, 3 passes,
4 lanes). A guess moves about 3 × 256 MiB × 3 ≈ 2.3 GB through memory, so a graphics card
with 1 TB/s does at most ~430 a second; count 10^3 per card to be generous. 10^14 guesses are
then 10^11 card-seconds, about 3 200 card-years, or 3 years for a thousand cards, and at
$0.30 per card-hour about $8 million (half that for an even chance). zxcvbn's score 4
(10^10 guesses) would be about $800, and 10^12 about $80 000: not enough for a file that
holds every password. zxcvbn counts a random character as 10 guesses (it doesn't know the
alphabet), so a random password needs 15 characters or so to pass; six words from the EFF
list always do (its estimate stops at ~10^19). The generator's own defaults (24 and 20
characters, six words) pass.

### 3.1 Device unlock (Windows Hello)

A per-device wrapping of the vault key, kept **outside** the vault file
(`<app dir>/quick-unlock-<vault id>.bin`):

```
device_secret = TPM signature (RSA-2048, PKCS#1 v1.5, SHA-256 — deterministic) over
                "vault-v0/windows-hello/" ‖ vault_id_hex, released by Windows Hello
                (KeyCredentialManager, key name "vault-quick-unlock-" ‖ vault_id_hex)
KEK_device    = HKDF-SHA-256(ikm = device_secret, salt = vault_id, info = "vault-v0/kek/device")
device_unlock = seal(KEK_device, vault_key, AAD_device)
AAD_device    = "vault-v0/device" ‖ vault_id ‖ SHA-256(password slot's wrapped_vault_key)
at_rest       = seal_local("quick-unlock", device_unlock)           (vault-key subkey, §6)
```

- The file holds `at_rest`, never `device_unlock` alone: it opens only with the vault key. The
  app reads it when the vault opens (the master password, a recovery, a new vault) and keeps
  `device_unlock` in its own memory for the rest of that run (`quick_unlock::load`); Windows
  Hello opens the vault with that copy only. So Windows Hello opens a vault only after the
  master password did in the same run of the app, and the device secret together with every
  file on the disk opens nothing (U99). A file of an earlier version (`device_unlock` alone)
  is sealed this way at the next unlock, and its backup removed.

- `device_secret` is never stored; the private key never leaves the TPM and signs only after
  Windows Hello verifies the user (face, fingerprint or Windows PIN, with the TPM's
  anti-hammering). Device secrets shorter than 32 bytes are refused. On a computer without a
  TPM, Windows Hello keeps the key in software: a copy of the disk allows offline guesses of
  the Windows PIN, which `at_rest` makes worth nothing without the running app's memory. The
  app says so under the setting when it keeps the Secret Key without a chip (§2.2.1; U93).
- Binding to the password slot means **changing the master password revokes every device
  unlock** — including one made on another device, once the changed file arrives.
- Renewing the vault key (§3.8) revokes it too: `device_unlock` holds the former vault key,
  and the new password slot no longer matches its AAD. The app deletes it (Windows Hello is
  off until the person turns it on again).
- The master password session: Windows Hello opens the vault only within the session's hours
  (12 by default, 1 to 24, `quick_unlock::session_ends`) after the master password last opened
  it on this computer. The desktop's date of the last password unlock is
  device-local data sealed with the vault key (`local/last-password-unlock`, see §6), so it can't
  be moved forward without the vault key; missing or future dates count as expired. The same
  session bounds filling while locked (§3.4) and an AI agent's connection; its end, kept in the
  app's memory, locks the vault and drops what is filled while locked.
- The device secret is the TPM key's signature of a fixed challenge: the same each time, so a
  secret captured once (a prompt approved for malware) stays valid until Windows Hello is set
  up again. What it opens is only `device_unlock`, which no file holds in the clear: a program
  would also need the running app's memory (closed to other programs of the person,
  `process::protect_memory`) while that run lasts (THREAT_MODEL, "What a Windows Hello answer
  is worth").
- Where Windows Hello only verifies the person (the extension's window, every use asking, a
  fill while the vault is locked, an AI agent's request), the app signs a fresh random
  challenge (`"vault-v0/windows-hello/presence/" ‖ 32 random bytes`,
  `DeviceVerifier::verify`) and drops the signature: the answer opens nothing, and the fixed
  device secret isn't made for it.

### 3.4 Filling from the browser while the vault is locked

Kept **in the desktop app's memory only**, never on disk, per run of the app, while the setting
is on and this computer has a Windows Hello key of the vault (`vault_core::locked_fill`,
`controller/locked_fill.rs`):

```
K, K_guarded = 32 random bytes each, made in this run, kept by the key shield (§ memory:
               CryptProtectMemory), never written anywhere
stamp        = SHA-256("vault-v0/item-stamp/" ‖ item_id ‖ revision_le ‖ item record bytes)
entry        = seal(K or K_guarded, pad(password),
                    "vault-v0/locked-fill/entry/" ‖ vault_id_hex ‖ "/" ‖ item_id_hex ‖ "/" ‖ stamp)
               K_guarded for a login the item lock covers, K for the others
listed       = [(id, title, username, urls, stamp, guarded, entry)…]   (in memory)
```

- Taken from the open vault, asking nothing: when it opens, after each save, when the item
  lock opens or closes, and when it locks. Dropped when the master password session ends,
  before Windows sleeps, hibernates or signs out (memory may be written to the hibernation
  file, as for the vault's keys), when the setting or Windows Hello is turned off, and when the
  app stops. So it exists only after the vault was opened in this run.
- The locked app hands out one password per Windows Hello answer, within the master password
  session and 10 an hour. Windows Hello is asked as the person's presence (a fresh challenge,
  §3.1), only for a request a password would be given for
  (`vault_browser::locked::wants_password`: a fill on the login's own origin, a password shown
  or copied in the extension's window). Nothing typed in the browser opens anything here.
- A login behind the item lock is handed out only when the key the person passed Windows Hello
  with is one the item lock itself takes on this computer: its own key (§3.2) for a PIN or
  password, the quick unlock key for the master password. Never with less than the open vault
  asks; without such a key it is listed as waiting for the app.
- A login behind a closed item lock that encrypts can't be read by the open app: its entry
  taken earlier in the run is kept only while the login's stamp is unchanged; a login changed
  meanwhile (a sync from another device moving it to another website, say) is not fillable
  until the item lock opens here again, never filled with the old password on the new website.
- What is kept out of the browser, or kept to one browser (§3.9), archived, in the trash or a
  template, is never taken.
- Before this, the passwords were kept in a file (`browser-locked-v2-<vault id>.bin`, and
  `browser-locked-<vault id>.bin` before it) under a key wrapped by the device secret of §3.1:
  one Windows Hello answer caught for another program opened it for good. The app deletes both,
  with their backups, whenever the vault opens.
- The extension's connection key is kept a second time, DPAPI-protected
  (`browser-pairing-<vault id>.dpapi`), so the locked app can check requests.

### 3.1.1 Device unlock on a phone (fingerprint)

The same `device_unlock` (§3.1), with a device secret the phone's secure hardware keeps
instead of one it works out:

```
device_secret = 32 random bytes (Vault::new_device_secret), made when fingerprint unlock is
                turned on
hardware      = AES-256-GCM(K_keystore, device_secret)   (IV ‖ ciphertext ‖ tag)
K_keystore    = Android Keystore key "vault-unlock-" ‖ vault_id_hex (StrongBox when the phone
                has it): usable only right after a strong (Class 3) biometric check or the
                phone's screen lock (PIN, pattern or password;
                AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL, timeout 0), once per use, and
                deleted by Android when a fingerprint is added
file          = unlock-<vault id>.json next to the vault: { sealed_key: device_unlock,
                hardware, password_at }
```

- The device secret crosses to the Java side only to be sealed or after the prompt opened it,
  and is wiped there and in Rust once used.
- A key made before the screen lock was allowed (biometrics only) keeps working as it was; the
  prompt offers the screen lock only for a key that accepts it (`KeyInfo`): one made on
  Android 10 or before, the phone updated since, is biometrics only. The app installs on
  Android 12 and later.
- With the screen lock allowed, whoever knows the phone's PIN or pattern can open the vault on
  that phone during the master password session. The Keystore still rate-limits guesses, but a short PIN is
  weaker than the master password (THREAT_MODEL.md, the phone).
- `password_at` is the last verified master password unlock on the phone. Its session lasts
  1 to 24 hours as set in the device's preferences, 12 by default. An expired, missing
  or future date requires the master password again. A new master password revokes it (the AAD binds the password
  slot), and the app deletes the file and the key. So does a renewed vault key taken on the
  phone (§3.8): fingerprint unlock is off until the person turns it on again.
- Autofill's fingerprint path checks the session and opens the vault file with `device_unlock`
  for one fill, then drops it (`vault_mobile::autofill`). Passkeys held for Android's picker
  check the master password session again before signing.

The phone can retain autofill account labels across process restarts while quick unlock is
current. `autofill-accounts-<vault id>.bin` holds AES-256-GCM ciphertext with a random IV
and the vault id as associated data. Its separate Android Keystore key requires an unlocked
phone. The plaintext contains labels and matching rules, the encrypted vault's exact file
hash, and a hash of the hardware-sealed enrollment. It contains no vault key, password, or
one-time code. The service checks the hashes and quick unlock's freshness before using it.

### 3.5 Saving from the browser while the vault is locked (drop box)

Kept **outside** the vault file, per vault, in `<app dir>/browser-drop-<vault id>.bin`, made at
an unlock while the browser extension setting is on (`vault_core::drop_box`):

```
sk, pk      = X25519 key pair (sk = 32 random bytes)
T           = 32 random bytes                                     (the tag key)
sealed_key  = seal_local("browser-drop-box", sk)                 (vault-key subkey, §6)
sealed_tag  = seal_local("browser-drop-box/tag", T)
entry       = crypto_box_seal(pk, vault_id_hex ‖ pad(postcard(url, title, username, password,
                                                               saved_at)))
tag         = HMAC-SHA-256(T, "vault-v0/browser-drop-box/entry/" ‖ vault_id_hex ‖ "/" ‖ entry)
file        = "VDROP" 00 02 00 ‖ postcard(pk, sealed_key, sealed_tag, [(entry, Some(tag))…])
```

- At an unlock the desktop app opens `sk` and `T` and keeps `pk` (from `sk`, not the file)
  and `T` (under the key shield) in memory for the rest of its run. The locked app appends an
  entry for each login saved from the browser, sealed to that `pk` and tagged with that `T`:
  it asks for nothing and cannot read back what it wrote. Without an unlock in this run it
  keeps nothing (the browser hears "locked"). At most 200 entries wait. `saved_at` is the Unix
  time of the save.
- Earlier versions wrote `postcard(pk, sealed_key, [entry…])` with entries of four fields and no
  tag. Such a file is read, its entries taken as untagged, and written in the new layout with
  a new `T` at the next unlock.
- The phone does the same for logins Android's autofill saves while the vault is locked, in
  `autofill-drop-<vault id>.json` next to the vault (JSON instead of postcard, same keys and
  sealing). An app's entry also carries the app's earlier signers and, when the website its
  fields named listed the app at the save (Digital Asset Links), that site: after the unlock,
  once the site's list says so again, the app's login is offered that site's login
  (MOBILE.md). An entry without them is read as before.
- At the next unlock the app opens `sealed_key` and `sealed_tag`, then each entry (checking
  the vault id prefix). An entry whose tag verifies (constant-time) is the app's: taken in
  `saved_at` order, it adds a login, or gives the login for its site and username its password
  (the old one to the history; §3.2 for the item lock) only when `saved_at` is after that
  login's password was set, so an older entry put back changes nothing. Any other entry (no
  tag, a wrong one, no `T`) never changes a login: it is added as a login of its own unless the
  vault has that very login, and dropped when it doesn't open. Then the list is emptied (the
  app's entries waiting for the item lock stay). A key that doesn't open (another vault,
  damage) replaces the file. Entries without the right tag in a file that has `sealed_tag`,
  a `pk` in the file that isn't `sk`'s, a `sealed_tag` or `sealed_key` that doesn't open: each
  is someone else's writing, said in the security log (`DROP_FOREIGN`, §3.11) and to the
  person (an earlier version's untagged entries are not).
- A renewed vault key (§3.8) seals `sealed_key` again; `sk` and `pk` stay, so the entries
  waiting still open.
- A program running as the user can write the file, but without `T` (sealed with the vault
  key, and in the app's memory closed to other programs) its entries change no login, and a
  `pk` it puts in the file is never sealed to. It can still delete the file. The phone's
  file has no tag yet: Android keeps other apps out of the app's own storage.

### 3.6 Recovery parts (format v8)

```
kit_id        = 16 random bytes per kit (public, in the header)
KEK_parts     = HKDF-SHA-256(ikm  = A ‖ B ‖ C,
                             salt = vault_id,
                             info = "vault-v0/kek/parts" ‖ kit_id)             → 32 bytes
KEK_pair(XY)  = HKDF-SHA-256(ikm  = X ‖ Y,                 XY ∈ { AB, AC, BC }
                             salt = vault_id,
                             info = "vault-v0/kek/parts-pair/" ‖ "XY" ‖ kit_id)
pair_key      = 32 random bytes per kit
K_secret_key  = HKDF-SHA-256(ikm = pair_key, salt = vault_id,
                             info = "vault-v0/key/parts-secret-key" ‖ kit_id)

parts.vault_key  = seal(KEK_parts, vault_key)
parts.pairs[i]   = seal(KEK_pair(XY_i), pair_key)          i = 0 AB, 1 AC, 2 BC
parts.pair_key   = seal(subkey("parts"), pair_key)
parts.secret_key = seal(K_secret_key, secret_key)
```

- No Argon2: each pair has 256 random bits, all three 384. One part leaves 128 unknown bits
  before anything opens, two parts leave 128 before the vault key opens: the same margin as
  the Secret Key itself.
- Two parts open `pair_key` and with it the Secret Key; then the master password opens the
  vault as usual, which also checks the header (it is the body's AAD). `pair_key` stays
  sealed under the vault key, so when the Secret Key changes the vault seals the new one
  again without the parts. The master password is not stored anywhere.
- A new kit draws a new `kit_id` and `pair_key`, so nothing the old parts open is left in the
  file. The vault key itself is not changed: an old copy of the file still opens with that
  copy's parts (as with a changed master password), and the vault key it gives opens every
  newer copy too. Renewing the vault key (§3.8) is what ends that.
- After recovery with two or three parts, the apps keep a usable recovery slot until the
  device can read back the Secret Key. They then retire or replace the slot in a conditional
  write and offer a new kit. The CLI keeps the old parts usable when two parts are used on a
  device without a keyring. A vault without the slot is a valid v8 file.
- Not added: a word chosen or drawn per part, needed with it. Read with its part, a short
  word adds at most a few bits that the slot's quick HKDF opens offline in moments; kept in
  memory, it is one more thing to forget, in the one place meant for when memory fails. The
  parts' 128 bits each and the kit kept apart from the devices are the protection.
- Only HKDF-SHA-256 and the AEAD of §5; there is no secret sharing scheme to get wrong.


### 3.7 Passkeys (format v10)

A passkey is a WebAuthn credential kept in a login (VAULT_FORMAT.md §4), made and used by the
app for the browser extension. Only primitives from audited crates are used: ECDSA over
P-256 with SHA-256 (ES256, COSE algorithm −7) from RustCrypto's `p256` crate, with nonces
derived deterministically (RFC 6979), and SHA-256.

- **Making one.** The private key is a uniformly random scalar from the OS generator (a 32-byte
  string is drawn again in the rare case it is not a valid scalar); the credential id is 16
  random bytes. The site gets the public key as a COSE_Key (kty EC2, crv P-256, x, y, in
  CTAP2 canonical order) inside the attested credential data, and a `none` attestation (no
  attestation statement, AAGUID all zeros).
- **Authenticator data** (WebAuthn §6.1): SHA-256 of the RP id, the flags user present (UP),
  user verified (UV), backup eligible (BE) and backed up (BS) (plus AT when made), and a sign
  counter of 0. There is no counter: the same passkey is in every synced copy of the vault,
  and 0 tells the site that the authenticator keeps none. UV is set only when the person was
  verified for this very request: Windows Hello, or the item lock's PIN or password (for a
  login the lock covers, opening it for the request counts), on the phone the fingerprint or
  the phone's lock, which Android asks for before any passkey answers. An open vault alone is
  not verification. The site's `userVerification` decides when to ask: `required` and
  `preferred` (also when missing or unknown) verify when there is a way to; `discouraged`
  never asks. With no way here (no Windows Hello, no PIN or password item lock), `preferred`
  answers with UV clear and `required` is left to the browser's own handler. UP means the
  person chose it in the extension's own window.
- **Signing in.** The signature is ES256 over `authenticatorData || SHA-256(clientDataJSON)`,
  DER-encoded. The client data (`type`, `challenge`, `origin`, `crossOrigin: false`) is
  written by the app from the page's origin as the browser reports it and the site's
  challenge, never taken from the page.
- **Which site.** A page may make or use passkeys only for its own host or a domain its host
  is under that is not a public suffix (the Public Suffix List compiled into the app), never
  for an IP address, and only on HTTPS in the top frame (`vault_browser::origin::passkey_site`).
- **At rest.** The private key is item data: encrypted with the item key, and sealed under the
  item guard key with the item's other secrets when the guard covers the item (§3.2).

### 3.8 Renewing the vault key

A new master password, Secret Key, keyfile or kit rewrites only the slots (§3): the vault key
stays. So whoever opened one copy of the file (a stolen copy with its factors, an old kit, a
backup) holds the key to every copy written after it. Renewing draws a new vault key, so that
from then on newer copies are out of that key's reach (`Vault::renew_key`). There is no new
format version: a renewed file is an ordinary file of the current version.

**What the person gives.** The master password, typed again, with the Secret Key and (when the
vault has a `PasswordKeyfile` slot) the keyfile this device holds. They must open the current
password slot, and the key it opens must be the vault key in memory; otherwise the renewal
fails with `DecryptionFailed` (`KeyfileRequired` without the keyfile) and nothing changes. A
typo never becomes the master password. The master password itself stays.

**What is generated.**

```
vault_key'   = 32 random bytes
secret_key'  = a new Secret Key (§2.2)
A', B', C'   = new recovery parts (§2.4), with a new kit_id' and pair_key' (§3.6)
kdf'         = the same method and cost as kdf, with a new random salt
```

**What is wrapped again.** Every item record keeps its id, revision and sealed `data`; only its
wrapped item key changes:

```
item_key     = open(subkey(vault_key,  "item-wrap"), wrapped_key, AAD_item_key)
wrapped_key' = seal(subkey(vault_key', "item-wrap"), item_key,    AAD_item_key)
AAD_item_key = "vault-v0/item-key" ‖ vault_id ‖ item_id        (unchanged, §6)
```

Item keys are not drawn again. An item's `data` is the same bytes, so its record digest
(§6.1) and lineage stay the same and other devices see no item change. Whoever held the former
vault key gains nothing from that: an unchanged item is the version already in the older copy,
and the body around it is sealed under the new key. An item saved after the renewal gets a new
item key (§3), wrapped under `vault_key'`.

**The header after.**

- `kdf = kdf'`.
- `slots` holds one slot only: the password slot, `seal(KEK_password, vault_key')` with
  `KEK_password` worked out from the master password, `secret_key'`, the keyfile when the vault
  needs one, and `kdf'` (kind `Password` or `PasswordKeyfile`, AAD as in §6). A `Recovery`
  slot from a kit made before format v8 is dropped.
- `parts` is the new kit (§3.6 with `A'`, `B'`, `C'`, `kit_id'`, `pair_key'`, sealing
  `vault_key'` and `secret_key'`). The former kit's slot is gone.
- `unlock_revision` goes up by one (SYNC.md §4.5).

The body is sealed under `subkey(vault_key', "body")` from the next write on, with the new
header bytes as its AAD.

**What stays.** The item guard key (§3.2): it is wrapped by the PIN, the password, Windows Hello
or the master password, never by the vault key, so the item lock keeps working, and guarded
secrets stay sealed under it. The drop box's `sk` and `pk` (§3.5). The vault id.

**Unlock id.** A name for what opens a copy, read from its public header without any key
(`Vault::inspect`, `VaultInfo::unlock_id`). Sync uses it to tell a copy still under a former
key from one under a key renewed elsewhere (SYNC.md §4.7):

```
unlock_id = SHA-256( "vault-v0/unlock-id"
                   ‖ vault_id                                   (16 bytes)
                   ‖ for each slot, in header order:
                         kind (1 byte: 0x01 Password, 0x02 Recovery, 0x03 PasswordKeyfile)
                       ‖ len(wrapped_vault_key) (u64 LE)
                       ‖ wrapped_vault_key
                   ‖ if the header has parts:
                         kit_id (16 bytes) ‖ parts.vault_key (the sealed vault key, no length) )[..16]
```

It digests public bytes only, so it says nothing the header doesn't. It changes with every
change to the slots or the kit (a new master password too), not only with a renewal; a device
records the ones it stopped using only when it renews or takes a renewed key.

**Device-local data.** What a device sealed outside the file with `seal_local` under the former
key (§6: the generator's history, the extension's connection key, the website icon cache, the
leak watch, the drop box's `sealed_key`, the item lock's Windows Hello file `at_rest` of §3.2)
is opened once with the former key (`FormerKey::open_local`, the
same `subkey("local/" ‖ purpose)` and AAD) and sealed again under `vault_key'`
(`Vault::reseal_local`). A file's `.bak`, still under the former key, is deleted. The date of
the last password unlock is written anew. Then the former key is dropped and wiped
(`FormerKey` zeroizes on drop). Device unlocks (§3.1, §3.1.1) can't be sealed again without the
person: they are deleted. The `vault` command seals the desktop app's whole-file ones again
too (the item lock's Windows Hello file among them), deletes what earlier versions kept for
filling while locked, and refuses to renew or take a key while the app keeps a drop box for
the vault (a file only the app reads): that is renewed from the app. What is filled while
locked lives in the app's memory under keys of its own run (§3.4), not under the vault key.

**Writing it.** The renewed file is written only over the bytes read before (AGENTS.md §4.1,
rule 7), and kept only together with `secret_key'` in the OS credential store. When storing the
key fails, the file is put back and `Vault::put_back_key` restores the vault in memory, former
key and all. The new kit is shown once, to be printed.

**What it protects, and what it can't.**

- After a renewal, the former factors, the former kit (and an older Recovery Key) and the vault
  key of any older copy open no copy written from then on.
- An older copy still opens itself with its own factors and kit: a backup, a stolen copy, a
  server's or folder's old copies, and the `.bak` written next to the file by the renewal's own
  save (it holds the copy from before, until the next save replaces it). What was in it is
  as exposed as before.
- Data an attacker already decrypted is not taken back. A password read from an older copy
  must be changed on its website.
- Devices that haven't taken the new key yet keep writing their copies under the former key
  (SYNC.md §4.7). Until each one does, its copy is readable with the former key.
- It does nothing against someone who can still read this device (malware): the new Secret Key
  is kept on it, and the master password is typed there.
- Other devices take the new key with the master password and `secret_key'`
  (`Vault::adopt_key`, SYNC.md §4.7): their item keys are wrapped again the same way and the
  renewed header is taken as it is.

### 3.9 The browser extension's link (not part of the vault file)

The extension and the app share a 256-bit connection key `K`, agreed when the person connects
the extension (`crates/browser/src/pairing.rs`, `apps/extension/link.js`):

1. The extension makes an ephemeral P-256 key pair (the private half a non-extractable
   WebCrypto key) and sends `commit = SHA-256("vault-browser/pairing-commit" ‖ E)`, `E` its
   public key as an uncompressed SEC1 point (65 bytes), with its version
   (`{"type":"pair","commit":hex,"version":"0.4.8"}`, its manifest's). The app goes on only
   for a version of `MIN_EXTENSION_VERSION` or later (`crates/browser/src/protocol.rs`), and
   answers anything else plain `{"type":"error","code":"outdated_extension","minimum":…}`.
2. The app makes an ephemeral key pair and answers its public key `A`.
3. The extension sends `E`. The app accepts it only if it matches `commit`. If the offer
   includes `browser_names: true`, the extension may also send a browser label in `pair_key`.
   The label is displayed for the person comparing the code and identifies no principal.
4. Both compute
   ```
   K    = HKDF-SHA-256(ikm = ECDH(E, A) x-coordinate, salt = E ‖ A, info = "vault-browser/pairing")
   code = 8 characters of "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789" (56, without
          I l 1 O o 0): the bytes of SHA-256("vault-browser/pairing-code" ‖ E ‖ A ‖ i) for
          i = 0, 1, … (one byte), each byte below 224 taken as byte mod 56, the others skipped;
          shown as two groups of four
   ```
   The extension and the app both show the code; the person connects in the app with the
   master password only when the two are the same.

A program in between must run one exchange with each side and can't make the two codes agree
by choosing its keys: the commitment makes it answer the extension before it knows `E`, and
commit towards the app before it knows `A` (the same reason Bluetooth's numeric comparison
commits first). Each attempt has one chance in 56^8 (about 10^14), in front of the person.

An extension older than this asked without a commitment and was handed a random `K`, which
travelled through whatever was between the browser and the app. Such a request (`{"type":
"pair"}` alone), and one that names no version or an older one, is refused
(`outdated_extension`); the app hands out no key.

From `K`, by one block of HKDF-SHA-256-Expand (`HMAC-SHA-256(K, info ‖ 0x01)`; `K` is 32 uniform
bytes, so there is no extract step, RFC 5869 §3.3):

```
K_req = HKDF-Expand(K, info = "vault-browser/requests", L = 32)
K_ans = HKDF-Expand(K, info = "vault-browser/answers",  L = 32)
```

A request is `{"type":"sealed","counter":c,"data":base64(n ‖ ciphertext ‖ tag)}` with
`AES-256-GCM(K_req, nonce n (12 random bytes), request text, aad = "vault-browser/request" ‖ c
(8 bytes LE))`, the request text being `{"version":"0.4.8","request":{…}}`: the request and the
extension's version. A request whose version is below `MIN_EXTENSION_VERSION`, or that names
none (a bare request), is answered sealed `{"type":"error","code":"outdated_extension",
"minimum":…,"extension_version":…}` (the version of the extension the app carries) and
nothing else; `c` is the sender's clock in milliseconds × 1000 plus a random part below 1000,
accepted once and only within two minutes of the app's clock. Its answer is
`{"type":"sealed","data":base64(m ‖ ciphertext ‖ tag)}` with `AES-256-GCM(K_ans, nonce m (12
random bytes), answer text, aad = "vault-browser/answer" ‖ c ‖ n)`: bound to that request. Only
"not connected", "not running", "not understood" and a too old extension's request to connect
travel plain. Nonces are random, never the
counter (the app's record of counters seen starts empty at every start); at a few requests per
minute, random 96-bit nonces stay far from GCM's limits.

An extension older than sealed requests sent `{"type":"signed","counter":c,"body":…,"mac":…}`
(`mac = HMAC-SHA-256(K, c (8 bytes LE) ‖ body)`) and got plain answers: such a message is now
answered plain `outdated_extension`, its MAC not even checked.

A pairing is named by `pairing id = SHA-256("vault-browser/pairing-id" ‖ K)[..8]`: not a key,
and nothing is derived from it. A folder kept to one browser (format v11,
`FolderBrowser::Only`) stores it in the vault, so only the extension holding that `K` reaches
the folder's items; a pairing made again has another id.

The app keeps up to 16 connection keys for each vault on this computer. The list is sealed
with the vault (`subkey("local/browser-pairing")`, §6), with a DPAPI copy for requests while
locked (§3.4). The list starts with `VBP1` and the 32 ASCII hex digits of the vault ID, then
one record per connection containing a one-byte browser label and the 32-byte `K`. A legacy
32-byte key can still be read and keeps its pairing ID. When a connection is revoked, the
app removes the locked copy before saving the new list and then rebuilds the copy.

The app opens sealed requests only with keys belonging to the active vault. An authenticated
`status` gives its `vault_id`. Plain status reveals only whether the vault is locked. The
extension keeps one confirmed non-extractable WebCrypto key per vault ID and a separate key
waiting for approval. IndexedDB persists those objects in the extension's origin. WebCrypto
refuses to export the key bytes. Protection of the serialized object on disk depends on the
browser. The desktop's locked copy uses DPAPI in the signed-in user's context. [Threat model](../THREAT_MODEL.md)

### 3.10 The emergency kit's PDF files (not part of the vault file)

The app protects PDF files that hold kit keys with a password: "Save as PDF"
(the Secret Key's page), the separate recovery-part PDFs, `vault kit --pdf`, and the temporary
file used by the external viewer fallback. Windows printing renders the PDF in memory and
sends the page images to the Windows print queue. A saved PDF may sit on the computer for a while; the
password means that a copy of it (taken by malware, synced by a folder, left in Downloads),
or the file opened by someone while the person is away from the computer, shows nothing. The
paper is the kit: the password is not printed on it, and it is not meant for recovering. A
kit of empty boxes, to be filled in by hand, holds no key and is not protected.

**The password** is derived, never stored, so the vault file doesn't change and the kit page
shows the same one again whenever the vault is open (behind the item lock when one is in use,
like the keys). A random password for each file was considered: it would be shown once, at
the moment the file is made, and a file printed later would need its own note; one password
for the kit is simpler and is no weaker against a copy of the file.

```
K_pdf    = subkey("kit-pdf")                                  (§3, from the vault key)
kit      = 0x01 ‖ kit_id                    when the vault has recovery parts (§3.6)
           0x00                             when it has none
stream   = HKDF-SHA-256(ikm  = K_pdf ‖ secret_key,           (32 + 16 bytes)
                        salt = vault_id,
                        info = "vault-v0/kit-pdf/password" ‖ kit)   (L up to 8160 bytes)
words    = read stream as big-endian two-byte draws; a draw d < 62208 (= 8 × 7776) gives the
           word at d mod 7776 of the EFF large list (the generator's, compiled in), a higher
           one is skipped; the first four words taken
password = the four words, in small letters, separated by single spaces
```

- The first 64 bytes of the stream give four words except about once in 2^112; the code then
  reads on (HKDF's output for a longer L starts with the same bytes), so the answer never
  depends on how much was read.
- Bound to the kit: a new Secret Key (a recovery, a renewal), new recovery parts (a new
  `kit_id`) or a renewed vault key give a new password. A file made before keeps the one it
  was made with. Every file of one kit has the same password.
- The parts themselves are not an input: they aren't stored, so a password made from them
  could never be shown again. `kit_id` names them in the header.
- Four words, about 51.7 bits, because the owner asked for a password simple enough to type in
  a PDF viewer. The PDF's own hash (Algorithm 2.B, below) is quick and needs no memory, so
  this is the weak point of the file: about 2^51.7 guesses, each a few thousand AES blocks
  and a SHA-2 run. Enough against a copy taken in bulk or a glance at the screen; not against
  someone who sets a large GPU farm on one file for a long time. A person's own choice would
  be far weaker, which is why it is drawn, not chosen.
- It tells nothing about the vault key (HKDF is one-way), and whoever reads it learns nothing
  the file it opens wouldn't tell them.

**The file** uses the PDF standard security handler as ISO 32000-2:2020 §7.6.4 specifies it,
revision 6, written by hand like the rest of the file (`vault_platform::kit_pdf`) with
RustCrypto's `aes`, `cbc` and `sha2`. Every current viewer reads it (the browsers' own,
Acrobat, pdf.js, qpdf).

```
file_key = 32 random bytes                       uvs, uks, ovs, oks: 8 random bytes each
U        = H(user, uvs, "") ‖ uvs ‖ uks                                       (Algorithm 8)
UE       = AES-256-CBC(key = H(user, uks, ""), IV = 16 zero bytes, file_key), no padding
O        = H(owner, ovs, U) ‖ ovs ‖ oks                                       (Algorithm 9)
OE       = AES-256-CBC(key = H(owner, oks, U), IV = 16 zero bytes, file_key), no padding
Perms    = AES-256(file_key) of one block:                                  (Algorithm 10)
           P as 8 bytes LE (upper 32 bits set) ‖ "T" ‖ "adb" ‖ 4 random bytes
stream   = IV ‖ AES-256-CBC(file_key, IV, content with PKCS#7 padding)  IV: 16 random bytes,
                                                                        new for each stream
H(pw, salt, u)                                                            (Algorithm 2.B)
         K = SHA-256(pw ‖ salt ‖ u); then rounds 0, 1, 2, …:
           E = AES-128-CBC(key = K[0..16], IV = K[16..32], (pw ‖ K ‖ u) repeated 64 times)
           K = SHA-256(E), SHA-384(E) or SHA-512(E) as E[0..16], a big-endian number, mod 3
               is 0, 1 or 2
         after a round, with n rounds done: stop when n ≥ 64 and E's last byte ≤ n − 32
         H = K[0..32]
```

- `user` is the password as shown (its words with their spaces) and `owner` the same letters
  without the spaces. Either one opens the file (a viewer tries both, Algorithm 2.A), so it
  doesn't matter whether the person types the spaces. Both are ASCII, which SASLprep leaves as
  it is, far under the 127-byte limit.
- The encrypt dictionary: `/Filter /Standard /V 5 /R 6 /Length 256`, one crypt filter
  `/StdCF` (`/CFM /AESV3 /AuthEvent /DocOpen /Length 32`) for streams and strings (`/StmF`,
  `/StrF`), and the five values above. The file has no strings outside its content streams
  except in that dictionary and the trailer's `/ID` (16 random bytes, twice), which are never
  encrypted: everything the kit prints (keys, QR codes, words) is in the content streams. The
  header says `%PDF-1.7`, with `/Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >>
  >>` in the catalog, where revision 6 was published before PDF 2.0.
- Permissions `P = −1324`: bits 3, 5, 10 and 12 set (print, copy, accessibility, high-quality
  print), 4, 6, 9 and 11 clear (no changes, notes, forms or reassembly). A viewer applies them
  once it has opened the file, so they protect nothing and promise nothing. Copying is allowed
  because it is how a key goes from the file into the app. The owner spelling opens the file
  with every permission.
- The file key is not derived from the password: the password unwraps it (UE, OE). All the
  randomness is the OS generator's.
- AES-CBC checks no integrity: a damaged or altered file shows wrong text or doesn't open. The
  keys on it carry their own checksums (§2.2, §2.4), so a key typed from a damaged file is
  refused, never taken.

**What it stops, and what it doesn't** (THREAT_MODEL.md): a copy of a kit's PDF, or the file
opened by someone else at the computer, shows nothing without the password. Someone who has
both reads it, as they would read the paper kit. While the kit page shows the password (on
request, for 15 seconds) a program that reads the screen sees it, as it would see the keys,
and one that reads the open vault's memory could derive it.

### 3.11 The security log (not part of the vault file)

Kept **outside** the vault file and never synced, per vault and per device: on the desktop in
`<app dir>/security-log-<vault id>.bin`, on the phone next to its vaults
(`vault_platform::security_log`). It is the drop box's construction (§3.5) with a key pair of
its own:

```
sk, pk      = X25519 key pair (sk = 32 random bytes), made at the first unlock
sealed_key  = seal_local("security-log", sk)                     (vault-key subkey, §6)
entry       = crypto_box_seal(pk, vault_id_hex ‖ pad(postcard(at, kind, site, title, detail,
                                                           place)))
file        = postcard(version = 1, pk, sealed_key, [entry…])
```

- Each entry is written with `pk` alone, so the locked app can write one (a failed unlock, a
  fill while locked) and cannot read the log back; reading needs the open vault (`sk` from
  `sealed_key`, then each entry with its vault id prefix checked). Entries are padded like
  items (256-byte steps) and their texts cut to 200 characters.
- `place` says where it was done: the device's name and its address on the local network (the
  address a UDP socket pointed at a documentation address picks; nothing is sent), filled in
  as the entry is written. Entries written before it (without `place`) end where it would
  start, so they never read as the current layout; they are read with it empty.
- Entries older than 14 days are dropped at the next unlock (only the open vault reads their
  dates), and at most 500 are kept: the oldest go first. Each write replaces the file
  atomically and removes the `.bak` copy, so what was dropped or cleared stays gone.
- At each unlock the file is checked: a file that doesn't parse, a `sealed_key` that doesn't
  open with this vault, or a `pk` that isn't `sk`'s (swapped by someone, so what was written
  since was sealed to their key) is set aside as `….bin.unreadable` and a new key pair starts
  a new log whose first entry says why. An entry that doesn't open is shown as such.
- Clearing makes a new key pair and a log holding one entry saying when.
- A renewed vault key (§3.8) seals `sealed_key` again; `sk` and `pk` stay.
- `pk` isn't authenticated while locked, as for the drop box: anyone who can write the file can
  add entries or swap the key; the log is a way to notice, not evidence (THREAT_MODEL.md §3).
### 3.12 Export as a KeePass database (not part of the vault file)

`vault_import::export_kdbx` writes the vault as a KDBX 4.1 database for KeePass and the apps
that read its files. No cryptography is written here: the `keepass` crate (the one the KDBX
importer reads with) makes the file with the format's own primitives, and the choices are:

| Part | Choice |
|---|---|
| Composite key | SHA-256 of SHA-256(password) and, when chosen, the keyfile as KeePass hashes it (any file) |
| Key derivation | Argon2id v1.3, 256 MiB, 3 passes, 4 lanes (the vault's standard level, §4), fresh 32-byte salt |
| File cipher | ChaCha20 (RFC 8439), fresh nonce; header and blocks authenticated with HMAC-SHA-256 |
| Protected values (passwords, hidden fields, the `otp` link, passkey keys, attached files) | ChaCha20 inner stream |
| Compression | GZip |

The desktop asks for at least 12 characters, as for §3.3. A passkey's private key goes in as
KeePassXC keeps it (PKCS#8 PEM in the protected field `KPEX_PASSKEY_PRIVATE_KEY_PEM`), so
whoever opens the database can sign in with it, as with §3.3. KeePassXC 2.7 opens such a
file (checked with `keepassxc-cli`: entries, `otp`, attachments, passkeys, the cipher and
KDF above), and the app's importer refuses a database asking for more than 2 GiB, 1000 passes
or 64 lanes before any work.

The Credential Exchange Format export (`vault_import::export_cxf`) is not encrypted: it is the
JSON one manager hands another (CXF 1.0, FIDO Alliance Proposed Standard of 14 August 2025),
and it carries passkeys' private keys as PKCS#8 DER, as the format requires. The export dialog
counts them as readable by anyone with the file.
### 3.13 Hardware key (designed, M10 F6; the format carries it from a later version)

> Status: **design**. The device side (asking a key, the derivation below) is in the code
> (`vault_platform::hardware_key`, `vault_core::keys::hardware_factor_kek`); the header's
> fields are not written yet: they come with a format version of their own (§5.1 of
> AGENTS.md), so nothing on disk changes until then.

A hardware security key is a fourth factor, beside the master password, the Secret Key and
the keyfile: the vault opens only when the key answers, with a touch. It answers through
FIDO2's **`hmac-secret`** extension (CTAP 2.1 §12.5; WebAuthn's `prf` is the same thing in a
browser): the key holds a secret of its own, per credential, that never leaves it, and returns
HMAC-SHA-256(that secret, salt) for a salt the app hands it, only after a touch (user
presence), with its PIN where the key asks for one (user verification).

**Why `hmac-secret` and not the OTP applet's HMAC-SHA1 challenge-response.** Both give a
fixed answer for a fixed question, which is what a key slot needs. `hmac-secret`:
- works with any FIDO2 key (YubiKey 5, Solo, Nitrokey 3, Feitian, Token2 and others), not only
  keys with Yubico's OTP applet;
- always asks for a touch, and can ask for the key's PIN; the OTP slot answers without a
  touch unless it was set up so, and a program of the person's could ask it silently;
- is reached on Windows through Windows' own WebAuthn API (`webauthn.dll`), which needs no
  administrator and shows Windows' own prompt. Since Windows 10 1903 a program without
  administrator rights can't talk to a FIDO key over USB HID at all; the OTP applet is a
  different HID interface that it can still reach, but only through a library of HID calls
  of our own (no maintained crate covers it on Windows without libusb).
- is what the phones offer too (Android's Credential Manager and iOS pass `prf` through), so
  one design serves every app.

The cost: the answer is bound to a credential made for this vault, so a key is *enrolled*
(one touch, `makeCredential` with `hmac-secret: true`), and its credential id is kept in the
header. Windows' API passes an `hmac-secret` salt to the key only from its version 3 on
(`WebAuthNGetApiVersionNumber`, `pHmacSecretSaltValues` in the assertion's options); the app
reads the version first and says when this Windows can't use a hardware key. (Which Windows
releases carry version 3 is to be confirmed with a real key before this ships; a Windows 10
22H2 computer reports version 2, so there the hardware key is refused, and the phone or a
newer Windows is needed.)

**Derivation.** Each enrolled key *i* has a credential id `cred_i` (at most 1023 bytes) and a
random 32-byte salt `salt_i` in the header. The vault has one random 32-byte
`hardware_factor`, the same whichever key answers:

```
answer_i         = hmac-secret(cred_i, salt = salt_i)                    32 bytes, from the key
wrap_i           = HKDF-SHA-256(ikm = answer_i, salt = vault_id,
                                info = "vault-v0/hardware-key/wrap")     → 32 bytes
hardware_slot_i  = seal(wrap_i, hardware_factor,
                        AAD = "vault-v0/hardware-key" ‖ vault_id ‖ SHA-256(cred_i))
hardware_factor_key = HKDF-SHA-256(ikm = hardware_factor, salt = vault_id,
                                   info = "vault-v0/hardware-key/factor") → 32 bytes
KEK_password     = HKDF-SHA-256(ikm  = password_key ‖ secret_key [‖ keyfile_key]
                                       ‖ hardware_factor_key,
                                salt = vault_id,
                                info = "vault-v0/kek/password+hardware-key"
                                     | "vault-v0/kek/password+keyfile+hardware-key")
```

- Only the existing primitives: HKDF-SHA-256 and the key-committing AEAD (§5). The key's
  answer is used as HKDF input keying material only.
- **More than one key** (a spare, kept elsewhere): each wraps the same `hardware_factor`, so
  any one of them opens the vault, and adding a spare while the vault is open needs no other
  key (the open vault keeps `hardware_factor` sealed under `subkey("hardware-factor")` in the
  header's body, so it is known while open and never without the vault key). Removing a key
  deletes its slot; removing the last one, or one the person thinks was copied, draws a new
  `hardware_factor` and rewrites the password slot and every remaining key's slot.
- The salt is fixed per key (a slot must open the same way every time), and is not secret.
  `answer_i` is: anyone who once has the key in hand, with its PIN if it has one, can read
  it, as anyone who once has a keyfile can copy it. Rewriting the slots with new salts on each
  password change limits how long such a read stays useful.
- A different `info` and slot kind keep the derivation apart from the keyfile's (§3.0); the
  slot's AAD binds it to this vault and to this credential.
- **Recovery** is unchanged: the recovery parts (or the Recovery Key of an older kit) open the
  vault without the hardware key, and recovering resets the lock to master password and (new)
  Secret Key, as with a keyfile. A lost key is never a lost vault.
- **Device unlock** (§3.1) stays bound to the password slot: setting or removing a hardware key
  rewrites that slot, which revokes every Windows Hello and fingerprint unlock, as the keyfile
  does.
- The CLI and the phone read the same slots; a device that can't reach a key opens such a
  vault only with the recovery parts.

**What the header must carry** (the format version that brings it): a slot kind
`PasswordHardwareKey` and `PasswordKeyfileHardwareKey` beside `Password` and
`PasswordKeyfile`; a list of enrolled keys, each `{ credential id (≤ 1023 bytes), salt (32
bytes), name (the person's, ≤ 64 characters), relying party id ("vault.local"), whether the
key asked for its PIN, sealed hardware_slot }`, at most 8; and `hardware_factor` sealed under
`subkey("hardware-factor")`. A reader that finds a hardware-key slot kind it doesn't know
refuses the file (fail closed, §4.1 rule 9).

**What it stops, and what it doesn't** (THREAT_MODEL.md §3): a keylogger with the master
password, together with the Secret Key taken from this computer, still can't open a copy of
the vault elsewhere without the key in hand and a touch. Malware running while the vault is
open has the vault key all the same; malware that asks the key while the person touches it
for something else gets one answer, which is why the app asks only when the person unlocks
and Windows' prompt names the app.

## 4. Argon2id parameters

| | memory (KiB) | iterations | parallelism |
|---|---|---|---|
| **Floor** (rejected below) | 65 536 (64 MiB) | 2 | 1 |
| **Ceiling** (rejected above) | 4 194 304 (4 GiB) | 64 | 16 |
| **Default (desktop)** | 262 144 (256 MiB) | 3 | 4 |

- The floor stops downgrade attacks (a tampered header cannot make cracking cheap); the
  ceiling stops memory-exhaustion attacks through a crafted file.
- The user can pick a level (`KdfStrength`); all use 4 lanes and stay inside the limits above.
  Changing it rewrites only the password slot (fresh salt), after the current master password
  is checked against the file; the new file is opened once in memory before it is written.

  | Level | memory | iterations |
  |---|---|---|
  | Light | 64 MiB | 3 |
  | Standard (default) | 256 MiB | 3 |
  | Strong | 512 MiB | 4 |
  | Maximum | 1 GiB | 5 |

- `salt` is 32 random bytes, regenerated whenever the password slot is rewritten.

### 4.1 Other password hashing methods (format v6)

Argon2id is the default and the recommendation. The header may instead name one of two older
methods, for people who must follow a rule that names them; clients warn that both are weaker.
`password_key` in §3 is then that method's 32-byte output over the same NFKC password and
32-byte salt; everything after it is unchanged.

| Method | Parameters | Floor | Ceiling |
|---|---|---|---|
| scrypt | N = 2^`log_n`, r = 8, `p` | `log_n` 17 (128 MiB), p 1 | `log_n` 22 (4 GiB), p 16 |
| PBKDF2-HMAC-SHA-256 | `iterations` | 600 000 | 100 000 000 |

| Level | scrypt | PBKDF2 |
|---|---|---|
| Light | 2^17 | 600 000 |
| Standard | 2^18 | 1 200 000 |
| Strong | 2^19 | 2 400 000 |
| Maximum | 2^20 | 5 000 000 |

scrypt is memory-hard but older, and custom hardware does better against it than against
Argon2id. PBKDF2 needs almost no memory per guess, so graphics cards and ASICs attack it far
more cheaply; its floor is the current OWASP minimum. bcrypt is not offered.

## 5. Sealing (AEAD with key commitment)

`seal(K, plaintext, aad)`:

```
N        = 24 random bytes
PRK      = HKDF-Extract(salt = N, ikm = K)
K_enc    = HKDF-Expand(PRK, "vault-v0/aead/enc",    32)
C_commit = HKDF-Expand(PRK, "vault-v0/aead/commit", 32)
ct‖tag   = XChaCha20-Poly1305(K_enc, N, plaintext, aad)
output   = 0x01 ‖ N ‖ C_commit ‖ ct‖tag
```

`open(K, sealed, aad)`: require version byte `0x01` (no other value is accepted), recompute
`C_commit` and compare in constant time, then decrypt. Any failure returns one generic error.

Why: Poly1305 alone is not key-committing (one ciphertext can decrypt under two keys —
"partitioning oracle" attacks). The commitment value binds the ciphertext to exactly one key.
Deriving a fresh `K_enc` per message also removes any risk from random-nonce collisions.

## 6. Associated data (what each ciphertext is bound to)

| Ciphertext | Key | AAD |
|---|---|---|
| Password slot | `KEK_password` | `"vault-v0/slot" ‖ vault_id ‖ 0x01` |
| Recovery slot | `KEK_recovery` | `"vault-v0/slot" ‖ vault_id ‖ 0x02` |
| Password + keyfile slot | `KEK_password` (§3.0) | `"vault-v0/slot" ‖ vault_id ‖ 0x03` |
| Vault key under the three parts (§3.6) | `KEK_parts` | `"vault-v0/parts" ‖ vault_id ‖ kit_id ‖ 0x01` |
| Pair key under a pair of parts | `KEK_pair` | `"vault-v0/parts" ‖ vault_id ‖ kit_id ‖ 0x02 + i` (AB 0x02, AC 0x03, BC 0x04) |
| Pair key for the open vault | `subkey("parts")` | `"vault-v0/parts" ‖ vault_id ‖ kit_id ‖ 0x05` |
| Secret Key for two parts | `K_secret_key` | `"vault-v0/parts" ‖ vault_id ‖ kit_id ‖ 0x06` |
| Vault body | `subkey("body")` | `"vault-v0/body" ‖ header_bytes` |
| Item key | `subkey("item-wrap")` | `"vault-v0/item-key" ‖ vault_id ‖ item_id` |
| Item data | `item_key` | `"vault-v0/item" ‖ vault_id ‖ item_id ‖ revision (u64 LE)` |
| Guard key (§3.2) | `KEK_guard` | `"vault-v0/guard-key" ‖ vault_id ‖ slot (0x01 check, 0x02 master)` |
| Item secrets (§3.2) | `guard_key` | `"vault-v0/item-secrets" ‖ vault_id ‖ item_id` |
| Device unlock (§3.1) | `KEK_device` | `"vault-v0/device" ‖ vault_id ‖ SHA-256(password slot)` |
| Secret Key kept on Windows (§2.2.1) | `KEK_kept` | `"vault-v0/secret-key-at-rest" ‖ vault_id_hex` |
| Device-local data (e.g. icon cache) | `subkey("local/" ‖ purpose)` | `"vault-v0/local" ‖ vault_id ‖ purpose` |
| Browser link request (§3.9) | `K_req` | `"vault-browser/request" ‖ counter (u64 LE)` |
| Browser link answer (§3.9) | `K_ans` | `"vault-browser/answer" ‖ counter (u64 LE) ‖ request nonce` |

Device-local data is not part of the vault file: it is a per-device cache that can be deleted and
rebuilt at any time, encrypted so that it reveals nothing (such as which sites you use) without
the vault key.

`header_bytes` is the exact serialized header as stored in the file (magic and version
included), so any change to the header — KDF parameters, slots — makes the body fail to open.

### 6.1 Names used by sync (not keys)

Merging copies (SYNC.md) compares two short digests kept inside the sealed body. Neither is a
key or reveals one:

- guard key id = `SHA-256("vault-v0/guard-key-id" ‖ guard_key)[..8]`: whether two copies
  seal guarded items under the same guard key;
- record digest = `SHA-256("vault-v0/record" ‖ ItemRecord.data)[..8]`: names one stored
  version of an item (its ciphertext is new for every version and copied unchanged between
  devices). From format v11 a deletion's tombstone lists the record digests it removed
  (SYNC.md §4.2).

Another device's copy is opened with this vault's own key (`subkey("body")` and the item
keys under `subkey("item-wrap")`); nothing in it is used to derive or select a key.

A third digest, the unlock id (§3.8), is read from a copy's public header, not its body. It
only sorts the copies this vault's key doesn't open (SYNC.md §4.7); it opens nothing and
selects no key.

## 7. Padding

Plaintexts are padded before sealing: `u32 LE length ‖ data ‖ zeros`.
- Items: total size rounded up to a multiple of 256 bytes.
- Body: at least 4 KiB; above that, rounded up to a multiple of `max(4 KiB, next_pow2(n) / 8)`
  (≤ 12.5 % overhead), which hides the exact number and size of items.

## 8. Memory hygiene

- Key material lives in `Zeroizing` buffers and is wiped on drop.
- Decrypted items are wiped on drop (`ZeroizeOnDrop`).
- Intermediate serialization buffers are allocated at their exact final size to avoid
  reallocation copies, and are zeroized.
- `Debug` output of secret types is redacted.
- While a vault is open the keys it keeps (vault key, item guard key, the Secret Key and the
  keyfile's digest it was opened with, a Recovery Key while it is used) are held encrypted
  by the key shield the program installs (`vault_core::memory::KeyShield`; on Windows
  `CryptProtectMemory` with `CRYPTPROTECTMEMORY_SAME_PROCESS`, whole 16-byte blocks) and
  decrypted into a wiped copy only for each use. Hashing a key (a key's checksum, a keyfile's
  digest, the password slot's KEK) is followed by clearing 64 KiB of the stack below it, where
  the hash's last block held the key's bytes. Nothing of this reaches the file.
- Every program's global allocator wipes each heap block before freeing it and never grows
  one in place (`vault_platform::wiping_alloc`).

## 9. The release manifest's signature (not part of the vault)

Every release holds `manifest.json`, which lists each of its files by name, size and SHA-256
(and the commit it was built from and the SHA-256 of the APK's signing certificate), and
`manifest.json.minisig`, its signature. The apps take a release, or a file of it, only when that
signature checks out (`vault_sync_wire::releases`); docs/CODE_SIGNING.md says who holds the keys.

The signature is minisign's, prehashed (`ED`):

```
h         = BLAKE2b-512(manifest.json)
signature = Ed25519-Sign(sk, h)                                  (RFC 8032)
global    = Ed25519-Sign(sk, signature ‖ trusted comment)
file      = "untrusted comment: …" LF
            base64("ED" ‖ key id (8 bytes) ‖ signature) LF
            "trusted comment: " trusted comment LF
            base64(global) LF
public key = base64("Ed" ‖ key id ‖ Ed25519 public key)          (the second line of a .pub)
```

The trusted comment is exactly `vault-release v<version>`. A manifest is taken only when:
`manifest.json` is at most 16 KiB and the signature 1 KiB; the signature's key id is one of the
keys the apps carry (`RELEASE_KEYS`: a primary and a backup; while one pair hands over to the
next, both pairs, as in 0.7.0, docs/CODE_SIGNING.md) and both Ed25519 signatures
verify under it (`minisign-verify`, which refuses an `s` not below the group order and the
identity point; signatures made the old way, without the prehash, are refused); the manifest
then reads strictly (schema 1, project `vault`, a version of three numbers, lowercase hex
digests, each file named once with letters, digits, `-`, `_` and `.`); the trusted comment
names that version; that version is the release's tag (or the version a sync server's update
claims); and it is newer than the version installed. A file is then taken only at the size and
SHA-256 the manifest lists (GitHub's own digest, when it gives one, must be the same). A sync
server hands the manifest and the signature on unchanged and the phone checks them itself.

Keys are made and used by `tools/release` (`vault-release`): the seed and the key id are random
(OS CSPRNG); the secret half is kept sealed under a password of its own exactly as an export is
(§3.3: Argon2id at the standard level, XChaCha20-Poly1305 with key commitment), its contents
`"vault-release-key-v1\0" ‖ key id ‖ seed`. The password reaches the tool through its
environment, never its command line. The release workflow signs with the primary in a job that
gets the sealed key and its password only after the maintainer's approval, and checks the
signature against `RELEASE_KEYS` with the apps' own code before anything is published.

The APK itself is signed with the app's Android key (APK Signature Scheme v2 and v3; from 0.7.2
on, scheme v3 alone with a proof-of-rotation lineage from the first key to the second, the
first without the rollback capability). Before handing an update to Android's installer the
phone requires the package to be this app and newer, and its signers to be the installed app's
own, or a single signer whose proven signing history (the lineage, which Android verifies)
holds the installed app's certificate before its own (`SignerCheck.java`).
