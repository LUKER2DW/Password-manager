# `crates/core` (vault-core): modules

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


The security-critical heart. It owns all key material and has **no UI, no network, no
filesystem policy** beyond atomic writes.

| Module | What it does |
|---|---|
| `aead.rs` | Key-committing XChaCha20-Poly1305 (`seal` / `open`) |
| `kdf.rs` | Password hashing (Argon2id; scrypt and PBKDF2-SHA-256 by choice) with a hard floor and ceiling on parameters |
| `keys.rs` | Secret Key, recovery parts (and the Recovery Key of older kits), keyfile, vault key, subkeys, device KEK |
| `kit_password.rs` | The password of the emergency kit's PDFs (four words), derived from the vault key, the Secret Key and the kit (CRYPTO.md §3.10) |
| `guard.rs` | Item guard: which items ask for a second check, and the guard key wrapped by the PIN or password |
| `encoding.rs` | Crockford Base32 for the printed keys |
| `padding.rs` | Length-hiding padding for items and body |
| `format.rs` | File envelope, header, body, and the layouts of older versions |
| `vault.rs` | `Vault`: open, create, items, folders, settings, history, save; checking a copy against the current serialized state (`check_saved_copy`); renewing the vault key and taking a renewed one (`renew_key`, `adopt_key`, CRYPTO.md §3.8) |
| `vault/merge.rs` | Folding another device's copy into this one (`Vault::merge`; `merge_from` for a copy found under a device's name, which the sync rounds use; SYNC.md §4) |
| `vault/fields.rs` | Per-field edit clocks and deterministic field selection (format v16) |
| `vault/similar.rs` | Logins a new one would repeat (`Vault::similar_logins`: same username and a site in common, or same name without a site), asked about before the apps save a copy |
| `sync.rs` | What sync needs from the vault: writers, tombstones, devices, revisions |
| `item.rs` | `ItemData`, `ItemSummary`, folders, recovery codes, password history, attachments |
| `card.rs` | Payment cards: Luhn, brand detection, expiry, masking |
| `bank.rs` | Bank accounts (format v14) as named fields, the bundled bank lists, and a bank's item (`is_bank_item`: a bank account, or a login for a listed bank's website), which is always critical (`ItemData::is_critical`, format v17) |
| `identity.rs` | Identities: a person's details as named fields (the Brazilian documents and address among them; `DOCUMENTS_OF` says whose documents), document numbers protected by the item guard, and display preferences stored as names |
| `ssh.rs` | SSH keys: where one connects (`HOST_FIELD`, `PORT_FIELD`, the `ssh` command), a new key (Ed25519, ECDSA P-256 or P-384; RSA 4096 taken as numbers from the OS and checked, `from_rsa_numbers`), a key brought in read in any common form (OpenSSH's, a passphrase asked once; PKCS#8, PKCS#1, SEC1) and kept in OpenSSH's without a passphrase, its public half, fingerprint and type (RustCrypto `ssh-key`); the SSH agent's signatures (`agent_sign`: Ed25519, ECDSA P-256/P-384, RSA with SHA-2; `agent_verify` checks one) and the key blob it lists |
| `generator.rs` | Passwords and passphrases (uniform sampling, word lists) |
| `health.rs` | Strength (zxcvbn), reuse, age, what a login's site offers that it doesn't use (`Advice`), an email or account login that could be excluded from the browser and agents (`Advice::Critical`, U100), the k-anonymous breach query, and the one-factor floor (`holds_alone`, CRYPTO.md §3.3.1) |
| `site_lists.rs` | The sites that offer one-time codes and those that take passkeys, lists bundled in `data/` (2FA Directory, Passkeys Directory) and compared offline; websites saved without HTTPS |
| `app_address.rs` | Android package and signing certificate in saved and imported app addresses, including the display package for exported certificates of an unsupported size |
| `website_icons.rs` | Size limits, lookup and merge for compressed website icons in the sealed body (v15) |
| `attempts.rs` | Unlock attempts on one device: the count, the growing wait, its two clocks (THREAT_MODEL.md); the same for the item lock's wrong answers, waiting from the third |
| `sealed_export.rs` | An export sealed under a password of its own (`.vaultx`) |
| `drop_box.rs` | Logins saved from the browser while locked, sealed to a public key only the open vault reads |
| `kept_key.rs` | The Secret Key as a Windows device keeps it: sealed under a random key the TPM wraps (CRYPTO.md §2.2.1) |
| `locked_fill.rs` | The key the desktop app seals the passwords it may fill while the vault is locked under, in memory only, one run at a time (CRYPTO.md §3.4) |
| `passkey.rs` | Passkeys in logins: ES256 keys, authenticator data, attestation, signatures (CRYPTO.md §3.7) |
| `hardware_key.rs` | A hardware key as a factor (designed, CRYPTO.md §3.13): its slot sealing the vault's hardware factor, and the factor's key; not in the file format yet |
| `totp.rs` | RFC 6238 one-time codes, RFC 4226 counter-based ones (`otpauth://hotp/`), five-character codes (`encoder=steam`), links made from an export's parts (`LinkParts`) |
| `storage.rs` | Verified file staging and atomic backups. Vault creation preserves occupied destinations. Conditional replacement uses a directory lock and compares the previous fingerprint. `write_vault_before_commit` lets recovery verify the kept key after staging and before retiring the kit |
| `random.rs` | OS randomness |
| `memory.rs` | Keys in memory: the `KeyShield` a program installs (the vault key, the guard key, the Secret Key and the keyfile kept encrypted between uses), and `clear_stack`, called after a key is hashed and when the vault locks |
