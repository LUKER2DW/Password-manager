# Code signing policy

> **Status: pending.** Windows code signing through the SignPath Foundation is **not in place
> yet**: the project's application to the SignPath Foundation is pending, and until it is
> accepted the Windows programs are not Authenticode-signed (Windows SmartScreen may warn
> before their first start). The release manifest's signature (below) is how every app checks
> an update; its public keys are published here.

Free code signing provided by [SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

## What is signed, and with what

| What | Signed with | Checked by |
|---|---|---|
| Every release: `manifest.json`, which lists each file of the release (name, size, SHA-256), the commit it was built from and the APK's certificate | The project's **manifest key** (Ed25519, minisign's format): `manifest.json.minisig`, made in the release workflow | The release workflow itself, before it publishes; the desktop app, the phone app and the sync server (`--app-updates`) before they offer or take anything from a release; the phone again for an update its sync server hands on (spec: [CRYPTO.md](spec/CRYPTO.md) §9) |
| The Windows programs (`vault-desktop.exe`, `vault.exe`, `vault-mcp.exe`, `vault-updater.exe`, `vault-server-windows-x64.exe`); once signed, the app and `vault-mcp.exe` take each other only signed by the same certificate (`vault_platform::signature`) | Authenticode, certificate by SignPath Foundation (**pending**) | Windows; the release workflow (`apps/desktop/check-exe.ps1 -Authenticode`) |
| The installer (`Vault-Setup-<version>.exe`) and its uninstaller | Authenticode, the same (**pending**): Inno Setup signs both as it builds them when `/DSignTool=<name>` is passed (`apps/desktop/installer/vault.iss`), the programs inside signed before | Windows (the UAC prompt names the publisher); the update service, which until then takes the installer only by the signed manifest's SHA-256 |
| The portable zip (`Vault-portable-<version>.zip`) | Not itself: its programs are, once the above is in place; the zip is listed in the signed manifest | The person, with the manifest (`minisign -Vm`) or `gh attestation verify` |
| The phone app (`vault-mobile-android-<version>.apk`) | The app's Android release key (below): through 0.7.1 the certificate SHA-256 `5b8f1f7929a87c7bdd1a0b5b0e188fa16d0b06926f230f6ade0f85a5c9b1e971`; from 0.7.2 on `3420cd1eff20a6f5809a6503e6b226a4f4db0d0ace9cd8e00e0615a1d62a57fd`, with the proof that the first signed over to it (APK Signature Scheme v3) | The release workflow; Android; and the phone app itself before it hands an update to Android's installer |
| Where each file was built | GitHub's provenance attestations (Sigstore), made by the release workflow | `gh attestation verify` |

The browser extension is not signed by the browsers' stores yet ([ROADMAP.md](ROADMAP.md),
F12).

### The manifest key

A pair of keys, made on the maintainer's computer with `tools/release/make-manifest-keys.ps1`,
each secret half sealed under a password of its own:

- the **primary** signs every release. Its secret half and password are secrets of the
  `release` environment, beside the APK's signing key: GitHub hands them only to the one job of
  a release run on `main` that signs, "Sign and publish", once the maintainer approved it (the
  environment's required reviewer, admins included), and only a run that publishes has that
  job;
- the **backup** never goes to GitHub. It stays on the maintainer's computer, to take the
  primary's place if that one ever leaks.

The apps carry the public keys (`RELEASE_KEYS` in `crates/sync-wire/src/releases.rs`) and take
a release signed by any one of them. 0.7.0 hands over from the first pair to a second
(below, "Changing the keys"): it carries both pairs and is signed by the first primary, as
is 0.7.1 (fixes only, out before the week had passed); 0.7.2 is signed by the second primary
and carries the second pair alone.

| Key | Public key (minisign) | Key id | Signs |
|---|---|---|---|
| Primary | `RWSndgLlUDNC6ypkHYrU6huKvBIjB1NkqPrNZAxeq8lqD5oFT7IiFAAl` | `EB423350E50276A7` | 0.7.2 and later |
| Backup | `RWQYkrqP7jjLhUn84WMsy9J3MR35vNcbUkWTCkss8Lx3G2fnMO9KOKet` | `85CB38EE8FBA9218` | never, unless the primary leaks |
| First primary | `RWReLe32tsx24bYUvenBoZVNm003L9xbTNGaaXtyh5kDyZpELASGbiQ2` | `E176CCB6F6ED2D5E` | 0.7.1 and earlier; trusted through 0.7.1 |
| First backup | `RWSXK3mZxG4g0UHPMFIxmn8I8dgQY79re11UuU/brRlNNIkGS7O6GyNM` | `D1206EC499792B97` | never; trusted through 0.7.0 |

The signed (trusted) comment of each signature is `vault-release v<version>`: a signature is
bound to its version. The apps refuse a manifest whose version, comment and release tag don't
all agree, and never offer a version that isn't newer than the one installed.

**What this stops:** a file swapped in a published release, or one added to it; a release made
by a push, a pull request or a stolen token without the maintainer's approval (the key isn't
there to sign it); an update changed on its way, or by a sync server that hands it on. **What
it doesn't stop:** someone who takes over the whole GitHub account, approval included (they can
approve a release run of their own making), or who reads the maintainer's signing folder and
its passwords. GitHub can also withhold a release; it can't make an older one count as new.

### The APK's key

The published phone app is signed by one RSA 4096 key (PKCS#12, alias `vault`). Android installs an
update only when it is signed by the same certificate as the app on the phone, or by one that
certificate signed over to (APK Signature Scheme v3's proof of rotation, a *lineage*); the
phone app checks the same before it hands an update to Android's installer (`Updates.java`,
`SignerCheck.java`). The key is a secret of the `release` environment, like the manifest's
primary; the release workflow builds the APK unsigned and "Sign and publish" signs it
(`apps/mobile-android/sign-apk.ps1`), then checks that it carries `RELEASE_CERTIFICATE`
(release.yml) and that a phone on the release before takes it: the certificate that release's
manifest names is the same one, or the first of the APK's lineage. Every run also signs the APK
with keys made for it alone, through the same script, including a lineage extended from RSA to
ECDSA P-256.

From 0.7.2 on the APK is signed by the second key (`3420cd1e…`), with scheme v3 alone (the app
needs Android 12, and v3 counts from Android 9) and the lineage committed in
`apps/mobile-android/signing/lineage.bin`: the first key (`5b8f1f79…`) signs over to the second
and loses the rollback capability, so an APK signed by the first key alone is never taken again.
The lineage holds the two certificates and that signature, nothing secret. The first key isn't
needed online again.

`apps/mobile-android/make-release-key.ps1` creates new keys with ECDSA P-256. When rotating an
installed release that already has a lineage, give `tools/release/rotate-apk-key.ps1` that
lineage as `-ExistingLineage` and pin the current and new certificate digests with
`-OldCertificate` and `-NewCertificate`. When replacing the lineage at the output path, the
script uses it as the existing lineage by default.

The release manifest already uses Ed25519. ECDSA P-256 is the next APK signing
algorithm, compatible with Android's v3 signing scheme. Both are classical algorithms.
Post-quantum signatures for distribution require support in the platform's update verifier.
The Android certificate and its rotation history govern installation independently of the
project's manifest signature.

### Changing the keys

A new key list is a release of its own, signed with a key the apps already take: the apps that
update to it take the new list from then on. The apps look only at the latest release, so one
that missed the release carrying a new key can't take a later one signed by that key alone; it
is installed again by hand (Android still takes the rotated APK over the old one, by the
lineage). Hence, for any change of key, the manifest's or the APK's:

1. a release that carries the new key, still signed by the old one (for the APK: the phone's
   check that takes a rotated certificate);
2. **at least 7 days later**, the release signed by the new key. The release workflow verifies
   the previous signed manifest and rejects early changes to its signing key or APK certificate.

If the primary leaks, the backup goes into the environment (`make-manifest-keys.ps1 -SetSecrets
-Backup`) at once and signs a release whose `RELEASE_KEYS` no longer lists the old primary; a new
backup is made. Until every app has updated past it, whoever holds a leaked key could sign a
release they would take.

**The 0.7.0 rotation** (hygiene: no key was exposed). The maintainer made a second manifest pair
and a second APK key offline. 0.7.0 lists both manifest pairs and ships the phone's check for a
rotated certificate; it is signed as before, by the first primary and the first APK key, and
so is 0.7.1 (fixes only). The maintainer approved an early rotation for 0.7.2. The workflow
accepts that exception only for the verified v0.7.1 predecessor and the pinned old and new
manifest and APK keys. Other rotations still wait seven days. Only the release tool retains
the first primary to verify v0.7.1. The apps in 0.7.2 trust the second pair alone.

1. Release 0.7.0 as usual (the `release` environment holds the first primary and the first APK
   key).
2. Make the lineage, on the computer that holds both APK keys:
   `.\tools\release\rotate-apk-key.ps1 -NewStore <the second key's .p12>` (the first key is
   `%APPDATA%\PasswordVault\signing\release.p12` unless `-OldStore` names another; each
   password comes from the DPAPI-sealed `.pass` beside its store, or is asked). It checks both
   certificates against the ones above, makes the lineage with `apksigner rotate` (rollback
   off), checks it and writes `apps/mobile-android/signing/lineage.bin`. Nothing secret is
   printed or put on a command line.
3. For 0.7.2, in one commit: the lineage; `RELEASE_CERTIFICATE` in release.yml set to
   `3420cd1eff20a6f5809a6503e6b226a4f4db0d0ace9cd8e00e0615a1d62a57fd`; `RELEASE_KEYS` without
   the first pair (and the pinned ids in `the_trusted_keys_are_the_ones_pinned`, CRYPTO.md §9,
   the table above).
4. Put the second keys into the environment: `rotate-apk-key.ps1 -NewStore <…> -SetSecrets
   -Force` (the second APK key: `ANDROID_SIGNING_STORE`, `ANDROID_SIGNING_PASSWORD`) and
   `make-manifest-keys.ps1 -Dir <the second pair's folder> -SetSecrets`
   (`RELEASE_MANIFEST_KEY`, `RELEASE_MANIFEST_PASSWORD`).
5. Release 0.7.2 through "Sign and publish". The workflow checks the new APK against
   the v0.7.1 certificate and checks its manifest with the apps' new trust set.
   Devices that miss the releases carrying the new keys should install 0.7.1 first.

## Roles

This project has one maintainer, who is the **author** of the code, its **reviewer** and the
**approver** of every release, all three. No one else can commit to `main`, change the release
workflow, approve a release run or sign a release.

| Role | Who |
|---|---|
| Author (committer) | The maintainer, GitHub account [LUKER2DW](https://github.com/LUKER2DW) |
| Reviewer | The maintainer |
| Approver (each release run, and each signing request at SignPath) | The maintainer |

Every account with one of these roles uses multi-factor authentication, on GitHub and at
SignPath. Pull requests from others (Dependabot's included) are never merged as they are: the
change is made again in a commit of the maintainer's after review (AGENTS.md §4.3).

## How a release is made

1. A push to `main` that changes an app runs `.github/workflows/release.yml`: every program is
   built from that commit on GitHub's runners; the Windows programs are checked for their
   exploit protections and their version information (`apps/desktop/check-exe.ps1`).
2. When that version has no release yet, one job, "Sign and publish", waits for the
   maintainer's approval once everything is built: it alone gets the `release` environment's
   secrets (`ANDROID_SIGNING_STORE`, `ANDROID_SIGNING_PASSWORD`, `RELEASE_MANIFEST_KEY`,
   `RELEASE_MANIFEST_PASSWORD`). It builds the signing tool (`tools/release`) before any key is
   near, signs the APK and checks it (its certificate, its lineage, that a phone on the release
   before takes it, its manifest), writes `manifest.json` over every file, signs it, and checks
   the signature the way the apps do, with the keys they carry, and every file against the
   manifest. A key swapped in the secrets fails here, and nothing is published.
3. The same job attests the files (provenance) and publishes the release with them, the
   manifest and its signature; the server's image follows.
4. Releases are **immutable** once published (GitHub's immutable releases, turned on for the
   repository): no file of a published release can change or be added, and its tag can't
   move.

Releases are made from `main` only, and only from source in this repository: the workflow's
actions are pinned by commit, its dependencies locked (`Cargo.lock`, `--locked`), and every
dependency checked against known vulnerabilities (`cargo deny check advisories`).

### When SignPath signing starts

Once the SignPath Foundation accepts the project, the release workflow gains, in its `windows`
job, after the build and the protections check: the unsigned programs uploaded as an artifact;
a signing request for them through SignPath's GitHub action
(`signpath/github-action-submit-signing-request`), with the organisation id, project slug,
signing policy and artifact configuration SignPath gives the project, and its API token as a
secret of a GitHub environment that needs the maintainer's approval; the request approved by
the maintainer at SignPath for each release; the signed programs downloaded in place of the
unsigned ones; and `apps/desktop/check-exe.ps1 -Authenticode` run on them, which refuses a
program whose signature isn't valid, isn't timestamped or isn't the SignPath Foundation's. The
release notes then drop their note about SmartScreen. None of this is in the workflow yet: the
slugs exist only once the application is accepted.

Every Windows program carries the same version information: the product "Vault", the project as
its company, and the release's version (`apps/windows-version-info.rs`).

## Checking a download yourself

```bash
# The manifest is the project's (with either public key above):
minisign -Vm manifest.json -P <public key>
# The file is the one the manifest lists:
sha256sum vault-desktop.exe            # PowerShell: Get-FileHash vault-desktop.exe
# It was built by the release workflow, from the manifest's commit:
gh attestation verify vault-desktop.exe --repo LUKER2DW/Password-manager
```

Once Authenticode signing is in place, Windows names "SignPath Foundation" as the publisher
(`Get-AuthenticodeSignature vault-desktop.exe`).

## Privacy

What each app sends, where and when: [PRIVACY.md](PRIVACY.md).
