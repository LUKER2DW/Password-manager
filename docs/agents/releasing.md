# Releases, release keys and Dependabot

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->

- Dependabot's pull requests are never merged as they are: the update is redone in a `Build:`
  commit of the maintainer's and the pull request closed, so every commit on `main` has the one
  author.

- Releases: bump the version in every app (`.github/workflows/release.yml` lists the files),
  add the phone's notes for it (`apps/mobile/ui/app.slint`, with its pt_BR translation), add
  the desktop's notes for it the same way (`WhatsNew.releases` in
  `apps/desktop/ui/whats_new.slint`, newest first, with its pt_BR translation: the card every
  copy shows once it has updated) and write its section in `CHANGELOG.md`; the push to `main`
  builds, signs and publishes `v<version>` (the desktop's installer `Vault-Setup-<version>.exe`
  with the update service, its portable zip and its exe, the CLI, the server for Linux and
  Windows and its image on ghcr.io, the APK, the extension, and `manifest.json` with its
  signature), once the maintainer approves the run's one signing job, "Sign and publish" (the
  APK's key and the manifest's, the `release` environment, docs/CODE_SIGNING.md).
- The manifest keys are in `RELEASE_KEYS` (`crates/sync-wire/src/releases.rs`) and pinned by
  id in its test: changing them is a release of its own, signed with a key the apps already
  take (docs/CODE_SIGNING.md, "Changing the keys"). A test never uses them: tests sign with
  keys of their own (`releases::testing`, the `test-signing` feature).
- The Windows release job checks the committed v18 fixture in release mode. It must open,
  save, reopen and sync before packaging proceeds.
- Release checklist for a change of key (the manifest's or the APK's, docs/CODE_SIGNING.md):
  the release signed by the new key comes **at least 7 days after** the release that carried
  it (the apps read only the latest release; one that missed the carrier can't take the next).
  The release workflow verifies the previous manifest before reading its keys and refuses
  to publish a rotation before that interval has elapsed. The maintainer approved an exception
  only for the pinned v0.7.1 to v0.7.2 transition described in CODE_SIGNING.md.
