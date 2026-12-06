# `crates/import` (vault-import)

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


One entry point, `vault_import::import(bytes, format, password, keyfile)`, reads every
supported file. Readers are named by format, never by product:

- `json.rs` — unencrypted JSON exports in the common layout.
- `csv_import.rs` — CSV from browsers and managers, detected by header aliases. Preserves web URLs and Android app facets and uses the package name when an app row has no title.
- `kdbx.rs` — KDBX 3 and 4 with bounded KDF costs. The patched parser in `vendor/keepass`
  enforces the decoded-size limits. `kdbx_export.rs` writes KDBX 4 (CRYPTO.md §3.12).
- `cxf.rs` — the FIDO Alliance's Credential Exchange Format (CXF 1.0), read and written.
- `authenticator.rs` — authenticator apps' keys: `otpauth://` link lists, the
  `otpauth-migration://` transfer payload (a protocol buffer read by hand), the apps' JSON
  exports by shape.
- `managers.rs` — other managers' own JSON shapes, told by their keys.
- `browser.rs` — reads a browser's own store directly on Windows (Chromium via DPAPI +
  AES-GCM, Firefox via NSS `key4.db`), only on an explicit user action. DPAPI is passed in by
  the caller so this crate stays free of `unsafe`.
- `export.rs` — JSON and CSV exports, and the JSON export sealed under a password.
- `lib.rs` — `ImportReport`, review rows, duplicate detection, `FolderTarget`, `Source` list.

Importers only produce `ItemData`; they never touch keys.

## Add an import source or format


- A new CSV layout usually needs only header aliases in `csv_import.rs` plus a test.
- A new source for the picker: add it to `Source` (and `Source::ALL`, `name`, `extensions`) in
  `import/src/lib.rs`, export steps in `TransferPage.steps` (`pages.slint`), and its mark in
  `SourceMark` (`icons.slint`).
- A new file format: a new reader module named after the format, a `Format` variant,
  `detect_format`, and the `import` match.
