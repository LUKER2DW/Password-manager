# `apps/updater` (vault-updater)

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


The update service of an installed copy (Windows, the service `VaultUpdater`, LocalSystem),
installed by `apps/desktop/installer/vault.iss`. `src/engine.rs` decides (a signed, newer
release's own installer only; downloaded, checked, held unwritable while it starts; once no
copy of Vault runs, by itself or after Install now) behind a `Machine` trait, tested in
`src/engine/tests.rs` with releases signed by test keys; `src/service.rs` is the service control
manager's side, the pipe's thread and the real `Machine`. Setup verifies the ownership and
write ACL of the Program Files installation before registering the service. The Windows calls are in
`vault_platform::update_service`. It takes no path, link or argument from anyone
(THREAT_MODEL.md §2.2, docs/ARCHITECTURE.md "Three ways to run it"). Tests: `cargo test -p
vault-updater`; nothing installs a service, touches HKLM or needs an administrator.
