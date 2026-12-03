# `crates/sync-wire` and `apps/server`

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


`vault-sync-wire` is the request protocol shared by clients and server (signed messages,
enrollment, invites, JSON bodies), and the reading of the project's releases (`releases.rs`):
GitHub's answer, the release manifest and its minisign signature checked against the two
embedded keys (`RELEASE_KEYS`, CRYPTO.md §9), the version binding, and the check of a sync
server's update the phone makes itself. `vault-server` (AGPL-3.0) stores sealed copies, device
public keys and invite digests as plain files (`store.rs`) behind the API in `api.rs`
(signature, time and nonce checks, limits), served by `connections.rs` (open connections
capped, header and write time limits), with an HTTPS of its own for a home network
(`tls.rs`), and can follow the project's releases to hand new phone apps to the phones
(`updates.rs`, `--app-updates`; the release list is read by `vault_sync_wire::releases`, and
the manifest and its signature kept and handed on unchanged), and update itself from them
(`--self-update`, `vault-server update`: its own program checked against the signed manifest,
swapped in, exit code 75 for the service manager; never inside a container).
Released as binaries and as an image on ghcr.io (`release.Dockerfile`). Tests:
`cargo test -p vault-server` runs a real server with two devices. Setup:
[docs/SERVER.md](../../docs/SERVER.md); Docker files next to the code.

`apps/server/update-release.py` applies verified Docker releases from the host. It uses the
signed release manifest, the image's build attestation and the packaged server's digest.
The systemd timer is opt-in and schedules the same checker for Compose or a managed
Sentinela service.
