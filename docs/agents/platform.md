# `crates/platform` (vault-platform): modules

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


Everything that touches the operating system: Secret Key in the credential store
(`secret_store.rs`; the Android Keystore on a phone), on Windows under a key in the TPM where
there is one (`tpm.rs`: RSA-2048 made in the chip through NCrypt's Platform Crypto Provider,
not exportable, CRYPTO.md §2.2.1; the plain form kept only without a TPM, an older one moved
under the chip after an unlock, checked first; the chip behind `KeyWrapper`, and the tests'
stand-in `MemoryChip` behind the `test-chip` feature, so the apps' tests make no keys in the
real chip), per-device state, rollback detection, the newest version of the apps that
opened each vault here and unlock attempts (`device.rs`), clipboard that stays out of history (`clipboard.rs`, `clipboard_android.rs`),
screen-capture blocking (`screen.rs`), typed secrets (`secure_buffer.rs`) kept in one area
locked in RAM, and the Windows key shield (`secure_memory.rs`), the global allocator that wipes
every block it frees (`wiping_alloc.rs`),
the leak check and its per-item sealed result cache for manual and automatic checks (`leak_check.rs`), a Brazilian address
found from its CEP on a click (`postal_code.rs`, ViaCEP), a website's Digital Asset Links file fetched for the phone (`asset_links.rs`), a site's certificate checked against Windows'
trust store before the extension fills there (`site_check.rs`),
Windows Hello quick unlock (`quick_unlock.rs`; its files sealed at rest with the vault key, so
Windows Hello opens a vault only after the master password did in the same run; `verify` for a
presence check with a fresh challenge; the master password session's end, `session_ends`,
from the sealed date of the last master password unlock), the master password typed away from the
normal desktop (`secure_desktop.rs`: Windows' own secure screen where its policy puts the
credential prompt there, `secure_desktop/credential_prompt.rs`, else a desktop of the app's
own closed to other programs, `secure_desktop/own_desktop.rs`), RSA SSH keys made by Windows'
CNG (`ssh_keys.rs`), the security log of each vault on this device
(`security_log.rs`, sealed to a key only the open vault reads), DPAPI (`dpapi.rs`), keyfiles on disk
(`keyfile.rs`), the person's language (`locale.rs`), installed browsers and the default one (`browsers.rs`), the
extension's local pipe and host registration (`browser_link.rs`; also the AI agents' pipe, whose caller and the program that started it are named, `serve_one_from_client`), the SSH agent's protocol and
pipe (`ssh_agent.rs`), auto-type into the window behind the app (`autotype.rs`, `SendInput`
behind a `Desktop` trait), a hardware key asked through `webauthn.dll` behind a trait with a
stand-in (`hardware_key.rs`; designed, only the API version read so far), the extension's own folder
that the browser loads it from, kept as the app wrote it (`extension_folder.rs`), where its
files come from: a GitHub release's zip read strictly, a folder of the person's, or the copy
built into the app (`extension_source.rs`), the
emergency kit PDF
(`kit_pdf.rs`, with a QR code for each key; a kit saved as a file is encrypted by the PDF's own
AES-256 password protection, `kit_pdf/protect.rs`; `kit_print.rs` renders the kit with Windows'
PDF renderer in memory and sends it to the chosen printer), a recovery part hidden in a picture
(`part_picture.rs`), opt-in website icons
fetched directly from each site and compressed for the sealed vault, with a sealed local
fallback (`website_icons.rs`: asked as a browser
asks and again plainly, `website_icons/client.rs`; the page and manifest read in `page.rs`,
pictures in `picture.rs`, Simple Icons' bundled marks for sites that give none in `marks.rs`
and `data/brand-marks.txt`; measured by hand with `examples/icon_survey.rs`), the `.vault` file
type for this user on Windows (icon, opens in the app; `file_types.rs`), starting at sign-in
(`autostart.rs`, the user's `Run` key), one running copy of the desktop app
(`single_instance.rs`, and `--lock` passed to it), shortcuts from any program (`hotkeys.rs`),
the `vault` command's requests to the open app (`cli_link.rs`, on the browser link's pipe code), the registry calls these share (`registry.rs`), locking with Windows
(`session_watch.rs`: session lock, user switch, sign-out, sleep), the process's own hardening
(`process.rs`: DLLs from System32 only), file helpers and
secure wiping (`files.rs`), app paths (`paths.rs`), local rotating encrypted vault copies
(`backups.rs`), the apps' updates from GitHub's releases
(`updates.rs`: the release list, taken only with its manifest signed, and the phone's package
and the extension's zip checked against that manifest; `self_update.rs`: the desktop app's
program downloaded, checked against that manifest and swapped in place of the running one,
undone if that fails; `os_notice.rs`: Windows notifications with separate icon IDs for
each pending alert, and a browser-use banner with a local icon in `os_notice/browser.rs`), how this copy runs
(`install_mode.rs`: installed, portable with its `data\` folder and a folder per computer, or loose;
the add-ons the installer recorded or that lie next to the app, and the MCP server and the app
recognising each other by their folder), whose Authenticode signature a program carries and
whether a peer is signed as this program is (`signature.rs`, no network),
what the app and the update service say (`update_service.rs`: fixed commands over a pipe owned by
SYSTEM, the machine-wide choices, the protected download folder), sync targets and one sync
round (`sync.rs`: the folder target, fetch, merge, this device joining the vault;
`sync/folder_access.rs` anchors file operations to the opened sync directory;
`sync/server.rs` the sync server client, `sync/webdav.rs` WebDAV, `sync/http.rs` enforces
HTTPS for remote sync). The server key and the WebDAV password live in the credential store
(`secret_store.rs`), the place in device state (`SyncTo`).

For an installed Windows copy, `paths::new_vault_directory` honors the per-user Documents/Vaults installer preference. Device state stays in the app directory.
