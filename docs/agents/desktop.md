# `apps/desktop` (vault-desktop): files

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


Slint UI (`ui/*.slint`) driven by a Rust controller.

| File | Role |
|---|---|
| `src/controller.rs` | Wires every callback, background jobs, timers, state, and synced site and signed Android app icons. Verifies staged vault saves and records automatic encrypted backups from the normal save path |
| `src/controller/features.rs` | Generator, password history, health, vault-wide and unsaved-password leak checks, import review, vault settings, unlock protection (hash method and level) |
| `src/controller/folders.rs` | Folder dialog (create, settings, picture preview, delete) and reordering |
| `src/controller/protection.rs` | Keyfile (unlock, set, remove), the item lock, and fresh checks for identity and bank-account detail visits |
| `src/controller/secret_action.rs` | Item checks at reveal or copy, bound to the selected revision or generated password. |
| `src/controller/browser.rs` | The browser extension's link: listens on the pipe, answers from the open vault |
| `src/controller/browser/pairings.rs` | The active vault's browser connections, legacy key migration and the DPAPI copy used while locked |
| `src/controller/browser/hello_ask.rs` | After a browser request succeeds with Windows Hello, a native notification names the action, account and site without bringing the app forward |
| `src/controller/extension.rs` | The extension: its files built into the app (`build.rs`), a newer release's taken when the app looks for updates, or the person's folder; Settings → Browser extension → Add to a browser; the folder kept as written while the link runs; the version the `status` and `logins` answers name |
| `src/controller/generated.rs` | History of generated passwords (sealed per vault on this computer) |
| `src/controller/drop_box.rs` | Logins the browser saved while the vault was locked, added at the next unlock: sealed to the public key and tagged with the key taken from the open vault in this run (in memory, `Keeping`); an untagged entry never changes a login, an older one never overrides a newer password; someone else's entries or keys in the file are told and logged |
| `src/controller/syncing.rs` | Sync through a folder, the server or WebDAV: Settings → Sync (join, add a device with a QR code, remove one), rounds at unlock, after saves, every 5 minutes, on the server's news and on demand (the target read and written off the UI thread) |
| `src/controller/locked_fill.rs` | Filling from the browser while the vault is locked: kept in memory only (taken from the open vault, dropped at the session's end, before sleep and when turned off), one password per Windows Hello presence check, locked logins only with the item lock's own Windows Hello; at the next unlock, the fills made while locked in a card with "Wasn't me" (every browser connection removed) |
| `src/controller/attachments.rs` | Files attached to items and SSH key items in the editor and on the item page |
| `src/controller/ssh_agent.rs` | The SSH agent: Settings → Security, its pipe (and Set it up for me: `SSH_AUTH_SOCK` for its own pipe, undone on request), every signature approved in a dialog ("don't ask again" 5 minutes for one key and program), the item lock respected |
| `src/controller/autotype.rs` | Auto-type: the window behind the app, its title and a 3-second countdown, then username, Tab and password (never Enter) while that window has the keyboard |
| `src/controller/cli_link.rs` | The `vault` command's requests (`run`, `inject`, `git-credential`): heard while Settings allows it, each shown and answered only once allowed |
| `src/controller/ai_agents.rs` | AI agents (`vault-mcp`, Settings → Security → AI agents): the local listener is enabled with the master password, 15-minute connections need separate approval, individual sign-in approvals, separate session permissions for automatic fills and saves, and the extension's existing Save/Update offers (`agent_job`, `agent_fill`, `agent_save`, `agent_done`) |
| `src/controller/pending_saves.rs` | The MCP add-on's local browser Save/Update queue, sealed per vault and reviewed from the desktop bell. The app chooses the target and rechecks the original item version, site rules and browser pairing at approval. |
| `src/controller/ai_agents/rotation.rs` | The rotation list, the editable desktop generator review for agent jobs, `change_password` (the approved password saved as pending before the extension types it), `confirm_change`, Stop |
| `src/controller/master_session.rs` | The master password session (Settings → Security, 12 hours by default): its end from the sealed date of the last master password unlock, the vault locked and the agent disconnected then, filling while locked only within it and 10 times an hour |
| `src/controller/health_ignored.rs` | Password health's ignored warnings, kept per vault on this computer in a file sealed with the vault key |
| `src/controller/health_cache.rs` | Password health's completed local analysis and last measured strengths of protected logins. The sealed cache validates the encrypted item versions before restoring results |
| `src/controller/watch.rs` | Manual and automatic leak checks, cached results per item revision, and notifications of new leaks |
| `src/controller/passwords.rs` | A new password's review: the one-factor floor's warnings, the breach check of a new master password, the protected export's refusal (`ui/review.slint`) |
| `src/controller/attempts.rs` | Unlock attempts: counted in the device state, the wait enforced and counted down, told once at the next unlock |
| `src/controller/editor.rs` | The editor's sections: the setup key (secret field 22) and its live code, the fresh check for a saved key, a QR code read into it (the clipboard's picture or a file), an identity's own details in their places and the CEP looked up off the UI thread (a stand-in in tests), an SSH key's host and port and its private key shown in its field to edit, Connect on its page (Windows' own `ssh.exe` by its full path in a console of its own, the arguments checked by `ssh::connect_args`, no shell), an authenticator linked to a login (its code goes into the login) |
| `src/controller/each_use.rs` | Every use asks: how long one right answer to the item lock lasts on this computer (one use, 1 or 5 minutes; device state), the lock closed again after a look, a copy or an auto-type, the wait after wrong answers (kept in the device state, counted down) and their lines in the security log |
| `src/controller/capture.rs` | Screen capture (kept out unless Settings allows it, and out again while a secret shows) and the window leaving the screen (secrets hidden, eyes closed, a frame drawn first; covered for the secure desktop) |
| `src/controller/updates.rs` | Updates: GitHub's newest release, looked for every hour (Settings → About → Look for updates by itself) and on Check for updates; a newer one installs itself (Install updates by itself, or Install now: `vault_platform::self_update`), each step shown in the title bar and About, then Restart now or Later |
| `src/controller/distribution.rs` | How this copy runs (`vault_platform::install_mode`): an installed one asks the update service (`vault_platform::update_service`: status, Check, Install now, the computer's two switches, Close and install), a portable one installs only on a click, keeps its registrations per computer (the browser link, `.vault` files on a switch) and is told once what that means, a loose one is told once of the installer; Settings → About shows installed add-ons and opens the installer download page; what's new after an update (the alert, Windows' notification, the card) |
| `src/controller/toolbar.rs` | The title bar's toolbar: the sidebar hidden or shown (device setting), search from anywhere (Ctrl+F), the vault's name and its icon (in the vault since format v12, last seen per file in device state for the vault menu while locked; an older per-computer icon moved into the vault at the first unlock), the alerts (marked as read for a week, by count, in device state) and Windows' own notification of new leaks |
| `src/controller/security.rs` | The security log (what is recorded, Settings → Security → Security log) and the unlock screen's secure desktop |
| `src/controller/site_rules.rs` | Settings → Browser extension → Site rules |
| `src/controller/change.rs` | "Change password": a strong password made for a login, offered by the extension on its site's change page |
| `src/controller/confirm.rs` | The yes/no question before replacing a saved password, removing a passkey, a file or a hidden field, clearing a history; with the item lock's check in it before a hidden field is shown in clear or an SSH key's private key is shown or copied (every time) |
| `src/controller/weigh.rs` | A new password weighed: reused in the vault, or known leaked (leak watch on) |
| `src/controller/signals.rs` | What sites said of passkeys (the Signal API), for the person to decide on the item page |
| `src/tray.rs` | The notification area icon (tray mode) and its menu window (`ui/tray.slint`) |
| `src/i18n.rs` | The app's language: picks a compiled-in catalogue from `translations/` |
| `src/controller/navigation.rs` | Back/forward history, mouse buttons 4/5 and keyboard shortcuts (raw window events), the shortcuts from any program (`apply_hotkeys`), hiding what is shown when the window loses the focus |
| `src/view.rs` | Pure presentation rules (unit-tested): filters, tints, crack times, dates |
| `src/qr.rs` | QR codes read from images (`rqrr`), including authenticator keys and backup server invitations |
| `src/sketch.rs` | Hand-drawn strokes generated in Rust |
| `src/tests.rs` | Headless end-to-end test of the whole app |
| `examples/screenshots.rs` | Renders every screen to PNG for visual review |
| `ui/Cargo.toml`, `ui/lib.rs`, `ui/build.rs` | `vault-desktop-ui`: the generated Slint code as a crate of its own, so controller changes don't recompile it (re-exported as `vault_desktop::ui`) |
| `ui/theme.slint` | Design tokens, `Secrets` bridge for secure fields |
| `ui/model.slint` | Structs shared with Rust and **every user-facing message** |
| `ui/widgets.slint` | Buttons, fields (`LineField`, `NotesField`, the secure `SecretField`), a secret shown in clear (`ShownText`), a note or a plain value on the item page (`NoteText`, `PlainText`), dropdown, slider… |
| `ui/icons.slint` | Field icons (Lucide), card network marks, import source icons |
| `ui/dialogs.slint` | Dialogs over the whole window (`Modal`, `FolderDialog`, `PartsUsedDialog`, `ConfirmDialog`) |
| `ui/strength.slint` | The strength meter and the unsaved-password check, shared with the phone |
| `ui/card.slint` | A payment card drawn as one, front and back (shared with the phone) |
| `ui/tray.slint` | The notification area's menu window |
| `ui/whats_new.slint` | Each version's notes (`WhatsNew.releases`, through `@tr()`), the What's new card and the one-time "how this copy runs" notice |
| `installer/vault.iss` | The Inno Setup installer (per-machine, the update service, the uninstaller), separate add-on and shortcut pages, and a keep-or-change upgrade. It stops the update service and closes desktop, native host, CLI and MCP processes matched by their installed path before replacing files. |
| `installer/check-install-path.ps1` | Checks the owners, access lists and reparse points of the service installation path. Setup, CI and release run the check or its regression tests with Windows PowerShell. |
| `portable/README.txt` | The portable zip's README |
| `ui/welcome.slint`, `vault.slint`, `pages.slint`, `kit.slint`, `app.slint` | Screens; right-click menus live in `app.slint` |
| `ui/brand/` | The logo, the lock screen's scene and the open vault's texture |
| `translations/` | gettext catalogues compiled into the app (see its README) |

## Add a field to items


Add it to `ItemData` (and `ItemData::new`, `Debug`), follow AGENTS.md §5.1, decide whether
`ItemSummary` needs it (only non-secret display data), then the editor (`pages.slint`
EditorPage + `app.slint` property + `open_editor` / `save_item` in the controller), the item
page, import/export if other managers have it, and tests.

## Add a screen or a page


1. Add the component to `pages.slint` (or a new `.slint` file imported by `app.slint`).
2. Add a `Panel` variant in `model.slint` if it is a page, its properties and callbacks to
   `AppWindow` in `app.slint`, and the `if root.panel == …` block.
3. Wire callbacks in `Controller::wire` with the `on!` macro; put the logic in
   `controller/features.rs` or a new submodule of `controller`.
4. Messages go in `model.slint` (`Messages`), with new `error::` / `notice::` codes.
5. Add steps to `src/tests.rs` and a shot to `examples/screenshots.rs`, then review the PNG.

Tool pages (generator, health, kit, import & export, settings, authenticator) take the full
width; the item list is shown only for the item page and the editor.

## Icons


Field and index icons are Lucide (ISC) paths in the `Glyphs` global of `icons.slint`, one path
per icon on a 24 × 24 grid, drawn with a 2-unit round stroke. To add one, convert the Lucide SVG
elements (paths, circles, rects, lines) into a single path string — keep a subpath's first
`m` absolute — add the property, its branch in `Glyph`, and a colour in `FieldColors` if it
needs one. Brand icons for import sources come from Simple Icons (CC0); card network marks are
drawn.
