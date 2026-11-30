# `crates/browser` (vault-browser) and `apps/extension/`

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


The extension holds no secrets. `origin.rs` decides which saved website belongs to which page
(exact scheme, host and port; https only) and which site a page may use passkeys for,
`lookalike.rs` which saved site a page only looks like (from the vault's own sites, offline)
and how a host is shown (punycode when it mixes scripts), `kit.rs` the emergency kit's keys
recognised in what a page sends, `rules.rs` the person's rules per site (never save, no card,
never fill, no passkeys, the payment frames allowed; kept in the device state),
`resources.rs` where a site changes its password and its password rules (the pinned
`password-manager-resources` lists in `data/`, MIT), `protocol.rs` is the JSON it exchanges with the
app (and the oldest extension the app answers, `MIN_EXTENSION_VERSION`: every sealed request
names the extension's version), `pairing.rs` is the connection key and the sealing of every
request and answer, `service.rs` answers
from an open vault (with the item lock as a `Gate`), `window.rs` the token that opens the extension's window
for the person (Windows Hello or the item lock's answer first), `host.rs` is the native host's relay
between the browser and the app's pipe, run by the desktop app's own executable when a browser
starts it with the extension's origin (`apps/desktop/src/main.rs`). In `apps/extension/`,
`manifest.json` is the Chromium browsers' manifest and `manifest.firefox.json` Firefox's (the app
writes each into a folder of its own), `popup.js` is the extension's window (its views and their
rules in `popup/`; `popup/window.js` and `window-worker.js` its verify view and token), `link.js` its connection key (agreed with the app by
ECDH), the sealing of each request and the opening of each answer, and
`fill.js` the function that types a login into a page, `card-fill.js` and `cards.js` the
payment fields and the cards typed into them (another site's frames only once approved),
`signals.js` a site's WebAuthn Signal API calls, `content.js` + `fields.js` the
content script (sign-in fields, submitted forms, a password pasted, the warnings), `kit.js` the
emergency kit's keys refused in every page (every frame, at `document_start`), `agent.js`
whether an AI agent or a program drives the browser (then nothing is shown in pages),
`inline.html`/`inline.js` the frame shown under a field (and its warnings), `background.js`
the worker between them and the app, `generator.js` the
reading of a site's password rules, `app.js` the native messaging calls, `update.js` the
extension reloading itself into the newer version the app wrote into its folder. Passkeys:
`passkeys-page.js` (in the page's own world, in front of `navigator.credentials`), `passkeys.js`
(the relay), `passkey-worker.js` (the worker's side) and `passkey.html`/`passkey.js` (the window
where the person chooses). See
[apps/extension/README.md](../../apps/extension/README.md). Tests: `cargo test -p vault-browser` and
`node --test apps/extension/test/fill.test.mjs apps/extension/test/fields.test.mjs apps/extension/test/background.test.mjs apps/extension/test/link.test.mjs apps/extension/test/generator.test.mjs apps/extension/test/passkeys.test.mjs apps/extension/test/popup.test.mjs apps/extension/test/update.test.mjs apps/extension/test/kit.test.mjs apps/extension/test/cards.test.mjs`.

Rules for this part: UI in a page only as the extension's own frame (`inline.html`, at the
session's address `chrome.runtime.getURL` gives), never as page DOM, and every click there goes
through the visibility check; nothing in pages while an agent drives the browser; no new permission without
a threat-model note; passwords are made, copied and decided on by the app, not the extension;
the extension stays free of packages and build steps.
