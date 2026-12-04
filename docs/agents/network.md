# Network use: every allowed use (security rule 5)

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->

AGENTS.md §4.1 rule 5 is the rule; this is its full list. When a use is added, list it here
and in docs/PRIVACY.md (what each app sends).

5. **No network in `core`.** Network use anywhere is opt-in and per action: website icons
   (setting, off by default), the leak check (button; k-anonymous, 5 hex chars of SHA-1,
   padded, for saved logins or a password typed into Password health) and the leak watch
   (checks missing or changed items and refreshes day-old results while open, including on entry to Password health; setting, off by default), an icon
   site or picture link chosen for an item or folder, a Brazilian CEP looked up on a click
   (`vault_platform::postal_code`, the eight digits only), a website's Digital Asset Links
   file when an app on the phone asks to fill a login or use a passkey for that site (one
   HTTPS GET of `/.well-known/assetlinks.json`, nothing of the vault, the answer kept a day or
   an hour; `vault_platform::asset_links`, `vault_mobile::asset_links`), the certificate of the site the
   browser extension is on, checked once per site and run against Windows' trust store before
   a fill (`vault_platform::site_check`; a setting, on by default), sync to a place the person set up
   (sealed copies only), the apps' updates (GitHub's release list, one anonymous request:
   looked at by the desktop and the phone every hour while they run and on the **Check for
   updates** button, a setting on by default so a fix reaches everyone, told on each app's
   first screen with its switch (docs/PRIVACY.md); the phone may take them from its sync
   server instead; an installed desktop copy leaves them to its update service, `apps/updater`,
   whose hourly look and installing are the computer's two switches;
   `vault_platform::updates`), with the desktop app taking the browser
   extension's zip of that release when it is newer than the extension it has (unless the
   person chose a folder of theirs), checked against the size and SHA-256 the release's
   signed manifest lists (`vault_platform::extension_source`). Every updater fails closed: a
   release counts only with its manifest signed by one of `RELEASE_KEYS`
   (`vault_sync_wire::releases`), and a sync server following
   the releases (`--app-updates`, its owner's choice; `apps/server/src/updates.rs`).
   The optional Docker host timer reads the public release manifest and image attestations
   from GitHub and pulls the verified image from GHCR (`apps/server/update-release.py`).
   Nothing is sent to a
   third-party service for icons. Links handed to the OS to open are `http(s)` only
   (`vault_platform::browsers::web_link`). The browser extension's link is local only (a
   named pipe), off by default.
