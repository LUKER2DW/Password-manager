# Privacy policy

**The apps collect nothing about you.** There is no account with the project, no telemetry, no
analytics, no crash reports and no advertising, and the project runs no server of its own. Your
vault is one encrypted file on your devices; it goes only where you sync it, and it opens only
with your master password and your Secret Key, which never leave your devices.

Automatic backups are encrypted vault copies in the app's local `backups` folder. The app
only syncs the live vault, and each backup opens with the credentials it was saved with.

What does leave a device is listed below, all of it: where it goes, when, and how to turn it
off. Anything not listed here is not sent.

## The desktop app (Windows)

| What is sent | To | When | On or off |
|---|---|---|---|
| A request for the project's newest release, then that release's `manifest.json` and its signature; when the release has a newer browser extension than the app's, its zip; when the release is newer than the app, its program (`vault-desktop.exe`), which installs itself | GitHub (`api.github.com`, `github.com` and GitHub's file store) | Half a minute after the app starts, then once an hour while it runs, and when you press **Check for updates** | **On by default**, so a fix reaches every computer soon after it is released. The first screen of a new vault says so, with the switch; later, **Settings → About → Look for updates by itself**; **Install updates by itself** (on by default) off, the program is downloaded only when you press **Install now**. The button always works |
| The first five hex characters of each password's SHA-1 hash, with padded answers | Have I Been Pwned (`api.pwnedpasswords.com`) | When you check saved logins or press **Check for leaks** for one unsaved password in Password health. With the leak watch on, missing or changed logins and day-old results are checked in the background, including when Password health opens | Off until you ask. The leak watch is off by default |
| Website icons: a request for each saved website's icon, including a recognized bank's website when a bank account has no saved URL. When the saved address gives none, the same site with or without `www.` and its main domain (`bank.example` for `login.bank.example`) are asked too. Each request is made as a common browser makes it (a current Chrome's User-Agent, the language always `en-US`, the usual `Accept` and `Sec-Fetch-*` headers, and a `Referer` of the site's own home for its pictures), so it says nothing about the app or your language; a site that answers that request without an icon is asked once more with the app's own plain request (`vault icon fetcher`, no language), as some sites refuse a browser's name from a program. Cookies a site sets while it is asked are sent back only to that site during that one fetch, kept in memory and then dropped. A well-known site that gives no icon shows its brand mark bundled with the app (Simple Icons), which needs no request | Each website itself, at its own address over HTTPS (never a third-party icon service). Windows may fetch a missing intermediate certificate from the address the site's certificate names, as browsers do | While website icons are on; each site once, again after a day if it couldn't be reached and after a week if it had no icon | Off by default (**Settings → Privacy**) |
| An icon or picture link you choose for an item or folder | That address | When you choose it | Only when you do |
| One HTTPS request (`HEAD /`, no cookies, nothing of the vault) to see whether Windows trusts the site's certificate | The site the browser extension is on, at its own address | The first time the extension lists or fills there while the app runs | **On by default** while the browser extension is: **Settings → Browser extension → Check a site's certificate before filling** |
| A Brazilian postal code (CEP): its eight digits, nothing else | ViaCEP (`viacep.com.br`) | When you press **Fill in from the CEP** on an identity | Only when you do |
| Your vault, sealed (the same encrypted file, never your keys) | Your own folder, WebDAV host or sync server | When the vault opens, after each save, every 5 minutes and when you press **Sync now** | Off until you set sync up (**Settings → Sync**) |

**Installed with the installer**, the app itself asks GitHub nothing about updates: Vault's
update service does, for the whole computer.

| What is sent | To | When | On or off |
|---|---|---|---|
| The same anonymous request for the project's newest release, its `manifest.json` and signature; when the release is newer, its installer (`Vault-Setup-<version>.exe`) | GitHub (`api.github.com`, `github.com` and GitHub's file store) | Two minutes after the computer starts, then once an hour, and when someone presses **Check for updates** | **On by default** (the installer's last page says so). **Settings → About → Look for updates by itself** turns it off for everyone on the computer; **Install updates by itself** off, the installer is still downloaded and checked but installed only on **Install now**. Uninstalling Vault removes the service |

The service sends nothing about you, your vaults or this computer beyond what any download
does (your address, the user agent `vault-password-manager`). A **portable copy** asks GitHub as
the app does above, and downloads the new program only when you press **Install now**.

After Windows Hello authorizes a browser request and Vault accepts it, Vault sends a local
Windows notification showing the action, site and account. Windows may retain these details
in notification history. The banner uses a cached site icon when available or the Vault logo.
Settings → Appearance → Notifications controls Windows notifications.

The optional Documents/Vaults folder uses the Windows account's Documents location. If that
folder is already managed by OneDrive or another sync provider, that provider can copy the
encrypted vault files. The item's PIN and the vault's Secret Key stay outside the folder.

Downloaded website icons are stored inside the encrypted vault and travel with it when you
sync. The apps reuse those icons before asking websites again, and keep a sealed local cache
for extra downloads and fetch outcomes. Turning website icons off stops automatic requests
on that device. Previously saved icons stay encrypted in the vault.

The browser extension's link to the app is a local pipe on your computer, off by default.
Links the app opens (a release page, a website) open in your browser when you click them.

## The phone app (Android)

Settings → Appearance → Notifications enables local Android notifications for incoming sync
changes, sync problems, a new app version, and newly detected leaks. The phone asks permission
when enabled on Android 13 and later. Android's channel settings control each category.
Notifications contain generic text without vault names, account details or credentials.

| What is sent | To | When | On or off |
|---|---|---|---|
| A request for the project's newest release and its manifest and signature; the new app when you install it | GitHub, or your own sync server if you choose it | While a vault is open: when it opens and then once an hour (from your server: after syncing), and when you press **Check for updates** | **On by default**. The first screen says so, with the switch; later, **Settings → About and updates** (where updates can come from your server instead) |
| The leak check and leak watch, as on the desktop | Have I Been Pwned | When you check a saved login or an unsaved password in **Settings → Password health**. With the leak watch on, missing or changed logins and day-old results are checked in the background, including when Password health opens | Off until you ask. The leak watch is off by default |
| Website icons, as on the desktop | Each website itself | While website icons are on | Off by default (**Settings → Appearance**) |
| Your vault, sealed | Your own folder, WebDAV host or sync server | When the vault opens, after each save and every few minutes | Off until you set sync up |
| One HTTPS request for a website's public list of apps, `https://<site>/.well-known/assetlinks.json` (and, when that file points to other lists, up to four more at the addresses it names): the site's name is in the address, nothing of your vault, your logins or your device goes with it | That website itself (and the places its file names) | When an app (not a browser) asks to fill a login or use a passkey for that website and you tap its field or its sign-in; the answer is kept on the phone a day (yes) or an hour (no); and when you unlock the vault after an app's login waited in it while locked, to offer linking it to that website's login (only for the website that app named, and not again while a yes is kept) | Only then: a browser's pages, and apps that name no website, ask nothing |

Filling logins and passkeys into other apps and websites happens on the phone, between the app
and Android: nothing is sent for it, but for the check above. That check is how the site says
which apps may use its sign-ins (Digital Asset Links): without it, an app could name any
website and be handed its login. The site sees the request as any visit (the phone's address
and the time); it learns that some app on the phone asked for its sign-in, not which login.

While quick unlock is current, Android can show account labels for their verified sites or
signed apps after Vault's process restarts. The local label cache contains no passwords or
codes. Android Keystore protects it with a key usable only while the phone is unlocked.
The cache stays on the phone. Verified Android app icons can sync with the encrypted vault,
alongside the website icons. The app draws them locally from the installed packages.

## The browser extension

It talks only to the desktop app on the same computer (the browser's native messaging, then a
local pipe), and only on pages you open. It sends nothing to the internet itself and downloads
nothing: a newer version comes from the desktop app's own folder.

## The sync server (yours)

The server is a program you run yourself, for your own devices; the project never sees it.
It keeps each device's sealed copy of the vault, the devices' names and public keys, and the
invites' digests ([SERVER.md](SERVER.md)), and sees what any server sees of a request (the
address it came from, its time and size). It sends nothing anywhere unless you start it with
`--app-updates`: then it asks GitHub for the project's newest release every 6 hours, and
downloads its manifest and the new phone app when there is one.

The optional Docker host timer contacts GitHub, GHCR and the public Sigstore trust
metadata service to check and verify server releases. Those requests carry public
release and image identifiers.

## The command line (`vault`)

It syncs when you ask it to (`vault sync`, or `s` in its full-screen interface), to the place you
set up, checks a new master password against known breaches only with `--check-leaks` (the five
characters above), and sends nothing else. The agent of `vault unlock` talks only to commands of
the same user on the same computer, through a local socket.

## What GitHub, Have I Been Pwned, ViaCEP and the sites asked about apps see

Each request shows them the address it comes from and its time, as any website sees. An update
check carries nothing about you, your vault or your device: a general program name and no
version, cookie or identifier. The leak check carries the five characters above, an address
lookup the CEP you typed, and a site's list of apps only its own address. Their own privacy
policies apply to what they keep.

## Questions

Report a problem with what an app sends as [SECURITY.md](../SECURITY.md) describes.
