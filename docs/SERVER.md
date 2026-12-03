# Running your own sync server

`vault-server` lets the phone, the PC and every other device sync one vault without a cloud
drive. It is small (one binary that needs little memory), does no hashing, and **never sees
anything that opens the vault**. Design and protocol: [spec/SYNC.md](spec/SYNC.md) §5.3.

## What it keeps

```text
/data/store.lock                             locked while the files below are changed
/data/admin-invites.json                     invites made with `vault-server invite` (digests)
/data/vaults/<vault id>/enrolled.json        each device's id, name and Ed25519 public key
/data/vaults/<vault id>/invites.json         invites made by a device already in (digests, and who made each)
/data/vaults/<vault id>/generation           changes whenever a copy is written or removed
/data/vaults/<vault id>/copies/<device>.vault  each device's sealed copy of the vault
```

There is no password, no password hash, no Secret Key, no vault key and no KDF parameter in
there. The copies are the same sealed files as the vault on your devices: they open only with
the master password **and** the Secret Key, and the Secret Key never travels through the
server.

## What it can and can't do if someone takes it over

| They try | What happens |
|---|---|
| Read the passwords | They can't: sealed copies and public keys only |
| Put an older copy back (undo a password change) | Every device refuses it: each remembers the last version it saw from every other device |
| Hand two devices two different copies | Refused as a fork |
| Swap in a weaker password hashing or a key of their own | Refused: a device opens another device's copy with its own vault key, and the server never supplies a key or a parameter |
| Add a device of their own | It can't open anything without the master password and the Secret Key, and the vault's own device list (inside the sealed copy, where the server can't edit it) doesn't have it, so its copies are refused |
| Delete everything | Nothing is lost: every device has the whole vault. Sync again and the copies come back |
| Stop answering | Sync waits; the apps say "Not synced since …" |

What it does see: how big each copy is, when each device writes, and how many devices there
are.

## Set it up (Docker + Tailscale)

The server is best kept off the open internet. [Tailscale](https://tailscale.com) (free for
personal use) gives your devices a private network and real HTTPS certificates. (For devices
that can't run Tailscale, see *Running it publicly* below.)

1. On the machine that will run it (a mini PC, a Raspberry Pi, a NAS, a small VPS), install
   Docker and Tailscale and sign Tailscale in.
2. From a copy of this repository (only `apps/server/compose.yaml` is needed):

   ```sh
   docker compose -f apps/server/compose.yaml up -d
   ```

   It runs the image each release publishes (`ghcr.io/luker2dw/vault-server`, for amd64 and
   arm64 such as a Raspberry Pi), listens on `127.0.0.1:8750` of that machine only and follows
   the project's releases for the phone app's updates (below). `up -d --build` builds the
   same image from the copy instead.
3. Put HTTPS in front of it, for your tailnet only (or let the server do it: without Docker,
   `vault-server serve --tailscale` runs the same `tailscale serve` itself, prints the
   `https://<machine>.<your-tailnet>.ts.net` address and keeps it, so `invite` needs no
   `--address`; with Docker and nothing else installed, see *Tailscale in Docker* below):

   ```sh
   tailscale serve --bg --https=443 http://127.0.0.1:8750
   ```

   The address is then `https://<machine>.<your-tailnet>.ts.net`. Install Tailscale on the
   PC and the phone too, signed in to the same account.
4. Make an invite for the first device:

   ```sh
   docker compose -f apps/server/compose.yaml exec vault-server vault-server invite \
     --address https://<machine>.<your-tailnet>.ts.net
   ```

   It prints the invite (32 letters and digits, good once for 24 hours) and, with
   `--address`, one `vaultsync:` link that holds the address, the certificate's pin (with
   `serve --tls`) and the invite, and that link's QR code. Without `--vault` it starts a new
   vault: the first device of a vault joins with it, whichever vault is open there. For a
   vault already on the server, use **Add a device** on a device that syncs it (step 6), or
   make the invite with `--vault <id>` (`vault-server list` shows the ids; the command lists
   them too), which also sets up a phone that has no vault yet. `--no-pin` leaves the pin out
   (a server reached through a proxy with a certificate of its own).
5. On the PC: **Settings → Sync → Use a server…**, paste the link (or type the address, the
   pin if there is one, and the invite, each in its own field), **Join**. On the phone:
   **Settings → Sync**, scan the code or paste the link, or **Type the address**.
   (CLI: `vault sync --join "<link>"`, or
   `vault sync --server https://<machine>.<tailnet>.ts.net --invite <invite>`.)
6. More devices: **Settings → Sync → Add a device** on the PC shows a QR code and a
   `vaultsync:` line, good once for an hour. Scan it on the phone, or paste the line into
   **Invite** on another computer. (CLI: `vault sync --add-device`, then
   `vault sync --join "<line>"` on the other device.) The new device still needs your master
   password and Secret Key to open the vault.

Without Docker: take `vault-server-linux-x64`, `vault-server-linux-arm64` or
`vault-server-windows-x64.exe` from the [latest release](https://github.com/LUKER2DW/Password-manager/releases/latest)
(or `cargo build --release -p vault-server`), then
`vault-server --data /var/lib/vault-server serve --app-updates LUKER2DW/Password-manager`
under a service manager, with the same `tailscale serve` in front.

### Tailscale in Docker

`apps/server/compose.tailscale.yaml` runs Tailscale in a container beside the server, so the
machine needs Docker only. Tailscale joins your tailnet as a machine named `vault`, gets the
HTTPS certificate of `vault.<your-tailnet>.ts.net` and passes the requests to the server, which
is reachable nowhere else (not even on the machine's own network).

1. In Tailscale's admin console: **DNS** → MagicDNS and HTTPS certificates on; **Settings →
   Keys** → generate an auth key.
2. `TS_AUTHKEY=tskey-auth-… docker compose -f apps/server/compose.tailscale.yaml up -d`
3. `docker compose -f apps/server/compose.tailscale.yaml exec vault-server vault-server invite --address https://vault.<your-tailnet>.ts.net --no-pin`

Plain `http://` is accepted by the apps only to this computer or to a Tailscale address
(`100.64.0.0/10`), where WireGuard already encrypts the traffic. Anything else must be
`https://`. (That is for this server, whose requests are signed and carry no password. A
WebDAV place, which sends its password with every request, must be `https://` unless it is on
this computer.)

### Behind a proxy (`--proxied`)

Behind `tailscale serve`, Caddy or Docker's published port, every request reaches the server
from the proxy, so it would count all your devices and every stranger as one address: a
stranger's failed tries would then slow down everyone's enrollment. `--proxied`
(`VAULT_SERVER_PROXIED=true`) counts each client by the address the proxy puts last in
`X-Forwarded-For` instead (Tailscale, Caddy and nginx all set it), and caps the connections
in all only (they all come from the proxy). It is on by itself with `--tailscale` and
`--funnel`, and set in both compose files.

Set it **only when nothing but the proxy can reach the port** (listening on 127.0.0.1, or on
Docker's network behind Tailscale's container). A client that reaches the port itself could
name any address there and get past the limits per address. It gets nothing more: the
invites, the signatures and the copies don't depend on those limits. `--proxied` and `--tls`
don't go together (the proxy does the HTTPS).

### Running it publicly (Tailscale Funnel)

[Funnel](https://tailscale.com/kb/1223/funnel) opens the same `https://<machine>.<tailnet>.ts.net`
address to the whole internet, for a device that can't run Tailscale (a work computer, a phone
with another VPN). The HTTPS is still Tailscale's, ended on your own machine; Tailscale's relays
pass the encrypted connection on and see only the name and the addresses.

- Without Docker: `vault-server serve --funnel` runs `tailscale funnel --bg --https=443` in
  front of the server (and turns `--proxied` on). The tailnet's policy must allow Funnel for
  that machine (the `funnel` node attribute, in the admin console). `tailscale funnel reset`
  closes it again.
- With `compose.tailscale.yaml`: its comment at the top has the `serve.json` with the
  `AllowFunnel` line; put it in place of the one at the end and run `up -d` again.

What changes once it is public:

| | Tailnet only | Public (Funnel) |
|---|---|---|
| Who reaches the health check and the enrollment | your tailnet's devices | anyone |
| What a stranger gets without an invite | nothing | the same answer to every try, slowed after 20 failures (`invite`, then 429), never which vaults or devices are there |
| Guessing an invite | — | 128 random bits, a few tries a minute per address: not possible |
| Flooding it | your own devices | anyone: the limits below hold it (per client with `--proxied`), but a large flood from many addresses can still make sync slow or fail for a while |
| What leaks if someone gets in | sealed copies only (the table above) | the same: the copies open only with the master password and the Secret Key |
| Who sees that you sync, when and how much | Tailscale's relays at most | the same, and anyone can see that a vault server answers at that name (the name is in the public certificate logs either way) |

So the vault's secrets are as safe either way; what Funnel costs is availability (anyone can
try to slow the server down) and a little privacy (that the server exists). Keep the server up
to date (`--self-update`, or Docker's `pull`), keep admin invites short (`--hours`), and turn
Funnel off when no device needs it.

## Or on your home network, with its own HTTPS

No Tailscale and no domain name: the server can do HTTPS itself, with a certificate the
devices pin.

```powershell
vault-server --data D:\vault-server serve --listen 0.0.0.0:8750 --tls
```

On first start it makes a small certificate authority in `<data>/tls/` (keep that folder:
replacing it changes the pin, and every device must join again). It prints the addresses to
give the app, one per network address of the computer:

```
  https://192.168.1.10:8750#pin=3f1c…e09a
```

It prints the pin on its own too. In **Settings → Sync → Use a server…** the address goes in
**Server address** and the pin in **Certificate pin**; or `vault-server invite --address
https://192.168.1.10:8750` prints one link with both and the invite, to paste or scan. The
`vaultsync:` line from **Add a device** carries the pin on to the phone. The pin is
the SHA-256 of that authority. A device fetches the authority from `/v1/certificate`, refuses
it unless its hash is the pin, and then trusts only it for this server: someone else on the
network can't stand in for the server, and the system's certificate roots play no part. The
server's own certificate is made again at each start for the computer's current addresses
(`--tls-name` adds a name), so the pin stays when the address changes; the address typed in
the app has to be changed by hand then.

The computer's firewall asks once whether the server may take connections: allow it on
private networks only. Keep the port closed on the router: this is for your own network.

## A second server as a backup

A vault can sync through two servers: if the main one is down (the computer it runs on is
off, the network is out), every device keeps syncing through the other, and the main one
catches up in the first round after it answers again. Run a second `vault-server` anywhere
(another computer, a NAS, a cheap VPS behind Tailscale), make an invite there with
`vault-server invite`, then on a computer that already syncs: **Settings → Sync → Add a
backup server**, with its address and that invite. From then on **Add a device** puts an
invite for both servers in the line it shows, and a phone set up with it joins both.

Each server keeps its own list of devices and its own copies; removing a device from the
vault (Settings → Sync → Remove) makes every device refuse its copies wherever they come
from.

## Updates of the phone app

The phones take their updates from GitHub by default (Settings → About and updates). A phone
can take them from its sync server instead (**Get updates from: My vault server**), which
hands the phone app's updates to the phones that sync through it: then the phones never ask
GitHub themselves, and an update doesn't have to be copied to each phone by hand.

**From the releases, by itself.** With `serve --app-updates LUKER2DW/Password-manager` (or
`VAULT_SERVER_APP_UPDATES`, which `compose.yaml` sets), the server asks GitHub for the newest
release a minute after it starts and then every 6 hours. When that release carries a newer
phone app than the one here, it downloads the release's `manifest.json` and its signature,
checks the signature against the project's manifest keys (docs/CODE_SIGNING.md), downloads the
package, checks its size and SHA-256 against that manifest, and keeps it with the manifest and
the signature unchanged; the phones offer it in **Settings → Updates**. Its log also says when
a newer server is out. That is one anonymous request to GitHub every 6 hours, two small ones
for the manifest and its signature, and the package when there is a new one; nothing about the
vaults or the devices is in them. Without the option it asks nothing. `vault-server fetch-app`
does the same once, now.

**By hand.** A release's APK, with that release's `manifest.json` and `manifest.json.minisig`
beside it (download all three from the release page):

```bash
vault-server publish-app vault-mobile-android-0.5.0.apk --version 0.5.0 --manifest manifest.json
# Docker: copy them in first
docker compose -f apps/server/compose.yaml cp vault-mobile-android-0.5.0.apk vault-server:/data/
docker compose -f apps/server/compose.yaml cp manifest.json vault-server:/data/
docker compose -f apps/server/compose.yaml cp manifest.json.minisig vault-server:/data/
docker compose -f apps/server/compose.yaml exec vault-server vault-server publish-app /data/vault-mobile-android-0.5.0.apk --version 0.5.0 --manifest /data/manifest.json
```

The server checks that the manifest is signed by a project key and lists this very APK before
it publishes anything. Without `--manifest` it still publishes, but the phones refuse such an
update: an APK of your own build, which the release's manifest doesn't list, can't be handed
out this way.

On the phone, with updates from the server, **Settings → Updates → Check for updates** (or
wait: it looks after syncing), then **Install**. The phone checks the release's manifest and
signature the server hands on, itself: signed by a project key, for that version, newer than
the app, listing the package the server has. It then fetches the package with its device key,
checks its size and SHA-256 against that, checks that it is this app, newer, and signed with
the same certificate, and hands it to Android, which asks you and installs it only if it is
signed with the same key as the app already there. Someone who took the server over can
withhold an update, never make the phone take one the manifest key didn't sign; and the phone
never installs anything without you. The APKs are signed with the app's release key, which only the release workflow
(a secret of its `release` environment) and the maintainer's own computer hold: whoever
has that key can make updates, so it never goes near the server.

## Look after it

- **List devices:** `vault-server list` (in Docker: `docker compose … exec vault-server
  vault-server list`).
- **A lost phone:** remove it from the PC (**Settings → Sync → Remove**, or
  `vault sync --remove <id>`; on the server, `vault-server remove` is safe to run while it
  serves). That takes its key off the server and puts it in the vault's
  list of removed devices, so every device refuses its copies. The phone still has the copy
  it had, which opens only with the master password and the Secret Key; if you want to be
  sure, change the master password too, and every device follows.
- **Backups:** not needed for safety (every device has the whole vault), but a copy of the
  volume does no harm and holds nothing that opens the vault.
- **What it holds:** `vault-server status` prints its version, the data folder, how many
  vaults and devices, the phone app it hands on and its own certificate's pin.
- **Updates of the server, in Docker:** `docker compose -f apps/server/compose.yaml pull`,
  then `docker compose -f apps/server/compose.yaml up -d` (or, building from source:
  `git pull`, then `up -d --build`). With `--app-updates` the log says when a newer one is
  out. An operator can opt in to the host-side timer described below.
- **Updates of the server, as a program** (the Linux or Windows program of a release, run by
  systemd or as a Windows service): `vault-server update` takes the newest release's program
  for this platform now; `serve --self-update` (`VAULT_SERVER_SELF_UPDATE=true`) does it by
  itself every 6 hours. Either way the release's `manifest.json` and its signature are checked
  against the project's manifest keys first, the program against the size and SHA-256 that
  manifest lists, and the new program must say the release's version before it takes the old
  one's place (kept beside it as `vault-server.old`). Under `--self-update` the server then
  stops with exit code 75, so the service manager starts the new one: with systemd, give the
  unit `Restart=always`. A program of your own build is replaced by the release's.

### Scheduled Docker updates

Use `apps/server/update-release.py` for an existing running instance of the release image.
It checks the stable GitHub release, verifies its signed manifest with Minisign, and verifies
the OCI image index with GitHub's build attestation. It pulls by digest and compares the
program in the image with the signed binary's size and SHA-256 before starting it. It reuses
the installed Compose configuration and data mount. A failed deploy or health check triggers
an attempt to redeploy the former image. The same healthy version does not restart.

The included units expect Python 3, Docker Compose, Minisign and a GitHub CLI with
`gh attestation verify --bundle`. The public release attestations require no login. Install
the script as `/usr/local/libexec/vault-server-update.py` and the `.service` and `.timer`
under `/etc/systemd/system`. The units also search
`/usr/local/libexec/vault-update-bin` for the verifier programs. Create
`/etc/vault-server-update.conf` with these settings for a regular Compose instance using
`/opt/vault-server/compose.yaml`.

```ini
VAULT_UPDATE_MODE=compose
VAULT_UPDATE_PORT=8750
```

For a managed Sentinela service, select `VAULT_UPDATE_MODE=sentinela` and its assigned
loopback port. Install Sentinela's `deploy-service-image.py` as
`/usr/local/libexec/deploy-service-image.py`. It expects one image-only service, already
pinned by digest, in the protected project's `compose.yaml` written as JSON.

After setting up the unit, run `sudo systemctl daemon-reload` and
`sudo systemctl start vault-server-update.service` to apply or verify the current release.
Enable the daily timer with `sudo systemctl enable --now vault-server-update.timer`.
Check the last result with `journalctl -u vault-server-update.service` and the next
run with `systemctl list-timers vault-server-update.timer`.

## Limits it enforces

| What | Limit |
|---|---|
| One copy | 64 MiB |
| Devices per vault | 32 |
| Invites waiting, per vault | 8 |
| Requests per device | a burst of 120, then 2 a second |
| Failed or unsigned requests per address | a burst of 20, then 10 a minute (then 429); behind a proxy, per client with `--proxied` |
| Clock difference allowed | 5 minutes (a device with a wrong clock is told so) |
| Long-polls open per device | 4, each up to 60 seconds |
| Connections open | 512 in all, 128 from one address (an IPv6 /64 is one address; a proxy in front is one for all its devices, so with `--proxied` only the 512 in all) |
| A request's headers | must arrive within 30 seconds; an idle connection is closed after 30 seconds |
| An answer the client stops reading | the connection is closed after 60 seconds |
| TLS handshakes (`serve --tls`) | 64 at once, 16 from one address, each within 10 seconds |
| Requests in flight, all together | 256 (then 503, "busy") |
| Requests in flight from one client | 32 (then 429) |
| How long one request may take | 90 seconds (then 408) |
| Copies being uploaded at once | 4, one per device; one must arrive within 60 seconds |
| Copies and app packages being sent at once | 4, two per device |
| An enrollment's body | 4 KiB |
| Any other request's body | 64 KiB, arrived within 15 seconds (then 408) |

A device that syncs normally makes a handful of requests a minute: one waiting long-poll,
and a list plus one upload after each change.

## How it holds up

- **Nothing big from strangers.** An upload is read only once its whole signature is checked:
  the app sends the copy's SHA-256 with the request (it is what the signature covers), and
  the copy that arrives must match it. (An older app that doesn't send it gets the lighter
  check first, its device named and enrolled and its clock right, then waits for the one
  slot such copies share and costs its address one try until its signature is checked.)
  Every other body is at most 64 KiB, so an address that isn't a device can make the server
  read almost nothing, and its failures count against its allowance.
- **No connection held forever.** A client has 30 seconds to send a request's headers and is
  dropped when it stops reading an answer for a minute; connections are capped in all and
  per address, TLS handshakes too. Rate limits count an IPv6 /64 as one address, since one
  home or phone network may pick any address in it.
- **A leaked admin invite can't get into a vault in use.** `vault-server invite` without
  `--vault` only starts a vault (one with no device yet): offered for a vault that has
  devices, it is refused and left unused. Devices join a vault in use with an invite from a
  device already in (Add a device) or one made with `--vault <id>`.
- **Memory for answers.** Copies and app packages are sent from their files a piece at a
  time (64 KiB in memory each), four at a time, two per device, so downloads can't fill the
  memory. A vault's
  live state is made only for an enrolled device, never for a stranger's enrollment try.
- **One change at a time to the files.** The devices, the invites and the copies are
  changed under one lock, held in memory and on `store.lock`, so the admin commands run
  beside a serving server wait their turn: two changes at once never undo each other (a
  removed device can't come back because a request was answered meanwhile), and an invite is
  used once even when two devices try it together.
- **A removal holds at once.** A device taken out while one of its requests was under way
  changes nothing after it: its copy, a removal or an invite it asked for is made only if it
  is still enrolled at that moment, and nothing read for it is handed over once it is gone.
  The next listing agrees with the removal, also one made by `vault-server remove`, which is
  safe to run beside a serving server (if it is cut short, running it again finishes it).
  The invites a device made end with its place in the vault, also those made before it was
  removed. (Invites made for a vault with `vault-server invite --vault` by an older version
  record no maker and are no longer taken: make them again. Admin invites for a new vault are
  not affected.)
- **Strangers learn nothing.** Without a good invite an enrollment always gets the same
  answer; whether a device id is enrolled or a vault is full is told only to someone holding
  one. A signed request that no enrolled key verifies gets 401 `unknown_device` whether the
  device is unknown or the signature is wrong, so no one can find out which device ids are
  enrolled.
- **A device's place can't be taken.** An invite enrolls a new device id only; one already
  enrolled is refused (409). A device that lost its key joins again as a new device.
- **Files only the server reads.** On Linux (and in the image) the data folder's files are
  0600 and its folders 0700, written beside their place and renamed over it, with the folder
  synced too, so a power cut leaves the old file or the new one.
- **Answers no one keeps.** Every answer says `Cache-Control: no-store`, `nosniff`, no
  referrer and a content policy that allows nothing.
- **Stopping.** Ctrl+C or the SIGTERM Docker sends lets the requests under way finish.
- **The container** runs as a user that isn't root, on a read-only file system with no
  capabilities, at most 512 MiB of memory (four 64 MiB uploads fit), 128 processes and 4096
  open files, its logs capped at 30 MB.
