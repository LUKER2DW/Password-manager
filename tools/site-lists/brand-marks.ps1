# Refreshes the brand marks the website icons fall back on: when Website icons is on and a
# site gives no icon of its own (it blocks the request, or builds its page with JavaScript),
# its mark is drawn instead, offline (crates/platform/data/brand-marks.txt, read by
# crates/platform/src/website_icons/marks.rs).
#
# The marks come from Simple Icons (https://simpleicons.org/), CC0 1.0, at the version pinned
# below. A mark whose entry names another licence is left out. Run it by hand (update.ps1 runs
# it too) and commit the result; the apps never fetch it.
#
#   pwsh tools/site-lists/brand-marks.ps1
#
# Each line of the file is a site's domain, a tab, the mark's Simple Icons slug, a tab, its
# brand colour (RRGGBB) and a tab and its SVG path (on a 24 x 24 grid). Lines are sorted.

$ErrorActionPreference = 'Stop'
$data = Join-Path $PSScriptRoot '..\..\crates\platform\data'
$version = '16.39.0'
$base = "https://cdn.jsdelivr.net/npm/simple-icons@$version"

# The sites, kept by hand: popular ones first, and those that turn away the app's request.
# A site's subdomains share its mark (accounts.google.com is google.com's).
$sites = [ordered]@{
    '1password.com' = '1password'; 'aa.com' = 'americanairlines'; 'acer.com' = 'acer'
    'adidas.com' = 'adidas'; 'airbnb.com' = 'airbnb'; 'airbnb.com.br' = 'airbnb'
    'airfrance.com' = 'airfrance'; 'airtable.com' = 'airtable'; 'aliexpress.com' = 'aliexpress'
    'amd.com' = 'amd'; 'anilist.co' = 'anilist'; 'anthropic.com' = 'anthropic'
    'apple.com' = 'apple'; 'asana.com' = 'asana'; 'asus.com' = 'asus'
    'atlassian.com' = 'atlassian'; 'audible.com' = 'audible'; 'auth0.com' = 'auth0'
    'avast.com' = 'avast'; 'backblaze.com' = 'backblaze'; 'basecamp.com' = 'basecamp'
    'battle.net' = 'battledotnet'; 'binance.com' = 'binance'; 'bitbucket.org' = 'bitbucket'
    'bitwarden.com' = 'bitwarden'; 'booking.com' = 'bookingdotcom'; 'box.com' = 'box'
    'bsky.app' = 'bluesky'; 'cash.app' = 'cashapp'; 'chess.com' = 'chessdotcom'
    'claude.ai' = 'claude'; 'clickup.com' = 'clickup'; 'cloudflare.com' = 'cloudflare'
    'codeberg.org' = 'codeberg'; 'coinbase.com' = 'coinbase'; 'corsair.com' = 'corsair'
    'coursera.org' = 'coursera'; 'crunchyroll.com' = 'crunchyroll'; 'dashlane.com' = 'dashlane'
    'deezer.com' = 'deezer'; 'dell.com' = 'dell'; 'delta.com' = 'delta'
    'deliveroo.com' = 'deliveroo'; 'digitalocean.com' = 'digitalocean'; 'discord.com' = 'discord'
    'docker.com' = 'docker'; 'doordash.com' = 'doordash'; 'dropbox.com' = 'dropbox'
    'duckduckgo.com' = 'duckduckgo'; 'duolingo.com' = 'duolingo'; 'ea.com' = 'ea'
    'easyjet.com' = 'easyjet'; 'ebay.com' = 'ebay'; 'emirates.com' = 'emirates'
    'epicgames.com' = 'epicgames'; 'etsy.com' = 'etsy'; 'evernote.com' = 'evernote'
    'expedia.com' = 'expedia'; 'expressvpn.com' = 'expressvpn'; 'facebook.com' = 'facebook'
    'figma.com' = 'figma'; 'fitbit.com' = 'fitbit'; 'garmin.com' = 'garmin'
    'github.com' = 'github'; 'gitlab.com' = 'gitlab'; 'godaddy.com' = 'godaddy'
    'goodreads.com' = 'goodreads'; 'google.com' = 'google'; 'google.com.br' = 'google'
    'hbomax.com' = 'hbomax'; 'hetzner.com' = 'hetzner'; 'hostinger.com' = 'hostinger'
    'hp.com' = 'hp'; 'huawei.com' = 'huawei'; 'hubspot.com' = 'hubspot'
    'humblebundle.com' = 'humblebundle'; 'icloud.com' = 'icloud'; 'ifood.com.br' = 'ifood'
    'ikea.com' = 'ikea'; 'imdb.com' = 'imdb'; 'instacart.com' = 'instacart'
    'instagram.com' = 'instagram'; 'intel.com' = 'intel'; 'intercom.com' = 'intercom'
    'ionos.com' = 'ionos'; 'itch.io' = 'itchdotio'; 'jellyfin.org' = 'jellyfin'
    'jetbrains.com' = 'jetbrains'; 'kaspersky.com' = 'kaspersky'; 'keepassxc.org' = 'keepassxc'
    'khanacademy.org' = 'khanacademy'; 'klm.com' = 'klm'; 'lastpass.com' = 'lastpass'
    'lenovo.com' = 'lenovo'; 'letterboxd.com' = 'letterboxd'; 'lg.com' = 'lg'
    'lichess.org' = 'lichess'; 'linear.app' = 'linear'; 'lufthansa.com' = 'lufthansa'
    'mailchimp.com' = 'mailchimp'; 'malwarebytes.com' = 'malwarebytes'; 'max.com' = 'max'
    'mcafee.com' = 'mcafee'; 'medium.com' = 'medium'; 'mega.nz' = 'mega'
    'mercadopago.com.br' = 'mercadopago'; 'mi.com' = 'xiaomi'; 'miro.com' = 'miro'
    'motorola.com' = 'motorola'; 'mozilla.org' = 'mozilla'; 'mullvad.net' = 'mullvad'
    'myanimelist.net' = 'myanimelist'; 'namecheap.com' = 'namecheap'; 'namesilo.com' = 'namesilo'
    'netflix.com' = 'netflix'; 'netlify.com' = 'netlify'; 'nextcloud.com' = 'nextcloud'
    'nike.com' = 'nike'; 'nordvpn.com' = 'nordvpn'; 'norton.com' = 'norton'
    'notion.so' = 'notion'; 'npmjs.com' = 'npm'; 'nubank.com.br' = 'nubank'
    'nvidia.com' = 'nvidia'; 'obsidian.md' = 'obsidian'; 'okta.com' = 'okta'
    'oneplus.com' = 'oneplus'; 'ovhcloud.com' = 'ovh'; 'pandora.com' = 'pandora'
    'paramountplus.com' = 'paramountplus'; 'paypal.com' = 'paypal'; 'picpay.com' = 'picpay'
    'pinterest.com' = 'pinterest'; 'playstation.com' = 'playstation'; 'plex.tv' = 'plex'
    'porkbun.com' = 'porkbun'; 'proton.me' = 'proton'; 'qatarairways.com' = 'qatarairways'
    'quora.com' = 'quora'; 'razer.com' = 'razer'; 'reddit.com' = 'reddit'
    'revolut.com' = 'revolut'; 'riotgames.com' = 'riotgames'; 'roblox.com' = 'roblox'
    'ryanair.com' = 'ryanair'; 'samsung.com' = 'samsung'; 'scaleway.com' = 'scaleway'
    'shopee.com.br' = 'shopee'; 'shopify.com' = 'shopify'; 'signal.org' = 'signal'
    'snapchat.com' = 'snapchat'; 'sony.com' = 'sony'; 'soundcloud.com' = 'soundcloud'
    'sourceforge.net' = 'sourceforge'; 'spotify.com' = 'spotify'; 'stackoverflow.com' = 'stackoverflow'
    'steamcommunity.com' = 'steam'; 'steampowered.com' = 'steam'; 'steelseries.com' = 'steelseries'
    'strava.com' = 'strava'; 'stripe.com' = 'stripe'; 'surfshark.com' = 'surfshark'
    'target.com' = 'target'; 'telegram.org' = 'telegram'; 'threads.net' = 'threads'
    'tidal.com' = 'tidal'; 'tiktok.com' = 'tiktok'; 'todoist.com' = 'todoist'
    'trello.com' = 'trello'; 'tresorit.com' = 'tresorit'; 'tripadvisor.com' = 'tripadvisor'
    'trivago.com' = 'trivago'; 'tumblr.com' = 'tumblr'; 'turkishairlines.com' = 'turkishairlines'
    'twitch.tv' = 'twitch'; 'twitter.com' = 'x'; 'uber.com' = 'uber'
    'ubereats.com' = 'ubereats'; 'ubisoft.com' = 'ubisoft'; 'udemy.com' = 'udemy'
    'united.com' = 'unitedairlines'; 'venmo.com' = 'venmo'; 'vercel.com' = 'vercel'
    'vivo.com.br' = 'vivo'; 'vultr.com' = 'vultr'; 'whatsapp.com' = 'whatsapp'
    'wikipedia.org' = 'wikipedia'; 'wise.com' = 'wise'; 'wordpress.com' = 'wordpress'
    'x.com' = 'x'; 'yubico.com' = 'yubico'; 'youtube.com' = 'youtube'
    'zalando.com' = 'zalando'; 'zara.com' = 'zara'; 'zendesk.com' = 'zendesk'
    'zoom.us' = 'zoom'
}

function Get-Text([string] $url) {
    $answer = Invoke-WebRequest -Uri $url -UseBasicParsing -Headers @{ 'User-Agent' = 'site-list-update' }
    return [System.Text.Encoding]::UTF8.GetString($answer.RawContentStream.ToArray())
}

$icons = @{}
foreach ($entry in (Get-Text "$base/data/simple-icons.json" | ConvertFrom-Json -AsHashtable)) {
    $icons[$entry['slug']] = $entry
}

$lines = @{}
$left = @()
foreach ($domain in $sites.Keys) {
    $slug = $sites[$domain]
    $entry = $icons[$slug]
    if (-not $entry) { $left += "$domain (${slug}: not in Simple Icons)"; continue }
    $licence = $entry['license']
    if ($licence -and $licence['type'] -ne 'CC0-1.0') { $left += "$domain (${slug}: $($licence['type']))"; continue }
    $hex = ([string] $entry['hex']).ToUpperInvariant()
    if ($hex -notmatch '^[0-9A-F]{6}$') { throw "$slug has no colour" }
    $svg = Get-Text "$base/icons/$slug.svg"
    $paths = [regex]::Matches($svg, '<path d="([^"]+)"')
    if ($paths.Count -ne 1 -or $svg -notmatch 'viewBox="0 0 24 24"') { throw "$slug is not one path on a 24 x 24 grid" }
    $path = $paths[0].Groups[1].Value
    if ($path -notmatch '^[0-9A-Za-z.,\- ]+$') { throw "$slug's path holds something else" }
    $lines[$domain] = "$slug`t$hex`t$path"
}

$taken = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$notice = @(
    "# Brand marks from Simple Icons $version (https://simpleicons.org/), CC0 1.0 Universal,"
    '# https://creativecommons.org/publicdomain/zero/1.0/. The brands belong to their owners;'
    '# a mark only stands for a site saved in the vault when the site gives no icon itself.'
    "# Made by tools/site-lists/brand-marks.ps1 on ${taken}: domain, slug, colour, SVG path."
)
$sorted = $lines.Keys | Sort-Object -Culture '' | ForEach-Object { "$_`t$($lines[$_])" }
$file = Join-Path $data 'brand-marks.txt'
New-Item -ItemType Directory -Force $data | Out-Null
[System.IO.File]::WriteAllText($file, ((($notice + $sorted) -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
Write-Host "brand-marks.txt: $($lines.Count) sites"
if ($left) { Write-Host "Left out: $($left -join ', ')" }
