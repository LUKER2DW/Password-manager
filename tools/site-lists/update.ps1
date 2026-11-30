# Refreshes the lists of sites that offer two-step sign-in with one-time codes and sites that
# take passkeys, which Password health compares the vault's logins with, offline
# (crates/core/data/sites-*.txt, read by crates/core/src/site_lists.rs).
#
# The data comes from 2FA Directory by 2factorauth (https://2fa.directory/, MIT licence) and
# from Passkeys Directory by 2factorauth (https://passkeys.2fa.directory/, CC BY 4.0). Run it
# by hand now and then and commit the result; the apps never fetch these lists themselves.
#
#   pwsh tools/site-lists/update.ps1
#
# Each line of a list is a site's domain, a tab, and the page that says how to turn the
# method on (https only; empty when the source gives none). Lines are sorted, one per domain.

$ErrorActionPreference = 'Stop'
$data = Join-Path $PSScriptRoot '..\..\crates\core\data'

function Get-Json([string] $url) {
    $answer = Invoke-WebRequest -Uri $url -UseBasicParsing -Headers @{ 'User-Agent' = 'site-list-update' }
    return $answer.Content | ConvertFrom-Json -AsHashtable
}

# A domain as the lists may hold it: lowercase letters, digits, dots and hyphens, two labels
# at least.
function Test-Domain([string] $domain) {
    return $domain -cmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$'
}

function Get-Page($entry) {
    $page = [string] $entry['documentation']
    if ($page -like 'https://*' -and $page -notmatch '[\s\t"<>]') { return $page }
    return ''
}

function Write-List([string] $name, [hashtable] $lines) {
    $sorted = $lines.Keys | Sort-Object -Culture '' | ForEach-Object { "$_`t$($lines[$_])" }
    $path = Join-Path $data $name
    [System.IO.File]::WriteAllText($path, (($sorted -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
    Write-Host "$name`: $($lines.Count) sites"
}

# One-time codes: every site whose methods include "totp".
$totp = @{}
$sites = Get-Json 'https://api.2fa.directory/v4/totp.json'
foreach ($domain in $sites.Keys) {
    $entry = $sites[$domain]
    if ($entry['methods'] -notcontains 'totp') { continue }
    $key = $domain.ToLowerInvariant()
    if (Test-Domain $key) { $totp[$key] = Get-Page $entry }
}
Write-List 'sites-totp.txt' $totp

# Passkeys: every site that takes them, to sign in or as a second step, with its other domains.
$passkeys = @{}
$sites = Get-Json 'https://passkeys-api.2fa.directory/v1/supported.json'
foreach ($domain in $sites.Keys) {
    $entry = $sites[$domain]
    if (-not ($entry['passwordless'] -or $entry['mfa'])) { continue }
    $page = Get-Page $entry
    $names = @($domain) + @($entry['additional-domains'] | Where-Object { $_ })
    foreach ($name in $names) {
        $key = ([string] $name).ToLowerInvariant()
        if ((Test-Domain $key) -and -not $passkeys.ContainsKey($key)) { $passkeys[$key] = $page }
    }
}
Write-List 'sites-passkeys.txt' $passkeys

# Brazil's banks: every participant of the STR with a COMPE code, from the Banco Central do
# Brasil's open data (code, ISPB, names), so a bank account is named and drawn from its code
# (crates/core/data/banks-br.txt, read by crates/core/src/bank.rs). Each line: the code, a tab,
# the name, a tab, the bank's colour (#RRGGBB, for its monogram) and a tab and its website's
# domain (for its icon, fetched only while Website icons is on): both from the short list
# below for the banks most people have, empty for the others.
$known = @{
    '001' = @('Banco do Brasil', '#0038A8', 'bb.com.br')
    '033' = @('Santander', '#EC0000', 'santander.com.br')
    '041' = @('Banrisul', '#004B8D', 'banrisul.com.br')
    '070' = @('BRB', '#0069B4', 'brb.com.br')
    '077' = @('Banco Inter', '#FF7A00', 'inter.co')
    '104' = @('Caixa', '#005CA9', 'caixa.gov.br')
    '208' = @('BTG Pactual', '#051A3B', 'btgpactual.com')
    '212' = @('Banco Original', '#00A868', 'original.com.br')
    '237' = @('Bradesco', '#CC092F', 'bradesco.com.br')
    '260' = @('Nubank', '#820AD1', 'nubank.com.br')
    '323' = @('Mercado Pago', '#00B1EA', 'mercadopago.com.br')
    '336' = @('C6 Bank', '#242424', 'c6bank.com.br')
    '341' = @('Itaú Unibanco', '#EC7000', 'itau.com.br')
    '380' = @('PicPay', '#21C25E', 'picpay.com')
    '422' = @('Safra', '#1A2A4D', 'safra.com.br')
    '748' = @('Sicredi', '#3FA110', 'sicredi.com.br')
    '756' = @('Sicoob', '#003641', 'sicoob.com.br')
}
$answer = Invoke-WebRequest -Uri 'https://www.bcb.gov.br/content/estabilidadefinanceira/str1/ParticipantesSTR.csv' -UseBasicParsing -Headers @{ 'User-Agent' = 'site-list-update' }
$text = [System.Text.Encoding]::UTF8.GetString($answer.RawContentStream.ToArray()).TrimStart([char] 0xFEFF)
$banks = @{}
foreach ($row in ($text | ConvertFrom-Csv)) {
    $code = ([string] $row.'Número_Código').Trim()
    if ($code -notmatch '^\d{3}$') { continue }
    $name = (([string] $row.'Nome_Extenso').Trim() -replace '[\t\r\n]', ' ')
    if (-not $name) { continue }
    $look = $known[$code]
    if ($look) { $banks[$code] = "$($look[0])`t$($look[1])`t$($look[2])" }
    else { $banks[$code] = "$name`t`t" }
}
if ($banks.Count -lt 100) { throw "the Banco Central's list looks wrong: $($banks.Count) banks" }
# The list is the Banco Central's database, under the ODbL: it says so at its head.
$taken = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$notice = @(
    '# Brazil''s banks by their COMPE code: an extract (code and name) of the Banco Central do'
    '# Brasil''s "Lista de Participantes do STR",'
    '# https://www.bcb.gov.br/content/estabilidadefinanceira/str1/ParticipantesSTR.csv,'
    '# licensed under the Open Data Commons Open Database License (ODbL) 1.0,'
    '# https://opendatacommons.org/licenses/odbl/1-0/. This file is itself under the ODbL.'
    "# Made by tools/site-lists/update.ps1 on $taken; colours and domains added for a few banks."
)
$sorted = $banks.Keys | Sort-Object -Culture '' | ForEach-Object { "$_`t$($banks[$_])" }
$path = Join-Path $data 'banks-br.txt'
[System.IO.File]::WriteAllText($path, ((($notice + $sorted) -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
Write-Host "banks-br.txt: $($banks.Count) banks"

# The website icons' fallback marks (Simple Icons).
& (Join-Path $PSScriptRoot 'brand-marks.ps1')
