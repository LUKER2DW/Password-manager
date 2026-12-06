# Rotates the phone app's signing key (docs/CODE_SIGNING.md, "Changing the APK's key"): makes
# the proof of rotation, the lineage in which the current key signs over to the new one, that
# lets Android, and the app's own update check (Updates.java, SignerCheck.java), take an APK
# signed by the new key over one signed by the current key. Run once, on the maintainer's
# computer, with both keys there; the current key is never needed again afterwards.
#
# What it does:
# - checks that each keystore holds the certificate it should (-OldCertificate,
#   -NewCertificate: the SHA-256 digests docs/CODE_SIGNING.md lists), so a wrong file is caught
#   before anything is made;
# - makes the lineage with apksigner (`rotate`), the current key losing the rollback capability:
#   an APK signed by it alone is never taken again over the new one;
# - extends the existing history when -ExistingLineage names it, and checks that the history
#   ends with the new certificate and has no rollback capability before writing the output;
# - with -SetSecrets, puts the new key and its password into the `release` environment
#   (ANDROID_SIGNING_STORE, ANDROID_SIGNING_PASSWORD), through gh's standard input.
#
# The keys' passwords come from a DPAPI-sealed file next to each store (<store>.pass, as
# apps/mobile-android/make-release-key.ps1 writes release.pass; -OldPasswordFile and
# -NewPasswordFile name others), else they are asked for. They reach keytool and apksigner
# through this process's environment only, never a command line, and nothing secret is printed.
#
#   .\tools\release\rotate-apk-key.ps1 -NewStore <path to the new release key .p12>
#   .\tools\release\rotate-apk-key.ps1 -NewStore <…> -SetSecrets   (when 0.7.2 is released)
#
# Needs Android Studio's Java (or JAVA_HOME) and the Android build tools 33 or newer
# (ANDROID_HOME, else %LOCALAPPDATA%\Android\Sdk). -SetSecrets needs gh, signed in as the
# maintainer.
param(
    [string]$OldStore = "$env:APPDATA\PasswordVault\signing\release.p12",
    [Parameter(Mandatory)] [string]$NewStore,
    [string]$OldPasswordFile,
    [string]$NewPasswordFile,
    [string]$OldCertificate = "5b8f1f7929a87c7bdd1a0b5b0e188fa16d0b06926f230f6ade0f85a5c9b1e971",
    [string]$NewCertificate = "3420cd1eff20a6f5809a6503e6b226a4f4db0d0ace9cd8e00e0615a1d62a57fd",
    [string]$ExistingLineage,
    [string]$Alias = "vault",
    [string]$Out,
    [string]$Repository = "LUKER2DW/Password-manager",
    # Put the new key into the `release` environment once the lineage is checked.
    [switch]$SetSecrets,
    # Replace a lineage already at -Out after preserving its history.
    [switch]$Force
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $Out) { $Out = Join-Path $root "apps\mobile-android\signing\lineage.bin" }
if (-not $OldPasswordFile) { $OldPasswordFile = [IO.Path]::ChangeExtension($OldStore, ".pass") }
if (-not $NewPasswordFile) { $NewPasswordFile = [IO.Path]::ChangeExtension($NewStore, ".pass") }

foreach ($store in $OldStore, $NewStore) {
    if (-not (Test-Path -PathType Leaf $store)) { throw "No keystore at $store." }
}
if ((Resolve-Path $OldStore).Path -eq (Resolve-Path $NewStore).Path) { throw "-OldStore and -NewStore are the same file." }
foreach ($digest in $OldCertificate, $NewCertificate) {
    if ($digest -cnotmatch '^[0-9a-f]{64}$') { throw "$digest isn't a certificate's SHA-256 (64 lowercase hex characters)." }
}
if ($OldCertificate -eq $NewCertificate) { throw "The two certificates are the same." }
if (Test-Path -LiteralPath $Out) {
    if (-not $Force) { throw "$Out exists already; -Force replaces it after extending its history." }
    if (-not $ExistingLineage) { $ExistingLineage = $Out }
}
if ($ExistingLineage -and -not (Test-Path -LiteralPath $ExistingLineage -PathType Leaf)) {
    throw "No existing lineage at $ExistingLineage."
}

if (-not $env:JAVA_HOME) { $env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr" }
$keytool = Join-Path $env:JAVA_HOME "bin\keytool.exe"
if (-not (Test-Path $keytool)) { throw "keytool isn't at ${keytool}: set JAVA_HOME." }
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }
$buildTools = Get-ChildItem (Join-Path $sdk "build-tools") -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+$' -and [version]$_.Name -ge [version]"33.0.0" } |
    Sort-Object { [version]$_.Name } | Select-Object -Last 1
if (-not $buildTools) { throw "No Android build tools 33 or newer under $sdk\build-tools." }
$apksigner = Join-Path $buildTools.FullName "apksigner.bat"

# A key's password: sealed for this Windows user (DPAPI), else asked for.
function Get-StorePassword([string]$file, [string]$role) {
    if (Test-Path $file) {
        $sealed = (Get-Content -Raw $file).Trim()
        return [System.Net.NetworkCredential]::new("", (ConvertTo-SecureString $sealed)).Password
    }
    $typed = Read-Host "Password of the $role APK key" -AsSecureString
    return [System.Net.NetworkCredential]::new("", $typed).Password
}

# The SHA-256 of the certificate under $Alias in a PKCS#12 store, as apksigner prints it.
function Get-CertificateDigest([string]$store, [string]$passwordVar) {
    $lines = & $keytool -list -v -keystore $store -storetype PKCS12 -alias $Alias "-storepass:env" $passwordVar 2>&1
    if ($LASTEXITCODE -ne 0) { throw "keytool can't read $store (wrong password, or no key named $Alias)." }
    $line = $lines | Where-Object { "$_" -match '^\s*SHA256:\s*([0-9A-Fa-f:]+)\s*$' } | Select-Object -First 1
    if (-not $line) { throw "keytool printed no SHA-256 for $store." }
    return (("$line" -replace '^\s*SHA256:\s*', '') -replace ':', '').Trim().ToLowerInvariant()
}

function Get-LineageDigests([string[]]$lines) {
    $lines | ForEach-Object {
        if ($_ -match '^Signer #\d+ in lineage certificate SHA-256 digest: ([0-9a-f]{64})$') {
            $Matches[1]
        }
    }
}

$made = $null
try {
    $env:VAULT_OLD_KEY_PASSWORD = Get-StorePassword $OldPasswordFile "current"
    $env:VAULT_NEW_KEY_PASSWORD = Get-StorePassword $NewPasswordFile "new"

    $old = Get-CertificateDigest $OldStore "VAULT_OLD_KEY_PASSWORD"
    $new = Get-CertificateDigest $NewStore "VAULT_NEW_KEY_PASSWORD"
    if ($old -ne $OldCertificate) { throw "$OldStore holds certificate $old, not ${OldCertificate}: not the current release key." }
    if ($new -ne $NewCertificate) { throw "$NewStore holds certificate $new, not ${NewCertificate}: not the new release key." }
    Write-Host "Current key: $old"
    Write-Host "New key:     $new"

    $expected = @($old, $new)
    $history = @()
    $lineageFile = $null
    if ($ExistingLineage) {
        $printed = @(& $apksigner lineage --in $ExistingLineage --print-certs 2>$null)
        if ($LASTEXITCODE -ne 0) { throw "apksigner can't read the existing lineage." }
        $previous = @(Get-LineageDigests $printed)
        if ($previous.Count -ge 2 -and $previous[-2] -eq $old -and $previous[-1] -eq $new) {
            $expected = $previous
            $lineageFile = $ExistingLineage
        } elseif ($previous.Count -gt 0 -and $previous[-1] -eq $old -and $previous -notcontains $new) {
            $expected = $previous + $new
            $history = @("--in", $ExistingLineage)
        } else {
            throw "The existing lineage must end at the current certificate and precede the new one."
        }
    }

    if (-not $lineageFile) {
        $made = Join-Path ([IO.Path]::GetTempPath()) ("vault-lineage-" + [guid]::NewGuid().ToString("N"))
        & $apksigner rotate @history --out $made `
            --old-signer --ks $OldStore --ks-type PKCS12 --ks-key-alias $Alias `
            --ks-pass env:VAULT_OLD_KEY_PASSWORD --key-pass env:VAULT_OLD_KEY_PASSWORD --set-rollback false `
            --new-signer --ks $NewStore --ks-type PKCS12 --ks-key-alias $Alias `
            --ks-pass env:VAULT_NEW_KEY_PASSWORD --key-pass env:VAULT_NEW_KEY_PASSWORD 2>$null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $made)) { throw "apksigner rotate failed: nothing was written." }
        $lineageFile = $made
    }

    # Keep every previous certificate in order and disable rollback.
    $printed = @(& $apksigner lineage --in $lineageFile --print-certs 2>$null | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) { throw "apksigner can't read the lineage that would be published." }
    $chain = @(Get-LineageDigests $printed)
    if (($chain -join ",") -ne ($expected -join ",")) { throw "The lineage differs from the expected history: nothing was written." }
    if (@($printed | Where-Object { $_ -match '^Has rollback capability\s*: true$' }).Count -gt 0) {
        throw "The lineage made still allows a rollback: nothing was written."
    }

    $output = Resolve-Path -LiteralPath $Out -ErrorAction SilentlyContinue
    if (-not $output -or $output.Path -ne (Resolve-Path -LiteralPath $lineageFile).Path) {
        New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
        Copy-Item -LiteralPath $lineageFile -Destination $Out -Force
    }
    Write-Host "Verified $Out (current -> new, rollback off). Commit it with RELEASE_CERTIFICATE = $new in release.yml."

    if ($SetSecrets) {
        if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw "gh isn't installed or on PATH." }
        # Both through gh's standard input: never on a command line, never printed.
        [Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path $NewStore).Path)) |
            gh secret set ANDROID_SIGNING_STORE --env release --repo $Repository
        if ($LASTEXITCODE -ne 0) { throw "gh secret set ANDROID_SIGNING_STORE failed." }
        $env:VAULT_NEW_KEY_PASSWORD | gh secret set ANDROID_SIGNING_PASSWORD --env release --repo $Repository
        if ($LASTEXITCODE -ne 0) { throw "gh secret set ANDROID_SIGNING_PASSWORD failed." }
        Write-Host "The new APK key is in the release environment of $Repository now: the release workflow signs with it and the lineage."
    }
} finally {
    if ($made) { Remove-Item -Force $made -ErrorAction SilentlyContinue }
    Remove-Item Env:\VAULT_OLD_KEY_PASSWORD, Env:\VAULT_NEW_KEY_PASSWORD -ErrorAction SilentlyContinue
}
