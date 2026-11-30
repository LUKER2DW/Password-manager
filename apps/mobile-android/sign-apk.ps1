# Signs the phone app's APK and checks the result: what the release workflow's "Sign and
# publish" job does with the release key, and its APK job with keys made for the run, so the
# same steps are tried on every run (docs/CODE_SIGNING.md).
#
# Two ways, by -Lineage:
# - without it, the APK is signed by -Store alone (APK Signature Schemes v2 and v3), and must
#   come out with that one certificate, -Certificate;
# - with it (a proof of rotation made by tools/release/rotate-apk-key.ps1: the earlier
#   certificate signing over to the newer one), it is signed by -Store alone with scheme v3,
#   which carries the lineage (the phone app needs Android 12, and v3 counts from Android 9, so
#   nothing older is needed and the earlier key stays offline). Its certificate must be
#   -Certificate, the APK's lineage the one given, starting from -Previous and ending at
#   -Certificate, without the rollback capability (an APK signed by the earlier key alone is
#   never taken again), and nothing else.
# -Previous is the certificate of the release before (its signed manifest names it): the APK
# must be one a phone on that release takes (Updates.java, SignerCheck.java): the same
# certificate, or a lineage from it.
#
# The key's password comes from the environment (VAULT_SIGNING_PASSWORD), never from the
# command line; nothing secret is printed. Needs Java (JAVA_HOME or java on PATH) and the
# Android build tools (zipalign, apksigner).
param(
    [Parameter(Mandatory)] [string]$Apk,
    [Parameter(Mandatory)] [string]$Out,
    [Parameter(Mandatory)] [string]$Store,
    [Parameter(Mandatory)] [string]$Certificate,
    [Parameter(Mandatory)] [string]$BuildTools,
    [string]$Lineage,
    [string]$Previous,
    [string]$Alias = "vault"
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Test-Digest([string]$value) { return $value -cmatch '^[0-9a-f]{64}$' }
foreach ($pair in @(@("Certificate", $Certificate), @("Previous", $Previous))) {
    if ($pair[1] -and -not (Test-Digest $pair[1])) {
        throw "-$($pair[0]) isn't a certificate's SHA-256 (64 lowercase hex characters)"
    }
}
if (-not $env:VAULT_SIGNING_PASSWORD) { throw "VAULT_SIGNING_PASSWORD isn't set" }
if ($Lineage -and -not (Test-Path -PathType Leaf $Lineage)) { throw "No lineage at $Lineage" }

$windows = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
    [System.Runtime.InteropServices.OSPlatform]::Windows)
$zipalign = Join-Path $BuildTools ($(if ($windows) { "zipalign.exe" } else { "zipalign" }))
$apksigner = Join-Path $BuildTools ($(if ($windows) { "apksigner.bat" } else { "apksigner" }))
foreach ($tool in $zipalign, $apksigner) {
    if (-not (Test-Path $tool)) { throw "$tool is missing: the Android build tools are needed" }
}

# The SHA-256 digests apksigner prints for "Signer #n<suffix> certificate SHA-256 digest", in order.
function Get-Digests([string[]]$lines, [string]$suffix) {
    $pattern = "^Signer #\d+$([regex]::Escape($suffix)) certificate SHA-256 digest: ([0-9a-f]{64})$"
    return @($lines | ForEach-Object { if ($_ -match $pattern) { $Matches[1] } })
}

$aligned = "$Out.aligned"
Remove-Item -Force $aligned, $Out -ErrorAction SilentlyContinue
try {
    # Uncompressed native code on 16 KiB pages, the rest on 4 bytes (the library is compressed
    # here, build.gradle's useLegacyPackaging, so this only orders the file as Android expects).
    & $zipalign -P 16 -f 4 $Apk $aligned
    if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

    $sign = @("sign", "--ks", $Store, "--ks-type", "PKCS12", "--ks-key-alias", $Alias,
        "--ks-pass", "env:VAULT_SIGNING_PASSWORD", "--key-pass", "env:VAULT_SIGNING_PASSWORD",
        "--v1-signing-enabled", "false", "--v4-signing-enabled", "false")
    if ($Lineage) {
        $sign += @("--lineage", $Lineage, "--v2-signing-enabled", "false",
            "--v3-signing-enabled", "true", "--rotation-min-sdk-version", "28")
    } else {
        $sign += @("--v2-signing-enabled", "true", "--v3-signing-enabled", "true")
    }
    $sign += @("--out", $Out, $aligned)
    & $apksigner @sign
    if ($LASTEXITCODE -ne 0) { throw "apksigner sign failed" }
} finally {
    Remove-Item -Force $aligned -ErrorAction SilentlyContinue
}

# What Android reads: the schemes that verify, the one signer and, with a rotation, its lineage.
$verify = @(& $apksigner verify -v --print-certs $Out 2>&1 | ForEach-Object { "$_" })
if ($LASTEXITCODE -ne 0) {
    $verify | Write-Output
    throw "apksigner verify refused the APK"
}
$signers = @($verify | Where-Object { $_ -match '^Number of signers: (\d+)$' } | ForEach-Object { [int]$Matches[1] })
$signer = @(Get-Digests $verify "")
$problems = @()
if ($signers.Count -ne 1 -or $signers[0] -ne 1 -or $signer.Count -ne 1) {
    $problems += "it has to have exactly one signer"
} elseif ($signer[0] -ne $Certificate) {
    $problems += "its signer is $($signer[0]), not $Certificate"
}
# Android 12 and later read scheme v3 (apksigner reports only what the APK's minSdk needs).
if ($verify -notcontains "Verified using v3 scheme (APK Signature Scheme v3): true") {
    $problems += "it doesn't verify with scheme v3"
}
if ($verify -contains "Verified using v1 scheme (JAR signing): true") {
    $problems += "it carries a v1 (JAR) signature"
}

$history = @($Certificate)
if ($Lineage) {
    $inApk = @(& $apksigner lineage --in $Out --print-certs 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) { $inApk | Write-Output; throw "apksigner can't read the APK's lineage" }
    $given = @(& $apksigner lineage --in $Lineage --print-certs 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) { $given | Write-Output; throw "apksigner can't read $Lineage" }
    $history = @(Get-Digests $inApk " in lineage")
    if (($history -join ",") -ne (@(Get-Digests $given " in lineage") -join ",")) {
        $problems += "the APK's lineage isn't $Lineage"
    }
    if ($history.Count -lt 2 -or $history[-1] -ne $Certificate) {
        $problems += "the lineage doesn't end at $Certificate"
    }
    if (@($inApk | Where-Object { $_ -match '^Has rollback capability\s*: true$' }).Count -gt 0) {
        $problems += "a certificate in the lineage may still roll the app back"
    }
}
if ($Previous -and $history -notcontains $Previous) {
    $problems += "a phone on the release before (certificate $Previous) wouldn't take it"
}

if ($problems.Count -gt 0) {
    $verify | Write-Output
    Remove-Item -Force $Out -ErrorAction SilentlyContinue
    throw "The signed APK is refused: $($problems -join '; ')"
}
$how = if ($Lineage) { "scheme v3, lineage $($history -join ' -> ')" } else { "schemes v2 and v3" }
Write-Output "Signed $Out with certificate $Certificate ($how)."
