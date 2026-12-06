# Checks the manifest of a built APK: the one Android reads, after Gradle merged in the
# libraries' own. The protections the app's manifest sets are in it (no backup and no copy to a
# new phone, no task affinity, other apps' overlays hidden, Android 12 at least, no plain http),
# it asks for no permission but those listed here, and no part of it is open to other apps but
# the launcher screen and the two services only Android may bind to. Nor is it debuggable or
# test-only. The launcher screen
# answers nothing but the launcher and a .vault file to open (VIEW of content:// or file://
# data, never from a web page). A library that adds a
# permission or an exported component on its next version stops the build here, until that is
# looked at and written down below.
#   check-manifest.ps1 -Apk <apk> [-Sdk <Android SDK folder>]
# Run by build.ps1 and .github/workflows/release.yml; pwsh on Linux too.
param(
    [Parameter(Mandatory)] [string]$Apk,
    [string]$Sdk = $(if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }),
    [int]$MinSdk = 31
)
$ErrorActionPreference = "Stop"
$ext = if ($IsLinux -or $IsMacOS) { "" } else { ".bat" }
$tool = Join-Path $Sdk "cmdline-tools/latest/bin/apkanalyzer$ext"
if (-not (Test-Path $tool)) { throw "apkanalyzer is missing: sdkmanager `"cmdline-tools;latest`"" }
$text = & $tool manifest print $Apk
if ($LASTEXITCODE -ne 0) { throw "apkanalyzer failed on $Apk" }
[xml]$manifest = $text -join "`n"
$android = "http://schemas.android.com/apk/res/android"
$problems = @()

$root = $manifest.DocumentElement
$usesSdk = $root.SelectSingleNode("uses-sdk")
if ($usesSdk.GetAttribute("minSdkVersion", $android) -ne "$MinSdk") {
    $problems += "minSdkVersion is $($usesSdk.GetAttribute("minSdkVersion", $android)), not $MinSdk"
}

$app = $root.SelectSingleNode("application")
$wanted = [ordered]@{ allowBackup = "false"; usesCleartextTraffic = "false"; taskAffinity = "" }
foreach ($name in $wanted.Keys) {
    if (-not $app.HasAttribute($name, $android) -or $app.GetAttribute($name, $android) -ne $wanted[$name]) {
        $problems += "the application's $name is not `"$($wanted[$name])`""
    }
}
if (-not $app.GetAttribute("dataExtractionRules", $android)) {
    $problems += "the application has no dataExtractionRules"
}
# A debuggable build lets anyone with adb run code as the app and read its folder (run-as),
# and a test-only one installs only through adb: neither is ever published.
foreach ($name in @("debuggable", "testOnly")) {
    if ($app.GetAttribute($name, $android) -eq "true") {
        $problems += "the application is $name"
    }
}

# What the app asks for (AndroidManifest.xml says why), and what the libraries add: the
# fingerprint's older name (AndroidX), the network's state (Play services' code scanner) and a
# permission of the app's own that keeps its receivers to itself (AndroidX).
$permissions = @(
    "android.permission.INTERNET",
    "android.permission.USE_BIOMETRIC",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.HIDE_OVERLAY_WINDOWS",
    "android.permission.USE_FINGERPRINT",
    "android.permission.ACCESS_NETWORK_STATE",
    "org.passwordvault.phone.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
)
$asked = @($root.SelectNodes("uses-permission") | ForEach-Object { $_.GetAttribute("name", $android) })
foreach ($name in $asked) {
    if ($permissions -notcontains $name) { $problems += "asks for $name" }
}
if ($asked -notcontains "android.permission.HIDE_OVERLAY_WINDOWS") {
    $problems += "doesn't ask for android.permission.HIDE_OVERLAY_WINDOWS"
}
if ($asked -notcontains "android.permission.POST_NOTIFICATIONS") {
    $problems += "doesn't ask for android.permission.POST_NOTIFICATIONS"
}

# Exported, and who may reach it: the launcher screen anyone; the passkey and autofill
# services Android alone (a permission only the system holds); AndroidX's receiver of
# start-up profiles the shell alone (adb), to install a profile, nothing of the vault.
$open = @{
    "org.passwordvault.phone.VaultActivity" = ""
    "org.passwordvault.phone.VaultCredentialService" = "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE"
    "org.passwordvault.phone.VaultAutofillService" = "android.permission.BIND_AUTOFILL_SERVICE"
    "androidx.profileinstaller.ProfileInstallReceiver" = "android.permission.DUMP"
}
foreach ($kind in @("activity", "activity-alias", "service", "receiver", "provider")) {
    foreach ($part in $app.SelectNodes($kind)) {
        $name = $part.GetAttribute("name", $android)
        $exported = $part.GetAttribute("exported", $android)
        # Without the attribute a part with an intent filter would be exported (Android 12
        # refuses to install that from an app made for it, but say so all the same).
        $filters = $part.SelectNodes("intent-filter").Count
        $isOpen = $exported -eq "true" -or ($exported -eq "" -and $filters -gt 0)
        if (-not $isOpen) { continue }
        if (-not $open.ContainsKey($name)) {
            $problems += "$kind $name is open to other apps"
        } elseif ($part.GetAttribute("permission", $android) -ne $open[$name]) {
            $problems += "$kind $name is open to other apps without $($open[$name])"
        }
    }
}

# What the launcher screen answers: MAIN from the launcher, and VIEW of a vault file (content://
# or file:// only, not BROWSABLE: a web page can't hand it a file). The activity reads such a
# file as the picker's and opens it only with its master password (VaultActivity.java).
$activity = $app.SelectNodes("activity") | Where-Object { $_.GetAttribute("name", $android) -eq "org.passwordvault.phone.VaultActivity" }
foreach ($filter in @($activity.SelectNodes("intent-filter"))) {
    $actions = @($filter.SelectNodes("action") | ForEach-Object { $_.GetAttribute("name", $android) })
    $categories = @($filter.SelectNodes("category") | ForEach-Object { $_.GetAttribute("name", $android) })
    $schemes = @($filter.SelectNodes("data") | ForEach-Object { $_.GetAttribute("scheme", $android) } | Where-Object { $_ })
    if ($actions -contains "android.intent.action.MAIN") {
        if ($actions.Count -ne 1 -or $schemes.Count -ne 0) { $problems += "the launcher's intent filter takes more than MAIN" }
        continue
    }
    if ($actions.Count -ne 1 -or $actions[0] -ne "android.intent.action.VIEW") {
        $problems += "VaultActivity answers $($actions -join ', ')"
    }
    if ($categories -contains "android.intent.category.BROWSABLE") {
        $problems += "VaultActivity takes files from web pages (BROWSABLE)"
    }
    foreach ($scheme in $schemes) {
        if ($scheme -ne "content" -and $scheme -ne "file") { $problems += "VaultActivity opens $scheme links" }
    }
    if ($schemes.Count -eq 0) { $problems += "a VIEW filter of VaultActivity names no scheme" }
}

if ($problems) {
    $problems | ForEach-Object { Write-Host "::error file=apps/mobile-android/AndroidManifest.xml::$_" }
    throw "the APK's manifest isn't as it should be ($($problems.Count) problems)"
}
Write-Host "The APK's manifest has its protections, the permissions listed and no other part open."
