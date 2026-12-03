# What CI checks (.github/workflows/ci.yml, security.yml), run here before a push, so a failure
# shows up on this computer rather than on main. Every check runs, even after one fails; the
# summary at the end lists them, and the exit code is 1 when any failed.
#
#   .\tools\ci-local.ps1            format, clippy (Windows and the phone's WebAssembly build),
#                                   the fuzz targets (built and formatted, their lockfile in step),
#                                   the extension's tests, the CodeQL review comments' tests,
#                                   dependency advisories (cargo-deny, the version CI pins),
#                                   the workflows (actionlint, zizmor, when installed) and the
#                                   phone app's resources, Java and Java tests (with the Android
#                                   SDK and Android Studio's Java)
#   .\tools\ci-local.ps1 -Tests     and `cargo test --workspace`
#   .\tools\ci-local.ps1 -Linux     and the Linux jobs (the `vault` command with a keyring, the
#                                   core and protocol crates) in a Docker container, when Docker
#                                   runs: tests that behave differently on Linux (paths, exit
#                                   codes, the Secret Service) fail here instead of on main
#
# What it skips, it says. Nothing here needs a secret or the network beyond crates and the one
# cargo-deny download (checked against its SHA-256).
param(
    [switch]$Tests,
    [switch]$Linux
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { $env:Path = "$HOME\.cargo\bin;$env:Path" }

# As security.yml pins it.
$denyVersion = "0.22.1"
$denySha256 = "b8d7e473f54c328cc528ef8aea221c40b5ccac3d63844aa056f86ed0886800a2"   # x86_64-pc-windows-msvc

$results = [System.Collections.Generic.List[object]]::new()
function Invoke-Check([string]$Name, [scriptblock]$Body) {
    Write-Host ""
    Write-Host "=== $Name" -ForegroundColor Cyan
    $started = Get-Date
    $outcome = "ok"
    $note = ""
    $script:skipped = $null
    try {
        $global:LASTEXITCODE = 0
        & $Body | Out-Host
        if ($script:skipped) {
            $outcome = "skipped"
            $note = $script:skipped
            Write-Host "Skipped: $note" -ForegroundColor Yellow
        } elseif ($LASTEXITCODE -ne 0) {
            $outcome = "FAILED"
        }
    } catch {
        $outcome = "FAILED"
        $note = "$_"
        Write-Host $note -ForegroundColor Red
    }
    $results.Add([pscustomobject]@{
            Check   = $Name
            Result  = $outcome
            Seconds = [int]((Get-Date) - $started).TotalSeconds
            Note    = $note
        })
}
# A check that can't run here says why and returns.
function Skip([string]$why) { $script:skipped = $why }
function Assert-Exit([string]$what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)" } }

Push-Location $root
try {
    Invoke-Check "Format" {
        cargo fmt --all -- --check; Assert-Exit "cargo fmt --check"
    }
    Invoke-Check "Clippy" {
        cargo clippy --workspace --all-targets --locked -- -D warnings; Assert-Exit "cargo clippy"
    }
    Invoke-Check "Clippy, the phone app in a browser (WebAssembly)" {
        if (-not (rustup target list --installed | Select-String -SimpleMatch "wasm32-unknown-unknown")) {
            rustup target add wasm32-unknown-unknown; Assert-Exit "rustup target add"
        }
        cargo clippy -p vault-mobile-web --target wasm32-unknown-unknown --locked -- -D warnings
        Assert-Exit "cargo clippy (wasm32)"
    }
    Invoke-Check "Fuzz targets" {
        # fuzz/ is outside the workspace, with a lockfile of its own: a crate updated in the
        # root Cargo.lock has to be there too.
        cargo check --manifest-path fuzz/Cargo.toml --bins --locked
        if ($LASTEXITCODE -ne 0) {
            Write-Host ("If cargo says it can't update fuzz/Cargo.lock: run " +
                "``cargo check --manifest-path fuzz/Cargo.toml --bins`` (it adds only what is missing) " +
                "and commit fuzz/Cargo.lock.") -ForegroundColor Yellow
            throw "the fuzz targets don't build with their lockfile"
        }
        $targets = @(Get-ChildItem fuzz/fuzz_targets -Filter *.rs | ForEach-Object FullName)
        rustfmt --edition 2024 --check @targets; Assert-Exit "rustfmt (fuzz targets)"
    }
    Invoke-Check "Browser extension" {
        if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Skip "Node isn't installed"; return }
        $files = @(Get-ChildItem apps/extension/test -Filter *.test.mjs | ForEach-Object FullName)
        node --test @files; Assert-Exit "node --test"
    }
    Invoke-Check "CodeQL review comments (suppress.py)" {
        $python = @("python3", "python") | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
        if (-not $python) { Skip "Python isn't installed"; return }
        & $python -m unittest discover -s .github/codeql -p "test_*.py"; Assert-Exit "suppress.py's tests"
    }
    Invoke-Check "Dependency advisories and licences (cargo-deny $denyVersion)" {
        $dir = Join-Path $root "target\ci-tools\cargo-deny-$denyVersion"
        $exe = Join-Path $dir "cargo-deny.exe"
        if (-not (Test-Path $exe)) {
            New-Item -ItemType Directory -Force $dir | Out-Null
            $name = "cargo-deny-$denyVersion-x86_64-pc-windows-msvc.tar.gz"
            $archive = Join-Path $dir $name
            Invoke-WebRequest -Uri "https://github.com/EmbarkStudios/cargo-deny/releases/download/$denyVersion/$name" `
                -OutFile $archive -MaximumRetryCount 3 -RetryIntervalSec 5
            $got = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLowerInvariant()
            if ($got -ne $denySha256) {
                Remove-Item -Force $archive
                throw "cargo-deny's download isn't the one pinned (SHA-256 $got)"
            }
            # Windows' own tar: a GNU tar earlier on PATH (Git's) reads "C:" as a remote host.
            & (Join-Path $env:SystemRoot "System32\tar.exe") -xzf $archive -C $dir --strip-components=1
            Assert-Exit "tar"
            Remove-Item -Force $archive
        }
        & $exe --locked check advisories licenses; Assert-Exit "cargo deny check advisories licenses"
    }
    Invoke-Check "Workflows (actionlint)" {
        if (-not (Get-Command actionlint -ErrorAction SilentlyContinue)) {
            Skip "actionlint isn't installed (go install github.com/rhysd/actionlint/cmd/actionlint@latest)"; return
        }
        actionlint; Assert-Exit "actionlint"
    }
    Invoke-Check "Workflows (zizmor)" {
        if (-not (Get-Command zizmor -ErrorAction SilentlyContinue)) {
            Skip "zizmor isn't installed (pipx install zizmor); CI runs it on every push"; return
        }
        # As zizmor-action runs it in security.yml: offline, the repository's own settings.
        zizmor --offline .github/workflows; Assert-Exit "zizmor"
    }
    Invoke-Check "Phone app's resources and Java" {
        $sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }
        if (-not (Test-Path (Join-Path $sdk "platforms\android-35"))) { Skip "no Android SDK with platform 35 at $sdk"; return }
        $java = if ($env:JAVA_HOME) { $env:JAVA_HOME } else { "C:\Program Files\Android\Android Studio\jbr" }
        if (-not (Test-Path (Join-Path $java "bin\javac.exe"))) { Skip "no JDK at $java (set JAVA_HOME)"; return }
        $saved = @{ ANDROID_HOME = $env:ANDROID_HOME; JAVA_HOME = $env:JAVA_HOME; VAULT_UNSIGNED = $env:VAULT_UNSIGNED }
        $env:ANDROID_HOME = $sdk; $env:JAVA_HOME = $java; $env:VAULT_UNSIGNED = "1"
        try {
            Push-Location apps/mobile-android
            try {
                & ./gradlew.bat --quiet mergeReleaseResources compileReleaseJavaWithJavac
                Assert-Exit "gradle (resources and Java)"
            } finally {
                Pop-Location
            }
            # Each <Name>Test.java with java/…/<Name>.java, on a plain JDK (as ci.yml).
            $out = Join-Path $root "target\ci-tools\java-tests"
            foreach ($test in Get-ChildItem apps/mobile-android/test -Filter *Test.java) {
                $name = $test.BaseName -replace 'Test$', ''
                & "$java\bin\javac.exe" -d $out "apps/mobile-android/java/org/passwordvault/phone/$name.java" $test.FullName
                Assert-Exit "javac $($test.Name)"
                & "$java\bin\java.exe" -cp $out "org.passwordvault.phone.$($test.BaseName)"
                Assert-Exit $test.BaseName
            }
        } finally {
            foreach ($key in $saved.Keys) {
                if ($saved[$key]) { Set-Item "Env:\$key" $saved[$key] } else { Remove-Item "Env:\$key" -ErrorAction SilentlyContinue }
            }
        }
    }
    if ($Tests) {
        Invoke-Check "Tests" {
            cargo test --workspace --locked; Assert-Exit "cargo test"
        }
    }
    if ($Linux) {
        Invoke-Check "Linux: the vault command, core and protocol (Docker)" {
            if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Skip "Docker isn't installed"; return }
            docker info --format "{{.OSType}}" 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) { $global:LASTEXITCODE = 0; Skip "Docker isn't running (start Docker Desktop)"; return }
            # As ci.yml's linux-cli and linux-libraries jobs: a Secret Service on a D-Bus
            # session of the container's own. The sources are mounted read-only; the builds and
            # the crates downloaded stay in two volumes of their own between runs.
            $script = @'
set -e
apt-get -o Acquire::Retries=3 update -qq
apt-get -o Acquire::Retries=3 install -y -qq --no-install-recommends gnome-keyring dbus-daemon > /dev/null
cd /src
cargo clippy -p vault-cli --all-targets --locked -- -D warnings
dbus-run-session -- sh -c 'printf "ci-only-keyring" | gnome-keyring-daemon --unlock --components=secrets > /dev/null && cargo test -p vault-cli --locked && cargo test -p vault-platform --locked --lib local_socket'
cargo test -p vault-core -p vault-sync-wire --locked
'@
            docker run --rm -v "${root}:/src:ro" -v vault-ci-linux-target:/target -v vault-ci-linux-cargo:/usr/local/cargo/registry `
                -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=always -e CARGO_NET_RETRY=10 `
                rust:1-bookworm bash -c ($script -replace "`r", "")
            Assert-Exit "the Linux jobs"
        }
    }
} finally {
    Pop-Location
}

Write-Host ""
$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
if (@($results | Where-Object Result -eq "FAILED").Count -gt 0) {
    Write-Host "Something failed: fix it before pushing." -ForegroundColor Red
    exit 1
}
Write-Host "Everything CI checks here passed." -ForegroundColor Green
