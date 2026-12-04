# SPDX-License-Identifier: GPL-3.0-or-later
param(
    [string] $ProgramFilesPath,
    [switch] $RequireUpdater
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$trusted = 'S-1-5-18', 'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$rights = [System.Security.AccessControl.FileSystemRights]
$objectChanges = $rights::Delete -bor $rights::DeleteSubdirectoriesAndFiles -bor
    $rights::ChangePermissions -bor $rights::TakeOwnership -bor
    $rights::WriteAttributes -bor $rights::WriteExtendedAttributes
$contentChanges = $objectChanges -bor $rights::WriteData -bor $rights::AppendData

function Assert-ProtectedEntry([string] $At, [bool] $Directory, [bool] $Required, [bool] $Content) {
    try {
        $entry = Get-Item -LiteralPath $At -Force
    } catch [System.Management.Automation.ItemNotFoundException] {
        if (-not $Required) { return }
        throw
    }
    if ($entry.PSIsContainer -ne $Directory -or
            ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected file type or reparse point at $At"
    }
    $acl = Get-Acl -LiteralPath $entry.FullName
    Assert-ProtectedAcl ([System.Security.AccessControl.RawSecurityDescriptor]::new(
        $acl.GetSecurityDescriptorBinaryForm(), 0)) $At $Content
}

function Assert-ProtectedAcl(
    [System.Security.AccessControl.RawSecurityDescriptor] $Acl,
    [string] $At,
    [bool] $Content
) {
    if ($null -eq $Acl.Owner -or $Acl.Owner.Value -notin $trusted) {
        throw "Untrusted owner at $At"
    }
    # A missing DACL grants everyone access. Reject it before looking at the allow entries.
    if ($null -eq $Acl.DiscretionaryAcl) { throw "Missing access list at $At" }
    $changes = if ($Content) { $contentChanges } else { $objectChanges }
    foreach ($ace in $Acl.DiscretionaryAcl) {
        if ($ace.AceFlags.HasFlag([System.Security.AccessControl.AceFlags]::InheritOnly)) { continue }
        if ($ace -isnot [System.Security.AccessControl.CommonAce] -or $ace.IsCallback) {
            throw "Unsupported access entry at $At"
        }
        if ($ace.AceQualifier -ne [System.Security.AccessControl.AceQualifier]::AccessAllowed) {
            continue
        }
        # Include GENERIC_WRITE and GENERIC_ALL if they occur in an unexpanded access mask.
        if ($ace.SecurityIdentifier.Value -notin $trusted -and
                ($ace.AccessMask -band ([int]$changes -bor 0x50000000))) {
            throw "Untrusted write access at $At"
        }
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }
if (-not $ProgramFilesPath) { throw 'The Program Files path is required' }

$programs = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath($ProgramFilesPath))
$parents = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
for ($parent = $programs; $null -ne $parent; $parent = $parent.Parent) { $parents.Push($parent) }
while ($parents.Count -gt 0) {
    $parent = $parents.Pop()
    Assert-ProtectedEntry $parent.FullName $true $true ($parent.FullName -eq $programs.FullName)
}

$install = Join-Path $programs.FullName 'Vault'
Assert-ProtectedEntry $install $true ([bool]$RequireUpdater) $true
if (-not (Test-Path -LiteralPath $install -PathType Container)) { exit 0 }

$maintenance = Join-Path $install 'maintenance'
Assert-ProtectedEntry $maintenance $true $false $true
if (Test-Path -LiteralPath $maintenance -PathType Container) {
    Assert-ProtectedEntry (Join-Path $maintenance 'Vault-Setup.exe') $false $false $true
}
foreach ($name in 'vault-updater.exe', 'vault-desktop.exe', 'vault.exe', 'vault-mcp.exe',
        'vaults-folder.ps1', 'vaults.ico', 'LICENSE.txt') {
    Assert-ProtectedEntry (Join-Path $install $name) $false ($RequireUpdater -and
        $name -eq 'vault-updater.exe') $true
}
foreach ($entry in Get-ChildItem -LiteralPath $install -Filter 'unins*' -Force) {
    Assert-ProtectedEntry $entry.FullName $false $false $true
}
