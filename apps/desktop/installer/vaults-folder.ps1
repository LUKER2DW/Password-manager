# Runs as the original interactive Windows user. Vault files belong to that user,
# even when someone else supplied the installer administrator credentials.
param([ValidateSet('Enable', 'Disable')][string]$Mode = 'Enable')
$ErrorActionPreference = 'Stop'
$key = 'HKCU:\Software\Vault'
if ($Mode -eq 'Disable') {
    if (Test-Path $key) { Remove-ItemProperty $key -Name DocumentsVaults -ErrorAction SilentlyContinue }
    exit 0
}
$docs = [Environment]::GetFolderPath('MyDocuments')
if (-not $docs -or -not [IO.Directory]::Exists($docs)) { throw 'Documents is unavailable.' }
$folder = Join-Path $docs 'Vaults'
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$allowed = @($user.Value, 'S-1-5-18', 'S-1-5-32-544')
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetOwner($user)
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in $allowed) {
    $rule = New-Object Security.AccessControl.FileSystemAccessRule(
        [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
# Windows PowerShell 5.1 / .NET Framework supports an ACL at creation time.
$dir = [IO.Directory]::CreateDirectory($folder, $acl)
if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Vaults is a link.' }
$actual = $dir.GetAccessControl()
if ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $user.Value -or
    -not $actual.AreAccessRulesProtected) { throw 'Existing Vaults folder has different permissions.' }
foreach ($rule in $actual.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) {
        throw 'Existing Vaults folder permits other accounts.'
    }
}
$ini = Join-Path $folder 'desktop.ini'
# Preserve a pre-existing customization. Never follow an existing file to overwrite it.
$icon = Join-Path $PSScriptRoot 'vaults.ico'
if (-not [IO.File]::Exists($ini)) {
    $file = [IO.File]::Open($ini, 'CreateNew', 'Write', 'None')
    try {
        $writer = [IO.StreamWriter]::new($file, [Text.Encoding]::Unicode)
        try { $writer.WriteLine("[.ShellClassInfo]`r`nIconResource=$icon,0") } finally { $writer.Dispose() }
    } finally { $file.Dispose() }
    [IO.File]::SetAttributes($ini, [IO.FileAttributes]'Hidden,System')
}
$dir.Attributes = $dir.Attributes -bor [IO.FileAttributes]::ReadOnly
if (-not (Test-Path $key)) { New-Item $key | Out-Null }
New-ItemProperty $key -Name DocumentsVaults -PropertyType DWord -Value 1 -Force | Out-Null
