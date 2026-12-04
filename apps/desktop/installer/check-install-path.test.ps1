# SPDX-License-Identifier: GPL-3.0-or-later
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'check-install-path.ps1')

$descriptor = [System.Security.AccessControl.RawSecurityDescriptor]
Assert-ProtectedAcl ($descriptor::new('O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BU)')) 'test folder' $true
Assert-ProtectedAcl ($descriptor::new('O:BAD:P(A;;FA;;;BA)(A;OICIIO;GA;;;BU)')) 'test folder' $true

foreach ($case in @(
    @{ Sddl = 'O:BUD:P(A;;FA;;;SY)'; Error = 'Untrusted owner' }
    @{ Sddl = 'O:BAD:P(A;;FA;;;BA)(A;;FW;;;BU)'; Error = 'Untrusted write access' }
    @{ Sddl = 'O:BAD:P(A;;GA;;;IU)'; Error = 'Untrusted write access' }
    @{ Sddl = 'O:BA'; Error = 'Missing access list' }
)) {
    try {
        Assert-ProtectedAcl ($descriptor::new($case.Sddl)) 'test folder' $true
        throw 'The installer accepted an unsafe access list'
    } catch {
        if (-not $_.Exception.Message.StartsWith($case.Error)) { throw }
    }
}
