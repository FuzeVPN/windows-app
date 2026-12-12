# SPDX-License-Identifier: MPL-2.0
# Compare the exact bytes recorded at INSTALL to the output after compiling
# native tests. Unlike the packaging step, no signing changes are expected.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$BuildRoot)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../BuildProvenance.psm1') -Force
$receipt = Get-Content -LiteralPath (Join-Path $BuildRoot 'build-provenance.json') -Raw | ConvertFrom-Json
if ($receipt.phase -cne 'compiled') { throw 'Compare the unsigned build before packaging.' }
$actual = @(Get-FuzeProvenanceInventory (Join-Path $BuildRoot 'runner/Release'))
Assert-FuzeReceiptInventory -Expected $receipt.compiled.files -Actual $actual
Assert-FuzePackagePaths -Inventory $actual -Architecture $receipt.architecture
Write-Host "Release inventory unchanged by native tests ($($actual.Count) files, $($receipt.architecture))."
