# SPDX-License-Identifier: MPL-2.0
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../BuildSupport.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'TestDirectories.psm1') -Force
$root = Get-FuzeProjectRoot
$core = Join-Path $root 'third_party/openvpn3-core'
$evidence = Join-Path $core 'fuzevpn-license-provenance'
$provenance = Get-Content -LiteralPath (Join-Path $evidence 'provenance.json') -Raw | ConvertFrom-Json
$upstream = Get-Content -LiteralPath (Join-Path $core 'fuzevpn-patches/upstream.json') -Raw | ConvertFrom-Json
$expression = 'MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception'
# The four missed OpenVPN header updates are now published upstream
# (e54eb668, shipped in 3.11.8). The vendored tree must use them unchanged.
if ($provenance.SPDX -cne $expression -or $provenance.OfficialPatchCommit -cne 'e54eb6688d68cd32d0d9f644434db82c789f9fb1' -or
    $provenance.CurrentBaseCommit -cne $upstream.base_commit -or @($provenance.Files).Count -ne 4 -or @($provenance.CurrentFiles).Count -ne 4) {
  throw 'The licensing provenance must name the upstream header fix, the current base and exactly four files.'
}
# The superseded downstream correction stays as historical evidence.
Assert-FuzeHash -Path (Join-Path $evidence $provenance.HistoricalNoticesArchive) -Hash $provenance.HistoricalNoticesSha256
foreach ($record in $provenance.CurrentFiles) {
  $path = Join-Path $core $record.Path
  Assert-FuzeHash -Path $path -Hash $record.UpstreamSha256
  $text = [IO.File]::ReadAllText($path)
  if (-not $text.Contains('//    SPDX-License-Identifier: ' + $expression) -or $text.Contains('GNU General Public License Version 3')) {
    throw "Contradictory OpenVPN licensing notice: $path"
  }
}
# The whole tree must be upstream base + FuzeVPN patch series (no other local
# change, licensing or otherwise). Needs github.com, or set
# FUZEVPN_OPENVPN3_UPSTREAM_GIT_DIR to a clone containing the base and tag.
$verifyArguments = @{}
if ($env:FUZEVPN_OPENVPN3_UPSTREAM_GIT_DIR) { $verifyArguments.UpstreamGitDir = $env:FUZEVPN_OPENVPN3_UPSTREAM_GIT_DIR }
& (Join-Path $core 'fuzevpn-patches/verify.ps1') @verifyArguments
$fixture = New-FuzeTestDirectory 'openvpn-licensing-tests'
$tools = Get-FuzeVisualStudioTools
Invoke-FuzeChecked $tools.CMake @("-DSOURCE_ROOT=$root", "-DBUNDLE_DIR=$fixture", '-DOPENVPN_ENABLED=ON',
  '-P', (Join-Path $root 'tools/package-native-notices.cmake'))
# Notices copied verbatim into the bundle, which the MSI (generated from the
# Release inventory) and the portable ZIP ship unchanged.
foreach ($notice in @(
    @{ Source = 'licenses/Flutter-BSD-3-Clause.txt'; Packaged = 'licenses/Flutter-BSD-3-Clause.txt' },
    @{ Source = 'third_party/miniz/LICENSE'; Packaged = 'licenses/miniz-LICENSE.txt' },
    @{ Source = 'third_party/wireguard/1.1/LICENSE-WireGuardNT.txt'; Packaged = 'licenses/WireGuardNT-LICENSE.txt' },
    @{ Source = 'THIRD_PARTY_NOTICES.md'; Packaged = 'THIRD_PARTY_NOTICES.md' })) {
  $packagedNotice = Join-Path $fixture $notice.Packaged
  if (-not (Test-Path -LiteralPath $packagedNotice -PathType Leaf)) { throw "Notice missing from package output: $($notice.Packaged)" }
  $expected = (Get-FileHash -LiteralPath (Join-Path $root $notice.Source) -Algorithm SHA256).Hash
  if ((Get-FileHash -LiteralPath $packagedNotice -Algorithm SHA256).Hash -cne $expected) { throw "Packaged notice differs from its source: $($notice.Packaged)" }
}
if (-not ([IO.File]::ReadAllText((Join-Path $fixture 'licenses/Flutter-BSD-3-Clause.txt'))).Contains('The Flutter Authors')) {
  throw 'The packaged Flutter notice is not the Flutter BSD-3-Clause license.'
}
# The notice is produced by a POST_BUILD step, so a stale Release directory
# could lack it: both packagers must refuse a Release without it.
foreach ($packager in @('tools/build-windows-installer.ps1', 'tools/build-windows-portable.ps1')) {
  $script = [IO.File]::ReadAllText((Join-Path $root $packager))
  $list = [regex]::Match($script, "(?s)foreach \(\`$required in @\((.*?)\)\) \{")
  if (-not $list.Success -or -not $list.Groups[1].Value.Contains("'licenses\Flutter-BSD-3-Clause.txt'")) {
    throw "$packager must require licenses\Flutter-BSD-3-Clause.txt in the Release it packages."
  }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$packaged =[IO.Compression.ZipFile]::OpenRead((Join-Path $fixture 'licenses/OpenVPN3-corresponding-source.zip'))
try {
  $required = @('FUZEVPN-LICENSING-CLARIFICATION.md', 'FUZEVPN-PINNED-VERSION.txt', 'fuzevpn-license-provenance/provenance.json',
      'fuzevpn-license-provenance/downstream-header-metadata.patch', 'fuzevpn-license-provenance/original-header-notices-2026-10-19.zip',
      'fuzevpn-patches/FUZEVPN-LOCAL-CHANGES.md', 'fuzevpn-patches/upstream.json')
  $required += @($upstream.patches | ForEach-Object { 'fuzevpn-patches/' + $_ })
  foreach ($name in $required) {
    if (-not $packaged.GetEntry($name)) { throw "Licensing evidence missing from corresponding-source archive: $name" }
  }
  foreach ($record in $provenance.CurrentFiles) {
    $entry = $packaged.GetEntry($record.Path)
    if (-not $entry) { throw "Source missing from archive: $($record.Path)" }
    $stream = $entry.Open(); $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = -join ($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('x2') }) }
    finally { $sha.Dispose(); $stream.Dispose() }
    if ($hash -cne $record.UpstreamSha256) { throw "Packaged source differs from the upstream header: $($record.Path)" }
  }
} finally { $packaged.Dispose() }
$pins = Get-FuzeDependencyPins
Assert-FuzeHash -Path (Join-Path $fixture ('openvpn-dco/source-' + $pins.openvpn_dco.version + '.zip')) -Hash $pins.openvpn_dco.source_hash
Remove-FuzeTestDirectory $fixture
Write-Host 'OpenVPN licensing verified: upstream licensing headers unchanged, tree equals upstream base plus the FuzeVPN patch series, historical evidence and patch inventory included in actual package output.'
