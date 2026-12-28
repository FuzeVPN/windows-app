# SPDX-License-Identifier: MPL-2.0
# Needs a clone of WiX: see third_party/wix/WIX-SOURCE-BUILD.md. After a change
# to FuzeVPN's own files only, -ProjectFilesOnly refreshes them in the pinned
# archive, without a clone or a network connection.
[CmdletBinding()]
param([switch]$ProjectFilesOnly)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$taskRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$sourceRoot = Join-Path $taskRoot '.toolchain/wix-source'
$distributionRoot = Join-Path $taskRoot 'third_party/wix'
[void][IO.Directory]::CreateDirectory($distributionRoot)
$pinsPath = Join-Path $taskRoot 'tools/dependency-pins.json'
$patchPath = Join-Path $distributionRoot 'wix-source-build.patch'
$entries = @{}
# The tracked patch and archive are replaced only once both are complete.
$newPatch = "$patchPath.new"
$newArchive = Join-Path $distributionRoot 'wix-source.zip.new'
try {
if ($ProjectFilesOnly) {
  $pin = (Get-Content -LiteralPath $pinsPath -Raw | ConvertFrom-Json).wix
  $archivePath = Join-Path $taskRoot $pin.source_archive
  if ((Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash -ine $pin.hash) { throw 'The WiX source archive does not match wix.hash in dependency-pins.json; restore it before refreshing it.' }
  Copy-Item -LiteralPath $archivePath -Destination $newArchive -Force
} else {
  $versionInfo = Join-Path $sourceRoot 'build/SomeVerInfo.props'
  if (-not (Test-Path -LiteralPath $versionInfo -PathType Leaf)) { throw "Rendered WiX version file missing: $versionInfo" }
  $properties = [xml](Get-Content -LiteralPath $versionInfo -Raw)
  $wixVersion = $properties.SelectSingleNode('/Project/PropertyGroup/PackageVersion').InnerText
  if ($wixVersion -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid WiX source version: $wixVersion" }
  if ((Test-Path -LiteralPath $pinsPath -PathType Leaf) -and [string](Get-Content -LiteralPath $pinsPath -Raw | ConvertFrom-Json).wix.version -ne $wixVersion) { throw "WiX sources $wixVersion do not match the pinned WiX version." }
  # The bootstrap extracts these sources without .git. Git would then answer for
  # the FuzeVPN checkout around them, whose diff is not the WiX patch.
  $prefix = & git -C $sourceRoot rev-parse --show-prefix
  if ($LASTEXITCODE -ne 0 -or $prefix) { throw "$sourceRoot is not a clone of WiX. Follow 'Rebuild this archive from upstream' in third_party/wix/WIX-SOURCE-BUILD.md, or use -ProjectFilesOnly if only FuzeVPN's own files changed." }
  $commit = & git -C $sourceRoot rev-parse HEAD
  if ($LASTEXITCODE -ne 0 -or $commit -cne $properties.SelectSingleNode('/Project/PropertyGroup/SomeVerInfoSha').InnerText) { throw "The WiX clone is at commit $commit, not at the one its version files were rendered for." }
  $archivePath = Join-Path $distributionRoot "wix-source-$wixVersion-fuze-x64.zip"
  & git -C $sourceRoot diff --binary --output=$newPatch
  if ($LASTEXITCODE -ne 0) { throw 'Could not export the exact source patch.' }
  & git -C $sourceRoot archive --format=zip '--prefix=.toolchain/wix-source/' --output=$newArchive HEAD
  if ($LASTEXITCODE -ne 0) { throw 'Could not archive the pinned upstream source.' }
  $modified = @(& git -C $sourceRoot diff --name-only)
  if ($LASTEXITCODE -ne 0) { throw 'Could not enumerate source modifications.' }
  foreach ($relative in $modified) { $entries[".toolchain/wix-source/$relative"] = Join-Path $sourceRoot $relative }
  foreach ($relative in @('global.json','Directory.Packages.props','build/SomeVerInfo.cs','build/SomeVerInfo.rc','build/SomeVerInfo.props')) {
    $entries[".toolchain/wix-source/$relative"] = Join-Path $sourceRoot $relative
  }
  $entries['third_party/wix/wix-source-build.patch'] = $newPatch
}
foreach ($relative in @(
  'tools/wix/build-wix-source.ps1',
  'tools/wix/invoke-wix-build.ps1',
  'tools/wix/archive-wix-source.ps1',
  'tools/wix/render-wix-version.ps1',
  'docs/distribution.md',
  'third_party/wix/WIX-SOURCE-BUILD.md',
  'third_party/wix/wix-build-artifacts.csv'
)) {
  $entries[$relative] = Join-Path $taskRoot $relative
}
foreach ($relative in @('FuzeVpnTheme.xml','FuzeVpnTheme.wxl','WiX-MS-RL.txt')) {
  $entries["installer/$relative"] = Join-Path $taskRoot "installer/$relative"
}
$zip = [IO.Compression.ZipFile]::Open($newArchive, [IO.Compression.ZipArchiveMode]::Update)
try {
  foreach ($entry in $entries.GetEnumerator()) {
    $existing = $zip.GetEntry($entry.Key)
    if ($existing) { $existing.Delete() }
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $entry.Value, $entry.Key, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
  }
} finally { $zip.Dispose() }
if (-not $ProjectFilesOnly) { Move-Item -LiteralPath $newPatch -Destination $patchPath -Force }
Move-Item -LiteralPath $newArchive -Destination $archivePath -Force
} finally {
  foreach ($temporary in @($newPatch, $newArchive)) { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary } }
}
$hash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath "$archivePath.sha256" -Value "$hash  $([IO.Path]::GetFileName($archivePath))" -Encoding ascii
Write-Output "Archive: $archivePath"
Write-Output "SHA256: $hash"
