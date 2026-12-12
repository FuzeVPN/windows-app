# SPDX-License-Identifier: MPL-2.0
# Renders the upstream WiX src/internal/SetBuildNumber/*.pp templates for an
# exact release tag, as upstream SomeVerInit writes them at that tag (height 0,
# no prerelease label). The vendored corresponding-source archive already
# contains the rendered files; this script documents and reproduces them.
param(
  [Parameter(Mandatory)][string]$Version,
  [Parameter(Mandatory)][string]$Commit,
  [string]$SourceRoot = ''
)
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^(\d+)\.(\d+)\.(\d+)$') { throw "Invalid WiX version: $Version" }
$major = $Matches[1]; $minor = $Matches[2]; $patch = $Matches[3]
if ($Commit -notmatch '^[0-9a-f]{40}$') { throw 'The WiX commit must be a full lowercase 40-character SHA-1.' }
if (-not $SourceRoot) { $SourceRoot = Join-Path ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))) '.toolchain/wix-source' }
$SourceRoot = [IO.Path]::GetFullPath($SourceRoot)
$templates = Join-Path $SourceRoot 'src/internal/SetBuildNumber'
if (-not (Test-Path -LiteralPath $templates -PathType Container)) { throw "WiX version templates missing: $templates" }
$values = [ordered]@{
  major = $major; minor = $minor; patch = $patch
  nextmajor = [string]([int]$major + 1); nextminor = [string]([int]$minor + 1)
  height = '0'; fullheight = '0'; label = ''; dashlabel = ''
  sha = $Commit; shortsha = $Commit.Substring(0, 7)
  informationalversion = $Version; fileversion = "$Version.0"; packageversion = $Version
}
$outputs = [ordered]@{
  'global.json.pp' = 'global.json'
  'Directory.Packages.props.pp' = 'Directory.Packages.props'
  'SomeVerInfo.cs.pp' = 'build/SomeVerInfo.cs'
  'SomeVerInfo.rc.pp' = 'build/SomeVerInfo.rc'
  'SomeVerInfo.props.pp' = 'build/SomeVerInfo.props'
}
$utf8 = [Text.UTF8Encoding]::new($false, $true)
foreach ($output in $outputs.GetEnumerator()) {
  $text = $utf8.GetString([IO.File]::ReadAllBytes((Join-Path $templates $output.Key)))
  foreach ($value in $values.GetEnumerator()) { $text = $text.Replace('{' + $value.Key + '}', $value.Value) }
  if ($text -match '\{[a-z]+\}') { throw "Unknown version token $($Matches[0]) in $($output.Key)" }
  $target = Join-Path $SourceRoot $output.Value
  [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
  [IO.File]::WriteAllBytes($target, $utf8.GetBytes($text))
  Write-Output $output.Value
}
