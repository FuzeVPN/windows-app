# SPDX-License-Identifier: MPL-2.0
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../BuildSupport.psm1') -Force
$root = Get-FuzeProjectRoot
$pins = Get-FuzeDependencyPins

foreach ($arch in @('x64','X64','arm64','ARM64','Arm64')) {
  $plan = Get-FuzeBuildPlan -Architecture $arch
  $name = $arch.ToLowerInvariant()
  $bootstrap = if ($name -eq 'arm64') { 'both' } else { 'x64' }
  $generator = if ($name -eq 'arm64') { 'ARM64' } else { 'x64' }
  if ($plan.BootstrapArchitecture -cne $bootstrap -or $plan.Targets.Count -ne 1 -or
      $plan.Targets[0].Architecture -cne $name -or $plan.Targets[0].GeneratorPlatform -cne $generator -or
      $plan.Targets[0].FlutterPlatform -cne "windows-$name") {
    throw "Incorrect host dependencies or target arguments for $arch."
  }
}
$plan = Get-FuzeBuildPlan -Architecture BOTH
if ($plan.BootstrapArchitecture -cne 'both' -or ($plan.Targets.Architecture -join ',') -cne 'x64,arm64') {
  throw 'A combined build must prepare both triplets, then build serially.'
}

# Use the real implementation under a new project root. None of the following
# cache or publication operations may touch the checkout's actual triplets.
$fixture = Join-Path $root ('build/build-workflow-tests/' + [guid]::NewGuid().ToString('N'))
$fixtureTools = Join-Path $fixture 'tools'
[void][IO.Directory]::CreateDirectory($fixtureTools)
Copy-Item -LiteralPath (Join-Path $root 'tools/BuildSupport.psm1') -Destination $fixtureTools
Import-Module (Join-Path $fixtureTools 'BuildSupport.psm1') -Prefix Fixture -Force
if ((Get-FixtureFuzeProjectRoot) -ine $fixture) { throw 'Fixture does not have an isolated root.' }

# A file URL makes Git exercise its normal transport without a network.
# A partial clone would defer the files to another request during checkout.
$git = (Get-Command git.exe -ErrorAction Stop).Source
$upstream = Join-Path $fixture 'tagged-upstream'
$checkout = Join-Path $fixture 'tagged-checkout'
Invoke-FuzeChecked $git @('init','--quiet',$upstream)
Invoke-FuzeChecked $git @('-C',$upstream,'config','uploadpack.allowFilter','true')
[IO.File]::WriteAllText((Join-Path $upstream 'sdk.txt'),'fixture')
Invoke-FuzeChecked $git @('-C',$upstream,'add','sdk.txt')
Invoke-FuzeChecked $git @('-C',$upstream,'-c','user.name=Build fixture','-c','user.email=build@example.invalid',
  'commit','--no-gpg-sign','--quiet','-m','Fixture')
Invoke-FuzeChecked $git @('-C',$upstream,'tag','--no-sign','fixture')
$tagged = @{
  Repository = ([Uri]::new($upstream)).AbsoluteUri
  Directory = $checkout
  Tag = 'fixture'
  Commit = (& $git -C $upstream rev-parse HEAD).Trim()
}
Initialize-FixtureFuzeGitDependency @tagged
$partial = & $git -C $checkout config --local --get remote.origin.promisor
if ($LASTEXITCODE -ne 1 -or $partial -or [IO.File]::ReadAllText((Join-Path $checkout 'sdk.txt')) -cne 'fixture') {
  throw 'A tagged SDK must contain its files without a promisor remote.'
}
$tagged.Repository = ([Uri]::new((Join-Path $fixture 'missing-upstream'))).AbsoluteUri
Invoke-FuzeChecked $git @('-C',$checkout,'remote','set-url','origin',$tagged.Repository)
Initialize-FixtureFuzeGitDependency @tagged -Offline

$pin = $pins.tray_manager_upstream
$missing = $false
try { [void](Get-FixtureFuzePinnedDownload -Pin $pin -Offline) }
catch { $missing = $_.Exception.Message -like 'Offline bootstrap is missing cached dependency*' }
if (-not $missing) { throw 'An empty offline cache must report the missing fork archive.' }
$archive = Get-FixtureFuzePinnedDownload -Pin $pin -Offline -DownloadSeeds (Join-Path $root '.toolchain/downloads')
if ((Get-FixtureFuzePinnedDownload -Pin $pin -Offline) -ine $archive) {
  throw 'The verified seed must be available offline for the next run.'
}
& (Join-Path $root 'third_party/tray_manager/fuzevpn-verify-upstream.ps1') -Archive $archive
if ($LASTEXITCODE -ne 0) { throw 'The seeded fork comparison failed.' }

$install = Join-Path $fixture 'input'
$backups = Join-Path $fixture '.toolchain/vcpkg-published-previous'
$published = Join-Path $fixture 'third_party/openvpn3-core/vcpkg_installed'
foreach ($arch in @('arm64','x64')) {
  $triplet = "$arch-windows"
  $source = Join-Path $install $triplet
  [void][IO.Directory]::CreateDirectory((Join-Path $source 'share/openssl'))
  $version = Join-Path $source 'share/openssl/OpenSSLConfigVersion.cmake'
  foreach ($generation in @('first','second','invalid','third')) {
    $valid = $generation -ne 'invalid'
    $opensslVersion = if ($valid) { '3.5.10' } else { '0.0.0' }
    [IO.File]::WriteAllText($version, "set(PACKAGE_VERSION $opensslVersion)")
    [IO.File]::WriteAllText((Join-Path $source 'generation'), $generation)
    $rejected = $false
    try { Publish-FixtureFuzeNativeTriplet -InstallRoot $install -Architecture $arch.ToUpperInvariant() }
    catch {
      if ($valid -or $_.Exception.Message -notlike 'The pinned OpenSSL*') { throw }
      $rejected = $true
    }
    if ($valid -eq $rejected) { throw "Incorrect publication result for $triplet $generation." }
    $current = if ($valid) { $generation } else { 'second' }
    if ([IO.File]::ReadAllText((Join-Path $published "$triplet/generation")) -cne $current) {
      throw "Invalid active copy for $triplet $generation."
    }
    if ($generation -eq 'first') { continue }
    $older = @(Get-ChildItem -LiteralPath $backups -Directory -Filter "$triplet-*")
    $expected = if ($generation -eq 'third') { 'second' } else { 'first' }
    if ($older.Count -ne 1 -or [IO.File]::ReadAllText((Join-Path $older[0].FullName 'generation')) -cne $expected) {
      throw "Incorrect rollback generation for $triplet $generation."
    }
  }
}
if (@(Get-ChildItem -LiteralPath $backups -Directory).Count -ne 2 -or
    @(Get-ChildItem -LiteralPath $published -Directory).Count -ne 2) {
  throw 'There must be one publication and one backup per architecture, with no staging residue.'
}
Write-Host 'Build workflow passed for target selection, tagged SDK checkout, offline fork comparison and bounded triplet rollback.'
