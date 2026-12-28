# SPDX-License-Identifier: MPL-2.0
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../BuildSupport.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'TestDirectories.psm1') -Force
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
$fixture = New-FuzeTestDirectory 'build-workflow-tests'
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

# AUDIT8516-353: an interrupted extraction already holds go.exe, clang.exe or
# the SDK folder. Only a marker written after the last file proves a complete
# tree; without it, the next bootstrap extracts the archive again.
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$sdkArchive = Join-Path $fixture 'sdk.zip'
$zip = [IO.Compression.ZipFile]::Open($sdkArchive, [IO.Compression.ZipArchiveMode]::Create)
try {
  foreach ($name in @('go/bin/go.exe', 'go/src/fmt/print.go')) {
    $writer = [IO.StreamWriter]::new($zip.CreateEntry($name).Open())
    try { $writer.Write('fixture') } finally { $writer.Dispose() }
  }
} finally { $zip.Dispose() }
$sdk = Join-Path $fixture '.toolchain/go-fixture'
$sdkHash = (Get-FileHash -LiteralPath $sdkArchive -Algorithm SHA256).Hash
$extractions = 0
function Initialize-FixtureSdk([string]$Hash, [switch]$Interrupted) {
  Initialize-FixtureFuzeExtractedTool -Hash $Hash -Destination $sdk -Extract {
    $script:extractions++
    if ($Interrupted) {
      [void][IO.Directory]::CreateDirectory((Join-Path $sdk 'bin'))
      [IO.File]::WriteAllText((Join-Path $sdk 'bin/go.exe'), 'partial')
      throw 'Interrupted extraction.'
    }
    Expand-FixtureFuzeZip -Archive $sdkArchive -Destination $sdk -Prefix 'go/'
  }
}
$interrupted = $false
try { Initialize-FixtureSdk $sdkHash -Interrupted } catch { $interrupted = $_.Exception.Message -eq 'Interrupted extraction.' }
if (-not $interrupted -or -not (Test-Path -LiteralPath (Join-Path $sdk 'bin/go.exe'))) { throw 'The fixture did not leave a partial SDK.' }
[IO.File]::WriteAllText((Join-Path $sdk 'stale.txt'), 'other archive')
Initialize-FixtureSdk $sdkHash
if ($extractions -ne 2 -or [IO.File]::ReadAllText((Join-Path $sdk 'bin/go.exe')) -cne 'fixture' -or
    -not (Test-Path -LiteralPath (Join-Path $sdk 'src/fmt/print.go')) -or (Test-Path -LiteralPath (Join-Path $sdk 'stale.txt'))) {
  throw 'AUDIT8516-353: a partial SDK must be extracted again from its archive.'
}
Initialize-FixtureSdk $sdkHash
if ($extractions -ne 2) { throw 'AUDIT8516-353: a complete SDK must be reused.' }
Initialize-FixtureSdk ('0' * 64)
if ($extractions -ne 3) { throw 'AUDIT8516-353: an SDK from another pinned archive must be replaced.' }
$outside = $false
try { Initialize-FixtureFuzeExtractedTool -Hash $sdkHash -Destination (Join-Path $root 'build') -Extract { throw 'Never extracted.' } }
catch { $outside = $_.Exception.Message -like '*inside this checkout*' }
if (-not $outside) { throw 'AUDIT8516-353: a tool folder outside the checkout must be refused before anything is deleted.' }
$bootstrap = [IO.File]::ReadAllText((Join-Path $root 'tools/bootstrap-windows.ps1')) + [IO.File]::ReadAllText((Join-Path $root 'tools/build-amneziawg.ps1'))
foreach ($tool in @('go', 'llvm', 'dotnet')) {
  if (-not $bootstrap.Contains("Initialize-FuzeExtractedTool -Hash `$pins.$tool.hash")) { throw "AUDIT8516-353: the bootstrap must prove that $tool was extracted completely." }
}

# AUDIT8516-359: vcpkg adds the recipes, triplets and binary caches of these
# variables to its arguments. One set for another project must not decide what
# the service libraries are built from, and gets its value back afterwards.
$source = [IO.File]::ReadAllText((Join-Path $root 'tools/bootstrap-windows.ps1'))
$savedNames = [regex]::Match($source, "(?m)^foreach \(\`$name in @\(([^)]*)\)\) \{ \`$saved\[").Groups[1].Value
$cleared = [regex]::Match($source, "(?m)^  foreach \(\`$name in @\(([^)]*)\)\) \{ Remove-Item -LiteralPath `"Env:\`$name`"")
if (-not $cleared.Success -or $cleared.Index -gt $source.IndexOf('vcpkg fetch 7zip') -or $cleared.Index -gt $source.IndexOf('Invoke-FuzeChecked $vcpkg $arguments')) {
  throw 'AUDIT8516-359: the bootstrap must clear the vcpkg settings of this computer before it runs vcpkg.'
}
foreach ($name in @('VCPKG_OVERLAY_PORTS','VCPKG_OVERLAY_TRIPLETS','VCPKG_BINARY_SOURCES','X_VCPKG_ASSET_SOURCES')) {
  if (-not $savedNames.Contains("'$name'") -or -not $cleared.Groups[1].Value.Contains("'$name'")) { throw "AUDIT8516-359: the bootstrap must save, clear and restore $name." }
}

# AUDIT8516-351: PowerShell passes $null to a .NET string as an empty string and
# newer .NET runtimes keep such a variable, empty. After a build, pub would then
# download packages into the current directory instead of its usual cache.
$probe = 'FUZEVPN_TEST_RESTORE_' + [guid]::NewGuid().ToString('N')
$savedProbe = @{ $probe = [Environment]::GetEnvironmentVariable($probe, 'Process'); "${probe}_SET" = 'before' }
try {
  foreach ($name in $savedProbe.Keys) { [Environment]::SetEnvironmentVariable($name, 'during', 'Process') }
  Restore-FuzeEnvironment $savedProbe -Names @("${probe}_SET")
  if ([Environment]::GetEnvironmentVariable($probe, 'Process') -cne 'during') { throw 'AUDIT8516-351: only the named variables may be restored.' }
  Restore-FuzeEnvironment $savedProbe
  if ((Test-Path -LiteralPath "Env:$probe") -or [Environment]::GetEnvironmentVariable("${probe}_SET", 'Process') -cne 'before') {
    throw 'AUDIT8516-351: a variable absent before a build must be absent after it, and a set one must get its value back.'
  }
} finally { Remove-Item -LiteralPath "Env:$probe", "Env:${probe}_SET" -ErrorAction SilentlyContinue }
foreach ($directory in @('tools', 'installer', 'windows/fuzz')) {
  foreach ($script in Get-ChildItem -LiteralPath (Join-Path $root $directory) -Recurse -File | Where-Object Extension -in '.ps1','.psm1') {
    $text = [IO.File]::ReadAllText($script.FullName)
    foreach ($restore in [regex]::Matches($text, '(?i)SetEnvironmentVariable\([^,\r\n]+,\s*(\$saved\w*)')) {
      if (-not $text.Contains('$null -eq ' + $restore.Groups[1].Value)) { throw "AUDIT8516-351: $($script.Name) must remove a variable that was absent; use Restore-FuzeEnvironment." }
    }
  }
}

# AUDIT8516-355: the tooling tests filled build/ with a new directory per run.
# A run that passes deletes its own; one that fails keeps it for a day.
$suite = Join-Path $root 'build/test-directory-tests'
$outside = Join-Path $fixture 'outside'
[void][IO.Directory]::CreateDirectory($outside)
[IO.File]::WriteAllText((Join-Path $outside 'keep.txt'), 'outside')
$failed = New-FuzeTestDirectory 'test-directory-tests' 'wix-'
$recent = New-FuzeTestDirectory 'test-directory-tests'
[IO.File]::WriteAllText((Join-Path $failed 'object'), 'fixture')
[IO.File]::SetAttributes((Join-Path $failed 'object'), [IO.FileAttributes]::ReadOnly)
[void](New-Item -ItemType Junction -Path (Join-Path $failed 'linked') -Target $outside)
$other = Join-Path $suite 'kept-by-hand'
[void][IO.Directory]::CreateDirectory($other)
foreach ($directory in @($failed, $other)) { [IO.Directory]::SetLastWriteTimeUtc($directory, [DateTime]::UtcNow.AddDays(-2)) }
$current = New-FuzeTestDirectory 'test-directory-tests'
if ((Test-Path -LiteralPath $failed) -or -not (Test-Path -LiteralPath $recent) -or -not (Test-Path -LiteralPath $other) -or
    -not (Test-Path -LiteralPath $current) -or [IO.File]::ReadAllText((Join-Path $outside 'keep.txt')) -cne 'outside') {
  throw 'AUDIT8516-355: only the old directories of earlier runs may be deleted, never what they link to.'
}
Remove-FuzeTestDirectory $suite
if (Test-Path -LiteralPath $suite) { throw 'AUDIT8516-355: a finished test must delete its directory.' }
foreach ($script in Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*-test.ps1') {
  $text = [IO.File]::ReadAllText($script.FullName)
  if ($text -match "build/[a-z-]+-tests/" -or ($text.Contains('New-FuzeTestDirectory') -and -not $text.Contains('Remove-FuzeTestDirectory'))) {
    throw "AUDIT8516-355: $($script.Name) must create its directory with New-FuzeTestDirectory and delete it when it passes."
  }
}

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
Remove-FuzeTestDirectory $fixture
Write-Host 'Build workflow passed for target selection, tagged SDK checkout, offline fork comparison and bounded triplet rollback.'
