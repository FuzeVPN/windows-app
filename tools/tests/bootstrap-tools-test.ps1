# SPDX-License-Identifier: MPL-2.0
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../BuildSupport.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'TestDirectories.psm1') -Force
$root = Get-FuzeProjectRoot
$pins = Get-FuzeDependencyPins
function Check([bool]$Condition,[string]$Message) { if (-not $Condition) { throw $Message } }
function Reject([scriptblock]$Action,[string]$Message) {
  $rejected = $false
  try { & $Action | Out-Null } catch { $rejected = $true }
  Check $rejected $Message
}
$manifest = Get-Content -LiteralPath (Join-Path $root $pins.vcpkg.manifest) -Raw | ConvertFrom-Json
Check ($manifest.'builtin-baseline' -ceq $pins.vcpkg.commit) 'Bootstrap must use the native manifest baseline.'
Check ($pins.flutter.commit -match '^[0-9a-f]{40}$' -and $pins.flutter.engine -match '^[0-9a-f]{40}$') 'Flutter source and engine must be pinned by commit.'
Assert-FuzeHash -Path (Join-Path $root $pins.wix.source_archive) -Hash $pins.wix.hash
Check ($pins.wix.source_archive -ceq ('third_party/wix/wix-source-' + $pins.wix.version + '-fuze-x64.zip')) 'The WiX source archive name must match the pinned WiX version.'
Check ([int]($pins.dotnet.version.Split('.')[0]) -ge 10) 'Installer builds must use a supported .NET SDK (10 or later).'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
function Read-ZipBytes([IO.Compression.ZipArchive]$Zip, [string]$Name) {
  $entry = $Zip.GetEntry($Name)
  Check ($null -ne $entry) "The pinned WiX archive is missing $Name."
  $stream = $entry.Open(); $buffer = [IO.MemoryStream]::new()
  try { $stream.CopyTo($buffer); return ,$buffer.ToArray() } finally { $stream.Dispose(); $buffer.Dispose() }
}
function Read-ZipText([IO.Compression.ZipArchive]$Zip, [string]$Name) { [Text.Encoding]::UTF8.GetString((Read-ZipBytes $Zip $Name)) }
$wixFixture = New-FuzeTestDirectory 'bootstrap-tools-tests' 'wix-'
$wixZip = [IO.Compression.ZipFile]::OpenRead((Join-Path $root $pins.wix.source_archive))
try {
  $versionProps = [xml](Read-ZipText $wixZip ($pins.wix.prefix + 'build/SomeVerInfo.props'))
  Check ($versionProps.SelectSingleNode('/Project/PropertyGroup/PackageVersion').InnerText -ceq $pins.wix.version) 'The WiX source archive must be generated for the pinned WiX version.'
  $wixCommit = $versionProps.SelectSingleNode('/Project/PropertyGroup/SomeVerInfoSha').InnerText
  Check ($wixCommit -cmatch '^[0-9a-f]{40}$') 'The WiX source archive must record its upstream commit.'
  $globalJson = (Read-ZipText $wixZip ($pins.wix.prefix + 'global.json')) | ConvertFrom-Json
  Check ($globalJson.sdk.version.Split('.')[0] -ceq $pins.dotnet.version.Split('.')[0]) 'The WiX global.json must select the pinned .NET SDK major version.'
  Check ($globalJson.'msbuild-sdks'.'WixToolset.Sdk' -ceq $pins.wix.version) 'The WiX global.json must name the pinned WiX version.'
  # The corresponding sources must carry the scripts, patch and instructions of
  # this checkout. Line endings are compared normalized for Git conversions.
  foreach ($relative in @('tools/wix/build-wix-source.ps1','tools/wix/invoke-wix-build.ps1','tools/wix/archive-wix-source.ps1',
      'tools/wix/render-wix-version.ps1','third_party/wix/WIX-SOURCE-BUILD.md','third_party/wix/wix-source-build.patch',
      'third_party/wix/wix-build-artifacts.csv','installer/FuzeVpnTheme.xml','installer/FuzeVpnTheme.wxl','installer/WiX-MS-RL.txt')) {
    $archived = (Read-ZipText $wixZip $relative).Replace("`r`n", "`n")
    $current = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes((Join-Path $root $relative))).Replace("`r`n", "`n")
    Check ($archived -ceq $current) "The WiX corresponding-source archive is stale for $relative. If only FuzeVPN files changed, run tools/wix/archive-wix-source.ps1 -ProjectFilesOnly and update wix.hash; otherwise rebuild it as third_party/wix/WIX-SOURCE-BUILD.md describes."
  }
  $instructions = Read-ZipText $wixZip 'third_party/wix/WIX-SOURCE-BUILD.md'
  Check ($instructions.Contains("tag ``v$($pins.wix.version)``") -and $instructions.Contains($wixCommit) -and $instructions.Contains("dotnet-sdk-$($pins.dotnet.version)-win-x64.zip") -and $instructions.Contains($pins.dotnet.hash)) 'WIX-SOURCE-BUILD.md must document the pinned WiX tag, commit and .NET SDK.'
  # The committed renderer must reproduce the archived generated version files.
  $templates = Join-Path $wixFixture 'render/src/internal/SetBuildNumber'
  [void][IO.Directory]::CreateDirectory($templates)
  foreach ($template in @('global.json.pp','Directory.Packages.props.pp','SomeVerInfo.cs.pp','SomeVerInfo.rc.pp','SomeVerInfo.props.pp')) {
    [IO.File]::WriteAllBytes((Join-Path $templates $template), (Read-ZipBytes $wixZip "$($pins.wix.prefix)src/internal/SetBuildNumber/$template"))
  }
  & (Join-Path $root 'tools/wix/render-wix-version.ps1') -Version $pins.wix.version -Commit $wixCommit -SourceRoot (Join-Path $wixFixture 'render') | Out-Null
  foreach ($generated in @('global.json','Directory.Packages.props','build/SomeVerInfo.cs','build/SomeVerInfo.rc','build/SomeVerInfo.props')) {
    $expected = [BitConverter]::ToString((Read-ZipBytes $wixZip ($pins.wix.prefix + $generated)))
    Check ([BitConverter]::ToString([IO.File]::ReadAllBytes((Join-Path $wixFixture "render/$generated"))) -ceq $expected) "render-wix-version.ps1 must reproduce the archived $generated."
  }
} finally { $wixZip.Dispose() }
Reject { & (Join-Path $root 'tools/wix/render-wix-version.ps1') -Version '7.0' -Commit ('0'*40) -SourceRoot (Join-Path $wixFixture 'render') } 'An invalid WiX version must be rejected.'
Reject { & (Join-Path $root 'tools/wix/render-wix-version.ps1') -Version $pins.wix.version -Commit 'abc' -SourceRoot (Join-Path $wixFixture 'render') } 'An abbreviated WiX commit must be rejected.'
# AUDIT8516-352: the bootstrap extracts .toolchain/wix-source without .git. Git
# then answers for the checkout around it, whose diff once replaced the patch.
$archiveRoot = Join-Path $wixFixture 'archive'
$archiveScript = Join-Path $archiveRoot 'tools/wix/archive-wix-source.ps1'
foreach ($relative in @('tools/wix/build-wix-source.ps1','tools/wix/invoke-wix-build.ps1','tools/wix/archive-wix-source.ps1','tools/wix/render-wix-version.ps1',
    'docs/distribution.md','third_party/wix/WIX-SOURCE-BUILD.md','third_party/wix/wix-source-build.patch','third_party/wix/wix-build-artifacts.csv',
    'installer/FuzeVpnTheme.xml','installer/FuzeVpnTheme.wxl','installer/WiX-MS-RL.txt')) {
  $copy = Join-Path $archiveRoot $relative; [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($copy))
  Copy-Item -LiteralPath (Join-Path $root $relative) -Destination $copy
}
$archivePatch = Join-Path $archiveRoot 'third_party/wix/wix-source-build.patch'
$archiveZip = Join-Path $archiveRoot "third_party/wix/wix-source-$($pins.wix.version)-fuze-x64.zip"
[IO.File]::WriteAllText($archiveZip, 'pinned archive')
$archiveTree = Join-Path $archiveRoot '.toolchain/wix-source'
[void][IO.Directory]::CreateDirectory((Join-Path $archiveTree 'build'))
foreach ($relative in @('global.json','Directory.Packages.props','build/SomeVerInfo.cs','build/SomeVerInfo.rc','wix.txt')) { [IO.File]::WriteAllText((Join-Path $archiveTree $relative), 'upstream') }
function New-FixtureCommit([string]$Repository, [string]$File) {
  Invoke-FuzeChecked 'git.exe' @('init','--quiet',$Repository)
  Invoke-FuzeChecked 'git.exe' @('-C',$Repository,'-c','core.autocrlf=false','add',$File)
  Invoke-FuzeChecked 'git.exe' @('-C',$Repository,'-c','user.name=Build fixture','-c','user.email=build@example.invalid','commit','--no-gpg-sign','--quiet','-m','Fixture')
  [IO.File]::WriteAllText((Join-Path $Repository $File), 'changed')
  (& git.exe -C $Repository rev-parse HEAD).Trim()
}
function Set-FixtureWixCommit([string]$Commit) {
  [IO.File]::WriteAllText((Join-Path $archiveTree 'build/SomeVerInfo.props'), "<Project><PropertyGroup><PackageVersion>$($pins.wix.version)</PackageVersion><SomeVerInfoSha>$Commit</SomeVerInfoSha></PropertyGroup></Project>")
}
$patchBefore = [IO.File]::ReadAllText($archivePatch)
function Test-RefusedArchive([string]$Expected) {
  $refusal = ''
  try { & $archiveScript | Out-Null } catch { $refusal = $_.Exception.Message }
  Check ($refusal -like $Expected) "AUDIT8516-352: unexpected refusal: $refusal"
  Check ([IO.File]::ReadAllText($archivePatch) -ceq $patchBefore -and [IO.File]::ReadAllText($archiveZip) -ceq 'pinned archive' -and
    @(Get-ChildItem -LiteralPath (Join-Path $archiveRoot 'third_party/wix') -File).Count -eq 4) 'AUDIT8516-352: a refused archive must leave the pinned patch and archive unchanged.'
}
Set-FixtureWixCommit (New-FixtureCommit $archiveRoot 'docs/distribution.md')
Test-RefusedArchive '*is not a clone of WiX*WIX-SOURCE-BUILD.md*'
$wixFixtureCommit = New-FixtureCommit $archiveTree 'wix.txt'
Test-RefusedArchive '*not at the one its version files were rendered for*'
Set-FixtureWixCommit $wixFixtureCommit
& $archiveScript | Out-Null
Check ([IO.File]::ReadAllText($archivePatch).Contains('+changed') -and @(Get-ChildItem -LiteralPath (Join-Path $archiveRoot 'third_party/wix') -Filter '*.new').Count -eq 0) 'AUDIT8516-352: a WiX clone must produce the patch and leave no temporary file.'
# FuzeVPN's own files are refreshed in the pinned archive without a clone.
[IO.File]::WriteAllText((Join-Path $archiveRoot 'installer/FuzeVpnTheme.xml'), 'new theme')
[IO.File]::WriteAllText((Join-Path $archiveTree 'wix.txt'), 'never archived')
$archivePins = [pscustomobject]@{ wix = [pscustomobject]@{ version = $pins.wix.version; source_archive = $pins.wix.source_archive; hash = '0' * 64 } }
$archivePinsPath = Join-Path $archiveRoot 'tools/dependency-pins.json'
[IO.File]::WriteAllText($archivePinsPath, ($archivePins | ConvertTo-Json))
$archiveHash = (Get-FileHash -LiteralPath $archiveZip).Hash
Reject { & $archiveScript -ProjectFilesOnly } 'Only the pinned WiX archive may be refreshed.'
Check ((Get-FileHash -LiteralPath $archiveZip).Hash -ceq $archiveHash) 'A refused refresh must leave the archive unchanged.'
$archivePins.wix.hash = $archiveHash
[IO.File]::WriteAllText($archivePinsPath, ($archivePins | ConvertTo-Json))
& $archiveScript -ProjectFilesOnly | Out-Null
$refreshed = [IO.Compression.ZipFile]::OpenRead($archiveZip)
try {
  Check ((Read-ZipText $refreshed 'installer/FuzeVpnTheme.xml') -ceq 'new theme' -and (Read-ZipText $refreshed '.toolchain/wix-source/wix.txt') -ceq 'changed' -and
    (Read-ZipText $refreshed 'third_party/wix/wix-source-build.patch').Contains('+changed')) 'A refresh must replace only the FuzeVPN files and keep the archived WiX sources and patch.'
} finally { $refreshed.Dispose() }
# An extracted WiX tree is reused only when it comes from the pinned archive.
function New-WixFixtureZip([string]$Path,[string]$Content) {
  $stream = [IO.File]::Create($Path)
  $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create)
  try { $writer = [IO.StreamWriter]::new($zip.CreateEntry('prefix/global.json').Open()); try { $writer.Write($Content) } finally { $writer.Dispose() } }
  finally { $zip.Dispose(); $stream.Dispose() }
  (Get-FileHash -LiteralPath $Path).Hash
}
$wixA = Join-Path $wixFixture 'a.zip'; $hashA = New-WixFixtureZip $wixA 'first'
$wixB = Join-Path $wixFixture 'b.zip'; $hashB = New-WixFixtureZip $wixB 'second'
$wixTree = Join-Path $wixFixture 'tree'
$wixNuGet = Join-Path $wixFixture 'nuget'
foreach ($relative in @('wixtoolset.dutil/1.2.3/old.nupkg','wixtoolset.dutil/1.2.2/keep.nupkg','other.package/1.2.3/keep.nupkg')) {
  $path = Join-Path $wixNuGet $relative; [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path)); [IO.File]::WriteAllText($path,'fixture')
}
$wixArgs = @{ Version = '1.2.3'; Prefix = 'prefix/'; Destination = $wixTree; NuGetPackages = $wixNuGet }
Check (Initialize-FuzeWixSource -Archive $wixA -Hash $hashA @wixArgs) 'A missing WiX tree must be extracted.'
Check (([IO.File]::ReadAllText((Join-Path $wixTree 'global.json')) -ceq 'first') -and ([IO.File]::ReadAllText((Join-Path $wixTree '.fuze-archive-sha256')) -ceq $hashA.ToLowerInvariant())) 'The extracted WiX tree must record its archive hash.'
Check ((-not (Test-Path -LiteralPath (Join-Path $wixNuGet 'wixtoolset.dutil/1.2.3'))) -and (Test-Path -LiteralPath (Join-Path $wixNuGet 'wixtoolset.dutil/1.2.2/keep.nupkg')) -and (Test-Path -LiteralPath (Join-Path $wixNuGet 'other.package/1.2.3/keep.nupkg'))) 'Only private WixToolset packages of the pinned version may be evicted.'
[IO.File]::WriteAllText((Join-Path $wixTree 'built.txt'),'previous build output')
Check (-not (Initialize-FuzeWixSource -Archive $wixA -Hash $hashA @wixArgs -Offline)) 'A WiX tree from the pinned archive must be reused.'
Check (Test-Path -LiteralPath (Join-Path $wixTree 'built.txt')) 'Reusing the pinned WiX tree must keep its build outputs.'
Reject { Initialize-FuzeWixSource -Archive $wixB -Hash $hashB @wixArgs -Offline } 'Offline bootstrap must refuse a WiX tree from another archive.'
Check (Test-Path -LiteralPath (Join-Path $wixTree 'built.txt')) 'A refused offline WiX bootstrap must not delete the existing tree.'
Check (Initialize-FuzeWixSource -Archive $wixB -Hash $hashB @wixArgs) 'A WiX tree from another archive must be replaced.'
Check ((-not (Test-Path -LiteralPath (Join-Path $wixTree 'built.txt'))) -and ([IO.File]::ReadAllText((Join-Path $wixTree 'global.json')) -ceq 'second')) 'Outputs built from other WiX sources must never be reused.'
Reject { Initialize-FuzeWixSource -Archive $wixA -Hash $hashB @wixArgs } 'A WiX archive that does not match its pin must be rejected.'
Reject { Initialize-FuzeWixSource -Archive $wixA -Hash $hashA -Version '1.2.3' -Prefix 'prefix/' -Destination (Join-Path ([IO.Path]::GetDirectoryName($root)) ([IO.Path]::GetFileName($wixFixture))) } 'The WiX tree must stay inside this checkout.'
$tunnelPins = @(Get-Content -LiteralPath (Join-Path $root 'third_party/wireguard/1.1/wireguard-tunnel-provenance.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
Check ($tunnelPins.Count -eq 2) 'Both WireGuard tunnel architectures must be pinned.'
foreach ($tunnel in $tunnelPins) {
  Check ($tunnel.Architecture -cin @('amd64','arm64')) 'Unexpected WireGuard tunnel architecture.'
  Assert-FuzeHash -Path (Join-Path $root "third_party/wireguard/1.1/$($tunnel.Architecture)/tunnel.dll") -Hash $tunnel.Sha256
}
# The prebuilt WireGuard DLLs are verified before every bootstrap and in CI:
# tunnel.dll by its provenance hash, wireguard.dll by hash and pinned publisher.
Assert-FuzeWireGuardDependency
$wireGuard = Get-FuzeWireGuardPins
# The WireGuard provenance records describe WireGuard inputs only (ovpn-dco
# has its own records under third_party/openvpn-dco/<version>), and every
# record matches the committed files and the official build script.
$wgDirectory = Join-Path $root 'third_party/wireguard/1.1'
$wgDownloads = @(Get-Content -LiteralPath (Join-Path $wgDirectory 'download-provenance.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
$wgSources = @(Get-Content -LiteralPath (Join-Path $wgDirectory 'source-provenance.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
$wgVendor = @(Get-Content -LiteralPath (Join-Path $wgDirectory 'vendor-signature-provenance.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
Check ($wgDownloads.Count -eq 1 -and $wgDownloads[0].Name -ceq 'wireguard-nt-1.1.zip' -and
    $wgDownloads[0].Source -ceq 'https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip') 'WireGuard download provenance must list only the WireGuardNT release.'
Check ($wgSources.Count -eq 1 -and $wgSources[0].Repository -ceq 'WireGuard/wireguard-windows' -and $wgSources[0].Commit -ceq $wireGuard.SourceCommit -and
    $wgSources[0].Sha256 -ceq $wireGuard.SourceHash) 'WireGuard source provenance must list only the pinned wireguard-windows archive.'
Check (@($wgVendor | Where-Object { $_.RelativePath -notlike 'wireguard-nt-1.1.zip.extracted\wireguard-nt\bin\*\wireguard.dll' }).Count -eq 0) 'WireGuard vendor signature provenance must list only WireGuardNT binaries.'
Check (@($wgDownloads + $wgSources + $wgVendor | ConvertTo-Json -Depth 4 | Select-String -SimpleMatch 'ovpn-dco').Count -eq 0) 'No ovpn-dco record belongs to the WireGuard provenance.'
foreach ($arch in $wireGuard.Architectures.Values) {
  Check ((Get-FileHash -LiteralPath $arch.DriverPath -Algorithm SHA256).Hash -ieq $arch.DriverSha256) "WireGuardNT provenance must match the committed $($arch.Architecture) DLL."
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$wgSourceZip = [IO.Compression.ZipFile]::OpenRead($wireGuard.SourceArchive)
try {
  $buildScript = @($wgSourceZip.Entries | Where-Object { $_.FullName -ceq "wireguard-windows-$($wireGuard.SourceCommit)/build.bat" })
  Check ($buildScript.Count -eq 1) 'The pinned wireguard-windows archive must contain build.bat.'
  $reader = New-Object IO.StreamReader($buildScript[0].Open())
  try { $buildText = $reader.ReadToEnd() } finally { $reader.Dispose() }
} finally { $wgSourceZip.Dispose() }
Check ($buildText.Contains("$($wgDownloads[0].Source) $($wgDownloads[0].Sha256)")) 'The WireGuardNT digest must be the one pinned by the official build script.'
Check (@($wireGuard.Architectures.Keys) -join ',' -ceq 'amd64,arm64') 'Both WireGuard runtime architectures must be pinned.'
$fakePublisher = $wireGuard.PSObject.Copy(); $fakePublisher.PublisherThumbprint = '0' * 40
Reject { Assert-FuzeWireGuardSignature -Path $wireGuard.Architectures['amd64'].DriverPath -Pins $fakePublisher } 'A WireGuardNT signature from another certificate must be rejected.'
$fakeSubject = $wireGuard.PSObject.Copy(); $fakeSubject.PublisherSubject = 'CN=WireGuard LLC, O=Other'
Reject { Assert-FuzeWireGuardSignature -Path $wireGuard.Architectures['amd64'].DriverPath -Pins $fakeSubject } 'A WireGuardNT signature from another publisher subject must be rejected.'
Reject { Assert-FuzeWireGuardSignature -Path $wireGuard.Architectures['amd64'].TunnelPath -Pins $wireGuard } 'An unsigned DLL can never pass as WireGuardNT.'
Import-Module (Join-Path $root 'installer/InstallerTools.psm1') -Force
$wgRelease = New-FuzeTestDirectory 'bootstrap-tools-tests' 'wireguard-'
$wgTunnel = Join-Path $wgRelease 'tunnel.dll'; $wgDriver = Join-Path $wgRelease 'wireguard.dll'
function Reset-WireGuardFixture([string]$Arch = 'amd64') {
  Copy-Item -LiteralPath $wireGuard.Architectures[$Arch].TunnelPath -Destination $wgTunnel -Force
  Copy-Item -LiteralPath $wireGuard.Architectures[$Arch].DriverPath -Destination $wgDriver -Force
}
Reset-WireGuardFixture
Assert-WireGuardRuntimeFiles -ReleaseDirectory $wgRelease -ProjectRoot $root -Architecture x64
Reject { Assert-WireGuardRuntimeFiles -ReleaseDirectory $wgRelease -ProjectRoot $root -Architecture arm64 } 'x64 WireGuard DLLs must not pass for an ARM64 release.'
$targets = @(Get-UnsignedRuntimeSigningFiles $wgRelease $root)
Check ($targets.Count -eq 1 -and $targets[0] -ceq $wgTunnel) 'Only the pinned unsigned tunnel.dll may be selected for publisher signing; WireGuardNT keeps its vendor signature.'
$bytes = [IO.File]::ReadAllBytes($wgTunnel); $bytes[4096] = $bytes[4096] -bxor 1; [IO.File]::WriteAllBytes($wgTunnel, $bytes)
Reject { Get-UnsignedRuntimeSigningFiles $wgRelease $root } 'A modified unsigned tunnel.dll must never be signed under the publisher name.'
Reset-WireGuardFixture
Copy-Item -LiteralPath $wireGuard.Architectures['amd64'].TunnelPath -Destination $wgDriver -Force
Reject { Get-UnsignedRuntimeSigningFiles $wgRelease $root } 'An unsigned or unpinned wireguard.dll must be refused, never signed.'
Reset-WireGuardFixture
Copy-Item -LiteralPath $wireGuard.Architectures['amd64'].DriverPath -Destination $wgTunnel -Force
Reject { Assert-WireGuardRuntimeFile $wgTunnel -Architecture x64 } 'A signed tunnel.dll whose Authenticode digest is not the pinned build must be refused.'
Reject { Assert-WireGuardRuntimeFile $wgTunnel -Architecture x64 -RequirePublisherSignature } 'Signed packages require the publisher-signed pinned tunnel.dll.'
Reset-WireGuardFixture
Reject { Assert-WireGuardRuntimeFile $wgTunnel -Architecture x64 -RequirePublisherSignature } 'An unsigned tunnel.dll must not pass signed release evidence.'
Reset-WireGuardFixture 'arm64'
Assert-WireGuardRuntimeFiles -ReleaseDirectory $wgRelease -ProjectRoot $root -Architecture arm64
Reject { Assert-WireGuardRuntimeFiles -ReleaseDirectory $wgRelease -ProjectRoot $root -Architecture x64 } 'ARM64 WireGuard DLLs must not pass for an x64 release.'
Remove-Item -LiteralPath $wgDriver
Reject { Assert-WireGuardRuntimeFiles -ReleaseDirectory $wgRelease -ProjectRoot $root -Architecture arm64 } 'A missing WireGuardNT DLL must be refused.'
# The Authenticode digest ignores only the checksum, the security directory and
# the certificate table: it matches the digest Windows signed in wireguard.dll.
$driverPath = $wireGuard.Architectures['amd64'].DriverPath
$driverBytes = [IO.File]::ReadAllBytes($driverPath)
$pe = [BitConverter]::ToInt32($driverBytes, 0x3c); $security = $pe + 24 + 144
$certificateOffset = [BitConverter]::ToInt32($driverBytes, $security); $certificateSize = [BitConverter]::ToInt32($driverBytes, $security + 4)
if (-not ('Security.Cryptography.Pkcs.SignedCms' -as [type])) { Add-Type -AssemblyName System.Security }
$cms = [Security.Cryptography.Pkcs.SignedCms]::new()
$cms.Decode([byte[]]$driverBytes[($certificateOffset + 8)..($certificateOffset + $certificateSize - 1)])
$signedContent = [BitConverter]::ToString($cms.ContentInfo.Content)
$driverDigest = Get-PeAuthenticodeSha256 $driverPath
Check ($signedContent.Contains(($driverDigest -replace '(..)(?!$)', '$1-').ToUpperInvariant())) 'The computed Authenticode digest must equal the digest signed in the vendor wireguard.dll.'
$tunnelBytes = [IO.File]::ReadAllBytes($wireGuard.Architectures['amd64'].TunnelPath)
$tunnelPe = [BitConverter]::ToInt32($tunnelBytes, 0x3c)
$withTable = [byte[]]::new($tunnelBytes.Length + 16)
[Array]::Copy($tunnelBytes, $withTable, $tunnelBytes.Length)
[Array]::Copy([BitConverter]::GetBytes([int]$tunnelBytes.Length), 0, $withTable, $tunnelPe + 24 + 144, 4)
[Array]::Copy([BitConverter]::GetBytes([int]16), 0, $withTable, $tunnelPe + 24 + 148, 4)
$withTable[$tunnelPe + 24 + 64] = $withTable[$tunnelPe + 24 + 64] -bxor 0x5a
$tablePath = Join-Path $wgRelease 'with-table.dll'
[IO.File]::WriteAllBytes($tablePath, $withTable)
Check ((Get-PeAuthenticodeSha256 $tablePath) -ceq (Get-PeAuthenticodeSha256 $wireGuard.Architectures['amd64'].TunnelPath)) 'Signing changes (checksum, security directory, certificate table) must not change the Authenticode digest.'
$withTable[4096] = $withTable[4096] -bxor 1
[IO.File]::WriteAllBytes($tablePath, $withTable)
Check ((Get-PeAuthenticodeSha256 $tablePath) -cne (Get-PeAuthenticodeSha256 $wireGuard.Architectures['amd64'].TunnelPath)) 'Changed image bytes must change the Authenticode digest.'
foreach ($file in Get-ChildItem (Join-Path $root 'tools') -Recurse -File | Where-Object Extension -in '.ps1','.psm1') {
  $tokens = $null; $errors = $null
  [void][Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
  Check (-not $errors.Count) "PowerShell syntax error in $($file.Name)."
}
$fixture = New-FuzeTestDirectory 'bootstrap-tools-tests'
$run = [IO.Path]::GetFileName($fixture)
$seed = Join-Path $fixture 'seed'
[void][IO.Directory]::CreateDirectory($seed)
$name = "bootstrap-fixture-$run.bin"
$seedFile = Join-Path $seed $name
[IO.File]::WriteAllText($seedFile,'Test data, not a downloadable executable.')
$pin = [pscustomobject]@{ name = $name; url = "https://example.invalid/$name"; algorithm = 'SHA256'; hash = (Get-FileHash -LiteralPath $seedFile).Hash }
try {
$cached = Get-FuzePinnedDownload -Pin $pin -Offline -DownloadSeeds @($seed)
Check ((Get-FileHash -LiteralPath $cached).Hash -ceq $pin.hash) 'An offline verified seed must become a matching cache file.'
[IO.File]::WriteAllText($cached,'Changed bytes')
Reject { Get-FuzePinnedDownload -Pin $pin -Offline } 'A corrupt cache must never be used.'
Reject { Assert-FuzeHash -Path $seedFile -Hash ('0'*64) } 'An incorrect seed hash must be rejected.'
$missing = [pscustomobject]@{ name = "missing-$run.bin"; url = 'https://example.invalid/missing'; algorithm = 'SHA256'; hash = ('0'*64) }
Reject { Get-FuzePinnedDownload -Pin $missing -Offline } 'Offline mode must never substitute or download a missing artifact.'
Add-Type -AssemblyName System.IO.Compression.FileSystem
function MakeZip([string]$Path,[string[]]$Names) {
  $stream = [IO.File]::Create($Path)
  $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create)
  try {
    foreach ($name in $Names) {
      $writer = [IO.StreamWriter]::new($zip.CreateEntry($name).Open())
      try { $writer.Write('fixture') } finally { $writer.Dispose() }
    }
  } finally { $zip.Dispose(); $stream.Dispose() }
}
$good = Join-Path $fixture 'good.zip'
MakeZip $good @('source/file.txt','ignored.txt')
Expand-FuzeZip -Archive $good -Destination (Join-Path $fixture 'output') -Prefix 'source/'
Check ((Test-Path -LiteralPath (Join-Path $fixture 'output/file.txt')) -and -not (Test-Path -LiteralPath (Join-Path $fixture 'output/ignored.txt'))) 'ZIP prefix extraction must strip only the requested source prefix.'
$unsafe = Join-Path $fixture 'unsafe.zip'
MakeZip $unsafe @('../outside.txt')
Reject { Expand-FuzeZip -Archive $unsafe -Destination (Join-Path $fixture 'unsafe-output') } 'ZIP traversal must be rejected.'
$duplicate = Join-Path $fixture 'duplicate.zip'
MakeZip $duplicate @('same.txt','SAME.TXT')
Reject { Expand-FuzeZip -Archive $duplicate -Destination (Join-Path $fixture 'duplicate-output') } 'Windows case-colliding ZIP paths must be rejected.'
Reject { Expand-FuzeZip -Archive $good -Destination ([IO.Path]::GetDirectoryName($root)) } 'Dependency extraction must remain in this checkout.'

# Flutter engine artifacts: every archive is pinned for the pinned engine, and
# each destination must hold exactly its archives (precache output included).
$engineUrl = "https://storage.googleapis.com/flutter_infra_release/flutter/$($pins.flutter.engine)/"
$engineNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
# Universal artifacts that flutter precache installs outside the engine
# directory, for the versions named by the pinned Flutter checkout.
$universalPatterns = @{
  'artifacts/material_fonts' = @('^https://storage\.googleapis\.com/(flutter_infra_release/flutter/fonts/([0-9a-f]{40})/fonts\.zip)$', 'material_fonts.version')
  'artifacts/gradle_wrapper' = @('^https://storage\.googleapis\.com/(flutter_infra_release/gradle-wrapper/([0-9a-f]{40})/gradle-wrapper\.tgz)$', 'gradle_wrapper.version') }
$flutterInternal = Join-Path $root '.toolchain/flutter/bin/internal'
foreach ($artifact in @($pins.flutter_host_artifacts) + @($pins.arm64_engine_artifacts)) {
  Check ($artifact.algorithm -ceq 'SHA256' -and $artifact.hash -cmatch '^[0-9a-f]{64}$') "Flutter artifact $($artifact.name) must be pinned by SHA-256."
  Check $engineNames.Add($artifact.name) "Flutter artifact cache names must be unique: $($artifact.name)"
  if ($universalPatterns.ContainsKey($artifact.destination)) {
    $pattern = $universalPatterns[$artifact.destination]
    $match = [regex]::Match($artifact.url, $pattern[0])
    Check ($match.Success -and $artifact.name.Contains($match.Groups[2].Value.Substring(0, 12))) "Universal Flutter artifact $($artifact.name) must be pinned by its versioned URL and named after it."
    $versionFile = Join-Path $flutterInternal $pattern[1]
    if (Test-Path -LiteralPath $versionFile) { Check ([IO.File]::ReadAllText($versionFile).Trim() -ceq $match.Groups[1].Value) "Universal Flutter artifact $($artifact.name) must be the version named by the pinned Flutter checkout." }
  } else {
    Check ($artifact.url.StartsWith($engineUrl, [StringComparison]::Ordinal) -and $artifact.name.Contains($pins.flutter.engine.Substring(0, 8))) "Engine artifact $($artifact.name) must belong to, and be named after, the pinned engine revision."
  }
}
foreach ($destination in $universalPatterns.Keys) {
  Check (@($pins.flutter_host_artifacts | Where-Object { $_.destination -ceq $destination }).Count -eq 1) "Every universal artifact installed by flutter precache must be pinned: $destination"
}
Check (@($pins.flutter_host_artifacts | Where-Object { $_.destination -ceq 'artifacts/gradle_wrapper' -and $_.format -ceq 'tgz' -and ($_.exclude -ccontains 'NOTICE') -and ($_.exclude -ccontains 'gradle/wrapper/gradle-wrapper.properties') }).Count -eq 1) 'The Gradle wrapper tree must match what the Flutter tool installs.'
# Every artifact destination has a pinned tree digest, and no stale digest is
# kept. When the verified archives are cached, they must produce that digest.
$treeDestinations = [ordered]@{}
foreach ($artifact in @($pins.flutter_host_artifacts)) { if (-not $treeDestinations.Contains($artifact.destination)) { $treeDestinations[$artifact.destination] = @() }; $treeDestinations[$artifact.destination] += $artifact }
foreach ($artifact in @($pins.arm64_engine_artifacts)) {
  $copy = $artifact.PSObject.Copy(); $copy.destination = 'artifacts/engine/' + $artifact.destination
  if (-not $treeDestinations.Contains($copy.destination)) { $treeDestinations[$copy.destination] = @() }; $treeDestinations[$copy.destination] += $copy
}
$treeDigestNames = @($pins.flutter_artifact_trees.PSObject.Properties.Name)
Check ($treeDigestNames.Count -eq $treeDestinations.Count) 'Every pinned tree digest must belong to a pinned Flutter artifact destination.'
foreach ($destination in $treeDestinations.Keys) {
  Check ($pins.flutter_artifact_trees.PSObject.Properties[$destination] -and $pins.flutter_artifact_trees.$destination -cmatch '^[0-9a-f]{64}$') "Flutter artifact destination $destination must have a pinned tree digest."
  $cachedArchives = @($treeDestinations[$destination] | Where-Object { Test-Path -LiteralPath (Join-Path $root ".toolchain/downloads/$($_.name)") -PathType Leaf })
  if ($cachedArchives.Count -eq @($treeDestinations[$destination]).Count) {
    Check ((Get-FuzePinnedArtifactGroupDigest -Artifacts @($treeDestinations[$destination]) -Offline) -ceq $pins.flutter_artifact_trees.$destination) "The pinned archives of $destination must produce its pinned tree digest."
  }
}
foreach ($required in @('windows-x64/artifacts.zip','windows-x64-debug/windows-x64-flutter.zip','windows-x64/flutter-cpp-client-wrapper.zip','windows-x64/font-subset.zip',
    'windows-x64-profile/windows-x64-flutter.zip','windows-x64-release/windows-x64-flutter.zip','flutter_patched_sdk.zip','flutter_patched_sdk_product.zip',
    'sky_engine.zip','flutter_gpu.zip','dart-sdk-windows-x64.zip')) {
  Check (@($pins.flutter_host_artifacts | Where-Object { $_.url -ceq ($engineUrl + $required) }).Count -eq 1) "Every x64 artifact installed by flutter precache must be pinned: $required"
}
Check (@($pins.flutter_host_artifacts | Where-Object { $_.destination -ceq 'dart-sdk' -and $_.prefix -ceq 'dart-sdk/' }).Count -eq 1) 'The Dart SDK used by the Flutter tool must be pinned.'
function MakeContentZip([string]$Path,[hashtable]$Entries) {
  $stream = [IO.File]::Create($Path)
  $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create)
  try { foreach ($key in $Entries.Keys) { $writer = [IO.StreamWriter]::new($zip.CreateEntry($key).Open()); try { $writer.Write($Entries[$key]) } finally { $writer.Dispose() } } }
  finally { $zip.Dispose(); $stream.Dispose() }
  return $Path
}
$treeSeed = Join-Path $fixture 'tree-seed'
[void][IO.Directory]::CreateDirectory($treeSeed)
$zipA = MakeContentZip (Join-Path $treeSeed "tree-a-$run.zip") @{ 'sdk/bin/tool.exe' = 'tool A'; 'sdk/lib/x.dart' = 'x'; 'LICENSE.outside.md' = 'outside prefix' }
$zipB = MakeContentZip (Join-Path $treeSeed "tree-b-$run.zip") @{ 'bin/tool.exe' = 'tool B wins'; 'include/h.h' = 'h' }
$treeArtifacts = @(
  [pscustomobject]@{ name = [IO.Path]::GetFileName($zipA); url = 'https://example.invalid/a.zip'; algorithm = 'SHA256'; hash = (Get-FileHash -LiteralPath $zipA).Hash; destination = 'engine/x64'; prefix = 'sdk/' },
  [pscustomobject]@{ name = [IO.Path]::GetFileName($zipB); url = 'https://example.invalid/b.zip'; algorithm = 'SHA256'; hash = (Get-FileHash -LiteralPath $zipB).Hash; destination = 'engine/x64' })
$treeRoot = Join-Path $fixture 'flutter-cache'
$treeDigest = Get-FuzePinnedArtifactGroupDigest -Artifacts $treeArtifacts -Offline -DownloadSeeds @($treeSeed)
$treeDigests = @{ 'engine/x64' = $treeDigest }
Reject { Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root $treeRoot -TreeDigests @{ 'engine/other' = $treeDigest } -Offline -DownloadSeeds @($treeSeed) } 'A destination without a pinned tree digest must be refused.'
Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root $treeRoot -TreeDigests $treeDigests -Offline -DownloadSeeds @($treeSeed)
$treeTarget = Join-Path $treeRoot 'engine/x64'
Check ([IO.File]::ReadAllText((Join-Path $treeTarget 'bin/tool.exe')) -ceq 'tool B wins' -and -not (Test-Path -LiteralPath (Join-Path $treeTarget 'LICENSE.outside.md'))) 'Pinned archives must be installed in order, inside their prefix only.'
Check ($null -eq (Get-FuzeArtifactTreeProblem -Destination $treeTarget -Sha256 $treeDigest)) 'A tree installed from its pinned archives must verify exactly.'
Check (-not (Test-Path -LiteralPath (Join-Path $treeRoot 'engine/.x64.fuze-staging'))) 'The staging directory must not be left behind.'
# Case differences (the Flutter tool lowercases some names) do not matter.
[IO.File]::Move((Join-Path $treeTarget 'bin/tool.exe'), (Join-Path $treeTarget 'bin/tool.tmp')); [IO.File]::Move((Join-Path $treeTarget 'bin/tool.tmp'), (Join-Path $treeTarget 'bin/TOOL.exe'))
Check ($null -eq (Get-FuzeArtifactTreeProblem -Destination $treeTarget -Sha256 $treeDigest)) 'Tree digests must compare paths like Windows does.'
[IO.File]::WriteAllText((Join-Path $treeTarget 'bin/extra.dll'), 'unverified download')
Check ((Get-FuzeArtifactTreeProblem -Destination $treeTarget -Sha256 $treeDigest) -like 'different contents*') 'An extra file in an engine tree must be detected.'
Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root $treeRoot -TreeDigests $treeDigests -Offline -DownloadSeeds @($treeSeed) 3>$null
Check (-not (Test-Path -LiteralPath (Join-Path $treeTarget 'bin/extra.dll'))) 'A tree with unverified files must be replaced from the pinned archives.'
[IO.File]::WriteAllText((Join-Path $treeTarget 'lib/x.dart'), 'y')
Check ((Get-FuzeArtifactTreeProblem -Destination $treeTarget -Sha256 $treeDigest) -like 'different contents*') 'Changed engine files must be detected.'
Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root $treeRoot -TreeDigests $treeDigests -Offline -DownloadSeeds @($treeSeed) 3>$null
Check ([IO.File]::ReadAllText((Join-Path $treeTarget 'lib/x.dart')) -ceq 'x') 'Changed engine files must be restored from the pinned archives.'
# A junction inside a tree is refused without being followed, and replacing
# the tree removes only the link, never the directory it points to.
$outsideTree = Join-Path $fixture 'outside-tree'
[void][IO.Directory]::CreateDirectory($outsideTree)
[IO.File]::WriteAllText((Join-Path $outsideTree 'keep.txt'), 'outside')
[void](New-Item -ItemType Junction -Path (Join-Path $treeTarget 'lib/linked') -Target $outsideTree)
Reject { Get-FuzeArtifactTreeFiles -Path $treeTarget } 'A junction inside an artifact tree must be refused.'
Check ((Get-FuzeArtifactTreeProblem -Destination $treeTarget -Sha256 $treeDigest) -like 'Reparse point*') 'A junction inside an artifact tree must be reported.'
Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root $treeRoot -TreeDigests $treeDigests -Offline -DownloadSeeds @($treeSeed) 3>$null
Check (-not (Test-Path -LiteralPath (Join-Path $treeTarget 'lib/linked')) -and [IO.File]::ReadAllText((Join-Path $outsideTree 'keep.txt')) -ceq 'outside') 'Replacing a tree must remove a junction without following it.'
# An exact tree verifies offline without its archives (checkouts bootstrapped
# before the archives were cached); a differing one is never accepted.
foreach ($cachedArchive in @($treeArtifacts.name)) { Remove-Item -LiteralPath (Join-Path $root ".toolchain/downloads/$cachedArchive") }
Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root $treeRoot -TreeDigests $treeDigests -Offline
Remove-Item -LiteralPath (Join-Path $treeTarget 'include/h.h')
Check ($null -ne (Get-FuzeArtifactTreeProblem -Destination $treeTarget -Sha256 $treeDigest)) 'A missing engine file must be detected.'
Reject { Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root $treeRoot -TreeDigests $treeDigests -Offline 3>$null } 'Offline verification must never accept a differing tree without its pinned archives.'
# Archives that do not produce the pinned tree never replace anything.
[IO.File]::WriteAllText((Join-Path $treeTarget 'include/h.h'), 'h')
Reject { Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root $treeRoot -TreeDigests @{ 'engine/x64' = ('1'*64) } -Offline -DownloadSeeds @($treeSeed) 3>$null } 'Archives that do not produce the pinned tree must be refused.'
Check ([IO.File]::ReadAllText((Join-Path $treeTarget 'include/h.h')) -ceq 'h' -and -not (Test-Path -LiteralPath (Join-Path $treeRoot 'engine/.x64.fuze-staging'))) 'A refused rebuild must keep the current tree and remove its staging directory.'
$missingTree = @([pscustomobject]@{ name = "tree-missing-$run.zip"; url = 'https://example.invalid/m.zip'; algorithm = 'SHA256'; hash = ('0'*64); destination = 'engine/other' })
Reject { Sync-FuzePinnedArtifactTrees -Artifacts $missingTree -Root $treeRoot -TreeDigests @{ 'engine/other' = $treeDigest } -Offline } 'Offline engine verification must never accept a missing pinned archive.'
$escaping = $treeArtifacts[1].PSObject.Copy(); $escaping.destination = '../escape'
Reject { Sync-FuzePinnedArtifactTrees -Artifacts @($escaping) -Root $treeRoot -TreeDigests @{ '../escape' = $treeDigest } -Offline -DownloadSeeds @($treeSeed) } 'An engine artifact destination must stay below the Flutter cache.'
Reject { Sync-FuzePinnedArtifactTrees -Artifacts $treeArtifacts -Root (Join-Path ([IO.Path]::GetDirectoryName($root)) "flutter-cache-$run") -TreeDigests $treeDigests -Offline -DownloadSeeds @($treeSeed) } 'Engine artifacts must stay inside this checkout.'
# A tgz artifact (the Gradle wrapper) is extracted like the Flutter tool does,
# without the files it deletes afterwards.
$tgzSource = Join-Path $fixture 'tgz-source'
[void][IO.Directory]::CreateDirectory((Join-Path $tgzSource 'gradle/wrapper'))
foreach ($entry in @('gradlew','gradlew.bat','gradle/wrapper/gradle-wrapper.jar','gradle/wrapper/gradle-wrapper.properties','NOTICE')) { [IO.File]::WriteAllText((Join-Path $tgzSource $entry), "fixture $entry") }
$tgz = Join-Path $treeSeed "tree-tgz-$run.tgz"
& (Join-Path $env:SystemRoot 'System32/tar.exe') -c -z -f $tgz -C $tgzSource gradle gradlew gradlew.bat NOTICE
Check ($LASTEXITCODE -eq 0) 'The tgz fixture could not be created.'
$tgzArtifact = [pscustomobject]@{ name = [IO.Path]::GetFileName($tgz); url = 'https://example.invalid/w.tgz'; algorithm = 'SHA256'; hash = (Get-FileHash -LiteralPath $tgz).Hash; destination = 'artifacts/gradle_wrapper'; prefix = ''; format = 'tgz'; exclude = @('gradle/wrapper/gradle-wrapper.properties','NOTICE') }
$tgzDigest = Get-FuzePinnedArtifactGroupDigest -Artifacts @($tgzArtifact) -Offline -DownloadSeeds @($treeSeed)
Sync-FuzePinnedArtifactTrees -Artifacts @($tgzArtifact) -Root $treeRoot -TreeDigests @{ 'artifacts/gradle_wrapper' = $tgzDigest } -Offline
$tgzTarget = Join-Path $treeRoot 'artifacts/gradle_wrapper'
Check ((Test-Path -LiteralPath (Join-Path $tgzTarget 'gradle/wrapper/gradle-wrapper.jar')) -and (Test-Path -LiteralPath (Join-Path $tgzTarget 'gradlew.bat')) -and -not (Test-Path -LiteralPath (Join-Path $tgzTarget 'NOTICE')) -and -not (Test-Path -LiteralPath (Join-Path $tgzTarget 'gradle/wrapper/gradle-wrapper.properties'))) 'A tgz artifact must be installed without its excluded files.'
$badFormat = $tgzArtifact.PSObject.Copy(); $badFormat.format = 'rar'; $badFormat.destination = 'artifacts/other'
Reject { Sync-FuzePinnedArtifactTrees -Artifacts @($badFormat) -Root $treeRoot -TreeDigests @{ 'artifacts/other' = $tgzDigest } -Offline } 'An unknown artifact format must be refused.'
$badExclude = $tgzArtifact.PSObject.Copy(); $badExclude.exclude = @('../outside.txt'); $badExclude.destination = 'artifacts/other'
Reject { Sync-FuzePinnedArtifactTrees -Artifacts @($badExclude) -Root $treeRoot -TreeDigests @{ 'artifacts/other' = $tgzDigest } -Offline } 'An excluded path outside the artifact tree must be refused.'
# Flutter cache: the Dart SDK is verified and stamped before any flutter.bat
# run (even when one exists with a matching stamp), overrides are cleared, and
# the universal artifacts must be the versions the pinned checkout names.
$fakeEngine = 'e' * 40
$fakeFonts = 'flutter_infra_release/flutter/fonts/' + ('f' * 40) + '/fonts.zip'
$fakeGradle = 'flutter_infra_release/gradle-wrapper/' + ('a' * 40) + '/gradle-wrapper.tgz'
$fakeFlutter = Join-Path $fixture 'flutter'
$fakeInternal = Join-Path $fakeFlutter 'bin/internal'
[void][IO.Directory]::CreateDirectory($fakeInternal)
function Set-FakeFlutterVersions([string]$Engine,[string]$Fonts) {
  [IO.File]::WriteAllText((Join-Path $fakeInternal 'engine.version'), "$Engine`n")
  [IO.File]::WriteAllText((Join-Path $fakeInternal 'material_fonts.version'), "$Fonts`n")
  [IO.File]::WriteAllText((Join-Path $fakeInternal 'gradle_wrapper.version'), "$fakeGradle`n")
}
Set-FakeFlutterVersions $fakeEngine $fakeFonts
$fakeEngineUrl = "https://storage.googleapis.com/flutter_infra_release/flutter/$fakeEngine/"
function New-FakeFlutterArtifact([string]$Zip,[string]$Url,[string]$Destination,[string]$Prefix) {
  [pscustomobject]@{ name = [IO.Path]::GetFileName($Zip); url = $Url; algorithm = 'SHA256'; hash = (Get-FileHash -LiteralPath $Zip).Hash; destination = $Destination; prefix = $Prefix }
}
$fakeDart = New-FakeFlutterArtifact (MakeContentZip (Join-Path $treeSeed "dart-$run.zip") @{ 'dart-sdk/bin/dart.exe' = 'verified dart'; 'dart-sdk/version' = '9.9.9' }) ($fakeEngineUrl + 'dart-sdk-windows-x64.zip') 'dart-sdk' 'dart-sdk/'
$fakeFontsArtifact = New-FakeFlutterArtifact (MakeContentZip (Join-Path $treeSeed "fonts-$run.zip") @{ 'MaterialIcons-Regular.otf' = 'icons' }) ('https://storage.googleapis.com/' + $fakeFonts) 'artifacts/material_fonts' ''
$fakeGradleArtifact = $tgzArtifact.PSObject.Copy(); $fakeGradleArtifact.url = 'https://storage.googleapis.com/' + $fakeGradle
$fakeEngineArtifact = New-FakeFlutterArtifact (MakeContentZip (Join-Path $treeSeed "engine-$run.zip") @{ 'flutter_windows.dll' = 'engine' }) ($fakeEngineUrl + 'windows-x64/artifacts.zip') 'artifacts/engine/windows-x64' ''
$fakeArm64Artifact = New-FakeFlutterArtifact (MakeContentZip (Join-Path $treeSeed "arm64-$run.zip") @{ 'flutter_windows.dll' = 'arm64 engine' }) ($fakeEngineUrl + 'windows-arm64/artifacts.zip') 'windows-arm64' ''
$fakeTrees = @{}
foreach ($artifact in @($fakeDart, $fakeFontsArtifact, $fakeGradleArtifact, $fakeEngineArtifact)) { $fakeTrees[$artifact.destination] = Get-FuzePinnedArtifactGroupDigest -Artifacts @($artifact) -Offline -DownloadSeeds @($treeSeed) }
$fakeTrees['artifacts/engine/windows-arm64'] = Get-FuzePinnedArtifactGroupDigest -Artifacts @($fakeArm64Artifact) -Offline -DownloadSeeds @($treeSeed)
$fakePins = [pscustomobject]@{ flutter = [pscustomobject]@{ engine = $fakeEngine }; flutter_host_artifacts = @($fakeDart, $fakeFontsArtifact, $fakeGradleArtifact, $fakeEngineArtifact); arm64_engine_artifacts = @($fakeArm64Artifact); flutter_artifact_trees = $fakeTrees }
$fakeCache = Join-Path $fakeFlutter 'bin/cache'
$fakeStamp = Join-Path $fakeCache 'engine-dart-sdk.stamp'
$savedOverrides = @{}
foreach ($override in @('FLUTTER_STORAGE_BASE_URL','FLUTTER_PREBUILT_ENGINE_VERSION','FLUTTER_REALM')) { $savedOverrides[$override] = [Environment]::GetEnvironmentVariable($override, 'Process') }
try {
  # An unverified SDK with a stale stamp (the case where flutter.bat would
  # download and run one) and a redirected storage host.
  [void][IO.Directory]::CreateDirectory((Join-Path $fakeCache 'dart-sdk/bin'))
  [IO.File]::WriteAllText((Join-Path $fakeCache 'dart-sdk/bin/dart.exe'), 'unverified dart')
  [IO.File]::WriteAllText($fakeStamp, ('0' * 40))
  $env:FLUTTER_STORAGE_BASE_URL = 'https://example.invalid'; $env:FLUTTER_PREBUILT_ENGINE_VERSION = '0' * 40; $env:FLUTTER_REALM = 'bringup'
  Initialize-FuzePinnedDartSdk -FlutterRoot $fakeFlutter -Pins $fakePins -Offline -DownloadSeeds @($treeSeed) 3>$null
  Check ([IO.File]::ReadAllText((Join-Path $fakeCache 'dart-sdk/bin/dart.exe')) -ceq 'verified dart' -and [IO.File]::ReadAllText($fakeStamp).Trim() -ceq $fakeEngine) 'An unverified Dart SDK must be replaced and stamped as the pinned engine before flutter.bat runs.'
  # Absent, not merely empty: Flutter reads an empty storage host as a URL.
  Check (-not (Test-Path -LiteralPath Env:FLUTTER_STORAGE_BASE_URL) -and -not (Test-Path -LiteralPath Env:FLUTTER_PREBUILT_ENGINE_VERSION) -and -not (Test-Path -LiteralPath Env:FLUTTER_REALM)) 'Flutter engine and storage overrides must be removed, not left empty.'
  # Same with a matching stamp: an existing SDK is never trusted on its stamp.
  [IO.File]::WriteAllText((Join-Path $fakeCache 'dart-sdk/bin/dart.exe'), 'tampered dart')
  Initialize-FuzePinnedDartSdk -FlutterRoot $fakeFlutter -Pins $fakePins -Offline 3>$null
  Check ([IO.File]::ReadAllText((Join-Path $fakeCache 'dart-sdk/bin/dart.exe')) -ceq 'verified dart') 'A Dart SDK with a matching stamp must still be verified before it runs.'
  Sync-FuzeFlutterArtifacts -FlutterRoot $fakeFlutter -Pins $fakePins -IncludeArm64 -Offline -DownloadSeeds @($treeSeed)
  Check ([IO.File]::ReadAllText((Join-Path $fakeCache 'artifacts/material_fonts/MaterialIcons-Regular.otf')) -ceq 'icons' -and (Test-Path -LiteralPath (Join-Path $fakeCache 'artifacts/gradle_wrapper/gradlew.bat')) -and [IO.File]::ReadAllText((Join-Path $fakeCache 'artifacts/engine/windows-arm64/flutter_windows.dll')) -ceq 'arm64 engine') 'Every Flutter cache tree, Material fonts included, must be installed from its pinned archives.'
  [IO.File]::WriteAllText((Join-Path $fakeCache 'artifacts/material_fonts/MaterialIcons-Regular.otf'), 'unverified icons')
  Sync-FuzeFlutterArtifacts -FlutterRoot $fakeFlutter -Pins $fakePins -Offline 3>$null
  Check ([IO.File]::ReadAllText((Join-Path $fakeCache 'artifacts/material_fonts/MaterialIcons-Regular.otf')) -ceq 'icons') 'Material fonts shipped in the app must be restored from their pinned archive.'
  Set-FakeFlutterVersions ('d' * 40) $fakeFonts
  Reject { Initialize-FuzePinnedDartSdk -FlutterRoot $fakeFlutter -Pins $fakePins -Offline } 'A Flutter checkout naming another engine revision must be refused.'
  Set-FakeFlutterVersions $fakeEngine ('flutter_infra_release/flutter/fonts/' + ('b' * 40) + '/fonts.zip')
  Reject { Sync-FuzeFlutterArtifacts -FlutterRoot $fakeFlutter -Pins $fakePins -Offline } 'Material fonts other than the version named by the pinned checkout must be refused.'
  Set-FakeFlutterVersions $fakeEngine $fakeFonts
  $foreignPins = $fakePins.PSObject.Copy(); $foreign = $fakeEngineArtifact.PSObject.Copy(); $foreign.url = 'https://storage.googleapis.com/flutter_infra_release/flutter/' + ('c' * 40) + '/windows-x64/artifacts.zip'
  $foreignPins.flutter_host_artifacts = @($fakeDart, $fakeFontsArtifact, $fakeGradleArtifact, $foreign)
  Reject { Sync-FuzeFlutterArtifacts -FlutterRoot $fakeFlutter -Pins $foreignPins -Offline } 'An engine artifact of another engine revision must be refused.'
  $noFontsPins = $fakePins.PSObject.Copy(); $noFontsPins.flutter_host_artifacts = @($fakeDart, $fakeGradleArtifact, $fakeEngineArtifact)
  Reject { Sync-FuzeFlutterArtifacts -FlutterRoot $fakeFlutter -Pins $noFontsPins -Offline } 'Unpinned Material fonts must be refused.'
} finally {
  foreach ($override in $savedOverrides.Keys) {
    if ($null -eq $savedOverrides[$override]) { Remove-Item -LiteralPath "Env:$override" -ErrorAction SilentlyContinue }
    else { [Environment]::SetEnvironmentVariable($override, $savedOverrides[$override], 'Process') }
  }
}

# vcpkg.exe: pinned by the release named by the pinned vcpkg commit, by hash
# and by Microsoft signature. A Microsoft-signed fixture stands in for it.
Check ($pins.vcpkg_tool.url -ceq "https://github.com/microsoft/vcpkg-tool/releases/download/$($pins.vcpkg_tool.release_tag)/vcpkg.exe" -and $pins.vcpkg_tool.hash -cmatch '^[0-9a-f]{64}$') 'vcpkg.exe must be pinned by SHA-256.'
$microsoftSigned = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$toolRoot = Join-Path $fixture 'vcpkg'
[void][IO.Directory]::CreateDirectory((Join-Path $toolRoot 'scripts'))
[IO.File]::WriteAllText((Join-Path $toolRoot 'scripts/vcpkg-tool-metadata.txt'), "VCPKG_TOOL_RELEASE_TAG=2001-02-03`nVCPKG_MACOS_SHA=00`n")
$toolSeed = Join-Path $fixture 'tool-seed'
[void][IO.Directory]::CreateDirectory($toolSeed)
$toolPin = [pscustomobject]@{ release_tag = '2001-02-03'; name = "vcpkg-fixture-$run.exe"; url = 'https://github.com/microsoft/vcpkg-tool/releases/download/2001-02-03/vcpkg.exe'
  algorithm = 'SHA256'; hash = (Get-FileHash -LiteralPath $microsoftSigned).Hash; publisher = 'Microsoft Corporation' }
Copy-Item -LiteralPath $microsoftSigned -Destination (Join-Path $toolSeed $toolPin.name)
$installedTool = Initialize-FuzeVcpkgTool -VcpkgRoot $toolRoot -Pin $toolPin -Offline -DownloadSeeds @($toolSeed)
Check ((Get-FileHash -LiteralPath $installedTool).Hash -ceq $toolPin.hash -and (Test-Path -LiteralPath (Join-Path $toolRoot 'vcpkg.disable-metrics'))) 'The pinned vcpkg executable must be installed from a verified download.'
[void](Initialize-FuzeVcpkgTool -VcpkgRoot $toolRoot -Pin $toolPin -Offline)
$otherRelease = $toolPin.PSObject.Copy(); $otherRelease.release_tag = '2001-02-04'; $otherRelease.url = 'https://github.com/microsoft/vcpkg-tool/releases/download/2001-02-04/vcpkg.exe'
Reject { Initialize-FuzeVcpkgTool -VcpkgRoot $toolRoot -Pin $otherRelease -Offline } 'A vcpkg tool release other than the one of the pinned commit must be rejected.'
$otherPublisher = $toolPin.PSObject.Copy(); $otherPublisher.publisher = 'Contoso'
Reject { Initialize-FuzeVcpkgTool -VcpkgRoot $toolRoot -Pin $otherPublisher -Offline } 'vcpkg.exe must carry the pinned publisher signature.'
[IO.File]::AppendAllText($installedTool, 'x')
Reject { Initialize-FuzeVcpkgTool -VcpkgRoot $toolRoot -Pin $toolPin -Offline } 'An existing vcpkg.exe that differs from the pin must be refused, not reused.'
$unsignedTool = Join-Path $fixture 'vcpkg-unsigned'
[void][IO.Directory]::CreateDirectory((Join-Path $unsignedTool 'scripts'))
Copy-Item -LiteralPath (Join-Path $toolRoot 'scripts/vcpkg-tool-metadata.txt') -Destination (Join-Path $unsignedTool 'scripts')
Copy-Item -LiteralPath $wireGuard.Architectures['amd64'].TunnelPath -Destination (Join-Path $unsignedTool 'vcpkg.exe')
$unsignedPin = $toolPin.PSObject.Copy(); $unsignedPin.hash = $wireGuard.Architectures['amd64'].TunnelSha256
Reject { Initialize-FuzeVcpkgTool -VcpkgRoot $unsignedTool -Pin $unsignedPin -Offline } 'An unsigned vcpkg.exe must be rejected even when its hash is pinned.'

# WiX NuGet packages: restore through a generated configuration that only
# knows the hash-verified pinned feed and the private WiX packages, then the
# whole global packages folder is checked like a lock file.
$nugetNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($package in @($pins.wix_nuget_packages)) { Check $nugetNames.Add((Get-FuzeNuGetPackageFileName $package)) "Duplicate pinned NuGet package $($package.id) $($package.version)." }
Check ($nugetNames.Count -ge 1 -and @($pins.wix_nuget_packages | Where-Object { $_.id -like 'WixToolset.*' -or $_.id -like 'WixInternal.*' }).Count -eq 0) 'Private WiX packages are built from source and never pinned from nuget.org.'
Reject { Get-FuzeNuGetPackageFileName ([pscustomobject]@{ id = '../evil'; version = '1.0.0'; sha512 = ('0'*128) }) } 'Unsafe NuGet package identifiers must be rejected.'
$nugetSeed = Join-Path $fixture 'nuget-seed'
[void][IO.Directory]::CreateDirectory($nugetSeed)
$fixturePackages = @()
foreach ($entry in @(@{ id = 'Fixture.Alpha'; version = '1.2.3' }, @{ id = 'Fixture.Beta'; version = '4.5.6-preview.1' })) {
  $package = [pscustomobject]@{ id = $entry.id; version = $entry.version; sha512 = '' }
  $bytes = [Text.Encoding]::UTF8.GetBytes("fixture package $($entry.id) $run")
  $package.sha512 = (Get-FileHash -InputStream ([IO.MemoryStream]::new($bytes)) -Algorithm SHA512).Hash.ToLowerInvariant()
  [IO.File]::WriteAllBytes((Join-Path $nugetSeed ('nuget-' + (Get-FuzeNuGetPackageFileName $package))), $bytes)
  $fixturePackages += $package
}
$feedDirectory = Join-Path $fixture 'nuget-feed'
$configPath = Join-Path $fixture 'nuget-pinned.config'
$privateSource = Join-Path $fixture 'wix/build/artifacts'
foreach ($p in $fixturePackages) { $cachedPackage = Join-Path $root ('.toolchain/downloads/nuget-' + (Get-FuzeNuGetPackageFileName $p)); if (Test-Path -LiteralPath $cachedPackage) { Remove-Item -LiteralPath $cachedPackage } }
$config = Initialize-FuzeNuGetPinnedFeed -Packages $fixturePackages -FeedDirectory $feedDirectory -ConfigPath $configPath -PrivateSource $privateSource -Offline -DownloadSeeds @($nugetSeed)
[xml]$configXml = [IO.File]::ReadAllText($config)
$sources = @($configXml.configuration.packageSources.add)
Check ($null -ne $configXml.configuration.packageSources.clear -and $sources.Count -eq 2 -and $sources[0].value -ceq [IO.Path]::GetFullPath($feedDirectory) -and $sources[1].value -ceq [IO.Path]::GetFullPath($privateSource)) 'Restore must use only the pinned feed and the private WiX source.'
Check (-not ([IO.File]::ReadAllText($config)).Contains('nuget.org')) 'The locked restore configuration must not name nuget.org.'
Check (@(Get-ChildItem -LiteralPath $feedDirectory -File).Count -eq 2) 'The pinned feed must contain exactly the pinned packages.'
$badPackage = $fixturePackages[0].PSObject.Copy(); $badPackage.sha512 = '0' * 128
Remove-Item -LiteralPath (Join-Path $root ('.toolchain/downloads/nuget-' + (Get-FuzeNuGetPackageFileName $badPackage)))
Reject { Initialize-FuzeNuGetPinnedFeed -Packages @($badPackage) -FeedDirectory $feedDirectory -ConfigPath $configPath -PrivateSource $privateSource -Offline -DownloadSeeds @($nugetSeed) } 'A NuGet package that does not match its pin must never enter the feed.'
Reject { Initialize-FuzeNuGetPinnedFeed -Packages $fixturePackages -FeedDirectory (Join-Path ([IO.Path]::GetDirectoryName($root)) "nuget-feed-$run") -ConfigPath $configPath -PrivateSource $privateSource -Offline -DownloadSeeds @($nugetSeed) } 'The pinned feed must stay inside this checkout.'
$packageCache = Join-Path $fixture 'nuget-cache'
function Add-CachedPackage([string]$Id,[string]$Version,[byte[]]$Bytes) {
  $directory = Join-Path $packageCache "$Id/$Version"; [void][IO.Directory]::CreateDirectory($directory)
  [IO.File]::WriteAllBytes((Join-Path $directory "$Id.$Version.nupkg"), $Bytes)
}
Add-CachedPackage 'fixture.alpha' '1.2.3' ([Text.Encoding]::UTF8.GetBytes("fixture package Fixture.Alpha $run"))
Add-CachedPackage 'wixtoolset.dutil' '9.8.7' ([Text.Encoding]::UTF8.GetBytes('locally built'))
Check ((Assert-FuzeNuGetPackageCache -PackagesDirectory $packageCache -Packages $fixturePackages -PrivateVersion '9.8.7') -eq 1) 'Pinned and private packages of the pinned WiX version must be accepted.'
Reject { Assert-FuzeNuGetPackageCache -PackagesDirectory $packageCache -Packages $fixturePackages -PrivateVersion '9.8.8' } 'Private WiX packages of another version must be refused.'
Add-CachedPackage 'fixture.beta' '4.5.6-preview.1' ([Text.Encoding]::UTF8.GetBytes('tampered'))
Reject { Assert-FuzeNuGetPackageCache -PackagesDirectory $packageCache -Packages $fixturePackages -PrivateVersion '9.8.7' } 'A cached package that differs from its pin must be refused.'
Remove-Item -LiteralPath (Join-Path $packageCache 'fixture.beta') -Recurse
Add-CachedPackage 'unpinned.package' '1.0.0' ([Text.Encoding]::UTF8.GetBytes('unpinned'))
Reject { Assert-FuzeNuGetPackageCache -PackagesDirectory $packageCache -Packages $fixturePackages -PrivateVersion '9.8.7' } 'An unpinned NuGet package must be refused.'
} finally {
  # Real builds and the CI cache share this folder: remove every fixture, even
  # after a failed check, and those that earlier versions of this test left.
  $fixtureNames = '^(bootstrap-fixture|tree-a|tree-b|tree-tgz|dart|fonts|engine|arm64|vcpkg-fixture)-[0-9a-f]{32}\.(bin|zip|tgz|exe)$'
  foreach ($file in Get-ChildItem -LiteralPath (Join-Path $root '.toolchain/downloads') -File) {
    if ($file.Name.Contains($run) -or $file.Name -like 'nuget-fixture.*' -or
        ($file.Name -cmatch $fixtureNames -and $file.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-1))) { Remove-Item -LiteralPath $file.FullName -ErrorAction Continue }
  }
}
Check (@(Get-ChildItem -LiteralPath (Join-Path $root '.toolchain/downloads') -File | Where-Object { $_.Name.Contains($run) -or $_.Name -like 'nuget-fixture.*' }).Count -eq 0) 'AUDIT8516-354: this test must leave no fixture in the download cache.'
# The bootstrap itself must apply every verification above.
$bootstrapText = [IO.File]::ReadAllText((Join-Path $root 'tools/bootstrap-windows.ps1'))
foreach ($call in @('Assert-FuzeDcoDependency','Assert-FuzeWireGuardDependency','Initialize-FuzeVcpkgTool','Initialize-FuzePinnedDartSdk','Sync-FuzeFlutterArtifacts','Initialize-FuzeNuGetPinnedFeed','$env:RestoreConfigFile','Assert-FuzeNuGetPackageCache')) {
  Check $bootstrapText.Contains($call) "The bootstrap must call $call."
}
Check (-not $bootstrapText.Contains('bootstrap-vcpkg.bat')) 'The bootstrap must not download an unverified vcpkg.exe.'
# Native dependencies loaded by the SYSTEM service are built hardened.
Check $bootstrapText.Contains("--overlay-triplets=`$(Join-Path `$root 'tools/vcpkg-triplets')") 'The bootstrap must build vcpkg dependencies with the hardened FuzeVPN triplets.'
foreach ($tripletArch in @('x64', 'arm64')) {
  $tripletText = [IO.File]::ReadAllText((Join-Path $root "tools/vcpkg-triplets/$tripletArch-windows.cmake"))
  Check ($tripletText.Contains("set(VCPKG_TARGET_ARCHITECTURE $tripletArch)") -and $tripletText.Contains('set(VCPKG_LIBRARY_LINKAGE dynamic)') -and
         $tripletText.Contains('set(VCPKG_C_FLAGS "/guard:cf")') -and $tripletText.Contains('set(VCPKG_CXX_FLAGS "/guard:cf")') -and
         $tripletText -match 'set\(VCPKG_LINKER_FLAGS "/guard:cf[^"]*"\)') "The $tripletArch triplet must build with Control Flow Guard."
  Check (($tripletArch -eq 'x64') -eq $tripletText.Contains('/CETCOMPAT')) "The $tripletArch triplet must request CET compatibility exactly on x64."
}
foreach ($override in @('FLUTTER_STORAGE_BASE_URL','FLUTTER_PREBUILT_ENGINE_VERSION','FLUTTER_REALM')) { Check $bootstrapText.Contains("'$override'") "The bootstrap must save and restore $override around the Flutter tool." }
$dartSeed = $bootstrapText.IndexOf('Initialize-FuzePinnedDartSdk -FlutterRoot $flutterRoot', [StringComparison]::Ordinal)
$firstFlutterRun = $bootstrapText.IndexOf('& $flutter', [StringComparison]::Ordinal)
$firstCheckedRun = $bootstrapText.IndexOf('Invoke-FuzeChecked $flutter', [StringComparison]::Ordinal)
$precache = $bootstrapText.IndexOf("@('precache','--windows')", [StringComparison]::Ordinal)
$artifactSync = $bootstrapText.IndexOf('Sync-FuzeFlutterArtifacts -FlutterRoot $flutterRoot', [StringComparison]::Ordinal)
$pubGet = $bootstrapText.IndexOf("@('pub','get','--enforce-lockfile')", [StringComparison]::Ordinal)
Check ($dartSeed -gt 0 -and $firstFlutterRun -gt $dartSeed -and $firstCheckedRun -gt $dartSeed) 'The bootstrap must always verify the Dart SDK before the first Flutter tool run.'
Check ($precache -gt 0 -and $artifactSync -gt $precache -and $pubGet -gt $artifactSync) 'The bootstrap must verify every Flutter cache tree after precache and before resolving packages.'
foreach ($directory in @($wixFixture, $wgRelease, $fixture)) { Remove-FuzeTestDirectory $directory }
Write-Host 'Bootstrap tools verified: pins, syntax, offline hashes, missing artifacts, ZIP path validation, WireGuard pins, Flutter artifact trees (Dart SDK, engine, Material fonts, Gradle wrapper), vcpkg tool and locked NuGet restore. No product or network operation was executed.'
