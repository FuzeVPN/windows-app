# SPDX-License-Identifier: MPL-2.0
[CmdletBinding()]
param(
  [ValidateSet('x64','arm64','both')][string]$Architecture = 'x64',
  [switch]$IncludeInstaller,
  # Used only to coordinate independent native dependency work with a caller
  # already initializing the pinned Flutter SDK. Normal bootstrap includes it.
  [switch]$SkipFlutter,
  [switch]$Offline,
  [string[]]$DownloadSeeds = @(),
  [ValidateRange(1,32)][int]$Parallel = 6
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Architecture = $Architecture.ToLowerInvariant()
Import-Module (Join-Path $PSScriptRoot 'BuildSupport.psm1') -Force
$root = Get-FuzeProjectRoot
$pins = Get-FuzeDependencyPins
Assert-FuzeDcoDependency
Assert-FuzeSplitTunnelDependency
Assert-FuzeWireGuardDependency
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -and $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64') { throw 'The public build tools require a Windows x64 host; ARM64 is a cross-compilation target.' }
$architectures = if ($Architecture -eq 'both') {@('x64','arm64')} else {@($Architecture)}
foreach ($arch in $architectures) { [void](Get-FuzeVisualStudioTools -Architecture $arch) }
$toolchain = Join-Path $root '.toolchain'
[void][IO.Directory]::CreateDirectory($toolchain)
$saved = @{}
foreach ($name in @('PUB_CACHE','CI','FLUTTER_SUPPRESS_ANALYTICS','DART_SUPPRESS_ANALYTICS','GIT_TERMINAL_PROMPT','VCPKG_DOWNLOADS','VCPKG_DEFAULT_BINARY_CACHE','VCPKG_MAX_CONCURRENCY','VCPKG_OVERLAY_PORTS','VCPKG_OVERLAY_TRIPLETS','VCPKG_BINARY_SOURCES','X_VCPKG_ASSET_SOURCES','VCPKG_KEEP_ENV_VARS','VCPKG_FEATURE_FLAGS','DOTNET_CLI_HOME','NUGET_PACKAGES','DOTNET_CLI_TELEMETRY_OPTOUT','RestoreConfigFile','FLUTTER_STORAGE_BASE_URL','FLUTTER_PREBUILT_ENGINE_VERSION','FLUTTER_REALM')) { $saved[$name] = [Environment]::GetEnvironmentVariable($name,'Process') }
Push-Location $root
try {
  $env:PUB_CACHE = Join-Path $toolchain 'pub-cache'
  $env:CI = 'true'
  $env:FLUTTER_SUPPRESS_ANALYTICS = 'true'
  $env:DART_SUPPRESS_ANALYTICS = 'true'
  $env:GIT_TERMINAL_PROMPT = '0'
  [void](Get-FuzePinnedDownload -Pin $pins.tray_manager_upstream -Offline:$Offline -DownloadSeeds $DownloadSeeds)
  & (Join-Path $PSScriptRoot 'build-amneziawg.ps1') -Initialize -Offline:$Offline -DownloadSeeds $DownloadSeeds
  if (-not $SkipFlutter) {
  $flutterRoot = Join-Path $toolchain 'flutter'
  Initialize-FuzeGitDependency -Repository $pins.flutter.repository -Commit $pins.flutter.commit -Tag $pins.flutter.tag -Directory $flutterRoot -Offline:$Offline
  $flutter = Join-Path $flutterRoot 'bin/flutter.bat'
  if ($Offline -and -not (Test-Path -LiteralPath (Join-Path $flutterRoot 'bin/cache/flutter_tools.snapshot'))) { throw 'Offline bootstrap requires the already initialized pinned Flutter tool cache.' }
  # The Flutter tool downloads its Dart SDK and engine artifacts over HTTPS
  # without any integrity check. Every one of them is pinned by hash (and by
  # tree digest) for the versions the pinned checkout names instead. The Dart
  # SDK is always verified, and stamped as the pinned engine's, before the
  # first flutter.bat run, so the tool never downloads or runs another one;
  # engine and storage overrides are cleared for the same reason.
  Initialize-FuzePinnedDartSdk -FlutterRoot $flutterRoot -Offline:$Offline -DownloadSeeds $DownloadSeeds
  Invoke-FuzeChecked $flutter @('--version')
  $versionOutput = @(& $flutter --version --machine)
  if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the pinned Flutter SDK.' }
  $version = ($versionOutput -join "`n") | ConvertFrom-Json
  if ($version.frameworkVersion -cne $pins.flutter.version -or $version.dartSdkVersion -cne $pins.flutter.dart_version -or $version.engineRevision -cne $pins.flutter.engine) { throw 'Pinned Flutter, Dart or engine version mismatch. No alternate SDK was selected.' }
  if (-not $Offline) { Invoke-FuzeChecked $flutter @('precache','--windows') }
  # The Dart SDK, x64 (and ARM64) engine, patched SDK, engine packages,
  # Material fonts and Gradle wrapper must then equal their pinned trees
  # exactly; a differing tree is rebuilt from the hash-verified archives.
  Sync-FuzeFlutterArtifacts -FlutterRoot $flutterRoot -IncludeArm64:('arm64' -in $architectures) -Offline:$Offline -DownloadSeeds $DownloadSeeds
  $pubArguments = @('pub','get','--enforce-lockfile')
  if ($Offline) { $pubArguments += '--offline' }
  Invoke-FuzeChecked $flutter $pubArguments
  }

  $vcpkgRoot = Join-Path $toolchain 'vcpkg'
  Initialize-FuzeGitDependency -Repository $pins.vcpkg.repository -Commit $pins.vcpkg.commit -Directory $vcpkgRoot -Offline:$Offline
  # vcpkg's own bootstrap script downloads vcpkg.exe without verification; the
  # executable named by the pinned commit is pinned by hash and signature.
  $vcpkg = Initialize-FuzeVcpkgTool -VcpkgRoot $vcpkgRoot -Pin $pins.vcpkg_tool -Offline:$Offline -DownloadSeeds $DownloadSeeds
  $env:VCPKG_DOWNLOADS = Join-Path $toolchain 'downloads'
  $env:VCPKG_DEFAULT_BINARY_CACHE = Join-Path $toolchain 'vcpkg-binary-cache'
  $env:VCPKG_MAX_CONCURRENCY = "$Parallel"
  # vcpkg adds these to its arguments: recipes, triplets or binaries meant for
  # another project would end up in the libraries the service loads.
  foreach ($name in @('VCPKG_OVERLAY_PORTS','VCPKG_OVERLAY_TRIPLETS','VCPKG_BINARY_SOURCES','X_VCPKG_ASSET_SOURCES','VCPKG_KEEP_ENV_VARS','VCPKG_FEATURE_FLAGS')) { Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue }
  [void][IO.Directory]::CreateDirectory($env:VCPKG_DEFAULT_BINARY_CACHE)
  if ('arm64' -in $architectures) {
    # vcpkg extracts this NSIS archive as data; no LLVM installer is launched.
    $llvmArchive = Get-FuzePinnedDownload -Pin $pins.llvm -Offline:$Offline -DownloadSeeds $DownloadSeeds
    $llvmDirectory = Join-Path $env:VCPKG_DOWNLOADS 'tools/clang-21.1.8-windows'
    $clang = Join-Path $llvmDirectory 'bin/clang.exe'
    # The extractor is found before an unproven tree is deleted.
    if (-not (Test-FuzeExtractedTool -Hash $pins.llvm.hash -Destination $llvmDirectory)) {
      $sevenZip = Get-Command 7z.exe -ErrorAction SilentlyContinue
      if ($sevenZip) { $extractor = $sevenZip.Source }
      else {
        if ($Offline) { throw 'Offline LLVM extraction needs 7z.exe on PATH or a previously extracted LLVM cache.' }
        $extractor = @(& $vcpkg fetch 7zip --x-stderr-status) | Select-Object -Last 1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $extractor)) { throw 'vcpkg could not acquire 7-Zip; install 7-Zip on PATH and retry.' }
      }
      Initialize-FuzeExtractedTool -Hash $pins.llvm.hash -Destination $llvmDirectory -Extract {
        Invoke-FuzeChecked $extractor @('x',$llvmArchive,"-o$llvmDirectory",'-y','-bso0','-bsp0')
      }
    }
    $clangVersion = @(& $clang --version) -join "`n"
    if ($LASTEXITCODE -ne 0 -or $clangVersion -notmatch ('(?m)^clang version ' + [regex]::Escape($pins.llvm.version) + '(?:\s|$)')) { throw 'The pinned LLVM ARM64 assembler was not extracted correctly.' }
  }
  $core = Join-Path $root 'third_party/openvpn3-core'
  foreach ($arch in $architectures) {
    $installRoot = Join-Path $toolchain "vcpkg-installed-$arch"
    # FuzeVPN overlay triplets: same names and linkage as vcpkg's, plus CFG
    # (and CET on x64) for the DLLs the SYSTEM service loads.
    $arguments = @('install',"--triplet=$arch-windows",'--host-triplet=x64-windows',"--x-manifest-root=$core", "--overlay-triplets=$(Join-Path $root 'tools/vcpkg-triplets')", "--x-install-root=$installRoot", "--x-buildtrees-root=$toolchain/vcpkg-buildtrees-$arch", "--x-packages-root=$toolchain/vcpkg-packages-$arch", '--disable-metrics')
    if ($Offline) { $arguments += '--no-downloads' }
    Invoke-FuzeChecked $vcpkg $arguments
    Publish-FuzeNativeTriplet -InstallRoot $installRoot -Architecture $arch
  }
  if ($IncludeInstaller) {
    $dotnetArchive = Get-FuzePinnedDownload -Pin $pins.dotnet -Offline:$Offline -DownloadSeeds $DownloadSeeds
    $dotnetRoot = Join-Path $toolchain ('dotnet-sdk-' + $pins.dotnet.version)
    Initialize-FuzeExtractedTool -Hash $pins.dotnet.hash -Destination $dotnetRoot -Extract { Expand-FuzeZip -Archive $dotnetArchive -Destination $dotnetRoot }
    $dotnet = Join-Path $dotnetRoot 'dotnet.exe'
    $env:DOTNET_CLI_HOME = Join-Path $toolchain 'installer-runtime/dotnet'
    $env:NUGET_PACKAGES = Join-Path $toolchain 'installer-runtime/nuget'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    [void][IO.Directory]::CreateDirectory($env:DOTNET_CLI_HOME)
    $actualDotnet = (& $dotnet --version).Trim()
    if ($LASTEXITCODE -ne 0 -or $actualDotnet -cne $pins.dotnet.version) { throw 'Pinned .NET SDK version mismatch.' }
    $wixArchive = Join-Path $root $pins.wix.source_archive
    Assert-FuzeHash -Path $wixArchive -Hash $pins.wix.hash
    $wixRoot = Join-Path $toolchain 'wix-source'
    # Re-extracts when the tree comes from another pinned archive; offline
    # refuses such a tree instead of reusing tools built from other sources.
    $wixExtracted = Initialize-FuzeWixSource -Archive $wixArchive -Hash $pins.wix.hash -Version $pins.wix.version -Prefix $pins.wix.prefix -Destination $wixRoot -NuGetPackages $env:NUGET_PACKAGES -Offline:$Offline
    if ($Offline) {
      # Offline uses tools previously built from these exact archived sources.
      # It cannot populate a fresh NuGet cache or silently use installed WiX.
      $required = @('build/wix/Release/publish/wix/wix.dll',
        'build/Bal.wixext/Release/netstandard2.0/WixToolset.BootstrapperApplications.wixext.dll',
        'build/Util.wixext/Release/netstandard2.0/WixToolset.Util.wixext.dll')
      if ('arm64' -in $architectures) { $required += 'build/wix/Release/publish/wix/arm64/burn.exe' }
      foreach ($relative in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $wixRoot $relative))) { throw 'Offline installer bootstrap requires a previously completed online -IncludeInstaller build and its NuGet cache.' }
      }
    } else {
      # Packages restored for other WiX sources are never reused.
      if ($wixExtracted -and (Test-Path -LiteralPath $env:NUGET_PACKAGES)) { [IO.Directory]::Delete($env:NUGET_PACKAGES, $true) }
      # Locked restore: MSBuild reads RestoreConfigFile from the environment, so
      # every WiX restore uses only hash-verified nuget.org packages and the
      # private packages built from the pinned WiX sources.
      $env:RestoreConfigFile = Initialize-FuzeNuGetPinnedFeed -Packages @($pins.wix_nuget_packages) -FeedDirectory (Join-Path $toolchain 'installer-runtime/nuget-pinned-feed') `
        -ConfigPath (Join-Path $toolchain 'installer-runtime/nuget-pinned.config') -PrivateSource (Join-Path $wixRoot 'build/artifacts') -DownloadSeeds $DownloadSeeds
      foreach ($phase in @('Packages','Native','Cli','Bal','Util')) { & (Join-Path $PSScriptRoot 'wix/build-wix-source.ps1') -Phase $phase }
      if ('arm64' -in $architectures) { & (Join-Path $root 'installer/build-wix-architectures.ps1') -Phase Native }
    }
    # Online and offline, the NuGet cache behind the WiX tools must hold only
    # pinned packages and private packages of the pinned WiX version.
    [void](Assert-FuzeNuGetPackageCache -PackagesDirectory $env:NUGET_PACKAGES -Packages @($pins.wix_nuget_packages) -PrivateVersion $pins.wix.version)
  }
  Write-Host "Pinned bootstrap complete for $($architectures -join ', '). No application, VPN or installer was executed."
} finally {
  Restore-FuzeEnvironment $saved
  Pop-Location
}
