# SPDX-License-Identifier: MPL-2.0
[CmdletBinding(DefaultParameterSetName='Build')]
param(
  [Parameter(Mandatory, ParameterSetName='Bootstrap')][switch]$Initialize,
  [Parameter(ParameterSetName='Bootstrap')][switch]$Offline,
  [Parameter(ParameterSetName='Bootstrap')][string[]]$DownloadSeeds = @(),
  [Parameter(Mandatory, ParameterSetName='Build')]
  [Parameter(Mandatory, ParameterSetName='Test')][ValidateSet('x64','arm64')][string]$Architecture,
  [Parameter(Mandatory, ParameterSetName='Test')][switch]$Test,
  [Parameter(ParameterSetName='Test')][string]$TestOutputDirectory,
  [Parameter(Mandatory, ParameterSetName='Build')][string]$BundleDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'BuildSupport.psm1') -Force

$root = Get-FuzeProjectRoot
$pins = Get-FuzeDependencyPins
$toolchain = Join-Path $root '.toolchain'
$goRoot = Join-Path $toolchain ("go-" + $pins.go.version)
$go = Join-Path $goRoot 'bin/go.exe'
$wintunRoot = Join-Path $toolchain ("wintun-" + $pins.wintun.version)
$module = Join-Path $root 'windows/amneziawg'

if ($Initialize) {
  $goZip = Get-FuzePinnedDownload -Pin $pins.go -Offline:$Offline -DownloadSeeds $DownloadSeeds
  Initialize-FuzeExtractedTool -Hash $pins.go.hash -Destination $goRoot -Extract {
    Expand-FuzeZip -Archive $goZip -Destination $goRoot -Prefix 'go/'
  }
  $wintunZip = Get-FuzePinnedDownload -Pin $pins.wintun -Offline:$Offline -DownloadSeeds $DownloadSeeds
  Expand-FuzeZip -Archive $wintunZip -Destination $wintunRoot -Prefix 'wintun/'
}
if (-not (Test-Path -LiteralPath $go -PathType Leaf)) {
  throw 'Run tools/bootstrap-windows.ps1 to prepare the pinned AmneziaWG toolchain.'
}

# Do not inherit machine-specific Go settings or download from a build step.
$environment = @{
  CGO_ENABLED='0'; GOOS='windows'; GOARCH=$(if ($Architecture -eq 'arm64') { 'arm64' } else { 'amd64' });
  GOAMD64='v1'; GOARM64='v8.0'; GOROOT=$goRoot; GOENV='off'; GOFLAGS=$null; GOEXPERIMENT=$null;
  GOWORK='off'; GOTOOLCHAIN='local'; GOPATH=(Join-Path $toolchain 'go'); GOMODCACHE=(Join-Path $toolchain 'go-modules');
  GOCACHE=(Join-Path $toolchain 'go-build-cache'); GOPRIVATE=$null; GONOPROXY='none'; GONOSUMDB='none';
  GOPROXY=$(if ($Initialize -and -not $Offline) { 'https://proxy.golang.org' } else { 'off' }); GOSUMDB='sum.golang.org'
}
$saved = @{}
$stage = $null
Push-Location $module
try {
  foreach ($name in $environment.Keys) {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, $environment[$name], 'Process')
  }
  if ((& $go version) -cne "go version go$($pins.go.version) windows/amd64" -or $LASTEXITCODE -ne 0) {
    throw 'The AmneziaWG compiler does not match the pinned Go SDK.'
  }
  if ($Initialize) {
    # Resolve the locked graph for both Windows targets. -mod=readonly keeps
    # dependency changes explicit in go.mod and go.sum.
    foreach ($arch in @('amd64', 'arm64')) {
      $env:GOARCH = $arch
      Invoke-FuzeChecked $go @('list', '-test', '-deps', '-mod=readonly', './...') | Out-Null
    }
  }
  Invoke-FuzeChecked $go @('mod', 'verify')
  if ($Initialize) { return }

  # Apply the Xray changes to a private, disposable copy. Keep both
  # go.sum and the shared module cache pristine. Use a relative replace so
  # the helper embeds neither a build path nor a random directory name.
  $xray = & $go mod download -json github.com/xtls/xray-core | ConvertFrom-Json
  if ($LASTEXITCODE -ne 0 -or $xray.Version -cne 'v1.260327.1-0.20261109052709-676eaf66f8f0') {
    throw 'The stealth engine does not match the pinned Xray-core 26.11.9.'
  }
  $relative = '.toolchain/xray-build-' + [Guid]::NewGuid().ToString('N')
  $stage = Join-Path $root $relative
  $source = Join-Path $stage 'xray'
  Expand-FuzeZip -Archive $xray.Zip -Destination $source -Prefix "github.com/xtls/xray-core@$($xray.Version)/"
  $patch = Join-Path $stage 'xray-windows.patch'
  [IO.File]::WriteAllText($patch, [IO.File]::ReadAllText((Join-Path $module 'xray-windows.patch')).Replace("`r`n", "`n"))
  Invoke-FuzeChecked 'git.exe' @('-C', $root, '-c', 'core.autocrlf=false', 'apply', '--unidiff-zero', "--directory=$relative/xray", $patch)
  Assert-FuzeHash -Path (Join-Path $source 'app/proxyman/inbound/worker.go') -Hash '111c19dfda5e299a091f0c66380a5d84a250c2cee1849a5636ae1795f016ca44'
  Assert-FuzeHash -Path (Join-Path $source 'transport/internet/reality/reality.go') -Hash '5e71e68a5bc8ec366f9b9da48499aab04f23dd5a982f0300fcbb3129bf68e3f8'
  Assert-FuzeHash -Path (Join-Path $source 'proxy/vless/outbound/outbound.go') -Hash '0586265ad8b7778864801330b28d392350fb7b2838e4bc75c0d1617624487c4d'
  Assert-FuzeHash -Path (Join-Path $source 'common/platform/platform.go') -Hash '6132f452cb905065675e7c5bcb5de1a99cf39f3ac03f34bfe36d7c6a586828c5'
  Assert-FuzeHash -Path (Join-Path $source 'transport/internet/udp/hub_other.go') -Hash '9ef593a07a06386af688eeb721ec63003131a8c99d41fcd8ec53dcd427234eb2'
  Assert-FuzeHash -Path (Join-Path $source 'transport/internet/splithttp/client.go') -Hash '0afd6b50a3863bd9d098399b4287aad87de4d369ed8ce79404c20dee209017b1'
  Assert-FuzeHash -Path (Join-Path $source 'transport/internet/splithttp/connection.go') -Hash 'fcd5838d6409e533148aff54393e0467b6a5ba884606f77dbb51e3bc1bbfd388'
  Copy-Item -Path '*.go','go.mod','go.sum' -Destination $stage
  Set-Location -LiteralPath $stage
  Invoke-FuzeChecked $go @('mod', 'edit', '-replace=github.com/xtls/xray-core=./xray')
  $stamp = '-X main.stealthBuild=26.11.9'
  if ($Test) {
    if ($Architecture -eq 'x64') {
      Invoke-FuzeChecked $go @('vet', '-mod=readonly', './...')
      Invoke-FuzeChecked $go @('test', '-mod=readonly', "-ldflags=$stamp", '-count=1', '-v', './...')
    } else {
      if (-not $TestOutputDirectory) {
        $TestOutputDirectory = Join-Path $root 'build/windows/arm64/native-tests/Release'
      }
      [void][IO.Directory]::CreateDirectory($TestOutputDirectory)
      $binary = Join-Path $TestOutputDirectory 'fuzevpn_amneziawg_test.exe'
      Invoke-FuzeChecked $go @('test', '-mod=readonly', "-ldflags=$stamp", '-c', '-o', $binary, '.')
    }
    return
  }

  $wintunDll = Join-Path $wintunRoot "bin/$env:GOARCH/wintun.dll"
  $wintunLicense = Join-Path $wintunRoot 'LICENSE.txt'
  $wintunReadme = Join-Path $wintunRoot 'README.md'
  $dllHash = if ($Architecture -eq 'arm64') { $pins.wintun.payload_hashes.arm64 } else { $pins.wintun.payload_hashes.amd64 }
  Assert-FuzeHash -Path $wintunDll -Hash $dllHash
  Assert-FuzeHash -Path $wintunLicense -Hash $pins.wintun.payload_hashes.license
  Assert-FuzeHash -Path $wintunReadme -Hash $pins.wintun.payload_hashes.readme

  $bundle = [IO.Path]::GetFullPath($BundleDirectory)
  $licenses = Join-Path $bundle 'licenses'
  [void][IO.Directory]::CreateDirectory($licenses)
  $modules = @(& $go list -deps -mod=readonly -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}|{{.Dir}}{{end}}{{end}}' .)
  if ($LASTEXITCODE -ne 0) { throw 'Could not list linked AmneziaWG dependencies.' }
  $notices = [Collections.Generic.List[string]]::new()
  $notices.Add("This helper includes AmneziaWG and Xray-core 26.11.9. FuzeVPN changes to Xray-core: windows/amneziawg/xray-windows.patch.`n")
  $notices.Add("Go $($pins.go.version)`n")
  $notices.Add([IO.File]::ReadAllText((Join-Path $goRoot 'LICENSE')))
  foreach ($entry in @($modules | Where-Object { $_ } | Sort-Object -Unique)) {
    $name, $directory = $entry -split '\|', 2
    $files = @(Get-ChildItem -LiteralPath $directory -File | Where-Object { $_.Name -match '^(LICENSE|COPYING|NOTICE|PATENTS|COPYRIGHT)(\..*)?$' } | Sort-Object Name)
    # This upstream Windows module publishes its MIT text in the readme.
    if ($name.StartsWith('github.com/amnezia-vpn/amneziawg-windows/v3@', [StringComparison]::Ordinal)) {
      $files += Get-Item -LiteralPath (Join-Path $directory 'README.md')
    }
    if ($files.Count -eq 0) { throw "Missing license for linked Go module $name." }
    foreach ($file in $files) {
      $notices.Add("`n$name / $($file.Name)`n")
      $notices.Add([IO.File]::ReadAllText($file.FullName))
    }
  }
  [IO.File]::WriteAllText((Join-Path $licenses 'AmneziaWG-NOTICES.txt'), ($notices -join "`n"))
  Copy-Item -LiteralPath $wintunDll -Destination (Join-Path $bundle 'wintun.dll') -Force
  Copy-Item -LiteralPath $wintunLicense -Destination (Join-Path $licenses 'Wintun-LICENSE.txt') -Force
  Copy-Item -LiteralPath $wintunReadme -Destination (Join-Path $licenses 'Wintun-README.md') -Force
  # -s -w: no debug information. Nothing reads it, and it doubled the size of
  # this file in the packages.
  Invoke-FuzeChecked $go @('build', '-trimpath', '-buildvcs=false', '-mod=readonly', "-ldflags=-s -w -H=windowsgui $stamp", '-o', (Join-Path $bundle 'fuzevpn-amneziawg.exe'), '.')
} finally {
  Restore-FuzeEnvironment $saved
  Pop-Location
  if ($stage -and (Test-Path -LiteralPath $stage) -and
      [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stage)) -eq $toolchain -and
      [IO.Path]::GetFileName($stage) -match '^xray-build-[a-f0-9]{32}$') {
    Remove-Item -LiteralPath $stage -Recurse -Force
  }
}
