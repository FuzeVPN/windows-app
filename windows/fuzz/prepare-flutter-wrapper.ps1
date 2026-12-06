# SPDX-License-Identifier: MPL-2.0
# Prepares only what the fuzz harnesses need from Flutter: the C++ client
# wrapper (StandardMethodCodec) of the SDK pinned in tools/dependency-pins.json.
# The framework commit, the Dart SDK version and the engine revision are all
# checked against the pins before any engine artifact is downloaded, the same
# checks as tools/bootstrap-windows.ps1. An existing checkout is verified,
# never reset. Used by .github/workflows/fuzz.yml; usable locally too.
#
#   .\windows\fuzz\prepare-flutter-wrapper.ps1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Import-Module (Join-Path $projectRoot 'tools\BuildSupport.psm1') -Force
$pins = (Get-FuzeDependencyPins).flutter
$sdk = Join-Path $projectRoot '.toolchain\flutter'

$saved = @{}
foreach ($name in @('CI', 'FLUTTER_SUPPRESS_ANALYTICS', 'DART_SUPPRESS_ANALYTICS', 'GIT_TERMINAL_PROMPT')) {
  $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
try {
  $env:CI = 'true'
  $env:FLUTTER_SUPPRESS_ANALYTICS = 'true'
  $env:DART_SUPPRESS_ANALYTICS = 'true'
  $env:GIT_TERMINAL_PROMPT = '0'
  # Clones the pinned tag if needed, then requires HEAD == pinned commit and no
  # modified tracked file.
  Initialize-FuzeGitDependency -Repository $pins.repository -Commit $pins.commit -Tag $pins.tag -Directory $sdk
  $flutter = Join-Path $sdk 'bin\flutter.bat'
  # flutter.bat would otherwise download and run an unverified Dart SDK.
  Initialize-FuzePinnedDartSdk -FlutterRoot $sdk
  Invoke-FuzeChecked $flutter @('config', '--no-analytics')
  # The first invocation bootstraps the Dart SDK of the pinned engine; the
  # machine-readable query afterwards prints only JSON.
  Invoke-FuzeChecked $flutter @('--version')
  $versionOutput = @(& $flutter --version --machine)
  if ($LASTEXITCODE -ne 0) { throw 'Could not query the pinned Flutter SDK version.' }
  $version = ($versionOutput -join "`n") | ConvertFrom-Json
  if ($version.frameworkRevision -cne $pins.commit -or $version.frameworkVersion -cne $pins.version -or
      $version.dartSdkVersion -cne $pins.dart_version -or $version.engineRevision -cne $pins.engine) {
    throw ("Pinned Flutter, Dart or engine version mismatch (framework $($version.frameworkVersion) " +
      "$($version.frameworkRevision), Dart $($version.dartSdkVersion), engine $($version.engineRevision)).")
  }
  Invoke-FuzeChecked $flutter @('precache', '--windows')
  # Every Flutter cache tree must equal its pinned tree.
  Sync-FuzeFlutterArtifacts -FlutterRoot $sdk
  $wrapper =Join-Path $sdk 'bin\cache\artifacts\engine\windows-x64\cpp_client_wrapper'
  foreach ($file in @('standard_codec.cc', 'include\flutter\standard_method_codec.h')) {
    if (-not (Test-Path -LiteralPath (Join-Path $wrapper $file) -PathType Leaf)) {
      throw "The pinned Flutter engine artifacts do not contain cpp_client_wrapper\$file."
    }
  }
  # precache downloads the artifacts of bin\internal\engine.version, the
  # revision verified above; make sure the tree still says so.
  $engineFile = Join-Path $sdk 'bin\internal\engine.version'
  if ((Test-Path -LiteralPath $engineFile -PathType Leaf) -and
      ((Get-Content -LiteralPath $engineFile -Raw).Trim() -cne $pins.engine)) {
    throw 'bin\internal\engine.version does not match the pinned engine revision.'
  }
  Write-Output "Flutter C++ client wrapper ready: $wrapper"
} finally {
  foreach ($name in $saved.Keys) {
    [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process')
  }
}
