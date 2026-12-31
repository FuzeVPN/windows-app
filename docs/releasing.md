# Build and verify signed releases

This procedure builds one EXE, one MSI and one portable ZIP for each of x64 and
ARM64 from a Windows source checkout. The build, signing and verification
scripts do not install or launch FuzeVPN or connect a VPN. Before publishing
a new version, test the signed client on the existing FuzeVPN network.
Rebuilding a published version for verification is a local operation. Never
replace existing release assets.

The public version is defined in `pubspec.yaml`. When incrementing it, update
the diagnostic fallback in `lib/core/diagnostics_controller.dart`. Run
`flutter test --no-pub test/complete_diagnostic_test.dart` to check that it
matches the package version. The build scripts generate native version
resources and the verifier checks them against the public version.

Installer version strings must also satisfy the updater already shipped in
1.0.6--1.0.8. WiX 7 DTF can encode text fields as binary and return a byte count
through `VerQueryValueW`. The installer builder normalizes these resource
headers in place before signing, preserving all Burn container offsets. Build,
release verification and update manifest generation check the exact native
ProductName/version contract; .NET FileVersionInfo alone is insufficient.
The native `fuzevpn_update_bundle_probe` target uses the unchanged updater code
to check signed bundles without executing them. Run its x64 binary with bundle
path and public version for metadata checks; append SHA-256 and a signed
FuzeVPN application path for the full architecture/hash/signature/publisher
verification of an x64 installer. ARM64 metadata can be read on x64 as data.

The source is rebuildable, but the final signed files are not byte-for-byte
reproducible: a new certificate or timestamp changes their hashes. Check the
source revision, product versions, architectures, payload inventories,
timestamped publisher signatures and embedded runtime manifests.

## Prepare the checkout

Use the host prerequisites in [development](development.md): Windows x64,
PowerShell 7, Git, Visual Studio 2026 with x64 and ARM64 C++ tools and a Windows
SDK. The bootstrap obtains the pinned Flutter, Dart, native dependencies,
.NET SDK and source-built WiX tools. A release build additionally requires
authorized access to the FuzeVPN Artifact Signing account.

The installer toolchain is pinned in `tools/dependency-pins.json`: the .NET 10
LTS SDK (zip URL and SHA-512 from the official
`release-metadata/10.0/releases.json`) and the FuzeVPN WiX source archive
`third_party/wix/wix-source-<version>-fuze-x64.zip`, currently WiX 7.0.1
(upstream tag `v7.0.1`, commit `642f1a0f7c857ffa4fc9fa3f9d1433aab895dd29`). The
archive's `global.json` selects the .NET 10 SDK; the WiX CLI still targets
`net8.0` with `RollForward=Major` and runs on the SDK's .NET 10 runtime. The
bootstrap records the archive hash in `.toolchain/wix-source/.fuze-archive-sha256`;
when the pin changes, an online `-IncludeInstaller` bootstrap removes the older
tree and the private `WixToolset.*` packages of the pinned version from its NuGet
cache and extracts the new sources, and an offline bootstrap refuses the older
tree. `third_party/wix/WIX-SOURCE-BUILD.md`, also inside the archive, documents
how the tools are built from it.

```powershell
git -c core.longpaths=true clone https://github.com/FuzeVPN/windows-app.git windows-app
Set-Location windows-app
git config core.longpaths true
.\tools\bootstrap-windows.ps1 -Architecture both -IncludeInstaller
```

Build every public release from the commit that will carry its source tag.
Wait until the signed packages pass verification and the
[live VPN tests](#test-the-signed-client-on-existing-fuzevpn-servers)
before tagging that commit.

Every published version, including versions distributed only through the
in-app updater or a store, gets its tag. Published tags are never moved or
deleted; a corrected build uses a new version. [LICENSING.md](../LICENSING.md)
lists the earlier releases that have no tag.

Do not copy old application binaries or previous `build` directories into the
checkout. Downloads and native caches created by the bootstrap can be reused
on subsequent builds with `-Offline`.

Generated Flutter and installer files have LF checkout rules in `.gitattributes`.
They must retain these rules even when Windows Git uses `core.autocrlf=true`.
If applying this rule change to an existing checkout, refresh generated installer
outputs with their generator and then check them:

```powershell
.\installer\l10n\generate.ps1
.\installer\l10n\generate.ps1 -Check
```

Run the Flutter analysis, translation check and tests in the isolated profile
described in [development](development.md). Use a separate shell for those
tests so their temporary `LOCALAPPDATA` setting does not affect Azure
authentication during signing.

## Configure Artifact Signing

Keep private configuration outside Git. Place the metadata JSON and the
official Microsoft Artifact Signing client SDK under the ignored directory
`.toolchain/artifact-signing/` in this checkout. The signing scripts require
their input files to remain within the project. The SDK's x64
`Azure.CodeSigning.Dlib.dll` must have a valid Microsoft signature.

The metadata contains `Endpoint`, `CodeSigningAccountName` and
`CertificateProfileName`. Its credential selection must match the authorized
authentication method. The private FuzeVPN configuration uses
`AzurePowerShellCredential`; make its saved `Az.Accounts` module available on
`PSModulePath` and connect the authorized account if required. Private signing
keys remain in Azure and are not part of the source checkout.

Set these variables in the release shell, adapting the SDK directory to the
version in the private signing bundle:

```powershell
$projectRoot = (Get-Location).Path
$sign = @{
  ArtifactSigningMetadataPath = Join-Path $projectRoot '.toolchain/artifact-signing/metadata.json'
  ArtifactSigningDlibPath = Join-Path $projectRoot '.toolchain/artifact-signing/Microsoft.ArtifactSigning.Client.1.0.128/bin/x64/Azure.CodeSigning.Dlib.dll'
  ExpectedPublisherSubject = 'CN=FuzeVPN, O=FuzeVPN, L=Valenciennes, S=Nord, C=FR'
  TimestampUrl = 'http://timestamp.acs.microsoft.com'
}
$dependencyPins = Get-Content (Join-Path $projectRoot 'tools/dependency-pins.json') -Raw | ConvertFrom-Json
$env:DOTNET_ROOT = Join-Path $projectRoot ('.toolchain/dotnet-sdk-' + $dependencyPins.dotnet.version)
$env:DOTNET_ROOT_X64 = $env:DOTNET_ROOT
Import-Module .\installer\InstallerTools.psm1 -Force
$version = Get-ProjectPublicVersion $projectRoot
```

`pwsh.exe` must be available on `PATH` for the Azure PowerShell credential
provider. Verify authentication without printing a token:

```powershell
Import-Module Az.Accounts
$signingToken = Get-AzAccessToken -ResourceUrl 'https://codesigning.azure.net'
$signingToken.ExpiresOn
```

## Compile production binaries and record their baseline

Build architectures sequentially because they share Flutter-generated assets.
Production uses the build script without `-DevTest`; its
`FUZEVPN_ALLOW_PORTABLE_DEV` cache value must be `OFF`.

Each successful build also writes `build/windows/<arch>/build-provenance.json`
outside the distributable payload. Packaging requires this receipt and the
neutral compiled policy resource in five executables (`fuzevpn_windows.exe`,
`fuzevpn-service.exe`, `fuzevpn-update.exe`, `fuzevpn-runtime.exe` and
`fuzevpn-tunnel.exe`). The Go engine ships as a separate binary in the same
package. Changing the CMake cache without rebuilding cannot qualify development binaries
for production. Signing preserves the compiled receipt, verifies unchanged
executable sections and asset hashes, then records the final signed bytes.
The portable package keeps its own receipt beside the folder used to build the ZIP.

Capture the unsigned inventory before packaging. The final verifier uses it
to prove that AOT and data assets have not been substituted during signing.
The loop also builds the test program that the verifier runs on the signed x64
portable package:

```powershell
Import-Module .\tools\BuildSupport.psm1 -Force
foreach ($arch in @('x64', 'arm64')) {
  .\tools\build-windows-multiarch.ps1 -Architecture $arch -Offline
  $cmake = (Get-FuzeVisualStudioTools -Architecture $arch).CMake
  Invoke-FuzeChecked $cmake @('--build', "build/windows/$arch", '--config', 'Release', '--target', 'fuzevpn_portable_production_test')
  $release = Join-Path $projectRoot "build/windows/$arch/runner/Release"
  $baseline = Join-Path $projectRoot "build/release-$version/signing/unsigned-baseline-$arch"
  if (Test-Path -LiteralPath $baseline) { throw 'Use a new baseline directory.' }
  New-Item -ItemType Directory -Path $baseline | Out-Null
  @(Get-ReleaseInventory $release $projectRoot) | ConvertTo-Json -Depth 8 |
    Set-Content (Join-Path $baseline 'release-inventory.json') -Encoding utf8
  $pe = @(Get-ReleasePeFiles $release $projectRoot | ForEach-Object {
    $signature = Get-AuthenticodeSignature -LiteralPath $_
    [pscustomobject]@{
      File = $_
      Status = $signature.Status.ToString()
      Subject = $(if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { '' })
      Sha256 = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant()
    }
  })
  $pe | ConvertTo-Json -Depth 8 |
    Set-Content (Join-Path $baseline 'pe-inventory.json') -Encoding utf8
}
```

## Sign and rebuild WiX extensions

The bootstrap compiles WiX's native assets for both architectures. Sign the
bootstrapper executables and extension DLLs before rebuilding the extension
libraries that embed them:

```powershell
foreach ($arch in @('x64', 'arm64')) {
  $wixBuild = Join-Path $projectRoot '.toolchain/wix-source/build'
  $native = @(
    (Join-Path $wixBuild "Bal.wixext/Release/$arch/wixstdba.exe"),
    (Join-Path $wixBuild "Bal.wixext/Release/$arch/wixprqba.exe"),
    (Join-Path $wixBuild "Bal.wixext/Release/$arch/wixiuiba.exe"),
    (Join-Path $wixBuild "Util.wixext/Release/$arch/utilbe.dll")
  )
  .\tools\sign-windows-release.ps1 @sign -Architecture $arch -AdditionalFiles $native -OnlyAdditionalFiles
}
.\installer\build-wix-architectures.ps1 -Phase SignedExtensions
.\installer\build-wix-architectures.ps1 -Phase SourceArchive
```

The new extension DLLs and matching source archive are in
`build/release-<version>/wix/`. Use those extensions rather than the unsigned
bootstrap outputs. Keep the existing vendor signatures on the original
WireGuard, driver and Microsoft runtime binaries.

## Package all six artifacts

```powershell
foreach ($arch in @('x64', 'arm64')) {
  $release = Join-Path $projectRoot "build/windows/$arch/runner/Release"
  $wixOutput = Join-Path $projectRoot "build/release-$version/wix"
  $installer = $sign.Clone()
  $installer.Architecture = $arch
  $installer.ReleaseDirectory = $release
  $installer.WixPath = Join-Path $projectRoot '.toolchain/wix-source/build/wix/Release/publish/wix/wix.dll'
  $installer.BalExtensionPath = Join-Path $wixOutput "Bal/$arch/netstandard2.0/WixToolset.BootstrapperApplications.wixext.dll"
  $installer.UtilExtensionPath = Join-Path $wixOutput "Util/$arch/netstandard2.0/WixToolset.Util.wixext.dll"
  $installer.WixSourceArchive = Join-Path $wixOutput "wix-source-$($dependencyPins.wix.version)-fuze-x64-arm64.zip"
  $installer.DotNetPath = Join-Path $env:DOTNET_ROOT 'dotnet.exe'
  .\tools\build-windows-installer.ps1 @installer
  .\tools\build-windows-portable.ps1 @sign -Architecture $arch -ReleaseDirectory $release `
    -SourceBuildCache (Join-Path $projectRoot "build/windows/$arch/CMakeCache.txt")
}
```

Packaging signs the application and helper payloads and verifies their embedded
runtime inventories. The installer script also runs the host installer tests.
Outputs are in `dist/production/installer/<version>/<arch>/` and
`dist/production/portable/<version>/<arch>/`. Existing output directories are
not overwritten.

## Verify before publication

```powershell
foreach ($arch in @('x64', 'arm64')) {
  .\tools\verify-windows-release.ps1 -Version $version -Architecture $arch
}
```

Both `build/release-<version>/deep-verification/<arch>/verification.json`
reports must say `PASS`. The verifier checks PE and AOT architectures, versions,
signed runtime manifests, timestamped signatures, vendor preservation and
the bytes extracted from each EXE, MSI and ZIP. It reads installer data without
executing installation or custom actions. ARM64 execution on real hardware
requires separate qualification.

On the portable package of the computer's own architecture, it also runs the
publisher check that the interface makes before it starts the engine as
administrator (`PortablePublisherPolicyVerified`). For the other architecture,
this value is `false`. Copy the staged `FuzeVPN` folder and the test program to
a computer of that architecture, then run:

```powershell
.\fuzevpn_portable_production_test.exe --bundle .\FuzeVPN
```

### Test the signed client on existing FuzeVPN servers

Use the exact signed packages intended for publication. Sign in with the test
account and select existing production VPN servers from the app's location
list. Use the normal FuzeVPN API and connection settings. Do not provision
servers, change the backend, build a separate client or install extra drivers
for these tests.

Test the x64 packages on one Windows VM at a time.

| Windows VM | Package | Connections |
|---|---|---|
| 25H2 | MSI | WireGuard, then OpenVPN |
| Insider | EXE | WireGuard |
| Tiny11 | Portable ZIP extracted into a new folder | WireGuard |

1. With the VPN disconnected, close browsers, disconnect any proxy and record
   the normal HTTPS egress address and IPv6 availability.
2. Select each listed protocol in the app and connect. For OpenVPN, confirm
   that the active adapter uses `ovpn-dco`. The [Windows client](../windows/runner/openvpn_core_module.cpp)
   uses UDP and `tls-crypt-v2`. Keep `remote-cert-tls server` and
   `verify-x509-name` enabled. The certificate must match the server name
   and include valid TLS server key usage and the `serverAuth` extended key usage.
3. Confirm the selected node, active adapter and tunnel routes. Make real
   HTTPS requests and compare the exit address with the expected VPN node.
   Check both IPv4 and IPv6 on dual-stack nodes.
4. Disconnect after each connection. Check that the tunnel routes disappear
   and HTTPS returns to the original network. Record the VM, package hash,
   node, protocol and results without credentials or VPN keys.
5. On each VM, remove only the device enrolled by this test (marked
   **This device**). Restore changed settings, quit the app and shut down
   the VM normally.

If a required check fails or cannot be completed, record the affected package,
node and failing step. Hold publication until the signed client passes the
check on the existing service.

### Tag and publish the verified packages

Create the annotated tag on the tested commit and push it before uploading
any release asset or updating the update API.

```powershell
git tag -a "v$version" -m "FuzeVPN $version"
git push origin "v$version"
```

Generate checksums only after signing and verification. Provide all six
packages, checksum files, `WiX-corresponding-source.zip`, `WiX-MS-RL.txt` and
third-party notices as described in [distribution](distribution.md).
Do not add intermediate or leftover files from older Flutter builds: the
current Windows native-assets manifest is packaged as
`data/flutter_assets/NativeAssetsManifest.json`.

GitHub release publication and updating the live update API are separate
operations. `tools/new-windows-update-manifest.ps1` creates metadata from a
verified installer or portable package report; each architecture and package
kind needs its own matching URL and SHA-256. It refuses a package that FuzeVPN
did not sign, because installed applications would refuse it too.

Run `./tools/tests/update-manifest-test.ps1 -FixtureVersion $version` with
the four signed reports in `dist/production` (installer and portable for each
architecture). The test requires all four reports. Before offering a portable
update, verify the [manual transition for older copies](distribution.md#first-upgrade-from-an-earlier-portable-helper).

## Update vendored build toolchains

These steps are needed only when a pinned toolchain changes. Verify every
download against its publisher's digest before use, and work in an empty
directory outside the checkout.

**Pinned bootstrap artifacts.** `tools/dependency-pins.json` also pins:
`vcpkg_tool` (the `vcpkg.exe` release named by the pinned vcpkg commit, by
SHA-256 and Microsoft signature, because `bootstrap-vcpkg.bat` downloads it
unverified); `flutter_host_artifacts` (the Dart SDK and the Windows engine
archives, including the Material fonts zip and the Gradle wrapper tgz);
`arm64_engine_artifacts` (the Windows ARM64 engine archives);
`flutter_artifact_trees` (the expected digest of every Flutter cache tree after
extraction); `wireguard` (the source build and the WireGuard LLC publisher of
the vendor-signed WireGuardNT DLL); and `wix_nuget_packages` (id, version and
SHA-512 of every whole `.nupkg` a WiX build restores, served by the locked feed
`.toolchain/installer-runtime/nuget-pinned.config`). The bootstrap verifies the
Dart SDK before the first `flutter.bat` run (`Initialize-FuzePinnedDartSdk`)
and every cache tree after `flutter precache` (`Sync-FuzeFlutterArtifacts`); CI
and `windows/fuzz/prepare-flutter-wrapper.ps1` call the same functions. An
offline bootstrap works from exact trees without the archives; the archives are
needed only to repair a tree. After updating Flutter, re-pin the archives
(publisher digests), then regenerate each tree digest with
`Get-FuzePinnedArtifactGroupDigest -Artifacts <group>`, applying the
`artifacts/engine/` destination prefix to the ARM64 entries. When the WiX
source archive changes its package set, regenerate the `wix_nuget_packages`
pins from a full source build. Native dependencies are built with the overlay
triplets in `tools/vcpkg-triplets/` (vcpkg's own triplets plus `/guard:cf`, and
`/CETCOMPAT` on x64); changing them rebuilds every vcpkg dependency.

**.NET SDK.** Take the latest SDK of the current LTS channel from
`https://builds.dotnet.microsoft.com/dotnet/release-metadata/<channel>/releases.json`
(`latest-sdk`, file `dotnet-sdk-<version>-win-x64.zip`, its `hash` is SHA-512)
and update the `dotnet` pin. The WiX archive's `global.json` must accept that
SDK major version.

**WiX source archive.** Clone the official tag with
`git -c core.longpaths=true clone --depth 1 --branch v<version> https://github.com/wixtoolset/wix.git .toolchain/wix-source`
in a scratch copy of this project's layout, then `git apply`
`third_party/wix/wix-source-build.patch`. The 7.0.0 patch applied cleanly to
7.0.1 and was extended with the `global.json.pp` change that selects .NET SDK
10.0.300 (`latestFeature`) instead of 9.0.300; adapt the patch if a new tag
conflicts. Render the generated version files with
`tools/wix/render-wix-version.ps1 -Version <version> -Commit <tag commit>`; it
writes `global.json`, `Directory.Packages.props` and
`build/SomeVerInfo.{cs,rc,props}` from the upstream `SetBuildNumber/*.pp`
templates as upstream `SomeVerInit.verproj` does at a tag, and reproduces the
files of both the 7.0.0 and 7.0.1 archives byte for byte. Update
`third_party/wix/WIX-SOURCE-BUILD.md` (tag, commit, SDK, changes), which ships in
the archive with these scripts. Set `wix.version` in the pins, run the five
`tools/wix/build-wix-source.ps1` phases (`Packages`, `Native`, `Cli`, `Bal`,
`Util`), record the outputs in `third_party/wix/wix-build-artifacts.csv`
(path, size and SHA-256 of `build/wix/Release/publish/wix/**` and of the two
extension DLLs; the hashes depend on the build directory), then run
`tools/wix/archive-wix-source.ps1` and copy its archive, `.sha256` file and
patch into `third_party/wix/`. Update `wix.hash` and delete the previous archive.
When only FuzeVPN's own files in the archive changed, for example the setup
theme, run `tools/wix/archive-wix-source.ps1 -ProjectFilesOnly` in the checkout
and update `wix.hash`.

**VPN helper in Go (`fuzevpn-amneziawg.exe`).** Take the Windows AMD64 zip of
the new Go release and its SHA-256 from
`https://go.dev/dl/?mode=json&include=all`. Update the `go` pin (`version`,
`name`, `url`, `hash`) and the version in `.github/workflows/codeql.yml`
(`GOTOOLCHAIN`), `docs/development.md` and `THIRD_PARTY_NOTICES.md`. For a
module, run `go get <module>@<version>` with the pinned Go in
`windows/amneziawg`: it updates `go.mod` and `go.sum`. After an update of
`amneziawg-windows`, compare `tunnel_windows.go`, an adapted copy, with the new
release. After an update of Xray-core, adapt `xray-windows.patch`, then the
version and file hashes in `tools/build-amneziawg.ps1`, and the same version in
`windows/runner/wireguard_tunnel.cpp` (`stealthEngineVersion`), which the API
receives. Run `tools/bootstrap-windows.ps1`, which downloads and verifies the
modules, then `tools/build-amneziawg.ps1 -Architecture x64 -Test`. The WireGuard
tunnel service contains the Go runtime too: rebuild it with the same Go release.

**WireGuard tunnel service.** Extract
`third_party/wireguard/1.1/wireguard-windows-1.1.1-source.zip`, create its
`.deps` directory from the official Go Windows AMD64 zip (SHA-256 from
`https://go.dev/dl/?mode=json&include=all`) and the LLVM-MinGW zip pinned by the
upstream `build.bat`, both extracted with `tar -xf <zip> --strip-components 1`,
create `.deps/prepared`, and run the unmodified
`embeddable-dll-service/build.bat` with `GOTOOLCHAIN=local`. Copy the `amd64` and
`arm64` `tunnel.dll` files and update `toolchain-provenance.json`,
`wireguard-tunnel-provenance.json` and `NOTICE.md`. The build is deterministic:
with Go 1.27.1 it reproduces the previous files byte for byte.
