# WiX toolset built from source for FuzeVPN

FuzeVPN builds its installers with a private build of the WiX toolset compiled
from the official WiX sources. It does not use or redistribute the official WiX
binary distributions. This document ships inside the corresponding-source
archive (`wix-source-<version>-fuze-x64.zip`, published with each release as
`WiX-corresponding-source.zip`) and describes how the shipped tools were built
from it.

## Source

- Upstream: <https://github.com/wixtoolset/wix>, tag `v7.0.1`
  (tag object `a802be3f390d4ecf31993dc3e4f37e2734907123`, commit
  `642f1a0f7c857ffa4fc9fa3f9d1433aab895dd29`).
- `.toolchain/wix-source/` in the archive is `git archive v7.0.1` of that commit,
  plus the modified files listed below and the generated version files.
- The WiX sources are under the Microsoft Reciprocal License (MS-RL,
  `.toolchain/wix-source/LICENSE.TXT`, also `installer/WiX-MS-RL.txt`). All
  upstream copyright, license and attribution notices are kept. Section 4 of the
  upstream `OSMFEULA.txt` explicitly allows building independently from source
  without that agreement, subject to the source code license. MS-RL section 3(A)
  requires the corresponding source of distributed files containing this code;
  this archive is that source.

## Archive layout

| Path | Content |
| --- | --- |
| `.toolchain/wix-source/` | Upstream sources with the FuzeVPN changes applied and the generated version files |
| `third_party/wix/wix-source-build.patch` | Every FuzeVPN change to upstream tracked files (`git diff` against the tag) |
| `third_party/wix/WIX-SOURCE-BUILD.md` | This document |
| `third_party/wix/wix-build-artifacts.csv` | Path, size and SHA-256 of the tools from the reference build |
| `tools/wix/render-wix-version.ps1` | Renders the generated version files from the upstream templates |
| `tools/wix/build-wix-source.ps1` | The five build phases |
| `tools/wix/invoke-wix-build.ps1` | Isolated environment for MSBuild, `dotnet` and the WiX CLI |
| `tools/wix/archive-wix-source.ps1` | Produces this archive from a prepared tree |
| `installer/FuzeVpnTheme.xml`, `installer/FuzeVpnTheme.wxl` | Bootstrapper theme derived from the WiX standard theme |
| `installer/WiX-MS-RL.txt` | MS-RL license text |
| `docs/distribution.md` | FuzeVPN redistribution notes |
| `installer/build-wix-architectures.ps1` | Only in the `-x64-arm64` variant: the ARM64 native asset recipe |

## Toolchain

- .NET SDK 10.0.404 for Windows x64
  (`https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.404/dotnet-sdk-10.0.404-win-x64.zip`,
  SHA-512 `330ddd2665b43cd2e428216a0d8ea1ac7bb19b5434fdc530e62010dc3b52823a620bf95489d628e1ed6f5122401793ee4887cca4a019122361a1231497f632ee`),
  extracted to `.toolchain/dotnet-sdk-10.0.404/`. The CLI still targets
  `net8.0` as upstream does; the reference packs come from NuGet and the CLI runs
  on the .NET 10 runtime (`RollForward=Major`).
- Visual Studio 2026 (version 18) Build Tools with the C++ x64 tools (MSVC
  14.50.35717, platform toolset `v145`), the ARM64 C++ tools for the ARM64
  native assets, and a Windows SDK.
- Network access to nuget.org for the general .NET packages. `WixToolset.*`
  packages are resolved only from `build/artifacts` (upstream
  `packageSourceMapping`) and contain only locally compiled files.

## FuzeVPN changes to the upstream sources

`third_party/wix/wix-source-build.patch` contains all of them:

1. `src/Directory.Build.props`: private packages name `LICENSE.TXT` (MS-RL) as
   their license instead of `OSMFEULA.txt`.
2. `src/Directory.csproj.props`: `FuzeSourceBuild=true` defines the
   `FUZE_SOURCE_BUILD` compilation symbol.
3. `src/internal/targets/CheckLicenseAcceptance.targets`: the MSBuild OSMF
   acceptance check is skipped only when `FuzeSourceBuild=true`.
4. `src/wix/WixToolset.Core/CommandLine/EulaCommand.cs`: with
   `FUZE_SOURCE_BUILD`, the CLI built from MS-RL source does not ask for OSMF
   acceptance. Nothing is recorded on the machine.
5. `src/wix/wix/wix.csproj`: the private CLI targets only `net8.0` and requires
   the locally compiled native WiX assets.
6. `src/internal/SetBuildNumber/global.json.pp`: the build selects .NET SDK
   `10.0.300` with `rollForward: latestFeature` (upstream 7.0.1 asks for
   `9.0.300`; upstream `main` already uses `10.0.300`).

Burn, the bootstrapper applications and the compiler logic are not changed. The
build scripts use toolset `v145` instead of the upstream default `v143`.

## Generated version files

Upstream writes `global.json`, `Directory.Packages.props` and
`build/SomeVerInfo.cs`, `build/SomeVerInfo.rc`, `build/SomeVerInfo.props` from
`src/internal/SetBuildNumber/*.pp` when it builds. The archive contains them as
rendered for the exact tag (height 0, no prerelease label). They are reproduced
byte for byte, after the patch is applied, by:

```powershell
./tools/wix/render-wix-version.ps1 -Version 7.0.1 -Commit 642f1a0f7c857ffa4fc9fa3f9d1433aab895dd29
```

## Build from this archive

In an empty directory, extract the archive keeping its paths, extract the .NET
SDK to `.toolchain/dotnet-sdk-10.0.404/`, then run:

```powershell
$env:FUZE_WIX_DOTNET_VERSION = '10.0.404'   # not needed inside the FuzeVPN checkout
foreach ($phase in 'Packages','Native','Cli','Bal','Util') {
  ./tools/wix/build-wix-source.ps1 -Phase $phase
}
```

All temporary files, CLI state and NuGet caches go to
`.toolchain/installer-runtime/`; .NET telemetry and the ASP.NET certificate
generation are disabled; no system or user profile setting is changed. Do not
use the upstream clean scripts. The outputs are:

```text
.toolchain/wix-source/build/wix/Release/publish/wix/wix.dll
.toolchain/wix-source/build/Bal.wixext/Release/netstandard2.0/WixToolset.BootstrapperApplications.wixext.dll
.toolchain/wix-source/build/Util.wixext/Release/netstandard2.0/WixToolset.Util.wixext.dll
```

Run the CLI with `.toolchain/dotnet-sdk-10.0.404/dotnet.exe wix.dll`; it reports
`7.0.1+642f1a0`. The phases build, for x64 only: DUtil, Burn, wixnative, the
native bootstrapper application API, the standard, prerequisite and internal UI
bootstrapper applications, the compiler libraries, the CLI, and the
BootstrapperApplications and Util extensions (Burn searches only; the Util MSI
custom actions are not built). Upstream tests are not built. The Microsoft
`mergemod.dll` that the upstream repository already contains is copied beside the
CLI for merge-module support.

In the FuzeVPN release, `installer/build-wix-architectures.ps1` then compiles the
same native projects for ARM64 from these unchanged sources and adds the signed
x64 and ARM64 bootstrapper assets to the extensions; it needs the FuzeVPN
checkout (its PowerShell module and dependency pins).

## Rebuild this archive from upstream

1. In a scratch copy of the FuzeVPN layout:
   `git -c core.longpaths=true clone --depth 1 --branch v7.0.1 https://github.com/wixtoolset/wix.git .toolchain/wix-source`,
   and check that `git rev-parse HEAD` prints the commit above.
2. `git -C .toolchain/wix-source apply ../../third_party/wix/wix-source-build.patch`
3. Render the version files with `tools/wix/render-wix-version.ps1` as above.
4. Run the five build phases and record the outputs in
   `third_party/wix/wix-build-artifacts.csv`.
5. Run `tools/wix/archive-wix-source.ps1`. It regenerates the patch from the
   clone, archives the tag with `git archive`, and adds the modified, generated
   and FuzeVPN files listed above. It refuses a `.toolchain/wix-source` that is
   not a clone at the rendered commit, such as the tree the bootstrap extracts,
   and replaces the patch and the archive only when both are complete.

When only FuzeVPN's own files change (the scripts, this document, the theme or
the redistribution notes), `tools/wix/archive-wix-source.ps1 -ProjectFilesOnly`
replaces them in the pinned archive. It needs neither a clone nor a network
connection, and keeps the archived WiX sources and patch. Then set `wix.hash` in
`tools/dependency-pins.json` to the SHA-256 it prints.

The archive itself is not byte-for-byte reproducible (ZIP entries carry file
times), but its `.toolchain/wix-source/` content is: compare it with
`git archive v7.0.1` plus the patch and the rendered files. The hashes in
`wix-build-artifacts.csv` depend on the build directory; they record the
reference build and are not a portable check.

## Validation and limits

The five phases, and the ARM64 native phase of the FuzeVPN release, complete
with exit code 0 from a clone and from this archive extracted without `.git`.
NuGet reports no vulnerability warning: WiX 7.0.1 uses SourceLink 10.0.401, so
the `Microsoft.Build.Tasks.Git` 8.0.0 warning (GHSA-23fw-v26w-5fgq) of the 7.0.0
build is gone. Builds from the extracted archive emit only the SourceLink
"repository not found" warnings because the archive has no `.git` directory.
This is not a full audit of the WiX toolchain dependencies.
