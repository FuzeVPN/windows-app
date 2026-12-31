# Development

## Prerequisites

Use an x64 Windows 10 or 11 build host with PowerShell, Git and Visual Studio 2026 (version 18)
with the C++ desktop workload and a Windows SDK. Install x64 C++ build tools
for x64 builds and ARM64 C++ build tools for ARM64 builds. The pinned SDK is
Flutter 3.47.9 with Dart 3.13.7. WiX source builds additionally use .NET 10 (pinned SDK 10.0.404).
ARM64 packages are cross-compiled on the x64 host; the public build scripts do
not support an ARM64 host.

At each Flutter upgrade, measure again the time between the start of the
application and its first frame, with and without the `set_impeller_switch`
line of `windows/runner/main.cpp`. That line replaces the default renderer,
which compiles all its shaders before the first frame (flutter/flutter#191860).
A later engine may keep the option and ignore it, without a build error.

The dependency versions and integrity pins are recorded in
`tools/dependency-pins.json`, `pubspec.yaml`, `pubspec.lock` and the vendored
OpenVPN build definitions. Bootstrap fetches the complete file tree for the
pinned Flutter tag in a shallow clone and checks the commit before use.
Existing dependency checkouts must match the pinned revision and have no
changes to tracked files. Bootstrap does not require a FuzeVPN account, signing secrets
or a VPN connection. Besides the source dependencies, the pins cover
`vcpkg.exe`, every Flutter engine and Dart SDK archive and the expected digest
of each extracted Flutter cache tree, the WireGuard DLL hashes and publisher,
the Go SDK and signed Wintun archive used by AmneziaWG,
the WiX NuGet packages and the .NET SDK; [releasing](releasing.md#update-vendored-build-toolchains)
explains how to refresh them. Native dependencies are built with the hardened
overlay triplets in `tools/vcpkg-triplets/` (`/guard:cf`, and `/CETCOMPAT` on
x64). The pinned OpenSSL is 3.5.10 LTS, built with `no-autoload-config` so that
no system `openssl.cnf` is loaded into the service.

## Prepare and build

Run from the repository root:

```powershell
.\tools\bootstrap-windows.ps1 -Architecture x64
.\tools\build-windows-multiarch.ps1 -Architecture x64 -DevTest
.\tools\build-windows-portable.ps1 -Architecture x64 -DevTest
```

The last command stages a complete unsigned development portable package under
`dist/devtest/portable/`. Run the frontend from that complete staged folder;
the packaging step supplies the explicit development runtime metadata and
portable marker. Building the raw Release directory alone does not supply them.

For ARM64, replace `x64` with `arm64` in the build commands and bootstrap with
`-Architecture both`: Flutter's configuration pass targets the x64 host, so an
ARM64 build also needs the x64 native dependencies. Add `-IncludeInstaller` to
prepare WiX source-build dependencies when an installer build is needed.
The wrapper `rebuild-from-zero.ps1 -Architecture ARM64` prepares both
dependency sets automatically and builds only ARM64. The build scripts accept
either case for x64 and ARM64. A successful bootstrap keeps one previous
vcpkg publication per architecture in `.toolchain/vcpkg-published-previous/`.

`-DevTest` creates a local unsigned development build with explicit development
policy. Without this flag the build retains production policy, but building
alone does not sign the output. Production-policy files need the release
signing and packaging steps before distribution or normal production use.
Do not use development packages as replacements for signed public releases.

Bootstrap and build support `-Offline` once all required dependencies have been
prepared locally. Missing dependencies cause an error; offline mode does not
silently substitute versions. Local caches belong under `.toolchain/` and the
OpenVPN `vcpkg_installed/` tree. Generated output belongs under `build/` and
`dist/`; none of those directories belongs in a source commit.

The extracted Go, .NET and LLVM tools record the hash of their archive once
they are complete. If bootstrap is interrupted, run it again: a tree without
that record is replaced from the verified archive. vcpkg settings made for
other projects on the same computer (`VCPKG_OVERLAY_PORTS`,
`VCPKG_OVERLAY_TRIPLETS`, `VCPKG_BINARY_SOURCES`, `X_VCPKG_ASSET_SOURCES`,
`VCPKG_KEEP_ENV_VARS`, `VCPKG_FEATURE_FLAGS`) do not apply during bootstrap.

The x64 CTest fork comparison uses the verified
`.toolchain/downloads/tray_manager-0.5.3.tar.gz` archive. Bootstrap fetches
it once. For an older cache, run these commands while online to add the
archive without rebuilding the toolchain.

```powershell
Import-Module .\tools\BuildSupport.psm1 -Force
Get-FuzePinnedDownload -Pin (Get-FuzeDependencyPins).tray_manager_upstream
```

On an offline machine, copy the archive from a prepared machine into a seed
folder. Supply `-Offline -DownloadSeeds C:\seeds` to the command above or to
`rebuild-from-zero.ps1`, including when using `-SkipBootstrap`. The hash is
checked before copying and again by the fork comparison.

Bootstrap verifies and extracts Go 1.27.4 and Wintun 0.14.1 from their official
archives. It fetches the locked AmneziaWG and Xray-core dependencies from
`windows/amneziawg/go.mod` and `go.sum`. The Go build applies
`windows/amneziawg/xray-windows.patch` to an isolated copy of Xray-core
26.11.9, leaving the module cache intact. Use `tools/build-amneziawg.ps1`
for local Go tests and builds. It checks the hashes of the patched files
and enables Stealth in the compiled helper. CMake builds `fuzevpn-amneziawg.exe`
offline for the selected Windows architecture and copies the matching signed
`wintun.dll` and notices into the bundle. Run bootstrap again after these pins
change.

Dependabot checks `/windows/amneziawg` weekly. Review changes to Xray-core
manually before merging. Reapply and review `xray-windows.patch` against
the proposed version, verify the expected source hashes and licences,
then run `tools/build-amneziawg.ps1 -Architecture x64 -Test` and its
`arm64` counterpart. The ARM64 command only cross-compiles on x64.

## Flutter checks

Use the pinned Flutter SDK on `PATH`. On a workstation, isolate the test profile
so diagnostic files and temporary test data cannot mix with normal app data:

```powershell
$testProfile = Join-Path $PWD 'build/test-runtime'
$testTemp = Join-Path $testProfile 'temp'
New-Item -ItemType Directory -Force $testTemp | Out-Null
$env:LOCALAPPDATA = $testProfile
$env:TEMP = $testTemp
$env:TMP = $testTemp
$env:CI = 'true'
$env:FLUTTER_SUPPRESS_ANALYTICS = 'true'
$env:DART_SUPPRESS_ANALYTICS = 'true'
flutter pub get
flutter analyze --no-pub
dart run tool/l10n/generate_catalogs.dart --check
flutter test --no-pub
```

Use a dedicated PowerShell session for these commands, then close it to restore
your normal environment. Flutter tests use mocks or synthetic fixtures; they
do not need production credentials or a live VPN service.

### Connection sequences

`test/connection_sequences_test.dart` and the three
`test/connection_sequence_pairs_*_test.dart` play presses and events on the
real controller, in a simulated world: Windows service, network, two VPN
servers, API and clock. Every single move and every pair of moves is played,
then a few hundred longer sequences drawn from a fixed seed. After each one,
the window must tell the truth, and one press must connect or give the exact
reason. A failure prints the shortest sequence that still breaks a rule, and
its course; add that sequence to the list of the first file with the fix. A new
button or event goes into `moves`, in `test/support/connection_sequences.dart`:

```powershell
flutter test --no-pub test/connection_sequences_test.dart test/connection_sequence_pairs_1_test.dart test/connection_sequence_pairs_2_test.dart test/connection_sequence_pairs_3_test.dart
```

The simulation knows nothing of the real driver, filters or packets, nor of
the pages themselves.

### Answers that are not the API's

`test/foreign_answers_test.dart` sends every request of `ApiClient` to a local
server that answers as a filter, a captive portal or a proxy would: any status,
an empty body, a page, foreign JSON, a redirect, a body cut short, silence. It
then plays what the client makes of each answer in the simulated world above.
The outcome must be the one of an API that cannot be reached, then everything
must work again. A new request goes into `apiRequests`, in
`test/support/foreign_answers.dart`, and into a situation of that test; a new
kind of answer goes into `foreignAnswers`.

### Browser sign-in checks

The focused browser suite uses real local loopback sockets and synthetic
account, storage and window bridges. It covers callback validation, PKCE,
replay, cancellation, timeouts, logout races, the token request contract and
the account dialog in both themes and compact layouts:

```powershell
flutter test --no-pub test/browser_auth_test.dart test/browser_sign_in_api_test.dart test/browser_sign_in_controller_test.dart test/browser_sign_in_ui_test.dart test/browser_diagnostic_contract_test.dart
```

Source and widget tests do not prove that the hosted sign-in page is deployed.
An end-to-end check also needs the Web `/desktop/connect` page and the API
desktop authorization routes enabled together. Use an isolated local API,
disposable accounts and the actual Web consent flow. Confirm that the app
receives its own session, the Web session still works, a reused code is denied,
and cancellation returns to the form. Never put production tokens or browser
authorization URLs in test fixtures. The Windows repository does not deploy
the API or Web application.

## Native checks and CI

The Windows CMake projects define isolated C++ tests for native parsers,
networking policies, service boundaries and update validation. Build the
`fuzevpn_native_tests` aggregate before CTest, including when reusing a previous
build directory. Each `fuzevpn_add_native_test` declaration registers the test
and adds its executable to the aggregate. Configuration rejects a raw native
CTest registration that would escape this build dependency. Manual administrator
and startup probes are kept outside this aggregate.
Host-side PowerShell contracts use `fuzevpn_add_native_script_test`; they are
interpreted by CTest without building a product executable. The x64 registry
includes release-audit and build-provenance checks using synthetic fixtures.
The default provenance test requires only the x64 compiler. For cross-compiled
policy fixtures use `.\tools\tests\build-provenance-test.ps1 -IncludeArm64`
on an x64 host with both compiler toolsets.

After preparing the pinned dependencies, run a complete development build and
the checks for both architectures:

```powershell
.\tools\rebuild-from-zero.ps1 -Architecture both -DevTest -Offline -SkipBootstrap
```

This compiles every registered native test for both architectures, compares
the release inventory to the original build receipt and runs the x64 tests.
It also runs offline Go vet and Go helper tests on x64, then cross-compiles
`build/windows/arm64/native-tests/Release/fuzevpn_amneziawg_test.exe`.
Run this binary and the ARM64 native tests on an ARM64 Windows machine.
`-SkipTests` skips both Flutter tests and native test compilation/execution.
State the tested architecture when submitting a change.

For focused native checks after a development application build:

```powershell
Import-Module .\tools\BuildSupport.psm1 -Force
$tools = Get-FuzeVisualStudioTools -Architecture x64
Invoke-FuzeChecked $tools.CMake @('--build','build/windows/x64','--config','Release','--target','fuzevpn_native_tests','--parallel','6')
.\tools\tests\release-inventory-test.ps1 -BuildRoot build/windows/x64
Invoke-FuzeChecked $tools.CTest @('--test-dir','build/windows/x64','-C','Release','--output-on-failure','--no-tests=error')
.\tools\build-amneziawg.ps1 -Architecture x64 -Test
.\tools\tests\build-workflow-test.ps1
.\tools\tests\native-test-registry-test.ps1
.\tools\tests\bootstrap-tools-test.ps1
.\tools\tests\portable-packaging-test.ps1
.\tools\tests\dco-dependency-test.ps1
.\tools\tests\openvpn-licensing-test.ps1
```

These scripts work in `build/<name>-tests`. A run that passes deletes its
directory. One that fails keeps it for inspection; a later run deletes it once
it is more than a day old.

The application build leaves the fuzz harnesses out, although they call the
parsers of `windows/runner`. `test/repository_consistency_test.dart` checks the
names they use, not the parameters. Before you submit a native change, compile
them and replay their examples:

```powershell
.\windows\fuzz\run-fuzzers.ps1 -Seconds 0 -RequireFlutter
```

Among the registered tests, `pe_hardening` checks the CFG/CET/ASLR flags and
the EH continuation metadata (`/guard:ehcont`) of the built first-party images,
that only `fuzevpn-tunnel.exe` references tunnel.dll's Go entry point and that
this host imports nothing but KERNEL32, `elevated_dll_search` that the elevated
helpers load no DLL placed beside them, `maintenance_process_wait` the bounded
wait for the processes a maintenance stops, `openvpn_remote_cert` the
CVE-2026-106017 regression (`remote-cert-tls server` enforced by the vendored
Core), and the installer project adds `installer_install_folder` (folder of a
first installation), `installer_machine_data` (by-handle creation and removal
of the protected machine data roots) and `installer_machine_data_sequence` (MSI
authoring of those roots, the install-time ovpn-dco upgrade and the uninstall
cleanup). The CMake option `FUZEVPN_CETCOMPAT_FOREIGN_RUNTIME_HOSTS` (default
`OFF`) also links the UI executable, which hosts the Flutter engine and the
Dart VM, with `/CETCOMPAT`; enable it only with a CET-compatible
`flutter_windows.dll` (none of the pinned engine's is) and after the UI was
exercised on CET hardware. The service executable is always CET-compatible;
tunnel.dll's Go runtime runs in `fuzevpn-tunnel.exe`, which is always linked
`/CETCOMPAT:NO`.

## Stealth Windows qualification

Use an isolated API, a disposable account, a WireGuard node and test entries
with both RAW and XHTTP. Run these checks on x64 and ARM64, in installed and
portable mode. The local unit tests cannot establish driver or relay behavior.

### Automatic and manual selection

1. On a fresh profile check the default and order of choices on an eligible
   node. Expect **Automatic**, **WireGuard**, **OpenVPN**, **AmneziaWG** and
   **Stealth**, each with its own description under the selector. Confirm that Automatic stops at the first working step in
   the order WireGuard, AmneziaWG, Stealth. Verify the selected node after
   every attempt. Check that OpenVPN starts only when explicitly selected
   and that manual Stealth never attempts either direct transport.
2. With the API reachable, check preparation before the first connection
   and on a device with only one profile. Verify two distinct keys, one
   device ID and one quota slot. Check that preparation stays on the
   current node. Disconnect the API and repeat using the cached profiles
   and unexpired entries.
3. Measure the handshake wait after adapter setup (about 8 seconds), then
   simulate a stall after a fresh handshake (up to 15 seconds). Check that
   an idle but healthy tunnel passes promptly. For direct WireGuard and
   Stealth, verify that the receive counter increases after the handshake.
   With WireGuard selected manually, also change server at least 20 times
   and connect at once each time. Eight seconds cover two handshake
   attempts, and a node that applies the moved peer later than the second
   one fails the connection. In `connection_attempt_snapshot`, look for
   `handshake=0` with `handshake_wait_ms` near 8000, `tx_bytes` above zero
   and `rx_bytes=0`, followed by a retry that succeeds. If that happens,
   give the last address a longer wait when no other step remains
   (20 seconds is four attempts), and keep 8 seconds everywhere else.
4. Reconnect on the same network and node. Check that Automatic starts at
   the last working step. Repeat a success, then advance the test clock to
   24 hours after the original attempt. Verify that direct WireGuard is
   tried first. Repeat with a different network and a different node.
   Then block only the remembered protocol. Check that the other steps
   follow in their usual order, that a direct WireGuard success clears the
   memory and that a failure of every step leaves it unchanged.
5. Prevent the AmneziaWG adapter from being created, for example by blocking
   the Wintun driver installation, on a network that blocks direct
   WireGuard. Check that Automatic goes on to Stealth, that no traffic leaves
   the kill switch between the two, and that the final message names no
   single protocol when Stealth fails too.

### Entry order, filtering and recovery

1. Compare a new enrollment with a previously enrolled device. Check the
   device ID, key and quota when switching from WireGuard. With an empty
   `location_ids` list, verify that an existing device can still request
   entries for its own node. Check an older API (HTTP 404 on availability)
   and a minimum engine version above the bundled version.
2. Make the first transport unavailable, then the whole first entry. Check
   the order of attempts, including IPv6 on a dual-stack network. Verify
   that the client waits for the WireGuard handshake and restarts from
   the first entry on reconnect. Check that the physical interface carries
   TCP to the selected entry and no direct WireGuard UDP to the node.
3. Test cancellation, sleep, network changes, helper exit and disconnection
   with the kill switch on and off. Check the lifetime of the WFP exception
   and the local UDP listener. Repeat with **IPv4 only** and split tunneling.
4. Make the API inaccessible while the cached entries are valid. Check
   reconnection, refresh through the tunnel after `refresh_after`, expiry
   at `valid_until` and replacement after a location change. Test
   `Retry-After` on HTTP 429. Inspect local traces and exported reports for
   unintended disclosure of the synthetic entry credentials.

## AmneziaWG Windows qualification

Use a Windows test machine with permission to install and run the VPN service
and an isolated API/node that advertises AmneziaWG 3.1 over IPv4. Use a disposable
account and record the expected public exit IPv4 from the node's allocated SNAT
or an independent witness. The profile's UDP endpoint identifies the inlet.
Repeat the steps on a node that also advertises IPv6 for AmneziaWG, and record
its public exit IPv6: the application then requests a dual-stack profile.

1. Select the advertised location and AmneziaWG. Try first enrollment and
   attachment to a device with an existing profile. Verify that attachment
   preserves the device ID and quota, and that activation finishes before the
   native connection attempt.
   If preparation enrolled WireGuard first, Windows attaches AmneziaWG
   with `POST /v1/devices/{device_id}/profiles/amneziawg`. A first manual
   AmneziaWG enrollment uses `POST /v1/devices` and
   `protocol: amneziawg`. To add WireGuard to an AmneziaWG device, Windows
   calls `POST /v1/devices/{device_id}/profiles/wireguard` at the device's
   current location. At the account limit, connect with WireGuard and then
   return to AmneziaWG. Check that the device ID, quota and AmneziaWG profile
   are preserved. With the profile attached, change servers, connected and
   disconnected: the client must give the profile back by itself, move the
   same device and attach a new profile on a destination that offers
   AmneziaWG. **Devices** must not offer to remove the profile.
2. Verify a fresh authenticated peer handshake, increasing transmit and
   receive counters, and a matching reply of the VPN resolver through the
   tunnel, also with HTTPS unavailable. Make the resolver answer
   `fuzevpn.com` with SERVFAIL, but not `api.fuzevpn.com`. Check that the
   HTTPS health check then validates the connection. Withhold both replies
   and check for a timeout. Compare the IPv4 seen by the witness with the
   expected exit IPv4.
3. Check that the outer UDP connection uses the physical interface, IPv6
   cannot leave outside the tunnel, and the kill switch lets nothing out
   while a tunnel is connected or connecting. A protocol change goes through
   Disconnect, which releases the kill switch as its setting states. Block
   UDP 51821 to verify that the application reports the failure and offers
   compatible alternatives, and that choosing one keeps the kill switch in
   place. Then unblock it, choose Automatic with direct WireGuard blocked, and
   block UDP 51821 again one second after `FuzeAWG` appears: the connection
   must go on to Stealth.
4. Change servers to release the AmneziaWG profile and verify the node's withdrawal confirmation
   and that the previous configuration cannot pass traffic after a restart.
   On a mixed device, verify that its other profiles continue to work.
5. With a dual-stack profile and **IPv4 only** off, run a separate IPv6 trial.
   The `FuzeAWG` interface holds the private `/128` and the IPv6 default route.
   A request to an IPv6 literal or an IPv6-only name leaves with the node's exit IPv6,
   and AAAA records resolve through the IPv4 resolver. Windows prefers IPv4
   for dual-stack names while its only IPv6 address is private, so a
   dual-stack name does not exercise this path. Withdraw the node's IPv6 exit
   and change the physical network: no IPv6 packet may leave through a
   physical interface, and a location that stops advertising IPv6 keeps the
   stored dual-stack profile. Attach an IPv4 profile to a node that starts
   advertising IPv6 and verify that the same device and key gain IPv6. After
   removal, both families stay blocked.
6. Check the refusals and the cleanup. An enabled split tunnel refuses
   AmneziaWG, even with an empty list. Check the response from the enrollment
   POST. Windows treats HTTP 201 as a creation acknowledgement. HTTP 200
   can replay an existing profile and HTTP 202 only acknowledges pending
   activation. A subsequent GET confirms readiness but cannot prove creation.
   With UDP 51821 blocked, verify that a confirmed first creation during
   manual enrollment and a confirmed failed connection remove that new
   profile. Repeat with a profile prepared in advance, a lost
   native reply and an unavailable profile lookup. The client must preserve
   a previously advertised profile and any profile of uncertain origin or
   connection state. Check that the device itself stays listed and removable
   in **Devices**.
7. On a Windows installation that has never run the engine, connect once and
   verify that Windows Firewall shows no prompt for `fuzevpn-amneziawg.exe`.
   The inbound block rule `FuzeVPN AmneziaWG` exists while the tunnel runs
   and is removed after disconnection. After the service process is ended
   abruptly, its next start removes the rule, and so does a full uninstall.

The MSI only prepares `%ProgramData%\FuzeVPN` and `%ProgramData%\FuzeVPN-Updates`
by handle, best effort; the runtime stays the fail-closed authority and
re-validates or repairs them on every use. A full uninstall returns 3010 when
removing the ovpn-dco adapter needs a Windows restart.

The registry regression builds a fresh synthetic project, executes its registered
fixtures, proves that manual probes stay excluded, and rejects an orphan CTest
registration. These checks do not install a package, driver or Windows service.
The OpenVPN licensing check also exercises the real notice/archive generation
with isolated fixtures after the x64 native dependencies have been bootstrapped.

The public workflows pin every action by full commit SHA, run with a read-only
repository token and check out Flutter 3.47.9 by its verified upstream commit;
the Dart SDK and Flutter cache trees are verified against
`tools/dependency-pins.json` before use.

- `ci.yml`: analysis, translation checks and Flutter tests (including
  `test/dependency_lock_test.dart`, which is no longer skipped). Separate x64
  and ARM64 jobs bootstrap pinned public dependencies, then build
  development-policy application binaries and the complete native test
  aggregate offline on the `windows-2025-vs2026` image. The x64 job executes
  the native tests, isolated installer policy tests and the PowerShell
  contracts above. It also stages the unsigned portable package and checks that
  the publisher check of released builds refuses it. The ARM64 build runs the
  additional cross-compiled provenance fixtures. The `native-arm64-tests` job
  uses a different checkout path to test relocation of the CTest arguments and
  runs the Go and C++ tests on a `windows-11-arm` runner; this is execution on
  ARM64, not qualification of a signed package on ARM64 hardware.
  `native-production` builds x64 with the production policy
  (`FUZEVPN_ALLOW_PORTABLE_DEV=OFF`, unsigned) and runs every native test
  against it.
- `installer-lifecycle.yml` builds WiX and runs unsigned x64 DevTest EXE and
  MSI packages on a disposable Windows runner. Before any installation,
  `installer/tests/installer_msi_platform_test.ps1` runs the initialization
  DLL of the built MSI in every setup language. The job then checks installation,
  same-version and patch upgrades, replacement of an installed file of a
  higher version, the installation folder, the desktop shortcut, repair,
  removal and service state.
  The test reads the version row from each candidate MSI and compares the
  installed product version, registered service path and GUI version using
  public Windows Installer metadata and the installed files. The private
  installer key is not a source of version information for the runner.
  It runs on pushes to `main`, pull requests touching the paths listed in
  the workflow and manual dispatch. The upgrade from a previous signed
  release is advisory and requires a verifiable MSI. Keep these tests off
  development workstations.
- `codeql.yml`: CodeQL `security-extended` queries on the C/C++ sources
  (build mode `none`), on the workflows and on the Go helper in
  `windows/amneziawg` (built automatically, with the pinned Go version).
- `fuzz.yml`: on every push and pull request, replay of the seed corpus of the libFuzzer and
  AddressSanitizer harnesses in `windows/fuzz/` and a short fuzzing run of
  each; nightly, longer fuzzing and the complete native test suite built with
  AddressSanitizer.

None of these workflows has secrets. The dependency cache holds public downloads, vcpkg
binaries keyed by ABI and the Dart package cache; it excludes signing material
and previously built application binaries. Only the installer lifecycle job
installs packages and changes Windows services. CI does not sign or publish
packages or establish a VPN connection. The signed publication
manifest tests still require independently prepared signed release fixtures and
are not part of this credential-free CI.

Public source builds do not include a production signing key. Read
[distribution](distribution.md) before creating packages for other users.

## WiX build dependencies

The corresponding WiX 7.0.1 source archive references SourceLink 10.0.401, so
the NuGet advisory warning
[GHSA-23fw-v26w-5fgq](https://github.com/dotnet/sourcelink/security/advisories/GHSA-23fw-v26w-5fgq)
(NU1902 for `Microsoft.Build.Tasks.Git 8.0.0`) raised by the former WiX 7.0.0
build no longer appears. Builds from the extracted archive, which has no `.git`
directory, emit only SourceLink "repository not found" warnings. SourceLink
generates build metadata; it is not a VPN runtime component. The build uses the
pinned .NET 10 LTS SDK; `third_party/wix/WIX-SOURCE-BUILD.md` documents the
complete WiX build used by the installer workflow. Keep credentials out of Git remote URLs and build
inputs. The 1.0.6 signed packages and their corresponding-source archives are
published unchanged; any tooling update must be validated separately.
