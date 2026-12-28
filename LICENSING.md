# Licensing

## FuzeVPN source

The [Mozilla Public License 2.0](LICENSE) applies to the source code,
documentation, tests and build definitions authored for FuzeVPN, except for
the material listed below. FuzeVPN-authored source files may carry
`SPDX-License-Identifier: MPL-2.0`. Generated translation catalogs are covered
by the same licence even when their generator does not emit a per-file header.

MPL-covered files and changes to them must remain available under MPL-2.0 when
distributed. Files containing third-party code keep their original notices and
licence requirements. This repository's root licence does not replace them.
Read the [full licence](LICENSE) and the
[Mozilla FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) for details.

## Third-party exceptions

| Material | Licence / location |
| --- | --- |
| OpenVPN 3 Core | The MPL-2.0 option is selected for FuzeVPN. Keep `third_party/openvpn3-core/LICENSE.md`, `LICENSES/` and source notices. The upstream alternative AGPL option is not the option selected by this distribution. |
| OpenVPN DCO for Windows | MIT; `third_party/openvpn-dco/2.8.15/LICENSE.txt` and `NOTICE.md` |
| Mullvad split tunnel driver (original binaries) | GPL-3.0-or-later OR MPL-2.0, used under MPL-2.0; `third_party/mullvad-split-tunnel/1.3.1.0/LICENSE-MPL.txt` and `NOTICE.md`, with the source archive beside them |
| WireGuard Windows embeddable service | MIT with Go, module and LLVM notices; `third_party/wireguard/1.1/NOTICE.md` and the accompanying licence files |
| WireGuardNT original prebuilt DLL | WireGuardNT Prebuilt Binaries License; `third_party/wireguard/1.1/LICENSE-WireGuardNT.txt`. It is not MPL-covered and must not be modified or relicensed. |
| AmneziaWG Windows tunnel and Go engine | MIT, with linked module and Go notices supplied in `licenses/AmneziaWG-NOTICES.txt` in the binary distribution |
| Xray-core and the Windows Stealth transport changes | MPL-2.0. The [module pin](windows/amneziawg/go.mod) and [local patch](windows/amneziawg/xray-windows.patch) identify the source used by the shared Go helper. The distribution includes the module notices in `licenses/AmneziaWG-NOTICES.txt`. |
| Wintun original prebuilt DLL | Wintun Prebuilt Binaries License. The license and readme from the official archive are supplied in the binary distribution. |
| WiX source and local modifications to WiX | Microsoft Reciprocal License (MS-RL); `installer/WiX-MS-RL.txt` and the corresponding-source archive |
| miniz | MIT; `third_party/miniz/LICENSE` |
| tray_manager, including its vendored Windows fixes | MIT; `third_party/tray_manager/LICENSE` and `FUZEVPN-PATCHES.md` |
| Archivo font | SIL Open Font License 1.1; `assets/fonts/Archivo-OFL.txt` |
| Country flag images | Public domain as stated by Flagpedia, attribution not required; `assets/flags/`, provenance in `third_party/flags/NOTICE.md` |
| Flutter-derived Windows templates | BSD-3-Clause; `licenses/Flutter-BSD-3-Clause.txt` |
| Flutter, Dart and packages resolved by `pubspec.lock` | Their respective licences; Flutter generates the runtime `NOTICES.Z` |
| OpenSSL, Asio, fmt, LZ4, JsonCpp, xxHash and TAP headers | Their respective licences, copied by `tools/package-native-notices.cmake` into binary distributions |
| Microsoft Visual C++ runtime | Microsoft redistribution terms; not covered by MPL-2.0 |

Four inherited OpenVPN-owned headers had old GPLv3 notices that the upstream
maintainers confirmed were missed during relicensing. Their clarification and
the exact affected files are recorded in
`third_party/openvpn3-core/FUZEVPN-LICENSING-CLARIFICATION.md`, included with the
corresponding Core source. Upstream fixed those four headers to the canonical
dual-license expression in commit e54eb6688d68cd32d0d9f644434db82c789f9fb1
(shipped in 3.11.8); the vendored Core (base
566cd3a5e9edaa835911468dc1e6c4cae2af143e) carries them unchanged. FuzeVPN's
earlier downstream correction, the original notices and its patch provenance
remain archived as historical evidence in
`third_party/openvpn3-core/fuzevpn-license-provenance/`. FuzeVPN's own changes
to the Core are listed in
`third_party/openvpn3-core/fuzevpn-patches/FUZEVPN-LOCAL-CHANGES.md`.

The Flutter-derived template exception includes the Windows runner's
`flutter_window.*`, `win32_window.*`, `utils.*`, `main.cpp`, `resource.h`,
`Runner.rc`, Flutter-generated plugin registration files and template-derived
Flutter/CMake files. Preserve the BSD attribution when redistributing those
files. FuzeVPN's root licence does not remove the upstream BSD grant.

The WireGuardNT source repository uses GPLv2, while its official prebuilt DLLs
use a separate licence. FuzeVPN uses the official prebuilt binaries through the
permitted API; see the
[upstream licence explanation](https://git.zx2c4.com/wireguard-nt/about/).
Do not distribute the vendor DLL as a standalone download or present it as
MPL-licensed. Bundled redistributions must comply with its original licence.

## Binary releases and corresponding source

Keep [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), the runtime `licenses/`
directory, `openvpn-dco/` and `split-tunnel/` notices and Flutter's `NOTICES.Z`
with each package. OpenVPN's actual local source is included in
`licenses/OpenVPN3-corresponding-source.zip`. WireGuard Windows, DCO and split
tunnel driver source archives are included in the packages as described by
their notices.

Installer releases also provide `WiX-corresponding-source.zip` and
`WiX-MS-RL.txt`. The source archive includes the WiX modifications and build
recipe. Publish both alongside the installer assets; retain the copies inside
the MSI.

## Source tags of published releases

Not every published release has a source tag in this repository:

| Releases | Source in this repository |
| --- | --- |
| 1.0.6, 1.0.7, 1.0.8, 1.0.17, 1.0.23, 1.0.24, 1.3.1 | Tags `v1.0.6`, `v1.0.7`, `v1.0.8`, `v1.0.17`, `v1.0.23`, `v1.0.24`, `v1.3.1` |
| 1.0.16, 1.0.18 | No tag. Commits carrying these versions are in the history (`05a673b` for 1.0.16; both `98d1281` and `a641265` carry 1.0.18), but it has not been verified that they are exactly the sources of the published builds, so no tag is created after the fact for them. |
| 1.0.9 to 1.0.15 | No tag, and their sources are not in the repository history. |

Each package of every release, tagged or not, carries its own third-party
notices and the third-party corresponding sources it requires
(`licenses/OpenVPN3-corresponding-source.zip`, the WireGuard Windows, DCO and
split tunnel driver source archives, and `WiX-corresponding-source.zip` for
installers). If you
received an untagged release and need the FuzeVPN-authored source for it,
ask through the contact listed in [SECURITY.md](SECURITY.md); the maintainers
will provide what they hold. The nearest tagged sources are `v1.0.8` (before
1.0.9) and `v1.0.17` (after 1.0.16).

From the first release after 1.3.1 onwards, every published version, whether
distributed through GitHub releases, the in-app updater or a store, receives an
annotated tag `v<version>` on the exact commit it was built from. The tag is
pushed before the release assets are published, and published tags are never
moved or deleted. [Building signed releases](docs/releasing.md) includes this
step.

The signed 1.0.6 packages are distributed unchanged with the initial public
source release. Their existing third-party licences continue to apply.

## Names and artwork

The FuzeVPN name, logos and branding assets are reserved to FuzeVPN. They are
not granted under the source-code licence, and MPL-2.0 grants no trademark
rights. Modified builds must not imply that they are official FuzeVPN releases.
Use your own branding when distributing a fork under a different identity.
