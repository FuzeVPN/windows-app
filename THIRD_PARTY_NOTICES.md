# FuzeVPN Windows — third-party notices

Keep this file, the complete `licenses` directory, the `openvpn-dco` and
`split-tunnel` notices and Flutter's `data/flutter_assets/NOTICES.Z` with every
Windows distribution.
Individual source files retain their own copyright and license notices.

The public source repository applies MPL-2.0 to FuzeVPN-authored material only.
Third-party material retains its original licence; see `LICENSING.md` for the
source-repository scope and trademark policy. The signed 1.0.6 packages are
published unchanged with their existing notices and source archives.

| Component | Version/source | License and notice shipped |
|---|---|---|
| WireGuard Windows embeddable service | v1.1.1, f0605c3e3dcc5ff801e19158fd6255378b99e17c, built with Go 1.27.4; AMD64/ARM64 | MIT, `licenses/WireGuard-NOTICE.md`; Go/module BSD and LLVM runtime notices included |
| WireGuardNT | 1.1, original vendor-signed AMD64/ARM64 DLLs | WireGuardNT Prebuilt Binaries License, `licenses/WireGuardNT-LICENSE.txt` and `WIREGUARD_NOTICE.md` |
| AmneziaWG Windows tunnel and Go engine | `amneziawg-windows/v3` and `amneziawg-go/v3` at `v3.1.20260814`, built with Go 1.27.4 for AMD64 and ARM64 | MIT, with Go and linked module notices in `licenses/AmneziaWG-NOTICES.txt` |
| Xray-core | v26.11.9 (`676eaf66f8f0`) with Windows client changes, linked into `fuzevpn-amneziawg.exe` for Stealth mode | MPL-2.0, with linked module notices in `licenses/AmneziaWG-NOTICES.txt` |
| Wintun | 0.14.1, original vendor-signed AMD64/ARM64 DLLs | Wintun Prebuilt Binaries License, `licenses/Wintun-LICENSE.txt` and `licenses/Wintun-README.md`; upstream source is GPL-2.0 |
| OpenVPN 3 Core | 566cd3a5e9edaa835911468dc1e6c4cae2af143e (master merge of the signed release/3.11.8), FuzeVPN changes in `fuzevpn-patches/`, local build source | MPL-2.0 option, `licenses/OpenVPN3-MPL-2.0.txt` |
| OpenVPN DCO driver | 2.8.15, a9e9f5d546c2beebb07b29867e42692b6241eeb5; AMD64/ARM64 | MIT, `openvpn-dco/NOTICE.md` and `openvpn-dco/LICENSE.txt` |
| Mullvad split tunnel driver | 1.3.1.0, 81ada9f3ca1e0233f8cf41617d5aecc8c812089b; original AMD64/ARM64 binaries | MPL-2.0 (the GPL-3.0-or-later OR MPL-2.0 option selected), `split-tunnel/NOTICE.md` and `split-tunnel/LICENSE-MPL.txt` |
| OpenSSL | 3.5.10 | Apache-2.0, `licenses/openssl-copyright.txt` |
| Asio | 1.36.0 | Boost-1.0, `licenses/asio-copyright.txt` |
| fmt | 12.2.0#1 | MIT, `licenses/fmt-copyright.txt` |
| LZ4 | 1.10.0 | BSD-2-Clause library, `licenses/lz4-copyright.txt` |
| JsonCpp | 1.9.6 | MIT/public domain, `licenses/jsoncpp-copyright.txt` |
| xxHash | 0.8.3 | BSD-2-Clause library, `licenses/xxhash-copyright.txt` |
| TAP headers in the Core build | 9.21.2 | `licenses/tap-windows6-copyright.txt` |
| Flutter, Dart and Flutter packages | exact versions in the build lockfiles | `data/flutter_assets/NOTICES.Z` |
| Flutter-derived Windows templates | pinned Flutter source | BSD-3-Clause, `licenses/Flutter-BSD-3-Clause.txt` (shipped in the installer and portable packages) |
| Archivo font | bundled variable font | SIL OFL-1.1, `assets/fonts/Archivo-OFL.txt` |
| Country flag images | Flagpedia 160-pixel PNG set, https://flagcdn.com/w160.zip, downloaded 2026-11-12; 250 unmodified files | Public domain as stated by Flagpedia, attribution not required; see "Country flag images" below |
| Source-built WiX installer components | 7.0.1 with local build changes | MS-RL, `installer-licenses/WiX-MS-RL.txt` and `WiX-corresponding-source.zip`; companion release assets also supplied |
| Microsoft Visual C++ runtime | version from the selected MSVC compiler | Microsoft Visual Studio redistributable software terms |

## Xray-core source availability

The [upstream Xray-core source](https://github.com/XTLS/Xray-core/tree/676eaf66f8f0)
and the local changes are available under MPL-2.0. In the
[FuzeVPN Windows source repository](https://github.com/FuzeVPN/windows-app),
select the tag matching the package version (`v<version>`). The module version
and checksums are in `windows/amneziawg/go.mod` and `go.sum`.
`tools/build-amneziawg.ps1` applies `windows/amneziawg/xray-windows.patch` to
the upstream source. The patch increases the UDP queue capacity, closes
failed REALITY handshakes without sending follow-up web requests, ignores
environment overrides for `xray.*` settings, restricts the local UDP listener
to one sender, drops its oversized datagrams, leaves a UDP session as soon as
the entry has ended it and closes a replaced XHTTP connection as soon as it is
idle.

## OpenVPN 3 source availability

This distribution uses the Mozilla Public License 2.0 option for OpenVPN 3.
The **actual local Core source used to compile this release**, including its
license notices, modifications and build recipes, is supplied at no additional
charge in `licenses/OpenVPN3-corresponding-source.zip`, beside this notice.
Extract that archive with the standard Windows ZIP tools to obtain the source.
MPL-covered source remains available under MPL-2.0; the executable distribution
does not limit the rights granted by that license.

The upstream reference is [OpenVPN/openvpn3 at the pinned revision](https://github.com/OpenVPN/openvpn3/tree/566cd3a5e9edaa835911468dc1e6c4cae2af143e).
The FuzeVPN changes to that revision are the patch series in `fuzevpn-patches/`,
listed in `fuzevpn-patches/FUZEVPN-LOCAL-CHANGES.md`.
`licenses/OpenVPN3-version.txt` records the dependency pins. The archive contains
source rather than the precompiled vcpkg dependencies. Their individual license
texts are included separately above. Components used only by the build may be
listed conservatively even if their code is not linked into the executable.

The Core source archive also includes `FUZEVPN-LICENSING-CLARIFICATION.md`, which
records the upstream maintainers' clarification of four inherited GPLv3 header
notices missed during relicensing. Upstream fixed those four headers in commit
e54eb6688d68cd32d0d9f644434db82c789f9fb1 (shipped in 3.11.8), and they are
vendored unchanged. The earlier downstream correction, the original notices and
its patch provenance remain as historical evidence in
`fuzevpn-license-provenance/`. See
[OpenVPN/openvpn3 issue 445](https://github.com/OpenVPN/openvpn3/issues/445).

## miniz

The Windows portable updater statically includes only the low-level Deflate
inflater from miniz 3.1.2 (Rich Geldreich, RAD Game Tools and Valve Software).
The MIT license is supplied in `licenses/miniz-LICENSE.txt`. The ZIP path
policy, bounds, signature checks and directory transaction belong to FuzeVPN.
Upstream source: https://github.com/richgel999/miniz/tree/3.1.2
(commit 77d0dce8627735138c51770d1799a1ef48f2117d), unmodified except for the
local `miniz_export.h` stub for static linking.

## Country flag images

The 250 country flags in `data/flutter_assets/assets/flags` are the unmodified
160-pixel-wide PNG files published by Flagpedia in
https://flagcdn.com/w160.zip, downloaded on 2026-11-12 (archive SHA-256
`37b432035a82b551f83ca8b614d3bc19b68917213d552aa95728a2da39f0f850`). Flagpedia
states that its flag images are in the public domain, free for commercial use,
and that attribution is not required; they are based on Wikimedia Commons
vector files. The source repository records the archive and per-file digests
in `third_party/flags/`.

## WireGuard and DCO provenance

WireGuardNT is shipped under the exact prebuilt-binaries license included in
the official SDK archive. Its vendor DLLs are preserved and used through the
published WireGuard API. This license differs from the MIT license for the
WireGuard Windows embeddable service source.

The unmodified official WireGuard Windows v1.1.1 source is supplied in
`licenses/wireguard-windows-1.1.1-source.zip`. The full WireGuard, Go and LLVM
notices are retained in `WIREGUARD_NOTICE.md` and `licenses/WireGuard-NOTICE.md`.

The original OpenVPN DCO 2.8.15 source is supplied in
`openvpn-dco/source-2.8.15.zip`. Its SYS/CAT/INF files retain the original vendor
kernel-signing chain. Release 2.8.15 includes the CVE-2026-115402 fix from 2.8.14
and the CVE-2026-105390 fix from 2.8.13; see the vendor advisory linked in
`openvpn-dco/NOTICE.md`.

## Split tunnel driver provenance

The Mullvad split tunnel driver 1.3.1.0 is shipped unmodified in
`split-tunnel/1.3.1.0/`, with its original source in
`split-tunnel/source-1.3.1.0.zip`. Its SYS keeps the Mullvad VPN AB and
Microsoft Windows Hardware Compatibility Publisher signatures and its CAT the
Microsoft signature; FuzeVPN never re-signs them. It is available under
GPL-3.0-or-later OR MPL-2.0, and FuzeVPN uses it under MPL-2.0. The Mullvad
VPN application is not included.
