# OpenVPN DCO for Windows runtime notice

FuzeVPN packages the original vendor-signed OpenVPN Data Channel Offload
driver 2.8.15 for Windows 10 and Windows 11, on AMD64 and ARM64.
The driver is staged by FuzeVPN; the OpenVPN desktop client is not included.

Source: https://github.com/OpenVPN/ovpn-dco-win
Release: 2.8.15, published 2026-11-12
Source commit: a9e9f5d546c2beebb07b29867e42692b6241eeb5
Source archive: source-2.8.15.zip
Architectures: amd64 (PE 0x8664), arm64 (PE 0xAA64)
Variants: win10, win11
Driver/catalog publisher: Microsoft Windows Hardware Compatibility Publisher

Release 2.8.14 fixes CVE-2026-115402 (GHSA-h484-rm8p-m8mw), a race in the
asynchronous TCP connect path allowing a local user with access to the
driver's device to bug-check the host. Releases 0.6.5 through 2.8.13 are
affected. Release 2.8.15 fixes a 2.8.14 regression that stopped the data
channel after resume from hibernation. Both retain the CVE-2026-105390
(GHSA-gwf4-3mjv-q2c9) fix from 2.8.13 and the CVE-2026-82325 fix from 2.8.7.
Security advisory: https://github.com/OpenVPN/ovpn-dco-win/security/advisories/GHSA-h484-rm8p-m8mw
Release notes: https://github.com/OpenVPN/ovpn-dco-win/releases/tag/2.8.15

The AMD64 and ARM64 ZIP SHA-256 digests were verified against the official
GitHub release asset metadata. See download-provenance.json. The source ZIP
comes from the official commit archive of the 2.8.15 tag; its locally computed
SHA-256 is recorded in source-provenance.json.

The SYS and CAT retain their original Microsoft kernel signatures. Each SYS
and INF was verified against its corresponding signed CAT using the Windows
SDK SignTool kernel policy. Vendor binaries must not be re-signed with the
FuzeVPN user-mode certificate. See vendor-signature-provenance.json.

The original MIT license from the source archive's COPYRIGHT.MIT is retained
in LICENSE.txt.
