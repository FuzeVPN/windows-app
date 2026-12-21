# Mullvad split tunnel driver runtime notice

FuzeVPN packages the original, unmodified Mullvad split tunnel driver
1.3.1.0 (`mullvad-split-tunnel.sys`) for AMD64 and ARM64. It excludes the
applications the user lists from the VPN tunnel. FuzeVPN loads it on demand
as its own kernel service (`FuzeVPNSplitTunnel`); the Mullvad VPN
application is not included.

Source: https://github.com/mullvad/win-split-tunnel
Release: v1.3.1.0, 2026-12-02
Source commit: 81ada9f3ca1e0233f8cf41617d5aecc8c812089b
Source archive: source-1.3.1.0.zip
Binaries: https://github.com/mullvad/mullvadvpn-app-binaries
Binaries commit: 123905c561566a4da4610a1e04f2380fe55c5afa
Architectures: amd64 (PE 0x8664), arm64 (PE 0xAA64)
Driver/catalog publisher: Microsoft Windows Hardware Compatibility Publisher

Licence: the driver is available under GPL-3.0-or-later OR MPL-2.0.
FuzeVPN uses it under the Mozilla Public License 2.0, whose text is
retained in LICENSE-MPL.txt. The corresponding source is source-1.3.1.0.zip.

Each file was downloaded from the binaries commit above and its Git blob
identifier was checked against the repository tree. See
download-provenance.json. The source ZIP comes from the official commit
archive of the v1.3.1.0 tag; its locally computed SHA-256 is recorded in
source-provenance.json.

The SYS carries two embedded signatures: Mullvad VPN AB (primary) and
Microsoft Windows Hardware Compatibility Publisher (attestation). The CAT is
signed by Microsoft Windows Hardware Compatibility Publisher, and each SYS and
INF was verified against its signed CAT with the Windows SDK SignTool kernel
policy. Vendor binaries must not be re-signed with the FuzeVPN user-mode
certificate. See vendor-signature-provenance.json. FuzeVPN's service loads
the SYS only when its SHA-256 equals the digest compiled into the service.
