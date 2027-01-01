# FuzeVPN for Windows

[Français](README.fr.md) · [Releases](https://github.com/FuzeVPN/windows-app/releases) · [Website](https://fuzevpn.com)

FuzeVPN is a VPN client for Windows 10 and 11 on x64 and ARM64. The current
source supports WireGuard, AmneziaWG, OpenVPN and Stealth mode. Both the
installed and portable versions offer an interface in 70 languages. Connecting
to the FuzeVPN service requires a FuzeVPN account and an eligible subscription.
Publishing this client does not include the service backend.

The Windows packages include the VPN engines and required drivers. The interface
runs as a regular user; privileged network operations use a separate Windows
service or an elevated portable helper. Features include network protection,
automatic reconnection, server selection, device management and optional
diagnostic reports.

## Choosing a protocol

**Settings → Connection → VPN protocol** lists **Automatic** (the default),
**WireGuard**, **OpenVPN**, **AmneziaWG** where a server offers it, and
**Stealth**. Each choice shows a short description of what it brings.
Automatic tries direct WireGuard, then AmneziaWG, then Stealth. It stops at
the first working connection and keeps your selected server. OpenVPN
requires manual selection.

On the same network and server, Automatic tries the last working protocol
first for up to 24 hours. If that protocol stops working, the others follow
in their usual order. It starts with WireGuard again when you change
networks or servers. Selecting Stealth directly
tries only WireGuard over TCP, starting with the first entry supplied by
FuzeVPN each time. The client prepares both VPN profiles and the Stealth
entries while the API is reachable. They share one device slot. An
AmneziaWG profile ties the device to its server: when you change servers,
the client gives that profile back by itself and attaches a new one on the
destination when AmneziaWG is next needed.

## Downloads

Use the [GitHub Releases page](https://github.com/FuzeVPN/windows-app/releases)
for signed packages. Each release provides x64 and ARM64 installers (`.exe` and
`.msi`) and portable ZIP archives. Choose the architecture of your Windows
installation. Keep the portable folder intact, including its notices, licences
and driver files. Verify downloads against the checksums provided with the release.

Update an installed copy with the same type of package, `.exe` or `.msi`.
[Mixing them](docs/distribution.md#updates) can leave two FuzeVPN entries in the
list of installed apps.

> **Upgrading a portable copy from 1.4.4 or an unknown version?**
> Disconnect and quit, back up personal files outside the application folder,
> then extract the verified ZIP into a new, empty folder. Keep the old copy.
> Its updater can delete files before the new version starts.
> Follow the [first upgrade instructions](docs/distribution.md#first-upgrade-from-an-earlier-portable-helper).

## Windows versions

[FuzeVPN 1.5.3](https://github.com/FuzeVPN/windows-app/releases/tag/v1.5.3)
opens its window faster and corrects defects found by a full review of 1.5.2.
Check the
[latest release](https://github.com/FuzeVPN/windows-app/releases/latest)
for signed packages. This repository contains **1.5.4** in development.
See the [support policy](SECURITY.md#supported-versions).

### Changes introduced in 1.4.6

The client preserves the selected location when the server list is temporarily
unavailable. Signing back in to view the account no longer starts a VPN
connection. Changing protocol cancels a pending retry. Portable updates
started by 1.4.6 retain the entire previous folder until you remove it.

### 1.5.4 source

The next version corrects a server change made with OpenVPN: the client no
longer refuses OpenVPN on the new server, or on the current one when the change
cannot be completed. AmneziaWG chosen by hand also connects without the account
service on a server that began to offer it after this PC was added.

### Version 1.5.3

This version opens its window faster. Disconnect works as soon as the state
of the VPN is read, and so does Quick connect in most cases. It also corrects a
case where, after an outage, signing in was refused until FuzeVPN was quit.

### Version 1.5.2

This version corrects the defects found by a full review of 1.5.1: the
kill switch and reconnection, several Windows accounts on one PC, captive
portals, double clicks, keyboard and screen reader use, and the installer.

### Version 1.5.1

The current source also includes domain-based split tunnelling for WireGuard
and OpenVPN, the exclusion of chosen applications from the VPN (installed
version, through the signed Mullvad split tunnel driver), and an **IPv4 only**
setting for all Windows VPN modes.
On a location offering AmneziaWG, the client can switch between AmneziaWG and
WireGuard on the same device without using another device slot. See
[network protection](docs/network-protection-recovery.md) and
[AmneziaWG qualification](docs/development.md#amneziawg-windows-qualification).

Version 1.0.6 was the initial public source snapshot; its original signed
packages are published unchanged. Not every published version has a source
tag; [LICENSING.md](LICENSING.md) lists them. Third-party corresponding
sources and licences are included in each package or provided as companion
release assets. ARM64 packages are compiled and checked for architecture and
signatures; CI runs the native tests on an ARM64 runner, but no release
claims validation on a physical ARM64 device.

## Development

Flutter 3.47.9 and Dart 3.13.7 are the pinned SDK versions. On an x64 Windows build host, install
Git and Visual Studio 2026 with C++ tools and a Windows SDK. Add the ARM64 C++
tools for ARM64 builds. WiX installer builds additionally require .NET 10.
The build scripts cross-compile ARM64 packages from the x64 host.

```powershell
.\tools\bootstrap-windows.ps1 -Architecture x64
.\tools\build-windows-multiarch.ps1 -Architecture x64 -DevTest
```

The bootstrap downloads pinned public dependencies and verifies them. A local
development build does not require a production signing certificate. See
[development](docs/development.md) for both architectures, offline reuse and
test commands, and [distribution](docs/distribution.md) for package policies.

## Documentation

| Guide | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Flutter, native processes, storage and network protection |
| [Network protection](docs/network-protection-recovery.md) (French) | Kill switch, forwarded traffic, split tunnelling, shared PCs and recovery |
| [Server authorization](docs/server-authorization.md) (French) | Checks made by the Windows service and the signed-configuration contract for the backend |
| [Development](docs/development.md) | Prerequisites, bootstrap, builds and tests |
| [Distribution](docs/distribution.md) | Installed and portable packages, signatures and updates |
| [Signed releases](docs/releasing.md) | Complete x64/ARM64 production build, signing and package verification |
| [Diagnostics](docs/diagnostics.md) | Local traces, consent and safe bug reports |
| [Localization](docs/localization.md) | Catalogs, generation and translation checks |
| [Licensing](LICENSING.md) | MPL-2.0 scope, third-party licences, source tags and trademarks |

Contributions are welcome; read [CONTRIBUTING.md](CONTRIBUTING.md) first.
Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

FuzeVPN-authored source code is available under the
[Mozilla Public License 2.0](LICENSE). Third-party source, Flutter-derived
templates, fonts and runtime binaries retain their respective licences; see
[LICENSING.md](LICENSING.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
In particular, the original WireGuardNT prebuilt DLL is distributed under its
vendor's Prebuilt Binaries License and is not relicensed under MPL-2.0.

The FuzeVPN name and logos are trademarks. The source licence does not grant
trademark rights or imply endorsement of modified builds.
