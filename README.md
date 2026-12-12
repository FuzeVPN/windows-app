# FuzeVPN for Windows

[Français](README.fr.md) · [Releases](https://github.com/FuzeVPN/windows-app/releases) · [Website](https://fuzevpn.com)

FuzeVPN is a Windows VPN client built with Flutter and native C++. It supports
Windows 10 and 11 on x64 and ARM64, with WireGuard and OpenVPN, installed and
portable versions, and an interface translated into 70 languages. Connecting
to the FuzeVPN service requires a FuzeVPN account and an eligible subscription.
Publishing this client does not include the service backend.

The Windows packages include the VPN engines and required drivers. The interface
runs as a regular user; privileged network operations use a separate Windows
service or an elevated portable helper. Features include network protection,
automatic reconnection, server selection, device management and optional
diagnostic reports.

## Downloads

Use the [GitHub Releases page](https://github.com/FuzeVPN/windows-app/releases)
for signed packages. Each release provides x64 and ARM64 installers (`.exe` and
`.msi`) and portable ZIP archives. Choose the architecture of your Windows
installation. Keep the portable folder intact, including its notices, licences
and driver files. Verify downloads against the checksums provided with the release.

The supported release line is 1.3.x (see [SECURITY.md](SECURITY.md)). It adds
IP-based split tunnelling, the account's DNS ad blocker, traffic volume while
connected, location filters, browser account sign-in and complete diagnostics
to the features above. The source tree after 1.3.1 also contains the
remediation of the 1.3.1 security review: kill-switch coverage of forwarded
traffic (WSL2, Hyper-V, connection sharing), tunnel confinement without the
kill switch, server checks in the Windows service, shared-PC release and
updated dependencies. See
[the remediation status](docs/audit-1.3.1-remediation.md).

The current source also includes domain-based split tunnelling for WireGuard
and OpenVPN, and an **IPv4 only** setting for all three Windows VPN protocols.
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
| [1.3.1 audit remediation](docs/audit-1.3.1-remediation.md) (French) | Status of every finding of the 1.3.1 security review |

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
