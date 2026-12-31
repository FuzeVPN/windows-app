# Security policy

## Reporting a vulnerability

Private vulnerability reporting is enabled for this repository. Report
vulnerabilities through
[GitHub's private vulnerability report](https://github.com/FuzeVPN/windows-app/security/advisories/new)
(the **Security** tab, then **Report a vulnerability**). The report is visible
only to the maintainers and to you. Do not disclose credentials, a working
exploit or vulnerability details in a public issue, discussion or pull request.

If you cannot use GitHub, use the
[official FuzeVPN website](https://fuzevpn.com) to find the current support
contact and ask for a secure reporting channel before sending sensitive
material.

Include the app version, Windows version and architecture, distribution type
(installed or portable), a concise description, reproducible steps using a
test account, and the expected security impact. Redact tokens, keys, account
identifiers, IP addresses and any personal data. Maintainers may ask for a
minimal synthetic reproduction.

## Supported versions

| Version | Status as of 31 December 2026 |
| --- | --- |
| 1.5.3 | In development. No official release yet. |
| [1.5.2](https://github.com/FuzeVPN/windows-app/releases/tag/v1.5.2) | Current release. Use this version for reproduction. |
| 1.5.0 | Development builds only. |
| Earlier releases, including 1.5.1 | Superseded. No separate backport commitment is documented here. |

Install the [latest signed release](https://github.com/FuzeVPN/windows-app/releases/latest)
or use the in-app updater before checking whether a problem still occurs.
Track security fixes in the release notes. The version in `pubspec.yaml`
identifies the source tree. Development builds and forks are unsupported.

Versions 1.0.6 to 1.0.8 installed the OpenVPN DCO driver 2.8.7, which a local
user can use to freeze the machine (CVE-2026-105390). Versions 1.0.17 to 1.3.1
installed the driver 2.8.13. Both drivers let a local user crash the machine
(CVE-2026-115402, fixed in driver 2.8.14). The driver was installed by the
first OpenVPN connection and stays on the machine. Installing a supported
release replaces an outdated FuzeVPN-installed driver during installation and
again when the service starts, without waiting for an OpenVPN connection.

## Scope

This repository contains the Windows client, native helpers and packaging
sources. The hosted FuzeVPN backend, the VPN servers and third-party VPN
implementations are maintained separately. If a finding concerns an upstream
component, identify that component and its version so that it can be routed
to the appropriate maintainers.

Fixed vulnerabilities are described in the release notes. This policy does
not promise a fixed response time.
