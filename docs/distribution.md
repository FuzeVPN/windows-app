# Distribution

FuzeVPN supports installed and portable Windows distributions for x64 and ARM64.
See [building signed releases](releasing.md) for the complete production procedure.
Each release provides one EXE, one MSI and one portable ZIP per architecture.
The supported line is 1.3.x ([SECURITY.md](../SECURITY.md)). Releases from the
first version after 1.3.1 onwards are built from an annotated source tag
`v<version>`; [LICENSING.md](../LICENSING.md) lists the earlier releases that
have no tag. The initial 1.0.6 source snapshot and its original signed
packages remain available separately.

## Package behaviour

The EXE bootstrapper wraps the MSI installation and uses source-built WiX Burn
components. Installed mode registers the privileged service and uses the
installation's protected files. Portable mode keeps its runtime together in
the extracted application folder and uses an elevated helper when required.
Extract the complete portable ZIP before launching the app.

Build scripts expose development and production distribution policies.
`-DevTest` is for local unsigned validation. Production packages require an
appropriate code-signing certificate, timestamped signatures and package
verification. Certificates and signing credentials are not supplied by this
repository or used by public CI. A locally rebuilt binary will not reproduce
the publisher's signatures or the byte-for-byte checksum of a signed release.

Each DevTest installer build has its own MSI ProductCode. On a test machine,
the EXE and `msiexec /i <DevTest.msi>` can replace a compatible install at the
same public version. Use `/i` without `REINSTALL` or `REINSTALLMODE` for this
upgrade. To return to a signed installer of the same version, uninstall the
DevTest package first, then install the signed package. Full uninstall removes
the machine data listed below.

## Release contents

Keep all six packages and their checksum files. Installer releases must also
provide `WiX-corresponding-source.zip` and `WiX-MS-RL.txt`. Every runtime package
must retain the notices, licences, driver files and source archives required
by [LICENSING.md](../LICENSING.md) and
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

Push the annotated release tag before publishing the packages; published
tags are never moved or deleted. Verify architecture, signatures, checksums and package
contents before uploading. Native ARM64 execution requires an ARM64 Windows
machine; cross-compilation and signature checks do not replace that validation.

## Updates

Update discovery is separated from installation. Metadata is validated for its
version, architecture, distribution mode, HTTPS URL, digest and publisher.
Installed automatic updates support the signed EXE installer. A newer valid
MSI-only update requires manual installation; an older or equal MSI is not an
available update. Portable updates use the matching ZIP archive.

The publisher of an update must match the running FuzeVPN binaries: the
signer's subject name, the public key of its root (which must be a machine
root) and the Artifact Signing identity-validation EKU, not the subject name
alone. The revocation status of installer packages and portable executables
must be known; when it cannot be checked (offline, no reachable CRL), nothing
is installed and the update is retried later.

Before starting the installer, the integrated updater disconnects the VPN and
lifts the kill switch; its confirmation dialog says that traffic goes without
VPN protection until the next connection. If the update is abandoned, the
automatic reconnection it suspended is restored. An installer started
manually keeps the protection while files are replaced.

Prepared updates are checked again before handoff. Do not bypass validation,
edit a signed artifact after checksums are generated, or serve an installer
manifest for a portable package. Portable replacement requires a filesystem
with persistent access-control lists, such as NTFS or ReFS; on other supported
storage, close the app and replace the extracted folder manually.

After a successful portable update, the helper deletes the
`.FuzeVPN-backup-<nonce>` copy of the previous version (by handle, without
following links); the copy is kept only when the update fails.

A full uninstall removes the service, `%ProgramData%\FuzeVPN`,
`%ProgramData%\FuzeVPN-Updates`, `%ProgramFiles%\FuzeVPN Runtime` when they
are trusted and not in use, and the ovpn-dco adapters FuzeVPN created. It
deletes unused ovpn-dco driver packages when no other OpenVPN product is
registered, and otherwise only vulnerable ones (older than 2.8.14) that have a
safe replacement. It returns 3010 when the driver removal needs a restart. Portable copies are user folders and are not
touched.

Public release publication and the live update API are separate actions.
Uploading files to GitHub does not change the hosted update service.

## Microsoft Store MSI parameters

The Store MSI silent installation field uses `/quiet /norestart`. The EXE
bootstrapper's `/install` switch must not be copied into that field. Run
`tools/check-windows-store-manifest.ps1` after a catalogue update; it inspects
the live manifest without installing anything. See the
[Windows qualification fixes](windows-qa-fixes.md) for the confirmed 1.0.8
catalogue problem and the separate startup recovery retest.
