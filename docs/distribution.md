# Distribution

FuzeVPN supports installed and portable Windows distributions for x64 and ARM64.
See [building signed releases](releasing.md) for the complete production procedure.
Each release provides one EXE, one MSI and one portable ZIP per architecture.
Check [supported versions](../SECURITY.md#supported-versions) for the release
policy. Releases after 1.3.1 are built from an annotated source tag
`v<version>`. [LICENSING.md](../LICENSING.md) lists the earlier releases that
have no tag. The initial 1.0.6 source snapshot and its original signed
packages remain available separately.

## Package behaviour

The EXE bootstrapper wraps the MSI installation and uses source-built WiX Burn
components. Installed mode registers the privileged service and uses the
installation's protected files. Portable mode keeps its runtime together in
the extracted application folder and uses an elevated helper when required.
Extract the complete portable ZIP before launching the app.
Excluding applications from the VPN requires the installed mode: the
portable mode never loads the split tunnel driver.

The first connection of a portable build takes longer than later ones. The
elevated helper verifies the runtime files against the manifest embedded in
its own image, copies them to an administrator-only cache named after the
version and the manifest hash under `%ProgramFiles%\FuzeVPN Runtime`, and
verifies the copy before the engine starts from it. Later launches of the
same build only verify the existing cache. The copy writes each file out and
flushes the device once, on the last file, before the rename that publishes
the cache. If interrupted, the copy leaves an unreferenced temporary folder.
Only a complete cache becomes available to the engine.

Build scripts expose development and production distribution policies.
`-DevTest` is for local unsigned validation. Production packages require an
appropriate code-signing certificate, timestamped signatures and package
verification. Certificates and signing credentials are not supplied by this
repository or used by public CI. A locally rebuilt binary will not reproduce
the publisher's signatures or the byte-for-byte checksum of a signed release.

Each DevTest installer build has its own MSI ProductCode. On a test machine,
the EXE and `msiexec /i <DevTest.msi>` can replace a compatible install at the
same public version. Use `/i` without `REINSTALL` or `REINSTALLMODE` for this
upgrade. Burn supplies its own file replacement mode to the MSI. For DevTest
upgrades the MSI restores `amus` before file costing, so a rebuilt executable
replaces the previous one even when their versions match. The production MSI
does not contain this action. To return to a signed installer of the same version, uninstall the
DevTest package first, then install the signed package. Full uninstall removes
the machine data listed below.

## Release contents

Keep all six packages and their checksum files. Installer releases must also
provide `WiX-corresponding-source.zip` and `WiX-MS-RL.txt`. Every runtime package
must retain the notices, licences, driver files and source archives required
by [LICENSING.md](../LICENSING.md) and
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

Before tagging, verify the packages and [test the signed Windows client on
existing FuzeVPN servers](releasing.md#test-the-signed-client-on-existing-fuzevpn-servers).
Push the annotated release tag before publishing the packages. Never move or
delete published tags. Verify architecture, signatures, checksums and package
contents before uploading. Native ARM64 execution requires an ARM64 Windows
machine. Cross-compilation and signature checks do not replace that validation.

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

### First upgrade from an earlier portable helper

The helper in the **running** copy performs the replacement. In particular,
the original 1.4.4 source at `927decc` deletes the old directory after a
successful launch. Shipping a new helper inside the incoming ZIP cannot
change that first replacement. Use a manual transition for copies running
that behavior or when the helper version is unknown. Use the same procedure
on FAT and exFAT.

1. Disconnect, quit the old copy and wait for cleanup to finish. Copy any
   added or edited files to a separate location outside the application tree.
2. Verify the complete ZIP for your Windows architecture and extract it to
   a new empty directory. Keep the old directory in place.
3. Launch the new copy, confirm that it opens and that your preferences are
   available. Check the saved files before retiring the old directory.

For release qualification, perform those steps with an old copy containing
a text file, a nested personal directory and an edited file. Check their
contents in the original folder. Announce the manual transition before
offering portable updates to affected builds. If the update service cannot
distinguish old helpers, hold the portable feed for those clients until
the manual migration path is in place.

### Subsequent portable updates

Starting with 1.4.6, the running helper keeps the entire previous directory
as a sibling named
`.FuzeVPN-backup-<nonce>`, including additions and edits. It can take as much
disk space as the previous copy. Review and remove old backups manually when
you no longer need them. Cleanup of inactive temporary helpers and leftover
ZIP downloads runs separately at the next update after 48 hours.

If the frontend refuses to quit or is still open after 90 seconds, the helper
abandons the candidate and the frontend can retry. After replacement the new
frontend acknowledges its first rendered frame. If it exits before then, the
helper attempts to restore and relaunch the previous copy. If the new process
is still running without confirmation after 90 seconds, the helper reports
the failure and leaves both folders intact. Close the app before restoring
the backup manually.

### Installed application maintenance

Setup asks the application in the target directory to exit before replacing
its files. Launching it during that wait exits immediately. After an
interrupted installation the window can still open for diagnostics, while
the VPN remains unavailable. Running a repair starts a new transaction and
asks the window to close again.

A full uninstall removes the service, `%ProgramData%\FuzeVPN`,
`%ProgramData%\FuzeVPN-Updates`, `%ProgramFiles%\FuzeVPN Runtime` when they
are trusted and not in use, and the ovpn-dco adapters FuzeVPN created. It
deletes unused ovpn-dco driver packages when no other OpenVPN product is
registered, and otherwise only vulnerable ones (older than 2.8.14) that have a
safe replacement. It also resets and unloads the split tunnel driver
FuzeVPN loaded and deletes its `FuzeVPNSplitTunnel` service; a driver that
cannot be reset stays loaded until Windows restarts, which removes the
service. A split tunnel driver installed by another product is left alone.
Installation, upgrade, repair and removal report code 3010 when a driver
needs Windows to restart. OpenVPN remains unavailable while
its driver restart is pending. A successful full uninstall also removes
the invoking user's FuzeVPN startup command if it still points at the removed
executable. Other accounts, portable copies and changed commands are left
alone. Upgrades and repairs preserve the startup preference.

Public release publication and the live update API are separate actions.
Uploading files to GitHub does not change the hosted update service.

## Microsoft Store MSI parameters

The Store MSI silent installation field uses `/quiet /norestart`. The EXE
bootstrapper's `/install` switch must not be copied into that field. Run
`tools/check-windows-store-manifest.ps1` after a catalogue update; it inspects
the live manifest without installing anything.
