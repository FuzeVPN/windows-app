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
Its folder must be directly on a local disk. The interface pins every parent
folder before it asks for elevation, and refuses one that leads elsewhere: a
network drive, a SUBST drive, a junction or a mount point. The connection then
fails with `portable_folder_unsupported` (Windows error 4395 in the log), and
the message asks to move the folder. Started from a `\\server\share` path, the
app does not recognize its edition at all and its commands fail with
`runtime_detection_failed` or `broker_unavailable`: the message is then the
same, because the interface looks at its own path.
Every other refusal of the elevated helper reaches the interface with its own
Windows error: `portable_file_unavailable` when a file of the folder is
missing, blocked by an antivirus or does not match the others,
`installed_copy_active` when the installed copy uses the VPN or keeps its kill
switch, `runtime_owned_by_another_user` when a portable copy runs in another
Windows session or the installed service keeps the VPN for another Windows
account, and `broker_busy` when the previous helper or the installed
service has not finished starting or stopping (the driver check of its start
included), after waiting up to five seconds for that helper. An unreadable
journal of the service handed over to a portable copy, in
`%ProgramFiles%\FuzeVPN Runtime`, is not a file of the portable folder: it
gives `broker_unavailable` with Windows error 1358.
A first installation never mixes its files with others. When the requested
folder already holds something else, as `C:\Program Files` does, setup installs
in a `FuzeVPN` folder inside it. A new, empty or FuzeVPN folder is used as is.
The folder must be on a fixed local NTFS or ReFS disk, below a folder that
exists. The service runs from it with system rights, so ordinary accounts must
not be able to write to the folder, or to its parent when it is new, nor to
delete, replace or own the folders above. The default rights of a second disk
usually let every user do so: setup then refuses `D:\Applications\FuzeVPN`,
before it replaces anything, until an administrator restricts these folders.
Excluding applications from the VPN requires the installed mode: the
portable mode never loads the split tunnel driver.

The first connection of a portable build takes longer than later ones. The
elevated helper verifies the runtime files against the manifest embedded in
its own image, copies them to an administrator-only cache named after the
version and the manifest hash under `%ProgramFiles%\FuzeVPN Runtime`, and
verifies the copy before the engine starts from it. Later launches of the
same build only verify the existing cache. The copy writes each file out and
flushes the device once, on the last file, before the rename that publishes
the cache. A copy that fails removes its temporary folder. If interrupted, it
leaves that unreferenced folder, which the next preparation of a build that is
not cached yet removes. A file of the copy that an antivirus is still reading
delays the rename, for up to five seconds.
Only a complete cache becomes available to the engine.
If a later check finds a cache file missing or changed, for example after an
antivirus quarantine, the helper renames that cache aside, copies it again and
removes the old one. A file another program is holding is waited for, for up
to five seconds, then reported; the cache is left in place.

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

An upgrade replaces every installed file, in production and DevTest packages.
By default Windows Installer keeps a file whose version is higher than the
packaged one, so OpenSSL stayed at 3.6.5 on machines upgraded from FuzeVPN
1.3.1 or earlier although the package contained 3.5.10. The MSI sets
`REINSTALLMODE=amus` before file costing whenever it replaces an earlier
FuzeVPN, because Burn supplies its own mode on the command line. A repair
keeps the mode it was started with.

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
is installed. The app does not retry by itself: once online, the user starts
the update again from the update panel.

A download that has started survives a short loss of the network: the updater
asks for the missing part again, and gives up after one minute without any
data, or thirty minutes in all. The digest covers the whole file.

Quitting FuzeVPN cancels an update that is being downloaded or verified. The
window closes at once and FuzeVPN can be opened again; its process stays up to
ten seconds more to remove the files.

The package is kept under `%LOCALAPPDATA%\FuzeVPN-Updates`, whose parent folders
are locked meanwhile. A profile moved to another disk with a junction is used
at its real path. When Windows has no other path for it (a volume mounted in a
folder), the update stops before the download and the interface offers the
website instead.

Before starting the installer, the integrated updater disconnects the VPN and
lifts the kill switch; its confirmation dialog says that traffic goes without
VPN protection until the next connection. If the update is abandoned, the
automatic reconnection it suspended is restored. An installer started
manually keeps the protection while files are replaced.

Update an installation by hand with the type of package that created it: the
EXE over the EXE, the MSI over the MSI. The Microsoft Store uses the MSI. The
EXE adds its own entry to the installed apps and hides the MSI's. An MSI run
directly over it updates the application but does not know that entry, so
Windows lists FuzeVPN twice, with the old and the new version. Removing the
old entry leaves the application installed; removing the new one uninstalls
it. The next EXE update clears the old entry. Going from the MSI to the EXE
leaves a single entry.

Prepared updates are checked again before handoff. Do not bypass validation,
edit a signed artifact after checksums are generated, or serve an installer
manifest for a portable package. Portable replacement requires a filesystem
with persistent access-control lists, such as NTFS or ReFS; on other supported
storage, close the app and replace the extracted folder manually. The same
applies, and is announced before the download, to a copy started as
administrator, which the helper refuses, and to a folder that is too deep: the
new files are prepared beside it in `.FuzeVPN-update-<nonce>`, and Windows
limits a path to 259 characters. The path of the parent folder can have 145.
`tools/build-windows-portable.ps1` refuses an archive that holds a path longer
than the 64 characters this leaves.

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
you no longer need them. Cleanup of inactive temporary helpers, leftover ZIP
downloads and what an interrupted update had extracted from them runs
separately at the next update after 48 hours.

If Windows stops while an update is being prepared, a `.FuzeVPN-update-<nonce>`
folder stays beside the application. A later update of the same copy removes it
after one hour, unless FuzeVPN was started from it: that start gives it the
access rights described below, and it is then an ordinary copy. While no update
is running, it can also be removed manually.

The new directory receives the access rights of the one it replaces, and its
files inherit them, so other accounts that used the copy still can. Helpers up
to 1.5.1 left it reserved to the account that updated. The frontend repairs
such a directory the first time it starts from it: it takes the rights of the
backup, or those of the parent folder when no backup is left.

If the frontend refuses to quit or is still open after 90 seconds, the helper
abandons the candidate and the frontend can retry. After replacement the new
frontend acknowledges its first rendered frame. If it exits before then, the
helper attempts to restore and relaunch the previous copy. If the new process
is still running without confirmation after 90 seconds, the helper reports
the failure and leaves both folders intact. Close the app before restoring
the backup manually.

The elevated runtime runs from the folder to replace, and leaves it a little
after the window: the engine closes the VPN first. The helper waits for it for
up to one minute, then reports `update_portable_replace_failed`.

The replacement renames two folders one after the other. If the PC loses power
or restarts in between, the application folder is missing, and nothing puts it
back at the next start. Nothing is lost: beside its former place are the
previous copy, `.FuzeVPN-backup-<nonce>`, and the new one,
`.FuzeVPN-update-<nonce>`. To recover:

1. Rename the most recent `.FuzeVPN-backup-<nonce>` to the former name of the
   folder, usually `FuzeVPN`. Shortcuts and the startup setting work again,
   since they use that path.
2. Start FuzeVPN from it. If a kill switch still blocks the network, choose
   **Disconnect**.
3. Delete the `.FuzeVPN-update-<nonce>` folder with the same identifier, then
   run the update again.

### Installed application maintenance

Setup asks the application in the target directory to exit before replacing
its files. Until setup ends, launching it exits immediately. After an
interrupted installation the window can still open for diagnostics, while
the VPN remains unavailable. Running a repair, or installing an update from
the window, starts a new transaction and asks the window to close again. The
window refuses to install an update only while Windows Installer is working
(its `_MSIExecute` mutex exists).

Quit every portable copy before installing, upgrading or repairing FuzeVPN,
from its notification area icon if its window is closed. A portable copy that
has connected once keeps the VPN engine until it quits, even while
disconnected. Setup does not stop it: it ends without replacing any file and
asks for FuzeVPN to be quit.

Installing, upgrading, repairing and uninstalling need the Windows service
**Base Filtering Engine** (`BFE`), because the VPN protection depends on it. If
it does not answer, setup changes nothing and names it. Set it back to
automatic start if a tool disabled it, restart Windows, then run setup again.

Setup asks the FuzeVPN service to stop and waits up to two minutes, also when
that service is still starting. If it could not stop properly, setup goes on
only when no tunnel, adapter, filter or DNS rule of a VPN remains.

Every object in the installation folder must be protected: owned by
Administrators, SYSTEM or TrustedInstaller, and modifiable by them only. A file
**moved** into the folder keeps the owner and the rights it had. Setup then
stops before changing anything and names it. If it does not come from FuzeVPN,
move it out of the folder. Otherwise protect it again from an elevated
PowerShell, then run setup once more. For the whole folder, once you know what
it contains:

```powershell
takeown.exe /F "C:\Program Files\FuzeVPN" /A /R
icacls.exe "C:\Program Files\FuzeVPN" /reset /T
```

The named object can also be a parent folder, such as `D:\Apps`. Make the
Administrators group its owner, and let no other account delete it, delete what
it contains, or change its permissions or owner.

Uninstalling checks only the folder, its parents, FuzeVPN's own directories,
its programs and every library beside them. Other files do not block it, and
stay in place.

Setup never installs an older version over a newer one. It compares the
version of the installed application or, when that file is damaged, the version
registered with Windows Installer. A repair can therefore replace it.

A full uninstall removes the service, its Windows Firewall rule
`FuzeVPN AmneziaWG` if one was left behind, `%ProgramData%\FuzeVPN`,
`%ProgramData%\FuzeVPN-Updates`, `%ProgramFiles%\FuzeVPN Runtime` when they
are trusted and not in use, and the ovpn-dco adapters FuzeVPN marked as its
own. An adapter without that mark is kept with its driver: it belongs to
another VPN, whatever its name, or to FuzeVPN 1.3.1 or earlier, which did not
mark its adapter. The driver packages FuzeVPN's adapters used are deleted when
no ovpn-dco adapter remains and no other OpenVPN product is registered, except
one newer than the package FuzeVPN ships: another product installed it. Other
ovpn-dco packages stay, except vulnerable ones (older than 2.8.14) that have a
safe replacement. It also resets and unloads the split tunnel driver
FuzeVPN loaded and deletes its `FuzeVPNSplitTunnel` service; a driver that
cannot be reset stays loaded until Windows restarts, which removes the
service. A split tunnel driver installed by another product is left alone.
DNS rules left by a FuzeVPN engine that ended abruptly are removed too.
The stopped `WireGuardTunnel$FuzeVPN` service is deleted when it points to a
folder removed here. The WireGuardNT and Wintun drivers stay in the Windows
driver store, because other VPN applications can share them; they do nothing
until one of these applications connects.
Installation, upgrade, repair and removal report code 3010 when a driver
needs Windows to restart; see [unattended
installation](#unattended-installation) for the EXE. OpenVPN remains
unavailable while its driver restart is pending. A successful full uninstall
also removes the invoking user's FuzeVPN startup command if it still points at
the removed executable. Other accounts, portable copies and changed commands are
left alone. Upgrades and repairs preserve the startup preference.
They keep the desktop shortcut only while it exists: a shortcut the user
deleted is not created again unless setup is asked for it.

Uninstalling does not touch the data of each Windows account in
`%LOCALAPPDATA%\FuzeVPN`: the session and VPN identity, encrypted for that
account, the settings and the logs. A new installation finds them again. The
computer also stays in the FuzeVPN account. To remove it, choose **Sign out and
forget this device** in the application before uninstalling, then delete the
folder. The maintenance page of the EXE gives this advice; the MSI has no page
of its own.
Windows has its own switch for startup apps (Settings, Task Manager). FuzeVPN
never changes it: when it blocks the launch, the settings page says so and
opens the matching page of the Windows settings.
An account has a single startup command, shared by the installed copy and the
portable ones. When it starts another copy, the settings page says so; turning
the option on there makes the current copy start instead.

Public release publication and the live update API are separate actions.
Uploading files to GitHub does not change the hosted update service.

## Unattended installation

Run the EXE with `/quiet /norestart`, for an installation, an update, `/repair`
or `/uninstall`. Without `/norestart`, `/quiet` and `/passive` let the EXE
restart Windows on its own, without asking, as soon as a driver needs it.
With it, the EXE returns 3010 and leaves the restart to you. The MSI never
restarts Windows itself: `msiexec /i <package.msi> /quiet /norestart` also
returns 3010.

## Microsoft Store MSI parameters

The Store MSI silent installation field uses `/quiet /norestart`. The EXE
bootstrapper's `/install` switch must not be copied into that field. Run
`tools/check-windows-store-manifest.ps1` after a catalogue update; it inspects
the live manifest without installing anything.
