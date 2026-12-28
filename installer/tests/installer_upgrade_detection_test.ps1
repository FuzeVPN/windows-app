$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$installerRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
function Assert([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
[xml]$bundle = Get-Content -LiteralPath (Join-Path $installerRoot 'Bundle.wxs') -Raw -Encoding UTF8
[xml]$package = Get-Content -LiteralPath (Join-Path $installerRoot 'Package.wxs') -Raw -Encoding UTF8
[xml]$theme = Get-Content -LiteralPath (Join-Path $installerRoot 'FuzeVpnTheme.xml') -Raw -Encoding UTF8
$product = $bundle.SelectSingleNode('//*[local-name()="ProductSearch"]')
Assert ($product.UpgradeCode -eq $package.Wix.Package.UpgradeCode -and $product.Result -eq 'exists' -and $product.Variable -eq 'InstallLocationExists') 'Upgrade UX must use public MSI product registration with the existing UpgradeCode.'
Assert ($bundle.Wix.Bundle.UpgradeCode -eq '{FD69A760-5D2E-4D83-833A-98C0294356BC}') 'Existing bundle upgrade identity must remain compatible.'
foreach ($document in @($bundle, $package)) {
  Assert ($document.SelectNodes('//*[local-name()="RegistrySearch" and @Key="Software\FuzeVPN\Installer"]').Count -eq 0) 'Detection must not depend on opening the protected private Installer key.'
}
$service = $package.SelectSingleNode('//*[local-name()="Component" and @Id="VpnServiceComponent"]')
$folder = $bundle.SelectSingleNode('//*[local-name()="ComponentSearch" and @Id="InstalledFolder"]')
Assert ($folder.Guid -eq $service.Guid -and $folder.Result -eq 'directory' -and $folder.After -eq $product.Id -and $folder.Condition -eq 'InstallLocationExists') 'Upgrade folder must come from the installed service component metadata.'
Assert ($service.SelectSingleNode('*[local-name()="File"][@KeyPath="yes"]').Id -eq 'VpnServiceExe') 'Folder detection requires the stable service file key path.'
$previousFolder = $package.SelectSingleNode('//*[local-name()="Property" and @Id="PREVIOUS_INSTALLFOLDER"]/*[local-name()="ComponentSearch"]')
Assert ($previousFolder.Guid -eq $service.Guid -and $previousFolder.Type -eq 'file' -and $previousFolder.SelectNodes('*').Count -eq 0) 'Direct MSI must search the registered file key path without a FileSearch signature, returning its containing directory.'
$desktopComponent = $package.SelectSingleNode('//*[local-name()="Component" and @Id="DesktopShortcut"]')
$desktopSearch = $bundle.SelectSingleNode('//*[local-name()="ComponentSearch" and @Id="InstalledDesktopShortcut"]')
Assert ($desktopSearch.Guid -eq $desktopComponent.Guid -and $desktopSearch.Result -eq 'state' -and $desktopSearch.Variable -eq 'PreviousDesktopShortcutState') 'MSI component state must be read into a separate variable, never directly into a checkbox.'
Assert ($desktopSearch.Condition -eq 'InstallLocationExists AND DesktopShortcut = -1') 'Desktop detection must preserve explicit command-line preferences.'
$desktopVariable = $bundle.SelectSingleNode('//*[local-name()="Variable" and @Name="DesktopShortcut"]')
Assert ($desktopVariable.Value -eq '-1' -and $desktopVariable.GetAttribute('Overridable', 'http://wixtoolset.org/schemas/v4/wxs/bal') -eq 'yes') 'Desktop default must distinguish unspecified from explicit false.'
$restore = $bundle.SelectSingleNode('//*[local-name()="SetVariable" and @Id="RestoreDesktopShortcut"]')
$default = $bundle.SelectSingleNode('//*[local-name()="SetVariable" and @Id="DefaultDesktopShortcut"]')
Assert ($restore.Variable -eq 'DesktopShortcut' -and $restore.Value -eq '1' -and $restore.Condition -eq 'DesktopShortcut = -1 AND PreviousDesktopShortcutState = 3 AND DesktopShortcutPresent' -and $restore.After -eq $desktopSearch.Id) 'Only a locally installed desktop component whose shortcut still exists may restore an unspecified preference.'
# AUDIT8516-347: the component's key path is a registry value, so its state does
# not tell that the user deleted the shortcut. Without a readable desktop path,
# the search does not run and the shortcut counts as present.
$presence = $bundle.SelectSingleNode('//*[local-name()="Variable" and @Name="DesktopShortcutPresent"]')
$desktopPath = $bundle.SelectSingleNode('//*[local-name()="RegistrySearch" and @Variable="PublicDesktop"]')
$desktopFile = $bundle.SelectSingleNode('//*[local-name()="FileSearch" and @Variable="DesktopShortcutPresent"]')
Assert ($null -ne $presence -and $null -ne $desktopPath -and $null -ne $desktopFile) 'AUDIT8516-347: setup must check that the desktop shortcut still exists.'
Assert ($presence.Value -eq '1' -and $desktopPath.Root -eq 'HKLM' -and $desktopPath.Key -eq 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -and $desktopPath.Value -eq 'Common Desktop' -and $desktopPath.ExpandEnvironmentVariables -eq 'yes') 'AUDIT8516-347: the shortcut must be looked for on the common desktop.'
$shortcutName = $desktopComponent.SelectSingleNode('*[local-name()="Shortcut"]').Name
Assert ($desktopFile.Path -eq "[PublicDesktop]\$shortcutName.lnk" -and $desktopFile.Result -eq 'exists' -and $desktopFile.After -eq $desktopPath.Id -and $desktopFile.Condition -eq 'PublicDesktop' -and $desktopSearch.After -eq $desktopFile.Id) 'AUDIT8516-347: the shortcut must be checked before the preference is restored.'
$preference = [IO.File]::ReadAllText((Join-Path $installerRoot 'desktop_preference.h'))
Assert ($preference.Contains("L`"$shortcutName.lnk`"")) 'AUDIT8516-347: a direct MSI must check the same shortcut file.'
# A repair only evaluates the condition again for a transitive component.
Assert ($desktopComponent.GetAttribute('Transitive') -eq 'yes' -and $desktopComponent.Condition -eq 'DESKTOP_SHORTCUT=1 OR REMOVE="ALL"') 'AUDIT8516-347: a repair must not recreate a deleted shortcut.'
Assert ($default.Variable -eq 'DesktopShortcut' -and $default.Value -eq '0' -and $default.Condition -eq 'DesktopShortcut = -1' -and $default.After -eq $restore.Id) 'Fresh/absent desktop preference must resolve to false after metadata restoration.'
foreach ($sequence in @('InstallUISequence', 'InstallExecuteSequence')) {
  $action = $package.SelectSingleNode("//*[local-name()='$sequence']/*[@Action='InitializeDesktopShortcut']")
  Assert ($action.Before -eq 'CostFinalize' -and $action.Condition -eq 'DESKTOP_SHORTCUT = -1') "Direct MSI must restore desktop preferences before costing in $sequence."
}
# AUDIT8516-345: Browse returns the chosen folder as is. A first installation
# completes it before costing; an existing installation keeps its folder.
$selection = $package.SelectSingleNode('//*[local-name()="CustomAction" and @DllEntry="SelectInstallFolder"]')
Assert ($null -ne $selection -and $selection.Execute -eq 'immediate' -and $selection.Return -eq 'check') 'AUDIT8516-345: the package must select the folder of a first installation.'
foreach ($sequence in @('InstallUISequence', 'InstallExecuteSequence')) {
  $action = $package.SelectSingleNode("//*[local-name()='$sequence']/*[@Action='$($selection.Id)']")
  Assert ($null -ne $action -and $action.Before -eq 'CostFinalize' -and $action.Condition -eq 'INSTALLFOLDER AND NOT (Installed OR WIX_UPGRADE_DETECTED OR PREVIOUS_INSTALLFOLDER)') "AUDIT8516-345: only a first installation may complete the requested folder, before costing ($sequence)."
}
$button = $theme.SelectSingleNode('//*[local-name()="Button" and @Name="InstallButton"]')
Assert ($button.SelectSingleNode('*[local-name()="Text" and @Condition="InstallLocationExists"]').InnerText -eq '#(loc.UpdateButton)') 'An existing installation must show the localized update action.'
Assert ($bundle.SelectSingleNode('//*[local-name()="MsiPackage"]').Visible -eq 'no') 'Bundle installs must hide the chained MSI registration to avoid duplicate app entries.'
Assert ($bundle.SelectSingleNode('//*[local-name()="MsiPackage"]').GetAttribute('DisplayFilesInUseDialogCondition', 'http://wixtoolset.org/schemas/v4/wxs/bal') -eq '0') 'Setup must never show the files-in-use dialog; maintenance actions stop the service and wait for the app.'
Assert ($bundle.SelectSingleNode('//*[local-name()="Chain"]').DisableSystemRestore -eq 'yes') 'Setup must not create a System Restore point; the VSS snapshot froze the system.'
Assert ($package.SelectSingleNode('//*[local-name()="Property" and @Id="MSIRESTARTMANAGERCONTROL"]').Value -eq 'DisableShutdown') 'Files in use must be detected by full path (Restart Manager), without closing or restarting anything.'
Assert ($null -eq $package.SelectSingleNode('//*[local-name()="Property" and @Id="ARPSYSTEMCOMPONENT"]')) 'Direct MSI distribution must remain independently discoverable and uninstallable.'
# AUDIT151-61: MSI keeps an installed file whose version is higher than the
# packaged one, which left OpenSSL 3.6.5 in place of 3.5.10. Production
# upgrades must replace every file too, not only DevTest packages.
$authoring = [IO.File]::ReadAllText((Join-Path $installerRoot 'Package.wxs'))
[xml]$production = [regex]::Replace($authoring, '(?s)<\?if \$\(var\.AllowSameVersionUpgrades\) = yes \?>.*?<\?endif\?>', '')
$modeAction = $production.SelectSingleNode('//*[local-name()="CustomAction" and @Property="REINSTALLMODE"]')
Assert ($null -ne $modeAction -and $modeAction.Value -ceq 'amus') 'AUDIT151-61: a production upgrade must replace files whatever their version.'
$modeStep = $production.SelectSingleNode("//*[local-name()='InstallExecuteSequence']/*[@Action='$($modeAction.Id)']")
Assert ($null -ne $modeStep -and $modeStep.Before -eq 'CostInitialize' -and $modeStep.Condition -ceq 'NOT Installed AND WIX_UPGRADE_DETECTED') 'AUDIT151-61: the replacement mode must be set on upgrades only, before file costing.'
# AUDIT8516-348: Burn numbers the unsafe uninstall 3 and the normal one 4.
$restartText = @($theme.SelectNodes('//*[local-name()="Text"]') | Where-Object { $_.InnerText -eq '#(loc.SuccessUninstallRestartText)' })
foreach ($action in 3, 4) {
  Assert ($restartText.Count -eq 1 -and ($restartText[0].Condition -split ' OR ') -ccontains "WixBundleAction = $action") "AUDIT8516-348: an uninstall that needs a restart must show its own text (action $action)."
}
# AUDIT151-95: the EXE opens this page to uninstall. The session, the device
# identity and the logs stay in the profile, and only the application can remove
# the device: the page must say so while it is still installed.
$modify = $theme.SelectSingleNode('//*[local-name()="Page" and @Name="Modify"]')
$notice = @($modify.SelectNodes('*[local-name()="Label"]') | Where-Object { $_.InnerText -eq '#(loc.ModifyKeepsDataText)' })
Assert ($notice.Count -eq 1 -and -not $notice[0].HasAttribute('VisibleCondition')) 'AUDIT151-95: setup must say what an uninstall keeps and how to remove this computer from the account.'
Write-Host 'Installer upgrade detection, public metadata, caller preferences and registration checks passed. No installer or service was executed.'
