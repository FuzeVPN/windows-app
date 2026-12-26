# SPDX-License-Identifier: MPL-2.0
# Static checks of the MSI authoring for machine data: protected ProgramData
# roots prepared by handle (best effort, never by path), and the
# uninstall-only cleanup. Nothing is built, installed or executed.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$installerRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$projectRoot = [IO.Path]::GetFullPath((Join-Path $installerRoot '..'))
function Assert([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Get-AceSet([string]$Sddl) {
  Assert ($Sddl -match '^D:P(\(.+\))$') "Expected a protected DACL: $Sddl"
  return @([regex]::Matches($Sddl, '\([^)]*\)') | ForEach-Object { $_.Value } | Sort-Object)
}
[xml]$package = Get-Content -LiteralPath (Join-Path $installerRoot 'Package.wxs') -Raw -Encoding UTF8
$actions = @{}
foreach ($action in $package.SelectNodes('//*[local-name()="CustomAction"]')) { $actions[$action.Id] = $action }
$sequence = @{}
foreach ($custom in $package.SelectNodes('//*[local-name()="InstallExecuteSequence"]/*[local-name()="Custom"]')) { $sequence[$custom.Action] = $custom }

# A standard user can create a missing root and hold it open so that it cannot
# be renamed aside: preparing must never fail (block) the installation.
$prepare = $actions['PrepareMachineData']
Assert ($null -ne $prepare -and $prepare.DllEntry -eq 'PrepareMachineData' -and $prepare.Execute -eq 'deferred' -and
        $prepare.Impersonate -eq 'no' -and $prepare.Return -eq 'ignore') 'Machine data roots must be prepared as SYSTEM, best effort (a held handle must not block installs).'
Assert ($sequence['PrepareMachineData'].Before -eq 'CreateFolders' -and
        $sequence['PrepareMachineData'].Condition -eq 'NOT UPGRADINGPRODUCTCODE AND NOT (REMOVE="ALL")') 'Machine data roots must be prepared early in the script on every install, repair and upgrade.'

$remove = $actions['RemoveMachineData']
Assert ($null -ne $remove -and $remove.DllEntry -eq 'RemoveMachineData' -and $remove.Execute -eq 'commit' -and
        $remove.Impersonate -eq 'no' -and $remove.Return -eq 'ignore') 'Uninstall cleanup must run as SYSTEM after the uninstallation succeeded, without failing it.'
Assert ($sequence['RemoveMachineData'].After -eq 'CommitMaintenance' -and
        $sequence['RemoveMachineData'].Condition -eq 'NOT UPGRADINGPRODUCTCODE AND REMOVE="ALL"') 'Machine data and the ovpn-dco adapter are removed only by an explicit full uninstall, never by an upgrade.'

$report = $actions['ReportDriverRestart']
Assert ($null -ne $report -and $report.DllEntry -eq 'ReportDriverRestart' -and $report.Return -eq 'ignore' -and
        $report.GetAttribute('Execute') -in @('', 'immediate')) 'The driver restart must be reported by an immediate action.'
Assert ($sequence['ReportDriverRestart'].After -eq 'InstallFinalize' -and
        $sequence['ReportDriverRestart'].Condition -eq 'NOT UPGRADINGPRODUCTCODE') 'Final restart reporting must cover installation, upgrade, repair and explicit uninstall, skipping only removal of the old product on upgrade.'

$startup = $actions['RemoveStartupEntry']
Assert ($null -ne $startup -and $startup.DllEntry -eq 'RemoveStartupEntry' -and $startup.Execute -eq 'commit' -and
        $startup.Impersonate -eq 'yes' -and $startup.Return -eq 'ignore') 'Only clean the calling user profile after successful removal.'
Assert ($sequence['RemoveStartupEntry'].After -eq 'RemoveMachineData' -and
        $sequence['RemoveStartupEntry'].Condition -eq 'NOT UPGRADINGPRODUCTCODE AND REMOVE="ALL"') 'An upgrade must preserve the startup preference.'

# Audit M3: an outdated ovpn-dco binding is upgraded at install time, as
# SYSTEM, once the files are in place, without ever failing the install.
$upgrade = $actions['UpgradeDcoDriver']
Assert ($null -ne $upgrade -and $upgrade.DllEntry -eq 'UpgradeDcoDriver' -and $upgrade.Execute -eq 'deferred' -and
        $upgrade.Impersonate -eq 'no' -and $upgrade.Return -eq 'ignore') 'The ovpn-dco upgrade must run as SYSTEM, best effort.'
Assert ($sequence['UpgradeDcoDriver'].After -eq 'InstallFiles' -and
        $sequence['UpgradeDcoDriver'].Condition -eq 'NOT UPGRADINGPRODUCTCODE AND NOT (REMOVE="ALL")') 'The ovpn-dco upgrade runs after InstallFiles on every install, repair and upgrade, never on uninstall.'

foreach ($name in @('PrepareMachineData', 'RemoveMachineData', 'UpgradeDcoDriver', 'RemoveStartupEntry')) {
  $property = $package.SelectSingleNode("//*[local-name()='Property' and @Id='$name']")
  Assert ($null -ne $property -and $property.Hidden -eq 'yes') "The $name transaction data must stay out of MSI logs."
}

$header = [IO.File]::ReadAllText((Join-Path $installerRoot 'protected_data_directories.h'))
$headerSddl = [regex]::Match($header, 'kMachineDataSddl\[\] = L"([^"]+)"').Groups[1].Value
$runtimeSddl = [regex]::Match([IO.File]::ReadAllText((Join-Path $projectRoot 'windows/runner/installation_security.h')), 'L"(D:P\(A;OICI;FA;;;BA\)[^"]*)"').Groups[1].Value
Assert ($headerSddl -ne '' -and $runtimeSddl -ne '') 'Machine data descriptors not found.'
Assert ((Compare-Object (Get-AceSet $runtimeSddl) (Get-AceSet $headerSddl)) -eq $null) 'The MSI must create the machine data roots with the runtime descriptor.'
foreach ($name in @('FuzeVPN', 'FuzeVPN-Updates')) {
  Assert ($header.Contains('L"' + $name + '"')) "The custom action must handle $name."
}

# MSI tables act by path and follow junctions: CreateFolders/LockPermissions on
# a root that could not be quarantined would re-permission the junction target.
# The roots are therefore created only by handle in PrepareMachineData.
Assert ($null -eq $package.SelectSingleNode('//*[local-name()="StandardDirectory" and @Id="CommonAppDataFolder"]')) 'No MSI directory may be authored below CommonAppDataFolder (CreateFolder/PermissionEx would act by path).'
foreach ($id in @('MachineDataFolder', 'MachineUpdateFolder', 'ProtectedMachineDataFolder', 'ProtectedMachineUpdateFolder')) {
  Assert ($null -eq $package.SelectSingleNode("//*[@Id='$id']")) "$id must not be authored: the machine data roots are created by handle only."
}

$actionsSource = [IO.File]::ReadAllText((Join-Path $installerRoot 'custom_actions.cpp'))
foreach ($name in @('PrepareMachineData', 'RemoveMachineData', 'UpgradeDcoDriver', 'RemoveStartupEntry')) {
  Assert ($actionsSource.Contains('L"' + $name + '"')) "InitializeMaintenance must pass transaction data to $name."
  Assert ($actionsSource -match "__stdcall $name\(MSIHANDLE install\)") "Missing exported custom action: $name"
}
Assert ($actionsSource -match '__stdcall ReportDriverRestart\(MSIHANDLE install\)') 'Missing exported custom action: ReportDriverRestart'
Assert ($actionsSource.Contains('RecordRestart(driver_restart::kInstaller)') -and
        $actionsSource.Contains('driver_restart::RecordUpgrade(restart, previous, RecordRestart)') -and
        $actionsSource.Contains('driver_restart::ReportPending(install, RestartStatus, MsiSetMode')) 'Driver removal and upgrade restarts must both reach Windows Installer.'
Assert ($actionsSource.Contains('RegOpenCurrentUser(') -and $actionsSource.Contains('fuzevpn_startup::Remove(user, command)')) 'Remove the matching startup command only in the calling profile.'
$prepareBody = [regex]::Match($actionsSource, '(?s)__stdcall PrepareMachineData\(MSIHANDLE install\) \{(.*?)\r?\n\}').Groups[1].Value
Assert ($prepareBody -ne '' -and $prepareBody.Contains('EnsureProtectedDirectory(') -and -not ($prepareBody -match 'Fail(Code)?\(')) 'PrepareMachineData must create the roots by handle and never fail the installation.'
Assert ([regex]::Match($actionsSource, '(?s)__stdcall RemoveMachineData\(MSIHANDLE install\) \{(.*?)\r?\n\}').Groups[1].Value.Contains('fuzevpn_awg::RemoveInboundBlockRule()')) 'AUDIT151-62: a full uninstall must remove the firewall rule an abrupt end of the service left behind.'
Assert ($actionsSource.Contains('fuzevpn::dco::RemoveForUninstall(')) 'Uninstall must remove the ovpn-dco adapter through the shared routine.'
Assert ($actionsSource.Contains('fuzevpn::dco::UpgradeOutdatedDevices(')) 'The install-time ovpn-dco upgrade must use the service-start routine.'
Assert ($actionsSource.Contains('fuzevpn::split_tunnel_package::RemoveForUninstall(&split_error, &split_restart)') -and $actionsSource.Contains('if (split_restart && !RecordRestart(driver_restart::kInstaller))')) 'Uninstall must reset and delete only FuzeVPN''s split tunnel driver service, and record the restart a stuck driver needs.'
# AUDIT151-96: the tunnel service is only deleted while no other copy of FuzeVPN
# runs, and before the folder that tells it apart is removed.
$removeBody = [regex]::Match($actionsSource, '(?s)__stdcall RemoveMachineData\(MSIHANDLE install\) \{(.*?)\r?\n\}').Groups[1].Value
$lock = $removeBody.IndexOf('AcquireMachineRuntime()'); $tunnel = $removeBody.IndexOf('RemoveTunnelService(')
Assert ($lock -ge 0 -and $tunnel -gt $lock -and $removeBody.IndexOf('RemoveTrustedTree(') -gt $tunnel) 'AUDIT151-96: a full uninstall must remove the WireGuardTunnel$FuzeVPN service it leaves without an image.'
# AUDIT8516-340 and AUDIT8516-344: the refusal names what the user has to correct.
Assert ($actionsSource.Contains('Replace(&text, L"{service}", FilteringServiceName());') -and
        $actionsSource.Contains('Replace(&text, L"{path}", refused);')) 'AUDIT8516-344: a refusal must name the object or the Windows service at fault.'
# AUDIT8516-344: an uninstallation skips the objects that FuzeVPN did not install,
# so the validator must know every directory of the packages.
$security = [IO.File]::ReadAllText((Join-Path $projectRoot 'windows/runner/installation_security.h'))
$known = [regex]::Match($security, 'for \(const wchar_t\* known : \{([^}]*)\}').Groups[1].Value
$payload = [regex]::Match([IO.File]::ReadAllText((Join-Path $projectRoot 'tools/BuildProvenance.psm1')), '(?s)function Assert-FuzePackagePaths \{.*?\n\}').Value
$directories = @([regex]::Matches(($payload -split "`n" -notmatch 'Join-Path' -join "`n"), '[''"]([A-Za-z0-9_-]+)/') | ForEach-Object { $_.Groups[1].Value }) +
  @($package.SelectNodes("//*[local-name()='Directory' and @Id='INSTALLFOLDER']/*[local-name()='Directory']") | ForEach-Object { $_.Name })
Assert (@($directories | Select-Object -Unique).Count -ge 5) 'The directories of the packages were not found.'
foreach ($directory in $directories | Select-Object -Unique) {
  Assert ($known.Contains('L"' + $directory + '"')) "AUDIT8516-344: an uninstallation must still check the $directory directory."
}
# A running portable copy uses the same rule name.
Assert ($removeBody.IndexOf('fuzevpn_awg::RemoveInboundBlockRule()') -gt $lock) 'AUDIT151-62: the firewall rule must be removed only while no other copy of FuzeVPN runs.'
$dns = $removeBody.IndexOf('fuzevpn_dns_rules::RemoveOrphaned()')
Assert ($lock -ge 0 -and $dns -gt $lock) 'AUDIT151-17: a full uninstall must remove the DNS rules an engine that crashed left, while no other copy of FuzeVPN runs.'
Assert ($actionsSource.Contains('PersistedLanguageValue(catalog)')) 'The selected MSI language must be persisted by catalog code.'
Write-Host 'MSI machine data authoring checks passed. No installer was built or executed.'
