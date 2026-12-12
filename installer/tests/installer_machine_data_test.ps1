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

$report = $actions['ReportUninstallRestart']
Assert ($null -ne $report -and $report.DllEntry -eq 'ReportUninstallRestart' -and $report.Return -eq 'ignore' -and
        $report.GetAttribute('Execute') -in @('', 'immediate')) 'The ovpn-dco restart must be reported by an immediate action that never fails the uninstall.'
Assert ($sequence['ReportUninstallRestart'].After -eq 'InstallFinalize' -and
        $sequence['ReportUninstallRestart'].Condition -eq 'NOT UPGRADINGPRODUCTCODE AND REMOVE="ALL"') 'The pending restart is reported after InstallFinalize of an explicit full uninstall.'

# Audit M3: an outdated ovpn-dco binding is upgraded at install time, as
# SYSTEM, once the files are in place, without ever failing the install.
$upgrade = $actions['UpgradeDcoDriver']
Assert ($null -ne $upgrade -and $upgrade.DllEntry -eq 'UpgradeDcoDriver' -and $upgrade.Execute -eq 'deferred' -and
        $upgrade.Impersonate -eq 'no' -and $upgrade.Return -eq 'ignore') 'The ovpn-dco upgrade must run as SYSTEM, best effort.'
Assert ($sequence['UpgradeDcoDriver'].After -eq 'InstallFiles' -and
        $sequence['UpgradeDcoDriver'].Condition -eq 'NOT UPGRADINGPRODUCTCODE AND NOT (REMOVE="ALL")') 'The ovpn-dco upgrade runs after InstallFiles on every install, repair and upgrade, never on uninstall.'

foreach ($name in @('PrepareMachineData', 'RemoveMachineData', 'UpgradeDcoDriver')) {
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
foreach ($name in @('PrepareMachineData', 'RemoveMachineData', 'UpgradeDcoDriver')) {
  Assert ($actionsSource.Contains('L"' + $name + '"')) "InitializeMaintenance must pass transaction data to $name."
  Assert ($actionsSource -match "__stdcall $name\(MSIHANDLE install\)") "Missing exported custom action: $name"
}
Assert ($actionsSource -match '__stdcall ReportUninstallRestart\(MSIHANDLE install\)') 'Missing exported custom action: ReportUninstallRestart'
Assert ($actionsSource.Contains('RecordUninstallRestart()') -and $actionsSource.Contains('MSIRUNMODE_REBOOTATEND')) 'A restart needed by the ovpn-dco removal must be recorded and reported.'
$prepareBody = [regex]::Match($actionsSource, '(?s)__stdcall PrepareMachineData\(MSIHANDLE install\) \{(.*?)\r?\n\}').Groups[1].Value
Assert ($prepareBody -ne '' -and $prepareBody.Contains('EnsureProtectedDirectory(') -and -not ($prepareBody -match 'Fail(Code)?\(')) 'PrepareMachineData must create the roots by handle and never fail the installation.'
Assert ($actionsSource.Contains('fuzevpn::dco::RemoveForUninstall(')) 'Uninstall must remove the ovpn-dco adapter through the shared routine.'
Assert ($actionsSource.Contains('fuzevpn::dco::UpgradeOutdatedDevices(')) 'The install-time ovpn-dco upgrade must use the service-start routine.'
Assert ($actionsSource.Contains('PersistedLanguageValue(catalog)')) 'The selected MSI language must be persisted by catalog code.'
Write-Host 'MSI machine data authoring checks passed. No installer was built or executed.'
