# SPDX-License-Identifier: MPL-2.0
# Installs, upgrades, repairs and uninstalls real FuzeVPN EXEs and MSIs,
# and checks the machine state after each step: service registration and its
# DACL, install-folder and ProgramData ACLs, registry, files, and that
# uninstallation leaves no service, folder, driver package or adapter behind.
#
# THIS CHANGES THE MACHINE (service, driver store, ProgramData, Program Files).
# It refuses to run outside a disposable GitHub-hosted runner: it requires
# GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=github-hosted, an elevated token,
# and no FuzeVPN installation or service before it starts. Never run it on a
# workstation. Used by .github/workflows/installer-lifecycle.yml.
#
#   installer-lifecycle-test.ps1 -BaseMsi <FuzeVPN-a.b.c-x64-DEVTEST-UNSIGNED.msi>
#       -SameVersionMsi <repackaged FuzeVPN-a.b.c-x64-DEVTEST-UNSIGNED.msi>
#       -UpgradeMsi <FuzeVPN-a.b.d-x64-DEVTEST-UNSIGNED.msi> -LogDirectory <dir>
#       (same-version EXE and MSI upgrades, patch upgrade, repair, uninstall)
#   installer-lifecycle-test.ps1 -Scenario PreviousRelease
#       -PreviousReleaseMsi <signed released MSI> -UpgradeMsi <...> -LogDirectory <dir>
#       (release install, upgrade to the DevTest MSI, uninstall; advisory: a
#       release newer than the upgrade MSI is skipped)
# Compatible with Windows PowerShell 5.1 and PowerShell 7.
[CmdletBinding()]
param(
  [ValidateSet('Lifecycle', 'PreviousRelease')][string]$Scenario = 'Lifecycle',
  [string]$BaseMsi = '',
  [string]$SameVersionMsi = '',
  [Parameter(Mandatory)][string]$UpgradeMsi,
  [Parameter(Mandatory)][string]$LogDirectory,
  [string]$PreviousReleaseMsi = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($Scenario -eq 'Lifecycle' -and (-not $BaseMsi -or -not $SameVersionMsi -or $PreviousReleaseMsi)) {
  throw 'The Lifecycle scenario takes -BaseMsi, -SameVersionMsi and -UpgradeMsi.'
}
if ($Scenario -eq 'PreviousRelease' -and (-not $PreviousReleaseMsi -or $BaseMsi -or $SameVersionMsi)) {
  throw 'The PreviousRelease scenario takes -PreviousReleaseMsi and -UpgradeMsi.'
}

$upgradeCode = '{71B1A5A7-6393-4780-AF2B-C26952F66D24}'
$serviceName = 'FuzeVPNService'
$serviceComponent = '{7BFDFB64-AEB8-4957-8C31-F4B4C62EE911}'
$installDirectory = Join-Path ${env:ProgramFiles} 'FuzeVPN'
$installedGui = Join-Path $installDirectory 'fuzevpn_windows.exe'
$installedWintun = Join-Path $installDirectory 'wintun.dll'
$programData = [Environment]::GetFolderPath('CommonApplicationData')
$machineDataDirectories = @((Join-Path $programData 'FuzeVPN'), (Join-Path $programData 'FuzeVPN-Updates'))
$desktopShortcut = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'FuzeVPN.lnk'
$menuShortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'FuzeVPN\FuzeVPN.lnk'
$portableCache = Join-Path ${env:ProgramFiles} 'FuzeVPN Runtime'
$installerKey = 'HKLM:\SOFTWARE\FuzeVPN\Installer'
$trustedSids = @('S-1-5-18', 'S-1-5-32-544')   # SYSTEM, Administrators
$script:step = 'preconditions'

function Fail([string]$Message) { throw "[$script:step] $Message" }
function Check([bool]$Condition, [string]$Message) { if (-not $Condition) { Fail $Message } }

# --- Safety guards: disposable hosted runner only. -------------------------
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
  throw 'Refusing to run: this test installs a service and drivers and only runs on a disposable GitHub-hosted runner.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Refusing to run: an elevated administrator token is required.'
}
foreach ($path in @(@($BaseMsi, $SameVersionMsi, $UpgradeMsi, $PreviousReleaseMsi) | Where-Object { $_ })) {
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing MSI: $path" }
}
if ($BaseMsi) { $BaseMsi = (Resolve-Path -LiteralPath $BaseMsi).Path }
if ($SameVersionMsi) { $SameVersionMsi = (Resolve-Path -LiteralPath $SameVersionMsi).Path }
$UpgradeMsi = (Resolve-Path -LiteralPath $UpgradeMsi).Path
if ($PreviousReleaseMsi) { $PreviousReleaseMsi = (Resolve-Path -LiteralPath $PreviousReleaseMsi).Path }
[void][IO.Directory]::CreateDirectory($LogDirectory)
$LogDirectory = (Resolve-Path -LiteralPath $LogDirectory).Path

$installer = New-Object -ComObject WindowsInstaller.Installer
function Get-RelatedProducts { @($installer.RelatedProducts($upgradeCode)) }
function Get-MsiValue([string]$Path, [string]$Query) {
  $database = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($Path, 0))
  $view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @($Query))
  [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
  $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
  $value = if ($record) { $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, 1) } else { $null }
  [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
  return $value
}
function Get-MsiProperty([string]$Path, [string]$Name) {
  return Get-MsiValue $Path "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$Name'"
}
function Assert-PackageVersion([string]$Path) {
  # MSI writes this value under a private key that is not readable by the
  # runner. Check the authored row here and the installed product below.
  $query = "SELECT ``Value`` FROM ``Registry`` WHERE ``Name``='Version' AND ``Component_``='ProtectedInstallFolder' AND ``Root``=2 AND ``Key``='Software\FuzeVPN\Installer'"
  $version = Get-MsiProperty $Path 'ProductVersion'
  Check ($version -and (Get-MsiValue $Path $query) -eq $version) "installer version row does not match ProductVersion in $Path"
}
function Get-ServiceConfiguration {
  return Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
}
function Get-DcoDriverPackages {
  # Published driver packages whose original INF is ovpn-dco.inf.
  $output = @(& pnputil.exe /enum-drivers 2>&1 | ForEach-Object { "$_" })
  $packages = @(); $published = $null
  foreach ($line in $output) {
    if ($line -match '^\s*Published Name\s*:\s*(\S+)') { $published = $Matches[1] }
    elseif ($line -match '^\s*Original Name\s*:\s*ovpn-dco\.inf\s*$' -and $published) { $packages += $published }
  }
  return ,$packages
}
function Get-FuzeAdapters {
  return @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceDescription -match 'FuzeVPN|ovpn-dco|OpenVPN Data Channel Offload|WireGuard' -or $_.Name -match 'FuzeVPN' })
}
function Get-FuzeServices {
  return @(Get-CimInstance -ClassName Win32_Service | Where-Object { $_.Name -match '^(FuzeVPN|WireGuardTunnel\$FuzeVPN)' })
}

function Invoke-LoggedInstaller([string]$Executable, [string[]]$Arguments, [string]$Log) {
  $name = [IO.Path]::GetFileName($Executable)
  Write-Host "$name $($Arguments -join ' ')"
  $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -Wait -PassThru
  $code = $process.ExitCode
  # 3010: success, restart required (driver removal). Anything else fails.
  if ($code -ne 0 -and $code -ne 3010) {
    if (Test-Path -LiteralPath $log) {
      Write-Host "--- tail of $log"
      Get-Content -LiteralPath $log -Tail 80 | ForEach-Object { Write-Host $_ }
    }
    Fail "$name exited with $code (log: $Log)"
  }
  return $code
}

function Invoke-Bundle([string]$Name, [string]$Path, [switch]$Uninstall, [string[]]$Variables = @()) {
  $log = Join-Path $LogDirectory "$Name.log"
  $arguments = @('/quiet', '/norestart', '/log', "`"$log`"") + @($Variables)
  if ($Uninstall) { $arguments += '/uninstall' }
  return Invoke-LoggedInstaller $Path $arguments $log
}

function Invoke-Msiexec([string]$Name, [string[]]$Arguments) {
  $log = Join-Path $LogDirectory "$Name.log"
  $all = @($Arguments) + @('/qn', '/norestart', '/l*v', "`"$log`"")
  $code = Invoke-LoggedInstaller (Join-Path ${env:SystemRoot} 'System32\msiexec.exe') $all $log
  # Verbose logs end with "<Installation|Reconfiguration|Removal> success or
  # error status: N" for every product touched (an upgrade logs both).
  $text = [IO.File]::ReadAllText($log)
  Check ($text -match '(Installation|Reconfiguration|Removal) success or error status: (0|3010)\b') "the MSI log of $Name does not report success"
  Check ($text -notmatch 'success or error status: (?!(0|3010)\b)\d+') "the MSI log of $Name reports a failed product operation"
  return $code
}

function Get-NonAdminWriteRights($Acl, [Security.AccessControl.FileSystemRights]$Forbidden) {
  $bad = @()
  foreach ($rule in $Acl.Access) {
    $sid = try { $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$($rule.IdentityReference)" }
    if ($trustedSids -contains $sid) { continue }
    if ($rule.AccessControlType -ne 'Allow') { continue }
    if (([int64]$rule.FileSystemRights -band [int64]$Forbidden) -ne 0) { $bad += "$sid $($rule.FileSystemRights)" }
  }
  return ,$bad
}
$writeRights = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'

function Assert-InstallFolder {
  Check (Test-Path -LiteralPath $installDirectory -PathType Container) 'the install folder is missing'
  $acl = Get-Acl -LiteralPath $installDirectory
  Check $acl.AreAccessRulesProtected 'the install folder DACL inherits from Program Files'
  $bad = Get-NonAdminWriteRights $acl $writeRights
  Check ($bad.Count -eq 0) "non-administrators can modify the install folder: $($bad -join '; ')"
  foreach ($name in @('fuzevpn_windows.exe', 'fuzevpn-service.exe', 'fuzevpn-update.exe', 'fuzevpn-runtime.exe',
      'fuzevpn-tunnel.exe', 'tunnel.dll', 'wireguard.dll', 'fuzevpn-amneziawg.exe', 'wintun.dll',
      'licenses\AmneziaWG-NOTICES.txt', 'licenses\Wintun-LICENSE.txt', 'licenses\Wintun-README.md',
      'THIRD_PARTY_NOTICES.md', 'licenses\Flutter-BSD-3-Clause.txt',
      'openvpn-dco\win10\ovpn-dco.inf', 'openvpn-dco\win11\ovpn-dco.inf')) {
    Check (Test-Path -LiteralPath (Join-Path $installDirectory $name) -PathType Leaf) "installed file missing: $name"
  }
}
function Assert-MachineData {
  foreach ($directory in $machineDataDirectories) {
    Check (Test-Path -LiteralPath $directory -PathType Container) "machine data root missing: $directory"
    $item = Get-Item -LiteralPath $directory -Force
    Check (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) "machine data root is a reparse point: $directory"
    $acl = Get-Acl -LiteralPath $directory
    Check $acl.AreAccessRulesProtected "machine data root inherits its DACL: $directory"
    $owner = (New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
    Check ($trustedSids -contains $owner) "machine data root owned by $owner : $directory"
    foreach ($rule in $acl.Access) {
      $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
      Check ($trustedSids -contains $sid) "machine data root grants access to $sid : $directory"
    }
  }
}
function Assert-Service([string]$Version) {
  $service = Get-ServiceConfiguration
  Check ($null -ne $service) 'the FuzeVPN service is not registered'
  Check ($service.StartName -eq 'LocalSystem') "unexpected service account: $($service.StartName)"
  $expected = '"' + (Join-Path $installDirectory 'fuzevpn-service.exe') + '" --fuzevpn-vpn-service'
  Check ($service.PathName.Trim() -ieq $expected) "unexpected service command line: $($service.PathName)"
  # Users may query and start the service, never stop, reconfigure it or
  # change its DACL (kServiceSecurity in maintenance_service_config.h).
  $sddl = ((& sc.exe sdshow $serviceName) -join '').Trim()
  Check ($LASTEXITCODE -eq 0 -and $sddl.StartsWith('D:')) "cannot read the service DACL: $sddl"
  $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor($sddl)
  $forbidden = 0x0002 -bor 0x0020 -bor 0x0040 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
  foreach ($ace in $descriptor.DiscretionaryAcl) {
    $sid = $ace.SecurityIdentifier.Value
    if ($trustedSids -contains $sid) { continue }
    Check ($ace.AceType -ne 'AccessAllowed' -or ($ace.AccessMask -band $forbidden) -eq 0) "the service DACL lets $sid stop or reconfigure it: $sddl"
  }
  $gui = [Diagnostics.FileVersionInfo]::GetVersionInfo($installedGui)
  Check ("$($gui.FileMajorPart).$($gui.FileMinorPart).$($gui.FileBuildPart)" -eq $Version) "installed application is not version $Version"
}
function Assert-SingleProduct([string]$Version) {
  # Function output is enumerated by the pipeline. Keep zero or one result
  # as an array for StrictMode and index the whole product code, not a character.
  $products = @(Get-RelatedProducts)
  Check ($products.Count -eq 1) "expected exactly one installed FuzeVPN product, found $($products.Count)"
  $installed = $installer.ProductInfo($products[0], 'VersionString')
  Check ($installed -eq "$Version.0" -or $installed -eq $Version) "installed product version $installed is not $Version"
  return $products[0]
}
function Assert-Installed([string]$Version, [string]$ExpectedCode = '') {
  $installedCode = Assert-SingleProduct $Version
  if ($ExpectedCode) {
    Check ($installedCode -eq $ExpectedCode) "installed ProductCode $installedCode differs from the candidate $ExpectedCode"
  }
  $servicePath = $installer.ComponentPath($installedCode, $serviceComponent)
  Check ($servicePath -ieq (Join-Path $installDirectory 'fuzevpn-service.exe')) "unexpected registered service component path: $servicePath"
  Assert-Service $Version
  Assert-InstallFolder
  Assert-MachineData
}
function Set-SameVersionFixture([string]$ExpectedHash) {
  Check ((Get-FileHash -LiteralPath $installedGui -Algorithm SHA256).Hash -ieq $ExpectedHash) 'the installed GUI does not match the base payload'
  $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($installedGui).FileVersion
  # Change the installed unsigned fixture's hash while preserving its PE version.
  # The hosted test runner never launches this modified executable.
  $overlay = [Text.Encoding]::ASCII.GetBytes('FuzeVPN installer lifecycle fixture')
  $stream = [IO.File]::Open($installedGui, [IO.FileMode]::Append)
  try { $stream.Write($overlay, 0, $overlay.Length) } finally { $stream.Dispose() }
  Check ([Diagnostics.FileVersionInfo]::GetVersionInfo($installedGui).FileVersion -eq $version) 'the fixture changed the GUI version'
  Check ((Get-FileHash -LiteralPath $installedGui -Algorithm SHA256).Hash -ine $ExpectedHash) 'the fixture did not change the GUI hash'
  # AUDIT151-61: by default MSI keeps an installed file of a higher version,
  # which left OpenSSL 3.6 in place of 3.5. No process has wintun.dll loaded.
  $packaged = [Diagnostics.FileVersionInfo]::GetVersionInfo($installedWintun).FileMajorPart
  Copy-Item -LiteralPath (Join-Path ${env:SystemRoot} 'System32\kernel32.dll') -Destination $installedWintun -Force
  Check ([Diagnostics.FileVersionInfo]::GetVersionInfo($installedWintun).FileMajorPart -gt $packaged) 'the fixture did not raise the wintun.dll version'
}
function Assert-SameVersionUpgrade([string]$Version, [string]$ProductCode, [string]$ExpectedHash, [string]$WintunHash) {
  Assert-Installed $Version $ProductCode
  Check ((Get-FileHash -LiteralPath $installedGui -Algorithm SHA256).Hash -ieq $ExpectedHash) 'the installer did not replace the same-version GUI'
  Check ((Get-FileHash -LiteralPath $installedWintun -Algorithm SHA256).Hash -ieq $WintunHash) 'the installer kept an installed file of a higher version'
}
function Assert-Uninstalled([string[]]$BaselineDrivers) {
  Check (@(Get-RelatedProducts).Count -eq 0) 'a FuzeVPN product is still registered'
  Check ($null -eq (Get-ServiceConfiguration)) 'the FuzeVPN service is still registered'
  $services = @(Get-FuzeServices)
  Check ($services.Count -eq 0) "FuzeVPN services left: $(($services | ForEach-Object { $_.Name }) -join ', ')"
  Check (-not (Test-Path -LiteralPath $installDirectory)) 'the install folder is still present'
  Check (-not (Test-Path -LiteralPath $portableCache)) 'the portable runtime cache is still present'
  foreach ($directory in $machineDataDirectories) { Check (-not (Test-Path -LiteralPath $directory)) "machine data left: $directory" }
  Check (-not (Test-Path -LiteralPath $installerKey)) 'the installer registry key is still present'
  $drivers = Get-DcoDriverPackages
  $extra = @($drivers | Where-Object { $BaselineDrivers -notcontains $_ })
  Check ($extra.Count -eq 0) "ovpn-dco driver packages left in the driver store: $($extra -join ', ')"
  $adapters = @(Get-FuzeAdapters)
  Check ($adapters.Count -eq 0) "FuzeVPN/ovpn-dco/WireGuard adapters left: $(($adapters | ForEach-Object { $_.Name }) -join ', ')"
}

# --- Run. -------------------------------------------------------------------
Check (@(Get-RelatedProducts).Count -eq 0 -and $null -eq (Get-ServiceConfiguration) -and -not (Test-Path -LiteralPath $installDirectory)) 'the runner already has FuzeVPN installed'
foreach ($candidate in @($BaseMsi, $SameVersionMsi, $UpgradeMsi)) {
  if ($candidate) { Assert-PackageVersion $candidate }
}
$upgradeVersion = Get-MsiProperty $UpgradeMsi 'ProductVersion'
Check ($null -ne $upgradeVersion -and (Get-MsiProperty $UpgradeMsi 'UpgradeCode') -eq $upgradeCode) 'the upgrade MSI has no ProductVersion or an unexpected UpgradeCode'
$baselineDrivers = Get-DcoDriverPackages
$quarantineMarker = "fuzevpn-lifecycle-$([guid]::NewGuid().ToString('N')).txt"
$restartCodes = @()

if ($Scenario -eq 'PreviousRelease') {
  $previousVersion = Get-MsiProperty $PreviousReleaseMsi 'ProductVersion'
  Check ($null -ne $previousVersion -and (Get-MsiProperty $PreviousReleaseMsi 'UpgradeCode') -eq $upgradeCode) 'the released MSI has no ProductVersion or an unexpected UpgradeCode'
  if ([version]$upgradeVersion -lt [version]$previousVersion) {
    # A release published from another branch, or ahead of pubspec.yaml: an
    # upgrade to the DevTest MSI would be a downgrade. Skip, do not fail.
    Write-Host "::notice::The latest release ($previousVersion) is newer than the upgrade MSI ($upgradeVersion): upgrade from a release skipped."
    return
  }
  try {
    $script:step = 'previous release install'
    $restartCodes += Invoke-Msiexec 'previous-install' @('/i', "`"$PreviousReleaseMsi`"")
    [void](Assert-SingleProduct $previousVersion)
    Check ($null -ne (Get-ServiceConfiguration)) 'the previous release did not register its service'
    $script:step = 'upgrade from the previous release'
    $restartCodes += Invoke-Msiexec 'previous-upgrade' @('/i', "`"$UpgradeMsi`"")
    Assert-Installed $upgradeVersion (Get-MsiProperty $UpgradeMsi 'ProductCode')
    $script:step = 'uninstall after the release upgrade'
    $restartCodes += Invoke-Msiexec 'previous-uninstall' @('/x', (Assert-SingleProduct $upgradeVersion))
    Assert-Uninstalled $baselineDrivers
    Write-Host "Release upgrade passed: install $previousVersion, upgrade $upgradeVersion, uninstall. msiexec codes: $($restartCodes -join ',')"
  } finally {
    & pnputil.exe /enum-drivers > (Join-Path $LogDirectory 'pnputil-drivers-previous.txt') 2>&1
    Get-FuzeServices | Format-List * | Out-File -FilePath (Join-Path $LogDirectory 'services-previous.txt') -Encoding utf8
  }
  return
}

$baseVersion = Get-MsiProperty $BaseMsi 'ProductVersion'
Check ($null -ne $baseVersion -and [version]$upgradeVersion -gt [version]$baseVersion) "the upgrade MSI ($upgradeVersion) must be newer than the base MSI ($baseVersion)"
Check ((Get-MsiProperty $BaseMsi 'UpgradeCode') -eq $upgradeCode) 'unexpected UpgradeCode'
$sameVersion = Get-MsiProperty $SameVersionMsi 'ProductVersion'
Check ($sameVersion -eq $baseVersion -and (Get-MsiProperty $SameVersionMsi 'UpgradeCode') -eq $upgradeCode) 'the same-version MSI must share the base version and UpgradeCode'
$baseCode = Get-MsiProperty $BaseMsi 'ProductCode'
$sameVersionCode = Get-MsiProperty $SameVersionMsi 'ProductCode'
Check ($baseCode -and $sameVersionCode -and $baseCode -ne $sameVersionCode) 'same-version packages must have different ProductCodes'
$baseBundle = [IO.Path]::ChangeExtension($BaseMsi, '.exe')
$sameVersionBundle = [IO.Path]::ChangeExtension($SameVersionMsi, '.exe')
foreach ($path in @($baseBundle, $sameVersionBundle)) {
  Check (Test-Path -LiteralPath $path -PathType Leaf) "missing bundle: $path"
}
$report = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $SameVersionMsi) 'package-report.json') -Raw | ConvertFrom-Json
$gui = @($report.files | Where-Object Path -eq 'fuzevpn_windows.exe')
Check ($report.mode -eq 'devtest' -and $gui.Count -eq 1 -and $gui[0].Sha256 -match '^[0-9a-f]{64}$') 'missing GUI SHA-256 in the DevTest packaging report'
$expectedGuiHash = $gui[0].Sha256
$wintun = @($report.files | Where-Object Path -eq 'wintun.dll')
Check ($wintun.Count -eq 1 -and $wintun[0].Sha256 -match '^[0-9a-f]{64}$') 'missing wintun.dll SHA-256 in the DevTest packaging report'
$expectedWintunHash = $wintun[0].Sha256

try {
  $script:step = 'base EXE install'
  # Program Files itself, as Browse returns it: FuzeVPN adds its own folder.
  $restartCodes += Invoke-Bundle 'exe-install' $baseBundle -Variables @('DesktopShortcut=1', "InstallFolder=`"${env:ProgramFiles}`"")
  Assert-Installed $baseVersion $baseCode
  Check (Test-Path -LiteralPath $desktopShortcut -PathType Leaf) 'the EXE did not create the requested desktop shortcut'

  $script:step = 'same-version EXE upgrade'
  Set-SameVersionFixture $expectedGuiHash
  Remove-Item -LiteralPath $desktopShortcut -Force
  $restartCodes += Invoke-Bundle 'exe-same-version-upgrade' $sameVersionBundle
  Assert-SameVersionUpgrade $baseVersion $sameVersionCode $expectedGuiHash $expectedWintunHash
  Check (-not (Test-Path -LiteralPath $desktopShortcut)) 'the EXE upgrade recreated a deleted desktop shortcut'

  $script:step = 'EXE uninstall'
  $restartCodes += Invoke-Bundle 'exe-uninstall' $sameVersionBundle -Uninstall
  Assert-Uninstalled $baselineDrivers

  # A machine data root pre-created by an ordinary account must be renamed
  # aside and recreated protected, never reused (audit 1.3.1).
  $script:step = 'pre-created machine data'
  $precreated = $machineDataDirectories[1]
  [void][IO.Directory]::CreateDirectory($precreated)
  $acl = Get-Acl -LiteralPath $precreated
  # The string overload expects an account name. Use the well-known SID
  # directly so this fixture also works on localized Windows images.
  $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
  Set-Acl -LiteralPath $precreated -AclObject $acl
  [IO.File]::WriteAllText((Join-Path $precreated $quarantineMarker), 'pre-created by the lifecycle test')

  $script:step = 'install'
  $restartCodes += Invoke-Msiexec 'install' @('/i', "`"$BaseMsi`"", 'DESKTOP_SHORTCUT=1')
  Assert-Installed $baseVersion $baseCode
  Check (-not (Test-Path -LiteralPath (Join-Path $precreated $quarantineMarker))) 'a pre-created writable machine data root was reused'

  $script:step = 'same-version MSI upgrade'
  Set-SameVersionFixture $expectedGuiHash
  $restartCodes += Invoke-Msiexec 'msi-same-version-upgrade' @('/i', "`"$SameVersionMsi`"")
  Assert-SameVersionUpgrade $baseVersion $sameVersionCode $expectedGuiHash $expectedWintunHash

  $script:step = 'patch upgrade'
  $restartCodes += Invoke-Msiexec 'upgrade' @('/i', "`"$UpgradeMsi`"")
  $productCode = Assert-SingleProduct $upgradeVersion
  Assert-Installed $upgradeVersion
  Check (Test-Path -LiteralPath $desktopShortcut -PathType Leaf) 'the MSI upgrades did not keep the desktop shortcut'

  $script:step = 'repair'
  $removed = Join-Path $installDirectory 'licenses\Flutter-BSD-3-Clause.txt'
  Remove-Item -LiteralPath $removed, $desktopShortcut, $menuShortcut -Force
  # AUDIT151-97: a damaged application has no version left to read.
  [IO.File]::WriteAllText($installedGui, 'damaged by the lifecycle test')
  # The default repair mode (omus), with every file replaced. Without "s", MSI
  # creates no shortcut at all; the Start menu one shows that this repair does.
  $restartCodes += Invoke-Msiexec 'repair' @('/famus', $productCode)
  Check (Test-Path -LiteralPath $removed -PathType Leaf) 'repair did not restore a deleted file'
  Check (Test-Path -LiteralPath $menuShortcut -PathType Leaf) 'repair did not restore the Start menu shortcut'
  Check (-not (Test-Path -LiteralPath $desktopShortcut)) 'repair recreated a deleted desktop shortcut'
  Assert-Installed $upgradeVersion

  $script:step = 'uninstall'
  # AUDIT151-96: a first connection leaves this service registered and stopped.
  # The runner never connects, so the test registers it the same way.
  $tunnelImage = '"' + (Join-Path $installDirectory 'fuzevpn-tunnel.exe') + '" --fuzevpn-wireguard-service "' + (Join-Path $machineDataDirectories[0] 'FuzeVPN.conf') + '"'
  [void](New-Service -Name 'WireGuardTunnel$FuzeVPN' -BinaryPathName $tunnelImage -StartupType Manual)
  $restartCodes += Invoke-Msiexec 'uninstall' @('/x', $productCode)
  Assert-Uninstalled $baselineDrivers
  Write-Host "Installer lifecycle passed: same-version EXE and MSI upgrades at $baseVersion, patch upgrade to $upgradeVersion, repair, uninstall. Installer codes: $($restartCodes -join ',')"
} finally {
  # Remove the quarantined pre-created root, identified by its unique marker.
  Get-ChildItem -LiteralPath $programData -Directory -Force -ErrorAction SilentlyContinue |
    Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName $quarantineMarker) } |
    ForEach-Object { Write-Host "Quarantined pre-created root: $($_.FullName)"; Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
  # Inventory for the uploaded logs, whatever the outcome.
  & pnputil.exe /enum-drivers > (Join-Path $LogDirectory 'pnputil-drivers.txt') 2>&1
  Get-FuzeServices | Format-List * | Out-File -FilePath (Join-Path $LogDirectory 'services.txt') -Encoding utf8
}
