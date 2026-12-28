$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Import-Module (Join-Path $projectRoot 'installer\InstallerTools.psm1') -Force
function Assert([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Reject([scriptblock]$Action, [string]$Message) {
  $rejected = $false
  try { & $Action | Out-Null } catch { $rejected = $true }
  Assert $rejected $Message
}
foreach ($version in @('0.0.0','0.1.0','255.255.65535')) { Assert ((ConvertTo-PublicVersion $version) -ceq $version) "Version failed: $version" }
foreach ($version in @('1.2','1.2.3.4','1.2.3+1','256.2.3','1.256.3','1.2.65536','1.-2.3','1.2.3 ','01.2.3','1..3','1.2.x')) {
  Reject { ConvertTo-PublicVersion $version } "Invalid version accepted: $version"
}
Assert ((Get-StableGuid 'product:0.1.0') -ceq (Get-StableGuid 'product:0.1.0')) 'ProductCode must be deterministic.'
Assert ((Get-StableGuid 'product:0.1.0') -cne (Get-StableGuid 'product:0.1.1')) 'New public version must produce a new ProductCode.'
Reject { Assert-ProjectPath (Join-Path $projectRoot '..\outside.txt') $projectRoot } 'Out-of-scope path accepted.'
Reject { Assert-ProjectPath ($projectRoot + '-lookalike\outside.txt') $projectRoot } 'Prefix lookalike accepted.'
$temporary = Assert-ProjectPath (Join-Path $projectRoot '.toolchain\installer-runtime\temp\installer-tools-test') $projectRoot
[void][IO.Directory]::CreateDirectory($temporary)
$inventory = @(
  [pscustomobject]@{Path='fuzevpn_windows.exe';Length=1;Sha256='a'},
  [pscustomobject]@{Path='fuzevpn-service.exe';Length=1;Sha256='b'},
  [pscustomobject]@{Path='fuzevpn-update.exe';Length=1;Sha256='c'},
  [pscustomobject]@{Path='data\flutter_assets\A & B.txt';Length=1;Sha256='d'},
  [pscustomobject]@{Path='licenses\source.zip';Length=1;Sha256='e'}
)
$payloadPath = Join-Path $temporary 'payload.wxs'
Write-ReleasePayload $inventory $payloadPath
[xml]$payload = Get-Content -LiteralPath $payloadPath -Raw
$manager = [Xml.XmlNamespaceManager]::new($payload.NameTable)
$manager.AddNamespace('w','http://wixtoolset.org/schemas/v4/wxs')
$components = @($payload.SelectNodes('//w:Component', $manager))
Assert ($components.Count -eq 4) 'Only the separately authored service may be excluded from generated payload.'
Assert (@($components | ForEach-Object Guid | Select-Object -Unique).Count -eq 4) 'Component GUIDs must be unique.'
Assert (@($payload.SelectNodes('//w:File', $manager) | Where-Object Source -like '*A & B.txt').Count -eq 1) 'Payload must safely XML-encode filenames.'
$before = [IO.File]::ReadAllText($payloadPath)
Write-ReleasePayload $inventory $payloadPath
Assert ($before -ceq [IO.File]::ReadAllText($payloadPath)) 'Identical inputs must produce identical payload authoring.'
$fakeReport = Join-Path $temporary 'devtest-report.json'
'{"public":false,"mode":"devtest","signed_by":null}' | Set-Content -LiteralPath $fakeReport -Encoding UTF8
$manifestScript = Join-Path $projectRoot 'tools\new-windows-update-manifest.ps1'
Assert (Test-Path -LiteralPath $manifestScript -PathType Leaf) 'Manifest generator must exist before testing its refusal policy.'
$failure = ''
try { & $manifestScript -PackageReport $fakeReport -DownloadUrl 'https://example.com/FuzeVPN.exe' -OutputPath (Join-Path $temporary 'must-not-exist.json') } catch { $failure = $_.Exception.Message }
Assert ($failure -eq 'An unsigned DevTest package can never produce a public update manifest.') 'DevTest must fail for the expected publication policy, not an unrelated script error.'
Assert (-not (Test-Path -LiteralPath (Join-Path $temporary 'must-not-exist.json'))) 'Rejected manifest must not be written.'
$signingFixture = Join-Path $temporary 'runtime-signing'
[void][IO.Directory]::CreateDirectory($signingFixture)
$runtimeLibrary = Join-Path $signingFixture 'tunnel.dll'
Copy-Item -LiteralPath (Join-Path $projectRoot 'third_party\wireguard\1.1\amd64\tunnel.dll') -Destination $runtimeLibrary -Force
Assert ((Get-AuthenticodeSignature -LiteralPath $runtimeLibrary).Status -eq 'NotSigned') 'The local source-built tunnel fixture must be unsigned.'
$targets = @(Get-UnsignedRuntimeSigningFiles $signingFixture $projectRoot)
Assert ($targets.Count -eq 1 -and $targets[0] -ceq $runtimeLibrary) 'The locally built unsigned runtime must be selected for signing.'
$unsignedDependency = Join-Path $signingFixture 'flutter_windows.dll'
Copy-Item -LiteralPath $runtimeLibrary -Destination $unsignedDependency -Force
$expandedTargets = @(Get-UnsignedRuntimeSigningFiles $signingFixture $projectRoot)
Assert ($expandedTargets.Count -eq 2 -and $expandedTargets -contains $unsignedDependency) 'Unsigned third-party dependencies must also be signed for Store distribution.'
Remove-Item -LiteralPath $unsignedDependency
$vendorRuntime = Join-Path $projectRoot 'third_party\wireguard\1.1\amd64\wireguard.dll'
Copy-Item -LiteralPath $vendorRuntime -Destination $runtimeLibrary -Force
[void](Assert-SignedFile $runtimeLibrary)
$vendorHash = (Get-FileHash -LiteralPath $runtimeLibrary -Algorithm SHA256).Hash
Assert (@(Get-UnsignedRuntimeSigningFiles $signingFixture $projectRoot).Count -eq 0) 'A valid vendor signature must be retained, not selected for replacement.'
Assert ((Get-FileHash -LiteralPath $runtimeLibrary -Algorithm SHA256).Hash -ceq $vendorHash) 'Choosing signing targets must not change a signed vendor runtime.'
$tampered = [IO.File]::ReadAllBytes($runtimeLibrary)
$tampered[128] = $tampered[128] -bxor 1
[IO.File]::WriteAllBytes($runtimeLibrary, $tampered)
Assert ((Get-AuthenticodeSignature -LiteralPath $runtimeLibrary).Status -ne 'Valid') 'The signed fixture must be invalid after tampering.'
Reject { Get-UnsignedRuntimeSigningFiles $signingFixture $projectRoot } 'An invalid runtime signature must never be replaced by application signing.'
# AUDIT151-61: the package check must require the file replacement action in
# production as well: without it, MSI keeps installed files of a higher version.
function New-MsiFixture([string]$ProductCode, [string]$ReinstallMode, [int]$UpgradeAttributes) {
  function Row([hashtable]$Values) { [pscustomobject]$Values }
  $properties = [ordered]@{ ProductVersion='1.2.3'; ALLUSERS='1'; ProductCode=$ProductCode; FUZEVPN_DOWNGRADE='a'; FUZEVPN_WINDOWS_X64='b'; FUZEVPN_ROLLBACK='c'; FUZEVPN_SERVICE_NAME='d'; FUZEVPN_SERVICE_DESCRIPTION='e' }
  if ($ReinstallMode) { $properties['REINSTALLMODE'] = $ReinstallMode }
  $common = [ordered]@{ FindRelatedProducts=25; AppSearch=50; InitializeLocalization=99; LaunchConditions=100; CostInitialize=800; RestoreInstallFolder=998; InitializeDesktopShortcut=999; CostFinalize=1000 }
  $execute = [ordered]@{ InitializeMaintenance=1499; RollbackMaintenance=1501; BeginMaintenance=1502; StopServices=1900; InstallFiles=4000; InstallExecute=6500; RemoveExistingProducts=6501; CommitMaintenance=6597; InstallFinalize=6600 }
  $conditions = @{ RestoreInstallFolder='PREVIOUS_INSTALLFOLDER'; InitializeDesktopShortcut='DESKTOP_SHORTCUT = -1' }
  $steps = { param($Table) $Table.Keys | ForEach-Object { Row @{ Action=$_; Condition=[string]$conditions[$_]; Sequence=[string]$Table[$_] } } }
  return [pscustomobject]@{
    SummaryTemplate='x64;1033'
    Property=@($properties.Keys | ForEach-Object { Row @{ Property=$_; Value=$properties[$_] } })
    Upgrade=@((Row @{ ActionProperty='WIX_UPGRADE_DETECTED'; Language=''; VersionMin=''; VersionMax='1.2.3'; Attributes=[string]$UpgradeAttributes }),
      (Row @{ ActionProperty='WIX_DOWNGRADE_DETECTED'; Language=''; VersionMin='1.2.3'; VersionMax=''; Attributes='2' }))
    LaunchCondition=@(Row @{ Condition='NOT RollbackDisabled' })
    File=@(Row @{ File='a' })
    AppSearch=@(Row @{ Property='PREVIOUS_INSTALLFOLDER'; Signature_='PreviousInstallFolder' })
    CompLocator=@(Row @{ Signature_='PreviousInstallFolder'; ComponentId='{7BFDFB64-AEB8-4957-8C31-F4B4C62EE911}'; Type='1' })
    Signature=@(); RegLocator=@()
    CustomAction=@((Row @{ Action='RestoreInstallFolder'; Type='51'; Source='INSTALLFOLDER'; Target='[PREVIOUS_INSTALLFOLDER]' }),
      (Row @{ Action='SetUpgradeFileMode'; Type='51'; Source='REINSTALLMODE'; Target='amus' }),
      (Row @{ Action='RollbackMaintenance'; Type='11521'; Source=''; Target='' }), (Row @{ Action='BeginMaintenance'; Type='11265'; Source=''; Target='' }),
      (Row @{ Action='CommitMaintenance'; Type='11777'; Source=''; Target='' }))
    InstallUISequence=@(& $steps $common)
    InstallExecuteSequence=@(& $steps $common) + @(Row @{ Action='SetUpgradeFileMode'; Condition='NOT Installed AND WIX_UPGRADE_DETECTED'; Sequence='799' }) + @(& $steps $execute)
    ServiceInstall=@(Row @{ Name='FuzeVPNService'; StartType='4'; Arguments='--fuzevpn-vpn-service' })
    Component=@(Row @{ Attributes='256' })
  }
}
function New-ProductionMsi { New-MsiFixture (Get-StableGuid 'product:1.2.3') '' 1 }
function New-DevTestMsi { New-MsiFixture '{11111111-2222-4333-8444-555555555555}' 'amus' 513 }
$msiFailure = ''
try { Assert-MsiInspection (New-ProductionMsi) '1.2.3' 1 } catch { $msiFailure = $_.Exception.Message }
Assert ($msiFailure -ceq '') "AUDIT151-61: a production package that replaces every file on upgrade must be accepted: $msiFailure"
Assert-MsiInspection (New-DevTestMsi) '1.2.3' 1 -DevTest
foreach ($package in @(@{ New=${function:New-ProductionMsi}; DevTest=$false }, @{ New=${function:New-DevTestMsi}; DevTest=$true })) {
  foreach ($defect in @(
      { param($Msi) $Msi.CustomAction = @($Msi.CustomAction | Where-Object Action -ne 'SetUpgradeFileMode') },
      { param($Msi) $Msi.InstallExecuteSequence = @($Msi.InstallExecuteSequence | Where-Object Action -ne 'SetUpgradeFileMode') },
      { param($Msi) ($Msi.CustomAction | Where-Object Action -eq 'SetUpgradeFileMode').Target = 'omus' },
      { param($Msi) ($Msi.InstallExecuteSequence | Where-Object Action -eq 'SetUpgradeFileMode').Sequence = '801' },
      { param($Msi) ($Msi.InstallExecuteSequence | Where-Object Action -eq 'SetUpgradeFileMode').Condition = '' })) {
    $msi = & $package.New
    & $defect $msi
    $msiFailure = ''
    try { Assert-MsiInspection $msi '1.2.3' 1 -DevTest:$package.DevTest } catch { $msiFailure = $_.Exception.Message }
    Assert ($msiFailure -ceq 'MSI upgrades must set the file replacement mode before costing.') "AUDIT151-61: an incomplete replacement mode must be refused (DevTest=$($package.DevTest)): $defect / $msiFailure"
  }
}
Reject { Assert-MsiInspection (New-MsiFixture (Get-StableGuid 'product:1.2.3') 'amus' 1) '1.2.3' 1 } 'A production package must not force the replacement mode of a repair.'
Write-Host 'Installer tooling tests passed. No installer, service, driver or network operation was executed.'
