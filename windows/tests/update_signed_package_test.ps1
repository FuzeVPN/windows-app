# SPDX-License-Identifier: MPL-2.0
# Driver of fuzevpn_update_signed_package_test (see the .cpp for the trust
# model). Creates throwaway code-signing certificates in Cert:\CurrentUser\My
# only (no Root store, no machine store, no elevation), signs copies of the
# test executable, runs it with --fixtures, then removes every certificate,
# its private key and every copy, whatever the outcome.
# Compatible with Windows PowerShell 5.1 and PowerShell 7 on Windows.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$TestExecutable)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# CTest can start Windows PowerShell with a PowerShell 7 module directory
# first in PSModulePath. Load the provider from the running shell before
# the first Cert: access, including the cleanup of interrupted fixtures.
Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -ErrorAction Stop
[void](Get-PSDrive -Name Cert -PSProvider Certificate -ErrorAction Stop)

$TestExecutable = [IO.Path]::GetFullPath($TestExecutable)
if (-not (Test-Path -LiteralPath $TestExecutable -PathType Leaf)) { throw "Missing test executable: $TestExecutable" }
$tag = [guid]::NewGuid().ToString('N')
$marker = "FuzeVPN Signed Update Fixture $tag"
$fixtures = Join-Path ([IO.Path]::GetDirectoryName($TestExecutable)) "update-signed-fixtures\$tag"
$created = New-Object System.Collections.Generic.List[string]

# A run killed by the CTest timeout never reaches its finally block. Sweep
# the certificates (and keys) such earlier runs left: only this fixture's
# exact subject pattern, and only once they are hours old, so a concurrent
# run (fixtures live for seconds, NotBefore is 10 minutes back) is untouched.
$fixtureSubject = '^CN=FuzeVPN Signed Update Fixture [0-9a-f]{32} (Self|Root|Leaf|Leaf No CDP|User Root|Untrusted)$'
$staleBefore = (Get-Date).AddHours(-3)
foreach ($store in @('My', 'CA')) {
  foreach ($stale in @(Get-ChildItem -LiteralPath "Cert:\CurrentUser\$store" -ErrorAction SilentlyContinue |
      Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509Certificate2] -and $_.Subject -cmatch $fixtureSubject -and
        ($_.NotBefore -lt $staleBefore -or $_.NotAfter -lt (Get-Date)) })) {
    Write-Host "Removing a fixture certificate left by an interrupted run: $store $($stale.Thumbprint)"
    try {
      if ($store -eq 'My') { Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($stale.Thumbprint)" -DeleteKey -ErrorAction Stop }
      else { Remove-Item -LiteralPath "Cert:\CurrentUser\CA\$($stale.Thumbprint)" -ErrorAction Stop }
    } catch { Write-Host "WARNING: could not remove stale fixture certificate $($stale.Thumbprint): $($_.Exception.Message)" }
  }
}

# CRL distribution point extension (RFC 5280 4.2.1.13) with one URI. The
# fixture URI is a closed loopback port: the revocation check is attempted
# and reported offline, the one revocation outcome the default Authenticode
# policy accepts, and the one strict update verification must refuse.
function New-CrlDistributionPoint([string]$Uri) {
  function Wrap([byte]$Tag, [byte[]]$Content) {
    if ($Content.Length -gt 127) { throw 'Fixture CDP too long.' }
    return [byte[]](@($Tag, [byte]$Content.Length) + $Content)
  }
  $der = Wrap 0x30 (Wrap 0x30 (Wrap 0xA0 (Wrap 0xA0 (Wrap 0x86 ([Text.Encoding]::ASCII.GetBytes($Uri))))))
  return New-Object Security.Cryptography.X509Certificates.X509Extension('2.5.29.31', $der, $false)
}
$offlineCdp = New-CrlDistributionPoint 'http://127.0.0.1:9/fuzevpn-fixture.crl'

function New-FixtureCertificate([hashtable]$Parameters) {
  $common = @{
    CertStoreLocation = 'Cert:\CurrentUser\My'; KeyAlgorithm = 'RSA'; KeyLength = 2048
    HashAlgorithm = 'SHA256'; KeyExportPolicy = 'NonExportable'
    NotBefore = (Get-Date).AddMinutes(-10); NotAfter = (Get-Date).AddDays(1)
  }
  $certificate = New-SelfSignedCertificate @common @Parameters
  $created.Add($certificate.Thumbprint)
  if (-not $certificate.HasPrivateKey) { throw "Fixture certificate without private key: $($certificate.Subject)" }
  return $certificate
}
function Save-Certificate($Certificate, [string]$Path) {
  [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
  [IO.File]::WriteAllBytes($Path, $Certificate.RawData)
}
function New-SignedCopy([string]$Name, $Certificate) {
  $path = Join-Path $fixtures $Name
  Copy-Item -LiteralPath $TestExecutable -Destination $path
  # The test roots are untrusted on this machine, so the cmdlet reports
  # UnknownError after signing; only the embedded signer matters here.
  [void](Set-AuthenticodeSignature -LiteralPath $path -Certificate $Certificate -HashAlgorithm SHA256 -IncludeChain All)
  $signature = Get-AuthenticodeSignature -LiteralPath $path
  if ($null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $Certificate.Thumbprint) {
    throw "Could not sign the fixture $Name ($($signature.Status))."
  }
  return $path
}

$exitCode = 1
try {
  [void][IO.Directory]::CreateDirectory($fixtures)
  $self = New-FixtureCertificate @{ Type = 'CodeSigningCert'; Subject = "CN=$marker Self" }
  $root = New-FixtureCertificate @{ Type = 'Custom'; Subject = "CN=$marker Root"
    KeyUsage = @('CertSign', 'CRLSign', 'DigitalSignature'); TextExtension = @('2.5.29.19={critical}{text}ca=1&pathlength=0') }
  $leaf = New-FixtureCertificate @{ Type = 'CodeSigningCert'; Subject = "CN=$marker Leaf"; Signer = $root; Extension = @($offlineCdp) }
  # Same subject and CA, plus the Microsoft Artifact Signing identity EKU.
  $identity = New-FixtureCertificate @{ Type = 'Custom'; Subject = "CN=$marker Leaf"; Signer = $root; Extension = @($offlineCdp)
    KeyUsage = @('DigitalSignature'); TextExtension = @('2.5.29.37={text}1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.97.1.0') }
  # Same CA, no revocation source at all.
  $leafNoCdp = New-FixtureCertificate @{ Type = 'CodeSigningCert'; Subject = "CN=$marker Leaf No CDP"; Signer = $root }
  $userRoot = New-FixtureCertificate @{ Type = 'CodeSigningCert'; Subject = "CN=$marker User Root" }
  $untrusted = New-FixtureCertificate @{ Type = 'CodeSigningCert'; Subject = "CN=$marker Untrusted" }

  Save-Certificate $self (Join-Path $fixtures 'self.cer')
  Save-Certificate $root (Join-Path $fixtures 'root.cer')
  Save-Certificate $leaf (Join-Path $fixtures 'leaf.cer')
  Save-Certificate $identity (Join-Path $fixtures 'identity.cer')
  # Fixture trust: what the injected LocalMachine\Root store contains, and the
  # roots Authenticode is told to accept as if present in the user's store.
  Save-Certificate $self (Join-Path $fixtures 'machine-roots\self.cer')
  Save-Certificate $root (Join-Path $fixtures 'machine-roots\root.cer')
  Save-Certificate $self (Join-Path $fixtures 'user-roots\self.cer')
  Save-Certificate $root (Join-Path $fixtures 'user-roots\root.cer')
  Save-Certificate $userRoot (Join-Path $fixtures 'user-roots\user-root.cer')

  $signedSelf = New-SignedCopy 'self.exe' $self
  [void](New-SignedCopy 'chained.exe' $leaf)
  [void](New-SignedCopy 'chained-identity.exe' $identity)
  [void](New-SignedCopy 'chained-no-cdp.exe' $leafNoCdp)
  [void](New-SignedCopy 'user-root.exe' $userRoot)
  [void](New-SignedCopy 'untrusted.exe' $untrusted)
  Copy-Item -LiteralPath $TestExecutable -Destination (Join-Path $fixtures 'unsigned.exe')

  # Flip one byte of the first section's raw data (covered by the
  # Authenticode digest) in a copy of the signed package.
  $bytes = [IO.File]::ReadAllBytes($signedSelf)
  $pe = [BitConverter]::ToInt32($bytes, 0x3C)
  $optionalHeader = [BitConverter]::ToUInt16($bytes, $pe + 20)
  $firstSection = $pe + 24 + $optionalHeader
  $rawData = [BitConverter]::ToInt32($bytes, $firstSection + 20)
  if ($rawData -le 0 -or $rawData + 64 -ge $bytes.Length) { throw 'Unexpected PE layout for the tampered fixture.' }
  $bytes[$rawData + 32] = $bytes[$rawData + 32] -bxor 0x5A
  [IO.File]::WriteAllBytes((Join-Path $fixtures 'tampered.exe'), $bytes)

  & $TestExecutable --fixtures $fixtures
  $exitCode = $LASTEXITCODE
} catch {
  Write-Host "FAIL: $($_.Exception.Message)"
  $exitCode = 1
} finally {
  foreach ($thumbprint in $created) {
    $item = "Cert:\CurrentUser\My\$thumbprint"
    if (Test-Path -LiteralPath $item) {
      try { Remove-Item -LiteralPath $item -DeleteKey -ErrorAction Stop }
      catch { Write-Host "FAIL: could not remove fixture certificate $thumbprint ($($_.Exception.Message))"; $exitCode = 1 }
    }
    # New-SelfSignedCertificate also copies self-signed certificates to the
    # user's intermediate store (CurrentUser\CA, no confirmation prompt).
    $copy = "Cert:\CurrentUser\CA\$thumbprint"
    if (Test-Path -LiteralPath $copy) {
      try {
        if (-not (Get-Item -LiteralPath $copy).Subject.Contains($tag)) { throw 'unexpected subject' }
        Remove-Item -LiteralPath $copy -ErrorAction Stop
      } catch { Write-Host "FAIL: could not remove fixture certificate copy $thumbprint ($($_.Exception.Message))"; $exitCode = 1 }
    }
  }
  # Nothing with this run's marker may remain in any CurrentUser store.
  $left = @(Get-ChildItem -Path 'Cert:\CurrentUser' -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509Certificate2] -and $_.Subject.Contains($tag) })
  if ($left.Count) {
    Write-Host "FAIL: fixture certificates left behind: $(($left | ForEach-Object { $_.PSParentPath + ' ' + $_.Thumbprint }) -join '; ')"
    $exitCode = 1
  }
  if (Test-Path -LiteralPath $fixtures) { Remove-Item -LiteralPath $fixtures -Recurse -Force -ErrorAction SilentlyContinue }
}
exit $exitCode
