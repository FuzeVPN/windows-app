# SPDX-License-Identifier: MPL-2.0
Set-StrictMode -Version Latest

function Get-FuzeProjectRoot {
  [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
}

function Get-FuzeDependencyPins {
  Get-Content -LiteralPath (Join-Path $PSScriptRoot 'dependency-pins.json') -Raw | ConvertFrom-Json
}

function Get-FuzeBuildPlan {
  param([Parameter(Mandatory)][ValidateSet('x64','arm64','both')][string]$Architecture)
  $names = if ($Architecture -eq 'both') { 'x64','arm64' } else { $Architecture.ToLowerInvariant() }
  $targets = foreach ($name in $names) {
    [pscustomobject]@{
      Architecture = $name
      FlutterPlatform = "windows-$name"
      GeneratorPlatform = if ($name -eq 'arm64') { 'ARM64' } else { 'x64' }
    }
  }
  [pscustomobject]@{
    # Flutter configures the x64 host even for an ARM64-only output.
    BootstrapArchitecture = if ('arm64' -in $names) { 'both' } else { 'x64' }
    Targets = @($targets)
  }
}

function Invoke-FuzeChecked {
  param([Parameter(Mandatory)][string]$FilePath, [string[]]$Arguments = @())
  & $FilePath @Arguments
  if ($LASTEXITCODE -ne 0) { throw "Build tool failed with exit code ${LASTEXITCODE}: $FilePath" }
}

function Restore-FuzeEnvironment {
  param([Parameter(Mandatory)][Collections.IDictionary]$Saved, [string[]]$Names = @($Saved.Keys))
  # PowerShell passes $null to a .NET string as an empty string, and newer .NET
  # runtimes then keep the variable, empty. A variable that was absent must be
  # absent again: pub reads an empty PUB_CACHE as the current directory.
  foreach ($name in $Names) {
    if ($null -eq $Saved[$name]) { Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue }
    else { [Environment]::SetEnvironmentVariable($name, $Saved[$name], 'Process') }
  }
}

function Assert-FuzeHash {
  param([Parameter(Mandatory)][string]$Path, [ValidateSet('SHA256','SHA512')][string]$Algorithm = 'SHA256', [Parameter(Mandatory)][string]$Hash)
  $length = if ($Algorithm -eq 'SHA256') {64} else {128}
  if ($Hash -notmatch "^[0-9a-fA-F]{$length}$" -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "Missing file or invalid expected hash: $Path"
  }
  if ((Get-FileHash -LiteralPath $Path -Algorithm $Algorithm).Hash -ine $Hash) {
    throw "Dependency hash mismatch: $Path. The file was not used; remove the corrupt cached download before retrying."
  }
}

function Assert-FuzeDcoDependency {
  $root = Get-FuzeProjectRoot
  $pin = (Get-FuzeDependencyPins).openvpn_dco
  Assert-FuzeHash -Path (Join-Path $root $pin.source_archive) -Hash $pin.source_hash
  $manifest = Get-Content -LiteralPath (Join-Path $root $pin.payload_manifest) -Raw | ConvertFrom-Json
  if ($manifest.Version -cne $pin.version -or $manifest.SourceCommit -cne $pin.commit) {
    throw 'The bundled DCO provenance does not match the dependency pin.'
  }
  $files = @($manifest.Files)
  if ($files.Count -ne 12) { throw 'The bundled DCO manifest must cover all four driver variants.' }
  foreach ($arch in @('amd64','arm64')) {
    foreach ($variant in @('win10','win11')) {
      foreach ($name in @('ovpn-dco.cat','ovpn-dco.inf','ovpn-dco.sys')) {
        $relative = "$arch/$variant/$name"
        $entry = @($files | Where-Object Path -CEQ $relative)
        if ($entry.Count -ne 1) { throw "Missing or duplicate bundled DCO manifest entry: $relative" }
        Assert-FuzeHash -Path (Join-Path (Join-Path $root $pin.directory) $relative) -Hash $entry[0].Sha256
      }
    }
  }
}

function Assert-FuzeSplitTunnelDependency {
  # The Mullvad split tunnel driver (excluded applications): unmodified vendor
  # binaries, checked against the committed manifest and its source archive.
  $root = Get-FuzeProjectRoot
  $pin = (Get-FuzeDependencyPins).mullvad_split_tunnel
  if ($null -eq $pin -or $pin.version -cnotmatch '^\d+\.\d+\.\d+\.\d+$' -or
      $pin.directory -cne "third_party/mullvad-split-tunnel/$($pin.version)" -or
      $pin.commit -cnotmatch '^[0-9a-f]{40}$' -or $pin.license -cne 'MPL-2.0') {
    throw 'The split tunnel driver dependency pin is missing or invalid.'
  }
  Assert-FuzeHash -Path (Join-Path $root $pin.source_archive) -Hash $pin.source_hash
  $manifest = Get-Content -LiteralPath (Join-Path $root $pin.payload_manifest) -Raw | ConvertFrom-Json
  if ($manifest.Version -cne $pin.version -or $manifest.SourceCommit -cne $pin.commit -or
      $manifest.BinariesCommit -cne $pin.binaries_commit) {
    throw 'The bundled split tunnel driver provenance does not match the dependency pin.'
  }
  $files = @($manifest.Files)
  if ($files.Count -ne 6) { throw 'The bundled split tunnel driver manifest must cover both architectures.' }
  foreach ($arch in @('amd64','arm64')) {
    foreach ($name in @('mullvad-split-tunnel.cat','mullvad-split-tunnel.inf','mullvad-split-tunnel.sys')) {
      $relative = "$arch/$name"
      $entry = @($files | Where-Object Path -CEQ $relative)
      if ($entry.Count -ne 1) { throw "Missing or duplicate split tunnel driver manifest entry: $relative" }
      Assert-FuzeHash -Path (Join-Path (Join-Path $root $pin.directory) $relative) -Hash $entry[0].Sha256
    }
  }
  # Every vendored file must reach a commit: a broad rule such as *.sys or
  # *.cat would leave every clean checkout without the driver. Checked only in
  # a Git work tree (a source archive has no .git).
  $git = Get-Command git.exe -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($git -and (Test-Path -LiteralPath (Join-Path $root '.git'))) {
    $directory = Join-Path $root $pin.directory
    $vendored = @(Get-ChildItem -LiteralPath $directory -File -Recurse | ForEach-Object {
      $pin.directory + '/' + $_.FullName.Substring($directory.Length).TrimStart('\', '/').Replace('\', '/')
    })
    $ignored = @(& $git.Source -C $root check-ignore --no-index -- @vendored)
    if ($LASTEXITCODE -gt 1) { throw 'Git could not check the split tunnel driver files against .gitignore.' }
    if ($ignored.Count -gt 0) { throw "Git ignores vendored split tunnel driver files: $($ignored -join ', ')" }
  }
}

function Get-FuzeWireGuardPins {
  # Hashes come from the committed provenance files; the publisher identity of
  # the vendor-signed WireGuardNT DLL comes from dependency-pins.json and must
  # agree with the recorded vendor signature provenance.
  $root = Get-FuzeProjectRoot
  $pin = (Get-FuzeDependencyPins).wireguard
  if ($null -eq $pin -or $pin.publisher_subject -isnot [string] -or -not $pin.publisher_subject.StartsWith('CN=WireGuard LLC, ', [StringComparison]::Ordinal) -or
      $pin.publisher_thumbprint -cnotmatch '^[0-9A-F]{40}$' -or $pin.source_commit -cnotmatch '^[0-9a-f]{40}$' -or $pin.driver_version -cnotmatch '^\d+\.\d+$') {
    throw 'The WireGuard dependency pin is missing or invalid.'
  }
  $directory = Join-Path $root $pin.directory
  $tunnels = @(Get-Content -LiteralPath (Join-Path $root $pin.tunnel_provenance) -Raw | ConvertFrom-Json | ForEach-Object { $_ })
  $vendor = @(Get-Content -LiteralPath (Join-Path $root $pin.vendor_signature_provenance) -Raw | ConvertFrom-Json | ForEach-Object { $_ })
  $architectures = [ordered]@{}
  foreach ($arch in @(@{ Name = 'amd64'; Machine = '0x8664' }, @{ Name = 'arm64'; Machine = '0xAA64' })) {
    $tunnel = @($tunnels | Where-Object { $_.Architecture -ceq $arch.Name })
    if ($tunnel.Count -ne 1 -or $tunnel[0].Machine -cne $arch.Machine -or $tunnel[0].SourceCommit -cne $pin.source_commit -or
        $tunnel[0].SignatureStatus -cne 'NotSigned' -or $tunnel[0].Sha256 -cnotmatch '^[0-9a-f]{64}$') {
      throw "Invalid WireGuard tunnel provenance for $($arch.Name)."
    }
    $relative = "wireguard-nt-$($pin.driver_version).zip.extracted\wireguard-nt\bin\$($arch.Name)\wireguard.dll"
    $driver = @($vendor | Where-Object { $_.RelativePath -ceq $relative })
    if ($driver.Count -ne 1 -or $driver[0].Machine -cne $arch.Machine -or $driver[0].SignatureStatus -cne 'Valid' -or $driver[0].Timestamped -ne $true -or
        $driver[0].Publisher -cne $pin.publisher_subject -or $driver[0].SignerThumbprint -cne $pin.publisher_thumbprint -or $driver[0].Sha256 -cnotmatch '^[0-9a-f]{64}$') {
      throw "The WireGuardNT vendor signature provenance for $($arch.Name) does not match the pinned publisher."
    }
    $architectures[$arch.Name] = [pscustomobject]@{
      Architecture = $arch.Name; Machine = [Convert]::ToUInt16($arch.Machine.Substring(2), 16)
      TunnelPath = Join-Path $directory "$($arch.Name)/tunnel.dll"; TunnelSha256 = $tunnel[0].Sha256
      DriverPath = Join-Path $directory "$($arch.Name)/wireguard.dll"; DriverSha256 = $driver[0].Sha256
    }
  }
  return [pscustomobject]@{ Directory = $directory; SourceArchive = (Join-Path $root $pin.source_archive); SourceHash = $pin.source_hash
    SourceCommit = $pin.source_commit; PublisherSubject = $pin.publisher_subject; PublisherThumbprint = $pin.publisher_thumbprint; Architectures = $architectures }
}

function Assert-FuzeWireGuardSignature {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Pins)
  # WireGuardNT is redistributed only with its own timestamped WireGuard LLC
  # signature; it is never re-signed under the application publisher.
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $null -eq $signature.TimeStamperCertificate) {
    throw "WireGuardNT requires its valid timestamped vendor signature: $Path ($($signature.Status))"
  }
  if ($signature.SignerCertificate.Subject -cne $Pins.PublisherSubject -or $signature.SignerCertificate.Thumbprint -ine $Pins.PublisherThumbprint) {
    throw "Unexpected WireGuardNT publisher: $Path"
  }
  $eku = @($signature.SignerCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object Value)
  if ($eku -notcontains '1.3.6.1.5.5.7.3.3') { throw "Code signing EKU required for WireGuardNT: $Path" }
  return $signature
}

function Assert-FuzeWireGuardDependency {
  # The prebuilt WireGuard DLLs are build inputs copied into every package:
  # tunnel.dll must be the recorded source build and wireguard.dll the
  # recorded vendor-signed WireGuardNT release, before anything is built.
  $pins = Get-FuzeWireGuardPins
  $root = Get-FuzeProjectRoot
  if (-not ([IO.Path]::GetFullPath($pins.Directory)).StartsWith([IO.Path]::GetFullPath($root) + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The WireGuard dependency must stay inside this checkout.'
  }
  Assert-FuzeHash -Path $pins.SourceArchive -Hash $pins.SourceHash
  $sources = @(Get-Content -LiteralPath (Join-Path $pins.Directory 'source-provenance.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
  $source = @($sources | Where-Object { $_.Name -ceq [IO.Path]::GetFileName($pins.SourceArchive) })
  if ($source.Count -ne 1 -or $source[0].Sha256 -cne $pins.SourceHash -or $source[0].Commit -cne $pins.SourceCommit) {
    throw 'The WireGuard source provenance does not match the dependency pin.'
  }
  foreach ($arch in $pins.Architectures.Values) {
    Assert-FuzeHash -Path $arch.TunnelPath -Hash $arch.TunnelSha256
    if ((Get-AuthenticodeSignature -LiteralPath $arch.TunnelPath).Status -ne 'NotSigned') { throw "The bundled source-built tunnel.dll must be unsigned: $($arch.TunnelPath)" }
    Assert-FuzeHash -Path $arch.DriverPath -Hash $arch.DriverSha256
    [void](Assert-FuzeWireGuardSignature -Path $arch.DriverPath -Pins $pins)
  }
}

function Assert-FuzeVcpkgTool {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Pin, [Parameter(Mandatory)][string]$VcpkgRoot)
  # bootstrap-vcpkg.bat downloads vcpkg.exe without any hash. The pinned vcpkg
  # commit names the tool release; the executable itself is pinned by hash.
  $metadata = Get-Content -LiteralPath (Join-Path $VcpkgRoot 'scripts/vcpkg-tool-metadata.txt') -Raw
  $tag = [regex]::Match($metadata, '(?m)^VCPKG_TOOL_RELEASE_TAG=([0-9]{4}-[0-9]{2}-[0-9]{2})\s*$')
  if (-not $tag.Success -or $tag.Groups[1].Value -cne $Pin.release_tag -or $Pin.url -cne "https://github.com/microsoft/vcpkg-tool/releases/download/$($Pin.release_tag)/vcpkg.exe") {
    throw 'The pinned vcpkg tool release does not match the pinned vcpkg commit.'
  }
  Assert-FuzeHash -Path $Path -Algorithm $Pin.algorithm -Hash $Pin.hash
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
      $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -cne $Pin.publisher) {
    throw "vcpkg.exe must carry a valid $($Pin.publisher) signature: $Path"
  }
}

function Initialize-FuzeVcpkgTool {
  param([Parameter(Mandatory)][string]$VcpkgRoot, [Parameter(Mandatory)]$Pin, [switch]$Offline, [string[]]$DownloadSeeds = @())
  # An existing executable is verified and never replaced automatically.
  $vcpkg = Join-Path $VcpkgRoot 'vcpkg.exe'
  if (-not (Test-Path -LiteralPath $vcpkg -PathType Leaf)) {
    $cached = Get-FuzePinnedDownload -Pin $Pin -Offline:$Offline -DownloadSeeds $DownloadSeeds
    Assert-FuzeVcpkgTool -Path $cached -Pin $Pin -VcpkgRoot $VcpkgRoot
    $temporary = "$vcpkg.$([guid]::NewGuid().ToString('N')).tmp"
    try { Copy-Item -LiteralPath $cached -Destination $temporary; Move-Item -LiteralPath $temporary -Destination $vcpkg }
    finally { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary } }
    # Same opt-out as bootstrap-vcpkg.bat -disableMetrics.
    [IO.File]::WriteAllText((Join-Path $VcpkgRoot 'vcpkg.disable-metrics'), '')
  }
  try { Assert-FuzeVcpkgTool -Path $vcpkg -Pin $Pin -VcpkgRoot $VcpkgRoot }
  catch { throw "$($_.Exception.Message) Delete $vcpkg to restore the pinned executable." }
  return $vcpkg
}

function Get-FuzeArtifactTreeFiles {
  param([Parameter(Mandatory)][string]$Path)
  # Lists every regular file below $Path without ever entering a junction or
  # symbolic link: each entry is checked before a directory is descended, so a
  # reparse point is refused instead of followed (or looped through).
  $root = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath($Path).TrimEnd('\'))
  if (-not $root.Exists) { throw "Missing artifact tree: $Path" }
  if ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point in an artifact tree: $($root.FullName)" }
  $files = [Collections.Generic.List[IO.FileInfo]]::new()
  $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
  $pending.Push($root)
  while ($pending.Count) {
    foreach ($entry in $pending.Pop().EnumerateFileSystemInfos()) {
      if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point in an artifact tree: $($entry.FullName)" }
      if ($entry -is [IO.DirectoryInfo]) { $pending.Push($entry) } else { $files.Add($entry) }
    }
  }
  return ,$files.ToArray()
}

function Get-FuzeArtifactTreeDigest {
  param([Parameter(Mandatory)][string]$Path)
  # SHA-256 over the sorted "<file sha256>  <relative path>" lines of a tree.
  # Paths are compared like Windows does (case-insensitively), so the digest
  # of a tree extracted by the Flutter tool equals the one of the archives.
  $root = [IO.Path]::GetFullPath($Path).TrimEnd('\')
  $lines = [Collections.Generic.List[string]]::new()
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    foreach ($file in (Get-FuzeArtifactTreeFiles -Path $root)) {
      $relative = $file.FullName.Substring($root.Length + 1).Replace('\', '/').ToLowerInvariant()
      $stream = [IO.File]::OpenRead($file.FullName)
      try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() } finally { $stream.Dispose() }
      $lines.Add("$hash  $relative")
    }
    if (-not $lines.Count) { throw "An artifact tree cannot be empty: $Path" }
    $lines.Sort([StringComparer]::Ordinal)
    $text = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n") + "`n")
    return [BitConverter]::ToString($sha.ComputeHash($text)).Replace('-', '').ToLowerInvariant()
  } finally { $sha.Dispose() }
}

function Get-FuzeArtifactTreeProblem {
  param([Parameter(Mandatory)][string]$Destination, [Parameter(Mandatory)][string]$Sha256)
  # Returns $null when the directory holds exactly the pinned tree, otherwise
  # a reason. Needs no archive, so an exact tree also verifies offline.
  if ($Sha256 -cnotmatch '^[0-9a-f]{64}$') { throw "Invalid pinned artifact tree digest for $Destination." }
  if (-not (Test-Path -LiteralPath $Destination)) { return 'missing' }
  try { $digest = Get-FuzeArtifactTreeDigest -Path $Destination } catch { return $_.Exception.Message }
  if ($digest -cne $Sha256) { return "different contents (tree digest $digest)" }
  return $null
}

function Test-FuzeRelativeArtifactPath([string]$Path) {
  return ($Path -and -not [IO.Path]::IsPathRooted($Path) -and -not $Path.Contains('\') -and -not $Path.Contains(':') -and -not ($Path.Split('/') -contains '..') -and -not ($Path.Split('/') -contains '.') -and -not ($Path.Split('/') -contains ''))
}

function Expand-FuzePinnedArtifactGroup {
  param([Parameter(Mandatory)][object[]]$Artifacts, [Parameter(Mandatory)][string]$Destination, [switch]$Offline, [string[]]$DownloadSeeds = @())
  # Extracts hash-verified archives in order into an empty directory, then
  # removes the files the Flutter tool itself deletes after extraction.
  if (Test-Path -LiteralPath $Destination) { throw "Artifact staging directory already exists: $Destination" }
  [void][IO.Directory]::CreateDirectory($Destination)
  foreach ($artifact in $Artifacts) {
    $prefix = if ($artifact.PSObject.Properties['prefix']) { [string]$artifact.prefix } else { '' }
    $format = if ($artifact.PSObject.Properties['format']) { [string]$artifact.format } else { 'zip' }
    $archive = Get-FuzePinnedDownload -Pin $artifact -Offline:$Offline -DownloadSeeds $DownloadSeeds
    if ($format -ceq 'zip') {
      Expand-FuzeZip -Archive $archive -Destination $Destination -Prefix $prefix
    } elseif ($format -ceq 'tgz') {
      if ($prefix) { throw "A prefix is not supported for the tgz artifact $($artifact.name)." }
      # bsdtar refuses absolute and parent paths; links are refused below by
      # the tree walk. The archive was hash-verified first.
      $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
      & $tar -x -z -f $archive -C $Destination
      if ($LASTEXITCODE -ne 0) { throw "Could not extract the pinned artifact $($artifact.name)." }
    } else { throw "Unsupported pinned artifact format for $($artifact.name): $format" }
    if ($artifact.PSObject.Properties['exclude']) {
      foreach ($excluded in @($artifact.exclude)) {
        if (-not (Test-FuzeRelativeArtifactPath ([string]$excluded))) { throw "Invalid excluded path for $($artifact.name): $excluded" }
        $path = Join-Path $Destination $excluded
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
      }
    }
  }
}

function Remove-FuzeDirectoryTree([IO.DirectoryInfo]$Directory) {
  # Deletes a tree bottom-up; a junction or symbolic link is removed as a link,
  # never entered, so nothing outside the tree can be deleted through it.
  foreach ($entry in $Directory.GetFileSystemInfos()) {
    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
      if ($entry -is [IO.DirectoryInfo]) { [IO.Directory]::Delete($entry.FullName, $false) } else { [IO.File]::Delete($entry.FullName) }
      continue
    }
    if ($entry.Attributes -band [IO.FileAttributes]::ReadOnly) { $entry.Attributes = $entry.Attributes -band -bnot [IO.FileAttributes]::ReadOnly }
    if ($entry -is [IO.DirectoryInfo]) { Remove-FuzeDirectoryTree $entry } else { [IO.File]::Delete($entry.FullName) }
  }
  [IO.Directory]::Delete($Directory.FullName, $false)
}

function Remove-FuzeArtifactDirectory([string]$Path) {
  $directory = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath($Path).TrimEnd('\'))
  if (-not $directory.Exists) {
    if ([IO.File]::Exists($directory.FullName)) { throw "A pinned artifact tree must be a directory: $Path" }
    return
  }
  if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "A pinned artifact tree cannot be a reparse point: $Path" }
  Remove-FuzeDirectoryTree $directory
}

function Get-FuzePinnedArtifactGroupDigest {
  param([Parameter(Mandatory)][object[]]$Artifacts, [switch]$Offline, [string[]]$DownloadSeeds = @())
  # The tree digest the given archives produce, for refreshing the
  # flutter_artifact_trees pins from verified archives.
  $staging = Join-Path (Get-FuzeProjectRoot) ('build/artifact-digest-' + [guid]::NewGuid().ToString('N'))
  try {
    Expand-FuzePinnedArtifactGroup -Artifacts $Artifacts -Destination $staging -Offline:$Offline -DownloadSeeds $DownloadSeeds
    return Get-FuzeArtifactTreeDigest -Path $staging
  } finally { Remove-FuzeArtifactDirectory $staging }
}

function Sync-FuzePinnedArtifactTrees {
  param([Parameter(Mandatory)][object[]]$Artifacts, [Parameter(Mandatory)][string]$Root, $TreeDigests = $null, [switch]$Offline, [string[]]$DownloadSeeds = @())
  # Each destination below $Root must hold exactly its pinned tree (digest of
  # the pinned archives). A tree that differs (for example an unverified tool
  # download) is rebuilt from the hash-verified archives in a staging
  # directory and swapped in; it is never trusted as is. Archives are only
  # needed when a tree differs, so -Offline works with exact trees alone.
  if ($null -eq $TreeDigests) { $TreeDigests = (Get-FuzeDependencyPins).flutter_artifact_trees }
  if ($null -eq $TreeDigests) { throw 'Pinned artifact tree digests are required.' }
  $checkout = [IO.Path]::GetFullPath((Get-FuzeProjectRoot)) + [IO.Path]::DirectorySeparatorChar
  $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
  if (-not ($rootPath + '\').StartsWith($checkout, [StringComparison]::OrdinalIgnoreCase)) { throw 'Pinned artifact trees must stay inside this checkout.' }
  $groups = [ordered]@{}
  foreach ($artifact in $Artifacts) {
    $destination = [string]$artifact.destination
    if (-not (Test-FuzeRelativeArtifactPath $destination)) { throw "Invalid pinned artifact destination: $destination" }
    if (-not $groups.Contains($destination)) { $groups[$destination] = [Collections.Generic.List[object]]::new() }
    $groups[$destination].Add($artifact)
  }
  foreach ($destination in $groups.Keys) {
    $digest = $null
    if ($TreeDigests -is [Collections.IDictionary]) {
      if ($TreeDigests.Contains($destination)) { $digest = [string]$TreeDigests[$destination] }
    } elseif ($TreeDigests.PSObject.Properties[$destination]) { $digest = [string]$TreeDigests.$destination }
    if (-not $digest) { throw "No pinned tree digest for the artifact destination $destination." }
    $target = [IO.Path]::GetFullPath((Join-Path $rootPath $destination))
    if (-not $target.StartsWith($rootPath + '\', [StringComparison]::OrdinalIgnoreCase)) { throw "Invalid pinned artifact destination: $destination" }
    $problem = Get-FuzeArtifactTreeProblem -Destination $target -Sha256 $digest
    if ($null -eq $problem) { continue }
    if ($problem -cne 'missing') { Write-Warning "Replacing $destination with its pinned archives ($problem)." }
    $staging = Join-Path ([IO.Path]::GetDirectoryName($target)) ('.' + [IO.Path]::GetFileName($target) + '.fuze-staging')
    Remove-FuzeArtifactDirectory $staging
    try {
      Expand-FuzePinnedArtifactGroup -Artifacts @($groups[$destination]) -Destination $staging -Offline:$Offline -DownloadSeeds $DownloadSeeds
      $staged = Get-FuzeArtifactTreeProblem -Destination $staging -Sha256 $digest
      if ($null -ne $staged) { throw "The pinned archives of $destination do not produce its pinned tree ($staged); refresh flutter_artifact_trees." }
      Remove-FuzeArtifactDirectory $target
      [IO.Directory]::Move($staging, $target)
    } finally { Remove-FuzeArtifactDirectory $staging }
    $problem = Get-FuzeArtifactTreeProblem -Destination $target -Sha256 $digest
    if ($null -ne $problem) { throw "The pinned artifact tree $destination could not be verified ($problem)." }
  }
}

function Get-FuzeFlutterArtifactPins {
  param([Parameter(Mandatory)][string]$FlutterRoot, [switch]$IncludeArm64, $Pins = $null)
  # The pinned Flutter cache artifacts (destinations relative to bin/cache),
  # checked against the versions the pinned Flutter checkout itself names.
  if ($null -eq $Pins) { $Pins = Get-FuzeDependencyPins }
  $internal = Join-Path $FlutterRoot 'bin/internal'
  if ([IO.File]::ReadAllText((Join-Path $internal 'engine.version')).Trim() -cne $Pins.flutter.engine) { throw 'The pinned Flutter checkout does not name the pinned engine revision.' }
  # Universal artifacts that the Flutter tool always installs outside the
  # engine directory: Material fonts (shipped in the app) and Gradle wrapper.
  $universalUrls = @{}
  foreach ($entry in @(@('artifacts/material_fonts','material_fonts.version'), @('artifacts/gradle_wrapper','gradle_wrapper.version'))) {
    $universalUrls[$entry[0]] = 'https://storage.googleapis.com/' + [IO.File]::ReadAllText((Join-Path $internal $entry[1])).Trim()
  }
  $hostArtifacts = @($Pins.flutter_host_artifacts)
  foreach ($artifact in $hostArtifacts + @($Pins.arm64_engine_artifacts)) {
    $url = [string]$artifact.url
    $universal = $universalUrls.ContainsKey([string]$artifact.destination) -and $url -ceq $universalUrls[[string]$artifact.destination]
    if (-not $universal -and -not $url.StartsWith("https://storage.googleapis.com/flutter_infra_release/flutter/$($Pins.flutter.engine)/", [StringComparison]::Ordinal)) { throw "Pinned Flutter artifact $($artifact.name) does not belong to the pinned engine revision." }
  }
  foreach ($destination in $universalUrls.Keys) {
    if (@($hostArtifacts | Where-Object { $_.destination -ceq $destination -and $_.url -ceq $universalUrls[$destination] }).Count -ne 1) { throw "The Flutter artifact $destination of the pinned checkout is not pinned." }
  }
  if (@($hostArtifacts | Where-Object { $_.destination -ceq 'dart-sdk' }).Count -ne 1) { throw 'The Dart SDK of the pinned engine must be pinned exactly once.' }
  $artifacts = $hostArtifacts
  if ($IncludeArm64) {
    foreach ($artifact in @($Pins.arm64_engine_artifacts)) {
      $copy = $artifact.PSObject.Copy()
      $copy.destination = 'artifacts/engine/' + $artifact.destination
      $artifacts += $copy
    }
  }
  return ,$artifacts
}

function Initialize-FuzePinnedDartSdk {
  param([Parameter(Mandatory)][string]$FlutterRoot, [switch]$Offline, [string[]]$DownloadSeeds = @(), $Pins = $null)
  # Call before the first flutter.bat run. flutter.bat downloads and runs a
  # Dart SDK, without integrity check, whenever bin/cache/engine-dart-sdk.stamp
  # differs from the engine revision. The SDK is instead always verified (and
  # if needed replaced) here, and stamped as the pinned engine's. Overrides
  # that would select another engine or storage host are cleared from this
  # process; callers restore them afterwards if they need to.
  if ($null -eq $Pins) { $Pins = Get-FuzeDependencyPins }
  # Remove-Item, not SetEnvironmentVariable with $null: PowerShell passes
  # $null to a .NET string as an empty string, and newer .NET runtimes then
  # keep the variable, empty. Flutter reads an empty storage host as a URL.
  foreach ($name in @('FLUTTER_STORAGE_BASE_URL','FLUTTER_PREBUILT_ENGINE_VERSION','FLUTTER_REALM')) { Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue }
  $cache = Join-Path $FlutterRoot 'bin/cache'
  $dart = @((Get-FuzeFlutterArtifactPins -FlutterRoot $FlutterRoot -Pins $Pins) | Where-Object { $_.destination -ceq 'dart-sdk' })
  Sync-FuzePinnedArtifactTrees -Artifacts $dart -Root $cache -TreeDigests $Pins.flutter_artifact_trees -Offline:$Offline -DownloadSeeds $DownloadSeeds
  $stamp = Join-Path $cache 'engine-dart-sdk.stamp'
  if (-not (Test-Path -LiteralPath $stamp -PathType Leaf) -or [IO.File]::ReadAllText($stamp).Trim() -cne $Pins.flutter.engine) {
    [IO.File]::WriteAllText($stamp, $Pins.flutter.engine + "`r`n", [Text.Encoding]::ASCII)
  }
}

function Sync-FuzeFlutterArtifacts {
  param([Parameter(Mandatory)][string]$FlutterRoot, [switch]$IncludeArm64, [switch]$Offline, [string[]]$DownloadSeeds = @(), $Pins = $null)
  # Call after flutter precache: every Flutter cache tree the build uses must
  # equal its pinned tree; a differing one is rebuilt from verified archives.
  if ($null -eq $Pins) { $Pins = Get-FuzeDependencyPins }
  $artifacts = Get-FuzeFlutterArtifactPins -FlutterRoot $FlutterRoot -IncludeArm64:$IncludeArm64 -Pins $Pins
  Sync-FuzePinnedArtifactTrees -Artifacts $artifacts -Root (Join-Path $FlutterRoot 'bin/cache') -TreeDigests $Pins.flutter_artifact_trees -Offline:$Offline -DownloadSeeds $DownloadSeeds
}

function Get-FuzeNuGetPackageFileName {
  param([Parameter(Mandatory)]$Package)
  if ($Package.id -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' -or $Package.version -cnotmatch '^[0-9]+(\.[0-9]+){1,3}(-[0-9A-Za-z.-]+)?$' -or $Package.sha512 -cnotmatch '^[0-9a-f]{128}$') {
    throw "Invalid pinned NuGet package: $($Package.id) $($Package.version)"
  }
  return "$($Package.id.ToLowerInvariant()).$($Package.version.ToLowerInvariant()).nupkg"
}

function Initialize-FuzeNuGetPinnedFeed {
  param([Parameter(Mandatory)][object[]]$Packages, [Parameter(Mandatory)][string]$FeedDirectory, [Parameter(Mandatory)][string]$ConfigPath,
    [Parameter(Mandatory)][string]$PrivateSource, [switch]$Offline, [string[]]$DownloadSeeds = @())
  # NuGet restores through the generated configuration only: the pinned feed
  # holds hash-verified nuget.org packages, the private source only packages
  # built locally from the pinned WiX sources. A package missing from the pins
  # fails restore instead of being fetched from nuget.org.
  $checkout = [IO.Path]::GetFullPath((Get-FuzeProjectRoot)) + [IO.Path]::DirectorySeparatorChar
  $feed = [IO.Path]::GetFullPath($FeedDirectory)
  $config = [IO.Path]::GetFullPath($ConfigPath)
  $private = [IO.Path]::GetFullPath($PrivateSource)
  foreach ($path in @($feed, $config, $private)) { if (-not $path.StartsWith($checkout, [StringComparison]::OrdinalIgnoreCase)) { throw 'The pinned NuGet feed must stay inside this checkout.' } }
  if (Test-Path -LiteralPath $feed) { [IO.Directory]::Delete($feed, $true) }
  [void][IO.Directory]::CreateDirectory($feed)
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach ($package in $Packages) {
    $file = Get-FuzeNuGetPackageFileName $package
    if (-not $seen.Add($file)) { throw "Duplicate pinned NuGet package: $file" }
    $id = $package.id.ToLowerInvariant(); $version = $package.version.ToLowerInvariant()
    $pin = [pscustomobject]@{ name = "nuget-$file"; url = "https://api.nuget.org/v3-flatcontainer/$id/$version/$file"; algorithm = 'SHA512'; hash = $package.sha512 }
    $cached = Get-FuzePinnedDownload -Pin $pin -Offline:$Offline -DownloadSeeds $DownloadSeeds
    Copy-Item -LiteralPath $cached -Destination (Join-Path $feed $file)
  }
  $escape = { param($value) [Security.SecurityElement]::Escape($value) }
  $text = @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="pinned" value="$(& $escape $feed)" />
    <add key="build" value="$(& $escape $private)" />
  </packageSources>
  <packageSourceMapping>
    <clear />
    <packageSource key="pinned"><package pattern="*" /></packageSource>
    <packageSource key="build"><package pattern="WixToolset.*" /><package pattern="WixInternal.*" /></packageSource>
  </packageSourceMapping>
</configuration>
"@
  [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($config))
  [IO.File]::WriteAllText($config, $text, [Text.UTF8Encoding]::new($false))
  return $config
}

function Assert-FuzeNuGetPackageCache {
  param([Parameter(Mandatory)][string]$PackagesDirectory, [Parameter(Mandatory)][object[]]$Packages, [Parameter(Mandatory)][string]$PrivateVersion)
  # Equivalent of a locked restore for the whole global packages folder: each
  # package is either pinned (same nupkg SHA-512) or one of the private WiX
  # packages of the pinned version built locally from source.
  $pinned = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
  foreach ($package in $Packages) { $pinned[(Get-FuzeNuGetPackageFileName $package)] = $package.sha512 }
  if (-not (Test-Path -LiteralPath $PackagesDirectory -PathType Container)) { throw "NuGet package cache missing: $PackagesDirectory" }
  $count = 0
  foreach ($idDirectory in @(Get-ChildItem -LiteralPath $PackagesDirectory -Force)) {
    if (-not $idDirectory.PSIsContainer -or ($idDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unexpected NuGet cache entry: $($idDirectory.FullName)" }
    $id = $idDirectory.Name
    foreach ($versionDirectory in @(Get-ChildItem -LiteralPath $idDirectory.FullName -Force)) {
      if (-not $versionDirectory.PSIsContainer -or ($versionDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unexpected NuGet cache entry: $($versionDirectory.FullName)" }
      $version = $versionDirectory.Name
      if ($id.StartsWith('wixtoolset.', [StringComparison]::Ordinal) -or $id.StartsWith('wixinternal.', [StringComparison]::Ordinal)) {
        if ($version -cne $PrivateVersion) { throw "Private WiX package $id $version does not come from the pinned WiX sources." }
        continue
      }
      $file = "$id.$version.nupkg"
      if (-not $pinned.ContainsKey($file)) { throw "NuGet package $id $version is not pinned in tools/dependency-pins.json (wix_nuget_packages)." }
      $nupkg = Join-Path $versionDirectory.FullName $file
      if (-not (Test-Path -LiteralPath $nupkg -PathType Leaf) -or (Get-FileHash -LiteralPath $nupkg -Algorithm SHA512).Hash -ine $pinned[$file]) {
        throw "NuGet package $id $version does not match its pinned SHA-512."
      }
      $count++
    }
  }
  return $count
}

function Get-FuzePinnedDownload {
  param([Parameter(Mandatory)]$Pin, [switch]$Offline, [string[]]$DownloadSeeds = @())
  $root = Get-FuzeProjectRoot
  $directory = Join-Path $root '.toolchain/downloads'
  [void][IO.Directory]::CreateDirectory($directory)
  if ([IO.Path]::GetFileName($Pin.name) -cne $Pin.name -or ([uri]$Pin.url).Scheme -ne 'https') { throw 'Invalid pinned dependency URL/name.' }
  $file = Join-Path $directory $Pin.name
  if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
    foreach ($seed in $DownloadSeeds) {
      $candidate = Join-Path $seed $Pin.name
      if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        Assert-FuzeHash -Path $candidate -Algorithm $Pin.algorithm -Hash $Pin.hash
        Copy-Item -LiteralPath $candidate -Destination $file
        break
      }
    }
  }
  if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
    if ($Offline) { throw "Offline bootstrap is missing cached dependency $($Pin.name). Run once without -Offline, or provide -DownloadSeeds." }
    Write-Host "Downloading pinned dependency $($Pin.name)..."
    $temporary = "$file.download"
    $progress = $ProgressPreference
    try {
      $ProgressPreference = 'SilentlyContinue'
      Invoke-WebRequest -Uri $Pin.url -OutFile $temporary -UseBasicParsing -MaximumRedirection 10
      Assert-FuzeHash -Path $temporary -Algorithm $Pin.algorithm -Hash $Pin.hash
      Move-Item -LiteralPath $temporary -Destination $file
    } finally {
      $ProgressPreference = $progress
      if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
    }
  }
  Assert-FuzeHash -Path $file -Algorithm $Pin.algorithm -Hash $Pin.hash
  return $file
}

function Expand-FuzeZip {
  param([Parameter(Mandatory)][string]$Archive, [Parameter(Mandatory)][string]$Destination, [string]$Prefix = '')
  $root = [IO.Path]::GetFullPath((Get-FuzeProjectRoot)) + [IO.Path]::DirectorySeparatorChar
  $destinationRoot = [IO.Path]::GetFullPath($Destination)
  if (-not $destinationRoot.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw 'Dependency extraction must stay inside this checkout.' }
  [void][IO.Directory]::CreateDirectory($destinationRoot)
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  $count = 0
  try {
    foreach ($entry in $zip.Entries) {
      if ($Prefix -and -not $entry.FullName.StartsWith($Prefix, [StringComparison]::Ordinal)) { continue }
      $relative = $entry.FullName.Substring($Prefix.Length)
      if (-not $relative -or $relative.EndsWith('/')) { continue }
      if ($relative.Contains('\') -or $relative.Contains(':') -or ($relative.Split('/') -contains '..')) { throw 'Unsafe dependency archive path.' }
      $target = [IO.Path]::GetFullPath((Join-Path $destinationRoot $relative))
      if (-not $target.StartsWith($destinationRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or -not $seen.Add($target)) { throw 'Unsafe or duplicate dependency archive path.' }
      [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
      [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
      $count++
    }
  } finally { $zip.Dispose() }
  if (-not $count) { throw 'No matching files were extracted from the pinned dependency archive.' }
}

function Test-FuzeExtractedTool {
  param([Parameter(Mandatory)][string]$Hash, [Parameter(Mandatory)][string]$Destination)
  $marker = Join-Path $Destination '.fuze-archive-hash'
  return (Test-Path -LiteralPath $marker -PathType Leaf) -and ([string](Get-Content -LiteralPath $marker -Raw)).Trim() -ieq $Hash
}

function Initialize-FuzeExtractedTool {
  param([Parameter(Mandatory)][string]$Hash, [Parameter(Mandatory)][string]$Destination, [Parameter(Mandatory)][scriptblock]$Extract)
  # An interrupted extraction already holds the executables. The marker is
  # written last: without it, or for another archive, the tree is replaced.
  $checkout = [IO.Path]::GetFullPath((Get-FuzeProjectRoot)) + [IO.Path]::DirectorySeparatorChar
  $destinationRoot = [IO.Path]::GetFullPath($Destination)
  if (-not $destinationRoot.StartsWith($checkout, [StringComparison]::OrdinalIgnoreCase)) { throw 'An extracted tool must stay inside this checkout.' }
  if (Test-FuzeExtractedTool -Hash $Hash -Destination $destinationRoot) { return }
  # Directory.Delete removes links without following them.
  if (Test-Path -LiteralPath $destinationRoot) { [IO.Directory]::Delete($destinationRoot, $true) }
  & $Extract | Out-Null
  [IO.File]::WriteAllText((Join-Path $destinationRoot '.fuze-archive-hash'), $Hash.ToLowerInvariant())
}

function Initialize-FuzeGitDependency {
  param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string]$Commit, [Parameter(Mandatory)][string]$Directory, [string]$Tag, [switch]$Offline)
  $git = (Get-Command git.exe -ErrorAction Stop).Source
  if (-not (Test-Path -LiteralPath (Join-Path $Directory '.git'))) {
    if ($Offline) { throw "Offline bootstrap is missing source checkout $Directory." }
    if (Test-Path -LiteralPath $Directory) { throw "Dependency folder already exists without Git metadata: $Directory" }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Directory))
    $arguments = @('-c','credential.helper=','-c','core.longpaths=true','clone')
    # A shallow tagged checkout needs every file at that tag. Fetch them
    # with the commit so checkout needs no second request to the remote.
    if ($Tag) { $arguments += @('--depth','1','--branch',$Tag) }
    else { $arguments += '--filter=blob:none' }
    $arguments += @($Repository,$Directory)
    Invoke-FuzeChecked $git $arguments
    Invoke-FuzeChecked $git @('-C',$Directory,'config','--local','core.longpaths','true')
    if (-not $Tag) { Invoke-FuzeChecked $git @('-C',$Directory,'checkout','--detach',$Commit) }
  }
  $actual = (& $git -C $Directory rev-parse HEAD).Trim()
  if ($LASTEXITCODE -ne 0 -or $actual -cne $Commit) { throw "Pinned source revision mismatch in $Directory. Existing checkouts are never reset automatically." }
  $changed = @(& $git -C $Directory status --porcelain --untracked-files=no)
  if ($LASTEXITCODE -ne 0 -or $changed.Count) { throw "Tracked dependency sources are modified: $Directory" }
}

function Get-FuzeVisualStudioTools {
  param([ValidateSet('x64','arm64')][string]$Architecture = 'x64')
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
  if (-not (Test-Path -LiteralPath $vswhere)) { throw 'Install Visual Studio 2026 Build Tools with Desktop development with C++, Windows SDK and optional ARM64 C++ tools.' }
  $requires = @('Microsoft.VisualStudio.Component.VC.Tools.x86.x64')
  if ($Architecture -eq 'arm64') { $requires += 'Microsoft.VisualStudio.Component.VC.Tools.ARM64' }
  $installation = @(& $vswhere -latest -version '[18.0,19.0)' -products '*' -requires $requires -property installationPath)
  if ($LASTEXITCODE -ne 0 -or $installation.Count -ne 1) { throw "Visual Studio 2026 C++ and Windows SDK tools are required for $Architecture." }
  $tools = Join-Path $installation[0] 'Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin'
  foreach ($name in @('cmake.exe','ctest.exe')) { if (-not (Test-Path -LiteralPath (Join-Path $tools $name))) { throw "Missing Visual Studio build tool $name." } }
  return @{ CMake = (Join-Path $tools 'cmake.exe'); CTest = (Join-Path $tools 'ctest.exe'); Installation = $installation[0] }
}

function Publish-FuzeNativeTriplet {
  param([Parameter(Mandatory)][string]$InstallRoot,[ValidateSet('x64','arm64')][string]$Architecture)
  # Separate vcpkg manifest install roots prevent its prune phase from
  # removing the other architecture. Publish only the selected built triplet.
  $root = Get-FuzeProjectRoot
  $triplet = $Architecture.ToLowerInvariant() + '-windows'
  $source = [IO.Path]::GetFullPath((Join-Path $InstallRoot $triplet))
  $checkoutPrefix = $root + [IO.Path]::DirectorySeparatorChar
  if (-not $source.StartsWith($checkoutPrefix,[StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $source -PathType Container)) { throw 'A native dependency triplet must be built inside this checkout.' }
  $publishRoot = Join-Path $root 'third_party/openvpn3-core/vcpkg_installed'
  [void][IO.Directory]::CreateDirectory($publishRoot)
  if ((Get-Item -LiteralPath $publishRoot).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Native dependency publication cannot target a reparse directory.' }
  $id = [guid]::NewGuid().ToString('N')
  $candidate = Join-Path $publishRoot "$triplet.fuze-bootstrap-$id"
  $target = Join-Path $publishRoot $triplet
  $backupRoot = [IO.Path]::GetFullPath((Join-Path $root '.toolchain/vcpkg-published-previous'))
  [void][IO.Directory]::CreateDirectory($backupRoot)
  foreach ($directory in @((Join-Path $root '.toolchain'), $backupRoot, $target, $source)) {
    if ((Test-Path -LiteralPath $directory) -and
        ((Get-Item -LiteralPath $directory -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw "Native dependency publication cannot use a reparse directory: $directory"
    }
  }
  $backup = Join-Path $backupRoot "$triplet-$id"
  try {
    Copy-Item -LiteralPath $source -Destination $candidate -Recurse -ErrorAction Stop
    # Validate the staged copy before touching either the current or the last
    # known-good publication. Failed replacements must leave both available.
    $openssl = Join-Path $candidate 'share/openssl/OpenSSLConfigVersion.cmake'
    if (-not (Test-Path -LiteralPath $openssl -PathType Leaf) -or
        (Get-Content -LiteralPath $openssl -Raw) -notmatch 'set\(PACKAGE_VERSION 3\.5\.10\)') {
      throw "The pinned OpenSSL 3.5.10 build is missing for $triplet."
    }
    if (Test-Path -LiteralPath $target) { Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop }
    try { Move-Item -LiteralPath $candidate -Destination $target -ErrorAction Stop }
    catch {
      if (-not (Test-Path -LiteralPath $target) -and (Test-Path -LiteralPath $backup)) { Move-Item -LiteralPath $backup -Destination $target -ErrorAction Stop }
      throw
    }
  } finally {
    if (Test-Path -LiteralPath $candidate -PathType Container) {
      $leftover = Get-Item -LiteralPath $candidate -Force
      if ($leftover.Parent.FullName -ieq $publishRoot -and -not ($leftover.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $leftover.FullName -Recurse -Force -ErrorAction Stop
      }
    }
  }
  # Keep the immediately previous copy per architecture. Never prune on a
  # failed publication, or if there was no current installation to back up.
  if (Test-Path -LiteralPath $backup -PathType Container) {
    foreach ($old in Get-ChildItem -LiteralPath $backupRoot -Directory) {
      if ($old.Name -cnotmatch "^$triplet-[0-9a-f]{32}$" -or $old.FullName -ieq $backup) { continue }
      if ($old.Parent.FullName -ine $backupRoot -or
          ($old.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected backup directory: $($old.FullName)"
      }
      Remove-Item -LiteralPath $old.FullName -Recurse -Force -ErrorAction Stop
    }
  }
}

function Initialize-FuzeWixSource {
  param([Parameter(Mandatory)][string]$Archive, [Parameter(Mandatory)][string]$Hash, [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$Prefix, [Parameter(Mandatory)][string]$Destination, [string]$NuGetPackages = '', [switch]$Offline)
  # A WiX tree extracted from another pinned archive (for example an older WiX
  # release) is never reused. Returns $true when the pinned sources were extracted.
  Assert-FuzeHash -Path $Archive -Hash $Hash
  if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid pinned WiX version: $Version" }
  $checkout = [IO.Path]::GetFullPath((Get-FuzeProjectRoot)) + [IO.Path]::DirectorySeparatorChar
  $destinationRoot = [IO.Path]::GetFullPath($Destination)
  if (-not $destinationRoot.StartsWith($checkout, [StringComparison]::OrdinalIgnoreCase)) { throw 'The WiX source directory must stay inside this checkout.' }
  $marker = Join-Path $destinationRoot '.fuze-archive-sha256'
  $expected = $Hash.ToLowerInvariant()
  if ((Test-Path -LiteralPath $marker -PathType Leaf) -and ([string](Get-Content -LiteralPath $marker -Raw)).Trim() -ceq $expected) { return $false }
  if (Test-Path -LiteralPath $destinationRoot) {
    if ($Offline) { throw 'The WiX tools in .toolchain/wix-source were not built from the currently pinned source archive; run an online -IncludeInstaller bootstrap first.' }
    # Directory.Delete removes links without following them.
    [IO.Directory]::Delete($destinationRoot, $true)
  }
  if ($NuGetPackages -and (Test-Path -LiteralPath $NuGetPackages -PathType Container)) {
    # Private WixToolset packages of the pinned version may come from a build of
    # other sources; NuGet never replaces an already extracted package itself.
    $packagesRoot = [IO.Path]::GetFullPath($NuGetPackages)
    if (-not $packagesRoot.StartsWith($checkout, [StringComparison]::OrdinalIgnoreCase)) { throw 'The installer NuGet cache must stay inside this checkout.' }
    foreach ($package in @(Get-ChildItem -LiteralPath $packagesRoot -Directory -Filter 'wixtoolset.*')) {
      $stale = Join-Path $package.FullName $Version
      if (Test-Path -LiteralPath $stale -PathType Container) { [IO.Directory]::Delete($stale, $true) }
    }
  }
  Expand-FuzeZip -Archive $Archive -Destination $destinationRoot -Prefix $Prefix
  [IO.File]::WriteAllText($marker, $expected)
  return $true
}

Export-ModuleMember -Function Get-FuzeProjectRoot,Get-FuzeDependencyPins,Get-FuzeBuildPlan,Invoke-FuzeChecked,Restore-FuzeEnvironment,Assert-FuzeHash,Assert-FuzeDcoDependency,Assert-FuzeSplitTunnelDependency,Get-FuzePinnedDownload,Expand-FuzeZip,Test-FuzeExtractedTool,Initialize-FuzeExtractedTool,Initialize-FuzeGitDependency,Get-FuzeVisualStudioTools,Publish-FuzeNativeTriplet,Initialize-FuzeWixSource,Get-FuzeWireGuardPins,Assert-FuzeWireGuardSignature,Assert-FuzeWireGuardDependency,Assert-FuzeVcpkgTool,Initialize-FuzeVcpkgTool,Get-FuzeArtifactTreeFiles,Get-FuzeArtifactTreeDigest,Get-FuzeArtifactTreeProblem,Remove-FuzeDirectoryTree,Get-FuzePinnedArtifactGroupDigest,Sync-FuzePinnedArtifactTrees,Get-FuzeFlutterArtifactPins,Initialize-FuzePinnedDartSdk,Sync-FuzeFlutterArtifacts,Get-FuzeNuGetPackageFileName,Initialize-FuzeNuGetPinnedFeed,Assert-FuzeNuGetPackageCache
