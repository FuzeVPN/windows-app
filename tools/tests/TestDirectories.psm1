# SPDX-License-Identifier: MPL-2.0
# Work directories of the tooling tests: build/<suite>/<unique name>. A run that
# passes deletes its own. One that fails keeps it for inspection, until a run of
# the same suite finds it more than a day old.
Set-StrictMode -Version Latest
$script:project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))

function Remove-FuzeTestDirectory {
  param([Parameter(Mandatory)][string]$Path)
  Import-Module (Join-Path $script:project 'tools/BuildSupport.psm1')
  # Leftovers only use disk space: never fail a test because one is still open.
  try { Remove-FuzeDirectoryTree ([IO.DirectoryInfo]::new([IO.Path]::GetFullPath($Path))) }
  catch { Write-Warning "Could not delete the test directory ${Path}: $($_.Exception.Message)" }
}

function New-FuzeTestDirectory {
  param([Parameter(Mandatory)][ValidatePattern('^[a-z-]+-tests$')][string]$Suite, [ValidatePattern('^([a-z]+-)?$')][string]$Prefix = '')
  $root = Join-Path $script:project "build/$Suite"
  if (Test-Path -LiteralPath $root -PathType Container) {
    $limit = [DateTime]::UtcNow.AddDays(-1)
    foreach ($old in Get-ChildItem -LiteralPath $root -Directory) {
      if ($old.Name -cmatch '^([a-z]+-)?[0-9a-f]{32}$' -and $old.LastWriteTimeUtc -lt $limit -and
          -not ($old.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Remove-FuzeTestDirectory $old.FullName }
    }
  }
  $directory = Join-Path $root ($Prefix + [guid]::NewGuid().ToString('N'))
  [void][IO.Directory]::CreateDirectory($directory)
  return $directory
}

Export-ModuleMember -Function New-FuzeTestDirectory,Remove-FuzeTestDirectory
