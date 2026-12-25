#Requires -Version 5.1
<#
  Writes the RPT-01 review pack (synthetic Markdown samples + Japanese label list) to a folder.
  Synthetic data only. Never overwrites: refuses when any target file already exists.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\report\tests\New-ReportReviewSamples.ps1 -OutDir .\report\docs\review
  Test-Report.ps1 (R09f) checks that the files in report/docs/review equal the current output (both internal, not in
  the public set).
#>
param([Parameter(Mandatory = $true)] [string]$OutDir)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ReportRoot = Split-Path -Parent $PSScriptRoot
$RepoRoot = Split-Path -Parent $ReportRoot
Import-Module (Join-Path $RepoRoot 'assess\src\Assess.psm1') -Force
Import-Module (Join-Path $RepoRoot 'assess\src\AssessJson.psm1') -Force
Import-Module (Join-Path $ReportRoot 'src\Report.psm1') -Force
$Ledger = ConvertFrom-NikkeAssessJson ([IO.File]::ReadAllText((Join-Path $RepoRoot 'assess\config\ioc-ledger.json'), [Text.Encoding]::UTF8))
. (Join-Path $PSScriptRoot 'ReportSamples.ps1')

$full = [IO.Path]::GetFullPath($OutDir)
$pack = Get-RptReviewPack
foreach ($k in $pack.Keys) { if ([IO.File]::Exists([IO.Path]::Combine($full, $k))) { throw ('target exists: ' + $k) } }
[void][IO.Directory]::CreateDirectory($full)
$enc = New-Object System.Text.UTF8Encoding($false)
foreach ($k in $pack.Keys) {
    $fs = New-Object System.IO.FileStream(([IO.Path]::Combine($full, $k)), [System.IO.FileMode]::CreateNew)
    try { $b = $enc.GetBytes($pack[$k]); $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
    Write-Output ('written: ' + $k)
}
