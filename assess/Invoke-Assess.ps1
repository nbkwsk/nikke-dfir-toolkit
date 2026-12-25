#Requires -Version 5.1
<#
  Thin CLI wrapper: reads one assessment-input JSON file (already-built findings, synthetic or
  produced later by parsers) and prints the Assess result JSON to stdout. Writes nothing to disk,
  touches no registry and no network. It does not scan any PC.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\assess\Invoke-Assess.ps1 -InputPath .\in.json

  Paths (input and ledger) must be plain local files: FileSystem provider only (no env:/HKCU:/...),
  no UNC / device paths (also not via "FileSystem::\\host\share"), drive type Fixed or Removable
  (no mapped network drive), and no reparse point on the file or any parent directory (junction /
  symlink / cloud placeholder could redirect to the network). Checked before anything is opened.

  Exit codes (stderr carries ONE fixed code, never the path, input text or an exception message):
    0  result JSON on stdout (ASCII only; non-ASCII as \uXXXX, so console code pages cannot corrupt it)
    2  ASSESS_CLI_PATH_REFUSED      path not allowed (see above)
    3  ASSESS_CLI_INPUT_UNREADABLE  input missing / unreadable
       ASSESS_CLI_INPUT_JSON_INVALID input empty or not JSON
    4  ASSESS_CLI_LEDGER_INVALID    ledger unreadable, not JSON or failing Test-NikkeAssessLedger
    5  ASSESS_CLI_INTERNAL_ERROR    unexpected failure (no detail printed)
       ASSESS_CLI_POWERSHELL_UNSUPPORTED  PowerShell 6.0-7.4 (no ConvertFrom-Json -DateKind)
#>
param(
    [Parameter(Mandatory = $true)] [string]$InputPath,
    [string]$LedgerPath
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Exit-Cli {
    param([int]$Code, [string]$Message)
    [Console]::Error.WriteLine($Message)
    exit $Code
}

function Resolve-LocalFile {
    # Returns the full local path, or $null when the path is not a plain local file path.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $provider = $null; $drive = $null
    try { $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive) }
    catch { return $null }
    if (($null -eq $provider) -or ($provider.Name -cne 'FileSystem')) { return $null }
    if ($full -match '^(\\\\|//)') { return $null }                       # UNC, \\?\, \\.\
    if (-not ($full -match '^[A-Za-z]:\\')) { return $null }
    try { $dt = (New-Object System.IO.DriveInfo ($full.Substring(0, 3))).DriveType } catch { return $null }
    if (-not (@('Fixed', 'Removable') -contains [string]$dt)) { return $null }
    # No reparse point from the drive root down to the file (checked top-down, stop at the first).
    $parts = $full.Substring(3).Split([char]'\') | Where-Object { $_ -ne '' }
    $cur = $full.Substring(0, 3)
    foreach ($part in $parts) {
        $cur = [System.IO.Path]::Combine($cur, $part)
        if (-not [System.IO.File]::Exists($cur) -and -not [System.IO.Directory]::Exists($cur)) { break }
        $attr = [System.IO.File]::GetAttributes($cur)
        if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
    }
    return $full
}

function ConvertTo-AsciiJson {
    param([string]$Json)
    $sb = New-Object System.Text.StringBuilder ($Json.Length + 64)
    foreach ($ch in $Json.ToCharArray()) {
        if ([int]$ch -lt 128) { [void]$sb.Append($ch) } else { [void]$sb.Append(('\u{0:x4}' -f [int]$ch)) }
    }
    return $sb.ToString()
}

try {
    # $PSScriptRoot is not reliable inside param() defaults on PS 5.1 when run via -File.
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    if (-not $LedgerPath) { $LedgerPath = Join-Path $here 'config\ioc-ledger.json' }
    $inFull = Resolve-LocalFile $InputPath
    $ledFull = Resolve-LocalFile $LedgerPath
    if (($null -eq $inFull) -or ($null -eq $ledFull)) { Exit-Cli 2 'ASSESS_CLI_PATH_REFUSED' }

    Import-Module (Join-Path $here 'src\Assess.psm1') -Force
    Import-Module (Join-Path $here 'src\AssessJson.psm1') -Force
    if (($PSVersionTable.PSVersion.Major -ge 6) -and (-not (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind'))) {
        Exit-Cli 5 'ASSESS_CLI_POWERSHELL_UNSUPPORTED'
    }

    $ledger = $null
    try { $ledger = ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText($ledFull, [System.Text.Encoding]::UTF8)) } catch { $ledger = $null }
    if ($null -eq $ledger) { Exit-Cli 4 'ASSESS_CLI_LEDGER_INVALID' }
    $ledgerErrors = Test-NikkeAssessLedger -Ledger $ledger   # returns the error array as one object
    if ($ledgerErrors.Count -gt 0) { Exit-Cli 4 'ASSESS_CLI_LEDGER_INVALID' }

    $text = $null
    try { $text = [System.IO.File]::ReadAllText($inFull, [System.Text.Encoding]::UTF8) } catch { Exit-Cli 3 'ASSESS_CLI_INPUT_UNREADABLE' }
    $in = $null
    try { $in = ConvertFrom-NikkeAssessJson $text } catch { Exit-Cli 3 'ASSESS_CLI_INPUT_JSON_INVALID' }
    # Accept test-fixture files ({ "input": {...}, "expect": {...} }); exact-case key only.
    if ($in -is [System.Management.Automation.PSCustomObject]) {
        $wrap = $in.PSObject.Properties['input']
        if (($null -ne $wrap) -and ($wrap.Name -ceq 'input')) { $in = $wrap.Value }
    }
    $result = Invoke-NikkeAssess -InputObject $in -Ledger $ledger
    [Console]::Out.WriteLine((ConvertTo-AsciiJson ($result | ConvertTo-Json -Depth 12)))
    exit 0
}
catch {
    Exit-Cli 5 'ASSESS_CLI_INTERNAL_ERROR'
}
