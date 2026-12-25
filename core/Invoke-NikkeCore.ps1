#Requires -Version 5.1
<#
  NIKKE DFIR Core alpha CLI (G3-B). A thin chain of the existing interfaces, no new schema and no new decision logic:
    Read-NikkeB0Case -> ConvertTo-NikkeAssessInput -> Invoke-NikkeAssess -> Invoke-NikkeReportBuild

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\core\Invoke-NikkeCore.ps1 `
      -CaseRoot <absolute path of a preserved B0 case> [-ExternalRootHash <hex>] [-ExternalSummaryHash <hex>] `
      [-OutputPath <new local .md file OUTSIDE the case>]

  - Standard user. The case is read only through Read-NikkeB0Case (read-only, inside the case root only; its path
    rules are the parser's and are not changed here). The external hashes follow parser/docs/R2_External_Hash_Procedure.md.
  - The Assess result and the parser report are passed to the Report through JSON, exactly as the Assess CLI output
    would be (no in-memory shortcut). The parser report stays unverified supplementary information (Report contract).
  - -OutputPath: the same rules as report/Invoke-Report.ps1 (plain local path, FileSystem provider, drive Fixed or
    Removable, no UNC / device path, no reparse point on any existing part, ".md", existing parent folder, file must
    not exist) PLUS: never inside the case root and never below any folder that looks like a B0 case
    (SUMMARY_SAFE_TO_SHARE.json or evidence_files in it). The path is checked before the case is read and again
    right before saving. Saving uses Save-NikkeReportFile (new temporary file, flush, rename without overwrite).
  - A report is saved / printed only when Invoke-NikkeReportBuild returned ok=true and the Markdown has the fixed
    title and completion marker. Any failure gives a non-zero exit and no report, never a "clean" result.
  - Without -OutputPath the report is written to stdout as UTF-8 bytes.
  - No network, registry, process start or evidence change. SRUM is not needed.

  Exit codes (stderr carries ONE fixed ASCII code, never a path, input text or exception message):
    0  report written
    2  CORE_CLI_PATH_REFUSED              output path not allowed (also: inside / below a case, not .md, no parent)
    3  CORE_CASE_REFUSED <B0_* code>      the parser refused the case (e.g. B0_CASE_PATH_REFUSED, B0_CASE_NOT_FOUND)
    4  CORE_CLI_DEPENDENCY_INVALID        a module or the IOC ledger is missing / invalid
    5  CORE_CLI_INTERNAL_ERROR            unexpected failure (no detail printed)
       CORE_CLI_POWERSHELL_UNSUPPORTED    PowerShell 6.0-7.4
    6  REPORT_INPUT_REJECTED <code>       the Report refused the Assess result (fixed REPORT_* code)
    7  CORE_CLI_OUTPUT_EXISTS             the output file already exists (not overwritten)
       CORE_CLI_OUTPUT_WRITE_FAILED       the output file could not be created
#>
param(
    [Parameter(Mandatory = $true)] [string]$CaseRoot,
    [string]$ExternalRootHash,
    [string]$ExternalSummaryHash,
    [string]$OutputPath
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Exit-Cli {
    param([int]$Code, [string]$Message)
    [Console]::Error.WriteLine($Message)
    exit $Code
}

function Resolve-LocalPath {
    # Same rules as report/Invoke-Report.ps1 Resolve-LocalPath (and assess/Invoke-Assess.ps1 Resolve-LocalFile).
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $provider = $null; $drive = $null
    try { $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive) }
    catch { return $null }
    if (($null -eq $provider) -or ($provider.Name -cne 'FileSystem')) { return $null }
    if ($full -match '^(\\\\|//)') { return $null }
    if (-not ($full -match '^[A-Za-z]:\\')) { return $null }
    try { $dt = (New-Object System.IO.DriveInfo ($full.Substring(0, 3))).DriveType } catch { return $null }
    if (-not (@('Fixed', 'Removable') -contains [string]$dt)) { return $null }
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

function Test-InsideCase {
    # $true when $OutFull is inside the case root (string prefix) or below ANY folder that looks like a B0 case.
    # The marker walk does not depend on how the case root was spelled (renamed case, 8.3 short names).
    param([string]$OutFull, [string]$CaseFull)
    if (-not [string]::IsNullOrEmpty($CaseFull)) {
        $c = $CaseFull.TrimEnd('\') + '\'
        if ($OutFull.StartsWith($c, [StringComparison]::OrdinalIgnoreCase) -or $OutFull.TrimEnd('\').Equals($CaseFull.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $d = [System.IO.Path]::GetDirectoryName($OutFull)
    while (-not [string]::IsNullOrEmpty($d)) {
        if ([System.IO.File]::Exists([System.IO.Path]::Combine($d, 'SUMMARY_SAFE_TO_SHARE.json')) -or [System.IO.Directory]::Exists([System.IO.Path]::Combine($d, 'evidence_files'))) { return $true }
        $p = [System.IO.Path]::GetDirectoryName($d)
        if ($p -eq $d) { break }
        $d = $p
    }
    return $false
}

function Test-OutputPath {
    # Returns the validated full output path or $null; Exit-Cli 7 when the file already exists.
    param([string]$Path, [string]$CaseFull)
    $full = Resolve-LocalPath $Path
    if ($null -eq $full) { return $null }
    if (-not $full.EndsWith('.md', [StringComparison]::OrdinalIgnoreCase)) { return $null }
    $parent = [System.IO.Path]::GetDirectoryName($full)
    if ([string]::IsNullOrEmpty($parent) -or -not [System.IO.Directory]::Exists($parent)) { return $null }
    if (Test-InsideCase $full $CaseFull) { return $null }
    if ([System.IO.File]::Exists($full) -or [System.IO.Directory]::Exists($full)) { Exit-Cli 7 'CORE_CLI_OUTPUT_EXISTS' }
    return $full
}

function ConvertTo-JsonRoundTrip {
    # The Report reads the Assess CLI JSON; the same JSON text form is used here (Report tests do the same).
    param($Object)
    return , (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $Object -Depth 12))
}

try {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $repo = Split-Path -Parent $here

    if (($PSVersionTable.PSVersion.Major -ge 6) -and (-not (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind'))) {
        Exit-Cli 5 'CORE_CLI_POWERSHELL_UNSUPPORTED'
    }

    # Case root for the containment check only; Read-NikkeB0Case receives the argument unchanged and applies its own rules.
    $caseFull = $null
    try { $caseFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CaseRoot) } catch { $caseFull = $null }

    $outFull = $null
    if ($PSBoundParameters.ContainsKey('OutputPath')) {
        $outFull = Test-OutputPath $OutputPath $caseFull
        if ($null -eq $outFull) { Exit-Cli 2 'CORE_CLI_PATH_REFUSED' }
    }

    $mods = @('parser\src\B0Case.psm1', 'parser\src\B0ToAssess.psm1', 'assess\src\Assess.psm1', 'assess\src\AssessJson.psm1', 'report\src\Report.psm1', 'report\src\ReportOutput.psm1')
    foreach ($m in $mods) { if (-not [System.IO.File]::Exists((Join-Path $repo $m))) { Exit-Cli 4 'CORE_CLI_DEPENDENCY_INVALID' } }
    $ledgerPath = Resolve-LocalPath (Join-Path $repo 'assess\config\ioc-ledger.json')
    if ($null -eq $ledgerPath) { Exit-Cli 4 'CORE_CLI_DEPENDENCY_INVALID' }
    foreach ($m in $mods) { Import-Module (Join-Path $repo $m) -Force }

    $ledger = $null
    try { $ledger = ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText($ledgerPath, [System.Text.Encoding]::UTF8)) } catch { $ledger = $null }
    if ($null -eq $ledger) { Exit-Cli 4 'CORE_CLI_DEPENDENCY_INVALID' }
    if ((Test-NikkeAssessLedger -Ledger $ledger).Count -gt 0) { Exit-Cli 4 'CORE_CLI_DEPENDENCY_INVALID' }

    # 1. Parser: read the case (read-only).
    $readArgs = @{ CaseRoot = $CaseRoot }
    if ($PSBoundParameters.ContainsKey('ExternalRootHash')) { $readArgs['ExternalRootHash'] = $ExternalRootHash }
    if ($PSBoundParameters.ContainsKey('ExternalSummaryHash')) { $readArgs['ExternalSummaryHash'] = $ExternalSummaryHash }
    $model = $null
    try { $model = Read-NikkeB0Case @readArgs }
    catch {
        $msg = [string]$_.Exception.Message
        if ($msg -cmatch '^B0_[A-Z0-9_]{1,60}$') { Exit-Cli 3 ('CORE_CASE_REFUSED ' + $msg) }
        Exit-Cli 5 'CORE_CLI_INTERNAL_ERROR'
    }

    # 2. Parser: Assess input 0.2 + parser report. 3. Assess (decision unchanged).
    $built = ConvertTo-NikkeAssessInput -Model $model
    $assessOut = Invoke-NikkeAssess -InputObject $built.AssessInput -Ledger $ledger

    # 4. Report.
    $assessJson = ConvertTo-JsonRoundTrip $assessOut
    $parserJson = ConvertTo-JsonRoundTrip $built.Report
    $res = Invoke-NikkeReportBuild -AssessResult $assessJson -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $ledger -ParserReport $parserJson
    if (-not ($res.ok -eq $true)) {
        $code = [string]$res.error_code
        if ((Get-NikkeReportErrorCatalog).Contains($code)) { Exit-Cli 6 ('REPORT_INPUT_REJECTED ' + $code) }
        Exit-Cli 5 'CORE_CLI_INTERNAL_ERROR'
    }
    $info = Get-NikkeReportInfo
    $md = $res.markdown
    if (-not (($md -is [string]) -and ($null -eq $res.error_code) -and $md.StartsWith($info.markdown_title, [StringComparison]::Ordinal) -and $md.EndsWith($info.markdown_end_marker, [StringComparison]::Ordinal))) {
        Exit-Cli 5 'CORE_CLI_INTERNAL_ERROR'
    }
    $text = $md + "`n"

    if ($null -ne $outFull) {
        # G3-R01: re-check right before saving (folder replaced by a reparse point / file created meanwhile).
        $again = Test-OutputPath $OutputPath $caseFull
        if (($null -eq $again) -or ($again -cne $outFull)) { Exit-Cli 2 'CORE_CLI_PATH_REFUSED' }
        $saved = Save-NikkeReportFile -Path $outFull -Text $text
        if ($saved -ceq 'REPORT_CLI_OUTPUT_EXISTS') { Exit-Cli 7 'CORE_CLI_OUTPUT_EXISTS' }
        if ($saved -cne 'OK') { Exit-Cli 7 'CORE_CLI_OUTPUT_WRITE_FAILED' }
    }
    else {
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($text)
        $stdout = [Console]::OpenStandardOutput()
        $stdout.Write($bytes, 0, $bytes.Length)
        $stdout.Flush()
    }
    exit 0
}
catch {
    Exit-Cli 5 'CORE_CLI_INTERNAL_ERROR'
}
