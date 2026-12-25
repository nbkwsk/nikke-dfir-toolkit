#Requires -Version 5.1
<#
  CLI for the NIKKE DFIR Report (RPT-01). Reads an Assess result JSON (output of assess/Invoke-Assess.ps1)
  and, optionally, a B0 parser report JSON, and writes a Japanese Markdown report.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\report\Invoke-Report.ps1 `
      -AssessResultPath .\assess_result.json [-ParserReportPath .\parser_report.json] [-OutputPath .\report.md]

  - With -OutputPath: the report is written to a NEW local .md file (UTF-8 with BOM). An existing file is never
    overwritten. The whole report is generated and validated before any file is created, so an invalid input never
    creates or changes a file. The file is first written to a new "<name>.<random>.partial" file in the same folder,
    flushed, and only then renamed to the final name (rename fails instead of overwriting); on failure only that
    temporary file is deleted (report/src/ReportOutput.psm1). A Report failure result (fixed error code) can never be
    written: only a result with ok=true whose Markdown has the fixed title and completion marker is saved.
  - Without -OutputPath: the report is written to stdout as UTF-8 bytes (the console code page is not changed;
    for viewing on a Japanese console, use -OutputPath).
  - Reads only the given files, the Assess module (catalog / enums, the decision function is NOT called) and
    the IOC ledger. No registry, no network, no process start, no evidence change.
  - Paths must be plain local paths: FileSystem provider only, no UNC / device paths, drive type Fixed or
    Removable, no reparse point on the path (same rules as assess/Invoke-Assess.ps1). Checked before any open.

  Exit codes (stderr carries ONE fixed ASCII code, never a path, input text or exception message):
    0  report written
    2  REPORT_CLI_PATH_REFUSED            path not allowed (or output not .md / parent folder missing)
    3  REPORT_CLI_INPUT_UNREADABLE        input missing / unreadable
       REPORT_CLI_INPUT_TOO_LARGE         input file larger than the limit
       REPORT_CLI_INPUT_JSON_INVALID      input empty or not JSON
    4  REPORT_CLI_DEPENDENCY_INVALID      Assess module / IOC ledger missing or invalid
    5  REPORT_CLI_INTERNAL_ERROR          unexpected failure (no detail printed)
       REPORT_CLI_POWERSHELL_UNSUPPORTED  PowerShell 6.0-7.4 (no ConvertFrom-Json -DateKind)
    6  REPORT_INPUT_REJECTED <code>       the Report refused the input; <code> is a fixed REPORT_* code
    7  REPORT_CLI_OUTPUT_EXISTS           the output file already exists (not overwritten)
       REPORT_CLI_OUTPUT_WRITE_FAILED     the output file could not be created
#>
param(
    [Parameter(Mandatory = $true)] [string]$AssessResultPath,
    [string]$ParserReportPath,
    [string]$OutputPath
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$MaxInputBytes = 16MB

function Exit-Cli {
    param([int]$Code, [string]$Message)
    [Console]::Error.WriteLine($Message)
    exit $Code
}

function Resolve-LocalPath {
    # Full local path, or $null when the path is not a plain local path. Existing parts of the path must not be
    # reparse points. Same rules as assess/Invoke-Assess.ps1 Resolve-LocalFile.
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

function Read-JsonFile {
    param([string]$Full)
    $len = -1
    try { $len = (New-Object System.IO.FileInfo $Full).Length } catch { Exit-Cli 3 'REPORT_CLI_INPUT_UNREADABLE' }
    if (-not [System.IO.File]::Exists($Full)) { Exit-Cli 3 'REPORT_CLI_INPUT_UNREADABLE' }
    if ($len -gt $MaxInputBytes) { Exit-Cli 3 'REPORT_CLI_INPUT_TOO_LARGE' }
    $text = $null
    try { $text = [System.IO.File]::ReadAllText($Full, [System.Text.Encoding]::UTF8) } catch { Exit-Cli 3 'REPORT_CLI_INPUT_UNREADABLE' }
    $obj = $null
    try { $obj = ConvertFrom-NikkeAssessJson $text } catch { Exit-Cli 3 'REPORT_CLI_INPUT_JSON_INVALID' }
    return , $obj
}

try {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $repo = Split-Path -Parent $here

    $inFull = Resolve-LocalPath $AssessResultPath
    if ($null -eq $inFull) { Exit-Cli 2 'REPORT_CLI_PATH_REFUSED' }
    $parFull = $null
    if ($PSBoundParameters.ContainsKey('ParserReportPath')) {
        $parFull = Resolve-LocalPath $ParserReportPath
        if ($null -eq $parFull) { Exit-Cli 2 'REPORT_CLI_PATH_REFUSED' }
    }
    $outFull = $null
    if ($PSBoundParameters.ContainsKey('OutputPath')) {
        $outFull = Resolve-LocalPath $OutputPath
        if ($null -eq $outFull) { Exit-Cli 2 'REPORT_CLI_PATH_REFUSED' }
        if (-not $outFull.EndsWith('.md', [StringComparison]::OrdinalIgnoreCase)) { Exit-Cli 2 'REPORT_CLI_PATH_REFUSED' }
        $parent = [System.IO.Path]::GetDirectoryName($outFull)
        if ([string]::IsNullOrEmpty($parent) -or -not [System.IO.Directory]::Exists($parent)) { Exit-Cli 2 'REPORT_CLI_PATH_REFUSED' }
        if ([System.IO.File]::Exists($outFull) -or [System.IO.Directory]::Exists($outFull)) { Exit-Cli 7 'REPORT_CLI_OUTPUT_EXISTS' }
    }

    $assessModule = Join-Path $repo 'assess\src\Assess.psm1'
    $jsonModule = Join-Path $repo 'assess\src\AssessJson.psm1'
    $ledgerPath = Resolve-LocalPath (Join-Path $repo 'assess\config\ioc-ledger.json')
    if ((-not [System.IO.File]::Exists($assessModule)) -or (-not [System.IO.File]::Exists($jsonModule)) -or ($null -eq $ledgerPath)) { Exit-Cli 4 'REPORT_CLI_DEPENDENCY_INVALID' }
    Import-Module $assessModule -Force
    Import-Module $jsonModule -Force
    Import-Module (Join-Path $here 'src\Report.psm1') -Force
    Import-Module (Join-Path $here 'src\ReportOutput.psm1') -Force
    if (($PSVersionTable.PSVersion.Major -ge 6) -and (-not (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind'))) {
        Exit-Cli 5 'REPORT_CLI_POWERSHELL_UNSUPPORTED'
    }

    $ledger = $null
    try { $ledger = ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText($ledgerPath, [System.Text.Encoding]::UTF8)) } catch { $ledger = $null }
    if ($null -eq $ledger) { Exit-Cli 4 'REPORT_CLI_DEPENDENCY_INVALID' }
    $ledgerErrors = Test-NikkeAssessLedger -Ledger $ledger
    if ($ledgerErrors.Count -gt 0) { Exit-Cli 4 'REPORT_CLI_DEPENDENCY_INVALID' }
    $catalog = Get-NikkeAssessCatalog
    $enum = Get-NikkeAssessEnum

    $assess = Read-JsonFile $inFull
    $parser = $null
    if ($null -ne $parFull) { $parser = Read-JsonFile $parFull }

    $errors = Get-NikkeReportErrorCatalog
    $info = Get-NikkeReportInfo
    $res = Invoke-NikkeReportBuild -AssessResult $assess -AssessCatalog $catalog -AssessEnum $enum -Ledger $ledger -ParserReport $parser
    if (-not ($res.ok -eq $true)) {
        $code = [string]$res.error_code
        if ($errors.Contains($code)) { Exit-Cli 6 ('REPORT_INPUT_REJECTED ' + $code) }
        Exit-Cli 5 'REPORT_CLI_INTERNAL_ERROR'
    }
    $md = $res.markdown
    # RPT-R02: only a complete report is ever written (never an error code or a partial text).
    if (-not (($md -is [string]) -and ($null -eq $res.error_code) -and $md.StartsWith($info.markdown_title, [StringComparison]::Ordinal) -and $md.EndsWith($info.markdown_end_marker, [StringComparison]::Ordinal))) {
        Exit-Cli 5 'REPORT_CLI_INTERNAL_ERROR'
    }
    $text = $md + "`n"

    if ($null -ne $outFull) {
        $saved = Save-NikkeReportFile -Path $outFull -Text $text
        if ($saved -ceq 'REPORT_CLI_OUTPUT_EXISTS') { Exit-Cli 7 'REPORT_CLI_OUTPUT_EXISTS' }
        if ($saved -cne 'OK') { Exit-Cli 7 'REPORT_CLI_OUTPUT_WRITE_FAILED' }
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
    Exit-Cli 5 'REPORT_CLI_INTERNAL_ERROR'
}
