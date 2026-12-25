#Requires -Version 5.1
<#
  CLI tests for assess/Invoke-Assess.ps1 (adversarial review). Each case starts the CLI in a child
  process of the SAME PowerShell edition and checks exit code, stdout and stderr.
  Writes only synthetic files under a new folder in the user's temp directory (removed at the end).
  No network: UNC paths are refused by the CLI before any file is opened (that is what is tested);
  the host 127.0.0.1 and the share name are fixed and non-existent.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\assess\tests\Test-AssessCli.ps1
  Exit code: 0 = no FAIL; 1 = otherwise. SKIP = not runnable here (never counted as PASS).
#>
param([string]$CliPath)   # another copy of the CLI (used to reproduce defects of an older version)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$assessRoot = Split-Path -Parent $PSScriptRoot
$cli = Join-Path $assessRoot 'Invoke-Assess.ps1'
if ($CliPath) { $cli = $CliPath }
$fixture = Join-Path $PSScriptRoot 'fixtures\x1_secret_injection.json'
$exe = (Get-Process -Id $PID).Path
Import-Module (Join-Path $assessRoot 'src\Assess.psm1') -Force
Import-Module (Join-Path $assessRoot 'src\AssessJson.psm1') -Force
$ledger = ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText((Join-Path $assessRoot 'config\ioc-ledger.json'), [System.Text.Encoding]::UTF8))

Write-Output '== NIKKE DFIR Sprint A - Test-AssessCli.ps1 =='
Write-Output ("PowerShell {0} ({1})" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition)

$results = New-Object 'System.Collections.Generic.List[object]'
$userMarkers = @([Environment]::UserName, [Environment]::GetFolderPath('UserProfile')) | Where-Object { $_ -and ($_.Length -ge 3) }

function Invoke-Cli {
    param([string[]]$CliArgs)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $quoted = foreach ($a in (@('-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', $cli) + $CliArgs)) { if ($a -match '\s') { '"' + $a + '"' } else { $a } }
    $psi.Arguments = ($quoted -join ' ')
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    $p.WaitForExit()
    return @{ Exit = $p.ExitCode; Out = $o.Result; Err = $e.Result.Trim() }
}

function Case {
    param([string]$Id, [scriptblock]$Body)
    $status = 'PASS'; $msg = ''
    try { & $Body } catch { $status = 'FAIL'; $msg = $_.Exception.Message }
    if ($msg -like 'SKIP:*') { $status = 'SKIP' }
    $results.Add([pscustomobject]@{ Id = $Id; Status = $status; Message = $msg })
    Write-Output ("{0} {1} {2}" -f $status, $Id, $msg)
}
function Check { param([bool]$Cond, [string]$What) if (-not $Cond) { throw $What } }
function Check-Refused {
    param($R, [int]$Exit, [string]$Code)
    Check ($R.Exit -eq $Exit) "exit $($R.Exit), expected $Exit (stderr: $($R.Err.Substring(0, [Math]::Min(120, $R.Err.Length))))"
    Check ($R.Err -ceq $Code) "stderr is not exactly $Code"
    Check ([string]::IsNullOrWhiteSpace($R.Out)) 'stdout not empty'
    foreach ($m in $userMarkers) { Check ($R.Err.IndexOf($m, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'stderr contains user name / profile path' }
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('nikke-assess-cli-' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $tmp)
try {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $bad = Join-Path $tmp 'bad.json'; [System.IO.File]::WriteAllText($bad, '{"schema_version":"nikke-dfir-assess-input/0.1","findings":[SECRET_SENTINEL_INJSON],"scope":{}}', $utf8)
    $empty = Join-Path $tmp 'empty.json'; [System.IO.File]::WriteAllText($empty, '', $utf8)
    $nulljson = Join-Path $tmp 'null.json'; [System.IO.File]::WriteAllText($nulljson, 'null', $utf8)

    Case 'CLI-01 valid fixture: exit 0, ASCII-only JSON on stdout equal to the module result, empty stderr' {
        $r = Invoke-Cli @('-InputPath', $fixture)
        Check ($r.Exit -eq 0) "exit $($r.Exit): $($r.Err)"
        Check ($r.Err -eq '') 'stderr not empty'
        Check (-not ($r.Out -match '[^\x00-\x7F]')) 'non-ASCII on stdout'
        $o = $r.Out | ConvertFrom-Json
        $m = Invoke-NikkeAssess -InputObject (ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText($fixture, [System.Text.Encoding]::UTF8))).input -Ledger $ledger
        foreach ($k in @('exfiltration_level', 'assessment_reason', 'message_code', 'message_ja', 'coverage_warning', 'input_rejected_count')) { Check ($o.$k -ceq $m[$k]) "field $k differs" }
        Check ((@($o.recommendations | ForEach-Object { $_.code }) -join ',') -ceq (@($m.recommendations | ForEach-Object { $_.code }) -join ',')) 'recommendations differ'
        Check ($r.Out.IndexOf('SECRET_SENTINEL', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'sentinel on stdout'
    }
    Case 'CLI-02 UNC path refused (exit 2)' { Check-Refused (Invoke-Cli @('-InputPath', '\\127.0.0.1\nonexist_share\x.json')) 2 'ASSESS_CLI_PATH_REFUSED' }
    Case 'CLI-03 provider-qualified UNC path refused (FileSystem::\\host\share)' { Check-Refused (Invoke-Cli @('-InputPath', 'FileSystem::\\127.0.0.1\nonexist_share\x.json')) 2 'ASSESS_CLI_PATH_REFUSED' }
    Case 'CLI-04 fully qualified provider UNC path refused' { Check-Refused (Invoke-Cli @('-InputPath', 'Microsoft.PowerShell.Core\FileSystem::\\127.0.0.1\nonexist_share\x.json')) 2 'ASSESS_CLI_PATH_REFUSED' }
    Case 'CLI-05 device path refused (\\?\)' { Check-Refused (Invoke-Cli @('-InputPath', ('\\?\' + $fixture))) 2 'ASSESS_CLI_PATH_REFUSED' }
    Case 'CLI-06 non-FileSystem providers refused (env:, HKCU:, variable:)' {
        foreach ($p in @('env:USERNAME', 'HKCU:\Software', 'variable:PSHOME')) { Check-Refused (Invoke-Cli @('-InputPath', $p)) 2 'ASSESS_CLI_PATH_REFUSED' }
    }
    Case 'CLI-07 UNC ledger path refused' { Check-Refused (Invoke-Cli @('-InputPath', $fixture, '-LedgerPath', 'FileSystem::\\127.0.0.1\nonexist_share\l.json')) 2 'ASSESS_CLI_PATH_REFUSED' }
    Case 'CLI-08 file under a junction (reparse point) refused' {
        $real = Join-Path $tmp 'real'; [void](New-Item -ItemType Directory -Path $real)
        Copy-Item -LiteralPath $fixture -Destination (Join-Path $real 'fx.json')
        $link = Join-Path $tmp 'link'
        try { [void](New-Item -ItemType Junction -Path $link -Target $real) } catch { throw 'SKIP: junction could not be created here' }
        Check-Refused (Invoke-Cli @('-InputPath', (Join-Path $link 'fx.json'))) 2 'ASSESS_CLI_PATH_REFUSED'
        $ok = Invoke-Cli @('-InputPath', (Join-Path $real 'fx.json'))
        Check ($ok.Exit -eq 0) 'same file outside the junction is accepted'
    }
    Case 'CLI-09 missing input: exit 3, fixed code, no path / name in stderr' { Check-Refused (Invoke-Cli @('-InputPath', (Join-Path $tmp 'nope_SECRET_SENTINEL.json'))) 3 'ASSESS_CLI_INPUT_UNREADABLE' }
    Case 'CLI-10 invalid JSON: exit 3, parser message (which quotes input) not printed' {
        $r = Invoke-Cli @('-InputPath', $bad)
        Check-Refused $r 3 'ASSESS_CLI_INPUT_JSON_INVALID'
        Check ($r.Err.IndexOf('SECRET_SENTINEL', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'input text leaked to stderr'
    }
    Case 'CLI-11 empty input file: exit 3 (not a silent result)' { Check-Refused (Invoke-Cli @('-InputPath', $empty)) 3 'ASSESS_CLI_INPUT_JSON_INVALID' }
    Case 'CLI-12 JSON null input: exit 0, XU coverage_insufficient, INPUT_NOT_OBJECT' {
        $r = Invoke-Cli @('-InputPath', $nulljson)
        Check ($r.Exit -eq 0) "exit $($r.Exit) $($r.Err)"
        $o = $r.Out | ConvertFrom-Json
        Check (($o.exfiltration_level -ceq 'XU') -and ($o.assessment_reason -ceq 'coverage_insufficient')) 'level'
        Check (@($o.input_rejection_codes) -ccontains 'INPUT_NOT_OBJECT') 'code'
    }
    Case 'CLI-16 root arrays ([], [x], [x,y]): exit 0, INPUT_NOT_OBJECT, equal to the module result (CC-04)' {
        $obj = ((Get-Content -LiteralPath $fixture -Raw -Encoding UTF8) | ConvertFrom-Json).input | ConvertTo-Json -Depth 12 -Compress
        foreach ($t in @('[]', ('[' + $obj + ']'), ('[' + $obj + ',' + $obj + ']'))) {
            $p = Join-Path $tmp 'rootarray.json'; [System.IO.File]::WriteAllText($p, $t, $utf8)
            $r = Invoke-Cli @('-InputPath', $p)
            Check ($r.Exit -eq 0) "exit $($r.Exit) $($r.Err)"
            Check ($r.Err -eq '') 'stderr not empty'
            $o = $r.Out | ConvertFrom-Json
            Check (@($o.input_rejection_codes) -ccontains 'INPUT_NOT_OBJECT') ('not rejected: ' + $t.Substring(0, [Math]::Min(3, $t.Length)))
            Check ($o.findings_accepted_count -eq 0) 'finding evaluated'
            $m = Invoke-NikkeAssess -InputObject (ConvertFrom-NikkeAssessJson $t) -Ledger $ledger
            Check ($o.exfiltration_level -ceq $m.exfiltration_level) 'CLI and module differ'
        }
    }
    Case 'CLI-13 invalid ledger: exit 4' {
        $lj = [System.IO.File]::ReadAllText((Join-Path $assessRoot 'config\ioc-ledger.json'), [System.Text.Encoding]::UTF8)
        $lp = Join-Path $tmp 'ledger.json'; [System.IO.File]::WriteAllText($lp, $lj.Replace('"max_grade": "E4"', '"max_grade": "E9"'), $utf8)
        Check-Refused (Invoke-Cli @('-InputPath', $fixture, '-LedgerPath', $lp)) 4 'ASSESS_CLI_LEDGER_INVALID'
    }
    Case 'CLI-14 MS-date times in the input are not accepted as verified times' {
        $fx = ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures\x0_phase1_contact.json'), [System.Text.Encoding]::UTF8))
        $j = ($fx.input | ConvertTo-Json -Depth 10 -Compress).Replace('"2026-10-10T00:00:00Z"', '"\/Date(1760054400000)\/"')
        Check ($j.Contains('Date(')) 'fixture did not contain the expected time literal'
        $p = Join-Path $tmp 'msdate.json'; [System.IO.File]::WriteAllText($p, $j, $utf8)
        $r = Invoke-Cli @('-InputPath', $p)
        Check ($r.Exit -eq 0) "exit $($r.Exit)"
        $o = $r.Out | ConvertFrom-Json
        Check ($o.exfiltration_level -cne 'X0') 'X0 from an MS-date verified time'
        Check (@($o.coverage_gaps | ForEach-Object { $_.gap_code }) -ccontains 'PERIOD_START_TIME_UNVERIFIED') 'gap'
    }
    Case 'CLI-15 mapped network drive refused' { throw 'SKIP: needs a mapped network drive (no network in tests); covered statically by the DriveType check' }
}
finally {
    if ($tmp.StartsWith([System.IO.Path]::GetTempPath()) -and (Split-Path -Leaf $tmp).StartsWith('nikke-assess-cli-')) {
        $lnk = Join-Path $tmp 'link'
        if (Test-Path -LiteralPath $lnk) { [System.IO.Directory]::Delete($lnk) }   # remove the junction itself, never its target
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
}

$pass = @($results | Where-Object { $_.Status -eq 'PASS' }).Count
$fail = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
$skip = @($results | Where-Object { $_.Status -eq 'SKIP' }).Count
Write-Output ("CLI cases: {0}  PASS={1}  FAIL={2}  SKIP={3}" -f $results.Count, $pass, $fail, $skip)
if ($fail -gt 0) { Write-Output 'RESULT: FAIL'; exit 1 }
Write-Output 'RESULT: PASS'
exit 0
