#Requires -Version 5.1
<#
  Core alpha E2E tests (G3-B): core/Invoke-NikkeCore.ps1 on SYNTHETIC B0 cases only (parser/tests/B0Fixture.ps1,
  parser/tests/LauncherLogFixture.ps1). The CLI is started with THIS PowerShell (powershell.exe under 5.1, pwsh under 7),
  so a run under pwsh tests the PowerShell 7 CLI path itself. Every case is created under a new temporary folder and
  deleted afterwards. No real evidence, no network, no admin rights.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\core\tests\Test-CoreE2E.ps1
  pwsh -NoProfile -File .\core\tests\Test-CoreE2E.ps1
#>
param([switch]$KeepWork)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent (Split-Path -Parent $Here)
$Cli = Join-Path $Repo 'core\Invoke-NikkeCore.ps1'
$HostExe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
. (Join-Path $Repo 'parser\tests\B0Fixture.ps1')
. (Join-Path $Repo 'parser\tests\LauncherLogFixture.ps1')
. (Join-Path $Repo 'parser\tests\CodeCacheFixture.ps1')
. (Join-Path $Repo 'parser\tests\LevelDbFixture.ps1')
. (Join-Path $Repo 'parser\tests\TransportSecurityFixture.ps1')
foreach ($m in @('parser\src\B0Case.psm1', 'parser\src\B0ToAssess.psm1', 'assess\src\Assess.psm1', 'assess\src\AssessJson.psm1', 'report\src\Report.psm1')) { Import-Module (Join-Path $Repo $m) -Force }
$Ledger = ConvertFrom-NikkeAssessJson ([IO.File]::ReadAllText((Join-Path $Repo 'assess\config\ioc-ledger.json'), [Text.Encoding]::UTF8))
$Info = Get-NikkeReportInfo

$script:Results = New-Object System.Collections.ArrayList
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '')
    $s = $(if ($Cond) { 'PASS' } else { 'FAIL' }); [void]$script:Results.Add(@{ Id = $Id; Status = $s })
    $line = '{0,-7} {1} {2}' -f $s, $Id, $Name; if ((-not $Cond) -and $Detail) { $line += ' | ' + $Detail }; Write-Output $line }
function Skip { param([string]$Id, [string]$Name, [string]$Why) [void]$script:Results.Add(@{ Id = $Id; Status = 'SKIP' }); Write-Output ('SKIP    {0} {1} | {2}' -f $Id, $Name, $Why) }

$Work = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('nkcore_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)))
[void][IO.Directory]::CreateDirectory($Work)
$script:Junctions = New-Object System.Collections.ArrayList
function New-Work { param([string]$Name) $p = [IO.Path]::Combine($Work, $Name); [void][IO.Directory]::CreateDirectory($p); return $p }

function Invoke-Cli {
    <# Runs the CLI in a child process of the same PowerShell; returns exit code, stdout (UTF-8 bytes -> text), stderr. #>
    param([string[]]$CliArgs)
    $q = @('-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', ('"' + $Cli + '"')) + @($CliArgs | ForEach-Object { if ($_ -match '^-') { $_ } else { '"' + $_ + '"' } })
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $HostExe; $psi.Arguments = ($q -join ' '); $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object Text.UTF8Encoding($false)
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEnd(); $p.WaitForExit()
    return @{ Code = $p.ExitCode; Out = $out.Result; Err = $err.Trim() }
}
function Get-InProc {
    <# The same chain in this process (for the expected Assess decision; the CLI result is checked against it). #>
    param([string]$Root, [string]$Ext)
    $m = Read-NikkeB0Case -CaseRoot $Root -ExternalRootHash $Ext
    $b = ConvertTo-NikkeAssessInput -Model $m
    return (Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger)
}
function Get-PropSt { param($Out, [string]$P) return [string](@($Out.propositions | Where-Object { $_.proposition -ceq $P })[0].proposition_status) }
function Get-Snapshot { param([string]$Root)
    $s = @{}
    foreach ($f in [IO.Directory]::GetFiles($Root, '*', [IO.SearchOption]::AllDirectories)) { $fi = New-Object IO.FileInfo($f); $s[$f] = ('{0}|{1}|{2}' -f $fi.Length, $fi.LastWriteTimeUtc.Ticks, (Get-FixSha ([IO.File]::ReadAllBytes($f)))) }
    return $s }
function Test-SameSnapshot { param($A, $B) return ((@($A.Keys | Where-Object { $B[$_] -cne $A[$_] }).Count + [Math]::Abs($A.Count - $B.Count)) -eq 0) }
# Strings that exist in the synthetic case (paths, SIDs, user name, agent / token / PC values) and must never reach a report.
function Get-Forbidden { param($C) return @($C.Root, $Work, $script:FixSidCurrent, $script:FixSidOther1, 'テスト利用者', 'FIXTURE-PC-NAME-7Q', 'DUMMY_AGENT_PASS_SECRET_123', 'FIXTURE_TOKEN_ABC', 'D:\Games', 'E:\IR_FIXTURE', 'analytics.insightjs.com', 'example.invalid', 'S-1-5-21') }
function Test-NoSecret { param([string]$Text, $C) $hit = @((Get-Forbidden $C) | Where-Object { $Text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }); return , $hit }
function Read-Report { param([string]$Path) $b = [IO.File]::ReadAllBytes($Path); return @{ Bom = (($b.Length -ge 3) -and ($b[0] -eq 0xEF) -and ($b[1] -eq 0xBB) -and ($b[2] -eq 0xBF)); Text = (New-Object Text.UTF8Encoding($false)).GetString($b, 3, [Math]::Max(0, $b.Length - 3)) } }
function Test-Complete { param([string]$Md) return ($Md.StartsWith($Info.markdown_title, [StringComparison]::Ordinal) -and $Md.TrimEnd("`n").EndsWith($Info.markdown_end_marker, [StringComparison]::Ordinal)) }
# R1 (report-evidence-integration): the parser report sections are shown between fixed supplement markers (3.4 / 5.1);
# with k2f_residual the K2F lines of section 5 / 6.3 point at 5.1. Remove-R1 returns the text outside the supplement
# (old K2F wording restored), i.e. the part that must not depend on the supplementary sections.
$R1T = (Get-NikkeReportLabelCatalog)['r1_text']
$R1Begin = '<!-- nikke-dfir-report: parser supplement begin -->'; $R1End = '<!-- nikke-dfir-report: parser supplement end -->'
function Remove-R1 {
    param([string]$Md)
    $out = New-Object 'System.Collections.Generic.List[string]'; $in = $false; $skip = $false
    foreach ($l in ($Md -split "`n")) {
        if ($l -ceq $R1Begin) { $in = $true; continue }
        if ($l -ceq $R1End) { $in = $false; $skip = $true; continue }
        if ($in) { continue }
        if ($skip) { $skip = $false; if ($l -ceq '') { continue } }
        if (($l -ceq $R1T['k2f_line_provided']) -or ($l -ceq $R1T['k2f_line_failed'])) { $l = '- K2Fの残存（保全した記録に残るCOM登録・DLLの痕跡）の専用調査：結果が提供されていないため、未評価です。残存がないという意味ではありません。現在も動作しているかどうかは、この調査では評価しません。' }   # PM-UX-TEXT-001-R1 D-03
        elseif (($l -ceq $R1T['k2f_63_provided']) -or ($l -ceq $R1T['k2f_63_failed'])) { $l = '- K2Fの残存：専用調査の結果が提供されていないため、未評価です（残存がないという意味ではありません）。' }
        $out.Add($l)
    }
    return ($out -join "`n")
}

$psv = $PSVersionTable.PSVersion.ToString()
Write-Output ('Core E2E on PowerShell {0} ({1}); CLI child process: same executable' -f $psv, $PSVersionTable.PSEdition)

try {
    $outDir = New-Work 'out'

    # E01: attack case (debug.log + tinyget known positives) -> X1 report file, complete, BOM, no secrets, case unchanged.
    $C = New-FixStandard (New-Work 'E01') -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
    $dbgText = Get-LlFixDebugAttack
    $keep = @($C.Manifest | Where-Object { -not ($_.category -ceq 'launcher_debug') -and -not ($_.category -ceq 'launcher_tinyget') }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
    [void](Add-FixEvidence $C 'launcher_debug' 'launchers\launcher_1\intl_service\debug.log' 'D:\Games\NIKKE\Launcher\intl_service\debug.log' $dbgText)
    [void](Add-FixEvidence $C 'launcher_tinyget' 'launchers\launcher_1\log\tinyget\tinyget.20261101-120000-001.log' 'D:\Games\NIKKE\Launcher\log\tinyget\tinyget.20261101-120000-001.log' (Get-LlFixTinyAttack))
    [void](Complete-FixCase $C)
    $snap = Get-Snapshot $C.Root
    $o = Get-InProc $C.Root
    $p1 = [IO.Path]::Combine($outDir, 'e01.md')
    $r = Invoke-Cli @('-CaseRoot', $C.Root, '-OutputPath', $p1)
    $rep = $null; if ([IO.File]::Exists($p1)) { $rep = Read-Report $p1 }
    Check 'E01a' 'attack case: exit 0, a new .md report with BOM, fixed title and completion marker' (($r.Code -eq 0) -and ($null -ne $rep) -and $rep.Bom -and (Test-Complete $rep.Text) -and ($r.Err -ceq '')) ('exit=' + $r.Code + ' err=' + $r.Err)
    $ae = Get-PropSt $o 'agent_execution'
    Check 'E01b' 'known LauncherLogs positives kept end to end: Assess X1 (agent_execution observed) and the report states X1' (($o.exfiltration_level -ceq 'X1') -and ($ae -ceq 'observed') -and ($null -ne $rep) -and ($rep.Text.Contains('**X1')) -and $rep.Text.Contains('K2F_CHAN_REGISTERED')) ($o.exfiltration_level + ' ae=' + $ae)
    $sec = @(); if ($null -ne $rep) { $sec = Test-NoSecret $rep.Text $C }
    Check 'E01c' 'report holds no case path, work path, SID, user name, agent / token / PC value, IOC host or launcher path' (($null -ne $rep) -and ($sec.Count -eq 0)) ($sec -join ',')
    Check 'E01d' 'input case unchanged (content, size, mtime; no file added or removed); SRUM not provided and not needed' ((Test-SameSnapshot $snap (Get-Snapshot $C.Root)) -and (-not [IO.Directory]::Exists([IO.Path]::Combine($C.Root, 'user_supplied')))) ''

    # E02: existing output never overwritten.
    $before = [IO.File]::ReadAllBytes($p1)
    $r = Invoke-Cli @('-CaseRoot', $C.Root, '-OutputPath', $p1)
    Check 'E02' 'existing output: exit 7 CORE_CLI_OUTPUT_EXISTS, file unchanged' (($r.Code -eq 7) -and ($r.Err -ceq 'CORE_CLI_OUTPUT_EXISTS') -and ([Convert]::ToBase64String($before) -ceq [Convert]::ToBase64String([IO.File]::ReadAllBytes($p1)))) ('exit=' + $r.Code + ' err=' + $r.Err)

    # E03: stdout mode (no file) gives the same complete report.
    $r = Invoke-Cli @('-CaseRoot', $C.Root)
    Check 'E03' 'without -OutputPath: exit 0, complete report on stdout, no secrets' (($r.Code -eq 0) -and (Test-Complete $r.Out) -and ((Test-NoSecret $r.Out $C).Count -eq 0)) ('exit=' + $r.Code)

    # E04: output path refusals (checked before the case is read; nothing created).
    $sub = [IO.Path]::Combine($outDir, 'nested_case_like'); [void][IO.Directory]::CreateDirectory($sub); [IO.File]::WriteAllText([IO.Path]::Combine($sub, 'SUMMARY_SAFE_TO_SHARE.json'), '{}')
    $refuse = [ordered]@{
        'E04a inside the case root'                 = [IO.Path]::Combine($C.Root, 'report.md')
        'E04b inside the case evidence folder'      = [IO.Path]::Combine($C.Root, 'evidence_files\report.md')
        'E04c below a folder that looks like a case' = [IO.Path]::Combine($sub, 'r.md')
        'E04d UNC path'                             = '\\localhost\c$\nikke_core_e2e.md'
        'E04e device path'                          = ('\\?\' + [IO.Path]::Combine($outDir, 'dev.md'))
        'E04f not a .md file'                       = [IO.Path]::Combine($outDir, 'r.txt')
        'E04g parent folder missing'                = [IO.Path]::Combine($outDir, 'no_such_dir\r.md')
    }
    foreach ($k in $refuse.Keys) {
        $r = Invoke-Cli @('-CaseRoot', $C.Root, '-OutputPath', $refuse[$k])
        $created = [IO.File]::Exists($refuse[$k]) -and ($k -notlike 'E04d*') -and ($k -notlike 'E04e*')
        Check $k.Split(' ')[0] ('output refused: ' + $k.Substring(5) + ' -> exit 2 CORE_CLI_PATH_REFUSED, nothing created') (($r.Code -eq 2) -and ($r.Err -ceq 'CORE_CLI_PATH_REFUSED') -and (-not $created)) ('exit=' + $r.Code + ' err=' + $r.Err)
    }
    $jr = [IO.Path]::Combine($Work, 'junction_out'); $jok = $false
    try { [void](New-Item -ItemType Junction -Path $jr -Target $outDir); [void]$script:Junctions.Add($jr); $jok = $true } catch { $jok = $false }
    if ($jok) {
        $r = Invoke-Cli @('-CaseRoot', $C.Root, '-OutputPath', [IO.Path]::Combine($jr, 'j.md'))
        Check 'E04h' 'output folder reached through a junction (reparse point): exit 2, nothing created' (($r.Code -eq 2) -and (-not [IO.File]::Exists([IO.Path]::Combine($outDir, 'j.md')))) ('exit=' + $r.Code + ' err=' + $r.Err)
    }
    else { Skip 'E04h' 'output through a junction' 'could not create a junction on this host' }
    Check 'E04i' 'input case still unchanged after all refusals' (Test-SameSnapshot $snap (Get-Snapshot $C.Root)) ''

    # E05: partial analysis without hit (NUL line) -> XU, no launcher negative, gaps shown, not X0.
    $C = New-FixStandard (New-Work 'E05')
    $keep = @($C.Manifest | Where-Object { -not ($_.category -ceq 'launcher_debug') }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
    [void](Add-FixEvidence $C 'launcher_debug' 'launchers\launcher_1\intl_service\debug.log' 'D:\Games\NIKKE\Launcher\intl_service\debug.log' ((Get-LlFixDebugBenign) + '[0731/100004.000:INFO:CONSOLE(1)] "a' + [string][char]0 + 'b", source:  (1)' + "`n"))
    [void](Complete-FixCase $C)
    $o = Get-InProc $C.Root; $p5 = [IO.Path]::Combine($outDir, 'e05.md')
    $r = Invoke-Cli @('-CaseRoot', $C.Root, '-OutputPath', $p5); $t = ''; if ([IO.File]::Exists($p5)) { $t = (Read-Report $p5).Text }
    Check 'E05' 'partial analysis without hit: Assess XU (not X0), agent_execution unknown; report states XU, coverage warning and the fatal gaps' (($r.Code -eq 0) -and ($o.exfiltration_level -ceq 'XU') -and ((Get-PropSt $o 'agent_execution') -ceq 'unknown') -and $t.Contains('**XU') -and $t.Contains('FINDING_SEARCH_PARTIAL_FATAL') -and $t.Contains('PRIMARY_RECORD_NOT_COVERING_PERIOD') -and (-not $t.Contains('**X0'))) ('exit=' + $r.Code + ' ' + $o.exfiltration_level)

    # E06: unsupported encoding (UTF-16 debug.log) -> no negative, XU, gap shown.
    $C = New-FixStandard (New-Work 'E06')
    $keep = @($C.Manifest | Where-Object { -not ($_.category -ceq 'launcher_debug') }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
    [void](Add-FixEvidence $C 'launcher_debug' 'launchers\launcher_1\intl_service\debug.log' 'D:\Games\NIKKE\Launcher\intl_service\debug.log' (-join ((('[1101/100000.000:INFO:CONSOLE(1)] "x", source:  (1)' + "`n") * 4).ToCharArray() | ForEach-Object { [string]$_ + [string][char]0 })))
    [void](Complete-FixCase $C)
    $o = Get-InProc $C.Root; $p6 = [IO.Path]::Combine($outDir, 'e06.md')
    $r = Invoke-Cli @('-CaseRoot', $C.Root, '-OutputPath', $p6); $t = ''; if ([IO.File]::Exists($p6)) { $t = (Read-Report $p6).Text }
    Check 'E06' 'unsupported encoding: Assess XU, agent_execution unknown, report states XU with the unsupported source gap (not X0)' (($r.Code -eq 0) -and ($o.exfiltration_level -ceq 'XU') -and ((Get-PropSt $o 'agent_execution') -ceq 'unknown') -and $t.Contains('**XU') -and (-not $t.Contains('**X0'))) ('exit=' + $r.Code + ' ' + $o.exfiltration_level)

    # E07: case integrity mismatch (wrong external root hash) -> never a normal result.
    $C = New-FixStandard (New-Work 'E07'); [void](Complete-FixCase $C)
    $bad = ('0' * 64); $o = Get-InProc $C.Root $bad; $p7 = [IO.Path]::Combine($outDir, 'e07.md')
    $r = Invoke-Cli @('-CaseRoot', $C.Root, '-ExternalRootHash', $bad, '-OutputPath', $p7); $t = ''; if ([IO.File]::Exists($p7)) { $t = (Read-Report $p7).Text }
    Check 'E07' 'external root hash mismatch: Assess input not interpretable / XU, report (if written) states XU, never X0' (($o.exfiltration_level -ceq 'XU') -and ((($r.Code -eq 0) -and $t.Contains('**XU') -and (-not $t.Contains('**X0'))) -or (($r.Code -ne 0) -and (-not [IO.File]::Exists($p7))))) ('exit=' + $r.Code + ' ' + $o.exfiltration_level + ' interp=' + $o.input_interpretable)

    # E08: P2-b (G3-R02): two roots, SRC_01 complete negative, SRC_02 incomplete. Since Assess 0.2.1-p2b (P2B-R01)
    # the proposition is none_observed only when every search is a clean negative: agent_execution must be unknown,
    # XU / coverage_insufficient, no rejection, input / output schema 0.2; the report keeps XU, the coverage warning,
    # the fatal gap and the engine version.
    $C = New-FixStandard (New-Work 'E08')
    $keep = @($C.Manifest | Where-Object { -not ($_.category -ceq 'launcher_debug') }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
    [void](Add-FixEvidence $C 'launcher_debug' 'launchers\launcher_1\intl_service\debug.log' 'D:\Games\NIKKE\Launcher\intl_service\debug.log' (Get-LlFixDebugBenign))
    $C.LauncherRoots = 2
    [void](Add-FixEvidence $C 'launcher_debug' 'launchers\launcher_2\intl_service\debug.log' 'E:\NIKKE_HMT\Launcher\intl_service\debug.log' ((Get-LlFixDebugBenign) + '[0731/100009.000:INFO:CONSOLE(1)] "a' + [string][char]0 + 'b", source:  (1)' + "`n"))
    Add-FixIssue $C 'launcher_tinyget_missing' 'launcher_tinyget' 'E:\NIKKE_HMT\Launcher'
    [void](Complete-FixCase $C)
    $o = Get-InProc $C.Root; $p8 = [IO.Path]::Combine($outDir, 'e08.md')
    $r = Invoke-Cli @('-CaseRoot', $C.Root, '-OutputPath', $p8); $t = ''; if ([IO.File]::Exists($p8)) { $t = (Read-Report $p8).Text }
    $ae8 = Get-PropSt $o 'agent_execution'
    $e08Assess = (($ae8 -ceq 'unknown') -and ($o.exfiltration_level -ceq 'XU') -and ($o.assessment_reason -ceq 'coverage_insufficient') -and ($o.input_rejected_count -eq 0) -and
        ($o.engine_version -ceq '0.2.1-p2b') -and ($o.input_schema_version -ceq 'nikke-dfir-assess-input/0.2') -and ($o.schema_version -ceq 'nikke-dfir-assess-output/0.2'))
    $e08Report = (($r.Code -eq 0) -and $t.Contains('**XU') -and (-not $t.Contains('**X0')) -and $t.Contains('FINDING_SEARCH_PARTIAL_FATAL') -and $t.Contains('調査範囲の警告：**あり**') -and
        $t.Contains('その段階が起きなかったことの証明ではありません') -and $t.Contains('| Assessエンジン | `0.2.1-p2b` |'))
    Check 'E08' 'P2-b two roots (one incomplete): Assess 0.2.1-p2b gives agent_execution unknown, XU / coverage_insufficient, no rejection, schema 0.2; the report keeps XU (not X0), the coverage warning, FINDING_SEARCH_PARTIAL_FATAL, the "not a proof" notes and the engine version' ($e08Assess -and $e08Report) ('exit=' + $r.Code + ' ' + $o.exfiltration_level + ' reason=' + $o.assessment_reason + ' ae=' + $ae8 + ' rej=' + $o.input_rejected_count + ' engine=' + $o.engine_version + ' in=' + $o.input_schema_version + ' out=' + $o.schema_version)

    # E09: case refused by the parser (relative path / missing root) -> exit 3, no report.
    $p9 = [IO.Path]::Combine($outDir, 'e09.md')
    $r = Invoke-Cli @('-CaseRoot', ([IO.Path]::Combine($Work, 'does_not_exist')), '-OutputPath', $p9)
    Check 'E09a' 'missing case root: exit 3 CORE_CASE_REFUSED B0_CASE_NOT_FOUND, no report file' (($r.Code -eq 3) -and ($r.Err -ceq 'CORE_CASE_REFUSED B0_CASE_NOT_FOUND') -and (-not [IO.File]::Exists($p9))) ('exit=' + $r.Code + ' err=' + $r.Err)
    $r = Invoke-Cli @('-CaseRoot', 'relative\case', '-OutputPath', $p9)
    Check 'E09b' 'relative case root (parser rule unchanged): exit 3 CORE_CASE_REFUSED B0_CASE_PATH_REFUSED, no report file' (($r.Code -eq 3) -and ($r.Err -ceq 'CORE_CASE_REFUSED B0_CASE_PATH_REFUSED') -and (-not [IO.File]::Exists($p9))) ('exit=' + $r.Code + ' err=' + $r.Err)

    # E10 (G3-R03): Report version mismatch stops safely (same Report function the CLI uses).
    $a = ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject (Get-InProc ([IO.Path]::Combine($Work, 'E07\NIKKE_B0_20261108T010203Z_0a1b2c3d'))) -Depth 12)
    $a.engine_version = '0.3.0-future'
    $rb = Invoke-NikkeReportBuild -AssessResult $a -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger
    Check 'E10' 'Assess engine version not supported by the Report: ok=false, REPORT_ENGINE_UNSUPPORTED, no Markdown (nothing to save)' (($rb.ok -eq $false) -and ($rb.error_code -ceq 'REPORT_ENGINE_UNSUPPORTED') -and ($null -eq $rb.markdown)) ([string]$rb.error_code)

    # E13 (G4-A1): B4 / B6 run in shadow mode. The same copies with B4 / B6 positive content or harmless text give the
    # same Assess decision and the same report text; the parser report (with chromium_analysis) is accepted by RPT-01.
    $e13 = @{}
    foreach ($kind in @('pos', 'neu')) {
        $C = New-FixStandard (New-Work ('E13' + $kind))
        $rel = 'profiles\current\nikke_launcher\tbs_cache\'
        $files = [ordered]@{
            ('current_nikke_launcher_Code_Cache_js|' + $rel + 'Code Cache\js\dd65fa4d61079e7e_0') = (New-CcFixEntry 'aegis')
            ('current_nikke_launcher_Local_Storage_leveldb|' + $rel + 'Local Storage\leveldb\000005.log') = ((New-LdbFixLog -Records @(, (New-LdbFixBatch -Ops @(OpPut (New-LdbFixLsKey) (New-LdbFixValue))))).Bytes)
            ('current_nikke_launcher_Local_Storage_leveldb|' + $rel + 'Local Storage\leveldb\000007.ldb') = (New-LdbFixTable -Body ([Text.Encoding]::ASCII.GetBytes('xx k2f.agent.state yy')))
        }
        foreach ($k in $files.Keys) {
            $cat, $relW = $k.Split('|')
            $bytes = [byte[]]$files[$k]; if ($kind -ceq 'neu') { $bytes = $script:FixUtf8.GetBytes('FIXTURE CONTENT (harmless, synthetic)') }
            Write-FixBytes ([IO.Path]::Combine($C.Root, 'evidence_files', $relW)) $bytes
            $sha = Get-FixSha $bytes
            [void]$C.Manifest.Add([ordered]@{ type = 'file'; category = $cat; source = ('D:\Games\G4\' + $relW); copy = ($C.OriginalRoot + '\' + $C.CaseName + '\evidence_files\' + $relW); copy_relative = $relW
                    bytes = $bytes.Length; source_size_at_start = $bytes.Length; source_created_utc = '2026-10-20T01:02:03.0000000Z'; source_modified_utc = '2026-10-25T04:05:06.1234567Z'
                    acquisition_stream_sha256 = $sha; copy_sha256 = $sha; source_rehash_sha256 = $sha; source_changed_or_unstable = $false; rehash_available = $true })
        }
        [void](Complete-FixCase $C)
        $pr = (ConvertTo-NikkeAssessInput -Model (Read-NikkeB0Case -CaseRoot $C.Root)).Report
        $r = Invoke-Cli @('-CaseRoot', $C.Root)
        $e13[$kind] = @{ C = $C; R = $r; O = (Get-InProc $C.Root); Ca = $pr.chromium_analysis }
    }
    $p13 = $e13['pos']; $n13 = $e13['neu']
    $kv = @($p13.Ca.code_cache | ForEach-Object { $_.key_verified_candidates } | Measure-Object -Sum).Sum
    $rw = @($p13.Ca.leveldb | ForEach-Object { $_.raw_string_files } | Measure-Object -Sum).Sum
    Check 'E13a' 'G4-A1 shadow: CLI exit 0 and a complete report for B4 / B6 positive content; the parser report carries chromium_analysis (shadow, E3 held) and RPT-01 accepts it' (($p13.R.Code -eq 0) -and (Test-Complete $p13.R.Out) -and ($p13.Ca.mode -ceq 'shadow_not_used_in_assess_input') -and ($p13.Ca.e3_integration -ceq 'held_real_format_unverified') -and ($kv -ge 1) -and ($rw -ge 1)) ('exit=' + $p13.R.Code + ' err=' + $p13.R.Err + ' kv=' + $kv + ' raw=' + $rw)
    # R1: the report now shows the B4 / B6 results in the 3.4 supplement, so positive and harmless content differ there
    # only; outside the supplement the report text (decision, findings, recommendations) stays identical.
    $cc13 = $R1T['cc_key'] -f '1'
    Check 'E13b' 'G4-A1 shadow + R1: same X level / Assess output for positive vs harmless content (no E3, no new finding); report text identical outside the R1 supplement; the positive Code Cache candidate is shown only in the supplement' (($n13.R.Code -eq 0) -and ((ConvertTo-Json -InputObject $p13.O -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $n13.O -Depth 20 -Compress)) -and ((Remove-R1 $p13.R.Out) -ceq (Remove-R1 $n13.R.Out)) -and $p13.R.Out.Contains($cc13) -and (-not $n13.R.Out.Contains($cc13)) -and (-not (Remove-R1 $p13.R.Out).Contains($cc13))) ($p13.O.exfiltration_level + ' / ' + $n13.O.exfiltration_level)
    $ioc = @(@('insightjs.com/', 'playerinfinite', 'launcher.example', 'k2f.agent.state', 'tbs_cache', 'Code Cache\js', 'Local Storage\leveldb', 'dd65fa4d', '000005') | Where-Object { $p13.R.Out.IndexOf($_, [StringComparison]::Ordinal) -ge 0 })
    $sec13 = Test-NoSecret $p13.R.Out $p13.C
    Check 'E13c' 'G4-A1 shadow: the report holds no Loader URL / origin / LevelDB key / store path and no secret' (($ioc.Count -eq 0) -and ($sec13.Count -eq 0)) (($ioc + $sec13) -join ',')

    # E14 (R1-a): the parser report additions (variant_observation, chromium_analysis). Since Report R1 they are shown in
    # the 3.4 supplement (labels only, no raw state token); outside the supplement the Markdown built from the full parser
    # report equals the one built without those sections. The CLI run on a case with not_observed_in_collected_scope rows
    # succeeds and shows none of the raw state tokens.
    $C = New-FixStandard (New-Work 'E14'); [void](Complete-FixCase $C)
    $r14 = Invoke-Cli @('-CaseRoot', $C.Root)
    $b14 = ConvertTo-NikkeAssessInput -Model (Read-NikkeB0Case -CaseRoot $C.Root)
    $o14 = Invoke-NikkeAssess -InputObject $b14.AssessInput -Ledger $Ledger
    $aj14 = ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $o14 -Depth 30)
    $red14 = [ordered]@{}; foreach ($k in $b14.Report.Keys) { if (@('variant_observation', 'chromium_analysis') -cnotcontains $k) { $red14[$k] = $b14.Report[$k] } }
    $mF14 = Invoke-NikkeReportBuild -AssessResult $aj14 -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $b14.Report -Depth 30))
    $mR14 = Invoke-NikkeReportBuild -AssessResult $aj14 -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $red14 -Depth 30))
    $nB14 = @($b14.Report.variant_observation.rows | Where-Object { $_.observed_state -ceq 'not_observed_in_collected_scope' }).Count
    $tok14 = @(@('variant_observation', 'not_observed_in_collected_scope', 'presence_observed', 'collected_unusable', 'collection_quality') | Where-Object { $r14.Out.IndexOf($_, [StringComparison]::Ordinal) -ge 0 })
    Check 'E14a' 'R1-a: CLI exit 0 with a complete report for a case with not_observed_in_collected_scope variants; parser report 0.1.10-q1 (G-S2-ON; R1-a introduced 0.1.5-r1a); the report shows none of the raw diagnostic state tokens (Report R1 shows labels only)' (($r14.Code -eq 0) -and (Test-Complete $r14.Out) -and ($nB14 -ge 1) -and ($b14.Report.parser_version -ceq '0.1.10-q1') -and ($tok14.Count -eq 0)) ('exit=' + $r14.Code + ' B=' + $nB14 + ' tok=' + ($tok14 -join ','))
    Check 'E14b' 'R1-a + Report R1: variant_observation / chromium_analysis shown only in the R1 supplement (variant table and Code Cache block present with them, absent without); Markdown identical outside the supplement' (($mF14.ok -eq $true) -and ($mR14.ok -eq $true) -and ((Remove-R1 $mF14.markdown) -ceq (Remove-R1 $mR14.markdown)) -and $mF14.markdown.Contains($R1T['var_heading']) -and $mF14.markdown.Contains($R1T['cc_heading']) -and (-not $mR14.markdown.Contains($R1T['var_heading'])) -and (-not $mR14.markdown.Contains($R1T['cc_heading']))) ('ok=' + $mF14.ok + '/' + $mR14.ok)

    # E15 (K2F-S1): COM-hijack residual (HKCU InprocServer32 -> PEH DLL with the same-path copy). The parser report carries
    # k2f_residual (shadow, E3 candidate only); the CLI report, the Assess input and the X level do not change with it.
    $C = New-FixStandard (New-Work 'E15')
    $clsid15 = 'Software\Classes\CLSID\{E77CC89B-7401-4C04-8CED-149DB35ADD04}'
    $src15 = [string]$C.Profiles[0].profile_path + '\AppData\Local\Google\Chrome\User Data\PlatformExperienceHelper\' + $script:FixHex64 + '\platform_experience_helper.dll'
    $C.Coverage['chrome_artifacts_current'] = 'attempted'
    [void](Add-FixEvidence $C 'chrome_artifacts_current' ('chrome_suspect\current\' + $script:FixHex64 + '\platform_experience_helper.dll') $src15 'MZ fixture (not a PE file)')
    $C.Com.Clear()
    [void]$C.Com.Add([ordered]@{ hive = 'CurrentUser'; key = $clsid15; view = 'Registry64'; exists = $true; values = @(); status = 'read' })
    [void]$C.Com.Add([ordered]@{ hive = 'CurrentUser'; key = ($clsid15 + '\InprocServer32'); view = 'Registry64'; exists = $true; values = @([ordered]@{ name = ''; kind = 'String'; data = $src15 }); status = 'read' })
    foreach ($s in @('', '\InprocServer32')) { [void]$C.Com.Add([ordered]@{ hive = 'CurrentUser'; key = ($clsid15 + $s); view = 'Registry32'; exists = $false; values = @(); status = 'read' }) }
    foreach ($s in @('', '\InprocServer32')) { foreach ($v in @('Registry64', 'Registry32')) { [void]$C.Com.Add([ordered]@{ hive = 'LocalMachine'; key = ($clsid15 + $s); view = $v; exists = $false; values = @(); status = 'read' }) } }
    [void](Complete-FixCase $C)
    $r15 = Invoke-Cli @('-CaseRoot', $C.Root)
    $m15 = Read-NikkeB0Case -CaseRoot $C.Root; $b15 = ConvertTo-NikkeAssessInput -Model $m15
    $o15 = Invoke-NikkeAssess -InputObject $b15.AssessInput -Ledger $Ledger
    $keep15 = $m15.K2FObservation; $m15.K2FObservation = $null; $b15n = ConvertTo-NikkeAssessInput -Model $m15; $m15.K2FObservation = $keep15
    $o15n = Invoke-NikkeAssess -InputObject $b15n.AssessInput -Ledger $Ledger
    $k15 = $b15.Report.k2f_residual
    $aj15 = ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $o15 -Depth 30)
    $red15 = [ordered]@{}; foreach ($k in $b15.Report.Keys) { if ($k -cne 'k2f_residual') { $red15[$k] = $b15.Report[$k] } }
    $mF15 = Invoke-NikkeReportBuild -AssessResult $aj15 -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $b15.Report -Depth 30))
    $mR15 = Invoke-NikkeReportBuild -AssessResult $aj15 -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $red15 -Depth 30))
    $tok15 = @(@('k2f_residual', 'GRP_0', 'e3_evaluation', 'com_dll_same_path', 'e3_candidate', 'COUNTS_NOT_ADDITIVE', 'REAL_FORMAT_UNVERIFIED') | Where-Object { $r15.Out.IndexOf($_, [StringComparison]::Ordinal) -ge 0 })
    $e3in15 = @($b15.AssessInput.findings | Where-Object { @('E3', 'E4') -ccontains $_.evidence_grade }).Count
    Check 'E15a' 'K2F-S1: CLI exit 0 with a complete report for a COM-hijack residual case; parser report k2f_residual analysed with one E3-candidate group but e3_enabled false; the report shows no raw K2F shadow token / group id (Report R1 shows labels only), the CLI output has no secret' (($r15.Code -eq 0) -and (Test-Complete $r15.Out) -and ($k15.status -ceq 'analysed') -and ($k15.propositions.persistence_install.e3_candidate_group_count -eq 1) -and ($k15.e3_enabled -eq $false) -and ($tok15.Count -eq 0) -and (-not $r15.Out.Contains($script:FixHex64)) -and (-not $r15.Out.Contains('S-1-5-'))) ('exit=' + $r15.Code + ' status=' + $k15.status + ' tok=' + ($tok15 -join ','))
    Check 'E15b' 'K2F-S1 + Report R1: Assess input / output and X level identical with and without the K2F observation (no E3 in the Assess input); k2f_residual shown only in 5.1 (present with it, absent without); RPT-01 Markdown identical outside the R1 supplement' (((ConvertTo-Json -InputObject $b15.AssessInput -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $b15n.AssessInput -Depth 20 -Compress)) -and ((ConvertTo-Json -InputObject $o15 -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $o15n -Depth 20 -Compress)) -and ($e3in15 -eq 0) -and ($mF15.ok -eq $true) -and ($mR15.ok -eq $true) -and ((Remove-R1 $mF15.markdown) -ceq (Remove-R1 $mR15.markdown)) -and $mF15.markdown.Contains($R1T['k2f_heading']) -and (-not $mR15.markdown.Contains($R1T['k2f_heading']))) ('level=' + $o15.exfiltration_level + '/' + $o15n.exfiltration_level + ' e3=' + $e3in15)
    # E21 (Report R1, required test 14): Core CLI -> final Markdown keeps the K2F display. The child-process report of the
    # COM-hijack residual case carries 5.1 with the same-path fact in "確認された事実", the suspicion in "証拠に基づく推察",
    # DLL load / current state as not confirmed, the held E3 note and the P3-02 overlap note; no raw group id / token,
    # no hex folder, no SID; the decision part equals the CLI-equivalent report without k2f_residual.
    $fact21 = (Get-NikkeReportLabelCatalog)['r1_k2f_correlation_fact']['com_dll_same_path_verified']
    $inf21 = (Get-NikkeReportLabelCatalog)['r1_k2f_correlation_inference']['com_dll_same_path_verified']
    $k21 = $r15.Out.Substring([Math]::Max(0, $r15.Out.IndexOf($R1T['k2f_heading'], [StringComparison]::Ordinal)))
    $fb21 = $k21.Substring(0, [Math]::Max(0, $k21.IndexOf($R1T['inference'], [StringComparison]::Ordinal)))
    $ok21 = ($r15.Code -eq 0) -and (Test-Complete $r15.Out) -and $r15.Out.Contains($R1T['k2f_heading']) -and $fb21.Contains($fact21) -and (-not $fb21.Contains($inf21)) -and $k21.Contains($inf21) -and
        $k21.Contains($R1T['k2f_no_load']) -and $k21.Contains($R1T['k2f_no_current']) -and $k21.Contains($R1T['k2f_e3_note']) -and $k21.Contains($R1T['k2f_overlap']) -and $r15.Out.Contains($R1T['k2f_line_provided']) -and
        ((Remove-R1 $r15.Out).TrimEnd("`n") -ceq (Remove-R1 $mR15.markdown)) -and ((Test-NoSecret $r15.Out $C).Count -eq 0)
    Check 'E21' 'Report R1 via the Core CLI: final Markdown carries 5.1 (fact / inference separated, load and current state not confirmed, E3 held, P3-02 not double counted); decision part equals the report without k2f_residual; no secret' $ok21 ('exit=' + $r15.Code)
    # E22 (Report R1-R03): the real parser report of the same case with ONLY k2f_residual made invalid (E3 claimed): the
    # report is still built from the same Assess output, 5.1 carries only the fixed failure text, the other supplement
    # sections stay, and the text outside the supplement equals the report without k2f_residual. The Core CLI is unchanged.
    $bad22 = ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $b15.Report -Depth 30); $bad22.k2f_residual.e3_enabled = $true
    $m22 = Invoke-NikkeReportBuild -AssessResult $aj15 -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport $bad22
    $k22 = ''; if ($m22.ok) { $k22 = $m22.markdown.Substring($m22.markdown.IndexOf($R1T['k2f_heading'], [StringComparison]::Ordinal)) }
    $ok22 = ($m22.ok -eq $true) -and (Test-Complete $m22.markdown) -and $k22.Contains($R1T['fail_k2f']) -and (-not $k22.Contains($R1T['facts'])) -and (-not $k22.Contains($fact21)) -and
        $m22.markdown.Contains($R1T['k2f_line_failed']) -and $m22.markdown.Contains($R1T['var_heading']) -and ((Remove-R1 $m22.markdown) -ceq (Remove-R1 $mR15.markdown)) -and ((Test-NoSecret $m22.markdown $C).Count -eq 0)
    Check 'E22' 'Report R1-R03 on real parser output: only k2f_residual invalid -> report built, 5.1 shows only the fixed failure text (no fact / negative), other supplement sections kept, text outside the supplement equals the report without k2f_residual' $ok22 ('ok=' + $m22.ok + ' ' + $m22.error_code)

    # E16 (P3-S1): TransportSecurity copy holding both IOC keys (synthetic v2). The parser report carries
    # transport_security_analysis (shadow, match_candidate); with HSTS off the CLI report, the Assess input and the X level
    # do not change. G-S2-ON: production is on, so the off contracts (E16b, E18, E19 off part) use an explicit OFF build
    # (both HSTS rows awaiting_real_data in this process, restored in finally); E17 / E19 on part / E20 check production.
    $C = New-FixStandard (New-Work 'E16')
    $keep16 = @($C.Manifest | Where-Object { $_.category -cne 'current_nikke_launcher_hsts' }); $C.Manifest.Clear(); foreach ($x in $keep16) { [void]$C.Manifest.Add($x) }
    $ts16 = New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics)), (New-TsFxEntry (Get-TsFxQ (Get-TsFxRandomKey 21))))
    [void](Add-FixEvidence $C 'current_nikke_launcher_hsts' 'profiles\current\nikke_launcher\tbs_cache\TransportSecurity' ([string]$C.Profiles[0].profile_path + '\AppData\Roaming\nikke_launcher\tbs_cache\TransportSecurity') $ts16)
    [void](Complete-FixCase $C)
    $r16 = Invoke-Cli @('-CaseRoot', $C.Root)
    $codes16 = @('HSTS_INSIGHTJS_COM', 'HSTS_ANALYTICS_INSIGHTJS_COM')
    $setSt16 = { param($c, $s) $i = 0; foreach ($q in $script:CheckPlan) { if ($c -ccontains $q.Code) { $q.State = $s[$i]; $i++ } } }
    $prodSt16 = & (Get-Module B0ToAssess) { param($c) @($script:CheckPlan | Where-Object { $c -ccontains $_.Code } | ForEach-Object { $_.State }) } $codes16
    $offBuild16 = { param($Model) try { & (Get-Module B0ToAssess) $setSt16 $codes16 @('awaiting_real_data', 'awaiting_real_data'); ConvertTo-NikkeAssessInput -Model $Model } finally { & (Get-Module B0ToAssess) $setSt16 $codes16 $prodSt16 } }
    $m16 = Read-NikkeB0Case -CaseRoot $C.Root; $b16 = ConvertTo-NikkeAssessInput -Model $m16
    $o16 = Invoke-NikkeAssess -InputObject $b16.AssessInput -Ledger $Ledger
    $b16f = & $offBuild16 $m16
    $o16f = Invoke-NikkeAssess -InputObject $b16f.AssessInput -Ledger $Ledger
    $keep16 = $m16.TransportSecurity.Items.ToArray(); $m16.TransportSecurity.Items.Clear(); $b16n = & $offBuild16 $m16; foreach ($x in $keep16) { [void]$m16.TransportSecurity.Items.Add($x) }
    $o16n = Invoke-NikkeAssess -InputObject $b16n.AssessInput -Ledger $Ledger
    $t16 = @($b16.Report.transport_security_analysis.rows | Where-Object { $_.variant -ceq 'nikke_launcher' })[0]
    # off contract (explicit OFF build): $aj16 / $mF16 / $mR16 are the off Markdown used by E16b, E18 and E19
    $aj16 = ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $o16f -Depth 30)
    $red16 = [ordered]@{}; foreach ($k in $b16f.Report.Keys) { if ($k -cne 'transport_security_analysis') { $red16[$k] = $b16f.Report[$k] } }
    $mF16 = Invoke-NikkeReportBuild -AssessResult $aj16 -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $b16f.Report -Depth 30))
    $mR16 = Invoke-NikkeReportBuild -AssessResult $aj16 -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $red16 -Depth 30))
    $tok16 = @(@('transport_security_analysis', 'match_candidate', 'ioc_summary', 'not_detected_in_copy', 'U_P3_02', 'p3_transportsecurity', $script:TsFxIoc.com, $script:TsFxIoc.analytics) | Where-Object { $r16.Out.IndexOf($_, [StringComparison]::Ordinal) -ge 0 })
    $hsts16 = @($b16f.AssessInput.findings | Where-Object { ($_.finding_code -like 'HSTS_*') -and ($_.finding_status -cne 'indeterminate') }).Count
    Check 'E16a' 'P3-S1: CLI exit 0 with a complete report for an HSTS IOC-key case; parser report transport_security_analysis match_candidate (shadow); the report shows no raw P3-S1 token (Report R1 shows labels only), IOC host key or secret' (($r16.Code -eq 0) -and (Test-Complete $r16.Out) -and ($t16.ioc_summary -ceq 'match_candidate') -and ($b16.Report.transport_security_analysis.e3_enabled -eq $false) -and ($tok16.Count -eq 0) -and ((Test-NoSecret $r16.Out $C).Count -eq 0)) ('exit=' + $r16.Code + ' ioc=' + $t16.ioc_summary + ' tok=' + ($tok16 -join ','))
    Check 'E16b' 'P3-S1 (explicit OFF build): Assess input / output and X level identical with and without the P3 results (HSTS findings stay indeterminate); k2f_residual unchanged; RPT-01 Markdown identical outside the R1 supplement with and without transport_security_analysis (shown in 3.4 only with it)' (((ConvertTo-Json -InputObject $b16f.AssessInput -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $b16n.AssessInput -Depth 20 -Compress)) -and ((ConvertTo-Json -InputObject $o16f -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $o16n -Depth 20 -Compress)) -and ((ConvertTo-Json -InputObject $b16f.Report.k2f_residual -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $b16n.Report.k2f_residual -Depth 20 -Compress)) -and ($hsts16 -eq 0) -and ($mF16.ok -eq $true) -and ($mR16.ok -eq $true) -and ((Remove-R1 $mF16.markdown) -ceq (Remove-R1 $mR16.markdown)) -and $mF16.markdown.Contains($R1T['ts_heading']) -and (-not $mR16.markdown.Contains($R1T['ts_heading']))) ('level=' + $o16f.exfiltration_level + '/' + $o16n.exfiltration_level + ' hsts_non_indeterminate=' + $hsts16)

    # E17 (UB5-C1-b connection, G-S2-ON): production is on. The production build of the E16 model is the on run; the
    # on output is accepted by RPT-01. The explicit OFF build of the same model leaves every HSTS finding indeterminate.
    $b17 = $b16; $o17 = $o16
    $md17 = Invoke-NikkeReportBuild -AssessResult (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $o17 -Depth 30)) -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $b17.Report -Depth 30))
    $det17 = @($b17.AssessInput.findings | Where-Object { ($_.finding_code -like 'HSTS_*') -and ($_.finding_status -ceq 'detected') })
    $after17 = @(Get-NikkeB0CheckPlan | Where-Object { $codes16 -ccontains $_.Code } | ForEach-Object { $_.State } | Sort-Object -Unique) -join ','
    $mode17 = & (Get-Module B0ToAssess) { Get-HstsConnectionMode }
    $offEval17 = @($b16f.AssessInput.findings | Where-Object { ($_.finding_code -like 'HSTS_*') -and ($_.finding_status -cne 'indeterminate') }).Count
    Check 'E17' 'G-S2-ON production (UB5-C1-b connection on): two HSTS E2 / suspected positives reach Assess (accepted, no X3 / X4), RPT-01 builds a complete Markdown with no IOC host key or secret; production check plan implemented for both codes (mode on); the explicit OFF build of the same model evaluates no HSTS finding' (($det17.Count -eq 2) -and (@($det17 | Where-Object { ($_.evidence_grade -cne 'E2') -or ($_.proposition_status -cne 'suspected') }).Count -eq 0) -and ($o17.input_rejected_count -eq 0) -and (@('X3', 'X4') -cnotcontains $o17.exfiltration_level) -and ($md17.ok -eq $true) -and (Test-Complete $md17.markdown) -and ((Test-NoSecret $md17.markdown $C).Count -eq 0) -and ($md17.markdown.IndexOf($script:TsFxIoc.com, [StringComparison]::Ordinal) -lt 0) -and ($after17 -ceq 'implemented') -and ($mode17 -ceq 'on') -and ($offEval17 -eq 0)) ('level=' + $o17.exfiltration_level + ' det=' + $det17.Count + ' md=' + $md17.ok + ' states=' + $after17 + ' mode=' + $mode17 + ' offEval=' + $offEval17)

    # E18 (C1B-R09): mixed HSTS check plan states (switch inconsistent -> treated as off). Known states: RPT-01 completes, the
    # Assess input / output equal the off run, the parser report differs only in checks[].state and the Markdown only in the
    # HSTS rows of the implementation-status table. Unknown states: RPT-01 rejects with its existing error contract.
    # Check plan restored in finally after every run.
    $codes18 = @('HSTS_INSIGHTJS_COM', 'HSTS_ANALYTICS_INSIGHTJS_COM')
    $setSt18 = { param($c, $s) $i = 0; foreach ($q in $script:CheckPlan) { if ($c -ccontains $q.Code) { $q.State = $s[$i]; $i++ } } }
    $st18 = & (Get-Module B0ToAssess) { param($c) @($script:CheckPlan | Where-Object { $c -ccontains $_.Code } | ForEach-Object { $_.State }) } $codes18
    # G-S2-ON: the off run is the explicit OFF build ($b16f / $o16f / $mF16); restored states = production (implemented)
    $redOff18 = [ordered]@{}; foreach ($k in $b16f.Report.Keys) { if ($k -cne 'checks') { $redOff18[$k] = $b16f.Report[$k] } }
    $chkOff18 = @($b16f.Report.checks | Where-Object { $codes18 -cnotcontains $_.finding_code })
    $offLines18 = @($mF16.markdown -split "`n")
    $bad18 = @(); $det18 = @()
    foreach ($case in @(@('implemented', 'awaiting_real_data', 'known'), @('awaiting_real_data', 'implemented', 'known'), @('implemented', 'design_decision', 'known'), @('not_implemented', 'implemented', 'known'), @('implemented', 'enabled', 'unknown'), @('IMPLEMENTED', 'awaiting_real_data', 'unknown'))) {
        $nm = $case[0] + '/' + $case[1]; $b = $null
        try { & (Get-Module B0ToAssess) $setSt18 $codes18 @($case[0], $case[1]); $b = ConvertTo-NikkeAssessInput -Model $m16 }
        finally { & (Get-Module B0ToAssess) $setSt18 $codes18 $st18 }
        $now = & (Get-Module B0ToAssess) { param($c) @($script:CheckPlan | Where-Object { $c -ccontains $_.Code } | ForEach-Object { $_.State }) } $codes18
        if (($now -join ',') -cne ($st18 -join ',')) { $bad18 += ($nm + ':not_restored') }
        $o = Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger
        if ((ConvertTo-Json -InputObject $b.AssessInput -Depth 20 -Compress) -cne (ConvertTo-Json -InputObject $b16f.AssessInput -Depth 20 -Compress)) { $bad18 += ($nm + ':input') }
        if ((ConvertTo-Json -InputObject $o -Depth 20 -Compress) -cne (ConvertTo-Json -InputObject $o16f -Depth 20 -Compress)) { $bad18 += ($nm + ':output') }
        $red = [ordered]@{}; foreach ($k in $b.Report.Keys) { if ($k -cne 'checks') { $red[$k] = $b.Report[$k] } }
        if ((ConvertTo-Json -InputObject $red -Depth 20 -Compress) -cne (ConvertTo-Json -InputObject $redOff18 -Depth 20 -Compress)) { $bad18 += ($nm + ':report') }
        if ((ConvertTo-Json -InputObject @($b.Report.checks | Where-Object { $codes18 -cnotcontains $_.finding_code }) -Depth 5 -Compress) -cne (ConvertTo-Json -InputObject $chkOff18 -Depth 5 -Compress)) { $bad18 += ($nm + ':other_checks') }
        $hs = @($b.Report.checks | Where-Object { $codes18 -ccontains $_.finding_code } | ForEach-Object { $_.state })
        if (($hs -join ',') -cne ($case[0] + ',' + $case[1])) { $bad18 += ($nm + ':hsts_state') }
        $md = Invoke-NikkeReportBuild -AssessResult (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $o -Depth 30)) -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $b.Report -Depth 30))
        if ($case[2] -ceq 'known') {
            if (($md.ok -ne $true) -or (-not (Test-Complete $md.markdown))) { $bad18 += ($nm + ':report_failed') }
            else {
                $nl = @($md.markdown -split "`n"); $diff = @()
                if ($nl.Count -ne $offLines18.Count) { $bad18 += ($nm + ':md_lines') }
                else { for ($n = 0; $n -lt $nl.Count; $n++) { if ($nl[$n] -cne $offLines18[$n]) { $diff += $nl[$n] } } }
                $expDiff = @(@($case[0], $case[1]) | Where-Object { $_ -cne 'awaiting_real_data' }).Count
                if ($diff.Count -ne $expDiff) { $bad18 += ($nm + ':md_diff=' + $diff.Count) }
                foreach ($l in $diff) { if (-not ($l.StartsWith('| `P1-03` | `HSTS_', [StringComparison]::Ordinal) -and ($l -cmatch '`(HSTS_INSIGHTJS_COM|HSTS_ANALYTICS_INSIGHTJS_COM)`'))) { $bad18 += ($nm + ':md_other_line') } }
                $det18 += ($nm + '=ok diff=' + $diff.Count)
            }
        }
        else {
            if (($md.ok -ne $false) -or ($md.error_code -cne 'REPORT_PARSER_REPORT_INVALID') -or ($null -ne $md.markdown)) { $bad18 += ($nm + ':not_rejected') }
            $det18 += ($nm + '=' + $md.error_code)
        }
    }
    Check 'E18' 'C1B-R09: mixed HSTS check plan states (connection treated as off, restored in finally after every run): known states -> RPT-01 completes, Assess input / output equal the off run, parser report differs only in checks[].state, Markdown only in the HSTS rows of the implementation-status table; unknown states -> RPT-01 rejects safely (REPORT_PARSER_REPORT_INVALID, no Markdown)' ($bad18.Count -eq 0) ((@($bad18) + @($det18)) -join ' | ')

    # E19 (G-R03-INT): the Report R03 HSTS display follows the Assess output only. No new switch change: it reuses the E17
    # Markdown (production, on since G-S2-ON) and the E16 off Markdown (explicit OFF build). Texts come from the
    # public label catalog, so the test does not copy the R03 wording.
    $hn19 = (Get-NikkeReportLabelCatalog)['hsts_note']
    $a2_19 = '第1段階（配信元への接触）の痕跡：あり（命題の状態：'
    $has19 = { param([string]$Md, [string[]]$Keys) @($Keys | Where-Object { $Md.IndexOf($hn19[$_], [StringComparison]::Ordinal) -lt 0 }).Count -eq 0 }
    $none19 = { param([string]$Md, [string[]]$Keys) @($Keys | Where-Object { $Md.IndexOf($hn19[$_], [StringComparison]::Ordinal) -ge 0 }).Count -eq 0 }
    $one19 = { param([string]$Md) ($Md.Length - $Md.Replace($hn19['heading'], '').Length) / $hn19['heading'].Length -eq 1 }
    $on19 = ($md17.ok -eq $true) -and (Test-Complete $md17.markdown) -and (& $one19 $md17.markdown) -and
        (& $has19 $md17.markdown @('heading', 'weak', 'absence', 'incomplete', 'partially_complete', 'analytics')) -and (& $none19 $md17.markdown @('indeterminate_complete', 'not_applicable')) -and
        $md17.markdown.Contains($a2_19)
    $off19 = ($mF16.ok -eq $true) -and (Test-Complete $mF16.markdown) -and (& $one19 $mF16.markdown) -and
        (& $has19 $mF16.markdown @('heading', 'weak', 'absence', 'incomplete')) -and (& $none19 $mF16.markdown @('indeterminate_complete', 'partially_complete', 'not_applicable', 'analytics')) -and
        (-not $mF16.markdown.Contains($a2_19))
    Check 'E19' 'G-R03-INT: R03 HSTS display follows the Assess output - connection on (E17, production since G-S2-ON): A1 note with partially_complete, A2 phase-1 status and the A5 analytics line; explicit off (E16 OFF build): only the A1 heading / weak / absence / incomplete lines, no A5, no A2 status, no indeterminate_complete / partially_complete / not_applicable; one note each' ($on19 -and $off19) ('on=' + $on19 + ' off=' + $off19)

    # E20 (G-R03-INT, G-S2-ON): HSTS is on in production. The check plan is implemented for both codes (mode on); the E16
    # production Assess input has HSTS detected findings only at E2 / suspected, none not_detected / not_applicable; the
    # X level is neither X0 (other core sources not implemented, T1) nor X1-X4 (HSTS E2 alone, ST-21); the CLI report (child
    # process, production) carries exactly one R03 HSTS note with the same on display as E19 (A1 with partially_complete,
    # A2 phase-1 status, A5 analytics; no indeterminate_complete / not_applicable) and no IOC host key or secret.
    $plan20 = @(Get-NikkeB0CheckPlan | Where-Object { $codes16 -ccontains $_.Code } | ForEach-Object { $_.State })
    $mode20 = & (Get-Module B0ToAssess) { Get-HstsConnectionMode }
    $hs20 = @($b16.AssessInput.findings | Where-Object { $_.source_kind -ceq 'hsts' })
    $hsDet20 = @($hs20 | Where-Object { $_.finding_status -ceq 'detected' })
    $hsBad20 = @($hs20 | Where-Object { ($_.finding_status -ceq 'not_detected') -or ($_.coverage_status -ceq 'not_applicable') -or (($_.finding_status -ceq 'detected') -and (($_.evidence_grade -cne 'E2') -or ($_.proposition_status -cne 'suspected'))) -or (($_.finding_status -cne 'detected') -and ($null -ne $_.evidence_grade)) })
    $leak20 = @(@($script:TsFxIoc.com, $script:TsFxIoc.analytics) | Where-Object { $r16.Out.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    $ok20 = (($plan20 -join ',') -ceq 'implemented,implemented') -and ($mode20 -ceq 'on') -and ($hsDet20.Count -eq 2) -and ($hsBad20.Count -eq 0) -and
        (@('X0', 'X1', 'X2', 'X3', 'X4') -cnotcontains [string]$o16.exfiltration_level) -and
        ($r16.Code -eq 0) -and (Test-Complete $r16.Out) -and (& $one19 $r16.Out) -and (& $has19 $r16.Out @('heading', 'weak', 'absence', 'incomplete', 'partially_complete', 'analytics')) -and
        (& $none19 $r16.Out @('indeterminate_complete', 'not_applicable')) -and $r16.Out.Contains($a2_19) -and ($leak20.Count -eq 0) -and ((Test-NoSecret $r16.Out $C).Count -eq 0)
    Check 'E20' 'G-R03-INT / G-S2-ON: HSTS on in production - check plan implemented (mode on), HSTS detected only E2 / suspected (2), no not_detected / not_applicable, X level not X0 and not X1-X4; the CLI report has one R03 HSTS note with the on display (A1 partially_complete, A2 status, A5), no indeterminate_complete / not_applicable, no IOC host key, no secret' $ok20 ('plan=' + ($plan20 -join ',') + ' mode=' + $mode20 + ' hsts=' + $hs20.Count + ' det=' + $hsDet20.Count + ' bad=' + $hsBad20.Count + ' level=' + $o16.exfiltration_level + ' leak=' + $leak20.Count)

    # E11: static safety of the CLI: no network / registry / process start / env; the only write is Save-NikkeReportFile,
    # and it comes after the ok / title / marker check.
    $tokens = $null; $errs = $null
    [void][Management.Automation.Language.Parser]::ParseFile($Cli, [ref]$tokens, [ref]$errs)
    $code = (@($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ')
    $forbidden = @('Invoke-WebRequest', 'Invoke-RestMethod', 'Resolve-DnsName', 'Test-Connection', 'Start-Process', 'Invoke-Expression', 'Invoke-Command', 'New-Item', 'Remove-Item', 'Set-Content', 'Add-Content', 'Out-File',
        'Copy-Item', 'Move-Item', 'Net.WebClient', 'Net.Http', 'Net.Sockets', 'Microsoft.Win32', 'RegistryKey', 'HKLM:', 'HKCU:', 'File]::Write', 'File]::Delete', 'File]::Move', 'File]::Copy', 'File]::Create',
        'Directory]::Create', 'Directory]::Delete', 'FileStream', 'Diagnostics.Process', '$env:', 'Add-Type')
    $hits = @($forbidden | Where-Object { $code.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    $src = [IO.File]::ReadAllText($Cli)
    $iCheck = $src.IndexOf('$md.EndsWith($info.markdown_end_marker'); $iSave = $src.IndexOf('Save-NikkeReportFile -Path')
    Check 'E11' 'CLI source: no network / registry / process / environment / direct file write API; Save-NikkeReportFile only after the title / marker check' (($hits.Count -eq 0) -and (@($errs).Count -eq 0) -and ($iCheck -gt 0) -and ($iSave -gt $iCheck)) (($hits -join ',') + ' check=' + $iCheck + ' save=' + $iSave)

    $left = @([IO.Directory]::GetFiles($outDir, '*.partial', [IO.SearchOption]::AllDirectories)).Count
    Check 'E12' 'no temporary .partial file left by any run' ($left -eq 0) ('partial=' + $left)
}
catch {
    [void]$script:Results.Add(@{ Id = 'HARNESS'; Status = 'FAIL' })
    Write-Output ('FAIL    HARNESS exception - remaining tests not run | line ' + $_.InvocationInfo.ScriptLineNumber + ': ' + $_.Exception.Message)
}
finally {
    foreach ($j in $script:Junctions) { try { if ([IO.Directory]::Exists($j)) { [IO.Directory]::Delete($j) } } catch {} }
    if (-not $KeepWork) { try { [IO.Directory]::Delete($Work, $true) } catch { Write-Output 'WARNING: could not delete the work folder' } }
}
$pass = @($script:Results | Where-Object { $_.Status -ceq 'PASS' }).Count
$fail = @($script:Results | Where-Object { $_.Status -ceq 'FAIL' }).Count
$skip = @($script:Results | Where-Object { $_.Status -ceq 'SKIP' }).Count
Write-Output ('RESULT CoreE2E PASS={0} FAIL={1} SKIP={2} PS={3}' -f $pass, $fail, $skip, $psv)
if ($fail -gt 0) { exit 1 }
exit 0
