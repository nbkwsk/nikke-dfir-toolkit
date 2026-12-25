#Requires -Version 5.1
<#
  S2S-R01 (independent review, Medium): an HSTS check plan that Get-HstsConnectionMode reports 'inconsistent' is still
  read by the later builder steps (finding loop, New-Finding, parser report checks). This test runs three malformed
  plans through the WHOLE chain (ConvertTo-NikkeAssessInput -> Invoke-NikkeAssess, and the Core CLI in a child
  process) and pins the current fail-closed behaviour of the S2-SAFE patch. It changes no product code.
    M07e  both implemented, analytics State key removed
    M08g  both implemented, com Kind key removed
    M08k  both awaiting, analytics Prop = exposure (ledger: c2_contact)
  G-S2-ON: production is now both implemented (mode on). M08k sets both states to awaiting_real_data explicitly, so the
  three malformed plans are exactly the ones pinned before; the CLI source edits start from the production (implemented)
  lines and each edited line must occur exactly once in the copied module (no other line is rewritten).
  Synthetic B0 fixture cases only, under $env:TEMP, removed at the end unless -KeepCases. The CLI runs on temporary
  copies of this tree whose check plan line is edited in the copy only. No network, registry or real evidence.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-S2SafeR01.ps1 [-KeepCases]
#>
param([switch]$KeepCases)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$root = Split-Path -Parent (Split-Path -Parent $here)
. ([IO.Path]::Combine($here, 'B0Fixture.ps1'))
. ([IO.Path]::Combine($here, 'TransportSecurityFixture.ps1'))
Import-Module ([IO.Path]::Combine($root, 'parser', 'src', 'B0Case.psm1')) -Force
Import-Module ([IO.Path]::Combine($root, 'parser', 'src', 'B0ToAssess.psm1')) -Force
Import-Module ([IO.Path]::Combine($root, 'assess', 'src', 'AssessJson.psm1')) -Force
Import-Module ([IO.Path]::Combine($root, 'assess', 'src', 'Assess.psm1')) -Force
$Ledger = ConvertFrom-NikkeAssessJson ([IO.File]::ReadAllText([IO.Path]::Combine($root, 'assess', 'config', 'ioc-ledger.json'), [Text.Encoding]::UTF8))
$Mod = Get-Module B0ToAssess

$script:Pass = 0; $script:Fail = 0
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '')
    if ($Cond) { $script:Pass++; Write-Output ('PASS    ' + $Id + ' ' + $Name) } else { $script:Fail++; Write-Output ('FAIL    ' + $Id + ' ' + $Name + ' | ' + $Detail) } }
function Obs { param([string]$Id, [string]$Text) Write-Output ('OBS     ' + $Id + ' ' + $Text) }

$plan0 = & $Mod { , $script:CheckPlan }
$plan0Json = ConvertTo-Json -InputObject @(Get-NikkeB0CheckPlan) -Depth 5 -Compress
$script:AllRestored = $true
function Restore-Plan { & $Mod { param($p) $script:CheckPlan = $p } $plan0; if ((ConvertTo-Json -InputObject @(Get-NikkeB0CheckPlan) -Depth 5 -Compress) -cne $plan0Json) { $script:AllRestored = $false } }

$C = 'HSTS_INSIGHTJS_COM'; $A = 'HSTS_ANALYTICS_INSIGHTJS_COM'
function New-Plan([scriptblock]$Edit) { $l = New-Object System.Collections.ArrayList; foreach ($q in $plan0) { $h = @{}; foreach ($k in $q.Keys) { $h[$k] = $q[$k] }; [void]$l.Add($h) }; & $Edit $l; return , ($l.ToArray()) }
function Set-St($l, [string]$Code, $St) { foreach ($q in $l) { if ($q.Code -ceq $Code) { $q.State = $St } } }
function Get-Q($l, [string]$Code) { return @($l | Where-Object { $_.Code -ceq $Code })[0] }
$OnEdit = { param($l) Set-St $l $C 'implemented'; Set-St $l $A 'implemented' }
$OffEdit = { param($l) Set-St $l $C 'awaiting_real_data'; Set-St $l $A 'awaiting_real_data' }
$edits = [ordered]@{
    M07e = { param($l) & $OnEdit $l; (Get-Q $l $A).Remove('State') }
    M08g = { param($l) & $OnEdit $l; (Get-Q $l $C).Remove('Kind') }
    M08k = { param($l) & $OffEdit $l; (Get-Q $l $A).Prop = 'exposure' }
}
# the same three plans as one-line edits of the source check plan (for the CLI copies); G-S2-ON: the production lines
# are 'implemented', so M07e / M08g need one edit each and M08k (awaiting) edits both lines
$lineCom = "    @{ Code = 'HSTS_INSIGHTJS_COM'; Check = 'P1-03'; Prop = 'exposure'; Source = 'hsts'; Kind = 'hsts'; Per = 'alias'; State = 'implemented' },"
$lineAna = "    @{ Code = 'HSTS_ANALYTICS_INSIGHTJS_COM'; Check = 'P1-03'; Prop = 'c2_contact'; Source = 'hsts'; Kind = 'hsts'; Per = 'alias'; State = 'implemented' },"
$srcEdits = [ordered]@{
    M07e = @(, @($lineAna, $lineAna.Replace("; State = 'implemented'", '')))
    M08g = @(, @($lineCom, $lineCom.Replace(" Kind = 'hsts';", '')))
    M08k = @(@($lineCom, $lineCom.Replace("'implemented'", "'awaiting_real_data'")), @($lineAna, $lineAna.Replace("'implemented'", "'awaiting_real_data'").Replace("Prop = 'c2_contact'", "Prop = 'exposure'")))
}

# ---------------------------------------------------------------- synthetic cases
$caseDir = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('S2R_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)))
[void][IO.Directory]::CreateDirectory($caseDir)
function Set-Ts($Cs, [string]$Text, [string]$Variant) { $cat = 'current_' + $Variant + '_hsts'; $k = @($Cs.Manifest | Where-Object { $_.category -cne $cat }); $Cs.Manifest.Clear(); foreach ($x in $k) { [void]$Cs.Manifest.Add($x) }; [void]$Cs.Coverage.Remove($cat); [void](Add-FixEvidence $Cs $cat ('profiles\current\' + $Variant + '\tbs_cache\TransportSecurity') ([string]$Cs.Profiles[0].profile_path + '\AppData\Roaming\' + $Variant + '\tbs_cache\TransportSecurity') $Text) }
$V3 = @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')
$cases = [ordered]@{}
foreach ($k in @('neg', 'pos')) {
    $Cs = New-FixStandard ([IO.Path]::Combine($caseDir, $k))
    foreach ($v in $V3) {
        if ($k -ceq 'neg') { Set-Ts $Cs (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ (Get-TsFxRandomKey 3))))) $v }
        else { Set-Ts $Cs (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics)))) $v }
    }
    $fin = Complete-FixCase $Cs
    $cases[$k] = @{ CaseRoot = $Cs.Root; ExternalRootHash = $fin.IndexSha; ExternalSummaryHash = (Get-FixSha ([IO.File]::ReadAllBytes([IO.Path]::Combine($Cs.Root, 'SUMMARY_SAFE_TO_SHARE.json')))) }
}

function Invoke-Chain([string]$Id, [string]$Case) {
    $r = @{ Mode = $null; Ex = $null; ExType = $null; In = $null; Rep = $null; Out = $null }
    try {
        & $Mod { param($x) $script:CheckPlan = $x } (New-Plan $edits[$Id])
        $r.Mode = & $Mod { Get-HstsConnectionMode }
        $p = $cases[$Case]
        try { $b = ConvertTo-NikkeAssessInput -Model (Read-NikkeB0Case @p); $r.In = $b.AssessInput; $r.Rep = $b.Report }
        catch { $r.Ex = [string]$_.Exception.Message; $r.ExType = $_.Exception.GetType().Name }
    }
    finally { Restore-Plan }
    if ($null -ne $r.In) { $r.Out = Invoke-NikkeAssess -InputObject $r.In -Ledger $Ledger }
    return $r
}
function Get-HF($r) { return @($r.In.findings | Where-Object { $_.finding_code -like 'HSTS_*' }) }
function Get-Ts($r) { $t = $r.In.scope.core_sources.transport_security; return ($t.coverage_status + '/' + $t.coverage_reason) }
function Get-P($o, [string]$P) { return [string](@($o.propositions | Where-Object { $_.proposition -ceq $P })[0].proposition_status) }
function Get-Fatal($o) { return @($o.coverage_gaps | Where-Object { $_.fatal } | ForEach-Object { [string]$_.gap_code } | Sort-Object -Unique) }

# Core CLI in a child process (same as Test-CoreE2E Invoke-Cli), on a temporary copy of this tree
$HostExe = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
function Invoke-Cli([string]$Cli, [string[]]$CliArgs) {
    $q = @('-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', ('"' + $Cli + '"')) + @($CliArgs | ForEach-Object { if ($_ -match '^-') { $_ } else { '"' + $_ + '"' } })
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $HostExe; $psi.Arguments = ($q -join ' '); $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object Text.UTF8Encoding($false)
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEnd(); $p.WaitForExit()
    return @{ Code = $p.ExitCode; Out = $out.Result; Err = $err.Trim() }
}
function New-TreeCopy([string]$Name, $Pairs) {
    $dst = [IO.Path]::Combine($caseDir, ('tree_' + $Name))
    foreach ($d in @('core', 'parser\src', 'assess\src', 'assess\config', 'report\src', 'report\config')) {
        $s = [IO.Path]::Combine($root, $d)
        if (-not [IO.Directory]::Exists($s)) { continue }
        foreach ($f in [IO.Directory]::GetFiles($s, '*', [IO.SearchOption]::AllDirectories)) {
            if ($f -like '*\tests\*') { continue }
            $t = [IO.Path]::Combine($dst, $f.Substring($root.Length).TrimStart('\'))
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($t)); [IO.File]::Copy($f, $t)
        }
    }
    $mf = [IO.Path]::Combine($dst, 'parser', 'src', 'B0ToAssess.psm1')
    $txt = [IO.File]::ReadAllText($mf, [Text.Encoding]::UTF8)
    $okAll = $true
    # G-S2-ON: every edited line must occur exactly once (no other line is rewritten) and must actually change
    foreach ($pr in $Pairs) { if (([regex]::Matches($txt, [regex]::Escape($pr[0]))).Count -ne 1) { $okAll = $false }; if ($pr[0] -ceq $pr[1]) { $okAll = $false }; $txt = $txt.Replace($pr[0], $pr[1]) }
    [IO.File]::WriteAllText($mf, $txt, (New-Object Text.UTF8Encoding($true)))
    return @{ Cli = [IO.Path]::Combine($dst, 'core', 'Invoke-NikkeCore.ps1'); Edited = $okAll }
}

try {
    $run = [ordered]@{}
    foreach ($id in $edits.Keys) { foreach ($k in $cases.Keys) { $run[$id + '/' + $k] = Invoke-Chain $id $k } }

    # ---- 1. connection mode
    foreach ($id in $edits.Keys) {
        $ms = @($cases.Keys | ForEach-Object { $run[$id + '/' + $_].Mode })
        Check ('S2S-R01-' + $id + '-MODE') ('connection mode inconsistent (' + $id + ')') (@($ms | Where-Object { $_ -cne 'inconsistent' }).Count -eq 0) ($ms -join ',')
    }
    # ---- 2. M07e / M08g: the builder stops (fail closed: no Assess input, no parser report)
    foreach ($id in @('M07e', 'M08g')) {
        $rs = @($cases.Keys | ForEach-Object { $run[$id + '/' + $_] })
        Check ('S2S-R01-' + $id + '-STOP') ('builder ends with an exception, producing neither Assess input nor parser report (pos and neg)') (@($rs | Where-Object { ($null -eq $_.Ex) -or ($null -ne $_.In) -or ($null -ne $_.Rep) }).Count -eq 0) (($rs | ForEach-Object { [string]$_.ExType }) -join ',')
        Obs ('S2S-R01-' + $id + '-EX') ($rs[0].ExType + ': ' + $rs[0].Ex)
    }
    # ---- 3.-6. M08k: the builder completes; nothing is evaluated, promoted or reported as an analysis result
    $k8 = @($cases.Keys | ForEach-Object { $run['M08k/' + $_] })
    Check 'S2S-R01-M08k-RUN' 'M08k: builder completes without exception (pos and neg)' (@($k8 | Where-Object { ($null -ne $_.Ex) -or ($null -eq $_.In) }).Count -eq 0) (($k8 | ForEach-Object { [string]$_.Ex }) -join ',')
    Check 'S2S-R01-M08k-NOTEVAL' 'M08k: every HSTS finding indeterminate, coverage not complete, no evidence grade, never not_detected / detected' (@($k8 | Where-Object { ((Get-HF $_).Count -eq 0) -or (@(Get-HF $_ | Where-Object { ($_.finding_status -cne 'indeterminate') -or ($_.coverage_status -ceq 'complete') -or ($null -ne $_.evidence_grade) }).Count -gt 0) }).Count -eq 0) ''
    Check 'S2S-R01-M08k-TS' 'M08k: transport_security stays unsupported/not_implemented (not complete)' (@($k8 | Where-Object { (Get-Ts $_) -cne 'unsupported/not_implemented' }).Count -eq 0) (($k8 | ForEach-Object { Get-Ts $_ }) -join ',')
    Check 'S2S-R01-M08k-REPORT' 'M08k: parser report hsts sources not_implemented and not complete; HSTS checks state awaiting_real_data; variant observation hsts not_implemented' (@($k8 | Where-Object {
                (@($_.Rep.sources | Where-Object { ($_.source -ceq 'hsts') -and (($_.analysis -cne 'not_implemented') -or ($_.coverage_status -ceq 'complete')) }).Count -gt 0) -or
                (@($_.Rep.checks | Where-Object { ($_.finding_code -like 'HSTS_*') -and ($_.state -cne 'awaiting_real_data') }).Count -gt 0) -or
                (@($_.Rep.variant_observation.rows | Where-Object { [string]$_.sources.hsts.analysis -cne 'not_implemented' }).Count -gt 0) }).Count -eq 0) ''
    Check 'S2S-R01-M08k-ASSESS' 'M08k: Assess not X0 (XU); the redefined analytics findings are dropped by the existing PROPOSITION_MISMATCH rejection (fatal INPUT_REJECTED); exposure / c2_contact not none_observed' (@($k8 | Where-Object { ($_.Out.exfiltration_level -cne 'XU') -or (@($_.Out.input_rejection_codes) -cnotcontains 'PROPOSITION_MISMATCH') -or ((Get-Fatal $_.Out) -cnotcontains 'INPUT_REJECTED') -or ((Get-P $_.Out 'exposure') -ceq 'none_observed') -or ((Get-P $_.Out 'c2_contact') -ceq 'none_observed') }).Count -eq 0) (($k8 | ForEach-Object { $_.Out.exfiltration_level + '/' + (@($_.Out.input_rejection_codes) -join '+') + '/' + ((Get-Fatal $_.Out) -join '+') }) -join ' ; ')
    Obs 'S2S-R01-M08k-FINDINGS' ((Get-HF $k8[0] | Group-Object { $_.finding_code.Replace('HSTS_', '') + ':' + $_.proposition + ':' + $_.finding_status + ':' + $_.coverage_status } | ForEach-Object { $_.Name + 'x' + $_.Count }) -join ',')

    # ---- 7. CLI: fixed stderr code, no detail, no report on failure; no case strings on success
    $forbidden = @($caseDir, $cases['neg'].CaseRoot, $script:FixSidCurrent, 'S-1-5-21', 'PropertyNotFound', 'cannot be found', 'B0ToAssess', 'Exception', 'at line')
    $ctl = New-TreeCopy 'control' @()
    $cr = Invoke-Cli $ctl.Cli @('-CaseRoot', $cases['neg'].CaseRoot, '-ExternalRootHash', $cases['neg'].ExternalRootHash, '-ExternalSummaryHash', $cases['neg'].ExternalSummaryHash)
    Check 'S2S-R01-CLI-CONTROL' 'CLI on an unedited copy: exit 0 with a report (the copy method itself works)' (($cr.Code -eq 0) -and ($cr.Out.Length -gt 0)) ('exit ' + $cr.Code + ' ' + $cr.Err)
    foreach ($id in $srcEdits.Keys) {
        $tc = New-TreeCopy $id $srcEdits[$id]
        $res = Invoke-Cli $tc.Cli @('-CaseRoot', $cases['neg'].CaseRoot, '-ExternalRootHash', $cases['neg'].ExternalRootHash, '-ExternalSummaryHash', $cases['neg'].ExternalSummaryHash)
        $leak = @($forbidden | Where-Object { ($res.Err.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($res.Out.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0) })
        if ($id -ceq 'M08k') {
            Check ('S2S-R01-CLI-' + $id) ('CLI (' + $id + ' source edit): exit 0, report written, no case path / SID / exception text in stdout or stderr') ($tc.Edited -and ($res.Code -eq 0) -and ($res.Out.Length -gt 0) -and ($leak.Count -eq 0)) ('edited=' + $tc.Edited + ' exit ' + $res.Code + ' leak=' + ($leak.Count))
        }
        else {
            Check ('S2S-R01-CLI-' + $id) ('CLI (' + $id + ' source edit): exit 5, stderr exactly CORE_CLI_INTERNAL_ERROR, empty stdout, no detail') ($tc.Edited -and ($res.Code -eq 5) -and ($res.Err -ceq 'CORE_CLI_INTERNAL_ERROR') -and ($res.Out.Length -eq 0) -and ($leak.Count -eq 0)) ('edited=' + $tc.Edited + ' exit ' + $res.Code + ' err=' + $res.Err.Length + 'chars leak=' + ($leak.Count))
        }
    }
}
finally {
    Restore-Plan
    if (-not $KeepCases) { try { [IO.Directory]::Delete($caseDir, $true) } catch { Write-Output ('NOTE    case folder not removed: ' + $_.Exception.Message) } }
}
Check 'S2S-R01-RESTORE' 'module check plan restored after every scenario and at the end' $script:AllRestored ''
$prodSt = @(Get-NikkeB0CheckPlan | Where-Object { @($C, $A) -ccontains $_.Code } | ForEach-Object { $_.Code + '=' + $_.State }) -join ','
$prodMode = & $Mod { Get-HstsConnectionMode }
Check 'S2S-R01-PROD' 'G-S2-ON: after the run the production check plan is unchanged (both HSTS rows implemented, mode on)' (($prodSt -ceq ($C + '=implemented,' + $A + '=implemented')) -and ($prodMode -ceq 'on')) ($prodSt + ' mode=' + $prodMode)
Write-Output ('S2-SAFE R01: PASS={0} FAIL={1}' -f $script:Pass, $script:Fail)
if ($script:Fail -gt 0) { exit 1 }
