#Requires -Version 5.1
<#
  S2-SAFE (Stage 2 safety, isolated review patch): S2-H01 (HSTS analysis state derived from the connection mode) and
  S2-H02 (HSTS check plan uniqueness / fixed definition), plus X0 / XU safety of the HSTS path.
  Synthetic B0 fixture cases only (B0Fixture / TransportSecurityFixture: invented SIDs, users, paths). The cases are
  written under $env:TEMP and removed at the end unless -KeepCases. No network, registry, process or real evidence.
  Module state ($script:CheckPlan, $script:Analysis) is changed only inside this process, restored in finally after
  every scenario, and the restore is checked (S2S-RESTORE).
  OBS lines record behaviour whose expected value is NOT approved; they are not PASS/FAIL.
  S-2 (Night3 isolated review patch): unapproved HSTS rows (Source or Kind exactly 'hsts', Code not a candidate) make
  the mode 'inconsistent' - the former ORG OBS comparison is now PASS/FAIL (S2S-S2-*).

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-S2Safe.ps1 [-KeepCases]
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

# ---------------------------------------------------------------- module state snapshot / restore
$plan0 = & $Mod { , $script:CheckPlan }
$plan0Json = ConvertTo-Json -InputObject @(Get-NikkeB0CheckPlan) -Depth 5 -Compress
function Get-AnalysisJson { $h = & $Mod { $x = [ordered]@{}; foreach ($k in @($script:Analysis.Keys | Sort-Object)) { $x[$k] = $script:Analysis[$k] }; $x }; return (ConvertTo-Json -InputObject $h -Compress) }
$an0 = & $Mod { $x = @{}; foreach ($k in $script:Analysis.Keys) { $x[$k] = $script:Analysis[$k] }; $x }
$an0Json = Get-AnalysisJson
function Restore-All { & $Mod { param($p, $a) $script:CheckPlan = $p; foreach ($k in @($script:Analysis.Keys)) { if (-not $a.ContainsKey($k)) { $script:Analysis.Remove($k) } }; foreach ($k in $a.Keys) { $script:Analysis[$k] = $a[$k] } } $plan0 $an0 }
function Test-Restored { return (((ConvertTo-Json -InputObject @(Get-NikkeB0CheckPlan) -Depth 5 -Compress) -ceq $plan0Json) -and ((Get-AnalysisJson) -ceq $an0Json)) }
$script:AllRestored = $true

$C = 'HSTS_INSIGHTJS_COM'; $A = 'HSTS_ANALYTICS_INSIGHTJS_COM'
function New-Plan([scriptblock]$Edit) {
    $l = New-Object System.Collections.ArrayList
    foreach ($q in $plan0) { $h = @{}; foreach ($k in $q.Keys) { $h[$k] = $q[$k] }; [void]$l.Add($h) }
    & $Edit $l
    return , ($l.ToArray())
}
function Set-St($l, [string]$Code, $St) { foreach ($q in $l) { if ($q.Code -ceq $Code) { $q.State = $St } } }
function Get-Q($l, [string]$Code) { return @($l | Where-Object { $_.Code -ceq $Code })[0] }
function Copy-Q($q) { $h = @{}; foreach ($k in $q.Keys) { $h[$k] = $q[$k] }; return $h }
$OnEdit = { param($l) Set-St $l $C 'implemented'; Set-St $l $A 'implemented' }
# G-S2-ON: production is both implemented (mode on). The OFF scenarios set both rows to awaiting_real_data explicitly
# (test process only), so the pinned OFF / inconsistent contracts keep their meaning.
$OffEdit = { param($l) Set-St $l $C 'awaiting_real_data'; Set-St $l $A 'awaiting_real_data' }
$InconsEdit = { param($l) & $OffEdit $l; Set-St $l $C 'implemented' }

# ---------------------------------------------------------------- synthetic cases
$caseDir = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('S2S_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)))
[void][IO.Directory]::CreateDirectory($caseDir)
function Set-Ts($Cs, [string]$Text, [string]$Variant) { $cat = 'current_' + $Variant + '_hsts'; $k = @($Cs.Manifest | Where-Object { $_.category -cne $cat }); $Cs.Manifest.Clear(); foreach ($x in $k) { [void]$Cs.Manifest.Add($x) }; [void]$Cs.Coverage.Remove($cat); [void](Add-FixEvidence $Cs $cat ('profiles\current\' + $Variant + '\tbs_cache\TransportSecurity') ([string]$Cs.Profiles[0].profile_path + '\AppData\Roaming\' + $Variant + '\tbs_cache\TransportSecurity') $Text) }
$V3 = @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')
$tsPos = { New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics))) }
$tsNeg = { New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ (Get-TsFxRandomKey 3)))) }
$defs = [ordered]@{
    neg      = @({ param($w) $Cs = New-FixStandard $w; foreach ($v in $V3) { Set-Ts $Cs (& $tsNeg) $v }; $Cs }, $true)
    pos      = @({ param($w) $Cs = New-FixStandard $w; foreach ($v in $V3) { Set-Ts $Cs (& $tsPos) $v }; $Cs }, $true)
    nostruct = @({ param($w) $Cs = New-FixStandard $w; foreach ($v in $V3) { Set-Ts $Cs '{"version":1}' $v }; $Cs }, $true)
    std      = @({ param($w) New-FixStandard $w }, $true)
    negblk   = @({ param($w) $Cs = New-FixStandard $w; foreach ($v in $V3) { Set-Ts $Cs (& $tsNeg) $v }; Add-FixIssue $Cs 'copy_failed' 'not_a_known_scope'; $Cs }, $true)
    noext    = @({ param($w) $Cs = New-FixStandard $w; foreach ($v in $V3) { Set-Ts $Cs (& $tsNeg) $v }; $Cs }, $false)
    # G-S2-ON guards: IOC bytes only through non-canonical keys (ST-13B), one IOC only (OI-5), one variant only (OI-1)
    nonc     = @({ param($w) $Cs = New-FixStandard $w; foreach ($v in $V3) { Set-Ts $Cs (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ (Get-TsFxNonCanonical $script:TsFxIoc.com))), (New-TsFxEntry (Get-TsFxQ (Get-TsFxNonCanonical $script:TsFxIoc.analytics))))) $v }; $Cs }, $true)
    com      = @({ param($w) $Cs = New-FixStandard $w; foreach ($v in $V3) { Set-Ts $Cs (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)))) $v }; $Cs }, $true)
    ana      = @({ param($w) $Cs = New-FixStandard $w; foreach ($v in $V3) { Set-Ts $Cs (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics)))) $v }; $Cs }, $true)
    one      = @({ param($w) $Cs = New-FixStandard $w; Set-Ts $Cs (& $tsNeg) 'nikke_launcher_google'; $Cs }, $true)
}
$cases = @{}
foreach ($k in $defs.Keys) {
    $Cs = & $defs[$k][0] ([IO.Path]::Combine($caseDir, $k)); $fin = Complete-FixCase $Cs
    $p = @{ CaseRoot = $Cs.Root }
    if ($defs[$k][1]) { $p['ExternalRootHash'] = $fin.IndexSha; $p['ExternalSummaryHash'] = (Get-FixSha ([IO.File]::ReadAllBytes([IO.Path]::Combine($Cs.Root, 'SUMMARY_SAFE_TO_SHARE.json')))) }
    $cases[$k] = $p
}

function Invoke-Build([string]$Case) {
    $p = $cases[$Case]
    $mode = & $Mod { Get-HstsConnectionMode }
    $b = ConvertTo-NikkeAssessInput -Model (Read-NikkeB0Case @p)
    return @{ B = $b; Mode = $mode; In = $b.AssessInput; Rep = $b.Report }
}
function Invoke-Scenario([string]$Case, $Plan = $null, [hashtable]$Analysis = @{}) {
    $r = $null
    try {
        if ($null -ne $Plan) { & $Mod { param($x) $script:CheckPlan = $x } $Plan }
        foreach ($k in $Analysis.Keys) { & $Mod { param($a, $b) $script:Analysis[$a] = $b } $k $Analysis[$k] }
        $r = Invoke-Build $Case
    }
    finally { Restore-All; if (-not (Test-Restored)) { $script:AllRestored = $false } }
    return $r
}
function Get-Mode($Plan) { try { & $Mod { param($x) $script:CheckPlan = $x } $Plan; return (& $Mod { Get-HstsConnectionMode }) } catch { return ('exception: ' + $_.Exception.Message) } finally { Restore-All; if (-not (Test-Restored)) { $script:AllRestored = $false } } }
function Get-Ts($r) { $t = $r.In.scope.core_sources.transport_security; return ($t.coverage_status + '/' + $t.coverage_reason) }
function Get-HF($r) { return @($r.In.findings | Where-Object { $_.source_kind -ceq 'hsts' }) }
function Get-HSrc($r) { return @($r.Rep.sources | Where-Object { $_.source -ceq 'hsts' }) }
function Get-VoA($r) { return @($r.Rep.variant_observation.rows | ForEach-Object { [string]$_.sources.hsts.analysis }) }
function Get-Json($x) { return (ConvertTo-Json -InputObject $x -Depth 30 -Compress) }
function Get-NonHsts($r) { return (Get-Json @($r.Rep.sources | Where-Object { $_.source -cne 'hsts' })) }
function Test-NotEval($r) { return (@(Get-HF $r | Where-Object { -not (($_.finding_status -ceq 'indeterminate') -and ($_.coverage_status -cne 'complete') -and ($null -eq $_.evidence_grade)) }).Count -eq 0) -and ((Get-HF $r).Count -gt 0) }
function Invoke-A($In) { return (Invoke-NikkeAssess -InputObject $In -Ledger $Ledger) }
function Get-P($o, [string]$P) { return [string](@($o.propositions | Where-Object { $_.proposition -ceq $P })[0].proposition_status) }
function Get-Fatal($o) { return @($o.coverage_gaps | Where-Object { $_.fatal } | ForEach-Object { [string]$_.gap_code } | Sort-Object -Unique) }
# X0 template of Test-B0Parser New-C0X0Input (all X0 preconditions met, one clean negative); the builder's
# transport_security and HSTS findings are inserted to see what alone decides X0.
function New-X0Template {
    $x0 = [ordered]@{ schema_version = 'nikke-dfir-assess-input/0.2'; findings = @()
        scope = [ordered]@{ target_scope_status = 'resolved'; period_start_basis = 'verified_install'; verified_first_use_utc = '2026-10-15T03:00:00Z'
            primary_log = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none'; coverage_window = 'covered'; covered_from_utc = '2026-10-15T03:00:00Z' }; independent_supplement = $null
            core_sources = [ordered]@{}; deletion_attribution = @('unknown') } }
    foreach ($k in @('code_cache', 'local_storage', 'transport_security', 'temp', 'hkcu_com', 'known_dll_path')) { $x0.scope.core_sources[$k] = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none' } }
    $x0.findings = @([ordered]@{ check_id = 'P4-01'; finding_code = 'K2F_BCREDS_NAME_IN_TARGET_TEMP'; proposition = 'collection'; finding_status = 'not_detected'; coverage_status = 'complete'; evidence_grade = $null; proposition_status = 'none_observed'; source_kind = 'filesystem'; source_id = 'SID_ALIAS_01' })
    $x0.scope['case_integrity'] = [ordered]@{ external_case_index_hash = 'match'; external_summary_hash = 'match'; root_hash_status = 'verified_external'; summary_status = 'ok'
        index_syntax = 'valid'; index_content = 'verified'; copy_hash_failures = 0; manifest_status = 'ok'; issues_status = 'ok'; issues_count_consistent = $true
        issue_records_invalid = 0; issue_codes_unrecognized = 0; collector_version_status = 'known'; verified_by = 'parser' }
    $ph = [ordered]@{}; foreach ($n in @('capture_live', 'profile_index', 'registry', 'launcher_logs', 'profile_priority', 'event_logs', 'persistence_metadata', 'other_profiles', 'bulk', 'advanced')) { $ph[$n] = 'completed' }
    $x0.scope['collection'] = [ordered]@{ aborted = $false; runtime_status = 'ok'; phases = $ph; options_not_run = @('other_profiles'); budget_reached = $false }
    return $x0
}
function New-X0With($r) { $t = New-X0Template; $t.scope.core_sources.transport_security = $r.In.scope.core_sources.transport_security; $t.findings = @($t.findings) + @(Get-HF $r); return $t }
$Strong = @('observed', 'probable')

try {
    # ================================================================== S2-H01 coverage promotion
    # G-S2-ON: $prod is the explicit OFF run (both awaiting, test process only); production itself is checked in S2S-ON-*
    $prod = [ordered]@{}; foreach ($k in @('neg', 'pos', 'nostruct', 'std', 'negblk', 'noext')) { $prod[$k] = Invoke-Scenario $k (New-Plan $OffEdit) }
    $staticHsts = & $Mod { $script:Analysis['hsts'] }
    Check 'S2S-H01-01' 'explicit OFF (plan awaiting x2, static Analysis.hsts not_implemented): mode off; transport_security unsupported/not_implemented in every case; HSTS findings not evaluated; parser report hsts sources and variant observations show not_implemented' (($staticHsts -ceq 'not_implemented') -and (@($prod.Keys | Where-Object { $prod[$_].Mode -cne 'off' }).Count -eq 0) -and (@($prod.Keys | Where-Object { @('neg', 'pos', 'nostruct', 'noext') -ccontains $_ } | Where-Object { (Get-Ts $prod[$_]) -cne 'unsupported/not_implemented' }).Count -eq 0) -and (@($prod.Keys | Where-Object { -not (Test-NotEval $prod[$_]) }).Count -eq 0) -and (@($prod.Keys | ForEach-Object { Get-HSrc $prod[$_] } | Where-Object { $_.analysis -cne 'not_implemented' }).Count -eq 0) -and (@($prod.Keys | ForEach-Object { Get-VoA $prod[$_] } | Where-Object { $_ -cne 'not_implemented' }).Count -eq 0)) (($prod.Keys | ForEach-Object { $_ + '=' + $prod[$_].Mode + ':' + (Get-Ts $prod[$_]) }) -join ',')

    $inc = [ordered]@{}; foreach ($k in @('neg', 'pos')) { $inc[$k] = Invoke-Scenario $k (New-Plan $InconsEdit) }
    Check 'S2S-H01-02' 'connection inconsistent (com implemented, analytics awaiting): transport_security stays unsupported/not_implemented, findings not evaluated, hsts sources not_implemented' (@($inc.Keys | Where-Object { ($inc[$_].Mode -cne 'inconsistent') -or ((Get-Ts $inc[$_]) -cne 'unsupported/not_implemented') -or (-not (Test-NotEval $inc[$_])) -or (@(Get-HSrc $inc[$_] | Where-Object { $_.analysis -cne 'not_implemented' }).Count -gt 0) }).Count -eq 0) (($inc.Keys | ForEach-Object { $_ + '=' + $inc[$_].Mode + ':' + (Get-Ts $inc[$_]) }) -join ',')

    # Night2 C2 reproduction: OFF + Analysis.hsts changed in the test process only
    $c2 = [ordered]@{}; foreach ($k in @('neg', 'pos', 'nostruct', 'noext', 'negblk')) { foreach ($val in @('implemented', 'partial')) { $c2[$k + ':' + $val] = Invoke-Scenario $k (New-Plan $OffEdit) @{ hsts = $val } } }
    $c2bad = @($c2.Keys | Where-Object { $p = $prod[$_.Split(':')[0]]; ((Get-Json $c2[$_].In) -cne (Get-Json $p.In)) -or ((Get-Json $c2[$_].Rep) -cne (Get-Json $p.Rep)) })
    Check 'S2S-H01-03' 'OFF with Analysis.hsts changed to implemented / partial (test process only): no promotion - Assess input and parser report byte-identical to production (Night2 C2 had complete/none in 7/7)' ($c2bad.Count -eq 0) ($c2bad -join ',')
    Check 'S2S-H01-03b' 'OFF with Analysis.hsts=implemented: transport_security unsupported/not_implemented, hsts sources / variant observations not_implemented' (@($c2.Keys | Where-Object { $_ -like '*:implemented' } | Where-Object { $k0 = $_.Split(':')[0]; (@('neg', 'pos', 'nostruct', 'noext') -ccontains $k0) -and (((Get-Ts $c2[$_]) -cne 'unsupported/not_implemented') -or (@(Get-HSrc $c2[$_] | Where-Object { $_.analysis -cne 'not_implemented' }).Count -gt 0) -or (@(Get-VoA $c2[$_] | Where-Object { $_ -cne 'not_implemented' }).Count -gt 0)) }).Count -eq 0) ''

    $c2i = Invoke-Scenario 'neg' (New-Plan $InconsEdit) @{ hsts = 'implemented' }
    Check 'S2S-H01-04' 'inconsistent + Analysis.hsts=implemented: no promotion (byte-identical to inconsistent alone)' (((Get-Json $c2i.In) -ceq (Get-Json $inc['neg'].In)) -and ((Get-Json $c2i.Rep) -ceq (Get-Json $inc['neg'].Rep)) -and ((Get-Ts $c2i) -ceq 'unsupported/not_implemented')) (Get-Ts $c2i)

    # ON: the UB5-C1-a result is used, never promoted
    $on = [ordered]@{}; foreach ($k in @('neg', 'pos', 'nostruct', 'std', 'negblk', 'noext')) { $on[$k] = Invoke-Scenario $k (New-Plan $OnEdit) }
    $cand = @{}
    foreach ($k in $on.Keys) {
        try { & $Mod { param($x) $script:CheckPlan = $x } (New-Plan $OnEdit); $p = $cases[$k]; $cand[$k] = & $Mod { param($m) Get-HstsCoverageCandidates $m } (Read-NikkeB0Case @p) } finally { Restore-All; if (-not (Test-Restored)) { $script:AllRestored = $false } }
    }
    $onCore = @($on.Keys | Where-Object { @('negblk') -cnotcontains $_ } | Where-Object { (Get-Ts $on[$_]) -cne ($cand[$_].CoreCoverage.Status + '/' + $cand[$_].CoreCoverage.Reason) })
    Check 'S2S-H01-05' 'ON (both implemented, test only): transport_security equals the UB5-C1-a CoreCoverage (cases with negatives allowed); neg -> complete/none' (($onCore.Count -eq 0) -and ((Get-Ts $on['neg']) -ceq 'complete/none') -and ($on['neg'].Mode -ceq 'on')) (($on.Keys | ForEach-Object { $_ + '=' + (Get-Ts $on[$_]) + ' c1a=' + $cand[$_].CoreCoverage.Status + '/' + $cand[$_].CoreCoverage.Reason }) -join ',')
    Check 'S2S-H01-05b' 'ON: analysis failure / short collection never complete - nostruct (unparsed) and std (variants not collected) not complete; negblk (case negatives not allowed) gated to not complete' (@(@('nostruct', 'std', 'negblk') | Where-Object { $on[$_].In.scope.core_sources.transport_security.coverage_status -ceq 'complete' }).Count -eq 0) ((@('nostruct', 'std', 'negblk') | ForEach-Object { $_ + '=' + (Get-Ts $on[$_]) }) -join ',')
    # no external hashes: the parser gate does not downgrade (negatives allowed), Assess blocks X0 on case integrity
    $noextW = Invoke-A $on['noext'].In
    Check 'S2S-H01-05d' 'ON without external hashes: core complete is allowed by the parser gate, but Assess does not reach X0 (EXTERNAL_HASH_NOT_VERIFIED)' (($noextW.exfiltration_level -cne 'X0') -and ((Get-Fatal $noextW) -ccontains 'EXTERNAL_HASH_NOT_VERIFIED')) ($noextW.exfiltration_level + ':' + ((Get-Fatal $noextW) -join '+'))
    $recBad = @()
    foreach ($k in $on.Keys) { foreach ($s in (Get-HSrc $on[$k])) { $d = @($cand[$k].Diagnostics | Where-Object { $_.variant -ceq $s.variant }); if (($d.Count -ne 1) -or ($s.coverage_status -cne $d[0].hsts_coverage_status) -or ($s.coverage_reason -cne $d[0].hsts_coverage_reason) -or ($s.analysis -cne 'implemented')) { $recBad += ($k + ':' + $s.variant) } } }
    Check 'S2S-H01-05c' 'ON: every hsts source record carries the UB5-C1-a per-variant coverage and analysis implemented' ($recBad.Count -eq 0) ($recBad -join ',')

    # other sources unchanged
    $nonBad = @()
    foreach ($k in $prod.Keys) {
        if ($c2.Contains($k + ':implemented') -and ((Get-NonHsts $prod[$k]) -cne (Get-NonHsts $c2[$k + ':implemented']))) { $nonBad += ('c2:' + $k) }
        if ((Get-NonHsts $prod[$k]) -cne (Get-NonHsts $on[$k])) { $nonBad += ('on:' + $k) }
        foreach ($s in @($prod[$k].Rep.sources | Where-Object { $_.source -cne 'hsts' })) { if ($s.analysis -cne $an0[$s.source]) { $nonBad += ('an:' + $k + ':' + $s.source) } }
    }
    $gsaBad = @('Get-SourceAnalysis_missing')
    if (& $Mod { [bool](Get-Command Get-SourceAnalysis -CommandType Function -ErrorAction SilentlyContinue) }) {
        $gsa = & $Mod { $o = @{}; foreach ($k in $script:Analysis.Keys) { $o[$k] = (Get-SourceAnalysis $k 'on') }; $o }
        $gsaBad = @($an0.Keys | Where-Object { ($_ -cne 'hsts') -and ($gsa[$_] -cne $an0[$_]) })
    }
    Check 'S2S-H01-06' 'non-HSTS analysis unchanged: Get-SourceAnalysis = $script:Analysis for every other source; non-hsts parser report sources identical across OFF / OFF+Analysis.hsts / ON' (($nonBad.Count -eq 0) -and ($gsaBad.Count -eq 0)) ((@($nonBad) + @($gsaBad)) -join ',')

    # parser report sources vs Assess core coverage
    $consBad = @()
    foreach ($set in @(@('prod', $prod), @('inc', $inc), @('on', $on))) {
        foreach ($k in $set[1].Keys) {
            $r = $set[1][$k]; $src = @(Get-HSrc $r); $ts = $r.In.scope.core_sources.transport_security.coverage_status
            if (($ts -ceq 'complete') -and (@($src | Where-Object { ($_.coverage_status -cne 'complete') -or ($_.analysis -cne 'implemented') }).Count -gt 0)) { $consBad += ($set[0] + ':' + $k + ':ts_complete_src_not') }
            if ((@($src | Where-Object { $_.analysis -cne 'implemented' }).Count -gt 0) -and ($ts -ceq 'complete')) { $consBad += ($set[0] + ':' + $k + ':not_impl_but_complete') }
            # the R1-a variant observation is connection-independent (existing contract C1B-S1-12): always the off value
            if (@(Get-VoA $r | Where-Object { $_ -cne 'not_implemented' }).Count -gt 0) { $consBad += ($set[0] + ':' + $k + ':vo_not_off_value') }
        }
    }
    Check 'S2S-H01-07' 'parser report hsts sources and Assess core transport_security agree (no complete core with a not_implemented / incomplete hsts record); the R1-a variant observation stays connection-independent (not_implemented on and off, C1B-S1-12)' ($consBad.Count -eq 0) ($consBad -join ',')

    # ================================================================== S2-H02 check plan uniqueness / definition
    $orgRow = { param($l, [string]$St) $q = Copy-Q (Get-Q $l $C); $q.Code = 'HSTS_INSIGHTJS_ORG'; $q.State = $St; [void]$l.Add($q) }
    $m = [ordered]@{
        'M01 production (G-S2-ON: both implemented)' = @('on', { param($l) })
        'M01b explicit OFF (both awaiting)'      = @('off', $OffEdit)
        'M02 both implemented'                   = @('on', $OnEdit)
        'M02b both implemented, rows reordered'  = @('on', { param($l) & $OnEdit $l; $q = Get-Q $l $A; [void]$l.Remove($q); [void]$l.Insert(0, $q) })
        'M03a com implemented only'              = @('inconsistent', $InconsEdit)
        'M03b analytics implemented only'        = @('inconsistent', { param($l) & $OffEdit $l; Set-St $l $A 'implemented' })
        'M03c com design_decision'               = @('inconsistent', { param($l) & $OnEdit $l; Set-St $l $C 'design_decision' })
        'M03d analytics not_implemented'         = @('inconsistent', { param($l) & $OffEdit $l; Set-St $l $A 'not_implemented' })
        'M04a analytics missing, com impl'       = @('inconsistent', { param($l) & $OnEdit $l; [void]$l.Remove((Get-Q $l $A)) })
        'M04b com missing, analytics impl'       = @('inconsistent', { param($l) & $OnEdit $l; [void]$l.Remove((Get-Q $l $C)) })
        'M04c both missing'                      = @('inconsistent', { param($l) [void]$l.Remove((Get-Q $l $A)); [void]$l.Remove((Get-Q $l $C)) })
        'M05 two com, analytics missing (D09)'   = @('inconsistent', { param($l) & $OnEdit $l; $q = Get-Q $l $A; $q.Code = $C; $q.Prop = 'exposure' })
        'M05b two analytics, com missing'        = @('inconsistent', { param($l) & $OnEdit $l; $q = Get-Q $l $C; $q.Code = $A; $q.Prop = 'c2_contact' })
        'M06 com x2 + analytics (3 rows)'        = @('inconsistent', { param($l) & $OnEdit $l; $q = Get-Q $l $C; [void]$l.Insert($l.IndexOf($q) + 1, (Copy-Q $q)) })
        'M06b com x3, analytics missing'         = @('inconsistent', { param($l) & $OnEdit $l; [void]$l.Remove((Get-Q $l $A)); $q = Get-Q $l $C; [void]$l.Add((Copy-Q $q)); [void]$l.Add((Copy-Q $q)) })
        'M06c both awaiting, analytics x2'       = @('inconsistent', { param($l) & $OffEdit $l; $q = Get-Q $l $A; [void]$l.Add((Copy-Q $q)) })
        'M07a unknown state enabled'             = @('inconsistent', { param($l) Set-St $l $C 'implemented'; Set-St $l $A 'enabled' })
        'M07b state case Implemented'            = @('inconsistent', { param($l) & $OnEdit $l; Set-St $l $A 'Implemented' })
        'M07c state null'                        = @('inconsistent', { param($l) & $OnEdit $l; Set-St $l $A $null })
        'M07d state non-string 1'                = @('inconsistent', { param($l) & $OnEdit $l; Set-St $l $A 1 })
        'M07e state key missing'                 = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $A).Remove('State') })
        'M07f awaiting with trailing space'      = @('inconsistent', { param($l) & $OffEdit $l; Set-St $l $A 'awaiting_real_data ' })
        'M08a bad Check'                         = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $C).Check = 'P1-02' })
        'M08b bad Prop (analytics as exposure)'  = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $A).Prop = 'exposure' })
        'M08c bad Prop (com as c2_contact)'      = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $C).Prop = 'c2_contact' })
        'M08d bad Source'                        = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $C).Source = 'dns_cache' })
        'M08e bad Kind'                          = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $A).Kind = 'dns' })
        'M08f bad Per'                           = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $A).Per = 'machine' })
        'M08g Kind key missing'                  = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $C).Remove('Kind') })
        'M08h extra key Grade=E4'                = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $C).Grade = 'E4' })
        'M08i Source case HSTS'                  = @('inconsistent', { param($l) & $OnEdit $l; (Get-Q $l $C).Source = 'HSTS' })
        'M08j non-dictionary row with the code'  = @('inconsistent', { param($l) & $OnEdit $l; [void]$l.Add([pscustomobject]@{ Code = $C; Check = 'P1-03'; Prop = 'exposure'; Source = 'hsts'; Kind = 'hsts'; Per = 'alias'; State = 'implemented' }) })
        'M08k awaiting, bad Prop'                = @('inconsistent', { param($l) & $OffEdit $l; (Get-Q $l $A).Prop = 'exposure' })
        # S-2: unapproved HSTS rows (Source or Kind exactly 'hsts' with a non-candidate / missing Code)
        'S2-01 both implemented + ORG implemented'     = @('inconsistent', { param($l) & $OnEdit $l; & $orgRow $l 'implemented' })
        'S2-02 both implemented + ORG awaiting'        = @('inconsistent', { param($l) & $OnEdit $l; & $orgRow $l 'awaiting_real_data' })
        'S2-03 both implemented + ORG not_implemented' = @('inconsistent', { param($l) & $OnEdit $l; & $orgRow $l 'not_implemented' })
        'S2-04 both awaiting + ORG implemented'        = @('inconsistent', { param($l) & $OffEdit $l; & $orgRow $l 'implemented' })
        'S2-05 both awaiting + ORG awaiting'           = @('inconsistent', { param($l) & $OffEdit $l; & $orgRow $l 'awaiting_real_data' })
        'S2-06 both implemented + ORG as PSCustomObject' = @('inconsistent', { param($l) & $OnEdit $l; [void]$l.Add([pscustomobject]@{ Code = 'HSTS_INSIGHTJS_ORG'; Check = 'P1-03'; Prop = 'exposure'; Source = 'hsts'; Kind = 'hsts'; Per = 'alias'; State = 'implemented' }) })
        'S2-07 both implemented + Code key missing, Source=hsts' = @('inconsistent', { param($l) & $OnEdit $l; $q = Copy-Q (Get-Q $l $C); $q.Remove('Code'); $q.Kind = 'other'; [void]$l.Add($q) })
        'S2-08 both implemented + Code key missing, Kind=hsts'   = @('inconsistent', { param($l) & $OnEdit $l; $q = Copy-Q (Get-Q $l $C); $q.Remove('Code'); $q.Source = 'other'; [void]$l.Add($q) })
        'S2-09 both implemented + Code null, Source=hsts'        = @('inconsistent', { param($l) & $OnEdit $l; $q = Copy-Q (Get-Q $l $C); $q.Code = $null; [void]$l.Add($q) })
        'S2-10 both implemented + Code empty, Kind=hsts'         = @('inconsistent', { param($l) & $OnEdit $l; $q = Copy-Q (Get-Q $l $C); $q.Code = ''; $q.Source = 'other'; [void]$l.Add($q) })
        'S2-11 both implemented + PSCustomObject without Code, Source=hsts' = @('inconsistent', { param($l) & $OnEdit $l; [void]$l.Add([pscustomobject]@{ Check = 'P1-03'; Prop = 'exposure'; Source = 'hsts'; Kind = 'other'; Per = 'alias'; State = 'implemented' }) })
        'S2-12 both implemented + ORG with Source=hsts only'     = @('inconsistent', { param($l) & $OnEdit $l; & $orgRow $l 'implemented'; $l[$l.Count - 1].Kind = 'other' })
        'S2-13 both implemented + ORG with Kind=hsts only'       = @('inconsistent', { param($l) & $OnEdit $l; & $orgRow $l 'implemented'; $l[$l.Count - 1].Source = 'other' })
        'S2-14 both implemented + candidate code in lower case'  = @('inconsistent', { param($l) & $OnEdit $l; $q = Copy-Q (Get-Q $l $C); $q.Code = $C.ToLowerInvariant(); [void]$l.Add($q) })
        'S2-15 both implemented + extra non-HSTS row (control)'  = @('on', { param($l) & $OnEdit $l; $q = Copy-Q @($l | Where-Object { ($_.Source -cne 'hsts') -and ($_.Kind -cne 'hsts') })[0]; $q.Code = 'TEST_NON_HSTS_EXTRA'; [void]$l.Add($q) })
        'S2-16 both awaiting + extra non-HSTS row (control)'     = @('off', { param($l) & $OffEdit $l; $q = Copy-Q @($l | Where-Object { ($_.Source -cne 'hsts') -and ($_.Kind -cne 'hsts') })[0]; $q.Code = 'TEST_NON_HSTS_EXTRA'; [void]$l.Add($q) })
    }
    foreach ($id in $m.Keys) {
        $got = Get-Mode (New-Plan $m[$id][1])
        Check ('S2S-' + $id.Split(' ')[0]) ('Get-HstsConnectionMode: ' + $id.Substring($id.IndexOf(' ') + 1) + ' -> ' + $m[$id][0]) ($got -ceq $m[$id][0]) ('got ' + $got)
    }
    # pipeline effect of an inconsistent plan: D09 in Night2 was 'on' with complete transport_security
    $d09 = Invoke-Scenario 'pos' (New-Plan $m['M05 two com, analytics missing (D09)'][1])
    $d09n = Invoke-Scenario 'neg' (New-Plan $m['M05 two com, analytics missing (D09)'][1])
    Check 'S2S-M05p' 'D09 plan through the builder: mode inconsistent, every HSTS finding not evaluated (no error-finding side effect needed), transport_security unsupported/not_implemented (pos and neg)' (($d09.Mode -ceq 'inconsistent') -and (Test-NotEval $d09) -and (Test-NotEval $d09n) -and ((Get-Ts $d09) -ceq 'unsupported/not_implemented') -and ((Get-Ts $d09n) -ceq 'unsupported/not_implemented') -and (@(Get-HF $d09 | Where-Object { $_.coverage_reason -ceq 'parser_error' }).Count -eq 0)) ((Get-Ts $d09) + ' ' + ((Get-HF $d09 | ForEach-Object { $_.finding_code + ':' + $_.coverage_status + '/' + $_.coverage_reason }) -join ','))
    $bad8 = Invoke-Scenario 'neg' (New-Plan $m['M08h extra key Grade=E4'][1])
    Check 'S2S-M08p' 'redefined row (extra Grade) through the builder: inconsistent, transport_security unsupported/not_implemented' (($bad8.Mode -ceq 'inconsistent') -and ((Get-Ts $bad8) -ceq 'unsupported/not_implemented') -and (Test-NotEval $bad8)) (Get-Ts $bad8)

    # S-2: unapproved HSTS rows through the builder (formerly OBS: ORG-a/c/d were 'on' with complete transport_security).
    # Each must be inconsistent, never evaluate an HSTS finding, keep transport_security unsupported/not_implemented,
    # give the production X level, never X0 (also with the X0 template), never prove agent execution / exfiltration /
    # upload, and carry no IOC host string, case path or SID.
    $orgCases = [ordered]@{
        'ORG-a both implemented + ORG implemented' = $m['S2-01 both implemented + ORG implemented'][1]
        'ORG-b both awaiting + ORG implemented'    = $m['S2-04 both awaiting + ORG implemented'][1]
        'ORG-c both implemented + ORG awaiting'    = $m['S2-02 both implemented + ORG awaiting'][1]
        'ORG-d both implemented + ORG not_implemented' = $m['S2-03 both implemented + ORG not_implemented'][1]
        'ORG-e both implemented + ORG as PSCustomObject' = $m['S2-06 both implemented + ORG as PSCustomObject'][1]
        'ORG-f both implemented + Code null, Source=hsts' = $m['S2-09 both implemented + Code null, Source=hsts'][1]
    }
    $leakTok = @($script:TsFxIoc.com, $script:TsFxIoc.analytics, $caseDir, $script:FixSidCurrent, $script:FixSidOther1)
    $strong = @('observed', 'probable')
    foreach ($id in $orgCases.Keys) {
        foreach ($k in @('pos', 'neg')) {
            $r = Invoke-Scenario $k (New-Plan $orgCases[$id])
            $o = Invoke-A $r.In
            $x0 = Invoke-A (New-X0With $r)
            $prodLevel = (Invoke-A $prod[$k].In).exfiltration_level
            $txt = (Get-Json $r.In) + (Get-Json $r.Rep)
            $leak = @($leakTok | Where-Object { $txt.IndexOf([string]$_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
            $strongHit = @(foreach ($res in @($o, $x0)) { foreach ($p in @('agent_execution', 'exfiltration_content', 'upload_observed')) { if ($strong -ccontains (Get-P $res $p)) { $p } } })
            $ok = ($r.Mode -ceq 'inconsistent') -and (Test-NotEval $r) -and ((Get-Ts $r) -ceq 'unsupported/not_implemented') -and
                ($o.exfiltration_level -ceq $prodLevel) -and ($o.exfiltration_level -cne 'X0') -and ($x0.exfiltration_level -cne 'X0') -and
                ($strongHit.Count -eq 0) -and ($leak.Count -eq 0)
            Check ('S2S-S2-' + $id.Split(' ')[0] + '-' + $k) ($id.Substring($id.IndexOf(' ') + 1) + ' (' + $k + '): mode inconsistent, HSTS not evaluated, transport_security unsupported/not_implemented, explicit OFF X level, not X0 (builder and X0 template), no observed/probable agent / exfiltration / upload, no IOC host / path / SID') $ok ('mode=' + $r.Mode + ' ts=' + (Get-Ts $r) + ' level=' + $o.exfiltration_level + '/' + $prodLevel + ' x0t=' + $x0.exfiltration_level + ' strong=' + ($strongHit -join ',') + ' leak=' + $leak.Count)
        }
    }
    # S-2: a row without Code (dictionary / PSCustomObject) is inconsistent at the entry; later builder code reads the Code
    # member and stops with PropertyNotFoundException - the existing R01-A fail-closed contract (no new error code).
    foreach ($id in @('S2-07 both implemented + Code key missing, Source=hsts', 'S2-08 both implemented + Code key missing, Kind=hsts', 'S2-11 both implemented + PSCustomObject without Code, Source=hsts')) {
        $got = Get-Mode (New-Plan $m[$id][1]); $ex = ''
        try { [void](Invoke-Scenario 'neg' (New-Plan $m[$id][1])); $ex = 'none' } catch { $ex = $_.Exception.GetType().Name }
        Check ('S2S-' + $id.Split(' ')[0] + 'b') ('builder with ' + $id.Substring($id.IndexOf(' ') + 1) + ': mode inconsistent, builder stops with PropertyNotFoundException (R01-A fail-closed), state restored') (($got -ceq 'inconsistent') -and ($ex -ceq 'PropertyNotFoundException') -and (Test-Restored)) ('mode=' + $got + ' exception=' + $ex)
    }
    # not approved (exact-case rule): a non-candidate row with Source / Kind 'HSTS' (upper case) is not an 'hsts' row
    $upper = Get-Mode (New-Plan { param($l) & $OnEdit $l; & $orgRow $l 'implemented'; $l[$l.Count - 1].Source = 'HSTS'; $l[$l.Count - 1].Kind = 'HSTS' })
    Obs 'S2S-S2-O1' ('both implemented + ORG with Source/Kind HSTS (upper case): mode=' + $upper + ' (S-2 matches exactly ''hsts''; whether case variants must also block is not approved)')

    # ================================================================== X0 / XU safety
    $offX = Invoke-A $prod['neg'].In
    Check 'S2S-X01' 'explicit OFF builder (neg, every HSTS variant collected): not X0 (XU)' ($offX.exfiltration_level -ceq 'XU') ($offX.exfiltration_level + '/' + $offX.message_code)
    $wOff = Invoke-A (New-X0With $prod['neg']); $wC2 = Invoke-A (New-X0With $c2['neg:implemented'])
    Check 'S2S-X02' 'X0 template + builder HSTS part, OFF and OFF+Analysis.hsts=implemented: XU with BOTH CORE_SOURCE_NOT_EVALUATED and FINDING_SEARCH_NOT_EVALUATED (two layers again; Night2 C2 left only the finding layer)' (@(@($wOff, $wC2) | Where-Object { ($_.exfiltration_level -cne 'XU') -or ((Get-Fatal $_) -cnotcontains 'CORE_SOURCE_NOT_EVALUATED') -or ((Get-Fatal $_) -cnotcontains 'FINDING_SEARCH_NOT_EVALUATED') }).Count -eq 0) (($wOff.exfiltration_level + ':' + ((Get-Fatal $wOff) -join '+')) + ' / ' + ($wC2.exfiltration_level + ':' + ((Get-Fatal $wC2) -join '+')))
    $syn = New-X0Template
    $syn.findings = @($syn.findings) + @($prod['neg'].In.findings | Where-Object { $_.source_kind -ceq 'hsts' })
    $synO = Invoke-A $syn
    Check 'S2S-X03' 'Assess unchanged guard: core transport_security complete alone with unevaluated HSTS findings -> XU / FINDING_SEARCH_NOT_EVALUATED (not X0)' (($synO.exfiltration_level -ceq 'XU') -and ((Get-Fatal $synO) -ccontains 'FINDING_SEARCH_NOT_EVALUATED')) ($synO.exfiltration_level + ':' + ((Get-Fatal $synO) -join '+'))
    $wOn = Invoke-A (New-X0With $on['neg'])
    Check 'S2S-X04' 'ON, legitimate complete analysis with both IOCs absent: existing contract X0 / MSG_X0_NO_KNOWN_IOC kept; exposure / c2_contact not none_observed' (($wOn.exfiltration_level -ceq 'X0') -and ($wOn.message_code -ceq 'MSG_X0_NO_KNOWN_IOC') -and ((Get-P $wOn 'exposure') -cne 'none_observed') -and ((Get-P $wOn 'c2_contact') -cne 'none_observed')) ($wOn.exfiltration_level + '/' + $wOn.message_code + ' exp=' + (Get-P $wOn 'exposure') + ' c2=' + (Get-P $wOn 'c2_contact'))
    $allRuns = @(@($prod.Values) + @($inc.Values) + @($c2.Values) + @($on.Values) + @($c2i, $d09, $d09n, $bad8))
    Check 'S2S-X05' 'no HSTS finding is not_detected in any run (OFF, inconsistent, OFF+Analysis, ON)' (@($allRuns | ForEach-Object { Get-HF $_ } | Where-Object { $_.finding_status -ceq 'not_detected' }).Count -eq 0) ''
    Check 'S2S-X06' 'no not_applicable: transport_security, hsts findings and hsts source records never not_applicable in any run' (@($allRuns | Where-Object { ($_.In.scope.core_sources.transport_security.coverage_status -ceq 'not_applicable') -or (@(Get-HF $_ | Where-Object { $_.coverage_status -ceq 'not_applicable' }).Count -gt 0) -or (@(Get-HSrc $_ | Where-Object { $_.coverage_status -ceq 'not_applicable' }).Count -gt 0) }).Count -eq 0) ''
    $posO = Invoke-A $on['pos'].In; $posW = Invoke-A (New-X0With $on['pos'])
    $hfPos = @(Get-HF $on['pos'] | Where-Object { $_.finding_status -ceq 'detected' })
    Check 'S2S-X07' 'ON, both IOCs present: HSTS detected only E2 / suspected; agent_execution, exfiltration_content, upload_observed not observed / probable; c2_contact at most suspected; no X2-X4 (builder and X0 template)' (($hfPos.Count -gt 0) -and (@($hfPos | Where-Object { ($_.evidence_grade -cne 'E2') -or ($_.proposition_status -cne 'suspected') }).Count -eq 0) -and @(@($posO, $posW) | Where-Object { ($Strong -ccontains (Get-P $_ 'agent_execution')) -or ($Strong -ccontains (Get-P $_ 'exfiltration_content')) -or ($Strong -ccontains (Get-P $_ 'upload_observed')) -or ($Strong -ccontains (Get-P $_ 'c2_contact')) -or (@('X2', 'X3', 'X4') -ccontains $_.exfiltration_level) }).Count -eq 0 -and ($posW.exfiltration_level -ceq 'XU') -and ($posW.assessment_reason -ceq 'suspicious_unresolved')) ('builder=' + $posO.exfiltration_level + ' x0t=' + $posW.exfiltration_level + '/' + $posW.assessment_reason + ' ae=' + (Get-P $posW 'agent_execution') + ' c2=' + (Get-P $posW 'c2_contact'))
    $nsW = Invoke-A (New-X0With $on['nostruct'])
    $fPos = @(Get-HF $on['pos'] | ForEach-Object { $_.finding_status } | Sort-Object -Unique); $fNeg = @(Get-HF $on['neg'] | ForEach-Object { $_.finding_status + '/' + $_.coverage_status } | Sort-Object -Unique); $fNs = @(Get-HF $on['nostruct'] | ForEach-Object { $_.finding_status + '/' + $_.coverage_status } | Sort-Object -Unique)
    Check 'S2S-X08' 'ON: detected / not found / not analysable stay distinct - pos detected; neg indeterminate complete (never not_detected); nostruct indeterminate not complete and X0 template -> XU coverage_insufficient' ((($fPos -join ',') -ceq 'detected') -and (($fNeg -join ',') -ceq 'indeterminate/complete') -and (@($fNs | Where-Object { $_ -like 'indeterminate/complete' -or $_ -notlike 'indeterminate/*' }).Count -eq 0) -and ($nsW.exfiltration_level -ceq 'XU') -and ($nsW.assessment_reason -ceq 'coverage_insufficient')) (($fPos -join ',') + ' | ' + ($fNeg -join ',') + ' | ' + ($fNs -join ',') + ' | ' + $nsW.exfiltration_level + '/' + $nsW.assessment_reason)

    # ================================================================== G-S2-ON: production connection + guards (T1-T4, T6, T7)
    # Expected values come from the S2 state table (ST-01..ST-23, S2R StateTable) and the Assess contract; T5 (strong
    # positive of another source kept) is in Test-B0Parser (launcher fixture), T8 is the whole regression suite.
    $prodOn = [ordered]@{}; foreach ($k in @('neg', 'pos', 'nostruct', 'std', 'negblk', 'noext', 'nonc', 'com', 'ana', 'one')) { $prodOn[$k] = Invoke-Scenario $k }
    $onX = [ordered]@{}; foreach ($k in @('nonc', 'com', 'ana', 'one')) { $onX[$k] = Invoke-Scenario $k (New-Plan $OnEdit) }
    $pd = @(@('neg', 'pos', 'nostruct', 'std', 'negblk', 'noext') | Where-Object { ((Get-Json $prodOn[$_].In) -cne (Get-Json $on[$_].In)) -or ((Get-Json $prodOn[$_].Rep) -cne (Get-Json $on[$_].Rep)) })
    $pd += @(@('nonc', 'com', 'ana', 'one') | Where-Object { ((Get-Json $prodOn[$_].In) -cne (Get-Json $onX[$_].In)) -or ((Get-Json $prodOn[$_].Rep) -cne (Get-Json $onX[$_].Rep)) })
    $pst = @(Get-NikkeB0CheckPlan | Where-Object { @($C, $A) -ccontains $_.Code } | ForEach-Object { $_.Code + '=' + $_.State }) -join ','
    $pm = @($prodOn.Keys | Where-Object { $prodOn[$_].Mode -cne 'on' })
    $pver = @($prodOn.Values | ForEach-Object { [string]$_.Rep.parser_version } | Sort-Object -Unique) -join ','
    Check 'S2S-ON-01' 'production (G-S2-ON): both HSTS rows implemented, mode on in every case, parser_version 0.1.10-q1; Assess input and parser report byte-identical to the explicit ON run; static Analysis.hsts unchanged (never read)' (($pst -ceq ($C + '=implemented,' + $A + '=implemented')) -and ($pm.Count -eq 0) -and ($pver -ceq '0.1.10-q1') -and ($pd.Count -eq 0) -and ($staticHsts -ceq 'not_implemented')) ($pst + ' notOn=' + ($pm -join ',') + ' ver=' + $pver + ' diff=' + ($pd -join ','))

    # T1: the production builder never reaches X0 while other core sources are not implemented
    $t1 = [ordered]@{}; foreach ($k in $prodOn.Keys) { $t1[$k] = Invoke-A $prodOn[$k].In }
    $t1x0 = @($t1.Keys | Where-Object { $t1[$_].exfiltration_level -ceq 'X0' })
    Check 'S2S-ON-T1' 'T1 production builder, HSTS on (every case): never X0; neg (HSTS complete, no IOC) -> XU / coverage_insufficient with CORE_SOURCE_NOT_EVALUATED (other core sources not implemented)' (($t1x0.Count -eq 0) -and ($t1['neg'].exfiltration_level -ceq 'XU') -and ($t1['neg'].assessment_reason -ceq 'coverage_insufficient') -and ((Get-Fatal $t1['neg']) -ccontains 'CORE_SOURCE_NOT_EVALUATED')) (($t1.Keys | ForEach-Object { $_ + '=' + $t1[$_].exfiltration_level + '/' + $t1[$_].assessment_reason }) -join ',')

    # T2: ST-13B - IOC bytes only through non-canonical keys never give X0, also with every other core source complete
    $nc = $prodOn['nonc']; $ncH = @(Get-HF $nc); $ncW = Invoke-A (New-X0With $nc)
    $ncBad = @($ncH | Where-Object { ($_.finding_status -cne 'indeterminate') -or ($_.coverage_status -cne 'partial') -or ($_.coverage_reason -cne 'format_unparsed') -or ($null -ne $_.evidence_grade) })
    Check 'S2S-ON-T2' 'T2 ST-13B (com and analytics only as non-canonical keys, every variant): HSTS findings indeterminate / partial / format_unparsed without grade; transport_security partial/format_unparsed; X0 template (every other core source complete) -> XU / coverage_insufficient with FINDING_SEARCH_PARTIAL_FATAL, never X0' (($ncH.Count -gt 0) -and ($ncBad.Count -eq 0) -and ((Get-Ts $nc) -ceq 'partial/format_unparsed') -and ($ncW.exfiltration_level -ceq 'XU') -and ($ncW.assessment_reason -ceq 'coverage_insufficient') -and ((Get-Fatal $ncW) -ccontains 'FINDING_SEARCH_PARTIAL_FATAL')) ('ts=' + (Get-Ts $nc) + ' f=' + ((@($ncH | ForEach-Object { $_.finding_status + '/' + $_.coverage_status + '/' + $_.coverage_reason }) | Sort-Object -Unique) -join ',') + ' x0t=' + $ncW.exfiltration_level + '/' + $ncW.assessment_reason + ':' + ((Get-Fatal $ncW) -join '+'))
    # T2 control: the only X0 path is a legitimate complete canonical negative with every other precondition met
    $t2c = Invoke-A (New-X0With $prodOn['neg'])
    Check 'S2S-ON-T2c' 'T2 control: production ON, complete canonical negative (neg) in the X0 template -> X0 / MSG_X0_NO_KNOWN_IOC; exposure / c2_contact not none_observed' (($t2c.exfiltration_level -ceq 'X0') -and ($t2c.message_code -ceq 'MSG_X0_NO_KNOWN_IOC') -and ((Get-P $t2c 'exposure') -cne 'none_observed') -and ((Get-P $t2c 'c2_contact') -cne 'none_observed')) ($t2c.exfiltration_level + '/' + $t2c.message_code)

    # T3 / T4 / T7: HSTS E2 alone (com only ST-06, analytics only ST-07, both ST-08) never reaches X1+ and never establishes
    # C2 success, agent execution or exfiltration (ST-17 / ST-21)
    $t3Exp = [ordered]@{ com = @('X0', 'MSG_X0_PHASE1_CONTACT'); ana = @('XU', 'suspicious_unresolved'); pos = @('XU', 'suspicious_unresolved') }
    $t3Bad = @(); $t3Det = @()
    foreach ($k in $t3Exp.Keys) {
        $b = Invoke-A $prodOn[$k].In; $w = Invoke-A (New-X0With $prodOn[$k])
        $det = @(Get-HF $prodOn[$k] | Where-Object { $_.finding_status -ceq 'detected' })
        if (($det.Count -eq 0) -or (@($det | Where-Object { ($_.evidence_grade -cne 'E2') -or ($_.proposition_status -cne 'suspected') }).Count -gt 0)) { $t3Bad += ($k + ':grade') }
        foreach ($res in @($b, $w)) {
            if (@('X1', 'X2', 'X3', 'X4') -ccontains $res.exfiltration_level) { $t3Bad += ($k + ':level_' + $res.exfiltration_level) }
            foreach ($p in @('c2_contact', 'agent_execution', 'agent_stage_reached', 'exfiltration_content', 'upload_observed', 'collection')) { if ($Strong -ccontains (Get-P $res $p)) { $t3Bad += ($k + ':' + $p) } }
        }
        if ($b.exfiltration_level -cne 'XU') { $t3Bad += ($k + ':builder_' + $b.exfiltration_level) }
        $wr = $(if ($t3Exp[$k][0] -ceq 'X0') { $w.message_code } else { $w.assessment_reason })
        if (($w.exfiltration_level -cne $t3Exp[$k][0]) -or ($wr -cne $t3Exp[$k][1])) { $t3Bad += ($k + ':x0t_' + $w.exfiltration_level + '/' + $wr) }
        $t3Det += ($k + ' builder=' + $b.exfiltration_level + '/' + $b.assessment_reason + ' x0t=' + $w.exfiltration_level + '/' + $wr)
    }
    Check 'S2S-ON-T3' 'T3 / T4 / T7 HSTS E2 alone (com only, analytics only, both): detected only E2 / suspected; never X1-X4; c2_contact / agent execution / stage / exfiltration / upload / collection never observed or probable; production builder XU; X0 template com -> X0 / MSG_X0_PHASE1_CONTACT (ST-06), analytics or both -> XU / suspicious_unresolved (ST-07 / ST-08)' ($t3Bad.Count -eq 0) ((@($t3Bad) + @($t3Det)) -join ' | ')

    # T6: OI-1 plan A - an unobserved variant is never complete / not_applicable
    $o1 = $prodOn['one']; $o1W = Invoke-A (New-X0With $o1)
    Check 'S2S-ON-T6' 'T6 OI-1 plan A (one variant collected, two never observed): transport_security not complete / not_applicable (G3 worst case), no HSTS finding or hsts source record not_applicable, X0 template -> XU (not X0)' ((@('complete', 'not_applicable') -cnotcontains $o1.In.scope.core_sources.transport_security.coverage_status) -and (@(Get-HF $o1 | Where-Object { $_.coverage_status -ceq 'not_applicable' }).Count -eq 0) -and (@(Get-HSrc $o1 | Where-Object { $_.coverage_status -ceq 'not_applicable' }).Count -eq 0) -and ($o1W.exfiltration_level -ceq 'XU')) ('ts=' + (Get-Ts $o1) + ' x0t=' + $o1W.exfiltration_level + '/' + $o1W.assessment_reason)
    $pAll = @(@($prodOn.Values) + @($onX.Values))
    Check 'S2S-ON-X05' 'production ON runs: no HSTS finding not_detected and nothing not_applicable (transport_security, findings, hsts source records)' (@($pAll | Where-Object { (@(Get-HF $_ | Where-Object { ($_.finding_status -ceq 'not_detected') -or ($_.coverage_status -ceq 'not_applicable') }).Count -gt 0) -or ($_.In.scope.core_sources.transport_security.coverage_status -ceq 'not_applicable') -or (@(Get-HSrc $_ | Where-Object { $_.coverage_status -ceq 'not_applicable' }).Count -gt 0) }).Count -eq 0) ''
}
finally {
    Restore-All
    if (-not $KeepCases) { try { [IO.Directory]::Delete($caseDir, $true) } catch { Write-Output ('NOTE    case folder not removed: ' + $_.Exception.Message) } }
}
Check 'S2S-RESTORE' 'module check plan and analysis restored after every scenario and at the end' ($script:AllRestored -and (Test-Restored)) ''
Write-Output ('S2-SAFE: PASS={0} FAIL={1}' -f $script:Pass, $script:Fail)
if ($script:Fail -gt 0) { exit 1 }
exit 0
