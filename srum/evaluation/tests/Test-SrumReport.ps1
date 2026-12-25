#Requires -Version 5.1
<#
  SRE-4 synthetic tests for srum/evaluation/NIKKE-SrumReport.psm1 (pure Japanese report, contract sre6-0.6; I/O sre6-0.7 with CR-1 and the recovery facts of PM-SRE-RECOVERY-002).
  SYNTHETIC ONLY, in memory. SRE-3-R1 (R11): every normal-case input is CONSISTENT: the evaluation is computed by the
  real evaluator from the SAME evaluator input that the adapter-like result carries (New-IoLike), and the adapter
  diagnostics are derived from that input. Inputs with a deliberate contradiction are the refusal cases (marked "bad").
  Synthetic-only values (confirmed UTC, path_verified, case_link verified, ...) appear only in results marked synthetic
  (assess / attribution source synthetic_test), which the report prints with the synthetic-test banner.
  The SIDs are synthetic. The end-to-end check through the real I/O layer is IO34 in Test-SrumIo.ps1 (an internal development test, not in the public set).
  Run (64-bit Windows PowerShell 5.1, standard user):
    powershell.exe -NoProfile -File .\srum\evaluation\tests\Test-SrumReport.ps1
    ... -ExampleDir <folder>   also writes the 4 synthetic report examples (normal / partial parse / not evaluable /
                               I/O failure) as UTF-8 text files into that folder (review material only)
#>
param([string]$ExampleDir = '')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
Import-Module (Join-Path $root 'NIKKE-SrumEvaluation.psm1') -Force
Import-Module (Join-Path $root 'NIKKE-SrumAdapter.psm1') -Force
Import-Module (Join-Path $root 'NIKKE-SrumReport.psm1') -Force
$rpmod = Get-Module NIKKE-SrumReport

$script:Pass = 0; $script:Fail = 0
function Check([string]$Name, [bool]$Cond) {
    if ($Cond) { $script:Pass++; Write-Host ("PASS  " + $Name) } else { $script:Fail++; Write-Host ("FAIL  " + $Name) -ForegroundColor Red }
}

$SID1 = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
# R25o: an input object whose field lookup throws an exception carrying input-like text (synthetic)
class SrpThrowingDict : System.Collections.Hashtable { [bool] Contains([object]$Key) { throw 'C:\Users\alice\secret' } }
# ---------------------------------------------------------------- builders (evaluator input)
function New-In {
    return @{
        contract = 'nikke-srum-eval-input/sre2-0.5'
        focus = @{ start_utc = '2026-10-01T00:00:00Z'; end_utc = '2026-10-02T00:00:00Z' }
        case_link = 'verified'; srum_time_basis = 'utc_confirmed'
        completeness = @{ preservation = 'complete'; db_read = 'parsed'; attribution = 'complete'; focus_coverage = 'covered'; finding_match = 'available' }
        apps = [System.Collections.ArrayList]@(
            @{ app_ref = 'APP_01'; nikke_relation = 'path_verified' }, @{ app_ref = 'APP_02'; nikke_relation = 'name_only' },
            @{ app_ref = 'APP_03'; nikke_relation = 'name_only' }, @{ app_ref = 'APP_04'; nikke_relation = 'unverified_candidate' },
            @{ app_ref = 'APP_05'; nikke_relation = 'unknown' })
        records = [System.Collections.ArrayList]::new(); findings = [System.Collections.ArrayList]::new()
    }
}
function Rec([string]$Id, [string]$S, [string]$E, $App, $Acc, $Sent, $Recv) {
    return @{ record_id = $Id; interval_start_utc = $S; interval_end_utc = $E
        app_ref = $App; app_attribution = $(if ($null -eq $App) { 'unresolved' } else { 'resolved' })
        account_ref = $Acc; account_attribution = $(if ($null -eq $Acc) { 'unresolved' } else { 'resolved' })
        bytes_sent = $Sent; bytes_recvd = $Recv }
}
function Fnd([string]$Id, [string]$Code, $Grade, [string]$PS, [string]$TB, $T, $Acc, $App, [string]$Integ = 'verified') {
    return @{ finding_id = $Id; finding_code = $Code; finding_status = 'detected'; evidence_grade = $Grade; proposition_status = $PS
        time_basis = $TB; observed_time_utc = $T
        account_ref = $Acc; account_attribution = $(if ($null -eq $Acc) { 'unresolved' } else { 'resolved' })
        app_ref = $App; app_attribution = $(if ($null -eq $App) { 'unresolved' } else { 'resolved' }); evidence_integrity = $Integ }
}
function New-AlignedIn {
    $in = New-In
    [void]$in.records.Add((Rec 'SR_0001' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_01' 'ACC_01' 5000 100))
    [void]$in.findings.Add((Fnd 'FD_0001' 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null $null $null))
    [void]$in.findings.Add((Fnd 'FD_0002' 'K2F_BCREDS_VERIFIED_TEMP' 'E3' 'probable' 'event_utc' '2026-10-01T10:20:00Z' 'ACC_01' 'APP_01'))
    return $in
}
function New-ProdIn {
    # values the ordinary I/O path can produce: UTC unconfirmed, no path_verified, case link not verified, coverage not
    # covered, Assess of unverified origin (findings read as unverified, match partial at best)
    $in = New-In; $in.case_link = 'unconfirmed'; $in.srum_time_basis = 'utc_unconfirmed'
    $in.completeness = @{ preservation = 'partial'; db_read = 'parsed'; attribution = 'partial'; focus_coverage = 'gap_in_records'; finding_match = 'partial' }
    $in.apps = [System.Collections.ArrayList]@(@{ app_ref = 'APP_01'; nikke_relation = 'name_only' }, @{ app_ref = 'APP_02'; nikke_relation = 'name_only' },
        @{ app_ref = 'APP_03'; nikke_relation = 'unverified_candidate' }, @{ app_ref = 'APP_04'; nikke_relation = 'unknown' })
    [void]$in.records.Add((Rec 'SR_0001' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_01' 'ACC_01' 300 20))
    [void]$in.records.Add((Rec 'SR_0002' '2026-09-30T23:30:00Z' '2026-10-01T00:30:00Z' 'APP_01' 'ACC_01' 40 0))
    [void]$in.records.Add((Rec 'SR_0003' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_02' 'ACC_01' $null 3))
    [void]$in.records.Add((Rec 'SR_0004' '2026-10-01T12:00:00Z' '2026-10-01T13:00:00Z' 'APP_03' 'ACC_01' 0 0))
    [void]$in.records.Add((Rec 'SR_0005' '2026-10-01T12:00:00Z' '2026-10-01T13:00:00Z' $null 'ACC_01' 9 1))
    [void]$in.records.Add((Rec 'SR_0006' '2026-09-20T12:00:00Z' '2026-09-20T13:00:00Z' 'APP_04' 'ACC_01' 77 7))
    [void]$in.findings.Add((Fnd 'FD_0001' 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null $null $null 'unverified'))
    return $in
}
# ---------------------------------------------------------------- adapter-like result derived from THAT input (R11 consistency)
function New-AdLike($In, [hashtable]$O) {
    $apps = @($In.apps); $recs = @($In.records); $fnd = @($In.findings)
    $rel = [ordered]@{ path_verified = 0; name_only = 0; unverified_candidate = 0; unrelated = 0; unknown = 0 }; foreach ($a in $apps) { $rel[$a.nikke_relation]++ }
    $ns = 'fixed_list'; if ($O.ContainsKey('NamesSource')) { $ns = $O.NamesSource }
    $cls = @{}; if ($O.ContainsKey('Classes')) { $cls = $O.Classes }
    $nc = [System.Collections.Generic.List[object]]::new(); $cc = [ordered]@{ launcher_main = 0; related_component = 0; synthetic_test_name = 0 }
    foreach ($a in $apps) {
        if ($a.nikke_relation -cne 'name_only') { continue }
        $cv = $(if ($ns -ceq 'synthetic_test') { 'synthetic_test_name' } else { 'launcher_main' }); if ($cls.ContainsKey($a.app_ref)) { $cv = $cls[$a.app_ref] }
        $nc.Add([pscustomobject][ordered]@{ app_ref = $a.app_ref; name_class = $cv }); $cc[$cv]++
    }
    $as = 'synthetic_test'; if ($O.ContainsKey('AssessSource')) { $as = $O.AssessSource }
    $pv = @($apps | Where-Object { $_.nikke_relation -ceq 'path_verified' }).Count -gt 0
    $ats = $(if ($pv) { 'synthetic_test' } else { 'none' }); if ($O.ContainsKey('AttrSource')) { $ats = $O.AttrSource }
    $pr = @(); if ($O.ContainsKey('PresReasons')) { $pr = @($O.PresReasons) }
    $accs = @{}; foreach ($r in $recs) { if ($null -ne $r.account_ref) { $accs[$r.account_ref] = 1 } }
    $diag = [pscustomobject][ordered]@{
        rows = $recs.Count; unresolved_rows = @($recs | Where-Object { ($null -eq $_.app_ref) -or ($null -eq $_.account_ref) }).Count; apps = $apps.Count; accounts = $accs.Count
        app_relations = [pscustomobject]$rel; findings = $fnd.Count; findings_account_linked = @($fnd | Where-Object { $null -ne $_.account_ref }).Count
        launcher_names_source = $ns; launcher_names_used = $(if ($ns -ceq 'fixed_list') { 5 } else { 1 })
        name_only_classes = @($nc.ToArray()); name_class_counts = [pscustomobject]$cc
        preservation_reasons = @($pr); srum_time_basis = $In.srum_time_basis
        assess_source = $as; findings_integrity_read_as_unverified = $(if ($as -ceq 'unverified_in_memory') { $fnd.Count } else { 0 })
        attribution_evidence_source = $ats; attribution_reasons = [pscustomobject]@{}; attribution_events_unbound = 0
        pending = @('path_verified_production_source_pending', 'case_link_verified_not_produced', 'account_link_source_pending', 'assess_core_binding_pending')
    }
    return [pscustomobject][ordered]@{ contract = 'nikke-sre-adapter-result/sre3-0.4'; adapter_version = '0.4.0-sre3'; ok = $true; errors = @(); errors_total = 0; errors_truncated = $false; input = $In; diagnostics = $diag }
}
function Ev($In) { $o = Invoke-SrumEvaluation -InputObject $In; if (-not $o.validation.ok) { throw ('test evaluator input invalid: ' + (($o.validation.errors | ForEach-Object { $_.code }) -join ',')) }; return $o }
function New-IoLike($In, [hashtable]$O = @{}) {
    # I/O-result shape with the adapter-like result and the REAL evaluation of the same input
    # SRE-3-R2 (R17): SRUM A state / read scope, notes and the external record follow what the I/O layer would produce
    # for this input (Resolve-SraDbRead / New-SioSourceState / Invoke-SioCore); a test that wants a contradiction sets
    # it explicitly (bad case)
    $ad = New-AdLike $In $O; $ev = Ev $In
    $dbMap = @{ parsed = @('parsed', 'all_readable_rows'); partially_parsed = @('partially_parsed', 'some_rows_unreadable_or_unknown'); parse_failed = @('parse_failed', 'not_read'); unsupported = @('unsupported_format', 'not_read') }
    $db = $In.completeness.db_read; $ss = $null
    if ($db -cne 'not_evaluated') {
        $pu = $dbMap[$db]; if ($O.ContainsKey('Parse')) { $pu = @($O.Parse, $O.Usage) }
        $ss = [pscustomobject][ordered]@{ srum_a = [pscustomobject][ordered]@{ parse_status = $pu[0]; ese_state = $(if ($O.ContainsKey('Ese')) { $O.Ese } else { 'clean' }) }; sre_scope = [pscustomobject][ordered]@{ usage_read = $pu[1] } }
    }
    $rm = 'normal'; if ($O.ContainsKey('RunMode')) { $rm = $O.RunMode }
    # SRE-4: CR-1 state / binding / coverage decision as the I/O layer (Invoke-SioCore) produces them. Default: no record
    # (producer unknown). $O.Cr1 = @{ Binding; FocusSame; RecTol; RecCov; RecExt; DerivedTol; Decision; Notes } -> a valid record.
    $c1 = $null; if ($O.ContainsKey('Cr1')) { $c1 = $O.Cr1 }
    $cfg = { param($k, $d) if (($null -ne $c1) -and $c1.ContainsKey($k)) { return $c1[$k] }; return $d }
    $fc = $In.completeness.focus_coverage
    $notes = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $ss) {
        if ($null -eq $c1) { $notes.Add('PRESERVATION_BINDING_NOT_AVAILABLE'); $notes.Add('CR1_RECORD_ABSENT_PRODUCER_UNKNOWN') }
        else {
            $notes.Add('CR1_RECORD_VALID_OUTPUTS_MATCHED')
            switch ((& $cfg 'Binding' 'not_confirmed')) { 'confirmed' { $notes.Add('PRESERVATION_BINDING_CONFIRMED') } 'mismatch' { $notes.Add('PRESERVATION_BINDING_MISMATCH') } default { $notes.Add('PRESERVATION_BINDING_NOT_CONFIRMED') } }
            foreach ($n in @((& $cfg 'Notes' @()))) { $notes.Add($n) }
        }
    }
    if ($null -ne $ss) {
        if (@('parse_failed', 'unsupported_format', 'unsupported_environment') -ccontains $ss.srum_a.parse_status) { $dec = 'db_not_read' }
        elseif (($null -ne $c1) -and ((& $cfg 'Binding' 'not_confirmed') -ceq 'mismatch')) { $dec = (& $cfg 'Decision' 'preservation_mismatch') }   # R1 (R02)
        elseif ($null -ne $c1) { $dec = (& $cfg 'Decision' 'cr1_and_csv_agree_not_covered') }
        elseif ($fc -ceq 'not_evaluated') { $dec = 'no_record_covered_not_confirmed' } else { $dec = 'no_record_derived_passed' }
    } else { $dec = 'no_analysis' }
    if ($O.ContainsKey('CovDecision')) { $dec = $O.CovDecision }
    $covNote = @{ no_record_covered_not_confirmed = 'FOCUS_COVERED_NOT_CONFIRMED'; adopted_cr1_covered = 'FOCUS_COVERED_CR1_CONDITIONS_MET'; tolerance_mismatch = 'CR1_TOLERANCE_MISMATCH'
        tolerance_not_reconstructed = 'CR1_TOLERANCE_NOT_RECONSTRUCTED'; contradicts_csv = 'CR1_COVERAGE_CONTRADICTS_CSV'; focus_differs_covered_not_used = 'CR1_FOCUS_DIFFERS'; focus_differs_derived_passed = 'CR1_FOCUS_DIFFERS'
        preservation_mismatch = 'CR1_COVERAGE_NOT_USED_PRESERVATION_MISMATCH' }
    if ($covNote.ContainsKey($dec)) { $notes.Add($covNote[$dec]) }
    if ($null -ne $ss) {
        $notes.Add('PARSER_RUN_STATE_UNCONFIRMED'); $notes.Add('L07_RECORD_ABSENT'); $notes.Add('SRUM_UTC_READING_UNCONFIRMED')
        if ($null -ne $c1) { $notes.Add('ROW_CONTENT_MATCHES_CR1_RECORD') } else { $notes.Add('ROW_CONTENT_NOT_HASH_ANCHORED') }
    } else { $notes.Add('SRUM_ANALYSIS_NOT_GIVEN') }
    switch ($ad.diagnostics.assess_source) { 'unverified_in_memory' { $notes.Add('ASSESS_CASE_BINDING_NOT_AVAILABLE'); $notes.Add('ASSESS_SOURCE_UNVERIFIED') } 'none' { $notes.Add('ASSESS_RESULT_NOT_GIVEN') } }
    $notes.Add('SRUMB_NOT_PROVIDED'); $notes.Add('LAUNCHER_NAME_LIST_FIXED')
    # SRE-6: recovery facts (old contract shape by default; $O.Rcv / $O.Gate / $O.RcvNotes set another shape explicitly)
    $rcv = $null; $gate = $null
    if ($null -ne $ss) {
        $rcv = [pscustomobject][ordered]@{ status = $(if ($ss.srum_a.ese_state -ceq 'clean') { 'not_required' } else { 'not_recorded' }); method = $null; original_db_state = $null; recovered_db_state = $null; log_set_check = $null; preserved_source_recheck = $null }
        $gate = [pscustomobject][ordered]@{ decision = 'not_applicable'; reasons = @() }
        if ($O.ContainsKey('Rcv')) { $rcv = $O.Rcv }; if ($O.ContainsKey('Gate')) { $gate = $O.Gate }
        if ($ss.srum_a.ese_state -cne 'clean') { $notes.Add('SRUM_DB_ORIGINAL_NOT_CLEAN') }
        if ($O.ContainsKey('RcvNotes')) { foreach ($n in @($O.RcvNotes)) { $notes.Add($n) } }
    }
    if (@($ad.diagnostics.preservation_reasons) -ccontains 'INTEGRITY_MISMATCH_CONFIRMED') { $notes.Add('PRESERVATION_INTEGRITY_FAILED') }
    $prod = 'no_analysis_output'; if ($null -ne $ss) { $prod = $(if ($null -eq $c1) { 'producer_unknown_no_record' } else { 'cr1_record_valid' }) }
    $bnd = 'not_available'; if ($null -ne $c1) { $bnd = (& $cfg 'Binding' 'not_confirmed') }
    # SRE-4-R1 (R01): working-copy identification as Get-SioBinding gives it (confirmed -> matched; others -> not_checked)
    $wcd = 'not_available'; if ($null -ne $c1) { $wcd = (& $cfg 'Wc' $(if ($bnd -ceq 'confirmed') { 'matched' } else { 'not_checked' })) }
    $cr1 = [pscustomobject][ordered]@{ producer_state = $prod; record_contract = $null; outputs_check = 'not_available'; record_focus_matches_request = $null; record_tolerance_minutes = $null
        record_focus_coverage = $null; record_external_record_status = $null; record_preserved_set_complete = $null; binding = $bnd; working_copy_check = $wcd; parser_run_state = 'unconfirmed'; utc_reading_confirmed = $false }
    if ($null -ne $c1) {
        $cr1.record_contract = (& $cfg 'RecContract' 'nikke_srum_analysis_record_v1'); $cr1.outputs_check = 'all_six_matched'; $cr1.record_focus_matches_request = (& $cfg 'FocusSame' $true)
        $cr1.record_tolerance_minutes = (& $cfg 'RecTol' 60); $cr1.record_focus_coverage = (& $cfg 'RecCov' $fc); $cr1.record_external_record_status = (& $cfg 'RecExt' 'match')
        $cr1.record_preserved_set_complete = $true
    }
    $pass = $fc; if (@('db_not_read', 'no_analysis', 'no_record_covered_not_confirmed', 'tolerance_mismatch', 'tolerance_not_reconstructed', 'contradicts_csv', 'focus_differs_covered_not_used', 'preservation_mismatch') -ccontains $dec) { $pass = 'not_evaluated' }
    $dtol = $null; if ($null -ne $ss) { $dtol = 60 }; if ($null -ne $c1) { $dtol = (& $cfg 'DerivedTol' 60) }
    # SRE-4-R1 (R02): the SRE-derived state behind each decision (Get-SioCoverageDecision)
    $der = $fc
    if (@('db_not_read', 'no_analysis') -ccontains $dec) { $der = 'not_evaluated' }
    elseif (@('no_record_covered_not_confirmed', 'tolerance_not_reconstructed', 'focus_differs_covered_not_used') -ccontains $dec) { $der = 'covered' }
    elseif (@('contradicts_csv', 'tolerance_mismatch', 'preservation_mismatch') -ccontains $dec) { $der = (& $cfg 'Derived' 'covered') }
    $covObj = [pscustomobject][ordered]@{ basis = 'derived_from_csv_intervals'; derived_tolerance_minutes = $dtol; derived_status = $der; passed_to_adapter = $pass; cr1_decision = $dec }
    return [pscustomobject][ordered]@{
        contract = 'nikke-sre-io-result/sre6-0.7'; io_version = '0.7.0-sre6'; privacy = 'private_local_only'; run_mode = $rm
        ok = $true; errors = @(); errors_total = 0; errors_truncated = $false; route = 'existing_copy'
        source_state = $ss
        integrity = [pscustomobject][ordered]@{ recheck_performed = $true; external_record = 'present'; index_matches_record = $true; binding_to_analysis = $bnd
            preservation = $In.completeness.preservation; preservation_reasons = @($ad.diagnostics.preservation_reasons) }
        coverage = $covObj; cr1 = $cr1; l07 = [pscustomobject][ordered]@{ record_state = $(if ($null -ne $ss) { 'absent' } else { 'no_analysis' }); observation = 'none'; record_sha256 = $null; planned_exit_code = $null; import_status = $null; import_exit_code = $null; import_external_record = $null; parser_status = $null; parse_status = $null; preserved_set_complete = $null; work_area = $null; result_text_state = $null }; srumb = [pscustomobject][ordered]@{ provided = $false; state = $null; acquisition_status = $null; record_protection = $null; effect = 'not_provided' }; recovery = $rcv; recovery_gate = $gate; inputs = @(); notes = @($notes.ToArray()); adapter = $ad; evaluation = $ev
    }
}
function New-IoFail([object[]]$Codes, [string]$Mode = 'normal') {
    return [pscustomobject][ordered]@{ contract = 'nikke-sre-io-result/sre6-0.7'; io_version = '0.7.0-sre6'; privacy = 'private_local_only'; run_mode = $Mode; ok = $false
        errors = @($Codes | ForEach-Object { [pscustomobject]@{ code = $_; stage = 'request'; index = -1 } }); errors_total = $Codes.Count; errors_truncated = $false
        route = $null; source_state = $null; integrity = $null; coverage = $null; cr1 = $null; l07 = $null; srumb = $null; recovery = $null; recovery_gate = $null; inputs = $null; notes = $null; adapter = $null; evaluation = $null }
}
function MkRep($Io) { return (New-SreReport -IoResult $Io) }
function Has($R, [string]$S) { return ($R.ok -and ($null -ne $R.text) -and $R.text.Contains($S)) }
function RErr($R, [string]$Code) { return ((-not $R.ok) -and ($null -eq $R.text) -and ((@($R.errors) -join ',') -ceq $Code)) }
function Section($R, [string]$Head, [string]$Next) { if ($null -eq $R.text) { return '' }; $t = $R.text; $i = $t.IndexOf($Head); if ($i -lt 0) { return '' }; $j = $t.IndexOf($Next, $i + $Head.Length); if ($j -lt 0) { $j = $t.Length }; return $t.Substring($i, $j - $i) }
function CatOf($Ev, [string]$Id) { return @($Ev.categories | Where-Object { $_.id -ceq $Id })[0] }
$cls = @{ APP_02 = 'launcher_main'; APP_03 = 'related_component' }
$cat = Get-SreMessageCatalog

Write-Host '== R01-R02 categories: each state, several at once (synthetic, consistent inputs)'
$r = MkRep (New-IoLike (New-AlignedIn) @{ Classes = $cls })
Check 'R01a aligned synthetic scenario: report ok, evaluated, F established, headline F, synthetic banner + synthetic_test true' ((Has $r '判定 F：成立') -and (Has $r '見出しの区分：F') -and ($r.report_kind -ceq 'evaluated') -and $r.synthetic_test -and (Has $r '【合成試験の結果】'))
Check 'R01b every established category is listed (C, D, E as well), not only the headline' ((Has $r '判定 C：成立') -and (Has $r '判定 D：') -and (Has $r '判定 E：'))
Check 'R01c (R03) A-F definitions are shown apart from the results ("not results" header, then 判定 lines)' ((Has $r $cat['CAT_F']) -and (Has $r '◇ 区分の定義（判定結果ではありません）') -and (Has $r '◆ 判定結果') -and ($r.text.IndexOf('◇ 区分の定義') -lt $r.text.IndexOf('◆ 判定結果')) -and (Has $r '序列ではありません'))
$in = New-AlignedIn; [void]$in.records.Add((Rec 'SR_0002' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $null 'ACC_01' 7 0)); $in.completeness.attribution = 'partial'
$r = MkRep (New-IoLike $in @{ Classes = $cls })
Check 'R02 B and C and D/E established together: all shown with their own state' ((Has $r '判定 B：成立') -and (Has $r '判定 C：成立') -and (Has $r '判定 D：'))
$in = New-In; $in.case_link = 'user_reported'; [void]$in.records.Add((Rec 'SR_0001' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_01' 'ACC_01' 50 0))
[void]$in.findings.Add((Fnd 'FD_0001' 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null $null $null))
$r = MkRep (New-IoLike $in @{ Classes = $cls })
Check 'R02b conditional D (user-reported link): 条件付きで成立 with its conditions; COND_USER_REPORTED accepted in limitations; F not established' ((Has $r '判定 D：条件付きで成立') -and (Has $r '同じ端末であるという申告が前提') -and (-not (Has $r '判定 F：成立')) -and (Has $r $cat['COND_USER_REPORTED']))

Write-Host '== R03 unconfirmed SRUM UTC (R25 + SRE-3-R1 R03 wording)'
$in = New-AlignedIn; $in.srum_time_basis = 'utc_unconfirmed'; $r = MkRep (New-IoLike $in @{ Classes = $cls })
$conf = Section $r '◆ 確認済みの事実' '◆ 条件付きの観測'; $obs = Section $r '◆ 条件付きの観測' '◆ 出所未確認'
Check 'R03a unconfirmed UTC: the overlap statement is under 条件付きの観測, not under 確認済みの事実' ($obs.Contains($cat['OBS_TARGET_SENT_TIME_UNCONFIRMED']) -and (-not $conf.Contains($cat['FACT_TARGET_SENT'])))
Check 'R03b unconfirmed UTC: time state shown; F says strict time alignment not done because of the time reading (not "SRUM not evaluable")' ((Has $r 'U-5') -and (Has $r '判定 F：厳格な時刻整合評価は未実施（SRUMの時刻の解釈が未確認のため') -and (-not (Has $r '判定 F：評価不能')))
$cf = Section $r '■ 確認済みの帰属' '■ その他のアプリ'
Check 'R03c unconfirmed UTC: every focus window label is conditional (full / boundary / outside)' ($cf.Contains('重点期間に完全に含まれる記録（SRUMの時刻をUTCと仮定した場合）') -and $cf.Contains('重点期間の境界にまたがる記録（SRUMの時刻をUTCと仮定した場合）') -and $cf.Contains('重点期間の外だけの記録（SRUMの時刻をUTCと仮定した場合）'))
Check 'R03d unconfirmed UTC: time-dependent reasons / basis carry the UTC assumption (C basis, B absence)' ((Has $r 'VERIFIED_TARGET_APP_SENT_IN_FOCUS）［SRUMの時刻をUTCと仮定した判定］') -and (Has $r 'NO_UNATTRIBUTED_TRAFFIC_IN_FOCUS）［SRUMの時刻をUTCと仮定した判定］') -and (Has $r 'カバレッジ：重点期間の記録区間に欠落は見当たらない（記録区間の判定であり、全通信行の完全性を示すものではない）［SRUMの時刻をUTCと仮定した判定］'))
$r = MkRep (New-IoLike (New-AlignedIn) @{ Classes = $cls })
Check 'R03e confirmed UTC: no UTC-assumption wording on windows / reasons' ((-not (Has $r 'UTCと仮定')) -and (Has $r '重点期間に完全に含まれる記録：'))

Write-Host '== R04-R06 traffic groups and values'
$in = New-In
[void]$in.records.Add((Rec 'SR_0001' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_01' 'ACC_01' 100 1))
[void]$in.records.Add((Rec 'SR_0002' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_02' 'ACC_01' 200 2))
[void]$in.records.Add((Rec 'SR_0003' '2026-09-30T23:30:00Z' '2026-10-01T00:30:00Z' 'APP_02' 'ACC_01' 40 0))   # crosses the focus start
[void]$in.records.Add((Rec 'SR_0004' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_03' 'ACC_01' $null 3))   # unknown sent
[void]$in.records.Add((Rec 'SR_0005' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_04' 'ACC_01' 0 0))      # known 0
$ioG = New-IoLike $in @{ Classes = $cls }; $r = MkRep $ioG
$lm = Section $r '■ ランチャー本体' '■ 関連部品'; $rc = Section $r '■ 関連部品' '■ その他の未確認候補'; $cd = Section $r '■ その他の未確認候補' '■ 未帰属'
$cf = Section $r '■ 確認済みの帰属' '■ その他のアプリ'; $ua = Section $r '■ 未帰属' '■ 確認済みの帰属'
Check 'R04 name-only candidates and the confirmed attribution are in separate groups (APP_01 only under 確認済み)' ($cf.Contains('APP_01') -and $cf.Contains('100バイト') -and (-not $lm.Contains('APP_01')) -and $lm.Contains('APP_02'))
Check 'R05 launcher main and related component are kept apart (APP_02 / APP_03)' ($lm.Contains('APP_02') -and (-not $lm.Contains('APP_03')) -and $rc.Contains('APP_03') -and (-not $rc.Contains('APP_02')))
Check 'R05b records fully inside the focus and records crossing its boundary are shown apart; no proration stated' ($lm.Contains('重点期間に完全に含まれる記録：1件') -and $lm.Contains('重点期間の境界にまたがる記録：1件') -and $lm.Contains('200バイト') -and $lm.Contains('40バイト') -and (Has $r '按分せずに'))
Check 'R06a unknown sent is "不明" (never 0); known 0 is "記録上の0" with "not no traffic"' ($rc.Contains('送信：不明') -and $cd.Contains('送信：0バイト') -and $cd.Contains('記録上の0'))
Check 'R06b a group without any record says 記録なし (unattributed group here)' ($ua.Contains('記録なし（評価した範囲に'))
$in = New-In; $in.completeness.preservation = 'not_acquired'; $r = MkRep (New-IoLike $in @{ Classes = $cls })
$tr2 = Section $r '【2. 通信量】' '【3.'
Check 'R06c (R03) SRUM not evaluable: EVERY traffic group is 未評価, the confirmed group too (no "なし" / "記録なし")' (($tr2.Split([string[]]@('■ '), [StringSplitOptions]::None).Count -eq 7) -and (@([regex]::Matches($tr2, '未評価（SRUM全体を評価できないため')).Count -eq 6) -and (-not $tr2.Contains('記録なし（')) -and (-not $tr2.Contains('なし（経路の確認')))

Write-Host '== R07-R09 preservation failure, partial parse, limits'
$in = New-In; $in.completeness.preservation = 'failed'
$r = MkRep (New-IoLike $in @{ Classes = $cls; PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED', 'SET_CHECK_COMPLETE_CONTRADICTED') })
Check 'R07 preservation failed + hash mismatch: kind not_evaluable, reasons shown, A established, B-F 評価不能 (SRUM as a whole)' (($r.report_kind -ceq 'not_evaluable') -and (Has $r '失敗（整合性の矛盾') -and (Has $r 'INTEGRITY_MISMATCH_CONFIRMED') -and (Has $r '判定 A：成立') -and (Has $r '判定 B：評価不能（SRUM全体を評価できないため') -and (Has $r '判定 F：評価不能（SRUM全体を評価できないため'))
$in = New-AlignedIn; $in.completeness.db_read = 'partially_parsed'
$r = MkRep (New-IoLike $in @{ Classes = $cls; Parse = 'partially_parsed'; Usage = 'some_rows_unreadable_or_unknown' })
Check 'R08 partial parse: SRUM A state 一部解析 shown apart from the SRE row state; LIM_DB_PARTIAL stated' ((Has $r 'SRUM A全体の解析状態：一部解析') -and (Has $r '読み取れない行、または読み取れたか不明な行がある') -and (Has $r $cat['LIM_DB_PARTIAL']))
$big = New-In; $big.apps = [System.Collections.ArrayList]::new()
for ($q = 1; $q -le 142; $q++) { $ar = 'APP_' + $q.ToString('00'); [void]$big.apps.Add(@{ app_ref = $ar; nikke_relation = 'path_verified' }); [void]$big.records.Add((Rec ('SR_' + $q.ToString('0000')) '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $ar 'ACC_01' 10 0)) }
for ($q = 1; $q -le 141; $q++) { [void]$big.findings.Add((Fnd ('FD_' + $q.ToString('0000')) 'K2F_BCREDS_VERIFIED_TEMP' 'E3' 'probable' 'event_utc' '2026-10-01T10:20:00Z' 'ACC_01' 'APP_01')) }
$r = MkRep (New-IoLike $big)
Check 'R09a limit_exceeded is shown as "処理上限を超えたため未評価" (not as "not applicable")' ((Has $r '処理上限を超えたため未評価（limit_exceeded') -and (Has $r $cat['LIM_PAIR_LIMIT']))
$in = New-In; $in.completeness.db_read = 'parse_failed'; $in.completeness.focus_coverage = 'not_evaluated'; $r = MkRep (New-IoLike $in @{ Classes = $cls })   # SRE-4: coverage of an unread DB is not_evaluated (I/O rule now checked)
Check 'R09b not_evaluable is shown as "評価不能" and differs from limit_exceeded' ((Has $r '判定 C：評価不能（SRUM全体を評価できないため') -and (-not (Has $r 'limit_exceeded')))

Write-Host '== R10 unverified Assess finding'
$in = New-AlignedIn; foreach ($f in $in.findings) { $f.evidence_integrity = 'unverified' }; $in.completeness.finding_match = 'partial'
$r = MkRep (New-IoLike $in @{ Classes = $cls; AssessSource = 'unverified_in_memory' })
$uv = Section $r '◆ 出所未確認の報告' '◆ 条件付きの推察'
Check 'R10 unverified report listed under 出所未確認 with its unchanged code / grade; source shown as 出所未確認; counts per treatment' ($uv.Contains('FD_0001') -and $uv.Contains('K2F_CHAN_REGISTERED') -and $uv.Contains('E4') -and (Has $r 'Assessの結果の出所：出所未確認') -and (Has $r '確認済みの事実 0件 ／ 出所未確認の報告 2件'))

Write-Host '== R11-R12 allowlist and contract refusal'
$evil = 'C:\Users\alice\secret.txt'
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.statements.confirmed_facts[0].text = $evil; $r = MkRep $io
Check 'R11a a statement text that is not the catalog text -> REPORT_STATEMENT_UNKNOWN, nothing echoed' ((RErr $r 'REPORT_STATEMENT_UNKNOWN') -and (-not ((ConvertTo-Json $r -Depth 6).Contains('alice'))))
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.findings_observed[0].finding_code = $evil
Check 'R11b a finding code that differs from the adapter input / ledger -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.traffic.buckets[0].app_ref = $SID1; $r = MkRep $io
Check 'R11c a SID in place of an app alias -> REPORT_REF_INVALID, no SID in the result' ((RErr $r 'REPORT_REF_INVALID') -and (-not ((ConvertTo-Json $r -Depth 6).Contains('S-1-5-21'))))
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; (CatOf $io.evaluation 'B').missing = @('see c:\temp')
Check 'R11d (R06) a reason that is not a code of the evaluator set -> REPORT_CODE_UNKNOWN (was REPORT_VALUE_INVALID)' (RErr (MkRep $io) 'REPORT_CODE_UNKNOWN')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.statements.inferences[0].refs = @('user alice')
Check 'R11e a reference that is not an alias -> REPORT_REF_INVALID' (RErr (MkRep $io) 'REPORT_REF_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = @{ APP_02 = 'nikke_launcher.exe'; APP_03 = 'related_component' } }
Check 'R11f (R02) a name class outside the closed set (e.g. a file name) -> REPORT_NAME_CLASS_INVALID' (RErr (MkRep $io) 'REPORT_NAME_CLASS_INVALID')
$okR = MkRep (New-IoLike (New-AlignedIn) @{ Classes = $cls })
Check 'R11g a normal report holds no SID, path or device text' ($okR.ok -and (-not $okR.text.Contains('S-1-5-21')) -and (-not $okR.text.Contains(':\')) -and (-not $okR.text.Contains('HarddiskVolume')))
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.contract = 'nikke-sre-io-result/sre3-0.3'
Check 'R12a old I/O contract (sre3-0.3) -> REPORT_IO_CONTRACT_UNSUPPORTED' (RErr (MkRep $io) 'REPORT_IO_CONTRACT_UNSUPPORTED')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation = $null
Check 'R12b no evaluation (I/O without -Evaluate) -> REPORT_EVALUATION_MISSING' (RErr (MkRep $io) 'REPORT_EVALUATION_MISSING')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.contract = 'nikke-srum-eval-output/sre2-0.5'
Check 'R12c evaluation of the old contract -> REPORT_EVALUATION_CONTRACT_UNSUPPORTED' (RErr (MkRep $io) 'REPORT_EVALUATION_CONTRACT_UNSUPPORTED')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.adapter.contract = 'nikke-sre-adapter-result/sre2d-0.3'
Check 'R12d adapter result of the old contract -> REPORT_ADAPTER_CONTRACT_UNSUPPORTED' (RErr (MkRep $io) 'REPORT_ADAPTER_CONTRACT_UNSUPPORTED')
Check 'R12e not an object -> REPORT_INPUT_NOT_OBJECT' ((RErr (MkRep 'text') 'REPORT_INPUT_NOT_OBJECT') -and (RErr (MkRep $null) 'REPORT_INPUT_NOT_OBJECT'))
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.categories = @($io.evaluation.categories[0..4])
Check 'R12f a category missing -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.completeness.preservation = 'Complete'
Check 'R12g closed sets match exactly (case): "Complete" -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$r = MkRep (New-IoFail @('SRE_IO_FOLDER_MISSING', 'C:\Users\alice'))
Check 'R12h (R06) I/O failure holding a non-code entry -> whole report refused REPORT_IO_ERROR_UNKNOWN, nothing echoed (was: short report without that entry)' ((RErr $r 'REPORT_IO_ERROR_UNKNOWN') -and (-not ((ConvertTo-Json $r -Depth 6).Contains('alice'))))
$r = MkRep (New-IoFail @('SRE_IO_FOLDER_MISSING', 'ADAPTER_ROW_BYTES_INVALID'))
Check 'R12i I/O failure with known codes only -> short report io_failed: codes shown, "A-F not done", not 0 bytes' ($r.ok -and ($r.report_kind -ceq 'io_failed') -and $r.text.Contains('SRE_IO_FOLDER_MISSING、ADAPTER_ROW_BYTES_INVALID') -and $r.text.Contains('A〜Fの評価は実施していません') -and $r.text.Contains('0バイトでも') -and (-not $r.text.Contains('成立した区分はすべて示しています')) -and ($r.synthetic_test -eq $false))
$r = MkRep (New-IoFail @('SRE_IO_PATH_NOT_PLAIN') 'synthetic_test_hooks')
Check 'R12j I/O failure of the internal test entry -> synthetic banner, synthetic_test true' ($r.ok -and $r.synthetic_test -and $r.text.Contains('【合成試験の結果】'))
$r = MkRep (New-IoFail @('SRE_IO_INVALID_LOOKING_BUT_UNKNOWN'))
Check 'R12k (R06) a well-formed but unknown I/O code -> REPORT_IO_ERROR_UNKNOWN (pattern alone is not enough)' (RErr $r 'REPORT_IO_ERROR_UNKNOWN')

Write-Host '== R13-R15 limits wording, no SRUM B, undecided attribution'
$r = MkRep (New-IoLike (New-AlignedIn) @{ Classes = $cls })
Check 'R13 (R03) mandatory limits; candidate bytes "cannot be judged as malicious bytes" (not "are not malicious")' ((Has $r '通信先') -and (Has $r '送信内容') -and (Has $r '不正な送信の量') -and (Has $r '実際に情報が流出したかどうか') -and (Has $r 'まだ取得していない証拠') -and (Has $r '名称が一致した候補アプリの送信量を、不正な送信量と判断することはできません') -and (-not (Has $r '不正な送信量ではありません')))
Check 'R14 no SRUM B (existing preserved copy route): the report is produced' ($r.ok -and ($r.report_kind -ceq 'evaluated'))
$in = New-In; $in.apps = [System.Collections.ArrayList]@(@{ app_ref = 'APP_02'; nikke_relation = 'name_only' }); $in.completeness.attribution = 'partial'
[void]$in.records.Add((Rec 'SR_0001' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_02' 'ACC_01' 30 0)); [void]$in.records.Add((Rec 'SR_0002' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $null 'ACC_01' 9 0))
$r = MkRep (New-IoLike $in @{ Classes = @{ APP_02 = 'launcher_main' } })
Check 'R15 (R03) no path_verified app: confirmed group "strict attribution not done" (not "no records"); candidate and unattributed bytes shown' ($r.ok -and (Section $r '■ 確認済みの帰属' '■ その他のアプリ').Contains('なし（経路の確認による厳格な帰属を実施していない') -and (Section $r '■ 未帰属' '■ 確認済みの帰属').Contains('9バイト') -and (Section $r '■ ランチャー本体' '■ 関連部品').Contains('30バイト'))
$in = New-In; $in.completeness.attribution = 'partial'; [void]$in.records.Add((Rec 'SR_0001' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_02' 'ACC_01' 30 0))
$r = MkRep (New-IoLike $in @{ Classes = $cls })
Check 'R15b (R03) a path_verified app exists but has no record: "記録なし" (evaluated range), not "strict attribution not done"' ((Section $r '■ 確認済みの帰属' '■ その他のアプリ').Contains('記録なし（確認済みの帰属があるアプリはあるが'))

Write-Host '== R16 module properties'
$src = [IO.File]::ReadAllText((Join-Path $root 'NIKKE-SrumReport.psm1'))
$forbidden = @('Get-Content', 'Set-Content', 'Out-File', 'Add-Content', 'Remove-Item', 'New-Item', 'Copy-Item', 'Move-Item', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Start-Process', 'Invoke-Expression', 'System.IO.File', 'IO.File]', 'FileStream', 'System.Net', 'Resolve-DnsName', 'Test-Connection', 'Registry', 'Get-ItemProperty', '$env:', 'Import-Module', 'Add-Type', 'Get-CimInstance')
$hits = @($forbidden | Where-Object { $src.Contains($_) })
Check ('R16a report module has no file / network / env / native tokens' + $(if ($hits.Count) { ' [' + ($hits -join ',') + ']' } else { '' })) ($hits.Count -eq 0)
Check 'R16b UTF-8 with BOM; exports only New-SreReport' ((([IO.File]::ReadAllBytes((Join-Path $root 'NIKKE-SrumReport.psm1'))[0..2] -join ',') -ceq '239,187,191') -and (((@($rpmod.ExportedFunctions.Keys)) -join ',') -ceq 'New-SreReport'))
$io0 = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $a1 = MkRep $io0; $a2 = MkRep $io0
Check 'R16c deterministic text; private_local_only; contract sre6-0.6 (SRE-6) and source contracts (I/O sre6-0.7) / engine 0.6.1-sre3r1 kept' (($a1.text -ceq $a2.text) -and ($a1.privacy -ceq 'private_local_only') -and ($a1.contract -ceq 'nikke-sre-report/sre6-0.6') -and ($a1.report_version -ceq '0.6.0-sre6') -and ($a1.source_contracts.io -ceq 'nikke-sre-io-result/sre6-0.7') -and ($a1.source_contracts.evaluation -ceq 'nikke-srum-eval-output/sre3-0.6') -and ($a1.source_contracts.engine_version -ceq '0.6.1-sre3r1'))
Check 'R16d CRLF newlines only (no bare LF)' (-not ([regex]::IsMatch($a1.text, "(?<!`r)`n")))

Write-Host '== R17 (SRE-3-R1 R06) the closed code sets equal the producer sources'
$evs = [IO.File]::ReadAllText((Join-Path $root 'NIKKE-SrumEvaluation.psm1')); $ios = [IO.File]::ReadAllText((Join-Path $root 'NIKKE-SrumIo.psm1')); $ads = [IO.File]::ReadAllText((Join-Path $root 'NIKKE-SrumAdapter.psm1'))
function Get-RxSet([string]$Text, [string]$Rx) { $h = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal); foreach ($m in [regex]::Matches($Text, $Rx)) { [void]$h.Add($m.Groups[1].Value) }; return , $h }
function Get-ModSet([string]$Expr) { $h = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal); foreach ($x in @(& $rpmod ([scriptblock]::Create($Expr)))) { [void]$h.Add([string]$x) }; return , $h }
$evCodes = Get-RxSet $evs "(?:\.(?:basis|missing|conditions)|\`$(?:gate|pc|cond|conf))\.Add\('([A-Z][A-Z0-9_]+)'\)"
foreach ($x in (Get-RxSet $evs "fLimitCode = '([A-Z_]+)'")) { [void]$evCodes.Add($x) }
foreach ($m in [regex]::Matches($evs, "basis\.Add\(\`$\(if [^{]*\{ '([A-Z_]+)' \} else \{ '([A-Z_]+)' \}\)\)")) { [void]$evCodes.Add($m.Groups[1].Value); [void]$evCodes.Add($m.Groups[2].Value) }   # D / E basis
foreach ($m in [regex]::Matches($evs, 'LimitedReason = @\{([^}]*)\}')) { foreach ($n in [regex]::Matches($m.Groups[1].Value, "= '([A-Z_]+)'")) { [void]$evCodes.Add($n.Groups[1].Value) } }
# A-reason codes are built as 'PRESERVATION_' / 'DB_READ_' + the upper-case state (evaluator Invoke-SreCore)
foreach ($st in @('not_acquired', 'failed', 'not_evaluated')) { [void]$evCodes.Add('PRESERVATION_' + $st.ToUpperInvariant()) }
foreach ($st in @('parse_failed', 'unsupported', 'not_acquired', 'not_evaluated')) { [void]$evCodes.Add('DB_READ_' + $st.ToUpperInvariant()) }
$rpEval = Get-ModSet '$script:EvalCodeLabel.Keys'
Check ('R17a report evaluator-code set = codes the evaluator writes into basis / missing / conditions (' + $evCodes.Count + ')') ($rpEval.SetEquals($evCodes))
$ioCodes = Get-RxSet ($ios + "`n" + $ads) "'((?:SRE_IO|ADAPTER)_[A-Z0-9_]+)'"
$rpIo = Get-ModSet '$script:IoErrorCodes'
Check ('R17b report I/O error set = SRE_IO_* / ADAPTER_* codes in the I/O and adapter sources (' + $ioCodes.Count + ')') ($rpIo.SetEquals($ioCodes))
Check 'R17c report note set = notes the I/O layer adds' ((Get-ModSet '$script:IoNotes').SetEquals((Get-RxSet $ios "\`$notes\.Add\('([A-Z][A-Z0-9_]+)'\)")))   # SRE-4: CR1_* notes hold a digit
Check 'R17d report preservation-reason set = reason codes of the adapter (R21)' ((Get-ModSet '$script:PresReasonLabel.Keys').SetEquals((Get-RxSet $ads "'([A-Z_]+_(?:CONFIRMED|CONTRADICTED))'")))
$secOk = $true
foreach ($pair in @(@('confirmed_facts', '\$facts\.Add\(\(New-SreStatement ''([A-Z_]+)'''), @('inferences', '\$inf\.Add\(\(New-SreStatement ''([A-Z_]+)'''), @('cannot_confirm', '\$cannot\.Add\(\(New-SreStatement ''([A-Z_]+)'''), @('limitations', '\$lims\.Add\(\(New-SreStatement ''([A-Z_]+)'''))) {
    $want = Get-RxSet $evs $pair[1]; $have = Get-ModSet ('$script:SectionOf.' + $pair[0])
    if (-not $want.IsSubsetOf($have)) { $secOk = $false }
}
$tf = Get-RxSet $evs "(?m)^\s+(FACT_[A-Z_]+)\s+= 'OBS_"; $to = Get-RxSet $evs "= '(OBS_[A-Z_]+_TIME_UNCONFIRMED)'"
if (-not ($tf.IsSubsetOf((Get-ModSet '$script:SectionOf.confirmed_facts')) -and $to.SetEquals((Get-ModSet '$script:SectionOf.conditional_observations')))) { $secOk = $false }
$allSec = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal); foreach ($s in @('confirmed_facts', 'conditional_observations', 'inferences', 'cannot_confirm', 'limitations')) { foreach ($x in (Get-ModSet ('$script:SectionOf.' + $s))) { [void]$allSec.Add($x) } }
$catKeys = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal); foreach ($k in $cat.Keys) { if ($k -cne 'LIM_INPUT_INVALID') { [void]$catKeys.Add($k) } }
Check 'R17e statement sections: every statement the evaluator emits into a section is allowed there; every catalog id (except the invalid-input one) has a section' ($secOk -and $catKeys.SetEquals($allSec))
Check 'R17f report error set is closed and fixed (24 codes, all REPORT_*)' (@(& $rpmod { $script:ReportErrors } | Where-Object { $_ -cmatch '^REPORT_[A-Z_]+\z' }).Count -eq 24)

Write-Host '== R18 (SRE-3-R1 R02) name classes'
$base = { New-IoLike (New-AlignedIn) @{ Classes = $cls } }
$io = & $base; $io.adapter.diagnostics.name_only_classes = @($io.adapter.diagnostics.name_only_classes) + @([pscustomobject]@{ app_ref = 'APP_02'; name_class = 'related_component' })
Check 'R18a the same app_ref classified twice -> REPORT_NAME_CLASS_INVALID (never "last one wins")' (RErr (MkRep $io) 'REPORT_NAME_CLASS_INVALID')
$io = & $base; $io.adapter.diagnostics.name_only_classes = @($io.adapter.diagnostics.name_only_classes) + @([pscustomobject]@{ app_ref = 'APP_99'; name_class = 'launcher_main' })
Check 'R18b a class for an app that is not in the adapter app list -> REPORT_NAME_CLASS_INVALID' (RErr (MkRep $io) 'REPORT_NAME_CLASS_INVALID')
$io = & $base; $io.adapter.diagnostics.name_only_classes = @($io.adapter.diagnostics.name_only_classes) + @([pscustomobject]@{ app_ref = 'APP_04'; name_class = 'launcher_main' })
Check 'R18c a class for an app that is not name_only (unverified_candidate) -> REPORT_NAME_CLASS_INVALID' (RErr (MkRep $io) 'REPORT_NAME_CLASS_INVALID')
$io = & $base; $io.adapter.diagnostics.name_only_classes = @($io.adapter.diagnostics.name_only_classes | Where-Object { $_.app_ref -cne 'APP_03' }); $io.adapter.diagnostics.name_class_counts.related_component = 0
Check 'R18d fixed list in use but a name_only app has no class -> REPORT_NAME_CLASS_INVALID (never moved to "other")' (RErr (MkRep $io) 'REPORT_NAME_CLASS_INVALID')
$io = & $base; $io.adapter.diagnostics.name_class_counts.launcher_main = 7
Check 'R18e name_class_counts disagree with the classes -> REPORT_NAME_CLASS_INVALID' (RErr (MkRep $io) 'REPORT_NAME_CLASS_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = @{ APP_02 = 'synthetic_test_name'; APP_03 = 'related_component' } }
Check 'R18f fixed list with the synthetic class -> REPORT_NAME_CLASS_INVALID' (RErr (MkRep $io) 'REPORT_NAME_CLASS_INVALID')
$io = New-IoLike (New-AlignedIn) @{ NamesSource = 'synthetic_test'; Classes = @{ APP_02 = 'launcher_main'; APP_03 = 'synthetic_test_name' } }
Check 'R18g synthetic test names with a production class -> REPORT_NAME_CLASS_INVALID' (RErr (MkRep $io) 'REPORT_NAME_CLASS_INVALID')
$in = New-AlignedIn; [void]$in.records.Add((Rec 'SR_0002' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_02' 'ACC_01' 11 0)); [void]$in.records.Add((Rec 'SR_0003' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_02' 'ACC_02' 12 0))
[void]$in.records.Add((Rec 'SR_0004' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_03' 'ACC_02' 13 0)); $r = MkRep (New-IoLike $in @{ Classes = $cls })
Check 'R18h valid: two accounts for the same app (two buckets) and two classes are accepted and summed per group' ($r.ok -and (Section $r '■ ランチャー本体' '■ 関連部品').Contains('23バイト') -and (Section $r '■ 関連部品' '■ その他の未確認候補').Contains('13バイト'))
$io = New-IoLike (New-AlignedIn) @{ NamesSource = 'synthetic_test' }; $r = MkRep $io
Check 'R18i synthetic test names (class synthetic_test_name) are accepted only as a synthetic result (banner)' ($r.ok -and $r.synthetic_test)

Write-Host '== R19 (SRE-3-R1 R09) first-observed candidates'
$r = MkRep (New-IoLike (New-ProdIn) @{ Classes = @{ APP_01 = 'launcher_main'; APP_02 = 'related_component' }; AssessSource = 'unverified_in_memory' })
$cd = Section $r '■ その他の未確認候補' '■ 未帰属'
Check 'R19a candidate group: "first record END time met the focus condition", not the first run / traffic / infection; earlier activity not excluded; not a name match' ($cd.Contains('最初の記録の終了時刻が重点期間の判定条件に当たったアプリ') -and $cd.Contains('実際の初回実行・初回通信・感染の時刻ではありません') -and $cd.Contains('それ以前から実行・通信していた可能性は否定できません') -and $cd.Contains('名称一致の候補ではなく') -and $cd.Contains('UTCと仮定した判定'))
Check 'R19b the candidate (APP_03) is listed by alias only, apart from the name-match groups' ($cd.Contains('APP_03') -and (-not (Section $r '■ ランチャー本体' '■ 関連部品').Contains('APP_03')))

Write-Host '== R20 (SRE-3-R1 R11) ordinary result: production-path values only'
$ioP = New-IoLike (New-ProdIn) @{ Classes = @{ APP_01 = 'launcher_main'; APP_02 = 'related_component' }; AssessSource = 'unverified_in_memory' }; $r = MkRep $ioP
Check 'R20a ordinary (non-synthetic) consistent result: report ok, no synthetic banner, synthetic_test false, run_mode normal' ($r.ok -and (-not $r.synthetic_test) -and ($r.run_mode -ceq 'normal') -and (-not (Has $r '合成試験')))
$in = New-ProdIn; $in.srum_time_basis = 'utc_confirmed'
Check 'R20b ordinary result with confirmed UTC -> REPORT_PRODUCTION_VALUE_UNEXPECTED' (RErr (MkRep (New-IoLike $in @{ Classes = @{ APP_01 = 'launcher_main'; APP_02 = 'related_component' }; AssessSource = 'unverified_in_memory' })) 'REPORT_PRODUCTION_VALUE_UNEXPECTED')
$in = New-ProdIn; $in.case_link = 'verified'
Check 'R20c ordinary result with case_link verified -> REPORT_PRODUCTION_VALUE_UNEXPECTED' (RErr (MkRep (New-IoLike $in @{ Classes = @{ APP_01 = 'launcher_main'; APP_02 = 'related_component' }; AssessSource = 'unverified_in_memory' })) 'REPORT_PRODUCTION_VALUE_UNEXPECTED')
$in = New-ProdIn; $in.completeness.focus_coverage = 'covered'
Check 'R20d ordinary result with focus coverage covered -> REPORT_PRODUCTION_VALUE_UNEXPECTED' (RErr (MkRep (New-IoLike $in @{ Classes = @{ APP_01 = 'launcher_main'; APP_02 = 'related_component' }; AssessSource = 'unverified_in_memory' })) 'REPORT_PRODUCTION_VALUE_UNEXPECTED')
$in = New-ProdIn; $in.apps[2].nikke_relation = 'path_verified'
Check 'R20e path_verified without the synthetic attribution source -> REPORT_CROSS_INCONSISTENT (never shown as ordinary result)' (RErr (MkRep (New-IoLike $in @{ Classes = @{ APP_01 = 'launcher_main'; APP_02 = 'related_component' }; AssessSource = 'unverified_in_memory'; AttrSource = 'none' })) 'REPORT_CROSS_INCONSISTENT')
$in = New-ProdIn; $in.completeness.finding_match = 'available'
Check 'R20f finding match available with an unverified Assess source -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep (New-IoLike $in @{ Classes = @{ APP_01 = 'launcher_main'; APP_02 = 'related_component' }; AssessSource = 'unverified_in_memory' })) 'REPORT_CROSS_INCONSISTENT')

Write-Host '== R21 (SRE-3-R1 R11) adapter / evaluation consistency'
$pc = @{ Classes = @{ APP_01 = 'launcher_main'; APP_02 = 'related_component' }; AssessSource = 'unverified_in_memory' }
$io = New-IoLike (New-ProdIn) $pc; $o2 = New-ProdIn; $o2.srum_time_basis = 'utc_confirmed'; $io.evaluation = Ev $o2
Check 'R21a evaluation computed with a different time basis than the adapter input -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $o2 = New-ProdIn; $o2.case_link = 'user_reported'; $io.evaluation = Ev $o2
Check 'R21b evaluation with a different case link -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $o2 = New-ProdIn; $o2.completeness.attribution = 'complete'; $o2.records.RemoveAt(4); $io.evaluation = Ev $o2
Check 'R21c evaluation of a different input (completeness / records) -> refused (REPORT_CROSS_INCONSISTENT)' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $o2 = New-ProdIn; [void]$o2.findings.Add((Fnd 'FD_0002' 'K2F_CHAN_REGISTERED' 'E3' 'probable' 'unavailable' $null $null $null 'unverified')); $io.evaluation = Ev $o2
Check 'R21d evaluation holding a finding the adapter input does not have -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.adapter.ok = $false
Check 'R21e adapter ok = false next to an evaluation -> REPORT_ADAPTER_INVALID' (RErr (MkRep $io) 'REPORT_ADAPTER_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.adapter.diagnostics.rows = 99
Check 'R21f diagnostics row count disagrees with the evaluator input -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$in = New-ProdIn; $in.findings[0].evidence_integrity = 'verified'
Check 'R21g unverified Assess source but a finding read as verified -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep (New-IoLike $in $pc)) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $io.integrity.preservation = 'complete'
Check 'R21h I/O integrity preservation disagrees with the evaluation -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $io.adapter.diagnostics.srum_time_basis = 'utc_confirmed'
Check 'R21i adapter diagnostics time basis disagrees with its input -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')

Write-Host '== R22 (SRE-3-R1 R07) traffic field consistency'
$tb = { $x = New-IoLike (New-ProdIn) $pc; return , $x }
$io = & $tb; $io.evaluation.traffic.buckets[0].in_focus_full.records = 5
Check 'R22a records <> known + unknown records -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tb; $io.evaluation.traffic.buckets[0].in_focus_full.sent.known_zero_records = 9
Check 'R22b known_zero_records > known_records -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tb; $io.evaluation.traffic.buckets[0].in_focus_full.sent.known_total = $null
Check 'R22c known_total null although values are known -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tb; $io.evaluation.traffic.buckets[0].in_focus_full.sent.known_total = 0
Check 'R22d known_total 0 although a known value is not 0 -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tb; $io.evaluation.traffic.buckets[0].in_focus_full.sent.state = 'mixed'
Check 'R22e direction state disagrees with the counts -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tb; $io.evaluation.traffic.buckets = @($io.evaluation.traffic.buckets) + @($io.evaluation.traffic.buckets[0])
Check 'R22f duplicate (app, account) bucket -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tb; $io.evaluation.traffic.buckets[0].focus_sent_record_ids = @('SR_0003')
Check 'R22g focus-sent id of another bucket -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tb; $io.evaluation.traffic.buckets[0].focus_sent_record_ids = @('SR_0001')
Check 'R22h focus-sent ids incomplete (count <> known non-zero sent records in the focus) -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tb; $io.evaluation.traffic.buckets[0].app_relation = 'unknown'
Check 'R22i bucket relation disagrees with the adapter app list -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = & $tb; $io.evaluation.traffic.buckets = @($io.evaluation.traffic.buckets | Select-Object -Skip 1)
Check 'R22j a bucket missing (records of the input not covered) -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = & $tb; $io.evaluation.traffic.buckets[0].account_attribution = 'unresolved'
Check 'R22k resolved account alias marked unresolved (null contract broken) -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')

Write-Host '== R23 (SRE-3-R1 R08) statement sections and findings'
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.statements.confirmed_facts = @($io.evaluation.statements.confirmed_facts) + @([pscustomobject]@{ msg_id = 'CAT_A'; text = $cat['CAT_A']; refs = @() })
Check 'R23a a cannot-confirm text (CAT_A) placed among confirmed facts -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.statements.confirmed_facts = @($io.evaluation.statements.confirmed_facts) + @([pscustomobject]@{ msg_id = 'OBS_TARGET_SENT_TIME_UNCONFIRMED'; text = $cat['OBS_TARGET_SENT_TIME_UNCONFIRMED']; refs = @() })
Check 'R23b a conditional observation placed among confirmed facts -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$in = New-AlignedIn; $in.srum_time_basis = 'utc_unconfirmed'; $io = New-IoLike $in @{ Classes = $cls }
$io.evaluation.statements.confirmed_facts = @($io.evaluation.statements.confirmed_facts) + @([pscustomobject]@{ msg_id = 'FACT_TARGET_SENT'; text = $cat['FACT_TARGET_SENT']; refs = @('APP_01') })
Check 'R23c unconfirmed UTC with a focus-overlap FACT among confirmed facts -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$in = New-In; $in.case_link = 'user_reported'; [void]$in.records.Add((Rec 'SR_0001' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_01' 'ACC_01' 50 0)); [void]$in.findings.Add((Fnd 'FD_0001' 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null $null $null))
$io = New-IoLike $in @{ Classes = $cls }; $io.evaluation.statements.confirmed_facts = @($io.evaluation.statements.confirmed_facts) + @([pscustomobject]@{ msg_id = 'FACT_TIME_ALIGNED'; text = $cat['FACT_TIME_ALIGNED']; refs = @('FD_0001') })
Check 'R23d FACT_TIME_ALIGNED although F is not established -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$in = New-AlignedIn; [void]$in.findings.Add((Fnd 'FD_0003' 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null $null $null 'unverified')); $io = New-IoLike $in @{ Classes = $cls }
$ff = @($io.evaluation.statements.confirmed_facts | Where-Object { $_.msg_id -ceq 'FACT_INFECTION_FINDING' })[0]; $ff.refs = @(@($ff.refs) + @('FD_0003'))
Check 'R23e a confirmed fact referring to an unverified (reported) finding -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.statements.inferences[0].refs = @('FD_0099')
Check 'R23f a reference to a finding that does not exist -> REPORT_REF_INVALID' (RErr (MkRep $io) 'REPORT_REF_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.findings_observed = @($io.evaluation.findings_observed) + @($io.evaluation.findings_observed[0])
Check 'R23g duplicate finding id in findings_observed -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.findings_observed[1].fact_status = 'unverified_report'
Check 'R23h fact_status unverified_report for a verified finding -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.findings_observed[0].evidence_grade = 'E2'
Check 'R23i finding grade changed against the adapter input -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$in = New-AlignedIn; $f3 = Fnd 'FD_0003' 'K2F_CHAN_REGISTERED' $null 'unknown' 'unavailable' $null $null $null 'unverified'; $f3.finding_status = 'indeterminate'; [void]$in.findings.Add($f3); $r = MkRep (New-IoLike $in @{ Classes = $cls })
Check 'R23j a finding without grade (null; valid for an indeterminate finding) is accepted (was refused by the SRE-3 report) and counted as not treated as fact / report' ($r.ok -and (Has $r '事実・報告として扱っていないもの 1件'))
$in = New-In; $in.completeness.preservation = 'failed'; $r = MkRep (New-IoLike $in @{ Classes = $cls; PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED') })
Check 'R23k CAT_A is accepted where the evaluator puts it (cannot_confirm) when A is established' ($r.ok -and (Section $r '◆ 判断できない事項' '◆ 評価の制約').Contains($cat['CAT_A']))

Write-Host '== R24 (SRE-3-R1 R10) categories and headline'
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; (CatOf $io.evaluation 'C').missing = @('ATTRIBUTION_NOT_AVAILABLE')
Check 'R24a established with a missing reason -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; (CatOf $io.evaluation 'B').conditional = $true
Check 'R24b conditional without being established -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; (CatOf $io.evaluation 'F').evaluation_state = 'limit_exceeded'
Check 'R24c established and limit_exceeded at once -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.headline_category = 'C'
Check 'R24d headline that is not the evaluator choice (C while F is established) -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$in = New-AlignedIn; [void]$in.records.Add((Rec 'SR_0002' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $null 'ACC_01' 7 0)); $in.completeness.attribution = 'partial'
$io = New-IoLike $in @{ Classes = $cls }; $io.evaluation.headline_category = $null
Check 'R24e headline null while categories are established -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$in = New-In; $r = MkRep (New-IoLike $in @{ Classes = $cls })
Check 'R24f valid null headline (nothing established) is kept: CAT_NONE shown' ($r.ok -and (Has $r '見出しの区分：なし'))
$in = New-AlignedIn; $in.srum_time_basis = 'utc_unconfirmed'; $io = New-IoLike $in @{ Classes = $cls }; (CatOf $io.evaluation 'F').evaluation_state = 'evaluated'
Check 'R24g unconfirmed UTC with F evaluated -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.categories = @($io.evaluation.categories) + @($io.evaluation.categories[2])
Check 'R24h a category twice -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $ca = CatOf $io.evaluation 'A'; $ca.established = $true; $ca.basis = @('DB_READ_PARSE_FAILED'); $ca.missing = @()
Check 'R24i A established while traffic exists and the completeness allows evaluation -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; (CatOf $io.evaluation 'C').basis = @('UNATTRIBUTED_TRAFFIC_IN_FOCUS')
Check 'R24j basis code of another category (B code under C) -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')

Write-Host '== R25 (SRE-3-R1 R11) strict types and required fields'
$tt = { $x = New-IoLike (New-ProdIn) $pc; return , $x }
$io = & $tt; $io.contract = @('nikke-sre-io-result/sre3r1-0.4')
Check 'R25a contract given as a one-element array -> REPORT_IO_CONTRACT_UNSUPPORTED (no array comparison)' (RErr (MkRep $io) 'REPORT_IO_CONTRACT_UNSUPPORTED')
$io = & $tt; $io.ok = 'True'
Check 'R25b ok as the string "True" -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$io = & $tt; $io.ok = 1
Check 'R25c ok as the number 1 -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$io = & $tt; $io.PSObject.Properties.Remove('errors')
Check 'R25d required list missing (errors) -> REPORT_FIELD_MISSING (not treated as empty)' (RErr (MkRep $io) 'REPORT_FIELD_MISSING')
$io = & $tt; $io.notes = 'SRUM_UTC_READING_UNCONFIRMED'
Check 'R25e a scalar where a list is required (notes) -> REPORT_VALUE_INVALID (not turned into a one-element list)' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$io = & $tt; $io.evaluation.validation.ok = 'true'
Check 'R25f evaluation validation.ok as a string -> REPORT_EVALUATION_INVALID' (RErr (MkRep $io) 'REPORT_EVALUATION_INVALID')
$io = & $tt; $io.evaluation.traffic.partial_overlap_prorated = 0
Check 'R25g partial_overlap_prorated as 0 (not bool false) -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = & $tt; $io.integrity.index_matches_record = 'yes'
Check 'R25h index_matches_record not bool / null -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$io = & $tt; $io.errors_truncated = $true
Check 'R25i errors_truncated true with no error -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$io = New-IoFail @('SRE_IO_FOLDER_MISSING'); $io.errors_total = 3
Check 'R25j errors_total 3 with one listed error but truncated false -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$io = & $tt; $io.io_version = '0.3.0-sre3'
Check 'R25k (R06) I/O version not the supported one -> REPORT_VERSION_UNSUPPORTED' (RErr (MkRep $io) 'REPORT_VERSION_UNSUPPORTED')
$io = & $tt; $io.evaluation.engine_version = '0.6.0-sre3'
Check 'R25l (R06) engine version not the supported one (well-formed is not enough) -> REPORT_VERSION_UNSUPPORTED' (RErr (MkRep $io) 'REPORT_VERSION_UNSUPPORTED')
$io = & $tt; $io.notes = @('PRESERVATION_BINDING_NOT_AVAILABLE', 'SOME_NEW_NOTE')
Check 'R25m (R06) an unknown I/O note -> REPORT_IO_NOTE_UNKNOWN' (RErr (MkRep $io) 'REPORT_IO_NOTE_UNKNOWN')
$io = New-IoLike (New-ProdIn) (@{ Classes = $pc.Classes; AssessSource = 'unverified_in_memory'; PresReasons = @('HASH_SOMETHING_ELSE') })
Check 'R25n (R06) an unknown preservation reason -> REPORT_CODE_UNKNOWN' (RErr (MkRep $io) 'REPORT_CODE_UNKNOWN')
$td = [SrpThrowingDict]::new(); $r = MkRep $td   # a dictionary whose lookup throws with a path-like message
Check 'R25o (R06) an unexpected exception -> REPORT_INTERNAL_ERROR; its message is never copied' ((RErr $r 'REPORT_INTERNAL_ERROR') -and (-not ((ConvertTo-Json $r -Depth 6).Contains('alice'))))
$io = & $tt; $io.run_mode = 'debug'
Check 'R25p run_mode outside the closed set -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')

Write-Host '== R26 (SRE-3-R1 R03) other wording'
$r = MkRep $ioP
Check 'R26a report generation success is kept apart from SRUM evaluation success' (Has $r 'レポートの生成：成功（レポートを生成できたことは、SRUMを評価できたことを意味しません')
Check 'R26b rows read vs SRUM completeness: "all readable rows read" says it does not show a complete SRUM record' ((MkRep (New-IoLike (New-AlignedIn) @{ Classes = $cls })).text.Contains('読み取れた行はすべて読み取った（SRUM全体の記録が完全であることは示さない）'))
Check 'R26c an absence reason is not an unconditional absence: NO_UNATTRIBUTED_TRAFFIC_IN_FOCUS says "does not show no traffic"' ((MkRep (New-IoLike (New-AlignedIn) @{ Classes = $cls })).text.Contains('記録がない（通信がなかったことは示さない）（NO_UNATTRIBUTED_TRAFFIC_IN_FOCUS）'))
$okAll = $true
foreach ($sc in @((New-AlignedIn), (New-In), (New-ProdIn))) { $opt = @{ Classes = $cls }; if ($sc.srum_time_basis -ceq 'utc_unconfirmed') { $opt = $pc }; if (-not (MkRep (New-IoLike $sc $opt)).ok) { $okAll = $false } }
Check 'R26d (no false refusal) consistent synthetic and ordinary scenarios are all accepted' $okAll

Write-Host '== R27 (SRE-3-R2 R15) traffic values against the input records'
function BucketOf($Io, [string]$App, [string]$Acc) { return @($Io.evaluation.traffic.buckets | Where-Object { ($_.app_ref -ceq $App) -and ($_.account_ref -ceq $Acc) })[0] }
$io = New-IoLike (New-ProdIn) $pc; (BucketOf $io 'APP_01' 'ACC_01').in_focus_full.sent.known_total = 9000000
Check 'R27a only a byte total changed (300 -> 9000000; counts still self-consistent) -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $bk = BucketOf $io 'APP_01' 'ACC_01'; $tmp = $bk.in_focus_full; $bk.in_focus_full = $bk.in_focus_partial; $bk.in_focus_partial = $tmp
Check 'R27b full / boundary windows swapped inside one bucket -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$in = New-ProdIn; [void]$in.records.Add((Rec 'SR_0007' '2026-09-20T10:00:00Z' '2026-09-20T11:00:00Z' 'APP_01' 'ACC_01' 55 1)); $io = New-IoLike $in $pc
$bk = BucketOf $io 'APP_01' 'ACC_01'; $bk.focus_sent_record_ids = @(@($bk.focus_sent_record_ids | Where-Object { $_ -cne 'SR_0001' }) + @('SR_0007'))
Check 'R27c a focus-sent id replaced by an outside-focus record of the same bucket (same count) -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $sd = (BucketOf $io 'APP_02' 'ACC_01').in_focus_full.sent; $sd.state = 'all_known'; $sd.known_records = 1; $sd.unknown_records = 0; $sd.known_zero_records = 1; $sd.known_total = 0
Check 'R27d an unknown sent value turned into a known 0 (self-consistent) -> REPORT_TRAFFIC_INVALID (unknown is never 0)' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.adapter.input.records[0].bytes_sent = 301
Check 'R27e the input record byte value differs from the evaluated window (input changed after evaluation) -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.adapter.input.records[0].interval_start_utc = '2026-09-29T10:00:00Z'; $io.adapter.input.records[0].interval_end_utc = '2026-09-29T11:00:00Z'
Check 'R27f an input record moved outside the focus (window changes) -> REPORT_TRAFFIC_INVALID' (RErr (MkRep $io) 'REPORT_TRAFFIC_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.adapter.input.focus.start_utc = '2026-10-01T00:00:00'
Check 'R27g input focus not a strict UTC text -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$r = MkRep (New-IoLike (New-ProdIn) $pc); $lm = Section $r '■ ランチャー本体' '■ 関連部品'
Check 'R27h normal boundary overlap kept apart without proration (300 bytes full, 40 bytes boundary) and accepted' ($r.ok -and $lm.Contains('300バイト') -and $lm.Contains('40バイト') -and $lm.Contains('境界にまたがる記録（SRUMの時刻をUTCと仮定した場合）：1件'))
$ovf = & $rpmod { try { Test-SrpWindowEq @{ Records = [decimal]1 } @{ n = 1; sk = 1; su = 0; sz = 0; st = ([decimal][long]::MaxValue + 1); rk = 0; ru = 1; rz = 0; rt = [decimal]0 }; 'none' } catch { [string]$_.Exception.Message } }
Check 'R27i a rebuilt total beyond the 64-bit range -> REPORT_TRAFFIC_INVALID (overflow is refused, not wrapped)' ($ovf -ceq 'SRP:REPORT_TRAFFIC_INVALID')

Write-Host '== R28 (SRE-3-R2 R16) categories and statements follow the input; ordinary results'
$in = New-ProdIn; $in.completeness.preservation = 'complete'
Check 'R28a ordinary result with preservation complete (the I/O never binds the outputs to the set) -> REPORT_PRODUCTION_VALUE_UNEXPECTED' (RErr (MkRep (New-IoLike $in $pc)) 'REPORT_PRODUCTION_VALUE_UNEXPECTED')
$in = New-In; [void]$in.records.Add((Rec 'SR_0001' '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' 'APP_01' 'ACC_01' 0 5)); $io = New-IoLike $in @{ Classes = $cls }
$cc = CatOf $io.evaluation 'C'; $cc.established = $true; $cc.missing = @(); $cc.basis = @('VERIFIED_TARGET_APP_SENT_IN_FOCUS')
Check 'R28b C established without a focus-sent record of a path_verified app (sent 0) -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $cb = CatOf $io.evaluation 'B'; $cb.established = $true; $cb.missing = @(); $cb.basis = @('UNATTRIBUTED_TRAFFIC_IN_FOCUS')
Check 'R28c B established although no unattributed / name-only record lies in the focus -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $cb = CatOf $io.evaluation 'B'; $cb.record_ids = @(@($cb.record_ids) + @('SR_0006'))
Check 'R28d a B record id outside the focus -> REPORT_CATEGORY_INVALID' (RErr (MkRep $io) 'REPORT_CATEGORY_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.evaluation.statements.conditional_observations = @(@($io.evaluation.statements.conditional_observations) + @([pscustomobject]@{ msg_id = 'OBS_TARGET_SENT_TIME_UNCONFIRMED'; text = $cat['OBS_TARGET_SENT_TIME_UNCONFIRMED']; refs = @() }))
Check 'R28e target-sent observation although C is not established -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.evaluation.statements.conditional_observations = @(@($io.evaluation.statements.conditional_observations) + @([pscustomobject]@{ msg_id = 'OBS_NO_TARGET_RECORDS_TIME_UNCONFIRMED'; text = $cat['OBS_NO_TARGET_RECORDS_TIME_UNCONFIRMED']; refs = @() }))
Check 'R28f "no target records" observation without any verified target app (ordinary result) -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.evaluation.statements.conditional_observations = @($io.evaluation.statements.conditional_observations | Where-Object { $_.msg_id -cne 'OBS_UNATTRIBUTED_TIME_UNCONFIRMED' })
Check 'R28g the unattributed-in-focus observation missing although such records exist -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$r = MkRep (New-IoLike (New-AlignedIn) @{ Classes = $cls })
Check 'R28h synthetic C-F evaluation is kept (aligned synthetic scenario: C, D/E, F established and accepted)' ($r.ok -and $r.synthetic_test -and (Has $r '判定 C：成立') -and (Has $r '判定 F：成立'))

Write-Host '== R29 (SRE-3-R2 R17) findings, external record, notes, SRUM A state'
$io = New-IoLike (New-ProdIn) $pc; $io.integrity.external_record = 'absent'
Check 'R29a external record absent but a match value true -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $io.integrity.recheck_performed = $false
Check 'R29b no re-check performed but an external record state present -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $io.integrity.index_matches_record = $false
Check 'R29c a confirmed mismatch (false) next to a preservation that is not failed -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $io.notes = @(@($io.notes) + @('PRESERVATION_INTEGRITY_FAILED'))
Check 'R29d note PRESERVATION_INTEGRITY_FAILED without the mismatch reason -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$in = New-ProdIn; $in.completeness.finding_match = 'unavailable'
Check 'R29e no Assess result (source none) but findings present -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep (New-IoLike $in @{ Classes = $pc.Classes; AssessSource = 'none' })) 'REPORT_CROSS_INCONSISTENT')
$in = New-ProdIn; $in.completeness.finding_match = 'unavailable'; $in.findings.Clear(); $r = MkRep (New-IoLike $in @{ Classes = $pc.Classes; AssessSource = 'none' })
Check 'R29f no Assess result and no finding (ordinary I/O shape) is accepted' ($r.ok -and (Has $r 'Assessの結果は渡されていない'))
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.findings_observed[0].fact_status = 'not_reported'
Check 'R29g a finding that meets the fact conditions marked not_reported (fact_status rule) -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $ff = @($io.evaluation.statements.confirmed_facts | Where-Object { $_.msg_id -ceq 'FACT_INFECTION_FINDING' })[0]; $ff.msg_id = 'FACT_SUPPLEMENTARY_FINDING'; $ff.text = $cat['FACT_SUPPLEMENTARY_FINDING']
Check 'R29h a finding fact of the wrong kind (infection finding stated as supplementary) -> REPORT_STATEMENT_SECTION_INVALID' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.findings_observed[0].role = 'not_detected'
Check 'R29i a detected finding with role not_detected -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.findings_observed[1].account_ref = 'ACC_02'
Check 'R29j a finding account reference that differs from the input -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; (CatOf $io.evaluation 'C').account_refs = @('ACC_09')
Check 'R29k a category account reference unknown to the input -> REPORT_REF_INVALID' (RErr (MkRep $io) 'REPORT_REF_INVALID')
$in = New-AlignedIn; [void]$in.findings.Add((Fnd 'FD_0003' 'K2F_BCREDS_VERIFIED_TEMP' 'E3' 'probable' 'event_utc' '2026-10-01T10:20:00Z' 'ACC_07' $null)); $r = MkRep (New-IoLike $in @{ Classes = $cls })
Check 'R29l a finding-only account (synthetic link, no record of it) is a valid reference and is not refused' $r.ok
$r = MkRep (New-IoLike (New-ProdIn) @{ Classes = $pc.Classes; AssessSource = 'unverified_in_memory'; Parse = 'partially_parsed'; Usage = 'all_readable_rows' })
Check 'R29m SRUM A partially_parsed with every row readable (unresolved ids only) and SRE db_read parsed is accepted' $r.ok
$io = New-IoLike (New-ProdIn) @{ Classes = $pc.Classes; AssessSource = 'unverified_in_memory'; Parse = 'parsed'; Usage = 'some_rows_unreadable_or_unknown' }
Check 'R29n SRUM A parsed but some rows unreadable with db_read parsed -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $io.source_state = $null
Check 'R29o no SRUM A analysis state while SRE says the rows were read (db_read parsed) -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $io.notes = @($io.notes | Where-Object { $_ -cne 'ASSESS_SOURCE_UNVERIFIED' })
Check 'R29p unverified Assess source without its note -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$in = New-AlignedIn; $in.completeness.preservation = 'failed'; $io = New-IoLike $in @{ Classes = $cls; PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED') }
$io.evaluation.statements.confirmed_facts = @([pscustomobject]@{ msg_id = 'FACT_INFECTION_FINDING'; text = $cat['FACT_INFECTION_FINDING']; refs = @('FD_0001') })
Check 'R29q SRUM not evaluable (A) with a confirmed fact -> refused (fact for a not_reported finding)' (RErr (MkRep $io) 'REPORT_STATEMENT_SECTION_INVALID')
$r = MkRep (New-IoLike (New-ProdIn) $pc)
Check 'R29r (R17 wording) the preservation line names both sources; the external record line is the one SRE checked now' ((Has $r 'SRUM Aの保全セットの記録と、SREが今回確認した外部の記録を合わせた判定') -and (Has $r 'SREが今回確認した外部の記録：外部の記録あり'))

Write-Host '== R30 (SRE-3-R2 R18) coverage limitations under unconfirmed UTC'
$r = MkRep (New-IoLike (New-ProdIn) $pc); $lims = Section $r '◆ 評価の制約' '【5.'
Check 'R30a unconfirmed UTC: LIM_COVERAGE_GAP carries the UTC assumption note' $lims.Contains($cat['LIM_COVERAGE_GAP'] + '［SRUMの時刻をUTCと仮定した判定］')
$in = New-ProdIn; $in.completeness.focus_coverage = 'outside_retention'; $r = MkRep (New-IoLike $in $pc); $lims = Section $r '◆ 評価の制約' '【5.'
Check 'R30b unconfirmed UTC: LIM_COVERAGE_RETENTION carries the UTC assumption note' $lims.Contains($cat['LIM_COVERAGE_RETENTION'] + '［SRUMの時刻をUTCと仮定した判定］')
$in = New-AlignedIn; $in.completeness.focus_coverage = 'gap_in_records'; $r = MkRep (New-IoLike $in @{ Classes = $cls }); $lims = Section $r '◆ 評価の制約' '【5.'
Check 'R30c confirmed UTC (synthetic): LIM_COVERAGE_GAP without the note' ($lims.Contains($cat['LIM_COVERAGE_GAP']) -and (-not $lims.Contains('UTCと仮定')))

Write-Host '== R32 (SRE-3-R2a R17-a) role / collection strength per Get-SreFindingRole; statement ACC / SR references'
$evm = Get-Module NIKKE-SrumEvaluation
$evLed = & $evm { $script:Ledger }; $evG = & $evm { $script:GradeRank }; $evS = & $evm { $script:StatusRank }
$rpCls = & $rpmod { $script:SrpFindingClass }; $rpG = & $rpmod { $script:SrpGradeRank }; $rpS = & $rpmod { $script:SrpStatusRank }
$tblOk = $true
foreach ($k in $evLed.Keys) { $w = $rpCls[$k]; if ($null -eq $w) { $w = 'not_used' }; if ($w -cne $evLed[$k][2]) { $tblOk = $false } }
foreach ($k in $rpCls.Keys) { if (-not $evLed.Contains($k)) { $tblOk = $false } }
foreach ($p in @(@($evG, $rpG), @($evS, $rpS))) { if ($p[0].Count -ne $p[1].Count) { $tblOk = $false }; foreach ($k in $p[0].Keys) { if ($p[1][$k] -ne $p[0][$k]) { $tblOk = $false } } }
Check ('R32a the report class table equals the evaluator ledger class column (' + $evLed.Count + ' codes; unlisted = not_used) and its grade / status ranks') $tblOk
function ObOf($Ev, [string]$Id) { return @($Ev.findings_observed | Where-Object { $_.finding_id -ceq $Id })[0] }
function Move-FactRef($Ev, [string]$Id, [string]$From, [string]$To) {
    # keeps the statements self-consistent with a forged role: the finding moves from one fact kind to another
    $cf = [System.Collections.Generic.List[object]]::new()
    foreach ($s in @($Ev.statements.confirmed_facts)) {
        if ($s.msg_id -ceq $From) { $s.refs = @(@($s.refs) | Where-Object { $_ -cne $Id }); if (@($s.refs).Count -eq 0) { continue } }
        $cf.Add($s)
    }
    $dst = @($cf | Where-Object { $_.msg_id -ceq $To })
    if ($dst.Count -gt 0) { $dst[0].refs = @(@($dst[0].refs) + @($Id)) } else { $cf.Add([pscustomobject]@{ msg_id = $To; text = $cat[$To]; refs = @($Id) }) }
    $Ev.statements.confirmed_facts = $cf.ToArray()
}
function New-RoleIn($F3) { $in = New-AlignedIn; [void]$in.findings.Add($F3); return $in }
$fSup = Fnd 'FD_0003' 'CODE_CACHE_KEY_VERIFIED' 'E3' 'probable' 'unavailable' $null $null $null
$fNam = Fnd 'FD_0003' 'K2F_BCREDS_NAME_IN_TARGET_TEMP' 'E2' 'suspected' 'event_utc' '2026-10-01T10:20:00Z' 'ACC_01' 'APP_01'
$fLim = Fnd 'FD_0003' 'K2F_BCREDS_USN_RECORD' 'E2' 'suspected' 'event_utc' '2026-10-01T10:20:00Z' 'ACC_01' 'APP_01'
$fNot = Fnd 'FD_0003' 'LAUNCHER_JS_NAME_ONLY' 'E1' 'suspected' 'unavailable' $null $null $null
$okAll = $true; $roles = @()
foreach ($f in @($fSup, $fNam, $fLim, $fNot)) { $io = New-IoLike (New-RoleIn $f) @{ Classes = $cls }; $r = MkRep $io; $o = ObOf $io.evaluation 'FD_0003'; $roles += ($o.role + '/' + $o.collection_strength); if (-not $r.ok) { $okAll = $false } }
Check ('R32b legitimate roles are accepted unchanged (supplementary, collection name_only, collection support_insufficient, not_used): ' + ($roles -join ', ')) ($okAll -and (($roles -join ',') -ceq 'supplementary/,d_basis/name_only,d_basis/support_insufficient,not_used/'))
$io = New-IoLike (New-RoleIn $fSup) @{ Classes = $cls }; (ObOf $io.evaluation 'FD_0003').role = 'd_basis'; Move-FactRef $io.evaluation 'FD_0003' 'FACT_SUPPLEMENTARY_FINDING' 'FACT_INFECTION_FINDING'
Check 'R32c supplementary finding forged as d_basis AND restated as an infection finding fact (statements consistent) -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-RoleIn $fNam) @{ Classes = $cls }; (ObOf $io.evaluation 'FD_0003').collection_strength = 'supported'; Move-FactRef $io.evaluation 'FD_0003' 'FACT_COLLECTION_NAME_ONLY' 'FACT_COLLECTION_SUPPORTED'
Check 'R32d collection_name forged as supported AND restated as a supported collection fact -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-RoleIn $fLim) @{ Classes = $cls }; (ObOf $io.evaluation 'FD_0003').collection_strength = 'supported'; Move-FactRef $io.evaluation 'FD_0003' 'FACT_COLLECTION_LIMITED' 'FACT_COLLECTION_SUPPORTED'
Check 'R32e collection_support below E3 / probable forged as supported AND restated as a supported collection fact -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$fLimU = Fnd 'FD_0003' 'K2F_BCREDS_VERIFIED_TEMP' 'E3' 'probable' 'event_utc' '2026-10-01T10:20:00Z' 'ACC_01' 'APP_01' 'unverified'
$io = New-IoLike (New-RoleIn $fLimU) @{ Classes = $cls }; $o = ObOf $io.evaluation 'FD_0003'; $base = ($o.collection_strength -ceq 'support_insufficient') -and ($o.fact_status -ceq 'unverified_report')
$o.collection_strength = 'supported'
Check 'R32f collection_support E3 / probable but unverified integrity (support_insufficient, unverified report) forged as supported -> REPORT_FINDING_INVALID' ($base -and (RErr (MkRep $io) 'REPORT_FINDING_INVALID'))
$io = New-IoLike (New-RoleIn $fNot) @{ Classes = $cls }; $o = ObOf $io.evaluation 'FD_0003'; $o.role = 'supplementary'; $o.fact_status = 'confirmed_fact'; Move-FactRef $io.evaluation 'FD_0003' '-' 'FACT_SUPPLEMENTARY_FINDING'
Check 'R32g not_used finding promoted to a confirmed supplementary fact (role, fact_status and statement all forged) -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-RoleIn $fSup) @{ Classes = $cls }; (ObOf $io.evaluation 'FD_0003').sre_class = 'infection_strong'
Check 'R32h SRE class of a finding differing from the ledger class of its code -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.statements.inferences[0].refs = @(@($io.evaluation.statements.inferences[0].refs) + @('ACC_09'))
Check 'R32i a statement naming an account that is in no input record or finding -> REPORT_REF_INVALID' (RErr (MkRep $io) 'REPORT_REF_INVALID')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.statements.inferences[0].refs = @(@($io.evaluation.statements.inferences[0].refs) + @('SR_0099'))
Check 'R32j a statement naming a record id that is not in the input -> REPORT_REF_INVALID' (RErr (MkRep $io) 'REPORT_REF_INVALID')
$in = New-AlignedIn; [void]$in.findings.Add((Fnd 'FD_0003' 'K2F_BCREDS_VERIFIED_TEMP' 'E3' 'probable' 'event_utc' '2026-10-01T10:20:00Z' 'ACC_07' $null)); $io = New-IoLike $in @{ Classes = $cls }
$accRefs = @(foreach ($sec in @('confirmed_facts', 'inferences', 'cannot_confirm', 'limitations', 'conditional_observations')) { foreach ($s in @($io.evaluation.statements.$sec)) { @($s.refs) | Where-Object { ($_ -cmatch '^ACC_') -or ($_ -cmatch '^SR_') } } })
$io.evaluation.statements.inferences[0].refs = @(@($io.evaluation.statements.inferences[0].refs) + @('ACC_07', 'ACC_01', 'SR_0001'))
Check ('R32k the membership check does not refuse a finding-only account (ACC_07), a record account (ACC_01) or an input record (SR_0001) at the place where ACC_09 / SR_0099 are refused (evaluator statements themselves name no ACC / SR: ' + $accRefs.Count + ')') (((MkRep $io).ok) -and ($accRefs.Count -eq 0))

Write-Host '== R33 (SRE-4c) CR-1 states in the report: only what the CR-1 checks allow; run state and UTC never promoted'
function PcCr1([hashtable]$Cr1, [hashtable]$More = @{}) { $h = @{}; foreach ($k in $pc.Keys) { $h[$k] = $pc[$k] }; $h['Cr1'] = $Cr1; foreach ($k in $More.Keys) { $h[$k] = $More[$k] }; return $h }
$adopt = @{ Binding = 'confirmed'; Decision = 'adopted_cr1_covered'; RecCov = 'covered'; FocusSame = $true; RecTol = 60; DerivedTol = 60; RecExt = 'match' }
function New-Cr1ProdIn { $in = New-ProdIn; $in.completeness.focus_coverage = 'covered'; $in.completeness.preservation = 'complete'; return $in }
$r = MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt))
Check 'R33a ordinary result with CR-1 covered (adopted under the 5 conditions) and complete (binding confirmed by SRE): accepted, not synthetic; adoption, binding limits and run state shown' ($r.ok -and (-not $r.synthetic_test) -and (Has $r 'カバレッジの採用：採用') -and (Has $r 'SREが確認した：外部の記録・今の一覧ファイル') -and (Has $r '同じ権限による書き換えは検出できない') -and (Has $r 'Parserの実行の成否：未確認') -and (Has $r '読み取れた記録から推定した区間についての判定') -and (Has $r 'U-5'))
$a2 = @{}; foreach ($k in $adopt.Keys) { $a2[$k] = $adopt[$k] }; $a2.FocusSame = $false
Check 'R33b adoption claimed although the evaluation focus differs from the record focus -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $a2))) 'REPORT_CROSS_INCONSISTENT')
$a2 = @{}; foreach ($k in $adopt.Keys) { $a2[$k] = $adopt[$k] }; $a2.DerivedTol = 30
Check 'R33c adoption claimed although the CSV tolerance differs from the record tolerance -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $a2))) 'REPORT_CROSS_INCONSISTENT')
$in = New-ProdIn; $in.completeness.preservation = 'complete'
Check 'R33d ordinary complete with a valid record but binding not_confirmed -> REPORT_PRODUCTION_VALUE_UNEXPECTED (complete needs SRE''s own binding)' (RErr (MkRep (New-IoLike $in (PcCr1 @{ Binding = 'not_confirmed' }))) 'REPORT_PRODUCTION_VALUE_UNEXPECTED')
$io = New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt); $io.integrity.external_record = 'absent'; $io.integrity.index_matches_record = $null
Check 'R33e binding confirmed but no strict external record -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) (PcCr1 @{}); $io.cr1.parser_run_state = 'completed'
Check 'R33f parser_run_state other than unconfirmed (no L-07 yet) -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.cr1.producer_state = 'legacy_confirmed_no_record'
Check 'R33g producer state legacy_confirmed_no_record (not producible in SRE-4) -> REPORT_VALUE_INVALID' (RErr (MkRep $io) 'REPORT_VALUE_INVALID')
$io = New-IoLike (New-ProdIn) (PcCr1 @{}); $io.notes = @($io.notes | Where-Object { $_ -cne 'PARSER_RUN_STATE_UNCONFIRMED' })
Check 'R33h the run-state note missing -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $io.cr1.record_tolerance_minutes = 60
Check 'R33i producer unknown (no record) but a record field present -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) (PcCr1 @{ Binding = 'mismatch' })
Check 'R33j binding mismatch while the preservation is not failed -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-AlignedIn) @{ Classes = $cls }; $io.evaluation.findings_observed[0].sre_class = @($io.evaluation.findings_observed[0].sre_class)
Check 'R33k (R2a residual) sre_class given as a list holding the right class -> REPORT_FINDING_INVALID' (RErr (MkRep $io) 'REPORT_FINDING_INVALID')
$io = New-IoLike (New-ProdIn) $pc; $io.contract = 'nikke-sre-io-result/sre3r1-0.4'; $io.io_version = '0.4.0-sre3r1'
Check 'R33l the SRE-3 I/O contract sre3r1-0.4 is no longer accepted (recorded incompatibility) -> REPORT_IO_CONTRACT_UNSUPPORTED' (RErr (MkRep $io) 'REPORT_IO_CONTRACT_UNSUPPORTED')
$in = New-Cr1ProdIn; $in.srum_time_basis = 'utc_confirmed'
Check 'R33m UTC confirmed stays refused in an ordinary result even with a valid record and adopted coverage -> REPORT_PRODUCTION_VALUE_UNEXPECTED' (RErr (MkRep (New-IoLike $in (PcCr1 $adopt))) 'REPORT_PRODUCTION_VALUE_UNEXPECTED')
$io = New-IoFail @('SRE_IO_CR1_RECORD_INVALID'); $io.cr1 = [pscustomobject]@{ producer_state = 'cr1_record_valid' }
$rf = MkRep (New-IoFail @('SRE_IO_CR1_OUTPUT_HASH_MISMATCH'))
Check 'R33n I/O failure: a cr1 object next to it -> REPORT_VALUE_INVALID; a CR-1 failure code is reported as an I/O failure (no evaluation)' ((RErr (MkRep $io) 'REPORT_VALUE_INVALID') -and $rf.ok -and ($rf.report_kind -ceq 'io_failed') -and (Has $rf 'SRE_IO_CR1_OUTPUT_HASH_MISMATCH'))
$io = New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt); $io.notes = @($io.notes | Where-Object { $_ -cne 'FOCUS_COVERED_CR1_CONDITIONS_MET' })
Check 'R33o adoption without its note -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$in = New-ProdIn; $in.completeness.focus_coverage = 'not_evaluated'; $r = MkRep (New-IoLike $in (PcCr1 @{ Decision = 'contradicts_csv'; Notes = @(); Binding = 'not_confirmed'; RecCov = 'gap_in_records' }))
Check 'R33p a CR-1 / CSV contradiction is shown as "not adopted" with its reason (not_evaluated)' ($r.ok -and (Has $r '採用しない（CR-1の記録の判定とCSVの区間の判定が矛盾する）'))

Write-Host '== R34 (SRE-4-R1) working copy apart from the list binding; preservation and coverage consistency'
$r = MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt))
Check 'R34a confirmed binding no longer claims the working-copy row in its own line; the working copy is shown on its own (matched)' ($r.ok -and (Has $r '一覧の形式も正しい（作業用コピーの識別は次の行）') -and (Has $r '作業用コピー（SRUDB.dat）の識別：解析記録の作業用コピーのハッシュが、解析に使った一覧のSRUDB.datの行と一致') -and (-not (Has $r 'SRUDB.datの作業用コピーの行も対応する')))
$in = New-ProdIn; $in.completeness.db_read = 'parse_failed'; $in.completeness.focus_coverage = 'not_evaluated'; $in.completeness.preservation = 'complete'
$r = MkRep (New-IoLike $in (PcCr1 @{ Binding = 'confirmed'; Wc = 'not_recorded'; RecCov = 'not_evaluated' }))
Check 'R34b no working-copy hash (DB not read): accepted with binding confirmed for the list; working copy shown as "not compared"' ($r.ok -and (Has $r '作業用コピー（SRUDB.dat）の識別：解析記録に作業用コピーのハッシュがない（照合していない'))
$a2 = @{}; foreach ($k in $adopt.Keys) { $a2[$k] = $adopt[$k] }; $a2.Wc = 'not_recorded'
Check 'R34c readable DB with a valid record but no working-copy hash (against the fixed Parser rule) -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $a2))) 'REPORT_CROSS_INCONSISTENT')
$a2 = @{}; foreach ($k in $adopt.Keys) { $a2[$k] = $adopt[$k] }; $a2.Wc = 'not_checked'
$io = New-IoLike (New-ProdIn) (PcCr1 @{ Binding = 'not_confirmed'; Wc = 'mismatch' })
Check 'R34d confirmed binding with an unchecked working copy, or a working-copy mismatch without a binding mismatch -> REPORT_CROSS_INCONSISTENT' ((RErr (MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $a2))) 'REPORT_CROSS_INCONSISTENT') -and (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT'))
$a2 = @{}; foreach ($k in $adopt.Keys) { $a2[$k] = $adopt[$k] }; $a2.RecExt = 'no_external_record'
Check 'R34e binding confirmed while the Parser said no_external_record -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $a2))) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt); $io.cr1.record_preserved_set_complete = $false
Check 'R34f preservation complete while the Parser set check says not complete -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt); $io.coverage.derived_status = 'gap_in_records'
Check 'R34g adoption claimed while the CSV reconstruction says gap_in_records -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt); $io.source_state.srum_a.parse_status = 'parse_failed'; $io.source_state.sre_scope.usage_read = 'not_read'
Check 'R34h adoption claimed while the DB was not read -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$in = New-Cr1ProdIn; $in.completeness.preservation = 'failed'; $in.completeness.focus_coverage = 'covered'
$a2 = @{}; foreach ($k in $adopt.Keys) { $a2[$k] = $adopt[$k] }; $a2.Binding = 'mismatch'; $a2.Wc = 'matched'
$io = New-IoLike $in (PcCr1 $a2 @{ PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED') })
Check 'R34i confirmed preserved-set mismatch with covered adopted -> REPORT_CROSS_INCONSISTENT (the record coverage is never used then)' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$in = New-ProdIn; $in.completeness.preservation = 'failed'; $in.completeness.focus_coverage = 'not_evaluated'
$r = MkRep (New-IoLike $in (PcCr1 @{ Binding = 'mismatch' } @{ PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED') }))
$io = New-IoLike $in (PcCr1 @{ Binding = 'mismatch'; Decision = 'cr1_and_csv_agree_not_covered' } @{ PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED') })
Check 'R34j preserved-set mismatch: the "not adopted" decision is shown with its reason; any other decision next to a mismatch -> REPORT_CROSS_INCONSISTENT' ($r.ok -and (Has $r '採用しない（保全セットとの不一致が確認されたため') -and (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT'))
$in = New-ProdIn; $in.completeness.db_read = 'parse_failed'; $in.completeness.focus_coverage = 'not_evaluated'
$io = New-IoLike $in (PcCr1 @{ Binding = 'not_confirmed'; RecCov = 'gap_in_records' })
Check 'R34k DB not read but the record coverage is not not_evaluated -> REPORT_CROSS_INCONSISTENT' (RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT')
$io = New-IoLike (New-ProdIn) $pc; $r0 = MkRep $io
Check 'R34l no-record path unchanged: working copy not shown, binding not_available, constraints kept' ($r0.ok -and (-not (Has $r0 '作業用コピー（SRUDB.dat）の識別')) -and (Has $r0 'CR-1の解析記録なし') -and ($io.cr1.working_copy_check -ceq 'not_available'))
Write-Host '== R35 (SRE-5) L-07 run state from the I/O layer'
$io = New-IoLike (New-ProdIn) $pc; $io.cr1.parser_run_state = 'launcher_observed_completed'
$io2 = New-IoLike (New-ProdIn) $pc; $io2.cr1.parser_run_state = 'recorded_completed_unobserved'
$io3 = New-IoLike (New-ProdIn) $pc; $io3.l07.record_state = 'present'
Check 'R35a an "observed" run state never comes from the I/O layer -> REPORT_VALUE_INVALID; a recorded state without a record -> REPORT_CROSS_INCONSISTENT; a record state without its facts -> REPORT_VALUE_INVALID' ((RErr (MkRep $io) 'REPORT_VALUE_INVALID') -and (RErr (MkRep $io2) 'REPORT_CROSS_INCONSISTENT') -and (RErr (MkRep $io3) 'REPORT_VALUE_INVALID'))
$r = MkRep (New-IoLike (New-ProdIn) $pc)
Check 'R35b no completion record: the run state line says unconfirmed because the L4 completion record is missing' ($r.ok -and (Has $r 'Parserの実行の成否：未確認（L4の完了記録がない'))
Write-Host '== R36 (SRE-5 R2) negative checks of the SRUM B / observation / note guards'
$sbPart = [pscustomobject][ordered]@{ provided = $true; state = 'partial'; acquisition_status = 'PARTIAL'; record_protection = 'admin_only'; effect = 'partial_applied' }
$io = New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt); $okBase = (MkRep $io).ok; $io.srumb = $sbPart; $io.notes = @(@($io.notes) | Where-Object { $_ -cne 'SRUMB_NOT_PROVIDED' }) + @('SRUMB_PARTIAL_APPLIED')   # baseline: an accepted complete preservation (R33a)
$ioB = New-IoLike (New-ProdIn) $pc; $ioB.srumb.state = 'complete'
$ioC = New-IoLike (New-ProdIn) $pc; $ioC.srumb = [pscustomobject][ordered]@{ provided = $true; state = 'complete'; acquisition_status = 'PARTIAL'; record_protection = 'admin_only'; effect = 'no_change' }; $ioC.notes = @(@($ioC.notes) | Where-Object { $_ -cne 'SRUMB_NOT_PROVIDED' }) + @('SRUMB_COMPLETE_REPORTED')
$ioF = New-IoLike (New-ProdIn) $pc; $ioF.srumb = [pscustomobject][ordered]@{ provided = $true; state = 'complete'; acquisition_status = 'COMPLETE'; record_protection = $null; effect = 'no_change' }; $ioF.notes = @(@($ioF.notes) | Where-Object { $_ -cne 'SRUMB_NOT_PROVIDED' }) + @('SRUMB_COMPLETE_REPORTED')
$r36 = @($io, $ioB, $ioC, $ioF | ForEach-Object { (@((MkRep $_).errors) -join '+') + '/' + $_.adapter.input.completeness.preservation })
Check ('R36a SRUM B: partial_applied next to a complete preservation -> REPORT_CROSS_INCONSISTENT; values while not provided -> REPORT_CROSS_INCONSISTENT; complete with PARTIAL status, or without record protection -> REPORT_VALUE_INVALID [' + ($r36 -join ' ') + ']') ((RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT') -and (RErr (MkRep $ioB) 'REPORT_CROSS_INCONSISTENT') -and (RErr (MkRep $ioC) 'REPORT_VALUE_INVALID') -and (RErr (MkRep $ioF) 'REPORT_VALUE_INVALID') -and $okBase -and ($io.adapter.input.completeness.preservation -ceq 'complete'))
$io = New-IoLike (New-ProdIn) $pc; $io.l07.observation = 'matched'
$io2 = New-IoLike (New-ProdIn) $pc; $io2.l07.observation = 'observed'
Check 'R36b observation "matched" without a present completion record -> REPORT_CROSS_INCONSISTENT; an unknown observation value -> REPORT_VALUE_INVALID' ((RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT') -and (RErr (MkRep $io2) 'REPORT_VALUE_INVALID'))
$io = New-IoLike (New-ProdIn) $pc; $io.notes = @(@($io.notes) | Where-Object { $_ -cne 'SRUMB_NOT_PROVIDED' })
$io2 = New-IoLike (New-ProdIn) $pc; $io2.notes = @($io2.notes) + @('L07_RECORDED_COMPLETED_UNOBSERVED')
$io3 = New-IoLike (New-ProdIn) $pc; $io3.notes = @(@($io3.notes) | Where-Object { $_ -cne 'L07_RECORD_ABSENT' })
Check 'R36c the L07_* / SRUMB_* notes must equal the facts: a missing SRUMB_NOT_PROVIDED, an extra L07_RECORDED_COMPLETED_UNOBSERVED, a missing L07_RECORD_ABSENT -> REPORT_CROSS_INCONSISTENT' ((RErr (MkRep $io) 'REPORT_CROSS_INCONSISTENT') -and (RErr (MkRep $io2) 'REPORT_CROSS_INCONSISTENT') -and (RErr (MkRep $io3) 'REPORT_CROSS_INCONSISTENT'))

Write-Host '== U (PM-UX-TEXT-001-SRE) user part: plain Japanese first, the technical appendix unchanged after it'
$script:TechMark = '＜技術情報（調査担当者向け）＞'
function UserPart($R) { if (($null -eq $R) -or (-not $R.ok) -or ($null -eq $R.text)) { return '' }; $i = $R.text.IndexOf($script:TechMark); if ($i -lt 0) { return '' }; return $R.text.Substring(0, $i) }
function TechPart($R) { if (($null -eq $R) -or (-not $R.ok) -or ($null -eq $R.text)) { return '' }; $i = $R.text.IndexOf($script:TechMark); if ($i -lt 0) { return '' }; return $R.text.Substring($i) }
function InOrder([string]$T, [string[]]$Parts) { $p = -1; foreach ($s in $Parts) { $i = $T.IndexOf($s); if ($i -le $p) { return $false }; $p = $i }; return $true }
function Set-SrumB($Io, [string]$State, [string]$Prot) {
    $st = $(if ($State -ceq 'partial') { 'PARTIAL' } else { 'COMPLETE' }); $eff = $(if ($State -ceq 'partial') { 'partial_applied' } else { 'no_change' })
    $Io.srumb = [pscustomobject][ordered]@{ provided = $true; state = $State; acquisition_status = $st; record_protection = $Prot; effect = $eff }
    $n = @(@($Io.notes) | Where-Object { $_ -cne 'SRUMB_NOT_PROVIDED' }); $n += $(if ($State -ceq 'partial') { 'SRUMB_PARTIAL_APPLIED' } else { 'SRUMB_COMPLETE_REPORTED' }); if ($Prot -cne 'admin_only') { $n += 'SRUMB_RECORD_PROTECTION_LIMITED' }
    $Io.notes = $n; return $Io
}
function Set-L07Present($Io, [string]$Obs) {
    # a valid L4 completion record (I/O New-SioL07Out shape) next to a valid CR-1 record; record-only or a matched observation
    $Io.l07.record_state = 'present'; $Io.l07.planned_exit_code = 0; $Io.l07.import_status = 'completed'; $Io.l07.import_exit_code = 0; $Io.l07.import_external_record = 'created'
    $Io.l07.parser_status = 'parser_completed'; $Io.l07.parse_status = $Io.source_state.srum_a.parse_status; $Io.l07.preserved_set_complete = $true; $Io.l07.work_area = 'cleaned'; $Io.l07.result_text_state = 'created'; $Io.l07.observation = $Obs
    $Io.cr1.parser_run_state = 'recorded_completed_unobserved'
    $Io.notes = @(@($Io.notes) | Where-Object { ($_ -cne 'L07_RECORD_ABSENT') -and ($_ -cne 'PARSER_RUN_STATE_UNCONFIRMED') }) + @('L07_RECORDED_COMPLETED_UNOBSERVED'); return $Io
}
$uHeads = @('【調査結果】', '【主な調査所見】', '【今後の対応】', '【調査範囲と重要な制限事項】')
$uProd = MkRep (New-IoLike (New-ProdIn) $pc)                                                   # ordinary: B, UTC unconfirmed
$inN = New-ProdIn; $inN.completeness.preservation = 'failed'
$uNe = MkRep (New-IoLike $inN @{ Classes = $pc.Classes; AssessSource = 'unverified_in_memory'; PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED') })   # not evaluable
$uIo = MkRep (New-IoFail @('SRE_IO_FOLDER_MISSING')); $uPf = MkRep (New-IoFail @('SRE_IO_L07_PARSER_FAILED_RECORDED'))
$uAl = MkRep (New-IoLike (New-AlignedIn) @{ Classes = $cls })                                   # synthetic: C-F, UTC confirmed
$inP = New-ProdIn; $inP.completeness.db_read = 'partially_parsed'
$uPp = MkRep (New-IoLike $inP @{ Classes = $pc.Classes; AssessSource = 'unverified_in_memory'; Parse = 'partially_parsed'; Usage = 'some_rows_unreadable_or_unknown' })
$inZ = New-ProdIn; $inZ.records = [System.Collections.ArrayList]@((Rec 'SR_0006' '2026-09-20T12:00:00Z' '2026-09-20T13:00:00Z' 'APP_04' 'ACC_01' 77 7)); $inZ.findings = [System.Collections.ArrayList]::new(); $inZ.completeness.finding_match = 'unavailable'
$uNone = MkRep (New-IoLike $inZ @{ Classes = $pc.Classes; AssessSource = 'none' })            # nothing established, no Assess
$uLim = MkRep (New-IoLike $big)
$uAll = @($uProd, $uNe, $uIo, $uPf, $uAl, $uPp, $uNone, $uLim)
Check ('U01 every report (evaluated / not evaluable / I/O failure / Parser failure / synthetic / partial / none / limit) opens with the four user sections in order, then the technical appendix with the former sections [' + (@($uAll | ForEach-Object { $_.ok }) -join ',') + ']') (@($uAll | Where-Object { -not ($_.ok -and (InOrder $_.text (@($uHeads) + @($script:TechMark, '【1. 調査の状態】', '【5. 評価の前提（技術的な補足）】')))) }).Count -eq 0)
$rxCode = '[A-Z][A-Z0-9]*_[A-Z0-9_]{2,}'
$uLeak = @(foreach ($r in $uAll) { $u = UserPart $r; foreach ($bad in @('判定 ', 'A〜F', 'APP_', 'ACC_', 'FD_', 'SR_0', 'CR-1', 'L4', 'limit_exceeded', 'not_evaluable', 'evaluated', 'U-5', 'レポートの版', '評価器の版', 'nikke-', 'Assess', 'Parser', 'SRUM B', 'private')) { if ($u.Contains($bad)) { $bad } }; if ([regex]::IsMatch($u, $rxCode)) { 'CODE' } })
Check ('U02 the user part holds no category letters, aliases, state values, versions or fixed codes (they stay in the appendix) [' + ($uLeak -join ',') + ']') ($uLeak.Count -eq 0)
Check 'U03 not evaluable: "could not be evaluated" with its plain reason, never "no traffic / no leak", no "nothing applies" line; the appendix still shows A established and the reason code' ((UserPart $uNe).Contains('を評価できませんでした。理由：記録の保全（コピー）に失敗した、または保全した記録に矛盾がある') -and (UserPart $uNe).Contains('・調べる予定だったもの：') -and (-not (UserPart $uNe).Contains('・調べたもの：')) -and (-not (UserPart $uNe).Contains('UTCと仮定した条件付きのもの')) -and (UserPart $uNe).Contains('通信がなかった、または情報流出がなかったという意味ではありません')  -and (UserPart $uNe).Contains('SRUMを評価できなかったため、感染の痕跡の調査結果との照らし合わせは行っていません') -and (-not (UserPart $uNe).Contains('いずれにも当てはまりませんでした')) -and (TechPart $uNe).Contains('判定 A：成立') -and (TechPart $uNe).Contains('INTEGRITY_MISMATCH_CONFIRMED') -and ($uNe.report_kind -ceq 'not_evaluable'))
Check 'U04 I/O failure / recorded Parser failure: "not evaluated" (not 0 bytes, not "nothing applies"); the Parser failure is named; codes only in the appendix' ((UserPart $uIo).Contains('評価は行っていません') -and (UserPart $uIo).Contains('0 バイトという意味ではありません') -and (-not (UserPart $uIo).Contains('SRE_IO_FOLDER_MISSING')) -and (TechPart $uIo).Contains('SRE_IO_FOLDER_MISSING') -and (UserPart $uPf).Contains('解析ツールが処理の失敗を記録している') -and ($uPf.report_kind -ceq 'io_failed'))
$bCat = CatOf (New-IoLike (New-ProdIn) $pc).evaluation 'B'
Check ('U05 ordinary B (established=' + $bCat.established + ', conditional=' + $bCat.conditional + '): unattributed traffic named in plain words, "not enough to say infection or leak", conditional marker follows the category; the appendix keeps the category') ($bCat.established -and (UserPart $uProd).Contains('どのアプリによるものか特定できない通信') -and (UserPart $uProd).Contains('これだけで感染や情報流出があったとは言えません') -and ((UserPart $uProd).Contains('（条件付きの判定です。') -eq [bool]$bCat.conditional) -and (TechPart $uProd).Contains('判定 B：'))
$noneB = CatOf (New-IoLike $inZ @{ Classes = $pc.Classes; AssessSource = 'none' }).evaluation 'B'
Check ('U06 nothing established: "no record matched the categories", explicitly not safe / not uninfected / not no traffic; no Assess -> said so [ok=' + $uNone.ok + ' B est=' + $noneB.established + ']') ((-not $noneB.established) -and (UserPart $uNone).Contains('評価できた判定では、このレポートの判定区分のいずれにも当てはまりませんでした。これは、安全である、感染していない、通信がなかったという意味ではありません。（一部の判定は行っていません。') -and (UserPart $uNone).Contains('重点期間に関係する通信の記録は、どのアプリについてもありませんでした。記録がないことは、通信がなかったことを意味しません。（期間の判定は、SRUMの時刻を世界標準時（UTC）と仮定したものです）') -and (UserPart $uNone).Contains('感染の痕跡の調査結果は渡されていないため') -and (Has $uNone '見出しの区分：なし'))
$sz = @(& $rpmod { @((Format-SrpSize 0), (Format-SrpSize 1023), (Format-SrpSize 1024), (Format-SrpSize 1536), (Format-SrpSize 1048575), (Format-SrpSize 1048576), (Format-SrpSize ([decimal]5 * 1024 * 1024 * 1024)), (Format-SrpSize ([decimal]1024 * 1024 * 1024 * 1024 * 2048))) })
Check ('U07 sizes for users (1 KB = 1,024 B, one decimal): ' + ($sz -join ' | ')) (($sz -join '|') -ceq '0 バイト|1,023 バイト|約1.0 KB|約1.5 KB|約1.0 MB|約1.0 MB|約5.0 GB|約2,048.0 TB')
$up = UserPart $uProd
Check 'U08 traffic in the user part keeps send / receive apart, unknown is "unknown" (not 0), a recorded 0 is "recorded value", the boundary records are shown apart; the exact bytes stay in the appendix' ($up.Contains('送信 300 バイト／受信 20 バイト') -and $up.Contains('送信 不明（0とは扱いません）／受信 3 バイト') -and $up.Contains('送信 0 バイト（記録上の値。通信がなかったことは示しません）／受信 0 バイト（記録上の値。通信がなかったことは示しません）') -and $up.Contains('重点期間の境界にまたがる記録（1件。上の集計には含まず、按分もしていません）：送信 40 バイト／受信 0 バイト（記録上の値。通信がなかったことは示しません）') -and (TechPart $uProd).Contains('送信：300バイト（記録された値の合計）'))
$inK = New-ProdIn; [void]$inK.records.Add((Rec 'SR_0007' '2026-10-01T14:00:00Z' '2026-10-01T15:00:00Z' 'APP_01' 'ACC_01' 1572864 5368709120))
$uK = MkRep (New-IoLike $inK $pc)
Check 'U09 large values: shown as MB / GB for users (send / receive apart), exact bytes kept in the appendix' ((UserPart $uK).Contains('送信 約1.5 MB／受信 約5.0 GB') -and (TechPart $uK).Contains('送信：1,573,164バイト') -and (TechPart $uK).Contains('受信：5,368,709,140バイト'))
Check 'U10 UTC unconfirmed: the user part states the UTC assumption; confirmed (synthetic) never says "UTCと仮定"; the time-alignment not done is stated only when F is not evaluable' ((UserPart $uProd).Contains('UTCと仮定した条件付きのもの') -and (UserPart $uProd).Contains('厳密に照らし合わせる判定は行っていません') -and (-not (UserPart $uAl).Contains('UTCと仮定')) -and (-not (UserPart $uAl).Contains('厳密に照らし合わせる判定は行っていません')))
$sbC = MkRep (Set-SrumB (New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt)) 'complete' 'admin_only'); $sbU = MkRep (Set-SrumB (New-IoLike (New-ProdIn) $pc) 'complete' 'user_modifiable'); $sbP = MkRep (Set-SrumB (New-IoLike (New-ProdIn) $pc) 'partial' 'admin_only')
Check ('U11 SRUM B complete / complete with limited protection / partial / not provided are told apart in plain words [' + $sbC.ok + ',' + $sbU.ok + ',' + $sbP.ok + ']') ((UserPart $sbC).Contains('SRUMの記録の取得は完了しています（ランチャーからの報告です）。') -and (UserPart $sbC).Contains('記録が本物であることを証明するものではありません') -and (-not (UserPart $sbC).Contains('保証は限られています')) -and (UserPart $sbU).Contains('保証は限られています') -and (UserPart $sbP).Contains('SRUMの記録の取得は一部だけでした（部分取得。ランチャーからの報告です）。完全な記録としては扱っていません。') -and (UserPart $uProd).Contains('SRUMの記録をどのように取得したかの情報はありません') -and (TechPart $sbP).Contains('一部（PARTIAL。'))
$l7r = MkRep (Set-L07Present (New-IoLike (New-ProdIn) (PcCr1 @{})) 'none'); $l7o = MkRep (Set-L07Present (New-IoLike (New-ProdIn) (PcCr1 @{})) 'matched')
Check ('U12 Parser run state: unconfirmed / record only / matched Launcher observation in plain words; the observed text never says "not observed" and the record-only text never claims an observation [' + $l7r.ok + ',' + $l7o.ok + ' ' + (@($l7r.errors) -join ',') + ']') ((UserPart $uProd).Contains('正常に終了したかどうかは確認できていません') -and (UserPart $l7r).Contains('記録による報告であり、正常な終了を確かめたものではありません') -and (UserPart $l7o).Contains('ランチャーが確認しています') -and (-not $l7o.text.Contains('観測していない')) -and (-not $l7r.text.Contains('Launcherが観測した')) -and (-not $l7r.text.Contains('【L4の観測】')) -and $l7o.text.Contains('【L4の観測】'))
$uPriv = @(foreach ($r in $uAll) { $u = UserPart $r; if (-not ($u.Contains('AIサービスへのアップロードは避け') -and $u.Contains('信頼できる専門家に相談してください'))) { 'missing' }; foreach ($bad in @('アップロードしてください', 'AIに渡して', '共有してください', 'S-1-5-21', ':\')) { if ($r.text.Contains($bad)) { $bad } } })
Check ('U13 private handling: every user part warns against public / external AI upload and gives no upload advice; no SID or path anywhere [' + ($uPriv -join ',') + ']') ($uPriv.Count -eq 0)
$uMand = @(foreach ($r in $uAll) { $u = UserPart $r; foreach ($m in @(& $rpmod { $script:MandatoryBase })) { if (-not $u.Contains($m)) { 'base' } }; foreach ($m in @('点数で示すものではありません', '通信量が多いことだけを理由に、情報が流出したとは判断できません', 'NIKKE DFIR の調査結果（本体のレポート）で確認してください')) { if (-not $u.Contains($m)) { $m } }; foreach ($bad in @('流出しました', '流出が確認', '感染していません。', '安全です', '通信はありませんでした')) { if ($u.Contains($bad)) { $bad } } })
Check ('U14 the mandatory limits, "not a score", "large traffic alone is no leak" and the Assess pointer are in every user part; no claim of leak, safety or no traffic [' + ($uMand -join ',') + ']') ($uMand.Count -eq 0)
Check 'U15 partial reading: the user result says partial and the limits say only readable records were used; the limit-exceeded run says some judgements were not made (not "not applicable")' ((UserPart $uPp).Contains('結果は部分的なものです') -and (UserPart $uPp).Contains('読み取れた記録だけで判定しています') -and (UserPart $uLim).Contains('処理上限を超えたため行っていません（処理上限超過・未評価。該当しないという意味ではありません）') -and (-not (UserPart $uLim).Contains('いずれにも当てはまりませんでした')))
Check 'U16 synthetic C-F result: plain lines for C and F and the synthetic banner before the user part' ((UserPart $uAl).Contains('関連を確認済みのアプリに、重点期間の送信量の記録がありました') -and (UserPart $uAl).Contains('端末・アカウント・アプリ・時刻の点で整合しました') -and ($uAl.text.IndexOf('【合成試験の結果】') -lt $uAl.text.IndexOf('【調査結果】')) -and (Has $uAl '判定 F：成立'))
$exp = @{ evaluated = @($uProd, $uAl, $uPp, $uNone, $uLim); not_evaluable = @($uNe); io_failed = @($uIo, $uPf) }
$kinds = @(foreach ($k in $exp.Keys) { foreach ($r in $exp[$k]) { if ($r.report_kind -cne $k) { $k + '/' + $r.report_kind } } })
Check ('U17 report_kind and the result object are unchanged (fields, contract, version) [' + ($kinds -join ',') + ']') (($kinds.Count -eq 0) -and (@($uAll | Where-Object { ((@($_.PSObject.Properties.Name)) -join ',') -cne 'contract,report_version,privacy,ok,errors,report_kind,synthetic_test,run_mode,format,source_contracts,text' }).Count -eq 0) -and (@($uAll | Where-Object { ($_.contract -cne 'nikke-sre-report/sre6-0.6') -or ($_.report_version -cne '0.6.0-sre6') }).Count -eq 0))

Write-Host '== U (PM-UX-TEXT-001-SRE R3, internal review) remaining branches of the user part'
$inO = New-ProdIn; [void]$inO.records.Add((Rec 'SR_0008' '2026-10-01T16:00:00Z' '2026-10-01T17:00:00Z' 'APP_04' 'ACC_01' 2048 4096))
$uO = MkRep (New-IoLike $inO $pc)
Check 'U18 (review HIGH) an ordinary app with traffic in the focus (relation unknown, the usual driver of B) is shown as "other apps" with its sizes and named in the B line' ((UserPart $uO).Contains('その他のアプリ（NIKKEとの関連を確認していない一般のアプリを含みます。合計だけを示します）：送信 約2.0 KB／受信 約4.0 KB') -and (UserPart $uO).Contains('一般のアプリを含みます）の通信が、重点期間に記録されていました') -and (-not (UserPart $uO).Contains('どのアプリについてもありませんでした')))
$inN1 = New-ProdIn; $inN1.records = [System.Collections.ArrayList]@($inN1.records | Where-Object { $_.record_id -cne 'SR_0005' })
$uN1 = MkRep (New-IoLike $inN1 $pc); $bN1 = CatOf (New-IoLike $inN1 $pc).evaluation 'B'
Check ('U19 B with the name-only / unverified basis only: no "unattributed" wording; B with both bases joined with "および" [' + (@($bN1.basis) -join ',') + ']') (((@($bN1.basis) -join ',') -ceq 'APP_NAME_ONLY_OR_UNVERIFIED_TRAFFIC_IN_FOCUS') -and (-not (UserPart $uN1).Contains('特定できない通信')) -and (UserPart $uN1).Contains('NIKKEとの関連を確認できていないアプリ（') -and (UserPart $uProd).Contains('どのアプリによるものか特定できない通信、およびNIKKEとの関連を確認できていないアプリ（'))
$evAl = (New-IoLike (New-AlignedIn) @{ Classes = $cls }).evaluation
$deW = @{ D = '感染に関連する痕跡と、関連アプリの送信量の記録の両方がありました'; E = '情報収集に関連する痕跡と、関連アプリの送信量の記録の両方がありました' }
$deBad = @(foreach ($id in @('D', 'E')) { if ((UserPart $uAl).Contains($deW[$id]) -ne [bool](CatOf $evAl $id).established) { $id } })
Check ('U20 the D / E user lines appear exactly when D / E are established (D=' + (CatOf $evAl 'D').established + ', E=' + (CatOf $evAl 'E').established + ') [' + ($deBad -join ',') + ']') ($deBad.Count -eq 0)
Check 'U21 Assess count line: findings treated as fact or report, the unverified ones named as reports; synthetic confirmed facts counted without the unverified clause' ((UserPart $uProd).Contains('事実または報告として扱ったものは 1件です。そのうち 1件は出所を確認できないため') -and (UserPart $uAl).Contains('事実または報告として扱ったものは ') -and (-not (UserPart $uAl).Contains('出所を確認できないため')))
$inC1 = New-ProdIn; $inC1.case_link = 'user_reported'; $inC2 = New-ProdIn; $inC2.case_link = 'mismatch'
$uC1 = MkRep (New-IoLike $inC1 $pc); $uC2 = MkRep (New-IoLike $inC2 $pc)
Check ('U22 case link user_reported / mismatch / unconfirmed in plain words [' + $uC1.ok + ',' + $uC2.ok + ']') ((UserPart $uC1).Contains('利用者の申告にもとづくもので、確認はしていません') -and (UserPart $uC2).Contains('調査対象のPCの端末が一致しません') -and (UserPart $uProd).Contains('同じ端末かどうかは確認できていません'))
$inV1 = New-ProdIn; $inV1.completeness.focus_coverage = 'outside_retention'; $inV2 = New-ProdIn; $inV2.completeness.focus_coverage = 'not_evaluated'
$uV1 = MkRep (New-IoLike $inV1 $pc); $uV2 = MkRep (New-IoLike $inV2 $pc); $uV3 = MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt))
Check ('U23 coverage lines: gap / outside retention with the UTC note, not evaluated without it, covered with both notes in one bracket; synthetic covered without the UTC note [' + $uV1.ok + ',' + $uV2.ok + ',' + $uV3.ok + ']') ((UserPart $uProd).Contains('・重点期間の記録に欠けている部分があります（UTCと仮定した判定です）。') -and (UserPart $uV1).Contains('記録を保存している期間の外にあります（UTCと仮定した判定です）。') -and (UserPart $uV2).Contains('・重点期間の記録に欠けている部分がないかは確認できていません。') -and (UserPart $uV3).Contains('・重点期間の記録に欠けている部分は見当たりません（読み取れた記録からの判定です。UTCと仮定した判定です）。') -and (UserPart $uAl).Contains('・重点期間の記録に欠けている部分は見当たりません（読み取れた記録からの判定です）。'))
$inQ = New-ProdIn; $inQ.records = [System.Collections.ArrayList]@($inQ.records | Where-Object { $_.record_id -ceq 'SR_0002' })
$uQ = MkRep (New-IoLike $inQ $pc)
Check ('U24 a group with boundary records only: "no record inside the focus" and the boundary line; preservation / attribution partial stated [' + $uQ.ok + ']') ((UserPart $uQ).Contains('：重点期間内に完全に収まる記録はありません') -and (UserPart $uQ).Contains('重点期間の境界にまたがる記録（1件。') -and (UserPart $uProd).Contains('記録の保全（コピー）の確認が完全ではありません') -and (UserPart $uProd).Contains('どのアプリ・アカウントの通信かを特定できませんでした'))
$old = [Threading.Thread]::CurrentThread.CurrentCulture
try { [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::new('de-DE'); $sz2 = @(& $rpmod { @((Format-SrpSize 1280), (Format-SrpSize 1073741823), (Format-SrpSize 1048525), (Format-SrpSize 1234567)) }) } finally { [Threading.Thread]::CurrentThread.CurrentCulture = $old }
Check ('U25 size rounding is away from zero, carries over units and ignores the culture (de-DE): ' + ($sz2 -join ' | ')) (($sz2 -join '|') -ceq '約1.3 KB|約1.0 GB|約1.0 MB|約1.2 MB')
$inN2 = New-ProdIn; $inN2.completeness.preservation = 'failed'; $inN2.completeness.db_read = 'partially_parsed'
$uN2 = MkRep (New-IoLike $inN2 @{ Classes = $pc.Classes; AssessSource = 'unverified_in_memory'; PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED'); Parse = 'partially_parsed'; Usage = 'some_rows_unreadable_or_unknown' })
$inN3 = New-ProdIn; $inN3.completeness.db_read = 'not_evaluated'; $inN3.completeness.focus_coverage = 'not_evaluated'
$uN3 = MkRep (New-IoLike $inN3 $pc)
Check ('U26 not evaluable with a partial parse never says "judged with readable records"; no analysis output -> "no Parser result given", not "Parser end unconfirmed" [' + $uN2.report_kind + ',' + $uN3.report_kind + ']') (($uN2.report_kind -ceq 'not_evaluable') -and (-not (UserPart $uN2).Contains('読み取れた記録だけで判定しています')) -and ($uN3.report_kind -ceq 'not_evaluable') -and (UserPart $uN3).Contains('解析ツールの解析結果は渡されていません') -and (-not (UserPart $uN3).Contains('正常に終了したかどうか')))
$mb = @(& $rpmod { $script:MandatoryBase }); $me = (& $rpmod { $script:MandatoryEvaluated }); $mi = (& $rpmod { $script:MandatoryIoFailed })
Check 'U27 the appendix keeps the evaluation premises (evaluated / I/O failure) and the mandatory limits are printed once, in the user part' ((TechPart $uProd).Contains($me) -and (TechPart $uIo).Contains($mi) -and (-not (TechPart $uProd).Contains($mb[1])) -and (-not (TechPart $uIo).Contains($mb[1])) -and ((UserPart $uProd).Contains($mb[1])))
$io13 = Set-L07Present (New-IoLike (New-ProdIn) (PcCr1 @{})) 'none'; $io13.l07.planned_exit_code = 13; $io13.l07.import_exit_code = 13; $io13.l07.import_status = 'completed_incomplete'; $u13 = MkRep $io13
Check ('U28 a recorded Parser completion with Import 13 notes the unfinished points (details in the appendix); a clean record (Import 0, cleaned) does not [' + $u13.ok + ']') ((UserPart $u13).Contains('未完了または報告のない点があります') -and (-not (UserPart $l7r).Contains('未完了または報告のない点があります')) -and (TechPart $u13).Contains('完了しているが不完全'))

Write-Host '== U (PM-UX-TEXT-001-SRE-R1) N1 / LOW / confidentiality'
$inE = New-ProdIn; $inE.records = [System.Collections.ArrayList]@($inE.records | Where-Object { $_.record_id -cne 'SR_0002' }); $uE = MkRep (New-IoLike $inE $pc)
Check ('U29 (N1) the traffic list is titled "records fully inside the focus period"; the main figure is the fully-inside total only (300, not 300+40); the note that boundary records are not in this total appears only when there are boundary records [' + $uE.ok + ']') ((UserPart $uProd).Contains('・重点期間内に完全に収まる記録の通信量（') -and (UserPart $uProd).Contains('  ※重点期間の境界にまたがる記録は、この集計に含まれていません（') -and (UserPart $uProd).Contains('送信 300 バイト／受信 20 バイト') -and (-not (UserPart $uProd).Contains('送信 340')) -and (-not (UserPart $uProd).Contains('重点期間に関係する記録の通信量')) -and (UserPart $uE).Contains('・重点期間内に完全に収まる記録の通信量（') -and (-not (UserPart $uE).Contains('この集計に含まれていません')))
Check 'U30 (N2) no back-to-back brackets in the traffic lines; the boundary line states "not in the total above, not prorated" before its values' ((-not (UserPart $uProd).Contains('）（')) -and (-not (UserPart $uK).Contains('）（')) -and (UserPart $uProd).Contains('（1件。上の集計には含まず、按分もしていません）：送信 '))
$ioPo = New-IoLike (New-ProdIn) $pc; $ioPo.l07.record_state = 'partial_only'; $ioPo.notes = @(@($ioPo.notes) | Where-Object { $_ -cne 'L07_RECORD_ABSENT' }) + @('L07_PARTIAL_RECORD_IGNORED'); $uPo = MkRep $ioPo
Check ('U31 (R-2) a partial completion record only: the user part says the record is unfinished, the end is unconfirmed and not treated as normal; the appendix keeps its own line [' + $uPo.ok + ' ' + (@($uPo.errors) -join ',') + ']') ((UserPart $uPo).Contains('完了の記録が作りかけの状態のため、正常に終了したかどうかは確認できていません（正常に終了したとは扱っていません）') -and (TechPart $uPo).Contains('作りかけのL4の完了記録だけがあり、読んでいない') -and (UserPart $uProd).Contains('正常に終了したかどうかは確認できていません（正常に終了したとは扱っていません）'))
Check 'U32 (R-1) the "some judgements not made" pointer is shown only together with the UTC line it points to' ((UserPart $uNone).Contains('（一部の判定は行っていません。') -and (UserPart $uNone).Contains('厳密に照らし合わせる判定は行っていません') -and (& $rpmod { ([IO.File]::ReadAllText((Get-Module NIKKE-SrumReport).Path)).Contains('if ($fNotDone -and $tc) { $s +=') }))
$cfBad = @(foreach ($r in @($uAll + @($uPo, $uE, $uO))) { $t = $r.text; if (([regex]::Matches($t, 'アップロード')).Count -ne 1) { 'upload-count' }; if ($t.Contains('private：端末内')) { 'old-title' }; if (-not $t.StartsWith('NIKKE DFIR SRUM 通信量の補足評価レポート（機密情報を含む場合があります。取り扱いは「今後の対応」を参照してください）')) { 'title' }; if (-not (UserPart $r).Contains('専門家に見せる場合も、必要な部分だけを、信頼できる方法で渡してください')) { 'minimal' } })
Check ('U33 confidentiality: one warning only (in the next steps), title points to it, experts allowed with minimal information, no public / AI upload, no old "never share" title [' + ($cfBad -join ',') + ']') ($cfBad.Count -eq 0)

Write-Host '== R31 (SRE-3-R2 R14) synthetic example output: a NEW safe folder only, files never overwritten'
Import-Module (Join-Path $root 'NIKKE-SrumIo.psm1') -Force; $iomod = Get-Module NIKKE-SrumIo
function New-SafeExampleDir([string]$Path, [scriptblock]$StateFn = $null) {
    # reuses the I/O layer's own checks (local fixed NTFS path form, volume rule, plain parent chain); the folder must not
    # exist; after creation it must be a plain, empty directory. Anything else stops with a fixed code.
    # R14-a: order = path form, volume, parent chain, THEN the state of the folder itself; only "not found" counts as
    # absent (Get-SioAttr); an unreadable state is never taken for "absent". $StateFn: tests only (fake state).
    $p = & $iomod { param($x) Test-SioLocalPath $x } $Path; if ($null -eq $p) { throw 'SRE_EXAMPLE_DIR_PATH_INVALID' }
    $v = & $iomod { param($x) Test-SioVolume $x } $p; if ($null -ne $v) { throw 'SRE_EXAMPLE_DIR_NOT_LOCAL_FIXED_NTFS' }
    $parent = [IO.Path]::GetDirectoryName($p)
    if ((& $iomod { param($x) Test-SioDirChain $x } $parent) -cne 'ok') { throw 'SRE_EXAMPLE_DIR_PARENT_NOT_PLAIN' }
    if ($null -ne $StateFn) { $st = & $StateFn $p } else { $st = & $iomod { param($x) Get-SioAttr $x } $p }
    if ($st -is [int]) { throw 'SRE_EXAMPLE_DIR_EXISTS' }
    if ($st -cne 'absent') { throw 'SRE_EXAMPLE_DIR_STATE_UNKNOWN' }
    [void][IO.Directory]::CreateDirectory($p)
    if (((& $iomod { param($x) Test-SioDirChain $x } $p) -cne 'ok') -or (@([IO.Directory]::GetFileSystemEntries($p)).Count -ne 0)) { throw 'SRE_EXAMPLE_DIR_NOT_NEW' }
    return $p
}
function Write-NewTextFile([string]$Path, [string]$Text) {
    # CreateNew: an existing file is never overwritten (the write fails instead)
    $enc = [Text.UTF8Encoding]::new($true); $bytes = [byte[]]($enc.GetPreamble() + $enc.GetBytes($Text))
    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
}
$e1 = $null; try { $null = New-SafeExampleDir ([IO.Path]::GetTempPath().TrimEnd('\')) } catch { $e1 = [string]$_.Exception.Message }
$e2 = $null; try { $null = New-SafeExampleDir 'examples' } catch { $e2 = [string]$_.Exception.Message }
$e3 = $null; try { $null = New-SafeExampleDir '\\server\share\examples' } catch { $e3 = [string]$_.Exception.Message }
$e4 = $null; try { $null = New-SafeExampleDir ([IO.Path]::Combine([IO.Path]::GetTempPath(), 'nikke-no-such-parent-' + [guid]::NewGuid().ToString('N'), 'x')) } catch { $e4 = [string]$_.Exception.Message }
Check 'R31a an existing folder is refused (SRE_EXAMPLE_DIR_EXISTS); relative and UNC paths are refused (no network contact); a missing parent is refused - nothing created' (($e1 -ceq 'SRE_EXAMPLE_DIR_EXISTS') -and ($e2 -ceq 'SRE_EXAMPLE_DIR_PATH_INVALID') -and ($e3 -ceq 'SRE_EXAMPLE_DIR_PATH_INVALID') -and ($e4 -ceq 'SRE_EXAMPLE_DIR_PARENT_NOT_PLAIN'))
$nx = [IO.Path]::Combine([IO.Path]::GetTempPath().TrimEnd('\'), 'nikke-r31c-' + [guid]::NewGuid().ToString('N'))
$e5 = $null; try { $null = New-SafeExampleDir $nx { param($x) 'error' } } catch { $e5 = [string]$_.Exception.Message }
Check 'R31c (R14-a) an unreadable state of the example folder is not taken for "absent" -> SRE_EXAMPLE_DIR_STATE_UNKNOWN, nothing created' (($e5 -ceq 'SRE_EXAMPLE_DIR_STATE_UNKNOWN') -and ((& $iomod { param($x) Get-SioAttr $x } $nx) -ceq 'absent'))
$tsrc = [IO.File]::ReadAllText($MyInvocation.MyCommand.Path); $exPart = $tsrc.Substring($tsrc.LastIndexOf('if ($ExampleDir.Length -gt 0)'))
Check 'R31b static: the example writer uses New-SafeExampleDir and FileMode CreateNew only (no WriteAllText / CreateDirectory on the given path)' ($exPart.Contains('New-SafeExampleDir $ExampleDir') -and $exPart.Contains('Write-NewTextFile') -and (-not $exPart.Contains('WriteAllText')) -and (-not $exPart.Contains('CreateDirectory')) -and $tsrc.Contains('[IO.FileMode]::CreateNew'))
Remove-Module NIKKE-SrumEvaluation
Check 'R26e without the evaluator module (no catalog) -> REPORT_CATALOG_UNAVAILABLE (never a report from unchecked text)' (RErr (MkRep $ioP) 'REPORT_CATALOG_UNAVAILABLE')
Import-Module (Join-Path $root 'NIKKE-SrumEvaluation.psm1') -Force

if ($ExampleDir.Length -gt 0) {
    # review material only: 7 synthetic examples (nothing here is evidence)
    $exDir = New-SafeExampleDir $ExampleDir   # R14: a NEW safe folder only (stops with a fixed code otherwise)
    $hdr = '［合成例］この文書は合成データから生成したレポートの例です。実際の調査結果ではありません。' + "`r`n" + '----' + "`r`n"
    $ex = [ordered]@{}
    $ex['report_example_1_normal_utc_unconfirmed.txt'] = MkRep $ioP
    $in = New-ProdIn; $in.completeness.db_read = 'partially_parsed'
    $ex['report_example_2_partial_parse.txt'] = MkRep (New-IoLike $in @{ Classes = $pc.Classes; AssessSource = 'unverified_in_memory'; Parse = 'partially_parsed'; Usage = 'some_rows_unreadable_or_unknown' })
    $in = New-ProdIn; $in.completeness.preservation = 'failed'
    $ex['report_example_3_not_evaluable.txt'] = MkRep (New-IoLike $in @{ Classes = $pc.Classes; AssessSource = 'unverified_in_memory'; PresReasons = @('INTEGRITY_MISMATCH_CONFIRMED', 'SET_CHECK_COMPLETE_CONTRADICTED') })
    $ex['report_example_4_io_failed.txt'] = MkRep (New-IoFail @('SRE_IO_PATH_NOT_PLAIN'))
    # SRE-4: CR-1 examples (ordinary results; synthetic inputs)
    $ex['report_example_5_cr1_covered_binding_confirmed.txt'] = MkRep (New-IoLike (New-Cr1ProdIn) (PcCr1 $adopt))
    $io6 = New-IoLike (New-ProdIn) (PcCr1 @{ Binding = 'not_confirmed'; Notes = @('CR1_PARSER_MATCH_NOT_CONFIRMED_BY_SRE'); RecCov = 'gap_in_records' }); $io6.integrity.external_record = 'malformed'; $io6.integrity.index_matches_record = $null
    $ex['report_example_6_cr1_parser_match_not_confirmed.txt'] = MkRep $io6
    $ex['report_example_7_cr1_io_failed_hash_mismatch.txt'] = MkRep (New-IoFail @('SRE_IO_CR1_OUTPUT_HASH_MISMATCH'))
    foreach ($k in $ex.Keys) { if (-not $ex[$k].ok) { throw ('example not produced: ' + $k + ' ' + (@($ex[$k].errors) -join ',')) } }
    foreach ($k in $ex.Keys) { Write-NewTextFile ([IO.Path]::Combine($exDir, $k)) ($hdr + $ex[$k].text) }
    Write-Host ('examples written: ' + $ex.Count)
}

Write-Host ''
Write-Host ("SRE-6 report synthetic: PASS={0} FAIL={1}" -f $script:Pass, $script:Fail)
if ($script:Fail -gt 0) { exit 1 } else { exit 0 }
