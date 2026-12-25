#Requires -Version 5.1
<#
  Synthetic sample definitions shared by Test-Report.ps1 (internal development test, not in the public set) and New-ReportReviewSamples.ps1 (dot-source).
  Needs: $RepoRoot, assess/src/Assess.psm1 + AssessJson.psm1 imported, $Ledger (parsed ioc-ledger.json).
  All values are synthetic. No real host data.
#>
Set-StrictMode -Version 2.0

function Copy-RptObj { param($O) return , (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $O -Depth 30)) }

function Read-RptFixtureInput {
    param([string]$Name)
    $p = Join-Path $RepoRoot ('assess\tests\fixtures\' + $Name + '.json')
    return , (ConvertFrom-NikkeAssessJson ([IO.File]::ReadAllText($p, [Text.Encoding]::UTF8))).input
}

function New-RptFinding {
    param([string]$Code, [string]$Check, [string]$Prop, [string]$Kind, [string]$Grade, [string]$PStatus, [string]$Status = 'detected',
        [string]$Integrity = 'verified', [string]$Exec = 'unknown', [string]$Pers = 'unknown')
    return [ordered]@{ check_id = $Check; proposition = $Prop; finding_status = $Status; coverage_status = 'complete'; coverage_reason = 'none'
        coverage_window = 'not_applicable'; evidence_grade = $Grade; proposition_status = $PStatus; execution_detail = $Exec; persistence_detail = $Pers
        implied_by = @(); source_kind = $Kind; source_id = 'SID_ALIAS_01'; finding_code = $Code; observed_time_utc = '2026-10-20T01:00:00Z'
        time_basis = 'event_utc'; evidence_integrity = $Integrity }
}

function New-RptInput02 {
    # Input 0.2 whose scope meets every X0 precondition (from the x2 acceptance fixture), with the given findings.
    param([object[]]$Findings)
    $in = Read-RptFixtureInput 'x2_upload_uncorrelated'
    $in.findings = @($Findings)
    return , (Copy-RptObj $in)
}

function Get-RptSampleInputs {
    <# name -> Assess input (synthetic). Order is fixed. #>
    $s = [ordered]@{}
    $s['X1_agent_state'] = New-RptInput02 @(New-RptFinding 'K2F_AGENT_STATE_KEY_VALID' 'P2-03' 'agent_stage_reached' 'leveldb' 'E3' 'probable')
    $s['X1_persistence_dll'] = New-RptInput02 @(New-RptFinding 'PEH_64HEX_DLL_PRESENT' 'P3-02' 'persistence_install' 'filesystem' 'E3' 'probable' -Pers 'dll_present')
    $s['XU_suspicious'] = New-RptInput02 @(New-RptFinding 'K2F_AGENT_STATE_RAW_STRING' 'P2-03' 'agent_stage_reached' 'leveldb' 'E2' 'suspected')
    $s['XU_integrity_cap'] = New-RptInput02 @(New-RptFinding 'K2F_CHAN_REGISTERED' 'P2-02' 'agent_execution' 'launcher_log' 'E4' 'observed' -Integrity 'unverified' -Exec 'initialization_observed')
    $s['XU_coverage'] = Read-RptFixtureInput 'xu_partial_parser_error'
    $s['XU_input_not_interpretable'] = Read-RptFixtureInput 'xu_findings_missing'
    $s['X0_full_coverage'] = New-RptInput02 @()
    $s['X0_phase1_contact'] = Read-RptFixtureInput 'x0_phase1_contact'
    $s['X2_collection_no_srum'] = Read-RptFixtureInput 'x2_upload_uncorrelated'
    $s['X4_exfil_content'] = Read-RptFixtureInput 'x4_exfil_content'
    return $s
}

function New-RptHstsFinding {
    # R03: synthetic HSTS finding in the shape the parser emits (no time, no detail). detected -> E2 / suspected.
    param([string]$Code, [string]$Status, [string]$Cov = 'complete', [string]$Reason = 'none')
    $prop = 'exposure'; if ($Code -ceq 'HSTS_ANALYTICS_INSIGHTJS_COM') { $prop = 'c2_contact' }
    $f = [ordered]@{ check_id = 'P1-03'; proposition = $prop; finding_status = $Status; coverage_status = $Cov; coverage_reason = $Reason
        coverage_window = 'unknown'; evidence_grade = $null; proposition_status = 'unknown'; execution_detail = 'unknown'; persistence_detail = 'unknown'
        implied_by = @(); source_kind = 'hsts'; source_id = 'SID_ALIAS_01'; finding_code = $Code; observed_time_utc = $null; time_basis = 'unavailable' }
    if ($Status -ceq 'detected') { $f.evidence_grade = 'E2'; $f.proposition_status = 'suspected'; $f['evidence_integrity'] = 'verified' }
    return $f
}

function New-RptHstsInput {
    # R03: X0-capable input 0.2 (x2 fixture scope) with the given findings and core_sources.transport_security coverage.
    param([object[]]$Findings, [string]$TsStatus = 'complete', [string]$TsReason = 'none')
    $in = Read-RptFixtureInput 'x2_upload_uncorrelated'
    $in.findings = @($Findings)
    $in.scope.core_sources.transport_security.coverage_status = $TsStatus
    $in.scope.core_sources.transport_security.coverage_reason = $TsReason
    return , (Copy-RptObj $in)
}

function Get-RptHstsSampleInputs {
    <# R03 review samples (name -> Assess input, synthetic). Kept apart from Get-RptSampleInputs (fixed set of 10 inputs; RPT-G4-E02 counts 11 samples with the parser-report one). #>
    $s = [ordered]@{}
    $s['HSTS_X0_exposure_e2'] = New-RptHstsInput @((New-RptHstsFinding 'HSTS_INSIGHTJS_COM' 'detected'), (New-RptHstsFinding 'HSTS_ANALYTICS_INSIGHTJS_COM' 'indeterminate'))
    $s['HSTS_XU_analytics_e2'] = New-RptHstsInput @((New-RptHstsFinding 'HSTS_INSIGHTJS_COM' 'indeterminate'), (New-RptHstsFinding 'HSTS_ANALYTICS_INSIGHTJS_COM' 'detected'))
    $s['HSTS_XU_variants_partial'] = New-RptHstsInput @((New-RptHstsFinding 'HSTS_INSIGHTJS_COM' 'detected'),
        (New-RptHstsFinding 'HSTS_INSIGHTJS_COM' 'indeterminate' 'not_collected' 'collection_unavailable'),
        (New-RptHstsFinding 'HSTS_ANALYTICS_INSIGHTJS_COM' 'indeterminate'),
        (New-RptHstsFinding 'HSTS_ANALYTICS_INSIGHTJS_COM' 'indeterminate' 'not_collected' 'collection_unavailable')) 'not_collected' 'collection_unavailable'
    return $s
}

function Invoke-RptAssessJson {
    # Canonical Assess output as the CLI path sees it (JSON round trip through the product reader).
    param($InputObject)
    $out = Invoke-NikkeAssess -InputObject $InputObject -Ledger $Ledger
    return , (ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $out -Depth 12))
}

function Get-RptSampleParserReport {
    # Minimal synthetic parser report 0.1 (fields the Report uses only). Real parser output is covered by R10.
    return [ordered]@{ schema_version = 'nikke-dfir-b0-parser-report/0.1'; parser_version = '0.1.1-p11'; collector_version_status = 'known'; target_scope_status = 'resolved'
        integrity = [ordered]@{ root_hash_status = 'consistent_internal_only'; external_index_comparison = 'not_provided'; external_summary_comparison = 'not_provided'; index_syntax = 'valid'; index_content = 'verified'; negative_evidence_allowed = $false }
        sources = @(
            [ordered]@{ source = 'temp'; source_id = 'SID_ALIAS_01'; variant = $null; collection_status = 'complete'; collection_reason = 'none'; analysis = 'implemented'; coverage_status = 'complete'; coverage_reason = 'none' },
            [ordered]@{ source = 'leveldb'; source_id = 'SID_ALIAS_01'; variant = 'nikke_launcher'; collection_status = 'complete'; collection_reason = 'none'; analysis = 'not_implemented'; coverage_status = 'unsupported'; coverage_reason = 'not_implemented' })
        checks = @(
            [ordered]@{ finding_code = 'K2F_BCREDS_NAME_IN_TARGET_TEMP'; check_id = 'P4-01'; state = 'implemented' },
            [ordered]@{ finding_code = 'K2F_AGENT_STATE_KEY_VALID'; check_id = 'P2-03'; state = 'awaiting_real_data' }) }
}

function Format-RptLabelDoc {
    # Review material: every Japanese label / fixed sentence of the Report module (Get-NikkeReportLabelCatalog).
    $cat = Get-NikkeReportLabelCatalog
    $o = New-Object 'System.Collections.Generic.List[string]'
    $o.Add('# RPT-01 日本語ラベル一覧（レビュー用・自動生成）')
    $o.Add('')
    $o.Add('report/tests/New-ReportReviewSamples.ps1 が Get-NikkeReportLabelCatalog から生成。表示専用（判定には使わない）。Assessの固定文（message / note / recommendation）はAssessのカタログをそのまま使うため、ここには含めない。')
    foreach ($t in $cat.Keys) {
        $o.Add(''); $o.Add('## ' + $t); $o.Add(''); $o.Add('| コード | 表示 |'); $o.Add('|---|---|')
        foreach ($k in $cat[$t].Keys) { $o.Add('| `' + $k + '` | ' + $cat[$t][$k] + ' |') }
    }
    $o.Add('')
    return ($o -join "`n")
}

function Get-RptReviewPack {
    <# file name -> content (UTF-8, LF). Synthetic Markdown samples + label list. #>
    $pack = [ordered]@{}
    $cat = Get-NikkeAssessCatalog; $enum = Get-NikkeAssessEnum
    $s = Get-RptSampleInputs
    foreach ($k in $s.Keys) {
        $a = Invoke-RptAssessJson $s[$k]
        $pack[('sample_' + $k + '.md')] = (ConvertTo-NikkeReportMarkdown -AssessResult $a -AssessCatalog $cat -AssessEnum $enum -Ledger $Ledger) + "`n"
    }
    $a = Invoke-RptAssessJson $s['XU_coverage']
    $pack['sample_XU_coverage_with_parser_report.md'] = (ConvertTo-NikkeReportMarkdown -AssessResult $a -AssessCatalog $cat -AssessEnum $enum -Ledger $Ledger -ParserReport (Copy-RptObj (Get-RptSampleParserReport))) + "`n"
    $hs = Get-RptHstsSampleInputs
    foreach ($k in $hs.Keys) {
        $a = Invoke-RptAssessJson $hs[$k]
        $pack[('sample_' + $k + '.md')] = (ConvertTo-NikkeReportMarkdown -AssessResult $a -AssessCatalog $cat -AssessEnum $enum -Ledger $Ledger) + "`n"
    }
    $pack['labels_ja.md'] = Format-RptLabelDoc
    return $pack
}
