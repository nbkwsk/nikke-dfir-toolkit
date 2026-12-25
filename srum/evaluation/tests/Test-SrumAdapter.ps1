#Requires -Version 5.1
<#
  SRE-2b synthetic tests for srum/evaluation/NIKKE-SrumAdapter.psm1 (pure conversion layer) and its connection to
  the evaluator NIKKE-SrumEvaluation.psm1 (input sre2-0.5 since SRE-2d). Synthetic in-memory input only: no evidence, no SRUM
  database, no network, no file writes. The SIDs below are synthetic (S-1-5-21-1111111111-...).
  SRE-2c: bundle contract sre2c-0.2; AD21-AD24 cover SRE2-R12 (ledger codes), R15 (bundle keys) and R16 (string-only
  enums, launcher name source / caps, auxiliary length and count caps).
  Run (64-bit Windows PowerShell 5.1, standard user):
    powershell.exe -NoProfile -File .\srum\evaluation\tests\Test-SrumAdapter.ps1
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
Import-Module (Join-Path $root 'NIKKE-SrumEvaluation.psm1') -Force
Import-Module (Join-Path $root 'NIKKE-SrumAdapter.psm1') -Force
$amod = Get-Module NIKKE-SrumAdapter; $emod = Get-Module NIKKE-SrumEvaluation

$script:Pass = 0; $script:Fail = 0
function Check([string]$Name, [bool]$Cond) {
    if ($Cond) { $script:Pass++; Write-Host ("PASS  " + $Name) } else { $script:Fail++; Write-Host ("FAIL  " + $Name) -ForegroundColor Red }
}

$SID1 = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
$SID2 = 'S-1-5-21-1111111111-2222222222-3333333333-1002'
$P1 = '\Device\HarddiskVolume3\Games\NIKKE\Launcher\nikke_launcher.exe'
$P2 = '\Device\HarddiskVolume4\Other\nikke_launcher.exe'   # same leaf, different path
$P3 = '\Device\HarddiskVolume3\Windows\System32\svchost.exe'

function Row($S, $E, $App, $Sid, $Sent, $Recv) { return @{ interval_start_utc = $S; interval_end_utc = $E; app = $App; app_id = 7; user_sid = $Sid; user_id = 9; bytes_sent = $Sent; bytes_recvd = $Recv } }
function New-Bundle {
    return @{
        contract = 'nikke-sre-adapter-bundle/sre2d-0.3'
        focus = @{ start_utc = '2026-10-01T10:00:00Z'; end_utc = '2026-10-01T12:00:00Z' }
        srum_facts = @{
            preservation = @{ route = 'existing_copy'; acquisition_state = 'complete'; set_check_complete = $true; set_integrity_error = $false; anchor_present = $true }
            db = @{ parse_status = 'parsed'; rows_unreadable = 0; ese_rows_unreadable = 0; usage_rows_with_unresolved_id = 0 }
            coverage = @{ before_oldest_minutes = 0; internal_gap_stretches = 0; after_newest_minutes = 0 }
            time_basis = 'utc_confirmed'
        }
        assess_facts = @{ source = 'synthetic_test'; result_valid = $true; case_integrity_ok = $true; coverage_warning = $false }
        case_facts = @{ explicit_mismatch = $false; acquisition_link = 'none'; user_reported = $false }
        usage_rows = [System.Collections.ArrayList]@(
            (Row '2026-10-01T09:00:00.0000000Z' '2026-10-01T10:00:00.0000000Z' $P1 $SID1 '100' '5'),
            (Row '2026-10-01T10:00:00.0000000Z' '2026-10-01T11:00:00.0000000Z' $P1 $SID1 '1500' '20'))
        findings = [System.Collections.ArrayList]@()
        launcher_names = @('nikke_launcher.exe'); launcher_names_source = 'synthetic_test'   # synthetic names (test contract)
    }
}
function Fd($Code, $Grade, $PS, $TB, $T, $Src, $Integ = 'verified', $St = 'detected') { return @{ finding_code = $Code; finding_status = $St; evidence_grade = $Grade; proposition_status = $PS; time_basis = $TB; observed_time_utc = $T; source_id = $Src; evidence_integrity = $Integ } }
function Cv($B) { return (ConvertTo-SreInput -Bundle $B) }
function Err($R, [string]$Code) { return ((-not $R.ok) -and ($null -eq $R.input) -and (@($R.errors | Where-Object { $_.code -ceq $Code }).Count -gt 0)) }
function Comp($R, [string]$K) {
    if (-not $R.ok) { return ('<error:' + ((@($R.errors) | ForEach-Object { $_.code }) -join ',') + '>') }   # never matches an expected value
    return $R.input.completeness.$K
}

Write-Host '== 1-2 normal conversion and evaluation'
$b = New-Bundle; [void]$b.usage_rows.Add((Row '2026-10-01T10:00:00.0000000Z' '2026-10-01T11:00:00.0000000Z' $null $null '40' '0'))
$b.srum_facts.db.usage_rows_with_unresolved_id = 1
$r = Cv $b
Check 'AD01a valid bundle converts (ok, input present, contract sre2-0.5)' ($r.ok -and ($r.input.contract -ceq 'nikke-srum-eval-input/sre2-0.5') -and (@($r.input.records).Count -eq 3))
Check 'AD01b records: SR_ ids, normalised UTC, exact integers' ((@($r.input.records)[0].record_id -ceq 'SR_000001') -and (@($r.input.records)[1].bytes_sent -eq 1500) -and (@($r.input.records)[1].interval_start_utc -ceq '2026-10-01T10:00:00.0000000Z'))
$o = Invoke-SrumEvaluation -InputObject $r.input
Check 'AD02a evaluator accepts the adapter output (validation ok)' $o.validation.ok
Check 'AD02b without path_verified the evaluator stops at B (no C), unattributed traffic kept' (((@($o.categories | Where-Object { $_.id -ceq 'B' })[0]).established) -and (-not (@($o.categories | Where-Object { $_.id -ceq 'C' })[0]).established))
Check 'AD02c leaf-name match -> name_only; app first seen before focus is not a candidate' ((@($r.input.apps)[0].nikke_relation -ceq 'name_only') -and ($r.diagnostics.app_relations.path_verified -eq 0))

Write-Host '== 3 UTC / interval / integer / negative / overflow'
$bad = @(
    @('start not UTC (no Z)', { param($x) $x.usage_rows[0].interval_start_utc = '2026-10-01T09:00:00' }, 'ADAPTER_ROW_INTERVAL_INVALID'),
    @('offset instead of Z', { param($x) $x.usage_rows[0].interval_start_utc = '2026-10-01T09:00:00+09:00' }, 'ADAPTER_ROW_INTERVAL_INVALID'),
    @('impossible date', { param($x) $x.usage_rows[0].interval_start_utc = '2026-02-30T09:00:00Z' }, 'ADAPTER_ROW_INTERVAL_INVALID'),
    @('start == end', { param($x) $x.usage_rows[0].interval_end_utc = $x.usage_rows[0].interval_start_utc }, 'ADAPTER_ROW_INTERVAL_INVALID'),
    @('trailing newline', { param($x) $x.usage_rows[0].interval_end_utc = "2026-10-01T10:00:00Z`n" }, 'ADAPTER_ROW_INTERVAL_INVALID'),
    @('negative bytes text', { param($x) $x.usage_rows[0].bytes_sent = '-1' }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('negative bytes int', { param($x) $x.usage_rows[0].bytes_sent = -5 }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('decimal bytes', { param($x) $x.usage_rows[0].bytes_sent = '1.0' }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('double bytes', { param($x) $x.usage_rows[0].bytes_sent = 1.5 }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('plus sign', { param($x) $x.usage_rows[0].bytes_sent = '+1' }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('leading zero', { param($x) $x.usage_rows[0].bytes_sent = '012' }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('space', { param($x) $x.usage_rows[0].bytes_sent = ' 12' }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('Int64 overflow text', { param($x) $x.usage_rows[0].bytes_sent = '9223372036854775808' }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('UInt64 over Int64', { param($x) $x.usage_rows[0].bytes_sent = [uint64]::MaxValue }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('empty bytes (unknown) is not 0', { param($x) $x.usage_rows[0].bytes_recvd = '' }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('null bytes (unknown) is not 0', { param($x) $x.usage_rows[0].bytes_recvd = $null }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('array as bytes', { param($x) $x.usage_rows[0].bytes_sent = @('1') }, 'ADAPTER_ROW_BYTES_INVALID'),
    @('array as app', { param($x) $x.usage_rows[0].app = @($P1) }, 'ADAPTER_ROW_APP_INVALID'),
    @('non-SID user', { param($x) $x.usage_rows[0].user_sid = 'DOMAIN\alice' }, 'ADAPTER_ROW_USER_INVALID')
)
foreach ($t in $bad) { $b = New-Bundle; & $t[1] $b; Check ('AD03 reject ' + $t[0]) (Err (Cv $b) $t[2]) }
$b = New-Bundle; $b.usage_rows[0].bytes_sent = '9223372036854775807'; $b.usage_rows[0].interval_start_utc = '2026-10-01T09:59:59.9999999Z'
$r = Cv $b
Check 'AD03b Int64.MaxValue text and 7-digit fraction accepted (boundary)' ($r.ok -and (@($r.input.records)[0].bytes_sent -eq [long]::MaxValue))
$b = New-Bundle; $b.usage_rows[1].bytes_sent = 0
Check 'AD03c real 0 bytes (integer) accepted as 0' (((Cv $b).ok) -and (@((Cv $b).input.records)[1].bytes_sent -eq 0))

Write-Host '== 4-5 aliases: deterministic, distinct, caps; same leaf name on another path'
$b = New-Bundle
[void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $P2 $SID2 '7' '0'))
[void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $P3 $SID1 '7' '0'))
[void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $P1.ToUpperInvariant() $SID1 '7' '0'))
$r1 = Cv $b; $r2 = Cv $b
Check 'AD04a deterministic (same bundle -> identical JSON)' ((ConvertTo-Json $r1 -Depth 8 -Compress) -ceq (ConvertTo-Json $r2 -Depth 8 -Compress))
$apps = @($r1.input.apps)
Check 'AD04b one alias per app (case-insensitive path), no reuse: 3 apps, canonical APP_01..03' (($apps.Count -eq 3) -and ((($apps | ForEach-Object { $_.app_ref }) -join ',') -ceq 'APP_01,APP_02,APP_03'))
$recs = @($r1.input.records)
Check 'AD05 same leaf on another path is a different app; both only name_only (never path_verified)' (($recs[0].app_ref -cne $recs[2].app_ref) -and ($recs[0].app_ref -ceq $recs[4].app_ref) -and (@($apps | Where-Object { $_.nikke_relation -ceq 'name_only' }).Count -eq 2) -and (@($apps | Where-Object { $_.nikke_relation -ceq 'path_verified' }).Count -eq 0))
Check 'AD04c two SIDs -> ACC_01 / ACC_02 (ordinal order), aliases match the evaluator pattern' ((($recs | ForEach-Object { $_.account_ref } | Sort-Object -Unique) -join ',') -ceq 'ACC_01,ACC_02')
Check 'AD04d caps equal the evaluator caps (rows, findings, apps, accounts)' (((& $amod { "$script:MaxRows/$script:MaxFindings/$script:MaxApps/$script:MaxAccounts" })) -ceq (& $emod { "$script:MaxRecords/$script:MaxFindings/$script:MaxApps/$script:MaxAccounts" }))
$fmt = & $amod { @((Format-SraAlias 'APP_' 1), (Format-SraAlias 'APP_' 99), (Format-SraAlias 'APP_' 100), (Format-SraAlias 'APP_' 20000)) }
$pat = & $emod { $script:AppRefPattern }
Check 'AD04e alias format at the boundaries matches the evaluator (APP_01, APP_99, APP_100, APP_20000)' ((@($fmt | Where-Object { $_ -cnotmatch $pat }).Count -eq 0) -and (($fmt -join ',') -ceq 'APP_01,APP_99,APP_100,APP_20000'))
try {
    & $amod { $script:MaxApps = 2 }
    Check 'AD04f more apps than the cap -> ADAPTER_TOO_MANY_APPS (no truncation)' (Err (Cv $b) 'ADAPTER_TOO_MANY_APPS')
    & $amod { $script:MaxApps = 20000; $script:MaxAccounts = 1 }
    Check 'AD04g more accounts than the cap -> ADAPTER_TOO_MANY_ACCOUNTS' (Err (Cv $b) 'ADAPTER_TOO_MANY_ACCOUNTS')
} finally { & $amod { $script:MaxApps = 20000; $script:MaxAccounts = 10000 } }

Write-Host '== 6 unattributed AppId / UserId kept'
$b = New-Bundle
[void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $null $SID1 '3' '0'))
[void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $P1 '' '4' '0'))
[void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' '' $null '5' '0'))
$b.srum_facts.db.usage_rows_with_unresolved_id = 3
$r = Cv $b; $recs = @($r.input.records)
Check 'AD06a AppId-only / UserId-only / both unresolved rows are kept, each side separately' ($r.ok -and ($recs.Count -eq 5) -and ($recs[2].app_attribution -ceq 'unresolved') -and ($recs[2].account_attribution -ceq 'resolved') -and ($recs[3].app_attribution -ceq 'resolved') -and ($recs[3].account_attribution -ceq 'unresolved') -and ($recs[4].app_ref -eq $null) -and ($recs[4].account_ref -eq $null))
Check 'AD06b attribution partial (never complete with unresolved rows)' ((Comp $r 'attribution') -ceq 'partial')
$b.srum_facts.db.usage_rows_with_unresolved_id = 2
Check 'AD06c stated count (same definition) differs from the rows -> ADAPTER_ATTRIBUTION_INCONSISTENT' (Err (Cv $b) 'ADAPTER_ATTRIBUTION_INCONSISTENT')
$b.srum_facts.db.usage_rows_with_unresolved_id = -1
Check 'AD06d stated count unknown (-1): not compared, rows decide' ((Cv $b).ok -and ((Comp (Cv $b) 'attribution') -ceq 'partial'))

Write-Host '== 7 case link'
$b = New-Bundle; $b.case_facts.explicit_mismatch = $true; $b.case_facts.user_reported = $true
Check 'AD07a explicit mismatch wins over a user report' (((Cv $b).input.case_link) -ceq 'mismatch')
$b = New-Bundle; $b.case_facts.user_reported = $true
Check 'AD07b user report alone -> user_reported' (((Cv $b).input.case_link) -ceq 'user_reported')
$b = New-Bundle; $b.case_facts.explicit_mismatch = $null
Check 'AD07c nothing known -> unconfirmed' (((Cv $b).input.case_link) -ceq 'unconfirmed')

Write-Host '== 8-11 preservation'
function Pres($Route, $Acq, $Set, $Integ, $Anchor) { $b = New-Bundle; $b.srum_facts.preservation = @{ route = $Route; acquisition_state = $Acq; set_check_complete = $Set; set_integrity_error = $Integ; anchor_present = $Anchor }; return (Cv $b) }
Check 'AD08a existing preserved copy without SRUM B, all confirmed -> complete' ((Comp (Pres 'existing_copy' 'complete' $true $false $true) 'preservation') -ceq 'complete')
Check 'AD08b SRUM B route, all confirmed -> complete' ((Comp (Pres 'srum_b' 'complete' $true $false $true) 'preservation') -ceq 'complete')
Check 'AD08c no SRUM set at all -> not_acquired (not the same as SRUM B not used)' ((Comp (Pres 'none' 'unknown' $null $null $null) 'preservation') -ceq 'not_acquired')
Check 'AD09a SRUM B partial stays partial even when the set check passed' ((Comp (Pres 'srum_b' 'partial' $true $false $true) 'preservation') -ceq 'partial')
Check 'AD09b HOLD is never a normal handover -> not_evaluated' ((Comp (Pres 'srum_b' 'hold' $true $false $true) 'preservation') -ceq 'not_evaluated')
Check 'AD10a hash mismatch -> failed (not partial)' ((Comp (Pres 'srum_b' 'partial' $null $true $true) 'preservation') -ceq 'failed')
Check 'AD10b hash mismatch with unknown route -> failed (not not_evaluated)' ((Comp (Pres 'unknown' 'unknown' $null $true $null) 'preservation') -ceq 'failed')
$r10 = Pres 'srum_b' 'complete' $true $true $true
Check 'AD10c (R21) integrity error with a complete record and a passed set check -> failed + both contradictions as reasons' (((Comp $r10 'preservation') -ceq 'failed') -and (@($r10.diagnostics.preservation_reasons) -ccontains 'ACQUISITION_RECORD_COMPLETE_CONTRADICTED') -and (@($r10.diagnostics.preservation_reasons) -ccontains 'SET_CHECK_COMPLETE_CONTRADICTED'))
Check 'AD11a integrity not confirmed ($null) -> partial, never complete' ((Comp (Pres 'existing_copy' 'complete' $true $null $true) 'preservation') -ceq 'partial')
Check 'AD11b no external record -> partial' ((Comp (Pres 'existing_copy' 'complete' $true $false $false) 'preservation') -ceq 'partial')
Check 'AD11c route complete but independent check failed -> inconsistent (not silently normalised)' (Err (Pres 'srum_b' 'complete' $false $false $true) 'ADAPTER_PRESERVATION_INCONSISTENT')
Check 'AD11d "no set" with a set record -> inconsistent' (Err (Pres 'none' 'unknown' $true $null $null) 'ADAPTER_PRESERVATION_INCONSISTENT')
Check 'AD11e failed / interrupted -> failed' (((Comp (Pres 'srum_b' 'failed' $null $null $null) 'preservation') -ceq 'failed') -and ((Comp (Pres 'srum_b' 'interrupted' $null $null $null) 'preservation') -ceq 'failed'))

Write-Host '== 12-13 DB read vs id resolution; coverage gap vs unknown'
function DbB($PS, $RU, $EU) { $b = New-Bundle; $b.srum_facts.db.parse_status = $PS; $b.srum_facts.db.rows_unreadable = $RU; $b.srum_facts.db.ese_rows_unreadable = $EU; return $b }
Check 'AD12a partially_parsed caused by unresolved ids only -> db_read parsed (attribution says the rest)' ((Comp (Cv (DbB 'partially_parsed' 0 0)) 'db_read') -ceq 'parsed')
Check 'AD12b unreadable rows -> partially_parsed' ((Comp (Cv (DbB 'partially_parsed' 2 0)) 'db_read') -ceq 'partially_parsed')
Check 'AD12c ESE rows unknown (-1) -> partially_parsed (unknown is not 0)' ((Comp (Cv (DbB 'partially_parsed' 0 (-1))) 'db_read') -ceq 'partially_parsed')
Check 'AD12d parsed with unreadable rows -> ADAPTER_DB_READ_INCONSISTENT' (Err (Cv (DbB 'parsed' 1 0)) 'ADAPTER_DB_READ_INCONSISTENT')
$b = DbB 'parse_failed' 0 0
Check 'AD12e rows given while the DB was not read -> ADAPTER_ROWS_WITHOUT_READABLE_DB' (Err (Cv $b) 'ADAPTER_ROWS_WITHOUT_READABLE_DB')
$b.usage_rows = [System.Collections.ArrayList]@(); $r = Cv $b
Check 'AD12f DB not read, no rows -> db_read parse_failed, attribution not_evaluated (empty is not "no traffic")' ($r.ok -and ((Comp $r 'db_read') -ceq 'parse_failed') -and ((Comp $r 'attribution') -ceq 'not_evaluated'))
$b = New-Bundle; $b.usage_rows = [System.Collections.ArrayList]@(); $r = Cv $b
Check 'AD12g DB read, really no rows -> parsed / complete' ($r.ok -and ((Comp $r 'db_read') -ceq 'parsed') -and ((Comp $r 'attribution') -ceq 'complete'))
$b = New-Bundle; $b.usage_rows = $null
Check 'AD12h rows missing (null) is an error, not an empty table' (Err (Cv $b) 'ADAPTER_ROWS_NOT_LIST')
function CovB($B0, $G, $A) { $b = New-Bundle; $b.srum_facts.coverage = @{ before_oldest_minutes = $B0; internal_gap_stretches = $G; after_newest_minutes = $A }; return (Comp (Cv $b) 'focus_coverage') }
Check 'AD13a gap / outside retention / covered / unknown kept apart' (((CovB 0 2 0) -ceq 'gap_in_records') -and ((CovB 5 0 0) -ceq 'outside_retention') -and ((CovB 0 0 0) -ceq 'covered') -and ((CovB 0 (-1) 0) -ceq 'not_evaluated'))
$b = New-Bundle; $b.srum_facts.coverage = $null
Check 'AD13b no coverage detail -> not_evaluated (not overwritten by a complete preservation)' (((Comp (Cv $b) 'focus_coverage') -ceq 'not_evaluated') -and ((Comp (Cv $b) 'preservation') -ceq 'complete'))
$b = New-Bundle; $b.assess_facts.coverage_warning = $true
Check 'AD13c Assess coverage warning -> finding_match partial (case hash ok is not enough)' ((Comp (Cv $b) 'finding_match') -ceq 'partial')
$b = New-Bundle; $b.assess_facts.coverage_warning = $null
Check 'AD13d coverage warning unknown -> partial' ((Comp (Cv $b) 'finding_match') -ceq 'partial')

Write-Host '== 14 findings mapping'
$b = New-Bundle
[void]$b.findings.Add((Fd 'K2F_BCREDS_VERIFIED_TEMP' 'E3' 'probable' 'file_metadata_utc' '2026-10-01T10:20:00Z' 'SID_ALIAS_01' $null))
[void]$b.findings.Add((Fd 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null 'SRC_01'))
$r = Cv $b; $fs = @($r.input.findings)
Check 'AD14a missing integrity -> unverified (never verified); grade/status/time kept' ($r.ok -and ($fs[0].evidence_integrity -ceq 'unverified') -and ($fs[0].evidence_grade -ceq 'E3') -and ($fs[0].time_basis -ceq 'file_metadata_utc') -and ($fs[1].evidence_integrity -ceq 'verified'))
Check 'AD14b no account link -> account unresolved; app always unresolved' ((@($fs | Where-Object { $_.account_attribution -cne 'unresolved' }).Count -eq 0) -and (@($fs | Where-Object { $_.app_attribution -cne 'unresolved' }).Count -eq 0))
$b.findings[0].time_basis = 'event_utc'; $b.findings[0].observed_time_utc = $null
Check 'AD14c event_utc without a time -> ADAPTER_FINDING_EVENT_TIME_MISSING' (Err (Cv $b) 'ADAPTER_FINDING_EVENT_TIME_MISSING')
$b = New-Bundle; [void]$b.findings.Add((Fd 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'local_time' $null 'SRC_01'))
Check 'AD14d unknown time_basis -> ADAPTER_FINDING_TIME_BASIS_UNKNOWN' (Err (Cv $b) 'ADAPTER_FINDING_TIME_BASIS_UNKNOWN')
$b = New-Bundle; [void]$b.findings.Add((Fd 'K2F_CHAN_REGISTERED' 'E4' 'Observed' 'unavailable' $null 'SRC_01'))
Check 'AD14e enum case is significant (Observed rejected)' (Err (Cv $b) 'ADAPTER_FINDING_PROPOSITION_STATUS_INVALID')

Write-Host '== account links (internal synthetic contract)'
$b = New-Bundle; [void]$b.findings.Add((Fd 'PAYLOAD_KNOWN_HASH' 'E4' 'observed' 'unavailable' $null 'SID_ALIAS_01'))
$b.account_links = @(@{ source_id = 'SID_ALIAS_01'; user_key = $SID1 })
Check 'ADL1 links without account_links_source = synthetic_test are refused' (Err (Cv $b) 'ADAPTER_ACCOUNT_LINK_SOURCE_UNSUPPORTED')
$b.account_links_source = 'synthetic_test'; $r = Cv $b
Check 'ADL2 linked by exact SID: finding account = the SRUM rows account (ACC_01)' ($r.ok -and (@($r.input.findings)[0].account_ref -ceq 'ACC_01') -and (@($r.input.records)[0].account_ref -ceq 'ACC_01'))
$b.account_links = @(@{ source_id = 'SID_ALIAS_01'; user_key = $SID2 }); $r = Cv $b
Check 'ADL3 link to a SID without SRUM rows: resolved to its own alias (-> mismatch in the evaluator), never matched' ($r.ok -and (@($r.input.findings)[0].account_ref -ceq 'ACC_02') -and (@($r.input.records)[0].account_ref -ceq 'ACC_01'))
$b.account_links = @(@{ source_id = 'SID_ALIAS_01'; user_key = $SID1 }, @{ source_id = 'SID_ALIAS_01'; user_key = $SID2 })
Check 'ADL4 one alias -> two SIDs: ADAPTER_ACCOUNT_LINK_CONFLICT' (Err (Cv $b) 'ADAPTER_ACCOUNT_LINK_CONFLICT')
$b.account_links = @(@{ source_id = 'SID_ALIAS_01'; user_key = $SID1 }, @{ source_id = 'SID_ALIAS_02'; user_key = $SID1 })
Check 'ADL5 two aliases -> one SID: ADAPTER_ACCOUNT_LINK_CONFLICT' (Err (Cv $b) 'ADAPTER_ACCOUNT_LINK_CONFLICT')
$b.account_links = @(@{ source_id = 'SID_ALIAS_1'; user_key = $SID1 })
Check 'ADL6 non-canonical alias text -> ADAPTER_ACCOUNT_LINK_INVALID' (Err (Cv $b) 'ADAPTER_ACCOUNT_LINK_INVALID')

Write-Host '== 15-16 never path_verified / never verified case link'
$b = New-Bundle; $b.launcher_names = @('nikke_launcher.exe', 'svchost.exe')
$r = Cv $b
Check 'AD15 name match only gives name_only, no path_verified anywhere' ((@($r.input.apps | Where-Object { $_.nikke_relation -ceq 'path_verified' }).Count -eq 0) -and ($r.diagnostics.app_relations.path_verified -eq 0))
foreach ($al in @('srum_b_handoff', 'verified', 'user_table')) {
    $b = New-Bundle; $b.case_facts.acquisition_link = $al
    Check ("AD16 acquisition_link '" + $al + "' refused (no verified case link from unapproved evidence)") (Err (Cv $b) 'ADAPTER_CASE_LINK_EVIDENCE_UNSUPPORTED')
}

Write-Host '== 17 no raw SID / path / free text in the result'
$b = New-Bundle; [void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $P3 $SID2 '9' '0'))
[void]$b.findings.Add((Fd 'PAYLOAD_KNOWN_HASH' 'E4' 'observed' 'unavailable' $null 'SID_ALIAS_01'))
$b.account_links_source = 'synthetic_test'; $b.account_links = @(@{ source_id = 'SID_ALIAS_01'; user_key = $SID1 })
$j = ConvertTo-Json (Cv $b) -Depth 10
Check 'AD17a successful result holds no SID, path, leaf name or alias source text' (($j -notmatch 'S-1-5-21') -and ($j -notmatch 'HarddiskVolume') -and ($j -notmatch 'nikke_launcher') -and ($j -notmatch 'svchost') -and ($j -notmatch 'SID_ALIAS'))
$b = New-Bundle; $b.usage_rows[0].user_sid = 'C:\Users\alice'; [void]$b.findings.Add((Fd 'C:\Users\bob\x.txt' 'E4' 'observed' 'unavailable' $null 'S-1-5-21-1-2-3'))
$j = ConvertTo-Json (Cv $b) -Depth 10
Check 'AD17b error result holds only fixed codes and indexes (no input text echoed)' (($j -notmatch 'alice') -and ($j -notmatch 'bob') -and ($j -notmatch 'S-1-5-21') -and ($j -notmatch 'Users'))
$src = [System.IO.File]::ReadAllText((Join-Path $root 'NIKKE-SrumAdapter.psm1'), [System.Text.Encoding]::UTF8)
$forbidden = @('Get-Content', 'Set-Content', 'Out-File', 'Add-Content', 'Remove-Item', 'New-Item', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Start-Process', 'Invoke-Expression', 'System.IO.File', 'System.Net', 'Write-Host', 'Write-Output', 'Registry', '$env:', 'Import-Module')
Check 'AD17c adapter module has no I/O / log / network / env tokens' (@($forbidden | Where-Object { $src.Contains($_) }).Count -eq 0)
Check 'AD17d adapter module is UTF-8 with BOM' (([System.IO.File]::ReadAllBytes((Join-Path $root 'NIKKE-SrumAdapter.psm1'))[0..2] -join ',') -ceq '239,187,191')

Write-Host '== 18-19 fixed error codes; no partial input on error'
$cases = @(
    @('not an object', 'x', 'ADAPTER_BUNDLE_NOT_OBJECT'),
    @('wrong bundle contract', @{ contract = 'nikke-sre-adapter-bundle/x' }, 'ADAPTER_BUNDLE_CONTRACT_UNSUPPORTED')
)
foreach ($c in $cases) { Check ('AD18 ' + $c[0]) (Err (Cv $c[1]) $c[2]) }
$b = New-Bundle; $b.focus.end_utc = $b.focus.start_utc
Check 'AD18 empty focus -> ADAPTER_FOCUS_INVALID' (Err (Cv $b) 'ADAPTER_FOCUS_INVALID')
$b = New-Bundle; $b.srum_facts.preservation.route = 'b0'
Check 'AD18 unknown route value -> ADAPTER_PRESERVATION_ROUTE_INVALID' (Err (Cv $b) 'ADAPTER_PRESERVATION_ROUTE_INVALID')
$b = New-Bundle; for ($i = 0; $i -lt 1200; $i++) { [void]$b.usage_rows.Add((Row 'x' 'y' $P1 $SID1 '1' '1')) }
$r = Cv $b
Check 'AD19a many bad rows: ok=false, input=null, errors capped at 1000, total counted' ((-not $r.ok) -and ($null -eq $r.input) -and (@($r.errors).Count -eq 1000) -and ($r.errors_total -ge 1200) -and $r.errors_truncated)
$b = New-Bundle; $b.usage_rows[1].bytes_sent = 'x'
$r = Cv $b
Check 'AD19b one bad row among good ones: whole conversion refused (no partial input)' ((-not $r.ok) -and ($null -eq $r.input) -and (@($r.errors)[0].index -eq 1))

Write-Host '== 21 (R12) finding codes from the evaluator ledger table only'
$b = New-Bundle; [void]$b.findings.Add((Fd 'K2F_NOT_IN_LEDGER' 'E2' 'suspected' 'unavailable' $null 'SRC_01'))
Check 'AD21a ledger-shaped but unknown code -> ADAPTER_FINDING_CODE_UNKNOWN (regex shape is not enough)' (Err (Cv $b) 'ADAPTER_FINDING_CODE_UNKNOWN')
$b = New-Bundle; [void]$b.findings.Add((Fd 'payload_known_hash' 'E4' 'observed' 'unavailable' $null 'SRC_01'))
Check 'AD21b lower-case spelling of a ledger code -> unknown (ordinal match)' (Err (Cv $b) 'ADAPTER_FINDING_CODE_UNKNOWN')
$codes = @(Get-SreLedgerCodes)
$b = New-Bundle; foreach ($c in $codes) { [void]$b.findings.Add((Fd $c $null 'unknown' 'unavailable' $null $null 'unverified' 'not_detected')) }
$r = Cv $b
Check ('AD21c every evaluator ledger code (' + $codes.Count + ') passes the adapter, and the evaluator accepts them') ($r.ok -and ($codes.Count -gt 0) -and ($codes.Count -eq (& $emod { $script:Ledger.Count })) -and (Invoke-SrumEvaluation -InputObject $r.input).validation.ok)
Remove-Module NIKKE-SrumEvaluation
try {
    $b = New-Bundle
    Check 'AD21d evaluator module not loaded -> ADAPTER_LEDGER_UNAVAILABLE (fail closed, no own list)' (Err (Cv $b) 'ADAPTER_LEDGER_UNAVAILABLE')
    function global:Get-SreLedgerCodes { return @('PAYLOAD_KNOWN_HASH', 'FAKE_CODE') }
    Check 'AD21e a same-named function from outside the evaluator module is not trusted' (Err (Cv $b) 'ADAPTER_LEDGER_UNAVAILABLE')
} finally {
    Remove-Item function:\Get-SreLedgerCodes -ErrorAction SilentlyContinue
    Import-Module (Join-Path $root 'NIKKE-SrumEvaluation.psm1') -Force; $emod = Get-Module NIKKE-SrumEvaluation
}
Check 'AD21f after re-import the ledger is available again' ((Cv (New-Bundle)).ok)

Write-Host '== 22 (R16) enumerated values must be strings (one-element arrays refused)'
$arr = @(
    @('route', { param($x) $x.srum_facts.preservation.route = @('existing_copy') }, 'ADAPTER_PRESERVATION_ROUTE_INVALID'),
    @('acquisition_state', { param($x) $x.srum_facts.preservation.acquisition_state = @('complete') }, 'ADAPTER_ACQUISITION_STATE_INVALID'),
    @('parse_status', { param($x) $x.srum_facts.db.parse_status = @('parsed') }, 'ADAPTER_PARSE_STATUS_INVALID'),
    @('acquisition_link', { param($x) $x.case_facts.acquisition_link = @('none') }, 'ADAPTER_CASE_LINK_EVIDENCE_UNSUPPORTED'),
    @('bundle contract', { param($x) $x.contract = @('nikke-sre-adapter-bundle/sre2d-0.3') }, 'ADAPTER_BUNDLE_CONTRACT_UNSUPPORTED'),
    @('launcher_names_source', { param($x) $x.launcher_names_source = @('synthetic_test') }, 'ADAPTER_LAUNCHER_NAMES_SOURCE_UNSUPPORTED'),
    @('account_links_source', { param($x) $x.account_links = @(@{ source_id = 'SID_ALIAS_01'; user_key = $SID1 }); $x.account_links_source = @('synthetic_test') }, 'ADAPTER_ACCOUNT_LINK_SOURCE_UNSUPPORTED'),
    @('finding time_basis', { param($x) [void]$x.findings.Add((Fd 'K2F_CHAN_REGISTERED' 'E4' 'observed' @('unavailable') $null 'SRC_01')) }, 'ADAPTER_FINDING_TIME_BASIS_UNKNOWN'),
    @('finding status', { param($x) [void]$x.findings.Add((Fd 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null 'SRC_01' 'verified' @('detected'))) }, 'ADAPTER_FINDING_STATUS_INVALID'),
    @('finding integrity', { param($x) [void]$x.findings.Add((Fd 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null 'SRC_01' @('verified'))) }, 'ADAPTER_FINDING_INTEGRITY_INVALID'),
    @('finding grade', { param($x) [void]$x.findings.Add((Fd 'K2F_CHAN_REGISTERED' @('E4') 'observed' 'unavailable' $null 'SRC_01')) }, 'ADAPTER_FINDING_GRADE_INVALID'),
    @('finding code', { param($x) [void]$x.findings.Add((Fd @('K2F_CHAN_REGISTERED') 'E4' 'observed' 'unavailable' $null 'SRC_01')) }, 'ADAPTER_FINDING_CODE_UNKNOWN')
)
foreach ($t in $arr) { $b = New-Bundle; & $t[1] $b; Check ('AD22 one-element array as ' + $t[0] + ' -> ' + $t[2]) (Err (Cv $b) $t[2]) }

Write-Host '== 23 (R16) launcher name source, auxiliary counts and lengths'
$b = New-Bundle; $b.launcher_names_source = 'fixed_list'; $b.Remove('launcher_names'); $r = Cv $b
# SRE-3 expectation change (CR-L): the fixed list is no longer empty (5 adopted names) -> P1 (nikke_launcher.exe) is name_only
Check 'AD23a fixed_list (production): adopted list (5 names) -> P1 nikke_launcher.exe is name_only, class launcher_main' ($r.ok -and (@($r.input.apps)[0].nikke_relation -ceq 'name_only') -and ($r.diagnostics.launcher_names_used -eq 5) -and ($r.diagnostics.app_relations.name_only -eq 1) -and ((@($r.diagnostics.name_only_classes)[0]).name_class -ceq 'launcher_main'))
$b = New-Bundle; $b.launcher_names_source = 'fixed_list'
Check 'AD23b fixed_list with names in the bundle -> ADAPTER_LAUNCHER_NAMES_UNEXPECTED (no user names in production)' (Err (Cv $b) 'ADAPTER_LAUNCHER_NAMES_UNEXPECTED')
$b = New-Bundle; $b.Remove('launcher_names_source')
Check 'AD23c names without a source -> ADAPTER_LAUNCHER_NAMES_SOURCE_UNSUPPORTED' (Err (Cv $b) 'ADAPTER_LAUNCHER_NAMES_SOURCE_UNSUPPORTED')
$b = New-Bundle; $b.launcher_names = @(1..9 | ForEach-Object { 'a' + $_ + '.exe' })
Check 'AD23d 9 launcher names (cap 8) -> ADAPTER_TOO_MANY_LAUNCHER_NAMES (no truncation)' (Err (Cv $b) 'ADAPTER_TOO_MANY_LAUNCHER_NAMES')
foreach ($bad in @('C:\Games\nikke_launcher.exe', ('a' * 200 + '.exe'), 'launcher', '', 'x.exe ')) {
    $b = New-Bundle; $b.launcher_names = @($bad)
    Check ('AD23e bad launcher name form (len ' + $bad.Length + ') -> ADAPTER_LAUNCHER_NAME_INVALID') (Err (Cv $b) 'ADAPTER_LAUNCHER_NAME_INVALID')
}
$b = New-Bundle; $b.launcher_names = 'nikke_launcher.exe'
Check 'AD23f launcher names as a plain string (not a list) -> ADAPTER_LAUNCHER_NAMES_INVALID' (Err (Cv $b) 'ADAPTER_LAUNCHER_NAMES_INVALID')
try {
    & $amod { $script:MaxAccountLinks = 2 }
    $b = New-Bundle; $b.account_links_source = 'synthetic_test'
    $b.account_links = @(@{ source_id = 'SID_ALIAS_01'; user_key = $SID1 }, @{ source_id = 'SID_ALIAS_02'; user_key = $SID2 }, @{ source_id = 'SID_ALIAS_03'; user_key = 'S-1-5-21-1111111111-2222222222-3333333333-1003' })
    Check 'AD23g synthetic account links over the cap -> ADAPTER_TOO_MANY_ACCOUNT_LINKS' (Err (Cv $b) 'ADAPTER_TOO_MANY_ACCOUNT_LINKS')
} finally { & $amod { $script:MaxAccountLinks = 10000 } }
$b = New-Bundle; $b.usage_rows[0].app = '\Device\HarddiskVolume3\' + ('a' * 32767)
Check 'AD23h app path over 32767 characters -> ADAPTER_ROW_APP_TOO_LONG' (Err (Cv $b) 'ADAPTER_ROW_APP_TOO_LONG')
$b = New-Bundle; $b.usage_rows[0].user_sid = 'S-1-5-21' + ('-1234567890' * 17)
Check 'AD23i SID over 184 characters -> ADAPTER_ROW_USER_INVALID' (Err (Cv $b) 'ADAPTER_ROW_USER_INVALID')
foreach ($s in @('SID_ALIAS_0001', 'C:\Users\x', 'S-1-5-21-1-2-3', 'src_01')) {
    $b = New-Bundle; [void]$b.findings.Add((Fd 'K2F_CHAN_REGISTERED' 'E4' 'observed' 'unavailable' $null $s))
    Check ('AD23j source_id outside the Assess form -> ADAPTER_FINDING_SOURCE_INVALID') (Err (Cv $b) 'ADAPTER_FINDING_SOURCE_INVALID')
}

Write-Host '== 24 (R15) only the internal bundle fields are accepted'
foreach ($k in @('case_link', 'path_verified_apps', 'apps', 'Contract2')) {
    $b = New-Bundle; $b[$k] = 'verified'
    $r = Cv $b; $j = ConvertTo-Json $r -Depth 6
    Check ('AD24 unknown bundle key "' + $k + '" -> ADAPTER_BUNDLE_KEY_UNKNOWN (value not echoed)') ((Err $r 'ADAPTER_BUNDLE_KEY_UNKNOWN') -and ($j -notmatch $k))
}

Write-Host '== 25 (R19) Assess result of unverified origin'
$b = New-Bundle; $b.assess_facts.source = 'unverified_in_memory'
[void]$b.findings.Add((Fd 'PAYLOAD_KNOWN_HASH' 'E4' 'observed' 'unavailable' $null 'SID_ALIAS_01' 'verified'))
$r = Cv $b
Check 'AD25a unverified_in_memory: finding_match capped at partial, every finding read as unverified (count in diagnostics)' ($r.ok -and ((Comp $r 'finding_match') -ceq 'partial') -and (@($r.input.findings)[0].evidence_integrity -ceq 'unverified') -and ($r.diagnostics.findings_integrity_read_as_unverified -eq 1) -and ($r.diagnostics.assess_source -ceq 'unverified_in_memory'))
Check 'AD25b the Assess grade / status / code are not rewritten (only the SRE reading of integrity)' ((@($r.input.findings)[0].evidence_grade -ceq 'E4') -and (@($r.input.findings)[0].proposition_status -ceq 'observed') -and (@($r.input.findings)[0].finding_code -ceq 'PAYLOAD_KNOWN_HASH'))
$b.assess_facts.case_integrity_ok = $false
Check 'AD25c unverified source reporting no case integrity -> unavailable' ((Comp (Cv $b) 'finding_match') -ceq 'unavailable')
foreach ($s in @($null, 'approved_core', 'true', @('synthetic_test'))) {
    $b = New-Bundle; if ($null -eq $s) { $b.assess_facts.Remove('source') } else { $b.assess_facts.source = $s }
    Check ('AD25d Assess source ' + $(if ($null -eq $s) { '(missing)' } else { [string]$s }) + ' -> ADAPTER_ASSESS_SOURCE_UNSUPPORTED (a flag or a name is no trust basis)') (Err (Cv $b) 'ADAPTER_ASSESS_SOURCE_UNSUPPORTED')
}
$b = New-Bundle; $b.assess_facts.source = 'unverified_in_memory'; $b.case_facts.user_reported = $true
[void]$b.findings.Add((Fd 'PAYLOAD_KNOWN_HASH' 'E4' 'observed' 'unavailable' $null 'SID_ALIAS_01' 'verified'))
$r = Cv $b; $in3 = $r.input; @($in3.apps)[0].nikke_relation = 'path_verified'; $o3 = Invoke-SrumEvaluation -InputObject $in3
$d3 = @($o3.categories | Where-Object { $_.id -ceq 'D' })[0]
Check 'AD25e (test-only path_verified) unverified Assess finding: D only conditional (FINDING_INTEGRITY_UNVERIFIED), never a confirmed infection fact' ($d3.established -and $d3.conditional -and (@($d3.pairs[0].conditions) -ccontains 'FINDING_INTEGRITY_UNVERIFIED') -and (@($o3.statements.confirmed_facts | Where-Object { $_.msg_id -ceq 'FACT_INFECTION_FINDING' }).Count -eq 0))

Write-Host '== 26 (R21) hash mismatch after a complete record -> failed -> evaluator A'
$o10 = Invoke-SrumEvaluation -InputObject $r10.input
Check 'AD26 evaluator: A (preservation failed), B-F not_evaluable, no traffic evaluation' (($o10.headline_category -ceq 'A') -and (@($o10.categories | Where-Object { ($_.id -cne 'A') -and ($_.evaluation_state -cne 'not_evaluable') }).Count -eq 0) -and ($null -eq $o10.traffic))
$r10b = Pres 'srum_b' 'complete' $false $false $true
Check 'AD26b a contradiction WITHOUT an integrity error stays an input error (contract kept)' (Err $r10b 'ADAPTER_PRESERVATION_INCONSISTENT')

Write-Host '== 27 (R22) SRUM time basis passed to the evaluator'
$b = New-Bundle; $b.srum_facts.Remove('time_basis')
Check 'AD27a time_basis missing -> ADAPTER_SRUM_TIME_BASIS_INVALID (no default)' (Err (Cv $b) 'ADAPTER_SRUM_TIME_BASIS_INVALID')
$b = New-Bundle; $b.srum_facts.time_basis = @('utc_confirmed')
Check 'AD27b one-element array -> ADAPTER_SRUM_TIME_BASIS_INVALID' (Err (Cv $b) 'ADAPTER_SRUM_TIME_BASIS_INVALID')
$b = New-Bundle; $b.srum_facts.time_basis = 'utc_unconfirmed'; $r = Cv $b
Check 'AD27c utc_unconfirmed is passed through as srum_time_basis' ($r.ok -and ($r.input.srum_time_basis -ceq 'utc_unconfirmed'))

Write-Host '== 28 (SRE-2d) pure app attribution, method B (synthetic evidence only)'
function New-Ev {
    return @{ launcher_roots = @('C:\Games\NIKKE\Launcher'); event_source_coverage_start_utc = '2026-09-01T00:00:00Z'
        mapping_events = [System.Collections.ArrayList]@(
            @{ letter = 'C:'; device = '\Device\HarddiskVolume3'; time_utc = '2026-09-30T08:00:00Z'; kind = 'mount_event'; origin = 'source_device'; case_bound = $true },
            @{ letter = 'C:'; device = '\Device\HarddiskVolume3'; time_utc = '2026-10-05T08:00:00Z'; kind = 'acquisition_snapshot'; origin = 'source_device'; case_bound = $true }) }
}
function AttrB($Ev, [string]$Tb = 'utc_confirmed') { $b = New-Bundle; $b.attribution_evidence = $Ev; $b.attribution_evidence_source = 'synthetic_test'; $b.srum_facts.time_basis = $Tb; return $b }
function RelOf($R, [int]$I = 0) { if (-not $R.ok) { return ('<error:' + ((@($R.errors) | ForEach-Object { $_.code }) -join ',') + '>') }; return (@($R.input.apps)[$I]).nikke_relation }
$r = Cv (AttrB (New-Ev))
Check 'AD28a mount event before + snapshot after, same letter/device, root and name match -> path_verified' (((RelOf $r) -ceq 'path_verified') -and ($r.diagnostics.attribution_reasons.METHOD_B_MAPPING_HELD -eq 1))
$o = Invoke-SrumEvaluation -InputObject $r.input
Check 'AD28b evaluator: C established from the verified app (synthetic)' ((@($o.categories | Where-Object { $_.id -ceq 'C' })[0]).established)
$b = AttrB (New-Ev); [void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' $P2 $SID1 '9' '0')); $r = Cv $b
Check 'AD28c same leaf name on another volume / path -> name_only, never path_verified' (((RelOf $r 0) -ceq 'path_verified') -and ((RelOf $r 1) -ceq 'name_only'))
$ev = New-Ev; $ev.mapping_events.RemoveAt(0); $r = Cv (AttrB $ev)
Check 'AD28d acquisition-time mapping alone (no mount event before the period) -> not verified (ACQUISITION_MAPPING_ONLY)' (((RelOf $r) -ceq 'name_only') -and ($r.diagnostics.attribution_reasons.ACQUISITION_MAPPING_ONLY -eq 1))
$ev = New-Ev; $ev.mapping_events[0].origin = 'analysis_device'
Check 'AD28e a mapping recorded on the analysis device -> ADAPTER_ATTRIBUTION_ORIGIN_INVALID (never mixed in)' (Err (Cv (AttrB $ev)) 'ADAPTER_ATTRIBUTION_ORIGIN_INVALID')
$ev = New-Ev; [void]$ev.mapping_events.Add(@{ letter = 'C:'; device = '\Device\HarddiskVolume5'; time_utc = '2026-10-03T08:00:00Z'; kind = 'mount_event'; origin = 'source_device'; case_bound = $true }); $r = Cv (AttrB $ev)
Check 'AD28f the letter mapped to another device in between -> MAPPING_CONFLICT, not verified' (((RelOf $r) -ceq 'name_only') -and ($r.diagnostics.attribution_reasons.MAPPING_CONFLICT -eq 1))
$ev = New-Ev; foreach ($e in $ev.mapping_events) { $e.case_bound = $false }; $r = Cv (AttrB $ev)
Check 'AD28g events not bound to the case are left out (counted) -> not verified' (((RelOf $r) -ceq 'name_only') -and ($r.diagnostics.attribution_events_unbound -eq 2))
$ev = New-Ev; $ev.event_source_coverage_start_utc = '2026-10-01T12:00:00Z'; $r = Cv (AttrB $ev)
Check 'AD28h event source not covering the period start -> not verified (absence of contrary events is no proof)' (((RelOf $r) -ceq 'name_only') -and ($r.diagnostics.attribution_reasons.EVENT_SOURCE_NOT_COVERING_PERIOD -eq 1))
$ev = New-Ev; $ev.mapping_events[0].time_utc = '2026-10-01T00:00:00Z'
Check 'AD28i mount event 9 h before the period: verified with confirmed UTC, NOT with unconfirmed UTC (14 h margin)' (((RelOf (Cv (AttrB $ev 'utc_confirmed'))) -ceq 'path_verified') -and ((RelOf (Cv (AttrB (& { $x = New-Ev; $x.mapping_events[0].time_utc = '2026-10-01T00:00:00Z'; $x }) 'utc_unconfirmed'))) -ceq 'name_only'))
$b = AttrB (New-Ev); $b.Remove('attribution_evidence_source')
Check 'AD28j evidence without a source -> ADAPTER_ATTRIBUTION_SOURCE_UNSUPPORTED' (Err (Cv $b) 'ADAPTER_ATTRIBUTION_SOURCE_UNSUPPORTED')
$b = AttrB (New-Ev); $b.attribution_evidence_source = 'b0_case'
Check 'AD28k any production-like source name -> ADAPTER_ATTRIBUTION_SOURCE_UNSUPPORTED (no production source yet)' (Err (Cv $b) 'ADAPTER_ATTRIBUTION_SOURCE_UNSUPPORTED')
# SRE-3 expectation change (CR-L): the fixed list now holds nikke_launcher.exe, so the "name not in the list" case uses
# an app below the recorded root whose name is NOT in the adopted list.
$b = AttrB (New-Ev); $b.launcher_names_source = 'fixed_list'; $b.Remove('launcher_names')
foreach ($row in $b.usage_rows) { $row.app = '\Device\HarddiskVolume3\Games\NIKKE\Launcher\launcher_helper.exe' }; $r = Cv $b
Check 'AD28l evidence but the name is not in the fixed list -> not verified (NAME_NOT_IN_LIST)' (((RelOf $r) -cne 'path_verified') -and ($r.diagnostics.attribution_reasons.NAME_NOT_IN_LIST -eq 1))
$ev = New-Ev; $ev.launcher_roots = @('\\server\share\Launcher')
Check 'AD28m root not in the local DOS form -> ADAPTER_ATTRIBUTION_ROOT_INVALID' (Err (Cv (AttrB $ev)) 'ADAPTER_ATTRIBUTION_ROOT_INVALID')
$ev = New-Ev; $ev.launcher_roots = @('C:\Games\NIKKE')
Check 'AD28n app under a sub-folder of the recorded root is accepted only below a recorded root (C:\Games\NIKKE covers ...\Launcher)' ((RelOf (Cv (AttrB $ev))) -ceq 'path_verified')
$ev = New-Ev; $ev.launcher_roots = @('C:\Games\NIKKE\Launch')
Check 'AD28o a root that is only a string prefix (Launch vs Launcher) is not "below" -> not verified' ((RelOf (Cv (AttrB $ev))) -cne 'path_verified')
$j = ConvertTo-Json (Cv (AttrB (New-Ev))) -Depth 10
Check 'AD28p result with evidence: no root, path, device name or SID' (($j -notmatch 'Games') -and ($j -notmatch 'HarddiskVolume') -and ($j -notmatch 'S-1-5-21'))

Write-Host '== 29 (SRE-3 CR-L) adopted fixed launcher name list: exact names, two classes, name_only at most'
function NameB([string[]]$Leaves, [string]$FirstStart = '2026-10-01T08:00:00Z', [string]$FirstEnd = '2026-10-01T09:00:00Z') {
    $b = New-Bundle; $b.launcher_names_source = 'fixed_list'; $b.Remove('launcher_names'); $b.usage_rows = [System.Collections.ArrayList]::new()
    foreach ($lf in $Leaves) { [void]$b.usage_rows.Add((Row $FirstStart $FirstEnd ('\Device\HarddiskVolume3\Apps\x\' + $lf) $SID1 '10' '1')); [void]$b.usage_rows.Add((Row '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z' ('\Device\HarddiskVolume3\Apps\x\' + $lf) $SID1 '20' '2')) }
    return $b
}
$five = @('nikke_launcher.exe', 'nikke_launcher_google.exe', 'nikke_launcher_hmt.exe', 'tbs_browser.exe', 'intl_service.exe')
$r = Cv (NameB $five)
Check 'AD29a the 5 adopted names -> 5 name_only apps; classes launcher_main 3 / related_component 2' ($r.ok -and ($r.diagnostics.app_relations.name_only -eq 5) -and ($r.diagnostics.name_class_counts.launcher_main -eq 3) -and ($r.diagnostics.name_class_counts.related_component -eq 2) -and (@($r.diagnostics.name_only_classes).Count -eq 5))
# per name: one app per bundle, so its class is the only entry
$okEach = $true
foreach ($pair in @(@('nikke_launcher.exe', 'launcher_main'), @('nikke_launcher_google.exe', 'launcher_main'), @('nikke_launcher_hmt.exe', 'launcher_main'), @('tbs_browser.exe', 'related_component'), @('intl_service.exe', 'related_component'))) {
    $r1 = Cv (NameB @($pair[0])); if (-not ($r1.ok -and ((@($r1.input.apps)[0]).nikke_relation -ceq 'name_only') -and ((@($r1.diagnostics.name_only_classes)[0]).name_class -ceq $pair[1]))) { $okEach = $false }
}
Check 'AD29b each adopted name gets its own class (launcher main x3, related component x2)' $okEach
$r = Cv (NameB @('chrome.exe'))
Check 'AD29c chrome.exe is NOT a name match (unknown; no class)' ($r.ok -and ((@($r.input.apps)[0]).nikke_relation -ceq 'unknown') -and (@($r.diagnostics.name_only_classes).Count -eq 0))
$near = @('nikke_launcher.exe ', ' nikke_launcher.exe', 'nikke_launcher.exe.bak', 'nikke_launcher.ex', 'xnikke_launcher.exe', 'nikke_launcher2.exe', 'nikke_launcher.exe:zone', 'nikke_launcher.dll', 'nikke-launcher.exe', 'tbs_browser.exe.exe', 'intl_service', 'nikke_launcher_google2.exe')
$bad = @(); foreach ($n in $near) { $r1 = Cv (NameB @($n)); if ((-not $r1.ok) -or ((@($r1.input.apps)[0]).nikke_relation -ceq 'name_only')) { $bad += $n } }
Check ('AD29d near-miss names (extra leading / trailing characters, other extension, partial, look-alike) are never name_only' + $(if ($bad.Count) { ' [' + ($bad -join '|') + ']' } else { '' })) ($bad.Count -eq 0)
$r = Cv (NameB @('NIKKE_LAUNCHER.EXE', 'Tbs_Browser.Exe'))
Check 'AD29e Windows file names are case-insensitive: upper / mixed case of an adopted name -> name_only with its class' ($r.ok -and ($r.diagnostics.name_class_counts.launcher_main -eq 1) -and ($r.diagnostics.name_class_counts.related_component -eq 1))
$r = Cv (NameB @('nikke_launcher.exe', 'helper_new.exe') '2026-10-01T10:00:00Z' '2026-10-01T11:00:00Z')
$rels = (@($r.input.apps | ForEach-Object { $_.nikke_relation }) | Sort-Object) -join ','
Check 'AD29f first seen inside the focus: an adopted name stays name_only, any other app is unverified_candidate (kept apart)' ($r.ok -and ($rels -ceq 'name_only,unverified_candidate'))
$o = Invoke-SrumEvaluation -InputObject (Cv (NameB $five)).input
Check 'AD29g evaluator: name_only apps never establish C (no path_verified); B holds them as name-only / unverified traffic' ((-not (@($o.categories | Where-Object { $_.id -ceq 'C' })[0]).established) -and (@((@($o.categories | Where-Object { $_.id -ceq 'B' })[0]).basis) -ccontains 'APP_NAME_ONLY_OR_UNVERIFIED_TRAFFIC_IN_FOCUS'))
$j = ConvertTo-Json (Cv (NameB $five)) -Depth 10
Check 'AD29h the matched names are not copied into the result (aliases + class words only)' (($j -notmatch 'nikke_launcher') -and ($j -notmatch 'tbs_browser') -and ($j -notmatch 'intl_service') -and ($j -match 'launcher_main'))
$r = Cv (NameB $five)
Check 'AD29i result contract sre3-0.4; launcher_name_list_pending removed from pending; no path_verified from a name' (($r.contract -ceq 'nikke-sre-adapter-result/sre3-0.4') -and (@($r.diagnostics.pending) -cnotcontains 'launcher_name_list_pending') -and ($r.diagnostics.app_relations.path_verified -eq 0))
$b = New-Bundle; $b.launcher_names = @('custom_test.exe'); $b.usage_rows[0].app = '\Device\HarddiskVolume3\x\custom_test.exe'; $b.usage_rows[1].app = '\Device\HarddiskVolume3\x\custom_test.exe'; $r = Cv $b
Check 'AD29j synthetic_test names (test contract) get the class synthetic_test_name, never launcher_main' ($r.ok -and ($r.diagnostics.name_class_counts.synthetic_test_name -eq 1) -and ($r.diagnostics.name_class_counts.launcher_main -eq 0))

Write-Host '== 20 contract with the evaluator'
Check 'AD20a adapter EvalContract equals the evaluator input contract' ((& $amod { $script:EvalContract }) -ceq (& $emod { $script:InputContract }))
$b = New-Bundle; $b.case_facts.user_reported = $true
[void]$b.findings.Add((Fd 'PAYLOAD_KNOWN_HASH' 'E4' 'observed' 'unavailable' $null 'SID_ALIAS_01'))
[void]$b.findings.Add((Fd 'K2F_BCREDS_VERIFIED_TEMP' 'E3' 'probable' 'file_metadata_utc' '2026-10-01T10:20:00Z' 'SID_ALIAS_01' 'case_only'))
$b.account_links_source = 'synthetic_test'; $b.account_links = @(@{ source_id = 'SID_ALIAS_01'; user_key = $SID1 })
$r = Cv $b; $o = Invoke-SrumEvaluation -InputObject $r.input
Check 'AD20b full synthetic chain evaluates (ok); no C without path_verified, so D-F not established' ($r.ok -and $o.validation.ok -and (-not (@($o.categories | Where-Object { $_.id -ceq 'C' })[0]).established) -and (@($o.categories | Where-Object { (@('D', 'E', 'F') -ccontains $_.id) -and $_.established }).Count -eq 0))
# The evaluator rules themselves are unchanged: the same adapter input with ONE app re-labelled path_verified (test-only
# edit of the converted object, not something the adapter can produce) reaches C and conditional D/E, never F.
$in2 = $r.input; @($in2.apps)[0].nikke_relation = 'path_verified'
$o2 = Invoke-SrumEvaluation -InputObject $in2
$cat = { param($id) @($o2.categories | Where-Object { $_.id -ceq $id })[0] }
Check 'AD20c (test-only path_verified) C established, D/E conditional, F not (no event_utc collection finding)' ((& $cat 'C').established -and (& $cat 'D').established -and (& $cat 'D').conditional -and (& $cat 'E').established -and (& $cat 'E').conditional -and (-not (& $cat 'F').established))

Write-Host ''
Write-Host ("SRE-3-R1 adapter synthetic (adapter 0.4.0-sre3, unchanged): PASS={0} FAIL={1}" -f $script:Pass, $script:Fail)
if ($script:Fail -gt 0) { exit 1 } else { exit 0 }
