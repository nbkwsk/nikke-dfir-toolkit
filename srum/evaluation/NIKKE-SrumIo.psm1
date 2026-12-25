#Requires -Version 5.1
<#
  NIKKE DFIR - SRE-2c: READ-ONLY I/O layer of the SRE evaluation (synthetic tests only; NOT connected to the Launcher,
  no private result is saved).

  SRE-4: also srum_targets.json and the CR-1 record srum_analysis_record.json (SRUM A 651a686; see the SRE-4 block below).
  Reads the fixed private outputs of SRUM A a1b21df (srum_usage.csv, srum_summary_shared.json, srum_diagnostics.json,
  srum_preserved_set.json, srum_unattributed.json in ONE analysis output folder) and, optionally, the external record of
  the preserved set (<case>_srum_verification.txt and <case>_srum\srum_index_sha256.txt), validates every field it uses,
  builds the INTERNAL adapter bundle itself (external JSON is never taken as a bundle: SRE2-R15) and hands it to the
  pure adapter (NIKKE-SrumAdapter.psm1) and, on request, to the evaluator (NIKKE-SrumEvaluation.psm1). The Assess result
  is taken IN MEMORY (-AssessResult; internal ConvertFrom-SreAssessResult, not exported since SRE-2d R20; treated as of UNVERIFIED origin, R19): Core 8a550e7 does not persist Assess JSON (the Core
  CLI saves only the Report; the Assess CLI prints to stdout), so no Assess file is assumed.

  Never produced here: account_links, account_links_source='synthetic_test', nikke_relation 'path_verified',
  case_link 'verified' (SRE-2d, not approved). Launcher names: the adapter's fixed list ('fixed_list'; SRE-3 CR-L: 5 adopted names, name_only at most).
  SRUM B: route 'srum_b' is refused (its handover contract is not final); the existing preserved copy route
  ('existing_copy') works without SRUM B.

  FILE RULES: standard user only (elevated: refused); no network; local fixed NTFS paths "X:\..." only (no UNC, device,
  relative, wildcard or "." / ".." segment); every folder segment from the drive root must be a plain directory (no
  reparse point); a file is opened only by its fixed name, only when it is a plain file (no directory, reparse point,
  device, offline or recall-on-access file), only up to a byte cap, read-only with FileShare.Read, hashed from the
  same bytes that are parsed, and refused when its length / last write time / attributes changed during the read.
  These are point-in-time checks: malware running as the same user can still change a file between checks and use
  (TOCTOU is reduced, not removed).

  OUTPUT: fixed codes, closed values, counts, aliases (via the adapter) and SHA-256 of the files read. No raw SID, path,
  user name or input text. On any error: ok=false and NO adapter result, evaluation or partial facts.
#>
Set-StrictMode -Version 2.0

$script:IoVersion       = '0.7.0-sre6'
$script:ResultContract  = 'nikke-sre-io-result/sre6-0.7'      # SRE-6 (PM-SRE-RECOVERY-002): + recovery / recovery_gate, Summary v1 / CR-1 record v2 (sre5-0.6 before). Earlier: SRE-5: Removable NTFS read inputs, volume identity re-checks, L-07 pending stop (sre4-0.5 before). SRE-4: + cr1 (CR-1 record / six outputs / binding / run state), coverage.cr1_decision, integrity.binding_to_analysis states (sre3r1-0.4 before)
# SRE-4 (CR-1, SRUM A 651a686, contract docs/plan/SRUM_A_CR1_Output_Contract_v0.2.md v0.2.1): the private record
# srum_analysis_record.json is read by its fixed name only (no folder listing), validated strictly (schema + the 7 rules),
# and the six outputs are compared byte for byte (length + SHA-256 of the SAME bytes that are parsed). A record proves
# neither the run's success (parser_run_state stays 'unconfirmed'; L-07 not built) nor the source PC / B0 case.
$script:Cr1RecordName    = 'srum_analysis_record.json'
$script:Cr1RecordVersion = 'nikke_srum_analysis_record_v1'
# SRE-6 (PM-SRE-RECOVERY-002 / shared contract PM-SRUM-RECOVERY-CONTRACT-001 FINAL-R1): record v2 = the v1 root keys + 'recovery'
# (9 keys, exact). Accepted only together with Summary v1; v1 records only together with Summary v0 (no mixing).
$script:Cr1RecordVersion2 = 'nikke_srum_analysis_record_v2'
$script:RecoveryKeys = @('status', 'method', 'original_db_state', 'recovered_db_state', 'recovered_db_sha256', 'log_set_sha256', 'log_set_count', 'preserved_source_recheck', 'result_code')
$script:RecoveryStatuses = @('not_required', 'recovered', 'failed', 'not_attempted', 'not_applicable')
$script:RecoveryMethods = @('none', 'ese_soft_recovery_v1')
$script:RecoveryRechecks = @('match', 'mismatch', 'not_performed')
$script:ResultCodePattern = '^[A-Z][A-Z0-9_]{1,63}\z'
# SHARED CONSTANTS: RECOVERY_SHARED_CONSTANTS_R1.json revision 3 FINAL (SHA-256 e120dfcf0b0b8c746e49d76855a7d5e73be33eeeed5f20d0c779fc4aaba8e2d8),
# fixed by the coordinator. The two values below (result_codes.by_status and record.note_v2) are written here as values and equal
# that revision (this module does not read the file at run time).
# SRE decides nothing here on its own: status -> the fixed result_code list (exact match per status) and
# the fixed v2 note ($script:Cr1Note2 below). The code is recorded, never used for a judgement. SRE002-R01: besides the list,
# Test-SioRecovery refuses a code that contradicts the fields of its own record (necessary conditions only). Earlier revisions of
# the file (rev1 b385a4d2..., rev2 e2ef5039...) are superseded by revision 3; the list and the note did not change between them.
$script:RecoveryResultCodes = @{
    not_required = @('RCV_NOT_REQUIRED_CLEAN')
    recovered = @('RCV_RECOVERED')
    not_applicable = @('RCV_NOT_APPLICABLE_NO_DATABASE', 'RCV_NOT_APPLICABLE_HEADER_UNREADABLE', 'RCV_NOT_APPLICABLE_STATE_UNKNOWN')
    not_attempted = @('RCV_SET_INCOMPLETE', 'RCV_ENVIRONMENT_UNSUPPORTED', 'RCV_WORK_AREA_UNSAFE', 'RCV_INPUT_LIMIT', 'RCV_FREE_SPACE', 'RCV_DB_HEADER_UNUSABLE', 'RCV_LOG_SET_UNEXPECTED',
        'RCV_CURRENT_LOG_MISSING', 'RCV_LOG_HEADER_UNREADABLE', 'RCV_LOG_SIGNATURE_MISMATCH', 'RCV_LOG_SEQUENCE_INVALID', 'RCV_REQUIRED_LOG_MISSING', 'RCV_CHECKPOINT_MISMATCH', 'RCV_PARAMETER_FAILED')
    failed = @('RCV_JET_INIT_FAILED', 'RCV_JET_INIT_WARNING', 'RCV_JET_TERM_FAILED', 'RCV_JET_STATE_UNKNOWN', 'RCV_WORK_AREA_CHANGED', 'RCV_POST_STATE_NOT_CLEAN', 'RCV_DB_NOT_CHANGED', 'RCV_UNEXPECTED_FILE', 'RCV_SOURCE_RECHECK_MISMATCH', 'RCV_SOURCE_RECHECK_NOT_PERFORMED')
}
# the recovery input set (shared contract sec. 7): rows of the verified hash list directly under 'srum_files/' (prefix
# case-sensitive) whose name is on the import allowlist (case-insensitive), SRUDB.dat excluded
$script:LogSetRx = [regex]::new('^(SRU\.chk|SRU[A-Za-z0-9]*\.log|SRU[A-Za-z0-9]*\.jrs|SRUDB\.jfm)\z', [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
$script:LogSetDbRx = [regex]::new('^SRUDB\.dat\z', [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 64 KiB: a valid record is about 3.4 KiB (fixed keys, 6 outputs, ConvertTo-Json indentation; at most ~4 KiB with 19-digit
# byte counts); 64 KiB = the cap the SRE I/O already uses for the other small private record (external record).
$script:MaxCr1RecordBytes = 65536
$script:Cr1OutputNames = @('srum_usage.csv', 'srum_targets.json', 'srum_preserved_set.json', 'srum_diagnostics.json', 'srum_unattributed.json', 'srum_summary_shared.json')
$script:Cr1Note = 'private record of this Parser run; written after the six outputs; its presence does not mean the run succeeded (use the run result code); hashes are of the bytes written and can be rewritten together with the outputs by anyone with the same rights (not an authenticity proof of the source PC, the B0 case or every usage row); srudb_working_copy_sha256 identifies the verified working copy before ESE processing; coverage is estimated from readable records only; UTC reading not confirmed (U-5)'
$script:Cr1Note2 = 'private record of this Parser run; written after the six outputs; its presence does not mean the run succeeded (use the run result code); hashes are of the bytes written and can be rewritten together with the outputs by anyone with the same rights (not an authenticity proof of the source PC, the B0 case or every usage row); srudb_working_copy_sha256 identifies the verified working copy before ESE processing and before any recovery; recovery describes a soft recovery (log replay) of that working copy only, never of the preserved originals; original_db_state is the state before recovery and is never rewritten; recovered_db_sha256 identifies the working copy after the recovery instance ended and before it was read; log_set_sha256 and log_set_count identify the verified recovery inputs of the hash list (not the number of log generations); preserved_source_recheck is the re-hash of the preserved originals after recovery; a recovered database does not mean that every record is present or that nothing was sent; coverage is estimated from readable records only; UTC reading not confirmed (U-5)'   # = record.note_v2 of the shared constants (see the sync state above)
$script:Cr1CondKeys = @('focus_start_utc', 'focus_end_utc', 'wide_start_utc', 'wide_end_utc', 'tolerance_minutes', 'focus_coverage_status', 'wide_coverage_status', 'coverage_basis', 'utc_reading_confirmed')
$script:Cr1BindKeys = @('index_present', 'index_sha256', 'index_parse_ok', 'external_record_status', 'preserved_set_complete', 'srudb_working_copy_sha256')
$script:Cr1CovStates = @('covered', 'gap_in_records', 'outside_retention', 'not_evaluated')
$script:GuidPattern  = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z'
# SRE-5: L-07 completion record (SRUM A L-07 contract v1, 2060c619...; nikke_srum_l4_completion_v1)
$script:L07Name = 'srum_l4_completion.json'; $script:L07PartialName = '.partial-srum_l4_completion.json'; $script:MaxL07Bytes = 8192
$script:L07Note = 'private L4 completion record (nikke_srum_l4_completion_v1): the L4 decision report of one SRUM A run, written last; not a proof of write success, authenticity or normal completion; use only with the observed L4 exit code equal to planned_exit_code and the CR-1 record it names; no paths or names; rewritable by anyone with the same rights'
$script:Hex64Pattern = '^[0-9a-f]{64}\z'
# srum_targets.json (Parser Get-SraTargetObservations; read for the CR-1 hash check and validated; never used for attribution)
$script:TargetKeys = @('App', 'V', 'T', 'R', 'CompleteForTarget', 'Anomaly', 'AnomalyReason', 'BytesSentInFocus', 'BytesRecvdInFocus', 'RowsInFocus')
$script:TargetAnomalyReason = 'criteria not decided before U-5 (design v0.4 sec. 7.2a)'
# SRE-3-R1 R01: the test hooks below are honoured ONLY through the internal test entry Invoke-SioTestRun (not exported).
#   The public entry Invoke-SreSrumIo refuses with SRE_IO_TEST_HOOK_ACTIVE, before any path is touched, while any hook is
#   set; a hooked run is marked run_mode 'synthetic_test_hooks' and every hook is cleared in finally. No parameter, input
#   file or environment variable can set a hook.
# SRE-3-R1 R12: a safety violation (path / volume / attribute / changed or unreadable file) halts the whole call: no
#   further file of that call is opened or queried, even if the condition clears again; the result is a failure.
# SRE-3 R26: after a file was read and closed, the folder chain is checked again BEFORE any path-based query of the file
# (FileInfo.Refresh, attributes); unsafe -> the bytes are dropped and nothing else is accessed. The volume letter list is
# read once per Invoke-SreSrumIo call (point in time): a letter mapped or removed during the call is not seen again.
$script:BundleContract  = 'nikke-sre-adapter-bundle/sre2d-0.3'
$script:SummaryVersion  = 'nikke_srum_analysis_summary_v0'
$script:SummaryVersion1 = 'nikke_srum_analysis_summary_v1'   # SRE-6: the 29 keys of v0 + recovery_status (30, exact)
$script:AssessOutput    = 'nikke-dfir-assess-output/0.2'
$script:AssessInputs    = @('nikke-dfir-assess-input/0.2', 'nikke-dfir-assess-input/0.1')

# Caps (explicit errors, never truncation). JSON 1 MiB = the SRUM A L4 limit for these files; index 16 MiB and record
# 64 KiB = the SRUM A L4 limits; CSV 256 MiB = 500,000 rows of about 500 bytes; rows = the evaluator record cap.
$script:MaxJsonBytes  = 1048576
$script:MaxCsvBytes   = 268435456
$script:MaxIndexBytes = 16777216
$script:MaxRecordBytes = 65536
$script:MaxRows       = 500000
$script:MaxFindings   = 5000
$script:MaxGaps       = 1000
$script:MaxJetEntries = 1000
$script:MaxJsonDepth  = 8
$script:MaxJsonNodes  = 200000
$script:MaxErrors     = 1000
$script:MaxAppChars   = 32767
$script:MaxSidChars   = 184
$script:I32 = [int]::MaxValue; $script:I64 = [long]::MaxValue   # (bare [int]::MaxValue is a STRING in argument mode)
# Test hook (tests only, $null in production): invoked after a file was read and closed, before the change check.
$script:TestHookAfterRead = $null

$script:CsvColumns     = @('interval_start_utc', 'interval_end_utc', 'app', 'app_id', 'user_sid', 'user_id', 'bytes_sent', 'bytes_recvd')
# SRUM A writes DateTime (Kind Utc) with .ToUniversalTime().ToString('o'): always 7 fraction digits and "Z".
$script:CsvTimePattern = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}Z\z'
$script:CsvTimeFormat  = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'"
$script:IdPattern      = '^-?(0|[1-9][0-9]{0,18})\z'      # [string][long] (a JET Long can be negative)
$script:BytesPattern   = '^(0|[1-9][0-9]{0,18})\z'
$script:SidPattern     = '^S-1-[0-9]+(-[0-9]+)+\z'
$script:UtcZPattern    = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z\z'
$script:RecordPattern  = '^srum_index_sha256=([0-9a-f]{64})\n\z'   # SRUM A L4 strict record form (one line, LF, no BOM)

$script:SummaryKeys = @('summary_version', 'parse_status', 'ese_state', 'preserved_set_complete', 'incomplete_index_missing', 'index_anchor_missing',
    'srudb_present', 'manifest_copy_status_self_reported', 'manifest_case_link_mismatch_self_reported', 'rows_read', 'rows_unreadable',
    'unresolved_idmap_rows', 'unresolved_app_ids', 'unresolved_user_ids', 'missing_record_stretches', 'unattributed_present',
    'unattributed_rows_in_focus', 'unattributed_app_ids_in_focus', 'missing_record_stretches_in_focus', 'missing_record_minutes_in_focus',
    'ese_rows_unreadable', 'id_resolution', 'targets_total', 'targets_complete', 'v_counts', 't_counts', 'r_counts', 'anomaly_undeterminable', 'p4_04_produced')
$script:IdResKeys = @('idmap_rows_total', 'idmap_rows_resolved', 'idmap_rows_unreferenced', 'idmap_rows_unreferenced_known_unmapped', 'idmap_rows_known_unmapped',
    'idmap_rows_invalid', 'idmap_rows_decode_failed', 'idmap_rows_unknown_type', 'idmap_duplicate_indexes', 'idmap_duplicate_rows', 'usage_rows_with_unresolved_id',
    'unresolved_ref_missing', 'unresolved_ref_duplicate', 'unresolved_ref_decode_failed', 'unresolved_ref_known_unmapped_1', 'unresolved_ref_known_unmapped_2',
    'unresolved_ref_known_unmapped_other', 'unresolved_ref_unknown_type', 'unresolved_ref_kind_mismatch')
$script:VKeys = @('observed_nonzero', 'observed_zero', 'no_target_record', 'outside_retention', 'gap_in_records', 'not_acquired', 'parse_failed', 'insufficient_evidence')
$script:TKeys = @('overlaps', 'no_overlap', 'undeterminable')
$script:RKeys = @('launcher_path_match', 'name_only_match', 'unverified_candidate', 'none')
$script:SetKeys = @('Complete', 'IncompleteIndexMissing', 'IndexAnchorMissing', 'SrudbPresent', 'ManifestCopyStatus', 'Reasons')
$script:SetReasons = @('manifest copy_status is not complete', '.partial-* file present', 'unexpected item present', 'hash list missing', 'hash list malformed',
    'hash mismatch or file missing', 'hash list lists itself', 'file not in hash list', 'external record does not match the hash list')
$script:IntegrityReasons = @('hash list malformed', 'hash mismatch or file missing', 'hash list lists itself', 'external record does not match the hash list')
$script:DiagKeys = @('parse_status', 'ese_state', 'jet', 'focus_coverage_detail', 'source_last_write_reference')
$script:CovDetailKeys = @('internal_gap_stretches', 'internal_gap_minutes', 'minutes_after_newest_record', 'minutes_before_estimated_oldest_start', 'newest_record_end_utc', 'note')
$script:LwRefKeys = @('srudb_source_last_write_utc_self_reported', 'newest_record_after_source_last_write', 'acquisition_time_utc', 'utc_reading_confirmed', 'note')
$script:UnattrKeys = @('known', 'all_rows_read', 'whole_table', 'focus_window', 'partial_overlap_counted_in_full', 'note')
$script:UnattrScopeKeys = @('Records', 'AppIds', 'BytesSent', 'BytesRecvd', 'AppIdReasons')
$script:UnattrReasonKeys = @('missing', 'duplicate', 'decode_failed', 'known_unmapped_1', 'known_unmapped_2', 'known_unmapped_other', 'unknown_type', 'kind_mismatch')
$script:ParseStatuses = @('parsed', 'partially_parsed', 'unsupported_format', 'unsupported_environment', 'parse_failed')
$script:EseStates = @('clean', 'dirty', 'unknown', 'unreadable_header')
$script:CopyStatuses = @('complete', 'partial', 'failed', 'interrupted')
$script:CaseGapCodes = @('CASE_INTEGRITY_UNVERIFIED', 'CASE_INTEGRITY_NOT_PROVIDED', 'EXTERNAL_HASH_NOT_VERIFIED')

$script:JsonNumber = [regex]::new('\G-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:JsonStop = [char[]]@(@([char]'"', [char]'\') + @(0..31 | ForEach-Object { [char]$_ }))
$script:CsvStop = [char[]]@(',', '"', "`r", "`n")

# The pure adapter and the evaluator (global, so the adapter finds the evaluator's ledger: SRE2-R12).
# SRE5-R3 (R06): bound to the module files NEXT TO THIS FILE: the module objects returned by Import-Module -PassThru must be
# exactly those paths, every command used is taken from those objects (never a bare name or a module name), and a module
# of the same name loaded from another path can neither replace them nor be used. A wrong binding stops the import.
function Import-SioBound([string]$Name, [string[]]$Need) {
    $p = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot $Name))
    $m = @(Import-Module $p -Global -PassThru -ErrorAction Stop)
    if (($m.Count -ne 1) -or (-not [string]::Equals([System.IO.Path]::GetFullPath([string]$m[0].Path), $p, [StringComparison]::OrdinalIgnoreCase))) { throw ('SRE_IO_MODULE_BINDING ' + $Name) }
    foreach ($n in $Need) {
        $c = $m[0].ExportedCommands[$n]
        if (($null -eq $c) -or ($null -eq $c.Module) -or (-not [string]::Equals([System.IO.Path]::GetFullPath([string]$c.Module.Path), $p, [StringComparison]::OrdinalIgnoreCase))) { throw ('SRE_IO_MODULE_BINDING ' + $Name + ' ' + $n) }
    }
    return $m[0]
}
$script:EvalModule = Import-SioBound 'NIKKE-SrumEvaluation.psm1' @('Invoke-SrumEvaluation', 'Get-SreLedgerCodes', 'Get-SreMessageCatalog')
$script:AdapterModule = Import-SioBound 'NIKKE-SrumAdapter.psm1' @('ConvertTo-SreInput')
$script:EvalCmd = $script:EvalModule.ExportedCommands['Invoke-SrumEvaluation']
$script:AdapterCmd = $script:AdapterModule.ExportedCommands['ConvertTo-SreInput']
function Test-SioModuleBinding {
    # SRE5-R3 (R06), at every call: the bound objects are still the files next to this module, and the ledger function the
    # (unchanged, fixed) adapter resolves by name is exactly ONE function, that of the bound evaluator. A same-named module
    # loaded later (another path) makes the adapter's lookup ambiguous -> $false (the call stops; nothing is removed).
    foreach ($pair in @(@($script:EvalModule, 'NIKKE-SrumEvaluation.psm1'), @($script:AdapterModule, 'NIKKE-SrumAdapter.psm1'))) {
        $want = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot $pair[1]))
        if (($null -eq $pair[0]) -or (-not [string]::Equals([System.IO.Path]::GetFullPath([string]$pair[0].Path), $want, [StringComparison]::OrdinalIgnoreCase))) { return $false }
    }
    # the ledger (resolved by name inside the fixed adapter) and the catalog (resolved by name inside the Report): each exactly
    # ONE function in the session, from the bound evaluator
    foreach ($fn in @('Get-SreLedgerCodes', 'Get-SreMessageCatalog')) {
        $seen = @(& $script:AdapterModule { param($n) Get-Command -Name $n -CommandType Function -All -ErrorAction SilentlyContinue } $fn)
        if (($seen.Count -ne 1) -or ($null -eq $seen[0].Module) -or (-not [string]::Equals([System.IO.Path]::GetFullPath([string]$seen[0].Module.Path), [System.IO.Path]::GetFullPath([string]$script:EvalModule.Path), [StringComparison]::OrdinalIgnoreCase))) { return $false }
    }
    if (-not ([object]::ReferenceEquals($script:EvalCmd.Module, $script:EvalModule) -and [object]::ReferenceEquals($script:AdapterCmd.Module, $script:AdapterModule))) { return $false }
    return $true
}

# ================================================================ small helpers
function New-SioErr { return @{ list = [System.Collections.Generic.List[object]]::new(); total = 0; halt = $false } }
# R12: codes that stop every further file access of the call (sticky: a condition that clears later does not resume it)
$script:SafetyStopCodes = @('SRE_IO_PATH_INVALID', 'SRE_IO_PATH_NOT_PLAIN', 'SRE_IO_PATH_NOT_LOCAL_FIXED_NTFS', 'SRE_IO_PATH_NOT_LOCAL_VOLUME', 'SRE_IO_VOLUME_CHECK_FAILED',
    'SRE_IO_FILE_ATTRIBUTES', 'SRE_IO_FILE_CHANGED', 'SRE_IO_FILE_UNREADABLE', 'SRE_IO_TEST_HOOK_ACTIVE', 'SRE_IO_ELEVATED_REFUSED', 'SRE_IO_VOLUME_CHANGED', 'SRE_IO_VOLUME_ALIAS', 'SRE_IO_MODULE_BINDING')
function Add-SioErr($Err, [string]$Code, [string]$Stage, [int]$Index = -1) {
    if ($script:SafetyStopCodes -ccontains $Code) { $Err.halt = $true }
    $Err.total = $Err.total + 1
    if ($Err.list.Count -lt $script:MaxErrors) { $Err.list.Add([pscustomobject][ordered]@{ code = $Code; stage = $Stage; index = $Index }) }
}
function Get-SioField($o, [string]$Name) {
    if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($Name)) { return , $o[$Name] }; return $null }
    if ($o -is [System.Management.Automation.PSCustomObject]) { $p = $o.PSObject.Properties[$Name]; if ($null -ne $p) { return , $p.Value } }
    return $null
}
function Test-SioObj($o) { return (($o -is [System.Collections.IDictionary]) -or ($o -is [System.Management.Automation.PSCustomObject])) }
function Test-SioList($v) { return (($null -ne $v) -and ($v -is [System.Collections.IList]) -and -not ($v -is [string])) }
function Get-SioKeys($o) {
    if ($o -is [System.Collections.IDictionary]) { return @($o.Keys | ForEach-Object { [string]$_ }) }
    return @($o.PSObject.Properties | ForEach-Object { $_.Name })
}
function Test-SioKeySet($o, [string[]]$Keys) {
    if (-not (Test-SioObj $o)) { return $false }
    $k = @(Get-SioKeys $o)
    if ($k.Count -ne $Keys.Count) { return $false }
    foreach ($x in $Keys) { if ($k -cnotcontains $x) { return $false } }
    return $true
}
function Test-SioInt($v, [long]$Min, [long]$Max) { return ((($v -is [int]) -or ($v -is [long])) -and ($v -ge $Min) -and ($v -le $Max)) }
function Test-SioEnum($v, $Set) { return (($v -is [string]) -and ($Set -ccontains $v)) }
function Test-SioBool($v) { return ($v -is [bool]) }
function Test-SioBoolOrNull($v) { return (($null -eq $v) -or ($v -is [bool])) }
function Get-SioSha256([byte[]]$Bytes) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
}
function ConvertFrom-SioUtcZ($v) {
    # strict "...Z" UTC text -> ticks, or $null
    if (-not (($v -is [string]) -and ($v -cmatch $script:UtcZPattern))) { return $null }
    $d = [DateTime]::MinValue
    $sty = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if (-not [DateTime]::TryParse($v, [System.Globalization.CultureInfo]::InvariantCulture, $sty, [ref]$d)) { return $null }
    return $d.Ticks
}
function Test-SioElevated {
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try { return ([System.Security.Principal.WindowsPrincipal]::new($me)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $me.Dispose() }
}

# ================================================================ strict JSON (no duplicate keys, depth / node caps)
# The PowerShell JSON cmdlet is not used: it does not refuse duplicate keys and its typing differs between editions. Objects ->
# Dictionary[string,object] (ordinal), arrays -> List[object], integers -> [long] (overflow refused), other numbers ->
# [double], true / false -> [bool], null -> $null.
function ConvertFrom-SioJson([string]$Text) {
    $st = @{ s = $Text; i = 0; n = 0 }
    try {
        Skip-SioWs $st
        $v = Read-SioJsonValue $st 0
        Skip-SioWs $st
        if ($st.i -ne $st.s.Length) { return @{ Ok = $false } }
        return @{ Ok = $true; Value = $v }
    } catch { return @{ Ok = $false } }
}
function Skip-SioWs($st) {
    $s = $st.s; $i = $st.i
    while ($i -lt $s.Length) { $c = [int]$s[$i]; if (($c -eq 32) -or ($c -eq 9) -or ($c -eq 13) -or ($c -eq 10)) { $i++ } else { break } }
    $st.i = $i
}
function Read-SioJsonValue($st, [int]$Depth) {
    if ($Depth -gt $script:MaxJsonDepth) { throw 'SIO_JSON' }
    $st.n = $st.n + 1; if ($st.n -gt $script:MaxJsonNodes) { throw 'SIO_JSON' }
    $s = $st.s
    if ($st.i -ge $s.Length) { throw 'SIO_JSON' }
    $c = $s[$st.i]
    if ($c -ceq '{') {
        $st.i++; $d = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        Skip-SioWs $st
        if (($st.i -lt $s.Length) -and ($s[$st.i] -ceq '}')) { $st.i++; return , $d }
        while ($true) {
            Skip-SioWs $st
            if (($st.i -ge $s.Length) -or ($s[$st.i] -cne '"')) { throw 'SIO_JSON' }
            $k = Read-SioJsonString $st
            if ($d.ContainsKey($k)) { throw 'SIO_JSON' }                                      # duplicate key
            Skip-SioWs $st
            if (($st.i -ge $s.Length) -or ($s[$st.i] -cne ':')) { throw 'SIO_JSON' }
            $st.i++; Skip-SioWs $st
            $d[$k] = (Read-SioJsonValue $st ($Depth + 1))
            Skip-SioWs $st
            if ($st.i -ge $s.Length) { throw 'SIO_JSON' }
            if ($s[$st.i] -ceq ',') { $st.i++; continue }
            if ($s[$st.i] -ceq '}') { $st.i++; return , $d }
            throw 'SIO_JSON'
        }
    }
    if ($c -ceq '[') {
        $st.i++; $l = [System.Collections.Generic.List[object]]::new()
        Skip-SioWs $st
        if (($st.i -lt $s.Length) -and ($s[$st.i] -ceq ']')) { $st.i++; return , $l }
        while ($true) {
            Skip-SioWs $st
            $l.Add((Read-SioJsonValue $st ($Depth + 1)))
            Skip-SioWs $st
            if ($st.i -ge $s.Length) { throw 'SIO_JSON' }
            if ($s[$st.i] -ceq ',') { $st.i++; continue }
            if ($s[$st.i] -ceq ']') { $st.i++; return , $l }
            throw 'SIO_JSON'
        }
    }
    if ($c -ceq '"') { return (Read-SioJsonString $st) }
    if ([string]::CompareOrdinal($s, $st.i, 'true', 0, 4) -eq 0) { $st.i += 4; return $true }
    if ([string]::CompareOrdinal($s, $st.i, 'false', 0, 5) -eq 0) { $st.i += 5; return $false }
    if ([string]::CompareOrdinal($s, $st.i, 'null', 0, 4) -eq 0) { $st.i += 4; return $null }
    $m = $script:JsonNumber.Match($s, $st.i)
    if ((-not $m.Success) -or ($m.Length -eq 0)) { throw 'SIO_JSON' }
    $t = $m.Value; $st.i += $m.Length
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    if ($m.Groups[2].Success -or $m.Groups[3].Success) {
        $dv = [double]0
        if ((-not [double]::TryParse($t, [System.Globalization.NumberStyles]::Float, $inv, [ref]$dv)) -or [double]::IsInfinity($dv) -or [double]::IsNaN($dv)) { throw 'SIO_JSON' }
        return $dv
    }
    $lv = [long]0
    if (-not [long]::TryParse($t, [System.Globalization.NumberStyles]::AllowLeadingSign, $inv, [ref]$lv)) { throw 'SIO_JSON' }   # overflow
    return $lv
}
function Read-SioJsonString($st) {
    $s = $st.s; $i = $st.i + 1; $sb = [System.Text.StringBuilder]::new()
    while ($true) {
        if ($i -ge $s.Length) { throw 'SIO_JSON' }
        $j = $s.IndexOfAny($script:JsonStop, $i)
        if ($j -lt 0) { throw 'SIO_JSON' }
        [void]$sb.Append($s, $i, $j - $i)
        $ch = $s[$j]
        if ($ch -ceq '"') { $st.i = $j + 1; return $sb.ToString() }
        if ([int]$ch -lt 32) { throw 'SIO_JSON' }                                             # raw control character
        if (($j + 1) -ge $s.Length) { throw 'SIO_JSON' }
        $e = [string]$s[$j + 1]
        if ($e -ceq '"') { [void]$sb.Append('"') }
        elseif ($e -ceq '\') { [void]$sb.Append('\') }
        elseif ($e -ceq '/') { [void]$sb.Append('/') }
        elseif ($e -ceq 'b') { [void]$sb.Append([char]8) }
        elseif ($e -ceq 'f') { [void]$sb.Append([char]12) }
        elseif ($e -ceq 'n') { [void]$sb.Append([char]10) }
        elseif ($e -ceq 'r') { [void]$sb.Append([char]13) }
        elseif ($e -ceq 't') { [void]$sb.Append([char]9) }
        elseif ($e -ceq 'u') {
            if (($j + 6) -gt $s.Length) { throw 'SIO_JSON' }
            $hx = $s.Substring($j + 2, 4)
            if ($hx -cnotmatch '^[0-9A-Fa-f]{4}\z') { throw 'SIO_JSON' }
            [void]$sb.Append([char][Convert]::ToInt32($hx, 16)); $i = $j + 6; continue
        } else { throw 'SIO_JSON' }
        $i = $j + 2
    }
}

# ================================================================ strict CSV (RFC 4180 as written by SRUM A)
# CRLF line ends (a bare CR / LF only inside quotes), final CRLF required (its absence = truncated), quotes only around a
# whole field with doubled inner quotes. Returns @{ Ok; Code; Records = List[string[]] } (first record = header).
function ConvertFrom-SioCsv([string]$Text) {
    $recs = [System.Collections.Generic.List[string[]]]::new()
    $s = $Text; $n = $s.Length; $pos = 0
    if ($n -eq 0) { return @{ Ok = $false; Code = 'SRE_IO_CSV_TRUNCATED' } }
    while ($pos -lt $n) {
        if ($recs.Count -gt $script:MaxRows) { return @{ Ok = $false; Code = 'SRE_IO_CSV_TOO_MANY_ROWS' } }
        $eol = $s.IndexOf("`r`n", $pos, [StringComparison]::Ordinal)
        if ($eol -lt 0) { return @{ Ok = $false; Code = 'SRE_IO_CSV_TRUNCATED' } }
        if ($s.IndexOf('"', $pos, $eol - $pos) -lt 0) {                                      # fast path: no quote in the line
            $line = $s.Substring($pos, $eol - $pos)
            if ($line.IndexOfAny([char[]]@("`r", "`n")) -ge 0) { return @{ Ok = $false; Code = 'SRE_IO_CSV_SYNTAX' } }
            $recs.Add($line.Split(',')); $pos = $eol + 2; continue
        }
        $fields = [System.Collections.Generic.List[string]]::new()
        while ($true) {
            if ($pos -ge $n) { return @{ Ok = $false; Code = 'SRE_IO_CSV_TRUNCATED' } }
            if ($s[$pos] -ceq '"') {
                $pos++; $sb = [System.Text.StringBuilder]::new()
                while ($true) {
                    $k = $s.IndexOf('"', $pos)
                    if ($k -lt 0) { return @{ Ok = $false; Code = 'SRE_IO_CSV_TRUNCATED' } }   # unterminated quote
                    [void]$sb.Append($s, $pos, $k - $pos); $pos = $k + 1
                    if (($pos -lt $n) -and ($s[$pos] -ceq '"')) { [void]$sb.Append('"'); $pos++; continue }
                    break
                }
                $fields.Add($sb.ToString())
            } else {
                $k = $s.IndexOfAny($script:CsvStop, $pos)
                if ($k -lt 0) { return @{ Ok = $false; Code = 'SRE_IO_CSV_TRUNCATED' } }
                if ($s[$k] -ceq '"') { return @{ Ok = $false; Code = 'SRE_IO_CSV_SYNTAX' } }    # quote inside an unquoted field
                $fields.Add($s.Substring($pos, $k - $pos)); $pos = $k
            }
            if ($pos -ge $n) { return @{ Ok = $false; Code = 'SRE_IO_CSV_TRUNCATED' } }
            $c = $s[$pos]
            if ($c -ceq ',') { $pos++; continue }
            if ($c -ceq "`r") {
                if (($pos + 1) -ge $n) { return @{ Ok = $false; Code = 'SRE_IO_CSV_TRUNCATED' } }
                if ($s[$pos + 1] -ceq "`n") { $pos += 2; break }
            }
            return @{ Ok = $false; Code = 'SRE_IO_CSV_SYNTAX' }
        }
        $recs.Add($fields.ToArray())
    }
    return @{ Ok = $true; Code = 'OK'; Records = $recs }
}

# ================================================================ paths and files (read-only)
function Test-SioLocalPath($Path) {
    # Same string rules as SRUM A a1b21df Test-SraLocalPath: "X:\seg\seg", no UNC / device / relative / "/" / wildcard /
    # control / reserved character, no "." / ".." segment, no segment ending in "." or space; not the drive root.
    if (-not ($Path -is [string]) -or ($Path.Trim().Length -eq 0)) { return $null }
    if ($Path.Length -ge 248) { return $null }
    if ($Path -cnotmatch '^[A-Za-z]:\\') { return $null }
    foreach ($ch in $Path.ToCharArray()) { if (([int]$ch -lt 32) -or ([int]$ch -eq 127)) { return $null } }
    if ($Path.IndexOfAny([char[]]@('<', '>', '"', '|', '?', '*', '/')) -ge 0) { return $null }
    if ($Path.IndexOf(':', 2) -ge 0) { return $null }
    $rest = $Path.Substring(3).TrimEnd('\')
    if ($rest.Length -eq 0) { return $null }
    foreach ($seg in $rest.Split('\')) {
        if (($seg.Length -eq 0) -or ($seg -ceq '.') -or ($seg -ceq '..')) { return $null }
        if ($seg.EndsWith('.') -or $seg.EndsWith(' ') -or $seg.StartsWith(' ')) { return $null }
    }
    return ($Path.Substring(0, 3) + $rest)
}
function Get-SioAttr([string]$Path) {
    # attributes of the item itself (a reparse point is reported, not followed); 'absent' / 'error' strings otherwise
    if ($null -ne $script:TestHookAttr) { $null = & $script:TestHookAttr $Path }   # R01: an observer only; its output never reaches the result
    # SRE-3 R27 (tests only, $null in production): a fake attribute provider; an [int] result replaces the real value, so
    # unsafe folders are simulated without changing real attributes, junctions or drive letters.
    if ($null -ne $script:TestHookAttrValue) { $fv = & $script:TestHookAttrValue $Path; if ($fv -is [int]) { return $fv } }
    try { return [int][System.IO.File]::GetAttributes($Path) }
    catch {
        $e = $_.Exception
        if (($e -is [System.Management.Automation.MethodInvocationException]) -and ($null -ne $e.InnerException)) { $e = $e.InnerException }
        if (($e -is [System.IO.FileNotFoundException]) -or ($e -is [System.IO.DirectoryNotFoundException])) { return 'absent' }
        return 'error'
    }
}
# SRE2-R18: folder attributes refused on every segment: device 0x40, reparse point 0x400, offline 0x1000, recall on open
# 0x40000, recall on data access 0x400000 (a directory is never recalled or followed).
# a plain file only: directory 0x10, device 0x40, reparse point 0x400, offline 0x1000, recall on open 0x40000, recall on data
# access 0x400000, pinned 0x80000, unpinned 0x100000 refused (Read-SioFile; R3 (R03): also the .partial- L-07 record)
$script:FileBadAttr = 0x10 -bor 0x40 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000 -bor 0x80000 -bor 0x100000
$script:DirBadAttr = 0x40 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000 -bor 0x80000 -bor 0x100000   # SRE-5 (L07-F02): + pinned 0x80000 / unpinned 0x100000 (cloud placeholders)
$script:TestHookAttr = $null      # tests only: sees every path whose attributes are read (order / no access below)
$script:TestHookAttrValue = $null # tests only (SRE-3 R27): fake attribute provider used by Get-SioAttr
$script:TestHookVolumes = $null   # tests only: replaces the Win32_Volume letter query
$script:SioVolumeLetters = $null  # SRE-5: the per-call volume table (letter -> identity), read once per call
$script:TestHookVolumeTable = $null # tests only (SRE-5): fake Win32_Volume rows { DriveLetter; DeviceID; SerialNumber }
$script:TestHookDriveFacts = $null  # tests only (SRE-5): fake drive facts per root { Type; Ready; Format }
$script:TestHookDriveInfo = $null   # tests only (SRE5-R3-FINAL): replaces [System.IO.DriveInfo]::new(root) by an object with DriveType / IsReady / DriveFormat; the real query logic of Get-SioDriveFacts still runs
$script:SioVolumeId = @{}           # SRE-5: letter -> 'DeviceID|SerialNumber' taken at the first check of this call
$script:SioRemovable = @{}          # SRE-5: letter -> $true for a Removable drive (re-checked before / after every file read)
$script:TestHookNames = @('TestHookAttr', 'TestHookAttrValue', 'TestHookVolumes', 'TestHookAfterRead', 'TestHookVolumeTable', 'TestHookDriveFacts', 'TestHookDriveInfo')
function Test-SioTestHookActive { foreach ($n in $script:TestHookNames) { if ($null -ne (Get-Variable -Scope Script -Name $n -ValueOnly)) { return $true } }; return $false }
function Clear-SioTestHooks { foreach ($n in $script:TestHookNames) { Set-Variable -Scope Script -Name $n -Value $null } }
function Test-SioDirChain([string]$Path) {
    # Walks from the drive root DOWN to $Path. 'ok' | 'absent' | 'unsafe'. Stops at the first missing or unsafe segment:
    # nothing below it is touched. Point in time only (same-user malware can still swap a folder afterwards).
    $cur = $Path.Substring(0, 3)
    foreach ($seg in $Path.Substring(3).Split('\')) {
        $cur = [System.IO.Path]::Combine($cur, $seg)
        $a = Get-SioAttr $cur
        if ($a -ceq 'absent') { return 'absent' }
        if (-not ($a -is [int])) { return 'unsafe' }
        if ((($a -band 0x10) -eq 0) -or (($a -band $script:DirBadAttr) -ne 0)) { return 'unsafe' }
    }
    return 'ok'
}
function Get-SioVolumeTable {
    # SRE-5 (design SRE-4 sec. 8): a FRESH local CIM query of Win32_Volume (no network, no native API). letter -> @{ Id =
    # 'DeviceID|SerialNumber' or $null (identity cannot be formed); Alias = another letter has the same DeviceID }. A SUBST /
    # mapped letter is not listed (Collector 8a550e7 rule). Any failure -> $null (callers refuse: fail closed). A CIM match
    # is no proof of physical identity.
    try {
        if ($null -ne $script:TestHookVolumeTable) { $rows = @(& $script:TestHookVolumeTable) }
        elseif ($null -ne $script:TestHookVolumes) { $rows = @(@(& $script:TestHookVolumes) | ForEach-Object { @{ DriveLetter = $_; DeviceID = ('\\?\Volume{synthetic-' + [string]$_ + '}\'); SerialNumber = 1 } }) }
        else { $rows = @(Get-CimInstance -ClassName Win32_Volume -ErrorAction Stop | ForEach-Object { @{ DriveLetter = $_.DriveLetter; DeviceID = $_.DeviceID; SerialNumber = $_.SerialNumber } }) }
        $t = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase); $byDev = @{}
        foreach ($r in $rows) {
            $l = [string]$r.DriveLetter; if (-not ($l -cmatch '^[A-Za-z]:\z')) { continue }
            $dev = [string]$r.DeviceID; $ser = $r.SerialNumber
            $id = $null; if (($dev.Length -gt 0) -and ($null -ne $ser)) { $id = $dev + '|' + [string]$ser }
            $e = @{ Id = $id; Alias = $false }
            if ($dev.Length -gt 0) { if ($byDev.ContainsKey($dev)) { $e.Alias = $true; $t[$byDev[$dev]].Alias = $true } else { $byDev[$dev] = $l } }
            if ($t.ContainsKey($l)) { $e.Id = $null }   # one letter twice: identity not formable
            $t[$l] = $e
        }
        return , $t
    } catch { return $null }
}
function Get-SioVolumeLetters {
    # the per-call (cached) volume table; $null on query failure
    if ($null -ne $script:SioVolumeLetters) { return , $script:SioVolumeLetters }
    $t = Get-SioVolumeTable; if ($null -ne $t) { $script:SioVolumeLetters = $t }
    return , $t
}
function Get-SioDriveFacts([string]$Root, [string]$Kind = 'type', [string]$Expect = '') {
    # SRE5-R3 (R04): $Kind 'type' = the drive TYPE only (no readiness / file-system query); 'format' = @{ Type; Ready;
    # Format }, asked ONLY after the drive type and the local volume table were accepted (callers). $null = unknown.
    # SRE5-R3-FINAL: with 'format' the caller passes the type it accepted ($Expect: Fixed / Removable). The type is read
    # again FIRST; a non-local type or a type other than $Expect stops HERE (@{ Type; Ready = $false; Format = $null }) -
    # IsReady / DriveFormat are never queried for it. The callers refuse it with their existing codes (VOLUME_CHANGED).
    # Tests may replace the facts (TestHookDriveFacts receives the root, the kind and the expected type) or only the drive
    # object (TestHookDriveInfo: this logic still runs).
    if ($null -ne $script:TestHookDriveFacts) { $f = & $script:TestHookDriveFacts $Root $Kind $Expect; if ($f -is [hashtable]) { return $f }; return $null }
    try {
        if ($null -ne $script:TestHookDriveInfo) { $d = & $script:TestHookDriveInfo $Root } else { $d = [System.IO.DriveInfo]::new($Root) }
        $ty = [string]$d.DriveType
        if ($Kind -cne 'format') { return @{ Type = $ty } }
        if ((@('Fixed', 'Removable') -cnotcontains $ty) -or ($ty -cne $Expect)) { return @{ Type = $ty; Ready = $false; Format = $null } }
        $rd = [bool]$d.IsReady; $fm = $null; if ($rd) { $fm = [string]$d.DriveFormat }; return @{ Type = $ty; Ready = $rd; Format = $fm }
    } catch { return $null }
}
function Test-SioVolume([string]$Path, [switch]$FixedOnly) {
    # Returns $null (allowed) or a fixed code. Order: drive type FIRST (nothing on a non-local drive is touched), then the
    # per-call volume table of Get-SioVolumeTable (SUBST / mapped letters refused, query failure refused, SRE-5: same-volume alias letters refused,
    # identity must be formable), then ready + NTFS. SRE-5: Removable NTFS is accepted for READ inputs (not with -FixedOnly,
    # the private save), and the volume identity of this call is fixed at the first check (a later difference = changed).
    $root = $Path.Substring(0, 3); $l = $Path.Substring(0, 2)
    $f = Get-SioDriveFacts $root 'type'
    if ($null -eq $f) { return 'SRE_IO_PATH_NOT_LOCAL_FIXED_NTFS' }
    $rem = ([string]$f.Type -ceq 'Removable')
    if (-not (([string]$f.Type -ceq 'Fixed') -or ($rem -and -not $FixedOnly))) { return 'SRE_IO_PATH_NOT_LOCAL_FIXED_NTFS' }
    $tab = Get-SioVolumeLetters
    if ($null -eq $tab) { return 'SRE_IO_VOLUME_CHECK_FAILED' }
    if (-not $tab.ContainsKey($l)) { return 'SRE_IO_PATH_NOT_LOCAL_VOLUME' }
    $e = $tab[$l]
    if ($e.Alias) { return 'SRE_IO_VOLUME_ALIAS' }
    if ($null -eq $e.Id) { return 'SRE_IO_VOLUME_CHECK_FAILED' }
    # R3 (R04): readiness and file system only now (local drive type and local volume letter accepted); same type again
    $g = Get-SioDriveFacts $root 'format' ([string]$f.Type)   # R3-FINAL: a type other than the accepted one stops before IsReady / DriveFormat
    if (($null -eq $g) -or ([string]$g.Type -cne [string]$f.Type)) { return 'SRE_IO_VOLUME_CHANGED' }
    if (-not ($g.Ready -and ([string]$g.Format -ceq 'NTFS'))) { return 'SRE_IO_PATH_NOT_LOCAL_FIXED_NTFS' }
    if ($script:SioVolumeId.ContainsKey($l)) { if (($script:SioVolumeId[$l] -cne $e.Id) -or ($rem -ne $script:SioRemovable.ContainsKey($l))) { return 'SRE_IO_VOLUME_CHANGED' } } else { $script:SioVolumeId[$l] = $e.Id }   # (same letter, other drive type = changed)
    if ($rem) { $script:SioRemovable[$l] = $true }
    return $null
}
function Test-SioVolumeStill([string]$Letter) {
    # SRE-5: a FRESH re-check of a letter fixed earlier in this call: same identity, no alias, still ready NTFS of the same
    # type. $null = unchanged; else SRE_IO_VOLUME_CHANGED (changed / removed / identity lost) or SRE_IO_VOLUME_CHECK_FAILED.
    if (-not $script:SioVolumeId.ContainsKey($Letter)) { return 'SRE_IO_VOLUME_CHECK_FAILED' }
    # SRE-5 (F03) / R3 (R04): the drive type itself FIRST, explicitly: Removable for a letter accepted as Removable, otherwise Fixed
    $wantType = $(if ($script:SioRemovable.ContainsKey($Letter)) { 'Removable' } else { 'Fixed' })
    $t0 = Get-SioDriveFacts ($Letter + '\') 'type'
    if (($null -eq $t0) -or ([string]$t0.Type -cne $wantType)) { return 'SRE_IO_VOLUME_CHANGED' }
    $tab = Get-SioVolumeTable
    if ($null -eq $tab) { return 'SRE_IO_VOLUME_CHECK_FAILED' }
    if (-not $tab.ContainsKey($Letter)) { return 'SRE_IO_VOLUME_CHANGED' }
    $e = $tab[$Letter]
    if ($e.Alias -or ($null -eq $e.Id) -or ($e.Id -cne $script:SioVolumeId[$Letter])) { return 'SRE_IO_VOLUME_CHANGED' }
    $f = Get-SioDriveFacts ($Letter + '\') 'format' $wantType   # R3-FINAL: same early stop as in Test-SioVolume
    if (($null -eq $f) -or (-not $f.Ready) -or ([string]$f.Format -cne 'NTFS') -or ([string]$f.Type -cne $wantType)) { return 'SRE_IO_VOLUME_CHANGED' }
    return $null
}
function Resolve-SioFolder($Path, [string]$Stage, $Err) {
    if ($Err.halt) { return $null }   # R12: halted by an earlier safety violation of this call
    $p = Test-SioLocalPath $Path
    if ($null -eq $p) { Add-SioErr $Err 'SRE_IO_PATH_INVALID' $Stage; return $null }
    $v = Test-SioVolume $p
    if ($null -ne $v) { Add-SioErr $Err $v $Stage; return $null }
    $c = Test-SioDirChain $p
    if ($c -ceq 'absent') { Add-SioErr $Err 'SRE_IO_FOLDER_MISSING' $Stage; return $null }
    if ($c -cne 'ok') { Add-SioErr $Err 'SRE_IO_PATH_NOT_PLAIN' $Stage; return $null }
    return $p
}
function Read-SioFile([string]$Dir, [string]$Name, [long]$Max, [string]$Stage, $Err) {
    # One fixed-name file of a checked folder. @{ State = 'ok' | 'missing' | 'error'; Bytes; Sha256 }
    # R18: the folder chain is checked again right before this file is opened (it may have changed since).
    # R12: after a safety violation of this call nothing is touched any more (no attribute query, no open).
    if ($Err.halt) { return @{ State = 'error' } }
    # SRE-5 (F03): a Removable drive is re-checked (fresh CIM) FIRST - before the folder chain and the file - and again after
    # the read, before any path-based re-check
    $vl = $Dir.Substring(0, 2); $isRem = $script:SioRemovable.ContainsKey($vl)
    if ($isRem) { $vs = Test-SioVolumeStill $vl; if ($null -ne $vs) { Add-SioErr $Err $vs $Stage; return @{ State = 'error' } } }
    if ((Test-SioDirChain $Dir) -cne 'ok') { Add-SioErr $Err 'SRE_IO_PATH_NOT_PLAIN' $Stage; return @{ State = 'error' } }
    $p = [System.IO.Path]::Combine($Dir, $Name)
    $a = Get-SioAttr $p
    if ($a -ceq 'absent') { return @{ State = 'missing' } }
    if (-not ($a -is [int])) { Add-SioErr $Err 'SRE_IO_FILE_UNREADABLE' $Stage; return @{ State = 'error' } }
    if (($a -band $script:FileBadAttr) -ne 0) { Add-SioErr $Err 'SRE_IO_FILE_ATTRIBUTES' $Stage; return @{ State = 'error' } }
    try {
        $fi = [System.IO.FileInfo]::new($p); $len0 = $fi.Length; $lw0 = $fi.LastWriteTimeUtc.Ticks
        if ($len0 -gt $Max) { Add-SioErr $Err 'SRE_IO_FILE_TOO_LARGE' $Stage; return @{ State = 'error' } }
        $fs = [System.IO.FileStream]::new($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    } catch { Add-SioErr $Err 'SRE_IO_FILE_UNREADABLE' $Stage; return @{ State = 'error' } }
    $buf = $null
    try {
        if (($fs.Length -ne $len0) -or ($fs.Length -gt $Max)) { Add-SioErr $Err 'SRE_IO_FILE_CHANGED' $Stage; return @{ State = 'error' } }
        $buf = [byte[]]::new([int]$len0); $off = 0
        while ($off -lt $buf.Length) { $r = $fs.Read($buf, $off, $buf.Length - $off); if ($r -le 0) { break }; $off += $r }
        $extra = [byte[]]::new(1)
        if (($off -ne $buf.Length) -or ($fs.Read($extra, 0, 1) -ne 0)) { Add-SioErr $Err 'SRE_IO_FILE_CHANGED' $Stage; return @{ State = 'error' } }
    } catch { Add-SioErr $Err 'SRE_IO_FILE_UNREADABLE' $Stage; return @{ State = 'error' } }
    finally { $fs.Dispose() }
    if ($null -ne $script:TestHookAfterRead) { $null = & $script:TestHookAfterRead $p }   # R01: output discarded
    if ($isRem) { $vs = Test-SioVolumeStill $vl; if ($null -ne $vs) { $buf = $null; Add-SioErr $Err $vs $Stage; return @{ State = 'error' } } }
    # R26: the parent chain again BEFORE the path-based checks below; unsafe -> stop, the bytes read are discarded
    if ((Test-SioDirChain $Dir) -cne 'ok') { $buf = $null; Add-SioErr $Err 'SRE_IO_PATH_NOT_PLAIN' $Stage; return @{ State = 'error' } }
    # R12: the item's own attributes (not followed) before any other path-based query of it (FileInfo.Refresh)
    $a2 = Get-SioAttr $p
    if (-not (($a2 -is [int]) -and ($a2 -eq $a))) { $buf = $null; Add-SioErr $Err 'SRE_IO_FILE_CHANGED' $Stage; return @{ State = 'error' } }
    try { $fi.Refresh(); $same = ($fi.Exists -and ($fi.Length -eq $len0) -and ($fi.LastWriteTimeUtc.Ticks -eq $lw0)) } catch { $same = $false }
    if (-not $same) { Add-SioErr $Err 'SRE_IO_FILE_CHANGED' $Stage; return @{ State = 'error' } }
    return @{ State = 'ok'; Bytes = $buf; Sha256 = (Get-SioSha256 $buf) }
}
function ConvertFrom-SioUtf8([byte[]]$Bytes, [bool]$RequireBom) {
    # strict UTF-8 (invalid sequences refused). CSV: BOM required (SRUM A writes one); JSON: no BOM (SRUM A writes none).
    $hasBom = ($Bytes.Length -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)
    if ($hasBom -ne $RequireBom) { return $null }
    $off = 0; if ($hasBom) { $off = 3 }
    try { return ([System.Text.UTF8Encoding]::new($false, $true)).GetString($Bytes, $off, $Bytes.Length - $off) } catch { return $null }
}
function Read-SioJsonFile([string]$Dir, [string]$Name, [string]$Stage, $Err, $Files, [bool]$ArrayRoot = $false) {
    # SRE-4: $ArrayRoot = the document must be a JSON array (srum_targets.json); otherwise an object
    $f = Read-SioFile $Dir $Name $script:MaxJsonBytes $Stage $Err
    if ($f.State -ceq 'missing') { Add-SioErr $Err 'SRE_IO_FILE_MISSING' $Stage; return $null }
    if ($f.State -cne 'ok') { return $null }
    $Files.Add([pscustomobject][ordered]@{ name = $Name; bytes = $f.Bytes.Length; sha256 = $f.Sha256 })
    $t = ConvertFrom-SioUtf8 $f.Bytes $false
    if ($null -eq $t) { Add-SioErr $Err 'SRE_IO_JSON_ENCODING' $Stage; return $null }
    $j = ConvertFrom-SioJson $t
    if (-not $j.Ok) { Add-SioErr $Err 'SRE_IO_JSON_SYNTAX' $Stage; return $null }
    if ($ArrayRoot) { if (-not (Test-SioList $j.Value)) { Add-SioErr $Err 'SRE_IO_JSON_SYNTAX' $Stage; return $null } }
    elseif (-not (Test-SioObj $j.Value)) { Add-SioErr $Err 'SRE_IO_JSON_SYNTAX' $Stage; return $null }
    return , $j.Value
}

# ================================================================ SRE-4: CR-1 analysis record (contract v0.2.1 sec. 3 / 9 / 10)
function ConvertFrom-SioUtc7($v) {
    # the record's UTC form (= the CSV form): 7 fraction digits + 'Z', a real calendar time -> ticks, else $null
    if (-not (($v -is [string]) -and ($v -cmatch $script:CsvTimePattern))) { return $null }
    $d = [DateTime]::MinValue
    $sty = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if (-not [DateTime]::TryParseExact($v, $script:CsvTimeFormat, [System.Globalization.CultureInfo]::InvariantCulture, $sty, [ref]$d)) { return $null }
    return $d.Ticks
}
function Test-SioCr1Record($R) {
    # PURE. Strict check of nikke_srum_analysis_record_v1 (sec. 3 schema: exact key sets, strict JSON types, closed values,
    # patterns; plus the 7 rules) and the Parser relations of sec. 7a (Test-SraPreservedSet). $null = valid, else a reason
    # word (internal, never printed). Integers must be JSON integers ([long]); a bool, a fraction or a string is refused.
    # SRE-6: record v2 (shared recovery contract) = the same root keys + 'recovery' and its own fixed note; any other
    # version, a v1 record with 'recovery' or a v2 record without it is refused (exact key set per version).
    if (-not (Test-SioObj $R)) { return 'keys' }
    $v2 = ($R -is [System.Collections.Generic.Dictionary[string, object]]) -and $R.ContainsKey('record_version') -and (Test-SioEnum $R['record_version'] @($script:Cr1RecordVersion2))
    $root = @('record_version', 'run_id', 'analysis_conditions', 'preserved_set_binding', 'outputs', 'note'); if ($v2) { $root += 'recovery' }
    if (-not (Test-SioKeySet $R $root)) { return 'keys' }
    if (-not (Test-SioEnum $R['record_version'] @($script:Cr1RecordVersion, $script:Cr1RecordVersion2))) { return 'version' }
    if (-not (($R['run_id'] -is [string]) -and ($R['run_id'] -cmatch $script:GuidPattern))) { return 'run_id' }
    $c = $R['analysis_conditions']
    if (-not (Test-SioKeySet $c $script:Cr1CondKeys)) { return 'conditions_keys' }
    $fs = ConvertFrom-SioUtc7 $c['focus_start_utc']; $fe = ConvertFrom-SioUtc7 $c['focus_end_utc']
    if (($null -eq $fs) -or ($null -eq $fe)) { return 'focus' }
    if ($fs -ge $fe) { return 'focus_order' }                                                         # rule 2
    $wsv = $c['wide_start_utc']; $wev = $c['wide_end_utc']
    if (($null -eq $wsv) -ne ($null -eq $wev)) { return 'wide_pair' }                                 # rule 3
    $wide = ($null -ne $wsv)
    if ($wide) {
        $ws = ConvertFrom-SioUtc7 $wsv; $we = ConvertFrom-SioUtc7 $wev
        if (($null -eq $ws) -or ($null -eq $we)) { return 'wide' }
        if (($ws -ge $we) -or ($ws -gt $fs) -or ($we -lt $fe)) { return 'wide_order' }               # rule 3
    }
    if (-not (Test-SioInt $c['tolerance_minutes'] 1 1440)) { return 'tolerance' }
    if (-not (Test-SioEnum $c['focus_coverage_status'] $script:Cr1CovStates)) { return 'focus_coverage' }
    $wcs = $c['wide_coverage_status']
    if ($wide) { if (-not (Test-SioEnum $wcs $script:Cr1CovStates)) { return 'wide_coverage' } } elseif ($null -ne $wcs) { return 'wide_coverage' }   # rule 4
    if (-not (Test-SioEnum $c['coverage_basis'] @('estimated_intervals_of_readable_records'))) { return 'coverage_basis' }
    if (-not (($c['utc_reading_confirmed'] -is [bool]) -and ($c['utc_reading_confirmed'] -eq $false))) { return 'utc' }
    $b = $R['preserved_set_binding']
    if (-not (Test-SioKeySet $b $script:Cr1BindKeys)) { return 'binding_keys' }
    $ip = $b['index_present']; $is = $b['index_sha256']; $ipo = $b['index_parse_ok']; $ex = $b['external_record_status']
    $pc = $b['preserved_set_complete']; $wc = $b['srudb_working_copy_sha256']
    if (-not (Test-SioBool $ip)) { return 'index_present' }
    if (($null -ne $is) -and -not (($is -is [string]) -and ($is -cmatch $script:Hex64Pattern))) { return 'index_sha256' }
    if (-not (Test-SioBoolOrNull $ipo)) { return 'index_parse_ok' }
    if ($ip) { if (($null -eq $is) -or ($null -eq $ipo)) { return 'index_pair' } } elseif (($null -ne $is) -or ($null -ne $ipo)) { return 'index_pair' }   # rule 5
    if (-not (Test-SioEnum $ex @('match', 'mismatch', 'no_external_record', 'not_comparable'))) { return 'external' }
    if (($ex -ceq 'not_comparable') -and $ip) { return 'external_index' }                              # rule 6
    if ((@('match', 'mismatch') -ccontains $ex) -and -not $ip) { return 'external_index' }             # rule 6
    if (-not (Test-SioBool $pc)) { return 'complete' }
    if (($null -ne $wc) -and -not (($wc -is [string]) -and ($wc -cmatch $script:Hex64Pattern))) { return 'working_copy' }
    # sec. 7a (Parser relations): no / malformed list, mismatch or not_comparable -> never complete; a working copy needs a
    # parsed list (its SRUDB.dat row is the expected hash)
    if ($pc -and ((-not $ip) -or ($false -eq $ipo) -or (@('mismatch', 'not_comparable') -ccontains $ex))) { return 'complete_relation' }
    if (($null -ne $wc) -and (-not ($ip -and ($true -eq $ipo)))) { return 'working_copy_relation' }
    $o = $R['outputs']
    if (-not (Test-SioList $o) -or ($o.Count -ne 6)) { return 'outputs' }
    for ($i = 0; $i -lt 6; $i++) {                                                                    # rule 1 (fixed order)
        $e = $o[$i]
        if (-not (Test-SioKeySet $e @('name', 'bytes', 'sha256'))) { return 'output_keys' }
        if (-not (($e['name'] -is [string]) -and ($e['name'] -ceq $script:Cr1OutputNames[$i]))) { return 'output_name' }
        if (-not (Test-SioInt $e['bytes'] 0 $script:I64)) { return 'output_bytes' }
        if (-not (($e['sha256'] -is [string]) -and ($e['sha256'] -cmatch $script:Hex64Pattern))) { return 'output_sha256' }
    }
    $wantNote = $script:Cr1Note; if ($v2) { $wantNote = $script:Cr1Note2 }
    if (-not (($R['note'] -is [string]) -and ($R['note'] -ceq $wantNote))) { return 'note' }   # rule 7
    if ($v2) { if ($null -ne (Test-SioRecovery $R['recovery'] $wc $ip $ipo)) { return 'recovery' } }
    return $null
}
function Test-SioRecovery($V, $Wc, $Ip, $Ipo) {
    # PURE (SRE-6; shared contract sec. 5.2 / 6): the 'recovery' block of a v2 record. Exact 9 keys, strict JSON types, closed
    # values and the state table. $Wc / $Ip / $Ipo = srudb_working_copy_sha256 / index_present / index_parse_ok of the same
    # record (already validated). $null = valid, else a reason word (never printed). A 'recovered' flag alone is never enough:
    # method, recovered state, both hashes (different), the input set and the Parser's re-check of the preserved original must
    # all be stated. Unknown methods / states / keys are refused (never read as "no recovery").
    if (-not (Test-SioKeySet $V $script:RecoveryKeys)) { return 'keys' }
    $st = $V['status']; $me = $V['method']; $os = $V['original_db_state']; $rs = $V['recovered_db_state']; $rh = $V['recovered_db_sha256']
    $lh = $V['log_set_sha256']; $lc = $V['log_set_count']; $rc = $V['preserved_source_recheck']; $cd = $V['result_code']
    if (-not ((Test-SioEnum $st $script:RecoveryStatuses) -and (Test-SioEnum $me $script:RecoveryMethods) -and (Test-SioEnum $os $script:EseStates))) { return 'enum' }
    if (($null -ne $rs) -and -not (Test-SioEnum $rs $script:EseStates)) { return 'enum' }
    if (($null -ne $rh) -and -not (($rh -is [string]) -and ($rh -cmatch $script:Hex64Pattern))) { return 'type' }
    if (($null -ne $lh) -and -not (($lh -is [string]) -and ($lh -cmatch $script:Hex64Pattern))) { return 'type' }
    if (-not (Test-SioInt $lc 0 $script:I32)) { return 'type' }
    if (-not (Test-SioEnum $rc $script:RecoveryRechecks)) { return 'enum' }
    if (-not (($cd -is [string]) -and ($cd -cmatch $script:ResultCodePattern))) { return 'result_code' }
    # the fixed result_code list of SRUM A, per status
    if (@($script:RecoveryResultCodes[$st]) -cnotcontains $cd) { return 'result_code' }   # exact, per status (a well-formed but unlisted code is refused)
    # original state -> status (one table; anything else is refused)
    $allowed = $(switch -CaseSensitive ($os) { 'clean' { @('not_required') } 'dirty' { @('recovered', 'failed', 'not_attempted') } default { @('not_applicable') } })
    if ($allowed -cnotcontains $st) { return 'state' }
    # no verified working copy: only unknown + not_applicable (the Parser leaves the state 'unknown' without a copy)
    if (($null -eq $Wc) -and -not (($os -ceq 'unknown') -and ($st -ceq 'not_applicable'))) { return 'working_copy' }
    # SRE002-R01: result_code against the fields of the same block - NECESSARY conditions only (code => field), taken from the
    # meaning of each fixed code in the shared constants. Never the reverse (field => code): SRUM A keeps the code of the
    # FIRST failure, so e.g. a later re-check 'mismatch' may stand next to RCV_JET_INIT_FAILED. Conditions that depend on the
    # internal order of SRUM A's checks are NOT part of the contract (rejected by the coordinator: H-1..H-3) and are never
    # enforced. The code is never used for a judgement: a contradiction only refuses the record.
    switch -CaseSensitive ($cd) {
        'RCV_NOT_APPLICABLE_NO_DATABASE' { if (($null -ne $Wc) -or ($os -cne 'unknown')) { return 'code_fields' } }
        'RCV_NOT_APPLICABLE_HEADER_UNREADABLE' { if (($null -eq $Wc) -or ($os -cne 'unreadable_header')) { return 'code_fields' } }
        'RCV_NOT_APPLICABLE_STATE_UNKNOWN' { if (($null -eq $Wc) -or ($os -cne 'unknown')) { return 'code_fields' } }
        'RCV_DB_NOT_CHANGED' { if (($null -eq $rh) -or ($rh -cne $Wc)) { return 'code_fields' } }
        'RCV_SOURCE_RECHECK_MISMATCH' { if ($rc -cne 'mismatch') { return 'code_fields' } }
        'RCV_SOURCE_RECHECK_NOT_PERFORMED' { if ($rc -cne 'not_performed') { return 'code_fields' } }
    }
    # (with the per-status code list and the working-copy rule above, the three not_applicable rules already mean:
    #  no working copy <=> NO_DATABASE; unreadable_header <=> HEADER_UNREADABLE; unknown with a working copy <=> STATE_UNKNOWN)
    if (@('not_required', 'not_attempted', 'not_applicable') -ccontains $st) {
        if (($me -cne 'none') -or ($null -ne $rs) -or ($null -ne $rh) -or ($null -ne $lh) -or ($lc -ne 0) -or ($rc -cne 'not_performed')) { return 'fields' }
        return $null
    }
    if ($me -cne 'ese_soft_recovery_v1') { return 'fields' }
    if (($null -eq $lh) -or ($lc -lt 1)) { return 'fields' }                       # the input set verified before the recovery
    if ($st -ceq 'recovered') {
        if (($rs -cne 'clean') -or ($null -eq $rh) -or ($rh -ceq $Wc) -or ($rc -cne 'match')) { return 'fields' }
        if (-not (($true -eq $Ip) -and ($true -eq $Ipo))) { return 'fields' }
    }
    # 'failed' (final contract H-4): the recovered state and its hash are both null or both set - one without the other is
    # refused; the hash may equal the working-copy hash (a recovery that changed nothing is a failure, not a contradiction).
    # The re-check is match / mismatch / not_performed as recorded. No rule here depends on the order of SRUM A's checks.
    elseif (($null -eq $rs) -ne ($null -eq $rh)) { return 'fields' }
    return $null
}
function Get-SioLogSet($Entries) {
    # PURE (SRE-6; shared contract sec. 7): the recovery input set of a VERIFIED hash list (ConvertFrom-SioIndexText Entries:
    # relpath -> sha256). Rows directly under 'srum_files/' (ordinal prefix), allowlisted name, SRUDB.dat excluded; ordered
    # by the relative path (ordinal ascending, never by the hash); each row "<sha256><2 spaces><relpath as listed><LF>";
    # SHA-256 of the UTF-8 bytes (no BOM). @{ Sha; Rows }; no row -> Sha $null, Rows 0 (never the hash of an empty text).
    $rels = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $Entries.Keys) {
        $rel = [string]$k
        if (-not $rel.StartsWith('srum_files/', [StringComparison]::Ordinal)) { continue }
        $name = $rel.Substring(11)
        if (($name.Length -eq 0) -or ($name.IndexOf([char]'/') -ge 0)) { continue }
        if ($script:LogSetDbRx.IsMatch($name) -or -not $script:LogSetRx.IsMatch($name)) { continue }
        $rels.Add($rel)
    }
    if ($rels.Count -eq 0) { return @{ Sha = $null; Rows = 0 } }
    $rels.Sort([StringComparer]::Ordinal)
    $sb = [System.Text.StringBuilder]::new()
    foreach ($rel in $rels) { [void]$sb.Append([string]$Entries[$rel]).Append('  ').Append($rel).Append([char]10) }
    return @{ Sha = (Get-SioSha256 ([System.Text.UTF8Encoding]::new($false).GetBytes($sb.ToString()))); Rows = [int]$rels.Count }
}
function Resolve-SioProducerState([string]$RecordState, $ProducerEvidence) {
    # PURE (contract sec. 9 / 10.1). RecordState: 'valid' | 'absent' (an invalid / unreadable record never reaches here:
    # it fails the call). ProducerEvidence: $null in SRE-4 (no trusted source exists yet), or - reserved for a future trusted
    # handover (L-07 / Launcher), never a user flag - 'cr1_parser_confirmed' | 'legacy_parser_confirmed'.
    #   valid  + ($null | cr1)  -> cr1_record_valid      valid  + legacy -> producer_conflict (refused)
    #   absent + cr1            -> cr1_record_missing (refused; no fallback)   absent + legacy -> legacy_confirmed_no_record
    #   absent + $null          -> producer_unknown_no_record (constrained evaluation; never 'legacy')
    if (($null -ne $ProducerEvidence) -and (@('cr1_parser_confirmed', 'legacy_parser_confirmed') -cnotcontains $ProducerEvidence)) { return 'producer_conflict' }
    if ($RecordState -ceq 'valid') { if ($ProducerEvidence -ceq 'legacy_parser_confirmed') { return 'producer_conflict' }; return 'cr1_record_valid' }
    if ($RecordState -ceq 'absent') {
        if ($ProducerEvidence -ceq 'cr1_parser_confirmed') { return 'cr1_record_missing' }
        if ($ProducerEvidence -ceq 'legacy_parser_confirmed') { return 'legacy_confirmed_no_record' }
        return 'producer_unknown_no_record'
    }
    return 'producer_conflict'
}
function Test-SioCr1Outputs($Rec, $Files) {
    # PURE: the six outputs against the bytes THIS call read and parsed. 'ok' | 'bytes_mismatch' | 'hash_mismatch' | 'not_read'
    $by = @{}; foreach ($f in $Files) { $by[[string]$f.name] = $f }
    foreach ($o in $Rec['outputs']) {
        $f = $by[[string]$o['name']]
        if ($null -eq $f) { return 'not_read' }
        if ([long]$f.bytes -ne $o['bytes']) { return 'bytes_mismatch' }
        if ([string]$f.sha256 -cne $o['sha256']) { return 'hash_mismatch' }
    }
    return 'ok'
}
function Test-SioCr1Content($Rec, $S, $P) {
    # PURE (contract sec. 10.4 and sec. 4): the record against the contents of the outputs. $null = consistent.
    $c = $Rec['analysis_conditions']; $b = $Rec['preserved_set_binding']
    if (($b['preserved_set_complete'] -ne $P['Complete']) -or ($b['preserved_set_complete'] -ne $S['preserved_set_complete'])) { return 'complete' }
    $noExt = ($b['external_record_status'] -ceq 'no_external_record')
    if (($noExt -ne $S['index_anchor_missing']) -or ($noExt -ne $P['IndexAnchorMissing'])) { return 'anchor' }
    $rs = @($P['Reasons'])
    if ((-not $b['index_present']) -and ($rs -cnotcontains 'hash list missing')) { return 'reasons' }
    if (($false -eq $b['index_parse_ok']) -and ($rs -cnotcontains 'hash list malformed')) { return 'reasons' }
    if ((@('mismatch', 'not_comparable') -ccontains $b['external_record_status']) -and ($rs -cnotcontains 'external record does not match the hash list')) { return 'reasons' }
    # SRE-4-R1 (R01): fixed Parser 651a686 - the working copy is made exactly when the set check found SRUDB.dat listed with a
    # matching hash (SrudbPresent; a copy whose hash differs ends in SRA_ERROR without a record), and the DB can only be read
    # from that copy (DatabasePresent = SrudbPresent): SrudbPresent <=> working-copy hash; readable parse => SrudbPresent.
    # A null hash with no SRUDB.dat in the verified set (parse_failed) is legitimate and accepted.
    $readable = (@('parsed', 'partially_parsed') -ccontains $S['parse_status'])
    $hasWc = ($null -ne $b['srudb_working_copy_sha256'])
    if ($hasWc -ne [bool]$P['SrudbPresent']) { return 'srudb' }
    if ($readable -and -not $hasWc) { return 'srudb' }
    if ($readable -eq ($c['focus_coverage_status'] -ceq 'not_evaluated')) { return 'coverage_parse' }   # sec. 4 / 8
    if (($null -ne $c['wide_coverage_status']) -and ((-not $readable) -ne ($c['wide_coverage_status'] -ceq 'not_evaluated'))) { return 'coverage_parse' }
    # SRE-6 (shared contract RC-1 / RC-2): the record's recovery block against the shared summary (the version pairing and
    # the summary's own state table were checked before)
    if ($Rec.ContainsKey('recovery')) {
        $rv = $Rec['recovery']
        if (($rv['status'] -cne $S['recovery_status']) -or ($rv['original_db_state'] -cne $S['ese_state'])) { return 'recovery' }
        # SRE002-R01: a not_attempted run reports parse_status unsupported_environment only with RCV_ENVIRONMENT_UNSUPPORTED
        # final contract H-5 (both directions, not_attempted only; a clean database without ESE interop is not touched):
        # RCV_ENVIRONMENT_UNSUPPORTED <=> parse_status unsupported_environment; every other not_attempted code: parse_failed
        if ($rv['status'] -ceq 'not_attempted') {
            $wantPs = $(if ($rv['result_code'] -ceq 'RCV_ENVIRONMENT_UNSUPPORTED') { 'unsupported_environment' } else { 'parse_failed' })
            if ($S['parse_status'] -cne $wantPs) { return 'recovery' }
        }
    }
    return $null
}
function Test-SioTargets($T, $S, $CsvTargets) {
    # PURE: srum_targets.json (Parser Get-SraTargetObservations output) - exact keys, closed values, one entry per target of
    # the CSV (same lower-case key as the Parser), and the shared summary tallies. Validation only: the targets are never
    # used for attribution (no path_verified from a name). $null = valid, else 'value' | 'summary' | 'csv'.
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $v = @{}; foreach ($k in $script:VKeys) { $v[$k] = 0 }; $tc = @{}; foreach ($k in $script:TKeys) { $tc[$k] = 0 }; $rc = @{}; foreach ($k in $script:RKeys) { $rc[$k] = 0 }
    $complete = 0; $readable = (@('parsed', 'partially_parsed') -ccontains $S['parse_status'])
    foreach ($e in $T) {
        if (-not (Test-SioKeySet $e $script:TargetKeys)) { return 'value' }
        $app = $e['App']
        if (-not (($app -is [string]) -and ($app.Length -gt 0) -and ($app.Length -le $script:MaxAppChars))) { return 'value' }
        if (-not ((Test-SioEnum $e['V'] $script:VKeys) -and (Test-SioEnum $e['T'] $script:TKeys) -and (Test-SioEnum $e['R'] $script:RKeys))) { return 'value' }
        if (-not ((Test-SioBool $e['CompleteForTarget']) -and (Test-SioEnum $e['Anomaly'] @('undeterminable')) -and (Test-SioEnum $e['AnomalyReason'] @($script:TargetAnomalyReason)))) { return 'value' }
        if (-not ((Test-SioInt $e['BytesSentInFocus'] 0 $script:I64) -and (Test-SioInt $e['BytesRecvdInFocus'] 0 $script:I64) -and (Test-SioInt $e['RowsInFocus'] 0 $script:I32))) { return 'value' }
        if (($e['V'] -ceq 'parse_failed') -eq $readable) { return 'value' }                            # Parser: parse_failed only when not readable
        if (-not $seen.Add($app.ToLowerInvariant())) { return 'value' }
        $v[$e['V']]++; $tc[$e['T']]++; $rc[$e['R']]++; if ($e['CompleteForTarget']) { $complete++ }
    }
    if (($S['targets_total'] -ne $T.Count) -or ($S['targets_complete'] -ne $complete) -or ($S['anomaly_undeterminable'] -ne $T.Count)) { return 'summary' }
    foreach ($pair in @(@('v_counts', $v), @('t_counts', $tc), @('r_counts', $rc))) { $o = $S[$pair[0]]; foreach ($k in @($pair[1].Keys)) { if ($o[$k] -ne $pair[1][$k]) { return 'summary' } } }
    if (-not $seen.SetEquals($CsvTargets)) { return 'csv' }
    return $null
}
function ConvertFrom-SioIndexText([byte[]]$Bytes) {
    # srum_index_sha256.txt with the rules of the fixed SRUM A Parser ConvertFrom-SraIndexText (651a686; checked against it
    # by the tests): strict UTF-8 of the SAME bytes that were hashed (a BOM is not removed and fails the first line), LF,
    # final LF, no CR, "<64 lower hex><2 spaces><relpath>", "/"-separated plain segments (none ending in "."), strictly
    # ascending ordinal order, no duplicate ignoring case. @{ Ok; Entries } (Entries: relpath -> sha256, ordinal).
    try { $t = ([System.Text.UTF8Encoding]::new($false, $true)).GetString($Bytes) } catch { return @{ Ok = $false } }
    if (($t.Length -eq 0) -or -not $t.EndsWith("`n") -or ($t.IndexOf("`r") -ge 0)) { return @{ Ok = $false } }
    $ent = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); $prev = $null
    foreach ($l in $t.Substring(0, $t.Length - 1).Split("`n")) {
        $mt = [regex]::Match($l, '^([0-9a-f]{64})  ([A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*)\z')
        if (-not $mt.Success) { return @{ Ok = $false } }
        $rel = $mt.Groups[2].Value
        foreach ($seg in $rel.Split('/')) { if ($seg.EndsWith('.')) { return @{ Ok = $false } } }
        if (-not $seen.Add($rel.ToLowerInvariant())) { return @{ Ok = $false } }
        if (($null -ne $prev) -and ([string]::CompareOrdinal($prev, $rel) -ge 0)) { return @{ Ok = $false } }
        $prev = $rel; $ent[$rel] = $mt.Groups[1].Value
    }
    return @{ Ok = $true; Entries = $ent }
}
function Get-SioBinding($Rec, $C) {
    # PURE (contract sec. 7a / 10.6). The analysis record against what SRE itself read now: the hash list file (its SHA-256
    # and format, same bytes), the strict external record and the SRUDB.dat row. Parser's 'match' is never taken as proof.
    # @{ State = not_available | not_checked | confirmed | not_confirmed | mismatch; Wc; Notes }
    # SRE-4-R1 (R01) Wc = the working-copy identification, kept apart from the list binding:
    #   not_available (no record) | not_recorded (no working-copy hash in the record: not compared) | matched (the hash equals
    #   the SRUDB.dat row of the current list, which is the analysed list) | mismatch | not_checked (no case folder, no list
    #   now, list malformed or not the analysed list: the row cannot be used)
    $notes = [System.Collections.Generic.List[string]]::new()
    # SRE-6 Ls = the recovery input set of a 'recovered' or 'failed' v2 record (final contract H-6: both record the set once the
    #   recovery call was made) against the set SRE re-computes from the list it read now (same condition as Wc):
    #   not_applicable (no v2 record / not_required / not_attempted / not_applicable) | not_checked | matched | mismatch.
    #   A match never upgrades anything: a failed recovery stays failed / not readable / never a complete evaluation input.
    #   A mismatch is an integrity error; 'confirmed' needs 'matched' for recovered data (never taken from the flag alone).
    if ($null -eq $Rec) { return @{ State = 'not_available'; Wc = 'not_available'; Ls = 'not_applicable'; Notes = $notes } }
    $b = $Rec['preserved_set_binding']; $wc = $b['srudb_working_copy_sha256']
    $wcs = 'not_checked'; if ($null -eq $wc) { $wcs = 'not_recorded' }
    $rv = $null; if ($Rec.ContainsKey('recovery')) { $rv = $Rec['recovery'] }
    $ls = 'not_applicable'; if (($null -ne $rv) -and (@('recovered', 'failed') -ccontains $rv['status'])) { $ls = 'not_checked' }
    if ($null -eq $C) { return @{ State = 'not_checked'; Wc = $wcs; Ls = $ls; Notes = $notes } }
    $idxNow = ($C.Index -ceq 'present')
    $sameList = $idxNow -and ($C.IndexFormat -ceq 'ok') -and ($C.IndexSha -ceq $b['index_sha256'])
    if (($null -ne $wc) -and $sameList) { if ($C.SrudbRowSha -ceq $wc) { $wcs = 'matched' } else { $wcs = 'mismatch' } }
    if (($ls -ceq 'not_checked') -and $sameList -and ($null -ne $C.LogSet)) {
        if (($null -ne $C.LogSet.Sha) -and ($C.LogSet.Sha -ceq $rv['log_set_sha256']) -and ([long]$C.LogSet.Rows -eq [long]$rv['log_set_count'])) { $ls = 'matched' } else { $ls = 'mismatch' }
    }
    # confirmed contradictions (integrity error): the list now differs from the analysed one; external record vs list;
    # the verified working copy vs the list's SRUDB.dat row
    $mis = $false
    if ($idxNow -and $b['index_present'] -and ($C.IndexSha -cne $b['index_sha256'])) { $mis = $true }
    if ($false -eq $C.IndexMatchesRecord) { $mis = $true }
    if ($wcs -ceq 'mismatch') { $mis = $true }
    if ($ls -ceq 'mismatch') { $mis = $true }
    if ($mis) { return @{ State = 'mismatch'; Wc = $wcs; Ls = $ls; Notes = $notes } }
    if ($idxNow -ne [bool]$b['index_present']) { $notes.Add('CR1_INDEX_STATE_DIFFERS') }
    $three = ($C.Record -ceq 'present') -and $idxNow -and ($true -eq $C.IndexMatchesRecord) -and ($C.IndexSha -ceq $b['index_sha256'])
    if (($b['external_record_status'] -ceq 'match') -and -not ($C.Record -ceq 'present')) { $notes.Add('CR1_PARSER_MATCH_NOT_CONFIRMED_BY_SRE') }
    if ($three -and ($b['external_record_status'] -cne 'match')) { $notes.Add('CR1_EXTERNAL_RECORD_STATE_DIFFERS') }
    if ($three -and ($b['external_record_status'] -ceq 'match') -and ($C.IndexFormat -ceq 'ok') -and ($true -eq $b['index_parse_ok']) -and (@('matched', 'not_recorded') -ccontains $wcs) -and (@('matched', 'not_applicable') -ccontains $ls)) {
        return @{ State = 'confirmed'; Wc = $wcs; Ls = $ls; Notes = $notes }
    }
    return @{ State = 'not_confirmed'; Wc = $wcs; Ls = $ls; Notes = $notes }
}
function Test-SioNoCaseDupKeys($V) {
    # L-07 sec. 4 (L07-R03): no two keys of one object equal ignoring case (exact and escape-equal duplicates are already
    # refused by ConvertFrom-SioJson, which compares the decoded names)
    if ($V -is [System.Collections.IDictionary]) {
        $h = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($k in $V.Keys) { if (-not $h.Add([string]$k)) { return $false }; if (-not (Test-SioNoCaseDupKeys $V[$k])) { return $false } }
    } elseif (Test-SioList $V) { foreach ($x in $V) { if (-not (Test-SioNoCaseDupKeys $x)) { return $false } } }
    return $true
}
function Test-SioKeyOrder($O, [string[]]$Keys) {
    # exact key set AND order (R9; the strict parser keeps the document order)
    if (-not ($O -is [System.Collections.IDictionary])) { return $false }
    $k = @($O.Keys | ForEach-Object { [string]$_ })
    return (($k -join "`n") -ceq ($Keys -join "`n"))
}
function Test-SioL07Record($R) {
    # PURE: nikke_srum_l4_completion_v1 (L-07 contract v1 sec. 4): schema with key order, strict types (exit codes are
    # JSON integers), closed values, fixed note, R1-R8 (R8: only the part a record alone can show; the match itself is
    # checked by the caller against the actual CR-1 record). $null = valid, else a reason word (never printed).
    $code = '^[A-Z][A-Z0-9_]{1,63}\z'
    if (-not (Test-SioKeyOrder $R @('record_version', 'import', 'parser', 'result_text', 'cr1', 'planned_exit_code', 'note'))) { return 'shape' }
    if (-not (Test-SioEnum $R['record_version'] @('nikke_srum_l4_completion_v1'))) { return 'version' }
    $im = $R['import']; $pa = $R['parser']; $rt = $R['result_text']; $c1 = $R['cr1']
    if (-not (Test-SioKeyOrder $im @('status', 'detail', 'exit_code', 'external_record', 'index_sha256'))) { return 'shape' }
    if (-not (Test-SioKeyOrder $pa @('status', 'detail', 'exit_confirmed', 'output_volume_unchanged', 'parse_status', 'preserved_set_complete', 'work_area'))) { return 'shape' }
    if (-not (Test-SioKeyOrder $rt @('state'))) { return 'shape' }
    if (-not (Test-SioKeyOrder $c1 @('state', 'run_id', 'record_sha256', 'index_binding'))) { return 'shape' }
    $ex = $im['exit_code']; $pe = $R['planned_exit_code']
    if (-not ((Test-SioInt $ex 0 14) -and (@(0, 13, 14) -contains $ex) -and (Test-SioInt $pe 0 14) -and (@(0, 13, 14) -contains $pe))) { return 'type' }
    if (-not ((Test-SioEnum $im['status'] @('completed', 'completed_incomplete')) -and ($im['detail'] -is [string]) -and ($im['detail'] -cmatch $code))) { return 'enum' }
    if (-not (Test-SioEnum $im['external_record'] @('created', 'not_created', 'index_hash_mismatch', 'partial_left', 'unverified', 'not_attempted'))) { return 'enum' }
    $is = $im['index_sha256']; if (($null -ne $is) -and -not (($is -is [string]) -and ($is -cmatch $script:Hex64Pattern))) { return 'type' }
    $ps = $pa['status']
    if (-not ((Test-SioEnum $ps @('parser_completed', 'parser_completed_work_area_left', 'parser_failed_output_left', 'parser_result_untrusted')) -and ($pa['detail'] -is [string]) -and ($pa['detail'] -cmatch $code))) { return 'enum' }
    if (-not ((($pa['exit_confirmed'] -is [bool]) -and $pa['exit_confirmed']) -and (($pa['output_volume_unchanged'] -is [bool]) -and $pa['output_volume_unchanged']))) { return 'type' }
    $pst = $pa['parse_status']; if (($null -ne $pst) -and -not (Test-SioEnum $pst $script:ParseStatuses)) { return 'enum' }
    if (-not (Test-SioBoolOrNull $pa['preserved_set_complete'])) { return 'type' }
    if (-not (Test-SioEnum $pa['work_area'] @('cleaned', 'not_needed', 'pending', 'residue', 'not_reported'))) { return 'enum' }
    if (-not (Test-SioEnum $rt['state'] @('created', 'not_created', 'partial_left', 'unverified', 'wording_refused', 'not_attempted'))) { return 'enum' }
    if (-not (Test-SioEnum $c1['state'] @('present', 'absent', 'unreadable', 'invalid_form'))) { return 'enum' }
    $rid = $c1['run_id']; $rsh = $c1['record_sha256']
    if (($null -ne $rid) -and -not (($rid -is [string]) -and ($rid -cmatch $script:GuidPattern))) { return 'type' }
    if (($null -ne $rsh) -and -not (($rsh -is [string]) -and ($rsh -cmatch $script:Hex64Pattern))) { return 'type' }
    if (-not (Test-SioEnum $c1['index_binding'] @('match', 'mismatch', 'not_comparable'))) { return 'enum' }
    if (-not (($R['note'] -is [string]) -and ($R['note'] -ceq $script:L07Note))) { return 'note' }
    if ($pe -ne $ex) { return 'R1' }
    $st = $im['status']; $er = $im['external_record']
    $r2 = $(switch ($ex) { 0 { ($st -ceq 'completed') -and ($er -ceq 'created') } 14 { ($st -ceq 'completed') -and (@('not_created', 'index_hash_mismatch', 'partial_left', 'unverified') -ccontains $er) } 13 { ($st -ceq 'completed_incomplete') -and ($er -ceq 'not_attempted') } default { $false } })
    if (-not $r2) { return 'R2' }
    if (($st -ceq 'completed') -and ($null -eq $is)) { return 'R3' }
    $done = (@('parser_completed', 'parser_completed_work_area_left') -ccontains $ps)
    if ($done -and (($null -eq $pst) -or -not ($pa['preserved_set_complete'] -is [bool]))) { return 'R4' }
    if (($ps -ceq 'parser_completed') -and ($pa['work_area'] -cne 'cleaned')) { return 'R5' }
    if (($ps -ceq 'parser_completed_work_area_left') -and ($pa['work_area'] -ceq 'cleaned')) { return 'R5' }
    if (($rt['state'] -cne 'not_attempted') -ne $done) { return 'R6' }
    $cs = $c1['state']
    $r7 = $(switch ($cs) { 'present' { ($null -ne $rid) -and ($null -ne $rsh) } 'invalid_form' { ($null -eq $rid) -and ($null -ne $rsh) } default { ($null -eq $rid) -and ($null -eq $rsh) } })
    if (-not $r7) { return 'R7' }
    if ((($cs -cne 'present') -or ($null -eq $is)) -and ($c1['index_binding'] -cne 'not_comparable')) { return 'R8' }
    return $null
}
function Get-SioCoverageDecision($Rec, $Model, [long]$Fs, [long]$Fe, [bool]$Readable, [string]$BindState = '') {
    # PURE (contract sec. 10a). 'covered' goes to the adapter ONLY when: the record passed every check (caller), D =
    # covered, A (record tolerance) = B (tolerance re-derived from the CSV) with a consistent reconstruction, C (the SRE
    # focus) = the record focus, and the DB was read. A non-covered SRE-derived state is passed as before (it never
    # upgrades anything); a contradiction or a tolerance mismatch passes not_evaluated.
    # @{ Cov (adapter coverage or $null = not_evaluated); Derived; TolMin; Decision; Basis; FocusSame }
    if (-not $Readable) { return @{ Cov = $null; Derived = 'not_evaluated'; TolMin = $null; Decision = 'db_not_read'; Basis = 'not_available_db_not_read'; FocusSame = $null } }
    $g = Get-SioCoverage $Model $Fs $Fe
    $tol = $null; if ($null -ne $Model.ToleranceTicks) { $tol = [int]($Model.ToleranceTicks / 600000000) }
    $num = @{ before_oldest_minutes = $g.Before; internal_gap_stretches = $g.Stretches; after_newest_minutes = $g.After }
    if ($null -eq $Rec) {
        if ($g.Status -ceq 'covered') { return @{ Cov = $null; Derived = $g.Status; TolMin = $tol; Decision = 'no_record_covered_not_confirmed'; Basis = 'derived_from_csv_intervals'; FocusSame = $null } }
        return @{ Cov = $num; Derived = $g.Status; TolMin = $tol; Decision = 'no_record_derived_passed'; Basis = 'derived_from_csv_intervals'; FocusSame = $null }
    }
    $c = $Rec['analysis_conditions']; $d = $c['focus_coverage_status']
    $same = ((ConvertFrom-SioUtc7 $c['focus_start_utc']) -eq $Fs) -and ((ConvertFrom-SioUtc7 $c['focus_end_utc']) -eq $Fe)
    $r = @{ Cov = $null; Derived = $g.Status; TolMin = $tol; Decision = ''; Basis = 'derived_from_csv_intervals'; FocusSame = $same }
    # SRE-4-R1 (R02): a CONFIRMED contradiction with the preserved set (binding mismatch) -> nothing from this record is used
    # (not_evaluated). not_checked / not_confirmed (no case folder, no or unreadable external record) are not a mismatch.
    if ($BindState -ceq 'mismatch') { $r.Decision = 'preservation_mismatch'; return $r }
    if (($null -ne $tol) -and ($tol -ne $c['tolerance_minutes'])) { $r.Decision = 'tolerance_mismatch'; return $r }        # B contradicts A
    if ($same) {
        if ($d -cne $g.Status) { $r.Decision = 'contradicts_csv'; return $r }                                                # D vs B
        if ($g.Status -ceq 'covered') {
            if ($null -eq $tol) { $r.Decision = 'tolerance_not_reconstructed'; return $r }
            $r.Cov = $num; $r.Decision = 'adopted_cr1_covered'; $r.Basis = 'cr1_record_and_csv_agree'; return $r
        }
        $r.Cov = $num; $r.Decision = 'cr1_and_csv_agree_not_covered'; $r.Basis = 'cr1_record_and_csv_agree'; return $r
    }
    # C differs from the record focus: D cannot be used; SRE's own non-covered result only
    if ($g.Status -ceq 'covered') { $r.Decision = 'focus_differs_covered_not_used'; return $r }
    $r.Cov = $num; $r.Decision = 'focus_differs_derived_passed'; return $r
}

# ================================================================ SRUM A a1b21df private outputs
function Test-SioSummary($S, $Err) {
    $st = 'summary'
    # SRE-6: Summary v1 = the 29 keys of v0 + recovery_status (exact key set per version: v1 without it, v0 with it -> KEYS)
    $v1 = ($S -is [System.Collections.Generic.Dictionary[string, object]]) -and $S.ContainsKey('summary_version') -and (Test-SioEnum $S['summary_version'] @($script:SummaryVersion1))
    $keys = $script:SummaryKeys; if ($v1) { $keys = @($script:SummaryKeys) + @('recovery_status') }
    if (-not (Test-SioKeySet $S $keys)) { Add-SioErr $Err 'SRE_IO_SUMMARY_KEYS' $st; return $false }
    $ok = $true
    $bad = { param($c) Add-SioErr $Err $c $st; Set-Variable -Name ok -Value $false -Scope 1 }
    if (-not (Test-SioEnum $S['summary_version'] @($script:SummaryVersion, $script:SummaryVersion1))) { & $bad 'SRE_IO_SUMMARY_VERSION' }
    if ($v1 -and -not (Test-SioEnum $S['recovery_status'] $script:RecoveryStatuses)) { & $bad 'SRE_IO_SUMMARY_VALUE' }
    if (-not (Test-SioEnum $S['parse_status'] $script:ParseStatuses)) { & $bad 'SRE_IO_SUMMARY_VALUE' }
    if (-not (Test-SioEnum $S['ese_state'] $script:EseStates)) { & $bad 'SRE_IO_SUMMARY_VALUE' }
    foreach ($k in @('preserved_set_complete', 'incomplete_index_missing', 'index_anchor_missing', 'srudb_present')) { if (-not (Test-SioBool $S[$k])) { & $bad 'SRE_IO_SUMMARY_VALUE' } }
    $m = $S['manifest_copy_status_self_reported']; if (($null -ne $m) -and -not (Test-SioEnum $m $script:CopyStatuses)) { & $bad 'SRE_IO_SUMMARY_VALUE' }
    foreach ($k in @('manifest_case_link_mismatch_self_reported', 'unattributed_present')) { if (-not (Test-SioBoolOrNull $S[$k])) { & $bad 'SRE_IO_SUMMARY_VALUE' } }
    foreach ($k in @('rows_read', 'rows_unreadable', 'unresolved_idmap_rows', 'unresolved_app_ids', 'unresolved_user_ids', 'missing_record_stretches', 'targets_total', 'targets_complete', 'anomaly_undeterminable')) {
        if (-not (Test-SioInt $S[$k] 0 $script:I32)) { & $bad 'SRE_IO_SUMMARY_VALUE' }
    }
    foreach ($k in @('unattributed_rows_in_focus', 'unattributed_app_ids_in_focus', 'missing_record_stretches_in_focus', 'missing_record_minutes_in_focus', 'ese_rows_unreadable')) {
        if (-not (Test-SioInt $S[$k] -1 $script:I32)) { & $bad 'SRE_IO_SUMMARY_VALUE' }
    }
    $idr = $S['id_resolution']
    if (-not (Test-SioKeySet $idr $script:IdResKeys)) { & $bad 'SRE_IO_SUMMARY_VALUE' }
    else { foreach ($k in $script:IdResKeys) { if (-not (Test-SioInt $idr[$k] -1 $script:I32)) { & $bad 'SRE_IO_SUMMARY_VALUE' } } }
    foreach ($pair in @(@('v_counts', $script:VKeys), @('t_counts', $script:TKeys), @('r_counts', $script:RKeys))) {
        $o = $S[$pair[0]]
        if (-not (Test-SioKeySet $o $pair[1])) { & $bad 'SRE_IO_SUMMARY_VALUE' } else { foreach ($k in $pair[1]) { if (-not (Test-SioInt $o[$k] 0 $script:I32)) { & $bad 'SRE_IO_SUMMARY_VALUE' } } }
    }
    if (-not (($S['p4_04_produced'] -is [bool]) -and ($S['p4_04_produced'] -eq $false))) { & $bad 'SRE_IO_SUMMARY_VALUE' }
    if ($ok -and ($S['rows_read'] -gt $script:MaxRows)) { & $bad 'SRE_IO_CSV_TOO_MANY_ROWS' }
    if ($ok) {
        # SRE-6 (shared contract sec. 6 / 10): the ORIGINAL ESE state against the recovery status and the parse status.
        # v1: clean <-> not_required; dirty <-> recovered | failed | not_attempted; unknown / unreadable_header <-> not_applicable.
        # Any version: a readable parse (parsed / partially_parsed) only with clean (+ not_required) or, v1 only, dirty + recovered.
        # (eaa9bbe accepted dirty / unknown / unreadable_header + parsed: the fixed Parser never wrote it, a recovering one could.)
        $es = $S['ese_state']; $readable = (@('parsed', 'partially_parsed') -ccontains $S['parse_status'])
        if ($v1) {
            $rs = $S['recovery_status']
            $allowed = $(switch -CaseSensitive ($es) { 'clean' { @('not_required') } 'dirty' { @('recovered', 'failed', 'not_attempted') } default { @('not_applicable') } })
            if ($allowed -cnotcontains $rs) { & $bad 'SRE_IO_SUMMARY_VALUE' }
            elseif ($readable -and -not (($es -ceq 'clean') -or (($es -ceq 'dirty') -and ($rs -ceq 'recovered')))) { & $bad 'SRE_IO_ESE_STATE_INCONSISTENT' }
        } elseif ($readable -and ($es -cne 'clean')) { & $bad 'SRE_IO_ESE_STATE_INCONSISTENT' }
    }
    return $ok
}

function Test-SioPreservedSet($P, $S, $Err) {
    $st = 'preserved_set'
    if (-not (Test-SioKeySet $P $script:SetKeys)) { Add-SioErr $Err 'SRE_IO_SET_KEYS' $st; return $false }
    foreach ($k in @('Complete', 'IncompleteIndexMissing', 'IndexAnchorMissing', 'SrudbPresent')) { if (-not (Test-SioBool $P[$k])) { Add-SioErr $Err 'SRE_IO_SET_VALUE' $st; return $false } }
    $rs = $P['Reasons']
    if (-not (Test-SioList $rs)) { Add-SioErr $Err 'SRE_IO_SET_VALUE' $st; return $false }
    foreach ($x in $rs) { if (-not (Test-SioEnum $x $script:SetReasons)) { Add-SioErr $Err 'SRE_IO_SET_REASON_UNKNOWN' $st; return $false } }
    if ($P['Complete'] -ne ($rs.Count -eq 0)) { Add-SioErr $Err 'SRE_IO_SET_VALUE' $st; return $false }
    # the summary is derived from the same set object by SRUM A: every shared field must agree
    $mcs = $P['ManifestCopyStatus']; if (-not (Test-SioEnum $mcs $script:CopyStatuses)) { $mcs = $null }
    $agree = ($P['Complete'] -eq $S['preserved_set_complete']) -and ($P['IncompleteIndexMissing'] -eq $S['incomplete_index_missing']) -and
    ($P['IndexAnchorMissing'] -eq $S['index_anchor_missing']) -and ($P['SrudbPresent'] -eq $S['srudb_present']) -and ([string]$mcs -ceq [string]$S['manifest_copy_status_self_reported'])
    if (-not $agree) { Add-SioErr $Err 'SRE_IO_SET_SUMMARY_MISMATCH' $st; return $false }
    return $true
}

function Test-SioDiagnostics($D, $S, $Err) {
    $st = 'diagnostics'
    if (-not (Test-SioKeySet $D $script:DiagKeys)) { Add-SioErr $Err 'SRE_IO_DIAG_KEYS' $st; return $false }
    if (($D['parse_status'] -cne $S['parse_status']) -or ($D['ese_state'] -cne $S['ese_state']) -or -not ($D['parse_status'] -is [string]) -or -not ($D['ese_state'] -is [string])) { Add-SioErr $Err 'SRE_IO_DIAG_SUMMARY_MISMATCH' $st; return $false }
    $jet = $D['jet']
    if (-not (Test-SioList $jet) -or ($jet.Count -gt $script:MaxJetEntries)) { Add-SioErr $Err 'SRE_IO_DIAG_VALUE' $st; return $false }
    foreach ($x in $jet) { if (-not (($x -is [string]) -and ($x.Length -le 256))) { Add-SioErr $Err 'SRE_IO_DIAG_VALUE' $st; return $false } }
    $cd = $D['focus_coverage_detail']
    if (($null -ne $cd) -and -not (Test-SioKeySet $cd $script:CovDetailKeys)) { Add-SioErr $Err 'SRE_IO_DIAG_VALUE' $st; return $false }
    $lw = $D['source_last_write_reference']
    if (-not (Test-SioKeySet $lw $script:LwRefKeys)) { Add-SioErr $Err 'SRE_IO_DIAG_VALUE' $st; return $false }
    # a1b21df never confirms the UTC reading and never knows the acquisition time: anything else is outside the contract
    if (-not (($lw['utc_reading_confirmed'] -is [bool]) -and ($lw['utc_reading_confirmed'] -eq $false) -and ($null -eq $lw['acquisition_time_utc']))) { Add-SioErr $Err 'SRE_IO_DIAG_VALUE' $st; return $false }
    return $true
}

function Test-SioUnattributed($U, $S, $Err) {
    $st = 'unattributed'
    if (-not (Test-SioKeySet $U $script:UnattrKeys)) { Add-SioErr $Err 'SRE_IO_UNATTR_KEYS' $st; return $false }
    if (-not (Test-SioBool $U['known']) -or -not (Test-SioBoolOrNull $U['all_rows_read'])) { Add-SioErr $Err 'SRE_IO_UNATTR_VALUE' $st; return $false }
    foreach ($k in @('whole_table', 'focus_window')) {
        $o = $U[$k]
        if ($null -eq $o) { continue }
        if (-not (Test-SioKeySet $o $script:UnattrScopeKeys)) { Add-SioErr $Err 'SRE_IO_UNATTR_VALUE' $st; return $false }
        foreach ($n in @('Records', 'AppIds', 'BytesSent', 'BytesRecvd')) { if (-not (Test-SioInt $o[$n] 0 $script:I64)) { Add-SioErr $Err 'SRE_IO_UNATTR_VALUE' $st; return $false } }
        $rr = $o['AppIdReasons']
        if (-not (Test-SioKeySet $rr $script:UnattrReasonKeys)) { Add-SioErr $Err 'SRE_IO_UNATTR_VALUE' $st; return $false }
        foreach ($n in $script:UnattrReasonKeys) { if (-not (Test-SioInt $rr[$n] 0 $script:I32)) { Add-SioErr $Err 'SRE_IO_UNATTR_VALUE' $st; return $false } }
    }
    $readable = (@('parsed', 'partially_parsed') -ccontains $S['parse_status'])
    $allRead = ($S['rows_unreadable'] -eq 0) -and ($S['ese_rows_unreadable'] -eq 0)
    # SRUM A: known only when the usage table was read; all_rows_read = no unreadable / ESE-dropped row
    if ($U['known'] -ne $readable) { Add-SioErr $Err 'SRE_IO_UNATTR_SUMMARY_MISMATCH' $st; return $false }
    if ($readable) { if ((-not ($U['all_rows_read'] -is [bool])) -or ($U['all_rows_read'] -ne $allRead) -or ($null -eq $U['whole_table'])) { Add-SioErr $Err 'SRE_IO_UNATTR_SUMMARY_MISMATCH' $st; return $false } }
    elseif (($null -ne $U['whole_table']) -or ($null -ne $U['all_rows_read'])) { Add-SioErr $Err 'SRE_IO_UNATTR_SUMMARY_MISMATCH' $st; return $false }
    return $true
}

function Read-SioUsageCsv([string]$Dir, $Err, $Files) {
    # srum_usage.csv -> @{ Rows (bundle rows); Model (interval model); Counts } or $null
    $st = 'csv'
    $f = Read-SioFile $Dir 'srum_usage.csv' $script:MaxCsvBytes $st $Err
    if ($f.State -ceq 'missing') { Add-SioErr $Err 'SRE_IO_CSV_MISSING' $st; return $null }     # missing is NOT an empty table
    if ($f.State -cne 'ok') { return $null }
    $Files.Add([pscustomobject][ordered]@{ name = 'srum_usage.csv'; bytes = $f.Bytes.Length; sha256 = $f.Sha256 })
    $t = ConvertFrom-SioUtf8 $f.Bytes $true
    if ($null -eq $t) { Add-SioErr $Err 'SRE_IO_CSV_ENCODING' $st; return $null }
    $p = ConvertFrom-SioCsv $t
    if (-not $p.Ok) { Add-SioErr $Err $p.Code $st; return $null }
    $recs = $p.Records
    $h = $recs[0]
    $hs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $dup = $false; foreach ($x in $h) { if (-not $hs.Add($x)) { $dup = $true } }
    if ($dup) { Add-SioErr $Err 'SRE_IO_CSV_COLUMN_DUPLICATE' $st; return $null }
    foreach ($c in $script:CsvColumns) { if (-not $hs.Contains($c)) { Add-SioErr $Err 'SRE_IO_CSV_COLUMN_MISSING' $st; return $null } }
    if (($h -join ',') -cne ($script:CsvColumns -join ',')) { Add-SioErr $Err 'SRE_IO_CSV_HEADER' $st; return $null }   # extra or reordered column
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $sty = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    $rows = [System.Collections.Generic.List[object]]::new()
    $startByEnd = [System.Collections.Generic.Dictionary[long, long]]::new()
    $c = @{ unres = 0; unattrRows = 0; unattrSent = [long]0; unattrRecv = [long]0; overflow = $false }
    $uApp = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $uUser = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $targets = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $e0 = $Err.total; $interval = $true
    for ($r = 1; $r -lt $recs.Count; $r++) {
        $v = $recs[$r]; $i = $r - 1
        if ($v.Length -ne 8) { Add-SioErr $Err 'SRE_IO_CSV_FIELD_COUNT' $st $i; continue }
        $okRow = $true
        $d1 = [DateTime]::MinValue; $d2 = [DateTime]::MinValue
        if (($v[0] -cnotmatch $script:CsvTimePattern) -or ($v[1] -cnotmatch $script:CsvTimePattern) -or
            (-not [DateTime]::TryParseExact($v[0], $script:CsvTimeFormat, $inv, $sty, [ref]$d1)) -or (-not [DateTime]::TryParseExact($v[1], $script:CsvTimeFormat, $inv, $sty, [ref]$d2)) -or ($d1 -ge $d2)) {
            Add-SioErr $Err 'SRE_IO_CSV_TIME_INVALID' $st $i; $okRow = $false
        }
        if ($v[2].Length -gt $script:MaxAppChars) { Add-SioErr $Err 'SRE_IO_CSV_VALUE_TOO_LONG' $st $i; $okRow = $false }
        $n1 = [long]0; $n2 = [long]0
        if (($v[3] -cnotmatch $script:IdPattern) -or ($v[5] -cnotmatch $script:IdPattern) -or
            (-not [long]::TryParse($v[3], [System.Globalization.NumberStyles]::AllowLeadingSign, $inv, [ref]$n1)) -or (-not [long]::TryParse($v[5], [System.Globalization.NumberStyles]::AllowLeadingSign, $inv, [ref]$n2))) {
            Add-SioErr $Err 'SRE_IO_CSV_ID_INVALID' $st $i; $okRow = $false
        }
        if (($v[4].Length -gt 0) -and (($v[4].Length -gt $script:MaxSidChars) -or ($v[4] -cnotmatch $script:SidPattern))) { Add-SioErr $Err 'SRE_IO_CSV_SID_INVALID' $st $i; $okRow = $false }
        $b1 = [long]0; $b2 = [long]0
        if (($v[6] -cnotmatch $script:BytesPattern) -or ($v[7] -cnotmatch $script:BytesPattern) -or
            (-not [long]::TryParse($v[6], [System.Globalization.NumberStyles]::None, $inv, [ref]$b1)) -or (-not [long]::TryParse($v[7], [System.Globalization.NumberStyles]::None, $inv, [ref]$b2))) {
            Add-SioErr $Err 'SRE_IO_CSV_BYTES_INVALID' $st $i; $okRow = $false
        }
        if (-not $okRow) { continue }
        # one start per end (SRUM A gives every row of one TimeStamp the same interval)
        $et = $d2.Ticks; $s0 = [long]0
        if ($startByEnd.TryGetValue($et, [ref]$s0)) { if ($s0 -ne $d1.Ticks) { $interval = $false } } else { $startByEnd[$et] = $d1.Ticks }
        $app = $v[2]; $sid = $v[4]
        if (($app.Length -eq 0) -or ($sid.Length -eq 0)) { $c.unres++ }
        if ($app.Length -eq 0) {
            [void]$uApp.Add($v[3]); $c.unattrRows++
            try { $c.unattrSent = [long]([decimal]$c.unattrSent + $b1); $c.unattrRecv = [long]([decimal]$c.unattrRecv + $b2) } catch { $c.overflow = $true }
        } else { [void]$targets.Add($app.ToLowerInvariant()) }                                 # SRUM A per-target key
        if ($sid.Length -eq 0) { [void]$uUser.Add($v[5]) }
        $rows.Add(@{ interval_start_utc = $v[0]; interval_end_utc = $v[1]; app = $app; user_sid = $sid; bytes_sent = $v[6]; bytes_recvd = $v[7] })
    }
    if ($Err.total -gt $e0) { return $null }
    if (-not $interval) { Add-SioErr $Err 'SRE_IO_CSV_INTERVAL_INCONSISTENT' $st; return $null }
    $model = Get-SioIntervalModel $startByEnd
    if ($null -eq $model) { Add-SioErr $Err 'SRE_IO_CSV_INTERVAL_INCONSISTENT' $st; return $null }
    return @{
        Rows = $rows; Model = $model
        Counts = @{ Rows = $rows.Count; Unresolved = $c.unres; UnresolvedApps = $uApp.Count; UnresolvedUsers = $uUser.Count; Targets = $targets.Count; TargetSet = $targets
            UnattrRows = $c.unattrRows; UnattrSent = $c.unattrSent; UnattrRecv = $c.unattrRecv; Overflow = $c.overflow }
    }
}

function Get-SioIntervalModel($StartByEnd) {
    # Re-derives SRUM A's interval rule (Get-SraIntervals) from the CSV starts and checks it: one tolerance T (whole
    # minutes, 1..1440) such that the first distinct end starts at end - T and every next one at the previous end
    # (distance <= T) or at end - T (a gap). $null when the CSV intervals do not follow that rule.
    $ends = [long[]]@($StartByEnd.Keys); [Array]::Sort($ends)
    if ($ends.Length -eq 0) { return @{ Count = 0; ToleranceTicks = $null; Oldest = $null; Newest = $null; Gaps = @() } }
    $m = [long]600000000
    $tol = $ends[0] - $StartByEnd[$ends[0]]
    if (($tol -lt $m) -or ($tol -gt (1440 * $m)) -or (($tol % $m) -ne 0)) { return $null }
    $gaps = [System.Collections.Generic.List[object]]::new()
    for ($i = 1; $i -lt $ends.Length; $i++) {
        $d = $ends[$i] - $ends[$i - 1]
        if ($d -le $tol) { $want = $ends[$i - 1] } else { $want = $ends[$i] - $tol; $gaps.Add(@{ S = $ends[$i - 1]; E = $want }) }
        if ($StartByEnd[$ends[$i]] -ne $want) { return $null }
    }
    return @{ Count = $ends.Length; ToleranceTicks = $tol; Oldest = ($ends[0] - $tol); Newest = $ends[$ends.Length - 1]; Gaps = @($gaps.ToArray()) }
}

function Get-SioCoverage($Model, [long]$Fs, [long]$Fe) {
    # The SRE focus window against the CSV intervals, same meaning as SRUM A Get-SraCoverage: outside_retention (focus
    # starts before the oldest estimated start), gap_in_records (a gap overlaps, or the focus ends after the newest
    # record), else covered. Minutes are rounded up. No record at all = outside_retention (SRUM A rule).
    $m = [long]600000000
    $up = { param([long]$t) if ($t -le 0) { return 0 }; $q = [long](($t - ($t % $m)) / $m); if (($t % $m) -ne 0) { $q++ }; if ($q -gt [int]::MaxValue) { $q = [int]::MaxValue }; return [int]$q }
    if ($Model.Count -eq 0) { return @{ Status = 'outside_retention'; Before = (& $up ($Fe - $Fs)); Stretches = 0; After = 0 } }
    $before = (& $up ([Math]::Min($Model.Oldest, $Fe) - $Fs))
    $str = 0; foreach ($g in $Model.Gaps) { if (($g.S -lt $Fe) -and ($g.E -gt $Fs)) { $str++ } }
    $after = (& $up ($Fe - [Math]::Max($Model.Newest, $Fs)))
    $status = 'covered'
    if ($before -gt 0) { $status = 'outside_retention' } elseif (($str -gt 0) -or ($after -gt 0)) { $status = 'gap_in_records' }
    return @{ Status = $status; Before = $before; Stretches = $str; After = $after }
}

function Read-SioSrumA([string]$Folder, $Err, $Files, $Obs = $null) {
    $dir = Resolve-SioFolder $Folder 'analysis_folder' $Err
    if ($null -eq $dir) { return $null }
    # SRE-4 (CR-1 sec. 10.1 / 10.2): the record by its fixed name FIRST. Missing = 'absent' (never "legacy" by itself);
    # unreadable / unsafe = the call fails (state cannot be checked safely); invalid = SRE_IO_CR1_RECORD_INVALID and the
    # call fails (no fallback to the old contract, no further file is read).
    # SRE-5 (L-07 contract v1 sec. 4 / 8 / 9 / 14): the L4 completion record srum_l4_completion.json by its fixed name only
    # (the .partial- name is never read; final + partial together = inconsistent). Read here (before the outputs), checked
    # after the outputs (Test-SioL07Record + the actual CR-1 record). Before the names are probed: the folder chain again
    # and, on a Removable drive, the volume identity.
    if ($Err.halt) { return $null }
    if ($script:SioRemovable.ContainsKey($dir.Substring(0, 2))) { $vs = Test-SioVolumeStill $dir.Substring(0, 2); if ($null -ne $vs) { Add-SioErr $Err $vs 'l07_record'; return $null } }   # (F03: volume first)
    if ((Test-SioDirChain $dir) -cne 'ok') { Add-SioErr $Err 'SRE_IO_PATH_NOT_PLAIN' 'l07_record'; return $null }
    $l7fa = Get-SioAttr ([System.IO.Path]::Combine($dir, $script:L07Name)); $l7pa = Get-SioAttr ([System.IO.Path]::Combine($dir, $script:L07PartialName))
    if (-not ((($l7fa -is [int]) -or ($l7fa -ceq 'absent')) -and (($l7pa -is [int]) -or ($l7pa -ceq 'absent')))) { Add-SioErr $Err 'SRE_IO_FILE_UNREADABLE' 'l07_record'; return $null }
    # SRE5-R3 (R03): the .partial- record is never read, but it must be a plain file (same rule as Read-SioFile): a directory,
    # device, reparse point, offline / recall / pinned / unpinned item is a safety stop before CR-1 or any output is touched
    if (($l7pa -is [int]) -and (($l7pa -band $script:FileBadAttr) -ne 0)) { Add-SioErr $Err 'SRE_IO_FILE_ATTRIBUTES' 'l07_record'; return $null }
    if (($l7fa -is [int]) -and ($l7pa -is [int])) { Add-SioErr $Err 'SRE_IO_L07_RECORD_INCONSISTENT' 'l07_record'; return $null }
    $l7 = @{ State = 'absent'; Bytes = $null; Sha = $null }; if ($l7pa -is [int]) { $l7.State = 'partial_only' }
    if ($l7fa -is [int]) {
        $l7f = Read-SioFile $dir $script:L07Name $script:MaxL07Bytes 'l07_record' $Err
        if ($l7f.State -cne 'ok') {
            if ($l7f.State -ceq 'missing') { Add-SioErr $Err 'SRE_IO_FILE_CHANGED' 'l07_record' }
            # R2 (contract L1): a record over 8 KiB is an invalid record (contract sec. 4), not an ordinary I/O failure
            if (@($Err.list | Where-Object { ($_.code -ceq 'SRE_IO_FILE_TOO_LARGE') -and ($_.stage -ceq 'l07_record') }).Count -gt 0) { Add-SioErr $Err 'SRE_IO_L07_RECORD_INVALID' 'l07_record' }
            return $null
        }
        $Files.Add([pscustomobject][ordered]@{ name = $script:L07Name; bytes = $l7f.Bytes.Length; sha256 = $l7f.Sha256 })
        $l7 = @{ State = 'present'; Bytes = $l7f.Bytes; Sha = $l7f.Sha256 }
    }
    # SRE-5 (F01): strict check of the record, comparison with the Launcher observation of THIS run and the recorded-failure
    # stop happen HERE, before the CR-1 record and the six outputs are read (a failure record is recognised even when they
    # are missing). The bytes checked are the bytes hashed. $Obs = @{ Hash; Exit } only for an observed run.
    $L = $null
    if ($l7.State -ceq 'present') {
        $lt = ConvertFrom-SioUtf8 $l7.Bytes $false; $lj = $null; if ($null -ne $lt) { $lj = ConvertFrom-SioJson $lt }
        if (($null -eq $lj) -or (-not $lj.Ok) -or (-not (Test-SioNoCaseDupKeys $lj.Value)) -or ($null -ne (Test-SioL07Record $lj.Value))) { Add-SioErr $Err 'SRE_IO_L07_RECORD_INVALID' 'l07_record'; return $null }
        $L = $lj.Value
    }
    if ($null -ne $Obs) {
        if (($null -eq $L) -or ([string]$l7.Sha -cne [string]$Obs.Hash) -or ([long]$L['planned_exit_code'] -ne [long]$Obs.Exit)) { Add-SioErr $Err 'SRE_IO_L07_OBSERVATION_MISMATCH' 'l07_record'; return $null }
    }
    if (($null -ne $L) -and (@('parser_failed_output_left', 'parser_result_untrusted') -ccontains $L['parser']['status'])) { Add-SioErr $Err 'SRE_IO_L07_PARSER_FAILED_RECORDED' 'l07_record'; return $null }
    $rec = $null
    $rf = Read-SioFile $dir $script:Cr1RecordName $script:MaxCr1RecordBytes 'cr1_record' $Err
    if ($rf.State -ceq 'error') { return $null }
    if ($rf.State -ceq 'ok') {
        $Files.Add([pscustomobject][ordered]@{ name = $script:Cr1RecordName; bytes = $rf.Bytes.Length; sha256 = $rf.Sha256 })
        $rt = ConvertFrom-SioUtf8 $rf.Bytes $false; $rj = $null; if ($null -ne $rt) { $rj = ConvertFrom-SioJson $rt }
        if (($null -eq $rj) -or (-not $rj.Ok) -or ($null -ne (Test-SioCr1Record $rj.Value))) { Add-SioErr $Err 'SRE_IO_CR1_RECORD_INVALID' 'cr1_record'; return $null }
        $rec = $rj.Value
    }
    # R12: a safety violation stops the sequence at once (Read-SioFile also refuses every later file of the call)
    $S = Read-SioJsonFile $dir 'srum_summary_shared.json' 'summary' $Err $Files; if ($Err.halt) { return $null }
    $P = Read-SioJsonFile $dir 'srum_preserved_set.json' 'preserved_set' $Err $Files; if ($Err.halt) { return $null }
    $D = Read-SioJsonFile $dir 'srum_diagnostics.json' 'diagnostics' $Err $Files; if ($Err.halt) { return $null }
    $U = Read-SioJsonFile $dir 'srum_unattributed.json' 'unattributed' $Err $Files; if ($Err.halt) { return $null }
    $csv = Read-SioUsageCsv $dir $Err $Files; if ($Err.halt) { return $null }
    $T = Read-SioJsonFile $dir 'srum_targets.json' 'targets' $Err $Files $true   # SRE-4: the sixth output (CR-1 sec. 10.3)
    if ($Err.total -gt 0) { return $null }
    if (-not (Test-SioSummary $S $Err)) { return $null }
    # SRE-6 (shared contract sec. 10): the version pairing, right after the summary check and BEFORE the comparison with the
    # completion record. v0 + v1 record / v0 + no record: as before; v1 + v2 record: the recovery contract; v1 + no record:
    # refused (a v1 Parser always writes its record); v0 + v2 or v1 + v1: refused. Never downgraded to the old route.
    $sv1 = ($S['summary_version'] -ceq $script:SummaryVersion1)
    if ($null -ne $rec) { if ($sv1 -ne ($rec['record_version'] -ceq $script:Cr1RecordVersion2)) { Add-SioErr $Err 'SRE_IO_CR1_RECORD_INCONSISTENT' 'cr1_record'; return $null } }
    elseif ($sv1) { Add-SioErr $Err 'SRE_IO_CR1_RECORD_MISSING' 'cr1_record'; return $null }
    $okP = Test-SioPreservedSet $P $S $Err; $okD = Test-SioDiagnostics $D $S $Err; $okU = Test-SioUnattributed $U $S $Err
    if (-not ($okP -and $okD -and $okU)) { return $null }
    # SRE2-R13: the CSV must be exactly the rows SRUM A counted (rows_read = readable usage rows = CSV data rows), and the
    # same-definition counts must agree. A match is consistency, NOT authenticity (the CSV is not hash-anchored).
    $cn = $csv.Counts; $st = 'summary_csv'
    $readable = (@('parsed', 'partially_parsed') -ccontains $S['parse_status'])
    if ($cn.Rows -ne $S['rows_read']) { Add-SioErr $Err 'SRE_IO_ROWS_READ_MISMATCH' $st; return $null }
    if ((-not $readable) -and ($cn.Rows -gt 0)) { Add-SioErr $Err 'SRE_IO_ROWS_WITHOUT_READABLE_DB' $st; return $null }
    $idr = $S['id_resolution']
    $stated = $idr['usage_rows_with_unresolved_id']
    if (($stated -ge 0) -and ($stated -ne $cn.Unresolved)) { Add-SioErr $Err 'SRE_IO_SUMMARY_CSV_MISMATCH' $st; return $null }
    if (($S['unresolved_app_ids'] -ne $cn.UnresolvedApps) -or ($S['unresolved_user_ids'] -ne $cn.UnresolvedUsers) -or ($S['targets_total'] -ne $cn.Targets)) { Add-SioErr $Err 'SRE_IO_SUMMARY_CSV_MISMATCH' $st; return $null }
    $w = $U['whole_table']
    if ($null -ne $w) {
        if ($cn.Overflow -or ($w['Records'] -ne $cn.UnattrRows) -or ($w['AppIds'] -ne $cn.UnresolvedApps) -or ($w['BytesSent'] -ne $cn.UnattrSent) -or ($w['BytesRecvd'] -ne $cn.UnattrRecv)) { Add-SioErr $Err 'SRE_IO_UNATTR_CSV_MISMATCH' $st; return $null }
    }
    $tv = Test-SioTargets $T $S $cn.TargetSet
    if ($tv -ceq 'value') { Add-SioErr $Err 'SRE_IO_TARGETS_VALUE' 'targets'; return $null }
    if ($tv -ceq 'summary') { Add-SioErr $Err 'SRE_IO_TARGETS_SUMMARY_MISMATCH' 'targets'; return $null }
    if ($tv -ceq 'csv') { Add-SioErr $Err 'SRE_IO_TARGETS_CSV_MISMATCH' 'targets'; return $null }
    if ($null -ne $rec) {
        # CR-1 sec. 10.3: each of the six outputs = the bytes read here (length, then SHA-256); sec. 10.4: record vs contents
        $oc = Test-SioCr1Outputs $rec $Files
        if ($oc -ceq 'bytes_mismatch') { Add-SioErr $Err 'SRE_IO_CR1_OUTPUT_BYTES_MISMATCH' 'cr1_outputs'; return $null }
        if ($oc -cne 'ok') { Add-SioErr $Err 'SRE_IO_CR1_OUTPUT_HASH_MISMATCH' 'cr1_outputs'; return $null }
        if ($null -ne (Test-SioCr1Content $rec $S $P)) { Add-SioErr $Err 'SRE_IO_CR1_RECORD_INCONSISTENT' 'cr1_record'; return $null }
    }
    # SRE-5 (L-07 sec. 8 / 9 / 14.4): record-only reader states. An invalid record, a mismatch with the actual CR-1 record or
    # the outputs, and a recorded Parser failure (with or without CR-1) all stop the call: never evaluated as normal output.
    $l7Out = @{ State = $l7.State; RunState = 'unconfirmed'; Rec = $null; Sha = $null; Observed = ($null -ne $Obs) }
    if ($null -ne $L) {
        $ps = $L['parser']['status']
        # completed: CR-1 present and equal to the actual record (SHA-256 of the bytes read, run_id), index_binding match AND
        # the actual CR-1 preserved_set_binding.index_sha256 = import.index_sha256 (the 'match' claim alone is not enough);
        # the Parser facts equal the outputs (parse_status, preserved_set_complete)
        $c1 = $L['cr1']; $okM = ($null -ne $rec) -and ($c1['state'] -ceq 'present') -and ($c1['index_binding'] -ceq 'match') -and ($c1['record_sha256'] -ceq $rf.Sha256) -and ($c1['run_id'] -ceq $rec['run_id'])
        if ($okM) { $ri = $rec['preserved_set_binding']['index_sha256']; $okM = ($null -ne $ri) -and ($null -ne $L['import']['index_sha256']) -and ($ri -ceq $L['import']['index_sha256']) }
        if ($okM) { $okM = ($L['parser']['parse_status'] -ceq $S['parse_status']) -and ($L['parser']['preserved_set_complete'] -eq $P['Complete']) }
        if (-not $okM) { Add-SioErr $Err 'SRE_IO_L07_RECORD_MISMATCH' 'l07_record'; return $null }
        $l7Out.RunState = $(if ($ps -ceq 'parser_completed') { 'recorded_completed_unobserved' } else { 'recorded_completed_work_area_left_unobserved' })
        $l7Out.Rec = $L; $l7Out.Sha = $l7.Sha
    }
    return @{ Summary = $S; Set = $P; Diag = $D; Unattr = $U; Csv = $csv; Targets = $T; Record = $rec; L07 = $l7Out }
}

# ================================================================ preserved-set external record (optional)
function Read-SioCaseRecord([string]$CaseFolder, $Err, $Files) {
    # <case>_srum_verification.txt (SRUM A L4 strict form) and <case>_srum\srum_index_sha256.txt. Guarantee: the hash
    # list file on disk now matches the external record. It does NOT re-hash SRUDB.dat and does NOT bind the analysis
    # outputs to this set (a1b21df outputs carry no index hash).
    $case = Resolve-SioFolder $CaseFolder 'case_folder' $Err
    if ($null -eq $case) { return $null }
    $parent = [System.IO.Path]::GetDirectoryName($case); $leaf = [System.IO.Path]::GetFileName($case)
    $srum = $case + '_srum'
    if ($Err.halt) { return $null }   # R12
    # R2 (security L5): on a Removable drive, a fresh volume check before the <case>_srum probe (metadata read)
    if ($script:SioRemovable.ContainsKey($case.Substring(0, 2))) { $vs = Test-SioVolumeStill $case.Substring(0, 2); if ($null -ne $vs) { Add-SioErr $Err $vs 'case_srum'; return $null } }
    $sa = Get-SioAttr $srum; $srumState = 'absent'
    if ($sa -is [int]) {
        if ((($sa -band 0x10) -eq 0) -or (($sa -band $script:DirBadAttr) -ne 0)) { Add-SioErr $Err 'SRE_IO_PATH_NOT_PLAIN' 'case_srum'; return $null }
        $srumState = 'exists'
    } elseif ($sa -cne 'absent') { Add-SioErr $Err 'SRE_IO_FILE_UNREADABLE' 'case_srum'; return $null }
    $rec = Read-SioFile $parent ($leaf + '_srum_verification.txt') $script:MaxRecordBytes 'case_record' $Err
    if ($rec.State -ceq 'error') { return $null }
    $record = 'absent'; $hex = $null
    if ($rec.State -ceq 'ok') {
        $Files.Add([pscustomobject][ordered]@{ name = 'case_srum_verification.txt'; bytes = $rec.Bytes.Length; sha256 = $rec.Sha256 })
        $t = ConvertFrom-SioUtf8 $rec.Bytes $false
        $mm = $null; if ($null -ne $t) { $mm = [regex]::Match($t, $script:RecordPattern) }
        if (($null -ne $mm) -and $mm.Success) { $record = 'present'; $hex = $mm.Groups[1].Value } else { $record = 'malformed' }
    }
    $index = 'absent'; $idxSha = $null; $fmt = $null; $rowSha = $null; $logSet = $null
    if ($srumState -ceq 'exists') {
        $ix = Read-SioFile $srum 'srum_index_sha256.txt' $script:MaxIndexBytes 'case_index' $Err
        if ($ix.State -ceq 'error') { return $null }
        if ($ix.State -ceq 'ok') {
            $index = 'present'; $idxSha = $ix.Sha256; $Files.Add([pscustomobject][ordered]@{ name = 'srum_index_sha256.txt'; bytes = $ix.Bytes.Length; sha256 = $ix.Sha256 })
            # SRE-4 (CR-1 sec. 10.6): the list's own format, from the SAME bytes that were hashed; its SRUDB.dat row
            $px = ConvertFrom-SioIndexText $ix.Bytes
            if ($px.Ok) { $fmt = 'ok'; if ($px.Entries.ContainsKey('srum_files/SRUDB.dat')) { $rowSha = $px.Entries['srum_files/SRUDB.dat'] }; $logSet = Get-SioLogSet $px.Entries } else { $fmt = 'malformed' }   # SRE-6: + the recovery input set of the same verified list
        }
    }
    $match = $null
    if ($record -ceq 'present') { $match = (($index -ceq 'present') -and ($idxSha -ceq $hex)) }   # a record without its list = mismatch
    return @{ SrumFolder = $srumState; Record = $record; Index = $index; IndexMatchesRecord = $match; IndexSha = $idxSha; IndexFormat = $fmt; SrudbRowSha = $rowSha; LogSet = $logSet }
}

# ================================================================ Assess result (in memory)
function ConvertFrom-SioAssess($A, $Err) {
    $st = 'assess'
    if (-not (Test-SioObj $A)) { Add-SioErr $Err 'SRE_IO_ASSESS_NOT_OBJECT' $st; return $null }
    if (-not (Test-SioEnum (Get-SioField $A 'schema_version') @($script:AssessOutput))) { Add-SioErr $Err 'SRE_IO_ASSESS_VERSION' $st; return $null }
    $isv = Get-SioField $A 'input_schema_version'; $ii = Get-SioField $A 'input_interpretable'; $rc = Get-SioField $A 'input_rejected_count'
    $cw = Get-SioField $A 'coverage_warning'; $gaps = Get-SioField $A 'coverage_gaps'; $fl = Get-SioField $A 'findings'
    if (-not ((Test-SioEnum $isv $script:AssessInputs) -and ($ii -is [bool]) -and (Test-SioInt $rc 0 $script:I32) -and ($cw -is [bool]))) { Add-SioErr $Err 'SRE_IO_ASSESS_VALUE' $st; return $null }
    if (-not (Test-SioList $gaps) -or ($gaps.Count -gt $script:MaxGaps)) { Add-SioErr $Err 'SRE_IO_ASSESS_VALUE' $st; return $null }
    $caseGap = $false
    foreach ($g in $gaps) {
        $gc = Get-SioField $g 'gap_code'
        if (-not (($gc -is [string]) -and ($gc -cmatch '^[A-Z0-9_]{3,64}\z'))) { Add-SioErr $Err 'SRE_IO_ASSESS_VALUE' $st; return $null }
        if ($script:CaseGapCodes -ccontains $gc) { $caseGap = $true }
    }
    if (-not (Test-SioList $fl)) { Add-SioErr $Err 'SRE_IO_ASSESS_VALUE' $st; return $null }
    if ($fl.Count -gt $script:MaxFindings) { Add-SioErr $Err 'SRE_IO_ASSESS_TOO_MANY_FINDINGS' $st; return $null }
    $out = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $fl.Count; $i++) {
        $f = $fl[$i]
        if (-not (Test-SioObj $f)) { Add-SioErr $Err 'SRE_IO_ASSESS_FINDING_NOT_OBJECT' $st $i; continue }
        # only the fields the adapter uses; values are checked (closed sets, ledger) by the adapter
        $out.Add(@{
                finding_code = (Get-SioField $f 'finding_code'); finding_status = (Get-SioField $f 'finding_status'); evidence_grade = (Get-SioField $f 'evidence_grade')
                proposition_status = (Get-SioField $f 'proposition_status'); time_basis = (Get-SioField $f 'time_basis'); observed_time_utc = (Get-SioField $f 'observed_time_utc')
                evidence_integrity = (Get-SioField $f 'evidence_integrity'); source_id = (Get-SioField $f 'source_id')
            })
    }
    if ($Err.total -gt 0) { return $null }
    # input 0.1 carries no case integrity: unknown (-> finding_match unavailable), never ok
    $ci = $null; if ($isv -ceq 'nikke-dfir-assess-input/0.2') { $ci = (-not $caseGap) }
    # R19: the object came from memory; nothing shows it is the result of an approved Core run -> source 'unverified_in_memory'
    # (the adapter caps finding_match at partial and reads its findings as unverified; the Assess result is not changed)
    return @{ Findings = $out; Facts = @{ source = 'unverified_in_memory'; result_valid = ($ii -and ($rc -eq 0)); case_integrity_ok = $ci; coverage_warning = $cw } }
}

function ConvertFrom-SreAssessResult {
    <#
      .SYNOPSIS  In-memory Assess result (nikke-dfir-assess-output/0.2; ordered dictionary of Invoke-NikkeAssess or a parsed
                 JSON object) -> the bundle parts { ok; errors; findings; assess_facts }. No file is read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowNull()]$AssessResult)
    $err = New-SioErr
    try { $a = ConvertFrom-SioAssess $AssessResult $err } catch { $a = $null; Add-SioErr $err 'SRE_IO_INTERNAL_ERROR' 'assess' }
    if ($null -eq $a) { return [pscustomobject][ordered]@{ ok = $false; errors = @($err.list.ToArray()); findings = $null; assess_facts = $null } }
    return [pscustomobject][ordered]@{ ok = $true; errors = @(); findings = $a.Findings; assess_facts = $a.Facts }
}

# ================================================================ orchestration
function Get-SioField2($O, [string]$N) { if ($O -is [System.Collections.IDictionary]) { return $O[$N] }; return $O.PSObject.Properties[$N].Value }
function Get-SioObjKeys($O) {
    if ($O -is [System.Collections.IDictionary]) { return @($O.Keys | ForEach-Object { [string]$_ }) }
    if ($O -is [System.Management.Automation.PSCustomObject]) { return @($O.PSObject.Properties | ForEach-Object { $_.Name }) }
    return $null
}
function Get-SioObservationDecision($O) {
    # SRE-5 (L-07 v1 sec. 9 / 14.5): nikke_launcher_l4_observation_v1, in-process argument of the Launcher only.
    # @{ Code; Obs } - $null / not_started -> no observation (record-only states); malformed -> SRE_IO_OBSERVATION_INVALID;
    # started but end / exit code / record hash / folder not confirmed -> SRE_IO_L07_OBSERVATION_UNCONFIRMED (no file touched);
    # fully observed -> Obs = @{ Hash; Exit } (compared with the record in Read-SioSrumA before anything else is read)
    if ($null -eq $O) { return @{ Code = $null; Obs = $null } }
    $keys = @('observation_version', 'l4_started', 'l4_exited', 'l4_exit_code', 'completion_record_sha256', 'analysis_folder_is_launcher_plan')
    $k = Get-SioObjKeys $O
    if (($null -eq $k) -or ($k.Count -ne $keys.Count)) { return @{ Code = 'SRE_IO_OBSERVATION_INVALID'; Obs = $null } }
    foreach ($x in $keys) { if ($k -cnotcontains $x) { return @{ Code = 'SRE_IO_OBSERVATION_INVALID'; Obs = $null } } }
    $st = Get-SioField2 $O 'l4_started'; $ex = Get-SioField2 $O 'l4_exited'; $ec = Get-SioField2 $O 'l4_exit_code'; $hs = Get-SioField2 $O 'completion_record_sha256'; $pl = Get-SioField2 $O 'analysis_folder_is_launcher_plan'
    $okShape = ((Get-SioField2 $O 'observation_version') -ceq 'nikke_launcher_l4_observation_v1') -and ($st -is [string]) -and (@('started', 'not_started', 'unknown') -ccontains $st) -and
        ($ex -is [string]) -and (@('exited', 'not_exited', 'unknown') -ccontains $ex) -and (($null -eq $ec) -or ($ec -is [int]) -or ($ec -is [long])) -and
        (($null -eq $hs) -or (($hs -is [string]) -and ($hs -cmatch $script:Hex64Pattern))) -and ($pl -is [bool])
    if (-not $okShape) { return @{ Code = 'SRE_IO_OBSERVATION_INVALID'; Obs = $null } }
    if ($st -ceq 'not_started') {
        if (($ex -cne 'unknown') -or ($null -ne $ec) -or ($null -ne $hs)) { return @{ Code = 'SRE_IO_OBSERVATION_INVALID'; Obs = $null } }
        return @{ Code = $null; Obs = $null }
    }
    if (($st -cne 'started') -or ($ex -cne 'exited') -or ($null -eq $ec) -or ($null -eq $hs) -or (-not $pl)) { return @{ Code = 'SRE_IO_L07_OBSERVATION_UNCONFIRMED'; Obs = $null } }
    return @{ Code = $null; Obs = @{ Hash = $hs; Exit = [long]$ec } }
}
function Get-SioSrumBDecision($B) {
    # SRE-5 (F05; SRUMB_to_SRE_handoff_note_JA): the SRUM B acquisition outcome observed by the Launcher (in-process only).
    # Exactly the 3 keys srumb_state / srumb_acquisition_status / srumb_record_protection (the acquisition folder name is not
    # taken). @{ Code; Effect; Notes; Out }. complete <-> COMPLETE, partial <-> PARTIAL; skipped = Import-only (none); any
    # other state (hold, refused, failed, unknown, ...) is not handed to a normal evaluation (SRE_IO_SRUMB_NOT_ACQUIRED).
    $none = [pscustomobject][ordered]@{ provided = $false; state = $null; acquisition_status = $null; record_protection = $null; effect = 'not_provided' }
    if ($null -eq $B) { return @{ Code = $null; Effect = 'not_provided'; Notes = @('SRUMB_NOT_PROVIDED'); Out = $none } }
    $k = Get-SioObjKeys $B; $keys = @('srumb_state', 'srumb_acquisition_status', 'srumb_record_protection')
    $bad = @{ Code = 'SRE_IO_SRUMB_INVALID'; Effect = $null; Notes = @(); Out = $null }
    # SRE5-R3: the formal contract (PM-SRE-001) - exactly these 3 keys; any other key (also srumb_acq_name) is refused. The
    # Launcher passes only these 3 values built from its own result (R2's optional 4th key was withdrawn).
    if (($null -eq $k) -or ($k.Count -ne 3)) { return $bad }; foreach ($x in $keys) { if ($k -cnotcontains $x) { return $bad } }
    $st = Get-SioField2 $B 'srumb_state'; $as = Get-SioField2 $B 'srumb_acquisition_status'; $rp = Get-SioField2 $B 'srumb_record_protection'
    $states = @('complete', 'partial', 'hold', 'cancelled', 'not_started', 'refused', 'failed', 'not_finished', 'folder_unknown', 'handoff_unknown', 'handoff_failed', 'unknown_start', 'skipped')
    if (-not (($st -is [string]) -and ($states -ccontains $st))) { return $bad }
    if (($null -ne $as) -and -not (($as -is [string]) -and (@('COMPLETE', 'PARTIAL') -ccontains $as))) { return $bad }
    if (($null -ne $rp) -and -not (($rp -is [string]) -and (@('admin_only', 'user_modifiable', 'unknown', 'not_checked') -ccontains $rp))) { return $bad }
    if ($st -ceq 'skipped') { if (($null -ne $as) -or (($null -ne $rp) -and ($rp -cne 'not_checked'))) { return $bad }; return @{ Code = $null; Effect = 'not_provided'; Notes = @('SRUMB_NOT_PROVIDED'); Out = $none } }
    if (@('complete', 'partial') -cnotcontains $st) { return @{ Code = 'SRE_IO_SRUMB_NOT_ACQUIRED'; Effect = $null; Notes = @(); Out = $null } }
    if ((($st -ceq 'complete') -and ($as -cne 'COMPLETE')) -or (($st -ceq 'partial') -and ($as -cne 'PARTIAL')) -or ($null -eq $rp)) { return $bad }
    $eff = $(if ($st -ceq 'partial') { 'partial_applied' } else { 'no_change' })
    $notes = @($(if ($st -ceq 'partial') { 'SRUMB_PARTIAL_APPLIED' } else { 'SRUMB_COMPLETE_REPORTED' })); if ($rp -cne 'admin_only') { $notes += 'SRUMB_RECORD_PROTECTION_LIMITED' }
    return @{ Code = $null; Effect = $eff; Notes = $notes; Out = [pscustomobject][ordered]@{ provided = $true; state = $st; acquisition_status = $as; record_protection = $rp; effect = $eff } }
}
function New-SioFail($Err, [string]$Mode) {
    return [pscustomobject][ordered]@{
        contract = $script:ResultContract; io_version = $script:IoVersion; privacy = 'private_local_only'; run_mode = $Mode
        ok = $false; errors = @($Err.list.ToArray()); errors_total = $Err.total; errors_truncated = ($Err.total -gt $Err.list.Count)
        route = $null; source_state = $null; integrity = $null; coverage = $null; cr1 = $null; l07 = $null; srumb = $null; recovery = $null; recovery_gate = $null; inputs = $null; notes = $null; adapter = $null; evaluation = $null   # SRE-6: no unverified recovery fact is ever passed on
    }
}
function New-SioQuery([hashtable]$P, [string]$Mode) {
    # the request of Invoke-SreSrumIo (parameter names) -> the core query; unknown keys are refused
    $known = @('AnalysisFolder', 'CaseFolder', 'FocusStartUtc', 'FocusEndUtc', 'AssessResult', 'UserReportedSameDevice', 'Route', 'Evaluate', 'Observation', 'SrumB')
    foreach ($k in @($P.Keys)) { if ($known -cnotcontains $k) { throw 'unknown request key' } }
    $v = @{ AnalysisFolder = ''; CaseFolder = ''; FocusStartUtc = ''; FocusEndUtc = ''; AssessResult = $null; UserReportedSameDevice = $false; Route = 'existing_copy'; Evaluate = $false; Observation = $null; SrumB = $null }
    foreach ($k in @($P.Keys)) { $v[$k] = $P[$k] }
    return @{ Analysis = [string]$v.AnalysisFolder; Case = [string]$v.CaseFolder; Fs = [string]$v.FocusStartUtc; Fe = [string]$v.FocusEndUtc; Assess = $v.AssessResult
        UserReported = [bool]$v.UserReportedSameDevice; Route = [string]$v.Route; Evaluate = [bool]$v.Evaluate; RunMode = $Mode; Observation = $v.Observation; SrumB = $v.SrumB }
}
function Invoke-SioTestRun([hashtable]$Request, [hashtable]$Hooks) {
    # R01, TESTS ONLY (not exported; not reachable from Invoke-SreSrumIo or from any input): sets the given test hooks, runs
    # the core and clears EVERY hook in finally (also after an exception). The result is marked run_mode
    # 'synthetic_test_hooks' so that it can never pass for an ordinary investigation result.
    $err = New-SioErr
    try {
        Clear-SioTestHooks
        foreach ($k in @($Hooks.Keys)) { if ($script:TestHookNames -cnotcontains $k) { throw 'unknown test hook' }; Set-Variable -Scope Script -Name $k -Value $Hooks[$k] }
        return (Invoke-SioCore (New-SioQuery $Request 'synthetic_test_hooks') $err)
    } catch { Add-SioErr $err 'SRE_IO_INTERNAL_ERROR' 'io'; return (New-SioFail $err 'synthetic_test_hooks') }
    finally { Clear-SioTestHooks; $script:SioVolumeLetters = $null; $script:SioVolumeId = @{}; $script:SioRemovable = @{} }
}

function Invoke-SreSrumIo {
    <#
      .SYNOPSIS  Read-only: SRUM A a1b21df outputs (+ optional case record, optional in-memory Assess result) -> adapter
                 (-> evaluator with -Evaluate). Returns the I/O result (see $script:ResultContract) in memory (nothing is saved),
                 run_mode 'normal'. Refused (SRE_IO_TEST_HOOK_ACTIVE) while a test hook is set (R01).
      .PARAMETER Route  'existing_copy' (default; a preserved SRUM set made without SRUM B). 'srum_b' is refused until its
                 handover contract is final.
    #>
    [CmdletBinding()]
    param(
        [string]$AnalysisFolder, [string]$CaseFolder, [string]$FocusStartUtc, [string]$FocusEndUtc,
        [AllowNull()]$AssessResult = $null, [bool]$UserReportedSameDevice = $false, [string]$Route = 'existing_copy', [switch]$Evaluate,
        [AllowNull()]$LauncherObservation = $null, [AllowNull()]$SrumBOutcome = $null   # SRE-5: in-process values of the Launcher only
    )
    $err = New-SioErr
    # R01: the ordinary entry never runs with a test hook set; refused before any path is touched (no partial result)
    if (Test-SioTestHookActive) { Add-SioErr $err 'SRE_IO_TEST_HOOK_ACTIVE' 'request'; return (New-SioFail $err 'normal') }
    try {
        $req = @{ AnalysisFolder = $AnalysisFolder; CaseFolder = $CaseFolder; FocusStartUtc = $FocusStartUtc; FocusEndUtc = $FocusEndUtc; AssessResult = $AssessResult
            UserReportedSameDevice = $UserReportedSameDevice; Route = $Route; Evaluate = [bool]$Evaluate; Observation = $LauncherObservation; SrumB = $SrumBOutcome }
        return (Invoke-SioCore (New-SioQuery $req 'normal') $err)
    } catch { Add-SioErr $err 'SRE_IO_INTERNAL_ERROR' 'io'; return (New-SioFail $err 'normal') }
}

function Invoke-SioCore($Q, $Err) {
    $script:SioVolumeLetters = $null   # R18: the volume list is read again for every call
    $script:SioVolumeId = @{}; $script:SioRemovable = @{}   # SRE-5: volume identities of this call
    if (Test-SioElevated) { Add-SioErr $Err 'SRE_IO_ELEVATED_REFUSED' 'request'; return (New-SioFail $Err $Q.RunMode) }
    if (-not (Test-SioModuleBinding)) { Add-SioErr $Err 'SRE_IO_MODULE_BINDING' 'request'; return (New-SioFail $Err $Q.RunMode) }   # R3 (R06)
    $fs = ConvertFrom-SioUtcZ $Q.Fs; $fe = ConvertFrom-SioUtcZ $Q.Fe
    if (($null -eq $fs) -or ($null -eq $fe) -or ($fs -ge $fe)) { Add-SioErr $Err 'SRE_IO_FOCUS_INVALID' 'request' }
    if ($Q.Route -cne 'existing_copy') {
        if ($Q.Route -ceq 'srum_b') { Add-SioErr $Err 'SRE_IO_SRUM_B_CONTRACT_PENDING' 'request' } else { Add-SioErr $Err 'SRE_IO_ROUTE_UNSUPPORTED' 'request' }
    }
    $hasA = -not [string]::IsNullOrEmpty($Q.Analysis); $hasC = -not [string]::IsNullOrEmpty($Q.Case)
    if (-not ($hasA -or $hasC)) { Add-SioErr $Err 'SRE_IO_NO_SOURCE' 'request' }
    # SRE-5: the Launcher observation of THIS run and the SRUM B acquisition outcome, checked before any file is touched
    $od = Get-SioObservationDecision $Q.Observation
    if ($od.Code) { Add-SioErr $Err $od.Code 'request' }
    # SRE5-R3 (R05): an observed run of THIS L4 is compared with the completion record of the analysis folder; without an
    # analysis folder (case-only) it cannot be compared -> never a normal evaluation (not_started stays record-only)
    if (($null -ne $od.Obs) -and (-not $hasA)) { Add-SioErr $Err 'SRE_IO_L07_OBSERVATION_UNCONFIRMED' 'request' }
    $sb = Get-SioSrumBDecision $Q.SrumB
    if ($sb.Code) { Add-SioErr $Err $sb.Code 'request' }
    if ($Err.total -gt 0) { return (New-SioFail $Err $Q.RunMode) }

    $files = [System.Collections.Generic.List[object]]::new()
    $A = $null; $C = $null; $as = $null
    if ($hasA) { $A = Read-SioSrumA $Q.Analysis $Err $files $od.Obs }
    if ($hasC -and ($Err.total -eq 0)) { $C = Read-SioCaseRecord $Q.Case $Err $files }
    if (($null -ne $Q.Assess) -and ($Err.total -eq 0)) { $as = ConvertFrom-SioAssess $Q.Assess $Err }
    if ($Err.total -gt 0) { return (New-SioFail $Err $Q.RunMode) }
    # SRE-5: after every read, each volume of this call is re-checked once more (fresh CIM); a change stops the call
    foreach ($vl in @($script:SioVolumeId.Keys)) { $vs = Test-SioVolumeStill $vl; if ($null -ne $vs) { Add-SioErr $Err $vs 'volume_final'; return (New-SioFail $Err $Q.RunMode) } }

    $notes = [System.Collections.Generic.List[string]]::new()
    $rows = [System.Collections.Generic.List[object]]::new(); $cov = $null; $covInfo = $null; $source = $null
    $cr1 = [pscustomobject][ordered]@{ producer_state = 'no_analysis_output'; record_contract = $null; outputs_check = 'not_available'; record_focus_matches_request = $null
        record_tolerance_minutes = $null; record_focus_coverage = $null; record_external_record_status = $null; record_preserved_set_complete = $null
        binding = 'not_available'; working_copy_check = 'not_available'; parser_run_state = 'unconfirmed'; utc_reading_confirmed = $false }
    $bind = @{ State = 'not_available'; Wc = 'not_available'; Ls = 'not_applicable'; Notes = @() }
    $rcvOut = $null; $gateOut = $null   # SRE-6: $null without an analysis output
    $l07o = New-SioL07Out $null
    if ($null -ne $A) {
        $S = $A.Summary; $P = $A.Set; $idr = $S['id_resolution']
        $route = 'existing_copy'
        # SRE-4 (CR-1 sec. 9 / 10.1): no trusted producer evidence exists in SRE-4 ($null): a missing record = producer unknown
        $rs = 'absent'; if ($null -ne $A.Record) { $rs = 'valid' }
        $prod = Resolve-SioProducerState $rs $null
        if ($prod -ceq 'cr1_record_missing') { Add-SioErr $Err 'SRE_IO_CR1_RECORD_MISSING' 'cr1_record'; return (New-SioFail $Err $Q.RunMode) }
        if ($prod -ceq 'producer_conflict') { Add-SioErr $Err 'SRE_IO_CR1_PRODUCER_CONFLICT' 'cr1_record'; return (New-SioFail $Err $Q.RunMode) }
        $acq = 'unknown'; if (Test-SioEnum $S['manifest_copy_status_self_reported'] $script:CopyStatuses) { $acq = $S['manifest_copy_status_self_reported'] }
        # SRE-5 (F05): SRUM B PARTIAL is never upgraded by a later Import success: the existing adapter rule for
        # acquisition_state 'partial' applies (never complete). COMPLETE changes nothing (SRUM A limits and errors stay).
        # R2 (H1): PARTIAL only DOWNGRADES a 'complete' record; it never replaces failed / interrupted / hold / unknown
        if (($sb.Effect -ceq 'partial_applied') -and ($acq -ceq 'complete')) { $acq = 'partial' }
        $integ = $null
        foreach ($x in $P['Reasons']) { if ($script:IntegrityReasons -ccontains $x) { $integ = $true } }
        $anchor = $null; if ($P['IndexAnchorMissing']) { $anchor = $false }
        if ($null -ne $C) {
            if ($C.Record -ceq 'present') { $anchor = $true } else { $anchor = $false }
            if ($false -eq $C.IndexMatchesRecord) { $integ = $true }
        }
        # SRE-4 (CR-1 sec. 7a / 10.6): integrity is confirmed (false) ONLY when SRE's own checks bind the analysed outputs to
        # the preserved set (record valid + six outputs matched + strict external record = current list = record list hash,
        # list format ok, working copy = its SRUDB.dat row). A contradiction is an integrity error. Anything else: unknown.
        $bind = Get-SioBinding $A.Record $C
        if ($bind.State -ceq 'mismatch') { $integ = $true }
        elseif (($bind.State -ceq 'confirmed') -and ($true -ne $integ)) { $integ = $false }
        # SRE-6: the Parser's own re-check of the preserved original after a recovery attempt found a difference -> an
        # integrity error (existing path: preservation 'failed', evaluator A), never only an ordinary "not evaluable"
        $rcv = $null; if (($null -ne $A.Record) -and $A.Record.ContainsKey('recovery')) { $rcv = $A.Record['recovery'] }
        if (($null -ne $rcv) -and ($rcv['preserved_source_recheck'] -ceq 'mismatch')) { $integ = $true }
        if ($null -eq $A.Record) {
            # the old behaviour: the outputs carry no hash of the set they analysed -> never confirmed (failures still count)
            $notes.Add('PRESERVATION_BINDING_NOT_AVAILABLE'); $notes.Add('CR1_RECORD_ABSENT_PRODUCER_UNKNOWN')
        } else {
            $notes.Add('CR1_RECORD_VALID_OUTPUTS_MATCHED')
            switch -CaseSensitive ($bind.State) {
                'confirmed' { $notes.Add('PRESERVATION_BINDING_CONFIRMED') }
                'mismatch' { $notes.Add('PRESERVATION_BINDING_MISMATCH') }
                default { $notes.Add('PRESERVATION_BINDING_NOT_CONFIRMED') }
            }
            foreach ($n in $bind.Notes) {
                switch -CaseSensitive ($n) {
                    'CR1_INDEX_STATE_DIFFERS' { $notes.Add('CR1_INDEX_STATE_DIFFERS') }
                    'CR1_PARSER_MATCH_NOT_CONFIRMED_BY_SRE' { $notes.Add('CR1_PARSER_MATCH_NOT_CONFIRMED_BY_SRE') }
                    'CR1_EXTERNAL_RECORD_STATE_DIFFERS' { $notes.Add('CR1_EXTERNAL_RECORD_STATE_DIFFERS') }
                }
            }
        }
        $pres = @{ route = $route; acquisition_state = $acq; set_check_complete = [bool]$P['Complete']; set_integrity_error = $integ; anchor_present = $anchor }
        $readable = (@('parsed', 'partially_parsed') -ccontains $S['parse_status'])
        # SRE-6 (shared contract sec. 8 / 9, decisions D-2 / D-7): the recovery facts (closed values, no hash) and the gate for
        # rows read from a RECOVERED working copy. They are handed to the evaluation only when ALL hold: the completion record
        # of this run is present and equal to the Launcher observation of THIS run (observation 'matched'; none / not_started
        # is not enough), the binding to the preserved set is 'confirmed' by SRE (incl. the recovery input set re-computed from
        # the list), and the preservation is complete (acquisition complete, set check complete, integrity confirmed, external
        # record present). Otherwise the rows are WITHHELD: none is passed, the DB read is passed as 'not_run' (evaluator A:
        # not evaluable; never "no traffic"), SRUM A's own parse state stays in source_state. Nothing is upgraded by a flag.
        $sv1 = ($S['summary_version'] -ceq $script:SummaryVersion1)
        $gate = 'not_applicable'; $gateWhy = [System.Collections.Generic.List[string]]::new()
        if ($sv1) {
            $rcvOut = [pscustomobject][ordered]@{ status = [string]$rcv['status']; method = [string]$rcv['method']; original_db_state = [string]$rcv['original_db_state']; recovered_db_state = $rcv['recovered_db_state']
                log_set_check = [string]$bind.Ls; preserved_source_recheck = [string]$rcv['preserved_source_recheck'] }
            if (($rcv['status'] -ceq 'recovered') -and $readable) {
                if (-not (($A.L07.State -ceq 'present') -and ($null -ne $A.L07.Rec))) { $gateWhy.Add('L07_RECORD_ABSENT') }
                if (-not ($A.L07.Observed -and ($null -ne $A.L07.Rec))) { $gateWhy.Add('OBSERVATION_NOT_MATCHED') }
                if ($bind.State -ceq 'mismatch') { $gateWhy.Add('BINDING_MISMATCH') } elseif ($bind.State -cne 'confirmed') { $gateWhy.Add('BINDING_NOT_CONFIRMED') }
                if (-not (($acq -ceq 'complete') -and ($true -eq $P['Complete']) -and ($false -eq $integ) -and ($true -eq $anchor))) { $gateWhy.Add('PRESERVATION_NOT_COMPLETE') }
                $gate = $(if ($gateWhy.Count -eq 0) { 'accepted' } else { 'withheld' })
            }
            switch -CaseSensitive ([string]$rcv['status']) {
                'recovered' { $notes.Add('SRUM_DB_RECOVERED_WORKING_COPY'); switch -CaseSensitive ([string]$bind.Ls) { 'matched' { $notes.Add('SRUM_RECOVERY_LOG_SET_MATCHED') } 'not_checked' { $notes.Add('SRUM_RECOVERY_LOG_SET_NOT_CHECKED') } } }
                'failed' { $notes.Add('SRUM_DB_RECOVERY_FAILED'); switch -CaseSensitive ([string]$bind.Ls) { 'matched' { $notes.Add('SRUM_RECOVERY_LOG_SET_MATCHED') } 'not_checked' { $notes.Add('SRUM_RECOVERY_LOG_SET_NOT_CHECKED') } } }   # H-6
                'not_attempted' { $notes.Add('SRUM_DB_RECOVERY_NOT_ATTEMPTED') }
            }
        } else {
            # Summary v0 (record v1 or no record): no recovery was recorded. 'not_recorded' is a value of THIS derived output only.
            $rcvOut = [pscustomobject][ordered]@{ status = $(if ($S['ese_state'] -ceq 'clean') { 'not_required' } else { 'not_recorded' }); method = $null; original_db_state = $null; recovered_db_state = $null
                log_set_check = $null; preserved_source_recheck = $null }
        }
        if ($S['ese_state'] -cne 'clean') { $notes.Add('SRUM_DB_ORIGINAL_NOT_CLEAN') }
        if ($gate -ceq 'withheld') { $notes.Add('SRUM_RECOVERED_ROWS_WITHHELD') }
        $gateOut = [pscustomobject][ordered]@{ decision = $gate; reasons = @($gateWhy.ToArray()) }
        $evalReadable = $readable -and ($gate -cne 'withheld')
        if ($gate -ceq 'withheld') { $db = @{ parse_status = 'not_run'; rows_unreadable = -1; ese_rows_unreadable = -1; usage_rows_with_unresolved_id = -1 } }
        else {
            $db = @{ parse_status = $S['parse_status']; rows_unreadable = [int]$S['rows_unreadable']; ese_rows_unreadable = [int]$S['ese_rows_unreadable']; usage_rows_with_unresolved_id = [int]$idr['usage_rows_with_unresolved_id'] }
            foreach ($r in $A.Csv.Rows) { $rows.Add($r) }
        }
        # SRE-4 (CR-1 sec. 10a): covered only under all five conditions (Get-SioCoverageDecision); otherwise as before
        $cd = Get-SioCoverageDecision $A.Record $A.Csv.Model $fs $fe $evalReadable $bind.State   # R1 (R02): + the binding state; SRE-6: withheld rows = not read for the evaluation
        $cov = $cd.Cov
        switch -CaseSensitive ($cd.Decision) {
            'preservation_mismatch' { $notes.Add('CR1_COVERAGE_NOT_USED_PRESERVATION_MISMATCH') }
            'no_record_covered_not_confirmed' { $notes.Add('FOCUS_COVERED_NOT_CONFIRMED') }   # no analysis conditions in the outputs (CR-1a)
            'adopted_cr1_covered' { $notes.Add('FOCUS_COVERED_CR1_CONDITIONS_MET') }
            'tolerance_mismatch' { $notes.Add('CR1_TOLERANCE_MISMATCH') }
            'tolerance_not_reconstructed' { $notes.Add('CR1_TOLERANCE_NOT_RECONSTRUCTED') }
            'contradicts_csv' { $notes.Add('CR1_COVERAGE_CONTRADICTS_CSV') }
            'focus_differs_covered_not_used' { $notes.Add('CR1_FOCUS_DIFFERS') }
            'focus_differs_derived_passed' { $notes.Add('CR1_FOCUS_DIFFERS') }
        }
        $covInfo = [pscustomobject][ordered]@{ basis = $cd.Basis; derived_tolerance_minutes = $cd.TolMin; derived_status = $cd.Derived
            passed_to_adapter = $(if ($null -eq $cov) { 'not_evaluated' } else { $cd.Derived }); cr1_decision = $cd.Decision }
        if ($null -ne $A.Record) {
            $rc = $A.Record['analysis_conditions']; $rb = $A.Record['preserved_set_binding']
            $cr1 = [pscustomobject][ordered]@{ producer_state = $prod; record_contract = [string]$A.Record['record_version']; outputs_check = 'all_six_matched'; record_focus_matches_request = $cd.FocusSame
                record_tolerance_minutes = [int]$rc['tolerance_minutes']; record_focus_coverage = [string]$rc['focus_coverage_status']; record_external_record_status = [string]$rb['external_record_status']
                record_preserved_set_complete = [bool]$rb['preserved_set_complete']; binding = $bind.State; working_copy_check = $bind.Wc; parser_run_state = $A.L07.RunState; utc_reading_confirmed = $false }
        } else {
            $cr1 = [pscustomobject][ordered]@{ producer_state = $prod; record_contract = $null; outputs_check = 'not_available'; record_focus_matches_request = $null
                record_tolerance_minutes = $null; record_focus_coverage = $null; record_external_record_status = $null; record_preserved_set_complete = $null
                binding = 'not_available'; working_copy_check = 'not_available'; parser_run_state = $A.L07.RunState; utc_reading_confirmed = $false }
        }
        # CR-1 sec. 6a / L-07 sec. 9: the run state comes only from the L4 completion record (record only: never 'observed')
        if ($A.L07.RunState -ceq 'unconfirmed') { $notes.Add('PARSER_RUN_STATE_UNCONFIRMED') }
        switch -CaseSensitive ($A.L07.State) { 'absent' { $notes.Add('L07_RECORD_ABSENT') } 'partial_only' { $notes.Add('L07_PARTIAL_RECORD_IGNORED') } 'present' { $notes.Add('L07_RECORDED_COMPLETED_UNOBSERVED') } }
        $l07o = New-SioL07Out $A.L07
        $caseFacts = @{ explicit_mismatch = $S['manifest_case_link_mismatch_self_reported']; acquisition_link = 'none'; user_reported = [bool]$Q.UserReported }
        $source = New-SioSourceState $S $A.Csv.Counts.Rows ($gate -ceq 'withheld')
        $notes.Add('SRUM_UTC_READING_UNCONFIRMED')
        # SRE-4: with a valid record the CSV bytes equal the record's hash (consistency of the outputs, not authenticity)
        if ($null -ne $A.Record) { $notes.Add('ROW_CONTENT_MATCHES_CR1_RECORD') } else { $notes.Add('ROW_CONTENT_NOT_HASH_ANCHORED') }
    } else {
        # no analysis output: only whether a preserved set exists (never "no traffic")
        if ($C.SrumFolder -ceq 'absent') { $route = 'none'; $pres = @{ route = 'none'; acquisition_state = 'unknown'; set_check_complete = $null; set_integrity_error = $null; anchor_present = $null } }
        else {
            $route = 'unknown'; $integ = $null; if ($false -eq $C.IndexMatchesRecord) { $integ = $true }
            $pres = @{ route = 'unknown'; acquisition_state = 'unknown'; set_check_complete = $null; set_integrity_error = $integ; anchor_present = ($C.Record -ceq 'present') }
        }
        $db = @{ parse_status = 'not_run'; rows_unreadable = -1; ese_rows_unreadable = -1; usage_rows_with_unresolved_id = -1 }
        $covInfo = [pscustomobject][ordered]@{ basis = 'not_available_no_analysis'; derived_tolerance_minutes = $null; derived_status = 'not_evaluated'; passed_to_adapter = 'not_evaluated'; cr1_decision = 'no_analysis' }
        $caseFacts = @{ explicit_mismatch = $null; acquisition_link = 'none'; user_reported = [bool]$Q.UserReported }
        $notes.Add('SRUM_ANALYSIS_NOT_GIVEN')
    }
    $findings = [System.Collections.ArrayList]@(); $assessFacts = $null
    if ($null -ne $as) { foreach ($f in $as.Findings) { [void]$findings.Add($f) }; $assessFacts = $as.Facts; $notes.Add('ASSESS_CASE_BINDING_NOT_AVAILABLE'); $notes.Add('ASSESS_SOURCE_UNVERIFIED') } else { $notes.Add('ASSESS_RESULT_NOT_GIVEN') }
    foreach ($x in $sb.Notes) { switch -CaseSensitive ($x) { 'SRUMB_NOT_PROVIDED' { $notes.Add('SRUMB_NOT_PROVIDED') } 'SRUMB_PARTIAL_APPLIED' { $notes.Add('SRUMB_PARTIAL_APPLIED') } 'SRUMB_COMPLETE_REPORTED' { $notes.Add('SRUMB_COMPLETE_REPORTED') } 'SRUMB_RECORD_PROTECTION_LIMITED' { $notes.Add('SRUMB_RECORD_PROTECTION_LIMITED') } } }
    $notes.Add('LAUNCHER_NAME_LIST_FIXED')   # SRE-3 CR-L: fixed list adopted; a match is name_only at most

    $bundle = [ordered]@{
        contract = $script:BundleContract
        focus = @{ start_utc = $Q.Fs; end_utc = $Q.Fe }
        srum_facts = @{ preservation = $pres; db = $db; coverage = $cov; time_basis = 'utc_unconfirmed' }   # R22: a1b21df never confirms the UTC reading (checked in Test-SioDiagnostics)
        assess_facts = $assessFacts; case_facts = $caseFacts
        usage_rows = $rows; findings = $findings
        launcher_names_source = 'fixed_list'
    }
    $ar = & $script:AdapterCmd -Bundle $bundle   # R3 (R06): the bound adapter
    if (-not $ar.ok) {
        foreach ($e in @($ar.errors)) { Add-SioErr $Err ([string]$e.code) 'adapter' ([int]$e.index) }
        if ($ar.errors_total -gt @($ar.errors).Count) { $Err.total = $Err.total + ($ar.errors_total - @($ar.errors).Count) }
        return (New-SioFail $Err $Q.RunMode)
    }
    $ev = $null
    if ($Q.Evaluate) {
        $ev = & $script:EvalCmd -InputObject $ar.input   # R3 (R06): the bound evaluator
        if (-not $ev.validation.ok) { Add-SioErr $Err 'SRE_IO_EVALUATOR_REJECTED' 'evaluator'; return (New-SioFail $Err $Q.RunMode) }
    }
    if (@($ar.diagnostics.preservation_reasons) -ccontains 'INTEGRITY_MISMATCH_CONFIRMED') { $notes.Add('PRESERVATION_INTEGRITY_FAILED') }
    # SRE-6 (fail closed): rows of a recovered copy reach an evaluation only with a COMPLETE preservation as the adapter itself
    # judged it, and withheld rows never reach one (the adapter must have seen no readable DB)
    if (($null -ne $gateOut) -and ((($gateOut.decision -ceq 'accepted') -and ($ar.input.completeness.preservation -cne 'complete')) -or (($gateOut.decision -ceq 'withheld') -and ($ar.input.completeness.db_read -cne 'not_evaluated')))) { Add-SioErr $Err 'SRE_IO_INTERNAL_ERROR' 'io'; return (New-SioFail $Err $Q.RunMode) }
    $integrity = [pscustomobject][ordered]@{
        recheck_performed = ($null -ne $C)
        external_record = $(if ($null -eq $C) { 'not_checked' } else { $C.Record })
        index_matches_record = $(if ($null -eq $C) { $null } else { $C.IndexMatchesRecord })
        binding_to_analysis = $bind.State   # SRE-4: not_available | not_checked | confirmed | not_confirmed | mismatch
        preservation = $ar.input.completeness.preservation; preservation_reasons = @($ar.diagnostics.preservation_reasons)   # R21
        guarantee = $(if ($bind.State -ceq 'confirmed') { @('analysis_outputs_bound_to_hash_list_by_sre', 'srudb_not_rehashed_by_sre', 'same_rights_rewrite_not_detected', 'source_pc_not_verified', 'parser_run_state_separate') }
            else { @('index_file_matches_external_record_now', 'srudb_not_rehashed_by_sre', 'analysis_outputs_not_bound_to_hash_list') })
    }
    return [pscustomobject][ordered]@{
        contract = $script:ResultContract; io_version = $script:IoVersion; privacy = 'private_local_only'; run_mode = $Q.RunMode
        ok = $true; errors = @(); errors_total = 0; errors_truncated = $false
        route = $route; source_state = $source; integrity = $integrity; coverage = $covInfo; cr1 = $cr1; l07 = $l07o; srumb = $sb.Out; recovery = $rcvOut; recovery_gate = $gateOut
        inputs = @($files.ToArray()); notes = @($notes.ToArray() | Select-Object -Unique)
        adapter = $ar; evaluation = $ev
    }
}

function New-SioL07Out($L) {
    # SRE-5: the L4 completion record facts kept apart (Import completeness, Parser run state, work area, result text);
    # closed values only plus the SHA-256 of the record bytes read (private; used by the product entry for the Launcher check)
    $o = [ordered]@{ record_state = 'no_analysis'; observation = 'none'; record_sha256 = $null; planned_exit_code = $null; import_status = $null; import_exit_code = $null; import_external_record = $null
        parser_status = $null; parse_status = $null; preserved_set_complete = $null; work_area = $null; result_text_state = $null }
    if ($null -ne $L) {
        $o.record_state = $L.State
        if ($L.Observed -and ($null -ne $L.Rec)) { $o.observation = 'matched' }   # compared in Read-SioSrumA before any evaluation
        if ($null -ne $L.Rec) { $r = $L.Rec; $o.record_sha256 = $L.Sha; $o.planned_exit_code = [int]$r['planned_exit_code']; $o.import_status = $r['import']['status']; $o.import_exit_code = [int]$r['import']['exit_code']
            $o.import_external_record = $r['import']['external_record']; $o.parser_status = $r['parser']['status']; $o.parse_status = $r['parser']['parse_status']
            $o.preserved_set_complete = $r['parser']['preserved_set_complete']; $o.work_area = $r['parser']['work_area']; $o.result_text_state = $r['result_text']['state'] }
    }
    return [pscustomobject]$o
}
function New-SioSourceState($S, [int]$CsvRows, [bool]$Withheld = $false) {
    # SRE2-R14: SRUM A's own parse state and its causes, kept apart from the SRE scope (SRE db_read / attribution are
    # about the usage rows only and never mean that SRUM A parsed everything). Counts and closed codes only.
    $idr = $S['id_resolution']
    $causes = [System.Collections.Generic.List[string]]::new()
    if ($S['rows_unreadable'] -gt 0) { $causes.Add('usage_rows_unreadable') }
    if ($S['ese_rows_unreadable'] -ne 0) { $causes.Add('ese_rows_dropped_or_unknown') }
    if (($S['unresolved_app_ids'] + $S['unresolved_user_ids']) -gt 0) { $causes.Add('usage_ids_unresolved') }
    if ($S['unresolved_idmap_rows'] -gt 0) { $causes.Add('idmap_rows_structural') }
    $usage = 'not_read'
    if (@('parsed', 'partially_parsed') -ccontains $S['parse_status']) { if (($S['rows_unreadable'] -eq 0) -and ($S['ese_rows_unreadable'] -eq 0)) { $usage = 'all_readable_rows' } else { $usage = 'some_rows_unreadable_or_unknown' } }
    # SRE-6: rows of a recovered copy whose acceptance conditions are not met are not used by SRE (SRUM A's state is kept above)
    if ($Withheld) { $usage = 'withheld_recovered_unconfirmed'; $CsvRows = 0 }
    return [pscustomobject][ordered]@{
        srum_a = [pscustomobject][ordered]@{
            parse_status = $S['parse_status']; ese_state = $S['ese_state']; partially_parsed_causes = @($causes.ToArray())
            rows_read = [int]$S['rows_read']; rows_unreadable = [int]$S['rows_unreadable']; ese_rows_unreadable = [int]$S['ese_rows_unreadable']
            usage_rows_with_unresolved_id = [int]$idr['usage_rows_with_unresolved_id']; unresolved_app_ids = [int]$S['unresolved_app_ids']; unresolved_user_ids = [int]$S['unresolved_user_ids']
            idmap = [pscustomobject][ordered]@{
                rows_total = [int]$idr['idmap_rows_total']; rows_resolved = [int]$idr['idmap_rows_resolved']; rows_invalid = [int]$idr['idmap_rows_invalid']
                rows_decode_failed = [int]$idr['idmap_rows_decode_failed']; rows_unknown_type = [int]$idr['idmap_rows_unknown_type']; duplicate_rows = [int]$idr['idmap_duplicate_rows']
                rows_known_unmapped = [int]$idr['idmap_rows_known_unmapped']; rows_unreferenced_known_unmapped = [int]$idr['idmap_rows_unreferenced_known_unmapped']
            }
            preserved_set_complete = [bool]$S['preserved_set_complete']; index_anchor_missing = [bool]$S['index_anchor_missing']; srudb_present = [bool]$S['srudb_present']
            manifest_copy_status_self_reported = $S['manifest_copy_status_self_reported']; manifest_case_link_mismatch_self_reported = $S['manifest_case_link_mismatch_self_reported']
            utc_reading_confirmed = $false
        }
        sre_scope = [pscustomobject][ordered]@{
            usage_rows_read = $CsvRows; usage_read = $usage
            display_rule = 'SRE_SCOPE_IS_NOT_SRUM_A_PARSE_STATUS'
        }
    }
}

# R20: ConvertFrom-SreAssessResult is internal (its result holds findings before the adapter's allowlist check)
Export-ModuleMember -Function Invoke-SreSrumIo
