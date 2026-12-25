#Requires -Version 5.1
<#
  NIKKE DFIR Sprint C0 - B0 case model -> Assess input (pure).

  Input : the INTERNAL model returned by Read-NikkeB0Case (B0Case.psm1).
  Output: @{ AssessInput = <nikke-dfir-assess-input/0.1 object>; Report = <parser report> }
  Pure: no file, registry, network, process or environment access.

  What this C0 version does (parser/docs/C0_Status_and_Roadmap.md):
    - normalizes B0 collection results to design v1.3.1 section 0.3 coverage values, using the
      SUMMARY coverage key AND collection_issues AND verified manifest entries AND runtime phases
      (the coverage key alone is not enough, see the B0 output inventory);
    - separates "collected" from "inspected": a source that was preserved but whose parser is not
      implemented is coverage_status=unsupported / coverage_reason=not_implemented, never complete;
    - implements only the checks whose input format is fixed by the collector code and whose grade
      is fixed by the design: Temp file-name patterns (P4-01/P4-02, E2) and Code Cache known entry
      names (P1-02, E2). Every other check is emitted as finding_status=indeterminate;
    - never enables X3 and never emits correlation fields.

  Output is allowlist by construction: closed enums, ledger codes, SID_ALIAS_nn / SRC_nn aliases,
  validated UTC strings and fixed codes. No path, file name, SID, user name or free text.
#>
Set-StrictMode -Version 2.0
# K2F-S1 (shadow): K2F residual stage 2 (pure). No -Force (a caller's loaded module is kept; see B0Case).
Import-Module -Name ([IO.Path]::Combine($PSScriptRoot, 'K2FResidual.psm1')) -DisableNameChecking

$script:BuilderVersion = '0.1.10-q1'
$script:ReportSchema = 'nikke-dfir-b0-parser-report/0.1'
$script:AssessInputSchema = 'nikke-dfir-assess-input/0.2'
# Input 0.2 (spec v0.2 section 3.3): the 10 collector phases, always reported in this order.
$script:CollectorPhases = @('capture_live', 'profile_index', 'registry', 'launcher_logs', 'profile_priority', 'event_logs', 'persistence_metadata', 'other_profiles', 'bulk', 'advanced')
$script:Variants = @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')
# Design v1.3.1 A03: the four reported Code Cache entry names (reproduced by Get-NikkeCodeCacheEntryName).
$script:CodeCacheKnownNames = @('dd65fa4d61079e7e_0', 'ce2fd3f1007a9fe9_0', '1416c638b3830103_0', 'fd520c7c0f65c2d7_0')
# Design v1.3.1 A07 (full naming patterns; the collector lists any name with the k2f prefix).
$script:BcredsRx = '(?i)^k2f-bcreds-[0-9]{10}-[^\\/]+\.db$'
$script:ScreenRx = '(?i)^k2f_screen_[0-9]+_[0-9]+\.(jpg|png)$'
$script:KeyscanRx = '(?i)^k2f-keyscan-[^\\/]+\.db$'
$script:UtcRx = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z$'
$script:MaxFindingsPerCheck = 1000
# Launcher roots: the collector copies at most 16 (launcher_roots_limit); the case layout and SRC_nn allow 1..99.
$script:CollectorLauncherRootLimit = 16
$script:MaxLauncherRoots = 99

$script:StatusSeverity = @{ complete = 0; not_applicable = 0; partial = 1; unsupported = 2; not_enabled = 3; expired = 3; not_collected = 3; missing = 4; permission_denied = 5; error = 6 }
$script:ReasonOrder = @('collection_unavailable', 'parser_error', 'source_changed_during_scan', 'account_not_accessible', 'limit_reached', 'source_missing', 'format_unparsed', 'not_implemented', 'none')

# collection_issues.json code -> coverage_reason. Codes not listed have no coverage effect.
$script:IssueEffect = @{
    copy_failed = 'collection_unavailable'; entry_access_failed = 'collection_unavailable'; directory_unreadable = 'collection_unavailable'
    enumeration_failed = 'collection_unavailable'; reparse_entry_skipped = 'collection_unavailable'; blocked_by_security_product = 'collection_unavailable'
    file_size_budget = 'limit_reached'; destination_space_low = 'limit_reached'; budget_skip = 'limit_reached'; depth_limit = 'limit_reached'
    missing = 'source_changed_during_scan'; source_changed_during_collection = 'source_changed_during_scan'
    temp_scan_limit = 'limit_reached'; temp_hit_limit = 'limit_reached'; temp_metadata_failed = 'collection_unavailable'; temp_directory_failed = 'collection_unavailable'
    chrome_directory_limit = 'limit_reached'; chrome_child_reparse = 'collection_unavailable'; chrome_discovery_failed = 'collection_unavailable'; chrome_reparse = 'collection_unavailable'
    chrome_application_reparse = 'collection_unavailable'; chrome_application_list_failed = 'collection_unavailable'; chrome_application_dir_limit = 'limit_reached'
    registry_read_failed = 'collection_unavailable'; source_contains_evidence_destination = 'collection_unavailable'; reparse_source = 'collection_unavailable'
    # P1-2: size and mtime unchanged and the copy hash matched, but the source could not be re-hashed after the copy:
    # its stability is not confirmed, so the source is partial (never complete).
    source_rehash_unavailable = 'source_changed_during_scan'
    # collector rc3
    copy_path_too_long = 'collection_unavailable'; copy_lost_or_changed = 'collection_unavailable'; temp_location_not_scanned = 'collection_unavailable'
}
# C2b-01: manifest entry states in which the collector DID store the file, but its copy cannot be used now. The file name and the source are known
# from the (verified) manifest, only the content is not verifiable. Entries with a malformed / contradictory record are never in this list.
$script:PresenceEntryStatus = @('FILE_MISSING', 'HASH_MISMATCH', 'LENGTH_MISMATCH', 'INDEX_UNLISTED', 'INDEX_HASH_MISMATCH', 'READ_ERROR', 'REPARSE_POINT', 'LIMIT_FILE_SIZE', 'LIMIT_TOTAL_HASH')
# P1-5: launcher discovery / root problems (scope 'launcher' / 'launcher_logs'). Each one means a launcher root may
# exist that was not collected, so the found roots never make the launcher logs complete. Matched on the code only
# (an unexpected scope blocks negatives through P1-1 anyway). launcher_root_unresolved normally comes with 0 roots
# (not_collected); listed so that a contradictory case with roots is not complete either.
$script:LauncherDiscoveryEffect = @{
    launcher_path_not_local = 'collection_unavailable'; launcher_path_missing = 'collection_unavailable'; launcher_path_unsafe = 'collection_unavailable'
    launcher_discovery_unsafe = 'collection_unavailable'; launcher_registry_unavailable = 'collection_unavailable'
    launcher_registry_location_unusable = 'collection_unavailable'; uninstall_entry_unreadable = 'collection_unavailable'
    uninstall_scan_truncated = 'limit_reached'; launcher_roots_limit = 'limit_reached'; launcher_root_unresolved = 'collection_unavailable'
}
# Manifest entry status (B0Case) -> coverage_reason when the copy cannot be used.
$script:EntryReason = @{ LIMIT_FILE_SIZE = 'limit_reached'; LIMIT_TOTAL_HASH = 'limit_reached' }

# Analysis capability of THIS parser version per source (C0). 'partial' = some checks implemented.
# S2-SAFE H01: the hsts value is kept for reference only and is never read; the effective HSTS analysis state comes from
# Get-HstsConnectionMode through Get-SourceAnalysis (on -> implemented, off / inconsistent -> not_implemented).
$script:Analysis = @{
    code_cache = 'partial'; temp = 'implemented'; leveldb = 'not_implemented'; hsts = 'not_implemented'; http_cache = 'not_implemented'
    launcher_debug = 'implemented'; launcher_tinyget = 'implemented'; hkcu_com = 'not_implemented'; chrome_artifacts = 'partial'
    chrome_remnants = 'not_implemented'; dns_cache = 'not_implemented'
}

# Check plan. State: implemented | awaiting_real_data | design_decision | not_implemented.
$script:CheckPlan = @(
    @{ Code = 'CODE_CACHE_KNOWN_NAME'; Check = 'P1-02'; Prop = 'exposure'; Source = 'code_cache'; Kind = 'code_cache'; Per = 'alias'; State = 'implemented' },
    @{ Code = 'CODE_CACHE_KEY_VERIFIED'; Check = 'P1-02'; Prop = 'exposure'; Source = 'code_cache'; Kind = 'code_cache'; Per = 'alias'; State = 'awaiting_real_data' },
    @{ Code = 'HTTP_CACHE_JS_BODY_HASH_MATCH'; Check = 'P1-01'; Prop = 'exposure'; Source = 'http_cache'; Kind = 'http_cache'; Per = 'alias'; State = 'awaiting_real_data' },
    # G-S2-ON: both HSTS candidate rows implemented together (formal connection; Get-HstsConnectionMode -> on).
    @{ Code = 'HSTS_INSIGHTJS_COM'; Check = 'P1-03'; Prop = 'exposure'; Source = 'hsts'; Kind = 'hsts'; Per = 'alias'; State = 'implemented' },
    @{ Code = 'HSTS_ANALYTICS_INSIGHTJS_COM'; Check = 'P1-03'; Prop = 'c2_contact'; Source = 'hsts'; Kind = 'hsts'; Per = 'alias'; State = 'implemented' },
    @{ Code = 'DNS_CACHE_IOC_DOMAIN'; Check = 'P1-03'; Prop = 'exposure'; Source = 'dns_cache'; Kind = 'dns'; Per = 'machine'; State = 'not_implemented' },
    # P2 (design A01/A02, formats checked on one preserved real case): grades are the ledger maxima; Assess caps again.
    @{ Code = 'K2F_CHAN_REGISTERED'; Check = 'P2-02'; Prop = 'agent_execution'; Source = 'launcher_debug'; Kind = 'launcher_log'; Per = 'root'; State = 'implemented'; Grade = 'E4'; PStatus = 'observed'; Exec = 'initialization_observed' },
    @{ Code = 'AGENT_STARTED_SAME_SESSION'; Check = 'P2-02'; Prop = 'agent_execution'; Source = 'launcher_debug'; Kind = 'launcher_log'; Per = 'root'; State = 'implemented'; Grade = 'E4'; PStatus = 'observed'; Exec = 'agent_started_observed' },
    @{ Code = 'STARTUP_FAILED_EIO_SAME_SESSION'; Check = 'P2-02'; Prop = 'agent_execution'; Source = 'launcher_debug'; Kind = 'launcher_log'; Per = 'root'; State = 'implemented'; Grade = 'E4'; PStatus = 'observed'; Exec = 'started_failed_reported' },
    @{ Code = 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS'; Check = 'P2-01'; Prop = 'payload_download'; Source = 'launcher_tinyget'; Kind = 'launcher_log'; Per = 'root'; State = 'implemented'; Grade = 'E3'; PStatus = 'probable' },
    @{ Code = 'TINYGET_BUNDLE_REQUEST_ONLY'; Check = 'P2-01'; Prop = 'payload_download'; Source = 'launcher_tinyget'; Kind = 'launcher_log'; Per = 'root'; State = 'implemented'; Grade = 'E2'; PStatus = 'suspected' },
    @{ Code = 'PAYLOAD_KNOWN_HASH'; Check = 'P2-04'; Prop = 'payload_download'; Source = 'launcher_tinyget'; Kind = 'launcher_log'; Per = 'root'; State = 'not_implemented' },
    @{ Code = 'K2F_AGENT_STATE_KEY_VALID'; Check = 'P2-03'; Prop = 'agent_stage_reached'; Source = 'leveldb'; Kind = 'leveldb'; Per = 'alias'; State = 'awaiting_real_data' },
    @{ Code = 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; Check = 'P3-01'; Prop = 'persistence_install'; Source = 'hkcu_com'; Kind = 'registry'; Per = 'alias'; State = 'awaiting_real_data' },
    @{ Code = 'COM_CLSID_DEFAULT_EMPTY'; Check = 'P3-03'; Prop = 'cleanup'; Source = 'hkcu_com'; Kind = 'registry'; Per = 'alias'; State = 'awaiting_real_data' },
    # D-04 (approved 2026-11-08): DLL alone = E2. E3 needs the COM correspondence + attack-specific structure/provenance
    # and real-data validation, so it is NOT implemented. COM registration alone (E2) needs the real value format.
    @{ Code = 'PEH_64HEX_DLL_PRESENT'; Check = 'P3-02'; Prop = 'persistence_install'; Source = 'chrome_artifacts'; Kind = 'filesystem'; Per = 'alias'; State = 'implemented'; Detail = 'dll_present' },
    @{ Code = 'DLL_OLD_REMNANT'; Check = 'P3-03'; Prop = 'cleanup'; Source = 'chrome_remnants'; Kind = 'filesystem'; Per = 'machine'; State = 'not_implemented' },
    @{ Code = 'K2F_BCREDS_NAME_IN_TARGET_TEMP'; Check = 'P4-01'; Prop = 'collection'; Source = 'temp'; Kind = 'filesystem'; Per = 'alias'; State = 'implemented' },
    @{ Code = 'K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP'; Check = 'P4-02'; Prop = 'collection'; Source = 'temp'; Kind = 'filesystem'; Per = 'alias'; State = 'implemented' }
)

# ---------------------------------------------------------------- coverage helpers
function New-Cov { param([string]$S, [string]$R) return @{ Status = $S; Reason = $R } }

function Select-WorstReason {
    param($Reasons)
    foreach ($r in $script:ReasonOrder) { if (@($Reasons) -ccontains $r) { return $r } }
    return 'none'
}

function Merge-Cov {
    <# Worst status wins; among records with that status the most severe reason. #>
    param($List)
    $items = @($List)
    if ($items.Count -eq 0) { return (New-Cov 'not_collected' 'collection_unavailable') }
    $worst = $items[0].Status
    foreach ($c in $items) { if ($script:StatusSeverity[$c.Status] -gt $script:StatusSeverity[$worst]) { $worst = $c.Status } }
    $reasons = @($items | Where-Object { $_.Status -ceq $worst } | ForEach-Object { $_.Reason })
    return (New-Cov $worst (Select-WorstReason $reasons))
}

function Join-Analysis {
    <# Collected AND inspected. A complete collection is still not a complete inspection. #>
    param($Cov, [string]$Analysis)
    if ($Cov.Status -cne 'complete') { return $Cov }
    switch -CaseSensitive ($Analysis) {
        'implemented' { return (New-Cov 'complete' 'none') }
        'partial'     { return (New-Cov 'partial' 'not_implemented') }
        default       { return (New-Cov 'unsupported' 'not_implemented') }
    }
}

function Get-Issues { param($M, [string]$Scope) return , @($M.Issues.Items | Where-Object { $_.Scope -ceq $Scope }) }
function Get-Entries { param($M, [string]$Category) return , @($M.Manifest.Entries | Where-Object { $_.Category -ceq $Category }) }

function Get-Effects {
    param($Issues, $Entries)
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    $resolved = 0; $failed = 0
    foreach ($i in @($Issues)) { if ($null -eq $i) { continue }; if ($script:IssueEffect.ContainsKey($i.Code)) { $reasons.Add($script:IssueEffect[$i.Code]) } }
    foreach ($e in @($Entries)) {
        if ($null -eq $e) { continue }
        if ($e.Status -ceq 'RESOLVED') { $resolved++; if ($e.Unstable) { $reasons.Add('source_changed_during_scan') } }
        else {
            $failed++
            if ($script:EntryReason.ContainsKey($e.Status)) { $reasons.Add($script:EntryReason[$e.Status]) } else { $reasons.Add('collection_unavailable') }
        }
    }
    return @{ Reasons = $reasons; Resolved = $resolved; Failed = $failed }
}

function Test-PhaseOk {
    param($Ctx, [string]$Phase)
    $M = $Ctx.M
    if ($M.Runtime.Status -ceq 'ok') { return ($M.Runtime.Phases[$Phase] -ceq 'completed') }
    return (-not $Ctx.Aborted)
}

function Get-TreeCov {
    <# Store-Tree categories (handoff 3.3-7 plus issues/manifest cross-check). #>
    param($Ctx, [string]$Category, [string]$Phase)
    $M = $Ctx.M
    $v = $null
    if ($M.Summary.Coverage.ContainsKey($Category)) { $v = $M.Summary.Coverage[$Category] }
    if (@('unsafe_overlap', 'unsafe_path') -ccontains $v) { return (New-Cov 'error' 'collection_unavailable') }
    if ($v -ceq 'missing') { return (New-Cov 'missing' 'source_missing') }
    $eff = Get-Effects (Get-Issues $M $Category) (Get-Entries $M $Category)
    if (($null -eq $v) -and ($eff.Resolved -eq 0) -and ($eff.Failed -eq 0) -and ($eff.Reasons.Count -eq 0)) { return (New-Cov 'not_collected' 'collection_unavailable') }
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    foreach ($r in $eff.Reasons) { $reasons.Add($r) }
    if (@('partial_budget', 'partial_depth') -ccontains $v) { $reasons.Add('limit_reached') }
    elseif ($v -ceq 'partial_unreadable') { $reasons.Add('collection_unavailable') }
    elseif (($null -ne $v) -and (@('attempted') -cnotcontains $v)) { $reasons.Add('collection_unavailable'); $Ctx.Notes['B0_COVERAGE_VALUE_UNKNOWN'] = $true }
    if (($reasons.Count -eq 0) -and ($eff.Resolved -eq 0)) { $reasons.Add('collection_unavailable'); $Ctx.Notes['EMPTY_TREE_TREATED_PARTIAL'] = $true }
    if (-not (Test-PhaseOk $Ctx $Phase)) { $reasons.Add('collection_unavailable') }
    if ($reasons.Count -eq 0) { return (New-Cov 'complete' 'none') }
    return (New-Cov 'partial' (Select-WorstReason $reasons))
}

function Get-FileCov {
    <# Single-file category (TransportSecurity): no coverage key is written when the file exists. #>
    param($Ctx, [string]$Category)
    $M = $Ctx.M
    if ($M.Summary.Coverage.ContainsKey($Category) -and ($M.Summary.Coverage[$Category] -ceq 'missing')) { return (New-Cov 'missing' 'source_missing') }
    $eff = Get-Effects (Get-Issues $M $Category) (Get-Entries $M $Category)
    if ($eff.Resolved -gt 0) {
        if ($eff.Reasons.Count -eq 0) { return (New-Cov 'complete' 'none') }
        return (New-Cov 'partial' (Select-WorstReason $eff.Reasons))
    }
    if ($eff.Reasons.Count -gt 0) {
        $r = Select-WorstReason $eff.Reasons
        if ($r -ceq 'limit_reached') { return (New-Cov 'partial' 'limit_reached') }
        return (New-Cov 'error' $r)
    }
    return (New-Cov 'not_collected' 'collection_unavailable')
}

function Get-TempCov {
    param($Ctx, [string]$Alias)
    $M = $Ctx.M
    $key = 'temp_' + $Alias
    $v = $null
    if ($M.Summary.Coverage.ContainsKey($key)) { $v = $M.Summary.Coverage[$key] }
    if ($v -ceq 'missing') { return (New-Cov 'missing' 'source_missing') }
    if ($v -ceq 'unavailable') { return (New-Cov 'error' 'collection_unavailable') }
    $t = $null
    if ($M.Temp.ContainsKey($Alias)) { $t = $M.Temp[$Alias] }
    if ($null -eq $v) {
        if ($null -eq $t) { return (New-Cov 'not_collected' 'collection_unavailable') }
        return (New-Cov 'partial' 'collection_unavailable')
    }
    if ($v -cne 'captured_attempted') { return (New-Cov 'not_collected' 'collection_unavailable') }
    if ($null -eq $t) { return (New-Cov 'error' 'collection_unavailable') }
    if ($t.Status -ceq 'parse_error') { return (New-Cov 'error' 'parser_error') }
    if ($t.Status -ceq 'integrity_error') { return (New-Cov 'error' 'collection_unavailable') }
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    if ($t.Status -ceq 'limit') { $reasons.Add('limit_reached') }
    foreach ($i in (Get-Issues $M $key)) { if ($script:IssueEffect.ContainsKey($i.Code)) { $reasons.Add($script:IssueEffect[$i.Code]) } }
    if ($reasons.Count -eq 0) { return (New-Cov 'complete' 'none') }
    return (New-Cov 'partial' (Select-WorstReason $reasons))
}

function Get-ChromeArtifactsCov {
    <#
      Only three fixed file names below PlatformExperienceHelper\<64-hex> are collected, so an attempt
      with no copy is a completed search. A missing PlatformExperienceHelper folder is recorded as a
      completed search with a note (decision item D-03 in the interface spec).
    #>
    param($Ctx, [string]$Alias)
    $M = $Ctx.M
    $key = 'chrome_artifacts_' + $Alias
    $v = $null
    if ($M.Summary.Coverage.ContainsKey($key)) { $v = $M.Summary.Coverage[$key] }
    if ($v -ceq 'unsafe_path') { return (New-Cov 'error' 'collection_unavailable') }
    # D-03 (approved): complete only if the normal search of the parent folder is confirmed. B0 v0.2.1-rc1 does
    # not record it (Directory.Exists is false both for an absent folder and for an unreadable parent).
    if ($v -ceq 'missing') { $Ctx.Notes['PEH_FOLDER_ABSENCE_UNCONFIRMED'] = $true; return (New-Cov 'missing' 'source_missing') }
    if ($null -eq $v) { return (New-Cov 'not_collected' 'collection_unavailable') }
    $eff = Get-Effects (Get-Issues $M $key) (Get-Entries $M $key)
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    foreach ($r in $eff.Reasons) { $reasons.Add($r) }
    if ($v -ceq 'partial_budget') { $reasons.Add('limit_reached') } elseif ($v -ceq 'partial_unreadable') { $reasons.Add('collection_unavailable') }
    # R1 F-2: 'attempted' is written when the search STARTS; it is a completed search only when its collection step was completed
    if (-not (Test-PhaseOk $Ctx $(if ($Alias -ceq 'current') { 'profile_priority' } else { 'other_profiles' }))) { $reasons.Add('collection_unavailable') }
    if ($reasons.Count -eq 0) { return (New-Cov 'complete' 'none') }
    return (New-Cov 'partial' (Select-WorstReason $reasons))
}

function Get-ChromeRemnantsCov {
    param($Ctx)
    $M = $Ctx.M
    if (-not (Test-PhaseOk $Ctx 'profile_priority')) { return (New-Cov 'not_collected' 'collection_unavailable') }
    $eff = Get-Effects (Get-Issues $M 'chrome_remnants') (Get-Entries $M 'chrome_remnants')
    if ($eff.Reasons.Count -eq 0) { return (New-Cov 'complete' 'none') }
    return (New-Cov 'partial' (Select-WorstReason $eff.Reasons))
}

function Get-ComCov {
    <#
      HKCU entries are read directly. HKU\<SID> entries exist only for hives that were already loaded,
      and an unloaded hive is written as exists=false/status=read, exactly like an absent key. So for
      another SID an all-absent result is NOT a completed search.
    #>
    param($Ctx, [string]$Alias)
    $M = $Ctx.M
    $C = $M.Com
    if ($C.Status -ceq 'parse_error') { return (New-Cov 'error' 'parser_error') }
    if ($C.Status -cne 'ok') {
        if (Test-PhaseOk $Ctx 'registry') { return (New-Cov 'error' 'collection_unavailable') }
        return (New-Cov 'not_collected' 'collection_unavailable')
    }
    $rows = @($C.Entries | Where-Object { $_.Alias -ceq $Alias })
    if ($Alias -ceq 'current') {
        if ($rows.Count -eq 0) { return (New-Cov 'error' 'collection_unavailable') }
        if (@($rows | Where-Object { $_.Status -cne 'read' }).Count -gt 0) { return (New-Cov 'partial' 'collection_unavailable') }
        return (New-Cov 'complete' 'none')
    }
    if (@($rows | Where-Object { ($_.Status -ceq 'read') -and $_.Exists }).Count -gt 0) {
        if (@($rows | Where-Object { $_.Status -cne 'read' }).Count -gt 0) { return (New-Cov 'partial' 'collection_unavailable') }
        return (New-Cov 'complete' 'none')
    }
    $Ctx.Notes['OTHER_SID_HIVE_ABSENCE_NOT_EVALUATED'] = $true
    return (New-Cov 'not_collected' 'account_not_accessible')
}

function Get-LauncherRootIndex {
    <#
      Root numbers of the launcher copies of BOTH kinds (debug.log and tinyget), any manifest status: a copy that
      failed still proves its root exists. B0Case accepts launchers/launcher_<1-2 digits>/; a copy outside that layout
      has no LauncherN and is already a failed (not analysed) copy. 'launcher_0' or a leading zero (launcher_05) is
      never written by the collector (launcher_<n>, n = 1..16) and cannot be mapped to one root: counted as invalid.
    #>
    param($M)
    $ns = New-Object 'System.Collections.Generic.HashSet[int]'
    $invalid = 0
    foreach ($e in @($M.Manifest.Entries)) {
        if (($null -eq $e) -or (@('launcher_debug', 'launcher_tinyget') -cnotcontains [string]$e.Category) -or ($null -eq $e.LauncherN)) { continue }
        $digits = $null
        if (($null -ne $e.Rel) -and (([string]$e.Rel).Replace('\', '/') -cmatch '^launchers/launcher_([0-9]{1,2})/')) { $digits = $Matches[1] }
        if (($null -eq $digits) -or $digits.StartsWith('0')) { $invalid++; continue }
        [void]$ns.Add([int]$digits)
    }
    $max = 0; foreach ($n in $ns) { if ($n -gt $max) { $max = $n } }
    return @{ Numbers = $ns; Max = $max; Invalid = $invalid }
}

function Test-LauncherRootCountInconsistent {
    <# Recorded launcher_roots_found contradicts the copies: negative, or a copy of a higher root number exists. #>
    param($M)
    $found = $M.Summary.Counts['launcher_roots_found']
    $ri = Get-LauncherRootIndex $M
    if ($ri.Invalid -gt 0) { return $true }
    if ($null -eq $found) { return $false }
    return (($found -lt 0) -or ($ri.Max -gt $found))
}

function Get-LauncherCov {
    <#
      debug.log (file per root) or tinyget (tree per root, one shared coverage key = LAST root only).
      Root limit (P1, after G3): the effective root count is max(recorded launcher_roots_found, highest root number of
      any launcher copy). Roots 1..99 (layout maximum, SRC_nn) are evaluated so a positive in root 17+ is kept; above
      the collector limit (16) or the parser limit (99), or with a count that contradicts the copies, the launcher
      logs are never complete.
    #>
    param($Ctx, [string]$Kind)
    $M = $Ctx.M
    $found = $M.Summary.Counts['launcher_roots_found']
    if (($null -ne $found) -and ($found -lt 0)) { $found = $null; $Ctx.Notes['LAUNCHER_ROOT_COUNT_INCONSISTENT'] = $true }
    $lv = $null
    if ($M.Summary.Coverage.ContainsKey('launcher_logs')) { $lv = $M.Summary.Coverage['launcher_logs'] }
    $ri = Get-LauncherRootIndex $M
    if ((($lv -ceq 'NOT_COLLECTED_LAUNCHER_PATH_UNKNOWN') -or ($found -eq 0)) -and ($ri.Max -eq 0) -and ($ri.Invalid -eq 0)) { return @{ Agg = (New-Cov 'not_collected' 'collection_unavailable'); Roots = 0; PerRoot = @{} } }
    $cat = 'launcher_' + $Kind
    $entries = Get-Entries $M $cat
    $issues = Get-Issues $M $cat
    $missingCode = 'launcher_' + $Kind + '_missing'
    $missing = @($issues | Where-Object { $_.Code -ceq $missingCode }).Count
    $roots = $found
    if ($null -eq $roots) {
        $roots = @($entries | Where-Object { $null -ne $_.LauncherN } | ForEach-Object { $_.LauncherN } | Select-Object -Unique).Count + $missing
        $Ctx.Notes['LAUNCHER_ROOT_COUNT_DERIVED'] = $true
    }
    $inconsistent = $false
    if ($ri.Max -gt $roots) { $roots = $ri.Max; $inconsistent = $true; $Ctx.Notes['LAUNCHER_ROOT_COUNT_INCONSISTENT'] = $true }
    if (($roots -eq 0) -or ((-not (Test-PhaseOk $Ctx 'launcher_logs')) -and ($null -eq $lv) -and ($entries.Count -eq 0) -and ($ri.Max -eq 0))) {
        return @{ Agg = (New-Cov 'not_collected' 'collection_unavailable'); Roots = 0; PerRoot = @{} }
    }
    $evalRoots = [int][Math]::Min([long]$roots, [long]$script:MaxLauncherRoots)
    $eff = Get-Effects $issues $entries
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    foreach ($r in $eff.Reasons) { $reasons.Add($r) }
    if ($inconsistent) { $reasons.Add('collection_unavailable') }
    if ($ri.Invalid -gt 0) { $reasons.Add('collection_unavailable'); $Ctx.Notes['LAUNCHER_ROOT_NUMBER_INVALID'] = $true }
    if ($roots -gt $script:CollectorLauncherRootLimit) { $reasons.Add('limit_reached'); $Ctx.Notes['LAUNCHER_ROOTS_OVER_COLLECTOR_LIMIT'] = $true }
    if ($roots -gt $script:MaxLauncherRoots) { $reasons.Add('limit_reached'); $Ctx.Notes['LAUNCHER_ROOTS_OVER_PARSER_LIMIT'] = $true }
    # A root 1..16 without a copy of this kind and without a launcher_<kind>_missing record is unexplained. Roots above
    # the collector limit have no copy by design (collector stopped): covered by limit_reached above.
    $gapRange = [int][Math]::Min([long]$evalRoots, [long]$script:CollectorLauncherRootLimit)
    $kindNs = @($entries | Where-Object { $null -ne $_.LauncherN } | ForEach-Object { [int]$_.LauncherN } | Select-Object -Unique)
    if (($gapRange - @($kindNs | Where-Object { ($_ -ge 1) -and ($_ -le $gapRange) }).Count) -gt $missing) { $reasons.Add('collection_unavailable'); $Ctx.Notes['LAUNCHER_ROOT_NUMBER_GAP'] = $true }
    # P1-5: a discovery / root problem anywhere means the found roots may not be all roots.
    foreach ($i in @($M.Issues.Items)) {
        if (($null -ne $i) -and $script:LauncherDiscoveryEffect.ContainsKey($i.Code)) { $reasons.Add($script:LauncherDiscoveryEffect[$i.Code]); $Ctx.Notes['LAUNCHER_DISCOVERY_INCOMPLETE'] = $true }
    }
    if ($Kind -ceq 'tinyget') {
        $tv = $null
        if ($M.Summary.Coverage.ContainsKey('launcher_tinyget')) { $tv = $M.Summary.Coverage['launcher_tinyget'] }
        if (@('partial_budget', 'partial_depth') -ccontains $tv) { $reasons.Add('limit_reached') }
        elseif (@('partial_unreadable', 'unsafe_path', 'unsafe_overlap') -ccontains $tv) { $reasons.Add('collection_unavailable') }
        if (($eff.Resolved -eq 0) -and ($missing -lt $roots) -and ($reasons.Count -eq 0)) { $reasons.Add('collection_unavailable'); $Ctx.Notes['EMPTY_TREE_TREATED_PARTIAL'] = $true }
        if (-not (Test-PhaseOk $Ctx 'launcher_logs')) { $reasons.Add('collection_unavailable') }
    }
    $rootsWithCopy = @($entries | Where-Object { ($_.Status -ceq 'RESOLVED') -and ($null -ne $_.LauncherN) } | ForEach-Object { $_.LauncherN } | Select-Object -Unique)
    if ($missing -ge $roots) { $agg = New-Cov 'missing' 'source_missing' }
    elseif (($reasons.Count -eq 0) -and ($missing -eq 0) -and ($rootsWithCopy.Count -ge $roots)) { $agg = New-Cov 'complete' 'none' }
    elseif ($eff.Resolved -eq 0) {
        if ($missing -gt 0) { $reasons.Add('source_missing') }
        $agg = New-Cov 'error' (Select-WorstReason $reasons)
    }
    else {
        if ($missing -gt 0) { $reasons.Add('source_missing') }
        if ($reasons.Count -eq 0) { $reasons.Add('collection_unavailable') }
        $agg = New-Cov 'partial' (Select-WorstReason $reasons)
    }
    $per = @{}
    for ($n = 1; $n -le $evalRoots; $n++) {
        $mine = @($entries | Where-Object { $_.LauncherN -eq $n })
        $ok = @($mine | Where-Object { $_.Status -ceq 'RESOLVED' })
        if (($ok.Count -gt 0) -and ($agg.Status -ceq 'complete')) { $per[$n] = New-Cov 'complete' 'none' }
        elseif ($ok.Count -gt 0) { $per[$n] = New-Cov 'partial' $(if ($agg.Reason -cne 'none') { $agg.Reason } else { 'collection_unavailable' }) }
        else { $per[$n] = $agg; if ($agg.Status -ceq 'complete') { $per[$n] = New-Cov 'partial' 'collection_unavailable' } }
    }
    return @{ Agg = $agg; Roots = $evalRoots; PerRoot = $per }
}

function Get-SnapshotCov {
    param($Ctx, [string]$Key, [string]$Phase)
    $M = $Ctx.M
    $v = $null
    if ($M.Summary.Coverage.ContainsKey($Key)) { $v = $M.Summary.Coverage[$Key] }
    switch -CaseSensitive ($v) {
        'captured'           { return (New-Cov 'complete' 'none') }
        'captured_truncated' { return (New-Cov 'partial' 'limit_reached') }
        'unavailable'        { return (New-Cov 'error' 'collection_unavailable') }
    }
    return (New-Cov 'not_collected' 'collection_unavailable')
}

function Get-VariantPresence {
    <# present | absent | unknown, from the three priority-phase sources of one launcher variant. #>
    param($Ctx, [string]$Alias, [string]$Variant)
    $M = $Ctx.M
    $base = $Alias + '_' + $Variant + '_'
    $vals = @()
    foreach ($s in @('hsts', 'Local_Storage_leveldb', 'Code_Cache_js')) {
        if ($M.Summary.Coverage.ContainsKey($base + $s)) { $vals += $M.Summary.Coverage[$base + $s] } else { $vals += '<absent>' }
    }
    $hasEntries = @($M.Manifest.Entries | Where-Object { ($null -ne $_.Info) -and ($_.Info.Alias -ceq $Alias) -and ($_.Info.Variant -ceq $Variant) }).Count -gt 0
    if (@($vals | Where-Object { $_ -ceq 'missing' }).Count -eq 3) { return 'absent' }
    if ($hasEntries) { return 'present' }
    if (@($vals | Where-Object { ($_ -cne 'missing') -and ($_ -cne '<absent>') }).Count -gt 0) { return 'present' }
    # Only the hsts key can be absent while its file exists (no key is written for an existing file).
    $phase = 'profile_priority'; if ($Alias -cne 'current') { $phase = 'other_profiles' }
    if (($vals[0] -ceq '<absent>') -and ($vals[1] -ceq 'missing') -and ($vals[2] -ceq 'missing') -and (Test-PhaseOk $Ctx $phase)) { return 'present' }
    return 'unknown'
}

function Get-SourceId {
    param($Ctx, [string]$Alias)
    $a = $Ctx.M.Aliases[$Alias]
    if (($null -eq $a) -or ($null -eq $a.SidOrdinal)) { return $null }
    return ('SID_ALIAS_{0:D2}' -f [int]$a.SidOrdinal)
}

# ---------------------------------------------------------------- findings
function New-Finding {
    param($Plan, [string]$FindingStatus, $Cov, [string]$SourceId, [string]$Grade, [string]$PropStatus, [string]$TimeUtc, [string]$TimeBasis)
    if ([string]::IsNullOrEmpty($TimeBasis)) { $TimeBasis = 'unavailable' }
    $pd = 'unknown'
    if (($FindingStatus -ceq 'detected') -and $Plan.ContainsKey('Detail')) { $pd = $Plan.Detail }
    $ed = 'unknown'
    if (($FindingStatus -ceq 'detected') -and $Plan.ContainsKey('Exec')) { $ed = $Plan.Exec }
    $t = $null
    if ((-not [string]::IsNullOrEmpty($TimeUtc)) -and ($TimeUtc -cmatch $script:UtcRx)) { $t = $TimeUtc } else { $TimeBasis = 'unavailable' }
    $g = $null; if (-not [string]::IsNullOrEmpty($Grade)) { $g = $Grade }
    $sid = $null; if (-not [string]::IsNullOrEmpty($SourceId)) { $sid = $SourceId }
    return [ordered]@{
        check_id = $Plan.Check; finding_code = $Plan.Code; proposition = $Plan.Prop
        finding_status = $FindingStatus; coverage_status = $Cov.Status; coverage_reason = $Cov.Reason; coverage_window = 'unknown'
        evidence_grade = $g; proposition_status = $PropStatus; execution_detail = $ed; persistence_detail = $pd
        implied_by = @(); source_kind = $Plan.Kind; source_id = $sid; observed_time_utc = $t; time_basis = $TimeBasis
    }
}

function Add-NotEvaluated {
    <# A check that this version does not implement, or whose source was not collected: indeterminate. #>
    param($Out, $Plan, $Cov, [string]$SourceId)
    $c = Join-Analysis $Cov 'not_implemented'
    $Out.Add((New-Finding $Plan 'indeterminate' $c $SourceId $null 'unknown' $null 'unavailable'))
}

function Get-UnverifiedPresence {
    <#
      C2b-01: hits for files whose presence is recorded but whose content cannot be checked (no usable copy). Returned in the hit form of
      Add-SearchResult with PresenceOnly = $true: E2 / suspected at most (the file name is the whole evidence), evidence_integrity unverified,
      coverage partial. Never a confirmation; a missing copy alone (without one of these names) gives nothing here.
        $Entries : manifest entries of the category whose name matches the check (any status).
        $Issues  : issue items of the same scope; $Kind = the closed presence kind of the check.
      Issue records of the same file are counted once. The collector writes either a manifest entry or such an issue for one file, not both.
    #>
    param($Ctx, $Entries, $Issues, [string]$Kind)
    $hits = @(); $seen = @{}
    foreach ($e in @($Entries)) {
        if ($null -eq $e) { continue }
        if ($script:PresenceEntryStatus -cnotcontains $e.Status) { continue }
        $rs = 'collection_unavailable'; if ($script:EntryReason.ContainsKey($e.Status)) { $rs = $script:EntryReason[$e.Status] }
        $hits += , @{ Time = $e.SourceModifiedUtc; Unstable = $false; Ei = 'unverified'; PresenceOnly = $true; Reason = $rs }
    }
    foreach ($i in @($Issues)) {
        if (($null -eq $i) -or (-not $i.ContainsKey('Presence')) -or ($null -eq $i.Presence) -or ($i.Presence.Kind -cne $Kind)) { continue }
        if ($seen.ContainsKey($i.Presence.Key)) { continue }
        $seen[$i.Presence.Key] = $true
        $rs = 'collection_unavailable'; if ($script:IssueEffect.ContainsKey($i.Code)) { $rs = $script:IssueEffect[$i.Code] }
        $hits += , @{ Time = $null; Unstable = $false; Ei = 'unverified'; PresenceOnly = $true; Reason = $rs }
    }
    if ($hits.Count -gt 0) { $Ctx.Notes['PRESENCE_RECORDED_CONTENT_NOT_VERIFIED'] = $true }
    return , $hits
}

function Add-SearchResult {
    <#
      Implemented check: hits -> detected (E2/suspected); none -> not_detected ONLY when the collection was complete (C2b-01, the same rule as
      Add-LauncherResult); a partial / failed / missing collection without a hit is indeterminate, never a negative.
    #>
    param($Out, $Plan, $Cov, [string]$SourceId, $Hits)
    $hitList = @($Hits)
    if ($hitList.Count -gt $script:MaxFindingsPerCheck) { $hitList = @($hitList[0..($script:MaxFindingsPerCheck - 1)]); if ($Cov.Status -ceq 'complete') { $Cov = New-Cov 'partial' 'limit_reached' } }
    foreach ($h in $hitList) {
        $hc = $Cov
        if ($h.Unstable) { $hc = New-Cov 'partial' 'source_changed_during_scan' }
        if ($h.ContainsKey('PresenceOnly')) { $hc = New-Cov 'partial' $h.Reason }
        $f = New-Finding $Plan 'detected' $hc $SourceId 'E2' 'suspected' $h.Time 'file_metadata_utc'
        $f['evidence_integrity'] = $h.Ei   # input 0.2 (P-9): decided per hit by Get-HitEvidenceIntegrity
        if ($h.ContainsKey('PresenceOnly')) { $f['presence_only'] = $true }   # internal marker, removed before the input leaves this module
        $Out.Add($f)
    }
    if ($hitList.Count -gt 0) { return }
    if ($Cov.Status -ceq 'complete') { $Out.Add((New-Finding $Plan 'not_detected' $Cov $SourceId $null 'none_observed' $null 'unavailable')) }
    else { $Out.Add((New-Finding $Plan 'indeterminate' $Cov $SourceId $null 'unknown' $null 'unavailable')) }
}

# ---------------------------------------------------------------- P2: launcher debug.log / tinyget (design A01 / A02)
function Merge-TaskState {
    <# Two records of the SAME task (same component, id and first timestamp; e.g. a dated log and tinyget.mem.log).
       A partial record (request_only / incomplete) next to a fuller one adds nothing contradictory; success next to
       failed / conflicting is a contradiction -> conflicting (never success). #>
    param([string]$A, [string]$B)
    if ($A -ceq $B) { return $A }
    $set = @($A, $B)
    if (($set -ccontains 'conflicting') -or (($set -ccontains 'success') -and ($set -ccontains 'failed'))) { return 'conflicting' }
    if ($set -ccontains 'success') { return 'success' }
    if ($set -ccontains 'failed') { return 'failed' }
    if ($set -ccontains 'incomplete') { return 'incomplete' }
    return 'request_only'
}

function Get-LauncherItemCov {
    <# Coverage of one analysed copy (on top of the collection coverage of its root). #>
    param($Item)
    switch -CaseSensitive ($Item.Status) {
        'limit'        { return (New-Cov 'partial' 'limit_reached') }
        'read_error'   { return (New-Cov 'error' 'collection_unavailable') }
        'hash_changed' { return (New-Cov 'error' 'source_changed_during_scan') }   # SA-11: copy changed after the manifest check, not analysed
        'parser_error' { return (New-Cov 'error' 'parser_error') }
    }
    # an analysed item without an analysis, or with a status this builder does not know, is never complete (fail closed)
    if (($Item.Status -cne 'analysed') -or ($null -eq $Item.Analysis)) { return (New-Cov 'error' 'parser_error') }
    switch -CaseSensitive ($Item.Analysis.Status) {
        'unsupported_encoding' { return (New-Cov 'unsupported' 'format_unparsed') }
        'limit_reached'        { return (New-Cov 'partial' 'limit_reached') }
        'parsed'               { }
        'empty'                { }
        default                { return (New-Cov 'unsupported' 'format_unparsed') }
    }
    # Lines with NUL bytes inside the content (not the tinyget header, not trailing padding) may hide text that a byte
    # search cannot read reliably -> the search is partial. Invalid UTF-8 without NUL is searched byte-exactly for the
    # ASCII tokens (counted, never replaced), so it does not reduce coverage.
    if ([int]$Item.Analysis.BinaryLines -gt 0) { return (New-Cov 'partial' 'format_unparsed') }
    return (New-Cov 'complete' 'none')
}

function Get-LauncherRootAnalysis {
    <#
      P0-B: collection coverage of one root ($Cov) merged with the analysis coverage of each of its verified copies.
      Usable = copies whose analysis produced a result. A root without a usable copy is not evaluated: its coverage is
      never complete (Join-Analysis not_implemented). Shared by the findings and by scope.primary_log.
    #>
    param($Ctx, [string]$Source, $Cov, [int]$N)
    $M = $Ctx.M
    $logs = $null; if ($M.ContainsKey('LauncherLogs') -and $M.LauncherLogs.ContainsKey($N)) { $logs = $M.LauncherLogs[$N] }
    $items = @(); if ($null -ne $logs) { if ($Source -ceq 'launcher_debug') { $items = @($logs.Debug) } else { $items = @($logs.Tinyget) } }
    if ((@('complete', 'partial') -cnotcontains $Cov.Status) -or ($items.Count -eq 0)) { return @{ Cov = (Join-Analysis $Cov 'not_implemented'); Usable = @(); Evaluated = $false } }
    $covs = @($Cov)
    $usable = @()
    foreach ($it in $items) {
        if (($it.Status -ceq 'analysed') -and ($null -ne $it.Analysis) -and ($it.Analysis.Status -ceq 'not_a_log')) { $Ctx.Notes['TINYGET_FOLDER_LUAJIT_FILE_NOT_ASSESSED'] = $true; continue }
        $covs += (Get-LauncherItemCov $it)
        if (($null -ne $it.Analysis) -and $it.Analysis.ContainsKey('Undecodable') -and ([int]$it.Analysis.Undecodable -gt 0)) { $Ctx.Notes['LAUNCHER_LOG_UNDECODABLE_LINES_BYTE_SEARCHED'] = $true }
        if (($it.Status -ceq 'analysed') -and ($null -ne $it.Analysis) -and (@('parsed', 'limit_reached', 'empty') -ccontains $it.Analysis.Status)) { $usable += , $it }
    }
    $cov = Merge-Cov $covs
    if ($usable.Count -eq 0) { return @{ Cov = (Join-Analysis $cov 'not_implemented'); Usable = @(); Evaluated = $false } }
    return @{ Cov = $cov; Usable = $usable; Evaluated = $true }
}

function Add-LauncherResult {
    <#
      hits -> one detected finding each (ledger grade, kept whatever the coverage); none -> not_detected ONLY when the
      merged collection + analysis coverage is complete (P0-A). partial / unsupported / error / not collected give
      indeterminate. $NoHitOverride (an uncertainty the analysis found: session boundary, open or conflicting task, lines
      without task id) also gives indeterminate; it can only make the result weaker, never a negative, and a worse
      coverage than the override's partial is kept.
    #>
    param($Ctx, $Out, $Plan, $Cov, [string]$SourceId, $Hits, $NoHitOverride)
    $list = @($Hits)
    if ($list.Count -gt $script:MaxFindingsPerCheck) { $list = @($list[0..($script:MaxFindingsPerCheck - 1)]); if ($Cov.Status -ceq 'complete') { $Cov = New-Cov 'partial' 'limit_reached' } }
    foreach ($h in $list) {
        # time stays unavailable: debug.log has no year / time zone, tinyget has no time zone (design 2.3; not converted)
        $f = New-Finding $Plan 'detected' $Cov $SourceId $Plan.Grade $Plan.PStatus $null 'unavailable'
        $f['evidence_integrity'] = (Get-HitEvidenceIntegrity $Ctx $h.Entry)
        $Out.Add($f)
    }
    if ($list.Count -gt 0) { return }
    if ($null -ne $NoHitOverride) {
        $oc = $NoHitOverride
        if ($script:StatusSeverity[$Cov.Status] -gt $script:StatusSeverity[$NoHitOverride.Status]) { $oc = $Cov }
        $Out.Add((New-Finding $Plan 'indeterminate' $oc $SourceId $null 'unknown' $null 'unavailable')); return
    }
    if ($Cov.Status -ceq 'complete') { $Out.Add((New-Finding $Plan 'not_detected' $Cov $SourceId $null 'none_observed' $null 'unavailable')) }
    else { $Out.Add((New-Finding $Plan 'indeterminate' $Cov $SourceId $null 'unknown' $null 'unavailable')) }
}

function Add-LauncherFindings {
    <#
      One launcher root. The collection coverage $Cov (manifest / issues) is merged with the analysis coverage of
      each verified copy. A root without a verified (RESOLVED) copy is not analysed: indeterminate as before.
      Same-session results follow the launch outcome of LauncherLogs.psm1; an 'uncertain' launch gives
      indeterminate partial/session_boundary_uncertain, never not_detected. Tinyget tasks are never linked across
      files; the same task seen in a dated log and in tinyget.mem.log is counted once (internal key, never output).
    #>
    param($Ctx, $Out, $Plan, $Cov, [int]$N, [string]$SourceId)
    $ra = Get-LauncherRootAnalysis $Ctx $Plan.Source $Cov $N
    if (-not $ra.Evaluated) { Add-NotEvaluated $Out $Plan $ra.Cov $SourceId; return }
    $cov = $ra.Cov
    $usable = $ra.Usable

    if ($Plan.Source -ceq 'launcher_debug') {
        $hits = @(); $uncertain = $false
        foreach ($it in $usable) {
            $a = $it.Analysis
            if ($Plan.Code -ceq 'K2F_CHAN_REGISTERED') { for ($i = 0; $i -lt [int]$a.Counts['registered']; $i++) { $hits += , @{ Entry = $it.Entry } }; continue }
            foreach ($L in $a.Launches) {
                if (@('uncertain', 'conflicting') -ccontains $L.Outcome) { $uncertain = $true }
                if (($Plan.Code -ceq 'AGENT_STARTED_SAME_SESSION') -and ($L.Outcome -ceq 'agent_started')) { $hits += , @{ Entry = $it.Entry } }
                if (($Plan.Code -ceq 'STARTUP_FAILED_EIO_SAME_SESSION') -and ($L.Outcome -ceq 'startup_failed_eio')) { $hits += , @{ Entry = $it.Entry } }
            }
            # a started / EIO line before any registered line in the file cannot be placed in a launch
            if ($a.FollowUpWithoutRegistered -gt 0) { $uncertain = $true }
        }
        $override = $null
        if ($uncertain) { $Ctx.Notes['LAUNCHER_SESSION_BOUNDARY_UNCERTAIN'] = $true; $override = New-Cov 'partial' 'session_boundary_uncertain' }
        if ($hits.Count -gt 0) { $Ctx.Notes['LAUNCHER_LOG_TIME_NOT_CONVERTED'] = $true }
        Add-LauncherResult $Ctx $Out $Plan $cov $SourceId $hits $override
        return
    }

    # tinyget
    $byKey = @{}; $orderKeys = New-Object 'System.Collections.Generic.List[string]'; $unlinked = 0
    foreach ($it in $usable) {
        $unlinked += [int]$it.Analysis.BundleLinesWithoutTaskId
        foreach ($t in $it.Analysis.Tasks) {
            if (-not $byKey.ContainsKey($t.DedupKey)) { $byKey[$t.DedupKey] = @{ State = $t.State; Entry = $it.Entry }; $orderKeys.Add($t.DedupKey) }
            else {
                $prevState = $byKey[$t.DedupKey].State
                $merged = Merge-TaskState $prevState $t.State
                if ($merged -cne $prevState) { $byKey[$t.DedupKey] = @{ State = $merged; Entry = $it.Entry } }
            }
        }
    }
    $succ = @(); $req = @(); $open = $false; $conflict = $false
    foreach ($k in $orderKeys) {
        $t = $byKey[$k]
        if ($t.State -ceq 'success') { $succ += , $t } else { $req += , $t }
        if (@('request_only', 'incomplete') -ccontains $t.State) { $open = $true }
        if ($t.State -ceq 'conflicting') { $conflict = $true }
    }
    if (($succ.Count + $req.Count) -gt 0) { $Ctx.Notes['LAUNCHER_LOG_TIME_NOT_CONVERTED'] = $true }
    $override = $null
    # a bundle URL on lines without any task id cannot be correlated (no time / URL proximity rule is implemented)
    if (($unlinked -gt 0) -and (($succ.Count + $req.Count) -eq 0)) { $override = New-Cov 'partial' 'format_unparsed' }
    if ($Plan.Code -ceq 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') {
        if (($succ.Count -eq 0) -and ($null -eq $override)) {
            if ($conflict) { $override = New-Cov 'partial' 'format_unparsed' }
            elseif ($open) { $override = New-Cov 'partial' 'period_not_covered' }   # the completion may lie beyond the log
            elseif ($unlinked -gt 0) { $override = New-Cov 'partial' 'format_unparsed' }
        }
        Add-LauncherResult $Ctx $Out $Plan $cov $SourceId $succ $override
    }
    else {
        Add-LauncherResult $Ctx $Out $Plan $cov $SourceId $req $override
    }
}

# ---------------------------------------------------------------- public: model -> Assess input + report
function Get-HstsConnectionMode {
    <# UB5-C1-b Stage 1: on only when BOTH HSTS candidate codes are 'implemented' in the check plan; off when both are
       'awaiting_real_data' (the production state); any other combination is 'inconsistent' and is treated as off
       (never a partial connection). No new check plan state; nothing outside the check plan switches it.
       S2-SAFE H02: each candidate code must appear exactly once, with exactly the keys of $script:HstsPlanKeys and the
       fixed Check / Prop / Source / Kind / Per of $script:HstsPlanContract (string values, case-sensitive). A missing,
       duplicated or redefined entry, or an unknown / non-string state, is 'inconsistent' (a row count alone is not
       enough: two rows of one code must never switch the connection on).
       S-2 (isolated review patch): any other row whose Source or Kind is 'hsts' in any letter case (ordinal, culture
       independent; any row type, Code missing / null / empty included) is an unapproved HSTS row and makes the mode
       'inconsistent'. The candidate rows themselves still need the exact lower-case contract (S2-SAFE H02). #>
    $candidates = @($script:HstsCandidateIoc.Keys)
    $ic = [StringComparison]::OrdinalIgnoreCase
    foreach ($row in @($script:CheckPlan)) {
        if ((-not [string]::Equals((Get-CheckPlanField $row 'Source'), 'hsts', $ic)) -and (-not [string]::Equals((Get-CheckPlanField $row 'Kind'), 'hsts', $ic))) { continue }
        $rc = Get-CheckPlanCode $row
        if (($null -eq $rc) -or ($candidates -cnotcontains $rc)) { return 'inconsistent' }
    }
    $states = @()
    foreach ($code in $candidates) {
        # every row carrying the code counts, whatever its type (the rest of the builder reads $_.Code from any object)
        $rows = @($script:CheckPlan | Where-Object { (Get-CheckPlanCode $_) -ceq $code })
        if ($rows.Count -ne 1) { return 'inconsistent' }
        $q = $rows[0]
        if ($q -isnot [System.Collections.IDictionary]) { return 'inconsistent' }
        $want = $script:HstsPlanContract[$code]
        foreach ($k in @($q.Keys)) { if ($script:HstsPlanKeys -cnotcontains [string]$k) { return 'inconsistent' } }
        foreach ($k in @($want.Keys)) { if ((-not $q.Contains($k)) -or ($q[$k] -isnot [string]) -or ($q[$k] -cne $want[$k])) { return 'inconsistent' } }
        if ((-not $q.Contains('State')) -or ($q['State'] -isnot [string])) { return 'inconsistent' }
        $states += [string]$q['State']
    }
    $n = $script:HstsCandidateIoc.Count
    if (($states.Count -eq $n) -and (@($states | Where-Object { $_ -ceq 'implemented' }).Count -eq $n)) { return 'on' }
    if (($states.Count -eq $n) -and (@($states | Where-Object { $_ -ceq 'awaiting_real_data' }).Count -eq $n)) { return 'off' }
    return 'inconsistent'
}

function Get-CheckPlanCode {
    <# S2-SAFE H02: the Code of a check plan row of any type (dictionary key or object property); $null when absent. #>
    param($Row)
    return (Get-CheckPlanField $Row 'Code')
}

function Get-CheckPlanField {
    <# S2-SAFE H02 / S-2: one field of a check plan row of any type (dictionary key or object property) as a string;
       $null when the row or the field is absent. Never throws under StrictMode (no dot access to a missing member). #>
    param($Row, [string]$Name)
    if ($null -eq $Row) { return $null }
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { return [string]$Row[$Name] }; return $null }
    $p = $Row.PSObject.Properties[$Name]
    if ($null -ne $p) { return [string]$p.Value }
    return $null
}

function Get-SourceAnalysis {
    <# S2-SAFE H01: analysis capability of a source for this run. hsts is derived only from the HSTS connection mode
       (on -> implemented; off / inconsistent -> not_implemented) and $script:Analysis.hsts is never read, so it cannot act
       as a second switch. -HstsMode: the mode of the current run ($ctx.HstsMode); recomputed when empty. On, the actual
       HSTS coverage is still the UB5-C1-a result (record override / CoreCoverage), never a promotion by this value alone.
       Every other source returns its $script:Analysis value unchanged. #>
    param([string]$Source, [string]$HstsMode)
    if ($Source -ceq 'hsts') {
        if ([string]::IsNullOrEmpty($HstsMode)) { $HstsMode = Get-HstsConnectionMode }
        if ($HstsMode -ceq 'on') { return 'implemented' }
        return 'not_implemented'
    }
    return $script:Analysis[$Source]
}

function ConvertTo-NikkeAssessInput {
    param([Parameter(Mandatory = $true)] $Model)
    $M = $Model
    $ctx = @{ M = $M; Notes = @{}; Aborted = $false }
    $ctx.Aborted = ((-not $M.Summary.ParseOk) -or ($M.Summary.Flags['collection_aborted'] -ne $false))
    # Spec v0.2 6.3: a root hash mismatch, or a mismatch of either external comparison, makes every source 'error'.
    $evidenceUsable = ($M.Integrity.RootHashStatus -cne 'mismatch') -and ($M.Integrity.ExternalIndex -cne 'mismatch') -and ($M.Integrity.ExternalSummary -cne 'mismatch')
    $integrity = Get-IntegrityState $M
    $ci = Get-CaseIntegrityInput $M $integrity
    $ctx.CaseOk = $ci.CaseOk
    $manifestUsable = $evidenceUsable -and (@('ok', 'limit') -ccontains $M.Manifest.Status)
    $manifestFail = New-Cov 'error' 'collection_unavailable'
    if ($M.Manifest.Status -ceq 'parse_error') { $manifestFail = New-Cov 'error' 'parser_error' }
    $caseFail = New-Cov 'error' 'collection_unavailable'
    # UB5-C1-b Stage 1: HSTS connection. Off in production (both HSTS codes awaiting_real_data): the existing path below is
    # used unchanged. On (both 'implemented', synthetic tests only): the UB5-C1-a result is used as is (no recomputation).
    # S2-SAFE H01: one mode per run; records, variant observations and the parser report sources derive hsts from it.
    $hstsMode = Get-HstsConnectionMode
    $ctx.HstsMode = $hstsMode
    $hstsOn = ($hstsMode -ceq 'on')
    $hsts = $null
    if ($hstsOn) { $hsts = Get-HstsCoverageCandidates $M }

    # ---- aliases and variants in scope
    $aliasNames = @($M.Aliases.Keys | Sort-Object { if ($_ -ceq 'current') { 0 } else { [int]$_.Substring(4) } })
    # included  = aliases whose launcher profile data (tbs_cache of any variant) is present or unknown;
    # collected = every alias the collector processed (current + other profiles with a temp_ key).
    # Per-variant sources are evaluated for 'included'; Temp, HKCU COM and the Chrome DLL path for
    # 'collected' (an attack artifact may sit in a profile without launcher data).
    $included = New-Object 'System.Collections.Generic.List[string]'
    $collectedAliases = New-Object 'System.Collections.Generic.List[string]'
    $presence = @{}
    foreach ($a in $aliasNames) {
        $presence[$a] = @{}
        $any = $false
        foreach ($v in $script:Variants) {
            $p = Get-VariantPresence $ctx $a $v
            $presence[$a][$v] = $p
            if ($p -cne 'absent') { $any = $true }
        }
        $collected = ($a -ceq 'current') -or $M.Summary.Coverage.ContainsKey('temp_' + $a) -or $M.Temp.ContainsKey($a)
        if ($collected) { $collectedAliases.Add($a) }
        # D-05 (approved): a variant is excluded only after a confirmed complete search, which B0 v0.2.1-rc1
        # cannot show; every collected alias is evaluated for every variant.
        if ($collected) { $included.Add($a) }
        if (-not $any) { $ctx.Notes['ALIAS_WITHOUT_LAUNCHER_DATA'] = $true }
    }
    if ($included.Count -eq 0) { $included.Add('current') }

    # ---- per-source coverage records
    $records = New-Object 'System.Collections.Generic.List[object]'
    $addRec = {
        param([string]$Source, [string]$Alias, [string]$Variant, $Root, $Cov)
        # [string] parameters turn $null into '': restore $null for machine-wide / variant-less sources.
        # (a typed variable keeps its type, so untyped copies are used).
        $al = $Alias; if ([string]::IsNullOrEmpty($Alias)) { $al = $null }
        $va = $Variant; if ([string]::IsNullOrEmpty($Variant)) { $va = $null }
        $finalCov = $Cov
        if (-not $evidenceUsable) { $finalCov = $caseFail }
        $rec = @{ Source = $Source; Alias = $al; Variant = $va; Root = $Root; Collection = $finalCov; Coverage = (Join-Analysis $finalCov (Get-SourceAnalysis $Source $hstsMode)) }
        $records.Add($rec)
        return $rec
    }
    # P1-3: the bulk phase failed for another profile (profile_bulk_unavailable 'sid_<i> : ...'): that alias's bulk
    # caches are not complete. A record without a known alias blocks negatives (Get-IntegrityState).
    $bulkFailed = @{}
    foreach ($i in @($M.Issues.Items | Where-Object { $_.Code -ceq 'profile_bulk_unavailable' })) {
        if (($null -ne $i.BulkAlias) -and ($null -ne $M.Aliases[$i.BulkAlias])) { $bulkFailed[$i.BulkAlias] = $true; $ctx.Notes['PROFILE_BULK_UNAVAILABLE'] = $true }
    }
    foreach ($a in $included) {
        $phase = 'profile_priority'; if ($a -cne 'current') { $phase = 'other_profiles' }
        foreach ($v in $script:Variants) {
            if ($presence[$a][$v] -ceq 'absent') { $ctx.Notes['VARIANT_ABSENCE_UNCONFIRMED'] = $true }
            $base = $a + '_' + $v + '_'
            if ($manifestUsable) {
                [void](& $addRec 'hsts' $a $v $null (Get-FileCov $ctx ($base + 'hsts')))
                [void](& $addRec 'leveldb' $a $v $null (Get-TreeCov $ctx ($base + 'Local_Storage_leveldb') $phase))
                [void](& $addRec 'code_cache' $a $v $null (Get-TreeCov $ctx ($base + 'Code_Cache_js') $phase))
                $bulkKey = $base + 'Cache'; if ($M.Summary.Coverage.ContainsKey($base + 'full_tbs_cache')) { $bulkKey = $base + 'full_tbs_cache' }
                $bulkCov = Get-TreeCov $ctx $bulkKey 'bulk'
                if ($bulkFailed.ContainsKey($a)) { $bulkCov = Merge-Cov @($bulkCov, (New-Cov 'partial' 'collection_unavailable')) }
                [void](& $addRec 'http_cache' $a $v $null $bulkCov)
            }
            else { foreach ($s in @('hsts', 'leveldb', 'code_cache', 'http_cache')) { [void](& $addRec $s $a $v $null $manifestFail) } }
        }
    }
    foreach ($a in $collectedAliases) {
        [void](& $addRec 'temp' $a $null $null (Get-TempCov $ctx $a))
        [void](& $addRec 'hkcu_com' $a $null $null (Get-ComCov $ctx $a))
        if ($manifestUsable) { [void](& $addRec 'chrome_artifacts' $a $null $null (Get-ChromeArtifactsCov $ctx $a)) }
        else { [void](& $addRec 'chrome_artifacts' $a $null $null $manifestFail) }
    }
    if ($manifestUsable) {
        [void](& $addRec 'chrome_remnants' $null $null $null (Get-ChromeRemnantsCov $ctx))
        $dbg = Get-LauncherCov $ctx 'debug'
        $tiny = Get-LauncherCov $ctx 'tinyget'
    }
    else {
        [void](& $addRec 'chrome_remnants' $null $null $null $manifestFail)
        $dbg = @{ Agg = $manifestFail; Roots = 0; PerRoot = @{} }
        $tiny = @{ Agg = $manifestFail; Roots = 0; PerRoot = @{} }
    }
    $dbgRec = & $addRec 'launcher_debug' $null $null $null $dbg.Agg
    $tinyRec = & $addRec 'launcher_tinyget' $null $null $null $tiny.Agg
    [void](& $addRec 'dns_cache' $null $null $null (Get-SnapshotCov $ctx 'dns_cache' 'capture_live'))
    if ($hstsOn) {
        # the HSTS source records carry the UB5-C1-a per-variant coverage (parser report sources), never a merge of their own
        foreach ($rec in $records) {
            if ($rec.Source -cne 'hsts') { continue }
            $d = @($hsts.Diagnostics | Where-Object { ($_.alias -ceq $rec.Alias) -and ($_.variant -ceq $rec.Variant) })
            if ($d.Count -eq 1) { $rec.Coverage = New-Cov $d[0].hsts_coverage_status $d[0].hsts_coverage_reason; $rec.Analysis = 'implemented' }
            else { $rec.Coverage = New-Cov 'error' 'parser_error' }
        }
    }

    # ---- findings (check plan order)
    $findings = New-Object 'System.Collections.Generic.List[object]'
    foreach ($plan in $script:CheckPlan) {
        if ($plan.Per -ceq 'alias') {
            foreach ($a in $collectedAliases) {
                $sid = Get-SourceId $ctx $a
                $recs = @($records | Where-Object { ($_.Source -ceq $plan.Source) -and ($_.Alias -ceq $a) })
                if ($recs.Count -eq 0) { continue }
                if (($plan.Source -ceq 'hsts') -and $hstsOn) {
                    # UB5-C1-b: the UB5-C1-a candidate of this code x alias x variant (builder order: code -> alias -> variant)
                    foreach ($rec in $recs) {
                        $cand = @($hsts.Findings | Where-Object { ($_.alias -ceq $a) -and ($_.variant -ceq $rec.Variant) -and ($_.finding_code -ceq $plan.Code) })
                        if ($cand.Count -eq 1) { $findings.Add((Copy-UbFinding $cand[0].finding)) }
                        else { $findings.Add((New-Finding $plan 'indeterminate' (New-Cov 'error' 'parser_error') $sid $null 'unknown' $null 'unavailable')) }
                    }
                    continue
                }
                # an HSTS code is never evaluated while the connection is off or inconsistent (no partial connection)
                if (($plan.State -cne 'implemented') -or ($plan.Source -ceq 'hsts')) {
                    # one record per source record (per variant), so 'unsupported' is not hidden behind 'missing'
                    foreach ($rec in $recs) { Add-NotEvaluated $findings $plan $rec.Collection $sid }
                    continue
                }
                if ($plan.Source -ceq 'code_cache') {
                    foreach ($rec in $recs) {
                        $hits = @()
                        if ($evidenceUsable -and $manifestUsable) {
                            $ccCat = $a + '_' + $rec.Variant + '_Code_Cache_js'
                            $named = @((Get-Entries $M $ccCat) | Where-Object { ($_.Leaf -is [string]) -and ($script:CodeCacheKnownNames -contains $_.Leaf.ToLowerInvariant()) })
                            foreach ($e in $named) {
                                if ($e.Status -ceq 'RESOLVED') { $hits += , @{ Time = $e.SourceModifiedUtc; Unstable = $e.Unstable; Ei = (Get-HitEvidenceIntegrity $ctx $e) } }
                            }
                            $hits += (Get-UnverifiedPresence $ctx $named (Get-Issues $M $ccCat) 'code_cache_known_name')
                        }
                        Add-SearchResult $findings $plan $rec.Collection $sid $hits
                    }
                }
                elseif ($plan.Source -ceq 'chrome_artifacts') {
                    $rec = $recs[0]
                    $hits = @()
                    if ($evidenceUsable -and $manifestUsable) {
                        $named = @((Get-Entries $M ('chrome_artifacts_' + $a)) | Where-Object { $_.Hex64Dir -and ($_.Leaf -ceq 'platform_experience_helper.dll') })
                        foreach ($e in $named) {
                            if ($e.Status -ceq 'RESOLVED') { $hits += , @{ Time = $e.SourceModifiedUtc; Unstable = $e.Unstable; Ei = (Get-HitEvidenceIntegrity $ctx $e) } }
                        }
                        $hits += (Get-UnverifiedPresence $ctx $named (Get-Issues $M ('chrome_artifacts_' + $a)) 'peh_dll')
                    }
                    Add-SearchResult $findings $plan $rec.Collection $sid $hits
                }
                elseif ($plan.Source -ceq 'temp') {
                    $rec = $recs[0]
                    $hits = @()
                    if ($evidenceUsable -and $M.Temp.ContainsKey($a) -and (@('ok', 'limit') -ccontains $M.Temp[$a].Status)) {
                        foreach ($row in $M.Temp[$a].Rows) {
                            $isHit = $false
                            if ($plan.Code -ceq 'K2F_BCREDS_NAME_IN_TARGET_TEMP') { $isHit = ($row.Name -match $script:BcredsRx) }
                            else { $isHit = (($row.Name -match $script:ScreenRx) -or ($row.Name -match $script:KeyscanRx)) }
                            # A temp listing row is not an evidence copy: it cannot be verified on its own (P-9).
                            if ($isHit) { $hits += , @{ Time = $row.CreatedUtc; Unstable = $false; Ei = (Get-HitEvidenceIntegrity $ctx $null) } }
                        }
                    }
                    if ($evidenceUsable) {
                        # C2b-01: a matching name whose details could not be read (temp_metadata_failed) was listed all the same
                        $tn = @((Get-Issues $M ('temp_' + $a)) | Where-Object { $_.ContainsKey('Presence') -and ($null -ne $_.Presence) -and ($_.Presence.Kind -ceq 'temp_name') -and
                                $(if ($plan.Code -ceq 'K2F_BCREDS_NAME_IN_TARGET_TEMP') { $_.Presence.Key -match $script:BcredsRx } else { ($_.Presence.Key -match $script:ScreenRx) -or ($_.Presence.Key -match $script:KeyscanRx) }) })
                        $hits += (Get-UnverifiedPresence $ctx @() $tn 'temp_name')
                    }
                    Add-SearchResult $findings $plan $rec.Collection $sid $hits
                }
            }
        }
        elseif ($plan.Per -ceq 'root') {
            $src = $(if ($plan.Source -ceq 'launcher_debug') { $dbg } else { $tiny })
            if ($src.Roots -eq 0) { Add-NotEvaluated $findings $plan $(if ($evidenceUsable) { $src.Agg } else { $caseFail }) $null; continue }
            for ($n = 1; $n -le [Math]::Min($src.Roots, $script:MaxLauncherRoots); $n++) {
                $c = $src.PerRoot[$n]; if (-not $evidenceUsable) { $c = $caseFail }
                if ((-not $evidenceUsable) -or (-not $manifestUsable) -or ($plan.State -cne 'implemented')) { Add-NotEvaluated $findings $plan $c ('SRC_{0:D2}' -f $n); continue }
                Add-LauncherFindings $ctx $findings $plan $c $n ('SRC_{0:D2}' -f $n)
            }
        }
        else {
            $rec = @($records | Where-Object { $_.Source -ceq $plan.Source })[0]
            Add-NotEvaluated $findings $plan $rec.Collection $null
        }
    }

    # ---- scope
    $coreMap = [ordered]@{ code_cache = 'code_cache'; local_storage = 'leveldb'; transport_security = 'hsts'; temp = 'temp'; hkcu_com = 'hkcu_com'; known_dll_path = 'chrome_artifacts' }
    $core = [ordered]@{}
    foreach ($k in $coreMap.Keys) {
        $list = @($records | Where-Object { $_.Source -ceq $coreMap[$k] } | ForEach-Object { $_.Coverage })
        if ($k -ceq 'known_dll_path') { $list += @($records | Where-Object { $_.Source -ceq 'chrome_remnants' } | ForEach-Object { $_.Coverage }) }
        if ($list.Count -eq 0) { $list = @(New-Cov 'missing' 'source_missing') }
        $mc = Merge-Cov $list
        $core[$k] = [ordered]@{ coverage_status = $mc.Status; coverage_reason = $mc.Reason }
    }
    # UB5-C1-b: the UB5-C1-a CoreCoverage as is (never re-merged with Merge-Cov); the integrity gate below still applies
    if ($hstsOn) { $core['transport_security'] = [ordered]@{ coverage_status = $hsts.CoreCoverage.Status; coverage_reason = $hsts.CoreCoverage.Reason } }
    # P0-B: the primary record is complete only if the collection of every root AND the analysis of every verified copy
    # are complete (Get-LauncherRootAnalysis, the same merge the findings use). The launcher source records of the
    # parser report carry the same merged coverage.
    foreach ($lr in @(@{ Rec = $dbgRec; Src = $dbg; Name = 'launcher_debug' }, @{ Rec = $tinyRec; Src = $tiny; Name = 'launcher_tinyget' })) {
        if ((-not $evidenceUsable) -or (-not $manifestUsable) -or ($lr.Src.Roots -eq 0)) { continue }
        $pl = @($lr.Rec.Coverage)
        for ($n = 1; $n -le [Math]::Min($lr.Src.Roots, $script:MaxLauncherRoots); $n++) { $pl += (Get-LauncherRootAnalysis $ctx $lr.Name $lr.Src.PerRoot[$n] $n).Cov }
        $lr.Rec.Coverage = Merge-Cov $pl
    }
    $primary = $dbgRec.Coverage
    $tss =Get-TargetScopeStatus $ctx $included $dbg.Roots $evidenceUsable $manifestUsable

    $assessInput = [ordered]@{
        schema_version = $script:AssessInputSchema
        findings       = @($findings.ToArray())
        scope          = [ordered]@{
            target_scope_status    = $tss
            period_start_basis     = 'unknown'
            verified_first_use_utc = $null
            primary_log            = [ordered]@{ coverage_status = $primary.Status; coverage_reason = $primary.Reason; coverage_window = 'unknown'; covered_from_utc = $null }
            independent_supplement = $null
            core_sources           = $core
            deletion_attribution   = @('unknown')
            case_integrity         = $ci.Block
            collection             = (Get-CollectionInput $M)
        }
    }
    # C0-R01: negative evidence is allowed only when the root hash, the index syntax, the index content and
    # every copy hash are all verified. Positives are kept (their treatment is a pending decision, CR-C0-01).
    # The gate stays as a second line of defence next to the Assess input 0.2 checks (P-10).
    $assessInput = Invoke-NikkeIntegrityGate -AssessInput $assessInput -NegativeAllowed $integrity.NegativeAllowed
    if (-not $integrity.NegativeAllowed) { $ctx.Notes['INTEGRITY_GATE_NEGATIVES_BLOCKED'] = $true }
    $k2fShadow = Get-K2FShadowReport $ctx $records $integrity $assessInput   # K2F-S1: after the Assess input is final; never feeds it
    $tsShadow = Get-TsShadowReport $ctx $integrity                           # P3-S1: after the Assess input is final; never feeds it
    # C2b-01: the internal marker of presence-only findings is counted for the parser report and removed; the Assess input keeps its closed keys.
    $preservation = Get-PreservationState $M $assessInput
    foreach ($f in @($assessInput['findings'])) { if ($f.Contains('presence_only')) { $f.Remove('presence_only') } }
    $report = New-ParserReport $ctx $records $included $presence $tss $evidenceUsable $integrity $k2fShadow $tsShadow $preservation
    return @{ AssessInput = $assessInput; Report = $report }
}

# ---------------------------------------------------------------- input 0.2 (spec v0.2 section 3)
function Get-CaseIntegrityInput {
    <#
      scope.case_integrity (P-2..P-5). Closed values only. The Parser verifies; Assess decides (spec 2).
      G1-1: an external value that could not be compared is 'not_verifiable' (spec 3.1).
      G1-2: the internal manifest status 'error' (MANIFEST_ROOT_INCONSISTENT) is reported as 'integrity_error';
      the internal status and its warning are kept for the parser report.
      CaseOk = spec 3.5 case integrity (every X0 value except the two external comparisons), with the A02-R01 rule:
      root_hash_status=verified_external must agree with external_case_index_hash=match.
    #>
    param($M, $Integrity)
    $map = @{ match = 'match'; mismatch = 'mismatch'; not_provided = 'not_provided'; invalid = 'invalid'; not_verifiable = 'not_verifiable' }
    $extIdx = $map[[string]$M.Integrity.ExternalIndex]
    $extSum = $map[[string]$M.Integrity.ExternalSummary]
    $sumStatus = 'ok'
    if (-not $M.Summary.Present) { $sumStatus = 'missing' } elseif (-not $M.Summary.ParseOk) { $sumStatus = 'parse_error' }
    $man = $null
    if (@('ok', 'limit', 'missing', 'parse_error', 'integrity_error') -ccontains $M.Manifest.Status) { $man = $M.Manifest.Status }
    elseif ($M.Manifest.Status -ceq 'error') { $man = 'integrity_error' }   # G1-2 (approved option a)
    $cnt = $M.Integrity.IssuesCountConsistent
    $cntOk = [bool](($cnt -is [bool]) -and $cnt)   # P-4: null (count not checkable) is never true
    $root = $M.Integrity.RootHashStatus
    $block = [ordered]@{
        external_case_index_hash = $extIdx
        external_summary_hash    = $extSum
        root_hash_status         = $root
        summary_status           = $sumStatus
        index_syntax             = $Integrity.IndexSyntax
        index_content            = $Integrity.IndexContent
        copy_hash_failures       = $Integrity.CopyHashFailures
        manifest_status          = $man
        issues_status            = $M.Issues.Status
        issues_count_consistent  = $cntOk
        issue_records_invalid    = $M.Issues.InvalidEntries
        issue_codes_unrecognized = $M.Issues.UnknownCodes
        collector_version_status = $M.Summary.VersionStatus
        verified_by              = 'parser'   # audit metadata only (spec 2); never read by any decision
    }
    $consistent = (($root -ceq 'verified_external') -eq ($extIdx -ceq 'match'))
    $ok = (@('verified_external', 'consistent_internal_only') -ccontains $root) -and ($sumStatus -ceq 'ok') -and
        ($Integrity.IndexSyntax -ceq 'valid') -and ($Integrity.IndexContent -ceq 'verified') -and ($Integrity.CopyHashFailures -eq 0) -and
        ($man -ceq 'ok') -and ($M.Issues.Status -ceq 'ok') -and $cntOk -and ($M.Issues.InvalidEntries -eq 0) -and ($M.Issues.UnknownCodes -eq 0) -and
        ($M.Summary.VersionStatus -ceq 'known') -and $consistent
    return @{ Block = $block; CaseOk = [bool]$ok }
}

function Get-HitEvidenceIntegrity {
    <#
      findings[].evidence_integrity (P-9, spec 3.5) for one detected hit.
        verified   : case integrity holds AND this hit's own evidence copy is RESOLVED (copy hashes = manifest) AND the
                     case index lists that copy with the same hash (index present, not UNREADABLE).
        case_only  : case integrity holds, but this hit has no individually verified evidence copy (e.g. a temp row).
        unverified : otherwise.
      A RESOLVED copy elsewhere in the case never makes an unrelated finding verified.
    #>
    param($Ctx, $Entry)
    if (-not $Ctx.CaseOk) { return 'unverified' }
    if ($null -eq $Entry) { return 'case_only' }
    $M = $Ctx.M
    $k = ('evidence_files/' + $Entry.Rel).Replace('\', '/').ToLowerInvariant()   # same key as B0Case ConvertTo-BKey
    if (($Entry.Status -ceq 'RESOLVED') -and ($null -ne $Entry.Hash) -and $M.IndexMap.ContainsKey($k) -and ($M.IndexMap[$k] -ceq $Entry.Hash)) { return 'verified' }
    return 'case_only'
}

function Get-CollectionInput {
    <#
      scope.collection (P-7, P-8). aborted is false only for the boolean false in SUMMARY; a phase without a record
      is 'absent' (never assumed completed). options_not_run is display / audit only, not an interruption.
    #>
    param($M)
    $ab = $M.Summary.Flags['collection_aborted']
    $phases = [ordered]@{}
    foreach ($n in $script:CollectorPhases) {
        $v = 'absent'
        if (($M.Runtime.Status -ceq 'ok') -and $M.Runtime.Phases.ContainsKey($n)) { $v = $M.Runtime.Phases[$n] }
        $phases[$n] = $v
    }
    $opt = New-Object 'System.Collections.Generic.List[string]'
    if ($M.Summary.Coverage.ContainsKey('other_profiles') -and ($M.Summary.Coverage['other_profiles'] -ceq 'not_collected_default')) { $opt.Add('other_profiles') }
    if (@($M.Issues.Items | Where-Object { $_.Code -ceq 'advanced_requires_admin' }).Count -gt 0) { $opt.Add('advanced_metadata') }
    $br = $M.Summary.Flags['budget_reached']; if (-not ($br -is [bool])) { $br = $null }
    return [ordered]@{
        aborted         = (-not (($ab -is [bool]) -and (-not $ab)))
        runtime_status  = $M.Runtime.Status
        phases          = $phases
        options_not_run = @($opt.ToArray())
        budget_reached  = $br
    }
}

function Get-TargetScopeStatus {
    <#
      resolved only if: a launcher root was found, the profile index was read, the 'current' alias is
      attributed, and EVERY S-1-5-21 profile is either the collector's own or was collected (temp_sid_N
      present) without a contradicted attribution and without a profile_unavailable issue.
      Which SID actually ran the launcher needs debug.log/tinyget parsing (not in C0).
    #>
    param($Ctx, $Included, [int]$Roots, [bool]$EvidenceUsable, [bool]$ManifestUsable)
    $M = $Ctx.M
    if ((-not $EvidenceUsable) -or (-not $ManifestUsable) -or ($Roots -eq 0) -or ($M.Profiles.Status -cne 'ok')) { return 'unresolved' }
    $cur = $M.Aliases['current']
    if (($null -eq $cur) -or ($null -eq $cur.SidOrdinal)) { return 'unresolved' }
    $unavailable = @($M.Issues.Items | Where-Object { $_.Code -ceq 'profile_unavailable' } | ForEach-Object { $_.ProfileIndex })
    $limit = @($M.Issues.Items | Where-Object { $_.Code -ceq 'profile_count_limit' }).Count -gt 0
    if ($limit) { return 'partially_resolved' }
    for ($n = 1; $n -le $M.Profiles.OtherRowCount; $n++) {
        $a = 'sid_' + $n
        if (-not ($M.Summary.Coverage.ContainsKey('temp_' + $a))) { return 'partially_resolved' }
        if ($unavailable -contains $n) { return 'partially_resolved' }
        $al = $M.Aliases[$a]
        if (($null -eq $al) -or ($null -eq $al.SidOrdinal)) { return 'partially_resolved' }
    }
    return 'resolved'
}

# G4-A1 (shadow): per-copy analysis hint of the B4 / B6 results that could not be read or analysed.
$script:ChromiumReadHint = @{
    limit_file = @('partial', 'limit_reached'); limit_total = @('partial', 'limit_reached'); read_error = @('partial', 'collection_unavailable')
    hash_changed = @('partial', 'source_changed_during_scan'); parser_error = @('partial', 'parser_error'); expected_keys_invalid = @('partial', 'parser_error')
}
$script:ChromiumReadStatus = @('analysed', 'not_target_name', 'limit_file', 'limit_total', 'read_error', 'hash_changed', 'parser_error', 'expected_keys_invalid')
# Reasons the B4 / B6 hints use that ReasonOrder does not list, ranked before 'none'.
$script:ChromiumHintReasonOrder = @(@($script:ReasonOrder | Where-Object { $_ -cne 'none' }) + @('unsupported_version', 'compressed_unparsed', 'none'))

function Merge-ChromiumHint {
    <# Worst status, then the most severe reason (Merge-Cov rule with the B4 / B6 reasons). $null when nothing was attempted. #>
    param($List)
    $items = @($List)
    if ($items.Count -eq 0) { return $null }
    $worst = $items[0][0]
    foreach ($c in $items) { if ($script:StatusSeverity[$c[0]] -gt $script:StatusSeverity[$worst]) { $worst = $c[0] } }
    $reasons = @($items | Where-Object { $_[0] -ceq $worst } | ForEach-Object { $_[1] })
    $reason = 'none'
    foreach ($r in $script:ChromiumHintReasonOrder) { if ($reasons -ccontains $r) { $reason = $r; break } }
    return [ordered]@{ coverage_status = $worst; coverage_reason = $reason }
}

function Get-ChromiumShadowReport {
    <#
      G4-A1: parser report view of M.ChromiumStores - fixed codes and counters per alias / variant only (no URL,
      origin, key, value, file name or byte). mode = shadow: nothing here feeds the Assess input (findings, coverage,
      core_sources) and the E3 candidates stay held (e3_integration). analysis_hint is the merged per-copy hint of
      the copies that were attempted; it is not a coverage of the source and never makes a negative.
    #>
    param($M)
    $S = $M.ChromiumStores
    $aliasOrder = @($M.Aliases.Keys | Sort-Object { if ($_ -ceq 'current') { 0 } else { [int]$_.Substring(4) } })
    $out = [ordered]@{ code_cache = @(); leveldb = @() }
    foreach ($store in @('code_cache', 'leveldb')) {
        $list = $(if ($store -ceq 'code_cache') { $S.CodeCache } else { $S.LevelDb })
        $groups = [ordered]@{}
        foreach ($it in $list) {
            $g = $it.Alias + '|' + $it.Variant
            if (-not $groups.Contains($g)) { $groups[$g] = New-Object System.Collections.ArrayList }
            [void]$groups[$g].Add($it)
        }
        $keysSorted = @($groups.Keys | Sort-Object { $p = $_.Split('|'); ([array]::IndexOf($aliasOrder, $p[0]) * 10) + [array]::IndexOf($script:Variants, $p[1]) })
        foreach ($g in $keysSorted) {
            $items = $groups[$g]; $p = $g.Split('|')
            $sid = Get-SourceId @{ M = $M } $p[0]
            $rs = [ordered]@{}; foreach ($k in $script:ChromiumReadStatus) { $rs[$k] = 0 }
            $hints = @()
            foreach ($it in $items) {
                $rs[$it.Status]++
                if ($it.Status -ceq 'analysed') { $hints += , @($it.Result.CoverageHint.Status, $it.Result.CoverageHint.Reason) }
                elseif ($script:ChromiumReadHint.ContainsKey($it.Status)) { $hints += , $script:ChromiumReadHint[$it.Status] }
            }
            $res = @($items | Where-Object { $_.Status -ceq 'analysed' } | ForEach-Object { $_.Result })
            $row = [ordered]@{ source_id = $sid; variant = $p[1]; files = $items.Count; read_status = $rs }
            if ($store -ceq 'code_cache') {
                $fs = [ordered]@{}; foreach ($k in @('analysed', 'not_entry_file', 'truncated', 'format_invalid', 'unsupported_version', 'limit')) { $fs[$k] = @($res | Where-Object { $_.Status -ceq $k }).Count }
                $row.file_status = $fs
                $row.known_name = @($res | Where-Object { $_.Name.KnownName }).Count
                $row.key_verified_candidates = @($res | Where-Object { $_.Candidate.KeyVerified }).Count
                $row.name_key_inconsistent = @($res | Where-Object { $_.Reason -ceq 'NAME_KEY_INCONSISTENT' }).Count
            }
            else {
                $fk = [ordered]@{}; foreach ($k in @('log', 'ldb', 'sst')) { $fk[$k] = @($items | Where-Object { ($_.Status -ceq 'analysed') -and ($_.FileKind -ceq $k) }).Count }
                $row.file_kind = $fk
                $fs = [ordered]@{}; foreach ($k in @('analysed', 'raw_only', 'limit')) { $fs[$k] = @($res | Where-Object { $_.Status -ceq $k }).Count }
                $row.file_status = $fs
                $row.raw_string_files = @($res | Where-Object { $_.Candidate.RawString }).Count
                $row.key_valid_origin_unverified_files = @($res | Where-Object { $_.Candidate.KeyValid -ceq 'origin_unverified' }).Count
                $row.key_valid_e3_candidate_files = @($res | Where-Object { $_.Candidate.KeyValid -ceq 'e3_candidate' }).Count
            }
            $row.analysis_hint = Merge-ChromiumHint $hints
            $out[$store] += , $row
        }
    }
    return [ordered]@{
        mode                   = 'shadow_not_used_in_assess_input'
        e3_integration         = 'held_real_format_unverified'
        code_cache_expected_keys = $S.ExpectedKeys
        total_limit_reached    = [bool]$S.TotalLimitReached
        code_cache             = @($out.code_cache)
        leveldb                = @($out.leveldb)
    }
}

# R1-a: variant observation (diagnostic only; nothing here feeds the Assess input, coverage or core_sources).
$script:VariantObsSources = [ordered]@{ hsts = 'hsts'; leveldb = 'Local_Storage_leveldb'; code_cache = 'Code_Cache_js' }
$script:VariantObsBasisOrder = @('RESOLVED_COPY_PRESENT', 'ENTRIES_WITHOUT_RESOLVED_COPY', 'ALL_SOURCES_MISSING', 'COPY_FAILED', 'COPY_UNSTABLE', 'ISSUE_RECORDED',
    'COVERAGE_PARTIAL', 'COVERAGE_UNSAFE', 'COLLECTION_ABORTED', 'PHASE_NOT_COMPLETED', 'COVERAGE_VALUE_UNRECOGNIZED', 'COVERAGE_RECORD_ABSENT', 'EMPTY_TREE',
    'SUMMARY_UNREADABLE', 'RUNTIME_RECORD_UNAVAILABLE', 'PHASE_RECORD_ABSENT', 'EVIDENCE_UNUSABLE', 'MANIFEST_NOT_COMPLETE', 'CASE_NEGATIVE_NOT_ALLOWED')

function Test-PhaseExplicitlyCompleted {
    <# R1-a: true only for an explicit 'completed' record of a readable runtime file. Unlike Test-PhaseOk there is no
       fallback on the collection_aborted flag: a missing or unreadable record is never taken as completion. #>
    param($M, [string]$Phase)
    return (($M.Runtime.Status -ceq 'ok') -and ($M.Runtime.Phases[$Phase] -ceq 'completed'))
}

function Get-CollectorValueClass {
    <# SUMMARY coverage value of one per-variant category: no_record | missing | attempted | partial | unsafe | unrecognized
       (R1-a; also used by P3-S1). #>
    param($M, [string]$Category)
    $v = $null; if ($M.Summary.Coverage.ContainsKey($Category)) { $v = $M.Summary.Coverage[$Category] }
    if ($null -eq $v) { return 'no_record' }
    if ($v -ceq 'missing') { return 'missing' }
    if ($v -ceq 'attempted') { return 'attempted' }
    if (@('partial_budget', 'partial_depth', 'partial_unreadable') -ccontains $v) { return 'partial' }
    if (@('unsafe_overlap', 'unsafe_path') -ccontains $v) { return 'unsafe' }
    return 'unrecognized'
}

function Get-VariantObservation {
    <#
      R1-a: what the collected case shows for one alias x launcher variant. Only the variant's own HSTS / Local Storage
      LevelDB / Code Cache categories are used (never the HTTP cache or other categories).
        presence_evidence  : resolved_copy | collector_record_only | none_observed | unknown
        collection_quality : complete (every check evaluated, no fault) | incomplete (known fault) | unknown (not evaluable)
        observed_state     : collected_unusable > collection_incomplete > presence_observed >
                             not_observed_in_collected_scope > undetermined (first that applies)
      not_observed_in_collected_scope = nothing of this variant in the collected case; it never means the variant was not
      installed, now or before (absence_scope / past_presence_excluded). It is not a negative and changes no coverage.
    #>
    param($Ctx, [string]$Alias, [string]$Variant, [bool]$EvidenceUsable, $Integrity)
    $M = $Ctx.M
    $phase = 'profile_priority'; if ($Alias -cne 'current') { $phase = 'other_profiles' }
    $basis = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $fault = $false; $unknown = $false
    # S2-SAFE H01: the R1-a section is connection-independent (C1B-S1-12: identical on and off), so hsts always shows the
    # off value here (Get-SourceAnalysis 'off' = not_implemented); $script:Analysis.hsts is not read.
    $src = [ordered]@{}
    $resolved = 0; $entries = 0; $missing = 0; $recordSeen = $false; $recordUnknown = $false
    foreach ($s in $script:VariantObsSources.Keys) {
        $cat = $Alias + '_' + $Variant + '_' + $script:VariantObsSources[$s]
        $cls = Get-CollectorValueClass $M $cat
        $es = Get-Entries $M $cat          # comma-wrapped array: assign, do not wrap in @()
        $r = @($es | Where-Object { $_.Status -ceq 'RESOLVED' })
        $nf = $es.Count - $r.Count
        $nu = @($r | Where-Object { $_.Unstable }).Count
        $iss = Get-Issues $M $cat; $ni = $iss.Count
        $resolved += $r.Count; $entries += $es.Count
        if ($cls -ceq 'missing') { $missing++ }
        if ($nf -gt 0) { [void]$basis.Add('COPY_FAILED'); $fault = $true }
        if ($nu -gt 0) { [void]$basis.Add('COPY_UNSTABLE'); $fault = $true }
        if ($ni -gt 0) { [void]$basis.Add('ISSUE_RECORDED'); $fault = $true }
        switch -CaseSensitive ($cls) {
            'partial'      { [void]$basis.Add('COVERAGE_PARTIAL'); $fault = $true; $recordSeen = $true }
            'unsafe'       { [void]$basis.Add('COVERAGE_UNSAFE'); $fault = $true; $recordSeen = $true }
            'unrecognized' { [void]$basis.Add('COVERAGE_VALUE_UNRECOGNIZED'); $unknown = $true; $recordUnknown = $true }
            'attempted'    { $recordSeen = $true; if ($es.Count -eq 0) { [void]$basis.Add('EMPTY_TREE'); $unknown = $true } }
            'no_record'    {
                # No key is written for an existing TransportSecurity file (its copy is the record); anything else is unknown.
                if (-not (($s -ceq 'hsts') -and ($es.Count -gt 0))) { [void]$basis.Add('COVERAGE_RECORD_ABSENT'); $unknown = $true; $recordUnknown = $true }
            }
        }
        $src[$s] = [ordered]@{ collector_value = $cls; resolved = $r.Count; failed = $nf; unstable = $nu; issues = $ni; analysis = (Get-SourceAnalysis $s 'off') }
    }
    # case- and phase-level conditions
    if (-not $M.Summary.ParseOk) { [void]$basis.Add('SUMMARY_UNREADABLE'); $unknown = $true }
    elseif ($M.Summary.Flags['collection_aborted'] -eq $true) { [void]$basis.Add('COLLECTION_ABORTED'); $fault = $true }
    $phaseExplicit = Test-PhaseExplicitlyCompleted $M $phase
    if ($M.Runtime.Status -cne 'ok') { [void]$basis.Add('RUNTIME_RECORD_UNAVAILABLE'); $unknown = $true }
    elseif ($M.Runtime.Phases[$phase] -ceq 'not_completed') { [void]$basis.Add('PHASE_NOT_COMPLETED'); $fault = $true }
    elseif (-not $phaseExplicit) { [void]$basis.Add('PHASE_RECORD_ABSENT'); $unknown = $true }
    if (-not $EvidenceUsable) { [void]$basis.Add('EVIDENCE_UNUSABLE'); $unknown = $true }
    if ($M.Manifest.Status -cne 'ok') { [void]$basis.Add('MANIFEST_NOT_COMPLETE'); $unknown = $true }

    $quality = 'complete'
    if ($fault) { $quality = 'incomplete' } elseif ($unknown) { $quality = 'unknown' }
    $presence = 'unknown'
    if ($resolved -gt 0) { $presence = 'resolved_copy'; [void]$basis.Add('RESOLVED_COPY_PRESENT') }
    elseif (($entries -gt 0) -or $recordSeen) { $presence = 'collector_record_only' }
    elseif (($missing -eq $script:VariantObsSources.Count) -and (-not $recordUnknown)) { $presence = 'none_observed'; [void]$basis.Add('ALL_SOURCES_MISSING') }
    if (($entries -gt 0) -and ($resolved -eq 0)) { [void]$basis.Add('ENTRIES_WITHOUT_RESOLVED_COPY') }

    $negOk = [bool]$Integrity.NegativeAllowed
    $state = 'undetermined'
    if (($entries -gt 0) -and ($resolved -eq 0)) { $state = 'collected_unusable' }
    elseif ($quality -ceq 'incomplete') { $state = 'collection_incomplete' }
    elseif (($presence -ceq 'resolved_copy') -and ($quality -ceq 'complete')) { $state = 'presence_observed' }
    elseif (($presence -ceq 'none_observed') -and ($quality -ceq 'complete')) {
        # all five conditions: explicit phase completion, three sources missing, no entry, no issue (both part of
        # quality = complete / presence = none_observed), and the case-wide integrity gate (NegativeAllowed).
        if ($phaseExplicit -and ($entries -eq 0) -and $EvidenceUsable -and ($M.Manifest.Status -ceq 'ok') -and $negOk) { $state = 'not_observed_in_collected_scope' }
        elseif (-not $negOk) { [void]$basis.Add('CASE_NEGATIVE_NOT_ALLOWED') }
    }
    $hstsMissing = ($src.hsts.collector_value -ceq 'missing') -and ($src.hsts.resolved -eq 0) -and ($src.hsts.failed -eq 0) -and ($src.hsts.issues -eq 0) -and
        (($src.leveldb.resolved + $src.code_cache.resolved) -gt 0) -and $phaseExplicit
    $b4 = @($M.ChromiumStores.CodeCache | Where-Object { ($_.Alias -ceq $Alias) -and ($_.Variant -ceq $Variant) -and ($_.Status -ceq 'analysed') }).Count
    $b6 = @($M.ChromiumStores.LevelDb | Where-Object { ($_.Alias -ceq $Alias) -and ($_.Variant -ceq $Variant) -and ($_.Status -ceq 'analysed') }).Count
    return [ordered]@{
        source_id                            = (Get-SourceId $Ctx $Alias)
        variant                              = $Variant
        observed_state                       = $state
        presence_evidence                    = $presence
        collection_quality                   = $quality
        state_basis                          = @($script:VariantObsBasisOrder | Where-Object { $basis.Contains($_) })
        phase_explicitly_completed           = [bool]$phaseExplicit
        hsts_file_missing_in_present_variant = [bool]$hstsMissing
        sources                              = $src
        analysability                        = [ordered]@{ resolved_copies = $resolved; failed_copies = ($entries - $resolved); b4_files_analysed = $b4; b6_files_analysed = $b6 }
        absence_scope                        = 'at_collection_time_only'
        past_presence_excluded               = $false
    }
}

function Get-VariantObservationReport {
    <# R1-a parser report section: one row per alias x variant (diagnostic; never used for a negative). #>
    param($Ctx, [bool]$EvidenceUsable, $Integrity)
    $rows = @()
    foreach ($a in @($Ctx.M.Aliases.Keys | Sort-Object { if ($_ -ceq 'current') { 0 } else { [int]$_.Substring(4) } })) {
        foreach ($v in $script:Variants) { $rows += , (Get-VariantObservation $Ctx $a $v $EvidenceUsable $Integrity) }
    }
    return [ordered]@{ mode = 'diagnostic_not_used_in_assess_input'; case_negative_allowed = [bool]$Integrity.NegativeAllowed; rows = $rows }
}

# K2F-S1: K2F residual as a parser report diagnostic (shadow). Nothing here feeds the Assess input, coverage, X level
# or the check plan. Fixed key set in every state; only allowlisted fields of the K2F result are copied (no subject
# detail, no time value, no free text). E3 stays disabled (the K2F module has no switch for it).
$script:K2FFindingKeys = @('check_id', 'finding_code', 'proposition', 'finding_status', 'coverage_status', 'coverage_reason', 'evidence_grade',
    'proposition_status', 'persistence_detail', 'source_id', 'evidence_integrity', 'evidence_group', 'e3_evaluation', 'e3_blockers', 'coverage_warning')
$script:K2FGroupKeys = @('group_id', 'source_id', 'scope', 'members', 'correlation', 'copies_unverified', 'max_grade', 'e3_candidate', 'detected_propositions', 'e3_blockers')
$script:K2FPropKeys = @('proposition_status', 'max_grade', 'candidate_group_count', 'e3_candidate_group_count', 'evaluated')

function Copy-K2FKeys {
    param($Src, [string[]]$Keys)
    $o = [ordered]@{}
    foreach ($k in $Keys) { $v = $null; if ($Src.Contains($k)) { $v = $Src[$k] }; if ($v -is [array]) { $o[$k] = @($v) } else { $o[$k] = $v } }
    return $o
}

function Get-K2FShadowReport {
    <#
      K2F-S1 status: analysed | observation_unavailable (stage 1 failed: error_code K2F_*) | result_error (stage 2 failed).
      Inputs are the builder's existing evaluations, passed unchanged:
        RegistryPhase   : 'completed' only for an explicit runtime record (Test-PhaseExplicitlyCompleted, no Test-PhaseOk
                          fallback); an explicit other value is 'not_completed'; no readable record is 'unknown'.
        ChromeArtifacts / ChromeRemnants : the record collection coverage (Get-ChromeArtifactsCov / Get-ChromeRemnantsCov,
                          caseFail when the evidence is unusable), before the analysis join.
        EvidenceIntegrity : Get-HitEvidenceIntegrity per chrome_artifacts_* / chrome_remnants manifest entry.
        CaseOk / NegativeAllowed : $Ctx.CaseOk and $Integrity.NegativeAllowed as they are (real [bool]; no cast).
      P3-02 overlap: the Assess input keeps the existing PEH_64HEX_DLL_PRESENT finding; the K2F counts are not additive.
    #>
    param($Ctx, $Records, $Integrity, $AssessInput)
    $M = $Ctx.M
    $p302 = (@($AssessInput.findings | Where-Object { ($_.finding_code -ceq 'PEH_64HEX_DLL_PRESENT') -and ($_.finding_status -ceq 'detected') }).Count -gt 0)
    $out = [ordered]@{
        mode = 'shadow_not_used_in_assess_input'; status = 'observation_unavailable'; error_code = $null
        e3_enabled = $false; load_evaluated = $false; current_state_evaluated = $false; real_format_verified = $false
        schema_version = $null; module_version = $null; coverage_warning = $null; inputs = $null; propositions = $null
        findings = @(); evidence_groups = @(); counters = $null
        assess_p3_02_detected = $p302; k2f_peh_dll_groups = 0; overlaps_assess_p3_02 = $false; counts_additive_with_assess = $false
        notes = @()
    }
    if ($null -eq $M.K2FObservation) {
        $code = [string]$M.K2FObservationStatus; if ($code -cnotmatch '^K2F_[A-Z0-9_]{1,40}$') { $code = 'K2F_OBSERVATION_NOT_RUN' }
        $out.error_code = $code
        return $out
    }
    $phase = 'unknown'
    if ($M.Runtime.Status -ceq 'ok') { if (Test-PhaseExplicitlyCompleted $M 'registry') { $phase = 'completed' } elseif ($M.Runtime.Phases.ContainsKey('registry')) { $phase = 'not_completed' } }
    $art = @{}; $rem = $null
    foreach ($rec in $Records) {   # List[object]: iterate it directly (wrapping it in @() fails on PS 5.1)
        if (($rec.Source -ceq 'chrome_artifacts') -and ($rec.Alias -is [string])) { $art[$rec.Alias] = $rec.Collection }
        elseif (($rec.Source -ceq 'chrome_remnants') -and ($null -eq $rem)) { $rem = $rec.Collection }
    }
    $ei = @{}
    foreach ($en in $M.Manifest.Entries) { if (($en.Category -is [string]) -and ($en.Category -cmatch '^chrome_(artifacts_(current|sid_[0-9]{1,3})|remnants)$')) { $ei[[string]$en.Index] = Get-HitEvidenceIntegrity $Ctx $en } }
    try {
        $r = Get-NikkeK2FResidualResult -Observation $M.K2FObservation -Coverage @{ RegistryPhase = $phase; ChromeArtifacts = $art; ChromeRemnants = $rem } `
            -EvidenceIntegrity $ei -CaseOk $Ctx.CaseOk -NegativeAllowed $Integrity.NegativeAllowed -CollectionUtc $M.Summary.CollectionUtc
    }
    catch {
        $code = [string]$_.Exception.Message; if ($code -cnotmatch '^K2F_[A-Z0-9_]{1,40}$') { $code = 'K2F_INTERNAL_ERROR' }
        $out.status = 'result_error'; $out.error_code = $code
        return $out
    }
    $out.status = 'analysed'
    $out.e3_enabled = [bool]$r.e3_enabled; $out.load_evaluated = [bool]$r.load_evaluated; $out.current_state_evaluated = [bool]$r.current_state_evaluated
    $out.schema_version = $r.schema_version; $out.module_version = $r.module_version; $out.coverage_warning = [bool]$r.coverage_warning
    $out.inputs = Copy-K2FKeys $r.inputs @('com_snapshot', 'profile_index', 'registry_phase', 'case_integrity_ok', 'negatives_allowed')
    $props = [ordered]@{}; foreach ($p in @($r.propositions.Keys)) { $props[$p] = Copy-K2FKeys $r.propositions[$p] $script:K2FPropKeys }
    $out.propositions = $props
    $out.findings = @(@($r.findings) | ForEach-Object { Copy-K2FKeys $_ $script:K2FFindingKeys })
    $out.evidence_groups = @(@($r.evidence_groups) | ForEach-Object { Copy-K2FKeys $_ $script:K2FGroupKeys })
    $out.counters = Copy-K2FKeys $r.counters @($r.counters.Keys)
    $peh = @(@($r.evidence_groups) | Where-Object { @($_['members']) -ccontains 'peh_dll' }).Count
    $out.k2f_peh_dll_groups = $peh
    $out.overlaps_assess_p3_02 = ($p302 -and ($peh -gt 0))
    $out.notes = @(@($r.notes) + @('COUNTS_NOT_ADDITIVE_WITH_ASSESS_P3_02', 'REAL_FORMAT_UNVERIFIED', 'SHADOW_NOT_USED_IN_ASSESS_INPUT') | Sort-Object -Unique)
    return $out
}

# P3-S1: TransportSecurity (HSTS) analysis as a parser report diagnostic (shadow). Nothing here feeds the Assess input,
# coverage, core_sources, the check plan (HSTS_* stay awaiting_real_data), $script:Analysis.hsts or the X level (U-P3-01
# pending). Only fixed codes, counts and booleans of the P3 result are copied: no host key, host name, time value, path
# or file content. A match never shows C2 contact, agent execution or exfiltration; an absence never shows that there
# was no past contact. The P3 result contract is kept (Ioc.Status present | noncanonical_only | absent | unknown).
$script:TsIocRefs = [ordered]@{ insightjs_com = 'HSTS_INSIGHTJS_COM'; analytics_insightjs_com = 'HSTS_ANALYTICS_INSIGHTJS_COM'; insightjs_org = 'U_P3_02_DIAGNOSTIC_CANDIDATE' }
$script:TsSchemaTokens = @{ 'nikke-p3-transportsecurity-analysis/0.1' = 'p3_transportsecurity_analysis_0_1' }
$script:TsEvidenceStates = @('analysed_complete', 'analysed_partial', 'analysis_unavailable', 'not_collected', 'source_missing_at_collection', 'integrity_insufficient', 'ambiguous_multiple_copies')
$script:TsIocSummaries = @('match_candidate', 'noncanonical_match_only', 'not_detected_in_copy', 'undetermined', 'not_analysed')
$script:TsBasisOrder = @('MULTIPLE_COPIES', 'COPY_NOT_RESOLVED', 'COPY_CHANGED_AFTER_VERIFICATION', 'READ_FAILED', 'FILE_LIMIT', 'ANALYSER_ERROR', 'SCHEMA_UNSUPPORTED',
    'IOC_COVERAGE_INCOMPLETE', 'ISSUE_RECORDED', 'COLLECTOR_VALUE_NOT_ATTEMPTED', 'COPY_NOT_VERIFIED', 'CASE_NEGATIVE_NOT_ALLOWED')

function Get-TsCode {
    <# a P3 fixed code (or $null); anything else becomes 'unrecognized' #>
    param($V, [string]$Rx = '^[a-z0-9_]{1,40}$')
    if ($null -eq $V) { return $null }
    if (($V -is [string]) -and ($V -cmatch $Rx)) { return $V }
    return 'unrecognized'
}
function Copy-TsCounts {
    <# ordered map of fixed-code -> integer (P3 count maps); keys that are not fixed codes are dropped #>
    param($Src)
    if ($null -eq $Src) { return $null }
    $o = [ordered]@{}
    foreach ($k in @($Src.Keys)) { if (($k -is [string]) -and ($k -cmatch '^[a-z0-9_]{1,40}$')) { $v = $Src[$k]; if ($null -eq $v) { $o[$k] = $null } else { $o[$k] = [long]$v } } }
    return $o
}

function Get-TsShadowRow {
    param($Ctx, [string]$Alias, [string]$Variant, $Integrity)
    $M = $Ctx.M
    $cat = $Alias + '_' + $Variant + '_hsts'
    $es = Get-Entries $M $cat          # comma-wrapped array: assign, do not wrap in @()
    $res = @($es | Where-Object { $_.Status -ceq 'RESOLVED' })
    $items = @($M.TransportSecurity.Items | Where-Object { ($_.Alias -ceq $Alias) -and ($_.Variant -ceq $Variant) })
    $cv = Get-CollectorValueClass $M $cat
    $iss = (Get-Issues $M $cat).Count
    $basis = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $row = [ordered]@{
        source_id = (Get-SourceId $Ctx $Alias); variant = $Variant
        collector_value = $cv; manifest_entries = $es.Count; resolved_copies = $res.Count; failed_copies = ($es.Count - $res.Count); issues = $iss
        read_status = 'not_read'; error_code = $null; evidence_state = $null; evidence_integrity = $null
        analysis_status = $null; reference_time = $null; format = $null; entries = $null
        hsts_state_at_collection_time = $null; time_consistency = $null
        ioc = @(); ioc_summary = 'not_analysed'; ioc_summary_basis = @(); analyser_notes = @()
    }
    $it = $null
    if ($items.Count -gt 1) { $row.read_status = 'multiple_copies'; $row.evidence_state = 'ambiguous_multiple_copies'; [void]$basis.Add('MULTIPLE_COPIES') }
    elseif ($items.Count -eq 1) { $it = $items[0]; $row.read_status = $it.Status; $row.error_code = Get-TsCode $it.ErrorCode '^P3_[A-Z0-9_]{1,40}$' }
    elseif ($es.Count -gt 0) { $row.read_status = 'copy_not_resolved'; $row.evidence_state = 'integrity_insufficient'; [void]$basis.Add('COPY_NOT_RESOLVED') }
    elseif ($cv -ceq 'missing') { $row.evidence_state = 'source_missing_at_collection' }
    else { $row.evidence_state = 'not_collected' }

    $r = $null
    if ($null -ne $it) {
        $en = @($M.Manifest.Entries | Where-Object { $_.Index -eq $it.EntryIndex })
        if ($en.Count -eq 1) { $row.evidence_integrity = Get-HitEvidenceIntegrity $Ctx $en[0] }
        switch -CaseSensitive ([string]$it.Status) {
            'analysed'     { $r = $it.Result }
            'hash_changed' { $row.evidence_state = 'integrity_insufficient'; [void]$basis.Add('COPY_CHANGED_AFTER_VERIFICATION') }
            'limit_file'   { $row.evidence_state = 'analysis_unavailable'; [void]$basis.Add('FILE_LIMIT') }
            'read_error'   { $row.evidence_state = 'analysis_unavailable'; [void]$basis.Add('READ_FAILED') }
            default        { $row.evidence_state = 'analysis_unavailable'; [void]$basis.Add('ANALYSER_ERROR') }
        }
        if (($null -ne $r) -and (-not $script:TsSchemaTokens.ContainsKey([string]$r.Schema))) {
            $r = $null; $row.read_status = 'schema_unsupported'; $row.evidence_state = 'analysis_unavailable'; [void]$basis.Add('SCHEMA_UNSUPPORTED')
        }
    }
    if ($null -ne $r) {
        $row.analysis_status = Get-TsCode $r.Status
        if ($row.analysis_status -ceq 'completed') { $row.evidence_state = 'analysed_complete' }
        elseif ($row.analysis_status -ceq 'completed_with_gaps') { $row.evidence_state = 'analysed_partial' }
        else { $row.evidence_state = 'analysis_unavailable'; [void]$basis.Add('FILE_LIMIT') }   # P3 'limit'
        $row.reference_time = Get-TsCode $r.ReferenceTime
        $row.format = [ordered]@{ encoding = (Get-TsCode $r.Format.encoding); json = (Get-TsCode $r.Format.json); format_class = (Get-TsCode $r.Format.format_class) }
        if ($null -ne $r.Structure) {
            $st = $r.Structure
            $row.entries = [ordered]@{ total = [long]$st.entries_total; examined = [long]$st.entries_examined; structurally_valid_v2 = [long]$st.entries_structurally_valid_v2; invalid = [long]$st.entries_invalid }
            $row.hsts_state_at_collection_time = Copy-TsCounts $st.hsts_state_at_collection_time
            $tc = $st.time_consistency
            $row.time_consistency = [ordered]@{ entries_checked = [long]$tc.entries_checked; entries_not_checked = [long]$tc.entries_not_checked; legacy_not_checked = [long]$tc.legacy_not_checked
                no_anomaly_found = $(if ($null -eq $tc.no_anomaly_found) { $null } else { [long]$tc.no_anomaly_found }); anomaly_found = [long]$tc.anomaly_found; anomalies = (Copy-TsCounts $tc.anomalies) }
        }
        $row.analyser_notes = @(@($r.Notes) | ForEach-Object { Get-TsCode $_ '^[A-Z0-9_]{1,64}$' })
        $iocRows = @()
        foreach ($k in $script:TsIocRefs.Keys) {
            $i = $null; if ($r.Ioc.Contains($k)) { $i = $r.Ioc[$k] }
            if ($null -eq $i) { $iocRows += , ([ordered]@{ ref = $script:TsIocRefs[$k]; role = $null; status = 'unknown'; count = $null; count_basis = 'not_available'; noncanonical_count = $null; coverage = 'unknown'; coverage_gaps = @('RESULT_MISSING'); max_grade_hint = $null }); continue }
            $iocRows += , ([ordered]@{
                    ref = $script:TsIocRefs[$k]; role = (Get-TsCode $i.Role); status = (Get-TsCode $i.Status)
                    count = $(if ($null -eq $i.Count) { $null } else { [long]$i.Count }); count_basis = (Get-TsCode $i.CountBasis)
                    noncanonical_count = $(if ($null -eq $i.NoncanonicalCount) { $null } else { [long]$i.NoncanonicalCount })
                    coverage = (Get-TsCode $i.Coverage); coverage_gaps = @(@($i.CoverageGaps) | ForEach-Object { Get-TsCode $_ '^[A-Z0-9_]{1,64}$' })
                    max_grade_hint = (Get-TsCode $i.MaxGrade '^E[0-4]$')
                })
        }
        $row.ioc = $iocRows
        # summary over the two 'ioc' role keys only (the U-P3-02 diagnostic candidate never decides it)
        $ioc = @($iocRows | Where-Object { $_.role -ceq 'ioc' })
        if (@($ioc | Where-Object { $_.status -ceq 'present' }).Count -gt 0) { $row.ioc_summary = 'match_candidate' }
        elseif (@($ioc | Where-Object { $_.status -ceq 'noncanonical_only' }).Count -gt 0) { $row.ioc_summary = 'noncanonical_match_only' }
        elseif (($ioc.Count -eq 2) -and (@($ioc | Where-Object { ($_.status -ceq 'absent') -and ($_.coverage -ceq 'complete') }).Count -eq 2)) {
            # an absence in this verified copy only: never 'no past contact' and never an Assess negative (U-P3-01)
            $usable = $true
            if ($iss -gt 0) { [void]$basis.Add('ISSUE_RECORDED'); $usable = $false }
            if (@('attempted', 'no_record') -cnotcontains $cv) { [void]$basis.Add('COLLECTOR_VALUE_NOT_ATTEMPTED'); $usable = $false }
            if ($row.evidence_integrity -cne 'verified') { [void]$basis.Add('COPY_NOT_VERIFIED'); $usable = $false }
            if (-not $Integrity.NegativeAllowed) { [void]$basis.Add('CASE_NEGATIVE_NOT_ALLOWED'); $usable = $false }
            if ($usable) { $row.ioc_summary = 'not_detected_in_copy' } else { $row.ioc_summary = 'undetermined' }
        }
        else { $row.ioc_summary = 'undetermined'; [void]$basis.Add('IOC_COVERAGE_INCOMPLETE') }
    }
    elseif ($row.evidence_state -ceq 'ambiguous_multiple_copies') { $row.ioc_summary = 'undetermined' }
    $row.ioc_summary_basis = @($script:TsBasisOrder | Where-Object { $basis.Contains($_) })
    return $row
}

function Get-TsShadowReport {
    <#
      P3-S1 parser report section transport_security_analysis: one row per alias x launcher variant.
        evidence_state : analysed_complete | analysed_partial (P3 completed / completed_with_gaps) | analysis_unavailable
                         (read error, file limit, analyser error, unknown P3 schema) | not_collected (no entry) |
                         source_missing_at_collection (collector: file absent) | integrity_insufficient (entry without a
                         RESOLVED copy, or the copy changed after verification) | ambiguous_multiple_copies
        ioc_summary    : match_candidate | noncanonical_match_only | not_detected_in_copy (both IOC keys absent with P3
                         coverage complete, copy verified, no issue, case negatives allowed) | undetermined | not_analysed
      status = built | report_error (an internal error never stops the Assess input; no exception text is kept).
    #>
    param($Ctx, $Integrity)
    $M = $Ctx.M
    $out = [ordered]@{
        mode = 'shadow_not_used_in_assess_input'; assess_connection = 'not_connected_u_p3_01_pending'; status = 'built'
        e3_enabled = $false; real_format_verified = $false; analyser_schema = $null
        analysis_clock = 'parser_run_time'; reference_time_source = 'summary_collection_utc'
        case_negative_allowed = [bool]$Integrity.NegativeAllowed; copies_analysed = 0; copies_unattributed = 0
        counters = $null; rows = @()
        notes = @('KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT', 'NOT_EVIDENCE_OF_AGENT_EXECUTION', 'NOT_EVIDENCE_OF_C2_OR_EXFILTRATION', 'REAL_FORMAT_UNVERIFIED',
            'SHADOW_NOT_USED_IN_ASSESS_INPUT', 'TIME_CLASSIFIED_AGAINST_ANALYSIS_CLOCK', 'U_P3_01_PENDING')
    }
    try {
        $aliases = @($M.Aliases.Keys | Sort-Object { if ($_ -ceq 'current') { 0 } else { [int]$_.Substring(4) } })
        $rows = @()
        foreach ($a in $aliases) { foreach ($v in $script:Variants) { $rows += , (Get-TsShadowRow $Ctx $a $v $Integrity) } }
        $cnt = [ordered]@{ rows = $rows.Count }
        foreach ($s in $script:TsEvidenceStates) { $cnt[$s] = @($rows | Where-Object { $_.evidence_state -ceq $s }).Count }
        foreach ($s in $script:TsIocSummaries) { $cnt[$s] = @($rows | Where-Object { $_.ioc_summary -ceq $s }).Count }
        $out.rows = $rows
        $out.counters = $cnt
        $an = @($M.TransportSecurity.Items | Where-Object { $_.Status -ceq 'analysed' })
        $out.copies_analysed = $an.Count
        $out.copies_unattributed = @($M.TransportSecurity.Items | Where-Object { $aliases -cnotcontains $_.Alias }).Count
        $sch = @($an | ForEach-Object { [string]$_.Result.Schema } | Sort-Object -Unique)
        if (($sch.Count -eq 1) -and $script:TsSchemaTokens.ContainsKey($sch[0])) { $out.analyser_schema = $script:TsSchemaTokens[$sch[0]] }
    }
    catch {
        $out.status = 'report_error'; $out.rows = @(); $out.counters = $null; $out.copies_analysed = 0; $out.copies_unattributed = 0; $out.analyser_schema = $null
    }
    return $out
}

# P3-S2-a (U-P3-01 plan A, preparation only): HSTS -> Assess finding CANDIDATES. These functions are NOT called by
# ConvertTo-NikkeAssessInput: the Assess input keeps the check plan path (HSTS_* awaiting_real_data, Analysis.hsts
# not_implemented). Formal connection (check plan state, Report display contract) is P3-S2-b and needs P3-REAL and
# owner approval. Rules (owner-approved R01..R03 of the U-P3-01 design review):
#   - only HSTS_INSIGHTJS_COM / HSTS_ANALYTICS_INSIGHTJS_COM; insightjs.org stays diagnostic only;
#   - a positive needs a canonical 'present' key in a recognised v2 file with every matched entry canonical, not legacy
#     and at least one structurally valid (no relaxation for malformed / legacy files before P3-REAL);
#   - absent / unknown / noncanonical_only / anything unexpected -> exactly the existing not-evaluated finding;
#   - E2 / suspected, no time, no detail; one finding per alias x variant x code;
#   - coverage = collection coverage + copy stability + IOC coverage, each evaluated on its own; an unknown CoverageGaps
#     code or an inconsistent IOC coverage rejects the candidate (fail closed).
$script:HstsCandidateIoc = [ordered]@{ HSTS_INSIGHTJS_COM = 'insightjs_com'; HSTS_ANALYTICS_INSIGHTJS_COM = 'analytics_insightjs_com' }
# S2-SAFE H02: the fixed check plan definition of each candidate code (Get-HstsConnectionMode). State is checked there.
$script:HstsPlanContract = [ordered]@{
    HSTS_INSIGHTJS_COM           = [ordered]@{ Check = 'P1-03'; Prop = 'exposure'; Source = 'hsts'; Kind = 'hsts'; Per = 'alias' }
    HSTS_ANALYTICS_INSIGHTJS_COM = [ordered]@{ Check = 'P1-03'; Prop = 'c2_contact'; Source = 'hsts'; Kind = 'hsts'; Per = 'alias' }
}
$script:HstsPlanKeys = @('Code', 'Check', 'Prop', 'Source', 'Kind', 'Per', 'State')
$script:HstsGapReason = @{ ENTRY_LIMIT_REACHED = 'limit_reached'; HOST_VALUE_INVALID = 'format_unparsed'; HOST_OTHER_STRING = 'format_unparsed'; DUPLICATE_KEYS = 'format_unparsed' }

function New-HstsNotEvaluated {
    <# the finding the check plan path emits for an unimplemented check (Add-NotEvaluated) #>
    param($Plan, $Collection, [string]$SourceId)
    return (New-Finding $Plan 'indeterminate' (Join-Analysis $Collection 'not_implemented') $SourceId $null 'unknown' $null 'unavailable')
}

function ConvertTo-HstsCandidateFinding {
    <#
      One HSTS check plan entry x alias x variant. -Collection: the record collection coverage (before the analysis
      join); -Usable: evidence and manifest usable. Returns @{ Finding; Positive; Basis } (Basis: fixed code).
    #>
    param($Ctx, $Plan, [string]$Alias, [string]$Variant, $Collection, [bool]$Usable, [string]$SourceId)
    $M = $Ctx.M
    $neg = @{ Finding = (New-HstsNotEvaluated $Plan $Collection $SourceId); Positive = $false; Basis = $null }
    if (-not $script:HstsCandidateIoc.Contains([string]$Plan.Code)) { $neg.Basis = 'NOT_A_CANDIDATE_CODE'; return $neg }
    if (-not $Usable) { $neg.Basis = 'EVIDENCE_NOT_USABLE'; return $neg }
    $items = @($M.TransportSecurity.Items | Where-Object { ($_.Alias -ceq $Alias) -and ($_.Variant -ceq $Variant) })
    if ($items.Count -eq 0) { $neg.Basis = 'NOT_ANALYSED'; return $neg }
    if ($items.Count -gt 1) { $neg.Basis = 'MULTIPLE_COPIES'; return $neg }
    $it = $items[0]
    if ($it.Status -cne 'analysed') { $neg.Basis = 'NOT_ANALYSED'; return $neg }
    $r = $it.Result
    if (($null -eq $r) -or (-not $script:TsSchemaTokens.ContainsKey([string]$r.Schema))) { $neg.Basis = 'SCHEMA_UNSUPPORTED'; return $neg }
    # UB5-U06 / C1-b S1-01: the manifest binding shared with UB5-C1-a (exactly one manifest entry of the category, RESOLVED,
    # pointed at by the single P3 item); a duplicated category entry is ambiguous (stricter than before, never relaxed)
    $bind = Get-HstsCopyBinding $M ($Alias + '_' + $Variant + '_hsts') $items
    if (-not $bind.Bound) { if ($bind.Detail -ceq 'multiple_manifest_entries') { $neg.Basis = 'COPY_BINDING_AMBIGUOUS' } else { $neg.Basis = 'COPY_NOT_RESOLVED' }; return $neg }
    $en = @($bind.Entry)
    $key = $script:HstsCandidateIoc[[string]$Plan.Code]
    $i = $null; if ($r.Ioc.Contains($key)) { $i = $r.Ioc[$key] }
    if (($null -eq $i) -or ($i.Role -cne 'ioc') -or ($i.LedgerCode -cne $Plan.Code)) { $neg.Basis = 'IOC_CONTRACT_MISMATCH'; return $neg }
    if ($i.Status -cne 'present') { $neg.Basis = 'IOC_NOT_PRESENT'; return $neg }
    # strict format condition (no relaxation before P3-REAL)
    $me = $null; if ($i.Contains('MatchedEntries')) { $me = $i['MatchedEntries'] }
    if (($r.Format.format_class -cne 'v2') -or ($null -eq $i.Count) -or ([long]$i.Count -lt 1) -or ($null -eq $me) -or
        ([long]$me.canonical -lt 1) -or ([long]$me.noncanonical -ne 0) -or ([long]$me.legacy -ne 0) -or ([long]$me.structurally_valid_v2 -lt 1)) { $neg.Basis = 'FORMAT_CONDITION_NOT_MET'; return $neg }
    # coverage: three independent inputs, the worst wins
    if (@('complete', 'partial') -cnotcontains $Collection.Status) { $neg.Basis = 'COLLECTION_NOT_SEARCHABLE'; return $neg }
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    if ($Collection.Status -ceq 'partial') { $reasons.Add([string]$Collection.Reason) }
    if ($en[0].Unstable) { $reasons.Add('source_changed_during_scan') }
    $gaps = @($i.CoverageGaps)
    if ($i.Coverage -ceq 'complete') { if ($gaps.Count -gt 0) { $neg.Basis = 'IOC_COVERAGE_INCONSISTENT'; return $neg } }
    elseif ($i.Coverage -ceq 'partial') {
        if ($gaps.Count -eq 0) { $neg.Basis = 'IOC_COVERAGE_INCONSISTENT'; return $neg }
        foreach ($g in $gaps) {
            if (-not (($g -is [string]) -and $script:HstsGapReason.ContainsKey($g) -and ($script:HstsGapReason.Keys -ccontains $g))) { $neg.Basis = 'IOC_COVERAGE_GAP_UNKNOWN'; return $neg }
            $reasons.Add($script:HstsGapReason[$g])
        }
    }
    else { $neg.Basis = 'IOC_COVERAGE_INCONSISTENT'; return $neg }
    $cov = New-Cov 'complete' 'none'
    if ($reasons.Count -gt 0) {
        $w = Select-WorstReason $reasons
        if ($w -ceq 'none') { $w = 'collection_unavailable' }   # never partial + none (P2B-R02)
        $cov = New-Cov 'partial' $w
    }
    $f = New-Finding $Plan 'detected' $cov $SourceId 'E2' 'suspected' $null 'unavailable'
    $f['evidence_integrity'] = Get-HitEvidenceIntegrity $Ctx $en[0]
    return @{ Finding = $f; Positive = $true; Basis = 'CANONICAL_PRESENT' }
}

function Get-HstsAssessCandidates {
    <#
      P3-S2-a test entry point (internal; not exported, not called by the builder). Rebuilds, from the model, the inputs
      the builder uses for the HSTS records - evidence / manifest usable, CaseOk, collected aliases, per-variant
      collection coverage - and returns one candidate per HSTS check plan entry x collected alias x variant, in the
      builder's order. Without a positive every candidate equals the builder's HSTS finding (tested, P3S2-04).
    #>
    param($Model)
    $B = Get-HstsBuilderInputs $Model
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($plan in @($script:CheckPlan | Where-Object { $script:HstsCandidateIoc.Contains([string]$_.Code) })) {
        foreach ($a in $B.Collected) {
            $sid = Get-SourceId $B.Ctx $a
            foreach ($v in $script:Variants) {
                $cov = Get-HstsRecordCollection $B $a $v
                $c = ConvertTo-HstsCandidateFinding $B.Ctx $plan $a $v $cov ($B.EvidenceUsable -and $B.ManifestUsable) $sid
                $out.Add(@{ Alias = $a; Variant = $v; Code = $plan.Code; Finding = $c.Finding; Positive = $c.Positive; Basis = $c.Basis })
            }
        }
    }
    return , $out
}

function Get-HstsBuilderInputs {
    <# The inputs the builder uses for the HSTS records, rebuilt read-only from the model (shared by P3-S2-a and UB5-C1-a). #>
    param($Model)
    $M = $Model
    $ctx = @{ M = $M; Notes = @{}; Aborted = ((-not $M.Summary.ParseOk) -or ($M.Summary.Flags['collection_aborted'] -ne $false)) }
    $evidenceUsable = ($M.Integrity.RootHashStatus -cne 'mismatch') -and ($M.Integrity.ExternalIndex -cne 'mismatch') -and ($M.Integrity.ExternalSummary -cne 'mismatch')
    $integrity = Get-IntegrityState $M
    $ctx.CaseOk = (Get-CaseIntegrityInput $M $integrity).CaseOk
    $manifestFail = New-Cov 'error' 'collection_unavailable'
    if ($M.Manifest.Status -ceq 'parse_error') { $manifestFail = New-Cov 'error' 'parser_error' }
    $aliasNames = @($M.Aliases.Keys | Sort-Object { if ($_ -ceq 'current') { 0 } else { [int]$_.Substring(4) } })
    return @{
        Ctx = $ctx; M = $M; EvidenceUsable = $evidenceUsable; ManifestUsable = ($evidenceUsable -and (@('ok', 'limit') -ccontains $M.Manifest.Status))
        ManifestFail = $manifestFail; CaseFail = (New-Cov 'error' 'collection_unavailable'); NegativeAllowed = [bool]$integrity.NegativeAllowed
        Collected = @($aliasNames | Where-Object { ($_ -ceq 'current') -or $M.Summary.Coverage.ContainsKey('temp_' + $_) -or $M.Temp.ContainsKey($_) })
    }
}

function Get-HstsRecordCollection {
    <# the collection coverage of one HSTS record, exactly as the builder computes it (before the analysis join) #>
    param($B, [string]$Alias, [string]$Variant)
    $cov = $B.ManifestFail
    if ($B.ManifestUsable) { $cov = Get-FileCov $B.Ctx ($Alias + '_' + $Variant + '_hsts') }
    if (-not $B.EvidenceUsable) { $cov = $B.CaseFail }
    return $cov
}

# ================================================================= UB5-C1-a (method C, internal coverage conversion)
# Internal only: NOT called by ConvertTo-NikkeAssessInput (C1-b = formal connection, not approved). The Assess input keeps
# HSTS_* awaiting_real_data / Analysis.hsts not_implemented / the builder core_sources.transport_security.
# Contract (owner-approved G1..G6): collection, copy integrity, P3 analysis, IOC semantics, variant state and the
# explicit collector phase are evaluated separately; the worst wins and an unknown value never becomes complete/none.
# A fully analysed absent key is indeterminate / complete / none / unknown (never not_detected).
# ST-13B (G-S2-ON, owner-approved change of this contract only): a fully analysed noncanonical_only key (the IOC bytes
# decoded from a non-canonical Base64 key only) is indeterminate / partial / format_unparsed (search not conclusive: never
# a positive, never a negative). Non-IOC non-canonical keys are unchanged (absent).
$script:UbIocStates = @('canonical_present', 'noncanonical_only', 'absent', 'unknown', 'not_analysed')
$script:UbVariantStates = @('observed', 'collection_failed', 'hsts_file_missing_in_present_variant', 'variant_not_observed', 'not_collected')
$script:UbGapCov = @{ ENTRY_LIMIT_REACHED = @('partial', 'limit_reached'); FILE_SIZE_LIMIT = @('partial', 'limit_reached'); HOST_VALUE_INVALID = @('partial', 'format_unparsed')
    HOST_OTHER_STRING = @('partial', 'format_unparsed'); DUPLICATE_KEYS = @('partial', 'format_unparsed') }
# P3 format_class -> coverage when the file was read but not recognised (v2 = searchable). UB5-R01: well-formed JSON of an
# unrecognised / unsupported structure or version -> unsupported / format_unparsed (the version detail stays diagnostic only:
# analysis_detail unsupported_version). v2_without_sts / v2_sts_not_list / version_invalid are not uniquely classified by the
# R01 table (open issue UB5-U03): kept fail closed as error / parser_error.
$script:UbFormatCov = @{ legacy_hashed_dict = @('unsupported', 'format_unparsed'); version_unsupported = @('unsupported', 'format_unparsed')
    unknown_structure = @('unsupported', 'format_unparsed'); empty_object = @('unsupported', 'format_unparsed'); v2_without_sts = @('error', 'parser_error')
    v2_sts_not_list = @('error', 'parser_error'); version_invalid = @('error', 'parser_error') }
$script:UbJsonCov = @{ parse_failed = @('error', 'parser_error'); depth_exceeded = @('partial', 'limit_reached'); too_many_items = @('partial', 'limit_reached'); time_limit = @('partial', 'limit_reached') }
$script:UbEncodingCov = @{ utf16_bom = @('unsupported', 'format_unparsed'); empty = @('error', 'parser_error'); nul_present = @('error', 'parser_error'); invalid_utf8 = @('error', 'parser_error') }

function Merge-UbCov {
    <# worst status (StatusSeverity), then the most severe reason (ChromiumHintReasonOrder). Fail closed: an unknown status /
       reason is error / parser_error; complete only as complete / none; partial never with none. #>
    param($List)
    $items = @($List)
    if ($items.Count -eq 0) { return (New-Cov 'not_collected' 'collection_unavailable') }
    foreach ($c in $items) {
        if (($null -eq $c) -or (-not $script:StatusSeverity.ContainsKey([string]$c.Status)) -or ($script:ChromiumHintReasonOrder -cnotcontains [string]$c.Reason) -or
            (($c.Status -ceq 'complete') -and ($c.Reason -cne 'none'))) { return (New-Cov 'error' 'parser_error') }
    }
    $worst = $items[0].Status
    foreach ($c in $items) { if ($script:StatusSeverity[$c.Status] -gt $script:StatusSeverity[$worst]) { $worst = $c.Status } }
    $reasons = @($items | Where-Object { $_.Status -ceq $worst } | ForEach-Object { $_.Reason })
    $reason = 'none'
    foreach ($r in $script:ChromiumHintReasonOrder) { if ($reasons -ccontains $r) { $reason = $r; break } }
    if (($worst -ceq 'complete') -and ($reason -cne 'none')) { return (New-Cov 'error' 'parser_error') }
    if (($worst -ceq 'partial') -and ($reason -ceq 'none')) { $reason = 'collection_unavailable' }
    return (New-Cov $worst $reason)
}

function Get-UbPhaseCov {
    <# G1 / 2.5: explicit collector phase (current -> profile_priority, others -> other_profiles) and collection_aborted.
       Runtime invalid -> error; missing record / not completed / aborted (or unknown) -> partial; otherwise complete. #>
    param($M, [string]$Alias)
    $phase = 'profile_priority'; if ($Alias -cne 'current') { $phase = 'other_profiles' }
    $l = @()
    if ($M.Runtime.Status -ceq 'parse_error') { $l += (New-Cov 'error' 'collection_unavailable') }
    elseif ($M.Runtime.Status -cne 'ok') { $l += (New-Cov 'partial' 'collection_unavailable') }
    elseif (-not (Test-PhaseExplicitlyCompleted $M $phase)) { $l += (New-Cov 'partial' 'collection_unavailable') }
    if ($M.Summary.Flags['collection_aborted'] -ne $false) { $l += (New-Cov 'partial' 'collection_unavailable') }
    if ($l.Count -eq 0) { return (New-Cov 'complete' 'none') }
    return (Merge-UbCov $l)
}

function Get-UbVariantState {
    <# G2 (diagnostic class, not a coverage value) #>
    param($M, [string]$Alias, [string]$Variant)
    $cat = $Alias + '_' + $Variant + '_hsts'
    $es = Get-Entries $M $cat          # comma-wrapped array: assign, do not wrap in @()
    $cv = Get-CollectorValueClass $M $cat
    $other = 0
    # UB5-R05: only a RESOLVED copy of another store of the variant counts as presence (a bare manifest entry does not)
    foreach ($s in @('Local_Storage_leveldb', 'Code_Cache_js')) { $other += @((Get-Entries $M ($Alias + '_' + $Variant + '_' + $s)) | Where-Object { $_.Status -ceq 'RESOLVED' }).Count }
    if ($es.Count -gt 0) { if (@($es | Where-Object { $_.Status -ceq 'RESOLVED' }).Count -gt 0) { return 'observed' } else { return 'collection_failed' } }
    if ($cv -ceq 'missing') { if ($other -gt 0) { return 'hsts_file_missing_in_present_variant' } else { return 'variant_not_observed' } }
    if ($cv -ceq 'no_record') { if ($other -gt 0) { return 'not_collected' } else { return 'variant_not_observed' } }
    return 'collection_failed'
}

function Get-UbIocState {
    param($R, [string]$Key)
    if ($null -eq $R) { return 'not_analysed' }
    $i = $null; if ($R.Ioc.Contains($Key)) { $i = $R.Ioc[$Key] }
    if ($null -eq $i) { return 'unknown' }
    switch -CaseSensitive ([string]$i.Status) { 'present' { return 'canonical_present' } 'noncanonical_only' { return 'noncanonical_only' } 'absent' { return 'absent' } }
    return 'unknown'
}

function Get-UbIocCov {
    <# coverage of one IOC search of an analysed v2 file; contract violations -> error / parser_error (G1) #>
    param($I)
    if ($null -eq $I) { return (New-Cov 'error' 'parser_error') }
    # UB5-R06: the P3 IOC status must be a known value, and a complete search must have a definite result
    if (@('present', 'noncanonical_only', 'absent', 'unknown') -cnotcontains [string]$I.Status) { return (New-Cov 'error' 'parser_error') }
    $gaps = @($I.CoverageGaps)
    if ($I.Coverage -ceq 'complete') {
        if (($gaps.Count -gt 0) -or ($I.Status -ceq 'unknown')) { return (New-Cov 'error' 'parser_error') }
        # ST-13B: IOC bytes only through non-canonical keys -> the search is not conclusive (blocks X0, no positive)
        if ($I.Status -ceq 'noncanonical_only') { return (New-Cov 'partial' 'format_unparsed') }
        return (New-Cov 'complete' 'none')
    }
    if (($I.Coverage -cne 'partial') -or ($gaps.Count -eq 0)) { return (New-Cov 'error' 'parser_error') }
    $l = @()
    foreach ($g in $gaps) {
        if (-not (($g -is [string]) -and ($script:UbGapCov.Keys -ccontains $g))) { return (New-Cov 'error' 'parser_error') }
        $l += (New-Cov $script:UbGapCov[$g][0] $script:UbGapCov[$g][1])
    }
    return (Merge-UbCov $l)
}

function Get-UbAnalysisCov {
    <# coverage of the P3 analysis of the single verified copy (file level); $null = searchable v2, nothing to add #>
    param($Item)
    switch -CaseSensitive ([string]$Item.Status) {
        'analysed'     { }
        'limit_file'   { return (New-Cov 'partial' 'limit_reached') }
        'parser_error' { return (New-Cov 'error' 'parser_error') }
        default        { return (New-Cov 'error' 'collection_unavailable') }   # read_error, hash_changed
    }
    $r = $Item.Result
    if (($null -eq $r) -or (-not $script:TsSchemaTokens.ContainsKey([string]$r.Schema))) { return (New-Cov 'error' 'parser_error') }
    if ($r.Status -ceq 'limit') { return (New-Cov 'partial' 'limit_reached') }
    if (@('completed', 'completed_with_gaps') -cnotcontains [string]$r.Status) { return (New-Cov 'error' 'parser_error') }
    $enc = [string]$r.Format.encoding; $json = [string]$r.Format.json; $fc = [string]$r.Format.format_class
    if ($script:UbEncodingCov.Keys -ccontains $enc) { return (New-Cov $script:UbEncodingCov[$enc][0] $script:UbEncodingCov[$enc][1]) }
    if (@('utf8', 'utf8_bom') -cnotcontains $enc) { return (New-Cov 'error' 'parser_error') }
    if ($script:UbJsonCov.Keys -ccontains $json) { return (New-Cov $script:UbJsonCov[$json][0] $script:UbJsonCov[$json][1]) }
    if ($json -cne 'ok') { return (New-Cov 'error' 'parser_error') }
    if ($fc -ceq 'v2') { return $null }
    if ($script:UbFormatCov.Keys -ccontains $fc) { return (New-Cov $script:UbFormatCov[$fc][0] $script:UbFormatCov[$fc][1]) }
    return (New-Cov 'error' 'parser_error')
}

function Get-UbAnalysisDetail {
    <# diagnostic only: the fixed P3 classification token that drove Get-UbAnalysisCov (same order); never a coverage value #>
    param($Item)
    if (@('limit_file', 'parser_error', 'read_error', 'hash_changed') -ccontains [string]$Item.Status) { return [string]$Item.Status }
    if ($Item.Status -cne 'analysed') { return 'other' }
    $r = $Item.Result
    if (($null -eq $r) -or (-not $script:TsSchemaTokens.ContainsKey([string]$r.Schema))) { return 'schema_unknown' }
    if ($r.Status -ceq 'limit') { return 'analysis_limit' }
    if (@('completed', 'completed_with_gaps') -cnotcontains [string]$r.Status) { return 'other' }
    $enc = [string]$r.Format.encoding; $json = [string]$r.Format.json; $fc = [string]$r.Format.format_class
    if ($script:UbEncodingCov.Keys -ccontains $enc) { return $enc }
    if (@('utf8', 'utf8_bom') -cnotcontains $enc) { return 'other' }
    if ($script:UbJsonCov.Keys -ccontains $json) { return $json }
    if ($json -cne 'ok') { return 'other' }
    if ($fc -ceq 'version_unsupported') { return 'unsupported_version' }
    if (($fc -ceq 'v2') -or ($script:UbFormatCov.Keys -ccontains $fc)) { return $fc }
    return 'other'
}

function Get-UbCollectorCov {
    <# UB5-R02 (C1-a only; Get-FileCov unchanged): the explicit SUMMARY collector value of one HSTS category, evaluated even
       without a manifest entry. $null = nothing to add (no record / attempted). Unknown values are never complete. #>
    param($M, [string]$Category)
    $v = $null; if ($M.Summary.Coverage.ContainsKey($Category)) { $v = [string]$M.Summary.Coverage[$Category] }
    switch -CaseSensitive (Get-CollectorValueClass $M $Category) {
        'no_record' { return $null }
        'attempted' { return $null }
        'missing'   { return (New-Cov 'missing' 'source_missing') }
        'unsafe'    { return (New-Cov 'error' 'collection_unavailable') }
        'partial'   { if ($v -ceq 'partial_unreadable') { return (New-Cov 'partial' 'collection_unavailable') }; return (New-Cov 'partial' 'limit_reached') }
    }
    return (New-Cov 'partial' 'collection_unavailable')   # unrecognized (same class as the builder B0_COVERAGE_VALUE_UNKNOWN)
}

function Get-HstsCopyBinding {
    <# UB5-R04 / R05, shared by P3-S2-a (ConvertTo-HstsCandidateFinding) and UB5-C1-a since C1-b S1-01 (UB5-U06): the P3
       result may be used only when the alias x variant HSTS category has exactly one manifest entry, it is RESOLVED, and
       exactly one P3 item points at it (EntryIndex and Category agree). Returns @{ Bound; Cov ($null = nothing to add);
       Detail ($null = keep the analysis detail); Entry (the bound manifest entry) }. A RESOLVED copy without a P3 item is
       a missing analysis result, never complete. #>
    param($M, [string]$Category, $Items)
    $catEntries = @($M.Manifest.Entries | Where-Object { $_.Category -ceq $Category })
    $resolved = @($catEntries | Where-Object { $_.Status -ceq 'RESOLVED' })
    if ($Items.Count -gt 1) { return @{ Bound = $false; Cov = (New-Cov 'error' 'collection_unavailable'); Detail = 'multiple_copies'; Entry = $null } }
    if ($catEntries.Count -gt 1) { return @{ Bound = $false; Cov = (New-Cov 'error' 'collection_unavailable'); Detail = 'multiple_manifest_entries'; Entry = $null } }
    if ($Items.Count -eq 0) {
        if ($resolved.Count -gt 0) { return @{ Bound = $false; Cov = (New-Cov 'error' 'parser_error'); Detail = 'analysis_result_missing'; Entry = $null } }
        return @{ Bound = $false; Cov = $null; Detail = 'not_read'; Entry = $null }
    }
    $en = @($M.Manifest.Entries | Where-Object { $_.Index -eq $Items[0].EntryIndex })
    if (($en.Count -ne 1) -or ($catEntries.Count -ne 1) -or ($en[0].Index -ne $catEntries[0].Index) -or ($en[0].Category -cne $Category) -or ($en[0].Status -cne 'RESOLVED')) {
        return @{ Bound = $false; Cov = (New-Cov 'error' 'parser_error'); Detail = 'analysis_binding_mismatch'; Entry = $null }
    }
    return @{ Bound = $true; Cov = $null; Detail = $null; Entry = $en[0] }
}

function Copy-UbFinding {
    <# new ordered finding (the source is never modified) #>
    param($F)
    $o = [ordered]@{}; foreach ($k in @($F.Keys)) { $v = $F[$k]; if ($v -is [array]) { $o[$k] = @($v) } else { $o[$k] = $v } }
    return $o
}

function Get-HstsCoverageCandidates {
    <#
      UB5-C1-a internal conversion (pure; not called by the builder). Returns
        @{ Findings = alias x variant x IOC code candidates; CoreCoverage = @{ Status; Reason }; Diagnostics = per alias x variant }.
      Positives come from ConvertTo-HstsCandidateFinding (P3-S2-a, unchanged and not relaxed); their coverage additionally
      merges the UB5 file / phase / case coverage. Every other candidate is indeterminate / unknown with the UB5 coverage.
      CoreCoverage = worst of every collected alias x three variants (G3), never complete while the alias set is unresolved.
    #>
    param($Model)
    $B = Get-HstsBuilderInputs $Model
    $M = $B.M
    $plans = @($script:CheckPlan | Where-Object { $script:HstsCandidateIoc.Contains([string]$_.Code) })
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $diag = New-Object 'System.Collections.Generic.List[object]'
    $variantCovs = New-Object 'System.Collections.Generic.List[object]'
    $caseCov = $null
    if (-not $B.EvidenceUsable) { $caseCov = $B.CaseFail } elseif (-not $B.ManifestUsable) { $caseCov = $B.ManifestFail }
    elseif ($M.Manifest.Status -ceq 'limit') { $caseCov = New-Cov 'partial' 'limit_reached' }
    foreach ($a in $B.Collected) {
        $sid = Get-SourceId $B.Ctx $a
        $phaseCov = Get-UbPhaseCov $M $a
        foreach ($v in $script:Variants) {
            $collection = Get-HstsRecordCollection $B $a $v
            $vstate = Get-UbVariantState $M $a $v
            $items = @($M.TransportSecurity.Items | Where-Object { ($_.Alias -ceq $a) -and ($_.Variant -ceq $v) })
            # UB5-R02: an explicit collector value counts even without a manifest entry (replaces the no-entry not_collected)
            $ubCollection = $collection
            $collectorCov = Get-UbCollectorCov $M ($a + '_' + $v + '_hsts')
            if ($null -ne $collectorCov) {
                if ($B.ManifestUsable -and ($collection.Status -ceq 'not_collected')) { $ubCollection = $collectorCov }
                else { $ubCollection = Merge-UbCov @($collection, $collectorCov) }
            }
            $fileList = @($ubCollection, $phaseCov)
            if ($null -ne $caseCov) { $fileList += $caseCov }
            $r = $null; $res = $null; $readStatus = 'not_read'; $detail = 'not_read'
            $bind = Get-HstsCopyBinding $M ($a + '_' + $v + '_hsts') $items
            if ($null -ne $bind.Cov) { $fileList += $bind.Cov }
            if ($items.Count -gt 1) { $readStatus = 'multiple_copies' } elseif ($items.Count -eq 1) { $readStatus = [string]$items[0].Status }
            if (-not $bind.Bound) { if ($null -ne $bind.Detail) { $detail = $bind.Detail } }
            else {
                $detail = Get-UbAnalysisDetail $items[0]
                if ($items[0].Status -ceq 'analysed') { $res = $items[0].Result }
                $ac = Get-UbAnalysisCov $items[0]
                if ($null -ne $ac) { $fileList += $ac } elseif ($items[0].Status -ceq 'analysed') { $r = $items[0].Result }
            }
            $fileCov = Merge-UbCov $fileList
            $iocDiag = [ordered]@{}
            foreach ($k in $script:TsIocRefs.Keys) { $iocDiag[$script:TsIocRefs[$k]] = Get-UbIocState $res $k }
            $vcList = @($fileCov)
            foreach ($plan in $plans) {
                $key = $script:HstsCandidateIoc[[string]$plan.Code]
                $iocCov = $null
                if ($null -ne $r) {
                    $i = $null; if ($r.Ioc.Contains($key)) { $i = $r.Ioc[$key] }
                    $iocCov = Get-UbIocCov $i
                    if (($null -ne $i) -and (($i.Role -cne 'ioc') -or ($i.LedgerCode -cne $plan.Code))) { $iocCov = New-Cov 'error' 'parser_error' }
                }
                $c = ConvertTo-HstsCandidateFinding $B.Ctx $plan $a $v $collection ($B.EvidenceUsable -and $B.ManifestUsable) $sid
                $state = $iocDiag[[string]$plan.Code]
                # UB5-R05 / C1-b S1-01: P3-S2-a applies the same binding, so a positive always sits on a bound copy
                if ($c.Positive) {
                    $cl = @((New-Cov $c.Finding.coverage_status $c.Finding.coverage_reason), $fileCov)
                    if ($null -ne $iocCov) { $cl += $iocCov }
                    $cov = Merge-UbCov $cl
                    $f = Copy-UbFinding $c.Finding
                }
                else {
                    $cl = @($fileCov)
                    if ($null -ne $iocCov) { $cl += $iocCov }
                    # a canonical key that P3-S2-a did not accept (format condition) is not a complete search result
                    if (($state -ceq 'canonical_present') -and ($null -ne $r)) { $cl += (New-Cov 'partial' 'format_unparsed') }
                    $cov = Merge-UbCov $cl
                    $f = New-Finding $plan 'indeterminate' $cov $sid $null 'unknown' $null 'unavailable'
                }
                # case negatives not allowed: no complete coverage except on a positive (same rule as Invoke-NikkeIntegrityGate)
                $pos = [bool]$c.Positive
                if ((-not $B.NegativeAllowed) -and (-not $pos) -and ($cov.Status -ceq 'complete')) { $cov = New-Cov 'partial' 'collection_unavailable' }
                $f['coverage_status'] = $cov.Status; $f['coverage_reason'] = $cov.Reason
                $vcList += $cov
                $findings.Add([ordered]@{ alias = $a; variant = $v; finding_code = $plan.Code; positive = $pos; ioc_state = $state; finding = $f })
            }
            $vc = Merge-UbCov $vcList
            if ((-not $B.NegativeAllowed) -and ($vc.Status -ceq 'complete')) { $vc = New-Cov 'partial' 'collection_unavailable' }
            $variantCovs.Add($vc)
            $diag.Add([ordered]@{ alias = $a; source_id = $sid; variant = $v; variant_state = $vstate; read_status = $readStatus; analysis_detail = $detail; file_coverage_status = $fileCov.Status
                    file_coverage_reason = $fileCov.Reason; hsts_coverage_status = $vc.Status; hsts_coverage_reason = $vc.Reason; ioc_state = $iocDiag })
        }
    }
    # G3: conservative aggregation over every collected alias x variant; an unresolved alias set never gives complete
    $agg = @($variantCovs.ToArray())
    if ($B.Collected.Count -eq 0) { $agg += (New-Cov 'not_collected' 'collection_unavailable') }
    if ($M.Profiles.Status -cne 'ok') { $agg += (New-Cov 'partial' 'collection_unavailable') }
    else { for ($n = 1; $n -le [int]$M.Profiles.OtherRowCount; $n++) { if ($B.Collected -cnotcontains ('sid_' + $n)) { $agg += (New-Cov 'partial' 'collection_unavailable'); break } } }
    $core = Merge-UbCov $agg
    if ((-not $B.NegativeAllowed) -and ($core.Status -ceq 'complete')) { $core = New-Cov 'partial' 'collection_unavailable' }
    return @{ Findings = @($findings.ToArray()); CoreCoverage = @{ Status = $core.Status; Reason = $core.Reason }; Diagnostics = @($diag.ToArray()) }
}

function Get-PreservationState {
    <#
      Parser report section preservation_state (display only, never an input of a decision): counts of saved copies that cannot be used, of files the
      collector could not save by reason, and of detected findings that rest on recorded presence only. Closed keys, non-negative integers.
    #>
    param($M, $AssessInput)
    $n = [ordered]@{ copies_missing = 0; copies_changed = 0; copies_unreadable = 0; not_saved_security_product = 0; not_saved_path_too_long = 0; not_saved_space_or_limit = 0; not_saved_other = 0; temp_folder_not_scanned = 0 }
    foreach ($e in $M.Manifest.Entries) {
        switch -CaseSensitive ([string]$e.Status) {
            'FILE_MISSING'        { $n['copies_missing']++ }
            'HASH_MISMATCH'       { $n['copies_changed']++ }
            'LENGTH_MISMATCH'     { $n['copies_changed']++ }
            'INDEX_HASH_MISMATCH' { $n['copies_changed']++ }
            'INDEX_UNLISTED'      { $n['copies_changed']++ }
            'REPARSE_POINT'       { $n['copies_changed']++ }
            'READ_ERROR'          { $n['copies_unreadable']++ }
        }
    }
    foreach ($i in $M.Issues.Items) {
        switch -CaseSensitive ([string]$i.Code) {
            'blocked_by_security_product' { $n['not_saved_security_product']++ }
            'copy_path_too_long'          { $n['not_saved_path_too_long']++ }
            'destination_space_low'       { $n['not_saved_space_or_limit']++ }
            'budget_skip'                 { $n['not_saved_space_or_limit']++ }
            'file_size_budget'            { $n['not_saved_space_or_limit']++ }
            'copy_failed'                 { $n['not_saved_other']++ }
            'entry_access_failed'         { $n['not_saved_other']++ }
            'missing'                     { $n['not_saved_other']++ }
            'temp_location_not_scanned'   { $n['temp_folder_not_scanned']++ }
        }
    }
    $by = [ordered]@{}
    foreach ($c in @('CODE_CACHE_KNOWN_NAME', 'PEH_64HEX_DLL_PRESENT', 'K2F_BCREDS_NAME_IN_TARGET_TEMP', 'K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP')) { $by[$c] = 0 }
    foreach ($f in @($AssessInput['findings'])) { if ($f.Contains('presence_only') -and $by.Contains([string]$f['finding_code'])) { $by[[string]$f['finding_code']]++ } }
    # R1 F-4: without the two lists the counts above are not 'no problem'
    $lists = $(if (($M.Issues.Status -ceq 'ok') -and ($M.Manifest.Status -ceq 'ok')) { 'readable' } else { 'not_readable' })
    return [ordered]@{ counts = $n; record_lists = $lists; presence_only_findings = @($by.Keys | Where-Object { $by[$_] -gt 0 } | ForEach-Object { [ordered]@{ finding_code = $_; count = $by[$_] } }) }
}

function New-ParserReport {
    param($Ctx, $Records, $Included, $Presence, [string]$Tss, [bool]$EvidenceUsable, $Integrity, $K2FShadow, $TsShadow, $Preservation)
    $M = $Ctx.M
    $byCode = [ordered]@{}
    $resolved = 0; $unstable = 0
    foreach ($e in $M.Manifest.Entries) {
        if ($e.Status -ceq 'RESOLVED') { $resolved++; if ($e.Unstable) { $unstable++ }; continue }
        $code = [string]$e.Status
        if ($code -notmatch '^[A-Z0-9_]{3,40}$') { $code = 'OTHER' }
        if ($byCode.Contains($code)) { $byCode[$code]++ } else { $byCode[$code] = 1 }
    }
    $sorted = [ordered]@{}
    foreach ($k in @($byCode.Keys | Sort-Object)) { $sorted[$k] = $byCode[$k] }
    $aliases = @()
    foreach ($a in @($M.Aliases.Keys | Sort-Object { if ($_ -ceq 'current') { 0 } else { [int]$_.Substring(4) } })) {
        $al = $M.Aliases[$a]
        $sid = $null; if ($null -ne $al.SidOrdinal) { $sid = ('SID_ALIAS_{0:D2}' -f [int]$al.SidOrdinal) }
        $vp = [ordered]@{}
        foreach ($v in $script:Variants) { $vp[$v] = $Presence[$a][$v] }
        $aliases += , ([ordered]@{ source_id = $sid; kind = $al.Kind; attribution = $al.Attribution; included = ($Included -ccontains $a); variant_presence = $vp })
    }
    $sources = @()
    foreach ($r in $Records) {
        $sid = $null
        if ($null -ne $r.Alias) {
            $al = $M.Aliases[$r.Alias]
            if (($null -ne $al) -and ($null -ne $al.SidOrdinal)) { $sid = ('SID_ALIAS_{0:D2}' -f [int]$al.SidOrdinal) }
        }
        $sources += , ([ordered]@{
                source = $r.Source; source_id = $sid; variant = $r.Variant
                collection_status = $r.Collection.Status; collection_reason = $r.Collection.Reason
                analysis = $(if ($r.ContainsKey('Analysis')) { $r.Analysis } else { Get-SourceAnalysis $r.Source $Ctx.HstsMode }); coverage_status = $r.Coverage.Status; coverage_reason = $r.Coverage.Reason
            })
    }
    $checks = @($script:CheckPlan | ForEach-Object { [ordered]@{ finding_code = $_.Code; check_id = $_.Check; state = $_.State } })
    $events = @($M.EventLogs.Rows | ForEach-Object { [ordered]@{ channel = $_.Channel; raw_export = $_.RawExport; enabled = $_.Enabled; export_verified = $_.ExportVerified } })
    return [ordered]@{
        schema_version           = $script:ReportSchema
        parser_version           = $script:BuilderVersion
        b0_contract_version      = $M.ContractVersion
        summary_present          = [bool]$M.Summary.Present
        summary_readable         = [bool]$M.Summary.ParseOk
        collector_version_status = $M.Summary.VersionStatus
        collection_aborted       = $M.Summary.Flags['collection_aborted']
        aborted_assumed          = [bool]$Ctx.Aborted
        is_admin                 = $M.Summary.Flags['is_admin']
        target_scope_status      = $Tss
        integrity                = [ordered]@{
            root_hash_status = $M.Integrity.RootHashStatus; index_check = $M.Integrity.IndexCheck
            index_mismatch = $M.Integrity.IndexMismatch; index_missing = $M.Integrity.IndexMissing; index_unlisted = $M.Integrity.IndexUnlisted
            index_unreadable_lines = $M.Integrity.IndexUnreadableLines; issues_count_consistent = $M.Integrity.IssuesCountConsistent
            evidence_usable = $EvidenceUsable
            external_index_comparison = $M.Integrity.ExternalIndex; external_summary_comparison = $M.Integrity.ExternalSummary
            index_syntax = $Integrity.IndexSyntax; index_content = $Integrity.IndexContent; copy_hash_failures = $Integrity.CopyHashFailures
            negative_evidence_allowed = $Integrity.NegativeAllowed
            issues_status = $Integrity.IssuesStatus; issue_records_invalid = $M.Issues.InvalidEntries; issue_codes_unrecognized = $M.Issues.UnknownCodes; negative_block_reasons = @($Integrity.BlockReasons)
        }
        manifest                 = [ordered]@{
            status = $M.Manifest.Status; entries = $M.Manifest.Entries.Count; resolved = $resolved; unstable = $unstable
            rejected_by_status = $sorted; used_copy_relative = $M.Manifest.UsedCopyRelative; derived_from_copy = $M.Manifest.DerivedFromCopy
            case_renamed = [bool]$M.Manifest.CaseRenamed; unreferenced_files = $M.Manifest.OrphanFiles; partial_copy_remnants = $M.Manifest.PartialFiles
        }
        profiles                 = [ordered]@{ status = $M.Profiles.Status; rows = $M.Profiles.Rows.Count; other_rows = $M.Profiles.OtherRowCount }
        aliases                  = $aliases
        sources                  = $sources
        checks                   = $checks
        event_logs               = $events
        chromium_analysis        = (Get-ChromiumShadowReport $M)
        preservation_state       = $Preservation
        variant_observation      = (Get-VariantObservationReport $Ctx $EvidenceUsable $Integrity)
        k2f_residual             = $K2FShadow
        transport_security_analysis = $TsShadow
        warnings                 = @($M.Warnings | Sort-Object)
        notes                    = @($Ctx.Notes.Keys | Sort-Object)
    }
}

function Get-IntegrityState {
    <#
      C0-R01: three independent states instead of root_hash_status alone.
        root hash      : SUMMARY / external value (B0Case)
        index syntax   : valid | invalid | absent | not_checked
        index content  : verified | partial | mismatch | not_checked
        copy hashes    : number of manifest entries whose copy failed hash / index verification
      Negative evidence (not_detected, complete coverage) is allowed only when all of them are verified.
      C0-R02: and only when collection_issues.json parsed with a matching issues_count, collection_aborted is
      false, and the collector version is known. Unknown (null) never counts as success.
    #>
    param($M)
    $ic = $M.Integrity.IndexCheck
    $syntax = 'not_checked'; $content = 'not_checked'
    switch -CaseSensitive ($ic) {
        'verified'                 { $syntax = 'valid'; $content = 'verified' }
        'verified_with_unreadable' { $syntax = 'valid'; $content = 'partial' }
        'verified_partial_limit'   { $syntax = 'valid'; $content = 'partial' }
        'mismatch'                 { $syntax = 'valid'; $content = 'mismatch' }
        'untrusted'                { $syntax = 'valid'; $content = 'not_checked' }
        'invalid_format'           { $syntax = 'invalid' }
        'declared_but_absent'      { $syntax = 'absent' }
        'not_available'            { $syntax = 'absent' }
        'unreadable'               { $syntax = 'absent' }
    }
    $hashFail = @($M.Manifest.Entries | Where-Object { @('HASH_MISMATCH', 'HASH_FIELD_INVALID', 'LENGTH_MISMATCH', 'INDEX_UNLISTED', 'INDEX_HASH_MISMATCH', 'FILE_MISSING', 'READ_ERROR') -ccontains $_.Status }).Count
    $root = $M.Integrity.RootHashStatus
    # C0-R02: an unknown value never allows negatives (no '-ne $false'). collection_issues.json must be parsed
    # and its count must equal SUMMARY issues_count; SUMMARY must be readable, collection_aborted must be the
    # boolean false, and the collector version must be one this parser knows.
    $cnt = $M.Integrity.IssuesCountConsistent
    $issuesOk = ($M.Issues.Status -ceq 'ok') -and ($cnt -is [bool]) -and $cnt
    $ab = $M.Summary.Flags['collection_aborted']
    $finishedOk = [bool]$M.Summary.ParseOk -and ($ab -is [bool]) -and (-not $ab)
    $versionOk = ($M.Summary.VersionStatus -ceq 'known')
    $block = New-Object System.Collections.ArrayList
    if (-not (@('verified_external', 'consistent_internal_only') -ccontains $root)) { [void]$block.Add('ROOT_HASH_UNVERIFIED') }
    if ($syntax -cne 'valid') { [void]$block.Add('INDEX_SYNTAX_UNVERIFIED') }
    if ($content -cne 'verified') { [void]$block.Add('INDEX_CONTENT_UNVERIFIED') }
    if ($hashFail -ne 0) { [void]$block.Add('COPY_HASH_FAILURES') }
    if (-not (@('ok') -ccontains $M.Manifest.Status)) { [void]$block.Add('MANIFEST_NOT_OK') }
    if (-not $issuesOk) { [void]$block.Add('ISSUES_UNVERIFIED') }
    # C0-R03: a malformed record or an unrecognised code may be a collection failure no source mapping sees.
    if ($M.Issues.InvalidEntries -ne 0) { [void]$block.Add('ISSUE_RECORD_INVALID') }
    if ($M.Issues.UnknownCodes -ne 0) { [void]$block.Add('ISSUE_CODE_UNRECOGNIZED') }
    if (-not $finishedOk) { [void]$block.Add('COLLECTION_NOT_CONFIRMED_FINISHED') }
    if (-not $versionOk) { [void]$block.Add('COLLECTOR_VERSION_UNSUPPORTED') }
    # P-11 (interim, until P1-5 maps it into the primary-log decision): a -LauncherDir skipped as not local was NOT
    # collected, yet launcher coverage does not see it. Known code in rc2, but negatives stay blocked. Checked on the
    # code only, so an unexpected scope cannot bypass it; detected findings are not touched.
    if (@($M.Issues.Items | Where-Object { $_.Code -ceq 'launcher_path_not_local' }).Count -gt 0) { [void]$block.Add('LAUNCHER_PATH_NOT_LOCAL') }
    # Root limit (P1, after G3): a recorded root count that contradicts the launcher copies (higher root number, negative
    # count, invalid root number) means the case is not what the collector wrote; positives are kept, negatives blocked.
    if (Test-LauncherRootCountInconsistent $M) { [void]$block.Add('LAUNCHER_ROOT_COUNT_INCONSISTENT') }
    # P1-1: a known code with a scope the collector never writes for it cannot be attributed to its source.
    if ([int]$M.Issues.ScopeUnexpected -ne 0) { [void]$block.Add('ISSUE_SCOPE_UNEXPECTED') }
    # P1-3: a bulk failure of another profile that cannot be mapped to a known alias may hide any profile's source.
    if (@($M.Issues.Items | Where-Object { ($_.Code -ceq 'profile_bulk_unavailable') -and (($null -eq $_.BulkAlias) -or ($null -eq $M.Aliases[$_.BulkAlias])) }).Count -gt 0) { [void]$block.Add('PROFILE_BULK_UNATTRIBUTED') }
    # The block list is the single source of the decision: negatives are allowed only when it is empty.
    $ok = ($block.Count -eq 0)
    return @{ IndexSyntax = $syntax; IndexContent = $content; CopyHashFailures = $hashFail; IssuesStatus = $M.Issues.Status; BlockReasons = @($block); NegativeAllowed = [bool]$ok }
}

function Invoke-NikkeIntegrityGate {
    <#
      Pure. When negative evidence is not allowed, no complete coverage may reach Assess: every complete
      core source / primary log / supplement / not_detected finding becomes partial/collection_unavailable
      (fatal for X0). Detected findings are left as they are.
    #>
    param([Parameter(Mandatory = $true)] $AssessInput, [Parameter(Mandatory = $true)] [bool]$NegativeAllowed)
    if ($NegativeAllowed) { return $AssessInput }
    $sc = $AssessInput['scope']
    if ($null -ne $sc) {
        $core = $sc['core_sources']
        if ($null -ne $core) { foreach ($k in @($core.Keys)) { if (@('complete', 'not_applicable') -ccontains $core[$k]['coverage_status']) { $core[$k]['coverage_status'] = 'partial'; $core[$k]['coverage_reason'] = 'collection_unavailable' } } }
        foreach ($rk in @('primary_log', 'independent_supplement')) {
            $rec = $sc[$rk]
            if (($null -ne $rec) -and ($rec['coverage_status'] -ceq 'complete')) { $rec['coverage_status'] = 'partial'; $rec['coverage_reason'] = 'collection_unavailable' }
        }
    }
    foreach ($f in @($AssessInput['findings'])) {
        if (($f['finding_status'] -ceq 'not_detected') -and (@('complete', 'not_applicable') -ccontains $f['coverage_status'])) { $f['coverage_status'] = 'partial'; $f['coverage_reason'] = 'collection_unavailable' }
    }
    return $AssessInput
}

function Get-NikkeB0CheckPlan { return @($script:CheckPlan | ForEach-Object { $h = @{}; foreach ($k in $_.Keys) { $h[$k] = $_[$k] }; $h }) }

Export-ModuleMember -Function ConvertTo-NikkeAssessInput, Get-NikkeB0CheckPlan, Invoke-NikkeIntegrityGate
