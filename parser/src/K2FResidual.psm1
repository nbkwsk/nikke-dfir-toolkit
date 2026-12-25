#Requires -Version 5.1
<#
  NIKKE DFIR - K2F residual / Chrome COM-hijack persistence analysis v0.1 (PURE, offline).

  Design: parser/docs/K2F_Residual_v0.1.md. Norm: frozen design v1.3.1 section 0.3, A06, A13, section 4.2.

  Two stages, so raw values never leave the parser process:
    1. ConvertTo-NikkeK2FObservation  (INTERNAL, privileged): takes the raw com_registry.json rows, the raw
       profile rows (SID, profile path), the B0Case alias map and the B0Case manifest entries plus their
       'source' strings. It classifies the InprocServer32 default value, maps HKCU/HKU/HKLM rows to subjects,
       and joins a COM path to a manifest 'source' by STRING comparison only. It returns an observation model
       with closed enums, internal integer ids and B0Case status codes only: no SID, path, value or 64-hex name.
    2. Get-NikkeK2FResidualResult     (shareable): takes that observation plus the coverage / evidence-integrity
       values the existing builder already computes, and returns the allowlisted result
       (schema nikke-dfir-k2f-residual/0.1). Every string in it is checked by Test-NikkeK2FSafeResult.

  This module does NOT: touch any file system, open a manifest 'source' path, read the live registry, inspect
  processes or loaded modules, use the network or the environment, or write anything. It never expands
  REG_EXPAND_SZ, never compares a 64-hex directory name with a file hash, and has no sample-hash IOC.

  What a result means: registration and file presence AT COLLECTION TIME (collection_snapshot). Whether the DLL
  was ever loaded, whether the agent ran, and the current state of the PC are NOT evaluated.

  v0.1 review (KR-R01): the E3 conditions are evaluated (finding e3_evaluation = candidate | blocked) but an E3
  grade is NOT emitted while $script:E3Enabled is $false. There is deliberately no parameter, input field or
  environment switch for it: enabling E3 is a reviewed source change after the real com_registry.json format has
  been validated (parser/docs/K2F_Residual_v0.1.md section 9).
  Errors: exported functions throw fixed codes only (K2F_*); exception texts are never propagated.
#>
Set-StrictMode -Version 2.0

$script:ModuleVersion = '0.1.0'
$script:ResultSchema = 'nikke-dfir-k2f-residual/0.1'
$script:ObservationSchema = 'nikke-dfir-k2f-observation/0.1'

# ---------------------------------------------------------------- fixed patterns (design A06)
$script:ClsidKeyRx = '(?i)^Software\\Classes\\CLSID\\\{E77CC89B-7401-4C04-8CED-149DB35ADD04\}(\\InprocServer32)?$'
$script:SidRx = '^S-1-5-21-[0-9]+(-[0-9]+)+$'
$script:AliasRx = '^(current|sid_[0-9]{1,3})$'
$script:UtcRx = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z$'
# <Profile>\AppData\Local\Google\Chrome\User Data\PlatformExperienceHelper\<64-hex>\platform_experience_helper.dll
$script:PehUserRx = '(?i)^(?<prefix>[A-Za-z]:\\.+?)\\AppData\\Local\\Google\\Chrome\\User Data\\PlatformExperienceHelper\\(?<hex>[0-9a-f]{64})\\platform_experience_helper\.dll$'
# Same structure without a resolvable profile prefix (redirected LocalAppData or an unexpanded variable).
$script:PehSuffixRx = '(?i)\\Google\\Chrome\\User Data\\PlatformExperienceHelper\\[0-9a-f]{64}\\platform_experience_helper\.dll$'
# Older placement candidates (A06): Chrome\Application[\<version>][\PlatformExperienceHelper]\platform_experience_helper.dll
$script:PehLegacyRx = '(?i)\\Google\\Chrome\\Application\\(?:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\\)?(?:PlatformExperienceHelper\\)?platform_experience_helper\.dll$'
# Manifest 'source' of a chrome_artifacts copy (collector Collect-ChromeArtifacts).
$script:PehSourceRx = '(?i)^(?<prefix>[A-Za-z]:\\.+?)\\AppData\\Local\\Google\\Chrome\\User Data\\PlatformExperienceHelper\\(?<hex>[0-9a-f]{64})\\(?<leaf>platform_experience_helper\.dll|platform_experience_helper\.dll\.old|old-clsid\.txt)$'
# Case-relative copy paths (B0Case Test-BLayout already validated them; checked again here).
$script:ArtifactRelRx = '^chrome_suspect/(?<alias>current|sid_[0-9]{1,3})/(?<hex>[0-9a-fA-F]{64})/(?<leaf>platform_experience_helper\.dll|platform_experience_helper\.dll\.old|old-clsid\.txt)$'
$script:RemnantRelRx = '^chrome_remnants/(?<alias>current|sid_[0-9]{1,3})/root_(?<root>[0-9])/(?<dir>.+)/(?<leaf>old-clsid\.txt|platform_experience_helper\.dll|platform_experience_helper\.dll\.old)$'

# ---------------------------------------------------------------- closed enums (design 0.3 + this module)
$script:CovStatuses = @('complete', 'partial', 'not_collected', 'permission_denied', 'missing', 'expired', 'unsupported', 'not_enabled', 'not_applicable', 'error')
$script:CovReasons = @('none', 'compressed_unparsed', 'format_unparsed', 'limit_reached', 'source_missing', 'period_not_covered', 'account_not_accessible', 'not_implemented',
    'session_boundary_uncertain', 'unsupported_version', 'source_changed_during_scan', 'origin_unverified', 'sid_unresolved', 'sensor_inactive', 'parser_error', 'collection_unavailable')
# Mirrors B0ToAssess.psm1 ($script:StatusSeverity / $script:ReasonOrder) so merged coverage agrees with the builder.
$script:StatusSeverity = @{ complete = 0; not_applicable = 0; partial = 1; unsupported = 2; not_enabled = 3; expired = 3; not_collected = 3; missing = 4; permission_denied = 5; error = 6 }
$script:ReasonOrder = @('collection_unavailable', 'parser_error', 'source_changed_during_scan', 'account_not_accessible', 'sid_unresolved', 'limit_reached', 'source_missing', 'format_unparsed', 'not_implemented', 'none')
# Mirrors B0ToAssess.psm1 $script:EntryReason (manifest entry status -> reason when a copy cannot be used).
$script:EntryReason = @{ LIMIT_FILE_SIZE = 'limit_reached'; LIMIT_TOTAL_HASH = 'limit_reached' }
$script:GradeRank = @{ E1 = 1; E2 = 2; E3 = 3; E4 = 4 }
$script:PStatusRank = @{ unknown = 0; none_observed = 1; suspected = 2; probable = 3; observed = 4 }
# Grade / status caps per finding code. Ledger maxima (assess/config/ioc-ledger.json) or stricter parser decisions.
$script:Caps = @{
    HKCU_COM_POINTS_TO_SUSPICIOUS_DLL = @('E3', 'probable')    # ledger P3-01
    PEH_64HEX_DLL_PRESENT             = @('E2', 'suspected')   # D-04: DLL alone = E2 (ledger allows E3)
    COM_CLSID_DEFAULT_EMPTY           = @('E2', 'suspected')   # ledger P3-03
    DLL_OLD_REMNANT                   = @('E2', 'suspected')   # ledger P3-03
    COM_REMNANTS_CORRELATED           = @('E2', 'suspected')   # v0.1: no USN / attack-time input (ledger allows E3)
    PEH_64HEX_DLL_KNOWN_HASH          = @($null, 'unknown')    # disabled: sample hash unverified (design 8)
    DLL_LOAD_EVENT_RELIABLE           = @($null, 'unknown')    # not implemented
}
# KR-R01: source constant, not a parameter. While $false the best grade emitted is E2 (an E3 candidate is recorded).
$script:E3Enabled = $false
$script:SlotStates = @('value_present', 'empty_string', 'no_default_value', 'key_absent', 'read_failed', 'not_read', 'no_row', 'unsupported_kind', 'malformed_row')
$script:SuspiciousClasses = @('peh_user_pattern', 'peh_legacy_pattern', 'peh_name_other_location')
$script:Views = @('Registry64', 'Registry32')

# Every string the shared result may contain (besides SID_ALIAS_nn, GRP_nn, UTC and the version constants).
$script:SafeTokens = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($t in @($script:CovStatuses + $script:CovReasons + $script:SlotStates + @(
            'detected', 'not_detected', 'indeterminate', 'E1', 'E2', 'E3', 'E4',
            'unknown', 'none_observed', 'suspected', 'probable', 'observed',
            'exposure', 'payload_download', 'agent_stage_reached', 'agent_execution', 'persistence_install', 'persistence_load', 'collection',
            'c2_contact', 'upload_observed', 'exfiltration_content', 'cleanup',
            'registered', 'dll_present', 'load_observed', 'cleanup_possible',
            'registry', 'filesystem', 'P3-01', 'P3-02', 'P3-03', 'P3-04',
            'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL', 'PEH_64HEX_DLL_PRESENT', 'PEH_64HEX_DLL_KNOWN_HASH', 'COM_CLSID_DEFAULT_EMPTY', 'DLL_OLD_REMNANT',
            'COM_REMNANTS_CORRELATED', 'DLL_LOAD_EVENT_RELIABLE',
            'file_metadata_utc', 'unavailable', 'collection_snapshot', 'verified', 'case_only', 'unverified',
            'key_present', 'reg_sz', 'reg_expand_sz', 'other', 'none',
            'peh_user_pattern', 'peh_legacy_pattern', 'peh_name_other_location', 'wpc_dll', 'other_dll', 'invalid_path',
            'absolute', 'unexpanded_variable', 'bare_name', 'invalid',
            'match', 'mismatch', 'not_applicable', 'same_path_copy', 'no_copy_in_case', 'ambiguous', 'not_evaluated',
            'collector_account', 'other_account', 'machine', 'unresolved', 'mixed', 'user',
            'peh_dll', 'dll_old', 'old_clsid_txt', 'legacy_dll', 'com_registration', 'com_default_empty',
            'com_dll_same_path_verified', 'com_dll_same_path_blocked', 'com_only', 'empty_com_with_remnants', 'empty_com_only', 'dll_without_com_link', 'remnants_only',
            'ok', 'missing', 'parse_error', 'integrity_error', 'completed', 'not_completed',
            'reuse_existing_parser_P4-01_P4-02', 'candidate', 'blocked',
            # E3 blockers
            'not_peh_hex_pattern', 'registry32_only', 'path_not_absolute', 'com_rows_conflict', 'profile_mismatch', 'profile_unknown',
            'sid_attribution_unresolved', 'sid_attribution_conflict', 'referenced_file_not_in_case', 'ambiguous_copy', 'copy_not_verified',
            'source_unstable', 'copy_integrity_unverified', 'file_attribution_unverified', 'case_integrity_not_ok', 'com_coverage_incomplete', 'machine_scope',
            # notes
            'LOAD_NOT_EVALUATED', 'CURRENT_STATE_NOT_EVALUATED', 'HEX_DIR_NAME_NOT_COMPARED_TO_HASH', 'KNOWN_SAMPLE_HASH_DISABLED', 'REG_EXPAND_SZ_NOT_EXPANDED',
            'HKU_UNLOADED_HIVE_NOT_DISTINGUISHABLE', 'PEH_FOLDER_ABSENCE_UNCONFIRMED', 'REFERENCED_DLL_NOT_IN_CASE', 'DELETION_ACTOR_UNKNOWN',
            'INTEGRITY_GATE_NEGATIVES_BLOCKED', 'MACHINE_COM_PEH_PATTERN', 'USER_COM_OTHER_DLL', 'CLSID_KEY_WITHOUT_INPROC', 'COM_ROWS_UNRECOGNIZED',
            'COM_SID_UNMAPPED', 'COVERAGE_INPUT_INVALID', 'FILE_ENTRIES_UNUSABLE', 'NO_PAST_DELETION_INFERENCE',
            'E3_CANDIDATE_NOT_EMITTED_PENDING_VALIDATION', 'INTEGRITY_INPUT_INVALID', 'INPROC_DEFAULT_VALUE_MISSING',
            'EMPTY_DEFAULT_IN_OTHER_VIEW', 'CLSID_KEY_DEFAULT_EMPTY_OBSERVED', 'REGISTRY32_REGISTRATION_E2_ONLY'))) { [void]$script:SafeTokens.Add($t) }

# ---------------------------------------------------------------- small helpers
function Stop-K2FFixed {
    <# Re-throws an own fixed code (K2F_*) unchanged; anything else becomes K2F_INTERNAL_ERROR (no value can leak). #>
    param($ErrorRecord)
    $m = ''
    try { $m = [string]$ErrorRecord.Exception.Message } catch { $m = '' }
    if ($m -cmatch '^K2F_[A-Z0-9_]{1,40}$') { throw $m }
    throw 'K2F_INTERNAL_ERROR'
}

function Get-KProp {
    # Case-sensitive property read from a hashtable or a ConvertFrom-Json object. $null when absent.
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) {
        foreach ($k in @($Obj.Keys)) { if (($k -is [string]) -and ($k -ceq $Name)) { return , $Obj[$k] } }
        return $null
    }
    if ($Obj -is [System.Management.Automation.PSCustomObject]) {
        $p = $Obj.PSObject.Properties[$Name]
        if (($null -ne $p) -and ($p.Name -ceq $Name)) { return , $p.Value }
    }
    return $null
}

function New-Cov { param([string]$S, [string]$R) return @{ Status = $S; Reason = $R } }

function Select-WorstReason {
    param($Reasons)
    foreach ($r in $script:ReasonOrder) { if (@($Reasons) -ccontains $r) { return $r } }
    return 'none'
}

function Merge-Cov {
    <# Worst status wins; among records with that status the most severe reason (same rule as B0ToAssess). #>
    param($List)
    $items = @($List | Where-Object { $null -ne $_ })
    if ($items.Count -eq 0) { return (New-Cov 'not_collected' 'collection_unavailable') }
    $worst = $items[0].Status
    foreach ($c in $items) { if ($script:StatusSeverity[$c.Status] -gt $script:StatusSeverity[$worst]) { $worst = $c.Status } }
    $reasons = @($items | Where-Object { $_.Status -ceq $worst } | ForEach-Object { $_.Reason })
    return (New-Cov $worst (Select-WorstReason $reasons))
}

function Add-CovReasons {
    <# Degrades a coverage record by extra reasons: complete -> partial; partial keeps the worst reason. #>
    param($Cov, $Reasons)
    $rs = @($Reasons | Where-Object { $null -ne $_ })
    if ($rs.Count -eq 0) { return $Cov }
    if ($Cov.Status -ceq 'complete') { return (New-Cov 'partial' (Select-WorstReason $rs)) }
    if ($Cov.Status -ceq 'partial') { return (New-Cov 'partial' (Select-WorstReason (@($rs) + @($Cov.Reason)))) }
    return $Cov
}

function Get-K2FNotNegativeCov {
    <# A copy exists but is unusable: keep the (already degraded) reason, but never report complete coverage. #>
    param($Cov)
    if (@('complete', 'not_applicable') -ccontains $Cov.Status) { return (New-Cov 'partial' 'collection_unavailable') }
    return $Cov
}

function Test-K2FAbsolutePath {
    <# A plain local absolute path: drive letter, no device/UNC/ADS form, no '.'/'..' segment, no wildcard. #>
    param([string]$P)
    if ($P.Length -gt 1024) { return $false }
    if ($P -cnotmatch '^[A-Za-z]:\\') { return $false }
    if ($P.Substring(2).IndexOf(':') -ge 0) { return $false }
    if ($P -match '[<>"|?*/\x00-\x1F]') { return $false }
    if ($P.IndexOf('\\', [StringComparison]::Ordinal) -ge 0) { return $false }
    if ($P -match '(^|\\)\.{1,2}(\\|$)') { return $false }
    if ($P.EndsWith('\') -or $P.EndsWith(' ') -or $P.EndsWith('.')) { return $false }
    return $true
}

function Get-K2FProfilePrefix {
    <# The profile_path of a profiles.json row as a comparable prefix, or $null (same rule as B0Case Resolve-BAliases). #>
    param($Path)
    if (($Path -is [string]) -and ($Path -match '^[A-Za-z]:\\') -and ($Path.IndexOf('%') -lt 0)) { return $Path.TrimEnd('\') }
    return $null
}

function Get-K2FPathClass {
    <#
      Classifies a REG_SZ / REG_EXPAND_SZ InprocServer32 default value WITHOUT expanding or resolving it.
      Returns Class, Form, Path (absolute form only; PRIVATE, stage 1 only) and Prefix (PRIVATE).
    #>
    param([string]$Data)
    $res = @{ Class = 'other_dll'; Form = 'absolute'; Path = $null; Prefix = $null }
    $s = $Data
    if (($s.Length -ge 2) -and $s.StartsWith('"') -and $s.EndsWith('"')) { $s = $s.Substring(1, $s.Length - 2) }
    if (($s.Length -eq 0) -or ($s.IndexOf('"') -ge 0) -or ($s.Trim().Length -ne $s.Length)) { $res.Class = 'invalid_path'; $res.Form = 'invalid'; return $res }
    if ($s.IndexOf('%') -ge 0) { $res.Form = 'unexpanded_variable' }
    elseif ($s.IndexOf('\') -lt 0) { $res.Form = 'bare_name' }
    elseif (-not (Test-K2FAbsolutePath $s)) { $res.Class = 'invalid_path'; $res.Form = 'invalid'; return $res }
    $leaf = $s.Substring($s.LastIndexOf('\') + 1)
    $m = [regex]::Match($s, $script:PehUserRx)
    if ($m.Success -and ($res.Form -ceq 'absolute')) { $res.Class = 'peh_user_pattern'; $res.Prefix = $m.Groups['prefix'].Value }
    elseif ($s -match $script:PehSuffixRx) { $res.Class = 'peh_user_pattern' }
    elseif ($s -match $script:PehLegacyRx) { $res.Class = 'peh_legacy_pattern' }
    elseif ($leaf -ieq 'platform_experience_helper.dll') { $res.Class = 'peh_name_other_location' }
    elseif ($leaf -ieq 'wpc.dll') { $res.Class = 'wpc_dll' }
    if ($res.Form -ceq 'absolute') { $res.Path = $s }
    return $res
}

function Get-K2FInprocSlot {
    <# One InprocServer32 row -> state of its default value (the value is classified, never expanded). #>
    param($Row)
    $r = @{ State = $null; Kind = 'none'; Class = 'none'; Form = 'none'; Path = $null; Prefix = $null; Conflict = $false }
    if ($Row.Status -ceq 'unavailable') { $r.State = 'read_failed'; return $r }
    if ($Row.Status -cne 'read') { $r.State = 'not_read'; return $r }
    if (-not $Row.Exists) { $r.State = 'key_absent'; return $r }
    $vals = $Row.Values
    if ($null -eq $vals) { $r.State = 'malformed_row'; return $r }
    $def = @()
    foreach ($v in @($vals)) {
        $n = Get-KProp $v 'name'
        if (-not ($n -is [string])) { $r.State = 'malformed_row'; return $r }
        if ($n.Length -eq 0) { $def += , $v }
    }
    if ($def.Count -eq 0) { $r.State = 'no_default_value'; return $r }
    if ($def.Count -gt 1) { $r.State = 'malformed_row'; return $r }
    $kind = Get-KProp $def[0] 'kind'; $data = Get-KProp $def[0] 'data'
    if ($kind -ceq 'String') { $r.Kind = 'reg_sz' } elseif ($kind -ceq 'ExpandString') { $r.Kind = 'reg_expand_sz' } else { $r.Kind = 'other'; $r.State = 'unsupported_kind'; return $r }
    if (-not ($data -is [string])) { $r.State = 'unsupported_kind'; return $r }
    if ($data.Length -eq 0) { $r.State = 'empty_string'; return $r }
    $r.State = 'value_present'
    $pc = Get-K2FPathClass $data
    $r.Class = $pc.Class; $r.Form = $pc.Form; $r.Path = $pc.Path; $r.Prefix = $pc.Prefix
    return $r
}

function Get-K2FSlotSig {
    param($Slot)
    $p = ''; if ($null -ne $Slot.Path) { $p = $Slot.Path.ToLowerInvariant() }
    return ($Slot.State + '|' + $Slot.Kind + '|' + $Slot.Class + '|' + $Slot.Form + '|' + $p)
}

# ---------------------------------------------------------------- stage 1: internal observation (raw values in, enums out)
function ConvertTo-NikkeK2FObservation {
    <# Exported wrapper of Invoke-K2FObservationCore (see there). Throws fixed codes only. #>
    param([string]$ComStatus, $ComRows, [string]$ProfileStatus, $ProfileRows, $Aliases, $ManifestEntries, $ManifestSources)
    try { return (Invoke-K2FObservationCore -ComStatus $ComStatus -ComRows $ComRows -ProfileStatus $ProfileStatus -ProfileRows $ProfileRows -Aliases $Aliases -ManifestEntries $ManifestEntries -ManifestSources $ManifestSources) }
    catch { Stop-K2FFixed $_ }
}

function Invoke-K2FObservationCore {
    <#
      .SYNOPSIS INTERNAL. Raw COM rows / profile rows / manifest entries -> anonymised observation model.
      -ComStatus        B0Case M.Com.Status (ok | missing | parse_error | integrity_error)
      -ComRows          the parsed private/com_registry.json array (raw rows)
      -ProfileStatus    B0Case M.Profiles.Status
      -ProfileRows      raw profile rows @{ Sid; Path; IsCollectorUser } in profiles.json order (B0Case M.Private.ProfileRaw)
      -Aliases          B0Case M.Aliases (alias -> @{ SidOrdinal; Attribution })
      -ManifestEntries  B0Case M.Manifest.Entries
      -ManifestSources  B0Case M.Private.ManifestSources (index-aligned with the entries; PRIVATE)
      The return value holds no SID, path, registry value or 64-hex name; the caller must still discard its
      own raw inputs afterwards.
    #>
    param([string]$ComStatus, $ComRows, [string]$ProfileStatus, $ProfileRows, $Aliases, $ManifestEntries, $ManifestSources)
    $comSt = 'parse_error'; if (@('ok', 'missing', 'parse_error', 'integrity_error') -ccontains $ComStatus) { $comSt = $ComStatus }
    if (-not ($Aliases -is [System.Collections.IDictionary])) { $Aliases = $null }
    $profSt = 'missing'; if (@('ok', 'missing', 'parse_error', 'integrity_error') -ccontains $ProfileStatus) { $profSt = $ProfileStatus }
    $ctx = @{
        Subjects = New-Object System.Collections.Specialized.OrderedDictionary
        Files = New-Object System.Collections.ArrayList
        Counters = @{ ComRows = 0; ComRowsUnrecognized = 0; ComRowsUnmapped = 0; ComRowsMerged = 0; FileEntries = 0; FileEntriesUnusable = 0 }
        Unusable = @{}
        Profiles = @(); Collector = @(); Others = @()
        Aliases = $Aliases
        Unmapped = @{}
    }
    if ($profSt -ceq 'ok') {
        foreach ($p in @($ProfileRows)) {
            if ($null -eq $p) { continue }
            $sid = Get-KProp $p 'Sid'; $me = Get-KProp $p 'IsCollectorUser'
            if (-not (($sid -is [string]) -and ($sid -cmatch $script:SidRx) -and ($me -is [bool]))) { continue }
            $row = @{ Sid = $sid; Prefix = (Get-K2FProfilePrefix (Get-KProp $p 'Path')); IsCollectorUser = $me; Ordinal = ($ctx.Profiles.Count + 1) }
            $ctx.Profiles += , $row
            if ($me) { $ctx.Collector += , $row } else { $ctx.Others += , $row }
        }
    }

    # ---- files (chrome_artifacts_<alias>, chrome_remnants), joined to their manifest 'source' by index only
    $dirKeys = @{}
    $srcList = @($ManifestSources)
    foreach ($en in @($ManifestEntries)) {
        if (-not ($en -is [System.Collections.IDictionary])) { continue }
        $cat = $en.Category
        if (-not ($cat -is [string])) { continue }
        $catKind = $null; $catAlias = $null
        $cm = [regex]::Match($cat, '^chrome_artifacts_(current|sid_[0-9]{1,3})$')
        if ($cm.Success) { $catKind = 'chrome_artifacts'; $catAlias = $cm.Groups[1].Value }
        elseif ($cat -ceq 'chrome_remnants') { $catKind = 'chrome_remnants' }
        else { continue }
        $ctx.Counters.FileEntries++
        $uKey = $catKind; if ($null -ne $catAlias) { $uKey = $catKind + ':' + $catAlias }
        $rel = $en.Rel
        $m = $null
        if ($rel -is [string]) { if ($catKind -ceq 'chrome_artifacts') { $m = [regex]::Match($rel, $script:ArtifactRelRx) } else { $m = [regex]::Match($rel, $script:RemnantRelRx) } }
        if (($null -eq $m) -or (-not $m.Success) -or (($catKind -ceq 'chrome_artifacts') -and ($m.Groups['alias'].Value -cne $catAlias))) {
            $ctx.Counters.FileEntriesUnusable++
            if (-not $ctx.Unusable.ContainsKey($uKey)) { $ctx.Unusable[$uKey] = 0 }
            $ctx.Unusable[$uKey]++
            continue
        }
        $relAlias = $m.Groups['alias'].Value
        $leaf = $m.Groups['leaf'].Value
        $dirStr = $rel.Substring(0, $rel.Length - $leaf.Length - 1).ToLowerInvariant()
        if (-not $dirKeys.ContainsKey($dirStr)) { $dirKeys[$dirStr] = $dirKeys.Count + 1 }
        $src = $null
        if (($en.Index -is [int]) -and ($en.Index -ge 0) -and ($en.Index -lt $srcList.Count) -and ($srcList[$en.Index] -is [string])) { $src = $srcList[$en.Index] }
        $aliasPrefix = Get-K2FAliasPrefix $ctx $relAlias
        $f = @{ Id = $ctx.Files.Count; ManifestIndex = $en.Index; Category = $catKind; Alias = $null; Kind = $null; Location = 'unknown'; DirKey = $dirKeys[$dirStr]
            Status = [string]$en.Status; Unstable = ($en.Unstable -eq $true); SourceModifiedUtc = $null; SourcePattern = 'unavailable'; ProfileMatch = 'unknown'; Source = $src }
        if (($en.SourceModifiedUtc -is [string]) -and ($en.SourceModifiedUtc -cmatch $script:UtcRx)) { $f.SourceModifiedUtc = $en.SourceModifiedUtc }
        if ($catKind -ceq 'chrome_artifacts') {
            $f.Location = 'peh_hex_dir'; $f.Alias = $relAlias
            $f.Kind = @{ 'platform_experience_helper.dll' = 'peh_dll'; 'platform_experience_helper.dll.old' = 'dll_old'; 'old-clsid.txt' = 'old_clsid' }[$leaf]
            if ($null -ne $src) {
                $sm = [regex]::Match($src, $script:PehSourceRx)
                if ($sm.Success -and ($sm.Groups['hex'].Value -ieq $m.Groups['hex'].Value) -and ($sm.Groups['leaf'].Value -ieq $leaf)) {
                    $f.SourcePattern = 'match'
                    if ($null -ne $aliasPrefix) { if ($sm.Groups['prefix'].Value.TrimEnd('\') -ieq $aliasPrefix) { $f.ProfileMatch = 'match' } else { $f.ProfileMatch = 'mismatch' } }
                }
                else { $f.SourcePattern = 'mismatch' }
            }
        }
        else {
            $f.Kind = @{ 'platform_experience_helper.dll' = 'legacy_dll'; 'platform_experience_helper.dll.old' = 'dll_old'; 'old-clsid.txt' = 'old_clsid' }[$leaf]
            # CO-08: Program Files remnants are machine-wide but filed under the first alias processed.
            if ($null -ne $src) {
                if (($null -ne $aliasPrefix) -and $src.StartsWith($aliasPrefix + '\', [StringComparison]::OrdinalIgnoreCase)) { $f.Location = 'chrome_application_user'; $f.Alias = $relAlias; $f.ProfileMatch = 'match' }
                elseif (Test-K2FAbsolutePath $src) { $f.Location = 'chrome_application_machine'; $f.ProfileMatch = 'not_applicable' }
                if ($src -match $script:PehLegacyRx -or $src -match '(?i)\\Google\\Chrome\\Application\\') { $f.SourcePattern = 'match' } else { $f.SourcePattern = 'mismatch' }
            }
        }
        [void]$ctx.Files.Add($f)
    }

    # ---- subjects: the collector's own account first, every known alias, then COM rows
    [void](Get-K2FSubject $ctx 'current')
    if ($null -ne $Aliases) { foreach ($a in @($Aliases.Keys | Where-Object { ($_ -is [string]) -and ($_ -cmatch $script:AliasRx) } | Sort-Object { if ($_ -ceq 'current') { 0 } else { [int]$_.Substring(4) } })) { [void](Get-K2FSubject $ctx $a) } }
    foreach ($f in $ctx.Files) { if ($null -ne $f.Alias) { [void](Get-K2FSubject $ctx $f.Alias) } }
    [void](Get-K2FSubject $ctx 'machine')   # always present: machine-wide remnants are reported even without HKLM rows

    if ($comSt -ceq 'ok') {
        foreach ($row in @($ComRows)) {
            if ($null -eq $row) { continue }
            $ctx.Counters.ComRows++
            $hive = Get-KProp $row 'hive'; $key = Get-KProp $row 'key'; $view = Get-KProp $row 'view'; $st = Get-KProp $row 'status'; $ex = Get-KProp $row 'exists'
            if (-not (($hive -is [string]) -and ($key -is [string]) -and ($script:Views -ccontains $view) -and (@('read', 'unavailable', 'unknown') -ccontains $st) -and ($ex -is [bool]))) { $ctx.Counters.ComRowsUnrecognized++; continue }
            $subjKey = $null; $path = $key
            if ($hive -ceq 'CurrentUser') { $subjKey = 'current' }
            elseif ($hive -ceq 'LocalMachine') { $subjKey = 'machine' }
            elseif ($hive -ceq 'Users') {
                $cut = $key.IndexOf('\')
                if ($cut -le 0) { $ctx.Counters.ComRowsUnrecognized++; continue }
                $sid = $key.Substring(0, $cut); $path = $key.Substring($cut + 1)
                if ($sid -cnotmatch $script:SidRx) { $ctx.Counters.ComRowsUnrecognized++; continue }
                $subjKey = Get-K2FSidAlias $ctx $sid
                if ($null -eq $subjKey) {
                    $ctx.Counters.ComRowsUnmapped++
                    if (-not $ctx.Unmapped.ContainsKey($sid)) { $ctx.Unmapped[$sid] = 'unmapped_' + ($ctx.Unmapped.Count + 1) }
                    $subjKey = $ctx.Unmapped[$sid]
                }
            }
            else { $ctx.Counters.ComRowsUnrecognized++; continue }
            $km = [regex]::Match($path, $script:ClsidKeyRx)
            if (-not $km.Success) { $ctx.Counters.ComRowsUnrecognized++; continue }
            $keyType = 'clsid'; if ($km.Groups[1].Success -and ($km.Groups[1].Value.Length -gt 0)) { $keyType = 'inproc' }
            $S = Get-K2FSubject $ctx $subjKey
            $S.Rows++
            $raw = @{ Status = $st; Exists = $ex; Values = (Get-KProp $row 'values') }
            $slot = $null
            $slot = Get-K2FInprocSlot $raw
            if ($keyType -ceq 'clsid') {
                # KR-R05: the CLSID key's own default value is recorded apart from the InprocServer32 default.
                $slot.KeyState = 'key_present'
                if (@('key_absent', 'read_failed', 'not_read') -ccontains $slot.State) { $slot.KeyState = $slot.State }
            }
            $slotKey = $keyType + '|' + $view
            $prev = $S.Slots[$slotKey]
            if ($null -eq $prev) { $S.Slots[$slotKey] = $slot; continue }
            # Same subject + key + view seen twice (HKCU and HKU\<own SID>): merge, never count twice.
            $S.Merged++; $ctx.Counters.ComRowsMerged++
            $failed = @('read_failed', 'not_read')
            if ($failed -ccontains $prev.State) { if ($failed -cnotcontains $slot.State) { $S.Slots[$slotKey] = $slot } ; continue }
            if ($failed -ccontains $slot.State) { continue }
            if ((Get-K2FSlotSig $prev) -cne (Get-K2FSlotSig $slot)) { $S.Conflict = $true; $prev.Conflict = $true }
        }
    }

    # ---- profile match and same-path join (string comparison only; nothing is opened)
    foreach ($S in $ctx.Subjects.Values) {
        foreach ($v in $script:Views) {
            $slot = $S.Slots['inproc|' + $v]
            if ($null -eq $slot) { continue }
            $slot.ProfileMatch = 'not_applicable'; $slot.Link = 'not_evaluated'; $slot.FileIds = @()
            if ($slot.State -cne 'value_present') { continue }
            if ($slot.Class -ceq 'peh_user_pattern') {
                if ($S.Scope -cne 'user') { $slot.ProfileMatch = 'not_applicable' }
                elseif (($null -ne $slot.Prefix) -and ($null -ne $S.Prefix)) { if ($slot.Prefix.TrimEnd('\') -ieq $S.Prefix) { $slot.ProfileMatch = 'match' } else { $slot.ProfileMatch = 'mismatch' } }
                else { $slot.ProfileMatch = 'unknown' }
            }
            if (($slot.Form -cne 'absolute') -or (@('peh_user_pattern', 'peh_legacy_pattern') -cnotcontains $slot.Class)) { continue }
            $want = 'peh_dll'; if ($slot.Class -ceq 'peh_legacy_pattern') { $want = 'legacy_dll' }
            $hits = @($ctx.Files | Where-Object { ($_.Kind -ceq $want) -and ($null -ne $_.Source) -and [string]::Equals($_.Source, $slot.Path, [StringComparison]::OrdinalIgnoreCase) })
            if ($hits.Count -eq 0) { $slot.Link = 'no_copy_in_case' }
            elseif ($hits.Count -eq 1) { $slot.Link = 'same_path_copy'; $slot.FileIds = @($hits[0].Id) }
            else { $slot.Link = 'ambiguous'; $slot.FileIds = @($hits | ForEach-Object { $_.Id }) }
        }
    }

    # ---- sanitised output: drop every raw string (SID, prefix, path, source)
    $subjOut = New-Object System.Collections.ArrayList
    foreach ($S in $ctx.Subjects.Values) {
        $clsid = @{}; $clsidDef = @{}; $inproc = @{}
        foreach ($v in $script:Views) {
            $c = $S.Slots['clsid|' + $v]
            if ($null -eq $c) { $clsid[$v] = 'no_row'; $clsidDef[$v] = 'no_row' } else { $clsid[$v] = $c.KeyState; $clsidDef[$v] = $c.State }
            $i = $S.Slots['inproc|' + $v]
            if ($null -eq $i) { $inproc[$v] = @{ State = 'no_row'; Kind = 'none'; Class = 'none'; Form = 'none'; ProfileMatch = 'not_applicable'; Link = 'not_evaluated'; FileIds = @(); Conflict = $false } }
            else { $inproc[$v] = @{ State = $i.State; Kind = $i.Kind; Class = $i.Class; Form = $i.Form; ProfileMatch = $i.ProfileMatch; Link = $i.Link; FileIds = @($i.FileIds); Conflict = [bool]$i.Conflict } }
        }
        [void]$subjOut.Add(@{ Key = $S.Key; Scope = $S.Scope; Alias = $S.Alias; IsCollector = $S.IsCollector; SidOrdinal = $S.SidOrdinal; Attribution = $S.Attribution
                ProfileKnown = ($null -ne $S.Prefix); Rows = $S.Rows; Merged = $S.Merged; Conflict = $S.Conflict; Clsid = $clsid; ClsidDefault = $clsidDef; Inproc = $inproc })
    }
    $filesOut = New-Object System.Collections.ArrayList
    foreach ($f in $ctx.Files) {
        [void]$filesOut.Add(@{ Id = $f.Id; ManifestIndex = $f.ManifestIndex; Category = $f.Category; Alias = $f.Alias; Kind = $f.Kind; Location = $f.Location; DirKey = $f.DirKey
                Status = $f.Status; Unstable = $f.Unstable; SourceModifiedUtc = $f.SourceModifiedUtc; SourcePattern = $f.SourcePattern; ProfileMatch = $f.ProfileMatch })
    }
    $ctx.Files.Clear(); $ctx.Profiles = @(); $ctx.Collector = @(); $ctx.Others = @(); $ctx.Unmapped = @{}
    return @{ Schema = $script:ObservationSchema; ComStatus = $comSt; ProfileStatus = $profSt; Subjects = $subjOut; Files = $filesOut; Counters = $ctx.Counters; Unusable = $ctx.Unusable }
}

function Get-K2FAliasPrefix {
    <# Profile prefix for an alias: 'current' = the single collector row; 'sid_N' = the N-th other row (collector loop order). #>
    param($Ctx, [string]$Alias)
    $row = Get-K2FAliasRow $Ctx $Alias
    if ($null -eq $row) { return $null }
    return $row.Prefix
}

function Get-K2FAliasRow {
    param($Ctx, [string]$Alias)
    if ($Alias -ceq 'current') { if (@($Ctx.Collector).Count -eq 1) { return $Ctx.Collector[0] }; return $null }
    if ($Alias -cmatch '^sid_([0-9]{1,3})$') {
        $n = [int]$Alias.Substring(4)
        if (($n -ge 1) -and ($n -le @($Ctx.Others).Count)) { return $Ctx.Others[$n - 1] }
    }
    return $null
}

function Get-K2FSidAlias {
    <# HKU\<SID> -> alias, the same positional rule as B0Case Read-BComSnapshot. $null when unmapped. #>
    param($Ctx, [string]$Sid)
    $others = 0; $alias = $null
    foreach ($row in $Ctx.Profiles) {
        if ($row.IsCollectorUser) { if ($row.Sid -ceq $Sid) { $alias = 'current' }; continue }
        $others++
        if ($row.Sid -ceq $Sid) { $alias = 'sid_' + $others }
    }
    return $alias
}

function Get-K2FSubject {
    param($Ctx, [string]$Key)
    if ($Ctx.Subjects.Contains($Key)) { return $Ctx.Subjects[$Key] }
    $S = @{ Key = $Key; Scope = 'user'; Alias = $null; IsCollector = $false; SidOrdinal = $null; Attribution = 'no_profile_row'; Prefix = $null; Rows = 0; Merged = 0; Conflict = $false; Slots = @{} }
    if ($Key -ceq 'machine') { $S.Scope = 'machine'; $S.Attribution = 'not_applicable' }
    elseif ($Key -cmatch '^unmapped_') { $S.Scope = 'unresolved' }
    else {
        $S.Alias = $Key; $S.IsCollector = ($Key -ceq 'current')
        $row = Get-K2FAliasRow $Ctx $Key
        if ($null -ne $row) { $S.Prefix = $row.Prefix }
        $am = $null; if ($Ctx.Aliases -is [System.Collections.IDictionary]) { $am = $Ctx.Aliases[$Key] }
        if ($null -ne $am) {
            $S.Attribution = [string](Get-KProp $am 'Attribution')
            $ord = Get-KProp $am 'SidOrdinal'
            if (($ord -is [int]) -or ($ord -is [long])) { $S.SidOrdinal = [int]$ord }
        }
        elseif ($null -ne $row) { $S.SidOrdinal = $row.Ordinal; $S.Attribution = 'profile_row_only' }
    }
    $Ctx.Subjects.Add($Key, $S)
    return $S
}

# ---------------------------------------------------------------- stage 2: shareable result
function Get-K2FInputCov {
    param($Rec, $Notes)
    if ($null -eq $Rec) { return $null }
    $s = Get-KProp $Rec 'Status'; $r = Get-KProp $Rec 'Reason'
    if (($script:CovStatuses -ccontains $s) -and ($script:CovReasons -ccontains $r) -and (-not (($s -ceq 'partial') -and ($r -ceq 'none')))) { return (New-Cov $s $r) }
    $Notes['COVERAGE_INPUT_INVALID'] = $true
    return (New-Cov 'error' 'parser_error')
}

function Get-K2FFileCov {
    <# Coverage given by the builder, degraded again by this module's own view of the entries (defence in depth). #>
    param($Base, $Files, [int]$Unusable)
    $cov = $Base
    if ($null -eq $cov) { $cov = New-Cov 'not_collected' 'collection_unavailable' }
    $list = @($Files)
    if ((($list.Count -gt 0) -or ($Unusable -gt 0)) -and (@('not_collected', 'missing') -ccontains $cov.Status)) { $cov = New-Cov 'partial' 'collection_unavailable' }
    $reasons = @()
    foreach ($f in $list) {
        if ($f.Status -cne 'RESOLVED') { if ($script:EntryReason.ContainsKey($f.Status)) { $reasons += $script:EntryReason[$f.Status] } else { $reasons += 'collection_unavailable' } }
        elseif ($f.Unstable) { $reasons += 'source_changed_during_scan' }
    }
    if ($Unusable -gt 0) { $reasons += 'collection_unavailable' }
    return (Add-CovReasons $cov $reasons)
}

function Get-K2FComCov {
    param($Obs, $S, [string]$RegPhase, $Notes)
    if ($Obs.ComStatus -ceq 'parse_error') { return (New-Cov 'error' 'parser_error') }
    if ($Obs.ComStatus -cne 'ok') {
        if ($RegPhase -ceq 'completed') { return (New-Cov 'error' 'collection_unavailable') }
        return (New-Cov 'not_collected' 'collection_unavailable')
    }
    $in = @($S.Inproc.Registry64, $S.Inproc.Registry32)
    $ks = @($S.Clsid.Registry64, $S.Clsid.Registry32)
    $bad = @('no_row', 'read_failed', 'not_read')
    if (($S.Scope -ceq 'user') -and (-not $S.IsCollector)) {
        # CO-04: an unloaded HKU hive is written as exists=false / status=read, exactly like an absent key.
        $seen = @($in | Where-Object { @('key_absent') + $bad -cnotcontains $_.State }).Count + @($ks | Where-Object { $_ -ceq 'key_present' }).Count
        if ($seen -eq 0) { $Notes['HKU_UNLOADED_HIVE_NOT_DISTINGUISHABLE'] = $true; return (New-Cov 'not_collected' 'account_not_accessible') }
    }
    $readable = @($in | Where-Object { @('malformed_row') + $bad -cnotcontains $_.State }).Count + @($ks | Where-Object { $bad -cnotcontains $_ }).Count
    if ($readable -eq 0) { return (New-Cov 'error' 'collection_unavailable') }
    $reasons = @()
    foreach ($x in $in) {
        if ($bad -ccontains $x.State) { $reasons += 'collection_unavailable' }
        elseif ($x.State -ceq 'malformed_row') { $reasons += 'parser_error' }
        elseif (($x.State -ceq 'unsupported_kind') -or ($x.Class -ceq 'invalid_path')) { $reasons += 'format_unparsed' }
    }
    foreach ($k in $ks) { if ($bad -ccontains $k) { $reasons += 'collection_unavailable' } }
    if ($S.Conflict) { $reasons += 'source_changed_during_scan' }
    if ($S.Scope -ceq 'unresolved') { $reasons += 'sid_unresolved' }
    if ($Obs.Counters.ComRowsUnrecognized -gt 0) { $reasons += 'parser_error' }
    if ($RegPhase -cne 'completed') { $reasons += 'collection_unavailable' }
    return (Add-CovReasons (New-Cov 'complete' 'none') $reasons)
}

function New-K2FFinding {
    param($Ctx, [string]$Check, [string]$Code, [string]$Prop, [string]$Fs, $Cov, $Grade, [string]$PStatus, [string]$PDetail, [string]$Kind, $SourceId, $TimeUtc, [string]$Ei, $Node, $ImpliedBy, $Blockers)
    $cap = $script:Caps[$Code]
    $g = $null; if (-not [string]::IsNullOrEmpty($Grade)) { $g = [string]$Grade }
    if ($null -ne $g) { if (($null -eq $cap[0]) -or ($script:GradeRank[$g] -gt $script:GradeRank[$cap[0]])) { $g = $cap[0] } }
    if ($script:PStatusRank[$PStatus] -gt $script:PStatusRank[$cap[1]]) { $PStatus = $cap[1] }
    if ($Fs -cne 'detected') { $g = $null; $PDetail = 'unknown' }
    $t = $null; $tb = 'unavailable'
    if (($TimeUtc -is [string]) -and ($TimeUtc -cmatch $script:UtcRx)) { $t = $TimeUtc; $tb = 'file_metadata_utc' }
    $sid = $null; if (-not [string]::IsNullOrEmpty($SourceId)) { $sid = [string]$SourceId }
    $f = [ordered]@{
        check_id = $Check; finding_code = $Code; proposition = $Prop
        finding_status = $Fs; coverage_status = $Cov.Status; coverage_reason = $Cov.Reason; coverage_window = 'unknown'
        evidence_grade = $g; proposition_status = $PStatus; execution_detail = 'unknown'; persistence_detail = $PDetail
        implied_by = @($ImpliedBy | Where-Object { $null -ne $_ }); source_kind = $Kind; source_id = $sid; observed_time_utc = $t; time_basis = $tb
        evidence_integrity = $Ei; evidence_group = $null; e3_evaluation = 'not_applicable'; e3_blockers = @($Blockers | Where-Object { $null -ne $_ })
        coverage_warning = ($Cov.Status -cne 'complete')
    }
    $Ctx.Findings.Add($f)
    $Ctx.FindingNodes.Add($Node)
    return $f
}

function Add-K2FNode {
    param($Ctx, [string]$Key, $SourceId, [string]$Scope)
    if (-not $Ctx.Uf.ContainsKey($Key)) { $Ctx.Uf[$Key] = $Key; $Ctx.UfOrder.Add($Key); $Ctx.NodeMeta[$Key] = @{ Members = (New-Object 'System.Collections.Generic.HashSet[string]'); SourceIds = (New-Object 'System.Collections.Generic.HashSet[string]'); Scopes = (New-Object 'System.Collections.Generic.HashSet[string]'); Unverified = 0 } }
    if (-not [string]::IsNullOrEmpty($SourceId)) { [void]$Ctx.NodeMeta[$Key].SourceIds.Add($SourceId) }
    if (-not [string]::IsNullOrEmpty($Scope)) { [void]$Ctx.NodeMeta[$Key].Scopes.Add($Scope) }
    return $Key
}

function Find-K2FRoot { param($Ctx, [string]$K) while ($Ctx.Uf[$K] -cne $K) { $K = $Ctx.Uf[$K] }; return $K }
function Join-K2FNodes { param($Ctx, [string]$A, [string]$B) $ra = Find-K2FRoot $Ctx $A; $rb = Find-K2FRoot $Ctx $B; if ($ra -cne $rb) { $Ctx.Uf[$rb] = $ra } }

# KR-R08: anonymous ids are a fixed prefix + a positive integer, zero-padded to two digits (01..99, then 100, 1000, ...).
# The validator accepts exactly this canonical form, bounded in length, so a large case is not rejected and no other
# text (SID, path, name) can pass as an id. Same D2 format as B0ToAssess Get-SourceId (SID_ALIAS_nn).
$script:AnonIdRx = '^(SID_ALIAS_(0[1-9]|[1-9][0-9]{1,3})|GRP_(0[1-9]|[1-9][0-9]{1,6}))$'
function Format-K2FGroupId { param([int]$N) return ('GRP_{0:D2}' -f $N) }
function Format-K2FSidAlias { param([int]$N) return ('SID_ALIAS_{0:D2}' -f $N) }

function Get-K2FSourceId {
    param($S)
    if ($null -eq $S) { return $null }
    if (($S.Scope -ceq 'user') -and ($null -ne $S.SidOrdinal) -and ($S.Attribution -cne 'contradicted')) { return (Format-K2FSidAlias ([int]$S.SidOrdinal)) }
    return $null
}

function Get-K2FFileNode {
    param($Ctx, $F, $SourceId)
    $scope = 'machine'; if ($null -ne $F.Alias) { $scope = 'user' }
    $k = Add-K2FNode $Ctx ('D' + $F.DirKey) $SourceId $scope
    $tok = @{ peh_dll = 'peh_dll'; dll_old = 'dll_old'; old_clsid = 'old_clsid_txt'; legacy_dll = 'legacy_dll' }[$F.Kind]
    if (-not $Ctx.FileSeen.ContainsKey($F.Id)) {
        $Ctx.FileSeen[$F.Id] = $true
        [void]$Ctx.NodeMeta[$k].Members.Add($tok)
        if (($F.Status -cne 'RESOLVED') -or $F.Unstable) { $Ctx.NodeMeta[$k].Unverified++ }
    }
    return $k
}

function Get-NikkeK2FResidualResult {
    <# Exported wrapper of Invoke-K2FResultCore (see there). Throws fixed codes only. -CaseOk / -NegativeAllowed must be
       real [bool] values; anything else (string, number, $null) counts as $false (KR-R07). #>
    param([Parameter(Mandatory = $true)] $Observation, $Coverage, $EvidenceIntegrity, $CaseOk = $false, $NegativeAllowed = $false, $CollectionUtc)
    try { return (Invoke-K2FResultCore -Observation $Observation -Coverage $Coverage -EvidenceIntegrity $EvidenceIntegrity -CaseOk $CaseOk -NegativeAllowed $NegativeAllowed -CollectionUtc $CollectionUtc) }
    catch { Stop-K2FFixed $_ }
}

function Invoke-K2FResultCore {
    <#
      .SYNOPSIS Observation (stage 1) + builder coverage -> allowlisted K2F residual result.
      -Coverage           @{ RegistryPhase = completed|not_completed|unknown;
                             ChromeArtifacts = @{ <alias> = @{ Status; Reason } }  (B0ToAssess Get-ChromeArtifactsCov)
                             ChromeRemnants  = @{ Status; Reason } }               (B0ToAssess Get-ChromeRemnantsCov)
      -EvidenceIntegrity  @{ <manifest index> = verified|case_only|unverified }   (B0ToAssess Get-HitEvidenceIntegrity)
      -CaseOk / -NegativeAllowed  case integrity and the C0-R01 negative gate. Both default to $false (fail closed).
      -CollectionUtc      SUMMARY collection_utc (validated; otherwise null)
    #>
    param([Parameter(Mandatory = $true)] $Observation, $Coverage, $EvidenceIntegrity, $CaseOk, $NegativeAllowed, $CollectionUtc)
    if ((-not ($Observation -is [hashtable])) -or ($Observation['Schema'] -cne $script:ObservationSchema)) { throw 'K2F_OBSERVATION_INVALID' }
    # KR-R07: only a real [bool] $true counts; a string 'True', 1 or $null is $false and is noted.
    $integrityTyped = ($CaseOk -is [bool]) -and ($NegativeAllowed -is [bool])
    $CaseOk = [bool](($CaseOk -is [bool]) -and $CaseOk)
    $NegativeAllowed = [bool](($NegativeAllowed -is [bool]) -and $NegativeAllowed)
    $notes = @{ LOAD_NOT_EVALUATED = $true; CURRENT_STATE_NOT_EVALUATED = $true; HEX_DIR_NAME_NOT_COMPARED_TO_HASH = $true; KNOWN_SAMPLE_HASH_DISABLED = $true; NO_PAST_DELETION_INFERENCE = $true }
    if (-not $integrityTyped) { $notes['INTEGRITY_INPUT_INVALID'] = $true }
    $regPhase = 'unknown'
    $artCovIn = @{}; $remCov = $null
    if ($null -ne $Coverage) {
        $rp = Get-KProp $Coverage 'RegistryPhase'; if (@('completed', 'not_completed') -ccontains $rp) { $regPhase = $rp }
        $ca = Get-KProp $Coverage 'ChromeArtifacts'
        if ($ca -is [System.Collections.IDictionary]) { foreach ($k in @($ca.Keys)) { if (($k -is [string]) -and ($k -cmatch $script:AliasRx)) { $artCovIn[$k] = Get-K2FInputCov $ca[$k] $notes } } }
        $remCov = Get-K2FInputCov (Get-KProp $Coverage 'ChromeRemnants') $notes
    }
    $ctx = @{ Findings = (New-Object 'System.Collections.Generic.List[object]'); FindingNodes = (New-Object 'System.Collections.Generic.List[object]')
        Uf = @{}; UfOrder = (New-Object 'System.Collections.Generic.List[string]'); NodeMeta = @{}; FileSeen = @{} }
    $ei = @{}; if ($EvidenceIntegrity -is [System.Collections.IDictionary]) { foreach ($k in @($EvidenceIntegrity.Keys)) { $ei[[string]$k] = [string]$EvidenceIntegrity[$k] } }
    $ctx.Ei = $ei
    $regEi = 'unverified'; if ($CaseOk) { $regEi = 'case_only' }
    $files = @($Observation.Files)
    $unusable = $Observation.Unusable
    if ($Observation.Counters.FileEntriesUnusable -gt 0) { $notes['FILE_ENTRIES_UNUSABLE'] = $true }
    if ($Observation.Counters.ComRowsUnrecognized -gt 0) { $notes['COM_ROWS_UNRECOGNIZED'] = $true }
    if ($Observation.Counters.ComRowsUnmapped -gt 0) { $notes['COM_SID_UNMAPPED'] = $true }
    if (@($Observation.Subjects | Where-Object { @($_.Inproc.Registry64.Kind, $_.Inproc.Registry32.Kind) -ccontains 'reg_expand_sz' }).Count -gt 0) { $notes['REG_EXPAND_SZ_NOT_EXPANDED'] = $true }

    # subjects in a fixed order: collector account, sid_N, coverage-only aliases, unresolved, machine
    $subjects = New-Object System.Collections.ArrayList
    foreach ($s in @($Observation.Subjects)) { [void]$subjects.Add($s) }
    foreach ($a in @($artCovIn.Keys)) {
        if (@($subjects | Where-Object { $_.Alias -ceq $a }).Count -eq 0) {
            $nr = @{ State = 'no_row'; Kind = 'none'; Class = 'none'; Form = 'none'; ProfileMatch = 'not_applicable'; Link = 'not_evaluated'; FileIds = @(); Conflict = $false }
            [void]$subjects.Add(@{ Key = $a; Scope = 'user'; Alias = $a; IsCollector = ($a -ceq 'current'); SidOrdinal = $null; Attribution = 'no_profile_row'; ProfileKnown = $false; Rows = 0; Merged = 0; Conflict = $false
                    Clsid = @{ Registry64 = 'no_row'; Registry32 = 'no_row' }; ClsidDefault = @{ Registry64 = 'no_row'; Registry32 = 'no_row' }; Inproc = @{ Registry64 = $nr; Registry32 = $nr.Clone() } })
        }
    }
    $order = { param($s) switch -CaseSensitive ($s.Scope) { 'user' { if ($s.Alias -ceq 'current') { 0 } else { 1 + [int]$s.Alias.Substring(4) } } 'unresolved' { 100000 + [int]$s.Key.Substring(9) } default { 200000 } } }
    $subjects = @($subjects | Sort-Object { & $order $_ })

    if ($null -eq $remCov) { $remCov = New-Cov 'not_collected' 'collection_unavailable' }
    $remUnusable = 0; if ($unusable.ContainsKey('chrome_remnants')) { $remUnusable = [int]$unusable['chrome_remnants'] }
    $subjOut = New-Object System.Collections.ArrayList

    foreach ($S in $subjects) {
        $sid = Get-K2FSourceId $S
        $comCov = Get-K2FComCov $Observation $S $regPhase $notes
        $comOk = (@('complete', 'partial') -ccontains $comCov.Status)
        $r64 = $S.Inproc.Registry64; $r32 = $S.Inproc.Registry32
        $reg = $null; $regView = $null
        if (($r64.State -ceq 'value_present') -and ($script:SuspiciousClasses -ccontains $r64.Class)) { $reg = $r64; $regView = 'Registry64' }
        elseif (($r32.State -ceq 'value_present') -and ($script:SuspiciousClasses -ccontains $r32.Class)) { $reg = $r32; $regView = 'Registry32' }
        # KR-R05: only an InprocServer32 default that IS an empty string counts as 'empty'. A missing default value,
        # an absent key and a failed read are different states and never become 'empty'.
        $emptyView = (($r64.State -ceq 'empty_string') -or ($r32.State -ceq 'empty_string'))
        $empty = $emptyView -and ($null -eq $reg)
        if ($emptyView -and ($null -ne $reg)) { $notes['EMPTY_DEFAULT_IN_OTHER_VIEW'] = $true }
        if (($r64.State -ceq 'no_default_value') -or ($r32.State -ceq 'no_default_value')) { $notes['INPROC_DEFAULT_VALUE_MISSING'] = $true }
        if (@($S.ClsidDefault.Registry64, $S.ClsidDefault.Registry32) -ccontains 'empty_string') { $notes['CLSID_KEY_DEFAULT_EMPTY_OBSERVED'] = $true }
        $unparsable = (@(@($r64, $r32) | Where-Object { ($_.State -ceq 'unsupported_kind') -or ($_.State -ceq 'malformed_row') -or ($_.Class -ceq 'invalid_path') }).Count -gt 0)
        $otherDll = (@(@($r64, $r32) | Where-Object { ($_.State -ceq 'value_present') -and (@('other_dll', 'wpc_dll') -ccontains $_.Class) }).Count -gt 0)
        if (($null -eq $reg) -and $otherDll -and ($S.Scope -cne 'machine')) { $notes['USER_COM_OTHER_DLL'] = $true }
        if ((@($S.Clsid.Registry64, $S.Clsid.Registry32) -ccontains 'key_present') -and ($r64.State -ceq 'key_absent') -and ($r32.State -ceq 'key_absent')) { $notes['CLSID_KEY_WITHOUT_INPROC'] = $true }

        $comNode = $null
        if (($null -ne $reg) -or $empty) {
            $scopeTok = 'user'; if ($S.Scope -ceq 'machine') { $scopeTok = 'machine' }
            $comNode = Add-K2FNode $ctx ('C' + $S.Key) $sid $scopeTok
            if ($null -ne $reg) { [void]$ctx.NodeMeta[$comNode].Members.Add('com_registration') } else { [void]$ctx.NodeMeta[$comNode].Members.Add('com_default_empty') }
        }

        # ---------------- machine subject (HKLM): observation only, except a PEH-shaped registration
        if ($S.Scope -ceq 'machine') {
            if ($null -ne $reg) {
                $notes['MACHINE_COM_PEH_PATTERN'] = $true
                [void](New-K2FFinding $ctx 'P3-01' 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'persistence_install' 'detected' $comCov 'E2' 'suspected' 'registered' 'registry' $null $null $regEi $comNode @() @('machine_scope'))
            }
            $mFiles = @($files | Where-Object { @('chrome_application_machine', 'unknown') -ccontains $_.Location })
            $mCov = Get-K2FFileCov $remCov $mFiles $remUnusable
            Add-K2FRemnantFindings $ctx $mFiles $mCov $null $NegativeAllowed
            [void]$subjOut.Add((New-K2FSubjectOut $S $sid $comCov $null $mCov $mFiles $files))
            continue
        }

        # ---------------- P3-01: COM InprocServer32 -> PEH-shaped DLL (E3 only with the full same-path join)
        $linkFile = $null
        if (-not $comOk) { [void](New-K2FFinding $ctx 'P3-01' 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'persistence_install' 'indeterminate' $comCov $null 'unknown' 'unknown' 'registry' $sid $null $regEi $null @() @()) }
        elseif ($null -ne $reg) {
            $bl = New-Object 'System.Collections.Generic.List[string]'
            if ($reg.Class -cne 'peh_user_pattern') { $bl.Add('not_peh_hex_pattern') }
            if ($regView -cne 'Registry64') { $bl.Add('registry32_only'); $notes['REGISTRY32_REGISTRATION_E2_ONLY'] = $true }
            if ($reg.Form -cne 'absolute') { $bl.Add('path_not_absolute') }
            if ($reg.Conflict) { $bl.Add('com_rows_conflict') }   # conflict on the target row itself; other rows only affect coverage
            if ($reg.ProfileMatch -ceq 'mismatch') { $bl.Add('profile_mismatch') } elseif ($reg.ProfileMatch -cne 'match') { $bl.Add('profile_unknown') }
            if (($null -eq $sid) -or (@('contradicted', 'no_profile_row', 'profile_index_unavailable') -ccontains $S.Attribution)) { $bl.Add('sid_attribution_unresolved') }
            switch -CaseSensitive ($reg.Link) {
                'no_copy_in_case' { $bl.Add('referenced_file_not_in_case'); $notes['REFERENCED_DLL_NOT_IN_CASE'] = $true }
                'ambiguous' { $bl.Add('ambiguous_copy') }
                'same_path_copy' {
                    $linkFile = @($files | Where-Object { $_.Id -eq $reg.FileIds[0] })[0]
                    if ($linkFile.Alias -cne $S.Alias) { $bl.Add('sid_attribution_conflict') }
                    if ($linkFile.Status -cne 'RESOLVED') { $bl.Add('copy_not_verified') }
                    if ($linkFile.Unstable) { $bl.Add('source_unstable') }
                    if ($ei[[string]$linkFile.ManifestIndex] -cne 'verified') { $bl.Add('copy_integrity_unverified') }
                    if (($linkFile.SourcePattern -cne 'match') -or ($linkFile.ProfileMatch -cne 'match')) { $bl.Add('file_attribution_unverified') }
                }
            }
            if (-not $CaseOk) { $bl.Add('case_integrity_not_ok') }
            # KR-R03: partial COM coverage elsewhere (another view, another SID, an unrecognised row) is reported as the
            # finding's coverage_warning; it does not drop a positive whose own row and DLL copy are verified.
            if (($null -ne $linkFile) -and ($linkFile.Alias -ceq $S.Alias)) { Join-K2FNodes $ctx $comNode (Get-K2FFileNode $ctx $linkFile $sid) }
            if ($bl.Count -eq 0) {
                if ($script:E3Enabled) { $nf = New-K2FFinding $ctx 'P3-01' 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'persistence_install' 'detected' $comCov 'E3' 'probable' 'dll_present' 'registry' $sid $null $ei[[string]$linkFile.ManifestIndex] $comNode @() @() }
                else {
                    # KR-R01: every E3 condition holds, but E3 is not emitted until the real format is validated and approved.
                    $nf = New-K2FFinding $ctx 'P3-01' 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'persistence_install' 'detected' $comCov 'E2' 'suspected' 'dll_present' 'registry' $sid $null $ei[[string]$linkFile.ManifestIndex] $comNode @() @()
                    $notes['E3_CANDIDATE_NOT_EMITTED_PENDING_VALIDATION'] = $true
                }
                $nf['e3_evaluation'] = 'candidate'
            }
            else {
                $nf = New-K2FFinding $ctx 'P3-01' 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'persistence_install' 'detected' $comCov 'E2' 'suspected' 'registered' 'registry' $sid $null $regEi $comNode @() @($bl)
                $nf['e3_evaluation'] = 'blocked'
            }
        }
        elseif ($unparsable) { [void](New-K2FFinding $ctx 'P3-01' 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'persistence_install' 'indeterminate' (Add-CovReasons $comCov @('format_unparsed')) $null 'unknown' 'unknown' 'registry' $sid $null $regEi $null @() @()) }
        else { [void](New-K2FFinding $ctx 'P3-01' 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'persistence_install' 'not_detected' $comCov $null 'none_observed' 'unknown' 'registry' $sid $null $regEi $null @() @()) }

        # ---------------- P3-03: empty default value (cleanup candidate only)
        if (-not $comOk) { [void](New-K2FFinding $ctx 'P3-03' 'COM_CLSID_DEFAULT_EMPTY' 'cleanup' 'indeterminate' $comCov $null 'unknown' 'unknown' 'registry' $sid $null $regEi $null @() @()) }
        elseif ($empty) { [void](New-K2FFinding $ctx 'P3-03' 'COM_CLSID_DEFAULT_EMPTY' 'cleanup' 'detected' $comCov 'E2' 'suspected' 'cleanup_possible' 'registry' $sid $null $regEi $comNode @() @()); $notes['DELETION_ACTOR_UNKNOWN'] = $true }
        elseif (($null -eq $reg) -and $unparsable) { [void](New-K2FFinding $ctx 'P3-03' 'COM_CLSID_DEFAULT_EMPTY' 'cleanup' 'indeterminate' (Add-CovReasons $comCov @('format_unparsed')) $null 'unknown' 'unknown' 'registry' $sid $null $regEi $null @() @()) }
        else { [void](New-K2FFinding $ctx 'P3-03' 'COM_CLSID_DEFAULT_EMPTY' 'cleanup' 'not_detected' $comCov $null 'none_observed' 'unknown' 'registry' $sid $null $regEi $null @() @()) }

        if ($S.Scope -ceq 'unresolved') { [void]$subjOut.Add((New-K2FSubjectOut $S $sid $comCov $null $null @() $files)); continue }

        # ---------------- P3-02: PEH 64-hex DLL copy (DLL alone = E2; never E3 here, D-04)
        $a = $S.Alias
        $artUnusable = 0; if ($unusable.ContainsKey('chrome_artifacts:' + $a)) { $artUnusable = [int]$unusable['chrome_artifacts:' + $a] }
        $artBase = $null; if ($artCovIn.ContainsKey($a)) { $artBase = $artCovIn[$a] }
        if (($null -ne $artBase) -and ($artBase.Status -ceq 'missing')) { $notes['PEH_FOLDER_ABSENCE_UNCONFIRMED'] = $true }
        $artFiles = @($files | Where-Object { ($_.Location -ceq 'peh_hex_dir') -and ($_.Alias -ceq $a) })
        $artCov = Get-K2FFileCov $artBase $artFiles $artUnusable
        $peh = @($artFiles | Where-Object { $_.Kind -ceq 'peh_dll' })
        $pehOk = @($peh | Where-Object { $_.Status -ceq 'RESOLVED' })
        foreach ($f in $pehOk) {
            $hc = $artCov; if ($f.Unstable) { $hc = Add-CovReasons (New-Cov 'complete' 'none') @('source_changed_during_scan') }
            $fei = 'unverified'; if ($ei.ContainsKey([string]$f.ManifestIndex)) { $fei = $ei[[string]$f.ManifestIndex] }
            [void](New-K2FFinding $ctx 'P3-02' 'PEH_64HEX_DLL_PRESENT' 'persistence_install' 'detected' $hc 'E2' 'suspected' 'dll_present' 'filesystem' $sid $f.SourceModifiedUtc $fei (Get-K2FFileNode $ctx $f $sid) @() @())
        }
        if ($pehOk.Count -eq 0) {
            if ($peh.Count -gt 0) {
                foreach ($f in $peh) { [void](Get-K2FFileNode $ctx $f $sid) }
                [void](New-K2FFinding $ctx 'P3-02' 'PEH_64HEX_DLL_PRESENT' 'persistence_install' 'indeterminate' (Get-K2FNotNegativeCov $artCov) $null 'unknown' 'unknown' 'filesystem' $sid $null 'unverified' $null @() @())
            }
            elseif (@('complete', 'partial') -ccontains $artCov.Status) { [void](New-K2FFinding $ctx 'P3-02' 'PEH_64HEX_DLL_PRESENT' 'persistence_install' 'not_detected' $artCov $null 'none_observed' 'unknown' 'filesystem' $sid $null $regEi $null @() @()) }
            else { [void](New-K2FFinding $ctx 'P3-02' 'PEH_64HEX_DLL_PRESENT' 'persistence_install' 'indeterminate' $artCov $null 'unknown' 'unknown' 'filesystem' $sid $null $regEi $null @() @()) }
        }

        # ---------------- P3-03: .dll.old / old-clsid.txt / older-placement DLL of this account
        $uRem = @($files | Where-Object { ($_.Alias -ceq $a) -and ((($_.Location -ceq 'peh_hex_dir') -and (@('dll_old', 'old_clsid') -ccontains $_.Kind)) -or ($_.Location -ceq 'chrome_application_user')) })
        $uRemCov = Merge-Cov @($artCov, (Get-K2FFileCov $remCov @($files | Where-Object { ($_.Alias -ceq $a) -and ($_.Location -ceq 'chrome_application_user') }) $remUnusable))
        Add-K2FRemnantFindings $ctx $uRem $uRemCov $sid $NegativeAllowed

        # ---------------- P3-03: empty COM value + same-account remnants (past persistence_install, suspected at most)
        $corr = @($uRem | Where-Object { ($_.Status -ceq 'RESOLVED') -and (-not $_.Unstable) })
        $corrCov = Merge-Cov @($comCov, $uRemCov)
        if (-not $comOk) { [void](New-K2FFinding $ctx 'P3-03' 'COM_REMNANTS_CORRELATED' 'persistence_install' 'indeterminate' $comCov $null 'unknown' 'unknown' 'registry' $sid $null $regEi $null @() @()) }
        elseif (-not $empty) { [void](New-K2FFinding $ctx 'P3-03' 'COM_REMNANTS_CORRELATED' 'persistence_install' 'not_detected' $comCov $null 'none_observed' 'unknown' 'registry' $sid $null $regEi $null @() @()) }
        elseif ($corr.Count -gt 0) {
            if ($null -eq $sid) { [void](New-K2FFinding $ctx 'P3-03' 'COM_REMNANTS_CORRELATED' 'persistence_install' 'indeterminate' (Add-CovReasons $corrCov @('sid_unresolved')) $null 'unknown' 'unknown' 'registry' $null $null $regEi $null @() @()) }
            else {
                foreach ($f in $corr) { Join-K2FNodes $ctx $comNode (Get-K2FFileNode $ctx $f $sid) }
                [void](New-K2FFinding $ctx 'P3-03' 'COM_REMNANTS_CORRELATED' 'persistence_install' 'detected' $corrCov 'E2' 'suspected' 'cleanup_possible' 'registry' $sid $null $regEi $comNode @('P3-03') @())
            }
        }
        elseif (@('complete', 'partial') -ccontains $uRemCov.Status) { [void](New-K2FFinding $ctx 'P3-03' 'COM_REMNANTS_CORRELATED' 'persistence_install' 'not_detected' $corrCov $null 'none_observed' 'unknown' 'registry' $sid $null $regEi $null @() @()) }
        else { [void](New-K2FFinding $ctx 'P3-03' 'COM_REMNANTS_CORRELATED' 'persistence_install' 'indeterminate' $corrCov $null 'unknown' 'unknown' 'registry' $sid $null $regEi $null @() @()) }

        [void]$subjOut.Add((New-K2FSubjectOut $S $sid $comCov $artCov $uRemCov $uRem $files))
    }

    # ---------------- not evaluated by design (v0.1): sample hash (unverified) and DLL load
    [void](New-K2FFinding $ctx 'P3-02' 'PEH_64HEX_DLL_KNOWN_HASH' 'persistence_install' 'indeterminate' (New-Cov 'not_enabled' 'not_implemented') $null 'unknown' 'unknown' 'filesystem' $null $null 'unverified' $null @() @())
    [void](New-K2FFinding $ctx 'P3-04' 'DLL_LOAD_EVENT_RELIABLE' 'persistence_load' 'indeterminate' (New-Cov 'unsupported' 'not_implemented') $null 'unknown' 'unknown' 'registry' $null $null 'unverified' $null @() @())

    # ---------------- C2b-01: a search that was not complete gives no negative (same rule as Add-SearchResult / Add-LauncherResult). Applied before
    # the integrity gate, which keeps its own meaning (complete search, but the case itself is not verified -> not_detected / partial).
    foreach ($f in $ctx.Findings) { if (($f['finding_status'] -ceq 'not_detected') -and ($f['coverage_status'] -ceq 'partial')) { $f['finding_status'] = 'indeterminate'; $f['proposition_status'] = 'unknown' } }

    # ---------------- C0-R01 gate (same rule as Invoke-NikkeIntegrityGate): no complete negative without integrity
    if (-not $NegativeAllowed) {
        foreach ($f in $ctx.Findings) { if (($f['finding_status'] -ceq 'not_detected') -and (@('complete', 'not_applicable') -ccontains $f['coverage_status'])) { $f['coverage_status'] = 'partial'; $f['coverage_reason'] = 'collection_unavailable'; $f['coverage_warning'] = $true; $notes['INTEGRITY_GATE_NEGATIVES_BLOCKED'] = $true } }
    }

    # ---------------- evidence groups (anonymous GRP_nn; one group = one candidate, never counted twice)
    $gid = @{}; $groups = New-Object System.Collections.ArrayList
    foreach ($k in $ctx.UfOrder) {
        $r = Find-K2FRoot $ctx $k
        if (-not $gid.ContainsKey($r)) { $gid[$r] = (Format-K2FGroupId ($gid.Count + 1)) }
    }
    for ($i = 0; $i -lt $ctx.Findings.Count; $i++) { $n = $ctx.FindingNodes[$i]; if ($null -ne $n) { $ctx.Findings[$i]['evidence_group'] = $gid[(Find-K2FRoot $ctx $n)] } }
    foreach ($r in @($gid.Keys | Sort-Object { $gid[$_] })) {
        $members = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal)
        $sids = New-Object 'System.Collections.Generic.HashSet[string]'; $scopes = New-Object 'System.Collections.Generic.HashSet[string]'; $unv = 0
        foreach ($k in $ctx.UfOrder) {
            if ((Find-K2FRoot $ctx $k) -cne $r) { continue }
            $m = $ctx.NodeMeta[$k]
            foreach ($x in $m.Members) { [void]$members.Add($x) }; foreach ($x in $m.SourceIds) { [void]$sids.Add($x) }; foreach ($x in $m.Scopes) { [void]$scopes.Add($x) }
            $unv += $m.Unverified
        }
        $gf = @($ctx.Findings | Where-Object { $_['evidence_group'] -ceq $gid[$r] })
        $maxG = $null; foreach ($f in $gf) { if (($null -ne $f['evidence_grade']) -and (($null -eq $maxG) -or ($script:GradeRank[$f['evidence_grade']] -gt $script:GradeRank[$maxG]))) { $maxG = $f['evidence_grade'] } }
        $props = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal); foreach ($f in $gf) { if ($f['finding_status'] -ceq 'detected') { [void]$props.Add($f['proposition']) } }
        $bl = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal); foreach ($f in $gf) { foreach ($b in @($f['e3_blockers'])) { [void]$bl.Add($b) } }
        $corrTok = 'remnants_only'
        $hasCand = (@($gf | Where-Object { $_['e3_evaluation'] -ceq 'candidate' }).Count -gt 0)
        if ($members.Contains('com_registration') -and ($members.Contains('peh_dll') -or $members.Contains('legacy_dll'))) { if ($hasCand) { $corrTok = 'com_dll_same_path_verified' } else { $corrTok = 'com_dll_same_path_blocked' } }
        elseif ($members.Contains('com_registration')) { $corrTok = 'com_only' }
        elseif ($members.Contains('com_default_empty') -and ($members.Count -gt 1)) { $corrTok = 'empty_com_with_remnants' }
        elseif ($members.Contains('com_default_empty')) { $corrTok = 'empty_com_only' }
        elseif ($members.Contains('peh_dll')) { $corrTok = 'dll_without_com_link' }
        $gs = $null; if ($sids.Count -eq 1) { $gs = @($sids)[0] }
        $sc = 'mixed'; if ($scopes.Count -eq 1) { $sc = @($scopes)[0] }
        [void]$groups.Add([ordered]@{ group_id = $gid[$r]; source_id = $gs; scope = $sc; members = @($members); correlation = $corrTok; copies_unverified = $unv
                max_grade = $maxG; e3_candidate = $hasCand; detected_propositions = @($props); e3_blockers = @($bl) })
    }

    # ---------------- proposition summary (collection-time snapshot)
    $propOut = [ordered]@{}
    foreach ($p in @('persistence_install', 'cleanup')) {
        $pf = @($ctx.Findings | Where-Object { ($_['proposition'] -ceq $p) -and ($_['finding_code'] -cne 'PEH_64HEX_DLL_KNOWN_HASH') })
        $det = @($pf | Where-Object { $_['finding_status'] -ceq 'detected' })
        $st = 'unknown'; $mg = $null
        if ($det.Count -gt 0) {
            $st = 'suspected'
            foreach ($f in $det) {
                if ($script:PStatusRank[$f['proposition_status']] -gt $script:PStatusRank[$st]) { $st = $f['proposition_status'] }
                if (($null -eq $mg) -or ($script:GradeRank[$f['evidence_grade']] -gt $script:GradeRank[$mg])) { $mg = $f['evidence_grade'] }
            }
        }
        elseif ((@($pf | Where-Object { ($_['finding_status'] -cne 'not_detected') -or ($_['coverage_status'] -cne 'complete') }).Count -eq 0) -and ($pf.Count -gt 0)) { $st = 'none_observed' }
        $cg = @($det | ForEach-Object { $_['evidence_group'] } | Where-Object { $null -ne $_ } | Sort-Object -Unique).Count
        $ec = @($det | Where-Object { $_['e3_evaluation'] -ceq 'candidate' } | ForEach-Object { $_['evidence_group'] } | Where-Object { $null -ne $_ } | Sort-Object -Unique).Count
        $propOut[$p] = [ordered]@{ proposition_status = $st; max_grade = $mg; candidate_group_count = $cg; e3_candidate_group_count = $ec; evaluated = $true; time_basis = 'collection_snapshot' }
    }
    $propOut['persistence_load'] = [ordered]@{ proposition_status = 'unknown'; max_grade = $null; candidate_group_count = 0; e3_candidate_group_count = 0; evaluated = $false; time_basis = 'unavailable' }
    $covWarn = (@($ctx.Findings | Where-Object { $_['coverage_warning'] -and (@('PEH_64HEX_DLL_KNOWN_HASH', 'DLL_LOAD_EVENT_RELIABLE') -cnotcontains $_['finding_code']) }).Count -gt 0)

    $utc = $null; if (($CollectionUtc -is [string]) -and ($CollectionUtc -cmatch $script:UtcRx)) { $utc = $CollectionUtc }
    $result = [ordered]@{
        schema_version = $script:ResultSchema
        module_version = $script:ModuleVersion
        collection_utc = $utc
        time_basis = 'collection_snapshot'
        current_state_evaluated = $false
        load_evaluated = $false
        e3_enabled = [bool]$script:E3Enabled
        coverage_warning = $covWarn
        inputs = [ordered]@{ com_snapshot = $Observation.ComStatus; profile_index = $Observation.ProfileStatus; registry_phase = $regPhase; case_integrity_ok = $CaseOk; negatives_allowed = $NegativeAllowed }
        propositions = $propOut
        not_evaluated_propositions = @('agent_execution', 'persistence_load', 'upload_observed', 'exfiltration_content')
        temp_ioc = 'reuse_existing_parser_P4-01_P4-02'
        findings = @($ctx.Findings.ToArray())
        evidence_groups = @($groups.ToArray())
        subjects = @($subjOut.ToArray())
        counters = [ordered]@{ com_rows = $Observation.Counters.ComRows; com_rows_unrecognized = $Observation.Counters.ComRowsUnrecognized; com_rows_unmapped_sid = $Observation.Counters.ComRowsUnmapped
            com_rows_merged = $Observation.Counters.ComRowsMerged; file_entries = $Observation.Counters.FileEntries; file_entries_unusable = $Observation.Counters.FileEntriesUnusable
            evidence_groups = $groups.Count; install_candidate_groups = $propOut['persistence_install']['candidate_group_count'] }
        notes = @($notes.Keys | Sort-Object)
    }
    Test-NikkeK2FSafeResult -Result $result
    return $result
}

function Add-K2FRemnantFindings {
    <# DLL_OLD_REMNANT: one detected finding per verified remnant copy; unverified copies never become a negative. #>
    param($Ctx, $Files, $Cov, $SourceId, [bool]$NegativeAllowed)
    $list = @($Files)
    $ok = @($list | Where-Object { $_.Status -ceq 'RESOLVED' })
    foreach ($f in $ok) {
        $hc = $Cov; if ($f.Unstable) { $hc = Add-CovReasons (New-Cov 'complete' 'none') @('source_changed_during_scan') }
        if (@('complete', 'partial') -cnotcontains $hc.Status) { $hc = New-Cov 'partial' 'collection_unavailable' }
        $fei = 'unverified'; if ($Ctx.Ei.ContainsKey([string]$f.ManifestIndex)) { $fei = $Ctx.Ei[[string]$f.ManifestIndex] }
        [void](New-K2FFinding $Ctx 'P3-03' 'DLL_OLD_REMNANT' 'cleanup' 'detected' $hc 'E2' 'suspected' 'cleanup_possible' 'filesystem' $SourceId $f.SourceModifiedUtc $fei (Get-K2FFileNode $Ctx $f $SourceId) @() @())
    }
    if ($ok.Count -gt 0) { return }
    if ($list.Count -gt 0) {
        foreach ($f in $list) { [void](Get-K2FFileNode $Ctx $f $SourceId) }
        [void](New-K2FFinding $Ctx 'P3-03' 'DLL_OLD_REMNANT' 'cleanup' 'indeterminate' (Get-K2FNotNegativeCov $Cov) $null 'unknown' 'unknown' 'filesystem' $SourceId $null 'unverified' $null @() @())
    }
    elseif (@('complete', 'partial') -ccontains $Cov.Status) { [void](New-K2FFinding $Ctx 'P3-03' 'DLL_OLD_REMNANT' 'cleanup' 'not_detected' $Cov $null 'none_observed' 'unknown' 'filesystem' $SourceId $null 'unverified' $null @() @()) }
    else { [void](New-K2FFinding $Ctx 'P3-03' 'DLL_OLD_REMNANT' 'cleanup' 'indeterminate' $Cov $null 'unknown' 'unknown' 'filesystem' $SourceId $null 'unverified' $null @() @()) }
}

function New-K2FSubjectOut {
    param($S, $SourceId, $ComCov, $DllCov, $TraceCov, $Traces, $Files)
    $scope = 'unresolved'
    if ($S.Scope -ceq 'machine') { $scope = 'machine' } elseif ($S.Scope -ceq 'user') { if ($S.IsCollector) { $scope = 'collector_account' } else { $scope = 'other_account' } }
    $views = [ordered]@{}
    foreach ($v in $script:Views) {
        $i = $S.Inproc[$v]
        $views[$v.ToLowerInvariant()] = [ordered]@{ clsid_key = $S.Clsid[$v]; clsid_default = $S.ClsidDefault[$v]; inproc_default = $i.State; row_conflict = [bool]$i.Conflict; value_kind = $i.Kind; value_class = $i.Class; path_form = $i.Form; profile_match = $i.ProfileMatch; referenced_copy = $i.Link }
    }
    $o = [ordered]@{ source_id = $SourceId; scope = $scope
        com = [ordered]@{ coverage_status = $ComCov.Status; coverage_reason = $ComCov.Reason; views = $views; rows_merged = $S.Merged; rows_conflict = $S.Conflict }
        dll = $null; past_traces = $null }
    if ($null -ne $DllCov) {
        $peh = @($Files | Where-Object { ($_.Location -ceq 'peh_hex_dir') -and ($_.Alias -ceq $S.Alias) -and ($_.Kind -ceq 'peh_dll') })
        $refIds = @(); foreach ($v in $script:Views) { if ($S.Inproc[$v].Link -ceq 'same_path_copy') { $refIds += @($S.Inproc[$v].FileIds) } }
        $o.dll = [ordered]@{ coverage_status = $DllCov.Status; coverage_reason = $DllCov.Reason
            peh_dll_verified = @($peh | Where-Object { ($_.Status -ceq 'RESOLVED') -and (-not $_.Unstable) }).Count
            peh_dll_unstable = @($peh | Where-Object { ($_.Status -ceq 'RESOLVED') -and $_.Unstable }).Count
            peh_dll_unverified = @($peh | Where-Object { $_.Status -cne 'RESOLVED' }).Count
            referenced_by_com = @($peh | Where-Object { $refIds -contains $_.Id }).Count }
    }
    if ($null -ne $TraceCov) {
        $t = @($Traces)
        $o.past_traces = [ordered]@{ coverage_status = $TraceCov.Status; coverage_reason = $TraceCov.Reason
            dll_old = @($t | Where-Object { $_.Kind -ceq 'dll_old' }).Count; old_clsid_txt = @($t | Where-Object { $_.Kind -ceq 'old_clsid' }).Count
            legacy_dll = @($t | Where-Object { $_.Kind -ceq 'legacy_dll' }).Count; unverified = @($t | Where-Object { ($_.Status -cne 'RESOLVED') -or $_.Unstable }).Count }
    }
    return $o
}

# ---------------------------------------------------------------- allowlist check of the shared result
function Test-NikkeK2FSafeResult {
    <#
      Fails closed (throws K2F_UNSAFE_OUTPUT) unless every key is [a-z0-9_]+ and every string value is a fixed token,
      an anonymous id (SID_ALIAS_nn / GRP_nn), a validated UTC, or this module's schema/version constant.
    #>
    param([Parameter(Mandatory = $true)] $Result)
    $stack = New-Object System.Collections.Stack
    $stack.Push($Result)
    while ($stack.Count -gt 0) {
        $v = $stack.Pop()
        if ($null -eq $v) { continue }
        if (($v -is [bool]) -or ($v -is [int]) -or ($v -is [long])) { continue }
        if ($v -is [string]) {
            if ($script:SafeTokens.Contains($v)) { continue }
            if ($v -cmatch $script:AnonIdRx) { continue }
            if ($v -cmatch $script:UtcRx) { continue }
            if (($v -ceq $script:ResultSchema) -or ($v -ceq $script:ModuleVersion)) { continue }
            throw 'K2F_UNSAFE_OUTPUT'
        }
        if ($v -is [System.Collections.IDictionary]) {
            foreach ($k in @($v.Keys)) { if (-not (($k -is [string]) -and ($k -cmatch '^[a-z0-9_]{1,64}$'))) { throw 'K2F_UNSAFE_OUTPUT' }; $stack.Push($v[$k]) }
            continue
        }
        if ($v -is [System.Array]) { foreach ($x in $v) { $stack.Push($x) }; continue }
        throw 'K2F_UNSAFE_OUTPUT'
    }
}

function Invoke-NikkeK2FResidual {
    <# Convenience: stage 1 + stage 2. Same parameters as the two stages. #>
    param([string]$ComStatus, $ComRows, [string]$ProfileStatus, $ProfileRows, $Aliases, $ManifestEntries, $ManifestSources,
        $Coverage, $EvidenceIntegrity, $CaseOk = $false, $NegativeAllowed = $false, $CollectionUtc)
    $obs = ConvertTo-NikkeK2FObservation -ComStatus $ComStatus -ComRows $ComRows -ProfileStatus $ProfileStatus -ProfileRows $ProfileRows -Aliases $Aliases -ManifestEntries $ManifestEntries -ManifestSources $ManifestSources
    return (Get-NikkeK2FResidualResult -Observation $obs -Coverage $Coverage -EvidenceIntegrity $EvidenceIntegrity -CaseOk $CaseOk -NegativeAllowed $NegativeAllowed -CollectionUtc $CollectionUtc)
}

Export-ModuleMember -Function ConvertTo-NikkeK2FObservation, Get-NikkeK2FResidualResult, Invoke-NikkeK2FResidual, Test-NikkeK2FSafeResult
