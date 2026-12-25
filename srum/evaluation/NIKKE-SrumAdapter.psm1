#Requires -Version 5.1
<#
  NIKKE DFIR - SRE-2b: pure conversion layer of the SRE adapter (synthetic input only).

  ConvertTo-SreInput turns an in-memory "adapter bundle" into the evaluator input 'nikke-srum-eval-input/sre2-0.4'.
  The bundle ('nikke-sre-adapter-bundle/sre2b-0.1') is an INTERNAL structure of this layer, not a file format and not a
  connection contract with SRUM A / SRUM B / B0 / Core. The future I/O layer (SRE-2c, not approved) will fill it from
  the fixed outputs once their contracts are final (design: docs/SRE2_Connection_Design_v0.2.md).

  Implemented here (fixed rules only): strict byte-count and UTC interval conversion, deterministic case-local aliases,
  unattributed records kept, app-name candidate classification, finding grade / status / integrity mapping, completeness
  and case-link resolution with failures evaluated first, contradiction detection, fixed ADAPTER_* error codes.
  NOT implemented (pending, see design sec. 11): nikke_relation 'path_verified' (needs a source-side attribution
  evidence contract), case_link 'verified' (needs an acquisition-link evidence contract), the source of account links
  (CR-5). This layer never produces them from a production source (SRE-2d: path_verified only from synthetic
  attribution evidence, Resolve-SraAppAttribution).

  SRE-2c (0.2.0): finding codes are checked against the evaluator's ledger table (Get-SreLedgerCodes of the loaded
  NIKKE-SrumEvaluation module; R12), every enumerated value must be a [string] (a one-element array is refused; R16),
  launcher names come from the fixed list below ('fixed_list') or from the synthetic test contract ('synthetic_test'),
  and the auxiliary inputs have count / length caps with explicit errors (R16). The bundle is built by the I/O layer
  (NIKKE-SrumIo.psm1) from validated fields only; external JSON is never accepted as a bundle (R15).

  PURITY / PRIVACY: no file, registry, network, process or environment access. Raw SIDs and app paths are used only
  in memory to build aliases; they are never returned (no alias map is returned or stored).
#>
Set-StrictMode -Version 2.0

$script:AdapterVersion  = '0.4.0-sre3'
$script:BundleContract  = 'nikke-sre-adapter-bundle/sre2d-0.3'   # unchanged in SRE-3
$script:ResultContract  = 'nikke-sre-adapter-result/sre3-0.4'    # SRE-3 (CR-L): + diagnostics.name_only_classes / name_class_counts
# SRE-3 (0.4.0) CR-L: the fixed launcher name list adopted by the owner (frozen spec v1.3.1, line 149): launcher main
#   candidates and related component candidates. A match is the WHOLE file name of the SRUM app path (the text after the
#   last '\' or '/'), compared case-insensitively (Windows file names) but otherwise exactly: no trim, no partial /
#   prefix / suffix match, no other extension. A match gives 'name_only' at most (never path_verified, execution,
#   exfiltration or malicious traffic). chrome.exe is NOT in the list (a name match alone is not NIKKE related).
$script:EvalContract    = 'nikke-srum-eval-input/sre2-0.5'
# SRE-2d (0.3.0):
#   R19  assess_facts.source: 'unverified_in_memory' (any object handed in memory; production) caps finding_match at
#        'partial' and reads every finding as integrity 'unverified' in the SRE input (the Assess result itself is not
#        changed). 'synthetic_test' (internal test contract) keeps the SRE-2b mapping. No other value is accepted.
#   R21  a confirmed integrity error wins: preservation 'failed' (-> evaluator A), with the contradicted record kept as a
#        fixed reason code (diagnostics.preservation_reasons).
#   R22  srum_facts.time_basis ('utc_confirmed' | 'utc_unconfirmed') is passed to the evaluator (srum_time_basis).
#   2d   pure app attribution (method B of design v0.4): attribution_evidence is accepted ONLY with
#        attribution_evidence_source = 'synthetic_test' (no production source exists yet); see Resolve-SraAppAttribution.
$script:DevicePathPattern = '^\\Device\\HarddiskVolume[1-9][0-9]{0,3}\\'
$script:DevicePattern     = '^\\Device\\HarddiskVolume[1-9][0-9]{0,3}\z'
$script:DosRootPattern    = '^[A-Z]:(\\[^\\/:*?"<>|\x00-\x1f]{1,255}){1,32}\z'
$script:LetterPattern     = '^[A-Z]:\z'
$script:MaxRoots = 16; $script:MaxMappingEvents = 1000                       # B0 accepts at most 16 launcher roots
$script:UtcUncertaintyTicks = [TimeSpan]::FromHours(14).Ticks                # largest UTC offset: SRUM time read as local
$script:UtcPattern      = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z\z'
$script:BytesPattern    = '^(0|[1-9][0-9]{0,18})\z'
$script:SidPattern      = '^S-1-[0-9]+(-[0-9]+)+\z'
$script:SidAliasPattern = '^SID_ALIAS_(0[1-9]|[1-9][0-9]{1,3})\z'
$script:SourceIdPattern = '^(SID_ALIAS|SRC)_[0-9]{2,3}\z'   # Assess 0.2.1-p2b SourceIdPattern (with \z)
# Same caps as the evaluator (explicit errors, never truncation)
$script:MaxRows = 500000; $script:MaxFindings = 5000; $script:MaxApps = 20000; $script:MaxAccounts = 10000; $script:MaxErrors = 1000
# SRE2-R16 auxiliary caps (explicit errors, never truncation). App path: the Windows path limit in UTF-16 units; SID:
# "S-1-" + 15-digit authority + 15 sub-authorities of up to 10 digits; launcher names: the SRUM A L4 rule (8 names).
$script:MaxAppChars = 32767; $script:MaxSidChars = 184; $script:MaxLauncherNames = 8; $script:MaxAccountLinks = 10000
$script:LauncherNamePattern = '^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,123}\.[Ee][Xx][Ee]\z'   # SRUM A a1b21df Test-L4LauncherNames
# The fixed launcher name list (R16; SRE-2c/2d: empty). SRE-3 CR-L: adopted list with its class (launcher_main /
# related_component). Names given through the synthetic test contract get the class 'synthetic_test_name'.
$script:FixedLauncherClass = [ordered]@{
    'nikke_launcher.exe'        = 'launcher_main'
    'nikke_launcher_google.exe' = 'launcher_main'
    'nikke_launcher_hmt.exe'    = 'launcher_main'
    'tbs_browser.exe'           = 'related_component'
    'intl_service.exe'          = 'related_component'
}
$script:FixedLauncherNames = @($script:FixedLauncherClass.Keys)
$script:NameClasses = @('launcher_main', 'related_component', 'synthetic_test_name')
$script:BundleKeys = @('contract', 'focus', 'srum_facts', 'assess_facts', 'case_facts', 'usage_rows', 'findings', 'launcher_names', 'launcher_names_source', 'account_links', 'account_links_source', 'attribution_evidence', 'attribution_evidence_source')

$script:TimeBases   = @('event_utc', 'file_metadata_utc', 'record_local_assumed', 'inferred_year_local', 'unavailable')
$script:Integrities = @('verified', 'case_only', 'unverified')
$script:FindingStatuses = @('detected', 'not_detected', 'indeterminate')
$script:Grades = @('E1', 'E2', 'E3', 'E4')
$script:PropStatuses = @('unknown', 'none_observed', 'suspected', 'probable', 'observed')

# ---------------------------------------------------------------- helpers (pure)
function Get-SraField($o, [string]$Name) {
    if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($Name)) { return , $o[$Name] }; return $null }
    if ($o -is [System.Management.Automation.PSCustomObject]) { $p = $o.PSObject.Properties[$Name]; if ($null -ne $p) { return , $p.Value } }
    return $null
}
function Test-SraObj($o) { return (($o -is [System.Collections.IDictionary]) -or ($o -is [System.Management.Automation.PSCustomObject])) }
function Test-SraList($v) { return (($null -ne $v) -and ($v -is [System.Collections.IList]) -and -not ($v -is [string])) }
# R16: an enumerated value is valid only as a [string] that is a member (case-sensitive). '-ccontains' / '-cne' alone
# would accept a one-element array (@('none') -cne 'none' is an empty, falsy array).
function Test-SraEnum($v, $Set) { return (($v -is [string]) -and ($Set -ccontains $v)) }
function Get-SraKeys($o) {
    if ($o -is [System.Collections.IDictionary]) { return @($o.Keys | ForEach-Object { [string]$_ }) }
    return @($o.PSObject.Properties | ForEach-Object { $_.Name })
}
function Get-SraLedgerSet {
    # R12: the ledger codes of the evaluator module (one table). Only the function exported by NIKKE-SrumEvaluation is
    # used; anything else (missing module, a same-named function from elsewhere, an empty table) gives $null.
    $c = Get-Command -Name 'Get-SreLedgerCodes' -CommandType Function -ErrorAction SilentlyContinue
    if (($null -eq $c) -or (@($c).Count -ne 1) -or ($c.ModuleName -cne 'NIKKE-SrumEvaluation')) { return $null }
    $codes = @(& $c)
    if ($codes.Count -eq 0) { return $null }
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($x in $codes) { if (-not ($x -is [string])) { return $null }; [void]$set.Add($x) }
    return , $set
}

function ConvertFrom-SraUtcText($v) {
    # strict UTC text -> ticks, or $null
    if (-not (($v -is [string]) -and ($v -cmatch $script:UtcPattern))) { return $null }
    $d = [DateTime]::MinValue
    $sty = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if (-not [DateTime]::TryParse($v, [System.Globalization.CultureInfo]::InvariantCulture, $sty, [ref]$d)) { return $null }
    return $d.Ticks
}
function ConvertTo-SraUtcText([long]$Ticks) {
    return ([DateTime]::new($Ticks, [DateTimeKind]::Utc)).ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [System.Globalization.CultureInfo]::InvariantCulture)
}
function ConvertFrom-SraBytes($v) {
    # Strict non-negative integer: decimal digit text (no sign, space, decimal point, exponent, leading zero) or an
    # integer type. Returns [long] or $null (invalid). Never "unknown": SRUM A drops rows it cannot read.
    if (($v -is [int32]) -or ($v -is [int64]) -or ($v -is [int16]) -or ($v -is [byte]) -or ($v -is [uint16]) -or ($v -is [uint32])) { if ($v -lt 0) { return $null }; return [long]$v }
    if ($v -is [uint64]) { if ($v -gt [uint64][long]::MaxValue) { return $null }; return [long]$v }
    if (-not (($v -is [string]) -and ($v -cmatch $script:BytesPattern))) { return $null }
    $n = [long]0
    if (-not [long]::TryParse($v, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return $null }
    return $n
}
function Get-SraLeaf([string]$Path) { $i = $Path.LastIndexOfAny([char[]]@('\', '/')); if ($i -lt 0) { return $Path }; return $Path.Substring($i + 1) }
function Format-SraAlias([string]$Prefix, [int]$N) { return ($Prefix + $N.ToString('00', [System.Globalization.CultureInfo]::InvariantCulture)) }

# ---------------------------------------------------------------- completeness (failures / contradictions first)
function Resolve-SraPreservation($P) {
    # P: { route: srum_b | existing_copy | none | unknown; acquisition_state: complete | partial | failed | interrupted |
    #      hold | unknown; set_check_complete: bool|null; set_integrity_error: bool|null; anchor_present: bool|null }
    # 'existing_copy' is a preserved SRUM set made by another route (e.g. B0 user_supplied copy): SRUM B is optional.
    $route = Get-SraField $P 'route'; $acq = Get-SraField $P 'acquisition_state'
    $set = Get-SraField $P 'set_check_complete'; $integ = Get-SraField $P 'set_integrity_error'; $anchor = Get-SraField $P 'anchor_present'
    if (-not (Test-SraEnum $route @('srum_b', 'existing_copy', 'none', 'unknown'))) { return @{ Err = 'ADAPTER_PRESERVATION_ROUTE_INVALID' } }
    if (-not (Test-SraEnum $acq @('complete', 'partial', 'failed', 'interrupted', 'hold', 'unknown'))) { return @{ Err = 'ADAPTER_ACQUISITION_STATE_INVALID' } }
    foreach ($b in @($set, $integ, $anchor)) { if (($null -ne $b) -and -not ($b -is [bool])) { return @{ Err = 'ADAPTER_PRESERVATION_FACT_INVALID' } } }
    # Order (SRE2-D02, R21): "no set" with a set record (error) -> confirmed integrity error (failed, contradicted records
    # kept as reason codes) -> other contradictions (error) -> no set / unknown route -> route failure -> HOLD / unknown
    # record -> partial -> anything not positively confirmed -> complete.
    $setRecord = ($true -eq $set) -or ($null -ne $integ) -or ($null -ne $anchor)
    if (($route -ceq 'none') -and (($acq -cne 'unknown') -or $setRecord)) { return @{ Err = 'ADAPTER_PRESERVATION_INCONSISTENT' } }   # "no set" with a set record
    if ($true -eq $integ) {
        # R21: a hash mismatch found by a later check is never 'partial' and never a refusal: 'failed' (evaluator A, no
        # traffic evaluation). What the earlier records said is kept apart as reason codes.
        $why = @('INTEGRITY_MISMATCH_CONFIRMED')
        if ($acq -ceq 'complete') { $why += 'ACQUISITION_RECORD_COMPLETE_CONTRADICTED' }
        if ($true -eq $set) { $why += 'SET_CHECK_COMPLETE_CONTRADICTED' }
        return @{ Value = 'failed'; Reasons = $why }
    }
    if (($acq -ceq 'complete') -and ($false -eq $set)) { return @{ Err = 'ADAPTER_PRESERVATION_INCONSISTENT' } }  # route says complete, independent check says not (no integrity error)
    if ($route -ceq 'none') { return @{ Value = 'not_acquired' } }
    if ($route -ceq 'unknown') { return @{ Value = 'not_evaluated' } }
    if (@('failed', 'interrupted') -ccontains $acq) { return @{ Value = 'failed' } }
    if ($acq -ceq 'hold') { return @{ Value = 'not_evaluated' } }                             # handed over on HOLD: never a normal handover
    if ($acq -ceq 'unknown') { if ($true -eq $set) { return @{ Value = 'partial' } }; return @{ Value = 'not_evaluated' } }
    if ($acq -ceq 'partial') { return @{ Value = 'partial' } }                                # never upgraded by a later import success
    # complete needs ALL of: route record complete, independent set check complete, integrity explicitly confirmed
    # (set_integrity_error = false, not $null), external record present.
    if (($true -ne $set) -or ($false -ne $integ) -or ($true -ne $anchor)) { return @{ Value = 'partial' } }
    return @{ Value = 'complete' }
}

function Resolve-SraDbRead($D) {
    # D: { parse_status: parsed | partially_parsed | unsupported_format | unsupported_environment | parse_failed | not_run;
    #      rows_unreadable: int (-1 = unknown); ese_rows_unreadable: int (-1 = unknown) }
    $ps = Get-SraField $D 'parse_status'; $ru = Get-SraField $D 'rows_unreadable'; $eu = Get-SraField $D 'ese_rows_unreadable'
    if (-not (Test-SraEnum $ps @('parsed', 'partially_parsed', 'unsupported_format', 'unsupported_environment', 'parse_failed', 'not_run'))) { return @{ Err = 'ADAPTER_PARSE_STATUS_INVALID' } }
    foreach ($n in @($ru, $eu)) { if (-not (($n -is [int]) -and ($n -ge -1))) { return @{ Err = 'ADAPTER_DB_COUNT_INVALID' } } }
    switch -CaseSensitive ($ps) {
        'not_run' { return @{ Value = 'not_evaluated' } }
        'parse_failed' { return @{ Value = 'parse_failed' } }
        'unsupported_format' { return @{ Value = 'unsupported' } }
        'unsupported_environment' { return @{ Value = 'unsupported' } }
    }
    $lost = ($ru -ne 0) -or ($eu -ne 0)                                                      # -1 (unknown) is never 0
    if (($ps -ceq 'parsed') -and $lost) { return @{ Err = 'ADAPTER_DB_READ_INCONSISTENT' } }
    if ($lost) { return @{ Value = 'partially_parsed' } }
    return @{ Value = 'parsed' }   # partially_parsed caused by unresolved ids only: the read is complete; attribution says the rest
}

function Resolve-SraCoverage($C) {
    # C: { before_oldest_minutes; internal_gap_stretches; after_newest_minutes } (ints, -1 = unknown) or $null
    if ($null -eq $C) { return @{ Value = 'not_evaluated' } }
    $b = Get-SraField $C 'before_oldest_minutes'; $g = Get-SraField $C 'internal_gap_stretches'; $a = Get-SraField $C 'after_newest_minutes'
    foreach ($n in @($b, $g, $a)) { if (-not (($n -is [int]) -and ($n -ge -1))) { return @{ Err = 'ADAPTER_COVERAGE_INVALID' } } }
    if ($b -gt 0) { return @{ Value = 'outside_retention' } }
    if (($g -gt 0) -or ($a -gt 0)) { return @{ Value = 'gap_in_records' } }
    if (($b -lt 0) -or ($g -lt 0) -or ($a -lt 0)) { return @{ Value = 'not_evaluated' } }   # unknown is not "covered"
    return @{ Value = 'covered' }
}

function Resolve-SraFindingMatch($A) {
    # A: { source: unverified_in_memory | synthetic_test; result_valid: bool; case_integrity_ok: bool|null (what the
    #      Assess result itself reports); coverage_warning: bool|null } or $null
    # R19: an object handed in memory is not shown to come from an approved Core run. Its own report of input integrity
    # is used only to refuse (unavailable), never to confirm: the match stays 'partial' at best and its findings are read
    # as 'unverified' (ForceUnverified). 'available' exists only for the internal synthetic test contract.
    if ($null -eq $A) { return @{ Value = 'unavailable'; ForceUnverified = $false; Source = 'none' } }
    $src = Get-SraField $A 'source'
    if (-not (Test-SraEnum $src @('unverified_in_memory', 'synthetic_test'))) { return @{ Err = 'ADAPTER_ASSESS_SOURCE_UNSUPPORTED' } }
    $rv = Get-SraField $A 'result_valid'; $ci = Get-SraField $A 'case_integrity_ok'; $cw = Get-SraField $A 'coverage_warning'
    if (-not ($rv -is [bool])) { return @{ Err = 'ADAPTER_ASSESS_FACT_INVALID' } }
    foreach ($x in @($ci, $cw)) { if (($null -ne $x) -and -not ($x -is [bool])) { return @{ Err = 'ADAPTER_ASSESS_FACT_INVALID' } } }
    $force = ($src -ceq 'unverified_in_memory')
    if ((-not $rv) -or ($true -ne $ci)) { return @{ Value = 'unavailable'; ForceUnverified = $force; Source = $src } }
    if ($force -or ($false -ne $cw)) { return @{ Value = 'partial'; ForceUnverified = $force; Source = $src } }   # unverified source, warning or unknown
    return @{ Value = 'available'; ForceUnverified = $false; Source = $src }
}

function Resolve-SraAppAttribution($Path, [long]$Start, [long]$End, $Names, $Ev, [bool]$UtcOk) {
    # SRE-2d pure attribution, method B (design v0.4 sec. 6): returns @{ Rel = 'path_verified' | $null; Why = code }.
    # $Path: SRUM device path of the app; [$Start, $End): first start / last end of its records; $Names: launcher names in
    # use; $Ev: validated evidence { Roots (DOS form, recorded on the source device); Events (source device, bound to the
    # case: Letter, Device, Ticks, Kind 'mount_event' | 'acquisition_snapshot'); CoverageStart (ticks or $null) }.
    # path_verified needs ALL of:
    #   1 a full device path; 2 a launcher name for the leaf; 3 the path below a recorded root on the device of its letter;
    #   4 a mount event mapping that letter to that device at or before the period start (an acquisition snapshot alone is
    #     not enough: it is the mapping at acquisition time); 5 a later observation of the same mapping (event or
    #     snapshot) at or after the period end; 6 no event mapping the letter to another device or the device to another
    #     letter in between; 7 the mount-event source covering the period start.
    # With unconfirmed SRUM UTC the period is widened by 14 h on both sides (a local reading cannot be told apart).
    if ($null -eq $Ev) { return @{ Rel = $null; Why = 'NO_EVIDENCE' } }
    if (-not ($Path -cmatch $script:DevicePathPattern)) { return @{ Rel = $null; Why = 'NOT_DEVICE_PATH' } }
    $leaf = Get-SraLeaf $Path; $hasName = $false
    foreach ($nm in @($Names)) { if ([string]::Equals($leaf, $nm, [StringComparison]::OrdinalIgnoreCase)) { $hasName = $true } }
    if (-not $hasName) { return @{ Rel = $null; Why = 'NAME_NOT_IN_LIST' } }
    $dev = $Path.Substring(0, $Path.IndexOf('\', 8)); $low = $Path.ToLowerInvariant()
    $m = 0; if (-not $UtcOk) { $m = $script:UtcUncertaintyTicks }
    $ps = $Start - $m; $pe = $End + $m
    $why = 'NOT_BELOW_RECORDED_ROOT'
    foreach ($root in @($Ev.Roots)) {
        $letter = $root.Substring(0, 2)
        if (-not $low.StartsWith(($dev + $root.Substring(2) + '\').ToLowerInvariant(), [StringComparison]::Ordinal)) { continue }
        if (($null -eq $Ev.CoverageStart) -or ($Ev.CoverageStart -gt $ps)) { $why = 'EVENT_SOURCE_NOT_COVERING_PERIOD'; continue }
        $before = $null; foreach ($e in @($Ev.Events)) { if (($e.Kind -ceq 'mount_event') -and ($e.Letter -ceq $letter) -and ($e.Device -ceq $dev) -and ($e.Ticks -le $ps)) { if (($null -eq $before) -or ($e.Ticks -gt $before)) { $before = $e.Ticks } } }
        if ($null -eq $before) {
            $snap = @(@($Ev.Events) | Where-Object { ($_.Kind -ceq 'acquisition_snapshot') -and ($_.Letter -ceq $letter) -and ($_.Device -ceq $dev) }).Count
            if ($snap -gt 0) { $why = 'ACQUISITION_MAPPING_ONLY' } else { $why = 'NO_MAPPING_BEFORE_PERIOD' }; continue
        }
        $after = $null; foreach ($e in @($Ev.Events)) { if (($e.Letter -ceq $letter) -and ($e.Device -ceq $dev) -and ($e.Ticks -ge $pe)) { if (($null -eq $after) -or ($e.Ticks -lt $after)) { $after = $e.Ticks } } }
        if ($null -eq $after) { $why = 'NO_MAPPING_AFTER_PERIOD'; continue }
        $conflict = $false
        foreach ($e in @($Ev.Events)) {
            if (($e.Ticks -lt $before) -or ($e.Ticks -gt $after)) { continue }
            if ((($e.Letter -ceq $letter) -and ($e.Device -cne $dev)) -or (($e.Device -ceq $dev) -and ($e.Letter -cne $letter))) { $conflict = $true }
        }
        if ($conflict) { $why = 'MAPPING_CONFLICT'; continue }
        return @{ Rel = 'path_verified'; Why = 'METHOD_B_MAPPING_HELD' }
    }
    return @{ Rel = $null; Why = $why }
}

function Read-SraAttributionEvidence($X, $E) {
    # Validates the (synthetic) attribution evidence. Errors are fixed codes; an event recorded on the ANALYSIS device (or
    # of an unknown origin) refuses the whole conversion (never mixed with the source mapping). Events not bound to the
    # case are counted and left out.
    if (-not (Test-SraObj $X)) { & $E 'ADAPTER_ATTRIBUTION_EVIDENCE_INVALID' -1; return $null }
    $roots = Get-SraField $X 'launcher_roots'; $evs = Get-SraField $X 'mapping_events'; $cov = Get-SraField $X 'event_source_coverage_start_utc'
    if (-not (Test-SraList $roots) -or ($roots.Count -gt $script:MaxRoots) -or -not (Test-SraList $evs) -or ($evs.Count -gt $script:MaxMappingEvents)) { & $E 'ADAPTER_ATTRIBUTION_EVIDENCE_INVALID' -1; return $null }
    $r2 = @(); foreach ($r in $roots) { if (($r -is [string]) -and ($r.Length -le 260) -and ($r -cmatch $script:DosRootPattern)) { $r2 += $r.TrimEnd('\') } else { & $E 'ADAPTER_ATTRIBUTION_ROOT_INVALID' -1; return $null } }
    $covT = $null; if ($null -ne $cov) { $covT = ConvertFrom-SraUtcText $cov; if ($null -eq $covT) { & $E 'ADAPTER_ATTRIBUTION_EVIDENCE_INVALID' -1; return $null } }
    $list = [System.Collections.Generic.List[object]]::new(); $unbound = 0
    for ($i = 0; $i -lt $evs.Count; $i++) {
        $item = $evs[$i]   # (not $e: PowerShell names are case-insensitive and $E is the error callback)
        if (-not (Test-SraObj $item)) { & $E 'ADAPTER_ATTRIBUTION_EVENT_INVALID' $i; continue }
        $lt = Get-SraField $item 'letter'; $dv = Get-SraField $item 'device'; $tm = ConvertFrom-SraUtcText (Get-SraField $item 'time_utc')
        $kd = Get-SraField $item 'kind'; $og = Get-SraField $item 'origin'; $cb = Get-SraField $item 'case_bound'
        if (-not (($lt -is [string]) -and ($lt -cmatch $script:LetterPattern) -and ($dv -is [string]) -and ($dv -cmatch $script:DevicePattern) -and ($null -ne $tm) -and
                (Test-SraEnum $kd @('mount_event', 'acquisition_snapshot')) -and ($cb -is [bool]))) { & $E 'ADAPTER_ATTRIBUTION_EVENT_INVALID' $i; continue }
        if (-not (Test-SraEnum $og @('source_device'))) { & $E 'ADAPTER_ATTRIBUTION_ORIGIN_INVALID' $i; continue }   # analysis device / unknown: refused
        if (-not $cb) { $unbound++; continue }
        $list.Add(@{ Letter = $lt; Device = $dv; Ticks = [long]$tm; Kind = $kd })
    }
    return @{ Roots = $r2; Events = @($list.ToArray()); CoverageStart = $covT; Unbound = $unbound }
}

function Resolve-SraCaseLink($K) {
    # K: { explicit_mismatch: bool|null; acquisition_link: 'none'; user_reported: bool }
    # An explicit mismatch wins over a user report. 'verified' needs an acquisition-link evidence contract (pending):
    # any acquisition_link other than 'none' is refused instead of being trusted.
    $mm = Get-SraField $K 'explicit_mismatch'; $al = Get-SraField $K 'acquisition_link'; $ur = Get-SraField $K 'user_reported'
    if ((($null -ne $mm) -and -not ($mm -is [bool])) -or -not ($ur -is [bool])) { return @{ Err = 'ADAPTER_CASE_FACT_INVALID' } }
    if (-not (Test-SraEnum $al @('none'))) { return @{ Err = 'ADAPTER_CASE_LINK_EVIDENCE_UNSUPPORTED' } }
    if ($true -eq $mm) { return @{ Value = 'mismatch' } }
    if ($ur) { return @{ Value = 'user_reported' } }
    return @{ Value = 'unconfirmed' }
}

# ---------------------------------------------------------------- main
function ConvertTo-SreInput {
    <#
      .SYNOPSIS  Pure conversion of an adapter bundle into the SRE evaluator input. Never reads files.
      .OUTPUTS   pscustomobject 'nikke-sre-adapter-result/sre2b-0.1': ok, errors[{code, index}], errors_total,
                 input (evaluator input or $null), diagnostics (counts only; no SID, no path).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowNull()]$Bundle)
    try { return (Invoke-SraConvert $Bundle) }
    catch { return (New-SraResult @([pscustomobject][ordered]@{ code = 'ADAPTER_INTERNAL_ERROR'; index = -1 }) 1 $null $null) }
}

function New-SraResult($Errors, [int]$Total, $Input0, $Diag) {
    return [pscustomobject][ordered]@{
        contract = $script:ResultContract; adapter_version = $script:AdapterVersion
        ok = ($Total -eq 0); errors = @($Errors); errors_total = $Total; errors_truncated = ($Total -gt @($Errors).Count)
        input = $Input0; diagnostics = $Diag
    }
}

function Invoke-SraConvert($B) {
    $err = [System.Collections.Generic.List[object]]::new(); $tot = @{ n = 0 }
    $E = { param([string]$Code, [int]$Index) $tot.n++; if ($err.Count -lt $script:MaxErrors) { $err.Add([pscustomobject][ordered]@{ code = $Code; index = $Index }) } }
    if (-not (Test-SraObj $B)) { & $E 'ADAPTER_BUNDLE_NOT_OBJECT' -1; return (New-SraResult $err.ToArray() $tot.n $null $null) }
    if (-not (Test-SraEnum (Get-SraField $B 'contract') @($script:BundleContract))) { & $E 'ADAPTER_BUNDLE_CONTRACT_UNSUPPORTED' -1; return (New-SraResult $err.ToArray() $tot.n $null $null) }
    # R15: only the fields of the internal contract (no extra key can carry an unvalidated value into the conversion)
    foreach ($k in (Get-SraKeys $B)) { if ($script:BundleKeys -cnotcontains $k) { & $E 'ADAPTER_BUNDLE_KEY_UNKNOWN' -1; return (New-SraResult $err.ToArray() $tot.n $null $null) } }
    $ledger = Get-SraLedgerSet
    if ($null -eq $ledger) { & $E 'ADAPTER_LEDGER_UNAVAILABLE' -1; return (New-SraResult $err.ToArray() $tot.n $null $null) }

    # ---- focus
    $focus = Get-SraField $B 'focus'; $fs = $null; $fe = $null
    if (Test-SraObj $focus) { $fs = ConvertFrom-SraUtcText (Get-SraField $focus 'start_utc'); $fe = ConvertFrom-SraUtcText (Get-SraField $focus 'end_utc') }
    if (($null -eq $fs) -or ($null -eq $fe) -or ($fs -ge $fe)) { & $E 'ADAPTER_FOCUS_INVALID' -1 }

    # ---- completeness and case link (failures / contradictions are decided inside each resolver first)
    $comp = [ordered]@{}; $presReasons = @(); $srumTb = $null
    $sf = Get-SraField $B 'srum_facts'
    if (-not (Test-SraObj $sf)) { & $E 'ADAPTER_SRUM_FACTS_MISSING' -1 }
    else {
        foreach ($pair in @(@('preservation', (Resolve-SraPreservation (Get-SraField $sf 'preservation'))), @('db_read', (Resolve-SraDbRead (Get-SraField $sf 'db'))), @('focus_coverage', (Resolve-SraCoverage (Get-SraField $sf 'coverage'))))) {
            if ($pair[1].ContainsKey('Err')) { & $E $pair[1].Err -1 } else { $comp[$pair[0]] = $pair[1].Value; if ($pair[1].ContainsKey('Reasons')) { $presReasons = @($pair[1].Reasons) } }
        }
        $srumTb = Get-SraField $sf 'time_basis'                                                   # R22
        if (-not (Test-SraEnum $srumTb @('utc_confirmed', 'utc_unconfirmed'))) { & $E 'ADAPTER_SRUM_TIME_BASIS_INVALID' -1 }
    }
    $fm = Resolve-SraFindingMatch (Get-SraField $B 'assess_facts'); $forceUnver = $false; $assessSrc = $null
    if ($fm.ContainsKey('Err')) { & $E $fm.Err -1 } else { $comp['finding_match'] = $fm.Value; $forceUnver = $fm.ForceUnverified; $assessSrc = $fm.Source }
    $cl = Resolve-SraCaseLink (Get-SraField $B 'case_facts'); $caseLink = $null; if ($cl.ContainsKey('Err')) { & $E $cl.Err -1 } else { $caseLink = $cl.Value }

    # ---- usage rows (field names of srum_usage.csv at SRUM A a1b21df; app_id / user_id are not used)
    $rowsIn = Get-SraField $B 'usage_rows'; $rows = [System.Collections.Generic.List[object]]::new()
    $dbReadable = $comp.Contains('db_read') -and (@('parsed', 'partially_parsed') -ccontains $comp['db_read'])
    if (-not (Test-SraList $rowsIn)) { & $E 'ADAPTER_ROWS_NOT_LIST' -1 }
    elseif ($rowsIn.Count -gt $script:MaxRows) { & $E 'ADAPTER_TOO_MANY_ROWS' -1 }
    elseif (($rowsIn.Count -gt 0) -and $comp.Contains('db_read') -and -not $dbReadable) { & $E 'ADAPTER_ROWS_WITHOUT_READABLE_DB' -1 }
    else {
        for ($i = 0; $i -lt $rowsIn.Count; $i++) {
            $r = $rowsIn[$i]
            if (-not (Test-SraObj $r)) { & $E 'ADAPTER_ROW_NOT_OBJECT' $i; continue }
            $ok = $true
            $st = ConvertFrom-SraUtcText (Get-SraField $r 'interval_start_utc'); $en = ConvertFrom-SraUtcText (Get-SraField $r 'interval_end_utc')
            if (($null -eq $st) -or ($null -eq $en) -or ($st -ge $en)) { & $E 'ADAPTER_ROW_INTERVAL_INVALID' $i; $ok = $false }
            $bs = ConvertFrom-SraBytes (Get-SraField $r 'bytes_sent'); $br = ConvertFrom-SraBytes (Get-SraField $r 'bytes_recvd')
            if (($null -eq $bs) -or ($null -eq $br)) { & $E 'ADAPTER_ROW_BYTES_INVALID' $i; $ok = $false }
            $app = Get-SraField $r 'app'; $sid = Get-SraField $r 'user_sid'
            if (($null -ne $app) -and -not ($app -is [string])) { & $E 'ADAPTER_ROW_APP_INVALID' $i; $ok = $false }
            elseif (($app -is [string]) -and ($app.Length -gt 0) -and ($app.Trim().Length -eq 0)) { & $E 'ADAPTER_ROW_APP_INVALID' $i; $ok = $false }
            elseif (($app -is [string]) -and ($app.Length -gt $script:MaxAppChars)) { & $E 'ADAPTER_ROW_APP_TOO_LONG' $i; $ok = $false }
            if (($null -ne $sid) -and -not ($sid -is [string])) { & $E 'ADAPTER_ROW_USER_INVALID' $i; $ok = $false }
            elseif (($sid -is [string]) -and ($sid.Length -gt $script:MaxSidChars)) { & $E 'ADAPTER_ROW_USER_INVALID' $i; $ok = $false }
            elseif (($sid -is [string]) -and ($sid.Length -gt 0) -and -not ($sid -cmatch $script:SidPattern)) { & $E 'ADAPTER_ROW_USER_INVALID' $i; $ok = $false }
            if (-not $ok) { continue }
            if (($app -is [string]) -and ($app.Length -eq 0)) { $app = $null }   # empty CSV cell = unresolved AppId
            if (($sid -is [string]) -and ($sid.Length -eq 0)) { $sid = $null }
            $rows.Add(@{ Start = [long]$st; End = [long]$en; App = $app; Sid = $sid; Sent = [long]$bs; Recvd = [long]$br })
        }
    }

    # ---- findings (Assess findings: code / status / grade / proposition status / time / integrity / source_id)
    $fIn = Get-SraField $B 'findings'; $fnd = [System.Collections.Generic.List[object]]::new()
    if (-not (Test-SraList $fIn)) { & $E 'ADAPTER_FINDINGS_NOT_LIST' -1 }
    elseif ($fIn.Count -gt $script:MaxFindings) { & $E 'ADAPTER_TOO_MANY_FINDINGS' -1 }
    else {
        for ($i = 0; $i -lt $fIn.Count; $i++) {
            $f = $fIn[$i]
            if (-not (Test-SraObj $f)) { & $E 'ADAPTER_FINDING_NOT_OBJECT' $i; continue }
            $tb = Get-SraField $f 'time_basis'; $tv = Get-SraField $f 'observed_time_utc'; $ig = Get-SraField $f 'evidence_integrity'; $src = Get-SraField $f 'source_id'
            $ok = $true
            if (-not (Test-SraEnum $tb $script:TimeBases)) { & $E 'ADAPTER_FINDING_TIME_BASIS_UNKNOWN' $i; $ok = $false }
            if (($null -ne $tv) -and ($null -eq (ConvertFrom-SraUtcText $tv))) { & $E 'ADAPTER_FINDING_TIME_INVALID' $i; $ok = $false }
            elseif (($tb -ceq 'event_utc') -and ($null -eq $tv)) { & $E 'ADAPTER_FINDING_EVENT_TIME_MISSING' $i; $ok = $false }
            if ($null -eq $ig) { $ig = 'unverified' }                                            # missing integrity is never 'verified'
            elseif (-not (Test-SraEnum $ig $script:Integrities)) { & $E 'ADAPTER_FINDING_INTEGRITY_INVALID' $i; $ok = $false }
            if (($null -ne $src) -and -not (($src -is [string]) -and ($src -cmatch $script:SourceIdPattern))) { & $E 'ADAPTER_FINDING_SOURCE_INVALID' $i; $ok = $false }
            # 8.4 / R12: only closed values reach the evaluator input (no free text, path or SID can pass through the
            # adapter result). R12: the code must be a ledger code of the evaluator table (no regex-only acceptance, no
            # second IOC list); grade caps and proposition rules are still applied by the evaluator, unchanged.
            $code = Get-SraField $f 'finding_code'; $fst = Get-SraField $f 'finding_status'; $gr = Get-SraField $f 'evidence_grade'; $ps = Get-SraField $f 'proposition_status'
            if (-not (($code -is [string]) -and $ledger.Contains($code))) { & $E 'ADAPTER_FINDING_CODE_UNKNOWN' $i; $ok = $false }
            if (-not (Test-SraEnum $fst $script:FindingStatuses)) { & $E 'ADAPTER_FINDING_STATUS_INVALID' $i; $ok = $false }
            if (($null -ne $gr) -and -not (Test-SraEnum $gr $script:Grades)) { & $E 'ADAPTER_FINDING_GRADE_INVALID' $i; $ok = $false }
            if (-not (Test-SraEnum $ps $script:PropStatuses)) { & $E 'ADAPTER_FINDING_PROPOSITION_STATUS_INVALID' $i; $ok = $false }
            if (-not $ok) { continue }
            # code / status / grade / proposition status are copied unchanged (the evaluator applies its rules)
            $fnd.Add(@{ Code = $code; Status = $fst; Grade = $gr; PStatus = $ps; TimeBasis = $tb; Time = $tv; Integrity = $ig; Source = $src })
        }
    }

    # ---- account links (in-memory only; their source is pending CR-5). Exact key comparison, never alias text alone.
    # account_links is accepted ONLY with account_links_source = 'synthetic_test' (internal test contract). A list typed
    # in by a user, or any other source, is refused: it is not technical attribution evidence (formal source: CR-5).
    $links = @{}; $keyOwner = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $lIn = Get-SraField $B 'account_links'
    if ($null -ne $lIn) {
        if (-not (Test-SraEnum (Get-SraField $B 'account_links_source') @('synthetic_test'))) { & $E 'ADAPTER_ACCOUNT_LINK_SOURCE_UNSUPPORTED' -1 }
        elseif (-not (Test-SraList $lIn)) { & $E 'ADAPTER_ACCOUNT_LINKS_NOT_LIST' -1 }
        elseif ($lIn.Count -gt $script:MaxAccountLinks) { & $E 'ADAPTER_TOO_MANY_ACCOUNT_LINKS' -1 }   # R16: synthetic input capped too
        else {
            for ($i = 0; $i -lt $lIn.Count; $i++) {
                $l = $lIn[$i]; $sa = Get-SraField $l 'source_id'; $uk = Get-SraField $l 'user_key'
                if (-not (($sa -is [string]) -and ($sa -cmatch $script:SidAliasPattern) -and ($uk -is [string]) -and ($uk.Length -le $script:MaxSidChars) -and ($uk -cmatch $script:SidPattern))) { & $E 'ADAPTER_ACCOUNT_LINK_INVALID' $i; continue }
                if ($links.ContainsKey($sa) -and ($links[$sa] -cne $uk)) { & $E 'ADAPTER_ACCOUNT_LINK_CONFLICT' $i; continue }   # one alias, two SIDs
                if ($keyOwner.ContainsKey($uk) -and ($keyOwner[$uk] -cne $sa)) { & $E 'ADAPTER_ACCOUNT_LINK_CONFLICT' $i; continue }  # one SID, two aliases
                $links[$sa] = $uk; $keyOwner[$uk] = $sa
            }
        }
    }

    # ---- launcher names (R16): 'fixed_list' = the fixed list of this module (production; the bundle carries no names),
    # 'synthetic_test' = names given in the bundle (internal test contract), each checked; anything else is refused.
    $names = @(); $nIn = Get-SraField $B 'launcher_names'; $nSrc = Get-SraField $B 'launcher_names_source'
    if (Test-SraEnum $nSrc @('fixed_list')) {
        if ($null -ne $nIn) { & $E 'ADAPTER_LAUNCHER_NAMES_UNEXPECTED' -1 } else { $names = @($script:FixedLauncherNames) }
    } elseif (Test-SraEnum $nSrc @('synthetic_test')) {
        if (-not (Test-SraList $nIn)) { & $E 'ADAPTER_LAUNCHER_NAMES_INVALID' -1 }
        elseif ($nIn.Count -gt $script:MaxLauncherNames) { & $E 'ADAPTER_TOO_MANY_LAUNCHER_NAMES' -1 }
        else {
            for ($i = 0; $i -lt $nIn.Count; $i++) {
                $x = $nIn[$i]
                if (($x -is [string]) -and ($x -cmatch $script:LauncherNamePattern)) { $names += $x } else { & $E 'ADAPTER_LAUNCHER_NAME_INVALID' $i }
            }
        }
    } else { & $E 'ADAPTER_LAUNCHER_NAMES_SOURCE_UNSUPPORTED' -1 }

    # ---- app attribution evidence (SRE-2d): internal synthetic test contract only; no production source exists yet
    $attrEv = $null; $aIn = Get-SraField $B 'attribution_evidence'; $aSrc = Get-SraField $B 'attribution_evidence_source'
    if (($null -ne $aIn) -or ($null -ne $aSrc)) {
        if (-not (Test-SraEnum $aSrc @('synthetic_test'))) { & $E 'ADAPTER_ATTRIBUTION_SOURCE_UNSUPPORTED' -1 }
        else { $attrEv = Read-SraAttributionEvidence $aIn $E }
    }

    if ($tot.n -gt 0) { return (New-SraResult $err.ToArray() $tot.n $null $null) }

    # ---- attribution from the rows themselves, cross-checked with the stated count (contradiction = error)
    $unres = 0; foreach ($r in $rows) { if (($null -eq $r.App) -or ($null -eq $r.Sid)) { $unres++ } }
    # Same definition as SRUM A a1b21df 'usage_rows_with_unresolved_id': READABLE usage rows whose AppId or UserId (or
    # both) did not resolve. Not the distinct-id counts (unresolved_app_ids / _user_ids) and not IdMap row problems.
    $stated = Get-SraField (Get-SraField $sf 'db') 'usage_rows_with_unresolved_id'
    if (-not (($stated -is [int]) -and ($stated -ge -1))) { & $E 'ADAPTER_DB_COUNT_INVALID' -1 }
    elseif (($stated -ge 0) -and ($stated -ne $unres)) { & $E 'ADAPTER_ATTRIBUTION_INCONSISTENT' -1 }
    if (-not $dbReadable) { $comp['attribution'] = 'not_evaluated' }
    elseif ($rows.Count -eq 0 -or $unres -eq 0) { $comp['attribution'] = 'complete' }
    elseif ($unres -eq $rows.Count) { $comp['attribution'] = 'failed' }
    else { $comp['attribution'] = 'partial' }
    # evaluator: 'failed' allows no resolved field at all; a row with only one id resolved makes it 'partial'
    if ($comp['attribution'] -ceq 'failed') { foreach ($r in $rows) { if (($null -ne $r.App) -or ($null -ne $r.Sid)) { $comp['attribution'] = 'partial'; break } } }

    # ---- deterministic case-local aliases (ordinal sort of the in-memory keys; one alias per key, never reused)
    $appKeys = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($r in $rows) { if ($null -ne $r.App) { [void]$appKeys.Add($r.App.ToLowerInvariant()) } }   # same rule as SRUM A per-target grouping
    $accKeys = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($r in $rows) { if ($null -ne $r.Sid) { [void]$accKeys.Add($r.Sid) } }
    foreach ($uk in $links.Values) { [void]$accKeys.Add($uk) }
    if ($appKeys.Count -gt $script:MaxApps) { & $E 'ADAPTER_TOO_MANY_APPS' -1 }
    if ($accKeys.Count -gt $script:MaxAccounts) { & $E 'ADAPTER_TOO_MANY_ACCOUNTS' -1 }
    if ($tot.n -gt 0) { return (New-SraResult $err.ToArray() $tot.n $null $null) }
    $appAlias = @{}; $n = 0; foreach ($k in $appKeys) { $n++; $appAlias[$k] = Format-SraAlias 'APP_' $n }
    $accAlias = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal); $n = 0; foreach ($k in $accKeys) { $n++; $accAlias[$k] = Format-SraAlias 'ACC_' $n }

    # ---- app candidate classification (internal). path_verified only through Resolve-SraAppAttribution with evidence
    # (synthetic test contract only); without it: name_only / unverified_candidate / unknown (design v0.4 sec. 6).
    $firstEnd = @{}; foreach ($r in $rows) { if ($null -ne $r.App) { $k = $r.App.ToLowerInvariant(); if ((-not $firstEnd.ContainsKey($k)) -or ($r.End -lt $firstEnd[$k])) { $firstEnd[$k] = $r.End } } }
    $sample = @{}; foreach ($r in $rows) { if ($null -ne $r.App) { $k = $r.App.ToLowerInvariant(); if (-not $sample.ContainsKey($k)) { $sample[$k] = $r.App } } }
    $span = @{}; foreach ($r in $rows) { if ($null -ne $r.App) { $k = $r.App.ToLowerInvariant(); if (-not $span.ContainsKey($k)) { $span[$k] = @($r.Start, $r.End) } else { if ($r.Start -lt $span[$k][0]) { $span[$k][0] = $r.Start }; if ($r.End -gt $span[$k][1]) { $span[$k][1] = $r.End } } } }
    $apps = [System.Collections.Generic.List[object]]::new(); $relCount = [ordered]@{ path_verified = 0; name_only = 0; unverified_candidate = 0; unrelated = 0; unknown = 0 }
    $attrWhy = [ordered]@{}
    $nameClassOut = [System.Collections.Generic.List[object]]::new(); $classCount = [ordered]@{ launcher_main = 0; related_component = 0; synthetic_test_name = 0 }
    foreach ($k in $appKeys) {
        $leaf = Get-SraLeaf $sample[$k]; $rel = 'unknown'; $cls = $null
        if ($null -ne $attrEv) {
            $at = Resolve-SraAppAttribution $sample[$k] $span[$k][0] $span[$k][1] $names $attrEv ($srumTb -ceq 'utc_confirmed')
            if (-not $attrWhy.Contains($at.Why)) { $attrWhy[$at.Why] = 0 }; $attrWhy[$at.Why]++
            if ($at.Rel -ceq 'path_verified') { $relCount['path_verified']++; $apps.Add([pscustomobject][ordered]@{ app_ref = $appAlias[$k]; nikke_relation = 'path_verified' }); continue }
        }
        foreach ($nm in $names) { if ([string]::Equals($leaf, $nm, [StringComparison]::OrdinalIgnoreCase)) { $rel = 'name_only'; $cls = $nm } }   # a name alone is never verification
        if (($rel -ceq 'unknown') -and ($firstEnd[$k] -gt $fs) -and ($firstEnd[$k] -le $fe)) { $rel = 'unverified_candidate' }       # first seen in the focus (SRUM A R rule)
        $relCount[$rel]++
        $apps.Add([pscustomobject][ordered]@{ app_ref = $appAlias[$k]; nikke_relation = $rel })
        if ($null -ne $cls) {
            # CR-L: the class only (alias + fixed class word); the matched name itself is not copied into the output
            if ($nSrc -ceq 'fixed_list') { $cv = $script:FixedLauncherClass[$cls.ToLowerInvariant()] } else { $cv = 'synthetic_test_name' }
            $classCount[$cv]++
            $nameClassOut.Add([pscustomobject][ordered]@{ app_ref = $appAlias[$k]; name_class = $cv })
        }
    }

    # ---- evaluator records / findings
    $recs = [System.Collections.Generic.List[object]]::new(); $i = 0
    foreach ($r in $rows) {
        $i++
        $ar = $null; if ($null -ne $r.App) { $ar = $appAlias[$r.App.ToLowerInvariant()] }
        $cr = $null; if ($null -ne $r.Sid) { $cr = $accAlias[$r.Sid] }
        $recs.Add([pscustomobject][ordered]@{
                record_id = ('SR_' + $i.ToString('000000', [System.Globalization.CultureInfo]::InvariantCulture))
                interval_start_utc = (ConvertTo-SraUtcText $r.Start); interval_end_utc = (ConvertTo-SraUtcText $r.End)
                app_attribution = $(if ($null -eq $ar) { 'unresolved' } else { 'resolved' }); app_ref = $ar
                account_attribution = $(if ($null -eq $cr) { 'unresolved' } else { 'resolved' }); account_ref = $cr
                bytes_sent = [long]$r.Sent; bytes_recvd = [long]$r.Recvd
            })
    }
    $fOut = [System.Collections.Generic.List[object]]::new(); $i = 0; $linked = 0
    foreach ($f in $fnd) {
        $i++
        $acc = $null
        if (($f.Source -is [string]) -and $links.ContainsKey($f.Source)) { $acc = $accAlias[$links[$f.Source]]; $linked++ }   # SRC_nn / unlinked alias -> unresolved
        $fOut.Add([pscustomobject][ordered]@{
                finding_id = ('FD_' + $i.ToString('0000', [System.Globalization.CultureInfo]::InvariantCulture))
                finding_code = $f.Code; finding_status = $f.Status; evidence_grade = $f.Grade; proposition_status = $f.PStatus
                time_basis = $f.TimeBasis; observed_time_utc = $f.Time
                account_attribution = $(if ($null -eq $acc) { 'unresolved' } else { 'resolved' }); account_ref = $acc
                app_attribution = 'unresolved'; app_ref = $null                                    # no source binds a finding to a SRUM app
                evidence_integrity = $(if ($forceUnver) { 'unverified' } else { $f.Integrity })   # R19: unverified Assess source
            })
    }

    $input0 = [pscustomobject][ordered]@{
        contract = $script:EvalContract
        focus = [pscustomobject][ordered]@{ start_utc = (ConvertTo-SraUtcText $fs); end_utc = (ConvertTo-SraUtcText $fe) }
        case_link = $caseLink
        srum_time_basis = $srumTb
        completeness = [pscustomobject][ordered]@{ preservation = $comp['preservation']; db_read = $comp['db_read']; attribution = $comp['attribution']; focus_coverage = $comp['focus_coverage']; finding_match = $comp['finding_match'] }
        apps = @($apps.ToArray()); records = @($recs.ToArray()); findings = @($fOut.ToArray())
    }
    $diag = [pscustomobject][ordered]@{
        rows = $rows.Count; unresolved_rows = $unres; apps = $appKeys.Count; accounts = $accKeys.Count
        app_relations = [pscustomobject]$relCount; findings = $fnd.Count; findings_account_linked = $linked
        launcher_names_source = $nSrc; launcher_names_used = $names.Count
        name_only_classes = @($nameClassOut.ToArray()); name_class_counts = [pscustomobject]$classCount   # CR-L (SRE-3)
        preservation_reasons = @($presReasons); srum_time_basis = $srumTb
        assess_source = $assessSrc; findings_integrity_read_as_unverified = $(if ($forceUnver) { $fnd.Count } else { 0 })
        attribution_evidence_source = $(if ($null -ne $attrEv) { 'synthetic_test' } else { 'none' }); attribution_reasons = [pscustomobject]$attrWhy
        attribution_events_unbound = $(if ($null -ne $attrEv) { [int]$attrEv.Unbound } else { 0 })
        pending = @('path_verified_production_source_pending', 'case_link_verified_not_produced', 'account_link_source_pending', 'assess_core_binding_pending')
    }
    return (New-SraResult @() 0 $input0 $diag)
}

Export-ModuleMember -Function ConvertTo-SreInput
