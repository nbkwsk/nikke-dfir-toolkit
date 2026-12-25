#Requires -Version 5.1
<#
  NIKKE DFIR Sprint C0 - B0 case reader.

  Reads ONE case folder produced by the B0 collector v0.2.1-rc1 (layout derived from the collector
  source at commit f5c0265, see parser/docs/B0_Output_Inventory.md), OFFLINE and READ-ONLY:
    - every file is opened with FileAccess.Read / FileShare.Read, nothing is written, moved or deleted;
    - only paths inside the given case root are opened; a relative path is validated as a string
      first, then every path component below the case root is checked for reparse points;
    - the manifest 'source' (original path on the collected PC) is never opened;
    - no network, registry, process or environment access.

  It verifies integrity (case index / root hash, issues count, manifest copy hashes), resolves
  manifest entries for a moved or renamed case (handoff v0.2 section 3.2), maps the collector's
  profile aliases ('current', 'sid_N') to anonymous SID_ALIAS_nn ordinals and extracts the few
  values the C0 builder needs (Temp file-name listings, copied file names).
  P2 (design A01/A02): the bytes of every VERIFIED (RESOLVED) launcher debug.log / tinyget copy are read
  through Read-BBytes and handed to the pure analysers in LauncherLogs.psm1; only their counters and
  per-launch / per-task states are kept in the model (M.LauncherLogs), never a log line.

  Privacy: raw SIDs, profile paths, manifest 'source' paths and issue 'detail' texts are read only
  to compute booleans/ordinals and are NOT kept in the returned model. The model still holds
  case-relative paths and file names: it is INTERNAL and must never be written to a shared report.
  Shared output is produced by B0ToAssess.psm1 (allowlist by construction).

  Errors: the case-root checks throw fixed codes (B0_CASE_*). Everything else is recorded in the
  model as fixed codes; exception texts are never propagated.
#>
Set-StrictMode -Version 2.0

$script:ParserVersion = '0.1.2-p2'
Import-Module -Name ([IO.Path]::Combine($PSScriptRoot, 'LauncherLogs.psm1')) -Force -DisableNameChecking
# G4-A1 (shadow): B4 Code Cache / B6 LevelDB analysers (pure; their results are not used in the Assess input).
# No -Force: a caller that already imported CodeCache / LevelDbLight (Test-CodeCache.ps1 imports CodeCache.psm1 and
# then B0Case.psm1) keeps its module; -Force here would remove that session-wide module and its commands.
Import-Module -Name ([IO.Path]::Combine($PSScriptRoot, 'CodeCache.psm1')) -DisableNameChecking
Import-Module -Name ([IO.Path]::Combine($PSScriptRoot, 'LevelDbLight.psm1')) -DisableNameChecking
# K2F-S1 (shadow): K2F residual stage 1 (pure; no file / registry access). No -Force, same reason as above.
Import-Module -Name ([IO.Path]::Combine($PSScriptRoot, 'K2FResidual.psm1')) -DisableNameChecking
# P3-S1 (shadow): Chromium TransportSecurity (HSTS) analyser (pure; gets bytes, no file access). No -Force, same reason.
Import-Module -Name ([IO.Path]::Combine($PSScriptRoot, 'TransportSecurity.psm1')) -DisableNameChecking
# P-11: collector versions this parser knows, and the B0 contract version reported for each. Anything else
# (unknown, malformed or missing) is reported as 'unsupported' and blocks negative evidence (C0-R02).
$script:KnownCollectorVersions = @('0.2.1-rc1', '0.2.1-rc2', '0.2.1-rc3')
$script:ContractVersions = @{ '0.2.1-rc1' = 'b0-v0.2.1-rc1'; '0.2.1-rc2' = 'b0-v0.2.1-rc2'; '0.2.1-rc3' = 'b0-v0.2.1-rc3' }
# C0-R03: every issue code collector 0.2.1-rc1 can write (f5c0265: 76 literal Add-Issue codes plus the six
# Save-Snapshot '<key>_truncated' codes). A code outside this list is 'unrecognised' and blocks negative evidence.
$script:KnownIssueCodes = @(
    'advanced_requires_admin', 'blocked_by_security_product', 'budget_skip', 'case_index_changed', 'case_index_failed', 'case_index_partial',
    'case_index_unreadable', 'chrome_application_dir_limit', 'chrome_application_list_failed', 'chrome_application_reparse', 'chrome_child_reparse',
    'chrome_directory_limit', 'chrome_discovery_failed', 'chrome_reparse', 'collection_interrupted', 'copied_timestamp_preservation_failed',
    'copy_failed', 'depth_limit', 'destination_on_source_volume', 'destination_space_low', 'directory_unreadable', 'dns_unavailable',
    'entry_access_failed', 'enumeration_failed', 'event_export_failed', 'event_export_size_cap', 'event_export_size_cap_actual',
    'event_export_space_low', 'event_log_unavailable', 'event_range_unavailable', 'file_size_budget', 'hosts_unavailable', 'launcher_debug_missing',
    'launcher_discovery_unsafe', 'launcher_path_missing', 'launcher_path_unsafe', 'launcher_registry_location_unusable',
    'launcher_registry_unavailable', 'launcher_root_unresolved', 'launcher_roots_limit', 'launcher_tinyget_missing', 'low_free_space', 'missing',
    'partial_cleanup_failed', 'partial_event_cleanup_failed', 'prefetch_file_limit', 'prefetch_unavailable', 'process_unavailable',
    'profile_bulk_unavailable', 'profile_count_limit', 'profile_index_failed', 'profile_unavailable', 'registry_read_failed', 'reparse_entry_skipped',
    'reparse_source', 'running_targets_override', 'runtime_info_failed', 'security_access_uncertain', 'services_unavailable', 'sid_count_limit',
    'source_changed_during_collection', 'source_contains_evidence_destination', 'source_rehash_unavailable', 'srum_copy_missing',
    'system_volume_destination', 'tasks_unavailable', 'tcp_unavailable', 'temp_directory_failed', 'temp_hit_limit', 'temp_metadata_failed',
    'temp_scan_limit', 'total_time_limit', 'udp_unavailable', 'unhandled_top_level_exception', 'uninstall_entry_unreadable',
    'uninstall_scan_truncated',
    'dns_cache_truncated', 'processes_truncated', 'tcp_truncated', 'udp_truncated', 'services_truncated', 'scheduled_tasks_truncated')
# P-11: known issue codes per collector version. rc2 (e6b50b2) = rc1 + launcher_path_not_local (77 literal + 6 = 83).
# A case whose version is not known is checked against the rc1 list (its negatives are blocked by the version anyway),
# so an rc2-only code in an rc1 case stays unrecognised.
$script:KnownIssueCodesByVersion = @{
    '0.2.1-rc1' = @($script:KnownIssueCodes)
    '0.2.1-rc2' = @($script:KnownIssueCodes + @('launcher_path_not_local'))
    # rc3 = rc2 + copy_path_too_long (path too long, not an access failure), copy_lost_or_changed (copy missing / different when the case was
    # closed) and temp_location_not_scanned (a Temp folder setting of the user could not be searched).
    '0.2.1-rc3' = @($script:KnownIssueCodes + @('launcher_path_not_local', 'copy_path_too_long', 'copy_lost_or_changed', 'temp_location_not_scanned'))
}
# P1-1 (C0_Closeout_Issue_Triage_and_rc2_Compat.md 1.5): the scope each known code is written with, taken from the
# collector source (Add-Issue calls; identical in rc1 and rc2). A known code with any other scope cannot be attributed
# to the source it describes, so it blocks negative evidence (like an unrecognised code, C0-R03).
$script:IssueScopeFixed = @{
    advanced_requires_admin = 'advanced_metadata'
    case_index_changed = 'case_index'; case_index_failed = 'case_index'; case_index_partial = 'case_index'; case_index_unreadable = 'case_index'
    chrome_application_dir_limit = 'chrome_remnants'; chrome_application_list_failed = 'chrome_remnants'; chrome_application_reparse = 'chrome_remnants'
    collection_interrupted = 'collector'; runtime_info_failed = 'collector'; unhandled_top_level_exception = 'collector'
    destination_on_source_volume = 'destination'; low_free_space = 'destination'; system_volume_destination = 'destination'
    dns_unavailable = 'dns_cache'; hosts_unavailable = 'hosts'; process_unavailable = 'processes'; services_unavailable = 'services'
    tasks_unavailable = 'scheduled_tasks'; tcp_unavailable = 'tcp'; udp_unavailable = 'udp'; running_targets_override = 'preflight'
    event_export_failed = 'event_logs'; event_export_size_cap = 'event_logs'; event_export_size_cap_actual = 'event_logs'
    event_export_space_low = 'event_logs'; event_log_unavailable = 'event_logs'; event_range_unavailable = 'event_logs'
    partial_event_cleanup_failed = 'event_logs'; security_access_uncertain = 'event_logs'; total_time_limit = 'event_logs'
    launcher_debug_missing = 'launcher_debug'; launcher_tinyget_missing = 'launcher_tinyget'
    launcher_discovery_unsafe = 'launcher'; launcher_path_missing = 'launcher'; launcher_path_not_local = 'launcher'; launcher_path_unsafe = 'launcher'
    launcher_registry_location_unusable = 'launcher'; launcher_registry_unavailable = 'launcher'; uninstall_entry_unreadable = 'launcher'
    uninstall_scan_truncated = 'launcher'; launcher_root_unresolved = 'launcher_logs'; launcher_roots_limit = 'launcher_logs'
    prefetch_file_limit = 'prefetch'; prefetch_unavailable = 'prefetch'
    profile_bulk_unavailable = 'profiles'; profile_count_limit = 'profiles'; profile_unavailable = 'profiles'; profile_index_failed = 'profile_index'
    registry_read_failed = 'com_registry'; sid_count_limit = 'com_registry'; srum_copy_missing = 'existing_srum_copy'
    dns_cache_truncated = 'dns_cache'; processes_truncated = 'processes'; tcp_truncated = 'tcp'; udp_truncated = 'udp'
    services_truncated = 'services'; scheduled_tasks_truncated = 'scheduled_tasks'
}
# Codes written with the manifest category of the copy (Store-File / Store-Tree $Category): any category Get-BCategoryInfo knows.
$script:IssueScopeCategory = @('blocked_by_security_product', 'budget_skip', 'copied_timestamp_preservation_failed', 'copy_failed', 'copy_lost_or_changed', 'copy_path_too_long', 'depth_limit',
    'destination_space_low', 'directory_unreadable', 'entry_access_failed', 'enumeration_failed', 'file_size_budget', 'missing',
    'partial_cleanup_failed', 'reparse_entry_skipped', 'reparse_source', 'source_changed_during_collection', 'source_contains_evidence_destination',
    'source_rehash_unavailable')
$script:CaseIndexHeader = '# NIKKE-B0 case index v1'
# C2b-01: issue codes the collector writes only for a file it had just found (File.Exists / folder listing), with the source path at the start of
# 'detail' (copy_failed adds ' : <message>'). Such a record proves that the file was there although no usable copy exists.
$script:PresenceIssueCodes = @('blocked_by_security_product', 'budget_skip', 'copy_failed', 'copy_path_too_long', 'destination_space_low', 'entry_access_failed', 'file_size_budget', 'missing')
$script:PresencePehRx = [regex]'(?i)^[a-z]:\\[^"<>|*?]{0,400}\\Google\\Chrome\\User Data\\PlatformExperienceHelper\\[0-9a-f]{64}\\platform_experience_helper\.dll(?= : |$)'
$script:PresenceCcRx = [regex]'(?i)^[a-z]:\\[^"<>|*?]{0,400}\\tbs_cache\\Code Cache\\js\\(?:dd65fa4d61079e7e_0|ce2fd3f1007a9fe9_0|1416c638b3830103_0|fd520c7c0f65c2d7_0)(?= : |$)'
$script:CopyCaseRx = [regex]'(?i)\\NIKKE_B0_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}\\evidence_files\\'
$script:CaseFolderRx = '^NIKKE_B0_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}$'
$script:Hex64Rx = '^[0-9a-fA-F]{64}$'
$script:UtcRx = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z$'
$script:AliasRx = '(current|sid_[0-9]{1,3})'
$script:VariantRx = '(nikke_launcher_google|nikke_launcher_hmt|nikke_launcher)'
$script:ReservedNames = @('CON', 'PRN', 'AUX', 'NUL', 'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
    'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9')
# Files the collector deliberately leaves out of the case index (P-B1 F3/F5).
$script:IndexExcluded = @('summary_safe_to_share.json', 'summary_safe_to_share.json.tmp', 'private/case_index_sha256.txt', 'private/case_index_sha256.txt.tmp')
$script:PhaseNames = @('capture_live', 'profile_index', 'registry', 'launcher_logs', 'profile_priority', 'event_logs', 'persistence_metadata', 'other_profiles', 'bulk', 'advanced')
$script:EventChannels = @('System', 'Application', 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell', 'Microsoft-Windows-DNS-Client/Operational', 'Security')
$script:RawExportRx = '^(not_attempted|opted_out|disabled|size_cap|destination_space_low|saved|actual_size_cap|tool_missing|could_not_start|timeout_killed|process_error|no_output|exit_-?[0-9]{1,10})$'
$script:DefaultLimits = @{
    MaxJsonBytes       = [long]128MB
    MaxFileHashBytes   = [long]4GB
    MaxTotalHashBytes  = [long]64GB
    MaxCaseEntries     = 250000
    MaxManifestEntries = 100000
    MaxTempRows        = 5000
    MaxLauncherLogBytes = [long]256MB
    # G4-A1: per copy (= the B4 / B6 module default) and in total over every Code Cache / LevelDB copy read.
    MaxChromiumFileBytes  = [long]64MB
    MaxChromiumTotalBytes = [long]512MB
    # P3-S1: per TransportSecurity copy (= the P3 module default) and the P3 entry limit.
    MaxTransportSecurityBytes   = [long]16MB
    MaxTransportSecurityEntries = 100000
}
# Design v1.3.1 A03: the four reported Loader keys (URL + origin) and the entry names they must produce.
$script:CcLoaderUrl = 'https://insightjs.com/l.js?f='
$script:CcLoaderOrigin = 'https://playerinfinite.com/'
$script:CcLoaderVariants = @('aegis', 'images', 'feedlist', 'vue')
$script:CcA03Names = @('dd65fa4d61079e7e_0', 'ce2fd3f1007a9fe9_0', '1416c638b3830103_0', 'fd520c7c0f65c2d7_0')

# ---------------------------------------------------------------- small helpers
function Get-BProp {
    # Case-sensitive property read (B0 writes exact keys). Returns $null when absent.
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name) -and ($Obj.Keys -ccontains $Name)) { return , $Obj[$Name] }
        return $null
    }
    if (-not ($Obj -is [System.Management.Automation.PSCustomObject])) { return $null }
    $p = $Obj.PSObject.Properties[$Name]
    if (($null -ne $p) -and ($p.Name -ceq $Name)) { return , $p.Value }
    return $null
}

function Test-BProp {
    param($Obj, [string]$Name)
    if ($Obj -is [System.Collections.IDictionary]) { return ($Obj.Contains($Name) -and ($Obj.Keys -ccontains $Name)) }
    if (-not ($Obj -is [System.Management.Automation.PSCustomObject])) { return $false }
    $p = $Obj.PSObject.Properties[$Name]
    return (($null -ne $p) -and ($p.Name -ceq $Name))
}

function Test-BObject { param($V) return ($V -is [System.Management.Automation.PSCustomObject]) }
function Test-BArray { param($V) return ($V -is [System.Array]) }

function Get-BUtc {
    # Returns the string if it is ISO-8601 UTC with 'Z' (the collector writes DateTime.ToString('o') of a UTC value).
    param($V)
    if (($V -is [string]) -and ($V -cmatch $script:UtcRx)) { return $V }
    return $null
}

function Get-BInt {
    param($V)
    if (($V -is [int]) -or ($V -is [long]) -or ($V -is [int16]) -or ($V -is [byte])) { return [long]$V }
    if (($V -is [decimal]) -or ($V -is [double])) { if ([math]::Floor([double]$V) -eq [double]$V) { return [long]$V } }
    return $null
}

function ConvertTo-BKey { param([string]$Rel) return $Rel.Replace('\', '/').ToLowerInvariant() }

function ConvertFrom-B0Json {
    <#
      JSON text -> object, keeping date-like strings as strings and arrays as arrays on both
      Windows PowerShell 5.1 and PowerShell 7.5+.
        - PS 7.5+: -DateKind String -NoEnumerate (without -NoEnumerate PS 7 unwraps a one-element
          root array and turns an empty root array into $null; every B0 private JSON root except
          collector_runtime.json is an array).
        - PS 5.1 : "\/" -> "/" before parsing, so "\/Date(ms)\/" (what PS 5.1 ConvertTo-Json writes for
          a DateTime, e.g. process CreationDate) stays a plain string.
        - PS 6.0-7.4: refused (no -DateKind).
      Throws only fixed codes.
    #>
    param([AllowEmptyString()] [string]$Json)
    if ([string]::IsNullOrWhiteSpace($Json)) { throw 'B0_JSON_EMPTY' }
    $modern = $PSVersionTable.PSVersion.Major -ge 6
    if ($modern) {
        $params = (Get-Command ConvertFrom-Json).Parameters
        if (-not ($params.ContainsKey('DateKind') -and $params.ContainsKey('NoEnumerate'))) { throw 'B0_JSON_POWERSHELL_UNSUPPORTED' }
    }
    try {
        if ($modern) { $o = ConvertFrom-Json -InputObject $Json -DateKind String -NoEnumerate }
        else {
            $neutral = [regex]::Replace($Json, '(?<!\\)((?:\\\\)*)\\/', '$1/')
            $o = ConvertFrom-Json -InputObject $neutral
        }
    }
    catch { throw 'B0_JSON_INVALID' }
    return , $o
}

function Test-BRelPath {
    <# String-only validation of a case-relative path (handoff v0.2 section 3.2 step 3). Returns $null or a fixed code. #>
    param([string]$Rel)
    if ([string]::IsNullOrEmpty($Rel)) { return 'REL_EMPTY' }
    if ($Rel.Length -gt 32767) { return 'REL_TOO_LONG' }
    if (($Rel[0] -eq [char]'\') -or ($Rel[0] -eq [char]'/')) { return 'REL_ROOTED' }
    if ($Rel.IndexOf([char]':') -ge 0) { return 'REL_COLON' }
    foreach ($ch in $Rel.ToCharArray()) { $c = [int]$ch; if (($c -lt 0x20) -or ($c -eq 0x7F)) { return 'REL_CONTROL_CHAR' } }
    if ($Rel.IndexOfAny([char[]]@('*', '?', '"', '<', '>', '|')) -ge 0) { return 'REL_INVALID_CHAR' }
    foreach ($seg in ($Rel -split '[\\/]')) {
        if ($seg.Length -eq 0) { return 'REL_EMPTY_SEGMENT' }
        if (($seg -eq '.') -or ($seg -eq '..')) { return 'REL_DOT_SEGMENT' }
        if ($seg.EndsWith('.') -or $seg.EndsWith(' ')) { return 'REL_TRAILING_DOT_OR_SPACE' }
        $base = $seg
        $dot = $seg.IndexOf([char]'.')
        if ($dot -ge 0) { $base = $seg.Substring(0, $dot) }
        if ($script:ReservedNames -contains $base.TrimEnd(' ').ToUpperInvariant()) { return 'REL_RESERVED_NAME' }
    }
    return $null
}

function Resolve-B0CaseRoot {
    <# Validates the case root without touching anything outside it. Throws fixed codes. #>
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'B0_CASE_PATH_INVALID' }
    if ($Path.StartsWith('\\') -or $Path.StartsWith('//')) { throw 'B0_CASE_PATH_REFUSED' }
    if ($Path -notmatch '^[A-Za-z]:\\') { throw 'B0_CASE_PATH_REFUSED' }
    try { $full = [IO.Path]::GetFullPath($Path) } catch { throw 'B0_CASE_PATH_INVALID' }
    if ($full.StartsWith('\\')) { throw 'B0_CASE_PATH_REFUSED' }
    if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
    if ($full.Length -le 3) { throw 'B0_CASE_PATH_REFUSED' }
    try {
        $drive = [IO.DriveInfo]::new($full.Substring(0, 3))
        if (-not (@([IO.DriveType]::Fixed, [IO.DriveType]::Removable) -contains $drive.DriveType)) { throw 'x' }
    }
    catch { throw 'B0_CASE_PATH_REFUSED' }
    $cur = $full.Substring(0, 3)
    foreach ($part in $full.Substring(3).Split('\')) {
        if ($part.Length -eq 0) { continue }
        $cur = [IO.Path]::Combine($cur, $part)
        if (-not ([IO.Directory]::Exists($cur))) { throw 'B0_CASE_NOT_FOUND' }
        if (([IO.File]::GetAttributes($cur) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'B0_CASE_PATH_REFUSED' }
    }
    return $full
}

# ---------------------------------------------------------------- guarded file access (inside the case only)
function Get-BSafePath {
    param($M, [string]$Rel)
    $code = Test-BRelPath $Rel
    if ($null -ne $code) { return @{ Ok = $false; Code = $code } }
    $root = $M.Root
    try { $full = [IO.Path]::GetFullPath([IO.Path]::Combine($root, $Rel.Replace('/', '\'))) } catch { return @{ Ok = $false; Code = 'PATH_INVALID' } }
    if (-not $full.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Code = 'PATH_ESCAPES_CASE' } }
    $cur = $root
    foreach ($part in $full.Substring($root.Length + 1).Split('\')) {
        $cur = $cur + '\' + $part
        if (-not ([IO.File]::Exists($cur) -or [IO.Directory]::Exists($cur))) { return @{ Ok = $false; Code = 'NOT_FOUND' } }
        if (([IO.File]::GetAttributes($cur) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return @{ Ok = $false; Code = 'REPARSE_POINT' } }
    }
    if (-not [IO.File]::Exists($full)) { return @{ Ok = $false; Code = 'NOT_A_FILE' } }
    return @{ Ok = $true; Full = $full }
}

function Open-BRead {
    param($M, [string]$Full)
    # The only place a file is opened. Read-only, others may read but not write while open.
    if (-not $Full.StartsWith($M.Root + '\', [StringComparison]::OrdinalIgnoreCase)) { $M.Diagnostics.OutsideOpenAttempts++; throw 'B0_INTERNAL_OUTSIDE' }
    [void]$M.Diagnostics.OpenedRel.Add($Full.Substring($M.Root.Length + 1).Replace('\', '/'))
    return [IO.FileStream]::new($Full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read, 131072, [IO.FileOptions]::SequentialScan)
}

function Read-BBytes {
    param($M, [string]$Rel, [long]$Max)
    $p = Get-BSafePath $M $Rel
    if (-not $p.Ok) { return $p }
    $fs = $null
    try {
        $fs = Open-BRead $M $p.Full
        if ($fs.Length -gt $Max) { return @{ Ok = $false; Code = 'TOO_LARGE'; Length = [long]$fs.Length } }
        $buf = New-Object byte[] ([int]$fs.Length)
        $off = 0
        while ($off -lt $buf.Length) { $n = $fs.Read($buf, $off, $buf.Length - $off); if ($n -le 0) { break }; $off += $n }
        if ($off -ne $buf.Length) { return @{ Ok = $false; Code = 'READ_SHORT' } }
        return @{ Ok = $true; Bytes = $buf }
    }
    catch { return @{ Ok = $false; Code = 'READ_ERROR' } }
    finally { if ($null -ne $fs) { $fs.Dispose() } }
}

function Get-BSha256Hex {
    param([byte[]]$Bytes)
    $h = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
}

function Get-BFileHash {
    <# SHA-256 of a case file (lower-case hex), cached by normalized relative path; byte limits apply. #>
    param($M, [string]$Rel)
    $key = ConvertTo-BKey $Rel
    if ($M.HashCache.ContainsKey($key)) { return $M.HashCache[$key] }
    $p = Get-BSafePath $M $Rel
    if (-not $p.Ok) { $r = @{ Ok = $false; Code = $p.Code }; $M.HashCache[$key] = $r; return $r }
    $fs = $null; $h = $null
    try {
        $fs = Open-BRead $M $p.Full
        $len = [long]$fs.Length
        if ($len -gt $M.Limits.MaxFileHashBytes) { $r = @{ Ok = $false; Code = 'TOO_LARGE' } }
        elseif (($M.Diagnostics.HashedBytes + $len) -gt $M.Limits.MaxTotalHashBytes) { $r = @{ Ok = $false; Code = 'TOTAL_HASH_LIMIT' } }
        else {
            $h = [Security.Cryptography.SHA256]::Create()
            $hex = ([BitConverter]::ToString($h.ComputeHash($fs))).Replace('-', '').ToLowerInvariant()
            $M.Diagnostics.HashedBytes += $len
            $r = @{ Ok = $true; Hash = $hex; Length = $len }
        }
    }
    catch { $r = @{ Ok = $false; Code = 'READ_ERROR' } }
    finally { if ($null -ne $h) { $h.Dispose() }; if ($null -ne $fs) { $fs.Dispose() } }
    $M.HashCache[$key] = $r
    return $r
}

function Read-BJson {
    <#
      Reads and parses one case JSON file. When a verified case index lists the file, the parsed
      bytes must hash to the listed value (the same bytes are hashed and parsed).
    #>
    param($M, [string]$Rel)
    $r = Read-BBytes $M $Rel $M.Limits.MaxJsonBytes
    if (-not $r.Ok) { return @{ Ok = $false; Code = $r.Code } }
    $bytes = $r.Bytes
    $key = ConvertTo-BKey $Rel
    if ($M.IndexMap.ContainsKey($key)) {
        $listed = $M.IndexMap[$key]
        if (($listed -cne 'UNREADABLE') -and ($listed -cne (Get-BSha256Hex $bytes))) { return @{ Ok = $false; Code = 'INDEX_HASH_MISMATCH' } }
    }
    $start = 0
    if (($bytes.Length -ge 3) -and ($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) { $start = 3 }
    try { $text = (New-Object Text.UTF8Encoding($false, $true)).GetString($bytes, $start, $bytes.Length - $start) }
    catch { return @{ Ok = $false; Code = 'JSON_ENCODING_INVALID' } }
    try { $o = ConvertFrom-B0Json -Json $text }
    catch {
        $c = [string]$_.Exception.Message
        if (@('B0_JSON_EMPTY', 'B0_JSON_INVALID', 'B0_JSON_POWERSHELL_UNSUPPORTED') -cnotcontains $c) { $c = 'B0_JSON_INVALID' }
        return @{ Ok = $false; Code = $c }
    }
    return @{ Ok = $true; Value = $o }
}

function Get-BCaseFiles {
    <# Enumerates the case tree once (does not descend into reparse points). Relative paths use '/'. #>
    param($M)
    if ($null -ne $M.Private.CaseFiles) { return $M.Private.CaseFiles }
    $files = New-Object 'System.Collections.Generic.List[string]'
    $reparse = 0; $limited = $false; $count = 0
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($M.Root)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $children = [IO.Directory]::GetFileSystemEntries($dir) } catch { $M.Diagnostics.UnreadableDirectories++; continue }
        foreach ($c in $children) {
            $count++
            if ($count -gt $M.Limits.MaxCaseEntries) { $limited = $true; break }
            $a = [IO.File]::GetAttributes($c)
            if (($a -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $reparse++; continue }
            if (($a -band [IO.FileAttributes]::Directory) -ne 0) { $stack.Push($c); continue }
            $files.Add($c.Substring($M.Root.Length + 1).Replace('\', '/'))
        }
        if ($limited) { break }
    }
    $M.Diagnostics.ReparseEntries = $reparse
    $M.Diagnostics.EnumerationLimited = $limited
    $M.Private.CaseFiles = $files
    return $files
}

function Add-BWarning { param($M, [string]$Code) if (-not $M.Warnings.Contains($Code)) { [void]$M.Warnings.Add($Code) } }

# ---------------------------------------------------------------- SUMMARY
function Read-BSummary {
    param($M)
    $s = $M.Summary
    $r = Read-BJson $M 'SUMMARY_SAFE_TO_SHARE.json'
    if (-not $r.Ok) {
        if ($r.Code -ceq 'NOT_FOUND') { $s.Present = $false; Add-BWarning $M 'SUMMARY_MISSING' }
        else { $s.Present = $true; $s.ParseOk = $false; Add-BWarning $M 'SUMMARY_UNREADABLE' }
        return
    }
    $s.Present = $true
    $o = $r.Value
    if (-not (Test-BObject $o)) { $s.ParseOk = $false; Add-BWarning $M 'SUMMARY_UNREADABLE'; return }
    $s.ParseOk = $true
    $ver = Get-BProp $o 'collector_version'
    if (-not ($ver -is [string])) { $s.VersionStatus = 'missing' }
    elseif ($script:KnownCollectorVersions -ccontains $ver) { $s.VersionStatus = 'known'; $s.CollectorVersion = $ver }
    else { $s.VersionStatus = 'unsupported_version'; Add-BWarning $M 'COLLECTOR_VERSION_UNKNOWN' }
    foreach ($b in @('collection_aborted', 'is_admin', 'other_profiles_requested', 'budget_reached', 'budget_truncation_confirmed', 'destination_space_exhausted', 'running_targets_override')) {
        $v = Get-BProp $o $b
        if ($v -is [bool]) { $s.Flags[$b] = $v } else { $s.Flags[$b] = $null }
    }
    foreach ($n in @('issues_count', 'launcher_roots_found', 'launcher_debug_logs_copied', 'launcher_tinyget_files_copied', 'security_product_blocked_files', 'case_index_files', 'failed_files', 'unstable_sources')) {
        $s.Counts[$n] = Get-BInt (Get-BProp $o $n)
    }
    $st = Get-BProp $o 'case_index_status'
    if (@('complete', 'partial', 'failed') -ccontains $st) { $s.CaseIndexStatus = $st } else { $s.CaseIndexStatus = 'invalid' }
    $sha = Get-BProp $o 'case_index_sha256'
    if (($sha -is [string]) -and ($sha -cmatch '^[0-9a-f]{64}$')) { $s.CaseIndexSha = $sha } else { $s.CaseIndexSha = $null }
    $risk = Get-BProp $o 'risk_status'
    if (@('PARTIAL_OR_REVIEW_REQUIRED', 'BEST_EFFORT_COMPLETED_NOT_FORENSIC_IMAGE') -ccontains $risk) { $s.RiskStatus = $risk } else { $s.RiskStatus = 'invalid' }
    $s.CollectionUtc = Get-BUtc (Get-BProp $o 'collection_utc')
    $s.CollectionUtcPresent = ($null -ne (Get-BProp $o 'collection_utc'))   # P3-S1: a value that is not strict UTC is 'invalid', not 'absent'
    $s.EndUtc = Get-BUtc (Get-BProp $o 'end_utc')
    $cov = Get-BProp $o 'coverage'
    if (Test-BObject $cov) {
        foreach ($p in $cov.PSObject.Properties) {
            if (($p.Name -cmatch '^[A-Za-z0-9_:\-]{1,128}$') -and ($p.Value -is [string]) -and ($p.Value -cmatch '^[A-Za-z0-9_]{1,64}$')) { $s.Coverage[$p.Name] = $p.Value }
            else { Add-BWarning $M 'COVERAGE_ENTRY_INVALID' }
        }
    }
    else { Add-BWarning $M 'COVERAGE_MISSING' }
}

# ---------------------------------------------------------------- collection_issues.json
function Get-BIssuePresence {
    <#
      C2b-01: $null, or @{ Kind; Key } when a known issue with its expected scope records a file that EXISTED under a name the checks look for
      (P3-02 PEH 64-hex DLL, P1-02 known Code Cache names, P4-01 / P4-02 Temp names) but could not be preserved. Kind is a closed value
      (peh_dll | code_cache_known_name | temp_name). Key identifies the file inside this process only (never output): the lower-case source path;
      for temp_name the file name, which the finding builder matches with its own patterns. Everything else of 'detail' stays unused.
    #>
    param([string]$Code, [string]$Scope, $Detail)
    if (-not (($Detail -is [string]) -and ($Detail.Length -ge 4) -and ($Detail.Length -le 4096))) { return $null }
    if ($Code -ceq 'temp_metadata_failed') {
        if (($Detail.Length -le 255) -and ($Detail.IndexOfAny([char[]]@('\', '/', ':')) -lt 0)) { return @{ Kind = 'temp_name'; Key = $Detail } }
        return $null
    }
    if ($script:PresenceIssueCodes -cnotcontains $Code) { return $null }
    $info = Get-BCategoryInfo $Scope
    if ($null -eq $info) { return $null }
    if ($info.Kind -ceq 'chrome_artifacts') { $m = $script:PresencePehRx.Match($Detail); if ($m.Success) { return @{ Kind = 'peh_dll'; Key = $m.Value.ToLowerInvariant() } } }
    elseif ($info.Kind -ceq 'code_cache') { $m = $script:PresenceCcRx.Match($Detail); if ($m.Success) { return @{ Kind = 'code_cache_known_name'; Key = $m.Value.ToLowerInvariant() } } }
    return $null
}

function Test-BIssueScope {
    <# P1-1: is $Scope the scope the collector writes for the known code $Code? #>
    param([string]$Code, [string]$Scope)
    if ($script:IssueScopeFixed.ContainsKey($Code)) { return ($Scope -ceq $script:IssueScopeFixed[$Code]) }
    if ($script:IssueScopeCategory -ccontains $Code) { return ($null -ne (Get-BCategoryInfo $Scope)) }
    if ($Code -cmatch '^chrome_(child_reparse|directory_limit|discovery_failed|reparse)$') { return ($Scope -cmatch ('^chrome_artifacts_' + $script:AliasRx + '$')) }
    if ($Code -cmatch '^temp_(directory_failed|hit_limit|location_not_scanned|metadata_failed|scan_limit)$') { return ($Scope -cmatch ('^temp_' + $script:AliasRx + '$')) }
    return $false
}

function Read-BIssues {
    param($M)
    $iss = $M.Issues
    $r = Read-BJson $M 'private/collection_issues.json'
    if (-not $r.Ok) {
        if ($r.Code -ceq 'NOT_FOUND') { $iss.Status = 'missing' } elseif ($r.Code -ceq 'INDEX_HASH_MISMATCH') { $iss.Status = 'integrity_error' } else { $iss.Status = 'parse_error' }
        Add-BWarning $M ('ISSUES_' + $iss.Status.ToUpperInvariant())
        return
    }
    if (-not (Test-BArray $r.Value)) { $iss.Status = 'parse_error'; Add-BWarning $M 'ISSUES_PARSE_ERROR'; return }
    $iss.Status = 'ok'
    $known = $script:KnownIssueCodesByVersion['0.2.1-rc1']
    if ($null -ne $M.Summary.CollectorVersion) { $known = $script:KnownIssueCodesByVersion[$M.Summary.CollectorVersion] }
    foreach ($e in $r.Value) {
        $code = Get-BProp $e 'code'; $scope = Get-BProp $e 'scope'
        # C0-R03: a record whose code or scope is not a well-formed string cannot be attributed to a source,
        # so it is counted (and blocks negative evidence) instead of being dropped silently.
        $bad = $false
        if (-not (Test-BObject $e)) { $bad = $true }
        if (-not (($code -is [string]) -and ($code -cmatch '^[a-z0-9_]{1,64}$'))) { $code = '<invalid>'; $bad = $true }
        if (-not (($scope -is [string]) -and ($scope -cmatch '^[A-Za-z0-9_:\-]{1,128}$'))) { $scope = '<invalid>'; $bad = $true }
        if ($bad) { $iss.InvalidEntries++; Add-BWarning $M 'ISSUE_ENTRY_INVALID' }
        elseif ($known -cnotcontains $code) { $iss.UnknownCodes++; Add-BWarning $M 'ISSUE_CODE_UNRECOGNIZED' }
        elseif (-not (Test-BIssueScope $code $scope)) { $iss.ScopeUnexpected++; Add-BWarning $M 'ISSUE_SCOPE_UNEXPECTED' }
        # 'detail' (absolute paths, exception text) is deliberately not kept. The only values read from it are the
        # profile index of 'profile_unavailable' ('Index <n> : '), the alias of 'profile_bulk_unavailable'
        # ('sid_<i> : ', P1-3) and the presence of a searched file name (C2b-01, Get-BIssuePresence); a detail without
        # that form leaves the value $null (never guessed).
        $profileIndex = $null; $bulkAlias = $null; $presence = $null
        if ((-not $bad) -and ($known -ccontains $code) -and (Test-BIssueScope $code $scope)) { $presence = Get-BIssuePresence $code $scope (Get-BProp $e 'detail') }
        if ($code -ceq 'profile_unavailable') {
            $d = Get-BProp $e 'detail'
            if (($d -is [string]) -and ($d -cmatch '^Index ([0-9]{1,3}) : ')) { $profileIndex = [int]$Matches[1] }
        }
        elseif ($code -ceq 'profile_bulk_unavailable') {
            $d = Get-BProp $e 'detail'
            if (($d -is [string]) -and ($d -cmatch '^(sid_[0-9]{1,3}) : ')) { $bulkAlias = $Matches[1] }
        }
        [void]$iss.Items.Add(@{ Code = $code; Scope = $scope; ProfileIndex = $profileIndex; BulkAlias = $bulkAlias; Presence = $presence })
    }
    $declared = $M.Summary.Counts['issues_count']
    if ($null -ne $declared) { $M.Integrity.IssuesCountConsistent = ([long]$iss.Items.Count -eq $declared) }
    if ($M.Integrity.IssuesCountConsistent -eq $false) { Add-BWarning $M 'ISSUES_COUNT_MISMATCH' }
}

# ---------------------------------------------------------------- case index (P-B1) and root hash
function Test-BCaseIndex {
    param($M, [string]$ExternalRootHash)
    $I = $M.Integrity
    $ext = $null
    if (-not [string]::IsNullOrWhiteSpace($ExternalRootHash)) {
        if ($ExternalRootHash.Trim() -match $script:Hex64Rx) { $ext = $ExternalRootHash.Trim().ToLowerInvariant() } else { Add-BWarning $M 'EXTERNAL_ROOT_HASH_INVALID'; $I.ExternalIndex = 'invalid' }
    }
    # Input 0.2 (P-5): the external comparison is recorded on its own; RootHashStatus below is unchanged.
    # A well-formed external value whose index file cannot be read stays 'not_verifiable' (no comparison was made;
    # G1-1, not 'mismatch'). RootHashStatus may still be 'mismatch' for that file (spec 6.3 then applies).
    if ($null -ne $ext) { $I.ExternalIndex = 'not_verifiable' }
    $declared = $M.Summary.CaseIndexStatus
    $rel = 'private/case_index_sha256.txt'
    $r = Read-BBytes $M $rel $M.Limits.MaxJsonBytes
    if (-not $r.Ok) {
        if ($r.Code -ceq 'NOT_FOUND') {
            if (@('complete', 'partial') -ccontains $declared) { $I.IndexCheck = 'declared_but_absent'; $I.RootHashStatus = 'mismatch'; Add-BWarning $M 'CASE_INDEX_ABSENT' }
            else { $I.IndexCheck = 'not_available'; $I.RootHashStatus = 'unavailable' }
        }
        else { $I.IndexCheck = 'unreadable'; $I.RootHashStatus = 'mismatch'; Add-BWarning $M 'CASE_INDEX_UNREADABLE' }
        if (($declared -ceq 'failed') -and ($r.Code -ceq 'NOT_FOUND') -and ($null -eq $M.Summary.CaseIndexSha)) { $I.I3Consistent = $true }
        return
    }
    if ($declared -ceq 'failed') { $I.I3Consistent = $false; Add-BWarning $M 'CASE_INDEX_I3_VIOLATION' }
    $sha = Get-BSha256Hex $r.Bytes
    if ($null -ne $ext) { if ($sha -ceq $ext) { $I.ExternalIndex = 'match' } else { $I.ExternalIndex = 'mismatch' } }
    if (-not $M.Summary.ParseOk) {
        # Without a readable SUMMARY the index is authenticated only by an external root hash.
        if ($null -eq $ext) { $I.RootHashStatus = 'unavailable'; $I.IndexCheck = 'unauthenticated'; return }
        if ($sha -ceq $ext) { $I.RootHashStatus = 'verified_external' } else { $I.RootHashStatus = 'mismatch'; Add-BWarning $M 'ROOT_HASH_MISMATCH_EXTERNAL' }
    }
    elseif (-not (($null -ne $M.Summary.CaseIndexSha) -and ($sha -ceq $M.Summary.CaseIndexSha))) { $I.RootHashStatus = 'mismatch'; Add-BWarning $M 'ROOT_HASH_MISMATCH_SUMMARY' }
    elseif ($null -ne $ext) {
        if ($sha -ceq $ext) { $I.RootHashStatus = 'verified_external' } else { $I.RootHashStatus = 'mismatch'; Add-BWarning $M 'ROOT_HASH_MISMATCH_EXTERNAL' }
    }
    else { $I.RootHashStatus = 'consistent_internal_only' }

    # Canonical format: header, LF only, "<64 lower hex|UNREADABLE>  <rel>", UTF-8 byte order, final LF.
    $formatOk = $true
    try { $text = (New-Object Text.UTF8Encoding($false, $true)).GetString($r.Bytes) } catch { $text = $null; $formatOk = $false }
    $lines = @()
    if ($formatOk) {
        if ($text.Contains("`r") -or (-not $text.EndsWith("`n"))) { $formatOk = $false }
        $lines = @($text.TrimEnd("`n").Split("`n"))
        if (($lines.Count -lt 1) -or ($lines[0] -cne $script:CaseIndexHeader)) { $formatOk = $false }
    }
    $map = @{}
    $prevKeyBytes = $null
    $unreadableLines = 0
    if ($formatOk) {
        for ($li = 1; $li -lt $lines.Count; $li++) {
            $mm = [regex]::Match($lines[$li], '^([0-9a-f]{64}|UNREADABLE)  (.+)$')
            if (-not $mm.Success) { $formatOk = $false; break }
            $lrel = $mm.Groups[2].Value
            if ($lrel.EndsWith('/')) { $unreadableLines++; continue }   # unreadable directory line ('<dir>/')
            if ($null -ne (Test-BRelPath $lrel)) { $formatOk = $false; break }
            $kb = [Text.Encoding]::UTF8.GetBytes($lrel)
            if ($null -ne $prevKeyBytes) {
                $cmp = [string]::CompareOrdinal([BitConverter]::ToString($prevKeyBytes), [BitConverter]::ToString($kb))
                if ($cmp -ge 0) { $formatOk = $false; break }
            }
            $prevKeyBytes = $kb
            if ($mm.Groups[1].Value -ceq 'UNREADABLE') { $unreadableLines++ }
            $map[(ConvertTo-BKey $lrel)] = $mm.Groups[1].Value
        }
    }
    if (-not $formatOk) { $I.IndexCheck = 'invalid_format'; Add-BWarning $M 'CASE_INDEX_FORMAT_INVALID'; return }
    $I.IndexUnreadableLines = $unreadableLines
    if ($I.RootHashStatus -ceq 'mismatch') { $I.IndexCheck = 'untrusted'; return }
    $M.IndexMap = $map

    # Verify every listed file and look for files that are not listed (I2/I5).
    $mismatch = 0; $missing = 0; $limited = 0
    foreach ($k in @($map.Keys | Sort-Object)) {
        $want = $map[$k]
        if ($want -ceq 'UNREADABLE') { continue }
        $h = Get-BFileHash $M $k
        if (-not $h.Ok) {
            if (@('NOT_FOUND', 'NOT_A_FILE') -ccontains $h.Code) { $missing++ }
            elseif (@('TOO_LARGE', 'TOTAL_HASH_LIMIT') -ccontains $h.Code) { $limited++ }
            else { $mismatch++ }
            continue
        }
        if ($h.Hash -cne $want) { $mismatch++ }
    }
    $unlisted = 0
    foreach ($f in (Get-BCaseFiles $M)) {
        $k = ConvertTo-BKey $f
        if ($script:IndexExcluded -ccontains $k) { continue }
        if (-not $map.ContainsKey($k)) { $unlisted++ }
    }
    $I.IndexMismatch = $mismatch; $I.IndexMissing = $missing; $I.IndexUnlisted = $unlisted; $I.IndexLimited = $limited
    if (($mismatch + $missing + $unlisted) -gt 0) { $I.IndexCheck = 'mismatch'; Add-BWarning $M 'CASE_INDEX_CONTENT_MISMATCH' }
    elseif (($limited -gt 0) -or $M.Diagnostics.EnumerationLimited) { $I.IndexCheck = 'verified_partial_limit' }
    elseif ($unreadableLines -gt 0) { $I.IndexCheck = 'verified_with_unreadable' }
    else { $I.IndexCheck = 'verified' }
}

# ---------------------------------------------------------------- manifest.json (handoff 3.2)
function Test-BSummaryHash {
    <# Input 0.2 (P-6): SHA-256 of the SUMMARY file bytes against a value recorded OUTSIDE the case. #>
    param($M, [string]$ExternalSummaryHash)
    $I = $M.Integrity
    if ([string]::IsNullOrWhiteSpace($ExternalSummaryHash)) { $I.ExternalSummary = 'not_provided'; return }
    if (-not ($ExternalSummaryHash.Trim() -match $script:Hex64Rx)) { $I.ExternalSummary = 'invalid'; Add-BWarning $M 'EXTERNAL_SUMMARY_HASH_INVALID'; return }
    $ext = $ExternalSummaryHash.Trim().ToLowerInvariant()
    $r = Read-BBytes $M 'SUMMARY_SAFE_TO_SHARE.json' $M.Limits.MaxJsonBytes
    if (-not $r.Ok) { $I.ExternalSummary = 'not_verifiable'; return }   # no comparison was made (G1-1)
    if ((Get-BSha256Hex $r.Bytes) -ceq $ext) { $I.ExternalSummary = 'match' }
    else { $I.ExternalSummary = 'mismatch'; Add-BWarning $M 'SUMMARY_HASH_MISMATCH_EXTERNAL' }
}

function Get-BCategoryInfo {
    <# Parses a manifest category and returns the expected relative-path prefix (with '/' separators). #>
    param([string]$Category)
    $m = [regex]::Match($Category, ('^' + $script:AliasRx + '_' + $script:VariantRx + '_(hsts|Local_Storage_leveldb|Code_Cache_js|Cache|full_tbs_cache)$'))
    if ($m.Success) {
        $a = $m.Groups[1].Value; $v = $m.Groups[2].Value; $k = $m.Groups[3].Value
        $base = 'profiles/' + $a + '/' + $v + '/tbs_cache/'
        $kind = @{ hsts = 'hsts'; Local_Storage_leveldb = 'leveldb'; Code_Cache_js = 'code_cache'; Cache = 'http_cache'; full_tbs_cache = 'full_tbs_cache' }[$k]
        $prefix = @{ hsts = $base + 'TransportSecurity'; Local_Storage_leveldb = $base + 'Local Storage/leveldb/'; Code_Cache_js = $base + 'Code Cache/js/'; Cache = $base + 'Cache/'; full_tbs_cache = $base }[$k]
        return @{ Kind = $kind; Alias = $a; Variant = $v; Prefix = $prefix; Exact = ($k -ceq 'hsts') }
    }
    $m = [regex]::Match($Category, ('^chrome_artifacts_' + $script:AliasRx + '$'))
    if ($m.Success) { return @{ Kind = 'chrome_artifacts'; Alias = $m.Groups[1].Value; Variant = $null; Prefix = ('chrome_suspect/' + $m.Groups[1].Value + '/'); Exact = $false } }
    $m = [regex]::Match($Category, ('^temp_content_' + $script:AliasRx + '$'))
    if ($m.Success) { return @{ Kind = 'temp_content'; Alias = $m.Groups[1].Value; Variant = $null; Prefix = ('temp_sensitive/' + $m.Groups[1].Value + '/'); Exact = $false } }
    switch -CaseSensitive ($Category) {
        'launcher_debug'     { return @{ Kind = 'launcher_debug'; Alias = $null; Variant = $null; Prefix = 'launchers/'; Exact = $false } }
        'launcher_tinyget'   { return @{ Kind = 'launcher_tinyget'; Alias = $null; Variant = $null; Prefix = 'launchers/'; Exact = $false } }
        'chrome_remnants'    { return @{ Kind = 'chrome_remnants'; Alias = $null; Variant = $null; Prefix = 'chrome_remnants/'; Exact = $false } }
        'hosts'              { return @{ Kind = 'hosts'; Alias = $null; Variant = $null; Prefix = 'windows_live/hosts'; Exact = $true } }
        'prefetch'           { return @{ Kind = 'prefetch'; Alias = $null; Variant = $null; Prefix = 'windows_advanced/prefetch/'; Exact = $false } }
        'existing_srum_copy' { return @{ Kind = 'srum_copy'; Alias = $null; Variant = $null; Prefix = 'user_supplied/SRUDB.dat'; Exact = $true } }
    }
    return $null
}

function Test-BLayout {
    param($Info, [string]$RelSlash)
    if ($Info.Exact) { return ($RelSlash -ceq $Info.Prefix) }
    if (-not $RelSlash.StartsWith($Info.Prefix, [StringComparison]::Ordinal)) { return $false }
    $rest = $RelSlash.Substring($Info.Prefix.Length)
    if ($rest.Length -eq 0) { return $false }
    switch -CaseSensitive ($Info.Kind) {
        'launcher_debug'   { return ($RelSlash -cmatch '^launchers/launcher_[0-9]{1,2}/intl_service/debug\.log$') }
        'launcher_tinyget' { return ($RelSlash -cmatch '^launchers/launcher_[0-9]{1,2}/log/tinyget/.+') }
        'chrome_artifacts' { return ($rest -cmatch '^[0-9a-fA-F]{64}/(platform_experience_helper\.dll|platform_experience_helper\.dll\.old|old-clsid\.txt)$') }
        'chrome_remnants'  { return ($rest -cmatch ('^' + $script:AliasRx + '/root_[0-9]/.+/(old-clsid\.txt|platform_experience_helper\.dll|platform_experience_helper\.dll\.old)$')) }
    }
    return $true
}

function Read-BManifest {
    param($M)
    $man = $M.Manifest
    $r = Read-BJson $M 'private/manifest.json'
    if (-not $r.Ok) {
        if ($r.Code -ceq 'NOT_FOUND') { $man.Status = 'missing' } elseif ($r.Code -ceq 'INDEX_HASH_MISMATCH') { $man.Status = 'integrity_error' } else { $man.Status = 'parse_error' }
        Add-BWarning $M ('MANIFEST_' + $man.Status.ToUpperInvariant())
        return
    }
    if (-not (Test-BArray $r.Value)) { $man.Status = 'parse_error'; Add-BWarning $M 'MANIFEST_PARSE_ERROR'; return }
    $raw = @($r.Value)
    if ($raw.Count -gt $M.Limits.MaxManifestEntries) { $man.Status = 'limit'; Add-BWarning $M 'MANIFEST_LIMIT'; $raw = @($raw[0..($M.Limits.MaxManifestEntries - 1)]) }
    else { $man.Status = 'ok' }

    $roots = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $seenRel = @{}
    $idx = -1
    foreach ($e in $raw) {
        $idx++
        $entry = @{ Index = $idx; Category = $null; Rel = $null; Leaf = $null; Status = 'PENDING'; Unstable = $false; Info = $null; LauncherN = $null; SourceModifiedUtc = $null; Hash = $null; Hex64Dir = $false }
        [void]$man.Entries.Add($entry)
        [void]$M.Private.ManifestSources.Add($null)
        if (-not (Test-BObject $e)) { $entry.Status = 'ENTRY_NOT_OBJECT'; continue }
        $cat = Get-BProp $e 'category'
        if (-not (($cat -is [string]) -and ($cat -cmatch '^[A-Za-z0-9_]{1,128}$'))) { $entry.Status = 'CATEGORY_INVALID'; continue }
        $entry.Category = $cat
        $src = Get-BProp $e 'source'
        if ($src -is [string]) { $M.Private.ManifestSources[$idx] = $src }
        $entry.Unstable = ((Get-BProp $e 'source_changed_or_unstable') -eq $true)
        $entry.SourceModifiedUtc = Get-BUtc (Get-BProp $e 'source_modified_utc')

        $copy = Get-BProp $e 'copy'
        $cr = Get-BProp $e 'copy_relative'
        $derived = $null
        if ($copy -is [string]) {
            $mm = $script:CopyCaseRx.Match($copy)   # leftmost match (handoff 3.2 step 1)
            if ($mm.Success) {
                $origRoot = $copy.Substring(0, $mm.Index + $mm.Length - '\evidence_files\'.Length)
                [void]$roots.Add($origRoot)
                $derived = $copy.Substring($mm.Index + $mm.Length)
            }
        }
        if (($cr -is [string]) -and ($cr.Length -gt 0)) {
            $rel = $cr
            $man.UsedCopyRelative++
            if ($copy -is [string]) {
                if (($null -eq $derived) -or (-not $derived.Equals($cr, [StringComparison]::OrdinalIgnoreCase))) { $entry.Status = 'COPY_RELATIVE_MISMATCH'; continue }
            }
        }
        elseif ($null -ne $derived) { $rel = $derived; $man.DerivedFromCopy++ }
        else { $entry.Status = 'COPY_UNRESOLVABLE'; continue }

        $code = Test-BRelPath $rel
        if ($null -ne $code) { $entry.Status = $code; continue }
        $relSlash = $rel.Replace('\', '/')
        $entry.Rel = $relSlash
        $entry.Leaf = $relSlash.Substring($relSlash.LastIndexOf('/') + 1)
        $info = Get-BCategoryInfo $cat
        if ($null -eq $info) { $entry.Status = 'CATEGORY_UNKNOWN'; Add-BWarning $M 'MANIFEST_UNKNOWN_CATEGORY'; continue }
        $entry.Info = $info
        if (-not (Test-BLayout $info $relSlash)) { $entry.Status = 'CATEGORY_PATH_MISMATCH'; continue }
        $ln = [regex]::Match($relSlash, '^launchers/launcher_([0-9]{1,2})/')
        if ($ln.Success) { $entry.LauncherN = [int]$ln.Groups[1].Value }
        if ($info.Kind -ceq 'chrome_artifacts') { $entry.Hex64Dir = $true }
        $k = ConvertTo-BKey $relSlash
        if ($seenRel.ContainsKey($k)) { $entry.Status = 'DUPLICATE_REL'; $man.Entries[$seenRel[$k]].Status = 'DUPLICATE_REL'; continue }
        $seenRel[$k] = $idx
    }
    $man.OriginalRootCount = $roots.Count
    if ($roots.Count -gt 1) {
        # Different original case roots in one manifest (handoff L16): the whole manifest is unusable.
        $man.Status = 'error'; Add-BWarning $M 'MANIFEST_ROOT_INCONSISTENT'
        foreach ($en in $man.Entries) { if (($en.Status -ceq 'PENDING') -or ($en.Status -ceq 'DUPLICATE_REL')) { $en.Status = 'ROOT_INCONSISTENT' } }
        return
    }
    if ($roots.Count -eq 1) {
        $orig = @($roots)[0]
        $leaf = $orig.Substring($orig.LastIndexOf('\') + 1)
        $myLeaf = $M.Root.Substring($M.Root.LastIndexOf('\') + 1)
        if (-not $leaf.Equals($myLeaf, [StringComparison]::OrdinalIgnoreCase)) { $man.CaseRenamed = $true; Add-BWarning $M 'CASE_RENAMED' }
    }
    if ($M.Root.Substring($M.Root.LastIndexOf('\') + 1) -notmatch $script:CaseFolderRx) { Add-BWarning $M 'CASE_FOLDER_NAME_NONSTANDARD' }

    foreach ($en in $man.Entries) {
        if ($en.Status -cne 'PENDING') { continue }
        $e = $raw[$en.Index]
        $fileRel = 'evidence_files/' + $en.Rel
        $h = Get-BFileHash $M $fileRel
        if (-not $h.Ok) {
            $en.Status = @{ NOT_FOUND = 'FILE_MISSING'; NOT_A_FILE = 'FILE_MISSING'; REPARSE_POINT = 'REPARSE_POINT'; TOO_LARGE = 'LIMIT_FILE_SIZE'; TOTAL_HASH_LIMIT = 'LIMIT_TOTAL_HASH'; PATH_ESCAPES_CASE = 'PATH_ESCAPES_CASE' }[$h.Code]
            if ($null -eq $en.Status) { $en.Status = 'READ_ERROR' }
            continue
        }
        $c1 = Get-BProp $e 'copy_sha256'; $c2 = Get-BProp $e 'acquisition_stream_sha256'
        if (-not ((($c1 -is [string]) -and ($c1 -match $script:Hex64Rx)) -and (($c2 -is [string]) -and ($c2 -match $script:Hex64Rx)))) { $en.Status = 'HASH_FIELD_INVALID'; continue }
        if (($c1.ToLowerInvariant() -cne $h.Hash) -or ($c2.ToLowerInvariant() -cne $h.Hash)) { $en.Status = 'HASH_MISMATCH'; continue }
        $bytes = Get-BInt (Get-BProp $e 'bytes')
        if (($null -eq $bytes) -or ($bytes -ne $h.Length)) { $en.Status = 'LENGTH_MISMATCH'; continue }
        if ($M.IndexMap.Count -gt 0) {
            $ik = ConvertTo-BKey $fileRel
            if (-not $M.IndexMap.ContainsKey($ik)) { $en.Status = 'INDEX_UNLISTED'; continue }
            if (($M.IndexMap[$ik] -cne 'UNREADABLE') -and ($M.IndexMap[$ik] -cne $h.Hash)) { $en.Status = 'INDEX_HASH_MISMATCH'; continue }
        }
        $en.Hash = $h.Hash
        $en.Status = 'RESOLVED'
    }
}

function Read-BLauncherLogs {
    <#
      P2: analyse every RESOLVED launcher_debug / launcher_tinyget copy. RESOLVED = the file hash (computed separately
      by Get-BFileHash) matched the manifest; SA-11: the bytes actually read here are hashed again and must equal that
      manifest hash, otherwise they are NOT analysed (hash_changed), as for the Chromium / HSTS readers.
      M.LauncherLogs[<launcher n>] = @{ Debug = list; Tinyget = list } of @{ Entry; Status; Analysis }.
      Status: analysed | limit (file larger than MaxLauncherLogBytes) | read_error | hash_changed | parser_error.
      A copy that is not RESOLVED is not read (its coverage comes from the manifest / issues as before).
    #>
    param($M)
    foreach ($en in $M.Manifest.Entries) {
        if (($en.Status -cne 'RESOLVED') -or ($null -eq $en.Info) -or ($null -eq $en.LauncherN)) { continue }
        $kind = $en.Info.Kind
        if (($kind -cne 'launcher_debug') -and ($kind -cne 'launcher_tinyget')) { continue }
        $n = [int]$en.LauncherN
        if (-not $M.LauncherLogs.ContainsKey($n)) { $M.LauncherLogs[$n] = @{ Debug = (New-Object System.Collections.ArrayList); Tinyget = (New-Object System.Collections.ArrayList) } }
        $item = @{ Entry = $en; Status = 'analysed'; Analysis = $null }
        $rb = Read-BBytes $M ('evidence_files/' + $en.Rel) $M.Limits.MaxLauncherLogBytes
        if (-not $rb.Ok) { if ($rb.Code -ceq 'TOO_LARGE') { $item.Status = 'limit' } else { $item.Status = 'read_error' } }
        elseif ((Get-BSha256Hex $rb.Bytes) -cne ([string]$en.Hash).ToLowerInvariant()) { $item.Status = 'hash_changed' }   # SA-11: changed after the manifest check -> not analysed
        else {
            try {
                if ($kind -ceq 'launcher_debug') { $item.Analysis = Get-NikkeDebugLogAnalysis -Bytes $rb.Bytes }
                else { $item.Analysis = Get-NikkeTinygetAnalysis -Bytes $rb.Bytes }
            }
            catch { $item.Status = 'parser_error'; $item.Analysis = $null }
        }
        $rb = $null
        if ($kind -ceq 'launcher_debug') { [void]$M.LauncherLogs[$n].Debug.Add($item) } else { [void]$M.LauncherLogs[$n].Tinyget.Add($item) }
    }
}

function Get-BCodeCacheExpectedKeys {
    <# Design A03 Loader keys for B4. Each name is derived with Get-NikkeCodeCacheEntryName and must equal the A03 name;
       otherwise $null (fail closed: no Code Cache copy is analysed). #>
    $keys = @()
    for ($i = 0; $i -lt $script:CcLoaderVariants.Count; $i++) {
        $url = $script:CcLoaderUrl + $script:CcLoaderVariants[$i]
        $name = Get-NikkeCodeCacheEntryName -Url $url -Origin $script:CcLoaderOrigin
        if ($name -cne $script:CcA03Names[$i]) { return $null }
        $keys += , @{ Url = $url; Origin = $script:CcLoaderOrigin; Name = $name }
    }
    return , $keys
}

function Read-BChromiumStores {
    <#
      G4-A1 (shadow): B4 / B6 analysis of every RESOLVED copy in '<alias>_<variant>_Code_Cache_js' (entry files
      '<16 hex>_0' only) and '<alias>_<variant>_Local_Storage_leveldb' (*.log / *.ldb / *.sst only). Other names
      (Code Cache index files, CURRENT, LOCK, LOG, MANIFEST-*) are counted, never read. The bytes are re-hashed against
      the manifest hash before the analysis and dropped right after it. Only the analysers' fixed-code results are
      kept: M.ChromiumStores.CodeCache / .LevelDb = list of @{ Alias; Variant; FileKind; Status; Result }.
      Status: analysed | not_target_name | limit_file | limit_total | read_error | hash_changed | parser_error |
      expected_keys_invalid. LevelDB origins stay empty until confirmed on real data (Y-03).
      The results are NOT used for Assess input findings or coverage (B0ToAssess shows them in the parser report).
    #>
    param($M)
    $S = $M.ChromiumStores
    $keys = Get-BCodeCacheExpectedKeys
    if ($null -eq $keys) { $S.ExpectedKeys = 'invalid' }
    $perFile = [long]$M.Limits.MaxChromiumFileBytes
    foreach ($en in $M.Manifest.Entries) {
        if (($en.Status -cne 'RESOLVED') -or ($null -eq $en.Info)) { continue }
        $kind = $en.Info.Kind
        if (($kind -cne 'code_cache') -and ($kind -cne 'leveldb')) { continue }
        $item = @{ Alias = $en.Info.Alias; Variant = $en.Info.Variant; FileKind = $null; Status = 'analysed'; Result = $null }
        $leaf = ([string]$en.Leaf).ToLowerInvariant()
        if ($kind -ceq 'code_cache') {
            if ($leaf -cnotmatch '^[0-9a-f]{16}_0$') { $item.Status = 'not_target_name' }
            elseif ($null -eq $keys) { $item.Status = 'expected_keys_invalid' }
        }
        else {
            $lm = [regex]::Match($leaf, '^[0-9]{1,20}\.(log|ldb|sst)$')
            if ($lm.Success) { $item.FileKind = $lm.Groups[1].Value } else { $item.Status = 'not_target_name' }
        }
        if ($item.Status -ceq 'analysed') {
            $rb = Read-BBytes $M ('evidence_files/' + $en.Rel) ([Math]::Min($perFile, ([long]$M.Limits.MaxChromiumTotalBytes - $S.BytesRead)))
            if (-not $rb.Ok) {
                if ($rb.Code -ceq 'TOO_LARGE') {
                    if ($rb.Length -gt $perFile) { $item.Status = 'limit_file' } else { $item.Status = 'limit_total'; $S.TotalLimitReached = $true }
                }
                else { $item.Status = 'read_error' }
            }
            else {
                $S.BytesRead += [long]$rb.Bytes.Length
                if ((Get-BSha256Hex $rb.Bytes) -cne ([string]$en.Hash).ToLowerInvariant()) { $item.Status = 'hash_changed' }
                else {
                    try {
                        if ($kind -ceq 'code_cache') { $item.Result = Get-NikkeCodeCacheAnalysis -Bytes $rb.Bytes -FileName $leaf -ExpectedKeys $keys -Limits @{ MaxFileBytes = $perFile } }
                        else { $item.Result = Get-NikkeLevelDbAnalysis -Bytes $rb.Bytes -FileKind $item.FileKind -ExpectedOrigins @() -Limits @{ MaxFileBytes = $perFile } }
                    }
                    catch { $item.Status = 'parser_error'; $item.Result = $null }
                }
            }
            $rb = $null
        }
        if ($kind -ceq 'code_cache') { [void]$S.CodeCache.Add($item) } else { [void]$S.LevelDb.Add($item) }
    }
}

function Read-BTransportSecurity {
    <#
      P3-S1 (shadow): P3 analysis of every RESOLVED '<alias>_<variant>_hsts' copy (one TransportSecurity file each). The
      bytes are read through Read-BBytes (limit MaxTransportSecurityBytes), re-hashed against the manifest hash, handed
      to Get-NikkeTransportSecurityAnalysis and dropped; only the P3 fixed-code result is kept.
        Now           : analysis clock (parser run time, Unix seconds). P3 only classifies time values against it.
        CollectionUtc : SUMMARY collection_utc = reference time of the HSTS state. Omitted when SUMMARY has no value
                        (P3: unavailable); passed as $null when a value exists but is not strict UTC text (P3: invalid).
                        A duplicated collection_utc key is not detectable here (ConvertFrom-B0Json fails on it or keeps
                        one value), so -CollectionUtcDuplicate is never passed (residual P3S1-R: duplicate detection).
      M.TransportSecurity.Items = list of @{ Alias; Variant; EntryIndex; Status; ErrorCode; Result }.
      Status: analysed | limit_file | read_error | hash_changed | parser_error (ErrorCode: P3_* fixed code only).
      The results are NOT used for Assess input findings or coverage (B0ToAssess shows them in the parser report).
    #>
    param($M)
    $T = $M.TransportSecurity
    $T.AnalysisNow = [double][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    $max = [long]$M.Limits.MaxTransportSecurityBytes
    $tsArgs = @{ Now = $T.AnalysisNow; Limits = @{ MaxFileBytes = $max; MaxEntries = [int]$M.Limits.MaxTransportSecurityEntries } }
    if ($M.Summary.CollectionUtcPresent) { $tsArgs['CollectionUtc'] = $M.Summary.CollectionUtc }
    foreach ($en in $M.Manifest.Entries) {
        if (($en.Status -cne 'RESOLVED') -or ($null -eq $en.Info) -or ($en.Info.Kind -cne 'hsts')) { continue }
        $item = @{ Alias = $en.Info.Alias; Variant = $en.Info.Variant; EntryIndex = $en.Index; Status = 'analysed'; ErrorCode = $null; Result = $null }
        $rb = Read-BBytes $M ('evidence_files/' + $en.Rel) $max
        if (-not $rb.Ok) { if ($rb.Code -ceq 'TOO_LARGE') { $item.Status = 'limit_file' } else { $item.Status = 'read_error' } }
        elseif ((Get-BSha256Hex $rb.Bytes) -cne ([string]$en.Hash).ToLowerInvariant()) { $item.Status = 'hash_changed' }
        else {
            try { $item.Result = Get-NikkeTransportSecurityAnalysis -Bytes $rb.Bytes @tsArgs }
            catch {
                $code = [string]$_.Exception.Message; if ($code -cnotmatch '^P3_[A-Z0-9_]{1,40}$') { $code = 'P3_INTERNAL_ERROR' }
                $item.Status = 'parser_error'; $item.ErrorCode = $code; $item.Result = $null
            }
        }
        $rb = $null
        [void]$T.Items.Add($item)
    }
}

function Find-BUnreferencedFiles {
    param($M)
    $refs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($en in $M.Manifest.Entries) { if ($null -ne $en.Rel) { [void]$refs.Add((ConvertTo-BKey ('evidence_files/' + $en.Rel))) } }
    $orphan = 0; $partial = 0
    foreach ($f in (Get-BCaseFiles $M)) {
        $k = ConvertTo-BKey $f
        if (-not $k.StartsWith('evidence_files/', [StringComparison]::Ordinal)) { continue }
        if ($k -cmatch '\.partial-[0-9a-f]{32}$') { $partial++; continue }
        if (-not $refs.Contains($k)) { $orphan++ }
    }
    $M.Manifest.OrphanFiles = $orphan
    $M.Manifest.PartialFiles = $partial
    if ($orphan -gt 0) { Add-BWarning $M 'UNREFERENCED_EVIDENCE_FILES' }
    if ($partial -gt 0) { Add-BWarning $M 'PARTIAL_COPY_REMNANTS' }
}

# ---------------------------------------------------------------- profiles.json and alias attribution
function Read-BProfiles {
    param($M)
    $P = $M.Profiles
    $r = Read-BJson $M 'private/profiles.json'
    if (-not $r.Ok) {
        if ($r.Code -ceq 'NOT_FOUND') { $P.Status = 'missing' } elseif ($r.Code -ceq 'INDEX_HASH_MISMATCH') { $P.Status = 'integrity_error' } else { $P.Status = 'parse_error' }
        return
    }
    if (-not (Test-BArray $r.Value)) { $P.Status = 'parse_error'; return }
    $P.Status = 'ok'
    $ord = 0
    foreach ($row in $r.Value) {
        $sid = Get-BProp $row 'sid'; $path = Get-BProp $row 'profile_path'; $me = Get-BProp $row 'logged_on_sid'
        if (-not (($sid -is [string]) -and ($sid -cmatch '^S-1-5-21-[0-9]+(-[0-9]+)+$') -and ($me -is [bool]))) { $P.Status = 'parse_error'; $P.Rows.Clear(); $M.Private.ProfileRaw.Clear(); return }
        $ord++
        [void]$P.Rows.Add(@{ Ordinal = $ord; IsCollectorUser = $me })
        [void]$M.Private.ProfileRaw.Add(@{ Sid = $sid; Path = $(if ($path -is [string]) { $path } else { $null }); IsCollectorUser = $me })
    }
}

function Resolve-BAliases {
    <#
      'current' = the profile row with logged_on_sid=true (the collector's own account);
      'sid_N'   = the N-th row with logged_on_sid=false, in profiles.json order (collector main loop).
      Attribution is checked by string prefix only: every manifest 'source' of the alias's profile
      categories must lie under that row's profile_path. Nothing is opened.
    #>
    param($M)
    $aliases = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal)
    foreach ($k in $M.Summary.Coverage.Keys) {
        $mm = [regex]::Match($k, ('^(?:temp_|chrome_artifacts_)' + $script:AliasRx + '$'))
        if ($mm.Success) { [void]$aliases.Add($mm.Groups[1].Value) }
        $mm = [regex]::Match($k, ('^' + $script:AliasRx + '_' + $script:VariantRx + '_'))
        if ($mm.Success) { [void]$aliases.Add($mm.Groups[1].Value) }
    }
    foreach ($en in $M.Manifest.Entries) { if (($null -ne $en.Info) -and ($null -ne $en.Info.Alias)) { [void]$aliases.Add($en.Info.Alias) } }
    foreach ($a in $M.Temp.Keys) { [void]$aliases.Add($a) }
    [void]$aliases.Add('current')

    $raw = $M.Private.ProfileRaw
    $others = @(); $mine = @()
    foreach ($row in $raw) { if ($row.IsCollectorUser) { $mine += , $row } else { $others += , $row } }
    foreach ($a in $aliases) {
        $res = @{ SidOrdinal = $null; Attribution = 'profile_index_unavailable'; Kind = $(if ($a -ceq 'current') { 'current' } else { 'other' }) }
        $M.Aliases[$a] = $res
        if ($M.Profiles.Status -cne 'ok') { continue }
        $row = $null
        if ($a -ceq 'current') { if ($mine.Count -eq 1) { $row = $mine[0] } }
        else {
            $n = [int]$a.Substring(4)
            if (($n -ge 1) -and ($n -le $others.Count)) { $row = $others[$n - 1] }
        }
        if ($null -eq $row) { $res.Attribution = 'no_profile_row'; continue }
        $res.SidOrdinal = [array]::IndexOf(@($raw), $row) + 1
        $checked = 0; $bad = 0
        $prefix = $null
        if (($row.Path -is [string]) -and ($row.Path -match '^[A-Za-z]:\\') -and ($row.Path.IndexOf('%') -lt 0)) { $prefix = $row.Path.TrimEnd('\') + '\' }
        for ($i = 0; $i -lt $M.Manifest.Entries.Count; $i++) {
            $en = $M.Manifest.Entries[$i]
            if (($null -eq $en.Info) -or ($en.Info.Alias -cne $a)) { continue }
            if (@('hsts', 'leveldb', 'code_cache', 'http_cache', 'full_tbs_cache', 'chrome_artifacts') -cnotcontains $en.Info.Kind) { continue }
            $src = $M.Private.ManifestSources[$i]
            if (-not ($src -is [string])) { continue }
            $checked++
            if (($null -eq $prefix) -or (-not $src.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase))) { $bad++ }
        }
        if ($checked -eq 0) { $res.Attribution = 'by_construction' }
        elseif ($bad -eq 0) { $res.Attribution = 'path_prefix_verified' }
        else { $res.Attribution = 'contradicted'; $res.SidOrdinal = $null; Add-BWarning $M 'ALIAS_ATTRIBUTION_CONTRADICTED' }
    }
    $M.Profiles.OtherRowCount = $others.Count
}

# ---------------------------------------------------------------- runtime, temp listings, COM, event logs
function Read-BRuntime {
    param($M)
    $RT = $M.Runtime
    $res = Read-BJson $M 'private/collector_runtime.json'
    if (-not $res.Ok) { if ($res.Code -ceq 'NOT_FOUND') { $RT.Status = 'missing' } else { $RT.Status = 'parse_error' }; return }
    $o = $res.Value
    if (-not ((Test-BObject $o) -and ((Get-BProp $o 'schema') -ceq 'nikke-b0-runtime-v1') -and (Test-BArray (Get-BProp $o 'phases')))) { $RT.Status = 'parse_error'; return }
    $RT.Status = 'ok'
    foreach ($ph in (Get-BProp $o 'phases')) {
        $n = Get-BProp $ph 'name'; $st = Get-BProp $ph 'status'
        if (($script:PhaseNames -ccontains $n) -and (@('completed', 'not_completed') -ccontains $st)) { $RT.Phases[$n] = $st }
    }
}

function Read-BTemp {
    param($M)
    $dir = [IO.Path]::Combine($M.Root, 'private')
    if (-not [IO.Directory]::Exists($dir)) { return }
    if (([IO.File]::GetAttributes($dir) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { Add-BWarning $M 'PRIVATE_REPARSE'; return }
    foreach ($f in [IO.Directory]::GetFiles($dir)) {
        $name = [IO.Path]::GetFileName($f)
        $mm = [regex]::Match($name, ('^temp_' + $script:AliasRx + '\.json$'))
        if (-not $mm.Success) { continue }
        $a = $mm.Groups[1].Value
        $t = @{ Status = 'ok'; Rows = (New-Object System.Collections.ArrayList) }
        $M.Temp[$a] = $t
        $r = Read-BJson $M ('private/' + $name)
        if (-not $r.Ok) { if ($r.Code -ceq 'INDEX_HASH_MISMATCH') { $t.Status = 'integrity_error' } else { $t.Status = 'parse_error' }; continue }
        if (-not (Test-BArray $r.Value)) { $t.Status = 'parse_error'; continue }
        $rows = @($r.Value)
        if ($rows.Count -gt $M.Limits.MaxTempRows) { $t.Status = 'limit'; $rows = @($rows[0..($M.Limits.MaxTempRows - 1)]) }
        foreach ($row in $rows) {
            $n = Get-BProp $row 'name'
            if (-not (($n -is [string]) -and ($n.Length -ge 1) -and ($n.Length -le 255) -and ($n.IndexOfAny([char[]]@('\', '/', ':')) -lt 0))) { $t.Status = 'parse_error'; continue }
            [void]$t.Rows.Add(@{ Name = $n; CreatedUtc = (Get-BUtc (Get-BProp $row 'created_utc')); ModifiedUtc = (Get-BUtc (Get-BProp $row 'modified_utc')) })
        }
    }
}

function Read-BComSnapshot {
    param($M)
    $C = $M.Com
    $r = Read-BJson $M 'private/com_registry.json'
    if (-not $r.Ok) { if ($r.Code -ceq 'NOT_FOUND') { $C.Status = 'missing' } elseif ($r.Code -ceq 'INDEX_HASH_MISMATCH') { $C.Status = 'integrity_error' } else { $C.Status = 'parse_error' }; return }
    if (-not (Test-BArray $r.Value)) { $C.Status = 'parse_error'; return }
    $C.Status = 'ok'
    # K2F-S1: PRIVATE reference to the parsed rows (the array itself, K2F P2-12) for K2F stage 1; dropped before return.
    # K2F reads the rows only when the status stays 'ok'.
    $M.Private.ComRaw = $r.Value
    foreach ($e in $r.Value) {
        $hive = Get-BProp $e 'hive'; $key = Get-BProp $e 'key'; $st = Get-BProp $e 'status'; $ex = Get-BProp $e 'exists'
        if (-not (($hive -is [string]) -and ($key -is [string]) -and (@('read', 'unavailable', 'unknown') -ccontains $st) -and ($ex -is [bool]))) { $C.Status = 'parse_error'; return }
        $alias = $null
        if ($hive -ceq 'CurrentUser') { $alias = 'current' }
        elseif ($hive -ceq 'Users') {
            # HKU\<SID>\...: map the SID to its alias without keeping it.
            $sid = $key.Split('\')[0]
            $others = 0
            foreach ($row in $M.Private.ProfileRaw) {
                if ($row.IsCollectorUser) { if ($row.Sid -ceq $sid) { $alias = 'current' } ; continue }
                $others++
                if ($row.Sid -ceq $sid) { $alias = 'sid_' + $others }
            }
            if ($null -eq $alias) { $alias = '<unmapped>' }
        }
        elseif ($hive -ceq 'LocalMachine') { $alias = '<machine>' }
        else { $C.Status = 'parse_error'; return }
        [void]$C.Entries.Add(@{ Alias = $alias; Status = $st; Exists = $ex })
    }
}

function Read-BEventLogs {
    param($M)
    $E = $M.EventLogs
    $r = Read-BJson $M 'private/event_log_coverage.json'
    if (-not $r.Ok) { if ($r.Code -ceq 'NOT_FOUND') { $E.Status = 'missing' } else { $E.Status = 'parse_error' }; return }
    if (-not (Test-BArray $r.Value)) { $E.Status = 'parse_error'; return }
    $E.Status = 'ok'
    $pos = 0
    foreach ($row in $r.Value) {
        $pos++
        $name = Get-BProp $row 'name'; $exp = Get-BProp $row 'raw_export'
        if (-not (($script:EventChannels -ccontains $name) -and ($exp -is [string]) -and ($exp -cmatch $script:RawExportRx))) { $E.Status = 'parse_error'; return }
        $verified = $null
        if ($exp -ceq 'saved') {
            $want = Get-BProp $row 'export_sha256'
            $h = Get-BFileHash $M ('private/eventlog_' + $pos + '.evtx')
            $verified = ($h.Ok -and ($want -is [string]) -and ($want -match $script:Hex64Rx) -and ($want.ToLowerInvariant() -ceq $h.Hash))
        }
        $en = Get-BProp $row 'enabled'
        [void]$E.Rows.Add(@{ Position = $pos; Channel = $name; Accessible = ((Get-BProp $row 'accessible') -eq $true); Enabled = $(if ($en -is [bool]) { $en } else { $null })
                OldestUtc = (Get-BUtc (Get-BProp $row 'oldest_utc')); NewestUtc = (Get-BUtc (Get-BProp $row 'newest_utc')); RawExport = $exp; ExportVerified = $verified })
    }
}

function Read-BK2FObservation {
    <#
      K2F-S1 (shadow): K2F residual stage 1 joins the COM values, profile prefixes and manifest sources while the raw
      values still exist. The observation holds no SID, path, registry value or 64-hex name (K2F KR22); it is used only
      for the parser report section k2f_residual, never for the Assess input. Any failure becomes a fixed status
      (K2F_* code) and the case read continues; no exception text is kept.
    #>
    param($M)
    $M.K2FObservation = $null
    try {
        $M.K2FObservation = ConvertTo-NikkeK2FObservation -ComStatus $M.Com.Status -ComRows $M.Private.ComRaw -ProfileStatus $M.Profiles.Status `
            -ProfileRows $M.Private.ProfileRaw -Aliases $M.Aliases -ManifestEntries $M.Manifest.Entries -ManifestSources $M.Private.ManifestSources
        $M.K2FObservationStatus = 'ok'
    }
    catch {
        $M.K2FObservation = $null
        $code = [string]$_.Exception.Message
        if ($code -cnotmatch '^K2F_[A-Z0-9_]{1,40}$') { $code = 'K2F_INTERNAL_ERROR' }
        $M.K2FObservationStatus = $code
    }
}

# ---------------------------------------------------------------- public entry point
function Read-NikkeB0Case {
    <#
      .SYNOPSIS Reads a B0 case folder read-only and returns the INTERNAL case model.
      -CaseRoot          absolute local path of the case folder (NIKKE_B0_<utc>_<hex>, may be renamed)
      -ExternalRootHash     case_index_sha256 recorded OUTSIDE the case (console photo, separate message)
      -ExternalSummaryHash  SHA-256 of SUMMARY_SAFE_TO_SHARE.json recorded OUTSIDE the case (input 0.2; how it is
                            obtained is R-2, not decided)
      -Limits               overrides of $script:DefaultLimits (tests use small values)
    #>
    param([Parameter(Mandatory = $true)] [string]$CaseRoot, [string]$ExternalRootHash, [string]$ExternalSummaryHash, [hashtable]$Limits)
    $lim = @{}
    foreach ($k in $script:DefaultLimits.Keys) { $lim[$k] = $script:DefaultLimits[$k] }
    if ($null -ne $Limits) { foreach ($k in $Limits.Keys) { if ($lim.ContainsKey($k)) { $lim[$k] = $Limits[$k] } } }
    $root = Resolve-B0CaseRoot $CaseRoot
    $M = @{
        ParserVersion   = $script:ParserVersion
        ContractVersion = 'unsupported'   # set from SUMMARY collector_version below (P-11)
        Root            = $root
        Limits          = $lim
        Warnings        = (New-Object 'System.Collections.Generic.List[string]')
        Summary         = @{ Present = $false; ParseOk = $false; VersionStatus = 'missing'; CollectorVersion = $null; Flags = @{}; Counts = @{}; CaseIndexStatus = 'invalid'; CaseIndexSha = $null; RiskStatus = 'invalid'; CollectionUtc = $null; CollectionUtcPresent = $false; EndUtc = $null; Coverage = @{} }
        Issues          = @{ Status = 'missing'; Items = (New-Object System.Collections.ArrayList); InvalidEntries = 0; UnknownCodes = 0; ScopeUnexpected = 0 }
        Integrity       = @{ RootHashStatus = 'unavailable'; IndexCheck = 'not_available'; IndexMismatch = 0; IndexMissing = 0; IndexUnlisted = 0; IndexLimited = 0; IndexUnreadableLines = 0; IssuesCountConsistent = $null; I3Consistent = $null; I4Consistent = $null; ExternalIndex = 'not_provided'; ExternalSummary = 'not_provided' }
        IndexMap        = @{}
        Manifest        = @{ Status = 'missing'; Entries = (New-Object System.Collections.ArrayList); UsedCopyRelative = 0; DerivedFromCopy = 0; OriginalRootCount = 0; CaseRenamed = $false; OrphanFiles = 0; PartialFiles = 0 }
        Profiles        = @{ Status = 'missing'; Rows = (New-Object System.Collections.ArrayList); OtherRowCount = 0 }
        Aliases         = @{}
        Runtime         = @{ Status = 'missing'; Phases = @{} }
        Temp            = @{}
        Com             = @{ Status = 'missing'; Entries = (New-Object System.Collections.ArrayList) }
        EventLogs       = @{ Status = 'missing'; Rows = (New-Object System.Collections.ArrayList) }
        LauncherLogs    = @{}
        ChromiumStores  = @{ CodeCache = (New-Object System.Collections.ArrayList); LevelDb = (New-Object System.Collections.ArrayList); ExpectedKeys = 'ok'; BytesRead = [long]0; TotalLimitReached = $false }
        K2FObservation  = $null          # K2F-S1 shadow: anonymised stage-1 observation (no raw value)
        K2FObservationStatus = 'not_run' # ok | not_run | K2F_* fixed code
        TransportSecurity = @{ Items = (New-Object System.Collections.ArrayList); AnalysisNow = $null }   # P3-S1 shadow: P3 results only (no byte)
        HashCache       = @{}
        Diagnostics     = @{ OpenedRel = (New-Object System.Collections.ArrayList); OutsideOpenAttempts = 0; HashedBytes = [long]0; ReparseEntries = 0; EnumerationLimited = $false; UnreadableDirectories = 0 }
        Private         = @{ CaseFiles = $null; ManifestSources = (New-Object System.Collections.ArrayList); ProfileRaw = (New-Object System.Collections.ArrayList); ComRaw = $null }
    }
    try {
        Read-BSummary $M
        if ($null -ne $M.Summary.CollectorVersion) { $M.ContractVersion = $script:ContractVersions[$M.Summary.CollectorVersion] }
        Test-BCaseIndex $M $ExternalRootHash
        Test-BSummaryHash $M $ExternalSummaryHash
        Read-BIssues $M
        if ($M.Summary.CaseIndexStatus -ceq 'partial') {
            $hasReason = $false
            foreach ($it in $M.Issues.Items) { if (@('case_index_partial', 'case_index_unreadable') -ccontains $it.Code) { $hasReason = $true } }
            $M.Integrity.I4Consistent = $hasReason
            if (-not $hasReason) { Add-BWarning $M 'CASE_INDEX_I4_VIOLATION' }
        }
        Read-BManifest $M
        Read-BLauncherLogs $M
        Read-BChromiumStores $M
        Read-BTransportSecurity $M   # P3-S1 shadow
        Find-BUnreferencedFiles $M
        Read-BProfiles $M
        Read-BRuntime $M
        Read-BTemp $M
        Read-BComSnapshot $M
        Read-BEventLogs $M
        Resolve-BAliases $M
        Read-BK2FObservation $M   # K2F-S1 shadow; needs the aliases and the still-present raw values
        if ($M.Diagnostics.ReparseEntries -gt 0) { Add-BWarning $M 'REPARSE_ENTRIES_IN_CASE' }
    }
    finally {
        # Drop every raw value (SIDs, profile paths, manifest sources, COM rows) on every path, also when a reader
        # throws. This removes the references only: the strings stay in managed memory until garbage collection
        # (they are not overwritten).
        $M.Private.ManifestSources.Clear(); $M.Private.ProfileRaw.Clear(); $M.Private.ComRaw = $null; $M.Private.CaseFiles = $null
    }
    $M.HashCache = @{}
    return $M
}

function Get-NikkeCodeCacheEntryName {
    <#
      Chromium generated-code-cache entry name (design v1.3.1 A03): SHA-1 of UTF-8
      '_key' + url + ' \n' + origin, first 8 bytes read as a little-endian uint64, 16 lower-case hex
      digits + '_0'. Pure function.
    #>
    param([Parameter(Mandatory = $true)] [string]$Url, [Parameter(Mandatory = $true)] [string]$Origin)
    $bytes = [Text.Encoding]::UTF8.GetBytes('_key' + $Url + " `n" + $Origin)
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $d = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
    $v = [BitConverter]::ToUInt64($d, 0)
    if (-not [BitConverter]::IsLittleEndian) { throw 'B0_BIG_ENDIAN_UNSUPPORTED' }
    return ($v.ToString('x16') + '_0')
}

function Get-NikkeHstsHostKey {
    <#
      Chromium TransportSecurity host key (design v1.3.1 A09a): lower-case host in DNS wire format
      (length-prefixed labels, final 0x00), SHA-256, Base64. Pure function.
    #>
    param([Parameter(Mandatory = $true)] [string]$HostName)
    $ms = New-Object IO.MemoryStream
    foreach ($label in $HostName.ToLowerInvariant().Split('.')) {
        $b = [Text.Encoding]::ASCII.GetBytes($label)
        if (($b.Length -lt 1) -or ($b.Length -gt 63)) { throw 'B0_HSTS_HOST_INVALID' }
        $ms.WriteByte([byte]$b.Length); $ms.Write($b, 0, $b.Length)
    }
    $ms.WriteByte(0)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToBase64String($sha.ComputeHash($ms.ToArray())) } finally { $sha.Dispose(); $ms.Dispose() }
}

Export-ModuleMember -Function Read-NikkeB0Case, ConvertFrom-B0Json, Test-BRelPath, Get-NikkeCodeCacheEntryName, Get-NikkeHstsHostKey
