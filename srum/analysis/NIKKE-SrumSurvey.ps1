#Requires -Version 5.1
# NIKKE-SrumSurvey.ps1 -- SRUM analysis component, U-5 preparation I-1: read-only STRUCTURE SURVEY of a preserved
# SRUM database (plan docs/plan/SRUM_Implementation_Plan_v0.1.md sec. 10.2 / 10.8; ledger row 15 = CODING ONLY).
# Rules: srum/analysis/CLAUDE.md (N-1) and the root CLAUDE.md. Review items U5-R01 (no arbitrary table / column
# name or value in the shared record), U5-R02 (no reliance on the MSysObjects layout; no unapproved Jet API).
#
# NOT executed anywhere: running it (file I/O, Add-Type, Jet calls) needs a separate owner approval in the ledger.
# Same component as NIKKE-SrumAnalysis.ps1: it is loaded TOGETHER with the parser body's functions (via the AST,
# by the I-2 runner) and reuses the parser's checked helpers (work area, working copy with hash check, header
# decoding, Jet outcome decisions, column decoding, output folder, cleanup). It contains no B2 code.
#
# Contents (three groups, kept apart):
#   A. PURE functions: limits, assumed schema, JET column type names, name decoding, value-format classes, IdType
#      buckets, timestamp spacing statistics, schema comparison, survey status, the shared record.
#   B. FILE I/O: Invoke-SrsSurvey (end to end) and the writer of its two output files.
#   C. ESE READ: read-only P/Invoke (the 15 entry points of N1-R01, nothing else) on the WORKING COPY only.
# There is deliberately NO entry point: running this file stops at the guard below before any function is defined.
#
# What the survey reports (never a data value): table names (catalog, private only), column names / JET types
# (private only; the shared record holds only the fixed assumed columns), row counts, IdType counts, value-format
# class counts, TimeStamp type and spacing / span buckets, limits reached, elapsed time and memory.
# The catalog (MSysObjects) is optional evidence: an unexpected layout or a Jet error there is reported
# (unrecognised / unavailable) and the assumed tables are still probed by name. Unknown structure or any Jet error
# never yields survey_status "surveyed". A database that is not in clean-shutdown state is not attached.

Set-StrictMode -Version 2.0

throw 'NIKKE-SrumSurvey: no entry point in this build (U-5 survey functions only; execution not approved). Nothing was done.'

# ======================================================================================================
# A. PURE functions
# ======================================================================================================

function Get-SrsLimits {
    # Fixed upper bounds of one survey run.
    return [pscustomobject]@{
        MaxIdMapRows = 5000000; MaxUsageRows = 20000000; MaxCatalogRows = 200000; MaxCatalogTables = 4096
        MaxColumns = 512; MaxNameBytes = 256; BlobPrefixBytes = 1024; MaxDistinctTimestamps = 2000000
        MaxManagedBytes = [long]1610612736; MemoryCheckEveryRows = 10000
    }
}

function Get-SrsExpectedSchema {
    # The parser's UNVERIFIED assumptions (same names as Read-SraEseTables; allowed JET types = what
    # ConvertFrom-SraColumnBytes decodes for that use). Only these fixed names may appear in the shared record.
    $int = @(2, 3, 4, 5, 14, 15, 17)
    return [pscustomobject]@{
        IdMap = [pscustomobject]@{ Table = 'SruDbIdMapTable'; Columns = [ordered]@{ IdType = $int; IdIndex = $int; IdBlob = @(9, 11) } }
        Usage = [pscustomobject]@{ Table = '{973F5D5C-1D90-4944-BE8E-24B94231A174}'; Columns = [ordered]@{ TimeStamp = @(8); AppId = $int; UserId = $int; BytesSent = $int; BytesRecvd = $int } }
    }
}

function Get-SrsColtypName($ColType) {
    # JET_coltyp number -> fixed name; anything else 'unknown'.
    $n = @{ 1 = 'bit'; 2 = 'unsigned_byte'; 3 = 'short'; 4 = 'long'; 5 = 'currency'; 6 = 'ieee_single'; 7 = 'ieee_double'; 8 = 'datetime'
        9 = 'binary'; 10 = 'text'; 11 = 'long_binary'; 12 = 'long_text'; 14 = 'unsigned_long'; 15 = 'long_long'; 16 = 'guid'; 17 = 'unsigned_short' }
    if (-not (Test-SraIntLike $ColType)) { return 'unknown' }
    $k = [int]$ColType
    if ($n.ContainsKey($k)) { return $n[$k] }
    return 'unknown'
}

function ConvertFrom-SrsNameBytes($Bytes, [int]$MaxBytes) {
    # ESE object / column name bytes -> {Name; Encoding}. Encoding: utf16 | ascii | empty | too_long | undecodable.
    # Only printable ASCII is accepted (optionally NUL-terminated); anything else gives no name.
    if (-not ($Bytes -is [byte[]]) -or ($Bytes.Length -eq 0)) { return [pscustomobject]@{ Name = $null; Encoding = 'empty' } }
    if ($Bytes.Length -gt $MaxBytes) { return [pscustomobject]@{ Name = $null; Encoding = 'too_long' } }
    if (($Bytes.Length % 2) -eq 0) {
        $u = $true; $end = $false; $s = ''
        for ($i = 0; $i -lt $Bytes.Length; $i += 2) {
            $lo = [int]$Bytes[$i]; $hi = [int]$Bytes[$i + 1]
            if ($end) { if (($lo -ne 0) -or ($hi -ne 0)) { $u = $false; break }; continue }
            if (($lo -eq 0) -and ($hi -eq 0)) { $end = $true; continue }
            if (($hi -ne 0) -or ($lo -lt 32) -or ($lo -gt 126)) { $u = $false; break }
            $s += [string][char]$lo
        }
        if ($u -and ($s.Length -gt 0)) { return [pscustomobject]@{ Name = $s; Encoding = 'utf16' } }
    }
    $s = ''; $end = $false
    foreach ($b in $Bytes) {
        $v = [int]$b
        if ($end) { if ($v -ne 0) { return [pscustomobject]@{ Name = $null; Encoding = 'undecodable' } }; continue }
        if ($v -eq 0) { $end = $true; continue }
        if (($v -lt 32) -or ($v -gt 126)) { return [pscustomobject]@{ Name = $null; Encoding = 'undecodable' } }
        $s += [string][char]$v
    }
    if ($s.Length -eq 0) { return [pscustomobject]@{ Name = $null; Encoding = 'empty' } }
    return [pscustomobject]@{ Name = $s; Encoding = 'ascii' }
}

function Get-SrsBlobClasses { return @('null', 'empty', 'sid', 'utf16_device_path', 'utf16_drive_path', 'utf16_unc_like', 'utf16_other_text', 'other_binary') }
function Get-SrsIdTypeBuckets { return @('t0', 't1', 't2', 't3', 'other', 'invalid') }

function Get-SrsBlobClass($Bytes) {
    # IdBlob bytes (or a prefix of them) -> one fixed format class. The value itself is never returned.
    if ($null -eq $Bytes) { return 'null' }
    if (-not ($Bytes -is [byte[]])) { return 'other_binary' }
    if ($Bytes.Length -eq 0) { return 'empty' }
    if ($null -ne (ConvertFrom-SraSidBytes $Bytes)) { return 'sid' }
    if (($Bytes.Length % 2) -eq 0) {
        $t = [Text.Encoding]::Unicode.GetString($Bytes).TrimEnd([char]0)
        if (($t.Length -gt 0) -and ($t -cnotmatch '[\x00-\x1F�]')) {
            if ($t.StartsWith('\Device\', [StringComparison]::OrdinalIgnoreCase)) { return 'utf16_device_path' }
            if ($t -cmatch '^[A-Za-z]:\\') { return 'utf16_drive_path' }
            if ($t.StartsWith('\\', [StringComparison]::Ordinal)) { return 'utf16_unc_like' }
            return 'utf16_other_text'
        }
    }
    return 'other_binary'
}

function Get-SrsIdTypeBucket($Value) {
    # IdType value -> t0..t3 / other / invalid (the number itself beyond 0..3 stays private).
    if (-not (Test-SraIntLike $Value)) { return 'invalid' }
    $v = [long]$Value
    if (($v -ge 0) -and ($v -le 3)) { return ('t' + [string]$v) }
    return 'other'
}

function Get-SrsTimeStats($Ticks) {
    # Distinct UTC timestamps (ticks, any order) -> spacing of consecutive distinct timestamps in fixed buckets,
    # span bucket and the count on a full hour. No timestamp value is returned.
    $arr = [long[]]@($Ticks)
    [Array]::Sort($arr)
    $m = [long]600000000
    $gaps = [ordered]@{ le_5m = 0; le_30m = 0; le_65m = 0; le_125m = 0; le_24h = 0; gt_24h = 0 }
    for ($i = 1; $i -lt $arr.Length; $i++) {
        $g = $arr[$i] - $arr[$i - 1]
        if ($g -le (5 * $m)) { $gaps['le_5m'] += 1 } elseif ($g -le (30 * $m)) { $gaps['le_30m'] += 1 } elseif ($g -le (65 * $m)) { $gaps['le_65m'] += 1 }
        elseif ($g -le (125 * $m)) { $gaps['le_125m'] += 1 } elseif ($g -le (1440 * $m)) { $gaps['le_24h'] += 1 } else { $gaps['gt_24h'] += 1 }
    }
    $span = 'none'
    if ($arr.Length -ge 2) {
        $d = ($arr[$arr.Length - 1] - $arr[0]) / [double](1440 * $m)
        if ($d -lt 1) { $span = 'lt_1d' } elseif ($d -lt 7) { $span = 'lt_7d' } elseif ($d -lt 30) { $span = 'lt_30d' } elseif ($d -lt 60) { $span = 'lt_60d' } elseif ($d -lt 90) { $span = 'lt_90d' } else { $span = 'ge_90d' }
    }
    $onHour = @($arr | Where-Object { ($_ % (60 * $m)) -eq 0 }).Count
    return [pscustomobject]@{ DistinctCount = $arr.Length; Gaps = [pscustomobject]$gaps; Span = $span; OnTheHourCount = $onHour }
}

function Test-SrsSchema($Columns, $Expected) {
    # Columns: {Name ($null if undecodable); ColType}. Expected: ordered assumed name -> allowed JET types.
    # Names compare case-insensitively (ESE). -> {Columns (per assumed name: present / type / type_as_assumed);
    # ColumnCount; UnexpectedCount; UndecodableCount; DuplicateCount; Matches}.
    $known = @{}; $undec = 0; $dup = 0; $all = @($Columns)
    foreach ($c in $all) {
        $n = Get-SraProp $c 'Name'
        if ($null -eq $n) { $undec++; continue }
        $k = ([string]$n).ToLowerInvariant()
        if ($known.ContainsKey($k)) { $dup++; continue }
        $known[$k] = Get-SraProp $c 'ColType'
    }
    $res = [ordered]@{}; $ok = (($undec -eq 0) -and ($dup -eq 0)); $exp = @{}
    foreach ($name in @($Expected.Keys)) {
        $k = ([string]$name).ToLowerInvariant(); $exp[$k] = $true
        if ($known.ContainsKey($k)) {
            $ct = $known[$k]
            $typeOk = (Test-SraIntLike $ct) -and (@($Expected[$name]) -contains [int]$ct)
            $res[$name] = [pscustomobject]@{ present = $true; type = (Get-SrsColtypName $ct); type_as_assumed = [bool]$typeOk }
            if (-not $typeOk) { $ok = $false }
        } else {
            $res[$name] = [pscustomobject]@{ present = $false; type = 'absent'; type_as_assumed = $false }
            $ok = $false
        }
    }
    $unexpected = @($known.Keys | Where-Object { -not $exp.ContainsKey($_) }).Count
    return [pscustomobject]@{ Columns = $res; ColumnCount = $all.Count; UnexpectedCount = $unexpected; UndecodableCount = $undec; DuplicateCount = $dup; Matches = [bool]$ok }
}

function Get-SrsSurveyStatus($Facts) {
    # Facts: EnvironmentSupported, EseState, DatabaseOpened, CatalogStatus, IdMapStatus, UsageStatus, IdMapMatches,
    # UsageMatches, LimitReached. "surveyed" only when everything was read and matched the assumptions.
    if (-not [bool](Get-SraProp $Facts 'EnvironmentSupported')) { return 'unsupported_environment' }
    if ((Get-SraProp $Facts 'EseState') -cne 'clean') { return 'not_clean' }
    if (-not [bool](Get-SraProp $Facts 'DatabaseOpened')) { return 'failed' }
    $tables = @((Get-SraProp $Facts 'IdMapStatus'), (Get-SraProp $Facts 'UsageStatus'))
    $cat = Get-SraProp $Facts 'CatalogStatus'
    if ([bool](Get-SraProp $Facts 'LimitReached') -or (@($tables | Where-Object { @('read_failed', 'column_list_failed', 'limit_reached') -ccontains $_ }).Count -gt 0) -or (@('unavailable', 'limit_reached') -ccontains $cat)) { return 'partial' }
    if ((@($tables | Where-Object { $_ -cne 'surveyed' }).Count -gt 0) -or ($cat -cne 'listed') -or -not ([bool](Get-SraProp $Facts 'IdMapMatches') -and [bool](Get-SraProp $Facts 'UsageMatches'))) { return 'structure_mismatch' }
    return 'surveyed'
}

function Select-SrsEnum($Value, [string[]]$Allowed) {
    # Value only if it is one of the fixed strings; otherwise 'unknown'.
    if (($Value -is [string]) -and ($Allowed -ccontains $Value)) { return $Value }
    return 'unknown'
}

function ConvertTo-SrsCount($Value) {
    # Non-negative integer count, or $null (not available). Never a string.
    if ((Test-SraIntLike $Value) -and ([long]$Value -ge 0)) { return [long]$Value }
    return $null
}

function ConvertTo-SrsSharedColumns($Schema, [string[]]$Names) {
    # Shared column block over the FIXED assumed names only (never over names found in the database).
    $out = [ordered]@{}
    $types = @('absent', 'unknown', 'bit', 'unsigned_byte', 'short', 'long', 'currency', 'ieee_single', 'ieee_double', 'datetime', 'binary', 'text', 'long_binary', 'long_text', 'unsigned_long', 'long_long', 'guid', 'unsigned_short')
    $cols = Get-SraProp $Schema 'Columns'
    foreach ($n in $Names) {
        $c = $null
        if (($null -ne $cols) -and ($cols -is [System.Collections.IDictionary]) -and $cols.Contains($n)) { $c = $cols[$n] }
        if ($null -eq $c) { $out[$n] = [ordered]@{ present = $false; type = 'absent'; type_as_assumed = $false }; continue }
        $out[$n] = [ordered]@{ present = ((Get-SraProp $c 'present') -eq $true); type = (Select-SrsEnum (Get-SraProp $c 'type') $types); type_as_assumed = ((Get-SraProp $c 'type_as_assumed') -eq $true) }
    }
    return $out
}

function ConvertTo-SrsTri($Value) {
    # $true / $false, or $null (not determined). Never a string.
    if ($Value -is [bool]) { return $Value }
    return $null
}

function Get-SrsSchemaCount($Schema, [string]$Name) {
    # A count from a Test-SrsSchema result, or $null when the schema was not read.
    if ($null -eq $Schema) { return $null }
    return (ConvertTo-SrsCount (Get-SraProp $Schema $Name))
}

function New-SrsSharedRecord($Survey) {
    # Shared survey record (U5-R01): ONLY fixed keys, counts, enumerated values and booleans. Every string comes
    # from a fixed list in this function; table / column names found in the database, IdType numbers beyond 0..3,
    # paths, SIDs and timestamps never appear.
    $statuses = @('surveyed', 'structure_mismatch', 'partial', 'failed', 'not_clean', 'unsupported_environment')
    $tableStatuses = @('surveyed', 'table_missing', 'column_list_failed', 'read_failed', 'limit_reached', 'not_read')
    $catStatuses = @('listed', 'unavailable', 'unrecognised', 'limit_reached', 'not_read')
    $page = 'unknown'; $ps = Get-SraProp $Survey 'PageSize'
    if ((Test-SraIntLike $ps) -and (@(2048, 4096, 8192, 16384, 32768) -contains [int]$ps)) { $page = [string][int]$ps }
    $cat = Get-SraProp $Survey 'Catalog'; $idm = Get-SraProp $Survey 'IdMap'; $use = Get-SraProp $Survey 'Usage'
    $idt = [ordered]@{}; $cls = [ordered]@{}
    $idtIn = Get-SraProp $idm 'IdTypeCounts'; $clsIn = Get-SraProp $idm 'ClassCounts'
    foreach ($b in (Get-SrsIdTypeBuckets)) {
        $v = $null; if (($idtIn -is [System.Collections.IDictionary]) -and $idtIn.Contains($b)) { $v = $idtIn[$b] }
        $idt[$b] = ConvertTo-SrsCount $(if ($null -eq $v) { 0 } else { $v })
        $row = [ordered]@{}; $inner = $null
        if (($clsIn -is [System.Collections.IDictionary]) -and $clsIn.Contains($b)) { $inner = $clsIn[$b] }
        foreach ($c in (Get-SrsBlobClasses)) {
            $w = 0; if (($inner -is [System.Collections.IDictionary]) -and $inner.Contains($c)) { $w = $inner[$c] }
            $row[$c] = ConvertTo-SrsCount $w
        }
        $cls[$b] = $row
    }
    $time = Get-SraProp $use 'Time'; $gapsIn = $null; if ($null -ne $time) { $gapsIn = Get-SraProp $time 'Gaps' }
    $gaps = [ordered]@{}
    foreach ($g in @('le_5m', 'le_30m', 'le_65m', 'le_125m', 'le_24h', 'gt_24h')) { $gaps[$g] = $(if ($null -eq $gapsIn) { $null } else { ConvertTo-SrsCount (Get-SraProp $gapsIn $g) }) }
    $idmSchema = Get-SraProp $idm 'Schema'; $useSchema = Get-SraProp $use 'Schema'
    return [ordered]@{
        record_version = 'nikke_srum_survey_shared_v0'
        contains_values = $false
        survey_status = (Select-SrsEnum (Get-SraProp $Survey 'Status') $statuses)
        ese_state = (Select-SrsEnum (Get-SraProp $Survey 'EseState') @('clean', 'dirty', 'unknown', 'unreadable_header'))
        page_size = $page
        preserved_set_complete = ((Get-SraProp $Survey 'SetComplete') -eq $true)
        environment_supported = ((Get-SraProp $Survey 'EnvironmentSupported') -eq $true)
        limit_reached = ((Get-SraProp $Survey 'LimitReached') -eq $true)
        catalog = [ordered]@{
            status = (Select-SrsEnum (Get-SraProp $cat 'Status') $catStatuses)
            table_count = (ConvertTo-SrsCount (Get-SraProp $cat 'TableCount'))
            undecodable_name_count = (ConvertTo-SrsCount (Get-SraProp $cat 'Undecodable'))
            lists_assumed_idmap_table = (ConvertTo-SrsTri (Get-SraProp $cat 'ListsIdMap'))
            lists_assumed_usage_table = (ConvertTo-SrsTri (Get-SraProp $cat 'ListsUsage'))
        }
        idmap = [ordered]@{
            status = (Select-SrsEnum (Get-SraProp $idm 'Status') $tableStatuses)
            row_count = (ConvertTo-SrsCount (Get-SraProp $idm 'RowCount'))
            column_count = (Get-SrsSchemaCount $idmSchema 'ColumnCount'); unexpected_column_count = (Get-SrsSchemaCount $idmSchema 'UnexpectedCount')
            undecodable_column_name_count = (Get-SrsSchemaCount $idmSchema 'UndecodableCount'); duplicate_column_name_count = (Get-SrsSchemaCount $idmSchema 'DuplicateCount')
            columns_as_assumed = ($null -ne $idmSchema) -and ((Get-SraProp $idmSchema 'Matches') -eq $true)
            columns = (ConvertTo-SrsSharedColumns $idmSchema @('IdType', 'IdIndex', 'IdBlob'))
            idtype_counts = $idt
            blob_class_counts = $cls
            blob_prefix_truncated_count = (ConvertTo-SrsCount (Get-SraProp $idm 'TruncatedCount'))
        }
        usage = [ordered]@{
            status = (Select-SrsEnum (Get-SraProp $use 'Status') $tableStatuses)
            row_count = (ConvertTo-SrsCount (Get-SraProp $use 'RowCount'))
            column_count = (Get-SrsSchemaCount $useSchema 'ColumnCount'); unexpected_column_count = (Get-SrsSchemaCount $useSchema 'UnexpectedCount')
            undecodable_column_name_count = (Get-SrsSchemaCount $useSchema 'UndecodableCount'); duplicate_column_name_count = (Get-SrsSchemaCount $useSchema 'DuplicateCount')
            columns_as_assumed = ($null -ne $useSchema) -and ((Get-SraProp $useSchema 'Matches') -eq $true)
            columns = (ConvertTo-SrsSharedColumns $useSchema @('TimeStamp', 'AppId', 'UserId', 'BytesSent', 'BytesRecvd'))
            timestamp_unparsed_count = (ConvertTo-SrsCount (Get-SraProp $use 'TimestampUnparsed'))
            distinct_timestamp_count = $(if ($null -eq $time) { $null } else { ConvertTo-SrsCount (Get-SraProp $time 'DistinctCount') })
            timestamp_gap_counts = $gaps
            timestamp_span = $(if ($null -eq $time) { 'none' } else { Select-SrsEnum (Get-SraProp $time 'Span') @('none', 'lt_1d', 'lt_7d', 'lt_30d', 'lt_60d', 'lt_90d', 'ge_90d') })
            timestamp_on_the_hour_count = $(if ($null -eq $time) { $null } else { ConvertTo-SrsCount (Get-SraProp $time 'OnTheHourCount') })
        }
        elapsed_seconds = (ConvertTo-SrsCount (Get-SraProp $Survey 'ElapsedSeconds'))
        peak_managed_memory_mb = (ConvertTo-SrsCount (Get-SraProp $Survey 'PeakManagedMb'))
        peak_working_set_mb = (ConvertTo-SrsCount (Get-SraProp $Survey 'PeakWorkingSetMb'))
    }
}

# ======================================================================================================
# B. FILE I/O. NOT executed anywhere (ledger row 15 approves coding only). Uses the parser body's checked I/O
# helpers; creates nothing itself except through them, and writes only its two fixed output files.
# ======================================================================================================

function Write-SrsOutputFile([string]$OutputFolder, [string]$Name, [byte[]]$Bytes) {
    # One survey output file with CreateNew (through New-SraFileExclusive); only the two fixed names.
    if (@('srum_survey_private.json', 'srum_survey_shared.json') -cnotcontains $Name) { throw 'SRS_NAME_NOT_ALLOWED' }
    $fs = New-SraFileExclusive $OutputFolder $Name
    try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
}

function Invoke-SrsSurvey($Request) {
    # Request: CaseFolder, OutputFolder (new; not inside the case, <case>_srum or the work area). Order: refuse
    # elevation -> check paths -> independent preserved-set facts (read-only) -> require exactly one hash-list entry
    # for SRUDB.dat -> work area -> working copy (hash checked) -> header -> ESE survey (clean only) -> private and
    # shared records -> cleanup. Returns fixed codes only (no path).
    $area = $null; $cleanup = 'NOT_NEEDED'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        try { $admin = ([System.Security.Principal.WindowsPrincipal]::new($me)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $me.Dispose() }
        if ($admin) { return [pscustomobject]@{ Code = 'SRS_ELEVATED_REFUSED'; Cleanup = $cleanup } }
        $case = Test-SraLocalPath (Get-SraProp $Request 'CaseFolder')
        if (-not $case.Ok) { return [pscustomobject]@{ Code = 'SRS_CASE_PATH'; Cleanup = $cleanup } }
        $srum = $case.Value + '_srum'
        if ((-not (Test-SraLocalFixedNtfs $case.Value)) -or (-not (Test-SraPlainDirectoryChain $case.Value)) -or (-not (Test-SraPlainDirectoryChain $srum))) {
            return [pscustomobject]@{ Code = 'SRS_SOURCE_NOT_LOCAL_FIXED_NTFS'; Cleanup = $cleanup }
        }
        $facts = Get-SraPreservedSetFacts $srum $case.Value
        $set = Test-SraPreservedSet $facts
        $idx = @(@((ConvertFrom-SraIndexText $facts.IndexText).Value) | Where-Object { ($null -ne $_) -and ($_.RelPath -ceq 'srum_files/SRUDB.dat') })
        if ((-not $set.SrudbPresent) -or ($idx.Count -ne 1)) { return [pscustomobject]@{ Code = 'SRS_NO_INDEXED_DATABASE'; Cleanup = $cleanup } }
        $area = New-SraWorkArea
        $cleanup = 'PENDING'
        $out = New-SraOutputFolder (Get-SraProp $Request 'OutputFolder') @($case.Value, $srum, $area.Path)
        $db = Copy-SraWorkingCopy $srum $area 'SRUDB.dat' $idx[0].Sha256
        $hdr = ConvertFrom-SraEseHeader (Read-SraHeaderBytes $db)
        $notRead = [pscustomobject]@{ Status = 'not_read' }
        $ese = [pscustomobject]@{ EnvironmentSupported = $true; DatabaseOpened = $false; Catalog = $notRead; IdMap = $notRead; Usage = $notRead; LimitReached = $false; PeakManagedBytes = [long]0; Diagnostics = @() }
        if ($hdr.EseState -ceq 'clean') { $ese = Read-SrsEseSurvey $db $area $hdr.PageSize }
        $status = Get-SrsSurveyStatus ([pscustomobject]@{
                EnvironmentSupported = $ese.EnvironmentSupported; EseState = $hdr.EseState; DatabaseOpened = $ese.DatabaseOpened; LimitReached = $ese.LimitReached
                CatalogStatus = (Get-SraProp $ese.Catalog 'Status'); IdMapStatus = (Get-SraProp $ese.IdMap 'Status'); UsageStatus = (Get-SraProp $ese.Usage 'Status')
                IdMapMatches = (($null -ne (Get-SraProp $ese.IdMap 'Schema')) -and $ese.IdMap.Schema.Matches); UsageMatches = (($null -ne (Get-SraProp $ese.Usage 'Schema')) -and $ese.Usage.Schema.Matches)
            })
        $sw.Stop()
        $proc = [System.Diagnostics.Process]::GetCurrentProcess()
        try { $peakWs = [long]($proc.PeakWorkingSet64 / 1048576) } finally { $proc.Dispose() }
        $survey = [pscustomobject]@{
            Status = $status; EseState = $hdr.EseState; PageSize = $hdr.PageSize; SetComplete = [bool]$set.Complete; EnvironmentSupported = $ese.EnvironmentSupported
            LimitReached = $ese.LimitReached; Catalog = $ese.Catalog; IdMap = $ese.IdMap; Usage = $ese.Usage
            ElapsedSeconds = [long]$sw.Elapsed.TotalSeconds; PeakManagedMb = [long]($ese.PeakManagedBytes / 1048576); PeakWorkingSetMb = $peakWs
        }
        $plain = [System.Text.UTF8Encoding]::new($false)
        # Private record (VM only, never shared): raw table / column names, JET types, full IdType counts, Jet stage
        # names and numeric codes. Still no data value (no path, SID or timestamp).
        $private = [pscustomobject]@{ record_version = 'nikke_srum_survey_private_v0'; survey = $survey; jet = @($ese.Diagnostics) }
        Write-SrsOutputFile $out 'srum_survey_private.json' $plain.GetBytes((ConvertTo-Json -InputObject $private -Depth 8))
        Write-SrsOutputFile $out 'srum_survey_shared.json' $plain.GetBytes((ConvertTo-Json -InputObject (New-SrsSharedRecord $survey) -Depth 6))
        $cleanup = Remove-SraWorkArea $area
        return [pscustomobject]@{ Code = 'OK'; SurveyStatus = $status; Cleanup = $cleanup }
    } catch {
        if (($null -ne $area) -and ($cleanup -ceq 'PENDING')) { $cleanup = Remove-SraWorkArea $area }
        return [pscustomobject]@{ Code = 'SRS_ERROR'; Cleanup = $cleanup }
    }
}

# ======================================================================================================
# C. ESE READ. NOT executed anywhere (ledger row 15 approves coding only). Read-only P/Invoke of esent.dll, the 15
# entry points of N1-R01 and no other; JetGetTableColumnInfoW is declared twice (JET_COLUMNDEF and the
# JET_ColInfoList form returning a temporary table that is read with JetMove / JetRetrieveColumn and closed with
# JetCloseTable). Recovery=Off and every ESE path inside the work area BEFORE JetInit; database attached and opened
# read-only; tables opened read-only; only a database inside the work area (the working copy) is opened.
# ======================================================================================================

function Initialize-SrsEseInterop {
    # Defines the read-only survey P/Invoke class once. Refused by CLM / policy -> $false (unsupported_environment).
    if ($null -ne ('NikkeSrs.EseSurvey' -as [type])) { return $true }
    $src = @'
using System;
using System.Runtime.InteropServices;
namespace NikkeSrs {
  [StructLayout(LayoutKind.Sequential)]
  public struct JET_COLUMNDEF { public uint cbStruct; public uint columnid; public uint coltyp; public ushort wCountry; public ushort langid; public ushort cp; public ushort wCollate; public uint cbMax; public uint grbit; }
  [StructLayout(LayoutKind.Sequential)]
  public struct JET_COLUMNLIST { public uint cbStruct; public IntPtr tableid; public uint cRecord; public uint columnidPresentationOrder; public uint columnidcolumnname; public uint columnidcolumnid; public uint columnidcoltyp; public uint columnidCountry; public uint columnidLangid; public uint columnidCp; public uint columnidCollate; public uint columnidcbMax; public uint columnidgrbit; public uint columnidDefault; public uint columnidBaseTableName; public uint columnidBaseColumnName; public uint columnidDefinitionName; }
  public static class EseSurvey {
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetCreateInstanceW")] public static extern int JetCreateInstance(out IntPtr instance, string name);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetSetSystemParameterW")] public static extern int JetSetSystemParameter(ref IntPtr instance, IntPtr sesid, uint paramid, IntPtr lParam, string szParam);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetSetSystemParameterW")] public static extern int JetSetGlobalParameter(IntPtr noInstance, IntPtr sesid, uint paramid, IntPtr lParam, string szParam);
    [DllImport("esent.dll", EntryPoint = "JetInit")] public static extern int JetInit(ref IntPtr instance);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetBeginSessionW")] public static extern int JetBeginSession(IntPtr instance, out IntPtr sesid, string user, string password);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetAttachDatabaseW")] public static extern int JetAttachDatabase(IntPtr sesid, string file, uint grbit);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetOpenDatabaseW")] public static extern int JetOpenDatabase(IntPtr sesid, string file, string connect, out uint dbid, uint grbit);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetOpenTableW")] public static extern int JetOpenTable(IntPtr sesid, uint dbid, string table, IntPtr parameters, uint cbParameters, uint grbit, out IntPtr tableid);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetGetTableColumnInfoW")] public static extern int JetGetTableColumnInfo(IntPtr sesid, IntPtr tableid, string column, ref JET_COLUMNDEF def, uint cbMax, uint infoLevel);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetGetTableColumnInfoW")] public static extern int JetGetTableColumnList(IntPtr sesid, IntPtr tableid, string column, ref JET_COLUMNLIST list, uint cbMax, uint infoLevel);
    [DllImport("esent.dll", EntryPoint = "JetMove")] public static extern int JetMove(IntPtr sesid, IntPtr tableid, int cRow, uint grbit);
    [DllImport("esent.dll", EntryPoint = "JetRetrieveColumn")] public static extern int JetRetrieveColumn(IntPtr sesid, IntPtr tableid, uint columnid, byte[] data, uint cbData, out uint cbActual, uint grbit, IntPtr retinfo);
    [DllImport("esent.dll", EntryPoint = "JetCloseTable")] public static extern int JetCloseTable(IntPtr sesid, IntPtr tableid);
    [DllImport("esent.dll", EntryPoint = "JetCloseDatabase")] public static extern int JetCloseDatabase(IntPtr sesid, uint dbid, uint grbit);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetDetachDatabaseW")] public static extern int JetDetachDatabase(IntPtr sesid, string file);
    [DllImport("esent.dll", EntryPoint = "JetEndSession")] public static extern int JetEndSession(IntPtr sesid, uint grbit);
    [DllImport("esent.dll", EntryPoint = "JetTerm")] public static extern int JetTerm(IntPtr instance);
  }
}
'@
    try { Add-Type -TypeDefinition $src -Language CSharp -ErrorAction Stop; return $true } catch { return $false }
}

function Get-SrsCell($I, [IntPtr]$Sesid, [IntPtr]$Tableid, [uint32]$Columnid, [int]$MaxBytes) {
    # One column of the current record, at most $MaxBytes. -> {Outcome (value / null / truncated / error); Bytes
    # (the prefix when truncated); Code}.
    $buf = [byte[]]::new($MaxBytes); $actual = [uint32]0
    $rc = $I::JetRetrieveColumn($Sesid, $Tableid, $Columnid, $buf, [uint32]$buf.Length, [ref]$actual, 0, [IntPtr]::Zero)
    $o = Get-SraJetRetrieveOutcome $rc
    $bytes = $null
    if ($o -ceq 'value') { $bytes = [byte[]]::new([int]$actual); [Array]::Copy($buf, $bytes, [int]$actual) }
    elseif ($o -ceq 'truncated') { $bytes = $buf }
    return [pscustomobject]@{ Outcome = $o; Bytes = $bytes; Code = $rc }
}

function Get-SrsColumnList($I, [IntPtr]$Sesid, [IntPtr]$Tableid, $Limits) {
    # Column list of an open table (JET_ColInfoList; temporary table read with JetMove / JetRetrieveColumn and
    # closed with JetCloseTable). -> {Status (ok / failed / limit_reached); Columns {Name; Encoding; ColType; CbMax}; Code}.
    $cl = New-Object NikkeSrs.JET_COLUMNLIST
    $cl.cbStruct = [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($cl)
    $rc = $I::JetGetTableColumnList($Sesid, $Tableid, [NullString]::Value, [ref]$cl, $cl.cbStruct, 1)   # 1 = JET_ColInfoList
    if ($rc -lt 0) { return [pscustomobject]@{ Status = 'failed'; Columns = @(); Code = ('JetGetTableColumnInfo(list) ' + $rc) } }
    $cols = [System.Collections.Generic.List[object]]::new(); $status = 'ok'; $code = $null
    try {
        if ($cl.cRecord -gt [uint32]$Limits.MaxColumns) { return [pscustomobject]@{ Status = 'limit_reached'; Columns = @(); Code = 'column limit reached' } }
        $rc = $I::JetMove($Sesid, $cl.tableid, [int]::MinValue, 0)
        while ($true) {
            $o = Get-SraJetMoveOutcome $rc
            if ($o -ceq 'end') { break }
            if ($o -ceq 'error') { $status = 'failed'; $code = 'JetMove(list) ' + $rc; break }
            if ($cols.Count -ge $Limits.MaxColumns) { $status = 'limit_reached'; $code = 'column limit reached'; break }
            $n = Get-SrsCell $I $Sesid $cl.tableid $cl.columnidcolumnname ($Limits.MaxNameBytes + 2)
            $t = Get-SrsCell $I $Sesid $cl.tableid $cl.columnidcoltyp 8
            $m = Get-SrsCell $I $Sesid $cl.tableid $cl.columnidcbMax 8
            if (($t.Outcome -cne 'value') -or ($t.Bytes.Length -ne 4) -or (@('value', 'truncated') -cnotcontains $n.Outcome)) { $status = 'failed'; $code = 'JetRetrieveColumn(list) ' + $t.Code + '/' + $n.Code; break }
            $name = if ($n.Outcome -ceq 'truncated') { [pscustomobject]@{ Name = $null; Encoding = 'too_long' } } else { ConvertFrom-SrsNameBytes $n.Bytes $Limits.MaxNameBytes }
            $cbMax = $null; if (($m.Outcome -ceq 'value') -and ($m.Bytes.Length -eq 4)) { $cbMax = [long][BitConverter]::ToUInt32($m.Bytes, 0) }
            $cols.Add([pscustomobject]@{ Name = $name.Name; Encoding = $name.Encoding; ColType = [BitConverter]::ToInt32($t.Bytes, 0); CbMax = $cbMax })
            $rc = $I::JetMove($Sesid, $cl.tableid, 1, 0)
        }
    } finally { [void]$I::JetCloseTable($Sesid, $cl.tableid) }
    return [pscustomobject]@{ Status = $status; Columns = @($cols.ToArray()); Code = $code }
}

function Read-SrsCatalog($I, [IntPtr]$Sesid, [uint32]$Dbid, $Expected, $Limits) {
    # Optional table listing from MSysObjects, opened read-only (U5-R02: its layout is NOT assumed stable).
    # "Type" must be a short integer and "Name" a text column; otherwise 'unrecognised'. Any Jet error: 'unavailable'.
    # Returns {Status; TableCount; Undecodable; ListsIdMap; ListsUsage; Names (private only); Diagnostics}.
    $diag = [System.Collections.Generic.List[string]]::new()
    $res = [pscustomobject]@{ Status = 'unavailable'; TableCount = $null; Undecodable = $null; ListsIdMap = $null; ListsUsage = $null; Names = @(); Diagnostics = @() }
    $tid = [IntPtr]::Zero
    $rc = $I::JetOpenTable($Sesid, $Dbid, 'MSysObjects', [IntPtr]::Zero, 0, 4, [ref]$tid)   # 4 = JET_bitTableReadOnly
    if ($rc -lt 0) { $diag.Add('JetOpenTable ' + $rc); $res.Diagnostics = @($diag.ToArray()); return $res }
    try {
        $defs = @{}
        foreach ($c in @('Type', 'Name')) {
            $def = New-Object NikkeSrs.JET_COLUMNDEF
            $def.cbStruct = [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($def)
            $rcc = $I::JetGetTableColumnInfo($Sesid, $tid, $c, [ref]$def, $def.cbStruct, 0)
            if ($rcc -lt 0) { $diag.Add('JetGetTableColumnInfo ' + $rcc); if ($rcc -eq -1101) { $res.Status = 'unrecognised' }; $res.Diagnostics = @($diag.ToArray()); return $res }
            $defs[$c] = $def
        }
        if ((@(3, 17) -notcontains [int]$defs['Type'].coltyp) -or (@(10, 12) -notcontains [int]$defs['Name'].coltyp)) { $res.Status = 'unrecognised'; $diag.Add('catalog column types'); $res.Diagnostics = @($diag.ToArray()); return $res }
        $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $undec = 0; $rows = 0; $status = 'listed'
        $rc = $I::JetMove($Sesid, $tid, [int]::MinValue, 0)
        while ($true) {
            $o = Get-SraJetMoveOutcome $rc
            if ($o -ceq 'end') { break }
            if ($o -ceq 'error') { $status = 'unavailable'; $diag.Add('JetMove ' + $rc); break }
            $rows++
            if (($rows -gt $Limits.MaxCatalogRows) -or ($names.Count -ge $Limits.MaxCatalogTables)) { $status = 'limit_reached'; $diag.Add('catalog limit reached'); break }
            $t = Get-SrsCell $I $Sesid $tid $defs['Type'].columnid 8
            if (($t.Outcome -cne 'value') -or ($t.Bytes.Length -ne 2)) { $status = 'unavailable'; $diag.Add('JetRetrieveColumn ' + $t.Code); break }
            if ([BitConverter]::ToInt16($t.Bytes, 0) -eq 1) {                                        # 1 = table
                $n = Get-SrsCell $I $Sesid $tid $defs['Name'].columnid ($Limits.MaxNameBytes + 2)
                if (@('value', 'truncated', 'null') -cnotcontains $n.Outcome) { $status = 'unavailable'; $diag.Add('JetRetrieveColumn ' + $n.Code); break }
                $d = if ($n.Outcome -ceq 'value') { ConvertFrom-SrsNameBytes $n.Bytes $Limits.MaxNameBytes } else { [pscustomobject]@{ Name = $null; Encoding = 'too_long' } }
                if ($null -eq $d.Name) { $undec++ } else { [void]$names.Add($d.Name) }
            }
            $rc = $I::JetMove($Sesid, $tid, 1, 0)
        }
        $res.Status = $status; $res.Undecodable = $undec
        if ($status -ceq 'listed') {
            $res.TableCount = $names.Count; $res.ListsIdMap = $names.Contains($Expected.IdMap.Table); $res.ListsUsage = $names.Contains($Expected.Usage.Table)
            $res.Names = @($names | Sort-Object)
        }
    } finally { [void]$I::JetCloseTable($Sesid, $tid) }
    $res.Diagnostics = @($diag.ToArray())
    return $res
}

function Read-SrsTableSurvey($I, [IntPtr]$Sesid, [uint32]$Dbid, $Spec, [string]$Kind, [long]$MaxRows, $Limits, $Mem) {
    # One assumed table, opened read-only: column list, schema comparison, row count and (only for columns that are
    # present with the assumed type) IdType buckets and IdBlob format classes (idmap) or TimeStamp spacing (usage).
    # Status: surveyed / table_missing / column_list_failed / read_failed / limit_reached. $Mem.Peak is updated.
    $diag = [System.Collections.Generic.List[string]]::new()
    $res = [pscustomobject]@{ Status = 'read_failed'; Schema = $null; Columns = @(); RowCount = $null; IdTypeCounts = $null; IdTypeValuesPrivate = $null; ClassCounts = $null; TruncatedCount = $null; TimestampUnparsed = $null; Time = $null; Diagnostics = @() }
    $tid = [IntPtr]::Zero
    $rc = $I::JetOpenTable($Sesid, $Dbid, $Spec.Table, [IntPtr]::Zero, 0, 4, [ref]$tid)        # 4 = JET_bitTableReadOnly
    if ($rc -lt 0) { $diag.Add('JetOpenTable ' + $rc); if ($rc -eq -1305) { $res.Status = 'table_missing' }; $res.Diagnostics = @($diag.ToArray()); return $res }
    try {
        $cl = Get-SrsColumnList $I $Sesid $tid $Limits
        if ($cl.Status -cne 'ok') { $res.Status = $(if ($cl.Status -ceq 'limit_reached') { 'limit_reached' } else { 'column_list_failed' }); $diag.Add([string]$cl.Code); return $res }
        $res.Columns = $cl.Columns
        $res.Schema = Test-SrsSchema $cl.Columns $Spec.Columns
        $pick = @{}
        foreach ($c in $cl.Columns) {
            if ($null -eq $c.Name) { continue }
            foreach ($want in @($Spec.Columns.Keys)) {
                if (([string]$c.Name).Equals([string]$want, [StringComparison]::OrdinalIgnoreCase) -and (@($Spec.Columns[$want]) -contains [int]$c.ColType) -and -not $pick.ContainsKey($want)) { $pick[$want] = $c }
            }
        }
        $defs = @{}
        foreach ($want in @($pick.Keys)) {
            $def = New-Object NikkeSrs.JET_COLUMNDEF
            $def.cbStruct = [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($def)
            $rcc = $I::JetGetTableColumnInfo($Sesid, $tid, [string]$pick[$want].Name, [ref]$def, $def.cbStruct, 0)
            if ($rcc -lt 0) { $diag.Add('JetGetTableColumnInfo ' + $rcc); return $res }
            $defs[$want] = $def
        }
        $idt = @{}; $idtPriv = @{}; $cls = @{}; $trunc = 0; $unparsed = 0
        foreach ($b in (Get-SrsIdTypeBuckets)) { $idt[$b] = 0; $cls[$b] = @{}; foreach ($k in (Get-SrsBlobClasses)) { $cls[$b][$k] = 0 } }
        $ticks = [System.Collections.Generic.HashSet[long]]::new()
        $rows = [long]0; $status = 'surveyed'
        $rc = $I::JetMove($Sesid, $tid, [int]::MinValue, 0)
        while ($true) {
            $o = Get-SraJetMoveOutcome $rc
            if ($o -ceq 'end') { break }
            if ($o -ceq 'error') { $status = 'read_failed'; $diag.Add('JetMove ' + $rc); break }
            $rows++
            if ($rows -gt $MaxRows) { $status = 'limit_reached'; $diag.Add('row limit reached'); break }
            if (($rows % $Limits.MemoryCheckEveryRows) -eq 0) {
                $now = [GC]::GetTotalMemory($false); if ($now -gt $Mem.Peak) { $Mem.Peak = $now }
                if ($now -gt $Limits.MaxManagedBytes) { $status = 'limit_reached'; $diag.Add('memory limit reached'); break }
            }
            if (($Kind -ceq 'idmap') -and $defs.ContainsKey('IdType')) {
                $t = Get-SrsCell $I $Sesid $tid $defs['IdType'].columnid 8
                if ($t.Outcome -ceq 'error') { $status = 'read_failed'; $diag.Add('JetRetrieveColumn ' + $t.Code); break }
                $bucket = 'invalid'; $tv = $null
                if ($t.Outcome -ceq 'value') { $dv = ConvertFrom-SraColumnBytes $t.Bytes ([int]$defs['IdType'].coltyp); if ($dv.Ok) { $tv = $dv.Value; $bucket = Get-SrsIdTypeBucket $tv } }
                $idt[$bucket] += 1
                $pk = if ($null -eq $tv) { 'invalid' } else { [string]$tv }
                if ($idtPriv.ContainsKey($pk)) { $idtPriv[$pk] += 1 } elseif ($idtPriv.Count -lt 64) { $idtPriv[$pk] = 1 }
                if ($defs.ContainsKey('IdBlob')) {
                    $bl = Get-SrsCell $I $Sesid $tid $defs['IdBlob'].columnid $Limits.BlobPrefixBytes
                    if ($bl.Outcome -ceq 'error') { $status = 'read_failed'; $diag.Add('JetRetrieveColumn ' + $bl.Code); break }
                    if ($bl.Outcome -ceq 'truncated') { $trunc++ }
                    $cls[$bucket][(Get-SrsBlobClass $bl.Bytes)] += 1
                }
            }
            if (($Kind -ceq 'usage') -and $defs.ContainsKey('TimeStamp')) {
                $ts = Get-SrsCell $I $Sesid $tid $defs['TimeStamp'].columnid 16
                if ($ts.Outcome -ceq 'error') { $status = 'read_failed'; $diag.Add('JetRetrieveColumn ' + $ts.Code); break }
                $dv = $null; if ($ts.Outcome -ceq 'value') { $dv = ConvertFrom-SraColumnBytes $ts.Bytes ([int]$defs['TimeStamp'].coltyp) }
                if (($null -eq $dv) -or (-not $dv.Ok) -or -not ($dv.Value -is [DateTime])) { $unparsed++ }
                else {
                    [void]$ticks.Add($dv.Value.Ticks)
                    if ($ticks.Count -gt $Limits.MaxDistinctTimestamps) { $status = 'limit_reached'; $diag.Add('timestamp limit reached'); break }
                }
            }
            $rc = $I::JetMove($Sesid, $tid, 1, 0)
        }
        $res.Status = $status; $res.RowCount = $rows
        if ($Kind -ceq 'idmap') { $res.IdTypeCounts = $idt; $res.IdTypeValuesPrivate = $idtPriv; $res.ClassCounts = $cls; $res.TruncatedCount = $trunc }
        if ($Kind -ceq 'usage') { $res.TimestampUnparsed = $unparsed; if ($status -ceq 'surveyed') { $res.Time = Get-SrsTimeStats $ticks } }
    } finally {
        [void]$I::JetCloseTable($Sesid, $tid)
        $res.Diagnostics = @($diag.ToArray())
    }
    return $res
}

function Read-SrsEseSurvey([string]$DbPath, $Area, $PageSize) {
    # Opens the WORKING COPY read-only (inside the work area only) and surveys the catalog and the two assumed tables.
    # Returns {EnvironmentSupported; DatabaseOpened; Catalog; IdMap; Usage; LimitReached; PeakManagedBytes; Diagnostics}.
    $notRead = [pscustomobject]@{ Status = 'not_read' }
    $res = [pscustomobject]@{ EnvironmentSupported = $true; DatabaseOpened = $false; Catalog = $notRead; IdMap = $notRead; Usage = $notRead; LimitReached = $false; PeakManagedBytes = [long]0; Diagnostics = @() }
    if (-not (Test-SraPathBelow $DbPath $Area.Path)) { $res.Diagnostics = @('database outside the work area'); return $res }
    if (-not (Initialize-SrsEseInterop)) { $res.EnvironmentSupported = $false; return $res }
    $I = 'NikkeSrs.EseSurvey' -as [type]
    $L = Get-SrsLimits; $E = Get-SrsExpectedSchema
    $esePath = [System.IO.Path]::Combine($Area.Path, 'ese') + '\'
    $inst = [IntPtr]::Zero; $ses = [IntPtr]::Zero; $dbid = [uint32]0; $attached = $false; $opened = $false; $inited = $false
    try {
        if ($null -ne $PageSize) { [void]$I::JetSetGlobalParameter([IntPtr]::Zero, [IntPtr]::Zero, 64, [IntPtr]$PageSize, $null) }   # JET_paramDatabasePageSize
        if ($I::JetCreateInstance([ref]$inst, ('nikke-srs-' + [Guid]::NewGuid().ToString('N'))) -lt 0) { $res.Diagnostics = @('JetCreateInstance failed'); return $res }
        # BEFORE JetInit: no recovery, and every ESE file inside the work area (N1-R01).
        foreach ($p in @(@(34, 'Off'), @(0, $esePath), @(2, $esePath), @(1, $esePath + 'tmp.edb'))) {   # Recovery, SystemPath, LogFilePath, TempPath
            if ($I::JetSetSystemParameter([ref]$inst, [IntPtr]::Zero, [uint32]$p[0], [IntPtr]::Zero, [string]$p[1]) -lt 0) { $res.Diagnostics = @('JetSetSystemParameter failed'); return $res }
        }
        if ($I::JetInit([ref]$inst) -lt 0) { $res.Diagnostics = @('JetInit failed'); return $res }
        $inited = $true
        if ($I::JetBeginSession($inst, [ref]$ses, $null, $null) -lt 0) { $res.Diagnostics = @('JetBeginSession failed'); return $res }
        if ($I::JetAttachDatabase($ses, $DbPath, 1) -lt 0) { $res.Diagnostics = @('JetAttachDatabase failed'); return $res }           # 1 = JET_bitDbReadOnly
        $attached = $true
        if ($I::JetOpenDatabase($ses, $DbPath, $null, [ref]$dbid, 1) -lt 0) { $res.Diagnostics = @('JetOpenDatabase failed'); return $res }  # 1 = JET_bitDbReadOnly
        $opened = $true; $res.DatabaseOpened = $true
        $mem = [pscustomobject]@{ Peak = [GC]::GetTotalMemory($false) }
        $res.Catalog = Read-SrsCatalog $I $ses $dbid $E $L
        $res.IdMap = Read-SrsTableSurvey $I $ses $dbid $E.IdMap 'idmap' $L.MaxIdMapRows $L $mem
        $res.Usage = Read-SrsTableSurvey $I $ses $dbid $E.Usage 'usage' $L.MaxUsageRows $L $mem
        $res.LimitReached = (@($res.Catalog.Status, $res.IdMap.Status, $res.Usage.Status) -ccontains 'limit_reached')
        $res.PeakManagedBytes = [long]$mem.Peak
        $res.Diagnostics = @(@($res.Catalog.Diagnostics | ForEach-Object { 'Catalog: ' + $_ }) + @($res.IdMap.Diagnostics | ForEach-Object { 'IdMap: ' + $_ }) + @($res.Usage.Diagnostics | ForEach-Object { 'NetworkUsage: ' + $_ }))
        return $res
    } finally {
        if ($opened) { [void]$I::JetCloseDatabase($ses, $dbid, 0) }
        if ($attached) { [void]$I::JetDetachDatabase($ses, $DbPath) }
        if ($ses -ne [IntPtr]::Zero) { [void]$I::JetEndSession($ses, 0) }
        if ($inited -or ($inst -ne [IntPtr]::Zero)) { [void]$I::JetTerm($inst) }
    }
}
