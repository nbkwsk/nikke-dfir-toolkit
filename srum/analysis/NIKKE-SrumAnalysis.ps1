#Requires -Version 5.1
# NIKKE-SrumAnalysis.ps1 -- SRUM analysis component, Parser MVP (M1-M4). Rules: srum/analysis/CLAUDE.md (N-1).
# STATUS: development version (kit NIKKE-SRUM-Import_v0.1.0-dev), NOT for general distribution; every run needs an owner approval recorded in the exception ledger.
# Contents (three groups, kept apart):
#   A. PURE functions (M1): input checks, UTC time handling, column decoding, IdMap join, interval / gap estimation,
#      per-row and per-target observations (V / T / R), preserved-set decision, ESE header decoding, CSV text and the
#      shared summary. No file system, OS, Add-Type, Jet, registry, network or process access. Unit-tested via the AST.
#   B. FILE I/O (M2 / M4): GUID work area, working copy with hash check, independent facts about <case>_srum\,
#      private output folder and files, cleanup. Run only in owner-approved test runs recorded in the ledger (synthetic tests, S2.5, T5, T7-A).
#   C. ESE READ (M3): minimal read-only P/Invoke of esent.dll (Add-Type) on the working copy. Run only as B above.
# There is deliberately NO entry point: running this file stops at the guard below before any function is defined.
# RECOVERY-002 (CANDIDATE, not fixed, not approved): a DIRTY preserved database is no longer always 'parse_failed'. When the
# preserved set is complete and the pre-check passes, the verified WORK COPY (never the preserved original, never the live
# Windows SRUM database) is soft-recovered once by the Windows ESE engine (log replay) and then read by the unchanged read
# path. Shared summary v1 (recovery_status) and analysis record v2 (recovery) say what was done; ese_state stays the state
# BEFORE recovery. Contract: PM-SRUM-RECOVERY-CONTRACT-001 FINAL-R1, constants RECOVERY_SHARED_CONSTANTS_R1.
#
# Not verified on real-format SRUM of an affected PC (U-5; so far synthetic tests and S2.5 only): every Jet call, the table and
# column names, IdType meanings, the TimeStamp encoding (OLE date, UTC), the ESE header offsets for the page size,
# and the interval tolerance. Until U-5: no anomaly logic and P4-04 is never produced (anomaly = undeterminable).
# Sources: design v0.4 r1 sec. 2.1, 4.1, 4.2, 7.2a-7.4; design v0.2 sec. 6, 7.1, 7.3; B4 contract r3 (ledger row 27:
# unattributed traffic, focus gap minutes and a source_last_write reference are recorded / shown only; no status changes).
# S2.5 (one run on an owner-approved real copy): table / column names and types matched the assumptions; IdType 1 / 2
# exist, their meaning is NOT decided: never mapped, left out only when no usage row references them (ledger row 24).

Set-StrictMode -Version 2.0

throw 'NIKKE-SrumAnalysis: no entry point in this build (Parser MVP functions only; execution not approved). Nothing was done.'

# ======================================================================================================
# A. PURE functions (M1)
# ======================================================================================================

function New-SraResult([bool]$Ok, [string]$Code, $Value) {
    # Fixed result shape; failure codes are fixed strings and never echo the rejected input.
    return [pscustomobject]@{ Ok = $Ok; Code = $Code; Value = $Value }
}

function Get-SraProp($Object, [string]$Name) {
    # Value of a property (or dictionary key), $null when missing. A byte[] (binary column) is returned with the
    # unary comma so it reaches the caller as ONE byte[]; other lists are unrolled as usual (callers use @()).
    if ($null -eq $Object) { return $null }
    $v = $null
    if ($Object -is [System.Collections.IDictionary]) {
        if (-not $Object.Contains($Name)) { return $null }
        $v = $Object[$Name]
    } else {
        $p = $Object.PSObject.Properties[$Name]
        if ($null -eq $p) { return $null }
        $v = $p.Value
    }
    if ($v -is [byte[]]) { return , $v }
    return $v
}

function Test-SraLocalPath($Path) {
    # String-only check of an analyst-supplied local path "X:\seg\seg". No UNC, device, relative, forward-slash,
    # wildcard, control or reserved characters, no "." / ".." segment, no segment ending in "." or space.
    # Returns the path without a trailing "\". The drive root itself is refused.
    if (-not ($Path -is [string]) -or ($Path.Trim().Length -eq 0)) { return (New-SraResult $false 'PATH_EMPTY' $null) }
    if ($Path.Length -ge 248) { return (New-SraResult $false 'PATH_TOO_LONG' $null) }
    if ($Path -cnotmatch '^[A-Za-z]:\\') { return (New-SraResult $false 'PATH_NOT_LOCAL_DRIVE' $null) }
    foreach ($ch in $Path.ToCharArray()) { if (([int]$ch -lt 32) -or ([int]$ch -eq 127)) { return (New-SraResult $false 'PATH_INVALID_CHAR' $null) } }
    if ($Path.IndexOfAny([char[]]@('<', '>', '"', '|', '?', '*', '/')) -ge 0) { return (New-SraResult $false 'PATH_INVALID_CHAR' $null) }
    if ($Path.IndexOf(':', 2) -ge 0) { return (New-SraResult $false 'PATH_INVALID_CHAR' $null) }
    $rest = $Path.Substring(3).TrimEnd('\')
    if ($rest.Length -eq 0) { return (New-SraResult $false 'PATH_IS_DRIVE_ROOT' $null) }
    foreach ($seg in $rest.Split('\')) {
        if (($seg.Length -eq 0) -or ($seg -ceq '.') -or ($seg -ceq '..')) { return (New-SraResult $false 'PATH_BAD_SEGMENT' $null) }
        if ($seg.EndsWith('.') -or $seg.EndsWith(' ') -or $seg.StartsWith(' ')) { return (New-SraResult $false 'PATH_BAD_SEGMENT' $null) }
    }
    return (New-SraResult $true 'OK' ($Path.Substring(0, 3) + $rest))
}

function Test-SraPathBelow([string]$Child, [string]$Parent) {
    # $true when $Child equals $Parent or is below it (ordinal, ignoring case, segment-aligned).
    $c = $Child.TrimEnd('\'); $p = $Parent.TrimEnd('\')
    if ([string]::Equals($c, $p, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $c.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Test-SraVolumeDevice($Device) {
    # PURE (U1-R01): $true only for a volume device name "\Device\HarddiskVolumeN" (what QueryDosDevice returns for a
    # drive letter of a real local volume). A SUBST letter ("\??\..."), a network / CD / other device, $null or any
    # other text is refused.
    return (($Device -is [string]) -and ($Device -cmatch '^\\Device\\HarddiskVolume[0-9]{1,4}\z'))
}

function Test-SraVolumeAlias([string]$LetterA, $DeviceA, [string]$LetterB, $DeviceB) {
    # PURE (U1-R02): $true (= conflict: refuse) when two DIFFERENT drive letters lead to the SAME volume device, when one
    # letter now leads to another device than before, or when a device is unknown. Paths on two letters can then not be
    # compared safely as strings. Same letter and same device, or two different known volumes: $false.
    if ((-not (Test-SraVolumeDevice $DeviceA)) -or (-not (Test-SraVolumeDevice $DeviceB))) { return $true }
    if ([string]::Equals($LetterA, $LetterB, [StringComparison]::OrdinalIgnoreCase)) { return ($DeviceA -cne $DeviceB) }
    return ($DeviceA -ceq $DeviceB)
}

function Test-SraNtfsDriveFacts($Facts, [string]$Purpose) {
    # PURE (U1, SRUM-REM-01 / U1-R01): drive facts {DriveType; IsReady; DriveFormat; DosDevice} allowed for one use.
    # 'Data' (the B0 case, <case>_srum and the analysis output folder): Fixed or Removable. 'Work' (the GUID work area and
    # the working copy used by ESE): Fixed only. Always a ready NTFS drive whose letter maps to a volume device (a SUBST
    # letter or an unknown device is refused). A missing fact, another type or an unknown use fails closed.
    $dt = Get-SraProp $Facts 'DriveType'; $dr = Get-SraProp $Facts 'IsReady'; $df = Get-SraProp $Facts 'DriveFormat'; $dd = Get-SraProp $Facts 'DosDevice'
    if ((-not ($dt -is [string])) -or (-not ($dr -is [bool])) -or (-not ($df -is [string]))) { return $false }
    $types = $null
    if ($Purpose -ceq 'Work') { $types = @('Fixed') } elseif ($Purpose -ceq 'Data') { $types = @('Fixed', 'Removable') } else { return $false }
    return (($types -ccontains $dt) -and $dr -and ($df -ceq 'NTFS') -and (Test-SraVolumeDevice $dd))
}

function ConvertTo-SraUtc($Text) {
    # ISO 8601 date-time WITH an explicit offset or "Z" (design v0.2 sec. 6) -> UTC DateTime.
    if (-not ($Text -is [string])) { return (New-SraResult $false 'TIME_FORMAT' $null) }
    if ($Text -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})\z') { return (New-SraResult $false 'TIME_FORMAT' $null) }
    $dto = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($Text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$dto)) {
        return (New-SraResult $false 'TIME_FORMAT' $null)
    }
    return (New-SraResult $true 'OK' $dto.UtcDateTime)
}

function Test-SraTimeWindow($StartText, $EndText) {
    # A window [start, end) in UTC; start must be before end.
    $s = ConvertTo-SraUtc $StartText
    if (-not $s.Ok) { return (New-SraResult $false 'WINDOW_START_FORMAT' $null) }
    $e = ConvertTo-SraUtc $EndText
    if (-not $e.Ok) { return (New-SraResult $false 'WINDOW_END_FORMAT' $null) }
    if ($s.Value -ge $e.Value) { return (New-SraResult $false 'WINDOW_ORDER' $null) }
    return (New-SraResult $true 'OK' ([pscustomobject]@{ Start = $s.Value; End = $e.Value }))
}

function ConvertFrom-SraOaDate($Value) {
    # JET DateTime column = OLE automation date (double). Treated as UTC (to be confirmed with U-5).
    if (-not ($Value -is [double]) -or [double]::IsNaN($Value) -or ($Value -le 0) -or ($Value -ge 2958466)) { return (New-SraResult $false 'OADATE_RANGE' $null) }
    return (New-SraResult $true 'OK' ([DateTime]::SpecifyKind([DateTime]::FromOADate($Value), [DateTimeKind]::Utc)))
}

function ConvertFrom-SraUtf16Bytes($Bytes) {
    # UTF-16LE text without trailing NULs; $null for empty / odd-length input.
    if (-not ($Bytes -is [byte[]]) -or ($Bytes.Length -eq 0) -or (($Bytes.Length % 2) -ne 0)) { return $null }
    $s = [Text.Encoding]::Unicode.GetString($Bytes).TrimEnd([char]0)
    if ($s.Length -eq 0) { return $null }
    return $s
}

function ConvertFrom-SraSidBytes($Bytes) {
    # Binary SID (revision 1) -> "S-1-<authority>-<sub>..." or $null. Pure byte parsing, no OS call.
    if (-not ($Bytes -is [byte[]]) -or ($Bytes.Length -lt 8) -or ($Bytes[0] -ne 1)) { return $null }
    $n = [int]$Bytes[1]
    if (($n -gt 15) -or ($Bytes.Length -ne (8 + 4 * $n))) { return $null }
    $auth = [long]0
    for ($i = 2; $i -lt 8; $i++) { $auth = ($auth * 256) + [long]$Bytes[$i] }
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add('S-1-' + [string]$auth)
    for ($k = 0; $k -lt $n; $k++) { $parts.Add([string][BitConverter]::ToUInt32($Bytes, 8 + 4 * $k)) }
    return ($parts -join '-')
}

function ConvertFrom-SraColumnBytes($Bytes, [int]$ColType) {
    # Raw JET column bytes -> value by JET_coltyp. A NULL column is passed as $null and gives Ok with $null.
    # 2 UnsignedByte, 3 Short, 4 Long, 5 Currency, 7 IEEEDouble, 8 DateTime, 9 Binary, 11 LongBinary, 10/12 text
    # (read as UTF-16LE), 14 UnsignedLong, 15 LongLong, 17 UnsignedShort. Other types are refused.
    if ($null -eq $Bytes) { return (New-SraResult $true 'OK' $null) }
    if (-not ($Bytes -is [byte[]])) { return (New-SraResult $false 'COLUMN_BYTES_INVALID' $null) }
    $need = @{ 2 = 1; 3 = 2; 4 = 4; 5 = 8; 7 = 8; 8 = 8; 14 = 4; 15 = 8; 17 = 2 }
    if ($need.ContainsKey($ColType) -and ($Bytes.Length -ne $need[$ColType])) { return (New-SraResult $false 'COLUMN_SIZE' $null) }
    switch ($ColType) {
        2 { return (New-SraResult $true 'OK' ([int]$Bytes[0])) }
        3 { return (New-SraResult $true 'OK' ([int][BitConverter]::ToInt16($Bytes, 0))) }
        4 { return (New-SraResult $true 'OK' ([BitConverter]::ToInt32($Bytes, 0))) }
        14 { return (New-SraResult $true 'OK' ([long][BitConverter]::ToUInt32($Bytes, 0))) }
        17 { return (New-SraResult $true 'OK' ([int][BitConverter]::ToUInt16($Bytes, 0))) }
        5 { return (New-SraResult $true 'OK' ([BitConverter]::ToInt64($Bytes, 0))) }
        15 { return (New-SraResult $true 'OK' ([BitConverter]::ToInt64($Bytes, 0))) }
        7 { return (New-SraResult $true 'OK' ([BitConverter]::ToDouble($Bytes, 0))) }
        8 {
            $d = ConvertFrom-SraOaDate ([BitConverter]::ToDouble($Bytes, 0))
            if (-not $d.Ok) { return $d }
            return (New-SraResult $true 'OK' $d.Value)
        }
        9 { return (New-SraResult $true 'OK' $Bytes) }
        11 { return (New-SraResult $true 'OK' $Bytes) }
        10 { return (New-SraResult $true 'OK' (ConvertFrom-SraUtf16Bytes $Bytes)) }
        12 { return (New-SraResult $true 'OK' (ConvertFrom-SraUtf16Bytes $Bytes)) }
    }
    return (New-SraResult $false 'COLUMN_TYPE_UNSUPPORTED' $null)
}

function Get-SraIdMap($Rows, $IdTypeKinds, $KnownUnmappedTypes) {
    # IdMap rows {IdType; IdIndex; IdBlob} -> Map "IdIndex" -> {Kind; Value} (resolved entries only) and Entries
    # "IdIndex" -> {IdType; Status} (every keyed row). IdTypeKinds: IDictionary IdType -> 'app' (UTF-16 path) |
    # 'user' (binary SID). KnownUnmappedTypes: IdType values seen in the real format whose meaning is NOT decided
    # (S2.5: 1, 2); they are never mapped to 'app' / 'user' (status 'known_unmapped'). Status of an entry:
    # 'ok' | 'decode_failed' (mapped type, value not decodable, incl. NULL) | 'known_unmapped' | 'unknown_type' |
    # 'duplicate' (IdIndex seen more than once: every row of it, never guessed). A row without an int IdType or an
    # int / long IdIndex cannot be keyed ('invalid'). Counts are rows, except DuplicateIndexes (distinct IdIndex).
    $map = @{}; $entries = @{}; $dupKeys = @{}
    $invalid = 0; $list = @()
    if ($null -ne $Rows) { $list = @($Rows) }
    foreach ($r in $list) {
        $t = Get-SraProp $r 'IdType'; $ix = Get-SraProp $r 'IdIndex'; $blob = Get-SraProp $r 'IdBlob'
        if (-not ($t -is [int]) -or -not (Test-SraIntLike $ix)) { $invalid++; continue }
        $key = [string]$ix
        if ($entries.ContainsKey($key)) {
            if (-not $dupKeys.ContainsKey($key)) { $dupKeys[$key] = 1; $map.Remove($key) }
            $dupKeys[$key] = $dupKeys[$key] + 1
            $entries[$key] = [pscustomobject]@{ IdType = $null; Status = 'duplicate' }
            continue
        }
        $kind = $null
        if (($null -ne $IdTypeKinds) -and $IdTypeKinds.Contains($t)) { $kind = $IdTypeKinds[$t] }
        $value = $null; $status = 'unknown_type'
        if (($kind -ceq 'app') -or ($kind -ceq 'user')) {
            if ($kind -ceq 'app') { $value = ConvertFrom-SraUtf16Bytes $blob } else { $value = ConvertFrom-SraSidBytes $blob }
            if ($null -eq $value) { $status = 'decode_failed' } else { $status = 'ok' }
        } elseif (@($KnownUnmappedTypes) -contains $t) { $status = 'known_unmapped' }
        $entries[$key] = [pscustomobject]@{ IdType = $t; Status = $status }
        if ($status -ceq 'ok') { $map[$key] = [pscustomobject]@{ Kind = $kind; Value = $value } }
    }
    $c = @{ ok = 0; decode_failed = 0; known_unmapped = 0; unknown_type = 0 }
    foreach ($e in $entries.Values) { if ($c.ContainsKey($e.Status)) { $c[$e.Status] = $c[$e.Status] + 1 } }
    $dupRows = 0
    foreach ($n in $dupKeys.Values) { $dupRows += $n }
    return [pscustomobject]@{
        Map = $map; Entries = $entries; RowsTotal = $list.Count; InvalidRows = $invalid; DuplicateIndexes = $dupKeys.Count; DuplicateRows = $dupRows
        ResolvedRows = $c['ok']; DecodeFailedRows = $c['decode_failed']; KnownUnmappedRows = $c['known_unmapped']; UnknownTypeRows = $c['unknown_type']
    }
}

function Test-SraIntLike($Value) {
    # $true for an [int] or [long] value.
    return (($Value -is [int]) -or ($Value -is [long]))
}

function Get-SraUnresolvedReason($Entries, [string]$Key) {
    # ONE reason for an unresolved reference from the IdMap classification (Get-SraIdMap Entries): missing (no entry) |
    # duplicate | decode_failed | known_unmapped_1 / _2 / _other | unknown_type | kind_mismatch (resolved, but app <->
    # user swapped). Shared by the usage join and the unattributed-traffic count (B4-R06).
    $why = 'missing'
    if (($null -ne $Entries) -and $Entries.ContainsKey($Key)) {
        $e = $Entries[$Key]
        if ($e.Status -ceq 'known_unmapped') { $why = 'known_unmapped_other'; if (@(1, 2) -contains $e.IdType) { $why = 'known_unmapped_' + [string]$e.IdType } }
        elseif ($e.Status -ceq 'ok') { $why = 'kind_mismatch' }
        elseif (@('duplicate', 'decode_failed', 'unknown_type') -ccontains [string]$e.Status) { $why = [string]$e.Status }
    }
    return $why
}

function Get-SraUsageRows($RawRows, $IdMap) {
    # Network Data Usage rows {TimeStamp (UTC DateTime); AppId; UserId; BytesSent; BytesRecvd} joined with the IdMap.
    # A row with a missing / wrong-typed value is unreadable (counted, not used). Unresolved ids keep the row
    # (App / User = $null) and are counted per distinct id; RowsWithUnresolvedId counts the rows that reference one.
    # Referenced: every IdIndex referenced by a readable row (AppId or UserId). Each distinct unresolved reference
    # (role + id) gets ONE reason from the IdMap entry: missing (no entry) | duplicate | decode_failed |
    # known_unmapped_1 / _2 / _other | unknown_type | kind_mismatch (resolved, but app <-> user swapped).
    $out = [System.Collections.Generic.List[object]]::new()
    $bad = 0; $ua = @{}; $uu = @{}; $ref = @{}; $unresRows = 0
    $reasons = [ordered]@{ missing = 0; duplicate = 0; decode_failed = 0; known_unmapped_1 = 0; known_unmapped_2 = 0; known_unmapped_other = 0; unknown_type = 0; kind_mismatch = 0 }
    $m = Get-SraProp $IdMap 'Map'; $ent = Get-SraProp $IdMap 'Entries'
    # Null-safe (row 28, same pattern as Get-SraIdMap U11): an empty table reaches here as $null (Get-SraProp unrolls
    # @()), and @($null) would count one phantom unreadable row. A $null element inside a real list stays unreadable.
    $list = @(); if ($null -ne $RawRows) { $list = @($RawRows) }
    foreach ($r in $list) {
        $ts = Get-SraProp $r 'TimeStamp'; $a = Get-SraProp $r 'AppId'; $u = Get-SraProp $r 'UserId'
        $s = Get-SraProp $r 'BytesSent'; $v = Get-SraProp $r 'BytesRecvd'
        if (-not ($ts -is [DateTime]) -or -not (Test-SraIntLike $a) -or -not (Test-SraIntLike $u) -or -not (Test-SraIntLike $s) -or -not (Test-SraIntLike $v) -or ($s -lt 0) -or ($v -lt 0)) { $bad++; continue }
        $app = $null; $user = $null; $ka = [string]$a; $ku = [string]$u
        $ref[$ka] = $true; $ref[$ku] = $true
        if (($null -ne $m) -and $m.ContainsKey($ka) -and ($m[$ka].Kind -ceq 'app')) { $app = $m[$ka].Value } else { $ua[$ka] = $true }
        if (($null -ne $m) -and $m.ContainsKey($ku) -and ($m[$ku].Kind -ceq 'user')) { $user = $m[$ku].Value } else { $uu[$ku] = $true }
        if (($null -eq $app) -or ($null -eq $user)) { $unresRows++ }
        $out.Add([pscustomobject]@{ TimeUtc = $ts; AppId = [long]$a; UserId = [long]$u; App = $app; User = $user; BytesSent = [long]$s; BytesRecvd = [long]$v })
    }
    foreach ($k in @(@($ua.Keys) + @($uu.Keys))) {
        $why = Get-SraUnresolvedReason $ent $k
        $reasons[$why] = $reasons[$why] + 1
    }
    return [pscustomobject]@{
        Rows = @($out.ToArray()); RowsUnreadable = $bad; UnresolvedAppIds = $ua.Count; UnresolvedUserIds = $uu.Count
        RowsWithUnresolvedId = $unresRows; Referenced = $ref; UnresolvedReasons = [pscustomobject]$reasons
    }
}

function Get-SraIntervals($Times, [int]$ToleranceMinutes) {
    # Each SRUM row stands for the interval ending at its TimeStamp (design v0.2 sec. 6). The interval length is the
    # distance to the previous distinct TimeStamp, capped at the tolerance; a longer distance is a gap in records.
    # The first TimeStamp gets the tolerance as its length. Times are UTC DateTime values.
    if (($ToleranceMinutes -lt 1) -or ($ToleranceMinutes -gt 1440)) { return (New-SraResult $false 'TOLERANCE_RANGE' $null) }
    $set = [System.Collections.Generic.HashSet[long]]::new()
    foreach ($t in @($Times)) { if ($t -is [DateTime]) { [void]$set.Add($t.Ticks) } }
    $sorted = [long[]]@($set)
    [Array]::Sort($sorted)
    $tol = [long]$ToleranceMinutes * 600000000
    $start = @{}; $gaps = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $sorted.Length; $i++) {
        $end = $sorted[$i]
        if ($i -eq 0) { $start[[string]$end] = $end - $tol; continue }
        $d = $end - $sorted[$i - 1]
        if ($d -le $tol) { $start[[string]$end] = $sorted[$i - 1] }
        else { $start[[string]$end] = $end - $tol; $gaps.Add([pscustomobject]@{ StartTicks = $sorted[$i - 1]; EndTicks = ($end - $tol) }) }
    }
    $oldest = $null; $newest = $null
    if ($sorted.Length -gt 0) { $oldest = $sorted[0] - $tol; $newest = $sorted[$sorted.Length - 1] }
    return (New-SraResult $true 'OK' ([pscustomobject]@{ StartByEnd = $start; Gaps = @($gaps.ToArray()); OldestStartTicks = $oldest; NewestEndTicks = $newest; Count = $sorted.Length }))
}

function Get-SraCoverage($Intervals, $Window) {
    # Record coverage of a window: 'covered', 'outside_retention' (window starts before the oldest record) or
    # 'gap_in_records' (a gap overlaps the window, or records end before the window ends). MissingCount counts
    # the missing stretches (design v0.4 sec. 7.4, period unit).
    $s = $Window.Start.Ticks; $e = $Window.End.Ticks
    if ($Intervals.Count -eq 0) { return [pscustomobject]@{ Status = 'outside_retention'; MissingCount = 1 } }
    $missing = 0; $status = 'covered'
    if ($s -lt $Intervals.OldestStartTicks) { $missing++; $status = 'outside_retention' }
    foreach ($g in @($Intervals.Gaps)) { if (($g.StartTicks -lt $e) -and ($g.EndTicks -gt $s)) { $missing++; if ($status -ceq 'covered') { $status = 'gap_in_records' } } }
    if ($e -gt $Intervals.NewestEndTicks) { $missing++; if ($status -ceq 'covered') { $status = 'gap_in_records' } }
    return [pscustomobject]@{ Status = $status; MissingCount = $missing }
}

function Get-SraParseStatus($Facts) {
    # parse_status (design v0.4 sec. 2.1 item 5, sec. 7.4) from facts: DatabasePresent, EnvironmentSupported,
    # ReadFailed (any Jet failure, SRA-R02), HeaderReadable, EseState, TablesFound, RowsUnreadable, EseRowsUnreadable
    # (records the ESE scan dropped: column not decodable / row limit; S2.5 fix), UnresolvedIds. No SRUDB.dat in the verified set gives
    # parse_failed (the candidate value of B4 contract sec. 3.4; the final value is still open). The MVP never
    # recovers a database, so anything but 'clean' cannot be parsed.
    if ((Get-SraProp $Facts 'DatabasePresent') -ne $true) { return 'parse_failed' }
    if ((Get-SraProp $Facts 'EnvironmentSupported') -ne $true) { return 'unsupported_environment' }
    if ((Get-SraProp $Facts 'ReadFailed') -eq $true) { return 'parse_failed' }   # SRA-R02: a Jet failure is never 'parsed'
    if ((Get-SraProp $Facts 'HeaderReadable') -ne $true) { return 'unsupported_format' }
    if ((Get-SraProp $Facts 'EseState') -cne 'clean') { return 'parse_failed' }
    if ((Get-SraProp $Facts 'TablesFound') -ne $true) { return 'unsupported_format' }
    $bad = Get-SraProp $Facts 'RowsUnreadable'; $unres = Get-SraProp $Facts 'UnresolvedIds'; $eseBad = Get-SraProp $Facts 'EseRowsUnreadable'
    if (-not ($bad -is [int]) -or -not ($unres -is [int]) -or -not ($eseBad -is [int]) -or ($bad -lt 0) -or ($unres -lt 0) -or ($eseBad -lt 0)) { return 'parse_failed' }
    if (($bad -gt 0) -or ($unres -gt 0) -or ($eseBad -gt 0)) { return 'partially_parsed' }
    return 'parsed'
}

function Get-SraTargetObservations($Usage, $Intervals, $Focus, $FocusCoverage, $ParseStatus, $LauncherRoots, $LauncherNames) {
    # Per resolved application (target) over the focus window: V, T, R (design v0.2 sec. 7.1, v0.4 sec. 7.4) and
    # whether the target is completely analysed. Anomaly is ALWAYS 'undeterminable' before U-5 (v0.4 sec. 7.2a);
    # nothing here produces P4-04.
    #   V: parse_failed (status not parsed / partially_parsed) > observed_nonzero (any bytes in the window) >
    #      outside_retention / gap_in_records (coverage) > no_target_record (no row in the window) >
    #      insufficient_evidence (parse status not 'parsed') > observed_zero.
    #   T: overlaps (bytes in the window) / no_overlap (complete, no bytes) / undeterminable.
    #   R: launcher_path_match (path below a launcher root given in the SRUM path form) / name_only_match (leaf name)
    #      / unverified_candidate (first seen inside the window) / none.
    $s = $Focus.Start.Ticks; $e = $Focus.End.Ticks
    $byApp = @{}
    foreach ($r in @($Usage.Rows)) {
        if ($null -eq $r.App) { continue }
        $k = $r.App.ToLowerInvariant()
        if (-not $byApp.ContainsKey($k)) { $byApp[$k] = [System.Collections.Generic.List[object]]::new() }
        $byApp[$k].Add($r)
    }
    $parsable = (@('parsed', 'partially_parsed') -ccontains $ParseStatus)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($k in @($byApp.Keys | Sort-SraOrdinal)) {
        $rows = @($byApp[$k].ToArray())
        $app = $rows[0].App
        $sent = [long]0; $recv = [long]0; $inWin = 0; $first = [long]::MaxValue
        foreach ($r in $rows) {
            $endT = $r.TimeUtc.Ticks
            if ($endT -lt $first) { $first = $endT }
            $startT = $Intervals.StartByEnd[[string]$endT]
            if (($endT -gt $s) -and ($startT -lt $e)) { $inWin++; $sent += $r.BytesSent; $recv += $r.BytesRecvd }
        }
        $complete = ($ParseStatus -ceq 'parsed') -and ($FocusCoverage.Status -ceq 'covered')
        $v = 'observed_zero'
        if (-not $parsable) { $v = 'parse_failed' }
        elseif (($sent + $recv) -gt 0) { $v = 'observed_nonzero' }
        elseif ($FocusCoverage.Status -cne 'covered') { $v = $FocusCoverage.Status }
        elseif ($inWin -eq 0) { $v = 'no_target_record' }
        elseif ($ParseStatus -cne 'parsed') { $v = 'insufficient_evidence' }
        $t = 'undeterminable'
        if ($parsable -and (($sent + $recv) -gt 0)) { $t = 'overlaps' } elseif ($complete) { $t = 'no_overlap' }
        $rr = 'none'
        $leaf = $app.Substring($app.LastIndexOf('\') + 1)
        foreach ($root in @($LauncherRoots)) { if (($root -is [string]) -and ($root.Length -gt 0) -and (Test-SraPathBelow $app $root)) { $rr = 'launcher_path_match' } }
        if ($rr -ceq 'none') { foreach ($n in @($LauncherNames)) { if (($n -is [string]) -and [string]::Equals($leaf, $n, [StringComparison]::OrdinalIgnoreCase)) { $rr = 'name_only_match' } } }
        if (($rr -ceq 'none') -and ($first -gt $s) -and ($first -le $e)) { $rr = 'unverified_candidate' }
        $out.Add([pscustomobject]@{
                App = $app; V = $v; T = $t; R = $rr; CompleteForTarget = $complete
                Anomaly = 'undeterminable'; AnomalyReason = 'criteria not decided before U-5 (design v0.4 sec. 7.2a)'
                BytesSentInFocus = $sent; BytesRecvdInFocus = $recv; RowsInFocus = $inWin
            })
    }
    return @($out.ToArray())
}

function Get-SraUnattributedUsage($Usage, $IdMap, $Intervals, $Window, $AllRowsRead) {
    # Unattributed traffic (B4 contract r3 sec. 3.3; private output only): usage records whose AppId did not resolve to
    # an application (App = $null). Each record is counted ONCE, whatever its UserId (an unresolved UserId alone never
    # adds a record). BytesSent / BytesRecvd are kept apart; the whole table and the window are kept apart; records and
    # distinct AppIds are kept apart. A record belongs to the window when its interval [start, end) overlaps it, the
    # same rule as Get-SraTargetObservations; a record that overlaps the window only partly is counted IN FULL (SRUM
    # gives one total per interval). Reasons per distinct AppId come from the IdMap classification (B4-R06).
    # Never a V / T / R target. $null when the usage or the IdMap classification is missing; Window = $null when the
    # window or the intervals are missing (unknown, never 0). AllRowsRead (B4-R09): $true only when the caller states
    # that every usage record was read (no ESE-dropped or malformed record); otherwise the counts are OBSERVED values,
    # not the totals of the table.
    if (($null -eq $Usage) -or ($null -eq (Get-SraProp $IdMap 'Entries'))) { return $null }
    $ent = $IdMap.Entries
    $sb = Get-SraProp $Intervals 'StartByEnd'
    $hasWin = ($null -ne $Window) -and ($null -ne $sb)
    $acc = @{}
    foreach ($sc in @('whole', 'window')) { $acc[$sc] = @{ Records = 0; Sent = [long]0; Recv = [long]0; Ids = @{} } }
    foreach ($r in @(Get-SraProp $Usage 'Rows')) {
        if ($null -eq $r) { continue }
        if ($null -ne (Get-SraProp $r 'App')) { continue }
        $scopes = @('whole')
        if ($hasWin) {
            $endT = $r.TimeUtc.Ticks; $startT = $sb[[string]$endT]
            if (($null -ne $startT) -and ($endT -gt $Window.Start.Ticks) -and ($startT -lt $Window.End.Ticks)) { $scopes += 'window' }
        }
        foreach ($sc in $scopes) {
            $b = $acc[$sc]
            $b['Records'] = $b['Records'] + 1; $b['Sent'] = $b['Sent'] + [long]$r.BytesSent; $b['Recv'] = $b['Recv'] + [long]$r.BytesRecvd
            $b['Ids'][[string]$r.AppId] = $true
        }
    }
    $res = @{}
    foreach ($sc in @('whole', 'window')) {
        $res[$sc] = $null
        if (($sc -ceq 'window') -and -not $hasWin) { continue }
        $b = $acc[$sc]
        $reasons = [ordered]@{ missing = 0; duplicate = 0; decode_failed = 0; known_unmapped_1 = 0; known_unmapped_2 = 0; known_unmapped_other = 0; unknown_type = 0; kind_mismatch = 0 }
        foreach ($k in @($b['Ids'].Keys)) { $why = Get-SraUnresolvedReason $ent $k; $reasons[$why] = $reasons[$why] + 1 }
        $res[$sc] = [pscustomobject]@{ Records = [int]$b['Records']; AppIds = [int]$b['Ids'].Count; BytesSent = [long]$b['Sent']; BytesRecvd = [long]$b['Recv']; AppIdReasons = [pscustomobject]$reasons }
    }
    return [pscustomobject]@{ Whole = $res['whole']; Window = $res['window']; PartialOverlapCountedInFull = $true; AllRowsRead = ($AllRowsRead -eq $true) }
}

function Get-SraGapDetail($Intervals, $Window) {
    # Time coverage detail of a window (B4 contract r3 sec. 3.3; record / display only). Uses the intervals of
    # Get-SraIntervals unchanged (same tolerance); Get-SraCoverage and the V / T values are NOT changed by it.
    # Three quantities, kept apart and never summed:
    #   InternalStretches / InternalTicks: gaps between two records (a step longer than the tolerance) that overlap the
    #     window, and the time of that overlap. Whether a gap is jitter of the write interval or lost records is NOT
    #     decided here (B4-R07).
    #   TicksAfterNewestRecord: window time after the end of the newest record (not observed in this database; the
    #     reason is not decided, and it is NOT called "after acquisition": the acquisition time is unknown, B4-R05).
    #   TicksBeforeOldestRecord: window time before the ESTIMATED start of the oldest interval (Intervals.OldestStartTicks
    #     = the oldest TimeStamp minus the tolerance, B4-R10); it is not the oldest TimeStamp itself.
    # Minutes are given exactly (double) and rounded UP (int) for the shared count. $null when there is no record or
    # no window (unknown, never 0).
    $n = Get-SraProp $Intervals 'Count'
    if (($null -eq $Window) -or -not ($n -is [int]) -or ($n -lt 1)) { return $null }
    $s = $Window.Start.Ticks; $e = $Window.End.Ticks
    $stretches = 0; $gapT = [long]0
    foreach ($g in @($Intervals.Gaps)) {
        if ($null -eq $g) { continue }
        if (($g.StartTicks -lt $e) -and ($g.EndTicks -gt $s)) {
            $stretches++
            $a = [long]$g.StartTicks; if ($s -gt $a) { $a = $s }
            $z = [long]$g.EndTicks; if ($e -lt $z) { $z = $e }
            $gapT += ($z - $a)
        }
    }
    $after = [long]0; $from = [long]$Intervals.NewestEndTicks; if ($s -gt $from) { $from = $s }; if ($e -gt $from) { $after = $e - $from }
    $before = [long]0; $to = [long]$Intervals.OldestStartTicks; if ($e -lt $to) { $to = $e }; if ($to -gt $s) { $before = $to - $s }
    $m = [long]600000000
    $gapUp = [long](($gapT - ($gapT % $m)) / $m); if (($gapT % $m) -ne 0) { $gapUp++ }
    return [pscustomobject]@{
        InternalStretches = [int]$stretches; InternalTicks = $gapT; InternalMinutes = [double]$gapT / $m; InternalMinutesRoundedUp = [int]$gapUp
        TicksAfterNewestRecord = $after; MinutesAfterNewestRecord = [double]$after / $m
        TicksBeforeOldestRecord = $before; MinutesBeforeOldestRecord = [double]$before / $m
        NewestRecordEndUtc = [DateTime]::SpecifyKind([DateTime]::new([long]$Intervals.NewestEndTicks), [DateTimeKind]::Utc)
    }
}

function Get-SraSourceLastWriteReference($ManifestFiles, $NewestRecordEndUtc) {
    # REFERENCE ONLY (B4-R05). B2's manifest records per file "source_last_write_utc": the last write time of the
    # source file B2 read. It is NOT the acquisition time and is never used for coverage or any status. The
    # acquisition time stays unknown ($null) until a trusted record exists. NewestRecordAfterSourceLastWrite compares
    # the end of the newest record (read as UTC; that reading is NOT confirmed) with SRUDB.dat's value: $true / $false,
    # $null when either side is unknown (missing, malformed, or more than one SRUDB.dat entry).
    $lw = $null
    $hits = @(@($ManifestFiles) | Where-Object { ($null -ne $_) -and ((Get-SraProp $_ 'name') -is [string]) -and [string]::Equals([string](Get-SraProp $_ 'name'), 'SRUDB.dat', [StringComparison]::OrdinalIgnoreCase) })
    if ($hits.Count -eq 1) {
        $v = Get-SraProp $hits[0] 'source_last_write_utc'
        if (($v -is [string]) -and ($v -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z\z')) { $c = ConvertTo-SraUtc $v; if ($c.Ok) { $lw = $c.Value } }
    }
    $nr = $null; if ($NewestRecordEndUtc -is [DateTime]) { $nr = $NewestRecordEndUtc }
    $after = $null; if (($null -ne $lw) -and ($null -ne $nr)) { $after = ($nr.Ticks -gt $lw.Ticks) }
    return [pscustomobject]@{ SrudbSourceLastWriteUtc = $lw; NewestRecordEndUtc = $nr; NewestRecordAfterSourceLastWrite = $after; AcquisitionTimeUtc = $null; UtcReadingConfirmed = $false }
}

function Sort-SraOrdinal {
    # Pipeline helper: strings in ordinal order (culture-independent).
    $all = [System.Collections.Generic.List[string]]::new()
    foreach ($x in $input) { $all.Add([string]$x) }
    $arr = $all.ToArray()
    [Array]::Sort($arr, [StringComparer]::Ordinal)
    return $arr
}

function Get-SraAnalysis($Inputs) {
    # M1 pipeline over already-read rows (no I/O): IdMap join, parse status, intervals, coverage, per-row usage
    # and per-target observations. Inputs: IdMapRows, UsageRows, IdTypeKinds, ToleranceMinutes, FocusStart,
    # FocusEnd, WideStart / WideEnd (optional), LauncherRoots, LauncherNames, IdTypeKnownUnmapped (optional),
    # ParseFacts (DatabasePresent, EnvironmentSupported, ReadFailed, HeaderReadable, EseState, TablesFound, EseRowsUnreadable).
    # UnresolvedIds for parse_status (S2.5 fix): IdMap rows that are structurally unusable whether referenced or not
    # (invalid key, duplicated IdIndex, unknown IdType, mapped type not decodable) + distinct unresolved AppIds +
    # distinct unresolved UserIds referenced by usage rows. Only known-unmapped rows (IdType 1 / 2) that NO usage row
    # references are left out (counted as IdMapRowsUnreferencedKnownUnmapped); a referenced one stays unresolved.
    $f = Test-SraTimeWindow (Get-SraProp $Inputs 'FocusStart') (Get-SraProp $Inputs 'FocusEnd')
    if (-not $f.Ok) { return (New-SraResult $false ('FOCUS_' + $f.Code) $null) }
    $wide = $null
    if ($null -ne (Get-SraProp $Inputs 'WideStart')) {
        $w = Test-SraTimeWindow (Get-SraProp $Inputs 'WideStart') (Get-SraProp $Inputs 'WideEnd')
        if (-not $w.Ok) { return (New-SraResult $false ('WIDE_' + $w.Code) $null) }
        if (($w.Value.Start -gt $f.Value.Start) -or ($w.Value.End -lt $f.Value.End)) { return (New-SraResult $false 'WIDE_NOT_CONTAINING_FOCUS' $null) }
        $wide = $w.Value
    }
    $tol = Get-SraProp $Inputs 'ToleranceMinutes'
    if (-not ($tol -is [int])) { return (New-SraResult $false 'TOLERANCE_RANGE' $null) }
    $idmap = Get-SraIdMap (Get-SraProp $Inputs 'IdMapRows') (Get-SraProp $Inputs 'IdTypeKinds') (Get-SraProp $Inputs 'IdTypeKnownUnmapped')
    $usage = Get-SraUsageRows (Get-SraProp $Inputs 'UsageRows') $idmap
    $notRef = 0; $notRefKnown = 0
    foreach ($k in @($idmap.Entries.Keys)) {
        if (-not $usage.Referenced.ContainsKey($k)) { $notRef++; if ($idmap.Entries[$k].Status -ceq 'known_unmapped') { $notRefKnown++ } }
    }
    $idmapBad = $idmap.InvalidRows + $idmap.DuplicateRows + $idmap.UnknownTypeRows + $idmap.DecodeFailedRows
    $pf = Get-SraProp $Inputs 'ParseFacts'
    $status = Get-SraParseStatus ([pscustomobject]@{
            DatabasePresent = (Get-SraProp $pf 'DatabasePresent'); EnvironmentSupported = (Get-SraProp $pf 'EnvironmentSupported'); ReadFailed = (Get-SraProp $pf 'ReadFailed'); HeaderReadable = (Get-SraProp $pf 'HeaderReadable')
            EseState = (Get-SraProp $pf 'EseState'); TablesFound = (Get-SraProp $pf 'TablesFound'); EseRowsUnreadable = (Get-SraProp $pf 'EseRowsUnreadable')
            RowsUnreadable = $usage.RowsUnreadable; UnresolvedIds = ($idmapBad + $usage.UnresolvedAppIds + $usage.UnresolvedUserIds)
        })
    $iv = Get-SraIntervals @($usage.Rows | ForEach-Object { $_.TimeUtc }) $tol
    if (-not $iv.Ok) { return $iv }
    $fc = Get-SraCoverage $iv.Value $f.Value
    $wc = $null
    if ($null -ne $wide) { $wc = Get-SraCoverage $iv.Value $wide }
    $targets = Get-SraTargetObservations $usage $iv.Value $f.Value $fc $status (Get-SraProp $Inputs 'LauncherRoots') (Get-SraProp $Inputs 'LauncherNames')
    # B4-R09: unattributed traffic is known only when the usage table was read (parse_status parsed / partially_parsed);
    # a missing database, a dirty database, missing tables or a Jet failure leave it unknown ($null), never 0 / false.
    # Records dropped by the ESE scan or malformed rows make the counts observed values only (AllRowsRead = $false).
    # A partially_parsed status caused only by unresolved IdMap entries keeps the observed traffic as complete.
    $unattr = $null
    if (@('parsed', 'partially_parsed') -ccontains $status) {
        $eseDrop = Get-SraProp $pf 'EseRowsUnreadable'
        $allRead = ($usage.RowsUnreadable -eq 0) -and ($eseDrop -is [int]) -and ($eseDrop -eq 0)
        $unattr = Get-SraUnattributedUsage $usage $idmap $iv.Value $f.Value $allRead
    }
    $gapDetail = Get-SraGapDetail $iv.Value $f.Value
    $rowsOut = @($usage.Rows | ForEach-Object {
            [pscustomobject]@{
                interval_start_utc = [DateTime]::SpecifyKind([DateTime]::new($iv.Value.StartByEnd[[string]$_.TimeUtc.Ticks]), [DateTimeKind]::Utc)
                interval_end_utc = $_.TimeUtc; app = $_.App; app_id = $_.AppId; user_sid = $_.User; user_id = $_.UserId
                bytes_sent = $_.BytesSent; bytes_recvd = $_.BytesRecvd
            }
        })
    return (New-SraResult $true 'OK' ([pscustomobject]@{
                ParseStatus = $status; Rows = $rowsOut; Targets = $targets
                RowsRead = @($usage.Rows).Count; RowsUnreadable = $usage.RowsUnreadable
                UnresolvedIdMapRows = $idmapBad; UnresolvedAppIds = $usage.UnresolvedAppIds; UnresolvedUserIds = $usage.UnresolvedUserIds
                EseRowsUnreadable = (Get-SraProp $pf 'EseRowsUnreadable')
                IdResolution = [pscustomobject]([ordered]@{
                        idmap_rows_total = $idmap.RowsTotal; idmap_rows_resolved = $idmap.ResolvedRows; idmap_rows_unreferenced = $notRef
                        idmap_rows_unreferenced_known_unmapped = $notRefKnown; idmap_rows_known_unmapped = $idmap.KnownUnmappedRows
                        idmap_rows_invalid = $idmap.InvalidRows; idmap_rows_decode_failed = $idmap.DecodeFailedRows; idmap_rows_unknown_type = $idmap.UnknownTypeRows
                        idmap_duplicate_indexes = $idmap.DuplicateIndexes; idmap_duplicate_rows = $idmap.DuplicateRows
                        usage_rows_with_unresolved_id = $usage.RowsWithUnresolvedId
                        unresolved_ref_missing = $usage.UnresolvedReasons.missing; unresolved_ref_duplicate = $usage.UnresolvedReasons.duplicate
                        unresolved_ref_decode_failed = $usage.UnresolvedReasons.decode_failed; unresolved_ref_known_unmapped_1 = $usage.UnresolvedReasons.known_unmapped_1
                        unresolved_ref_known_unmapped_2 = $usage.UnresolvedReasons.known_unmapped_2; unresolved_ref_known_unmapped_other = $usage.UnresolvedReasons.known_unmapped_other
                        unresolved_ref_unknown_type = $usage.UnresolvedReasons.unknown_type; unresolved_ref_kind_mismatch = $usage.UnresolvedReasons.kind_mismatch
                    })
                FocusCoverage = $fc; WideCoverage = $wc; GapCount = @($iv.Value.Gaps).Count
                Unattributed = $unattr; FocusGapDetail = $gapDetail
                # CR-1a: the windows and the tolerance actually used above (validated UTC values; WideWindow $null = not given)
                FocusWindow = $f.Value; WideWindow = $wide; ToleranceMinutes = $tol
            }))
}

function Test-SraSrumFileName($Name) {
    # SRUM file names allowed in srum_files/ (design v0.2 sec. 5.1): SRUDB.dat, SRU.chk, SRU*.log, SRU*.jrs,
    # SRUDB.jfm ("*" = letters / digits only). Independent of the preservation module.
    return (($Name -is [string]) -and ($Name -imatch '^(SRUDB\.dat|SRU\.chk|SRU[A-Za-z0-9]*\.log|SRU[A-Za-z0-9]*\.jrs|SRUDB\.jfm)\z'))
}

function ConvertFrom-SraIndexText($Text) {
    # srum_index_sha256.txt (design v0.4 sec. 4.1): lines "<lower-case sha256><2 spaces><relpath>", LF, final LF,
    # "/"-separated plain relpaths, strictly ascending ordinal order, no duplicate (ignoring case).
    if (-not ($Text -is [string]) -or ($Text.Length -eq 0) -or -not $Text.EndsWith("`n") -or ($Text.IndexOf("`r") -ge 0)) { return (New-SraResult $false 'INDEX_TEXT_FORMAT' $null) }
    $entries = [System.Collections.Generic.List[object]]::new()
    $prev = $null; $seen = @{}
    foreach ($l in $Text.Substring(0, $Text.Length - 1).Split("`n")) {
        $mt = [regex]::Match($l, '^([0-9a-f]{64})  ([A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*)\z')
        if (-not $mt.Success) { return (New-SraResult $false 'INDEX_LINE_FORMAT' $null) }
        $rel = $mt.Groups[2].Value
        foreach ($seg in $rel.Split('/')) { if ($seg.EndsWith('.')) { return (New-SraResult $false 'INDEX_LINE_FORMAT' $null) } }
        if ($seen.ContainsKey($rel.ToLowerInvariant())) { return (New-SraResult $false 'INDEX_DUPLICATE' $null) }
        if (($null -ne $prev) -and ([string]::CompareOrdinal($prev, $rel) -ge 0)) { return (New-SraResult $false 'INDEX_ORDER' $null) }
        $seen[$rel.ToLowerInvariant()] = $true; $prev = $rel
        $entries.Add([pscustomobject]@{ Sha256 = $mt.Groups[1].Value; RelPath = $rel })
    }
    return (New-SraResult $true 'OK' @($entries.ToArray()))
}

function Test-SraPreservedSet($Facts) {
    # Independent preserved-set decision (design v0.4 sec. 4.2; B4 contract sec. 2.3, 3.4). Facts:
    #   ManifestCopyStatus (manifest's own value), IndexText ($null when the hash list is absent), Listing (entries
    #   {RelPath ("/"); Kind 'File' | 'Directory' | 'Other'} of <case>_srum\), Hashes (IDictionary relpath -> SHA-256
    #   computed by THIS component), ActualIndexSha256 (computed), ExternalIndexSha256 ($null = no external record).
    # Complete only if all five conditions hold. Reasons are internal diagnostic strings (private output only).
    $reasons = [System.Collections.Generic.List[string]]::new()
    $cs = Get-SraProp $Facts 'ManifestCopyStatus'
    if ($cs -cne 'complete') { $reasons.Add('manifest copy_status is not complete') }
    $listing = @(Get-SraProp $Facts 'Listing'); $hashes = Get-SraProp $Facts 'Hashes'
    $expected = [System.Collections.Generic.List[string]]::new()
    $manifestPresent = $false; $unexpected = 0; $partial = 0
    foreach ($e in $listing) {
        $rel = Get-SraProp $e 'RelPath'; $kind = Get-SraProp $e 'Kind'
        if (-not ($rel -is [string])) { $unexpected++; continue }
        $leaf = $rel.Substring($rel.LastIndexOf('/') + 1)
        if ($leaf.StartsWith('.partial-', [StringComparison]::OrdinalIgnoreCase)) { $partial++; continue }
        if (($kind -ceq 'Directory') -and ($rel -ceq 'srum_files')) { continue }
        if ($kind -cne 'File') { $unexpected++; continue }
        if ($rel -ceq 'srum_index_sha256.txt') { continue }
        if ($rel -ceq 'srum_manifest.json') { $manifestPresent = $true; $expected.Add($rel); continue }
        if (@('vss_intent.json', 'vss_created.json', 'vss_deleted.json') -ccontains $rel) { $expected.Add($rel); continue }
        if ($rel.StartsWith('srum_files/', [StringComparison]::Ordinal) -and (Test-SraSrumFileName $rel.Substring(11))) { $expected.Add($rel); continue }
        $unexpected++
    }
    if ($partial -gt 0) { $reasons.Add('.partial-* file present') }
    if ($unexpected -gt 0) { $reasons.Add('unexpected item present') }
    $indexText = Get-SraProp $Facts 'IndexText'
    $incompleteIndexMissing = $false
    $srudb = $false
    if ($null -eq $indexText) {
        $reasons.Add('hash list missing')
        if ($manifestPresent) { $incompleteIndexMissing = $true }
    } else {
        $ix = ConvertFrom-SraIndexText $indexText
        if (-not $ix.Ok) { $reasons.Add('hash list malformed') }
        else {
            $listed = @{}
            foreach ($en in @($ix.Value)) {
                $listed[$en.RelPath] = $true
                $actual = $null
                if (($null -ne $hashes) -and ($hashes -is [System.Collections.IDictionary]) -and $hashes.Contains($en.RelPath)) { $actual = $hashes[$en.RelPath] }
                if ($actual -cne $en.Sha256) { $reasons.Add('hash mismatch or file missing') }
                elseif ($en.RelPath -ceq 'srum_files/SRUDB.dat') { $srudb = $true }
                if ($en.RelPath -ceq 'srum_index_sha256.txt') { $reasons.Add('hash list lists itself') }
            }
            foreach ($x in $expected) { if (-not $listed.ContainsKey($x)) { $reasons.Add('file not in hash list') } }
        }
    }
    $ext = Get-SraProp $Facts 'ExternalIndexSha256'
    $anchorMissing = $false
    if ($null -eq $ext) { $anchorMissing = $true }
    elseif ((Get-SraProp $Facts 'ActualIndexSha256') -cne $ext) { $reasons.Add('external record does not match the hash list') }
    $uniq = @($reasons.ToArray() | Select-Object -Unique)
    return [pscustomobject]@{
        Complete = ($uniq.Count -eq 0); IncompleteIndexMissing = $incompleteIndexMissing; IndexAnchorMissing = $anchorMissing
        SrudbPresent = $srudb; ManifestCopyStatus = $cs; Reasons = $uniq
    }
}

function ConvertFrom-SraEseHeader($Bytes) {
    # ESE database header (first page of the working copy): signature 0x89ABCDEF at offset 4, database state at
    # offset 52 (2 dirty shutdown, 3 clean shutdown), page size at offset 236 (to be confirmed with the synthetic
    # test). -> ese_state (design v0.4 sec. 2.1 item 3): clean / dirty / unknown / unreadable_header.
    if (-not ($Bytes -is [byte[]]) -or ($Bytes.Length -lt 240)) { return [pscustomobject]@{ EseState = 'unreadable_header'; PageSize = $null; Readable = $false } }
    if ([BitConverter]::ToUInt32($Bytes, 4) -ne [uint32]2309737967) { return [pscustomobject]@{ EseState = 'unreadable_header'; PageSize = $null; Readable = $false } }
    $state = [BitConverter]::ToUInt32($Bytes, 52)
    $es = 'unknown'
    if ($state -eq 3) { $es = 'clean' } elseif ($state -eq 2) { $es = 'dirty' }
    $ps = [int][BitConverter]::ToUInt32($Bytes, 236)
    if (@(2048, 4096, 8192, 16384, 32768) -notcontains $ps) { $ps = $null }
    return [pscustomobject]@{ EseState = $es; PageSize = $ps; Readable = $true }
}

function ConvertFrom-SraRecoveryDbHeader($Bytes) {
    # PURE (RECOVERY-002): the database header fields the recovery pre-check needs (first page of the VERIFIED WORKING COPY):
    # magic at offset 4, state at 52 (2 dirty shutdown, 3 clean shutdown), log signature at 108 (28 bytes), page size at
    # 236, required log generations at 296 (lowest) / 300 (highest). Offsets confirmed against the engine's own header dump
    # on synthetic databases (esent 10.0.19041) in PM-SRUMA-RECOVERY-001. ConvertFrom-SraEseHeader is left unchanged.
    $bad = [pscustomobject]@{ Readable = $false; EseState = 'unreadable_header'; PageSize = $null; LogSignature = $null; RequiredMin = $null; RequiredMax = $null }
    if (-not ($Bytes -is [byte[]]) -or ($Bytes.Length -lt 304)) { return $bad }
    if ([BitConverter]::ToUInt32($Bytes, 4) -ne [uint32]2309737967) { return $bad }
    $st = [BitConverter]::ToUInt32($Bytes, 52)
    $es = 'unknown'; if ($st -eq 3) { $es = 'clean' } elseif ($st -eq 2) { $es = 'dirty' }
    $ps = [int][BitConverter]::ToUInt32($Bytes, 236); if (@(2048, 4096, 8192, 16384, 32768) -notcontains $ps) { $ps = $null }
    return [pscustomobject]@{ Readable = $true; EseState = $es; PageSize = $ps; LogSignature = ([BitConverter]::ToString($Bytes, 108, 28))
        RequiredMin = [long][BitConverter]::ToUInt32($Bytes, 296); RequiredMax = [long][BitConverter]::ToUInt32($Bytes, 300) }
}

function ConvertFrom-SraLogHeader($Bytes) {
    # PURE: transaction log header: generation at offset 4, log signature at 44 (28 bytes). Only the first bytes of a log
    # are ever read (the caller reads one header page), never the whole file.
    $bad = [pscustomobject]@{ Readable = $false; Generation = $null; LogSignature = $null }
    if (-not ($Bytes -is [byte[]]) -or ($Bytes.Length -lt 72)) { return $bad }
    $gen = [long][BitConverter]::ToUInt32($Bytes, 4)
    if (($gen -lt 1) -or ($gen -gt 2147483647)) { return $bad }
    return [pscustomobject]@{ Readable = $true; Generation = $gen; LogSignature = ([BitConverter]::ToString($Bytes, 44, 28)) }
}

function ConvertFrom-SraChkHeader($Bytes) {
    # PURE: checkpoint file: checkpoint generation at offset 16, log signature at 20 (28 bytes).
    $bad = [pscustomobject]@{ Readable = $false; Generation = $null; LogSignature = $null }
    if (-not ($Bytes -is [byte[]]) -or ($Bytes.Length -lt 48)) { return $bad }
    return [pscustomobject]@{ Readable = $true; Generation = [long][BitConverter]::ToUInt32($Bytes, 16); LogSignature = ([BitConverter]::ToString($Bytes, 20, 28)) }
}

function Get-SraRecoveryFileRole($Name) {
    # PURE: role of an allow-listed SRUM file name for the recovery pre-check (names compared without regard to case, like the
    # file system). Only current_log and numbered_log are transaction log GENERATIONS; the checkpoint, reserve logs, the temp
    # log and the flush map are recovery inputs but never counted as generations (J handoff). Anything else: 'other'.
    if (-not ($Name -is [string])) { return 'other' }
    if ($Name -ieq 'SRUDB.dat') { return 'database' }
    if ($Name -ieq 'SRU.chk') { return 'checkpoint' }
    if ($Name -ieq 'SRU.log') { return 'current_log' }
    if ($Name -ieq 'SRUtmp.log') { return 'temp_log' }
    if ($Name -ieq 'SRUDB.jfm') { return 'flush_map' }
    if ($Name -imatch '^SRU[0-9A-F]{5}\.log\z') { return 'numbered_log' }
    if ($Name -imatch '^SRUres[0-9A-F]{5}\.jrs\z') { return 'reserve_log' }
    return 'other'
}

function Test-SraRecoverySet($Db, $Files) {
    # PURE decision BEFORE any recovery call. $Db: ConvertFrom-SraRecoveryDbHeader value of the verified working copy.
    # $Files: the verified recovery inputs, each {Name; Header} (Header = ConvertFrom-SraLogHeader / ConvertFrom-SraChkHeader
    # value for logs / the checkpoint, $null for the other roles). OK only if ALL hold: database dirty, page size known,
    # required range valid; no input of an unknown role; exactly one current log; every log header readable with the
    # database's log signature; a numbered log's name equals its generation; generations unique and contiguous; the current
    # log is the newest generation; the database's required range lies inside the available generations; the checkpoint (when
    # preserved) is readable, has the same signature and points inside the available generations. A missing checkpoint is
    # accepted (replay from the oldest preserved log; shown by the synthetic test). Returns New-SraResult: Ok / Code (fixed RCV_ code) / Value (number of generations).
    if (($null -eq $Db) -or ($Db.Readable -ne $true) -or ($Db.EseState -cne 'dirty') -or ($null -eq $Db.PageSize)) { return (New-SraResult $false 'RCV_DB_HEADER_UNUSABLE' $null) }
    if ((-not ($Db.RequiredMin -is [long])) -or (-not ($Db.RequiredMax -is [long])) -or ($Db.RequiredMin -lt 1) -or ($Db.RequiredMax -lt $Db.RequiredMin)) { return (New-SraResult $false 'RCV_DB_HEADER_UNUSABLE' $null) }
    $gens = [System.Collections.Generic.HashSet[long]]::new(); $cur = $null; $curCount = 0; $chk = $null; $chkCount = 0; $min = [long]0; $max = [long]0
    foreach ($f in @($Files | Where-Object { $null -ne $_ })) {
        $role = Get-SraRecoveryFileRole $f.Name
        if (($role -ceq 'other') -or ($role -ceq 'database')) { return (New-SraResult $false 'RCV_LOG_SET_UNEXPECTED' $null) }
        if ($role -ceq 'checkpoint') { $chk = $f.Header; $chkCount++; continue }
        if (($role -cne 'current_log') -and ($role -cne 'numbered_log')) { continue }
        $h = $f.Header
        if (($null -eq $h) -or ($h.Readable -ne $true)) { return (New-SraResult $false 'RCV_LOG_HEADER_UNREADABLE' $null) }
        if ($h.LogSignature -cne $Db.LogSignature) { return (New-SraResult $false 'RCV_LOG_SIGNATURE_MISMATCH' $null) }
        if ($role -ceq 'numbered_log') { if ([long]('0x' + $f.Name.Substring(3, 5)) -ne $h.Generation) { return (New-SraResult $false 'RCV_LOG_SEQUENCE_INVALID' $null) } }
        else { $cur = $h; $curCount++ }
        if (-not $gens.Add($h.Generation)) { return (New-SraResult $false 'RCV_LOG_SEQUENCE_INVALID' $null) }
        if (($gens.Count -eq 1) -or ($h.Generation -lt $min)) { $min = $h.Generation }
        if (($gens.Count -eq 1) -or ($h.Generation -gt $max)) { $max = $h.Generation }
    }
    if ($curCount -eq 0) { return (New-SraResult $false 'RCV_CURRENT_LOG_MISSING' $null) }
    if (($curCount -ne 1) -or ($chkCount -gt 1)) { return (New-SraResult $false 'RCV_LOG_SET_UNEXPECTED' $null) }
    if (($max - $min + 1) -ne $gens.Count) { return (New-SraResult $false 'RCV_LOG_SEQUENCE_INVALID' $null) }
    if ($cur.Generation -ne $max) { return (New-SraResult $false 'RCV_LOG_SEQUENCE_INVALID' $null) }
    if (($Db.RequiredMin -lt $min) -or ($Db.RequiredMax -gt $max)) { return (New-SraResult $false 'RCV_REQUIRED_LOG_MISSING' $null) }
    if ($chkCount -eq 1) {
        if (($null -eq $chk) -or ($chk.Readable -ne $true) -or ($chk.LogSignature -cne $Db.LogSignature) -or ($chk.Generation -lt $min) -or ($chk.Generation -gt $max)) { return (New-SraResult $false 'RCV_CHECKPOINT_MISMATCH' $null) }
    }
    return (New-SraResult $true 'OK' ([int]$gens.Count))
}

function Get-SraLogSetText($Entries) {
    # PURE (common contract PM-SRUM-RECOVERY-CONTRACT-001 FINAL-R1 sec. 13): the canonical text of the recovery input set.
    # $Entries: {Sha256; RelPath} rows of a VERIFIED hash list (ConvertFrom-SraIndexText: strictly ascending ordinal order of
    # the relative path, no duplicate ignoring case). Selected: rows directly below "srum_files/" (prefix compared WITH case)
    # whose name is on the SRUM allow-list (Test-SraSrumFileName, without case) and is not SRUDB.dat (without case). Rows keep
    # the list's order (ordinal by relative path, never by hash); each becomes "<sha256><2 spaces><relative path as listed><LF>".
    # The order and the uniqueness are checked again here: a list that is not in order is refused, never re-sorted.
    # Returns {Ok; Text; Count}; no row: Text $null, Count 0 (the caller records SHA null, count 0). The SHA-256 of the
    # UTF-8 bytes (no BOM) of Text is taken by the caller (I/O); this function has no hashing.
    $rows = [System.Collections.Generic.List[string]]::new(); $prev = $null; $seen = @{}
    foreach ($e in @($Entries | Where-Object { $null -ne $_ })) {
        $rel = Get-SraProp $e 'RelPath'; $sha = Get-SraProp $e 'Sha256'
        if ((-not ($rel -is [string])) -or (-not ($sha -is [string])) -or ($sha -cnotmatch '^[0-9a-f]{64}\z')) { return [pscustomobject]@{ Ok = $false; Text = $null; Count = 0 } }
        if (($null -ne $prev) -and ([string]::CompareOrdinal($prev, $rel) -ge 0)) { return [pscustomobject]@{ Ok = $false; Text = $null; Count = 0 } }
        if ($seen.ContainsKey($rel.ToLowerInvariant())) { return [pscustomobject]@{ Ok = $false; Text = $null; Count = 0 } }
        $seen[$rel.ToLowerInvariant()] = $true; $prev = $rel
        if (-not $rel.StartsWith('srum_files/', [StringComparison]::Ordinal)) { continue }
        $name = $rel.Substring(11)
        if (($name.IndexOf('/') -ge 0) -or (-not (Test-SraSrumFileName $name)) -or ($name -ieq 'SRUDB.dat')) { continue }
        $rows.Add($sha + '  ' + $rel + "`n")
    }
    if ($rows.Count -eq 0) { return [pscustomobject]@{ Ok = $true; Text = $null; Count = 0 } }
    return [pscustomobject]@{ Ok = $true; Text = ([string]::Concat($rows.ToArray())); Count = [int]$rows.Count }
}

function Test-SraRecoveryLimits($InputBytes, $DatabaseBytes, $FreeBytes) {
    # PURE resource rule for the recovery inputs (sec. 19). $InputBytes: sizes of the recovery inputs (without the database).
    # Limits: at most 1024 inputs; each at most 64 MiB; together at most 1 GiB. SRUM transaction logs are 64 KiB files and a
    # live set holds a handful of them (E-015: 11 inputs, 64 KiB logs), so these limits are about three orders of magnitude
    # above a normal set while still bounding the copy, the hashing and the replay. Free space on the work volume must cover
    # the inputs, one more database size (growth while replaying) and 64 MiB of slack. 'OK' or a fixed RCV_ code.
    $n = 0; $total = [long]0
    foreach ($b in @($InputBytes | Where-Object { $null -ne $_ })) {
        if ((-not (($b -is [int]) -or ($b -is [long]))) -or ($b -lt 0)) { return 'RCV_INPUT_LIMIT' }
        if ($b -gt 67108864) { return 'RCV_INPUT_LIMIT' }
        $n++; $total += [long]$b
    }
    if (($n -gt 1024) -or ($total -gt 1073741824)) { return 'RCV_INPUT_LIMIT' }
    if ((-not (($DatabaseBytes -is [int]) -or ($DatabaseBytes -is [long]))) -or ($DatabaseBytes -lt 0)) { return 'RCV_INPUT_LIMIT' }
    if ((-not (($FreeBytes -is [int]) -or ($FreeBytes -is [long]))) -or ($FreeBytes -lt ($total + [long]$DatabaseBytes + 67108864))) { return 'RCV_FREE_SPACE' }
    return 'OK'
}

function Test-SraPathInRoots($Path, $Roots) {
    # PURE: $true when $Path equals one of $Roots or lies below it (ordinal, without case; a trailing "\" is ignored).
    if (-not ($Path -is [string])) { return $true }
    $p = $Path.TrimEnd('\')
    foreach ($r in @($Roots | Where-Object { ($_ -is [string]) -and ($_.Trim().Length -gt 0) })) {
        $x = $r.TrimEnd('\')
        if ([string]::Equals($p, $x, [StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($x + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Test-SraFileHandleFacts($Facts) {
    # PURE (RECOVERY-002-R2, R1-D1): what Get-SraFileHandleFacts returned for an open file -> $true ONLY for a regular file
    # with exactly ONE name: the facts are present, the attributes are an integer without the directory (0x10), device (0x40)
    # or reparse-point (0x400) bit, and the number of links is the integer 1. A failed call ($null), 0 links, 2 or more
    # links, a value of another kind or anything missing is $false ("not confirmed").
    if ($null -eq $Facts) { return $false }
    $a = Get-SraProp $Facts 'Attributes'; $n = Get-SraProp $Facts 'Links'
    if ((-not ($a -is [long])) -or (-not ($n -is [long]))) { return $false }
    if (($a -lt 0) -or (($a -band 0x450) -ne 0)) { return $false }
    return ($n -eq 1)
}

function Get-SraSyncRootKind($PathAttributes, $FindFacts, $LeafName) {
    # PURE (RECOVERY-002-R3, coordinator decision R2-D1 option C): what a registered sync root's OWN directory entry is.
    #   'Plain'   a plain directory (no reparse point, no device bit): $FindFacts is not looked at;
    #   'Cloud'   a directory that carries a Cloud Files reparse point -- ONLY when ALL of this holds: the path attributes are
    #             an integer with the directory (0x10) and reparse-point (0x400) bits and without the device bit (0x40);
    #             the find facts {Attributes; Tag; Name} are present; their attributes say the same (directory + reparse
    #             point, no device); their name is exactly $LeafName (the entry that was asked for, case ignored); and the tag
    #             is one of the 16 values of the explicit allow-list below (IO_REPARSE_TAG_CLOUD, _CLOUD_1 .. _CLOUD_F);
    #   'Unknown' everything else: a junction / volume mount point (0xA0000003), a symbolic link (0xA000000C), any other
    #             tag (also another Microsoft tag, with or without the name-surrogate bit: no tag is accepted by its bits),
    #             a tag that could not be read, attributes that disagree, a missing or wrong name, values of another kind.
    # 'Cloud' says ONE thing only: "this registered root is a cloud-sync folder at this very place" (so nothing may be
    # copied below it). It NEVER makes a folder acceptable as a work location: the temp folder, the work area, the database,
    # the logs and the preserved originals keep refusing every reparse point.
    if (-not ($PathAttributes -is [int])) { return 'Unknown' }
    if (($PathAttributes -band 0x40) -ne 0) { return 'Unknown' }
    if (($PathAttributes -band 0x10) -eq 0) { return 'Unknown' }
    if (($PathAttributes -band 0x400) -eq 0) { return 'Plain' }
    if ($null -eq $FindFacts) { return 'Unknown' }
    $a = Get-SraProp $FindFacts 'Attributes'; $t = Get-SraProp $FindFacts 'Tag'; $n = Get-SraProp $FindFacts 'Name'
    if ((-not ($a -is [long])) -or (-not ($t -is [long])) -or (-not ($n -is [string])) -or (-not ($LeafName -is [string]))) { return 'Unknown' }
    if (($a -lt 0) -or (($a -band 0x40) -ne 0) -or (($a -band 0x10) -eq 0) -or (($a -band 0x400) -eq 0)) { return 'Unknown' }
    if (($n.Length -eq 0) -or (-not [string]::Equals($n, $LeafName, [StringComparison]::OrdinalIgnoreCase))) { return 'Unknown' }
    # 64-bit literals (suffix L): a bare 0x9000001A would be a NEGATIVE 32-bit number and could never equal a tag
    $cloud = @(0x9000001AL, 0x9000101AL, 0x9000201AL, 0x9000301AL, 0x9000401AL, 0x9000501AL, 0x9000601AL, 0x9000701AL,
        0x9000801AL, 0x9000901AL, 0x9000A01AL, 0x9000B01AL, 0x9000C01AL, 0x9000D01AL, 0x9000E01AL, 0x9000F01AL)
    foreach ($c in $cloud) { if (($c -is [long]) -and ($c -gt 0) -and ($t -eq $c)) { return 'Cloud' } }
    return 'Unknown'
}

function Get-SraRecoveryResultCodes {
    # PURE: the FIXED result_code list of the recovery record, per status (shared constants RECOVERY_SHARED_CONSTANTS_R1).
    # not_attempted = stopped BEFORE the recovery JetInit call; failed = the recovery JetInit call was made.
    return [pscustomobject]@{
        not_required = @('RCV_NOT_REQUIRED_CLEAN')
        recovered = @('RCV_RECOVERED')
        not_applicable = @('RCV_NOT_APPLICABLE_NO_DATABASE', 'RCV_NOT_APPLICABLE_HEADER_UNREADABLE', 'RCV_NOT_APPLICABLE_STATE_UNKNOWN')
        not_attempted = @('RCV_SET_INCOMPLETE', 'RCV_ENVIRONMENT_UNSUPPORTED', 'RCV_WORK_AREA_UNSAFE', 'RCV_INPUT_LIMIT', 'RCV_FREE_SPACE', 'RCV_DB_HEADER_UNUSABLE', 'RCV_LOG_SET_UNEXPECTED',
            'RCV_CURRENT_LOG_MISSING', 'RCV_LOG_HEADER_UNREADABLE', 'RCV_LOG_SIGNATURE_MISMATCH', 'RCV_LOG_SEQUENCE_INVALID', 'RCV_REQUIRED_LOG_MISSING', 'RCV_CHECKPOINT_MISMATCH', 'RCV_PARAMETER_FAILED')
        failed = @('RCV_JET_INIT_FAILED', 'RCV_JET_INIT_WARNING', 'RCV_JET_TERM_FAILED', 'RCV_JET_STATE_UNKNOWN', 'RCV_WORK_AREA_CHANGED', 'RCV_POST_STATE_NOT_CLEAN', 'RCV_DB_NOT_CHANGED', 'RCV_UNEXPECTED_FILE',
            'RCV_SOURCE_RECHECK_MISMATCH', 'RCV_SOURCE_RECHECK_NOT_PERFORMED')
    }
}

function New-SraRecoveryFacts([string]$Status, [string]$OriginalState, [string]$ResultCode) {
    # PURE: a recovery facts object with the neutral values of a run WITHOUT a recovery call (method none, nothing recovered,
    # no input set, no source re-check). The recovery stage fills the other fields for 'recovered' / 'failed'.
    return [pscustomobject]@{ Status = $Status; Method = 'none'; OriginalState = $OriginalState; RecoveredState = $null; RecoveredSha256 = $null
        LogSetSha256 = $null; LogSetCount = 0; SourceRecheck = 'not_performed'; ResultCode = $ResultCode; EffectiveState = $OriginalState; Jet = @() }
}

function Test-SraRecoveryRecord($Recovery, $WorkingCopySha256, $ParseStatus) {
    # PURE: the state rules of the common contract (sec. 12) for the recovery part of the analysis record. Any violation
    # gives a fixed failure code; the caller then writes NO record. Checked: closed values; original state <-> status
    # (clean: not_required only; dirty: recovered / failed / not_attempted only; unknown / unreadable_header: not_applicable
    # only); the per-status values; result_code from the fixed list of that status; parsed / partially_parsed only for
    # clean + not_required or dirty + recovered; a missing working-copy hash only for unknown + not_applicable.
    $hex = '^[0-9a-f]{64}\z'; $states = @('clean', 'dirty', 'unknown', 'unreadable_header')
    $st = Get-SraProp $Recovery 'Status'; $me = Get-SraProp $Recovery 'Method'; $os = Get-SraProp $Recovery 'OriginalState'
    $rs = Get-SraProp $Recovery 'RecoveredState'; $rh = Get-SraProp $Recovery 'RecoveredSha256'; $lh = Get-SraProp $Recovery 'LogSetSha256'
    $lc = Get-SraProp $Recovery 'LogSetCount'; $rc = Get-SraProp $Recovery 'SourceRecheck'; $code = Get-SraProp $Recovery 'ResultCode'
    if ((-not ($st -is [string])) -or (@('not_required', 'recovered', 'failed', 'not_attempted', 'not_applicable') -cnotcontains $st)) { return 'RECORD_RECOVERY_STATUS' }
    if ((-not ($me -is [string])) -or (@('none', 'ese_soft_recovery_v1') -cnotcontains $me)) { return 'RECORD_RECOVERY_METHOD' }
    if ((-not ($os -is [string])) -or ($states -cnotcontains $os)) { return 'RECORD_RECOVERY_STATE' }
    if (($null -ne $rs) -and ((-not ($rs -is [string])) -or ($states -cnotcontains $rs))) { return 'RECORD_RECOVERY_STATE' }
    if (($null -ne $rh) -and ((-not ($rh -is [string])) -or ($rh -cnotmatch $hex))) { return 'RECORD_RECOVERY_HASH' }
    if (($null -ne $lh) -and ((-not ($lh -is [string])) -or ($lh -cnotmatch $hex))) { return 'RECORD_RECOVERY_HASH' }
    if ((-not ($lc -is [int])) -or ($lc -lt 0)) { return 'RECORD_RECOVERY_COUNT' }
    if ((-not ($rc -is [string])) -or (@('match', 'mismatch', 'not_performed') -cnotcontains $rc)) { return 'RECORD_RECOVERY_RECHECK' }
    if ((-not ($code -is [string])) -or ($code -cnotmatch '^[A-Z][A-Z0-9_]{1,63}\z') -or (@((Get-SraRecoveryResultCodes).$st) -cnotcontains $code)) { return 'RECORD_RECOVERY_CODE' }
    $pair = $false
    if ($os -ceq 'clean') { $pair = ($st -ceq 'not_required') }
    elseif ($os -ceq 'dirty') { $pair = (@('recovered', 'failed', 'not_attempted') -ccontains $st) }
    else { $pair = ($st -ceq 'not_applicable') }
    if (-not $pair) { return 'RECORD_RECOVERY_PAIR' }
    $wcKnown = (($WorkingCopySha256 -is [string]) -and ($WorkingCopySha256 -cmatch $hex))
    if ((-not $wcKnown) -and (-not (($os -ceq 'unknown') -and ($st -ceq 'not_applicable')))) { return 'RECORD_RECOVERY_WORKING_COPY' }
    if (@('not_required', 'not_attempted', 'not_applicable') -ccontains $st) {
        if (($me -cne 'none') -or ($null -ne $rs) -or ($null -ne $rh) -or ($null -ne $lh) -or ($lc -ne 0) -or ($rc -cne 'not_performed')) { return 'RECORD_RECOVERY_VALUES' }
    } elseif ($st -ceq 'recovered') {
        if (($me -cne 'ese_soft_recovery_v1') -or ($rs -cne 'clean') -or ($null -eq $rh) -or ($rh -ceq $WorkingCopySha256) -or ($null -eq $lh) -or ($lc -lt 1) -or ($rc -cne 'match')) { return 'RECORD_RECOVERY_VALUES' }
    } else {
        if (($me -cne 'ese_soft_recovery_v1') -or ($null -eq $lh) -or ($lc -lt 1)) { return 'RECORD_RECOVERY_VALUES' }
        # H-4 (FINAL): for 'failed' the recovered state and the recovered hash are both null or both set
        if (($null -eq $rs) -ne ($null -eq $rh)) { return 'RECORD_RECOVERY_VALUES' }
    }
    if ((@('parsed', 'partially_parsed') -ccontains $ParseStatus) -and (@('not_required', 'recovered') -cnotcontains $st)) { return 'RECORD_RECOVERY_PARSE' }
    # H-5 (FINAL): for 'not_attempted', RCV_ENVIRONMENT_UNSUPPORTED <=> parse_status unsupported_environment (both ways);
    # every other not_attempted code goes with parse_failed.
    if ($st -ceq 'not_attempted') {
        if (($code -ceq 'RCV_ENVIRONMENT_UNSUPPORTED') -ne ($ParseStatus -ceq 'unsupported_environment')) { return 'RECORD_RECOVERY_PARSE' }
        if (($code -cne 'RCV_ENVIRONMENT_UNSUPPORTED') -and ($ParseStatus -cne 'parse_failed')) { return 'RECORD_RECOVERY_PARSE' }
    }
    # code => field (necessary conditions only, as in SRE002-R01): result_code names the FIRST failure, so other fields may
    # show a later one too (for example re-check 'mismatch' next to RCV_JET_INIT_FAILED); only what the code itself says is checked.
    if (($code -ceq 'RCV_NOT_APPLICABLE_NO_DATABASE') -and ($wcKnown -or ($os -cne 'unknown'))) { return 'RECORD_RECOVERY_CODE_FIELDS' }
    if (($code -ceq 'RCV_NOT_APPLICABLE_HEADER_UNREADABLE') -and ((-not $wcKnown) -or ($os -cne 'unreadable_header'))) { return 'RECORD_RECOVERY_CODE_FIELDS' }
    if (($code -ceq 'RCV_NOT_APPLICABLE_STATE_UNKNOWN') -and ((-not $wcKnown) -or ($os -cne 'unknown'))) { return 'RECORD_RECOVERY_CODE_FIELDS' }
    if (($code -ceq 'RCV_DB_NOT_CHANGED') -and (($null -eq $rh) -or ($rh -cne $WorkingCopySha256))) { return 'RECORD_RECOVERY_CODE_FIELDS' }
    if (($code -ceq 'RCV_SOURCE_RECHECK_MISMATCH') -and ($rc -cne 'mismatch')) { return 'RECORD_RECOVERY_CODE_FIELDS' }
    if (($code -ceq 'RCV_SOURCE_RECHECK_NOT_PERFORMED') -and ($rc -cne 'not_performed')) { return 'RECORD_RECOVERY_CODE_FIELDS' }
    return 'OK'
}

function Get-SraJetMoveOutcome($ReturnCode) {
    # JetMove result -> 'row' (0: positioned on a record), 'end' (-1603 JET_errNoCurrentRecord: normal end of the
    # scan), 'error' (any other negative code, and any positive warning: an unexpected warning is never taken as a
    # row). (SRA-R02)
    if (-not ($ReturnCode -is [int])) { return 'error' }
    if ($ReturnCode -eq 0) { return 'row' }
    if ($ReturnCode -eq -1603) { return 'end' }
    return 'error'
}

function Get-SraJetRetrieveOutcome($ReturnCode) {
    # JetRetrieveColumn result -> 'value' (0), 'null' (1004 JET_wrnColumnNull), 'truncated' (1006
    # JET_wrnBufferTruncated: retry with a larger buffer), 'error' (anything else, incl. other warnings).
    if (-not ($ReturnCode -is [int])) { return 'error' }
    if ($ReturnCode -eq 0) { return 'value' }
    if ($ReturnCode -eq 1004) { return 'null' }
    if ($ReturnCode -eq 1006) { return 'truncated' }
    return 'error'
}

function Measure-SraScanSequence($MoveCodes, $RowOk, [int]$MaxRows) {
    # PURE replay of Read-SraEseTable's loop for tests: MoveCodes = JetMove results (first = MoveFirst), RowOk =
    # per positioned record $true (all columns read) / $false (unreadable). Uses the same decision functions.
    # Returns {Rows; Unreadable; Failed; LastCode}: Failed only when the scan stopped on an 'error' outcome.
    $rows = 0; $bad = 0; $i = 0; $k = 0
    $codes = @($MoveCodes); $oks = @($RowOk)
    while ($i -lt $codes.Count) {
        $o = Get-SraJetMoveOutcome $codes[$i]
        if ($o -ceq 'end') { return [pscustomobject]@{ Rows = $rows; Unreadable = $bad; Failed = $false; LastCode = $codes[$i] } }
        if ($o -ceq 'error') { return [pscustomobject]@{ Rows = $rows; Unreadable = $bad; Failed = $true; LastCode = $codes[$i] } }
        if (($rows + $bad) -ge $MaxRows) { $bad++; return [pscustomobject]@{ Rows = $rows; Unreadable = $bad; Failed = $false; LastCode = $codes[$i] } }
        if (($k -lt $oks.Count) -and ($oks[$k] -eq $true)) { $rows++ } else { $bad++ }
        $k++; $i++
    }
    return [pscustomobject]@{ Rows = $rows; Unreadable = $bad; Failed = $true; LastCode = $null }
}

function ConvertTo-SraCsvText($Rows, [string[]]$Columns) {
    # RFC 4180 CSV (CRLF). DateTime -> ISO 8601 UTC ("o"); $null -> empty; a field with , " CR or LF is quoted with
    # doubled quotes. Values are written as they are (private output).
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add(($Columns -join ','))
    foreach ($r in @($Rows)) {
        $cells = [System.Collections.Generic.List[string]]::new()
        foreach ($c in $Columns) {
            $v = Get-SraProp $r $c
            $s = ''
            if ($v -is [DateTime]) { $s = $v.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
            elseif ($null -ne $v) { $s = [string]$v }
            if ($s.IndexOfAny([char[]]@(',', '"', "`r", "`n")) -ge 0) { $s = '"' + $s.Replace('"', '""') + '"' }
            $cells.Add($s)
        }
        $lines.Add(($cells -join ','))
    }
    return (($lines -join "`r`n") + "`r`n")
}

function Get-SraValueCounts($Targets, [string[]]$Values, [string]$Property) {
    # Count of each allowed value of one target property (values outside the set are not counted).
    $o = [ordered]@{}
    foreach ($v in $Values) { $o[$v] = 0 }
    foreach ($t in @($Targets)) { $x = Get-SraProp $t $Property; if (($x -is [string]) -and $o.Contains($x)) { $o[$x] = $o[$x] + 1 } }
    return [pscustomobject]$o
}

function New-SraSharedSummary($Analysis, $SetCheck, $EseState, $ManifestCaseLinkMismatch, $RecoveryStatus) {
    # Shared summary: ONLY fixed keys, enumerated values (checked against the design's sets), booleans and counts
    # (B4 contract sec. 5). No path, SID, user name or byte count. Key names are provisional (B4 contract sec. 7.5).
    $vVals = @('observed_nonzero', 'observed_zero', 'no_target_record', 'outside_retention', 'gap_in_records', 'not_acquired', 'parse_failed', 'insufficient_evidence')
    $tVals = @('overlaps', 'no_overlap', 'undeterminable')
    $rVals = @('launcher_path_match', 'name_only_match', 'unverified_candidate', 'none')
    $ps = $Analysis.ParseStatus
    if (@('parsed', 'partially_parsed', 'unsupported_format', 'unsupported_environment', 'parse_failed') -cnotcontains $ps) { $ps = 'parse_failed' }
    $es = $EseState
    if (@('clean', 'dirty', 'unknown', 'unreadable_header') -cnotcontains $es) { $es = 'unknown' }
    # RECOVERY-002 (summary v1): ese_state stays the state of the verified working copy BEFORE any recovery (= the preserved
    # database); recovery_status says what was done with a dirty one. Closed values tied to ese_state (clean: not_required;
    # dirty: recovered / failed / not_attempted; unknown / unreadable_header: not_applicable); a value outside its group is
    # replaced by the group's value that claims nothing (the analysis record's own check then refuses the run).
    $rv = $RecoveryStatus
    if ($es -ceq 'clean') { $rv = 'not_required' }
    elseif ($es -ceq 'dirty') { if (@('recovered', 'failed', 'not_attempted') -cnotcontains $rv) { $rv = 'not_attempted' } }
    else { $rv = 'not_applicable' }
    $mcs = $SetCheck.ManifestCopyStatus
    if (@('complete', 'partial', 'failed', 'interrupted') -cnotcontains $mcs) { $mcs = $null }
    $clm = $null
    if ($ManifestCaseLinkMismatch -is [bool]) { $clm = $ManifestCaseLinkMismatch }
    # id_resolution (S2.5 fix): fixed keys, counts only (never an id, path or SID); a missing count gives -1.
    $idKeys = @('idmap_rows_total', 'idmap_rows_resolved', 'idmap_rows_unreferenced', 'idmap_rows_unreferenced_known_unmapped', 'idmap_rows_known_unmapped',
        'idmap_rows_invalid', 'idmap_rows_decode_failed', 'idmap_rows_unknown_type', 'idmap_duplicate_indexes', 'idmap_duplicate_rows', 'usage_rows_with_unresolved_id',
        'unresolved_ref_missing', 'unresolved_ref_duplicate', 'unresolved_ref_decode_failed', 'unresolved_ref_known_unmapped_1', 'unresolved_ref_known_unmapped_2',
        'unresolved_ref_known_unmapped_other', 'unresolved_ref_unknown_type', 'unresolved_ref_kind_mismatch')
    $idr = [ordered]@{}; $src = Get-SraProp $Analysis 'IdResolution'
    foreach ($k in $idKeys) { $x = Get-SraProp $src $k; if ($x -is [int]) { $idr[$k] = $x } else { $idr[$k] = -1 } }
    $eru = Get-SraProp $Analysis 'EseRowsUnreadable'
    if (-not ($eru -is [int])) { $eru = -1 }
    # B4 contract r3 sec. 7.5: unattributed traffic and focus gaps as counts only (never a byte count, AppId, path or
    # SID). Unknown: -1 for a count, $null (JSON null) for the boolean; never 0 / false.
    # B4-R09: when not every usage record was read, an observed record still proves presence (true), but zero observed
    # records is unknown (null) and the focus counts are not totals (-1).
    $ua = Get-SraProp $Analysis 'Unattributed'; $uaW = Get-SraProp $ua 'Whole'; $uaF = Get-SraProp $ua 'Window'
    $uAll = ((Get-SraProp $ua 'AllRowsRead') -eq $true)
    $uPresent = $null; $x = Get-SraProp $uaW 'Records'; if ($x -is [int]) { if ($x -gt 0) { $uPresent = $true } elseif ($uAll) { $uPresent = $false } }
    $uRows = -1; $x = Get-SraProp $uaF 'Records'; if ($uAll -and ($x -is [int])) { $uRows = $x }
    $uIds = -1; $x = Get-SraProp $uaF 'AppIds'; if ($uAll -and ($x -is [int])) { $uIds = $x }
    $gd = Get-SraProp $Analysis 'FocusGapDetail'
    $gStr = -1; $x = Get-SraProp $gd 'InternalStretches'; if ($x -is [int]) { $gStr = $x }
    $gMin = -1; $x = Get-SraProp $gd 'InternalMinutesRoundedUp'; if ($x -is [int]) { $gMin = $x }
    return [pscustomobject]@{
        summary_version = 'nikke_srum_analysis_summary_v1'
        parse_status = $ps; ese_state = $es; recovery_status = $rv
        preserved_set_complete = [bool]$SetCheck.Complete; incomplete_index_missing = [bool]$SetCheck.IncompleteIndexMissing
        index_anchor_missing = [bool]$SetCheck.IndexAnchorMissing; srudb_present = [bool]$SetCheck.SrudbPresent
        manifest_copy_status_self_reported = $mcs; manifest_case_link_mismatch_self_reported = $clm
        rows_read = [int]$Analysis.RowsRead; rows_unreadable = [int]$Analysis.RowsUnreadable
        unresolved_idmap_rows = [int]$Analysis.UnresolvedIdMapRows; unresolved_app_ids = [int]$Analysis.UnresolvedAppIds
        unresolved_user_ids = [int]$Analysis.UnresolvedUserIds; missing_record_stretches = [int]$Analysis.GapCount
        unattributed_present = $uPresent; unattributed_rows_in_focus = $uRows; unattributed_app_ids_in_focus = $uIds
        missing_record_stretches_in_focus = $gStr; missing_record_minutes_in_focus = $gMin
        ese_rows_unreadable = $eru; id_resolution = [pscustomobject]$idr
        targets_total = @($Analysis.Targets).Count; targets_complete = @($Analysis.Targets | Where-Object { $_.CompleteForTarget }).Count
        v_counts = (Get-SraValueCounts $Analysis.Targets $vVals 'V'); t_counts = (Get-SraValueCounts $Analysis.Targets $tVals 'T'); r_counts = (Get-SraValueCounts $Analysis.Targets $rVals 'R')
        anomaly_undeterminable = @($Analysis.Targets).Count; p4_04_produced = $false
    }
}

function New-SraAnalysisRecord($RunId, $Analysis, $Binding, $Outputs, $Recovery) {
    # PURE (CR-1a / CR-1b / CR-1c; contract nikke_srum_analysis_record_v2, RECOVERY-002): the private analysis record
    # srum_analysis_record.json. Fixed keys only: validated UTC times, closed value sets, booleans, integers, lower-case
    # 64-hex hashes and the run GUID. No path, SID, user name, app name, byte count of traffic or any input text.
    #   RunId: lower-case GUID "D" form (distinguishes runs only; not an identifier of the source PC or the B0 case).
    #   Analysis: Get-SraAnalysis value (FocusWindow, WideWindow, ToleranceMinutes, ParseStatus, FocusCoverage, WideCoverage).
    #   Binding: IndexText ($null = no hash list), IndexSha256 (of the SAME bytes the text came from), ExternalIndexSha256
    #     ($null = no usable external record), PreservedSetComplete, WorkingCopySha256 ($null = no working copy made).
    #   Outputs: the six written outputs in write order, each {Name; Bytes; Sha256 of the bytes written}.
    #   Recovery (v2): the recovery facts (New-SraRecoveryFacts shape); checked by Test-SraRecoveryRecord against the state
    #     rules of the common contract. srudb_working_copy_sha256 stays the hash BEFORE recovery; it is never replaced.
    # Coverage (CR1-R03): Get-SraCoverage's status is used unchanged, only when the usage table was read (parsed /
    # partially_parsed); otherwise not_evaluated. 'covered' is about the estimated intervals of the READABLE records; it
    # never means that every row was read, that ids resolved, that the UTC reading is confirmed or that nothing is missing.
    # Any invalid input -> failure code (the caller writes no record).
    $hex = '^[0-9a-f]{64}\z'
    if (-not (($RunId -is [string]) -and ($RunId -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z'))) { return (New-SraResult $false 'RECORD_RUN_ID' $null) }
    $fw = Get-SraProp $Analysis 'FocusWindow'; $ww = Get-SraProp $Analysis 'WideWindow'; $tol = Get-SraProp $Analysis 'ToleranceMinutes'
    $fs = Get-SraProp $fw 'Start'; $fe = Get-SraProp $fw 'End'
    if ((-not ($fs -is [DateTime])) -or (-not ($fe -is [DateTime])) -or ($fs.Kind -ne [DateTimeKind]::Utc) -or ($fe.Kind -ne [DateTimeKind]::Utc) -or ($fs -ge $fe)) { return (New-SraResult $false 'RECORD_FOCUS' $null) }
    $wsText = $null; $weText = $null
    if ($null -ne $ww) {
        $ws = Get-SraProp $ww 'Start'; $we = Get-SraProp $ww 'End'
        if ((-not ($ws -is [DateTime])) -or (-not ($we -is [DateTime])) -or ($ws.Kind -ne [DateTimeKind]::Utc) -or ($we.Kind -ne [DateTimeKind]::Utc) -or ($ws -ge $we) -or ($ws -gt $fs) -or ($we -lt $fe)) { return (New-SraResult $false 'RECORD_WIDE' $null) }
        $wsText = $ws.ToString('o', [Globalization.CultureInfo]::InvariantCulture); $weText = $we.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ((-not ($tol -is [int])) -or ($tol -lt 1) -or ($tol -gt 1440)) { return (New-SraResult $false 'RECORD_TOLERANCE' $null) }
    $covVals = @('covered', 'gap_in_records', 'outside_retention')
    $evaluated = (@('parsed', 'partially_parsed') -ccontains (Get-SraProp $Analysis 'ParseStatus'))
    $fcs = 'not_evaluated'
    if ($evaluated) { $x = Get-SraProp (Get-SraProp $Analysis 'FocusCoverage') 'Status'; if (-not (($x -is [string]) -and ($covVals -ccontains $x))) { return (New-SraResult $false 'RECORD_COVERAGE' $null) }; $fcs = $x }
    $wcs = $null
    if ($null -ne $ww) {
        $wcs = 'not_evaluated'
        if ($evaluated) { $x = Get-SraProp (Get-SraProp $Analysis 'WideCoverage') 'Status'; if (-not (($x -is [string]) -and ($covVals -ccontains $x))) { return (New-SraResult $false 'RECORD_COVERAGE' $null) }; $wcs = $x }
    }
    $it = Get-SraProp $Binding 'IndexText'; $is = Get-SraProp $Binding 'IndexSha256'; $ext = Get-SraProp $Binding 'ExternalIndexSha256'
    $comp = Get-SraProp $Binding 'PreservedSetComplete'; $wc = Get-SraProp $Binding 'WorkingCopySha256'
    $present = ($null -ne $it)
    if ($present -and (-not (($it -is [string]) -and ($is -is [string]) -and ($is -cmatch $hex)))) { return (New-SraResult $false 'RECORD_INDEX' $null) }
    if ((-not $present) -and ($null -ne $is)) { return (New-SraResult $false 'RECORD_INDEX' $null) }
    $parseOk = $null
    if ($present) { $parseOk = [bool](ConvertFrom-SraIndexText $it).Ok }
    $extState = 'no_external_record'
    if ($null -ne $ext) {
        if (-not (($ext -is [string]) -and ($ext -cmatch $hex))) { return (New-SraResult $false 'RECORD_EXTERNAL' $null) }
        if (-not $present) { $extState = 'not_comparable' } elseif ($ext -ceq $is) { $extState = 'match' } else { $extState = 'mismatch' }
    }
    if (-not ($comp -is [bool])) { return (New-SraResult $false 'RECORD_SET' $null) }
    if (($null -ne $wc) -and (-not (($wc -is [string]) -and ($wc -cmatch $hex)))) { return (New-SraResult $false 'RECORD_WORKING_COPY' $null) }
    $rvCheck = Test-SraRecoveryRecord $Recovery $wc (Get-SraProp $Analysis 'ParseStatus')
    if ($rvCheck -cne 'OK') { return (New-SraResult $false $rvCheck $null) }
    $names = @('srum_usage.csv', 'srum_targets.json', 'srum_preserved_set.json', 'srum_diagnostics.json', 'srum_unattributed.json', 'srum_summary_shared.json')
    $outs = @($Outputs | Where-Object { $null -ne $_ })
    if ($outs.Count -ne $names.Count) { return (New-SraResult $false 'RECORD_OUTPUTS' $null) }
    $list = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $names.Count; $i++) {
        $n = Get-SraProp $outs[$i] 'Name'; $b = Get-SraProp $outs[$i] 'Bytes'; $s = Get-SraProp $outs[$i] 'Sha256'
        if (($n -cne $names[$i]) -or (-not (($b -is [int]) -or ($b -is [long]))) -or ($b -lt 0) -or (-not (($s -is [string]) -and ($s -cmatch $hex)))) { return (New-SraResult $false 'RECORD_OUTPUTS' $null) }
        $list.Add([pscustomobject]([ordered]@{ name = $n; bytes = [long]$b; sha256 = $s }))
    }
    return (New-SraResult $true 'OK' ([pscustomobject]([ordered]@{
                    record_version = 'nikke_srum_analysis_record_v2'
                    run_id = $RunId
                    analysis_conditions = [pscustomobject]([ordered]@{
                            focus_start_utc = $fs.ToString('o', [Globalization.CultureInfo]::InvariantCulture); focus_end_utc = $fe.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
                            wide_start_utc = $wsText; wide_end_utc = $weText; tolerance_minutes = $tol
                            focus_coverage_status = $fcs; wide_coverage_status = $wcs
                            coverage_basis = 'estimated_intervals_of_readable_records'; utc_reading_confirmed = $false
                        })
                    preserved_set_binding = [pscustomobject]([ordered]@{
                            index_present = $present; index_sha256 = $is; index_parse_ok = $parseOk; external_record_status = $extState
                            preserved_set_complete = $comp; srudb_working_copy_sha256 = $wc
                        })
                    recovery = [pscustomobject]([ordered]@{
                            status = (Get-SraProp $Recovery 'Status'); method = (Get-SraProp $Recovery 'Method')
                            original_db_state = (Get-SraProp $Recovery 'OriginalState'); recovered_db_state = (Get-SraProp $Recovery 'RecoveredState')
                            recovered_db_sha256 = (Get-SraProp $Recovery 'RecoveredSha256'); log_set_sha256 = (Get-SraProp $Recovery 'LogSetSha256')
                            log_set_count = [int](Get-SraProp $Recovery 'LogSetCount'); preserved_source_recheck = (Get-SraProp $Recovery 'SourceRecheck')
                            result_code = (Get-SraProp $Recovery 'ResultCode')
                        })
                    outputs = @($list.ToArray())
                    note = 'private record of this Parser run; written after the six outputs; its presence does not mean the run succeeded (use the run result code); hashes are of the bytes written and can be rewritten together with the outputs by anyone with the same rights (not an authenticity proof of the source PC, the B0 case or every usage row); srudb_working_copy_sha256 identifies the verified working copy before ESE processing and before any recovery; recovery describes a soft recovery (log replay) of that working copy only, never of the preserved originals; original_db_state is the state before recovery and is never rewritten; recovered_db_sha256 identifies the working copy after the recovery instance ended and before it was read; log_set_sha256 and log_set_count identify the verified recovery inputs of the hash list (not the number of log generations); preserved_source_recheck is the re-hash of the preserved originals after recovery; a recovered database does not mean that every record is present or that nothing was sent; coverage is estimated from readable records only; UTC reading not confirmed (U-5)'
                })))
}

# ======================================================================================================
# B. FILE I/O (M2 / M4). Run only in owner-approved, ledger-recorded tests (synthetic tests, S2.5, T5, T7-A).
# Reads the preserved original read-only; writes only inside its own GUID work area and inside a new
# private output folder; deletes only recorded items of its own work area after checks.
# ======================================================================================================

function Get-SraPathAttributes([string]$Path) {
    # Attributes of the item itself (a reparse point is reported, not followed), $null when absent.
    try { return [int][System.IO.File]::GetAttributes($Path) }
    catch {
        $e = $_.Exception
        if (($e -is [System.Management.Automation.MethodInvocationException]) -and ($null -ne $e.InnerException)) { $e = $e.InnerException }
        if (($e -is [System.IO.FileNotFoundException]) -or ($e -is [System.IO.DirectoryNotFoundException])) { return $null }
        throw
    }
}

function Get-SraKind($Attributes) {
    if (-not ($Attributes -is [int])) { return 'Other' }
    if ((($Attributes -band 0x400) -ne 0) -or (($Attributes -band 0x40) -ne 0)) { return 'Other' }
    if (($Attributes -band 0x10) -ne 0) { return 'Directory' }
    return 'File'
}

function Test-SraPlainDirectoryChain([string]$Path) {
    # Point-in-time: every component below the drive root is a plain directory (no reparse point).
    if (($Path.Length -lt 4) -or ($Path.Substring(1, 2) -cne ':\')) { return $false }
    $cur = $Path.Substring(0, 3)
    foreach ($seg in $Path.Substring(3).TrimEnd('\').Split('\')) {
        $cur = [System.IO.Path]::Combine($cur, $seg)
        if ((Get-SraKind (Get-SraPathAttributes $cur)) -cne 'Directory') { return $false }
    }
    return $true
}

function Resolve-SraLongDirectory([string]$Path) {
    # U1R1-R04 (read-only): the long-name, real-case form of an existing local directory path ("X:\seg\..."), each segment
    # exactly one plain directory (no reparse point, no wildcard, no "." / ".."); $null on any doubt. Used only to compare
    # the temp folder with the B0 case on equal terms (8.3 short names would defeat a string comparison).
    try {
        if (-not (Test-SraLocalPath $Path).Ok) { return $null }
        $cur = $Path.Substring(0, 3).ToUpperInvariant()
        foreach ($seg in $Path.Substring(3).TrimEnd('\').Split('\')) {
            if (($seg.Length -eq 0) -or ($seg.IndexOfAny([char[]]@('*', '?')) -ge 0)) { return $null }
            $hits = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos($seg))
            if ($hits.Count -ne 1) { return $null }
            if ((Get-SraKind ([int]$hits[0].Attributes)) -cne 'Directory') { return $null }
            $cur = [System.IO.Path]::Combine($cur, [string]$hits[0].Name)
        }
        return $cur
    } catch { return $null }
}

function Get-SraDosDeviceTarget([string]$DriveLetterColon) {
    # U1-R01 LIMITED EXCEPTION (one of the THREE native functions outside the ESE section; the others are Get-SraFileHandleFacts, R2, and Get-SraReparseTagFacts, R3): the device name behind ONE drive letter,
    # read-only, through kernel32 QueryDosDeviceW and nothing else ("\Device\HarddiskVolumeN" for a volume letter,
    # "\??\..." for a SUBST letter). Called only after the drive type was found allowed. $null when the letter is
    # malformed, the call fails or Add-Type is refused (CLM / AppLocker / WDAC / policy; never worked around): every
    # caller treats $null as "not allowed". Static checks S11 / S14 / S16 pin this function's exact declaration.
    if ($DriveLetterColon -cnotmatch '^[A-Za-z]:\z') { return $null }
    try {
        if (-not ('NikkeSraDos.DosDevice' -as [type])) {
            Add-Type -Namespace 'NikkeSraDos' -Name 'DosDevice' -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true, EntryPoint = "QueryDosDeviceW")] public static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);' -ErrorAction Stop
        }
        $sb = [System.Text.StringBuilder]::new(1024)
        $n = [NikkeSraDos.DosDevice]::QueryDosDevice($DriveLetterColon, $sb, $sb.Capacity)
        if ($n -eq 0) { return $null }
        return $sb.ToString()
    } catch { return $null }
}

function Test-SraDriveKind([string]$Path, [string]$Purpose) {
    # U1R2-R01 (read-only, NO native call): the non-native part of the drive rules, used before the first Add-Type of the
    # run. Test-SraLocalPath first; then the drive type (GetDriveType, no remote contact): 'Work' Fixed only, 'Data'
    # Fixed or Removable; only then readiness and NTFS. The device (SUBST / alias) is NOT known here: the full checks
    # (Test-SraLocalFixedNtfs / Test-SraLocalNtfsForData) run again afterwards. Any error counts as "not allowed".
    try {
        if (-not (Test-SraLocalPath $Path).Ok) { return $false }
        $d = [System.IO.DriveInfo]::new($Path.Substring(0, 3))
        $dt = [string]$d.DriveType
        if ($Purpose -ceq 'Work') { if ($dt -cne 'Fixed') { return $false } }
        elseif ($Purpose -ceq 'Data') { if (@('Fixed', 'Removable') -cnotcontains $dt) { return $false } }
        else { return $false }
        return ($d.IsReady -and ([string]$d.DriveFormat -ceq 'NTFS'))
    } catch { return $false }
}

function Resolve-SraTempDirectory([string[]]$Raw) {
    # U1R2-R01 (read-only, NO native call): $Raw = the TEMP and TMP values and GetTempPath. Each must be set, be a local
    # path on a ready Fixed NTFS drive (type read before anything else, Test-SraDriveKind 'Work'), and resolve through
    # plain directories (no reparse point; 8.3 short names allowed, Resolve-SraLongDirectory) to ONE long directory.
    # Returns that directory, or $null (missing value, other drive kind, unresolvable, or the values disagree).
    try {
        if (@($Raw).Count -ne 3) { return $null }
        $long = $null
        foreach ($r in @($Raw)) {
            if ([string]::IsNullOrEmpty($r)) { return $null }
            $v = ([string]$r).TrimEnd('\')
            if (-not (Test-SraDriveKind $v 'Work')) { return $null }
            $l = Resolve-SraLongDirectory $v
            if ($null -eq $l) { return $null }
            if ($null -eq $long) { $long = $l } elseif (-not [string]::Equals($long, $l, [StringComparison]::OrdinalIgnoreCase)) { return $null }
        }
        return $long
    } catch { return $null }
}

function Test-SraLocalFixedNtfs([string]$Path) {
    # The drive of $Path is a ready, local fixed NTFS drive. The path must first pass Test-SraLocalPath; the drive
    # type (GetDriveType, no remote contact) is read before anything else, so network, removable, CD and unknown
    # drives are refused without a volume query. Any error counts as "not allowed" (SRA-R01). U1-R01: only after the
    # type, readiness and format passed, the device behind the letter is read (Get-SraDosDeviceTarget); a SUBST letter or
    # an unknown device is refused (Test-SraNtfsDriveFacts 'Work').
    try {
        if (-not (Test-SraLocalPath $Path).Ok) { return $false }
        $d = [System.IO.DriveInfo]::new($Path.Substring(0, 3))
        if ([string]$d.DriveType -cne 'Fixed') { return $false }
        if ((-not $d.IsReady) -or ([string]$d.DriveFormat -cne 'NTFS')) { return $false }
        return (Test-SraNtfsDriveFacts ([pscustomobject]@{ DriveType = 'Fixed'; IsReady = $true; DriveFormat = 'NTFS'; DosDevice = (Get-SraDosDeviceTarget $Path.Substring(0, 2)) }) 'Work')
    } catch { return $false }
}

function Test-SraLocalNtfsForData([string]$Path) {
    # U1 (SRUM-REM-01): the drive of $Path is a ready, local Fixed or Removable NTFS drive. Used for the B0 case,
    # <case>_srum and the analysis output folder only; the GUID work area keeps Test-SraLocalFixedNtfs (Fixed only).
    # The path must first pass Test-SraLocalPath; the drive type (GetDriveType, no remote contact) is read before
    # anything else and only a Fixed / Removable drive is asked for IsReady / DriveFormat, so network, CD and unknown
    # drives are refused without a volume query. U1-R01: only after the type, readiness and format passed, the device
    # behind the letter is read (Get-SraDosDeviceTarget); a SUBST letter or an unknown device is refused. Any error
    # counts as "not allowed".
    try {
        if (-not (Test-SraLocalPath $Path).Ok) { return $false }
        $d = [System.IO.DriveInfo]::new($Path.Substring(0, 3))
        $dt = [string]$d.DriveType
        if (@('Fixed', 'Removable') -cnotcontains $dt) { return $false }
        if ((-not $d.IsReady) -or ([string]$d.DriveFormat -cne 'NTFS')) { return $false }
        return (Test-SraNtfsDriveFacts ([pscustomobject]@{ DriveType = $dt; IsReady = $true; DriveFormat = 'NTFS'; DosDevice = (Get-SraDosDeviceTarget $Path.Substring(0, 2)) }) 'Data')
    } catch { return $false }
}

function New-SraProtectedDirectory([string]$Path) {
    # Creates a NEW directory with a protected DACL (current user, SYSTEM, Administrators; inherited by children).
    # The name must be absent right before; afterwards it must be a plain, empty directory (point-in-time checks).
    if ($null -ne (Get-SraPathAttributes $Path)) { throw 'SRA_TARGET_EXISTS' }
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try { $sid = $me.User } finally { $me.Dispose() }
    $sec = [System.Security.AccessControl.DirectorySecurity]::new()
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($s in @($sid, [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'), [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
        $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($s, [System.Security.AccessControl.FileSystemRights]::FullControl,
                ([System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'), [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow))
    }
    $t0 = [DateTime]::UtcNow
    [void][System.IO.Directory]::CreateDirectory($Path, $sec)
    if (-not (Test-SraPlainDirectoryChain $Path)) { throw 'SRA_CREATED_DIR_UNEXPECTED' }
    if (@([System.IO.Directory]::EnumerateFileSystemEntries($Path)).Count -ne 0) { throw 'SRA_CREATED_DIR_NOT_EMPTY' }
    if ([System.IO.Directory]::GetCreationTimeUtc($Path) -lt $t0.AddSeconds(-2)) { throw 'SRA_CREATED_DIR_NOT_NEW' }
}

function New-SraWorkArea {
    # One GUID work area under the canonical temp folder on a local fixed NTFS drive, with a protected DACL and a
    # GUID marker created with CreateNew. Returns {Path; MarkerText; Items} (Items = what this run created).
    $temp = [System.IO.Path]::GetTempPath().TrimEnd('\')
    $tp = Test-SraLocalPath $temp
    if ((-not $tp.Ok) -or (-not (Test-SraLocalFixedNtfs $tp.Value)) -or (-not (Test-SraPlainDirectoryChain $tp.Value))) { throw 'SRA_TEMP_NOT_ALLOWED' }
    # U1R1-R04: the device of the work area's volume is kept; Remove-SraWorkArea deletes nothing if it cannot confirm it.
    $areaDev = Get-SraDosDeviceTarget $tp.Value.Substring(0, 2)
    if (-not (Test-SraVolumeDevice $areaDev)) { throw 'SRA_TEMP_NOT_ALLOWED' }
    # RECOVERY-002-R1 (A002-R01): no work area (so no copy of evidence) in a cloud-sync folder or where that cannot be
    # confirmed. Checked here on the folder that is actually used, right before the area is created, for every caller.
    if ((Get-SraSyncVerdict $tp.Value (Get-SraSyncRootFacts)) -cne 'OK') { throw 'SRA_TEMP_NOT_ALLOWED' }
    # R4 (K-002 F-01 b): no work area in a temp folder that another account could replace (the ancestor rule of the area
    # safety check, asked for the temp folder and every folder above it), right before the area is created, for every caller.
    if (-not (Test-SraAncestorChainSafe $tp.Value)) { throw 'SRA_TEMP_NOT_ALLOWED' }
    $guid = [Guid]::NewGuid().ToString('N')
    $path = [System.IO.Path]::Combine($tp.Value, 'nikke-srum-analysis-' + $guid)
    New-SraProtectedDirectory $path
    $area = [pscustomobject]@{ Path = $path; MarkerText = ('NIKKE-SRUM-ANALYSIS-AREA ' + $guid); Items = [System.Collections.Generic.List[string]]::new(); Device = $areaDev }
    $fs = New-SraFileExclusive $area.Path 'AREA_MARKER.txt'
    try { $b = [System.Text.Encoding]::ASCII.GetBytes($area.MarkerText); $fs.Write($b, 0, $b.Length); $fs.Flush($true) } finally { $fs.Dispose() }
    $area.Items.Add('AREA_MARKER.txt')
    foreach ($d in @('db', 'ese')) { [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::Combine($area.Path, $d)); $area.Items.Add($d) }
    return $area
}

function New-SraFileExclusive([string]$Root, [string]$RelName) {
    # The ONLY file creation: FileMode.CreateNew below $Root (work area or private output folder), never an
    # overwrite. $RelName: "name" or "dir\name" of plain characters.
    if ($RelName -cnotmatch '^[A-Za-z0-9_.-]+(\\[A-Za-z0-9_.-]+)?\z') { throw 'SRA_NAME_NOT_ALLOWED' }
    $full = [System.IO.Path]::Combine($Root, $RelName)
    $dir = [System.IO.Path]::GetDirectoryName($full)
    if ((-not (Test-SraPathBelow $dir $Root)) -or (-not (Test-SraPlainDirectoryChain $dir))) { throw 'SRA_LOCATION_CHANGED' }
    return [System.IO.FileStream]::new($full, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
}

function Open-SraRead([string]$Path) {
    # Read-only open of a regular file, FileShare.Read; kind checked before and after (point-in-time).
    if ((Get-SraKind (Get-SraPathAttributes $Path)) -cne 'File') { throw 'SRA_READ_NOT_REGULAR' }
    $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    # R2 (independent review F3): the handle is released on EVERY way out that does not return it (also when the second
    # attribute query itself fails).
    $still = $false
    try { $still = ((Get-SraKind (Get-SraPathAttributes $Path)) -ceq 'File') } catch { $fs.Dispose(); throw }
    if (-not $still) { $fs.Dispose(); throw 'SRA_READ_CHANGED' }
    return $fs
}

function Read-SraBytes([string]$Path, [long]$MaxBytes) {
    $fs = Open-SraRead $Path
    try {
        if ($fs.Length -gt $MaxBytes) { throw 'SRA_FILE_TOO_LARGE' }
        $buf = [byte[]]::new([int]$fs.Length); $off = 0
        while ($off -lt $buf.Length) { $r = $fs.Read($buf, $off, $buf.Length - $off); if ($r -le 0) { break }; $off += $r }
        if ($off -ne $buf.Length) { throw 'SRA_SHORT_READ' }
        return , $buf
    } finally { $fs.Dispose() }
}

function Get-SraFileSha256([string]$Path) {
    $fs = Open-SraRead $Path
    try {
        $h = [System.Security.Cryptography.SHA256]::Create()
        try { return ([System.BitConverter]::ToString($h.ComputeHash($fs))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
    } finally { $fs.Dispose() }
}

function Get-SraFileHandleFacts($Stream) {
    # RECOVERY-002-R2 LIMITED EXCEPTION (coordinator decision R1-D1; the second native function outside the ESE section):
    # kernel32 GetFileInformationByHandle, READ-ONLY, on the handle of a FileStream this run has ALREADY opened for reading
    # (Open-SraRead). This function opens nothing, writes nothing, deletes nothing and changes no attribute or security
    # setting. It returns {Attributes; Links} (dwFileAttributes and nNumberOfLinks of BY_HANDLE_FILE_INFORMATION, 52 bytes:
    # offsets 0 and 40), or $null when the stream is not a FileStream, the call returns FALSE, Add-Type is refused (CLM /
    # AppLocker / WDAC / policy; never worked around) or anything throws: every caller treats $null as "not confirmed".
    # Static checks S11 / S11d / S14b / S16b pin this function's exact declaration and its single caller.
    try {
        if (-not ($Stream -is [System.IO.FileStream])) { return $null }
        if (-not ('NikkeSraFile.HandleInfo' -as [type])) {
            Add-Type -Namespace 'NikkeSraFile' -Name 'HandleInfo' -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, EntryPoint = "GetFileInformationByHandle")] [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] public static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle hFile, [System.Runtime.InteropServices.Out] byte[] lpFileInformation);' -ErrorAction Stop
        }
        $buf = [byte[]]::new(52)
        if (-not [NikkeSraFile.HandleInfo]::GetFileInformationByHandle($Stream.SafeFileHandle, $buf)) { return $null }
        return [pscustomobject]@{ Attributes = [long][System.BitConverter]::ToUInt32($buf, 0); Links = [long][System.BitConverter]::ToUInt32($buf, 40) }
    } catch { return $null }
}

function Test-SraSingleLinkFileSha256([string]$Path, [string]$Sha256) {
    # RECOVERY-002-R2 (R1-D1): ONE read-only handle (Open-SraRead: regular file before and after the open, FileShare.Read)
    # answers both questions about a work file: does it have exactly one name (no hard link: the engine could otherwise
    # write to a file outside the area), and are its bytes the verified ones (SHA-256 over the same handle).
    # 'OK' | 'UNSAFE' (cannot be opened or read, the call failed, 0 or >= 2 links, not a regular file, any error) |
    # 'CHANGED' (one name, but other bytes). The handle is always released before this function returns.
    # Point-in-time: a replacement of the file after the handle is closed is not excluded by this check (the area's DACL,
    # ancestor chain and the checks right before the engine call stay in place for that).
    try {
        $got = $null
        $fs = Open-SraRead $Path
        try {
            if (-not (Test-SraFileHandleFacts (Get-SraFileHandleFacts $fs))) { return 'UNSAFE' }
            $h = [System.Security.Cryptography.SHA256]::Create()
            try { $got = ([System.BitConverter]::ToString($h.ComputeHash($fs))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
        } finally { $fs.Dispose() }
        if ((-not ($got -is [string])) -or ($got.Length -ne 64)) { return 'UNSAFE' }
        if ($got -cne $Sha256) { return 'CHANGED' }
        return 'OK'
    } catch { return 'UNSAFE' }
}

function Get-SraBytesSha256([byte[]]$Bytes) {
    # CR-1b / CR-1c: SHA-256 (lower-case hex) of bytes ALREADY IN MEMORY; no file access. Used where the hashed bytes
    # must be exactly the bytes parsed (hash list) or written (outputs), never a second read.
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
}

function Get-SraPreservedSetFacts([string]$SrumFolder, [string]$CaseFolder) {
    # Independent facts about <case>_srum\ (read-only): listing (top level + srum_files), the hash list text, the
    # manifest's own copy_status / case_link_mismatch, SHA-256 of every listed file computed here, and the external
    # record next to the case. The external record's format is not fixed yet (L4): a line
    # "srum_index_sha256=<64 hex>" is read if present; anything else counts as no external record.
    if (-not (Test-SraPlainDirectoryChain $SrumFolder)) { throw 'SRA_SRUM_FOLDER_NOT_PLAIN' }
    $listing = [System.Collections.Generic.List[object]]::new(); $hashes = @{}
    foreach ($i in [System.IO.DirectoryInfo]::new($SrumFolder).GetFileSystemInfos()) {
        $kind = Get-SraKind ([int]$i.Attributes)
        $listing.Add([pscustomobject]@{ RelPath = [string]$i.Name; Kind = $kind })
        if (([string]$i.Name -ceq 'srum_files') -and ($kind -ceq 'Directory')) {
            foreach ($c in [System.IO.DirectoryInfo]::new([System.IO.Path]::Combine($SrumFolder, 'srum_files')).GetFileSystemInfos()) {
                $listing.Add([pscustomobject]@{ RelPath = ('srum_files/' + [string]$c.Name); Kind = (Get-SraKind ([int]$c.Attributes)) })
            }
        }
    }
    foreach ($e in $listing) {
        if (($e.Kind -ceq 'File') -and ($e.RelPath -cne 'srum_index_sha256.txt')) { $hashes[$e.RelPath] = Get-SraFileSha256 ([System.IO.Path]::Combine($SrumFolder, $e.RelPath.Replace('/', '\'))) }
    }
    $indexPath = [System.IO.Path]::Combine($SrumFolder, 'srum_index_sha256.txt')
    $indexText = $null; $indexSha = $null
    if ((Get-SraKind (Get-SraPathAttributes $indexPath)) -ceq 'File') {
        # CR1-R01: ONE read (same size limit, regular-file check of Open-SraRead); the text that is parsed and the SHA-256
        # compared with the external record come from the same byte array (no second read of the file).
        $indexBytes = Read-SraBytes $indexPath 1048576
        $indexSha = Get-SraBytesSha256 $indexBytes
        $indexText = [System.Text.UTF8Encoding]::new($false, $true).GetString($indexBytes)
    }
    $copyStatus = $null; $clm = $null; $manFiles = @()
    $manPath = [System.IO.Path]::Combine($SrumFolder, 'srum_manifest.json')
    if ((Get-SraKind (Get-SraPathAttributes $manPath)) -ceq 'File') {
        try {
            $m = ConvertFrom-Json -InputObject ([System.Text.UTF8Encoding]::new($false, $true).GetString((Read-SraBytes $manPath 4194304)))
            $copyStatus = Get-SraProp $m 'copy_status'; $clm = Get-SraProp $m 'case_link_mismatch'
            # per-file entries (self-reported by B2; used only for the source_last_write reference, B4-R05)
            $manFiles = @(Get-SraProp $m 'files' | Where-Object { $null -ne $_ })
        } catch { $copyStatus = $null; $manFiles = @() }
    }
    $ext = $null
    $extPath = $CaseFolder.TrimEnd('\') + '_srum_verification.txt'
    if ((Get-SraKind (Get-SraPathAttributes $extPath)) -ceq 'File') {
        try {
            $txt = [System.Text.Encoding]::UTF8.GetString((Read-SraBytes $extPath 65536))
            $mm = [regex]::Match($txt, '(?m)^srum_index_sha256=([0-9a-f]{64})\r?$')
            if ($mm.Success) { $ext = $mm.Groups[1].Value }
        } catch { $ext = $null }
    }
    return [pscustomobject]@{ ManifestCopyStatus = $copyStatus; ManifestCaseLinkMismatch = $clm; IndexText = $indexText; Listing = @($listing.ToArray())
        Hashes = $hashes; ActualIndexSha256 = $indexSha; ExternalIndexSha256 = $ext; ManifestFiles = $manFiles }
}

function Copy-SraWorkingCopy([string]$SrumFolder, $Area, [string]$Name, [string]$ExpectedSha256, $VerifiedSha256) {
    # Copies one preserved SRUM file to <area>\db\<Name> (CreateNew), hashing while reading; the copy is used only
    # if the hash equals the hash list's value. The original is opened read-only and never changed.
    # CR-1b: when $VerifiedSha256 (a dictionary) is given, the hash computed over the bytes copied (and checked) is stored
    # under $Name; it identifies the verified working copy BEFORE any ESE processing (never re-read afterwards).
    if (-not (Test-SraSrumFileName $Name)) { throw 'SRA_NAME_NOT_ALLOWED' }
    $src = Open-SraRead ([System.IO.Path]::Combine($SrumFolder, 'srum_files', $Name))
    try {
        $dst = New-SraFileExclusive $Area.Path ('db\' + $Name)
        $Area.Items.Add('db\' + $Name)
        $h = [System.Security.Cryptography.SHA256]::Create()
        try {
            $buf = [byte[]]::new(1048576)
            while ($true) { $r = $src.Read($buf, 0, $buf.Length); if ($r -le 0) { break }; [void]$h.TransformBlock($buf, 0, $r, $null, 0); $dst.Write($buf, 0, $r) }
            [void]$h.TransformFinalBlock($buf, 0, 0)
            $dst.Flush($true)
            $got = ([System.BitConverter]::ToString($h.Hash)).Replace('-', '').ToLowerInvariant()
        } finally { $h.Dispose(); $dst.Dispose() }
    } finally { $src.Dispose() }
    if ($got -cne $ExpectedSha256) { throw 'SRA_WORKING_COPY_HASH_MISMATCH' }
    if ($null -ne $VerifiedSha256) { $VerifiedSha256[$Name] = $got }
    return [System.IO.Path]::Combine($Area.Path, 'db', $Name)
}

function Get-SraReparseTagFacts([string]$Path) {
    # RECOVERY-002-R3 LIMITED EXCEPTION (coordinator decision R2-D1 option C; the third and last native function outside the
    # ESE section): the attributes, the reparse tag and the name of ONE directory entry, read-only, through kernel32
    # FindFirstFileW and the matching FindClose and nothing else. Used ONLY by Get-SraSyncRootFacts, ONLY for the exact path
    # of a registered sync root whose drive was confirmed local and whose ancestors were confirmed plain directories.
    # What it does NOT do: no wildcard (a path with '*' or '?' is refused here again), no trailing '\' (the entry itself
    # is asked for, never its children), no second call (no function that continues a search is declared: nothing is enumerated), no open of
    # the folder or of any file, no read of file content (nothing is downloaded from a cloud), no network (the caller has
    # confirmed a local volume before), no change of anything.
    # WIN32_FIND_DATAW is 592 bytes: dwFileAttributes at 0, dwReserved0 (the reparse tag when the attributes carry the
    # reparse-point bit) at 36, cFileName (260 UTF-16 units, zero-terminated) at 44.
    # Returns {Attributes; Tag; Name} or $null when the path is not a plain absolute local path, the call fails
    # (INVALID_HANDLE_VALUE), FindClose does not confirm the release of the search handle, Add-Type is refused (CLM /
    # AppLocker / WDAC / policy; never worked around) or anything throws: every caller treats $null as "not confirmed".
    # Static checks S11 / S11f / S14b / S16b pin this function's exact declarations and its single caller.
    try {
        if (($Path -cnotmatch '^[A-Za-z]:\\[^/:*?"<>|\x00-\x1F]+\z') -or $Path.EndsWith('\') -or ($Path.Length -gt 247)) { return $null }
        if (-not ('NikkeSraFind.Entry' -as [type])) {
            Add-Type -Namespace 'NikkeSraFind' -Name 'Entry' -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true, EntryPoint = "FindFirstFileW")] public static extern System.IntPtr FindFirstFile(string lpFileName, [System.Runtime.InteropServices.Out] byte[] lpFindFileData); [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, EntryPoint = "FindClose")] [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] public static extern bool FindClose(System.IntPtr hFindFile);' -ErrorAction Stop
        }
        $buf = [byte[]]::new(592)
        $h = [NikkeSraFind.Entry]::FindFirstFile($Path, $buf)
        if (($h -eq [IntPtr]::Zero) -or ($h -eq [IntPtr](-1))) { return $null }
        if (-not [NikkeSraFind.Entry]::FindClose($h)) { return $null }
        $name = [System.Text.Encoding]::Unicode.GetString($buf, 44, 520)
        $z = $name.IndexOf([char]0)
        if ($z -lt 1) { return $null }
        return [pscustomobject]@{ Attributes = [long][System.BitConverter]::ToUInt32($buf, 0); Tag = [long][System.BitConverter]::ToUInt32($buf, 36); Name = $name.Substring(0, $z) }
    } catch { return $null }
}

function Test-SraSyncRootDrive([string]$Root) {
    # RECOVERY-002-R2: may the attributes of a registered sync root be asked for? Only when its drive letter is a ready,
    # LOCAL Fixed or Removable NTFS volume whose device is a volume device (the existing data-drive rule: drive type first
    # (GetDriveType, no remote contact), then readiness / format, then QueryDosDevice). A network drive behind a letter, a
    # SUBST letter, a CD, a RAM disk, an unassigned letter or anything not identifiable is $false: nothing below such a
    # letter is queried (no file or directory on a network is ever asked for its attributes).
    return ((Test-SraLocalNtfsForData $Root) -eq $true)
}

function Get-SraSyncRootFacts($Hive = $null) {
    # RECOVERY-002 LIMITED EXCEPTION (read-only; adopted by the coordinator as D-2; pinned by static check S11c): the known
    # cloud-sync roots of this user, so that NO copy of evidence is ever made inside a synchronised folder. Sources: the
    # environment values OneDrive / OneDriveConsumer / OneDriveCommercial and the per-account value
    # HKCU\Software\Microsoft\OneDrive\Accounts\<account>\UserFolder, opened read-only and never changed. No other registry
    # location is read. The values are used for the comparison only: they are never written to an output, a record or a message.
    # $Hive is only for tests (a fake key object); the product never passes it.
    # Same safe-side rules as SRE's SA-18:
    # Safe side of SRE's SA-18 and of the previous candidate (never looser than either):
    #   "no root of that kind" ONLY for: an environment value that is not set; no Accounts key; an account without a
    #     UserFolder value.
    #   UNKNOWN (Ok = $false; the caller then refuses) for: any error while reading; an account key that is listed but
    #     cannot be opened; a UserFolder value whose registry kind is not a plain string (REG_SZ) or that is not a string;
    #     an EMPTY or blank value (empty is not the same as absent); a root that is not a plain absolute local path
    #     "X:\folder..." (relative, UNC, device form, drive root, wildcard or reserved character, control character, stream,
    #     unexpanded "%NAME%", "." / ".." segment); a root with "~" (possible 8.3 short name: it cannot be compared
    #     reliably); R2: a root whose DRIVE is not a confirmed local volume (Test-SraSyncRootDrive: network letter, SUBST,
    #     not identifiable) -- decided BEFORE any attribute of the root or of a folder on the way is asked for;
    #     a root that EXISTS but is reached through a reparse point (any kind, on any folder above it), or is not a
    #     directory; a root that is ITSELF a reparse point, unless (R3, coordinator decision R2-D1 option C) its tag is read
    #     and is one of the 16 Cloud Files tags of the explicit allow-list (Get-SraSyncRootKind 'Cloud'): a junction, a
    #     symbolic link, a mount point, any other tag, a tag that cannot be read and disagreeing attributes stay UNKNOWN.
    #     A cloud-tagged root is a KNOWN SYNC ROOT (as written): the caller refuses any copy below it. Nothing else follows
    #     from the tag.
    # Each root is returned as written and, when it resolves, in its long-name form too. Returns {Ok; Roots}.
    $unknown = [pscustomobject]@{ Ok = $false; Roots = @() }
    $roots = [System.Collections.Generic.List[string]]::new()
    try {
        $raw = [System.Collections.Generic.List[string]]::new()
        foreach ($v in @('OneDrive', 'OneDriveConsumer', 'OneDriveCommercial')) {
            $x = [Environment]::GetEnvironmentVariable($v)
            if ($null -ne $x) { $raw.Add([string]$x) }
        }
        $h = $Hive
        if ($null -eq $h) { $h = [Microsoft.Win32.Registry]::CurrentUser }
        $k = $h.OpenSubKey('Software\Microsoft\OneDrive\Accounts', $false)
        if ($null -ne $k) {
            try {
                foreach ($n in @($k.GetSubKeyNames())) {
                    $s = $k.OpenSubKey($n, $false)
                    if ($null -eq $s) { return $unknown }
                    try {
                        $u = $s.GetValue('UserFolder', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        if ($null -eq $u) { continue }
                        if ([string]$s.GetValueKind('UserFolder') -cne 'String') { return $unknown }
                        if (-not ($u -is [string])) { return $unknown }
                        $raw.Add($u)
                    } finally { $s.Dispose() }
                }
            } finally { $k.Dispose() }
        }
        foreach ($r in $raw) {
            $t = $r.TrimEnd('\')
            if (($t -cnotmatch '^[A-Za-z]:\\[^/:*?"<>|%~\x00-\x1F\x7F]+\z') -or (-not (Test-SraLocalPath $t).Ok)) { return $unknown }
            # R2: the drive first. Nothing below a letter that is not a confirmed local volume is asked for anything.
            if (-not (Test-SraSyncRootDrive $t)) { return $unknown }
            # every EXISTING part ABOVE the root is a plain directory (a reparse point of any kind on the way: UNKNOWN, and
            # nothing beyond it is asked for anything). The root ITSELF is a plain directory, or (R3) a directory whose
            # reparse tag was read and is on the Cloud Files allow-list; any other answer is UNKNOWN.
            # A part that does not exist ends the walk (nothing below it exists): such a root is compared as written only.
            $cur = $t.Substring(0, 3); $segs = @($t.Substring(3).Split('\'))
            for ($i = 0; $i -lt $segs.Count; $i++) {
                $cur = [System.IO.Path]::Combine($cur, $segs[$i])
                $at = Get-SraPathAttributes $cur
                if ($null -eq $at) { break }
                if ((Get-SraKind $at) -ceq 'Directory') { continue }
                if ($i -lt ($segs.Count - 1)) { return $unknown }
                # the registered root itself, not a plain directory. Only a DIRECTORY that carries a reparse point (and no
                # device bit) is asked for its tag (this exact path only); the tag decides. Anything else is unknown at once.
                if ((($at -band 0x10) -eq 0) -or (($at -band 0x400) -eq 0) -or (($at -band 0x40) -ne 0)) { return $unknown }
                if ((Get-SraSyncRootKind $at (Get-SraReparseTagFacts $cur) $segs[$i]) -cne 'Cloud') { return $unknown }
                # (review R3-F2) a cloud-tagged root has no long-name form of its own (the lookup below refuses a reparse
                # point), so it is ALSO listed as "long name of its parent" + its own name: a root registered through a
                # short name of a folder above it is then still matched.
                if ($i -ge 1) {
                    $pl = Resolve-SraLongDirectory ([System.IO.Path]::GetDirectoryName($cur))
                    if ($null -ne $pl) { $alt = [System.IO.Path]::Combine($pl, $segs[$i]); if (-not [string]::Equals($alt, $t, [StringComparison]::OrdinalIgnoreCase)) { $roots.Add($alt) } }
                }
            }
            $roots.Add($t)
            $long = Resolve-SraLongDirectory $t
            if (($null -ne $long) -and (-not [string]::Equals($long, $t, [StringComparison]::OrdinalIgnoreCase))) { $roots.Add($long) }
        }
        return [pscustomobject]@{ Ok = $true; Roots = @($roots.ToArray()) }
    } catch { return $unknown }
}

function Get-SraSyncVerdict([string]$Path, $SyncFacts) {
    # RECOVERY-002-R1 (A002-R01): may a copy of evidence be written below $Path (an existing local directory)?
    #   'OK'      the sync-root facts are known, $Path (as given and in its long-name form) is not a root and not below one,
    #             and no root sits on ANOTHER drive letter that leads to the same volume as $Path (or to an unknown device:
    #             SUBST, unmapped or other alias letters cannot be compared as strings);
    #   'SYNC'    $Path is a known cloud-sync root or lies below one;
    #   'UNKNOWN' anything that cannot be confirmed (facts not known, $Path not resolvable, device unknown, alias letter).
    # Only 'OK' allows a copy. Read-only; nothing is created.
    try {
        if (($null -eq $SyncFacts) -or ((Get-SraProp $SyncFacts 'Ok') -ne $true)) { return 'UNKNOWN' }
        if (-not (Test-SraLocalPath $Path).Ok) { return 'UNKNOWN' }
        $long = Resolve-SraLongDirectory $Path
        if ($null -eq $long) { return 'UNKNOWN' }
        $roots = @(Get-SraProp $SyncFacts 'Roots')
        if (@($roots | Where-Object { -not ($_ -is [string]) }).Count -gt 0) { return 'UNKNOWN' }
        if ((Test-SraPathInRoots $Path $roots) -or (Test-SraPathInRoots $long $roots)) { return 'SYNC' }
        $letter = $long.Substring(0, 2); $dev = $null; $seen = @{}
        foreach ($r in $roots) {
            if ($r.Length -lt 2) { return 'UNKNOWN' }
            $rl = $r.Substring(0, 2)
            if ([string]::Equals($rl, $letter, [StringComparison]::OrdinalIgnoreCase) -or $seen.ContainsKey($rl.ToUpperInvariant())) { continue }
            $seen[$rl.ToUpperInvariant()] = $true
            if ($null -eq $dev) { $dev = Get-SraDosDeviceTarget $letter }
            if (Test-SraVolumeAlias $letter $dev $rl (Get-SraDosDeviceTarget $rl)) { return 'UNKNOWN' }
        }
        return 'OK'
    } catch { return 'UNKNOWN' }
}

function Test-SraAncestorChainSafe([string]$Dir) {
    # R4 (K-002 F-01 b / f): the ANCESTOR RULE of Test-SraRecoveryAreaSafe, unchanged, as its own function. It is asked for
    # the parent of a work area (by Test-SraRecoveryAreaSafe) and for the temp folder BEFORE a work area is created and
    # before the first Add-Type of an analysis run. READ of security descriptors with managed calls only (no native call,
    # nothing is changed). $true only when every check passes; any doubt or error is $false.
    try {
        if ([string]::IsNullOrEmpty($Dir) -or ($Dir -cnotmatch '^[A-Za-z]:\\')) { return $false }   # (review R4-F8) absolute drive paths only
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        try { $mine = [string]$me.User.Value } finally { $me.Dispose() }
        # $Dir and EVERY directory above it, up to the drive root (review m3): no account other than the current user, SYSTEM,
        # Administrators and TrustedInstaller may be able to put something else in the place of a directory on the way to
        # the area. For each such directory D (rules that apply to D itself; inherit-only entries are skipped; Deny ignored):
        #   - D's owner is one of those trusted identities (an owner can always change D's security);
        #   - no other identity is allowed to delete / rename items IN D or to change D's security
        #     (mask 0x100C0040: delete child, write DAC, write owner, generic all);
        #   - no other identity is allowed to DELETE / RENAME D ITSELF (0x10000) while some other identity may also create a
        #     directory in D's parent (0x4 add subdirectory, generic write / all): moving D away needs the first, putting a
        #     new D in its place needs the second. The drive root has no parent and cannot be renamed.
        # The right to CREATE new items next to the area (or in the temp folder) is not refused: a new sibling cannot touch
        # this area (its own DACL is protected, its name is a fresh GUID that had to be absent), and temp folders commonly
        # carry such entries. (R4: so this rule does NOT protect other files created in the temp folder, e.g. by Add-Type.)
        $trusted = @($mine, 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        $dirs = [System.Collections.Generic.List[string]]::new()
        $cur = [System.IO.Path]::GetDirectoryName([System.IO.Path]::Combine($Dir, 'x'))      # = $Dir itself, root kept as "X:\"
        while (-not [string]::IsNullOrEmpty($cur)) { $dirs.Add($cur); $cur = [System.IO.Path]::GetDirectoryName($cur) }
        if (($dirs.Count -lt 1) -or ($dirs.Count -gt 64)) { return $false }
        $othersDelete = @{}; $othersAdd = @{}
        foreach ($d in $dirs) {
            if ((Get-SraKind (Get-SraPathAttributes $d)) -cne 'Directory') { return $false }
            $da = [System.IO.Directory]::GetAccessControl($d)
            if ($trusted -cnotcontains [string]$da.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $false }
            $othersDelete[$d] = $false; $othersAdd[$d] = $false
            foreach ($r in @($da.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
                if (([string]$r.AccessControlType -cne 'Allow') -or ($trusted -ccontains [string]$r.IdentityReference.Value)) { continue }
                if (([int]$r.PropagationFlags -band 2) -ne 0) { continue }                                  # InheritOnly: not for D itself
                $m = [int]$r.FileSystemRights
                if (($m -band 0x100C0040) -ne 0) { return $false }
                if (($m -band 0x10000) -ne 0) { $othersDelete[$d] = $true }
                if (($m -band 0x40000004) -ne 0) { $othersAdd[$d] = $true }
            }
        }
        for ($k = 0; $k -lt ($dirs.Count - 1); $k++) { if ($othersDelete[$dirs[$k]] -and $othersAdd[$dirs[$k + 1]]) { return $false } }
        return $true
    } catch { return $false }
}

function Test-SraRecoveryAreaSafe($Area, $SyncFacts) {
    # RECOVERY-002: the conditions under which the engine may WRITE into this run's work area (checked before the recovery
    # inputs are copied, again right before the recovery call and again afterwards). ALL must hold, any doubt is $false:
    #   the drive letter still leads to the device recorded when the area was created; the area, db\ and ese\ are plain
    #   directories reached through plain directories only (no reparse point); the marker file holds this run's text;
    #   the area's owner is the current user; its DACL is protected (no inheritance) and holds only Allow rules for exactly
    #   the current user, SYSTEM and Administrators (READ of the security descriptor only; nothing is changed);
    #   no directory above the area (up to the drive root) lets another account replace a directory on the way to the area;
    #   db\ and ese\ are owned by the current user and carry only the three rules inherited from the area;
    #   the sync verdict of the area is 'OK' (Get-SraSyncVerdict: facts known, not in a sync root, no alias letter).
    try {
        $al = ([string]$Area.Path).Substring(0, 2)
        if (Test-SraVolumeAlias $al (Get-SraProp $Area 'Device') $al (Get-SraDosDeviceTarget $al)) { return $false }
        foreach ($d in @($Area.Path, [System.IO.Path]::Combine($Area.Path, 'db'), [System.IO.Path]::Combine($Area.Path, 'ese'))) { if (-not (Test-SraPlainDirectoryChain $d)) { return $false } }
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        try { $mine = [string]$me.User.Value } finally { $me.Dispose() }
        $want = @($mine, 'S-1-5-18', 'S-1-5-32-544')
        $acl = [System.IO.Directory]::GetAccessControl($Area.Path)
        if (-not $acl.AreAccessRulesProtected) { return $false }
        if ([string]$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -cne $mine) { return $false }
        $seen = @{}
        foreach ($r in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            if ([string]$r.AccessControlType -cne 'Allow') { return $false }
            $id = [string]$r.IdentityReference.Value
            if ($want -cnotcontains $id) { return $false }
            $seen[$id] = $true
        }
        if ($seen.Count -ne 3) { return $false }
        # EVERY directory above the area, up to the drive root (review m3): Test-SraAncestorChainSafe (R4: the same rule,
        # moved into its own function so that it can also be asked for the temp folder before the area exists).
        if (-not (Test-SraAncestorChainSafe ([System.IO.Path]::GetDirectoryName(([string]$Area.Path).TrimEnd('\'))))) { return $false }
        # db\ and ese\ (A002-R02 b): owned by the current user; their rules are ONLY the three inherited from the area (no rule
        # of their own, no other identity, Allow only): nothing was added to them after the area was created.
        foreach ($sub in @('db', 'ese')) {
            $sa = [System.IO.Directory]::GetAccessControl([System.IO.Path]::Combine($Area.Path, $sub))
            if ([string]$sa.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -cne $mine) { return $false }
            $sseen = @{}
            foreach ($r in @($sa.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
                if (([string]$r.AccessControlType -cne 'Allow') -or (-not $r.IsInherited)) { return $false }
                $id = [string]$r.IdentityReference.Value
                if ($want -cnotcontains $id) { return $false }
                $sseen[$id] = $true
            }
            if ($sseen.Count -ne 3) { return $false }
        }
        # the marker (a file INSIDE the area) is read only now, after owner, rules and ancestors were confirmed
        if ([System.Text.Encoding]::ASCII.GetString((Read-SraBytes ([System.IO.Path]::Combine($Area.Path, 'AREA_MARKER.txt')) 4096)) -cne $Area.MarkerText) { return $false }
        # not synchronised: only a confirmed 'OK' passes (a sync root, an alias letter or anything unknown is unsafe)
        if ((Get-SraSyncVerdict $Area.Path $SyncFacts) -cne 'OK') { return $false }
        return $true
    } catch { return $false }
}

function Get-SraPreservedSourceRecheck([string]$SrumFolder, $Expected, [string]$SourceLetter, $SourceDevice) {
    # RECOVERY-002: re-reads the PRESERVED originals (read-only, never changed) that were used -- the database and every
    # recovery input -- and compares each SHA-256 with the hash list's value. $Expected: name -> SHA-256.
    # BEFORE anything is hashed (RA-05): the drive letter of the preserved set must still lead to the device seen at the
    # start of the run, <case>_srum\srum_files must still be reached through plain directories only, and every file must be
    # a plain file. If that cannot be confirmed the result is 'not_performed' (nothing is read): it is never 'match'.
    # 'match' (all equal) / 'mismatch' (a difference, or a preserved file is gone) / 'not_performed' (not confirmed / error).
    try {
        if (($null -eq $Expected) -or (@($Expected.Keys).Count -eq 0)) { return 'not_performed' }
        if (Test-SraVolumeAlias $SourceLetter $SourceDevice $SourceLetter (Get-SraDosDeviceTarget $SourceLetter)) { return 'not_performed' }
        $dir = [System.IO.Path]::Combine($SrumFolder, 'srum_files')
        if ((-not $dir.StartsWith($SourceLetter + '\', [StringComparison]::OrdinalIgnoreCase)) -or (-not (Test-SraPlainDirectoryChain $dir))) { return 'not_performed' }
        $kinds = @{}
        foreach ($n in @($Expected.Keys)) {
            if (-not (Test-SraSrumFileName $n)) { return 'not_performed' }
            $a = Get-SraPathAttributes ([System.IO.Path]::Combine($dir, $n))
            if ($null -eq $a) { $kinds[$n] = 'Absent' } else { $kinds[$n] = Get-SraKind $a }
            if ($kinds[$n] -ceq 'Other') { return 'not_performed' }
        }
        foreach ($n in @($Expected.Keys)) {
            if ($kinds[$n] -cne 'File') { return 'mismatch' }
            if ((Get-SraFileSha256 ([System.IO.Path]::Combine($dir, $n))) -cne $Expected[$n]) { return 'mismatch' }
        }
        return 'match'
    } catch { return 'not_performed' }
}

function Test-SraRecoveredCopyUnchanged($Area, [string]$DbPath, $Sha256) {
    # RECOVERY-002: after the read-only analysis, the recovered working copy still has the SHA-256 recorded right after the
    # recovery instance ended. R1 (A002-R02 e): the area's safety and content are confirmed AGAIN before the copy is re-read;
    # if they are not, nothing in the area is read. 'OK' | 'UNSAFE' (area not confirmed: the caller leaves it) | 'CHANGED'.
    try {
        if ((-not (Test-SraRecoveryAreaSafe $Area (Get-SraProp $Area 'RecoverySync'))) -or (-not (Test-SraRecoveryAreaContent $Area))) { return 'UNSAFE' }
        if (($Sha256 -is [string]) -and ((Get-SraFileSha256 $DbPath) -ceq $Sha256)) { return 'OK' }
        return 'CHANGED'
    } catch { return 'UNSAFE' }
}

function Test-SraRecoveryAreaContent($Area) {
    # RECOVERY-002: only expected items in the work area: db\ holds plain files that this run copied (recorded) or that the
    # engine creates next to the working copy under the base name SRU (new log generation, checkpoint, temp log, reserve logs,
    # the flush map SRUDB.jfm by its exact name); ese\ holds only the engine's side files; nothing else, no reparse point.
    try {
        $known = @{}; foreach ($i in $Area.Items) { $known[$i.ToLowerInvariant()] = $true }
        foreach ($sub in @('db', 'ese')) {
            foreach ($e in [System.IO.DirectoryInfo]::new([System.IO.Path]::Combine($Area.Path, $sub)).GetFileSystemInfos()) {
                if ((Get-SraKind ([int]$e.Attributes)) -cne 'File') { return $false }
                $n = [string]$e.Name
                if ($sub -ceq 'db') { if (-not ($known.ContainsKey(('db\' + $n).ToLowerInvariant()) -or ($n -cmatch '^(SRU[0-9A-Fa-f]{5}\.log|SRU\.chk|SRUtmp\.log|SRUres[0-9A-Fa-f]{5}\.jrs)\z') -or ($n -ceq 'SRUDB.jfm'))) { return $false } }
                else { if ($n -cnotmatch '^(edb|res|tmp)[A-Za-z0-9]*\.(log|chk|jrs|edb)\z|^tmp\.edb\z') { return $false } }
            }
        }
        return $true
    } catch { return $false }
}

function Test-SraRecoveryWorkFiles($Area, $Expected) {
    # RECOVERY-002 (RA-01): right before the recovery call, the files the engine will be pointed at are still the ones this
    # run created and verified. db\ holds exactly those files and ese\ is empty. For the database and every recovery input
    # in <area>\db\ (ALL of them, or the answer is not 'OK'): the folder is on a ready local Fixed NTFS volume; a plain file (no reparse point); NOT a hard link (a file with
    # a second name elsewhere would let the engine write outside the area); and its SHA-256 still equals the hash list value
    # it was verified against while copying.
    # R2 (R1-D1, HOLD of A002-R02 c closed): the number of names is read from the file system through the open read handle
    # (Test-SraSingleLinkFileSha256 -> Get-SraFileHandleFacts, the number of links must be 1) and the hash is taken
    # over the SAME handle. The PowerShell engine's link-type method is still asked first, but only as an additional early
    # refusal: its empty answer is NEVER the reason a file is accepted.
    # 'OK' | 'UNSAFE' (kind / link / cannot be confirmed; takes precedence) | 'CHANGED' (bytes differ: an integrity error
    # for the caller).
    try {
        if (($null -eq $Expected) -or (@($Expected.Keys).Count -eq 0)) { return 'UNSAFE' }
        # R1 (A002-R02 c): the engine method's answer "no link" is relied on only on Windows PowerShell 5.1 (the product
        # target; there a check that cannot be made throws -> 'UNSAFE'). Other engines: not confirmed -> 'UNSAFE'.
        if ($PSVersionTable.PSVersion.Major -ne 5) { return 'UNSAFE' }
        $dir = [System.IO.Path]::Combine($Area.Path, 'db')
        if (-not (Test-SraLocalFixedNtfs $dir)) { return 'UNSAFE' }
        # R2 (independent review F2): BEFORE the call, db\ holds EXACTLY the expected files (the database and the copied
        # inputs) and ese\ is empty. A file that this run did not copy and verify -- also one carrying a name the engine
        # would use later (checkpoint, temp log, reserve log, another log generation, flush map, temp database) -- is not
        # handed to the engine: it has no verified hash and no link check. (After the call such engine-made files are
        # expected; that is Test-SraRecoveryAreaContent's rule and it stays as it is.)
        $want = @{}; foreach ($n in @($Expected.Keys)) { $want[([string]$n).ToUpperInvariant()] = $true }
        if ($want.Count -ne @($Expected.Keys).Count) { return 'UNSAFE' }
        $have = @([System.IO.DirectoryInfo]::new($dir).GetFileSystemInfos())
        if ($have.Count -ne $want.Count) { return 'UNSAFE' }
        foreach ($e in $have) { if (-not $want.ContainsKey(([string]$e.Name).ToUpperInvariant())) { return 'UNSAFE' } }
        if (@([System.IO.DirectoryInfo]::new([System.IO.Path]::Combine($Area.Path, 'ese')).GetFileSystemInfos()).Count -ne 0) { return 'UNSAFE' }
        foreach ($n in @($Expected.Keys)) {
            if (-not (Test-SraSrumFileName $n)) { return 'UNSAFE' }
            $p = [System.IO.Path]::Combine($dir, $n)
            if ((Get-SraKind (Get-SraPathAttributes $p)) -cne 'File') { return 'UNSAFE' }
            $lt = [Microsoft.PowerShell.Commands.InternalSymbolicLinkLinkCodeMethods]::GetLinkType([psobject][System.IO.FileInfo]::new($p))
            if (-not [string]::IsNullOrEmpty([string]$lt)) { return 'UNSAFE' }
        }
        $changed = $false
        foreach ($n in @($Expected.Keys)) {
            if (-not ($Expected[$n] -is [string])) { return 'UNSAFE' }
            $one = Test-SraSingleLinkFileSha256 ([System.IO.Path]::Combine($dir, $n)) $Expected[$n]
            if ($one -ceq 'CHANGED') { $changed = $true } elseif ($one -cne 'OK') { return 'UNSAFE' }
        }
        if ($changed) { return 'CHANGED' }
        return 'OK'
    } catch { return 'UNSAFE' }
}

function Invoke-SraRecoveryStage([string]$SrumFolder, $Area, $SetCheck, $IndexEntries, [string]$DbPath, $WorkingCopySha256, [string]$SourceLetter, $SourceDevice) {
    # RECOVERY-002: the whole recovery stage for a DIRTY verified working copy (clean databases never come here).
    # Soft recovery = replay of the preserved transaction logs by the Windows ESE engine; it WRITES to the working copy in
    # this run's work area and to nothing else. The preserved originals are only read. No repair, no option that tolerates
    # lost logs or a missing database, no second attempt, no other tool.
    # Order: preserved set complete -> recovery inputs = every allow-listed file of the verified hash list below srum_files/
    # except the database -> ESE available -> work area safe (owner, protected DACL, not synchronised) -> size limits and free
    # space -> each input copied with its hash checked against the hash list (a mismatch is an INTEGRITY error and stops the
    # run, like the database's) -> headers (one page each) and the pure pre-check -> area checked again and the work files
    # re-verified (plain, no hard link, same bytes; changed bytes are an INTEGRITY error) -> ONE recovery call -> area safety
    # FIRST (if it fails nothing in the area is read any more and the area is left) -> content -> header and hash -> re-hash
    # of the preserved originals (after their path and volume were confirmed). An unconfirmed end of the engine instance
    # (JetTerm failed / exception) leaves the area in place: it is never deleted while the engine may still use it.
    # status: not_attempted = stopped before the recovery JetInit call; failed = that call was made but success is not
    # confirmed; recovered = confirmed clean, changed, originals re-checked. Returns the recovery facts (New-SraRecoveryFacts
    # shape + SourceExpected + EnvironmentUnsupported); fixed codes, states, counts and hashes only.
    $f = New-SraRecoveryFacts 'not_attempted' 'dirty' 'RCV_SET_INCOMPLETE'
    $f | Add-Member -NotePropertyName SourceExpected -NotePropertyValue $null
    $f | Add-Member -NotePropertyName EnvironmentUnsupported -NotePropertyValue $false
    if (($SourceLetter -cnotmatch '^[A-Za-z]:\z') -or (-not (Test-SraVolumeDevice $SourceDevice))) { $f.ResultCode = 'RCV_WORK_AREA_UNSAFE'; return $f }
    if (($SetCheck.Complete -ne $true) -or (-not ($WorkingCopySha256 -is [string]))) { return $f }
    $ls = Get-SraLogSetText $IndexEntries
    if (-not $ls.Ok) { $f.ResultCode = 'RCV_LOG_SET_UNEXPECTED'; return $f }
    if ($ls.Count -eq 0) { $f.ResultCode = 'RCV_CURRENT_LOG_MISSING'; return $f }
    $inputs = [System.Collections.Generic.List[object]]::new(); $expected = [ordered]@{ 'SRUDB.dat' = $WorkingCopySha256 }
    foreach ($line in $ls.Text.Substring(0, $ls.Text.Length - 1).Split("`n")) {
        $name = $line.Substring(66 + 11)
        if ((Get-SraRecoveryFileRole $name) -ceq 'other') { $f.ResultCode = 'RCV_LOG_SET_UNEXPECTED'; return $f }
        $inputs.Add([pscustomobject]@{ Name = $name; Sha256 = $line.Substring(0, 64) }); $expected[$name] = $line.Substring(0, 64)
    }
    if (-not (Initialize-SraEseInterop)) { $f.ResultCode = 'RCV_ENVIRONMENT_UNSUPPORTED'; $f.EnvironmentUnsupported = $true; return $f }
    $sync = Get-SraSyncRootFacts
    # the sync facts of this run stay with the area: the cleanup confirms the area with them again before it deletes anything
    $Area | Add-Member -NotePropertyName RecoverySync -NotePropertyValue $sync -Force
    # R1 (A002-R02 a): once the area is not confirmed safe it is not trusted any more: nothing in it is read again and it
    # is never deleted by this run (reported as left).
    if (-not (Test-SraRecoveryAreaSafe $Area $sync)) { $Area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force; $f.ResultCode = 'RCV_WORK_AREA_UNSAFE'; return $f }
    # sizes (file system metadata only) -> limits and free space, before anything is copied
    $sizes = [System.Collections.Generic.List[long]]::new()
    foreach ($i in $inputs) {
        $p = [System.IO.Path]::Combine($SrumFolder, 'srum_files', $i.Name)
        if ((Get-SraKind (Get-SraPathAttributes $p)) -cne 'File') { throw 'SRA_READ_NOT_REGULAR' }
        $sizes.Add([long][System.IO.FileInfo]::new($p).Length)
    }
    $lim = Test-SraRecoveryLimits @($sizes.ToArray()) ([long][System.IO.FileInfo]::new($DbPath).Length) ([long][System.IO.DriveInfo]::new(([string]$Area.Path).Substring(0, 3)).AvailableFreeSpace)
    if ($lim -cne 'OK') { $f.ResultCode = $lim; return $f }
    # verified copies (hash while copying; SRA_WORKING_COPY_HASH_MISMATCH is thrown and ends the run as an integrity error)
    $dbDir = [System.IO.Path]::Combine($Area.Path, 'db')
    foreach ($i in $inputs) { [void](Copy-SraWorkingCopy $SrumFolder $Area $i.Name $i.Sha256 $null) }
    # headers: ONE page of each file, never a whole log
    $dbh = ConvertFrom-SraRecoveryDbHeader (Read-SraHeaderBytes $DbPath)
    $files = [System.Collections.Generic.List[object]]::new(); $logLen = [long]-1; $sameLen = $true
    foreach ($i in $inputs) {
        $role = Get-SraRecoveryFileRole $i.Name; $h = $null; $cp = [System.IO.Path]::Combine($dbDir, $i.Name)
        if (($role -ceq 'current_log') -or ($role -ceq 'numbered_log')) {
            $h = ConvertFrom-SraLogHeader (Read-SraHeaderBytes $cp)
            $len = [long][System.IO.FileInfo]::new($cp).Length
            if ($logLen -lt 0) { $logLen = $len } elseif ($len -ne $logLen) { $sameLen = $false }
        } elseif ($role -ceq 'checkpoint') { $h = ConvertFrom-SraChkHeader (Read-SraHeaderBytes $cp) }
        $files.Add([pscustomobject]@{ Name = $i.Name; Header = $h })
    }
    $pre = Test-SraRecoverySet $dbh @($files.ToArray())
    if (-not $pre.Ok) { $f.ResultCode = $pre.Code; return $f }
    # all log generations have one size, a whole number of KiB of at least 32 KiB (the engine is given this size)
    if ((-not $sameLen) -or ($logLen -lt 32768) -or (($logLen % 1024) -ne 0) -or ($logLen -gt 67108864)) { $f.ResultCode = 'RCV_LOG_SET_UNEXPECTED'; return $f }
    if ((-not (Test-SraRecoveryAreaSafe $Area $sync)) -or (-not (Test-SraRecoveryAreaContent $Area))) { $Area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force; $f.ResultCode = 'RCV_WORK_AREA_UNSAFE'; return $f }
    # RA-01: the database and every input in db\ are still plain files, not hard links, with the verified bytes
    $wf = Test-SraRecoveryWorkFiles $Area $expected
    if ($wf -cne 'OK') { $Area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force }
    if ($wf -ceq 'CHANGED') { throw 'SRA_WORKING_COPY_HASH_MISMATCH' }
    if ($wf -cne 'OK') { $f.ResultCode = 'RCV_WORK_AREA_UNSAFE'; return $f }
    # (review m2) the re-hash above can take a while: the area check is repeated immediately before the engine call
    if (-not (Test-SraRecoveryAreaSafe $Area $sync)) { $Area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force; $f.ResultCode = 'RCV_WORK_AREA_UNSAFE'; return $f }
    # ---- ONE recovery call (never repeated)
    $r = Invoke-SraSoftRecovery $Area $DbPath ([int]$dbh.PageSize) ([int]($logLen / 1024))
    $f.Jet = @($r.Diagnostics)
    if ($r.Stage -ceq 'not_called') { $f.ResultCode = 'RCV_PARAMETER_FAILED'; return $f }
    # ---- from here the recovery JetInit call was made: failed unless everything below is confirmed
    $f.Status = 'failed'; $f.Method = 'ese_soft_recovery_v1'; $f.SourceExpected = $expected
    $f.LogSetSha256 = Get-SraBytesSha256 ([System.Text.UTF8Encoding]::new($false).GetBytes($ls.Text)); $f.LogSetCount = [int]$ls.Count
    $f.ResultCode = 'RCV_JET_INIT_FAILED'
    if ($r.Stage -ceq 'init_warning') { $f.ResultCode = 'RCV_JET_INIT_WARNING' } elseif ($r.Stage -ceq 'term_failed') { $f.ResultCode = 'RCV_JET_TERM_FAILED' } elseif ($r.Stage -ceq 'state_unknown') { $f.ResultCode = 'RCV_JET_STATE_UNKNOWN' }
    # RA-02: the end of the engine instance is not confirmed -> the area may still be in use: never deleted by this run
    if (@('term_failed', 'state_unknown') -ccontains $r.Stage) { $Area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'engine end not confirmed' -Force }
    # the preserved originals are re-checked in every case (they are outside the area; their own path is confirmed first)
    $f.SourceRecheck = Get-SraPreservedSourceRecheck $SrumFolder $expected $SourceLetter $SourceDevice
    # RA-02 (review M1): with an unconfirmed engine end NOTHING in the area is read (the engine may still hold the files)
    if (@('term_failed', 'state_unknown') -ccontains $r.Stage) { return $f }
    # RA-03: area safety FIRST; if it is not confirmed, nothing in the area is read any more and the area is left as it is
    if (-not (Test-SraRecoveryAreaSafe $Area $sync)) {
        $Area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force
        if ($r.Stage -ceq 'done') { $f.ResultCode = 'RCV_WORK_AREA_CHANGED' }
        return $f
    }
    $contentOk = Test-SraRecoveryAreaContent $Area
    $post = $null
    try {
        if ($contentOk -and ((Get-SraKind (Get-SraPathAttributes $DbPath)) -ceq 'File')) {
            $post = ConvertFrom-SraRecoveryDbHeader (Read-SraHeaderBytes $DbPath)
            $f.RecoveredState = $post.EseState; $f.RecoveredSha256 = Get-SraFileSha256 $DbPath
        }
    } catch { $post = $null; $f.RecoveredState = $null; $f.RecoveredSha256 = $null }   # unreadable afterwards: stays failed (post state not confirmed)
    if ($r.Stage -cne 'done') { return $f }
    if (-not $contentOk) { $f.ResultCode = 'RCV_UNEXPECTED_FILE'; return $f }
    if (($null -eq $post) -or ($post.EseState -cne 'clean') -or ($post.RequiredMin -ne 0) -or ($post.RequiredMax -ne 0)) { $f.ResultCode = 'RCV_POST_STATE_NOT_CLEAN'; return $f }
    if ($f.RecoveredSha256 -ceq $WorkingCopySha256) { $f.ResultCode = 'RCV_DB_NOT_CHANGED'; return $f }
    if ($f.SourceRecheck -ceq 'mismatch') { $f.ResultCode = 'RCV_SOURCE_RECHECK_MISMATCH'; return $f }
    if ($f.SourceRecheck -cne 'match') { $f.ResultCode = 'RCV_SOURCE_RECHECK_NOT_PERFORMED'; return $f }
    $f.Status = 'recovered'; $f.ResultCode = 'RCV_RECOVERED'; $f.EffectiveState = 'clean'
    return $f
}

function Remove-SraWorkArea($Area) {
    # Cleanup of THIS run's work area only: marker text, plain canonical area, inventory = recorded items plus
    # ESE side files below "ese\" (created by JetInit there; file names checked) and the flush map db\SRUDB.jfm next
    # to the working copy (exact name), no reparse point; then
    # non-recursive deletes, deepest first. Any doubt: stop and return 'RESIDUE:<reason>'.
    try {
        # RECOVERY-002 (RA-02 / RA-03): the recovery stage marked this area "do not clean" (the end of the engine instance or
        # the area's safety was not confirmed): nothing is read or deleted here; the area is reported as left.
        $nc = Get-SraProp $Area 'NoCleanup'
        if ($null -ne $nc) { if ($nc -ceq 'engine end not confirmed') { return 'RESIDUE:engine end not confirmed' }; return 'RESIDUE:area safety not confirmed' }
        # R1 (A002-R02 e) / R4 (K-002 F-01 d): EVERY area is deleted only if it still passes the safety check (owner, DACL of
        # the area / db / ese, ancestors, marker, device, sync verdict) -- also when no recovery was attempted (clean database,
        # no database) and for a caller that kept no sync facts (they are read again here); otherwise it is left untouched.
        $rsync = Get-SraProp $Area 'RecoverySync'
        if ($null -eq $rsync) { $rsync = Get-SraSyncRootFacts }
        if (-not (Test-SraRecoveryAreaSafe $Area $rsync)) { return 'RESIDUE:area safety not confirmed' }
        # U1R1-R04: the drive letter must still lead to the device recorded at creation (a valid volume device);
        # otherwise nothing is deleted and the work area is reported as left.
        $al = ([string]$Area.Path).Substring(0, 2)
        if (Test-SraVolumeAlias $al (Get-SraProp $Area 'Device') $al (Get-SraDosDeviceTarget $al)) { return 'RESIDUE:area volume not confirmed' }
        if (-not (Test-SraPlainDirectoryChain $Area.Path)) { return 'RESIDUE:area not plain' }
        $marker = [System.IO.Path]::Combine($Area.Path, 'AREA_MARKER.txt')
        if ([System.Text.Encoding]::ASCII.GetString((Read-SraBytes $marker 4096)) -cne $Area.MarkerText) { return 'RESIDUE:marker mismatch' }
        $known = @{}; foreach ($i in $Area.Items) { $known[$i.ToLowerInvariant()] = $true }
        $toDelete = [System.Collections.Generic.List[string]]::new()
        foreach ($sub in @('', 'db', 'ese')) {
            $dir = if ($sub.Length -eq 0) { $Area.Path } else { [System.IO.Path]::Combine($Area.Path, $sub) }
            foreach ($e in [System.IO.DirectoryInfo]::new($dir).GetFileSystemInfos()) {
                $rel = if ($sub.Length -eq 0) { [string]$e.Name } else { $sub + '\' + [string]$e.Name }
                $kind = Get-SraKind ([int]$e.Attributes)
                if ($kind -ceq 'Other') { return 'RESIDUE:reparse point or device' }
                $eseSide = ($sub -ceq 'ese') -and ($kind -ceq 'File') -and ([string]$e.Name -cmatch '^(edb|res|tmp)[A-Za-z0-9]*\.(log|chk|jrs|edb)\z|^tmp\.edb\z')
                # ESE flush map of the working copy (created next to the database): exactly db\SRUDB.jfm, a plain file.
                $flushMap = ($sub -ceq 'db') -and ($kind -ceq 'File') -and ([string]$e.Name -ceq 'SRUDB.jfm')
                # RECOVERY-002: files the engine creates next to the working copy during a soft recovery (base name SRU): a new
                # log generation, the checkpoint, the temp log, reserve logs. Copied recovery inputs are recorded items already.
                $rcvSide = ($sub -ceq 'db') -and ($kind -ceq 'File') -and ([string]$e.Name -cmatch '^(SRU[0-9A-Fa-f]{5}\.log|SRU\.chk|SRUtmp\.log|SRUres[0-9A-Fa-f]{5}\.jrs)\z')
                if (-not ($known.ContainsKey($rel.ToLowerInvariant()) -or $eseSide -or $flushMap -or $rcvSide)) { return 'RESIDUE:unexpected item' }
                if ($kind -ceq 'File') { $toDelete.Add($rel) }
            }
        }
        foreach ($rel in $toDelete) { if ($rel -cne 'AREA_MARKER.txt') { [System.IO.File]::Delete([System.IO.Path]::Combine($Area.Path, $rel)) } }
        foreach ($d in @('db', 'ese')) { [System.IO.Directory]::Delete([System.IO.Path]::Combine($Area.Path, $d), $false) }
        [System.IO.File]::Delete($marker)
        [System.IO.Directory]::Delete($Area.Path, $false)
        return 'CLEANED'
    } catch { return 'RESIDUE:cleanup error' }
}

function New-SraOutputFolder([string]$OutputFolder, [string[]]$ForbiddenRoots) {
    # Private output folder (N1-R03): named by the analyst, must not exist, local Fixed or Removable NTFS (U1,
    # SRUM-REM-01), not inside the case, <case>_srum\ or the work area; created new with a protected DACL. Never deleted
    # or overwritten by this tool.
    $p = Test-SraLocalPath $OutputFolder
    if (-not $p.Ok) { throw 'SRA_OUTPUT_PATH' }
    foreach ($f in $ForbiddenRoots) { if (Test-SraPathBelow $p.Value $f) { throw 'SRA_OUTPUT_INSIDE_FORBIDDEN' } }
    $parent = [System.IO.Path]::GetDirectoryName($p.Value)
    $outLetterA = $p.Value.Substring(0, 2)
    if ((-not (Test-SraLocalNtfsForData $p.Value)) -or ($parent.Length -lt 3) -or (($parent.Length -gt 3) -and -not (Test-SraPlainDirectoryChain $parent))) { throw 'SRA_OUTPUT_LOCATION' }
    # U1R2-R03: the same containment on long names: the EXISTING parent is resolved (8.3 short names, real case), the new
    # last name is kept as given; every forbidden root must resolve too. Unresolvable -> refused.
    $parentLong = $null
    if ($parent.Length -eq 3) { $parentLong = $parent.ToUpperInvariant() } else { $parentLong = Resolve-SraLongDirectory $parent }
    if ($null -eq $parentLong) { throw 'SRA_OUTPUT_LOCATION' }
    $outLong = [System.IO.Path]::Combine($parentLong, [System.IO.Path]::GetFileName($p.Value))
    foreach ($f in $ForbiddenRoots) {
        $fLong = Resolve-SraLongDirectory ([string]$f)
        if (($null -eq $fLong) -or (Test-SraPathBelow $outLong $fLong) -or (Test-SraPathBelow $fLong $outLong)) { throw 'SRA_OUTPUT_INSIDE_FORBIDDEN' }
    }
    # U1-R02: the output volume must not be the volume of a forbidden root under ANOTHER letter (string containment above
    # cannot see that); an unknown device counts as a conflict. Only already checked drives are asked here.
    $outDevA = Get-SraDosDeviceTarget $outLetterA
    foreach ($f in $ForbiddenRoots) { $fl = ([string]$f).Substring(0, 2); if (Test-SraVolumeAlias $outLetterA $outDevA $fl (Get-SraDosDeviceTarget $fl)) { throw 'SRA_OUTPUT_VOLUME_ALIAS' } }
    New-SraProtectedDirectory $p.Value
    return $p.Value
}

function Write-SraOutputFile([string]$OutputFolder, [string]$Name, [byte[]]$Bytes, $Written) {
    # Writes one private output file with CreateNew; only the fixed output names (the six outputs and, CR-1, the private
    # analysis record srum_analysis_record.json, written last).
    # CR-1c: when $Written (a list) is given, {Name; Bytes; Sha256} of exactly THESE bytes (the array that is written) is
    # added only after Write, Flush(true) and Dispose all succeeded; a failed write / flush adds nothing (the caller then
    # fails and writes no record).
    if (@('srum_usage.csv', 'srum_targets.json', 'srum_preserved_set.json', 'srum_diagnostics.json', 'srum_unattributed.json', 'srum_summary_shared.json', 'srum_analysis_record.json') -cnotcontains $Name) { throw 'SRA_NAME_NOT_ALLOWED' }
    $sha = $null
    if ($null -ne $Written) { $sha = Get-SraBytesSha256 $Bytes }
    $fs = New-SraFileExclusive $OutputFolder $Name
    try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
    if ($null -ne $Written) { $Written.Add([pscustomobject]@{ Name = $Name; Bytes = $Bytes.Length; Sha256 = $sha }) }
}

function Invoke-SraAnalysis($Request) {
    # Parser MVP end to end. Request: CaseFolder, OutputFolder, FocusStart, FocusEnd, WideStart, WideEnd (optional),
    # ToleranceMinutes, LauncherRoots (SRUM path form), LauncherNames. Order: refuse elevation -> check paths ->
    # independent preserved-set facts and decision (read-only) -> work area -> working copy of SRUDB.dat (hash
    # checked; R4: work-area safety before the first copy, before the read and before the cleanup) -> ESE header -> ESE
    # read (clean databases only) -> M1 analysis -> private output (six files, then the
    # CR-1 record srum_analysis_record.json) -> final volume re-check -> cleanup.
    # Never produces P4-04. Returns fixed codes and counts only (no path). Codes and result shape unchanged by CR-1.
    $area = $null; $cleanup = 'NOT_NEEDED'
    try {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        try { $admin = ([System.Security.Principal.WindowsPrincipal]::new($me)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $me.Dispose() }
        if ($admin) { return [pscustomobject]@{ Code = 'SRA_ELEVATED_REFUSED'; Cleanup = $cleanup } }
        $case = Test-SraLocalPath (Get-SraProp $Request 'CaseFolder')
        if (-not $case.Ok) { return [pscustomobject]@{ Code = 'SRA_CASE_PATH'; Cleanup = $cleanup } }
        $srum = $case.Value + '_srum'
        # U1R2-R01, phase 1 (NO native call yet; the first Add-Type of the run comes after this block): the non-native
        # drive rules of the source and of the temp folder, plain directories, TEMP / TMP / GetTempPath agreement and the
        # temp-inside-evidence check. A SUBST letter or another letter of the same volume can NOT be seen here; phase 2
        # below repeats the full drive rules with the device.
        # SRA-R01: the source must be on a local Fixed or Removable NTFS drive (U1, SRUM-REM-01) and reachable through
        # plain directories only, checked BEFORE anything below the case or <case>_srum is opened (syntax alone is not
        # enough). The fixed code name below is kept unchanged (contract), although Removable is now allowed.
        if ((-not (Test-SraDriveKind $case.Value 'Data')) -or (-not (Test-SraPlainDirectoryChain $case.Value)) -or (-not (Test-SraPlainDirectoryChain $srum))) {
            return [pscustomobject]@{ Code = 'SRA_SOURCE_NOT_LOCAL_FIXED_NTFS'; Cleanup = $cleanup }
        }
        # U1R1-R04 / U1R2-R01: the temp folder (and so the future GUID work area inside it) is TEMP = TMP = GetTempPath on a
        # Fixed NTFS drive through plain directories, and must not lie inside the B0 case or <case>_srum. Compared on long
        # names (a temp path may hold 8.3 short names); unresolvable or disagreeing -> refused.
        $tempDir = Resolve-SraTempDirectory @([Environment]::GetEnvironmentVariable('TEMP'), [Environment]::GetEnvironmentVariable('TMP'), [System.IO.Path]::GetTempPath())
        $caseLong = Resolve-SraLongDirectory $case.Value
        if (($null -eq $tempDir) -or ($null -eq $caseLong)) { return [pscustomobject]@{ Code = 'SRA_TEMP_NOT_ALLOWED'; Cleanup = $cleanup } }
        if ((Test-SraPathBelow $tempDir $caseLong) -or (Test-SraPathBelow $tempDir ($caseLong + '_srum')) -or (Test-SraPathBelow $tempDir $case.Value) -or (Test-SraPathBelow $tempDir $srum)) { return [pscustomobject]@{ Code = 'SRA_TEMP_INSIDE_EVIDENCE'; Cleanup = $cleanup } }
        # R4 (K-002 F-01 b / f): still in phase 1 -- BEFORE the first Add-Type of the run and before anything is created -- the
        # temp folder and every folder above it must pass the ancestor rule of the work-area safety check (managed reads of
        # security descriptors only). A temp folder that another account could replace refuses the run with the existing
        # code SRA_TEMP_NOT_ALLOWED: nothing created, nothing copied, no output, no record.
        if (-not (Test-SraAncestorChainSafe $tempDir)) { return [pscustomobject]@{ Code = 'SRA_TEMP_NOT_ALLOWED'; Cleanup = $cleanup } }
        # U1R2-R01, phase 2 (QueryDosDevice; its Add-Type is the first native step): the full drive rules with the device.
        if (-not (Test-SraLocalNtfsForData $case.Value)) { return [pscustomobject]@{ Code = 'SRA_SOURCE_NOT_LOCAL_FIXED_NTFS'; Cleanup = $cleanup } }
        # U1-R02 / U1R2-R02: the temp folder must be an allowed Fixed NTFS volume with a valid device, and it must not be the
        # case's (= <case>_srum's) volume under ANOTHER letter (paths could then not be compared); unknown -> refused.
        $caseLetter = $case.Value.Substring(0, 2); $caseDev = Get-SraDosDeviceTarget $caseLetter
        if (-not (Test-SraLocalFixedNtfs $tempDir)) { return [pscustomobject]@{ Code = 'SRA_TEMP_NOT_ALLOWED'; Cleanup = $cleanup } }
        if (Test-SraVolumeAlias $caseLetter $caseDev $tempDir.Substring(0, 2) (Get-SraDosDeviceTarget $tempDir.Substring(0, 2))) { return [pscustomobject]@{ Code = 'SRA_VOLUME_ALIAS'; Cleanup = $cleanup } }
        # RECOVERY-002-R1 (A002-R01): the work area will be a new folder directly below the temp folder. Whatever the state
        # of the database (it is not known yet and is not guessed), NO copy of evidence is made unless the temp folder is
        # confirmed NOT to be a cloud-sync folder: a known sync root, or anything that cannot be confirmed, refuses the run
        # here with the existing code SRA_TEMP_NOT_ALLOWED -- before the work area exists, before the preserved set is read,
        # with no output and no record.
        if ((Get-SraSyncVerdict $tempDir (Get-SraSyncRootFacts)) -cne 'OK') { return [pscustomobject]@{ Code = 'SRA_TEMP_NOT_ALLOWED'; Cleanup = $cleanup } }
        $facts = Get-SraPreservedSetFacts $srum $case.Value
        $set = Test-SraPreservedSet $facts
        $area = New-SraWorkArea
        $cleanup = 'PENDING'
        # R4 (K-002 F-01 a / d): BEFORE the output folder and BEFORE the first copy of evidence, the new area must pass the
        # same safety check as the recovery stage (Test-SraRecoveryAreaSafe: device, plain chain, owner and protected DACL of
        # the area, db\ and ese\, every ancestor, marker, sync verdict), whatever the database state (not known yet, not
        # guessed). The sync facts stay with the area (RecoverySync): every later check and the cleanup use them again.
        # Not confirmed -> nothing is copied, no output folder, no record; the area is not trusted any more and is left as it
        # is (RESIDUE), with the existing code SRA_TEMP_NOT_ALLOWED.
        $area | Add-Member -NotePropertyName RecoverySync -NotePropertyValue (Get-SraSyncRootFacts) -Force
        if (-not (Test-SraRecoveryAreaSafe $area (Get-SraProp $area 'RecoverySync'))) {
            $area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force
            return [pscustomobject]@{ Code = 'SRA_TEMP_NOT_ALLOWED'; Cleanup = (Remove-SraWorkArea $area) }
        }
        $out = New-SraOutputFolder (Get-SraProp $Request 'OutputFolder') @($case.Value, $srum, $area.Path)
        $outLetter = $out.Substring(0, 2); $outDev = Get-SraDosDeviceTarget $outLetter
        $ese = [pscustomobject]@{ DatabasePresent = [bool]$set.SrudbPresent; EnvironmentSupported = $true; ReadFailed = $false; HeaderReadable = $false; EseState = 'unknown'; TablesFound = $false; EseRowsUnreadable = 0; IdMapRows = @(); UsageRows = @(); Diagnostics = @() }
        $wcSha = @{}
        # RECOVERY-002: $origState = state of the verified working copy BEFORE any recovery (reported as ese_state, never
        # rewritten); $effState = state the read path may rely on ('clean' only for a clean original or a working copy whose
        # soft recovery was confirmed). A clean database takes the unchanged path: no recovery function is called.
        $origState = 'unknown'; $effState = 'unknown'
        $recov = New-SraRecoveryFacts 'not_applicable' 'unknown' 'RCV_NOT_APPLICABLE_NO_DATABASE'
        if ($set.SrudbPresent) {
            $ixAll = @((ConvertFrom-SraIndexText $facts.IndexText).Value)
            $idx = @($ixAll | Where-Object { $_.RelPath -ceq 'srum_files/SRUDB.dat' })
            $db = Copy-SraWorkingCopy $srum $area 'SRUDB.dat' $idx[0].Sha256 $wcSha
            $hdr = ConvertFrom-SraEseHeader (Read-SraHeaderBytes $db)
            $ese.HeaderReadable = $hdr.Readable; $origState = $hdr.EseState
            if ($origState -ceq 'clean') { $recov = New-SraRecoveryFacts 'not_required' 'clean' 'RCV_NOT_REQUIRED_CLEAN' }
            elseif ($origState -ceq 'dirty') {
                $recov = Invoke-SraRecoveryStage $srum $area $set $ixAll $db $wcSha['SRUDB.dat'] $caseLetter $caseDev
                if ($recov.EnvironmentUnsupported) { $ese.EnvironmentSupported = $false }
            }
            elseif ($origState -ceq 'unreadable_header') { $recov = New-SraRecoveryFacts 'not_applicable' 'unreadable_header' 'RCV_NOT_APPLICABLE_HEADER_UNREADABLE' }
            else { $recov = New-SraRecoveryFacts 'not_applicable' 'unknown' 'RCV_NOT_APPLICABLE_STATE_UNKNOWN' }
            $effState = $recov.EffectiveState
            $ese.EseState = $effState
            if ($effState -ceq 'clean') {
                # R4 (K-002 F-01 c): right before the engine reads ANY database (clean original or recovered copy): the area is
                # confirmed with this run's sync facts; then the working copy must still be ONE plain file name with the
                # expected bytes (clean: the verified copy; recovered: the hash taken right after the recovery); then the area
                # once more (the hash can take a while). Not confirmed -> nothing is read, the area is left (RESIDUE) and the
                # run ends with an error (no output, no state guessed); other bytes -> the working copy's integrity error.
                # (review R4-F5) the ESE interop is compiled first (no-op when already loaded; a refusal is reported by the reader as
                # before), so that no compile step lies between the last area check below and the engine start.
                [void](Initialize-SraEseInterop)
                $rdSha = $wcSha['SRUDB.dat']; if ($recov.Status -ceq 'recovered') { $rdSha = $recov.RecoveredSha256 }
                $rdSync = Get-SraProp $area 'RecoverySync'
                $rdLink = 'UNSAFE'
                if (($rdSha -is [string]) -and (Test-SraRecoveryAreaSafe $area $rdSync)) { $rdLink = Test-SraSingleLinkFileSha256 $db $rdSha }
                if (($rdLink -ceq 'OK') -and (-not (Test-SraRecoveryAreaSafe $area $rdSync))) { $rdLink = 'UNSAFE' }
                if ($rdLink -cne 'OK') { $area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force }
                if ($rdLink -ceq 'CHANGED') { throw 'SRA_WORKING_COPY_HASH_MISMATCH' }
                if ($rdLink -cne 'OK') { throw 'SRA_WORK_AREA_NOT_CONFIRMED' }
                $read = Read-SraEseTables $db $area $hdr.PageSize
                $ese.EnvironmentSupported = $read.EnvironmentSupported; $ese.TablesFound = $read.TablesFound; $ese.ReadFailed = $read.ReadFailed; $ese.EseRowsUnreadable = $read.EseRowsUnreadable
                $ese.IdMapRows = $read.IdMapRows; $ese.UsageRows = $read.UsageRows; $ese.Diagnostics = $read.Diagnostics
                # R1 (A002-R02 d): the reader's engine instance did not confirm its end: the engine may still hold the
                # working copy, so the area is never deleted by this run (reported as left).
                $readEnded = ((Get-SraProp $read 'EngineEnded') -eq $true)
                if (-not $readEnded) {
                    $area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'engine end not confirmed' -Force
                    # R2: ONE rule for every database (clean original or recovered copy): a read whose engine end is not
                    # confirmed is NOT a normal analysis result -- read failed, no rows (parse_failed). The recovery status
                    # keeps the recovery's own result: a confirmed recovery and a failed analysis stay apart.
                    $ese.ReadFailed = $true; $ese.IdMapRows = @(); $ese.UsageRows = @()
                    $ese.Diagnostics = @(@($read.Diagnostics) + @('Read: engine end not confirmed'))
                }
                if ($recov.Status -ceq 'recovered') {
                    if ($readEnded) {
                        # the read-only analysis must not have changed the recovered copy; the area is confirmed again before
                        # the copy is re-read; an area that is no longer confirmed is left and the run ends with an error.
                        $rcu = Test-SraRecoveredCopyUnchanged $area $db $recov.RecoveredSha256
                        if ($rcu -ceq 'UNSAFE') { $area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force; throw 'SRA_WORK_AREA_NOT_CONFIRMED' }
                        if ($rcu -cne 'OK') { throw 'SRA_RECOVERED_COPY_CHANGED' }
                    }
                    # the preserved originals must still equal the hash list AFTER the analysis (their path and volume are
                    # confirmed first): otherwise this is an integrity error (no output is written).
                    if ((Get-SraPreservedSourceRecheck $srum $recov.SourceExpected $caseLetter $caseDev) -cne 'match') { throw 'SRA_PRESERVED_SOURCE_CHANGED' }
                }
                # R4 (review R4-F3, F-01 e): a CLEAN original read to its confirmed end gets the same check as a recovered copy
                # (Test-SraRecoveredCopyUnchanged: area safety + content FIRST, then the working copy's hash) BEFORE any output
                # is written: an area that is no longer confirmed is left and the run ends with an error (no output).
                if (($recov.Status -cne 'recovered') -and $readEnded) {
                    $wcu = Test-SraRecoveredCopyUnchanged $area $db $rdSha
                    if ($wcu -ceq 'UNSAFE') { $area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'area safety not confirmed' -Force; throw 'SRA_WORK_AREA_NOT_CONFIRMED' }
                    if ($wcu -cne 'OK') { throw 'SRA_WORKING_COPY_HASH_MISMATCH' }
                }
            }
        }
        $an = Get-SraAnalysis ([pscustomobject]@{
                IdMapRows = $ese.IdMapRows; UsageRows = $ese.UsageRows; IdTypeKinds = @{ 0 = 'app'; 3 = 'user' }; IdTypeKnownUnmapped = @(1, 2)
                ToleranceMinutes = (Get-SraProp $Request 'ToleranceMinutes'); FocusStart = (Get-SraProp $Request 'FocusStart'); FocusEnd = (Get-SraProp $Request 'FocusEnd')
                WideStart = (Get-SraProp $Request 'WideStart'); WideEnd = (Get-SraProp $Request 'WideEnd')
                LauncherRoots = (Get-SraProp $Request 'LauncherRoots'); LauncherNames = (Get-SraProp $Request 'LauncherNames')
                ParseFacts = $ese
            })
        if (-not $an.Ok) { return [pscustomobject]@{ Code = $an.Code; Cleanup = (Remove-SraWorkArea $area) } }
        # U1-R03: a drive letter that now leads to another device (re-assigned / removed media) stops the run before any
        # output file is written; it is never reported as OK. Nothing already written is deleted.
        # U1R1-R02: both the first and the new value must be valid volume devices and equal (Test-SraVolumeAlias with the
        # same letter: $null / unknown / different -> conflict); a failed query never counts as "unchanged".
        if ((Test-SraVolumeAlias $caseLetter $caseDev $caseLetter (Get-SraDosDeviceTarget $caseLetter)) -or (Test-SraVolumeAlias $outLetter $outDev $outLetter (Get-SraDosDeviceTarget $outLetter))) { return [pscustomobject]@{ Code = 'SRA_VOLUME_CHANGED'; Cleanup = (Remove-SraWorkArea $area) } }
        # RECOVERY-002 (review m1): the recovery facts must satisfy the state rules BEFORE any output is written; a wrong
        # combination is an error with no output at all (it is never repaired into a valid-looking summary).
        $wcv = $null
        if ($wcSha.ContainsKey('SRUDB.dat')) { $wcv = $wcSha['SRUDB.dat'] }
        if ((Test-SraRecoveryRecord $recov $wcv $an.Value.ParseStatus) -cne 'OK') { throw 'SRA_RECOVERY_STATE_INVALID' }
        $enc = [System.Text.UTF8Encoding]::new($true)
        # CR-1c: each output's bytes are produced once; Write-SraOutputFile hashes and writes that same array and lists it
        # in $written only after a successful write + flush.
        $written = [System.Collections.Generic.List[object]]::new()
        $cols = @('interval_start_utc', 'interval_end_utc', 'app', 'app_id', 'user_sid', 'user_id', 'bytes_sent', 'bytes_recvd')
        Write-SraOutputFile $out 'srum_usage.csv' ($enc.GetPreamble() + $enc.GetBytes((ConvertTo-SraCsvText $an.Value.Rows $cols))) $written
        $plain = [System.Text.UTF8Encoding]::new($false)
        Write-SraOutputFile $out 'srum_targets.json' $plain.GetBytes((ConvertTo-Json -InputObject @($an.Value.Targets) -Depth 4)) $written
        Write-SraOutputFile $out 'srum_preserved_set.json' $plain.GetBytes((ConvertTo-Json -InputObject $set -Depth 4)) $written
        # Private diagnostics: Jet stage names and numeric return codes, and the focus time coverage detail with the
        # source_last_write reference (times only; no path, no id, no user data). Times are written as ISO 8601 UTC text.
        $gd = $an.Value.FocusGapDetail
        $ref = Get-SraSourceLastWriteReference $facts.ManifestFiles (Get-SraProp $gd 'NewestRecordEndUtc')
        $cov = $null
        if ($null -ne $gd) {
            $cov = [pscustomobject]([ordered]@{
                    internal_gap_stretches = $gd.InternalStretches; internal_gap_minutes = $gd.InternalMinutes
                    minutes_after_newest_record = $gd.MinutesAfterNewestRecord; minutes_before_estimated_oldest_start = $gd.MinutesBeforeOldestRecord
                    newest_record_end_utc = $gd.NewestRecordEndUtc.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
                    note = 'gap cause (write-interval jitter or lost records) not decided; time after the newest record is not observed in this database; the oldest start is estimated (oldest TimeStamp minus the tolerance); tolerance unchanged'
                })
        }
        $lwText = $null; if ($null -ne $ref.SrudbSourceLastWriteUtc) { $lwText = $ref.SrudbSourceLastWriteUtc.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture) }
        $refOut = [pscustomobject]([ordered]@{
                srudb_source_last_write_utc_self_reported = $lwText; newest_record_after_source_last_write = $ref.NewestRecordAfterSourceLastWrite
                acquisition_time_utc = $null; utc_reading_confirmed = $false
                note = 'source_last_write is the last write time of the file B2 read, NOT the acquisition time; reference only'
            })
        Write-SraOutputFile $out 'srum_diagnostics.json' $plain.GetBytes((ConvertTo-Json -InputObject ([pscustomobject]([ordered]@{ parse_status = $an.Value.ParseStatus; ese_state = $origState; jet = @(@($recov.Jet) + @($ese.Diagnostics)); focus_coverage_detail = $cov; source_last_write_reference = $refOut })) -Depth 4)) $written
        # Private unattributed traffic (B4 contract r3): byte counts stay private; never a V / T / R target.
        $u = $an.Value.Unattributed
        Write-SraOutputFile $out 'srum_unattributed.json' $plain.GetBytes((ConvertTo-Json -InputObject ([pscustomobject]([ordered]@{
                            known = ($null -ne $u); all_rows_read = (Get-SraProp $u 'AllRowsRead')
                            whole_table = (Get-SraProp $u 'Whole'); focus_window = (Get-SraProp $u 'Window')
                            partial_overlap_counted_in_full = $true
                            note = 'records whose AppId did not resolve to an application; per-application results do not include this traffic; a record overlapping the window only partly is counted in full; unknown (null) when the usage table was not read; observed values only when all_rows_read is false'
                        })) -Depth 5)) $written
        $summary = New-SraSharedSummary $an.Value $set $origState $facts.ManifestCaseLinkMismatch $recov.Status
        Write-SraOutputFile $out 'srum_summary_shared.json' $plain.GetBytes((ConvertTo-Json -InputObject $summary -Depth 4)) $written
        # CR-1a / CR-1b / CR-1c: the private analysis record, written LAST (after the six outputs above, before the final
        # volume re-check below). Its presence is NOT a success mark (CR1-R02): a failure after it (SRA_VOLUME_CHANGED below,
        # or an error while writing it) leaves it in place and the run is still not OK; nothing is deleted. A failure before
        # this point writes no record. run_id only distinguishes runs; it says nothing about the source PC or the B0 case.
        $rec = New-SraAnalysisRecord ([guid]::NewGuid().ToString('D')) $an.Value ([pscustomobject]@{ IndexText = $facts.IndexText; IndexSha256 = $facts.ActualIndexSha256; ExternalIndexSha256 = $facts.ExternalIndexSha256; PreservedSetComplete = [bool]$set.Complete; WorkingCopySha256 = $wcv }) @($written.ToArray()) $recov
        if (-not $rec.Ok) { throw 'SRA_RECORD_INVALID' }
        Write-SraOutputFile $out 'srum_analysis_record.json' $plain.GetBytes((ConvertTo-Json -InputObject $rec.Value -Depth 5))
        # U1-R03: the same check after the last write: a changed device is not reported as OK (the written files stay).
        if ((Test-SraVolumeAlias $caseLetter $caseDev $caseLetter (Get-SraDosDeviceTarget $caseLetter)) -or (Test-SraVolumeAlias $outLetter $outDev $outLetter (Get-SraDosDeviceTarget $outLetter))) { return [pscustomobject]@{ Code = 'SRA_VOLUME_CHANGED'; Cleanup = (Remove-SraWorkArea $area) } }
        $cleanup = Remove-SraWorkArea $area
        return [pscustomobject]@{ Code = 'OK'; ParseStatus = $an.Value.ParseStatus; PreservedSetComplete = $set.Complete; Cleanup = $cleanup }
    } catch {
        if (($null -ne $area) -and ($cleanup -ceq 'PENDING')) { $cleanup = Remove-SraWorkArea $area }
        return [pscustomobject]@{ Code = 'SRA_ERROR'; Cleanup = $cleanup }
    }
}

function Read-SraHeaderBytes([string]$DbPath) {
    # First 4096 bytes of the working copy (ESE header page), read-only.
    $fs = Open-SraRead $DbPath
    try {
        $buf = [byte[]]::new(4096); $off = 0
        while ($off -lt $buf.Length) { $r = $fs.Read($buf, $off, $buf.Length - $off); if ($r -le 0) { break }; $off += $r }
        if ($off -lt 240) { return , ([byte[]]::new(0)) }
        return , $buf
    } finally { $fs.Dispose() }
}

# ======================================================================================================
# C. ESE READ (M3) and SOFT RECOVERY (RECOVERY-002). Run only as B (owner-approved, ledger-recorded tests). P/Invoke of esent.dll on the working copy.
# READ (Read-SraEseTables): Recovery=Off and the ESE system / log / temp paths inside the GUID work area are set BEFORE JetInit;
# database and tables are attached / opened read-only; no create / update / delete Jet function is declared.
# SOFT RECOVERY (Invoke-SraSoftRecovery; only for a DIRTY verified working copy whose pre-check passed): one JetInit with
# recovery on and one JetTerm, with every engine path and the database search path inside the GUID work area. It writes to
# the working copy only; the preserved originals and the live Windows SRUM database are never opened for writing. No repair,
# no lost-log option, no retry. It declares no new entry point.
# Table and column names are the commonly documented SRUM names and are NOT verified before U-5.
# ======================================================================================================

function Initialize-SraEseInterop {
    # Defines the P/Invoke class once (RECOVERY-002: the same entry points now also serve the soft recovery of a dirty WORK COPY,
    # Invoke-SraSoftRecovery: JetCreateInstance / JetSetSystemParameter / JetInit / JetTerm; nothing is added to the class). Refused by CLM / policy -> $false (caller reports
    # unsupported_environment; nothing is bypassed).
    if ($null -ne ('NikkeSra.EseRead' -as [type])) { return $true }
    $src = @'
using System;
using System.Runtime.InteropServices;
namespace NikkeSra {
  [StructLayout(LayoutKind.Sequential)]
  public struct JET_COLUMNDEF { public uint cbStruct; public uint columnid; public uint coltyp; public ushort wCountry; public ushort langid; public ushort cp; public ushort wCollate; public uint cbMax; public uint grbit; }
  public static class EseRead {
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetCreateInstanceW")] public static extern int JetCreateInstance(out IntPtr instance, string name);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetSetSystemParameterW")] public static extern int JetSetSystemParameter(ref IntPtr instance, IntPtr sesid, uint paramid, IntPtr lParam, string szParam);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetSetSystemParameterW")] public static extern int JetSetGlobalParameter(IntPtr noInstance, IntPtr sesid, uint paramid, IntPtr lParam, string szParam);
    [DllImport("esent.dll", EntryPoint = "JetInit")] public static extern int JetInit(ref IntPtr instance);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetBeginSessionW")] public static extern int JetBeginSession(IntPtr instance, out IntPtr sesid, string user, string password);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetAttachDatabaseW")] public static extern int JetAttachDatabase(IntPtr sesid, string file, uint grbit);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetOpenDatabaseW")] public static extern int JetOpenDatabase(IntPtr sesid, string file, string connect, out uint dbid, uint grbit);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetOpenTableW")] public static extern int JetOpenTable(IntPtr sesid, uint dbid, string table, IntPtr parameters, uint cbParameters, uint grbit, out IntPtr tableid);
    [DllImport("esent.dll", CharSet = CharSet.Unicode, EntryPoint = "JetGetTableColumnInfoW")] public static extern int JetGetTableColumnInfo(IntPtr sesid, IntPtr tableid, string column, ref JET_COLUMNDEF def, uint cbMax, uint infoLevel);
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

function Read-SraEseTable($Interop, [IntPtr]$Sesid, [uint32]$Dbid, [string]$Table, [string[]]$Columns, [int]$MaxRows) {
    # Reads the named columns of every record of one table, opened read-only. Values are decoded by the pure
    # ConvertFrom-SraColumnBytes. Returns {Found; Rows; Unreadable; Failed; Diagnostics}.
    #   Found=$false: table (-1305 JET_errObjectNotFound) or column (-1101 JET_errColumnNotFound) missing (schema).
    #   Failed=$true: any other Jet failure, or a scan that did not end with -1603 (SRA-R02). The caller then reports
    #   parse_failed; rows read before the failure are not presented as a complete table.
    # Diagnostics: stage names and numeric codes only.
    $diag = [System.Collections.Generic.List[string]]::new()
    $tid = [IntPtr]::Zero
    $rc = $Interop::JetOpenTable($Sesid, $Dbid, $Table, [IntPtr]::Zero, 0, 4, [ref]$tid)   # 4 = JET_bitTableReadOnly
    if ($rc -lt 0) {
        $diag.Add('JetOpenTable ' + $rc)
        return [pscustomobject]@{ Found = $false; Rows = @(); Unreadable = 0; Failed = ($rc -ne -1305); Diagnostics = @($diag.ToArray()) }
    }
    $rows = [System.Collections.Generic.List[object]]::new(); $bad = 0; $failed = $false; $found = $true
    try {
        $defs = @{}
        foreach ($c in $Columns) {
            $def = New-Object NikkeSra.JET_COLUMNDEF
            $def.cbStruct = [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($def)
            $rcc = $Interop::JetGetTableColumnInfo($Sesid, $tid, $c, [ref]$def, $def.cbStruct, 0)
            if ($rcc -lt 0) {
                $diag.Add('JetGetTableColumnInfo ' + $rcc)
                return [pscustomobject]@{ Found = $false; Rows = @(); Unreadable = 0; Failed = ($rcc -ne -1101); Diagnostics = @($diag.ToArray()) }
            }
            $defs[$c] = $def
        }
        $rc = $Interop::JetMove($Sesid, $tid, [int]::MinValue, 0)                               # JET_MoveFirst
        while ($true) {
            $o = Get-SraJetMoveOutcome $rc
            if ($o -ceq 'end') { break }                                                         # -1603: normal end
            if ($o -ceq 'error') { $failed = $true; $diag.Add('JetMove ' + $rc); break }
            if (($rows.Count + $bad) -ge $MaxRows) { $bad++; $diag.Add('row limit reached'); break }
            $row = [ordered]@{}; $ok = $true
            foreach ($c in $Columns) {
                $buf = [byte[]]::new(4096); $actual = [uint32]0
                $r2 = $Interop::JetRetrieveColumn($Sesid, $tid, $defs[$c].columnid, $buf, [uint32]$buf.Length, [ref]$actual, 0, [IntPtr]::Zero)
                $ro = Get-SraJetRetrieveOutcome $r2
                if ($ro -ceq 'truncated') {
                    if ($actual -gt 16777216) { $ok = $false; break }
                    $buf = [byte[]]::new([int]$actual)
                    $r2 = $Interop::JetRetrieveColumn($Sesid, $tid, $defs[$c].columnid, $buf, [uint32]$buf.Length, [ref]$actual, 0, [IntPtr]::Zero)
                    $ro = Get-SraJetRetrieveOutcome $r2
                    if ($ro -ceq 'truncated') { $ro = 'error' }
                }
                if ($ro -ceq 'error') {
                    if ($r2 -lt 0) { $failed = $true; $diag.Add('JetRetrieveColumn ' + $r2) }
                    $ok = $false; break
                }
                $bytes = $null
                if ($ro -ceq 'value') { $bytes = [byte[]]::new([int]$actual); [Array]::Copy($buf, $bytes, [int]$actual) }
                $d = ConvertFrom-SraColumnBytes $bytes ([int]$defs[$c].coltyp)
                if (-not $d.Ok) { $ok = $false; break }
                $row[$c] = $d.Value
            }
            if ($failed) { break }
            if ($ok) { $rows.Add([pscustomobject]$row) } else { $bad++ }
            $rc = $Interop::JetMove($Sesid, $tid, 1, 0)                                             # JET_MoveNext
        }
    } finally { [void]$Interop::JetCloseTable($Sesid, $tid) }
    return [pscustomobject]@{ Found = $found; Rows = @($rows.ToArray()); Unreadable = $bad; Failed = $failed; Diagnostics = @($diag.ToArray()) }
}

function Read-SraEseTables([string]$DbPath, $Area, $PageSize) {
    # Opens the working copy read-only and reads the IdMap and Network Data Usage tables. Every ESE side file goes
    # to <area>\ese\. Returns {EnvironmentSupported; TablesFound; ReadFailed; EseRowsUnreadable; IdMapRows; UsageRows; Diagnostics; EngineEnded}.
    # EseRowsUnreadable: records of both tables the scan dropped (column not decodable / row limit); S2.5 fix: it
    # reaches parse_status, so a dropped record is never reported as 'parsed'.
    $res = [pscustomobject]@{ EnvironmentSupported = $true; TablesFound = $false; ReadFailed = $false; EseRowsUnreadable = 0; IdMapRows = @(); UsageRows = @(); Diagnostics = @(); EngineEnded = $true }
    if (-not (Test-SraPathBelow $DbPath $Area.Path)) { $res.ReadFailed = $true; $res.Diagnostics = @('database outside the work area'); return $res }
    if (-not (Initialize-SraEseInterop)) { $res.EnvironmentSupported = $false; return $res }
    $I = 'NikkeSra.EseRead' -as [type]
    $esePath = [System.IO.Path]::Combine($Area.Path, 'ese') + '\'
    $inst = [IntPtr]::Zero; $ses = [IntPtr]::Zero; $dbid = [uint32]0; $attached = $false; $opened = $false; $inited = $false; $initCalling = $false
    try {
        if ($null -ne $PageSize) { [void]$I::JetSetGlobalParameter([IntPtr]::Zero, [IntPtr]::Zero, 64, [IntPtr]$PageSize, $null) }   # JET_paramDatabasePageSize
        if ($I::JetCreateInstance([ref]$inst, ('nikke-sra-' + [Guid]::NewGuid().ToString('N'))) -lt 0) { $res.ReadFailed = $true; $res.Diagnostics = @('JetCreateInstance failed'); return $res }
        # BEFORE JetInit: no recovery, and every ESE file inside the work area (N1-R01).
        foreach ($p in @(@(34, 'Off'), @(0, $esePath), @(2, $esePath), @(1, $esePath + 'tmp.edb'))) {   # Recovery, SystemPath, LogFilePath, TempPath
            if ($I::JetSetSystemParameter([ref]$inst, [IntPtr]::Zero, [uint32]$p[0], [IntPtr]::Zero, [string]$p[1]) -lt 0) { $res.ReadFailed = $true; $res.Diagnostics = @('JetSetSystemParameter failed'); return $res }
        }
        $initCalling = $true
        $initRc = $I::JetInit([ref]$inst)
        $initCalling = $false
        if ($initRc -lt 0) { $res.ReadFailed = $true; $res.Diagnostics = @('JetInit failed'); return $res }
        $inited = $true
        if ($I::JetBeginSession($inst, [ref]$ses, $null, $null) -lt 0) { $res.ReadFailed = $true; $res.Diagnostics = @('JetBeginSession failed'); return $res }
        if ($I::JetAttachDatabase($ses, $DbPath, 1) -lt 0) { $res.ReadFailed = $true; $res.Diagnostics = @('JetAttachDatabase failed'); return $res }           # 1 = JET_bitDbReadOnly
        $attached = $true
        if ($I::JetOpenDatabase($ses, $DbPath, $null, [ref]$dbid, 1) -lt 0) { $res.ReadFailed = $true; $res.Diagnostics = @('JetOpenDatabase failed'); return $res }  # 1 = JET_bitDbReadOnly
        $opened = $true
        $idm = Read-SraEseTable $I $ses $dbid 'SruDbIdMapTable' @('IdType', 'IdIndex', 'IdBlob') 5000000
        $use = Read-SraEseTable $I $ses $dbid '{973F5D5C-1D90-4944-BE8E-24B94231A174}' @('TimeStamp', 'AppId', 'UserId', 'BytesSent', 'BytesRecvd') 20000000
        $res.TablesFound = ($idm.Found -and $use.Found)
        $res.ReadFailed = ($idm.Failed -or $use.Failed)
        $res.EseRowsUnreadable = [int]($idm.Unreadable + $use.Unreadable)
        $res.Diagnostics = @(@($idm.Diagnostics | ForEach-Object { 'IdMap: ' + $_ }) + @($use.Diagnostics | ForEach-Object { 'NetworkUsage: ' + $_ }))
        $res.IdMapRows = $idm.Rows; $res.UsageRows = $use.Rows
        return $res
    } finally {
        # R1 (A002-R02 d): each step out is tried on its own so that JetTerm is always reached. After a successful JetInit
        # (or a JetInit call that did not return) the instance has ended only if JetTerm returns 0 (and does not throw).
        # An unconfirmed end is reported in the result AND put on the area itself (the result is lost when an exception is
        # on its way out): the engine may still hold the working copy, so the area is not re-read and never deleted.
        if ($opened) { try { [void]$I::JetCloseDatabase($ses, $dbid, 0) } catch { } }
        if ($attached) { try { [void]$I::JetDetachDatabase($ses, $DbPath) } catch { } }
        if ($ses -ne [IntPtr]::Zero) { try { [void]$I::JetEndSession($ses, 0) } catch { } }
        $termRc = -1
        if ($inited -or $initCalling -or ($inst -ne [IntPtr]::Zero)) { try { $termRc = $I::JetTerm($inst) } catch { $termRc = -1 } }
        if (($inited -or $initCalling) -and ($termRc -ne 0)) {
            $res.EngineEnded = $false
            $Area | Add-Member -NotePropertyName NoCleanup -NotePropertyValue 'engine end not confirmed' -Force
        }
    }
}

function Invoke-SraSoftRecovery($Area, [string]$DbPath, [int]$PageSize, [int]$LogFileKb) {
    # RECOVERY-002: ONE soft recovery (replay of the transaction logs + undo of unfinished transactions) of the working copy
    # <area>\db\SRUDB.dat by the Windows ESE engine: JetInit with recovery on, then JetTerm. It WRITES to that working copy,
    # its log / checkpoint files next to it and nothing else. Uses only entry points the read path already declares
    # (JetCreateInstance, JetSetSystemParameter, JetInit, JetTerm): no attach, no update, no repair function exists here.
    # Parameters, all set BEFORE JetInit; a non-zero return of any required one stops WITHOUT calling JetInit:
    #   64 page size (from the database header); 34 recovery On; 0 system path and 2 log path = <area>\db\;
    #   1 temp path = <area>\ese\tmp.edb; 3 base name SRU; 11 log file size in KiB (from the copied logs);
    #   113 alternate database recovery path = <area>\db\ : the engine looks for the database named in the logs ONLY in this
    #   folder, never at the absolute path stored in the logs (the live Windows SRUM database).
    # 50 (no information events) is requested so that the work area's path is not written to the Application event log of
    # the examined PC; error events are NOT switched off, and a refusal of 50 does not stop the recovery.
    # Never set: any flag or parameter that ignores lost logs or a missing database, deletes logs, or skips the undo phase.
    # Returns {Stage; Diagnostics}: not_called (JetInit was not called) | init_failed | init_warning (positive return: not
    # accepted as success) | term_failed | state_unknown (exception after the call started) | done. Only 'done' is success.
    # Diagnostics: stage names and numeric return codes only.
    $res = [pscustomobject]@{ Stage = 'not_called'; Diagnostics = @() }
    $diag = [System.Collections.Generic.List[string]]::new()
    $dbDir = [System.IO.Path]::Combine($Area.Path, 'db')
    if ((-not (Test-SraPathBelow $DbPath $Area.Path)) -or ($DbPath -cne [System.IO.Path]::Combine($dbDir, 'SRUDB.dat'))) { $res.Diagnostics = @('Recovery: database outside the work area'); return $res }
    if ((@(2048, 4096, 8192, 16384, 32768) -notcontains $PageSize) -or ($LogFileKb -lt 32) -or ($LogFileKb -gt 65536)) { $res.Diagnostics = @('Recovery: page or log size not usable'); return $res }
    if (-not (Initialize-SraEseInterop)) { $res.Diagnostics = @('Recovery: ESE interop not available'); return $res }
    $I = 'NikkeSra.EseRead' -as [type]
    $dbp = $dbDir + '\'; $esePath = [System.IO.Path]::Combine($Area.Path, 'ese') + '\'
    $inst = [IntPtr]::Zero; $initCalled = $false
    try {
        $rc = $I::JetSetGlobalParameter([IntPtr]::Zero, [IntPtr]::Zero, 64, [IntPtr]$PageSize, $null)                 # JET_paramDatabasePageSize
        if ($rc -ne 0) { $diag.Add('Recovery: JetSetSystemParameter 64 ' + $rc); return $res }
        $rc = $I::JetCreateInstance([ref]$inst, ('nikke-sra-rcv-' + [Guid]::NewGuid().ToString('N')))
        if ($rc -ne 0) { $diag.Add('Recovery: JetCreateInstance ' + $rc); return $res }
        foreach ($p in @(@(34, 0, 'On'), @(0, 0, $dbp), @(2, 0, $dbp), @(1, 0, ($esePath + 'tmp.edb')), @(3, 0, 'SRU'), @(11, $LogFileKb, $null), @(113, 0, $dbp))) {
            $rc = $I::JetSetSystemParameter([ref]$inst, [IntPtr]::Zero, [uint32]$p[0], [IntPtr][int]$p[1], [string]$p[2])
            if ($rc -ne 0) { $diag.Add('Recovery: JetSetSystemParameter ' + $p[0] + ' ' + $rc); return $res }
        }
        $rc = $I::JetSetSystemParameter([ref]$inst, [IntPtr]::Zero, [uint32]50, [IntPtr]1, $null)                        # JET_paramNoInformationEvent
        if ($rc -ne 0) { $diag.Add('Recovery: JetSetSystemParameter 50 ' + $rc) }
        $initCalled = $true
        $rc = $I::JetInit([ref]$inst)                                                                                   # the ONE recovery call
        if ($rc -lt 0) { $res.Stage = 'init_failed'; $diag.Add('Recovery: JetInit ' + $rc); return $res }
        $warn = ($rc -gt 0); if ($warn) { $diag.Add('Recovery: JetInit ' + $rc) }
        $rt = $I::JetTerm($inst)
        if ($rt -ne 0) { $res.Stage = 'term_failed'; $diag.Add('Recovery: JetTerm ' + $rt); return $res }
        if ($warn) { $res.Stage = 'init_warning'; return $res }
        $res.Stage = 'done'
        return $res
    } catch {
        # RA-02: an exception once the recovery call was started: whether the instance ended is NOT known
        if ($initCalled) { $res.Stage = 'state_unknown'; $diag.Add('Recovery: exception after the recovery call started') } else { $diag.Add('Recovery: exception before the recovery call') }
        return $res
    } finally {
        if ((-not $initCalled) -and ($inst -ne [IntPtr]::Zero)) { try { [void]$I::JetTerm($inst) } catch { } }
        $res.Diagnostics = @($diag.ToArray())
    }
}
