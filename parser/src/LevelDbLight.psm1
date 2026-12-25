#Requires -Version 5.1
<#
  NIKKE DFIR B6 - LevelDB light analyser for Chromium Local Storage (k2f.agent.state).

  PURE functions: the caller hands over the bytes of ONE preserved, hash-verified copy (B0Case RESOLVED entry of
  '<alias>_<variant>_Local_Storage_leveldb') and its kind. No file, registry, network, process or environment access.

  B6-1 (all kinds): bounded raw byte search for 'k2f.agent.state' (ASCII/Latin-1 and UTF-16LE), full match vs fragment.
  B6-2 (.log only): LevelDB write-ahead log - 32 KiB blocks, 7-byte headers, FULL/FIRST/MIDDLE/LAST, masked CRC32C over
       type + payload, WriteBatch (seq fixed64, count fixed32, Put/Delete records with varint32 lengths), and the
       Chromium Local Storage data key '_' + origin + 0x00 + marker (0x01 Latin-1 / 0x00 UTF-16LE) + script key.
  NOT done: .ldb/.sst block parsing, Snappy, current-database reconstruction (raw search only, never a negative).

  Primary sources: parser/docs/B6_LevelDb_Format_v0.1.md (google/leveldb doc/log_format.md, db/log_format.h,
  db/log_writer.cc, util/crc32c.h/.cc, db/write_batch.cc, db/dbformat.h, util/coding.cc, doc/table_format.md;
  chromium local_storage_impl.cc 123.0.6312.86 / 00549647, blink cached_storage_area.cc, storage_key.cc).

  Output: fixed codes, counters and booleans only - never an origin, key, value or byte from the input.
  The E3 candidate (K2F_AGENT_STATE_KEY_VALID) is a FLAG for the integrator; this module never sets a final grade,
  never asserts the current value, Lua execution, C2 contact or exfiltration. Real files are NOT verified: E3 held.
#>
Set-StrictMode -Version 2.0

$script:LdbSchema = 'nikke-b6-leveldb-analysis/0.1'
$script:BlockSize = 32768
$script:HeaderSize = 7
$script:MaskDelta = [uint64]2726488792      # 0xa282ead8
$script:M32 = [uint64]4294967295
$script:StateName = 'k2f.agent.state'
$script:FragmentName = 'k2f.agent'
$script:TableMagic = [byte[]](0x57, 0xfb, 0x80, 0x8b, 0x24, 0x75, 0x47, 0xdb)   # 0xdb4775248b80fb57 LE
$script:DefaultLimits = @{ MaxFileBytes = [long]64MB; MaxRawHits = 10000; MaxPhysicalRecords = 500000; MaxLogicalRecordBytes = [long]16MB; MaxBatchEntries = 1000000; MaxExpectedOrigins = 32; MaxOriginLength = 2048 }

# CRC-32C (Castagnoli, reflected polynomial 0x82F63B78) lookup table
$script:CrcTable = New-Object 'uint32[]' 256
for ($n = 0; $n -lt 256; $n++) {
    [uint32]$c = [uint32]$n
    for ($k = 0; $k -lt 8; $k++) { if (($c -band 1) -ne 0) { $c = [uint32](($c -shr 1) -bxor [uint32]2197175160) } else { $c = [uint32]($c -shr 1) } }
    $script:CrcTable[$n] = $c
}

$script:StateAscii = [Text.Encoding]::ASCII.GetBytes($script:StateName)
$script:StateUtf16 = [Text.Encoding]::Unicode.GetBytes($script:StateName)
$script:FragAscii = [Text.Encoding]::ASCII.GetBytes($script:FragmentName)
$script:FragUtf16 = [Text.Encoding]::Unicode.GetBytes($script:FragmentName)

# ---------------------------------------------------------------- primitives
function Get-NikkeCrc32c {
    <# CRC-32C of $Length bytes from $Offset, optionally seeded with one leading byte (the record type). #>
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [byte[]]$Bytes, [int]$Offset = 0, [int]$Length = -1, [int]$LeadByte = -1)
    if ($Length -lt 0) { $Length = $Bytes.Length - $Offset }
    if (($Offset -lt 0) -or ($Length -gt ($Bytes.Length - $Offset))) { throw 'B6_CRC_RANGE' }
    $t = $script:CrcTable
    [uint32]$crc = [uint32]::MaxValue
    if ($LeadByte -ge 0) { $crc = $t[($crc -bxor [uint32]$LeadByte) -band 0xFF] -bxor ($crc -shr 8) }
    $end = $Offset + $Length
    for ($i = $Offset; $i -lt $end; $i++) { $crc = $t[($crc -bxor $Bytes[$i]) -band 0xFF] -bxor ($crc -shr 8) }
    return [uint32]($crc -bxor [uint32]::MaxValue)
}

function Get-NikkeCrc32cMask {
    <# leveldb crc32c::Mask: rotate right by 15 bits and add 0xa282ead8 (mod 2^32). #>
    param([uint32]$Crc)
    $c = [uint64]$Crc
    $rot = (($c -shr 15) -bor (($c -shl 17) -band $script:M32)) -band $script:M32
    return [uint32](($rot + $script:MaskDelta) -band $script:M32)
}

function Get-LdbU32 { param([byte[]]$B, [long]$O) return ([uint32]$B[$O] -bor ([uint32]$B[$O + 1] -shl 8) -bor ([uint32]$B[$O + 2] -shl 16) -bor ([uint32]$B[$O + 3] -shl 24)) }
function Get-LdbU64 { param([byte[]]$B, [long]$O) return ([uint64](Get-LdbU32 $B $O) -bor ([uint64](Get-LdbU32 $B ($O + 4)) -shl 32)) }

function Read-LdbVarint32 {
    <# util/coding.cc GetVarint32PtrFallback: at most 5 bytes. Returns @(value, newPos) or $null. #>
    param([byte[]]$B, [long]$Pos, [long]$Limit)
    [uint64]$result = 0
    for ($shift = 0; ($shift -le 28) -and ($Pos -lt $Limit); $shift += 7) {
        $byte = [uint64]$B[$Pos]; $Pos++
        if (($byte -band 128) -ne 0) { $result = $result -bor (($byte -band 127) -shl $shift) }
        else {
            $result = $result -bor ($byte -shl $shift)
            if ($result -gt $script:M32) { return $null }
            return @($result, $Pos)
        }
    }
    return $null
}

function Test-LdbBytesAt {
    param([byte[]]$B, [long]$Off, [byte[]]$P)
    if (($Off -lt 0) -or (($Off + $P.Length) -gt $B.Length)) { return $false }
    for ($i = 0; $i -lt $P.Length; $i++) { if ($B[$Off + $i] -ne $P[$i]) { return $false } }
    return $true
}

function Test-LdbSliceEquals {
    param([byte[]]$B, [long]$Off, [long]$Len, [byte[]]$P)
    if ($Len -ne $P.Length) { return $false }
    return (Test-LdbBytesAt $B $Off $P)
}

# ---------------------------------------------------------------- B6-1 raw search
function Invoke-LdbRawScan {
    param([byte[]]$B, $R, $Lim)
    $raw = $R.Raw
    $total = 0
    $pos = 0
    while ($pos -lt $B.Length) {
        $i = [Array]::IndexOf($B, [byte]0x6B, $pos)          # 'k'
        if ($i -lt 0) { break }
        $pos = $i + 1
        if (Test-LdbBytesAt $B $i $script:StateAscii) {
            $raw.AsciiFull++
            if (($i -ge 1) -and ($B[$i - 1] -eq 1)) { $raw.Latin1Marked++ }
            $total++
        }
        elseif (Test-LdbBytesAt $B $i $script:FragAscii) { $raw.AsciiFragment++; $total++ }
        elseif (Test-LdbBytesAt $B $i $script:StateUtf16) {
            $raw.Utf16Full++
            if (($i -ge 1) -and ($B[$i - 1] -eq 0)) { $raw.Utf16Marked++ }
            $total++
        }
        elseif (Test-LdbBytesAt $B $i $script:FragUtf16) { $raw.Utf16Fragment++; $total++ }
        if ($total -ge $Lim.MaxRawHits) { $raw.LimitReached = $true; break }
    }
}

# ---------------------------------------------------------------- B6-2 WAL
function Test-LdbOrigin {
    <# printable ASCII without spaces, as a serialized origin / storage key; returns the string or $null #>
    param([byte[]]$B, [long]$Off, [long]$Len, $Lim)
    if (($Len -lt 1) -or ($Len -gt $Lim.MaxOriginLength)) { return $null }
    for ($i = $Off; $i -lt ($Off + $Len); $i++) { if (($B[$i] -lt 0x21) -or ($B[$i] -gt 0x7E)) { return $null } }
    return [Text.Encoding]::ASCII.GetString($B, [int]$Off, [int]$Len)
}

function Get-LdbKeyClass {
    <#
      Local Storage data key: '_' + origin + 0x00 + marker + script key.
      Returns @{ Kind = state_key | other_ls_key | not_ls_key | marker_invalid | origin_invalid; Origin; Encoding }.
    #>
    param([byte[]]$B, [long]$Off, [long]$Len, $Lim)
    if (($Len -lt 1) -or ($B[$Off] -ne 0x5F)) {
        return @{ Kind = 'not_ls_key'; Origin = $null; Encoding = $null }
    }
    $sep = -1
    for ($i = $Off + 1; $i -lt ($Off + $Len); $i++) { if ($B[$i] -eq 0) { $sep = $i; break } }
    if ($sep -lt 0) { return @{ Kind = 'not_ls_key'; Origin = $null; Encoding = $null } }
    $origin = Test-LdbOrigin $B ($Off + 1) ($sep - $Off - 1) $Lim
    if ($null -eq $origin) { return @{ Kind = 'origin_invalid'; Origin = $null; Encoding = $null } }
    $mpos = $sep + 1
    if ($mpos -ge ($Off + $Len)) { return @{ Kind = 'marker_invalid'; Origin = $origin; Encoding = $null } }
    $marker = $B[$mpos]
    $kOff = $mpos + 1; $kLen = ($Off + $Len) - $kOff
    if ($marker -eq 1) {
        if (Test-LdbSliceEquals $B $kOff $kLen $script:StateAscii) { return @{ Kind = 'state_key'; Origin = $origin; Encoding = 'latin1' } }
        return @{ Kind = 'other_ls_key'; Origin = $origin; Encoding = 'latin1' }
    }
    if ($marker -eq 0) {
        if (($kLen % 2) -ne 0) { return @{ Kind = 'marker_invalid'; Origin = $origin; Encoding = $null } }
        if (Test-LdbSliceEquals $B $kOff $kLen $script:StateUtf16) { return @{ Kind = 'state_key'; Origin = $origin; Encoding = 'utf16le' } }
        return @{ Kind = 'other_ls_key'; Origin = $origin; Encoding = 'utf16le' }
    }
    return @{ Kind = 'marker_invalid'; Origin = $origin; Encoding = $null }
}

function Test-LdbValueEncoding {
    <# script value: marker byte 0x01 (Latin-1) or 0x00 (UTF-16LE, even payload length). Empty value = invalid. #>
    param([byte[]]$B, [long]$Off, [long]$Len)
    if ($Len -lt 1) { return $false }
    if ($B[$Off] -eq 1) { return $true }
    if ($B[$Off] -eq 0) { return ((($Len - 1) % 2) -eq 0) }
    return $false
}

function Invoke-LdbBatch {
    <# Parses one complete logical record as a WriteBatch. A malformed batch contributes nothing. #>
    param([byte[]]$B, $R, $Lim, $Expected, $Events)
    $w = $R.Wal
    $len = [long]$B.Length
    if ($len -lt 12) { $w.BatchesMalformed++; return }
    $seq = Get-LdbU64 $B 0
    $count = [long](Get-LdbU32 $B 8)
    $pos = [long]12
    $ops = New-Object System.Collections.ArrayList
    while ($pos -lt $len) {
        if (($w.Puts + $w.Deletes + $ops.Count) -ge $Lim.MaxBatchEntries) { $w.LimitReached = $true; return }
        $tag = $B[$pos]; $pos++
        if (($tag -ne 0) -and ($tag -ne 1)) { $w.BatchesMalformed++; return }
        $kv = Read-LdbVarint32 $B $pos $len
        if (($null -eq $kv) -or (($kv[1] + [long]$kv[0]) -gt $len)) { $w.BatchesMalformed++; return }
        $kOff = [long]$kv[1]; $kLen = [long]$kv[0]; $pos = $kOff + $kLen
        $vOff = -1; $vLen = -1
        if ($tag -eq 1) {
            $vv = Read-LdbVarint32 $B $pos $len
            if (($null -eq $vv) -or (($vv[1] + [long]$vv[0]) -gt $len)) { $w.BatchesMalformed++; return }
            $vOff = [long]$vv[1]; $vLen = [long]$vv[0]; $pos = $vOff + $vLen
        }
        [void]$ops.Add(@($tag, $kOff, $kLen, $vOff, $vLen))
    }
    if ($ops.Count -ne $count) { $w.BatchesMalformed++; return }
    $w.Batches++
    $idx = 0
    foreach ($op in $ops) {
        $isPut = ($op[0] -eq 1)
        if ($isPut) { $w.Puts++ } else { $w.Deletes++ }
        $kc = Get-LdbKeyClass $B $op[1] $op[2] $Lim
        switch -CaseSensitive ($kc.Kind) {
            'marker_invalid' { $R.State.KeyMarkerInvalid++ }
            'origin_invalid' { $R.State.KeyOriginInvalid++ }
        }
        if ($kc.Kind -ceq 'state_key') {
            $verified = ($Expected -ccontains $kc.Origin)
            $valueOk = $true
            if ($isPut) { $valueOk = Test-LdbValueEncoding $B $op[3] $op[4] }
            if ($kc.Encoding -ceq 'latin1') { $R.State.KeyLatin1++ } else { $R.State.KeyUtf16le++ }
            if ($isPut) {
                if (-not $valueOk) { $R.State.PutValueEncodingInvalid++ }
                elseif ($verified) { $R.State.PutsOriginVerified++ }
                else { $R.State.PutsOriginUnverified++ }
            }
            else { if ($verified) { $R.State.DeletesOriginVerified++ } else { $R.State.DeletesOriginUnverified++ } }
            # sequence of this operation = batch sequence + index (MemTableInserter); kept internally only
            [void]$Events.Add(@{ Seq = ([decimal]$seq + $idx); Put = $isPut; Valid = ((-not $isPut) -or $valueOk); Group = ($kc.Origin + '|' + $kc.Encoding) })
        }
        $idx++
    }
}

function Invoke-LdbWal {
    param([byte[]]$B, $R, $Lim, $Expected)
    $w = $R.Wal
    $len = [long]$B.Length
    $events = New-Object System.Collections.ArrayList
    $frag = $null          # MemoryStream of the logical record being reassembled
    $off = [long]0
    while ($off -lt $len) {
        $blockEnd = [Math]::Min(([Math]::Floor($off / $script:BlockSize) + 1) * $script:BlockSize, $len)
        $left = $blockEnd - $off
        if ($left -lt $script:HeaderSize) {
            for ($i = $off; $i -lt $blockEnd; $i++) { if ($B[$i] -ne 0) { $w.TrailerNonZero++; break } }
            $off = $blockEnd; continue
        }
        if ($w.PhysicalRecords -ge $Lim.MaxPhysicalRecords) { $w.LimitReached = $true; break }
        $stored = Get-LdbU32 $B $off
        $rlen = [long]$B[$off + 4] -bor ([long]$B[$off + 5] -shl 8)
        $type = [int]$B[$off + 6]
        if (($type -eq 0) -and ($rlen -eq 0)) {
            # kZeroType (preallocated area): the rest of the block must be zero
            $w.ZeroType++
            for ($i = $off; $i -lt $blockEnd; $i++) { if ($B[$i] -ne 0) { $w.ZeroRegionNonZero++; break } }
            if ($null -ne $frag) { $w.DroppedFragments++; $frag = $null }
            $off = $blockEnd; continue
        }
        if (($script:HeaderSize + $rlen) -gt $left) {
            if (($off + $script:HeaderSize + $rlen) -gt $len) { $w.IncompleteTail++ } else { $w.LengthOverrun++ }
            if ($null -ne $frag) { $w.DroppedFragments++; $frag = $null }
            $off = $blockEnd; continue
        }
        $w.PhysicalRecords++
        $pOff = $off + $script:HeaderSize
        $calc = Get-NikkeCrc32cMask (Get-NikkeCrc32c -Bytes $B -Offset ([int]$pOff) -Length ([int]$rlen) -LeadByte $type)
        $off = $pOff + $rlen
        if ($calc -ne $stored) {
            $w.CrcMismatch++
            if ($null -ne $frag) { $w.DroppedFragments++; $frag = $null }
            continue
        }
        switch ($type) {
            1 {
                $w.Full++
                if ($null -ne $frag) { $w.DroppedFragments++; $frag = $null }
                $rec = New-Object byte[] $rlen; [Array]::Copy($B, $pOff, $rec, 0, $rlen)
                $w.LogicalRecords++
                Invoke-LdbBatch $rec $R $Lim $Expected $events
            }
            2 {
                $w.First++
                if ($null -ne $frag) { $w.DroppedFragments++ }
                $frag = New-Object IO.MemoryStream; $frag.Write($B, [int]$pOff, [int]$rlen)
            }
            3 {
                $w.Middle++
                if ($null -eq $frag) { $w.OrphanFragments++ }
                else { $frag.Write($B, [int]$pOff, [int]$rlen); if ($frag.Length -gt $Lim.MaxLogicalRecordBytes) { $w.LimitReached = $true; $frag = $null } }
            }
            4 {
                $w.Last++
                if ($null -eq $frag) { $w.OrphanFragments++ }
                else {
                    $frag.Write($B, [int]$pOff, [int]$rlen)
                    if ($frag.Length -gt $Lim.MaxLogicalRecordBytes) { $w.LimitReached = $true }
                    else { $w.LogicalRecords++; Invoke-LdbBatch ($frag.ToArray()) $R $Lim $Expected $events }
                    $frag = $null
                }
            }
            default {
                $w.UnknownType++
                if ($null -ne $frag) { $w.DroppedFragments++; $frag = $null }
            }
        }
    }
    if ($null -ne $frag) { $w.IncompleteTail++; $frag = $null }
    # write / delete order per (origin, encoding), by sequence number
    $byGroup = @{}
    foreach ($e in $events) { if (-not $byGroup.ContainsKey($e.Group)) { $byGroup[$e.Group] = New-Object System.Collections.ArrayList }; [void]$byGroup[$e.Group].Add($e) }
    foreach ($g in $byGroup.Keys) {
        $ev = @($byGroup[$g] | Sort-Object { $_.Seq })
        $sawPut = $false; $sawDel = $false
        foreach ($e in $ev) {
            if ($e.Put -and $e.Valid) { if ($sawDel) { $R.State.WrittenAfterDelete = $true }; $sawPut = $true }
            elseif (-not $e.Put) { if ($sawPut) { $R.State.DeletedAfterWrite = $true }; $sawDel = $true }
        }
    }
}

# ---------------------------------------------------------------- result
function New-LdbResult {
    param([string]$Kind)
    return [ordered]@{
        Schema       = $script:LdbSchema
        FileKind     = $Kind
        Status       = 'analysed'          # analysed | raw_only | limit
        Raw          = [ordered]@{ AsciiFull = 0; Latin1Marked = 0; Utf16Full = 0; Utf16Marked = 0; AsciiFragment = 0; Utf16Fragment = 0; LimitReached = $false }
        Table        = [ordered]@{ FooterMagic = 'not_applicable' }
        Wal          = [ordered]@{ Parsed = $false; PhysicalRecords = 0; Full = 0; First = 0; Middle = 0; Last = 0; ZeroType = 0; ZeroRegionNonZero = 0; UnknownType = 0
                                   CrcMismatch = 0; LengthOverrun = 0; IncompleteTail = 0; TrailerNonZero = 0; OrphanFragments = 0; DroppedFragments = 0
                                   LogicalRecords = 0; Batches = 0; BatchesMalformed = 0; Puts = 0; Deletes = 0; LimitReached = $false }
        State        = [ordered]@{ KeyLatin1 = 0; KeyUtf16le = 0; PutsOriginVerified = 0; PutsOriginUnverified = 0; PutValueEncodingInvalid = 0
                                   DeletesOriginVerified = 0; DeletesOriginUnverified = 0; KeyMarkerInvalid = 0; KeyOriginInvalid = 0
                                   DeletedAfterWrite = $false; WrittenAfterDelete = $false; CurrentStateAsserted = $false }
        Candidate    = [ordered]@{ RawString = $false; RawStringCode = $null; RawStringMaxGrade = $null
                                   KeyValid = 'none'; KeyValidCode = $null; KeyValidMaxGrade = $null; KeyValidCoverage = $null
                                   Proposition = 'agent_stage_reached'; E3Integration = 'held_real_format_unverified' }
        CoverageHint = [ordered]@{ Status = 'partial'; Reason = 'format_unparsed' }
    }
}

function Get-NikkeLevelDbAnalysis {
    <#
      .SYNOPSIS Analyses one Local Storage LevelDB file (bytes of a verified copy). Pure function.
      -Bytes            the whole file
      -FileKind         log | ldb | sst (from the copy's extension, decided by the caller)
      -ExpectedOrigins  serialized origins confirmed for the launcher (exact, case-sensitive). Empty = none verified:
                        a structurally valid key is then origin_unverified (never an E3 candidate).
      -Limits           overrides of $script:DefaultLimits
      Throws only B6_* codes for caller errors; evidence problems are result counters.
    #>
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [byte[]]$Bytes,
          [Parameter(Mandatory = $true)] [string]$FileKind,
          [AllowEmptyCollection()] [string[]]$ExpectedOrigins = @(),
          [hashtable]$Limits)
    $lim = @{}; foreach ($k in $script:DefaultLimits.Keys) { $lim[$k] = $script:DefaultLimits[$k] }
    if ($null -ne $Limits) { foreach ($k in $Limits.Keys) { if ($lim.ContainsKey($k)) { $lim[$k] = $Limits[$k] } } }
    if (@('log', 'ldb', 'sst') -cnotcontains $FileKind) { throw 'B6_FILEKIND_INVALID' }
    if ($null -eq $ExpectedOrigins) { $ExpectedOrigins = @() }
    if ($ExpectedOrigins.Count -gt $lim.MaxExpectedOrigins) { throw 'B6_EXPECTED_ORIGINS_LIMIT' }
    foreach ($o in $ExpectedOrigins) {
        if (($null -eq $o) -or ($o.Length -lt 1) -or ($o.Length -gt $lim.MaxOriginLength) -or ($o -cnotmatch '^[\x21-\x7E]+$')) { throw 'B6_EXPECTED_ORIGINS_INVALID' }
    }
    $R = New-LdbResult $FileKind
    if ([long]$Bytes.Length -gt $lim.MaxFileBytes) {
        $R.Status = 'limit'; $R.CoverageHint.Status = 'partial'; $R.CoverageHint.Reason = 'limit_reached'
        return $R
    }
    Invoke-LdbRawScan $Bytes $R $lim
    if ($FileKind -ceq 'log') {
        $R.Wal.Parsed = $true
        Invoke-LdbWal $Bytes $R $lim ([string[]]$ExpectedOrigins)
    }
    else {
        $R.Status = 'raw_only'
        if ($Bytes.Length -ge 48) { if (Test-LdbBytesAt $Bytes ($Bytes.Length - 8) $script:TableMagic) { $R.Table.FooterMagic = 'valid' } else { $R.Table.FooterMagic = 'invalid' } }
        else { $R.Table.FooterMagic = 'invalid' }
    }

    # ---- candidates (flags only; grades are decided by the integrator / Assess)
    if (($R.Raw.AsciiFull + $R.Raw.Utf16Full) -gt 0) {
        $R.Candidate.RawString = $true; $R.Candidate.RawStringCode = 'K2F_AGENT_STATE_RAW_STRING'; $R.Candidate.RawStringMaxGrade = 'E2'
    }
    if ($R.State.PutsOriginVerified -gt 0) {
        $R.Candidate.KeyValid = 'e3_candidate'; $R.Candidate.KeyValidCode = 'K2F_AGENT_STATE_KEY_VALID'; $R.Candidate.KeyValidMaxGrade = 'E3'
    }
    elseif ($R.State.PutsOriginUnverified -gt 0) {
        $R.Candidate.KeyValid = 'origin_unverified'; $R.Candidate.KeyValidCode = 'K2F_AGENT_STATE_KEY_VALID'; $R.Candidate.KeyValidMaxGrade = 'E2'
        $R.Candidate.KeyValidCoverage = [ordered]@{ Status = 'partial'; Reason = 'origin_unverified' }
    }

    # ---- coverage hint for "nothing found" / the file as a whole
    $w = $R.Wal
    if ($R.Raw.LimitReached -or $w.LimitReached) { $R.CoverageHint.Status = 'partial'; $R.CoverageHint.Reason = 'limit_reached' }
    elseif ($FileKind -cne 'log') { $R.CoverageHint.Status = 'partial'; $R.CoverageHint.Reason = 'compressed_unparsed' }
    elseif (($w.CrcMismatch + $w.LengthOverrun + $w.IncompleteTail + $w.TrailerNonZero + $w.OrphanFragments + $w.DroppedFragments + $w.UnknownType + $w.BatchesMalformed + $w.ZeroRegionNonZero) -gt 0) {
        $R.CoverageHint.Status = 'partial'; $R.CoverageHint.Reason = 'format_unparsed'
    }
    else { $R.CoverageHint.Status = 'complete'; $R.CoverageHint.Reason = 'none' }
    return $R
}

Export-ModuleMember -Function Get-NikkeLevelDbAnalysis, Get-NikkeCrc32c, Get-NikkeCrc32cMask
