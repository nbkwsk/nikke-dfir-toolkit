#Requires -Version 5.1
<#
  NIKKE DFIR B4 - Chromium generated Code Cache entry analyser (Simple Cache entry file "<16 hex>_0").

  PURE functions: the caller hands over the bytes of ONE preserved, hash-verified copy (B0Case RESOLVED entry) plus
  the expected Loader keys. No file, registry, network, process or environment access happens here.

  Format (primary sources, see parser/docs/B4_CodeCache_Format_v0.1.md):
    Chromium main net/disk_cache/simple/simple_entry_format.h, simple_backend_version.h, simple_synchronous_entry.cc,
    simple_util.cc, base/hash/hash.cc, base/third_party/superfasthash/superfasthash.c (read 2026-11-14).
    File 0 = SimpleFileHeader(24) + key + stream 1 + SimpleFileEOF(24) + stream 0 + [SHA-256(key), 32] + SimpleFileEOF(24).
    Only entry version 5 with the 24-byte header (explicit unused_padding) is supported. Any other version, and the
    20-byte header layout (not confirmed by a primary source in this round), is 'unsupported_version': no offset is guessed.

  Output: fixed codes, booleans and small integers only. No URL, origin, key, file name or content byte is returned.
  The E3 candidate (CODE_CACHE_KEY_VERIFIED) is a FLAG for the integrator; this module never sets a final grade.
  Real Windows Code Cache files have NOT been checked against this parser: E3 auto-integration stays held.
#>
Set-StrictMode -Version 2.0

$script:CcSchema = 'nikke-b4-codecache-analysis/0.1'
$script:HeaderSize = 24
$script:EofSize = 24
$script:KeySha256Size = 32
$script:SupportedVersion = [uint32]5
# little-endian byte images of kSimpleInitialMagicNumber 0xfcfb6d1ba7725c30 and kSimpleFinalMagicNumber 0xf4fa6f45970d41d8
$script:InitialMagic = [byte[]](0x30, 0x5c, 0x72, 0xa7, 0x1b, 0x6d, 0xfb, 0xfc)
$script:FinalMagic = [byte[]](0xd8, 0x41, 0x0d, 0x97, 0x45, 0x6f, 0xfa, 0xf4)
$script:FlagHasCrc32 = [uint32]1
$script:FlagHasKeySha256 = [uint32]2
$script:KeyPrefix = '_key'
$script:KeySeparator = " `n"
$script:EntryNameRx = '^[0-9a-f]{16}_0$'
$script:DefaultLimits = @{ MaxFileBytes = [long]64MB; MaxKeyLength = 8192; MaxExpectedKeys = 64 }
$script:M32 = [uint64]4294967295

# ---------------------------------------------------------------- helpers
function Test-CcBytesAt {
    param([byte[]]$B, [long]$Off, [byte[]]$Pattern)
    if (($Off -lt 0) -or (($Off + $Pattern.Length) -gt $B.Length)) { return $false }
    for ($i = 0; $i -lt $Pattern.Length; $i++) { if ($B[$Off + $i] -ne $Pattern[$i]) { return $false } }
    return $true
}

function Get-CcU32 {
    param([byte[]]$B, [long]$Off)
    # little-endian, bounds checked by the caller
    return ([uint32]$B[$Off] -bor ([uint32]$B[$Off + 1] -shl 8) -bor ([uint32]$B[$Off + 2] -shl 16) -bor ([uint32]$B[$Off + 3] -shl 24))
}

function Get-NikkeSuperFastHash {
    <# base::PersistentHash == SuperFastHash (Paul Hsieh) over $Len bytes from $Offset; uint32. Signed-char tail as in C. #>
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [byte[]]$Bytes, [int]$Offset = 0, [int]$Length = -1)
    if ($Length -lt 0) { $Length = $Bytes.Length - $Offset }
    if (($Offset -lt 0) -or ($Length -gt ($Bytes.Length - $Offset))) { throw 'B4_HASH_RANGE' }
    $M = $script:M32
    if ($Length -le 0) { return [uint32]0 }
    [uint64]$h = [uint64]$Length
    $rem = $Length -band 3
    $n = $Length -shr 2
    $i = $Offset
    for ($k = 0; $k -lt $n; $k++) {
        $h = ($h + ([uint64]$Bytes[$i] -bor ([uint64]$Bytes[$i + 1] -shl 8))) -band $M
        $tmp = (((([uint64]$Bytes[$i + 2] -bor ([uint64]$Bytes[$i + 3] -shl 8)) -shl 11) -band $M) -bxor $h)
        $h = ((($h -shl 16) -band $M) -bxor $tmp)
        $i += 4
        $h = ($h + ($h -shr 11)) -band $M
    }
    switch ($rem) {
        3 {
            $h = ($h + ([uint64]$Bytes[$i] -bor ([uint64]$Bytes[$i + 1] -shl 8))) -band $M
            $h = $h -bxor (($h -shl 16) -band $M)
            $sc = [int]$Bytes[$i + 2]; if ($sc -gt 127) { $sc -= 256 }
            $h = $h -bxor ((([uint64]($sc + 4294967296) -band $M) -shl 18) -band $M)
            $h = ($h + ($h -shr 11)) -band $M
        }
        2 {
            $h = ($h + ([uint64]$Bytes[$i] -bor ([uint64]$Bytes[$i + 1] -shl 8))) -band $M
            $h = $h -bxor (($h -shl 11) -band $M)
            $h = ($h + ($h -shr 17)) -band $M
        }
        1 {
            $sc = [int]$Bytes[$i]; if ($sc -gt 127) { $sc -= 256 }
            $h = ($h + ([uint64]($sc + 4294967296) -band $M)) -band $M
            $h = $h -bxor (($h -shl 10) -band $M)
            $h = ($h + ($h -shr 1)) -band $M
        }
    }
    $h = $h -bxor (($h -shl 3) -band $M)
    $h = ($h + ($h -shr 5)) -band $M
    $h = $h -bxor (($h -shl 4) -band $M)
    $h = ($h + ($h -shr 17)) -band $M
    $h = $h -bxor (($h -shl 25) -band $M)
    $h = ($h + ($h -shr 6)) -band $M
    return [uint32]$h
}

function Test-CcSha256 {
    param([byte[]]$B, [long]$KeyOff, [int]$KeyLen, [long]$ShaOff)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $d = $sha.ComputeHash($B, [int]$KeyOff, $KeyLen) } finally { $sha.Dispose() }
    for ($i = 0; $i -lt 32; $i++) { if ($B[$ShaOff + $i] -ne $d[$i]) { return $false } }
    return $true
}

function Test-CcPaddingNonZero {
    param([byte[]]$B, [long]$Off)
    for ($i = 0; $i -lt 4; $i++) { if ($B[$Off + $i] -ne 0) { return $true } }
    return $false
}

function Test-CcEof {
    <# Returns $null when the 24-byte EOF record at $Off is valid for this stream, otherwise a fixed reason code. #>
    param([byte[]]$B, [long]$Off, [int]$Stream, $R)
    if (-not (Test-CcBytesAt $B $Off $script:FinalMagic)) { return ('EOF' + $Stream + '_BAD_MAGIC') }
    $flags = Get-CcU32 $B ($Off + 8)
    if (($flags -band [uint32]4294967292) -ne 0) { return ('EOF' + $Stream + '_UNKNOWN_FLAGS') }
    if (Test-CcPaddingNonZero $B ($Off + 20)) { $R.Structure.PaddingNonZero = $true }
    if (($flags -band $script:FlagHasCrc32) -ne 0) { $R.Structure.Crc32 = 'present_not_checked' }
    if ($Stream -eq 1) {
        if (($flags -band $script:FlagHasKeySha256) -ne 0) { return 'EOF1_HAS_KEY_SHA256_FLAG' }
        if ((Get-CcU32 $B ($Off + 16)) -ne 0) { return 'EOF1_STREAM_SIZE_NONZERO' }
    }
    return $null
}

function New-CcResult {
    return [ordered]@{
        Schema       = $script:CcSchema
        Status       = 'format_invalid'    # analysed | not_entry_file | truncated | format_invalid | unsupported_version | limit
        Reason       = 'NONE'
        HeaderLayout = 'unknown'           # v5_24 | unknown
        Structure    = [ordered]@{ InitialMagic = 'not_checked'; Version = 'not_checked'; KeyLength = 'not_checked'; KeyHash = 'not_checked'
                                   Eof0 = 'not_checked'; Eof1 = 'not_checked'; KeySha256 = 'not_checked'; Crc32 = 'absent'; PaddingNonZero = $false }
        Name         = [ordered]@{ EntryFormat = $false; KnownName = $false; ExpectedIndex = -1 }
        Key          = [ordered]@{ Decoded = 'not_checked'; Prefix = 'not_checked'; Separator = 'not_checked'; Url = 'not_checked'; Origin = 'not_checked'
                                   ExtraComponent = $false; MatchIndex = -1 }
        Candidate    = [ordered]@{ Code = $null; MaxGrade = $null; Proposition = 'exposure'; KeyVerified = $false; NameOnly = $false
                                   E3Integration = 'held_real_format_unverified' }
        CoverageHint = [ordered]@{ Status = 'partial'; Reason = 'format_unparsed' }
    }
}

function Set-CcCoverageHint {
    param($R)
    switch -CaseSensitive ($R.Status) {
        'analysed'            { $R.CoverageHint.Status = 'complete'; $R.CoverageHint.Reason = 'none' }
        'unsupported_version' { $R.CoverageHint.Status = 'unsupported'; $R.CoverageHint.Reason = 'unsupported_version' }
        'not_entry_file'      { $R.CoverageHint.Status = 'unsupported'; $R.CoverageHint.Reason = 'format_unparsed' }
        'limit'               { $R.CoverageHint.Status = 'partial'; $R.CoverageHint.Reason = 'limit_reached' }
        default               { $R.CoverageHint.Status = 'partial'; $R.CoverageHint.Reason = 'format_unparsed' }
    }
}

function Test-CcKey {
    <# Parses the key ('_key' + url + ' \n' + origin) and compares it with the expected keys. Never keeps the strings. #>
    param([byte[]]$B, [long]$Off, [int]$Len, $Expected, $R)
    try { $s = (New-Object Text.UTF8Encoding($false, $true)).GetString($B, [int]$Off, $Len) } catch { $R.Key.Decoded = 'invalid_utf8'; return }
    $R.Key.Decoded = 'utf8'
    if (-not $s.StartsWith($script:KeyPrefix, [StringComparison]::Ordinal)) { $R.Key.Prefix = 'missing'; return }
    $R.Key.Prefix = 'ok'
    $rest = $s.Substring($script:KeyPrefix.Length)
    $sep = $rest.IndexOf($script:KeySeparator, [StringComparison]::Ordinal)
    if ($sep -lt 0) { $R.Key.Separator = 'missing'; return }
    $R.Key.Separator = 'ok'
    $url = $rest.Substring(0, $sep)
    $ctx = $rest.Substring($sep + $script:KeySeparator.Length)
    # A second separator = an additional key component (e.g. network isolation key in newer Chromium): not an exact match.
    if ($ctx.IndexOf($script:KeySeparator, [StringComparison]::Ordinal) -ge 0) { $R.Key.ExtraComponent = $true }
    $urlHit = -1; $bothHit = -1
    for ($i = 0; $i -lt $Expected.Count; $i++) {
        if ($url -ceq $Expected[$i].Url) {
            if ($urlHit -lt 0) { $urlHit = $i }
            if ((-not $R.Key.ExtraComponent) -and ($ctx -ceq $Expected[$i].Origin)) { $bothHit = $i; break }
        }
    }
    if ($urlHit -lt 0) { $R.Key.Url = 'mismatch'; $R.Key.Origin = 'not_checked'; return }
    $R.Key.Url = 'match'
    if ($bothHit -lt 0) { $R.Key.Origin = 'mismatch'; return }
    $R.Key.Origin = 'match'
    $R.Key.MatchIndex = $bothHit
}

# ---------------------------------------------------------------- public entry point
function Get-NikkeCodeCacheAnalysis {
    <#
      .SYNOPSIS Analyses one Code Cache entry file (bytes of a verified copy). Pure function.
      -Bytes         the whole file
      -FileName      the copy's leaf name (only compared, never returned)
      -ExpectedKeys  @( @{ Url; Origin; Name } ... ) from the caller; Name must come from Get-NikkeCodeCacheEntryName
                     (B0Case.psm1) for that Url/Origin. This module does not re-implement the name formula.
      -Limits        overrides of MaxFileBytes / MaxKeyLength / MaxExpectedKeys
      Throws only B4_* codes for caller errors (bad parameters); evidence problems are result codes.
    #>
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [byte[]]$Bytes,
          [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$FileName,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]]$ExpectedKeys,
          [hashtable]$Limits)
    $lim = @{}; foreach ($k in $script:DefaultLimits.Keys) { $lim[$k] = $script:DefaultLimits[$k] }
    if ($null -ne $Limits) { foreach ($k in $Limits.Keys) { if ($lim.ContainsKey($k)) { $lim[$k] = $Limits[$k] } } }
    if (-not [BitConverter]::IsLittleEndian) { throw 'B4_BIG_ENDIAN_UNSUPPORTED' }
    if ($ExpectedKeys.Count -gt $lim.MaxExpectedKeys) { throw 'B4_EXPECTED_KEYS_LIMIT' }
    $exp = New-Object System.Collections.ArrayList
    foreach ($e in $ExpectedKeys) {
        if (-not ($e -is [hashtable])) { throw 'B4_EXPECTED_KEYS_INVALID' }
        foreach ($f in @('Url', 'Origin', 'Name')) { if (-not ($e.ContainsKey($f) -and ($e[$f] -is [string]) -and ($e[$f].Length -gt 0))) { throw 'B4_EXPECTED_KEYS_INVALID' } }
        if ($e.Name -cnotmatch $script:EntryNameRx) { throw 'B4_EXPECTED_KEYS_INVALID' }
        if ($e.Url.Contains($script:KeySeparator) -or $e.Origin.Contains($script:KeySeparator)) { throw 'B4_EXPECTED_KEYS_INVALID' }
        [void]$exp.Add($e)
    }

    $R = New-CcResult
    # ---- name (E2 side): independent of the content
    $R.Name.EntryFormat = ($FileName -cmatch $script:EntryNameRx)
    for ($i = 0; $i -lt $exp.Count; $i++) { if ($FileName -ceq $exp[$i].Name) { $R.Name.KnownName = $true; $R.Name.ExpectedIndex = $i; break } }

    $len = [long]$Bytes.Length
    if ($len -gt $lim.MaxFileBytes) { $R.Status = 'limit'; $R.Reason = 'FILE_TOO_LARGE' }
    elseif (-not $R.Name.EntryFormat) { $R.Status = 'not_entry_file'; $R.Reason = 'NAME_NOT_ENTRY_FILE' }
    else { Test-CcStructure $Bytes $len $lim $exp $R }

    # ---- candidates
    if ($R.Name.KnownName) {
        $R.Candidate.Code = 'CODE_CACHE_KNOWN_NAME'; $R.Candidate.MaxGrade = 'E2'; $R.Candidate.NameOnly = $true
    }
    if (($R.Status -ceq 'analysed') -and ($R.Key.MatchIndex -ge 0)) {
        if ($R.Name.KnownName -and ($R.Name.ExpectedIndex -eq $R.Key.MatchIndex)) {
            $R.Candidate.Code = 'CODE_CACHE_KEY_VERIFIED'; $R.Candidate.MaxGrade = 'E3'; $R.Candidate.KeyVerified = $true; $R.Candidate.NameOnly = $false
        }
        else { $R.Reason = 'NAME_KEY_INCONSISTENT' }
    }
    Set-CcCoverageHint $R
    return $R
}

function Test-CcStructure {
    param([byte[]]$B, [long]$Len, $Lim, $Exp, $R)
    $H = $script:HeaderSize; $E = $script:EofSize
    if ($Len -lt $H) { $R.Status = 'truncated'; $R.Reason = 'SHORTER_THAN_HEADER'; return }
    if (-not (Test-CcBytesAt $B 0 $script:InitialMagic)) { $R.Structure.InitialMagic = 'mismatch'; $R.Status = 'format_invalid'; $R.Reason = 'BAD_INITIAL_MAGIC'; return }
    $R.Structure.InitialMagic = 'match'
    $ver = Get-CcU32 $B 8
    if ($ver -ne $script:SupportedVersion) { $R.Structure.Version = 'other'; $R.Status = 'unsupported_version'; $R.Reason = 'VERSION_UNSUPPORTED'; return }
    $R.Structure.Version = '5'
    $R.HeaderLayout = 'v5_24'
    if (Test-CcPaddingNonZero $B 20) { $R.Structure.PaddingNonZero = $true }
    $kl = [long](Get-CcU32 $B 12)
    if ($kl -eq 0) { $R.Structure.KeyLength = 'invalid'; $R.Status = 'format_invalid'; $R.Reason = 'KEY_LENGTH_ZERO'; return }
    if ($kl -gt $Lim.MaxKeyLength) { $R.Structure.KeyLength = 'limit'; $R.Status = 'limit'; $R.Reason = 'KEY_LENGTH_LIMIT'; return }
    # smallest file 0: header + key + EOF1 + EOF0 (empty streams, no key SHA-256)
    if (($H + $kl + 2 * $E) -gt $Len) { $R.Structure.KeyLength = 'exceeds_file'; $R.Status = 'truncated'; $R.Reason = 'KEY_EXCEEDS_FILE'; return }
    $R.Structure.KeyLength = 'ok'
    if ((Get-NikkeSuperFastHash -Bytes $B -Offset $H -Length ([int]$kl)) -ne (Get-CcU32 $B 16)) { $R.Structure.KeyHash = 'mismatch'; $R.Status = 'format_invalid'; $R.Reason = 'KEY_HASH_MISMATCH'; return }
    $R.Structure.KeyHash = 'match'

    # ---- stream 0 EOF at the end of the file
    $eof0 = $Len - $E
    $code = Test-CcEof $B $eof0 0 $R
    if ($null -ne $code) { $R.Structure.Eof0 = 'invalid'; $R.Status = 'format_invalid'; $R.Reason = $code; return }
    $flags0 = Get-CcU32 $B ($eof0 + 8)
    $s0 = [long](Get-CcU32 $B ($eof0 + 16))
    $hasSha = (($flags0 -band $script:FlagHasKeySha256) -ne 0)
    $shaLen = 0; if ($hasSha) { $shaLen = $script:KeySha256Size }
    if ($s0 -gt [int]::MaxValue) { $R.Structure.Eof0 = 'invalid'; $R.Status = 'format_invalid'; $R.Reason = 'STREAM0_SIZE_INVALID'; return }
    $s1 = $Len - 2 * $E - $s0 - $H - $kl - $shaLen
    if ($s1 -lt 0) { $R.Structure.Eof0 = 'invalid'; $R.Status = 'format_invalid'; $R.Reason = 'STREAM_SIZES_EXCEED_FILE'; return }
    $R.Structure.Eof0 = 'valid'

    # ---- stream 1 EOF right after header + key + stream 1
    $eof1 = $H + $kl + $s1
    $code = Test-CcEof $B $eof1 1 $R
    if ($null -ne $code) { $R.Structure.Eof1 = 'invalid'; $R.Status = 'format_invalid'; $R.Reason = $code; return }
    $R.Structure.Eof1 = 'valid'

    # ---- optional SHA-256 of the key, directly before the stream 0 EOF
    if ($hasSha) {
        if (-not (Test-CcSha256 $B $H ([int]$kl) ($eof0 - $shaLen))) { $R.Structure.KeySha256 = 'mismatch'; $R.Status = 'format_invalid'; $R.Reason = 'KEY_SHA256_MISMATCH'; return }
        $R.Structure.KeySha256 = 'match'
    }
    else { $R.Structure.KeySha256 = 'absent' }

    $R.Status = 'analysed'; $R.Reason = 'NONE'
    Test-CcKey $B $H ([int]$kl) $Exp $R
}

Export-ModuleMember -Function Get-NikkeCodeCacheAnalysis, Get-NikkeSuperFastHash
