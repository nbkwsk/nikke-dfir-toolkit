#Requires -Version 5.1
<#
  Independent tests for parser/src/CodeCache.psm1 (B4, T04/T05/T40/T41). Synthetic in-memory data only
  (CodeCacheFixture.ps1); no evidence is read and nothing is written. Not registered in CI (integrator E decides).

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-CodeCache.ps1
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$srcDir = [IO.Path]::Combine((Split-Path -Parent $here), 'src')
Import-Module ([IO.Path]::Combine($srcDir, 'CodeCache.psm1')) -Force -DisableNameChecking
Import-Module ([IO.Path]::Combine($srcDir, 'B0Case.psm1')) -Force -DisableNameChecking   # only for Get-NikkeCodeCacheEntryName
. ([IO.Path]::Combine($here, 'CodeCacheFixture.ps1'))

$script:Pass = 0; $script:Fail = 0; $script:Pending = 0
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '')
    if ($Cond) { $script:Pass++; Write-Output ('PASS    ' + $Id + ' ' + $Name) } else { $script:Fail++; Write-Output ('FAIL    ' + $Id + ' ' + $Name + ' | ' + $Detail) } }
function Pending { param([string]$Id, [string]$Name) $script:Pending++; Write-Output ('PENDING ' + $Id + ' ' + $Name) }

$EK = Get-CcFixExpectedKeys
function A { param([byte[]]$B, [string]$Name = 'dd65fa4d61079e7e_0', $Keys = $EK, [hashtable]$Limits)
    if ($null -eq $Limits) { return (Get-NikkeCodeCacheAnalysis -Bytes $B -FileName $Name -ExpectedKeys $Keys) }
    return (Get-NikkeCodeCacheAnalysis -Bytes $B -FileName $Name -ExpectedKeys $Keys -Limits $Limits) }
function Brief { param($R) return ('{0}/{1} code={2} key={3}/{4}/{5}/{6}' -f $R.Status, $R.Reason, $R.Candidate.Code, $R.Key.Prefix, $R.Key.Separator, $R.Key.Url, $R.Key.Origin) }
function NoE3 { param($R) return ((-not $R.Candidate.KeyVerified) -and ($R.Candidate.Code -cne 'CODE_CACHE_KEY_VERIFIED') -and ($R.Candidate.MaxGrade -cne 'E3')) }
function E2Only { param($R) return ((NoE3 $R) -and ($R.Candidate.Code -ceq 'CODE_CACHE_KNOWN_NAME') -and ($R.Candidate.MaxGrade -ceq 'E2') -and $R.Candidate.NameOnly) }
function IsE3 { param($R) return (($R.Status -ceq 'analysed') -and ($R.Candidate.Code -ceq 'CODE_CACHE_KEY_VERIFIED') -and ($R.Candidate.MaxGrade -ceq 'E3') -and $R.Candidate.KeyVerified -and (-not $R.Candidate.NameOnly) -and ($R.Candidate.E3Integration -ceq 'held_real_format_unverified')) }
function FlipAt { param([byte[]]$B, [int]$Off, [byte]$V) $c = [byte[]]$B.Clone(); $c[$Off] = $V; return , $c }

# ---------------------------------------------------------------- 0. reference values (independent of the module)
$bad = @()
foreach ($k in $script:CcFixSfhVectors.Keys) {
    $got = '{0:x8}' -f (Get-NikkeSuperFastHash -Bytes (ConvertFrom-CcFixHex $k))
    if ($got -cne $script:CcFixSfhVectors[$k]) { $bad += ($k + '=' + $got) }
}
Check 'CC-REF01' 'SuperFastHash equals the Python port of superfasthash.c for every tail length and signed-char tails' ($bad.Count -eq 0) ($bad -join ',')
$bad = @()
foreach ($id in $script:CcFixKeys.Keys) {
    $kb = [Text.Encoding]::UTF8.GetBytes($script:CcFixKeys[$id])
    if (('{0:x8}' -f (Get-NikkeSuperFastHash -Bytes $kb)) -cne $script:CcFixRef[$id].Hash) { $bad += $id }
}
Check 'CC-REF02' 'SuperFastHash of all fixture keys equals the Python reference' ($bad.Count -eq 0) ($bad -join ',')
Check 'CC-REF03' 'SuperFastHash of an empty range is 0 (C: len <= 0 returns 0)' ((Get-NikkeSuperFastHash -Bytes (New-Object byte[] 0)) -eq 0)

# ---------------------------------------------------------------- 1. T40: names from the existing key formula
$cc = @('aegis', 'images', 'feedlist', 'vue') | ForEach-Object { Get-NikkeCodeCacheEntryName -Url ($script:CcFixLoader + $_) -Origin $script:CcFixOrigin }
Check 'T40a' 'Get-NikkeCodeCacheEntryName (B0Case, reused) reproduces the 4 design A03 names' (($cc -join ',') -ceq 'dd65fa4d61079e7e_0,ce2fd3f1007a9fe9_0,1416c638b3830103_0,fd520c7c0f65c2d7_0') ($cc -join ',')
$bad = @()
foreach ($id in @('origin_mismatch', 'url_mismatch', 'nik_extra')) {
    $parts = $script:CcFixKeys[$id].Substring(4)
    $i = $parts.IndexOf(" `n")
    $n = Get-NikkeCodeCacheEntryName -Url $parts.Substring(0, $i) -Origin $parts.Substring($i + 2)
    if ($n -cne $script:CcFixRef[$id].Name) { $bad += $id }
}
Check 'T40b' 'Get-NikkeCodeCacheEntryName agrees with the Python SHA-1 reference for the mismatch fixtures' ($bad.Count -eq 0) ($bad -join ',')
Check 'T40c' 'expected keys handed to the module carry the reused names' ((@($EK | ForEach-Object { $_.Name }) -join ',') -ceq ($cc -join ','))

# ---------------------------------------------------------------- 2. T04: valid entries -> E3 candidate (held)
$i = 0
foreach ($v in @('aegis', 'images', 'feedlist', 'vue')) {
    $r = A (New-CcFixEntry -KeyId $v) $script:CcFixRef[$v].Name
    Check ('T04-' + $v) ('valid v5 entry, key = Loader URL ' + $v + ' + origin, known name: E3 candidate (held), never agent_execution') ((IsE3 $r) -and ($r.Key.MatchIndex -eq $i) -and ($r.Name.ExpectedIndex -eq $i) -and ($r.Structure.KeySha256 -ceq 'match') -and ($r.HeaderLayout -ceq 'v5_24') -and ($r.Candidate.Proposition -ceq 'exposure') -and ($r.CoverageHint.Status -ceq 'complete')) (Brief $r)
    $i++
}
$r = A (New-CcFixEntry -NoSha)
Check 'T04-nosha' 'valid entry without the optional key SHA-256 (flag clear): E3 candidate, KeySha256=absent' ((IsE3 $r) -and ($r.Structure.KeySha256 -ceq 'absent')) (Brief $r)
$r = A (New-CcFixEntry -Stream1 ([byte[]](1..40)) -Stream0 ([byte[]](0, 1, 2, 3, 4, 5, 6, 7, 40, 0, 0, 0)))
Check 'T04-stream1' 'dedicated layout (header in stream 0, data in stream 1): stream boundaries consistent, E3 candidate' ((IsE3 $r) -and ($r.Structure.Eof1 -ceq 'valid')) (Brief $r)
$r = A (New-CcFixEntry -Stream0 (New-Object byte[] 0))
Check 'T04-empty' 'empty streams: structure valid, E3 candidate' (IsE3 $r) (Brief $r)
$r = A (New-CcFixEntry -O @{ Eof0Flags = 3 })
Check 'T04-crc' 'CRC flag present: CRC not checked in v0.1 (present_not_checked), structure otherwise valid' ((IsE3 $r) -and ($r.Structure.Crc32 -ceq 'present_not_checked')) (Brief $r)
$r = A (New-CcFixEntry -O @{ HeaderPad = 0x1eadbeef })
Check 'T04-pad' 'non-zero header padding (older builds wrote implicit padding) is reported, not fatal' ((IsE3 $r) -and $r.Structure.PaddingNonZero) (Brief $r)

# ---------------------------------------------------------------- 3. T05: short, corrupt, unsupported
$valid = New-CcFixEntry
$r = A (New-Object byte[] 0)
Check 'T05-empty' 'empty file: truncated, no exception, E2 (known name) only' (($r.Status -ceq 'truncated') -and (E2Only $r) -and ($r.CoverageHint.Status -ceq 'partial') -and ($r.CoverageHint.Reason -ceq 'format_unparsed')) (Brief $r)
$r = A ([byte[]]$valid[0..9])
Check 'T05-short' '10-byte file (shorter than the header): truncated, E2 only' (($r.Status -ceq 'truncated') -and ($r.Reason -ceq 'SHORTER_THAN_HEADER') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ Magic = [byte[]](0, 0, 0, 0, 0, 0, 0, 0) })
Check 'T05-magic' 'wrong initial magic: format_invalid BAD_INITIAL_MAGIC, E2 only' (($r.Status -ceq 'format_invalid') -and ($r.Reason -ceq 'BAD_INITIAL_MAGIC') -and (E2Only $r)) (Brief $r)
foreach ($ver in @(4, 6, 0)) {
    $r = A (New-CcFixEntry -O @{ Version = $ver })
    Check ('T05-ver' + $ver) ('entry version ' + $ver + ': unsupported_version (unsupported/unsupported_version), no offsets guessed, E2 only') (($r.Status -ceq 'unsupported_version') -and ($r.HeaderLayout -ceq 'unknown') -and ($r.CoverageHint.Status -ceq 'unsupported') -and ($r.CoverageHint.Reason -ceq 'unsupported_version') -and (E2Only $r)) (Brief $r)
}
$r = A (New-CcFixEntry -O @{ HeaderSize20 = $true })
Check 'T05-hdr20' '20-byte header layout with version 5: not accepted (key read at offset 24 fails the key hash), no E3' (($r.Status -cne 'analysed') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ KeyLength = 0 })
Check 'T05-klen0' 'key_length 0: format_invalid KEY_LENGTH_ZERO' (($r.Reason -ceq 'KEY_LENGTH_ZERO') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ KeyLength = [uint32]4294967280 })
Check 'T05-klenmax' 'key_length near 2^32: limit KEY_LENGTH_LIMIT, no exception or large allocation' (($r.Status -ceq 'limit') -and ($r.Reason -ceq 'KEY_LENGTH_LIMIT') -and ($r.CoverageHint.Reason -ceq 'limit_reached') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ KeyLength = 4000 })
Check 'T05-klenfile' 'key_length below the limit but beyond the file: truncated KEY_EXCEEDS_FILE' (($r.Status -ceq 'truncated') -and ($r.Reason -ceq 'KEY_EXCEEDS_FILE') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ KeyLength = 66 })
Check 'T05-klenoff' 'key_length off by one: key hash no longer matches, no E3' (($r.Status -ceq 'format_invalid') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ KeyHash = 0x12345678 })
Check 'T05-keyhash' 'header with valid magic/version but wrong key_hash (header forgery): format_invalid KEY_HASH_MISMATCH' (($r.Reason -ceq 'KEY_HASH_MISMATCH') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ Eof0Magic = [byte[]](1, 2, 3, 4, 5, 6, 7, 8) })
Check 'T05-eof0' 'stream 0 EOF magic wrong: format_invalid EOF0_BAD_MAGIC' (($r.Reason -ceq 'EOF0_BAD_MAGIC') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ Eof0Flags = 6 })
Check 'T05-eof0flags' 'unknown EOF flag bit: format_invalid EOF0_UNKNOWN_FLAGS' (($r.Reason -ceq 'EOF0_UNKNOWN_FLAGS') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ Eof0Size = 5000 })
Check 'T05-s0big' 'stream 0 size larger than the file: format_invalid STREAM_SIZES_EXCEED_FILE' (($r.Reason -ceq 'STREAM_SIZES_EXCEED_FILE') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ Eof0Size = [uint32]2147483648 })
Check 'T05-s0int' 'stream 0 size >= 2^31: format_invalid STREAM0_SIZE_INVALID' (($r.Reason -ceq 'STREAM0_SIZE_INVALID') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ Eof0Size = 15 })
Check 'T05-s0off' 'stream 0 size off by one: stream 1 EOF not at the derived offset -> EOF1_BAD_MAGIC' (($r.Reason -ceq 'EOF1_BAD_MAGIC') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ Eof1Size = 7 })
Check 'T05-eof1size' 'stream 1 EOF with non-zero stream_size: format_invalid EOF1_STREAM_SIZE_NONZERO' (($r.Reason -ceq 'EOF1_STREAM_SIZE_NONZERO') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ Eof1Flags = 2 })
Check 'T05-eof1sha' 'stream 1 EOF with the key-SHA-256 flag: format_invalid EOF1_HAS_KEY_SHA256_FLAG' (($r.Reason -ceq 'EOF1_HAS_KEY_SHA256_FLAG') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ ShaFlip = $true })
Check 'T05-sha' 'key SHA-256 does not match the key: format_invalid KEY_SHA256_MISMATCH' (($r.Reason -ceq 'KEY_SHA256_MISMATCH') -and (E2Only $r)) (Brief $r)
$r = A ([byte[]]$valid[0..($valid.Length - 11)])
Check 'T05-tail' 'last 10 bytes cut (EOF inconsistent): not analysed, E2 only' (($r.Status -cne 'analysed') -and (E2Only $r)) (Brief $r)
$r = A ([byte[]]($valid + [byte[]](0, 0, 0, 0)))
Check 'T05-extra' 'bytes appended after the stream 0 EOF: not analysed, E2 only' (($r.Status -cne 'analysed') -and (E2Only $r)) (Brief $r)
$r = A $valid -Limits @{ MaxFileBytes = 100 }
Check 'T05-limit' 'file larger than MaxFileBytes: limit FILE_TOO_LARGE (partial/limit_reached), E2 only' (($r.Status -ceq 'limit') -and ($r.Reason -ceq 'FILE_TOO_LARGE') -and ($r.CoverageHint.Reason -ceq 'limit_reached') -and (E2Only $r)) (Brief $r)
foreach ($nm in @('index', 'dd65fa4d61079e7e_1', 'dd65fa4d61079e7e_s', 'todelete_dd65fa4d61079e7e_0_1', 'DD65FA4D61079E7E_0')) {
    $r = A $valid $nm
    Check ('T05-name-' + $nm) 'not a stream 0/1 entry file name: not_entry_file, no candidate' (($r.Status -ceq 'not_entry_file') -and ($null -eq $r.Candidate.Code)) (Brief $r)
}

# ---------------------------------------------------------------- 4. key / origin / name mismatches
$r = A (New-CcFixEntry -KeyId origin_mismatch)
Check 'KEY-origin' 'valid structure, Loader URL but different origin, under a known name: Origin=mismatch, E2 (name) only' (($r.Status -ceq 'analysed') -and ($r.Key.Url -ceq 'match') -and ($r.Key.Origin -ceq 'mismatch') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -KeyId origin_mismatch) $script:CcFixRef.origin_mismatch.Name
Check 'KEY-origin-ownname' 'origin mismatch under its own (unknown) name: no candidate at all' (($r.Key.Origin -ceq 'mismatch') -and ($null -eq $r.Candidate.Code)) (Brief $r)
$r = A (New-CcFixEntry -KeyId url_mismatch)
Check 'KEY-url' 'other URL with the known origin: Url=mismatch, E2 only' (($r.Key.Url -ceq 'mismatch') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -KeyId no_separator)
Check 'KEY-sep' 'key without the " \n" separator: Separator=missing, E2 only' (($r.Key.Separator -ceq 'missing') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -KeyId nik_extra)
Check 'KEY-extra' 'key with an additional component (network isolation key form): ExtraComponent, Origin=mismatch, E2 only' ($r.Key.ExtraComponent -and ($r.Key.Origin -ceq 'mismatch') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -KeyId no_prefix)
Check 'KEY-prefix' 'key without the "_key" prefix: Prefix=missing, E2 only' (($r.Key.Prefix -ceq 'missing') -and (E2Only $r)) (Brief $r)
$r = A (New-CcFixEntry -O @{ KeyBytes = [byte[]](0x61, 0x62, 0xff); KeyHash = (Get-CcFixU32 'c25f0954') })
Check 'KEY-utf8' 'key bytes that are not UTF-8 (hash consistent): Decoded=invalid_utf8, E2 only' (($r.Status -ceq 'analysed') -and ($r.Key.Decoded -ceq 'invalid_utf8') -and (E2Only $r)) (Brief $r)
$r = A $valid 'ce2fd3f1007a9fe9_0'
Check 'NAME-swap' 'valid aegis key stored under the images name: NAME_KEY_INCONSISTENT, E2 (name) only' (($r.Reason -ceq 'NAME_KEY_INCONSISTENT') -and (E2Only $r) -and ($r.Name.ExpectedIndex -eq 1)) (Brief $r)
$r = A $valid '0000000000000000_0'
Check 'NAME-unknown' 'valid aegis key under an unknown entry name: no candidate (name is derived from the key)' (($r.Reason -ceq 'NAME_KEY_INCONSISTENT') -and ($null -eq $r.Candidate.Code)) (Brief $r)
$r = A $valid 'dd65fa4d61079e7e_0' @()
Check 'NAME-noexpected' 'no expected keys: no candidate, structure still analysed' (($r.Status -ceq 'analysed') -and ($null -eq $r.Candidate.Code) -and ($r.Key.Url -ceq 'mismatch')) (Brief $r)

# ---------------------------------------------------------------- 5. T41: known names on forged / random content
$rng = New-Object Random 41
$rb = New-Object byte[] 300; $rng.NextBytes($rb)
$allE2 = $true
foreach ($v in @('aegis', 'images', 'feedlist', 'vue')) { $r = A $rb $script:CcFixRef[$v].Name; if (-not (E2Only $r)) { $allE2 = $false } }
Check 'T41a' 'random bytes under each of the 4 known names: E2 (CODE_CACHE_KNOWN_NAME) only, never E3' $allE2
$emb = New-Object byte[] 400; $rng.NextBytes($emb)
$kb = [Text.Encoding]::UTF8.GetBytes($script:CcFixKeys.aegis); [Array]::Copy($kb, 0, $emb, 100, $kb.Length)
$r = A $emb
Check 'T41b' 'exact Loader key embedded at an arbitrary offset in random bytes: no E3 (string match alone is not a key)' (E2Only $r) (Brief $r)
$r = A (New-CcFixEntry -O @{ KeyBytes = $kb; KeyHash = 0 })
Check 'T41c' 'magic + version + key correct but key_hash forged as 0: no E3' (E2Only $r) (Brief $r)
# Single-byte mutation sweep: every flip outside the stream data must remove the E3 candidate.
$layoutKeyEnd = 24 + $kb.Length
$s0Start = $layoutKeyEnd + 24
$s0End = $s0Start + 16
$bad = @()
for ($p = 0; $p -lt $valid.Length; $p++) {
    if (($p -ge $s0Start) -and ($p -lt $s0End)) { continue }      # stream 0 payload: not integrity protected without CRC
    if ((($p -ge 20) -and ($p -lt 24)) -or (($p -ge ($layoutKeyEnd + 20)) -and ($p -lt ($layoutKeyEnd + 24))) -or ($p -ge ($valid.Length - 4))) { continue }   # padding fields
    if ((($p -ge ($layoutKeyEnd + 12)) -and ($p -lt ($layoutKeyEnd + 16))) -or (($p -ge ($valid.Length - 12)) -and ($p -lt ($valid.Length - 8)))) { continue }   # data_crc32 (not checked)
    $r = A (FlipAt $valid $p ([byte]($valid[$p] -bxor 0x20)))
    if (IsE3 $r) { $bad += $p }
}
Check 'T41d' ('every single-byte flip in header/key/EOF/key-SHA-256 removes the E3 candidate (' + $valid.Length + ' bytes swept)') ($bad.Count -eq 0) ('E3 at offsets ' + ($bad -join ','))
$exc = 0; $e3 = 0
for ($n = 0; $n -lt 300; $n++) {
    $len = $rng.Next(0, 260); $b = New-Object byte[] $len; $rng.NextBytes($b)
    if (($len -ge 24) -and (($n % 2) -eq 0)) { [Array]::Copy($valid, 0, $b, 0, 24) }   # valid header prefix, random rest
    try { $r = A $b; if (IsE3 $r) { $e3++ } } catch { $exc++ }
}
Check 'T41e' '300 random / header-prefixed random inputs: no exception, no E3' (($exc -eq 0) -and ($e3 -eq 0)) ('exceptions=' + $exc + ' e3=' + $e3)
Pending 'T41f' 'a fully forged but structurally valid entry (correct hash, EOFs, SHA-256) is indistinguishable here: E3 stays "probable" and held until real-format verification (design A03)'

# ---------------------------------------------------------------- 6. caller errors, purity, privacy
$threw = ''
try { [void](A $valid 'dd65fa4d61079e7e_0' @(@{ Url = 'x'; Origin = 'y'; Name = 'not-a-name' })) } catch { $threw = [string]$_.Exception.Message }
Check 'API01' 'invalid expected key (name not an entry name) throws B4_EXPECTED_KEYS_INVALID' ($threw -ceq 'B4_EXPECTED_KEYS_INVALID') $threw
$threw = ''
try { [void](A $valid 'dd65fa4d61079e7e_0' @(@{ Url = ('a' + " `n" + 'b'); Origin = 'y'; Name = 'dd65fa4d61079e7e_0' })) } catch { $threw = [string]$_.Exception.Message }
Check 'API02' 'expected URL containing the key separator throws B4_EXPECTED_KEYS_INVALID' ($threw -ceq 'B4_EXPECTED_KEYS_INVALID') $threw
$copy = [byte[]]$valid.Clone(); [void](A $copy)
$same = $true; for ($p = 0; $p -lt $valid.Length; $p++) { if ($copy[$p] -ne $valid[$p]) { $same = $false; break } }
Check 'PURE01' 'input bytes are not modified by the analysis' $same
$r1 = A $valid; $r2 = A $valid
Check 'PURE02' 'same input -> identical result (deterministic)' (($r1 | ConvertTo-Json -Depth 6 -Compress) -ceq ($r2 | ConvertTo-Json -Depth 6 -Compress))
$leak = @()
$samples = @((A $valid), (A (New-CcFixEntry -KeyId origin_mismatch)), (A (New-CcFixEntry -KeyId nik_extra)), (A $emb), (A $valid 'index'), (A (New-CcFixEntry -O @{ Version = 6 })))
foreach ($s in $samples) {
    $j = $s | ConvertTo-Json -Depth 6 -Compress
    foreach ($w in @('insightjs', 'playerinfinite', 'http', 'example', 'site.', '_key', 'aegis', 'dd65fa4d', 'index', 'l.js')) { if ($j.IndexOf($w, [StringComparison]::Ordinal) -ge 0) { $leak += $w } }
}
Check 'PRIV01' 'results contain no URL, origin, key, file name or content (JSON scan of 6 result kinds)' ($leak.Count -eq 0) (($leak | Sort-Object -Unique) -join ',')
$allowed = @('Schema', 'Status', 'Reason', 'HeaderLayout', 'Structure', 'Name', 'Key', 'Candidate', 'CoverageHint')
Check 'PRIV02' 'result top-level keys are the fixed allowlist' ((@($r1.Keys) -join ',') -ceq ($allowed -join ','))

# ---------------------------------------------------------------- 7. SAFE01 equivalent + file conventions
$forbidden = @('Invoke-WebRequest', 'Invoke-RestMethod', 'Resolve-DnsName', 'Test-Connection', 'Start-Process', 'Invoke-Expression', 'Invoke-Command', 'New-Item', 'Remove-Item', 'Set-Content',
    'Add-Content', 'Out-File', 'Copy-Item', 'Move-Item', 'Rename-Item', 'Set-ItemProperty', 'New-ItemProperty', 'Net.WebClient', 'Net.Http', 'Net.Sockets', 'Microsoft.Win32', 'RegistryKey', 'HKEY_', 'HKLM:', 'HKCU:', 'Get-ItemProperty',
    'File]::Write', 'File]::Append', 'File]::Delete', 'File]::Move', 'File]::Copy', 'File]::Create', 'File]::Set', 'Directory]::Delete', 'Directory]::Move', 'Directory]::Create',
    'FileMode]::Create', 'FileMode]::Append', 'FileMode]::OpenOrCreate', 'FileMode]::Truncate', 'FileAccess]::Write', 'FileAccess]::ReadWrite', 'Diagnostics.Process', 'Process]::Start',
    'GetEnvironmentVariable', '$env:', 'Start-Job', 'Add-Type',
    # B4 module is pure: it must not open files or load other modules either
    'FileStream', 'File]::Open', 'File]::Read', 'Get-Content', 'Get-ChildItem', 'Import-Module', 'Directory]::', 'IO.Path')
$tokens = $null; $errs = $null
$modPath = [IO.Path]::Combine($srcDir, 'CodeCache.psm1')
[void][Management.Automation.Language.Parser]::ParseFile($modPath, [ref]$tokens, [ref]$errs)
$code = (@($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ')
$hits = @(); foreach ($f in $forbidden) { if ($code.IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits += $f } }
if (@($errs).Count -gt 0) { $hits += 'PARSE_ERROR' }
Check 'SAFE01-B4' 'CodeCache.psm1 (comments excluded) has no write/delete/network/process/registry/environment/file-open/module-load API' ($hits.Count -eq 0) ($hits -join ',')
$bad = @()
foreach ($f in @($modPath, [IO.Path]::Combine($here, 'CodeCacheFixture.ps1'), [IO.Path]::Combine($here, 'Test-CodeCache.ps1'))) {
    $b = [IO.File]::ReadAllBytes($f)
    if (-not (($b.Length -ge 3) -and ($b[0] -eq 0xEF) -and ($b[1] -eq 0xBB) -and ($b[2] -eq 0xBF))) { $bad += ((Split-Path -Leaf $f) + ':no_bom') }
    if ([Array]::IndexOf($b, [byte]13) -ge 0) { $bad += ((Split-Path -Leaf $f) + ':crlf') }
}
Check 'CONV01' 'B4 files are UTF-8 with BOM and LF line endings' ($bad.Count -eq 0) ($bad -join ',')
$strict = ((Get-Content -LiteralPath $modPath -Raw) -cmatch '(?m)^Set-StrictMode -Version 2\.0')
Check 'CONV02' 'module uses Set-StrictMode -Version 2.0' $strict

# ---------------------------------------------------------------- 8. helper names must not resolve to built-in aliases/commands
$helpers = @('Check', 'Pending', 'A', 'Brief', 'NoE3', 'E2Only', 'IsE3', 'FlipAt', 'ConvertFrom-CcFixHex', 'Get-CcFixU32', 'Add-CcFixBytes', 'Add-CcFixU32', 'Get-CcFixExpectedKeys', 'New-CcFixEntry')
$clash = @($helpers | Where-Object { (@(Get-Alias -Name $_ -ErrorAction SilentlyContinue).Count -gt 0) -or (@(Get-Command -Name $_ -CommandType Cmdlet, Application -ErrorAction SilentlyContinue).Count -gt 0) })
Check 'NAME01' 'test/fixture helper names do not collide with PowerShell aliases, cmdlets or programs' ($clash.Count -eq 0) ($clash -join ',')

Write-Output ('RESULT PASS={0} FAIL={1} PENDING={2} SKIP=0 PS={3}' -f $script:Pass, $script:Fail, $script:Pending, $PSVersionTable.PSVersion)
if ($script:Fail -gt 0) { exit 1 }
exit 0
