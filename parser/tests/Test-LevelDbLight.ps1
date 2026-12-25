#Requires -Version 5.1
<#
  Independent tests for parser/src/LevelDbLight.psm1 (B6, T11/T12/T56/T62). Synthetic in-memory data only
  (LevelDbFixture.ps1); no evidence is read and nothing is written. Not registered in CI (integrator E decides).

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-LevelDbLight.ps1
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$srcDir = [IO.Path]::Combine((Split-Path -Parent $here), 'src')
Import-Module ([IO.Path]::Combine($srcDir, 'LevelDbLight.psm1')) -Force -DisableNameChecking
. ([IO.Path]::Combine($here, 'LevelDbFixture.ps1'))

$script:Pass = 0; $script:Fail = 0; $script:Pending = 0
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '')
    if ($Cond) { $script:Pass++; Write-Output ('PASS    ' + $Id + ' ' + $Name) } else { $script:Fail++; Write-Output ('FAIL    ' + $Id + ' ' + $Name + ' | ' + $Detail) } }
function Pending { param([string]$Id, [string]$Name) $script:Pending++; Write-Output ('PENDING ' + $Id + ' ' + $Name) }

$O = @($script:LdbFixOrigin)
function L { param([byte[]]$B, [string]$Kind = 'log', $Origins = $O, [hashtable]$Limits)
    if ($null -eq $Limits) { return (Get-NikkeLevelDbAnalysis -Bytes $B -FileKind $Kind -ExpectedOrigins $Origins) }
    return (Get-NikkeLevelDbAnalysis -Bytes $B -FileKind $Kind -ExpectedOrigins $Origins -Limits $Limits) }
function LogOf { param([object[]]$Batches, [int]$BadCrcPhys = -1)
    # @(<one byte[]>) is flattened by PowerShell into single bytes: wrap it back into one record
    if (($Batches.Count -gt 0) -and ($Batches[0] -is [byte])) { $Batches = @(, ([byte[]]$Batches)) }
    return (New-LdbFixLog -Records $Batches -BadCrcPhys $BadCrcPhys) }
function Brief { param($R) return ('{0} cov={1}/{2} raw={3}/{4} key={5} puts={6}/{7} w={8}' -f $R.Status, $R.CoverageHint.Status, $R.CoverageHint.Reason, $R.Raw.AsciiFull, $R.Raw.Utf16Full, $R.Candidate.KeyValid, $R.State.PutsOriginVerified, $R.State.PutsOriginUnverified, (($R.Wal.GetEnumerator() | Where-Object { ($_.Value -is [int]) -and ($_.Value -ne 0) } | ForEach-Object { $_.Key + '=' + $_.Value }) -join ',')) }
function IsE3 { param($R) return (($R.Candidate.KeyValid -ceq 'e3_candidate') -and ($R.Candidate.KeyValidCode -ceq 'K2F_AGENT_STATE_KEY_VALID') -and ($R.Candidate.KeyValidMaxGrade -ceq 'E3') -and ($R.Candidate.E3Integration -ceq 'held_real_format_unverified') -and ($R.Candidate.Proposition -ceq 'agent_stage_reached') -and (-not $R.State.CurrentStateAsserted)) }
function NoE3 { param($R) return (($R.Candidate.KeyValid -cne 'e3_candidate') -and ($R.Candidate.KeyValidMaxGrade -cne 'E3')) }
function RawE2 { param($R) return ($R.Candidate.RawString -and ($R.Candidate.RawStringCode -ceq 'K2F_AGENT_STATE_RAW_STRING') -and ($R.Candidate.RawStringMaxGrade -ceq 'E2')) }

$kL = New-LdbFixLsKey
$kU = New-LdbFixLsKey -Encoding utf16le
$vL = New-LdbFixValue
$vU = New-LdbFixValue -Encoding utf16le
$other = New-LdbFixLsKey -Name 'theme'

# ---------------------------------------------------------------- 0. reference values
$v32z = New-Object byte[] 32; $v32f = New-Object byte[] 32; for ($i = 0; $i -lt 32; $i++) { $v32f[$i] = 0xFF }
$vinc = New-Object byte[] 32; for ($i = 0; $i -lt 32; $i++) { $vinc[$i] = [byte]$i }
$vdec = New-Object byte[] 32; for ($i = 0; $i -lt 32; $i++) { $vdec[$i] = [byte](31 - $i) }
$exp = @('8a9136aa', '62a8ab43', '46dd794e', '113fdb5c')
$gotM = @($v32z, $v32f, $vinc, $vdec | ForEach-Object { '{0:x8}' -f (Get-NikkeCrc32c -Bytes $_) })
$gotF = @($v32z, $v32f, $vinc, $vdec | ForEach-Object { '{0:x8}' -f (Get-LdbFixCrc32c $_) })
Check 'LD-REF01' 'module CRC-32C equals the RFC 3720 B.4 vectors quoted in leveldb crc32c_test.cc' (($gotM -join ',') -ceq ($exp -join ',')) ($gotM -join ',')
Check 'LD-REF02' 'fixture CRC-32C (independent bit-wise) equals the same vectors' (($gotF -join ',') -ceq ($exp -join ',')) ($gotF -join ',')
$m = '{0:x8}' -f (Get-NikkeCrc32cMask (Get-NikkeCrc32c -Bytes ([byte[]](0x61, 0x62, 0x63)) -LeadByte 1))
Check 'LD-REF03' 'masked record CRC (type FULL + "abc") equals the Python reference 0x9de870f2' ($m -ceq '9de870f2') $m

# ---------------------------------------------------------------- 1. T11 / T56: valid keys
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $vL))))).Bytes
Check 'T11' '.log FULL record, valid WriteBatch, Latin-1 key with the expected origin: E3 candidate (held), agent_stage_reached, current value not asserted' ((IsE3 $r) -and ($r.State.KeyLatin1 -eq 1) -and ($r.State.PutsOriginVerified -eq 1) -and ($r.CoverageHint.Status -ceq 'complete') -and (RawE2 $r) -and ($r.Raw.Latin1Marked -eq 1)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kU $vU))))).Bytes
Check 'T56-utf16' 'UTF-16LE key (origin + 0x00 + 0x00 marker) in a separate fixture: E3 candidate, KeyUtf16le=1, raw UTF-16 match counted' ((IsE3 $r) -and ($r.State.KeyUtf16le -eq 1) -and ($r.State.KeyLatin1 -eq 0) -and ($r.Raw.Utf16Full -eq 1) -and ($r.Raw.Utf16Marked -eq 1) -and ($r.Raw.AsciiFull -eq 0)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $other $vL), (OpPut $kL $vL), (OpDel $other))))).Bytes
Check 'T11-multi' 'state key among other keys in one batch: E3 candidate, Puts=2, Deletes=1' ((IsE3 $r) -and ($r.Wal.Puts -eq 2) -and ($r.Wal.Deletes -eq 1)) (Brief $r)
$big = New-LdbFixValue -Text ('x' * 70000)
$lg = LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $big))))
$r = L $lg.Bytes
Check 'T11-frag' 'record larger than a block (FIRST/MIDDLE/LAST across 3 blocks) is reassembled: E3 candidate' ((IsE3 $r) -and ($r.Wal.First -eq 1) -and ($r.Wal.Middle -eq 1) -and ($r.Wal.Last -eq 1) -and ($r.CoverageHint.Status -ceq 'complete')) (Brief $r)
# exactly 7 bytes left in a block -> zero-length FIRST record (log_format.md aside)
# first physical record = 7 + batch; leave exactly 7 bytes: batch = 32754 = 12 + tag 1 + varint 1 + key + varint 3 + marker 1 + n
$n7 = (32768 - 7 - 7) - (12 + 1 + 1 + $other.Length + 3 + 1)
$filler = New-LdbFixBatch -Seq 1 -Ops @((OpPut $other (New-LdbFixValue -Text ('y' * $n7))))
$lg7 = LogOf @($filler, (New-LdbFixBatch -Seq 50 -Ops @((OpPut $kL $vL))))
$r = L $lg7.Bytes
Check 'T11-first0' 'writer edge case: exactly 7 bytes left -> zero-length FIRST then LAST; parsed without loss, E3 candidate' ((IsE3 $r) -and ($r.Wal.LogicalRecords -eq 2) -and ($r.CoverageHint.Status -ceq 'complete') -and ($lg7.Phys[1].Type -eq 2) -and ($lg7.Phys[1].Length -eq 0) -and ($r.Wal.First -eq 1) -and ($r.Wal.Last -eq 1)) (('phys types ' + (@($lg7.Phys | ForEach-Object { '' + $_.Type + ':' + $_.Length }) -join ' ')) + ' ' + (Brief $r))
# first record leaves exactly 3 bytes in block 0 -> zero trailer, the next record starts in block 1
$n3 = (32768 - 3 - 7) - (12 + 1 + 1 + $other.Length + 3 + 1)
$tr = LogOf @((New-LdbFixBatch -Seq 1 -Ops @((OpPut $other (New-LdbFixValue -Text ('z' * $n3))))), (New-LdbFixBatch -Seq 9 -Ops @((OpPut $kL $vL))))
$r = L $tr.Bytes
Check 'T11-trailer' 'block trailer (< 7 bytes, zero filled) skipped: E3 candidate, no TrailerNonZero' ((IsE3 $r) -and ($r.Wal.TrailerNonZero -eq 0) -and ($r.Wal.LogicalRecords -eq 2) -and ($tr.Phys[1].Offset -eq 32768) -and ($r.CoverageHint.Status -ceq 'complete')) (Brief $r)

# ---------------------------------------------------------------- 2. raw string only / fragments (B6-1)
$rnd = New-Object byte[] 500; (New-Object Random 11).NextBytes($rnd)
$a = [Text.Encoding]::ASCII.GetBytes('k2f.agent.state'); [Array]::Copy($a, 0, $rnd, 200, $a.Length)
$r = L $rnd
Check 'T56-raw' '.log with the bare string in unstructured bytes: RawString E2 only, no key structure, coverage partial' ((RawE2 $r) -and (NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'none') -and ($r.CoverageHint.Status -ceq 'partial')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $other (New-LdbFixValue -Text 'note k2f.agent cache')))))).Bytes
Check 'T56-frag' 'fragment "k2f.agent" inside another value: fragment counted, no RawString, no key candidate' ((-not $r.Candidate.RawString) -and ($r.Raw.AsciiFragment -eq 1) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $other (New-LdbFixValue -Text 'k2f.agent.state')))))).Bytes
Check 'T56-invalue' 'full string only inside another key''s value: RawString E2, no key candidate' ((RawE2 $r) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Name 'k2f.agent.state.bak') $vL))))).Bytes
Check 'T56-longer' 'key name longer than k2f.agent.state (prefix match only): not the state key' ((NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Name 'K2F.agent.state') $vL))))).Bytes
Check 'T56-case' 'different case (K2F.agent.state): not the state key, no raw full match' ((NoE3 $r) -and (-not $r.Candidate.RawString)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut ([Text.Encoding]::ASCII.GetBytes('k2f.agent.state')) $vL))))).Bytes
Check 'T56-bare' 'bare LevelDB key without "_" + origin + separator: RawString E2 only' ((RawE2 $r) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Marker 2) $vL))))).Bytes
Check 'T56-marker' 'unknown encoding marker 0x02: KeyMarkerInvalid, no key candidate' ((NoE3 $r) -and ($r.State.KeyMarkerInvalid -eq 1) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Encoding utf16le -Marker 2) $vL))))).Bytes
Check 'T56-marker16' 'unknown marker 0x02 in front of even-length UTF-16LE name bytes: KeyMarkerInvalid, not the state key' ((NoE3 $r) -and ($r.State.KeyMarkerInvalid -eq 1) -and ($r.State.KeyUtf16le -eq 0) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Encoding utf16le -Marker 1) $vL))))).Bytes
Check 'T56-mixed' 'UTF-16LE bytes under the Latin-1 marker: not the state key' ((NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)

# ---------------------------------------------------------------- 3. T62: origin
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Origin 'https://unknown.example') $vL))))).Bytes
Check 'T62-unknown' 'unknown origin, structurally valid key: origin_unverified, max E2, partial/origin_unverified, never E3' ((NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'origin_unverified') -and ($r.Candidate.KeyValidMaxGrade -ceq 'E2') -and ($r.Candidate.KeyValidCoverage.Status -ceq 'partial') -and ($r.Candidate.KeyValidCoverage.Reason -ceq 'origin_unverified')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $vL))))).Bytes 'log' @()
Check 'T62-none' 'expected origin of the launcher not supplied (Y-03 unverified): origin_unverified, never E3' ((NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'origin_unverified')) (Brief $r)
foreach ($wo in @('https://launcher.example/', 'http://launcher.example', 'https://Launcher.example', 'https://launcher.example.evil')) {
    $r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Origin $wo) $vL))))).Bytes
    Check ('T62-near-' + $wo) 'near-miss origin (slash / scheme / case / suffix): exact match required, origin_unverified' ((NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'origin_unverified')) (Brief $r)
}
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Origin 'https://launcher.example^0https://top.example') $vL))))).Bytes
Check 'T62-partition' 'partitioned storage key form (^0 top-level site): not equal to the expected origin -> origin_unverified' ((NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'origin_unverified')) (Brief $r)
$badOrigin = Join-LdbFix @([byte[]](0x5F), [Text.Encoding]::ASCII.GetBytes('https://a b'), [byte[]](0, 1), [Text.Encoding]::ASCII.GetBytes('k2f.agent.state'))
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $badOrigin $vL))))).Bytes
Check 'T62-malformed' 'origin with a space (not a serialized origin): KeyOriginInvalid, no key candidate, raw E2' ((NoE3 $r) -and ($r.State.KeyOriginInvalid -eq 1) -and ($r.Candidate.KeyValid -ceq 'none') -and (RawE2 $r)) (Brief $r)

# ---------------------------------------------------------------- 4. T12: delete / order
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpDel $kL))))).Bytes
Check 'T12-del' 'delete record only: no E3 candidate (a tombstone is not a stored state), raw E2 from the key bytes' ((NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'none') -and ($r.State.DeletesOriginVerified -eq 1) -and (RawE2 $r)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Seq 10 -Ops @((OpPut $kL $vL))), (New-LdbFixBatch -Seq 20 -Ops @((OpDel $kL))))).Bytes
Check 'T12-putdel' 'write then delete (later sequence): E3 candidate for the PAST write, DeletedAfterWrite, current value not asserted' ((IsE3 $r) -and $r.State.DeletedAfterWrite -and (-not $r.State.WrittenAfterDelete)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Seq 30 -Ops @((OpDel $kL))), (New-LdbFixBatch -Seq 5 -Ops @((OpPut $kL $vL))))).Bytes
Check 'T12-seq' 'order is by sequence number, not file position (delete seq 30 after put seq 5): DeletedAfterWrite' ($r.State.DeletedAfterWrite -and (-not $r.State.WrittenAfterDelete)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Seq 10 -Ops @((OpDel $kL))), (New-LdbFixBatch -Seq 20 -Ops @((OpPut $kL $vL))))).Bytes
Check 'T12-delput' 'delete then write: WrittenAfterDelete, E3 candidate' ((IsE3 $r) -and $r.State.WrittenAfterDelete -and (-not $r.State.DeletedAfterWrite)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Seq 10 -Ops @((OpPut $kL $vL), (OpDel $kL))))).Bytes
Check 'T12-samebatch' 'put and delete in one batch: sequence = batch seq + index -> DeletedAfterWrite' ($r.State.DeletedAfterWrite) (Brief $r)
$tbl = New-LdbFixTable -Body (Join-LdbFix @((New-Object byte[] 64), $kL, (New-Object byte[] 64)))
$r = L $tbl 'ldb'
Check 'T12-ldb' '.ldb with the key bytes in an uncompressed area: RawString E2 only (never E3 from tables), partial/compressed_unparsed' ((RawE2 $r) -and (NoE3 $r) -and ($r.Candidate.KeyValid -ceq 'none') -and ($r.Status -ceq 'raw_only') -and ($r.CoverageHint.Reason -ceq 'compressed_unparsed') -and ($r.Table.FooterMagic -ceq 'valid')) (Brief $r)
$r = L (New-LdbFixTable -Body (New-Object byte[] 200)) 'sst'
Check 'T12-noneg' '.sst with no hit: no candidate but coverage stays partial/compressed_unparsed (not a negative)' ((-not $r.Candidate.RawString) -and ($r.CoverageHint.Status -ceq 'partial') -and ($r.CoverageHint.Reason -ceq 'compressed_unparsed')) (Brief $r)
$r = L (New-LdbFixTable -Body (New-Object byte[] 200) -NoMagic) 'ldb'
Check 'T12-magic' 'table without the footer magic: FooterMagic=invalid, still raw_only/partial' (($r.Table.FooterMagic -ceq 'invalid') -and ($r.CoverageHint.Status -ceq 'partial')) (Brief $r)
$r = L (Join-LdbFix @((New-Object byte[] 20), [Text.Encoding]::Unicode.GetBytes('k2f.agent.state'), (New-Object byte[] 60))) 'ldb'
Check 'T12-utf16' 'UTF-16LE string in a table: RawString E2, Utf16Full counted separately from ASCII' ((RawE2 $r) -and ($r.Raw.Utf16Full -eq 1) -and ($r.Raw.AsciiFull -eq 0)) (Brief $r)
Pending 'T12-snappy' 'Snappy-compressed table blocks and deleted table entries are not decoded (Deferred, design A06): never treated as negative'

# ---------------------------------------------------------------- 5. WAL damage
$one = LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $vL))))
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $vL)))) -BadCrcPhys 0).Bytes
Check 'WAL-crc' 'CRC mismatch on the record holding the put: no E3, CrcMismatch=1, partial/format_unparsed (raw E2 remains)' ((NoE3 $r) -and ($r.Wal.CrcMismatch -eq 1) -and ($r.CoverageHint.Reason -ceq 'format_unparsed') -and (RawE2 $r)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Seq 1 -Ops @((OpPut $other $vL))), (New-LdbFixBatch -Seq 2 -Ops @((OpPut $kL $vL)))) -BadCrcPhys 0).Bytes
Check 'WAL-crc-other' 'CRC mismatch on another record only: the intact state record still gives the E3 candidate, coverage partial' ((IsE3 $r) -and ($r.Wal.CrcMismatch -eq 1) -and ($r.CoverageHint.Status -ceq 'partial')) (Brief $r)
$cut = New-Object byte[] ($lg.Bytes.Length - 32768); [Array]::Copy($lg.Bytes, 0, $cut, 0, 32768); [Array]::Copy($lg.Bytes, 65536, $cut, 32768, $lg.Bytes.Length - 65536)
$r = L $cut
Check 'WAL-gap' 'middle block of a fragmented record missing (FIRST joined to LAST): rejected by the WriteBatch check, no E3, partial' ((NoE3 $r) -and (($r.Wal.DroppedFragments + $r.Wal.OrphanFragments + $r.Wal.BatchesMalformed) -ge 1) -and ($r.CoverageHint.Status -ceq 'partial')) (Brief $r)
$tail = New-Object byte[] 32768; [Array]::Copy($lg.Bytes, 32768, $tail, 0, 32768)
$r = L $tail
Check 'WAL-orphan' 'MIDDLE fragment without its FIRST: OrphanFragments, no E3' ((NoE3 $r) -and ($r.Wal.OrphanFragments -ge 1)) (Brief $r)
$r = L ([byte[]]$one.Bytes[0..($one.Bytes.Length - 6)])
Check 'WAL-tail' 'file cut inside the last record: IncompleteTail, no E3, partial' ((NoE3 $r) -and ($r.Wal.IncompleteTail -eq 1) -and ($r.CoverageHint.Status -ceq 'partial')) (Brief $r)
$r = L ([byte[]]$lg.Bytes[0..40000])
Check 'WAL-tailfrag' 'file ends after FIRST + part of MIDDLE: IncompleteTail, no E3' ((NoE3 $r) -and ($r.Wal.IncompleteTail -ge 1)) (Brief $r)
$t5 = [byte[]]$one.Bytes.Clone(); $t5[6] = 5
$r = L $t5
Check 'WAL-type' 'unknown record type 5: not parsed (CRC covers the type too), no E3' ((NoE3 $r) -and (($r.Wal.CrcMismatch + $r.Wal.UnknownType) -ge 1)) (Brief $r)
$zero = Join-LdbFix @($one.Bytes, (New-Object byte[] 100))
$r = L $zero
Check 'WAL-zero' 'preallocated zero area after the records (kZeroType): skipped, E3 candidate kept, no damage counted' ((IsE3 $r) -and ($r.Wal.ZeroType -eq 1) -and ($r.CoverageHint.Status -ceq 'complete')) (Brief $r)
$tnz = [byte[]]$tr.Bytes.Clone(); $tnz[32767] = 9
$r = L $tnz
Check 'WAL-trailer' 'non-zero byte in a block trailer: TrailerNonZero, partial (records still parsed)' (($r.Wal.TrailerNonZero -eq 1) -and ($r.CoverageHint.Status -ceq 'partial') -and (IsE3 $r)) (Brief $r)

# ---------------------------------------------------------------- 6. WriteBatch damage
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $vL)) -CountOverride 2))).Bytes
Check 'WB-count' 'WriteBatch count does not match the records: malformed batch ignored, no E3' ((NoE3 $r) -and ($r.Wal.BatchesMalformed -eq 1) -and ($r.State.PutsOriginVerified -eq 0)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $vL), @{ Type = 'raw'; Raw = [byte[]](0x07, 0x01, 0x41) }) -CountOverride 2))).Bytes
Check 'WB-tag' 'unknown WriteBatch tag 0x07: whole batch ignored (no partial trust), no E3' ((NoE3 $r) -and ($r.Wal.BatchesMalformed -eq 1)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $vL), @{ Type = 'raw'; Raw = [byte[]](0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01) }) -CountOverride 2))).Bytes
Check 'WB-varint' 'varint32 longer than 5 bytes: malformed, no E3' ((NoE3 $r) -and ($r.Wal.BatchesMalformed -eq 1)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $vL), @{ Type = 'raw'; Raw = [byte[]](0x01, 0x7F, 0x41) }) -CountOverride 2))).Bytes
Check 'WB-overrun' 'key length beyond the batch end: malformed, no E3' ((NoE3 $r) -and ($r.Wal.BatchesMalformed -eq 1)) (Brief $r)
$r = L (LogOf @([byte[]](1, 2, 3, 4, 5))).Bytes
Check 'WB-short' 'logical record shorter than the 12-byte batch header: malformed' (($r.Wal.BatchesMalformed -eq 1) -and ($r.CoverageHint.Status -ceq 'partial')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL ([byte[]](0x41, 0x42))))))).Bytes
Check 'WB-value' 'value without an encoding marker: PutValueEncodingInvalid, no E3' ((NoE3 $r) -and ($r.State.PutValueEncodingInvalid -eq 1)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL ([byte[]](0x00, 0x41, 0x00, 0x42))))))).Bytes
Check 'WB-value16' 'UTF-16 value with an odd payload length: PutValueEncodingInvalid, no E3' ((NoE3 $r) -and ($r.State.PutValueEncodingInvalid -eq 1)) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL (New-Object byte[] 0)))))).Bytes
Check 'WB-empty' 'empty value bytes (no marker): PutValueEncodingInvalid, no E3' ((NoE3 $r) -and ($r.State.PutValueEncodingInvalid -eq 1)) (Brief $r)

# ---------------------------------------------------------------- 7. sweep, fuzz, limits
$base = $one.Bytes
$bad = @()
for ($p = 0; $p -lt $base.Length; $p++) {
    $c = [byte[]]$base.Clone(); $c[$p] = $c[$p] -bxor 0x10
    if (IsE3 (L $c)) { $bad += $p }
}
Check 'SWEEP' ('every single-byte flip of a one-record log removes the E3 candidate (' + $base.Length + ' bytes, CRC covers type + payload)') ($bad.Count -eq 0) ('E3 at ' + ($bad -join ','))
$rng = New-Object Random 62; $exc = 0; $e3 = 0
for ($n = 0; $n -lt 300; $n++) {
    $len = $rng.Next(0, 400); $b = New-Object byte[] $len; $rng.NextBytes($b)
    if (($n % 3) -eq 0 -and $len -gt 40) { [Array]::Copy($base, 0, $b, 0, [Math]::Min($base.Length, $len)) ; $b[$rng.Next(0, [Math]::Min($base.Length, $len))] = [byte]$rng.Next(0, 256) }
    foreach ($k in @('log', 'ldb')) { try { $x = L $b $k; if (IsE3 $x) { $e3++ } } catch { $exc++ } }
}
Check 'FUZZ' '300 random / mutated-prefix inputs as log and ldb: no exception, no E3' (($exc -eq 0) -and ($e3 -eq 0)) ('exceptions=' + $exc + ' e3=' + $e3)
$r = L $base -Limits @{ MaxFileBytes = 10 }
Check 'LIM-file' 'file larger than MaxFileBytes: Status=limit, partial/limit_reached, no candidate' (($r.Status -ceq 'limit') -and ($r.CoverageHint.Reason -ceq 'limit_reached') -and (-not $r.Candidate.RawString) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)
$many = Join-LdbFix @((1..20 | ForEach-Object { [Text.Encoding]::ASCII.GetBytes('k2f.agent.state ') }))
$r = L $many 'ldb' -Limits @{ MaxRawHits = 5 }
Check 'LIM-raw' 'raw hit limit: counting stops, LimitReached, partial/limit_reached' ($r.Raw.LimitReached -and ($r.Raw.AsciiFull -eq 5) -and ($r.CoverageHint.Reason -ceq 'limit_reached')) (Brief $r)
$r = L $lg.Bytes -Limits @{ MaxLogicalRecordBytes = 40000 }
Check 'LIM-record' 'logical record above MaxLogicalRecordBytes: not parsed, no E3, partial/limit_reached' ((NoE3 $r) -and $r.Wal.LimitReached -and ($r.CoverageHint.Reason -ceq 'limit_reached')) (Brief $r)
$r = L (LogOf @((New-LdbFixBatch -Seq 1 -Ops @((OpPut $other $vL))), (New-LdbFixBatch -Seq 2 -Ops @((OpPut $kL $vL))))).Bytes -Limits @{ MaxPhysicalRecords = 1 }
Check 'LIM-phys' 'physical record limit: stops before the state record, no E3, partial/limit_reached' ((NoE3 $r) -and $r.Wal.LimitReached -and ($r.CoverageHint.Reason -ceq 'limit_reached')) (Brief $r)

# ---------------------------------------------------------------- 8. API, purity, privacy
$threw = ''; try { [void](L $base 'manifest') } catch { $threw = [string]$_.Exception.Message }
Check 'API01' 'unknown FileKind throws B6_FILEKIND_INVALID' ($threw -ceq 'B6_FILEKIND_INVALID') $threw
$threw = ''; try { [void](L $base 'log' @('https://a b')) } catch { $threw = [string]$_.Exception.Message }
Check 'API02' 'expected origin with a space throws B6_EXPECTED_ORIGINS_INVALID' ($threw -ceq 'B6_EXPECTED_ORIGINS_INVALID') $threw
$r = L (New-Object byte[] 0)
Check 'API03' 'empty .log: no exception, no candidate, complete (nothing to parse)' ((-not $r.Candidate.RawString) -and ($r.Candidate.KeyValid -ceq 'none')) (Brief $r)
$copy = [byte[]]$base.Clone(); [void](L $copy)
$same = $true; for ($p = 0; $p -lt $base.Length; $p++) { if ($copy[$p] -ne $base[$p]) { $same = $false; break } }
Check 'PURE01' 'input bytes are not modified' $same
Check 'PURE02' 'deterministic result' (((L $base) | ConvertTo-Json -Depth 6 -Compress) -ceq ((L $base) | ConvertTo-Json -Depth 6 -Compress))
$leak = @()
$secretVal = New-LdbFixValue -Text 'SECRETVALUE-agent-pass'
$samples = @((L (LogOf @((New-LdbFixBatch -Ops @((OpPut $kL $secretVal))))).Bytes), (L (LogOf @((New-LdbFixBatch -Ops @((OpPut (New-LdbFixLsKey -Origin 'https://unknown.example') $vL))))).Bytes), (L $tbl 'ldb'), (L $rnd))
foreach ($s in $samples) {
    $j = $s | ConvertTo-Json -Depth 6 -Compress
    foreach ($w in @('k2f', 'launcher.example', 'unknown.example', 'http', 'SECRETVALUE', 'agent-pass', 'synthetic', '.state')) { if ($j.IndexOf($w, [StringComparison]::Ordinal) -ge 0) { $leak += $w } }
}
Check 'PRIV01' 'results contain no origin, key, value or string from the input (JSON scan)' ($leak.Count -eq 0) (($leak | Sort-Object -Unique) -join ',')
Check 'PRIV02' 'result top-level keys are the fixed allowlist' ((@($r.Keys) -join ',') -ceq 'Schema,FileKind,Status,Raw,Table,Wal,State,Candidate,CoverageHint')

# ---------------------------------------------------------------- 9. SAFE01 equivalent + conventions
$forbidden = @('Invoke-WebRequest', 'Invoke-RestMethod', 'Resolve-DnsName', 'Test-Connection', 'Start-Process', 'Invoke-Expression', 'Invoke-Command', 'New-Item', 'Remove-Item', 'Set-Content',
    'Add-Content', 'Out-File', 'Copy-Item', 'Move-Item', 'Rename-Item', 'Set-ItemProperty', 'New-ItemProperty', 'Net.WebClient', 'Net.Http', 'Net.Sockets', 'Microsoft.Win32', 'RegistryKey', 'HKEY_', 'HKLM:', 'HKCU:', 'Get-ItemProperty',
    'File]::Write', 'File]::Append', 'File]::Delete', 'File]::Move', 'File]::Copy', 'File]::Create', 'File]::Set', 'Directory]::Delete', 'Directory]::Move', 'Directory]::Create',
    'FileMode]::Create', 'FileMode]::Append', 'FileMode]::OpenOrCreate', 'FileMode]::Truncate', 'FileAccess]::Write', 'FileAccess]::ReadWrite', 'Diagnostics.Process', 'Process]::Start',
    'GetEnvironmentVariable', '$env:', 'Start-Job', 'Add-Type',
    'FileStream', 'File]::Open', 'File]::Read', 'Get-Content', 'Get-ChildItem', 'Import-Module', 'Directory]::', 'IO.Path')
$tokens = $null; $errs = $null
$modPath = [IO.Path]::Combine($srcDir, 'LevelDbLight.psm1')
[void][Management.Automation.Language.Parser]::ParseFile($modPath, [ref]$tokens, [ref]$errs)
$code = (@($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ')
$hits = @(); foreach ($f in $forbidden) { if ($code.IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits += $f } }
if (@($errs).Count -gt 0) { $hits += 'PARSE_ERROR' }
Check 'SAFE01-B6' 'LevelDbLight.psm1 (comments excluded) has no write/delete/network/process/registry/environment/file-open/module-load API' ($hits.Count -eq 0) ($hits -join ',')
$bad = @()
foreach ($f in @($modPath, [IO.Path]::Combine($here, 'LevelDbFixture.ps1'), [IO.Path]::Combine($here, 'Test-LevelDbLight.ps1'))) {
    $b = [IO.File]::ReadAllBytes($f)
    if (-not (($b.Length -ge 3) -and ($b[0] -eq 0xEF) -and ($b[1] -eq 0xBB) -and ($b[2] -eq 0xBF))) { $bad += ((Split-Path -Leaf $f) + ':no_bom') }
    if ([Array]::IndexOf($b, [byte]13) -ge 0) { $bad += ((Split-Path -Leaf $f) + ':crlf') }
}
Check 'CONV01' 'B6 files are UTF-8 with BOM and LF line endings' ($bad.Count -eq 0) ($bad -join ',')
Check 'CONV02' 'module uses Set-StrictMode -Version 2.0' ((Get-Content -LiteralPath $modPath -Raw) -cmatch '(?m)^Set-StrictMode -Version 2\.0')

# ---------------------------------------------------------------- 10. helper names must not resolve to built-in aliases/commands
# (an earlier draft named a fixture helper 'Del', which PowerShell resolves to the alias of Remove-Item)
$helpers = @('Check', 'Pending', 'L', 'LogOf', 'Brief', 'IsE3', 'NoE3', 'RawE2', 'OpPut', 'OpDel', 'Join-LdbFix', 'Get-LdbFixVarint', 'Get-LdbFixCrc32c', 'Get-LdbFixMask', 'New-LdbFixLsKey', 'New-LdbFixValue', 'New-LdbFixBatch', 'New-LdbFixLog', 'New-LdbFixTable')
$clash = @($helpers | Where-Object { (@(Get-Alias -Name $_ -ErrorAction SilentlyContinue).Count -gt 0) -or (@(Get-Command -Name $_ -CommandType Cmdlet, Application -ErrorAction SilentlyContinue).Count -gt 0) })
Check 'NAME01' 'test/fixture helper names do not collide with PowerShell aliases, cmdlets or programs' ($clash.Count -eq 0) ($clash -join ',')

Write-Output ('RESULT PASS={0} FAIL={1} PENDING={2} SKIP=0 PS={3}' -f $script:Pass, $script:Fail, $script:Pending, $PSVersionTable.PSVersion)
if ($script:Fail -gt 0) { exit 1 }
exit 0
