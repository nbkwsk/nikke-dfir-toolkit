#Requires -Version 5.1
<#
  Synthetic LevelDB write-ahead logs / table files for Test-LevelDbLight.ps1 (B6). In-memory byte arrays only;
  nothing is written to disk. Written from the primary sources (google/leveldb log_format.md, log_writer.cc,
  write_batch.cc, crc32c.h; Chromium local_storage_impl.cc, blink cached_storage_area.cc) independently of
  LevelDbLight.psm1: this file has its OWN bit-wise CRC-32C (no lookup table) and does not call the module.
  Origins are synthetic ('*.example'); the real launcher origin is unverified (Y-03) and is not used here.
#>
Set-StrictMode -Version 2.0

$script:LdbFixOrigin = 'https://launcher.example'
$script:LdbFixName = 'k2f.agent.state'
$script:LdbFixM32 = [uint64]4294967295

function Get-LdbFixCrc32c {
    <# bit-wise reflected CRC-32C, polynomial 0x82F63B78 (independent of the module's table implementation) #>
    param([byte[]]$B)
    [uint64]$c = $script:LdbFixM32
    foreach ($x in $B) {
        $c = $c -bxor [uint64]$x
        for ($k = 0; $k -lt 8; $k++) { if (($c -band 1) -eq 1) { $c = ($c -shr 1) -bxor [uint64]2197175160 } else { $c = $c -shr 1 } }
    }
    return [uint32]($c -bxor $script:LdbFixM32)
}
function Get-LdbFixMask { param([uint32]$C) $v = [uint64]$C; return [uint32](((($v -shr 15) -bor (($v -shl 17) -band $script:LdbFixM32)) + [uint64]2726488792) -band $script:LdbFixM32) }

function Join-LdbFix { param([object[]]$Parts) $ms = New-Object IO.MemoryStream; foreach ($p in $Parts) { $b = [byte[]]$p; $ms.Write($b, 0, $b.Length) }; return , $ms.ToArray() }
function Get-LdbFixVarint {
    param([uint32]$V)
    $out = New-Object System.Collections.Generic.List[byte]
    [uint64]$x = $V
    while ($x -ge 128) { $out.Add([byte](($x -band 127) -bor 128)); $x = $x -shr 7 }
    $out.Add([byte]$x)
    return , $out.ToArray()
}

function New-LdbFixLsKey {
    <# '_' + origin + 0x00 + marker + script key (marker 0x01 Latin-1, 0x00 UTF-16LE); -Marker overrides the byte #>
    param([string]$Origin = $script:LdbFixOrigin, [string]$Name = $script:LdbFixName, [ValidateSet('latin1', 'utf16le')] [string]$Encoding = 'latin1', [int]$Marker = -1)
    if ($Encoding -ceq 'latin1') { $m = 1; $nb = [Text.Encoding]::GetEncoding(28591).GetBytes($Name) } else { $m = 0; $nb = [Text.Encoding]::Unicode.GetBytes($Name) }
    if ($Marker -ge 0) { $m = $Marker }
    return , (Join-LdbFix @([byte[]](0x5F), [Text.Encoding]::ASCII.GetBytes($Origin), [byte[]](0x00), [byte[]]($m), $nb))
}
function New-LdbFixValue {
    param([string]$Text = '{"synthetic":1}', [ValidateSet('latin1', 'utf16le')] [string]$Encoding = 'latin1')
    if ($Encoding -ceq 'latin1') { return , (Join-LdbFix @([byte[]](0x01), [Text.Encoding]::GetEncoding(28591).GetBytes($Text))) }
    return , (Join-LdbFix @([byte[]](0x00), [Text.Encoding]::Unicode.GetBytes($Text)))
}

function New-LdbFixBatch {
    <# WriteBatch: seq fixed64 LE, count fixed32 LE, records (0x01 key value | 0x00 key), varint32 lengths. #>
    param([uint64]$Seq = 100, [object[]]$Ops, [int]$CountOverride = -1)
    $parts = @([BitConverter]::GetBytes([uint64]$Seq))
    $cnt = $Ops.Count; if ($CountOverride -ge 0) { $cnt = $CountOverride }
    $parts += , [BitConverter]::GetBytes([uint32]$cnt)
    foreach ($op in $Ops) {
        if ($op.Type -ceq 'raw') { $parts += , [byte[]]$op.Raw; continue }
        $k = [byte[]]$op.Key
        if ($op.Type -ceq 'put') {
            $v = [byte[]]$op.Value
            $parts += , [byte[]](0x01); $parts += , (Get-LdbFixVarint ([uint32]$k.Length)); $parts += , $k; $parts += , (Get-LdbFixVarint ([uint32]$v.Length)); $parts += , $v
        }
        else { $parts += , [byte[]](0x00); $parts += , (Get-LdbFixVarint ([uint32]$k.Length)); $parts += , $k }
    }
    return , (Join-LdbFix $parts)
}
function OpPut { param([byte[]]$K, [byte[]]$V) return @{ Type = 'put'; Key = $K; Value = $V } }
function OpDel { param([byte[]]$K) return @{ Type = 'del'; Key = $K } }

function New-LdbFixLog {
    <#
      Emulates leveldb log::Writer::AddRecord for each logical record (32 KiB blocks, 7-byte header, zero trailer,
      FULL/FIRST/MIDDLE/LAST). Returns @{ Bytes; Phys = list of @{ Offset; Type; Length } }.
      -BadCrcPhys n : store a wrong CRC in physical record n (0-based).
    #>
    param([object[]]$Records, [int]$BadCrcPhys = -1)
    $ms = New-Object IO.MemoryStream
    $phys = New-Object System.Collections.ArrayList
    $blockOffset = 0
    foreach ($rec in $Records) {
        $data = [byte[]]$rec
        $left = $data.Length; $ptr = 0; $begin = $true
        do {
            $leftover = 32768 - $blockOffset
            if ($leftover -lt 7) {
                if ($leftover -gt 0) { $ms.Write((New-Object byte[] $leftover), 0, $leftover) }
                $blockOffset = 0
            }
            $avail = 32768 - $blockOffset - 7
            $frag = [Math]::Min($left, $avail)
            $end = ($left -eq $frag)
            if ($begin -and $end) { $t = 1 } elseif ($begin) { $t = 2 } elseif ($end) { $t = 4 } else { $t = 3 }
            $payload = New-Object byte[] $frag; [Array]::Copy($data, $ptr, $payload, 0, $frag)
            $crc = Get-LdbFixMask (Get-LdbFixCrc32c (Join-LdbFix @([byte[]]($t), $payload)))
            if ($phys.Count -eq $BadCrcPhys) { $crc = [uint32]($crc -bxor 1) }
            [void]$phys.Add(@{ Offset = $ms.Position; Type = $t; Length = $frag })
            $hdr = Join-LdbFix @([BitConverter]::GetBytes([uint32]$crc), [byte[]](($frag -band 0xFF), ($frag -shr 8), $t))
            $ms.Write($hdr, 0, 7); $ms.Write($payload, 0, $frag)
            $blockOffset += 7 + $frag
            $ptr += $frag; $left -= $frag; $begin = $false
        } while ($left -gt 0)
    }
    return @{ Bytes = $ms.ToArray(); Phys = $phys }
}

function New-LdbFixTable {
    <# Minimal synthetic .ldb/.sst image: arbitrary block bytes + 40 zero footer bytes + table magic (LE). #>
    param([byte[]]$Body, [switch]$NoMagic)
    $magic = [byte[]](0x57, 0xfb, 0x80, 0x8b, 0x24, 0x75, 0x47, 0xdb)
    if ($NoMagic) { $magic = New-Object byte[] 8 }
    return , (Join-LdbFix @($Body, (New-Object byte[] 40), $magic))
}
