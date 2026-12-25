#Requires -Version 5.1
<#
  Synthetic Chromium Simple Cache entry files for Test-CodeCache.ps1 (B4). In-memory byte arrays only; nothing is
  written to disk. Layout taken from the primary sources listed in an internal format note (not in the public set), written
  independently of CodeCache.psm1 (this file does NOT call the module).

  Expected key hashes (SuperFastHash) and entry names were computed OUTSIDE PowerShell with a separate Python port of
  base/third_party/superfasthash/superfasthash.c and SHA-1 (hashlib), and are fixed here as constants.
  The keys only imitate the publicly reported Loader URL / origin (design v1.3.1 A03); no real cache content is used.
#>
Set-StrictMode -Version 2.0

$script:CcFixLoader = 'https://insightjs.com/l.js?f='
$script:CcFixOrigin = 'https://playerinfinite.com/'
$script:CcFixKeys = [ordered]@{
    aegis           = '_key' + 'https://insightjs.com/l.js?f=aegis' + " `n" + 'https://playerinfinite.com/'
    images          = '_key' + 'https://insightjs.com/l.js?f=images' + " `n" + 'https://playerinfinite.com/'
    feedlist        = '_key' + 'https://insightjs.com/l.js?f=feedlist' + " `n" + 'https://playerinfinite.com/'
    vue             = '_key' + 'https://insightjs.com/l.js?f=vue' + " `n" + 'https://playerinfinite.com/'
    origin_mismatch = '_key' + 'https://insightjs.com/l.js?f=aegis' + " `n" + 'https://example.invalid/'
    url_mismatch    = '_key' + 'https://insightjs.com/l.js?f=other' + " `n" + 'https://playerinfinite.com/'
    no_separator    = '_key' + 'https://insightjs.com/l.js?f=aegis' + 'https://playerinfinite.com/'
    nik_extra       = '_key' + 'https://insightjs.com/l.js?f=aegis' + " `n" + 'https://playerinfinite.com/' + " `n" + 'https://site.example'
    no_prefix       = 'https://insightjs.com/l.js?f=aegis' + " `n" + 'https://playerinfinite.com/'
}
# Python reference (independent of the module): SuperFastHash(key) and '%016x_0' of SHA-1(key)[0:8] little-endian.
$script:CcFixRef = @{
    aegis           = @{ Hash = '156bb1f1'; Name = 'dd65fa4d61079e7e_0' }
    images          = @{ Hash = '6299db98'; Name = 'ce2fd3f1007a9fe9_0' }
    feedlist        = @{ Hash = '5120817b'; Name = '1416c638b3830103_0' }
    vue             = @{ Hash = '7dde0be9'; Name = 'fd520c7c0f65c2d7_0' }
    origin_mismatch = @{ Hash = 'a03f6b3a'; Name = '83472c4e30e5de7e_0' }
    url_mismatch    = @{ Hash = '171793ec'; Name = 'aefe6c7a4c30e437_0' }
    no_separator    = @{ Hash = '9a7e3ff9'; Name = 'a13191e0e33bedaa_0' }
    nik_extra       = @{ Hash = '543bc2e6'; Name = 'c5ee0517a67c590e_0' }
    no_prefix       = @{ Hash = 'd6720838'; Name = 'e0e7b450d3013af6_0' }
}
# SuperFastHash reference vectors (Python port): hex input -> hex hash. Covers every tail length and the signed-char tail.
$script:CcFixSfhVectors = [ordered]@{
    '61' = '115ea782'; '6162' = '516b8b44'; '616263' = 'd2be198a'; '61626364' = 'dad8b8db'; '6162636465' = '51ed072e'
    'ff' = '00000000'; '6162ff' = 'c25f0954'; '68656c6c6f20776f726c642121' = '6ba3b45d'; '808182' = '134071ed'
}

function ConvertFrom-CcFixHex { param([string]$Hex) $b = New-Object byte[] ($Hex.Length / 2); for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($Hex.Substring(2 * $i, 2), 16) }; return , $b }
function Get-CcFixU32 { param([string]$Hex) return [Convert]::ToUInt32($Hex, 16) }

function Add-CcFixBytes { param($List, [byte[]]$B) foreach ($x in $B) { [void]$List.Add($x) } }
function Add-CcFixU32 { param($List, [uint32]$V) Add-CcFixBytes $List ([BitConverter]::GetBytes($V)) }

function Get-CcFixExpectedKeys {
    <# The four reported Loader keys, with names from the independent Python reference. #>
    $out = @()
    foreach ($v in @('aegis', 'images', 'feedlist', 'vue')) { $out += , @{ Url = ($script:CcFixLoader + $v); Origin = $script:CcFixOrigin; Name = $script:CcFixRef[$v].Name } }
    return , $out
}

function New-CcFixEntry {
    <#
      Builds file 0 of a Simple Cache entry (version 5, 24-byte header):
        header(magic, version, key_length, key_hash, padding) + key + stream1 + EOF1 + stream0 + [SHA-256(key)] + EOF0
      -O overrides: Magic (byte[8]), Version, KeyLength, KeyHash, HeaderPad, Eof1Magic, Eof1Flags, Eof1Size,
        Eof0Magic, Eof0Flags (default 2 = HAS_KEY_SHA256, or 0 with -NoSha), Eof0Size, ShaFlip, HeaderSize20, KeyBytes.
    #>
    param([string]$KeyId = 'aegis', [byte[]]$Stream0, [byte[]]$Stream1, [switch]$NoSha, [hashtable]$O)
    if ($null -eq $O) { $O = @{} }
    if ($null -eq $Stream0) {
        # code cache style inline layout: int64 response time + uint32 size + 4 synthetic bytes
        $Stream0 = [byte[]](0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x06, 0x00, 0x04, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44)
    }
    if ($null -eq $Stream1) { $Stream1 = New-Object byte[] 0 }
    if ($O.ContainsKey('KeyBytes')) { $key = [byte[]]$O.KeyBytes } else { $key = [Text.Encoding]::UTF8.GetBytes($script:CcFixKeys[$KeyId]) }
    $initial = [byte[]](0x30, 0x5c, 0x72, 0xa7, 0x1b, 0x6d, 0xfb, 0xfc)   # 0xfcfb6d1ba7725c30 LE
    $final = [byte[]](0xd8, 0x41, 0x0d, 0x97, 0x45, 0x6f, 0xfa, 0xf4)     # 0xf4fa6f45970d41d8 LE
    $L = New-Object System.Collections.Generic.List[byte]
    if ($O.ContainsKey('Magic')) { Add-CcFixBytes $L ([byte[]]$O.Magic) } else { Add-CcFixBytes $L $initial }
    if ($O.ContainsKey('Version')) { Add-CcFixU32 $L ([uint32]$O.Version) } else { Add-CcFixU32 $L 5 }
    if ($O.ContainsKey('KeyLength')) { Add-CcFixU32 $L ([uint32]$O.KeyLength) } else { Add-CcFixU32 $L ([uint32]$key.Length) }
    if ($O.ContainsKey('KeyHash')) { Add-CcFixU32 $L ([uint32]$O.KeyHash) } else { Add-CcFixU32 $L (Get-CcFixU32 $script:CcFixRef[$KeyId].Hash) }
    if (-not $O.ContainsKey('HeaderSize20')) {
        if ($O.ContainsKey('HeaderPad')) { Add-CcFixU32 $L ([uint32]$O.HeaderPad) } else { Add-CcFixU32 $L 0 }
    }
    Add-CcFixBytes $L $key
    Add-CcFixBytes $L $Stream1
    # EOF for stream 1
    if ($O.ContainsKey('Eof1Magic')) { Add-CcFixBytes $L ([byte[]]$O.Eof1Magic) } else { Add-CcFixBytes $L $final }
    if ($O.ContainsKey('Eof1Flags')) { Add-CcFixU32 $L ([uint32]$O.Eof1Flags) } else { Add-CcFixU32 $L 0 }
    Add-CcFixU32 $L 0                       # data_crc32
    if ($O.ContainsKey('Eof1Size')) { Add-CcFixU32 $L ([uint32]$O.Eof1Size) } else { Add-CcFixU32 $L 0 }
    Add-CcFixU32 $L 0                       # unused_padding
    Add-CcFixBytes $L $Stream0
    if (-not $NoSha) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $d = $sha.ComputeHash($key) } finally { $sha.Dispose() }
        if ($O.ContainsKey('ShaFlip')) { $d[5] = $d[5] -bxor 0x01 }
        Add-CcFixBytes $L $d
    }
    # EOF for stream 0
    $flags0 = 2; if ($NoSha) { $flags0 = 0 }
    if ($O.ContainsKey('Eof0Flags')) { $flags0 = [uint32]$O.Eof0Flags }
    if ($O.ContainsKey('Eof0Magic')) { Add-CcFixBytes $L ([byte[]]$O.Eof0Magic) } else { Add-CcFixBytes $L $final }
    Add-CcFixU32 $L ([uint32]$flags0)
    Add-CcFixU32 $L 0                       # data_crc32 (not checked by the module in v0.1)
    if ($O.ContainsKey('Eof0Size')) { Add-CcFixU32 $L ([uint32]$O.Eof0Size) } else { Add-CcFixU32 $L ([uint32]$Stream0.Length) }
    Add-CcFixU32 $L 0
    return , $L.ToArray()
}
