#Requires -Version 5.1
<#
  NIKKE DFIR Parser P3 - Chromium TransportSecurity (HSTS) analyser, ported from the B5 structure tool v0.1.2
  (HstsStructure.psm1, SHA-256 25b8fd0bea8fbf2c1aa08a3c7329309cbb8023916b41fb45ae9fc2a84a392086).

  PURE functions: the caller hands over the bytes of ONE preserved, hash-verified copy (B0Case RESOLVED entry of
  '<alias>_<variant>_hsts') plus the analysis clock and, optionally, the case collection time. No file, registry,
  network, process or environment access; nothing is written. Other modules are not imported.

  Reference (U-B5-05): Chromium main net/http/transport_security_persister.cc (blob 41f9ff37) and its unit test
  (blob 1ee3ae77), fetched 2026-11-13. Version 2: {"version":2,"sts":[{"host","sts_include_subdomains","sts_observed",
  "expiry","mode"}]}. The current deserializer ignores unversioned (legacy, host-keyed) files and other versions.

  Output: P3 result type only (fixed codes, counts, booleans). No host key, host name, time value, path or string from
  the input is returned. IOC results are present | absent | noncanonical_only | unknown with Count / CountBasis.
  This module does NOT produce Assess finding_status (U-P3-01 pending) and never asserts C2 contact or exfiltration.
  insightjs.org is a diagnostic-only candidate (U-P3-02).
#>
Set-StrictMode -Version 2.0

$script:TsSchema = 'nikke-p3-transportsecurity-analysis/0.1'
$script:PortedFrom = 'b5-hsts-structure/0.1.2'
# name -> host, role, ledger code (reference only; the integrator decides findings)
$script:IocDefs = [ordered]@{
    insightjs_com           = @{ Host = 'insightjs.com'; Role = 'ioc'; LedgerCode = 'HSTS_INSIGHTJS_COM'; Proposition = 'exposure' }
    analytics_insightjs_com = @{ Host = 'analytics.insightjs.com'; Role = 'ioc'; LedgerCode = 'HSTS_ANALYTICS_INSIGHTJS_COM'; Proposition = 'c2_contact' }
    insightjs_org           = @{ Host = 'insightjs.org'; Role = 'diagnostic_only'; LedgerCode = $null; Proposition = $null }
}
# design v1.3.1 A09a vectors: the computed keys must equal these or the analysis refuses to run (fail closed)
$script:IocVectors = @{
    insightjs_com           = 'JeFWywdZy+3jPC93e3P7ACdJ8liQHB7rH+9VHn7kswg='
    analytics_insightjs_com = 'wxL1BeG57AG6frvPqS7txqpE3NyN0/fSUZHCbEn9NSw='
    insightjs_org           = '+EQMCXxbp1N4L3mxYGR66hSUD0cvdir6DDtJBLH3wPk='
}
$script:V2TopKeys = @('version', 'sts', 'expect_ct')
$script:V2EntryFields = @('host', 'sts_include_subdomains', 'sts_observed', 'expiry', 'mode')
# Legacy (unversioned) per-host fields: only 'mode' ("strict") is shown by the reference unit test; the rest are
# candidates from older Chromium releases and are UNCONFIRMED (note LEGACY_FIELD_NAMES_UNCONFIRMED).
$script:LegacyEntryFields = @('expiry', 'mode', 'sts_include_subdomains', 'sts_observed', 'pkp_include_subdomains', 'pkp_observed', 'pkp_expiry',
    'dynamic_spki_hashes', 'dynamic_spki_hashes_expiry', 'report-uri', 'expect_ct', 'created')
$script:TimeFields = @('sts_observed', 'expiry', 'pkp_observed', 'pkp_expiry', 'dynamic_spki_hashes_expiry', 'created')
$script:ModeValues = @{ 'force-https' = 'force_https'; 'default' = 'default'; 'strict' = 'strict' }
$script:Epoch2000 = 946684800.0
$script:DefaultLimits = @{ MaxFileBytes = [long]16MB; MaxDepth = 64; MaxItems = [long]1000000; MaxEntries = 100000; MaxSeconds = 120 }

# ================================================================= host key (design v1.3.1 A09a)
function Get-NikkeTsHostKeyBytes {
    <# lower-case host -> DNS wire format (length-prefixed labels, final 0x00) -> SHA-256 (32 bytes). #>
    param([Parameter(Mandatory = $true)] [string]$HostName)
    $ms = New-Object IO.MemoryStream
    try {
        foreach ($label in $HostName.ToLowerInvariant().Split('.')) {
            $b = [Text.Encoding]::ASCII.GetBytes($label)
            if (($b.Length -lt 1) -or ($b.Length -gt 63) -or ($label -cnotmatch '^[a-z0-9-]+$')) { throw 'P3_HOST_INVALID' }
            $ms.WriteByte([byte]$b.Length); $ms.Write($b, 0, $b.Length)
        }
        $ms.WriteByte(0)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { return , $sha.ComputeHash($ms.ToArray()) } finally { $sha.Dispose() }
    }
    finally { $ms.Dispose() }
}

function ConvertTo-TsHex { param([byte[]]$B) return ([BitConverter]::ToString($B)).Replace('-', '') }

function Get-TsIocKeys {
    $keys = [ordered]@{}
    foreach ($k in $script:IocDefs.Keys) {
        $b = Get-NikkeTsHostKeyBytes -HostName $script:IocDefs[$k].Host
        if ([Convert]::ToBase64String($b) -cne $script:IocVectors[$k]) { throw 'P3_IOC_KEY_SELF_CHECK_FAILED' }
        $keys[$k] = $b
    }
    return $keys
}

# ================================================================= strict JSON reader (ported unchanged: ordinal keys,
# duplicates kept, numbers keep int/float kind, no date conversion; identical on PS 5.1 and 7). Throws fixed codes only.
function New-TsJsonState {
    param([string]$Text, [int]$MaxDepth, [long]$MaxItems, [int]$MaxSeconds)
    return @{ S = $Text; I = 0; N = $Text.Length; Depth = 0; MaxDepth = $MaxDepth; Items = 0; MaxItems = $MaxItems
        Sw = [Diagnostics.Stopwatch]::StartNew(); MaxMs = [long]$MaxSeconds * 1000; MaxDepthSeen = 0 }
}
function Skip-TsWs {
    param($P)
    while ($P.I -lt $P.N) { $c = $P.S[$P.I]; if (($c -eq ' ') -or ($c -eq "`t") -or ($c -eq "`n") -or ($c -eq "`r")) { $P.I++ } else { break } }
}
function Read-TsJsonString {
    param($P)
    $P.I++
    $sb = New-Object Text.StringBuilder
    while ($true) {
        if ($P.I -ge $P.N) { throw 'JSON_PARSE' }
        $c = $P.S[$P.I]
        if ($c -eq '"') { $P.I++; break }
        if ([int]$c -lt 0x20) { throw 'JSON_PARSE' }
        if ($c -eq '\') {
            if (($P.I + 1) -ge $P.N) { throw 'JSON_PARSE' }
            $e = $P.S[$P.I + 1]
            switch -CaseSensitive ([string]$e) {
                '"' { [void]$sb.Append('"') } '\' { [void]$sb.Append('\') } '/' { [void]$sb.Append('/') }
                'b' { [void]$sb.Append([char]8) } 'f' { [void]$sb.Append([char]12) } 'n' { [void]$sb.Append("`n") }
                'r' { [void]$sb.Append("`r") } 't' { [void]$sb.Append("`t") }
                'u' {
                    if (($P.I + 6) -gt $P.N) { throw 'JSON_PARSE' }
                    $hex = $P.S.Substring($P.I + 2, 4)
                    if ($hex -cnotmatch '^[0-9A-Fa-f]{4}$') { throw 'JSON_PARSE' }
                    [void]$sb.Append([char][Convert]::ToInt32($hex, 16)); $P.I += 4
                }
                default { throw 'JSON_PARSE' }
            }
            $P.I += 2
            continue
        }
        [void]$sb.Append($c); $P.I++
    }
    return $sb.ToString()
}
function Read-TsJsonValue {
    param($P)
    if ($P.Sw.ElapsedMilliseconds -gt $P.MaxMs) { throw 'JSON_TIME' }
    $P.Items++
    if ($P.Items -gt $P.MaxItems) { throw 'JSON_ITEMS' }
    Skip-TsWs $P
    if ($P.I -ge $P.N) { throw 'JSON_PARSE' }
    $c = $P.S[$P.I]
    if (($c -eq '{') -or ($c -eq '[')) {
        $P.Depth++
        if ($P.Depth -gt $P.MaxDepthSeen) { $P.MaxDepthSeen = $P.Depth }
        if ($P.Depth -gt $P.MaxDepth) { throw 'JSON_DEPTH' }
        $P.I++
        if ($c -eq '{') {
            $o = @{ T = 'object'; Keys = (New-Object 'System.Collections.Generic.List[string]'); Vals = (New-Object 'System.Collections.Generic.List[object]') }
            Skip-TsWs $P
            if (($P.I -lt $P.N) -and ($P.S[$P.I] -eq '}')) { $P.I++; $P.Depth--; return $o }
            while ($true) {
                Skip-TsWs $P
                if (($P.I -ge $P.N) -or ($P.S[$P.I] -ne '"')) { throw 'JSON_PARSE' }
                $k = Read-TsJsonString $P
                Skip-TsWs $P
                if (($P.I -ge $P.N) -or ($P.S[$P.I] -ne ':')) { throw 'JSON_PARSE' }
                $P.I++
                $v = Read-TsJsonValue $P
                $o.Keys.Add($k); $o.Vals.Add($v)
                Skip-TsWs $P
                if ($P.I -ge $P.N) { throw 'JSON_PARSE' }
                if ($P.S[$P.I] -eq ',') { $P.I++; continue }
                if ($P.S[$P.I] -eq '}') { $P.I++; break }
                throw 'JSON_PARSE'
            }
            $P.Depth--
            return $o
        }
        $a = @{ T = 'array'; Items = (New-Object 'System.Collections.Generic.List[object]') }
        Skip-TsWs $P
        if (($P.I -lt $P.N) -and ($P.S[$P.I] -eq ']')) { $P.I++; $P.Depth--; return $a }
        while ($true) {
            $a.Items.Add((Read-TsJsonValue $P))
            Skip-TsWs $P
            if ($P.I -ge $P.N) { throw 'JSON_PARSE' }
            if ($P.S[$P.I] -eq ',') { $P.I++; continue }
            if ($P.S[$P.I] -eq ']') { $P.I++; break }
            throw 'JSON_PARSE'
        }
        $P.Depth--
        return $a
    }
    if ($c -eq '"') { return @{ T = 'string'; V = (Read-TsJsonString $P) } }
    foreach ($lit in @(@('true', 'bool', $true), @('false', 'bool', $false), @('null', 'null', $null))) {
        if ((($P.I + $lit[0].Length) -le $P.N) -and ($P.S.Substring($P.I, $lit[0].Length) -ceq $lit[0])) { $P.I += $lit[0].Length; return @{ T = $lit[1]; V = $lit[2] } }
    }
    $m = [regex]::Match($P.S.Substring($P.I, [Math]::Min(64, $P.N - $P.I)), '^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?')
    if ((-not $m.Success) -or ($m.Length -eq 0)) { throw 'JSON_PARSE' }
    $t = $m.Value
    $P.I += $t.Length
    if (($P.I -lt $P.N) -and ($P.S[$P.I] -match '[0-9.eE+\-]')) { throw 'JSON_PARSE' }
    $kind = 'int'; if ($t.Contains('.') -or $t.Contains('e') -or $t.Contains('E')) { $kind = 'float' }
    return @{ T = $kind; V = [double]::Parse($t, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture); Fraction = ($t.Contains('.')) }
}
function ConvertFrom-TsJson {
    <# returns @{ Ok; Code; Root; MaxDepthSeen } ; Code in ok | parse_failed | depth_exceeded | too_many_items | time_limit #>
    param([string]$Text, [int]$MaxDepth, [long]$MaxItems, [int]$MaxSeconds)
    $P = New-TsJsonState $Text $MaxDepth $MaxItems $MaxSeconds
    try {
        $root = Read-TsJsonValue $P
        Skip-TsWs $P
        if ($P.I -ne $P.N) { throw 'JSON_PARSE' }
        return @{ Ok = $true; Code = 'ok'; Root = $root; MaxDepthSeen = $P.MaxDepthSeen }
    }
    catch {
        $m = [string]$_.Exception.Message
        $code = 'parse_failed'
        if ($m -ceq 'JSON_DEPTH') { $code = 'depth_exceeded' } elseif ($m -ceq 'JSON_ITEMS') { $code = 'too_many_items' } elseif ($m -ceq 'JSON_TIME') { $code = 'time_limit' }
        return @{ Ok = $false; Code = $code; Root = $null; MaxDepthSeen = $P.MaxDepthSeen }
    }
}

# ================================================================= byte-level checks (ported unchanged)
function Get-TsEncoding {
    <# @{ Code; Text } ; Code: empty | utf16_bom | nul_present | invalid_utf8 | utf8 | utf8_bom #>
    param([byte[]]$Bytes)
    if ($Bytes.Length -eq 0) { return @{ Code = 'empty'; Text = $null } }
    if (($Bytes.Length -ge 2) -and ((($Bytes[0] -eq 0xFF) -and ($Bytes[1] -eq 0xFE)) -or (($Bytes[0] -eq 0xFE) -and ($Bytes[1] -eq 0xFF)))) { return @{ Code = 'utf16_bom'; Text = $null } }
    if ([Array]::IndexOf($Bytes, [byte]0) -ge 0) { return @{ Code = 'nul_present'; Text = $null } }
    $off = 0; $code = 'utf8'
    if (($Bytes.Length -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)) { $off = 3; $code = 'utf8_bom' }
    try { $t = (New-Object Text.UTF8Encoding($false, $true)).GetString($Bytes, $off, $Bytes.Length - $off) } catch { return @{ Code = 'invalid_utf8'; Text = $null } }
    return @{ Code = $code; Text = $t }
}

# ================================================================= structure helpers (ported unchanged)
function Add-TsCount { param($H, [string]$K, [int]$N = 1) if ($H.Contains($K)) { $H[$K] += $N } else { $H[$K] = $N } }
function Get-TsTypeName { param($V) if ($null -eq $V) { return 'missing' }; return [string]$V.T }
function Get-TsHostShape {
    <# @{ Shape = b64_32byte | b64_32byte_noncanonical | other_string | not_string | missing ; Bytes } #>
    param($V)
    if ($null -eq $V) { return @{ Shape = 'missing'; Bytes = $null } }
    if ($V.T -cne 'string') { return @{ Shape = 'not_string'; Bytes = $null } }
    $s = [string]$V.V
    if ($s -cnotmatch '^[A-Za-z0-9+/]{43}=$') { return @{ Shape = 'other_string'; Bytes = $null } }
    try { $b = [Convert]::FromBase64String($s) } catch { return @{ Shape = 'other_string'; Bytes = $null } }
    if ($b.Length -ne 32) { return @{ Shape = 'other_string'; Bytes = $null } }
    if ([Convert]::ToBase64String($b) -cne $s) { return @{ Shape = 'b64_32byte_noncanonical'; Bytes = $b } }
    return @{ Shape = 'b64_32byte'; Bytes = $b }
}
function Get-TsTimeClass {
    param($V, [double]$Now)
    if (($null -eq $V) -or (@('int', 'float') -cnotcontains $V.T)) { return 'non_number' }
    $d = [double]$V.V
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return 'non_finite' }
    if ($d -lt 0) { return 'negative' }
    if ($d -eq 0) { return 'zero' }
    if ($d -lt $script:Epoch2000) { return 'before_2000' }
    if ($d -le $Now) { return 'y2000_to_analysis_time' }
    return 'after_analysis_time'
}
function Get-TsObjField {
    param($Obj, [string]$Name)
    $found = $false; $val = $null; $dup = $false
    for ($i = 0; $i -lt $Obj.Keys.Count; $i++) {
        if ($Obj.Keys[$i] -ceq $Name) { if ($found) { $dup = $true } else { $found = $true; $val = $Obj.Vals[$i] } }
    }
    return @{ Found = $found; Value = $val; Dup = $dup }
}
function Get-TsDupCount {
    param($Obj)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $d = 0
    foreach ($k in $Obj.Keys) { if (-not $seen.Add($k)) { $d++ } }
    return $d
}

# ================================================================= reference (collection) time and time consistency (B5-R03, ported)
function Get-NikkeTsReferenceTime {
    <#
      Collection time -> @{ Status; Epoch }. Status: available | unavailable (no value) | invalid (duplicate, not a string,
      not strict UTC 'Z' text, not a real calendar date, before 2000-01-01T00:00:00Z, or later than the analysis clock).
      Culture-invariant ParseExact with an explicit 'Z', AssumeUniversal + AdjustToUniversal, offset check.
      -Count: number of collection_utc values the caller found (0, 1, or more = duplicate) ; -Raw: the value.
    #>
    param([int]$Count, $Raw, [double]$Now)
    if ($Count -eq 0) { return @{ Status = 'unavailable'; Epoch = $null } }
    $bad = @{ Status = 'invalid'; Epoch = $null }
    if (($Count -ne 1) -or ($null -eq $Raw) -or (-not ($Raw -is [string]))) { return $bad }
    if ($Raw -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z$') { return $bad }
    $fmts = [string[]]@("yyyy'-'MM'-'dd'T'HH':'mm':'ss'Z'", "yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'FFFFFFF'Z'")
    $dto = [DateTimeOffset]::MinValue
    $sty = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if (-not [DateTimeOffset]::TryParseExact($Raw, $fmts, [Globalization.CultureInfo]::InvariantCulture, $sty, [ref]$dto)) { return $bad }
    if ($dto.Offset -ne [TimeSpan]::Zero) { return $bad }
    $ep = [double]$dto.ToUnixTimeMilliseconds() / 1000.0
    if (($ep -lt $script:Epoch2000) -or ($ep -gt $Now)) { return $bad }
    return @{ Status = 'available'; Epoch = $ep }
}
function Get-TsTimeAnomaly {
    <# Time consistency of one v2 entry (separate axis; never changes the state class). sts_observed = 0 is a time anomaly
       only, never structurally invalid (accepted by the reference Chromium unit test). #>
    param($ObsF, $ExpF, $RefTime)
    $flags = New-Object 'System.Collections.Generic.List[string]'
    if ((-not $ObsF.Found) -or (-not $ExpF.Found) -or (@('int', 'float') -cnotcontains $ObsF.Value.T) -or (@('int', 'float') -cnotcontains $ExpF.Value.T)) { return @{ Checked = $false; Flags = $flags } }
    $ob = [double]$ObsF.Value.V; $ex = [double]$ExpF.Value.V
    if ([double]::IsNaN($ob) -or [double]::IsInfinity($ob) -or [double]::IsNaN($ex) -or [double]::IsInfinity($ex)) { $flags.Add('time_non_finite'); return @{ Checked = $true; Flags = $flags } }
    if ($ob -eq 0) { $flags.Add('observed_zero') } elseif ($ob -lt $script:Epoch2000) { $flags.Add('observed_before_2000') }
    if (($null -ne $RefTime) -and ($ob -gt [double]$RefTime)) { $flags.Add('observed_after_collection') }
    if ($ex -le $ob) { $flags.Add('expiry_not_after_observed') }
    return @{ Checked = $true; Flags = $flags }
}
function New-TsTimeAgg {
    param([bool]$HasRef)
    $a = [ordered]@{ entries_checked = 0; entries_not_checked = 0; legacy_not_checked = 0; no_anomaly_found = $null; anomaly_found = 0
        anomalies = [ordered]@{ observed_after_collection = $null; expiry_not_after_observed = 0; observed_zero = 0; observed_before_2000 = 0; time_non_finite = 0 } }
    if ($HasRef) { $a.no_anomaly_found = 0; $a.anomalies.observed_after_collection = 0 }
    return $a
}
function Add-TsTimeAgg {
    param($Agg, [bool]$Legacy, $Ta)
    if ($Legacy) { $Agg.legacy_not_checked++; return }
    if (($null -eq $Ta) -or (-not $Ta.Checked)) { $Agg.entries_not_checked++; return }
    $Agg.entries_checked++
    if ($Ta.Flags.Count -gt 0) { $Agg.anomaly_found++; foreach ($f in $Ta.Flags) { $Agg.anomalies[$f]++ } }
    elseif ($null -ne $Agg.no_anomaly_found) { $Agg.no_anomaly_found++ }
}

# ================================================================= analysis
function Invoke-TsCore {
    <# Ported body of v0.1.2 Invoke-HstsAnalysis (structure, state, time, IOC matching) without the secret collection.
       Returns the internal pieces; the public function builds the P3 result. #>
    param([byte[]]$Bytes, $IocKeys, [double]$Now, $RefTime, [string]$RefStatus, $Lim)
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $fmt = [ordered]@{ encoding = 'not_read'; json = 'not_parsed'; root_type = 'none'; format_class = 'not_parsed'; max_depth_seen = 0; duplicate_keys = 0 }
    $st = [ordered]@{
        top_keys_total = 0; top_keys_known = [ordered]@{}; top_keys_unknown = 0; legacy_expect_ct_present = $false
        entries_total = 0; entries_examined = 0; entries_structurally_valid_v2 = 0; entries_invalid = 0; entries_not_object = 0
        hsts_state_at_collection_time = $null; effective_candidate_time_check = $null; time_consistency = $null
        entry_fields_known = [ordered]@{}; entry_fields_unknown = 0; entry_fields_missing = [ordered]@{}
        host_key_shape = [ordered]@{}; mode_values = [ordered]@{}
    }
    $tf = [ordered]@{}
    $iocHits = [ordered]@{}
    foreach ($k in $IocKeys.Keys) { $iocHits[$k] = New-Object 'System.Collections.Generic.List[object]' }
    $hostUnknown = $false; $truncated = $false; $gaps = $false
    $state = $null; $ecTime = $null
    if ($null -ne $RefTime) {
        $state = [ordered]@{ effective_candidate = 0; expired = 0; non_upgrading_mode = 0; structurally_invalid = 0; legacy_ignored_by_reference_chromium = 0 }
        $ecTime = [ordered]@{ no_anomaly_found = 0; anomaly_found = 0 }
    }
    $timeAgg = New-TsTimeAgg ($null -ne $RefTime)

    $enc = Get-TsEncoding $Bytes
    $fmt.encoding = $enc.Code
    $parsed = $null
    if ($null -ne $enc.Text) {
        $j = ConvertFrom-TsJson $enc.Text $Lim.MaxDepth $Lim.MaxItems $Lim.MaxSeconds
        $fmt.json = $j.Code; $fmt.max_depth_seen = [int]$j.MaxDepthSeen
        if ($j.Ok) { $parsed = $j.Root } else { $gaps = $true }
    }
    else { $gaps = $true }

    $entries = New-Object 'System.Collections.Generic.List[object]'
    if ($null -ne $parsed) {
        $fmt.root_type = [string]$parsed.T
        if ($parsed.T -cne 'object') { $fmt.format_class = 'unknown_structure'; $gaps = $true }
        else {
            $st.top_keys_total = $parsed.Keys.Count
            $topDup = Get-TsDupCount $parsed
            $fmt.duplicate_keys += $topDup
            $ver = Get-TsObjField $parsed 'version'
            if ($topDup -gt 0) { $fmt.format_class = 'unknown_structure'; $notes.Add('DUPLICATE_TOP_LEVEL_KEYS'); $gaps = $true }
            elseif ($ver.Found) {
                for ($i = 0; $i -lt $parsed.Keys.Count; $i++) {
                    $kn = $parsed.Keys[$i]
                    if ($script:V2TopKeys -ccontains $kn) { $st.top_keys_known[$kn] = (Get-TsTypeName $parsed.Vals[$i]) } else { $st.top_keys_unknown++ }
                }
                if ((Get-TsObjField $parsed 'expect_ct').Found) { $st.legacy_expect_ct_present = $true; $notes.Add('EXPECT_CT_LEGACY_PRESENT') }
                $vv = $ver.Value
                if (($vv.T -ceq 'int') -and ([double]$vv.V -eq 2)) {
                    $sts = Get-TsObjField $parsed 'sts'
                    if (-not $sts.Found) { $fmt.format_class = 'v2_without_sts'; $gaps = $true }
                    elseif ($sts.Value.T -cne 'array') { $fmt.format_class = 'v2_sts_not_list'; $gaps = $true }
                    else {
                        $fmt.format_class = 'v2'
                        foreach ($it in $sts.Value.Items) { $entries.Add(@{ HostV = $null; Obj = $it; Legacy = $false }) }
                    }
                }
                elseif ($vv.T -ceq 'int') { $fmt.format_class = 'version_unsupported'; $gaps = $true }
                else { $fmt.format_class = 'version_invalid'; $gaps = $true }
            }
            elseif ($parsed.Keys.Count -eq 0) { $fmt.format_class = 'empty_object'; $notes.Add('EMPTY_OBJECT_AMBIGUOUS'); $gaps = $true }
            else {
                $allObj = $true
                foreach ($v in $parsed.Vals) { if ($v.T -cne 'object') { $allObj = $false } }
                if ($allObj) {
                    $fmt.format_class = 'legacy_hashed_dict'
                    $notes.Add('LEGACY_FORMAT_IGNORED_BY_CURRENT_CHROMIUM'); $notes.Add('LEGACY_FIELD_NAMES_UNCONFIRMED')
                    for ($i = 0; $i -lt $parsed.Keys.Count; $i++) { $entries.Add(@{ HostV = @{ T = 'string'; V = $parsed.Keys[$i] }; Obj = $parsed.Vals[$i]; Legacy = $true }) }
                }
                else { $fmt.format_class = 'unknown_structure'; $gaps = $true }
            }
        }
    }

    $st.entries_total = $entries.Count
    $n = 0
    foreach ($e in $entries) {
        if ($n -ge $Lim.MaxEntries) { $truncated = $true; break }
        $n++
        $o = $e.Obj
        if ($o.T -cne 'object') {
            $st.entries_not_object++; $st.entries_invalid++; $hostUnknown = $true
            Add-TsCount $st.host_key_shape 'entry_not_object'
            Add-TsTimeAgg $timeAgg $e.Legacy $null
            if ($null -ne $RefTime) { if ($e.Legacy) { $state.legacy_ignored_by_reference_chromium++ } else { $state.structurally_invalid++ } }
            continue
        }
        $allowed = $script:V2EntryFields; if ($e.Legacy) { $allowed = $script:LegacyEntryFields }
        $dup = Get-TsDupCount $o
        $fmt.duplicate_keys += $dup
        for ($i = 0; $i -lt $o.Keys.Count; $i++) {
            $kn = $o.Keys[$i]
            if ($allowed -ccontains $kn) {
                if (-not $st.entry_fields_known.Contains($kn)) { $st.entry_fields_known[$kn] = [ordered]@{} }
                Add-TsCount $st.entry_fields_known[$kn] (Get-TsTypeName $o.Vals[$i])
            }
            else { $st.entry_fields_unknown++ }
        }
        foreach ($req in @($script:V2EntryFields | Where-Object { ($_ -cne 'host') -or (-not $e.Legacy) })) {
            if (-not (Get-TsObjField $o $req).Found) { Add-TsCount $st.entry_fields_missing $req }
        }
        $hostDup = $false
        if ($e.Legacy) { $hv = $e.HostV } else { $hf = Get-TsObjField $o 'host'; $hv = $hf.Value; $hostDup = $hf.Dup }
        $shape = Get-TsHostShape $hv
        if ($hostDup) { $shape = @{ Shape = 'duplicate'; Bytes = $null } }
        Add-TsCount $st.host_key_shape $shape.Shape
        if (@('missing', 'not_string', 'duplicate') -ccontains $shape.Shape) { $hostUnknown = $true }
        if ($shape.Shape -ceq 'b64_32byte_noncanonical') { if (-not $notes.Contains('HOST_KEY_NONCANONICAL')) { $notes.Add('HOST_KEY_NONCANONICAL') } }
        $mf = Get-TsObjField $o 'mode'
        $modeCls = 'missing'
        if ($mf.Found) { if ($mf.Value.T -ceq 'string') { $mv = [string]$mf.Value.V; if ($script:ModeValues.ContainsKey($mv) -and ($script:ModeValues.Keys -ccontains $mv)) { $modeCls = $script:ModeValues[$mv] } else { $modeCls = 'other' } } else { $modeCls = 'not_string' } }
        Add-TsCount $st.mode_values $modeCls
        foreach ($tn in $script:TimeFields) {
            $f = Get-TsObjField $o $tn
            if (-not $f.Found) { continue }
            if (-not $tf.Contains($tn)) { $tf[$tn] = [ordered]@{ types = [ordered]@{}; range = [ordered]@{}; fractional = 0 } }
            Add-TsCount $tf[$tn].types (Get-TsTypeName $f.Value)
            Add-TsCount $tf[$tn].range (Get-TsTimeClass $f.Value $Now)
            if (($f.Value.T -ceq 'float') -and $f.Value.Fraction) { $tf[$tn].fractional++ }
        }
        $valid = $false
        if (-not $e.Legacy) {
            $inc = Get-TsObjField $o 'sts_include_subdomains'; $obs = Get-TsObjField $o 'sts_observed'; $exp = Get-TsObjField $o 'expiry'
            $valid = (@('b64_32byte', 'b64_32byte_noncanonical') -ccontains $shape.Shape) -and $inc.Found -and ($inc.Value.T -ceq 'bool') -and
            $obs.Found -and (@('int', 'float') -ccontains $obs.Value.T) -and $exp.Found -and (@('int', 'float') -ccontains $exp.Value.T) -and
            (@('force_https', 'default') -ccontains $modeCls) -and ($dup -eq 0)
        }
        if ($valid) { $st.entries_structurally_valid_v2++ } elseif (-not $e.Legacy) { $st.entries_invalid++ }
        $ta = $null
        if (-not $e.Legacy) { $ta = Get-TsTimeAnomaly (Get-TsObjField $o 'sts_observed') (Get-TsObjField $o 'expiry') $RefTime }
        Add-TsTimeAgg $timeAgg $e.Legacy $ta
        $hasAnomaly = ($null -ne $ta) -and ($ta.Flags.Count -gt 0)
        $stateCls = $null
        if ($null -ne $RefTime) {
            if ($e.Legacy) { $stateCls = 'legacy_ignored_by_reference_chromium' }
            elseif (-not $valid) { $stateCls = 'structurally_invalid' }
            elseif ($modeCls -cne 'force_https') { $stateCls = 'non_upgrading_mode' }
            elseif ([double](Get-TsObjField $o 'expiry').Value.V -lt [double]$RefTime) { $stateCls = 'expired' }
            else { $stateCls = 'effective_candidate' }
            $state[$stateCls]++
            if ($stateCls -ceq 'effective_candidate') { if ($hasAnomaly) { $ecTime.anomaly_found++ } else { $ecTime.no_anomaly_found++ } }
        }
        if ($null -ne $shape.Bytes) {
            $hx = ConvertTo-TsHex $shape.Bytes
            foreach ($k in $IocKeys.Keys) {
                if ($hx -ceq (ConvertTo-TsHex $IocKeys[$k])) {
                    $incF = Get-TsObjField $o 'sts_include_subdomains'
                    $incCls = 'missing'; if ($incF.Found) { if ($incF.Value.T -ceq 'bool') { if ($incF.Value.V) { $incCls = 'true' } else { $incCls = 'false' } } else { $incCls = 'not_bool' } }
                    $expF = Get-TsObjField $o 'expiry'
                    $expCls = 'invalid'
                    if ($expF.Found -and (@('int', 'float') -ccontains $expF.Value.T)) { if ([double]$expF.Value.V -lt $Now) { $expCls = 'expired' } else { $expCls = 'not_expired' } }
                    $iocHits[$k].Add(@{ Valid = $valid; Inc = $incCls; Mode = $modeCls; Exp = $expCls; Legacy = $e.Legacy; Canonical = ($shape.Shape -ceq 'b64_32byte'); State = $stateCls; Ta = $ta; Anomaly = $hasAnomaly })
                }
            }
        }
    }
    $st.entries_examined = $n
    if ($truncated) { $notes.Add('ENTRY_LIMIT_REACHED'); $gaps = $true }
    if ($st.entries_invalid -gt 0) { $gaps = $true }
    if ($fmt.duplicate_keys -gt 0) { if (-not $notes.Contains('DUPLICATE_KEYS')) { $notes.Add('DUPLICATE_KEYS') } }
    $st.hsts_state_at_collection_time = $state
    $st.effective_candidate_time_check = $ecTime
    $st.time_consistency = $timeAgg
    return @{ Fmt = $fmt; St = $st; Tf = $tf; Hits = $iocHits; Notes = $notes; Gaps = $gaps; Truncated = $truncated; HostUnknown = $hostUnknown }
}

function New-TsMatchedEntries {
    <# per-IOC detail of the matched entries (ported from v0.1.2 'matched_entries') #>
    param($Lst, $RefTime)
    $canon = @($Lst | Where-Object { $_.Canonical }).Count
    $d = [ordered]@{ canonical = $canon; noncanonical = ($Lst.Count - $canon); structurally_valid_v2 = 0; legacy = 0; include_subdomains = [ordered]@{}; mode = [ordered]@{}
        expiry_vs_analysis_time = [ordered]@{}; hsts_state_at_collection_time = $null; effective_candidate_time_check = $null
        time_consistency = (New-TsTimeAgg ($null -ne $RefTime)) }
    if ($null -ne $RefTime) { $d.hsts_state_at_collection_time = [ordered]@{ effective_candidate = 0; expired = 0; non_upgrading_mode = 0; structurally_invalid = 0; legacy_ignored_by_reference_chromium = 0 }; $d.effective_candidate_time_check = [ordered]@{ no_anomaly_found = 0; anomaly_found = 0 } }
    foreach ($m in $Lst) {
        if ($m.Valid) { $d.structurally_valid_v2++ }; if ($m.Legacy) { $d.legacy++ }
        Add-TsCount $d.include_subdomains $m.Inc; Add-TsCount $d.mode $m.Mode; Add-TsCount $d.expiry_vs_analysis_time $m.Exp
        if ($null -ne $m.State) { Add-TsCount $d.hsts_state_at_collection_time $m.State }
        if ($m.State -ceq 'effective_candidate') { if ($m.Anomaly) { $d.effective_candidate_time_check.anomaly_found++ } else { $d.effective_candidate_time_check.no_anomaly_found++ } }
        Add-TsTimeAgg $d.time_consistency $m.Legacy $m.Ta
    }
    return $d
}

function Get-NikkeTransportSecurityAnalysis {
    <#
      .SYNOPSIS Analyses one TransportSecurity file (bytes of a verified copy). Pure function; returns the P3 result type.
      -Bytes                   the whole file
      -Now                     analysis clock, seconds since the Unix epoch (supplied by the caller; times are only classified)
      -CollectionUtc           case collection time (SUMMARY collection_utc) as found by the caller; omit when absent
      -CollectionUtcDuplicate  the caller found more than one collection_utc value (reference time becomes invalid)
      -Limits                  overrides of MaxFileBytes / MaxDepth / MaxItems / MaxEntries / MaxSeconds
      Throws only P3_* codes for caller errors; evidence problems are result codes.
    #>
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [byte[]]$Bytes,
          [Parameter(Mandatory = $true)] [double]$Now,
          $CollectionUtc, [switch]$CollectionUtcDuplicate, [hashtable]$Limits)
    if ([double]::IsNaN($Now) -or [double]::IsInfinity($Now) -or ($Now -lt $script:Epoch2000)) { throw 'P3_NOW_INVALID' }
    $lim = @{}; foreach ($k in $script:DefaultLimits.Keys) { $lim[$k] = $script:DefaultLimits[$k] }
    if ($null -ne $Limits) { foreach ($k in $Limits.Keys) { if ($lim.ContainsKey($k)) { $lim[$k] = $Limits[$k] } } }
    $iocKeys = Get-TsIocKeys

    $cnt = 0
    if ($PSBoundParameters.ContainsKey('CollectionUtc')) { $cnt = 1 }
    if ($CollectionUtcDuplicate) { $cnt = 2 }
    $ref = Get-NikkeTsReferenceTime -Count $cnt -Raw $CollectionUtc -Now $Now

    $R = [ordered]@{
        Schema = $script:TsSchema; PortedFrom = $script:PortedFrom
        Status = 'completed'                # completed | completed_with_gaps | limit
        ReferenceTime = $ref.Status         # available | unavailable | invalid (value never returned)
        Format = $null; Structure = $null; TimeFields = $null; Ioc = [ordered]@{}; Notes = $null
    }
    if ([long]$Bytes.Length -gt $lim.MaxFileBytes) {
        $R.Status = 'limit'
        $R.Format = [ordered]@{ encoding = 'not_read'; json = 'not_parsed'; root_type = 'none'; format_class = 'not_parsed'; max_depth_seen = 0; duplicate_keys = 0 }
        foreach ($k in $script:IocDefs.Keys) { $R.Ioc[$k] = (New-TsIocResult $k 'unknown' $null 'not_available' $null 'unknown' @('FILE_SIZE_LIMIT')) }
        # same closing note contract as the normal path: the two caveat notes are always the last two
        $R.Notes = @('FILE_SIZE_LIMIT', 'KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT', 'NOT_EVIDENCE_OF_C2_OR_EXFILTRATION')
        return $R
    }
    $c = Invoke-TsCore $Bytes $iocKeys $Now $ref.Epoch $ref.Status $lim
    $notes = $c.Notes

    # ---- IOC status with conservative coverage (F1 truncation, F2 invalid host / duplicates, F3 other_string host)
    $recognised = (@('v2', 'legacy_hashed_dict') -ccontains $c.Fmt.format_class)
    $iocGaps = New-Object 'System.Collections.Generic.List[string]'
    if (-not $recognised) { $iocGaps.Add('FORMAT_NOT_RECOGNISED') }
    if ($c.Truncated) { $iocGaps.Add('ENTRY_LIMIT_REACHED') }                                         # F1
    if ($c.HostUnknown) { $iocGaps.Add('HOST_VALUE_INVALID') }                                        # F2
    if ($c.Fmt.duplicate_keys -gt 0) { $iocGaps.Add('DUPLICATE_KEYS') }                               # F2
    if ($c.St.host_key_shape.Contains('other_string')) { $iocGaps.Add('HOST_OTHER_STRING') }          # F3
    $complete = ($iocGaps.Count -eq 0)
    if ($recognised -and (-not $complete)) { $notes.Add('IOC_MATCH_INCOMPLETE') }
    foreach ($k in $script:IocDefs.Keys) {
        $lst = $c.Hits[$k]
        $canon = @($lst | Where-Object { $_.Canonical }).Count
        $nonCanon = $lst.Count - $canon
        $basis = 'lower_bound'; if ($complete) { $basis = 'exact' }
        $cov = 'partial'; if ($complete) { $cov = 'complete' }; if (-not $recognised) { $cov = 'unknown' }
        if ($recognised -and ($canon -gt 0)) { $ir = New-TsIocResult $k 'present' $canon $basis $nonCanon $cov $iocGaps }
        elseif ($recognised -and ($nonCanon -gt 0)) { $ir = New-TsIocResult $k 'noncanonical_only' 0 $basis $nonCanon $cov $iocGaps }
        elseif ($complete) { $ir = New-TsIocResult $k 'absent' 0 'exact' 0 'complete' $iocGaps }
        else { $ir = New-TsIocResult $k 'unknown' $null 'not_available' $null $cov $iocGaps }
        if ($lst.Count -gt 0) { $ir['MatchedEntries'] = New-TsMatchedEntries $lst $ref.Epoch }
        $R.Ioc[$k] = $ir
    }
    if ($null -eq $ref.Epoch) {
        if ($ref.Status -ceq 'invalid') { $notes.Add('HSTS_STATE_NOT_EVALUATED_INVALID_COLLECTION_TIME') } else { $notes.Add('HSTS_STATE_NOT_EVALUATED_NO_COLLECTION_TIME') }
        $notes.Add('OBSERVED_VS_COLLECTION_NOT_CHECKED')
    }
    else { $notes.Add('HSTS_STATE_IS_REFERENCE_CHROMIUM_RULE_NOT_TARGET_BROWSER') }
    if ($c.St.time_consistency.anomaly_found -gt 0) { $notes.Add('TIME_ANOMALY_PRESENT') }
    if (($null -ne $c.St.effective_candidate_time_check) -and ($c.St.effective_candidate_time_check.anomaly_found -gt 0)) { $notes.Add('EFFECTIVE_CANDIDATE_WITH_TIME_ANOMALY') }
    if ($c.Gaps -or (-not $complete)) { $R.Status = 'completed_with_gaps' }
    $notes.Add('TIME_CLASSIFIED_AGAINST_ANALYSIS_CLOCK')
    $notes.Add('KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT')
    $notes.Add('NOT_EVIDENCE_OF_C2_OR_EXFILTRATION')
    $R.Format = $c.Fmt; $R.Structure = $c.St; $R.TimeFields = $c.Tf; $R.Notes = @($notes)
    return $R
}

function New-TsIocResult {
    param([string]$Name, [string]$Status, $Count, [string]$Basis, $NonCanon, [string]$Coverage, $Gaps)
    $def = $script:IocDefs[$Name]
    $r = [ordered]@{
        Status = $Status                      # present | absent | noncanonical_only | unknown
        Count = $Count                        # canonical matches among examined entries (null when unknown)
        CountBasis = $Basis                   # exact | lower_bound | not_available
        NoncanonicalCount = $NonCanon
        Coverage = $Coverage                  # complete | partial | unknown
        CoverageGaps = @($Gaps)
        Role = $def.Role                      # ioc | diagnostic_only (insightjs.org, U-P3-02)
        LedgerCode = $def.LedgerCode          # reference for the integrator; NOT a finding
        MaxGrade = $null                      # E2 cap hint for a canonical present on an 'ioc' role
    }
    if (($Status -ceq 'present') -and ($def.Role -ceq 'ioc')) { $r.MaxGrade = 'E2' }
    if ($def.Role -ceq 'diagnostic_only') { $r['Candidate'] = 'unverified_ioc_candidate' }
    return $r
}

Export-ModuleMember -Function Get-NikkeTransportSecurityAnalysis, Get-NikkeTsHostKeyBytes, Get-NikkeTsReferenceTime
