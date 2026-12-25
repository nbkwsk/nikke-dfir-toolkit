#Requires -Version 5.1
<#
  NIKKE DFIR P2 - launcher debug.log (design A01, B2) and tinyget (design A02, B3) analysis. PURE.

  Input : the bytes of ONE log file (read by B0Case.psm1 from a verified evidence copy).
  Output: an INTERNAL hashtable of counters, enums and per-launch / per-task states. It never returns a log
          line, a URL, a path, an agent id, a host name or a task id value to the caller's output; the only
          raw-derived value kept is an internal de-duplication key (task id + first timestamp text), which
          B0ToAssess never emits.
  Pure  : no file, registry, network, process or environment access.

  Formats (verified against one preserved real case, 2026-11-11; see parser/docs/P2_Launcher_Logs_v0.1.md):
    debug.log : Chromium log lines  [MMDD/HHMMSS.mmm:LEVEL:SOURCE(n)] ...   (no year, no time zone, no pid);
                the attack messages are CONSOLE lines: "lua downloaded to ...", "k2f_chan registered",
                "adopted <uuid>", "agent started as <name>"; research also reports "resuming <uuid>" and
                "startup failed: EIO: invalid UTF-8 in string".
    tinyget   : [YYYY-MM-DD hh:mm:ss.mmm][tid][LEVEL][file(line)]Class::Func<TAB>message ; a binary file header
                line; tiny_downloader (task_id 2^31..) and CGIMgr (task_id 2^30..) tasks interleave; the same
                task id value appears as task_id=N, task_id:N and task=N.

  Session rule (B2, conservative; design A01 "header / boundary / time order"; strict window = design 2.3):
    a launch starts at each "k2f_chan registered" line. A later started / EIO line belongs to that launch only
    if (a) no other registered line is in between, (b) both lines carry a timestamp, (c) no boundary candidate
    (time going back > 2 s or a gap > 30 min) is in between and (d) it is at most 600 s after registered.
    Year-less MMDD: elapsed time is computed with real month lengths for BOTH a common and a leap year; a step
    whose result depends on the year (across the end of February) or that goes back to an earlier date (a year
    wrap, e.g. 12-31 -> 01-01, or a clock change) is a boundary candidate, so no launch is assumed across it.
    started AND EIO in one launch window -> 'conflicting' (treated as uncertain; the time window alone does not
    prove one process).
    A follow-up line that fails (b)-(d) makes the launch 'uncertain'. A launch without follow-up is 'closed'
    only if the log visibly continues past the window (a later timestamped line beyond 600 s or after a
    boundary); otherwise (log ends inside the window) it is 'uncertain', never a negative.

  Component (B3; checked on the real case: every tiny_downloader line has the 'tiny_downloader::' namespace and a
  tiny_downloader source file; every CGI line 'CGIMgr::'/'CGICurl::' and a cgi_*.cpp file): taken from the
  [file(line)]function header only. tiny = 'tiny_downloader::' function and not a cgi_*.cpp file; cgi =
  'CGIMgr::'/'CGICurl::' function and not a tiny_downloader file; anything else (e.g. 'TinyDL' thread lines, no
  header, contradicting signals) = 'other' - never folded into a known component.
  Task rule (B3; design A02): a task = (segment, component, task id). Segments split at a tinyget header line
  or when time goes back > 2 s (tinyget.mem.log is rewritten from the start and may keep an older tail). Ids
  are never linked across segments or files. A bundle task is a task with at least one line whose URL has the
  exact IOC host and path. success = component tiny + curl perform success + ONE OnDownloadResult record with
  result=0 and total>0 and no failure signal (curl error, result/error_code != 0, total=0, OnTaskResult result != 0)
  in the same task (PR10-P0/P1). In a cgi / other task success and failure are not judged (LL-R05): any
  outcome-related signal gives 'incomplete' (request evidence only), a request alone 'request_only'.
#>
Set-StrictMode -Version 2.0

$script:LlVersion = '0.1.0'
$script:SameLaunchMaxSeconds = 600
$script:BoundaryGapSeconds = 1800
$script:BackwardToleranceSeconds = 2
$script:MaxLines = 5000000
$script:BundleHost = 'analytics.insightjs.com'
$script:CumCommon = @(0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)
$script:CumLeap = @(0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335)
$script:MonthMaxLeap = @(31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
$script:TinyFiles = @('tiny_downloader.cpp', 'http_curl.cpp', 'download_task.cpp', 'data_helper.cpp')
$script:CgiFiles = @('cgi_mgr.cpp', 'cgi_curl.cpp')

function New-LlRx { param([string]$P) return [regex]::new($P, ([Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [Text.RegularExpressions.RegexOptions]::CultureInvariant -bor [Text.RegularExpressions.RegexOptions]::Compiled), [TimeSpan]::FromMilliseconds(500)) }

$script:Rx = @{
    # debug.log: Chromium short form [MMDD/HHMMSS.mmm:...] or long form [pid:tid:MMDD/HHMMSS.mmm:...]
    DbgTs       = New-LlRx '^\[(?:[0-9]{1,10}:){0,2}([0-9]{2})([0-9]{2})/([0-9]{2})([0-9]{2})([0-9]{2})(?:\.([0-9]{1,6}))?:'
    Registered  = New-LlRx '\bk2f_chan\s+registered\b'
    Started     = New-LlRx '\bagent\s+started\s+as\b'
    Eio         = New-LlRx 'startup\s+failed:\s*EIO:\s*invalid\s+UTF-8\s+in\s+string'
    StartFail   = New-LlRx '\bstartup\s+failed\b'
    Adopted     = New-LlRx '\badopted\s+[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b'
    Resuming    = New-LlRx '\bresuming\s+[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b'
    LuaDl       = New-LlRx '\blua\s+downloaded\s+to\b'
    # tinyget
    TgTs        = New-LlRx '^\[?([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:[\.,]([0-9]{1,7}))?'
    TaskId      = New-LlRx '\btask_id\s*[=:]\s*([0-9]{1,20})\b'
    TaskEq      = New-LlRx '\btask\s*[=:]\s*([0-9]{1,20})\b'
    AddTask     = New-LlRx '\bAddTask\b|\badd\s+task\b'
    Perform     = New-LlRx 'curl\s+perform\s+success'
    Odr         = New-LlRx '\bOnDownloadResult\b'
    TaskResult  = New-LlRx '\bOnTaskResult\b'
    CurlErr     = New-LlRx '\bcurl_error\b|curl\s+perform\s+fail|\bcurl\s+error\b'
    Result      = New-LlRx '\bresult\s*[=:]\s*(-?[0-9]{1,9})\b'
    ErrCode     = New-LlRx '\berror_code\s*[=:]\s*(-?[0-9]{1,9})\b'
    Total       = New-LlRx '\btotal\s*[=:]\s*([0-9]{1,18})\b'
    Url         = New-LlRx '\bhttps?://([^/\s"''<>?#,]{1,255})([^\s"''<>,]{0,2048})'
    BundlePath  = New-LlRx '^/comm/assets/insight\.bundle(?:[\.?#]|$)'
    TgHeader    = New-LlRx '^\[[^\]]{10,30}\]\[[0-9]{1,10}\]\[[A-Za-z]{1,10}\]\[([A-Za-z0-9_\.\-]{1,80})\([0-9]{1,7}\)\]([A-Za-z0-9_:~]{1,200})\t'
}

$script:Utf8Strict = New-Object System.Text.UTF8Encoding -ArgumentList $false, $true
$script:Latin1 = [Text.Encoding]::GetEncoding(28591)

function Get-LlEncoding {
    <# 'utf8' (with or without BOM) | 'unsupported'. Returns the offset after a UTF-8 BOM. #>
    param([byte[]]$B)
    $n = $B.Length
    if (($n -ge 3) -and ($B[0] -eq 0xEF) -and ($B[1] -eq 0xBB) -and ($B[2] -eq 0xBF)) { return @{ Kind = 'utf8'; Offset = 3 } }
    if (($n -ge 2) -and ((($B[0] -eq 0xFF) -and ($B[1] -eq 0xFE)) -or (($B[0] -eq 0xFE) -and ($B[1] -eq 0xFF)))) { return @{ Kind = 'unsupported'; Offset = 0 } }
    # UTF-16 without BOM: many NUL bytes at even/odd positions in the head (a binary header line alone is not enough)
    $head = [Math]::Min($n, 4096); $zeroEven = 0; $zeroOdd = 0
    for ($i = 0; $i -lt $head; $i++) { if ($B[$i] -eq 0) { if (($i % 2) -eq 0) { $zeroEven++ } else { $zeroOdd++ } } }
    if (($head -ge 64) -and ((($zeroOdd * 3) -ge $head) -or (($zeroEven * 3) -ge $head)) -and ([Math]::Abs($zeroOdd - $zeroEven) * 2 -ge ($zeroOdd + $zeroEven))) { return @{ Kind = 'unsupported'; Offset = 0 } }
    return @{ Kind = 'utf8'; Offset = 0 }
}

function Get-LlLine {
    <# Decodes one line. Undecodable bytes are NOT replaced for matching: the line is re-read as Latin-1 so that
       the ASCII event tokens are still found byte-exactly; the caller counts the line as undecodable. #>
    param([byte[]]$B, [int]$Pos, [int]$Len)
    # trailing NUL bytes are preallocated padding (tinyget.mem.log), not content
    while (($Len -gt 0) -and ($B[$Pos + $Len - 1] -eq 0)) { $Len-- }
    if (($Len -gt 0) -and ($B[$Pos + $Len - 1] -eq 13)) { $Len-- }
    if ($Len -le 0) { return @{ Text = ''; Ok = $true; Nul = $false } }
    $nul = ([Array]::IndexOf($B, [byte]0, $Pos, $Len) -ge 0)
    if (-not $nul) {
        try { return @{ Text = $script:Utf8Strict.GetString($B, $Pos, $Len); Ok = $true; Nul = $false } } catch { }
    }
    return @{ Text = $script:Latin1.GetString($B, $Pos, $Len); Ok = $false; Nul = $nul }
}

function Get-LlDelta {
    <# Elapsed seconds from $A to $B (year-less @{ Mo; D; Sod }), assuming the same year, computed for a common and a
       leap year. Returns @{ Min; Max }. 02-29 exists only in a leap year. #>
    param($A, $B)
    $vals = @()
    foreach ($leap in @($false, $true)) {
        if ((-not $leap) -and ((($A.Mo -eq 2) -and ($A.D -eq 29)) -or (($B.Mo -eq 2) -and ($B.D -eq 29)))) { continue }
        $cum = if ($leap) { $script:CumLeap } else { $script:CumCommon }
        $da = $cum[$A.Mo - 1] + $A.D; $db = $cum[$B.Mo - 1] + $B.D
        $vals += ((($db - $da) * 86400.0) + ($B.Sod - $A.Sod))
    }
    return @{ Min = ($vals | Measure-Object -Minimum).Minimum; Max = ($vals | Measure-Object -Maximum).Maximum }
}

function Test-LlWithin {
    <# $B is 0..Max seconds after $A for EVERY possible year (no year-dependent result). #>
    param($A, $B, [double]$Max)
    $d = Get-LlDelta $A $B
    return (($d.Min -ge 0) -and ($d.Max -le $Max))
}

function Test-LlAllNul { param([byte[]]$B, [int]$Pos, [int]$Len) for ($i = $Pos; $i -lt $Pos + $Len; $i++) { if ($B[$i] -ne 0) { return $false } }; return $true }

function Test-NikkeBundleUrl {
    <# exact IOC host (userinfo / port / trailing dot removed) AND IOC path prefix; no decoding, no DNS. #>
    param([string]$Authority, [string]$Rest)
    $h = $Authority
    $at = $h.LastIndexOf('@'); if ($at -ge 0) { $h = $h.Substring($at + 1) }
    $h = [regex]::Replace($h, ':[0-9]{0,5}$', '').TrimEnd('.').ToLowerInvariant()
    if ($h -cne $script:BundleHost) { return $false }
    if (-not $Rest.StartsWith('/')) { return $false }
    return $script:Rx.BundlePath.IsMatch($Rest)
}

# ================================================================ debug.log (A01 / B2)
function Get-NikkeDebugLogAnalysis {
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [byte[]]$Bytes, [int]$MaxLines = 0)
    if ($MaxLines -le 0) { $MaxLines = $script:MaxLines }
    $r = @{
        Status = 'parsed'; Lines = 0; Timestamped = 0; Undecodable = 0; BinaryLines = 0; BoundaryCandidates = 0
        Counts = @{ registered = 0; started = 0; eio = 0; startup_failed_other = 0; adopted = 0; resuming = 0; lua_downloaded = 0 }
        EventsInUndecodable = 0; FollowUpWithoutRegistered = 0
        Launches = (New-Object System.Collections.ArrayList)
    }
    $n = $Bytes.Length
    if ($n -eq 0) { $r.Status = 'empty'; return $r }
    $enc = Get-LlEncoding $Bytes
    if ($enc.Kind -cne 'utf8') { $r.Status = 'unsupported_encoding'; return $r }

    $events = New-Object System.Collections.ArrayList   # @{ Kind; Sec; Seg; Line }
    $tsLines = New-Object System.Collections.ArrayList  # @{ Sec; Seg } of every timestamped line (for 'closed')
    $pos = $enc.Offset; $seg = 0; $prev = $null
    while ($pos -lt $n) {
        $nl = [Array]::IndexOf($Bytes, [byte]10, $pos)
        $end = if ($nl -ge 0) { $nl } else { $n }
        $r.Lines++
        if ($r.Lines -gt $MaxLines) { $r.Status = 'limit_reached'; break }
        $ln = Get-LlLine $Bytes $pos ($end - $pos)
        if (-not $ln.Ok) { $r.Undecodable++; if ($ln.Nul) { $r.BinaryLines++ } }
        $t = $ln.Text
        $sec = $null
        $m = $script:Rx.DbgTs.Match($t)
        if ($m.Success) {
            $mo = [int]$m.Groups[1].Value; $d = [int]$m.Groups[2].Value
            $ms = 0; if ($m.Groups[6].Success) { $ms = [int]($m.Groups[6].Value.PadRight(3, '0').Substring(0, 3)) }
            $hh = [int]$m.Groups[3].Value; $mi = [int]$m.Groups[4].Value; $ss = [int]$m.Groups[5].Value
            if (($mo -ge 1) -and ($mo -le 12) -and ($d -ge 1) -and ($d -le $script:MonthMaxLeap[$mo - 1]) -and ($hh -le 23) -and ($mi -le 59) -and ($ss -le 59)) {
                $sec = @{ Mo = $mo; D = $d; Sod = ($hh * 3600.0) + ($mi * 60) + $ss + ($ms / 1000.0) }
                $r.Timestamped++
                if ($null -ne $prev) {
                    # year-dependent (end of February), backwards (> 2 s, incl. a year wrap) or > 30 min: boundary candidate
                    $dt = Get-LlDelta $prev $sec
                    if (($dt.Min -ne $dt.Max) -or ($dt.Min -lt (-1 * $script:BackwardToleranceSeconds)) -or ($dt.Max -gt $script:BoundaryGapSeconds)) { $seg++; $r.BoundaryCandidates++ }
                }
                $prev = $sec
                [void]$tsLines.Add(@{ Sec = $sec; Seg = $seg })
            }
        }
        if (($t.IndexOf('k2f', [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($t.IndexOf('agent', [StringComparison]::OrdinalIgnoreCase) -ge 0) -or
            ($t.IndexOf('startup', [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($t.IndexOf('adopted', [StringComparison]::OrdinalIgnoreCase) -ge 0) -or
            ($t.IndexOf('resuming', [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($t.IndexOf('lua', [StringComparison]::OrdinalIgnoreCase) -ge 0)) {
            $kind = $null
            if ($script:Rx.Registered.IsMatch($t)) { $kind = 'registered' }
            elseif ($script:Rx.Started.IsMatch($t)) { $kind = 'started' }
            elseif ($script:Rx.Eio.IsMatch($t)) { $kind = 'eio' }
            elseif ($script:Rx.StartFail.IsMatch($t)) { $kind = 'startup_failed_other' }
            elseif ($script:Rx.Adopted.IsMatch($t)) { $kind = 'adopted' }
            elseif ($script:Rx.Resuming.IsMatch($t)) { $kind = 'resuming' }
            elseif ($script:Rx.LuaDl.IsMatch($t)) { $kind = 'lua_downloaded' }
            if ($null -ne $kind) {
                $r.Counts[$kind]++
                if (-not $ln.Ok) { $r.EventsInUndecodable++ }
                [void]$events.Add(@{ Kind = $kind; Sec = $sec; Seg = $seg; TsIndex = ($tsLines.Count - 1); HasTs = ($null -ne $sec) })
            }
        }
        if ($nl -lt 0) { break }
        $pos = $nl + 1
    }

    # launches
    $regIdx = @(); for ($i = 0; $i -lt $events.Count; $i++) { if ($events[$i].Kind -ceq 'registered') { $regIdx += $i } }
    for ($i = 0; $i -lt $events.Count; $i++) {
        if ($events[$i].Kind -ceq 'registered') { break }
        if (@('started', 'eio') -ccontains $events[$i].Kind) { $r.FollowUpWithoutRegistered++ }
    }
    for ($k = 0; $k -lt $regIdx.Count; $k++) {
        $ri = $regIdx[$k]; $reg = $events[$ri]
        $stop = $events.Count; if ($k + 1 -lt $regIdx.Count) { $stop = $regIdx[$k + 1] }
        $L = @{ StartedSame = $false; EioSame = $false; StartedFirst = $null; StartFailOther = $false; Adopted = $false; Resuming = $false; LuaBefore = $false; Uncertain = $false; Outcome = 'uncertain' }
        # "lua downloaded to" directly before this registered (same segment, within the window) - auxiliary only
        for ($j = $ri - 1; $j -ge 0; $j--) {
            $e = $events[$j]
            if ($e.Kind -ceq 'registered') { break }
            if (($e.Kind -ceq 'lua_downloaded') -and $reg.HasTs -and $e.HasTs -and ($e.Seg -eq $reg.Seg) -and (Test-LlWithin $e.Sec $reg.Sec $script:SameLaunchMaxSeconds)) { $L.LuaBefore = $true }
        }
        for ($j = $ri + 1; $j -lt $stop; $j++) {
            $e = $events[$j]
            $same = $reg.HasTs -and $e.HasTs -and ($e.Seg -eq $reg.Seg) -and (Test-LlWithin $reg.Sec $e.Sec $script:SameLaunchMaxSeconds)
            switch -CaseSensitive ($e.Kind) {
                'started'  { if ($same) { $L.StartedSame = $true } else { $L.Uncertain = $true } }
                'eio'      { if ($same) { $L.EioSame = $true } else { $L.Uncertain = $true } }
                'startup_failed_other' { if ($same) { $L.StartFailOther = $true } }
                'adopted'  { if ($same) { $L.Adopted = $true } }
                'resuming' { if ($same) { $L.Resuming = $true } }
            }
        }
        # started AND EIO in one window: the order alone cannot tell which state the agent reached -> conflicting
        if ($L.StartedSame -and $L.EioSame) { $L.Outcome = 'conflicting' }
        elseif ($L.StartedSame) { $L.Outcome = 'agent_started' }
        elseif ($L.EioSame) { $L.Outcome = 'startup_failed_eio' }
        elseif ($L.Uncertain -or $L.StartFailOther -or (-not $reg.HasTs)) { $L.Outcome = 'uncertain' }
        else {
            # closed only if the log visibly continues beyond the window inside this file
            $closed = $false
            for ($q = $reg.TsIndex + 1; $q -lt $tsLines.Count; $q++) {
                $tl = $tsLines[$q]
                if (($tl.Seg -ne $reg.Seg) -or ((Get-LlDelta $reg.Sec $tl.Sec).Min -gt $script:SameLaunchMaxSeconds)) { $closed = $true; break }
            }
            if ($closed) { $L.Outcome = 'no_follow_up' } else { $L.Outcome = 'uncertain' }
        }
        [void]$r.Launches.Add($L)
    }
    return $r
}

# ================================================================ tinyget (A02 / B3)
function Get-NikkeTinygetAnalysis {
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [byte[]]$Bytes, [int]$MaxLines = 0)
    if ($MaxLines -le 0) { $MaxLines = $script:MaxLines }
    $r = @{
        Status = 'parsed'; Lines = 0; Timestamped = 0; Undecodable = 0; BinaryLines = 0; PaddingLines = 0; Segments = 0; BinaryHeader = $false; LuaJitMagic = $false
        BundleLinesWithoutTaskId = 0; TaskLines = 0
        Tasks = (New-Object System.Collections.ArrayList)   # bundle tasks only
    }
    $n = $Bytes.Length
    if ($n -eq 0) { $r.Status = 'empty'; return $r }
    # a file that starts with LuaJIT bytecode magic is not a log (possible payload, P2-04, not implemented here)
    if (($n -ge 3) -and ($Bytes[0] -eq 0x1B) -and ($Bytes[1] -eq 0x4C) -and ($Bytes[2] -eq 0x4A)) { $r.Status = 'not_a_log'; $r.LuaJitMagic = $true; return $r }
    $enc = Get-LlEncoding $Bytes
    if ($enc.Kind -cne 'utf8') { $r.Status = 'unsupported_encoding'; return $r }

    $tasks = @{}   # key "seg|comp|id" -> state
    $order = New-Object System.Collections.ArrayList
    $pos = $enc.Offset; $seg = 0; $prev = $null; $lineNo = 0
    while ($pos -lt $n) {
        $nl = [Array]::IndexOf($Bytes, [byte]10, $pos)
        $end = if ($nl -ge 0) { $nl } else { $n }
        $len = $end - $pos
        $lineNo++; $r.Lines++
        if ($r.Lines -gt $MaxLines) { $r.Status = 'limit_reached'; break }
        if (($len -gt 0) -and (Test-LlAllNul $Bytes $pos $len)) { $r.PaddingLines++; if ($nl -lt 0) { break }; $pos = $nl + 1; continue }   # preallocated padding
        $ln = Get-LlLine $Bytes $pos $len
        $t = $ln.Text
        if (-not $ln.Ok) {
            if (($lineNo -eq 1) -and $ln.Nul) { $r.BinaryHeader = $true } else { $r.Undecodable++; if ($ln.Nul) { $r.BinaryLines++ } }
        }
        if ($t.StartsWith('LOG format:')) { $seg++; $prev = $null }
        $m = $script:Rx.TgTs.Match($t)
        $ts = $null
        if ($m.Success) {
            try {
                $ms = 0; if ($m.Groups[7].Success) { $ms = [int]($m.Groups[7].Value.PadRight(3, '0').Substring(0, 3)) }
                $dt = [datetime]::new([int]$m.Groups[1].Value, [int]$m.Groups[2].Value, [int]$m.Groups[3].Value, [int]$m.Groups[4].Value, [int]$m.Groups[5].Value, [int]$m.Groups[6].Value, $ms)
                $r.Timestamped++
                if (($null -ne $prev) -and (($dt - $prev).TotalSeconds -lt (-1 * $script:BackwardToleranceSeconds))) { $seg++ }
                $prev = $dt; $ts = $m.Value
            } catch { $ts = $null }
        }
        $idm = $script:Rx.TaskId.Match($t)
        if (-not $idm.Success) { $idm = $script:Rx.TaskEq.Match($t) }
        $um = $script:Rx.Url.Match($t)
        $isBundle = $um.Success -and (Test-NikkeBundleUrl $um.Groups[1].Value $um.Groups[2].Value)
        if (-not $idm.Success) { if ($isBundle) { $r.BundleLinesWithoutTaskId++ }; if ($nl -lt 0) { break }; $pos = $nl + 1; continue }
        $r.TaskLines++
        $comp = 'other'
        $hm = $script:Rx.TgHeader.Match($t)
        if ($hm.Success) {
            $file = $hm.Groups[1].Value.ToLowerInvariant(); $func = $hm.Groups[2].Value
            $tinyFunc = $func.StartsWith('tiny_downloader::', [StringComparison]::Ordinal)
            $cgiFunc = $func.StartsWith('CGIMgr::', [StringComparison]::Ordinal) -or $func.StartsWith('CGICurl::', [StringComparison]::Ordinal)
            $tinyFile = ($script:TinyFiles -ccontains $file); $cgiFile = ($script:CgiFiles -ccontains $file)
            if ($tinyFunc -and (-not $cgiFunc) -and (-not $cgiFile)) { $comp = 'tiny' }
            elseif ($cgiFunc -and (-not $tinyFunc) -and (-not $tinyFile)) { $comp = 'cgi' }
        }
        $key = [string]$seg + '|' + $comp + '|' + $idm.Groups[1].Value
        if (-not $tasks.ContainsKey($key)) {
            $tasks[$key] = @{ Bundle = $false; Add = $false; Perform = $false; Odr = $false; OdrRes0 = $false; OdrResNz = $false; OdrOk = $false; ErrNz = $false; TotNz = $false; TotZero = $false
                CurlErr = $false; TaskResNz = $false; TaskRes0 = $false; FirstTs = $ts; DedupKey = $null; Id = $idm.Groups[1].Value; Comp = $comp }
            [void]$order.Add($key)
        }
        $s = $tasks[$key]
        if ($isBundle) { $s.Bundle = $true }
        if ($script:Rx.AddTask.IsMatch($t)) { $s.Add = $true; if ($null -ne $ts) { $s.FirstTs = $ts } }
        if ($script:Rx.Perform.IsMatch($t)) { $s.Perform = $true }
        if ($script:Rx.CurlErr.IsMatch($t)) { $s.CurlErr = $true }
        $isOdr = $script:Rx.Odr.IsMatch($t); $isTr = $script:Rx.TaskResult.IsMatch($t)
        if ($isOdr -or $isTr) {
            $res = $script:Rx.Result.Match($t); $ec = $script:Rx.ErrCode.Match($t)
            if ($ec.Success -and ([long]$ec.Groups[1].Value -ne 0)) { $s.ErrNz = $true }
            if ($isOdr) {
                $s.Odr = $true
                if ($res.Success) { if ([long]$res.Groups[1].Value -eq 0) { $s.OdrRes0 = $true } else { $s.OdrResNz = $true } }
                $tot = $script:Rx.Total.Match($t)
                if ($tot.Success) { if ([decimal]$tot.Groups[1].Value -gt 0) { $s.TotNz = $true } else { $s.TotZero = $true } }
                # PR10-P1: result=0 and total>0 must be in the SAME result record (not pieced together from two lines)
                if ($res.Success -and $tot.Success -and ([long]$res.Groups[1].Value -eq 0) -and ([decimal]$tot.Groups[1].Value -gt 0)) { $s.OdrOk = $true }
            }
            elseif ($res.Success) { if ([long]$res.Groups[1].Value -eq 0) { $s.TaskRes0 = $true } else { $s.TaskResNz = $true } }
        }
        if ($nl -lt 0) { break }
        $pos = $nl + 1
    }
    $r.Segments = $seg + 1
    foreach ($key in $order) {
        $s = $tasks[$key]
        if (-not $s.Bundle) { continue }
        $fail = $s.CurlErr -or $s.OdrResNz -or $s.ErrNz -or $s.TotZero -or $s.TaskResNz
        $full = $s.Perform -and $s.OdrOk
        # PR10-P0 / LL-R05: success AND failure are judged for the known tiny_downloader component only. In a cgi / other
        # task neither meaning is known: any outcome-related signal -> incomplete, otherwise request_only.
        if ($s.Comp -cne 'tiny') {
            if ($fail -or $s.Perform -or $s.Odr -or $s.TaskRes0) { $state = 'incomplete' } else { $state = 'request_only' }
        }
        elseif ($full -and (-not $fail)) { $state = 'success' }
        elseif ($full -and $fail) { $state = 'conflicting' }
        elseif ($fail) { $state = 'failed' }
        elseif ($s.Perform -or $s.Odr) { $state = 'incomplete' }
        else { $state = 'request_only' }
        $s.State = $state
        $s.DedupKey = $s.Comp + '|' + $s.Id + '|' + [string]$s.FirstTs
        [void]$r.Tasks.Add($s)
    }
    return $r
}

Export-ModuleMember -Function Get-NikkeDebugLogAnalysis, Get-NikkeTinygetAnalysis, Test-NikkeBundleUrl
