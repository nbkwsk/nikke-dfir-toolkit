#Requires -Version 5.1
<#
  Unit tests for parser/src/LauncherLogs.psm1 (P2: debug.log B2 / tinyget B3). Synthetic data only
  (LauncherLogFixture.ps1 and in-memory byte arrays); no file outside this repository is read, nothing is written.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-LauncherLogs.ps1
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
Import-Module ([IO.Path]::Combine((Split-Path -Parent $here), 'src', 'LauncherLogs.psm1')) -Force -DisableNameChecking
. ([IO.Path]::Combine($here, 'LauncherLogFixture.ps1'))

$script:Pass = 0; $script:Fail = 0
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '')
    if ($Cond) { $script:Pass++; Write-Output ('PASS    ' + $Id + ' ' + $Name) } else { $script:Fail++; Write-Output ('FAIL    ' + $Id + ' ' + $Name + ' | ' + $Detail) } }
$utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false
function B { param([string]$S) return , $utf8.GetBytes($S) }
function Join-B { param([object[]]$Parts) $ms = New-Object IO.MemoryStream; foreach ($p in $Parts) { $b = [byte[]]$p; $ms.Write($b, 0, $b.Length) }; return , $ms.ToArray() }
function D { param([string]$S) return (Get-NikkeDebugLogAnalysis -Bytes (B $S)) }
function T { param([string]$S) return (Get-NikkeTinygetAnalysis -Bytes (B $S)) }
function Outcomes { param($A) return (@($A.Launches | ForEach-Object { $_.Outcome }) -join ',') }
function States { param($A) return (@($A.Tasks | ForEach-Object { $_.State }) -join ',') }

# ---------------------------------------------------------------- 1. B2 events in the real layout
$a = D (Get-LlFixDebugAttack)
Check 'LL01' 'B2 attack sequence (real layout, CONSOLE lines): registered/adopted/started/lua counted once each, one launch = agent_started, lua directly before' (($a.Status -ceq 'parsed') -and ($a.Counts.registered -eq 1) -and ($a.Counts.adopted -eq 1) -and ($a.Counts.started -eq 1) -and ($a.Counts.lua_downloaded -eq 1) -and ((Outcomes $a) -ceq 'agent_started') -and $a.Launches[0].LuaBefore -and $a.Launches[0].Adopted) ((Outcomes $a) + ' ' + ($a.Counts | Out-String))
Check 'LL01b' 'generic lines are not events (FETCH_LIST, "startup already in progress", Srv_DownloadFile)' (($a.Counts.startup_failed_other -eq 0) -and ($a.Counts.eio -eq 0) -and ($a.Timestamped -eq 10) -and ($a.Lines -eq 10)) ('' + $a.Timestamped)
$e = D (Get-LlFixDebugEio)
Check 'LL02' 'registered then EIO in the same launch (no started): startup_failed_eio' (((Outcomes $e) -ceq 'startup_failed_eio') -and ($e.Counts.eio -eq 1) -and ($e.Counts.startup_failed_other -eq 0)) (Outcomes $e)
$two = D (Get-LlFixDebugTwoLaunches)
Check 'LL03' 'two launches across a year wrap (time goes back): each started in its own launch; resuming counted' (((Outcomes $two) -ceq 'agent_started,agent_started') -and ($two.Counts.resuming -eq 1) -and ($two.BoundaryCandidates -ge 1)) (Outcomes $two)

# ---------------------------------------------------------------- 9. session boundary unknown
$g = D (Get-LlFixDebugGap)
Check 'LL04' 'started only after a 2 h gap (boundary candidate): launch uncertain, never agent_started' (((Outcomes $g) -ceq 'uncertain') -and ($g.BoundaryCandidates -eq 1)) (Outcomes $g)
$w = D (Get-LlFixDebugEndsInWindow)
Check 'LL05' 'registered is the last line (log ends inside the window): uncertain, not a failure' ((Outcomes $w) -ceq 'uncertain') (Outcomes $w)
$c = D (Get-LlFixDebugNoFollowUp)
Check 'LL06' 'registered, the log continues > 600 s without started/EIO: no_follow_up (closed launch)' ((Outcomes $c) -ceq 'no_follow_up') (Outcomes $c)
$sf = D (Get-LlFixDebugStartedFirst)
Check 'LL07' 'started before any registered line: no launch, counted as follow-up without registered' (($sf.Launches.Count -eq 0) -and ($sf.FollowUpWithoutRegistered -eq 1)) ('' + $sf.FollowUpWithoutRegistered)
$noTs = D ("k2f_chan registered`nagent started as FIXTURE-PC-NAME-7Q`n")
Check 'LL08' 'lines without timestamps: events counted but the launch is uncertain (no time order)' (((Outcomes $noTs) -ceq 'uncertain') -and ($noTs.Counts.registered -eq 1)) (Outcomes $noTs)
$late = D (Join-LlLines @((Get-LlDbg '1101/100000.000' 'k2f_chan registered'), (Get-LlDbg '1101/101500.000' 'agent started as FIXTURE-PC-NAME-7Q'), (Get-LlDbg '1101/103000.000' 'x')))
Check 'LL09' 'started 15 min after registered (outside the 600 s window, no gap > 30 min): uncertain' ((Outcomes $late) -ceq 'uncertain') (Outcomes $late)
$longHdr = D ("[1234:5678:1101/100000.000:INFO:CONSOLE(1)] `"k2f_chan registered`", source:  (1)`n[1234:5678:1101/100000.100:INFO:CONSOLE(1)] `"agent started as X`", source:  (1)`n[1234:5678:1101/101500.000:INFO:a.cc(1)] y`n")
Check 'LL10' 'Chromium long header form [pid:tid:MMDD/...] also parsed' (((Outcomes $longHdr) -ceq 'agent_started') -and ($longHdr.Timestamped -eq 3)) (Outcomes $longHdr)

# ---------------------------------------------------------------- 8. invalid UTF-8 (CP932 bytes) lines
$cp = [byte[]](0x83, 0x65, 0x83, 0x58, 0x83, 0x67)   # invented katakana in CP932 (not UTF-8)
$bytes = Join-B @((B '[0609/143133.435:ERROR:component_installer.cc(349)] Failed to apply: '), $cp, (B "`n"),
    (B '[1102/090000.050:INFO:CONSOLE(1)] "k2f_chan registered", source:  (1)'), (B "`n"),
    (B '[1102/090000.300:INFO:CONSOLE(1)] "startup failed: EIO: invalid UTF-8 in string C:\Users\'), $cp, (B '", source:  (1)'), (B "`n"),
    (B "[1102/091500.000:INFO:a.cc(1)] later`n"))
$u = Get-NikkeDebugLogAnalysis -Bytes $bytes
Check 'LL11' 'invalid UTF-8 lines are counted (not replaced) and still searched byte-exactly: EIO with CP932 bytes found, timestamp kept' (($u.Undecodable -eq 2) -and ($u.EventsInUndecodable -eq 1) -and ((Outcomes $u) -ceq 'startup_failed_eio') -and ($u.Timestamped -eq 4)) ('undec=' + $u.Undecodable + ' ' + (Outcomes $u))
$bom = Get-NikkeDebugLogAnalysis -Bytes (Join-B @([byte[]](0xEF, 0xBB, 0xBF), (B (Get-LlFixDebugAttack))))
Check 'LL12' 'UTF-8 BOM accepted' (((Outcomes $bom) -ceq 'agent_started') -and ($bom.Undecodable -eq 0)) (Outcomes $bom)
$u16 = Get-NikkeDebugLogAnalysis -Bytes (Join-B @([byte[]](0xFF, 0xFE), ([Text.Encoding]::Unicode.GetBytes("k2f_chan registered`n"))))
$u16b = Get-NikkeDebugLogAnalysis -Bytes ([Text.Encoding]::Unicode.GetBytes(('[1101/100000.000:INFO:CONSOLE(1)] "k2f_chan registered", source:  (1)' + "`n") * 4))
Check 'LL13' 'UTF-16 (with and without BOM): unsupported_encoding, nothing counted' (($u16.Status -ceq 'unsupported_encoding') -and ($u16b.Status -ceq 'unsupported_encoding') -and ($u16.Counts.registered -eq 0)) ($u16.Status + ',' + $u16b.Status)
$crlf = D ((Get-LlFixDebugAttack).Replace("`n", "`r`n"))
Check 'LL14' 'CRLF line ends: same result' (((Outcomes $crlf) -ceq 'agent_started') -and ($crlf.Undecodable -eq 0)) (Outcomes $crlf)
$lim = Get-NikkeDebugLogAnalysis -Bytes (B (Get-LlFixDebugAttack)) -MaxLines 3
Check 'LL15' 'line cap: limit_reached, events after the cap are not claimed' (($lim.Status -ceq 'limit_reached') -and ($lim.Counts.registered -eq 0)) $lim.Status
$empty = Get-NikkeDebugLogAnalysis -Bytes ([byte[]]@())
Check 'LL16' 'empty file: empty, no launch' (($empty.Status -ceq 'empty') -and ($empty.Launches.Count -eq 0)) $empty.Status

# ---------------------------------------------------------------- 10. no attack
$n = D (Get-LlFixDebugBenign)
Check 'LL17' 'benign debug.log: no event, no launch ("user agent", FETCH_LIST, broker errors ignored)' (($n.Launches.Count -eq 0) -and (($n.Counts.Values | Measure-Object -Sum).Sum -eq 0)) (($n.Counts | Out-String))

# ---------------------------------------------------------------- 2/3. tinyget: task / task_id, IOC on several lines
$t = T (Get-LlFixTinyAttack)
Check 'LL20' 'B3 real layout: task_id= / task_id: / task= of one tiny_downloader task correlated -> ONE bundle task, success' (($t.Tasks.Count -eq 1) -and ((States $t) -ceq 'success') -and $t.Tasks[0].Add -and $t.Tasks[0].Perform -and $t.Tasks[0].OdrRes0 -and $t.Tasks[0].TotNz) (States $t)
Check 'LL21' 'the IOC url appears on 5 lines of that task: still one task (url count != download count)' (($t.Tasks.Count -eq 1) -and ($t.BundleLinesWithoutTaskId -eq 0)) ('' + $t.Tasks.Count)
Check 'LL22' 'binary file header line recognised (not counted as undecodable); CGI result=1 / result=0 never attached to the bundle task' ($t.BinaryHeader -and ($t.Undecodable -eq 0) -and ($t.Tasks[0].Comp -ceq 'tiny')) ('hdr=' + $t.BinaryHeader + ' undec=' + $t.Undecodable)

# ---------------------------------------------------------------- 4/6/7. mixed tasks, missing completion, success/failure/unknown
$m = T (Get-LlFixTinyMixed)
Check 'LL23' 'mixed tasks: other-url success is not a bundle task; bundle tasks = failed, request_only, incomplete (no cross-task linking)' ((States $m) -ceq 'failed,request_only,incomplete') (States $m)
Check 'LL24' 'failure signals (curl_error, result=2, error_code=7, total=0) recognised' ($m.Tasks[0].CurlErr -and $m.Tasks[0].OdrResNz -and $m.Tasks[0].ErrNz -and $m.Tasks[0].TotZero) ''
$ok = T ((Get-LlTgHeader) + (Join-LlLines ((Get-LlTgBundleTask '2147483648' '12:00:30.000' 'success') + (Get-LlTgBundleTask '2147483649' '12:00:40.000' 'failed'))))
Check 'LL25' 'success and failure in different tasks stay separate: success,failed' ((States $ok) -ceq 'success,failed') (States $ok)
$conf = T ((Get-LlTgHeader) + (Join-LlLines ((Get-LlTgBundleTask '2147483648' '12:00:30.000' 'success') + @((Get-LlTg '12:00:31.000' '103' 'download_task.cpp(519)' 'tiny_downloader::DownloadTask::OnDownloadResult' ('OnDownloadResult, task=2147483648, result=2, error_code=0, total=0, url=' + $script:LlBundle))))))
Check 'LL26' 'success and failure signals in the SAME task: conflicting (not success)' ((States $conf) -ceq 'conflicting') (States $conf)
$tot = T ((Get-LlTgHeader) + (Join-LlLines @(
            (Get-LlTg '12:00:30.000' '100' 'tiny_downloader.cpp(103)' 'tiny_downloader::TinyDownloader::AddTask' ('add task, task_id=7, url=' + $script:LlBundle)),
            (Get-LlTg '12:00:31.000' '103' 'download_task.cpp(519)' 'tiny_downloader::DownloadTask::OnDownloadResult' ('OnDownloadResult, task=7, result=0, error_code=0, total=205135, url=' + $script:LlBundle)))))
Check 'LL27' 'OnDownloadResult result=0 total>0 WITHOUT curl perform success: incomplete, not success (total>0 alone is not enough)' ((States $tot) -ceq 'incomplete') (States $tot)

# ---------------------------------------------------------------- 5. AddTask missing
$na = T (Get-LlFixTinyNoAdd)
Check 'LL28' 'AddTask missing but perform success + OnDownloadResult result=0 total>0 with the IOC url in the same task: success (design A02 list), Add=false' (((States $na) -ceq 'success') -and (-not $na.Tasks[0].Add)) (States $na)
$nt = T (Get-LlFixTinyNoTaskId)
Check 'LL29' 'IOC url on lines without any task id: no task, counted as uncorrelated' (($nt.Tasks.Count -eq 0) -and ($nt.BundleLinesWithoutTaskId -eq 2)) ('' + $nt.BundleLinesWithoutTaskId)
$oh = T (Get-LlFixTinyOtherHost)
Check 'LL30' 'IOC text in another host path / query: not a bundle task (host + path rule)' (($oh.Tasks.Count -eq 0) -and ($oh.BundleLinesWithoutTaskId -eq 0)) ('' + $oh.Tasks.Count)
$mem = T (Get-LlFixTinyMemReuse)
Check 'LL31' 'tinyget.mem.log: older tail (time goes back) is a new segment; the reused id is NOT linked to the current success (bundle request_only only); NUL padding ignored' (((States $mem) -ceq 'request_only') -and ($mem.Segments -ge 3) -and ($mem.Undecodable -eq 0)) ((States $mem) + ' seg=' + $mem.Segments)
Check 'LL32' 'de-duplication key differs for the same id in different segments/times' ($mem.Tasks[0].DedupKey -cne ('tiny|2147483648|[2026-11-01 13:00:10.000')) $mem.Tasks[0].DedupKey
$lj = Get-NikkeTinygetAnalysis -Bytes (Join-B @([byte[]](0x1B, 0x4C, 0x4A, 0x01, 0x02), (B 'harmless placeholder bytes, not a payload')))
Check 'LL33' 'a file in the tinyget folder starting with LuaJIT magic is not parsed as a log (not_a_log; never executed)' (($lj.Status -ceq 'not_a_log') -and $lj.LuaJitMagic) $lj.Status
$tb = T (Get-LlFixTinyBenign)
Check 'LL34' 'benign tinyget (CGI traffic + a normal download): no bundle task' (($tb.Tasks.Count -eq 0) -and ($tb.BundleLinesWithoutTaskId -eq 0)) ('' + $tb.Tasks.Count)
$t16 = Get-NikkeTinygetAnalysis -Bytes (Join-B @([byte[]](0xFF, 0xFE), ([Text.Encoding]::Unicode.GetBytes((Get-LlFixTinyAttack)))))
Check 'LL35' 'UTF-16 tinyget: unsupported_encoding' ($t16.Status -ceq 'unsupported_encoding') $t16.Status
$tl = Get-NikkeTinygetAnalysis -Bytes (B (Get-LlFixTinyAttack)) -MaxLines 5
Check 'LL36' 'tinyget line cap: limit_reached, the bundle task beyond the cap is not claimed' (($tl.Status -ceq 'limit_reached') -and ($tl.Tasks.Count -eq 0)) $tl.Status

# ---------------------------------------------------------------- bundle URL rule
$bu = @(
    @('analytics.insightjs.com', '/comm/assets/insight.bundle', $true), @('ANALYTICS.insightjs.com:443', '/comm/assets/insight.bundle?v=1', $true),
    @('analytics.insightjs.com', '/comm/assets/insight.bundle.', $true), @('evil.example.invalid', '/analytics.insightjs.com/comm/assets/insight.bundle', $false),
    @('analytics.insightjs.com.example.invalid', '/comm/assets/insight.bundle', $false), @('analytics.insightjs.com@evil.example.invalid', '/comm/assets/insight.bundle', $false),
    @('analytics.insightjs.com', '/comm/assets/insight.bundlex', $false))
$bad = 0; foreach ($x in $bu) { if ((Test-NikkeBundleUrl $x[0] $x[1]) -ne $x[2]) { $bad++ } }
Check 'LL37' 'bundle url = exact IOC host + path prefix' ($bad -eq 0) ('mismatches=' + $bad)

# ---------------------------------------------------------------- P2-R01: year-less month/day arithmetic
function Two { param([string]$T1, [string]$T2, [string]$K2 = 'agent started as FIXTURE-PC-NAME-7Q', [string]$Tail = '')
    $l = @((Get-LlDbg $T1 'k2f_chan registered'), (Get-LlDbg $T2 $K2))
    if ($Tail) { $l += (Get-LlDbg $Tail 'x') }
    return (D (Join-LlLines $l)) }
$x = Two '0430/235959.900' '0501/000000.100' -Tail '0501/003100.000'
Check 'LL41' 'R01: 04-30 23:59:59.900 -> 05-01 00:00:00.100 is 0.2 s (30-day month), not a gap: agent_started, no boundary' (((Outcomes $x) -ceq 'agent_started') -and ($x.BoundaryCandidates -eq 1)) ((Outcomes $x) + ' b=' + $x.BoundaryCandidates)
$x = Two '0131/235959.900' '0201/000000.100'
Check 'LL42' 'R01: 01-31 -> 02-01 across midnight (31-day month): agent_started, no boundary' (((Outcomes $x) -ceq 'agent_started') -and ($x.BoundaryCandidates -eq 0)) ((Outcomes $x) + ' b=' + $x.BoundaryCandidates)
$x = Two '0228/235959.900' '0301/000000.100'
Check 'LL43' 'R01: 02-28 -> 03-01 depends on the (unknown) leap year: boundary candidate, launch uncertain (never assumed same)' (((Outcomes $x) -ceq 'uncertain') -and ($x.BoundaryCandidates -eq 1)) ((Outcomes $x) + ' b=' + $x.BoundaryCandidates)
$x = Two '0229/235959.000' '0301/000001.000'
Check 'LL44' 'R01: 02-29 exists only in a leap year -> 02-29 23:59:59 -> 03-01 00:00:01 is 2 s: agent_started' ((Outcomes $x) -ceq 'agent_started') (Outcomes $x)
$x = Two '1231/235959.900' '0101/000000.100'
Check 'LL45' 'R01: 12-31 -> 01-01 (year wrap or clock change cannot be told apart): boundary candidate, uncertain' (((Outcomes $x) -ceq 'uncertain') -and ($x.BoundaryCandidates -eq 1)) ((Outcomes $x) + ' b=' + $x.BoundaryCandidates)
$x = Two '1101/100000.000' '1101/103000.100'
Check 'LL46' 'R01: events really more than 30 min apart (1800.1 s): boundary candidate, uncertain' (((Outcomes $x) -ceq 'uncertain') -and ($x.BoundaryCandidates -eq 1)) ((Outcomes $x) + ' b=' + $x.BoundaryCandidates)
$x = Two '1101/100010.000' '1101/100007.000'
Check 'LL47' 'R01: time going back by more than 2 s: boundary candidate, uncertain' (((Outcomes $x) -ceq 'uncertain') -and ($x.BoundaryCandidates -eq 1)) ((Outcomes $x) + ' b=' + $x.BoundaryCandidates)
$x = Two '1101/100010.000' '1101/100009.000'
Check 'LL48' 'R01: going back by 1 s is not a boundary, but a started stamped before registered is still not placed (uncertain)' (((Outcomes $x) -ceq 'uncertain') -and ($x.BoundaryCandidates -eq 0)) ((Outcomes $x) + ' b=' + $x.BoundaryCandidates)
$x = D (Join-LlLines @((Get-LlDbg '0431/100000.000' 'k2f_chan registered'), (Get-LlDbg '0501/100000.100' 'agent started as X')))
Check 'LL49' 'R01: an impossible date (04-31) is not a timestamp: the launch has no time order -> uncertain' (((Outcomes $x) -ceq 'uncertain') -and ($x.Timestamped -eq 1)) ((Outcomes $x) + ' ts=' + $x.Timestamped)

# ---------------------------------------------------------------- P2-R04: started AND EIO in one launch
$x = D (Join-LlLines @((Get-LlDbg '1101/100000.000' 'k2f_chan registered'), (Get-LlDbg '1101/100000.100' 'agent started as FIXTURE-PC-NAME-7Q'),
        (Get-LlDbg '1101/100000.200' 'startup failed: EIO: invalid UTF-8 in string'), (Get-LlDbg '1101/102000.000' 'x')))
$y = D (Join-LlLines @((Get-LlDbg '1101/100000.000' 'k2f_chan registered'), (Get-LlDbg '1101/100000.100' 'startup failed: EIO: invalid UTF-8 in string'),
        (Get-LlDbg '1101/100000.200' 'agent started as FIXTURE-PC-NAME-7Q'), (Get-LlDbg '1101/102000.000' 'x')))
Check 'LL50' 'R04: started and EIO in the same launch window (either order): conflicting, neither wins' (((Outcomes $x) -ceq 'conflicting') -and ((Outcomes $y) -ceq 'conflicting')) ((Outcomes $x) + ',' + (Outcomes $y))

# ---------------------------------------------------------------- undecodable / binary content
$nulIn = Join-B @((B '[1101/100000.000:INFO:CONSOLE(1)] "k2f_chan'), [byte[]](0, 0), (B " registered`", source:  (1)`n"), (B "[1101/101500.000:INFO:a.cc(1)] y`n"))
$x = Get-NikkeDebugLogAnalysis -Bytes $nulIn
$pad = Get-NikkeDebugLogAnalysis -Bytes (Join-B @((B (Get-LlFixDebugAttack)), [byte[]](0, 0, 0, 0)))
Check 'LL51' 'NUL inside a line is binary content (BinaryLines=1, may hide a token); trailing NUL padding is not content' (($x.BinaryLines -eq 1) -and ($x.Counts.registered -eq 0) -and ($pad.BinaryLines -eq 0) -and ((Outcomes $pad) -ceq 'agent_started')) ('bin=' + $x.BinaryLines + ' pad=' + $pad.BinaryLines)

# ---------------------------------------------------------------- P2-R02: component identification
$cgiX = Get-LlTg '12:00:31.000' '101' 'cgi_curl.cpp(321)' 'CGICurl::ReqCGI' 'task=2147483648, curl perform success. url=https://api.example.invalid/v1/x'
$thrX = @((Get-LlTg '12:00:32.000' '105' 'thread.cpp(77)' 'TinyDL::Run' 'task_id=2147483648, curl perform success'),
    (Get-LlTg '12:00:33.000' '105' 'thread.cpp(78)' 'TinyDL::Run' 'OnDownloadResult, task_id=2147483648, result=0, error_code=0, total=205135'))
$mixX = Get-LlTg '12:00:34.000' '100' 'cgi_mgr.cpp(1)' 'tiny_downloader::TinyDownloader::FireEvent' 'OnTaskResult, task_id=2147483648, result=0, error_code=0'
$x = T ((Get-LlTgHeader) + (Join-LlLines ((Get-LlTgBundleTask '2147483648' '12:00:30.000' 'request_only') + @($cgiX) + $thrX + @($mixX))))
Check 'LL52' 'R02: same id 2147483648 in a CGI line, an unknown component (TinyDL thread lines) and a contradicting header (tiny function, cgi file): none joins the tiny bundle task (request_only, no perform/ODR)' (((States $x) -ceq 'request_only') -and (-not $x.Tasks[0].Perform) -and (-not $x.Tasks[0].Odr) -and ($x.Tasks[0].Comp -ceq 'tiny')) ((States $x) + ' perf=' + $x.Tasks[0].Perform)
$x = T ((Get-LlTgHeader) + (Join-LlLines @(
            (Get-LlTg '12:00:30.000' '100' 'thread.cpp(1)' 'TinyDL::Run' ('add task, task_id=9, url=' + $script:LlBundle)))))
Check 'LL53' 'R02: an unknown component is kept as other (not folded into tiny / cgi)' (($x.Tasks.Count -eq 1) -and ($x.Tasks[0].Comp -ceq 'other')) (@($x.Tasks | ForEach-Object { $_.Comp }) -join ',')

# ---------------------------------------------------------------- PR10-P0: success only from the known tiny_downloader component
function Get-TgFull { <# a full success-looking sequence (add, perform, ODR result=0 total>0, OnTaskResult 0) with the IOC url, any header #>
    param([string]$Id, [string]$File, [string]$Func, [string]$T0 = '12:00:30')
    return @(
        (Get-LlTg ($T0 + '.000') '100' $File $Func ('add task, task_id=' + $Id + ', url=' + $script:LlBundle)),
        (Get-LlTg ($T0 + '.100') '103' $File $Func ('task=' + $Id + ', curl perform success. url=' + $script:LlBundle)),
        (Get-LlTg ($T0 + '.200') '103' $File $Func ('OnDownloadResult, task=' + $Id + ', result=0, error_code=0, total=205135, url=' + $script:LlBundle)),
        (Get-LlTg ($T0 + '.300') '100' $File $Func ('OnTaskResult, task_id=' + $Id + ', result=0, error_code=0, url=' + $script:LlBundle))) }
$x = T ((Get-LlTgHeader) + (Join-LlLines (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'success')))
Check 'LL54' 'P0-1: a normal tiny_downloader bundle task stays success' (((States $x) -ceq 'success') -and ($x.Tasks[0].Comp -ceq 'tiny')) (States $x)
$x = T ((Get-LlTgHeader) + (Join-LlLines (Get-TgFull '1073741830' 'cgi_curl.cpp(321)' 'CGICurl::ReqCGI')))
Check 'LL55' 'P0-2: success signals with the IOC url only in a CGI task: request evidence kept (incomplete), never success' (((States $x) -ceq 'incomplete') -and ($x.Tasks[0].Comp -ceq 'cgi')) ((States $x) + ' ' + (@($x.Tasks | ForEach-Object { $_.Comp }) -join ','))
$x = T ((Get-LlTgHeader) + (Join-LlLines (Get-TgFull '9' 'thread.cpp(77)' 'TinyDL::Run')))
$y = T ((Get-LlTgHeader) + (Join-LlLines (Get-TgFull '10' 'cgi_mgr.cpp(1)' 'tiny_downloader::TinyDownloader::FireEvent')))
Check 'LL56' 'P0-3: success signals with the IOC url only in an unknown component (or a contradicting header): incomplete, never success' (((States $x) -ceq 'incomplete') -and ($x.Tasks[0].Comp -ceq 'other') -and ((States $y) -ceq 'incomplete') -and ($y.Tasks[0].Comp -ceq 'other')) ((States $x) + ',' + (States $y))
$x = T ((Get-LlTgHeader) + (Join-LlLines ((Get-LlTgBundleTask '2147483648' '12:00:30.000' 'incomplete') + (Get-TgFull '2147483648' 'cgi_curl.cpp(321)' 'CGICurl::ReqCGI' '12:00:31'))))
Check 'LL57' 'P0-4: same task id in tiny (perform only) and cgi (full success signals): not merged; tiny incomplete, cgi incomplete, no success' (((States $x) -ceq 'incomplete,incomplete') -and ((@($x.Tasks | ForEach-Object { $_.Comp }) -join ',') -ceq 'tiny,cgi')) ((States $x) + ' ' + (@($x.Tasks | ForEach-Object { $_.Comp }) -join ','))
$x = T ((Get-LlTgHeader) + (Join-LlLines (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'request_only')))
$y = T ((Get-LlTgHeader) + (Join-LlLines @((Get-LlTg '12:00:30.000' '100' 'cgi_mgr.cpp(389)' 'CGIMgr::AddCGITask' ('AddCGITask, task_id=1073741831, url=' + $script:LlBundle)))))
Check 'LL58' 'P0-5: IOC request only (tiny, and cgi): request_only kept' (((States $x) -ceq 'request_only') -and ((States $y) -ceq 'request_only')) ((States $x) + ',' + (States $y))

# ---------------------------------------------------------------- PR10-P1: OnDownloadResult success is judged per result record
function Get-TgOdr { param([string]$Id, [string]$Ts, [string]$Fields) return (Get-LlTg $Ts '103' 'download_task.cpp(519)' 'tiny_downloader::DownloadTask::OnDownloadResult' ('OnDownloadResult, task=' + $Id + ', ' + $Fields + ', url=' + $script:LlBundle)) }
$pre = @((Get-LlTgBundleTask '2147483648' '12:00:30.000' 'incomplete'))   # add + running + perform success
$x = T ((Get-LlTgHeader) + (Join-LlLines ($pre + @((Get-TgOdr '2147483648' '12:00:31.000' 'result=0, error_code=0, total=205135')))))
Check 'LL59' 'P1-1: result=0 and total>0 in ONE OnDownloadResult record (+ perform success): success' ((States $x) -ceq 'success') (States $x)
$x = T ((Get-LlTgHeader) + (Join-LlLines ($pre + @((Get-TgOdr '2147483648' '12:00:31.000' 'result=0, error_code=0'), (Get-TgOdr '2147483648' '12:00:32.000' 'error_code=0, total=205135')))))
Check 'LL60' 'P1-2: result=0 and total>0 only in SEPARATE incomplete OnDownloadResult records: incomplete, not success' ((States $x) -ceq 'incomplete') (States $x)
$x = T ((Get-LlTgHeader) + (Join-LlLines ($pre + @((Get-TgOdr '2147483648' '12:00:31.000' 'result=0, error_code=0, total=205135'), (Get-TgOdr '2147483648' '12:00:32.000' 'result=2, error_code=7, total=0')))))
Check 'LL61' 'P1-3: a full result record and a failure record in the same task: conflicting kept' ((States $x) -ceq 'conflicting') (States $x)
$x = T ((Get-LlTgHeader) + (Join-LlLines @(
            (Get-LlTg '12:00:30.000' '100' 'tiny_downloader.cpp(103)' 'tiny_downloader::TinyDownloader::AddTask' ('add task, task_id=2147483648, url=' + $script:LlBundle)),
            (Get-TgOdr '2147483648' '12:00:31.000' 'result=0, error_code=0, total=205135'),
            (Get-LlTg '12:00:32.000' '100' 'tiny_downloader.cpp(454)' 'tiny_downloader::TinyDownloader::FireEvent' ('OnTaskResult, task_id=2147483648, result=0, error_code=0, url=' + $script:LlBundle)))))
Check 'LL62' 'P1-4: full result record + OnTaskResult 0 but NO curl perform success: incomplete, not success' ((States $x) -ceq 'incomplete') (States $x)

# ---------------------------------------------------------------- LL-R05: failure is judged for the tiny component only
$x = T ((Get-LlTgHeader) + (Join-LlLines @(
            (Get-LlTg '12:00:30.000' '100' 'thread.cpp(1)' 'TinyDL::Run' ('add task, task_id=9, url=' + $script:LlBundle)),
            (Get-LlTg '12:00:31.000' '100' 'thread.cpp(2)' 'TinyDL::Run' ('task=9, curl_error=7. url=' + $script:LlBundle)))))
Check 'LL63' 'R05: other component with curl_error only: incomplete (failure meaning unknown), not failed' (((States $x) -ceq 'incomplete') -and ($x.Tasks[0].Comp -ceq 'other') -and $x.Tasks[0].CurlErr) (States $x)
$x = T ((Get-LlTgHeader) + (Join-LlLines @(
            (Get-LlTg '12:00:30.000' '100' 'cgi_mgr.cpp(389)' 'CGIMgr::AddCGITask' ('AddCGITask, task_id=1073741832, url=' + $script:LlBundle)),
            (Get-LlTg '12:00:31.000' '101' 'cgi_curl.cpp(150)' 'CGICurl::ReqCGI' ('task=1073741832, curl_error=7. url=' + $script:LlBundle)),
            (Get-LlTg '12:00:32.000' '100' 'cgi_mgr.cpp(524)' 'CGIMgr::FireEvents' ('OnDownloadResult, task_id=1073741832, result=2, error_code=7, total=0, url=' + $script:LlBundle)))))
Check 'LL64' 'R05: cgi component with failure signals only: incomplete, not failed' (((States $x) -ceq 'incomplete') -and ($x.Tasks[0].Comp -ceq 'cgi')) (States $x)
$x = T ((Get-LlTgHeader) + (Join-LlLines (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'failed')))
Check 'LL65' 'R05: tiny component with failure signals only: failed kept' (((States $x) -ceq 'failed') -and ($x.Tasks[0].Comp -ceq 'tiny')) (States $x)
$x = T ((Get-LlTgHeader) + (Join-LlLines ((Get-TgFull '9' 'thread.cpp(77)' 'TinyDL::Run') + @((Get-LlTg '12:00:31.000' '103' 'thread.cpp(78)' 'TinyDL::Run' ('task=9, curl_error=7. url=' + $script:LlBundle))))))
Check 'LL66' 'R05: other component with success AND failure signals: incomplete (not conflicting / success / failed)' (((States $x) -ceq 'incomplete') -and ($x.Tasks[0].Comp -ceq 'other')) (States $x)

# ---------------------------------------------------------------- privacy: nothing raw in the analysis result
$all = @($a, $e, $two, $u, $t, $m, $na, $mem)
$json = ($all | ForEach-Object { $x = $_.Clone(); $x.Remove('Tasks'); ConvertTo-Json -InputObject $x -Depth 6 -Compress }) -join "`n"
$leak = @('FIXTURE-PC-NAME-7Q', '00000000-0000-4000-8000', 'insightjs', 'example.invalid', 'FixtureLauncher', 'tinyget.2026') | Where-Object { $json.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
Check 'LL38' 'analysis results (except the internal task keys) hold no host, url, path, agent value or PC name' (@($leak).Count -eq 0) (@($leak) -join ',')
$keys = @($t.Tasks + $m.Tasks + $mem.Tasks | ForEach-Object { $_.Keys } | Sort-Object -Unique) -join ','
Check 'LL39' 'task records hold only flags, state, component, id and the internal de-dup key (no url / path field)' ($keys -ceq 'Add,Bundle,Comp,CurlErr,DedupKey,ErrNz,FirstTs,Id,Odr,OdrOk,OdrRes0,OdrResNz,Perform,State,TaskRes0,TaskResNz,TotNz,TotZero') $keys

# ---------------------------------------------------------------- static: pure module
$src = [IO.File]::ReadAllText([IO.Path]::Combine((Split-Path -Parent $here), 'src', 'LauncherLogs.psm1'))
$badTok = @('[IO.File]', 'FileStream', 'Get-Content', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Net.WebClient', 'HttpClient', 'Microsoft.Win32.Registry', 'HKLM:', 'HKCU:', 'Start-Process', 'Set-Content', 'Out-File', 'Remove-Item', 'Invoke-Expression') |
    Where-Object { $src.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
Check 'LL40' 'LauncherLogs.psm1 is pure: no file / network / registry / process API' (@($badTok).Count -eq 0) (@($badTok) -join ',')

Write-Output ('RESULT LauncherLogs PASS={0} FAIL={1}' -f $script:Pass, $script:Fail)
if ($script:Fail -gt 0) { exit 1 } else { exit 0 }
