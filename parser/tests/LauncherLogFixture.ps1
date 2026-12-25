#Requires -Version 5.1
<#
  Synthetic launcher debug.log / tinyget texts for the P2 tests. Dot-source only.
  The LAYOUT imitates the real formats checked on one preserved case (internal format note, not in the public set);
  every VALUE is invented: hosts are *.example.invalid, ids are zero UUIDs, the PC name is the existing canary
  FIXTURE-PC-NAME-7Q. The only real value is the public IOC URL from design A02 (the thing being detected).
  No real log line, user name, path, agent id or token is used.
#>
Set-StrictMode -Version 2.0

$script:LlBundle = 'https://analytics.insightjs.com/comm/assets/insight.bundle'
$script:LlSrc = 'https://launcher.example.invalid/assets/index.fixture.js'
$script:LlTab = [string][char]9

function Get-LlDbg { param([string]$Ts, [string]$Msg, [string]$Src = '', [int]$N = 1) return ('[' + $Ts + ':INFO:CONSOLE(' + $N + ')] "' + $Msg + '", source: ' + $Src + ' (' + $N + ')') }
function Get-LlTg { param([string]$Ts, [string]$Tid, [string]$File, [string]$Func, [string]$Msg) return ('[2026-11-01 ' + $Ts + '][' + $Tid + '][ERROR][' + $File + ']' + $Func + $script:LlTab + $Msg) }
function Join-LlLines { param([string[]]$L) return (($L -join "`n") + "`n") }

# ---------------------------------------------------------------- debug.log
function Get-LlFixDebugAttack {
    <# page init -> download service -> lua downloaded -> registered -> adopted -> started, then the log continues #>
    return (Join-LlLines @(
            (Get-LlDbg '1101/115900.000' '[js-bridge][request][listen_broadcast] [object Object]' $script:LlSrc 18),
            '[1101/115901.000:WARNING:browser_info.cc(298)] Returning a speculative frame for 1 [1,1]',
            (Get-LlDbg '1101/120000.000' 'FETCH_LIST suc success 0 [object Object] 10' '' 1),
            (Get-LlDbg '1101/120030.000' '[js-bridge][response][Srv_DownloadFile] [object Object]' $script:LlSrc 18),
            (Get-LlDbg '1101/120031.000' 'startup already in progress'),
            (Get-LlDbg '1101/120032.000' 'lua downloaded to log\tinyget\tinyget.20261101-120030-000.log'),
            (Get-LlDbg '1101/120032.050' 'k2f_chan registered'),
            (Get-LlDbg '1101/120032.100' 'adopted 00000000-0000-4000-8000-000000000001'),
            ('[1101/120032.110:INFO:CONSOLE(1)] "agent started as FIXTURE-PC-NAME-7Q source:  (1)'),
            (Get-LlDbg '1101/123000.000' '[js-bridge][broadcast][Msg_Config_ConfigsChanged] [object Object]' $script:LlSrc 18)))
}
function Get-LlFixDebugEio {
    <# registered -> startup failed: EIO (no started), log continues beyond the window #>
    return (Join-LlLines @(
            (Get-LlDbg '1102/090000.000' 'lua downloaded to log\tinyget\tinyget.20261102-085959-000.log'),
            (Get-LlDbg '1102/090000.050' 'k2f_chan registered'),
            (Get-LlDbg '1102/090000.300' 'startup failed: EIO: invalid UTF-8 in string'),
            '[1102/091500.000:ERROR:gpu_process_host.cc(956)] GPU process exited unexpectedly: exit_code=9'))
}
function Get-LlFixDebugBenign {
    <# no attack line; generic lines that must not be used (FETCH_LIST), a word "agent" in a normal message #>
    return (Join-LlLines @(
            (Get-LlDbg '0731/100000.000' '[js-bridge][request][call_service] [object Object]' $script:LlSrc 18),
            (Get-LlDbg '0731/100001.000' 'FETCH_LIST suc success 0 [object Object] 10'),
            (Get-LlDbg '0731/100002.000' 'user agent string updated'),
            '[0731/100003.000:ERROR:broker_win.cc(56)] Error reading broker pipe'))
}
function Get-LlFixDebugGap {
    <# registered, then started only after a 2 h gap (boundary candidate in between) -> uncertain #>
    return (Join-LlLines @(
            (Get-LlDbg '1101/100000.000' 'k2f_chan registered'),
            (Get-LlDbg '1101/120000.000' 'agent started as FIXTURE-PC-NAME-7Q'),
            (Get-LlDbg '1101/120100.000' '[js-bridge][request][call_service] [object Object]' $script:LlSrc 18)))
}
function Get-LlFixDebugEndsInWindow {
    <# registered is the last thing in the log (truncated / collected right after): missing started is NOT a failure #>
    return (Join-LlLines @(
            (Get-LlDbg '1103/180000.000' '[js-bridge][request][call_service] [object Object]' $script:LlSrc 18),
            (Get-LlDbg '1103/180010.000' 'k2f_chan registered')))
}
function Get-LlFixDebugNoFollowUp {
    <# registered without started / EIO, the log visibly continues for > 600 s -> no_follow_up (closed) #>
    return (Join-LlLines @(
            (Get-LlDbg '1103/180010.000' 'k2f_chan registered'),
            (Get-LlDbg '1103/181500.000' '[js-bridge][request][call_service] [object Object]' $script:LlSrc 18)))
}
function Get-LlFixDebugStartedFirst {
    <# a started line before any registered line in the file (rotated head) -> cannot be placed #>
    return (Join-LlLines @(
            (Get-LlDbg '1101/100000.000' 'agent started as FIXTURE-PC-NAME-7Q'),
            (Get-LlDbg '1101/100100.000' '[js-bridge][request][call_service] [object Object]' $script:LlSrc 18)))
}
function Get-LlFixDebugTwoLaunches {
    <# two launches: the first started, the second resumed and started (year wrap between them) #>
    return (Join-LlLines @(
            (Get-LlDbg '1231/235900.000' 'k2f_chan registered'),
            (Get-LlDbg '1231/235900.100' 'adopted 00000000-0000-4000-8000-000000000002'),
            (Get-LlDbg '1231/235900.200' 'agent started as FIXTURE-PC-NAME-7Q'),
            (Get-LlDbg '0101/080000.000' 'k2f_chan registered'),
            (Get-LlDbg '0101/080000.100' 'resuming 00000000-0000-4000-8000-000000000002'),
            (Get-LlDbg '0101/080000.200' 'agent started as FIXTURE-PC-NAME-7Q'),
            (Get-LlDbg '0101/090000.000' '[js-bridge][request][call_service] [object Object]' $script:LlSrc 18)))
}

# ---------------------------------------------------------------- tinyget
function Get-LlTgHeader { return ([string][char]0 + [string][char]0 + 'HDR' + [string][char]0 + "`n" + 'LOG format: [YYYY-MM-DD hh:mm:ss.xxx][tid][LEVEL][FILE(LINE)]FUNCTION' + $script:LlTab + "message`n") }
function Get-LlTgCgi {
    <# API traffic (CGIMgr): its own task ids, result=1 / result=0 meaning success in this component; never a bundle #>
    param([string]$T0, [string]$Id)
    return @(
        (Get-LlTg $T0 '100' 'cgi_mgr.cpp(389)' 'CGIMgr::AddCGITask' ('AddCGITask, task_id=' + $Id + ', url=https://api.example.invalid/v1/GetVersion')),
        (Get-LlTg $T0 '101' 'cgi_curl.cpp(321)' 'CGICurl::ReqCGI' ('task=' + $Id + ', curl perform success. url=https://api.example.invalid/v1/GetVersion')),
        (Get-LlTg $T0 '101' 'cgi_curl.cpp(440)' 'CGICurl::CheckResult' 'CheckResult, result=1'),
        (Get-LlTg $T0 '100' 'cgi_mgr.cpp(524)' 'CGIMgr::FireEvents' ('OnCGITaskRsp, task_id=' + $Id + ', result=0, error_code=0, rsp_code=200, strategy=0, error_msg=, url=https://api.example.invalid/v1/GetVersion')))
}
function Get-LlTgBundleTask {
    <# one tiny_downloader task; $Kind = success | failed | request_only | incomplete; $Url defaults to the IOC #>
    param([string]$Id, [string]$T0, [string]$Kind, [string]$Url = $script:LlBundle, [switch]$NoAdd)
    $l = New-Object System.Collections.Generic.List[string]
    if (-not $NoAdd) { $l.Add((Get-LlTg $T0 '100' 'tiny_downloader.cpp(103)' 'tiny_downloader::TinyDownloader::AddTask' ('add task, task_id=' + $Id + ', url=' + $Url + ', path=C:\FixtureLauncher\log\tinyget\tinyget.20261101-120030-000.log'))) }
    if ($Kind -ceq 'request_only') { return , $l.ToArray() }
    $l.Add((Get-LlTg $T0 '102' 'tiny_downloader.cpp(201)' 'tiny_downloader::TinyDownloader::TryExcuteTaskInternal' ('running task list, task_id:' + $Id + ', url:' + $Url + '.')))
    if ($Kind -ceq 'failed') {
        $l.Add((Get-LlTg $T0 '103' 'http_curl.cpp(150)' 'tiny_downloader::HttpCurl::Download' ('task=' + $Id + ', curl_error=7. url=' + $Url)))
        $l.Add((Get-LlTg $T0 '103' 'download_task.cpp(519)' 'tiny_downloader::DownloadTask::OnDownloadResult' ('OnDownloadResult, task=' + $Id + ', result=2, error_code=7, strategy=0, total=0, err_msg=, url=' + $Url)))
        return , $l.ToArray()
    }
    $l.Add((Get-LlTg $T0 '103' 'http_curl.cpp(144)' 'tiny_downloader::HttpCurl::Download' ('task=' + $Id + ', curl perform success. url=' + $Url)))
    if ($Kind -ceq 'incomplete') { return , $l.ToArray() }
    $l.Add((Get-LlTg $T0 '103' 'download_task.cpp(519)' 'tiny_downloader::DownloadTask::OnDownloadResult' ('OnDownloadResult, task=' + $Id + ', result=0, error_code=0, strategy=0, total=205135, err_msg=, url=' + $Url)))
    $l.Add((Get-LlTg $T0 '103' 'tiny_downloader.cpp(392)' 'tiny_downloader::TinyDownloader::OnFinish' ('FireEvent, OnFinish, task_id=' + $Id)))
    $l.Add((Get-LlTg $T0 '100' 'tiny_downloader.cpp(454)' 'tiny_downloader::TinyDownloader::FireEvent' ('OnTaskResult, task_id=' + $Id + ', result=0, error_code=0, strategy=0, error_msg=, url=' + $Url + ',')))
    return , $l.ToArray()
}
function Get-LlFixTinyAttack {
    <# header, init, CGI traffic interleaved with ONE successful bundle task (the IOC URL appears on 5 lines) #>
    $lines = @((Get-LlTg '12:00:00.001' '100' 'dll_export.cpp(63)' 'InitLogAndQos' 'InitLog')) + (Get-LlTgCgi '12:00:01.000' '1073741824') +
        (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'success') + (Get-LlTgCgi '12:00:31.000' '1073741825')
    return ((Get-LlTgHeader) + ($lines -join "`n"))   # no final newline, like the real files
}
function Get-LlFixTinyMixed {
    <# several tiny tasks: success for ANOTHER url, failed bundle, request-only bundle, incomplete bundle + CGI noise #>
    $lines = (Get-LlTgCgi '12:00:01.000' '1073741824') +
        (Get-LlTgBundleTask '2147483648' '12:00:10.000' 'success' -Url 'https://cdn.example.invalid/patch/a.zip') +
        (Get-LlTgBundleTask '2147483649' '12:00:20.000' 'failed') +
        (Get-LlTgBundleTask '2147483650' '12:00:30.000' 'request_only') +
        (Get-LlTgBundleTask '2147483651' '12:00:40.000' 'incomplete') +
        @((Get-LlTg '12:00:50.000' '101' 'cgi_curl.cpp(440)' 'CGICurl::CheckResult' 'CheckResult, result=0'))
    return ((Get-LlTgHeader) + (Join-LlLines $lines))
}
function Get-LlFixTinyBenign {
    $lines = (Get-LlTgCgi '12:00:01.000' '1073741824') + (Get-LlTgBundleTask '2147483648' '12:00:10.000' 'success' -Url 'https://cdn.example.invalid/patch/a.zip')
    return ((Get-LlTgHeader) + (Join-LlLines $lines))
}
function Get-LlFixTinyOtherHost {
    <# the IOC text inside another host's path / query must not make a bundle task #>
    $lines = (Get-LlTgBundleTask '2147483648' '12:00:10.000' 'success' -Url 'https://evil.example.invalid/analytics.insightjs.com/comm/assets/insight.bundle') +
        (Get-LlTgBundleTask '2147483649' '12:00:20.000' 'success' -Url ('https://cdn.example.invalid/x?u=' + $script:LlBundle)) +
        (Get-LlTgBundleTask '2147483650' '12:00:25.000' 'success' -Url 'https://analytics.insightjs.com.example.invalid/comm/assets/insight.bundle')
    return ((Get-LlTgHeader) + (Join-LlLines $lines))
}
function Get-LlFixTinyHard {
    <# guards: OnDownloadResult result=0 total>0 WITHOUT curl perform success (incomplete) and a task with success AND
       failure signals (conflicting); neither may become a success #>
    $odrOnly = @(
        (Get-LlTg '12:01:00.000' '100' 'tiny_downloader.cpp(103)' 'tiny_downloader::TinyDownloader::AddTask' ('add task, task_id=2147483660, url=' + $script:LlBundle)),
        (Get-LlTg '12:01:01.000' '103' 'download_task.cpp(519)' 'tiny_downloader::DownloadTask::OnDownloadResult' ('OnDownloadResult, task=2147483660, result=0, error_code=0, total=205135, url=' + $script:LlBundle)))
    $conf = (Get-LlTgBundleTask '2147483661' '12:02:00.000' 'success') + @(
        (Get-LlTg '12:02:01.000' '103' 'tiny_downloader.cpp(454)' 'tiny_downloader::TinyDownloader::FireEvent' ('OnTaskResult, task_id=2147483661, result=3, error_code=0, url=' + $script:LlBundle)))
    return ((Get-LlTgHeader) + (Join-LlLines ($odrOnly + $conf)))
}
function Get-LlFixTinyNoAdd {
    <# the AddTask line is missing (rotated away); completion lines carry the IOC url and the task id #>
    return ((Get-LlTgHeader) + (Join-LlLines (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'success' -NoAdd)))
}
function Get-LlFixTinyNoTaskId {
    <# a bundle url on lines without any task id: cannot be correlated #>
    return ((Get-LlTgHeader) + (Join-LlLines @(
                (Get-LlTg '12:00:30.000' '100' 'x.cpp(1)' 'X::AddTask' ('AddTask url=' + $script:LlBundle)),
                (Get-LlTg '12:00:31.000' '100' 'x.cpp(2)' 'X::Done' ('OnDownloadResult result=0 total=205135 url=' + $script:LlBundle)))))
}
function Get-LlFixTinyMemReuse {
    <# tinyget.mem.log: current session (id 2147483648 = other url, success) then an OLDER tail (time goes back)
       where the SAME id was a bundle request without completion. Ids must not be linked across segments. #>
    $cur = @((Get-LlTg '13:00:00.001' '100' 'dll_export.cpp(63)' 'InitLogAndQos' 'InitLog')) + (Get-LlTgBundleTask '2147483648' '13:00:10.000' 'success' -Url 'https://cdn.example.invalid/patch/a.zip')
    $old = (Get-LlTgBundleTask '2147483648' '09:00:10.000' 'request_only')
    $pad = ([string][char]0) * 64
    return ((Get-LlTgHeader) + (Join-LlLines ($cur + $old)) + $pad)
}
