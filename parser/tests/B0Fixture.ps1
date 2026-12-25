#Requires -Version 5.1
<#
  Synthetic B0 case builder for parser tests (dot-source this file). HARMLESS DATA ONLY.

  Every case is generated at test time under the test's own temporary folder and deleted afterwards;
  nothing here is committed as a case folder (.gitignore excludes evidence_files/, private/, *.log).
  The layout, file names, JSON keys and the case-index format follow the B0 collector v0.2.1-rc1
  source (commit f5c0265; internal inventory note, not in the public set). No field that the collector does
  not write is invented. Values are fictional: SIDs, user names, drive letters and folder names are
  made up; evidence files contain fixed ASCII text and never real log lines, IOC payloads or samples.
  Fixture file NAMES that imitate attack artifacts (k2f-*, Code Cache entry names) are the same kind
  of name-only imitation the collector harness already uses.
#>
Set-StrictMode -Version 2.0

$script:FixSidCurrent = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
$script:FixSidOther1 = 'S-1-5-21-1111111111-2222222222-3333333333-1002'
$script:FixSidOther2 = 'S-1-5-21-1111111111-2222222222-3333333333-1003'
$script:FixHex64 = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
$script:FixAllPhases = @('capture_live', 'profile_index', 'registry', 'launcher_logs', 'profile_priority', 'event_logs', 'persistence_metadata', 'other_profiles', 'bulk', 'advanced')
$script:FixUtf8 = New-Object Text.UTF8Encoding($false)

function Write-FixBytes { param([string]$Path, [byte[]]$Bytes) [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path)); [IO.File]::WriteAllBytes($Path, $Bytes) }
function Write-FixText { param([string]$Path, [string]$Text) Write-FixBytes $Path ($script:FixUtf8.GetBytes($Text)) }
function Get-FixSha { param([byte[]]$Bytes) $h = [Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '') } finally { $h.Dispose() } }
function ConvertTo-FixJson { param($Value) return (ConvertTo-Json -InputObject $Value -Depth 14) }

function New-FixCase {
    param([Parameter(Mandatory = $true)] [string]$WorkRoot, [string]$CaseName = 'NIKKE_B0_20261108T010203Z_0a1b2c3d', [string]$OriginalRoot = 'E:\IR_FIXTURE')
    $root = [IO.Path]::Combine($WorkRoot, $CaseName)
    foreach ($d in @($root, [IO.Path]::Combine($root, 'private'), [IO.Path]::Combine($root, 'evidence_files'))) { [void][IO.Directory]::CreateDirectory($d) }
    $phases = [ordered]@{}
    foreach ($p in $script:FixAllPhases) { $phases[$p] = 'completed' }
    return @{
        Root = $root; CaseName = $CaseName; OriginalRoot = $OriginalRoot
        Manifest = (New-Object System.Collections.ArrayList); Issues = (New-Object System.Collections.ArrayList)
        Coverage = [ordered]@{}; Profiles = @(); Temp = [ordered]@{}; Com = (New-Object System.Collections.ArrayList); EventLogs = @()
        Phases = $phases; SummaryOverride = @{}; SummaryRemove = @(); LauncherRoots = 0; IsAdmin = $false; OtherProfilesRequested = $false
        Aborted = $false; PrivateText = @{}
    }
}

function Add-FixEvidence {
    <#
      Writes one evidence file under evidence_files\<Rel> and the matching manifest entry, exactly as
      Store-File records it (copy = <OriginalRoot>\<CaseName>\evidence_files\<Rel>, upper-case hashes).
    #>
    param($C, [string]$Category, [string]$Rel, [string]$Source, [string]$Text = 'FIXTURE CONTENT (harmless, synthetic)', [switch]$Unstable,
        [switch]$NoCopyRelative, [string]$CopyOverride, [string]$CopyRelativeOverride, [switch]$NoFile, [switch]$NoIssue)
    $relW = $Rel.Replace('/', '\')
    $bytes = $script:FixUtf8.GetBytes($Text)
    if (-not $NoFile) { Write-FixBytes ([IO.Path]::Combine($C.Root, 'evidence_files', $relW)) $bytes }
    $sha = Get-FixSha $bytes
    $e = [ordered]@{
        type = 'file'; category = $Category; source = $Source
        copy = ($C.OriginalRoot + '\' + $C.CaseName + '\evidence_files\' + $relW); copy_relative = $relW
        bytes = $bytes.Length; source_size_at_start = $bytes.Length
        source_created_utc = '2026-10-20T01:02:03.0000000Z'; source_modified_utc = '2026-10-25T04:05:06.1234567Z'
        acquisition_stream_sha256 = $sha; copy_sha256 = $sha
        source_rehash_sha256 = $(if ($Unstable) { $null } else { $sha }); source_changed_or_unstable = [bool]$Unstable; rehash_available = (-not $Unstable)
    }
    if ($NoCopyRelative) { $e.Remove('copy_relative') }
    if ($PSBoundParameters.ContainsKey('CopyOverride')) { $e.copy = $CopyOverride }
    if ($PSBoundParameters.ContainsKey('CopyRelativeOverride')) { $e.copy_relative = $CopyRelativeOverride }
    if ($Unstable -and (-not $NoIssue)) { Add-FixIssue $C 'source_changed_during_collection' $Category $Source }
    [void]$C.Manifest.Add($e)
    return $e
}

function Add-FixIssue { param($C, [string]$Code, [string]$Scope, [string]$Detail = 'fixture detail') [void]$C.Issues.Add([ordered]@{ code = $Code; scope = $Scope; detail = $Detail; recorded_utc = '2026-11-08T01:03:00.0000000Z' }) }

function Get-FixCaseFiles {
    param([string]$Root)
    $out = New-Object 'System.Collections.Generic.List[string]'
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        $d = $stack.Pop()
        foreach ($c in [IO.Directory]::GetFileSystemEntries($d)) {
            $a = [IO.File]::GetAttributes($c)
            if (($a -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if (($a -band [IO.FileAttributes]::Directory) -ne 0) { $stack.Push($c) } else { $out.Add($c.Substring($Root.Length + 1).Replace('\', '/')) }
        }
    }
    return $out
}

function Write-FixIndex {
    <# Canonical case index (P-B1 1.3): header, '<sha256 lower>  <rel>' per line, UTF-8 byte order, LF. #>
    param($C)
    $skip = @('SUMMARY_SAFE_TO_SHARE.json', 'private/case_index_sha256.txt')
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($rel in (Get-FixCaseFiles $C.Root)) {
        if ($skip -contains $rel) { continue }
        $h = (Get-FixSha ([IO.File]::ReadAllBytes([IO.Path]::Combine($C.Root, $rel.Replace('/', '\'))))).ToLowerInvariant()
        $rows.Add([pscustomobject]@{ k = [BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($rel)).Replace('-', ''); line = ($h + '  ' + $rel) })
    }
    $rows.Sort([Comparison[object]] { param($x, $y) [string]::CompareOrdinal($x.k, $y.k) })
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("# NIKKE-B0 case index v1`n")
    foreach ($r in $rows) { [void]$sb.Append($r.line + "`n") }
    $path = [IO.Path]::Combine($C.Root, 'private', 'case_index_sha256.txt')
    Write-FixText $path $sb.ToString()
    return @{ Sha = (Get-FixSha ([IO.File]::ReadAllBytes($path))).ToLowerInvariant(); Files = $rows.Count }
}

function Complete-FixCase {
    <#
      Writes the private JSON files, the case index and SUMMARY in the collector's F2-F6 order.
      -IndexMode complete | partial | failed (no index file) ; -NoSummary leaves SUMMARY out.
    #>
    param($C, [string]$IndexMode = 'complete', [switch]$NoSummary)
    $priv = [IO.Path]::Combine($C.Root, 'private')
    $files = @{
        'manifest.json'              = (ConvertTo-FixJson @($C.Manifest.ToArray()))
        'profiles.json'              = (ConvertTo-FixJson @($C.Profiles))
        'com_registry.json'          = (ConvertTo-FixJson @($C.Com.ToArray()))
        'event_log_coverage.json'    = (ConvertTo-FixJson @($C.EventLogs))
        'dns_cache.json'             = '[]'
        'process_metadata.json'      = '[]'
        'tcp_snapshot.json'          = '[]'
        'udp_snapshot.json'          = '[]'
        'service_metadata.json'      = '[]'
        'scheduled_task_metadata.json' = '[]'
        'launcher_discovery.json'    = '[]'
    }
    $phases = @()
    foreach ($k in $C.Phases.Keys) {
        $st = $C.Phases[$k]
        if ($st -ceq 'absent') { continue }
        $phases += , ([ordered]@{ name = $k; start_utc = '2026-11-08T01:02:04.0000000Z'; end_utc = $(if ($st -ceq 'completed') { '2026-11-08T01:02:05.0000000Z' } else { $null }); status = $st })
    }
    $files['collector_runtime.json'] = ConvertTo-FixJson ([ordered]@{ schema = 'nikke-b0-runtime-v1'; collector_pid = 4242; collector_process_start_utc = '2026-11-08T01:02:03.0000000Z'
            script_start_utc = '2026-11-08T01:02:03.0000000Z'; finalize_start_utc = '2026-11-08T01:09:00.0000000Z'; phases = $phases; child_processes = @(); missing = @() })
    foreach ($a in $C.Temp.Keys) { $files[('temp_' + $a + '.json')] = ConvertTo-FixJson @($C.Temp[$a]) }
    foreach ($k in $C.PrivateText.Keys) { $files[$k] = $C.PrivateText[$k] }
    foreach ($k in $files.Keys) { if ($null -ne $files[$k]) { Write-FixText ([IO.Path]::Combine($priv, $k)) $files[$k] } }
    # F4: issues are final, then F5: the index.
    if ($C.PrivateText.ContainsKey('collection_issues.json')) { Write-FixText ([IO.Path]::Combine($priv, 'collection_issues.json')) $C.PrivateText['collection_issues.json'] }
    else { Write-FixText ([IO.Path]::Combine($priv, 'collection_issues.json')) (ConvertTo-FixJson @($C.Issues.ToArray())) }
    $idx = $null
    if ($IndexMode -cne 'failed') { $idx = Write-FixIndex $C }
    if ($NoSummary) { return @{ IndexSha = $(if ($idx) { $idx.Sha } else { $null }) } }
    $cov = [ordered]@{}
    foreach ($k in $C.Coverage.Keys) { if ($null -ne $C.Coverage[$k]) { $cov[$k] = $C.Coverage[$k] } }
    $debugCopied = @($C.Manifest | Where-Object { $_.category -ceq 'launcher_debug' }).Count
    $s = [ordered]@{
        collector_version = '0.2.1-rc1'; collection_utc = '2026-11-08T01:02:03.0000000Z'; end_utc = '2026-11-08T01:09:30.0000000Z'; duration_seconds = 447.25
        windows_powershell_version = '5.1.19041.1'; ps_64bit = $true; is_admin = $C.IsAdmin; other_profiles_requested = $C.OtherProfilesRequested
        files_copied = $C.Manifest.Count; file_bytes_copied = 1234; skipped_files = 0; failed_files = 0; unstable_sources = 0
        budget_reached = $false; budget_skipped_files = 0; budget_truncation_confirmed = $false; issues_count = $C.Issues.Count
        launcher_roots_found = $C.LauncherRoots; launcher_registry_entries_matched = 0; launcher_registry_candidates_accepted = 0; launcher_registry_candidates_rejected = 0
        launcher_log_source_types_found = 0; launcher_debug_logs_copied = $debugCopied; launcher_tinyget_files_copied = @($C.Manifest | Where-Object { $_.category -ceq 'launcher_tinyget' }).Count
        chrome_persistence_files_copied = 0; security_product_blocked_files = 0; destination_space_exhausted = $false; running_targets_override = $false
        collection_aborted = $C.Aborted; event_export_bytes = 0; risk_status = 'PARTIAL_OR_REVIEW_REQUIRED'; coverage = $cov; tool_sha256 = ('AB' * 32)
        case_index_status = $(if ($IndexMode -ceq 'failed') { 'failed' } else { $IndexMode }); case_index_sha256 = $(if ($idx) { $idx.Sha } else { $null }); case_index_files = $(if ($idx) { $idx.Files } else { 0 })
        source_data_may_contain_secrets = $true; raw_evidence_is_private = $true; data_collection_is_not_atomic = $true
        not_collected_by_design = @('full_RAM_image', 'full_disk_image', 'complete_USN', 'locked_live_SRUM', 'unloaded_user_hives', 'unbounded_windows_event_logs')
    }
    foreach ($k in $C.SummaryOverride.Keys) { $s[$k] = $C.SummaryOverride[$k] }
    foreach ($k in $C.SummaryRemove) { $s.Remove($k) }
    Write-FixText ([IO.Path]::Combine($C.Root, 'SUMMARY_SAFE_TO_SHARE.json')) (ConvertTo-FixJson $s)
    return @{ IndexSha = $(if ($idx) { $idx.Sha } else { $null }) }
}

function Add-FixComCurrent {
    <# HKCU and HKLM snapshot rows for the target CLSID (both views), key absent: what a clean PC shows. #>
    param($C, [string]$Status = 'read')
    foreach ($h in @('CurrentUser', 'LocalMachine')) {
        foreach ($suffix in @('', '\InprocServer32')) {
            foreach ($view in @('Registry64', 'Registry32')) {
                [void]$C.Com.Add([ordered]@{ hive = $h; key = ('Software\Classes\CLSID\{E77CC89B-7401-4C04-8CED-149DB35ADD04}' + $suffix); view = $view; exists = $false; values = @(); status = $Status })
            }
        }
    }
}

function Add-FixComOther {
    param($C, [string]$Sid, [bool]$Exists = $false)
    foreach ($suffix in @('', '\InprocServer32')) {
        foreach ($view in @('Registry64', 'Registry32')) {
            [void]$C.Com.Add([ordered]@{ hive = 'Users'; key = ($Sid + '\Software\Classes\CLSID\{E77CC89B-7401-4C04-8CED-149DB35ADD04}' + $suffix); view = $view; exists = $Exists; values = @(); status = 'read' })
        }
    }
}

function Add-FixProfileVariant {
    <#
      Priority-phase and bulk-phase data of one launcher variant for one profile alias, as
      Collect-ProfileArtifacts copies it (TransportSecurity, Local Storage\leveldb, Code Cache\js, Cache).
    #>
    param($C, [string]$Alias, [string]$Variant, [string]$RoamingRoot, [string[]]$CodeCacheNames = @('a1b2c3d4e5f60718_0', 'index'),
        [string[]]$LevelDbFiles = @('000003.log', 'CURRENT', 'MANIFEST-000001'), [string[]]$CacheFiles = @('index', 'data_0', 'data_1'), [switch]$NoHsts)
    $base = $Alias + '_' + $Variant + '_'
    $rel = 'profiles\' + $Alias + '\' + $Variant + '\tbs_cache\'
    $src = $RoamingRoot + '\' + $Variant + '\tbs_cache\'
    if ($NoHsts) { $C.Coverage[$base + 'hsts'] = 'missing' }
    else { [void](Add-FixEvidence $C ($base + 'hsts') ($rel + 'TransportSecurity') ($src + 'TransportSecurity') '{"fixture":"not a real TransportSecurity file"}') }
    foreach ($f in $LevelDbFiles) { [void](Add-FixEvidence $C ($base + 'Local_Storage_leveldb') ($rel + 'Local Storage\leveldb\' + $f) ($src + 'Local Storage\leveldb\' + $f)) }
    $C.Coverage[$base + 'Local_Storage_leveldb'] = 'attempted'
    foreach ($f in $CodeCacheNames) { [void](Add-FixEvidence $C ($base + 'Code_Cache_js') ($rel + 'Code Cache\js\' + $f) ($src + 'Code Cache\js\' + $f)) }
    $C.Coverage[$base + 'Code_Cache_js'] = 'attempted'
    foreach ($f in $CacheFiles) { [void](Add-FixEvidence $C ($base + 'Cache') ($rel + 'Cache\' + $f) ($src + 'Cache\' + $f)) }
    $C.Coverage[$base + 'Cache'] = 'attempted'
}

function Set-FixVariantAbsent {
    param($C, [string]$Alias, [string]$Variant)
    $base = $Alias + '_' + $Variant + '_'
    foreach ($s in @('hsts', 'Local_Storage_leveldb', 'Code_Cache_js', 'Cache')) { $C.Coverage[$base + $s] = 'missing' }
}

function Add-FixLauncher {
    param($C, [int]$N, [string]$LauncherRoot, [switch]$NoDebug, [string[]]$Tinyget = @('tinyget.20261101-120000.log'))
    $C.LauncherRoots = [Math]::Max($C.LauncherRoots, $N)
    $p = 'launchers\launcher_' + $N + '\'
    if ($NoDebug) { Add-FixIssue $C 'launcher_debug_missing' 'launcher_debug' $LauncherRoot }
    else { [void](Add-FixEvidence $C 'launcher_debug' ($p + 'intl_service\debug.log') ($LauncherRoot + '\intl_service\debug.log') 'FIXTURE debug.log: format NOT verified; no real log line. FIXTURE-PC-NAME-7Q DUMMY_AGENT_PASS_SECRET_123') }
    if (@($Tinyget).Count -eq 0) { Add-FixIssue $C 'launcher_tinyget_missing' 'launcher_tinyget' $LauncherRoot }
    else {
        foreach ($t in $Tinyget) { [void](Add-FixEvidence $C 'launcher_tinyget' ($p + 'log\tinyget\' + $t) ($LauncherRoot + '\log\tinyget\' + $t) 'FIXTURE tinyget: format NOT verified. FIXTURE_TOKEN_ABC') }
        $C.Coverage['launcher_tinyget'] = 'attempted'
    }
}

function Complete-FixLauncherCoverage {
    param($C)
    $debug = @($C.Manifest | Where-Object { $_.category -ceq 'launcher_debug' }).Count
    $tiny = @($C.Manifest | Where-Object { $_.category -ceq 'launcher_tinyget' }).Count
    if ($C.LauncherRoots -eq 0) { $C.Coverage['launcher_logs'] = 'NOT_COLLECTED_LAUNCHER_PATH_UNKNOWN'; return }
    if (($debug + $tiny) -eq 0) { $C.Coverage['launcher_logs'] = 'MISSING_DEBUG_AND_TINYGET' }
    elseif ($debug -eq 0) { $C.Coverage['launcher_logs'] = 'DEBUG_LOG_NOT_COPIED' }
    else { $C.Coverage['launcher_logs'] = 'copied_see_manifest' }
}

function New-FixStandard {
    <#
      A normal standard-user case: one Windows profile, the default launcher variant on D:, the two
      other variants absent, empty k2f Temp listing, no Chrome PlatformExperienceHelper folder.
      Options (hashtable): Variant, LauncherRoot, ProfilePath, CodeCacheNames, TempRows, NoDebug,
      Tinyget, ExtraProfiles (array of @{Sid;Path}), WithTempCurrent ($true).
    #>
    param([string]$WorkRoot, [hashtable]$O = @{}, [string]$CaseName = 'NIKKE_B0_20261108T010203Z_0a1b2c3d', [string]$OriginalRoot = 'E:\IR_FIXTURE')
    $variant = 'nikke_launcher'; if ($O.ContainsKey('Variant')) { $variant = $O.Variant }
    $launcher = 'D:\Games\NIKKE\Launcher'; if ($O.ContainsKey('LauncherRoot')) { $launcher = $O.LauncherRoot }
    $profPath = 'C:\Users\テスト利用者'; if ($O.ContainsKey('ProfilePath')) { $profPath = $O.ProfilePath }
    $cc = @('a1b2c3d4e5f60718_0', 'index'); if ($O.ContainsKey('CodeCacheNames')) { $cc = $O.CodeCacheNames }
    $C = New-FixCase -WorkRoot $WorkRoot -CaseName $CaseName -OriginalRoot $OriginalRoot
    $rows = @([ordered]@{ sid = $script:FixSidCurrent; profile_path = $profPath; logged_on_sid = $true })
    if ($O.ContainsKey('ExtraProfiles')) { foreach ($x in $O.ExtraProfiles) { $rows += , ([ordered]@{ sid = $x.Sid; profile_path = $x.Path; logged_on_sid = $false }) } }
    $C.Profiles = $rows
    foreach ($k in @('dns_cache', 'processes', 'tcp', 'udp')) { $C.Coverage[$k] = 'captured' }
    $C.Coverage['profile_index'] = 'captured'
    $C.Coverage['com_registry'] = 'captured_attempted_loaded_hives_only'
    $C.Coverage['launcher_discovery_registry'] = 'captured'
    $tg = @('tinyget.20261101-120000.log'); if ($O.ContainsKey('Tinyget')) { $tg = $O.Tinyget }
    if (-not ($O.ContainsKey('NoLauncher') -and $O.NoLauncher)) { Add-FixLauncher $C 1 $launcher -NoDebug:($O.ContainsKey('NoDebug') -and $O.NoDebug) -Tinyget $tg }
    Complete-FixLauncherCoverage $C
    foreach ($v in @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')) {
        if ($v -ceq $variant) { Add-FixProfileVariant $C 'current' $v ($profPath + '\AppData\Roaming') -CodeCacheNames $cc }
        else { Set-FixVariantAbsent $C 'current' $v }
    }
    $C.Coverage['chrome_artifacts_current'] = 'missing'
    $C.Coverage['temp_current'] = 'captured_attempted'
    $tr = @(); if ($O.ContainsKey('TempRows')) { $tr = $O.TempRows }
    $C.Temp['current'] = $tr
    $C.Coverage['event_logs'] = 'captured_attempted'
    $C.Coverage['services'] = 'captured'; $C.Coverage['scheduled_tasks'] = 'captured'
    $C.Coverage['other_profiles'] = 'not_collected_default'
    Add-FixComCurrent $C
    $C.EventLogs = @(foreach ($ch in @('System', 'Application', 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell', 'Microsoft-Windows-DNS-Client/Operational')) {
            [ordered]@{ name = $ch; accessible = $true; enabled = $true; count = 10; file_bytes = 69632; oldest_utc = '2026-09-01T00:00:00.0000000Z'; newest_utc = '2026-11-08T01:00:00.0000000Z'; raw_export = 'opted_out'; export_sha256 = $null; export_bytes = 0 }
        })
    return $C
}

function New-FixTempRow { param([string]$Name, [string]$Created = '2026-10-30T12:00:00.0000000Z') return [ordered]@{ name = $Name; size = 4096; created_utc = $Created; modified_utc = $Created } }
