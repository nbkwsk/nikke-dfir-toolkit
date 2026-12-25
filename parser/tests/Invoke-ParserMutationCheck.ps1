#Requires -Version 5.1
<#
  Mutation check for the Sprint C0 parser. Each mutation re-introduces a known wrong judgment into a
  TEMPORARY COPY of parser/src (under the user's temp folder) and runs Test-B0Parser.ps1 against it.
  Every mutation must be KILLED: the suite exits non-zero AND at least one listed guard reports FAIL.
  The real modules are never modified. No network, no registry. About 45 s per mutation.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Invoke-ParserMutationCheck.ps1 [-Only P3,P26]

  -Only  run the suite only for the listed mutation numbers (development; internal test policy, not in the public set). Every
         anchor is still checked. The result line says PARTIAL; a partial run is never the full mutation check.
#>
param([string[]]$Only)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$parserRoot = Split-Path -Parent $PSScriptRoot
$srcDir = Join-Path $parserRoot 'src'
$runner = Join-Path $PSScriptRoot 'Test-B0Parser.ps1'
$exe = (Get-Process -Id $PID).Path

$mutations = @(
    @{ Id = 'P1 preserved but uninspected source reported complete'; File = 'B0ToAssess.psm1'
       Find = "default       { return (New-Cov 'unsupported' 'not_implemented') }"; Repl = "default       { return (New-Cov 'complete' 'none') }"; Guards = @('L01c', 'L01d') },
    @{ Id = 'P2 unimplemented check reported as not_detected'; File = 'B0ToAssess.psm1'
       Find = "`$Out.Add((New-Finding `$Plan 'indeterminate' `$c `$SourceId `$null 'unknown' `$null 'unavailable'))"
       Repl = "`$Out.Add((New-Finding `$Plan 'not_detected' `$c `$SourceId `$null 'none_observed' `$null 'unavailable'))"; Guards = @('L01-INV', 'S06', 'S11') },
    @{ Id = 'P3 root hash mismatch ignored (tampered case used)'; File = 'B0ToAssess.psm1'
       Find = "`$evidenceUsable = (`$M.Integrity.RootHashStatus -cne 'mismatch') -and"; Repl = "`$evidenceUsable = `$true -and"; Guards = @('L01y', 'IX02', 'IX03b') },
    @{ Id = 'P4 other-SID hive absence treated as a completed search'; File = 'B0ToAssess.psm1'
       Find = "    return (New-Cov 'not_collected' 'account_not_accessible')"
       Repl = "    return (New-Cov 'complete' 'none')"; Guards = @('S05c') },
    @{ Id = 'P5 Temp k2f prefix accepted without the full A07 pattern'; File = 'B0ToAssess.psm1'
       Find = "`$script:BcredsRx = '(?i)^k2f-bcreds-[0-9]{10}-[^\\/]+\.db`$'"; Repl = "`$script:BcredsRx = '(?i)^k2f-bcreds-'"; Guards = @('S15') },
    @{ Id = 'P6 unstable source copy treated as complete'; File = 'B0ToAssess.psm1'
       Find = "if (`$e.Unstable) { `$reasons.Add('source_changed_during_scan') }"; Repl = ''; Guards = @('L11b') },
    @{ Id = 'P7 interrupted phase not penalised (aborted tree complete)'; File = 'B0ToAssess.psm1'
       Find = "    if (-not (Test-PhaseOk `$Ctx `$Phase)) { `$reasons.Add('collection_unavailable') }"; Repl = ''; Guards = @('L02') },
    @{ Id = 'P8 target scope resolved although another profile was not collected'; File = 'B0ToAssess.psm1'
       Find = "    for (`$n = 1; `$n -le `$M.Profiles.OtherRowCount; `$n++) {"; Repl = "    for (`$n = 1; `$n -le 0; `$n++) {"; Guards = @('S04') },
    @{ Id = 'P9 ".." path segments accepted'; File = 'B0Case.psm1'
       Find = "        if ((`$seg -eq '.') -or (`$seg -eq '..')) { return 'REL_DOT_SEGMENT' }"; Repl = ''; Guards = @('FN-REL', 'L07') },
    @{ Id = 'P10 rightmost NIKKE_B0 match used to split the copy path'; File = 'B0Case.psm1'
       Find = "`$mm = `$script:CopyCaseRx.Match(`$copy)"; Repl = "`$mm = ([regex]::new(`$script:CopyCaseRx.ToString(), 'RightToLeft')).Match(`$copy)"; Guards = @('L17') },
    @{ Id = 'P11 reparse points below the case root followed'; File = 'B0Case.psm1'
       Find = "        if (([IO.File]::GetAttributes(`$cur) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return @{ Ok = `$false; Code = 'REPARSE_POINT' } }"; Repl = ''; Guards = @('L19') },
    @{ Id = 'P12 manifest with different original case roots accepted'; File = 'B0Case.psm1'
       Find = "    if (`$roots.Count -gt 1) {"; Repl = "    if (`$false) {"; Guards = @('L16') },
    @{ Id = 'P13 contradicted profile attribution ignored'; File = 'B0Case.psm1'
       Find = "        else { `$res.Attribution = 'contradicted'; `$res.SidOrdinal = `$null; Add-BWarning `$M 'ALIAS_ATTRIBUTION_CONTRADICTED' }"
       Repl = "        else { `$res.Attribution = 'path_prefix_verified' }"; Guards = @('ATTR02') },
    @{ Id = 'P14 copy hash not compared with copy_sha256'; File = 'B0Case.psm1'
       Find = "        if ((`$c1.ToLowerInvariant() -cne `$h.Hash) -or (`$c2.ToLowerInvariant() -cne `$h.Hash)) { `$en.Status = 'HASH_MISMATCH'; continue }"; Repl = ''; Guards = @('L04') },
    @{ Id = 'P15 external root hash not compared'; File = 'B0Case.psm1'
       Find = "    elseif (`$null -ne `$ext) {"; Repl = "    elseif (`$false) {"; Guards = @('L01y', 'IX03b') },
    @{ Id = 'P16 empty Store-Tree attempt treated as complete'; File = 'B0ToAssess.psm1'
       Find = "    if ((`$reasons.Count -eq 0) -and (`$eff.Resolved -eq 0)) { `$reasons.Add('collection_unavailable'); `$Ctx.Notes['EMPTY_TREE_TREATED_PARTIAL'] = `$true }"; Repl = ''; Guards = @('L10b') },
    @{ Id = 'P17 C0-R01 integrity gate not applied'; File = 'B0ToAssess.psm1'
       Find = "    `$assessInput = Invoke-NikkeIntegrityGate -AssessInput `$assessInput -NegativeAllowed `$integrity.NegativeAllowed"; Repl = ''; Guards = @('C0R01-b', 'C0R01-c', 'C0R01-d', 'C0R01-e') },
    @{ Id = 'P18 C0-R01 index content mismatch ignored'; File = 'B0ToAssess.psm1'
       Find = "    if (`$content -cne 'verified') { [void]`$block.Add('INDEX_CONTENT_UNVERIFIED') }"; Repl = ''; Guards = @('C0R01-f') },
    @{ Id = 'P21 C0-R02 unknown issues state accepted (old -ne $false)'; File = 'B0ToAssess.psm1'
       Find = "`$issuesOk = (`$M.Issues.Status -ceq 'ok') -and (`$cnt -is [bool]) -and `$cnt"; Repl = "`$issuesOk = (`$cnt -ne `$false)"; Guards = @('C0R02-a', 'C0R02-b', 'C0R02-c') },
    @{ Id = 'P22 C0-R02 collection_aborted ignored'; File = 'B0ToAssess.psm1'
       Find = "`$finishedOk = [bool]`$M.Summary.ParseOk -and (`$ab -is [bool]) -and (-not `$ab)"; Repl = "`$finishedOk = `$true"; Guards = @('C0R02-e', 'C0R02-f') },
    @{ Id = 'P23 C0-R02 collector version ignored'; File = 'B0ToAssess.psm1'
       Find = "`$versionOk = (`$M.Summary.VersionStatus -ceq 'known')"; Repl = "`$versionOk = `$true"; Guards = @('C0R02-g', 'C0R02-g2') },
    @{ Id = 'P24 C0-R03 malformed issue records ignored'; File = 'B0ToAssess.psm1'
       Find = "    if (`$M.Issues.InvalidEntries -ne 0) { [void]`$block.Add('ISSUE_RECORD_INVALID') }"; Repl = ''; Guards = @('C0R03-a', 'C0R03-c', 'C0R03-e') },
    @{ Id = 'P25 C0-R03 unrecognised issue codes ignored'; File = 'B0ToAssess.psm1'
       Find = "    if (`$M.Issues.UnknownCodes -ne 0) { [void]`$block.Add('ISSUE_CODE_UNRECOGNIZED') }"; Repl = ''; Guards = @('C0R03-f', 'C0R03-f2') },
    @{ Id = 'P19 D-03 missing PEH folder treated as a completed search'; File = 'B0ToAssess.psm1'
       Find = "`$Ctx.Notes['PEH_FOLDER_ABSENCE_UNCONFIRMED'] = `$true; return (New-Cov 'missing' 'source_missing') }"; Repl = "return (New-Cov 'complete' 'none') }"; Guards = @('L01i') },
    @{ Id = 'P20 D-05 absent variants excluded without a confirmed search'; File = 'B0ToAssess.psm1'
       Find = "if (`$presence[`$a][`$v] -ceq 'absent') { `$ctx.Notes['VARIANT_ABSENCE_UNCONFIRMED'] = `$true }"; Repl = "if (`$presence[`$a][`$v] -ceq 'absent') { continue }"; Guards = @('L01g', 'L01i') },
    # ---- input 0.2 integration (internal integration plan, section 3; not in the public set)
    @{ Id = 'P26 P-4 issues count not checkable (null) reported as consistent'; File = 'B0ToAssess.psm1'
       Find = "`$cntOk = [bool]((`$cnt -is [bool]) -and `$cnt)"; Repl = "`$cntOk = [bool](`$cnt -ne `$false)"; Guards = @('I02P-cnt') },
    @{ Id = 'P27 P-6 SUMMARY external value not compared (reported as match)'; File = 'B0Case.psm1'
       Find = "if ((Get-BSha256Hex `$r.Bytes) -ceq `$ext) { `$I.ExternalSummary = 'match' }"; Repl = "if (`$true) { `$I.ExternalSummary = 'match' }"; Guards = @('I02P-summis') },
    @{ Id = 'P28 P-7 unknown collection_aborted reported as false'; File = 'B0ToAssess.psm1'
       Find = "aborted         = (-not ((`$ab -is [bool]) -and (-not `$ab)))"; Repl = "aborted         = (`$ab -eq `$true)"; Guards = @('I02P-ab') },
    # ---- P-11 collector rc2 (internal C0 closeout note, 2.3; not in the public set)
    @{ Id = 'P29 P-11 one issue-code list for all versions (rc2 code accepted in an rc1 case)'; File = 'B0Case.psm1'
       Find = "    '0.2.1-rc1' = @(`$script:KnownIssueCodes)"; Repl = "    '0.2.1-rc1' = @(`$script:KnownIssueCodes + @('launcher_path_not_local'))"; Guards = @('P11-b', 'P11-d') },
    @{ Id = 'P30 P-11 launcher_path_not_local no longer blocks negatives'; File = 'B0ToAssess.psm1'
       Find = "    if (@(`$M.Issues.Items | Where-Object { `$_.Code -ceq 'launcher_path_not_local' }).Count -gt 0) { [void]`$block.Add('LAUNCHER_PATH_NOT_LOCAL') }"; Repl = ""; Guards = @('P11-c', 'P11-c2') },
    # P2 (launcher debug.log / tinyget)
    @{ Id = 'P31 same-session rule bypassed (any later started joins the launch)'; File = 'LauncherLogs.psm1'
       Find = "`$same = `$reg.HasTs -and `$e.HasTs -and (`$e.Seg -eq `$reg.Seg) -and (Test-LlWithin `$reg.Sec `$e.Sec `$script:SameLaunchMaxSeconds)"; Repl = "`$same = `$true"; Guards = @('P2-03') },
    @{ Id = 'P32 uncertain launch reported as not_detected'; File = 'B0ToAssess.psm1'
       Find = "`$override = New-Cov 'partial' 'session_boundary_uncertain' }"; Repl = '}'; Guards = @('P2-03', 'P2-07') },
    @{ Id = 'P33 OnDownloadResult result=0 total>0 alone counted as download success'; File = 'LauncherLogs.psm1'
       Find = "`$full = `$s.Perform -and `$s.OdrOk"; Repl = "`$full = `$s.OdrOk"; Guards = @('P2-10') },   # G2: anchor follows the 265caca tinyget fix (OdrOk = result=0 and total>0 in ONE record)
    @{ Id = 'P34 failure signals ignored when success signals exist'; File = 'LauncherLogs.psm1'
       Find = "if (`$full -and (-not `$fail)) { `$state = 'success' }"; Repl = "if (`$full) { `$state = 'success' }"; Guards = @('P2-10') },
    @{ Id = 'P35 task ids linked across tinyget segments'; File = 'LauncherLogs.psm1'
       Find = "`$key = [string]`$seg + '|' + `$comp"; Repl = "`$key = 'x|' + `$comp"; Guards = @('P2-10') },
    @{ Id = 'P36 IOC host not checked (substring-like bundle match)'; File = 'LauncherLogs.psm1'
       Find = "    if (`$h -cne `$script:BundleHost) { return `$false }"; Repl = ''; Guards = @('P2-02') },
    @{ Id = 'P37 unverified (not RESOLVED) launcher copy analysed'; File = 'B0Case.psm1'
       Find = "if ((`$en.Status -cne 'RESOLVED') -or (`$null -eq `$en.Info) -or (`$null -eq `$en.LauncherN)) { continue }"
       Repl = "if ((`$null -eq `$en.Info) -or (`$null -eq `$en.LauncherN) -or (`$null -eq `$en.Rel)) { continue }"; Guards = @('P2-09') },
    @{ Id = 'P38 duplicate task: success wins over a contradicting failed copy'; File = 'B0ToAssess.psm1'
       Find = "if ((`$set -ccontains 'conflicting') -or ((`$set -ccontains 'success') -and (`$set -ccontains 'failed'))) { return 'conflicting' }"; Repl = ''; Guards = @('P2-11a') },
    @{ Id = 'P39 started wins over EIO in the same launch'; File = 'LauncherLogs.psm1'
       Find = "if (`$L.StartedSame -and `$L.EioSame) { `$L.Outcome = 'conflicting' }"; Repl = "if (`$false) { }"; Guards = @('P2-12') },
    @{ Id = 'P40 binary content ignored (complete negative despite unreadable bytes)'; File = 'B0ToAssess.psm1'
       Find = "if ([int]`$Item.Analysis.BinaryLines -gt 0) { return (New-Cov 'partial' 'format_unparsed') }"; Repl = ''; Guards = @('P2-13') },
    @{ Id = 'P41 unknown tinyget component folded into tiny_downloader'; File = 'LauncherLogs.psm1'
       Find = "        `$comp = 'other'`n        `$hm = "; Repl = "        `$comp = 'tiny'`n        `$hm = "; Guards = @('P2-14') },
    # Launcher root limit (P1 after G3)
    @{ Id = 'P42 effective root count ignores copies above the recorded count'; File = 'B0ToAssess.psm1'
       Find = "if (`$ri.Max -gt `$roots) { `$roots = `$ri.Max;"; Repl = "if (`$false) { `$roots = `$ri.Max;"; Guards = @('G2-14d', 'G2-14k') },
    @{ Id = 'P43 roots above the collector limit (16) reported complete'; File = 'B0ToAssess.psm1'
       Find = "if (`$roots -gt `$script:CollectorLauncherRootLimit) { `$reasons.Add('limit_reached');"; Repl = "if (`$false) { `$reasons.Add('limit_reached');"; Guards = @('G2-14c', 'G2-14c2') },
    # G4-A1: B4 / B6 shadow wiring
    @{ Id = 'P44 B4 / B6 analysers not called'; File = 'B0Case.psm1'
       Find = "    Read-BChromiumStores `$M`n"; Repl = "`n"; Guards = @('G4A-01', 'G4A-02') },
    @{ Id = 'P45 LevelDB origins configured before Y-03 (E3 candidate from an unconfirmed origin)'; File = 'B0Case.psm1'
       Find = "-ExpectedOrigins @() -Limits"; Repl = "-ExpectedOrigins @('https://launcher.example') -Limits"; Guards = @('G4A-02', 'G4A-08') },
    @{ Id = 'P46 total read budget over Code Cache / LevelDB copies not applied'; File = 'B0Case.psm1'
       Find = "([Math]::Min(`$perFile, ([long]`$M.Limits.MaxChromiumTotalBytes - `$S.BytesRead)))"; Repl = "(`$perFile)"; Guards = @('G4A-09b') },
    # R1-a: variant observation (diagnostic)
    @{ Id = 'P47 issue of the variant category not treated as a collection fault (B despite an issue)'; File = 'B0ToAssess.psm1'
       Find = "if (`$ni -gt 0) { [void]`$basis.Add('ISSUE_RECORDED'); `$fault = `$true }"; Repl = "if (`$false) { [void]`$basis.Add('ISSUE_RECORDED'); `$fault = `$true }"; Guards = @('R1A-04') },
    @{ Id = 'P48 explicit phase completion falls back like Test-PhaseOk (missing runtime record taken as completed)'; File = 'B0ToAssess.psm1'
       Find = "return ((`$M.Runtime.Status -ceq 'ok') -and (`$M.Runtime.Phases[`$Phase] -ceq 'completed'))"; Repl = "if (`$M.Runtime.Status -ceq 'ok') { return (`$M.Runtime.Phases[`$Phase] -ceq 'completed') }; return `$true"; Guards = @('R1A-03') },
    # SA-11 (PM-E-016): launcher logs re-hashed on the bytes actually read
    @{ Id = 'P49 launcher log bytes analysed without re-hashing them against the manifest hash (SA-11)'; File = 'B0Case.psm1'
       Find = "        elseif ((Get-BSha256Hex `$rb.Bytes) -cne ([string]`$en.Hash).ToLowerInvariant()) { `$item.Status = 'hash_changed' }   # SA-11: changed after the manifest check -> not analysed"; Repl = ''; Guards = @('SA11-02', 'SA11-03', 'SA11-04') },
    @{ Id = 'P50 changed launcher log copy reported with a generic reason instead of source_changed_during_scan (SA-11)'; File = 'B0ToAssess.psm1'
       Find = "        'hash_changed' { return (New-Cov 'error' 'source_changed_during_scan') }   # SA-11: copy changed after the manifest check, not analysed"; Repl = ''; Guards = @('SA11-04', 'SA11-05', 'SA11-06') }
)
$run = 0
if ($Only) {
    $Only = @($Only | ForEach-Object { $_ -split "," } | Where-Object { $_ })   # -File passes "P3,P26" as one string
    foreach ($o in $Only) { if (@($mutations | Where-Object { $_.Id.Split(' ')[0] -ceq $o }).Count -ne 1) { Write-Output ("ERROR    -Only: unknown mutation '{0}'" -f $o); exit 1 } }
}

$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('nikke-parser-mutation-' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $tmpRoot)
$bad = 0
try {
    $i = 0
    foreach ($m in $mutations) {
        $i++
        if ($Only -and (-not ($Only -ccontains $m.Id.Split(' ')[0]))) {
            $orig = [System.IO.File]::ReadAllText((Join-Path $srcDir $m.File), [System.Text.Encoding]::UTF8)
            $cnt0 = ([regex]::Matches($orig, [regex]::Escape($m.Find))).Count
            if ($cnt0 -ne 1) { Write-Output ("ERROR    {0}: anchor found {1} times (expected 1)" -f $m.Id, $cnt0); $bad++ }
            continue
        }
        $run++
        $dir = Join-Path $tmpRoot ('M' + $i)
        [void](New-Item -ItemType Directory -Path $dir)
        foreach ($f in @('B0Case.psm1', 'B0ToAssess.psm1', 'LauncherLogs.psm1', 'CodeCache.psm1', 'LevelDbLight.psm1', 'K2FResidual.psm1', 'TransportSecurity.psm1')) { Copy-Item -LiteralPath (Join-Path $srcDir $f) -Destination (Join-Path $dir $f) }
        $target = Join-Path $dir $m.File
        $src = [System.IO.File]::ReadAllText($target, [System.Text.Encoding]::UTF8)
        $count = ([regex]::Matches($src, [regex]::Escape($m.Find))).Count
        if ($count -ne 1) { Write-Output ("ERROR    {0}: anchor found {1} times (expected 1)" -f $m.Id, $count); $bad++; continue }
        [System.IO.File]::WriteAllText($target, $src.Replace($m.Find, $m.Repl), (New-Object System.Text.UTF8Encoding($true)))
        $out = & $exe -NoProfile -ExecutionPolicy RemoteSigned -File $runner -SrcDir $dir 2>&1 | ForEach-Object { [string]$_ }
        $code = $LASTEXITCODE
        $failLines = @($out | Where-Object { $_ -like 'FAIL *' })
        $guarded = @()
        foreach ($g in $m.Guards) { $guarded += @($failLines | Where-Object { $_ -match ('^FAIL\s+' + [regex]::Escape($g) + '\s') }) }
        if (($code -ne 0) -and ($guarded.Count -gt 0)) { Write-Output ("KILLED   {0} (exit {1}, {2} failing, guards hit: {3})" -f $m.Id, $code, $failLines.Count, $guarded.Count) }
        else { Write-Output ("SURVIVED {0} (exit {1}, failing: {2})" -f $m.Id, $code, (($failLines | Select-Object -First 3) -join ' | ')); $bad++ }
    }
}
finally {
    # Remove only the temporary folder created above.
    if ($tmpRoot.StartsWith([System.IO.Path]::GetTempPath()) -and (Split-Path -Leaf $tmpRoot).StartsWith('nikke-parser-mutation-')) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force }
}
if ($Only) { Write-Output ("Mutations: PARTIAL run {0} of {1} (anchors checked for all)  killed={2}  survived/error={3}" -f $run, $mutations.Count, ($run - $bad), $bad) }
else { Write-Output ("Mutations: {0}  killed={1}  survived/error={2}" -f $mutations.Count, ($mutations.Count - $bad), $bad) }
if ($bad -gt 0) { exit 1 }
exit 0
