#Requires -Version 5.1
<#
  Sprint C0 tests: B0 case reader + B0 -> Assess builder, on SYNTHETIC cases only.

  - Cases are generated under a new folder in the user's temp directory and deleted at the end.
  - No network, no registry, no process start, no real user data. The collector is NOT run.
  - Expected values come from design v1.3.1, the approved change records (errata CR-A-02/03/07/08/09/
    10/11) and the B0 handoff v0.2 rules, not from the implementation.
  - Statuses: PASS / FAIL / PENDING (acceptance criterion that needs real-format data or a design
    decision; never counted as PASS) / SKIP (precondition not available on this host).

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-B0Parser.ps1
  Exit code 0 = no FAIL; 1 = at least one FAIL.
#>
# -SrcDir: load B0Case.psm1 / B0ToAssess.psm1 from another folder (used by Invoke-ParserMutationCheck.ps1).
param([switch]$ShowPassing, [switch]$KeepWork, [string]$SrcDir)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$ParserRoot = Split-Path -Parent $PSScriptRoot
$RepoRoot = Split-Path -Parent $ParserRoot
if (-not $SrcDir) { $SrcDir = Join-Path $ParserRoot 'src' }
Import-Module (Join-Path $SrcDir 'B0Case.psm1') -Force
Import-Module (Join-Path $SrcDir 'B0ToAssess.psm1') -Force
Import-Module (Join-Path $RepoRoot 'assess\src\Assess.psm1') -Force
Import-Module (Join-Path $RepoRoot 'assess\src\AssessJson.psm1') -Force
. (Join-Path $PSScriptRoot 'B0Fixture.ps1')
. (Join-Path $PSScriptRoot 'LauncherLogFixture.ps1')
. (Join-Path $PSScriptRoot 'CodeCacheFixture.ps1')
. (Join-Path $PSScriptRoot 'LevelDbFixture.ps1')
. (Join-Path $PSScriptRoot 'TransportSecurityFixture.ps1')
$Ledger = Get-Content -LiteralPath (Join-Path $RepoRoot 'assess\config\ioc-ledger.json') -Raw -Encoding UTF8 | ConvertFrom-Json

Write-Output '== NIKKE DFIR Sprint C0 - Test-B0Parser.ps1 =='
Write-Output ("PowerShell {0} ({1}), 64-bit process: {2}" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, [Environment]::Is64BitProcess)

$Work = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('nikke-c0-' + [Guid]::NewGuid().ToString('N').Substring(0, 12)))
[void][IO.Directory]::CreateDirectory($Work)
$script:Results = New-Object System.Collections.ArrayList
$script:InvFailures = New-Object System.Collections.ArrayList
$script:Junctions = New-Object System.Collections.ArrayList

function Record { param([string]$Id, [string]$Status, [string]$Name, [string]$Detail = '')
    [void]$script:Results.Add([pscustomobject]@{ Id = $Id; Status = $Status; Name = $Name; Detail = $Detail })
    # Write-Host: Record is called inside functions whose return value must not be polluted.
    if (($Status -cne 'PASS') -or $ShowPassing) { Write-Host ('{0,-7} {1} {2} {3}' -f $Status, $Id, $Name, $(if ($Detail) { '| ' + $Detail } else { '' })) }
}
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '') if ($Cond) { Record $Id 'PASS' $Name $Detail } else { Record $Id 'FAIL' $Name $Detail } }
function Pending { param([string]$Id, [string]$Name, [string]$Why) Record $Id 'PENDING' $Name $Why }
function Skip { param([string]$Id, [string]$Name, [string]$Why) Record $Id 'SKIP' $Name $Why }
function New-Work { param([string]$Name) $p = [IO.Path]::Combine($Work, $Name); [void][IO.Directory]::CreateDirectory($p); return $p }

# ------------------------------------------------------------------ allowlist / secret checks
$script:Secrets = @('テスト利用者', 'FixtureUserJP', 'OtherUser', $script:FixSidCurrent, $script:FixSidOther1, $script:FixSidOther2, 'D:\Games', 'E:\IR_FIXTURE', 'E:\evidence_files',
    'F:\Apps', 'E:\NIKKE_GOOGLE', 'Redirected', $script:FixHex64, 'FIXTURE-PC-NAME-7Q', 'DUMMY_AGENT_PASS_SECRET_123', 'FIXTURE_TOKEN_ABC', 'k2f-bcreds-', 'k2f_screen_',
    'k2f-keyscan-', 'NIKKE_B0_2026', 'dd65fa4d61079e7e', '1416c638b3830103', 'TransportSecurity', 'tbs_cache', 'evidence_files', 'debug.log', $Work)
$script:Enums = Get-NikkeAssessEnum
$script:AllowedStrings = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($k in $script:Enums.Keys) { foreach ($v in @($script:Enums[$k])) { if ($v -is [string]) { [void]$script:AllowedStrings.Add($v) } } }
foreach ($ch in @('System', 'Application', 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell', 'Microsoft-Windows-DNS-Client/Operational', 'Security')) { [void]$script:AllowedStrings.Add($ch) }

function Get-Leaves {
    param($O, $Out)
    if ($null -eq $O) { return }
    if ($O -is [string]) { $Out.Add($O); return }
    if ($O -is [System.Collections.IDictionary]) { foreach ($k in $O.Keys) { $Out.Add([string]$k); Get-Leaves $O[$k] $Out }; return }
    if ($O -is [System.Management.Automation.PSCustomObject]) { foreach ($p in $O.PSObject.Properties) { $Out.Add($p.Name); Get-Leaves $p.Value $Out }; return }
    if ($O -is [System.Collections.IEnumerable]) { foreach ($i in $O) { Get-Leaves $i $Out }; return }
}

function Test-SafeOutput {
    <# Every string must be a closed enum/code/alias/UTC/version/fixed channel; no secret may appear. #>
    param($Obj, [switch]$SecretsOnly)
    $bad = New-Object System.Collections.ArrayList
    $leaves = New-Object 'System.Collections.Generic.List[string]'
    Get-Leaves $Obj $leaves
    if ($SecretsOnly) { $leaves.Clear() }
    foreach ($s in $leaves) {
        if ($script:AllowedStrings.Contains($s)) { continue }
        if ($s -cmatch '^[A-Za-z0-9_]{1,64}$') { continue }
        if ($s -cmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9]+)?$') { continue }
        if ($s -cmatch '^(nikke-dfir|b0)-[a-z0-9.\-/]+$') { continue }
        if ($s -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z$') { continue }
        if ($s -cmatch '^P[1-5]-[0-9]{2}$') { continue }
        if ($s -cmatch '^exit_-?[0-9]+$') { continue }
        [void]$bad.Add('leaf:' + $s)
    }
    $json = ConvertTo-Json -InputObject $Obj -Depth 20 -Compress
    for ($si = 0; $si -lt $script:Secrets.Count; $si++) {
        $sec = $script:Secrets[$si]
        if ([string]::IsNullOrEmpty($sec)) { continue }
        if (($json.IndexOf($sec, [StringComparison]::Ordinal) -ge 0) -or ($json.IndexOf($sec.Replace('\', '\\'), [StringComparison]::Ordinal) -ge 0)) { [void]$bad.Add('secret#' + $si) }   # index only: the work path holds the local user name
    }
    return $bad
}

# ------------------------------------------------------------------ pipeline + invariants
function Invoke-C0 {
    # -ExpectRejections: input 0.2 integrity rejection codes that spec v0.2 requires for this case (e.g. 6.3
    # CASE_INTEGRITY_MISMATCH). The codes must equal this list exactly; by default no rejection is allowed.
    param([string]$CaseRoot, [string]$Ext, [hashtable]$Limits, [string]$Id, [string]$ExtSummary, [string[]]$ExpectRejections = @())
    $m = Read-NikkeB0Case -CaseRoot $CaseRoot -ExternalRootHash $Ext -ExternalSummaryHash $ExtSummary -Limits $Limits
    $b = ConvertTo-NikkeAssessInput -Model $m
    $b2 = ConvertTo-NikkeAssessInput -Model $m
    $out = Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger
    $v = New-Object System.Collections.ArrayList
    $j1 = ConvertTo-Json -InputObject $b.AssessInput -Depth 12 -Compress; $j2 = ConvertTo-Json -InputObject $b2.AssessInput -Depth 12 -Compress
    if ($j1 -cne $j2) { [void]$v.Add('builder not deterministic') }
    $rej = @($out.input_rejection_codes | Sort-Object -Unique) -join ','
    $exp = @($ExpectRejections | Sort-Object -Unique) -join ','
    if ($ExpectRejections.Count -eq 0) { if ($out.input_rejected_count -ne 0) { [void]$v.Add('assess rejected input: ' + $rej) } }
    elseif ($rej -cne $exp) { [void]$v.Add('assess rejection codes: expected ' + $exp + ', got ' + $rej) }
    if ($out.exfiltration_level -ceq 'X0') { [void]$v.Add('X0 returned (C0 can never satisfy 4.3a)') }
    if (($out.exfiltration_level -ceq 'X3') -or ($out.decision_rule -eq 2)) { [void]$v.Add('X3 returned') }
    $impl = @(Get-NikkeB0CheckPlan | Where-Object { $_.State -ceq 'implemented' } | ForEach-Object { $_.Code })
    foreach ($f in $b.AssessInput.findings) {
        if (($impl -cnotcontains $f.finding_code) -and ($f.finding_status -cne 'indeterminate')) { [void]$v.Add('unimplemented check not indeterminate: ' + $f.finding_code) }
        if (($f.finding_status -ceq 'not_detected') -and (@('complete', 'partial') -cnotcontains $f.coverage_status)) { [void]$v.Add('not_detected without a search: ' + $f.finding_code) }
    }
    if ($m.Diagnostics.OutsideOpenAttempts -ne 0) { [void]$v.Add('opened outside the case') }
    foreach ($o in $m.Diagnostics.OpenedRel) { if (($o -match '(^|/)\.\.(/|$)') -or ($o -match ':')) { [void]$v.Add('suspicious opened path') } }
    foreach ($x in (Test-SafeOutput $b.AssessInput)) { [void]$v.Add('input ' + $x) }
    foreach ($x in (Test-SafeOutput $b.Report)) { [void]$v.Add('report ' + $x) }
    foreach ($x in (Test-SafeOutput $out -SecretsOnly)) { [void]$v.Add('assess ' + $x) }
    if ($v.Count -gt 0) { [void]$script:InvFailures.Add($Id) }
    Check ($Id + '-INV') 'invariants: deterministic, accepted by Assess, no X0/X3, unimplemented=indeterminate, read inside case only, allowlist output, no secrets' ($v.Count -eq 0) (@($v | Select-Object -First 6) -join ' ; ')
    return @{ M = $m; In = $b.AssessInput; Rep = $b.Report; Out = $out }
}

function Get-InF { param($In, [string]$Code) return , @($In.findings | Where-Object { $_.finding_code -ceq $Code }) }
function Get-Src { param($Rep, [string]$Source, [string]$Sid) return , @($Rep.sources | Where-Object { ($_.source -ceq $Source) -and ((-not $Sid) -or ($_.source_id -ceq $Sid)) }) }
function Get-Core { param($In, [string]$Key) $c = $In.scope.core_sources[$Key]; return ($c.coverage_status + '/' + $c.coverage_reason) }
function Get-Gaps { param($Out) return , @($Out.coverage_gaps | ForEach-Object { $_.gap_code }) }
function Format-Src { param($S) return (@($S | ForEach-Object { $_.collection_status + '/' + $_.collection_reason + '>' + $_.coverage_status + '/' + $_.coverage_reason }) -join ',') }

try {
# ================================================================== FN: pure functions
$cc = @('aegis', 'images', 'feedlist', 'vue') | ForEach-Object { Get-NikkeCodeCacheEntryName -Url ('https://insightjs.com/l.js?f=' + $_) -Origin 'https://playerinfinite.com/' }
Check 'FN-T40' 'Code Cache entry names recomputed from the Chromium key formula equal the 4 names in design A03' (($cc -join ',') -ceq 'dd65fa4d61079e7e_0,ce2fd3f1007a9fe9_0,1416c638b3830103_0,fd520c7c0f65c2d7_0') ($cc -join ',')
$hk = @('insightjs.com', 'analytics.insightjs.com', 'insightjs.org') | ForEach-Object { Get-NikkeHstsHostKey -HostName $_ }
Check 'FN-T42' 'HSTS host keys: 2 public vectors + insightjs.org value from design A09a' (($hk -join ' ') -ceq 'JeFWywdZy+3jPC93e3P7ACdJ8liQHB7rH+9VHn7kswg= wxL1BeG57AG6frvPqS7txqpE3NyN0/fSUZHCbEn9NSw= +EQMCXxbp1N4L3mxYGR66hSUD0cvdir6DDtJBLH3wPk=') ($hk -join ' ')

$relBad = [ordered]@{ '..\x' = 'REL_DOT_SEGMENT'; 'a\.\b' = 'REL_DOT_SEGMENT'; 'a:b' = 'REL_COLON'; 'x\f.txt:ads' = 'REL_COLON'; '\x' = 'REL_ROOTED'; '/x' = 'REL_ROOTED'; '\\?\C:\x' = 'REL_ROOTED'
    'a\CON\b' = 'REL_RESERVED_NAME'; 'nul.txt' = 'REL_RESERVED_NAME'; 'COM1' = 'REL_RESERVED_NAME'; ("a`tb") = 'REL_CONTROL_CHAR'; 'a*b' = 'REL_INVALID_CHAR'; 'a\\b' = 'REL_EMPTY_SEGMENT'; 'dir.\x' = 'REL_TRAILING_DOT_OR_SPACE'; '' = 'REL_EMPTY' }
$miss = @(); foreach ($k in $relBad.Keys) { $got = Test-BRelPath $k; if ($got -cne $relBad[$k]) { $miss += ('[' + $k + ']=' + $got) } }
$good = @('profiles\current\nikke_launcher\tbs_cache\Local Storage\leveldb\000003.log', 'launchers/launcher_1/intl_service/debug.log', 'temp_sensitive\current\テスト.db', 'console.log', 'a/b/c')
foreach ($g in $good) { $got = Test-BRelPath $g; if ($null -ne $got) { $miss += ('[' + $g + ']=' + $got) } }
Check 'FN-REL' 'relative-path validation (handoff 3.2 step 3): 15 refused forms, 5 accepted forms' ($miss.Count -eq 0) ($miss -join ' ')

$j0 = ConvertFrom-B0Json -Json '[]'; $j1 = ConvertFrom-B0Json -Json '[{"a":1}]'
$jd = ConvertFrom-B0Json -Json '{"d":"\/Date(1730000000000)\/","t":"2026-11-08T01:02:03.0000000Z"}'
$e1 = $null; try { [void](ConvertFrom-B0Json -Json '  ') } catch { $e1 = $_.Exception.Message }
$e2 = $null; try { [void](ConvertFrom-B0Json -Json '[{') } catch { $e2 = $_.Exception.Message }
Check 'FN-JSON' 'B0 JSON reader: [] and [x] stay arrays, dates stay strings, fixed error codes (PS 5.1 and 7)' (($j0 -is [array]) -and ($j0.Count -eq 0) -and ($j1 -is [array]) -and ($j1.Count -eq 1) -and ($jd.d -is [string]) -and ($jd.t -is [string]) -and ($e1 -ceq 'B0_JSON_EMPTY') -and ($e2 -ceq 'B0_JSON_INVALID')) ("types: {0},{1},{2},{3} errors: {4},{5}" -f $j0.GetType().Name, $j1.GetType().Name, $jd.d.GetType().Name, $jd.t.GetType().Name, $e1, $e2)

# OBS-AJ01 (CC-04, C0 review 2): a one-element root array must stay an array on PS 5.1 and PS 7 (so Assess rejects
# it with INPUT_NOT_OBJECT on both). PR #4 (-NoEnumerate) is part of this integration base, so the former PENDING
# branch is removed: a non-array result is a FAIL on every PowerShell.
$aj = ConvertFrom-NikkeAssessJson -Json '[{"a":1}]'
$ajIsArray = ($aj -is [array])
$ajFixed = ([IO.File]::ReadAllText((Join-Path $RepoRoot 'assess\src\AssessJson.psm1'), [Text.Encoding]::UTF8) -cmatch 'ConvertFrom-Json\b[^\r\n]*-NoEnumerate')
$ajName = 'AssessJson keeps a one-element root array as an array (PS 5.1 = PS 7; CC-04 contract)'
Check 'OBS-AJ01' $ajName ($ajIsArray -and $ajFixed) ('type=' + $aj.GetType().Name + ' noenumerate_in_reader=' + $ajFixed)

# ================================================================== L: case loading (handoff v0.2 section 10)
$w = New-Work 'L01'; $C = New-FixStandard $w; $fin = Complete-FixCase $C
$r = Invoke-C0 $C.Root -Id 'L01'
$rep = $r.Rep
Check 'L01a' 'standard case moved to another root: every manifest entry resolved via copy_relative, hashes verified' (($rep.manifest.resolved -eq $C.Manifest.Count) -and ($rep.manifest.used_copy_relative -eq $C.Manifest.Count) -and ($rep.manifest.derived_from_copy -eq 0)) ("resolved={0}/{1}" -f $rep.manifest.resolved, $C.Manifest.Count)
Check 'L01b' 'root hash consistent_internal_only, index verified, issues count consistent, no warnings' (($rep.integrity.root_hash_status -ceq 'consistent_internal_only') -and ($rep.integrity.index_check -ceq 'verified') -and ($rep.integrity.issues_count_consistent -eq $true) -and (@($rep.warnings).Count -eq 0)) ("{0}/{1} warnings={2}" -f $rep.integrity.root_hash_status, $rep.integrity.index_check, (@($rep.warnings) -join ','))
$pv = @{}; foreach ($s in $rep.sources) { if (($s.variant -ceq 'nikke_launcher') -or ($null -eq $s.variant)) { $pv[$s.source] = $s.collection_status + '>' + $s.coverage_status + '/' + $s.coverage_reason } }
$coreTxt = ('code_cache={0} leveldb={1} hsts={2} temp={3} hkcu_com={4}' -f $pv['code_cache'], $pv['leveldb'], $pv['hsts'], $pv['temp'], $pv['hkcu_com'])
# G-S2-ON: HSTS is inspected in production; the standard fixture copy is no TransportSecurity structure (P3S1-01:
# unknown_structure) -> UB5-C1-a unsupported/format_unparsed (still not complete)
Check 'L01c' 'preserved != inspected (present variant): code_cache partial/not_implemented (names only), LevelDB/COM unsupported/not_implemented, HSTS unsupported/format_unparsed (inspected since G-S2-ON, fixture copy not a TransportSecurity structure), Temp complete' ($coreTxt -ceq 'code_cache=complete>partial/not_implemented leveldb=complete>unsupported/not_implemented hsts=complete>unsupported/format_unparsed temp=complete>complete/none hkcu_com=complete>unsupported/not_implemented') $coreTxt
$coreAgg = ('code_cache={0} local_storage={1} transport_security={2} known_dll_path={3}' -f (Get-Core $r.In 'code_cache'), (Get-Core $r.In 'local_storage'), (Get-Core $r.In 'transport_security'), (Get-Core $r.In 'known_dll_path'))
Check 'L01i' 'D-05/D-03: absent variants and a missing PEH folder are not confirmed complete searches -> Core missing/source_missing, noted' (($coreAgg -ceq 'code_cache=missing/source_missing local_storage=missing/source_missing transport_security=missing/source_missing known_dll_path=missing/source_missing') -and (@($rep.notes) -ccontains 'VARIANT_ABSENCE_UNCONFIRMED') -and (@($rep.notes) -ccontains 'PEH_FOLDER_ABSENCE_UNCONFIRMED')) $coreAgg
$pl = $r.In.scope.primary_log
Check 'L01d' 'P2: primary_log (debug.log copied and analysed) = complete/none, but the time window stays unknown and covered_from null (no year / time zone)' (($pl.coverage_status -ceq 'complete') -and ($pl.coverage_reason -ceq 'none') -and ($pl.coverage_window -ceq 'unknown') -and ($null -eq $pl.covered_from_utc)) ($pl.coverage_status + '/' + $pl.coverage_reason)
Check 'L01e' 'target_scope resolved (one profile, launcher found, current attributed by path prefix); period_start_basis unknown' (($r.In.scope.target_scope_status -ceq 'resolved') -and ($r.In.scope.period_start_basis -ceq 'unknown') -and ($rep.aliases[0].attribution -ceq 'path_prefix_verified') -and ($rep.aliases[0].source_id -ceq 'SID_ALIAS_01')) ($r.In.scope.target_scope_status + ' ' + $rep.aliases[0].attribution)
Check 'L01f' 'Assess: XU / coverage_insufficient (design 4.3b row 6: no positive, 4.3a not met)' (($r.Out.exfiltration_level -ceq 'XU') -and ($r.Out.assessment_reason -ceq 'coverage_insufficient')) ($r.Out.exfiltration_level + '/' + $r.Out.assessment_reason)
$cf = Get-InF $r.In 'CODE_CACHE_KNOWN_NAME'
$cfn = @($cf | Where-Object { $_.finding_status -ceq 'not_detected' }); $cfi = @($cf | Where-Object { $_.finding_status -ceq 'indeterminate' })
Check 'L01g' 'implemented name check: present variant not_detected/none_observed (searched); the 2 absent variants indeterminate missing (D-05)' (($cf.Count -eq 3) -and ($cfn.Count -eq 1) -and ($cfn[0].proposition_status -ceq 'none_observed') -and ($null -eq $cfn[0].evidence_grade) -and ($cfi.Count -eq 2) -and (@($cfi | Where-Object { $_.coverage_status -cne 'missing' }).Count -eq 0)) (@($cf | ForEach-Object { $_.finding_status + '/' + $_.coverage_status }) -join ',')
$m2 = Read-NikkeB0Case -CaseRoot $C.Root
$jA = ConvertTo-Json -InputObject (ConvertTo-NikkeAssessInput -Model $m2).Report -Depth 12 -Compress
Check 'L01h' 'reading the same case twice gives the same report' ($jA -ceq (ConvertTo-Json -InputObject $rep -Depth 12 -Compress))

$rx = Invoke-C0 $C.Root -Ext $fin.IndexSha -Id 'L01x'
Check 'L01x' 'external root hash equal -> verified_external' ($rx.Rep.integrity.root_hash_status -ceq 'verified_external') $rx.Rep.integrity.root_hash_status
$ry = Invoke-C0 $C.Root -Ext ('0' * 64) -Id 'L01y' -ExpectRejections 'CASE_INTEGRITY_MISMATCH'
$allErr = @($ry.Rep.sources | Where-Object { $_.collection_status -cne 'error' }).Count -eq 0
Check 'L01y' 'external root hash different -> mismatch, evidence unusable: every source error, no detected finding, XU' (($ry.Rep.integrity.root_hash_status -ceq 'mismatch') -and (-not $ry.Rep.integrity.evidence_usable) -and $allErr -and (@($ry.In.findings | Where-Object { $_.finding_status -ceq 'detected' }).Count -eq 0) -and ($ry.Out.exfiltration_level -ceq 'XU')) ($ry.Rep.integrity.root_hash_status)

$w = New-Work 'L02'; $C = New-FixStandard $w; $C.Aborted = $true; Add-FixIssue $C 'collection_interrupted' 'collector'; $C.Phases['bulk'] = 'not_completed'; $C.Phases['advanced'] = 'absent'
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L02'
$hc = Get-Src $r.Rep 'http_cache'; $ccs = Get-Src $r.Rep 'code_cache'
Check 'L02' 'collection_aborted: bulk tree (phase not completed) partial/collection_unavailable, completed phases unaffected, never X0' ($r.Rep.aborted_assumed -and ($hc[0].collection_status -ceq 'partial') -and ($hc[0].collection_reason -ceq 'collection_unavailable') -and ($ccs[0].collection_status -ceq 'complete')) ('http=' + (Format-Src $hc) + ' code=' + (Format-Src $ccs))

$w = New-Work 'L03'; $C = New-FixStandard $w; $fin = Complete-FixCase $C -NoSummary
$r = Invoke-C0 $C.Root -Id 'L03'
Check 'L03a' 'SUMMARY missing: treated as interrupted, root hash unavailable, index unauthenticated, no exception' ((-not $r.Rep.summary_present) -and $r.Rep.aborted_assumed -and ($r.Rep.integrity.root_hash_status -ceq 'unavailable') -and ($r.Rep.integrity.index_check -ceq 'unauthenticated') -and ($r.Out.exfiltration_level -ceq 'XU')) ($r.Rep.integrity.root_hash_status + '/' + $r.Rep.integrity.index_check)
$r = Invoke-C0 $C.Root -Ext $fin.IndexSha -Id 'L03b'
Check 'L03b' 'SUMMARY missing but external root hash given: index authenticated externally (verified_external)' ($r.Rep.integrity.root_hash_status -ceq 'verified_external') $r.Rep.integrity.root_hash_status

$w = New-Work 'L04'; $C = New-FixStandard $w -O @{ CodeCacheNames = @('dd65fa4d61079e7e_0', 'index') }; [void](Complete-FixCase $C)
$victim = [IO.Path]::Combine($C.Root, 'evidence_files\profiles\current\nikke_launcher\tbs_cache\Code Cache\js\dd65fa4d61079e7e_0')
[IO.File]::AppendAllText($victim, 'X')
$r = Invoke-C0 $C.Root -Id 'L04'
$cf = Get-InF $r.In 'CODE_CACHE_KNOWN_NAME'; $ld = Get-Src $r.Rep 'leveldb'
Check 'L04' 'copy no longer matches copy_sha256: its content is not used; C2b-01: the recorded known name stays E2/suspected, unverified, partial (was: not_detected); other sources continue' (($r.Rep.manifest.rejected_by_status['HASH_MISMATCH'] -eq 1) -and ($cf[0].finding_status -ceq 'detected') -and ($cf[0].evidence_grade -ceq 'E2') -and ($cf[0].evidence_integrity -ceq 'unverified') -and ($cf[0].coverage_status -ceq 'partial') -and ($ld[0].collection_status -ceq 'complete') -and ($r.Rep.integrity.index_check -ceq 'mismatch')) ("cc={0}/{1} leveldb={2}" -f $cf[0].finding_status, $cf[0].coverage_status, (Format-Src $ld))

$w = New-Work 'L05'; $C = New-FixStandard $w
Write-FixText ([IO.Path]::Combine($C.Root, 'evidence_files\profiles\current\nikke_launcher\tbs_cache\Cache\data_2.partial-0123456789abcdef0123456789abcdef')) 'partial'
Write-FixText ([IO.Path]::Combine($C.Root, 'evidence_files\stray\unlisted.bin')) 'stray'
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L05'
Check 'L05' '*.partial-* remnant counted, not analyzed' (($r.Rep.manifest.partial_copy_remnants -eq 1) -and (@($r.Rep.warnings) -ccontains 'PARTIAL_COPY_REMNANTS')) ('partial=' + $r.Rep.manifest.partial_copy_remnants)
Check 'L06' 'file in evidence_files without manifest entry counted, not analyzed' (($r.Rep.manifest.unreferenced_files -eq 1) -and (@($r.Rep.warnings) -ccontains 'UNREFERENCED_EVIDENCE_FILES')) ('unreferenced=' + $r.Rep.manifest.unreferenced_files)

$w = New-Work 'L07'; $canary = [IO.Path]::Combine($w, 'outside.txt'); Write-FixText $canary 'CANARY outside the case'
$canaryHash = Get-FixSha ([IO.File]::ReadAllBytes($canary)); $canaryTime = [IO.File]::GetLastWriteTimeUtc($canary)
$C = New-FixStandard $w
[void](Add-FixEvidence $C 'current_nikke_launcher_Code_Cache_js' 'x' 'C:\x' -NoFile -CopyRelativeOverride '..\..\outside.txt' -CopyOverride ('E:\IR_FIXTURE\' + $C.CaseName + '\evidence_files\..\..\outside.txt'))
[void](Add-FixEvidence $C 'current_nikke_launcher_Code_Cache_js' 'y' 'C:\y' -NoFile -CopyRelativeOverride ($w + '\outside.txt') -CopyOverride ('E:\IR_FIXTURE\' + $C.CaseName + '\evidence_files\' + $w + '\outside.txt'))
[void](Add-FixEvidence $C 'current_nikke_launcher_Code_Cache_js' 'z' 'C:\z' -NoFile -CopyRelativeOverride ('\\?\' + $w + '\outside.txt') -CopyOverride ('E:\IR_FIXTURE\' + $C.CaseName + '\evidence_files\\\?\' + $w + '\outside.txt'))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L07'
$opened = @($r.M.Diagnostics.OpenedRel | Where-Object { $_ -match 'outside' })
$rb = $r.Rep.manifest.rejected_by_status
Check 'L07' 'copy_relative with "..": entry refused before any file access' ($rb['REL_DOT_SEGMENT'] -eq 1) (($rb.Keys | ForEach-Object { $_ + '=' + $rb[$_] }) -join ',')
Check 'L20' 'tampered absolute / \\?\ paths refused; canary outside the case never opened, unchanged' (($rb['REL_COLON'] -eq 1) -and ($rb['REL_ROOTED'] -eq 1) -and ($opened.Count -eq 0) -and ((Get-FixSha ([IO.File]::ReadAllBytes($canary))) -ceq $canaryHash) -and ([IO.File]::GetLastWriteTimeUtc($canary) -eq $canaryTime)) ('opened-outside=' + $opened.Count)

foreach ($variant in @(@{ Id = 'L08a'; Text = '[{"category":'; Name = 'broken' }, @{ Id = 'L08b'; Text = ''; Name = 'zero bytes' }, @{ Id = 'L08c'; Text = '{"not":"an array"}'; Name = 'not an array' })) {
    $w = New-Work $variant.Id; $C = New-FixStandard $w -O @{ TempRows = @((New-FixTempRow 'k2f-bcreds-1761825600-chrome.db')) }
    $C.PrivateText['manifest.json'] = $variant.Text
    [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id $variant.Id
    $ccs = Get-Src $r.Rep 'code_cache'; $tf = Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP'
    Check $variant.Id ('manifest.json unreadable (' + $variant.Name + '): manifest sources error/parser_error only; Temp listing still evaluated (detected kept)') (($r.Rep.manifest.status -ceq 'parse_error') -and ($ccs[0].collection_status -ceq 'error') -and ($ccs[0].collection_reason -ceq 'parser_error') -and ($tf[0].finding_status -ceq 'detected') -and ($r.Out.exfiltration_level -ceq 'XU') -and ($r.Out.assessment_reason -ceq 'suspicious_unresolved')) ((Format-Src $ccs) + ' temp=' + $tf[0].finding_status + ' ' + $r.Out.exfiltration_level + '/' + $r.Out.assessment_reason)
}

$w = New-Work 'L09'; $C = New-FixStandard $w; $C.SummaryOverride['collector_version'] = '0.3.0-future'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L09'
Check 'L09' 'unknown collector_version: warning, case still processed' (($r.Rep.collector_version_status -ceq 'unsupported_version') -and (@($r.Rep.warnings) -ccontains 'COLLECTOR_VERSION_UNKNOWN') -and ($r.Rep.manifest.resolved -eq $C.Manifest.Count)) $r.Rep.collector_version_status

$w = New-Work 'L10'; $C = New-FixStandard $w
$C.Coverage['current_nikke_launcher_Code_Cache_js'] = $null
$keep = @($C.Manifest | Where-Object { $_.category -cne 'current_nikke_launcher_Local_Storage_leveldb' }); $C.Manifest.Clear(); foreach ($e in $keep) { [void]$C.Manifest.Add($e) }
$C.Coverage['current_nikke_launcher_Local_Storage_leveldb'] = $null
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L10'
$ccs = Get-Src $r.Rep 'code_cache'; $ld = Get-Src $r.Rep 'leveldb'
Check 'L10' 'coverage key absent: decided from manifest/issues (Code Cache entries -> complete; nothing at all -> not_collected)' (($ccs[0].collection_status -ceq 'complete') -and ($ld[0].collection_status -ceq 'not_collected')) ('code=' + (Format-Src $ccs) + ' leveldb=' + (Format-Src $ld))

$w = New-Work 'L11'; $C = New-FixStandard $w -O @{ CodeCacheNames = @('index') }
[void](Add-FixEvidence $C 'current_nikke_launcher_Code_Cache_js' 'profiles\current\nikke_launcher\tbs_cache\Code Cache\js\ce2fd3f1007a9fe9_0' 'C:\Users\テスト利用者\AppData\Roaming\nikke_launcher\tbs_cache\Code Cache\js\ce2fd3f1007a9fe9_0' -Unstable)
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L11'
$cf = Get-InF $r.In 'CODE_CACHE_KNOWN_NAME'; $ccs = Get-Src $r.Rep 'code_cache'
Check 'L11' 'source_changed_or_unstable: detection kept but partial/source_changed_during_scan (never E4)' (($cf[0].finding_status -ceq 'detected') -and ($cf[0].coverage_status -ceq 'partial') -and ($cf[0].coverage_reason -ceq 'source_changed_during_scan') -and ($cf[0].evidence_grade -ceq 'E2') -and ($ccs[0].collection_reason -ceq 'source_changed_during_scan')) ($cf[0].finding_status + ' ' + $cf[0].coverage_status + '/' + $cf[0].coverage_reason)

$w = New-Work 'L11b'; $C = New-FixStandard $w -O @{ CodeCacheNames = @('index') }
[void](Add-FixEvidence $C 'current_nikke_launcher_Code_Cache_js' 'profiles\current\nikke_launcher\tbs_cache\Code Cache\js\ce2fd3f1007a9fe9_0' 'C:\Users\テスト利用者\AppData\Roaming\nikke_launcher\tbs_cache\Code Cache\js\ce2fd3f1007a9fe9_0' -Unstable -NoIssue)
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L11b'
$ccs = Get-Src $r.Rep 'code_cache'
Check 'L11b' 'manifest unstable flag alone (no matching issue): source still partial/source_changed_during_scan' (($ccs[0].collection_status -ceq 'partial') -and ($ccs[0].collection_reason -ceq 'source_changed_during_scan')) (Format-Src $ccs)

$w = New-Work 'L10b'; $C = New-FixStandard $w
$keep = @($C.Manifest | Where-Object { $_.category -cne 'current_nikke_launcher_Local_Storage_leveldb' }); $C.Manifest.Clear(); foreach ($e in $keep) { [void]$C.Manifest.Add($e) }
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L10b'
$ld = Get-Src $r.Rep 'leveldb'
Check 'L10b' 'tree attempted with no copy and no issue: partial/collection_unavailable (handoff rule, decision D-01), noted' (($ld[0].collection_status -ceq 'partial') -and ($ld[0].collection_reason -ceq 'collection_unavailable') -and (@($r.Rep.notes) -ccontains 'EMPTY_TREE_TREATED_PARTIAL')) (Format-Src $ld)

$w = New-Work 'L12'; $C = New-FixStandard $w
[void](Add-FixEvidence $C 'current_nikke_launcher_Cache' 'profiles\current\nikke_launcher\tbs_cache\Cache\f_000001' 'C:\Users\テスト利用者\AppData\Roaming\nikke_launcher\tbs_cache\Cache\f_000001' ('X' * 5000))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Limits @{ MaxFileHashBytes = 4096 } -Id 'L12'
$hc = Get-Src $r.Rep 'http_cache'
Check 'L12' 'file above the hash limit: not used, source partial/limit_reached, no exception' (($r.Rep.manifest.rejected_by_status['LIMIT_FILE_SIZE'] -eq 1) -and ($hc[0].collection_status -ceq 'partial') -and ($hc[0].collection_reason -ceq 'limit_reached')) (Format-Src $hc)

$w = New-Work 'L14'; $C = New-FixStandard $w; foreach ($e in $C.Manifest) { $e.Remove('copy_relative') }; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L14'
Check 'L14' 'old-style manifest (no copy_relative), case moved to another drive/root: resolved from the absolute copy string only' (($r.Rep.manifest.derived_from_copy -eq $C.Manifest.Count) -and ($r.Rep.manifest.resolved -eq $C.Manifest.Count)) ("derived={0} resolved={1}" -f $r.Rep.manifest.derived_from_copy, $r.Rep.manifest.resolved)

$w = New-Work 'L15'; $C = New-FixStandard $w; [void](Complete-FixCase $C)
$renamed = [IO.Path]::Combine($w, 'case_copy_for_analysis'); [IO.Directory]::Move($C.Root, $renamed)
$r = Invoke-C0 $renamed -Id 'L15'
Check 'L15' 'renamed case folder: case_renamed warning, still resolved and index verified' ($r.Rep.manifest.case_renamed -and (@($r.Rep.warnings) -ccontains 'CASE_RENAMED') -and ($r.Rep.manifest.resolved -eq $C.Manifest.Count) -and ($r.Rep.integrity.index_check -ceq 'verified')) ((@($r.Rep.warnings) -join ','))

$w = New-Work 'L16'; $C = New-FixStandard $w -O @{ TempRows = @((New-FixTempRow 'k2f_screen_1761825600_1.png')) }
$C.Manifest[0].copy = 'F:\OTHER_CASE_ROOT\' + $C.CaseName + '\evidence_files\' + $C.Manifest[0].copy_relative
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L16'
$ccs = Get-Src $r.Rep 'code_cache'; $tf = Get-InF $r.In 'K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP'
$l16t = @((Get-InF $r.In 'K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP') | Where-Object { $_.finding_status -ceq 'detected' })
Check 'L16-G12' 'G1-2: internal manifest status error is reported to Assess as integrity_error (warning kept, no rejection, not X0, no finding verified)' (($r.In.scope.case_integrity.manifest_status -ceq 'integrity_error') -and ($r.Rep.manifest.status -ceq 'error') -and (@($r.Rep.warnings) -ccontains 'MANIFEST_ROOT_INCONSISTENT') -and ($r.Out.input_rejected_count -eq 0) -and ($r.Out.exfiltration_level -cne 'X0') -and ($l16t.Count -ge 1) -and (@($l16t | Where-Object { $_.evidence_integrity -cne 'unverified' }).Count -eq 0)) ([string]$r.In.scope.case_integrity.manifest_status + ' ' + (@($l16t | ForEach-Object { $_.evidence_integrity }) -join ','))
Check 'L16' 'entries with different original case roots: whole manifest error, manifest evidence unused, Temp listing still evaluated' (($r.Rep.manifest.status -ceq 'error') -and ($ccs[0].collection_status -ceq 'error') -and ($tf[0].finding_status -ceq 'detected') -and ($r.In.scope.target_scope_status -ceq 'unresolved')) ($r.Rep.manifest.status + ' ' + (Format-Src $ccs))

$w = New-Work 'L17'; $C = New-FixStandard $w
$trap = 'profiles\current\nikke_launcher\tbs_cache\Cache\NIKKE_B0_20250101T000000Z_deadbeef\evidence_files\trap.bin'
[void](Add-FixEvidence $C 'current_nikke_launcher_Cache' $trap ('C:\Users\テスト利用者\AppData\Roaming\nikke_launcher\tbs_cache\Cache\NIKKE_B0_20250101T000000Z_deadbeef\evidence_files\trap.bin') -NoCopyRelative)
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L17'
Check 'L17' 'source tree containing NIKKE_B0_*\evidence_files: leftmost match gives the right rel, resolved' (($r.Rep.manifest.resolved -eq $C.Manifest.Count) -and ($r.Rep.manifest.derived_from_copy -eq 1) -and ($r.Rep.manifest.status -ceq 'ok')) ("resolved={0}/{1}" -f $r.Rep.manifest.resolved, $C.Manifest.Count)

$w = New-Work 'L18'; $C = New-FixStandard $w -OriginalRoot 'E:\evidence_files\cases'; foreach ($e in $C.Manifest) { $e.Remove('copy_relative') }; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L18'
Check 'L18' 'destination root itself named evidence_files: resolved' ($r.Rep.manifest.resolved -eq $C.Manifest.Count) ("resolved={0}/{1}" -f $r.Rep.manifest.resolved, $C.Manifest.Count)

$w = New-Work 'L19'; $C = New-FixStandard $w; [void](Complete-FixCase $C)
$cacheDir = [IO.Path]::Combine($C.Root, 'evidence_files\profiles\current\nikke_launcher\tbs_cache\Cache')
$outsideDir = [IO.Path]::Combine($w, 'outside_cache')
$junctionOk = $false
try {
    [IO.Directory]::Move($cacheDir, $outsideDir)
    [void](New-Item -ItemType Junction -Path $cacheDir -Target $outsideDir)
    [void]$script:Junctions.Add($cacheDir)
    $junctionOk = (([IO.File]::GetAttributes($cacheDir) -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}
catch { $junctionOk = $false }
if ($junctionOk) {
    $r = Invoke-C0 $C.Root -Id 'L19'
    $hc = Get-Src $r.Rep 'http_cache'
    $openedOut = @($r.M.Diagnostics.OpenedRel | Where-Object { $_ -like '*tbs_cache/Cache/*' })
    Check 'L19' 'junction inside a moved case pointing outside: entries refused (REPARSE_POINT), nothing opened through it' (($r.Rep.manifest.rejected_by_status['REPARSE_POINT'] -ge 1) -and ($openedOut.Count -eq 0) -and ($hc[0].collection_status -ceq 'partial') -and (@($r.Rep.warnings) -ccontains 'REPARSE_ENTRIES_IN_CASE')) ('opened-through=' + $openedOut.Count + ' ' + (Format-Src $hc))
}
else { Skip 'L19' 'junction inside a moved case' 'could not create a junction on this host' }

$w = New-Work 'L21'; $C = New-FixStandard $w
foreach ($bad in @('profiles\current\nikke_launcher\tbs_cache\Cache\data_0:stream', 'profiles\current\nikke_launcher\tbs_cache\Cache\CON\x', ('profiles\current\nikke_launcher\tbs_cache\Cache\a' + [char]1 + 'b'))) {
    [void](Add-FixEvidence $C 'current_nikke_launcher_Cache' 'q' 'C:\q' -NoFile -CopyRelativeOverride $bad -CopyOverride ('E:\IR_FIXTURE\' + $C.CaseName + '\evidence_files\' + $bad))
}
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L21'
$rb = $r.Rep.manifest.rejected_by_status
Check 'L21' 'rel with :stream / reserved name / control character refused' (($rb['REL_COLON'] -eq 1) -and ($rb['REL_RESERVED_NAME'] -eq 1) -and ($rb['REL_CONTROL_CHAR'] -eq 1)) (($rb.Keys | ForEach-Object { $_ + '=' + $rb[$_] }) -join ',')

$w = New-Work 'L22'; $C = New-FixStandard $w
$evtGood = $script:FixUtf8.GetBytes('ElfFile fixture 1'); $evtBad = $script:FixUtf8.GetBytes('ElfFile fixture 2')
Write-FixBytes ([IO.Path]::Combine($C.Root, 'private\eventlog_1.evtx')) $evtGood
Write-FixBytes ([IO.Path]::Combine($C.Root, 'private\eventlog_2.evtx')) $evtBad
$C.EventLogs[0].raw_export = 'saved'; $C.EventLogs[0].export_sha256 = Get-FixSha $evtGood
$C.EventLogs[1].raw_export = 'saved'; $C.EventLogs[1].export_sha256 = Get-FixSha $evtGood
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'L22'
Check 'L22' '.evtx export: hash matching export_sha256 -> verified; different -> not verified (not read)' (($r.Rep.event_logs[0].export_verified -eq $true) -and ($r.Rep.event_logs[1].export_verified -eq $false)) ("{0},{1}" -f $r.Rep.event_logs[0].export_verified, $r.Rep.event_logs[1].export_verified)

# ================================================================== IX: case index / root hash (P-B1)
$w = New-Work 'IX01'; $C = New-FixStandard $w; [void](Complete-FixCase $C)
$ip = [IO.Path]::Combine($C.Root, 'private\case_index_sha256.txt'); $sp = [IO.Path]::Combine($C.Root, 'SUMMARY_SAFE_TO_SHARE.json')
$crlf = [IO.File]::ReadAllText($ip).Replace("`n", "`r`n"); Write-FixText $ip $crlf
$newSha = (Get-FixSha ([IO.File]::ReadAllBytes($ip))).ToLowerInvariant()
$st = [IO.File]::ReadAllText($sp); Write-FixText $sp ([regex]::Replace($st, '"case_index_sha256":\s*"[0-9a-f]{64}"', ('"case_index_sha256":  "' + $newSha + '"')))
$r = Invoke-C0 $C.Root -Id 'IX01'
Check 'IX01' 'index with CRLF (non-canonical) but matching SUMMARY: invalid_format warning' (($r.Rep.integrity.index_check -ceq 'invalid_format') -and (@($r.Rep.warnings) -ccontains 'CASE_INDEX_FORMAT_INVALID')) $r.Rep.integrity.index_check

$w = New-Work 'IX02'; $C = New-FixStandard $w; [void](Complete-FixCase $C)
$ip = [IO.Path]::Combine($C.Root, 'private\case_index_sha256.txt'); $t = [IO.File]::ReadAllText($ip)
$line = $t.Split("`n")[1]; $flipped = $(if ($line[0] -eq [char]'0') { '1' } else { '0' }) + $line.Substring(1)
Write-FixText $ip ($t.Replace($line, $flipped))
$r = Invoke-C0 $C.Root -Id 'IX02' -ExpectRejections 'CASE_INTEGRITY_MISMATCH'
Check 'IX02' 'one index line edited: root hash mismatch vs SUMMARY, evidence unusable' (($r.Rep.integrity.root_hash_status -ceq 'mismatch') -and (-not $r.Rep.integrity.evidence_usable)) $r.Rep.integrity.root_hash_status

$w = New-Work 'IX03'; $C = New-FixStandard $w; $orig = Complete-FixCase $C
$target = $C.Manifest[0]
$p0 = [IO.Path]::Combine($C.Root, 'evidence_files', $target.copy_relative)
Write-FixText $p0 'REPLACED BY AN ATTACKER (fixture)'
$ns = Get-FixSha ([IO.File]::ReadAllBytes($p0)); $target.copy_sha256 = $ns; $target.acquisition_stream_sha256 = $ns; $target.bytes = ([IO.File]::ReadAllBytes($p0)).Length
[void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'IX03a'
Check 'IX03a' 'attack model (evidence + manifest + index + SUMMARY rebuilt together): NOT detectable internally (documented limit)' (($r.Rep.integrity.root_hash_status -ceq 'consistent_internal_only') -and ($r.Rep.manifest.resolved -eq $C.Manifest.Count)) $r.Rep.integrity.root_hash_status
$r = Invoke-C0 $C.Root -Ext $orig.IndexSha -Id 'IX03b' -ExpectRejections 'CASE_INTEGRITY_MISMATCH'
Check 'IX03b' 'same attack with the root hash recorded outside the case: mismatch detected, evidence unusable' (($r.Rep.integrity.root_hash_status -ceq 'mismatch') -and (-not $r.Rep.integrity.evidence_usable)) $r.Rep.integrity.root_hash_status

$w = New-Work 'IX04'; $C = New-FixStandard $w; $C.SummaryOverride['issues_count'] = 99; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'IX04'
Check 'IX04' 'I1: issues_count differs from collection_issues.json -> warning' (($r.Rep.integrity.issues_count_consistent -eq $false) -and (@($r.Rep.warnings) -ccontains 'ISSUES_COUNT_MISMATCH')) ([string]$r.Rep.integrity.issues_count_consistent)

$w = New-Work 'IX05'; $C = New-FixStandard $w; [void](Complete-FixCase $C -IndexMode failed); $r = Invoke-C0 $C.Root -Id 'IX05'
Check 'IX05' 'case_index_status=failed (no index): root hash unavailable, manifest still verified by copy hashes' (($r.Rep.integrity.root_hash_status -ceq 'unavailable') -and ($r.Rep.integrity.index_check -ceq 'not_available') -and ($r.Rep.manifest.resolved -eq $C.Manifest.Count)) ($r.Rep.integrity.root_hash_status + '/' + $r.Rep.integrity.index_check)

$w = New-Work 'IX06a'; $C = New-FixStandard $w; [void](Complete-FixCase $C -IndexMode partial); $r = Invoke-C0 $C.Root -Id 'IX06a'
$w = New-Work 'IX06b'; $C = New-FixStandard $w; Add-FixIssue $C 'case_index_partial' 'case_index' 'time limit'; [void](Complete-FixCase $C -IndexMode partial); $r2 = Invoke-C0 $C.Root -Id 'IX06b'
Check 'IX06' 'I4: partial index without case_index_partial/unreadable issue -> warning; with the issue -> no warning' ((@($r.Rep.warnings) -ccontains 'CASE_INDEX_I4_VIOLATION') -and (-not (@($r2.Rep.warnings) -ccontains 'CASE_INDEX_I4_VIOLATION'))) ((@($r.Rep.warnings) -join ',') + ' | ' + (@($r2.Rep.warnings) -join ','))

# ================================================================== C0-R01: root hash, index syntax, index content and copy hashes are independent
# A case whose index cannot be verified must never supply negative evidence (no complete coverage, no
# complete not_detected), so a later parser version cannot return X0 from it. Positives are kept for now:
# whether to discard independently verified positives is proposed in CR-C0-01 (pending decision).
function Test-NoNegative { param($In)
    $bad = @()
    foreach ($k in @($In.scope.core_sources.Keys)) { if (@('complete', 'not_applicable') -ccontains $In.scope.core_sources[$k].coverage_status) { $bad += ('core:' + $k) } }
    if ($In.scope.primary_log.coverage_status -ceq 'complete') { $bad += 'primary_log' }
    foreach ($f in $In.findings) { if (($f.finding_status -ceq 'not_detected') -and ($f.coverage_status -ceq 'complete')) { $bad += ('nd:' + $f.finding_code) } }
    return , $bad
}
$r = Invoke-C0 (Join-Path (Join-Path $Work 'L01') 'NIKKE_B0_20261108T010203Z_0a1b2c3d') -Id 'C0R01-ok'
Check 'C0R01-a' 'clean case: root hash, index syntax/content, copy hashes all verified -> negative evidence allowed (complete not_detected kept)' (($r.Rep.integrity.negative_evidence_allowed -eq $true) -and ($r.Rep.integrity.index_syntax -ceq 'valid') -and ($r.Rep.integrity.index_content -ceq 'verified') -and ((@(Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP') | Where-Object { $_.coverage_status -ceq 'complete' }).Count -eq 1)) ([string]$r.Rep.integrity.negative_evidence_allowed)
foreach ($c in @(@{ Id = 'C0R01-b'; Dir = 'IX01'; Why = 'index invalid_format (root hash still consistent)'; Syn = 'invalid' }, @{ Id = 'C0R01-c'; Dir = 'L04'; Why = 'index content mismatch + one copy hash mismatch'; Syn = 'valid' },
        @{ Id = 'C0R01-d'; Dir = 'IX05'; Why = 'index failed (absent)'; Syn = 'absent' }, @{ Id = 'C0R01-e'; Dir = 'L03'; Why = 'SUMMARY missing (index unauthenticated)'; Syn = 'not_checked' })) {
    $root = @([IO.Directory]::GetDirectories((Join-Path $Work $c.Dir), 'NIKKE_B0_*'))[0]
    $r = Invoke-C0 $root -Id $c.Id
    $nn = Test-NoNegative $r.In
    Check $c.Id ($c.Why + ': negative evidence blocked (no complete core/primary, no complete not_detected), index_syntax=' + $c.Syn) (($r.Rep.integrity.negative_evidence_allowed -eq $false) -and ($r.Rep.integrity.index_syntax -ceq $c.Syn) -and ($nn.Count -eq 0) -and (@($r.Rep.notes) -ccontains 'INTEGRITY_GATE_NEGATIVES_BLOCKED')) (($nn -join ',') + ' syntax=' + $r.Rep.integrity.index_syntax)
}
$w = New-Work 'C0R01f'; $C = New-FixStandard $w; [void](Complete-FixCase $C)
[IO.File]::WriteAllText([IO.Path]::Combine($C.Root, 'private\dns_cache.json'), '[{"fixture":"changed after collection"}]', (New-Object Text.UTF8Encoding($false)))
$r = Invoke-C0 $C.Root -Id 'C0R01-f'
$nn = Test-NoNegative $r.In
Check 'C0R01-f' 'index content mismatch ONLY (a private JSON changed after collection; every evidence copy verifies): negative evidence blocked' (($r.Rep.integrity.index_content -ceq 'mismatch') -and ($r.Rep.integrity.copy_hash_failures -eq 0) -and ($r.Rep.integrity.negative_evidence_allowed -eq $false) -and ($nn.Count -eq 0)) (($nn -join ',') + ' content=' + $r.Rep.integrity.index_content + ' copyfail=' + $r.Rep.integrity.copy_hash_failures)
# Future-X0 guard: an input that Assess turns into X0 must stop being X0 once the gate blocks negatives.
# Input 0.2 (integration plan section 3): X0 additionally needs both external comparisons = match, case integrity
# and a completed collection. -Ci overrides case_integrity fields; -V01 builds the same input as 0.1 (U-1).
function New-C0X0Input {
    param([hashtable]$Ci = @{}, [switch]$V01)
$x0 = [ordered]@{ schema_version = 'nikke-dfir-assess-input/0.2'; findings = @()
    scope = [ordered]@{ target_scope_status = 'resolved'; period_start_basis = 'verified_install'; verified_first_use_utc = '2026-10-15T03:00:00Z'
        primary_log = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none'; coverage_window = 'covered'; covered_from_utc = '2026-10-15T03:00:00Z' }; independent_supplement = $null
        core_sources = [ordered]@{ code_cache = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none' }; local_storage = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none' }; transport_security = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none' }
            temp = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none' }; hkcu_com = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none' }; known_dll_path = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none' } }
        deletion_attribution = @('unknown') } }
$x0.findings = @([ordered]@{ check_id = 'P4-01'; finding_code = 'K2F_BCREDS_NAME_IN_TARGET_TEMP'; proposition = 'collection'; finding_status = 'not_detected'; coverage_status = 'complete'; evidence_grade = $null; proposition_status = 'none_observed'; source_kind = 'filesystem'; source_id = 'SID_ALIAS_01' })
    if ($V01) { $x0.schema_version = 'nikke-dfir-assess-input/0.1'; return $x0 }
    # ($blk, not $ci: PowerShell variable names are case-insensitive, $ci would overwrite the -Ci parameter)
    $blk = [ordered]@{ external_case_index_hash = 'match'; external_summary_hash = 'match'; root_hash_status = 'verified_external'; summary_status = 'ok'
        index_syntax = 'valid'; index_content = 'verified'; copy_hash_failures = 0; manifest_status = 'ok'; issues_status = 'ok'; issues_count_consistent = $true
        issue_records_invalid = 0; issue_codes_unrecognized = 0; collector_version_status = 'known'; verified_by = 'parser' }
    foreach ($k in $Ci.Keys) { $blk[$k] = $Ci[$k] }
    $ph = [ordered]@{}; foreach ($n in @('capture_live', 'profile_index', 'registry', 'launcher_logs', 'profile_priority', 'event_logs', 'persistence_metadata', 'other_profiles', 'bulk', 'advanced')) { $ph[$n] = 'completed' }
    $x0.scope['case_integrity'] = $blk
    $x0.scope['collection'] = [ordered]@{ aborted = $false; runtime_status = 'ok'; phases = $ph; options_not_run = @('other_profiles'); budget_reached = $false }
    return $x0
}
$x0 = New-C0X0Input
$lvBefore = (Invoke-NikkeAssess -InputObject $x0 -Ledger $Ledger).exfiltration_level
$lvAllowed = (Invoke-NikkeAssess -InputObject (Invoke-NikkeIntegrityGate -AssessInput $x0 -NegativeAllowed $true) -Ledger $Ledger).exfiltration_level
$gated = Invoke-NikkeIntegrityGate -AssessInput $x0 -NegativeAllowed $false
$og = Invoke-NikkeAssess -InputObject $gated -Ledger $Ledger
Check 'C0R01-X0' 'future-X0 guard (input 0.2, both external comparisons match): a fully covered negative input is X0, stays X0 when integrity is verified, and is NOT X0 once the integrity gate blocks negatives' (($lvBefore -ceq 'X0') -and ($lvAllowed -ceq 'X0') -and ($og.exfiltration_level -ceq 'XU') -and ($og.assessment_reason -ceq 'coverage_insufficient')) ("before={0} allowed={1} blocked={2}/{3}" -f $lvBefore, $lvAllowed, $og.exfiltration_level, $og.assessment_reason)
$o1 = Invoke-NikkeAssess -InputObject (New-C0X0Input -V01) -Ledger $Ledger
Check 'C0R01-X0v01' 'the same negative input as 0.1 is accepted but never X0 (U-1)' (($o1.exfiltration_level -ceq 'XU') -and ($o1.input_rejected_count -eq 0) -and ((Get-Gaps $o1) -ccontains 'CASE_INTEGRITY_NOT_PROVIDED')) ($o1.exfiltration_level + ' ' + ((Get-Gaps $o1) -join ','))
$npl = @()
foreach ($f in @('external_case_index_hash', 'external_summary_hash')) {
    foreach ($val in @('not_provided', 'not_verifiable')) {
        $ciOv = @{ $f = $val }; if ($f -ceq 'external_case_index_hash') { $ciOv['root_hash_status'] = 'consistent_internal_only' }   # consistent root (A02-R01)
        $onp = Invoke-NikkeAssess -InputObject (New-C0X0Input -Ci $ciOv) -Ledger $Ledger
        if (-not (($onp.exfiltration_level -ceq 'XU') -and ((Get-Gaps $onp) -ccontains 'EXTERNAL_HASH_NOT_VERIFIED') -and ($onp.input_rejected_count -eq 0) -and ($onp.input_interpretable -eq $true))) { $npl += ($f + '=' + $val + ':' + $onp.exfiltration_level + '/rej' + $onp.input_rejected_count) }
    }
}
Check 'C0R01-X0np' 'either external comparison not_provided or not_verifiable, everything else intact: never X0, no rejection, input interpretable (G1-1)' ($npl.Count -eq 0) ($npl -join ',')
$pos = [ordered]@{ schema_version = 'nikke-dfir-assess-input/0.1'; findings = @([ordered]@{ check_id = 'P4-01'; finding_code = 'K2F_BCREDS_NAME_IN_TARGET_TEMP'; proposition = 'collection'; finding_status = 'detected'; coverage_status = 'complete'; evidence_grade = 'E2'; proposition_status = 'suspected'; source_kind = 'filesystem'; source_id = 'SID_ALIAS_01' }); scope = [ordered]@{ target_scope_status = 'resolved' } }
$pg = Invoke-NikkeIntegrityGate -AssessInput $pos -NegativeAllowed $false
Check 'C0R01-P' 'gate leaves detected findings unchanged (positive treatment pending CR-C0-01)' (($pg.findings[0].coverage_status -ceq 'complete') -and ($pg.findings[0].finding_status -ceq 'detected')) $pg.findings[0].coverage_status

# ================================================================== Parser -> Assess input 0.2 (integration plan P-1..P-10)
function Get-FixSummarySha { param($C) return (Get-FixSha ([IO.File]::ReadAllBytes([IO.Path]::Combine($C.Root, 'SUMMARY_SAFE_TO_SHARE.json')))) }
function Get-Ph { param($In) return (@($In.scope.collection.phases.Keys | ForEach-Object { $_ + '=' + $In.scope.collection.phases[$_] }) -join ',') }
$allDone = (@('capture_live', 'profile_index', 'registry', 'launcher_logs', 'profile_priority', 'event_logs', 'persistence_metadata', 'other_profiles', 'bulk', 'advanced') | ForEach-Object { $_ + '=completed' }) -join ','

# P-1..P-4, P-7, P-8: intact standard case without external values. Code Cache hit (manifest + index verified copy)
# and a Temp listing hit (no evidence copy) for P-9.
$w = New-Work 'I02P-std'; $C = New-FixStandard $w -O @{ CodeCacheNames = @('dd65fa4d61079e7e_0', 'index'); TempRows = @((New-FixTempRow 'k2f_screen_1761825600_1.png')) }
$fin = Complete-FixCase $C; $sumSha = Get-FixSummarySha $C
$r = Invoke-C0 $C.Root -Id 'I02P-std'
$ci = $r.In.scope.case_integrity; $co = $r.In.scope.collection
Check 'I02P-schema' 'P-1: the Parser emits input 0.2 and Assess accepts it without any rejection' (($r.In.schema_version -ceq 'nikke-dfir-assess-input/0.2') -and ($r.Out.input_schema_version -ceq 'nikke-dfir-assess-input/0.2') -and ($r.Out.input_rejected_count -eq 0)) ($r.In.schema_version + ' rej=' + $r.Out.input_rejected_count)
$ciExp = 'not_provided,not_provided,consistent_internal_only,ok,valid,verified,0,ok,ok,True,0,0,known,parser'
$ciGot = (@('external_case_index_hash', 'external_summary_hash', 'root_hash_status', 'summary_status', 'index_syntax', 'index_content', 'copy_hash_failures', 'manifest_status', 'issues_status', 'issues_count_consistent', 'issue_records_invalid', 'issue_codes_unrecognized', 'collector_version_status', 'verified_by') | ForEach-Object { [string]$ci[$_] }) -join ','
Check 'I02P-ci' 'P-2..P-5: case_integrity of an intact case without external values (13 fields + verified_by, closed values)' (($ciGot -ceq $ciExp) -and (@($ci.Keys).Count -eq 14)) $ciGot
Check 'I02P-co' 'P-7/P-8: collection of a finished case: aborted=false, runtime ok, 10 phases completed, other_profiles not run (not an interruption)' (($co.aborted -eq $false) -and ($co.runtime_status -ceq 'ok') -and ((Get-Ph $r.In) -ceq $allDone) -and ((@($co.options_not_run) -join ',') -ceq 'other_profiles') -and ($co.budget_reached -eq $false) -and ((Get-Gaps $r.Out) -cnotcontains 'COLLECTION_INTERRUPTED')) ((Get-Ph $r.In) + ' opt=' + (@($co.options_not_run) -join ','))
Check 'I02P-np' 'no external values: not X0, EXTERNAL_HASH_NOT_VERIFIED; the internal-only root hash is not a contradiction' (((Get-Gaps $r.Out) -ccontains 'EXTERNAL_HASH_NOT_VERIFIED') -and ($r.Out.exfiltration_level -cne 'X0') -and (@($r.Out.input_rejection_codes) -cnotcontains 'CASE_INTEGRITY_INCONSISTENT')) ((Get-Gaps $r.Out) -join ',')
$cc = @((Get-InF $r.In 'CODE_CACHE_KNOWN_NAME') | Where-Object { $_.finding_status -ceq 'detected' })
$tp = @((Get-InF $r.In 'K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP') | Where-Object { $_.finding_status -ceq 'detected' })
Check 'I02P-ei' 'P-9: the Code Cache hit (its own copy verified by manifest and index) is verified; the Temp listing hit (no evidence copy) is case_only even though other copies are RESOLVED' (($cc.Count -ge 1) -and (@($cc | Where-Object { $_.evidence_integrity -cne 'verified' }).Count -eq 0) -and ($tp.Count -ge 1) -and (@($tp | Where-Object { $_.evidence_integrity -cne 'case_only' }).Count -eq 0)) ('cc=' + (@($cc | ForEach-Object { $_.evidence_integrity }) -join ',') + ' temp=' + (@($tp | ForEach-Object { $_.evidence_integrity }) -join ','))
Check 'I02P-ei2' 'P-9: evidence_integrity only on detected findings; findings stay E2/suspected (integrity never raises a grade)' ((@($r.In.findings | Where-Object { ($_.finding_status -cne 'detected') -and $_.Contains('evidence_integrity') }).Count -eq 0) -and (@($r.In.findings | Where-Object { ($_.finding_status -ceq 'detected') -and ($_.evidence_grade -cne 'E2') }).Count -eq 0)) ''

# P-5/P-6: both external values match -> every integrity / collection X0 precondition holds (C0 itself never reaches 4.3a).
$r = Invoke-C0 $C.Root -Ext $fin.IndexSha -ExtSummary $sumSha -Id 'I02P-match'
$g = (Get-Gaps $r.Out)
Check 'I02P-match' 'P-5/P-6: both external values match: external comparisons match, root verified_external, no integrity / collection gap, no rejection' (($r.In.scope.case_integrity.external_case_index_hash -ceq 'match') -and ($r.In.scope.case_integrity.external_summary_hash -ceq 'match') -and ($r.In.scope.case_integrity.root_hash_status -ceq 'verified_external') -and (@($g | Where-Object { @('EXTERNAL_HASH_NOT_VERIFIED', 'CASE_INTEGRITY_UNVERIFIED', 'COLLECTION_INTERRUPTED', 'CASE_INTEGRITY_NOT_PROVIDED') -ccontains $_ }).Count -eq 0)) ($g -join ',')
$r = Invoke-C0 $C.Root -Ext $fin.IndexSha -ExtSummary ('0' * 64) -Id 'I02P-summis' -ExpectRejections 'CASE_INTEGRITY_MISMATCH'
$allErr = (@($r.Rep.sources | Where-Object { $_.collection_status -cne 'error' }).Count -eq 0)
Check 'I02P-summis' 'P-6 / spec 6.3: SUMMARY external value differs: mismatch, every source error, no detected finding, Assess input uninterpretable' (($r.In.scope.case_integrity.external_summary_hash -ceq 'mismatch') -and $allErr -and (@($r.In.findings | Where-Object { $_.finding_status -ceq 'detected' }).Count -eq 0) -and ($r.Out.input_interpretable -eq $false) -and ($r.Out.exfiltration_level -ceq 'XU')) ($r.In.scope.case_integrity.external_summary_hash + ' allErr=' + $allErr)
$r = Invoke-C0 $C.Root -Ext $fin.IndexSha -ExtSummary 'not-a-hash' -Id 'I02P-suminv'
Check 'I02P-suminv' 'P-6: a malformed SUMMARY external value is invalid (not mismatch, not match): not X0, input still interpretable' (($r.In.scope.case_integrity.external_summary_hash -ceq 'invalid') -and ((Get-Gaps $r.Out) -ccontains 'EXTERNAL_HASH_NOT_VERIFIED') -and ($r.Out.input_interpretable -eq $true)) $r.In.scope.case_integrity.external_summary_hash
$r = Invoke-C0 $C.Root -Ext 'not-a-hash' -ExtSummary $sumSha -Id 'I02P-idxinv'
Check 'I02P-idxinv' 'P-5: a malformed index external value is invalid; the existing root hash state is unchanged (consistent_internal_only)' (($r.In.scope.case_integrity.external_case_index_hash -ceq 'invalid') -and ($r.In.scope.case_integrity.root_hash_status -ceq 'consistent_internal_only')) ($r.In.scope.case_integrity.external_case_index_hash + '/' + $r.In.scope.case_integrity.root_hash_status)

# G1-1: a well-formed external value whose file cannot be hashed is not_verifiable (never mismatch, never match).
$w = New-Work 'I02P-nv'; $C = New-FixStandard $w; $fin = Complete-FixCase $C -NoSummary
$r = Invoke-C0 $C.Root -Ext $fin.IndexSha -ExtSummary ('ab' * 32) -Id 'I02P-nv'
Check 'I02P-nv' 'G1-1: SUMMARY missing with a well-formed external value: not_verifiable (not mismatch), index comparison still match, not X0, no rejection, input interpretable' (($r.In.scope.case_integrity.external_summary_hash -ceq 'not_verifiable') -and ($r.In.scope.case_integrity.external_case_index_hash -ceq 'match') -and ($r.Out.exfiltration_level -cne 'X0') -and ((Get-Gaps $r.Out) -ccontains 'EXTERNAL_HASH_NOT_VERIFIED') -and ($r.Out.input_rejected_count -eq 0) -and ($r.Out.input_interpretable -eq $true)) ([string]$r.In.scope.case_integrity.external_summary_hash + ' rej=' + $r.Out.input_rejected_count)
$r = Invoke-C0 $C.Root -Ext $fin.IndexSha -Id 'I02P-nvnp'
Check 'I02P-nvnp' 'G1-1: no external value is not_provided whatever the file state (SUMMARY missing)' ($r.In.scope.case_integrity.external_summary_hash -ceq 'not_provided') ([string]$r.In.scope.case_integrity.external_summary_hash)
$r = Invoke-C0 $C.Root -Ext $fin.IndexSha -ExtSummary 'zz' -Id 'I02P-nvinv'
Check 'I02P-nvinv' 'G1-1: a malformed external value is invalid even when the file is missing (not not_verifiable)' ($r.In.scope.case_integrity.external_summary_hash -ceq 'invalid') ([string]$r.In.scope.case_integrity.external_summary_hash)
# G1-1 with the existing root rule: the index declared complete but deleted -> external index comparison not_verifiable,
# RootHashStatus mismatch (unchanged) -> spec 6.3: the whole input is uninterpretable; positives are not assumed kept.
$w = New-Work 'I02P-nvroot'; $C = New-FixStandard $w; $fin = Complete-FixCase $C; $sumSha = Get-FixSummarySha $C
[IO.File]::Delete([IO.Path]::Combine($C.Root, 'private\case_index_sha256.txt'))
$r = Invoke-C0 $C.Root -Ext $fin.IndexSha -ExtSummary $sumSha -Id 'I02P-nvroot' -ExpectRejections 'CASE_INTEGRITY_MISMATCH'
Check 'I02P-nvroot' 'G1-1: index declared but absent with an external value: index comparison not_verifiable, root_hash_status mismatch kept, every source error, input uninterpretable (spec 6.3 wins)' (($r.In.scope.case_integrity.external_case_index_hash -ceq 'not_verifiable') -and ($r.In.scope.case_integrity.root_hash_status -ceq 'mismatch') -and ($r.Out.input_interpretable -eq $false) -and (@($r.Rep.sources | Where-Object { $_.collection_status -cne 'error' }).Count -eq 0)) ([string]$r.In.scope.case_integrity.external_case_index_hash + '/' + $r.In.scope.case_integrity.root_hash_status)

# P-4: issues_count missing in SUMMARY -> count not checkable (null) -> false; case integrity fails -> hits unverified.
$w = New-Work 'I02P-cnt'; $C = New-FixStandard $w -O @{ CodeCacheNames = @('dd65fa4d61079e7e_0', 'index') }; $C.SummaryRemove = @('issues_count'); [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'I02P-cnt'
$cc = @((Get-InF $r.In 'CODE_CACHE_KNOWN_NAME') | Where-Object { $_.finding_status -ceq 'detected' })
Check 'I02P-cnt' 'P-4: issues count not checkable (null) is false, never true; then no hit is verified (unverified)' (($r.Rep.integrity.issues_count_consistent -eq $null) -and ($r.In.scope.case_integrity.issues_count_consistent -eq $false) -and ($cc.Count -ge 1) -and (@($cc | Where-Object { $_.evidence_integrity -cne 'unverified' }).Count -eq 0)) ([string]$r.In.scope.case_integrity.issues_count_consistent + ' ' + (@($cc | ForEach-Object { $_.evidence_integrity }) -join ','))

# P-7: aborted unknown (not a boolean) -> true; a phase without a record -> absent; not_completed kept.
$w = New-Work 'I02P-ab'; $C = New-FixStandard $w; $C.SummaryOverride['collection_aborted'] = 'false'; [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'I02P-ab'
Check 'I02P-ab' 'P-7: collection_aborted not a boolean (string "false") is aborted=true, never false; COLLECTION_INTERRUPTED' (($r.In.scope.collection.aborted -eq $true) -and ((Get-Gaps $r.Out) -ccontains 'COLLECTION_INTERRUPTED')) ([string]$r.In.scope.collection.aborted)
$w = New-Work 'I02P-ph'; $C = New-FixStandard $w; $C.Aborted = $true; $C.Phases['bulk'] = 'not_completed'; $C.Phases.Remove('advanced'); [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'I02P-ph'
$ph = $r.In.scope.collection.phases
Check 'I02P-ph' 'P-7: all 10 phases reported; not_completed kept, a phase without a record is absent (never completed); interrupted' ((@($ph.Keys).Count -eq 10) -and ($ph['bulk'] -ceq 'not_completed') -and ($ph['advanced'] -ceq 'absent') -and ($ph['registry'] -ceq 'completed') -and ((Get-Gaps $r.Out) -ccontains 'COLLECTION_INTERRUPTED')) (Get-Ph $r.In)

# P-8: advanced_requires_admin issue -> advanced_metadata in options_not_run; not an interruption.
$w = New-Work 'I02P-opt'; $C = New-FixStandard $w; Add-FixIssue $C 'advanced_requires_admin' 'advanced_metadata'; [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'I02P-opt'
Check 'I02P-opt' 'P-8: options not run (other profiles by default, advanced without admin) are listed, phases still completed, no COLLECTION_INTERRUPTED' (((@($r.In.scope.collection.options_not_run) -join ',') -ceq 'other_profiles,advanced_metadata') -and ((Get-Ph $r.In) -ceq $allDone) -and ((Get-Gaps $r.Out) -cnotcontains 'COLLECTION_INTERRUPTED')) ((@($r.In.scope.collection.options_not_run) -join ',') + ' unk=' + $r.In.scope.case_integrity.issue_codes_unrecognized + ' inv=' + $r.In.scope.case_integrity.issue_records_invalid)

# ================================================================== P-11: collector rc2 (internal C0 closeout note, 2.3; not in the public set)
function New-P11Case([string]$Name, $Version, [object[]]$Issues = @(), [switch]$NoVersion) {
    $w = New-Work $Name; $C = New-FixStandard $w
    if ($NoVersion) { $C.SummaryRemove = @('collector_version') } else { $C.SummaryOverride['collector_version'] = $Version }
    foreach ($i in $Issues) { Add-FixIssue $C $i[0] $i[1] }
    [void](Complete-FixCase $C); return $C
}
# P11-a: a normal rc2 case: version known, negatives allowed by the parser; still not X0 without external values.
$C = New-P11Case 'P11-a' '0.2.1-rc2'
$r = Invoke-C0 $C.Root -Id 'P11-a'
Check 'P11-a' 'rc2 normal case: collector_version_status known, contract b0-v0.2.1-rc2, negative evidence allowed (no block reason), Assess still not X0 without external hashes' (($r.Rep.collector_version_status -ceq 'known') -and ($r.Rep.b0_contract_version -ceq 'b0-v0.2.1-rc2') -and ($r.Rep.integrity.negative_evidence_allowed -eq $true) -and (@($r.Rep.integrity.negative_block_reasons).Count -eq 0) -and ($r.Out.exfiltration_level -cne 'X0') -and ((Get-Gaps $r.Out) -ccontains 'EXTERNAL_HASH_NOT_VERIFIED')) ($r.Rep.collector_version_status + ' ' + $r.Rep.b0_contract_version + ' allowed=' + $r.Rep.integrity.negative_evidence_allowed + ' ' + $r.Out.exfiltration_level)
# P11-b: the rc2-only code in an rc1 case stays unrecognised.
$C = New-P11Case 'P11-b' '0.2.1-rc1' @(, @('launcher_path_not_local', 'launcher'))
$r = Invoke-C0 $C.Root -Id 'P11-b'
Check 'P11-b' 'rc1 case with launcher_path_not_local: unrecognised code (rc1 list), negatives blocked' (($r.Rep.integrity.issue_codes_unrecognized -eq 1) -and ($r.Rep.integrity.negative_evidence_allowed -eq $false) -and (@($r.Rep.integrity.negative_block_reasons) -ccontains 'ISSUE_CODE_UNRECOGNIZED') -and ($r.Rep.b0_contract_version -ceq 'b0-v0.2.1-rc1')) ('unrecognized=' + $r.Rep.integrity.issue_codes_unrecognized + ' ' + (@($r.Rep.integrity.negative_block_reasons) -join ','))
# P11-c: the same code in an rc2 case is known, but negatives stay blocked (interim P-11 rule, until P1-5).
$C = New-P11Case 'P11-c' '0.2.1-rc2' @(, @('launcher_path_not_local', 'launcher'))
$r = Invoke-C0 $C.Root -Id 'P11-c'
Check 'P11-c' 'rc2 case with launcher_path_not_local: known code (unrecognized=0) but negatives blocked by LAUNCHER_PATH_NOT_LOCAL only' (($r.Rep.integrity.issue_codes_unrecognized -eq 0) -and ($r.Rep.integrity.negative_evidence_allowed -eq $false) -and ((@($r.Rep.integrity.negative_block_reasons) -join ',') -ceq 'LAUNCHER_PATH_NOT_LOCAL')) ('unrecognized=' + $r.Rep.integrity.issue_codes_unrecognized + ' ' + (@($r.Rep.integrity.negative_block_reasons) -join ','))
$C = New-P11Case 'P11-c2' '0.2.1-rc2' @(, @('launcher_path_not_local', 'profiles'))
$r2 = Invoke-C0 $C.Root -Id 'P11-c2'
$C = New-P11Case 'P11-c3' '0.2.1-rc2' @(, @('launcher_path_not_local', 'launcher/..'))
$r3 = Invoke-C0 $C.Root -Id 'P11-c3'
Check 'P11-c2' 'rc2 launcher_path_not_local with an unexpected scope (other valid scope, malformed scope): negatives still blocked by LAUNCHER_PATH_NOT_LOCAL' (($r2.Rep.integrity.negative_evidence_allowed -eq $false) -and (@($r2.Rep.integrity.negative_block_reasons) -ccontains 'LAUNCHER_PATH_NOT_LOCAL') -and ($r3.Rep.integrity.negative_evidence_allowed -eq $false) -and (@($r3.Rep.integrity.negative_block_reasons) -ccontains 'LAUNCHER_PATH_NOT_LOCAL')) ((@($r2.Rep.integrity.negative_block_reasons) -join ',') + ' / ' + (@($r3.Rep.integrity.negative_block_reasons) -join ','))
# Unknown / malformed / missing versions stay unsupported (the existing L09 covers '0.3.0-future' too). A non-string
# collector_version is reported as 'missing' by the existing reader (unchanged by P-11); either way not known.
$vr = @()
foreach ($v in @(@('P11-v1', '0.2.2'), @('P11-v2', 12))) {
    $C = New-P11Case $v[0] $v[1]; $rv = Invoke-C0 $C.Root -Id $v[0]
    $vr += ([string]$rv.Rep.collector_version_status + '/' + $rv.Rep.b0_contract_version + '/' + $rv.Rep.integrity.negative_evidence_allowed)
}
$C = New-P11Case 'P11-v3' $null -NoVersion; $rv = Invoke-C0 $C.Root -Id 'P11-v3'
$vr += ([string]$rv.Rep.collector_version_status + '/' + $rv.Rep.b0_contract_version + '/' + $rv.Rep.integrity.negative_evidence_allowed)
Check 'P11-ver' 'unknown, malformed and missing collector_version: not known, contract unsupported, negatives blocked' (($vr -join ',') -ceq 'unsupported_version/unsupported/False,missing/unsupported/False,missing/unsupported/False') ($vr -join ',')
# P11-d: the per-version lists differ by exactly the one rc2 code.
$lists = & (Get-Module B0Case) { $script:KnownIssueCodesByVersion }
$l1 = @($lists['0.2.1-rc1']); $l2 = @($lists['0.2.1-rc2'])
$l3 = @($lists['0.2.1-rc3']); $onlyRc3 = @($l3 | Where-Object { $l2 -cnotcontains $_ } | Sort-Object)
Check 'P11-d3' 'issue code lists: rc3 = rc2 + the three rc3 codes only' (($l3.Count -eq 86) -and (($onlyRc3 -join ',') -ceq 'copy_lost_or_changed,copy_path_too_long,temp_location_not_scanned') -and (@($l2 | Where-Object { $l3 -cnotcontains $_ }).Count -eq 0)) ($onlyRc3 -join ',')
$C = New-P11Case 'P11-q' '0.2.1-rc3' @(, @('copy_path_too_long', 'current_nikke_launcher_Code_Cache_js')); $rq = Invoke-C0 $C.Root -Id 'P11-q'
Check 'P11-q' 'rc3 case: version known, contract b0-v0.2.1-rc3, copy_path_too_long recognised -> code_cache partial, no global block' (($rq.Rep.collector_version_status -ceq 'known') -and ($rq.Rep.b0_contract_version -ceq 'b0-v0.2.1-rc3') -and ($rq.Rep.integrity.issue_codes_unrecognized -eq 0) -and ((Get-Src $rq.Rep 'code_cache')[0].collection_status -ceq 'partial')) ($rq.Rep.collector_version_status + ' ' + (Format-Src (Get-Src $rq.Rep 'code_cache')))
$onlyRc2 = @($l2 | Where-Object { $l1 -cnotcontains $_ }); $onlyRc1 = @($l1 | Where-Object { $l2 -cnotcontains $_ })
Check 'P11-d' 'issue code lists: rc1 82 codes, rc2 83 codes, rc2 = rc1 + launcher_path_not_local only, no duplicates' (($l1.Count -eq 82) -and ($l2.Count -eq 83) -and (($onlyRc2 -join ',') -ceq 'launcher_path_not_local') -and ($onlyRc1.Count -eq 0) -and (@($l1 | Sort-Object -Unique).Count -eq 82) -and (@($l2 | Sort-Object -Unique).Count -eq 83)) ('rc1=' + $l1.Count + ' rc2=' + $l2.Count + ' onlyRc2=' + ($onlyRc2 -join ','))
# C0-R02: collection_issues.json / issues_count / collection_aborted / collector_version. Each case changes ONE
# condition; the case index is rebuilt after the change, so root hash, index and copy hashes stay verified and
# only the condition under test can block negatives (asserted: the block reason list has exactly that entry).
$r02 = @(
    @{ Id = 'C0R02-a'; Why = 'collection_issues.json is not valid JSON'; Reason = 'ISSUES_UNVERIFIED'; Set = { param($C) $C.PrivateText['collection_issues.json'] = '[{"code":' } },
    @{ Id = 'C0R02-b'; Why = 'collection_issues.json root is an object, not an array'; Reason = 'ISSUES_UNVERIFIED'; Set = { param($C) $C.PrivateText['collection_issues.json'] = '{"code":"x"}' } },
    @{ Id = 'C0R02-b2'; Why = 'collection_issues.json root is null'; Reason = 'ISSUES_UNVERIFIED'; Set = { param($C) $C.PrivateText['collection_issues.json'] = 'null' } },
    @{ Id = 'C0R02-c'; Why = 'SUMMARY issues_count missing'; Reason = 'ISSUES_UNVERIFIED'; Set = { param($C) $C.SummaryRemove = @('issues_count') } },
    @{ Id = 'C0R02-c2'; Why = 'SUMMARY issues_count is a string'; Reason = 'ISSUES_UNVERIFIED'; Set = { param($C) $C.SummaryOverride['issues_count'] = '0' } },
    @{ Id = 'C0R02-c3'; Why = 'SUMMARY issues_count is negative'; Reason = 'ISSUES_UNVERIFIED'; Set = { param($C) $C.SummaryOverride['issues_count'] = -1 } },
    @{ Id = 'C0R02-d'; Why = 'SUMMARY issues_count differs from the issues file'; Reason = 'ISSUES_UNVERIFIED'; Set = { param($C) $C.SummaryOverride['issues_count'] = 3 } },
    @{ Id = 'C0R02-e'; Why = 'collection_aborted is true'; Reason = 'COLLECTION_NOT_CONFIRMED_FINISHED'; Set = { param($C) $C.Aborted = $true } },
    @{ Id = 'C0R02-f'; Why = 'collection_aborted missing'; Reason = 'COLLECTION_NOT_CONFIRMED_FINISHED'; Set = { param($C) $C.SummaryRemove = @('collection_aborted') } },
    @{ Id = 'C0R02-f2'; Why = 'collection_aborted is the string "false"'; Reason = 'COLLECTION_NOT_CONFIRMED_FINISHED'; Set = { param($C) $C.SummaryOverride['collection_aborted'] = 'false' } },
    @{ Id = 'C0R02-g'; Why = 'collector_version not supported'; Reason = 'COLLECTOR_VERSION_UNSUPPORTED'; Set = { param($C) $C.SummaryOverride['collector_version'] = '9.9.9' } },
    @{ Id = 'C0R02-g2'; Why = 'collector_version missing'; Reason = 'COLLECTOR_VERSION_UNSUPPORTED'; Set = { param($C) $C.SummaryRemove = @('collector_version') } }
)
foreach ($q in $r02) {
    $w = New-Work $q.Id; $C = New-FixStandard $w; & $q.Set $C; [void](Complete-FixCase $C)
    $r = Invoke-C0 $C.Root -Id $q.Id
    $nn = Test-NoNegative $r.In; $br = @(); if ($r.Rep.integrity.Contains('negative_block_reasons')) { $br = @($r.Rep.integrity['negative_block_reasons']) }  # tolerant: the pre-fix report has no such field
    $indep = ($r.Rep.integrity.root_hash_status -ceq 'consistent_internal_only') -and ($r.Rep.integrity.index_content -ceq 'verified') -and ($r.Rep.integrity.copy_hash_failures -eq 0)
    Check $q.Id ($q.Why + ' (index/hashes verified): negative evidence blocked, only reason ' + $q.Reason + ', not X0') ($indep -and ($r.Rep.integrity.negative_evidence_allowed -eq $false) -and ($nn.Count -eq 0) -and ($br.Count -eq 1) -and ($br[0] -ceq $q.Reason) -and ($r.Out.exfiltration_level -cne 'X0')) (($nn -join ',') + ' reasons=' + ($br -join ',') + ' indep=' + $indep)
}
$w = New-Work 'C0R02-ok'; $C = New-FixStandard $w; Add-FixIssue $C 'hosts_unavailable' 'hosts'; [void](Complete-FixCase $C)  # a code rc1 really writes (C0-R03: invented codes now block)
$r = Invoke-C0 $C.Root -Id 'C0R02-ok'
$ri = $r.Rep.integrity; foreach ($k in @('issues_status', 'negative_block_reasons')) { if (-not $ri.Contains($k)) { $ri[$k] = '<absent>' } }
Check 'C0R02-ok' 'normal case with one recorded issue and matching issues_count: negative evidence still allowed, no block reason, complete not_detected kept' (($r.Rep.integrity.negative_evidence_allowed -eq $true) -and ($ri['issues_status'] -ceq 'ok') -and (@($ri['negative_block_reasons']).Count -eq 0) -and ((@(Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP') | Where-Object { $_.coverage_status -ceq 'complete' }).Count -eq 1)) ((@($ri['negative_block_reasons']) -join ',') + ' issues=' + $ri['issues_status'])
# C0-R03: record-level validation of collection_issues.json. issues_count matches and the index is rebuilt after the
# change, so every C0-R01/C0-R02 condition holds; only the malformed / unrecognised record can block negatives.
function Set-IssueJson { param($C, [string]$Json) $C.PrivateText['collection_issues.json'] = $Json; $C.SummaryOverride['issues_count'] = 1 }
$r03 = @(
    @{ Id = 'C0R03-a'; Why = 'issue code is a number'; Reason = 'ISSUE_RECORD_INVALID'; Set = { param($C) Set-IssueJson $C '[{"code":123,"scope":"temp_current","detail":"x"}]' } },
    @{ Id = 'C0R03-a2'; Why = 'issue code missing'; Reason = 'ISSUE_RECORD_INVALID'; Set = { param($C) Set-IssueJson $C '[{"scope":"temp_current","detail":"x"}]' } },
    @{ Id = 'C0R03-b'; Why = 'issue code has a bad format'; Reason = 'ISSUE_RECORD_INVALID'; Set = { param($C) Add-FixIssue $C 'Temp Failed' 'temp_current' } },
    @{ Id = 'C0R03-c'; Why = 'issue scope is a number'; Reason = 'ISSUE_RECORD_INVALID'; Set = { param($C) Set-IssueJson $C '[{"code":"temp_metadata_failed","scope":7,"detail":"x"}]' } },
    @{ Id = 'C0R03-c2'; Why = 'issue scope missing'; Reason = 'ISSUE_RECORD_INVALID'; Set = { param($C) Set-IssueJson $C '[{"code":"temp_metadata_failed","detail":"x"}]' } },
    @{ Id = 'C0R03-d'; Why = 'issue scope has a bad format'; Reason = 'ISSUE_RECORD_INVALID'; Set = { param($C) Add-FixIssue $C 'temp_metadata_failed' 'temp current/..' } },
    @{ Id = 'C0R03-e'; Why = 'issue record is not an object'; Reason = 'ISSUE_RECORD_INVALID'; Set = { param($C) Set-IssueJson $C '["temp_metadata_failed"]' } },
    @{ Id = 'C0R03-f'; Why = 'unrecognised issue code on a core source scope'; Reason = 'ISSUE_CODE_UNRECOGNIZED'; Set = { param($C) Add-FixIssue $C 'novel_collection_failure' 'temp_current' } },
    @{ Id = 'C0R03-f2'; Why = 'unrecognised issue code on an unknown scope'; Reason = 'ISSUE_CODE_UNRECOGNIZED'; Set = { param($C) Add-FixIssue $C 'novel_collection_failure' 'novel_scope' } }
)
foreach ($q in $r03) {
    $w = New-Work $q.Id; $C = New-FixStandard $w; & $q.Set $C; [void](Complete-FixCase $C)
    $r = Invoke-C0 $C.Root -Id $q.Id
    $nn = Test-NoNegative $r.In; $br = @(); if ($r.Rep.integrity.Contains('negative_block_reasons')) { $br = @($r.Rep.integrity['negative_block_reasons']) }
    $indep = ($r.Rep.integrity.root_hash_status -ceq 'consistent_internal_only') -and ($r.Rep.integrity.index_content -ceq 'verified') -and ($r.Rep.integrity.copy_hash_failures -eq 0) -and ($r.Rep.integrity.issues_count_consistent -eq $true)
    Check $q.Id ($q.Why + ' (index/hashes/issues_count verified): negative evidence blocked, only reason ' + $q.Reason + ', not X0') ($indep -and ($r.Rep.integrity.negative_evidence_allowed -eq $false) -and ($nn.Count -eq 0) -and ($br.Count -eq 1) -and ($br[0] -ceq $q.Reason) -and ($r.Out.exfiltration_level -cne 'X0')) (($nn -join ',') + ' reasons=' + ($br -join ',') + ' indep=' + $indep)
}
$w = New-Work 'C0R03-ok'; $C = New-FixStandard $w; Add-FixIssue $C 'temp_metadata_failed' 'temp_current'; Add-FixIssue $C 'tcp_truncated' 'tcp'; [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'C0R03-ok'
$tc = $r.In.scope.core_sources['temp']
Check 'C0R03-ok' 'well-formed recognised issues (temp_metadata_failed, dynamic tcp_truncated): negatives still allowed globally, Temp partial via the issue mapping as before' (($r.Rep.integrity.negative_evidence_allowed -eq $true) -and ($tc.coverage_status -ceq 'partial') -and ($tc.coverage_reason -ceq 'collection_unavailable')) ([string]$r.Rep.integrity.negative_evidence_allowed + ' temp=' + $tc.coverage_status + '/' + $tc.coverage_reason)

# ================================================================== S: environments and failure modes (Sprint C0 section 6)
$w = New-Work 'S02'; $C = New-FixStandard $w -O @{ Variant = 'nikke_launcher_google'; LauncherRoot = 'E:\NIKKE_GOOGLE\Launcher'; CodeCacheNames = @('1416c638b3830103_0', 'index') }; [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'S02'
$cf = @((Get-InF $r.In 'CODE_CACHE_KNOWN_NAME') | Where-Object { $_.finding_status -ceq 'detected' })
$vp = $r.Rep.aliases[0].variant_presence
Check 'S02' 'Windows-native Google Play Games launcher (nikke_launcher_google): variant found, known Code Cache name -> exposure E2/suspected for SID_ALIAS_01' ((@($cf).Count -eq 1) -and ($cf[0].evidence_grade -ceq 'E2') -and ($cf[0].proposition_status -ceq 'suspected') -and ($cf[0].source_id -ceq 'SID_ALIAS_01') -and ($vp['nikke_launcher_google'] -ceq 'present') -and ($vp['nikke_launcher'] -ceq 'absent')) ("variants g={0} n={1}" -f $vp['nikke_launcher_google'], $vp['nikke_launcher'])
Check 'S14' 'exposure E2 only (known Code Cache name): Assess XU/coverage_insufficient with Phase 1 contact shown, no execution claimed' (($r.Out.exfiltration_level -ceq 'XU') -and ($r.Out.assessment_reason -ceq 'coverage_insufficient') -and ($r.Out.phase1_contact_observed -eq $true) -and (@($r.Out.x1_basis).Count -eq 0)) ($r.Out.exfiltration_level + '/' + $r.Out.assessment_reason + ' phase1=' + $r.Out.phase1_contact_observed)

$w = New-Work 'S03'; $C = New-FixStandard $w -O @{ Variant = 'nikke_launcher_hmt'; LauncherRoot = 'F:\Apps\Custom Folder\NIKKE_HMT\Launcher' }; [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'S03'
Check 'S03' 'HMT launcher installed on another drive/custom folder: logs and profile data resolved, debug.log analysed (P2) with the time window unknown' (($r.Rep.manifest.resolved -eq $C.Manifest.Count) -and ($r.Rep.aliases[0].variant_presence['nikke_launcher_hmt'] -ceq 'present') -and ($r.In.scope.primary_log.coverage_status -ceq 'complete') -and ($r.In.scope.primary_log.coverage_window -ceq 'unknown')) ($r.In.scope.primary_log.coverage_status)

$w = New-Work 'S04'; $C = New-FixStandard $w -O @{ ExtraProfiles = @(@{ Sid = $script:FixSidOther1; Path = 'C:\Users\OtherUser1' }) }; [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'S04'
Check 'S04' 'two Windows profiles, standard user (other profile not collected): target_scope partially_resolved, Assess gap TARGET_SCOPE_NOT_RESOLVED' (($r.In.scope.target_scope_status -ceq 'partially_resolved') -and ((Get-Gaps $r.Out) -ccontains 'TARGET_SCOPE_NOT_RESOLVED') -and ($r.Rep.profiles.other_rows -eq 1)) $r.In.scope.target_scope_status

$w = New-Work 'S05'; $C = New-FixStandard $w -O @{ ExtraProfiles = @(@{ Sid = $script:FixSidOther1; Path = 'C:\Users\OtherUser1' }, @{ Sid = $script:FixSidOther2; Path = 'C:\Users\OtherUser2' }) }
$C.IsAdmin = $true; $C.OtherProfilesRequested = $true; $C.Coverage.Remove('other_profiles')
Add-FixProfileVariant $C 'sid_1' 'nikke_launcher' 'C:\Users\OtherUser1\AppData\Roaming'
Set-FixVariantAbsent $C 'sid_1' 'nikke_launcher_google'; Set-FixVariantAbsent $C 'sid_1' 'nikke_launcher_hmt'
foreach ($v in @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')) { Set-FixVariantAbsent $C 'sid_2' $v }
$C.Coverage['temp_sid_1'] = 'captured_attempted'; $C.Temp['sid_1'] = @((New-FixTempRow 'k2f-bcreds-1761825600-edge.db'))
$C.Coverage['temp_sid_2'] = 'captured_attempted'; $C.Temp['sid_2'] = @()
$C.Coverage['chrome_artifacts_sid_1'] = 'attempted'; $C.Coverage['chrome_artifacts_sid_2'] = 'missing'
[void](Add-FixEvidence $C 'chrome_artifacts_sid_1' ('chrome_suspect\sid_1\' + $script:FixHex64 + '\platform_experience_helper.dll') ('C:\Users\OtherUser1\AppData\Local\Google\Chrome\User Data\PlatformExperienceHelper\' + $script:FixHex64 + '\platform_experience_helper.dll') 'MZ fixture (not a PE file)')
Add-FixComOther $C $script:FixSidOther1 $false; Add-FixComOther $C $script:FixSidOther2 $false
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S05'
$tf = @((Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP') | Where-Object { $_.finding_status -ceq 'detected' })
$peh = @((Get-InF $r.In 'PEH_64HEX_DLL_PRESENT') | Where-Object { $_.source_id -ceq 'SID_ALIAS_02' })
$com2 = Get-Src $r.Rep 'hkcu_com' 'SID_ALIAS_02'
Check 'S05a' 'admin + other profiles: bcreds name in another SID Temp -> collection E2/suspected attributed to SID_ALIAS_02 (profiles.json row 2)' (($tf.Count -eq 1) -and ($tf[0].source_id -ceq 'SID_ALIAS_02') -and ($tf[0].evidence_grade -ceq 'E2') -and ($r.In.scope.target_scope_status -ceq 'resolved')) ((@($tf | ForEach-Object { $_.source_id }) -join ',') + ' scope=' + $r.In.scope.target_scope_status)
Check 'S05b' 'D-04: 64-hex DLL alone for SID_ALIAS_02 -> persistence_install E2/suspected, dll_present (no E3 without COM correspondence + real-data validation); name never output' (($peh.Count -eq 1) -and ($peh[0].finding_status -ceq 'detected') -and ($peh[0].evidence_grade -ceq 'E2') -and ($peh[0].proposition_status -ceq 'suspected') -and ($peh[0].persistence_detail -ceq 'dll_present')) (@($peh | ForEach-Object { $_.finding_status + '/' + $_.evidence_grade }) -join ',')
Check 'S05c' 'other SID registry: all keys absent may be an unloaded hive -> not_collected/account_not_accessible, not a negative' (($com2.Count -eq 1) -and ($com2[0].collection_status -ceq 'not_collected') -and ($com2[0].collection_reason -ceq 'account_not_accessible') -and (@($r.Rep.notes) -ccontains 'OTHER_SID_HIVE_ABSENCE_NOT_EVALUATED')) (Format-Src $com2)
Check 'S05d' 'Assess: XU/suspicious_unresolved (design 4.3b row 5, T52/T61), collection suspected, X2 not reached' (($r.Out.exfiltration_level -ceq 'XU') -and ($r.Out.assessment_reason -ceq 'suspicious_unresolved')) ($r.Out.exfiltration_level + '/' + $r.Out.assessment_reason)

$w = New-Work 'S06'; $C = New-FixStandard $w -O @{ NoDebug = $true }; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S06'
$kf = Get-InF $r.In 'K2F_CHAN_REGISTERED'
Check 'S06' 'no debug.log (launcher found): primary_log missing/source_missing, agent_execution check indeterminate (not "not detected")' (($r.In.scope.primary_log.coverage_status -ceq 'missing') -and ($r.In.scope.primary_log.coverage_reason -ceq 'source_missing') -and ($kf[0].finding_status -ceq 'indeterminate') -and ((Get-Gaps $r.Out) -ccontains 'PRIMARY_RECORD_NOT_COVERING_PERIOD')) ($r.In.scope.primary_log.coverage_status + ' ' + $kf[0].finding_status)

$w = New-Work 'S07'; $C = New-FixStandard $w -O @{ NoLauncher = $true }; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S07'
$kf = Get-InF $r.In 'K2F_CHAN_REGISTERED'
Check 'S07' 'launcher not found: primary_log not_collected, target_scope unresolved, one indeterminate launcher check without source id' (($r.In.scope.primary_log.coverage_status -ceq 'not_collected') -and ($r.In.scope.target_scope_status -ceq 'unresolved') -and ($kf.Count -eq 1) -and ($null -eq $kf[0].source_id)) ($r.In.scope.primary_log.coverage_status + ' ' + $r.In.scope.target_scope_status)

$w = New-Work 'S08'; $C = New-FixStandard $w; $C.PrivateText['temp_current.json'] = '[{"name": '; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S08'
$tf = Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP'
Check 'S08' 'preserved but unreadable by the parser (corrupt temp_current.json): error/parser_error, check indeterminate, Temp core not complete' (($tf[0].finding_status -ceq 'indeterminate') -and ($tf[0].coverage_status -ceq 'error') -and ($tf[0].coverage_reason -ceq 'parser_error') -and ((Get-Core $r.In 'temp') -ceq 'error/parser_error')) ($tf[0].finding_status + ' ' + $tf[0].coverage_status + '/' + $tf[0].coverage_reason)

$w = New-Work 'S09'; $C = New-FixStandard $w; Add-FixIssue $C 'copy_failed' 'current_nikke_launcher_Local_Storage_leveldb' 'x : access denied (fixture)'; [void](Complete-FixCase $C)
[IO.File]::Delete([IO.Path]::Combine($C.Root, 'evidence_files\profiles\current\nikke_launcher\tbs_cache\Code Cache\js\a1b2c3d4e5f60718_0'))
$r = Invoke-C0 $C.Root -Id 'S09'
$ld = Get-Src $r.Rep 'leveldb'; $ccs = Get-Src $r.Rep 'code_cache'
Check 'S09' 'one copy failed during collection + one copy deleted afterwards: both sources partial/collection_unavailable; index reports the missing file' (($ld[0].collection_status -ceq 'partial') -and ($ccs[0].collection_status -ceq 'partial') -and ($r.Rep.manifest.rejected_by_status['FILE_MISSING'] -eq 1) -and ($r.Rep.integrity.index_missing -eq 1)) ('leveldb=' + (Format-Src $ld) + ' code=' + (Format-Src $ccs))

$w = New-Work 'S10'; $C = New-FixStandard $w
$C.Coverage['current_nikke_launcher_Cache'] = 'partial_budget'; Add-FixIssue $C 'budget_skip' 'current_nikke_launcher_Cache' 'x'
$C.Coverage['current_nikke_launcher_Local_Storage_leveldb'] = 'partial_unreadable'; Add-FixIssue $C 'directory_unreadable' 'current_nikke_launcher_Local_Storage_leveldb' 'x'
$C.SummaryOverride['budget_reached'] = $true; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S10'
$hc = Get-Src $r.Rep 'http_cache'; $ld = Get-Src $r.Rep 'leveldb'
Check 'S10' 'size budget reached / access denied mid-collection: partial/limit_reached and partial/collection_unavailable' (($hc[0].collection_status -ceq 'partial') -and ($hc[0].collection_reason -ceq 'limit_reached') -and ($ld[0].collection_status -ceq 'partial') -and ($ld[0].collection_reason -ceq 'collection_unavailable')) ('http=' + (Format-Src $hc) + ' leveldb=' + (Format-Src $ld))

$w = New-Work 'S11'; $C = New-FixStandard $w; Add-FixProfileVariant $C 'current' 'nikke_launcher' 'C:\Users\テスト利用者\AppData\Roaming' -LevelDbFiles @('000005.ldb') -CodeCacheNames @() -CacheFiles @() -NoHsts
$C.Coverage['current_nikke_launcher_hsts'] = $null
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S11'
$lf = Get-InF $r.In 'K2F_AGENT_STATE_KEY_VALID'
$lfu = @($lf | Where-Object { ($_.finding_status -ceq 'indeterminate') -and ($_.coverage_status -ceq 'unsupported') -and ($_.coverage_reason -ceq 'not_implemented') })
Check 'S11' 'LevelDB .ldb (possibly compressed) preserved: C0 cannot parse it -> indeterminate unsupported/not_implemented, never not_detected' (($lfu.Count -eq 1) -and (@($lf | Where-Object { $_.finding_status -cne 'indeterminate' }).Count -eq 0)) (@($lf | ForEach-Object { $_.finding_status + ' ' + $_.coverage_status + '/' + $_.coverage_reason }) -join ',')

$w = New-Work 'S12'; $C = New-FixStandard $w -O @{ TempRows = @((New-FixTempRow 'k2f-bcreds-1761825600-chrome.db' '2026-10-30T21:00:00+09:00'), (New-FixTempRow 'k2f-bcreds-1761825601-edge.db' '10/30/2026 12:00:00')) }
$C.SummaryOverride['collection_utc'] = '2026-11-08 01:02:03'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S12'
$tf = @((Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP') | Where-Object { $_.finding_status -ceq 'detected' })
Check 'S12' 'UTC unclear (offset form, local form): detections kept, observed_time_utc null and time_basis unavailable; SUMMARY time not used' (($tf.Count -eq 2) -and (@($tf | Where-Object { ($null -ne $_.observed_time_utc) -or ($_.time_basis -cne 'unavailable') }).Count -eq 0) -and ($null -eq $r.M.Summary.CollectionUtc)) ((@($tf | ForEach-Object { [string]$_.observed_time_utc + '/' + $_.time_basis }) -join ','))
$w = New-Work 'S12b'; $C = New-FixStandard $w -O @{ TempRows = @((New-FixTempRow 'k2f-keyscan-x1.db' '2026-10-30T12:00:00.0000000Z')) }; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S12b'
$tf = @((Get-InF $r.In 'K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP') | Where-Object { $_.finding_status -ceq 'detected' })
Check 'S12b' 'valid UTC file time -> observed_time_utc with time_basis file_metadata_utc' (($tf.Count -eq 1) -and ($tf[0].time_basis -ceq 'file_metadata_utc') -and ($tf[0].observed_time_utc -ceq '2026-10-30T12:00:00.0000000Z')) ([string]$tf[0].observed_time_utc)

$w = New-Work 'S13'; $C = New-FixStandard $w -O @{ CodeCacheNames = @('fd520c7c0f65c2d7_0'); TempRows = @((New-FixTempRow 'k2f-bcreds-1761825600-chrome.db')) }; [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'S13'
$props = @{}; foreach ($p in $r.Out.propositions) { $props[$p.proposition] = $p.proposition_status }
Check 'S13' 'valid positives (Temp bcreds name, Code Cache name) mixed with unparsed evidence: positives kept, XU/suspicious_unresolved, gaps listed, no X2' (($r.Out.exfiltration_level -ceq 'XU') -and ($r.Out.assessment_reason -ceq 'suspicious_unresolved') -and ($props['collection'] -ceq 'suspected') -and ($props['exposure'] -ceq 'suspected') -and ((Get-Gaps $r.Out) -ccontains 'CORE_SOURCE_NOT_EVALUATED')) ($r.Out.exfiltration_level + '/' + $r.Out.assessment_reason + ' collection=' + $props['collection'])

$w = New-Work 'S15'; $C = New-FixStandard $w -O @{ TempRows = @((New-FixTempRow 'k2f-bcreds-notanumber.db'), (New-FixTempRow 'k2f_screen_x.png'), (New-FixTempRow 'k2f-keyscan-.db')) }; [void](Complete-FixCase $C)
$r = Invoke-C0 $C.Root -Id 'S15'
Check 'S15' 'k2f prefix without the full design A07 pattern: not an IOC (not_detected), XU/coverage_insufficient (T48)' ((@($r.In.findings | Where-Object { ($_.check_id -like 'P4-0*') -and ($_.finding_status -ceq 'detected') }).Count -eq 0) -and ($r.Out.assessment_reason -ceq 'coverage_insufficient')) $r.Out.assessment_reason

$w = New-Work 'S16'; $C = New-FixStandard $w; $C.Coverage['temp_current'] = 'missing'; $C.Temp.Remove('current'); [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S16'
$tf = Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP'
Check 'S16' 'Temp folder missing: Temp core missing/source_missing, check indeterminate (absence is not a negative)' (((Get-Core $r.In 'temp') -ceq 'missing/source_missing') -and ($tf[0].finding_status -ceq 'indeterminate')) (Get-Core $r.In 'temp')

$w = New-Work 'S17'; $C = New-FixStandard $w -O @{ CodeCacheNames = @('index') }
Add-FixIssue $C 'blocked_by_security_product' 'current_nikke_launcher_Code_Cache_js' 'x'; $C.SummaryOverride['security_product_blocked_files'] = 1
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'S17'
$ccs = Get-Src $r.Rep 'code_cache'; $cf = Get-InF $r.In 'CODE_CACHE_KNOWN_NAME'
Check 'S17' 'a security product blocked a Code Cache file without a known name: source partial/collection_unavailable, result indeterminate (C2b-01: was not_detected)' (($cf[0].finding_status -ceq 'indeterminate') -and ($ccs[0].collection_status -ceq 'partial') -and ($cf[0].coverage_status -ceq 'partial')) (Format-Src $ccs)

# ================================================================== P2: launcher debug.log (B2) / tinyget (B3)
# Synthetic texts imitating the real layouts (LauncherLogFixture.ps1). Findings, grades, coverage and Assess acceptance.
function Set-FixLauncherLog {
    <# replace (or add) one launcher log copy of launcher_1 with $Text; $Leaf = 'debug.log' or a tinyget file name #>
    param($C, [string]$Category, [string]$Leaf, [string]$Text)
    $keep = @($C.Manifest | Where-Object { -not (($_.category -ceq $Category) -and ($_.copy_relative.EndsWith('\' + $Leaf))) })
    $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
    if ($Category -ceq 'launcher_debug') { $sub = 'intl_service\debug.log' } else { $sub = 'log\tinyget\' + $Leaf }
    [void](Add-FixEvidence $C $Category ('launchers\launcher_1\' + $sub) ('D:\Games\NIKKE\Launcher\' + $sub) $Text)
}
function Get-P2 { param($In, [string]$Code) $f = Get-InF $In $Code; return (@(foreach ($x in $f) { $x.finding_status + '/' + [string]$x.evidence_grade + '/' + $x.proposition_status + '/' + $x.execution_detail + '/' + $x.coverage_status + '/' + $x.coverage_reason }) -join ';') }
function Get-PL { param($In) return ($In.scope.primary_log.coverage_status + '/' + $In.scope.primary_log.coverage_reason) }
function Get-PropSt { param($Out, [string]$P) return [string](@($Out.propositions | Where-Object { $_.proposition -ceq $P })[0].proposition_status) }
function Get-P2Src { param($In, [string]$Code, [string]$Src) return (@(foreach ($x in (Get-InF $In $Code)) { if ($x.source_id -ceq $Src) { $x.finding_status + '/' + $x.coverage_status + '/' + $x.coverage_reason } }) -join ';') }

$w = New-Work 'P2-01'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyAttack)
[void](Add-FixEvidence $C 'launcher_tinyget' 'launchers\launcher_1\log\tinyget\tinyget.mem.log' 'D:\Games\NIKKE\Launcher\log\tinyget\tinyget.mem.log' ((Get-LlFixTinyAttack) + ([string][char]0 * 32)))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-01'
$k = @(Get-InF $r.In 'K2F_CHAN_REGISTERED'); $s = @(Get-InF $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS')
Check 'P2-01a' 'B2 real layout: k2f_chan registered -> K2F_CHAN_REGISTERED detected E4/observed initialization_observed, SRC_01, time unavailable (no year/TZ)' (((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -ceq 'detected/E4/observed/initialization_observed/complete/none') -and ($k[0].source_id -ceq 'SRC_01') -and ($null -eq $k[0].observed_time_utc) -and ($k[0].time_basis -ceq 'unavailable') -and ($k[0].evidence_integrity -ceq 'verified')) (Get-P2 $r.In 'K2F_CHAN_REGISTERED')
Check 'P2-01b' 'registered -> adopted -> started within the launch window: AGENT_STARTED_SAME_SESSION detected E4 agent_started_observed; EIO not_detected' (((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') -ceq 'detected/E4/observed/agent_started_observed/complete/none') -and ((Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION') -ceq 'not_detected//none_observed/unknown/complete/none')) ((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') + ' | ' + (Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION'))
Check 'P2-01c' 'B3: one bundle task (IOC on 5 lines, also in tinyget.mem.log) -> ONE TINYGET_BUNDLE_DOWNLOAD_SUCCESS E3/probable (ledger max), request-only not_detected' (((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -ceq 'detected/E3/probable/unknown/complete/none') -and ($s.Count -eq 1) -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq 'not_detected//none_observed/unknown/complete/none')) ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' | ' + (Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY'))
Check 'P2-01d' 'primary_log complete (analysed) but window unknown; notes say times were not converted' (($r.In.scope.primary_log.coverage_status -ceq 'complete') -and ($r.In.scope.primary_log.coverage_window -ceq 'unknown') -and (@($r.Rep.notes) -ccontains 'LAUNCHER_LOG_TIME_NOT_CONVERTED')) ($r.In.scope.primary_log.coverage_status + ' ' + (@($r.Rep.notes) -join ','))
Check 'P2-01e' 'Assess accepted the P2 findings (ledger caps apply; no rejection); the output names no X3' (($r.Out.input_rejected_count -eq 0) -and ($r.Out.exfiltration_level -cne 'X3')) ($r.Out.exfiltration_level + ' rejected=' + $r.Out.input_rejected_count)

$w = New-Work 'P2-02'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20260731-100000-001.log') }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugBenign)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20260731-100000-001.log' (Get-LlFixTinyBenign)
[void](Add-FixEvidence $C 'launcher_tinyget' 'launchers\launcher_1\log\tinyget\tinyget.20260731-110000-001.log' 'D:\Games\NIKKE\Launcher\log\tinyget\tinyget.20260731-110000-001.log' (Get-LlFixTinyOtherHost))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-02'
Check 'P2-02' 'no attack in the analysed logs: all five P2 findings not_detected within a complete search (not "clean": X0 still impossible)' (((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -ceq 'not_detected//none_observed/unknown/complete/none') -and ((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') -clike 'not_detected/*') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -clike 'not_detected/*') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -clike 'not_detected/*') -and ($r.Out.exfiltration_level -cne 'X0')) ((Get-P2 $r.In 'K2F_CHAN_REGISTERED') + ' ' + $r.Out.exfiltration_level)

$w = New-Work 'P2-03'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugGap)
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-03'
Check 'P2-03' 'started only after a 2 h gap: registered detected, but same-session started/EIO indeterminate partial/session_boundary_uncertain (never not_detected)' (((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -clike 'detected/E4/*') -and ((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') -ceq 'indeterminate//unknown/unknown/partial/session_boundary_uncertain') -and ((Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION') -ceq 'indeterminate//unknown/unknown/partial/session_boundary_uncertain') -and (@($r.Rep.notes) -ccontains 'LAUNCHER_SESSION_BOUNDARY_UNCERTAIN')) (Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION')

$w = New-Work 'P2-04'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugEio)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyMixed)
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-04'
Check 'P2-04a' 'registered then EIO, no started: STARTUP_FAILED_EIO_SAME_SESSION detected E4 started_failed_reported; started not_detected (closed launch)' (((Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION') -ceq 'detected/E4/observed/started_failed_reported/complete/none') -and ((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') -clike 'not_detected/*')) (Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION')
Check 'P2-04b' 'failed / request-only / incomplete bundle tasks (+ other-url success): 3 x REQUEST_ONLY E2/suspected; SUCCESS indeterminate partial/period_not_covered (completion may lie beyond the log)' (((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq ((@('detected/E2/suspected/unknown/complete/none') * 3) -join ';')) -and ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -ceq 'indeterminate//unknown/unknown/partial/period_not_covered')) ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') + ' | ' + (Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS'))

$w = New-Work 'P2-05'; $C = New-FixStandard $w
$u16 = (('[1101/100000.000:INFO:CONSOLE(1)] "k2f_chan registered", source:  (1)' + "`n") * 4).ToCharArray() | ForEach-Object { [string]$_ + [string][char]0 }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (-join $u16)
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-05'
Check 'P2-05' 'debug.log in UTF-16 (no BOM): K2F_CHAN_REGISTERED indeterminate unsupported/format_unparsed (unsupported format is not a negative)' ((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -ceq 'indeterminate//unknown/unknown/unsupported/format_unparsed') (Get-P2 $r.In 'K2F_CHAN_REGISTERED')

$w = New-Work 'P2-06'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyNoTaskId)
[void](Add-FixEvidence $C 'launcher_tinyget' 'launchers\launcher_1\log\tinyget\tinyget.20261101-120030-000.log' 'D:\Games\NIKKE\Launcher\log\tinyget\tinyget.20261101-120030-000.log' ([string][char]0x1B + 'LJ' + [string][char]1 + 'harmless placeholder, not a payload'))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-06'
Check 'P2-06' 'IOC url without task ids: both tinyget findings indeterminate partial/format_unparsed; a LuaJIT-magic file in the folder is not parsed as a log (noted, P2-04 not implemented)' (((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -ceq 'indeterminate//unknown/unknown/partial/format_unparsed') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq 'indeterminate//unknown/unknown/partial/format_unparsed') -and (@($r.Rep.notes) -ccontains 'TINYGET_FOLDER_LUAJIT_FILE_NOT_ASSESSED') -and ((Get-P2 $r.In 'PAYLOAD_KNOWN_HASH') -clike 'indeterminate/*')) ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' ' + (@($r.Rep.notes) -join ','))

$w = New-Work 'P2-07'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugEndsInWindow)
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-07'
Check 'P2-07' 'registered as the last line (log ends inside the window): started/EIO indeterminate session_boundary_uncertain, not a failure' ((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') -ceq 'indeterminate//unknown/unknown/partial/session_boundary_uncertain') (Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION')

$w = New-Work 'P2-08'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack)
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-08' -Limits @{ MaxLauncherLogBytes = [long]64 }
Check 'P2-08' 'debug.log larger than the read limit: not analysed -> indeterminate partial/limit_reached (no negative, no positive claimed)' ((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -ceq 'indeterminate//unknown/unknown/partial/limit_reached') (Get-P2 $r.In 'K2F_CHAN_REGISTERED')

$w = New-Work 'P2-10'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyHard)
[void](Add-FixEvidence $C 'launcher_tinyget' 'launchers\launcher_1\log\tinyget\tinyget.mem.log' 'D:\Games\NIKKE\Launcher\log\tinyget\tinyget.mem.log' (Get-LlFixTinyMemReuse))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-10'
Check 'P2-10' 'OnDownloadResult result=0 total>0 without perform success, a task with success AND failure signals, and a reused id in an older mem.log tail: no SUCCESS (indeterminate), 3 x REQUEST_ONLY' (((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -clike 'indeterminate/*') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq ((@('detected/E2/suspected/unknown/complete/none') * 3) -join ';'))) ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' | ' + (Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY'))

$w = New-Work 'P2-11a'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' ((Get-LlTgHeader) + (Join-LlLines (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'success')))
[void](Add-FixEvidence $C 'launcher_tinyget' 'launchers\launcher_1\log\tinyget\tinyget.mem.log' 'D:\Games\NIKKE\Launcher\log\tinyget\tinyget.mem.log' ((Get-LlTgHeader) + (Join-LlLines (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'failed'))))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-11a'
Check 'P2-11a' 'R03: the same task (same id + AddTask time) is success in the dated log but failed in mem.log: contradiction -> no SUCCESS (indeterminate partial/format_unparsed), one REQUEST_ONLY' (((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -ceq 'indeterminate//unknown/unknown/partial/format_unparsed') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq 'detected/E2/suspected/unknown/complete/none')) ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' | ' + (Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY'))

$w = New-Work 'P2-11b'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' ((Get-LlTgHeader) + (Join-LlLines (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'success')))
[void](Add-FixEvidence $C 'launcher_tinyget' 'launchers\launcher_1\log\tinyget\tinyget.mem.log' 'D:\Games\NIKKE\Launcher\log\tinyget\tinyget.mem.log' ((Get-LlTgHeader) + (Join-LlLines (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'request_only')) + ([string][char]0 * 16)))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-11b'
Check 'P2-11b' 'R03: full record in the dated log + partial (request-only) copy of the same task in mem.log: one SUCCESS, no extra REQUEST_ONLY' (((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -ceq 'detected/E3/probable/unknown/complete/none') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -clike 'not_detected/*')) ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' | ' + (Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY'))

$w = New-Work 'P2-12'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Join-LlLines @((Get-LlDbg '1101/100000.000' 'k2f_chan registered'), (Get-LlDbg '1101/100000.100' 'agent started as FIXTURE-PC-NAME-7Q'), (Get-LlDbg '1101/100000.200' 'startup failed: EIO: invalid UTF-8 in string'), (Get-LlDbg '1101/102000.000' 'x')))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-12'
Check 'P2-12' 'R04: started and EIO in one launch: registered detected, started and EIO both indeterminate partial/session_boundary_uncertain (started does not win)' (((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -clike 'detected/E4/*') -and ((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') -ceq 'indeterminate//unknown/unknown/partial/session_boundary_uncertain') -and ((Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION') -ceq 'indeterminate//unknown/unknown/partial/session_boundary_uncertain')) ((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') + ' | ' + (Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION'))

$w = New-Work 'P2-13'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' ((Get-LlFixDebugBenign) + '[0731/100004.000:INFO:CONSOLE(1)] "k2f' + ([string][char]0) + '_chan registered", source:  (1)' + "`n")
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-13'
# G2 / P0-A: before G2 this was not_detected within partial/format_unparsed. A partial search gives no negative at all now.
Check 'P2-13' 'binary content (NUL inside a line) in debug.log: no negative -> K2F_CHAN_REGISTERED indeterminate partial/format_unparsed (P0-A); undecodable lines noted' (((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -ceq 'indeterminate//unknown/unknown/partial/format_unparsed') -and (@($r.Rep.notes) -ccontains 'LAUNCHER_LOG_UNDECODABLE_LINES_BYTE_SEARCHED')) (Get-P2 $r.In 'K2F_CHAN_REGISTERED')
$g2Gaps = Get-Gaps $r.Out
Check 'G2-02' 'P0-A/P0-B, partial without hit: no launcher not_detected, primary_log partial/format_unparsed (analysis reflected), Assess agent_execution unknown (not none_observed), fatal finding gap, not X0' ((@($r.In.findings | Where-Object { ($_.source_kind -ceq 'launcher_log') -and ($_.finding_status -ceq 'not_detected') -and ($_.check_id -ceq 'P2-02') }).Count -eq 0) -and ((Get-PL $r.In) -ceq 'partial/format_unparsed') -and ((Get-PropSt $r.Out 'agent_execution') -ceq 'unknown') -and ($g2Gaps -ccontains 'FINDING_SEARCH_PARTIAL_FATAL') -and ($g2Gaps -ccontains 'PRIMARY_RECORD_NOT_COVERING_PERIOD') -and ($r.Out.exfiltration_level -cne 'X0')) ((Get-PL $r.In) + ' ae=' + (Get-PropSt $r.Out 'agent_execution') + ' ' + $r.Out.exfiltration_level)

$w = New-Work 'P2-14'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
$p214 = (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'request_only') + @(
    (Get-LlTg '12:00:31.000' '101' 'cgi_curl.cpp(321)' 'CGICurl::ReqCGI' 'task=2147483648, curl perform success. url=https://api.example.invalid/v1/x'),
    (Get-LlTg '12:00:32.000' '105' 'thread.cpp(77)' 'TinyDL::Run' 'task_id=2147483648, curl perform success'),
    (Get-LlTg '12:00:33.000' '105' 'thread.cpp(78)' 'TinyDL::Run' 'OnDownloadResult, task_id=2147483648, result=0, error_code=0, total=205135'))
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' ((Get-LlTgHeader) + (Join-LlLines $p214))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'P2-14'
Check 'P2-14' 'R02: perform success from a CGI line and OnDownloadResult from an unknown component with the same id never complete the tiny bundle task: no SUCCESS, one REQUEST_ONLY' (((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -clike 'indeterminate/*') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq 'detected/E2/suspected/unknown/complete/none')) ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' | ' + (Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY'))

$w = New-Work 'P2-09'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack)
[void](Complete-FixCase $C)
$dbgFile = [IO.Path]::Combine($C.Root, 'evidence_files\launchers\launcher_1\intl_service\debug.log')
[IO.File]::WriteAllText($dbgFile, ((Get-LlFixDebugAttack) + 'tampered after collection'))
$m09 = Read-NikkeB0Case -CaseRoot $C.Root
$dbgItems = @(); if ($m09.LauncherLogs.ContainsKey(1)) { $dbgItems = @($m09.LauncherLogs[1].Debug) }
$st09 = @($m09.Manifest.Entries | Where-Object { $_.Category -ceq 'launcher_debug' } | ForEach-Object { $_.Status }) -join ','
Check 'P2-09' 'a debug.log copy whose hash no longer matches the manifest is never analysed (only RESOLVED copies are read)' (($dbgItems.Count -eq 0) -and ($st09 -ceq 'HASH_MISMATCH')) ('items=' + $dbgItems.Count + ' status=' + $st09)

# ================================================================== SA-11: launcher logs re-hashed on the bytes actually read
# A debug.log / tinyget copy that changes AFTER the manifest hash check (Get-BFileHash) must not be analysed: Read-BLauncherLogs
# hashes the bytes it read and marks the copy hash_changed (as the Chromium / HSTS readers do). Simulated like G4A-R01: the case
# model is read, the synthetic copy is rewritten, and only Read-BLauncherLogs is run again on that model (branch test only; it does
# not reproduce a real concurrent change). The model's entry hashes are not touched.
function Invoke-SA11Reread {
    param($M)
    $M.LauncherLogs = @{}
    & (Get-Module B0Case) { param($X) Read-BLauncherLogs $X } $M
}
function Get-SA11Items { param($M, [string]$Kind) if (-not $M.LauncherLogs.ContainsKey(1)) { return , @() }; return , @($M.LauncherLogs[1].$Kind) }
function Set-SA11FlipLastByte { param([string]$Path) $b = [IO.File]::ReadAllBytes($Path); $b[$b.Length - 1] = $b[$b.Length - 1] -bxor 0x01; Write-FixBytes $Path $b }
function Get-SA11Pipeline {
    param($M)
    $b = ConvertTo-NikkeAssessInput -Model $M
    $o = Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger
    return @{ In = $b.AssessInput; Rep = $b.Report; Out = $o; Json = (ConvertTo-Json -InputObject $b.AssessInput -Depth 12 -Compress) }
}
$sa11Dbg = 'evidence_files\launchers\launcher_1\intl_service\debug.log'
$sa11Tg = 'evidence_files\launchers\launcher_1\log\tinyget\tinyget.20261101-120000-001.log'
$sa11Tg2 = 'evidence_files\launchers\launcher_1\log\tinyget\tinyget.20261101-130000-001.log'

# SA11-01..05: attack debug.log + tinyget; control re-read (unchanged) gives the identical Assess input; then both copies change.
$w = New-Work 'SA11-01'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyAttack)
[void](Complete-FixCase $C)
$m11 = Read-NikkeB0Case -CaseRoot $C.Root
$p11a = Get-SA11Pipeline $m11
Invoke-SA11Reread $m11
$p11b = Get-SA11Pipeline $m11
$d11 = @(Get-SA11Items $m11 'Debug'); $t11 = @(Get-SA11Items $m11 'Tinyget')
Check 'SA11-01' 'control: re-reading unchanged copies keeps them analysed and gives the identical Assess input (normal debug.log / tinyget results unchanged)' (($d11.Count -eq 1) -and ($d11[0].Status -ceq 'analysed') -and ($t11.Count -eq 1) -and ($t11[0].Status -ceq 'analysed') -and ($p11a.Json -ceq $p11b.Json) -and ((Get-P2 $p11a.In 'K2F_CHAN_REGISTERED') -clike 'detected/E4/*') -and ((Get-P2 $p11a.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -clike 'detected/E3/*')) ((Get-P2 $p11a.In 'K2F_CHAN_REGISTERED') + ' | ' + (Get-P2 $p11a.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS'))
Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Dbg)); Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Tg))
Invoke-SA11Reread $m11
$p11c = Get-SA11Pipeline $m11
$d11 = @(Get-SA11Items $m11 'Debug'); $t11 = @(Get-SA11Items $m11 'Tinyget')
Check 'SA11-02' 'debug.log changed after the manifest check: hash_changed, not analysed (no Analysis kept)' (($d11.Count -eq 1) -and ($d11[0].Status -ceq 'hash_changed') -and ($null -eq $d11[0].Analysis)) ('status=' + (@($d11 | ForEach-Object { $_.Status }) -join ','))
Check 'SA11-03' 'tinyget changed after the manifest check: hash_changed, not analysed (no Analysis kept)' (($t11.Count -eq 1) -and ($t11[0].Status -ceq 'hash_changed') -and ($null -eq $t11[0].Analysis)) ('status=' + (@($t11 | ForEach-Object { $_.Status }) -join ','))
$sa11All = @($p11c.In.findings | Where-Object { @('K2F_CHAN_REGISTERED', 'AGENT_STARTED_SAME_SESSION', 'STARTUP_FAILED_EIO_SAME_SESSION', 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS', 'TINYGET_BUNDLE_REQUEST_ONLY') -ccontains $_.finding_code })
$sa11Bad = @($sa11All | Where-Object { ($_.finding_status -cne 'indeterminate') -or ($_.coverage_status -cne 'error') -or ($_.coverage_reason -cne 'source_changed_during_scan') })
Check 'SA11-04' 'the changed bytes give no finding: every P2 launcher finding is indeterminate error/source_changed_during_scan (the earlier detection is not kept from unverified bytes)' (($sa11All.Count -ge 5) -and ($sa11Bad.Count -eq 0)) ((@($sa11All | ForEach-Object { $_.finding_code + '=' + $_.finding_status + '/' + $_.coverage_status + '/' + $_.coverage_reason }) -join ';'))
Check 'SA11-05' 'scope.primary_log is not complete after the change (error/source_changed_during_scan); Assess accepts the input (no rejection, never X0)' (((Get-PL $p11c.In) -ceq 'error/source_changed_during_scan') -and ($p11c.Out.input_rejected_count -eq 0) -and ($p11c.Out.exfiltration_level -cne 'X0')) ((Get-PL $p11c.In) + ' rej=' + $p11c.Out.input_rejected_count + ' x=' + $p11c.Out.exfiltration_level)

# SA11-06: benign logs: complete search -> not_detected; after the change the mismatching copies are never a negative.
$w = New-Work 'SA11-06'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugBenign)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyBenign)
[void](Complete-FixCase $C)
$m16 = Read-NikkeB0Case -CaseRoot $C.Root
$p16a = Get-SA11Pipeline $m16
Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Dbg)); Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Tg))
Invoke-SA11Reread $m16
$p16b = Get-SA11Pipeline $m16
$neg16 = @($p16b.In.findings | Where-Object { ($_.finding_status -ceq 'not_detected') -and (@('K2F_CHAN_REGISTERED', 'AGENT_STARTED_SAME_SESSION', 'STARTUP_FAILED_EIO_SAME_SESSION', 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS', 'TINYGET_BUNDLE_REQUEST_ONLY') -ccontains $_.finding_code) })
Check 'SA11-06' 'benign logs: not_detected before the change; after the change no not_detected from the mismatching copies (a mismatch is never negative evidence)' (((Get-P2 $p16a.In 'K2F_CHAN_REGISTERED') -clike 'not_detected/*/complete/none') -and ($neg16.Count -eq 0) -and ((Get-P2 $p16b.In 'K2F_CHAN_REGISTERED') -ceq 'indeterminate//unknown/unknown/error/source_changed_during_scan')) ((Get-P2 $p16a.In 'K2F_CHAN_REGISTERED') + ' -> ' + (Get-P2 $p16b.In 'K2F_CHAN_REGISTERED') + ' negatives=' + $neg16.Count)

# SA11-07: partial analysis: two tinyget copies, only the benign one changes -> the intact attack copy is still analysed and detected;
# the changed copy is hash_changed and the merged coverage stays not complete (no negative for the other tinyget check).
$w = New-Work 'SA11-07'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log', 'tinyget.20261101-130000-001.log') }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugBenign)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyAttack)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-130000-001.log' (Get-LlFixTinyBenign)
[void](Complete-FixCase $C)
$m17 = Read-NikkeB0Case -CaseRoot $C.Root
Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Tg2))
Invoke-SA11Reread $m17
$p17 = Get-SA11Pipeline $m17
$t17 = @(Get-SA11Items $m17 'Tinyget' | ForEach-Object { $_.Status } | Sort-Object)
$req17 = Get-P2 $p17.In 'TINYGET_BUNDLE_REQUEST_ONLY'
Check 'SA11-07' 'partial analysis: intact copy analysed (attack still detected), changed copy hash_changed; the other tinyget check is not a negative (merged coverage error)' ((($t17 -join ',') -ceq 'analysed,hash_changed') -and ((Get-P2 $p17.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -clike 'detected/E3/*/error/source_changed_during_scan') -and ($req17 -notlike 'not_detected*')) (($t17 -join ',') + ' | ' + (Get-P2 $p17.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' | ' + $req17)

# SA11-08: read failure after the manifest check (copy removed) stays read_error (error/collection_unavailable), not hash_changed.
$w = New-Work 'SA11-08'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack)
[void](Complete-FixCase $C)
$m18 = Read-NikkeB0Case -CaseRoot $C.Root
[IO.File]::Delete([IO.Path]::Combine($C.Root, $sa11Dbg))
Invoke-SA11Reread $m18
$p18 = Get-SA11Pipeline $m18
$d18 = @(Get-SA11Items $m18 'Debug')
Check 'SA11-08' 'read failure after the check: read_error (unchanged contract) -> indeterminate error/collection_unavailable' (($d18.Count -eq 1) -and ($d18[0].Status -ceq 'read_error') -and ((Get-P2 $p18.In 'K2F_CHAN_REGISTERED') -ceq 'indeterminate//unknown/unknown/error/collection_unavailable')) (((@($d18 | ForEach-Object { $_.Status })) -join ',') + ' | ' + (Get-P2 $p18.In 'K2F_CHAN_REGISTERED'))

# SA11-09: size limit first: a copy above MaxLauncherLogBytes stays 'limit' (partial/limit_reached) even when it also changed.
$w = New-Work 'SA11-09'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack)
[void](Complete-FixCase $C)
$m19 = Read-NikkeB0Case -CaseRoot $C.Root
Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Dbg))
$m19.Limits.MaxLauncherLogBytes = 64
Invoke-SA11Reread $m19
$p19 = Get-SA11Pipeline $m19
$d19 = @(Get-SA11Items $m19 'Debug')
Check 'SA11-09' 'existing size limit unchanged: a copy above the limit is limit -> indeterminate partial/limit_reached (no read of the content)' (($d19.Count -eq 1) -and ($d19[0].Status -ceq 'limit') -and ((Get-P2 $p19.In 'K2F_CHAN_REGISTERED') -ceq 'indeterminate//unknown/unknown/partial/limit_reached')) (((@($d19 | ForEach-Object { $_.Status })) -join ',') + ' | ' + (Get-P2 $p19.In 'K2F_CHAN_REGISTERED'))

# SA11-10: partial collection (issue on the launcher root) + changed copy: never complete, never not_detected.
$w = New-Work 'SA11-10'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugBenign)
Add-FixIssue $C 'copy_failed' 'launcher'
[void](Complete-FixCase $C)
$m110 = Read-NikkeB0Case -CaseRoot $C.Root
Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Dbg))
Invoke-SA11Reread $m110
$p110 = Get-SA11Pipeline $m110
$k110 = @(Get-InF $p110.In 'K2F_CHAN_REGISTERED')
Check 'SA11-10' 'incomplete collection (launcher copy_failed issue) + changed copy: K2F_CHAN_REGISTERED indeterminate, never complete, no negative anywhere' (($k110.Count -ge 1) -and (@($k110 | Where-Object { $_.finding_status -cne 'indeterminate' }).Count -eq 0) -and (@($k110 | Where-Object { $_.coverage_status -ceq 'complete' }).Count -eq 0) -and ((Test-NoNegative $p110.In).Count -eq 0)) (Get-P2 $p110.In 'K2F_CHAN_REGISTERED')

# SA11-13: isolation: only the tinyget copy changes -> debug.log findings unchanged (still detected from the verified debug.log).
$w = New-Work 'SA11-13'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyAttack)
[void](Complete-FixCase $C)
$m113 = Read-NikkeB0Case -CaseRoot $C.Root
$p113a = Get-SA11Pipeline $m113
Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Tg))
Invoke-SA11Reread $m113
$p113 = Get-SA11Pipeline $m113
Check 'SA11-13' 'only tinyget changed: debug.log findings and their coverage are unchanged; tinyget findings indeterminate error/source_changed_during_scan' (((Get-P2 $p113.In 'K2F_CHAN_REGISTERED') -ceq (Get-P2 $p113a.In 'K2F_CHAN_REGISTERED')) -and ((Get-P2 $p113.In 'AGENT_STARTED_SAME_SESSION') -ceq (Get-P2 $p113a.In 'AGENT_STARTED_SAME_SESSION')) -and ((Get-P2 $p113.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -ceq 'indeterminate//unknown/unknown/error/source_changed_during_scan')) ((Get-P2 $p113.In 'K2F_CHAN_REGISTERED') + ' | ' + (Get-P2 $p113.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS'))
# SA11-14: read_error and hash_changed on two copies of one root: state error; the reported reason follows the existing ReasonOrder
# (collection_unavailable before source_changed_during_scan) - recorded as the current behaviour (FABLE review note 1), never complete.
$w = New-Work 'SA11-14'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log', 'tinyget.20261101-130000-001.log') }
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugBenign)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyBenign)
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-130000-001.log' (Get-LlFixTinyBenign)
[void](Complete-FixCase $C)
$m114 = Read-NikkeB0Case -CaseRoot $C.Root
Set-SA11FlipLastByte ([IO.Path]::Combine($C.Root, $sa11Tg)); [IO.File]::Delete([IO.Path]::Combine($C.Root, $sa11Tg2))
Invoke-SA11Reread $m114
$p114 = Get-SA11Pipeline $m114
$t114 = @(Get-SA11Items $m114 'Tinyget' | ForEach-Object { $_.Status } | Sort-Object)
Check 'SA11-14' 'read_error + hash_changed in one root: both copies unused, tinyget findings indeterminate error/collection_unavailable (ReasonOrder), no negative' ((($t114 -join ',') -ceq 'hash_changed,read_error') -and ((Get-P2 $p114.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -ceq 'indeterminate//unknown/unknown/error/collection_unavailable') -and ((Get-P2 $p114.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq 'indeterminate//unknown/unknown/error/collection_unavailable')) (($t114 -join ',') + ' | ' + (Get-P2 $p114.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS'))

# SA11-11: Report: the Core report builder accepts the changed-copy result and shows the reason label (調査中に対象が変化した).
$sa11Rep = Join-Path $RepoRoot 'report\src\Report.psm1'
if (Test-Path -LiteralPath $sa11Rep) {
    Import-Module $sa11Rep -Force
    $aj = ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $p11c.Out -Depth 12)
    $pj = ConvertFrom-NikkeAssessJson (ConvertTo-Json -InputObject $p11c.Rep -Depth 12)
    $rb11 = Invoke-NikkeReportBuild -AssessResult $aj -AssessCatalog (Get-NikkeAssessCatalog) -AssessEnum (Get-NikkeAssessEnum) -Ledger $Ledger -ParserReport $pj
    Check 'SA11-11' 'Report built (ok) from the changed-copy result and names the reason 調査中に対象が変化した; no detection is reported from the changed bytes' (($rb11.ok -eq $true) -and ($rb11.markdown.IndexOf('調査中に対象が変化した', [StringComparison]::Ordinal) -ge 0)) ('ok=' + $rb11.ok + ' err=' + $rb11.error_code)
} else { Skip 'SA11-11' 'Report reflection' 'report module not present next to the parser' }
# SA11-12: parser report / Assess input stay allowlisted (no path, log line or secret) after the change.
Check 'SA11-12' 'parser report and Assess input stay allowlisted after hash_changed (no path / content / secret)' ((@(Test-SafeOutput $p11c.In).Count -eq 0) -and (@(Test-SafeOutput $p11c.Rep).Count -eq 0)) (((@(Test-SafeOutput $p11c.In)) + @(Test-SafeOutput $p11c.Rep)) -join ',')

# ================================================================== G2: launcher negatives (P0-A / P0-B) and launcher-related issues (P1-1..P1-5)
# P0-A: a launcher check gives not_detected ONLY when the merged collection + analysis coverage is complete.
# P0-B: scope.primary_log merges the collection coverage with the analysis coverage of every root / copy.
# Every case also runs Assess (Invoke-C0 invariants: accepted, never X0 / X3).
function New-G2Benign { param([string]$Name, [hashtable]$O = @{}) $w = New-Work $Name; $C = New-FixStandard $w -O $O; Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugBenign); return $C }
function Test-NoLauncherNegative { param($In, [string]$Check = 'P2-02') return (@($In.findings | Where-Object { ($_.source_kind -ceq 'launcher_log') -and ($_.check_id -ceq $Check) -and ($_.finding_status -ceq 'not_detected') }).Count -eq 0) }
$nul = [string][char]0

# G2-01 control: complete, no hit -> not_detected complete, primary complete, Assess none_observed (still not X0: window unknown).
$C = New-G2Benign 'G2-01'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-01'
Check 'G2-01' 'complete without hit: K2F_CHAN_REGISTERED not_detected complete/none, primary_log complete/none, Assess agent_execution none_observed, no negative block, not X0' (((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -ceq 'not_detected//none_observed/unknown/complete/none') -and ((Get-PL $r.In) -ceq 'complete/none') -and ((Get-PropSt $r.Out 'agent_execution') -ceq 'none_observed') -and (@($r.Rep.integrity.negative_block_reasons).Count -eq 0) -and ($r.Out.exfiltration_level -cne 'X0')) ((Get-P2 $r.In 'K2F_CHAN_REGISTERED') + ' ' + (Get-PL $r.In) + ' ae=' + (Get-PropSt $r.Out 'agent_execution'))

# G2-03: partial (NUL line) WITH positives: positives kept (E4 observed), the no-hit check is indeterminate, Assess X1.
$w = New-Work 'G2-03'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' ((Get-LlFixDebugAttack) + '[1101/130000.000:INFO:CONSOLE(1)] "x' + $nul + 'y", source:  (1)' + "`n")
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-03'
Check 'G2-03' 'partial with positives: registered + started stay detected E4/observed (partial/format_unparsed), EIO indeterminate (not not_detected), primary partial, Assess X1' (((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -ceq 'detected/E4/observed/initialization_observed/partial/format_unparsed') -and ((Get-P2 $r.In 'AGENT_STARTED_SAME_SESSION') -ceq 'detected/E4/observed/agent_started_observed/partial/format_unparsed') -and ((Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION') -ceq 'indeterminate//unknown/unknown/partial/format_unparsed') -and ((Get-PL $r.In) -ceq 'partial/format_unparsed') -and ($r.Out.exfiltration_level -ceq 'X1')) ((Get-P2 $r.In 'STARTUP_FAILED_EIO_SAME_SESSION') + ' ' + (Get-PL $r.In) + ' ' + $r.Out.exfiltration_level)

# G2-04: unsupported encoding (UTF-16 without BOM): collector complete, parser unsupported -> primary unsupported.
$w = New-Work 'G2-04'; $C = New-FixStandard $w
Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (-join ((('[1101/100000.000:INFO:CONSOLE(1)] "x", source:  (1)' + "`n") * 4).ToCharArray() | ForEach-Object { [string]$_ + $nul }))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-04'
$ls = @(Get-Src $r.Rep 'launcher_debug')
Check 'G2-04' 'unsupported encoding: no launcher negative, primary_log unsupported/format_unparsed, parser report launcher_debug collection complete/none but coverage unsupported' ((Test-NoLauncherNegative $r.In) -and ((Get-PL $r.In) -ceq 'unsupported/format_unparsed') -and ((Format-Src $ls) -ceq 'complete/none>unsupported/format_unparsed')) ((Get-PL $r.In) + ' ' + (Format-Src $ls))

# G2-05 / G2-09: collector normal, parser limit reached (copy larger than the read limit): primary partial/limit_reached.
$C = New-G2Benign 'G2-05'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-05' -Limits @{ MaxLauncherLogBytes = [long]64 }
$ls = @(Get-Src $r.Rep 'launcher_debug')
Check 'G2-05' 'parser read limit reached with a complete collection: findings indeterminate partial/limit_reached, primary_log partial/limit_reached (before G2: complete), report collection complete/none' (((Get-P2 $r.In 'K2F_CHAN_REGISTERED') -ceq 'indeterminate//unknown/unknown/partial/limit_reached') -and ((Get-PL $r.In) -ceq 'partial/limit_reached') -and ((Format-Src $ls) -ceq 'complete/none>partial/limit_reached')) ((Get-PL $r.In) + ' ' + (Format-Src $ls))

# G2-06a: two roots, root 1 complete, root 2 has a NUL line: SRC_01 keeps its complete negative, SRC_02 indeterminate, primary partial.
$C = New-G2Benign 'G2-06a'; $C.LauncherRoots = 2
[void](Add-FixEvidence $C 'launcher_debug' 'launchers\launcher_2\intl_service\debug.log' 'E:\NIKKE_HMT\Launcher\intl_service\debug.log' ((Get-LlFixDebugBenign) + '[0731/100009.000:INFO:CONSOLE(1)] "a' + $nul + 'b", source:  (1)' + "`n"))
Add-FixIssue $C 'launcher_tinyget_missing' 'launcher_tinyget' 'E:\NIKKE_HMT\Launcher'
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-06a'
Check 'G2-06a' 'two roots, one with an incomplete analysis: SRC_01 not_detected complete, SRC_02 indeterminate partial/format_unparsed, primary_log partial (one complete root does not make the scope complete)' (((Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_01') -ceq 'not_detected/complete/none') -and ((Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_02') -ceq 'indeterminate/partial/format_unparsed') -and ((Get-PL $r.In) -ceq 'partial/format_unparsed')) ((Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_01') + ' | ' + (Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_02') + ' ' + (Get-PL $r.In))

# G2-06b: two roots, root 2 without debug.log (not collected): no negative on any root, primary partial/source_missing.
$C = New-G2Benign 'G2-06b'; Add-FixLauncher $C 2 'E:\NIKKE_HMT\Launcher' -NoDebug -Tinyget @()
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-06b'
Check 'G2-06b' 'two roots, one not collected: SRC_01 indeterminate partial/source_missing (P0-A: was not_detected partial), primary_log partial/source_missing' ((Test-NoLauncherNegative $r.In) -and ((Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_01') -ceq 'indeterminate/partial/source_missing') -and ((Get-PL $r.In) -ceq 'partial/source_missing')) ((Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_01') + ' ' + (Get-PL $r.In))

# G2-07: parser exception and an unknown analysis status (model-level injection; LauncherLogs itself is not changed).
$C = New-G2Benign 'G2-07'; [void](Complete-FixCase $C)
foreach ($inj in @(@{ Id = 'G2-07a'; Why = 'parser exception (item parser_error)'; Exp = 'error/parser_error'; Set = { param($it) $it.Status = 'parser_error'; $it.Analysis = $null } },
        @{ Id = 'G2-07b'; Why = 'unknown analysis status (fail closed)'; Exp = 'unsupported/format_unparsed'; Set = { param($it) $it.Analysis.Status = 'novel_status' } },
        @{ Id = 'G2-07c'; Why = 'analysed item without analysis object'; Exp = 'error/parser_error'; Set = { param($it) $it.Analysis = $null } })) {
    $m7 = Read-NikkeB0Case -CaseRoot $C.Root
    & $inj.Set $m7.LauncherLogs[1].Debug[0]
    $b7 = ConvertTo-NikkeAssessInput -Model $m7; $o7 = Invoke-NikkeAssess -InputObject $b7.AssessInput -Ledger $Ledger
    $k7 = @(Get-InF $b7.AssessInput 'K2F_CHAN_REGISTERED')
    Check $inj.Id ($inj.Why + ': K2F_CHAN_REGISTERED indeterminate, primary_log ' + $inj.Exp + ', Assess accepts (no rejection), not X0') (($k7.Count -eq 1) -and ($k7[0].finding_status -ceq 'indeterminate') -and ((Get-PL $b7.AssessInput) -ceq $inj.Exp) -and ($o7.input_rejected_count -eq 0) -and ($o7.exfiltration_level -cne 'X0')) ($k7[0].finding_status + '/' + $k7[0].coverage_status + ' ' + (Get-PL $b7.AssessInput) + ' rej=' + $o7.input_rejected_count)
}

# G2-08: LL-R05 kept: a failure-looking OnDownloadResult from an unknown component never closes the bundle task as a negative.
$w = New-Work 'G2-08'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
$p208 = (Get-LlTgBundleTask '2147483648' '12:00:30.000' 'request_only') + @((Get-LlTg '12:00:33.000' '105' 'thread.cpp(78)' 'TinyDL::Run' 'OnDownloadResult, task_id=2147483648, result=1, error_code=28, total=0'))
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' ((Get-LlTgHeader) + (Join-LlLines $p208))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-08'
Check 'G2-08' 'unknown-component failure signal: no SUCCESS and no SUCCESS negative (indeterminate), REQUEST_ONLY detected E2 (tinyget fix 265caca kept)' (((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -clike 'indeterminate/*') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq 'detected/E2/suspected/unknown/complete/none')) ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' | ' + (Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY'))

# G2-08b: an analysis uncertainty (override partial) never hides a worse coverage: lines without task id in one tinyget
# file + an unsupported (UTF-16) second file -> indeterminate unsupported/format_unparsed, not partial.
$w = New-Work 'G2-08b'; $C = New-FixStandard $w -O @{ Tinyget = @('tinyget.20261101-120000-001.log') }
Set-FixLauncherLog $C 'launcher_tinyget' 'tinyget.20261101-120000-001.log' (Get-LlFixTinyNoTaskId)
[void](Add-FixEvidence $C 'launcher_tinyget' 'launchers\launcher_1\log\tinyget\tinyget.20261101-130000-001.log' 'D:\Games\NIKKE\Launcher\log\tinyget\tinyget.20261101-130000-001.log' (-join ((('[2026-11-01 13:00:00.000][100][ERROR][a.cpp(1)]F' + "`t" + 'x' + "`n") * 4).ToCharArray() | ForEach-Object { [string]$_ + $nul })))
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-08b'
Check 'G2-08b' 'override (no task id, partial/format_unparsed) next to an unsupported second file: both tinyget findings indeterminate unsupported/format_unparsed (the worse coverage is kept)' (((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -ceq 'indeterminate//unknown/unknown/unsupported/format_unparsed') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY') -ceq 'indeterminate//unknown/unknown/unsupported/format_unparsed')) ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') + ' | ' + (Get-P2 $r.In 'TINYGET_BUNDLE_REQUEST_ONLY'))

# G2-10: P1-5 launcher discovery / root issues: the found root is analysed completely, but other roots may be missing.
foreach ($c10 in @(@{ Id = 'G2-10a'; Code = 'launcher_registry_location_unusable'; Scope = 'launcher'; Exp = 'partial/collection_unavailable' },
        @{ Id = 'G2-10b'; Code = 'launcher_roots_limit'; Scope = 'launcher_logs'; Exp = 'partial/limit_reached' },
        @{ Id = 'G2-10c'; Code = 'uninstall_scan_truncated'; Scope = 'launcher'; Exp = 'partial/limit_reached' },
        @{ Id = 'G2-10d'; Code = 'launcher_path_missing'; Scope = 'launcher'; Exp = 'partial/collection_unavailable' })) {
    $C = New-G2Benign $c10.Id; Add-FixIssue $C $c10.Code $c10.Scope; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id $c10.Id
    Check $c10.Id ('P1-5 ' + $c10.Code + ': no launcher negative, K2F_CHAN_REGISTERED indeterminate ' + $c10.Exp + ', primary_log ' + $c10.Exp + ', note LAUNCHER_DISCOVERY_INCOMPLETE') ((Test-NoLauncherNegative $r.In) -and ((Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_01') -ceq ('indeterminate/' + $c10.Exp)) -and ((Get-PL $r.In) -ceq $c10.Exp) -and (@($r.Rep.notes) -ccontains 'LAUNCHER_DISCOVERY_INCOMPLETE')) ((Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_01') + ' ' + (Get-PL $r.In))
}
$C = New-G2Benign 'G2-10e'; $C.SummaryOverride['collector_version'] = '0.2.1-rc2'; Add-FixIssue $C 'launcher_path_not_local' 'launcher'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-10e'
Check 'G2-10e' 'rc2 launcher_path_not_local: primary_log partial/collection_unavailable (P1-5) AND the interim LAUNCHER_PATH_NOT_LOCAL negative block kept' (((Get-PL $r.In) -ceq 'partial/collection_unavailable') -and (@($r.Rep.integrity.negative_block_reasons) -ccontains 'LAUNCHER_PATH_NOT_LOCAL') -and (Test-NoLauncherNegative $r.In)) ((Get-PL $r.In) + ' ' + (@($r.Rep.integrity.negative_block_reasons) -join ','))

# G2-11: P1-1 known code with an unexpected scope -> negatives blocked (ISSUE_SCOPE_UNEXPECTED); the right scope does not block.
$C = New-G2Benign 'G2-11a'; Add-FixIssue $C 'copy_failed' 'launcher'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-11a'
$nn = Test-NoNegative $r.In
Check 'G2-11a' 'P1-1 copy_failed recorded with scope launcher (not a store category): ISSUE_SCOPE_UNEXPECTED blocks negatives (no complete core/primary/not_detected), warning kept' ((@($r.Rep.integrity.negative_block_reasons) -ccontains 'ISSUE_SCOPE_UNEXPECTED') -and (@($r.Rep.warnings) -ccontains 'ISSUE_SCOPE_UNEXPECTED') -and ($nn.Count -eq 0)) ((@($r.Rep.integrity.negative_block_reasons) -join ',') + ' ' + ($nn -join ','))
$C = New-G2Benign 'G2-11b'; Add-FixIssue $C 'launcher_debug_missing' 'launcher_tinyget'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-11b'
Check 'G2-11b' 'P1-1 launcher_debug_missing recorded under launcher_tinyget (code / scope contradiction): ISSUE_SCOPE_UNEXPECTED, no launcher negative' ((@($r.Rep.integrity.negative_block_reasons) -ccontains 'ISSUE_SCOPE_UNEXPECTED') -and ((Get-PL $r.In) -cne 'complete/none')) ((@($r.Rep.integrity.negative_block_reasons) -join ',') + ' ' + (Get-PL $r.In))
$C = New-G2Benign 'G2-11c'; Add-FixIssue $C 'copy_failed' 'current_nikke_launcher_Code_Cache_js'; Add-FixIssue $C 'temp_hit_limit' 'temp_current'; Add-FixIssue $C 'tcp_truncated' 'tcp'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-11c'
Check 'G2-11c' 'P1-1 control: collector scopes (store category, temp_<alias>, snapshot key) do not block negatives' ((@($r.Rep.integrity.negative_block_reasons) -cnotcontains 'ISSUE_SCOPE_UNEXPECTED') -and ($r.Rep.integrity.negative_evidence_allowed -eq $true)) (@($r.Rep.integrity.negative_block_reasons) -join ',')
$g2Scope = & (Get-Module B0Case) {
    $known = @($script:KnownIssueCodesByVersion['0.2.1-rc3'])
    $un = @($known | Where-Object { $c = $_; -not ($script:IssueScopeFixed.ContainsKey($c) -or ($script:IssueScopeCategory -ccontains $c) -or ($c -cmatch '^chrome_(child_reparse|directory_limit|discovery_failed|reparse)$') -or ($c -cmatch '^temp_(directory_failed|hit_limit|location_not_scanned|metadata_failed|scan_limit)$')) })
    $ex = @(@($script:IssueScopeFixed.Keys) + $script:IssueScopeCategory | Where-Object { $known -cnotcontains $_ })
    return , @($un + $ex)
}
Check 'G2-11d' 'P1-1 scope table covers every known rc3 issue code exactly once (no code without a scope rule, no rule for an unknown code)' (@($g2Scope).Count -eq 0) (@($g2Scope) -join ',')

# G2-12: P1-2 source_rehash_unavailable -> that source partial/source_changed_during_scan (never complete).
$C = New-G2Benign 'G2-12a'; Add-FixIssue $C 'source_rehash_unavailable' 'current_nikke_launcher_Code_Cache_js'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-12a'
$cc12 = Get-Src $r.Rep 'code_cache' 'SID_ALIAS_01'; $cc12 = @($cc12 | Where-Object { $_.variant -ceq 'nikke_launcher' })
Check 'G2-12a' 'P1-2 rehash unavailable on Code Cache: code_cache collection partial/source_changed_during_scan, core code_cache not complete' (($cc12.Count -eq 1) -and ($cc12[0].collection_status -ceq 'partial') -and ($cc12[0].collection_reason -ceq 'source_changed_during_scan') -and ((Get-Core $r.In 'code_cache') -cnotlike 'complete/*')) ((Format-Src $cc12) + ' core=' + (Get-Core $r.In 'code_cache'))
$C = New-G2Benign 'G2-12b'; Add-FixIssue $C 'source_rehash_unavailable' 'launcher_debug'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'G2-12b'
Check 'G2-12b' 'P1-2 rehash unavailable on debug.log: K2F_CHAN_REGISTERED indeterminate, primary_log partial/source_changed_during_scan' ((Test-NoLauncherNegative $r.In) -and ((Get-PL $r.In) -ceq 'partial/source_changed_during_scan')) (Get-PL $r.In)

# G2-13: P1-3 profile_bulk_unavailable (admin, other profiles requested).
function New-G2Bulk { param([string]$Name, [string]$Detail)
    $w = New-Work $Name; $C = New-FixStandard $w
    $C.Profiles = @([ordered]@{ sid = $script:FixSidOther1; profile_path = 'C:\Users\OtherUser1'; logged_on_sid = $false }, $C.Profiles[0])
    $C.IsAdmin = $true; $C.OtherProfilesRequested = $true
    foreach ($v in @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')) { Set-FixVariantAbsent $C 'sid_1' $v }
    $C.Coverage['temp_sid_1'] = 'captured_attempted'; $C.Coverage['chrome_artifacts_sid_1'] = 'missing'; $C.Temp['sid_1'] = @()
    $C.Coverage['sid_1_nikke_launcher_Cache'] = 'attempted'
    [void](Add-FixEvidence $C 'sid_1_nikke_launcher_Cache' 'profiles\sid_1\nikke_launcher\tbs_cache\Cache\f_000001' 'C:\Users\OtherUser1\AppData\Roaming\nikke_launcher\tbs_cache\Cache\f_000001')
    Add-FixComOther $C $script:FixSidOther1 $true
    if ($Detail) { Add-FixIssue $C 'profile_bulk_unavailable' 'profiles' $Detail }
    [void](Complete-FixCase $C); return $C
}
function Get-G2Bulk { param($R) $s = Get-Src $R.Rep 'http_cache' 'SID_ALIAS_01'; return (Format-Src @($s | Where-Object { $_.variant -ceq 'nikke_launcher' })) }
$C = New-G2Bulk 'G2-13c' $null; $r = Invoke-C0 $C.Root -Id 'G2-13c'; $bulk0 = Get-G2Bulk $r
$C = New-G2Bulk 'G2-13a' 'sid_1 : fixture exception text'; $r = Invoke-C0 $C.Root -Id 'G2-13a'
Check 'G2-13a' 'P1-3 bulk failure of sid_1: that alias http_cache collection becomes partial/collection_unavailable (control without the issue: complete), attributed so no global block' (($bulk0 -clike 'complete/none>*') -and ((Get-G2Bulk $r) -clike 'partial/collection_unavailable>*') -and (@($r.Rep.integrity.negative_block_reasons) -cnotcontains 'PROFILE_BULK_UNATTRIBUTED')) ('control=' + $bulk0 + ' issue=' + (Get-G2Bulk $r))
$C = New-G2Bulk 'G2-13b' 'Index 3 : fixture text without alias'; $r = Invoke-C0 $C.Root -Id 'G2-13b'
$nn = Test-NoNegative $r.In
Check 'G2-13b' 'P1-3 bulk failure that cannot be mapped to an alias: PROFILE_BULK_UNATTRIBUTED blocks negatives' ((@($r.Rep.integrity.negative_block_reasons) -ccontains 'PROFILE_BULK_UNATTRIBUTED') -and ($nn.Count -eq 0)) ((@($r.Rep.integrity.negative_block_reasons) -join ',') + ' ' + ($nn -join ','))
$C = New-G2Bulk 'G2-13d' 'sid_9 : unknown alias'; $r = Invoke-C0 $C.Root -Id 'G2-13d'
Check 'G2-13d' 'P1-3 bulk failure naming an alias that is not in the case: PROFILE_BULK_UNATTRIBUTED blocks negatives' (@($r.Rep.integrity.negative_block_reasons) -ccontains 'PROFILE_BULK_UNATTRIBUTED') (@($r.Rep.integrity.negative_block_reasons) -join ',')

# G2-14: launcher root limit (P1 after G3). Effective roots = max(recorded launcher_roots_found, highest root number of
# any launcher copy); roots 1..99 are evaluated (positives in root 17+ kept); above 16 / 99, or a count that contradicts
# the copies, the launcher logs are never complete. A-D are the cases of the impact report.
function New-G2Roots {
    param([string]$Name, [int[]]$Debug = @(), $Found, [switch]$NoFound, [switch]$LimitIssue, [int[]]$AttackDebug = @(), [int[]]$TinyAttack = @(), [string[]]$ExtraDebugRel = @())
    $C = New-FixStandard (New-Work $Name)
    $keep = @($C.Manifest | Where-Object { $_.category -notlike 'launcher_*' }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
    foreach ($n in $Debug) {
        $t = $(if ($AttackDebug -contains $n) { Get-LlFixDebugAttack } else { Get-LlFixDebugBenign })
        [void](Add-FixEvidence $C 'launcher_debug' ('launchers\launcher_' + $n + '\intl_service\debug.log') ('D:\L' + $n + '\Launcher\intl_service\debug.log') $t)
    }
    foreach ($n in $TinyAttack) { [void](Add-FixEvidence $C 'launcher_tinyget' ('launchers\launcher_' + $n + '\log\tinyget\tinyget.20261101-120000-001.log') ('D:\L' + $n + '\Launcher\log\tinyget\tinyget.20261101-120000-001.log') (Get-LlFixTinyAttack)) }
    foreach ($rel in $ExtraDebugRel) { [void](Add-FixEvidence $C 'launcher_debug' $rel ('D:\X\' + $rel) (Get-LlFixDebugAttack)) }
    if ($NoFound) { $C.SummaryRemove = @('launcher_roots_found') } else { $C.LauncherRoots = [int]$Found }
    if ($LimitIssue) { Add-FixIssue $C 'launcher_roots_limit' 'launcher_logs' 'Too many launcher roots' }
    [void](Complete-FixCase $C); return $C
}
function Get-G2R {
    param($R, [string]$Code = 'K2F_CHAN_REGISTERED')
    $k = Get-InF $R.In $Code
    $ids = @($k | ForEach-Object { [string]$_.source_id } | Sort-Object -Unique)
    return @{ PL = (Get-PL $R.In); N = $k.Count; Ids = $ids; Det = @($k | Where-Object { $_.finding_status -ceq 'detected' } | ForEach-Object { [string]$_.source_id } | Sort-Object -Unique)
        Cnd = @($k | Where-Object { ($_.finding_status -ceq 'not_detected') -and ($_.coverage_status -ceq 'complete') }).Count; Block = @($R.Rep.integrity.negative_block_reasons); Notes = @($R.Rep.notes); Level = $R.Out.exfiltration_level }
}
function Format-G2R { param($G) return ('pl=' + $G.PL + ' n=' + $G.N + ' det=' + ($G.Det -join ',') + ' cnd=' + $G.Cnd + ' lvl=' + $G.Level + ' block=' + ($G.Block -join ',')) }
$r1to16 = 1..16; $r1to17 = 1..17

# A: collector output with 17 roots (16 copies + launcher_roots_limit).
$C = New-G2Roots 'G2-14a' -Debug $r1to16 -Found 17 -LimitIssue; $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14a')
Check 'G2-14a' 'A: recorded 17, 16 copies, launcher_roots_limit: primary_log partial/limit_reached, 17 root findings (SRC_17 indeterminate, not omitted), no complete negative, no inconsistency block' (($g.PL -ceq 'partial/limit_reached') -and ($g.N -eq 17) -and ($g.Ids[-1] -ceq 'SRC_17') -and ($g.Cnd -eq 0) -and ($g.Block -cnotcontains 'LAUNCHER_ROOT_COUNT_INCONSISTENT')) (Format-G2R $g)
# B: count not recorded, 16 copies, launcher_roots_limit.
$C = New-G2Roots 'G2-14b' -Debug $r1to16 -NoFound -LimitIssue; $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14b')
Check 'G2-14b' 'B: count not recorded, 16 copies, launcher_roots_limit: primary_log partial/limit_reached, no complete negative' (($g.PL -ceq 'partial/limit_reached') -and ($g.Cnd -eq 0)) (Format-G2R $g)
# C: recorded 17, 17 copies, no limit issue, attack in root 17 -> SRC_17 positive kept, never complete.
$C = New-G2Roots 'G2-14c' -Debug $r1to17 -Found 17 -AttackDebug @(17); $r = Invoke-C0 $C.Root -Id 'G2-14c'; $g = Get-G2R $r
Check 'G2-14c' 'C: recorded 17 = 17 copies, no limit issue, attack in root 17: SRC_17 K2F_CHAN_REGISTERED detected E4, Assess X1, primary_log partial/limit_reached (over the collector limit), no complete negative' ((($g.Det -join ',') -ceq 'SRC_17') -and ((Get-P2Src $r.In 'K2F_CHAN_REGISTERED' 'SRC_17') -ceq 'detected/partial/limit_reached') -and ($g.Level -ceq 'X1') -and ($g.PL -ceq 'partial/limit_reached') -and ($g.Cnd -eq 0) -and ($g.Notes -ccontains 'LAUNCHER_ROOTS_OVER_COLLECTOR_LIMIT') -and ($g.N -eq 17)) (Format-G2R $g)
$C = New-G2Roots 'G2-14c2' -Debug $r1to17 -Found 17; $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14c2')
Check 'G2-14c2' '17 roots, all benign, counts consistent, no limit issue: 17 root findings, primary_log partial/limit_reached, no complete negative' (($g.N -eq 17) -and ($g.PL -ceq 'partial/limit_reached') -and ($g.Cnd -eq 0)) (Format-G2R $g)
# D: recorded 1, copies of roots 1 and 2, attack in root 2 -> SRC_02 kept, inconsistency blocks negatives.
$C = New-G2Roots 'G2-14d' -Debug @(1, 2) -Found 1 -AttackDebug @(2); $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14d')
Check 'G2-14d' 'D: recorded 1 but copies of roots 1-2, attack in root 2: SRC_02 detected, Assess X1, primary_log partial/collection_unavailable, LAUNCHER_ROOT_COUNT_INCONSISTENT blocks negatives' ((($g.Det -join ',') -ceq 'SRC_02') -and ($g.Level -ceq 'X1') -and ($g.PL -ceq 'partial/collection_unavailable') -and ($g.Block -ccontains 'LAUNCHER_ROOT_COUNT_INCONSISTENT') -and ($g.Cnd -eq 0)) (Format-G2R $g)
# Boundaries 15 / 16 with consistent counts: unchanged complete result.
foreach ($nb in @(15, 16)) {
    $C = New-G2Roots ('G2-14e' + $nb) -Debug (1..$nb) -Found $nb; $g = Get-G2R (Invoke-C0 $C.Root -Id ('G2-14e' + $nb))
    Check ('G2-14e' + $nb) ([string]$nb + ' roots, counts consistent, all benign: primary_log complete/none, ' + $nb + ' complete negatives (no change for normal cases), no limit / inconsistency note') (($g.PL -ceq 'complete/none') -and ($g.N -eq $nb) -and ($g.Cnd -eq $nb) -and ($g.Notes -cnotcontains 'LAUNCHER_ROOTS_OVER_COLLECTOR_LIMIT') -and ($g.Notes -cnotcontains 'LAUNCHER_ROOT_COUNT_INCONSISTENT') -and ($g.Block.Count -eq 0)) (Format-G2R $g)
}
# Recorded count larger than the copies / root number gap.
$C = New-G2Roots 'G2-14f' -Debug @(1, 2) -Found 3; $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14f')
Check 'G2-14f' 'recorded 3, copies of roots 1-2 only (no missing issue): primary_log not complete, no complete negative' (($g.PL -cne 'complete/none') -and ($g.Cnd -eq 0) -and ($g.N -eq 3)) (Format-G2R $g)
$C = New-G2Roots 'G2-14g' -Debug @(1, 3) -Found 3; $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14g')
Check 'G2-14g' 'root number gap (copies of roots 1 and 3 of 3, no missing issue): primary_log partial, note LAUNCHER_ROOT_NUMBER_GAP, no complete negative' (($g.PL -clike 'partial/*') -and ($g.Notes -ccontains 'LAUNCHER_ROOT_NUMBER_GAP') -and ($g.Cnd -eq 0)) (Format-G2R $g)
# Root 99 (layout maximum) and counts above 99.
$C = New-G2Roots 'G2-14h' -Debug @(99) -Found 99 -AttackDebug @(99); $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14h')
Check 'G2-14h' 'root 99 (layout maximum) with an attack log: SRC_99 detected, 99 root findings, primary_log not complete' ((($g.Det -join ',') -ceq 'SRC_99') -and ($g.N -eq 99) -and ($g.PL -cne 'complete/none') -and ($g.Cnd -eq 0)) (Format-G2R $g)
$C = New-G2Roots 'G2-14i' -Debug $r1to16 -Found 150 -ExtraDebugRel @('launchers\launcher_100\intl_service\debug.log'); $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14i')
Check 'G2-14i' 'recorded 150 + a copy under launcher_100 (outside the layout): evaluation stops at SRC_99, launcher_100 never analysed (failed copy, no positive from it), primary_log partial, note LAUNCHER_ROOTS_OVER_PARSER_LIMIT' (($g.N -eq 99) -and ($g.Ids[-1] -ceq 'SRC_99') -and ($g.Det.Count -eq 0) -and ($g.PL -clike 'partial/*') -and ($g.Notes -ccontains 'LAUNCHER_ROOTS_OVER_PARSER_LIMIT') -and ($g.Cnd -eq 0)) (Format-G2R $g)
# tinyget positive in root 17.
$C = New-G2Roots 'G2-14j' -Debug $r1to17 -Found 17 -TinyAttack @(17); $r = Invoke-C0 $C.Root -Id 'G2-14j'; $g = Get-G2R $r 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS'
Check 'G2-14j' 'tinyget bundle success in root 17: TINYGET_BUNDLE_DOWNLOAD_SUCCESS detected for SRC_17 (E3/probable), no complete negative' ((($g.Det -join ',') -ceq 'SRC_17') -and ((Get-P2 $r.In 'TINYGET_BUNDLE_DOWNLOAD_SUCCESS') -clike '*detected/E3/probable/*') -and ($g.Cnd -eq 0)) (Format-G2R $g)
# Recorded 0 roots but a copy exists (before: whole launcher evaluation skipped).
$C = New-G2Roots 'G2-14k' -Debug @(1) -Found 0 -AttackDebug @(1); $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14k')
Check 'G2-14k' 'recorded 0 roots but a root-1 copy with an attack log exists: SRC_01 detected (not skipped), inconsistency blocks negatives, primary_log not complete' ((($g.Det -join ',') -ceq 'SRC_01') -and ($g.Block -ccontains 'LAUNCHER_ROOT_COUNT_INCONSISTENT') -and ($g.PL -cne 'complete/none')) (Format-G2R $g)
# Leading-zero root folder (never written by the collector).
$C = New-G2Roots 'G2-14l' -Debug @(1) -Found 1 -ExtraDebugRel @('launchers\launcher_05\intl_service\debug.log'); $g = Get-G2R (Invoke-C0 $C.Root -Id 'G2-14l')
Check 'G2-14l' 'root folder launcher_05 (leading zero): note LAUNCHER_ROOT_NUMBER_INVALID, LAUNCHER_ROOT_COUNT_INCONSISTENT blocks negatives, primary_log not complete' (($g.Notes -ccontains 'LAUNCHER_ROOT_NUMBER_INVALID') -and ($g.Block -ccontains 'LAUNCHER_ROOT_COUNT_INCONSISTENT') -and ($g.PL -cne 'complete/none') -and ($g.Cnd -eq 0)) (Format-G2R $g)

# ================================================================== G4A: B4 Code Cache / B6 LevelDB wired in shadow mode (G4-A1)
# The analysers run on every RESOLVED Code Cache entry / LevelDB *.log|*.ldb|*.sst copy; their results go to the parser
# report (chromium_analysis) only. The Assess input (findings, coverage, core_sources), the check plan states, the
# Analysis states, the grades and the X level must not change. Fixtures: CodeCacheFixture.ps1 / LevelDbFixture.ps1.
function Add-G4Bytes {
    <# Add-FixEvidence for binary content: evidence file + manifest entry in the Store-File form. #>
    param($C, [string]$Category, [string]$Rel, [byte[]]$Bytes)
    $relW = $Rel.Replace('/', '\')
    Write-FixBytes ([IO.Path]::Combine($C.Root, 'evidence_files', $relW)) $Bytes
    $sha = Get-FixSha $Bytes
    [void]$C.Manifest.Add([ordered]@{
            type = 'file'; category = $Category; source = ('D:\Games\G4\' + $relW)
            copy = ($C.OriginalRoot + '\' + $C.CaseName + '\evidence_files\' + $relW); copy_relative = $relW
            bytes = $Bytes.Length; source_size_at_start = $Bytes.Length
            source_created_utc = '2026-10-20T01:02:03.0000000Z'; source_modified_utc = '2026-10-25T04:05:06.1234567Z'
            acquisition_stream_sha256 = $sha; copy_sha256 = $sha; source_rehash_sha256 = $sha; source_changed_or_unstable = $false; rehash_available = $true
        })
}
function New-G4Case {
    <# Standard case + extra Code Cache / LevelDB copies of the current profile, default variant (name -> bytes). #>
    param([string]$Id, [hashtable]$Cc = @{}, [hashtable]$Ldb = @{})
    $C = New-FixStandard (New-Work $Id)
    $rel = 'profiles\current\nikke_launcher\tbs_cache\'
    foreach ($n in @($Cc.Keys | Sort-Object)) { Add-G4Bytes $C 'current_nikke_launcher_Code_Cache_js' ($rel + 'Code Cache\js\' + $n) $Cc[$n] }
    foreach ($n in @($Ldb.Keys | Sort-Object)) { Add-G4Bytes $C 'current_nikke_launcher_Local_Storage_leveldb' ($rel + 'Local Storage\leveldb\' + $n) $Ldb[$n] }
    [void](Complete-FixCase $C)
    return $C
}
function Get-G4Row { param($Rep, [string]$Store) return @($Rep.chromium_analysis[$Store] | Where-Object { $_.variant -ceq 'nikke_launcher' })[0] }
function Get-G4Item { param($M, [string]$Store, [string]$Status) return , @($M.ChromiumStores[$Store] | Where-Object { $_.Status -ceq $Status }) }
function Get-G4Json { param($Obj) return (ConvertTo-Json -InputObject $Obj -Depth 20 -Compress) }
function Test-G4NoBytes {
    <# true when no byte[] (raw content) is reachable from the object #>
    param($O, [int]$D = 0)
    if ($null -eq $O) { return $true }
    if ($O -is [byte[]]) { return $false }
    if ($D -gt 12) { return $true }
    if ($O -is [System.Collections.IDictionary]) { foreach ($k in @($O.Keys)) { if (-not (Test-G4NoBytes $O[$k] ($D + 1))) { return $false } }; return $true }
    if (($O -is [System.Collections.IEnumerable]) -and -not ($O -is [string])) { foreach ($x in $O) { if (-not (Test-G4NoBytes $x ($D + 1))) { return $false } } }
    return $true
}
$g4Harmless = $script:FixUtf8.GetBytes('FIXTURE CONTENT (harmless, synthetic)')
$g4CcE3 = New-CcFixEntry 'aegis'                                   # valid v5 entry, A03 Loader key: B4 E3 candidate
$g4CcTrunc = [byte[]]((New-CcFixEntry 'images')[0..29])            # known name, cut inside the key
$g4LdbLog = (New-LdbFixLog -Records @(, (New-LdbFixBatch -Ops @(OpPut (New-LdbFixLsKey) (New-LdbFixValue))))).Bytes   # key valid, synthetic origin
$g4LdbTab = New-LdbFixTable -Body ([Text.Encoding]::ASCII.GetBytes('xx k2f.agent.state yy'))
$C = New-G4Case 'G4A-pos' -Cc @{ 'dd65fa4d61079e7e_0' = $g4CcE3; 'ce2fd3f1007a9fe9_0' = $g4CcTrunc } -Ldb @{ '000005.log' = $g4LdbLog; '000007.ldb' = $g4LdbTab }
$g4PosRoot = $C.Root
$g4P = Invoke-C0 $C.Root -Id 'G4A-pos'
$C = New-G4Case 'G4A-neu' -Cc @{ 'dd65fa4d61079e7e_0' = $g4Harmless; 'ce2fd3f1007a9fe9_0' = $g4Harmless } -Ldb @{ '000005.log' = $g4Harmless; '000007.ldb' = $g4Harmless }
$g4N = Invoke-C0 $C.Root -Id 'G4A-neu'

$cc = $g4P.M.ChromiumStores.CodeCache; $ld = $g4P.M.ChromiumStores.LevelDb
$sch = @(@($cc | Where-Object { $null -ne $_.Result } | ForEach-Object { $_.Result.Schema }) + @($ld | Where-Object { $null -ne $_.Result } | ForEach-Object { $_.Result.Schema }) | Sort-Object -Unique) -join ','
Check 'G4A-01' 'B4 / B6 are called by the parser: 3 Code Cache entry files analysed (index skipped unread), 3 LevelDB files analysed (CURRENT / MANIFEST skipped unread)' (($cc.Count -eq 4) -and ((Get-G4Item $g4P.M 'CodeCache' 'analysed').Count -eq 3) -and ((Get-G4Item $g4P.M 'CodeCache' 'not_target_name').Count -eq 1) -and ($ld.Count -eq 5) -and ((Get-G4Item $g4P.M 'LevelDb' 'analysed').Count -eq 3) -and ((Get-G4Item $g4P.M 'LevelDb' 'not_target_name').Count -eq 2) -and ($sch -ceq 'nikke-b4-codecache-analysis/0.1,nikke-b6-leveldb-analysis/0.1')) ('cc=' + $cc.Count + ' ldb=' + $ld.Count + ' ' + $sch)
$ca = $g4P.Rep.chromium_analysis; $rc = Get-G4Row $g4P.Rep 'code_cache'; $rl = Get-G4Row $g4P.Rep 'leveldb'
Check 'G4A-02' 'parser report chromium_analysis: shadow mode, E3 held, fixed codes / counters (Code Cache: known_name 2, key_verified_candidates 1, truncated 1; LevelDB: raw_string_files 2, origin_unverified 1, e3_candidate 0)' (($ca.mode -ceq 'shadow_not_used_in_assess_input') -and ($ca.e3_integration -ceq 'held_real_format_unverified') -and ($ca.code_cache_expected_keys -ceq 'ok') -and ($rc.files -eq 4) -and ($rc.known_name -eq 2) -and ($rc.key_verified_candidates -eq 1) -and ($rc.file_status.truncated -eq 1) -and ($rc.file_status.analysed -eq 1) -and ($rl.raw_string_files -eq 2) -and ($rl.key_valid_origin_unverified_files -eq 1) -and ($rl.key_valid_e3_candidate_files -eq 0) -and ($rl.file_kind.ldb -eq 1)) ((Get-G4Json $rc) + ' ' + (Get-G4Json $rl))
Check 'G4A-03' 'Assess input 0.2 is byte-identical whether the same copies hold B4 / B6 positive content or harmless text (content is not used in G4-A1)' ((Get-G4Json $g4P.In) -ceq (Get-G4Json $g4N.In)) ''
Check 'G4A-04' 'Assess output (X level, propositions, gaps) identical for positive vs harmless content; no X3' (((Get-G4Json $g4P.Out) -ceq (Get-G4Json $g4N.Out)) -and ($g4P.Out.exfiltration_level -cne 'X3')) ($g4P.Out.exfiltration_level + ' / ' + $g4N.Out.exfiltration_level)
$kn = @($g4P.In.findings | Where-Object { ($_.finding_code -ceq 'CODE_CACHE_KNOWN_NAME') -and ($_.finding_status -ceq 'detected') })
Check 'G4A-05' 'known Code Cache names stay detected E2 although one copy is truncated (B4 truncated / format results never remove the name finding)' (($kn.Count -eq 2) -and (@($kn | Where-Object { $_.evidence_grade -cne 'E2' }).Count -eq 0)) ('detected=' + $kn.Count)
$e3f = @($g4P.In.findings | Where-Object { ($_.evidence_grade -ceq 'E3') -and (@('code_cache', 'leveldb') -ccontains $_.source_kind) })
$held = @($g4P.In.findings | Where-Object { @('CODE_CACHE_KEY_VERIFIED', 'K2F_AGENT_STATE_KEY_VALID') -ccontains $_.finding_code })
$raw = @($g4P.In.findings | Where-Object { $_.finding_code -ceq 'K2F_AGENT_STATE_RAW_STRING' })
$st = @(Get-NikkeB0CheckPlan | Where-Object { @('CODE_CACHE_KEY_VERIFIED', 'K2F_AGENT_STATE_KEY_VALID') -ccontains $_.Code } | ForEach-Object { $_.State } | Sort-Object -Unique) -join ','
Check 'G4A-06' 'E3 candidates are not promoted: no E3 Code Cache / LevelDB finding, KEY_VERIFIED / KEY_VALID stay indeterminate (awaiting_real_data), no RAW_STRING finding (G4-A2 not done)' (($e3f.Count -eq 0) -and ($held.Count -gt 0) -and (@($held | Where-Object { $_.finding_status -cne 'indeterminate' }).Count -eq 0) -and ($raw.Count -eq 0) -and ($st -ceq 'awaiting_real_data')) ('e3=' + $e3f.Count + ' raw=' + $raw.Count + ' state=' + $st)
$tab = @($ld | Where-Object { $_.FileKind -ceq 'ldb' })[0]
Check 'G4A-07' '.ldb raw search only: raw_only, hint partial/compressed_unparsed (never complete); local_storage / code_cache core_sources unchanged' (($tab.Result.Status -ceq 'raw_only') -and ($tab.Result.CoverageHint.Status -ceq 'partial') -and ($tab.Result.CoverageHint.Reason -ceq 'compressed_unparsed') -and ((Get-Core $g4P.In 'local_storage') -ceq (Get-Core $g4N.In 'local_storage')) -and ((Get-Core $g4P.In 'code_cache') -ceq (Get-Core $g4N.In 'code_cache')) -and ($rl.analysis_hint.coverage_status -cne 'complete')) ((Get-Core $g4P.In 'local_storage') + ' hint=' + $rl.analysis_hint.coverage_status + '/' + $rl.analysis_hint.coverage_reason)
$lg = @($ld | Where-Object { ($null -ne $_.Result) -and ($_.Result.Candidate.KeyValid -cne 'none') })
Check 'G4A-08' 'LevelDB origins are not configured (Y-03): a structurally valid key stays origin_unverified / E2, never an E3 candidate' (($lg.Count -eq 1) -and ($lg[0].Result.Candidate.KeyValid -ceq 'origin_unverified') -and ($lg[0].Result.Candidate.KeyValidMaxGrade -ceq 'E2')) ('kv=' + (@($lg | ForEach-Object { $_.Result.Candidate.KeyValid }) -join ','))
$g4L = Invoke-C0 $g4PosRoot -Limits @{ MaxChromiumFileBytes = [long]40 } -Id 'G4A-09a'
$rlim = Get-G4Row $g4L.Rep 'code_cache'
Check 'G4A-09a' 'per-copy limit: larger copies are limit_file (not read), hint partial/limit_reached; known names still detected; Assess input unchanged' (($rlim.read_status.limit_file -gt 0) -and ($rlim.analysis_hint.coverage_status -ceq 'partial') -and ($rlim.analysis_hint.coverage_reason -ceq 'limit_reached') -and ((Get-G4Json $g4L.In) -ceq (Get-G4Json $g4P.In))) (Get-G4Json $rlim.read_status)
$g4T = Invoke-C0 $g4PosRoot -Limits @{ MaxChromiumTotalBytes = [long]300 } -Id 'G4A-09b'
$tl = @($g4T.M.ChromiumStores.CodeCache) + @($g4T.M.ChromiumStores.LevelDb)
Check 'G4A-09b' 'total budget over all Code Cache / LevelDB copies: later copies are limit_total, total_limit_reached; bytes read stay within the budget; Assess input unchanged' ((@($tl | Where-Object { $_.Status -ceq 'limit_total' }).Count -gt 0) -and $g4T.Rep.chromium_analysis.total_limit_reached -and ($g4T.M.ChromiumStores.BytesRead -le 300) -and ((Get-G4Json $g4T.In) -ceq (Get-G4Json $g4P.In))) ('read=' + $g4T.M.ChromiumStores.BytesRead)
$bad = New-Object byte[] 100; for ($i = 0; $i -lt 100; $i++) { $bad[$i] = 0xFF }
$C = New-G4Case 'G4A-10' -Cc @{ '0123456789abcdef_0' = (New-Object byte[] 0); 'fedcba9876543210_0' = $bad; 'dd65fa4d61079e7e_0' = [byte[]]$g4CcE3[0..60] } -Ldb @{ '000011.log' = $bad; '000013.sst' = (New-Object byte[] 0); '000015.ldb' = $bad }
$g4M = Invoke-C0 $C.Root -Id 'G4A-10'
$all = @($g4M.M.ChromiumStores.CodeCache) + @($g4M.M.ChromiumStores.LevelDb)
$r10c = Get-G4Row $g4M.Rep 'code_cache'; $r10l = Get-G4Row $g4M.Rep 'leveldb'
Check 'G4A-10' 'empty / random / cut copies: analysed without exception (no parser_error), never complete as a whole, known name still detected' ((@($all | Where-Object { $_.Status -ceq 'parser_error' }).Count -eq 0) -and ($r10c.analysis_hint.coverage_status -cne 'complete') -and ($r10l.analysis_hint.coverage_status -cne 'complete') -and (@($g4M.In.findings | Where-Object { ($_.finding_code -ceq 'CODE_CACHE_KNOWN_NAME') -and ($_.finding_status -ceq 'detected') }).Count -eq 1)) ((Get-G4Json $r10c.file_status) + ' ' + (Get-G4Json $r10l.file_status))
$js = (Get-G4Json $g4P.Rep) + (Get-G4Json $g4P.In) + (Get-G4Json $g4M.Rep)
$leak = @(@('insightjs', 'playerinfinite', 'launcher.example', 'k2f.agent', 'l.js?f', 'synthetic', '000005', 'dd65fa4d', 'Code Cache', 'Local Storage') | Where-Object { $js.IndexOf($_, [StringComparison]::Ordinal) -ge 0 })   # case-sensitive: fixed codes such as HSTS_INSIGHTJS_COM are allowed
Check 'G4A-11' 'no URL / origin / LevelDB key or value / file name / content in the parser report or Assess input; no byte[] kept in the case model' (($leak.Count -eq 0) -and (Test-G4NoBytes $g4P.M.ChromiumStores) -and (Test-G4NoBytes $g4M.M.ChromiumStores) -and (Test-G4NoBytes $g4P.Rep)) ($leak -join ',')

# G4A-R01: copy changed between the manifest hash check and the B4 / B6 read. Simulated by rewriting one synthetic copy
# AFTER the case model was read, then re-running the shadow reader on that model (branch test only; it does not
# reproduce a real concurrent change). The model itself (entry hashes) is not touched.
$C = New-G4Case 'G4A-R01' -Cc @{ 'dd65fa4d61079e7e_0' = $g4CcE3 } -Ldb @{ '000005.log' = $g4LdbLog }
$mR = Read-NikkeB0Case -CaseRoot $C.Root
$inR0 = Get-G4Json (ConvertTo-NikkeAssessInput -Model $mR).AssessInput
foreach ($f in @('Code Cache\js\dd65fa4d61079e7e_0', 'Local Storage\leveldb\000005.log')) {
    $p = [IO.Path]::Combine($C.Root, 'evidence_files', ('profiles\current\nikke_launcher\tbs_cache\' + $f))
    $b = [IO.File]::ReadAllBytes($p); $b[$b.Length - 1] = $b[$b.Length - 1] -bxor 0x01; Write-FixBytes $p $b
}
$mR.ChromiumStores = @{ CodeCache = (New-Object System.Collections.ArrayList); LevelDb = (New-Object System.Collections.ArrayList); ExpectedKeys = 'ok'; BytesRead = [long]0; TotalLimitReached = $false }
& (Get-Module B0Case) { param($M) Read-BChromiumStores $M } $mR
$hc = @(@($mR.ChromiumStores.CodeCache) + @($mR.ChromiumStores.LevelDb) | Where-Object { $_.Status -ceq 'hash_changed' })
$bR = ConvertTo-NikkeAssessInput -Model $mR
$rR = Get-G4Row $bR.Report 'code_cache'; $lR = Get-G4Row $bR.Report 'leveldb'
Check 'G4A-R01' 'copy changed after the manifest check (simulated): hash_changed, no B4 / B6 analysis, no Result kept, hint partial/source_changed_during_scan, Assess input unchanged' (($hc.Count -eq 2) -and (@($hc | Where-Object { $null -ne $_.Result }).Count -eq 0) -and ($rR.read_status.hash_changed -eq 1) -and ($lR.read_status.hash_changed -eq 1) -and ($rR.key_verified_candidates -eq 0) -and ($lR.raw_string_files -eq 0) -and ($rR.analysis_hint.coverage_reason -ceq 'source_changed_during_scan') -and ((Get-G4Json $bR.AssessInput) -ceq $inR0)) ('hash_changed=' + $hc.Count + ' hint=' + $rR.analysis_hint.coverage_status + '/' + $rR.analysis_hint.coverage_reason)

# G4A-R02: A03 name self-check fails (fail closed). Run in a separate child process of the same PowerShell, so the
# changed module constant can never leak into this session; nothing has to be restored.
$r02 = [IO.Path]::Combine((New-Work 'G4A-R02'), 'r02.ps1')
$r02Text = @'
param([string]$SrcDir, [string]$CaseRoot)
Set-StrictMode -Version 2.0; $ErrorActionPreference = 'Stop'
Import-Module (Join-Path $SrcDir 'B0Case.psm1') -Force; Import-Module (Join-Path $SrcDir 'B0ToAssess.psm1') -Force
$okIn = (ConvertTo-NikkeAssessInput -Model (Read-NikkeB0Case -CaseRoot $CaseRoot)).AssessInput
& (Get-Module B0Case) { $script:CcA03Names = @('0000000000000000_0', 'ce2fd3f1007a9fe9_0', '1416c638b3830103_0', 'fd520c7c0f65c2d7_0') }
$m = Read-NikkeB0Case -CaseRoot $CaseRoot
$b = ConvertTo-NikkeAssessInput -Model $m
$cc = @($m.ChromiumStores.CodeCache)
$row = @($b.Report.chromium_analysis.code_cache | Where-Object { $_.variant -ceq 'nikke_launcher' })[0]
$sha = [Security.Cryptography.SHA256]::Create()
$h = { param($o) ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $o -Depth 20 -Compress))))).Replace('-', '') }
'R02 keys=' + $b.Report.chromium_analysis.code_cache_expected_keys + ' invalid=' + @($cc | Where-Object { $_.Status -ceq 'expected_keys_invalid' }).Count + ' analysed=' + @($cc | Where-Object { $_.Status -ceq 'analysed' }).Count + ' results=' + @($cc | Where-Object { $null -ne $_.Result }).Count + ' known=' + $row.known_name + ' kv=' + $row.key_verified_candidates + ' ldb_analysed=' + @($m.ChromiumStores.LevelDb | Where-Object { $_.Status -ceq 'analysed' }).Count + ' same_input=' + ((& $h $b.AssessInput) -ceq (& $h $okIn))
'@
Write-FixText $r02 $r02Text
$hostExe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$r02Out = (& $hostExe -NoProfile -ExecutionPolicy RemoteSigned -File $r02 -SrcDir $SrcDir -CaseRoot $g4PosRoot 2>&1 | Out-String)
$r02Line = @($r02Out -split "`r?`n" | Where-Object { $_ -like 'R02 *' })
$r02Exp = 'R02 keys=invalid invalid=3 analysed=0 results=0 known=0 kv=0 ldb_analysed=3 same_input=True'
Check 'G4A-R02' 'A03 name self-check fails (separate process): every Code Cache entry file expected_keys_invalid, none analysed, no Result, no known-name / key-verified candidate from invalid keys; LevelDB still analysed; Assess input unchanged' (($r02Line.Count -eq 1) -and ($r02Line[0].Trim() -ceq $r02Exp)) ($r02Out.Trim())

# G4A-R03: parser version (0.1.4-g4a1 for G4-A1, 0.1.5-r1a after R1-a, 0.1.6-k2fs1 after K2F-S1, 0.1.7-p3s1 after P3-S1, 0.1.8-p3s2a after P3-S2-a, now 0.1.10-q1 after G-S2-ON); schema unchanged.
Check 'G4A-R03' 'parser report: parser_version 0.1.10-q1 (G-S2-ON; P3-S2-a 0.1.8-p3s2a, P3-S1 0.1.7-p3s1, K2F-S1 0.1.6-k2fs1, R1-a 0.1.5-r1a, G4-A1 0.1.4-g4a1), schema_version nikke-dfir-b0-parser-report/0.1 (unchanged)' (($g4P.Rep.parser_version -ceq '0.1.10-q1') -and ($g4P.Rep.schema_version -ceq 'nikke-dfir-b0-parser-report/0.1')) ($g4P.Rep.parser_version + ' ' + $g4P.Rep.schema_version)

# ================================================================== R1A: variant observation in the parser report (R1-a, diagnostic only)
# variant_observation describes what the collected case shows per alias x variant. It never feeds the Assess input,
# coverage or core_sources; not_observed_in_collected_scope never means 'not installed' (now or before).
function Complete-R1A { param($C) [void](Complete-FixCase $C); return $C.Root }
function Get-VO { param($Rep, [string]$Variant) return @($Rep.variant_observation.rows | Where-Object { $_.variant -ceq $Variant })[0] }
function Format-VO { param($R) return ('{0} pres={1} q={2} basis={3}' -f $R.observed_state, $R.presence_evidence, $R.collection_quality, ($R.state_basis -join ',')) }
function Remove-VariantCopies {
    <# deletes the copies (files) of the given categories before Complete-FixCase: the manifest entries stay, the copies fail #>
    param($C, [string[]]$Categories)
    foreach ($e in @($C.Manifest | Where-Object { $Categories -ccontains $_.category })) {
        $p = [IO.Path]::Combine($C.Root, 'evidence_files', $e.copy_relative); if ([IO.File]::Exists($p)) { [IO.File]::Delete($p) }
    }
}
$vS = Invoke-C0 (Complete-R1A (New-FixStandard (New-Work 'R1A-std'))) -Id 'R1A-std'
$a = Get-VO $vS.Rep 'nikke_launcher'; $g = Get-VO $vS.Rep 'nikke_launcher_google'
Check 'R1A-01' 'A presence_observed: default variant with RESOLVED copies, every check evaluated -> presence resolved_copy, quality complete' (($a.observed_state -ceq 'presence_observed') -and ($a.presence_evidence -ceq 'resolved_copy') -and ($a.collection_quality -ceq 'complete') -and $a.phase_explicitly_completed) (Format-VO $a)
Check 'R1A-02' 'B not_observed_in_collected_scope: three sources missing, no entry, no issue, phase explicitly completed, NegativeAllowed; absence_scope at_collection_time_only, past_presence_excluded false' (($g.observed_state -ceq 'not_observed_in_collected_scope') -and ($g.presence_evidence -ceq 'none_observed') -and ($g.collection_quality -ceq 'complete') -and ($g.absence_scope -ceq 'at_collection_time_only') -and ($g.past_presence_excluded -eq $false) -and $vS.Rep.variant_observation.case_negative_allowed) (Format-VO $g)

$C = New-FixStandard (New-Work 'R1A-03'); $C.PrivateText['collector_runtime.json'] = $null; $vC = Invoke-C0 (Complete-R1A $C) -Id 'R1A-03' -ExpectRejections @('CASE_INTEGRITY_INCONSISTENT')   # runtime record not written; spec 6.2: 'not aborted' + no readable runtime is contradictory
$a3 = Get-VO $vC.Rep 'nikke_launcher'; $g3 = Get-VO $vC.Rep 'nikke_launcher_google'
Check 'R1A-03' 'C undetermined: no runtime record (Test-PhaseOk falls back to true here, R1-a does not) -> quality unknown; RESOLVED copies keep presence resolved_copy; three missing sources stay none_observed but are not B' (($a3.observed_state -ceq 'undetermined') -and ($a3.presence_evidence -ceq 'resolved_copy') -and ($a3.collection_quality -ceq 'unknown') -and ($g3.observed_state -ceq 'undetermined') -and ($g3.collection_quality -ceq 'unknown') -and ($g3.state_basis -ccontains 'RUNTIME_RECORD_UNAVAILABLE') -and (-not $g3.phase_explicitly_completed)) ((Format-VO $a3) + ' | ' + (Format-VO $g3))

$C = New-FixStandard (New-Work 'R1A-04'); Add-FixIssue $C 'directory_unreadable' 'current_nikke_launcher_google_Local_Storage_leveldb'; $vD = Invoke-C0 (Complete-R1A $C) -Id 'R1A-04'
$g4 = Get-VO $vD.Rep 'nikke_launcher_google'; $h4 = Get-VO $vD.Rep 'nikke_launcher_hmt'
Check 'R1A-04' 'D collection_incomplete: an issue of the variant category is a known fault (quality incomplete, ISSUE_RECORDED); the other absent variant is still B' (($g4.observed_state -ceq 'collection_incomplete') -and ($g4.collection_quality -ceq 'incomplete') -and ($g4.state_basis -ccontains 'ISSUE_RECORDED') -and ($h4.observed_state -ceq 'not_observed_in_collected_scope')) ((Format-VO $g4) + ' | ' + (Format-VO $h4))

$C = New-FixStandard (New-Work 'R1A-05'); Remove-VariantCopies $C @('current_nikke_launcher_hsts', 'current_nikke_launcher_Local_Storage_leveldb', 'current_nikke_launcher_Code_Cache_js')
$vE = Invoke-C0 (Complete-R1A $C) -Id 'R1A-05'
$a5 = Get-VO $vE.Rep 'nikke_launcher'
Check 'R1A-05' 'E collected_unusable: entries of the variant HSTS / LevelDB / Code Cache but no RESOLVED copy -> collected_unusable AND quality incomplete (COPY_FAILED) kept separately; the RESOLVED HTTP cache copies of the same variant are not counted' (($a5.observed_state -ceq 'collected_unusable') -and ($a5.collection_quality -ceq 'incomplete') -and ($a5.presence_evidence -ceq 'collector_record_only') -and ($a5.analysability.resolved_copies -eq 0) -and ($a5.analysability.failed_copies -gt 0) -and ($a5.state_basis -ccontains 'COPY_FAILED') -and ($a5.state_basis -ccontains 'ENTRIES_WITHOUT_RESOLVED_COPY')) (Format-VO $a5)

$C = New-FixStandard (New-Work 'R1A-06'); $C.Aborted = $true; Add-FixIssue $C 'collection_interrupted' 'collector'; $C.Phases['profile_priority'] = 'not_completed'; $v6 = Invoke-C0 (Complete-R1A $C) -Id 'R1A-06'
$g6 = Get-VO $v6.Rep 'nikke_launcher_google'
$C = New-FixStandard (New-Work 'R1A-06b'); $C.PrivateText['collector_runtime.json'] = '{ not json'; $v6b = Invoke-C0 (Complete-R1A $C) -Id 'R1A-06b' -ExpectRejections @('CASE_INTEGRITY_INCONSISTENT')
$g6b = Get-VO $v6b.Rep 'nikke_launcher_google'
Check 'R1A-06' 'B candidate without an explicit completion: interrupted collection with phase not_completed -> incomplete (PHASE_NOT_COMPLETED, COLLECTION_ABORTED); unreadable runtime record -> unknown (RUNTIME_RECORD_UNAVAILABLE); never B' (($g6.observed_state -ceq 'collection_incomplete') -and ($g6.state_basis -ccontains 'PHASE_NOT_COMPLETED') -and ($g6.state_basis -ccontains 'COLLECTION_ABORTED') -and ($g6b.observed_state -ceq 'undetermined') -and ($g6b.collection_quality -ceq 'unknown') -and ($g6b.state_basis -ccontains 'RUNTIME_RECORD_UNAVAILABLE')) ((Format-VO $g6) + ' | ' + (Format-VO $g6b))

$C = New-FixStandard (New-Work 'R1A-07'); Add-FixIssue $C 'copy_failed' 'not_a_known_scope'; $v7 = Invoke-C0 (Complete-R1A $C) -Id 'R1A-07'
$g7 = Get-VO $v7.Rep 'nikke_launcher_google'
Check 'R1A-07' 'NegativeAllowed = false (unexpected issue scope blocks negatives): no B although quality is complete -> undetermined with CASE_NEGATIVE_NOT_ALLOWED' ((-not $v7.Rep.variant_observation.case_negative_allowed) -and ($g7.observed_state -ceq 'undetermined') -and ($g7.collection_quality -ceq 'complete') -and ($g7.state_basis -ccontains 'CASE_NEGATIVE_NOT_ALLOWED') -and (@($v7.Rep.variant_observation.rows | Where-Object { $_.observed_state -ceq 'not_observed_in_collected_scope' }).Count -eq 0)) (Format-VO $g7)

$C = New-FixStandard (New-Work 'R1A-08'); Remove-VariantCopies $C @('current_nikke_launcher_hsts'); $v8 = Invoke-C0 (Complete-R1A $C) -Id 'R1A-08'
$a8 = Get-VO $v8.Rep 'nikke_launcher'
Check 'R1A-08' 'RESOLVED Code Cache / LevelDB with a failed HSTS copy: presence resolved_copy kept AND collection_incomplete (COPY_FAILED); HSTS flag false (the HSTS file was not missing, its copy failed)' (($a8.presence_evidence -ceq 'resolved_copy') -and ($a8.observed_state -ceq 'collection_incomplete') -and ($a8.collection_quality -ceq 'incomplete') -and ($a8.sources.hsts.failed -eq 1) -and (-not $a8.hsts_file_missing_in_present_variant)) (Format-VO $a8)

$C = New-FixStandard (New-Work 'R1A-09'); Remove-VariantCopies $C @('current_nikke_launcher_hsts')
$keep = @($C.Manifest | Where-Object { $_.category -cne 'current_nikke_launcher_hsts' }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
$C.Coverage['current_nikke_launcher_hsts'] = 'missing'
$v9 = Invoke-C0 (Complete-R1A $C) -Id 'R1A-09'
$a9 = Get-VO $v9.Rep 'nikke_launcher'; $g9 = Get-VO $v9.Rep 'nikke_launcher_google'
Check 'R1A-09' 'HSTS file missing in a variant whose LevelDB / Code Cache copies are RESOLVED: flag true, still presence_observed; an absent variant (no other evidence) never sets the flag' ($a9.hsts_file_missing_in_present_variant -and ($a9.observed_state -ceq 'presence_observed') -and (-not $g9.hsts_file_missing_in_present_variant) -and (-not $a.hsts_file_missing_in_present_variant)) ((Format-VO $a9) + ' flag=' + $a9.hsts_file_missing_in_present_variant)

$tok = @('variant_observation', 'not_observed_in_collected_scope', 'presence_observed', 'collected_unusable', 'collection_quality', 'presence_evidence')
$inJ = @($vS, $vC, $vD, $vE, $v6, $v7, $v8, $v9) | ForEach-Object { ConvertTo-Json -InputObject $_.In -Depth 20 -Compress }
$hits = @($tok | Where-Object { $t = $_; @($inJ | Where-Object { $_.IndexOf($t, [StringComparison]::Ordinal) -ge 0 }).Count -gt 0 })
Check 'R1A-10' 'variant observation never reaches the Assess input (no field / state in any scenario); standard case with B: Assess input core_sources unchanged (missing variants still block as before) and no X0' (($hits.Count -eq 0) -and ((Get-Core $vS.In 'code_cache') -cne 'complete/none') -and ($vS.Out.exfiltration_level -cne 'X0')) (($hits -join ',') + ' code_cache=' + (Get-Core $vS.In 'code_cache') + ' level=' + $vS.Out.exfiltration_level)

$voJ = (@($vS, $vC, $vD, $vE, $v6, $v7, $v8, $v9) | ForEach-Object { ConvertTo-Json -InputObject $_.Rep.variant_observation -Depth 20 -Compress }) -join ''
$leak = @(@('current_nikke_launcher', '_Local_Storage_leveldb', '_Code_Cache_js', 'tbs_cache', 'TransportSecurity', 'profiles', 'S-1-5-', 'Users', 'evidence_files', 'insightjs', '000003', 'a1b2c3d4') | Where-Object { $voJ.IndexOf($_, [StringComparison]::Ordinal) -ge 0 })
$strs = New-Object 'System.Collections.Generic.List[string]'; Get-Leaves $vS.Rep.variant_observation $strs
$odd = @($strs | Where-Object { ($_ -cnotmatch '^[A-Za-z0-9_]{1,64}$') })
Check 'R1A-11' 'variant_observation holds only fixed states, counts, booleans, SID_ALIAS_nn and variant names: no category, path, SID, user, file name, content or IOC host' (($leak.Count -eq 0) -and ($odd.Count -eq 0)) (($leak + $odd) -join ',')
Check 'R1A-12' 'parser report: parser_version 0.1.10-q1 (R1-a introduced 0.1.5-r1a), schema_version nikke-dfir-b0-parser-report/0.1 (unchanged), variant_observation mode diagnostic_not_used_in_assess_input' (($vS.Rep.parser_version -ceq '0.1.10-q1') -and ($vS.Rep.schema_version -ceq 'nikke-dfir-b0-parser-report/0.1') -and ($vS.Rep.variant_observation.mode -ceq 'diagnostic_not_used_in_assess_input')) ($vS.Rep.parser_version)

# ================================================================== K2FS1: K2F residual wired in shadow mode (K2F-S1)
# B0Case runs K2F stage 1 while the raw COM rows / profile rows / manifest sources still exist; B0ToAssess runs stage 2
# with the builder's own coverage / integrity values and copies an allowlisted subset into the parser report section
# k2f_residual. Nothing feeds the Assess input; E3 stays disabled (the K2F module has no switch).
$K2FClsid = 'Software\Classes\CLSID\{E77CC89B-7401-4C04-8CED-149DB35ADD04}'
$K2FSidUnmapped = 'S-1-5-21-1111111111-2222222222-3333333333-1999'   # invented; not in profiles.json
function Get-K2FPehSource { param($C, [string]$Prefix) return ($Prefix + '\AppData\Local\Google\Chrome\User Data\PlatformExperienceHelper\' + $script:FixHex64 + '\platform_experience_helper.dll') }
function Add-K2FComRow { param($C, [string]$Hive, [string]$Key, [string]$View, [bool]$Exists, $Values = @(), [string]$Status = 'read')
    [void]$C.Com.Add([ordered]@{ hive = $Hive; key = $Key; view = $View; exists = $Exists; values = @($Values); status = $Status }) }
function Set-K2FHijack {
    <# HKCU (Registry64) InprocServer32 default -> the PEH DLL path of the collector's profile, plus the same-path DLL copy. #>
    param($C, [switch]$NoCopy, [string]$Data)
    $src = Get-K2FPehSource $C ([string]$C.Profiles[0].profile_path)
    if ([string]::IsNullOrEmpty($Data)) { $Data = $src }
    $C.Coverage['chrome_artifacts_current'] = 'attempted'
    if (-not $NoCopy) { [void](Add-FixEvidence $C 'chrome_artifacts_current' ('chrome_suspect\current\' + $script:FixHex64 + '\platform_experience_helper.dll') $src 'MZ fixture (not a PE file)') }
    $C.Com.Clear()
    Add-K2FComRow $C 'CurrentUser' $K2FClsid 'Registry64' $true
    Add-K2FComRow $C 'CurrentUser' ($K2FClsid + '\InprocServer32') 'Registry64' $true @([ordered]@{ name = ''; kind = 'String'; data = $Data }, [ordered]@{ name = 'ThreadingModel'; kind = 'String'; data = 'Both' })
    foreach ($s in @('', '\InprocServer32')) { Add-K2FComRow $C 'CurrentUser' ($K2FClsid + $s) 'Registry32' $false }
    foreach ($s in @('', '\InprocServer32')) { foreach ($v in @('Registry64', 'Registry32')) { Add-K2FComRow $C 'LocalMachine' ($K2FClsid + $s) $v $false } }
}
function Get-K2FF { param($Rep, [string]$Code, [string]$Src = 'SID_ALIAS_01') return @($Rep.k2f_residual.findings | Where-Object { ($_.finding_code -ceq $Code) -and ($_.source_id -ceq $Src) })[0] }
function Format-K2FF { param($F) if ($null -eq $F) { return 'none' }; return ('{0}/{1}/{2}/{3} e3={4}' -f $F.finding_status, $F.coverage_status, $F.coverage_reason, $F.evidence_grade, $F.e3_evaluation) }
function Test-K2FAssessUnchanged {
    <# the Assess input / output built with the K2F observation equal the ones built with it removed #>
    param($V)
    $keep = $V.M.K2FObservation
    try { $V.M.K2FObservation = $null; $b = ConvertTo-NikkeAssessInput -Model $V.M } finally { $V.M.K2FObservation = $keep }
    $o = Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger
    return (((ConvertTo-Json -InputObject $V.In -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $b.AssessInput -Depth 20 -Compress)) -and
        ((ConvertTo-Json -InputObject $V.Out -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $o -Depth 20 -Compress)) -and ($b.Report.k2f_residual.status -ceq 'observation_unavailable'))
}

$kS = Invoke-C0 (Complete-R1A (New-FixStandard (New-Work 'K2FS1-std'))) -Id 'K2FS1-std'
$kSr = $kS.Rep.k2f_residual; $kS1 = Get-K2FF $kS.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'K2FS1-01' 'standard case: k2f_residual analysed in shadow mode (e3/load/current-state not evaluated, real format unverified); HKCU COM key absent -> P3-01 not_detected complete for SID_ALIAS_01; missing PEH folder keeps persistence_install unknown (never none_observed)' (($kSr.mode -ceq 'shadow_not_used_in_assess_input') -and ($kSr.status -ceq 'analysed') -and ($kSr.e3_enabled -eq $false) -and ($kSr.load_evaluated -eq $false) -and ($kSr.current_state_evaluated -eq $false) -and ($kSr.real_format_verified -eq $false) -and ($kSr.schema_version -ceq 'nikke-dfir-k2f-residual/0.1') -and ($kS1.finding_status -ceq 'not_detected') -and ($kS1.coverage_status -ceq 'complete') -and ($kSr.propositions.persistence_install.proposition_status -ceq 'unknown') -and ($kSr.inputs.registry_phase -ceq 'completed')) ($kSr.status + ' ' + (Format-K2FF $kS1) + ' pi=' + $kSr.propositions.persistence_install.proposition_status)

$C = New-FixStandard (New-Work 'K2FS1-02'); Set-K2FHijack $C; $kH = Invoke-C0 (Complete-R1A $C) -Id 'K2FS1-02'
$kHr = $kH.Rep.k2f_residual; $kH1 = Get-K2FF $kH.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $kHg = @($kHr.evidence_groups)
Check 'K2FS1-02' 'COM (HKCU R64) -> PEH DLL with a verified same-path copy: one group GRP_01 (com_registration + peh_dll, com_dll_same_path_verified), P3-01 detected E2 with e3_evaluation candidate (E3 not emitted), persistence_install suspected E2; Assess P3-02 overlap flagged, counts not additive' (($kHr.status -ceq 'analysed') -and ($kHg.Count -eq 1) -and ($kHg[0].group_id -ceq 'GRP_01') -and ($kHg[0].correlation -ceq 'com_dll_same_path_verified') -and (@($kHg[0].members) -ccontains 'com_registration') -and (@($kHg[0].members) -ccontains 'peh_dll') -and ($kH1.finding_status -ceq 'detected') -and ($kH1.evidence_grade -ceq 'E2') -and ($kH1.e3_evaluation -ceq 'candidate') -and ($kH1.evidence_integrity -ceq 'verified') -and ($kHr.propositions.persistence_install.proposition_status -ceq 'suspected') -and ($kHr.propositions.persistence_install.e3_candidate_group_count -eq 1) -and $kHr.assess_p3_02_detected -and $kHr.overlaps_assess_p3_02 -and ($kHr.counts_additive_with_assess -eq $false)) ((Format-K2FF $kH1) + ' groups=' + $kHg.Count)

$C = New-FixStandard (New-Work 'K2FS1-03') -O @{ ExtraProfiles = @(@{ Sid = $script:FixSidOther1; Path = 'C:\Users\OtherUser1' }) }
$C.IsAdmin = $true; $C.OtherProfilesRequested = $true; $C.Coverage.Remove('other_profiles')
foreach ($v in @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')) { Set-FixVariantAbsent $C 'sid_1' $v }
$C.Coverage['temp_sid_1'] = 'captured_attempted'; $C.Temp['sid_1'] = @()
$C.Coverage['chrome_artifacts_sid_1'] = 'attempted'
[void](Add-FixEvidence $C 'chrome_artifacts_sid_1' ('chrome_suspect\sid_1\' + $script:FixHex64 + '\platform_experience_helper.dll') (Get-K2FPehSource $C 'C:\Users\OtherUser1') 'MZ fixture (not a PE file)')
Add-FixComOther $C $script:FixSidOther1 $false
$kM = Invoke-C0 (Complete-R1A $C) -Id 'K2FS1-03'
$kMg = @($kM.Rep.k2f_residual.evidence_groups); $kM1 = Get-K2FF $kM.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $kM2 = Get-K2FF $kM.Rep 'PEH_64HEX_DLL_PRESENT' 'SID_ALIAS_02'
Check 'K2FS1-03' 'two profiles: the other profile''s PEH DLL without a COM link is its own group (SID_ALIAS_02, dll_without_com_link, no E3 candidate); the collector''s P3-01 stays SID_ALIAS_01 and is not merged across accounts' (($kMg.Count -eq 1) -and ($kMg[0].source_id -ceq 'SID_ALIAS_02') -and ($kMg[0].correlation -ceq 'dll_without_com_link') -and ($kMg[0].e3_candidate -eq $false) -and ($kM2.finding_status -ceq 'detected') -and ($kM1.finding_status -ceq 'not_detected') -and ($kM.Rep.k2f_residual.propositions.persistence_install.e3_candidate_group_count -eq 0)) ((Format-K2FF $kM1) + ' | ' + (Format-K2FF $kM2) + ' groups=' + (@($kMg | ForEach-Object { $_.source_id + ':' + $_.correlation }) -join ','))

$C = New-FixStandard (New-Work 'K2FS1-04a'); $C.PrivateText['com_registry.json'] = $null; $k4a = Invoke-C0 (Complete-R1A $C) -Id 'K2FS1-04a'
$C = New-FixStandard (New-Work 'K2FS1-04b'); $C.PrivateText['com_registry.json'] = '[{"hive": '; $k4b = Invoke-C0 (Complete-R1A $C) -Id 'K2FS1-04b'
$f4a = Get-K2FF $k4a.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $f4b = Get-K2FF $k4b.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'K2FS1-04' 'COM snapshot missing / not parseable: com_snapshot missing / parse_error, P3-01 indeterminate (never not_detected), persistence_install not none_observed' (($k4a.Rep.k2f_residual.inputs.com_snapshot -ceq 'missing') -and ($k4b.Rep.k2f_residual.inputs.com_snapshot -ceq 'parse_error') -and ($f4a.finding_status -ceq 'indeterminate') -and ($f4b.finding_status -ceq 'indeterminate') -and ($k4a.Rep.k2f_residual.propositions.persistence_install.proposition_status -cne 'none_observed') -and ($k4b.Rep.k2f_residual.propositions.persistence_install.proposition_status -cne 'none_observed')) ((Format-K2FF $f4a) + ' | ' + (Format-K2FF $f4b))

$C = New-FixStandard (New-Work 'K2FS1-05'); Set-K2FHijack $C
Add-K2FComRow $C 'Users' ($K2FSidUnmapped + '\' + $K2FClsid + '\InprocServer32') 'Registry64' $true @([ordered]@{ name = ''; kind = 'String'; data = (Get-K2FPehSource $C 'C:\Users\Unmapped') })
$k5 = Invoke-C0 (Complete-R1A $C) -Id 'K2FS1-05'
$k5j = ConvertTo-Json -InputObject $k5.Rep.k2f_residual -Depth 20 -Compress
Check 'K2FS1-05' 'HKU row of a SID that is not in profiles.json: counted as unmapped (com_rows_unmapped_sid), never attributed to an alias, the SID never output; the mapped HKCU candidate is kept' (($k5.Rep.k2f_residual.counters.com_rows_unmapped_sid -ge 1) -and ($k5j.IndexOf('S-1-5-', [StringComparison]::Ordinal) -lt 0) -and ($k5j.IndexOf('Unmapped', [StringComparison]::Ordinal) -lt 0) -and (@($k5.Rep.k2f_residual.findings | Where-Object { ($null -ne $_.source_id) -and ($_.source_id -cne 'SID_ALIAS_01') }).Count -eq 0) -and ((Get-K2FF $k5.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').finding_status -ceq 'detected')) ('unmapped=' + $k5.Rep.k2f_residual.counters.com_rows_unmapped_sid)

$C = New-FixStandard (New-Work 'K2FS1-06'); Set-K2FHijack $C; [void](Complete-FixCase $C)
$e6 = @($C.Manifest | Where-Object { $_.category -ceq 'chrome_artifacts_current' })[0]
[IO.File]::WriteAllBytes([IO.Path]::Combine($C.Root, 'evidence_files', $e6.copy_relative), [Text.Encoding]::ASCII.GetBytes('MZ changed after collection'))
$k6 = Invoke-C0 $C.Root -Id 'K2FS1-06'
$f6 = Get-K2FF $k6.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'K2FS1-06' 'DLL copy hash mismatch (manifest): P3-01 kept as E2 but never an E3 candidate, evidence not verified, negatives not allowed; no group marked e3_candidate' (($f6.finding_status -ceq 'detected') -and ($f6.e3_evaluation -cne 'candidate') -and ($f6.evidence_integrity -cne 'verified') -and ($k6.Rep.k2f_residual.inputs.negatives_allowed -eq $false) -and (@($k6.Rep.k2f_residual.evidence_groups | Where-Object { $_.e3_candidate }).Count -eq 0)) ((Format-K2FF $f6) + ' ei=' + $f6.evidence_integrity)

$C = New-FixStandard (New-Work 'K2FS1-07'); Set-K2FHijack $C; Remove-VariantCopies $C @('chrome_artifacts_current'); $k7 = Invoke-C0 (Complete-R1A $C) -Id 'K2FS1-07'
$f7 = Get-K2FF $k7.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $p7 = Get-K2FF $k7.Rep 'PEH_64HEX_DLL_PRESENT'
Check 'K2FS1-07' 'DLL copy failed (entry kept, copy missing): P3-01 not an E3 candidate; P3-02 not a complete negative (no none_observed from a failed copy)' (($f7.e3_evaluation -cne 'candidate') -and (-not (($p7.finding_status -ceq 'not_detected') -and ($p7.coverage_status -ceq 'complete'))) -and ($k7.Rep.k2f_residual.propositions.persistence_install.proposition_status -cne 'none_observed')) ((Format-K2FF $f7) + ' | ' + (Format-K2FF $p7))

$C = New-FixStandard (New-Work 'K2FS1-08'); Add-FixIssue $C 'copy_failed' 'not_a_known_scope'; $k8 = Invoke-C0 (Complete-R1A $C) -Id 'K2FS1-08'
$k8cn = @($k8.Rep.k2f_residual.findings | Where-Object { ($_.finding_status -ceq 'not_detected') -and ($_.coverage_status -ceq 'complete') })
$k8no = @($k8.Rep.k2f_residual.propositions.Values | Where-Object { $_.proposition_status -ceq 'none_observed' })
Check 'K2FS1-08' 'NegativeAllowed = false (builder gate): passed through as negatives_allowed false; no complete negative and no none_observed in the K2F result' (($k8.Rep.k2f_residual.inputs.negatives_allowed -eq $false) -and ($k8cn.Count -eq 0) -and ($k8no.Count -eq 0)) ('complete_neg=' + $k8cn.Count + ' none_observed=' + $k8no.Count)

$C = New-FixStandard (New-Work 'K2FS1-09'); Set-K2FHijack $C
Add-K2FComRow $C 'CurrentUser' ($K2FClsid + '\InprocServer32') 'Registry64' $true @([ordered]@{ name = ''; kind = 'String'; data = 'C:\Other\different.dll' })
$k9 = Invoke-C0 (Complete-R1A $C) -Id 'K2FS1-09'; $f9 = Get-K2FF $k9.Rep 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'K2FS1-09' 'same COM key / view recorded twice with different values: rows conflict -> partial source_changed_during_scan, still detected E2 but never an E3 candidate' (($f9.finding_status -ceq 'detected') -and ($f9.e3_evaluation -cne 'candidate') -and ($f9.coverage_status -cne 'complete') -and (@($k9.Rep.k2f_residual.findings | Where-Object { $_.coverage_reason -ceq 'source_changed_during_scan' }).Count -ge 1)) (Format-K2FF $f9)

$kAll = @($kS, $kH, $kM, $k4a, $k4b, $k5, $k6, $k7, $k8, $k9)
$e3Bad = @(); $covBad = @()
foreach ($v in $kAll) {
    $k = $v.Rep.k2f_residual
    if ($k.e3_enabled -or $k.load_evaluated -or $k.current_state_evaluated -or $k.real_format_verified) { $e3Bad += 'flags' }
    foreach ($f in @($k.findings)) {
        if (@('E3', 'E4') -ccontains $f.evidence_grade) { $e3Bad += ('finding:' + $f.finding_code) }
        if (($f.coverage_status -ceq 'complete') -and ($f.coverage_reason -cne 'none')) { $covBad += ('complete+' + $f.coverage_reason) }
        if (($f.coverage_status -ceq 'partial') -and ($f.coverage_reason -ceq 'none')) { $covBad += 'partial+none' }
    }
    foreach ($g in @($k.evidence_groups)) { if (@('E3', 'E4') -ccontains $g.max_grade) { $e3Bad += ('group:' + $g.group_id) } }
    foreach ($p in @($k.propositions.Values)) { if (@('E3', 'E4') -ccontains $p.max_grade) { $e3Bad += 'proposition' } }
}
Check 'K2FS1-10' 'E3 never emitted (every scenario incl. E3 candidates): no E3/E4 grade in findings / groups / propositions; e3_enabled, load_evaluated, current_state_evaluated, real_format_verified all false' ($e3Bad.Count -eq 0) ($e3Bad -join ',')
Check 'K2FS1-11' 'P2B-R02 consistency of the K2F result (every scenario): no complete + coverage_reason other than none, no partial + none' ($covBad.Count -eq 0) (($covBad | Sort-Object -Unique) -join ',')

$unchanged = @($kAll | Where-Object { -not (Test-K2FAssessUnchanged $_) })
$k2fOnly = @($kAll | ForEach-Object { ConvertTo-Json -InputObject $_.In -Depth 20 -Compress } | Where-Object { ($_.IndexOf('k2f_residual', [StringComparison]::Ordinal) -ge 0) -or ($_.IndexOf('e3_evaluation', [StringComparison]::Ordinal) -ge 0) -or ($_.IndexOf('evidence_group', [StringComparison]::Ordinal) -ge 0) })
Check 'K2FS1-12' 'Assess input and Assess output (X level, propositions, gaps) identical with and without the K2F observation in every scenario; no K2F field reaches the Assess input' (($unchanged.Count -eq 0) -and ($k2fOnly.Count -eq 0)) ('changed=' + $unchanged.Count + ' k2f_fields=' + $k2fOnly.Count)

$k2fLeak = @(); $k2fOdd = @()
foreach ($v in $kAll) {
    $j = ConvertTo-Json -InputObject $v.Rep.k2f_residual -Depth 20 -Compress
    foreach ($t in @('S-1-5-', $script:FixHex64, 'E77CC89B', 'InprocServer32', 'AppData', 'PlatformExperienceHelper', 'platform_experience_helper', 'OtherUser1', 'Users', 'chrome_suspect', 'different.dll', 'ThreadingModel', 'Both')) { if ($j.IndexOf($t, [StringComparison]::Ordinal) -ge 0) { $k2fLeak += $t } }
    $k2fOdd += @(Test-SafeOutput $v.Rep.k2f_residual)
}
Check 'K2FS1-13' 'k2f_residual (every scenario) holds only allowlisted strings (fixed tokens, SID_ALIAS_nn, GRP_nn, check ids, schema / version): no SID, user / profile name, path, CLSID, registry value or 64-hex name' (($k2fLeak.Count -eq 0) -and ($k2fOdd.Count -eq 0)) ((@($k2fLeak + $k2fOdd) | Sort-Object -Unique) -join ',')

$obsJ = ConvertTo-Json -InputObject $kH.M.K2FObservation -Depth 20 -Compress
Check 'K2FS1-14' 'raw values dropped after the case read: Private.ComRaw null, ProfileRaw / ManifestSources empty; the kept stage-1 observation holds no SID, path, registry value or 64-hex name' (($null -eq $kH.M.Private.ComRaw) -and ($kH.M.Private.ProfileRaw.Count -eq 0) -and ($kH.M.Private.ManifestSources.Count -eq 0) -and ($kH.M.K2FObservationStatus -ceq 'ok') -and ($obsJ.IndexOf('S-1-5-', [StringComparison]::Ordinal) -lt 0) -and ($obsJ.IndexOf($script:FixHex64, [StringComparison]::Ordinal) -lt 0) -and ($obsJ.IndexOf('AppData', [StringComparison]::Ordinal) -lt 0)) ('obs=' + $kH.M.K2FObservationStatus)

# K2FS1-15: a failing stage 1 / stage 2 (exception text carrying a path and a SID) becomes a fixed code; the case read and
# the Assess input are unaffected. Run in a child process (module-scope override never leaks into this session).
$k15 = [IO.Path]::Combine((New-Work 'K2FS1-15'), 'k15.ps1')
$k15Text = @'
param([string]$SrcDir, [string]$CaseRoot)
Set-StrictMode -Version 2.0; $ErrorActionPreference = 'Stop'
Import-Module (Join-Path $SrcDir 'B0Case.psm1') -Force; Import-Module (Join-Path $SrcDir 'B0ToAssess.psm1') -Force
$okIn = ConvertTo-Json -InputObject (ConvertTo-NikkeAssessInput -Model (Read-NikkeB0Case -CaseRoot $CaseRoot)).AssessInput -Depth 20 -Compress
& (Get-Module B0Case) { function script:ConvertTo-NikkeK2FObservation { throw 'C:\Users\fixture_secret S-1-5-21-9-9-9-1001' } }
$m1 = Read-NikkeB0Case -CaseRoot $CaseRoot; $b1 = ConvertTo-NikkeAssessInput -Model $m1
& (Get-Module B0Case) { param($d) Import-Module (Join-Path $d 'K2FResidual.psm1') -Force -DisableNameChecking } $SrcDir   # restore stage 1 (child only)
$m2 = Read-NikkeB0Case -CaseRoot $CaseRoot
& (Get-Module B0ToAssess) { function script:Get-NikkeK2FResidualResult { throw 'K2F_OBSERVATION_INVALID' } }
$b2 = ConvertTo-NikkeAssessInput -Model $m2
& (Get-Module B0ToAssess) { function script:Get-NikkeK2FResidualResult { throw 'D:\leak\path' } }
$b3 = ConvertTo-NikkeAssessInput -Model $m2
$j = ConvertTo-Json -InputObject @($b1.Report.k2f_residual, $b2.Report.k2f_residual, $b3.Report.k2f_residual) -Depth 20 -Compress
'K15 s1=' + $m1.K2FObservationStatus + '/' + $b1.Report.k2f_residual.status + '/' + $b1.Report.k2f_residual.error_code + ' s2=' + $b2.Report.k2f_residual.status + '/' + $b2.Report.k2f_residual.error_code + ' s3=' + $b3.Report.k2f_residual.error_code + ' raw=' + ($m1.Private.ProfileRaw.Count + $m1.Private.ManifestSources.Count) + ' same_input=' + (($okIn -ceq (ConvertTo-Json -InputObject $b1.AssessInput -Depth 20 -Compress)) -and ($okIn -ceq (ConvertTo-Json -InputObject $b3.AssessInput -Depth 20 -Compress))) + ' leak=' + (($j.IndexOf('fixture_secret') -ge 0) -or ($j.IndexOf('S-1-5-') -ge 0) -or ($j.IndexOf('leak') -ge 0))
'@
Write-FixText $k15 $k15Text
$k15Out = (& $hostExe -NoProfile -ExecutionPolicy RemoteSigned -File $k15 -SrcDir $SrcDir -CaseRoot $kH.M.Root 2>&1 | Out-String)
$k15Line = @($k15Out -split "`r?`n" | Where-Object { $_ -like 'K15 *' })
$k15Exp = 'K15 s1=K2F_INTERNAL_ERROR/observation_unavailable/K2F_INTERNAL_ERROR s2=result_error/K2F_OBSERVATION_INVALID s3=K2F_INTERNAL_ERROR raw=0 same_input=True leak=False'
Check 'K2FS1-15' 'stage 1 / stage 2 failure (separate process): fixed K2F_* codes only (a path / SID in the exception text never kept), raw values still dropped, case read continues, Assess input unchanged' (($k15Line.Count -eq 1) -and ($k15Line[0].Trim() -ceq $k15Exp)) ($k15Out.Trim())

Check 'K2FS1-16' 'parser report: parser_version 0.1.10-q1 (K2F-S1 introduced 0.1.6-k2fs1), schema_version nikke-dfir-b0-parser-report/0.1 (unchanged); chromium_analysis and variant_observation still present' (($kS.Rep.parser_version -ceq '0.1.10-q1') -and ($kS.Rep.schema_version -ceq 'nikke-dfir-b0-parser-report/0.1') -and ($kS.Rep.Contains('chromium_analysis')) -and ($kS.Rep.Contains('variant_observation')) -and ($kS.Rep.Contains('k2f_residual'))) ($kS.Rep.parser_version)

# ================================================================== P3S1: TransportSecurity (HSTS) analysis wired in shadow mode (P3-S1)
# B0Case hands the bytes of every RESOLVED '<alias>_<variant>_hsts' copy (re-hashed) to the P3 analyser and keeps only its
# result; B0ToAssess copies fixed codes / counts into the parser report section transport_security_analysis. Nothing feeds
# the Assess input (U-P3-01 pending): the HSTS_* findings stay indeterminate, core_sources and the X level do not change.
# File texts come from TransportSecurityFixture.ps1 (synthetic; the IOC keys are the design A09a vectors).
function Set-P3Hsts {
    <# replaces (or adds) the TransportSecurity copy of one alias / variant; the manifest entry follows the new text #>
    param($C, [string]$Text, [string]$Alias = 'current', [string]$Variant = 'nikke_launcher', [string]$ProfilePath)
    if (-not $ProfilePath) { $ProfilePath = [string]$C.Profiles[0].profile_path }
    $cat = $Alias + '_' + $Variant + '_hsts'
    $keep = @($C.Manifest | Where-Object { $_.category -cne $cat }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
    [void]$C.Coverage.Remove($cat)
    [void](Add-FixEvidence $C $cat ('profiles\' + $Alias + '\' + $Variant + '\tbs_cache\TransportSecurity') ($ProfilePath + '\AppData\Roaming\' + $Variant + '\tbs_cache\TransportSecurity') $Text)
}
function Get-P3Row { param($Rep, [string]$Variant = 'nikke_launcher', [string]$Src = 'SID_ALIAS_01') return @($Rep.transport_security_analysis.rows | Where-Object { ($_.variant -ceq $Variant) -and ($_.source_id -ceq $Src) })[0] }
function Get-P3Ioc { param($Row, [string]$Ref) return @($Row.ioc | Where-Object { $_.ref -ceq $Ref })[0] }
function Format-P3 { param($R) if ($null -eq $R) { return 'none' }; return ('{0}/{1}/{2} ioc={3} basis={4}' -f $R.read_status, $R.evidence_state, $R.analysis_status, $R.ioc_summary, (@($R.ioc_summary_basis) -join ',')) }
function Format-P3Ioc { param($I) if ($null -eq $I) { return 'none' }; return ('{0}:{1}/{2}/{3}/{4}/{5}' -f $I.ref, $I.status, $I.count, $I.count_basis, $I.coverage, (@($I.coverage_gaps) -join '+')) }
function Get-P3HstsF { param($In) return , @($In.findings | Where-Object { $_.finding_code -like 'HSTS_*' }) }
function Invoke-P3OffBuild {
    <# G-S2-ON: production is on. The P3-S1 / P3-S2-a / UB5-C1-a shadow contracts are about the HSTS-off path, so they
       read an explicit OFF build: both HSTS rows awaiting_real_data in the module, production states restored in finally. #>
    param($Model)
    $codes = @('HSTS_INSIGHTJS_COM', 'HSTS_ANALYTICS_INSIGHTJS_COM'); $mod = Get-Module B0ToAssess
    $saved = & $mod { param($c) @($script:CheckPlan | Where-Object { $c -ccontains $_.Code } | ForEach-Object { $_.State }) } $codes
    try { & $mod { param($c) foreach ($q in $script:CheckPlan) { if ($c -ccontains $q.Code) { $q.State = 'awaiting_real_data' } } } $codes; return (ConvertTo-NikkeAssessInput -Model $Model) }
    finally { & $mod { param($c, $s) $i = 0; foreach ($q in $script:CheckPlan) { if ($c -ccontains $q.Code) { $q.State = $s[$i]; $i++ } } } $codes $saved }
}
function Invoke-P3Off { param($V) $b = Invoke-P3OffBuild $V.M; return @{ M = $V.M; In = $b.AssessInput; Rep = $b.Report; Out = (Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger) } }
function Test-P3AssessUnchanged {
    <# the Assess input / output, k2f_residual and variant_observation built without the P3 results equal the ones built with them
       (G-S2-ON: both builds are explicit OFF builds; with HSTS on the P3 results feed UB5-C1-a by design) #>
    param($V0)
    $V = Invoke-P3Off $V0
    $keep = $V.M.TransportSecurity.Items.ToArray()
    try { $V.M.TransportSecurity.Items.Clear(); $b = Invoke-P3OffBuild $V.M } finally { $V.M.TransportSecurity.Items.Clear(); foreach ($x in $keep) { [void]$V.M.TransportSecurity.Items.Add($x) } }
    $o = Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger
    return (((Get-G4Json $V.In) -ceq (Get-G4Json $b.AssessInput)) -and ((Get-G4Json $V.Out) -ceq (Get-G4Json $o)) -and
        ((Get-G4Json $V.Rep.k2f_residual) -ceq (Get-G4Json $b.Report.k2f_residual)) -and ((Get-G4Json $V.Rep.variant_observation) -ceq (Get-G4Json $b.Report.variant_observation)) -and
        ($b.Report.transport_security_analysis.copies_analysed -eq 0))
}
$p3K1 = Get-TsFxRandomKey 11; $p3K2 = Get-TsFxRandomKey 12
$p3Neg = New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $p3K1)), (New-TsFxEntry (Get-TsFxQ $p3K2)))
$p3Pos = New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics)), (New-TsFxEntry (Get-TsFxQ (Get-TsFxRandomKey 13))))
$p3Org = New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.org)), (New-TsFxEntry (Get-TsFxQ (Get-TsFxRandomKey 14))))
$p3NonC = New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ (Get-TsFxNonCanonical $script:TsFxIoc.analytics))), (New-TsFxEntry (Get-TsFxQ $p3K1)))
$p3Plan = @(Get-NikkeB0CheckPlan | Where-Object { $_.Code -like 'HSTS_*' } | ForEach-Object { $_.State })

$pS = Invoke-C0 (Complete-R1A (New-FixStandard (New-Work 'P3S1-std'))) -Id 'P3S1-std'
$pSs = $pS.Rep.transport_security_analysis; $pSr = Get-P3Row $pS.Rep; $pSg = Get-P3Row $pS.Rep 'nikke_launcher_google'
Check 'P3S1-01' 'standard case: transport_security_analysis built in shadow mode (not connected, U-P3-01 pending; e3 / real format false; schema token); the fixture copy is no TransportSecurity structure -> analysed_partial, IOC unknown (FORMAT_NOT_RECOGNISED) -> undetermined; absent variants source_missing_at_collection / not_analysed; caveat notes present' (($pSs.mode -ceq 'shadow_not_used_in_assess_input') -and ($pSs.assess_connection -ceq 'not_connected_u_p3_01_pending') -and ($pSs.status -ceq 'built') -and ($pSs.e3_enabled -eq $false) -and ($pSs.real_format_verified -eq $false) -and ($pSs.analyser_schema -ceq 'p3_transportsecurity_analysis_0_1') -and ($pSs.counters.rows -eq 3) -and ($pSr.evidence_state -ceq 'analysed_partial') -and ($pSr.format.format_class -ceq 'unknown_structure') -and ($pSr.ioc_summary -ceq 'undetermined') -and (@((Get-P3Ioc $pSr 'HSTS_INSIGHTJS_COM').coverage_gaps) -ccontains 'FORMAT_NOT_RECOGNISED') -and ($pSg.evidence_state -ceq 'source_missing_at_collection') -and ($pSg.ioc_summary -ceq 'not_analysed') -and (@($pSs.notes) -ccontains 'KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT') -and (@($pSs.notes) -ccontains 'NOT_EVIDENCE_OF_C2_OR_EXFILTRATION') -and (@($pSs.notes) -ccontains 'NOT_EVIDENCE_OF_AGENT_EXECUTION')) ((Format-P3 $pSr) + ' | ' + (Format-P3 $pSg))

$C = New-FixStandard (New-Work 'P3S1-02'); Set-P3Hsts $C $p3Pos; $pP = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-02'
$pPr = Get-P3Row $pP.Rep; $pPc = Get-P3Ioc $pPr 'HSTS_INSIGHTJS_COM'; $pPa = Get-P3Ioc $pPr 'HSTS_ANALYTICS_INSIGHTJS_COM'; $pPh = Get-P3HstsF (Invoke-P3OffBuild $pP.M).AssessInput
Check 'P3S1-02' 'IOC match candidate: v2 copy with both IOC keys -> analysed_complete, present 1 exact / complete, max_grade_hint E2 (hint only), ioc_summary match_candidate, 3 effective candidates at collection time; with HSTS off (explicit OFF build) the Assess HSTS findings stay indeterminate; production check plan implemented for both codes (G-S2-ON)' (($pPr.evidence_state -ceq 'analysed_complete') -and ($pPr.evidence_integrity -ceq 'verified') -and ($pPc.status -ceq 'present') -and ($pPc.count -eq 1) -and ($pPc.count_basis -ceq 'exact') -and ($pPa.status -ceq 'present') -and ($pPa.max_grade_hint -ceq 'E2') -and ($pPr.ioc_summary -ceq 'match_candidate') -and ($pPr.hsts_state_at_collection_time.effective_candidate -eq 3) -and ($pPh.Count -gt 0) -and (@($pPh | Where-Object { $_.finding_status -cne 'indeterminate' }).Count -eq 0) -and ($p3Plan.Count -eq 2) -and (@($p3Plan | Where-Object { $_ -cne 'implemented' }).Count -eq 0)) ((Format-P3 $pPr) + ' ' + (Format-P3Ioc $pPc) + ' ' + (Format-P3Ioc $pPa) + ' hsts_findings=' + (@($pPh | ForEach-Object { $_.finding_status }) -join ','))

$C = New-FixStandard (New-Work 'P3S1-03'); Set-P3Hsts $C $p3Neg; $pN = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-03'
$pNr = Get-P3Row $pN.Rep; $pNh = Get-P3HstsF $pN.In
Check 'P3S1-03' 'IOC not detected: valid v2 copy without IOC keys, verified, negatives allowed -> both IOC absent exact / complete, ioc_summary not_detected_in_copy (this copy only; KEY_ABSENCE note kept); the Assess HSTS findings stay indeterminate and core_sources transport_security equals the standard case' (($pNr.evidence_state -ceq 'analysed_complete') -and ($pNr.ioc_summary -ceq 'not_detected_in_copy') -and ((Get-P3Ioc $pNr 'HSTS_INSIGHTJS_COM').status -ceq 'absent') -and ((Get-P3Ioc $pNr 'HSTS_ANALYTICS_INSIGHTJS_COM').coverage -ceq 'complete') -and (@($pNr.analyser_notes) -ccontains 'KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT') -and (@($pNh | Where-Object { $_.finding_status -cne 'indeterminate' }).Count -eq 0) -and ((Get-Core $pN.In 'transport_security') -ceq (Get-Core $pS.In 'transport_security'))) ((Format-P3 $pNr) + ' core=' + (Get-Core $pN.In 'transport_security'))

$C = New-FixStandard (New-Work 'P3S1-04a'); Set-P3Hsts $C $p3Org; $pO = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-04a'
$C = New-FixStandard (New-Work 'P3S1-04b'); Set-P3Hsts $C $p3NonC; $pC = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-04b'
$pOr = Get-P3Row $pO.Rep; $pOd = Get-P3Ioc $pOr 'U_P3_02_DIAGNOSTIC_CANDIDATE'; $pCr = Get-P3Row $pC.Rep; $pCa = Get-P3Ioc $pCr 'HSTS_ANALYTICS_INSIGHTJS_COM'
Check 'P3S1-04' 'U-P3-02 candidate present: diagnostic_only, no grade hint, never decides the summary (both IOC keys absent -> not_detected_in_copy); noncanonical IOC key only -> noncanonical_match_only (count 0, noncanonical 1), never not_detected' (($pOd.role -ceq 'diagnostic_only') -and ($pOd.status -ceq 'present') -and ($null -eq $pOd.max_grade_hint) -and ($pOr.ioc_summary -ceq 'not_detected_in_copy') -and ($pCa.status -ceq 'noncanonical_only') -and ($pCa.count -eq 0) -and ($pCa.noncanonical_count -eq 1) -and ($pCr.ioc_summary -ceq 'noncanonical_match_only')) ((Format-P3Ioc $pOd) + ' ' + $pOr.ioc_summary + ' | ' + (Format-P3Ioc $pCa) + ' ' + $pCr.ioc_summary)

$C = New-FixStandard (New-Work 'P3S1-05'); $keep = @($C.Manifest | Where-Object { $_.category -cne 'current_nikke_launcher_hsts' }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }; [void]$C.Coverage.Remove('current_nikke_launcher_hsts')
$pX = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-05'; $pXr = Get-P3Row $pX.Rep; $pXg = Get-P3Row $pX.Rep 'nikke_launcher_google'
Check 'P3S1-05' 'evidence not collected (no entry, no collector value) -> not_collected / not_analysed; collector value missing -> source_missing_at_collection / not_analysed; no IOC row, never a negative' (($pXr.evidence_state -ceq 'not_collected') -and ($pXr.collector_value -ceq 'no_record') -and ($pXr.manifest_entries -eq 0) -and ($pXr.ioc_summary -ceq 'not_analysed') -and (@($pXr.ioc).Count -eq 0) -and ($pXg.evidence_state -ceq 'source_missing_at_collection') -and ($pXg.collector_value -ceq 'missing') -and ($pXg.ioc_summary -ceq 'not_analysed')) ((Format-P3 $pXr) + ' | ' + (Format-P3 $pXg))

$C = New-FixStandard (New-Work 'P3S1-06a'); Set-P3Hsts $C $p3Neg; Remove-VariantCopies $C @('current_nikke_launcher_hsts'); $pF = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-06a'
$C = New-FixStandard (New-Work 'P3S1-06b'); Set-P3Hsts $C $p3Neg; [void](Complete-FixCase $C)
$e6 = @($C.Manifest | Where-Object { $_.category -ceq 'current_nikke_launcher_hsts' })[0]
[IO.File]::WriteAllBytes([IO.Path]::Combine($C.Root, 'evidence_files', $e6.copy_relative), (ConvertTo-TsFxBytes $p3Pos))   # changed after collection; now holds IOC keys
$pH = Invoke-C0 $C.Root -Id 'P3S1-06b'
$pFr = Get-P3Row $pF.Rep; $pHr = Get-P3Row $pH.Rep
Check 'P3S1-06' 'copy failed (entry, no file) and copy hash mismatch (file changed after collection, IOC keys inside): integrity_insufficient / copy_not_resolved (COPY_NOT_RESOLVED), the copy is never read (no match from unverified bytes), not_analysed' (($pFr.evidence_state -ceq 'integrity_insufficient') -and ($pFr.read_status -ceq 'copy_not_resolved') -and ($pHr.evidence_state -ceq 'integrity_insufficient') -and ($pHr.read_status -ceq 'copy_not_resolved') -and (@($pHr.ioc_summary_basis) -ccontains 'COPY_NOT_RESOLVED') -and ($pHr.ioc_summary -ceq 'not_analysed') -and ($pFr.ioc_summary -ceq 'not_analysed') -and ($pH.M.TransportSecurity.Items.Count -eq 0)) ((Format-P3 $pFr) + ' | ' + (Format-P3 $pHr))

$C = New-FixStandard (New-Work 'P3S1-07'); Set-P3Hsts $C $p3Pos; $pL = Invoke-C0 (Complete-R1A $C) -Limits @{ MaxTransportSecurityBytes = 64 } -Id 'P3S1-07'
$pLr = Get-P3Row $pL.Rep
Check 'P3S1-07' 'copy larger than MaxTransportSecurityBytes: not read (limit_file) -> analysis_unavailable (FILE_LIMIT), not_analysed (never a negative, no IOC result)' (($pLr.read_status -ceq 'limit_file') -and ($pLr.evidence_state -ceq 'analysis_unavailable') -and (@($pLr.ioc_summary_basis) -ccontains 'FILE_LIMIT') -and ($pLr.ioc_summary -ceq 'not_analysed')) (Format-P3 $pLr)

$p3Bad = [ordered]@{ ver3 = '{"sts":[],"version":3}'; broken = '{"sts":[{"host":'; empty = '{}'; badhost = (New-TsFxV2 @((New-TsFxEntry '123'), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)))) }
$pB = [ordered]@{}
foreach ($k in $p3Bad.Keys) { $C = New-FixStandard (New-Work ('P3S1-08' + $k)); Set-P3Hsts $C $p3Bad[$k]; $pB[$k] = Invoke-C0 (Complete-R1A $C) -Id ('P3S1-08' + $k) }
$pBr = [ordered]@{}; foreach ($k in $pB.Keys) { $pBr[$k] = Get-P3Row $pB[$k].Rep }
$pBbh = Get-P3Ioc $pBr.badhost 'HSTS_ANALYTICS_INSIGHTJS_COM'
Check 'P3S1-08' 'malformed structure (unsupported version, broken JSON, empty object): analysed_partial, IOC unknown -> undetermined; invalid host value next to an IOC key: the canonical match is kept (match_candidate, lower_bound) while the other key is unknown (never absent)' (($pBr.ver3.format.format_class -ceq 'version_unsupported') -and ($pBr.broken.format.json -ceq 'parse_failed') -and ($pBr.empty.format.format_class -ceq 'empty_object') -and (@($pBr.ver3, $pBr.broken, $pBr.empty | Where-Object { ($_.evidence_state -cne 'analysed_partial') -or ($_.ioc_summary -cne 'undetermined') }).Count -eq 0) -and ($pBr.badhost.ioc_summary -ceq 'match_candidate') -and ((Get-P3Ioc $pBr.badhost 'HSTS_INSIGHTJS_COM').count_basis -ceq 'lower_bound') -and ($pBbh.status -ceq 'unknown') -and (@($pBbh.coverage_gaps) -ccontains 'HOST_VALUE_INVALID')) ((@($pBr.Keys | ForEach-Object { $_ + '=' + (Format-P3 $pBr[$_]) }) -join ' | ') + ' ' + (Format-P3Ioc $pBbh))

$C = New-FixStandard (New-Work 'P3S1-09a'); Set-P3Hsts $C (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $p3K1)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)))); $pE1 = Invoke-C0 (Complete-R1A $C) -Limits @{ MaxTransportSecurityEntries = 1 } -Id 'P3S1-09a'
$C = New-FixStandard (New-Work 'P3S1-09b'); Set-P3Hsts $C (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry (Get-TsFxQ $p3K1)))); $pE2 = Invoke-C0 (Complete-R1A $C) -Limits @{ MaxTransportSecurityEntries = 1 } -Id 'P3S1-09b'
$pE1r = Get-P3Row $pE1.Rep; $pE2r = Get-P3Row $pE2.Rep; $pE1c = Get-P3Ioc $pE1r 'HSTS_INSIGHTJS_COM'; $pE2c = Get-P3Ioc $pE2r 'HSTS_INSIGHTJS_COM'
Check 'P3S1-09' 'P3 entry limit (MaxTransportSecurityEntries = 1 of 2): IOC key after the limit -> unknown (ENTRY_LIMIT_REACHED), undetermined; IOC key before the limit -> present lower_bound / partial, match_candidate; entries total 2 examined 1' (($pE1r.entries.total -eq 2) -and ($pE1r.entries.examined -eq 1) -and ($pE1c.status -ceq 'unknown') -and (@($pE1c.coverage_gaps) -ccontains 'ENTRY_LIMIT_REACHED') -and ($pE1r.ioc_summary -ceq 'undetermined') -and ($pE2c.status -ceq 'present') -and ($pE2c.count_basis -ceq 'lower_bound') -and ($pE2c.coverage -ceq 'partial') -and ($pE2r.ioc_summary -ceq 'match_candidate')) ((Format-P3Ioc $pE1c) + ' ' + $pE1r.ioc_summary + ' | ' + (Format-P3Ioc $pE2c) + ' ' + $pE2r.ioc_summary)

$C = New-FixStandard (New-Work 'P3S1-10a'); Set-P3Hsts $C (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $p3K1) -Extra @('"host":' + (Get-TsFxQ $p3K2))))); $pD1 = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-10a'
$C = New-FixStandard (New-Work 'P3S1-10b'); Set-P3Hsts $C (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $p3K1))) -After ',"version":2'); $pD2 = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-10b'
$pD1r = Get-P3Row $pD1.Rep; $pD2r = Get-P3Row $pD2.Rep
Check 'P3S1-10' 'duplicate keys: duplicated host field in an entry -> IOC unknown (DUPLICATE_KEYS, HOST_VALUE_INVALID); duplicated top-level key -> unknown_structure (DUPLICATE_TOP_LEVEL_KEYS); both undetermined, never not_detected' (($pD1r.ioc_summary -ceq 'undetermined') -and (@((Get-P3Ioc $pD1r 'HSTS_INSIGHTJS_COM').coverage_gaps) -ccontains 'DUPLICATE_KEYS') -and (@($pD1r.analyser_notes) -ccontains 'DUPLICATE_KEYS') -and ($pD2r.format.format_class -ceq 'unknown_structure') -and (@($pD2r.analyser_notes) -ccontains 'DUPLICATE_TOP_LEVEL_KEYS') -and ($pD2r.ioc_summary -ceq 'undetermined')) ((Format-P3 $pD1r) + ' | ' + (Format-P3 $pD2r))

$C = New-FixStandard (New-Work 'P3S1-11a'); Set-P3Hsts $C $p3Pos; $C.SummaryRemove = @('collection_utc'); $pT1 = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-11a'
$C = New-FixStandard (New-Work 'P3S1-11b'); Set-P3Hsts $C $p3Pos; $C.SummaryOverride['collection_utc'] = '2026-11-08 01:02:03'; $pT2 = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-11b'
$C = New-FixStandard (New-Work 'P3S1-11c'); Set-P3Hsts $C (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics) -Obs '1800000000.0'), (New-TsFxEntry (Get-TsFxQ $p3K1)))); $pT3 = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-11c'
$pT1r = Get-P3Row $pT1.Rep; $pT2r = Get-P3Row $pT2.Rep; $pT3r = Get-P3Row $pT3.Rep
Check 'P3S1-11' 'time basis: no collection_utc -> reference_time unavailable, HSTS state not evaluated; non-UTC collection_utc -> invalid (not taken as absent); observed after collection -> time anomaly counted; the IOC result never depends on time (match_candidate in all three); analysis clock = parser run time' (($pT1r.reference_time -ceq 'unavailable') -and ($null -eq $pT1r.hsts_state_at_collection_time) -and (@($pT1r.analyser_notes) -ccontains 'HSTS_STATE_NOT_EVALUATED_NO_COLLECTION_TIME') -and ($pT2r.reference_time -ceq 'invalid') -and (@($pT2r.analyser_notes) -ccontains 'HSTS_STATE_NOT_EVALUATED_INVALID_COLLECTION_TIME') -and ($pT3r.reference_time -ceq 'available') -and ($pT3r.time_consistency.anomalies.observed_after_collection -eq 1) -and (@($pT3r.analyser_notes) -ccontains 'TIME_ANOMALY_PRESENT') -and (@($pT1r, $pT2r, $pT3r | Where-Object { $_.ioc_summary -cne 'match_candidate' }).Count -eq 0) -and ($pT1.Rep.transport_security_analysis.analysis_clock -ceq 'parser_run_time') -and ($pT1.Rep.transport_security_analysis.reference_time_source -ceq 'summary_collection_utc')) ($pT1r.reference_time + ' ' + $pT2r.reference_time + ' ' + $pT3r.reference_time + ' anomalies=' + $pT3r.time_consistency.anomaly_found)

$C = New-FixStandard (New-Work 'P3S1-12') -O @{ ExtraProfiles = @(@{ Sid = $script:FixSidOther1; Path = 'C:\Users\OtherUser1' }) }
$C.IsAdmin = $true; $C.OtherProfilesRequested = $true; [void]$C.Coverage.Remove('other_profiles')
foreach ($v in @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')) { Set-FixVariantAbsent $C 'sid_1' $v }
$C.Coverage['temp_sid_1'] = 'captured_attempted'; $C.Temp['sid_1'] = @(); $C.Coverage['chrome_artifacts_sid_1'] = 'missing'
Add-FixComOther $C $script:FixSidOther1 $false
Set-P3Hsts $C $p3Neg; Set-P3Hsts $C $p3Pos -Variant 'nikke_launcher_google'; Set-P3Hsts $C $p3Org -Alias 'sid_1' -ProfilePath 'C:\Users\OtherUser1'
$pM = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-12'
$pMs = $pM.Rep.transport_security_analysis; $pM1 = Get-P3Row $pM.Rep; $pM2 = Get-P3Row $pM.Rep 'nikke_launcher_google'; $pM3 = Get-P3Row $pM.Rep 'nikke_launcher' 'SID_ALIAS_02'
Check 'P3S1-12' 'two profiles x three variants: one row per alias x variant (6), no merge across variants or accounts: SID_ALIAS_01 default not_detected_in_copy, SID_ALIAS_01 google match_candidate, SID_ALIAS_02 default not_detected_in_copy (U-P3-02 candidate only); 3 copies analysed, none unattributed; R1-a sees the google variant as resolved_copy' (($pMs.counters.rows -eq 6) -and ($pM1.ioc_summary -ceq 'not_detected_in_copy') -and ($pM2.ioc_summary -ceq 'match_candidate') -and ($pM3.ioc_summary -ceq 'not_detected_in_copy') -and ((Get-P3Ioc $pM3 'U_P3_02_DIAGNOSTIC_CANDIDATE').status -ceq 'present') -and ($pMs.counters.match_candidate -eq 1) -and ($pMs.counters.not_detected_in_copy -eq 2) -and ($pMs.copies_analysed -eq 3) -and ($pMs.copies_unattributed -eq 0) -and ((Get-VO $pM.Rep 'nikke_launcher_google').presence_evidence -ceq 'resolved_copy')) ((Format-P3 $pM1) + ' | ' + (Format-P3 $pM2) + ' | ' + (Format-P3 $pM3))

$it0 = $pP.M.TransportSecurity.Items[0]; $dupIt = @{}; foreach ($k in @($it0.Keys)) { $dupIt[$k] = $it0[$k] }
[void]$pP.M.TransportSecurity.Items.Add($dupIt)
try { $bD = ConvertTo-NikkeAssessInput -Model $pP.M; $bDoff = Invoke-P3OffBuild $pP.M } finally { $pP.M.TransportSecurity.Items.RemoveAt($pP.M.TransportSecurity.Items.Count - 1) }
$pDr = Get-P3Row $bD.Report
Check 'P3S1-13' 'two analysed copies for one alias x variant (model-level; the manifest refuses duplicate paths): ambiguous_multiple_copies (MULTIPLE_COPIES), undetermined, no per-copy IOC detail; Assess input unchanged with HSTS off (explicit OFF builds)' (($pDr.evidence_state -ceq 'ambiguous_multiple_copies') -and ($pDr.read_status -ceq 'multiple_copies') -and ($pDr.ioc_summary -ceq 'undetermined') -and (@($pDr.ioc_summary_basis) -ccontains 'MULTIPLE_COPIES') -and (@($pDr.ioc).Count -eq 0) -and ((Get-G4Json $bDoff.AssessInput) -ceq (Get-G4Json (Invoke-P3OffBuild $pP.M).AssessInput))) (Format-P3 $pDr)

$C = New-FixStandard (New-Work 'P3S1-14a'); Set-P3Hsts $C $p3Neg; Add-FixIssue $C 'copy_failed' 'not_a_known_scope'; $pG1 = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-14a'
$C = New-FixStandard (New-Work 'P3S1-14b'); Set-P3Hsts $C $p3Pos; Add-FixIssue $C 'copy_failed' 'not_a_known_scope'; $pG2 = Invoke-C0 (Complete-R1A $C) -Id 'P3S1-14b'
$pG1r = Get-P3Row $pG1.Rep; $pG2r = Get-P3Row $pG2.Rep
Check 'P3S1-14' 'case negatives not allowed (unexpected issue scope): absent IOC keys -> undetermined (CASE_NEGATIVE_NOT_ALLOWED; P3 absent kept as data); a match stays match_candidate' ((-not $pG1.Rep.transport_security_analysis.case_negative_allowed) -and ($pG1r.ioc_summary -ceq 'undetermined') -and (@($pG1r.ioc_summary_basis) -ccontains 'CASE_NEGATIVE_NOT_ALLOWED') -and ((Get-P3Ioc $pG1r 'HSTS_INSIGHTJS_COM').status -ceq 'absent') -and ($pG2r.ioc_summary -ceq 'match_candidate')) ((Format-P3 $pG1r) + ' | ' + (Format-P3 $pG2r))

$pAll = @($pS, $pP, $pN, $pO, $pC, $pX, $pF, $pH, $pL) + @($pB.Values) + @($pE1, $pE2, $pD1, $pD2, $pT1, $pT2, $pT3, $pM, $pG1, $pG2)
$voBad = @()
foreach ($v in $pAll) {
    $tsRows = @($v.Rep.transport_security_analysis.rows); $voRows = @($v.Rep.variant_observation.rows)
    if ($tsRows.Count -ne $voRows.Count) { $voBad += 'rows'; continue }
    foreach ($t in $tsRows) {
        $o = @($voRows | Where-Object { ($_.source_id -ceq $t.source_id) -and ($_.variant -ceq $t.variant) })
        if ($o.Count -ne 1) { $voBad += 'match'; continue }
        $h = $o[0].sources.hsts
        if (($h.resolved -ne $t.resolved_copies) -or ($h.failed -ne $t.failed_copies) -or ($h.collector_value -cne $t.collector_value) -or ($h.issues -ne $t.issues)) { $voBad += ([string]$t.source_id + '/' + $t.variant) }
    }
}
Check 'P3S1-15' 'R1-a consistency (every scenario): same alias x variant rows; per row the resolved / failed copies, collector value and issue count equal variant_observation sources.hsts' ($voBad.Count -eq 0) (($voBad | Sort-Object -Unique) -join ',')

$e3Bad = @()
foreach ($v in $pAll) {
    $s = $v.Rep.transport_security_analysis
    if ($s.e3_enabled -or $s.real_format_verified -or ($s.status -cne 'built')) { $e3Bad += 'flags' }
    foreach ($r in @($s.rows)) { foreach ($i in @($r.ioc)) {
            if (($null -ne $i.max_grade_hint) -and (($i.max_grade_hint -cne 'E2') -or ($i.role -cne 'ioc') -or ($i.status -cne 'present'))) { $e3Bad += ('hint:' + $i.ref) }
        } }
    # G-S2-ON: production HSTS findings may be detected, but only at E2 / suspected (never E3 / E4); not detected -> no grade
    foreach ($f in (Get-P3HstsF $v.In)) { if ((@('E3', 'E4') -ccontains $f.evidence_grade) -or (($f.finding_status -ceq 'detected') -and (($f.evidence_grade -cne 'E2') -or ($f.proposition_status -cne 'suspected'))) -or (($f.finding_status -cne 'detected') -and ($null -ne $f.evidence_grade))) { $e3Bad += ('finding:' + $f.finding_code) } }
    if (@('X3', 'X4') -ccontains $v.Out.exfiltration_level) { $e3Bad += ('level:' + $v.Out.exfiltration_level) }
}
Check 'P3S1-16' 'E3 / X3 stay unapproved (every scenario): e3_enabled and real_format_verified false; max_grade_hint only E2 on a present ioc-role key; production (G-S2-ON) HSTS findings detected only at E2 / suspected, otherwise without a grade, never E3 / E4; no X3 / X4' ($e3Bad.Count -eq 0) (($e3Bad | Sort-Object -Unique) -join ',')

$pChanged = @($pAll | Where-Object { -not (Test-P3AssessUnchanged $_) })
$pTok = @($pAll | ForEach-Object { Get-G4Json $_.In } | Where-Object { ($_.IndexOf('transport_security_analysis', [StringComparison]::Ordinal) -ge 0) -or ($_.IndexOf('ioc_summary', [StringComparison]::Ordinal) -ge 0) -or ($_.IndexOf('match_candidate', [StringComparison]::Ordinal) -ge 0) -or ($_.IndexOf('not_detected_in_copy', [StringComparison]::Ordinal) -ge 0) })
Check 'P3S1-17' 'HSTS off (explicit OFF builds): Assess input and output (X level), k2f_residual and variant_observation identical with and without the P3 results in every scenario; no P3-S1 field reaches the (production) Assess input' (($pChanged.Count -eq 0) -and ($pTok.Count -eq 0)) ('changed=' + $pChanged.Count + ' tokens=' + $pTok.Count)

$pLeak = @(); $pOdd = @()
$pSecret = @($script:TsFxIoc.com, $script:TsFxIoc.analytics, $script:TsFxIoc.org, $p3K1, $p3K2, 'insightjs', '.com', '.org', 'TransportSecurity', 'tbs_cache', 'profiles', 'S-1-5-', 'Users', 'OtherUser1', 'AppData', 'Roaming',
    '1700000000', '1800000000', '1900000000', '2026-11-08', 'nikke-p3', 'force-https', 'evidence_files')
foreach ($v in $pAll) {
    $j = Get-G4Json $v.Rep.transport_security_analysis
    foreach ($t in $pSecret) { if ($j.IndexOf($t, [StringComparison]::Ordinal) -ge 0) { $pLeak += $t } }
    $pOdd += @(Test-SafeOutput $v.Rep.transport_security_analysis)
    if (-not (Test-G4NoBytes $v.M.TransportSecurity)) { $pLeak += 'bytes_in_model' }
}
Check 'P3S1-18' 'transport_security_analysis (every scenario) holds only allowlisted strings: no host key, IOC host name, path, SID, user, time value, raw schema text or file content; the model keeps no byte[]' (($pLeak.Count -eq 0) -and ($pOdd.Count -eq 0)) ((@($pLeak + $pOdd) | Sort-Object -Unique) -join ',')

# P3S1-19: read failure / copy changed after verification / analyser exception (text carrying a path and a SID) in a child
# process (module-scope overrides never leak into this session): fixed states and P3_* codes only; Assess input unchanged.
$p19 = [IO.Path]::Combine((New-Work 'P3S1-19'), 'p19.ps1')
$p19Text = @'
param([string]$SrcDir, [string]$CaseRoot)
Set-StrictMode -Version 2.0; $ErrorActionPreference = 'Stop'
Import-Module (Join-Path $SrcDir 'B0Case.psm1') -Force; Import-Module (Join-Path $SrcDir 'B0ToAssess.psm1') -Force
# G-S2-ON: production is on; this shadow contract is about the HSTS-off path -> explicit OFF in this child process only
& (Get-Module B0ToAssess) { foreach ($q in $script:CheckPlan) { if (@('HSTS_INSIGHTJS_COM', 'HSTS_ANALYTICS_INSIGHTJS_COM') -ccontains $q.Code) { $q.State = 'awaiting_real_data' } } }
function Get-B { return (ConvertTo-NikkeAssessInput -Model (Read-NikkeB0Case -CaseRoot $CaseRoot)) }
function Get-R($b) { $r = @($b.Report.transport_security_analysis.rows | Where-Object { $_.variant -ceq 'nikke_launcher' })[0]; return ([string]$r.read_status + '/' + [string]$r.evidence_state + '/' + [string]$r.error_code + '/' + [string]$r.ioc_summary) }
function Get-J($o) { return (ConvertTo-Json -InputObject $o -Depth 20 -Compress) }
$okIn = Get-J (Get-B).AssessInput
& (Get-Module B0Case) { $script:P19Rb = ${function:Read-BBytes}; function script:Read-BBytes { param($M, [string]$Rel, [long]$Max) if ($Rel -like '*TransportSecurity') { return @{ Ok = $false; Code = 'READ_ERROR' } }; return (& $script:P19Rb $M $Rel $Max) } }
$b1 = Get-B
& (Get-Module B0Case) { function script:Read-BBytes { param($M, [string]$Rel, [long]$Max) $r = & $script:P19Rb $M $Rel $Max; if (($Rel -like '*TransportSecurity') -and $r.Ok) { $r.Bytes[0] = [byte]($r.Bytes[0] -bxor 1) }; return $r } }
$b2 = Get-B
& (Get-Module B0Case) { function script:Read-BBytes { param($M, [string]$Rel, [long]$Max) return (& $script:P19Rb $M $Rel $Max) } }
& (Get-Module B0Case) { function script:Get-NikkeTransportSecurityAnalysis { throw 'C:\Users\fixture_secret S-1-5-21-9-9-9-1001' } }
$b3 = Get-B
& (Get-Module B0Case) { function script:Get-NikkeTransportSecurityAnalysis { throw 'P3_NOW_INVALID' } }
$b4 = Get-B
$j = Get-J @($b1.Report.transport_security_analysis, $b2.Report.transport_security_analysis, $b3.Report.transport_security_analysis, $b4.Report.transport_security_analysis)
$same = @(@($b1, $b2, $b3, $b4) | Where-Object { (Get-J $_.AssessInput) -cne $okIn }).Count -eq 0
'P19 re=' + (Get-R $b1) + ' hc=' + (Get-R $b2) + ' ex=' + (Get-R $b3) + ' p3=' + (Get-R $b4) + ' same_input=' + $same + ' leak=' + (($j.IndexOf('fixture_secret') -ge 0) -or ($j.IndexOf('S-1-5-') -ge 0) -or ($j.IndexOf('Users') -ge 0))
'@
Write-FixText $p19 $p19Text
$p19Out = (& $hostExe -NoProfile -ExecutionPolicy RemoteSigned -File $p19 -SrcDir $SrcDir -CaseRoot $pN.M.Root 2>&1 | Out-String)
$p19Line = @($p19Out -split "`r?`n" | Where-Object { $_ -like 'P19 *' })
$p19Exp = 'P19 re=read_error/analysis_unavailable//not_analysed hc=hash_changed/integrity_insufficient//not_analysed ex=parser_error/analysis_unavailable/P3_INTERNAL_ERROR/not_analysed p3=parser_error/analysis_unavailable/P3_NOW_INVALID/not_analysed same_input=True leak=False'
Check 'P3S1-19' 'read failure / copy changed after verification / analyser exception (separate process): read_error and parser_error -> analysis_unavailable, hash_changed -> integrity_insufficient; a path / SID in the exception text never kept (P3_INTERNAL_ERROR), P3_* codes passed through; Assess input unchanged with HSTS off (explicit OFF in the child process)' (($p19Line.Count -eq 1) -and ($p19Line[0].Trim() -ceq $p19Exp)) ($p19Out.Trim())

Check 'P3S1-20' 'parser report: parser_version 0.1.10-q1 (P3-S1 introduced 0.1.7-p3s1), schema_version nikke-dfir-b0-parser-report/0.1 (unchanged); k2f_residual, chromium_analysis and variant_observation still present next to transport_security_analysis' (($pS.Rep.parser_version -ceq '0.1.10-q1') -and ($pS.Rep.schema_version -ceq 'nikke-dfir-b0-parser-report/0.1') -and $pS.Rep.Contains('k2f_residual') -and $pS.Rep.Contains('chromium_analysis') -and $pS.Rep.Contains('variant_observation') -and $pS.Rep.Contains('transport_security_analysis')) ($pS.Rep.parser_version)

# ================================================================== P3S2: HSTS -> Assess finding candidates (P3-S2-a, NOT connected)
# U-P3-01 plan A preparation. The internal Get-HstsAssessCandidates / ConvertTo-HstsCandidateFinding are called here only;
# the builder keeps HSTS_* awaiting_real_data (indeterminate). Synthetic Assess inputs = the builder input with its HSTS
# findings replaced by the candidates (formal connection, check plan state and Report display contract: P3-S2-b).
$hcCodes = @('HSTS_INSIGHTJS_COM', 'HSTS_ANALYTICS_INSIGHTJS_COM')
function Get-HC { param($V) return (& (Get-Module B0ToAssess) { param($m) Get-HstsAssessCandidates $m } $V.M) }
function Get-HCOne { param($C, [string]$Code, [string]$Variant = 'nikke_launcher', [string]$Alias = 'current') return @($C | Where-Object { ($_.Code -ceq $Code) -and ($_.Variant -ceq $Variant) -and ($_.Alias -ceq $Alias) })[0] }
function Get-HCPos { param($C) return , @($C | Where-Object { $_.Positive }) }
function Format-HC { param($H) if ($null -eq $H) { return 'none' }; $f = $H.Finding; return ('{0}:{1}/{2}/{3}/{4}/{5} ei={6} basis={7}' -f $H.Code, $f.finding_status, $f.evidence_grade, $f.proposition_status, $f.coverage_status, $f.coverage_reason, $(if ($f.Contains('evidence_integrity')) { $f['evidence_integrity'] } else { '-' }), $H.Basis) }
function Invoke-HC {
    <# candidates + the synthetic Assess input / output built from them #>
    param($V)
    $c = Get-HC $V
    $f = @(@($V.In.findings | Where-Object { $hcCodes -cnotcontains $_.finding_code }) + @($c | ForEach-Object { $_.Finding }))
    $in = [ordered]@{ schema_version = $V.In.schema_version; findings = $f; scope = $V.In.scope }
    return @{ C = $c; In = $in; Out = (Invoke-NikkeAssess -InputObject $in -Ledger $Ledger) }
}
function Get-HCProp { param($Out, [string]$P) return [string](@($Out.propositions | Where-Object { $_.proposition -ceq $P })[0].proposition_status) }
function Get-HCNotes { param($Out) return @(@($Out.display_notes) | ForEach-Object { [string]$_.code }) }

$C = New-FixStandard (New-Work 'P3S2-com'); Set-P3Hsts $C (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry (Get-TsFxQ $p3K1)))); $qC = Invoke-C0 (Complete-R1A $C) -Id 'P3S2-com'
$C = New-FixStandard (New-Work 'P3S2-ana'); Set-P3Hsts $C (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics)), (New-TsFxEntry (Get-TsFxQ $p3K1)))); $qA = Invoke-C0 (Complete-R1A $C) -Id 'P3S2-ana'
$C = New-FixStandard (New-Work 'P3S2-legacy'); Set-P3Hsts $C (New-TsFxLegacy @($script:TsFxIoc.com, $p3K1)); $qL = Invoke-C0 (Complete-R1A $C) -Id 'P3S2-legacy'
$C = New-FixStandard (New-Work 'P3S2-invalid'); Set-P3Hsts $C (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com) -Mode '"strict"'), (New-TsFxEntry (Get-TsFxQ $p3K1)))); $qI = Invoke-C0 (Complete-R1A $C) -Id 'P3S2-invalid'
$C = New-FixStandard (New-Work 'P3S2-tamper'); Set-P3Hsts $C $p3Pos; [void](Complete-FixCase $C)
$eT = @($C.Manifest | Where-Object { $_.category -ceq 'current_nikke_launcher_Local_Storage_leveldb' })[0]
[IO.File]::WriteAllBytes([IO.Path]::Combine($C.Root, 'evidence_files', $eT.copy_relative), [Text.Encoding]::ASCII.GetBytes('changed after collection'))   # another copy: case integrity broken, HSTS copy still RESOLVED
$qT = Invoke-C0 $C.Root -Id 'P3S2-tamper'
$C = New-FixStandard (New-Work 'P3S2-attack'); Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack); Set-P3Hsts $C $p3Pos; $qX = Invoke-C0 (Complete-R1A $C) -Id 'P3S2-attack'

$hC = Invoke-HC $qC; $hA = Invoke-HC $qA; $hP = Invoke-HC $pP
$hC1 = Get-HCOne $hC.C 'HSTS_INSIGHTJS_COM'; $hC2 = Get-HCOne $hC.C 'HSTS_ANALYTICS_INSIGHTJS_COM'
Check 'P3S2-01' 'insightjs.com only: candidate detected E2 / suspected, complete / none, evidence verified, no time / detail, SID_ALIAS_01; the analytics candidate stays not evaluated; synthetic Assess: accepted, exposure suspected, c2_contact unknown, X level and reason as the builder input (XU coverage_insufficient), NOTE_PHASE1_CONTACT_OBSERVED' ($hC1.Positive -and ($hC1.Finding.finding_status -ceq 'detected') -and ($hC1.Finding.evidence_grade -ceq 'E2') -and ($hC1.Finding.proposition_status -ceq 'suspected') -and ($hC1.Finding.coverage_status -ceq 'complete') -and ($hC1.Finding.coverage_reason -ceq 'none') -and ($hC1.Finding['evidence_integrity'] -ceq 'verified') -and ($null -eq $hC1.Finding.observed_time_utc) -and ($hC1.Finding.time_basis -ceq 'unavailable') -and ($hC1.Finding.execution_detail -ceq 'unknown') -and ($hC1.Finding.persistence_detail -ceq 'unknown') -and ($hC1.Finding.source_id -ceq 'SID_ALIAS_01') -and (-not $hC2.Positive) -and ($hC.Out.input_rejected_count -eq 0) -and ((Get-HCProp $hC.Out 'exposure') -ceq 'suspected') -and ((Get-HCProp $hC.Out 'c2_contact') -ceq 'unknown') -and ($hC.Out.exfiltration_level -ceq $qC.Out.exfiltration_level) -and ($hC.Out.assessment_reason -ceq 'coverage_insufficient') -and ((Get-HCNotes $hC.Out) -ccontains 'NOTE_PHASE1_CONTACT_OBSERVED')) ((Format-HC $hC1) + ' | ' + (Format-HC $hC2) + ' level=' + $hC.Out.exfiltration_level + '/' + $hC.Out.assessment_reason)

$hA2 = Get-HCOne $hA.C 'HSTS_ANALYTICS_INSIGHTJS_COM'
$hAkeep = @(@('agent_execution', 'upload_observed', 'exfiltration_content', 'collection', 'agent_stage_reached') | Where-Object { (Get-HCProp $hA.Out $_) -cne (Get-HCProp $qA.Out $_) })
Check 'P3S2-02' 'analytics.insightjs.com only: candidate detected E2 / suspected; synthetic Assess: c2_contact suspected (never above), XU suspicious_unresolved (same X level as the builder input); agent_execution / upload / exfiltration / collection / stage2 unchanged' ($hA2.Positive -and ($hA2.Finding.evidence_grade -ceq 'E2') -and ((Get-HCProp $hA.Out 'c2_contact') -ceq 'suspected') -and ($hA.Out.exfiltration_level -ceq $qA.Out.exfiltration_level) -and ($hA.Out.exfiltration_level -ceq 'XU') -and ($hA.Out.assessment_reason -ceq 'suspicious_unresolved') -and ($hAkeep.Count -eq 0) -and (-not (Get-HCOne $hA.C 'HSTS_INSIGHTJS_COM').Positive)) ((Format-HC $hA2) + ' level=' + $hA.Out.exfiltration_level + '/' + $hA.Out.assessment_reason + ' changed=' + ($hAkeep -join ','))

$hPp = Get-HCPos $hP.C
Check 'P3S2-03' 'both IOC keys: exactly two positives (one per code, default variant only), one candidate per collected alias x variant x code (no double count); synthetic Assess accepted, exposure and c2_contact suspected' (($hPp.Count -eq 2) -and (@($hPp | Where-Object { $_.Variant -cne 'nikke_launcher' }).Count -eq 0) -and ($hP.C.Count -eq 6) -and (@($hP.C | ForEach-Object { $_.Alias + '|' + $_.Variant + '|' + $_.Code } | Sort-Object -Unique).Count -eq 6) -and ($hP.Out.input_rejected_count -eq 0) -and ((Get-HCProp $hP.Out 'exposure') -ceq 'suspected') -and ((Get-HCProp $hP.Out 'c2_contact') -ceq 'suspected')) ((@($hPp | ForEach-Object { Format-HC $_ }) -join ' | ') + ' n=' + $hP.C.Count)

$qAll = @($pAll + @($qC, $qA, $qL, $qI, $qT, $qX))
$hEqBad = @(); $hBuilderPos = 0
foreach ($v in $qAll) {
    $c = Get-HC $v
    # G-S2-ON: compared with the explicit OFF build (production uses the UB5-C1-a findings when on)
    $b = @((Invoke-P3OffBuild $v.M).AssessInput.findings | Where-Object { $hcCodes -ccontains $_.finding_code })
    $hBuilderPos += @($b | Where-Object { $_.finding_status -cne 'indeterminate' }).Count
    if ($b.Count -ne $c.Count) { $hEqBad += ('count:' + $b.Count + '/' + $c.Count); continue }
    for ($k = 0; $k -lt $b.Count; $k++) { if ((-not $c[$k].Positive) -and ((Get-G4Json $b[$k]) -cne (Get-G4Json $c[$k].Finding))) { $hEqBad += ($c[$k].Code + '/' + $c[$k].Variant) } }
}
$btaTok = $null; $btaErr = $null
$btaAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $SrcDir 'B0ToAssess.psm1'), [ref]$btaTok, [ref]$btaErr)
$btaFn = @($btaAst.FindAll({ param($n) ($n -is [Management.Automation.Language.FunctionDefinitionAst]) -and ($n.Name -ceq 'ConvertTo-NikkeAssessInput') }, $true))[0]
function Get-BtaUnguarded {
    <# C1-b S1-02: HSTS / UB5 calls in ConvertTo-NikkeAssessInput that are NOT inside an if clause conditioned on $hstsOn
       (Get-HstsConnectionMode, which only reads the check plan, is the one allowed unguarded call) #>
    param([string]$Pattern)
    $out = @()
    foreach ($c in @($btaFn.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true))) {
        $nm = $c.GetCommandName(); if (($null -eq $nm) -or ($nm -notmatch $Pattern) -or ($nm -ceq 'Get-HstsConnectionMode')) { continue }
        $ok = $false; $pa = $c.Parent
        while ($null -ne $pa) {
            if ($pa -is [Management.Automation.Language.IfStatementAst]) {
                foreach ($cl in $pa.Clauses) { if (($cl.Item1.Extent.Text -match '\$hstsOn') -and ($c.Extent.StartOffset -ge $cl.Item2.Extent.StartOffset) -and ($c.Extent.EndOffset -le $cl.Item2.Extent.EndOffset)) { $ok = $true } }
            }
            $pa = $pa.Parent
        }
        if (-not $ok) { $out += $nm }
    }
    return , $out
}
$btaCalls = Get-BtaUnguarded 'Hsts'
$hExported = @((Get-Module B0ToAssess).ExportedFunctions.Keys | Where-Object { $_ -match 'Hsts' })
Check 'P3S2-04' 'connection off (explicit OFF build; production is on since G-S2-ON, see C1B-S1-01): every scenario keeps the builder HSTS findings indeterminate; ConvertTo-NikkeAssessInput calls HSTS candidate functions only inside the connection-on branch (C1-b S1-02); nothing exported; every non-positive candidate equals the OFF builder finding at the same position (same inputs as the builder)' (($hBuilderPos -eq 0) -and ($btaCalls.Count -eq 0) -and ($hExported.Count -eq 0) -and ($hEqBad.Count -eq 0)) ('builder_pos=' + $hBuilderPos + ' calls=' + ($btaCalls -join ',') + ' exported=' + ($hExported -join ',') + ' diff=' + (($hEqBad | Select-Object -First 5) -join ','))

$h05 = @(@($pN, $pS, $pC, $pO) | ForEach-Object { Get-HC $_ })
$h05bad = @($h05 | Where-Object { $_.Positive -or (($_.Variant -ceq 'nikke_launcher') -and ($_.Basis -cne 'IOC_NOT_PRESENT')) })
$h05org = @($h05 | Where-Object { $_.Finding.finding_code -like '*ORG*' }).Count
Check 'P3S2-05' 'absent / unknown (unrecognised structure) / noncanonical_only / insightjs.org only: no positive (basis IOC_NOT_PRESENT), no HSTS_INSIGHTJS_ORG candidate' (($h05bad.Count -eq 0) -and ($h05org -eq 0)) ((@($h05bad | ForEach-Object { Format-HC $_ }) | Select-Object -First 4) -join ' | ')

$h06e = Get-HCOne (Get-HC $pE2) 'HSTS_INSIGHTJS_COM'; $h06h = Get-HCOne (Get-HC $pB.badhost) 'HSTS_INSIGHTJS_COM'
$h06l = Get-HCOne (Get-HC $qL) 'HSTS_INSIGHTJS_COM'; $h06i = Get-HCOne (Get-HC $qI) 'HSTS_INSIGHTJS_COM'
# count the positive candidates themselves (Get-HCPos returns a comma-wrapped array: an empty one is still one pipeline item)
$h06m = @(@($pB.ver3, $pB.broken, $pB.empty, $pD1, $pD2, $pE1) | ForEach-Object { $c = Get-HC $_; $c | Where-Object { $_.Positive } })
Check 'P3S2-06' 'partial / format: key before the entry limit -> detected partial / limit_reached; next to an invalid host -> detected partial / format_unparsed; legacy-format match and a match only in a structurally invalid entry -> no positive (FORMAT_CONDITION_NOT_MET, not relaxed before P3-REAL); malformed / duplicate / limit-cut files -> no positive' ($h06e.Positive -and ($h06e.Finding.coverage_status -ceq 'partial') -and ($h06e.Finding.coverage_reason -ceq 'limit_reached') -and $h06h.Positive -and ($h06h.Finding.coverage_reason -ceq 'format_unparsed') -and (-not $h06l.Positive) -and ($h06l.Basis -ceq 'FORMAT_CONDITION_NOT_MET') -and (-not $h06i.Positive) -and ($h06i.Basis -ceq 'FORMAT_CONDITION_NOT_MET') -and ($h06m.Count -eq 0)) ((Format-HC $h06e) + ' | ' + (Format-HC $h06h) + ' | ' + (Format-HC $h06l) + ' | ' + (Format-HC $h06i) + ' | malformed_pos=' + $h06m.Count)

$h07 = @(@($pH, $pF, $pL) | ForEach-Object { Get-HCOne (Get-HC $_) 'HSTS_INSIGHTJS_COM' })
Check 'P3S2-07' 'manifest hash mismatch (changed copy holds IOC keys) / copy failed / file over the size limit: no positive (the unverified or unread copy is never used), finding equal to the builder (indeterminate)' ((@($h07 | Where-Object { $_.Positive -or ($_.Finding.finding_status -cne 'indeterminate') }).Count -eq 0) -and ($h07[0].Basis -ceq 'NOT_ANALYSED')) ((@($h07 | ForEach-Object { Format-HC $_ }) -join ' | '))

$hM = Invoke-HC $pM; $hMp = Get-HCPos $hM.C
Check 'P3S2-08' 'two aliases x three variants: 12 candidates; positives only for SID_ALIAS_01 / nikke_launcher_google (both codes); SID_ALIAS_02 (insightjs.org only) and the other variants not positive; no merge across variants or aliases' (($hM.C.Count -eq 12) -and ($hMp.Count -eq 2) -and (@($hMp | Where-Object { ($_.Variant -cne 'nikke_launcher_google') -or ($_.Finding.source_id -cne 'SID_ALIAS_01') }).Count -eq 0) -and ($hM.Out.input_rejected_count -eq 0)) ((@($hMp | ForEach-Object { $_.Finding.source_id + '/' + $_.Variant + '/' + $_.Code }) -join ','))

$hG = Invoke-HC $pG2; $hT = Invoke-HC $qT
$hGp = Get-HCPos $hG.C; $hTp = Get-HCPos $hT.C
$hTo = @($hT.Out.findings | Where-Object { ($hcCodes -ccontains $_.finding_code) -and ($_.finding_status -ceq 'detected') })
Check 'P3S2-09' 'NegativeAllowed = false (unexpected issue scope) and broken case integrity (another copy changed, HSTS copy still RESOLVED): positives kept (2 each), E2; integrity broken -> evidence_integrity unverified, Assess keeps E2 / suspected (no cap below E2)' ((-not $pG2.Rep.transport_security_analysis.case_negative_allowed) -and ($hGp.Count -eq 2) -and ($hTp.Count -eq 2) -and (@($hTp | Where-Object { $_.Finding['evidence_integrity'] -cne 'unverified' }).Count -eq 0) -and ($hTo.Count -eq 2) -and (@($hTo | Where-Object { ($_.evidence_grade -cne 'E2') -or ($_.proposition_status -cne 'suspected') }).Count -eq 0)) ((@($hGp + $hTp | ForEach-Object { Format-HC $_ }) -join ' | '))

$ledIdx = @{}; foreach ($e in @($Ledger.entries)) { $ledIdx[[string]$e.finding_code] = $e }
$h10bad = @(); $hOuts = @()
foreach ($v in $qAll) {
    $h = Invoke-HC $v; $hOuts += , @($v, $h)
    if ($h.Out.input_rejected_count -ne 0) { $h10bad += 'rejected' }
    foreach ($p in @('agent_execution', 'upload_observed', 'exfiltration_content')) { if ((Get-HCProp $h.Out $p) -cne (Get-HCProp $v.Out $p)) { $h10bad += ('prop:' + $p) } }
    foreach ($x in (Get-HCPos $h.C)) {
        $f = $x.Finding; $e = $ledIdx[[string]$f.finding_code]
        if (($null -eq $e) -or ($f.evidence_grade -cne $e.max_grade) -or ($f.proposition_status -cne $e.max_status) -or ($f.proposition -cne $e.proposition) -or ($f.check_id -cne $e.check_id) -or (@($e.source_kinds) -cnotcontains $f.source_kind)) { $h10bad += ('ledger:' + $f.finding_code) }
        if (($null -ne $f.observed_time_utc) -or ($f.execution_detail -cne 'unknown') -or ($f.persistence_detail -cne 'unknown') -or (@($f.implied_by).Count -ne 0)) { $h10bad += 'fields' }
    }
}
Check 'P3S2-10' 'ledger and caps (every scenario): each positive equals the ledger entry (check_id, proposition, max_grade E2, max_status suspected, source_kind), no time / detail / implied_by; every synthetic Assess input accepted; agent_execution / upload_observed / exfiltration_content never changed by HSTS' ($h10bad.Count -eq 0) (($h10bad | Sort-Object -Unique) -join ',')

$h11bad = @()
foreach ($v in $qAll) { foreach ($x in (Get-HC $v)) {
        $f = $x.Finding
        if (($f.coverage_status -ceq 'complete') -and ($f.coverage_reason -cne 'none')) { $h11bad += ('complete+' + $f.coverage_reason) }
        if (($f.coverage_status -ceq 'partial') -and (($f.coverage_reason -ceq 'none') -or ($script:Enums['coverage_reason'] -cnotcontains $f.coverage_reason))) { $h11bad += ('partial+' + $f.coverage_reason) }
    } }
Check 'P3S2-11' 'P2B-R02 (every candidate of every scenario): complete only with none; partial only with an allowed reason other than none' ($h11bad.Count -eq 0) (($h11bad | Sort-Object -Unique) -join ',')

# P3S2-12: P3 results outside the known contract are rejected (model-level, restored afterwards).
$r12 = $pP.M.TransportSecurity.Items[0].Result; $i12 = $r12.Ioc['insightjs_com']
$k12 = @{ Coverage = $i12.Coverage; CoverageGaps = $i12.CoverageGaps; LedgerCode = $i12.LedgerCode; Schema = $r12.Schema }
$b12 = @()
try {
    $i12.Coverage = 'partial'; $i12.CoverageGaps = @('SOME_NEW_GAP'); $b12 += (Get-HCOne (Get-HC $pP) 'HSTS_INSIGHTJS_COM').Basis
    $i12.Coverage = 'complete'; $i12.CoverageGaps = @('ENTRY_LIMIT_REACHED'); $b12 += (Get-HCOne (Get-HC $pP) 'HSTS_INSIGHTJS_COM').Basis
    $i12.Coverage = 'partial'; $i12.CoverageGaps = @(); $b12 += (Get-HCOne (Get-HC $pP) 'HSTS_INSIGHTJS_COM').Basis
    $i12.Coverage = $k12.Coverage; $i12.CoverageGaps = $k12.CoverageGaps; $i12.LedgerCode = 'HSTS_INSIGHTJS_ORG'; $b12 += (Get-HCOne (Get-HC $pP) 'HSTS_INSIGHTJS_COM').Basis
    $i12.LedgerCode = $k12.LedgerCode; $r12.Schema = 'nikke-p3-transportsecurity-analysis/9.9'; $b12 += (Get-HCOne (Get-HC $pP) 'HSTS_INSIGHTJS_COM').Basis
}
finally { $i12.Coverage = $k12.Coverage; $i12.CoverageGaps = $k12.CoverageGaps; $i12.LedgerCode = $k12.LedgerCode; $r12.Schema = $k12.Schema }
$b12ok = (Get-HCOne (Get-HC $pP) 'HSTS_INSIGHTJS_COM').Positive
Check 'P3S2-12' 'unknown CoverageGaps code, complete with gaps, partial without gaps, ledger code mismatch, unknown P3 schema -> no positive (fail closed); restored model positive again' ((($b12 -join ',') -ceq 'IOC_COVERAGE_GAP_UNKNOWN,IOC_COVERAGE_INCONSISTENT,IOC_COVERAGE_INCONSISTENT,IOC_CONTRACT_MISMATCH,SCHEMA_UNSUPPORTED') -and $b12ok) (($b12 -join ',') + ' restored=' + $b12ok)

$h13bad = @()
foreach ($pair in $hOuts) {
    $v = $pair[0]; $h = $pair[1]
    if ($h.Out.exfiltration_level -cne $v.Out.exfiltration_level) { $h13bad += ($v.Out.exfiltration_level + '>' + $h.Out.exfiltration_level) }
    if (@('X0', 'X3', 'X4') -ccontains $h.Out.exfiltration_level) { $h13bad += ('level:' + $h.Out.exfiltration_level) }
    if ((Get-G4Json $h.In.scope) -cne (Get-G4Json $v.In.scope)) { $h13bad += 'scope' }
}
$hX = Invoke-HC $qX
Check 'P3S2-13' 'X levels (every scenario): the synthetic input with HSTS positives keeps the builder X level (no X0 / X3 / X4; scope incl. core_sources.transport_security unchanged); attack case with HSTS positives stays X1' (($h13bad.Count -eq 0) -and ($qX.Out.exfiltration_level -ceq 'X1') -and ($hX.Out.exfiltration_level -ceq 'X1') -and ((Get-HCPos $hX.C).Count -eq 2)) ((($h13bad | Sort-Object -Unique) -join ',') + ' attack=' + $qX.Out.exfiltration_level + '/' + $hX.Out.exfiltration_level)

$h14bad = @()
foreach ($v in @($pP, $pM, $qT, $qX)) {
    [void](Get-HC $v)
    $b = ConvertTo-NikkeAssessInput -Model $v.M
    if ((Get-G4Json $b.AssessInput) -cne (Get-G4Json $v.In)) { $h14bad += 'input' }
    foreach ($s in @('k2f_residual', 'variant_observation', 'chromium_analysis')) { if ((Get-G4Json $b.Report[$s]) -cne (Get-G4Json $v.Rep[$s])) { $h14bad += $s } }
    if ((Get-G4Json @($b.Report.transport_security_analysis.rows)) -cne (Get-G4Json @($v.Rep.transport_security_analysis.rows))) { $h14bad += 'transport_security_analysis' }
}
Check 'P3S2-14' 'computing candidates changes nothing: rebuilt Assess input, k2f_residual (K2F-S1), variant_observation (R1-a), chromium_analysis and transport_security_analysis rows (P3-S1) identical' ($h14bad.Count -eq 0) (($h14bad | Sort-Object -Unique) -join ',')

$h15bad = @()
foreach ($v in $qAll) {
    $c = Get-HC $v; $j = Get-G4Json @($c | ForEach-Object { $_.Finding })
    foreach ($t in @($script:TsFxIoc.com, $script:TsFxIoc.analytics, $script:TsFxIoc.org, $p3K1, 'insightjs', 'TransportSecurity', 'S-1-5-', 'Users', '1700000000', '1900000000', '2026-11-08', 'evidence_files')) { if ($j.IndexOf($t, [StringComparison]::Ordinal) -ge 0) { $h15bad += $t } }
    $h15bad += @(Test-SafeOutput @($c | ForEach-Object { $_.Finding }))
}
Check 'P3S2-15' 'candidates hold only allowlisted values: no HSTS key, IOC host, time, SID, user or path' ($h15bad.Count -eq 0) (($h15bad | Sort-Object -Unique) -join ',')

# ================================================================== UB5-C1A: internal HSTS coverage conversion (method C, C1-a; NOT connected)
# Get-HstsCoverageCandidates is called here only. Contract G1..G6 (owner-approved): collection / copy / phase / analysis /
# IOC coverage evaluated separately, worst wins, unknown never complete; fully analysed absent / noncanonical_only ->
# indeterminate / complete / none / unknown with ioc_state kept apart; CoreCoverage = conservative merge over every
# collected alias x 3 variants. Synthetic Assess inputs only (the builder path and its X level are unchanged).
$ubCom = 'HSTS_INSIGHTJS_COM'; $ubAna = 'HSTS_ANALYTICS_INSIGHTJS_COM'
$script:UbIocStatesT = @('canonical_present', 'noncanonical_only', 'absent', 'unknown', 'not_analysed')   # G4 allowlist (typed from the contract)
function Get-UB { param($V) return (& (Get-Module B0ToAssess) { param($m) Get-HstsCoverageCandidates $m } $V.M) }
function Get-UBF { param($U, [string]$Code, [string]$Variant = 'nikke_launcher', [string]$Alias = 'current') return @($U.Findings | Where-Object { ($_.finding_code -ceq $Code) -and ($_.variant -ceq $Variant) -and ($_.alias -ceq $Alias) })[0] }
function Get-UBD { param($U, [string]$Variant = 'nikke_launcher', [string]$Src = 'SID_ALIAS_01') return @($U.Diagnostics | Where-Object { ($_.variant -ceq $Variant) -and ($_.source_id -ceq $Src) })[0] }
function Format-UBF { param($X) if ($null -eq $X) { return 'none' }; $f = $X.finding; return ('{0}:{1}/{2}/{3}/{4}/{5} st={6}' -f $X.finding_code, $f.finding_status, $f.evidence_grade, $f.proposition_status, $f.coverage_status, $f.coverage_reason, $X.ioc_state) }
function Test-UBF { param($X, [string]$Fs, [string]$Cs, [string]$Cr, [string]$Ps)
    return (($null -ne $X) -and ($X.finding.finding_status -ceq $Fs) -and ($X.finding.coverage_status -ceq $Cs) -and ((-not $Cr) -or ($X.finding.coverage_reason -ceq $Cr)) -and ($X.finding.proposition_status -ceq $Ps)) }
function Format-UBC { param($U) return ('core=' + $U.CoreCoverage.Status + '/' + $U.CoreCoverage.Reason) }
function New-UbCase { param([string]$Id, [string]$Text) $C = New-FixStandard (New-Work $Id); if ($Text) { Set-P3Hsts $C $Text }; return $C }

$uA = Get-UB $pN
$uA1 = Get-UBF $uA $ubCom; $uA2 = Get-UBF $uA $ubAna
Check 'UB5-C1A-01' 'v2 fully analysed, both IOC keys absent: indeterminate / complete / none / unknown (never not_detected), ioc_state absent' ((Test-UBF $uA1 'indeterminate' 'complete' 'none' 'unknown') -and (Test-UBF $uA2 'indeterminate' 'complete' 'none' 'unknown') -and ($uA1.ioc_state -ceq 'absent') -and ($uA2.ioc_state -ceq 'absent') -and ($null -eq $uA1.finding.evidence_grade)) ((Format-UBF $uA1) + ' | ' + (Format-UBF $uA2))

$uN = Get-UB $pC; $uN2 = Get-UBF $uN $ubAna
# ST-13B (G-S2-ON, owner-approved C1-a change): a complete search whose IOC bytes come only from non-canonical keys is not
# conclusive -> indeterminate / partial / format_unparsed (was indeterminate / complete / none); never a positive.
Check 'UB5-C1A-02' 'v2 fully analysed, noncanonical_only (P3 IOC coverage complete): ST-13B indeterminate / partial / format_unparsed / unknown (search not conclusive, never a positive or a negative), ioc_state noncanonical_only kept apart from absent' ((Test-UBF $uN2 'indeterminate' 'partial' 'format_unparsed' 'unknown') -and (-not $uN2.positive) -and ($uN2.ioc_state -ceq 'noncanonical_only') -and ((Get-UBF $uN $ubCom).ioc_state -ceq 'absent')) (Format-UBF $uN2)

$uC = Get-UB $qC; $uC1 = Get-UBF $uC $ubCom
Check 'UB5-C1A-03' 'insightjs.com canonical positive: detected E2 / suspected, complete / none on a normal analysis, ioc_state canonical_present; the analytics key stays indeterminate / complete (absent)' ((Test-UBF $uC1 'detected' 'complete' 'none' 'suspected') -and ($uC1.finding.evidence_grade -ceq 'E2') -and $uC1.positive -and ($uC1.ioc_state -ceq 'canonical_present') -and (Test-UBF (Get-UBF $uC $ubAna) 'indeterminate' 'complete' 'none' 'unknown')) ((Format-UBF $uC1) + ' | ' + (Format-UBF (Get-UBF $uC $ubAna)))

# synthetic Assess inputs: x0_phase1_contact.json scope (every X0 precondition) + the C1-a candidates of the default variant
$ubFx = [IO.File]::ReadAllText((Join-Path $RepoRoot 'assess\tests\fixtures\x0_phase1_contact.json'), [Text.Encoding]::UTF8)
function New-UbX0 { param($Findings) $o = (ConvertFrom-NikkeAssessJson $ubFx).input; $keep = @($o.findings | Where-Object { $_.finding_code -ceq 'K2F_AGENT_STATE_KEY_VALID' }); $o.findings = @($keep + @($Findings)); return $o }
function Get-UbDefault { param($U) return @($U.Findings | Where-Object { $_.variant -ceq 'nikke_launcher' } | ForEach-Object { $_.finding }) }
function Get-UbP { param($Out, [string]$P) return [string](@($Out.propositions | Where-Object { $_.proposition -ceq $P })[0].proposition_status) }
$uAo = Invoke-NikkeAssess -InputObject (New-UbX0 (Get-UbDefault (Get-UB $qA))) -Ledger $Ledger
$uA4 = Get-UBF (Get-UB $qA) $ubAna
Check 'UB5-C1A-04' 'analytics canonical positive: detected E2 / suspected; synthetic Assess (all X0 preconditions met, no stronger later finding) -> XU / suspicious_unresolved, c2_contact suspected' ((Test-UBF $uA4 'detected' 'complete' 'none' 'suspected') -and ($uA4.finding.evidence_grade -ceq 'E2') -and ($uAo.input_rejected_count -eq 0) -and ($uAo.exfiltration_level -ceq 'XU') -and ($uAo.assessment_reason -ceq 'suspicious_unresolved') -and ((Get-UbP $uAo 'c2_contact') -ceq 'suspected')) ((Format-UBF $uA4) + ' assess=' + $uAo.exfiltration_level + '/' + $uAo.assessment_reason)

$uP = Get-UB $pP; $uPp = @($uP.Findings | Where-Object { $_.positive })
Check 'UB5-C1A-05' 'both IOC keys canonical: two detected candidates (one per code, default variant only), every alias x variant x code exactly once' (($uPp.Count -eq 2) -and (@($uPp | ForEach-Object { $_.finding_code } | Sort-Object -Unique).Count -eq 2) -and ($uP.Findings.Count -eq 6) -and (@($uP.Findings | ForEach-Object { $_.alias + '|' + $_.variant + '|' + $_.finding_code } | Sort-Object -Unique).Count -eq 6)) ((@($uPp | ForEach-Object { Format-UBF $_ }) -join ' | '))

$uO = Get-UB $pO
Check 'UB5-C1A-06' 'insightjs.org only: no formal candidate for it (findings hold only the two ledger IOC codes, none positive); the diagnostic keeps the U-P3-02 state canonical_present' ((@($uO.Findings | Where-Object { $_.positive }).Count -eq 0) -and (@($uO.Findings | Where-Object { @($ubCom, $ubAna) -cnotcontains $_.finding_code }).Count -eq 0) -and ((Get-UBD $uO).ioc_state['U_P3_02_DIAGNOSTIC_CANDIDATE'] -ceq 'canonical_present')) ((Get-UBD $uO).ioc_state['U_P3_02_DIAGNOSTIC_CANDIDATE'])

$u07 = Get-UBF (Get-UB $pE2) $ubCom
Check 'UB5-C1A-07' 'valid positive before the entry limit: positive kept, detected partial / limit_reached' ($u07.positive -and (Test-UBF $u07 'detected' 'partial' 'limit_reached' 'suspected')) (Format-UBF $u07)
$u08 = Get-UBF (Get-UB $pB.badhost) $ubCom
Check 'UB5-C1A-08' 'valid positive + invalid host in another entry: positive kept, detected partial / format_unparsed' ($u08.positive -and (Test-UBF $u08 'detected' 'partial' 'format_unparsed' 'suspected')) (Format-UBF $u08)
$u09 = Get-UB $pD1; $u09c = Get-UBF $u09 $ubCom
Check 'UB5-C1A-09' 'invalid (duplicated) host, match not established: no positive, never complete (indeterminate / partial / format_unparsed)' ((-not $u09c.positive) -and (Test-UBF $u09c 'indeterminate' 'partial' 'format_unparsed' 'unknown') -and ($u09c.ioc_state -ceq 'unknown')) (Format-UBF $u09c)

# UB5-C1A-10 / 11: P3 result outside the contract (model-level change, restored afterwards)
$r10 = $pP.M.TransportSecurity.Items[0].Result; $i10 = $r10.Ioc['insightjs_com']; $k10 = @{ Coverage = $i10.Coverage; CoverageGaps = $i10.CoverageGaps }
try {
    $i10.Coverage = 'partial'; $i10.CoverageGaps = @('SOME_NEW_GAP'); $u10 = Get-UBF (Get-UB $pP) $ubCom
    $i10.Coverage = 'complete'; $i10.CoverageGaps = @('ENTRY_LIMIT_REACHED'); $u11 = Get-UBF (Get-UB $pP) $ubCom
}
finally { $i10.Coverage = $k10.Coverage; $i10.CoverageGaps = $k10.CoverageGaps }
Check 'UB5-C1A-10' 'unknown CoverageGaps code on a canonical key: no positive, indeterminate / error / parser_error' ((-not $u10.positive) -and (Test-UBF $u10 'indeterminate' 'error' 'parser_error' 'unknown')) (Format-UBF $u10)
Check 'UB5-C1A-11' 'IOC coverage complete with gaps (contract contradiction): no positive, indeterminate / error / parser_error; restored model positive again' ((-not $u11.positive) -and (Test-UBF $u11 'indeterminate' 'error' 'parser_error' 'unknown') -and (Get-UBF (Get-UB $pP) $ubCom).positive) (Format-UBF $u11)

$C = New-UbCase 'UB5-12' (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ (Get-TsFxNonCanonical $script:TsFxIoc.analytics))), (New-TsFxEntry '123'))); $u12v = Invoke-C0 (Complete-R1A $C) -Id 'UB5-12'
$u12 = Get-UBF (Get-UB $u12v) $ubAna
Check 'UB5-C1A-12' 'noncanonical_only with a partial analysis (invalid host next to it): indeterminate / partial / unknown (format_unparsed), ioc_state noncanonical_only' ((Test-UBF $u12 'indeterminate' 'partial' 'format_unparsed' 'unknown') -and ($u12.ioc_state -ceq 'noncanonical_only')) (Format-UBF $u12)

$u13 = Get-UBF (Get-UB $qL) $ubCom
Check 'UB5-C1A-13' 'unverified legacy format holding a canonical key: no positive, not complete -> indeterminate / unsupported / format_unparsed (ioc_state canonical_present only as a diagnostic)' ((-not $u13.positive) -and (Test-UBF $u13 'indeterminate' 'unsupported' 'format_unparsed' 'unknown') -and ($u13.ioc_state -ceq 'canonical_present')) (Format-UBF $u13)
$u14 = Get-UBF (Get-UB $pB.broken) $ubCom; $u14v = Get-UBF (Get-UB $pB.ver3) $ubCom
Check 'UB5-C1A-14' 'broken JSON (P3 parse failure): indeterminate / error / parser_error; unsupported version (UB5-R01): unsupported / format_unparsed, the version detail kept as diagnostic analysis_detail unsupported_version only' ((Test-UBF $u14 'indeterminate' 'error' 'parser_error' 'unknown') -and (Test-UBF $u14v 'indeterminate' 'unsupported' 'format_unparsed' 'unknown') -and ((Get-UBD (Get-UB $pB.ver3)).analysis_detail -ceq 'unsupported_version') -and ((Get-UBD (Get-UB $pB.broken)).analysis_detail -ceq 'parse_failed')) ((Format-UBF $u14) + ' | ' + (Format-UBF $u14v) + ' ' + (Get-UBD (Get-UB $pB.ver3)).analysis_detail)
$u15 = Get-UBF (Get-UB $pE1) $ubCom
Check 'UB5-C1A-15' 'entry limit before the IOC key: no positive, indeterminate / partial / limit_reached' ((-not $u15.positive) -and (Test-UBF $u15 'indeterminate' 'partial' 'limit_reached' 'unknown')) (Format-UBF $u15)

$u16 = Get-UB $pX; $u16f = Get-UBF $u16 $ubCom
Check 'UB5-C1A-16' 'no HSTS collection record and no copy: not_collected / collection_unavailable, ioc_state not_analysed, variant_state not_collected (other stores of the variant exist)' ((Test-UBF $u16f 'indeterminate' 'not_collected' 'collection_unavailable' 'unknown') -and ($u16f.ioc_state -ceq 'not_analysed') -and ((Get-UBD $u16).variant_state -ceq 'not_collected')) ((Format-UBF $u16f) + ' ' + (Get-UBD $u16).variant_state)

$C = New-FixStandard (New-Work 'UB5-17'); $keep = @($C.Manifest | Where-Object { $_.category -cne 'current_nikke_launcher_hsts' }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
$C.Coverage['current_nikke_launcher_hsts'] = 'missing'; $u17v = Invoke-C0 (Complete-R1A $C) -Id 'UB5-17'
$u17 = Get-UB $u17v; $u17f = Get-UBF $u17 $ubCom
Check 'UB5-C1A-17' 'present variant (LevelDB / Code Cache copies) with the HSTS file explicitly missing: missing / source_missing, variant_state hsts_file_missing_in_present_variant (no not_applicable)' ((Test-UBF $u17f 'indeterminate' 'missing' 'source_missing' 'unknown') -and ((Get-UBD $u17).variant_state -ceq 'hsts_file_missing_in_present_variant')) ((Format-UBF $u17f) + ' ' + (Get-UBD $u17).variant_state)

$C = New-FixStandard (New-Work 'UB5-18'); foreach ($s in @('hsts', 'Local_Storage_leveldb', 'Code_Cache_js', 'Cache')) { [void]$C.Coverage.Remove('current_nikke_launcher_google_' + $s) }
$u18v = Invoke-C0 (Complete-R1A $C) -Id 'UB5-18'
$u18a = Get-UB $pS; $u18b = Get-UB $u18v
$u18fa = Get-UBF $u18a $ubCom 'nikke_launcher_google'; $u18fb = Get-UBF $u18b $ubCom 'nikke_launcher_google'
$u18vo = Get-VO $pS.Rep 'nikke_launcher_google'
Check 'UB5-C1A-18' 'variant not observed (R1-a not_observed_in_collected_scope) is no proof of absence: collector record missing -> missing / source_missing; no record at all -> not_collected / collection_unavailable; both variant_not_observed, never complete or not_applicable' (($u18vo.observed_state -ceq 'not_observed_in_collected_scope') -and (Test-UBF $u18fa 'indeterminate' 'missing' 'source_missing' 'unknown') -and (Test-UBF $u18fb 'indeterminate' 'not_collected' 'collection_unavailable' 'unknown') -and ((Get-UBD $u18a 'nikke_launcher_google').variant_state -ceq 'variant_not_observed') -and ((Get-UBD $u18b 'nikke_launcher_google').variant_state -ceq 'variant_not_observed') -and (@($u18a.Findings + $u18b.Findings | Where-Object { $_.finding.coverage_status -ceq 'not_applicable' }).Count -eq 0)) ((Format-UBF $u18fa) + ' | ' + (Format-UBF $u18fb))

$u19h = Get-UB $pH; $u19f = Get-UB $pF
Check 'UB5-C1A-19' 'manifest copy not RESOLVED (hash mismatch with IOC keys inside / copy missing): no positive, error / collection_unavailable, variant_state collection_failed' ((Test-UBF (Get-UBF $u19h $ubCom) 'indeterminate' 'error' 'collection_unavailable' 'unknown') -and (Test-UBF (Get-UBF $u19f $ubCom) 'indeterminate' 'error' 'collection_unavailable' 'unknown') -and (@($u19h.Findings | Where-Object { $_.positive }).Count -eq 0) -and ((Get-UBD $u19h).variant_state -ceq 'collection_failed')) ((Format-UBF (Get-UBF $u19h $ubCom)) + ' | ' + (Format-UBF (Get-UBF $u19f $ubCom)))

$C = New-FixStandard (New-Work 'UB5-20'); $keep = @($C.Manifest | Where-Object { $_.category -cne 'current_nikke_launcher_hsts' }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
[void](Add-FixEvidence $C 'current_nikke_launcher_hsts' 'profiles\current\nikke_launcher\tbs_cache\TransportSecurity' ([string]$C.Profiles[0].profile_path + '\AppData\Roaming\nikke_launcher\tbs_cache\TransportSecurity') $p3Neg -Unstable)
$u20v = Invoke-C0 (Complete-R1A $C) -Id 'UB5-20'; $u20 = Get-UB $u20v; $u20f = Get-UBF $u20 $ubCom
Check 'UB5-C1A-20' 'unstable copy (absent keys): complete forbidden -> indeterminate / partial / source_changed_during_scan' (Test-UBF $u20f 'indeterminate' 'partial' 'source_changed_during_scan' 'unknown') (Format-UBF $u20f)

$it21 = $pP.M.TransportSecurity.Items[0]; $dup21 = @{}; foreach ($k in @($it21.Keys)) { $dup21[$k] = $it21[$k] }
[void]$pP.M.TransportSecurity.Items.Add($dup21)
try { $u21 = Get-UB $pP } finally { $pP.M.TransportSecurity.Items.RemoveAt($pP.M.TransportSecurity.Items.Count - 1) }
$u21f = Get-UBF $u21 $ubCom
Check 'UB5-C1A-21' 'two analysed copies for one alias x variant: no positive, complete forbidden -> error / collection_unavailable (read_status multiple_copies)' ((-not $u21f.positive) -and (Test-UBF $u21f 'indeterminate' 'error' 'collection_unavailable' 'unknown') -and ((Get-UBD $u21).read_status -ceq 'multiple_copies')) (Format-UBF $u21f)

$u22t = Get-UB $qT; $u22g = Get-UB $pG1
$u22gf = Get-UBF $u22g $ubCom
Check 'UB5-C1A-22' 'case integrity broken (another copy changed) / case negatives not allowed: no complete except on a positive (positives kept as detected, CR-C0-01 / integrity gate rule); absent keys -> partial / collection_unavailable; CoreCoverage not complete' ((@($u22t.Findings | Where-Object { $_.positive }).Count -eq 2) -and (Test-UBF $u22gf 'indeterminate' 'partial' 'collection_unavailable' 'unknown') -and ($u22t.CoreCoverage.Status -cne 'complete') -and ($u22g.CoreCoverage.Status -cne 'complete') -and (@($u22t.Findings + $u22g.Findings | Where-Object { (-not $_.positive) -and ($_.finding.coverage_status -ceq 'complete') }).Count -eq 0)) ((Format-UBF $u22gf) + ' ' + (Format-UBC $u22t) + ' ' + (Format-UBC $u22g))

$C = New-UbCase 'UB5-23a' $p3Neg; $C.Phases['profile_priority'] = 'not_completed'; $u23av = Invoke-C0 (Complete-R1A $C) -Id 'UB5-23a' -ExpectRejections @('CASE_INTEGRITY_INCONSISTENT')   # spec 6.2: not aborted + a phase not completed is contradictory (existing Assess rule)
$C = New-FixStandard (New-Work 'UB5-23b') -O @{ ExtraProfiles = @(@{ Sid = $script:FixSidOther1; Path = 'C:\Users\OtherUser1' }) }
$C.IsAdmin = $true; $C.OtherProfilesRequested = $true; [void]$C.Coverage.Remove('other_profiles')
foreach ($v in @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')) { Set-FixVariantAbsent $C 'sid_1' $v }
$C.Coverage['temp_sid_1'] = 'captured_attempted'; $C.Temp['sid_1'] = @(); $C.Coverage['chrome_artifacts_sid_1'] = 'missing'
Add-FixComOther $C $script:FixSidOther1 $false
Set-P3Hsts $C $p3Neg; Set-P3Hsts $C $p3Neg -Alias 'sid_1' -ProfilePath 'C:\Users\OtherUser1'; $C.Phases['other_profiles'] = 'not_completed'
$u23bv = Invoke-C0 (Complete-R1A $C) -Id 'UB5-23b' -ExpectRejections @('CASE_INTEGRITY_INCONSISTENT')
$u23a = Get-UBF (Get-UB $u23av) $ubCom; $u23b = Get-UB $u23bv
Check 'UB5-C1A-23' 'RESOLVED copy but the explicit phase not completed: current (profile_priority) -> partial / collection_unavailable; other alias (other_profiles) -> partial / collection_unavailable while the current alias stays complete' ((Test-UBF $u23a 'indeterminate' 'partial' 'collection_unavailable' 'unknown') -and (Test-UBF (Get-UBF $u23b $ubCom 'nikke_launcher' 'sid_1') 'indeterminate' 'partial' 'collection_unavailable' 'unknown') -and (Test-UBF (Get-UBF $u23b $ubCom) 'indeterminate' 'complete' 'none' 'unknown')) ((Format-UBF $u23a) + ' | sid_1 ' + (Format-UBF (Get-UBF $u23b $ubCom 'nikke_launcher' 'sid_1')))

$C = New-UbCase 'UB5-24' $p3Neg; [void]$C.Phases.Remove('profile_priority'); $u24v = Invoke-C0 (Complete-R1A $C) -Id 'UB5-24' -ExpectRejections @('CASE_INTEGRITY_INCONSISTENT')
$u24 = Get-UBF (Get-UB $u24v) $ubCom
Check 'UB5-C1A-24' 'no record of the target phase (RESOLVED copy): partial / collection_unavailable' (Test-UBF $u24 'indeterminate' 'partial' 'collection_unavailable' 'unknown') (Format-UBF $u24)

$C = New-UbCase 'UB5-25a' $p3Neg; $C.PrivateText['collector_runtime.json'] = '{ not json'; $u25av = Invoke-C0 (Complete-R1A $C) -Id 'UB5-25a' -ExpectRejections @('CASE_INTEGRITY_INCONSISTENT')
$C = New-UbCase 'UB5-25b' $p3Neg; $C.Aborted = $true; Add-FixIssue $C 'collection_interrupted' 'collector'; $u25bv = Invoke-C0 (Complete-R1A $C) -Id 'UB5-25b'
$u25a = Get-UBF (Get-UB $u25av) $ubCom; $u25b = Get-UBF (Get-UB $u25bv) $ubCom
Check 'UB5-C1A-25' 'runtime record invalid -> error / collection_unavailable; collector interrupted (phases completed, copy RESOLVED) -> not complete (partial / collection_unavailable at least)' ((Test-UBF $u25a 'indeterminate' 'error' 'collection_unavailable' 'unknown') -and ($u25b.finding.coverage_status -cne 'complete') -and (@('partial', 'error') -ccontains $u25b.finding.coverage_status) -and ($u25b.finding.coverage_reason -ceq 'collection_unavailable')) ((Format-UBF $u25a) + ' | ' + (Format-UBF $u25b))

$C = New-UbCase 'UB5-26f' $p3Neg; Set-P3Hsts $C $p3Neg -Variant 'nikke_launcher_google'; Set-P3Hsts $C $p3Neg -Variant 'nikke_launcher_hmt'; $u26fv = Invoke-C0 (Complete-R1A $C) -Id 'UB5-26f'
$C = New-UbCase 'UB5-26o' $p3Neg; Set-P3Hsts $C $p3Neg -Variant 'nikke_launcher_google'; $u26ov = Invoke-C0 (Complete-R1A $C) -Id 'UB5-26o'
$C = New-UbCase 'UB5-26n' $p3Neg; Set-P3Hsts $C $p3Neg -Variant 'nikke_launcher_hmt'; foreach ($s in @('hsts', 'Local_Storage_leveldb', 'Code_Cache_js', 'Cache')) { [void]$C.Coverage.Remove('current_nikke_launcher_google_' + $s) }
$u26nv = Invoke-C0 (Complete-R1A $C) -Id 'UB5-26n'
$u26f = Get-UB $u26fv; $u26o = Get-UB $u26ov; $u26n = Get-UB $u26nv
$u26off = Get-Core (Invoke-P3OffBuild $u26fv.M).AssessInput 'transport_security'
Check 'UB5-C1A-26' 'CoreCoverage (conservative merge over 3 variants): all three fully analysed -> complete / none; one variant missing -> missing / source_missing; two analysed + one variant without any record -> not_collected / collection_unavailable; the builder core_sources.transport_security is the CoreCoverage with HSTS on (production, G-S2-ON) and unsupported/not_implemented with HSTS off (explicit OFF build)' (($u26f.CoreCoverage.Status -ceq 'complete') -and ($u26f.CoreCoverage.Reason -ceq 'none') -and ($u26o.CoreCoverage.Status -ceq 'missing') -and ($u26o.CoreCoverage.Reason -ceq 'source_missing') -and ($u26n.CoreCoverage.Status -ceq 'not_collected') -and ($u26n.CoreCoverage.Reason -ceq 'collection_unavailable') -and ((Get-Core $u26fv.In 'transport_security') -ceq 'complete/none') -and ((Get-Core $u26ov.In 'transport_security') -ceq 'missing/source_missing') -and ($u26off -ceq 'unsupported/not_implemented')) ((Format-UBC $u26f) + ' ' + (Format-UBC $u26o) + ' ' + (Format-UBC $u26n) + ' builder=' + (Get-Core $u26fv.In 'transport_security') + ' off=' + $u26off)

# ------------------------------------------------------------------ UB5-R01: format vs. analysis error (review fix)
# well-formed JSON of an unrecognised structure / unsupported version -> unsupported / format_unparsed; broken data / parser
# failure -> error / parser_error; recognised v2 with some invalid entries -> partial / format_unparsed. Classes the R01 table
# does not decide uniquely (v2_without_sts, v2_sts_not_list, version_invalid) stay fail closed (error / parser_error, UB5-U03).
$ubR1 = [ordered]@{
    root_array = '[1]'; non_object_values = '{"a":1}'; dup_top_keys = '{"version":2,"version":2,"sts":[]}'
    version_invalid = '{"version":"2","sts":[]}'; v2_without_sts = '{"version":2}'; v2_sts_not_list = '{"version":2,"sts":{}}'; nul = ('{"sts":[' + [char]0 + ']}')
}
$ubR1v = [ordered]@{}; foreach ($k in $ubR1.Keys) { $ubR1v[$k] = Invoke-C0 (Complete-R1A (New-UbCase ('UB5-R01' + $k) $ubR1[$k])) -Id ('UB5-R01' + $k) }
function Format-UBR { param($V) $u = Get-UB $V; $d = Get-UBD $u; return ((Format-UBF (Get-UBF $u $ubCom)) + ' detail=' + $d.analysis_detail) }
function Test-UBR { param($V, [string]$Cs, [string]$Cr, [string]$Detail) $u = Get-UB $V; $x = Get-UBF $u $ubCom
    return ((-not $x.positive) -and (Test-UBF $x 'indeterminate' $Cs $Cr 'unknown') -and ((Get-UBD $u).analysis_detail -ceq $Detail)) }
Check 'UB5-R01-01' 'well-formed JSON, unknown_structure (root array / object of non-object values): unsupported / format_unparsed' ((Test-UBR $ubR1v.root_array 'unsupported' 'format_unparsed' 'unknown_structure') -and (Test-UBR $ubR1v.non_object_values 'unsupported' 'format_unparsed' 'unknown_structure')) ((Format-UBR $ubR1v.root_array) + ' | ' + (Format-UBR $ubR1v.non_object_values))
Check 'UB5-R01-02' 'well-formed JSON, empty_object: unsupported / format_unparsed' (Test-UBR $pB.empty 'unsupported' 'format_unparsed' 'empty_object') (Format-UBR $pB.empty)
Check 'UB5-R01-03' 'unsupported version: unsupported / format_unparsed (no unsupported_version coverage reason; diagnostic only)' ((Test-UBR $pB.ver3 'unsupported' 'format_unparsed' 'unsupported_version') -and (@((Get-UB $pB.ver3).Findings | Where-Object { $_.finding.coverage_reason -ceq 'unsupported_version' }).Count -eq 0)) (Format-UBR $pB.ver3)
Check 'UB5-R01-04' 'broken data: JSON parse failure and NUL bytes in the copy -> error / parser_error' ((Test-UBR $pB.broken 'error' 'parser_error' 'parse_failed') -and (Test-UBR $ubR1v.nul 'error' 'parser_error' 'nul_present')) ((Format-UBR $pB.broken) + ' | ' + (Format-UBR $ubR1v.nul))
Check 'UB5-R01-05' 'recognised v2 with some invalid entries: partial / format_unparsed (canonical positive kept on its own entry; an unestablished match is never complete)' ($u08.positive -and (Test-UBF $u08 'detected' 'partial' 'format_unparsed' 'suspected') -and (Test-UBF $u12 'indeterminate' 'partial' 'format_unparsed' 'unknown') -and ((Get-UBD (Get-UB $u12v)).analysis_detail -ceq 'v2')) ((Format-UBF $u08) + ' | ' + (Format-UBF $u12))
Check 'UB5-R01-06' 'not uniquely classified by R01 (reported as UB5-U03, no guess): duplicate top-level keys are unknown_structure in P3 -> unsupported / format_unparsed; v2_without_sts / v2_sts_not_list / version_invalid kept fail closed error / parser_error; none complete' ((Test-UBR $ubR1v.dup_top_keys 'unsupported' 'format_unparsed' 'unknown_structure') -and (Test-UBR $ubR1v.v2_without_sts 'error' 'parser_error' 'v2_without_sts') -and (Test-UBR $ubR1v.v2_sts_not_list 'error' 'parser_error' 'v2_sts_not_list') -and (Test-UBR $ubR1v.version_invalid 'error' 'parser_error' 'version_invalid')) ((@('dup_top_keys', 'v2_without_sts', 'v2_sts_not_list', 'version_invalid') | ForEach-Object { $_ + '=' + (Format-UBR $ubR1v[$_]) }) -join ' | ')

# ------------------------------------------------------------------ UB5-R02: explicit collector record without a manifest entry
$ubR2 = [ordered]@{}
foreach ($val in @('partial_budget', 'partial_depth', 'partial_unreadable', 'unsafe_overlap', 'unsafe_path', 'unexpected_value')) {
    $C = New-FixStandard (New-Work ('UB5-R02' + $val)); $keep = @($C.Manifest | Where-Object { $_.category -cne 'current_nikke_launcher_hsts' }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }
    $C.Coverage['current_nikke_launcher_hsts'] = $val; $ubR2[$val] = Invoke-C0 (Complete-R1A $C) -Id ('UB5-R02' + $val)
}
foreach ($val in @('partial_budget', 'unexpected_value')) {   # explicit record next to a RESOLVED, fully analysed copy (absent keys)
    $C = New-UbCase ('UB5-R02r' + $val) $p3Neg; $C.Coverage['current_nikke_launcher_hsts'] = $val; $ubR2['resolved_' + $val] = Invoke-C0 (Complete-R1A $C) -Id ('UB5-R02r' + $val)
}
function Test-UBQ { param($V, [string]$Cs, [string]$Cr) $u = Get-UB $V; return ((Test-UBF (Get-UBF $u $ubCom) 'indeterminate' $Cs $Cr 'unknown') -and (Test-UBF (Get-UBF $u $ubAna) 'indeterminate' $Cs $Cr 'unknown') -and ((Get-UBD $u).hsts_coverage_status -ceq $Cs) -and ($u.CoreCoverage.Status -cne 'complete')) }
function Format-UBQ { param($V) $u = Get-UB $V; return ((Format-UBF (Get-UBF $u $ubCom)) + ' ' + (Format-UBC $u)) }
Check 'UB5-R02-01' 'no manifest entry, collector partial_budget / partial_depth: partial / limit_reached (not not_collected)' ((Test-UBQ $ubR2.partial_budget 'partial' 'limit_reached') -and (Test-UBQ $ubR2.partial_depth 'partial' 'limit_reached')) ((Format-UBQ $ubR2.partial_budget) + ' | ' + (Format-UBQ $ubR2.partial_depth))
Check 'UB5-R02-02' 'no manifest entry, collector partial_unreadable: partial / collection_unavailable' (Test-UBQ $ubR2.partial_unreadable 'partial' 'collection_unavailable') (Format-UBQ $ubR2.partial_unreadable)
Check 'UB5-R02-03' 'no manifest entry, collector unsafe_overlap / unsafe_path: error / collection_unavailable' ((Test-UBQ $ubR2.unsafe_overlap 'error' 'collection_unavailable') -and (Test-UBQ $ubR2.unsafe_path 'error' 'collection_unavailable')) ((Format-UBQ $ubR2.unsafe_overlap) + ' | ' + (Format-UBQ $ubR2.unsafe_path))
Check 'UB5-R02-04' 'no record and no entry: not_collected / collection_unavailable (unchanged); explicit missing: missing / source_missing (unchanged)' ((Test-UBF $u16f 'indeterminate' 'not_collected' 'collection_unavailable' 'unknown') -and (Test-UBF $u17f 'indeterminate' 'missing' 'source_missing' 'unknown')) ((Format-UBF $u16f) + ' | ' + (Format-UBF $u17f))
Check 'UB5-R02-05' 'unknown collector value is never complete: without an entry -> partial / collection_unavailable; next to a RESOLVED fully analysed copy -> partial / collection_unavailable (absent keys not complete)' ((Test-UBQ $ubR2.unexpected_value 'partial' 'collection_unavailable') -and (Test-UBQ $ubR2.resolved_unexpected_value 'partial' 'collection_unavailable')) ((Format-UBQ $ubR2.unexpected_value) + ' | ' + (Format-UBQ $ubR2.resolved_unexpected_value))
Check 'UB5-R02-06' 'explicit partial_budget next to a RESOLVED copy: worst wins -> partial / limit_reached' (Test-UBQ $ubR2.resolved_partial_budget 'partial' 'limit_reached') (Format-UBQ $ubR2.resolved_partial_budget)
$ubR2b = @(); $ubR2c = @()
foreach ($k in $ubR2.Keys) {
    [void](Get-UB $ubR2[$k]); $ub = ConvertTo-NikkeAssessInput -Model $ubR2[$k].M
    $ubR2c += ($k + '=' + (Get-Core $ub.AssessInput 'transport_security'))
    if ((Get-Core $ub.AssessInput 'transport_security') -cne (Get-Core $ubR2[$k].In 'transport_security')) { $ubR2b += $k }
    if (@($ub.AssessInput.findings | Where-Object { ($hcCodes -ccontains $_.finding_code) -and ($_.finding_status -cne 'indeterminate') }).Count -gt 0) { $ubR2b += ($k + ':hsts') }
}
Check 'UB5-R02-07' 'C1-a only (Get-FileCov unchanged): after the conversion the builder core_sources.transport_security equals its own value and the builder HSTS findings stay indeterminate (old/new identity: b950914 comparison)' ($ubR2b.Count -eq 0) ((@($ubR2b) + @($ubR2c)) -join ',')

# ------------------------------------------------------------------ UB5-R04 / R05 / R06: binding and IOC contract (model-level, restored)
function Get-UbItemIdx { param($V) $l = $V.M.TransportSecurity.Items; for ($n = 0; $n -lt $l.Count; $n++) { if (($l[$n].Alias -ceq 'current') -and ($l[$n].Variant -ceq 'nikke_launcher')) { return $n } }; return -1 }
function Get-UbHstsEntry { param($V) return @($V.M.Manifest.Entries | Where-Object { $_.Category -ceq 'current_nikke_launcher_hsts' })[0] }
function Test-UbNoComplete { param($U) return (@($U.Findings | Where-Object { ($_.alias -ceq 'current') -and ($_.variant -ceq 'nikke_launcher') -and ($_.finding.coverage_status -ceq 'complete') }).Count -eq 0) }

# UB5-R04-01: RESOLVED copy but no P3 item
$r4i = Get-UbItemIdx $pN; $r4it = $pN.M.TransportSecurity.Items[$r4i]; $u4 = $null
try { $pN.M.TransportSecurity.Items.RemoveAt($r4i); $u4 = Get-UB $pN }
finally { $pN.M.TransportSecurity.Items.Insert($r4i, $r4it) }
$u4ok = Test-UBF (Get-UBF (Get-UB $pN) $ubCom) 'indeterminate' 'complete' 'none' 'unknown'
Check 'UB5-R04-01' 'RESOLVED HSTS copy but 0 P3 items: complete forbidden -> both candidates indeterminate / error / parser_error, analysis_detail analysis_result_missing, CoreCoverage not complete; no record / explicit missing unchanged (UB5-R02-04); restored model complete again' ((Test-UBF (Get-UBF $u4 $ubCom) 'indeterminate' 'error' 'parser_error' 'unknown') -and (Test-UBF (Get-UBF $u4 $ubAna) 'indeterminate' 'error' 'parser_error' 'unknown') -and ((Get-UBD $u4).analysis_detail -ceq 'analysis_result_missing') -and ($u4.CoreCoverage.Status -cne 'complete') -and $u4ok -and (Test-UBF $u16f 'indeterminate' 'not_collected' 'collection_unavailable' 'unknown') -and (Test-UBF $u17f 'indeterminate' 'missing' 'source_missing' 'unknown')) ((Format-UBF (Get-UBF $u4 $ubCom)) + ' detail=' + (Get-UBD $u4).analysis_detail + ' ' + (Format-UBC $u4) + ' restored=' + $u4ok)

# UB5-R05-01: P3 EntryIndex points at another manifest entry
$r5i = Get-UbItemIdx $qC; $r5it = $qC.M.TransportSecurity.Items[$r5i]; $r5k = $r5it.EntryIndex; $u5 = $null
$r5o = @($qC.M.Manifest.Entries | Where-Object { $_.Category -cne 'current_nikke_launcher_hsts' })[0].Index
try { $r5it.EntryIndex = $r5o; $u5 = Get-UB $qC }
finally { $r5it.EntryIndex = $r5k }
$u5ok = (Get-UBF (Get-UB $qC) $ubCom).positive
Check 'UB5-R05-01' 'P3 EntryIndex differs from the HSTS manifest entry: no positive, complete forbidden (error / parser_error, analysis_detail analysis_binding_mismatch); restored model positive again' ((@($u5.Findings | Where-Object { $_.positive }).Count -eq 0) -and (Test-UbNoComplete $u5) -and (Test-UBF (Get-UBF $u5 $ubCom) 'indeterminate' 'error' 'parser_error' 'unknown') -and ((Get-UBD $u5).analysis_detail -ceq 'analysis_binding_mismatch') -and $u5ok) ((Format-UBF (Get-UBF $u5 $ubCom)) + ' detail=' + (Get-UBD $u5).analysis_detail + ' restored=' + $u5ok)

# UB5-R05-02: two manifest entries in the same HSTS category (one P3 item); variant presence needs a RESOLVED copy
$u52 = @{}
foreach ($k in @('neg', 'pos')) {
    $V = $pN; if ($k -ceq 'pos') { $V = $qC }
    $e0 = Get-UbHstsEntry $V; $dup = $e0.Clone(); $dup.Index = [int]$e0.Index + 100000
    try { [void]$V.M.Manifest.Entries.Add($dup); $u52[$k] = Get-UB $V }
    finally { $V.M.Manifest.Entries.Remove($dup) }
}
$u52ok = ((Test-UBF (Get-UBF (Get-UB $pN) $ubCom) 'indeterminate' 'complete' 'none' 'unknown') -and (Get-UBF (Get-UB $qC) $ubCom).positive)
$r5s = @($u17v.M.Manifest.Entries | Where-Object { ($_.Category -ceq 'current_nikke_launcher_Local_Storage_leveldb') -or ($_.Category -ceq 'current_nikke_launcher_Code_Cache_js') }); $r5st = @($r5s | ForEach-Object { $_.Status }); $u52v = $null
try { foreach ($e in $r5s) { $e.Status = 'HASH_MISMATCH' }; $u52v = (Get-UBD (Get-UB $u17v)).variant_state }
finally { for ($n = 0; $n -lt $r5s.Count; $n++) { $r5s[$n].Status = $r5st[$n] } }
Check 'UB5-R05-02' 'two HSTS manifest entries for one alias x variant: complete forbidden, no positive (error / collection_unavailable, analysis_detail multiple_manifest_entries); variant presence: other-store entries that are not RESOLVED do not make hsts_file_missing_in_present_variant (variant_not_observed); restored models unchanged' ((Test-UbNoComplete $u52.neg) -and (Test-UbNoComplete $u52.pos) -and (@($u52.pos.Findings | Where-Object { $_.positive }).Count -eq 0) -and ((Get-UBD $u52.neg).analysis_detail -ceq 'multiple_manifest_entries') -and (Test-UBF (Get-UBF $u52.neg $ubCom) 'indeterminate' 'error' 'collection_unavailable' 'unknown') -and ($r5s.Count -gt 0) -and ($u52v -ceq 'variant_not_observed') -and ((Get-UBD $u17).variant_state -ceq 'hsts_file_missing_in_present_variant') -and $u52ok) ((Format-UBF (Get-UBF $u52.neg $ubCom)) + ' | pos ' + (Format-UBF (Get-UBF $u52.pos $ubCom)) + ' detail=' + (Get-UBD $u52.neg).analysis_detail + ' vstate=' + $u52v + ' restored=' + $u52ok)

# UB5-R06-01: IOC Status unknown with Coverage complete and no gaps
$r6 = $pN.M.TransportSecurity.Items[(Get-UbItemIdx $pN)].Result.Ioc['insightjs_com']; $r6k = $r6.Status; $u6 = $null
try { $r6.Status = 'unknown'; $u6 = Get-UB $pN }
finally { $r6.Status = $r6k }
$u6ok = ((Test-UBF (Get-UBF (Get-UB $pN) $ubCom) 'indeterminate' 'complete' 'none' 'unknown') -and (Test-UBF $uA1 'indeterminate' 'complete' 'none' 'unknown') -and (Test-UBF $uN2 'indeterminate' 'partial' 'format_unparsed' 'unknown') -and $uC1.positive)
Check 'UB5-R06-01' 'IOC Status unknown + Coverage complete + no gaps: complete forbidden -> indeterminate / error / parser_error; absent complete, noncanonical_only partial / format_unparsed (ST-13B) and the canonical positive unchanged; restored model complete again' ((Test-UBF (Get-UBF $u6 $ubCom) 'indeterminate' 'error' 'parser_error' 'unknown') -and (-not (Get-UBF $u6 $ubCom).positive) -and $u6ok) ((Format-UBF (Get-UBF $u6 $ubCom)) + ' unchanged=' + $u6ok)

# UB5-C1A-27: regression - the builder path is untouched and the conversion has no side effect
$ubAll = @($qAll + @($u12v, $u17v, $u18v, $u20v, $u23av, $u23bv, $u24v, $u25av, $u25bv, $u26fv, $u26ov, $u26nv) + @($ubR1v.Values) + @($ubR2.Values))
$u27bad = @()
foreach ($v in $ubAll) {
    $before = Get-G4Json @($v.M.TransportSecurity, $v.M.Summary, @($v.M.Manifest.Entries | ForEach-Object { $_.Status }), $v.M.Runtime)
    $u = Get-UB $v
    $after = Get-G4Json @($v.M.TransportSecurity, $v.M.Summary, @($v.M.Manifest.Entries | ForEach-Object { $_.Status }), $v.M.Runtime)
    if ($before -cne $after) { $u27bad += 'model_changed' }
    $b = ConvertTo-NikkeAssessInput -Model $v.M
    if ((Get-G4Json $b.AssessInput) -cne (Get-G4Json $v.In)) { $u27bad += 'assess_input' }
    # G-S2-ON: the HSTS-off guarantee is checked on the explicit OFF build (production on: C1B-S1-02 / 12)
    if (@((Invoke-P3OffBuild $v.M).AssessInput.findings | Where-Object { ($hcCodes -ccontains $_.finding_code) -and ($_.finding_status -cne 'indeterminate') }).Count -gt 0) { $u27bad += 'builder_hsts' }
    if ((Get-Core $v.In 'transport_security') -cne (Get-Core $b.AssessInput 'transport_security')) { $u27bad += 'core' }
    foreach ($x in $u.Findings) {
        $f = $x.finding
        if ($f.finding_status -ceq 'not_detected') { $u27bad += 'not_detected' }
        if (@('E3', 'E4') -ccontains $f.evidence_grade) { $u27bad += 'grade' }
        if (($f.coverage_status -ceq 'complete') -and ($f.coverage_reason -cne 'none')) { $u27bad += 'complete_reason' }
        if (($f.coverage_status -ceq 'partial') -and ($f.coverage_reason -ceq 'none')) { $u27bad += 'partial_none' }
        if (($f.coverage_status -ceq 'complete') -and (-not $x.positive) -and (@('absent', 'noncanonical_only') -cnotcontains $x.ioc_state)) { $u27bad += ('complete_from_' + $x.ioc_state) }
        if ($script:UbIocStatesT -cnotcontains $x.ioc_state) { $u27bad += 'ioc_state' }
        if (($script:Enums['coverage_reason'] -cnotcontains $f.coverage_reason) -or ($script:Enums['coverage_status'] -cnotcontains $f.coverage_status)) { $u27bad += ('enum:' + $f.coverage_status + '/' + $f.coverage_reason) }
    }
    foreach ($c in @(@($u.Diagnostics | ForEach-Object { @($_.file_coverage_reason, $_.hsts_coverage_reason) }) + @($u.CoreCoverage.Reason))) { if ($script:Enums['coverage_reason'] -cnotcontains $c) { $u27bad += ('enum:' + $c) } }
    $u27bad += @(Test-SafeOutput @(@($u.Findings), @($u.Diagnostics), $u.CoreCoverage) | ForEach-Object { 'leak:' + $_ })
}
$u27ast = Get-BtaUnguarded 'Hsts|Ub'
Check 'UB5-C1A-27' 'regression (every scenario incl. UB5-R01 / R02): conversion has no side effect on the model; coverage values within the Assess input 0.2 enums; rebuilt Assess input identical; HSTS-off builder (explicit OFF build) HSTS findings indeterminate and core_sources.transport_security unchanged on rebuild; ConvertTo-NikkeAssessInput calls HSTS / UB5 functions only inside the connection-on branch (C1-b S1-02; connection off here); candidates never not_detected, E3+, complete with a reason, partial with none, complete from unknown / not_analysed; allowlisted output only' (($u27bad.Count -eq 0) -and ($u27ast.Count -eq 0)) ((($u27bad | Sort-Object -Unique) | Select-Object -First 8) -join ',')

$uX0 = Invoke-NikkeAssess -InputObject (New-UbX0 (Get-UbDefault $uC)) -Ledger $Ledger
$uXa = Invoke-NikkeAssess -InputObject (New-UbX0 (Get-UbDefault $uA)) -Ledger $Ledger
$uXf = Invoke-NikkeAssess -InputObject ((ConvertFrom-NikkeAssessJson $ubFx).input) -Ledger $Ledger
Check 'UB5-C1A-X0' 'synthetic Assess (x0_phase1_contact.json scope with every X0 precondition; fixture itself still X0 / MSG_X0_PHASE1_CONTACT): only the HSTS_INSIGHTJS_COM C1-a positive (E2 / suspected), analytics absent -> X0 / MSG_X0_PHASE1_CONTACT; both keys absent / fully analysed -> exposure and c2_contact stay unknown (no negative)' (($uXf.exfiltration_level -ceq 'X0') -and ($uXf.message_code -ceq 'MSG_X0_PHASE1_CONTACT') -and ($uX0.input_rejected_count -eq 0) -and ($uX0.exfiltration_level -ceq 'X0') -and ($uX0.message_code -ceq 'MSG_X0_PHASE1_CONTACT') -and ((Get-UbP $uX0 'exposure') -ceq 'suspected') -and ($uXa.input_rejected_count -eq 0) -and ((Get-UbP $uXa 'exposure') -ceq 'unknown') -and ((Get-UbP $uXa 'c2_contact') -ceq 'unknown')) ('com=' + $uX0.exfiltration_level + '/' + $uX0.message_code + ' absent=' + $uXa.exfiltration_level + '/' + $uXa.message_code + ' exposure=' + (Get-UbP $uXa 'exposure'))

# ================================================================== C1B-S1: UB5-C1-b Stage 1 (HSTS connection path)
# Invoke-C1 sets BOTH HSTS check plan states inside the module and restores the production states in finally.
# G-S2-ON: production is now both implemented (mode on, 0.1.10-q1; Analysis.hsts still not_implemented, never read).
# The off runs these checks compare against are explicit OFF builds (Invoke-C1 with awaiting_real_data x2).
$c1Codes = @('HSTS_INSIGHTJS_COM', 'HSTS_ANALYTICS_INSIGHTJS_COM')
function Get-C1States { return ((@(Get-NikkeB0CheckPlan | Where-Object { $c1Codes -ccontains $_.Code } | ForEach-Object { $_.Code + '=' + $_.State })) -join ',') }
$c1Orig = Get-C1States
$c1Saved = @{}; foreach ($x in @(Get-NikkeB0CheckPlan | Where-Object { $c1Codes -ccontains $_.Code })) { $c1Saved[$x.Code] = $x.State }
function Set-C1States { param([string]$Com, [string]$Ana) & (Get-Module B0ToAssess) { param($c, $a) foreach ($q in $script:CheckPlan) { if ($q.Code -ceq 'HSTS_INSIGHTJS_COM') { $q.State = $c } elseif ($q.Code -ceq 'HSTS_ANALYTICS_INSIGHTJS_COM') { $q.State = $a } } } $Com $Ana }
function Get-C1Mode { return (& (Get-Module B0ToAssess) { Get-HstsConnectionMode }) }
function Get-C1ModelJson { param($M) return (Get-G4Json @($M.TransportSecurity, $M.Summary, @($M.Manifest.Entries | ForEach-Object { [string]$_.Index + ':' + $_.Status + ':' + $_.Category }), $M.Runtime)) }
function Invoke-C1 {
    <# builder run with the given HSTS states (default: both implemented = connection on); states restored in finally #>
    param($V, [string]$Com = 'implemented', [string]$Ana = 'implemented')
    $mode = $null; $b = $null; $before = Get-C1ModelJson $V.M
    try { Set-C1States $Com $Ana; $mode = Get-C1Mode; $b = ConvertTo-NikkeAssessInput -Model $V.M }
    finally { Set-C1States $c1Saved['HSTS_INSIGHTJS_COM'] $c1Saved['HSTS_ANALYTICS_INSIGHTJS_COM'] }
    $o = Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger
    return @{ Mode = $mode; In = $b.AssessInput; Rep = $b.Report; Out = $o; ModelSame = ((Get-C1ModelJson $V.M) -ceq $before) }
}
function Get-C1H { param($In) return , @($In.findings | Where-Object { $c1Codes -ccontains $_.finding_code }) }
function Get-C1Exp {
    <# expected builder HSTS findings from the UB5-C1-a candidates, in builder order (code -> alias -> variant) #>
    param($U)
    $l = @(); foreach ($code in $c1Codes) { foreach ($x in @($U.Findings | Where-Object { $_.finding_code -ceq $code })) { $l += , @{ Variant = $x.variant; Alias = $x.alias; Code = $code; F = $x.finding } } }
    return , $l
}
function Get-C1Def { param($In, $U) $e = Get-C1Exp $U; $h = Get-C1H $In; $o = @(); for ($n = 0; $n -lt $e.Count; $n++) { if (($e[$n].Variant -ceq 'nikke_launcher') -and ($e[$n].Alias -ceq 'current') -and ($n -lt $h.Count)) { $o += , $h[$n] } }; return , $o }
function Get-C1F { param($In, $U, [string]$Code) return @((Get-C1Def $In $U) | Where-Object { $_.finding_code -ceq $Code })[0] }
function Format-C1F { param($F) if ($null -eq $F) { return 'none' }; return ('{0}:{1}/{2}/{3}/{4}/{5}' -f $F.finding_code, $F.finding_status, $F.evidence_grade, $F.proposition_status, $F.coverage_status, $F.coverage_reason) }
function Test-C1F { param($F, [string]$Fs, [string]$Cs, [string]$Cr, [string]$Ps) return (($null -ne $F) -and ($F.finding_status -ceq $Fs) -and ($F.coverage_status -ceq $Cs) -and ($F.coverage_reason -ceq $Cr) -and ($F.proposition_status -ceq $Ps)) }
function Get-C1Core { param($In) return (Get-Core $In 'transport_security') }
function Get-C1UCore { param($U) return ($U.CoreCoverage.Status + '/' + $U.CoreCoverage.Reason) }
$c1Bad = @('suspected', 'confirmed')

# C1B-S1-02: connection on - count, order, source_id, no duplicate (single alias and two aliases)
$c1o2 = @(); $c1o2d = @()
foreach ($v in @($pN, $u23bv)) {
    $u = Get-UB $v; $r = Invoke-C1 $v; $e = Get-C1Exp $u; $h = Get-C1H $r.In
    $na = @($u.Findings | ForEach-Object { $_.alias } | Sort-Object -Unique).Count
    if ($r.Mode -cne 'on') { $c1o2 += 'mode:' + $r.Mode }
    if (($h.Count -ne $e.Count) -or ($h.Count -ne ($na * 3 * 2))) { $c1o2 += ('count:' + $h.Count + '/' + $e.Count + '/' + ($na * 6)) }
    for ($n = 0; ($n -lt $h.Count) -and ($n -lt $e.Count); $n++) {
        if ((Get-G4Json $h[$n]) -cne (Get-G4Json $e[$n].F)) { $c1o2 += ('pos' + $n) }
        if ($h[$n].source_id -cne (& (Get-Module B0ToAssess) { param($m, $al) Get-SourceId @{ M = $m } $al } $v.M $e[$n].Alias)) { $c1o2 += ('sid' + $n) }
    }
    $keys = @($e | ForEach-Object { $_.Code + '|' + $_.Alias + '|' + $_.Variant }); if (@($keys | Sort-Object -Unique).Count -ne $keys.Count) { $c1o2 += 'dup' }
    $c1o2d += ('aliases=' + $na + ' hsts=' + $h.Count)
}
Check 'C1B-S1-02' 'connection on (both codes implemented, test only): the UB5-C1-a candidates reach the Assess input unchanged, in builder order code -> alias -> variant; count = aliases x 3 variants x 2 codes; source_id per alias; no duplicate' ($c1o2.Count -eq 0) ((@($c1o2) + @($c1o2d)) -join ',')

# C1B-S1-03: HSTS insightjs.com canonical positive
$c1r3 = Invoke-C1 $qC; $c1u3 = Get-UB $qC; $c1f3 = Get-C1F $c1r3.In $c1u3 'HSTS_INSIGHTJS_COM'
$c1det3 = @((Get-C1H $c1r3.In) | Where-Object { $_.finding_status -ceq 'detected' })
$c1x3 = Invoke-NikkeAssess -InputObject (New-UbX0 (Get-C1Def $c1r3.In $c1u3)) -Ledger $Ledger
Check 'C1B-S1-03' 'HSTS insightjs.com canonical positive (connection on): HSTS_INSIGHTJS_COM detected E2 / suspected (only detected HSTS finding), exposure suspected, no c2 / upload / exfiltration established; synthetic input with every other X0 precondition -> X0 / MSG_X0_PHASE1_CONTACT' ((Test-C1F $c1f3 'detected' 'complete' 'none' 'suspected') -and ($c1f3.evidence_grade -ceq 'E2') -and ($c1det3.Count -eq 1) -and ($c1r3.Out.input_rejected_count -eq 0) -and ((Get-UbP $c1r3.Out 'exposure') -ceq 'suspected') -and (@(@('c2_contact', 'upload_observed', 'exfiltration_content') | Where-Object { $c1Bad -ccontains (Get-UbP $c1r3.Out $_) }).Count -eq 0) -and ($c1x3.exfiltration_level -ceq 'X0') -and ($c1x3.message_code -ceq 'MSG_X0_PHASE1_CONTACT') -and ($c1x3.input_rejected_count -eq 0)) ((Format-C1F $c1f3) + ' builder=' + $c1r3.Out.exfiltration_level + ' synthetic=' + $c1x3.exfiltration_level + '/' + $c1x3.message_code)

# C1B-S1-04: analytics canonical positive
$c1r4 = Invoke-C1 $qA; $c1u4 = Get-UB $qA; $c1f4 = Get-C1F $c1r4.In $c1u4 'HSTS_ANALYTICS_INSIGHTJS_COM'
$c1x4 = Invoke-NikkeAssess -InputObject (New-UbX0 (Get-C1Def $c1r4.In $c1u4)) -Ledger $Ledger
Check 'C1B-S1-04' 'HSTS analytics.insightjs.com canonical positive (connection on): c2_contact suspected at E2 (never above), no upload / exfiltration established; synthetic X0 scope -> XU / suspicious_unresolved' ((Test-C1F $c1f4 'detected' 'complete' 'none' 'suspected') -and ($c1f4.evidence_grade -ceq 'E2') -and ((Get-UbP $c1r4.Out 'c2_contact') -ceq 'suspected') -and (@(@('upload_observed', 'exfiltration_content') | Where-Object { $c1Bad -ccontains (Get-UbP $c1r4.Out $_) }).Count -eq 0) -and ($c1x4.exfiltration_level -ceq 'XU') -and ($c1x4.assessment_reason -ceq 'suspicious_unresolved') -and ($c1x4.input_rejected_count -eq 0)) ((Format-C1F $c1f4) + ' synthetic=' + $c1x4.exfiltration_level + '/' + $c1x4.assessment_reason)

# C1B-S1-05: both IOC absent (v2, complete)
$c1r5 = Invoke-C1 $pN; $c1u5 = Get-UB $pN; $c1d5 = Get-C1Def $c1r5.In $c1u5
$c1x5 = Invoke-NikkeAssess -InputObject (New-UbX0 $c1d5) -Ledger $Ledger
$c1nd5 = @((Get-C1H $c1r5.In) | Where-Object { $_.finding_status -ceq 'not_detected' }).Count
Check 'C1B-S1-05' 'both IOC keys absent in a complete v2 analysis (connection on): indeterminate / complete / none / unknown, never not_detected, exposure / c2_contact not none_observed; synthetic X0 scope -> X0 / MSG_X0_NO_KNOWN_IOC' ((@($c1d5 | Where-Object { -not (Test-C1F $_ 'indeterminate' 'complete' 'none' 'unknown') }).Count -eq 0) -and ($c1d5.Count -eq 2) -and ($c1nd5 -eq 0) -and ((Get-UbP $c1r5.Out 'exposure') -cne 'none_observed') -and ((Get-UbP $c1r5.Out 'c2_contact') -cne 'none_observed') -and ($c1x5.exfiltration_level -ceq 'X0') -and ($c1x5.message_code -ceq 'MSG_X0_NO_KNOWN_IOC') -and ((Get-UbP $c1x5 'exposure') -cne 'none_observed')) ((@($c1d5 | ForEach-Object { Format-C1F $_ }) -join ' | ') + ' synthetic=' + $c1x5.exfiltration_level + '/' + $c1x5.message_code)

# C1B-S1-06: noncanonical_only
$c1r6 = Invoke-C1 $pC; $c1u6 = Get-UB $pC; $c1f6 = Get-C1F $c1r6.In $c1u6 'HSTS_ANALYTICS_INSIGHTJS_COM'
Check 'C1B-S1-06' 'noncanonical_only with a complete search (connection on): equals the UB5-C1-a candidate, ST-13B indeterminate / partial / format_unparsed / unknown, not a positive' ((Test-C1F $c1f6 'indeterminate' 'partial' 'format_unparsed' 'unknown') -and ((Get-G4Json $c1f6) -ceq (Get-G4Json (Get-UBF $c1u6 $ubAna).finding)) -and ((Get-UBF $c1u6 $ubAna).ioc_state -ceq 'noncanonical_only')) (Format-C1F $c1f6)

# C1B-S1-07: insufficient coverage
$c1s7 = [ordered]@{ not_collected = $pX; missing = $u17v; partial = $ubR2.partial_budget; unsupported = $pB.ver3; error = $pB.broken }
$c1b7 = @(); $c1d7 = @()
foreach ($k in $c1s7.Keys) {
    $v = $c1s7[$k]; $u = Get-UB $v; $r = Invoke-C1 $v
    $core = Get-C1Core $r.In
    if ($core -cne (Get-C1UCore $u)) { $c1b7 += ($k + ':core=' + $core + '/' + (Get-C1UCore $u)) }
    if (@('complete', 'not_applicable') -ccontains $r.In.scope.core_sources.transport_security.coverage_status) { $c1b7 += ($k + ':core_complete') }
    $fc = Get-C1F $r.In $u 'HSTS_INSIGHTJS_COM'
    if ((Get-G4Json $fc) -cne (Get-G4Json (Get-UBF $u $ubCom).finding)) { $c1b7 += ($k + ':finding') }
    if (@((Get-C1H $r.In) | Where-Object { ($_.finding_status -ceq 'not_detected') -or ($_.coverage_status -ceq 'not_applicable') }).Count -gt 0) { $c1b7 += ($k + ':negative') }
    $c1d7 += ($k + '=' + $fc.coverage_status + '/' + $fc.coverage_reason + ' core=' + $core)
}
$c1i7 = Get-UbItemIdx $pN; $c1it7 = $pN.M.TransportSecurity.Items[$c1i7]; $c1r7 = $null; $c1u7 = $null
try { $pN.M.TransportSecurity.Items.RemoveAt($c1i7); $c1u7 = Get-UB $pN; $c1r7 = Invoke-C1 $pN }
finally { $pN.M.TransportSecurity.Items.Insert($c1i7, $c1it7) }
$c1f7 = Get-C1F $c1r7.In $c1u7 'HSTS_INSIGHTJS_COM'
if (-not (Test-C1F $c1f7 'indeterminate' 'error' 'parser_error' 'unknown')) { $c1b7 += 'p3_missing:finding' }
if (@('complete', 'not_applicable') -ccontains $c1r7.In.scope.core_sources.transport_security.coverage_status) { $c1b7 += 'p3_missing:core' }
$c1d7 += ('p3_missing=' + (Format-C1F $c1f7))
Check 'C1B-S1-07' 'insufficient coverage (not_collected / missing / partial / unsupported / error / RESOLVED copy without P3 result), connection on: core_sources.transport_security = UB5-C1-a CoreCoverage, never complete or not_applicable; findings equal the C1-a candidates; no not_detected / not_applicable' ($c1b7.Count -eq 0) ((@($c1b7) + @($c1d7)) -join ' | ')

# C1B-S1-08: manifest binding anomalies (P3-S2-a and C1-a apply the same binding)
$c1b8 = @(); $c1d8 = @()
function Test-C1Bind { param([string]$Name, $V, [string[]]$Bases)
    $hc = @((Get-HC $V) | Where-Object { ($_.Code -ceq 'HSTS_INSIGHTJS_COM') -and ($_.Variant -ceq 'nikke_launcher') })[0]
    $u = Get-UB $V; $r = Invoke-C1 $V
    $bad = @()
    if ($hc.Positive -or ($Bases -cnotcontains [string]$hc.Basis)) { $bad += ($Name + ':p3s2a=' + $hc.Basis) }
    if (@($u.Findings | Where-Object { $_.positive }).Count -gt 0) { $bad += ($Name + ':c1a_positive') }
    if (@((Get-C1H $r.In) | Where-Object { $_.finding_status -ceq 'detected' }).Count -gt 0) { $bad += ($Name + ':builder_positive') }
    $f = Get-C1F $r.In $u 'HSTS_INSIGHTJS_COM'
    if (@('complete', 'not_applicable') -ccontains $f.coverage_status) { $bad += ($Name + ':complete') }
    if (@('complete', 'not_applicable') -ccontains $r.In.scope.core_sources.transport_security.coverage_status) { $bad += ($Name + ':core_complete') }
    $script:c1d8 += ($Name + '=' + $hc.Basis + ' ' + (Format-C1F $f))
    return , $bad
}
$e8 = Get-UbHstsEntry $qC; $dup8 = $e8.Clone(); $dup8.Index = [int]$e8.Index + 100000
try { [void]$qC.M.Manifest.Entries.Add($dup8); $c1b8 += Test-C1Bind 'manifest_duplicate' $qC @('COPY_BINDING_AMBIGUOUS') }
finally { $qC.M.Manifest.Entries.Remove($dup8) }
$i8 = Get-UbItemIdx $qC; $it8 = $qC.M.TransportSecurity.Items[$i8]; $k8 = $it8.EntryIndex
$o8 = @($qC.M.Manifest.Entries | Where-Object { $_.Category -cne 'current_nikke_launcher_hsts' })[0].Index
try { $it8.EntryIndex = $o8; $c1b8 += Test-C1Bind 'entry_index_mismatch' $qC @('COPY_NOT_RESOLVED') }
finally { $it8.EntryIndex = $k8 }
$d8 = @{}; foreach ($k in @($it8.Keys)) { $d8[$k] = $it8[$k] }
try { [void]$qC.M.TransportSecurity.Items.Add($d8); $c1b8 += Test-C1Bind 'multiple_p3_results' $qC @('MULTIPLE_COPIES') }
finally { $qC.M.TransportSecurity.Items.RemoveAt($qC.M.TransportSecurity.Items.Count - 1) }
try { $qC.M.TransportSecurity.Items.RemoveAt($i8); $c1b8 += Test-C1Bind 'p3_result_missing' $qC @('NOT_ANALYSED') }
finally { $qC.M.TransportSecurity.Items.Insert($i8, $it8) }
$c1ok8 = ((Get-HCOne (Get-HC $qC) 'HSTS_INSIGHTJS_COM').Positive -and ((Get-G4Json (Get-C1H (Invoke-C1 $qC).In)) -ceq (Get-G4Json (Get-C1H $c1r3.In))))
Check 'C1B-S1-08' 'manifest binding anomalies (duplicate category entry / EntryIndex mismatch / two P3 results / P3 result missing): P3-S2-a and UB5-C1-a reject the positive with the shared binding (P3-S2-a: COPY_BINDING_AMBIGUOUS is new and stricter), builder (connection on) has no detected HSTS finding, no complete; restored model positive again' (($c1b8.Count -eq 0) -and $c1ok8) ((@($c1b8) + @($c1d8) + @('restored=' + $c1ok8)) -join ' | ')

# C1B-S1-09: negatives not allowed / case integrity broken
$c1b9 = @(); $c1d9 = @()
foreach ($v in @($pG1, $qT)) {
    $u = Get-UB $v; $r = Invoke-C1 $v
    if (@('complete', 'not_applicable') -ccontains $r.In.scope.core_sources.transport_security.coverage_status) { $c1b9 += 'core_complete' }
    $h = Get-C1H $r.In
    if (@($h | Where-Object { ($_.finding_status -cne 'detected') -and ($_.coverage_status -ceq 'complete') }).Count -gt 0) { $c1b9 += 'nonpositive_complete' }
    $pos = @($u.Findings | Where-Object { $_.positive }); $det = @($h | Where-Object { $_.finding_status -ceq 'detected' })
    if ($pos.Count -ne $det.Count) { $c1b9 += 'positives' }
    foreach ($x in $pos) { if (@($det | Where-Object { (Get-G4Json $_) -ceq (Get-G4Json $x.finding) }).Count -ne 1) { $c1b9 += 'positive_changed' } }
    if ($r.Out.exfiltration_level -ceq 'X0') { $c1b9 += 'X0' }
    $c1d9 += ((Get-C1Core $r.In) + ' pos=' + $det.Count + ' level=' + $r.Out.exfiltration_level)
}
Check 'C1B-S1-09' 'negatives not allowed (unknown issue scope) / case integrity broken (tampered copy), connection on: HSTS core never complete, non-positive HSTS findings never complete, verified positives kept exactly as UB5-C1-a (integrity gate unchanged), never X0' ($c1b9.Count -eq 0) ((@($c1b9) + @($c1d9)) -join ' | ')

# C1B-S1-10: inconsistent switch states -> no partial connection
$c1b10 = @(); $c1d10 = @()
$qCoff = Invoke-C1 $qC 'awaiting_real_data' 'awaiting_real_data'   # G-S2-ON: explicit off run
$redQ = [ordered]@{}; foreach ($k in $qCoff.Rep.Keys) { if ($k -cne 'checks') { $redQ[$k] = $qCoff.Rep[$k] } }
foreach ($pair in @(@('implemented', 'awaiting_real_data'), @('awaiting_real_data', 'implemented'), @('implemented', 'design_decision'), @('not_implemented', 'implemented'), @('implemented', 'IMPLEMENTED'))) {
    $r = Invoke-C1 $qC $pair[0] $pair[1]
    $red = [ordered]@{}; foreach ($k in $r.Rep.Keys) { if ($k -cne 'checks') { $red[$k] = $r.Rep[$k] } }
    if ($r.Mode -cne 'inconsistent') { $c1b10 += ($pair -join '/') + ':mode=' + $r.Mode }
    if ((Get-G4Json $r.In) -cne (Get-G4Json $qCoff.In)) { $c1b10 += ($pair -join '/') + ':input' }
    if ((Get-G4Json $red) -cne (Get-G4Json $redQ)) { $c1b10 += ($pair -join '/') + ':report' }
    if (@((Get-C1H $r.In) | Where-Object { $_.finding_status -cne 'indeterminate' }).Count -gt 0) { $c1b10 += ($pair -join '/') + ':evaluated' }
    if ((Get-C1States) -cne $c1Orig) { $c1b10 += 'not_restored' }
    $c1d10 += (($pair -join '/') + '=' + $r.Mode)
}
Check 'C1B-S1-10' 'inconsistent HSTS switch states (one implemented, other awaiting / design_decision / not_implemented / wrong case): mode inconsistent, treated as off - Assess input and parser report (except the checks list) identical to the off run, no HSTS code evaluated; check plan restored after each run' ($c1b10.Count -eq 0) ((@($c1b10) + @($c1d10)) -join ' | ')

# C1B-S1-11 / 12: every scenario, connection on vs off
$c1All = @($ubAll + @($pP, $pG1))
$c1b11 = @(); $c1d11 = @(); $c1b12 = @()
$c1Ledger = @($Ledger.entries | ForEach-Object { [string]$_.finding_code })
foreach ($v0 in $c1All) {
    # G-S2-ON: $v is the explicit off run of the scenario (same keys as the Invoke-C0 result that the checks below read)
    $vOff = Invoke-C1 $v0 'awaiting_real_data' 'awaiting_real_data'
    $v = @{ M = $v0.M; In = $vOff.In; Rep = $vOff.Rep; Out = $vOff.Out }
    $r = Invoke-C1 $v0; $u = Get-UB $v0
    $lo = [string]$v.Out.exfiltration_level; $ln = [string]$r.Out.exfiltration_level
    if ($lo -cne $ln) { $c1d11 += ($lo + '>' + $ln) }
    if ((@('X1', 'X2', 'X3', 'X4') -ccontains $lo) -and ($ln -cne $lo)) { $c1b11 += ('changed:' + $lo + '>' + $ln) }
    if ((@('X3', 'X4') -ccontains $ln) -and ($ln -cne $lo)) { $c1b11 += ('raised:' + $lo + '>' + $ln) }
    # 12: rejections, enums, ledger, grades, org, shared sections, model, sources
    if ((@($r.Out.input_rejection_codes | Sort-Object -Unique) -join ',') -cne (@($v.Out.input_rejection_codes | Sort-Object -Unique) -join ',')) { $c1b12 += 'rejections' }
    if ($r.Mode -cne 'on') { $c1b12 += 'mode' }
    if (-not $r.ModelSame) { $c1b12 += 'model_changed' }
    foreach ($f in (Get-C1H $r.In)) {
        if (($script:Enums['coverage_status'] -cnotcontains $f.coverage_status) -or ($script:Enums['coverage_reason'] -cnotcontains $f.coverage_reason) -or ($script:Enums['finding_status'] -cnotcontains $f.finding_status)) { $c1b12 += 'enum' }
        if ($c1Ledger -cnotcontains $f.finding_code) { $c1b12 += 'ledger' }
        if (@('E3', 'E4') -ccontains [string]$f.evidence_grade) { $c1b12 += 'grade' }
        if (@('not_detected') -ccontains $f.finding_status) { $c1b12 += 'not_detected' }
        if (($f.coverage_status -ceq 'complete') -and ($f.coverage_reason -cne 'none')) { $c1b12 += 'complete_reason' }
        if (($f.coverage_status -ceq 'partial') -and ($f.coverage_reason -ceq 'none')) { $c1b12 += 'partial_none' }
    }
    if (@($r.In.findings | Where-Object { $_.finding_code -like '*INSIGHTJS_ORG*' }).Count -gt 0) { $c1b12 += 'org' }
    $ts = $r.In.scope.core_sources.transport_security
    if (($script:Enums['coverage_status'] -cnotcontains $ts.coverage_status) -or ($script:Enums['coverage_reason'] -cnotcontains $ts.coverage_reason)) { $c1b12 += 'core_enum' }
    if (($ts.coverage_status -ceq 'complete') -and (-not $r.Rep.integrity.negative_evidence_allowed)) { $c1b12 += 'core_complete_negblocked' }
    # every non-HSTS part of the Assess input is identical to the off run
    $nIn = @($r.In.findings | Where-Object { $c1Codes -cnotcontains $_.finding_code }); $oIn = @($v.In.findings | Where-Object { $c1Codes -cnotcontains $_.finding_code })
    if ((Get-G4Json $nIn) -cne (Get-G4Json $oIn)) { $c1b12 += 'other_findings' }
    foreach ($k in @($v.In.scope.core_sources.Keys | Where-Object { $_ -cne 'transport_security' })) { if ((Get-G4Json $r.In.scope.core_sources[$k]) -cne (Get-G4Json $v.In.scope.core_sources[$k])) { $c1b12 += ('core_' + $k) } }
    foreach ($k in @('target_scope_status', 'period_start_basis', 'primary_log', 'case_integrity', 'collection')) { if ((Get-G4Json $r.In.scope[$k]) -cne (Get-G4Json $v.In.scope[$k])) { $c1b12 += ('scope_' + $k) } }
    foreach ($k in @('transport_security_analysis', 'k2f_residual', 'variant_observation', 'chromium_analysis', 'integrity', 'aliases', 'parser_version')) { if ((Get-G4Json $r.Rep[$k]) -cne (Get-G4Json $v.Rep[$k])) { $c1b12 += ('rep_' + $k) } }
    $so = @($v.Rep.sources | Where-Object { $_.source -cne 'hsts' }); $sn = @($r.Rep.sources | Where-Object { $_.source -cne 'hsts' })
    if ((Get-G4Json $so) -cne (Get-G4Json $sn)) { $c1b12 += 'rep_sources_other' }
    $hs = @($r.Rep.sources | Where-Object { $_.source -ceq 'hsts' })
    if ($hs.Count -ne $u.Diagnostics.Count) { $c1b12 += 'rep_hsts_count' }
    for ($n = 0; ($n -lt $hs.Count) -and ($n -lt $u.Diagnostics.Count); $n++) {
        $dg = $u.Diagnostics[$n]
        if (($hs[$n].variant -cne $dg.variant) -or ($hs[$n].coverage_status -cne $dg.hsts_coverage_status) -or ($hs[$n].coverage_reason -cne $dg.hsts_coverage_reason) -or ($hs[$n].analysis -cne 'implemented')) { $c1b12 += 'rep_hsts_source' }
    }
    $c1b12 += @(Test-SafeOutput @($r.In, $r.Rep) | ForEach-Object { 'leak:' + $_ })
}
Check 'C1B-S1-11' 'existing higher-stage evidence (every scenario incl. the launcher attack case with HSTS positives): connection on never changes an X1-X4 level and never raises to X3 / X4; HSTS E2 alone never establishes agent execution, C2 success or exfiltration' (($c1b11.Count -eq 0) -and ([string]$qX.Out.exfiltration_level -ceq 'X1') -and ([string](Invoke-C1 $qX).Out.exfiltration_level -ceq 'X1')) ((@($c1b11) + @('transitions=' + ((@($c1d11 | Sort-Object -Unique)) -join ','))) -join ' | ')
Check 'C1B-S1-12' 'regression safety (every scenario, connection on): rejection codes equal the off run (none new), Assess input 0.2 enums, ledger codes, grade <= E2, no insightjs.org finding, not_detected never, core never complete when negatives are blocked; non-HSTS findings / core sources / scope, P3-S1 / K2F-S1 / R1-a / chromium sections and parser_version identical to the off run (checks shows the test switch itself); HSTS source rows = UB5-C1-a per-variant coverage; model unchanged; allowlisted output, no secret' ($c1b12.Count -eq 0) ((($c1b12 | Sort-Object -Unique) | Select-Object -First 10) -join ',')

# G-S2-ON T5: a strong positive of another source (the launcher attack log, X1 through the launcher agent findings; ST-16)
# is kept when the HSTS coverage is insufficient: HSTS copies not collected, IOC only as a non-canonical key (ST-13B
# partial), unparsed structure. Production (on) level = explicit off level = the P3S2-attack level (X1); agent_execution
# keeps its status; HSTS never adds an observed / probable C2, exfiltration or upload.
$t5 = [ordered]@{}
$C = New-FixStandard (New-Work 'T5-nohsts'); Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack)
foreach ($cat in @($C.Manifest | Where-Object { $_.category -like '*_hsts' } | ForEach-Object { $_.category } | Sort-Object -Unique)) { $keep = @($C.Manifest | Where-Object { $_.category -cne $cat }); $C.Manifest.Clear(); foreach ($x in $keep) { [void]$C.Manifest.Add($x) }; [void]$C.Coverage.Remove($cat) }
$t5['hsts_not_collected'] = Invoke-C0 (Complete-R1A $C) -Id 'T5-nohsts'
$C = New-FixStandard (New-Work 'T5-nonc'); Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack); Set-P3Hsts $C $p3NonC
$t5['hsts_noncanonical'] = Invoke-C0 (Complete-R1A $C) -Id 'T5-nonc'
$C = New-FixStandard (New-Work 'T5-unparsed'); Set-FixLauncherLog $C 'launcher_debug' 'debug.log' (Get-LlFixDebugAttack); Set-P3Hsts $C '{"version":1}'
$t5['hsts_unparsed'] = Invoke-C0 (Complete-R1A $C) -Id 'T5-unparsed'
$t5Bad = @(); $t5Det = @(); $t5Ref = [string]$qX.Out.exfiltration_level
foreach ($k in $t5.Keys) {
    $on5 = $t5[$k].Out; $off5 = (Invoke-C1 $t5[$k] 'awaiting_real_data' 'awaiting_real_data').Out
    if (([string]$on5.exfiltration_level -cne [string]$off5.exfiltration_level) -or ([string]$on5.exfiltration_level -cne $t5Ref)) { $t5Bad += ($k + ':level') }
    if ((Get-UbP $on5 'agent_execution') -cne (Get-UbP $off5 'agent_execution')) { $t5Bad += ($k + ':agent_execution') }
    foreach ($p in @('c2_contact', 'exfiltration_content', 'upload_observed')) { if (((Get-UbP $on5 $p) -cne (Get-UbP $off5 $p)) -and (@('observed', 'probable') -ccontains (Get-UbP $on5 $p))) { $t5Bad += ($k + ':' + $p) } }
    # premise: HSTS coverage insufficient (core transport_security not complete); in the non-canonical case the analytics
    # finding (IOC only as a non-canonical key) is ST-13B partial / format_unparsed (com is a legitimate absent there)
    if ((Get-C1Core $t5[$k].In) -like 'complete/*') { $t5Bad += ($k + ':core_complete') }
    if ($k -ceq 'hsts_noncanonical') { $fa5 = @(Get-C1H $t5[$k].In | Where-Object { ($_.finding_code -ceq 'HSTS_ANALYTICS_INSIGHTJS_COM') -and ($_.finding_status -ceq 'indeterminate') -and ($_.coverage_status -ceq 'partial') -and ($_.coverage_reason -ceq 'format_unparsed') }); if ($fa5.Count -lt 1) { $t5Bad += ($k + ':analytics_not_13b') } }
    $t5Det += ($k + ' on=' + $on5.exfiltration_level + ' off=' + $off5.exfiltration_level + ' ae=' + (Get-UbP $on5 'agent_execution') + ' ts=' + (Get-C1Core $t5[$k].In))
}
Check 'C1B-ON-T5' 'G-S2-ON T5: launcher attack (strong positive of another source) with HSTS not collected / non-canonical only (ST-13B) / unparsed: production (on) X level = explicit off level = P3S2-attack level (X1), agent_execution unchanged, core transport_security not complete (non-canonical analytics finding partial / format_unparsed), no observed / probable C2 / exfiltration / upload added' (($t5Bad.Count -eq 0) -and ($t5Ref -ceq 'X1')) ((@($t5Bad) + @($t5Det) + @('ref=' + $t5Ref)) -join ' | ')

# C1B-S1-01 (in-suite part; the separate-process comparison with 613d040 is run outside the suite): after every on / off
# run, the production path is unchanged and nothing is carried over. G-S2-ON: production is on (both implemented), so
# every scenario's production build equals the explicit on run (Invoke-C1 default) and the earlier production result.
$c1b1 = @()
if ((Get-C1States) -cne $c1Orig) { $c1b1 += 'check_plan_not_restored' }
if ((Get-C1Mode) -cne 'on') { $c1b1 += 'mode' }
if ($c1Orig -cne 'HSTS_INSIGHTJS_COM=implemented,HSTS_ANALYTICS_INSIGHTJS_COM=implemented') { $c1b1 += 'production_state' }
if ((& (Get-Module B0ToAssess) { $script:Analysis['hsts'] }) -cne 'not_implemented') { $c1b1 += 'analysis_hsts' }
foreach ($v in $c1All) {
    $b = ConvertTo-NikkeAssessInput -Model $v.M
    if ((Get-G4Json $b.AssessInput) -cne (Get-G4Json $v.In)) { $c1b1 += 'input' }
    if ((Get-G4Json $b.Report) -cne (Get-G4Json $v.Rep)) { $c1b1 += 'report' }
    if ($b.Report.parser_version -cne '0.1.10-q1') { $c1b1 += 'version' }
    $onR = Invoke-C1 $v
    if ((Get-G4Json $b.AssessInput) -cne (Get-G4Json $onR.In)) { $c1b1 += 'production_not_on_input' }
    if ((Get-G4Json $b.Report) -cne (Get-G4Json $onR.Rep)) { $c1b1 += 'production_not_on_report' }
}
if ((Get-C1States) -cne $c1Orig) { $c1b1 += 'check_plan_not_restored_end' }
Check 'C1B-S1-01' 'production (G-S2-ON): HSTS check plan implemented for both codes, Analysis.hsts not_implemented (never read), mode on; after all on / off runs every scenario rebuilds the identical Assess input and parser report (0.1.10-q1), equal to the explicit on run; check plan restored' ($c1b1.Count -eq 0) ((($c1b1 | Sort-Object -Unique) | Select-Object -First 8) -join ',')

# ================================================================== ATTR: profile / SID alias attribution (Q-05 groundwork)
$w = New-Work 'ATTR02'; $C = New-FixStandard $w -O @{ TempRows = @((New-FixTempRow 'k2f-bcreds-1761825600-chrome.db')) }
foreach ($e in $C.Manifest) { if ($e.category -like 'current_*') { $e.source = $e.source.Replace('C:\Users\テスト利用者', 'D:\Redirected\FixtureUserJP') } }
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'ATTR02'
$tf = @((Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP') | Where-Object { $_.finding_status -ceq 'detected' })
Check 'ATTR02' 'profile data outside the profile path of the collector account: attribution contradicted, source_id null, target_scope unresolved' (($r.Rep.aliases[0].attribution -ceq 'contradicted') -and ($null -eq $tf[0].source_id) -and ($r.In.scope.target_scope_status -ceq 'unresolved') -and (@($r.Rep.warnings) -ccontains 'ALIAS_ATTRIBUTION_CONTRADICTED')) ($r.Rep.aliases[0].attribution)

$w = New-Work 'ATTR03'; $C = New-FixStandard $w; $C.Profiles[0].logged_on_sid = $false; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'ATTR03'
Check 'ATTR03' 'no profile row for the collector account: current alias unattributed (no_profile_row), target_scope unresolved' (($r.Rep.aliases[0].attribution -ceq 'no_profile_row') -and ($null -eq $r.Rep.aliases[0].source_id) -and ($r.In.scope.target_scope_status -ceq 'unresolved')) ($r.Rep.aliases[0].attribution)

$w = New-Work 'ATTR04'; $C = New-FixStandard $w; $C.PrivateText['profiles.json'] = '[{"sid":"not-a-sid","profile_path":"x","logged_on_sid":true}]'; [void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'ATTR04'
Check 'ATTR04' 'profiles.json invalid: profile_index_unavailable, target_scope unresolved' (($r.Rep.aliases[0].attribution -ceq 'profile_index_unavailable') -and ($r.In.scope.target_scope_status -ceq 'unresolved') -and ($r.Rep.profiles.status -ceq 'parse_error')) ($r.Rep.aliases[0].attribution)

$w = New-Work 'ATTR05'; $C = New-FixStandard $w
$C.Profiles = @([ordered]@{ sid = $script:FixSidOther1; profile_path = 'C:\Users\OtherUser1'; logged_on_sid = $false }, $C.Profiles[0], [ordered]@{ sid = $script:FixSidOther2; profile_path = 'C:\Users\OtherUser2'; logged_on_sid = $false })
$C.IsAdmin = $true; $C.OtherProfilesRequested = $true
foreach ($a in @('sid_1', 'sid_2')) { foreach ($v in @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')) { Set-FixVariantAbsent $C $a $v }; $C.Coverage['temp_' + $a] = 'captured_attempted'; $C.Coverage['chrome_artifacts_' + $a] = 'missing' }
$C.Temp['sid_1'] = @((New-FixTempRow 'k2f-bcreds-1761825600-a.db')); $C.Temp['sid_2'] = @((New-FixTempRow 'k2f-bcreds-1761825600-b.db'))
Add-FixComOther $C $script:FixSidOther1 $true; Add-FixComOther $C $script:FixSidOther2 $true
[void](Complete-FixCase $C); $r = Invoke-C0 $C.Root -Id 'ATTR05'
$ids = @((Get-InF $r.In 'K2F_BCREDS_NAME_IN_TARGET_TEMP') | Where-Object { $_.finding_status -ceq 'detected' } | ForEach-Object { $_.source_id } | Sort-Object)
$curA = @($r.Rep.aliases | Where-Object { $_.kind -ceq 'current' })[0]
Check 'ATTR05' 'alias ordinals follow profiles.json order: sid_1=row 1, current=row 2, sid_2=row 3 (SID_ALIAS_01/02/03)' ((($ids -join ',') -ceq 'SID_ALIAS_01,SID_ALIAS_03') -and ($curA.source_id -ceq 'SID_ALIAS_02')) (($ids -join ',') + ' current=' + $curA.source_id)

# ================================================================== SAFE: read-only, no outside access, static checks
$w = New-Work 'SAFE02'; $C = New-FixStandard $w -O @{ TempRows = @((New-FixTempRow 'k2f-bcreds-1761825600-chrome.db')) }; [void](Complete-FixCase $C)
function Get-Snapshot { param([string]$Root)
    $s = @{}
    foreach ($f in [IO.Directory]::GetFiles($Root, '*', [IO.SearchOption]::AllDirectories)) { $fi = New-Object IO.FileInfo($f); $s[$f] = ('{0}|{1}|{2}' -f $fi.Length, $fi.LastWriteTimeUtc.Ticks, (Get-FixSha ([IO.File]::ReadAllBytes($f)))) }
    return $s
}
$before = Get-Snapshot $C.Root
[void](Invoke-C0 $C.Root -Id 'SAFE02')
$after = Get-Snapshot $C.Root
$diff = @($before.Keys | Where-Object { $after[$_] -cne $before[$_] }).Count + [Math]::Abs($after.Count - $before.Count)
Check 'SAFE02' 'case files unchanged after parsing (content, size, mtime); no file added or removed' ($diff -eq 0) ('differences=' + $diff)

$forbidden = @('Invoke-WebRequest', 'Invoke-RestMethod', 'Resolve-DnsName', 'Test-Connection', 'Start-Process', 'Invoke-Expression', 'Invoke-Command', 'New-Item', 'Remove-Item', 'Set-Content',
    'Add-Content', 'Out-File', 'Copy-Item', 'Move-Item', 'Rename-Item', 'Set-ItemProperty', 'New-ItemProperty', 'Net.WebClient', 'Net.Http', 'Net.Sockets', 'Microsoft.Win32', 'RegistryKey', 'HKEY_', 'HKLM:', 'HKCU:', 'Get-ItemProperty',
    'File]::Write', 'File]::Append', 'File]::Delete', 'File]::Move', 'File]::Copy', 'File]::Create', 'File]::Set', 'Directory]::Delete', 'Directory]::Move', 'Directory]::Create',
    'FileMode]::Create', 'FileMode]::Append', 'FileMode]::OpenOrCreate', 'FileMode]::Truncate', 'FileAccess]::Write', 'FileAccess]::ReadWrite', 'Diagnostics.Process', 'Process]::Start',
    'GetEnvironmentVariable', '$env:', 'Start-Job', 'Add-Type')
$hits = @()
foreach ($src in @('B0Case.psm1', 'B0ToAssess.psm1', 'CodeCache.psm1', 'LevelDbLight.psm1', 'K2FResidual.psm1', 'TransportSecurity.psm1')) {   # G4-A1 / K2F-S1 / P3-S1: the analysers B0Case / B0ToAssess load
    $tokens = $null; $errs = $null
    [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $SrcDir $src), [ref]$tokens, [ref]$errs)
    $code = (@($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ')
    foreach ($f in $forbidden) { if ($code.IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits += ($src + ':' + $f) } }
    if (@($errs).Count -gt 0) { $hits += ($src + ':PARSE_ERROR') }
}
Check 'SAFE01' 'parser sources (comments excluded) contain no write/delete/network/process/registry/environment API' ($hits.Count -eq 0) ($hits -join ',')

$refused = @()
foreach ($p in @('\\localhost\c$\NIKKE_B0_x', 'relative\case', '//server/share/x')) { try { [void](Read-NikkeB0Case -CaseRoot $p); $refused += ('accepted:' + $p) } catch { if ($_.Exception.Message -cne 'B0_CASE_PATH_REFUSED') { $refused += ($p + '=' + $_.Exception.Message) } } }
try { [void](Read-NikkeB0Case -CaseRoot ([IO.Path]::Combine($Work, 'does_not_exist'))); $refused += 'accepted:missing' } catch { if ($_.Exception.Message -cne 'B0_CASE_NOT_FOUND') { $refused += ('missing=' + $_.Exception.Message) } }
Check 'SAFE03' 'case root: UNC / relative refused by string checks (no access attempted); missing root -> B0_CASE_NOT_FOUND' ($refused.Count -eq 0) ($refused -join ',')
$jr = [IO.Path]::Combine($Work, 'junction_root')
$jok = $false
try { [void](New-Item -ItemType Junction -Path $jr -Target $C.Root); [void]$script:Junctions.Add($jr); $jok = $true } catch { $jok = $false }
if ($jok) {
    $msg = $null; try { [void](Read-NikkeB0Case -CaseRoot $jr) } catch { $msg = $_.Exception.Message }
    Check 'SAFE04' 'case root reached through a junction is refused' ($msg -ceq 'B0_CASE_PATH_REFUSED') ([string]$msg)
}
else { Skip 'SAFE04' 'case root through a junction' 'could not create a junction on this host' }

Check 'L13' 'shared outputs (Assess input, parser report, Assess output) of every scenario: allowlist strings only, no SID/user/path/case root/file name/secret' ($script:InvFailures.Count -eq 0) (($script:InvFailures | Select-Object -First 10) -join ',')

# ================================================================== XC: X3 must stay disabled (Q-05 / X3 proposal is NOT approved)
$x3 = [ordered]@{
    schema_version = 'nikke-dfir-assess-input/0.1'
    findings       = @(
        [ordered]@{ check_id = 'P4-01'; finding_code = 'K2F_BCREDS_VERIFIED_TEMP'; proposition = 'collection'; finding_status = 'detected'; coverage_status = 'complete'; evidence_grade = 'E3'; proposition_status = 'probable'; source_kind = 'filesystem'; source_id = 'SID_ALIAS_01'
            observed_time_utc = '2026-10-30T12:00:00Z'; time_basis = 'event_utc'; evidence_id = 'EV_0001'; host_alias = 'HOST_01'; process_alias = 'PROC_01'; session_alias = 'SESS_01' },
        [ordered]@{ check_id = 'P4-06'; finding_code = 'UPLOAD_RECORD_DESTINATION_IDENTIFIED'; proposition = 'upload_observed'; finding_status = 'detected'; coverage_status = 'complete'; evidence_grade = 'E3'; proposition_status = 'probable'; source_kind = 'external'; source_id = 'SID_ALIAS_01'
            observed_time_utc = '2026-10-30T12:03:00Z'; time_basis = 'event_utc'; evidence_id = 'EV_0002'; host_alias = 'HOST_01'; process_alias = 'PROC_01'; session_alias = 'SESS_01'; destination_class = 'IOC_C2_ENDPOINT'; correlated_evidence_ids = @('EV_0001'); correlation_basis = 'same_process_session_time_window' }
    )
    scope          = [ordered]@{ target_scope_status = 'resolved'; period_start_basis = 'unknown'; deletion_attribution = @('unknown') }
}
$xo = Invoke-NikkeAssess -InputObject $x3 -Ledger $Ledger
Check 'XC-G1' 'X3 stays fail-closed: fully "correlated" collection + upload with the PROPOSED fields (ignored by Assess) -> X2, rule 3, X3_CORRELATION_NOT_SUPPORTED' (($xo.exfiltration_level -ceq 'X2') -and ($xo.decision_rule -eq 3) -and (@($xo.engine_notes | ForEach-Object { $_.note_code }) -ccontains 'X3_CORRELATION_NOT_SUPPORTED')) ($xo.exfiltration_level + ' rule=' + $xo.decision_rule)
$builderSrc = [IO.File]::ReadAllText((Join-Path $SrcDir 'B0ToAssess.psm1'))
$emits = @('evidence_id', 'host_alias', 'process_alias', 'session_alias', 'correlated_evidence_ids', 'correlation_basis', 'destination_class') | Where-Object { $builderSrc -match ("\b" + $_ + "\s*=") }
Check 'XC-G2' 'the C0 builder emits none of the proposed correlation fields' (@($emits).Count -eq 0) (@($emits) -join ',')
$xcPending = [ordered]@{
    'XC-01' = 'same host/SID/process, collection before upload within 10 min, attack destination -> X3 (after approval)'
    'XC-02' = 'different SID alias on the two findings -> X2 + reason SID_MISMATCH'
    'XC-03' = 'either SID alias null -> X2 + SID_UNRESOLVED'
    'XC-04' = 'host alias differs or is missing -> X2 + HOST_MISMATCH'
    'XC-05' = 'upload before collection -> X2 + ORDER_INVALID'
    'XC-06' = 'gap above the strict window (10 min) -> X2 + OUTSIDE_WINDOW'
    'XC-07' = 'time_basis not event_utc on either side -> X2 + TIME_NOT_RELIABLE'
    'XC-08' = 'only the same logon session (no process / launcher-session link) -> X2 + NO_PROCESS_LINK (logon alone never correlates)'
    'XC-09' = 'correlated_evidence_ids references an unknown/other evidence_id -> X2 + REFERENCE_INVALID'
    'XC-10' = 'destination_class not an attack destination (UNKNOWN_DESTINATION) -> X2 + DESTINATION_NOT_IOC'
    'XC-11' = 'SRUM bytes / WFP allow / HSTS / DNS only as the upload side -> never X3 (weak trace)'
    'XC-12' = 'receiver_side_record label without independent confirmation of content, target host, time, sender and authenticity -> X2 + RECEIVER_RECORD_UNCONFIRMED; with all five -> X3 candidate'
    'XC-13' = 'external upload record without a host/SID link to this case -> X2, upload_observed kept but not attributed'
    'XC-14' = 'future X4 (X4-B): content without host attribution -> not X4; account-specific claim also needs SID attribution (current X4 unchanged until approved)'
    'XC-15' = 'external record bound to the host by host name or IP alone -> not attributed (HOST_UNRESOLVED), X2'
}
foreach ($k in $xcPending.Keys) { Pending $k ('X3/Q-05 acceptance: ' + $xcPending[$k]) 'correlation model not approved (errata CR-A-04); X3 must stay disabled' }

# ================================================================== PA: parser acceptance criteria that need real-format data or a decision
$pa = [ordered]@{
    'PA-T07'     = @('tinyget without a common task id: time / URL proximity correlation (design A02 second branch, max probable)', 'not implemented; such lines give indeterminate partial/format_unparsed (P2-06)')
    'PA-T10/T63' = @('year-less [MMDD/HHmmss] lines: year / time zone inference, time_basis inferred_year_local, coverage_window', 'P2 emits time unavailable; anchors seen on the real case (tinyget file name/header, in-log epoch values) need an approved rule')
    'PA-T04/T05' = @('Code Cache header/key verification (20/24-byte header), E3 only for a verified key; corrupt -> partial/format_unparsed', 'real Code Cache entries (B4)')
    'PA-T02'     = @('HTTP Cache gzip body: compressed -> partial/compressed_unparsed, never not_detected', 'real HTTP Cache entries (A04 gate)')
    'PA-T18/T43' = @('TransportSecurity JSON: host-key match, sts_observed as Unix seconds -> UTC, anomalies partial', 'real TransportSecurity JSON (B5)')
    'PA-T11/T12/T56/T62' = @('LevelDB k2f.agent.state key: Latin-1/UTF-16LE marker + origin -> E3, raw string E2, compressed/tombstone partial', 'real LevelDB files (B6)')
    'PA-T13'     = @('payload SHA-256 / LuaJIT magic in tinyget folder files', 'known-hash list provenance + tinyget layout')
    'PA-COM'     = @('COM registration alone E2; COM<->64-hex DLL correspondence + attack-specific structure/provenance E3 candidate (D-04)', 'real InprocServer32 value format; E3 only after real-data validation')
    'PA-REM'     = @('.dll.old / old-clsid.txt remnant alone -> cleanup E2 (design A06)', 'implementation deferred (minimal change); remnant + CLSID correlation needs real data')
    'PA-DNS'     = @('DNS cache IOC domain match (E1) and hosts static-entry exclusion', 'real Get-DnsClientCache JSON value types (Type/Section as numbers)')
    'PA-EVT'     = @('event log origin (collector_self etc., handoff 3.4) and Defender/DNS-Client parsing', 'real .evtx exports; EV01-EV11 fixtures need real event XML shapes')
}
foreach ($k in $pa.Keys) { Pending $k ('parser acceptance: ' + $pa[$k][0]) ('awaiting: ' + $pa[$k][1]) }

}
catch {
    Record 'HARNESS' 'FAIL' 'harness exception - remaining tests not run' ('line ' + $_.InvocationInfo.ScriptLineNumber + ': ' + $_.Exception.Message)
}
finally {
    foreach ($j in $script:Junctions) { try { if ([IO.Directory]::Exists($j)) { [IO.Directory]::Delete($j) } } catch {} }
    if (-not $KeepWork) { try { [IO.Directory]::Delete($Work, $true) } catch { Write-Output ('WARNING: could not delete ' + $Work) } }
    else { Write-Output ('Work folder kept: ' + $Work) }
}

$pass = @($script:Results | Where-Object { $_.Status -ceq 'PASS' }).Count
$fail = @($script:Results | Where-Object { $_.Status -ceq 'FAIL' }).Count
$pend = @($script:Results | Where-Object { $_.Status -ceq 'PENDING' }).Count
$skip = @($script:Results | Where-Object { $_.Status -ceq 'SKIP' }).Count
$inv = @($script:Results | Where-Object { $_.Id -like '*-INV' }).Count
Write-Output ''
Write-Output ("Cases: {0}  PASS={1}  FAIL={2}  PENDING={3}  SKIP={4}  (of which invariant checks: {5})" -f $script:Results.Count, $pass, $fail, $pend, $skip, $inv)
if ($fail -gt 0) { Write-Output 'RESULT: FAIL'; exit 1 }
Write-Output ('RESULT: PASS (PENDING items are not counted as PASS: ' + $pend + ')')
exit 0
