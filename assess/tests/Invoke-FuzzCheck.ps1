#Requires -Version 5.1
<#
  Property-based fuzz check for Invoke-NikkeAssess (adversarial review). No external package.
  Inputs are generated from a FIXED-SEED linear congruential generator implemented here (identical
  sequence on Windows PowerShell 5.1 and PowerShell 7), from the shipped ledger plus a pool of
  hostile values (null, '', numbers, nested objects, case variants, renamed keys, unknown codes,
  relabelled propositions, raw SIDs/paths, MS dates, hostile scalars). Synthetic data only.

  Properties checked for every generated case:
    P1 same input -> same output (canonical JSON)
    P2 finding order does not change the output (input_rejections indexes excluded)
    P3 no sentinel / raw path / raw SID / MS-date text in the output
    P4 never X3 (fail-closed)
    P5 X4 only with an accepted E4/observed exfiltration_content finding
    P6 a fatal coverage gap -> never X0; generator-known fatal conditions -> never X0 (independent oracle)
    P7 adding mutated/garbage findings never lowers a valid X1-X4 result, and never turns a
       suspicious_unresolved result into X0
    P8 output conforms to schema.json (types, enums, patterns, no undeclared keys)
    P9 JSON path (ConvertTo-Json -> ConvertFrom-NikkeAssessJson) gives the same output as the object path
    P10 an attack-specific E2+/suspected+ finding (generator-known) -> never X0 and never coverage-only XU
    P11 bounded cost: 4x more findings costs < 10x time (no super-linear blow-up), no exception
  The digest of all outputs is compared with tests/golden/fuzz_digest.json (generated on PS 5.1), so
  PS 7 must produce byte-identical canonical outputs for the same seed.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\assess\tests\Invoke-FuzzCheck.ps1 [-Seed n] [-Iterations n] [-PrintDigest]
  A failure prints the seed and case number; rerun with the same -Seed/-Iterations to reproduce.
#>
param([long]$Seed = 20261107, [int]$Iterations = 120, [switch]$PrintDigest)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$assessRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $assessRoot 'src\Assess.psm1') -Force
Import-Module (Join-Path $assessRoot 'src\AssessJson.psm1') -Force
. (Join-Path $PSScriptRoot 'SchemaCheck.ps1')
$ledger = ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText((Join-Path $assessRoot 'config\ioc-ledger.json'), [System.Text.Encoding]::UTF8))
$schema = ConvertTo-SchemaCompiled (ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText((Join-Path $assessRoot 'config\schema.json'), [System.Text.Encoding]::UTF8)))
$goldenPath = Join-Path $PSScriptRoot 'golden\fuzz_digest.json'

Write-Output '== NIKKE DFIR Sprint A - Invoke-FuzzCheck.ps1 =='
Write-Output ("PowerShell {0} ({1}); seed={2} iterations={3}" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, $Seed, $Iterations)

# ---------------------------------------------------------------- deterministic PRNG (LCG, 31-bit)
$script:Rng = [long]($Seed % 2147483648)
function Get-R {
    param([int]$N)
    $script:Rng = ([long]$script:Rng * 1103515245 + 12345) % 2147483648
    return [int](($script:Rng -shr 8) % $N)
}
function Get-Pick { param($List) $a = @($List); return , $a[(Get-R $a.Count)] }

# ---------------------------------------------------------------- generator
$entries = @($ledger.entries | Where-Object { $_.indicator_kind -ceq 'ioc' })
$grades = @('E1', 'E2', 'E3', 'E4')
$statuses = @('suspected', 'probable', 'observed')
$coverPartialReasons = @('compressed_unparsed', 'parser_error', 'limit_reached', 'origin_unverified', 'format_unparsed')
$suspicious = (Get-NikkeAssessCatalog).suspicious_propositions
$gradeRank = @{ E1 = 1; E2 = 2; E3 = 3; E4 = 4 }
$sentinel = 'SECRET_SENTINEL_FZ C:\Users\SENTINEL_USER S-1-5-21-0-0-0-1001'

function New-Nested { $d = @{}; $c = $d; for ($i = 0; $i -lt 6; $i++) { $c.n = @{ v = $sentinel }; $c = $c.n }; return $d }

function New-Finding {
    $e = Get-Pick $entries
    $kind = Get-R 10
    $f = [ordered]@{ check_id = $e.check_id; finding_code = $e.finding_code; proposition = $e.proposition; source_kind = (Get-Pick $e.source_kinds); source_id = ('SID_ALIAS_{0:00}' -f (10 + (Get-R 5))) }
    if ($kind -lt 6) {
        $f.finding_status = 'detected'; $f.coverage_status = 'complete'; $f.evidence_grade = (Get-Pick $grades); $f.proposition_status = (Get-Pick $statuses)
        if ((Get-R 5) -eq 0) { $f.coverage_status = 'partial'; $f.coverage_reason = (Get-Pick $coverPartialReasons) }
        $f.execution_detail = (Get-Pick $e.allowed_execution_details); $f.persistence_detail = (Get-Pick $e.allowed_persistence_details)
        # Input 0.2: mostly verified; case_only / unverified exercise the E3/E4 integrity cap.
        $f.evidence_integrity = (Get-Pick @('verified', 'verified', 'case_only', 'unverified'))
    }
    elseif ($kind -lt 9) {
        $f.finding_status = 'not_detected'; $f.evidence_grade = $null; $f.proposition_status = (Get-Pick @('none_observed', 'unknown'))
        $f.coverage_status = (Get-Pick @('complete', 'complete', 'partial', 'not_collected'))
        if ($f.coverage_status -ceq 'partial') { $f.coverage_reason = (Get-Pick $coverPartialReasons) }
    }
    else {
        $f.finding_status = 'indeterminate'; $f.evidence_grade = $null; $f.proposition_status = 'unknown'
        $f.coverage_status = (Get-Pick @('partial', 'permission_denied', 'error'))
        if ($f.coverage_status -ceq 'partial') { $f.coverage_reason = (Get-Pick $coverPartialReasons) } else { $f.coverage_reason = 'account_not_accessible' }
    }
    if ((Get-R 3) -eq 0) { $f.observed_time_utc = '2026-10-25T01:02:03Z'; $f.time_basis = (Get-Pick @('event_utc', 'file_metadata_utc', 'inferred_year_local')) }
    return @{ F = $f; E = $e }
}

# Returns @{ Value; Fatal (guaranteed rejection); NonJson }
function Invoke-Mutation {
    param($F)
    $m = Get-R 12
    $keys = @($F.Keys)
    $k = Get-Pick $keys
    switch ($m) {
        0 { $F[$k] = $null; return @{ Value = $F; Fatal = $false; NonJson = $false } }
        1 { $F[$k] = ''; return @{ Value = $F; Fatal = $false; NonJson = $false } }
        2 { $F[$k] = 42; return @{ Value = $F; Fatal = $false; NonJson = $false } }
        3 { $F[$k] = (New-Nested); return @{ Value = $F; Fatal = $false; NonJson = $false } }
        4 { if ($F[$k] -is [string]) { $F[$k] = ([string]$F[$k]).ToUpperInvariant() }; return @{ Value = $F; Fatal = $false; NonJson = $false } }
        5 { $v = $F[$k]; $F.Remove($k); $F[$k.ToUpperInvariant()] = $v; return @{ Value = $F; Fatal = $false; NonJson = $false } }
        6 { $F[$k] = $sentinel; return @{ Value = $F; Fatal = $false; NonJson = $false } }
        7 { $F.finding_code = 'FZ_UNKNOWN_CODE'; return @{ Value = $F; Fatal = $true; NonJson = $false } }
        8 { $F.proposition = (Get-Pick @('exfiltration_content', 'collection', 'agent_execution', 'upload_observed')); return @{ Value = $F; Fatal = $false; NonJson = $false } }
        9 { return @{ Value = (Get-Pick @('x', 7, $true, $sentinel)); Fatal = $true; NonJson = $false } }
        10 { $F.observed_time_utc = (Get-Pick @('/Date(1760497200000)/', '2026-10-25T10:02:03+09:00', '2026-02-30T00:00:00Z')); $F.time_basis = 'event_utc'; return @{ Value = $F; Fatal = $false; NonJson = $false } }
        default { $F.source_id = 'S-1-5-21-0-0-0-1001'; return @{ Value = $F; Fatal = $true; NonJson = $false } }
    }
}

function New-ScopeCase {
    $core = [ordered]@{}
    foreach ($c in @('code_cache', 'local_storage', 'transport_security', 'temp', 'hkcu_com', 'known_dll_path')) { $core[$c] = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none' } }
    $s = [ordered]@{ target_scope_status = 'resolved'; period_start_basis = 'verified_install'; verified_first_use_utc = '2026-10-15T03:00:00Z'
        primary_log = [ordered]@{ coverage_status = 'complete'; coverage_reason = 'none'; coverage_window = 'covered'; covered_from_utc = '2026-10-15T03:00:00Z' }
        independent_supplement = $null; core_sources = $core; deletion_attribution = @('unknown') }
    # Input 0.2 integrity / collection blocks with every X0 precondition met.
    $s.case_integrity = [ordered]@{ external_case_index_hash = 'match'; external_summary_hash = 'match'; root_hash_status = 'verified_external'; summary_status = 'ok'
        index_syntax = 'valid'; index_content = 'verified'; copy_hash_failures = 0; manifest_status = 'ok'; issues_status = 'ok'; issues_count_consistent = $true
        issue_records_invalid = 0; issue_codes_unrecognized = 0; collector_version_status = 'known'; verified_by = 'parser' }
    $ph = [ordered]@{}; foreach ($n in @('capture_live', 'profile_index', 'registry', 'launcher_logs', 'profile_priority', 'event_logs', 'persistence_metadata', 'other_profiles', 'bulk', 'advanced')) { $ph[$n] = 'completed' }
    $s.collection = [ordered]@{ aborted = $false; runtime_status = 'ok'; phases = $ph }
    $fatal = $false; $mismatch = $false
    $m = Get-R 12
    switch ($m) {
        0 { $s.target_scope_status = (Get-Pick @('partially_resolved', 'unresolved', 'Resolved')); $fatal = $true }
        1 { $s.period_start_basis = 'unknown'; $fatal = $true }
        2 { $s.verified_first_use_utc = (Get-Pick @($null, '', '2026-10-15', '/Date(1760497200000)/', '2026-10-15T12:00:00+09:00', 20261015)); $fatal = $true }
        3 { $c = Get-Pick @('code_cache', 'transport_security', 'temp', 'hkcu_com', 'known_dll_path'); $s.core_sources[$c] = [ordered]@{ coverage_status = 'partial'; coverage_reason = (Get-Pick $coverPartialReasons) }; $fatal = $true }
        4 { $s.core_sources.local_storage = [ordered]@{ coverage_status = 'partial'; coverage_reason = 'compressed_unparsed' } }   # allowlisted, non-fatal
        5 { $s.core_sources.local_storage = [ordered]@{ coverage_status = 'partial'; coverage_reason = (Get-Pick @('parser_error', 'limit_reached')) }; $fatal = $true }
        6 { $s.primary_log.covered_from_utc = '2026-10-20T00:00:00Z'; $fatal = $true }
        7 { $s.Remove('core_sources'); $fatal = $true }
        8 {   # input 0.2: one case integrity precondition not met (never 'mismatch' here: that is case 9 below)
            $k = Get-Pick @('external_case_index_hash', 'external_summary_hash', 'summary_status', 'index_syntax', 'index_content', 'copy_hash_failures', 'manifest_status', 'issues_status', 'issues_count_consistent', 'issue_records_invalid', 'issue_codes_unrecognized', 'collector_version_status')
            $s.case_integrity[$k] = (Get-Pick @('not_provided', 'invalid', 'partial', 'limit', 'missing', 1, $false, $null, 'SECRET_SENTINEL_CI'))
            $fatal = $true
        }
        9 {   # input 0.2: interrupted collection, a missing block, or a hash mismatch (uninterpretable)
            switch (Get-R 4) {
                0 { $s.collection.aborted = (Get-Pick @($true, $null, 'false')) }
                1 { $s.collection.phases[(Get-Pick @($ph.Keys))] = (Get-Pick @('not_completed', 'absent', 'done')) }
                2 { $s.Remove((Get-Pick @('case_integrity', 'collection'))) }
                default { $s.case_integrity[(Get-Pick @('root_hash_status', 'external_case_index_hash', 'external_summary_hash'))] = 'mismatch'; $mismatch = $true }
            }
            $fatal = $true
        }
        default { }
    }
    return @{ S = $s; Fatal = $fatal; Mismatch = $mismatch }
}

function Invoke-Assess1 { param($In) return (Invoke-NikkeAssess -InputObject $In -Ledger $ledger) }
function Get-RankX { param([string]$L) switch ($L) { 'X1' { 1 } 'X2' { 2 } 'X3' { 3 } 'X4' { 4 } default { 0 } } }
function Remove-Rejections { param($R) $o = [ordered]@{}; foreach ($k in $R.Keys) { if ($k -cne 'input_rejections') { $o[$k] = $R[$k] } }; return $o }

$failures = New-Object 'System.Collections.Generic.List[string]'
$digestParts = New-Object 'System.Text.StringBuilder'
$checks = 0
$levels = @{}
for ($case = 1; $case -le $Iterations; $case++) {
    try {
        $n = Get-R 7
        $raw = New-Object 'System.Collections.Generic.List[object]'
        $validOnly = New-Object 'System.Collections.Generic.List[object]'
        $knownFatal = $false; $nonJson = $false; $knownTrigger = $false
        for ($i = 0; $i -lt $n; $i++) {
            $g = New-Finding
            if ((Get-R 10) -lt 3) {
                $mu = Invoke-Mutation $g.F
                $raw.Add($mu.Value)
                if ($mu.Fatal) { $knownFatal = $true }
                if ($mu.NonJson) { $nonJson = $true }
            }
            else {
                $raw.Add($g.F); $validOnly.Add($g.F)
                $f = $g.F; $e = $g.E
                $eff = [Math]::Min($gradeRank[$f.evidence_grade + ''] + 0, $gradeRank[$e.max_grade])
                if (($f.finding_status -ceq 'detected') -and $e.attack_specific -and ($suspicious -ccontains $f.proposition) -and ($eff -ge 2) -and -not (($f.Contains('coverage_reason')) -and ($f.coverage_reason -ceq 'origin_unverified'))) { $knownTrigger = $true }
                if (($f.coverage_status -cne 'complete') -and -not (($f.coverage_status -ceq 'partial') -and ($f.coverage_reason -ceq 'compressed_unparsed') -and (@('leveldb', 'http_cache') -ccontains $f.source_kind) -and ($f.finding_status -cne 'indeterminate'))) { $knownFatal = $true }
            }
        }
        if ((Get-R 8) -eq 0) { $raw.Add($raw.ToArray()) ; $knownFatal = $true }   # nested array as a finding
        $sc = New-ScopeCase
        if ($sc.Fatal) { $knownFatal = $true }
        $in = [ordered]@{ schema_version = 'nikke-dfir-assess-input/0.2'; findings = $raw.ToArray(); scope = $sc.S }

        $r1 = Invoke-Assess1 $in
        $c1 = ConvertTo-CanonicalJson $r1
        $levels[$r1.exfiltration_level + '/' + $r1.assessment_reason] = 1 + [int]$levels[$r1.exfiltration_level + '/' + $r1.assessment_reason]
        [void]$digestParts.Append($c1).Append("`n")
        # P1
        if ((ConvertTo-CanonicalJson (Invoke-Assess1 $in)) -cne $c1) { throw 'P1 output not deterministic' }
        # P2
        $arr = $raw.ToArray()
        for ($i = $arr.Count - 1; $i -gt 0; $i--) { $j = Get-R ($i + 1); $t = $arr[$i]; $arr[$i] = $arr[$j]; $arr[$j] = $t }
        $rs = Invoke-Assess1 ([ordered]@{ schema_version = 'nikke-dfir-assess-input/0.2'; findings = $arr; scope = $sc.S })
        if ((ConvertTo-CanonicalJson (Remove-Rejections $rs)) -cne (ConvertTo-CanonicalJson (Remove-Rejections $r1))) { throw 'P2 order changed the output' }
        # P3
        foreach ($bad in @('SECRET_SENTINEL', 'SENTINEL_USER', 'S-1-5-21', 'C:\\', '/Date(', '+09:00', 'FZ_UNKNOWN_CODE')) { if ($c1.IndexOf($bad, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw "P3 leaked <$bad>" } }
        # P4 / P5
        if ($r1.exfiltration_level -ceq 'X3') { throw 'P4 X3 returned' }
        if ($r1.exfiltration_level -ceq 'X4') {
            $ok = $false
            foreach ($fd in $r1.findings) { if (($fd.proposition -ceq 'exfiltration_content') -and ($fd.evidence_grade -ceq 'E4') -and ($fd.proposition_status -ceq 'observed')) { $ok = $true } }
            if (-not $ok) { throw 'P5 X4 without E4/observed exfiltration_content' }
        }
        # P6
        $fatalGap = $false; foreach ($gp in $r1.coverage_gaps) { if ($gp.fatal) { $fatalGap = $true } }
        if ($fatalGap -and ($r1.exfiltration_level -ceq 'X0')) { throw 'P6 X0 with a fatal gap' }
        if ($knownFatal -and ($r1.exfiltration_level -ceq 'X0')) { throw 'P6 X0 although the generator created a fatal condition' }
        # P7
        $rv = Invoke-Assess1 ([ordered]@{ schema_version = 'nikke-dfir-assess-input/0.2'; findings = $validOnly.ToArray(); scope = $sc.S })
        if (((Get-RankX $rv.exfiltration_level) -ge 1) -and ((Get-RankX $r1.exfiltration_level) -lt (Get-RankX $rv.exfiltration_level))) { throw "P7 positive lost: valid-only $($rv.exfiltration_level) -> mixed $($r1.exfiltration_level)" }
        if (($rv.assessment_reason -ceq 'suspicious_unresolved') -and ($r1.exfiltration_level -ceq 'X0')) { throw 'P7 suspicious result turned into X0 by garbage' }
        # P8
        $sv = Test-SchemaValue $r1 $schema['output'] $schema '$' -Strict
        if ($sv.Count -gt 0) { throw ('P8 schema: ' + (($sv | Select-Object -First 2) -join ' | ')) }
        # P9
        if (-not $nonJson) {
            $rj = Invoke-Assess1 (ConvertFrom-NikkeAssessJson ($in | ConvertTo-Json -Depth 20 -Compress))
            if ((ConvertTo-CanonicalJson $rj) -cne $c1) { throw 'P9 JSON path differs from object path' }
        }
        # P10
        # (a reported hash mismatch stops the automatic assessment by design: no finding is evaluated, spec 6.3)
        if ($sc.Mismatch -and $r1.input_interpretable) { throw 'P10 hash mismatch left the input interpretable' }
        if ($knownTrigger -and (-not $sc.Mismatch) -and (($r1.exfiltration_level -ceq 'X0') -or ($r1.assessment_reason -ceq 'coverage_insufficient'))) { throw "P10 attack-specific E2+ finding ignored ($($r1.exfiltration_level)/$($r1.assessment_reason))" }
        # P12 (input 0.2, U-1): the same findings and scope as input 0.1 never yield X0.
        $r01 = Invoke-Assess1 ([ordered]@{ schema_version = 'nikke-dfir-assess-input/0.1'; findings = $raw.ToArray(); scope = $sc.S })
        if ($r01.exfiltration_level -ceq 'X0') { throw 'P12 input 0.1 returned X0' }
        $checks += 11
    }
    catch {
        $failures.Add(("seed={0} case={1}: {2}" -f $Seed, $case, $_.Exception.Message))
    }
}

# P11 bounded cost (linear): 4x findings must cost < 10x time.
try {
    $mk = { param($n) $l = New-Object 'System.Collections.Generic.List[object]'; for ($i = 0; $i -lt $n; $i++) { $l.Add((New-Finding).F); $l.Add('garbage') }; [ordered]@{ schema_version = 'nikke-dfir-assess-input/0.2'; findings = $l.ToArray(); scope = (New-ScopeCase).S } }
    $small = & $mk 60; $big = & $mk 240
    $null = Invoke-Assess1 $small
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $null = Invoke-Assess1 $small; $t1 = $sw.Elapsed.TotalMilliseconds
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $null = Invoke-Assess1 $big; $t2 = $sw.Elapsed.TotalMilliseconds
    $ratio = $t2 / [Math]::Max(1.0, $t1)
    Write-Output ("P11 cost: 120 items {0:N0} ms, 480 items {1:N0} ms, ratio {2:N1}" -f $t1, $t2, $ratio)
    if ($ratio -ge 10) { $failures.Add("P11 super-linear cost ratio $ratio") }
    $checks++
}
catch { $failures.Add("P11 exception: $($_.Exception.Message)") }

$digest = Get-Sha256Hex $digestParts.ToString()
Write-Output ("Outcome distribution: " + ((@($levels.Keys) | Sort-Object | ForEach-Object { "$_=$($levels[$_])" }) -join ', '))
Write-Output ("Fuzz digest (seed {0}, {1} cases): {2}" -f $Seed, $Iterations, $digest)
if ((-not $PrintDigest) -and ($Seed -eq 20261107) -and ($Iterations -eq 120)) {
    if (-not (Test-Path -LiteralPath $goldenPath)) { $failures.Add('golden fuzz digest missing (run with -PrintDigest on PS 5.1)') }
    else {
        $gold = (ConvertFrom-NikkeAssessJson ([System.IO.File]::ReadAllText($goldenPath, [System.Text.Encoding]::UTF8))).digest
        if ($gold -cne $digest) { $failures.Add("fuzz digest differs from golden (PS 5.1 / 7 or behaviour change): $digest vs $gold") }
        else { Write-Output 'Fuzz digest matches golden (PS 5.1 reference)' }
    }
}
elseif (-not $PrintDigest) { Write-Output 'QUICK run: golden digest NOT compared (only seed 20261107 with 120 cases is the full fuzz check)' }
foreach ($f in $failures) { Write-Output "FAIL $f" }
Write-Output ("Fuzz: cases={0} property-checks={1} failures={2}" -f $Iterations, $checks, $failures.Count)
if ($failures.Count -gt 0) { Write-Output 'RESULT: FAIL'; exit 1 }
Write-Output 'RESULT: PASS'
exit 0
