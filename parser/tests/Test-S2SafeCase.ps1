#Requires -Version 5.1
<#
  S-2 letter-case comparison (Night3 review, isolated): unapproved HSTS rows whose Source / Kind is 'hsts' in another
  letter case (HSTS, Hsts). -Expect ci   = variant that rejects any letter case (expected: inconsistent);
                             -Expect exact = Night3 S-2 (exact 'hsts' only; expected: the upper-case rows are ignored).
  Also checks the canonical ON / production / explicit OFF modes and the R01-A contract (M07e, M08g, M08k) on one
  synthetic case. G-S2-ON: production is both implemented (mode on); the OFF scenarios set both HSTS rows to
  awaiting_real_data explicitly (test process only), so their meaning is unchanged.
  Synthetic B0 fixture only (written under $env:TEMP, removed at the end). Module state restored after every scenario.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-S2SafeCase.ps1 [-Expect ci|exact]
#>
param([ValidateSet('ci', 'exact')][string]$Expect = 'ci')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$root = Split-Path -Parent (Split-Path -Parent $here)
. ([IO.Path]::Combine($here, 'B0Fixture.ps1'))
. ([IO.Path]::Combine($here, 'TransportSecurityFixture.ps1'))
Import-Module ([IO.Path]::Combine($root, 'parser', 'src', 'B0Case.psm1')) -Force
Import-Module ([IO.Path]::Combine($root, 'parser', 'src', 'B0ToAssess.psm1')) -Force
Import-Module ([IO.Path]::Combine($root, 'assess', 'src', 'AssessJson.psm1')) -Force
Import-Module ([IO.Path]::Combine($root, 'assess', 'src', 'Assess.psm1')) -Force
$Ledger = ConvertFrom-NikkeAssessJson ([IO.File]::ReadAllText([IO.Path]::Combine($root, 'assess', 'config', 'ioc-ledger.json'), [Text.Encoding]::UTF8))
$Mod = Get-Module B0ToAssess

$script:Pass = 0; $script:Fail = 0
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '')
    if ($Cond) { $script:Pass++; Write-Output ('PASS    ' + $Id + ' ' + $Name) } else { $script:Fail++; Write-Output ('FAIL    ' + $Id + ' ' + $Name + ' | ' + $Detail) } }

$plan0 = & $Mod { , $script:CheckPlan }
$plan0Json = ConvertTo-Json -InputObject @(Get-NikkeB0CheckPlan) -Depth 5 -Compress
function Restore-Plan { & $Mod { param($p) $script:CheckPlan = $p } $plan0 }
function Test-Restored { return ((ConvertTo-Json -InputObject @(Get-NikkeB0CheckPlan) -Depth 5 -Compress) -ceq $plan0Json) }
$C = 'HSTS_INSIGHTJS_COM'; $A = 'HSTS_ANALYTICS_INSIGHTJS_COM'; $O = 'HSTS_INSIGHTJS_ORG'
function New-Plan([scriptblock]$Edit) {
    $l = New-Object System.Collections.ArrayList
    foreach ($q in $plan0) { $h = @{}; foreach ($k in $q.Keys) { $h[$k] = $q[$k] }; [void]$l.Add($h) }
    & $Edit $l
    return , ($l.ToArray())
}
function Get-Q($l, [string]$Code) { return @($l | Where-Object { $_.Code -ceq $Code })[0] }
function Copy-Q($q) { $h = @{}; foreach ($k in $q.Keys) { $h[$k] = $q[$k] }; return $h }
function Set-On($l) { foreach ($q in $l) { if (@($C, $A) -ccontains $q.Code) { $q.State = 'implemented' } } }
function Set-Off($l) { foreach ($q in $l) { if (@($C, $A) -ccontains $q.Code) { $q.State = 'awaiting_real_data' } } }
function Add-Row($l, $Code, [string]$Src, [string]$Kind) { $q = Copy-Q (Get-Q $l $C); if ($null -eq $Code) { $q.Remove('Code') } else { $q.Code = $Code }; $q.Source = $Src; $q.Kind = $Kind; $q.State = 'implemented'; [void]$l.Add($q) }

# synthetic case: every HSTS variant collected without IOC keys, external hashes verified
$caseDir = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('S2C_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)))
[void][IO.Directory]::CreateDirectory($caseDir)
try {
    $Cs = New-FixStandard ([IO.Path]::Combine($caseDir, 'neg'))
    foreach ($v in @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')) {
        $cat = 'current_' + $v + '_hsts'; $k = @($Cs.Manifest | Where-Object { $_.category -cne $cat }); $Cs.Manifest.Clear(); foreach ($x in $k) { [void]$Cs.Manifest.Add($x) }; [void]$Cs.Coverage.Remove($cat)
        [void](Add-FixEvidence $Cs $cat ('profiles\current\' + $v + '\tbs_cache\TransportSecurity') ([string]$Cs.Profiles[0].profile_path + '\AppData\Roaming\' + $v + '\tbs_cache\TransportSecurity') (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ (Get-TsFxRandomKey 3))))))
    }
    $fin = Complete-FixCase $Cs
    $Model = Read-NikkeB0Case -CaseRoot $Cs.Root -ExternalRootHash $fin.IndexSha -ExternalSummaryHash (Get-FixSha ([IO.File]::ReadAllBytes([IO.Path]::Combine($Cs.Root, 'SUMMARY_SAFE_TO_SHARE.json'))))

    function Invoke-Plan($Plan) {
        $r = @{ Mode = $null; Ex = 'none'; Ts = $null; Level = $null; NotEval = $null; In = $null }
        try {
            & $Mod { param($x) $script:CheckPlan = $x } $Plan
            $r.Mode = & $Mod { Get-HstsConnectionMode }
            try {
                $b = ConvertTo-NikkeAssessInput -Model $Model
                $o = Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger $Ledger
                $t = $b.AssessInput.scope.core_sources.transport_security
                $r.Ts = $t.coverage_status + '/' + $t.coverage_reason; $r.Level = [string]$o.exfiltration_level; $r.In = $b.AssessInput
                $r.NotEval = (@($b.AssessInput.findings | Where-Object { ($_.source_kind -ceq 'hsts') -and -not (($_.finding_status -ceq 'indeterminate') -and ($_.coverage_status -cne 'complete') -and ($null -eq $_.evidence_grade)) }).Count -eq 0)
            }
            catch { $r.Ex = $_.Exception.GetType().Name }
        }
        finally { Restore-Plan }
        return $r
    }

    $prodOn = Invoke-Plan (New-Plan { param($l) })
    $prodOff = Invoke-Plan (New-Plan { param($l) Set-Off $l })
    $canonOn = Invoke-Plan (New-Plan { param($l) Set-On $l })
    # G-S2-ON: production is on; the unimplemented core sources keep the production builder at XU (never X0)
    Check 'S2C-05' 'production ON (G-S2-ON): mode on, builder runs, transport_security complete/none, Assess input identical to canonical ON, XU (not X0)' (($prodOn.Mode -ceq 'on') -and ($prodOn.Ex -ceq 'none') -and ($prodOn.Ts -ceq 'complete/none') -and ((ConvertTo-Json -InputObject $prodOn.In -Depth 30 -Compress) -ceq (ConvertTo-Json -InputObject $canonOn.In -Depth 30 -Compress)) -and ($prodOn.Level -ceq 'XU')) ($prodOn.Mode + ' ' + $prodOn.Ts + ' ' + $prodOn.Level + ' ex=' + $prodOn.Ex)
    Check 'S2C-05-OFF' 'explicit OFF (both awaiting, test process only): mode off, builder runs, transport_security unsupported/not_implemented, HSTS not evaluated, XU' (($prodOff.Mode -ceq 'off') -and ($prodOff.Ex -ceq 'none') -and ($prodOff.Ts -ceq 'unsupported/not_implemented') -and $prodOff.NotEval -and ($prodOff.Level -ceq 'XU')) ($prodOff.Mode + ' ' + $prodOff.Ts + ' ' + $prodOff.Level + ' ex=' + $prodOff.Ex)
    Check 'S2C-04' 'canonical ON (test process only): mode on, builder runs, transport_security complete/none (UB5-C1-a negative)' (($canonOn.Mode -ceq 'on') -and ($canonOn.Ex -ceq 'none') -and ($canonOn.Ts -ceq 'complete/none')) ($canonOn.Mode + ' ' + $canonOn.Ts + ' ' + $canonOn.Level + ' ex=' + $canonOn.Ex)
    Write-Output ('OBS     S2C-04-LEVEL canonical ON builder level=' + $canonOn.Level)

    # letter-case cases: expected mode per variant ('ci' rejects every case variant, 'exact' only 'hsts')
    $cases = [ordered]@{
        'S2C-01 Source=HSTS, Kind=HSTS, Code=ORG'  = @({ param($l) Set-On $l; Add-Row $l $O 'HSTS' 'HSTS' }, 'inconsistent', 'on')
        'S2C-02 Source=Hsts, Kind=hsts, Code=ORG'  = @({ param($l) Set-On $l; Add-Row $l $O 'Hsts' 'hsts' }, 'inconsistent', 'inconsistent')
        'S2C-03 Code missing, Source=HSTS'         = @({ param($l) Set-On $l; Add-Row $l $null 'HSTS' 'other' }, 'inconsistent', 'on')
        'S2C-06 Source=hSTS, Kind=other, Code=ORG' = @({ param($l) Set-On $l; Add-Row $l $O 'hSTS' 'other' }, 'inconsistent', 'on')
        'S2C-07 Kind=HSTS, Source=other, Code=ORG' = @({ param($l) Set-On $l; Add-Row $l $O 'other' 'HSTS' }, 'inconsistent', 'on')
        'S2C-08 explicit OFF + Source=HSTS, Code=ORG' = @({ param($l) Set-Off $l; Add-Row $l $O 'HSTS' 'HSTS' }, 'inconsistent', 'off')
        'S2C-09 control: Source=HSTSX (not hsts), Code=ORG' = @({ param($l) Set-On $l; Add-Row $l $O 'HSTSX' 'other' }, 'on', 'on')
    }
    foreach ($id in $cases.Keys) {
        $want = $(if ($Expect -ceq 'ci') { $cases[$id][1] } else { $cases[$id][2] })
        $r = Invoke-Plan (New-Plan $cases[$id][0])
        $safe = $true
        if ($r.Mode -cne 'on') {
            # not on: never a connection effect - builder stops (R01-A class) or runs with HSTS not evaluated / not X0
            $safe = ($r.Ex -ceq 'PropertyNotFoundException') -or (($r.Ex -ceq 'none') -and ($r.Ts -ceq 'unsupported/not_implemented') -and $r.NotEval -and ($r.Level -cne 'X0'))
        }
        Check ($id.Split(' ')[0]) ($id.Substring($id.IndexOf(' ') + 1) + ' -> mode ' + $want + ' (' + $Expect + '); when not on, no connection effect') (($r.Mode -ceq $want) -and $safe) ('mode=' + $r.Mode + ' ex=' + $r.Ex + ' ts=' + $r.Ts + ' level=' + $r.Level)
        Write-Output ('OBS     ' + $id.Split(' ')[0] + '-RESULT mode=' + $r.Mode + ' builder_exception=' + $r.Ex + ' ts=' + $r.Ts + ' level=' + $r.Level)
    }

    # R01-A contract (unchanged): M07e / M08g -> inconsistent + builder PropertyNotFoundException; M08k -> inconsistent, builder runs, not evaluated
    $m07e = Invoke-Plan (New-Plan { param($l) Set-On $l; (Get-Q $l $A).Remove('State') })
    $m08g = Invoke-Plan (New-Plan { param($l) Set-On $l; (Get-Q $l $C).Remove('Kind') })
    $m08k = Invoke-Plan (New-Plan { param($l) Set-Off $l; (Get-Q $l $A).Prop = 'exposure' })
    Check 'S2C-R01-M07e' 'M07e (State key missing): mode inconsistent, builder PropertyNotFoundException' (($m07e.Mode -ceq 'inconsistent') -and ($m07e.Ex -ceq 'PropertyNotFoundException')) ('mode=' + $m07e.Mode + ' ex=' + $m07e.Ex)
    Check 'S2C-R01-M08g' 'M08g (Kind key missing): mode inconsistent, builder PropertyNotFoundException' (($m08g.Mode -ceq 'inconsistent') -and ($m08g.Ex -ceq 'PropertyNotFoundException')) ('mode=' + $m08g.Mode + ' ex=' + $m08g.Ex)
    Check 'S2C-R01-M08k' 'M08k (awaiting, bad Prop): mode inconsistent, builder runs, transport_security unsupported/not_implemented, HSTS not evaluated, not X0' (($m08k.Mode -ceq 'inconsistent') -and ($m08k.Ex -ceq 'none') -and ($m08k.Ts -ceq 'unsupported/not_implemented') -and $m08k.NotEval -and ($m08k.Level -cne 'X0')) ('mode=' + $m08k.Mode + ' ts=' + $m08k.Ts + ' level=' + $m08k.Level + ' ex=' + $m08k.Ex)
    # M08k changes the analytics row's Prop, so its not-evaluated findings carry that Prop (R01: PROPOSITION_MISMATCH); only the
    # connection effect is compared with production OFF: identical core_sources.transport_security
    Check 'S2C-OFFTS' 'M08k core_sources.transport_security equals explicit OFF (inconsistent = off)' ((ConvertTo-Json -InputObject $m08k.In.scope.core_sources.transport_security -Compress) -ceq (ConvertTo-Json -InputObject $prodOff.In.scope.core_sources.transport_security -Compress)) ''
}
finally {
    Restore-Plan
    try { [IO.Directory]::Delete($caseDir, $true) } catch { Write-Output 'NOTE    case folder not removed' }
}
Check 'S2C-RESTORE' 'module check plan restored' (Test-Restored) ''
Write-Output ('S2-SAFE CASE (' + $Expect + '): PASS={0} FAIL={1}' -f $script:Pass, $script:Fail)
if ($script:Fail -gt 0) { exit 1 }
exit 0
