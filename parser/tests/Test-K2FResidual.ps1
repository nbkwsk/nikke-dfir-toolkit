#Requires -Version 5.1
<#
  Unit tests for parser/src/K2FResidual.psm1 (K2F residual / COM-hijack persistence v0.1).
  Synthetic in-memory data only: invented SIDs, user names, paths and 64-hex names. No case folder, no file
  outside this repository is read (only the module itself and assess/config/ioc-ledger.json), nothing is written,
  no registry / process / network access.

  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-K2FResidual.ps1
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$SrcFile = [IO.Path]::Combine((Split-Path -Parent $here), 'src', 'K2FResidual.psm1')
$LedgerFile = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $here)), 'assess', 'config', 'ioc-ledger.json')
Import-Module $SrcFile -Force -DisableNameChecking

$script:Pass = 0; $script:Fail = 0
$script:All = New-Object System.Collections.ArrayList
$script:Obs = New-Object System.Collections.ArrayList
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '')
    if ($Cond) { $script:Pass++; Write-Output ('PASS    ' + $Id + ' ' + $Name) } else { $script:Fail++; Write-Output ('FAIL    ' + $Id + ' ' + $Name + ' | ' + $Detail) } }

# ---------------------------------------------------------------- invented fixture values (not from any PC)
$SID_ME = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
$SID_B = 'S-1-5-21-1111111111-2222222222-3333333333-1002'
$SID_X = 'S-1-5-21-1111111111-2222222222-3333333333-1999'   # not in profiles.json
$PATH_ME = 'C:\Users\fixture_user_alpha'
$PATH_B = 'C:\Users\fixture_user_bravo'
$HEX = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0'
$PEH_TAIL = '\AppData\Local\Google\Chrome\User Data\PlatformExperienceHelper\' + $HEX + '\platform_experience_helper.dll'
$PEH_ME = $PATH_ME + $PEH_TAIL
$PEH_B = $PATH_B + $PEH_TAIL
$ClsidKey = 'Software\Classes\CLSID\{E77CC89B-7401-4C04-8CED-149DB35ADD04}'
$Secrets = @($SID_ME, $SID_B, $SID_X, '1111111111', 'fixture_user', $HEX.Substring(0, 16), 'AppData', 'C:\\', 'Program Files', 'platform_experience_helper', 'PlatformExperienceHelper', 'wpc.dll', 'System32', 'FixtureFriendlyName')

function New-Val { param($Name, $Kind, $Data) return [pscustomobject]@{ name = $Name; kind = $Kind; data = $Data } }
function New-Row { param($Hive, $Key, $View, [bool]$Exists, $Values, $Status) return [pscustomobject]@{ hive = $Hive; key = $Key; view = $View; exists = $Exists; values = @($Values); status = $Status } }
function Get-Rows {
    <# Spec per view: 'absent' | 'fail' | 'noinproc' | 'nodefault' | 'empty' | @{ Kind; Data } #>
    param([string]$Hive, [string]$Sid, $R64 = 'absent', $R32 = 'absent', $ClsidDefault = $null)
    $pfx = ''; if (-not [string]::IsNullOrEmpty($Sid)) { $pfx = $Sid + '\' }
    $out = @()
    foreach ($pair in @(@('Registry64', $R64), @('Registry32', $R32))) {
        $v = $pair[0]; $spec = $pair[1]
        $ck = $pfx + $ClsidKey; $ik = $ck + '\InprocServer32'
        if (($spec -is [string]) -and ($spec -ceq 'fail')) { $out += New-Row $Hive $ck $v $false @() 'unavailable'; $out += New-Row $Hive $ik $v $false @() 'unavailable'; continue }
        if (($spec -is [string]) -and ($spec -ceq 'absent')) { $out += New-Row $Hive $ck $v $false @() 'read'; $out += New-Row $Hive $ik $v $false @() 'read'; continue }
        $cv = @(); if ($null -ne $ClsidDefault) { $cv = @((New-Val '' 'String' $ClsidDefault)) }
        $out += New-Row $Hive $ck $v $true $cv 'read'
        if ($spec -is [string]) {
            switch -CaseSensitive ($spec) {
                'noinproc' { $out += New-Row $Hive $ik $v $false @() 'read' }
                'nodefault' { $out += New-Row $Hive $ik $v $true @((New-Val 'ThreadingModel' 'String' 'Apartment')) 'read' }
                'empty' { $out += New-Row $Hive $ik $v $true @((New-Val '' 'String' '')) 'read' }
            }
        }
        else { $out += New-Row $Hive $ik $v $true @((New-Val '' $spec.Kind $spec.Data), (New-Val 'ThreadingModel' 'String' 'Both')) 'read' }
    }
    return , $out
}
function Sz { param($D) return @{ Kind = 'String'; Data = $D } }
$MachineWpc = Get-Rows 'LocalMachine' $null (@{ Kind = 'ExpandString'; Data = '%SystemRoot%\System32\wpc.dll' }) (@{ Kind = 'ExpandString'; Data = '%SystemRoot%\SysWOW64\wpc.dll' })

function New-Scn {
    return @{
        ComStatus = 'ok'; ComRows = @((Get-Rows 'CurrentUser' $null) + $MachineWpc)
        ProfileStatus = 'ok'
        ProfileRows = @(@{ Sid = $SID_ME; Path = $PATH_ME; IsCollectorUser = $true }, @{ Sid = $SID_B; Path = $PATH_B; IsCollectorUser = $false })
        Aliases = @{ current = @{ SidOrdinal = 1; Attribution = 'path_prefix_verified' }; sid_1 = @{ SidOrdinal = 2; Attribution = 'by_construction' } }
        Entries = (New-Object System.Collections.ArrayList); Sources = (New-Object System.Collections.ArrayList)
        Coverage = @{ RegistryPhase = 'completed'; ChromeArtifacts = @{ current = @{ Status = 'complete'; Reason = 'none' }; sid_1 = @{ Status = 'complete'; Reason = 'none' } }; ChromeRemnants = @{ Status = 'complete'; Reason = 'none' } }
        Ei = @{}; CaseOk = $true; NegativeAllowed = $true; Utc = '2026-11-01T00:00:00.0000000Z'
    }
}
function Add-File {
    param($Scn, [string]$Category, [string]$Rel, [string]$Source, [string]$Status = 'RESOLVED', [bool]$Unstable = $false, [string]$Ei = 'verified')
    $idx = $Scn.Entries.Count
    [void]$Scn.Entries.Add(@{ Index = $idx; Category = $Category; Rel = $Rel; Leaf = $Rel.Substring($Rel.LastIndexOf('/') + 1); Status = $Status; Unstable = $Unstable; SourceModifiedUtc = '2026-10-01T00:00:00.0000000Z'; Hash = $null; Hex64Dir = $true })
    [void]$Scn.Sources.Add($Source)
    $Scn.Ei[$idx] = $Ei
}
function Add-Peh { param($Scn, [string]$Alias = 'current', [string]$Source = $PEH_ME, [string]$Leaf = 'platform_experience_helper.dll', [string]$Status = 'RESOLVED', [bool]$Unstable = $false, [string]$Ei = 'verified')
    $src = $Source.Substring(0, $Source.LastIndexOf('\') + 1) + $Leaf
    Add-File $Scn ('chrome_artifacts_' + $Alias) ('chrome_suspect/' + $Alias + '/' + $HEX + '/' + $Leaf) $src $Status $Unstable $Ei }
function Run {
    param($Scn)
    $obs = ConvertTo-NikkeK2FObservation -ComStatus $Scn.ComStatus -ComRows $Scn.ComRows -ProfileStatus $Scn.ProfileStatus -ProfileRows $Scn.ProfileRows -Aliases $Scn.Aliases -ManifestEntries $Scn.Entries -ManifestSources $Scn.Sources
    [void]$script:Obs.Add($obs)
    $r = Get-NikkeK2FResidualResult -Observation $obs -Coverage $Scn.Coverage -EvidenceIntegrity $Scn.Ei -CaseOk $Scn.CaseOk -NegativeAllowed $Scn.NegativeAllowed -CollectionUtc $Scn.Utc
    [void]$script:All.Add($r)
    return $r
}
function F { param($R, [string]$Code, $SourceId = 'SID_ALIAS_01')
    if ($null -eq $SourceId) { return , @($R.findings | Where-Object { ($_.finding_code -ceq $Code) -and ($null -eq $_.source_id) }) }
    return , @($R.findings | Where-Object { ($_.finding_code -ceq $Code) -and ($_.source_id -ceq $SourceId) }) }
function One { param($R, [string]$Code, $SourceId = 'SID_ALIAS_01') $x = F $R $Code $SourceId; if ($x.Count -eq 1) { return $x[0] }; return $null }
function Desc { param($f) if ($null -eq $f) { return '<none / not exactly one>' }; return ($f.finding_status + '/' + $f.evidence_grade + '/' + $f.proposition_status + '/' + $f.persistence_detail + ' cov=' + $f.coverage_status + ':' + $f.coverage_reason + ' bl=' + (@($f.e3_blockers) -join ',')) }
function Subj { param($R, $SourceId) return @($R.subjects | Where-Object { $_.source_id -ceq $SourceId })[0] }
function IsCand { param($f) return (($null -ne $f) -and ($f.finding_status -ceq 'detected') -and ($f.evidence_grade -ceq 'E2') -and ($f.proposition_status -ceq 'suspected') -and ($f.e3_evaluation -ceq 'candidate') -and (@($f.e3_blockers).Count -eq 0)) }
function Det { param($R, [string]$Prop) return , @($R.findings | Where-Object { ($_.proposition -ceq $Prop) -and ($_.finding_status -ceq 'detected') }) }

# ---------------------------------------------------------------- KR01 COM + same-path verified DLL = E3 candidate
$s = New-Scn
$s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME) 'absent') + $MachineWpc)
Add-Peh $s
$r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $d = One $r 'PEH_64HEX_DLL_PRESENT'
Check 'KR01a' 'COM InprocServer32 (R64) -> PEH 64-hex path + same-path verified copy: every E3 condition holds (e3_evaluation=candidate) but the emitted grade is E2/suspected (KR-R01)' ((IsCand $c) -and ($c.persistence_detail -ceq 'dll_present') -and ($c.evidence_integrity -ceq 'verified') -and (-not $r.e3_enabled) -and (@($r.notes) -ccontains 'E3_CANDIDATE_NOT_EMITTED_PENDING_VALIDATION')) (Desc $c)
Check 'KR01b' 'the DLL itself stays E2 (D-04) and shares the evidence group of the COM finding' (($null -ne $d) -and ($d.evidence_grade -ceq 'E2') -and ($d.evidence_group -ceq $c.evidence_group) -and ($null -ne $c.evidence_group)) (Desc $d)
Check 'KR01c' 'COM + DLL counted as ONE install candidate (group count 1, e3 candidate group 1, correlation com_dll_same_path_verified, proposition suspected)' (($r.propositions.persistence_install.proposition_status -ceq 'suspected') -and ($r.propositions.persistence_install.e3_candidate_group_count -eq 1) -and ($r.evidence_groups[0].e3_candidate -eq $true) -and ($r.propositions.persistence_install.candidate_group_count -eq 1) -and ($r.counters.install_candidate_groups -eq 1) -and (@($r.evidence_groups).Count -eq 1) -and ($r.evidence_groups[0].correlation -ceq 'com_dll_same_path_verified')) ('groups=' + @($r.evidence_groups).Count + ' cg=' + $r.propositions.persistence_install.candidate_group_count)
Check 'KR01d' 'load / current state not evaluated; DLL time is file metadata, COM time unavailable' ((-not $r.current_state_evaluated) -and (-not $r.load_evaluated) -and ($r.propositions.persistence_load.proposition_status -ceq 'unknown') -and ($d.time_basis -ceq 'file_metadata_utc') -and ($c.time_basis -ceq 'unavailable') -and ($r.time_basis -ceq 'collection_snapshot')) ''
Check 'KR01e' 'subject reports referenced copy and verified DLL counts' (((Subj $r 'SID_ALIAS_01').com.views.registry64.referenced_copy -ceq 'same_path_copy') -and ((Subj $r 'SID_ALIAS_01').dll.referenced_by_com -eq 1) -and ((Subj $r 'SID_ALIAS_01').dll.peh_dll_verified -eq 1)) ''

# ---------------------------------------------------------------- KR02 DLL only
$s = New-Scn; Add-Peh $s; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $d = One $r 'PEH_64HEX_DLL_PRESENT'
Check 'KR02' 'DLL without COM registration: P3-02 E2 suspected, P3-01 not_detected, no E3 anywhere, group dll_without_com_link' (($d.evidence_grade -ceq 'E2') -and ($c.finding_status -ceq 'not_detected') -and ($r.propositions.persistence_install.max_grade -ceq 'E2') -and ($r.propositions.persistence_install.proposition_status -ceq 'suspected') -and ($r.evidence_groups[0].correlation -ceq 'dll_without_com_link')) ((Desc $d) + ' | ' + (Desc $c))

# ---------------------------------------------------------------- KR03 COM only, file not evaluable
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + $MachineWpc)
$s.Coverage.ChromeArtifacts.current = @{ Status = 'missing'; Reason = 'source_missing' }
$r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $d = One $r 'PEH_64HEX_DLL_PRESENT'
Check 'KR03a' 'COM only (DLL not in case): P3-01 E2 registered with referenced_file_not_in_case' (($c.evidence_grade -ceq 'E2') -and ($c.persistence_detail -ceq 'registered') -and (@($c.e3_blockers) -ccontains 'referenced_file_not_in_case')) (Desc $c)
Check 'KR03b' 'PEH folder missing is not a negative: P3-02 indeterminate missing, notes REFERENCED_DLL_NOT_IN_CASE + PEH_FOLDER_ABSENCE_UNCONFIRMED' (($d.finding_status -ceq 'indeterminate') -and ($d.coverage_status -ceq 'missing') -and (@($r.notes) -ccontains 'REFERENCED_DLL_NOT_IN_CASE') -and (@($r.notes) -ccontains 'PEH_FOLDER_ABSENCE_UNCONFIRMED') -and ($r.evidence_groups[0].correlation -ceq 'com_only')) (Desc $d)

# ---------------------------------------------------------------- KR04 empty COM value only
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'empty' 'absent') + $MachineWpc); $r = Run $s
$e = One $r 'COM_CLSID_DEFAULT_EMPTY'; $x = One $r 'COM_REMNANTS_CORRELATED'
Check 'KR04a' 'empty default value: cleanup=suspected E2 cleanup_possible only; no persistence_install detection; correlation not_detected' (($e.finding_status -ceq 'detected') -and ($e.evidence_grade -ceq 'E2') -and ($e.proposition -ceq 'cleanup') -and ($e.persistence_detail -ceq 'cleanup_possible') -and ((Det $r 'persistence_install').Count -eq 0) -and ($x.finding_status -ceq 'not_detected') -and (@($r.notes) -ccontains 'DELETION_ACTOR_UNKNOWN')) ((Desc $e) + ' | ' + (Desc $x))
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'nodefault' 'absent') + $MachineWpc); $r = Run $s
$e = One $r 'COM_CLSID_DEFAULT_EMPTY'
Check 'KR04b' 'InprocServer32 without a default value: reported as no_default_value, NOT treated as empty (no detection), noted INPROC_DEFAULT_VALUE_MISSING (KR-R05)' (($e.finding_status -ceq 'not_detected') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.inproc_default -ceq 'no_default_value') -and (@($r.notes) -ccontains 'INPROC_DEFAULT_VALUE_MISSING')) (Desc $e)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'noinproc' 'absent') + $MachineWpc); $r = Run $s
Check 'KR04c' 'CLSID key without InprocServer32: not a detection, recorded as CLSID_KEY_WITHOUT_INPROC' (((One $r 'COM_CLSID_DEFAULT_EMPTY').finding_status -ceq 'not_detected') -and (@($r.notes) -ccontains 'CLSID_KEY_WITHOUT_INPROC') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.clsid_key -ceq 'key_present')) ''

# ---------------------------------------------------------------- KR05 .dll.old only
$s = New-Scn; Add-Peh $s -Leaf 'platform_experience_helper.dll.old'; $r = Run $s
$o = One $r 'DLL_OLD_REMNANT'
Check 'KR05' '.dll.old alone: DLL_OLD_REMNANT cleanup=suspected E2; no persistence_install detection' (($o.finding_status -ceq 'detected') -and ($o.evidence_grade -ceq 'E2') -and ($o.proposition -ceq 'cleanup') -and ((Det $r 'persistence_install').Count -eq 0) -and ((Subj $r 'SID_ALIAS_01').past_traces.dll_old -eq 1)) (Desc $o)

# ---------------------------------------------------------------- KR06 empty COM + same-account remnant
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'empty' 'empty') + $MachineWpc)
Add-Peh $s -Leaf 'platform_experience_helper.dll.old'; Add-Peh $s -Leaf 'old-clsid.txt'; $r = Run $s
$x = One $r 'COM_REMNANTS_CORRELATED'; $e = One $r 'COM_CLSID_DEFAULT_EMPTY'
Check 'KR06a' 'empty COM + .dll.old/old-clsid.txt (same account): past persistence_install=suspected E2, implied_by P3-03, never probable' (($x.finding_status -ceq 'detected') -and ($x.evidence_grade -ceq 'E2') -and ($x.proposition_status -ceq 'suspected') -and (@($x.implied_by) -ccontains 'P3-03') -and ($r.propositions.persistence_install.proposition_status -ceq 'suspected')) (Desc $x)
Check 'KR06b' 'all three traces form ONE evidence group (empty_com_with_remnants)' ((@($r.evidence_groups).Count -eq 1) -and ($r.evidence_groups[0].correlation -ceq 'empty_com_with_remnants') -and ($e.evidence_group -ceq $x.evidence_group) -and (@((F $r 'DLL_OLD_REMNANT') | Where-Object { $_.evidence_group -ceq $x.evidence_group }).Count -eq 2)) ('groups=' + @($r.evidence_groups).Count)

# ---------------------------------------------------------------- KR07 HKLM wpc.dll is not malicious by itself
$s = New-Scn; $r = Run $s
$m = @($r.subjects | Where-Object { $_.scope -ceq 'machine' })[0]
Check 'KR07' 'HKLM wpc.dll registration only: no detection at all; machine subject value_class wpc_dll; no machine P3-01 finding' ((@($r.findings | Where-Object { $_.finding_status -ceq 'detected' }).Count -eq 0) -and ($m.com.views.registry64.value_class -ceq 'wpc_dll') -and ($m.com.views.registry64.value_kind -ceq 'reg_expand_sz') -and ((F $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' $null).Count -eq 0)) ''

# ---------------------------------------------------------------- KR08 HKCU and HKU\<own SID> duplicate
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + (Get-Rows 'Users' $SID_ME (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s; $r = Run $s
Check 'KR08a' 'HKCU + HKU same SID: rows merged (4), one P3-01 finding, still an E3 candidate, one group' (($r.counters.com_rows_merged -eq 4) -and ((F $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').Count -eq 1) -and (IsCand (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL')) -and (@($r.evidence_groups).Count -eq 1)) ('merged=' + $r.counters.com_rows_merged)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + (Get-Rows 'Users' $SID_ME (Sz 'C:\Windows\System32\other.dll')) + $MachineWpc); Add-Peh $s; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'KR08b' 'HKCU and HKU disagree for the same SID/view: rows_conflict, E2 with com_rows_conflict' (($c.evidence_grade -ceq 'E2') -and (@($c.e3_blockers) -ccontains 'com_rows_conflict') -and ((Subj $r 'SID_ALIAS_01').com.rows_conflict -eq $true)) (Desc $c)

# ---------------------------------------------------------------- KR09 Registry32 vs Registry64
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'absent' (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $u = Subj $r 'SID_ALIAS_01'
Check 'KR09' 'value only in the Registry32 view: views kept apart, E2 with registry32_only' (($c.evidence_grade -ceq 'E2') -and (@($c.e3_blockers) -ccontains 'registry32_only') -and ($u.com.views.registry64.inproc_default -ceq 'key_absent') -and ($u.com.views.registry32.inproc_default -ceq 'value_present')) (Desc $c)

# ---------------------------------------------------------------- KR10 other SID / unloaded hive
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null) + (Get-Rows 'Users' $SID_B) + $MachineWpc); $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'SID_ALIAS_02'
Check 'KR10a' 'other SID with every row exists=false (unloaded hive): indeterminate not_collected/account_not_accessible, never not_detected' (($c.finding_status -ceq 'indeterminate') -and ($c.coverage_status -ceq 'not_collected') -and ($c.coverage_reason -ceq 'account_not_accessible') -and (@($r.notes) -ccontains 'HKU_UNLOADED_HIVE_NOT_DISTINGUISHABLE')) (Desc $c)
$s = New-Scn; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'SID_ALIAS_02'
Check 'KR10b' 'other SID without any HKU row (standard user run): indeterminate, proposition stays unknown' (($c.finding_status -ceq 'indeterminate') -and ($r.propositions.persistence_install.proposition_status -ceq 'unknown')) (Desc $c)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null) + (Get-Rows 'Users' $SID_B (Sz $PEH_B)) + $MachineWpc); Add-Peh $s -Alias 'sid_1' -Source $PEH_B; $r = Run $s
Check 'KR10c' 'loaded HKU hive of another SID + its own DLL copy: E3 candidate for SID_ALIAS_02' (IsCand (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'SID_ALIAS_02')) (Desc (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'SID_ALIAS_02'))
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null) + (Get-Rows 'Users' $SID_X (Sz $PEH_ME)) + $MachineWpc); $r = Run $s
$c = @($r.findings | Where-Object { ($_.finding_code -ceq 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL') -and ($null -eq $_.source_id) -and ($_.finding_status -ceq 'detected') })
Check 'KR10d' 'HKU SID not in profiles.json: unresolved subject, at most E2 with no source_id, sid_unresolved coverage' (($c.Count -eq 1) -and ($c[0].evidence_grade -ceq 'E2') -and ($c[0].coverage_reason -ceq 'sid_unresolved') -and ($r.counters.com_rows_unmapped_sid -eq 4)) ''

# ---------------------------------------------------------------- KR11 copy integrity / unstable source
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s -Status 'HASH_MISMATCH' -Ei 'unverified'; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $d = One $r 'PEH_64HEX_DLL_PRESENT'
Check 'KR11a' 'hash mismatch copy: P3-01 E2 copy_not_verified; P3-02 indeterminate partial (never not_detected)' ((@($c.e3_blockers) -ccontains 'copy_not_verified') -and ($c.evidence_grade -ceq 'E2') -and ($d.finding_status -ceq 'indeterminate') -and ($d.coverage_status -ceq 'partial')) ((Desc $c) + ' | ' + (Desc $d))
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s -Unstable $true; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'; $d = One $r 'PEH_64HEX_DLL_PRESENT'
Check 'KR11b' 'source_changed_or_unstable=true: P3-01 E2 source_unstable; P3-02 detected E2 partial/source_changed_during_scan' ((@($c.e3_blockers) -ccontains 'source_unstable') -and ($c.evidence_grade -ceq 'E2') -and ($d.coverage_status -ceq 'partial') -and ($d.coverage_reason -ceq 'source_changed_during_scan')) ((Desc $c) + ' | ' + (Desc $d))
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s -Ei 'case_only'; $r = Run $s
Check 'KR11c' 'copy not listed in the case index (evidence_integrity case_only): E2 copy_integrity_unverified' (@((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').e3_blockers) -ccontains 'copy_integrity_unverified') (Desc (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'))

# ---------------------------------------------------------------- KR12 PEH collection failures / limits
$s = New-Scn; $s.Coverage.ChromeArtifacts.current = @{ Status = 'partial'; Reason = 'limit_reached' }; $r = Run $s
$d = One $r 'PEH_64HEX_DLL_PRESENT'
Check 'KR12a' 'limit reached, no copy: indeterminate partial/limit_reached (C2b-01: was not_detected; never a negative)' (($d.finding_status -ceq 'indeterminate') -and ($d.coverage_status -ceq 'partial') -and ($d.coverage_reason -ceq 'limit_reached')) (Desc $d)
$s = New-Scn; $s.Coverage.ChromeArtifacts.current = @{ Status = 'error'; Reason = 'collection_unavailable' }; $r = Run $s
Check 'KR12b' 'collection failure (access / enumeration error): indeterminate error' (((One $r 'PEH_64HEX_DLL_PRESENT').finding_status -ceq 'indeterminate') -and ((One $r 'PEH_64HEX_DLL_PRESENT').coverage_status -ceq 'error')) (Desc (One $r 'PEH_64HEX_DLL_PRESENT'))
$s = New-Scn; $s.Coverage.ChromeArtifacts.Remove('current'); $r = Run $s
Check 'KR12c' 'no coverage passed for the alias: indeterminate not_collected' (((One $r 'PEH_64HEX_DLL_PRESENT').finding_status -ceq 'indeterminate') -and ((One $r 'PEH_64HEX_DLL_PRESENT').coverage_status -ceq 'not_collected')) (Desc (One $r 'PEH_64HEX_DLL_PRESENT'))
$s = New-Scn; Add-Peh $s -Status 'LIMIT_FILE_SIZE' -Ei 'unverified'; $r = Run $s
Check 'KR12d' 'copy over the hash size limit: P3-02 indeterminate partial/limit_reached' (((One $r 'PEH_64HEX_DLL_PRESENT').finding_status -ceq 'indeterminate') -and ((One $r 'PEH_64HEX_DLL_PRESENT').coverage_reason -ceq 'limit_reached')) (Desc (One $r 'PEH_64HEX_DLL_PRESENT'))
$s = New-Scn; $s.Coverage.ChromeArtifacts.current = @{ Status = 'partial'; Reason = 'none' }; $r = Run $s
Check 'KR12e' 'malformed coverage input (partial without reason) is refused: error/parser_error + COVERAGE_INPUT_INVALID' (((One $r 'PEH_64HEX_DLL_PRESENT').coverage_status -ceq 'error') -and (@($r.notes) -ccontains 'COVERAGE_INPUT_INVALID')) ''

# ---------------------------------------------------------------- KR13 invalid paths / unexpanded variables / kinds
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null @{ Kind = 'ExpandString'; Data = ('%LOCALAPPDATA%\Google\Chrome\User Data\PlatformExperienceHelper\' + $HEX + '\platform_experience_helper.dll') }) + $MachineWpc); Add-Peh $s; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'KR13a' 'REG_EXPAND_SZ with %LOCALAPPDATA%: never expanded, no join, E2 path_not_absolute, path_form unexpanded_variable' (($c.evidence_grade -ceq 'E2') -and (@($c.e3_blockers) -ccontains 'path_not_absolute') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.path_form -ceq 'unexpanded_variable') -and (@($r.notes) -ccontains 'REG_EXPAND_SZ_NOT_EXPANDED') -and ((Subj $r 'SID_ALIAS_01').dll.referenced_by_com -eq 0)) (Desc $c)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz ($PATH_ME + '\..\fixture_user_bravo' + $PEH_TAIL))) + $MachineWpc); $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'KR13b' 'path with a ".." segment: invalid_path, indeterminate partial/format_unparsed' (($c.finding_status -ceq 'indeterminate') -and ($c.coverage_reason -ceq 'format_unparsed') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.value_class -ceq 'invalid_path')) (Desc $c)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null @{ Kind = 'DWord'; Data = '1' }) + $MachineWpc); $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'KR13c' 'non-string default value kind: unsupported_kind, indeterminate format_unparsed (not empty, not negative)' (($c.finding_status -ceq 'indeterminate') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.inproc_default -ceq 'unsupported_kind') -and ((One $r 'COM_CLSID_DEFAULT_EMPTY').finding_status -ceq 'indeterminate')) (Desc $c)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz ('"' + $PEH_ME + '"'))) + $MachineWpc); Add-Peh $s; $r = Run $s
Check 'KR13d' 'one pair of surrounding quotes is tolerated (still joins, E3 candidate)' (IsCand (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL')) (Desc (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'))
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz ('\\fixture-host\share' + $PEH_TAIL))) + $MachineWpc); $r = Run $s
Check 'KR13e' 'UNC value is invalid, never resolved' ((Subj $r 'SID_ALIAS_01').com.views.registry64.value_class -ceq 'invalid_path') ''

# ---------------------------------------------------------------- KR15 integrity gate
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s; $s.CaseOk = $false; $r = Run $s
Check 'KR15a' 'case integrity not ok: E3 evaluation blocked (case_integrity_not_ok), no E3' ((@((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').e3_blockers) -ccontains 'case_integrity_not_ok') -and ((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').e3_evaluation -ceq 'blocked') -and ($null -eq @($r.findings | Where-Object { $_.evidence_grade -ceq 'E3' })[0])) ''
$s = New-Scn; $s.NegativeAllowed = $false; $r = Run $s
Check 'KR15b' 'negatives not allowed: no not_detected finding keeps complete coverage (same rule as Invoke-NikkeIntegrityGate)' ((@($r.findings | Where-Object { ($_.finding_status -ceq 'not_detected') -and ($_.coverage_status -ceq 'complete') }).Count -eq 0) -and (@($r.findings | Where-Object { $_.finding_status -ceq 'not_detected' }).Count -gt 0) -and (@($r.notes) -ccontains 'INTEGRITY_GATE_NEGATIVES_BLOCKED')) ''

# ---------------------------------------------------------------- KR18 attribution checks
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_B)) + $MachineWpc); Add-Peh $s -Source $PEH_B; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'KR18a' 'HKCU value under another profile: profile_mismatch, E2' (($c.evidence_grade -ceq 'E2') -and (@($c.e3_blockers) -ccontains 'profile_mismatch') -and (@($c.e3_blockers) -ccontains 'file_attribution_unverified')) (Desc $c)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null) + (Get-Rows 'Users' $SID_B (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' 'SID_ALIAS_02'
Check 'KR18b' 'HKU of SID B points to the DLL copied for current: sid_attribution_conflict, no cross-account group merge' (($c.evidence_grade -ceq 'E2') -and (@($c.e3_blockers) -ccontains 'sid_attribution_conflict') -and ($c.evidence_group -cne (One $r 'PEH_64HEX_DLL_PRESENT').evidence_group)) (Desc $c)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s; $s.Aliases.current = @{ SidOrdinal = $null; Attribution = 'contradicted' }; $r = Run $s
$c = @($r.findings | Where-Object { ($_.finding_code -ceq 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL') -and ($_.finding_status -ceq 'detected') })
Check 'KR18c' 'alias attribution contradicted (B0Case): no source_id, E2 sid_attribution_unresolved' (($c.Count -eq 1) -and ($null -eq $c[0].source_id) -and ($c[0].evidence_grade -ceq 'E2') -and (@($c[0].e3_blockers) -ccontains 'sid_attribution_unresolved')) ''

# ---------------------------------------------------------------- KR20 older placements (chrome_remnants)
$s = New-Scn
Add-File $s 'chrome_remnants' 'chrome_remnants/current/root_2/130.0.0.0/PlatformExperienceHelper/platform_experience_helper.dll.old' 'C:\Program Files\Google\Chrome\Application\130.0.0.0\PlatformExperienceHelper\platform_experience_helper.dll.old'
$legacy = $PATH_ME + '\AppData\Local\Google\Chrome\Application\PlatformExperienceHelper\platform_experience_helper.dll'
Add-File $s 'chrome_remnants' 'chrome_remnants/current/root_1/PlatformExperienceHelper/platform_experience_helper.dll' $legacy
$s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $legacy)) + $MachineWpc)
$r = Run $s
$mo = One $r 'DLL_OLD_REMNANT' $null; $uo = One $r 'DLL_OLD_REMNANT'; $c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'KR20a' 'Program Files remnant: machine-level DLL_OLD_REMNANT E2 with no source_id (CO-08); user legacy DLL: E2 for SID_ALIAS_01' (($mo.evidence_grade -ceq 'E2') -and ($uo.evidence_grade -ceq 'E2') -and (@($r.subjects | Where-Object { $_.scope -ceq 'machine' })[0].past_traces.dll_old -eq 1)) ((Desc $mo) + ' | ' + (Desc $uo))
Check 'KR20b' 'COM pointing to an older-placement DLL with a same-path copy: E2 not_peh_hex_pattern, grouped (com_dll_same_path_blocked)' (($c.evidence_grade -ceq 'E2') -and (@($c.e3_blockers) -ccontains 'not_peh_hex_pattern') -and ($c.evidence_group -ceq $uo.evidence_group) -and (@($r.evidence_groups | Where-Object { $_.group_id -ceq $c.evidence_group })[0].correlation -ceq 'com_dll_same_path_blocked')) (Desc $c)

# ---------------------------------------------------------------- KR21 COM snapshot unavailable
$s = New-Scn; $s.ComStatus = 'missing'; $s.Coverage.RegistryPhase = 'not_completed'; $r = Run $s
Check 'KR21a' 'com_registry.json missing and registry phase not completed: P3-01 indeterminate not_collected' (((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').finding_status -ceq 'indeterminate') -and ((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').coverage_status -ceq 'not_collected')) ''
$s = New-Scn; $s.ComStatus = 'parse_error'; $r = Run $s
Check 'KR21b' 'com_registry.json parse error: error/parser_error' (((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').coverage_status -ceq 'error') -and ((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').coverage_reason -ceq 'parser_error')) ''
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'absent' 'fail') + $MachineWpc); $r = Run $s
Check 'KR21c' 'one view unreadable: per-row status honoured, not_detected only as partial/collection_unavailable' (((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').coverage_status -ceq 'partial') -and ((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').coverage_reason -ceq 'collection_unavailable') -and ((Subj $r 'SID_ALIAS_01').com.views.registry32.inproc_default -ceq 'read_failed')) ''

# ---------------------------------------------------------------- KR23-KR29 review fixes (KR-R01..R05, R07)
$cmds = @(Get-Command -Module K2FResidual | ForEach-Object { $_.Parameters.Keys }) | Sort-Object -Unique
Check 'KR23' 'no exported function has a parameter that could enable E3 (only fixed integrity/coverage inputs); E3 candidate logic still evaluated (KR01a)' ((@($cmds | Where-Object { $_ -match '(?i)e3|enable|grade|force|override' }).Count -eq 0)) ($cmds -join ',')

$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'empty' (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'KR24a' 'R64 empty + R32 PEH value: the Registry32 registration is DETECTED (E2, registry32_only), never not_detected; empty in the other view is noted, not a cleanup detection' (($c.finding_status -ceq 'detected') -and ($c.evidence_grade -ceq 'E2') -and (@($c.e3_blockers) -ccontains 'registry32_only') -and ($c.e3_evaluation -ceq 'blocked') -and (@($r.notes) -ccontains 'REGISTRY32_REGISTRATION_E2_ONLY') -and (@($r.notes) -ccontains 'EMPTY_DEFAULT_IN_OTHER_VIEW') -and ((One $r 'COM_CLSID_DEFAULT_EMPTY').finding_status -ceq 'not_detected')) (Desc $c)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME) (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s; $r = Run $s
Check 'KR24b' 'same PEH value in both views: Registry64 is used, E3 candidate, one finding and one group' ((IsCand (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL')) -and ((F $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').Count -eq 1) -and (@($r.evidence_groups).Count -eq 1)) (Desc (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'))

$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME) 'fail') + (Get-Rows 'Users' $SID_B 'fail' 'fail') + $MachineWpc); Add-Peh $s; $r = Run $s
$c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
Check 'KR25a' 'other view and another SID unreadable: the verified target row + DLL stay an E3 candidate; coverage partial with coverage_warning (KR-R03)' ((IsCand $c) -and ($c.coverage_status -ceq 'partial') -and ($c.coverage_warning -eq $true) -and ($r.coverage_warning -eq $true)) (Desc $c)
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + $MachineWpc); $s.ComRows += [pscustomobject]@{ hive = 'Bogus'; key = 'x'; view = 'Registry64'; exists = $true; values = @(); status = 'read' }; Add-Peh $s; $r = Run $s
Check 'KR25b' 'an unrecognised extra row only lowers coverage (parser_error warning); the target positive is kept' ((IsCand (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL')) -and ((One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL').coverage_reason -ceq 'parser_error')) (Desc (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'))

$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'noinproc' 'noinproc' -ClsidDefault '') + $MachineWpc); $r = Run $s
Check 'KR26a' 'CLSID key default empty (InprocServer32 absent): recorded as clsid_default=empty_string, NOT a COM_CLSID_DEFAULT_EMPTY detection' (((One $r 'COM_CLSID_DEFAULT_EMPTY').finding_status -ceq 'not_detected') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.clsid_default -ceq 'empty_string') -and (@($r.notes) -ccontains 'CLSID_KEY_DEFAULT_EMPTY_OBSERVED')) ''
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'empty' 'absent' -ClsidDefault 'FixtureFriendlyName') + $MachineWpc); $r = Run $s
Check 'KR26b' 'InprocServer32 default empty string with a CLSID friendly name: cleanup E2 detected; clsid_default value_present (value itself not output)' (((One $r 'COM_CLSID_DEFAULT_EMPTY').finding_status -ceq 'detected') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.clsid_default -ceq 'value_present')) ''
$s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null 'fail' 'fail') + $MachineWpc); $r = Run $s
Check 'KR26c' 'both views unreadable: read_failed, never empty; COM checks indeterminate error' (((One $r 'COM_CLSID_DEFAULT_EMPTY').finding_status -ceq 'indeterminate') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.inproc_default -ceq 'read_failed') -and ((Subj $r 'SID_ALIAS_01').com.views.registry64.clsid_default -ceq 'read_failed')) ''

$bad = @()
foreach ($pair in @(@('True', 'True'), @(1, 1), @($null, $null), @('yes', $true), @($true, 'True'))) {
    $s = New-Scn; $s.ComRows = @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME)) + $MachineWpc); Add-Peh $s; $s.CaseOk = $pair[0]; $s.NegativeAllowed = $pair[1]; $r = Run $s
    $c = One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'
    $caseBad = -not ($pair[0] -is [bool])
    if ($caseBad -and (($c.e3_evaluation -cne 'blocked') -or (@($c.e3_blockers) -cnotcontains 'case_integrity_not_ok') -or $r.inputs.case_integrity_ok)) { $bad += ('case:' + [string]$pair[0]) }
    if ((-not ($pair[1] -is [bool])) -and ((@($r.findings | Where-Object { ($_.finding_status -ceq 'not_detected') -and ($_.coverage_status -ceq 'complete') }).Count -gt 0) -or $r.inputs.negatives_allowed)) { $bad += ('neg:' + [string]$pair[1]) }
    if (@($r.notes) -cnotcontains 'INTEGRITY_INPUT_INVALID') { $bad += 'note' }
    if (($c.finding_status -cne 'detected')) { $bad += 'positive_lost' }
}
Check 'KR27' "CaseOk/NegativeAllowed given as 'True', 1, `$null, 'yes': treated as false (no E3 candidate, no complete negative), noted INTEGRITY_INPUT_INVALID, positive kept (KR-R07)" ($bad.Count -eq 0) ($bad -join ',')

$msgs = @()
function Try-Msg { param([scriptblock]$B) try { [void](& $B); return $null } catch { return $_.Exception.Message } }
$msgs += Try-Msg { Get-NikkeK2FResidualResult -Observation $PEH_ME }
$msgs += Try-Msg { Get-NikkeK2FResidualResult -Observation @{ Schema = 'nikke-dfir-k2f-observation/0.1'; Subjects = @($SID_ME); Files = $PEH_ME } }
$msgs += Try-Msg { ConvertTo-NikkeK2FObservation -ComStatus 'ok' -ComRows @($PEH_ME, 5, @{ hive = $SID_ME }) -ProfileStatus 'ok' -ProfileRows @($PEH_ME, @{ Sid = $SID_ME; Path = $PEH_ME }) -Aliases $PEH_ME -ManifestEntries @($PEH_ME, 7, @{ Category = 'chrome_remnants'; Rel = $PEH_ME; Index = 0 }) -ManifestSources @($PEH_ME) }
$thrown = @($msgs | Where-Object { $null -ne $_ })
$leak = @($thrown | Where-Object { $m = $_; ($m -cnotmatch '^K2F_[A-Z0-9_]+$') -or (@($Secrets | Where-Object { $m.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0) })
Check 'KR28' 'malformed inputs carrying a path / SID: either handled or a fixed K2F_* code (K2F_OBSERVATION_INVALID / K2F_INTERNAL_ERROR); no value in any exception text' (($leak.Count -eq 0) -and ($thrown -ccontains 'K2F_OBSERVATION_INVALID') -and ($thrown -ccontains 'K2F_INTERNAL_ERROR')) (($thrown | ForEach-Object { if ($_ -cmatch '^K2F_') { $_ } else { '<non-fixed message>' } }) -join ',')

$rowsJson = ConvertTo-Json -InputObject @((Get-Rows 'CurrentUser' $null (Sz $PEH_ME) 'nodefault') + $MachineWpc) -Depth 14
# PS 5.1 emits a JSON root array as ONE object: keep it as the array itself (B0Case passes the parsed array, never @(array)).
$parsedRows = ConvertFrom-Json -InputObject $rowsJson
$s = New-Scn; $s.ComRows = $parsedRows; Add-Peh $s; $r = Run $s
Check 'KR29' 'rows serialised like the collector (ConvertTo-Json -Depth 14) and parsed back (PSCustomObject, 0/1/2-element values arrays): same E3 candidate' ((IsCand (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL')) -and ((Subj $r 'SID_ALIAS_01').com.views.registry32.inproc_default -ceq 'no_default_value')) (Desc (One $r 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL'))

# ---------------------------------------------------------------- KR30 anonymous id width (KR-R08)
$mod = Get-Module K2FResidual
$gen = & $mod { @((Format-K2FGroupId 1), (Format-K2FGroupId 99), (Format-K2FGroupId 999), (Format-K2FGroupId 1000), (Format-K2FGroupId 100000), (Format-K2FSidAlias 1), (Format-K2FSidAlias 99), (Format-K2FSidAlias 100), (Format-K2FSidAlias 256)) }
$genOk = (($gen -join ',') -ceq 'GRP_01,GRP_99,GRP_999,GRP_1000,GRP_100000,SID_ALIAS_01,SID_ALIAS_99,SID_ALIAS_100,SID_ALIAS_256')
$rejected = @()
foreach ($id in $gen) { try { Test-NikkeK2FSafeResult -Result ([ordered]@{ group_id = $id }) } catch { $rejected += $id } }
$accepted = @()
foreach ($id in @('GRP_1', 'GRP_00', 'GRP_0100', 'GRP_1000a', 'GRP_12345678', 'GRP_-1', 'GRP_', ('GRP_' + $SID_ME), 'GRP_1 ', 'SID_ALIAS_1', 'SID_ALIAS_00', 'SID_ALIAS_10000', ('SID_ALIAS_' + $SID_ME), 'sid_alias_01')) {
    try { Test-NikkeK2FSafeResult -Result ([ordered]@{ group_id = $id }); $accepted += $id } catch { if ($_.Exception.Message -cne 'K2F_UNSAFE_OUTPUT') { $accepted += ('other:' + $id) } } }
Check 'KR30' 'GRP_999 / GRP_1000 / GRP_100000 and SID_ALIAS_99 / SID_ALIAS_100 / SID_ALIAS_256 are generated and accepted; non-canonical, over-long or SID-bearing ids are rejected' ($genOk -and ($rejected.Count -eq 0) -and ($accepted.Count -eq 0)) ('gen=' + ($gen -join ',') + ' rejected=' + ($rejected -join ',') + ' accepted=' + ($accepted -join ','))

# ---------------------------------------------------------------- KR14 / KR22 privacy (shared result and internal observation)
$leaks = @()
foreach ($res in $script:All) { $j = ConvertTo-Json -InputObject $res -Depth 12 -Compress; foreach ($sec in $Secrets) { if ($j.IndexOf($sec, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $leaks += $sec } } }
Check 'KR14a' ('no SID, user name, path fragment, 64-hex name or registry value in any shared result (' + $script:All.Count + ' results)') ($leaks.Count -eq 0) (($leaks | Sort-Object -Unique) -join ',')
$leaks = @()
foreach ($o in $script:Obs) { $j = ConvertTo-Json -InputObject $o -Depth 12 -Compress; foreach ($sec in $Secrets) { if ($j.IndexOf($sec, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $leaks += $sec } } }
Check 'KR22' 'the internal observation (stage 1 output) holds no raw SID / path / value / 64-hex name either' ($leaks.Count -eq 0) (($leaks | Sort-Object -Unique) -join ',')
$bad = 0
foreach ($probe in @([ordered]@{ x = $PEH_ME }, [ordered]@{ 'Bad Key' = 'none' }, [ordered]@{ x = $SID_ME }, [ordered]@{ x = (New-Object System.Object) })) { try { Test-NikkeK2FSafeResult -Result $probe; $bad++ } catch { if ($_.Exception.Message -cne 'K2F_UNSAFE_OUTPUT') { $bad++ } } }
$okReal = $true; try { Test-NikkeK2FSafeResult -Result $script:All[0] } catch { $okReal = $false }
Check 'KR14b' 'allowlist validator rejects a path, a SID, a free-form key and a foreign object; accepts a real result' (($bad -eq 0) -and $okReal) ('accepted_unsafe=' + $bad)

# ---------------------------------------------------------------- KR17 never-positive propositions and grade caps
$viol = @()
foreach ($res in $script:All) {
    foreach ($f in $res.findings) {
        if (($f.finding_status -ceq 'detected') -and (@('agent_execution', 'persistence_load', 'upload_observed', 'exfiltration_content', 'collection') -ccontains $f.proposition)) { $viol += ('positive:' + $f.proposition) }
        if ($f.evidence_grade -ceq 'E4') { $viol += 'E4' }
        if ($f.evidence_grade -ceq 'E3') { $viol += ('E3:' + $f.finding_code) }   # KR-R01: E3 is never emitted in v0.1
        if (($f.e3_evaluation -ceq 'candidate') -and ($f.finding_code -cne 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL')) { $viol += ('candidate:' + $f.finding_code) }
        if (($f.finding_code -ceq 'PEH_64HEX_DLL_KNOWN_HASH') -and ($f.finding_status -cne 'indeterminate')) { $viol += 'known_hash_enabled' }
        if (($f.execution_detail -cne 'unknown') -or ($f.persistence_detail -ceq 'load_observed')) { $viol += 'detail' }
    }
    if ($res.current_state_evaluated -or $res.load_evaluated -or $res.propositions.persistence_load.evaluated -or $res.e3_enabled) { $viol += 'evaluated_flag' }
    if ($res.propositions.persistence_install.proposition_status -ceq 'probable') { $viol += 'probable' }
}
Check 'KR17' 'across all scenarios: no agent_execution/load/upload/exfiltration/collection positive, no E3/E4 emitted, no probable, candidates only on P3-01, sample hash disabled' ($viol.Count -eq 0) (($viol | Sort-Object -Unique) -join ',')

# ---------------------------------------------------------------- KR19 ledger consistency
$ledger = (Get-Content -LiteralPath $LedgerFile -Raw -Encoding UTF8 | ConvertFrom-Json).entries
$gr = @{ E1 = 1; E2 = 2; E3 = 3; E4 = 4 }; $pr = @{ unknown = 0; none_observed = 1; suspected = 2; probable = 3; observed = 4 }
$lv = @()
foreach ($res in $script:All) {
    foreach ($f in $res.findings) {
        $le = @($ledger | Where-Object { $_.finding_code -ceq $f.finding_code })
        if ($le.Count -ne 1) { $lv += ('unknown_code:' + $f.finding_code); continue }
        if (($le[0].check_id -cne $f.check_id) -or ($le[0].proposition -cne $f.proposition)) { $lv += ('mismatch:' + $f.finding_code) }
        if (($null -ne $f.evidence_grade) -and ($gr[$f.evidence_grade] -gt $gr[$le[0].max_grade])) { $lv += ('grade:' + $f.finding_code) }
        if ($pr[$f.proposition_status] -gt $pr[$le[0].max_status]) { $lv += ('status:' + $f.finding_code) }
        if (($f.finding_status -ceq 'detected') -and (@($le[0].allowed_persistence_details) -cnotcontains $f.persistence_detail)) { $lv += ('pdetail:' + $f.finding_code) }
    }
}
Check 'KR19' 'every finding code / check id / proposition exists in the IOC ledger and stays within its max grade, status and persistence details' ($lv.Count -eq 0) (($lv | Sort-Object -Unique) -join ',')

# ---------------------------------------------------------------- KR16 static safety of the module
$tokens = $null; $errs = $null
[void][Management.Automation.Language.Parser]::ParseFile($SrcFile, [ref]$tokens, [ref]$errs)
$code = (@($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ')
$forbidden = @('Invoke-WebRequest', 'Invoke-RestMethod', 'Resolve-DnsName', 'Test-Connection', 'Start-Process', 'Invoke-Expression', 'Invoke-Command', 'New-Item', 'Remove-Item', 'Set-Content',
    'Add-Content', 'Out-File', 'Copy-Item', 'Move-Item', 'Rename-Item', 'Set-ItemProperty', 'New-ItemProperty', 'Net.WebClient', 'Net.Http', 'Net.Sockets', 'Microsoft.Win32', 'RegistryKey', 'HKEY_', 'HKLM:', 'HKCU:', 'Get-ItemProperty',
    'File]::', 'Directory]::', 'FileStream', 'StreamReader', 'FileInfo', 'DirectoryInfo', 'Get-Content', 'Get-ChildItem', 'Get-Item', 'Test-Path', 'Resolve-Path', 'Import-Module',
    'Diagnostics.Process', 'Process]::Start', 'Get-Process', 'Get-CimInstance', 'Get-WmiObject', 'GetEnvironmentVariable', '$env:', 'ExpandEnvironmentVariables', 'Start-Job', 'Add-Type', 'Read-BBytes', 'Open-BRead')
$hits = @($forbidden | Where-Object { $code.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
$bytes = [IO.File]::ReadAllBytes($SrcFile)
$bom = ($bytes.Length -ge 3) -and ($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)
$crlf = ([Text.Encoding]::UTF8.GetString($bytes)).IndexOf("`r`n") -ge 0
Check 'KR16a' 'module parses without errors' (@($errs).Count -eq 0) ((@($errs) | ForEach-Object { $_.Message }) -join '; ')
Check 'KR16b' 'module (comments excluded) has no file-system, registry, process, network, environment or dynamic-code API' ($hits.Count -eq 0) ($hits -join ',')
Check 'KR16c' 'module is UTF-8 with BOM, LF line endings, StrictMode 2.0' ($bom -and (-not $crlf) -and ($code.IndexOf('Set-StrictMode -Version 2.0') -ge 0)) ('bom=' + $bom + ' crlf=' + $crlf)

# ---------------------------------------------------------------- summary
$edition = $PSVersionTable.PSEdition; if ($null -eq $edition) { $edition = 'Desktop' }
Write-Output ('K2FResidual tests: PASS={0} FAIL={1} (PowerShell {2} {3}, 64-bit={4})' -f $script:Pass, $script:Fail, $PSVersionTable.PSVersion, $edition, [Environment]::Is64BitProcess)
if ($script:Fail -gt 0) { exit 1 }
exit 0
