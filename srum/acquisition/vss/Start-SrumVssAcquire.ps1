#Requires -Version 5.1
# Start-SrumVssAcquire.ps1 -- SRUM B VSS acquisition MVP: entry script (ELEVATED, acquisition only; phase D).
# STATUS: J-005 PORTABLE candidate (2026-12-04, outside the repository; base J-003 acc2, synthetic-tested only). PM-PORTABLE-001:
# this script runs from the KIT folder the user extracted the toolkit to (any local folder; no installer, no admin-only bin).
# The kit files are checked by name + pinned SHA-256 (not owner / ACL / MOTW); a missing output root is created by this elevated
# run with the admin-only rule before the acquisition (Invoke-SvaEnsureOutputRoot). J-003 text kept below:
# (J-003 candidate, base r7.2-ja + J-002). The r4 entry (dd34836f...) completed one real
# run on 2026-11-26; r6 / r7 / r7.2-ja / J-002 / J-003 are synthetic-tested only. J-003: started by the Launcher through UAC (the
# daily administrator account's consent or another administrator's credentials; both pass, ACCOUNT_FACTS_INVALID only for
# unreadable SIDs; PM-J-006-FINAL J-FINAL-N01: this entry now runs ONLY the same-account form, see the condition after phase D:
# ACCOUNT_NOT_SAME / ACCOUNT_FACTS_INVALID, exit 2, before any folder / ACL / VSS create); the native helper is compiled before the snapshot only into a new admin-only folder below the output root
# (NATIVE_*). A real run creates (and, if identified with certainty, deletes) ONE VSS shadow copy of the system volume: an OS
# change that needs a separate, explicit owner approval.
#
# Start (B-R18; checked in code incl. -ExecutionPolicy RemoteSigned or (J-005-R1, only under the recorded EP-SRUM-CHAIN approval) Bypass, LAUNCH_* otherwise): <SystemDirectory>\WindowsPowerShell\v1.0\powershell.exe -NoProfile
#   -NonInteractive -ExecutionPolicy RemoteSigned -File "<kit>\srumb\Start-SrumVssAcquire.ps1" ...   (J-005: <kit> = any local folder)
#   -PlanOnly -ExpectedModuleSha256 <pinned>                            read-only preview (no VSS call, no folder)
#   -IHaveOwnerApprovalForSingleVssRun -ExpectedModuleSha256 <pinned> -ExpectedEntrySha256 <pinned>
#       -ExpectedHandoffSha256 <pinned> -ExpectedPrecheckSha256 <pinned>   one acquisition (requires elevation)
# Before the acquisition the SAME process re-runs the phase-C checks (Invoke-SvaPrecheck, phase D: environment, start, execution
# policy, source volume, shadows, shadow storage, writers, kit folder path, output root, and every kit file's attributes AND
# SHA-256 against the expected values given here; J-005: owner / ACL / MOTW of the kit are no longer conditions). R7-C02: those values must come from the same trusted channel as for
# phase C; they are never computed by this script (a self-computed value would prove nothing). A PASS printed earlier by
# Invoke-SrumVssPrecheck.ps1 is never trusted on its own. The entry script's own SHA check here is consistency only: a changed
# entry script could skip it (its authenticity remains an external condition).
#
# Output: fixed codes, counts, the acquisition folder NAME (not the path). Exit codes: see Get-SvaExitCode
# (0 complete + record complete + no side effect observed; 6 record incomplete; 7 pre-existing shadow vanished / unknown or
#  another side effect; 3 own shadow may remain; 4 partial; 1 failed / unknown; 2 not run / refused; 5 unexpected error).

[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$HandoffUserSid,
    [string]$ExpectedModuleSha256,
    [string]$ExpectedEntrySha256,
    [string]$ExpectedHandoffSha256,
    [string]$ExpectedPrecheckSha256,
    [switch]$PlanOnly,
    [switch]$IHaveOwnerApprovalForSingleVssRun
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# The approved module (J-003 candidate, base r7.2-ja + J-002). Changing the module requires changing this value (and this file's pinned SHA-256).
$PinnedModuleSha256 = '2a28a82630238ad22dd79ff3c146f935b510b468628111e29413cae7aafba79e'
$trustedModules = @('Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security', 'CimCmdlets')
$loaderNeed = $null   # all module functions
$refusePrefix = 'REFUSED '; $refuseExit = 2
# ---- trusted loader begin (identical in Start-SrumVssAcquire.ps1, Test-SrumVssHandoff.ps1, Invoke-SrumVssPrecheck.ps1) ----
# C1-10 / B-R13 / B-R18. Language + .NET only until the OS modules ($trustedModules) are imported from the system folder by
# absolute path. The command-origin check uses only module-qualified Core Get-Command and language constructs; Write-Output,
# Where-Object, ForEach-Object and New-Object are used only after they were checked. The module is read ONCE, hashed and compared
# with $PinnedModuleSha256 before anything from it is defined; only those bytes are parsed. Every command the selected module
# functions call must resolve to exactly one Core cmdlet or one cmdlet / function of a trusted OS module, and no module function
# may hide an existing command. This block CANNOT prove the authenticity of this script or of powershell.exe: that rests on
# external conditions (values from a trusted channel, -NoProfile -NonInteractive -File start; J-005: the kit folder is user-writable,
# so the SHA checks below are integrity / consistency checks, not proof of authenticity).
$sysPsHome = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0')
$sysModules = [IO.Path]::Combine($sysPsHome, 'Modules')
try {
    $env:PSModulePath = $sysModules
    foreach ($m in $trustedModules) { Microsoft.PowerShell.Core\Import-Module -Name ([IO.Path]::Combine($sysModules, $m, $m + '.psd1')) -ErrorAction Stop }
} catch { [Console]::Out.WriteLine($refusePrefix + 'TRUSTED_MODULES'); exit $refuseExit }
function Test-SvaEntryCommandOrigin([string[]]$Names) {
    if (@($Names).Count -eq 0) { return $false }
    foreach ($n in @($Names)) {
        $all = @(Microsoft.PowerShell.Core\Get-Command -Name $n -All -ErrorAction SilentlyContinue)
        if ($all.Count -ne 1) { return $false }
        $c = $all[0]
        if (($c.CommandType -eq 'Cmdlet') -and ($null -ne $c.PSSnapIn) -and ($c.PSSnapIn.Name -ceq 'Microsoft.PowerShell.Core')) { continue }
        if (@('Cmdlet', 'Function') -notcontains [string]$c.CommandType) { return $false }
        if (($null -eq $c.Module) -or ($trustedModules -cnotcontains [string]$c.ModuleName)) { return $false }
        $base = [string]$c.Module.ModuleBase
        if (-not ([string]::Equals($base, $sysPsHome, [StringComparison]::OrdinalIgnoreCase) -or $base.StartsWith($sysModules + '\', [StringComparison]::OrdinalIgnoreCase))) { return $false }
    }
    return $true
}
if (-not (Test-SvaEntryCommandOrigin @('Write-Output', 'Where-Object', 'ForEach-Object', 'New-Object'))) { [Console]::Out.WriteLine($refusePrefix + 'UNTRUSTED_COMMAND'); exit $refuseExit }
$bytes = $null; $sha = $null; $defs = $null
try {
    # J-003 (PB3-06 / CT3-07): ONE bounded read of the module (4 MiB cap checked before reading; no extra byte), .NET only
    # J-005-R1 (J5-PM-04) / R1-CLOSEOUT (J-R1-01): attributes BEFORE the open: a directory, ANY reparse point (link / junction / cloud /
    # unknown tag) or an offline / recall placeholder is never opened; unreadable attributes (-1) stop too. Then the folder chain
    # ($PSScriptRoot and every ancestor) must carry no reparse point. (PowerShell itself opened this script before this line.)
    $mattr = [int][IO.File]::GetAttributes([IO.Path]::Combine($PSScriptRoot, 'NIKKE-SrumVssAcquire.ps1'))
    if (($mattr -eq -1) -or (($mattr -band (0x10 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000)) -ne 0)) { throw 'MODULE_NOT_LOCAL' }
    $dchk = [IO.DirectoryInfo]::new([string]$PSScriptRoot)
    while ($null -ne $dchk) { $dattr = [int]$dchk.Attributes; if (($dattr -eq -1) -or (($dattr -band 0x400) -ne 0)) { throw 'KIT_CHAIN_REPARSE' }; $dchk = $dchk.Parent }
    $mfs = [IO.File]::Open([IO.Path]::Combine($PSScriptRoot, 'NIKKE-SrumVssAcquire.ps1'), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if (($mfs.Length -le 0) -or ($mfs.Length -gt 4194304)) { throw 'MODULE_SIZE' }
        $bytes = [byte[]][Array]::CreateInstance([byte], [int]$mfs.Length); $got = 0
        while ($got -lt $bytes.Length) { $rn = $mfs.Read($bytes, $got, $bytes.Length - $got); if ($rn -le 0) { break }; $got += $rn }
        if (($got -ne $bytes.Length) -or ($mfs.ReadByte() -ne -1)) { throw 'MODULE_SIZE' }
    } finally { $mfs.Dispose() }
    $h = [Security.Cryptography.SHA256]::Create(); try { $sha = ([BitConverter]::ToString($h.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
} catch { Write-Output ($refusePrefix + 'MODULE_READ'); exit $refuseExit }
if (($PinnedModuleSha256 -cnotmatch '^[0-9a-f]{64}\z') -or ($sha -cne $PinnedModuleSha256)) { Write-Output ($refusePrefix + 'MODULE_SHA256_NOT_PINNED_VERSION'); exit $refuseExit }
try {
    $text = (New-Object Text.UTF8Encoding($false)).GetString($bytes); if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
    $tk = $null; $pe = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tk, [ref]$pe)
    if (@($pe).Count -ne 0) { Write-Output ($refusePrefix + 'MODULE_PARSE'); exit $refuseExit }
    $fnAsts = New-Object System.Collections.Generic.List[object]
    foreach ($st in $ast.EndBlock.Statements) { if (($st -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and (($null -eq $loaderNeed) -or ($loaderNeed -ccontains $st.Name))) { $fnAsts.Add($st) } }
    if (($null -ne $loaderNeed) -and ($fnAsts.Count -ne @($loaderNeed).Count)) { Write-Output ($refusePrefix + 'MODULE_PARSE'); exit $refuseExit }
    $fnNames = @(foreach ($fa in $fnAsts) { $fa.Name })
    $used = New-Object System.Collections.Generic.List[string]
    foreach ($fa in $fnAsts) { foreach ($ca in $fa.FindAll({ param($x) $x -is [System.Management.Automation.Language.CommandAst] }, $true)) { $cn = $ca.GetCommandName(); if ($cn -and ($fnNames -notcontains $cn) -and -not $used.Contains($cn)) { $used.Add($cn) } } }
    if (-not (Test-SvaEntryCommandOrigin @($used.ToArray()))) { Write-Output ($refusePrefix + 'UNTRUSTED_COMMAND'); exit $refuseExit }
    foreach ($fn in $fnNames) { if (@(Microsoft.PowerShell.Core\Get-Command -Name $fn -All -ErrorAction SilentlyContinue).Count -ne 0) { Write-Output ($refusePrefix + 'FUNCTION_NAME_COLLISION'); exit $refuseExit } }
    $defs = @(foreach ($fa in $fnAsts) { $fa.Extent.Text })
} catch { Write-Output ($refusePrefix + 'MODULE_CHECK'); exit $refuseExit }
foreach ($d in $defs) { . ([ScriptBlock]::Create($d)) }   # definitions only (script scope); the module's guard / top level never runs
# ---- trusted loader end ----
if (($ExpectedModuleSha256 -cnotmatch '^[0-9a-f]{64}\z') -or ($ExpectedModuleSha256 -cne $sha)) { Write-Output 'REFUSED MODULE_SHA256_MISMATCH'; exit 2 }
$launch = @(Test-SvaLaunchArgs ([Environment]::GetCommandLineArgs()) ([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName) ([Environment]::SystemDirectory))
if ($launch.Count -ne 0) { Write-Output ('REFUSED ' + ($launch -join ',')); exit 2 }
Write-Output ('MODULE_SHA256=' + $sha)

$provider = New-SvaRealPrecheckProvider (New-SvaRealProvider)
# ---- A3 (PM-RC1-QUALITY-FINAL-001, from the A-3 design): refusal record ----
# Why: this window closes at exit and its lines are not captured, so the launcher only learned "exit 2" and the stop code was lost
# (real run 2026-12-11). When the run is refused BEFORE any VSS create call (NOT_RUN), ONE small file is written into the EXISTING,
# re-checked admin-only output root: NIKKE_SRUM_REFUSAL_<UTC>_<8 hex>.txt = three fixed ASCII lines with the stop code NAMES only
# (never a path, SID, name, message or any other free text). Rules:
#   - advisory only: the result object, the lines below and the exit code (2) never depend on it; any problem -> 'not_written';
#   - an output root is never created for it (a first run that is refused leaves no record) and nothing existing is changed
#     (CreateNew through the module's Write-SvaNewFile; the file inherits the root's ACL: SYSTEM / Administrators full, hand-off SID read);
#   - no record when a code says the place, the account or the process itself is in doubt (DEST_* / ACCOUNT_* / ENV_* / LAUNCH_* /
#     HANDOFF_SID_* / SOURCE_SYSDIR_*), and the root + environment + account rules are re-checked here with the SAME module
#     functions as the acquisition right before the write;
#   - the pinned module is not changed (only its existing functions are called).
function Get-SvaEntryRefusalRecordText($Codes, [string]$Stage) {
    # PURE. -> the record text (ASCII, CRLF) or $null (= write nothing). Each code is cut at its first ':' (KIT_FILE_SHA_MISMATCH:<file>
    # -> KIT_FILE_SHA_MISMATCH) and must then be a plain code name; anything else -> $null (no partial record).
    if (@('precheck', 'dest_root', 'prepare') -cnotcontains $Stage) { return $null }
    $seen = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($Codes)) {
        if (-not ($c -is [string])) { return $null }
        $b = $c; $ix = $b.IndexOf(':'); if ($ix -ge 0) { $b = $b.Substring(0, $ix) }
        if ($b -cnotmatch '^[A-Z][A-Z0-9_]{2,63}\z') { return $null }
        if ($b -cmatch '^(DEST_|ACCOUNT_|ENV_|LAUNCH_|HANDOFF_SID_|SOURCE_SYSDIR_)') { return $null }
        if (-not $seen.Contains($b)) { $seen.Add($b) }
    }
    if ($seen.Count -eq 0) { return $null }
    $list = @($seen.ToArray()); if ($list.Count -gt 16) { $list = @($list[0..15]) + 'CODES_TRUNCATED' }
    $text = 'nikke_srumb_refusal=1' + "`r`n" + 'stage=' + $Stage + "`r`n" + 'codes=' + ($list -join ',') + "`r`n"
    if ($text.Length -gt 1024) { return $null }   # the launcher reads at most 1024 bytes
    return $text
}
function Get-SvaEntryIncidentRecordText($Result, [string]$FixedCode) {
    # PURE (C3a-02). -> the text of an INCIDENT record (ASCII, CRLF) or $null. Used when a run got as far as the VSS create call (or may have) but
    # left no complete acquisition record: the facts are then only in this window, which closes. Closed values only: the stop code name, the
    # clean-up result, the check of the pre-existing shadows and the ID (GUID) of the shadow copy THIS run created ('none' / 'unknown' otherwise).
    # $Result = $null (the entry itself failed): everything is 'unknown' with $FixedCode. It is a report, never a permission to delete anything.
    $code = $FixedCode; $cl = 'unknown'; $pre = 'unknown'; $id = 'unknown'
    if ($null -ne $Result) {
        $c = [string](Get-SvaFact $Result 'StopCode'); if ($c.Length -gt 0) { $code = $c }
        $x = [string](Get-SvaFact $Result 'Cleanup'); if (@('not_created', 'creation_unknown', 'deleted', 'kept_uncertain', 'failed') -ccontains $x) { $cl = $x }
        $x = [string](Get-SvaFact $Result 'PreexistingUnchanged'); if (@('true', 'false', 'unknown') -ccontains $x) { $pre = $x }
        $snap = Get-SvaFact (Get-SvaFact $Result 'Manifest') 'snapshot'
        if ($null -ne $snap) {
            $made = Get-SvaFact $snap 'created'; $g = [string](Get-SvaFact $snap 'shadow_id')
            if (($made -is [bool]) -and (-not $made) -and ($cl -ceq 'not_created')) { $id = 'none' } elseif (($made -is [bool]) -and $made -and (Test-SvaGuidText $g)) { $id = $g.ToUpperInvariant() }
        }
    }
    $ix = $code.IndexOf(':'); if ($ix -ge 0) { $code = $code.Substring(0, $ix) }
    if ($code -cnotmatch '^[A-Z][A-Z0-9_]{2,63}\z') { return $null }
    if ($id -cnotmatch '^(none|unknown|\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\})\z') { $id = 'unknown' }
    return ('nikke_srumb_incident=1' + "`r`n" + 'code=' + $code + "`r`n" + 'cleanup=' + $cl + "`r`n" + 'preexisting_unchanged=' + $pre + "`r`n" + 'own_shadow=' + $id + "`r`n")
}
function Write-SvaEntryRecord($Provider, [string]$OutputRoot, [string]$HandoffUserSid, [string]$Kind, [string]$Text) {
    # -> 'written' | 'not_written'. Never throws. Order: text (pure) -> SID / path text -> this process (elevated, trusted environment)
    # -> account (the token's default owner is Administrators, so the new file is not owned by the daily account) -> the root EXISTS
    # -> destination rules (plain chain, fixed NTFS, not cloud, owner Administrators / SYSTEM, not writable by a non-administrator,
    # safe ancestors, no folder of this name) -> admin-folder rule ('any': the root may hold earlier acquisitions) -> CreateNew.
    try {
        if ((@('REFUSAL', 'INCIDENT') -cnotcontains $Kind) -or [string]::IsNullOrEmpty($Text) -or ($Text.Length -gt 1024)) { return 'not_written' }
        if (-not (Test-SvaSid $HandoffUserSid) -or ((Test-SvaPrepPathText $OutputRoot) -cne 'OK')) { return 'not_written' }
        if ((Get-SvaEnvironmentDecision (& $Provider.GetEnvironmentFacts)) -cne 'OK') { return 'not_written' }
        if (@(Test-SvaAccountFacts (& $Provider.GetAccountFacts $HandoffUserSid)).Count -ne 0) { return 'not_written' }
        $rex = Get-SvaFact (& $Provider.GetPathChainFacts $OutputRoot) 'Exists'
        if (-not ($rex -is [bool]) -or (-not $rex)) { return 'not_written' }   # an existing root only: a refusal never creates the root
        $name = 'NIKKE_SRUM_' + $Kind + '_' + [DateTime]::UtcNow.ToString('yyyyMMdd\THHmmss\Z', [Globalization.CultureInfo]::InvariantCulture) + '_' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt'
        if ((Test-SvaDestinationFacts (& $Provider.GetDestinationFacts $OutputRoot $name)) -cne 'OK') { return 'not_written' }
        if ((Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $OutputRoot $HandoffUserSid) $null 'any') -cne 'OK') { return 'not_written' }
        $null = Write-SvaNewFile ([IO.Path]::Combine($OutputRoot, $name)) ([Text.Encoding]::ASCII.GetBytes($Text))
        return 'written'
    } catch { return 'not_written' }
}
# ---- A3 end ----

if ($PlanOnly) {
    $envFacts = & $provider.GetEnvironmentFacts
    $envCode = Get-SvaEnvironmentDecision $envFacts
    $plan = Get-SvaSourcePlan (Get-SvaFact $envFacts 'SystemDirectory')
    $dest = 'NOT_GIVEN'
    if ($OutputRoot) {
        # J-005: a missing root is reported as such (it would be created by an approved run), not as a stop.
        $ptx = Test-SvaPrepPathText $OutputRoot
        $pcf = $null; $pce = $false; if ($ptx -ceq 'OK') { try { $pcf = & $provider.GetPathChainFacts $OutputRoot } catch { $pce = $true } }
        if ($ptx -cne 'OK') { $dest = 'DEST_' + $ptx.Replace('PREP_', '') }
        elseif ($pce -or -not ((Get-SvaFact $pcf 'Exists') -is [bool])) { $dest = 'DEST_CHECK_FAILED' }
        elseif ((Get-SvaFact $pcf 'Exists') -eq $false) {
            $ptf = Test-SvaPrepTargetFacts $pcf; if ($ptf -cne 'OK') { $ptf = 'DEST_' + $ptf.Replace('PREP_', '') } elseif (Test-SvaCloudLikePath $OutputRoot) { $ptf = 'DEST_CLOUD_OR_UNKNOWN' }
            if ($ptf -ceq 'OK') { $dest = 'MISSING_WOULD_BE_CREATED' } else { $dest = 'MISSING_REFUSED (' + $ptf + ')' }
        }
        else { $dest = Test-SvaDestinationFacts (& $provider.GetDestinationFacts $OutputRoot 'NIKKE_SRUM_ACQ_PLAN_PROBE') }
    }
    Write-Output ('PLAN env=' + $envCode + ' (acquisition needs OK; ENV_NOT_ELEVATED is expected for a standard-user preview)')
    Write-Output ('PLAN source_plan=' + $plan.Code + $(if ($plan.Ok) { ' volume=' + $plan.Value.Volume + ' srum_relative=' + $plan.Value.SrumRelative } else { '' }))
    Write-Output ('PLAN destination=' + $dest + ' handoff_sid_format_ok=' + (Test-SvaSid $HandoffUserSid))
    Write-Output 'PLAN steps: phase-D re-check -> list pre-existing shadows -> Win32_ShadowCopy.Create(ClientAccessible) once -> re-query by ID -> copy allowlisted SRUM files from that ONE shadow -> SHA-256 -> ESE header -> delete ONLY this shadow if identified with certainty -> hash list -> manifest'
    Write-Output 'PLAN no VSS call was made.'
    exit 2
}

if (-not $IHaveOwnerApprovalForSingleVssRun) { Write-Output 'REFUSED NOT_APPROVED (pass -IHaveOwnerApprovalForSingleVssRun only under a recorded owner approval)'; exit 2 }
# R7-C02: phase D re-checks every bin file's SHA-256; the expected values are required (trusted channel), never self-computed.
$missingExp = @(foreach ($pair in @(@('Start-SrumVssAcquire.ps1', $ExpectedEntrySha256), @('Test-SrumVssHandoff.ps1', $ExpectedHandoffSha256), @('Invoke-SrumVssPrecheck.ps1', $ExpectedPrecheckSha256))) { if (-not (Test-SvaSha256Hex $pair[1])) { 'EXPECTED_SHA_MISSING:' + $pair[0] } })
if ($missingExp.Count -ne 0) { Write-Output ('REFUSED ' + ($missingExp -join ',')); exit 2 }

$er = $null; $acqCalled = $false   # A3: read after the try block (records); $er is set only when phase D passed
try {
    # Phase D (B-R18): the safety conditions are re-checked by this process right before the acquisition.
    $expFiles = [ordered]@{ 'NIKKE-SrumVssAcquire.ps1' = $sha; 'Start-SrumVssAcquire.ps1' = $ExpectedEntrySha256; 'Test-SrumVssHandoff.ps1' = $ExpectedHandoffSha256; 'Invoke-SrumVssPrecheck.ps1' = $ExpectedPrecheckSha256 }
    $pc = Invoke-SvaPrecheck ([pscustomobject]@{ Phase = 'D'; LaunchArgs = [Environment]::GetCommandLineArgs(); ProcessPath = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
            KitFolder = $PSScriptRoot; OutputRoot = $OutputRoot; HandoffUserSid = $HandoffUserSid; ExpectedFiles = $expFiles }) $provider
    foreach ($n in @($pc.Notes)) { Write-Output ('INFO ' + $n) }
    # J-FINAL-N01 (PM-J-006-FINAL): the RC1 release runs ONLY the same-account UAC form, so the same account is an EXECUTION CONDITION
    # here, not only an audit fact: after phase D passed and BEFORE the output root is created (ACL), before the compile folder and
    # before any VSS create call, the elevated SID read from this process token (provider GetAccountFacts, the same read as phase D)
    # must be a well-formed SID equal to the hand-off SID. A read error / malformed SID -> ACCOUNT_FACTS_INVALID, a different SID ->
    # ACCOUNT_NOT_SAME; both take the existing phase-D refusal path below (PRECHECK_D=STOP, NOT_RUN, exit 2). This is NOT a proof of
    # the authenticity of the elevated code and does NOT close the cross-account trust boundary (J-R1-02); it only keeps the RC1 run
    # inside the approved form. The other-credential form is on hold, not permanently unsupported: enabling it needs a new reviewed
    # build that changes this condition (E's SrumBAllowOtherCredential is not read or changed here).
    if ($pc.Pass -eq $true) {
        $sacF = $null; $sacErr = $false
        try { $sacF = & $provider.GetAccountFacts $HandoffUserSid } catch { $sacErr = $true }
        $sacEs = Get-SvaFact $sacF 'ElevatedSid'
        if ($sacErr -or -not (Test-SvaSid $sacEs) -or -not (Test-SvaSid $HandoffUserSid)) { $sacCode = 'ACCOUNT_FACTS_INVALID' }
        elseif (-not [string]::Equals([string]$sacEs, [string]$HandoffUserSid, [StringComparison]::OrdinalIgnoreCase)) { $sacCode = 'ACCOUNT_NOT_SAME' }
        else { $sacCode = 'OK' }
        if ($sacCode -cne 'OK') { $pc = [pscustomobject]@{ Pass = $false; Codes = @($sacCode); Notes = @($pc.Notes); SourceVolume = $pc.SourceVolume; Calls = @(@($pc.Calls) + 'GetAccountFacts:same_account') } }
    }
    if ($pc.Pass) {
        Write-Output 'PRECHECK_D=PASS'
        # J-005-R1 (PR-C 7): audit facts only (NOT trust controls): the execution-policy value this process was started with and the UAC
        # form (same account = elevated SID equals the hand-off SID, other = credentials of another administrator). J-FINAL-N01: only
        # 'same' can reach this line now (the condition above refuses the other form); the audit line is kept unchanged.
        $lpv = 'unknown'; $afm = 'unknown'
        try {
            $ga = @([Environment]::GetCommandLineArgs())
            for ($i = 1; $i -lt ($ga.Count - 1); $i++) { if ([string]$ga[$i] -match '^[-/](?i:f(i(l(e)?)?)?)$') { break }; if ([string]$ga[$i] -match '^[-/](?i:ep|ex(e(c(u(t(i(o(n(p(o(l(i(c(y)?)?)?)?)?)?)?)?)?)?)?)?)?)$') { $lpv = [string]$ga[$i + 1] } }
            if ($lpv -cnotmatch '^(?i:RemoteSigned|Bypass)$') { $lpv = 'unknown' }
            $es = [string][Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            if (Test-SvaSid $HandoffUserSid) { if ([string]::Equals($es, $HandoffUserSid, [StringComparison]::OrdinalIgnoreCase)) { $afm = 'same' } else { $afm = 'other' } }
        } catch { $lpv = 'unknown'; $afm = 'unknown' }
        Write-Output ('INFO launch_policy=' + $lpv + ' account_form=' + $afm + ' (audit facts, not trust controls)')
        # J-005 (J5-R01): a missing output root is created here (admin-only rule, checked right after creation); an existing one is untouched.
        $er = Invoke-SvaEnsureOutputRoot ([pscustomobject]@{ OutputRoot = $OutputRoot; HandoffUserSid = $HandoffUserSid }) $provider
        if ($er.Code -cne 'OK') { Write-Output ('DEST_ROOT=STOP: ' + $er.Code); $res = New-SvaNotRunResult ([string]$er.Code) @($pc.Calls) }
        else { if ($er.Created) { Write-Output 'INFO dest_root=created (new admin-only output root, checked)' }; $acqCalled = $true; $res = Invoke-SvaAcquisition ([pscustomobject]@{ OutputRoot = $OutputRoot; HandoffUserSid = $HandoffUserSid; Approved = $true }) $provider }
    } else {
        Write-Output ('PRECHECK_D=STOP: ' + (@($pc.Codes) -join ','))
        $res = New-SvaNotRunResult ([string]@($pc.Codes)[0]) @($pc.Calls)
    }
} catch {
    Write-Output 'ERROR UNEXPECTED'
    # C3a-02: an error after the acquisition had been called: whether a shadow copy was made is unknown here -> recorded as unknown (advisory)
    if ($acqCalled) { Write-Output ('INCIDENT_RECORD=' + (Write-SvaEntryRecord $provider $OutputRoot $HandoffUserSid 'INCIDENT' ([string](Get-SvaEntryIncidentRecordText $null 'ENTRY_UNEXPECTED_ERROR')))) }
    exit 5
}
# A3 / C3a-02: the reason records for the launcher (fixed names only). Advisory: $res, the lines below and the exit code are not touched, and
# no record ever makes a run look successful.
$rrKind = 'none'; $rrState = 'not_applicable'
if ($res.Status -ceq 'NOT_RUN') {
    if ($pc.Pass -ne $true) { $rrCodes = @($pc.Codes); $rrStage = 'precheck' }
    elseif (($null -ne $er) -and ($er.Code -cne 'OK')) { $rrCodes = @([string]$er.Code); $rrStage = 'dest_root' }
    else { $rrCodes = @([string]$res.StopCode); $rrStage = 'prepare' }
    $rrKind = 'REFUSAL'; $rrState = Write-SvaEntryRecord $provider $OutputRoot $HandoffUserSid 'REFUSAL' ([string](Get-SvaEntryRefusalRecordText $rrCodes $rrStage))
} elseif ($res.RecordStatus -cne 'complete') {
    # the VSS create call was reached, but no complete hash list + manifest exists
    $rrKind = 'INCIDENT'; $rrState = Write-SvaEntryRecord $provider $OutputRoot $HandoffUserSid 'INCIDENT' ([string](Get-SvaEntryIncidentRecordText $res 'RECORD_NOT_COMPLETE'))
}
# C3-01: every field below exists for refusals too; the exit code is $res.ExitCode.
Write-Output ('ACQUISITION=' + $res.Status + ' STOP=' + $res.StopCode + ' EXIT=' + $res.ExitCode)
if ($rrKind -cne 'none') { Write-Output ($rrKind + '_RECORD=' + $rrState + ' (reason record for the launcher: fixed names only; the result and the exit code do not depend on it)') }
Write-Output ('RECORD=' + $res.RecordStatus + ' (complete only when the hash list and the manifest were both written and verified)')
Write-Output ('OS_SIDE_EFFECT=' + $res.SideEffect + ' CLEANUP=' + $res.Cleanup + ' PREEXISTING_UNCHANGED=' + $res.PreexistingUnchanged + ' (reported apart from the evidence result; NONE_OBSERVED means none was observed, not that none happened; cause not decided)')
if ($null -ne $res.Manifest) {
    $m = $res.Manifest
    Write-Output ('FILES verified=' + @($m.files | Where-Object { $_.verdict -ceq 'verified' }).Count + ' total=' + @($m.files).Count + ' ESE=' + $m.ese_state + ' PREEXISTING=' + $m.preexisting_shadow_count + ' PREEXISTING_UNCHANGED=' + $m.preexisting_shadows_unchanged)
}
if ($null -ne $res.AcqFolder) { Write-Output ('ACQ_FOLDER_NAME=' + [IO.Path]::GetFileName([string]$res.AcqFolder)) }
if ($res.PreexistingUnchanged -ceq 'not_checked') { Write-Output 'NOTICE refused before any VSS call: OS side effects and pre-existing shadows were NOT checked (not "no change").' }
else {
    if (@('kept_uncertain', 'failed') -ccontains $res.Cleanup) { Write-Output 'NOTICE a shadow copy created by this run may remain. Do not delete shadows by hand; report the manifest (or the INCIDENT record in the output root, when no manifest was written) to the owner.' }
    if ($res.PreexistingUnchanged -cne 'true') { Write-Output 'NOTICE a shadow that existed before the run is missing or the list was unreadable. Do not restore or create shadows; report to the owner.' }
}
# C3-02: the normal hand-off guidance only when the result allows it.
switch (Get-SvaNextStep $res) {
    'HANDOFF_COMPLETE' { Write-Output 'NEXT (standard user, NOT elevated): Test-SrumVssHandoff.ps1 -AcqFolder <folder> (expect HANDOFF=OK, exit 0), then SRUM A Import with -ImportFolder <folder>\srum_files' }
    'HANDOFF_PARTIAL' { Write-Output 'NEXT (PARTIAL acquisition, not complete): run Test-SrumVssHandoff.ps1 -AcqFolder <folder>. Passing is NOT guaranteed: only HANDOFF=OK_PARTIAL (exit 4) allows SRUM A Import. A file whose copy failed part-way or whose hash did not match stays in srum_files, and the check then refuses (HANDOFF=HANDOFF_FILE_SET_MISMATCH, exit 1). Do not delete, move or repair any file; report to the owner. The acquisition stays PARTIAL even if SRUM A Import succeeds.' }
    'HOLD_OWNER_REVIEW' { Write-Output 'HOLD: the copied files were kept (nothing deleted), but an OS side effect was observed or could not be checked, or the own shadow was not confirmed deleted. Do not hand off yet; report the manifest to the owner (Test-SrumVssHandoff.ps1 reports HOLD_OWNER_REVIEW, exit 3).' }
    default { Write-Output 'STOP: no hand-off (acquisition not run / failed / unknown, or the record is incomplete). Files already written are kept, not deleted; report to the owner.' }
}
exit $res.ExitCode
