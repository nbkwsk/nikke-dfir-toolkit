#Requires -Version 5.1
# Test-SrumVssHandoff.ps1 -- SRUM B hand-off check (STANDARD USER ONLY). Checks <acq> before srum_files\ is given to SRUM A Import
# as -ImportFolder. Refuses an elevated process (in code, before anything is read). Prints fixed codes only:
#   HANDOFF=<code>            ACQUISITION_STATUS=<COMPLETE|PARTIAL|-> (from the manifest, only for OK / OK_PARTIAL / HOLD)
#   RECORD_PROTECTION=<admin_only|user_modifiable|unknown|not_checked>  (user_modifiable / unknown: internal consistency only)
# Exit codes (independent of the entry script's codes):
#   0  HANDOFF=OK                 COMPLETE, record + files[] + hash list + files consistent, no OS side effect observed
#   4  HANDOFF=OK_PARTIAL         the same for a PARTIAL acquisition (never to be reported as complete, whatever SRUM A says)
#   3  HANDOFF=HOLD_OWNER_REVIEW  files internally consistent, but an OS side effect was observed / is unknown or the own shadow
#                                 was not confirmed deleted: NO normal hand-off; the owner decides (never auto-approved); the
#                                 files are kept and their evidential value is not denied
#   1  HANDOFF=HANDOFF_*          refused / unreadable / inconsistent / module not the pinned version
# C1-03 / B-R16 / B-R19 / B-R20 / B-R21. A match proves internal consistency with the approved code, not the authenticity of the
# source PC, the completeness of the evidence or the identity with a B0 case.
# J-005 PORTABLE: unchanged contract; runs from the kit folder (any local folder). RECORD_PROTECTION=admin_only still means only
# that the acquisition folder and its ancestors carry the admin-only rule (now applied by the elevated run, not an installer).

param([string]$AcqFolder)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$PinnedModuleSha256 = '2a28a82630238ad22dd79ff3c146f935b510b468628111e29413cae7aafba79e'
$trustedModules = @('Microsoft.PowerShell.Utility')
$loaderNeed = @('New-SvaResult', 'Get-SvaFact', 'Test-SvaSrumFileName', 'Test-SvaSha256Hex', 'Get-SvaSha256OfFile', 'Test-SvaAclWritableByNonAdmin', 'Test-SvaAncestorAclSafe', 'Get-SvaRecordProtection', 'Get-SvaSideEffectCode', 'Test-SvaHandoffFacts', 'Get-SvaHandoffReport', 'Test-SvaHandoffFolder')
$refusePrefix = 'HANDOFF=HANDOFF_'; $refuseExit = 1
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
if (-not $AcqFolder -or ($AcqFolder -cnotmatch '^[A-Za-z]:\\')) { Write-Output 'HANDOFF=HANDOFF_PATH_INVALID'; exit 1 }
$r = Get-SvaHandoffReport $AcqFolder
Write-Output ('HANDOFF=' + $r.Code)
Write-Output ('ACQUISITION_STATUS=' + $(if ($r.AcquisitionStatus) { $r.AcquisitionStatus } else { '-' }))
Write-Output ('RECORD_PROTECTION=' + $r.Protection)
switch ($r.Code) { 'OK' { exit 0 } 'OK_PARTIAL' { exit 4 } 'HOLD_OWNER_REVIEW' { exit 3 } default { exit 1 } }
