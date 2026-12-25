#Requires -Version 5.1
# Invoke-SrumVssPrecheck.ps1 -- SRUM B phase C as a fixed script (B-R17 / B-R18 / B-R22). J-003 candidate (base r7.2-ja +
# J-002), outside the repository, synthetic-tested only. J-005 PORTABLE (PM-PORTABLE-001): optional maintainer diagnostics, NOT
# called by the Launcher; runs from the kit folder (any local folder); the kit is checked by name + pinned SHA-256 only, a missing
# output root is reported (the entry creates it), -BinFolder is ignored (kept so old command lines parse). Historic text below.
# Start (checked in code incl. -ExecutionPolicy RemoteSigned or, J-005-R1, Bypass; LAUNCH_* otherwise), elevated (UAC; either supported form):
#   <SystemDirectory>\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File
#   <bin>\Invoke-SrumVssPrecheck.ps1 -Phase C ...
#   -Phase A / -Phase B  REFUSED since J-002 (kept in J-003); the former phase-A checks and the preparation run in Install-SrumBBin.ps1.
#   -Phase C  read-only, run FROM the bin folder: start, environment, account facts, execution policy, source volume, shadows,
#             shadow storage, writers + bin folder / files (SHA, owner, ACL, attributes, no MOTW) + output root.
# Phase D is not here: the entry script re-runs the same checks in the acquisition process (an earlier PASS is never enough).
# Phase A had no caller besides the installer (which runs the same checks itself); phase B's file copy no longer exists (the
# installer writes verified in-memory bytes instead). Both stay refused: PHASE_A_USE_INSTALLER / PHASE_B_USE_INSTALLER.
# Authenticity of this script itself: external (the admin-only bin folder it runs from, whose files the installer wrote from
# verified bytes); its own SHA check below is consistency only.
# Exit: 0 PASS, 2 STOP / refused (A / B always), 5 unexpected error. Fixed codes and counts only.

param(
    [string]$Phase,
    [string]$BinFolder,   # J-005: ignored (the kit folder is this script's own folder)
    [string]$OutputRoot,
    [string]$HandoffUserSid,
    [string]$ExpectedModuleSha256,
    [string]$ExpectedEntrySha256,
    [string]$ExpectedHandoffSha256,
    [string]$ExpectedPrecheckSha256,
    [switch]$IHaveOwnerApprovalForBinAndOutputPreparation   # J-002: kept so old command lines parse; phase B is refused
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$PinnedModuleSha256 = '2a28a82630238ad22dd79ff3c146f935b510b468628111e29413cae7aafba79e'
$trustedModules = @('Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security', 'CimCmdlets')
$loaderNeed = $null   # all module functions
$refusePrefix = 'PRECHECK=STOP: '; $refuseExit = 2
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
if (($ExpectedModuleSha256 -cnotmatch '^[0-9a-f]{64}\z') -or ($ExpectedModuleSha256 -cne $sha)) { Write-Output 'PRECHECK=STOP: MODULE_SHA256_MISMATCH'; exit 2 }
if (@('A', 'B', 'C') -cnotcontains $Phase) { Write-Output 'PRECHECK=STOP: PHASE_INVALID'; exit 2 }
if ($Phase -ceq 'A') { Write-Output 'PRECHECK=STOP: PHASE_A_RETIRED (J-005 portable kit: there is no preparation phase)'; exit 2 }
if ($Phase -ceq 'B') { Write-Output 'PRECHECK=STOP: PHASE_B_RETIRED (J-005 portable kit: nothing to prepare; nothing was done)'; exit 2 }
$label = 'PRECHECK_' + $Phase
try {
    $provider = New-SvaRealPrecheckProvider (New-SvaRealProvider)
    $launchArgs = [Environment]::GetCommandLineArgs(); $procPath = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $expFiles = [ordered]@{ 'NIKKE-SrumVssAcquire.ps1' = $ExpectedModuleSha256; 'Start-SrumVssAcquire.ps1' = $ExpectedEntrySha256; 'Test-SrumVssHandoff.ps1' = $ExpectedHandoffSha256; 'Invoke-SrumVssPrecheck.ps1' = $ExpectedPrecheckSha256 }
    $pre = New-Object System.Collections.Generic.List[string]
    if ($Phase -ceq 'C') {
        foreach ($k in @($expFiles.Keys)) { if (-not (Test-SvaSha256Hex $expFiles[$k])) { $pre.Add('EXPECTED_SHA_MISSING:' + $k) } }
        # consistency of THIS file with the value given (not authenticity: a changed script could skip this line)
        $self = $null; try { $self = Get-SvaSha256OfFileBounded $PSCommandPath 4194304 } catch { $self = $null }   # J-003: bounded
        if ($self -cne $ExpectedPrecheckSha256) { $pre.Add('PRECHECK_SCRIPT_SHA_MISMATCH') }
    }
    if ($pre.Count -ne 0) { Write-Output ($label + '=STOP: ' + (@($pre.ToArray()) -join ',')); exit 2 }
    $pc = Invoke-SvaPrecheck ([pscustomobject]@{ Phase = $Phase; LaunchArgs = $launchArgs; ProcessPath = $procPath; KitFolder = $PSScriptRoot; OutputRoot = $OutputRoot; HandoffUserSid = $HandoffUserSid; ExpectedFiles = $expFiles }) $provider
    foreach ($n in @($pc.Notes)) { Write-Output ('INFO ' + $n) }
    if (-not $pc.Pass) { Write-Output ($label + '=STOP: ' + (@($pc.Codes) -join ',')); exit 2 }
    Write-Output ($label + '=PASS')
    exit 0
} catch { Write-Output ($label + '=ERROR UNEXPECTED'); exit 5 }
