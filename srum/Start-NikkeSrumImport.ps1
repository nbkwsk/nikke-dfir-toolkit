#Requires -Version 5.1
# Start-NikkeSrumImport.ps1 -- L4 (SRUM Import + analysis starter): G7-1 start part (ledger rows 41 / 42) and G7-2
# Parser stage + Japanese result text (ledger row 43).
#
# STATUS: development version (kit NIKKE-SRUM-Import_v0.1.0-dev), NOT for general distribution; every run needs an owner approval recorded in the exception ledger.
# Contract: docs/reviews/SRUM_B4_Contract_Draft_v0.1.md sec. 9 (r4, r4.1 sec. 9.7, r4.2 sec. 9.8).
#
# Where it may run (design docs/plan/SRUM_SamePC_Design_v0.2.md; G-b ffb2bd1): ledger rows 68-70 = S-1 limited
# implementation and L-T1 (G0-G6 gate test, consent / B0 check only); rows 71-73 = L-P1 / L-P2 / L-P3, policy and
# condition approvals only. A clean analysis PC is recommended. Use on the PC suspected of infection is allowed ONLY
# for the fixed versions, operating conditions and start path named by L-U1, which needs its own approval; until L-U1
# is recorded the clean-analysis-PC-only condition (ledger rows 33 / 59) applies. The general-user start path is the
# integrated launcher (method B) and needs Launcher-S2; general distribution needs G8 (both separate approvals).
# Checked by code: Windows PowerShell 5.1 x64, FullLanguage, not elevated. Operating conditions (not enforced by code):
# a standard user account, offline (this tool uses no network API but does not check or stop the PC's connection).
#
# What it does (each step only after the previous one passed; it never kills, retries or deletes anything):
#   1. Refuses anything but Windows PowerShell 5.1 x64 Desktop / FullLanguage / a non-elevated user token.
#   2. Shows the conditions (clean analysis PC recommended, same-PC side effects and residual risks) and asks for
#      explicit consent (default: do nothing). Then asks whether B0 preservation of the device the case came from
#      is complete (self-reported, not verified): only "はい" / "yes" continues; anything else stops with exit 10.
#      No "continue anyway" path. In the console no parameter answers either question.
#      PM-EI-GUI-UX-003 (R-01, limited exception, GUI relay): started by the integrated launcher in its GUI mode with -GuiRelay,
#      the two answers come from the launcher, which asked BOTH questions in the GUI with THIS tool's own texts (shown in full,
#      confirmation box). The answers go through the SAME single check (only はい / yes continues, exit 10 otherwise) and the
#      SHA-256 of the texts the GUI showed (-ConsentTextSha256) must equal the SHA-256 of this tool's texts (wrong version ->
#      exit 10). The B0 answer stays a self-report, never a check of the preservation. In the relay mode nothing is ever read
#      from the console (no question, no final [Enter]): a missing / wrong value stops (10 / 11) instead of asking. Relay
#      values without -GuiRelay are refused (exit 11). Missing values / another text version -> exit 11 (not a user cancel). The relay
#      also needs a value the launcher creates for THIS start and passes only in the environment (NIKKE_L4_GUI_RELAY), bound by its
#      SHA-256 in -GuiRelayNonceSha256 (review K P1-1). RESIDUAL: a person of the same account who reproduces all of this by hand answers
#      the questions explicitly (as by typing); it is no silent bypass. All other checks (environment, inputs, pins, attributes, MOTW of the
#      kit as checked by the launcher, folders, work area, children, exit decision) are unchanged.
#   3. Takes CaseFolder (existing B0 case), ImportFolder (preserved SRUM files) and AnalysisOutputFolder (for the
#      next step; checked only, NOT created here) and checks them with the module's pure B1 functions plus
#      read-only checks (<case>_srum, the external record and its .partial- name must not exist yet).
#   4. Reads srum/NIKKE-B0-SrumPreserve.ps1 ONCE, checks its SHA-256 against the pinned value, parses the SAME
#      bytes and defines in THIS process only the module's PURE functions (fixed allowlist, call-closure check).
#      No module OS / file I/O function and no Import entry is defined or called here.
#   5. Builds the Import run text with New-SrumImportRunText (request only; unchanged B3 plan + fixed run suffix).
#      The run text itself re-reads the module once, checks the same SHA-256 and runs the Import entry.
#   6. Starts <SystemDirectory>\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -Command "<run text>"
#      exactly ONCE and waits at most $childWaitMs. On a timeout nothing is killed and nothing is decided as success.
#   7. Checks the child's fixed six-key result. Code, RecordsFinalized, CopyStatus and IndexSha256 are checked
#      separately: "Code=OK" alone is never a success. Only copy_status=complete counts as a complete preserved set,
#      and even that is the PRESERVING side's own report, not the Parser's independent check (next step).
#   8. Only for a complete set: reads <case>_srum\srum_index_sha256.txt (read-only), requires its SHA-256 to equal the
#      returned IndexSha256, then creates <case>_srum_verification.txt next to the case: CreateNew ".partial-" name,
#      write, flush, re-read hash, File.Move without overwrite, re-read the final file. A failure is reported with a
#      fixed code and leftovers are NOT deleted. The record is no signature and proves no authenticity.
#   9. (G7-2) Only after a Code-OK Import whose records were finalized (completed / completed_incomplete): runs the
#      pinned Parser (srum/analysis/NIKKE-SrumAnalysis.ps1) in ONE separate child: the run text reads the Parser
#      once, checks the SHA-256 of those bytes, defines its functions only and calls Invoke-SraAnalysis once with the
#      checked values passed as Base64 (focus window given by the user, no default; tolerance 60; launcher roots /
#      names optional). Exit, stderr and the fixed four-key result are judged separately (Get-L4ParserDecision).
#  10. Only after a completed Parser run: writes srum_result_ja.txt (pinned srum/NIKKE-SrumResultText.ps1, pure)
#      as a NEW file into the Parser-created analysis folder. The Parser outcome never changes the Import exit code.
# Not here: building the ZIP / kit (srum/dist/Build-SrumKit.ps1). No network, registry, VSS, UAC, elevation, WMI, Add-Type, process kill or
# delete in this process. Prints the user's own folder names on this screen only.
#
# Exit codes: 0 Import complete + external record created; 10 cancelled by the user (nothing done);
#             11 stopped before the Import (environment, pinned hash, input, or a presence check that could not be
#                decided: only a confirmed ABSENT lets the Import start; nothing created by this tool);
#             12 the Import was refused or failed and <case>_srum is confirmed ABSENT (nothing written);
#             13 the preserved set is NOT complete: Code OK but not finalized / not complete, or the Import failed
#                after <case>_srum was created (a partial output may stay; never deleted);
#             14 the set is complete but the external record could not be created / verified;
#             15 the child state or result is unknown or untrusted (timeout, exit not confirmed, result unreadable,
#                presence of <case>_srum undecidable after a failure, stderr not empty / exit not 0 on a would-be success);
#             16 unexpected starter error. (Decision table: Get-L4ImportDecision; B4 contract sec. 9.3 / 9.6 / 9.7.)
#             The exit code is ALWAYS the Import outcome; the Parser outcome is shown on screen and in the result text.

[CmdletBinding()]
param(
    [string]$CaseFolder,
    [string]$ImportFolder,
    [string]$AnalysisOutputFolder,
    [string]$FocusStartUtc,
    [string]$FocusEndUtc,
    [string]$WideStartUtc,
    [string]$WideEndUtc,
    [string[]]$LauncherRoots = @(),
    [string[]]$LauncherNames = @(),
    [switch]$GuiRelay,
    [string]$ConsentAnswer = '',
    [string]$B0DoneAnswer = '',
    [string]$ConsentTextSha256 = '',
    [string]$GuiRelayNonceSha256 = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:L4Relay = [bool]$GuiRelay   # PM-EI-GUI-UX-003 R-01: GUI relay mode (no console input at all)

# SHA-256 of srum/NIKKE-B0-SrumPreserve.ps1 (ledger rows 34 / 40, git blob 2e45a469; G-IRS run 2 PASS).
$expectedModuleSha256 = 'f7340c1e4830c83f08e1b8985d2fc49ffad4a37c5a9248618b002f74736a8e18'
$childWaitMs = 3600000      # 60 min; on a timeout the child is NOT killed (state unknown, exit 15)
$recordPrefix = 'srum_index_sha256='
# RECOVERY-002 (candidate, not fixed, not approved): both pins below name the candidate Parser (soft recovery of a dirty working copy, summary v1, record v2) and the candidate result text.
# SHA-256 of srum/analysis/NIKKE-SrumAnalysis.ps1 (Parser MVP, ledger rows 24 / 28 / 29; S2.5 run 4; comments revised, row 55; U1 SRUM-REM-01 Removable NTFS for data, 2026-11-26, not yet approved;
# CR-1 private analysis record srum_analysis_record.json, 2026-12-03, branch feature/srum-a-cr1, not yet reviewed / approved).
$expectedParserSha256 = '0d4d4c3a2e3901f0051d6d24fbe65494ae97348bc2e97dd50115286576bedd2f'
# SHA-256 of srum/NIKKE-SrumResultText.ps1 (ledger row 43; comments revised, row 55; G8-S1 notes: unattributed traffic,
# no_target_record, UTC not confirmed -- branch feature/srum-g8-resulttext-s1, not yet in the ledger).
$expectedResultTextSha256 = '4ab59070ef31a890bdcdeaa253c5ecad9e20862ae9996082d3c78cb866f712fe'

# ================================================================ pure helpers (no I/O)
function Get-L4ModulePure {
    # The module's pure functions needed to build the run text and to check paths (same set as the reviewed G-IRS
    # harness). The only module code defined in this process.
    return @('New-SrumResult', 'Test-SrumMode', 'Test-SrumCaseId', 'Test-SrumPathSyntax', 'Get-SrumLeafName',
        'Test-SrumPathAtOrBelow', 'Test-SrumCaseFolderSyntax', 'Get-SrumOutputFolder', 'Test-SrumImportFolderSyntax',
        'Test-SrumImportFileName', 'Select-SrumImportEntries', 'Test-SrumArgumentSet',
        'Get-SrumFact', 'Get-SrumEntryKind', 'Test-SrumDriveFacts', 'Test-SrumComponentIdentity', 'Test-SrumComponentFacts', 'Join-SrumCanonicalPath',
        'Test-SrumCaseFilesFacts', 'Test-SrumCaseAclFacts', 'Test-SrumOutputPathBudget', 'Test-SrumImportLocationFacts',
        'Test-SrumSha256Hex', 'Test-SrumIndexRelPath', 'Get-SrumOrdinalSorted', 'Get-SrumOutputEntryClass',
        'Get-SrumOutputInventory', 'Get-SrumCopyStatus', 'Get-SrumShadowCleanup', 'Get-SrumCaseLink',
        'Get-SrumIndexLines', 'Test-SrumIndexLines', 'New-SrumStatusRecord',
        'Test-SrumHashPairMatch', 'Get-SrumPartialRelPath', 'Get-SrumFinalRelPath', 'Join-SrumOutputRelPath',
        'Test-SrumWritePathBudget', 'Test-SrumOutputAclFacts', 'ConvertTo-SrumJsonText', 'ConvertTo-SrumIndexText',
        'New-SrumManifestObject', 'New-SrumSaveResult', 'Test-SrumImportSelectionMatch', 'Test-SrumCaseAclRecheck',
        'Test-SrumBootstrapHash', 'ConvertTo-SrumBase64Path', 'Test-SrumBase64Value', 'New-SrumBootstrapText', 'New-SrumBootstrapPlan',
        'Get-SrumImportRunSuffix', 'New-SrumImportRunText')
}

function Get-L4ResultTextFunctions {
    # The exact function list (in file order) of srum/NIKKE-SrumResultText.ps1; nothing else is defined from it.
    return @('Get-SrrProp', 'Get-SrrImportStatusText', 'Get-SrrRecordText', 'Get-SrrParserStatusText', 'Get-SrrParseStatusText',
        'Get-SrrReasonText', 'Get-SrrCountLine', 'Get-SrrSourceRecheck', 'Get-SrrRecoveryLines', 'New-SrumResultTextJa', 'Test-SrrNoNegativeClaim')
}

function Get-L4Sha256Hex([byte[]]$Bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
}

function Get-L4ChildArguments([string]$RunText) {
    # PURE: the child's command line, or $null. The run text goes inside ONE pair of double quotes, so it must hold no
    # double quote, no line break, must not end with a backslash, and must stay well below the 32767-character limit.
    if ([string]::IsNullOrEmpty($RunText) -or ($RunText.IndexOf([char]34) -ge 0) -or ($RunText.IndexOf([char]10) -ge 0) -or
        ($RunText.IndexOf([char]13) -ge 0) -or $RunText.EndsWith('\') -or ($RunText.Length -gt 30000)) { return $null }
    if (-not $RunText.StartsWith('$ErrorActionPreference = ''Stop''; ', [StringComparison]::Ordinal)) { return $null }
    return ('-NoProfile -NonInteractive -Command "' + $RunText + '"')
}

function ConvertFrom-L4Result($Obj) {
    # PURE: the entry's fixed result (Save-SrumEvidenceSet shape) as fixed fields, or $null. Exactly the six keys, in
    # order; Code a fixed code; RecordsFinalized bool; CaseLinkMismatch bool or null; IndexSha256 lower-case hex or null.
    if ($null -eq $Obj) { return $null }
    $names = @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
    if (($names -join '|') -cne 'Code|RecordsFinalized|CopyStatus|ShadowCleanup|CaseLinkMismatch|IndexSha256') { return $null }
    if ((-not ($Obj.Code -is [string])) -or ($Obj.Code -cnotmatch '^[A-Z][A-Z0-9_]{1,63}\z')) { return $null }
    if (-not ($Obj.RecordsFinalized -is [bool])) { return $null }
    foreach ($v in @($Obj.CopyStatus, $Obj.ShadowCleanup)) { if (($null -ne $v) -and ((-not ($v -is [string])) -or ($v -cnotmatch '^[a-z_]{1,32}\z'))) { return $null } }
    if (($null -ne $Obj.CaseLinkMismatch) -and -not ($Obj.CaseLinkMismatch -is [bool])) { return $null }
    if (($null -ne $Obj.IndexSha256) -and ((-not ($Obj.IndexSha256 -is [string])) -or ($Obj.IndexSha256 -cnotmatch '^[0-9a-f]{64}\z'))) { return $null }
    return [pscustomobject]@{ Code = $Obj.Code; RecordsFinalized = $Obj.RecordsFinalized; CopyStatus = $Obj.CopyStatus; ShadowCleanup = $Obj.ShadowCleanup
        CaseLinkMismatch = $Obj.CaseLinkMismatch; IndexSha256 = $Obj.IndexSha256 }
}

function New-L4Decision([int]$Exit, [string]$Status, [string]$Detail) { return [pscustomobject]@{ Exit = $Exit; Status = $Status; Detail = $Detail } }

function Get-L4ImportDecision($Facts, [string]$OutputState) {
    # PURE: classifies one child run (review G7-R01). $OutputState = Get-L4PathState of <case>_srum read AFTER the
    # child exited: EXISTS | ABSENT | UNKNOWN. Returns @{ Exit; Status; Detail }. Status values (B4 contract sec. 9.3,
    # private / screen only):
    #   child_state_unknown   exit not confirmed / output not fully read / no readable result and no stop code   -> 15
    #   output_state_unknown  not a success and the presence of <case>_srum cannot be decided                   -> 15
    #   result_untrusted      would be a success, but stderr is not empty, the exit code is not 0 or
    #                         <case>_srum is not confirmed to exist                                               -> 15
    #   refused               not OK (or the run text stopped) and <case>_srum confirmed ABSENT (nothing written) -> 12
    #   failed_output_left    not OK (or the run text stopped) but <case>_srum EXISTS (a partial output may stay)  -> 13
    #   completed_incomplete  Code OK, but records not finalized / no hash / copy_status not complete            -> 13
    #   completed             Code OK, finalized, hash, copy_status complete, not_created, clean exit / stderr   -> 0
    # "completed" is still the preserving side's own report, not the Parser's independent check. Never a success
    # without a confirmed exit. Code, RecordsFinalized, CopyStatus and IndexSha256 are judged separately.
    if (($null -eq $Facts) -or ($Facts.Exited -ne $true)) { return (New-L4Decision 15 'child_state_unknown' 'L4_CHILD_EXIT_UNCONFIRMED') }
    if (($Facts.StdoutRead -ne $true) -or ($Facts.StderrRead -ne $true) -or (-not ($Facts.ExitCode -is [int])) -or (-not ($Facts.StderrLength -is [int]))) { return (New-L4Decision 15 'child_state_unknown' 'L4_CHILD_OUTPUT_INCOMPLETE') }
    if (@('EXISTS', 'ABSENT', 'UNKNOWN') -cnotcontains $OutputState) { $OutputState = 'UNKNOWN' }
    $r = $Facts.Result
    $failDetail = $null
    if ($null -eq $r) {
        # No fixed result: the run text stopped before the entry (e.g. module hash mismatch) or the output is unreadable.
        if (($Facts.ExitCode -eq 0) -or ($null -eq $Facts.StopCode)) { return (New-L4Decision 15 'child_state_unknown' 'L4_CHILD_RESULT_UNREADABLE') }
        $failDetail = 'RUN_TEXT_' + $Facts.StopCode
    } elseif ($r.Code -cne 'OK') {
        $failDetail = $r.Code
    }
    if ($null -ne $failDetail) {
        # Not OK: whether anything was written is decided by the observed output folder, not by the code alone
        # (e.g. IO_ERROR or OUTPUT_CHANGED_STOPPED can come after <case>_srum was created).
        if ($OutputState -ceq 'ABSENT') { return (New-L4Decision 12 'refused' $failDetail) }
        if ($OutputState -ceq 'EXISTS') { return (New-L4Decision 13 'failed_output_left' $failDetail) }
        return (New-L4Decision 15 'output_state_unknown' $failDetail)
    }
    # Code OK: every field is checked on its own; Code=OK alone is never a complete preserved set.
    if (($r.RecordsFinalized -ne $true) -or ($null -eq $r.IndexSha256)) { return (New-L4Decision 13 'completed_incomplete' 'L4_RECORDS_NOT_FINALIZED') }
    if ($r.CopyStatus -cne 'complete') { return (New-L4Decision 13 'completed_incomplete' ('COPY_STATUS_' + [string]$r.CopyStatus)) }
    if ($r.ShadowCleanup -cne 'not_created') { return (New-L4Decision 13 'completed_incomplete' 'L4_SHADOW_CLEANUP_UNEXPECTED') }
    if ($Facts.ExitCode -ne 0) { return (New-L4Decision 15 'result_untrusted' 'L4_CHILD_EXIT_NONZERO_WITH_RESULT') }
    if ($Facts.StderrLength -ne 0) { return (New-L4Decision 15 'result_untrusted' 'L4_CHILD_STDERR_NOT_EMPTY') }
    if ($OutputState -cne 'EXISTS') { return (New-L4Decision 15 'result_untrusted' ('L4_OUTPUT_' + $OutputState)) }
    return (New-L4Decision 0 'completed' 'OK')
}

function ConvertTo-L4PathState($Exception) {
    # PURE (review G7-R02): $null -> EXISTS (attributes were read); a not-found exception -> ABSENT; anything else
    # (access denied, I/O error, bad path, path too long, ...) -> UNKNOWN. Wrapper exceptions are unwrapped first.
    if ($null -eq $Exception) { return 'EXISTS' }
    $e = $Exception
    while (($e -is [System.Management.Automation.MethodInvocationException]) -and ($null -ne $e.InnerException)) { $e = $e.InnerException }
    if (($e -is [System.IO.FileNotFoundException]) -or ($e -is [System.IO.DirectoryNotFoundException])) { return 'ABSENT' }
    return 'UNKNOWN'
}

function New-L4RecordBytes([string]$IndexSha256) {
    # PURE: the external record: exactly "srum_index_sha256=<64 lower-case hex>" + LF, UTF-8 without BOM, or $null.
    if (($null -eq $IndexSha256) -or ($IndexSha256 -cnotmatch '^[0-9a-f]{64}\z')) { return $null }
    return , ([Text.UTF8Encoding]::new($false).GetBytes($recordPrefix + $IndexSha256 + "`n"))
}

function Test-L4RecordParserForm([byte[]]$Bytes, [string]$IndexSha256) {
    # PURE: the record bytes are read by the existing Parser rule ((?m)^srum_index_sha256=([0-9a-f]{64})\r?$, UTF-8,
    # <= 64 KiB) as exactly $IndexSha256, and are the strict L4 form (one line, LF, no BOM, nothing else).
    if (($null -eq $Bytes) -or ($Bytes.Length -ne ($recordPrefix.Length + 65)) -or ($Bytes.Length -gt 65536)) { return $false }
    if (($Bytes[0] -eq 0xEF) -or ($Bytes[$Bytes.Length - 1] -ne 10)) { return $false }
    $txt = [Text.Encoding]::UTF8.GetString($Bytes)
    $m = [regex]::Match($txt, '(?m)^srum_index_sha256=([0-9a-f]{64})\r?$')
    return ($m.Success -and ($m.Groups[1].Value -ceq $IndexSha256) -and ($txt -ceq ($recordPrefix + $IndexSha256 + "`n")))
}

# ---------------------------------------------------------------- G7-2 (T3) pure helpers for the Parser stage
function Test-L4TimeText($Text) {
    # PURE: the Parser's own time rule (ConvertTo-SraUtc): ISO 8601 date-time WITH "Z" or an explicit offset -> UTC.
    if (-not ($Text -is [string])) { return [pscustomobject]@{ Ok = $false; Code = 'TIME_FORMAT'; Value = $null } }
    if ($Text -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})\z') { return [pscustomobject]@{ Ok = $false; Code = 'TIME_FORMAT'; Value = $null } }
    $dto = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($Text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$dto)) { return [pscustomobject]@{ Ok = $false; Code = 'TIME_FORMAT'; Value = $null } }
    return [pscustomobject]@{ Ok = $true; Code = 'OK'; Value = $dto.UtcDateTime }
}

function Test-L4Windows($FocusStart, $FocusEnd, $WideStart, $WideEnd) {
    # PURE: focus window required (no default), start < end; wide window both or neither, and it must contain the
    # focus window (the Parser's rules, checked BEFORE anything starts). Returns @{ Ok; Code }.
    $fs = Test-L4TimeText $FocusStart; if (-not $fs.Ok) { return [pscustomobject]@{ Ok = $false; Code = 'FOCUS_START_FORMAT' } }
    $fe = Test-L4TimeText $FocusEnd; if (-not $fe.Ok) { return [pscustomobject]@{ Ok = $false; Code = 'FOCUS_END_FORMAT' } }
    if ($fs.Value -ge $fe.Value) { return [pscustomobject]@{ Ok = $false; Code = 'FOCUS_ORDER' } }
    $ws = ([string]$WideStart).Length -gt 0; $we = ([string]$WideEnd).Length -gt 0
    if ($ws -ne $we) { return [pscustomobject]@{ Ok = $false; Code = 'WIDE_BOTH_OR_NEITHER' } }
    if ($ws) {
        $a = Test-L4TimeText $WideStart; if (-not $a.Ok) { return [pscustomobject]@{ Ok = $false; Code = 'WIDE_START_FORMAT' } }
        $b = Test-L4TimeText $WideEnd; if (-not $b.Ok) { return [pscustomobject]@{ Ok = $false; Code = 'WIDE_END_FORMAT' } }
        if ($a.Value -ge $b.Value) { return [pscustomobject]@{ Ok = $false; Code = 'WIDE_ORDER' } }
        if (($a.Value -gt $fs.Value) -or ($b.Value -lt $fe.Value)) { return [pscustomobject]@{ Ok = $false; Code = 'WIDE_NOT_CONTAINING_FOCUS' } }
    }
    return [pscustomobject]@{ Ok = $true; Code = 'OK' }
}

function Test-L4LauncherRoots($Roots) {
    # PURE: optional launcher roots in the SRUM path form only ("\Device\HarddiskVolumeN\folder..."), at most 8,
    # no "." / ".." segment, no wildcard or control character. Empty is allowed: then no path match is claimed
    # (R can only be name_only_match / unverified_candidate / none). Returns @{ Ok; Code; Value = string[] }.
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($r in @($Roots | Where-Object { ($null -ne $_) -and ([string]$_).Trim().Length -gt 0 })) {
        $s = ([string]$r).Trim()
        if (($s.Length -gt 260) -or ($s -cnotmatch '^\\Device\\HarddiskVolume[1-9][0-9]{0,2}(\\[^\\/:*?"<>|\x00-\x1f]{1,255}){1,32}\z')) { return [pscustomobject]@{ Ok = $false; Code = 'LAUNCHER_ROOT_FORM'; Value = $null } }
        foreach ($seg in $s.Split('\')) { if (($seg -ceq '.') -or ($seg -ceq '..') -or $seg.EndsWith(' ') -or $seg.EndsWith('.')) { return [pscustomobject]@{ Ok = $false; Code = 'LAUNCHER_ROOT_FORM'; Value = $null } } }
        if (-not (@($out) -contains $s)) { $out.Add($s) }
    }
    if ($out.Count -gt 8) { return [pscustomobject]@{ Ok = $false; Code = 'LAUNCHER_ROOT_COUNT'; Value = $null } }
    return [pscustomobject]@{ Ok = $true; Code = 'OK'; Value = @($out.ToArray()) }
}

function Test-L4LauncherNames($Names) {
    # PURE: optional launcher executable leaf names (e.g. "nikke_launcher.exe"), at most 8. The Parser compares them
    # with the leaf of the application path, case-insensitively: a hit is name_only_match, NEVER a confirmed path.
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($n in @($Names | Where-Object { ($null -ne $_) -and ([string]$_).Trim().Length -gt 0 })) {
        $s = ([string]$n).Trim()
        if ($s -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,123}\.[Ee][Xx][Ee]\z') { return [pscustomobject]@{ Ok = $false; Code = 'LAUNCHER_NAME_FORM'; Value = $null } }
        if (-not (@($out) -contains $s)) { $out.Add($s) }
    }
    if ($out.Count -gt 8) { return [pscustomobject]@{ Ok = $false; Code = 'LAUNCHER_NAME_COUNT'; Value = $null } }
    return [pscustomobject]@{ Ok = $true; Code = 'OK'; Value = @($out.ToArray()) }
}

function Get-L4DecodeExpr([string]$Value) {
    # PURE: a run-text expression that yields $Value: Base64 of UTF-16LE inside single quotes (only [A-Za-z0-9+/=]),
    # so no user value is ever parsed as code.
    return ('([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(''' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Value)) + ''')))')
}

function New-L4ParserRunText($Req) {
    # PURE: the Parser child's run text (one line, no double quote), or $null. $Req: ParserPath, ExpectedSha256,
    # CaseFolder, OutputFolder, FocusStart, FocusEnd, WideStart / WideEnd ($null or both), LauncherRoots, LauncherNames
    # (already checked). The child refuses a non-FullLanguage / elevated token, reads the Parser file ONCE (8 MiB cap),
    # checks the SHA-256 of THOSE bytes, requires the BOM, decodes strict UTF-8, parses the same text, requires exactly
    # two top-level statements besides functions (Set-StrictMode and the guard throw; never run), refuses a function
    # defined twice or a write / repair Jet name, loads only Microsoft.PowerShell.Utility from SystemDirectory, defines
    # the function definitions only, calls Invoke-SraAnalysis once and prints the fixed four-key result as JSON.
    foreach ($k in @('ParserPath', 'CaseFolder', 'OutputFolder', 'FocusStart', 'FocusEnd')) { $v = $Req.$k; if (-not ($v -is [string]) -or ($v.Length -eq 0)) { return $null } }
    if (-not ($Req.ExpectedSha256 -is [string]) -or ($Req.ExpectedSha256 -cnotmatch '^[0-9a-f]{64}\z')) { return $null }
    $hasW = ($null -ne $Req.WideStart); if ($hasW -ne ($null -ne $Req.WideEnd)) { return $null }
    $wS = '$null'; $wE = '$null'; if ($hasW) { $wS = Get-L4DecodeExpr ([string]$Req.WideStart); $wE = Get-L4DecodeExpr ([string]$Req.WideEnd) }
    $roots = @(@($Req.LauncherRoots) | Where-Object { ($_ -is [string]) -and ($_.Length -gt 0) } | ForEach-Object { Get-L4DecodeExpr $_ })
    $names = @(@($Req.LauncherNames) | Where-Object { ($_ -is [string]) -and ($_.Length -gt 0) } | ForEach-Object { Get-L4DecodeExpr $_ })
    $jet = "'JetCreateDatabase', 'JetCreateTable', 'JetAddColumn', 'JetSetColumn', 'JetUpdate', 'JetPrepareUpdate', 'JetDelete', 'JetBeginTransaction', 'JetCommitTransaction', 'JetRestore', 'JetBackup', 'JetDefragment', 'JetCompact'"
    $p = @(
        '$ErrorActionPreference = ''Stop''',
        '$PSModuleAutoLoadingPreference = ''None''',
        'Microsoft.PowerShell.Core\Set-StrictMode -Version 2.0',
        'if ([string]$ExecutionContext.SessionState.LanguageMode -cne ''FullLanguage'') { throw ''NIKKE-SRUM-PARSER: LANGUAGE_MODE_REFUSED. Nothing was run.'' }',
        '$nikkeSraId = [Security.Principal.WindowsIdentity]::GetCurrent(); try { $nikkeSraAdmin = ([Security.Principal.WindowsPrincipal]::new($nikkeSraId)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $nikkeSraId.Dispose() }',
        'if ($nikkeSraAdmin) { throw ''NIKKE-SRUM-PARSER: ELEVATED_REFUSED. Nothing was run.'' }',
        ('$nikkeSraPath = ' + (Get-L4DecodeExpr $Req.ParserPath)),
        '$nikkeSraFs = [IO.FileStream]::new($nikkeSraPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)',
        'try { if ($nikkeSraFs.Length -gt 8388608) { throw ''NIKKE-SRUM-PARSER: PARSER_TOO_LARGE. Nothing was run.'' }; $nikkeSraBytes = [byte[]]::new([int]$nikkeSraFs.Length); $nikkeSraOff = 0; while ($nikkeSraOff -lt $nikkeSraBytes.Length) { $nikkeSraN = $nikkeSraFs.Read($nikkeSraBytes, $nikkeSraOff, $nikkeSraBytes.Length - $nikkeSraOff); if ($nikkeSraN -le 0) { throw ''NIKKE-SRUM-PARSER: PARSER_READ_SHORT. Nothing was run.'' }; $nikkeSraOff += $nikkeSraN } } finally { $nikkeSraFs.Dispose() }',
        '$nikkeSraSha = [Security.Cryptography.SHA256]::Create(); try { $nikkeSraHash = ([BitConverter]::ToString($nikkeSraSha.ComputeHash($nikkeSraBytes))).Replace(''-'', '''').ToLowerInvariant() } finally { $nikkeSraSha.Dispose() }',
        ('if ($nikkeSraHash -cne ''' + $Req.ExpectedSha256 + ''') { throw ''NIKKE-SRUM-PARSER: PARSER_HASH_MISMATCH. Nothing was run.'' }'),
        'if (($nikkeSraBytes.Length -lt 3) -or ($nikkeSraBytes[0] -ne 0xEF) -or ($nikkeSraBytes[1] -ne 0xBB) -or ($nikkeSraBytes[2] -ne 0xBF)) { throw ''NIKKE-SRUM-PARSER: PARSER_BOM_MISSING. Nothing was run.'' }',
        '$nikkeSraText = ([Text.UTF8Encoding]::new($false, $true)).GetString($nikkeSraBytes, 3, $nikkeSraBytes.Length - 3)',
        '$nikkeSraTokens = $null; $nikkeSraErrors = $null; $nikkeSraAst = [Management.Automation.Language.Parser]::ParseInput($nikkeSraText, [ref]$nikkeSraTokens, [ref]$nikkeSraErrors)',
        'if (@($nikkeSraErrors).Count -ne 0) { throw ''NIKKE-SRUM-PARSER: PARSER_PARSE_ERROR. Nothing was run.'' }',
        '$nikkeSraDefs = [Collections.Generic.List[string]]::new(); $nikkeSraNames = [Collections.Generic.List[string]]::new(); $nikkeSraOther = 0',
        'foreach ($nikkeSraStmt in $nikkeSraAst.EndBlock.Statements) { if ($nikkeSraStmt -is [Management.Automation.Language.FunctionDefinitionAst]) { if ($nikkeSraNames.Contains($nikkeSraStmt.Name)) { throw ''NIKKE-SRUM-PARSER: PARSER_FUNCTION_TWICE. Nothing was run.'' }; $nikkeSraNames.Add($nikkeSraStmt.Name); $nikkeSraDefs.Add($nikkeSraStmt.Extent.Text) } else { $nikkeSraOther++ } }',
        'if (($nikkeSraOther -ne 2) -or ($null -ne $nikkeSraAst.ParamBlock) -or (-not $nikkeSraNames.Contains(''Invoke-SraAnalysis''))) { throw ''NIKKE-SRUM-PARSER: PARSER_TOP_LEVEL. Nothing was run.'' }',
        ('foreach ($nikkeSraW in @(' + $jet + ')) { if ($nikkeSraText.IndexOf($nikkeSraW, [StringComparison]::Ordinal) -ge 0) { throw ''NIKKE-SRUM-PARSER: PARSER_WRITE_API_PRESENT. Nothing was run.'' } }'),
        'Microsoft.PowerShell.Core\Import-Module -Name ([IO.Path]::Combine([Environment]::SystemDirectory, ''WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1'')) -ErrorAction Stop',
        '. ([ScriptBlock]::Create([string]::Join([string][char]10, $nikkeSraDefs)))',
        ('$nikkeSraR = @(Invoke-SraAnalysis ([pscustomobject]@{ CaseFolder = ' + (Get-L4DecodeExpr $Req.CaseFolder) + '; OutputFolder = ' + (Get-L4DecodeExpr $Req.OutputFolder) +
            '; FocusStart = ' + (Get-L4DecodeExpr $Req.FocusStart) + '; FocusEnd = ' + (Get-L4DecodeExpr $Req.FocusEnd) + '; WideStart = ' + $wS + '; WideEnd = ' + $wE +
            '; ToleranceMinutes = 60; LauncherRoots = @(' + ($roots -join ', ') + '); LauncherNames = @(' + ($names -join ', ') + ') }))'),
        'if ($nikkeSraR.Count -ne 1) { throw ''NIKKE-SRUM-PARSER: RESULT_SHAPE. Result withheld.'' }',
        '$nikkeSraO = $nikkeSraR[0]; $nikkeSraGet = { param($n) $x = $nikkeSraO.PSObject.Properties[$n]; if ($null -eq $x) { $null } else { $x.Value } }',
        '[pscustomobject][ordered]@{ Code = (& $nikkeSraGet ''Code''); ParseStatus = (& $nikkeSraGet ''ParseStatus''); PreservedSetComplete = (& $nikkeSraGet ''PreservedSetComplete''); Cleanup = (& $nikkeSraGet ''Cleanup'') } | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress'
    )
    $t = $p -join '; '
    if (($t.IndexOf([char]34) -ge 0) -or ($t.IndexOf([char]10) -ge 0) -or ($t.IndexOf([char]13) -ge 0)) { return $null }
    return $t
}

function ConvertFrom-L4ParserResult($Obj) {
    # PURE: the Parser child's fixed result as fixed fields, or $null. Exactly Code|ParseStatus|PreservedSetComplete|Cleanup.
    if ($null -eq $Obj) { return $null }
    $names = @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
    if (($names -join '|') -cne 'Code|ParseStatus|PreservedSetComplete|Cleanup') { return $null }
    if ((-not ($Obj.Code -is [string])) -or ($Obj.Code -cnotmatch '^[A-Z][A-Z0-9_]{1,63}\z')) { return $null }
    if (($null -ne $Obj.ParseStatus) -and (@('parsed', 'partially_parsed', 'unsupported_format', 'unsupported_environment', 'parse_failed') -cnotcontains $Obj.ParseStatus)) { return $null }
    if (($null -ne $Obj.PreservedSetComplete) -and -not ($Obj.PreservedSetComplete -is [bool])) { return $null }
    if (($null -ne $Obj.Cleanup) -and ((-not ($Obj.Cleanup -is [string])) -or ($Obj.Cleanup -cnotmatch '^(CLEANED|NOT_NEEDED|PENDING|RESIDUE:[ -~]{1,120})\z'))) { return $null }
    return [pscustomobject]@{ Code = $Obj.Code; ParseStatus = $Obj.ParseStatus; PreservedSetComplete = $Obj.PreservedSetComplete; Cleanup = $Obj.Cleanup }
}

function Get-L4ParserDecision($Facts, [string]$OutputState) {
    # PURE: classifies the Parser child (B4 contract sec. 9.8). $OutputState = presence of the analysis output folder read
    # after a confirmed exit. The Import result is NOT an input: a Parser outcome never changes the Import outcome.
    if (($null -eq $Facts) -or ($Facts.Exited -ne $true)) { return (New-L4Decision 0 'parser_state_unknown' 'L4_PARSER_EXIT_UNCONFIRMED') }
    if (($Facts.StdoutRead -ne $true) -or ($Facts.StderrRead -ne $true) -or (-not ($Facts.ExitCode -is [int])) -or (-not ($Facts.StderrLength -is [int]))) { return (New-L4Decision 0 'parser_state_unknown' 'L4_PARSER_OUTPUT_INCOMPLETE') }
    if (@('EXISTS', 'ABSENT', 'UNKNOWN') -cnotcontains $OutputState) { $OutputState = 'UNKNOWN' }
    $r = $Facts.Result
    $fail = $null; $refusedKind = 'parser_failed'
    if ($null -eq $r) {
        if (($Facts.ExitCode -eq 0) -or ($null -eq $Facts.StopCode)) { return (New-L4Decision 0 'parser_state_unknown' 'L4_PARSER_RESULT_UNREADABLE') }
        $fail = 'RUN_TEXT_' + $Facts.StopCode; $refusedKind = 'parser_refused'
    } elseif ($r.Code -cne 'OK') { $fail = $r.Code }
    if ($null -ne $fail) {
        if ($OutputState -ceq 'ABSENT') { return (New-L4Decision 0 $refusedKind $fail) }
        if ($OutputState -ceq 'EXISTS') { return (New-L4Decision 0 'parser_failed_output_left' $fail) }
        return (New-L4Decision 0 'parser_output_state_unknown' $fail)
    }
    if ($Facts.ExitCode -ne 0) { return (New-L4Decision 0 'parser_result_untrusted' 'L4_PARSER_EXIT_NONZERO_WITH_RESULT') }
    if ($Facts.StderrLength -ne 0) { return (New-L4Decision 0 'parser_result_untrusted' 'L4_PARSER_STDERR_NOT_EMPTY') }
    if (($null -eq $r.ParseStatus) -or (-not ($r.PreservedSetComplete -is [bool]))) { return (New-L4Decision 0 'parser_result_untrusted' 'L4_PARSER_RESULT_FIELDS') }
    if ($OutputState -cne 'EXISTS') { return (New-L4Decision 0 'parser_result_untrusted' ('L4_ANALYSIS_OUTPUT_' + $OutputState)) }
    if ($r.Cleanup -cne 'CLEANED') { return (New-L4Decision 0 'parser_completed_work_area_left' 'L4_PARSER_WORK_AREA_NOT_CLEANED') }
    return (New-L4Decision 0 'parser_completed' 'OK')
}

function Test-L4ParserMayRun([string]$ImportStatus, [string]$RecordResult) {
    # PURE: the Parser runs only on a preserved set whose records were finalized: completed (record created or not) or
    # completed_incomplete with Code OK. Never after refused / failed_output_left / an unknown or untrusted state.
    if ($ImportStatus -ceq 'completed') { return $true }
    if ($ImportStatus -ceq 'completed_incomplete') { return $true }
    return $false
}

function Test-L4VolumeAlias([string]$LetterA, $DeviceA, [string]$LetterB, $DeviceB) {
    # PURE (U1-R02, same rule as the Parser's Test-SraVolumeAlias): $true (= conflict: refuse) when two DIFFERENT letters
    # lead to the SAME volume device, when one letter now leads to another device, or when a device is not a volume device
    # ("\Device\HarddiskVolumeN"; a SUBST "\??\..." or $null counts as unknown). Paths on two letters of one volume can not
    # be compared safely as strings.
    $vol = '^\\Device\\HarddiskVolume[0-9]{1,4}\z'
    if ((-not ($DeviceA -is [string])) -or (-not ($DeviceB -is [string])) -or ($DeviceA -cnotmatch $vol) -or ($DeviceB -cnotmatch $vol)) { return $true }
    if ([string]::Equals($LetterA, $LetterB, [StringComparison]::OrdinalIgnoreCase)) { return ($DeviceA -cne $DeviceB) }
    return ($DeviceA -ceq $DeviceB)
}

function ConvertFrom-L4CoverageDetail($Obj) {
    # PURE (U1, SRUM-COV-01): the focus-window time coverage of srum_diagnostics.json "focus_coverage_detail", taken key by
    # key with type and range checks; anything missing or out of range stays $null (unknown, never 0). The free-text
    # "note" and any other key are dropped. The three times stay apart (never summed). NewestRecordEndUtc is the end of
    # the newest SRUM record as written by the Parser (ISO 8601 "Z" text); it is never replaced by another time.
    if ($null -eq $Obj) { return $null }
    # U1R1-R05: ", value" so that a 1-element array is not unrolled into a scalar (an array then fails every type check).
    $get = { param($n) $q = $Obj.PSObject.Properties[$n]; if ($null -eq $q) { return $null }; return , $q.Value }
    # A JSON number arrives as Int32 / Int64 / Double, or as a .NET fixed-point value type in Windows PowerShell 5.1:
    # only a numeric value type is accepted (no string, bool, char or date), 0 .. 52560000 minutes (100 years).
    $minutes = { param($v) if ((($v -is [int]) -or ($v -is [long]) -or ($v -is [double]) -or (($v -is [System.ValueType]) -and ($v -is [System.IFormattable]) -and (-not ($v -is [bool])) -and (-not ($v -is [char])) -and (-not ($v -is [DateTime])))) -and ([double]$v -ge 0) -and ([double]$v -le 52560000)) { return [double]$v }; return $null }
    $st = & $get 'internal_gap_stretches'; $stv = $null; if ((($st -is [int]) -or ($st -is [long])) -and ($st -ge 0) -and ($st -le 1000000)) { $stv = [int]$st }
    # U1R1-R05: the text form AND a real calendar time (e.g. 2026-02-30 is refused), invariant culture.
    $nr = & $get 'newest_record_end_utc'; $nrv = $null
    if (($nr -is [string]) -and ($nr -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z\z')) {
        $pdt = [DateTime]::MinValue
        if ([DateTime]::TryParseExact($nr, [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$pdt)) { $nrv = $nr }
    }
    return [pscustomobject]@{
        InternalStretches = $stv; InternalMinutes = (& $minutes (& $get 'internal_gap_minutes'))
        MinutesAfterNewestRecord = (& $minutes (& $get 'minutes_after_newest_record')); MinutesBeforeOldestRecord = (& $minutes (& $get 'minutes_before_estimated_oldest_start'))
        NewestRecordEndUtc = $nrv
    }
}

function New-L4ResultFacts($Import, [string]$RecordResult, $ParserDecision, $ParserResult, $Summary, $Reasons, $Coverage = $null, $Recovery = $null) {
    # PURE: the facts object for New-SrumResultTextJa: fixed codes, enumerations, booleans and counts only.
    # U1 (SRUM-DISP-01 / SRUM-COV-01): more allowlisted summary keys (counts / enumerations of the shared summary) and the
    # validated coverage object; nothing else is taken over.
    $sel = $null
    if ($null -ne $Summary) {
        $sel = [ordered]@{}
        foreach ($k in @('index_anchor_missing', 'srudb_present', 'targets_total', 'v_counts', 't_counts', 'r_counts', 'unattributed_rows_in_focus',
                'ese_state', 'rows_read', 'rows_unreadable', 'ese_rows_unreadable', 'unresolved_idmap_rows', 'unresolved_app_ids', 'unresolved_user_ids',
                'targets_complete', 'unattributed_app_ids_in_focus', 'missing_record_stretches_in_focus', 'missing_record_minutes_in_focus', 'recovery_status')) { $p = $Summary.PSObject.Properties[$k]; if ($null -ne $p) { $sel[$k] = $p.Value } else { $sel[$k] = $null } }
        $ur = $null; $idr = $Summary.PSObject.Properties['id_resolution']
        if (($null -ne $idr) -and ($null -ne $idr.Value)) { $up = $idr.Value.PSObject.Properties['usage_rows_with_unresolved_id']; if ($null -ne $up) { $ur = $up.Value } }
        $sel['usage_rows_with_unresolved_id'] = $ur
        $sel = [pscustomobject]$sel
    }
    $pc = $null; $ps = $null; $psc = $null
    if ($null -ne $ParserResult) { $pc = $ParserResult.Code; $ps = $ParserResult.ParseStatus; $psc = $ParserResult.PreservedSetComplete }
    $cs = $null; $clm = $null
    if ($null -ne $Import.Result) { $cs = $Import.Result.CopyStatus; $clm = $Import.Result.CaseLinkMismatch }
    # RECOVERY-002: the analysis record's recovery status and preserved-source re-check (closed values only), so that the
    # result text states the re-check of the preserved originals only from what was recorded. Anything else: $null.
    $rcv = $null
    if ($null -ne $Recovery) {
        $rs = $null; $rc = $null
        $q = $Recovery.PSObject.Properties['Status']; if ($null -ne $q) { $rs = $q.Value }
        $q = $Recovery.PSObject.Properties['SourceRecheck']; if ($null -ne $q) { $rc = $q.Value }
        if (($rs -is [string]) -and (@('not_required', 'recovered', 'failed', 'not_attempted', 'not_applicable') -ccontains $rs) -and ($rc -is [string]) -and (@('match', 'mismatch', 'not_performed') -ccontains $rc)) { $rcv = [pscustomobject]@{ Status = $rs; SourceRecheck = $rc } }
        # R1 (A002-R03): a recorded 'mismatch' is never dropped because the status next to it is not usable (the warning
        # must reach the result text); nothing else is taken from such a record.
        elseif (($rc -is [string]) -and ($rc -ceq 'mismatch')) { $rcv = [pscustomobject]@{ Status = $null; SourceRecheck = 'mismatch' } }
    }
    return [pscustomobject]@{
        ImportStatus = $Import.Status; CopyStatusSelfReported = $cs; CaseLinkMismatchSelfReported = $clm; RecordResult = $RecordResult
        ParserStatus = $ParserDecision.Status; ParserCode = $pc; ParseStatus = $ps; PreservedSetComplete = $psc
        Summary = $sel; Reasons = @($Reasons | Where-Object { $_ -is [string] }); Coverage = $Coverage; Recovery = $rcv
    }
}

# ================================================================ read-only file-system checks
function Get-L4Attr([string]$Path) { try { return [int][IO.File]::GetAttributes($Path) } catch { return $null } }
# Get-L4Attr returns $null for "absent" AND for "cannot tell"; it is used only where $null fails closed (chain and
# read checks). Presence decisions use Get-L4PathState (EXISTS | ABSENT | UNKNOWN). Point in time only (no TOCTOU fix).
function Get-L4PathState([string]$Path) {
    try { [void][IO.File]::GetAttributes($Path); return 'EXISTS' } catch { return (ConvertTo-L4PathState $_.Exception) }
}
function Test-L4ExistingDirectory([string]$Path) {
    if ((Get-L4PathState $Path) -cne 'EXISTS') { return $false }
    $a = Get-L4Attr $Path
    return (($null -ne $a) -and (($a -band 0x10) -ne 0))
}

function Test-L4PlainDirectoryChain([string]$Dir) {
    # Every existing segment from the drive root to $Dir is a plain directory (no reparse point). Point in time only.
    if ($Dir -cnotmatch '^[A-Za-z]:\\') { return $false }
    $cur = $Dir.Substring(0, 3)
    foreach ($seg in $Dir.Substring(3).TrimEnd('\').Split('\')) {
        if ($seg.Length -eq 0) { return $false }
        $cur = [IO.Path]::Combine($cur, $seg)
        $a = Get-L4Attr $cur
        if (($null -eq $a) -or (($a -band 0x10) -eq 0) -or (($a -band 0x400) -ne 0)) { return $false }
    }
    return $true
}

function Test-L4LocalNtfsForOutput([string]$Path) {
    # U1 (SRUM-REM-01 / U1-R01): the analysis output folder's drive is a ready local Fixed or Removable NTFS drive whose
    # letter maps to a volume device, the same rule as the Parser's Test-SraLocalNtfsForData. The drive type is read first;
    # only a Fixed / Removable drive is asked for readiness / format, and only then for its device (the module's
    # Get-SrumDosDeviceTarget, QueryDosDevice only). The module's pure Test-SrumDriveFacts decides (it refuses a SUBST
    # letter or an unknown device); NTFS only (the module would also accept ReFS). Any error counts as "not allowed".
    try {
        $d = [IO.DriveInfo]::new($Path.Substring(0, 3)); $dt = [string]$d.DriveType
        if (@('Fixed', 'Removable') -cnotcontains $dt) { return $false }
        if ((-not $d.IsReady) -or ([string]$d.DriveFormat -cne 'NTFS')) { return $false }
        $facts = [pscustomobject]@{ DriveType = $dt; IsReady = $true; DriveFormat = 'NTFS'; DosDevice = (Get-SrumDosDeviceTarget $Path.Substring(0, 2)) }
        return [bool](Test-SrumDriveFacts $facts).Ok
    } catch { return $false }
}

function Test-L4DriveKind([string]$Path, [string[]]$Types, [string[]]$Formats) {
    # U1R2-R01 (read-only, NO native call): the non-native part of a drive rule, used before the first type compilation (the
    # module device function's) of the run. The drive type is read first (no remote contact); only an allowed type is
    # asked for readiness and format. A SUBST letter / another letter of the same volume can NOT be seen here; the full
    # rules with the device run afterwards (phase 2 of main).
    try {
        if ($Path -cnotmatch '^[A-Za-z]:\\') { return $false }
        $d = [IO.DriveInfo]::new($Path.Substring(0, 3))
        if (@($Types) -cnotcontains [string]$d.DriveType) { return $false }
        if (-not $d.IsReady) { return $false }
        return (@($Formats) -ccontains [string]$d.DriveFormat)
    } catch { return $false }
}

function Resolve-L4TempDir([string[]]$Raw) {
    # U1R2-R01 (read-only, NO native call): $Raw = the TEMP and TMP values and GetTempPath. Each must be set, be on a ready
    # Fixed NTFS drive (type read first) and resolve through plain directories (no reparse point; 8.3 short names
    # allowed, Resolve-L4CanonicalDir) to ONE long directory. Returns it, or $null (missing, other drive kind,
    # unresolvable, or the values disagree).
    try {
        if (@($Raw).Count -ne 3) { return $null }
        $long = $null
        foreach ($r in @($Raw)) {
            if ([string]::IsNullOrEmpty($r)) { return $null }
            $v = ([string]$r).TrimEnd('\')
            if (-not (Test-L4DriveKind $v @('Fixed') @('NTFS'))) { return $null }
            $c = Resolve-L4CanonicalDir $v
            if ($null -eq $c) { return $null }
            if ($null -eq $long) { $long = $c } elseif (-not [string]::Equals($long, $c, [StringComparison]::OrdinalIgnoreCase)) { return $null }
        }
        return $long
    } catch { return $null }
}

function Test-L4ModuleDrive([string]$Path) {
    # U1R1-R01: the drive of the case folder / SRUM files folder, checked BEFORE their existence check, listing or
    # canonicalisation, with the Import module's own unchanged contract (its pure Test-SrumDriveFacts: Fixed / Removable,
    # ready, NTFS or ReFS, a volume device). The drive type is read first; only a Fixed / Removable drive is asked for
    # readiness / format, and only then for its device (Get-SrumDosDeviceTarget, QueryDosDevice only). Errors: $false.
    try {
        if ($Path -cnotmatch '^[A-Za-z]:\\') { return $false }
        $d = [IO.DriveInfo]::new($Path.Substring(0, 3)); $dt = [string]$d.DriveType
        if (@('Fixed', 'Removable') -cnotcontains $dt) { return $false }
        if (-not $d.IsReady) { return $false }
        $facts = [pscustomobject]@{ DriveType = $dt; IsReady = $true; DriveFormat = [string]$d.DriveFormat; DosDevice = (Get-SrumDosDeviceTarget $Path.Substring(0, 2)) }
        return [bool](Test-SrumDriveFacts $facts).Ok
    } catch { return $false }
}

function Get-L4VolumeDevice([string]$Path) {
    # U1-R02 / R03: the device behind the drive letter of $Path, asked only for a Fixed / Removable drive (no query of a
    # network, CD or unknown drive): the device text, 'NOT_LOCAL' for another drive type, or $null when unknown.
    try {
        $d = [IO.DriveInfo]::new($Path.Substring(0, 3))
        if (@('Fixed', 'Removable') -cnotcontains [string]$d.DriveType) { return 'NOT_LOCAL' }
        return (Get-SrumDosDeviceTarget $Path.Substring(0, 2))
    } catch { return $null }
}

function Read-L4SmallFile([string]$Path, [int]$Max) {
    # Read-only (FileShare.Read) bytes of a regular, non-reparse file of at most $Max bytes, or $null.
    $a = Get-L4Attr $Path
    if (($null -eq $a) -or (($a -band 0x10) -ne 0) -or (($a -band 0x400) -ne 0)) { return $null }
    try {
        $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            if ($fs.Length -gt $Max) { return $null }
            $buf = New-Object byte[] ([int]$fs.Length); $off = 0
            while ($off -lt $buf.Length) { $n = $fs.Read($buf, $off, $buf.Length - $off); if ($n -le 0) { return $null }; $off += $n }
            return , $buf
        } finally { $fs.Dispose() }
    } catch { return $null }
}

function Write-L4NewFile([string]$Parent, [string]$FinalPath, [string]$PartialPath, [byte[]]$Bytes, [int]$Max) {
    # B4 contract sec. 9.1 / 9.8: CreateNew ".partial-" (never an overwrite), FileShare.None, flush to disk, close,
    # re-read SHA-256, File.Move (fails if the final name exists), re-read the final file; parent plain before and after;
    # final and .partial- names must be ABSENT before (and .partial- ABSENT after the move).
    # Returns CREATED | NOT_CREATED | PARTIAL_LEFT | UNVERIFIED. Never deletes anything (a leftover is reported).
    $want = Get-L4Sha256Hex $Bytes
    if (-not (Test-L4PlainDirectoryChain $Parent)) { return 'NOT_CREATED' }
    if (((Get-L4PathState $FinalPath) -cne 'ABSENT') -or ((Get-L4PathState $PartialPath) -cne 'ABSENT')) { return 'NOT_CREATED' }
    try { $fs = [IO.FileStream]::new($PartialPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None) } catch { return 'NOT_CREATED' }
    try {
        try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
        $pb = Read-L4SmallFile $PartialPath $Max
        if (($null -eq $pb) -or ((Get-L4Sha256Hex $pb) -cne $want) -or (-not (Test-L4PlainDirectoryChain $Parent))) { return 'PARTIAL_LEFT' }
        try { [IO.File]::Move($PartialPath, $FinalPath) } catch { return 'PARTIAL_LEFT' }
    } catch { return 'PARTIAL_LEFT' }
    $fb = Read-L4SmallFile $FinalPath $Max
    if (($null -eq $fb) -or ((Get-L4Sha256Hex $fb) -cne $want) -or ((Get-L4PathState $PartialPath) -cne 'ABSENT') -or (-not (Test-L4PlainDirectoryChain $Parent))) { return 'UNVERIFIED' }
    return 'CREATED'
}

function Write-L4ExternalRecord([string]$Parent, [string]$FinalPath, [string]$PartialPath, [byte[]]$Bytes) {
    # The external verification record (sec. 9.1): the same new-file rules, 64 KiB re-read limit.
    return (Write-L4NewFile $Parent $FinalPath $PartialPath $Bytes 65536)
}

# ================================================================ L-07: L4 completion record (nikke_srum_l4_completion_v1)
# Contract: docs/plan/SRUM_A_L07_Completion_Contract_v1.md. The record is the L4 DECISION REPORT of one run, written last (step
# 10b) into the Parser-created analysis folder, only when the Parser exit was confirmed, the output volume is unchanged and the
# folder is a plain existing directory. It is NOT a proof of write success, authenticity or normal completion. No path, name,
# SID, free text or communication content goes into it. The Import exit code is never changed by it.
function ConvertTo-L4WorkArea($Cleanup) {
    # PURE: the Parser's Cleanup value as a fixed work-area state (RESIDUE text dropped; NOT_NEEDED is not a left work area).
    if (-not ($Cleanup -is [string])) { return 'not_reported' }
    if ($Cleanup -ceq 'CLEANED') { return 'cleaned' }
    if ($Cleanup -ceq 'NOT_NEEDED') { return 'not_needed' }
    if ($Cleanup -ceq 'PENDING') { return 'pending' }
    if ($Cleanup -cmatch '^RESIDUE:') { return 'residue' }
    return 'not_reported'
}
function ConvertFrom-L4StrictJson([string]$Text) {
    # PURE (L07-R03, after SRE's strict reader): objects -> OrderedDictionary (key order kept) that refuses a duplicate key
    # compared ignoring case AFTER escape decoding; arrays -> List; integers -> [long]; other numbers -> [double]; caps on depth
    # (8) and nodes (512). Returns @{ Ok; Value }. Never throws, never passes the input text on.
    $st = @{ s = $Text; i = 0; n = 0 }
    try {
        Skip-L4JsonWs $st; $v = Read-L4JsonValue $st 0; Skip-L4JsonWs $st
        if ($st.i -ne $st.s.Length) { return @{ Ok = $false; Value = $null } }
        return @{ Ok = $true; Value = $v }
    } catch { return @{ Ok = $false; Value = $null } }
}
function Skip-L4JsonWs($st) {
    $s = $st.s; $i = $st.i
    while ($i -lt $s.Length) { $c = [int]$s[$i]; if (($c -eq 32) -or ($c -eq 9) -or ($c -eq 13) -or ($c -eq 10)) { $i++ } else { break } }
    $st.i = $i
}
function Read-L4JsonValue($st, [int]$Depth) {
    if ($Depth -gt 8) { throw 'L4_JSON' }
    $st.n = $st.n + 1; if ($st.n -gt 512) { throw 'L4_JSON' }
    $s = $st.s
    if ($st.i -ge $s.Length) { throw 'L4_JSON' }
    $c = $s[$st.i]
    if ($c -ceq '{') {
        $st.i++; $d = New-Object System.Collections.Specialized.OrderedDictionary ([StringComparer]::OrdinalIgnoreCase)
        Skip-L4JsonWs $st
        if (($st.i -lt $s.Length) -and ($s[$st.i] -ceq '}')) { $st.i++; return , $d }
        while ($true) {
            Skip-L4JsonWs $st
            if (($st.i -ge $s.Length) -or ($s[$st.i] -cne '"')) { throw 'L4_JSON' }
            $k = Read-L4JsonString $st
            if ($d.Contains($k)) { throw 'L4_JSON' }                                           # duplicate key (exact, case, escape)
            Skip-L4JsonWs $st
            if (($st.i -ge $s.Length) -or ($s[$st.i] -cne ':')) { throw 'L4_JSON' }
            $st.i++; Skip-L4JsonWs $st
            $d.Add($k, (Read-L4JsonValue $st ($Depth + 1)))
            Skip-L4JsonWs $st
            if ($st.i -ge $s.Length) { throw 'L4_JSON' }
            if ($s[$st.i] -ceq ',') { $st.i++; continue }
            if ($s[$st.i] -ceq '}') { $st.i++; return , $d }
            throw 'L4_JSON'
        }
    }
    if ($c -ceq '[') {
        $st.i++; $l = New-Object System.Collections.Generic.List[object]
        Skip-L4JsonWs $st
        if (($st.i -lt $s.Length) -and ($s[$st.i] -ceq ']')) { $st.i++; return , $l }
        while ($true) {
            Skip-L4JsonWs $st
            $l.Add((Read-L4JsonValue $st ($Depth + 1)))
            Skip-L4JsonWs $st
            if ($st.i -ge $s.Length) { throw 'L4_JSON' }
            if ($s[$st.i] -ceq ',') { $st.i++; continue }
            if ($s[$st.i] -ceq ']') { $st.i++; return , $l }
            throw 'L4_JSON'
        }
    }
    if ($c -ceq '"') { return (Read-L4JsonString $st) }
    if ([string]::CompareOrdinal($s, $st.i, 'true', 0, 4) -eq 0) { $st.i += 4; return $true }
    if ([string]::CompareOrdinal($s, $st.i, 'false', 0, 5) -eq 0) { $st.i += 5; return $false }
    if ([string]::CompareOrdinal($s, $st.i, 'null', 0, 4) -eq 0) { $st.i += 4; return $null }
    $m = [regex]::new('\G-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?').Match($s, $st.i)
    if ((-not $m.Success) -or ($m.Length -eq 0)) { throw 'L4_JSON' }
    $st.i += $m.Length
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($m.Groups[2].Success -or $m.Groups[3].Success) { $dv = [double]0; if (-not [double]::TryParse($m.Value, [Globalization.NumberStyles]::Float, $inv, [ref]$dv)) { throw 'L4_JSON' }; return $dv }
    $lv = [long]0; if (-not [long]::TryParse($m.Value, [Globalization.NumberStyles]::AllowLeadingSign, $inv, [ref]$lv)) { throw 'L4_JSON' }
    return $lv
}
function Read-L4JsonString($st) {
    $s = $st.s; $i = $st.i + 1; $sb = New-Object System.Text.StringBuilder
    while ($true) {
        if ($i -ge $s.Length) { throw 'L4_JSON' }
        $ch = $s[$i]
        if ($ch -ceq '"') { $st.i = $i + 1; return $sb.ToString() }
        if ([int]$ch -lt 32) { throw 'L4_JSON' }
        if ($ch -cne '\') { [void]$sb.Append($ch); $i++; continue }
        if (($i + 1) -ge $s.Length) { throw 'L4_JSON' }
        $e = [string]$s[$i + 1]
        if ($e -ceq '"') { [void]$sb.Append('"') } elseif ($e -ceq '\') { [void]$sb.Append('\') } elseif ($e -ceq '/') { [void]$sb.Append('/') }
        elseif ($e -ceq 'b') { [void]$sb.Append([char]8) } elseif ($e -ceq 'f') { [void]$sb.Append([char]12) } elseif ($e -ceq 'n') { [void]$sb.Append([char]10) }
        elseif ($e -ceq 'r') { [void]$sb.Append([char]13) } elseif ($e -ceq 't') { [void]$sb.Append([char]9) }
        elseif ($e -ceq 'u') {
            if (($i + 6) -gt $s.Length) { throw 'L4_JSON' }
            $hx = $s.Substring($i + 2, 4); if ($hx -cnotmatch '^[0-9A-Fa-f]{4}\z') { throw 'L4_JSON' }
            [void]$sb.Append([char][Convert]::ToInt32($hx, 16)); $i += 6; continue
        } else { throw 'L4_JSON' }
        $i += 2
    }
}
function Get-L4JsonKeys($Obj) {
    # PURE: the keys of a strict-JSON object in their original order and spelling ($null if not an object).
    if (-not ($Obj -is [System.Collections.Specialized.OrderedDictionary])) { return $null }
    return @(foreach ($k in $Obj.Keys) { [string]$k })
}
function Test-L4JsonShape($Obj, [string[]]$Keys) {
    # PURE: an object with EXACTLY these keys in this order (exact spelling).
    $have = Get-L4JsonKeys $Obj
    if ($null -eq $have) { return $false }
    return ((@($have) -join '|') -ceq ($Keys -join '|'))
}
function Test-L4DecodeUtf8([byte[]]$Bytes) {
    # PURE: strict UTF-8 (invalid bytes throw), no BOM. Returns the text or $null.
    if (($null -eq $Bytes) -or ($Bytes.Length -lt 2)) { return $null }
    if (($Bytes.Length -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)) { return $null }
    try { return (New-Object Text.UTF8Encoding($false, $true)).GetString($Bytes) } catch { return $null }
}
function Get-L4Cr1Facts([byte[]]$Bytes, [string]$ReadState) {
    # PURE: light check of srum_analysis_record.json (the full check is SRE's, CR-1 contract sec. 10). ReadState from
    # Read-L4SafeSmallFile: READ | ABSENT | UNKNOWN | UNSAFE | UNREADABLE. Returns @{ State; RunId; RecordSha256; IndexSha256;
    # IndexKnown } with State present | absent | unreadable | invalid_form.
    $res = [pscustomobject]@{ State = 'unreadable'; RunId = $null; RecordSha256 = $null; IndexSha256 = $null; IndexKnown = $false }
    if ($ReadState -ceq 'ABSENT') { $res.State = 'absent'; return $res }
    if (($ReadState -cne 'READ') -or ($null -eq $Bytes)) { return $res }
    $res.RecordSha256 = Get-L4Sha256Hex $Bytes; $res.State = 'invalid_form'
    $t = Test-L4DecodeUtf8 $Bytes; if ($null -eq $t) { return $res }
    $j = ConvertFrom-L4StrictJson $t; if (-not $j.Ok) { return $res }
    $o = $j.Value; $keys = Get-L4JsonKeys $o; if ($null -eq $keys) { return $res }
    if (($keys -cnotcontains 'record_version') -or ($keys -cnotcontains 'run_id') -or ($keys -cnotcontains 'preserved_set_binding')) { return $res }
    # RECOVERY-002: this L4 pins the Parser that writes record v2 (root key 'recovery'); a v1 record is not from that Parser.
    if ((-not ($o['record_version'] -is [string])) -or ($o['record_version'] -cne 'nikke_srum_analysis_record_v2') -or ($keys -cnotcontains 'recovery')) { return $res }
    $rid = $o['run_id']; if ((-not ($rid -is [string])) -or ($rid -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')) { return $res }
    $pb = $o['preserved_set_binding']; $pk = Get-L4JsonKeys $pb; if (($null -eq $pk) -or ($pk -cnotcontains 'index_sha256')) { return $res }
    $ix = $pb['index_sha256']; if (($null -ne $ix) -and ((-not ($ix -is [string])) -or ($ix -cnotmatch '^[0-9a-f]{64}\z'))) { return $res }
    $res.State = 'present'; $res.RunId = $rid; $res.IndexSha256 = $ix; $res.IndexKnown = $true
    return $res
}
function Test-L4CompletionRecord([byte[]]$Bytes) {
    # PURE (reference reader, L07-R03): the whole contract of srum_l4_completion.json: size 1..8192, no BOM, strict UTF-8, strict
    # JSON (duplicate keys refused), exact keys / order / types / enums at every level, R1-R9. Returns @{ Ok; Code } with a FIXED
    # code only (never the input or an exception text).
    $no = { param($c) [pscustomobject]@{ Ok = $false; Code = $c } }
    if (($null -eq $Bytes) -or ($Bytes.Length -lt 2) -or ($Bytes.Length -gt 8192)) { return (& $no 'L07_SIZE') }
    if (($Bytes.Length -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)) { return (& $no 'L07_BOM') }
    $t = Test-L4DecodeUtf8 $Bytes; if ($null -eq $t) { return (& $no 'L07_UTF8') }
    $j = ConvertFrom-L4StrictJson $t; if (-not $j.Ok) { return (& $no 'L07_JSON') }
    $o = $j.Value
    if (-not (Test-L4JsonShape $o @('record_version', 'import', 'parser', 'result_text', 'cr1', 'planned_exit_code', 'note'))) { return (& $no 'L07_SHAPE') }
    $im = $o['import']; $pa = $o['parser']; $rt = $o['result_text']; $c1 = $o['cr1']
    if (-not ((Test-L4JsonShape $im @('status', 'detail', 'exit_code', 'external_record', 'index_sha256')) -and (Test-L4JsonShape $pa @('status', 'detail', 'exit_confirmed', 'output_volume_unchanged', 'parse_status', 'preserved_set_complete', 'work_area')) -and
            (Test-L4JsonShape $rt @('state')) -and (Test-L4JsonShape $c1 @('state', 'run_id', 'record_sha256', 'index_binding')))) { return (& $no 'L07_SHAPE') }
    $code = '^[A-Z][A-Z0-9_]{1,63}\z'; $hex = '^[0-9a-f]{64}\z'
    $isStr = { param($v, [string[]]$Set) ($v -is [string]) -and ($Set -ccontains $v) }
    $isInt = { param($v, [long[]]$Set) ($v -is [long]) -and ($Set -contains $v) }
    if ($o['record_version'] -cne 'nikke_srum_l4_completion_v1' -or -not ($o['record_version'] -is [string])) { return (& $no 'L07_ENUM') }
    if (-not (& $isStr $im['status'] @('completed', 'completed_incomplete'))) { return (& $no 'L07_ENUM') }
    if ((-not ($im['detail'] -is [string])) -or ($im['detail'] -cnotmatch $code)) { return (& $no 'L07_TYPE') }
    if (-not (& $isInt $im['exit_code'] @(0, 13, 14))) { return (& $no 'L07_TYPE') }
    if (-not (& $isStr $im['external_record'] @('created', 'not_created', 'index_hash_mismatch', 'partial_left', 'unverified', 'not_attempted'))) { return (& $no 'L07_ENUM') }
    if (($null -ne $im['index_sha256']) -and ((-not ($im['index_sha256'] -is [string])) -or ($im['index_sha256'] -cnotmatch $hex))) { return (& $no 'L07_TYPE') }
    $done = @('parser_completed', 'parser_completed_work_area_left')
    if (-not (& $isStr $pa['status'] @('parser_completed', 'parser_completed_work_area_left', 'parser_failed_output_left', 'parser_result_untrusted'))) { return (& $no 'L07_ENUM') }
    if ((-not ($pa['detail'] -is [string])) -or ($pa['detail'] -cnotmatch $code)) { return (& $no 'L07_TYPE') }
    if (($pa['exit_confirmed'] -ne $true) -or (-not ($pa['exit_confirmed'] -is [bool])) -or ($pa['output_volume_unchanged'] -ne $true) -or (-not ($pa['output_volume_unchanged'] -is [bool]))) { return (& $no 'L07_TYPE') }
    if (($null -ne $pa['parse_status']) -and -not (& $isStr $pa['parse_status'] @('parsed', 'partially_parsed', 'unsupported_format', 'unsupported_environment', 'parse_failed'))) { return (& $no 'L07_ENUM') }
    if (($null -ne $pa['preserved_set_complete']) -and -not ($pa['preserved_set_complete'] -is [bool])) { return (& $no 'L07_TYPE') }
    if (-not (& $isStr $pa['work_area'] @('cleaned', 'not_needed', 'pending', 'residue', 'not_reported'))) { return (& $no 'L07_ENUM') }
    if (-not (& $isStr $rt['state'] @('created', 'not_created', 'partial_left', 'unverified', 'wording_refused', 'not_attempted'))) { return (& $no 'L07_ENUM') }
    if (-not (& $isStr $c1['state'] @('present', 'absent', 'unreadable', 'invalid_form'))) { return (& $no 'L07_ENUM') }
    if (($null -ne $c1['run_id']) -and ((-not ($c1['run_id'] -is [string])) -or ($c1['run_id'] -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z'))) { return (& $no 'L07_TYPE') }
    if (($null -ne $c1['record_sha256']) -and ((-not ($c1['record_sha256'] -is [string])) -or ($c1['record_sha256'] -cnotmatch $hex))) { return (& $no 'L07_TYPE') }
    if (-not (& $isStr $c1['index_binding'] @('match', 'mismatch', 'not_comparable'))) { return (& $no 'L07_ENUM') }
    if (-not (& $isInt $o['planned_exit_code'] @(0, 13, 14))) { return (& $no 'L07_TYPE') }
    if ((-not ($o['note'] -is [string])) -or ($o['note'] -cne (Get-L4CompletionNote))) { return (& $no 'L07_ENUM') }
    # R1-R9
    if ($o['planned_exit_code'] -ne $im['exit_code']) { return (& $no 'L07_R1') }
    $x = $im['exit_code']; $er = $im['external_record']; $is = $im['status']
    $r2 = (($x -eq 0) -and ($is -ceq 'completed') -and ($er -ceq 'created')) -or (($x -eq 14) -and ($is -ceq 'completed') -and (@('not_created', 'index_hash_mismatch', 'partial_left', 'unverified') -ccontains $er)) -or (($x -eq 13) -and ($is -ceq 'completed_incomplete') -and ($er -ceq 'not_attempted'))
    if (-not $r2) { return (& $no 'L07_R2') }
    if (($is -ceq 'completed') -and ($null -eq $im['index_sha256'])) { return (& $no 'L07_R3') }
    $isDone = $done -ccontains $pa['status']
    if ($isDone -and (($null -eq $pa['parse_status']) -or -not ($pa['preserved_set_complete'] -is [bool]))) { return (& $no 'L07_R4') }
    if (($pa['status'] -ceq 'parser_completed') -and ($pa['work_area'] -cne 'cleaned')) { return (& $no 'L07_R5') }
    if (($pa['status'] -ceq 'parser_completed_work_area_left') -and ($pa['work_area'] -ceq 'cleaned')) { return (& $no 'L07_R5') }
    if ($isDone -ne ($rt['state'] -cne 'not_attempted')) { return (& $no 'L07_R6') }
    $cs = $c1['state']
    $r7 = (($cs -ceq 'present') -and ($null -ne $c1['run_id']) -and ($null -ne $c1['record_sha256'])) -or (($cs -ceq 'invalid_form') -and ($null -eq $c1['run_id']) -and ($null -ne $c1['record_sha256'])) -or ((@('absent', 'unreadable') -ccontains $cs) -and ($null -eq $c1['run_id']) -and ($null -eq $c1['record_sha256']))
    if (-not $r7) { return (& $no 'L07_R7') }
    $ib = $c1['index_binding']
    if ((($cs -cne 'present') -or ($null -eq $im['index_sha256'])) -and ($ib -cne 'not_comparable')) { return (& $no 'L07_R8') }
    return [pscustomobject]@{ Ok = $true; Code = 'OK' }
}
function Get-L4CompletionNote {
    return 'private L4 completion record (nikke_srum_l4_completion_v1): the L4 decision report of one SRUM A run, written last; not a proof of write success, authenticity or normal completion; use only with the observed L4 exit code equal to planned_exit_code and the CR-1 record it names; no paths or names; rewritable by anyone with the same rights'
}
function Get-L4CompletionEligibility($ParserDecision, $ParserFacts, [string]$AnalysisState, [bool]$ChainOk, [bool]$VolumeOk, [string]$ResultTextState) {
    # PURE (contract sec. 3, P1-P5): Ok only for a writable Parser decision with a confirmed exit and fully read output, an
    # unchanged output volume, an EXISTING plain analysis folder and no volume change seen by the result-text step. Fixed codes.
    $no = { param($c) [pscustomobject]@{ Ok = $false; Code = $c } }
    $s = [string]$ParserDecision.Status
    if (@('parser_completed', 'parser_completed_work_area_left', 'parser_failed_output_left', 'parser_result_untrusted') -cnotcontains $s) { return (& $no 'NOT_WRITTEN_STATUS') }
    if (($null -eq $ParserFacts) -or ($ParserFacts.Exited -ne $true) -or ($ParserFacts.StdoutRead -ne $true) -or ($ParserFacts.StderrRead -ne $true)) { return (& $no 'NOT_WRITTEN_EXIT') }
    if (-not $VolumeOk) { return (& $no 'NOT_WRITTEN_VOLUME') }
    if (@('volume_changed', 'volume_changed_after_write') -ccontains $ResultTextState) { return (& $no 'NOT_WRITTEN_VOLUME') }
    if (($AnalysisState -cne 'EXISTS') -or (-not $ChainOk)) { return (& $no 'NOT_WRITTEN_OUTPUT') }
    return [pscustomobject]@{ Ok = $true; Code = 'OK' }
}
function New-L4CompletionBytes($ImportDecision, [int]$ImportExit, [string]$ExternalRecord, $ImportIndexSha256, $ParserDecision, $ParserResult, [string]$ResultTextState, $Cr1) {
    # PURE: the record bytes (UTF-8, no BOM, compressed JSON, fixed key order) or $null when the facts do not form a valid record
    # (checked with the reference reader Test-L4CompletionRecord: R1-R9). Non-code details are replaced by a fixed code.
    $codeRx = '^[A-Z][A-Z0-9_]{1,63}\z'
    $idet = [string]$ImportDecision.Detail; if ($idet -cnotmatch $codeRx) { $idet = 'L4_DETAIL_NOT_CODE' }
    $pdet = [string]$ParserDecision.Detail; if ($pdet -cnotmatch $codeRx) { $pdet = 'L4_DETAIL_NOT_CODE' }
    $ps = $null; $psc = $null; $cl = $null
    if ($null -ne $ParserResult) { $ps = $ParserResult.ParseStatus; $psc = $ParserResult.PreservedSetComplete; $cl = $ParserResult.Cleanup }
    $ix = $null; if (($ImportIndexSha256 -is [string]) -and ($ImportIndexSha256 -cmatch '^[0-9a-f]{64}\z')) { $ix = $ImportIndexSha256 }
    $bind = 'not_comparable'
    if (($Cr1.State -ceq 'present') -and ($null -ne $ix) -and ($Cr1.IndexKnown -eq $true) -and ($null -ne $Cr1.IndexSha256)) { if ($Cr1.IndexSha256 -ceq $ix) { $bind = 'match' } else { $bind = 'mismatch' } }
    $o = [ordered]@{
        record_version = 'nikke_srum_l4_completion_v1'
        import = [ordered]@{ status = [string]$ImportDecision.Status; detail = $idet; exit_code = $ImportExit; external_record = $ExternalRecord.ToLowerInvariant(); index_sha256 = $ix }
        parser = [ordered]@{ status = [string]$ParserDecision.Status; detail = $pdet; exit_confirmed = $true; output_volume_unchanged = $true; parse_status = $ps; preserved_set_complete = $psc; work_area = (ConvertTo-L4WorkArea $cl) }
        result_text = [ordered]@{ state = $ResultTextState }
        cr1 = [ordered]@{ state = [string]$Cr1.State; run_id = $Cr1.RunId; record_sha256 = $Cr1.RecordSha256; index_binding = $bind }
        planned_exit_code = $ImportExit
        note = (Get-L4CompletionNote)
    }
    try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((ConvertTo-Json -InputObject $o -Depth 4 -Compress)) } catch { return $null }
    if (-not (Test-L4CompletionRecord $bytes).Ok) { return $null }
    return , $bytes
}
function Test-L4SafeFileAttr($Attr) {
    # PURE (L07-R02): a regular file with only harmless bits (read-only, hidden, system, archive, normal, compressed, not indexed).
    # Directory, reparse point, device, offline, recall-on-open / on-data-access, pinned / unpinned, unknown -> $false.
    if (-not ($Attr -is [int])) { return $false }
    return (($Attr -band (-bnot (0x1 -bor 0x2 -bor 0x4 -bor 0x20 -bor 0x80 -bor 0x800 -bor 0x2000))) -eq 0)
}
function Test-L4OutputVolumeSame([string]$Letter, $Device0, [string]$Path) {
    # The output drive letter still leads to the same valid volume device (existing U1-R02 rule, existing device query only).
    return (-not (Test-L4VolumeAlias $Letter $Device0 $Letter (Get-L4VolumeDevice $Path)))
}
function Test-L4SafeDirChain([string]$Dir) {
    # L07-F02 (new L-07 path only): every segment from the drive root to $Dir is a directory WITHOUT reparse point, offline,
    # recall-on-open / on-data-access, pinned / unpinned or device bits; an unreadable segment fails. Point in time only.
    if ($Dir -cnotmatch '^[A-Za-z]:\\') { return $false }
    $cur = $Dir.Substring(0, 3)
    foreach ($seg in $Dir.Substring(3).TrimEnd('\').Split('\')) {
        if ($seg.Length -eq 0) { return $false }
        $cur = [IO.Path]::Combine($cur, $seg)
        $a = Get-L4Attr $cur
        if (($null -eq $a) -or (($a -band 0x10) -eq 0) -or (($a -band (0x40 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x80000 -bor 0x100000 -bor 0x400000)) -ne 0)) { return $false }
    }
    return $true
}
function Read-L4SafeSmallFile([string]$Path, [int]$Max, [string]$Letter, $Device0) {
    # L07-R02: volume FIRST, then presence, the parent chain and the file's own attributes; only then read (Read-L4SmallFile).
    # Returns @{ State = READ | ABSENT | UNKNOWN | UNSAFE | UNREADABLE | VOLUME; Bytes }.
    $mk = { param($s, $b) [pscustomobject]@{ State = $s; Bytes = $b } }
    if (-not (Test-L4OutputVolumeSame $Letter $Device0 $Path)) { return (& $mk 'VOLUME' $null) }
    if (-not (Test-L4SafeDirChain ([IO.Path]::GetDirectoryName($Path)))) { return (& $mk 'UNSAFE' $null) }   # L07-G: parent chain BEFORE presence
    $st = Get-L4PathState $Path
    if ($st -ceq 'ABSENT') { return (& $mk 'ABSENT' $null) }
    if ($st -cne 'EXISTS') { return (& $mk 'UNKNOWN' $null) }
    if (-not (Test-L4SafeFileAttr (Get-L4Attr $Path))) { return (& $mk 'UNSAFE' $null) }
    $b = Read-L4SmallFile $Path $Max
    if ($null -eq $b) {
        # L07-G: a failed read is re-checked: unsafe / undecidable (volume, chain, attributes, presence) is NOT a normal read failure
        if (-not (Test-L4OutputVolumeSame $Letter $Device0 $Path)) { return (& $mk 'VOLUME' $null) }
        if ((-not (Test-L4SafeDirChain ([IO.Path]::GetDirectoryName($Path)))) -or ((Get-L4PathState $Path) -cne 'EXISTS') -or (-not (Test-L4SafeFileAttr (Get-L4Attr $Path)))) { return (& $mk 'UNSAFE' $null) }
        return (& $mk 'UNREADABLE' $null)
    }
    # L07-F01: after the read, the volume, the chain and the attributes again; otherwise the bytes are NOT used
    if (-not (Test-L4OutputVolumeSame $Letter $Device0 $Path)) { return (& $mk 'VOLUME' $null) }
    if ((-not (Test-L4SafeDirChain ([IO.Path]::GetDirectoryName($Path)))) -or (-not (Test-L4SafeFileAttr (Get-L4Attr $Path)))) { return (& $mk 'UNSAFE' $null) }
    return (& $mk 'READ' $b)
}
function Write-L4CompletionRecord([string]$Analysis, [byte[]]$Bytes, [string]$Letter, $Device0) {
    # L07-R02: new path only (Write-L4NewFile unchanged). Volume and chain BEFORE each step; CreateNew ".partial-", FileShare.None,
    # Flush($true); volume + attributes BEFORE the partial is re-read; volume again right BEFORE the rename; File.Move (fails if
    # the final name exists); volume + attributes BEFORE the final file is re-read. Returns CREATED | NOT_CREATED | PARTIAL_LEFT |
    # VOLUME_CHANGED_BEFORE_MOVE | UNVERIFIED. Never deletes or overwrites; a leftover file stays. UNVERIFIED cannot be told to a
    # reader (the record stays an L4 decision report, never a confirmed write).
    $final = [IO.Path]::Combine($Analysis, 'srum_l4_completion.json'); $partial = [IO.Path]::Combine($Analysis, '.partial-srum_l4_completion.json')
    if (($null -eq $Bytes) -or ($Bytes.Length -lt 2) -or ($Bytes.Length -gt 8192)) { return 'NOT_CREATED' }
    $want = Get-L4Sha256Hex $Bytes
    if (-not (Test-L4OutputVolumeSame $Letter $Device0 $Analysis)) { return 'NOT_CREATED' }
    if (-not (Test-L4SafeDirChain $Analysis)) { return 'NOT_CREATED' }
    if (((Get-L4PathState $final) -cne 'ABSENT') -or ((Get-L4PathState $partial) -cne 'ABSENT')) { return 'NOT_CREATED' }
    try { $fs = [IO.FileStream]::new($partial, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None) } catch { return 'NOT_CREATED' }
    try { try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() } } catch { return 'PARTIAL_LEFT' }
    if (-not (Test-L4OutputVolumeSame $Letter $Device0 $Analysis)) { return 'VOLUME_CHANGED_BEFORE_MOVE' }
    if ((-not (Test-L4SafeDirChain $Analysis)) -or (-not (Test-L4SafeFileAttr (Get-L4Attr $partial)))) { return 'PARTIAL_LEFT' }
    $pb = Read-L4SmallFile $partial 8192
    if (($null -eq $pb) -or ((Get-L4Sha256Hex $pb) -cne $want)) { return 'PARTIAL_LEFT' }
    if (-not (Test-L4OutputVolumeSame $Letter $Device0 $Analysis)) { return 'VOLUME_CHANGED_BEFORE_MOVE' }
    if ((-not (Test-L4SafeDirChain $Analysis)) -or ((Get-L4PathState $final) -cne 'ABSENT')) { return 'PARTIAL_LEFT' }
    try { [IO.File]::Move($partial, $final) } catch { return 'PARTIAL_LEFT' }
    if (-not (Test-L4OutputVolumeSame $Letter $Device0 $Analysis)) { return 'UNVERIFIED' }
    if ((-not (Test-L4SafeDirChain $Analysis)) -or (-not (Test-L4SafeFileAttr (Get-L4Attr $final)))) { return 'UNVERIFIED' }
    $fb = Read-L4SmallFile $final 8192
    if (($null -eq $fb) -or ((Get-L4Sha256Hex $fb) -cne $want)) { return 'UNVERIFIED' }
    # L07-F01: after the final read, the volume, the chain and the final file's attributes again; L07-G: only then the partial check
    if (-not (Test-L4OutputVolumeSame $Letter $Device0 $Analysis)) { return 'UNVERIFIED' }
    if ((-not (Test-L4SafeDirChain $Analysis)) -or (-not (Test-L4SafeFileAttr (Get-L4Attr $final)))) { return 'UNVERIFIED' }
    if ((Get-L4PathState $partial) -cne 'ABSENT') { return 'UNVERIFIED' }
    return 'CREATED'
}

function Read-L4ParserOutputs([string]$Analysis) {
    # Read-only, after a completed Parser run: srum_summary_shared.json (allowlisted counts / booleans) and the Reasons of
    # srum_preserved_set.json. The folder chain is checked first; anything unreadable gives $null (shown as "不明").
    $res = [pscustomobject]@{ Summary = $null; Reasons = @(); Coverage = $null; Recovery = $null }
    if (-not (Test-L4PlainDirectoryChain $Analysis)) { return $res }
    # RECOVERY-002: recovery.status / preserved_source_recheck of srum_analysis_record.json (for the result text only; closed
    # values are checked by New-L4ResultFacts; the full check of the record stays with SRE). Unreadable -> $null ("不明").
    $rb = Read-L4SmallFile ([IO.Path]::Combine($Analysis, 'srum_analysis_record.json')) 65536
    if ($null -ne $rb) {
        try {
            $rj = ConvertFrom-Json -InputObject ((New-Object Text.UTF8Encoding($false, $true)).GetString($rb))
            $rp = $rj.PSObject.Properties['recovery']
            if (($null -ne $rp) -and ($null -ne $rp.Value)) {
                $st = $rp.Value.PSObject.Properties['status']; $ck = $rp.Value.PSObject.Properties['preserved_source_recheck']
                # R1: the re-check value alone is enough (a recorded mismatch must not be lost because the status key is missing)
                if ($null -ne $ck) { $sv = $null; if ($null -ne $st) { $sv = $st.Value }; $res.Recovery = [pscustomobject]@{ Status = $sv; SourceRecheck = $ck.Value } }
            }
        } catch { $res.Recovery = $null }
    }
    # U1 (SRUM-COV-01): focus-window time coverage from srum_diagnostics.json, validated key by key (unknown stays null).
    $db = Read-L4SmallFile ([IO.Path]::Combine($Analysis, 'srum_diagnostics.json')) 1048576
    if ($null -ne $db) {
        try {
            $dj = ConvertFrom-Json -InputObject ((New-Object Text.UTF8Encoding($false, $true)).GetString($db))
            $cp = $dj.PSObject.Properties['focus_coverage_detail']
            if ($null -ne $cp) { $res.Coverage = ConvertFrom-L4CoverageDetail $cp.Value }
        } catch { $res.Coverage = $null }
    }
    $sb = Read-L4SmallFile ([IO.Path]::Combine($Analysis, 'srum_summary_shared.json')) 1048576
    if ($null -ne $sb) { try { $res.Summary = ConvertFrom-Json -InputObject ((New-Object Text.UTF8Encoding($false, $true)).GetString($sb)) } catch { $res.Summary = $null } }
    $pb = Read-L4SmallFile ([IO.Path]::Combine($Analysis, 'srum_preserved_set.json')) 1048576
    if ($null -ne $pb) {
        try {
            $o = ConvertFrom-Json -InputObject ((New-Object Text.UTF8Encoding($false, $true)).GetString($pb))
            $p = $o.PSObject.Properties['Reasons']
            if ($null -ne $p) { $res.Reasons = @(@($p.Value) | Where-Object { $_ -is [string] }) }
        } catch { $res.Reasons = @() }
    }
    return $res
}

function Resolve-L4CanonicalDir([string]$Path) {
    # Long-name, real-case form of an existing local directory path, or $null (each segment exactly one plain directory).
    if ($Path -cnotmatch '^[A-Za-z]:\\[^\\]') { return $null }
    $cur = $Path.Substring(0, 3).ToUpperInvariant()
    foreach ($seg in $Path.Substring(3).TrimEnd('\').Split('\')) {
        if ($seg.Length -eq 0 -or $seg -ceq '.' -or $seg -ceq '..' -or $seg.IndexOfAny([char[]]@('*', '?')) -ge 0) { return $null }
        $hits = @([IO.DirectoryInfo]::new($cur).GetFileSystemInfos($seg))
        if ($hits.Count -ne 1) { return $null }
        $a = [int]$hits[0].Attributes
        if ((($a -band 0x400) -ne 0) -or (($a -band 0x10) -eq 0)) { return $null }
        $cur = [IO.Path]::Combine($cur, [string]$hits[0].Name)
    }
    return $cur
}

# ================================================================ the one child process
function Invoke-L4Child([string]$Arguments, [string]$Kind) {
    # Starts ONE child, waits at most $childWaitMs (no kill, no retry), reads stdout / stderr to the end (10 s each).
    # stdout is parsed into the fixed result fields only ($Kind Import: six keys; Parser: four keys); from stderr only
    # its length and the fixed run-text stop code are taken. Each stage (Import, Parser) calls this exactly once.
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = [Environment]::SystemDirectory
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    try {
        $outTask = $p.StandardOutput.ReadToEndAsync(); $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($childWaitMs)) { return [pscustomobject]@{ Exited = $false } }   # no kill
        if (-not $p.HasExited) { return [pscustomobject]@{ Exited = $false } }
        $code = [int]$p.ExitCode
        $outOk = $false; $outText = $null; $errOk = $false; $errLen = $null; $stop = $null
        try { if ($outTask.Wait(10000) -and ([string]$outTask.Status -ceq 'RanToCompletion')) { $outText = $outTask.Result; $outOk = $true } } catch { $outOk = $false }
        try {
            if ($errTask.Wait(10000) -and ([string]$errTask.Status -ceq 'RanToCompletion')) {
                $errOk = $true; $errLen = [int]$errTask.Result.Length
                $m = [regex]::Match($errTask.Result, 'NIKKE-SRUM-(?:IMPORT|BOOTSTRAP|PARSER): ([A-Z][A-Z0-9_]{1,63})\. (?:Nothing was run|Result withheld)\.')
                if ($m.Success) { $stop = $m.Groups[1].Value }
            }
        } catch { $errOk = $false }
        $result = $null
        if ($outOk -and -not [string]::IsNullOrWhiteSpace($outText)) {
            try {
                $j = ConvertFrom-Json -InputObject $outText
                if ($Kind -ceq 'Parser') { $result = ConvertFrom-L4ParserResult $j } else { $result = ConvertFrom-L4Result $j }
            } catch { $result = $null }
        }
        $outText = $null
        return [pscustomobject]@{ Exited = $true; ExitCode = $code; StdoutRead = $outOk; StderrRead = $errOk; StderrLength = $errLen; StopCode = $stop; Result = $result }
    } finally { $p.Dispose() }
}

# ================================================================ screen
function Say([string]$Text = '') { Write-Host $Text }
function Get-L4RelayExit([int]$Code, [int]$Reason) {
    # PURE (C3b-02): in the GUI relay the window closes by itself, so the launcher could not tell WHY this tool stopped. The exit code keeps its
    # whole meaning in the low byte (0 / 10..16, unchanged) and carries a fixed reason number (1..99) in the next byte: Code + 256 * Reason. Only
    # in the relay, only for a known base code and a number in range; otherwise the plain code. No text, path or file is handed over.
    if (($Reason -lt 1) -or ($Reason -gt 99) -or (@(0, 10, 11, 12, 13, 14, 15, 16) -notcontains $Code)) { return $Code }
    return ($Code + 256 * $Reason)
}
function Get-L4ParserStopReason($Decision) {
    # PURE: the reason number of a Parser stage that gave no normal result (import exit code unchanged); 0 = nothing to report.
    if ($null -eq $Decision) { return 0 }
    $s = [string]$Decision.Status; $d = [string]$Decision.Detail
    if (@('parser_completed', 'parser_completed_work_area_left', 'parser_not_run') -ccontains $s) { return 0 }
    if ($d -cmatch '(^|_)SRA_TEMP_') { return 20 }
    if ($s -ceq 'parser_refused') { return 21 }
    if (@('parser_failed', 'parser_failed_output_left') -ccontains $s) { return 22 }
    return 23
}
function Stop-L4([int]$Code, [string]$Message, [int]$Reason = 0) {
    Say ''
    Say $Message
    Say ('（終了コード ' + $Code + '）')
    if (-not $script:L4Relay) { try { [void](Read-Host '[Enter] キーを押すと閉じます') } catch {} }   # relay: the window closes by itself
    if ($script:L4Relay) { exit (Get-L4RelayExit $Code $Reason) }
    exit $Code
}
function Ask([string]$Prompt, [string]$Given) {
    if (-not [string]::IsNullOrWhiteSpace($Given)) { return $Given.Trim() }
    if ($script:L4Relay) { Stop-L4 11 'GUI からの入力が足りないため、停止しました（ここでは質問しません）。何も作成していません。' 10 }
    return ([string](Read-Host $Prompt)).Trim().Trim('"')
}

# ================================================================ main
try {
    # 1. environment (nothing is created before every check here has passed)
    if (-not (($PSVersionTable.PSVersion.Major -eq 5) -and ($PSVersionTable.PSVersion.Minor -eq 1)) -or ([string]$PSVersionTable.PSEdition -cne 'Desktop')) { Stop-L4 11 'Windows PowerShell 5.1 で起動してください。何も作成していません。' 9 }
    if (-not ([Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem)) { Stop-L4 11 '64 ビット版の Windows PowerShell で起動してください。何も作成していません。' 9 }
    if ([string]$ExecutionContext.SessionState.LanguageMode -cne 'FullLanguage') { Stop-L4 11 'この PC の制限（言語モード）のため実行できません。制限は回避しません。何も作成していません。' 9 }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ((New-Object Security.Principal.WindowsPrincipal $me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-L4 11 '管理者として実行されています。通常のユーザーとして起動し直してください。何も作成していません。' 9 }
    if (($null -eq $me.User) -or (@('S-1-5-18', 'S-1-5-19', 'S-1-5-20') -ccontains $me.User.Value)) { Stop-L4 11 '通常のユーザーのアカウントで起動してください。何も作成していません。' 9 }

    # 1b. PM-EI-GUI-UX-003 R-01: relay values only in the relay mode; in the relay mode every value must be there (no fallback to questions)
    if ($script:L4Relay) {
        if ([string]::IsNullOrEmpty($ConsentAnswer) -or [string]::IsNullOrEmpty($B0DoneAnswer) -or ($ConsentTextSha256 -cnotmatch '^[0-9a-f]{64}$')) { Stop-L4 11 'GUI での確認の回答が足りないため、停止しました。何も作成していません。' 10 }
        # review K P1-1: the relay is bound to a value created by the launcher for THIS start and given only through this process's environment
        $rn = [string][Environment]::GetEnvironmentVariable('NIKKE_L4_GUI_RELAY', 'Process'); [Environment]::SetEnvironmentVariable('NIKKE_L4_GUI_RELAY', $null, 'Process')
        if (($GuiRelayNonceSha256 -cnotmatch '^[0-9a-f]{64}$') -or ($rn -cnotmatch '^[0-9a-f]{64}$') -or ((Get-L4Sha256Hex ([Text.Encoding]::ASCII.GetBytes($rn))) -cne $GuiRelayNonceSha256)) { Stop-L4 11 'GUI の画面からの起動であることを確認できないため、停止しました。何も作成していません。' 10 }
        foreach ($n in @('CaseFolder', 'ImportFolder', 'AnalysisOutputFolder', 'FocusStartUtc', 'FocusEndUtc')) { if (-not $PSBoundParameters.ContainsKey($n) -or [string]::IsNullOrWhiteSpace([string]$PSBoundParameters[$n])) { Stop-L4 11 'GUI からの入力が足りないため、停止しました。何も作成していません。' 10 } }
    } elseif ($PSBoundParameters.ContainsKey('ConsentAnswer') -or $PSBoundParameters.ContainsKey('B0DoneAnswer') -or $PSBoundParameters.ContainsKey('ConsentTextSha256') -or $PSBoundParameters.ContainsKey('GuiRelayNonceSha256')) {
        Stop-L4 11 'GUI 連携のための値は、GUI 連携のときだけ使えます。何も作成していません。' 10
    }

    # 2. purpose and consent (default: do nothing). The texts are kept in arrays so that the GUI relay can be bound to them (SHA-256).
    $l4Consent = @(
    '=== NIKKE SRUM 取り込み・解析ツール（L4） ==='
    'このツールは、保全済みの SRUM ファイルを B0 ケースの隣（<ケース>_srum）に取り込み、続けて解析します。'
    '・このツールは NIKKE DFIR Toolkit v1.0 RC1 の SRUM の取り込み・解析ツールです。クリーンな解析用の PC での実行をおすすめします。調べたい PC（侵害が疑われる PC）で使えるのは、この製品で承認され、有効になっている起動経路（一般の利用者は、統合ランチャーで案内される SRUM の取り込み・解析）から起動し、その固定版と運用条件をすべて満たす場合だけです。このツールを単独で起動した場合や、承認・有効化を確認できない場合は、侵害が疑われる PC では使わないでください。B0 証拠収集ツールによる保全を先に行ってください。'
    '・通常のユーザーとして、昇格せずに実行します。管理者権限・VSS は使いません。このツール自身はネットワークを使いませんが、PC の通信を止めるものではないため、ネットワークから切断して使ってください。'
    '・B0 ケースと元の SRUM ファイルは読むだけで、変更・削除しません。既存のファイルを上書き・削除しません（解析のために自分で作った一時作業フォルダだけは、確認してから片付けます）。'
    '・実行すると、この PC に付随する書き込みが起きます：C: などへの解析結果と一時ファイル、Windows のイベントログ（PowerShell の記録）、Prefetch、SRUM そのものへの記録。削除済みファイルの痕跡が上書きされることがあります。'
    '・同じユーザーの権限で動く不正なプログラムがあると、確認の後にファイルや結果を差し替えられる可能性があります。結果の正しさは保証できません。'
    '・取り込み・解析の間、同じフォルダへ他のプログラムやユーザーが書き込まない状態で使ってください（このツールでは保証できません）。'
    '・SRUM がない・読めないことは、「感染していない」「通信がなかった」という意味ではありません。'
    )
    $l4B0 = @('B0 証拠保全の確認（あなたの申告です。このツールが B0 保全の完了を確かめるものではありません）', '解析する B0 ケースの元の端末について、B0 証拠保全は完了していますか（はい／いいえ）')
    foreach ($l in $l4Consent) { Say $l }
    if ($script:L4Relay) {
        $textSha = Get-L4Sha256Hex ((New-Object Text.UTF8Encoding($false)).GetBytes(((@($l4Consent) + @($l4B0)) -join "`n")))
        if ($ConsentTextSha256 -cne $textSha) { Stop-L4 11 'GUI で確認した文が、このツールの版の文と一致しないため、停止しました。何も作成していません。' 10 }
        Say '（この確認は、GUI の画面で行われました）'
        $consent = [string]$ConsentAnswer
    } else {
        $consent = Ask '続けるには「はい」と入力して Enter（それ以外は中止）' $null
    }
    if (@('はい', 'yes') -cnotcontains $consent) { Stop-L4 10 '中止しました。何も作成していません。' }

    # 2b. B0 preservation (S-0 design sec. 3.1): self-reported, never verified; only はい / yes continues, anything else
    #     stops with exit 10 before any input, pin or child. In the console no parameter answers this question; in the GUI relay
    #     the user's own answer from the GUI goes through the same check (still a self-report).
    Say ''
    Say $l4B0[0]
    if ($script:L4Relay) { $b0Done = [string]$B0DoneAnswer } else { $b0Done = Ask $l4B0[1] $null }
    if (@('はい', 'yes') -cnotcontains $b0Done) { Stop-L4 10 'B0 保全を先に行ってください。何も作成していません。' }

    # 3. inputs (string checks with the module's pure B1 rules come after the pin below)
    $caseIn = Ask 'B0 ケースのフォルダ（NIKKE_B0_…）を入力' $CaseFolder
    $importIn = Ask '保全済みの SRUM ファイルがあるフォルダを入力' $ImportFolder
    $analysisIn = Ask '解析結果を保存する新しいフォルダ（まだ存在しないもの）を入力' $AnalysisOutputFolder
    Say '重点期間（調べたい時間帯）を、時差付きの ISO 8601 形式で入力してください（例：2026-01-15T01:30:00+09:00 または 2026-01-14T16:30:00Z）。既定値はありません。'
    $focusS = Ask '重点期間の開始' $FocusStartUtc
    $focusE = Ask '重点期間の終了' $FocusEndUtc
    $wideS = $WideStartUtc; $wideE = $WideEndUtc
    if (([string]::IsNullOrWhiteSpace($wideS)) -and ([string]::IsNullOrWhiteSpace($wideE)) -and (-not $PSBoundParameters.ContainsKey('FocusStartUtc')) -and (-not $script:L4Relay)) {
        $wideS = ([string](Read-Host '広い期間の開始（省略する場合は空のまま Enter）')).Trim()
        if ($wideS.Length -gt 0) { $wideE = ([string](Read-Host '広い期間の終了')).Trim() } else { $wideE = '' }
    }
    $w = Test-L4Windows $focusS $focusE $wideS $wideE
    if (-not $w.Ok) { Stop-L4 11 ('期間を受け付けられません（' + $w.Code + '）。時差付きの ISO 8601 形式で、開始が終了より前になるようにしてください。何も作成していません。') 5 }
    $wideSv = $null; $wideEv = $null; if (([string]$wideS).Trim().Length -gt 0) { $wideSv = ([string]$wideS).Trim(); $wideEv = ([string]$wideE).Trim() }
    $lr = Test-L4LauncherRoots $LauncherRoots
    if (-not $lr.Ok) { Stop-L4 11 ('ランチャーのフォルダ（SRUM の形式）を受け付けられません（' + $lr.Code + '）。何も作成していません。') 11 }
    $ln = Test-L4LauncherNames $LauncherNames
    if (-not $ln.Ok) { Stop-L4 11 ('ランチャーの実行ファイル名を受け付けられません（' + $ln.Code + '）。何も作成していません。') 11 }

    # 4. pins: module (pure definitions from the SAME bytes), result-text library (same rule), Parser (hash pre-check;
    #    the Parser child checks the same hash again on the bytes it runs)
    $moduleRaw = [IO.Path]::Combine($PSScriptRoot, 'NIKKE-B0-SrumPreserve.ps1')
    $moduleDir = Resolve-L4CanonicalDir $PSScriptRoot
    if ($null -eq $moduleDir) { Stop-L4 11 'ツールのフォルダを確認できません（ローカルの通常のフォルダに展開してください）。何も作成していません。' 8 }
    $modulePath = [IO.Path]::Combine($moduleDir, 'NIKKE-B0-SrumPreserve.ps1')
    $moduleBytes = Read-L4SmallFile $moduleRaw 4194304
    if (($null -eq $moduleBytes) -or ((Get-L4Sha256Hex $moduleBytes) -cne $expectedModuleSha256)) { Stop-L4 11 'SRUM モジュールが想定した版ではありません（ファイルの照合に失敗）。何も作成していません。' 8 }
    $moduleText = (New-Object Text.UTF8Encoding($false, $true)).GetString($moduleBytes)
    if ($moduleText.Length -gt 0 -and $moduleText[0] -eq [char]0xFEFF) { $moduleText = $moduleText.Substring(1) }
    $mtok = $null; $merr = $null
    $mast = [System.Management.Automation.Language.Parser]::ParseInput($moduleText, $modulePath, [ref]$mtok, [ref]$merr)
    if (@($merr).Count -ne 0) { Stop-L4 11 'SRUM モジュールを読み取れません。何も作成していません。' 8 }
    $mtop = @($mast.EndBlock.Statements)
    $mothers = @($mtop | Where-Object { -not ($_ -is [System.Management.Automation.Language.FunctionDefinitionAst]) })
    if (($mothers.Count -ne 2) -or ($mothers[0].Extent.Text -cne 'Set-StrictMode -Version 2.0') -or -not ($mothers[1] -is [System.Management.Automation.Language.ThrowStatementAst]) -or ($null -ne $mast.ParamBlock)) { Stop-L4 11 'SRUM モジュールの形が想定と違います。何も作成していません。' 8 }
    $modPure = @(Get-L4ModulePure)
    $pfuncs = @($mtop | Where-Object { ($_ -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($modPure -ccontains $_.Name) })
    if ((@($pfuncs | ForEach-Object { $_.Name } | Sort-Object -Unique).Count -ne $modPure.Count) -or ($pfuncs.Count -ne $modPure.Count)) { Stop-L4 11 'SRUM モジュールの関数が想定と違います。何も作成していません。' 8 }
    $pcmds = @($pfuncs | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) } | ForEach-Object { $_.GetCommandName() })
    if (@($pcmds | Where-Object { $modPure -cnotcontains $_ }).Count -ne 0) { Stop-L4 11 'SRUM モジュールの関数が想定と違います。何も作成していません。' 8 }
    foreach ($f in $pfuncs) { . ([scriptblock]::Create($f.Extent.Text)) }
    # >>> U1-R01 LIMITED EXCEPTION (one module OS function, one purpose): Get-SrumDosDeviceTarget from the SAME pinned bytes,
    # only to read the device behind a drive letter (kernel32 QueryDosDevice, read-only). Its body may call only the two
    # commands below and must declare exactly one kernel32 P/Invoke. No other module OS / I/O / entry function is defined.
    $mos = @($mtop | Where-Object { ($_ -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($_.Name -ceq 'Get-SrumDosDeviceTarget') })
    $mosOk = ($mos.Count -eq 1)
    if ($mosOk) {
        $mosText = $mos[0].Extent.Text
        $mosCmds = @($mos[0].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        $mosOk = ((@($mosCmds | Where-Object { @('Add-Type', 'New-Object') -cnotcontains $_ }).Count -eq 0) -and ([regex]::Matches($mosText, 'DllImport\(').Count -eq 1) -and ([regex]::Matches($mosText, 'DllImport\("kernel32\.dll"').Count -eq 1) -and ([regex]::Matches($mosText, '\bextern\b').Count -eq 1) -and $mosText.Contains('QueryDosDevice('))
    }
    if (-not $mosOk) { Stop-L4 11 'SRUM モジュールの関数が想定と違います（L4_MODULE_DEVICE_FUNCTION）。何も作成していません。' 8 }
    . ([scriptblock]::Create($mos[0].Extent.Text))
    # <<< U1-R01 LIMITED EXCEPTION
    # Result-text library: pinned bytes, two top-level statements (StrictMode + guard throw), only the listed pure functions.
    $rtxBytes = Read-L4SmallFile ([IO.Path]::Combine($PSScriptRoot, 'NIKKE-SrumResultText.ps1')) 1048576
    if (($null -eq $rtxBytes) -or ((Get-L4Sha256Hex $rtxBytes) -cne $expectedResultTextSha256)) { Stop-L4 11 '結果の文面の部品が想定した版ではありません（ファイルの照合に失敗）。何も作成していません。' 8 }
    $rtxText = (New-Object Text.UTF8Encoding($false, $true)).GetString($rtxBytes)
    if ($rtxText.Length -gt 0 -and $rtxText[0] -eq [char]0xFEFF) { $rtxText = $rtxText.Substring(1) }
    $xtok = $null; $xerr = $null
    $xast = [System.Management.Automation.Language.Parser]::ParseInput($rtxText, [ref]$xtok, [ref]$xerr)
    $xtop = @($xast.EndBlock.Statements)
    $xfun = @($xtop | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })
    $xnames = @($xfun | ForEach-Object { $_.Name })
    if ((@($xerr).Count -ne 0) -or (($xtop.Count - $xfun.Count) -ne 2) -or (($xnames -join '|') -cne ((Get-L4ResultTextFunctions) -join '|'))) { Stop-L4 11 '結果の文面の部品の形が想定と違います。何も作成していません。' 8 }
    foreach ($f in $xfun) { . ([scriptblock]::Create($f.Extent.Text)) }
    $parserDir = Resolve-L4CanonicalDir ([IO.Path]::Combine($moduleDir, 'analysis'))
    if ($null -eq $parserDir) { Stop-L4 11 'SRUM の解析部品のフォルダを確認できません。何も作成していません。' 8 }
    $parserPath = [IO.Path]::Combine($parserDir, 'NIKKE-SrumAnalysis.ps1')
    $parserBytes = Read-L4SmallFile $parserPath 8388608
    if (($null -eq $parserBytes) -or ((Get-L4Sha256Hex $parserBytes) -cne $expectedParserSha256)) { Stop-L4 11 'SRUM の解析部品（Parser）が想定した版ではありません（ファイルの照合に失敗）。何も作成していません。' 8 }
    $parserBytes = $null

    # 5. folder checks (pure B1 rules + read-only facts; the Import entry repeats the full on-disk B1 checks)
    $args0 = Test-SrumArgumentSet @{ Mode = 'Import'; CaseFolder = $caseIn; ImportFolder = $importIn }
    if (-not $args0.Ok) { Stop-L4 11 ('入力したフォルダを受け付けられません（' + $args0.Code + '）。何も作成していません。') 6 }
    # U1R2-R01, phase 1 (NO native call: the first type compilation of the run, inside the module device function, comes only
    # after this phase). The drive of the case and of the SRUM files: type -> readiness / format with the Import module's
    # own unchanged formats (NTFS / ReFS), BEFORE any existence check, listing or canonicalisation touches them. A SUBST
    # letter or another letter of the same volume can not be seen in this phase; phase 2 repeats the rules with the device.
    if (-not (Test-L4DriveKind $args0.Value.CaseFolder @('Fixed', 'Removable') @('NTFS', 'ReFS'))) { Stop-L4 11 'B0 ケースのフォルダのドライブを受け付けられません（ローカルの固定ディスク・リムーバブルディスクに限ります。仮想ドライブ〔SUBST〕は使えません）。何も作成していません。' 6 }
    if (-not (Test-L4DriveKind $args0.Value.ImportFolder @('Fixed', 'Removable') @('NTFS', 'ReFS'))) { Stop-L4 11 'SRUM ファイルのフォルダのドライブを受け付けられません（ローカルの固定ディスク・リムーバブルディスクに限ります。仮想ドライブ〔SUBST〕は使えません）。何も作成していません。' 7 }
    if (-not (Test-L4ExistingDirectory $args0.Value.CaseFolder)) { Stop-L4 11 'B0 ケースのフォルダが見つからないか、確認できません。何も作成していません。' 6 }
    if (-not (Test-L4ExistingDirectory $args0.Value.ImportFolder)) { Stop-L4 11 'SRUM ファイルのフォルダが見つからないか、確認できません。何も作成していません。' 7 }
    # Canonical long-name, real-case form (no reparse point in any segment); the pure B1 rules are applied again to it.
    $caseCanon = Resolve-L4CanonicalDir $args0.Value.CaseFolder; $importCanon = Resolve-L4CanonicalDir $args0.Value.ImportFolder
    if (($null -eq $caseCanon) -or ($null -eq $importCanon)) { Stop-L4 11 'フォルダの場所を確認できません（リンクやジャンクションを含まない、ローカルの通常のフォルダにしてください）。何も作成していません。' 6 }
    $args1 = Test-SrumArgumentSet @{ Mode = 'Import'; CaseFolder = $caseCanon; ImportFolder = $importCanon }
    if (-not $args1.Ok) { Stop-L4 11 ('入力したフォルダを受け付けられません（' + $args1.Code + '）。何も作成していません。') 6 }
    $case = $args1.Value.CaseFolder; $import = $args1.Value.ImportFolder; $srumOut = $args1.Value.OutputFolder
    # Presence checks distinguish EXISTS / ABSENT / UNKNOWN (review G7-R02); only a confirmed ABSENT lets the Import start.
    $st = Get-L4PathState $srumOut
    if ($st -ceq 'EXISTS') { Stop-L4 11 'このケースには既に取り込み結果（<ケース>_srum）があります。上書き・削除はしません。何も作成していません。' 3 }
    if ($st -cne 'ABSENT') { Stop-L4 11 '取り込み先（<ケース>_srum）の有無を確認できません（L4_PATH_STATE_UNKNOWN）。何も作成していません。' 12 }
    $caseParent = [IO.Path]::GetDirectoryName($case)
    if (($null -eq $caseParent) -or ($caseParent.Length -le 3) -or (-not (Test-L4PlainDirectoryChain $caseParent))) { Stop-L4 11 'ケースはドライブ直下ではなく、通常のフォルダの中に置いてください。何も作成していません。' 6 }
    $recordFinal = $case + '_srum_verification.txt'
    $recordPartial = [IO.Path]::Combine($caseParent, '.partial-' + [IO.Path]::GetFileName($recordFinal))
    $stF = Get-L4PathState $recordFinal; $stP = Get-L4PathState $recordPartial
    if (($stF -ceq 'EXISTS') -or ($stP -ceq 'EXISTS')) { Stop-L4 11 'このケースには既に検証記録（またはその作りかけ）があります。上書き・削除はしません。何も作成していません。' 4 }
    if (($stF -cne 'ABSENT') -or ($stP -cne 'ABSENT')) { Stop-L4 11 '検証記録の有無を確認できません（L4_PATH_STATE_UNKNOWN）。何も作成していません。' 12 }
    $an = Test-SrumPathSyntax $analysisIn
    if (-not $an.Ok) { Stop-L4 11 ('解析結果のフォルダを受け付けられません（' + $an.Code + '）。何も作成していません。') 2 }
    $analysis = $an.Value
    foreach ($forbidden in @($case, $srumOut, $import, $moduleDir)) {
        if ((Test-SrumPathAtOrBelow $analysis $forbidden) -or (Test-SrumPathAtOrBelow $forbidden $analysis)) { Stop-L4 11 '解析結果のフォルダは、ケース・取り込み先・SRUM ファイル・ツールのフォルダと重ならない場所にしてください。何も作成していません。' 2 }
    }
    if (($analysis -ieq $recordFinal) -or ($analysis -ieq $recordPartial)) { Stop-L4 11 '解析結果のフォルダの名前が検証記録と重なります。何も作成していません。' 2 }
    $analysisParent = [IO.Path]::GetDirectoryName($analysis)
    # The output drive (type -> readiness / format) BEFORE its parent is resolved or checked.
    if (($null -eq $analysisParent) -or (-not (Test-L4DriveKind $analysis @('Fixed', 'Removable') @('NTFS')))) { Stop-L4 11 '解析結果のフォルダは、ローカルの固定ディスクまたはリムーバブルディスク（NTFS）の通常のフォルダの中にしてください（仮想ドライブ〔SUBST〕は使えません）。何も作成していません。' 2 }
    # U1R2-R03: the same separation on long names: the EXISTING parent is resolved (8.3 short names, real case; no reparse
    # point), the new last name is kept as given. Unresolvable -> refused.
    $analysisParentCanon = $null
    if ($analysisParent.Length -eq 3) { $analysisParentCanon = $analysisParent.ToUpperInvariant() } else { try { $analysisParentCanon = Resolve-L4CanonicalDir $analysisParent } catch { $analysisParentCanon = $null } }
    if ($null -eq $analysisParentCanon) { Stop-L4 11 '解析結果のフォルダの親フォルダを確認できません（リンクやジャンクションを含まない、既存の通常のフォルダの中にしてください。L4_OUTPUT_PARENT_UNRESOLVED）。何も作成していません。' 2 }
    $analysisCanon = [IO.Path]::Combine($analysisParentCanon, [IO.Path]::GetFileName($analysis))
    foreach ($forbidden in @($case, $srumOut, $import, $moduleDir)) {
        if ((Test-SrumPathAtOrBelow $analysisCanon $forbidden) -or (Test-SrumPathAtOrBelow $forbidden $analysisCanon)) { Stop-L4 11 '解析結果のフォルダは、ケース・取り込み先・SRUM ファイル・ツールのフォルダと重ならない場所にしてください（短い名前〔8.3〕を解決して確認しました。L4_OUTPUT_OVERLAP）。何も作成していません。' 2 }
    }
    if (($analysisCanon -ieq $recordFinal) -or ($analysisCanon -ieq $recordPartial)) { Stop-L4 11 '解析結果のフォルダの名前が検証記録と重なります。何も作成していません。' 2 }
    # U1R1-R04 / U1R2-R01: the temp folder (where the Parser makes its GUID work area): TEMP = TMP = GetTempPath on a Fixed
    # NTFS drive through plain directories (8.3 short names resolved), not inside the case, <case>_srum, the SRUM files or
    # the tool folder (long names compared; the Parser repeats this check itself).
    $tempCanon = Resolve-L4TempDir @([Environment]::GetEnvironmentVariable('TEMP'), [Environment]::GetEnvironmentVariable('TMP'), [IO.Path]::GetTempPath())
    if ($null -eq $tempCanon) { Stop-L4 11 '一時フォルダ（Temp）を確認できません（TEMP・TMP が、ローカルの固定ディスク〔NTFS〕の同じ通常のフォルダを指している必要があります。L4_TEMP_NOT_ALLOWED）。何も作成していません。' 1 }
    foreach ($root in @($case, $srumOut, $import, $moduleDir)) {
        if (Test-SrumPathAtOrBelow $tempCanon $root) { Stop-L4 11 '一時フォルダ（Temp）が、ケース・SRUM ファイル・ツールのフォルダの中にあります（L4_TEMP_INSIDE_EVIDENCE）。何も作成していません。' 1 }
    }
    # U1R2-R01, phase 2: the first native step (QueryDosDevice through the module device function; its type compilation) starts
    # here. The full drive rules with the device for the case, the SRUM files and the output folder (U1R1-R01).
    if (-not (Test-L4ModuleDrive $case)) { Stop-L4 11 'B0 ケースのフォルダのドライブを受け付けられません（ローカルの固定ディスク・リムーバブルディスクに限ります。仮想ドライブ〔SUBST〕は使えません）。何も作成していません。' 6 }
    if (-not (Test-L4ModuleDrive $import)) { Stop-L4 11 'SRUM ファイルのフォルダのドライブを受け付けられません（ローカルの固定ディスク・リムーバブルディスクに限ります。仮想ドライブ〔SUBST〕は使えません）。何も作成していません。' 7 }
    if (-not (Test-L4LocalNtfsForOutput $analysis)) { Stop-L4 11 '解析結果のフォルダは、ローカルの固定ディスクまたはリムーバブルディスク（NTFS）の通常のフォルダの中にしてください（仮想ドライブ〔SUBST〕は使えません）。何も作成していません。' 2 }
    # U1-R02 / U1R1-R02: the output volume device must be a valid volume device and must not be the volume of the case,
    # <case>_srum, the SRUM files or the tool under ANOTHER drive letter. A root on a non-local drive type is not queried.
    $al = $analysis.Substring(0, 2)
    $outDev0 = Get-L4VolumeDevice $analysis
    if (Test-L4VolumeAlias $al $outDev0 $al $outDev0) { Stop-L4 11 '解析結果のフォルダのドライブを確認できません（L4_VOLUME_UNKNOWN）。何も作成していません。' 2 }
    foreach ($root in @($case, $srumOut, $import, $moduleDir)) {
        $rd = Get-L4VolumeDevice $root
        if ($rd -ceq 'NOT_LOCAL') { continue }
        if (Test-L4VolumeAlias $al $outDev0 ([string]$root).Substring(0, 2) $rd) { Stop-L4 11 '解析結果のフォルダのドライブが、ケース・SRUM ファイル・ツールと同じディスクを別のドライブ文字で指しているか、確認できません（L4_VOLUME_ALIAS）。何も作成していません。' 2 }
    }
    # U1R2-R02: the same for the temp folder: a valid volume device, not the volume of the case, <case>_srum, the SRUM
    # files or the tool under ANOTHER letter; unknown -> refused. (Not a TOCTOU defence: point-in-time check.)
    $tl = $tempCanon.Substring(0, 2)
    $tempDev = Get-L4VolumeDevice $tempCanon
    if (Test-L4VolumeAlias $tl $tempDev $tl $tempDev) { Stop-L4 11 '一時フォルダ（Temp）のドライブを確認できません（L4_TEMP_VOLUME_UNKNOWN）。何も作成していません。' 1 }
    foreach ($root in @($case, $srumOut, $import, $moduleDir)) {
        $rd = Get-L4VolumeDevice $root
        if ($rd -ceq 'NOT_LOCAL') { continue }
        if (Test-L4VolumeAlias $tl $tempDev ([string]$root).Substring(0, 2) $rd) { Stop-L4 11 '一時フォルダ（Temp）のドライブが、ケース・SRUM ファイル・ツールと同じディスクを別のドライブ文字で指しているか、確認できません（L4_TEMP_VOLUME_ALIAS）。何も作成していません。' 1 }
    }
    $stA = Get-L4PathState $analysis
    if ($stA -ceq 'EXISTS') { Stop-L4 11 '解析結果のフォルダは、まだ存在しない新しい名前にしてください。何も作成していません。' 2 }
    if ($stA -cne 'ABSENT') { Stop-L4 11 '解析結果のフォルダの有無を確認できません（L4_PATH_STATE_UNKNOWN）。何も作成していません。' 12 }
    if (($analysisParent.Length -gt 3) -and -not (Test-L4PlainDirectoryChain $analysisParent)) { Stop-L4 11 '解析結果のフォルダは、ローカルの固定ディスクまたはリムーバブルディスク（NTFS）の通常のフォルダの中にしてください（仮想ドライブ〔SUBST〕は使えません）。何も作成していません。' 2 }
    # The analysis output folder is only checked here; the Parser creates it.
    $prt = New-L4ParserRunText @{ ParserPath = $parserPath; ExpectedSha256 = $expectedParserSha256; CaseFolder = $case; OutputFolder = $analysis; FocusStart = $focusS; FocusEnd = $focusE
        WideStart = $wideSv; WideEnd = $wideEv; LauncherRoots = @($lr.Value); LauncherNames = @($ln.Value) }
    $parserArgs = $null; if ($null -ne $prt) { $parserArgs = Get-L4ChildArguments $prt }
    if ($null -eq $parserArgs) { Stop-L4 11 '解析の準備ができません（L4_PARSER_ARGUMENTS）。何も作成していません。' 11 }

    # 6. Import: run text from a request only, then ONE child
    $rt = New-SrumImportRunText @{ Mode = 'Import'; CaseFolder = $case; ImportFolder = $import; ModulePath = $modulePath; ExpectedSha256 = $expectedModuleSha256 }
    if (-not $rt.Ok) { Stop-L4 11 ('取り込みの準備ができません（' + $rt.Code + '）。何も作成していません。') 11 }
    $childArgs = Get-L4ChildArguments $rt.Value
    if ($null -eq $childArgs) { Stop-L4 11 '取り込みの準備ができません（L4_CHILD_ARGUMENTS）。何も作成していません。' 11 }
    Say ''
    Say '取り込みを開始します。完了するまでこの画面を閉じないでください（最大 60 分）。'
    $facts = Invoke-L4Child $childArgs 'Import'
    # The output folder is looked at only after a confirmed exit (while a child may still run, nothing is decided).
    $outState = 'UNKNOWN'; if ($facts.Exited -eq $true) { $outState = Get-L4PathState $srumOut }
    $d = Get-L4ImportDecision $facts $outState

    # 7. Import result: Code / RecordsFinalized / CopyStatus / IndexSha256 judged separately (review G7-R01).
    #    Stops without the Parser for refused / failed_output_left / unknown / untrusted.
    if ($d.Exit -eq 15) {
        $why = '取り込みの結果を確認できませんでした'
        if ($d.Status -ceq 'result_untrusted') { $why = '取り込みの結果を信頼できません' }
        elseif ($d.Status -ceq 'output_state_unknown') { $why = '取り込みは失敗し、<ケース>_srum の有無も確認できませんでした' }
        Stop-L4 15 ($why + '（' + $d.Detail + '）。成功とは扱いません。取り込み処理がまだ動いている可能性もあります。終わるまで待ち、<ケース>_srum や検証記録を削除せずに担当者へ相談してください。解析は実行していません。') 32
    }
    if ($d.Exit -eq 12) { Stop-L4 12 ('取り込みは拒否されたか、何も書き込む前に失敗しました（' + $d.Detail + '）。<ケース>_srum は作られていません（確認済み）。解析は実行していません。') 30 }
    if ($d.Status -ceq 'failed_output_left') { Stop-L4 13 ('取り込みは途中で失敗しました（' + $d.Detail + '）。<ケース>_srum に不完全なファイルが残っている可能性があります。検証記録は作成していません。<ケース>_srum は削除せずに担当者へ相談してください。解析は実行していません。') 31 }
    if (($d.Exit -ne 0) -and ($d.Exit -ne 13)) { Stop-L4 16 ('想定外の判定です（' + $d.Status + '）。<ケース>_srum は削除していません。') 33 }
    $r = $facts.Result
    if ($r.CaseLinkMismatch -eq $true) { Say '注意：ケースとの関連付けが一致しないと、保全側が報告しています（保全側の自己申告。独立した確認ではありません）。' }

    # 8. complete set only: anchor the hash list with the external record (chain checked BEFORE the hash list is read).
    #    The Import exit code is fixed here and is never changed by the Parser stage below.
    $importExit = 13; $record = 'NOT_ATTEMPTED'
    $importMsg = '取り込みは終わりましたが、保全セットは完全ではありません（' + $d.Detail + '）。検証記録は作成していません。<ケース>_srum は削除していません。'
    if ($d.Exit -eq 0) {
        $importExit = 14
        if (-not (Test-L4PlainDirectoryChain $srumOut)) { $record = 'NOT_CREATED'; $importMsg = '取り込み先（<ケース>_srum）が通常のフォルダとして確認できません（L4_OUTPUT_CHAIN）。検証記録は作成していません。<ケース>_srum は削除していません。' }
        else {
            $idxBytes = Read-L4SmallFile ([IO.Path]::Combine($srumOut, 'srum_index_sha256.txt')) 16777216
            if (($null -eq $idxBytes) -or ((Get-L4Sha256Hex $idxBytes) -cne $r.IndexSha256)) { $record = 'INDEX_HASH_MISMATCH'; $importMsg = '保全セットのハッシュ一覧が、返された値と一致しません（L4_INDEX_HASH_MISMATCH）。検証記録は作成していません。<ケース>_srum は削除していません。' }
            else {
                $recBytes = New-L4RecordBytes $r.IndexSha256
                if (($null -eq $recBytes) -or (-not (Test-L4RecordParserForm $recBytes $r.IndexSha256))) { $record = 'NOT_CREATED'; $importMsg = '検証記録を作れません（L4_RECORD_FORM）。<ケース>_srum は削除していません。' }
                else {
                    $record = Write-L4ExternalRecord $caseParent $recordFinal $recordPartial $recBytes
                    if ($record -ceq 'CREATED') { $importExit = 0; $importMsg = '取り込みが完了し、検証記録を作成しました（保全側の判定：complete。保全側の自己申告です）。検証記録は署名ではなく、改ざんがないことを保証するものではありません。' }
                    else {
                        $hint = ''
                        if ($record -ceq 'PARTIAL_LEFT') { $hint = ' 作りかけのファイル（.partial-…_srum_verification.txt）が残っている可能性があります。削除せずに担当者へ相談してください。' }
                        elseif ($record -ceq 'UNVERIFIED') { $hint = ' 検証記録はできましたが、読み直しで確認できませんでした。削除せずに担当者へ相談してください。' }
                        $importMsg = '保全セットは完全ですが、検証記録を確定できませんでした（L4_RECORD_' + $record + '）。' + $hint
                    }
                }
            }
        }
    }
    Say ''
    Say $importMsg

    # 9. Parser (independent check + analysis) in ONE separate child; its outcome is shown, never merged into the Import result
    $pd = New-L4Decision 0 'parser_not_run' 'L4_PARSER_NOT_ELIGIBLE'; $pf = $null
    if (Test-L4ParserMayRun $d.Status $record) {
        Say ''
        Say '解析を開始します。完了するまでこの画面を閉じないでください（最大 60 分）。'
        $pf = Invoke-L4Child $parserArgs 'Parser'
        # U1R1-R03: the output drive letter must still lead to the same (valid) volume device BEFORE the output folder is
        # looked at, read or written; otherwise the Parser result is not confirmed, nothing is read, written or deleted.
        if (Test-L4VolumeAlias $al $outDev0 $al (Get-L4VolumeDevice $analysis)) { $pd = New-L4Decision 0 'parser_output_state_unknown' 'L4_OUTPUT_VOLUME_CHANGED' }
        else {
            $aState = 'UNKNOWN'; if ($pf.Exited -eq $true) { $aState = Get-L4PathState $analysis }
            $pd = Get-L4ParserDecision $pf $aState
        }
    }
    $pres = $null; if (($null -ne $pf) -and ($pf.PSObject.Properties['Result'])) { $pres = $pf.Result }
    Say ('解析：' + (Get-SrrParserStatusText $pd.Status) + '（' + $pd.Detail + '）')

    # 10. Japanese result text: only into the Parser-created analysis folder, only after a completed Parser run, new file only
    $rtState = 'not_attempted'   # L-07: the result-text outcome for the completion record (fixed values only)
    if (@('parser_completed', 'parser_completed_work_area_left') -ccontains $pd.Status) {
        $outs = Read-L4ParserOutputs $analysis
        $rfacts = New-L4ResultFacts ([pscustomobject]@{ Status = $d.Status; Result = $r }) $record $pd $pres $outs.Summary $outs.Reasons $outs.Coverage $outs.Recovery
        if ((Get-SrrSourceRecheck $rfacts.Recovery) -ceq 'mismatch') { Say '【最優先の警告】保全した原本に完全性の不一致があります。この SRUM の調査結果は、信頼できるものとして扱わないでください。' }
        $txt = New-SrumResultTextJa $rfacts
        if (-not (Test-SrrNoNegativeClaim $txt)) { $rtState = 'wording_refused'; Say '結果の文面を作れませんでした（L4_RESULT_TEXT_WORDING）。解析結果のフォルダの内容は削除していません。' }
        else {
            $enc = New-Object Text.UTF8Encoding($true)
            $tb = [byte[]]($enc.GetPreamble() + $enc.GetBytes($txt))
            # U1-R03 / U1R1-R02: the output drive letter must still lead to the same valid volume device as before the Import
            # (re-assigned / removed media; an unknown device counts as changed), before AND after the write; otherwise it is
            # not reported as created (nothing is deleted).
            $wr = 'VOLUME_CHANGED'
            if (-not (Test-L4VolumeAlias $al $outDev0 $al (Get-L4VolumeDevice $analysis))) {
                $wr = Write-L4NewFile $analysis ([IO.Path]::Combine($analysis, 'srum_result_ja.txt')) ([IO.Path]::Combine($analysis, '.partial-srum_result_ja.txt')) $tb 1048576
                if (($wr -ceq 'CREATED') -and (Test-L4VolumeAlias $al $outDev0 $al (Get-L4VolumeDevice $analysis))) { $wr = 'VOLUME_CHANGED_AFTER_WRITE' }
            }
            $rtState = $wr.ToLowerInvariant()
            if ($wr -ceq 'CREATED') { Say '結果の文面（srum_result_ja.txt）を解析結果のフォルダに作成しました（private：共有しないでください）。' }
            else { Say ('結果の文面を確定できませんでした（L4_RESULT_TEXT_' + $wr + '）。解析結果のフォルダの内容は削除していません。') }
        }
    } elseif ($pd.Status -cne 'parser_not_run') {
        Say '解析の結果はありません。解析結果のフォルダや作りかけのファイルが残っていても、削除せずに担当者へ相談してください。解析できなかったことは、通信がなかったことや感染していないことを意味しません。'
        # R4 (K-002 F-01 / F-02, L4 alone): the Parser's checked result reports a work area that was LEFT (RESIDUE): say so. Only a
        # reported residue is shown; no line here ever says that nothing was left (an unknown state is not "nothing left").
        if (($null -ne $pres) -and ($pres.Cleanup -is [string]) -and ($pres.Cleanup -cmatch '^RESIDUE:')) { Say '一時フォルダに、解析用の作業領域が残っています（SRUM のデータベースのコピーなど、機密の情報を含む可能性があります）。削除していません。担当者へ相談してください。' }
    }
    # 10b. L-07 completion record (contract v1 sec. 3 / 6): the LAST write of L4, only for a writable Parser decision with a confirmed
    #      exit, an unchanged output volume and an existing plain analysis folder. Not a success proof; never changes the exit code.
    $cw = 'NOT_WRITTEN_STATUS'
    try {
        # L07-F02: first the Parser decision / confirmed exit / volume change already seen (no file access), then the volume,
        # then the analysis folder (presence + safe chain); not eligible -> nothing below is looked at.
        $ce = Get-L4CompletionEligibility $pd $pf 'EXISTS' $true $true $rtState
        if (-not $ce.Ok) { $cw = $ce.Code }
        elseif (-not (Test-L4OutputVolumeSame $al $outDev0 $analysis)) { $cw = 'NOT_WRITTEN_VOLUME' }
        elseif (((Get-L4PathState $analysis) -cne 'EXISTS') -or (-not (Test-L4SafeDirChain $analysis))) { $cw = 'NOT_WRITTEN_OUTPUT' }
        else {
            $crd = Read-L4SafeSmallFile ([IO.Path]::Combine($analysis, 'srum_analysis_record.json')) 65536 $al $outDev0
            if ($crd.State -ceq 'VOLUME') { $cw = 'NOT_WRITTEN_VOLUME' }
            elseif (@('UNSAFE', 'UNKNOWN') -ccontains $crd.State) { $cw = 'NOT_WRITTEN_CR1_UNSAFE' }   # L07-F02: unsafe / undecidable -> no write
            else {
                $cr1f = Get-L4Cr1Facts $crd.Bytes $crd.State
                $cb = New-L4CompletionBytes $d $importExit $record $r.IndexSha256 $pd $pres $rtState $cr1f
                if ($null -eq $cb) { $cw = 'FORM' } else { $cw = Write-L4CompletionRecord $analysis $cb $al $outDev0 }
            }
        }
    } catch { $cw = 'ERROR' }
    if ($cw -ceq 'CREATED') { Say '完了の記録（srum_l4_completion.json）を作成しました（L4 の判定の報告です。成功の証明ではありません）。' }
    elseif ($cw -ceq 'UNVERIFIED') { Say '完了の記録を確定できませんでした（L4_COMPLETION_UNVERIFIED）。記録のファイルが残っていても、削除せずにそのままにしてください。' }
    else { Say ('完了の記録は作成していません（L4_COMPLETION_' + $cw + '）。') }
    $endReason = Get-L4ParserStopReason $pd
    if (($endReason -eq 0) -and ($pd.Status -cne 'parser_not_run')) { if ($cw -cne 'CREATED') { $endReason = 25 } elseif ($rtState -cne 'created') { $endReason = 24 } }
    if (($endReason -eq 0) -and ($importExit -ne 0)) { $endReason = $(if ($importExit -eq 13) { 34 } else { 35 }) }
    if ($record -ceq 'INDEX_HASH_MISMATCH') { $endReason = 36 }   # the most important reason of this run
    Stop-L4 $importExit '終了しました（終了コードは取り込みの結果です。解析の結果は上の表示と結果の文面を確認してください）。' $endReason
} catch {
    Say ''
    Say ('想定外のエラーで停止しました（' + $_.Exception.GetType().FullName + '）。<ケース>_srum・検証記録・解析結果のフォルダが作られていても、削除せずに担当者へ相談してください。')
    if (-not $script:L4Relay) { try { [void](Read-Host '[Enter] キーを押すと閉じます') } catch {} }
    if ($script:L4Relay) { exit (Get-L4RelayExit 16 33) }
    exit 16
}
