#requires -Version 5.1
<#
NIKKE DFIR Toolkit - integrated guide for general users (integrated launcher U0.1, PREVIEW; not for distribution).
Started by "NIKKE_DFIRを起動.cmd". Three modes, chosen explicitly by the user (nothing starts on an empty input):
  [1] preservation -> analysis (recommended)   [2] preservation only   [3] analysis only
Preservation = the L4 guide flow (collector/Start-NikkeB0.ps1 f0f01257, formal Collector commit ee617988), ported with its checks, destination rules,
start method (-Command with single-quoted literals) and classification (Get-B0Result) UNCHANGED.
EP-B1-R1 (owner exception 2026-11-23, docs/reviews/EP_B1_EXECUTION_POLICY_EXCEPTION.md): the .cmd starts this guide with
the process-only -ExecutionPolicy Bypass; Core inherits it (PSExecutionPolicyPreference); the collector is started with
the L4 arguments in which ConvertTo-CollectorLaunchArguments changes only the one policy value RemoteSigned -> Bypass.
No persistent policy change (no Set-ExecutionPolicy), no elevation, no GPO / WDAC / AppLocker / AV change, no MOTW removal.
OD-1: a tool placed in a recognised sync folder (OneDrive roots from the environment / HKCU accounts, usual sync-service
folder names) gets a warning and an explicit Y/N choice (default stop) before the existing checks, which all still run.
Evidence destinations and report folders in a recognised sync folder are refused (no override). Detection is not complete.
The collector (NIKKE-B0-Collect.ps1, SHA-256 pinned in $script:KitFiles; v0.2.1-rc3 of PM-RC1-QUALITY-FINAL-001, formally fixed in QF1 commit 30e734de / DEV-RC1-QF1-FIXATION-001) is started unchanged in its own window.
Analysis = the Core Analyzer CLI (core\Invoke-NikkeCore.ps1 @ formal Core 066a5c8, 13-file BOM) started unchanged as a child
process: powershell.exe -NoProfile -NonInteractive -File <cli> -CaseRoot <case>
-OutputPath <new .md outside the case>. -ExternalRootHash / -ExternalSummaryHash are NEVER passed (no independent
external reference in U0.1; the _verification.txt next to the case is on the same medium and is not one).
This guide does not judge infection: it shows only whether the Core run succeeded and where the report is.
It never guesses an X level: after a confirmed Core run it only shows the report's own conclusion line when that is exactly one of the fixed labels (Get-ReportVerdict).
Changes against L4 are listed in DIFF_vs_L4.md. No network access, no elevation, no process termination, no ACL /
registry / policy changes, no logs or temporary files of its own (the only files written are the L4 verification
file next to the case, by this guide, and the report, by the Core CLI; PM-K-001: plus the one-line end record
<case>_launcher_exit.txt next to a case folder created by this run, and - SRUM builds only - the private _srumb_link.txt).
SRUM (Launcher-S2 2026-11-30, S2-R1 2026-12-03): connection code for SRUM A Import-only by method B (ledger row 73;
SRUM A formal commit 01169486 = plan D (L-07 + CR-1) + RC1 wording, PM-E-009C; contract history U1-R3 / ledger row 78) is present but DISABLED in this build: SrumApprovedBuild /
SrumKitFiles are empty, so Get-SrumIntegrationState returns not_integrated and there is no [S] entry; nothing can switch
it on from outside this file. When enabled by a reviewed, approved pinned build: exactly the four pinned SRUM executables
(E-RC1-FIX: no SRUM document in the kit; any other file below srum\ = extra) checked by attributes before any read and by
SHA-256 (internal consistency, not authenticity), a non-elevated standard-user process, case / input / output-parent / focus checks, a NEW output folder name
below an existing parent (never created by this launcher), every condition re-checked right before the start,
-NoProfile -ExecutionPolicy RemoteSigned -File <L4> with the five scalars in its own window (no answers fed), exit code =
Import result only, Parser shown as not confirmed, launcher exit 30 only when "not started" is confirmed.
SRUM B (elevated VSS acquisition; E-RC1-FIX: J-003 method C, FINAL hand-off) is started ONLY through Start-SrumBElevatedProcess
from an admin-only bin after the non-elevated pre-checks (S3 / S4); with the production values (empty) it is never offered or
started. The first setup (installer) is NEVER started, elevated or argument-built by this launcher: the user follows the written
procedure in an administrator window of their own (method C); a missing bin only leads to that procedure, any other bin problem
offers no re-setup.
SRUM files are kept out of the 14-file kit check of modes 1 / 2 / 3.
Exit codes (passed on by the .cmd):
  0  ended normally (collection completed/partial, analysis succeeded, or the user cancelled / declined)
  10 collection interrupted/failed   11 collector stopped before collection   12 environment / kit check stopped
  13 unexpected error in this guide  20 collection ended but automatic analysis was not allowed (case not unique,
  case shape, missing summary)       21 analysis failed (Core non-zero exit, or the new report could not be confirmed)
  30 SRUM unavailable / confirmed not started (S2, enabled builds only). PM-E-005-R2: in [S] also a SRUM B acquisition that was
     confirmed NOT started (pre-check refusal, account / kit / mark checks, UAC cancelled = no process created)
  31 SRUM started or possibly started, and the Import is not complete / failed / its end or exit code is unknown (S2). PM-E-005-R2: in [S]
     also every SRUM B acquisition that started or may have started without a usable result (refused by the entry, HOLD, failed, end /
     state unknown, no matching folder / hand-off), and every stop or user cancel AFTER a successful acquisition before the Import ends
     PM-E-007 (FA-04 / J final sec. 6): in modes 1 / 2 too, a SRUM B step of this run that ended in S2 / S4 / S6 / S7 makes the exit 31 at
     every end after it (the basic exit code is shown and kept apart; S0 / S1 / S3 / S5 keep the basic value). A launcher exception after
     that step ends with 31 when the SRUM B state of this run is S2 / S4 / S6 / S7 or the elevated start was attempted and its result
     was never worked out (PM-K-001 K-P01, closes D-3); otherwise 13. The basic value is shown and kept apart.
PM-K-001 (REVIEW-ONLY candidate):
  K-P01 the SRUM B run state is kept by this launcher itself ($script:SrumBRunPhase / SrumBRunContract), never only in a return value.
  K-P02 LOCK-1: one launcher at a time in this logon session (named mutex; busy / denied / error -> 12, nothing started; nothing is killed or deleted).
  K-P03 T-1: the final state is shown as one fixed line and, when THIS run created a new case folder, saved once next to it
        (<case>_launcher_exit.txt, created new, never overwritten). No path, user name or SID. A missing record proves nothing.
  K-P04 [S] / SRUM A is offered and started only when both Group Policy execution-policy scopes are readable and Undefined (nothing changed).
PM-E-008 (K-FINAL, REVIEW-ONLY candidate):
  K-FINAL-N01 the case folders before / after the collection are listed by Get-CaseDirsChecked: a listing that could not be done (destination
        drive or folder gone, access denied, I/O error, reparse point on the path) is "not confirmed", never an empty list. Before the start
        -> 12 (nothing started); after the collector -> FAILED (10), never 11. 11 stays only for a confirmed listing with no new case folder.
  User texts: no sign-out / restart advice at the lock stop, no "wait a few minutes and start again" after an interrupted analysis wait,
        an earlier run whose end is not known is not taken as ended because time passed; the policy note states that a build without SRUM
        shows no UAC prompt of this tool.
PM-EI-GUI-UX-002 (gui-v1): with -GuiProtocol 1 (passed by the .cmd only for its fixed token --gui-v1) the SAME flows run with the questions,
        folder choices and texts carried to the GUI as JSON lines (see the GUI connection block). Without it nothing changes.
#>
param([string]$GuiProtocol='')
Set-StrictMode -Version 2.0
$ErrorActionPreference='Stop'
$script:ExitCode=13
# PM-K-001: end-state values exist before anything can fail (the last block below reads them under StrictMode).
$script:SrumBRunPhase='none'; $script:SrumBRunContract=$null; $script:SrumBForce31=$false; $script:SrumBBaseExitCode=$null
$script:RunMode='none'; $script:RunCaseDir=$null; $script:LockHandle=$null; $script:LockPrevAbnormal=$false
$script:FinalDone=$false; $script:FinalExit=$null; $script:FinalRecordLine=''; $script:FinalRecordStatus='not_attempted'
# PM-EI-GUI-UX-002 (gui-v1): GUI connection state (GuiMode only with -GuiProtocol 1) and what the result line reports.
$script:GuiMode=$false; $script:GuiFinalSent=$false; $script:GuiBroken=$false; $script:GuiBrokenWhy=''; $script:GuiRunId=''; $script:GuiSeqOut=0; $script:GuiSeqIn=0; $script:GuiReqN=0
$script:GuiTrack=@{collect=$null; analysis='not_run'; report=$null; caseDir=$null; srumOutcome=$null; srumRan=$false; srumReason='none'; srumReasonWhat=''; srumReasonNext=''; srumbLines=@(); verdict=$null; srumbRecord='none'; srumbCodes=@(); srumbIncident=$null}; $script:FinalBase=$null; $script:FinalSrumB='none'

function Initialize-DfirState {
    $script:LauncherVersion='v1.0 RC1 PREVIEW'   # PM-E-010: NIKKE DFIR Toolkit v1.0 RC1 (REVIEW-ONLY); the product value is set only in the approved product change
    # PM-K-001 K-P06: the ONLY source of the bracket text of the start screen. The builder refuses a PRODUCT while this is not ''. It is
    # emptied only in the same approved change that sets the product pins, approval ids and version name (never on its own).
    $script:BuildNote='REVIEW-ONLY / 収集ツール v0.2.1-rc3 候補 / Core Analyzer alpha'
    $script:L4Version='L4'
    $script:CollectorFile='NIKKE-B0-Collect.ps1'
    # SHA-256 of the collector (v0.2.1-rc3, PM-RC1-QUALITY-FINAL-001; formally fixed in QF1 commit 30e734de / DEV-RC1-QF1-FIXATION-001). A different file is refused.
    $script:CollectorSha256='a082c33f56740897e911e556908ae9acb14b772d8f83945b1ee94fa2eff6331c'
    $script:CoreCli='core\Invoke-NikkeCore.ps1'
    # Runtime files of the kit (Core Analyzer 13-file BOM @ formal Core commit 066a5c8 (PM-UX-TEXT-001 FIX-FINAL) + collector). Missing / different -> stop.
    $script:KitFiles=[ordered]@{
        'NIKKE-B0-Collect.ps1'='a082c33f56740897e911e556908ae9acb14b772d8f83945b1ee94fa2eff6331c'
        'core\Invoke-NikkeCore.ps1'='03e339db632b06625fb5de3be863515639dd714c0b9b0f3204224ca763ed70d1'
        'parser\src\B0Case.psm1'='6d85176ea152bea4f193c6c52e42930df62c750aaa9d5dd46e641d6deee12564'
        'parser\src\B0ToAssess.psm1'='d0e59695d45c1a8e73e84768e028f15574e717a8f748e57e8b7f693662ae3257'
        'parser\src\LauncherLogs.psm1'='f7ad2640338edb8af48c45ac2ed40c8bc09264f41a4b8d9e3e2715a76a566a4c'
        'parser\src\CodeCache.psm1'='39c306aba8748c3a4e35815f9b90ba6a9bcc3fbd2e7e59c0161ca4f6810f6d1e'
        'parser\src\LevelDbLight.psm1'='7f76e3b02f3866b5e75e6e6f4f10b387cfed40d1e0c9edd2b60dc3cf190a9e78'
        'parser\src\K2FResidual.psm1'='473b0355114234cd7f6e3fea9d581d7e1c0c8adcf6b7fe3b051afa8d723e1648'
        'parser\src\TransportSecurity.psm1'='02d384e0aa550919cda475362f28402820d7dbfdbf4a135cb41a207e9ce33288'
        'assess\src\Assess.psm1'='7e9982948ab275153ac43c2f6ecc4934e72944d8ba3e7784958887aeaa7da02b'
        'assess\src\AssessJson.psm1'='231ae408babdcfcc681340cde3db60f2fc9e7c7c81fa087da2a8b4f59317bcc9'
        'assess\config\ioc-ledger.json'='f4d800f9f52edd52ac079deb4dbe448b6d572bf2e45a3d61df1d082d90ab2f67'
        'report\src\Report.psm1'='98d0d1e9c416960456d1dbb54423e1904051526291d615a300e27dfb47dcbfa1'
        'report\src\ReportOutput.psm1'='dcdaa66f640b2fe5f853e1142168277259288bcdab6946aa4b8cc4f9a0ec35fd'
    }
    # Folders that must hold ONLY the files above (anything else = mixed-in file -> stop).
    $script:KitStrictDirs=@('core','parser','assess','report')
    # Other top-level files a kit may hold. Any other script/program file at the top level -> stop.
    $script:KitTopAllowed=@('NIKKE_DFIRを起動.cmd','Start-NikkeDfir.ps1','README_FIRST_JA.txt','SHA256SUMS.txt','PREVIEW_NOT_FOR_DISTRIBUTION.txt')
    $script:KitTopCodeExt='^\.(ps1|psm1|psd1|ps1xml|cmd|bat|com|exe|dll|vbs|vbe|js|jse|wsf|wsh|hta|lnk|scr|msi|cpl)$'
    # --- S1: SRUM integration skeleton (DISABLED). Kept apart from KitFiles / KitStrictDirs on purpose: SRUM files are
    # never listed, read, hashed or started by this build, and their presence or absence never affects modes 1 / 2 / 3.
    # S2 extension points (to be filled only by an owner-approved change of this file, never from a settings file).
    # Values here are NOT an approval: Get-SrumIntegrationState returns runnable=$false whatever they hold.
    $script:SrumL4File='srum\Start-NikkeSrumImport.ps1'   # S2: entry of a pinned SRUM build (method B, ledger row 73)
    $script:SrumAllowRemovableOutput=$false              # S2: SRUM output on Fixed NTFS only; Removable NTFS (SRUM A contract U1-R3 / row 78, formal 01169486) waits for the enablement decision
    # S2-R02: the fixed executable set of ledger row 73 (a pinned manifest must hold exactly these four, nothing else).
    $script:SrumRequiredFiles=@('srum\Start-NikkeSrumImport.ps1','srum\NIKKE-B0-SrumPreserve.ps1','srum\analysis\NIKKE-SrumAnalysis.ps1','srum\NIKKE-SrumResultText.ps1')
    $script:SrumApprovedBuild=''        # approval id of a pinned SRUM build ('' = none)
    $script:SrumKitFiles=[ordered]@{}   # SRUM-only manifest of the four executables (relative path -> SHA-256), separate from KitFiles; E-RC1-FIX: no SRUM documents (owner decision)
    # PM-E-005-R1 (PM-PORTABLE-001 / PM-SRUMB-FUNCTION-001, J005 connection contract J5-R06): SRUM B lives INSIDE the kit (<kit>\srumb\, exactly
    # the four J-005 run files; no installer, no admin-only bin, no first setup). Only the acquisition entry is elevated (UAC). Production values
    # are empty -> SRUM B is never offered or started (enablement is a separate decision).
    $script:SrumBRequiredFiles=@('NIKKE-SrumVssAcquire.ps1','Start-SrumVssAcquire.ps1','Test-SrumVssHandoff.ps1','Invoke-SrumVssPrecheck.ps1')
    $script:SrumBApprovedBuild=''       # approval id of the pinned SRUM B build ('' = none)
    $script:SrumBBinFiles=[ordered]@{}  # the four J-005 run files in <kit>\srumb (name -> SHA-256); empty = none
    # D-P2 (owner decision pending): $false = SRUM B only for a same-account elevation (split administrator token + UAC consent policy);
    # $true would also offer it to a standard user (UAC credential prompt of another account). Fixed in this file, never from a setting.
    $script:SrumBAllowOtherCredential=$false
    $script:SrumBOutputRoot=''          # RUNTIME (J005 sec. 5): <system drive>\NIKKE_SRUM_ACQ_U<12 hex>, set only by Resolve-SrumBOutputRoot; never a build value
    # JACC2-R1: '' in every normal PREVIEW and product build. Only REVIEW-ONLY acceptance kits carry a label (set and checked by the builder's
    # fixed acceptance profiles); a label makes the launcher show the test-build notice and ask before anything else.
    $script:AcceptanceTestLabel=''
    # PM-E-012 (C-1 / C-2 / C-3, approval drafts EP_APPROVAL_DRAFTS sec. a-c): the ONLY build value that selects the -ExecutionPolicy of the three SRUM
    # child starts (SRUM A L4, SRUM B entry [UAC], SRUM B hand-off check). 'RemoteSigned' in every REVIEW-ONLY build; 'Bypass' (process scope only)
    # only in a build whose approved values are set (ACCEPTANCE now, PRODUCT after its own approval). Never from a setting / environment / argument.
    $script:SrumChildPolicy='RemoteSigned'
    $script:SrumBLast=$null; $script:SrumLastRun=$null
    $script:SrumBForce31=$false; $script:SrumBBaseExitCode=$null   # PM-E-007 (FA-04 / J final sec. 6): set only by modes 1 / 2 after this run's SRUM B step
    # PM-K-001 K-P01: 'none' (no SRUM B step in this run) | 'pre' (step entered, NO elevated start attempted) | 'start_attempted' (set right
    # BEFORE the elevated start; stays until the step has worked out the contract state) | 'ended' (SrumBRunContract = S0..S7).
    $script:SrumBRunPhase='none'; $script:SrumBRunContract=$null
    # PM-K-001 K-P02 (LOCK-1): fixed name, never from a setting / environment; no path, user name or SID in it. Local\ = this logon session
    # (GUI + CLI, two copies of the kit). Global\ is NOT used: any other account of the PC could create the name first and block this tool.
    # Known limit: another logon session (another user, a remote session) is not excluded; SRUM B keeps its own VSS pre-checks.
    $script:LockName='Local\NIKKE-DFIR-Toolkit-LOCK1-5b0e6f0c-7a41-4d58-9d0e-2c1f6f3a9b17'
    $script:LockHandle=$null; $script:LockPrevAbnormal=$false
    # PM-K-001 K-P03 (T-1): mode chosen in this run (none | 1 | 2 | 3 | S) and the case folder CREATED by this run (never a chosen old case).
    $script:RunMode='none'; $script:RunCaseDir=$null
    $script:FinalDone=$false; $script:FinalExit=$null; $script:FinalRecordLine=''; $script:FinalRecordStatus='not_attempted'
    $script:SreConnected=$false         # S4: kept for compatibility; the SRE gate is Get-SreIntegrationState (pins below)
    # RC1: SRE-5 product modules (kit srum\evaluation\, SRE5 spec sec. 7.5). Production values EMPTY -> SRE never imported or called.
    $script:SreModuleFiles=@('srum\evaluation\NIKKE-SrumEvaluation.psm1','srum\evaluation\NIKKE-SrumAdapter.psm1','srum\evaluation\NIKKE-SrumIo.psm1','srum\evaluation\NIKKE-SrumReport.psm1','srum\evaluation\NIKKE-SreProduct.psm1')
    $script:SreKitFiles=[ordered]@{}    # relative path -> SHA-256 of the five SRE-5 modules; empty = SRE not connected
    $script:SreRunDone=$false           # RC1 (review A1-S3): one SRE run per launcher process
    $script:CoreReportOutcome=$null     # PM-E-018 U-1: Core report of THIS run: $null = not run, 'not_completed', 'ok' (set only by Invoke-AnalysisFlow)
    $script:SrumState=$null             # set once by Invoke-DfirMain from Get-SrumIntegrationState
    $script:CaseNamePattern='^NIKKE_B0_\d{8}T\d{6}Z_[0-9a-f]{8}$'
    # --- L4 constants (unchanged) ---
    $script:DestFolderName='NIKKE_IR'
    $script:MaxDestinationLength=86     # C2a-01: the same limit as the collector (Test-DestinationLength); checked here so that another folder can be chosen at once
    $script:RecommendedFree=[long]8GB
    $script:MinimumFree=[long]512MB
    $script:MaxLauncherRoots=16
    $script:TargetNames=@('nikke_launcher','nikke_launcher_hmt','nikke_launcher_google','tbs_browser','intl_service','chrome')
    $script:CloudFolderPattern='^(OneDrive( - .*)?|Dropbox( \(.*\))?|Google Drive|GoogleDrive|マイドライブ|My Drive|iCloudDrive|iCloud Drive|Box|Box Sync|MEGA|MEGAsync|pCloud Drive|Nextcloud|ownCloud)$'
    # --- L4 discovery state (unchanged) ---
    $script:winDir=[Environment]::GetFolderPath('Windows')
    $script:sysRoot=[IO.Path]::GetPathRoot($script:winDir)
    $script:pf64=[Environment]::GetFolderPath('ProgramFiles')
    $script:pf86=[Environment]::GetFolderPath('ProgramFilesX86')
    $script:coverage=@{}
    $script:isAdmin=$false
    $script:profileRows=@()
    $script:discIssues=New-Object System.Collections.ArrayList
    $script:IncludeOtherProfiles=$false
    $script:LauncherDir=@()
    # --- ACL review: principals that may read a report / evidence folder without a warning ---
    $me=''; try { $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch {}
    $script:CurrentUserSid=$me
    # SYSTEM, BUILTIN\Administrators, CREATOR OWNER, OWNER RIGHTS (+ the current user).
    $script:AclAllowedSids=@('S-1-5-18','S-1-5-32-544','S-1-3-0','S-1-3-4')
    $script:KitRoot=$PSScriptRoot
}

# ================================================================ L4 pure helpers (copied UNCHANGED from Start-NikkeB0.ps1 @ d3362c8)
function Get-Prop($Object,[string]$Name,$Default=$null) {
    if ($null -eq $Object) { return $Default }
    $p=$Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $Default }
    return $p.Value
}
function Format-Size([long]$Bytes) {
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes/1GB)) }
    return ('{0:N0} MB' -f ($Bytes/1MB))
}
function Get-DestinationChoices([object[]]$Drives,[string]$SystemRoot,[string[]]$LauncherRoots=@()) {
    $rows=New-Object System.Collections.ArrayList
    foreach($d in $Drives) {
        $name=[string]$d.Name; $type=''
        try { $type=[string]$d.DriveType } catch {}
        $row=[ordered]@{letter=$name.Substring(0,2); root=$name; ok=$false; reason=''; free=[long]0; format=''; label=''; low=$false; removable=($type -eq 'Removable'); system=$name.Equals($SystemRoot,[StringComparison]::OrdinalIgnoreCase); sameLauncher=$false}
        foreach($l in @($LauncherRoots)) { if (-not [string]::IsNullOrEmpty($l) -and $l.Length -ge 3 -and $l.Substring(0,3).Equals($name,[StringComparison]::OrdinalIgnoreCase)) { $row.sameLauncher=$true } }
        if ($type -eq 'Network') { $row.reason='ネットワークドライブには保存できません' }
        elseif ($type -eq 'CDRom') { $row.reason='CD/DVD ドライブには保存できません' }
        elseif ($type -ne 'Fixed' -and $type -ne 'Removable') { $row.reason='この種類のドライブには保存できません' }
        else {
            $ready=$false; try { $ready=[bool]$d.IsReady } catch {}
            if ($ready) {
                try { $row.format=[string]$d.DriveFormat } catch {}
                try { $row.free=[long]$d.AvailableFreeSpace } catch {}
                try { $row.label=[string]$d.VolumeLabel } catch {}
            }
            if (-not $ready) { $row.reason='使用できる状態ではありません（メディアが入っていない、ロックされている等）' }
            elseif ($row.format -ne 'NTFS' -and $row.format -ne 'ReFS') {
                $f=if($row.format){$row.format}else{'不明'}
                $row.reason=('形式が {0} のため使えません（NTFS 形式が必要です）' -f $f)
            }
            elseif ($row.free -lt $script:MinimumFree) { $row.reason=('空き容量が足りません（{0}）' -f (Format-Size $row.free)) }
            else { $row.ok=$true; $row.low=($row.free -lt $script:RecommendedFree) }
        }
        [void]$rows.Add([pscustomobject]$row)
    }
    return @($rows.ToArray())
}
function Get-DestinationRoot([string]$DriveRoot) {
    return [IO.Path]::Combine($DriveRoot,$script:DestFolderName)
}
function Test-DestinationFolder([string]$Selected,[string[]]$LauncherRoots=@()) {
    $fail={ param($m) [pscustomobject]@{ok=$false; dest=$null; reason=$m; system=$false; removable=$false; sameLauncher=$false; free=[long]0; low=$false} }
    if ([string]::IsNullOrWhiteSpace($Selected)) { return (& $fail 'フォルダが選択されませんでした') }
    if ($Selected.StartsWith('\\') -or $Selected.StartsWith('//') -or $Selected -notmatch '^[A-Za-z]:\\' -or -not (Test-LocalPathString $Selected)) {
        return (& $fail 'この PC 内のドライブ（C: や USB メモリなど）のフォルダを選んでください。ネットワーク上の場所には保存できません')
    }
    $n=$null
    try { $n=Normalize-Local $Selected 'DestinationRoot' } catch { return (& $fail 'このフォルダは使えません') }
    $root=[IO.Path]::GetPathRoot($n)
    if ($n.TrimEnd('\').Equals($root.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)) { $n=[IO.Path]::Combine($root,$script:DestFolderName) }
    if ($n.TrimEnd('\').Length -gt $script:MaxDestinationLength) {
        return (& $fail ('フォルダの場所（パス）が長すぎるため使えません（{0} 文字。{1} 文字まで使えます）。このままでは、重要な記録の一部を保存できなくなります。もっと短い場所（例：{2}）を選び直してください' -f $n.TrimEnd('\').Length,$script:MaxDestinationLength,[IO.Path]::Combine($root,$script:DestFolderName)))
    }
    $inside=New-Object System.Collections.ArrayList
    foreach($pair in @(@($env:USERPROFILE,'ユーザーフォルダ（デスクトップ、ドキュメント等）'),@($env:APPDATA,'AppData'),@($env:LOCALAPPDATA,'AppData'),@($env:TEMP,'一時フォルダ'),
                       @($script:winDir,'Windows フォルダ'),@($script:pf64,'Program Files'),@($script:pf86,'Program Files'))) {
        if (-not [string]::IsNullOrWhiteSpace($pair[0])) { try { if (Below $n ([IO.Path]::GetFullPath($pair[0]))) { [void]$inside.Add($pair[1]) } } catch {} }
    }
    if ($inside.Count -gt 0 -or $n -match '(?i)\\Users\\[^\\]+\\' -or $n -match '(?i)\\Users\\[^\\]+$') {
        return (& $fail ('{0}の中には保存できません（調査の対象になる場所のためです）。C:\NIKKE_IR や USB メモリなどを選んでください' -f $(if($inside.Count){$inside[0]}else{'ユーザーフォルダ'})))
    }
    foreach($l in @($LauncherRoots)) {
        if (-not [string]::IsNullOrEmpty($l) -and ((Below $n $l) -or (Below $l $n))) { return (& $fail 'NIKKE のフォルダの中（または NIKKE のフォルダを含む場所）には保存できません') }
    }
    if ($n -match '(?i)\\(?:NIKKE|NIKKE_GOOGLE|NIKKE_HMT|nikke_launcher|nikke_launcher_google|nikke_launcher_hmt)(?:\\|$)') {
        return (& $fail 'NIKKE のインストール先に見える名前のフォルダには保存できません')
    }
    $cloud=$false
    foreach($v in @($env:OneDrive,$env:OneDriveConsumer,$env:OneDriveCommercial)) { if (-not [string]::IsNullOrWhiteSpace($v)) { try { if (Below $n ([IO.Path]::GetFullPath($v))) { $cloud=$true } } catch {} } }
    foreach($part in ($n.Substring($root.Length) -split '\\')) { if ($part -match $script:CloudFolderPattern) { $cloud=$true } }
    if ($cloud) { return (& $fail 'クラウドと同期するフォルダ（OneDrive 等）の可能性があるため使えません。記録がインターネット上に自動でアップロードされるおそれがあります') }
    try { Check-NoReparse $n } catch { return (& $fail 'ショートカットのような特殊なフォルダ（ジャンクション等）を含むため使えません') }
    $d=[IO.DriveInfo]::new($root)
    $ready=$false; try { $ready=[bool]$d.IsReady } catch {}
    if (-not $ready) { return (& $fail 'このドライブは使用できる状態ではありません') }
    $fmt=''; try { $fmt=[string]$d.DriveFormat } catch {}
    if ($fmt -ne 'NTFS' -and $fmt -ne 'ReFS') { return (& $fail ('ドライブの形式が {0} のため使えません（NTFS 形式が必要です）' -f $(if($fmt){$fmt}else{'不明'}))) }
    $free=[long]0; try { $free=[long]$d.AvailableFreeSpace } catch {}
    if ($free -lt $script:MinimumFree) { return (& $fail ('空き容量が足りません（{0}）' -f (Format-Size $free))) }
    $same=$false; foreach($l in @($LauncherRoots)) { if (-not [string]::IsNullOrEmpty($l) -and $l.Length -ge 3 -and $l.Substring(0,3).Equals($root,[StringComparison]::OrdinalIgnoreCase)) { $same=$true } }
    return [pscustomobject]@{ok=$true; dest=$n; reason=''; system=$root.Equals($script:sysRoot,[StringComparison]::OrdinalIgnoreCase); removable=([string]$d.DriveType -eq 'Removable'); sameLauncher=$same; free=$free; low=($free -lt $script:RecommendedFree)}
}
function Test-ManualLauncherFolder([string]$Selected) {
    if ([string]::IsNullOrWhiteSpace($Selected)) { return [pscustomobject]@{ok=$false; dir=$null; reason='フォルダが選択されませんでした'} }
    if ($Selected.StartsWith('\\') -or $Selected.StartsWith('//') -or $Selected -notmatch '^[A-Za-z]:\\') {
        return [pscustomobject]@{ok=$false; dir=$null; reason='このコンピューター内のドライブ（C: や D: など）のフォルダを選んでください（ネットワーク上の場所は使えません）'}
    }
    $type=''
    try { $type=[string]([IO.DriveInfo]::new($Selected.Substring(0,3)).DriveType) } catch {}
    if ($type -ne 'Fixed' -and $type -ne 'Removable') {
        return [pscustomobject]@{ok=$false; dir=$null; reason='ネットワークドライブなど、このコンピューター内にないドライブは使えません'}
    }
    $n=$null
    try { $n=Normalize-Local $Selected 'LauncherDir' } catch { return [pscustomobject]@{ok=$false; dir=$null; reason='このフォルダは使えません'} }
    foreach($cand in @([IO.Path]::Combine($n,'Launcher'),$n)) {
        try { Check-NoReparse $cand } catch {
            return [pscustomobject]@{ok=$false; dir=$null; reason='ショートカット的な特殊フォルダ（ジャンクション等）を含むため使えません'}
        }
        if ([IO.Directory]::Exists([IO.Path]::Combine($cand,'intl_service')) -or [IO.Directory]::Exists([IO.Path]::Combine($cand,'log','tinyget'))) {
            return [pscustomobject]@{ok=$true; dir=$cand; reason=''}
        }
    }
    return [pscustomobject]@{ok=$false; dir=$null; reason='NIKKE の Launcher フォルダではないようです（中に intl_service や log\tinyget がありません）'}
}
function Get-LauncherRootStatus([string]$Dir) {
    $dbg=[IO.Path]::Combine($Dir,'intl_service','debug.log')
    $has=$false; $mtime=$null
    try { $has=[IO.File]::Exists($dbg); if ($has) { $mtime=[IO.File]::GetLastWriteTime($dbg) } } catch {}
    $tiny=$false; try { $tiny=[IO.Directory]::Exists([IO.Path]::Combine($Dir,'log','tinyget')) } catch {}
    return [pscustomobject]@{dir=$Dir; debug=$has; debugTime=$mtime; tinyget=$tiny}
}
function ConvertTo-PsLiteral([string]$Value) {
    return "'"+[Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Value)+"'"
}
function New-CollectorArguments([string]$CollectorPath,[string]$DestinationRoot,[string[]]$LauncherDirs=@(),[switch]$SystemVolume) {
    $cmd='& '+(ConvertTo-PsLiteral $CollectorPath)+' -DestinationRoot '+(ConvertTo-PsLiteral $DestinationRoot)
    $dirs=@($LauncherDirs | Where-Object { -not [string]::IsNullOrEmpty($_) })
    if ($dirs.Count -gt 0) { $cmd+=' -LauncherDir '+((@($dirs | ForEach-Object { ConvertTo-PsLiteral $_ })) -join ',') }
    if ($SystemVolume) { $cmd+=' -AllowSystemVolumeDestination' }
    $cmd+=' -IUnderstandSensitiveData'
    if ($cmd.Contains('"')) { throw 'Unexpected double quote in a path.' }
    return '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command "'+$cmd+'"'
}
function ConvertTo-CollectorLaunchArguments([string]$Arguments) {
    # EP-B1-R1 adapter (integrated launcher only; New-CollectorArguments above stays the unchanged L4 function).
    # Splits the L4 argument line into its powershell.exe option tokens and the -Command part, requires the options to be
    # EXACTLY -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned (one policy pair, nothing missing / duplicated /
    # abbreviated / extra) and a -Command part of the form  -Command "<no double quote>", then changes only the value
    # of that one pair to Bypass (process scope only). The -Command part is passed on byte-identical.
    # Returns the new line, or $null (= do not start the collector) for anything unexpected. The input is not modified.
    if ([string]::IsNullOrEmpty($Arguments)) { return $null }
    $sep=' -Command "'
    $i=$Arguments.IndexOf($sep,[StringComparison]::Ordinal)
    if ($i -le 0) { return $null }
    $head=$Arguments.Substring(0,$i); $tail=$Arguments.Substring($i)
    if (-not $tail.EndsWith('"') -or $tail.Length -le ($sep.Length+1)) { return $null }
    if ($tail.Substring($sep.Length,$tail.Length-$sep.Length-1).Contains('"')) { return $null }
    $expected=@('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned')
    $tokens=@($head.Split([char]' '))
    if ($tokens.Count -ne $expected.Count) { return $null }
    for ($k=0; $k -lt $expected.Count; $k++) { if (-not ([string]$tokens[$k]).Equals($expected[$k],[StringComparison]::Ordinal)) { return $null } }
    $out=[string[]]$tokens.Clone(); $out[3]='Bypass'
    return (($out -join ' ')+$tail)
}
function Get-B0Result($ExitCode,[int]$NewCaseCount,$Summary,[bool]$SummaryUnreadable,$EventRows=$null) {
    $notes=New-Object System.Collections.ArrayList
    $missing=New-Object System.Collections.ArrayList
    $covKeys=New-Object System.Collections.ArrayList
    $evBad=New-Object System.Collections.ArrayList
    $code=$null; if ($null -ne $ExitCode) { try { $code=[int]$ExitCode } catch {} }
    if ($null -eq $code -or ($code -ne 0 -and $code -ne 1)) { [void]$notes.Add('abnormal_exit') }
    $mk={ param($c) [pscustomobject]@{cls=$c; notes=@($notes.ToArray()); missing=@($missing.ToArray()); coverage=@($covKeys.ToArray()); events=@($evBad.ToArray())} }
    if ($NewCaseCount -gt 1) { [void]$notes.Add('multiple_cases'); return (& $mk 'FAILED') }
    if ($NewCaseCount -eq 0) {
        if ($code -eq 1) { return (& $mk 'NOT_STARTED') }
        [void]$notes.Add('no_case'); return (& $mk 'FAILED')
    }
    if ($SummaryUnreadable -or $null -eq $Summary) { [void]$notes.Add('no_summary'); return (& $mk 'FAILED') }
    $abortedRaw=Get-Prop $Summary 'collection_aborted' $null
    $aborted=-not ($abortedRaw -is [bool] -and $abortedRaw -eq $false)
    if ($code -eq 0 -and $aborted) { [void]$notes.Add('mismatch') }
    if ($code -eq 1 -and -not $aborted) { [void]$notes.Add('mismatch') }
    if ($aborted) { [void]$notes.Add('aborted') }
    # R3 F-01: the closing check also runs after an interruption; lost copies are reported for a run that stopped half-way, too (class unchanged)
    if ($code -ne 0 -or $aborted) { if ([string](Get-Prop $Summary 'close_check' '') -ceq 'problem_found' -or [long](Get-Prop $Summary 'copies_lost_or_changed' 0) -gt 0) { [void]$missing.Add('lost') }; return (& $mk 'FAILED') }
    $dbg=[long](Get-Prop $Summary 'launcher_debug_logs_copied' 0)
    $roots=[long](Get-Prop $Summary 'launcher_roots_found' 0)
    if ($dbg -le 0) { [void]$missing.Add('debug_log') }
    elseif ($dbg -lt $roots) { [void]$missing.Add('debug_some_roots') }
    if ([long](Get-Prop $Summary 'launcher_tinyget_files_copied' 0) -le 0) { [void]$missing.Add('tinyget') }
    if ([string](Get-Prop $Summary 'case_index_status' '') -ne 'complete') { [void]$missing.Add('case_index') }
    # C2a-03 / M-R05: the hash made for the case index was compared with the hash of the copy, and then presence + length were looked at; a missing /
    # unknown value is never taken as 'ok'
    $cc=[string](Get-Prop $Summary 'close_check' '')
    if ($cc -ceq 'problem_found' -or [long](Get-Prop $Summary 'copies_lost_or_changed' 0) -gt 0) { [void]$missing.Add('lost') } elseif ($cc -cne 'ok') { [void]$missing.Add('close_unchecked') }
    $ptl=[long](Get-Prop $Summary 'path_too_long_files' 0); if ($ptl -gt 0) { [void]$missing.Add('path_too_long') }   # C2a-01
    if (([long](Get-Prop $Summary 'failed_files' 1)-$ptl) -gt 0) { [void]$missing.Add('failed_files') }
    if ([bool](Get-Prop $Summary 'temp_folder_not_scanned' $false)) { [void]$missing.Add('temp_scope') }   # C2b-03
    if ([long](Get-Prop $Summary 'unstable_sources' 1) -gt 0) { [void]$missing.Add('unstable') }
    if ([long](Get-Prop $Summary 'security_product_blocked_files' 1) -gt 0) { [void]$missing.Add('av_blocked') }
    if ([bool](Get-Prop $Summary 'destination_space_exhausted' $true)) { [void]$missing.Add('space') }
    if ([bool](Get-Prop $Summary 'budget_truncation_confirmed' $true) -or [bool](Get-Prop $Summary 'budget_reached' $true)) { [void]$missing.Add('budget') }
    if ([long](Get-Prop $Summary 'skipped_files' 1) -gt 0) { [void]$missing.Add('skipped') }
    $cov=Get-Prop $Summary 'coverage' $null
    if ($null -eq $cov) { [void]$covKeys.Add('(coverage missing)') }
    else { foreach($p in $cov.PSObject.Properties) { if ([string]$p.Value -match '^(partial_|unsafe_)|^(unavailable|captured_truncated|requires_admin)$') { [void]$covKeys.Add(([string]$p.Name+'='+[string]$p.Value)) } } }
    if ($covKeys.Count -gt 0) { [void]$missing.Add('coverage') }
    if ($null -eq $EventRows) { [void]$evBad.Add('(event_log_coverage.json missing)') }
    else { foreach($e in @($EventRows)) { $st=[string](Get-Prop $e 'raw_export' ''); if ($st -ne 'saved' -and $st -ne 'disabled') { [void]$evBad.Add(([string](Get-Prop $e 'name' '?'))+' ('+$st+')') } } }
    if ($evBad.Count -gt 0) { [void]$missing.Add('event_logs') }
    $cls=if($missing.Count -gt 0){'PARTIAL'}else{'COMPLETED'}
    return (& $mk $cls)
}
function Get-FriendlyCoverage([string[]]$Keys) {
    $out=New-Object System.Collections.ArrayList
    foreach($k in @($Keys)) {
        $n=([string]$k).Split('=')[0]
        $label=if($n -match 'nikke_launcher'){'NIKKE のキャッシュ'}
               elseif($n -match '^chrome'){'Chrome の関連ファイル'}
               elseif($n -match '^(dns_cache|tcp|udp|processes|services|scheduled_tasks)$'){'PC の動作状況の一覧'}
               elseif($n -match '^temp_'){'一時フォルダの一覧'}
               elseif($n -match '^(com_registry|profile_index|registry|launcher_discovery_registry)$'){'Windows の設定情報'}
               elseif($n -eq '(coverage missing)'){'記録の一覧'}
               else{'その他の記録'}
        if (-not $out.Contains($label)) { [void]$out.Add($label) }
    }
    return @($out.ToArray())
}
function Get-FriendlyEventLogs([string[]]$Items) {
    $out=New-Object System.Collections.ArrayList
    foreach($i in @($Items)) {
        $n=([string]$i -replace '\s*\(.*\)$','')
        $label=if($n -eq 'System'){'システム'}elseif($n -eq 'Application'){'アプリケーション'}elseif($n -match 'Defender'){'Windows セキュリティ'}
               elseif($n -match 'PowerShell'){'PowerShell'}elseif($n -match 'DNS'){'DNS'}elseif($n -match 'Security'){'セキュリティ'}
               elseif($n -eq 'event_log_coverage.json missing' -or $i -match 'missing'){'イベントログの一覧'}else{$n}
        if (-not $out.Contains($label)) { [void]$out.Add($label) }
    }
    return @($out.ToArray())
}

# ================================================================ new pure helpers (U0.1)
function Get-FileSha256([string]$Path) {
    $s=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try { $h=[Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant() } finally { $h.Dispose() } }
    finally { $s.Dispose() }
}
function Test-KitIntegrity([string]$KitRoot,[switch]$CoreOnly) {
    # Every runtime file present with the pinned SHA-256; no extra file in core\ parser\ assess\ report\; no unknown
    # script/program file at the top level. Returns @{ok; problems=@(fixed codes)} (codes only, no paths).
    # P1-02: first, no reparse point on the kit path / kit folders / pinned files; otherwise nothing is read or hashed.
    if (-not (Test-KitNoReparse $KitRoot -CoreOnly:$CoreOnly)) { return [pscustomobject]@{ok=$false; problems=@('reparse')} }
    $problems=New-Object System.Collections.ArrayList
    foreach($rel in $script:KitFiles.Keys) {
        if ($CoreOnly -and $rel -eq $script:CollectorFile) { continue }
        $p=[IO.Path]::Combine($KitRoot,$rel)
        if (-not [IO.File]::Exists($p)) { [void]$problems.Add('missing:'+$rel); continue }
        $sha=''; try { $sha=Get-FileSha256 $p } catch { [void]$problems.Add('unreadable:'+$rel); continue }
        if ($sha -ne $script:KitFiles[$rel]) { [void]$problems.Add('hash:'+$rel) }
    }
    $known=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach($rel in $script:KitFiles.Keys) { [void]$known.Add($rel) }
    foreach($d in $script:KitStrictDirs) {
        $dp=[IO.Path]::Combine($KitRoot,$d)
        if (-not [IO.Directory]::Exists($dp)) { continue }
        foreach($f in [IO.Directory]::GetFiles($dp,'*',[IO.SearchOption]::AllDirectories)) {
            $rel=$f.Substring($KitRoot.TrimEnd('\').Length+1)
            if (-not $known.Contains($rel)) { [void]$problems.Add('extra:'+$rel) }
        }
    }
    if (-not $CoreOnly) {
        foreach($f in [IO.Directory]::GetFiles($KitRoot)) {
            $n=[IO.Path]::GetFileName($f)
            if ($known.Contains($n) -or ($script:KitTopAllowed -contains $n)) { continue }
            if ([IO.Path]::GetExtension($n) -match $script:KitTopCodeExt) { [void]$problems.Add('extra:'+$n) }
        }
    }
    return [pscustomobject]@{ok=($problems.Count -eq 0); problems=@($problems.ToArray())}
}
function ConvertFrom-TypedPath([string]$Text) {
    # C1b-06 (pure): a path copied in Explorer ("Copy as path") has ONE pair of double quotes around it. Only that outer pair (and outer blanks) is
    # removed; every check of the path itself runs afterwards on the result, unchanged. A quote anywhere else stays and is refused as before.
    $t=([string]$Text).Trim()
    if ($t.Length -ge 3 -and $t[0] -eq [char]34 -and $t[$t.Length-1] -eq [char]34) { $in=$t.Substring(1,$t.Length-2); if ($in.IndexOf([char]34) -lt 0) { return $in.Trim() } }
    return $t
}
function Test-PlainLocalPathString([string]$Path) {
    # String-only check (nothing is accessed): drive-letter absolute path, no UNC / device / ADS / wildcard / control char.
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Path.StartsWith('\\') -or $Path.StartsWith('//')) { return $false }
    if ($Path -notmatch '^[A-Za-z]:\\') { return $false }
    if ($Path.IndexOf(':',2) -ge 0) { return $false }
    if ($Path -match '[\x00-\x1f"*?<>|]') { return $false }
    if ($Path -match '(^|\\)\.\.?(\\|$)') { return $false }
    return $true
}
function Get-DriveTypeName([string]$Root) { try { return [string]([IO.DriveInfo]::new($Root).DriveType) } catch { return '' } }
function Get-DriveFormatName([string]$Root) {
    try { $d=[IO.DriveInfo]::new($Root); if (-not $d.IsReady) { return '' }; return [string]$d.DriveFormat } catch { return '' }
}
function Test-PathBelowOrSame([string]$Child,[string]$Parent) {
    if ([string]::IsNullOrEmpty($Child) -or [string]::IsNullOrEmpty($Parent)) { return $false }
    $c=$Child.TrimEnd('\'); $p=$Parent.TrimEnd('\')
    if ($c.Equals($p,[StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $c.StartsWith($p+'\',[StringComparison]::OrdinalIgnoreCase)
}
function Test-NoReparseOnPath([string]$Full) {
    # $true when no existing component of the path (from the drive root) is a reparse point. Attribute reads only.
    $cur=$Full.Substring(0,3)
    foreach($part in ($Full.Substring(3).Split([char]'\') | Where-Object { $_ -ne '' })) {
        $cur=[IO.Path]::Combine($cur,$part)
        if (-not [IO.File]::Exists($cur) -and -not [IO.Directory]::Exists($cur)) { break }
        if (([IO.File]::GetAttributes($cur) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
    }
    return $true
}
function Test-KitNoReparse([string]$KitRoot,[switch]$CoreOnly) {
    # P1-02: $true only when no component of the kit root path, of every folder below core\ parser\ assess\ report\
    # and of every pinned kit file is a reparse point (junction, symbolic link, mount point, cloud placeholder, ...).
    # Attribute reads and folder listings of non-reparse folders only; a reparse point is never followed. Fails closed.
    try {
        $root=[string]$KitRoot; if ($root.Length -gt 3) { $root=$root.TrimEnd('\') }
        if (-not (Test-PlainLocalPathString $root)) { return $false }
        if (-not (Test-NoReparseOnPath $root)) { return $false }
        foreach($rel in $script:KitFiles.Keys) {
            if ($CoreOnly -and $rel -eq $script:CollectorFile) { continue }
            if (-not (Test-NoReparseOnPath ([IO.Path]::Combine($root,$rel)))) { return $false }
        }
        $stack=New-Object System.Collections.Stack
        foreach($d in $script:KitStrictDirs) { $dp=[IO.Path]::Combine($root,$d); if ([IO.Directory]::Exists($dp)) { $stack.Push($dp) } }
        while ($stack.Count -gt 0) {
            $cur=$stack.Pop()
            if (([IO.File]::GetAttributes($cur) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
            foreach($sub in [IO.Directory]::GetDirectories($cur)) { $stack.Push($sub) }
        }
        return $true
    } catch { return $false }
}
function Get-OneDriveAccountFolders {
    # OD-1: UserFolder of each OneDrive account (personal "Personal", work / school "Business1", ...) from
    # HKCU\Software\Microsoft\OneDrive\Accounts. Registry READ only (OpenSubKey without write access); any error -> none.
    $list=New-Object System.Collections.ArrayList
    try {
        $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\OneDrive\Accounts',$false)
        if ($null -ne $k) {
            try {
                foreach($n in $k.GetSubKeyNames()) {
                    $s=$k.OpenSubKey($n,$false)
                    if ($null -ne $s) { try { $v=$s.GetValue('UserFolder',''); if ($v -is [string] -and $v -ne '') { [void]$list.Add($v) } } finally { $s.Close() } }
                }
            } finally { $k.Close() }
        }
    } catch {}
    return @($list.ToArray())
}
function Get-CloudSyncRoots {
    # OD-1: local roots of synchronised folders that can be identified reliably: OneDrive (environment variables
    # OneDrive / OneDriveConsumer / OneDriveCommercial + the accounts in HKCU). Other services (Dropbox, Google Drive,
    # iCloud Drive, Box, ...) are recognised only by their usual folder names (CloudFolderPattern, Test-CloudSyncPath).
    # Not complete: an empty result never means "verified not synchronised". No file access, no network.
    $roots=New-Object System.Collections.ArrayList
    $acct=@(); try { $acct=@(Get-OneDriveAccountFolders) } catch { $acct=@() }
    $cand=@(@($env:OneDrive,$env:OneDriveConsumer,$env:OneDriveCommercial)+$acct)
    foreach($c in $cand) {
        if ([string]::IsNullOrWhiteSpace([string]$c) -or -not (Test-PlainLocalPathString ([string]$c))) { continue }
        $full=$null; try { $full=[IO.Path]::GetFullPath([string]$c) } catch { continue }
        if ($full.Length -gt 3) { $full=$full.TrimEnd('\') }
        if (@($roots | Where-Object { $_.Equals($full,[StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) { [void]$roots.Add($full) }
    }
    return @($roots.ToArray())
}
function Test-CloudSyncPath([string]$Path,[string[]]$Roots) {
    # OD-1 (pure, string work only; the path need not exist): cloud=$true when the normalised path is a known sync root
    # or below one (directory boundary, case-insensitive), or when one of its folder names is a usual sync-service name.
    # cloud=$false only means "not recognised" (never "verified not synchronised"). Paths that are not plain local paths
    # are left to the existing checks (UNC / device / reparse refusals are not touched here).
    $r=[ordered]@{cloud=$false; by=''}
    if ([string]::IsNullOrWhiteSpace($Path)) { return [pscustomobject]$r }
    $s=$Path.Trim()
    if ($s -notmatch '^[A-Za-z]:\\') { return [pscustomobject]$r }
    $full=$null; try { $full=[IO.Path]::GetFullPath($s) } catch { return [pscustomobject]$r }
    if ($full.Length -gt 3) { $full=$full.TrimEnd('\') }
    foreach($root in @($Roots)) { if (-not [string]::IsNullOrEmpty($root) -and (Test-PathBelowOrSame $full $root)) { $r.cloud=$true; $r.by='root'; return [pscustomobject]$r } }
    if ($full.Length -gt 3) { foreach($part in ($full.Substring(3) -split '\\')) { if ($part -ne '' -and $part -match $script:CloudFolderPattern) { $r.cloud=$true; $r.by='name'; return [pscustomobject]$r } } }
    return [pscustomobject]$r
}
function Test-CloudPath([string]$Full) {
    # OD-1: same callers and meaning as before; now uses the shared detection (environment variables + OneDrive accounts
    # in HKCU, read only, + the unchanged folder-name pattern), i.e. a superset of the previous roots.
    return [bool](Test-CloudSyncPath $Full (Get-CloudSyncRoots)).cloud
}
function Confirm-KitCloudLocation {
    # OD-1: when THIS TOOL sits in a recognised sync folder: plain warning + explicit choice (Y = go on, anything else /
    # empty / end of input = stop). Going on changes nothing: every existing check (environment, reparse points, the
    # 14-file check, ACL, destinations) still follows and still stops on its own. If the detection itself fails, the
    # existing checks decide (no "not synchronised" claim is made). Returns $true = go on.
    $c=$null
    try { $c=Test-CloudSyncPath ([string]$script:KitRoot) (Get-CloudSyncRoots) } catch { return $true }
    if ($null -eq $c -or -not $c.cloud) { return $true }
    Say ''
    Say '■ ツールの置き場所についての注意' 'Yellow'
    Say '  このツールは、OneDrive などのクラウド同期フォルダに置かれているようです。' 'Yellow'
    Say '  同期によってファイルが変わったり消えたりして、安全に正しく動かないおそれがあります。' 'Yellow'
    Say '  同期されないフォルダ（この PC 内の自分用フォルダや USB メモリ）に展開し直すことをおすすめします。' 'Yellow'
    Say '  続けた場合も、ファイルの確認はすべて行い、問題があれば停止します。'
    $a=''
    try { $a=[string](Ask 'このまま続けますか？（Y=続ける / N=中止）' 'kit_cloud' @('N','Y')) } catch { $a='' }
    if ($a -match '^[Yy]$') { return $true }
    Say ''; Say '実行を中止しました。何も行っていません。'
    return $false
}
function Test-InsideAnyCase([string]$Full) {
    # Same marker walk as the Core CLI: the folder itself or any parent holds SUMMARY_SAFE_TO_SHARE.json or evidence_files.
    $d=$Full.TrimEnd('\')
    while (-not [string]::IsNullOrEmpty($d)) {
        if ([IO.File]::Exists([IO.Path]::Combine($d,'SUMMARY_SAFE_TO_SHARE.json')) -or [IO.Directory]::Exists([IO.Path]::Combine($d,'evidence_files'))) { return $true }
        $p=[IO.Path]::GetDirectoryName($d)
        if ([string]::IsNullOrEmpty($p) -or $p -eq $d) { break }
        $d=$p
    }
    return $false
}
function Test-LocalFolderCommon([string]$Selected,[string]$What) {
    # Shared first part of the case / report folder checks. UNC and device paths are refused from the string alone,
    # before anything is accessed (no network contact).
    $fail={ param($m) [pscustomobject]@{ok=$false; path=$null; reason=$m; removable=$false; format=''} }
    if ([string]::IsNullOrWhiteSpace($Selected)) { return (& $fail 'フォルダが選択されませんでした') }
    $s=$Selected.Trim()
    if (-not (Test-PlainLocalPathString $s)) { return (& $fail ('この PC 内のドライブ（C: や USB メモリなど）の{0}を選んでください。ネットワーク上の場所や特殊な形式のパスは使えません' -f $What)) }
    $type=Get-DriveTypeName $s.Substring(0,3)
    if ($type -ne 'Fixed' -and $type -ne 'Removable') { return (& $fail 'ネットワークドライブなど、この PC 内にないドライブは使えません') }
    $full=$null; try { $full=[IO.Path]::GetFullPath($s) } catch { return (& $fail 'このフォルダは使えません') }
    if (-not (Test-PlainLocalPathString $full)) { return (& $fail 'このフォルダは使えません') }
    if ($full.Length -gt 3) { $full=$full.TrimEnd('\') }
    if (-not [IO.Directory]::Exists($full)) { return (& $fail 'フォルダが見つかりません') }
    $noRp=$false; try { $noRp=Test-NoReparseOnPath $full } catch { $noRp=$false }
    if (-not $noRp) { return (& $fail 'ショートカットのような特殊なフォルダ（ジャンクション等）を含むため使えません') }
    return [pscustomobject]@{ok=$true; path=$full; reason=''; removable=($type -eq 'Removable'); format=(Get-DriveFormatName $full.Substring(0,3))}
}
function Test-CaseFolderInput([string]$Selected) {
    # Mode 3 pre-check only; the Core CLI / B0Case make the final decision about the case.
    $t=Test-LocalFolderCommon $Selected '調査記録フォルダ'
    if (-not $t.ok) { return $t }
    if ($t.path.Length -le 3) { return [pscustomobject]@{ok=$false; path=$null; reason='ドライブそのものではなく、NIKKE_B0_ で始まる記録フォルダを選んでください'; removable=$false; format=''} }
    if (-not [IO.File]::Exists([IO.Path]::Combine($t.path,'SUMMARY_SAFE_TO_SHARE.json'))) {
        return [pscustomobject]@{ok=$false; path=$null; reason='B0 の調査記録フォルダではないようです（NIKKE_B0_ で始まるフォルダそのものを選んでください）'; removable=$false; format=''}
    }
    return $t
}
function Test-ReportFolder([string]$Selected,[string]$CaseDir,[string]$KitRoot) {
    $t=Test-LocalFolderCommon $Selected 'フォルダ'
    if (-not $t.ok) { return $t }
    $fail={ param($m) [pscustomobject]@{ok=$false; path=$null; reason=$m; removable=$false; format=''} }
    if ($t.format -ne 'NTFS' -and $t.format -ne 'ReFS') {
        return (& $fail ('このドライブの形式（{0}）では、ほかの人が読めないように保護されているかを確認できないため使えません（NTFS 形式のドライブを選んでください）' -f $(if($t.format){$t.format}else{'不明'})))
    }
    if (-not [string]::IsNullOrEmpty($CaseDir) -and (Test-PathBelowOrSame $t.path $CaseDir)) { return (& $fail '調査記録フォルダの中には保存できません。記録フォルダの外のフォルダを選んでください') }
    if (Test-InsideAnyCase $t.path) { return (& $fail '調査記録フォルダ（NIKKE_B0_ で始まるフォルダ）の中には保存できません') }
    if (-not [string]::IsNullOrEmpty($KitRoot) -and (Test-PathBelowOrSame $t.path $KitRoot)) { return (& $fail 'このツールのフォルダの中には保存できません') }
    if (Test-CloudPath $t.path) { return (& $fail 'クラウドと同期するフォルダ（OneDrive 等）の可能性があるため使えません。レポートがインターネット上に自動でアップロードされるおそれがあります') }
    return $t
}
function Get-SidLabel([string]$Sid) {
    switch ($Sid) {
        'S-1-1-0'      { return 'Everyone（すべての人）' }
        'S-1-5-11'     { return 'Authenticated Users（この PC にサインインできるすべての人）' }
        'S-1-5-32-545' { return 'Users（この PC のすべてのユーザー）' }
        'S-1-5-32-546' { return 'Guests（ゲスト）' }
        'S-1-5-4'      { return 'INTERACTIVE（この PC にサインインした人）' }
        'S-1-5-7'      { return 'ANONYMOUS（匿名）' }
        'S-1-5-2'      { return 'NETWORK（ネットワーク経由の利用者）' }
        'S-1-15-2-1'   { return 'ALL APPLICATION PACKAGES（アプリ）' }
    }
    return 'ほかのユーザーまたはグループ'
}
function Get-FolderSecurity([string]$Path) {
    # Read-only. SIDs are never translated to names (a translation can contact a domain controller).
    return [IO.Directory]::GetAccessControl($Path,[Security.AccessControl.AccessControlSections]'Access,Owner')
}
function Get-AclReview([string]$Path,[switch]$InheritableOnly) {
    # Limited, read-only review (not an effective-access engine). ok=$true only when: the ACL could be read, a DACL is
    # present, the owner is the current user / SYSTEM / Administrators, and no Allow entry gives read access (ReadData,
    # GENERIC_READ, GENERIC_ALL) or the right to change the permissions / owner (WRITE_DAC, WRITE_OWNER) to any other
    # principal. Deny entries are ignored (conservative).
    # Entries that apply to the folder itself or are inherited by new files are considered; with -InheritableOnly
    # (an existing parent of a folder not yet created), entries inherited by new subfolders or files are considered.
    $r=[ordered]@{ok=$false; readable=$false; ownerOk=$false; broad=@(); error=''}
    $sec=$null
    try { $sec=Get-FolderSecurity $Path } catch { $r.error='acl_unreadable'; return [pscustomobject]$r }
    if ($null -eq $sec) { $r.error='acl_unreadable'; return [pscustomobject]$r }
    $sddl=''; try { $sddl=[string]$sec.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access) } catch { $r.error='acl_unreadable'; return [pscustomobject]$r }
    if ($sddl -notmatch 'D:') { $r.error='no_dacl'; return [pscustomobject]$r }
    if ($sddl -match 'D:[A-Z]*NO_ACCESS_CONTROL') { $r.error='null_dacl'; return [pscustomobject]$r }
    $allowed=@($script:AclAllowedSids)+@($script:CurrentUserSid) | Where-Object { -not [string]::IsNullOrEmpty($_) }
    $rules=$null; $owner=''
    try {
        $o=$sec.GetOwner([Security.Principal.SecurityIdentifier]); if ($null -ne $o) { $owner=[string]$o.Value }
        $rules=$sec.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    } catch { $r.error='acl_unreadable'; return [pscustomobject]$r }
    $r.readable=$true
    $r.ownerOk=(@($allowed) -contains $owner) -and ($owner -ne 'S-1-3-0') -and ($owner -ne 'S-1-3-4')
    $broad=New-Object System.Collections.ArrayList
    foreach($rule in @($rules)) {
        if ([string]$rule.AccessControlType -ne 'Allow') { continue }
        $inh=[int]$rule.InheritanceFlags; $prop=[int]$rule.PropagationFlags
        $self=(($prop -band 2) -eq 0)          # not InheritOnly
        $files=(($inh -band 2) -ne 0)          # ObjectInherit
        $dirs=(($inh -band 1) -ne 0)           # ContainerInherit
        $relevant=if($InheritableOnly){ $files -or $dirs }else{ $self -or $files }
        if (-not $relevant) { continue }
        # ReadData/ListDirectory (0x1), GENERIC_ALL (0x10000000), GENERIC_READ (bit 31 = negative as Int32).
        $rv=[int]$rule.FileSystemRights
        $isRead=(($rv -band 0x1) -ne 0) -or (($rv -band 0x10000000) -ne 0) -or ($rv -lt 0)
        # P1-01: WRITE_DAC (0x40000) / WRITE_OWNER (0x80000) let that principal grant itself read access later.
        $canGrant=(($rv -band 0x000C0000) -ne 0)
        if (-not ($isRead -or $canGrant)) { continue }
        $sid=[string]$rule.IdentityReference.Value
        if (@($allowed) -contains $sid) { continue }
        $label=Get-SidLabel $sid
        if (-not $broad.Contains($label)) { [void]$broad.Add($label) }
    }
    $r.broad=@($broad.ToArray())
    $r.ok=($r.ownerOk -and $broad.Count -eq 0)
    return [pscustomobject]$r
}
function Get-NearestExistingFolder([string]$Full) {
    $d=$Full.TrimEnd('\')
    while (-not [string]::IsNullOrEmpty($d)) {
        if ([IO.Directory]::Exists($d)) { return $d }
        $p=[IO.Path]::GetDirectoryName($d)
        if ([string]::IsNullOrEmpty($p) -or $p -eq $d) { break }
        $d=$p
    }
    return $null
}
function Get-AnalysisGate($Collection) {
    # Decides whether the analysis may follow a collection (mode 1). The exit code alone never decides: the one new case
    # (found by comparing the case list before / after), its shape, a readable SUMMARY and the L4 class are all required.
    # action: proceed | consent (PARTIAL or verification file missing) | stop. reasons: fixed codes.
    $reasons=New-Object System.Collections.ArrayList
    $mk={ param($a) [pscustomobject]@{action=$a; reasons=@($reasons.ToArray())} }
    if ($null -eq $Collection -or -not [bool](Get-Prop $Collection 'started' $false)) { [void]$reasons.Add('not_started'); return (& $mk 'stop') }
    $newCount=[int](Get-Prop $Collection 'newCount' -1)
    $caseDir=[string](Get-Prop $Collection 'caseDir' '')
    $destRoot=[string](Get-Prop $Collection 'destRoot' '')
    if ($newCount -ne 1 -or [string]::IsNullOrEmpty($caseDir)) { [void]$reasons.Add('case_not_unique'); return (& $mk 'stop') }
    if (-not [bool](Get-Prop $Collection 'summaryReadable' $false)) { [void]$reasons.Add('no_summary'); return (& $mk 'stop') }
    $code=Get-Prop $Collection 'exitCode' $null
    if ($null -eq $code -or [int]$code -ne 0) { [void]$reasons.Add('exit_code'); return (& $mk 'stop') }
    $parent=[IO.Path]::GetDirectoryName($caseDir.TrimEnd('\'))
    $name=[IO.Path]::GetFileName($caseDir.TrimEnd('\'))
    if ([string]::IsNullOrEmpty($destRoot) -or -not ([string]$parent).Equals($destRoot.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase) -or $name -notmatch $script:CaseNamePattern) {
        [void]$reasons.Add('case_shape'); return (& $mk 'stop')
    }
    if (-not [bool](Get-Prop $Collection 'caseLocationOk' $false)) { [void]$reasons.Add('case_location'); return (& $mk 'stop') }
    $cls=[string](Get-Prop $Collection 'cls' '')
    $action='stop'
    if ($cls -eq 'COMPLETED') { $action='proceed' }
    elseif ($cls -eq 'PARTIAL') { $action='consent'; [void]$reasons.Add('partial') }
    else { [void]$reasons.Add('collection_'+$cls.ToLowerInvariant()); return (& $mk 'stop') }
    if ([string]::IsNullOrEmpty([string](Get-Prop $Collection 'verification' ''))) { $action='consent'; [void]$reasons.Add('verification_missing') }
    return (& $mk $action)
}
function Test-CoreArgValue([string]$Value) {
    return ((Test-PlainLocalPathString $Value) -and -not $Value.EndsWith('\'))
}
function New-CoreArguments([string]$CorePath,[string]$CaseRoot,[string]$OutputPath) {
    # -File form: values reach the CLI as plain strings (never evaluated as code), so the CLI's exit code (0, 2-7) is
    # passed through. Each value is double-quoted; values with a double quote, control character or trailing backslash
    # are refused (they could change how the command line is split). No external hash option is ever added.
    foreach($v in @($CorePath,$CaseRoot,$OutputPath)) { if (-not (Test-CoreArgValue $v)) { throw 'CORE_ARG_REFUSED' } }
    if (-not $OutputPath.EndsWith('.md',[StringComparison]::OrdinalIgnoreCase)) { throw 'CORE_ARG_REFUSED' }
    # r1 (U-L11): no -ExecutionPolicy here. The child inherits the process policy of this guide (PSExecutionPolicyPreference,
    # set by the .cmd's -ExecutionPolicy Bypass since EP-B1-R1); this guide adds no policy setting of its own for Core.
    return ('-NoProfile -NonInteractive -File "{0}" -CaseRoot "{1}" -OutputPath "{2}"' -f $CorePath,$CaseRoot,$OutputPath)
}
function Get-CoreErrorCode([string]$StdErr) {
    # The CLI writes ONE fixed ASCII code to stderr. Anything else is not shown.
    $first=([string]$StdErr).Trim().Split("`n")[0].Trim()
    if ($first -cmatch '^[A-Z][A-Z0-9_]{2,60}( [A-Z][A-Z0-9_]{1,60})?$') { return $first }
    return ''
}
function Get-CoreOutcome($ExitCode,[bool]$ExistedBefore,[bool]$ExistsAfter,[long]$Length,[bool]$HasBom) {
    # Success only when the CLI returned 0 AND a NEW, non-empty UTF-8 (BOM) report file is there.
    $code=$null; if ($null -ne $ExitCode) { try { $code=[int]$ExitCode } catch {} }
    if ($null -eq $code) { return 'no_exit_code' }
    if ($code -ne 0) { return ('exit_'+$code) }
    if ($ExistedBefore) { return 'report_existed_before' }
    if (-not $ExistsAfter) { return 'report_missing' }
    if ($Length -le 3 -or -not $HasBom) { return 'report_invalid' }
    return 'ok'
}
function New-ReportFileName([string]$Folder,[DateTime]$Now) {
    $base='NIKKE_DFIR_調査レポート_'+$Now.ToString('yyyyMMdd_HHmmss')
    for($i=1; $i -le 99; $i++) {
        $n=if($i -eq 1){$base+'.md'}else{$base+'_'+$i+'.md'}
        $p=[IO.Path]::Combine($Folder,$n)
        if (-not [IO.File]::Exists($p) -and -not [IO.Directory]::Exists($p)) { return $p }
    }
    return $null
}

# ================================================================ GUI connection gui-v1 (PM-EI-GUI-UX-002)
# Used ONLY with -GuiProtocol 1 (the .cmd passes it only for its single fixed token --gui-v1). The console mode is unchanged.
# Launcher -> GUI: one JSON object per line on stdout, prefixed '@NIKKEGUI1 ', ASCII only (anything else as \uXXXX).
# GUI -> launcher: one JSON object per line on stdin (ASCII, at most GuiMaxLine characters), checked for v / seq / run / type / req /
# offered choice. Values from the GUI are data only: never run as code; folders and texts go through the SAME checks as the console input.
# Any fault (bad line, wrong id / type / choice / acknowledgement, duplicate key, EOF) makes the connection 'broken': every later question gets its safe
# (first) answer, so no new collection, analysis or SRUM acquisition / import can start. Work already started, its clean-up checks,
# the exit code (incl. 31) and the end record stay exactly as in the console mode. Nothing is killed or deleted.
# PM-EI-GUI-UX-003 GUI-R01: a .NET write to a closed pipe does NOT fail, so a written line proves nothing: every NEW start (collection, Core,
# SRUM A) and the SRUM B UAC notice wait for the GUI's acknowledgement (Confirm-DfirGuiNotice); without it nothing new is started.
$script:GuiMaxLine=65536
function ConvertTo-DfirJson($V) {
    if ($null -eq $V) { return 'null' }
    if ($V -is [bool]) { if ($V) { return 'true' }; return 'false' }
    if ($V -is [int] -or $V -is [long]) { return ([long]$V).ToString([Globalization.CultureInfo]::InvariantCulture) }
    if ($V -is [string] -or $V -is [char]) {
        $sb=New-Object Text.StringBuilder; [void]$sb.Append('"')
        foreach($ch in ([string]$V).ToCharArray()) {
            $c=[int]$ch
            if ($c -eq 34) { [void]$sb.Append('\"') } elseif ($c -eq 92) { [void]$sb.Append('\\') }
            elseif ($c -lt 32 -or $c -gt 126) { [void]$sb.Append(('\u{0:x4}' -f $c)) } else { [void]$sb.Append($ch) }
        }
        [void]$sb.Append('"'); return $sb.ToString()
    }
    if ($V -is [Collections.IDictionary]) { $p=New-Object Collections.ArrayList; foreach($k in $V.Keys) { [void]$p.Add((ConvertTo-DfirJson ([string]$k))+':'+(ConvertTo-DfirJson $V[$k])) }; return '{'+($p -join ',')+'}' }
    if ($V -is [Collections.IEnumerable]) { $p=New-Object Collections.ArrayList; foreach($x in $V) { [void]$p.Add((ConvertTo-DfirJson $x)) }; return '['+($p -join ',')+']' }
    return (ConvertTo-DfirJson ([string]$V))
}
function Set-DfirGuiBroken([string]$Why) { if (-not $script:GuiBroken) { $script:GuiBroken=$true; $script:GuiBrokenWhy=$Why } }
function Send-DfirGui([string]$Type,$Fields=$null) {
    if (-not $script:GuiMode -or $script:GuiBroken) { return $false }
    $script:GuiSeqOut++
    $m=[ordered]@{v=1; t=$Type; seq=$script:GuiSeqOut; run=[string]$script:GuiRunId}
    if ($null -ne $Fields) { foreach($k in @($Fields.Keys)) { $m[[string]$k]=$Fields[$k] } }
    try { [Console]::Out.WriteLine('@NIKKEGUI1 '+(ConvertTo-DfirJson $m)); [Console]::Out.Flush(); return $true }
    catch { Set-DfirGuiBroken 'write_failed'; return $false }
}
function Send-DfirMsg([string]$Text,[string]$Color) {
    $lv='info'
    switch -CaseSensitive ($Color) { 'Red' { $lv='error' } 'Yellow' { $lv='warn' } 'Cyan' { $lv='head' } 'Green' { $lv='ok' } 'DarkGray' { $lv='detail' } }
    [void](Send-DfirGui 'msg' ([ordered]@{level=$lv; text=[string]$Text}))
}
function Send-DfirStep([string]$Id,[string]$State) { if ($script:GuiMode) { [void](Send-DfirGui 'step' ([ordered]@{id=$Id; state=$State})) } }
function Send-DfirChild([string]$Kind,[string]$State,[string]$Window) { if ($script:GuiMode) { [void](Send-DfirGui 'child' ([ordered]@{kind=$Kind; state=$State; window=$Window})) } }
function Read-DfirGuiLine {
    # One line from stdin, at most GuiMaxLine characters, read character by character. $null = EOF / too long / read error (-> broken).
    if ($script:GuiBroken) { return $null }
    $sb=New-Object Text.StringBuilder
    try {
        while ($true) {
            $c=[Console]::In.Read()
            if ($c -lt 0) { Set-DfirGuiBroken 'eof'; return $null }
            if ($c -eq 10) { break }
            if ($c -eq 13) { continue }
            if ($sb.Length -ge $script:GuiMaxLine) { Set-DfirGuiBroken 'too_long'; return $null }
            [void]$sb.Append([char]$c)
        }
    } catch { Set-DfirGuiBroken 'read_failed'; return $null }
    return $sb.ToString()
}
function Get-DfirGuiField($O,[string]$Name) { $p=$O.PSObject.Properties[$Name]; if ($null -eq $p) { return $null }; return $p.Value }
function Read-DfirGuiMessage([string[]]$Types) {
    # The next GUI message: a printable-ASCII JSON object, v=1, the next seq, this run id and an expected type. Anything else -> broken, $null.
    $l=Read-DfirGuiLine; if ($null -eq $l) { return $null }
    if ($l -cnotmatch '^\{[\x20-\x7E]*\}$') { Set-DfirGuiBroken 'not_json'; return $null }
    $ks=@([regex]::Matches($l,'"((?:[^"\\]|\\.)*)"\s*:') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() })   # property names are case-insensitive in PowerShell
    if (@($ks | Where-Object { $_.Contains('\') }).Count -gt 0) { Set-DfirGuiBroken 'escaped_key'; return $null }   # review K P1-3: \u escapes in key names would defeat the duplicate check
    if (@($ks | Select-Object -Unique).Count -ne $ks.Count) { Set-DfirGuiBroken 'duplicate_key'; return $null }   # R-06: ConvertFrom-Json would keep the last value
    $o=$null; try { $o=ConvertFrom-Json $l } catch { $o=$null }
    if ($null -eq $o -or -not ($o -is [Management.Automation.PSCustomObject])) { Set-DfirGuiBroken 'bad_json'; return $null }
    $script:GuiSeqIn++
    $v=Get-DfirGuiField $o 'v'; if (-not ($v -is [int]) -or $v -ne 1) { Set-DfirGuiBroken 'bad_version'; return $null }
    $sq=Get-DfirGuiField $o 'seq'; if (-not ($sq -is [int]) -or $sq -ne $script:GuiSeqIn) { Set-DfirGuiBroken 'bad_seq'; return $null }
    $rn=Get-DfirGuiField $o 'run'; if (-not ($rn -is [string]) -or $rn -cne [string]$script:GuiRunId) { Set-DfirGuiBroken 'bad_run'; return $null }
    $t=Get-DfirGuiField $o 't'; if (-not ($t -is [string]) -or $Types -cnotcontains $t) { Set-DfirGuiBroken 'bad_type'; return $null }
    return $o
}
function Request-DfirAnswer([string]$Kind,[string]$Id,[string[]]$Choices,[string[]]$Labels,[string]$Prompt) {
    # Kind ask: one of Choices (the console answer tokens; the FIRST one is the safe answer) | value: free text, 'Q' = cancelled |
    # path: a folder chosen in the GUI, $null = cancelled. A broken connection always gives the safe answer.
    $safe=$null; if ($Kind -ceq 'ask') { if (@($Choices).Count -gt 0) { $safe=[string]$Choices[0] } } elseif ($Kind -ceq 'value') { $safe='Q' }
    if ($script:GuiBroken) { return $safe }
    if ($Kind -ceq 'ask' -and @($Choices).Count -lt 1) { Set-DfirGuiBroken 'no_choices'; return $null }
    if ([string]$Id -cnotmatch '^[a-z][a-z0-9_]{1,40}$') { Set-DfirGuiBroken 'bad_id'; return $safe }
    $script:GuiReqN++; $req=$script:GuiReqN
    $f=[ordered]@{req=$req; id=$Id; prompt=[string]$Prompt}
    $t='ask_path'
    if ($Kind -ceq 'ask') { $t='ask'; $f.choices=@($Choices); $f.labels=@($Labels); $f.default=$safe } elseif ($Kind -ceq 'value') { $t='ask_value' }
    if (-not (Send-DfirGui $t $f)) { return $safe }
    $o=Read-DfirGuiMessage @('answer'); if ($null -eq $o) { return $safe }
    $rq=Get-DfirGuiField $o 'req'; if (-not ($rq -is [int]) -or $rq -ne $req) { Set-DfirGuiBroken 'bad_req'; return $safe }
    $ch=Get-DfirGuiField $o 'choice'; $val=Get-DfirGuiField $o 'value'
    if ($Kind -ceq 'ask') {
        if ($null -ne $val -or -not ($ch -is [string]) -or @($Choices) -cnotcontains $ch) { Set-DfirGuiBroken 'bad_choice'; return $safe }
        return $ch
    }
    if ($null -ne $ch) { if (($ch -is [string]) -and $ch -ceq 'cancel' -and $null -eq $val) { return $safe }; Set-DfirGuiBroken 'bad_choice'; return $safe }
    if (-not ($val -is [string]) -or $val.Length -lt 1 -or $val.Length -gt 1024 -or $val -match '[\x00-\x1F\x7F-\x9F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u180E\u2028\u2029]') { Set-DfirGuiBroken 'bad_value'; return $safe }
    return $val
}
function Confirm-DfirGuiNotice([string]$Type,$Fields) {
    # PM-EI-GUI-UX-003 GUI-R01: a notice the GUI must ACKNOWLEDGE (it shows the notice first). A write to a closed pipe does not fail in .NET,
    # so only the acknowledgement proves that the GUI is there and showed it. No / wrong acknowledgement or EOF -> broken, $false.
    if (-not $script:GuiMode) { return $true }
    if ($script:GuiBroken) { return $false }
    $script:GuiReqN++; $req=$script:GuiReqN
    $f=[ordered]@{req=$req}; foreach($k in @($Fields.Keys)) { $f[[string]$k]=$Fields[$k] }
    if (-not (Send-DfirGui $Type $f)) { return $false }
    $o=Read-DfirGuiMessage @('ack'); if ($null -eq $o) { return $false }
    $rq=Get-DfirGuiField $o 'req'; if (-not ($rq -is [int]) -or $rq -ne $req) { Set-DfirGuiBroken 'bad_ack'; return $false }
    return $true
}
function Test-DfirGuiMayStart([string]$Kind,[string]$Window) {
    # PM-EI-GUI-UX-003 GUI-R01: in the GUI mode a NEW process (collection, Core, SRUM A) starts only after the GUI acknowledged this start notice.
    # Residual (stated in the report): the GUI may end after its acknowledgement and before the start; the next question then gets EOF (safe).
    return (Confirm-DfirGuiNotice 'start' ([ordered]@{kind=$Kind; window=$Window}))
}
function Request-DfirPath([string]$Id,[string]$Prompt='') {
    $r=Request-DfirAnswer 'path' $Id @() @() $Prompt
    if ($null -eq $r) { return $null }
    return (ConvertFrom-TypedPath ([string]$r))
}
function Start-DfirGuiSession {
    # Hello FIRST: before the token check, the lock or any read of user data. Nothing else happens until the GUI answers with this run id.
    $script:GuiRunId=[guid]::NewGuid().ToString('N')
    $b='product'
    if (-not [string]::IsNullOrEmpty([string]$script:AcceptanceTestLabel)) { $b='acceptance' } elseif (-not [string]::IsNullOrEmpty([string]$script:BuildNote)) { $b='review' }
    if (-not (Send-DfirGui 'hello' ([ordered]@{protocol=1; launcher_version=[string]$script:LauncherVersion; build=$b}))) { return $false }
    return ($null -ne (Read-DfirGuiMessage @('hello_ack')))
}
function Initialize-DfirGuiMode {
    # GUI mode: no console input can ever be waited for (Read-Host refuses; the .cmd also starts PowerShell with -NonInteractive), and every
    # host write becomes a 'msg' line instead of raw text on the protocol stream.
    $script:GuiMode=$true
    $script:ProgressPreference='SilentlyContinue'
    Set-Item -Path 'function:script:Read-Host' -Value { throw 'GUI_MODE_NO_CONSOLE_INPUT' }
    Set-Item -Path 'function:script:Write-Host' -Value { param([Parameter(Position=0)]$Object='',$ForegroundColor='',$BackgroundColor='',[switch]$NoNewline,$Separator=' ') Send-DfirMsg ([string]$Object) ([string]$ForegroundColor) }
}
function Get-DfirGuiSrumA {
    # Result fields of the SRUM A import of THIS run (fixed words only).
    $r=[ordered]@{ran=$false; import='not_run'; parser='n/a'; work_area='n/a'; partial=$false; sre='n/a'; reason='none'; reason_ja=''; next_ja=''; source_recheck='n/a'; preserved='n/a'}
    if (-not [bool]$script:GuiTrack.srumRan) { return $r }
    $r.ran=$true
    $o=$script:GuiTrack.srumOutcome
    if ($null -eq $o) { $r.import='unknown' }
    elseif ([bool](Get-Prop $o 'importComplete' $false)) { $r.import='complete' }
    elseif ((Get-Prop $o 'launcherExit' $null) -eq 30) { $r.import='not_started' }
    elseif ((Get-Prop $o 'code' $null) -eq 13 -and $null -ne $script:SrumLastRun -and @('l4_reported_parser_completed','l4_reported_parser_completed_work_area_left') -ccontains [string](Get-Prop (Get-Prop $script:SrumLastRun 'l7' $null) 'state' '')) { $r.import='partial' }   # C3b-03: imported and analysed, but the preserved set / its record is not complete
    elseif ([bool](Get-Prop $o 'running' $false)) { $r.import='unknown' }
    else { $r.import='failed' }
    $run=$script:SrumLastRun
    $l7=$null; if ($null -ne $run) { $l7=Get-Prop $run 'l7' $null; $r.partial=[bool](Get-Prop $run 'partial' $false) }
    $st=''; if ($null -ne $l7) { $st=[string](Get-Prop $l7 'state' '') }
    if (@('l4_reported_parser_completed','l4_reported_parser_completed_work_area_left') -ccontains $st) {
        $ps=[string](Get-Prop $l7 'parseStatus' '')
        $r.parser=$(if($ps -ceq 'parsed'){'parsed'}elseif($ps -ceq 'partially_parsed'){'partial'}else{'not_parsed'})
    } elseif ($st -ceq 'l4_reported_parser_failed') { $r.parser='failed' } else { $r.parser='unconfirmed' }
    $r.reason=[string]$script:GuiTrack.srumReason; if ([string]::IsNullOrEmpty($r.reason)) { $r.reason='none' }   # C3b-02
    $r.reason_ja=[string]$script:GuiTrack.srumReasonWhat; $r.next_ja=[string]$script:GuiTrack.srumReasonNext
    $r.source_recheck='unknown'; $r.preserved='unknown'
    if ($null -ne $l7) {
        $sr=[string](Get-Prop $l7 'sourceRecheck' 'unknown'); if (@('match','mismatch','not_performed') -ccontains $sr) { $r.source_recheck=$sr }   # C3b-01
        if (-not [string]::IsNullOrEmpty([string](Get-Prop $l7 'importStatus' ''))) { $r.preserved=$(if([string]$l7.importStatus -ceq 'completed' -and (Get-Prop $l7 'preservedSetComplete' $null) -eq $true){'complete'}else{'incomplete'}) }   # C3b-03
    }
    $r.work_area='unknown'
    if (@('l4_reported_parser_completed','l4_reported_parser_completed_work_area_left','l4_reported_parser_failed') -ccontains $st) {
        switch -CaseSensitive ([string](Get-Prop $l7 'workArea' '')) { 'cleaned' { $r.work_area='clean' } 'not_needed' { $r.work_area='clean' } 'residue' { $r.work_area='left' } 'pending' { $r.work_area='unconfirmed' } default { $r.work_area='unknown' } }
    }
    # an observed L4 exit 10 / 11 / 12 (or a start that did not happen) is before any analysis: no work area was made
    if ($null -ne $o -and (@(10,11,12) -contains (Get-Prop $o 'code' $null) -or (Get-Prop $o 'launcherExit' $null) -eq 30)) { $r.work_area='clean' }
    $sre=$null; if ($null -ne $run) { $sre=Get-Prop $run 'sre' $null }
    $ss=''; if ($null -ne $sre) { $ss=[string](Get-Prop $sre 'state' '') }
    if ($null -eq $sre) { $r.sre='not_run' } elseif ($ss -like 'evaluated_partial*') { $r.sre='evaluated_partial' } elseif ($ss -like 'evaluated*') { $r.sre='evaluated' } elseif ($ss -like 'not_evaluable*') { $r.sre='not_evaluable' } else { $r.sre='stopped' }
    return $r
}
function Send-DfirGuiFinal([int]$Exit) {
    # The structured result (fixed words, counters, booleans; folder paths only for opening them on this PC) and 'bye'. Never throws.
    try {
        $c=$script:GuiTrack.collect
        $col=[ordered]@{ran=$false; started=$false; cls='not_run'; case_confirmed=$false; dest=$null; problems=@()}
        if ($null -ne $c) {
            $col.ran=$true; $col.started=[bool](Get-Prop $c 'started' $false)
            $cl=[string](Get-Prop $c 'cls' '')
            if (-not $col.started -and [bool](Get-Prop $c 'cancelled' $false)) { $cl='CANCELLED' }
            if (@('COMPLETED','PARTIAL','FAILED','NOT_STARTED','CANCELLED') -cnotcontains $cl) { $cl='UNKNOWN' }
            $col.cls=$cl
            $col.case_confirmed=((-not [string]::IsNullOrEmpty([string](Get-Prop $c 'caseDir' ''))) -and [bool](Get-Prop $c 'summaryReadable' $false) -and [bool](Get-Prop $c 'caseLocationOk' $false))
            $col.dest=[string](Get-Prop $c 'destRoot' '')
            $col.problems=@(@(Get-Prop (Get-Prop $c 'result' $null) 'missing' @()) | Where-Object { $_ -is [string] -and $_ -cmatch '^[a-z_]{2,32}$' } | Select-Object -First 20)   # fixed words of Get-B0Result
        }
        $an=[string]$script:GuiTrack.analysis; if (@('not_run','declined','not_allowed','not_started','succeeded','failed') -cnotcontains $an) { $an='unknown' }
        $rep=$null; if ($an -ceq 'succeeded') { $rep=[string]$script:GuiTrack.report }
        $case=[string]$script:RunCaseDir; if ([string]::IsNullOrEmpty($case)) { $case=[string]$script:GuiTrack.caseDir }
        $sb=[string]$script:FinalSrumB; if (@('none','S0','S1','S2','S3','S4','S5','S6','S7') -cnotcontains $sb) { $sb='S7' }
        $res=[ordered]@{exit=$Exit; basic_exit=$script:FinalBase; mode=[string]$script:RunMode; collection=$col; case_dir=$case
            analysis=[ordered]@{state=$an; report=$rep; verdict=$(if($an -ceq 'succeeded' -and $null -ne $script:GuiTrack.verdict){[string]$script:GuiTrack.verdict.word}else{'none'}); verdict_ja=$(if($an -ceq 'succeeded' -and $null -ne $script:GuiTrack.verdict){[string]$script:GuiTrack.verdict.text}else{''}); report_warnings=$(if($an -ceq 'succeeded' -and $null -ne $script:GuiTrack.verdict){[bool]$script:GuiTrack.verdict.warnings}else{$false})}
            srumb=[ordered]@{state=$sb; cleanup=$(if(@('S2','S4','S6','S7') -ccontains $sb){'unconfirmed'}elseif($sb -ceq 'none'){'n/a'}else{'confirmed'})
                record=$(if([string]::IsNullOrEmpty([string]$script:GuiTrack.srumbRecord)){'none'}else{[string]$script:GuiTrack.srumbRecord}); codes=@(@($script:GuiTrack.srumbCodes) | Where-Object { $_ -is [string] -and $_ -cmatch '^[A-Z][A-Z0-9_]{2,63}$' } | Select-Object -First 17); lines_ja=@(@($script:GuiTrack.srumbLines) | Where-Object { $_ -is [string] -and $_.Length -gt 0 -and $_.Length -le 800 } | Select-Object -First 20)
                shadow=$(if($null -ne $script:GuiTrack.srumbIncident){[string]$script:GuiTrack.srumbIncident.cleanup}else{'n/a'}); preexisting=$(if($null -ne $script:GuiTrack.srumbIncident){[string]$script:GuiTrack.srumbIncident.preexisting}else{'n/a'})}
            srum_a=(Get-DfirGuiSrumA); final_record=[string]$script:FinalRecordStatus; prev_abnormal=[bool]$script:LockPrevAbnormal}
        [void](Send-DfirGui 'result' $res)
    } catch { [void](Send-DfirGui 'result' ([ordered]@{exit=$Exit; error='result_unavailable'})) }
    [void](Send-DfirGui 'bye' ([ordered]@{exit=$Exit}))
}
function Wait-DfirGuiClose {
    # PM-EI-GUI-UX-002 (review P1-1): with 13 / 31 a child may still run. As the console keeps the lock during its closing prompt, the GUI mode
    # keeps it until the GUI closes its side (EOF) after showing the result. Anything the GUI sends meanwhile is ignored; nothing is started.
    while ($null -ne (Read-DfirGuiLine)) { }
}

# ================================================================ console helpers (L4)
function Say([string]$Text='',[string]$Color='') {
    if ($script:GuiMode) { Send-DfirMsg $Text $Color; return }
    if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
}
function Ask([string]$Prompt,[string]$Id='',[string[]]$Choices=@(),[string[]]$Labels=@(),[switch]$Value) {
    # gui-v1: Id / Choices (console answer tokens, safe one FIRST) / -Value are used only in the GUI mode; the console mode ignores them.
    if ($script:GuiMode) { if ($Value) { return [string](Request-DfirAnswer 'value' $Id @() @() $Prompt) }; return [string](Request-DfirAnswer 'ask' $Id $Choices $Labels $Prompt) }
    Write-Host ''
    # C1b-03 (candidate): an answer typed with the IME on (1-3 full-width ASCII-range characters only, e.g. the full-width form of y) is no
    # longer read as "anything else = no / cancel": the SAME question is asked again with a hint. Nothing is converted and no check is
    # widened: only the half-width answers are accepted, exactly as before. A path can never consist of such characters only.
    while ($true) {
        $c1bAns=([string](Read-Host $Prompt)).Trim()
        if ($c1bAns.Length -ge 1 -and $c1bAns.Length -le 3 -and $c1bAns -cmatch '^[\uFF01-\uFF5E]+$') {
            Write-Host '  全角の文字で入力されています。日本語入力をオフ（半角）に切り替えて、もう一度入力してください。' -ForegroundColor Yellow
            continue
        }
        return $c1bAns
    }
}
function Wait-Close {
    # PM-K-001: every normal end comes through here. The final exit code is fixed, shown and recorded BEFORE the closing prompt; the lock is
    # released before the prompt too, except with 13 / 31 (a child may still run: kept until the last block). A prompt that cannot be read
    # changes nothing.
    [void](Complete-LauncherExit $false)
    if ($script:GuiMode) { return }   # gui-v1: the GUI shows the end; no closing prompt
    try { [void](Ask '[Enter] キーを押すと、このウィンドウを閉じます') } catch {}
}
function Test-ExceptionOfType($ErrorRecord,[Type]$Type) {
    # PM-K-001 (pure): $true when the exception of the record, or one of its inner exceptions, is of the given type.
    $e=$null; try { $e=$ErrorRecord.Exception } catch { $e=$null }
    $n=0
    while ($null -ne $e -and $n -lt 16) { if ($Type.IsInstanceOfType($e)) { return $true }; $e=$e.InnerException; $n++ }
    return $false
}
function Enter-DfirLock([string]$Name) {
    # PM-K-001 K-P02 (LOCK-1): named mutex, taken without waiting. state = acquired | acquired_abandoned (taken, but the earlier holder ended
    # without releasing it: its work may be unfinished) | busy (another launcher holds it) | denied (exists, this account may not open it:
    # another user's launcher, state not determinable) | error. Only 'acquired*' carries a handle. Taking the lock says nothing about whether
    # an earlier acquisition or its clean-up ended. Nothing is waited for, killed, deleted or repaired.
    $mk={ param($s,$h) [pscustomobject]@{state=$s; handle=$h} }
    if ([string]$Name -cnotmatch '^(Global|Local)\\[A-Za-z0-9._-]{8,120}$') { return (& $mk 'error' $null) }
    $m=$null
    try { $m=[Threading.Mutex]::new($false,$Name) }
    catch { if (Test-ExceptionOfType $_ ([UnauthorizedAccessException])) { return (& $mk 'denied' $null) }; return (& $mk 'error' $null) }
    if ($null -eq $m) { return (& $mk 'error' $null) }
    $got=$false; $ab=$false
    try { $got=[bool]$m.WaitOne(0) }
    catch { if (Test-ExceptionOfType $_ ([Threading.AbandonedMutexException])) { $got=$true; $ab=$true } else { try { $m.Dispose() } catch {}; return (& $mk 'error' $null) } }
    if (-not $got) { try { $m.Dispose() } catch {}; return (& $mk 'busy' $null) }
    if ($ab) { return (& $mk 'acquired_abandoned' $m) }
    return (& $mk 'acquired' $m)
}
function Exit-DfirLock($Handle) {
    # PM-K-001 K-P02: releases the lock of this process (same thread as Enter-DfirLock). Returns released | none | error (never throws).
    if ($null -eq $Handle) { return 'none' }
    $r='released'
    try { $Handle.ReleaseMutex() } catch { $r='error' }
    try { $Handle.Dispose() } catch {}
    return $r
}
function Show-LockStop([string]$State) {
    Say ''
    if ($State -ceq 'busy') { Say 'このツールが、この PC で既に動いています（別のウィンドウ、GUI から開いたウィンドウ、別の場所に展開したコピーを含みます）。同時には実行できないため、何もせずに終了します。' 'Red' }
    elseif ($State -ceq 'denied') { Say 'この PC の別の利用者がこのツールを実行しているか、実行中かどうかを確認できないため、安全のため、何もせずに終了します。' 'Red' }
    else { Say 'このツールがほかに動いていないことを確認できないため、安全のため、何もせずに終了します。' 'Red' }
    Say $(if($script:GuiMode){'  ・先に開いているこのツールの画面（GUI の画面や、案内のウィンドウ）が閉じたことと、SRUM の取得のウィンドウが閉じたことを確かめてから、起動し直してください。'}else{'  ・先に開いているこのツールのウィンドウが閉じたこと（最後の確認で Enter キーを押して閉じたこと）と、SRUM の取得のウィンドウが閉じたことを確かめてから、起動し直してください。'}) 'Red'
    Say '  ・ほかにウィンドウが見当たらないのにこの表示が出る場合は、起動を繰り返さず、PC をそのままにして、詳しい人や専門家に相談してください。サインアウトや再起動は、この表示を消すためには行わないでください（PC に残っている調査に必要な記録が失われることがあります）。' 'Red'
    Say '  ・このツールは、ほかのウィンドウや処理を止めたり、シャドウコピーや記録を削除したりしません。あなたも手で削除しないでください。' 'Red'
}
function Get-LauncherFinalState($ExitCode,[string]$Phase,$Contract,[bool]$Force31,$StoredBase,[bool]$Exception) {
    # PM-K-001 K-P01 (PURE): the final launcher exit code from the values this launcher kept itself.
    #   srumb: none (no SRUM B step in this run) | S0..S7. Phase 'pre' = the step was entered and no elevated start was attempted -> S0;
    #   'start_attempted' = the elevated start was attempted and the result was never worked out -> S7; 'ended' -> the contract state
    #   (anything that is not S0..S7 -> S7); an unknown phase -> S7. Force31 (PM-E-007: S2 / S4 / S6 / S7, or an unexpected error inside
    #   the SRUM B step) with a confirmed-looking state -> S7. This keeps the PM-E-007 contract (sec. 1: "no result = unexpected error of
    #   the SRUM B processing -> S7") also for an error BEFORE the elevated start was attempted (phase 'pre'): reported as S7 / 31 although
    #   no elevated process was started (over-reporting on the safe side; internal review R1-02, decision left to the coordinator).
    #   exit: 31 when srumb is S2 / S4 / S6 / S7 or the code already is 31; else 13 for an exception or a code that is not a real [int];
    #   else the code. base: the stored basic value when Complete-SrumBExitCode kept one; else 13 for an exception; else the code.
    #   S0 / S1 / S3 / S5 / none never make a 31 here (confirmed not started / refused before the acquisition / clean-up confirmed).
    $st='S7'
    if ($Phase -ceq 'none') { $st='none' } elseif ($Phase -ceq 'pre') { $st='S0' }
    elseif ($Phase -ceq 'ended' -and @('S0','S1','S2','S3','S4','S5','S6','S7') -ccontains [string]$Contract) { $st=[string]$Contract }
    if ($Force31 -and @('S2','S4','S6','S7') -cnotcontains $st) { $st='S7' }
    $code=$null; if ($ExitCode -is [int]) { $code=[int]$ExitCode }
    $own=$code; if ($Exception -or $null -eq $code) { $own=13 }
    $base=$own; if ($StoredBase -is [int]) { $base=[int]$StoredBase }
    $exit=$own
    if ((@('S2','S4','S6','S7') -ccontains $st) -or ($code -eq 31)) { $exit=31 }
    if ($exit -ne 31) { $base=$exit }
    return [pscustomobject]@{exit=[int]$exit; base=[int]$base; srumb=$st; end=$(if($Exception){'exception'}else{'normal'})}
}
function Get-LauncherExitRecordLine($LauncherExit,$BaseExit,[string]$SrumB,[string]$Mode,[string]$End,[DateTime]$Utc) {
    # PM-K-001 K-P03 (PURE, allowlist by construction): one fixed line. Integers, fixed words and a UTC time only; anything else -> 'unknown'.
    # launcher_exit = the exit code this launcher decided at its end ('none' = the end was not reached: interrupted); it is not the code of
    # the .cmd, of the window or of any child. base_exit = the basic investigation's value. No path, name, SID or free text.
    $int={ param($v) if ($v -is [int]) { return ([int]$v).ToString([Globalization.CultureInfo]::InvariantCulture) }; if ([string]$v -ceq 'none') { return 'none' }; return 'unknown' }
    $s='unknown'; if (@('none','S0','S1','S2','S3','S4','S5','S6','S7') -ccontains $SrumB) { $s=$SrumB }
    $m='unknown'; if (@('none','1','2','3','S') -ccontains $Mode) { $m=$Mode }
    $e='unknown'; if (@('normal','exception','interrupted') -ccontains $End) { $e=$End }
    $u='unknown'; try { if ($Utc.Kind -eq [DateTimeKind]::Utc) { $u=$Utc.ToString('yyyy-MM-dd\THH:mm:ss\Z',[Globalization.CultureInfo]::InvariantCulture) } } catch { $u='unknown' }
    return ('nikke_dfir_exit_record=1; launcher_exit={0}; base_exit={1}; srumb_state={2}; mode={3}; end={4}; utc={5}' -f (& $int $LauncherExit),(& $int $BaseExit),$s,$m,$e,$u)
}
function Write-LauncherExitRecord([string]$CaseDir,[string]$Line) {
    # PM-K-001 K-P03: <case>_launcher_exit.txt NEXT TO the case folder that THIS run created (never inside it, never for a chosen old case),
    # created new with one ASCII line (the same create-new rule as the L4 verification file). Returns written | no_destination (no case of
    # this run / shape / not a plain existing folder) | exists (never overwritten or appended) | write_failed. Nothing else is touched.
    $path=$null
    try {
        if ([string]::IsNullOrEmpty($CaseDir)) { return 'no_destination' }
        $c=$CaseDir.TrimEnd('\')
        if ([IO.Path]::GetFileName($c) -cnotmatch $script:CaseNamePattern) { return 'no_destination' }
        if ($Line -cnotmatch '^[A-Za-z0-9_=;:. \-]{1,240}$') { return 'write_failed' }
        $okDir=$false; try { $okDir=[IO.Directory]::Exists($c) -and (Test-NoReparseOnPath $c) } catch { $okDir=$false }
        if (-not $okDir) { return 'no_destination' }
        $path=$c+'_launcher_exit.txt'
        if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { return 'exists' }
    } catch { return 'write_failed' }
    $fs=$null
    try {
        $fs=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $b=[Text.Encoding]::ASCII.GetBytes($Line+"`r`n")
        $fs.Write($b,0,$b.Length); $fs.Flush()
        return 'written'
    } catch { return 'write_failed' } finally { if ($fs) { try { $fs.Dispose() } catch {} } }
}
function Complete-LauncherExit([bool]$Exception,[bool]$Interrupted=$false) {
    # PM-K-001 (K-P01 / K-P03 / K-P02): done ONCE per run (the first call decides). Works out the final exit code from the kept state,
    # shows the end record, saves it when this run has a case of its own, releases the lock. Never throws. Returns the final exit code.
    if ([bool]$script:FinalDone) { return $script:FinalExit }
    $script:FinalDone=$true
    $f=$null
    try { $f=Get-LauncherFinalState $script:ExitCode ([string]$script:SrumBRunPhase) $script:SrumBRunContract ([bool]$script:SrumBForce31) $script:SrumBBaseExitCode $Exception }
    catch { $f=[pscustomobject]@{exit=31; base=13; srumb='S7'; end='exception'} }   # the state itself is unusable: never a confirmed end
    $script:FinalExit=[int]$f.exit; $script:ExitCode=[int]$f.exit; $script:FinalBase=[int]$f.base; $script:FinalSrumB=[string]$f.srumb
    $le=$f.exit; $en=[string]$f.end; if ($Interrupted) { $le='none'; $en='interrupted' }
    try { $script:FinalRecordLine=[string](Get-LauncherExitRecordLine $le $f.base ([string]$f.srumb) ([string]$script:RunMode) $en ([DateTime]::UtcNow)) } catch { $script:FinalRecordLine='' }
    if (-not [string]::IsNullOrEmpty($script:FinalRecordLine)) { try { $script:FinalRecordStatus=[string](Write-LauncherExitRecord ([string]$script:RunCaseDir) $script:FinalRecordLine) } catch { $script:FinalRecordStatus='write_failed' } }
    else { $script:FinalRecordStatus='write_failed' }
    # review D: with 13 / 31 a child (collector, Core, SRUM window) may still be running -> the lock is kept while the closing prompt is shown
    # and released by the last block of this file; every other end releases it here, before the prompt.
    if (@(13,31) -notcontains [int]$f.exit -and -not $Interrupted) { try { [void](Exit-DfirLock $script:LockHandle) } catch {}; $script:LockHandle=$null }
    if ($Interrupted) { return $script:FinalExit }   # no output while the host is stopping
    try {
        # internal review R1-01: only for an unconfirmed SRUM B state of THIS run (never for a 31 of [S] that is about the SRUM A import alone)
        if ($f.exit -eq 31 -and (@('S2','S4','S6','S7') -ccontains [string]$f.srumb) -and ($Exception -or -not ($script:SrumBBaseExitCode -is [int]))) {
            Say ''
            if ([string]$script:RunMode -ceq 'S') { Say '  ※ SRUM の取得が始まっていた可能性があり、後処理（シャドウコピーの削除など）が終わったことを確認できていません。SRUM のウィンドウが開いている場合は、閉じるまで待ってください。シャドウコピーは手で削除せず、もう一度 SRUM を取得する前に、詳しい人に相談してください。（サポート情報：このツールの終了コード 31）' 'Yellow' }   # C1b-05: [S] runs no basic investigation, so no basic code there
            else {
            Say ('  ※ SRUM の取得が始まっていた可能性があり、後処理（シャドウコピーの削除など）が終わったことを確認できていません。SRUM のウィンドウが開いている場合は、閉じるまで待ってください。シャドウコピーは手で削除せず、もう一度 SRUM を取得する前に、詳しい人に相談してください。（サポート情報：このツールの終了コード 31、基本の調査の終了コード {0}）' -f $f.base) 'Yellow'   # D2 UAT-UX-002/003: codes moved to the end
            }
        }
        Say ''
        Say '■ サポート情報：終了の記録（相談するときは、この 1 行をそのまま伝えてください）' 'Cyan'
        Say ('  {0}' -f $script:FinalRecordLine)
        switch -CaseSensitive ([string]$script:FinalRecordStatus) {
            'written'        { Say ('  この 1 行を、記録フォルダの隣のファイルに保存しました：{0}_launcher_exit.txt' -f [IO.Path]::GetFileName(([string]$script:RunCaseDir).TrimEnd('\'))) }
            'no_destination' { Say '  今回の起動では新しい記録フォルダを確認できていないため、この 1 行はファイルに保存していません（画面の表示だけです）。' }
            'exists'         { Say '  同じ名前のファイルが既にあるため、この 1 行はファイルに保存していません（上書きしません）。' 'Yellow' }
            default          { Say '  この 1 行をファイルに保存できませんでした（画面の表示だけです）。' 'Yellow' }
        }
        Say '  ・この 1 行は、相談を受ける人が使う技術的な記録（終了コードなど）です。感染の有無の判定ではありません。'   # D2 UAT-UX-002/003: the note on a missing file stays in README_FIRST
        if (@('S2','S4','S6','S7') -ccontains [string]$f.srumb) { Say '  ・srumb_state が S2／S4／S6／S7 のときは、SRUM の取得の後処理が終わったことを確認できていません。この記録が残っていても、解消されたという意味ではありません。' 'Yellow' }
    } catch {}
    return $script:FinalExit
}
function Get-RunningTargetNames {
    $hits=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach($p in [Diagnostics.Process]::GetProcesses()) {
        try { if ($script:TargetNames -contains $p.ProcessName) { [void]$hits.Add($p.ProcessName.ToLowerInvariant()) } } catch {} finally { $p.Dispose() }
    }
    return @($hits)
}
function Get-CaseDirs([string]$Dest) {
    if (-not [IO.Directory]::Exists($Dest)) { return @() }
    return @([IO.Directory]::GetDirectories($Dest,'NIKKE_B0_*'))
}
function Get-CaseDirsChecked([string]$Dest) {
    # PM-E-008 K-FINAL-N01: the case folder listing with its outcome. ok=$true ONLY when the listing really happened:
    #   - $Dest exists, no component of its path is a reparse point and GetDirectories succeeded (exists=$true), or
    #   - $Dest does not exist (yet: the collector creates it), its parent folder exists and no component of the path is a reparse point.
    # Anything else (drive or parent gone, $Dest is a file, access denied, I/O error, reparse point) -> ok=$false = "not confirmed",
    # NEVER read as "no case folder". Read only.
    $r=[pscustomobject]@{ok=$false; exists=$false; dirs=@()}
    try {
        if ([string]::IsNullOrEmpty($Dest) -or $Dest.Length -lt 4) { return $r }
        if (-not (Test-NoReparseOnPath $Dest)) { return $r }
        if ([IO.Directory]::Exists($Dest)) {
            $d=@([IO.Directory]::GetDirectories($Dest,'NIKKE_B0_*'))
            $r.dirs=$d; $r.exists=$true; $r.ok=$true; return $r
        }
        if ([IO.File]::Exists($Dest)) { return $r }
        $parent=[IO.Path]::GetDirectoryName($Dest)
        if ([string]::IsNullOrEmpty($parent) -or -not [IO.Directory]::Exists($parent)) { return $r }
        # internal review A-04: "not there yet" only when the parent can really be listed and does not show the name (an entry that cannot be
        # seen through Exists, e.g. access denied, is never taken as absent)
        $leaf=[IO.Path]::GetFileName($Dest)
        if ([string]::IsNullOrEmpty($leaf) -or $leaf.IndexOfAny([char[]]'*?') -ge 0) { return $r }
        if (@([IO.Directory]::GetFileSystemEntries($parent,$leaf)).Count -ne 0) { return $r }
        $r.ok=$true; return $r
    } catch { return [pscustomobject]@{ok=$false; exists=$false; dirs=@()} }
}
function Get-LocalDrives { return @([IO.DriveInfo]::GetDrives()) }
function Load-CollectorDiscovery([string]$CollectorPath) {
    $tok=$null; $err=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($CollectorPath,[ref]$tok,[ref]$err)
    if ($err.Count -gt 0) { throw 'collector parse error' }
    foreach($n in @('Normalize-Local','Test-LocalReadyDrive','Test-LocalPathString','Below','Check-NoReparse','Get-UninstallEntries','Test-RegistryLauncherLocation','Get-RegistryLauncherCandidates','Resolve-LauncherDirs')) {
        $f=$ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n },$true)
        if ($null -eq $f) { throw ('collector function missing: '+$n) }
        . ([scriptblock]::Create($f.Extent.Text))
        Set-Item -Path ('function:script:'+$n) -Value (Get-Item ('function:'+$n)).ScriptBlock
    }
}
function Add-Issue([string]$Code,[string]$Scope,[string]$Detail) { [void]$script:discIssues.Add($Code) }
function Save-Json([string]$Relative,[object]$Value) { }
function Get-OwnerHwnd {
    $hwnd=0
    try { $hwnd=[int64][Diagnostics.Process]::GetCurrentProcess().MainWindowHandle } catch {}
    if ($hwnd -eq 0) {
        try {
            $pp=[int](Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID)).ParentProcessId
            $hwnd=[int64][Diagnostics.Process]::GetProcessById($pp).MainWindowHandle
        } catch {}
    }
    return $hwnd
}
function Select-FolderDialog([string]$Title,[int]$Flags) {
    $shell=New-Object -ComObject Shell.Application
    try {
        $f=$shell.BrowseForFolder([int](Get-OwnerHwnd),$Title,$Flags,17)
        if ($null -eq $f) { return $null }
        return [string]$f.Self.Path
    } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
}
function Select-LauncherFolderDialog { if ($script:GuiMode) { return (Request-DfirPath 'launcher_root') }; return (Select-FolderDialog 'NIKKE の Launcher フォルダ（またはその1つ上のフォルダ）を選んで「OK」を押してください。' 0x251) }
function Select-DestinationFolderDialog { if ($script:GuiMode) { return (Request-DfirPath 'dest') }; return (Select-FolderDialog '調査記録を保存するフォルダを選んで「OK」を押してください（「新しいフォルダーの作成」も使えます）。' 0x51) }
function Select-CaseFolderDialog { if ($script:GuiMode) { return (Request-DfirPath 'case') }; return (Select-FolderDialog '調査する記録フォルダ（NIKKE_B0_ で始まるフォルダ）を選んで「OK」を押してください。' 0x251) }
function Select-ReportFolderDialog { if ($script:GuiMode) { return (Request-DfirPath 'report_dir') }; return (Select-FolderDialog '調査レポートを保存するフォルダを選んで「OK」を押してください（「新しいフォルダーの作成」も使えます）。' 0x51) }
function Show-LauncherRoots([object[]]$Found,[object[]]$Added) {
    $all=@(@($Found)+@($Added) | Where-Object { $_ })
    foreach($d in $all) {
        $st=Get-LauncherRootStatus $d
        $tag=if(@($Added) -contains $d){'（追加）'}else{'（自動）'}
        Say ('    {0} {1}' -f $d,$tag)
        if ($st.debug) { Say ('        debug.log：あり（最終更新 {0:yyyy/MM/dd HH:mm}）  tinyget：{1}' -f $st.debugTime,$(if($st.tinyget){'あり'}else{'なし'})) }
        else { Say ('        debug.log：なし  tinyget：{0}' -f $(if($st.tinyget){'あり'}else{'なし'})) 'Yellow' }
    }
}
function Confirm-FixedDestination([string]$Letter,[bool]$Removable,[bool]$System,[bool]$SameLauncher) {
    if ($Removable -and -not $SameLauncher) { return $true }
    Say ''
    if ($SameLauncher) { Say ('【注意】{0} は NIKKE が入っているドライブと同じです。調査に必要な痕跡を上書きするおそれが特に大きくなります。' -f $Letter) 'Red' }
    if (-not $Removable) {
        $what=if($System){'Windows が入っているドライブ'}else{'PC の内蔵ドライブ（または外付けの固定ドライブ）'}
        Say ('【注意】{0} は{1}です。ここに保存すると、PC に残っている削除済みファイルの痕跡などが上書きされ、' -f $Letter,$what) 'Yellow'
        Say '  詳しい調査で使える情報が減る可能性があります。USB メモリなどの外付けドライブがあれば、そちらをおすすめします。' 'Yellow'
    }
    $a=Ask 'このまま保存しますか？（Y=保存する / N=選び直す）（Y/N）' 'dest_fixed' @('N','Y')
    return ($a -match '^[Yy]$')
}
function Write-VerificationRecord([string]$CaseDir,$Summary,[string]$Cls) {
    # L4 unchanged except launcher_version (U0.1-preview-r1 / base L4). Written NEXT TO the case folder, never inside it.
    $path=$CaseDir.TrimEnd('\')+'_verification.txt'
    $sumPath=[IO.Path]::Combine($CaseDir,'SUMMARY_SAFE_TO_SHARE.json')
    $sumSha=''; try { $sumSha=(Get-FileHash -LiteralPath $sumPath -Algorithm SHA256).Hash.ToLowerInvariant() } catch {}
    $lines=@('NIKKE B0 調査記録 - 検証情報（自動作成）',
             'このファイルは、保存した調査記録が後から変更されていないかを確認するための情報です。利用者が記録する必要はありません。',
             '同じドライブにあるため、このファイルだけで改変がないことを証明できるものではありません。厳密な確認が必要な場合は、技術者がこのファイルの写しを別の場所に保管してください。',
             '',
             ('case_folder='+[IO.Path]::GetFileName($CaseDir.TrimEnd('\'))),
             ('collector_version='+[string](Get-Prop $Summary 'collector_version' '')),
             ('collector_sha256='+([string](Get-Prop $Summary 'tool_sha256' '')).ToLowerInvariant()),
             ('launcher_version='+$script:LauncherVersion+' (base '+$script:L4Version+')'),
             ('result='+$Cls),
             ('collection_aborted='+[string](Get-Prop $Summary 'collection_aborted' '')),
             ('case_index_status='+[string](Get-Prop $Summary 'case_index_status' '')),
             ('case_index_sha256='+([string](Get-Prop $Summary 'case_index_sha256' '')).ToLowerInvariant()),
             ('summary_sha256='+$sumSha),
             ('recorded_utc='+[DateTime]::UtcNow.ToString('o')))
    $fs=$null
    try {
        $fs=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $b=[Text.UTF8Encoding]::new($true).GetPreamble()+[Text.Encoding]::UTF8.GetBytes(($lines -join "`r`n")+"`r`n")
        $fs.Write($b,0,$b.Length)
        return $path
    } catch { return $null } finally { if ($fs) { $fs.Dispose() } }
}
function Show-Result($Result,$Summary,[string]$CaseDir,[string]$Dest,$EventRows,[string]$VerificationFile) {
    # L4 unchanged.
    Say ''
    Say '================================================================'
    switch ($Result.cls) {
        'COMPLETED'   { Say ' 結果：調査記録の保存が完了しました' 'Green' }
        'PARTIAL'     { if (@($Result.missing) -contains 'lost') { Say ' 結果：保存した記録の一部が、保存の後に消えたか変わっています' 'Red' } else { Say ' 結果：調査記録を保存しましたが、一部の記録を保存できませんでした' 'Yellow' } }
        'FAILED'      { Say ' 結果：調査記録の保存が途中で止まりました' 'Red' }
        'NOT_STARTED' { Say ' 結果：調査記録の保存を開始できませんでした' 'Red' }
    }
    Say '================================================================'
    switch ($Result.cls) {
        'COMPLETED'   { Say '  収集処理　：最後まで終わりました'; Say '  記録の保存：主な記録を保存しました（保存の処理の結果です。感染の有無の判定ではありません）' }
        'PARTIAL'     { Say '  収集処理　：最後まで終わりました'; Say '  記録の保存：一部の記録を保存できませんでした（下の「問題」をご確認ください）' 'Yellow' }
        'FAILED'      { Say '  収集処理　：途中で止まりました' 'Red'; Say '  記録の保存：途中までの記録だけが保存されている可能性があります（保存されていない場合もあります）' 'Red' }
        'NOT_STARTED' { Say '  収集処理　：始める前に止まりました' 'Red'; Say '  記録の保存：何も保存されていません' 'Red' }
    }
    if ($Result.cls -eq 'NOT_STARTED') {
        Say ''
        Say '考えられる原因と対処：'
        Say '  ・「管理者として実行」で起動した → ふつうに（ダブルクリックで）、NIKKE を使っている Windows のユーザーで起動し直してください。'
        Say '  ・保存先に書き込めなかった → 別の保存先（USB メモリなど）を選んで、もう一度起動してください。'
        Say '  ・NIKKE や Chrome が途中で起動された → すべて閉じてから、もう一度起動してください。'
        Say '  ・セキュリティソフトや PC の設定に止められた、または PC の設定に不審な点が見つかった'
        Say '    → 設定を変えたり回避したりせず、PC をそのままにして、詳しい人や専門家に相談してください。'
    }
    if ($Result.cls -eq 'FAILED') {
        Say ''
        if ($Result.notes -contains 'abnormal_exit') { Say '  収集用のウィンドウが閉じられたなど、通常とは違う終わり方をしました。' 'Yellow' }
        elseif ($Result.notes -contains 'mismatch') { Say '  結果の確認で食い違いがありました。途中で止まったものとして扱ってください。' 'Yellow' }
        elseif ($Result.notes -contains 'multiple_cases') { Say '  保存先に新しい記録フォルダが複数あり、どれが今回の記録か判断できませんでした。' 'Yellow' }
        elseif ($Result.notes -contains 'no_case') { Say '  記録フォルダが見つかりませんでした。記録は保存されていない可能性があります。' 'Yellow' }
        elseif ($Result.notes -contains 'no_summary') { Say '  記録フォルダはありますが、保存が途中で止まっています。' 'Yellow' }
        else { Say '  Ctrl+C などで途中で止まりました。' 'Yellow' }
        Say '  必要であれば、もう一度起動して保存し直すことができます（前の記録は残ります）。'
    }
    if ($null -ne $Summary -and ($Result.cls -eq 'COMPLETED' -or $Result.cls -eq 'PARTIAL' -or $Result.cls -eq 'FAILED')) {
        $dbg=[long](Get-Prop $Summary 'launcher_debug_logs_copied' 0)
        $tiny=[long](Get-Prop $Summary 'launcher_tinyget_files_copied' 0)
        $roots=[long](Get-Prop $Summary 'launcher_roots_found' 0)
        $notFound='保存できませんでした（NIKKE のフォルダが見つからなかったため）'
        Say ''
        if ($dbg -gt 0) { Say ('  NIKKE の記録（debug.log）　　：保存しました{0}' -f $(if($roots -gt 1){'（'+$dbg+' か所分）'}else{''})) 'Green' }
        elseif ($roots -eq 0) { Say ('  NIKKE の記録（debug.log）　　：'+$notFound) 'Red' }
        else { Say '  NIKKE の記録（debug.log）　　：保存できませんでした（フォルダはありましたが、ファイルがないか、コピーできませんでした）' 'Red' }
        if ($tiny -gt 0) { Say '  NIKKE の通信記録（tinyget）：保存しました' 'Green' }
        elseif ($roots -eq 0) { Say ('  NIKKE の通信記録（tinyget）：'+$notFound) 'Red' }
        else { Say '  NIKKE の通信記録（tinyget）：保存できませんでした（フォルダがないか、コピーできませんでした）' 'Red' }
        $saved=@(@($EventRows) | Where-Object { $null -ne $_ -and [string](Get-Prop $_ 'raw_export' '') -eq 'saved' }).Count
        Say ('  NIKKE・Chrome 関連でコピーしたファイル：{0} 個' -f (Get-Prop $Summary 'files_copied' 0))
        if ($saved -gt 0) { Say ('  （このほかに、Windows の動作記録 {0} 種類と、PC の状態の一覧も保存しました）' -f $saved) }
        else { Say '  （このほかに、PC の状態の一覧も保存しました）' }
        if (($Result.cls -eq 'PARTIAL' -or $Result.cls -eq 'FAILED') -and @($Result.missing).Count -gt 0) {
            Say ''
            Say '■ 問題' 'Yellow'
            if (@($Result.missing) -contains 'lost') {
                Say ('  【重要】保存したファイルのうち {0} 個が、保存の処理の間に消えたか、内容が変わっています。この記録は、完全な写しではありません。' -f (Get-Prop $Summary 'copies_lost_or_changed' 0)) 'Red'
                if ([long](Get-Prop $Summary 'chrome_persistence_files_lost_or_changed' 0) -gt 0) { Say '    ・その中に、攻撃に関係する可能性がある、Chrome に関するファイルが含まれています。' 'Red' }
                Say '    ・セキュリティソフトが隔離した可能性があります。セキュリティソフトの履歴を確認してください（隔離されたファイルを元に戻したり、設定を変えたりしないでください）。' 'Red'
                Say '    ・この記録フォルダは消さないでください。駆除や初期化の前に、詳しい人や専門家に相談してください。' 'Red'
            }
            foreach($m in @($Result.missing)) {
                switch ($m) {
                    'debug_log'        { Say '  ・NIKKE の最も重要な記録（debug.log）を保存できませんでした。' 'Yellow' }
                    'debug_some_roots' { Say ('  ・NIKKE のフォルダが {0} か所見つかりましたが、debug.log を保存できたのは {1} か所だけです。' -f $roots,$dbg) 'Yellow' }
                    'tinyget'          { Say '  ・NIKKE の通信記録（tinyget）を保存できませんでした。' 'Yellow' }
                    'case_index'       { Say '  ・保存した記録を後で確認するための一覧を、完全には作れませんでした。' 'Yellow' }
                    'lost'             { }   # shown first, above
                    'close_unchecked'  { Say '  ・保存したファイルの内容・有無・大きさの確認を、保存の最後にすべては行えませんでした。' 'Yellow' }
                    'path_too_long'    { Say ('  ・保存先の場所（パス）が長すぎて、保存できなかったファイルがあります（{0} 個）。短い場所（例：C:\NIKKE_IR）を選んで、もう一度保存すると、保存できることがあります。' -f (Get-Prop $Summary 'path_too_long_files' 0)) 'Yellow' }
                    'temp_scope'       { Say '  ・一時フォルダ（Temp）のうち、調べられなかった場所があります。' 'Yellow' }
                    'failed_files'     { Say ('  ・コピーに失敗したファイルがあります（{0} 個）。読み取りを拒否された、使用中だったなどの可能性があります。' -f ([long](Get-Prop $Summary 'failed_files' 0)-[long](Get-Prop $Summary 'path_too_long_files' 0))) 'Yellow' }
                    'unstable'         { Say ('  ・コピー中に内容が変わったファイルがあります（{0} 個）。' -f (Get-Prop $Summary 'unstable_sources' 0)) 'Yellow' }
                    'av_blocked'       { Say ('  ・セキュリティソフトに読み取りを止められたファイルがあります（{0} 個）。元のファイルが隔離された可能性があるため、セキュリティソフトの履歴を確認してください。' -f (Get-Prop $Summary 'security_product_blocked_files' 0)) 'Yellow' }
                    'space'            { Say '  ・保存先の空き容量が足りないため、保存しなかったファイルがあります（入る大きさのファイルの保存は続けました）。空きの多い保存先で、もう一度保存すると、保存できることがあります。' 'Yellow' }
                    'budget'           { Say '  ・大きさ・数・時間の上限に達したため、保存しなかった記録があります。' 'Yellow' }
                    'skipped'          { Say ('  ・コピーしなかったファイルがあります（{0} 個。大きすぎるファイルや、安全のため除外した特殊なファイルなど）。' -f (Get-Prop $Summary 'skipped_files' 0)) 'Yellow' }
                    'coverage'         { Say ('  ・一部の記録を読み取れませんでした：{0}' -f ((Get-FriendlyCoverage @($Result.coverage)) -join '、')) 'Yellow' }
                    'event_logs'       { Say ('  ・Windows の動作記録（イベントログ）の一部を保存できませんでした：{0}' -f ((Get-FriendlyEventLogs @($Result.events)) -join '、')) 'Yellow' }
                }
            }
            Say '  詳しい内容は、保存先の private フォルダの記録ファイルに残っています。'
        }
    }
    Say ''
    if ($CaseDir) {
        Say ('保存先：{0}' -f $CaseDir) 'Cyan'
        if ($VerificationFile) { Say '  （あとで記録が変更されていないかを確認するための情報も、同じ場所に自動で保存しました）' }
    } elseif ($Dest) { Say ('保存先（予定）：{0}' -f $Dest) }
    Say ''
    Say '■ 大切な注意' 'Cyan'
    Say '  ・この画面の結果は、記録の保存についての結果です。ウイルス感染や情報流出の有無の判定ではありません。'   # D2 UAT-UX-005: mode 1 does make a verdict (in the report)
    Say '  ・「完了」は、保存の処理が最後まで終わったという意味です。PC にあるすべての記録を保存できたとは限りません。'
    Say '  ・保存した記録には、パスワードやログイン情報などが含まれる可能性があります。'
    Say '    インターネット上（AI サービス、SNS、クラウド等）にアップロードしたり、他人に渡したりしないでください。'
    Say '  ・USB メモリに保存した場合は、取り外して大切に保管してください。'
}

# ================================================================ process starters (thin; replaced by stubs in the synthetic tests)
function Start-CollectorProcess([string]$Arguments) {
    # L4 step 5 unchanged: own window, handle kept, wait; returns the exit code ($null if unreadable).
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell','v1.0','powershell.exe')
    $psi.Arguments=$Arguments
    $psi.UseShellExecute=$true
    $psi.WorkingDirectory=$script:KitRoot
    $proc=[Diagnostics.Process]::Start($psi)
    $null=$proc.Handle
    Send-DfirChild 'collector' 'started' 'own'
    Say ''
    Say '収集を開始しました。別のウィンドウ（黒い画面、英語表示）で処理が進みます。' 'Cyan'
    Say '  ・中断するときは、そのウィンドウで Ctrl+C を押してください。途中までの記録が残ります。'
    Say '  ・そのウィンドウを × で閉じないでください。記録が不完全になります。'
    Say '  ・このウィンドウも閉じずに、結果が表示されるまでお待ちください。'
    $done=$false
    try {
        while (-not $proc.WaitForExit(500)) { }
        $done=$true
    } finally {
        if (-not $done) {
            Write-Host ''
            Write-Host 'この案内ウィンドウが中断されました。収集用ウィンドウの処理は止まらずに続いています。' -ForegroundColor Yellow
            Write-Host '結果は、収集用ウィンドウが閉じた後に、選んだ保存先の中の NIKKE_B0_ で始まるフォルダを確認してください。調査は自動では始まりません。' -ForegroundColor Yellow
        }
    }
    $exitCode=$null
    try { $exitCode=$proc.ExitCode } catch {}
    Send-DfirChild 'collector' 'ended' 'own'
    return $exitCode
}
function Start-CoreProcess([string]$Arguments) {
    # Child process of 64-bit Windows PowerShell 5.1; no window, stdout/stderr kept in memory only (no files).
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell','v1.0','powershell.exe')
    $psi.Arguments=$Arguments
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.WorkingDirectory=[IO.Path]::Combine($script:KitRoot,'core')
    if ($script:GuiMode) { $psi.RedirectStandardInput=$true }   # gui-v1: the child never inherits the protocol input
    $proc=[Diagnostics.Process]::Start($psi)
    if ($script:GuiMode) { try { $proc.StandardInput.Close() } catch {}; Send-DfirChild 'core' 'started' 'hidden' }
    $o=$proc.StandardOutput.ReadToEndAsync()
    $e=$proc.StandardError.ReadToEndAsync()
    # PM-K-001 (review D-01): the same interruptible wait as the collector (Ctrl+C reaches this window while the analysis runs); the child has
    # no window, so an interrupted wait is stated. Nothing is killed. The plain WaitForExit afterwards only lets the output streams end.
    $done=$false
    try { while (-not $proc.WaitForExit(500)) { }; $done=$true }
    finally {
        if (-not $done) {
            try {
                Write-Host ''
                Write-Host 'この案内ウィンドウでの待機が中断されました。調査（解析）の処理は、画面に表示されないまま続いている可能性があります。' -ForegroundColor Yellow
                Write-Host '調査の処理が終わったかどうかは、このツールでは確認できません。時間がたっても、処理が終わったことの確認にはなりません（このツールは処理を止めません）。' -ForegroundColor Yellow
                Write-Host 'もう一度起動して調査をやり直さずに、記録とレポートの保存先をそのままにしてください。必要な場合は、詳しい人や専門家に相談してください。' -ForegroundColor Yellow
            } catch {}
        }
    }
    $proc.WaitForExit()
    Send-DfirChild 'core' 'ended' 'hidden'   # gui-v1 (review P1-2)
    $code=$null; try { $code=$proc.ExitCode } catch {}
    $err=''; try { $err=[string]$e.Result } catch {}
    try { [void]$o.Result } catch {}
    $proc.Dispose()
    return [pscustomobject]@{exitCode=$code; stderr=$err}
}

# ================================================================ flows
function Show-PolicyNote {
    Say '■ 実行ポリシーについて' 'Cyan'
    Say '  このウィンドウと、ここから起動する収集用・調査用の PowerShell に限り、'
    Say '  実行ポリシーを一時的に「Bypass」（スクリプトの実行を制限しない設定）にします。'
    Say '  ・これらの PowerShell がすべて終了すると効果もなくなります。PC 全体の設定は変更しません。'
    $uacNote='    管理者権限は求めません（この版では、このツールが管理者の確認〔UAC〕を表示することはありません。表示された場合は「いいえ」を選んでください）。'   # PM-E-008: builds without SRUM B
    try { if ([bool](Get-SrumBIntegrationState).runnable) { $uacNote='    管理者権限は求めません（SRUM を取得する場合だけ、管理者の確認〔UAC〕が出ます）。' } } catch { $uacNote='    管理者権限は求めません（SRUM を取得する場合だけ、管理者の確認〔UAC〕が出ます）。' }
    Say $uacNote
    Say '  ・組織のグループポリシーの設定が優先されます。AppLocker・WDAC・セキュリティ製品などの保護機能は'
    Say '    無効にしません。止められた場合は、回避せずに終了します。'
    Say '  ・改ざんされたツールを安全に動かせるという意味ではありません。必ず配布元から入手してください。'
    Say '    配布された ZIP 自体の SHA-256 は、配布元が ZIP とは別に示している値と照らし合わせてください（README_FIRST_JA.txt の'
    Say '    「配布元とファイルの確認」）。展開した各ファイルを ZIP の中の SHA256SUMS.txt と照らし合わせる確認（同じファイルの'
    Say '    「ハッシュ値の確認」）は、任意で行える追加の確認で、ZIP 自体の SHA-256 の確認とは別です。'
}
function Test-BaseEnvironment {
    if (-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.Major -ne 5) {
        Say ''; Say '64ビット版 Windows の Windows PowerShell 5.1 が必要です。このPCでは実行できません。' 'Red'; return $false
    }
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Say ''; Say 'この PC のセキュリティ設定（AppLocker / WDAC 等）により PowerShell が制限されています。' 'Red'
        Say 'このツールは設定を回避しません。終了します。必要な場合は PC の管理者や専門家に相談してください。' 'Red'; return $false
    }
    # U0.1: the kit itself must be on a local drive (string + drive type only, checked before any file is read).
    $kr=[string]$script:KitRoot
    if (-not (Test-PlainLocalPathString $kr) -or @('Fixed','Removable') -notcontains (Get-DriveTypeName $kr.Substring(0,3))) {
        Say ''; Say 'ネットワーク上の場所からは実行できません。この PC のドライブ（C: や USB メモリなど）に ZIP を展開してから起動してください。' 'Red'
        return $false
    }
    $k=Test-KitIntegrity $script:KitRoot
    if (-not $k.ok -and (@($k.problems) -contains 'reparse')) {
        Say ''; Say 'ツールのフォルダ（またはその上位のフォルダ）に、リンク（ジャンクションやシンボリックリンク）やクラウド同期のファイルが含まれるため、中止しました。' 'Red'
        Say 'USB メモリや、クラウドと同期していないこの PC 内の通常のフォルダに ZIP を展開し直してから起動してください。' 'Red'
        return $false
    }
    if (-not $k.ok) {
        Say ''; Say 'ツールのファイルが配布時と一致しないため、中止しました（不足・変更・破損・余分なファイル）。' 'Red'
        Say 'ZIP をすべて展開し直してください。直らない場合は、配布元から入手し直し、' 'Red'
        Say 'README_FIRST_JA.txt の手順でハッシュ値を確認してください。' 'Red'
        Say ('  （問題のあったファイル数：{0}）' -f @($k.problems).Count) 'Red'
        return $false
    }
    return $true
}
function Get-SrumIntegrationState {
    # S2 gate (S2-R02). PURE: no file, registry, process or network access. 'runnable' / 'showMenu' are true ONLY when this
    # file itself carries (a) an approval id (SrumApprovedBuild) that is not blank and has the fixed form, and (b) a pinned
    # SRUM manifest whose executable set is EXACTLY the four files of ledger row 73 (SrumRequiredFiles; case-sensitive,
    # no duplicate / alias / unknown entry, lowercase 64-hex SHA-256 each); E-RC1-FIX: no SRUM documents. Production values are
    # empty -> not_integrated, no [S] entry, nothing started.
    # No parameter, environment variable, registry value or file can switch it on. The files themselves are checked by
    # Test-SrumKitIntegrity each time S is chosen and again right before the start.
    $files=$null; $appr=''
    try { $files=$script:SrumKitFiles; $appr=[string]$script:SrumApprovedBuild } catch { $files=$null; $appr='' }
    $hasManifest=$false; try { $hasManifest=($files -is [Collections.IDictionary]) -and ($files.Count -gt 0) } catch { $hasManifest=$false }
    $hasApproval=-not [string]::IsNullOrWhiteSpace($appr)
    $reasons=New-Object System.Collections.ArrayList
    if (-not $hasManifest) { [void]$reasons.Add('no_pinned_build') }
    if (-not $hasApproval) { [void]$reasons.Add('no_approval_id') }
    $state='not_integrated'; $ok=$false
    if ($hasManifest -and -not $hasApproval) { $state='not_approved' }
    elseif ($hasManifest -and $hasApproval) {
        $v=$null; try { $v=Test-SrumManifestShape $files $appr } catch { $v=$null }
        if ($null -ne $v -and $v.ok) { $state='available'; $ok=$true }
        else { $state='invalid_manifest'; [void]$reasons.Add('manifest_invalid'); if ($null -ne $v) { foreach($x in @($v.problems)) { [void]$reasons.Add([string]$x) } } }
    }
    return [pscustomobject]@{state=$state; runnable=$ok; showMenu=$ok; reasons=@($reasons.ToArray())}
}
function Test-SrumManifestShape($Files,[string]$Approval,[switch]$SkipApproval) {
    # S2-R02 (pure): shape of the pinned SRUM manifest. Executables = exactly $script:SrumRequiredFiles (each once, exact
    # case, 64-hex lowercase SHA-256, the L4 entry among them). E-RC1-FIX (owner decision): no SRUM document set any more.
    $p=New-Object System.Collections.ArrayList
    if (-not $SkipApproval -and ([string]$Approval -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$')) { [void]$p.Add('approval_form') }
    if (-not ($Files -is [Collections.IDictionary])) { [void]$p.Add('manifest_type'); return [pscustomobject]@{ok=$false; problems=@($p.ToArray())} }
    $req=@($script:SrumRequiredFiles)
    $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $keys=@($Files.Keys | ForEach-Object { [string]$_ })
    if ($keys.Count -ne $req.Count) { [void]$p.Add('manifest_count') }
    foreach($k in $keys) {
        if (-not $seen.Add($k)) { [void]$p.Add('manifest_duplicate') }
        if ($req -cnotcontains $k) { [void]$p.Add('manifest_unknown') }
        if (([string]$Files[$k]) -cnotmatch '^[0-9a-f]{64}$') { [void]$p.Add('manifest_hash_form') }
    }
    foreach($r in $req) { if ($keys -cnotcontains $r) { [void]$p.Add('manifest_missing') } }
    if ($req -cnotcontains [string]$script:SrumL4File) { [void]$p.Add('manifest_entry') }
    $u=@($p.ToArray() | Select-Object -Unique)
    return [pscustomobject]@{ok=($u.Count -eq 0); problems=$u}
}
function Get-SrumPathAttributes([string]$Path) {
    # S2-R03: the ONE attribute read used by the S2 checks (replaced by a provider in the synthetic tests). Returns the
    # attribute bits as [int]; $null = confirmed absent (file / folder not found); -1 = state unknown (any other error).
    # Reads metadata only: no file is opened, nothing is followed, recalled or fetched.
    try { return [int][IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException] { return $null }
    catch [IO.DirectoryNotFoundException] { return $null }
    catch { return -1 }
}
function Get-SrumPathState([string]$Path) {
    $a=Get-SrumPathAttributes $Path
    if ($null -eq $a) { return 'ABSENT' }
    if ($a -lt 0) { return 'UNKNOWN' }
    return 'EXISTS'
}
function Test-SrumAttrOk($Attr,[string]$Kind) {
    # S2-R03 (pure): 'ok' | 'unknown' | 'reparse' | 'cloud' (offline / recall / pinned / unpinned) | 'type' | 'attr'
    # (a bit outside the allow-list for that kind). Kind: dir | kitfile | datafile.
    if ($null -eq $Attr -or -not ($Attr -is [int]) -or $Attr -lt 0) { return 'unknown' }
    if (($Attr -band 0x400) -ne 0) { return 'reparse' }
    if (($Attr -band (0x1000 -bor 0x40000 -bor 0x400000 -bor 0x80000 -bor 0x100000)) -ne 0) { return 'cloud' }
    $isDir=(($Attr -band 0x10) -ne 0)
    $allowed=0
    switch ($Kind) {
        'dir'      { if (-not $isDir) { return 'type' }; $allowed=(0x1 -bor 0x2 -bor 0x4 -bor 0x10 -bor 0x20 -bor 0x800 -bor 0x2000 -bor 0x4000 -bor 0x8000 -bor 0x20000) }
        'kitfile'  { if ($isDir) { return 'type' }; $allowed=(0x1 -bor 0x20 -bor 0x80 -bor 0x800 -bor 0x2000) }
        'datafile' { if ($isDir) { return 'type' }; $allowed=(0x1 -bor 0x2 -bor 0x4 -bor 0x20 -bor 0x80 -bor 0x800 -bor 0x2000) }
        default    { return 'unknown' }
    }
    if (($Attr -band (-bnot $allowed)) -ne 0) { return 'attr' }
    return 'ok'
}
function Get-SrumDriveFacts([string]$Root) {
    # S2-R04: drive type first; readiness and format are asked only for a Fixed / Removable drive. Any error -> unknown.
    $r=[ordered]@{type=''; ready=$false; format=''}
    try {
        $d=[IO.DriveInfo]::new($Root); $r.type=[string]$d.DriveType
        if (@('Fixed','Removable') -contains $r.type) { $r.ready=[bool]$d.IsReady; if ($r.ready) { $r.format=[string]$d.DriveFormat } }
    } catch { $r.type=''; $r.ready=$false; $r.format='' }
    return [pscustomobject]$r
}
function Test-SrumShortNameString([string]$Path) {
    # S2-R04 (pure): $true when a segment looks like an 8.3 short name (e.g. PROGRA~1). Such paths are refused before any
    # normalisation (GetFullPath may expand them on disk); SRUM A resolves long names itself (L4 / Parser).
    return ($Path -match '(^|\\)[^\\]*~[0-9][^\\]*(\\|$)')
}
function Test-SrumPathChain([string]$Full) {
    # S2-R04: every EXISTING segment below the drive root is a plain directory (attribute allow-list, no reparse point,
    # no cloud placeholder / offline / recall). Stops at the first absent segment (exists=$false). Metadata only.
    $r=[ordered]@{ok=$false; exists=$false; code=''}
    if ($Full.Length -lt 3) { $r.code='path'; return [pscustomobject]$r }
    if ($Full.Length -eq 3) { $r.ok=$true; $r.exists=$true; return [pscustomobject]$r }
    $cur=$Full.Substring(0,3)
    foreach($seg in $Full.Substring(3).TrimEnd('\').Split('\')) {
        if ($seg.Length -eq 0) { $r.code='path'; return [pscustomobject]$r }
        $cur=[IO.Path]::Combine($cur,$seg)
        $a=Get-SrumPathAttributes $cur
        if ($null -eq $a) { $r.ok=$true; $r.exists=$false; return [pscustomobject]$r }
        $k=Test-SrumAttrOk $a 'dir'
        if ($k -ne 'ok') { $r.code=$k; return [pscustomobject]$r }
    }
    $r.ok=$true; $r.exists=$true
    return [pscustomobject]$r
}
function Get-SrumChainMessage([string]$Code) {
    switch ($Code) {
        'reparse' { return 'ショートカットのような特殊なフォルダ（ジャンクション等）を含むため使えません' }
        'cloud'   { return 'クラウド上にだけあるフォルダ（オンライン専用）などを含むため、インターネットに接続しないで安全に使えません' }
        'type'    { return 'フォルダではないものを含むため使えません' }
        'attr'    { return '特殊な属性のフォルダを含むため使えません' }
    }
    return 'フォルダの状態を確認できないため、安全のため使えません'
}
function Test-SrumLocalPath([string]$Selected,[string[]]$Formats) {
    # S2-R04: S2-only path check, in this order: string (plain local drive path, no UNC / device / ADS / wildcard / short
    # name) -> drive type Fixed / Removable -> ready + allowed format -> normalised string -> chain attributes (existing,
    # plain directories). Nothing is listed or read here. SUBST letters and other letters of the same volume can NOT be
    # recognised here (no native API in the launcher); SRUM A (L4) checks them itself and refuses (exit 11).
    $fail={ param($m) [pscustomobject]@{ok=$false; path=$null; reason=$m; removable=$false; format=''} }
    if ([string]::IsNullOrWhiteSpace($Selected)) { return (& $fail 'フォルダが選択されませんでした') }
    $s=$Selected.Trim()
    if (-not (Test-PlainLocalPathString $s)) { return (& $fail 'この PC 内のドライブ（C: や USB メモリなど）のフォルダを選んでください。ネットワーク上の場所や特殊な形式のパスは使えません') }
    if (Test-SrumShortNameString $s) { return (& $fail '短い名前（8.3 形式。例：PROGRA~1）を含む場所は使えません。フォルダの正式な名前で指定してください') }
    $df=Get-SrumDriveFacts $s.Substring(0,3)
    if (@('Fixed','Removable') -notcontains $df.type) { return (& $fail 'ネットワークドライブなど、この PC 内にないドライブや、種類を確認できないドライブは使えません') }
    if (-not $df.ready -or @($Formats) -notcontains $df.format) { return (& $fail ('このドライブ（形式：{0}）は使えません（{1} 形式の、準備のできたドライブを選んでください）' -f $(if($df.format){$df.format}else{'不明'}),(@($Formats) -join ' / '))) }
    $full=$null; try { $full=[IO.Path]::GetFullPath($s) } catch { return (& $fail 'このフォルダは使えません') }
    if (-not (Test-PlainLocalPathString $full) -or (Test-SrumShortNameString $full)) { return (& $fail 'このフォルダは使えません') }
    if ($full.Length -gt 3) { $full=$full.TrimEnd('\') }
    $ch=Test-SrumPathChain $full
    if (-not $ch.ok) { return (& $fail (Get-SrumChainMessage $ch.code)) }
    if (-not $ch.exists) { return (& $fail 'フォルダが見つかりません') }
    return [pscustomobject]@{ok=$true; path=$full; reason=''; removable=($df.type -eq 'Removable'); format=$df.format}
}
function Get-SrumCaseDerived([string]$CaseDir) {
    # S2-R04 (pure): paths SRUM A (L4) derives from the case: the Import destination <case>_srum and the verification
    # record next to the case (final and ".partial-" names).
    $c=$CaseDir.TrimEnd('\'); $parent=[IO.Path]::GetDirectoryName($c); $leaf=[IO.Path]::GetFileName($c)
    return [pscustomobject]@{srumOut=($c+'_srum'); recordFinal=($c+'_srum_verification.txt'); recordPartial=[IO.Path]::Combine([string]$parent,('.partial-'+$leaf+'_srum_verification.txt'))}
}
function Test-SrumOverlap([string]$A,[string]$B) {
    # S2-R04 (pure): the same path or one below the other, in either direction (directory boundary, case-insensitive).
    if ([string]::IsNullOrEmpty($A) -or [string]::IsNullOrEmpty($B)) { return $false }
    return ((Test-PathBelowOrSame $A $B) -or (Test-PathBelowOrSame $B $A))
}
function Test-SrumCaseFolder([string]$Selected) {
    # S2-R04: the case for SRUM (pre-check; L4 decides). Local NTFS / ReFS path checked as above, not a drive root, its
    # parent not a drive root (L4 rule), a B0 summary file present, and <case>_srum / the verification record (final and
    # ".partial-") confirmed ABSENT (EXISTS or UNKNOWN -> refused; nothing is overwritten by L4 either).
    # S2-R04a: the paths L4 WRITES next to the case (<case>_srum, the record, its ".partial-" name) and the case itself
    # must not overlap this tool's folder (kit, incl. srum\) in either direction, the case's parent folder (where those
    # paths are created) must not be inside another case, and none of them may be in a recognised sync folder (same
    # no-override rule as the analysis output / report folders: the Import copy would be uploaded). Responsibility:
    # this is a pre-check; L4 (SRUM A formal 01169486; contract U1-R3, row 78) decides again on canonical long names (case / import / <case>_srum /
    # records ABSENT, case parent a plain chain, drive kind, SUBST / volume alias) and refuses with exit 11. L4 itself
    # does not compare the case with its own folder; the launcher does (string compare of the selected paths only).
    $fail={ param($m) [pscustomobject]@{ok=$false; path=$null; reason=$m} }
    $t=Test-SrumLocalPath $Selected @('NTFS','ReFS')
    if (-not $t.ok) { return (& $fail $t.reason) }
    $parent=[IO.Path]::GetDirectoryName($t.path)
    if ($t.path.Length -le 3 -or [string]::IsNullOrEmpty($parent) -or $parent.Length -le 3) { return (& $fail '調査記録フォルダは、ドライブの直下ではなく、通常のフォルダの中に置いたもの（NIKKE_B0_ で始まるフォルダそのもの）を選んでください') }
    $sumA=Get-SrumPathAttributes ([IO.Path]::Combine($t.path,'SUMMARY_SAFE_TO_SHARE.json'))
    if ($null -eq $sumA -or $sumA -lt 0 -or (($sumA -band 0x10) -ne 0)) { return (& $fail 'B0 の調査記録フォルダではないようです（NIKKE_B0_ で始まるフォルダそのものを選んでください）') }
    $d=Get-SrumCaseDerived $t.path
    $kitR=[string]$script:KitRoot
    if (-not [string]::IsNullOrEmpty($kitR)) {
        foreach($p in @($t.path,$d.srumOut,$d.recordFinal,$d.recordPartial)) { if (Test-SrumOverlap $p $kitR) { return (& $fail 'このツールのフォルダと重なる場所（その中、またはそれを含むフォルダ）にある調査記録は使えません。SRUM の取り込み結果は、調査記録フォルダの隣に作られます') } }
    }
    if (Test-InsideAnyCase $parent) { return (& $fail '別の調査記録フォルダの中に置かれた調査記録は使えません（SRUM の取り込み結果がその隣、つまり別の調査記録の中に作られてしまうため）') }
    foreach($p in @($t.path,$d.srumOut,$d.recordFinal,$d.recordPartial)) {
        if (Test-CloudPath $p) { return (& $fail 'SRUM の取り込み結果と検証記録は、調査記録フォルダの隣に作られます。この場所はクラウドと同期するフォルダ（OneDrive 等）の可能性があるため使えません。取り込み結果がインターネット上に自動でアップロードされるおそれがあります') }
    }
    foreach($p in @($d.srumOut,$d.recordFinal,$d.recordPartial)) {
        $st=Get-SrumPathState $p
        if ($st -eq 'EXISTS') { return (& $fail 'この調査記録には、既に SRUM の取り込み結果（<記録>_srum）または検証記録（作りかけを含む）があります。上書きしないため、この記録には使えません') }
        if ($st -ne 'ABSENT') { return (& $fail 'SRUM の取り込み結果・検証記録の有無を確認できないため、安全のため使えません') }
    }
    return [pscustomobject]@{ok=$true; path=$t.path; reason=''}
}
function Test-SrumImportFolder([string]$Selected,[string]$CaseDir) {
    # S2 / S2-R03 / S2-R04: folder with SRUM files preserved elsewhere (Import-only: how they were preserved is not known
    # to this tool). Local NTFS / ReFS path checked as above, not a drive root, no overlap in either direction with the
    # case, <case>_srum, the verification record or the kit, not inside any case; then the top-level listing and, for
    # every file, its attributes BEFORE anything else (no reparse point, offline, recall, pinned / unpinned, unknown bit):
    # no content is read here and nothing is fetched. Completeness is decided by SRUM A (Import exit code), never by presence.
    $fail={ param($m) [pscustomobject]@{ok=$false; path=$null; reason=$m; cloud=$false} }
    $t=Test-SrumLocalPath $Selected @('NTFS','ReFS')
    if (-not $t.ok) { return (& $fail $t.reason) }
    if ($t.path.Length -le 3) { return (& $fail 'ドライブそのものではなく、保全済みの SRUM のファイルが入ったフォルダを選んでください') }
    if (-not [string]::IsNullOrEmpty($CaseDir)) {
        $d=Get-SrumCaseDerived $CaseDir
        foreach($p in @($CaseDir,$d.srumOut,$d.recordFinal,$d.recordPartial)) { if (Test-SrumOverlap $t.path $p) { return (& $fail '調査記録フォルダや SRUM の取り込み先と重なる場所（その中、またはそれを含むフォルダ）は選べません') } }
    }
    if (Test-InsideAnyCase $t.path) { return (& $fail '調査記録フォルダ（NIKKE_B0_ で始まるフォルダ）の中は選べません') }
    if (-not [string]::IsNullOrEmpty($script:KitRoot) -and (Test-SrumOverlap $t.path $script:KitRoot)) { return (& $fail 'このツールのフォルダと重なる場所（その中、またはそれを含むフォルダ）は選べません') }
    $files=@(); try { $files=@([IO.Directory]::GetFiles($t.path)) } catch { return (& $fail 'フォルダの中を確認できないため、安全のため使えません') }
    if ($files.Count -eq 0) { return (& $fail 'このフォルダには、保全済みの SRUM のファイルがありません') }
    foreach($f in $files) {
        $k=Test-SrumAttrOk (Get-SrumPathAttributes $f) 'datafile'
        if ($k -eq 'ok') { continue }
        if ($k -eq 'reparse' -or $k -eq 'cloud') { return (& $fail 'クラウド上にだけあるファイル（オンライン専用）や、ショートカットのような特殊なファイルが含まれるため、インターネットに接続しないで安全に読み取れません。同期されていない場所に保全したファイルを選んでください') }
        return (& $fail '状態を確認できないファイルや、特殊な属性のファイルが含まれるため、安全のため使えません')
    }
    $cloud=$false; try { $cloud=[bool](Test-CloudSyncPath $t.path (Get-CloudSyncRoots)).cloud } catch { $cloud=$false }
    return [pscustomobject]@{ok=$true; path=$t.path; reason=''; cloud=$cloud}
}
function Confirm-SrumImportCloud {
    # S2: a recognised sync folder for the SRUM input is not recommended: plain warning, explicit Y (anything else = no).
    # Going on skips no check (the attribute / path checks above already passed, they are repeated right before the start,
    # and SRUM A checks the files again).
    Say ''
    Say '■ 保全済みの SRUM のファイルの場所についての注意' 'Yellow'
    Say '  選んだフォルダは、OneDrive などのクラウドと同期される可能性がある場所にあるようです。' 'Yellow'
    Say '  同期ソフトの働きによって、読み取るときにネットワーク通信やファイルの状態の変更が起きることがあります。' 'Yellow'
    Say '  同期されていない、この PC 内のフォルダや USB メモリにコピーしたファイルを使うことをおすすめします。' 'Yellow'
    Say '  （このツールが見分けられる同期フォルダは一部だけです。見分けられない場所もあります）'
    $a=''; try { $a=[string](Ask 'それでもこのフォルダを使いますか？（Y=使う / N=選び直す）（Y/N）' 'srum_cloud' @('N','Y')) } catch { $a='' }
    return ($a -match '^[Yy]$')
}
function Get-SrumOutputDrivePolicy([bool]$Removable,[bool]$AllowRemovable) {
    # S2 (pure): the SRUM analysis output goes to a Fixed NTFS drive unless the (still disabled) Removable branch is
    # switched on by an approved change of this file. SRUM A (formal 01169486; contract U1-R3, ledger row 78) allows Removable NTFS on the SRUM A side;
    # the launcher keeps $script:SrumAllowRemovableOutput=$false until the formal enablement decision.
    return ((-not $Removable) -or $AllowRemovable)
}
function New-SrumOutputLeaf([DateTime]$UtcNow,[string]$Hex8) {
    # S2-R01 (pure): name of the NEW analysis output folder: fixed prefix, UTC time and 8 random hex digits (no user name,
    # SID, PC name or other personal data).
    if ($Hex8 -cnotmatch '^[0-9a-f]{8}$') { throw 'SRUM_LEAF_REFUSED' }
    return ('NIKKE_SRUM_ANALYSIS_' + $UtcNow.ToUniversalTime().ToString('yyyyMMdd\THHmmss\Z',[Globalization.CultureInfo]::InvariantCulture) + '_' + $Hex8)
}
function Test-SrumOutputFolder([string]$SelectedParent,[string]$CaseDir,[string]$ImportDir,[string]$LeafName) {
    # S2-R01 / S2-R04: AnalysisOutputFolder contract of SRUM A (formal 01169486; from U1-R3) (L4: the folder must NOT exist yet; the Parser
    # creates it). The user chooses an EXISTING parent; the final path = parent + a generated new name. Parent: local NTFS
    # path checked as above, drive policy (Removable only when the disabled branch is on), not in a recognised sync folder
    # (no override), not inside any case, ACL of the parent for what NEW folders / files will inherit (limited review).
    # Final path: confirmed ABSENT (EXISTS / UNKNOWN -> refused, never reused) and no overlap in either direction with the
    # case, <case>_srum, the verification record (final / ".partial-"), the import folder or the kit. The launcher never
    # creates the folder.
    $fail={ param($m) [pscustomobject]@{ok=$false; parent=$null; path=$null; reason=$m} }
    $t=Test-SrumLocalPath $SelectedParent @('NTFS')
    if (-not $t.ok) { return (& $fail $t.reason) }
    if (-not (Get-SrumOutputDrivePolicy ([bool]$t.removable) ([bool]$script:SrumAllowRemovableOutput))) { return (& $fail 'SRUM の解析結果は、この PC の内蔵ドライブ（固定ドライブ）のフォルダに保存してください。USB メモリなどへの保存は、この版では使えません') }
    if ([string]$LeafName -cnotmatch '^NIKKE_SRUM_ANALYSIS_\d{8}T\d{6}Z_[0-9a-f]{8}$') { return (& $fail '解析結果のフォルダの名前を決められません') }
    $final=[IO.Path]::Combine($t.path,$LeafName)
    if (Test-CloudPath $t.path) { return (& $fail 'クラウドと同期するフォルダ（OneDrive 等）の可能性があるため使えません。解析結果がインターネット上に自動でアップロードされるおそれがあります') }
    if (Test-InsideAnyCase $t.path) { return (& $fail '調査記録フォルダ（NIKKE_B0_ で始まるフォルダ）の中には保存できません') }
    $guard=New-Object System.Collections.ArrayList
    if (-not [string]::IsNullOrEmpty($CaseDir)) { $d=Get-SrumCaseDerived $CaseDir; foreach($p in @($CaseDir,$d.srumOut,$d.recordFinal,$d.recordPartial)) { [void]$guard.Add($p) } }
    if (-not [string]::IsNullOrEmpty($ImportDir)) { [void]$guard.Add($ImportDir) }
    if (-not [string]::IsNullOrEmpty($script:KitRoot)) { [void]$guard.Add([string]$script:KitRoot) }
    foreach($g in $guard) { if (Test-SrumOverlap $final $g) { return (& $fail '調査記録・SRUM の取り込み先・保全済みの SRUM のファイル・このツールのフォルダと重なる場所には保存できません') } }
    $st=Get-SrumPathState $final
    if ($st -eq 'EXISTS') { return (& $fail '同じ名前のフォルダやファイルが既にあります（既にあるものは使いません）。もう一度選び直してください') }
    if ($st -ne 'ABSENT') { return (& $fail '保存先の状態を確認できないため、安全のため使えません') }
    $rv=Get-AclReview $t.path -InheritableOnly
    if (-not $rv.ok) {
        if (-not $rv.readable) { return (& $fail 'このフォルダの権限を確認できないため、安全のため使えません') }
        return (& $fail 'このフォルダの中に作られるフォルダやファイルが、ほかの人にも読まれる可能性がある設定のため使えません。この PC のほかの一般ユーザーが読めない設定の場所（SRUM の解析結果の保存先としては、自分のユーザーフォルダの中の、同期されていないフォルダなど）を選んでください（そのような場所でも、管理者・SYSTEM と、あなたのアカウントで動くプログラムは読めます）')   # E-FINAL-R2 review A2-2
    }
    return [pscustomobject]@{ok=$true; parent=$t.path; path=$final; reason=''}
}
function Test-SrumFocusPair([string]$Start,[string]$End) {
    # S2 (pure): focus window as ISO 8601 with an explicit time zone (Z or +hh:mm / -hh:mm), start before end. No default.
    # The launcher checks the form only; SRUM A makes the final decision.
    $rx='^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?(Z|[+-]\d{2}:\d{2})$'
    $s=([string]$Start).Trim(); $e=([string]$End).Trim()
    if ($s -cnotmatch $rx -or $e -cnotmatch $rx) { return [pscustomobject]@{ok=$false; start=$null; end=$null; reason='format'} }
    $fmt=[string[]]@('yyyy-MM-ddTHH:mmK','yyyy-MM-ddTHH:mm:ssK')
    $ds=[DateTimeOffset]::MinValue; $de=[DateTimeOffset]::MinValue
    $okS=[DateTimeOffset]::TryParseExact($s,$fmt,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$ds)
    $okE=[DateTimeOffset]::TryParseExact($e,$fmt,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$de)
    if (-not $okS -or -not $okE) { return [pscustomobject]@{ok=$false; start=$null; end=$null; reason='value'} }
    if ($ds -ge $de) { return [pscustomobject]@{ok=$false; start=$null; end=$null; reason='order'} }
    return [pscustomobject]@{ok=$true; start=$s; end=$e; reason=''}
}
function Get-SrumL4ConsentLines {
    # PM-EI-GUI-UX-003 R-01: EXACT copies of the consent texts of srum/Start-NikkeSrumImport.ps1 ($l4Consent / $l4B0; T1 compares them).
    return @(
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
}
function Get-SrumL4B0Lines { return @('B0 証拠保全の確認（あなたの申告です。このツールが B0 保全の完了を確かめるものではありません）', '解析する B0 ケースの元の端末について、B0 証拠保全は完了していますか（はい／いいえ）') }
function Get-SrumL4ConsentSha {
    $all=@(@(Get-SrumL4ConsentLines)+@(Get-SrumL4B0Lines)) -join "`n"
    $h=[Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($h.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($all)))).Replace('-','').ToLowerInvariant() } finally { $h.Dispose() }
}
function New-SrumArguments([string]$L4Path,[string]$CaseRoot,[string]$ImportDir,[string]$OutputDir,[string]$FocusStart,[string]$FocusEnd,[string]$RelaySha='',[string]$RelayNonceSha='') {
    # S2: method B (ledger row 73, design sec. 6.1): -NoProfile -ExecutionPolicy RemoteSigned -File <L4> + exactly the five
    # scalars CaseFolder / ImportFolder / AnalysisOutputFolder / FocusStartUtc / FocusEndUtc. LauncherRoots / LauncherNames
    # and the wide window are omitted (attribution limited: no match is never "no communication"). The launcher's own
    # policy handling is NOT applied to SRUM. Values are double-quoted; quotes / control characters / trailing \ refused.
    foreach($v in @($L4Path,$CaseRoot,$ImportDir,$OutputDir)) { if (-not (Test-CoreArgValue $v)) { throw 'SRUM_ARG_REFUSED' } }
    $f=Test-SrumFocusPair $FocusStart $FocusEnd
    if (-not $f.ok) { throw 'SRUM_ARG_REFUSED' }
    $a=('-NoProfile -ExecutionPolicy {6} -File "{0}" -CaseFolder "{1}" -ImportFolder "{2}" -AnalysisOutputFolder "{3}" -FocusStartUtc "{4}" -FocusEndUtc "{5}"' -f $L4Path,$CaseRoot,$ImportDir,$OutputDir,$f.start,$f.end,(Get-SrumChildPolicy))   # PM-E-012 C-3 (C3-2): exactly one policy pair
    if ([string]::IsNullOrEmpty($RelaySha)) { return $a }
    # PM-EI-GUI-UX-003 R-01: GUI mode only, after BOTH L4 questions were answered Y in the GUI: the answers and the SHA-256 of the texts shown
    if ($RelaySha -cnotmatch '^[0-9a-f]{64}$' -or $RelayNonceSha -cnotmatch '^[0-9a-f]{64}$') { throw 'SRUM_ARG_REFUSED' }
    return ($a+' -GuiRelay -ConsentAnswer "yes" -B0DoneAnswer "yes" -ConsentTextSha256 "'+$RelaySha+'" -GuiRelayNonceSha256 "'+$RelayNonceSha+'"')
}
function Get-SrumTokenFacts {
    # S2-R06: facts of THIS process token (read only): user SID and membership of BUILTIN\Administrators as an ENABLED
    # group (true only in an elevated / unfiltered administrator token). Replaced by a provider in the synthetic tests.
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $adm=(New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $sid=$null; if ($null -ne $id.User) { $sid=[string]$id.User.Value }
        # E-F01: a service logon carries the SERVICE group (S-1-5-6) in the token
        $svc=$false; $priv=$false
        foreach($g in @($id.Groups)) {
            if ($null -eq $g) { continue }; $gv=[string]$g.Value
            if ($gv -ceq 'S-1-5-6') { $svc=$true }
            # review A1-S1: Groups lists ENABLED groups only; in a filtered (non-elevated) token these are deny-only and absent
            if (@('S-1-5-32-544','S-1-5-32-547','S-1-5-32-548','S-1-5-32-549','S-1-5-32-550','S-1-5-32-551','S-1-5-32-556') -ccontains $gv) { $priv=$true }
        }
        return [pscustomobject]@{sid=$sid; admin=([bool]$adm -or $priv); service=[bool]$svc}
    } finally { $id.Dispose() }
}
function Test-SrumProcessEligibility {
    # S2-R06: SRUM starts only from a standard-user, NON-elevated launcher process (a child started by this launcher
    # inherits this token, so "no automatic elevation" alone is not enough). Also 64-bit Windows PowerShell 5.1 Desktop,
    # FullLanguage. Elevated, not determinable, or a service / system account -> not eligible. L4 checks again itself.
    $fail={ param($c) [pscustomobject]@{ok=$false; code=$c} }
    try {
        if (-not ([Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem)) { return (& $fail 'not_x64') }
        if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or [string]$PSVersionTable.PSEdition -cne 'Desktop') { return (& $fail 'not_ps51') }
        if ([string]$ExecutionContext.SessionState.LanguageMode -cne 'FullLanguage') { return (& $fail 'language_mode') }
        $f=Get-SrumTokenFacts
        if ($null -eq $f -or -not ($f.admin -is [bool])) { return (& $fail 'unknown') }
        if ($f.admin) { return (& $fail 'elevated') }
        $sid=[string]$f.sid
        if ($sid -cnotmatch '^S-1-\d+(-\d+)+$') { return (& $fail 'unknown') }
        if (@('S-1-5-18','S-1-5-19','S-1-5-20') -ccontains $sid -or $sid -cmatch '^S-1-5-(80|82|83|90|96)-') { return (& $fail 'service_account') }
        $sv=Get-Prop $f 'service' $false; if (-not ($sv -is [bool])) { return (& $fail 'unknown') }; if ($sv) { return (& $fail 'service_account') }   # E-F01
        return [pscustomobject]@{ok=$true; code=''}
    } catch { return (& $fail 'unknown') }
}
function Test-SrumKitIntegrity([string]$KitRoot) {
    # S2-R02 / S2-R03: the SRUM files of the kit, in this order: manifest shape -> kit path string -> local drive -> kit
    # path chain -> srum\ folder attributes -> listing (each entry's attributes BEFORE it is used; a reparse point, cloud
    # placeholder or unknown state stops at once and nothing below is listed or opened) -> exact file set (the four
    # executables + the five SRE modules; E-RC1-FIX: no document; any other file or folder = extra) -> SHA-256 (attributes re-checked right before
    # each file is opened). S2-R03a: each folder's whole chain is re-checked right before it is listed, and each file's
    # folder chain + the file itself right before it is hashed. Codes only, no paths. Fails closed.
    # The pinned values travel inside this kit: a match shows INTERNAL CONSISTENCY with this launcher, not authenticity.
    # Point-in-time checks: replacement by the same user between the check and the start is not prevented (TOCTOU).
    $one={ param($c) [pscustomobject]@{ok=$false; problems=@($c)} }
    try {
        $files=$script:SrumKitFiles
        if (-not ($files -is [Collections.IDictionary]) -or $files.Count -eq 0) { return (& $one 'no_manifest') }
        if (-not (Test-SrumManifestShape $files '' -SkipApproval).ok) { return (& $one 'manifest_invalid') }
        $root=[string]$KitRoot; if ($root.Length -gt 3) { $root=$root.TrimEnd('\') }
        if (-not (Test-PlainLocalPathString $root) -or (Test-SrumShortNameString $root)) { return (& $one 'path') }
        if (@('Fixed','Removable') -notcontains (Get-SrumDriveFacts $root.Substring(0,3)).type) { return (& $one 'drive') }
        $ch=Test-SrumPathChain $root
        if (-not $ch.ok) { return (& $one $(if($ch.code -eq 'reparse'){'reparse'}else{'attr'})) }
        if (-not $ch.exists) { return (& $one 'path') }
        $expected=[ordered]@{}
        foreach($k in @($files.Keys)) { $expected[[string]$k]=[string]$files[$k] }
        $sre=$script:SreKitFiles; if (($sre -is [Collections.IDictionary]) -and $sre.Count -gt 0) { foreach($k in @($sre.Keys)) { $expected[[string]$k]=[string]$sre[$k] } }   # RC1
        $dirsOk=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach($rel in @($expected.Keys)) { $d=[IO.Path]::GetDirectoryName([string]$rel); while (-not [string]::IsNullOrEmpty($d)) { [void]$dirsOk.Add($d); $d=[IO.Path]::GetDirectoryName($d) } }
        $sdir=[IO.Path]::Combine($root,'srum')
        $sa=Get-SrumPathAttributes $sdir
        if ($null -eq $sa) { return (& $one 'missing:srum') }
        $sk=Test-SrumAttrOk $sa 'dir'; if ($sk -ne 'ok') { return (& $one $(if($sk -eq 'reparse'){'reparse'}else{'attr'})) }
        $found=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $problems=New-Object System.Collections.ArrayList
        $stack=New-Object System.Collections.Stack; $stack.Push($sdir)
        while ($stack.Count -gt 0) {
            $cur=$stack.Pop()
            # S2-R03a: the folder about to be listed and its whole chain from the drive root are re-checked right before
            # the listing (not only when it was put on the stack); unsafe / unknown / gone -> stop, nothing listed.
            $cc=Test-SrumPathChain $cur
            if (-not $cc.ok) { return (& $one $(if($cc.code -eq 'reparse'){'reparse'}else{'attr'})) }
            if (-not $cc.exists) { return (& $one 'changed') }
            foreach($e in [IO.Directory]::GetFileSystemEntries($cur)) {
                $rel=$e.Substring($root.Length+1)
                $a=Get-SrumPathAttributes $e
                if ($null -eq $a) { return (& $one 'changed') }
                if ((($a -band 0x10) -ne 0) -and $a -ge 0) {
                    $k=Test-SrumAttrOk $a 'dir'; if ($k -ne 'ok') { return (& $one $(if($k -eq 'reparse'){'reparse'}else{'attr'})) }
                    if (-not $dirsOk.Contains($rel)) { [void]$problems.Add('extra:'+$rel); continue }
                    $stack.Push($e)
                } else {
                    $k=Test-SrumAttrOk $a 'kitfile'; if ($k -ne 'ok') { return (& $one $(if($k -eq 'reparse'){'reparse'}else{'attr'})) }
                    [void]$found.Add($rel)
                    if (-not $expected.Contains($rel)) { [void]$problems.Add('extra:'+$rel) }
                }
            }
        }
        foreach($rel in @($expected.Keys)) { if (-not $found.Contains([string]$rel)) { [void]$problems.Add('missing:'+$rel) } }
        if ($problems.Count -gt 0) { return [pscustomobject]@{ok=$false; problems=@($problems.ToArray())} }
        foreach($rel in @($expected.Keys)) {
            $p=[IO.Path]::Combine($root,[string]$rel)
            # S2-R03a: right before the file is opened: its folder chain from the drive root, then the file itself.
            $pc=Test-SrumPathChain ([IO.Path]::GetDirectoryName($p))
            if (-not $pc.ok) { return (& $one $(if($pc.code -eq 'reparse'){'reparse'}else{'attr'})) }
            if (-not $pc.exists) { return (& $one 'changed') }
            $k=Test-SrumAttrOk (Get-SrumPathAttributes $p) 'kitfile'
            if ($k -ne 'ok') { return (& $one $(if($k -eq 'reparse'){'reparse'}elseif($k -eq 'unknown'){'changed'}else{'attr'})) }
            $sha=''; try { $sha=Get-FileSha256 $p } catch { [void]$problems.Add('unreadable:'+$rel); continue }
            if ($sha -cne [string]$expected[$rel]) { [void]$problems.Add('hash:'+$rel) }
        }
        return [pscustomobject]@{ok=($problems.Count -eq 0); problems=@($problems.ToArray())}
    } catch { return (& $one 'error') }
}
function Test-SrumLaunchState($Plan) {
    # S2-R05: right before the start, every pre-start condition is checked again and the values must be exactly the ones
    # the user confirmed: eligibility (non-elevated), case (and <case>_srum / records still absent, S2-R04a: still apart
    # from the kit, its parent not inside a case, no recognised sync folder), import folder (path,
    # file attributes, sync state: a folder that is NOW recognised as synchronised needs the consent given for it earlier;
    # a consent is never reused for a new finding), output parent (local drive, ACL / inheritance, sync folder) and the
    # final output path still absent, all separations. Returns ok + a fixed code. The final checks are L4's (after start).
    $fail={ param($c) [pscustomobject]@{ok=$false; code=$c} }
    try {
        if (-not (Test-SrumProcessEligibility).ok) { return (& $fail 'eligibility') }
        if (-not (Test-SrumAPreconditions).ok) { return (& $fail 'policy') }   # PM-K-001 K-P04: again right before the start
        if (-not (Test-SrumBNoZoneMark (Get-SrumAZoneTargets)).ok) { return (& $fail 'motw') }   # PM-E-010 N02-3: again right before the start
        $c=Test-SrumCaseFolder ([string]$Plan.case)
        if (-not $c.ok -or [string]$c.path -cne [string]$Plan.case) { return (& $fail 'case') }
        $i=Test-SrumImportFolder ([string]$Plan.import) ([string]$Plan.case)
        if (-not $i.ok -or [string]$i.path -cne [string]$Plan.import) { return (& $fail 'import') }
        if ($i.cloud -and -not [bool]$Plan.importCloudConsented) { return (& $fail 'import_cloud_new') }
        $o=Test-SrumOutputFolder ([string]$Plan.parent) ([string]$Plan.case) ([string]$Plan.import) ([string]$Plan.leaf)
        if (-not $o.ok -or [string]$o.path -cne [string]$Plan.final) { return (& $fail 'output') }
        return [pscustomobject]@{ok=$true; code=''}
    } catch { return (& $fail 'error') }
}
function Start-SrumProcess([string]$Arguments) {
    # S2 / S2-R07: 64-bit Windows PowerShell 5.1 from [Environment]::SystemDirectory, own window (the user answers the L4
    # consent, the B0 question and the final Enter there; no input is redirected or fed), with THIS process token (the
    # caller has checked it is non-elevated; no RunAs / Verb / elevation). Waits. Never kills, restarts or retries.
    # Returns a start / exit record: started = not_started (confirmed: nothing was started) | started | unknown;
    # exited = exited | unknown; exitCode = [int] or $null. The process handle is released at the end.
    $r=[ordered]@{started='not_started'; exited='unknown'; exitCode=$null; note=''}
    $exe=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell','v1.0','powershell.exe')
    if (-not [IO.File]::Exists($exe)) { $r.note='exe_missing'; return [pscustomobject]$r }
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$exe
    $psi.Arguments=$Arguments
    $psi.UseShellExecute=$true
    $psi.WorkingDirectory=[IO.Path]::Combine($script:KitRoot,'srum')
    $proc=$null
    try { $proc=[Diagnostics.Process]::Start($psi) }
    catch [ComponentModel.Win32Exception] {
        # ShellExecuteEx reported file / path not found: no process was created. Any other error: start not determinable.
        if (@(2,3) -contains [int]$_.Exception.NativeErrorCode) { $r.note='start_file_not_found'; return [pscustomobject]$r }
        $r.started='unknown'; $r.note='start_error'; return [pscustomobject]$r
    }
    catch { $r.started='unknown'; $r.note='start_error'; return [pscustomobject]$r }
    if ($null -eq $proc) { $r.started='unknown'; $r.note='no_process_object'; return [pscustomobject]$r }
    $r.started='started'
    try {
        $hOk=$false; try { $null=$proc.Handle; $hOk=$true } catch { $r.note='handle_unavailable' }
        if ($hOk) {
            Say ''
            Say 'SRUM の取り込み（Import）を別のウィンドウで開始しました。' 'Cyan'
            Say $(if($script:GuiMode){'  ・そのウィンドウでの入力は不要です（同意と B0 保全の申告は、この画面で済んでいます）。終わると自動で閉じます。途中で閉じないでください。'}else{'  ・同意の確認、B0 保全が済んでいるかの確認、終了時の Enter には、そのウィンドウで自分で答えてください。'})
            Say '  ・このウィンドウは閉じずに、そのウィンドウが閉じるまでお待ちください。'
            $done=$false
            try { while (-not $proc.WaitForExit(500)) { }; $done=$true }
            catch { $r.note='wait_error' }
            finally { if (-not $done) { Write-Host ''; Write-Host 'この案内ウィンドウでの待機が中断されました。SRUM のウィンドウの処理は止まらずに続いている可能性があります。' -ForegroundColor Yellow } }
            if ($done) {
                $r.exited='exited'
                try { $r.exitCode=[int]$proc.ExitCode } catch { $r.exitCode=$null; $r.note='exit_code_unavailable' }
            }
        }
    } finally { try { $proc.Dispose() } catch {} }
    return [pscustomobject]$r
}
function Get-SrumImportOutcome($ExitCode) {
    # S2 (pure): L4 exit code = the IMPORT result only (design sec. 6.2). Never the Parser result.
    # launcherExit: 0 = Import complete or cancelled in L4 (10); 31 = Import not complete / failed / state unknown.
    $c=$null; if ($ExitCode -is [int]) { $c=[int]$ExitCode }
    switch ($c) {
        0  { return [pscustomobject]@{code=0;  importComplete=$true;  launcherExit=0;  running=$false; text='取り込み（Import）が完了しました（保全セットは保全側の報告で complete、検証記録が作成されました）。解析（Parser）の成功を意味するものではありません。'} }
        10 { return [pscustomobject]@{code=10; importComplete=$false; launcherExit=0;  running=$false; text='SRUMのImportは実施されませんでした。利用者による中止、またはB0証拠保全の前提条件が満たされていない可能性があります。SRUMの解析結果は未確認です。'} }
        11 { return [pscustomobject]@{code=11; importComplete=$false; launcherExit=31; running=$false; text='取り込み（Import）の前に停止しました（環境、固定値、入力の確認）。'} }   # D2 C3b-02: true for the console and the GUI
        12 { return [pscustomobject]@{code=12; importComplete=$false; launcherExit=31; running=$false; text='取り込み（Import）が拒否されたか、書き込みの前に失敗しました。取り込み先（<記録>_srum）がないことは SRUM のツールが確認していますが、ほかのフォルダやファイルについては確認していません。'} }
        13 { return [pscustomobject]@{code=13; importComplete=$false; launcherExit=31; running=$false; text='保全セットが complete ではありません（または途中で失敗しました）。作りかけの出力が残っている場合があります（削除はしていません）。'} }
        14 { return [pscustomobject]@{code=14; importComplete=$false; launcherExit=31; running=$false; text='保全側の報告では保全セットは complete ですが、検証記録を確定できませんでした。正常な取り込みの完了とは扱いません。'} }
        15 { return [pscustomobject]@{code=15; importComplete=$false; launcherExit=31; running=$false; text='SRUM の処理の状態・結果を確認できませんでした（時間切れや異常終了を含む）。成功とは扱いません。'} }
        16 { return [pscustomobject]@{code=16; importComplete=$false; launcherExit=31; running=$false; text='SRUM の処理で想定外のエラーが起きました。成功とは扱いません。'} }
    }
    return [pscustomobject]@{code=$c; importComplete=$false; launcherExit=31; running=$false; text='SRUM の処理が想定外の終了コードで終わりました。成功とは扱いません。実行ポリシーやセキュリティ製品に止められた可能性もあります。'}
}
function Get-SrumLaunchOutcome($Start) {
    # S2-R07 / L-02 (pure): launcher exit 30 ONLY when it is confirmed that nothing was started; a start that may have
    # happened, a lost handle, a wait error, an unknown end or no exit code -> 31 (never 30). Otherwise the L4 code decides.
    $mk={ param($t,$run) [pscustomobject]@{code=$null; importComplete=$false; launcherExit=31; running=$run; text=$t} }
    if ($null -eq $Start) { return (& $mk 'SRUM の処理を開始したかどうかを確認できませんでした。成功とは扱いません。' $true) }
    $s=[string](Get-Prop $Start 'started' ''); $x=[string](Get-Prop $Start 'exited' ''); $c=Get-Prop $Start 'exitCode' $null
    if ($s -ceq 'not_started') { return [pscustomobject]@{code=$null; importComplete=$false; launcherExit=30; running=$false; text='SRUM を開始しませんでした（処理を起動していないことを確認しました）。'} }
    if ($s -cne 'started') { return (& $mk 'SRUM の処理を開始したかどうかを確認できませんでした。成功とは扱いません。' $true) }
    if ($x -cne 'exited') { return (& $mk 'SRUM の処理の終了を確認できませんでした。成功とは扱いません。' $true) }
    if (-not ($c -is [int])) { return (& $mk 'SRUM の処理の終了コードを取得できませんでした。成功とは扱いません。' $false) }
    return (Get-SrumImportOutcome ([int]$c))
}
function Split-SrumL4Exit($Start,[bool]$Relay=$false) {
    # C3b-02 (pure): in the GUI relay the SRUM A tool (L4, Get-L4RelayExit) adds a fixed reason number to its exit code (base + 256 * n). This takes the two
    # apart: exitCode = the base code with its old meaning for everything after this, reason = n (0 = none). Only in the relay, and only for the (base,
    # reason) pairs L4 really emits; anything else (console start, crash / kill codes such as 256 or 12800, an unknown pair) stays the raw code =
    # "unexpected end", never a success.
    if ($null -eq $Start) { return $Start }
    $c=Get-Prop $Start 'exitCode' $null; $n=0
    if ($Relay -and $c -is [int] -and $c -ge 256 -and $c -le 25599) {
        $b=[int]($c -band 255); $q=[int]($c -shr 8)
        $pairs=@{0=@(20,21,22,23,24,25); 11=@(1,2,3,4,5,6,7,8,9,10,11,12); 12=@(30); 13=@(20,21,22,23,24,25,31,34); 14=@(20,21,22,23,24,25,35,36); 15=@(32); 16=@(33)}
        if ($pairs.ContainsKey($b) -and $pairs[$b] -contains $q) { $n=$q; $Start.exitCode=$b }
    }
    $Start | Add-Member -NotePropertyName reason -NotePropertyValue ([int]$n) -Force
    return $Start
}
function Get-SrumAReasonTable {
    # C3b-02 (pure): reason number -> @(word for the GUI result line, what happened, what to do next). The numbers are the ones of L4 (Get-L4ParserStopReason
    # and the last argument of its Stop-L4 calls). A number that is not here is shown as "reason not known", never guessed.
    $same='調査記録と、作られている SRUM のフォルダやファイルは、消さずにそのままにしてください。'
    $alt='もう一度「SRUM の通信記録の解析」を選び、指定し直してください。'
    return @{
        1=@('temp_not_allowed','一時フォルダ（Temp）の場所が、解析に使える条件に合いません（同期フォルダの中、別のドライブの指定など）。何も作成していません。','Windows の設定は変えずに、詳しい人や専門家に相談してください。')
        2=@('output_not_allowed','解析結果の保存先が、使える条件に合いません（この PC の内蔵ドライブの通常のフォルダで、調査記録やツールのフォルダと重ならない場所が必要です）。何も作成していません。',$alt)
        3=@('already_imported','この調査記録には、既に SRUM の取り込み結果（<記録>_srum）があります。上書きはしません。',('前回の結果を確認してください。同じ調査記録への取り込みは、やり直せません。'+$same))
        4=@('record_exists','この調査記録には、既に SRUM の検証の記録があります。上書きはしません。',('前回の結果を確認してください。'+$same))
        5=@('period_invalid','調べる期間の日時を受け付けられませんでした（形式が違うか、開始が終了より後です）。何も作成していません。',$alt)
        6=@('case_not_allowed','調査記録のフォルダを確認できないか、使える条件に合いません（ドライブの直下ではない、通常のフォルダの中にある必要があります）。何も作成していません。',$alt)
        7=@('import_not_allowed','保全済みの SRUM のフォルダを確認できないか、使える条件に合いません。何も作成していません。',$alt)
        8=@('tool_files','SRUM の解析のファイルが、配布された版と一致しません。何も作成していません。','ZIP ファイルを、配布元から入手し直して、展開し直してください。')
        9=@('environment','この PC の環境または権限では、SRUM の解析を開始できません。何も作成していません。','「管理者として実行」を使わずに起動しているかを確かめてください。設定は変えないでください。')
        10=@('relay','この画面と SRUM の解析ツールの間の確認が一致しませんでした。何も作成していません。','この画面を閉じて、起動し直してください。')
        11=@('preparation','SRUM の解析の準備ができませんでした。何も作成していません。','フォルダの名前に特殊な文字がないかを確かめてください。直らない場合は、詳しい人や専門家に相談してください。')
        12=@('path_unknown','保存先にファイルがあるかどうかを確認できませんでした。何も作成していません。','保存先のドライブがつながっているかを確かめてください。')
        20=@('parser_temp','SRUM のファイルの取り込みは行いましたが、一時フォルダ（Temp）の安全を確認できないため、解析は行っていません。',($same+'Windows の設定は変えずに、詳しい人や専門家に相談してください。'))
        21=@('parser_refused','SRUM のファイルの取り込みは行いましたが、解析は開始の前の確認で止まりました。',($same+'詳しい人や専門家に相談してください。'))
        22=@('parser_failed','SRUM のファイルの取り込みは行いましたが、解析に失敗しました。',($same+'詳しい人や専門家に相談してください。'))
        23=@('parser_unknown','SRUM のファイルの取り込みは行いましたが、解析が終わったことや、その結果を確認できませんでした（時間切れを含みます）。',($same+'解析用の一時ファイルが残っている可能性があるため、共有しないでください。'))
        24=@('result_text','解析は行いましたが、結果の説明のファイル（srum_result_ja.txt）を作れませんでした。',$same)
        25=@('completion_record','解析は行いましたが、完了の記録を保存できませんでした。結果は未確認として扱います。',$same)
        30=@('import_refused','SRUM のファイルの取り込みは、開始の前の確認で止まりました。取り込み先は作られていません。','保全済みの SRUM のフォルダ（取得の結果の srum_files）を選んでいるかを確かめてください。')
        31=@('import_failed','SRUM のファイルの取り込みが途中で失敗しました。不完全なファイルが残っている可能性があります。',($same+'詳しい人や専門家に相談してください。'))
        32=@('import_unknown','SRUM のファイルの取り込みの結果を確認できませんでした。処理がまだ動いている可能性があります。',('しばらく待ってください。'+$same))
        33=@('unexpected','SRUM の処理で想定外のエラーが起きました。',($same+'詳しい人や専門家に相談してください。'))
        34=@('set_incomplete','保全した SRUM のファイルの一部が欠けているか、完全であることを確認できません。',('結果は、保全できた範囲だけのものです。'+$same))
        36=@('index_mismatch','取り込んだ SRUM のファイルの一覧（ハッシュの一覧）が、取り込みの処理が確認した値と一致しません。ファイルが途中で変わった可能性があります。この SRUM の結果は信頼できません。',($same+'調査の判断に使わず、詳しい人や専門家に相談してください。'))
        35=@('record_failed','SRUM のファイルは取り込みましたが、検証の記録を確定できませんでした。',$same)
    }
}
function Get-SrumAReason($Start) {
    # C3b-02 (pure): -> { word; what; next } for this run. word 'none' = no reason was reported, 'unknown' = a number this version does not know.
    $n=[int](Get-Prop $Start 'reason' 0); $t=Get-SrumAReasonTable
    if ($n -eq 0) { return [pscustomobject]@{word='none'; what=''; next=''} }
    if (-not $t.ContainsKey($n)) { return [pscustomobject]@{word='unknown'; what=''; next=''} }
    return [pscustomobject]@{word=[string]$t[$n][0]; what=[string]$t[$n][1]; next=[string]$t[$n][2]}
}
function Show-SrumResult($Outcome,[string]$OutputDir,$L7=$null,[bool]$Partial=$false,$Reason=$null) {
    Say ''
    Say '■ SRUM の結果' 'Cyan'
    Say ('  {0}（終了コード {1}）' -f $Outcome.text,$(if($null -eq $Outcome.code){'不明'}else{$Outcome.code})) $(if($Outcome.importComplete -and -not $Partial){'Green'}else{'Yellow'})
    $rw=[string](Get-Prop $Reason 'word' 'none')
    if (@('none','unknown') -cnotcontains $rw) { Say ('  【止まった理由】{0}' -f [string]$Reason.what) 'Yellow'; Say ('  【次にすること】{0}' -f [string]$Reason.next) 'Yellow' }
    elseif (-not $script:GuiMode -and $Outcome.code -eq 11) { Say '  ・止まった理由は、SRUM のウィンドウ（Enter キーで閉じた画面）に表示されていました。分からない場合は、同じ内容でもう一度開始すると、また表示されます（この停止では、何も作成していません）。' 'Yellow' }   # N-2: the console relays no reason
    elseif ($script:GuiMode -and @(11,12,13,14,15,16) -contains $Outcome.code) { Say '  ・止まった理由を確認できませんでした。GUI では、SRUM のウィンドウは処理が終わると自動で閉じるため、そこに表示された内容（止まった理由など）は、この画面に表示できません。下に表示する解析結果のフォルダに srum_result_ja.txt がある場合は、まずそれを開いて確認してください。調査記録と、作られている SRUM のフォルダやファイルは、消したり動かしたりしないでください。同じ調査記録への取り込みは、取り込み先や解析結果が既にあるとやり直せないことがあります。理由を確かめる必要がある場合は、詳しい人や専門家に相談してください。' 'Yellow' }   # R6 UXREV D2-4 (C3b-02; display only)
    if ($Partial) { Say '  ・SRUM の取得は部分取得です（完全な取得ではありません）。取り込みや解析が成功しても、一部の記録だけについての結果です。' 'Yellow' }   # S5 (review A2-2)
    if ([bool](Get-Prop $Outcome 'running' $false)) {
        Say '  ・SRUM のウィンドウで処理が続いている可能性があります。そのウィンドウが閉じるまで、調査記録や保存先のフォルダを' 'Yellow'
        Say '    操作しないでください。このツールは処理を止めたり、やり直したりしません。' 'Yellow'
    }
    $l7s=''; if ($null -ne $L7) { $l7s=[string]$L7.state }
    if ($l7s -like 'l4_reported_*') { Say '  ・SRUM の取り込みの終了コードは、取り込み（Import）の結果だけを表します。解析の実行状態は、下の「解析ツールの完了の記録」の欄で示します。' }
    else {
    Say '  ・SRUM の取り込みの終了コードは、取り込み（Import）の結果だけを表します。解析（Parser）の結果は、このツールでは確認して'
    Say '    いません（解析結果未確認）。'
    }
    if (-not [string]::IsNullOrEmpty($OutputDir)) { Say ('    解析結果のフォルダ（作られている場合）：{0}' -f $OutputDir) }
    Say '    その中に srum_result_ja.txt がある場合は、その内容を参照してください。解析結果のファイルや記録のファイルがあることだけでは、'
    Say '    解析が最後まで正常に終わったことは確認できません。'
    Say '  ・解析結果がない、部分的な解析（partially_parsed）、解析の失敗、未確認のどれも、「問題なし」「通信なし」という意味ではありません。'
    Say '  ・このツールは NIKKE の場所（LauncherRoots／LauncherNames）を SRUM に渡していないため、記録と NIKKE の関連付けは'
    Say '    限られます。関連付けが見つからないことは、「通信なし」や「NIKKE と無関係」を確かめたことにはなりません。'
    Say '  ・SRUM の解析結果には、通信量や、アプリ・アカウントに関する情報が含まれる場合があります。むやみに共有しないでください。'
    Say '  ・SRUM の結果は、証拠保全・調査のレポートや判定には反映されません。'
}
function Select-SrumImportFolderDialog { if ($script:GuiMode) { return (Request-DfirPath 'srum_import') }; return (Select-FolderDialog 'SRUM の保全済みのファイルが入ったフォルダを選んで「OK」を押してください（読み取るだけです）。' 0x251) }
function Select-SrumOutputFolderDialog { if ($script:GuiMode) { return (Request-DfirPath 'srum_output') }; return (Select-FolderDialog 'SRUM の解析結果を入れる「親フォルダ」（既にあるフォルダ）を選んで「OK」を押してください。この中に作る新しいフォルダの名前は、このツールが決めます（このツールはフォルダを作りません）。' 0x251) }
function Read-SrumFolder([string]$Kind) {
    # S2: F = dialog, P = typed path, Q = cancel. Returns the selection, '' for an unknown key, or $null for Q.
    # For 'output' the selection is always the EXISTING parent folder (the new folder name is generated afterwards).
    if ($script:GuiMode) { return (Request-DfirPath ('srum_'+$Kind)) }   # gui-v1: one folder request (cancel = $null, as Q)
    $a=Ask '[F] フォルダを選ぶ  [P] フォルダの場所を入力する  [Q] 中止（F/P/Q）'
    if ($a -match '^[Qq]$') { return $null }
    if ($a -match '^[Ff]$') { switch ($Kind) { 'case' { return [string](Select-CaseFolderDialog) } 'import' { return [string](Select-SrumImportFolderDialog) } default { return [string](Select-SrumOutputFolderDialog) } } }
    if ($a -match '^[Pp]$') { if ($Kind -eq 'output') { return (ConvertFrom-TypedPath (Ask '解析結果を入れる親フォルダ（既にあるフォルダ）の場所')) }; return (ConvertFrom-TypedPath (Ask 'フォルダの場所')) }
    return ''
}
function Get-SrumLaunchStopText([string]$Code) {
    switch ($Code) {
        'eligibility'      { return '通常のユーザーの権限（管理者として実行していない状態）であることを確認できなくなりました。' }
        'policy'           { return 'グループポリシーによる PowerShell の実行ポリシーの設定が、確認したときから変わったか、確認できなくなりました。' }
        'case'             { return '調査記録フォルダの状態が、確認したときから変わりました（SRUM の取り込み結果ができた場合を含みます）。' }
        'import'           { return '保全済みの SRUM のファイルのフォルダやファイルの状態が、確認したときから変わりました。' }
        'import_cloud_new' { return '保全済みの SRUM のファイルのフォルダが、新たにクラウド同期の可能性がある場所だと分かりました。' }
        'output'           { return '解析結果の保存先の状態が、確認したときから変わりました（同じ名前のフォルダができた場合を含みます）。' }
        'motw'             { return 'SRUM のファイルに、インターネットから入手したことを示す印（MOTW）が付いたか、印の有無を確認できなくなりました。' }   # PM-E-010 N02-3
    }
    return '開始の前の確認を完了できませんでした。'
}
function Invoke-SrumFlow([string]$PresetCase='',[string]$PresetImport='',[bool]$PresetPartial=$false,[bool]$PresetAcquired=$false) {
    # S3: optional presets from mode 1 (case of this run + the folder acquired and handed off by SRUM B); every check below still
    # runs on them and a failed preset stops (30) instead of asking. Without presets, [N] new acquisition (SRUM B) is offered when
    # SRUM B is runnable.
    # S2 / S2-R1 (method B, design sec. 6 / 7, ledger rows 73 / 78). Only reachable when Get-SrumIntegrationState says
    # runnable (never with the production values). Returns 0 (Import complete / cancelled), 30 (SRUM unavailable or
    # confirmed not started), 31 (started or possibly started, and Import not complete / failed / unknown).
    # Modes 1 / 2 / 3 and their results are not touched.
    # PM-E-005-R2 D-02 (+ review A M1 / S4): a SRUM B acquisition completed in THIS run ([S] [N] below, or mode 1 via PresetAcquired) makes every
    # later stop / cancel / not-started import a 31 with "the acquired SRUM is kept, nothing imported" - never 30 and never "nothing done"
    $acqNow=[bool]$PresetAcquired; $acqLabel=''
    if ($acqNow -and $null -ne $script:SrumBLast) { $acqLabel=[string](Get-Prop $script:SrumBLast 'acqName' '') }
    $stopAfter={ if ($acqNow) { Say ('  取得した SRUM は保存されています（{0}）。取り込み（解析）は行っていません。後から 「SRUM の通信記録の解析」で、保全済みの SRUM のファイルを選んで取り込めます。' -f $acqLabel) 'Yellow'; return 31 }; return 30 }
    $cancelAfter={ if ($acqNow) { Say ('  取得した SRUM は保存されています（{0}）。取り込み（解析）は行っていません。後から 「SRUM の通信記録の解析」で、保全済みの SRUM のファイルを選んで取り込めます。' -f $acqLabel) 'Yellow'; return 31 }; return 0 }
    Say ''
    Say '■ SRUM の通信記録の解析（アプリごとの通信量の記録を取り込んで解析します）' 'Cyan'
    Say '  ・保全済みの SRUM のファイルを、標準ユーザーの権限で、読み取り専用で取り込んで解析します。'
    if (-not (Get-SrumBIntegrationState).runnable) { Say '  ・SRUM の保全（取得）は、この版では行いません。保全の方法や、保全が成功したかどうかは、このツールでは確認していません。' }
    else { Say '  ・SRUM のファイルがない場合は、このツールで新しく取得することもできます（管理者の確認〔UAC〕が表示されます）。' }
    Say $(if($script:GuiMode){'  ・同意の確認などは、このあとこの画面で行います（SRUM のウィンドウでの入力は不要です）。'}else{'  ・同意の確認などは、このあと開く SRUM のウィンドウで、自分で答えてください。'})
    if (-not (Test-SrumProcessEligibility).ok) {
        Say ''; Say 'SRUM は開始しません。このツールが管理者として実行されているか、通常のユーザーの権限で動いていることを確認できません。' 'Red'
        Say '  管理者としてではなく、通常のユーザーとしてこのツールを起動し直してください。証拠保全・調査の機能には影響しません。'
        return (& $stopAfter)
    }
    $pa=Test-SrumAPreconditions   # PM-K-001 K-P04 (C3-3): also for the presets of modes 1 / 3
    if (-not $pa.ok) { Show-SrumAPreconditionStop ([string]$pa.code); return (& $stopAfter) }
    $k=Test-SrumKitIntegrity $script:KitRoot
    if ($k.ok) { $za=Test-SrumBNoZoneMark (Get-SrumAZoneTargets); if (-not $za.ok) { Show-SrumAZoneStop ([string]$za.code); return (& $stopAfter) } }   # PM-E-010 N02-3: before any question
    if (-not $k.ok) { Say ''; Say 'SRUM は利用できません（SRUM のファイルが、承認された版と一致しません）。SRUM を使わずに終了します。' 'Red'; Say '  証拠保全・調査の機能には影響しません。'; return (& $stopAfter) }
    $case=$null
    if (-not [string]::IsNullOrEmpty($PresetCase)) { $t=Test-SrumCaseFolder $PresetCase; if (-not $t.ok) { Say ''; Say ('  {0}' -f $t.reason) 'Yellow'; Say 'SRUM の取り込みは開始しません。取り込みの処理は起動していません。' 'Red'; return (& $stopAfter) }; $case=$t.path }
    while ($null -eq $case) {
        Say ''; Say '■ 調査記録フォルダ（NIKKE_B0_ で始まるフォルダ）' 'Cyan'
        $sel=Read-SrumFolder 'case'; if ($null -eq $sel) { Say '中止しました。何も行っていません。'; return 0 }; if ($sel -eq '') { continue }
        $t=Test-SrumCaseFolder $sel; if (-not $t.ok) { Say ('  {0}' -f $t.reason) 'Yellow'; continue }
        $case=$t.path
    }
    $import=$null; $consent=$false; $partial=$PresetPartial
    $script:SrumLastRun=$null   # RC1 (review A2 note): nothing from an earlier run survives an early return
    if ([string]::IsNullOrEmpty($PresetImport)) { $script:SrumBLast=$null }   # S5: no stale SRUM B context from an earlier step
    if ([string]::IsNullOrEmpty($PresetImport) -and (Get-SrumBIntegrationState).runnable) {
        $rl=Resolve-SrumBFromLink $case   # S4: the case's own link + hand-off re-check; never name similarity / newest folder
        if ($null -ne $rl) {
            if (-not [string]::IsNullOrEmpty([string]$rl.importFolder)) { $PresetImport=[string]$rl.importFolder; $partial=[bool]$rl.partial; $script:SrumBLast=$rl; Say '  ・この調査記録との対応の記録がある保全済みの SRUM を使います（記録は確認済みの証明ではありません。引き渡しの確認には今回あらためて合格）。' }
            else { Say ('  ・この調査記録との対応の記録がある保全済みの SRUM は、確認に合格しなかったため使いません（{0}）。' -f $rl.state) 'Yellow' }
        }
    }
    if ([string]::IsNullOrEmpty($PresetImport) -and (Get-SrumBIntegrationState).runnable) {
        # E-RC1-FIX (review A S1, hand-off sec. 2 / 9): a new acquisition is offered only when the bin check passes; otherwise the notice
        # is shown and the preserved-file selection (Import only) continues.
        $na='P'; $pb=Get-SrumBPreState
        if ($pb.ok) { $na=Ask '[N] SRUM を新しく取得する  [P] 保全済みの SRUM のファイルを使う（N/P）' 'srum_source' @('P','N') }
        else { [void](Show-SrumBUnavailable ([string]$pb.code)); if ([string]$pb.code -notlike 'SRUMA_*') { Say '  ・保全済みの SRUM のファイルがある場合は、このまま選べます（取り込みだけ）。' } }
        if ($na -match '^[Nn]$') {
            $sb=Invoke-SrumBStep $case
            if ([string]::IsNullOrEmpty([string]$sb.importFolder)) {
                # PM-E-005-R2 D-02: 30 ONLY when it is confirmed that no acquisition was started (declined -> 0); anything that started or may
                # have started (entry refusal 2, HOLD, failure, unknown start / end, no matching folder / hand-off) -> 31, never 30
                if ($sb.state -ceq 'skipped') { Say '中止しました。'; return 0 }
                if (@('not_started','unavailable','cancelled') -ccontains [string]$sb.state) { return 30 }
                return 31
            }
            $PresetImport=[string]$sb.importFolder; $partial=[bool]$sb.partial; $acqNow=$true; $acqLabel=[string]$sb.acqName
        }
    }
    if (-not [string]::IsNullOrEmpty($PresetImport)) {
        $t=Test-SrumImportFolder $PresetImport $case
        if (-not $t.ok) { Say ''; Say ('  {0}' -f $t.reason) 'Yellow'; Say 'SRUM の取り込みは開始しません。取り込みの処理は起動していません。' 'Red'; return (& $stopAfter) }
        if ($t.cloud) { if (-not (Confirm-SrumImportCloud)) { Say '中止しました。取り込みは行っていません。'; return (& $cancelAfter) }; $consent=$true }
        $import=$t.path
    }
    while ($null -eq $import) {
        Say ''; Say '■ 保全済みの SRUM のファイルのフォルダ' 'Cyan'
        Say '  ・フォルダやファイルがあることは、保全や引き渡しが成功した証明ではありません。完全かどうかは SRUM の取り込みで確かめます。'
        Say '  ・手で選ぶ前に確かめてください：この PC で取得した SRUM か／取得した日時と、調べたい期間が合っているか。対応が分からない場合は中止してください。' 'Yellow'   # E-RC1 §3
        Say '  ・手で選んだことは、同じ PC の記録であることの証明ではありません。HOLD や確認に合格しなかった取得結果を、コピーなどで別の場所に移して選ばないでください。' 'Yellow'
        $sel=Read-SrumFolder 'import'; if ($null -eq $sel) { Say '中止しました。何も行っていません。'; return 0 }; if ($sel -eq '') { continue }
        $t=Test-SrumImportFolder $sel $case; if (-not $t.ok) { Say ('  {0}' -f $t.reason) 'Yellow'; continue }
        $an=Get-SrumBAcqNameOfImport $t.path   # S4: a SRUM B acquisition chosen by hand still needs the hand-off check (HOLD / refusal never bypassed)
        # PM-E-005-R2 (sec. 8): a folder below ANOTHER account's / an earlier build's SRUM B area (or a copied acquisition folder) cannot be checked
        # by this account's hand-off -> refused here (never imported as a general import); this account's own area keeps the hand-off check
        if ($null -eq $an -and (@(([string]$t.path).Substring(3).Split('\') | Where-Object { $_ -match '(?i)^NIKKE_SRUM_ACQ_?$|^NIKKE_SRUM_ACQ_.' }).Count -gt 0)) { Say '  このフォルダは、SRUM の取得結果（ほかのアカウントや以前の版のもの、またはそのコピー）の中にあり、引き渡しの確認ができないため選べません。' 'Yellow'; continue }
        $hv=$null
        if ($null -ne $an) {
            if ($an -eq '') { Say '  SRUM の取得結果の保存先の中では、取得結果の srum_files フォルダだけを選べます。' 'Yellow'; continue }
            $hv=Test-SrumBAcqHandoff $an ''
            if (@('complete','partial') -cnotcontains $hv.state) { Say ('  この取得結果は、引き渡しの確認に合格しませんでした（{0}）。選べません。' -f $hv.state) 'Yellow'; continue }
        }
        $c=$false; if ($t.cloud) { if (-not (Confirm-SrumImportCloud)) { continue }; $c=$true }
        $import=$t.path; $consent=$c
        if ($null -ne $hv) { $partial=[bool]$hv.partial; $script:SrumBLast=$hv } else { $partial=$false; $script:SrumBLast=$null; $bOn=$false; try { $bOn=[bool](Get-SrumBIntegrationState).runnable } catch { $bOn=$false }; if ($bOn) { Say '  ・このフォルダは SRUM の取得結果の保存先の外にあるため、引き渡しの確認は行っていません（一般の取り込みとして扱います。取得や引き渡しが確認されたという意味ではありません）。' 'Yellow' } else { Say '  ・引き渡しの確認は行っていません（一般の取り込みとして扱います。取得や引き渡しが確認されたという意味ではありません）。' 'Yellow' } }   # S5 (review A1-1): only for the accepted folder; E-RC1 §3
    }
    $out=$null
    while ($null -eq $out) {
        Say ''; Say '■ SRUM の解析結果の保存先（ほかの人が読めない、この PC の内蔵ドライブの「既にあるフォルダ」を選びます）' 'Cyan'
        Say '  ・選んだフォルダの中に、新しい解析結果のフォルダの名前をこのツールが決めます。フォルダは SRUM の解析で作られます。'
        $sel=Read-SrumFolder 'output'; if ($null -eq $sel) { Say '中止しました。取り込みは行っていません。'; return (& $cancelAfter) }; if ($sel -eq '') { continue }
        $leaf=New-SrumOutputLeaf ([DateTime]::UtcNow) ([Guid]::NewGuid().ToString('N').Substring(0,8))
        $t=Test-SrumOutputFolder $sel $case $import $leaf; if (-not $t.ok) { Say ('  {0}' -f $t.reason) 'Yellow'; continue }
        $out=$t
    }
    $focus=$null
    while ($null -eq $focus) {
        Say ''; Say '■ 重点的に調べる期間（タイムゾーン付きで入力。例：2026-11-01T00:00+09:00 や 2026-10-31T15:00Z）' 'Cyan'
        $fs=Ask '開始の日時（Q で中止）' 'srum_period_start' -Value; if ($fs -match '^[Qq]$') { Say '中止しました。取り込みは行っていません。'; return (& $cancelAfter) }
        $fe=Ask '終了の日時（Q で中止）' 'srum_period_end' -Value; if ($fe -match '^[Qq]$') { Say '中止しました。取り込みは行っていません。'; return (& $cancelAfter) }
        $f=Test-SrumFocusPair $fs $fe; if (-not $f.ok) { Say '  日時の形式が正しくないか、開始が終了より後です。タイムゾーン（Z や +09:00）を付けて入力してください。' 'Yellow'; continue }
        $focus=$f
    }
    $plan=[pscustomobject]@{case=$case; import=$import; importCloudConsented=$consent; parent=$out.parent; leaf=[IO.Path]::GetFileName($out.path); final=$out.path}
    Say ''; Say '■ SRUM の取り込みの開始' 'Cyan'
    Say ('  調査記録　　　　　　　：{0}' -f $plan.case); Say ('  保全済みの SRUM 　　　：{0}' -f $plan.import)
    Say ('  解析結果の親フォルダ　：{0}' -f $plan.parent); Say ('  新しい解析結果のフォルダ：{0}（まだ作られていません）' -f $plan.final)
    Say ('  重点期間　　　　　　　：{0} ～ {1}' -f $focus.start,$focus.end)
    if ($partial) { Say '  ・この SRUM は部分取得です（完全な取得ではありません）。結果は一部の記録だけについてのものです。' 'Yellow' }
    $a=Ask 'この内容で SRUM の取り込みを開始しますか？（Y=開始 / N=中止）（Y/N）' 'srum_import_start' @('N','Y')
    if ($a -notmatch '^[Yy]$') { Say '中止しました。取り込みは行っていません。'; return (& $cancelAfter) }
    $relaySha=''; $relayNonce=''; $relayNonceSha=''
    if ($script:GuiMode) {
        # PM-EI-GUI-UX-003 R-01: the two questions of the SRUM A tool (L4) are asked HERE in the GUI with L4's own texts; L4 then gets the answers
        # and the SHA-256 of these texts (it refuses another version) and never asks in its window. Anything but Y -> nothing started.
        Say ''; Say '■ SRUM の取り込み・解析ツールの確認' 'Cyan'
        Say '  ・下の文は、SRUM の取り込み・解析ツールの説明です。この画面からの起動は、文中の「この製品で承認され、有効になっている起動経路」にあたります。文中のほかの条件（ネットワークからの切断など）も確かめてください。'
        foreach($l in @(Get-SrumL4ConsentLines)) { Say $l }
        $c1=Ask '上の内容に同意して続けますか？（Y/N）' 'srum_l4_consent' @('N','Y')
        if ($c1 -notmatch '^[Yy]$') { Say '中止しました。取り込みは行っていません。'; return (& $cancelAfter) }
        $b0t=@(Get-SrumL4B0Lines)
        Say ''; Say ('■ '+[string]$b0t[0]) 'Cyan'
        Say '  ・この回答は、あなた自身の申告です。このツールは確認しません。SRUM を取り込むとこの PC に記録が残るため、その前に、調べたい PC の証拠保全（NIKKE_B0_… の保存）を最後まで終えているかを答えてください。分からない場合は「いいえ」を選んでください。' 'Yellow'
        Say ('  ・'+[string]$b0t[1])
        $c2=Ask 'B0 証拠保全は完了していますか？（Y/N）' 'srum_b0_declared' @('N','Y')
        if ($c2 -notmatch '^[Yy]$') { Say 'B0 保全を先に行ってください。取り込みは行っていません。' 'Yellow'; return (& $cancelAfter) }
        $relaySha=Get-SrumL4ConsentSha
        $relayNonce=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')   # review K P1-1: per run; given to L4 only through its environment
        $hN=[Security.Cryptography.SHA256]::Create(); try { $relayNonceSha=([BitConverter]::ToString($hN.ComputeHash([Text.Encoding]::ASCII.GetBytes($relayNonce)))).Replace('-','').ToLowerInvariant() } finally { $hN.Dispose() }
    }
    $re=Test-SrumLaunchState $plan
    if (-not $re.ok) { Say ''; Say ('SRUM を開始しません。{0}' -f (Get-SrumLaunchStopText $re.code)) 'Red'; Say '  取り込みの処理は起動していません。必要なら、もう一度最初から選び直してください。'; return (& $stopAfter) }
    $k=Test-SrumKitIntegrity $script:KitRoot
    if (-not $k.ok) { Say ''; Say 'SRUM は利用できません（SRUM のファイルが確認時から変わっています）。開始しません。' 'Red'; return (& $stopAfter) }
    $l4=[IO.Path]::Combine($script:KitRoot,[string]$script:SrumL4File)
    $argLine=$null
    try { $argLine=New-SrumArguments $l4 ($plan.case.TrimEnd('\')) ($plan.import.TrimEnd('\')) ($plan.final.TrimEnd('\')) $focus.start $focus.end $relaySha $relayNonceSha } catch { Say ''; Say 'フォルダの場所または日時が条件に合わないため、SRUM を開始できません。取り込みの処理は起動していません。' 'Red'; return (& $stopAfter) }
    $st=$null
    if (-not (Test-DfirGuiMayStart 'srum_a' 'own')) { return (& $stopAfter) }   # GUI-R01: the connection must be up right before the start
    if ($relayNonce) { [Environment]::SetEnvironmentVariable('NIKKE_L4_GUI_RELAY',$relayNonce,'Process') }   # review K P1-1: inherited by THIS L4 start only
    try { $st=Start-SrumProcess $argLine } catch { $st=[pscustomobject]@{started='unknown'; exited='unknown'; exitCode=$null; note='caller_error'} }
    finally { if ($relayNonce) { [Environment]::SetEnvironmentVariable('NIKKE_L4_GUI_RELAY',$null,'Process') } }
    $st=Split-SrumL4Exit $st ([bool]$relayNonce); $ra=Get-SrumAReason $st   # C3b-02: base exit code and reason apart, before anything judges the code
    $o=Get-SrumLaunchOutcome $st
    $script:GuiTrack.srumReason=[string]$ra.word; $script:GuiTrack.srumReasonWhat=[string]$ra.what; $script:GuiTrack.srumReasonNext=[string]$ra.next
    $script:GuiTrack.srumRan=$true; $script:GuiTrack.srumOutcome=$o; Send-DfirChild 'srum_a' 'ended' 'own'
    $l7=$null; try { $l7=Get-SrumL7ReaderState $st $plan.final } catch { $l7=[pscustomobject]@{state='unconfirmed'; code='reader_error'} }   # S4: L-07
    Show-SrumResult $o $plan.final $l7 ([bool]$partial) $ra
    Show-SrumL7Result $l7 ([bool]$partial)
    # RC1 (S5-R04): only what THIS run used; the SRUM B result only when it belongs to exactly this import folder
    $sbThis=$null; if ($null -ne $script:SrumBLast -and -not [string]::IsNullOrEmpty([string]$script:SrumBLast.importFolder) -and ([string]$script:SrumBLast.importFolder).TrimEnd('\').Equals(([string]$plan.import).TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)) { $sbThis=[pscustomobject]@{state=[string]$script:SrumBLast.state; acquisitionStatus=(Get-Prop $script:SrumBLast 'acquisitionStatus' $null); recordProtection=(Get-Prop $script:SrumBLast 'recordProtection' $null)} }
    $script:SrumLastRun=[pscustomobject]@{case=$plan.case; import=$plan.import; analysis=$plan.final; focusStart=$focus.start; focusEnd=$focus.end
        l4=[pscustomobject]@{started=[string](Get-Prop $st 'started' 'unknown'); exited=[string](Get-Prop $st 'exited' 'unknown'); exitCode=(Get-Prop $st 'exitCode' $null)}
        l7=$l7; completionSha256=$(if($null -ne $l7){Get-Prop $l7 'completionSha256' $null}else{$null}); partial=[bool]$partial; srumb=$sbThis}
    $sreR=$null; try { $sreR=Invoke-SrumSreStep $script:SrumLastRun } catch { $sreR=$null }   # RC1: SRE never changes this exit code
    $script:SrumLastRun | Add-Member -NotePropertyName sre -NotePropertyValue $sreR -Force
    try { Show-SrumFinalSummary $l7 ([bool]$partial) $sreR $ra } catch { Say '  （まとめを表示できませんでした。上の表示を確認してください）' 'Yellow' }   # PM-E-018 U-1: display only, the exit code is not touched
    $rcF=[int]$o.launcherExit
    if ($acqNow -and ($rcF -eq 30 -or ($rcF -eq 0 -and -not [bool]$o.importComplete))) { [void](& $stopAfter); $rcF=31 }   # review A M1: L4 not started / L4 10 after an acquisition
    return $rcF
}
function Get-SrumBIntegrationState {
    # PM-E-005-R1 (pure): SRUM B is offered ONLY when this file carries an approval id and EXACTLY the four pinned J-005 run files
    # (lower-case SHA-256). No bin / output-root values any more (kit-relative srumb, per-user output root). Production values are empty.
    $ok=$false; $why='no_pinned_build'
    try {
        $files=$script:SrumBBinFiles
        if (($files -is [Collections.IDictionary]) -and $files.Count -gt 0) {
            $why=''
            if ([string]$script:SrumBApprovedBuild -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$') { $why='approval_form' }
            else {
                $keys=@($files.Keys | ForEach-Object { [string]$_ })
                if ($keys.Count -ne 4 -or @($script:SrumBRequiredFiles | Where-Object { $keys -cnotcontains $_ }).Count -gt 0 -or @($keys | Where-Object { ([string]$files[$_]) -cnotmatch '^[0-9a-f]{64}$' }).Count -gt 0) { $why='manifest_invalid' }
            }
            $ok=($why -eq '')
        }
    } catch { $ok=$false; $why='error' }
    return [pscustomobject]@{runnable=$ok; reason=$why}
}
function Get-SrumBSecurityFacts([string]$Path,[bool]$IsDir) {
    # S3: owner SID and access rules of one bin item (read only; replaced by a provider in the synthetic tests). $null = unknown.
    try {
        $sec=$null; if ($IsDir) { $sec=[IO.Directory]::GetAccessControl($Path) } else { $sec=[IO.File]::GetAccessControl($Path) }
        $own=$sec.GetOwner([Security.Principal.SecurityIdentifier]); $rules=New-Object System.Collections.ArrayList
        foreach($r in $sec.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            [void]$rules.Add([pscustomobject]@{sid=[string]$r.IdentityReference.Value; allow=($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow); rights=[int]$r.FileSystemRights; inheritOnly=(($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0); inherited=[bool]$r.IsInherited})
        }
        return [pscustomobject]@{owner=$(if($null -ne $own){[string]$own.Value}else{$null}); rules=@($rules.ToArray()); protected=[bool]$sec.AreAccessRulesProtected}   # E-F05: + protected / inherited
    } catch { return $null }
}
function Test-SrumBAdminOnly($Facts) {
    # S3 (pure): $true only when the owner is Administrators / SYSTEM / TrustedInstaller and no allow ACE that applies to the item
    # gives any other principal a write / append / delete / attribute / ACL / owner / generic write right. Unknown -> $false.
    if ($null -eq $Facts) { return $false }
    $owners=@('S-1-5-32-544','S-1-5-18','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $admin=@($owners+'S-1-3-0')   # same principal set as SRUM B Test-SvaAclWritableByNonAdmin
    if ($owners -cnotcontains [string]$Facts.owner) { return $false }
    $rules=@($Facts.rules); if ($rules.Count -eq 0) { return $false }
    $write=0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach($r in $rules) {
        if ($null -eq $r -or -not ($r.rights -is [int]) -or -not ($r.allow -is [bool])) { return $false }
        if (-not $r.allow -or [bool]$r.inheritOnly) { continue }
        if ($admin -ccontains [string]$r.sid) { continue }
        if (($r.rights -band $write) -ne 0) { return $false }
    }
    return $true
}
function Test-SrumBAncestorsSafe([object[]]$List) {
    # S3-R01 (pure; SRUM B Test-SvaAncestorAclSafe rule, C1-05 / B-R15): for EVERY ancestor the owner is Administrators / SYSTEM /
    # TrustedInstaller and no allow ACE that applies to the folder itself gives a non-administrative principal DELETE, DELETE_CHILD,
    # WRITE_DAC, WRITE_OWNER or GENERIC_ALL (a standard user could otherwise rename / replace the next folder). Creating NEW
    # sub-folders is allowed. Inherit-only ACEs do not count; deny ACEs are not credited. No ancestor / unknown / empty -> $false.
    $owners=@('S-1-5-32-544','S-1-5-18','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $admin=@($owners+'S-1-3-0')
    $mask=0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000
    if ($null -eq $List -or @($List).Count -eq 0) { return $false }
    foreach($f in @($List)) {
        if ($null -eq $f -or $owners -cnotcontains [string]$f.owner) { return $false }
        $rules=@($f.rules); if ($rules.Count -eq 0) { return $false }
        foreach($r in $rules) {
            if ($null -eq $r -or -not ($r.rights -is [int]) -or -not ($r.allow -is [bool])) { return $false }
            if (-not $r.allow -or [bool]$r.inheritOnly -or ($admin -ccontains [string]$r.sid)) { continue }
            if (($r.rights -band $mask) -ne 0) { return $false }
        }
    }
    return $true
}
function Test-SrumBAdminFolder([string]$Folder) {
    # S3-R01: an admin-controlled folder BEFORE it is used by this non-elevated process: plain local Fixed NTFS path through plain
    # folders (attribute allow-list: no reparse / offline / recall / pinned), the folder admin-only, every ancestor up to the
    # drive root safe (Test-SrumBAncestorsSafe). Fixed codes.
    $f=([string]$Folder).TrimEnd('\')
    if (-not (Test-CoreArgValue $f) -or $f.Length -le 3 -or (Test-SrumShortNameString $f)) { return 'path' }
    $df=Get-SrumDriveFacts $f.Substring(0,3)
    if ($df.type -ne 'Fixed' -or -not $df.ready -or $df.format -ne 'NTFS') { return 'drive' }
    $ch=Test-SrumPathChain $f
    if (-not $ch.ok) { return 'chain' }
    if (-not $ch.exists) {
        # FIX-R03: an absent folder is 'missing' ONLY after every EXISTING ancestor up to the drive root passed the same ancestor rule as an
        # existing folder (owner admin, no DELETE / DELETE_CHILD / WRITE_DAC / WRITE_OWNER / GENERIC_ALL for others). An ancestor whose state,
        # attributes or ACL cannot be read -> 'unknown'; an unsafe one -> 'ancestor_unsafe'. Never "absent" when it could not be checked.
        $anc=New-Object System.Collections.ArrayList; $p=[IO.Path]::GetDirectoryName($f)
        while (-not [string]::IsNullOrEmpty($p)) {
            $pa=Get-SrumPathAttributes $p
            if ($null -ne $pa) {
                if ((Test-SrumAttrOk $pa 'dir') -cne 'ok') { return 'unknown' }
                $fx=Get-SrumBSecurityFacts $p $true; if ($null -eq $fx) { return 'unknown' }
                [void]$anc.Add($fx)
            }
            $q=[IO.Path]::GetDirectoryName($p); if ($q -eq $p) { break }; $p=$q
        }
        if ($anc.Count -eq 0) { return 'unknown' }
        if (-not (Test-SrumBAncestorsSafe @($anc.ToArray()))) { return 'ancestor_unsafe' }
        return 'missing'
    }
    if (-not (Test-SrumBAdminOnly (Get-SrumBSecurityFacts $f $true))) { return 'not_admin_only' }
    $anc=New-Object System.Collections.ArrayList; $p=[IO.Path]::GetDirectoryName($f)
    while (-not [string]::IsNullOrEmpty($p)) { [void]$anc.Add((Get-SrumBSecurityFacts $p $true)); $q=[IO.Path]::GetDirectoryName($p); if ($q -eq $p) { break }; $p=$q }
    if (-not (Test-SrumBAncestorsSafe @($anc.ToArray()))) { return 'ancestor_unsafe' }
    return 'ok'
}
function Get-SrumBUserEnvironmentNames {
    # RC1: names of THIS user's environment variables that an elevated process of the same profile also receives: HKCU\Environment
    # and HKCU\Volatile Environment with its per-session subkeys (review A1-M1). Read only; any read error -> $null (refused).
    # Replaced in the synthetic tests.
    try {
        $n=New-Object System.Collections.ArrayList
        foreach($k in [Environment]::GetEnvironmentVariables([EnvironmentVariableTarget]::User).Keys) { [void]$n.Add([string]$k) }
        $ve=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Volatile Environment',$false)
        if ($null -ne $ve) {
            try {
                foreach($v in $ve.GetValueNames()) { [void]$n.Add([string]$v) }
                foreach($s in $ve.GetSubKeyNames()) { $sk=$ve.OpenSubKey($s,$false); if ($null -eq $sk) { return $null }; try { foreach($v in $sk.GetValueNames()) { [void]$n.Add([string]$v) } } finally { $sk.Close() } }
            } finally { $ve.Close() }
        }
        return ,([string[]]$n.ToArray())
    } catch { return $null }
}
function Test-SrumBElevationEnvironment {
    # RC1 (R7-C01): with an administrator account in Admin Approval Mode, the elevated powershell.exe gets an environment built from the
    # SAME user profile, which medium-integrity code can change. CLR profiler / runtime override variables would load code into the elevated
    # .NET process before the SRUM B loader runs. Refuse the elevation when any such variable is set for this user (or cannot be read).
    # Point in time only (a change between this check and the UAC prompt is not prevented); see the RC1 report for the remaining condition.
    $n=Get-SrumBUserEnvironmentNames
    if ($null -eq $n) { return [pscustomobject]@{ok=$false; code='env_unreadable'} }
    # E-RC1-FIX (J-003 FINAL hand-off sec. 5): + APPDOMAIN_MANAGER_ASM / APPDOMAIN_MANAGER_TYPE. CORECLR_* / DOTNET_* stay refused here
    # although the J-003 elevated side does not refuse them (.NET Framework does not read them): a deliberately STRICTER launcher rule.
    $bad=@($n | Where-Object { $_ -match '^(?i)(COR_ENABLE_PROFILING|COR_PROFILER|COR_PROFILER_PATH(_32|_64)?|CORECLR_.*|COMPLUS_.*|DOTNET_.*|APPDOMAIN_MANAGER_ASM|APPDOMAIN_MANAGER_TYPE|PSModulePath|PSModuleAnalysisCachePath|PSExecutionPolicyPreference|__PSLockdownPolicy|windir|SystemRoot|SystemDrive|ComSpec|PATHEXT)$' })   # review A1-S1
    if ($bad.Count -gt 0) { return [pscustomobject]@{ok=$false; code='env_runtime_override'} }
    return [pscustomobject]@{ok=$true; code=''}
}
function Get-SrumBZoneState([string]$Path) {
    # PM-E-005-R1 (J005 sec. 7), read only, non-elevated, BEFORE the UAC prompt: the download mark of ONE plain local script. RemoteSigned treats
    # ZoneId 3 (Internet) / 4 (Restricted) as remote (synthetic probe: ZoneId 3 refused, 1 runs; 4 by documentation) -> 'internet'; ZoneId 0-2 or
    # no stream -> 'none'; a stream that cannot be read / parsed, more than one, or larger than 4 KiB -> 'unknown'. A file system without streams
    # (not NTFS / ReFS, e.g. FAT32 / exFAT) -> 'none'. A usability gate, not a security property (same-user code can strip a mark). Never removes,
    # rewrites or copies the mark. Plain local path only (Test-CoreArgValue first: no UNC / relative access).
    if (-not (Test-CoreArgValue $Path)) { return 'unknown' }
    try {
        if ((Test-SrumBKitAttr (Get-SrumPathAttributes $Path) $Path 'kitfile') -cne 'ok') { return 'unknown' }   # PM-E-006 W2: plain local file only
        $df=Get-SrumDriveFacts $Path.Substring(0,3)
        if ($null -eq $df -or @('Fixed','Removable') -notcontains [string]$df.type -or -not [bool]$df.ready) { return 'unknown' }   # review A S-1
        $fmt=[string]$df.format
        if (@('FAT','FAT32','exFAT') -contains $fmt) { return 'none' }   # no alternate data streams on these file systems
        if (@('NTFS','ReFS') -notcontains $fmt) { return 'unknown' }
        $st=@(Get-Item -LiteralPath $Path -Stream * -ErrorAction Stop)
        $zi=@($st | Where-Object { [string]$_.Stream -ieq 'Zone.Identifier' })
        if ($zi.Count -eq 0) { return 'none' }
        if ($zi.Count -ne 1 -or [long]$zi[0].Length -gt 4096) { return 'unknown' }
        $txt=[string](Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -Raw -ErrorAction Stop)
        $m=[regex]::Matches($txt,'(?im)^[ \t]*ZoneId[ \t]*=[ \t]*([0-9]{1,2})[ \t]*\r?$')
        if ($m.Count -ne 1) { return 'unknown' }
        $z=[int]$m[0].Groups[1].Value
        if (@(3,4) -contains $z) { return 'internet' }
        if (@(0,1,2) -contains $z) { return 'none' }
        return 'unknown'
    } catch { return 'unknown' }
}
function Get-SrumBZoneTargets {
    # PM-E-005-R1 (J005 sec. 7): the scripts a RemoteSigned child would run after the UAC prompt: the elevated entry, the hand-off check and (when
    # SRUM A is connected) the SRUM A start script.
    $kf=Get-SrumBKitFolder
    $t=@([IO.Path]::Combine($kf,'Start-SrumVssAcquire.ps1'),[IO.Path]::Combine($kf,'Test-SrumVssHandoff.ps1'))
    $a=$false; try { $a=[bool](Get-SrumIntegrationState).runnable } catch { $a=$false }
    if ($a) { $t+=[IO.Path]::Combine([string]$script:KitRoot,[string]$script:SrumL4File); foreach($k in @($script:SrumKitFiles.Keys)) { if ([string]$k -cne [string]$script:SrumL4File -and [string]$k -match '(?i)\.(ps1|psm1)$') { $t+=[IO.Path]::Combine([string]$script:KitRoot,[string]$k) } } }   # PM-E-005-R2: every SRUM A executable
    return ,([string[]]$t)
}
function Get-SrumChildPolicy {
    # PM-E-012 (C-1 / C-2 / C-3): 'Bypass' only when THIS build carries SrumChildPolicy='Bypass' AND an approved SRUM build id; anything else -> 'RemoteSigned'.
    $v=''; $a=''; try { $v=[string]$script:SrumChildPolicy; $a=[string]$script:SrumApprovedBuild } catch { $v=''; $a='' }
    if ($v -ceq 'Bypass' -and $a -cmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$') { return 'Bypass' }   # review R-09: the approval-id form, not only "not empty"
    return 'RemoteSigned'
}
function Test-SrumBNoZoneMark([string[]]$Paths) {
    # PM-E-005-R1 (pure over Get-SrumBZoneState): ok only when EVERY given file is confirmed 'none'. internet -> MOTW_PRESENT; not readable /
    # not plain / not parsable -> MOTW_UNKNOWN (refused, never treated as absent). No list -> MOTW_UNKNOWN.
    # PM-E-012 N02-4: in a build whose approved start method is the process-only Bypass (Get-SrumChildPolicy), a CONFIRMED download mark
    # (zone 3 / 4) is expected on a normally downloaded kit and no longer predicts a refused start -> accepted. An unreadable / unknown mark
    # stays MOTW_UNKNOWN (refused). The mark is never removed or changed.
    if ($null -eq $Paths -or @($Paths).Count -eq 0) { return [pscustomobject]@{ok=$false; code='MOTW_UNKNOWN'} }
    $unk=$false; $byp=((Get-SrumChildPolicy) -ceq 'Bypass')
    foreach($p in @($Paths)) { $z=Get-SrumBZoneState ([string]$p); if ($z -ceq 'internet') { if ($byp) { continue }; return [pscustomobject]@{ok=$false; code='MOTW_PRESENT'} }; if ($z -cne 'none') { $unk=$true } }
    if ($unk) { return [pscustomobject]@{ok=$false; code='MOTW_UNKNOWN'} }
    return [pscustomobject]@{ok=$true; code=''}
}
function Test-SrumBHandoffSidForm([string]$Sid) {
    # J005 sec. 3 (pure): the elevated side's -HandoffUserSid form (case-sensitive). Other tokens (e.g. Microsoft Entra ID S-1-12-1-...) -> SRUM B not offered.
    return ([string]$Sid -cmatch '^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{3,10}\z')
}
function Get-SrumBOutputRootName([string]$Sid) {
    # J005 sec. 5 (pure): NIKKE_SRUM_ACQ_U + the first 12 lower-case hex digits of SHA-256(ASCII(SID.ToUpperInvariant())). $null for a SID outside the form.
    if (-not (Test-SrumBHandoffSidForm $Sid)) { return $null }
    $h=[Security.Cryptography.SHA256]::Create()
    try { $d=$h.ComputeHash([Text.Encoding]::ASCII.GetBytes($Sid.ToUpperInvariant())) } finally { $h.Dispose() }
    return ('NIKKE_SRUM_ACQ_U'+((-join ($d | ForEach-Object { $_.ToString('x2') })).Substring(0,12)))
}
function Get-SrumBOutputRoot([string]$Sid) {
    # J005 sec. 5: <system drive from [Environment]::SystemDirectory>\<Get-SrumBOutputRootName>. One folder directly below the drive root, never a
    # build value. Replaced in the synthetic tests. $null = not determinable.
    $n=Get-SrumBOutputRootName $Sid; if ($null -eq $n) { return $null }
    $sd=[Environment]::SystemDirectory; if ($sd -notmatch '^[A-Za-z]:\\') { return $null }
    return ($sd.Substring(0,3)+$n)
}
function Resolve-SrumBOutputRoot {
    # PM-E-005-R1: the output root of the account running this launcher (token SID); the ONLY writer of $script:SrumBOutputRoot.
    # $null (and '') when the SID cannot be read or is not in the contract form.
    $sid=$null; try { $sid=[string](Get-SrumTokenFacts).sid } catch { $sid=$null }
    $r=$null; if (Test-SrumBHandoffSidForm $sid) { try { $r=Get-SrumBOutputRoot $sid } catch { $r=$null } }
    if ($null -eq $r -or -not (Test-CoreArgValue $r)) { $script:SrumBOutputRoot=''; return $null }
    $script:SrumBOutputRoot=$r; return $r
}
function Get-SrumBKitFolder {
    # J005 sec. 3: the kit's SRUM B folder (replaces the admin-only bin of method C).
    return [IO.Path]::Combine([string]$script:KitRoot,'srumb')
}
function Get-SrumBIsVolumeLetter([string]$Letter) {
    # PM-E-005-R1 (J005 sec. 4): $true when the drive letter belongs to a local volume (Win32_Volume, local WMI only: a SUBST or mapped network
    # drive has no volume with that letter), $false when not, $null when unknown. Replaced in the synthetic tests.
    if ($Letter -cnotmatch '^[A-Za-z]:$') { return $null }
    try { return (@(Get-CimInstance -ClassName Win32_Volume -Filter ("DriveLetter='"+$Letter.ToUpperInvariant()+"'") -ErrorAction Stop).Count -ge 1) } catch { return $null }
}
function Test-SrumBKitAttr($Attr,[string]$Path,[string]$Kind) {
    # PM-E-006-PRE-FINAL W2 (owner policy): the SRUM B kit allows only plain local files / folders, exactly like the base checks (Test-SrumAttrOk,
    # used by Test-KitIntegrity and the SRUM A kit check). EVERY reparse point is refused - symbolic link, junction, cloud-sync placeholder,
    # WOF, ProjFS or a kind that cannot be told apart; the link kind reported by PowerShell is NOT used (an empty LinkType is no reason to allow).
    # An online-only / offline / recall / unpinned item is reported as 'not_local' first (its own notice). $Path is kept for the callers.
    # Kind dir | kitfile. Returns 'ok' | 'not_local' | 'link' | 'unknown' | 'type' | 'attr'.
    if ($null -eq $Attr -or -not ($Attr -is [int]) -or $Attr -lt 0) { return 'unknown' }
    if (($Attr -band (0x1000 -bor 0x40000 -bor 0x400000 -bor 0x100000)) -ne 0) { return 'not_local' }
    switch (Test-SrumAttrOk $Attr $Kind) {
        'ok'      { return 'ok' }
        'reparse' { return 'link' }   # any reparse point
        'type'    { return 'type' }
        'unknown' { return 'unknown' }
        default   { return 'attr' }   # 'cloud' (e.g. pinned without a reparse point) / 'attr'
    }
}
function Test-SrumBKitChain([string]$Full) {
    # PM-E-005-R2: like Test-SrumPathChain, but every EXISTING segment goes through Test-SrumBKitAttr 'dir' (PM-E-006 W2: plain local folders
    # only; any reparse point / online-only / unknown segment is refused). Stops at the first absent segment (exists=$false).
    $r=[ordered]@{ok=$false; exists=$false; code=''}
    if ($Full.Length -le 3) { $r.code='path'; return [pscustomobject]$r }
    $cur=$Full.Substring(0,3)
    foreach($seg in $Full.Substring(3).TrimEnd('\').Split('\')) {
        if ($seg.Length -eq 0) { $r.code='path'; return [pscustomobject]$r }
        $cur=[IO.Path]::Combine($cur,$seg)
        $a=Get-SrumPathAttributes $cur
        if ($null -eq $a) { $r.ok=$true; $r.exists=$false; return [pscustomobject]$r }
        $k=Test-SrumBKitAttr $a $cur 'dir'
        if ($k -cne 'ok') { $r.code=$k; return [pscustomobject]$r }
    }
    $r.ok=$true; $r.exists=$true
    return [pscustomobject]$r
}
function Get-SrumAZoneTargets {
    # PM-E-010 N02-3 (read only, no question, no start): the SRUM A scripts PowerShell runs under the current start method B
    # (-ExecutionPolicy RemoteSigned -File <L4>): the L4 and every other pinned .ps1 / .psm1 of the SRUM A set. RemoteSigned refuses a script
    # with a download mark (Zone 3 / 4), so the start is stopped BEFORE it with a plain notice instead of a refused start (exit 31). A mark that
    # cannot be read is never taken as "no mark" (Get-SrumBZoneState / Test-SrumBNoZoneMark: MOTW_UNKNOWN). The mark is never removed.
    $t=@([IO.Path]::Combine([string]$script:KitRoot,[string]$script:SrumL4File))
    foreach($k in @($script:SrumKitFiles.Keys)) { if ([string]$k -cne [string]$script:SrumL4File -and [string]$k -match '(?i)\.(ps1|psm1)$') { $t+=[IO.Path]::Combine([string]$script:KitRoot,[string]$k) } }
    return ,([string[]]$t)
}
function Show-SrumAZoneStop([string]$Code) {
    # PM-E-010 N02-3: plain notice; nothing is changed, unblocked or retried.
    Say ''
    if ($Code -ceq 'MOTW_PRESENT') { Say 'SRUM の解析は開始しません。SRUM のファイルに、インターネットから入手したことを示す印（MOTW）が付いているため、この版の起動方式では Windows が実行を止めます。' 'Yellow' }
    else { Say 'SRUM の解析は開始しません。SRUM のファイルの、インターネットから入手したことを示す印（MOTW）の有無を確認できませんでした（確認できないことを「印なし」とは扱いません）。' 'Yellow' }
    Say ('  （確認のコード：{0}）' -f $Code)
    Say '  ・印を外したり、PC の設定を変えたりしないでください。証拠保全・調査の結果には影響しません。SRUM がないことは「通信なし」「問題なし」という意味ではありません。必要な場合は、詳しい人や専門家に相談してください。'
}
function Test-SrumBFollowUpReady {
    # PM-E-005-R2 (sec. 8): a new VSS acquisition is offered only when the later steps can run in THIS build: SRUM A connected (pinned) and its
    # executables intact (Test-SrumKitIntegrity). The hand-off script is covered by the kit trust and the download-mark check (all SRUM A
    # executables are in Get-SrumBZoneTargets). Replaced in the synthetic tests where SRUM A is not part of the fixture.
    $sa=$null; try { $sa=Get-SrumIntegrationState } catch { $sa=$null }
    if ($null -eq $sa -or -not [bool]$sa.runnable) { return [pscustomobject]@{ok=$false; code='SRUMA_NOT_AVAILABLE'} }
    $k=$null; try { $k=Test-SrumKitIntegrity $script:KitRoot } catch { $k=$null }
    if ($null -eq $k -or -not [bool]$k.ok) { return [pscustomobject]@{ok=$false; code='SRUMA_KIT_MISMATCH'} }
    # PM-E-010 N02-1: the SRE evaluation must be able to follow too (full-feature product); not connected / not determinable -> no acquisition offered
    $se=$null; try { $se=Get-SreIntegrationState } catch { $se=$null }
    if ($null -eq $se -or -not ((Get-Prop $se 'runnable' $false) -eq $true)) { return [pscustomobject]@{ok=$false; code='SRE_NOT_AVAILABLE'} }
    return [pscustomobject]@{ok=$true; code=''}
}
function Test-SrumBKitPath([string]$Folder) {
    # PM-E-005-R1 (J005 sec. 4, Test-SvaKitPathText + E's stricter rules), read only, BEFORE any UAC, on the kit's srumb folder:
    # - J rules: X:\ form (no UNC / \\?\), none of * ? " < > |, no ':' after the drive, at most 200 characters; drive type Fixed or Removable;
    #   not a SUBST / mapped network letter (no local volume with that letter).
    # - E, stricter (allowed by J005 sec. 4): the plain local path rule (Test-CoreArgValue), no 8.3 short names, every segment a plain EXISTING
    #   folder (Test-SrumPathChain: no reparse point / cloud placeholder / offline / recall).
    # Owner / ACL are checked separately (Test-SrumBKitAclSafe, PM-E-018-K002 F-03, inside Test-SrumBKitTrust). '' = ok | KIT_PATH_UNSUPPORTED | KIT_PATH_TOO_LONG | KIT_PATH_CHAIN.
    $f=[string]$Folder
    if ($f -cnotmatch '^[A-Za-z]:\\' -or $f.IndexOfAny([char[]]'*?"<>|') -ge 0 -or $f.IndexOf(':',2) -ge 0) { return 'KIT_PATH_UNSUPPORTED' }
    if ($f.Length -gt 200) { return 'KIT_PATH_TOO_LONG' }
    if (-not (Test-CoreArgValue $f) -or (Test-SrumShortNameString $f)) { return 'KIT_PATH_UNSUPPORTED' }
    $df=Get-SrumDriveFacts $f.Substring(0,3)
    if ($null -eq $df -or @('Fixed','Removable') -notcontains [string]$df.type -or -not [bool]$df.ready) { return 'KIT_PATH_UNSUPPORTED' }
    if ((Get-SrumBIsVolumeLetter $f.Substring(0,2)) -ne $true) { return 'KIT_PATH_UNSUPPORTED' }
    $ch=Test-SrumBKitChain $f   # PM-E-006 W2: plain local folders only; any reparse point / online-only / unknown refused
    if (-not $ch.ok -and [string]$ch.code -ceq 'not_local') { return 'KIT_PATH_NOT_LOCAL' }
    if (-not $ch.ok -or -not $ch.exists) { return 'KIT_PATH_CHAIN' }
    return ''
}
function Test-SrumBKitAclItem($Facts,[string]$UserSid,[bool]$Ancestor,[bool]$DriveRoot=$false) {
    # PM-E-018-K002 F-03 (pure). Trust boundary: SYSTEM, BUILTIN\Administrators, TrustedInstaller and the current user (the account that runs this
    # launcher and answers the UAC prompt; same-user tampering stays the K-07 residual). CREATOR OWNER ACEs count as trusted, as in Test-SrumBAdminOnly.
    # kit item (folder / file): the owner is one of these four and no allow ACE that applies to the item gives ANY OTHER principal a write / append /
    #   extended-attribute / delete-child / attribute / delete / ACL / owner / generic-all / generic-write right.
    # ancestor (every folder above the kit folder, up to the drive root): the owner is one of these four and no allow ACE that applies to the folder
    #   itself gives another principal DELETE, DELETE_CHILD, WRITE_DAC, WRITE_OWNER or GENERIC_ALL (rename / replace of the next folder). Creating
    #   NEW sub-folders is allowed (e.g. the default "create folders" right of Authenticated Users on a drive root). For the drive root itself DELETE
    #   is not counted (a root cannot be deleted or renamed; e.g. the default Modify of Authenticated Users on a data drive root).
    # Inherit-only ACEs do not apply to the item; deny ACEs are not credited. Unknown owner / no rule / malformed rule / bad SID -> $false.
    if ($null -eq $Facts -or -not (Test-SrumBHandoffSidForm $UserSid)) { return $false }
    $owners=@('S-1-5-32-544','S-1-5-18','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',$UserSid)
    $trusted=@($owners+'S-1-3-0')
    if ($owners -cnotcontains [string]$Facts.owner) { return $false }
    $rules=@($Facts.rules); if ($rules.Count -eq 0) { return $false }
    if ($Ancestor -and $DriveRoot) { $mask=0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000 }   # a drive root itself cannot be deleted / renamed (review FB-04)
    elseif ($Ancestor) { $mask=0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 }
    else { $mask=0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000 }
    foreach($r in $rules) {
        if ($null -eq $r -or -not ($r.rights -is [int]) -or -not ($r.allow -is [bool])) { return $false }
        if (-not $r.allow -or [bool]$r.inheritOnly -or ($trusted -ccontains [string]$r.sid)) { continue }
        if (($r.rights -band $mask) -ne 0) { return $false }
    }
    return $true
}
function Test-SrumBKitAclSafe([string]$KitFolder) {
    # PM-E-018-K002 F-03 (read only, non-elevated; called from Test-SrumBKitTrust, i.e. before SRUM B is offered, again after Y, right before the
    # UAC prompt and before the hand-off). Items: the kit folder, its srumb folder, the four srumb run files (the elevated entry and what it uses)
    # the launcher file (holds the pins) and the start .cmd. Ancestors: every folder above the kit folder up to the drive root (rename / replace of the path).
    # Facts come from Get-SrumBSecurityFacts (owner + rules; replaced by a provider in the synthetic tests). Nothing is changed, repaired or taken
    # over (no ACL change, no ownership change). 'ok' = no OTHER ordinary account can modify / replace these by their ACL at this moment; it is NOT
    # authenticity: a launcher modified before it started is not detected, and the same user is not a boundary (K-07). 'ok' | 'UNSAFE' | 'UNKNOWN'.
    $sid=$null; try { $sid=[string](Get-SrumTokenFacts).sid } catch { $sid=$null }
    if (-not (Test-SrumBHandoffSidForm $sid)) { return 'UNKNOWN' }
    $root=([string]$script:KitRoot).TrimEnd('\')
    if ($root.Length -le 3 -or [string]::IsNullOrEmpty($KitFolder)) { return 'UNSAFE' }   # a kit directly in a drive root is not a per-user folder
    $items=New-Object System.Collections.ArrayList
    [void]$items.Add(@($root,$true)); [void]$items.Add(@($KitFolder,$true))
    foreach($n in @($script:SrumBRequiredFiles)) { [void]$items.Add(@([IO.Path]::Combine($KitFolder,[string]$n),$false)) }
    [void]$items.Add(@([IO.Path]::Combine($root,'Start-NikkeDfir.ps1'),$false)); [void]$items.Add(@([IO.Path]::Combine($root,'NIKKE_DFIRを起動.cmd'),$false))   # review FB-03: the start .cmd too
    foreach($it in $items) {
        $fx=Get-SrumBSecurityFacts ([string]$it[0]) ([bool]$it[1]); if ($null -eq $fx) { return 'UNKNOWN' }
        if (-not (Test-SrumBKitAclItem $fx $sid $false)) { return 'UNSAFE' }
    }
    $p=[IO.Path]::GetDirectoryName($root); $cnt=0
    while (-not [string]::IsNullOrEmpty($p)) {
        $fx=Get-SrumBSecurityFacts $p $true; if ($null -eq $fx) { return 'UNKNOWN' }
        if (-not (Test-SrumBKitAclItem $fx $sid $true ($p.Length -le 3))) { return 'UNSAFE' }
        $cnt++; $q=[IO.Path]::GetDirectoryName($p); if ([string]::IsNullOrEmpty($q) -or $q -eq $p) { break }; $p=$q
    }
    if ($cnt -eq 0) { return 'UNKNOWN' }
    return 'ok'
}
function Get-SrumBKitFileSha256([string]$Path) {
    # PM-E-005-R1 (J005 sec. 3 item 4): the file is read ONCE, at most 4 MiB (+1 byte to detect a larger file); SHA-256 of exactly the bytes read.
    # $null = unreadable or larger than 4 MiB.
    $fs=$null
    try {
        $fs=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $max=4MB; $buf=New-Object byte[] ($max+1); $n=0
        while ($n -lt $buf.Length) { $r=$fs.Read($buf,$n,$buf.Length-$n); if ($r -le 0) { break }; $n+=$r }
        if ($n -gt $max) { return $null }
        $h=[Security.Cryptography.SHA256]::Create(); try { $d=$h.ComputeHash($buf,0,$n) } finally { $h.Dispose() }
        return (-join ($d | ForEach-Object { $_.ToString('x2') }))
    } catch { return $null } finally { if ($null -ne $fs) { $fs.Dispose() } }
}
function Test-SrumBKitTrust {
    # PM-E-005-R1 (replaces Test-SrumBBinTrust; J005 sec. 3 / 4): non-elevated, read only, before SRUM B is offered and again right before the
    # UAC prompt: (1) the kit's srumb folder passes Test-SrumBKitPath (2) the kit and this user's output root do not overlap (3) the folder holds
    # EXACTLY the four pinned names (an extra entry such as Install-SrumBBin.ps1 = mismatch) (4) each is a plain local file (no directory /
    # offline / recall / reparse) (5) each is read once (<= 4 MiB) and its SHA-256 equals the pin (6) PM-E-018-K002 F-03: owner / ACL of the kit
    # folder, srumb, the four run files, the launcher file and every ancestor (Test-SrumBKitAclSafe). A pass is internal consistency with this launcher, NOT authenticity (the pins travel with the kit; R7-C01 2(c) residual,
    # accepted by PM-SRUMB-FUNCTION-001). The elevated entry re-checks the names and hashes itself (phase D, trusted loader) - meaningful only while the
    # entry file itself is unmodified (powershell.exe reads it from the kit after the UAC prompt; R7-C01 2(c) residual).
    $one={ param($c) [pscustomobject]@{ok=$false; code=$c} }
    try {
        if (-not (Get-SrumBIntegrationState).runnable) { return (& $one 'not_integrated') }
        $kf=Get-SrumBKitFolder
        $pc=Test-SrumBKitPath $kf; if ($pc -cne '') { return (& $one $pc) }
        $sbRoot=[string]$script:SrumBOutputRoot
        if ([string]::IsNullOrEmpty($sbRoot)) { return (& $one 'KIT_CHECK_FAILED') }
        if ((Test-SrumOverlap ([string]$script:KitRoot).TrimEnd('\') $sbRoot) -or (Test-SrumOverlap $kf $sbRoot)) { return (& $one 'KIT_OUTPUT_OVERLAP') }
        $names=@(); try { $names=@([IO.Directory]::GetFileSystemEntries($kf) | ForEach-Object { [IO.Path]::GetFileName($_) }) } catch { return (& $one 'KIT_CHECK_FAILED') }
        foreach($n in $script:SrumBRequiredFiles) { if ($names -cnotcontains $n) { return (& $one ('KIT_FILE_MISSING:'+$n)) } }
        if ($names.Count -ne 4) { return (& $one 'KIT_FILE_SET') }
        foreach($n in $script:SrumBRequiredFiles) {
            $p=[IO.Path]::Combine($kf,$n)
            $ka=Test-SrumBKitAttr (Get-SrumPathAttributes $p) $p 'kitfile'
            if ($ka -ceq 'not_local') { return (& $one ('KIT_FILE_NOT_LOCAL:'+$n)) }; if ($ka -cne 'ok') { return (& $one ('KIT_FILE_ATTR:'+$n)) }   # review A S1
            $sha=Get-SrumBKitFileSha256 $p
            if ($null -eq $sha -or $sha -cne [string]$script:SrumBBinFiles[$n]) { return (& $one ('KIT_FILE_SHA_MISMATCH:'+$n)) }
        }
        $acl='UNKNOWN'; try { $acl=[string](Test-SrumBKitAclSafe $kf) } catch { $acl='UNKNOWN' }   # PM-E-018-K002 F-03
        if ($acl -cne 'ok') { return (& $one ('KIT_ACL_'+$acl)) }
        return [pscustomobject]@{ok=$true; code=''}
    } catch { return (& $one 'KIT_CHECK_FAILED') }
}
function Get-SrumBAccountFacts {
    # PM-E-005-R1 (read only; replaced in the synthetic tests): splitAdmin = BUILTIN\Administrators is a DENY-ONLY group of this non-elevated token
    # PM-E-014 E013-D01: the claim type is the .NET standard ClaimTypes.DenyOnlySid (http://schemas.xmlsoap.org/ws/2005/05/identity/claims/denyonlysid);
    # the former literal (schemas.microsoft.com/ws/2008/06/...) never matched a real token. Exact match only (no other claim type is accepted).
    # (= the split token of an administrator: UAC consent with the same account); EnableLUA / ConsentPromptBehaviorAdmin from the local UAC policy
    # (HKLM, admin-only values). $null fields = not readable.
    $r=[ordered]@{splitAdmin=$null; enableLua=$null; cpba=$null}
    try { $id=[Security.Principal.WindowsIdentity]::GetCurrent(); $r.splitAdmin=(@($id.Claims | Where-Object { [string]$_.Type -ceq [System.Security.Claims.ClaimTypes]::DenyOnlySid -and [string]$_.Value -ceq 'S-1-5-32-544' }).Count -gt 0) } catch { $r.splitAdmin=$null }
    try {
        $k=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',$false)
        if ($null -ne $k) { try { $v=$k.GetValue('EnableLUA',$null); if ($v -is [int]) { $r.enableLua=$v }; $v=$k.GetValue('ConsentPromptBehaviorAdmin',$null); if ($v -is [int]) { $r.cpba=$v } } finally { $k.Close() } }
    } catch { }
    return [pscustomobject]$r
}
function Test-SrumBAccountEligible([string]$Sid) {
    # PM-E-005-R1 (J005 sec. 3 / 6; PM-E-005 internal review A M-1; owner decision D-P2 pending), BEFORE SRUM B is offered:
    # - the token SID must have the elevated side's form (otherwise the entry always refuses after the UAC prompt) -> else not offered;
    # - same-account elevation: split administrator token + EnableLUA = 1 + ConsentPromptBehaviorAdmin 2 / 4 / 5 (consent prompt; 0 = silent
    #   elevation, 1 / 3 = a credential prompt that accepts ANOTHER administrator's credentials -> refused); unreadable -> refused;
    # - a standard user (credential prompt of another account) only when $script:SrumBAllowOtherCredential (D-P2) is $true.
    # A pre-UAC snapshot relying on admin-only local policy; the elevated side's same-SID check is only a secondary check.
    if (-not (Test-SrumBHandoffSidForm $Sid)) { return [pscustomobject]@{ok=$false; code='account_sid_unsupported'; kind=''} }
    $f=$null; try { $f=Get-SrumBAccountFacts } catch { $f=$null }
    if ($null -eq $f -or -not ($f.splitAdmin -is [bool])) { return [pscustomobject]@{ok=$false; code='account_unknown'; kind=''} }
    if ($f.splitAdmin) {
        if (-not ($f.enableLua -is [int]) -or -not ($f.cpba -is [int])) { return [pscustomobject]@{ok=$false; code='uac_policy_unknown'; kind=''} }
        if ($f.enableLua -ne 1 -or @(2,4,5) -notcontains $f.cpba) { return [pscustomobject]@{ok=$false; code='uac_policy_unsupported'; kind=''} }
        return [pscustomobject]@{ok=$true; code=''; kind='same_account'}
    }
    if ([bool]$script:SrumBAllowOtherCredential) { return [pscustomobject]@{ok=$true; code=''; kind='other_credential'} }
    return [pscustomobject]@{ok=$false; code='account_standard_user'; kind=''}
}
function New-SrumBAcquireArguments([string]$KitFolder,[string]$OutputRoot,[string]$Sid) {
    # PM-E-005-R1 (J005 sec. 6, pure): -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "<kit>\srumb\Start-SrumVssAcquire.ps1"
    # -OutputRoot "<per-user output root>" (no trailing backslash) -HandoffUserSid <token SID of the launcher's account> + the four pinned values
    # + the single-run switch (passed only after the user's explicit consent in Invoke-SrumBStep). Never -PlanOnly.
    foreach($v in @($KitFolder,$OutputRoot)) { if (-not (Test-CoreArgValue $v)) { throw 'SRUMB_ARG_REFUSED' } }
    if (-not (Test-SrumBHandoffSidForm $Sid)) { throw 'SRUMB_ARG_REFUSED' }
    $f=$script:SrumBBinFiles
    foreach($n in $script:SrumBRequiredFiles) { if (([string]$f[$n]) -cnotmatch '^[0-9a-f]{64}$') { throw 'SRUMB_ARG_REFUSED' } }
    return ('-NoProfile -NonInteractive -ExecutionPolicy {7} -File "{0}" -OutputRoot "{1}" -HandoffUserSid {2} -ExpectedModuleSha256 {3} -ExpectedEntrySha256 {4} -ExpectedHandoffSha256 {5} -ExpectedPrecheckSha256 {6} -IHaveOwnerApprovalForSingleVssRun' -f [IO.Path]::Combine($KitFolder,'Start-SrumVssAcquire.ps1'),$OutputRoot,$Sid,$f['NIKKE-SrumVssAcquire.ps1'],$f['Start-SrumVssAcquire.ps1'],$f['Test-SrumVssHandoff.ps1'],$f['Invoke-SrumVssPrecheck.ps1'],(Get-SrumChildPolicy))   # PM-E-012 C-1
}
function Close-SrumBHeldFiles($Held) {
    # PM-E-012 K07-H: closes every held handle (idempotent; never throws)
    if ($null -eq $Held) { return }
    foreach($f in @($Held.ToArray())) { try { $f.Dispose() } catch {} }
    try { $Held.Clear() } catch {}
}
function Open-SrumBHeldFiles([string]$Folder,$Pins,[string[]]$Names) {
    # PM-E-012 K07-H (defence in depth, NOT authenticity): one read handle per file with FileShare.Read only, taken right before the elevated
    # start. While held, other processes may still READ the file (powershell.exe -File, the entry's own loader) but, under the normal Windows
    # sharing rules, nobody may open it for writing, delete it, rename it or replace it in place. The SHA-256 is computed from the HELD stream
    # (never hash-then-open). Any failure closes every handle taken so far and returns ok=$false (the caller does NOT start; no silent fallback).
    $held=New-Object System.Collections.ArrayList
    try {
        foreach($n in $Names) {
            $p=[IO.Path]::Combine($Folder,$n); $fs=$null
            try { $fs=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read) } catch { $fs=$null }
            if ($null -eq $fs) { Close-SrumBHeldFiles $held; return [pscustomobject]@{ok=$false; code=('KIT_HOLD_FAILED:'+$n); held=$null} }
            [void]$held.Add($fs)
            if ($fs.Length -gt 4MB) { Close-SrumBHeldFiles $held; return [pscustomobject]@{ok=$false; code=('KIT_HOLD_SHA_MISMATCH:'+$n); held=$null} }
            $fs.Position=0; $h=[Security.Cryptography.SHA256]::Create(); try { $d=$h.ComputeHash($fs) } finally { $h.Dispose() }; $fs.Position=0
            $hex=-join ($d | ForEach-Object { $_.ToString('x2') })
            if ($hex -cne [string]$Pins[$n]) { Close-SrumBHeldFiles $held; return [pscustomobject]@{ok=$false; code=('KIT_HOLD_SHA_MISMATCH:'+$n); held=$null} }
        }
        return [pscustomobject]@{ok=$true; code=''; held=$held}
    } catch { Close-SrumBHeldFiles $held; return [pscustomobject]@{ok=$false; code='KIT_HOLD_FAILED'; held=$null} }
}
function Start-SrumBElevatedProcess([string]$Arguments) {
    # S3: the ONLY elevated start of this launcher. 64-bit Windows PowerShell from [Environment]::SystemDirectory via ShellExecute
    # with Verb runas (UAC: the user confirms or cancels), own window. PM-E-005-R1: the file it runs lies in the user's kit (<kit>\srumb),
    # checked by Test-SrumBKitTrust right before; it is NOT protected from same-user replacement (R7-C01 2(c) residual). Waits; never kills, restarts or retries. started = not_started (incl. UAC cancelled,
    # note uac_cancelled) | started | unknown; exited / exitCode as in Start-SrumProcess.
    $r=[ordered]@{started='not_started'; exited='unknown'; exitCode=$null; note=''}
    $exe=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell','v1.0','powershell.exe')
    if (-not [IO.File]::Exists($exe)) { $r.note='exe_missing'; return [pscustomobject]$r }
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$exe; $psi.Arguments=$Arguments; $psi.UseShellExecute=$true; $psi.Verb='runas'
    $psi.WorkingDirectory=[Environment]::SystemDirectory
    $proc=$null
    if ($script:GuiMode -and -not (Confirm-DfirGuiNotice 'uac' ([ordered]@{program=$exe; publisher='Microsoft Windows'}))) { $r.note='gui_unavailable'; return [pscustomobject]$r }   # GUI-R01: the GUI must acknowledge the UAC notice (shown to the user), else nothing is started (confirmed not started)
    try { $proc=[Diagnostics.Process]::Start($psi) }
    catch [ComponentModel.Win32Exception] {
        $ne=[int]$_.Exception.NativeErrorCode
        if ($ne -eq 1223) { $r.note='uac_cancelled'; return [pscustomobject]$r }
        if (@(2,3) -contains $ne) { $r.note='start_file_not_found'; return [pscustomobject]$r }
        $r.started='unknown'; $r.note='start_error'; return [pscustomobject]$r
    }
    catch { $r.started='unknown'; $r.note='start_error'; return [pscustomobject]$r }
    if ($null -eq $proc) { $r.started='unknown'; $r.note='no_process_object'; return [pscustomobject]$r }
    $r.started='started'
    try {
        $done=$false
        try { while (-not $proc.WaitForExit(500)) { }; $done=$true } catch { $r.note='wait_error' }
        if ($done) { $r.exited='exited'; try { $r.exitCode=[int]$proc.ExitCode } catch { $r.exitCode=$null; $r.note='exit_code_unavailable' } }
    } finally { try { $proc.Dispose() } catch {} }
    Send-DfirChild 'srum_b' $(if($r.exited -ceq 'exited'){'ended'}else{'unknown'}) 'uac'   # gui-v1 (review P1-2)
    return [pscustomobject]$r
}
function Get-SrumBUtcNow {
    # E-RC1-FIX: the clock read used for the acquisition window (replaced by a provider in the synthetic tests).
    return [DateTime]::UtcNow
}
function Test-SrumBAcqNameInWindow([string]$Name,[DateTime]$StartUtc,[DateTime]$EndUtc) {
    # E-RC1-FIX (J-003 FINAL hand-off sec. 3.2 / 10-5, pure): the UTC time in an acquisition folder name (NIKKE_SRUM_ACQ_<yyyyMMddTHHmmssZ>_<8 hex>)
    # lies between the moment right before this launcher started the elevated entry (rounded down to the second) and the moment it
    # received the exit code. A folder made by another session or by hand earlier / later is never taken as this run's acquisition.
    # Bad name / bad times / unparseable -> $false.
    $mt=[regex]::Match([string]$Name,'^NIKKE_SRUM_ACQ_(\d{8}T\d{6})Z_[0-9a-f]{8}\z')
    if (-not $mt.Success) { return $false }
    if ($StartUtc.Kind -ne [DateTimeKind]::Utc -or $EndUtc.Kind -ne [DateTimeKind]::Utc -or $EndUtc -lt $StartUtc) { return $false }
    $t=[DateTime]::MinValue
    if (-not [DateTime]::TryParseExact($mt.Groups[1].Value,'yyyyMMdd\THHmmss',[Globalization.CultureInfo]::InvariantCulture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal),[ref]$t)) { return $false }
    $lo=New-Object DateTime ($StartUtc.Ticks - ($StartUtc.Ticks % [TimeSpan]::TicksPerSecond)),([DateTimeKind]::Utc)
    return ($t -ge $lo -and $t -le $EndUtc)
}
function Get-SrumBRefusalClassTable {
    # A3 (PM-RC1-QUALITY-FINAL-001; pure): the EXACT allow-list of the code names the elevated entry may put into its refusal record
    # (NIKKE_SRUM_REFUSAL_*.txt) -> the reason class used for the user text. A name that is not a key here makes the whole record invalid
    # (nothing of it is shown). Codes the entry never records (DEST_* / ACCOUNT_* / ENV_* / LAUNCH_* / HANDOFF_SID_* / SOURCE_SYSDIR_*) are
    # deliberately absent. No prefix matching.
    $t=@{}
    foreach($c in @('STORAGE_HEADROOM_LOW')) { $t[$c]='storage_low' }
    foreach($c in @('STORAGE_MISSING_WITH_SHADOWS','STORAGE_AMBIGUOUS','STORAGE_VALUES_UNREADABLE','STORAGE_VOLUME_UNIDENTIFIED','STORAGE_LIST_FAILED')) { $t[$c]='storage_state' }
    foreach($c in @('WRITERS_NOT_STABLE','WRITERS_LAST_ERROR','WRITERS_LAST_ERROR_UNKNOWN','WRITERS_STATE_UNKNOWN','WRITERS_CMD_FAILED','WRITERS_NO_OUTPUT')) { $t[$c]='writers' }
    foreach($c in @('SHADOW_LIST_FAILED','VOLUME_UNKNOWN','VOLUME_NAME_UNKNOWN','PREEXISTING_UNKNOWN','PREEXISTING_FORMAT')) { $t[$c]='vss_read' }
    foreach($c in @('MACHINE_POLICY_SET_OR_UNKNOWN','USER_POLICY_SET_OR_UNKNOWN','POLICY_UNKNOWN')) { $t[$c]='policy' }
    foreach($c in @('KIT_PATH_UNSUPPORTED','KIT_PATH_TOO_LONG','KIT_OUTPUT_OVERLAP','KIT_CHECK_FAILED','KIT_PATH_REPARSE','KIT_FILE_MISSING','KIT_FILE_NOT_LOCAL','KIT_FILE_REPARSE','KIT_FILE_SHA_MISMATCH','EXPECTED_FILES_MISSING','EXPECTED_FILES_INVALID')) { $t[$c]='kit' }
    foreach($c in @('NATIVE_COMPILE_FAILED','NATIVE_CWD_NOT_SET','NATIVE_ENV_CLR_OVERRIDE_PRESENT','NATIVE_TEMP_NOT_SET','NATIVE_TEMP_PATH_INVALID','NATIVE_TEMP_FOLDER_FAILED','NATIVE_TEMP_FOLDER_MISSING','NATIVE_TEMP_FOLDER_FACTS_INVALID','NATIVE_TEMP_FOLDER_REPARSE_OR_OFFLINE','NATIVE_TEMP_FOLDER_OWNER_UNEXPECTED','NATIVE_TEMP_FOLDER_DACL_NOT_PROTECTED','NATIVE_TEMP_FOLDER_DACL_UNEXPECTED','NATIVE_TEMP_FOLDER_HANDOFF_CANNOT_READ','NATIVE_TEMP_FOLDER_NOT_EMPTY','NATIVE_TEMP_FOLDER_UNEXPECTED_CONTENT')) { $t[$c]='native' }
    foreach($c in @('NOT_APPROVED')) { $t[$c]='approval' }
    foreach($c in @('CODES_TRUNCATED')) { $t[$c]='more' }
    return $t
}
function Get-SrumBIncidentCodes {
    # C3a-02 (pure): the EXACT allow-list of the code names of an incident record (NIKKE_SRUM_INCIDENT_*.txt) -> short Japanese description.
    return [ordered]@{
        'SNAPSHOT_CREATE_FAILED'='シャドウコピーを作れませんでした'; 'SNAPSHOT_CREATE_ERROR'='シャドウコピーの作成中にエラーが起きました'
        'SNAPSHOT_NOT_IDENTIFIED'='作ったシャドウコピーを、自分のものと確認できませんでした'; 'SNAPSHOT_VOLUME_MISMATCH'='作ったシャドウコピーのドライブを確認できませんでした'
        'SNAPSHOT_ID_PREEXISTING'='作ったシャドウコピーを、既存のものと区別できませんでした'; 'SNAPSHOT_TIME_UNVERIFIED'='作ったシャドウコピーの時刻を確認できませんでした'
        'ENUMERATION_INCOMPLETE'='シャドウコピーの中の SRUM のファイルの一覧を最後まで読めませんでした'; 'SRUDB_NOT_IN_SNAPSHOT'='シャドウコピーの中に SRUM のデータベースがありませんでした'
        'COPY_STAGE_ERROR'='コピーの途中でエラーが起きました'; 'ENTRY_UNEXPECTED_ERROR'='取得の処理で想定外のエラーが起きました'; 'RECORD_NOT_COMPLETE'='取得の記録を最後まで書けませんでした'
        'ACQ_FOLDER_MISSING'='取得結果のフォルダを確認できませんでした'; 'ACQ_FOLDER_UNSAFE'='取得結果のフォルダの安全を確認できませんでした'
    }
}
function ConvertFrom-SrumBIncidentRecord($Bytes) {
    # C3a-02 (pure): the bytes of ONE incident record -> { ok; code; cleanup; preexisting; shadow }. Strict like ConvertFrom-SrumBRefusalRecord: exactly
    # the five fixed lines with closed values; a folder code outside the list is reduced to ACQ_FOLDER_UNSAFE, any other unknown code -> ok=$false.
    $bad=[pscustomobject]@{ok=$false; code=''; cleanup='unknown'; preexisting='unknown'; shadow='unknown'}
    if (-not ($Bytes -is [byte[]]) -or $Bytes.Length -lt 1 -or $Bytes.Length -gt 1024) { return $bad }
    foreach($b in $Bytes) { if (-not ($b -eq 13 -or $b -eq 10 -or ($b -ge 0x20 -and $b -le 0x7e))) { return $bad } }
    $m=[regex]::Match([Text.Encoding]::ASCII.GetString($Bytes),'\Anikke_srumb_incident=1\r\ncode=([A-Z][A-Z0-9_]{2,63})\r\ncleanup=(not_created|creation_unknown|deleted|kept_uncertain|failed|unknown)\r\npreexisting_unchanged=(true|false|unknown)\r\nown_shadow=(none|unknown|\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\})\r\n\z')
    if (-not $m.Success) { return $bad }
    $c=[string]$m.Groups[1].Value; $tab=Get-SrumBIncidentCodes
    if (@($tab.Keys) -cnotcontains $c) { if ($c -cmatch '^ACQ_FOLDER_[A-Z_]+$') { $c='ACQ_FOLDER_UNSAFE' } else { return $bad } }
    return [pscustomobject]@{ok=$true; code=$c; cleanup=[string]$m.Groups[2].Value; preexisting=[string]$m.Groups[3].Value; shadow=$(if([string]$m.Groups[4].Value -cmatch '^\{'){'created'}else{[string]$m.Groups[4].Value})}
}
function ConvertFrom-SrumBRefusalRecord($Bytes) {
    # A3 (pure): the bytes of ONE refusal record -> { ok; stage; codes }. Strict: 1..1024 bytes, printable ASCII + CR LF only, exactly
    # the three fixed lines, 1..17 code names, every name a key of Get-SrumBRefusalClassTable (case-sensitive), no name twice. Anything else ->
    # ok=$false with no codes: a record is shown completely or not at all, never repaired, never shown as free text.
    $bad=[pscustomobject]@{ok=$false; stage=''; codes=@()}
    if (-not ($Bytes -is [byte[]]) -or $Bytes.Length -lt 1 -or $Bytes.Length -gt 1024) { return $bad }
    foreach($b in $Bytes) { if (-not ($b -eq 13 -or $b -eq 10 -or ($b -ge 0x20 -and $b -le 0x7e))) { return $bad } }
    $m=[regex]::Match([Text.Encoding]::ASCII.GetString($Bytes),'\Anikke_srumb_refusal=1\r\nstage=(precheck|dest_root|prepare)\r\ncodes=([A-Z][A-Z0-9_]{2,63}(?:,[A-Z][A-Z0-9_]{2,63}){0,16})\r\n\z')
    if (-not $m.Success) { return $bad }
    $tab=Get-SrumBRefusalClassTable; $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $codes=@($m.Groups[2].Value.Split(','))
    foreach($c in $codes) { if (@($tab.Keys) -cnotcontains $c) { return $bad }; if (-not $seen.Add([string]$c)) { return $bad } }
    return [pscustomobject]@{ok=$true; stage=[string]$m.Groups[1].Value; codes=$codes}
}
function Test-SrumBRefusalNameInWindow([string]$Name,[DateTime]$StartUtc,[DateTime]$EndUtc,[string]$Kind='REFUSAL') {
    # A3 (pure): like Test-SrumBAcqNameInWindow, for a refusal record name NIKKE_SRUM_REFUSAL_<yyyyMMddTHHmmssZ>_<8 hex>.txt: its UTC
    # time lies between the moment right before THIS launcher started the elevated entry (rounded down to the second) and the moment it received
    # the exit code. A record of an earlier run is never taken as this run's reason. Bad name / bad times -> $false.
    $mt=[regex]::Match([string]$Name,('^NIKKE_SRUM_'+$(if($Kind -ceq 'INCIDENT'){'INCIDENT'}else{'REFUSAL'})+'_(\d{8}T\d{6})Z_[0-9a-f]{8}\.txt\z'))
    if (-not $mt.Success) { return $false }
    if ($StartUtc.Kind -ne [DateTimeKind]::Utc -or $EndUtc.Kind -ne [DateTimeKind]::Utc -or $EndUtc -lt $StartUtc) { return $false }
    $t=[DateTime]::MinValue
    if (-not [DateTime]::TryParseExact($mt.Groups[1].Value,'yyyyMMdd\THHmmss',[Globalization.CultureInfo]::InvariantCulture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal),[ref]$t)) { return $false }
    $lo=New-Object DateTime ($StartUtc.Ticks - ($StartUtc.Ticks % [TimeSpan]::TicksPerSecond)),([DateTimeKind]::Utc)
    return ($t -ge $lo -and $t -le $EndUtc)
}
function Get-SrumBRecordNames([string]$Root) {
    # M-R02 (read only): the names of ALL reason records (both kinds, any time value) directly below the output root. Taken right before the elevated
    # start, so that a record that was there already is never taken for a record of this run. ok=$false = could not be listed.
    try { return [pscustomobject]@{ok=$true; names=@([IO.Directory]::GetFiles($Root,'NIKKE_SRUM_*') | ForEach-Object { [IO.Path]::GetFileName($_) } | Where-Object { $_ -match '^NIKKE_SRUM_(REFUSAL|INCIDENT)_' })} }
    catch { return [pscustomobject]@{ok=$false; names=@()} }
}
function Get-SrumBRefusalRecord([string]$Root,[DateTime]$StartUtc,[DateTime]$EndUtc,[string]$Kind='REFUSAL',$Before=$null) {
    # A3 (read only, non-elevated): this run's refusal record below the admin-only output root. state: found (codes = allow-listed
    # names) | none | ambiguous (it cannot be told which record belongs to this run) | root_unchecked (the root is not confirmed admin-only: nothing is
    # read) | untrusted (M-R01: the owner / ACL of the record file itself is not confirmed admin-only) | unreadable | invalid.
    # M-R02: $Before = the record names that existed right before the elevated start (Get-SrumBRecordNames). They are left out; without a usable list,
    # with more than one new record of any kind, or with a new record whose time value does not fit, the answer is 'ambiguous'. The time value has
    # whole seconds and no run ID: a record written by another elevated run during this start cannot be told apart (shown as "written during ...").
    # Only 'found' carries codes. ADVISORY ONLY: the SRUM B outcome / contract state (S1) and every exit code come from the entry's exit
    # code alone and never from this record; a missing, unreadable or invalid record is not an error and not a success.
    $r={ param($s,$c,$i=$null) [pscustomobject]@{state=$s; codes=@($c); kind=$(if($Kind -ceq 'INCIDENT'){'INCIDENT'}else{'REFUSAL'}); incident=$i} }   # kind INCIDENT (C3a-02): same rules, the record of a run that reached the VSS create call
    try {
        if ([string]::IsNullOrEmpty($Root) -or (Test-SrumBAdminFolder $Root) -cne 'ok') { return (& $r 'root_unchecked' @()) }
        $now=Get-SrumBRecordNames $Root; if (-not $now.ok) { return (& $r 'unreadable' @()) }
        if ($null -eq $Before -or (Get-Prop $Before 'ok' $false) -ne $true) { return (& $r 'ambiguous' @()) }
        $old=@(Get-Prop $Before 'names' @()); $new=@(@($now.names) | Where-Object { $old -notcontains $_ })
        if ($new.Count -eq 0) { return (& $r 'none' @()) }
        if ($new.Count -ne 1) { return (& $r 'ambiguous' @()) }
        if (Test-SrumBRefusalNameInWindow ([string]$new[0]) $StartUtc $EndUtc $(if($Kind -ceq 'INCIDENT'){'REFUSAL'}else{'INCIDENT'})) { return (& $r 'none' @()) }   # this run wrote a record of the other kind
        if (-not (Test-SrumBRefusalNameInWindow ([string]$new[0]) $StartUtc $EndUtc $Kind)) { return (& $r 'ambiguous' @()) }
        $names=$new
        $p=[IO.Path]::Combine($Root.TrimEnd('\'),[string]$names[0])
        if ((Test-SrumBKitAttr (Get-SrumPathAttributes $p) $p 'kitfile') -cne 'ok') { return (& $r 'unreadable' @()) }   # a plain local file only
        $b=$null
        $fs=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            # M-R01: the file itself, while it is held open without delete sharing (it cannot be replaced or renamed meanwhile): still a plain local file, owner
            # Administrators / SYSTEM / TrustedInstaller, no write / delete / ACL right for anyone else. The check of the folder leaves out
            # inherit-only entries, so a safe folder alone does not prove a safe file. Unknown -> not trusted. Nothing is changed.
            if ((Test-SrumBKitAttr (Get-SrumPathAttributes $p) $p 'kitfile') -cne 'ok') { return (& $r 'unreadable' @()) }
            if (-not (Test-SrumBAdminOnly (Get-SrumBSecurityFacts $p $false))) { return (& $r 'untrusted' @()) }
            if ($fs.Length -lt 1 -or $fs.Length -gt 1024) { return (& $r 'invalid' @()) }
            $b=New-Object byte[] ([int]$fs.Length); $n=0
            while ($n -lt $b.Length) { $k=$fs.Read($b,$n,$b.Length-$n); if ($k -le 0) { break }; $n+=$k }
            if ($n -ne $b.Length -or $fs.ReadByte() -ne -1) { return (& $r 'unreadable' @()) }
        } finally { $fs.Dispose() }
        if ($Kind -ceq 'INCIDENT') { $pi=ConvertFrom-SrumBIncidentRecord $b; if (-not $pi.ok) { return (& $r 'invalid' @()) }; return (& $r 'found' @([string]$pi.code) $pi) }
        $pr=ConvertFrom-SrumBRefusalRecord $b
        if (-not $pr.ok) { return (& $r 'invalid' @()) }
        return (& $r 'found' $pr.codes)
    } catch { return (& $r 'unreadable' @()) }
}
function Get-SrumBRefusalLines($Record) {
    # A3 (pure): the user lines shown after the fixed "stopped at the safety check" text of a refused SRUM B run (console and, through
    # Say, the GUI). Only allow-listed code names and fixed sentences; never text from the record. Never throws; no record -> a plain notice.
    $next='次にすること：基本の調査の結果はそのまま使えます。SRUM も必要な場合は、詳しい人や専門家に、この理由のコードを伝えて相談してください。'
    try {
        $st=[string](Get-Prop $Record 'state' ''); $codes=@(Get-Prop $Record 'codes' @())
        $tab=Get-SrumBRefusalClassTable
        if ($st -cne 'found' -or $codes.Count -eq 0 -or @($codes | Where-Object { @($tab.Keys) -cnotcontains [string]$_ }).Count -gt 0) {
            if (@('none','ambiguous','root_unchecked','untrusted','unreadable','invalid') -cnotcontains $st) { $st='none' }
            return @(('止まった理由を確認できませんでした（記録の状態：{0}）。理由を記録できるのは、SRUM の保存先のフォルダが既にあり、その安全を確認できた場合だけです（初めての取得では記録できません）。考えられる原因には、シャドウコピー用の保存領域の不足や、Windows のバックアップ用の部品（VSS ライター）が準備できていないことなどがありますが、今回の原因かどうかは分かりません（docs\FAQ_JA.md の Q32b）。' -f $st),
                     '次にすること：基本の調査の結果はそのまま使えます。止まった理由を調べるには、詳しい人や専門家に相談してください。')
        }
        $out=New-Object System.Collections.ArrayList
        [void]$out.Add(('止まった理由のコード（今回の取得を開始してから終わるまでの間に書かれた記録による）：{0}' -f (@($codes) -join ', ')))
        $cls=New-Object System.Collections.ArrayList
        foreach($c in $codes) { $k=[string]$tab[[string]$c]; if (-not $cls.Contains($k)) { [void]$cls.Add($k) } }
        foreach($k in @($cls.ToArray())) {
            switch -CaseSensitive ($k) {
                'storage_low'   { [void]$out.Add('理由：シャドウコピー用の保存領域（Windows が復元ポイントなどに使う領域）の残りが少なくなっています（1 GB 未満）。この状態で新しいシャドウコピーを作ると、既存の復元ポイントが Windows によって削除されるおそれがあるため、作らずに止まりました。')
                                  [void]$out.Add('次にすること：このツールは領域の設定を変えません。基本の調査の結果はそのまま使えます。SRUM も必要な場合は、詳しい人や専門家に、この理由のコードを伝えて相談してください（領域の上限を変えたり復元ポイントを消したりすると PC の状態が変わります。自分の判断だけで行わないでください）。') }
                'storage_state' { [void]$out.Add('理由：シャドウコピー用の保存領域の設定を、安全と判断できる形で読み取れませんでした（領域の登録がない、複数ある、値が読めない、のいずれかです）。'); [void]$out.Add($next) }
                'writers'       { [void]$out.Add('理由：Windows のバックアップ用の部品（VSS ライター）のどれかが、準備のできた状態ではありませんでした。ほかのバックアップ、復元ポイントの作成、更新プログラムの処理などが動いている最中や直後に起きることがあります。')
                                  [void]$out.Add('次にすること：基本の調査の結果はそのまま使えます。ほかの処理が終わるまで時間をおいてから、もう一度 SRUM の取得を選ぶと通ることがあります。証拠保全（基本の調査）が終わる前に PC を再起動しないでください。繰り返し止まる場合は、詳しい人や専門家に、この理由のコードを伝えて相談してください。') }
                'vss_read'      { [void]$out.Add('理由：既存のシャドウコピーやボリュームの情報を、Windows から確実に読み取れませんでした。'); [void]$out.Add($next) }
                'policy'        { [void]$out.Add('理由：組織のグループ ポリシーで PowerShell の実行ポリシーが設定されているか、設定を確認できませんでした。このツールは設定を変更・回避しません。'); [void]$out.Add('次にすること：この PC では SRUM の取得は使えません。基本の調査の結果はそのまま使えます。') }
                'kit'           { [void]$out.Add('理由：ツールのファイルが、確認済みの内容と一致しないか、置き場所を確認できませんでした。'); [void]$out.Add('次にすること：このフォルダのツールで SRUM の取得を続けないでください。配布元から入手し直し、この PC 内の同期されていないフォルダに展開し直してください。詳しい人や専門家に、この理由のコードを伝えて相談してください。') }
                'native'        { [void]$out.Add('理由：取得の準備（管理者専用の作業フォルダの作成と、読み取り用の部品の準備）を完了できませんでした。作業用のフォルダ（NIKKE_SRUM_TMP_ で始まるもの）が残ることがあります。消さずにそのままにしてください。'); [void]$out.Add($next) }
                'approval'      { [void]$out.Add('理由：取得の開始に必要な確認が、ツールの内部で受け渡されませんでした。'); [void]$out.Add($next) }
                'more'          { [void]$out.Add('理由のコードが多いため、一部だけを記録しています。') }
            }
        }
        return @($out.ToArray())
    } catch { return @('止まった理由のコードは表示できませんでした。基本の調査の結果はそのまま使えます。') }
}
function Get-SrumBIncidentLines($Record,$ExitCode=$null) {
    # C3a-02 (pure): user lines after the fixed text of a run that failed or could not be confirmed AFTER the VSS create call. No record is never shown
    # as "no side effect". The shadow copy ID stays in the file (for the person who helps); it is not repeated here.
    $keep='シャドウコピーは、手で削除しないでください。保存先のフォルダ（NIKKE_SRUM_ACQ_ で始まるもの）も消さずに、もう一度取得する前に、詳しい人や専門家に相談してください。'
    try {
        $st=[string](Get-Prop $Record 'state' ''); $i=Get-Prop $Record 'incident' $null
        if ($st -cne 'found' -and $ExitCode -is [int]) {
            # R2 F-2: the entry writes an incident record only when its own acquisition record is NOT complete. With exit 0 / 3 / 7 that record is complete,
            # so the exit code itself (fixed meaning, Get-SvaExitCode) says where it stopped; nothing more is claimed than the code means.
            $man='詳しい内容は、保存先のフォルダの中の取得の記録（acquisition_manifest.json）にあります。'
            if ($ExitCode -eq 3) { return @('止まった理由：SRUM のファイルの取得と記録は終わりましたが、このツールが作った一時的なシャドウコピーの削除を確認できませんでした（取得の処理の終了コード：3）。残っている可能性があります。',$man,('次にすること：'+$keep)) }
            if ($ExitCode -eq 7) { return @('止まった理由：SRUM のファイルの取得と記録は終わりましたが、以前からあったシャドウコピーに影響がないこと、またはほかのシャドウコピーの状態を確認できませんでした（取得の処理の終了コード：7）。原因は特定していません。',$man,('次にすること：'+$keep)) }
            if ($ExitCode -eq 0) { return @('止まった理由：取得の処理は、一時的なシャドウコピーの削除まで確認して終わったと報告しています（終了コード：0）。その後の、取得したファイルを受け渡す前の確認で止まりました。取得したファイルは使いません。',$man,('次にすること：'+$keep)) }
            if ($ExitCode -eq 4) { return @('止まった理由：SRUM の取得は一部だけで終わり（終了コード：4）、その後の確認で止まりました。取得したファイルは使いません。一時的なシャドウコピーの状態は、この画面では確認できません。',$man,('次にすること：'+$keep)) }
        }
        if ($st -cne 'found' -or $null -eq $i) { return @('止まった段階と理由を確認できませんでした。記録がないことは、影響がなかったという意味ではありません（一時的なシャドウコピーが残っている可能性があります）。',('次にすること：'+$keep)) }
        $out=New-Object System.Collections.ArrayList
        [void]$out.Add(('止まった理由（今回の取得を開始してから終わるまでの間に書かれた記録による）：{0}（コード：{1}）。' -f [string](Get-SrumBIncidentCodes)[[string]$i.code],[string]$i.code))
        $t=switch -CaseSensitive ([string]$i.cleanup) {
            'deleted' { '作った一時的なシャドウコピーは、削除したことを確認しました。' } 'not_created' { 'シャドウコピーは作成していません。' }
            'creation_unknown' { 'シャドウコピーが作られたかどうかを確認できませんでした。' } 'kept_uncertain' { '作った一時的なシャドウコピーを、自分のものと確実に確認できないため、安全のため削除していません。' }
            'failed' { '作った一時的なシャドウコピーの削除を確認できませんでした。残っている可能性があります。' } default { '一時的なシャドウコピーの状態を確認できませんでした。' } }
        [void]$out.Add(('シャドウコピー（取得の処理の記録による）：{0}' -f $t))
        $p=switch -CaseSensitive ([string]$i.preexisting) { 'true' { '以前からあったシャドウコピーは、すべて残っていることを確認しました。' } 'false' { '以前からあったシャドウコピーの一部が見つからなくなりました（Windows が古いものを削除した可能性があります。原因は特定していません）。' } default { '以前からあったシャドウコピーへの影響を確認できませんでした。' } }
        [void]$out.Add(('既存のシャドウコピー：{0}' -f $p))
        [void]$out.Add(('次にすること：{0}相談するときは、保存先のフォルダにある NIKKE_SRUM_INCIDENT_ で始まる記録があることを伝えてください。' -f $keep))
        return @($out.ToArray())
    } catch { return @('止まった理由を表示できませんでした。',('次にすること：'+$keep)) }
}
function Get-SrumBAcqFolders([string]$Root) {
    # S3: names of the acquisition folders directly below the output root (read only). ok=$false = cannot list.
    # E-RC1-FIX: the J-003 work folders NIKKE_SRUM_TMP_<run> beside them never match (hand-off sec. 6): they never count as acquisitions.
    try { return [pscustomobject]@{ok=$true; names=@([IO.Directory]::GetDirectories($Root) | ForEach-Object { [IO.Path]::GetFileName($_) } | Where-Object { $_ -cmatch '^NIKKE_SRUM_ACQ_\d{8}T\d{6}Z_[0-9a-f]{8}$' })} }
    catch { return [pscustomobject]@{ok=$false; names=@()} }
}
function Start-SrumBHandoffProcess([string]$AcqFolder) {
    # S3 / PM-E-005-R1: Test-SrumVssHandoff.ps1 from the kit's srumb folder, NOT elevated (this process token; the script refuses elevation itself),
    # no window, stdout read to the end; only its fixed code lines are kept. Never kills (a run that does not end = not exited).
    $r=[ordered]@{exited=$false; exitCode=$null; lines=@()}
    if (-not (Test-CoreArgValue $AcqFolder)) { return [pscustomobject]$r }
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell','v1.0','powershell.exe')
    $psi.Arguments=('-NoProfile -NonInteractive -ExecutionPolicy {2} -File "{0}" -AcqFolder "{1}"' -f [IO.Path]::Combine((Get-SrumBKitFolder),'Test-SrumVssHandoff.ps1'),$AcqFolder,(Get-SrumChildPolicy))   # PM-E-012 C-2
    $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
    $psi.WorkingDirectory=[Environment]::SystemDirectory
    if ($script:GuiMode) { $psi.RedirectStandardInput=$true }   # gui-v1: never inherits the protocol input
    $p=$null
    try { $p=[Diagnostics.Process]::Start($psi) } catch { return [pscustomobject]$r }
    if ($script:GuiMode) { try { $p.StandardInput.Close() } catch {} }
    try {
        $o=$p.StandardOutput.ReadToEndAsync(); $null=$p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(600000)) { return [pscustomobject]$r }
        $txt=''; try { if ($o.Wait(10000)) { $txt=[string]$o.Result } } catch { $txt='' }
        $r.exited=$true; $r.exitCode=[int]$p.ExitCode
        $r.lines=@($txt -split "`r?`n" | Where-Object { $_ -cmatch '^(HANDOFF|ACQUISITION_STATUS|RECORD_PROTECTION)=[A-Za-z_\-]{1,64}$' })
    } catch { $r.exited=$false } finally { try { $p.Dispose() } catch {} }
    return [pscustomobject]$r
}
function Get-SrumBOutcome($Start,$NewFolders,$Handoff) {
    # S3 (pure): the elevated entry's exit code (r7.1 / r7.2-ja Get-SvaExitCode: 0 complete, 4 partial, 3 / 7 hold, 6 record incomplete,
    # 1 failed, 2 refused / not run, 5 unexpected) and the hand-off (exit + fixed lines) are judged separately; ONLY a matching pair
    # allows the SRUM A Import: entry 0 + exit 0 + HANDOFF=OK + COMPLETE -> complete; entry 4 + exit 4 + HANDOFF=OK_PARTIAL + PARTIAL
    # -> partial (never complete). HOLD, refusal, unknown, a missing / ambiguous new folder or any mismatch -> no import. A missing
    # or unusable acquisition is never a negative finding ("unconfirmed").
    # S4 (SRE hand-over): acquisitionStatus (COMPLETE / PARTIAL from the hand-off) and recordProtection (admin_only / user_modifiable /
    # unknown / not_checked: change resistance of the acquisition record as far as the ACLs show it) are kept apart from the state.
    $mk={ param($s) [pscustomobject]@{state=$s; acqName=$null; importFolder=$null; partial=$false; acquisitionStatus=$null; recordProtection=$null} }
    if ($null -eq $Start) { return (& $mk 'unknown_start') }
    $s=[string](Get-Prop $Start 'started' ''); $x=[string](Get-Prop $Start 'exited' ''); $c=Get-Prop $Start 'exitCode' $null
    if ($s -ceq 'not_started') { if ([string](Get-Prop $Start 'note' '') -ceq 'uac_cancelled') { return (& $mk 'cancelled') }; return (& $mk 'not_started') }
    if ($s -cne 'started') { return (& $mk 'unknown_start') }
    if ($x -cne 'exited' -or -not ($c -is [int])) { return (& $mk 'not_finished') }
    if ($c -eq 2) { return (& $mk 'refused') }
    if (@(3,7) -contains $c) { return (& $mk 'hold') }
    if (@(0,4) -notcontains $c) { return (& $mk 'failed') }
    if ($null -eq $NewFolders -or -not [bool](Get-Prop $NewFolders 'ok' $false) -or @(Get-Prop $NewFolders 'names' @()).Count -ne 1) { return (& $mk 'folder_unknown') }
    $name=[string]@(Get-Prop $NewFolders 'names' @())[0]
    if ($name -cnotmatch '^NIKKE_SRUM_ACQ_\d{8}T\d{6}Z_[0-9a-f]{8}$') { return (& $mk 'folder_unknown') }
    if ($null -eq $Handoff -or -not [bool](Get-Prop $Handoff 'exited' $false) -or -not ((Get-Prop $Handoff 'exitCode' $null) -is [int])) { return (& $mk 'handoff_unknown') }
    $kv=@{}; foreach($l in @(Get-Prop $Handoff 'lines' @())) { $i=([string]$l).IndexOf('='); if ($i -gt 0) { $k=([string]$l).Substring(0,$i); if ($kv.ContainsKey($k)) { return (& $mk 'handoff_unknown') }; $kv[$k]=([string]$l).Substring($i+1) } }
    $hx=[int]$Handoff.exitCode; $hc=[string]$kv['HANDOFF']; $as=[string]$kv['ACQUISITION_STATUS']
    # E-F04: only the four contract values are kept; a missing or other value is NOT turned into 'unknown' (which is a real value meaning
    # "the hand-off could not tell"). Such a hand-off is malformed: no import, no SRUM B value for SRE (hold keeps no protection value).
    $rp=$null; if ($kv.ContainsKey('RECORD_PROTECTION') -and @('admin_only','user_modifiable','unknown','not_checked') -ccontains [string]$kv['RECORD_PROTECTION']) { $rp=[string]$kv['RECORD_PROTECTION'] }
    if ($hx -eq 3 -and $hc -ceq 'HOLD_OWNER_REVIEW') { $h=& $mk 'hold'; $h.acqName=$name; $h.recordProtection=$rp; if (@('COMPLETE','PARTIAL') -ccontains $as) { $h.acquisitionStatus=$as }; return $h }
    $o=$null
    if ($c -eq 0 -and $hx -eq 0 -and $hc -ceq 'OK' -and $as -ceq 'COMPLETE') { $o=& $mk 'complete' }
    elseif ($c -eq 4 -and $hx -eq 4 -and $hc -ceq 'OK_PARTIAL' -and $as -ceq 'PARTIAL') { $o=& $mk 'partial'; $o.partial=$true }
    else { return (& $mk 'handoff_failed') }
    if ($null -eq $rp) { return (& $mk 'handoff_unknown') }   # E-F04: matched pair but missing / non-contract protection -> no import
    $o.acqName=$name; $o.importFolder=[IO.Path]::Combine(([string]$script:SrumBOutputRoot).TrimEnd('\'),$name,'srum_files'); $o.acquisitionStatus=$as; $o.recordProtection=$rp
    return $o
}
function Get-SrumBContractState($Outcome,$EntryExitCode) {
    # PM-E-007 (PURE; J final E handoff 85aeb4aa sec. 6 / J005 contract sec. 8): this launcher's SRUM B outcome + the elevated entry's exit code ->
    # the product contract state. S0 not started (confirmed) / S1 refused before acquisition (entry 2, start AND exit confirmed: only the
    # 'refused' outcome) / S2 failed after the start (entry 1, 5) / S3 partial, post-processing confirmed (entry 4 + hand-off 4) / S4 HOLD
    # (entry 0 / 4 + hand-off 3) / S5 complete (entry 0 + hand-off 0; entry 0 alone is never S5) / S6 post-processing incomplete or unconfirmed
    # (entry 3, 6, 7; no usable acquisition folder; hand-off failed) / S7 start, end or result unknown (anything else, incl. no outcome).
    # Never derived from the launcher's own 10 / 12 / 20 / 21 / 0. J's entry code 2 is not the launcher's exit 2.
    if ($null -eq $Outcome) { return 'S7' }
    $s=[string](Get-Prop $Outcome 'state' ''); $c=$EntryExitCode; $ci=($c -is [int])
    if (@('skipped','not_started','cancelled','unavailable') -ccontains $s) { return 'S0' }
    if ($s -ceq 'refused') { return 'S1' }
    if ($s -ceq 'partial') { return 'S3' }
    if ($s -ceq 'complete') { return 'S5' }
    if ($s -ceq 'failed') { if ($ci -and @(1,5) -contains $c) { return 'S2' }; if ($ci -and $c -eq 6) { return 'S6' }; return 'S7' }
    if ($s -ceq 'hold') { if ($ci -and @(3,7) -contains $c) { return 'S6' }; if ($ci -and @(0,4) -contains $c) { return 'S4' }; return 'S7' }
    if (@('folder_unknown','handoff_failed') -ccontains $s) { return 'S6' }
    return 'S7'
}
function Get-SrumBPolicyScopeValues {
    # PM-E-007: the two Group Policy execution-policy scopes (read only). Returns @(MachinePolicy, UserPolicy) as strings; '' when unreadable.
    $r=@('','')
    try { $r[0]=[string](Get-ExecutionPolicy -Scope MachinePolicy) } catch { $r[0]='' }
    try { $r[1]=[string](Get-ExecutionPolicy -Scope UserPolicy) } catch { $r[1]='' }
    return ,$r
}
function Test-SrumBPolicyScopes {
    # PM-E-007 (J005 contract 7.3.4): SRUM B is offered only when neither Group Policy scope sets an execution policy (both 'Undefined'):
    # a policy set by GPO would make the elevated entry refuse (exit 2) or PowerShell refuse the script after the UAC prompt. Nothing is changed.
    $v=Get-SrumBPolicyScopeValues
    if (@($v).Count -ne 2 -or [string]::IsNullOrEmpty([string]$v[0]) -or [string]::IsNullOrEmpty([string]$v[1])) { return [pscustomobject]@{ok=$false; code='EP_GPO_UNKNOWN'} }
    if ([string]$v[0] -cne 'Undefined' -or [string]$v[1] -cne 'Undefined') { return [pscustomobject]@{ok=$false; code='EP_GPO_SET'} }
    return [pscustomobject]@{ok=$true; code=''}
}
function Test-SrumAPreconditions {
    # PM-K-001 K-P04 (C3-3): the conditions of the SRUM A start method (-ExecutionPolicy RemoteSigned -File, this process token), read only,
    # checked BEFORE [S] is offered, when the SRUM flow is entered and again right before the start: 64-bit Windows PowerShell 5.1 Desktop,
    # FullLanguage, non-elevated standard token (Test-SrumProcessEligibility), and BOTH Group Policy execution-policy scopes readable and
    # 'Undefined' (the same reading as SRUM B: Get-SrumBPolicyScopeValues). A scope that cannot be read is NOT taken as Undefined
    # (EP_GPO_UNKNOWN). Nothing is changed or worked around; a set policy means [S] is not offered on this PC.
    try {
        $e=Test-SrumProcessEligibility
        if ($null -eq $e -or -not ($e.ok -is [bool])) { return [pscustomobject]@{ok=$false; code='ELIG_unknown'} }
        if (-not $e.ok) { return [pscustomobject]@{ok=$false; code=('ELIG_'+[string]$e.code)} }
        $g=Test-SrumBPolicyScopes
        if ($null -eq $g -or -not ($g.ok -is [bool])) { return [pscustomobject]@{ok=$false; code='EP_GPO_UNKNOWN'} }
        if (-not $g.ok) { return [pscustomobject]@{ok=$false; code=[string]$g.code} }
        return [pscustomobject]@{ok=$true; code=''}
    } catch { return [pscustomobject]@{ok=$false; code='PRECHECK_ERROR'} }
}
function Show-SrumAPreconditionStop([string]$Code) {
    Say ''
    if ($Code -ceq 'EP_GPO_SET') { Say 'SRUM の解析は、この PC では使えません。組織のグループポリシーで PowerShell の実行ポリシーが設定されています。' 'Yellow' }
    elseif ($Code -ceq 'EP_GPO_UNKNOWN') { Say 'SRUM の解析は使えません。グループポリシーによる PowerShell の実行ポリシーの設定を確認できませんでした（未設定とは扱いません）。' 'Yellow' }
    elseif ($Code -like 'ELIG_*') { Say 'SRUM の解析は使えません。このツールが、通常のユーザーの権限・64ビット版 Windows PowerShell 5.1（制限のないモード）で動いていることを確認できません。' 'Yellow' }
    else { Say 'SRUM の解析は使えません。開始の前の確認を完了できませんでした。' 'Yellow' }
    Say ('  （確認のコード：{0}）' -f $Code)
    Say '  ・このツールは設定を変更・回避しません。証拠保全・調査の結果には影響しません。SRUM がないことは「通信なし」「問題なし」という意味ではありません。'
}
function Complete-SrumBExitCode {
    # PM-E-007 (FA-04 / J final sec. 6): modes 1 / 2 only, at every end after this run's SRUM B step. S2 / S4 / S6 / S7 -> the launcher exit code is
    # 31 whatever the basic result was (10 / 12 / 20 / 21 / 0 never hide an unconfirmed SRUM B post-processing). The basic exit code is kept
    # apart ($script:SrumBBaseExitCode) and shown; the Core result / report itself is not changed.
    if (-not [bool]$script:SrumBForce31) { return }
    $script:SrumBBaseExitCode=$script:ExitCode
    $script:ExitCode=31   # review B P3-01: set before anything is shown
    Say ''
    Say ('  ※ SRUM の取得の後処理（シャドウコピーの削除など）が終わったことを確認できませんでした。証拠保全・調査の結果そのものは変わりません。SRUM のウィンドウが開いている場合は、閉じるまで待ってください。シャドウコピーは手で削除せず、もう一度 SRUM を取得する前に、詳しい人に相談してください。（サポート情報：このツールの終了コード 31、基本の調査の終了コード {0}）' -f $script:SrumBBaseExitCode) 'Yellow'   # D2 UAT-UX-002/003
}
function Get-SrumBOutcomeText([string]$State) {
    # PM-E-005-R1: J005 sec. 10 wording (M-3, M-7, M-8, M-9 / M-10, M-11). Never "nothing changed" / "no VSS operation" for a refusal.
    switch ($State) {
        'complete'        { return 'SRUM のファイルを取得し、引き渡しの確認（Handoff）に合格しました。' }
        'partial'         { return 'SRUM のファイルの一部だけを取得しました（部分取得。完全ではありません）。取り込みはできますが、結果は「一部の記録だけ」として扱われます。' }
        'cancelled'       { return '取得を取り消しました（管理者の確認〔UAC〕で取り消されました）。何も取得していません。基本の調査の結果には影響しません。' }
        'not_started'     { return 'SRUM の取得を開始しませんでした。' }
        'refused'         { return 'SRUM の取得は、取得の前の安全の確認で止まりました。シャドウコピーは作成していません。SRUM のファイルは取得していません。保存先のフォルダ（NIKKE_SRUM_ACQ_ で始まるもの）や作業用のフォルダ（NIKKE_SRUM_TMP_ で始まるもの）が残っていても、消さずにそのままにしてください。設定は変えないでください。止まった理由と次にすることは、下の行を確認してください。' }   # R6 UXREV D2-3 (text only; A-3 would replace the reason sentence)
        'hold'            { return 'SRUM の取得で、確認が必要な状態になりました。取得のために作った一時的なシャドウコピーが残っているか、既存のシャドウコピーに変化があった可能性があります。取得したファイルが保存されている場合も、自動では解析に使いません。シャドウコピーやフォルダを手で削除せずに、詳しい人や専門家に相談してください。' }
        'not_finished'    { return 'SRUM の取得の終了を確認できませんでした。成功とは扱いません。取得の処理がまだ動いている可能性があります。シャドウコピーが残っている可能性があります。手で削除せず、もう一度取得を始める前に詳しい人や専門家に相談してください。' }
        'folder_unknown'  { return 'SRUM の取得結果のフォルダを、今回の取得として特定できませんでした（今回の起動の時間の範囲にない、一つに決まらない、または保存先を確認できない）。成功とは扱いません。' }
        'handoff_unknown' { return 'SRUM の取得結果の確認（Handoff）を完了できませんでした。成功とは扱いません。' }
        'handoff_failed'  { return 'SRUM の取得結果が、引き渡しの条件を満たしませんでした。成功とは扱いません。' }
    }
    return 'SRUM を取得できなかったか、結果を確認できませんでした。「通信していない」「感染していない」という意味ではありません。取得のために作った一時的なシャドウコピーが残っている可能性があります。シャドウコピーを手で削除せずに、もう一度取得する前に詳しい人や専門家に相談してください。'   # M-11 + M-10 (exit 1 cannot be told apart from a script-start refusal)
}
function Get-SrumBPreState {
    # PM-E-005-R1 (J005 sec. 3 / 5 / 7; replaces the method C first-setup states): read only, non-elevated, BEFORE SRUM B is offered. Order:
    # account (SID form + same-account / D-P2) -> this user's output root -> kit trust (path, overlap, four files, attributes, hashes) -> output
    # root state -> download marks of the scripts run after the UAC prompt. Output root 'ok' (exists, admin-only, safe ancestors) or 'missing'
    # (first run: absent below safe ancestors; the elevated entry creates it) pass; anything else -> hold (M-6: no UAC, nothing deleted or repaired).
    # Returns ok / code / first (output root absent) / kind (same_account | other_credential).
    $one={ param($c) [pscustomobject]@{ok=$false; code=$c; first=$false; kind=''} }
    try {
        if (-not (Get-SrumBIntegrationState).runnable) { return (& $one 'not_integrated') }
        if ([bool]$script:LockPrevAbnormal) { return (& $one 'LOCK_PREV_UNKNOWN') }   # PM-K-001 K-P02: an earlier launcher ended without releasing the lock -> no new acquisition in this run
        $sid=$null; try { $sid=[string](Get-SrumTokenFacts).sid } catch { $sid=$null }
        $ac=Test-SrumBAccountEligible $sid; if (-not $ac.ok) { return (& $one ([string]$ac.code)) }
        $sbRoot=Resolve-SrumBOutputRoot; if ($null -eq $sbRoot) { return (& $one 'account_sid_unsupported') }
        $kt=Test-SrumBKitTrust; if (-not $kt.ok) { return (& $one ([string]$kt.code)) }
        $oc='error'; try { $oc=[string](Test-SrumBAdminFolder $sbRoot) } catch { $oc='error' }
        if (@('ok','missing') -cnotcontains $oc) { return (& $one ('DEST_'+$oc)) }
        $fu=Test-SrumBFollowUpReady; if (-not $fu.ok) { return (& $one ([string]$fu.code)) }   # PM-E-005-R2: SRUM A must be able to follow
        $z=Test-SrumBNoZoneMark (Get-SrumBZoneTargets); if (-not $z.ok) { return (& $one ([string]$z.code)) }
        $gp=Test-SrumBPolicyScopes; if (-not $gp.ok) { return (& $one ([string]$gp.code)) }   # PM-E-007 (J005 contract 7.3.4): no UAC prompt that the entry would refuse
        return [pscustomobject]@{ok=$true; code=''; first=($oc -ceq 'missing'); kind=[string]$ac.kind}
    } catch { return (& $one 'error') }
}
function Show-SrumBUnavailable([string]$Code) {
    # PM-E-005-R1 (J005 sec. 9 / 10): the notice when SRUM B cannot be offered (pre-UAC checks). No setup pointer, no re-setup, nothing deleted or
    # repaired. Returns 'unavailable'.
    Say ''
    Say '■ SRUM（アプリごとの通信量の記録）の取得' 'Cyan'
    $c=[string]$Code
    if ($c -like 'KIT_FILE_NOT_LOCAL:*' -or $c -ceq 'KIT_PATH_NOT_LOCAL') { Say '  ツールのファイルがこの PC に保存されていない（オンラインだけの）ため、SRUM の取得は使えません。ツールを、ほかの一般ユーザーが書き込めない、この PC 内の同期されていないフォルダに、短い名前で展開し直してください。' 'Yellow' }   # PM-E-005-R2
    elseif ($c -ceq 'SRE_NOT_AVAILABLE') { Say '  取得した SRUM の評価の機能が、この版では使えないか確認できないため、新しい取得は行いません（取得しても後の評価まで進めないため）。' 'Yellow' }   # PM-E-010 N02-1
    elseif ($c -like 'SRUMA_*') { Say '  取得した SRUM を調べる部品（SRUM の解析）が、この版では使えないか、配布された版と一致しないため、新しい取得は行いません。保全済みの SRUM の取り込みも、この状態では行えません。' 'Yellow' }   # PM-E-005-R2
    elseif ($c -like 'KIT_ACL_*') { Say '  ツールのフォルダ（またはその上のフォルダ）を、この PC のほかの利用者が変更・置き換えできる可能性がある（またはそれを確認できない）ため、SRUM の取得は使えません。ツールを、ほかの一般ユーザーが書き込めない、この PC 内の同期されていないフォルダに、短い名前で展開し直してください。ドライブの直下に作ったフォルダや USB メモリ、共有フォルダは、ほかの利用者が書き込める場合があります。アクセス権は変更しないでください。' 'Yellow' }   # PM-E-018-K002 F-03 / F-05
    elseif ($c -like 'KIT_FILE_ATTR:*') { Say '  ツールのファイルの中に、通常のファイルではないもの（リンクや、同期フォルダの特殊なファイルなど）があるため、SRUM の取得は使えません。ツールを、ほかの一般ユーザーが書き込めない、この PC 内の同期されていないフォルダに、短い名前で展開し直してください。' 'Yellow' }   # PM-E-006 W2
    elseif ($c -like 'KIT_FILE_*' -or $c -ceq 'KIT_CHECK_FAILED') { Say '  ツールのファイルが配布された版と一致しないため、SRUM の取得は使えません。ZIP をもう一度展開し直してください。直らない場合は相談してください。' 'Yellow' }   # M-4
    elseif ($c -ceq 'KIT_OUTPUT_OVERLAP') { Say '  ツールのフォルダと SRUM の保存先が重なっているため、取得しません。ツールを別のフォルダに展開し直してください。' 'Yellow' }   # M-5b
    elseif ($c -like 'KIT_PATH_*') { Say '  このフォルダからは SRUM の取得を使えません（ネットワークの場所やネットワークドライブ、SUBST のドライブ、ジャンクションなどのリンクや同期フォルダの特殊なフォルダを含むフォルダ、短い名前〔8.3 形式〕を含む場所、またはパスが長すぎます）。ツールを、ほかの一般ユーザーが書き込めない、この PC 内の同期されていないフォルダに、短い名前で展開し直してください。' 'Yellow' }   # M-5
    elseif ($c -like 'DEST_*') { Say ('  SRUM の保存先（{0}）が想定と違う状態のため、取得しません。保存先を消したり変更したりせずに、この PC の管理者に相談してください。' -f $(if([string]::IsNullOrEmpty([string]$script:SrumBOutputRoot)){'C:\NIKKE_SRUM_ACQ_…'}else{[string]$script:SrumBOutputRoot})) 'Yellow' }   # M-6
    elseif ($c -ceq 'MOTW_PRESENT') { Say '  インターネットから入手したファイルの印があるため、Windows の設定により SRUM の取得を開始できません。基本の調査はそのまま行えます。（設定の変更や、印の一括解除はしないでください）' 'Yellow' }   # M-12
    elseif ($c -ceq 'MOTW_UNKNOWN') { Say '  ツールのファイルに付いているインターネットからの入手の印を確認できないため、SRUM の取得を開始しません。基本の調査はそのまま行えます。（設定の変更や、印の一括解除はしないでください）' 'Yellow' }
    elseif ($c -ceq 'account_standard_user') { Say '  SRUM の取得は、管理者のグループに入っているアカウント（ふだん使っているアカウント）で、管理者の確認（UAC）に「はい」と答える形でだけ使えます。標準ユーザーのアカウントでは使えません（別の管理者のパスワードを入力する使い方は、現在は対応していません）。' 'Yellow' }
    elseif ($c -ceq 'account_sid_unsupported') { Say '  このアカウントの種類（Microsoft Entra ID のアカウントなど）では、SRUM の取得を使えません。' 'Yellow' }
    elseif ($c -like 'uac_policy_*' -or $c -ceq 'account_unknown') { Say '  この PC の管理者の確認（UAC）の設定、またはアカウントの状態を確認できないか、対応していないため、SRUM の取得を使えません（設定は変更しないでください）。' 'Yellow' }
    else { Say '  SRUM の取得の事前の確認を完了できなかったため、SRUM の取得は使えません。' 'Yellow' }
    Say ('  （確認のコード：{0}）' -f $c)
    Say '  ・証拠保全・調査の結果には影響しません。SRUM がないことは「通信なし」「問題なし」という意味ではありません。'
    return 'unavailable'
}
function Invoke-SrumBStep([string]$CaseDir) {
    # S3: optional SRUM B acquisition (modes 1 / 2 after the B0 collection, or from [S]). Only when Get-SrumBIntegrationState is
    # runnable (never with the production values). Y = acquire, anything else = skip; skip / cancel / failure never affect the
    # basic investigation. Only the acquisition is elevated; the hand-off and everything after it run in this non-elevated process.
    $skip=[pscustomobject]@{state='skipped'; acqName=$null; importFolder=$null; partial=$false}
    if (-not (Get-SrumBIntegrationState).runnable) { return $skip }
    $script:SrumBRunPhase='pre'; $script:SrumBRunContract=$null   # PM-K-001 K-P01: step entered, no elevated start attempted
    # PM-E-005-R1 (J005): account, per-user output root, kit, download marks are checked (read only, non-elevated) BEFORE SRUM B is offered.
    # There is no first setup and no installer; a failed check shows the notice and the basic investigation goes on.
    $pre=Get-SrumBPreState
    if (-not $pre.ok) {
        $pst=Show-SrumBUnavailable ([string]$pre.code)
        return [pscustomobject]@{state=$pst; acqName=$null; importFolder=$null; partial=$false}
    }
    Say ''
    Say '■ SRUM（アプリごとの通信量の記録）の取得（任意）' 'Cyan'
    Say '  ・SRUM は Windows が記録している「アプリごとの通信量など」の履歴です。取得すると、過去の通信の様子を調べられる場合があります。'
    Say '  ・この取得の処理だけ、管理者の権限が必要です（管理者の確認〔UAC〕が表示されます）。ほかの処理は管理者の権限を使いません。'
    Say '  ・Windows のボリューム シャドウ コピー（VSS）を 1 つだけ一時的に作り、SRUM のファイルをコピーしてから、そのシャドウコピーを削除します。'
    Say '  ・Windows の動作によって、既存のシャドウコピーや復元ポイントが削除されることがあります。このツールでは、その影響を元に戻せません。' 'Yellow'
    Say '  ・取得の前に安全の確認（ディスク、既存のシャドウコピー、VSS の状態など）を行い、条件を満たさなければ、シャドウコピーを作らずに止まります。自動でやり直すことはありません。'
    Say '  ・取得しなくても、取り消しても、基本の調査はそのまま行えます。SRUM がないこと・取得できないことは「通信なし」「問題なし」という意味ではありません。'
    Say '  ・SRUM のファイル（SRUDB.dat）には、この PC のほかの利用者の通信の記録も含まれます。取得したファイルは、ふだん使うあなたのアカウントで読めるようになります。他の人と共有しないでください。' 'Yellow'   # E-RC1-FIX (G SA-24)
    Say $(if($script:GuiMode){'  ・この PC に不正なプログラムが入っている場合、管理者の許可を悪用されるおそれがあります。このツールはファイルの照合などの対策を行いますが、完全には防げません。不安がある場合は「取得しない」を選んでください。'}else{'  ・この PC に不正なプログラムが入っている場合、管理者の許可を悪用されるおそれがあります。このツールはファイルの照合などの対策を行いますが、完全には防げません。不安がある場合は N を選んでください。'}) 'Yellow'   # PM-E-018-K002 F-04 (K-07)
    Say $(if($script:GuiMode){'  ・自分で「取得する」を選んだ直後に表示される、予定された管理者の確認（UAC）にだけ応答してください。予期しない確認が表示された場合や、内容に不安がある場合は「いいえ」を選んでください。'}else{'  ・自分で Y を選んだ直後に表示される、予定された管理者の確認（UAC）にだけ応答してください。予期しない確認が表示された場合や、内容に不安がある場合は「いいえ」を選んでください。'})   # J005 M-1 / F-04
    Say '  ・管理者の確認（UAC）の画面には、プログラム名「Windows PowerShell」と、確認済みの発行元「Microsoft Windows」が表示されます。どちらかが違う場合は「いいえ」を選んでください。'   # UAT-UX-004: read BEFORE the choice (the UAC prompt follows the choice at once)
    if ([string]$pre.kind -ceq 'same_account') { Say '  ・ふだん使っているこのアカウントのままで確認するため、パスワードの入力は求められません（「はい」か「いいえ」を選ぶだけです）。パスワードを求められた場合も「いいえ」を選んでください。' }   # UAT-UX-004: consent prompt only (ConsentPromptBehaviorAdmin 2 / 4 / 5, Test-SrumBAccountEligible)
    Say '  ・「はい」を選ぶと、管理者のウィンドウが別に開いて取得が進み、終わると自動で閉じます（途中で閉じないでください。安全の確認の結果、取得せずに止まることもあります）。「いいえ」を選ぶと、何も取得せず、シャドウコピーも作りません。基本の調査の結果には影響しません。'   # UAT-UX-004
    if ([string]$pre.kind -ceq 'other_credential') { Say '  ・標準ユーザーの場合は、この PC の管理者に入力してもらってください。この PC の利用者のアカウントの状態を信頼できる場合だけ、管理者のパスワードを入力してください。' 'Yellow' }   # J005 M-2 (D-P2 only)
    if ([bool]$pre.first) { Say ('  ・初めての取得では、保存先のフォルダ（{0}）を管理者の権限で作ります（自動では削除されません）。' -f [string]$script:SrumBOutputRoot) }
    if (-not [string]::IsNullOrEmpty($CaseDir)) { Say ('  ・取得した SRUM は、この調査記録と組み合わせて取り込みます：{0}' -f [IO.Path]::GetFileName($CaseDir.TrimEnd('\'))) }
    $a=Ask 'SRUM を取得しますか？（Y=取得する / N=取得しない）（Y/N）' 'srumb_acquire' @('N','Y')
    if ($a -notmatch '^[Yy]$') { Say '  SRUM は取得しません。'; return $skip }
    $o=$null; $st=$null
    $rr=$null; $recB=$null   # A3 / C3a-02: this run's reason record (advisory); M-R02: the records that existed before the start
    if (-not (Test-SrumProcessEligibility).ok) { $o=[pscustomobject]@{state='not_started'; acqName=$null; importFolder=$null; partial=$false}; Say '  このツールが管理者として実行されているか、権限を確認できないため、SRUM の取得は開始しません。' 'Yellow' }
    else {
        # PM-E-005-R1 (J005 sec. 5): the kit first; only a trusted kit lets the output root be checked. 'ok' -> listed; 'missing' (first run,
        # absent below safe ancestors) -> the list before the start is EMPTY; anything else / unknown -> nothing is started.
        $sbRoot=[string]$script:SrumBOutputRoot
        $t=Test-SrumBKitTrust
        $oc='skipped'; if ($t.ok) { $oc=[string](Test-SrumBAdminFolder $sbRoot) }
        $before=[pscustomobject]@{ok=$false; names=@()}
        if ($t.ok -and $oc -ceq 'ok') { $before=Get-SrumBAcqFolders $sbRoot } elseif ($t.ok -and $oc -ceq 'missing') { $before=[pscustomobject]@{ok=$true; names=@()} }
        $sid=$null; try { $sid=[string](Get-SrumTokenFacts).sid } catch { $sid=$null }
        $argLine=$null; try { $argLine=New-SrumBAcquireArguments (Get-SrumBKitFolder) $sbRoot $sid } catch { $argLine=$null }
        if (-not $t.ok -or @('ok','missing') -cnotcontains $oc -or -not $before.ok -or $null -eq $argLine) {
            $o=[pscustomobject]@{state='not_started'; acqName=$null; importFolder=$null; partial=$false}
            Say ('  SRUM の取得は開始しません（ツールのファイルや保存先を確認できません：{0}）。何も起動していません。' -f $(if(-not $t.ok){$t.code}elseif(@('ok','missing') -cnotcontains $oc){'DEST_'+$oc}elseif(-not $before.ok){'DEST_list'}else{'arguments'})) 'Yellow'
        } else {
            $t2=Test-SrumBKitTrust   # again right before the elevation
            $ev=Test-SrumBElevationEnvironment   # RC1 (R7-C01)
            $z2=Test-SrumBNoZoneMark (Get-SrumBZoneTargets)   # J005 sec. 7: again right before the elevation
            $ac2=Test-SrumBAccountEligible $sid; $r2=Resolve-SrumBOutputRoot   # review A S-3: account gate + output root again right before the elevation
            $fu2=Test-SrumBFollowUpReady   # PM-E-005-R2: SRUM A again right before the elevation
            if ($t2.ok -and -not $ev.ok) { $o=[pscustomobject]@{state='not_started'; acqName=$null; importFolder=$null; partial=$false; acquisitionStatus=$null; recordProtection=$null}; Say ('  SRUM の取得は開始しません（管理者の権限で動く処理に影響しうる環境変数が、この利用者に設定されています：{0}）。' -f $ev.code) 'Yellow' }
            elseif (-not $t2.ok) { $o=[pscustomobject]@{state='not_started'; acqName=$null; importFolder=$null; partial=$false}; Say ('  SRUM の取得は開始しません（ツールのファイルの状態が変わりました：{0}）。' -f $t2.code) 'Yellow' }
            elseif (-not $ac2.ok -or [string]$r2 -cne $sbRoot) { $o=[pscustomobject]@{state='not_started'; acqName=$null; importFolder=$null; partial=$false}; Say ('  SRUM の取得は開始しません（アカウントの状態または保存先が変わりました：{0}）。' -f $(if(-not $ac2.ok){[string]$ac2.code}else{'DEST_changed'})) 'Yellow' }
            elseif (-not $fu2.ok) { $o=[pscustomobject]@{state='not_started'; acqName=$null; importFolder=$null; partial=$false}; Say ('  SRUM の取得は開始しません（取得の後に使う SRUM の解析の部品を確認できません：{0}）。' -f [string]$fu2.code) 'Yellow' }
            elseif (-not $z2.ok) { $o=[pscustomobject]@{state='not_started'; acqName=$null; importFolder=$null; partial=$false}; Say ('  SRUM の取得は開始しません（インターネットから入手したファイルの印があるか、確認できません：{0}）。設定の変更や、印の一括解除はしないでください。' -f $z2.code) 'Yellow' }
            else {
              # PM-E-012 K07-H: the four run files are held (read-only handles, FileShare.Read) from here until the hand-off check has ended; the SHA-256 is
              # re-checked on the held streams. Not held / changed -> not started (before the start attempt: S0, nothing elevated). Released in finally.
              $hold=Open-SrumBHeldFiles (Get-SrumBKitFolder) $script:SrumBBinFiles $script:SrumBRequiredFiles
              if (-not $hold.ok) { $o=[pscustomobject]@{state='not_started'; acqName=$null; importFolder=$null; partial=$false}; Say ('  SRUM の取得は開始しません（ツールのファイルを保護した状態で確認できません：{0}）。何も起動していません。' -f $hold.code) 'Yellow' }
              else { try {
                Say $(if($script:GuiMode){'  SRUM の取得を別のウィンドウで開始します。予告した管理者の確認（UAC）に答えてください。終わるまでこの画面を閉じないでください。'}else{'  SRUM の取得を別のウィンドウで開始します。管理者の確認（UAC）に答えてください。終わるまでこのウィンドウは閉じないでください。'})
                $recB=$(if($oc -ceq 'missing' -and -not [IO.Directory]::Exists($sbRoot)){[pscustomobject]@{ok=$true; names=@()}}else{Get-SrumBRecordNames $sbRoot})   # M-R02 (read only, advisory)
                $u0=Get-SrumBUtcNow   # E-RC1-FIX (J-003 3.2): right before the elevated start
                $script:SrumBRunPhase='start_attempted'   # PM-K-001 K-P01: set BEFORE the start; only the end of this step changes it
                $st=$null; try { $st=Start-SrumBElevatedProcess $argLine } catch { $st=[pscustomobject]@{started='unknown'; exited='unknown'; exitCode=$null; note='caller_error'} }
                $u1=Get-SrumBUtcNow   # after the exit code was received (or the start failed)
                $newF=$null; $ho=$null
                if ($st.started -ceq 'started' -and $st.exited -ceq 'exited' -and @(0,4) -contains $st.exitCode) {
                    # S3-R01 / J005 sec. 5: the output root must now be admin-only (also after a first run) before it is listed; the kit again before the hand-off
                    $after=[pscustomobject]@{ok=$false; names=@()}
                    if ((Test-SrumBAdminFolder ([string]$script:SrumBOutputRoot)) -ceq 'ok') { $after=Get-SrumBAcqFolders ([string]$script:SrumBOutputRoot) }
                    $newF=[pscustomobject]@{ok=$after.ok; names=@(@($after.names) | Where-Object { @($before.names) -cnotcontains $_ })}
                    # E-RC1-FIX (J-003 3.2 / 10-5): every new folder must carry a UTC time inside this start's window; otherwise the
                    # listing is treated as unusable (folder_unknown), never filtered down to a convenient single folder
                    if ($newF.ok -and @($newF.names | Where-Object { -not (Test-SrumBAcqNameInWindow ([string]$_) $u0 $u1) }).Count -gt 0) { $newF=[pscustomobject]@{ok=$false; names=@()} }
                    if ($newF.ok -and @($newF.names).Count -eq 1 -and (Test-SrumBKitTrust).ok) { $ho=Start-SrumBHandoffProcess ([IO.Path]::Combine(([string]$script:SrumBOutputRoot).TrimEnd('\'),[string]@($newF.names)[0])) }
                }
                $o=Get-SrumBOutcome $st $newF $ho
                # A3 / C3a-02: read AFTER the outcome is fixed; never changes it. 'refused' = before the VSS create call; the others = it was or may have been reached.
                if ([string]$o.state -ceq 'refused') { try { $rr=Get-SrumBRefusalRecord ([string]$script:SrumBOutputRoot) $u0 $u1 'REFUSAL' $recB } catch { $rr=$null } }
                elseif ([string](Get-Prop $st 'started' '') -cne 'not_started' -and @('complete','partial') -cnotcontains [string]$o.state) { try { $rr=Get-SrumBRefusalRecord ([string]$script:SrumBOutputRoot) $u0 $u1 'INCIDENT' $recB } catch { $rr=$null } }
              } finally { Close-SrumBHeldFiles $hold.held } }   # PM-E-012 K07-H: released on every path (end, cancel, failure, exception)
            }
        }
    }
    Say ''
    Say '■ SRUM の取得の結果' 'Cyan'
    Say ('  {0}' -f (Get-SrumBOutcomeText $o.state)) $(if($o.state -ceq 'complete'){'Green'}else{'Yellow'})
    $bl=@(); if ([string]$o.state -ceq 'refused') { $bl=@(Get-SrumBRefusalLines $rr) }
    elseif (@('failed','hold','not_finished','unknown_start','folder_unknown','handoff_unknown','handoff_failed') -ccontains [string]$o.state) { $bl=@(Get-SrumBIncidentLines $rr (Get-Prop $st 'exitCode' $null)) }
    foreach($ln in $bl) { Say ('  {0}' -f [string]$ln) 'Yellow' }
    $script:GuiTrack.srumbLines=$bl
    $script:GuiTrack.srumbRecord=$(if($null -eq $rr){'none'}else{[string]$rr.state}); $script:GuiTrack.srumbCodes=@($(if($null -ne $rr -and [string]$rr.state -ceq 'found'){$rr.codes}))
    $script:GuiTrack.srumbIncident=$(if($null -ne $rr){$rr.incident}else{$null})
    if (-not [string]::IsNullOrEmpty([string]$o.acqName)) { Say ('  取得結果のフォルダ：{0}' -f $o.acqName) }
    if (@('complete','partial') -notcontains $o.state) { Say '  基本の調査には影響しません。SRUM がないこと・解析できないことは「通信なし」「問題なし」という意味ではありません。' }
    elseif (-not [string]::IsNullOrEmpty($CaseDir)) {
        $lw='failed'; try { $lw=Write-SrumBLink $CaseDir $o } catch { $lw='failed' }   # S4 (S3-R04): private case link, created new only; E-FINAL-R2 review A1-S1: an unexpected error never reaches the acquisition result
        if ($lw -ceq 'created') { Say '  取得結果と調査記録の対応を、調査記録の隣（_srumb_link.txt）に記録しました。この記録は、この PC のあなたのアカウント・SYSTEM・管理者だけが読める設定です（同じアカウントで動くプログラムや管理者は読み書きできます。共有しないでください）。' }
        elseif ($lw -ceq 'unverified') { Say '  取得結果と調査記録の対応を書きましたが、private であること（所有者・アクセス権・内容）を確認できませんでした。この記録は自動では使いません（削除・修復はしていません）。取得結果そのものには影響しません。' 'Yellow' }
        elseif ($lw -ceq 'unsafe_location') { Say '  調査記録の置き場所が、他のアカウントから置き換え・移動・変更できる可能性がある（または確認できない）ため、取得結果と調査記録の対応は記録しませんでした（自動の関連づけは保留）。取得結果そのものには影響しません。保全済みの SRUM は、後から 「SRUM の通信記録の解析」で選び直せます（引き渡しの確認が改めて行われます）。この保存先のアクセス権を変更する必要はありません。' 'Yellow' }   # E-FINAL-R2 §1
        else { Say ('  取得結果と調査記録の対応を記録できませんでした（{0}）。取得結果そのものには影響しません。後から使うときは、取得結果のフォルダを選び直します。' -f $lw) 'Yellow' }
    }
    $ec=$null; if ($null -ne $st) { $ec=Get-Prop $st 'exitCode' $null }
    $o | Add-Member -NotePropertyName entryExitCode -NotePropertyValue $ec -Force   # PM-E-007: kept for the contract state (S0..S7)
    $o | Add-Member -NotePropertyName contractState -NotePropertyValue (Get-SrumBContractState $o $ec) -Force
    $script:SrumBRunContract=[string]$o.contractState; $script:SrumBRunPhase='ended'   # PM-K-001 K-P01: the contract state of this run is known
    $script:SrumBLast=$o
    return $o
}
function Invoke-SrumAfterAcquire([string]$CaseDir,$Acq) {
    # S3: after mode 1's analysis, the acquired SRUM goes to SRUM A (Import + analysis) with the case and the import folder preset;
    # every SRUM A check still runs. SRUM A not available (production) -> plain notice, nothing started. Basic exit code untouched.
    if ($null -eq $Acq -or [string]::IsNullOrEmpty([string]$Acq.importFolder)) { return }
    $sa=$null; try { $sa=Get-SrumIntegrationState } catch { $sa=$null }
    if ($null -eq $sa -or -not $sa.runnable) { Say ''; Say '取得した SRUM は保存されています。この版では SRUM の解析は使えません（SRUM の解析が有効な版で取り込めます）。' 'Yellow'; return }
    [void](Invoke-SrumFlow $CaseDir ([string]$Acq.importFolder) ([bool]$Acq.partial) $true)   # PM-E-005-R2 review A S4: acquired in this run
}
function ConvertFrom-SrumL7StrictJson([string]$Text) {
    # PURE (L07-R03, after SRE's strict reader): objects -> OrderedDictionary (key order kept) that refuses a duplicate key
    # compared ignoring case AFTER escape decoding; arrays -> List; integers -> [long]; other numbers -> [double]; caps on depth
    # (8) and nodes (512). Returns @{ Ok; Value }. Never throws, never passes the input text on.
    $st = @{ s = $Text; i = 0; n = 0 }
    try {
        Skip-SrumL7JsonWs $st; $v = Read-SrumL7JsonValue $st 0; Skip-SrumL7JsonWs $st
        if ($st.i -ne $st.s.Length) { return @{ Ok = $false; Value = $null } }
        return @{ Ok = $true; Value = $v }
    } catch { return @{ Ok = $false; Value = $null } }
}
function Skip-SrumL7JsonWs($st) {
    $s = $st.s; $i = $st.i
    while ($i -lt $s.Length) { $c = [int]$s[$i]; if (($c -eq 32) -or ($c -eq 9) -or ($c -eq 13) -or ($c -eq 10)) { $i++ } else { break } }
    $st.i = $i
}
function Read-SrumL7JsonValue($st, [int]$Depth) {
    if ($Depth -gt 8) { throw 'L4_JSON' }
    $st.n = $st.n + 1; if ($st.n -gt 512) { throw 'L4_JSON' }
    $s = $st.s
    if ($st.i -ge $s.Length) { throw 'L4_JSON' }
    $c = $s[$st.i]
    if ($c -ceq '{') {
        $st.i++; $d = New-Object System.Collections.Specialized.OrderedDictionary ([StringComparer]::OrdinalIgnoreCase)
        Skip-SrumL7JsonWs $st
        if (($st.i -lt $s.Length) -and ($s[$st.i] -ceq '}')) { $st.i++; return , $d }
        while ($true) {
            Skip-SrumL7JsonWs $st
            if (($st.i -ge $s.Length) -or ($s[$st.i] -cne '"')) { throw 'L4_JSON' }
            $k = Read-SrumL7JsonString $st
            if ($d.Contains($k)) { throw 'L4_JSON' }                                           # duplicate key (exact, case, escape)
            Skip-SrumL7JsonWs $st
            if (($st.i -ge $s.Length) -or ($s[$st.i] -cne ':')) { throw 'L4_JSON' }
            $st.i++; Skip-SrumL7JsonWs $st
            $d.Add($k, (Read-SrumL7JsonValue $st ($Depth + 1)))
            Skip-SrumL7JsonWs $st
            if ($st.i -ge $s.Length) { throw 'L4_JSON' }
            if ($s[$st.i] -ceq ',') { $st.i++; continue }
            if ($s[$st.i] -ceq '}') { $st.i++; return , $d }
            throw 'L4_JSON'
        }
    }
    if ($c -ceq '[') {
        $st.i++; $l = New-Object System.Collections.Generic.List[object]
        Skip-SrumL7JsonWs $st
        if (($st.i -lt $s.Length) -and ($s[$st.i] -ceq ']')) { $st.i++; return , $l }
        while ($true) {
            Skip-SrumL7JsonWs $st
            $l.Add((Read-SrumL7JsonValue $st ($Depth + 1)))
            Skip-SrumL7JsonWs $st
            if ($st.i -ge $s.Length) { throw 'L4_JSON' }
            if ($s[$st.i] -ceq ',') { $st.i++; continue }
            if ($s[$st.i] -ceq ']') { $st.i++; return , $l }
            throw 'L4_JSON'
        }
    }
    if ($c -ceq '"') { return (Read-SrumL7JsonString $st) }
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
function Read-SrumL7JsonString($st) {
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
function Get-SrumL7JsonKeys($Obj) {
    # PURE: the keys of a strict-JSON object in their original order and spelling ($null if not an object).
    if (-not ($Obj -is [System.Collections.Specialized.OrderedDictionary])) { return $null }
    return @(foreach ($k in $Obj.Keys) { [string]$k })
}
function Test-SrumL7JsonShape($Obj, [string[]]$Keys) {
    # PURE: an object with EXACTLY these keys in this order (exact spelling).
    $have = Get-SrumL7JsonKeys $Obj
    if ($null -eq $have) { return $false }
    return ((@($have) -join '|') -ceq ($Keys -join '|'))
}
function Test-SrumL7DecodeUtf8([byte[]]$Bytes) {
    # PURE: strict UTF-8 (invalid bytes throw), no BOM. Returns the text or $null.
    if (($null -eq $Bytes) -or ($Bytes.Length -lt 2)) { return $null }
    if (($Bytes.Length -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)) { return $null }
    try { return (New-Object Text.UTF8Encoding($false, $true)).GetString($Bytes) } catch { return $null }
}
function Test-SrumL7CompletionRecord([byte[]]$Bytes) {
    # PURE (reference reader, L07-R03): the whole contract of srum_l4_completion.json: size 1..8192, no BOM, strict UTF-8, strict
    # JSON (duplicate keys refused), exact keys / order / types / enums at every level, R1-R9. Returns @{ Ok; Code } with a FIXED
    # code only (never the input or an exception text).
    $no = { param($c) [pscustomobject]@{ Ok = $false; Code = $c } }
    if (($null -eq $Bytes) -or ($Bytes.Length -lt 2) -or ($Bytes.Length -gt 8192)) { return (& $no 'L07_SIZE') }
    if (($Bytes.Length -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)) { return (& $no 'L07_BOM') }
    $t = Test-SrumL7DecodeUtf8 $Bytes; if ($null -eq $t) { return (& $no 'L07_UTF8') }
    $j = ConvertFrom-SrumL7StrictJson $t; if (-not $j.Ok) { return (& $no 'L07_JSON') }
    $o = $j.Value
    if (-not (Test-SrumL7JsonShape $o @('record_version', 'import', 'parser', 'result_text', 'cr1', 'planned_exit_code', 'note'))) { return (& $no 'L07_SHAPE') }
    $im = $o['import']; $pa = $o['parser']; $rt = $o['result_text']; $c1 = $o['cr1']
    if (-not ((Test-SrumL7JsonShape $im @('status', 'detail', 'exit_code', 'external_record', 'index_sha256')) -and (Test-SrumL7JsonShape $pa @('status', 'detail', 'exit_confirmed', 'output_volume_unchanged', 'parse_status', 'preserved_set_complete', 'work_area')) -and
            (Test-SrumL7JsonShape $rt @('state')) -and (Test-SrumL7JsonShape $c1 @('state', 'run_id', 'record_sha256', 'index_binding')))) { return (& $no 'L07_SHAPE') }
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
    if ((-not ($o['note'] -is [string])) -or ($o['note'] -cne (Get-SrumL7CompletionNote))) { return (& $no 'L07_ENUM') }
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
function Get-SrumL7CompletionNote {
    return 'private L4 completion record (nikke_srum_l4_completion_v1): the L4 decision report of one SRUM A run, written last; not a proof of write success, authenticity or normal completion; use only with the observed L4 exit code equal to planned_exit_code and the CR-1 record it names; no paths or names; rewritable by anyone with the same rights'
}
# ---- S4: L-07 reader (contract SRUM_A_L07_Completion_Contract_v1 sec. 4 / 8 / 9 / 14). The strict JSON / record check functions
#      above (ConvertFrom-SrumL7StrictJson ... Test-SrumL7CompletionRecord) are the reviewed L4 reference reader, renamed only.
function Get-SrumVolumeIdentity([string]$Root) {
    # E-F03: identity of the LOCAL volume behind a drive letter (Win32_Volume DeviceID + serial + file system), read only; called only
    # after the drive type check said Fixed / Removable. A SUBST / mapped letter has no Win32_Volume row -> $null (identity unknown).
    # Replaced by a provider in the synthetic tests.
    try {
        if ([string]$Root -cnotmatch '^[A-Za-z]:\\$') { return $null }
        $v=@(Get-CimInstance -ClassName Win32_Volume -Filter ("DriveLetter='{0}'" -f $Root.Substring(0,2).ToUpperInvariant()) -OperationTimeoutSec 15 -ErrorAction Stop)
        if ($v.Count -ne 1 -or [string]::IsNullOrEmpty([string]$v[0].DeviceID)) { return $null }
        return ('{0}|{1}|{2}' -f [string]$v[0].DeviceID,[string]$v[0].SerialNumber,[string]$v[0].FileSystem)
    } catch { return $null }
}
function Read-SrumL7SafeBytes([string]$Path,[int]$Max) {
    # S4 (L-07 reader): parent chain (attribute allow-list, no reparse / offline / recall) BEFORE presence; a regular data file;
    # size limit; read; chain + attributes again (otherwise the bytes are not used). The launcher has no volume-device query:
    # only the drive type is checked by the caller. Returns @{ State = READ | ABSENT | UNKNOWN | UNSAFE | UNREADABLE; Bytes }.
    $mk={ param($s,$b) [pscustomobject]@{State=$s; Bytes=$b} }
    # RC1 (S5-R03): drive type / readiness / file system BEFORE anything else and again after the read (must be unchanged)
    if (-not (Test-CoreArgValue $Path)) { return (& $mk 'UNSAFE' $null) }
    $d0=Get-SrumDriveFacts $Path.Substring(0,3)
    if (@('Fixed','Removable') -notcontains $d0.type -or -not $d0.ready -or @('NTFS','ReFS') -notcontains $d0.format) { return (& $mk 'UNSAFE' $null) }
    $ch=Test-SrumPathChain ([IO.Path]::GetDirectoryName($Path)); if (-not $ch.ok -or -not $ch.exists) { return (& $mk 'UNSAFE' $null) }
    $st=Get-SrumPathState $Path
    if ($st -eq 'ABSENT') { return (& $mk 'ABSENT' $null) }
    if ($st -ne 'EXISTS') { return (& $mk 'UNKNOWN' $null) }
    if ((Test-SrumAttrOk (Get-SrumPathAttributes $Path) 'datafile') -ne 'ok') { return (& $mk 'UNSAFE' $null) }
    # E-F03: the same volume before and after the read (identity unknown, e.g. SUBST -> UNSAFE: no automatic evaluation / association).
    # Asked after the drive type check and after presence (review A3: an ABSENT answer is never a basis for an automatic decision).
    $v0=Get-SrumVolumeIdentity $Path.Substring(0,3); if ([string]::IsNullOrEmpty([string]$v0)) { return (& $mk 'UNSAFE' $null) }
    # RC1 (S5-R05): at most $Max bytes are ever read (one extra byte only to detect "too large"), whatever the reported length
    $b=$null; $big=$false
    try {
        $fs=[IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            $buf=New-Object byte[] ($Max+1); $off=0
            while ($off -lt $buf.Length) { $n=$fs.Read($buf,$off,$buf.Length-$off); if ($n -le 0) { break }; $off+=$n }
            if ($off -gt $Max) { $big=$true } else { $b=New-Object byte[] $off; [Array]::Copy($buf,$b,$off) }
        } finally { $fs.Dispose() }
    } catch { $b=$null }
    $d1=Get-SrumDriveFacts $Path.Substring(0,3)
    if ($d1.type -ne $d0.type -or $d1.ready -ne $d0.ready -or $d1.format -ne $d0.format) { return (& $mk 'UNSAFE' $null) }
    $v1=Get-SrumVolumeIdentity $Path.Substring(0,3); if ([string]$v1 -cne [string]$v0) { return (& $mk 'UNSAFE' $null) }   # E-F03
    $ch2=Test-SrumPathChain ([IO.Path]::GetDirectoryName($Path))
    if (-not $ch2.ok -or -not $ch2.exists -or (Get-SrumPathState $Path) -ne 'EXISTS' -or (Test-SrumAttrOk (Get-SrumPathAttributes $Path) 'datafile') -ne 'ok') { return (& $mk 'UNSAFE' $null) }
    if ($big -or $null -eq $b -or $b.Length -lt 1) { return (& $mk 'UNREADABLE' $null) }
    return (& $mk 'READ' $b)
}
function Get-SrumBytesSha256([byte[]]$Bytes) { $h=[Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() } finally { $h.Dispose() } }
function Get-SrumL7ReaderState($Start,[string]$OutputDir) {
    # S4: the L4 completion record of THIS run, read by the launcher that observed the L4 process. States (contract sec. 9 / 14):
    #   unconfirmed  no exit observed / no exit code / no or unreadable record / folder not usable (incl. legitimate absence)
    #   inconsistent record invalid, final + partial together, exit code different from planned_exit_code, CR-1 not matching
    #   l4_reported_parser_failed  failed decision (never a normal artefact, with or without CR-1)
    #   l4_reported_parser_completed / l4_reported_parser_completed_work_area_left  only after the ACTUAL CR-1 record matches:
    #   its SHA-256 and run_id, and its preserved_set_binding.index_sha256 = import.index_sha256 (index_binding alone is not used).
    # A completed state is an L4 decision report with an observed exit, not a proof of normal completion or of the record write.
    $r=[ordered]@{state='unconfirmed'; code=''; parserStatus=$null; parseStatus=$null; workArea=$null; importStatus=$null; importExit=$null; externalRecord=$null; preservedSetComplete=$null; completionSha256=$null; sourceRecheck='unknown'}
    $done={ [pscustomobject]$r }
    $s=[string](Get-Prop $Start 'started' ''); $x=[string](Get-Prop $Start 'exited' ''); $c=Get-Prop $Start 'exitCode' $null
    if ($s -cne 'started' -or $x -cne 'exited' -or -not ($c -is [int])) { $r.code='exit_not_observed'; return (& $done) }
    if ([string]::IsNullOrEmpty($OutputDir) -or -not (Test-CoreArgValue $OutputDir)) { $r.code='no_folder'; return (& $done) }
    $df=Get-SrumDriveFacts $OutputDir.Substring(0,3); if (@('Fixed','Removable') -notcontains $df.type) { $r.code='drive'; return (& $done) }
    $fr=Read-SrumL7SafeBytes ([IO.Path]::Combine($OutputDir,'srum_l4_completion.json')) 8192
    if ($fr.State -ne 'READ') { $r.code=('record_'+$fr.State.ToLowerInvariant()); return (& $done) }
    $pch=Test-SrumPathChain $OutputDir; if (-not $pch.ok -or -not $pch.exists) { $r.code='folder_unsafe'; return (& $done) }   # RC1 (S5-R03): chain before the partial presence check
    $ps=Get-SrumPathState ([IO.Path]::Combine($OutputDir,'.partial-srum_l4_completion.json'))   # presence only, never read
    if ($ps -eq 'EXISTS' -and (Test-SrumAttrOk (Get-SrumPathAttributes ([IO.Path]::Combine($OutputDir,'.partial-srum_l4_completion.json'))) 'datafile') -ne 'ok') { $r.code='partial_unsafe'; return (& $done) }
    if ($ps -eq 'EXISTS') { $r.state='inconsistent'; $r.code='partial_present'; return (& $done) }
    if ($ps -ne 'ABSENT') { $r.code='partial_unknown'; return (& $done) }
    $v=Test-SrumL7CompletionRecord $fr.Bytes
    if (-not $v.Ok) { $r.state='inconsistent'; $r.code=$v.Code; return (& $done) }
    $o=(ConvertFrom-SrumL7StrictJson ((New-Object Text.UTF8Encoding($false,$true)).GetString($fr.Bytes))).Value
    $r.completionSha256=Get-SrumBytesSha256 $fr.Bytes
    $r.parserStatus=[string]$o['parser']['status']; $r.parseStatus=$o['parser']['parse_status']; $r.workArea=[string]$o['parser']['work_area']
    $r.importStatus=[string]$o['import']['status']; $r.importExit=[int]$o['import']['exit_code']; $r.externalRecord=[string]$o['import']['external_record']; $r.preservedSetComplete=$o['parser']['preserved_set_complete']
    if ([int]$c -ne [int]$o['planned_exit_code']) { $r.state='inconsistent'; $r.code='exit_mismatch'; return (& $done) }
    if (@('parser_completed','parser_completed_work_area_left') -cnotcontains $r.parserStatus) { $r.state='l4_reported_parser_failed'; $r.code='failed_decision'; return (& $done) }
    $cr=Read-SrumL7SafeBytes ([IO.Path]::Combine($OutputDir,'srum_analysis_record.json')) 65536
    $ok=$false
    if ($cr.State -eq 'READ' -and $o['cr1']['state'] -ceq 'present' -and $o['cr1']['index_binding'] -ceq 'match' -and (Get-SrumBytesSha256 $cr.Bytes) -ceq [string]$o['cr1']['record_sha256']) {
        $t=$null; try { $t=(New-Object Text.UTF8Encoding($false,$true)).GetString($cr.Bytes) } catch { $t=$null }
        if ($null -ne $t -and -not ($cr.Bytes.Length -ge 3 -and $cr.Bytes[0] -eq 0xEF -and $cr.Bytes[1] -eq 0xBB -and $cr.Bytes[2] -eq 0xBF)) {
            $j=ConvertFrom-SrumL7StrictJson $t
            if ($j.Ok) {
                $k=Get-SrumL7JsonKeys $j.Value
                if ($null -ne $k -and $k -ccontains 'run_id' -and $k -ccontains 'preserved_set_binding') {
                    $pb=$j.Value['preserved_set_binding']; $pk=Get-SrumL7JsonKeys $pb
                    $ix=$null; if ($null -ne $pk -and $pk -ccontains 'index_sha256') { $ix=$pb['index_sha256'] }
                    $ok=($j.Value['run_id'] -is [string]) -and ($j.Value['run_id'] -ceq [string]$o['cr1']['run_id']) -and ($ix -is [string]) -and ($null -ne $o['import']['index_sha256']) -and ($ix -ceq [string]$o['import']['index_sha256'])
                    # C3b-01: the re-check of the preserved originals after a soft recovery (closed values; missing / other -> 'unknown', never 'match').
                    # Taken from the SAME bytes whose SHA-256 is checked above; used only when the binding holds ($ok).
                    if ($ok -and $k -ccontains 'recovery') { $rk=Get-SrumL7JsonKeys $j.Value['recovery']; if ($null -ne $rk -and $rk -ccontains 'preserved_source_recheck') { $rv=$j.Value['recovery']['preserved_source_recheck']; if ($rv -is [string] -and @('match','mismatch','not_performed') -ccontains $rv) { $r.sourceRecheck=$rv } } }
                }
            }
        }
    }
    if (-not $ok) { $r.state='inconsistent'; $r.code='cr1_mismatch'; return (& $done) }
    $r.state=$(if ($r.parserStatus -ceq 'parser_completed') { 'l4_reported_parser_completed' } else { 'l4_reported_parser_completed_work_area_left' }); $r.code='ok'
    return (& $done)
}
function Show-SrumL7Result($L7,[bool]$Partial=$false) {
    # S4: Parser run state (L-07), Import, preservation completeness and analysis state shown apart.
    if ($null -eq $L7) { return }
    $st=[string]$L7.state
    Say ''
    Say '■ 解析の実行状態（解析ツールの完了の記録による）' 'Cyan'
    if ([string](Get-Prop $L7 'sourceRecheck' 'unknown') -ceq 'mismatch') {
        # C3b-01: the most important line of the whole SRUM result, before every other one
        Say '  【最優先の警告】保全した SRUM のファイルが、解析の間に変わったか、壊れています。' 'Red'
        Say '  ・この SRUM の解析結果は信頼できません。調査の判断に使わないでください。' 'Red'
        Say '  ・保全した記録とフォルダは、消したり動かしたりせず、そのままにして、詳しい人や専門家に相談してください。' 'Red'
    }
    switch ($st) {
        'l4_reported_parser_completed' { $g=$(if(-not $Partial -and $L7.importStatus -ceq 'completed' -and $L7.preservedSetComplete -eq $true -and [string]$L7.parseStatus -ceq 'parsed'){'Green'}else{'Yellow'}); Say '  解析ツールの記録による完了の報告（ツールの終了を確認済み）：解析は完了と報告されています。正常完了や記録の確定の完全な保証ではありません。' $g }   # G SA-23
        'l4_reported_parser_completed_work_area_left' {
            # S5 (review A2-1, contract R5 / D2): not_needed is NOT a left work area; not_reported is unknown
            if ($L7.workArea -ceq 'not_needed') { $g=$(if(-not $Partial -and $L7.importStatus -ceq 'completed' -and $L7.preservedSetComplete -eq $true -and [string]$L7.parseStatus -ceq 'parsed'){'Green'}else{'Yellow'}); Say '  解析ツールの記録による完了の報告（ツールの終了を確認済み）：解析は完了と報告されています（作業領域の後処理は不要でした）。正常完了や記録の確定の完全な保証ではありません。' $g }
            elseif ($L7.workArea -ceq 'not_reported') { Say '  解析ツールの記録による完了の報告（ツールの終了を確認済み）：解析は完了と報告されています。作業領域の後処理の状態は不明です。正常完了や記録の確定の完全な保証ではありません。' 'Yellow' }
            elseif ($L7.workArea -ceq 'pending') { Say '  解析ツールの記録による完了の報告（ツールの終了を確認済み）：解析は完了と報告されています。ただし、一時的な作業領域の片付けが終わったことを確認できていません（残っている可能性があります。削除はしていません）。正常完了や記録の確定の完全な保証ではありません。' 'Yellow' }   # PM-E-018-K002 review FB-07
            else { Say '  解析ツールの記録による完了の報告（ツールの終了を確認済み）：解析は完了と報告されています。ただし、一時的な作業領域が残っています（削除はしていません）。正常完了や記録の確定の完全な保証ではありません。' 'Yellow' }
        }
        'l4_reported_parser_failed' { Say '  解析ツールの記録では、解析は失敗または信頼できない結果と報告されています。解析結果は正常な結果として扱いません。' 'Yellow' }
        'inconsistent' { Say ('  解析ツールの記録と、確認した終了や解析の記録が一致しません（{0}）。解析結果は未確認として扱います。' -f $L7.code) 'Yellow'; Say '  ・解析用の一時ファイルが残っている可能性があります。共有せず、利用ガイドの「一時的な作業領域が残った場合」を確認してください。' 'Yellow' }   # PM-E-019
        default {
            Say ('  解析の実行状態を確認できませんでした（{0}）。解析結果は未確認として扱います。' -f $L7.code) 'Yellow'
            # PM-E-018 U-2: the cause is NOT identified here (e.g. record_unsafe with L4 exit 0 does not single out SRA_TEMP_NOT_ALLOWED)
            Say $(if($script:GuiMode){'  ・SRUM の解析結果を確認できませんでした。GUI では、SRUM のウィンドウは処理が終わると自動で閉じるため、その表示はこの画面では確認できません。解析結果のフォルダに srum_result_ja.txt がある場合は、それを開いて確認してください。'}else{'  ・SRUM の解析結果を確認できませんでした。SRUM の別のウィンドウが表示された場合は、そちらの案内も確認してください。'}) 'Yellow'   # PM-E-018-K002 E018-R02; R6 UXREV D2-4: GUI text (console text unchanged)
            Say '  ・一時作業フォルダの安全性を確認できない場合（同期の設定や、一時フォルダをほかの利用者が変更できる設定など）も、解析は中止されます（ここでは原因を特定していません）。設定は変更しないでください。' 'Yellow'
            Say '  ・解析用の一時ファイルが残っている可能性があります。共有せず、利用ガイドの「一時的な作業領域が残った場合」を確認してください。' 'Yellow'   # PM-E-019 R4 hand-off (no L-07 / Parser time-out: not asserted either way)
        }
    }
    if (@('l4_reported_parser_completed','l4_reported_parser_completed_work_area_left','l4_reported_parser_failed') -ccontains $st) {
        # PM-E-018-K002 F-02 / E018-R03: the work area of a validated L-07 record is shown for completed, left AND failed decisions.
        # residue = left; pending = clean-up not confirmed; not_reported = unknown (never "nothing left"). Nothing is deleted or advised to delete.
        if ($L7.workArea -ceq 'not_needed') { Say '  ・作業領域の後処理：不要でした。' }
        elseif ($L7.workArea -ceq 'residue' -and $st -ceq 'l4_reported_parser_completed_work_area_left') { Say '  ・残っている作業領域には、SRUM のデータのコピー（この PC のほかの利用者の記録を含むことがあります）が入っている可能性があるため、共有しないでください。扱いは利用ガイドの「一時的な作業領域が残った場合」を確認してください。' 'Yellow' }   # the heading above already says it is left
        elseif ($L7.workArea -ceq 'residue') { Say '  ・一時的な作業領域が残っています（削除はしていません）。SRUM のデータのコピー（この PC のほかの利用者の記録を含むことがあります）が入っている可能性があるため、共有しないでください。扱いは利用ガイドの「一時的な作業領域が残った場合」を確認してください。' 'Yellow' }
        elseif ($L7.workArea -ceq 'pending' -and $st -ceq 'l4_reported_parser_completed_work_area_left') { Say '  ・片付けを確認できていない作業領域には、SRUM のデータのコピーが入っている可能性があるため、共有しないでください（削除はしていません）。' 'Yellow' }   # the heading above already says so
        elseif ($L7.workArea -ceq 'pending') { Say '  ・一時的な作業領域の片付けが終わったことを確認できていません（残っている可能性があります。削除はしていません）。SRUM のデータのコピーが入っている可能性があるため、共有しないでください。' 'Yellow' }
        elseif ($L7.workArea -ceq 'not_reported') { Say '  ・作業領域の後処理の状態は記録されていません（残っていないとは確認できていません）。解析用の一時ファイルが残っている可能性があるため、共有しないでください。' 'Yellow' }   # PM-E-019: e.g. Parser child time-out
        if ($Partial) { Say '  ・SRUM の取得：部分取得（完全な取得ではありません）。下の「保全セットの完全性」が complete でも、取得した範囲についての確認です。' 'Yellow' }
        Say ('  ・取り込み（Import）：{0}（終了コード {1}）。解析の完了とは別の結果です。' -f $(if($L7.importStatus -ceq 'completed'){'保全側の報告で complete'}else{'完全ではありません'}),$L7.importExit)
        $pst=[string]$L7.parseStatus; if ([string]::IsNullOrEmpty($pst)) { $pst='不明' }
        Say ('  ・解析の状態：{0}（partially_parsed などは、一部の記録だけの解析です）。' -f $pst)
        Say ('  ・保全セットの完全性（解析側の確認）：{0}' -f $(if($L7.preservedSetComplete -eq $true){'complete'}elseif($L7.preservedSetComplete -eq $false){'完全ではありません'}else{'不明'}))
    }
}
function Test-SrumSreEligible($Run) {
    # S4 / RC1 (pure): SRE-5 automatic evaluation / private save only for THIS run: L4 started and exited with an int exit code, the L-07
    # record read by this launcher (completed report, SHA-256 known), and a run record that carries the case / analysis / focus used.
    if ($null -eq $Run -or $null -eq (Get-Prop $Run 'l7' $null)) { return $false }
    if (@('l4_reported_parser_completed','l4_reported_parser_completed_work_area_left') -cnotcontains [string]$Run.l7.state) { return $false }
    $l4=Get-Prop $Run 'l4' $null; if ($null -eq $l4 -or [string]$l4.started -cne 'started' -or [string]$l4.exited -cne 'exited' -or -not ($l4.exitCode -is [int])) { return $false }
    if ([string](Get-Prop $Run 'completionSha256' '') -cnotmatch '^[0-9a-f]{64}$') { return $false }
    foreach($k in 'case','analysis','focusStart','focusEnd') { if ([string]::IsNullOrEmpty([string](Get-Prop $Run $k ''))) { return $false } }
    return $true
}
function Get-SreIntegrationState {
    # RC1 (pure): SRE is connected only when SRUM A is runnable AND this file pins EXACTLY the five SRE-5 modules (lower-case SHA-256).
    $ok=$false
    try {
        $sa=Get-SrumIntegrationState; $f=$script:SreKitFiles
        if ($sa.runnable -and ($f -is [Collections.IDictionary]) -and $f.Count -eq 5) {
            $keys=@($f.Keys | ForEach-Object { [string]$_ })
            $ok=(@($script:SreModuleFiles | Where-Object { $keys -cnotcontains $_ }).Count -eq 0) -and (@($keys | Where-Object { ([string]$f[$_]) -cnotmatch '^[0-9a-f]{64}$' }).Count -eq 0)
        }
    } catch { $ok=$false }
    return [pscustomobject]@{runnable=$ok}
}
function ConvertTo-SreUtc([string]$Iso) {
    # RC1 (pure): a focus value with an explicit offset as UTC "yyyy-MM-ddTHH:mm:ssZ" (SRE input form), or $null.
    if (([string]$Iso).Trim() -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?(Z|[+-]\d{2}:\d{2})$') { return $null }   # review A2: no local-time guess
    $fmt=[string[]]@('yyyy-MM-ddTHH:mmK','yyyy-MM-ddTHH:mm:ssK'); $d=[DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParseExact(([string]$Iso).Trim(),$fmt,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$d)) { return $null }
    return $d.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture)
}
function New-SreLauncherObservation($Run) {
    # RC1 (pure): the SRE5 sec. 7.1 observation (exactly six keys) built ONLY from what this launcher observed for this run.
    return [ordered]@{ observation_version='nikke_launcher_l4_observation_v1'; l4_started=[string]$Run.l4.started; l4_exited=$(if(@('exited','not_exited') -ccontains [string]$Run.l4.exited){[string]$Run.l4.exited}else{'unknown'}); l4_exit_code=$Run.l4.exitCode; completion_record_sha256=[string]$Run.completionSha256; analysis_folder_is_launcher_plan=$true }
}
function New-SreSrumBOutcome($Run) {
    # RC1 (pure): the SRE5 sec. 7.1 SRUM B value (exactly three keys) for THIS import, or $null (import-only path). No folder name.
    $b=Get-Prop $Run 'srumb' $null; if ($null -eq $b) { return $null }
    $st=[string]$b.state; $as=Get-Prop $b 'acquisitionStatus' $null; $rp=Get-Prop $b 'recordProtection' $null
    if (@('complete','partial') -cnotcontains $st) { return $null }
    if (($st -ceq 'complete' -and $as -cne 'COMPLETE') -or ($st -ceq 'partial' -and $as -cne 'PARTIAL')) { return $null }
    if (@('admin_only','user_modifiable','unknown','not_checked') -cnotcontains [string]$rp) { return $null }   # review A1-S4 / A2-S1: the caller then stops
    return [ordered]@{ srumb_state=$st; srumb_acquisition_status=$as; srumb_record_protection=$rp }
}
function New-SreSaveFolderPath([DateTime]$UtcNow,[string]$Hex8) {
    # RC1 (pure): <user profile>\NIKKE_SRE_<UTC>_<8 hex> (a NEW per-run folder; SRE creates it with its protected ACL and refuses an existing one).
    if ($Hex8 -cnotmatch '^[0-9a-f]{8}$') { return $null }
    $prof=[Environment]::GetFolderPath('UserProfile'); if (-not (Test-CoreArgValue $prof)) { return $null }
    return [IO.Path]::Combine($prof,('NIKKE_SRE_'+$UtcNow.ToUniversalTime().ToString('yyyyMMdd\THHmmss\Z',[Globalization.CultureInfo]::InvariantCulture)+'_'+$Hex8))
}
function Import-SreProductModule {
    # RC1: the SRE-5 product module from THIS kit, by absolute path, only after the pinned SRUM files (incl. the five SRE modules) were
    # checked again. Same non-elevated process. Replaced by a provider in the synthetic tests. Returns the Invoke-NikkeSreProduct
    # command OF THAT MODULE (review A1-S3: no -Global, no lookup by name that an alias / function of the session could win), or $null.
    if (-not (Get-SreIntegrationState).runnable) { return $null }
    if (-not (Test-SrumKitIntegrity $script:KitRoot).ok) { return $null }
    $m=Import-Module ([IO.Path]::Combine($script:KitRoot,'srum','evaluation','NIKKE-SreProduct.psm1')) -Force -PassThru -ErrorAction Stop
    $c=$null; foreach($x in @($m)) { if ($null -ne $x -and [string]$x.Name -ceq 'NIKKE-SreProduct' -and $x.ExportedCommands.ContainsKey('Invoke-NikkeSreProduct')) { $c=$x.ExportedCommands['Invoke-NikkeSreProduct'] } }
    return $c
}
function Show-SreResult($R) {
    # RC1: SRE's own fields shown apart; ok alone is never "analysis succeeded".
    Say ''
    Say '■ SRUM の評価' 'Cyan'
    if ($null -eq $R) { Say '  評価の結果を受け取れませんでした。評価は未確認です。' 'Yellow'; return }
    $dt=[string](Get-Prop $R 'display_text' ''); if (-not [string]::IsNullOrEmpty($dt)) { Say ('  {0}' -f $dt) }
    $vz={ param($n) $x=[string](Get-Prop $R $n $null); if ([string]::IsNullOrEmpty($x)) { return 'なし' }; return $x }   # review A2-S3
    Say ('  ・状態：{0}　解析の実行状態：{1}　SRUM B の反映：{2}' -f (& $vz 'state'),(& $vz 'parser_run_state'),(& $vz 'srumb_effect'))
    Say ('  ・評価の結果の保存（あなたのアカウント・SYSTEM・管理者だけが読める設定。同じアカウントのプログラムや管理者は読めます）：{0}（コード：{1}）' -f $(if((Get-Prop $R 'saved' $false) -eq $true){'保存しました'}else{'保存していません'}),(& $vz 'save_code'))
    Say '  ・評価の結果は、感染や通信の有無の証明ではありません。評価不能・未確認は「問題なし」ではありません。共有しないでください。'
}
function Show-SrumFinalSummary($L7,[bool]$Partial,$Sre,$Reason=$null) {
    # PM-E-018 U-1: 3-6 short lines after the detailed SRUM / SRE output, so that the key states stay visible at the end. Display only:
    # built from facts this launcher already holds ($script:CoreReportOutcome, the L-07 reader state, the SRE result or $null); never
    # "safe" / "no problem"; never says a report was saved when this run did not confirm one. Exit codes are not touched.
    $warn=$false
    $lines=New-Object System.Collections.ArrayList
    if ($null -ne $L7 -and [string](Get-Prop $L7 'sourceRecheck' 'unknown') -ceq 'mismatch') { [void]$lines.Add('  ・【最優先の警告】保全した SRUM のファイルが変わったか、壊れています。この SRUM の結果は信頼できません。記録は消さずに、詳しい人や専門家に相談してください。'); $warn=$true }   # C3b-01
    if (@('none','unknown') -cnotcontains [string](Get-Prop $Reason 'word' 'none')) { [void]$lines.Add(('  ・SRUM の処理：{0}' -f [string]$Reason.what)); $warn=$true }   # C3b-02
    switch ([string]$script:CoreReportOutcome) {
        'ok'            { [void]$lines.Add('  ・本体の調査：調査レポートを作成しました（保存先は上に表示しています）。侵害の判定は、そのレポートで確認してください。') }
        'not_completed' { [void]$lines.Add('  ・本体の調査：正常な調査レポートの作成を確認できませんでした。詳しくは上の表示を確認してください。'); $warn=$true }   # PM-E-018-K002 E018-R01: not "no file" (D-07)
        default         { [void]$lines.Add('  ・本体の調査：今回の処理では、調査レポートの作成は行っていません。') }
    }
    $st=$(if($null -ne $L7){[string]$L7.state}else{''}); $pst=$(if($null -ne $L7){[string]$L7.parseStatus}else{''})
    if (@('l4_reported_parser_completed','l4_reported_parser_completed_work_area_left') -ccontains $st) {
        switch ($pst) {
            'parsed'           { $t='SRUM の解析：解析は最後まで行われたと報告されています（評価の結果は下の SRE の行を確認してください）。' }
            'partially_parsed' { $t='SRUM の解析：一部の記録だけを解析しました（部分解析）。解析できなかった部分は「問題なし」の根拠になりません。'; $warn=$true }
            default            { $t=('SRUM の解析：正常な解析結果はありません（{0}）。「通信なし」「問題なし」という意味ではありません。' -f $(if([string]::IsNullOrEmpty($pst)){'状態不明'}else{$pst})); $warn=$true }
        }
        [void]$lines.Add('  ・' + $t)
    } elseif ($st -ceq 'l4_reported_parser_failed') { [void]$lines.Add('  ・SRUM の解析：失敗、または信頼できない結果と報告されています。解析結果は使えません。'); $warn=$true }
    else { [void]$lines.Add('  ・SRUM の解析：解析結果を確認できませんでした（未確認。作業領域の状態も確認できていません。解析用の一時ファイルが残っている可能性があるため、共有しないでください）。' + $(if($script:GuiMode){'GUI では、SRUM のウィンドウの表示はこの画面では確認できません。srum_result_ja.txt がある場合は、それを開いて確認してください。'}else{'SRUM の別のウィンドウが表示された場合は、そちらの案内も確認してください。'})); $warn=$true }   # E018-R02; R6 UXREV D2-4: GUI text (console text unchanged)
    # PM-E-018-K002 F-02 / E018-R03: work-area line for every validated L-07 decision (completed / left / failed); not_reported is unknown, not "none"
    if (@('l4_reported_parser_completed','l4_reported_parser_completed_work_area_left','l4_reported_parser_failed') -ccontains $st) {
        $wa=[string]$L7.workArea
        if (@('residue','pending') -ccontains $wa) { [void]$lines.Add('  ・作業領域が残っている可能性があります。SRUM のデータのコピーが含まれることがあるため、共有しないでください（削除はしていません）。'); $warn=$true }
        elseif ($wa -ceq 'not_reported') { [void]$lines.Add('  ・作業領域の後処理の状態は不明です（残っていないとは確認できていません）。共有しないでください。'); $warn=$true }
    }
    if ($Partial) { [void]$lines.Add('  ・SRUM の取得は部分取得です。結果は取得できた範囲だけについてのものです。'); $warn=$true }
    if ($null -ne $L7 -and -not [string]::IsNullOrEmpty([string](Get-Prop $L7 'importStatus' '')) -and ([string]$L7.importStatus -cne 'completed' -or (Get-Prop $L7 'preservedSetComplete' $null) -ne $true)) { [void]$lines.Add('  ・保全した SRUM のファイルは完全ではないか、完全であることを確認できていません。解析や評価が終わっていても、結果は保全できた範囲だけのものです。'); $warn=$true }   # C3b-03
    $sst=[string](Get-Prop $Sre 'state' '')
    if ($null -eq $Sre) { [void]$lines.Add('  ・SRUM の評価：行われていないか、結果を受け取れませんでした（評価は未確認です）。'); $warn=$true }
    elseif ($sst -like 'evaluated_partial*') { [void]$lines.Add('  ・SRUM の評価：一部の記録だけで評価しました。感染や通信の有無の証明ではありません。'); $warn=$true }
    elseif ($sst -like 'evaluated*') { [void]$lines.Add('  ・SRUM の評価：評価しました。感染や通信の有無の証明ではありません。') }
    elseif ($sst -like 'not_evaluable*') { [void]$lines.Add('  ・SRUM の評価：評価できませんでした。「問題なし」「通信なし」という意味ではありません。'); $warn=$true }
    else { [void]$lines.Add(('  ・SRUM の評価：評価は完了していません（{0}）。結果は未確認として扱ってください。' -f $(if([string]::IsNullOrEmpty($sst)){'状態不明'}else{$sst}))); $warn=$true }
    if ($null -ne $Sre -and (Get-Prop $Sre 'saved' $false) -ne $true -and $sst -like '*save_failed*') { [void]$lines.Add('  ・評価の結果の保存はできませんでした（評価の表示は上にあります）。'); $warn=$true }
    Say ''
    Say '■ まとめ（上の詳しい表示の要点です）' 'Cyan'
    foreach($l in $lines) { Say $l $(if($warn){'Yellow'}else{'White'}) }
    Say '  ・調査の記録・レポート・SRUM の結果には機密情報が含まれます。ほかの人やインターネット（AI サービスなど）に共有しないでください。'
}
function Invoke-SrumSreStep($Run) {
    # S4 / RC1: SRE-5 connection point (same non-elevated process; SRE re-reads the L-07 record and CR-1 itself). Connected only when
    # Get-SreIntegrationState is runnable (production: the SRE pins are empty, so nothing is evaluated or saved).
    if (-not (Test-SrumSreEligible $Run)) {
        if ($null -ne $Run -and $null -ne $Run.l7 -and [string]$Run.l7.state -ceq 'l4_reported_parser_failed') { Say '  ・今回の SRUM の解析は失敗と報告されているため、自動の評価・保存は行いません。' }
        else { Say '  ・今回の SRUM の解析は、実行状態を確認できないため、自動の評価・保存は行いません。' }
        return $null
    }
    if (-not (Get-SreIntegrationState).runnable) { Say '  ・SRUM の評価は、この版ではまだ接続していません。'; return $null }
    $fs=ConvertTo-SreUtc ([string]$Run.focusStart); $fe=ConvertTo-SreUtc ([string]$Run.focusEnd)
    $save=New-SreSaveFolderPath ([DateTime]::UtcNow) ([Guid]::NewGuid().ToString('N').Substring(0,8))
    if ($null -eq $fs -or $null -eq $fe -or $null -eq $save) { Say '  ・評価に渡す値を作れないため、自動の評価・保存は行いません。' 'Yellow'; return $null }
    $sbo=New-SreSrumBOutcome $Run
    if (($null -ne (Get-Prop $Run 'srumb' $null) -or [bool](Get-Prop $Run 'partial' $false)) -and $null -eq $sbo) { Say '  ・SRUM B の取得結果を、この解析と正しく対応づけて評価に渡せないため、自動の評価・保存は行いません（部分取得の印を落とさないため）。' 'Yellow'; return $null }   # review A1-S4 / A2-S1
    if ($null -ne $sbo -and ([bool](Get-Prop $Run 'partial' $false)) -ne ([string]$sbo['srumb_state'] -ceq 'partial')) { Say '  ・部分取得の印と SRUM B の取得結果が一致しないため、自動の評価・保存は行いません。' 'Yellow'; return $null }   # re-review A1 / A2
    if ($script:SreRunDone) { Say '  ・SRUM の評価は、1 回の起動につき 1 回だけ行います。もう一度行うときは、ツールを起動し直してください。' 'Yellow'; return $null }   # review A1-S3
    $r=$null
    try {
        $cmd=Import-SreProductModule
        if ($null -eq $cmd) { Say '  ・評価の機能のファイルを確認できないため、自動の評価・保存は行いません。' 'Yellow'; return $null }
        $script:SreRunDone=$true
        $r=& $cmd -AnalysisFolder ([string]$Run.analysis) -CaseFolder ([string]$Run.case) -FocusStartUtc $fs -FocusEndUtc $fe -SaveFolder $save -LauncherObservation (New-SreLauncherObservation $Run) -SrumBOutcome $sbo
    } catch { Say '  ・評価の処理で想定外のエラーが起きました。評価・保存は行われていない可能性があります（証拠保全・調査の結果には影響しません）。' 'Yellow'; return $null }
    Show-SreResult $r
    return $r
}
# ---- S4: SRUM B acquisition <-> B0 case link (S3-R04). Private, fixed format, next to the case (like the verification record),
#      created new only, no path / user / PC name. It never makes case_link "verified"; it only lets mode 3 / [S] find the folder.
function New-SrumBLinkText([string]$CaseLeaf,$Acq,[DateTime]$Utc) {
    # S4 (pure): the link text or $null.
    if ($CaseLeaf -cnotmatch $script:CaseNamePattern) { return $null }   # S5 (review A1-2): the B0 case name form only
    if ($null -eq $Acq -or [string]$Acq.acqName -cnotmatch '^NIKKE_SRUM_ACQ_\d{8}T\d{6}Z_[0-9a-f]{8}$') { return $null }
    if (@('complete','partial') -cnotcontains [string]$Acq.state) { return $null }
    $as=[string]$Acq.acquisitionStatus; if (@('COMPLETE','PARTIAL') -cnotcontains $as) { return $null }
    if (($as -ceq 'PARTIAL') -ne [bool]$Acq.partial) { return $null }
    $rp=[string]$Acq.recordProtection; if (@('admin_only','user_modifiable','unknown','not_checked') -cnotcontains $rp) { return $null }   # E-F04 (review A2-10)
    return ("format=nikke_srumb_case_link_v1`ncase_folder={0}`nacq_name={1}`nacquisition_status={2}`nrecord_protection={3}`nrecorded_utc={4}`n" -f $CaseLeaf,$Acq.acqName,$as,$rp,$Utc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture))
}
function Get-SrumBLinkPath([string]$CaseDir) { return ($CaseDir.TrimEnd('\')+'_srumb_link.txt') }
function New-SrumPrivateFileSecurity([string]$UserSid) {
    # RC1 (S5-R01, pure): protected ACL for a NEW private file: no inheritance; FullControl only for this user, SYSTEM, Administrators.
    $s=New-Object Security.AccessControl.FileSecurity; $s.SetAccessRuleProtection($true,$false)
    foreach($sid in @($UserSid,'S-1-5-18','S-1-5-32-544')) { $s.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))) }
    return $s
}
function Test-SrumPrivateFileFacts($Facts,[string]$UserSid) {
    # RC1 (S5-R01, pure): owner = this user or Administrators; at least one rule; every ALLOW rule only for this user / SYSTEM / Administrators.
    # E-F05: the DACL must be protected (inheritance cut) and carry no inherited rule, so a later change of the parent cannot widen it.
    if ($null -eq $Facts -or [string]::IsNullOrEmpty($UserSid)) { return $false }
    if ((Get-Prop $Facts 'protected' $null) -ne $true) { return $false }
    foreach($r in @($Facts.rules)) { if ($null -ne $r -and (Get-Prop $r 'inherited' $false) -eq $true) { return $false } }
    if (@($UserSid,'S-1-5-32-544') -cnotcontains [string]$Facts.owner) { return $false }
    $rules=@($Facts.rules); if ($rules.Count -eq 0) { return $false }
    foreach($r in $rules) { if ($null -eq $r -or -not ($r.allow -is [bool])) { return $false }; if ($r.allow -and @($UserSid,'S-1-5-18','S-1-5-32-544') -cnotcontains [string]$r.sid) { return $false } }
    return $true
}
function Test-SrumPrivateParentChain([string]$Dir,[string]$UserSid) {
    # E-F05 / E-FINAL-R2 §1: $Dir is the CASE FOLDER (the private record lies next to it). The case folder, the folder that holds the
    # case and the record, and every ancestor up to the drive root are checked; no ALLOW rule that applies to the folder (inherit-only
    # rules do not) may give a principal other than this user / SYSTEM / Administrators / CREATOR OWNER / TrustedInstaller a right to
    # REPLACE / MOVE / CHANGE it:
    #   case folder + holding folder : write / add file / add folder / write EA / write attributes / DELETE_CHILD / DELETE / ACL /
    #                                  owner / GENERIC_ALL / GENERIC_WRITE (same mask as Test-SrumBAdminOnly)
    #   ancestors                    : DELETE / DELETE_CHILD / ACL / owner / GENERIC_ALL / GENERIC_WRITE (rename / move / replace)
    # Every folder owner must be a trusted principal. Unknown / depth limit before the drive root -> $false (association held).
    # E-FINAL-R2 §1 reverts review A3-2: "Authenticated Users: Modify" inherited below a drive root (C:\cases, many USB drives) is NOT
    # treated as safe; the user is guided to a folder inside the own profile instead. No ACL is changed and nobody is asked to change one.
    if ([string]::IsNullOrEmpty($UserSid) -or -not (Test-CoreArgValue $Dir)) { return $false }
    $trusted=@($UserSid,'S-1-5-18','S-1-5-32-544','S-1-3-0','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $strict=0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    $replace=0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    $d=$Dir.TrimEnd('\'); $n=0
    while (-not [string]::IsNullOrEmpty($d) -and $n -lt 64) {
        $n++
        $q=$d; if ($q.Length -eq 2) { $q=$q+'\' }
        $mask=$replace; if ($n -le 2) { $mask=$strict }   # 1 = case folder, 2 = holding folder
        $f=Get-SrumBSecurityFacts $q $true; if ($null -eq $f) { return $false }
        if (@($UserSid,'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') -cnotcontains [string]$f.owner) { return $false }   # review A1-S2: an untrusted owner can rewrite the DACL
        foreach($r in @($f.rules)) {
            if ($null -eq $r -or -not ($r.allow -is [bool]) -or -not ($r.rights -is [int])) { return $false }
            if (-not $r.allow -or [bool]$r.inheritOnly -or $trusted -ccontains [string]$r.sid) { continue }
            if (($r.rights -band $mask) -ne 0) { return $false }
        }
        $p=[IO.Path]::GetDirectoryName($q); if ([string]::IsNullOrEmpty($p) -or $p.TrimEnd('\') -ceq $d) { return ($n -ge 2) }; $d=$p.TrimEnd('\')   # drive root reached (a case folder is never the root)
    }
    return $false   # review A1-M1: the drive root was not reached (depth limit / empty) -> not confirmed
}
function New-SrumPrivateFileStream([string]$Path,$Security) {
    # RC1: the ONE place where a protected new file is created (CreateNew; replaced by a provider in the synthetic tests).
    return [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$Security)
}
function Write-SrumBLink([string]$CaseDir,$Acq) {
    # S4: CreateNew (never overwritten); parent chain checked first. Returns created | exists | refused | failed | unverified.
    # RC1 (S5-R01): not in a recognised sync folder; created with a protected ACL; afterwards owner / ACL / attributes / content read back.
    # A failure never deletes, repairs or overwrites anything, and never changes the acquisition result.
    $txt=New-SrumBLinkText ([IO.Path]::GetFileName($CaseDir.TrimEnd('\'))) $Acq ([DateTime]::UtcNow); if ($null -eq $txt) { return 'refused' }
    $p=Get-SrumBLinkPath $CaseDir
    $cc=Test-SrumPathChain $CaseDir.TrimEnd('\'); if (-not $cc.ok -or -not $cc.exists) { return 'refused' }   # S5 (review A3-1): the case folder itself must exist
    $ch=Test-SrumPathChain ([IO.Path]::GetDirectoryName($p)); if (-not $ch.ok -or -not $ch.exists) { return 'refused' }
    $st=Get-SrumPathState $p; if ($st -eq 'EXISTS') { return 'exists' }; if ($st -ne 'ABSENT') { return 'refused' }
    if (-not (Test-CoreArgValue $p)) { return 'refused' }
    $dv=Get-SrumDriveFacts $p.Substring(0,3); if (@('Fixed','Removable') -notcontains $dv.type -or -not $dv.ready -or @('NTFS','ReFS') -notcontains $dv.format) { return 'refused' }   # review A1-S5: no file on a network / FAT volume
    $cl=$true; try { $cl=Test-CloudPath $p } catch { $cl=$true }; if ($cl) { return 'refused' }
    $sid=$null; try { $sid=[string](Get-SrumTokenFacts).sid } catch { $sid=$null }; if ([string]$sid -cnotmatch '^S-1-\d+(-\d+)+$') { return 'refused' }
    if (-not (Test-SrumPrivateParentChain $CaseDir $sid)) { return 'unsafe_location' }   # E-F05 / E-FINAL-R2 §1: case folder + holding folder + ancestors; nothing written
    $b=(New-Object Text.UTF8Encoding($false)).GetBytes($txt)
    try { $fs=New-SrumPrivateFileStream $p (New-SrumPrivateFileSecurity $sid); try { $fs.Write($b,0,$b.Length); $fs.Flush($true) } finally { $fs.Dispose() } } catch { return 'failed' }
    if (-not (Test-SrumPrivateFileFacts (Get-SrumBSecurityFacts $p $false) $sid)) { return 'unverified' }
    $rb=Read-SrumL7SafeBytes $p 4096
    if ($rb.State -ne 'READ' -or (Get-SrumBytesSha256 $rb.Bytes) -cne (Get-SrumBytesSha256 $b)) { return 'unverified' }
    return 'created'
}
function Read-SrumBLink([string]$CaseDir) {
    # S4: the link of this case, checked strictly (six fixed lines in order, LF, values by pattern, case_folder = this case's name).
    $no={ param($c) [pscustomobject]@{ok=$false; code=$c; acqName=$null; acquisitionStatus=$null; recordProtection=$null} }
    $rd=Read-SrumL7SafeBytes (Get-SrumBLinkPath $CaseDir) 4096
    if ($rd.State -eq 'ABSENT') { return (& $no 'absent') }
    if ($rd.State -ne 'READ') { return (& $no 'unreadable') }
    # RC1 (review A1-S2): a link that is not private now (other owner / other principals allowed / unknown) is never used automatically
    $sid=$null; try { $sid=[string](Get-SrumTokenFacts).sid } catch { $sid=$null }
    $cl=$true; try { $cl=Test-CloudPath (Get-SrumBLinkPath $CaseDir) } catch { $cl=$true }; if ($cl) { return (& $no 'cloud') }   # E-F05
    if (-not (Test-SrumPrivateParentChain $CaseDir ([string]$sid))) { return (& $no 'unsafe_location') }   # E-F05 / E-FINAL-R2 §1: case folder itself included
    # E-F05: a record reported 'unverified' when written is accepted later only if it now passes ALL the checks a 'created' record passed
    if (-not (Test-SrumPrivateFileFacts (Get-SrumBSecurityFacts (Get-SrumBLinkPath $CaseDir) $false) ([string]$sid))) { return (& $no 'unprotected') }
    $t=$null; try { $t=(New-Object Text.UTF8Encoding($false,$true)).GetString($rd.Bytes) } catch { return (& $no 'invalid') }
    $m=[regex]::Match($t,'\Aformat=nikke_srumb_case_link_v1\ncase_folder=(NIKKE_B0_\d{8}T\d{6}Z_[0-9a-f]{8})\nacq_name=(NIKKE_SRUM_ACQ_\d{8}T\d{6}Z_[0-9a-f]{8})\nacquisition_status=(COMPLETE|PARTIAL)\nrecord_protection=(admin_only|user_modifiable|unknown|not_checked)\nrecorded_utc=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\n\z')
    if (-not $m.Success) { return (& $no 'invalid') }
    if ($m.Groups[1].Value -cne [IO.Path]::GetFileName($CaseDir.TrimEnd('\'))) { return (& $no 'other_case') }
    return [pscustomobject]@{ok=$true; code=''; acqName=$m.Groups[2].Value; acquisitionStatus=$m.Groups[3].Value; recordProtection=$m.Groups[4].Value}
}
function Test-SrumBAcqHandoff([string]$AcqName,[string]$ExpectStatus) {
    # S4: a preserved acquisition folder (by name, below this account's output root) is used ONLY after the hand-off check passes
    # again now (kit + output root trusted first). ExpectStatus COMPLETE / PARTIAL (from a link) or '' (manual choice: whatever the
    # hand-off reports, HOLD / refusal / mismatch never pass). Returns the Get-SrumBOutcome object.
    $no={ param($s) [pscustomobject]@{state=$s; acqName=$null; importFolder=$null; partial=$false; acquisitionStatus=$null; recordProtection=$null} }
    if (-not (Get-SrumBIntegrationState).runnable) { return (& $no 'not_started') }
    if ($AcqName -cnotmatch '^NIKKE_SRUM_ACQ_\d{8}T\d{6}Z_[0-9a-f]{8}$') { return (& $no 'folder_unknown') }
    $sbRoot=Resolve-SrumBOutputRoot   # PM-E-005-R1: this account's output root (the link stores the folder name only)
    if ($null -eq $sbRoot -or -not (Test-SrumBKitTrust).ok -or (Test-SrumBAdminFolder $sbRoot) -cne 'ok') { return (& $no 'not_started') }
    $acq=[IO.Path]::Combine(([string]$script:SrumBOutputRoot).TrimEnd('\'),$AcqName)
    $ch=Test-SrumPathChain $acq; if (-not $ch.ok -or -not $ch.exists) { return (& $no 'folder_unknown') }
    if (-not (Test-SrumBNoZoneMark @([IO.Path]::Combine((Get-SrumBKitFolder),'Test-SrumVssHandoff.ps1'))).ok) { return (& $no 'not_started') }   # review A S-5 (J005 sec. 7)
    $ho=Start-SrumBHandoffProcess $acq
    $code=0; if ($ExpectStatus -ceq 'PARTIAL') { $code=4 } elseif ($ExpectStatus -cne 'COMPLETE' -and $null -ne $ho -and (Get-Prop $ho 'exitCode' $null) -eq 4) { $code=4 }
    return (Get-SrumBOutcome ([pscustomobject]@{started='started'; exited='exited'; exitCode=$code; note=''}) ([pscustomobject]@{ok=$true; names=@($AcqName)}) $ho)
}
function Resolve-SrumBFromLink([string]$CaseDir) {
    # S4: mode 3 / [S]: the link of the case + the hand-off re-check. $null when there is no link; otherwise the outcome (only
    # complete / partial carry an import folder). Never chosen by name similarity or "newest folder".
    $lk=Read-SrumBLink $CaseDir
    if (-not $lk.ok) { if ($lk.code -eq 'absent') { return $null }; return [pscustomobject]@{state=('link_'+$lk.code); acqName=$null; importFolder=$null; partial=$false; acquisitionStatus=$null; recordProtection=$null} }
    $o=Test-SrumBAcqHandoff $lk.acqName $lk.acquisitionStatus
    # RC1 (S5-R02): the stored acquisition state and the CURRENT hand-off must agree (completeness AND record protection); a mismatch is
    # never used automatically. A recorded admin_only is not taken as present-day authenticity.
    if (@('complete','partial') -ccontains [string]$o.state -and (([string]$o.acquisitionStatus -cne $lk.acquisitionStatus) -or ([string]$o.recordProtection -cne $lk.recordProtection))) {
        return [pscustomobject]@{state='link_mismatch'; acqName=$o.acqName; importFolder=$null; partial=$false; acquisitionStatus=$o.acquisitionStatus; recordProtection=$o.recordProtection}
    }
    return $o
}
function Get-SrumBAcqNameOfImport([string]$ImportDir) {
    # S4 (pure): the acquisition folder name when ImportDir is <output root>\<NIKKE_SRUM_ACQ_...>\srum_files, else $null.
    $sbRoot=[string]$script:SrumBOutputRoot
    if ([string]::IsNullOrEmpty($sbRoot) -and (Get-SrumBIntegrationState).runnable) { $r0=Resolve-SrumBOutputRoot; if ($null -ne $r0) { $sbRoot=$r0 } }   # PM-E-005-R1
    $sbRoot=$sbRoot.TrimEnd('\'); if ([string]::IsNullOrEmpty($sbRoot) -or -not (Test-PathBelowOrSame $ImportDir $sbRoot)) { return $null }
    $rel=$ImportDir.TrimEnd('\').Substring($sbRoot.Length).TrimStart('\'); $m=[regex]::Match($rel,'^(NIKKE_SRUM_ACQ_\d{8}T\d{6}Z_[0-9a-f]{8})\\srum_files$')
    if ($m.Success) { return $m.Groups[1].Value }; return ''
}
function Invoke-SrumFromCaseLink([string]$CaseDir) {
    # S4 (mode 3): only when this case has a SRUM B link; SRUM A available; the link and the hand-off re-check pass -> SRUM A with the
    # case + acquired folder preset (every SRUM A check still runs). Otherwise a notice; no automatic choice of any other folder.
    if ([string]::IsNullOrEmpty($CaseDir)) { return }
    $lk0=Read-SrumBLink $CaseDir   # RC1 (S5-R03): the safe read path (drive, chain, attributes) decides, not a bare presence probe
    if ($lk0.code -eq 'absent') {
        # E-RC1 §3: mode 2 -> mode 3 without a link (e.g. held because the location was not safe) is stated, never silent
        $on=$false; try { $on=((Get-SrumIntegrationState).runnable -and (Get-SrumBIntegrationState).runnable) } catch { $on=$false }
        if ($on) { Say ''; Say 'この調査記録には、保全済みの SRUM との対応の記録がありません（保存先の安全性を確認できず、記録しなかった場合を含みます）。自動では関連づけません。保全済みの SRUM がある場合は、「SRUM の通信記録の解析」で選べます（ない場合は何もする必要はありません）。' 'Yellow' }
        return
    }
    if (-not $lk0.ok) {
        $cOn=$true; try { $cOn=([bool](Get-SrumIntegrationState).runnable -or [bool](Get-SrumBIntegrationState).runnable) } catch { $cOn=$true }   # C1b-02: a build without any SRUM function has no menu the notice could point to
        if (-not $cOn) { return }
        Say ''; Say ('保全済みの SRUM との対応の記録を確認できませんでした（{0}）。自動では使いません。必要なら 「SRUM の通信記録の解析」で保全済みの SRUM のファイルを選び直してください（引き渡しの確認が改めて行われます。HOLD・確認に合格しない取得結果は選び直しても使いません）。' -f $lk0.code) 'Yellow'   # E-F02
        if ($lk0.code -ceq 'unsafe_location') { Say '  調査記録の置き場所が、他のアカウントから置き換え・移動・変更できる可能性がある（または確認できない）ためです。基本の調査には影響しません。アクセス権を変更する必要はありません。' 'Yellow' }   # E-FINAL-R2 §1
        return
    }
    $sa=$null; try { $sa=Get-SrumIntegrationState } catch { $sa=$null }
    Say ''
    if ($null -eq $sa -or -not $sa.runnable) { Say 'この調査記録には、保全済みの SRUM との対応の記録があります（確認済みの証明ではありません）。この版では SRUM の解析は使えません。' 'Yellow'; return }
    if (-not (Get-SrumBIntegrationState).runnable) { Say 'この調査記録には、保全済みの SRUM との対応の記録がありますが、この版では取得結果を確認できないため、自動では使いません。' 'Yellow'; return }
    $rl=Resolve-SrumBFromLink $CaseDir
    if ($null -eq $rl -or [string]::IsNullOrEmpty([string]$rl.importFolder)) { Say ('保全済みの SRUM は、確認（対応の記録・引き渡しの確認）に合格しなかったため、自動では使いません（{0}）。' -f $(if($null -eq $rl){'link'}else{$rl.state})) 'Yellow'; return }
    $pa=Test-SrumAPreconditions   # PM-K-001 K-P04 (internal review R1-09): checked BEFORE the SRUM analysis is offered in mode 3
    if (-not $pa.ok) { Show-SrumAPreconditionStop ([string]$pa.code); return }
    if ($rl.partial) { Say '  ・この保全済みの SRUM は部分取得です（完全な取得ではありません）。' 'Yellow' }
    $a=Ask 'この調査記録との対応の記録がある保全済みの SRUM があります（記録は確認済みの証明ではありません。引き渡しの確認には今回あらためて合格）。SRUM の解析も行いますか？（Y=行う / N=行わない）（Y/N）' 'srum_link' @('N','Y')
    if ($a -notmatch '^[Yy]$') { Say '  SRUM の解析は行いません。'; return }
    $script:SrumBLast=$rl   # review A2 note: set only when it is used
    [void](Invoke-SrumFlow $CaseDir ([string]$rl.importFolder) ([bool]$rl.partial))
}
function Select-Mode {
    if ($script:GuiMode) {
        # gui-v1: the GUI chose the mode once (it is sent here after 'ready'); never asked again. Not offered -> Q (nothing done).
        $gs=$false; try { $gs=($null -ne $script:SrumState) -and ($script:SrumState.showMenu -eq $true) } catch { $gs=$false }
        $gb=$false; try { $gb=$gs -and [bool](Get-SrumBIntegrationState).runnable -and -not [bool]$script:LockPrevAbnormal } catch { $gb=$false }
        $mo=@('1','2','3'); if ($gs) { $mo+='S' }; $mo+='Q'
        if (-not (Send-DfirGui 'ready' ([ordered]@{modes=$mo; srum_acquire=$gb; prev_abnormal=[bool]$script:LockPrevAbnormal}))) { return 'Q' }
        $o=Read-DfirGuiMessage @('mode'); if ($null -eq $o) { return 'Q' }
        $mv=Get-DfirGuiField $o 'mode'; if (-not ($mv -is [string]) -or $mo -cnotcontains $mv) { Set-DfirGuiBroken 'bad_mode'; return 'Q' }
        return [string]$mv
    }
    Say ''
    Say '========================================'
    Say ' NIKKE DFIR Toolkit'
    Say '========================================'
    Say ''
    Say '実行する内容を選択してください。'
    Say ''
    Say '[1] 証拠保全 → 調査（推奨）'
    Say '    記録を保存し、続けて調査レポートを作ります。'
    Say ''
    Say '[2] 証拠保全のみ'
    Say '    記録を保存して終了します。'
    Say '    調査は後から [3] で行えます。'
    Say ''
    Say '[3] 調査のみ'
    Say '    保存済みの記録を読み取り専用で調査します。'
    Say ''
    $srum=$false; try { $srum=($null -ne $script:SrumState) -and ($script:SrumState.showMenu -eq $true) } catch { $srum=$false }   # S2
    if ($srum) { Say '[S] SRUM の通信記録の解析（アプリごとの通信量の記録）'; if ((Get-SrumBIntegrationState).runnable) { Say '    新しく取得するか、保全済みの SRUM を取り込んで解析します。取得するときだけ管理者の確認（UAC）が出ます。' } else { Say '    保全済みの SRUM を読み取り専用で取り込んで解析します（この版では取得できません）。' }; Say '' }
    Say '[Q] 終了'
    while ($true) {
        $a=Ask $(if($srum){'選択してください（1/2/3/S/Q）'}else{'選択してください（1/2/3/Q）'})
        if ($a -match '^[123]$') { return $a }
        if ($srum -and $a -match '^[Ss]$') { return 'S' }
        if ($a -match '^[Qq]$') { return 'Q' }
        Say $(if($srum){'1、2、3、S、Q のいずれかを入力して Enter キーを押してください。'}else{'1、2、3、Q のいずれかを入力して Enter キーを押してください。'}) 'Yellow'
    }
}
function Initialize-CollectionEnvironment {
    # L4 environment steps that only the collection needs (mode 1 / 2). Returns $false = stop (exit 12).
    $collector=[IO.Path]::Combine($script:KitRoot,$script:CollectorFile)
    Load-CollectorDiscovery $collector
    foreach($src in @(@('AppData\Roaming',$env:APPDATA),@('AppData\Local',$env:LOCALAPPDATA),@('Temp',$env:TEMP))) {
        if (-not (Test-LocalPathString $src[1])) {
            Say ''; Say ('このユーザーの {0} フォルダがネットワーク上（またはこの PC 内のドライブ以外）にあります。' -f $src[0]) 'Red'
            Say 'ネットワークへの通信を避けるため、このツールは収集を行わずに終了します。何も読み取っていません。' 'Red'
            Say '会社や学校の PC の場合は、PC の管理者に相談してください。' 'Red'
            return $false
        }
    }
    return $true
}
function Show-DestinationAclWarning([string]$DestRoot) {
    # U0.1 addition (warning only; never refuses on its own and never changes the ACL). Returns $true = keep this place.
    $exists=[IO.Directory]::Exists($DestRoot)
    $target=if($exists){$DestRoot}else{Get-NearestExistingFolder $DestRoot}
    if ([string]::IsNullOrEmpty($target)) { return $true }
    $rv=Get-AclReview $target -InheritableOnly:(-not $exists)
    if ($rv.ok) { return $true }
    Say ''
    Say '【確認】この保存先は、ほかの人にも読まれる可能性がある設定になっています。' 'Yellow'
    if (-not $rv.readable) { Say '  保存先の読み取り権限を確認できませんでした。' 'Yellow' }
    else {
        foreach($b in @($rv.broad)) { Say ('  ・読み取りできる可能性があるもの：{0}' -f $b) 'Yellow' }
        if (-not $rv.ownerOk) { Say '  ・フォルダの所有者が、あなた・管理者・システム以外になっています。' 'Yellow' }
    }
    Say '  記録にはパスワードやログイン情報が含まれることがあります。ほかの人に渡さないでください。' 'Yellow'
    Say '  このツールはアクセス権を変更しません。ご自身で変更する必要はありません（変更はおすすめしません）。' 'Yellow'
    $a=Ask 'この保存先を使いますか？（Y=使う / N=選び直す）' 'dest_acl' @('N','Y')
    return ($a -match '^[Yy]$')
}
function Invoke-CollectionFlow {
    # L4 Invoke-Main steps 1-6 (unchanged checks and screens). Returns the hand-over object; never starts the analysis.
    $res=[ordered]@{started=$false; cancelled=$false; destRoot=$null; exitCode=$null; newCount=0; caseDir=$null; summaryReadable=$false; cls=''; verification=$null; caseLocationOk=$false; result=$null}
    $collector=[IO.Path]::Combine($script:KitRoot,$script:CollectorFile)
    $script:ExitCode=0
    # 1. Programs that must be closed (never stopped by this tool).
    while ($true) {
        $running=@(Get-RunningTargetNames)
        if ($running.Count -eq 0) { break }
        Say ''
        Say ('次のプログラムが起動しています：{0}' -f ($running -join ', ')) 'Yellow'
        Say '  NIKKE（ランチャー）と Chrome を、ご自身ですべて閉じてください。'
        Say '  Chrome は画面を閉じても裏で動いていることがあります。画面右下の通知領域も確認してください。'
        $a=Ask '閉じたら Enter キー（Q で終了）' 'programs_close' @('Q','R')
        if ($a -match '^[Qq]$') { Say '終了しました。何も収集していません。'; $res.cancelled=$true; return [pscustomobject]$res }
    }
    # 2. NIKKE Launcher folders.
    $found=@(Resolve-LauncherDirs)
    $added=New-Object System.Collections.ArrayList
    Say ''
    Say '■ NIKKE のフォルダ' 'Cyan'
    if ($found.Count -gt 0) {
        Say '  NIKKE の Launcher フォルダが見つかりました。次の場所を読み取ります：'
    } else {
        if ($script:discIssues -contains 'launcher_registry_location_unusable') { Say '  NIKKE のインストール記録はありますが、その場所に Launcher フォルダを確認できませんでした。' 'Yellow' }
        else { Say '  NIKKE の Launcher フォルダを自動では見つけられませんでした。' 'Yellow' }
        Say '  NIKKE を別の場所にインストールした場合は、そのフォルダを選んでください。'
        Say '  （例：D:\NIKKE\Launcher、D:\Games\NIKKE_GOOGLE。Launcher フォルダか、その1つ上のフォルダを選びます）'
        Say '  場所が分からない場合やアンインストール済みの場合は、選ばずに続けられます。'
        Say '  その場合、最も重要な記録（debug.log と tinyget）は保存できませんが、ほかの記録は収集します。'
    }
    while ($true) {
        $all=@(@($found)+@($added.ToArray()) | Where-Object { $_ })
        if ($all.Count -gt 0) {
            Show-LauncherRoots $found @($added.ToArray())
            $withDebug=@($all | Where-Object { (Get-LauncherRootStatus $_).debug }).Count
            if ($withDebug -eq 0) {
                Say '  ※ 見つかったフォルダには debug.log がありません。古いフォルダや空のフォルダの可能性があります。' 'Yellow'
                Say $(if($script:GuiMode){'    今お使いの NIKKE が別の場所にある場合は、「別のフォルダを追加する」で追加してください。'}else{'    今お使いの NIKKE が別の場所にある場合は、[1] でそのフォルダを追加してください。'}) 'Yellow'
            } else {
                Say $(if($script:GuiMode){'  今お使いの NIKKE が一覧にない場合は、「別のフォルダを追加する」で追加してください。'}else{'  今お使いの NIKKE が一覧にない場合は、[1] で追加してください。'})
            }
            $a=Ask '[1] 別の Launcher フォルダを追加する  [2] このまま続行  [Q] 終了（1/2/Q）' 'launcher_roots' @('Q','2','1')
        } else {
            $a=Ask '[1] フォルダを選ぶ  [2] 選ばずに続行  [Q] 終了（1/2/Q）' 'launcher_roots_none' @('Q','2','1')
        }
        if ($a -match '^[Qq]$') { Say '終了しました。何も収集していません。'; $res.cancelled=$true; return [pscustomobject]$res }
        if ($a -eq '2') {
            if ($all.Count -eq 0) { Say '  Launcher フォルダなしで続行します（debug.log と tinyget は保存されません）。' 'Yellow' }
            break
        }
        if ($a -ne '1') { continue }
        if ($all.Count -ge $script:MaxLauncherRoots) { Say ('  これ以上追加できません（最大 {0} か所）。' -f $script:MaxLauncherRoots) 'Yellow'; continue }
        $t=Test-ManualLauncherFolder (Select-LauncherFolderDialog)
        if (-not $t.ok) { Say ('  {0}' -f $t.reason) 'Yellow'; continue }
        if (@($all | Where-Object { $_.Equals($t.dir,[StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) { Say ('  このフォルダはすでに一覧にあります：{0}' -f $t.dir) 'Yellow'; continue }
        [void]$added.Add($t.dir)
        Say ('  追加しました：{0}' -f $t.dir) 'Green'
    }
    $launcherRoots=@(@($found)+@($added.ToArray()) | Where-Object { $_ })
    # 3. Where to save (L3/L4 rules) + U0.1 ACL warning.
    $destRoot=$null; $destSystem=$false
    while ($null -eq $destRoot) {
        $choices=@(Get-DestinationChoices @(Get-LocalDrives) $script:sysRoot $launcherRoots)
        $ok=@($choices | Where-Object { $_.ok } | Sort-Object @{e={ if($_.removable){0}elseif(-not $_.system){1}else{2} }},letter)
        Say ''
        Say '■ 証拠の保存先' 'Cyan'
        Say '  USB メモリなどの外付けドライブ（NTFS 形式、空き 8 GB 以上）をおすすめします。'
        Say '  外付けドライブがない場合は、この PC のドライブ（C: など）にも保存できます。'
        Say ('  自分でフォルダを選ぶ場合、場所（パス）は {0} 文字まで使えます。長すぎる場合や使えない場所の場合は、理由を表示するので、選び直してください。' -f $script:MaxDestinationLength)   # C2a-01
        $i=0; $dLab=New-Object System.Collections.ArrayList; $dTok=New-Object System.Collections.ArrayList
        foreach($c in $ok) {
            $i++
            $kind=if($c.removable){'USB メモリなど（おすすめ）'}elseif($c.system){'この PC の Windows ドライブ'}else{'この PC の内蔵ドライブ等'}
            $same=if($c.sameLauncher){'  ※NIKKE と同じドライブ'}else{''}
            $warn=if($c.low){'  ※空き容量が少なめです'}else{''}
            if (-not $script:GuiMode) { Say ('  [{0}] {1}  {2}  空き {3}  → {4}{5}{6}' -f $i,$c.letter,$kind,(Format-Size $c.free),(Get-DestinationRoot $c.root),$same,$warn) }   # gui-v1: the same facts are the answer buttons
            [void]$dTok.Add([string]$i); [void]$dLab.Add(('{0}  {1}  空き {2}  → {3}{4}{5}' -f $c.letter,$kind,(Format-Size $c.free),(Get-DestinationRoot $c.root),$same,$warn))
        }
        if (-not $script:GuiMode) { Say '  [F] 保存するフォルダを自分で選ぶ' }
        foreach($c in @($choices | Where-Object { -not $_.ok })) { if ($script:GuiMode) { Say ('  {0}  使えません：{1}' -f $c.letter,$c.reason) 'DarkGray' } else { Say ('  [ - ] {0}  使えません：{1}' -f $c.letter,$c.reason) 'DarkGray' } }
        $range=if($ok.Count -gt 0){'1-'+$ok.Count+', '}else{''}
        $a=Ask ('保存先を選んでください（{0}F=フォルダを選ぶ, R=再検出, Q=終了）' -f $range) 'dest_choice' (@('Q','R','F')+@($dTok.ToArray())) (@('やめる','ドライブを再検出する','保存するフォルダを自分で選ぶ')+@($dLab.ToArray()))
        if ($a -match '^[Qq]$') { Say '終了しました。何も収集していません。'; $res.cancelled=$true; return [pscustomobject]$res }
        if ($a -match '^[Rr]$') { continue }
        $cand=$null
        if ($a -match '^[Ff]$') {
            $t=Test-DestinationFolder (Select-DestinationFolderDialog) $launcherRoots
            if (-not $t.ok) { Say ('  {0}' -f $t.reason) 'Yellow'; continue }
            $cand=[pscustomobject]@{letter=$t.dest.Substring(0,2); dest=$t.dest; removable=$t.removable; system=$t.system; sameLauncher=$t.sameLauncher; low=$t.low; free=$t.free}
        } else {
            $n=0
            if (-not [int]::TryParse($a,[ref]$n) -or $n -lt 1 -or $n -gt $ok.Count) { Say '番号が正しくありません。' 'Yellow'; continue }
            $c=$ok[$n-1]
            $cand=[pscustomobject]@{letter=$c.letter; dest=(Get-DestinationRoot $c.root); removable=$c.removable; system=$c.system; sameLauncher=$c.sameLauncher; low=$c.low; free=$c.free}
        }
        if ((Test-CloudSyncPath $cand.dest (Get-CloudSyncRoots)).cloud) { Say '  クラウド同期フォルダ（OneDrive など）の中にある可能性があるため、使えません。記録が自動でアップロードされるおそれがあります。同期されない場所を選んでください。' 'Yellow'; continue }  # OD-1
        if ($cand.low) {
            Say ('{0} の空きは {1} です（8 GB 未満）。一部の記録を保存できないことがあります。' -f $cand.letter,(Format-Size $cand.free)) 'Yellow'
            $a=Ask 'このドライブを使いますか？（Y=使う / N=選び直す）' 'dest_low' @('N','Y')
            if ($a -notmatch '^[Yy]$') { continue }
        }
        if (-not (Confirm-FixedDestination $cand.letter $cand.removable $cand.system $cand.sameLauncher)) { continue }
        if (-not (Show-DestinationAclWarning $cand.dest)) { continue }
        $destRoot=$cand.dest; $destSystem=$cand.system
    }
    $res.destRoot=$destRoot
    # 4. Consent.
    Say ''
    Say '■ 収集の前の確認' 'Cyan'
    Say '  収集するもの：NIKKE ランチャーの記録とキャッシュ（debug.log、tinyget など）、'
    Say '  Chrome に残った不審なファイル、イベントログ、実行中のプログラム・通信・DNS の一覧、'
    Say '  関連する Windows の設定情報（読み取りのみ）。'
    Say '  ・これらにはパスワード、ログイン情報、閲覧履歴の一部などが含まれる可能性があります。'
    Say '  ・元のファイルを削除・変更することはありません。コピーは保存先にだけ作られます。'
    Say '  ・収集には数分〜30 分ほどかかります。途中で PC の電源を切らないでください。'
    Say '  ・感染の有無は判定しません。'
    Say ('  保存先：{0}' -f $destRoot)
    $a=Ask '同意して収集を始めますか？（Y=同意して開始 / N=中止）' 'collect_consent' @('N','Y')
    if ($a -notmatch '^[Yy]$') { Say ''; Say '中止しました。何も収集していません。'; $res.cancelled=$true; return [pscustomobject]$res }
    # 5. Run the collector (pin re-checked right before the start).
    $k=Test-KitIntegrity $script:KitRoot
    if (-not $k.ok) { Say ''; Say 'ツールのファイルが起動時から変わっています。実行を中止します（何も収集していません）。' 'Red'; $script:ExitCode=12; $res.cancelled=$true; return [pscustomobject]$res }
    $before=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    # PM-E-008 K-FINAL-N01: the listing before the start must really happen; "could not list" is not "no case folder" -> 12, nothing started.
    $beforeList=Get-CaseDirsChecked $destRoot
    if (-not $beforeList.ok) { Say ''; Say '保存先のフォルダの中を確認できなかったため、収集を開始しませんでした。何も収集していません。もう一度起動して別の保存先を選ぶか、詳しい人や専門家に相談してください。' 'Red'; $script:ExitCode=12; $res.cancelled=$true; return [pscustomobject]$res }
    foreach($d in @($beforeList.dirs)) { [void]$before.Add($d) }
    $collectorArgs=New-CollectorArguments $collector $destRoot @($added.ToArray()) -SystemVolume:$destSystem
    # EP-B1-R1: process-only Bypass for the collector, via the adapter (the L4 arguments are checked, not rebuilt).
    $launchArgs=ConvertTo-CollectorLaunchArguments $collectorArgs
    if ($null -eq $launchArgs) { Say ''; Say '収集を開始できなかったため、中止しました。何も収集していません。' 'Red'; $script:ExitCode=12; $res.cancelled=$true; return [pscustomobject]$res }
    if (-not (Test-DfirGuiMayStart 'collector' 'own')) { $script:ExitCode=12; $res.cancelled=$true; return [pscustomobject]$res }   # GUI-R01
    $script:ExitCode=13
    $res.started=$true
    $exitCode=Start-CollectorProcess $launchArgs
    $res.exitCode=$exitCode
    # 6. Result: the ONE new case folder (before/after comparison; never the newest time stamp or name).
    # PM-E-008 K-FINAL-N01: the listing after the collector must really happen too (and a folder that existed before must still exist);
    # otherwise "no new case folder" is NOT confirmed: no case is picked and the result can never be NOT_STARTED (11).
    $afterList=Get-CaseDirsChecked $destRoot
    $listOk=([bool]$afterList.ok -and -not ([bool]$beforeList.exists -and -not [bool]$afterList.exists))
    $new=@()
    if ($listOk) { $new=@(@($afterList.dirs) | Where-Object { -not $before.Contains($_) }) }
    $res.newCount=$new.Count
    $caseDir=$null; $summary=$null; $unreadable=$false; $events=$null
    if ($new.Count -eq 1) {
        $caseDir=$new[0]
        $script:RunCaseDir=[string]$caseDir   # PM-K-001 K-P03: the ONE case folder created by this run (the only place an end record may go)
        $sp=[IO.Path]::Combine($caseDir,'SUMMARY_SAFE_TO_SHARE.json')
        if ([IO.File]::Exists($sp)) { try { $summary=[IO.File]::ReadAllText($sp) | ConvertFrom-Json } catch { $unreadable=$true } }
        $ep=[IO.Path]::Combine($caseDir,'private','event_log_coverage.json')
        if ([IO.File]::Exists($ep)) {
            try { $raw=[IO.File]::ReadAllText($ep) | ConvertFrom-Json; $list=New-Object System.Collections.ArrayList; foreach($x in $raw) { [void]$list.Add($x) }; $events=@($list.ToArray()) } catch { $events=$null }
        }
        $loc=$false; try { $loc=(Test-NoReparseOnPath $caseDir) -and [IO.Directory]::Exists($caseDir) } catch { $loc=$false }
        $res.caseLocationOk=$loc
    }
    $r=Get-B0Result $exitCode $new.Count $summary $unreadable $events
    # PM-K-001 (review D-02): "not started" (11, the only collection code a GUI restart is allowed for) needs a destination drive that can still
    # be listed. A drive that is gone now (USB removed, volume lost) means "no new folder" was NOT confirmed -> FAILED (10), never NOT_STARTED.
    if ([string]$r.cls -ceq 'NOT_STARTED') {
        $drvSeen=$false; try { $drvSeen=[IO.Directory]::Exists([IO.Path]::GetPathRoot($destRoot)) } catch { $drvSeen=$false }
        if (-not $drvSeen) { $r.cls='FAILED'; $r.notes=@(@($r.notes)+'no_case'+'destination_gone') }
        elseif (-not $listOk) { $r.cls='FAILED'; $r.notes=@(@($r.notes)+'no_case'+'case_list_unconfirmed') }   # PM-E-008 K-FINAL-N01
    }
    $script:ExitCode=switch ($r.cls) { 'COMPLETED' {0} 'PARTIAL' {0} 'NOT_STARTED' {11} default {10} }
    $vf=$null
    if ($caseDir -and $null -ne $summary) { $vf=Write-VerificationRecord $caseDir $summary $r.cls }
    $res.caseDir=$caseDir; $res.summaryReadable=($null -ne $summary -and -not $unreadable); $res.cls=$r.cls; $res.verification=$vf; $res.result=$r
    Show-Result $r $summary $caseDir $destRoot $events $vf
    if (-not $listOk) { Say '  保存先のフォルダの中を、収集の後に確認できませんでした（取り外された、アクセスできないなど）。記録フォルダがあるかどうか、記録が保存されたかどうかは分かりません。この場合は、上の「もう一度起動して保存し直す」は行わずに、保存先をそのままにして（記録は消さないでください）、詳しい人や専門家に相談してください。' 'Yellow' }   # PM-E-008 K-FINAL-N01 (internal review A-02 / B-01)
    return [pscustomobject]$res
}
function Select-ReportPath([string]$CaseDir) {
    # Report folder chosen separately from the evidence. Returns the full path of a NEW .md file, or $null (cancel).
    Say ''
    Say '■ 調査レポートの保存先' 'Cyan'
    Say '  調査レポートには、調べた記録に関する情報が含まれます。証拠の記録フォルダとは別のフォルダを選んでください。'
    Say '  ・ほかの一般ユーザーが読めない場所（自分のドキュメントフォルダなど）を選んでください。管理者・SYSTEM と、あなたのアカウントで動くプログラムは読めます。'
    Say '  ・USB メモリも使えますが、ほかの人が読める設定のもの（多くの USB メモリが該当）は選べません。'
    Say '  ・クラウドと同期するフォルダ（OneDrive 等）や、記録フォルダの中には保存できません。'
    while ($true) {
        $sel=$null
        if ($script:GuiMode) { $sel=Request-DfirPath 'report_dir'; if ($null -eq $sel) { return $null } }   # gui-v1: one folder request (cancel = Q)
        else {
        $a=Ask '[F] フォルダを選ぶ  [P] フォルダの場所を入力する  [Q] 中止（F/P/Q）'
        if ($a -match '^[Qq]$') { return $null }
        if ($a -match '^[Ff]$') { $sel=Select-ReportFolderDialog }
        elseif ($a -match '^[Pp]$') { $sel=ConvertFrom-TypedPath (Ask 'レポートを保存するフォルダの場所（例：C:\Users\あなたの名前\Documents\NIKKE_レポート）') }
        else { continue }
        }
        $t=Test-ReportFolder $sel $CaseDir $script:KitRoot
        if (-not $t.ok) { Say ('  {0}' -f $t.reason) 'Yellow'; continue }
        $rv=Get-AclReview $t.path
        if (-not $rv.ok) {
            if (-not $rv.readable) {
                Say '  このフォルダは読み取り権限を確認できないため、使えません。別のフォルダを選んでください。' 'Yellow'
            } else {
                Say '  このフォルダは、ほかの人にも読まれる可能性がある設定のため使えません。' 'Yellow'
                foreach($b in @($rv.broad)) { Say ('    ・読み取りできる可能性があるもの：{0}' -f $b) 'Yellow' }
                if (-not $rv.ownerOk) { Say '    ・フォルダの所有者が、あなた・管理者・システム以外になっています。' 'Yellow' }
                Say '  自分のユーザーのドキュメントフォルダなどを選んでください。このツールは権限の設定を変更しません。' 'Yellow'
            }
            continue
        }
        $out=New-ReportFileName $t.path ([DateTime]::Now)
        if ($null -eq $out) { Say '  このフォルダには新しいレポートの名前を作れませんでした。別のフォルダを選んでください。' 'Yellow'; continue }
        if (-not [string]::IsNullOrEmpty($CaseDir) -and $CaseDir.Length -ge 3 -and $t.path.Substring(0,3).Equals($CaseDir.Substring(0,3),[StringComparison]::OrdinalIgnoreCase)) {
            Say '  レポートの保存先が、記録と同じドライブです。保存はできますが、別のドライブがあればそちらをおすすめします。'
        }
        return $out
    }
}
function Get-ReportVerdict([string]$Path) {
    # D-1 (read only): the conclusion line of the report THIS run has just confirmed (Get-CoreOutcome 'ok'), as a fixed word + a fixed sentence. Only the
    # exact summary line with one of the labels of Report.psm1 (SummaryLevelLabel) is accepted, exactly once; anything else -> 'unknown' (the user is
    # sent to the report). Display only: no exit code, record or decision uses it.
    $u=[pscustomobject]@{word='unknown'; label=''; text='この画面には表示できませんでした。レポートを開いて確認してください。'; warnings=$false}
    try {
        $b=$null; $fs=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try { $n=[int][Math]::Min([long]65536,$fs.Length); $b=New-Object byte[] $n; $o=0; while ($o -lt $n) { $k=$fs.Read($b,$o,$n-$o); if ($k -le 0) { break }; $o+=$k } } finally { $fs.Dispose() }
        $t=[Text.Encoding]::UTF8.GetString($b,0,$o)
        $m=[regex]::Matches($t,'(?m)^\*\*調査結果（(X0|X1|X2|X4|XU)）：([^\r\n*]{1,80})\*\*\r?$')
        if ($m.Count -ne 1) { return $u }
        $tab=@{
            'X4|信頼できる記録で確認された範囲での情報流出'=@('X4','情報流出が、信頼できる記録で確認されています。')
            'X2|ローカルでの情報収集の有力な痕跡'=@('X2','この PC の中で情報が集められた、有力な痕跡があります。')
            'X1|攻撃の進行または不正な永続化の有力な痕跡'=@('X1','攻撃が進んだ、または不正な仕組みが設置された、有力な痕跡があります。')
            'XU|判定不能（疑わしい痕跡あり）'=@('XU_suspicious','疑わしい痕跡があります。感染の確定ではありませんが、感染していないとも言えません。')
            'XU|判定不能（調査不足）'=@('XU_coverage','調べられなかった記録があるため、判定できませんでした。感染していないという意味ではありません。')
            'X0|調べた範囲では、既知の攻撃の痕跡は見つからず'=@('X0','調べた範囲では、既知の攻撃の痕跡は見つかりませんでした。感染していないことの証明ではありません。')
            'X0|配信元への接触の痕跡あり（第2段階以降に固有の痕跡は、調べた範囲では見つからず）'=@('X0_contact','改ざんされた配信元への接触の痕跡があります。その先に進んだ痕跡は、調べた範囲では見つかりませんでした。')
            'X0|調べた範囲では、攻撃に固有とは言えない弱い痕跡のみ'=@('X0_low','攻撃に固有とは言えない弱い痕跡だけが見つかりました。感染していないことの証明ではありません。')
        }
        $key=[string]$m[0].Groups[1].Value+'|'+[string]$m[0].Groups[2].Value
        if (@($tab.Keys) -cnotcontains $key) { return $u }
        return [pscustomobject]@{word=[string]$tab[$key][0]; label=[string]$m[0].Groups[2].Value; text=[string]$tab[$key][1]; warnings=[regex]::IsMatch($t,'(?m)^\*\*重要な警告\*\*\r?$')}
    } catch { return $u }
}
function Invoke-AnalysisFlow([string]$CaseDir) {
    $script:CoreReportOutcome='not_completed'   # PM-E-018 U-1: becomes 'ok' only below, after Get-CoreOutcome confirmed the report
    # Report destination -> explicit start -> Core CLI (unchanged) -> confirmed result. Returns 0 / 12 / 21.
    $out=Select-ReportPath $CaseDir
    if ($null -eq $out) { $script:GuiTrack.analysis='declined'; Say ''; Say '調査を中止しました。記録はそのまま残っています。後から「調査のみ」で調査できます。'; return 0 }
    Say ''
    Say '■ 調査の開始' 'Cyan'
    Say ('  調査する記録：{0}' -f $CaseDir)
    Say ('  レポート　　：{0}' -f $out)
    Say '  ・記録は読み取るだけで、変更しません。ネットワークには接続しません。'
    Say '  ・記録の量によっては時間がかかります。このウィンドウを閉じずにお待ちください。'
    $a=Ask '調査を開始しますか？（Y=開始 / N=中止）' 'analysis_start' @('N','Y')
    if ($a -notmatch '^[Yy]$') { $script:GuiTrack.analysis='declined'; Say ''; Say '調査を中止しました。記録はそのまま残っています。後から「調査のみ」で調査できます。'; return 0 }
    $k=Test-KitIntegrity $script:KitRoot -CoreOnly
    if (-not $k.ok) { $script:GuiTrack.analysis='not_started'; Say ''; Say '調査ツールのファイルが配布時のものと一致しません。調査を中止します。' 'Red'; return 12 }
    $core=[IO.Path]::Combine($script:KitRoot,$script:CoreCli)
    $caseArg=$CaseDir.TrimEnd('\')
    $argLine=$null
    try { $argLine=New-CoreArguments $core $caseArg $out } catch { $script:GuiTrack.analysis='not_started'; Say ''; Say '調査を開始できません。ツール・記録・レポートは、この PC のドライブ上の、使えない文字を含まない場所に置いてください。' 'Red'; return 21 }
    $existedBefore=[IO.File]::Exists($out) -or [IO.Directory]::Exists($out)
    Say ''
    Say '調査中です。しばらくお待ちください…' 'Cyan'
    if (-not (Test-DfirGuiMayStart 'core' 'hidden')) { $script:GuiTrack.analysis='not_started'; return 12 }   # GUI-R01
    $script:GuiTrack.analysis='unknown'; Send-DfirStep 'analysis' 'begin'
    $script:ExitCode=13   # C1b-04: while the analysis runs, an interruption is never recorded as the 0 of the finished collection (the caller sets the real value)
    $r=Start-CoreProcess $argLine
    Send-DfirStep 'analysis' 'end'
    $existsAfter=[IO.File]::Exists($out)
    $len=[long]0; $bom=$false
    if ($existsAfter) {
        try {
            $len=(New-Object IO.FileInfo($out)).Length
            $fs=[IO.File]::Open($out,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try { $b=New-Object byte[] 3; $n=$fs.Read($b,0,3); $bom=($n -eq 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) } finally { $fs.Dispose() }
        } catch { $len=0; $bom=$false }
    }
    $outcome=Get-CoreOutcome $r.exitCode $existedBefore $existsAfter $len $bom
    if ($outcome -eq 'ok') { $script:CoreReportOutcome='ok' }   # PM-E-018 U-1
    if ($outcome -eq 'ok') { $script:GuiTrack.analysis='succeeded'; $script:GuiTrack.report=$out; $script:GuiTrack.verdict=Get-ReportVerdict $out } else { $script:GuiTrack.analysis='failed' }
    Show-AnalysisResult $outcome $r.exitCode (Get-CoreErrorCode $r.stderr) $out
    if ($outcome -ne 'ok') { return 21 }
    $post=Get-AclReview ([IO.Path]::GetDirectoryName($out))
    if (-not $post.ok) { Say '  【確認】レポートの保存先の権限が、確認時から変わった可能性があります。保存場所を確認してください。' 'Yellow' }
    return 0
}
function Show-AnalysisResult([string]$Outcome,$ExitCode,[string]$ErrCode,[string]$Out) {
    Say ''
    Say '================================================================'
    if ($Outcome -eq 'ok') {
        Say ' 結果：解析処理が終了し、レポートを生成しました（処理の結果です。調査の結果〔侵害の判定〕はレポートで確認してください）' 'Cyan'   # G SA-06
        Say '================================================================'
        $vd=$script:GuiTrack.verdict
        if ($null -ne $vd) { Say ('  調査の結論：{0}{1}' -f $(if([string]$vd.label){[string]$vd.label+'。'}else{''}),[string]$vd.text) $(if(@('X0','X0_low') -ccontains [string]$vd.word){'White'}else{'Yellow'}); if ([bool]$vd.warnings) { Say '  レポートの最初に「重要な警告」があります。必ず確認してください。' 'Yellow' } }   # D-1
        Say ('  調査レポート：{0}' -f $Out) 'Cyan'
        Say '  ただし、証拠不足などにより、調査結果が「判定不能」となる場合があります。'
        Say '  詳細は、保存された上の日本語レポートを開いて確認してください（メモ帳などで開けます）。'
        Say ''
        Say '■ 大切な注意' 'Cyan'
        Say '  ・レポートの総合判定が「判定不能（調査不足）」や「判定不能（疑わしい痕跡あり）」でも、感染していないことの証明ではありません。'
        Say '  ・情報の流出については、レポートの判定と根拠を確認してください。流出の痕跡が見つからないことは、流出がなかったことの証明ではありません。'   # PM-E-005-R2 D-08 (X4)
        Say '  ・集められなかった記録や読み取れなかった記録は、「問題なし」の根拠にはなりません。'
        Say '  ・レポートと記録は、他人に渡したり、インターネット（AI サービス・SNS・クラウド・GitHub の Issue など）にアップロードしたりしないでください。'
        Say '    ほかの人に見せる必要がある場合は、詳しい人や専門家に、渡してよいものを相談してください。'   # PM-E-005-R2 D-08: no file is presented as safe to share by its name
        Say '    要約のファイル（SUMMARY_SAFE_TO_SHARE.json）も、このツールは中身を確認していません。渡す前に必ず中身を確かめてください。'
        return
    }
    Say ' 結果：調査を完了できませんでした（正常なレポートを確認できませんでした）' 'Red'   # PM-E-005-R2 D-07
    Say '================================================================'
    $repFile=$false; try { $repFile=(-not [string]::IsNullOrEmpty($Out)) -and [IO.File]::Exists($Out) } catch { $repFile=$false }
    if ($repFile) { Say ('  レポートの場所にファイルはありますが、正常に作られたことを確認できていません。内容を判断の根拠にしないでください：{0}' -f $Out) 'Yellow' }   # D-07: file present != report confirmed
    else { Say '  レポートのファイルは見つかりませんでした（確認できない場合を含みます）。' 'Yellow' }
    $code=$null; if ($null -ne $ExitCode) { try { $code=[int]$ExitCode } catch {} }
    switch ($code) {
        2 { Say '  レポートの保存先が使えませんでした。別のフォルダを選んで、「調査のみ」でやり直してください。' 'Yellow' }
        3 { Say '  記録フォルダを読み取れませんでした。記録が不完全か、変更されたか、置き場所が条件に合わない可能性があります。' 'Yellow' }
        4 { Say '  調査ツールの部品が不足しているか、壊れています。ZIP を展開し直してください。' 'Yellow' }
        6 { Say '  調査結果からレポートを作れませんでした。' 'Yellow' }
        7 { Say '  レポートファイルを作れませんでした（同じ名前のファイルがある、または書き込めない）。' 'Yellow' }
        default {
            if ($Outcome -like 'report_*') { Say '  調査ツールは終了しましたが、新しいレポートファイルを確認できませんでした。失敗として扱います。' 'Yellow' }
            else { Say '  調査中に予期しない問題が発生しました。' 'Yellow' }
        }
    }
    if ($ErrCode) { Say ('  （詳細コード：{0} / {1}）' -f $code,$ErrCode) 'DarkGray' }
    elseif ($null -ne $code) { Say ('  （詳細コード：{0}）' -f $code) 'DarkGray' }
    Say '  「問題なし」という意味ではありません。自動ではやり直しません。'
    Say '  証拠の記録はそのまま残っています。必要な場合は、詳しい人や専門家に相談してください。'
}
function Invoke-AnalysisOnlyFlow {
    # Mode 3: no collector, no NIKKE discovery, no process check, no re-collection. One case chosen by the user.
    Say ''
    Say '■ 調査のみ' 'Cyan'
    Say '  保存済みの調査記録（NIKKE_B0_ で始まるフォルダ）を 1 つ選んでください。記録は読み取るだけで、変更しません。'
    Say '  記録を保存した PC 以外でも実行できます。'
    while ($true) {
        $sel=$null
        if ($script:GuiMode) { $sel=Request-DfirPath 'case'; if ($null -eq $sel) { Say '終了しました。何も調査していません。'; return 0 } }   # gui-v1
        else {
        $a=Ask '[F] フォルダを選ぶ  [P] フォルダの場所を入力する  [Q] 中止（F/P/Q）'
        if ($a -match '^[Qq]$') { Say '終了しました。何も調査していません。'; return 0 }
        if ($a -match '^[Ff]$') { $sel=Select-CaseFolderDialog }
        elseif ($a -match '^[Pp]$') { $sel=ConvertFrom-TypedPath (Ask '記録フォルダの場所（例：E:\NIKKE_IR\NIKKE_B0_20261123T010203Z_0a1b2c3d）') }
        else { continue }
        }
        $t=Test-CaseFolderInput $sel
        if (-not $t.ok) { Say ('  {0}' -f $t.reason) 'Yellow'; continue }
        Say ('  選んだ記録：{0}' -f $t.path)
        $script:GuiTrack.caseDir=[string]$t.path
        $ax=Invoke-AnalysisFlow $t.path
        try { Invoke-SrumFromCaseLink $t.path } catch { Say '  保全済みの SRUM の確認中に想定外のエラーが起きたため、SRUM の解析は行いません。' 'Yellow' }   # S4 / S5: exit code unchanged
        return $ax
    }
}
function Test-NormalLaunchEligibility {
    # E-F01 (H P0-01 / G SA-10): the NORMAL entry (modes 1 / 2 / 3 / S) runs only in a NON-elevated user process: the same token rule as
    # SRUM (Test-SrumProcessEligibility: elevated / SYSTEM / LOCAL SERVICE / NETWORK SERVICE / service SIDs / SERVICE logon / not
    # determinable -> refused). A member of Administrators WITHOUT elevation is allowed (filtered token). Checked before HKCU, %APPDATA%,
    # the profile or any output is touched. The SRUM B elevated child (Start-SrumVssAcquire.ps1) is a different script and is not affected.
    # A check inside the running script cannot prevent changes made before it started (G SA-10 note).
    $r=$null; try { $r=Test-SrumProcessEligibility } catch { $r=$null }
    if ($null -eq $r) { return [pscustomobject]@{ok=$false; code='unknown'} }
    return $r
}
function Show-ElevationStop([string]$Code) {
    Say ''
    switch ($Code) {
        'elevated'        { Say '「管理者として実行」された状態では使えません。何も読み取らずに終了します。' 'Red' }
        'service_account' { Say 'このツールは、システムやサービスのアカウントでは使えません。安全のため、何も読み取らずに終了します。' 'Red' }
        { @('not_x64','not_ps51','language_mode') -contains $_ } { Say '64ビット版 Windows の Windows PowerShell 5.1（制限のないモード）が必要です。この PC の設定（AppLocker / WDAC 等）を回避することはしません。終了します。' 'Red'; return }
        default           { Say 'このツールを実行しているアカウントの状態を確認できないため、安全のため、何も読み取らずに終了します。' 'Red' }
    }
    Say '  ・NIKKE を使っているアカウントでサインインし、' 'Red'
    Say '    NIKKE_DFIRを起動.cmd をダブルクリックで起動し直してください（「管理者として実行」は使いません）。' 'Red'
    Say '  ・管理者として実行すると、別の利用者の記録を集めたり、必要な記録を集められなかったりするおそれがあります。' 'Red'
    Say '  ・管理者グループのアカウントでも、ダブルクリックで普通に起動すれば使えます。' 'Red'
    if ($Code -ceq 'elevated') { Say '  ・ダブルクリックで起動してもこの表示が出る場合は、UAC（管理者の確認）が無効の PC か、Windows に最初からある Administrator でサインインしている可能性があります。この状態では使えません。PC の設定は変えずに、ふだん使う別のアカウントで使うか、詳しい人や専門家に相談してください。' 'Red' }   # C2a-08
}
function Show-GateStop($Gate,$C=$null) {
    Say ''
    Say '■ 調査（解析）について' 'Cyan'
    Say '  今回の記録は自動では調査しません。' 'Yellow'
    $r=@($Gate.reasons)
    # E-F02 (H P1-15): NOT_STARTED is decided by the collection state, never by a gate reason ("nothing saved" only)
    if ($null -ne $C -and ((-not [bool](Get-Prop $C 'started' $false)) -or [string](Get-Prop $C 'cls' '') -ceq 'NOT_STARTED')) { Say '  何も保存されていません。' 'Yellow'; return }
    if ($r -contains 'not_started') { Say '  ・収集が行われませんでした。' 'Yellow' }
    if ($r -contains 'case_not_unique') { Say '  ・今回新しく作られた記録フォルダを 1 つに特定できませんでした。' 'Yellow' }
    if ($r -contains 'no_summary') { Say '  ・記録の要約ファイルを読み取れませんでした。' 'Yellow' }
    if ($r -contains 'exit_code') { Say '  ・収集ツールが正常に終了しませんでした。' 'Yellow' }
    if ($r -contains 'case_shape' -or $r -contains 'case_location') { Say '  ・記録フォルダの名前または置き場所が想定と違います。' 'Yellow' }
    if (@($r | Where-Object { $_ -like 'collection_*' }).Count -gt 0) { Say '  ・収集が最後まで終わっていません。' 'Yellow' }
    # E-F02 (H P1-14 / P1-15): only state what was confirmed
    if ($r -contains 'not_started') { Say '  何も保存されていません。' 'Yellow' }
    elseif (@($r | Where-Object { @('case_not_unique','no_summary','case_shape','case_location') -contains $_ }).Count -gt 0) {
        Say '  記録が保存されたかどうかを、このツールでは確認できませんでした。保存先に NIKKE_B0_ で始まるフォルダがあれば、内容を確認したうえで 「調査のみ」で指定できます。もう一度起動する前に、収集用のウィンドウ（黒い画面）が残っていないことを確かめてください（残っている記録は消さないでください）。'
    } else {
        Say '  保存が最後まで終わっていない可能性があります（途中までの記録だけかもしれません）。必要なら 「調査のみ」で記録フォルダを指定できます。もう一度起動する前に、収集用のウィンドウ（黒い画面）が残っていないことと、保存先に残っている記録フォルダを確かめてください（残っている記録は消さないでください）。'
    }
}
function Show-PreserveOnlyEnd($C,$Gate=$null) {
    # E-F02 (H P1-14 / P1-15 / P1-16): the last screen of mode 2 by the collection state (exit codes unchanged)
    Say ''
    if ($null -eq $C -or -not [bool]$C.started) { Say '証拠保全は行われませんでした。何も保存されていません。' 'Red'; return }
    # review A2-8: the same confirmation as mode 1 (case identified, summary readable, case shape / location); otherwise "not confirmed"
    # E-FINAL-R2 §2: a confirmation that failed / is unknown (no gate, no reasons member, gate_unknown) is never shown as completed
    $gr=@('gate_unknown')
    if ($null -ne $Gate) { $rp=$Gate.PSObject.Properties['reasons']; if ($null -ne $rp -and $null -ne $rp.Value -and [string](Get-Prop $Gate 'action' '') -cne 'stop') { $gr=@($rp.Value) } }   # review A1 note B: stop / null reasons -> not confirmed
    if (@('COMPLETED','PARTIAL') -contains [string]$C.cls -and @($gr | Where-Object { @('case_not_unique','no_summary','case_shape','case_location','gate_unknown') -contains $_ }).Count -gt 0) {
        Say '証拠保全の処理は終わりましたが、保存された記録を確認できませんでした（完了とは扱いません）。保存先に NIKKE_B0_ で始まるフォルダがあるか確認してください。' 'Yellow'; return
    }
    switch ([string]$C.cls) {
        'COMPLETED'   { Say '証拠保全（記録の保存）が完了しました。調査は、後から「調査のみ」で行えます。これは保存の処理の結果で、感染の有無の判定ではありません。' }
        'PARTIAL'     {
            if (@(Get-Prop (Get-Prop $C 'result' $null) 'missing' @()) -contains 'lost') { Say '保存した記録の一部が、保存の後に消えたか変わっています（上の【重要】を確認してください）。証拠保全が完全に終わったとは扱わないでください。記録フォルダは消さずに、駆除や初期化の前に、詳しい人や専門家に相談してください。残っている記録は、後から「調査のみ」で調査できます。' 'Red' }
            else { Say '一部の記録を保存できませんでした（部分取得）。保存できなかった記録は後から調べられません。調査は後から「調査のみ」で行えます。' 'Yellow' }
        }
        'FAILED'      { Say '証拠保全は途中で止まりました。保全は完了していません。途中までの記録だけが残っている可能性があります。もう一度起動する前に、収集用のウィンドウ（黒い画面）が残っていないことと、保存先に残っている記録フォルダを確かめてください（残っている記録は消さないでください）。' 'Red' }
        'NOT_STARTED' { Say '証拠保全を開始できませんでした。何も保存されていません。' 'Red' }
        default       { Say '証拠保全の状態を確認できませんでした（完了とは扱いません）。保存先に NIKKE_B0_ で始まるフォルダがあるか確認してください。' 'Yellow' }
    }
}
function Invoke-DfirMain {
    Initialize-DfirState
    if ($script:GuiMode -and -not (Start-DfirGuiSession)) { $script:ExitCode=12; Wait-Close; return }   # gui-v1: hello before anything else
    try { $Host.UI.RawUI.WindowTitle='NIKKE DFIR Toolkit' } catch {}
    Say '================================================================'
    if ([string]::IsNullOrEmpty([string]$script:BuildNote)) { Say (' NIKKE DFIR Toolkit 統合起動ツール {0}' -f $script:LauncherVersion) }
    else { Say (' NIKKE DFIR Toolkit 統合起動ツール {0}（{1}）' -f $script:LauncherVersion,$script:BuildNote) }   # PM-K-001 K-P06
    Say '================================================================'
    Say '非公式ツール：ゲームの公式運営・開発元とは関係ありません。'   # PM-E-011 LIC-07: G NON_OFFICIAL_NOTICE_PROPOSAL §1 short form, verbatim
    Say 'NIKKE PC ランチャーに関する記録を保存（証拠保全）し、必要に応じて調査レポートを作ります。'
    Say 'このツールは、ウイルスの駆除や設定の変更を行いません。集めた記録をインターネットへ送信する機能はありません。'
    Say ''
    # E-F01: before the policy note, HKCU (Confirm-KitCloudLocation), %APPDATA%, the profile, the kit check or any output
    $el=Test-NormalLaunchEligibility
    if (-not $el.ok) { Show-ElevationStop ([string]$el.code); $script:ExitCode=12; Wait-Close; return }
    # PM-K-001 K-P02 (LOCK-1): right after the token check and before anything else is read. Not taken / not determinable -> 12, nothing done.
    $lk=$null; try { $lk=Enter-DfirLock ([string]$script:LockName) } catch { $lk=$null }
    $lks='error'; if ($null -ne $lk) { $lks=[string]$lk.state }
    if (@('acquired','acquired_abandoned') -cnotcontains $lks) { Show-LockStop $lks; $script:ExitCode=12; Wait-Close; return }
    $script:LockHandle=$lk.handle
    if ($lks -ceq 'acquired_abandoned') {
        # The earlier holder ended without releasing the lock: whether its work (collection, SRUM acquisition and clean-up) ended is NOT known.
        $script:LockPrevAbnormal=$true
        Say ''
        Say '■ 前回の起動が、正常に終わっていない可能性があります' 'Yellow'
        Say '  ・前回の処理が終わったかどうかは、このツールでは確認できません。時間がたっても、終わったことの確認にはなりません。' 'Yellow'
        Say $(if($script:GuiMode){'  ・次のどれかに当てはまる場合は、続けずに「やめる」を選び、詳しい人や専門家に相談してください：前回のウィンドウ（収集用の黒い画面、SRUM の取得のウィンドウ）が残っている／前回 SRUM の取得を選んでいた／前回、調査（解析）の途中で閉じたり止めたりした／前回どこで終わったか分からない（調査の処理は画面に表示されないため、ウィンドウがないことは、終わったことの確認になりません）。'}else{'  ・次のどれかに当てはまる場合は、続けずに N を選び、詳しい人や専門家に相談してください：前回のウィンドウ（収集用の黒い画面、SRUM の取得のウィンドウ）が残っている／前回 SRUM の取得を選んでいた／前回、調査（解析）の途中で閉じたり止めたりした／前回どこで終わったか分からない（調査の処理は画面に表示されないため、ウィンドウがないことは、終わったことの確認になりません）。'}) 'Yellow'
        Say '  ・このツールは、残っている処理を止めたり、記録やシャドウコピーを削除したりしません。あなたも手で削除しないでください。' 'Yellow'
        Say '  ・今回の起動では、SRUM の新しい取得は行いません（基本の調査は行えます）。' 'Yellow'
        if ((Ask '上のどれにも当てはまらないことを確かめましたか？ 続けますか？（Y=続ける / N=終了）（Y/N）' 'prev_abnormal' @('N','Y')) -notmatch '^[Yy]$') { Say '終了しました。何も行っていません。'; $script:ExitCode=12; Wait-Close; return }
    }
    if (-not [string]::IsNullOrEmpty([string]$script:AcceptanceTestLabel)) {
        # JACC2-R1: R2 / R3 acceptance kit only (REVIEW-ONLY test build). Asked before anything else; N -> nothing is done.
        Say '■ これは最終実機受入の専用版です（一般配布禁止）。' 'Yellow'   # PM-E-012; PM-EI-GUI-UX-002 U-5: no approval id / label on the screen (kept in the constants)
        Say '  ・SRUM の取得のファイルはこのキットの srumb フォルダにあります。取得の保存先は、使うアカウントごとに C:\NIKKE_SRUM_ACQ_U… に決まります（変更できません）。' 'Yellow'
        Say '  ・一般の利用・配布はできません。受入の担当者だけが使います。' 'Yellow'   # PM-E-012
        Say '  ・受入の担当でない場合は、続けずに終了してください。' 'Yellow'
        if ((Ask '最終実機受入として続けますか？（Y=続ける / N=終了）（Y/N）' 'acceptance_confirm' @('N','Y')) -notmatch '^[Yy]$') { Say '終了しました。何も行っていません。'; $script:ExitCode=12; Wait-Close; return }
    }
    Show-PolicyNote
    if (-not (Confirm-KitCloudLocation)) { $script:ExitCode=12; Wait-Close; return }  # OD-1
    if (-not (Test-BaseEnvironment)) { $script:ExitCode=12; Wait-Close; return }
    # S2: SRUM offered only when this file carries an approved pinned build (production: never).
    $script:SrumState=Get-SrumIntegrationState
    # PM-K-001 K-P04 (C3-3): [S] is shown only when the conditions of the SRUM A start method hold on this PC (never with the production values:
    # showMenu is already false there and nothing is read). Not met / not determinable -> no [S] entry, a plain notice, modes 1 / 2 / 3 as before.
    $sm=$false; try { $sm=($script:SrumState.showMenu -eq $true) } catch { $sm=$false }
    if ($sm) {
        $pa=Test-SrumAPreconditions
        if (-not $pa.ok) {
            $script:SrumState=[pscustomobject]@{state='precondition_not_met'; runnable=$false; showMenu=$false; reasons=@('precondition:'+[string]$pa.code)}
            Show-SrumAPreconditionStop ([string]$pa.code)
        }
    }
    $script:ExitCode=0
    $mode=Select-Mode
    if ($mode -eq 'Q') { Say '終了しました。何も行っていません。'; Wait-Close; return }
    if (@('1','2','3','S') -ccontains [string]$mode) { $script:RunMode=[string]$mode }   # PM-K-001 K-P03
    if ($mode -eq 'S') { try { $script:ExitCode=Invoke-SrumFlow } catch { $script:ExitCode=31; try { Say ''; Say 'SRUM の処理で想定外のエラーが起きました。SRUM の処理が始まっていた可能性があり、結果は未確認として扱います（証拠保全・調査の結果には影響しません）。SRUM のウィンドウが開いている場合は閉じるまで待ち、シャドウコピーを手で削除しないでください。' 'Yellow' } catch {} }; Wait-Close; return }   # S2 / G SA-20 (31: possibly started, review A2-1); PM-K-001: 31 is set before anything is shown
    if ($mode -eq '3') {
        $script:ExitCode=Invoke-AnalysisOnlyFlow
        Wait-Close; return
    }
    if (-not (Initialize-CollectionEnvironment)) { $script:ExitCode=12; Wait-Close; return }
    Send-DfirStep 'collect' 'begin'
    $c=Invoke-CollectionFlow
    $script:GuiTrack.collect=$c; Send-DfirStep 'collect' 'end'
    # S3: optional SRUM B acquisition right after a collection that produced a usable case (never with the production values;
    # skip / cancel / failure leave the basic investigation as it is).
    $sb=$null; $script:SrumBForce31=$false; $script:SrumBBaseExitCode=$null
    if ($c.started -and -not [string]::IsNullOrEmpty([string]$c.caseDir) -and @('COMPLETED','PARTIAL') -contains [string]$c.cls) { $xc=$script:ExitCode; $sbIn=$false; try { $sbIn=$true; $sb=Invoke-SrumBStep ([string]$c.caseDir) } catch { $sb=$null; $script:SrumBForce31=$true; try { Say ''; Say 'SRUM の取得の処理で想定外のエラーが起きました。SRUM の結果は未確認です（証拠保全の結果には影響しません）。SRUM のウィンドウが開いている場合は閉じるまで待ち、シャドウコピーを手で削除しないでください。' 'Yellow' } catch {} }; $script:ExitCode=$xc; if ($sbIn) { $script:SrumBForce31=(@('S2','S4','S6','S7') -ccontains [string](Get-SrumBContractState $sb (Get-Prop $sb 'entryExitCode' $null))) } }   # G SA-20 (SRUM B part); PM-E-007 FA-04: 31 at every end below
    if ($mode -eq '2' -or -not $c.started) {
        if ($mode -eq '2') { $g2=$null; try { if ($c.started) { $g2=Get-AnalysisGate $c } } catch { $g2=[pscustomobject]@{action='stop'; reasons=@('gate_unknown')} }; Show-PreserveOnlyEnd $c $g2 }   # E-F02 / E-FINAL-R2 §2
        if ($mode -eq '2' -and $null -ne $sb -and -not [string]::IsNullOrEmpty([string]$sb.importFolder)) { Say '取得した SRUM は、後から 「SRUM の通信記録の解析」で「保全済みの SRUM のファイルを使う」を選んで取り込めます。' }
        Complete-SrumBExitCode   # PM-E-007 (FA-04)
        Wait-Close; return
    }
    # Mode 1: hand-over to the analysis.
    $gate=Get-AnalysisGate $c
    if ($gate.action -eq 'stop') {
        Show-GateStop $gate $c
        $script:GuiTrack.analysis='not_allowed'
        if ($script:ExitCode -eq 0) { $script:ExitCode=20 }
        Complete-SrumBExitCode   # PM-E-007 (FA-04)
        Wait-Close; return
    }
    if ($gate.action -eq 'consent') {
        Say ''
        Say '■ 調査（解析）の前の確認' 'Cyan'
        if (@($gate.reasons) -contains 'partial') {
            Say '  一部の記録を保存できなかったか、保存した記録の一部が変わっています。調査を続けると、残っている正しい記録だけを対象に調査します。' 'Yellow'   # D2 UAT-UX-005 / C2a-03
            Say '  保存できなかった記録は調べられないため、その部分は「問題なし」の根拠になりません。' 'Yellow'
        }
        if (@($gate.reasons) -contains 'verification_missing') {
            Say '  検証情報ファイル（_verification.txt）を作れませんでした。' 'Yellow'
            Say '  調査は、記録フォルダの中の一覧で整合性を確かめて進めます。' 'Yellow'
        }
        $a=Ask 'それでも調査を続けますか？（Y=続ける / N=調査しない）' 'analysis_gate' @('N','Y')
        if ($a -notmatch '^[Yy]$') { $script:GuiTrack.analysis='declined'; Say ''; Say '調査は行いません。記録は残っています（後から「調査のみ」で調査できます）。'; Complete-SrumBExitCode; Wait-Close; return }
    }
    $script:ExitCode=Invoke-AnalysisFlow $c.caseDir
    if ([string]$c.cls -ceq 'PARTIAL' -and $script:ExitCode -eq 0) { Say ''; Say '  ※ 今回は部分取得です（一部の記録を保存できませんでした）。レポートは、保存できた記録の範囲だけについての結果です。' 'Yellow' }   # H P1-16
    $xa=$script:ExitCode; try { Invoke-SrumAfterAcquire ([string]$c.caseDir) $sb } catch { Say ''; Say 'SRUM の解析の処理で想定外のエラーが起きました。SRUM の結果は未確認です（調査の結果には影響しません）。' 'Yellow' }; $script:ExitCode=$xa   # S3 / G SA-20: never changes this exit code
    Complete-SrumBExitCode   # PM-E-007 (FA-04): an unconfirmed SRUM B post-processing of this run -> 31 (the basic exit code is shown)
    Wait-Close
}

if ($MyInvocation.InvocationName -ne '.') {
    # C1b-01: ConstrainedLanguage (AppLocker / WDAC script rules) is stopped HERE, before anything that needs FullLanguage; otherwise the run ended with a
    # raw PowerShell error and exit code 1. Core-language statements only; nothing is read, started, changed or worked around. Exit 12.
    if ([string]$ExecutionContext.SessionState.LanguageMode -cne 'FullLanguage') {
        Write-Host ''
        Write-Host 'この PC のセキュリティ設定（AppLocker / WDAC 等）により PowerShell が制限されているため、このツールは使えません。' -ForegroundColor Red
        Write-Host 'このツールは設定を変更・回避しません。何も行わずに終了します。会社や学校の PC の場合は、PC の管理者に相談してください。' -ForegroundColor Red
        if ($GuiProtocol -ceq '') { try { $null=Read-Host '[Enter] キーを押すと閉じます' } catch {} }
        exit 12
    }
    if ($GuiProtocol -cne '') {
        if ($GuiProtocol -ceq '1') { Initialize-DfirGuiMode }
        else { Write-Host 'Unknown argument. Start the tool with NIKKE_DFIRを起動.cmd.'; exit 12 }   # nothing read, nothing started
    }
    # PM-K-001 (K-P01 / K-P03): the final exit code comes from Complete-LauncherExit (state kept by this launcher), never from a bare 13.
    # An exception -> 13, or 31 when a SRUM B acquisition of this run started / may have started and its clean-up is not confirmed.
    # Ctrl+C runs only the finally block: the end record is saved as 'interrupted' (best effort; closing the window records nothing).
    $kEnded=$false
    try {
        try { Invoke-DfirMain }
        catch {
            if (-not [bool]$script:FinalDone) {
                try {
                    Write-Host ''
                    Write-Host '案内ツールでエラーが発生しました。' -ForegroundColor Red
                    Write-Host '収集が始まっていた場合は、選んだ保存先の NIKKE_B0_ で始まるフォルダを確認してください。調査は自動では始まりません。README_FIRST_JA.txt も参照してください。' -ForegroundColor Red
                } catch {}
                [void](Complete-LauncherExit $true)
                if (-not $script:GuiMode) { try { [void](Read-Host '[Enter] キーを押すと閉じます') } catch {} }
            }
        }
        [void](Complete-LauncherExit $false)   # no-op when an end was already decided; a return path that skipped Wait-Close is still finalised
        if ($script:GuiMode -and $script:FinalExit -is [int] -and @(13,31) -contains [int]$script:FinalExit) { Send-DfirGuiFinal ([int]$script:FinalExit); $script:GuiFinalSent=$true; Wait-DfirGuiClose }   # review P1-1
        $kEnded=$true
    } finally {
        if (-not $kEnded) { try { [void](Complete-LauncherExit $false $true) } catch {} }
        try { [void](Exit-DfirLock $script:LockHandle) } catch {}
        $script:LockHandle=$null
    }
    $kx=13; if ($script:FinalExit -is [int]) { $kx=[int]$script:FinalExit }
    if ($script:GuiMode -and -not [bool]$script:GuiFinalSent) { Send-DfirGuiFinal $kx }   # gui-v1: result + bye (best effort; the exit code below is the same)
    exit $kx
}
