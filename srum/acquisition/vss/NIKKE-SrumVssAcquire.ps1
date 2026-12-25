#Requires -Version 5.1
# NIKKE-SrumVssAcquire.ps1 -- SRUM B (Preserve) VSS acquisition MVP: function library. NO entry point (guard below).
# J-005 PORTABLE CANDIDATE (2026-12-04, outside the repository, synthetic-tested only; base J-003 acc2 module 56b66a9a).
#   - PM-PORTABLE-001: no installer, no admin-only bin. The elevated entry runs from the kit folder the user chose (any local
#     folder); the kit files are checked by name + pinned SHA-256 only (Test-SvaKitPathText / Test-SvaKitFileFacts). A missing
#     output root is created by the elevated run itself with the admin-only rule (Invoke-SvaEnsureOutputRoot).
#   - FIX-R04: every date text the module writes (acquisition folder name, manifest times) uses the invariant culture.
#   - Invoke-SvaPrepareFolders / Test-SvaFileFacts stay for the retired installer only (not used by the portable kit).
# J-003 CANDIDATE text (kept): base r7.2-ja e4074d9b, on top of J-002 final01.
#   - account facts (Test-SvaAccountFacts): the Launcher's UAC start is supported again in both forms (the daily administrator
#     account in Admin Approval Mode, or another administrator's credentials); only unreadable / malformed SIDs stop (J3-R01).
#   - native compile guard (PrepareNative): Add-Type only into a NEW admin-only folder below the checked output root (TMP / TEMP of
#     this process set to it; never the user-profile TEMP), refused when a CLR override variable is present, BEFORE any VSS call (SA-19).
#   - preparation (Invoke-SvaPrepareFolders, Install-SrumBBin.ps1): each source read ONCE with a size cap (no separate unbounded
#     hash read: J-REVIEW-01), SHA-256 checked in memory, only verified bytes written with CreateNew (SA-22 / SA-33).
#   - bin / acquisition file facts include the Zone.Identifier stream (FILE_MOTW_PRESENT / FILE_MOTW_UNKNOWN) (SA-33, J-002).
# STATUS (r7.2-ja text kept): r6 candidate (2026-12-01, uncommitted). The r4 version (module f0068d24...) completed ONE real run on the owner's
# development PC on 2026-11-26 (VSS-R06: COMPLETE, 13/13 verified, own shadow deleted, pre-existing unchanged). THIS candidate
# (C1-05 / C1-06 / C3-01 / C3-02 / B-R15 / B-R16 changes) is synthetic-tested only and NOT verified on a real machine. Any real
# run needs a separate owner approval (UAC elevation + VSS create / delete are OS changes).
#
# Layout (kept apart):
#   A. PURE decisions (no OS / file / CIM access): environment, volume, destination, target selection, ESE header, per-file
#      verdict, acquisition status, cleanup decision, pre-existing shadow check, manifest / hash list text, hand-off check.
#   B. ACQUISITION ORCHESTRATION (Invoke-SvaAcquisition): calls ONLY the injected provider for anything that touches the OS.
#      The provider is a [pscustomobject] of scriptblocks. Tests pass a fake provider; New-SvaRealProvider builds the real one.
#   C. REAL PROVIDER (New-SvaRealProvider): CIM Win32_ShadowCopy + a read-only CreateFileW P/Invoke for the shadow device path.
#      Never called by the tests.
#   D. HAND-OFF VERIFIER (Test-SvaHandoffFolder): non-elevated re-hash of the acquisition folder before SRUM A Import.
#
# Safety rules implemented here:
#   - A snapshot-create failure STOPS the run. There is NO fallback to copying the live SRUM files.
#   - Only the shadow created by THIS run (ID returned by Create, held in memory, re-queried, not in the pre-existing set,
#     same volume, created after the run started) may be deleted. Anything uncertain is KEPT and reported.
#     Pre-existing shadows are never passed to Remove.
#   - The source volume is never written; files are opened read-only from the shadow device.
#   - No esentutl / recovery / repair, no service start / stop (VSS starts itself on demand), no registry, no network.
#   - Elevation is required for acquisition only. SRUM A Import / Parser, Core, Assess and Report stay non-elevated: the
#     acquisition folder gets a protected DACL (SYSTEM, Administrators: full; the hand-off user SID: read) and the
#     standard user verifies it with Test-SvaHandoffFolder before passing srum_files\ to SRUM A as -ImportFolder.
#   - A failed or partial acquisition is never "no traffic" / "not infected".

Set-StrictMode -Version 2.0

throw 'NIKKE-SrumVssAcquire: function library only (no entry point). Use Start-SrumVssAcquire.ps1. Nothing was done.'

# ======================================================================================================
# A. PURE decisions
# ======================================================================================================

function New-SvaResult([bool]$Ok, [string]$Code, $Value) { return [pscustomobject]@{ Ok = $Ok; Code = $Code; Value = $Value } }

function Get-SvaFact($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] } else { return $null } }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Test-SvaGuidText($Text) {
    # Shadow IDs as WMI returns them: "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" (upper or lower case).
    return (($Text -is [string]) -and ($Text -match '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}\z'))
}

function Test-SvaShadowDevice($Text) {
    return (($Text -is [string]) -and ($Text -cmatch '^\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy[0-9]{1,6}\z'))
}

function Test-SvaSha256Hex($Text) { return (($Text -is [string]) -and ($Text -cmatch '^[0-9a-f]{64}\z')) }

function Test-SvaSid($Text) { return (($Text -is [string]) -and ($Text -cmatch '^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{3,10}\z')) }

function Get-SvaEnvironmentDecision($Facts) {
    # Facts: PsMajor, PsMinor, PsEdition, Is64BitProcess, Is64BitOs, OsBuild, LanguageMode, IsElevated, EnvNames (all environment
    # variable names, J-003). Acquisition needs Windows PowerShell 5.1 Desktop x64 on 64-bit Windows 10 / 11, FullLanguage and elevation.
    # J-003 (PB3-02 / WR3-02, every elevated entry: installer phase A, phase C, phase D, acquisition, all BEFORE any write or folder
    # creation): no CLR profiler / override variable in this process (a same-account elevation builds its environment from the daily
    # account's profile; best effort: it cannot prove nothing was loaded at start). The token-owner rule is in Test-SvaAccountFacts.
    if (((Get-SvaFact $Facts 'PsMajor') -ne 5) -or ((Get-SvaFact $Facts 'PsMinor') -ne 1) -or ((Get-SvaFact $Facts 'PsEdition') -cne 'Desktop')) { return 'ENV_NOT_PS51_DESKTOP' }
    if (((Get-SvaFact $Facts 'Is64BitProcess') -ne $true) -or ((Get-SvaFact $Facts 'Is64BitOs') -ne $true)) { return 'ENV_NOT_64BIT' }
    $b = Get-SvaFact $Facts 'OsBuild'
    if (-not ($b -is [int]) -or ($b -lt 10240)) { return 'ENV_OS_UNSUPPORTED' }
    if ((Get-SvaFact $Facts 'LanguageMode') -cne 'FullLanguage') { return 'ENV_LANGUAGE_MODE' }
    $e = Get-SvaFact $Facts 'IsElevated'
    if (-not ($e -is [bool])) { return 'ENV_ELEVATION_UNKNOWN' }
    if (-not $e) { return 'ENV_NOT_ELEVATED' }
    $cl = Get-SvaFact $Facts 'EnvNames'
    if (($null -eq $cl) -or -not (($cl -is [array]) -or ($cl -is [string]))) { return 'ENV_CLR_OVERRIDE_UNKNOWN' }
    if (@(Get-SvaClrOverrideNames @($cl)).Count -ne 0) { return 'ENV_CLR_OVERRIDE_PRESENT' }
    return 'OK'
}

function Get-SvaSourcePlan($SystemDirectory) {
    # From the trusted [Environment]::SystemDirectory ("C:\Windows\system32"): the volume to snapshot ("C:\") and the SRUM
    # folder relative to the volume root ("Windows\system32\sru"). Anything unexpected is refused.
    if (-not ($SystemDirectory -is [string]) -or ($SystemDirectory -cnotmatch '^[A-Za-z]:\\[^\\/:*?"<>|]+\\[^\\/:*?"<>|]+\z')) { return (New-SvaResult $false 'SOURCE_SYSDIR_UNEXPECTED' $null) }
    $vol = $SystemDirectory.Substring(0, 3).ToUpperInvariant()
    $rel = $SystemDirectory.Substring(3) + '\sru'
    return (New-SvaResult $true 'OK' ([pscustomobject]@{ Volume = $vol; SrumRelative = $rel }))
}

function Test-SvaDestinationFacts($Facts) {
    # Facts: Root (string), RootExists, RootIsPlainChain (no reparse point in the chain), RootDriveType ('Fixed'),
    # RootFileSystem ('NTFS'), RootOnSourceVolume (bool, informational), RootLooksCloudSynced (bool), AcqFolderExists.
    $root = Get-SvaFact $Facts 'Root'
    if (-not ($root -is [string]) -or ($root -cnotmatch '^[A-Za-z]:\\') -or ($root.Length -ge 200) -or ($root.IndexOfAny([char[]]'*?"<>|') -ge 0) -or ($root.IndexOf(':', 2) -ge 0)) { return 'DEST_PATH_INVALID' }
    if ((Get-SvaFact $Facts 'RootExists') -ne $true) { return 'DEST_ROOT_MISSING' }
    if ((Get-SvaFact $Facts 'RootIsPlainChain') -ne $true) { return 'DEST_NOT_PLAIN' }
    if ((Get-SvaFact $Facts 'RootDriveType') -cne 'Fixed') { return 'DEST_NOT_FIXED' }
    if ((Get-SvaFact $Facts 'RootFileSystem') -cne 'NTFS') { return 'DEST_NOT_NTFS' }
    if ((Get-SvaFact $Facts 'RootLooksCloudSynced') -ne $false) { return 'DEST_CLOUD_OR_UNKNOWN' }
    # VSS-R05: the elevated process writes below the root. Only an administrator-controlled root is accepted: owner is
    # BUILTIN\Administrators or SYSTEM, and no allow ACE gives a non-administrator principal any write / delete / ACL right.
    # (A standard user could otherwise swap a folder for a junction between the check and the write: TOCTOU, SOI-07.)
    $own = Get-SvaFact $Facts 'RootOwnerSid'
    if (@('S-1-5-32-544', 'S-1-5-18') -cnotcontains $own) { return 'DEST_ROOT_OWNER_NOT_ADMIN' }
    if ((Get-SvaFact $Facts 'RootWritableByNonAdmin') -ne $false) { return 'DEST_ROOT_USER_WRITABLE_OR_UNKNOWN' }
    # C1-05 / B-R15: a safe root is not enough if a non-administrator can rename / delete / re-ACL an ANCESTOR (or delete the
    # root from its parent) and put another folder in its place. $true only from Test-SvaAncestorAclSafe; unknown is unsafe.
    $pcs = Get-SvaFact $Facts 'RootParentChainSafe'
    if (-not ($pcs -is [bool]) -or (-not $pcs)) { return 'DEST_PARENT_UNSAFE_OR_UNKNOWN' }
    if ((Get-SvaFact $Facts 'AcqFolderExists') -ne $false) { return 'DEST_EXISTS' }
    return 'OK'
}

function Test-SvaAclWritableByNonAdmin($Rules) {
    # Rules: {Sid; Allow (bool); Rights (int FileSystemRights)}. $true if an allow ACE of a non-administrative principal
    # carries any write / append / delete / ACL / owner right; $null if a rule is malformed (caller treats as unsafe).
    # B-R25: $null also for NO rule at all. An empty rule list is not evidence of protection: it may be an empty DACL, a NULL
    # DACL (no DACL = everyone full access; how the reader reports it is not relied on) or rules that were not read.
    $adminSids = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
    $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
    if (@($Rules).Count -eq 0) { return $null }
    foreach ($r in @($Rules)) {
        $sid = Get-SvaFact $r 'Sid'; $allow = Get-SvaFact $r 'Allow'; $rights = Get-SvaFact $r 'Rights'
        if (-not ($sid -is [string]) -or -not ($allow -is [bool]) -or -not ($rights -is [int])) { return $null }
        if (-not $allow) { continue }
        if ($adminSids -ccontains $sid) { continue }
        if (($rights -band $writeMask) -ne 0) { return $true }
    }
    return $false
}

function Test-SvaAncestorAclSafe($Ancestors) {
    # C1-05 / B-R15. Ancestors: the parent of the output root up to the volume root, each {OwnerSid; Rules: {Sid; Allow (bool);
    # Rights (int); InheritOnly (bool)}}. $true only when, for EVERY ancestor, the owner is Administrators / SYSTEM /
    # TrustedInstaller and no ACE that applies to the ancestor itself gives a non-administrative principal DELETE, DELETE_CHILD
    # (rename / delete of the next folder in the chain), WRITE_DAC, WRITE_OWNER or GENERIC_ALL. Creating NEW sub-folders
    # (e.g. Authenticated Users on C:\) does not let anyone replace an existing admin-owned folder and is allowed.
    # Inherit-only ACEs do not apply to the ancestor itself (they are checked where they land: the root's own ACL).
    # Deny ACEs are not credited (conservative). $null for no ancestor / malformed facts (caller treats as unsafe).
    $owners = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $adminSids = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
    $mask = 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000
    $list = @($Ancestors)
    if (($null -eq $Ancestors) -or ($list.Count -eq 0)) { return $null }
    foreach ($a in $list) {
        $own = Get-SvaFact $a 'OwnerSid'; $rules = Get-SvaFact $a 'Rules'
        if (-not ($own -is [string])) { return $null }
        if ($owners -cnotcontains $own) { return $false }
        if ($null -eq $rules) { return $null }   # also an empty DACL (Get-SvaFact unrolls @() to $null): not credited
        foreach ($r in @($rules)) {
            $sid = Get-SvaFact $r 'Sid'; $allow = Get-SvaFact $r 'Allow'; $rights = Get-SvaFact $r 'Rights'; $io = Get-SvaFact $r 'InheritOnly'
            if (-not ($sid -is [string]) -or -not ($allow -is [bool]) -or -not ($rights -is [int]) -or -not ($io -is [bool])) { return $null }
            if ((-not $allow) -or $io -or ($adminSids -ccontains $sid)) { continue }
            if (($rights -band $mask) -ne 0) { return $false }
        }
    }
    return $true
}

function Get-SvaRecordProtection($Items, $AncestorsSafe) {
    # R7-C03 (pure): change resistance of an acquisition record as far as the ACLs show it. Items: one entry per element
    # (folder, srum_files, both records, every SRUM file) = {OwnerSid; Rules {Sid; Allow; Rights}} or $null (not readable).
    # AncestorsSafe: Test-SvaAncestorAclSafe of the parent chain ($true / $false / $null).
    #   'user_modifiable'  any element owned by a non-administrator, any non-admin write / delete / ACL ACE, or an unsafe parent
    #   'unknown'          otherwise, if any element or the parent chain could not be read / judged (or there are no elements)
    #   'admin_only'       every element and the parent chain checked: no change right for non-administrators on the ACLs.
    # B-R25: priority user_modifiable > unknown > admin_only. Missing / empty / malformed rules (empty DACL, NULL DACL reported
    # without rules, rules not read) are 'unknown', never protection; a NULL DACL reported as an Everyone allow-all rule is
    # 'user_modifiable'. Never a proof against processes with administrator rights, never a statement about the source PC,
    # completeness or a B0 case.
    $list = @($Items); $unknown = $false
    if (($null -eq $Items) -or ($list.Count -eq 0)) { $unknown = $true }
    foreach ($it in $list) {
        if ($null -eq $it) { $unknown = $true; continue }
        $own = Get-SvaFact $it 'OwnerSid'
        if (-not ($own -is [string])) { $unknown = $true; continue }
        if (@('S-1-5-32-544', 'S-1-5-18') -cnotcontains $own) { return 'user_modifiable' }
        $rl = Get-SvaFact $it 'Rules'
        if ($null -eq $rl) { $unknown = $true; continue }   # missing, $null or @() (Get-SvaFact unrolls an empty array)
        $w = Test-SvaAclWritableByNonAdmin @($rl)
        if ($w -eq $true) { return 'user_modifiable' }
        if ($null -eq $w) { $unknown = $true }
    }
    if ($AncestorsSafe -is [bool]) { if (-not $AncestorsSafe) { return 'user_modifiable' } } else { $unknown = $true }
    if ($unknown) { return 'unknown' }
    return 'admin_only'
}

function Test-SvaAcqFolderFacts($Facts) {
    # C1-06 / B-R15: checked AFTER the acquisition folder was created and BEFORE anything is written into it. A folder that
    # already existed (CreateDirectory does not fail on an existing folder and does not apply the ACL then), carries another
    # owner / DACL, is a reparse point, is offline / a cloud placeholder or is not empty is refused. Facts: Exists, Attributes
    # (int), OwnerSid, DaclProtected (bool), Rules ({Sid; Allow; Rights; Inherited}), EntryCount (int), HandoffSid.
    # -> 'OK' or a fixed code; missing / malformed facts are never OK. r7: the same rule as the bin / output folders.
    return (Test-SvaAdminFolderFacts $Facts $null 'empty')
}

function Get-SvaNextStep($Result) {
    # C3-02: which guidance the entry script may show. The acquisition result and the OS side effect stay separate:
    #   HANDOFF_COMPLETE  COMPLETE + record complete + own shadow deleted + pre-existing unchanged + side effect NONE_OBSERVED
    #   HANDOFF_PARTIAL   the same, but PARTIAL (stays PARTIAL whatever SRUM A reports later). B-R23: this only allows RUNNING
    #                     the hand-off check; it does NOT promise that the check passes. A file whose copy failed part-way or
    #                     whose hash did not match is kept in srum_files (never deleted / moved / repaired) and is not in the
    #                     verified hash list, so the check refuses with HANDOFF_FILE_SET_MISMATCH; the owner decides.
    #   HOLD_OWNER_REVIEW COMPLETE / PARTIAL with a complete record, but an OS side effect observed / unknown or cleanup not
    #                     confirmed: the files are kept (never deleted) and may be usable, but no normal hand-off guidance
    #   NO_HANDOFF        anything else (not run, failed, unknown, record incomplete)
    #   (a hand-off without a verified SRUDB.dat is refused by Test-SvaHandoffFacts, so no hand-off guidance either)
    $st = Get-SvaFact $Result 'Status'; $rec = Get-SvaFact $Result 'RecordStatus'
    if ((@('COMPLETE', 'PARTIAL') -cnotcontains $st) -or ($rec -cne 'complete')) { return 'NO_HANDOFF' }
    $db = @(@(Get-SvaFact (Get-SvaFact $Result 'Manifest') 'files') | Where-Object { ((Get-SvaFact $_ 'name') -ceq 'SRUDB.dat') -and ((Get-SvaFact $_ 'verdict') -ceq 'verified') })
    if ($db.Count -ne 1) { return 'NO_HANDOFF' }
    if (((Get-SvaFact $Result 'SideEffect') -cne 'NONE_OBSERVED') -or ((Get-SvaFact $Result 'PreexistingUnchanged') -cne 'true') -or ((Get-SvaFact $Result 'Cleanup') -cne 'deleted')) { return 'HOLD_OWNER_REVIEW' }
    if ($st -ceq 'COMPLETE') { return 'HANDOFF_COMPLETE' }
    return 'HANDOFF_PARTIAL'
}

function Test-SvaAdminFolderFacts($Facts, $ExpectedNames, [string]$EntryRule) {
    # B-R17 / C1-06: one rule for every admin-only folder (acquisition folder, bin folder, output root): owner Administrators,
    # protected DACL, explicit ACEs only for SYSTEM / Administrators / the hand-off SID (read, no write), no reparse / offline /
    # recall attribute. EntryRule: 'empty' (just created), 'names' (exactly $ExpectedNames, case-insensitive), 'any' (an existing
    # output root that already holds acquisitions). -> 'OK' or an ACQ_FOLDER_* code (callers may re-prefix it).
    $ex = Get-SvaFact $Facts 'Exists'
    if (-not ($ex -is [bool]) -or (-not $ex)) { return 'ACQ_FOLDER_MISSING' }
    $attr = Get-SvaFact $Facts 'Attributes'
    if (-not ($attr -is [int])) { return 'ACQ_FOLDER_FACTS_INVALID' }
    if (($attr -eq -1) -or (($attr -band (0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000)) -ne 0) -or (($attr -band 0x10) -eq 0)) { return 'ACQ_FOLDER_REPARSE_OR_OFFLINE' }
    if ((Get-SvaFact $Facts 'OwnerSid') -cne 'S-1-5-32-544') { return 'ACQ_FOLDER_OWNER_UNEXPECTED' }
    $dp = Get-SvaFact $Facts 'DaclProtected'
    if (-not ($dp -is [bool]) -or (-not $dp)) { return 'ACQ_FOLDER_DACL_NOT_PROTECTED' }
    $hs = Get-SvaFact $Facts 'HandoffSid'
    if (-not (Test-SvaSid $hs)) { return 'ACQ_FOLDER_FACTS_INVALID' }
    $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
    $rules = Get-SvaFact $Facts 'Rules'
    if ($null -eq $rules) { return 'ACQ_FOLDER_FACTS_INVALID' }
    $handoffRead = $false
    foreach ($r in @($rules)) {
        $sid = Get-SvaFact $r 'Sid'; $allow = Get-SvaFact $r 'Allow'; $rights = Get-SvaFact $r 'Rights'; $inh = Get-SvaFact $r 'Inherited'
        if (-not ($sid -is [string]) -or -not ($allow -is [bool]) -or -not ($rights -is [int]) -or -not ($inh -is [bool])) { return 'ACQ_FOLDER_FACTS_INVALID' }
        if ($inh -or -not $allow) { return 'ACQ_FOLDER_DACL_UNEXPECTED' }
        if (@('S-1-5-18', 'S-1-5-32-544') -ccontains $sid) { continue }
        if ($sid -cne $hs) { return 'ACQ_FOLDER_DACL_UNEXPECTED' }
        if (($rights -band $writeMask) -ne 0) { return 'ACQ_FOLDER_DACL_UNEXPECTED' }
        if (($rights -band 0x1) -ne 0) { $handoffRead = $true }
    }
    if (-not $handoffRead) { return 'ACQ_FOLDER_HANDOFF_CANNOT_READ' }
    if ($EntryRule -ceq 'any') { return 'OK' }
    if ($EntryRule -ceq 'empty') { if ((Get-SvaFact $Facts 'EntryCount') -ne 0) { return 'ACQ_FOLDER_NOT_EMPTY' }; return 'OK' }
    if ($EntryRule -ceq 'names') {
        $have = @(Get-SvaFact $Facts 'Names'); $want = @($ExpectedNames)
        if (($want.Count -eq 0) -or ($have.Count -ne $want.Count) -or ((Get-SvaFact $Facts 'EntryCount') -ne $want.Count)) { return 'ACQ_FOLDER_UNEXPECTED_CONTENT' }
        foreach ($w in $want) { if (@($have | Where-Object { [string]::Equals([string]$_, [string]$w, [StringComparison]::OrdinalIgnoreCase) }).Count -ne 1) { return 'ACQ_FOLDER_UNEXPECTED_CONTENT' } }
        return 'OK'
    }
    return 'ACQ_FOLDER_FACTS_INVALID'
}

function Test-SvaFileFacts($Facts, $ExpectedSha256) {
    # B-R17: a file in an admin-only folder: exists, plain file (no directory / reparse / offline / recall), owner Administrators
    # or SYSTEM, no ACE that lets a non-administrator write / delete / change it, and (when given) the expected SHA-256.
    # -> list of fixed codes (empty = OK). Unknown facts are never OK.
    $c = New-Object System.Collections.Generic.List[string]
    $ex = Get-SvaFact $Facts 'Exists'
    if (-not ($ex -is [bool]) -or (-not $ex)) { $c.Add('FILE_MISSING'); return @($c.ToArray()) }
    $attr = Get-SvaFact $Facts 'Attributes'
    if (-not ($attr -is [int]) -or ($attr -eq -1) -or (($attr -band (0x10 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000)) -ne 0)) { $c.Add('FILE_ATTRIBUTES'); return @($c.ToArray()) }
    if (@('S-1-5-32-544', 'S-1-5-18') -cnotcontains (Get-SvaFact $Facts 'OwnerSid')) { $c.Add('FILE_OWNER') }
    $rules = @(foreach ($r in @(Get-SvaFact $Facts 'Rules')) { if ($null -ne $r) { [pscustomobject]@{ Sid = (Get-SvaFact $r 'Sid'); Allow = (Get-SvaFact $r 'Allow'); Rights = (Get-SvaFact $r 'Rights') } } })
    if (($rules.Count -eq 0) -or ((Test-SvaAclWritableByNonAdmin $rules) -ne $false)) { $c.Add('FILE_WRITABLE_BY_NON_ADMIN_OR_UNKNOWN') }
    # J-002 (SA-33): a Zone.Identifier stream (mark of the web) on a bin file is refused; unknown is refused too.
    $mz = Get-SvaFact $Facts 'HasZoneIdentifier'
    if (-not ($mz -is [bool])) { $c.Add('FILE_MOTW_UNKNOWN') } elseif ($mz) { $c.Add('FILE_MOTW_PRESENT') }
    if ($null -ne $ExpectedSha256) {
        $s = Get-SvaFact $Facts 'Sha256'
        if (-not (Test-SvaSha256Hex $ExpectedSha256) -or -not (Test-SvaSha256Hex $s) -or ($s -cne $ExpectedSha256)) { $c.Add('FILE_SHA_MISMATCH') }
    }
    return @($c.ToArray())
}

function Test-SvaKitPathText($KitFolder, $OutputRoot) {
    # J-005 (PM-PORTABLE-001, J5-R01): the kit (the folder holding the four SRUM B files, i.e. the entry's own folder) may be ANY
    # local folder the user chose (Desktop, Downloads, Documents, another drive, Japanese / space / deep paths). Being writable by
    # the user is NOT a refusal reason any more (owner decision; the residual tampering risk is accepted, not removed). Refused only
    # for concrete reasons: not a local drive path (UNC / device paths: offline operation, availability), characters Windows does
    # not allow, a path so long that the kit files would pass MAX_PATH, and an overlap with the output root (evidence and code
    # never share a folder). -> 'OK' or a fixed KIT_* code.
    if (-not ($KitFolder -is [string]) -or ($KitFolder -cnotmatch '^[A-Za-z]:\\') -or ($KitFolder.IndexOfAny([char[]]'*?"<>|') -ge 0) -or ($KitFolder.IndexOf(':', 2) -ge 0)) { return 'KIT_PATH_UNSUPPORTED' }
    if ($KitFolder.Length -gt 200) { return 'KIT_PATH_TOO_LONG' }
    if (($OutputRoot -is [string]) -and ($OutputRoot.Length -ge 3)) {
        $a = $KitFolder.TrimEnd('\'); $b = $OutputRoot.TrimEnd('\')
        if ([string]::Equals($a, $b, [StringComparison]::OrdinalIgnoreCase) -or $a.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase) -or $b.StartsWith($a + '\', [StringComparison]::OrdinalIgnoreCase)) { return 'KIT_OUTPUT_OVERLAP' }
    }
    return 'OK'
}

function Test-SvaKitFileFacts($Facts, $ExpectedSha256) {
    # J-005 (J5-R01 / J5-R02): a kit file in a user-chosen folder: exists, is a file whose content is on this PC (no directory, no
    # offline / recall-on-open / recall-on-data-access placeholder: offline operation, and no download by the elevated process), and
    # its SHA-256 equals the pinned value. Owner, ACL and mark of the web are NOT conditions any more (portable kit; the elevated
    # module itself is read once and hashed by the trusted loader). J-005-R1-CLOSEOUT (J-R1-01, aligned with E PM-E-006): ANY reparse
    # point (symbolic link, junction, cloud file, unknown tag) is refused (KIT_FILE_REPARSE); the tag is not identified. Unknown
    # attributes are refused. -> list of fixed codes (empty = OK). Unknown facts are never OK.
    $c = New-Object System.Collections.Generic.List[string]
    $ex = Get-SvaFact $Facts 'Exists'
    if (-not ($ex -is [bool]) -or (-not $ex)) { $c.Add('KIT_FILE_MISSING'); return @($c.ToArray()) }
    $attr = Get-SvaFact $Facts 'Attributes'
    if (-not ($attr -is [int]) -or ($attr -eq -1)) { $c.Add('KIT_FILE_NOT_LOCAL'); return @($c.ToArray()) }
    if (($attr -band 0x400) -ne 0) { $c.Add('KIT_FILE_REPARSE'); return @($c.ToArray()) }
    if (($attr -band (0x10 -bor 0x1000 -bor 0x40000 -bor 0x400000)) -ne 0) { $c.Add('KIT_FILE_NOT_LOCAL'); return @($c.ToArray()) }
    $s = Get-SvaFact $Facts 'Sha256'
    if (-not (Test-SvaSha256Hex $ExpectedSha256) -or -not (Test-SvaSha256Hex $s) -or ($s -cne $ExpectedSha256)) { $c.Add('KIT_FILE_SHA_MISMATCH') }
    return @($c.ToArray())
}

function Invoke-SvaEnsureOutputRoot($Request, $Provider) {
    # J-005 (J5-R01): the installer is gone, so the elevated run itself prepares a MISSING output root (one level below a local
    # drive root), with the same admin-only rule as before (owner Administrators, protected DACL, SYSTEM / Administrators full, the
    # hand-off SID read only) and checks it right after creating it. An EXISTING root is never changed here (the precheck already
    # applied the destination / admin-folder rules to it). This protects the EVIDENCE location; it is not a pre-placement of code.
    # Request: OutputRoot, HandoffUserSid. -> { Code ('OK' or a fixed code); Created (bool) }.
    $out = [string](Get-SvaFact $Request 'OutputRoot'); $sid = [string](Get-SvaFact $Request 'HandoffUserSid')
    $r = { param($code, $made) [pscustomobject]@{ Code = $code; Created = $made } }
    if (-not (Test-SvaSid $sid)) { return (& $r 'HANDOFF_SID_INVALID' $false) }
    $pt = Test-SvaPrepPathText $out
    if ($pt -cne 'OK') { return (& $r ('DEST_' + $pt.Replace('PREP_', '')) $false) }
    $oc = $null; try { $oc = & $Provider.GetPathChainFacts $out } catch { return (& $r 'DEST_CHECK_FAILED' $false) }
    $oex = Get-SvaFact $oc 'Exists'
    if (-not ($oex -is [bool])) { return (& $r 'DEST_CHECK_FAILED' $false) }
    if ($oex) {
        # J-005 loop 1 (PR-A 6): a root that appeared after the precheck is re-checked here with the same rules (never changed).
        $od = $null; try { $od = Test-SvaDestinationFacts (& $Provider.GetDestinationFacts $out 'NIKKE_SRUM_PROBE_NOT_CREATED') } catch { $od = 'DEST_CHECK_FAILED' }
        if ($od -cne 'OK') { return (& $r $od $false) }
        $of0 = $null; try { $of0 = Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $out $sid) $null 'any' } catch { $of0 = 'ACQ_FOLDER_FACTS_INVALID' }
        if ($of0 -cne 'OK') { return (& $r ($of0.Replace('ACQ_FOLDER_', 'DEST_FOLDER_')) $false) }
        return (& $r 'OK' $false)
    }
    $ot = Test-SvaPrepTargetFacts $oc
    if ($ot -cne 'OK') { return (& $r ('DEST_' + $ot.Replace('PREP_', '')) $false) }
    if (Test-SvaCloudLikePath $out) { return (& $r 'DEST_CLOUD_OR_UNKNOWN' $false) }   # J-005 loop 1 (PR-A 2): before creating (same order as the precheck)
    try { $null = & $Provider.NewAcquisitionFolder $out.Substring(0, 3) $out.Substring(3) $sid } catch { return (& $r 'DEST_ROOT_CREATE_FAILED' $false) }
    $of = $null; try { $of = Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $out $sid) $null 'empty' } catch { $of = 'ACQ_FOLDER_FACTS_INVALID' }
    # Created=$true here means only "a create call returned"; a folder that already existed (race) fails the 'empty' rule above.
    if ($of -cne 'OK') { return (& $r ($of.Replace('ACQ_FOLDER_', 'DEST_FOLDER_')) $true) }
    return (& $r 'OK' $true)
}

function Test-SvaAccountFacts($Facts) {
    # J-003 (J3-R01 / SA-34): the elevated account and the hand-off (daily) account. BOTH supported UAC forms pass: the daily
    # administrator account in Admin Approval Mode (consent prompt; elevated SID = hand-off SID) and another administrator's
    # credentials (credential prompt; elevated SID <> hand-off SID). J-005-R1-CLOSEOUT (J-R1-02): the account form is not checked as
    # a trust condition, and NOTHING in this code establishes the authenticity of the code that was elevated: the kit files' pinned
    # SHA-256, the trusted loader and the launch checks give INTEGRITY / consistency with the approved build only. The code lies in
    # a folder the starting (hand-off) account can write, so in the other-administrator form a standard user's session decides what
    # the administrator runs (a cross-account trust boundary that self-verification cannot close; formal enablement of that form is
    # on hold, see the D-P2 document). The admin-only compile folder only protects what THIS process compiles. J-003 (PB3-01 / WR3-03 / WR3-R2-01): files this process creates (the csc output in the compile folder, the bin
    # files) get the token's default owner. It must be BUILTIN\Administrators, or the elevated account itself when that is NOT the
    # hand-off account (a non-split token, e.g. the built-in RID-500 administrator); an owner equal to the hand-off SID would give
    # the daily account's non-elevated processes implicit owner rights (WRITE_DAC) on them. Facts: ElevatedSid, HandoffSid,
    # TokenOwnerSid. -> list of fixed codes (empty = OK). Unknown / malformed is never OK.
    $c = New-Object System.Collections.Generic.List[string]
    $es = Get-SvaFact $Facts 'ElevatedSid'; $hs = Get-SvaFact $Facts 'HandoffSid'; $ow = Get-SvaFact $Facts 'TokenOwnerSid'
    if (-not (Test-SvaSid $es) -or -not (Test-SvaSid $hs)) { $c.Add('ACCOUNT_FACTS_INVALID'); return @($c.ToArray()) }
    $sameAsHandoff = [string]::Equals([string]$es, [string]$hs, [StringComparison]::OrdinalIgnoreCase)
    $ownerOk = (($ow -ceq 'S-1-5-32-544') -or ((Test-SvaSid $ow) -and [string]::Equals([string]$ow, [string]$es, [StringComparison]::OrdinalIgnoreCase) -and -not $sameAsHandoff))
    if (-not $ownerOk) { $c.Add('ACCOUNT_TOKEN_OWNER_UNSAFE') }
    return @($c.ToArray())
}

function Get-SvaClrOverrideNames($Names) {
    # J-002 / J-003 (SA-19 / SA-34): environment variable names that change how a .NET FRAMEWORK process (this one, and the csc
    # compiler Add-Type starts) loads code: the profiler variables, COMPlus_* runtime knobs and the AppDomainManager pair (PB3-04).
    # DOTNET_* / CORECLR_* only affect .NET Core hosts and are commonly set by the .NET SDK, so they are not refused (WR3-01).
    # Present -> refused (Get-SvaEnvironmentDecision, and again in PrepareNative), never removed: they may already have loaded code
    # when this process started. Best effort: it cannot prove that nothing was loaded.
    return @(@($Names) | Where-Object { ($_ -is [string]) -and ($_ -match '^(?i)(COR_ENABLE_PROFILING|COR_PROFILER|COR_PROFILER_PATH(_32|_64)?|COMPLUS_.*|APPDOMAIN_MANAGER_ASM|APPDOMAIN_MANAGER_TYPE)\z') })
}

function Get-SvaSha256OfBytes([byte[]]$Bytes) {
    if ($null -eq $Bytes) { return $null }
    $h = [Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
}

function Test-SvaPrepPathText($Path) {
    # B-R17: an admin folder to be created / used by the preparation is ONE level below a drive root, plain characters only.
    if (-not ($Path -is [string]) -or ($Path -cnotmatch '^[A-Za-z]:\\[A-Za-z0-9_.-]{1,64}\z')) { return 'PREP_PATH_INVALID' }
    $leaf = $Path.Substring(3)
    if (($leaf -ceq '.') -or ($leaf -ceq '..') -or $leaf.EndsWith('.') -or ($leaf -imatch '^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\.|$)')) { return 'PREP_PATH_INVALID' }
    return 'OK'
}

function Test-SvaPrepTargetFacts($Facts) {
    # B-R17: before an admin folder is CREATED: it does not exist, no reparse point on the path chain, fixed NTFS, and every
    # ancestor passes Test-SvaAncestorAclSafe (nobody but administrators can delete / rename / re-ACL the parent).
    $ex = Get-SvaFact $Facts 'Exists'
    if (-not ($ex -is [bool])) { return 'PREP_TARGET_UNKNOWN' }
    if ($ex) { return 'PREP_TARGET_EXISTS' }
    $rp = Get-SvaFact $Facts 'ChainReparse'
    if (-not ($rp -is [bool]) -or $rp) { return 'PREP_CHAIN_REPARSE_OR_UNKNOWN' }
    if (((Get-SvaFact $Facts 'DriveType') -cne 'Fixed') -or ((Get-SvaFact $Facts 'FileSystem') -cne 'NTFS')) { return 'PREP_NOT_FIXED_NTFS' }
    $safe = Test-SvaAncestorAclSafe (Get-SvaFact $Facts 'Ancestors')
    if (-not ($safe -is [bool]) -or (-not $safe)) { return 'PREP_PARENT_UNSAFE_OR_UNKNOWN' }
    return 'OK'
}

function Test-SvaLaunchArgs($ArgList, $ProcessPath, [string]$SystemDirectory) {
    # B-R18: the code-checkable part of the trusted start: this process is <SystemDirectory>\WindowsPowerShell\v1.0\
    # powershell.exe, started with -NoProfile, -NonInteractive and (J-002 / J-005-R1) -ExecutionPolicy RemoteSigned or Bypass BEFORE -File.
    # It does NOT prove that powershell.exe or the script are genuine (external conditions).
    $c = New-Object System.Collections.Generic.List[string]
    $exe = [IO.Path]::Combine([string]$SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
    if (-not ($ProcessPath -is [string]) -or -not [string]::Equals($ProcessPath, $exe, [StringComparison]::OrdinalIgnoreCase)) { $c.Add('LAUNCH_NOT_SYSTEM_POWERSHELL') }
    $a = @($ArgList); $fileAt = -1
    for ($i = 1; $i -lt $a.Count; $i++) { if (($a[$i] -is [string]) -and ($a[$i] -match '^[-/](?i:f(i(l(e)?)?)?)$')) { $fileAt = $i; break } }
    if ($fileAt -lt 0) { $c.Add('LAUNCH_NOT_FILE'); $fileAt = $a.Count }
    $pre = @(for ($i = 1; $i -lt $fileAt; $i++) { [string]$a[$i] })
    if (@($pre | Where-Object { $_ -match '^[-/](?i:nop(r(o(f(i(l(e)?)?)?)?)?)?)$' }).Count -eq 0) { $c.Add('LAUNCH_NOT_NOPROFILE') }
    if (@($pre | Where-Object { $_ -match '^[-/](?i:noni(n(t(e(r(a(c(t(i(v(e)?)?)?)?)?)?)?)?)?)?)$' }).Count -eq 0) { $c.Add('LAUNCH_NOT_NONINTERACTIVE') }
    if (@($pre | Where-Object { $_ -match '^[-/](?i:c(o(m(m(a(n(d)?)?)?)?)?)?|ec|e(n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?)$' }).Count -ne 0) { $c.Add('LAUNCH_COMMAND_MODE') }
    # J-002 (CT-02) / J-005-R1 (D-P1): exactly one -ExecutionPolicy before -File, value RemoteSigned OR Bypass (process scope only).
    # The former reason to refuse Bypass (the MOTW stop of the retired setup) is gone; inside this process the policy value protects
    # nothing (the module is read once and SHA-checked, the kit files are SHA-checked). WHICH value the launcher passes is governed
    # by the approval record (RemoteSigned until the limited EP approval for the SRUM chain is recorded). Unrestricted / AllSigned /
    # Default / Undefined / any other value is refused; group-policy execution policy is never bypassed (Get-SvaPolicyCodes).
    # The code name LAUNCH_NOT_REMOTESIGNED is kept for compatibility. PowerShell accepts -ex / -ep / -exec... abbreviations.
    $epAt = @(for ($i = 0; $i -lt $pre.Count; $i++) { if ($pre[$i] -match '^[-/](?i:ep|ex(e(c(u(t(i(o(n(p(o(l(i(c(y)?)?)?)?)?)?)?)?)?)?)?)?)?)$') { $i } })
    if (($epAt.Count -ne 1) -or (($epAt[0] + 1) -ge $pre.Count) -or ($pre[$epAt[0] + 1] -notmatch '^(?i:RemoteSigned|Bypass)$')) { $c.Add('LAUNCH_NOT_REMOTESIGNED') }
    return @($c.ToArray())
}

function Get-SvaPolicyCodes($Policies) {
    # Execution policy set by group policy is never bypassed: MachinePolicy / UserPolicy must be 'Undefined'. Unknown = stop.
    $c = New-Object System.Collections.Generic.List[string]
    if (-not ($Policies -is [System.Collections.IDictionary])) { $c.Add('POLICY_UNKNOWN'); return @($c.ToArray()) }
    if ((Get-SvaFact $Policies 'MachinePolicy') -cne 'Undefined') { $c.Add('MACHINE_POLICY_SET_OR_UNKNOWN') }
    if ((Get-SvaFact $Policies 'UserPolicy') -cne 'Undefined') { $c.Add('USER_POLICY_SET_OR_UNKNOWN') }
    return @($c.ToArray())
}

function Get-SvaStorageVolumeId($Entry) {
    # VSS-R12 (moved unchanged from the r6 procedure, Get-PcStorageVolumeId): Win32_ShadowStorage.Volume is a REFERENCE to
    # Win32_Volume, either a CimInstance carrying only the key DeviceID or a WMI path string. Anything else -> $null.
    $v = Get-SvaFact $Entry 'Volume'; $id = $null
    if ($v -is [Microsoft.Management.Infrastructure.CimInstance]) {
        if ([string]$v.CimSystemProperties.ClassName -ne 'Win32_Volume') { return $null }
        $p = $v.CimInstanceProperties['DeviceID']; if (($null -eq $p) -or -not ($p.Value -is [string])) { return $null }; $id = [string]$p.Value
    } elseif ($v -is [string]) {
        $m = [regex]::Match($v, '^(?:\\\\[^\\]+\\root\\cimv2:)?Win32_Volume\.DeviceID="((?:[^"\\]|\\\\)+)"\z'); if (-not $m.Success) { return $null }; $id = $m.Groups[1].Value.Replace('\\', '\')
    } else { return $null }
    if ($id -cnotmatch '^\\\\\?\\Volume\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}\\\z') { return $null }
    return $id
}

function Get-SvaStorageCodes($Entries, [string]$VolumeName, $ShadowsOnVolume) {
    # Shadow storage of the SOURCE volume (B-R22: the volume of Get-SvaSourcePlan, identified by its \\?\Volume{GUID}\ name).
    # No storage + no shadow on that volume: allowed (the OS creates the default storage). Shadows but no storage, more than one,
    # unreadable values, unidentified entries or less than 1 GB headroom: stop. Storage is never resized.
    $c = New-Object System.Collections.Generic.List[string]; $n = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Entries) { $c.Add('STORAGE_LIST_FAILED'); return [pscustomobject]@{ Codes = @($c.ToArray()); Notes = @($n.ToArray()) } }
    $bad = 0; $mine = New-Object System.Collections.Generic.List[object]
    foreach ($s in @($Entries)) { $id = Get-SvaStorageVolumeId $s; if ($null -eq $id) { $bad++ } elseif ([string]::Equals($id, $VolumeName, [StringComparison]::OrdinalIgnoreCase)) { $mine.Add($s) } }
    $n.Add('storage_entries=' + @($Entries).Count)
    if ($bad -gt 0) { $c.Add('STORAGE_VOLUME_UNIDENTIFIED') }
    elseif ($mine.Count -eq 0) { if ($ShadowsOnVolume -eq 0) { $n.Add('storage_on_source=none (no shadows on the source volume)') } else { $c.Add('STORAGE_MISSING_WITH_SHADOWS') } }
    elseif ($mine.Count -gt 1) { $c.Add('STORAGE_AMBIGUOUS') }
    else {
        $mx = Get-SvaFact $mine[0] 'MaxSpace'; $us = Get-SvaFact $mine[0] 'UsedSpace'
        if (($null -eq $mx) -or ($null -eq $us)) { $c.Add('STORAGE_VALUES_UNREADABLE') } else {
            $max = [uint64]$mx; $used = [uint64]$us
            $n.Add('storage_on_source maxGB=' + $(if ($max -eq [uint64]::MaxValue) { 'unbounded' } else { [math]::Round($max / 1GB, 1) }) + ' usedGB=' + [math]::Round($used / 1GB, 1))
            if (($max -ne [uint64]::MaxValue) -and (($max -lt $used) -or (($max - $used) -lt [uint64]1GB))) { $c.Add('STORAGE_HEADROOM_LOW') }
        }
    }
    return [pscustomobject]@{ Codes = @($c.ToArray()); Notes = @($n.ToArray()) }
}

function Get-SvaWriterVerdict($Lines, $ExitCode) {
    # C2-01 (moved unchanged from the r6 procedure, Get-PcWriterVerdict). Per writer the 5-line block name / Writer Id /
    # Instance Id / state [n] / last error. State: language-independent number ([1] = stable). Last error: "no error" ONLY for an
    # exact line in $noErrorLines; another value after a label in $errorLabels = error; anything else = UNKNOWN (stop).
    # JAPANESE: add the captured real lines HERE (one exact "no error" line to $noErrorLines and the label pattern to
    # $errorLabels) after the owner has captured real output; never guessed. (Done in S3-R02 for the Japanese "no error" line.)
    # S3-R02 (2026-12-04): Japanese lines added from the owner's REAL output (Windows 10 10.0.19045.6466, vssadmin list writers:
    # 10 writers, each "状態: [1] 安定" / "最後のエラー: エラーなし"). Nothing else was added or guessed.
    # QF2 (PM-RC1-QF2-FINAL-FIXATION-001, 2026-12-17): a writer passes in state [1] (VSS_WS_STABLE) OR in state [5]
    # (VSS_WS_WAITING_FOR_BACKUP_COMPLETE) when its own last-error line is an exact "no error" line of $noErrorLines.
    # Technical basis: this tool creates its ONE shadow copy with Win32_ShadowCopy.Create Context 'ClientAccessible'
    # (VSS_CTX_CLIENT_ACCESSIBLE), which Microsoft documents as created WITHOUT writer involvement (VSS_SNAPSHOT_CONTEXT;
    # Shadow Copy Context Configurations), so the writers take no part in it. The state-1-only rule was a precaution added in the
    # MVP, not a Microsoft requirement. This does NOT claim that state 5 is harmless for other backups or shadow copies: it only
    # stops treating a writer that waits for another requester's BackupComplete as a reason to refuse. Everything else still
    # refuses: state 0 / 2 / 3 / 4 / 6 and above or any other number (WRITERS_NOT_STABLE); state 5 with an error or an unknown
    # last-error line (WRITERS_NOT_STABLE + WRITERS_LAST_ERROR / _UNKNOWN); broken structure, no output, command failure.
    # The number is compared as text ('1' / '5'), so '[01]' or an over-long number is refused instead of being converted.
    $noErrorLines = @('^\s*Last error:\s*No error\s*$', '^\s*最後のエラー:\s*エラーなし\s*$')
    $errorLabels = @('^\s*Last error:\s*\S', '^\s*最後のエラー:\s*\S')
    $codes = New-Object System.Collections.Generic.List[string]; $n = 0
    if (-not ($ExitCode -is [int]) -or ($ExitCode -ne 0)) { $codes.Add('WRITERS_CMD_FAILED'); return [pscustomobject]@{ Codes = @($codes.ToArray()); Count = 0 } }
    $ls = @(foreach ($l in @($Lines)) { if (($l -is [string]) -and ($l.Trim().Length -gt 0)) { $l } })
    if ($ls.Count -eq 0) { $codes.Add('WRITERS_NO_OUTPUT'); return [pscustomobject]@{ Codes = @($codes.ToArray()); Count = 0 } }
    $g = '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'
    $guidLines = @($ls | Where-Object { $_ -match $g }).Count
    $stateIdx = @(for ($i = 0; $i -lt $ls.Count; $i++) { if ($ls[$i] -match '\[\d+\]') { $i } })
    $struct = ($stateIdx.Count -gt 0) -and ($guidLines -eq (2 * $stateIdx.Count))
    $notStable = $false; $err = $false; $unk = $false
    foreach ($i in $stateIdx) {
        if (($i -lt 3) -or (($i + 1) -ge $ls.Count)) { $struct = $false; continue }
        if (($ls[$i - 1] -notmatch $g) -or ($ls[$i - 2] -notmatch $g) -or ($ls[$i - 3] -notmatch "'[^']+'") -or ($ls[$i + 1] -match $g) -or ($ls[$i + 1] -match '\[\d+\]')) { $struct = $false; continue }
        if (@([regex]::Matches($ls[$i], '\[\d+\]')).Count -ne 1) { $struct = $false; continue }
        $sn = [string]([regex]::Match($ls[$i], '\[(\d+)\]').Groups[1].Value)
        $le = $ls[$i + 1]
        $noErr = (@($noErrorLines | Where-Object { $le -cmatch $_ }).Count -gt 0)
        if ($noErr) { }
        elseif (@($errorLabels | Where-Object { $le -cmatch $_ }).Count -gt 0) { $err = $true }
        else { $unk = $true }
        if (($sn -ceq '1') -or (($sn -ceq '5') -and $noErr)) { } else { $notStable = $true }   # QF2: 1, or 5 with an exact "no error" line
        $n++
    }
    if (-not $struct) { $codes.Add('WRITERS_STATE_UNKNOWN') }
    if ($notStable) { $codes.Add('WRITERS_NOT_STABLE') }
    if ($err) { $codes.Add('WRITERS_LAST_ERROR') }
    if ($unk) { $codes.Add('WRITERS_LAST_ERROR_UNKNOWN') }
    return [pscustomobject]@{ Codes = @($codes.ToArray()); Count = $n }
}

function New-SvaNotRunResult([string]$StopCode, $Calls) {
    # C3-01: the full result set for a run refused before any VSS call. Nothing was checked: never 'NONE_OBSERVED' / 'true'. Cleanup
    # 'not_created' refers to the SHADOW only. J-003 (CT3-01): a refusal after NewCompileFolder leaves the compile folder
    # NIKKE_SRUM_TMP_<run id> below the output root (tool temp files only, never evidence); it is not named in the output lines.
    return [pscustomobject]@{ Status = 'NOT_RUN'; ExitCode = (Get-SvaExitCode 'NOT_RUN' 'not_created'); AcqFolder = $null; Manifest = $null; Calls = @($Calls); StopCode = $StopCode
        RecordStatus = 'none'; SideEffect = 'NOT_CHECKED'; Cleanup = 'not_created'; PreexistingUnchanged = 'not_checked'; RecordWritten = $false }
}

function Test-SvaCloudLikePath([string]$Path) {
    # Name-based refusal of common sync roots (no detection API is used; unknown sync clients are not detected: residual risk).
    return ($Path -match '(?i)\\(OneDrive|OneDrive - [^\\]+|Dropbox|Google Drive|GoogleDrive|iCloudDrive|iCloud Drive|Box|pCloudDrive)(\\|\z)')
}

function Test-SvaSrumFileName($Name) {
    # Same allowlist as SRUM A Import (B2 Test-SrumImportFileName) and the Parser: SRUDB.dat, SRU.chk, SRU*.log, SRU*.jrs, SRUDB.jfm.
    return (($Name -is [string]) -and ($Name.IndexOfAny([char[]]'\/:') -lt 0) -and ($Name -imatch '^(SRUDB\.dat|SRU\.chk|SRU[A-Za-z0-9]*\.log|SRU[A-Za-z0-9]*\.jrs|SRUDB\.jfm)\z'))
}

function Select-SvaTargets($Entries) {
    # Entries {Name; Kind 'File'|'Directory'|'Other'} of the snapshot's SRUM folder. Keeps allowlisted files only.
    $keep = New-Object System.Collections.Generic.List[string]; $skip = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($Entries)) {
        $n = Get-SvaFact $e 'Name'; $k = Get-SvaFact $e 'Kind'
        if ($k -cne 'File') { $skip.Add('SKIP_NOT_FILE'); continue }
        if (-not (Test-SvaSrumFileName $n)) { $skip.Add('SKIP_NAME'); continue }
        $dup = $false; foreach ($x in $keep) { if ([string]::Equals($x, $n, [StringComparison]::OrdinalIgnoreCase)) { $dup = $true } }
        if ($dup) { $skip.Add('SKIP_DUPLICATE'); continue }
        $keep.Add($n)
    }
    $sorted = @($keep.ToArray() | Sort-Object { $_ } -CaseSensitive)
    $hasDb = @($sorted | Where-Object { $_ -ieq 'SRUDB.dat' }).Count -eq 1
    return [pscustomobject]@{ Selected = $sorted; Skipped = @($skip.ToArray()); HasSrudb = $hasDb }
}

function ConvertFrom-SvaEseHeader($Bytes) {
    # ESE database header page: signature 0x89ABCDEF at offset 4, db state at offset 52 (1 just created, 2 dirty shutdown,
    # 3 clean shutdown, 4 being converted, 5 force detach), page size at 236 (same offsets as SRUM A ConvertFrom-SraEseHeader).
    if (-not ($Bytes -is [byte[]]) -or ($Bytes.Length -lt 240)) { return [pscustomobject]@{ EseState = 'unreadable_header'; DbStateValue = $null; PageSize = $null } }
    if ([BitConverter]::ToUInt32($Bytes, 4) -ne [uint32]2309737967) { return [pscustomobject]@{ EseState = 'unreadable_header'; DbStateValue = $null; PageSize = $null } }
    $st = [BitConverter]::ToUInt32($Bytes, 52)
    $es = 'unknown'; if ($st -eq 3) { $es = 'clean' } elseif ($st -eq 2) { $es = 'dirty' }
    $ps = [int][BitConverter]::ToUInt32($Bytes, 236); if (@(2048, 4096, 8192, 16384, 32768) -notcontains $ps) { $ps = $null }
    return [pscustomobject]@{ EseState = $es; DbStateValue = [int]$st; PageSize = $ps }
}

function Get-SvaFileVerdict($Copy) {
    # Copy facts per target: Name, Attempted, SourceSha256 (hashed while reading the shadow), DestSha256 (re-read after
    # writing), Size, Error (fixed code or $null). -> 'verified' | 'hash_mismatch' | 'hash_unknown' | 'copy_failed' | 'not_attempted'.
    if ((Get-SvaFact $Copy 'Attempted') -ne $true) { return 'not_attempted' }
    if ($null -ne (Get-SvaFact $Copy 'Error')) { return 'copy_failed' }
    $s = Get-SvaFact $Copy 'SourceSha256'; $d = Get-SvaFact $Copy 'DestSha256'
    if (-not (Test-SvaSha256Hex $s) -or -not (Test-SvaSha256Hex $d)) { return 'hash_unknown' }
    if ($s -cne $d) { return 'hash_mismatch' }
    return 'verified'
}

function Get-SvaAcquisitionStatus($Facts) {
    # Facts: Started (bool: the run reached the snapshot step), SnapshotCreated (bool), Interrupted (bool),
    #        Targets (list of names selected), Copies (list of copy facts), StopCode (string or $null).
    # -> NOT_RUN (refused before any VSS call; see New-SvaNotRunResult for the compile folder) | FAILED | PARTIAL | COMPLETE | UNKNOWN.
    # COMPLETE only if SRUDB.dat and every selected target are 'verified' from ONE snapshot and nothing was interrupted.
    $started = Get-SvaFact $Facts 'Started'; $snap = Get-SvaFact $Facts 'SnapshotCreated'; $int = Get-SvaFact $Facts 'Interrupted'
    if (-not ($started -is [bool]) -or -not ($snap -is [bool]) -or -not ($int -is [bool])) { return [pscustomobject]@{ Status = 'UNKNOWN'; Verified = 0; Selected = 0; Reasons = @('STATUS_FACTS_INVALID') } }
    if (-not $started) { return [pscustomobject]@{ Status = 'NOT_RUN'; Verified = 0; Selected = 0; Reasons = @([string](Get-SvaFact $Facts 'StopCode')) } }
    if (-not $snap) { return [pscustomobject]@{ Status = 'FAILED'; Verified = 0; Selected = 0; Reasons = @('SNAPSHOT_NOT_CREATED') } }
    $targets = @(Get-SvaFact $Facts 'Targets'); $copies = @(Get-SvaFact $Facts 'Copies')
    $reasons = New-Object System.Collections.Generic.List[string]
    $verified = 0; $dbVerified = $false
    foreach ($t in $targets) {
        $c = @($copies | Where-Object { (Get-SvaFact $_ 'Name') -ceq $t })
        $v = 'not_attempted'; if ($c.Count -eq 1) { $v = Get-SvaFileVerdict $c[0] } elseif ($c.Count -gt 1) { $v = 'hash_unknown'; $reasons.Add('COPY_DUPLICATE_FACTS') }
        if ($v -ceq 'verified') { $verified++; if ($t -ieq 'SRUDB.dat') { $dbVerified = $true } }
        else { $code = 'FILE_' + $v.ToUpperInvariant(); if (-not $reasons.Contains($code)) { $reasons.Add($code) } }
    }
    if ($targets.Count -eq 0) { $reasons.Add('NO_TARGETS') }
    if (@($targets | Where-Object { $_ -ieq 'SRUDB.dat' }).Count -ne 1) { $reasons.Add('SRUDB_NOT_SELECTED') }
    if ($int) { $reasons.Add('INTERRUPTED') }
    $stop = Get-SvaFact $Facts 'StopCode'; if (($stop -is [string]) -and ($stop.Length -gt 0)) { $reasons.Add($stop) }
    $status = 'FAILED'
    if (($reasons.Count -eq 0) -and ($verified -eq $targets.Count) -and $dbVerified) { $status = 'COMPLETE' }
    elseif ($verified -gt 0) { $status = 'PARTIAL' }
    return [pscustomobject]@{ Status = $status; Verified = $verified; Selected = $targets.Count; Reasons = @($reasons.ToArray()) }
}

function Test-SvaShadowIdentity($Facts) {
    # VSS-R02: identity of THIS run's shadow, required BEFORE any copy and before any delete. Facts: CreatedId, Requeried
    # (Id, VolumeName, DeviceObject), PreexistingIds, ExpectedVolumeName. -> 'OK' or a fixed reason; missing info is never OK.
    $id = Get-SvaFact $Facts 'CreatedId'
    if (-not (Test-SvaGuidText $id)) { return 'ID_FORMAT' }
    # C3a-01 (candidate): the list is read directly. Get-SvaFact returns an EMPTY list as $null (a function return unrolls @()), so a PC
    # with NO shadow copy before the run was taken as "list unknown": no copy, and this run's own shadow was kept. Only a missing or
    # $null list is unknown; an empty list is a known state (nothing existed before). Every other identity condition is unchanged.
    $pre = $null
    if ($Facts -is [System.Collections.IDictionary]) { if ($Facts.Contains('PreexistingIds')) { $pre = $Facts['PreexistingIds'] } }
    elseif ($null -ne $Facts) { $prp = $Facts.PSObject.Properties['PreexistingIds']; if ($null -ne $prp) { $pre = $prp.Value } }
    if ($null -eq $pre) { return 'PREEXISTING_UNKNOWN' }
    foreach ($p in @($pre)) { if ([string]::Equals([string]$p, $id, [StringComparison]::OrdinalIgnoreCase)) { return 'ID_WAS_PREEXISTING' } }
    $q = Get-SvaFact $Facts 'Requeried'
    if ($null -eq $q) { return 'REQUERY_FAILED' }
    if (-not [string]::Equals([string](Get-SvaFact $q 'Id'), $id, [StringComparison]::OrdinalIgnoreCase)) { return 'REQUERY_ID_MISMATCH' }
    if (-not (Test-SvaShadowDevice (Get-SvaFact $q 'DeviceObject'))) { return 'DEVICE_FORMAT' }
    $ev = Get-SvaFact $Facts 'ExpectedVolumeName'; $qv = Get-SvaFact $q 'VolumeName'
    if (-not ($ev -is [string]) -or ($ev.Length -eq 0) -or -not ($qv -is [string]) -or -not [string]::Equals($ev, $qv, [StringComparison]::OrdinalIgnoreCase)) { return 'VOLUME_MISMATCH_OR_UNKNOWN' }
    # VSS-R07: the shadow must have been created during THIS run: InstallDateUtc is a DateTime between RunStartUtc - 2 min and
    # NowUtc + 2 min (clock tolerance). Missing / unparsable / out of range: not this run's shadow (no copy, no delete).
    $t0 = Get-SvaFact $Facts 'RunStartUtc'; $tn = Get-SvaFact $Facts 'NowUtc'; $ti = Get-SvaFact $q 'InstallDateUtc'
    if (-not ($t0 -is [DateTime]) -or -not ($tn -is [DateTime]) -or -not ($ti -is [DateTime])) { return 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN' }
    $tiU = $ti.ToUniversalTime()
    if (($tiU -lt $t0.ToUniversalTime().AddMinutes(-2)) -or ($tiU -gt $tn.ToUniversalTime().AddMinutes(2))) { return 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN' }
    return 'OK'
}

function Get-SvaCleanupDecision($Facts) {
    # Facts: CreatedId (in-memory ID returned by Create, or $null), Requeried (object re-read by that ID: Id, VolumeName,
    # InstallDateUtc, DeviceObject; or $null), PreexistingIds (IDs listed before Create), ExpectedVolumeName (from the volume
    # GUID path of the source volume, or $null), RunStartUtc, NowUtc, CreateAttempted (bool: Create was called).
    # -> DELETE_OWN (only then the orchestrator may call Remove with CreatedId) | NOT_CREATED (Create never called) |
    #    KEEP_UNKNOWN_CREATION (Create was called but returned no usable ID: something may exist; never guessed / deleted) |
    #    KEEP_UNCERTAIN (+ reason). The same identity test (incl. the VSS-R07 time window) gates copy and delete.
    $id = Get-SvaFact $Facts 'CreatedId'
    if ($null -eq $id) {
        if ((Get-SvaFact $Facts 'CreateAttempted') -eq $false) { return [pscustomobject]@{ Decision = 'NOT_CREATED'; Reason = 'OK' } }
        return [pscustomobject]@{ Decision = 'KEEP_UNKNOWN_CREATION'; Reason = 'CREATE_RESULT_UNKNOWN' }
    }
    $ident = Test-SvaShadowIdentity $Facts
    if ($ident -cne 'OK') { return [pscustomobject]@{ Decision = 'KEEP_UNCERTAIN'; Reason = $ident } }
    return [pscustomobject]@{ Decision = 'DELETE_OWN'; Reason = 'OK' }
}

function Get-SvaUnidentifiedNewCount($Before, $After, $OwnId) {
    # VSS-R08: number of shadow IDs listed after the run that were not listed before and are not this run's identified ID.
    # $null when a list is missing. Reported only; NEVER used to choose anything to delete.
    if (($null -eq $Before) -or ($null -eq $After)) { return $null }
    $n = 0
    foreach ($a in @($After)) {
        $known = $false
        foreach ($b in @($Before)) { if ([string]::Equals([string]$a, [string]$b, [StringComparison]::OrdinalIgnoreCase)) { $known = $true } }
        if (($null -ne $OwnId) -and [string]::Equals([string]$a, [string]$OwnId, [StringComparison]::OrdinalIgnoreCase)) { $known = $true }
        if (-not $known) { $n++ }
    }
    return $n
}

function Get-SvaPreexistingCheck($Before, $After, [string]$OwnId) {
    # 'true' if every ID listed before is still listed after; 'false' if one vanished; 'unknown' if a list is missing.
    if (($null -eq $Before) -or ($null -eq $After)) { return 'unknown' }
    foreach ($b in @($Before)) {
        $found = $false; foreach ($a in @($After)) { if ([string]::Equals([string]$a, [string]$b, [StringComparison]::OrdinalIgnoreCase)) { $found = $true } }
        if (-not $found) { return 'false' }
    }
    return 'true'
}

function Get-SvaShadowCleanupCode($Decision, $RemoveCalled, $RemoveOk, $StillListed) {
    # -> deleted | failed | kept_uncertain | creation_unknown | not_created  (deleted only when Remove returned and the ID is no
    # longer listed; not_created only when Create was never called -- it is not shown after a failed / unclear Create).
    if ($Decision -ceq 'NOT_CREATED') { return 'not_created' }
    if ($Decision -ceq 'KEEP_UNKNOWN_CREATION') { return 'creation_unknown' }
    if ($Decision -cne 'DELETE_OWN') { return 'kept_uncertain' }
    if (($RemoveCalled -eq $true) -and ($RemoveOk -eq $true) -and ($StillListed -eq $false)) { return 'deleted' }
    return 'failed'
}

function Get-SvaExitCode([string]$Status, [string]$Cleanup, [string]$Record = 'complete', [string]$Preexisting = 'true', [string]$SideEffect = '') {
    # Acquisition status, record status and OS side effects are reported separately; the exit code is 0 ONLY when all are clean.
    #   2 NOT_RUN; 1 FAILED / UNKNOWN; 4 PARTIAL;
    #   COMPLETE: 6 the record (hash list + manifest) is incomplete (VSS-R01); 7 a pre-existing shadow vanished or the
    #   post-run list was unreadable (VSS-R03); 3 this run's shadow may remain; 7 any other OS side effect observed or unknown
    #   (VSS-R11: e.g. UNIDENTIFIED_NEW_SHADOW_LISTED, NEW_SHADOW_STATE_UNKNOWN); 0 only when SideEffect is exactly NONE_OBSERVED.
    #   A missing / empty / unknown SideEffect is never treated as clean (safe default).
    switch ($Status) {
        'NOT_RUN' { return 2 }
        'PARTIAL' { return 4 }
        'COMPLETE' {
            if ($Record -cne 'complete') { return 6 }
            if ($Preexisting -cne 'true') { return 7 }
            if ($Cleanup -cne 'deleted') { return 3 }
            if ($SideEffect -cne 'NONE_OBSERVED') { return 7 }
            return 0
        }
        default { return 1 }
    }
}

function Get-SvaRecordStatus([bool]$HashListWritten, [bool]$ManifestWritten) {
    # VSS-R01: 'complete' only when BOTH records were written with CreateNew and verified by re-reading.
    if ($HashListWritten -and $ManifestWritten) { return 'complete' }
    if ($ManifestWritten) { return 'manifest_only' }
    if ($HashListWritten) { return 'hash_list_only' }
    return 'none'
}

function Get-SvaSideEffectCode([string]$Cleanup, [string]$Preexisting, $UnidentifiedNew = 0) {
    # OS side effects, reported apart from the evidence result (VSS-R03 / R08), for EVERY acquisition status. Causes are NOT decided.
    # Order: vanished pre-existing > pre-existing unknown > unidentified new shadow listed > Create result unknown > own may remain.
    if ($Preexisting -ceq 'false') { return 'PREEXISTING_SHADOW_VANISHED' }
    if ($Preexisting -cne 'true') { return 'PREEXISTING_STATE_UNKNOWN' }
    if (($UnidentifiedNew -is [int]) -and ($UnidentifiedNew -gt 0)) { return 'UNIDENTIFIED_NEW_SHADOW_LISTED' }
    if ($Cleanup -ceq 'creation_unknown') { return 'CREATE_RESULT_UNKNOWN' }
    # B-R24: only a non-negative [int] is a count; $null, another type or a negative value is unknown, never NONE_OBSERVED.
    if (-not (($UnidentifiedNew -is [int]) -and ($UnidentifiedNew -ge 0))) { return 'NEW_SHADOW_STATE_UNKNOWN' }
    if (@('kept_uncertain', 'failed') -ccontains $Cleanup) { return 'OWN_SHADOW_MAY_REMAIN' }
    return 'NONE_OBSERVED'
}

function ConvertTo-SvaHashListText($Files) {
    # "<sha256>  srum_files/<name>" lines, ordinal order, LF. Verified files only (others are listed in the manifest).
    # J-005 loop 1 (PR-A 10): ordinal sort ([StringComparer]::Ordinal), independent of the elevated account's culture.
    $v = [object[]]@($Files | Where-Object { (Get-SvaFact $_ 'Verdict') -ceq 'verified' })
    $keys = [string[]]@(foreach ($x in $v) { [string](Get-SvaFact $x 'Name') })
    # J-005 loop 2 (TA J5-H01): sort an index array with the keys (PS 5.1 does not reorder an [object[]] items array passed here).
    $idx = [int[]]@(for ($i = 0; $i -lt $v.Count; $i++) { $i })
    if ($v.Count -gt 1) { [Array]::Sort($keys, $idx, [StringComparer]::Ordinal) }
    $lines = @(foreach ($i in $idx) { $x = $v[$i]; (Get-SvaFact $x 'DestSha256') + '  srum_files/' + (Get-SvaFact $x 'Name') })
    if ($lines.Count -eq 0) { return '' }
    return (($lines -join "`n") + "`n")
}

function New-SvaManifestObject($Facts) {
    # acquisition_manifest.json: allowlist by construction (fixed keys, codes, allowlisted names, hashes, sizes, UTC times,
    # shadow ID / device as WMI reports them). No user name, host name, SID or user path is copied in.
    $files = @(foreach ($f in @(Get-SvaFact $Facts 'Files')) {
            [ordered]@{ name = [string](Get-SvaFact $f 'Name'); verdict = [string](Get-SvaFact $f 'Verdict'); size = (Get-SvaFact $f 'Size')
                sha256 = $(if (Test-SvaSha256Hex (Get-SvaFact $f 'DestSha256')) { Get-SvaFact $f 'DestSha256' } else { $null })
                snapshot_last_write_utc = (Get-SvaFact $f 'SnapshotLastWriteUtc'); error = (Get-SvaFact $f 'Error') }
        })
    return [ordered]@{
        schema = 'nikke_srum_vss_acquisition_v1'; tool = 'NIKKE-SrumVssAcquire MVP (development, unverified on real VSS)'
        mode = 'Preserve'; acquisition_status = (Get-SvaFact $Facts 'Status'); status_reasons = @(Get-SvaFact $Facts 'Reasons')
        run_start_utc = (Get-SvaFact $Facts 'RunStartUtc'); run_end_utc = (Get-SvaFact $Facts 'RunEndUtc')
        os_build = (Get-SvaFact $Facts 'OsBuild'); source_volume = (Get-SvaFact $Facts 'Volume'); srum_relative = (Get-SvaFact $Facts 'SrumRelative')
        snapshot = [ordered]@{ created = (Get-SvaFact $Facts 'SnapshotCreated'); shadow_id = (Get-SvaFact $Facts 'ShadowId'); device_object = (Get-SvaFact $Facts 'DeviceObject')
            install_date_utc = (Get-SvaFact $Facts 'InstallDateUtc'); context = 'ClientAccessible'; single_snapshot_for_all_files = $true }
        snapshot_source = $(if ((Get-SvaFact $Facts 'SnapshotCreated') -eq $true) { 'single_snapshot' } else { 'none' })
        shadow_cleanup = (Get-SvaFact $Facts 'Cleanup'); cleanup_reason = (Get-SvaFact $Facts 'CleanupReason')
        preexisting_shadow_count = (Get-SvaFact $Facts 'PreexistingCount'); preexisting_shadows_unchanged = (Get-SvaFact $Facts 'PreexistingUnchanged')
        os_side_effect = (Get-SvaSideEffectCode ([string](Get-SvaFact $Facts 'Cleanup')) ([string](Get-SvaFact $Facts 'PreexistingUnchanged')) (Get-SvaFact $Facts 'UnidentifiedNewCount'))
        unidentified_new_shadow_count = (Get-SvaFact $Facts 'UnidentifiedNewCount')
        os_side_effect_note = 'reported apart from the evidence result; a vanished pre-existing shadow may be the OS deleting old shadows for storage space; the cause is not decided and nothing was restored'
        hash_list_written = (Get-SvaFact $Facts 'HashListWritten'); hash_list_sha256 = (Get-SvaFact $Facts 'HashListSha256')
        record_note = 'acquisition_sha256.txt is written first; this manifest is written last; the record is complete only when this file exists AND hash_list_written is true AND the hash list file has hash_list_sha256'
        ese_state = (Get-SvaFact $Facts 'EseState'); ese_db_state_value = (Get-SvaFact $Facts 'EseDbStateValue'); ese_page_size = (Get-SvaFact $Facts 'EsePageSize')
        ese_note = 'ese_state of the copied SRUDB.dat header only; a shadow copy is crash-consistent and is usually dirty; no recovery was attempted'
        files = $files; skipped_codes = @(Get-SvaFact $Facts 'Skipped')
        handoff = [ordered]@{ import_folder = 'srum_files'; hash_list = 'acquisition_sha256.txt'; consumer = 'SRUM A Import (non-elevated), after Test-SvaHandoffFolder'
            note = 'not acquired / partial is never no traffic or not infected' }
    }
}

function Test-SvaHandoffFacts($Facts) {
    # Non-elevated hand-off decision. Facts: IsElevated, ManifestStatus, HashListLines (array of "<sha>  srum_files/<name>"),
    # FolderFiles (names in srum_files), Rehashed (IDictionary name -> sha), UnexpectedEntries (int), ReparseFound (bool).
    if ((Get-SvaFact $Facts 'IsElevated') -ne $false) { return 'HANDOFF_ELEVATED_REFUSED' }
    $rf = Get-SvaFact $Facts 'ReparseFound'
    if (-not ($rf -is [bool]) -or $rf) { return 'HANDOFF_REPARSE' }
    # B-R16: offline / recall-on-open / recall-on-data-access (cloud placeholder) anywhere in the hand-off set: not safe offline.
    $of = Get-SvaFact $Facts 'OfflineFound'
    if (-not ($of -is [bool]) -or $of) { return 'HANDOFF_OFFLINE_OR_PLACEHOLDER' }
    $ue = Get-SvaFact $Facts 'UnexpectedEntries'
    if (-not ($ue -is [int]) -or ($ue -ne 0)) { return 'HANDOFF_UNEXPECTED_ENTRY' }
    # B-R16: the manifest must be THIS schema; values are type-checked (no string 'True', no array status).
    if ((Get-SvaFact $Facts 'ManifestSchema') -cne 'nikke_srum_vss_acquisition_v1') { return 'HANDOFF_MANIFEST_SCHEMA' }
    # VSS-R01: the record must be complete (manifest says the hash list was written, and the file on disk has that hash).
    $ms = Get-SvaFact $Facts 'ManifestHashListSha256'; $as = Get-SvaFact $Facts 'ActualHashListSha256'; $mw = Get-SvaFact $Facts 'ManifestHashListWritten'
    if (-not ($mw -is [bool]) -or (-not $mw) -or -not (Test-SvaSha256Hex $ms) -or -not ($as -is [string]) -or ($ms -cne $as)) { return 'HANDOFF_RECORD_INCOMPLETE' }
    $st = Get-SvaFact $Facts 'ManifestStatus'
    if (-not ($st -is [string]) -or (@('COMPLETE', 'PARTIAL') -cnotcontains $st)) { return 'HANDOFF_STATUS_NOT_USABLE' }
    $map = @{}
    foreach ($l in @(Get-SvaFact $Facts 'HashListLines')) {
        if (-not ($l -is [string])) { return 'HANDOFF_HASHLIST_FORMAT' }
        $m = [regex]::Match($l, '^([0-9a-f]{64})  srum_files/([^/\\:]+)\z')
        if (-not $m.Success) { return 'HANDOFF_HASHLIST_FORMAT' }
        $hn = $m.Groups[2].Value
        if (-not (Test-SvaSrumFileName $hn)) { return 'HANDOFF_HASHLIST_NAME' }
        if ($map.ContainsKey($hn.ToLowerInvariant())) { return 'HANDOFF_HASHLIST_DUPLICATE' }
        $map[$hn.ToLowerInvariant()] = $m.Groups[1].Value
    }
    if ($map.Count -eq 0) { return 'HANDOFF_HASHLIST_EMPTY' }
    $files = @(Get-SvaFact $Facts 'FolderFiles'); $re = Get-SvaFact $Facts 'Rehashed'
    if ($files.Count -ne $map.Count) { return 'HANDOFF_FILE_SET_MISMATCH' }
    foreach ($n in $files) {
        $k = ([string]$n).ToLowerInvariant()
        if (-not $map.ContainsKey($k)) { return 'HANDOFF_FILE_SET_MISMATCH' }
        if (($null -eq $re) -or -not $re.Contains($n) -or ($re[$n] -cne $map[$k])) { return 'HANDOFF_HASH_MISMATCH' }
    }
    if (-not $map.ContainsKey('srudb.dat')) { return 'HANDOFF_NO_SRUDB' }
    # B-R19: the manifest's files[] must agree with the hash list and with the status. ManifestFiles: {Name; Verdict; Sha256},
    # raw JSON types already checked by the caller (anything malformed arrives as $null).
    $mf = Get-SvaFact $Facts 'ManifestFiles'
    if ($null -eq $mf) { return 'HANDOFF_MANIFEST_FILES' }
    $verdicts = @('verified', 'hash_mismatch', 'hash_unknown', 'copy_failed', 'not_attempted')
    $seen = @{}; $ver = @{}; $nonVerified = 0
    foreach ($e in @($mf)) {
        $nm = Get-SvaFact $e 'Name'; $vd = Get-SvaFact $e 'Verdict'; $sh = Get-SvaFact $e 'Sha256'
        if (-not (Test-SvaSrumFileName $nm) -or -not ($vd -is [string]) -or ($verdicts -cnotcontains $vd)) { return 'HANDOFF_MANIFEST_FILES' }
        if (($null -ne $sh) -and -not (Test-SvaSha256Hex $sh)) { return 'HANDOFF_MANIFEST_FILES' }
        $lk = $nm.ToLowerInvariant()
        if ($seen.ContainsKey($lk)) { return 'HANDOFF_MANIFEST_DUPLICATE' }
        $seen[$lk] = $true
        if ($vd -ceq 'verified') { if (-not (Test-SvaSha256Hex $sh)) { return 'HANDOFF_MANIFEST_FILES' }; $ver[$lk] = $sh } else { $nonVerified++ }
    }
    if ($ver.Count -ne $map.Count) { return 'HANDOFF_MANIFEST_HASHLIST_MISMATCH' }
    foreach ($k in @($map.Keys)) { if (-not $ver.ContainsKey($k) -or ($ver[$k] -cne $map[$k])) { return 'HANDOFF_MANIFEST_HASHLIST_MISMATCH' } }
    if (($st -ceq 'COMPLETE') -and ($nonVerified -ne 0)) { return 'HANDOFF_MANIFEST_STATUS_INCONSISTENT' }
    if (($st -ceq 'PARTIAL') -and (($nonVerified -eq 0) -or ($ver.Count -eq 0))) { return 'HANDOFF_MANIFEST_STATUS_INCONSISTENT' }
    # B-R20: OS side effect / own-shadow cleanup / pre-existing shadows, apart from the file integrity above. The manifest's side
    # effect must be the one these facts give (Get-SvaSideEffectCode); anything not clean is HOLD_OWNER_REVIEW: the files are
    # internally consistent and kept, but a normal hand-off is not offered (never auto-approved).
    $cl = Get-SvaFact $Facts 'ManifestCleanup'; $pu = Get-SvaFact $Facts 'ManifestPreexisting'; $se = Get-SvaFact $Facts 'ManifestSideEffect'; $un = Get-SvaFact $Facts 'ManifestUnidentifiedNew'
    # B-R24: the count is $null (list unreadable) or a non-negative [int]; a negative / other value is a malformed manifest.
    if (-not ($cl -is [string]) -or -not ($pu -is [string]) -or -not ($se -is [string]) -or (($null -ne $un) -and (-not ($un -is [int]) -or ($un -lt 0)))) { return 'HANDOFF_MANIFEST_FIELDS' }
    if ((Get-SvaSideEffectCode $cl $pu $un) -cne $se) { return 'HANDOFF_MANIFEST_INCONSISTENT' }
    if (($se -cne 'NONE_OBSERVED') -or ($cl -cne 'deleted') -or ($pu -cne 'true')) { return 'HOLD_OWNER_REVIEW' }
    if ($st -ceq 'PARTIAL') { return 'OK_PARTIAL' }
    return 'OK'
}

# ======================================================================================================
# B. ACQUISITION ORCHESTRATION (provider-injected; the only place that sequences OS operations)
# ======================================================================================================

function Get-SvaSha256OfFile([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try { $h = [Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($h.ComputeHash($fs))).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() } } finally { $fs.Dispose() }
}

function Read-SvaFileBounded([string]$Path, [long]$MaxBytes) {
    # J-003 (J-REVIEW-01 / SA-22): ONE open (share read), the size cap checked BEFORE reading, read to the end, no extra byte.
    # -> byte[] or $null (empty, larger than the cap, short read, or grew while read). Callers check attributes before calling.
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if (($fs.Length -le 0) -or ($fs.Length -gt $MaxBytes)) { return $null }
        $buf = New-Object byte[] ([int]$fs.Length); $got = 0
        while ($got -lt $buf.Length) { $r = $fs.Read($buf, $got, $buf.Length - $got); if ($r -le 0) { break }; $got += $r }
        if (($got -ne $buf.Length) -or ($fs.ReadByte() -ne -1)) { return $null }
        return , $buf
    } finally { $fs.Dispose() }
}

function Get-SvaSha256OfFileBounded([string]$Path, [long]$MaxBytes) {
    # J-003 (J-REVIEW-01): SHA-256 of a script-sized file (bin files, the installer itself); larger / unreadable -> $null (never a match)
    $b = Read-SvaFileBounded $Path $MaxBytes
    if ($null -eq $b) { return $null }
    return (Get-SvaSha256OfBytes ([byte[]]$b))
}

function Write-SvaNewFile([string]$Path, [byte[]]$Bytes) {
    # CreateNew + FileShare.None + flush to disk + re-read compare. Throws on any failure (caller maps to a fixed code).
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
    $back = [IO.File]::ReadAllBytes($Path)
    if ([Convert]::ToBase64String($back) -cne [Convert]::ToBase64String($Bytes)) { throw 'SVA_WRITE_VERIFY' }
}

function Invoke-SvaAcquisition($Request, $Provider) {
    # Request: OutputRoot, HandoffUserSid, Approved (bool, set ONLY by the entry script after its approval checks).
    # Provider scriptblocks (see New-SvaRealProvider for the real one):
    #   GetEnvironmentFacts() -> facts for Get-SvaEnvironmentDecision (+ SystemDirectory)
    #   GetAccountFacts(handoffSid) -> facts for Test-SvaAccountFacts (J-003)
    #   PrepareNative(compileFolder) -> 'OK' or NATIVE_* (J-003: CLR override check, TMP / TEMP -> the new admin-only compile
    #     folder created by NewAcquisitionFolder below the output root, current directory, Add-Type; no VSS change)
    #   GetDestinationFacts(root, acqName) -> facts for Test-SvaDestinationFacts
    #   GetVolumeName(volume) -> "\\?\Volume{...}\" or $null
    #   ListShadowIds() -> string[] (throws if not readable)
    #   CreateShadow(volume) -> { ReturnValue; ShadowId }
    #   GetShadow(id) -> { Id; VolumeName; InstallDateUtc; DeviceObject } or $null
    #   ListSnapshotEntries(device, srumRelative) -> { Name; Kind; LastWriteUtc; Size }[]
    #   OpenSnapshotRead(device, srumRelative, name) -> readable System.IO.Stream (read-only)
    #   NewAcquisitionFolder(root, acqName, handoffSid) -> full path (protected DACL), throws on failure / existing
    #   RemoveShadow(id) -> $true / throws
    # Returns { Status; ExitCode; AcqFolder; Manifest; Calls } -- Calls lists provider calls in order (for tests / audit).
    $calls = New-Object System.Collections.Generic.List[string]
    $runStart = [DateTime]::UtcNow
    $f = [ordered]@{ Started = $false; SnapshotCreated = $false; Interrupted = $false; Targets = @(); Copies = @(); StopCode = $null }
    $createdId = $null; $device = $null; $installUtc = $null; $pre = $null; $acq = $null; $ese = $null; $plan = $null; $sel = $null; $envFacts = $null
    $cleanupCode = 'not_created'; $cleanupReason = 'OK'; $preAfter = $null; $acqUnsafe = $false
    # C3-01: the same fields as a run result (New-SvaNotRunResult). Nothing was attempted, so nothing was CHECKED.
    $refuse = { param($code) $f.StopCode = $code; return (New-SvaNotRunResult $code @($calls.ToArray())) }

    # ---- 1. preconditions (no OS change) ----
    if ((Get-SvaFact $Request 'Approved') -ne $true) { return (& $refuse 'NOT_APPROVED') }
    $calls.Add('GetEnvironmentFacts'); $envFacts = & $Provider.GetEnvironmentFacts
    $ed = Get-SvaEnvironmentDecision $envFacts
    if ($ed -cne 'OK') { return (& $refuse $ed) }
    $plan = Get-SvaSourcePlan (Get-SvaFact $envFacts 'SystemDirectory')
    if (-not $plan.Ok) { return (& $refuse $plan.Code) }
    if (-not (Test-SvaSid (Get-SvaFact $Request 'HandoffUserSid'))) { return (& $refuse 'HANDOFF_SID_INVALID') }
    # J-003 (J3-R01): same-account and other-administrator elevation both pass; unreadable / malformed account facts stop.
    $accCodes = @()
    try { $calls.Add('GetAccountFacts'); $accCodes = @(Test-SvaAccountFacts (& $Provider.GetAccountFacts ([string](Get-SvaFact $Request 'HandoffUserSid')))) } catch { $accCodes = @('ACCOUNT_FACTS_INVALID') }
    if ($accCodes.Count -ne 0) { return (& $refuse ([string]$accCodes[0])) }
    # J-005 (FIX-R04): invariant culture for every date text written (folder name, manifest); readers parse them invariantly.
    $acqName ='NIKKE_SRUM_ACQ_' + $runStart.ToString('yyyyMMdd\THHmmss\Z', [Globalization.CultureInfo]::InvariantCulture) + '_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $calls.Add('GetDestinationFacts'); $df = & $Provider.GetDestinationFacts ([string](Get-SvaFact $Request 'OutputRoot')) $acqName
    $dd = Test-SvaDestinationFacts $df
    if ($dd -cne 'OK') { return (& $refuse $dd) }
    $calls.Add('GetVolumeName'); $volName = & $Provider.GetVolumeName $plan.Value.Volume
    if (-not ($volName -is [string]) -or ($volName -cnotmatch '^\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\\z')) { return (& $refuse 'VOLUME_NAME_UNKNOWN') }
    try { $calls.Add('ListShadowIds'); $pre = @(& $Provider.ListShadowIds) } catch { return (& $refuse 'PREEXISTING_UNKNOWN') }
    foreach ($p in $pre) { if (-not (Test-SvaGuidText $p)) { return (& $refuse 'PREEXISTING_FORMAT') } }
    # J-003 (SA-19): the native helper is compiled BEFORE the first VSS call, into a NEW folder below the checked output root
    # created and read back with the acquisition-folder rule (owner Administrators, protected DACL, SYSTEM / Administrators full,
    # the hand-off SID read only, empty). The user-profile TEMP is never used: with a same-account elevation it is writable by the
    # non-elevated session. Any problem: not run (no shadow created; a created compile folder is kept, never deleted).
    $nat = $null
    $outRoot = [string](Get-SvaFact $Request 'OutputRoot'); $hsid = [string](Get-SvaFact $Request 'HandoffUserSid')
    $tmpName = 'NIKKE_SRUM_TMP_' + $acqName.Substring(15); $tmpPath = [IO.Path]::Combine($outRoot, $tmpName)
    try {
        $calls.Add('NewCompileFolder'); $null = & $Provider.NewAcquisitionFolder $outRoot $tmpName $hsid
        $calls.Add('GetCompileFolderFacts'); $tf = Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $tmpPath $hsid) $null 'empty'
        if ($tf -cne 'OK') { $nat = $tf.Replace('ACQ_FOLDER_', 'NATIVE_TEMP_FOLDER_') }
    } catch { $nat = 'NATIVE_TEMP_FOLDER_FAILED' }
    if ($null -eq $nat) { try { $calls.Add('PrepareNative'); $nat = & $Provider.PrepareNative $tmpPath } catch { $nat = 'NATIVE_COMPILE_FAILED' } }
    if ($nat -cne 'OK') { if (($nat -is [string]) -and ($nat -cmatch '^NATIVE_[A-Z_]+\z')) { return (& $refuse $nat) }; return (& $refuse 'NATIVE_COMPILE_FAILED') }

    # ---- 2. snapshot (first OS change). A failure stops: no live-file fallback. ----
    $f.Started = $true
    try {
        $calls.Add('CreateShadow'); $cr = & $Provider.CreateShadow $plan.Value.Volume
        if (((Get-SvaFact $cr 'ReturnValue') -ne 0) -or -not (Test-SvaGuidText (Get-SvaFact $cr 'ShadowId'))) {
            # A non-zero return may still have created something we cannot identify: report it; never delete.
            $f.StopCode = 'SNAPSHOT_CREATE_FAILED'
        } else {
            $createdId = [string](Get-SvaFact $cr 'ShadowId')
            $f.SnapshotCreated = $true
        }
    } catch { $f.StopCode = 'SNAPSHOT_CREATE_ERROR' }

    $q = $null
    if ($f.SnapshotCreated) {
        try { $calls.Add('GetShadow'); $q = & $Provider.GetShadow $createdId } catch { $q = $null }
        # VSS-R02: copy only from a shadow whose ID equals the one Create returned, that was not listed before, whose device
        # path has the shadow form and whose volume is the system volume. Anything missing or different: no copy.
        $ident = Test-SvaShadowIdentity ([pscustomobject]@{ CreatedId = $createdId; Requeried = $q; PreexistingIds = $pre; ExpectedVolumeName = $volName; RunStartUtc = $runStart; NowUtc = [DateTime]::UtcNow })
        if ($ident -ceq 'OK') {
            $device = [string](Get-SvaFact $q 'DeviceObject'); $installUtc = Get-SvaFact $q 'InstallDateUtc'
        } elseif ($ident -ceq 'VOLUME_MISMATCH_OR_UNKNOWN') { $f.StopCode = 'SNAPSHOT_VOLUME_MISMATCH' }
        elseif ($ident -ceq 'ID_WAS_PREEXISTING') { $f.StopCode = 'SNAPSHOT_ID_PREEXISTING' }
        elseif ($ident -ceq 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN') { $f.StopCode = 'SNAPSHOT_TIME_UNVERIFIED' }
        else { $f.StopCode = 'SNAPSHOT_NOT_IDENTIFIED' }
    }

    # ---- 3. copy from the ONE snapshot ----
    $entries = $null
    if ($null -ne $device) {
        # VSS-R04: an enumeration error (anything but a normal end of the listing) leaves the target list incomplete: no copy.
        try { $calls.Add('ListSnapshotEntries'); $entries = @(& $Provider.ListSnapshotEntries $device $plan.Value.SrumRelative) } catch { $entries = $null; $f.StopCode = 'ENUMERATION_INCOMPLETE' }
    }
    if ($null -ne $entries) {
        try {
            $sel = Select-SvaTargets $entries
            $f.Targets = @($sel.Selected)
            if (-not $sel.HasSrudb) { $f.StopCode = 'SRUDB_NOT_IN_SNAPSHOT' }
            $calls.Add('NewAcquisitionFolder'); $acq = & $Provider.NewAcquisitionFolder ([string](Get-SvaFact $Request 'OutputRoot')) $acqName ([string](Get-SvaFact $Request 'HandoffUserSid'))
            # C1-06 / B-R15: verify owner / DACL / attributes / emptiness of the created folder BEFORE the first write.
            $calls.Add('GetAcqFolderFacts'); $afc = Test-SvaAcqFolderFacts (& $Provider.GetAcqFolderFacts $acq ([string](Get-SvaFact $Request 'HandoffUserSid')))
            if ($afc -cne 'OK') { $acqUnsafe = $true; $f.StopCode = $afc; throw 'SVA_ACQ_FOLDER_UNSAFE' }
            $filesDir = [IO.Path]::Combine($acq, 'srum_files'); [void][IO.Directory]::CreateDirectory($filesDir)
            $copies = New-Object System.Collections.Generic.List[object]
            foreach ($n in $sel.Selected) {
                $c = [ordered]@{ Name = $n; Attempted = $true; SourceSha256 = $null; DestSha256 = $null; Size = $null; Error = $null; SnapshotLastWriteUtc = $null }
                $e = @($entries | Where-Object { (Get-SvaFact $_ 'Name') -ceq $n })
                if ($e.Count -eq 1) { $lw = Get-SvaFact $e[0] 'LastWriteUtc'; if ($lw -is [DateTime]) { $c.SnapshotLastWriteUtc = $lw.ToUniversalTime().ToString('yyyy-MM-dd\THH\:mm\:ss\Z', [Globalization.CultureInfo]::InvariantCulture) } }
                $dst = [IO.Path]::Combine($filesDir, $n)
                try {
                    $calls.Add('OpenSnapshotRead:' + $n); $in = & $Provider.OpenSnapshotRead $device $plan.Value.SrumRelative $n
                    try {
                        $out = New-Object IO.FileStream($dst, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                        try {
                            $h = [Security.Cryptography.SHA256]::Create(); $buf = New-Object byte[] 1048576; $total = [long]0
                            try {
                                while ($true) { $r = $in.Read($buf, 0, $buf.Length); if ($r -le 0) { break }; [void]$h.TransformBlock($buf, 0, $r, $null, 0); $out.Write($buf, 0, $r); $total += $r }
                                [void]$h.TransformFinalBlock($buf, 0, 0); $out.Flush($true)
                                $c.SourceSha256 = ([BitConverter]::ToString($h.Hash)).Replace('-', '').ToLowerInvariant(); $c.Size = $total
                            } finally { $h.Dispose() }
                        } finally { $out.Dispose() }
                    } finally { $in.Dispose() }
                    $c.DestSha256 = Get-SvaSha256OfFile $dst
                } catch { $c.Error = 'COPY_ERROR' }
                $copies.Add([pscustomobject]$c)
            }
            $f.Copies = @($copies.ToArray())
            $dbc = @($f.Copies | Where-Object { ($_.Name -ieq 'SRUDB.dat') -and ((Get-SvaFileVerdict $_) -ceq 'verified') })
            if ($dbc.Count -eq 1) {
                $hb = New-Object byte[] 4096
                $hs = [IO.File]::Open([IO.Path]::Combine($filesDir, $dbc[0].Name), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                try { $got = 0; while ($got -lt 4096) { $r = $hs.Read($hb, $got, 4096 - $got); if ($r -le 0) { break }; $got += $r } } finally { $hs.Dispose() }
                if ($got -lt 4096) { $hb = [byte[]]@() }
                $ese = ConvertFrom-SvaEseHeader $hb
            }
        } catch { $f.Interrupted = $true; if ($null -eq $f.StopCode) { $f.StopCode = 'COPY_STAGE_ERROR' } }
    }

    # ---- 4. cleanup: only this run's shadow, only when identified with certainty ----
    $dec = Get-SvaCleanupDecision ([pscustomobject]@{ CreatedId = $createdId; Requeried = $q; PreexistingIds = $pre; ExpectedVolumeName = $volName; RunStartUtc = $runStart; NowUtc = [DateTime]::UtcNow; CreateAttempted = [bool]$f.Started })
    $cleanupReason = $dec.Reason
    $removeCalled = $false; $removeOk = $false; $still = $null
    if ($dec.Decision -ceq 'DELETE_OWN') {
        try { $removeCalled = $true; $calls.Add('RemoveShadow:' + $createdId); $removeOk = [bool](& $Provider.RemoveShadow $createdId) } catch { $removeOk = $false; $cleanupReason = 'REMOVE_ERROR' }
    }
    try { $calls.Add('ListShadowIds'); $preAfter = @(& $Provider.ListShadowIds) } catch { $preAfter = $null }
    if (($null -ne $preAfter) -and ($null -ne $createdId)) { $still = (@($preAfter | Where-Object { [string]::Equals([string]$_, $createdId, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) }
    $cleanupCode = Get-SvaShadowCleanupCode $dec.Decision $removeCalled $removeOk $still
    if (($cleanupCode -ceq 'failed') -and ($cleanupReason -ceq 'OK')) { $cleanupReason = 'REMOVE_NOT_CONFIRMED' }
    $preUnchanged = Get-SvaPreexistingCheck $pre $preAfter $createdId
    $ownForCount = $null; if ($dec.Decision -ceq 'DELETE_OWN') { $ownForCount = $createdId }
    $unidentifiedNew = Get-SvaUnidentifiedNewCount $pre $preAfter $ownForCount

    # ---- 5. status, records (hash list FIRST, manifest LAST; CreateNew, verified by re-reading) ----
    # VSS-R01: the acquisition status is never changed by the record step; the record status is kept apart. Nothing written is
    # deleted on failure; a failed record write leaves whatever exists for inspection.
    $st = Get-SvaAcquisitionStatus ([pscustomobject]$f)
    $fileFacts = @(foreach ($c in @($f.Copies)) { [pscustomobject]@{ Name = $c.Name; Verdict = (Get-SvaFileVerdict $c); Size = $c.Size; DestSha256 = $c.DestSha256; SnapshotLastWriteUtc = $c.SnapshotLastWriteUtc; Error = $c.Error } })
    $enc = New-Object Text.UTF8Encoding($false)
    $hashListOk = $false; $hashListSha = $null; $manifestOk = $false
    if (($null -ne $acq) -and -not $acqUnsafe) {
        try {
            $hlBytes = $enc.GetBytes((ConvertTo-SvaHashListText $fileFacts))
            Write-SvaNewFile ([IO.Path]::Combine($acq, 'acquisition_sha256.txt')) $hlBytes
            $hashListOk = $true
            $hashListSha = ([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash($hlBytes))).Replace('-', '').ToLowerInvariant()
        } catch { $hashListOk = $false; $hashListSha = $null }
    }
    $manifest = New-SvaManifestObject ([pscustomobject]@{
            Status = $st.Status; Reasons = $st.Reasons; RunStartUtc = $runStart.ToString('yyyy-MM-dd\THH\:mm\:ss\Z', [Globalization.CultureInfo]::InvariantCulture); RunEndUtc = [DateTime]::UtcNow.ToString('yyyy-MM-dd\THH\:mm\:ss\Z', [Globalization.CultureInfo]::InvariantCulture)
            OsBuild = (Get-SvaFact $envFacts 'OsBuild'); Volume = $plan.Value.Volume; SrumRelative = $plan.Value.SrumRelative
            SnapshotCreated = $f.SnapshotCreated; ShadowId = $createdId; DeviceObject = $device
            InstallDateUtc = $(if ($installUtc -is [DateTime]) { $installUtc.ToUniversalTime().ToString('yyyy-MM-dd\THH\:mm\:ss\Z', [Globalization.CultureInfo]::InvariantCulture) } else { $null })
            Cleanup = $cleanupCode; CleanupReason = $cleanupReason; PreexistingCount = @($pre).Count; PreexistingUnchanged = $preUnchanged
            EseState = $(if ($null -ne $ese) { $ese.EseState } else { 'not_read' }); EseDbStateValue = $(if ($null -ne $ese) { $ese.DbStateValue } else { $null }); EsePageSize = $(if ($null -ne $ese) { $ese.PageSize } else { $null })
            Files = $fileFacts; Skipped = $(if ($null -ne $sel) { $sel.Skipped } else { @() })
            HashListWritten = $hashListOk; HashListSha256 = $hashListSha; UnidentifiedNewCount = $unidentifiedNew
        })
    if (($null -ne $acq) -and -not $acqUnsafe) {
        try { Write-SvaNewFile ([IO.Path]::Combine($acq, 'acquisition_manifest.json')) ($enc.GetBytes((ConvertTo-Json -InputObject $manifest -Depth 6))); $manifestOk = $true } catch { $manifestOk = $false }
    }
    $record = Get-SvaRecordStatus $hashListOk $manifestOk
    if (($null -eq $acq) -or $acqUnsafe) { $record = 'none' }
    $side = Get-SvaSideEffectCode $cleanupCode $preUnchanged $unidentifiedNew
    return [pscustomobject]@{ Status = $st.Status; RecordStatus = $record; SideEffect = $side; ExitCode = (Get-SvaExitCode $st.Status $cleanupCode $record $preUnchanged $side)
        AcqFolder = $acq; Manifest = $manifest; Calls = @($calls.ToArray()); StopCode = $f.StopCode; RecordWritten = ($record -ceq 'complete'); Cleanup = $cleanupCode; PreexistingUnchanged = $preUnchanged }
}

function Invoke-SvaPrecheck($Request, $Provider) {
    # B-R18 / B-R22: the r6 procedure checks as pinned code (read-only), used by Invoke-SrumVssPrecheck.ps1 (phases A / C) and by
    # the entry script right before the acquisition (phase D: the same process re-checks; no earlier PASS record is trusted).
    # Request: Phase 'A'|'C'|'D', LaunchArgs, ProcessPath, KitFolder (J-005: the kit folder, was BinFolder), OutputRoot, HandoffUserSid, ExpectedFiles (ordered name ->
    # SHA-256 or $null). Provider: GetEnvironmentFacts, GetAccountFacts (J-002), GetVolumeName, GetExecutionPolicies, ListShadowVolumes, GetShadowStorage,
    # GetWriters, GetDestinationFacts, GetAcqFolderFacts, GetPathChainFacts, GetKitFileFacts (J-005). Every volume check uses the volume of Get-SvaSourcePlan
    # (the volume of [Environment]::SystemDirectory), which is also the volume the acquisition snapshots.
    # Returns { Pass; Codes; Notes; SourceVolume; Calls }. Stops before any CIM / vssadmin read when the process is not a trusted,
    # elevated Windows PowerShell 5.1 x64 start.
    $stop = New-Object System.Collections.Generic.List[string]; $note = New-Object System.Collections.Generic.List[string]; $calls = New-Object System.Collections.Generic.List[string]
    $done = { [pscustomobject]@{ Pass = ($stop.Count -eq 0); Codes = @($stop.ToArray()); Notes = @($note.ToArray()); SourceVolume = $srcVol; Calls = @($calls.ToArray()) } }
    $srcVol = $null
    $phase = Get-SvaFact $Request 'Phase'
    if (@('A', 'C', 'D') -cnotcontains $phase) { $stop.Add('PHASE_INVALID'); return (& $done) }
    $calls.Add('GetEnvironmentFacts'); $envFacts = & $Provider.GetEnvironmentFacts
    foreach ($x in @(Test-SvaLaunchArgs (Get-SvaFact $Request 'LaunchArgs') (Get-SvaFact $Request 'ProcessPath') ([string](Get-SvaFact $envFacts 'SystemDirectory')))) { $stop.Add($x) }
    $ed = Get-SvaEnvironmentDecision $envFacts; if ($ed -cne 'OK') { $stop.Add($ed) }
    $plan = Get-SvaSourcePlan (Get-SvaFact $envFacts 'SystemDirectory')
    if (-not $plan.Ok) { $stop.Add($plan.Code) }
    if ($stop.Count -ne 0) { return (& $done) }   # nothing below runs in an untrusted / non-elevated / unplanned process
    # J-002 / J-003: every phase needs the hand-off SID and readable account facts (both UAC forms pass); nothing else is read otherwise.
    if (-not (Test-SvaSid ([string](Get-SvaFact $Request 'HandoffUserSid')))) { $stop.Add('HANDOFF_SID_INVALID'); return (& $done) }   # CT-03
    $accCodes = @()
    try { $calls.Add('GetAccountFacts'); $accCodes = @(Test-SvaAccountFacts (& $Provider.GetAccountFacts ([string](Get-SvaFact $Request 'HandoffUserSid')))) } catch { $accCodes = @('ACCOUNT_FACTS_INVALID') }
    foreach ($x in $accCodes) { $stop.Add([string]$x) }
    if ($stop.Count -ne 0) { return (& $done) }
    $srcVol = $plan.Value.Volume; $note.Add('source_volume=' + $srcVol + ' (the volume of the Windows system directory: snapshot, shadow and storage checks)')
    try { $calls.Add('GetExecutionPolicies'); foreach ($x in @(Get-SvaPolicyCodes (& $Provider.GetExecutionPolicies))) { $stop.Add($x) } } catch { $stop.Add('POLICY_UNKNOWN') }
    $volName = $null; try { $calls.Add('GetVolumeName'); $volName = & $Provider.GetVolumeName $srcVol } catch { $volName = $null }
    if (-not ($volName -is [string]) -or ($volName -cnotmatch '^\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\\z')) { $stop.Add('VOLUME_UNKNOWN'); $volName = $null }
    $shOn = $null
    try {
        $calls.Add('ListShadowVolumes'); $sh = @(& $Provider.ListShadowVolumes)
        if ($null -ne $volName) { $shOn = @($sh | Where-Object { [string]::Equals([string](Get-SvaFact $_ 'VolumeName'), $volName, [StringComparison]::OrdinalIgnoreCase) }).Count; $note.Add('shadows_total=' + $sh.Count + ' shadows_on_source=' + $shOn) }
    } catch { $stop.Add('SHADOW_LIST_FAILED') }
    if ($null -ne $volName) {
        $stg = $null; try { $calls.Add('GetShadowStorage'); $stg = @(& $Provider.GetShadowStorage) } catch { $stg = $null }
        $sv = Get-SvaStorageCodes $stg $volName $shOn
        foreach ($x in @($sv.Codes)) { $stop.Add($x) }; foreach ($x in @($sv.Notes)) { $note.Add($x) }
    }
    $wr = $null; try { $calls.Add('GetWriters'); $wr = & $Provider.GetWriters } catch { $wr = $null }
    $wv = Get-SvaWriterVerdict (Get-SvaFact $wr 'Lines') (Get-SvaFact $wr 'ExitCode'); foreach ($x in @($wv.Codes)) { $stop.Add($x) }; $note.Add('writers=' + $wv.Count)
    if (@('C', 'D') -ccontains $phase) {
        $sid = [string](Get-SvaFact $Request 'HandoffUserSid')
        if (-not (Test-SvaSid $sid)) { $stop.Add('HANDOFF_SID_INVALID') }
        # J-005 (PM-PORTABLE-001): the kit folder (the entry's / precheck's own folder: any local folder the user chose) replaces the
        # admin-only bin. Checked: path rules, the expected names present, each a local file with the pinned SHA-256. NOT checked any
        # more: owner / ACL of the kit folder or files, mark of the web, exact folder content (residual risk accepted by the owner).
        $kit = [string](Get-SvaFact $Request 'KitFolder'); $out = [string](Get-SvaFact $Request 'OutputRoot')
        $exp = Get-SvaFact $Request 'ExpectedFiles'
        $kp = Test-SvaKitPathText $kit $out
        if ($kp -ceq 'OK') {
            # J-005 loop 1 (PR-A 3 / PR-B M-2): a mapped network drive (or any non-local drive type) is refused before any kit read.
            $kdt = $null; try { $calls.Add('GetDriveType:kit'); $kdt = [string](& $Provider.GetDriveType $kit) } catch { $kdt = $null }
            if (@('Fixed', 'Removable') -cnotcontains $kdt) { $kp = 'KIT_PATH_UNSUPPORTED' }
        }
        if ($kp -ceq 'OK') {
            # J-005-R1-CLOSEOUT (J-R1-01): no reparse point (junction / symbolic link / cloud / unknown tag) on the kit folder or any
            # ancestor; unreadable or unknown -> refused. The same rule as the trusted loader's pre-open walk (defence in depth).
            # CLOSEOUT loop 1 (PR-C S1): attributes only (no ACL / owner read: a FAT / exFAT removable kit has no ACLs); a read error is
            # KIT_CHECK_FAILED, not a reparse claim.
            $kc = $null; $kerr = $false; try { $calls.Add('GetKitChainFacts:kit'); $kc = & $Provider.GetKitChainFacts $kit } catch { $kerr = $true }
            if ($kerr -or -not ((Get-SvaFact $kc 'ChainReparse') -is [bool]) -or -not ((Get-SvaFact $kc 'Exists') -is [bool])) { $kp = 'KIT_CHECK_FAILED' }
            elseif ((Get-SvaFact $kc 'ChainReparse') -or -not (Get-SvaFact $kc 'Exists')) { $kp = 'KIT_PATH_REPARSE' }
        }
        if ($kp -cne 'OK') { $stop.Add($kp) }
        elseif (-not ($exp -is [System.Collections.IDictionary]) -or ($exp.Count -eq 0)) { $stop.Add('EXPECTED_FILES_MISSING') }
        else {
            try {
                foreach ($k in @($exp.Keys)) {
                    if ([string]$k -cnotmatch '^[A-Za-z0-9_.-]+\.ps1\z') { $stop.Add('EXPECTED_FILES_INVALID'); continue }
                    $calls.Add('GetKitFileFacts:' + $k); foreach ($x in @(Test-SvaKitFileFacts (& $Provider.GetKitFileFacts ([IO.Path]::Combine($kit, [string]$k))) $exp[$k])) { $stop.Add($x + ':' + $k) }
                }
            } catch { $stop.Add('KIT_CHECK_FAILED') }
        }
        # J-005: a MISSING output root is not a stop: the entry creates it after this check (Invoke-SvaEnsureOutputRoot) when its path
        # text and its path chain allow it; an EXISTING root keeps the admin-only rule (never changed, never re-ACLed).
        try {
            $pt = Test-SvaPrepPathText $out
            if ($pt -cne 'OK') { $stop.Add('DEST_' + $pt.Replace('PREP_', '')) }
            else {
                $calls.Add('GetPathChainFacts:out'); $oc = & $Provider.GetPathChainFacts $out; $oex = Get-SvaFact $oc 'Exists'
                if (-not ($oex -is [bool])) { $stop.Add('DEST_CHECK_FAILED') }
                elseif (-not $oex) {
                    $ot = Test-SvaPrepTargetFacts $oc
                    if ($ot -cne 'OK') { $stop.Add('DEST_' + $ot.Replace('PREP_', '')) }
                    elseif (Test-SvaCloudLikePath $out) { $stop.Add('DEST_CLOUD_OR_UNKNOWN') }
                    else { $note.Add('dest_root=missing_will_be_created') }
                } else {
                    $calls.Add('GetDestinationFacts:out'); $od = Test-SvaDestinationFacts (& $Provider.GetDestinationFacts $out 'NIKKE_SRUM_PROBE_NOT_CREATED')
                    if ($od -cne 'OK') { $stop.Add($od) }
                    $calls.Add('GetAcqFolderFacts:out'); $of = Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $out $sid) $null 'any'
                    if ($of -cne 'OK') { $stop.Add($of.Replace('ACQ_FOLDER_', 'DEST_FOLDER_')) }
                }
            }
        } catch { $stop.Add('DEST_CHECK_FAILED') }
    }
    return (& $done)
}

function Invoke-SvaPrepareFolders($Request, $Provider) {
    # B-R17 (called only by Install-SrumBBin.ps1, separate owner approval; OS change): create the admin-only output root (unless an
    # existing one passes the destination rules) and a NEW admin-only bin folder, then write the pinned files into the bin. Order:
    #   1. path text, hand-off SID, approval; 1b. account facts (J-003: both UAC forms);
    #   2. every SOURCE file: attributes, then ONE bounded read into memory, SHA-256 of exactly those bytes (nothing created yet);
    #   3. output root: existing -> full destination + folder rules (never repaired); missing -> parent chain checked, created,
    #      read back (owner / DACL / attributes / empty) before any further step;
    #   4. bin: must not exist; parent chain checked; created; read back BEFORE any write;
    #   5. each verified byte array written with CreateNew, then re-read: SHA, owner, ACL, attributes, no MOTW; first problem stops;
    #   6. the bin holds exactly the expected files.
    # Nothing is deleted, overwritten or repaired on failure: what exists is left for inspection and reported.
    # J-003 (J3-R04 / J-REVIEW-01): the source folder is the folder Install-SrumBBin.ps1 runs from (the kit's srumb folder when the
    # Launcher starts the setup through UAC). It is NOT a trust anchor: the integrity of every placed byte comes from the in-memory
    # SHA-256 compared with the pinned values, so the source folder's owner / ACL is not checked and no source is hashed separately
    # (the J-002 unbounded hash read in GetFileFacts is gone; ReadSourceOnce is the only read, with a size cap).
    # Request: Approved, SourceFolder, BinFolder, OutputRoot, HandoffUserSid, ExpectedFiles (name -> SHA-256).
    # Provider: GetAccountFacts, GetAcqFolderFacts, GetPathChainFacts, GetFileFacts (bin files only), ReadSourceOnce,
    # GetDestinationFacts, NewAcquisitionFolder, WriteNewFileBytes.
    $stop = New-Object System.Collections.Generic.List[string]; $steps = New-Object System.Collections.Generic.List[string]; $calls = New-Object System.Collections.Generic.List[string]
    $done = { [pscustomobject]@{ Pass = ($stop.Count -eq 0); Codes = @($stop.ToArray()); Steps = @($steps.ToArray()); Calls = @($calls.ToArray()) } }
    $maxSourceBytes = 4194304
    if ((Get-SvaFact $Request 'Approved') -ne $true) { $stop.Add('PREP_NOT_APPROVED'); return (& $done) }
    $sid = [string](Get-SvaFact $Request 'HandoffUserSid'); if (-not (Test-SvaSid $sid)) { $stop.Add('PREP_HANDOFF_SID_INVALID') }
    $src = [string](Get-SvaFact $Request 'SourceFolder'); $bin = [string](Get-SvaFact $Request 'BinFolder'); $out = [string](Get-SvaFact $Request 'OutputRoot')
    foreach ($pair in @(@('BIN', $bin), @('DEST', $out))) { $pt = Test-SvaPrepPathText $pair[1]; if ($pt -cne 'OK') { $stop.Add($pair[0] + '_' + $pt) } }
    if ([string]::Equals($bin.TrimEnd('\'), $out.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { $stop.Add('PREP_BIN_EQUALS_DEST') }
    $exp = Get-SvaFact $Request 'ExpectedFiles'
    if (-not ($exp -is [System.Collections.IDictionary]) -or ($exp.Count -eq 0)) { $stop.Add('PREP_EXPECTED_FILES_MISSING') }
    else { foreach ($k in @($exp.Keys)) { if (-not (Test-SvaSha256Hex $exp[$k]) -or ([string]$k -cnotmatch '^[A-Za-z0-9_.-]+\.ps1\z')) { $stop.Add('PREP_EXPECTED_FILES_INVALID') } } }
    if (($src -cnotmatch '^[A-Za-z]:\\[^*?"<>|:]+\z') -or ($src.Length -ge 200)) { $stop.Add('PREP_SOURCE_PATH_INVALID') }
    if ($stop.Count -eq 0) {
        foreach ($pair in @(@('BIN', $bin), @('DEST', $out))) {
            $a = $src.TrimEnd('\'); $b = $pair[1].TrimEnd('\')
            if ([string]::Equals($a, $b, [StringComparison]::OrdinalIgnoreCase) -or $a.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase)) { $stop.Add('PREP_SOURCE_EQUALS_' + $pair[0]) }
        }
    }
    if ($stop.Count -ne 0) { return (& $done) }
    # 1b. account facts (J-003)
    $accCodes = @()
    try { $calls.Add('GetAccountFacts'); $accCodes = @(Test-SvaAccountFacts (& $Provider.GetAccountFacts $sid)) } catch { $accCodes = @('ACCOUNT_FACTS_INVALID') }
    foreach ($x in $accCodes) { $stop.Add('PREP_' + $x) }
    if ($stop.Count -ne 0) { return (& $done) }
    # 2. sources: ONE bounded read into memory each; the SHA-256 is computed from exactly those bytes (SA-22 / J-REVIEW-01)
    $verified = @{}
    foreach ($k in @($exp.Keys)) {
        try {
            $sp = [IO.Path]::Combine($src, [string]$k)
            $calls.Add('ReadSourceOnce:' + $k); $rd = & $Provider.ReadSourceOnce $sp $maxSourceBytes
            $ra = Get-SvaFact $rd 'Attributes'
            # a byte[] returned from a function is unrolled into object[]: read the property directly (no pipeline)
            $rb = $null; if (($null -ne $rd) -and ($null -ne $rd.PSObject.Properties['Bytes'])) { $rb = $rd.PSObject.Properties['Bytes'].Value }
            if ((Get-SvaFact $rd 'Exists') -ne $true) { $stop.Add('PREP_SOURCE_FILE_MISSING:' + $k) }
            elseif (-not ($ra -is [int]) -or ($ra -eq -1) -or (($ra -band (0x10 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000)) -ne 0)) { $stop.Add('PREP_SOURCE_FILE_ATTRIBUTES:' + $k) }
            elseif (-not ($rb -is [byte[]]) -or ($rb.Length -eq 0) -or ($rb.Length -gt $maxSourceBytes)) { $stop.Add('PREP_SOURCE_READ_INVALID:' + $k) }
            elseif ((Get-SvaSha256OfBytes $rb) -cne $exp[$k]) { $stop.Add('PREP_SOURCE_SHA_MISMATCH:' + $k) }
            else { $verified[[string]$k] = $rb }
        } catch { $stop.Add('PREP_SOURCE_READ_FAILED:' + $k) }
    }
    if ($stop.Count -ne 0) { return (& $done) }
    # 3. output root
    try {
        $calls.Add('GetPathChainFacts:out'); $oc = & $Provider.GetPathChainFacts $out
        $oex = Get-SvaFact $oc 'Exists'
        if ($oex -eq $true) {
            $calls.Add('GetDestinationFacts:out'); $od = Test-SvaDestinationFacts (& $Provider.GetDestinationFacts $out 'NIKKE_SRUM_PROBE_NOT_CREATED')
            if ($od -cne 'OK') { $stop.Add($od) }
            else { $calls.Add('GetAcqFolderFacts:out'); $of = Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $out $sid) $null 'any'; if ($of -cne 'OK') { $stop.Add($of.Replace('ACQ_FOLDER_', 'DEST_FOLDER_')) } else { $steps.Add('DEST_EXISTING_OK') } }
        } else {
            $ot = Test-SvaPrepTargetFacts $oc
            if ($ot -cne 'OK') { $stop.Add('DEST_' + $ot) }
            else {
                $calls.Add('NewAcquisitionFolder:out'); $null = & $Provider.NewAcquisitionFolder $out.Substring(0, 3) $out.Substring(3) $sid
                $calls.Add('GetAcqFolderFacts:out'); $of = Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $out $sid) $null 'empty'
                if ($of -cne 'OK') { $stop.Add($of.Replace('ACQ_FOLDER_', 'DEST_FOLDER_')) } else { $steps.Add('DEST_CREATED_OK') }
            }
        }
    } catch { $stop.Add('DEST_PREP_FAILED') }
    if ($stop.Count -ne 0) { return (& $done) }
    # 4. bin
    try {
        $calls.Add('GetPathChainFacts:bin'); $bt = Test-SvaPrepTargetFacts (& $Provider.GetPathChainFacts $bin)
        if ($bt -cne 'OK') { $stop.Add('BIN_' + $bt) }
        else {
            $calls.Add('NewAcquisitionFolder:bin'); $null = & $Provider.NewAcquisitionFolder $bin.Substring(0, 3) $bin.Substring(3) $sid
            $calls.Add('GetAcqFolderFacts:bin'); $bf = Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $bin $sid) $null 'empty'
            if ($bf -cne 'OK') { $stop.Add($bf.Replace('ACQ_FOLDER_', 'BIN_FOLDER_')) } else { $steps.Add('BIN_CREATED_OK') }
        }
    } catch { $stop.Add('BIN_PREP_FAILED') }
    if ($stop.Count -ne 0) { return (& $done) }
    # 5. writes of the verified in-memory bytes (CreateNew; no copy of the source file, so no stream / MOTW is carried over)
    foreach ($k in @($exp.Keys)) {
        try {
            $dst = [IO.Path]::Combine($bin, [string]$k)
            $calls.Add('WriteNewFileBytes:' + $k); & $Provider.WriteNewFileBytes $dst ([byte[]]$verified[[string]$k])
            $calls.Add('GetFileFacts:bin:' + $k); $fc = @(Test-SvaFileFacts (& $Provider.GetFileFacts $dst) $exp[$k])
            if ($fc.Count -ne 0) { foreach ($x in $fc) { $stop.Add('BIN_' + $x + ':' + $k) } } else { $steps.Add('COPIED_OK:' + $k) }
        } catch { $stop.Add('BIN_WRITE_FAILED:' + $k) }
        if ($stop.Count -ne 0) { return (& $done) }
    }
    # 6. exact content
    try { $calls.Add('GetAcqFolderFacts:bin:final'); $bf = Test-SvaAdminFolderFacts (& $Provider.GetAcqFolderFacts $bin $sid) @($exp.Keys) 'names'; if ($bf -cne 'OK') { $stop.Add($bf.Replace('ACQ_FOLDER_', 'BIN_FOLDER_')) } } catch { $stop.Add('BIN_CHECK_FAILED') }
    return (& $done)
}

# ======================================================================================================
# C. REAL PROVIDER (CIM + read-only CreateFileW). The acquisition path ran once with r4 (2026-11-26); r7 additions are synthetic-only.
# ======================================================================================================

function New-SvaRealProvider {
    $p = [ordered]@{}
    $p.GetEnvironmentFacts = {
        $me = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $el = (New-Object Security.Principal.WindowsPrincipal $me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $me.Dispose() }
        $build = $null; try { $build = [int]([Environment]::OSVersion.Version.Build) } catch { $build = $null }
        [pscustomobject]@{ PsMajor = $PSVersionTable.PSVersion.Major; PsMinor = $PSVersionTable.PSVersion.Minor; PsEdition = [string]$PSVersionTable.PSEdition
            Is64BitProcess = [Environment]::Is64BitProcess; Is64BitOs = [Environment]::Is64BitOperatingSystem; OsBuild = $build
            LanguageMode = [string]$ExecutionContext.SessionState.LanguageMode; IsElevated = [bool]$el; SystemDirectory = [Environment]::SystemDirectory
            EnvNames = [string[]]@(foreach ($k in [Environment]::GetEnvironmentVariables().Keys) { [string]$k }) }
    }
    $p.GetDestinationFacts = {
        param($root, $acqName)
        $exists = $false; $plain = $false; $dt = $null; $fsys = $null; $owner = $null; $writable = $null; $parentSafe = $null
        try {
            $exists = [IO.Directory]::Exists($root)
            if ($exists) {
                $plain = $true; $cur = New-Object IO.DirectoryInfo($root)
                while ($null -ne $cur) { if (($cur.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $plain = $false }; $cur = $cur.Parent }
                $di = New-Object IO.DriveInfo($root.Substring(0, 1)); $dt = [string]$di.DriveType; $fsys = [string]$di.DriveFormat
                $acl = (New-Object IO.DirectoryInfo($root)).GetAccessControl()
                $owner = [string]$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
                $rules = @(foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                        [pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Allow = ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow); Rights = [int]$r.FileSystemRights } })
                $writable = Test-SvaAclWritableByNonAdmin $rules
                # C1-05: owner and the ACEs that apply to each ancestor itself (explicit + inherited; InheritOnly flagged).
                $anc = New-Object System.Collections.Generic.List[object]; $pa = (New-Object IO.DirectoryInfo($root)).Parent
                while ($null -ne $pa) {
                    $pacl = $pa.GetAccessControl()
                    $prules = @(foreach ($r in $pacl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                            [pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Allow = ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow); Rights = [int]$r.FileSystemRights
                                InheritOnly = (($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) } })
                    $anc.Add([pscustomobject]@{ OwnerSid = [string]$pacl.GetOwner([Security.Principal.SecurityIdentifier]).Value; Rules = $prules })
                    $pa = $pa.Parent
                }
                $parentSafe = Test-SvaAncestorAclSafe @($anc.ToArray())
            }
        } catch { $plain = $false; $writable = $null; $parentSafe = $null }
        [pscustomobject]@{ Root = $root; RootExists = $exists; RootIsPlainChain = $plain; RootDriveType = $dt; RootFileSystem = $fsys
            RootLooksCloudSynced = (Test-SvaCloudLikePath $root); RootOwnerSid = $owner; RootWritableByNonAdmin = $writable; RootParentChainSafe = $parentSafe
            AcqFolderExists = [IO.Directory]::Exists([IO.Path]::Combine($root, $acqName)) }
    }
    $p.GetVolumeName = {
        param($volume)
        $v = @(Get-CimInstance -ClassName Win32_Volume -Filter ("DriveLetter='" + $volume.Substring(0, 2) + "'") -ErrorAction Stop)
        if ($v.Count -ne 1) { return $null }
        return [string]$v[0].DeviceID
    }
    $p.ListShadowIds = { @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop | ForEach-Object { [string]$_.ID }) }
    $p.CreateShadow = {
        param($volume)
        $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $volume; Context = 'ClientAccessible' } -ErrorAction Stop
        [pscustomobject]@{ ReturnValue = [int]$r.ReturnValue; ShadowId = [string]$r.ShadowID }
    }
    $p.GetShadow = {
        param($id)
        $s = @(Get-CimInstance -ClassName Win32_ShadowCopy -Filter ("ID='" + $id + "'") -ErrorAction Stop)
        if ($s.Count -ne 1) { return $null }
        $inst = $s[0].InstallDate; if ($inst -is [DateTime]) { $inst = $inst.ToUniversalTime() } else { $inst = $null }
        [pscustomobject]@{ Id = [string]$s[0].ID; VolumeName = [string]$s[0].VolumeName; InstallDateUtc = $inst; DeviceObject = [string]$s[0].DeviceObject }
    }
    $p.ListSnapshotEntries = {
        param($device, $rel)
        # .NET Framework enumeration of a GLOBALROOT device path is not guaranteed; FindFirstFileW via the same P/Invoke class.
        if ($null -eq ('NikkeSva.Native' -as [type])) { throw 'SVA_NATIVE_NOT_PREPARED' }   # J-002: compiled only by PrepareNative
        @([NikkeSva.Native]::ListDirectory($device + '\' + $rel) | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Kind = $_.Kind; LastWriteUtc = $_.LastWriteUtc; Size = $_.Size } })
    }
    $p.OpenSnapshotRead = {
        param($device, $rel, $name)
        if ($null -eq ('NikkeSva.Native' -as [type])) { throw 'SVA_NATIVE_NOT_PREPARED' }   # J-002: compiled only by PrepareNative
        [NikkeSva.Native]::OpenRead($device + '\' + $rel + '\' + $name)
    }
    $p.NewAcquisitionFolder = {
        param($root, $acqName, $sid)
        $path = [IO.Path]::Combine($root, $acqName)
        if ([IO.Directory]::Exists($path) -or [IO.File]::Exists($path)) { throw 'SVA_ACQ_EXISTS' }
        $sec = New-Object Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true, $false)
        $inh = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'; $none = [Security.AccessControl.PropagationFlags]::None
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-5-18')), 'FullControl', $inh, $none, 'Allow')))
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')), 'FullControl', $inh, $none, 'Allow')))
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'ReadAndExecute', $inh, $none, 'Allow')))
        $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
        $d = [IO.Directory]::CreateDirectory($path, $sec)
        if (@($d.GetFileSystemInfos()).Count -ne 0) { throw 'SVA_ACQ_NOT_EMPTY' }
        return $d.FullName
    }
    $p.GetAcqFolderFacts = {
        param($path, $sid)
        # C1-06: read back what the folder really is (an existing folder would not have received the ACL above).
        $di = New-Object IO.DirectoryInfo($path)
        $acl = $di.GetAccessControl()
        $rules = @(foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                [pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Allow = ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow); Rights = [int]$r.FileSystemRights; Inherited = [bool]$r.IsInherited } })
        [pscustomobject]@{ Exists = $di.Exists; Attributes = [int]$di.Attributes; OwnerSid = [string]$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
            DaclProtected = [bool]$acl.AreAccessRulesProtected; Rules = $rules; EntryCount = @($di.GetFileSystemInfos()).Count; HandoffSid = [string]$sid
            Names = @(foreach ($e in $di.GetFileSystemInfos()) { [string]$e.Name }) }
    }
    $p.GetAccountFacts = {
        param($handoffSid)
        # J-003: the elevated SID and the token's default owner from this process token only (no group / CIM query).
        $me = [Security.Principal.WindowsIdentity]::GetCurrent(); $ow = $null
        try { $es = [string]$me.User.Value; if ($null -ne $me.Owner) { $ow = [string]$me.Owner.Value } } finally { $me.Dispose() }
        [pscustomobject]@{ ElevatedSid = $es; HandoffSid = [string]$handoffSid; TokenOwnerSid = $ow }
    }
    $p.PrepareNative = {
        param($compileFolder)
        Invoke-SvaNativePreparation ([string]$compileFolder)
    }
    $p.RemoveShadow = {
        param($id)
        $s = @(Get-CimInstance -ClassName Win32_ShadowCopy -Filter ("ID='" + $id + "'") -ErrorAction Stop)
        if ($s.Count -ne 1) { throw 'SVA_REMOVE_NOT_UNIQUE' }
        Remove-CimInstance -InputObject $s[0] -ErrorAction Stop
        return $true
    }
    return [pscustomobject]$p
}

function New-SvaRealPrecheckProvider($Base) {
    # B-R17 / B-R18: read-only OS facts for Invoke-SvaPrecheck and the preparation (Install-SrumBBin.ps1) (plus the two preparation writes:
    # folder creation via the base NewAcquisitionFolder and J-002 WriteNewFileBytes; ReadSourceOnce reads). Never used by the synthetic tests.
    $p = [ordered]@{}
    foreach ($bp in $Base.PSObject.Properties) { $p[$bp.Name] = $bp.Value }
    $p.GetExecutionPolicies = { $m = @{}; foreach ($e in @(Get-ExecutionPolicy -List -ErrorAction Stop)) { $m[[string]$e.Scope] = [string]$e.ExecutionPolicy }; return $m }
    $p.ListShadowVolumes = { @(foreach ($s in @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop)) { [pscustomobject]@{ Id = [string]$s.ID; VolumeName = [string]$s.VolumeName } }) }
    $p.GetShadowStorage = { @(Get-CimInstance -ClassName Win32_ShadowStorage -ErrorAction Stop) }
    $p.GetWriters = {
        $exe = [IO.Path]::Combine([Environment]::SystemDirectory, 'vssadmin.exe')
        $o = @(& $exe list writers 2>$null); $ec = $LASTEXITCODE
        [pscustomobject]@{ Lines = @(foreach ($l in $o) { [string]$l }); ExitCode = $(if ($ec -is [int]) { $ec } else { $null }) }
    }
    $p.GetFileFacts = {
        param($path)
        $fi = New-Object IO.FileInfo($path)
        if (-not $fi.Exists) { return [pscustomobject]@{ Exists = $false } }
        $a = [int]$fi.Attributes
        $acl = $fi.GetAccessControl()
        $rules = @(foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) { [pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Allow = ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow); Rights = [int]$r.FileSystemRights; Inherited = [bool]$r.IsInherited } })
        $sha = $null; $mz = $null
        if (($a -band (0x10 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000)) -eq 0) {
            $sha = Get-SvaSha256OfFileBounded $path 4194304   # J-003 (J-REVIEW-01): bounded; never read a placeholder / link
            # J-002 (SA-33): alternate data streams of the file; an error leaves $null (FILE_MOTW_UNKNOWN), never "no MOTW".
            try { $mz = (@(Get-Item -LiteralPath $path -Stream * -ErrorAction Stop | Where-Object { [string]::Equals([string]$_.Stream, 'Zone.Identifier', [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) } catch { $mz = $null }
        }
        [pscustomobject]@{ Exists = $true; Attributes = $a; OwnerSid = [string]$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value; Rules = $rules; Sha256 = $sha; HasZoneIdentifier = $mz }
    }
    $p.GetKitFileFacts = {
        param($path)
        # J-005 (portable kit): existence, attributes and a bounded SHA-256 of a kit file in a user-chosen folder; no owner / ACL /
        # stream reads. Directories, reparse points (J-R1-01) and offline / recall placeholders are not read (no download, no link follow).
        $fi = New-Object IO.FileInfo($path)
        if (-not $fi.Exists) { return [pscustomobject]@{ Exists = $false } }
        $a = [int]$fi.Attributes; $sha = $null
        if (($a -band (0x10 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000)) -eq 0) { $sha = Get-SvaSha256OfFileBounded $path 4194304 }
        [pscustomobject]@{ Exists = $true; Attributes = $a; Sha256 = $sha }
    }
    $p.GetDriveType = { param($path) [string](New-Object IO.DriveInfo(([string]$path).Substring(0, 1))).DriveType }   # J-005 loop 1
    $p.GetKitChainFacts = {
        param($path)
        # J-005-R1-CLOSEOUT: the kit folder and every ancestor up to the drive root, ATTRIBUTES ONLY (the same rule as the trusted
        # loader's pre-open walk): -1 or 0x400 (any reparse point: junction / symbolic link / cloud / unknown tag) -> ChainReparse.
        $di = New-Object IO.DirectoryInfo($path); $rp = $false; $cur = $di
        while ($null -ne $cur) { $a = [int]$cur.Attributes; if (($a -eq -1) -or (($a -band 0x400) -ne 0)) { $rp = $true; break }; $cur = $cur.Parent }
        [pscustomobject]@{ Exists = [bool]$di.Exists; ChainReparse = $rp }
    }
    $p.ReadSourceOnce = {
        param($path, $max)
        # J-002 / J-003 (SA-22 / J-REVIEW-01): the ONLY read of a source: attributes first, then ONE bounded read (Read-SvaFileBounded);
        # the caller hashes exactly these bytes. Placeholders / links / directories are not read.
        $fi = New-Object IO.FileInfo($path)
        if (-not $fi.Exists) { return [pscustomobject]@{ Exists = $false } }
        $a = [int]$fi.Attributes
        if (($a -band (0x10 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000)) -ne 0) { return [pscustomobject]@{ Exists = $true; Attributes = $a; Bytes = $null } }
        $buf = Read-SvaFileBounded $path ([long]$max)
        return [pscustomobject]@{ Exists = $true; Attributes = $a; Bytes = $buf }
    }
    $p.GetPathChainFacts = {
        param($path)
        # Ancestors first (volume root down): the first reparse point / unreadable element stops the walk (B-R21 rule).
        $di = New-Object IO.DirectoryInfo($path); $chain = New-Object System.Collections.Generic.List[object]; $cur = $di.Parent
        while ($null -ne $cur) { $chain.Insert(0, $cur); $cur = $cur.Parent }
        $anc = New-Object System.Collections.Generic.List[object]; $rp = $false
        foreach ($d in $chain) {
            $a = [int]$d.Attributes
            if (($a -eq -1) -or (($a -band 0x400) -ne 0)) { $rp = $true; break }
            $acl = $d.GetAccessControl()
            $rules = @(foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) { [pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Allow = ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow); Rights = [int]$r.FileSystemRights; InheritOnly = (($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) } })
            $anc.Add([pscustomobject]@{ OwnerSid = [string]$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value; Rules = $rules })
        }
        $ex = ($di.Exists -or [IO.File]::Exists($path)); if ((-not $rp) -and $ex -and ((([int]$di.Attributes) -band 0x400) -ne 0)) { $rp = $true }
        $dv = New-Object IO.DriveInfo($path.Substring(0, 1))
        [pscustomobject]@{ Exists = [bool]$ex; ChainReparse = $rp; Ancestors = @($anc.ToArray()); DriveType = [string]$dv.DriveType; FileSystem = [string]$dv.DriveFormat }
    }
    # J-002 (SA-22 / SA-33): no file copy any more; only verified in-memory bytes are written (CreateNew + flush + re-read).
    $p.WriteNewFileBytes = { param($to, $bytes) Write-SvaNewFile ([string]$to) ([byte[]]$bytes) }
    return [pscustomobject]$p
}

function Invoke-SvaNativePreparation([string]$CompileFolder) {
    # J-003 (SA-19): CLR override check -> TMP / TEMP of THIS process set to the new admin-only compile folder (created and read back
    # by Invoke-SvaAcquisition) -> current directory = system directory -> Add-Type (csc writes and the CLR loads the helper only
    # there). Before any VSS call. Nothing here is removed or repaired.
    if (@(Get-SvaClrOverrideNames @([Environment]::GetEnvironmentVariables().Keys)).Count -ne 0) { return 'NATIVE_ENV_CLR_OVERRIDE_PRESENT' }
    if (($CompileFolder -cnotmatch '^[A-Za-z]:\\[^*?"<>|:]+\\NIKKE_SRUM_TMP_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}\z') -or ($CompileFolder.Length -ge 200) -or -not [IO.Directory]::Exists($CompileFolder)) { return 'NATIVE_TEMP_PATH_INVALID' }
    try { foreach ($n in @('TMP', 'TEMP')) { [Environment]::SetEnvironmentVariable($n, $CompileFolder, [EnvironmentVariableTarget]::Process) } } catch { return 'NATIVE_TEMP_NOT_SET' }
    if (-not [string]::Equals([IO.Path]::GetTempPath(), ($CompileFolder + '\'), [StringComparison]::OrdinalIgnoreCase)) { return 'NATIVE_TEMP_NOT_SET' }
    # R1 WR-06: csc resolves bare reference names in the current directory first -> the trusted system directory
    try { [Environment]::CurrentDirectory = [Environment]::SystemDirectory } catch { return 'NATIVE_CWD_NOT_SET' }
    if (-not [string]::Equals([Environment]::CurrentDirectory.TrimEnd('\'), [Environment]::SystemDirectory.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { return 'NATIVE_CWD_NOT_SET' }
    try { Initialize-SvaNative } catch { return 'NATIVE_COMPILE_FAILED' }
    if ($null -eq ('NikkeSva.Native' -as [type])) { return 'NATIVE_COMPILE_FAILED' }
    return 'OK'
}

function Initialize-SvaNative {
    # Read-only CreateFileW / FindFirstFileW for \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN paths. No write API is declared.
    if ($null -ne ('NikkeSva.Native' -as [type])) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace NikkeSva {
  public class Entry { public string Name; public string Kind; public DateTime LastWriteUtc; public long Size; }
  public static class Native {
    const int ERROR_NO_MORE_FILES = 18;
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WIN32_FIND_DATA { public uint dwFileAttributes; public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime; public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime; public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime; public uint nFileSizeHigh; public uint nFileSizeLow; public uint dwReserved0; public uint dwReserved1; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATA lpFindFileData);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATA lpFindFileData);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool FindClose(IntPtr hFindFile);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disposition, uint flags, IntPtr template);
    public static List<Entry> ListDirectory(string dir) {
      var list = new List<Entry>(); WIN32_FIND_DATA d;
      IntPtr h = FindFirstFileW(dir + "\\*", out d);
      if (h == new IntPtr(-1)) { throw new IOException("find failed " + Marshal.GetLastWin32Error()); }
      try {
        while (true) {
          if (d.cFileName != "." && d.cFileName != "..") {
            bool isDir = (d.dwFileAttributes & 0x10) != 0; bool reparse = (d.dwFileAttributes & 0x400) != 0;
            long ft = ((long)(uint)d.ftLastWriteTime.dwHighDateTime << 32) | (uint)d.ftLastWriteTime.dwLowDateTime;
            list.Add(new Entry { Name = d.cFileName, Kind = reparse ? "Other" : (isDir ? "Directory" : "File"), LastWriteUtc = DateTime.FromFileTimeUtc(ft), Size = ((long)d.nFileSizeHigh << 32) | d.nFileSizeLow });
          }
          if (!FindNextFileW(h, out d)) {
            // VSS-R04: only ERROR_NO_MORE_FILES (18) is a normal end; any other error means the listing is incomplete.
            int err = Marshal.GetLastWin32Error();
            if (err != ERROR_NO_MORE_FILES) { throw new IOException("enumeration incomplete " + err); }
            break;
          }
        }
      } finally { FindClose(h); }
      return list;
    }
    public static Stream OpenRead(string path) {
      // GENERIC_READ, share read|write|delete, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN.
      SafeFileHandle h = CreateFileW(path, 0x80000000, 0x7, IntPtr.Zero, 3, 0x08000000, IntPtr.Zero);
      if (h.IsInvalid) { throw new IOException("open failed " + Marshal.GetLastWin32Error()); }
      return new FileStream(h, FileAccess.Read, 1 << 20);
    }
  }
}
'@
}

# ======================================================================================================
# D. HAND-OFF VERIFIER (non-elevated; before SRUM A Import)
# ======================================================================================================

function Get-SvaHandoffReport([string]$AcqFolder) {
    # Non-elevated hand-off check as the STANDARD user (B-R16 / B-R19 / B-R20 / B-R21). -> { Code; AcquisitionStatus; Protection }
    # Code: OK | OK_PARTIAL | HOLD_OWNER_REVIEW | HANDOFF_*. Order (B-R21): elevation; every path element from the volume root
    # down to the acquisition folder (the first reparse point / missing / offline / non-directory element stops the walk, nothing
    # below it is touched); the folder's entries (names + attributes only); srum_files' entries (attributes only); only then are
    # the two records read (each ONCE: the same bytes are hashed and parsed) and the SRUM files hashed.
    # Residual TOCTOU: between these checks and the reads, a process that can write the folder could swap content. The
    # acquisition folder is admin-only by design; Protection reports whether that still holds ('admin_only' / 'user_modifiable' /
    # 'unknown'); without it only the internal consistency at read time is shown. A consistent record never proves the source PC,
    # the completeness of the evidence or the identity with a B0 case.
    $rep = { param($c, $s, $p) [pscustomobject]@{ Code = $c; AcquisitionStatus = $s; Protection = $p } }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $el = (New-Object Security.Principal.WindowsPrincipal $me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $me.Dispose() }
    if ($el) { return (& $rep 'HANDOFF_ELEVATED_REFUSED' $null 'not_checked') }   # refused before anything is read
    $offMask = 0x1000 -bor 0x40000 -bor 0x400000   # Offline, RecallOnOpen, RecallOnDataAccess
    $recNames = @('srum_files', 'acquisition_manifest.json', 'acquisition_sha256.txt')
    try {
        $chain = New-Object System.Collections.Generic.List[object]; $cur = New-Object IO.DirectoryInfo($AcqFolder)
        while ($null -ne $cur) { $chain.Insert(0, $cur); $cur = $cur.Parent }
        foreach ($d in $chain) {
            $a = [int]$d.Attributes
            if ($a -eq -1) { return (& $rep 'HANDOFF_READ_ERROR' $null 'not_checked') }
            if (($a -band 0x400) -ne 0) { return (& $rep 'HANDOFF_REPARSE' $null 'not_checked') }
            if (($a -band $offMask) -ne 0) { return (& $rep 'HANDOFF_OFFLINE_OR_PLACEHOLDER' $null 'not_checked') }
            if (($a -band 0x10) -eq 0) { return (& $rep 'HANDOFF_UNEXPECTED_ENTRY' $null 'not_checked') }
        }
        $acqDi = $chain[$chain.Count - 1]
        $entries = @($acqDi.GetFileSystemInfos())
        foreach ($e in $entries) { if ($recNames -cnotcontains $e.Name) { return (& $rep 'HANDOFF_UNEXPECTED_ENTRY' $null 'not_checked') } }
        $byName = @{}; foreach ($e in $entries) { $byName[$e.Name] = $e }
        foreach ($n in $recNames) {
            if (-not $byName.ContainsKey($n)) { return (& $rep $(if ($n -ceq 'srum_files') { 'HANDOFF_READ_ERROR' } else { 'HANDOFF_RECORD_INCOMPLETE' }) $null 'not_checked') }
            $a = [int]$byName[$n].Attributes
            if (($a -eq -1) -or (($a -band 0x400) -ne 0)) { return (& $rep 'HANDOFF_REPARSE' $null 'not_checked') }
            if (($a -band $offMask) -ne 0) { return (& $rep 'HANDOFF_OFFLINE_OR_PLACEHOLDER' $null 'not_checked') }
            if (($n -ceq 'srum_files') -ne (($a -band 0x10) -ne 0)) { return (& $rep 'HANDOFF_UNEXPECTED_ENTRY' $null 'not_checked') }
        }
        $srum = @($byName['srum_files'].GetFileSystemInfos())
        foreach ($e in $srum) {
            $a = [int]$e.Attributes
            if (($a -eq -1) -or (($a -band 0x400) -ne 0)) { return (& $rep 'HANDOFF_REPARSE' $null 'not_checked') }
            if (($a -band $offMask) -ne 0) { return (& $rep 'HANDOFF_OFFLINE_OR_PLACEHOLDER' $null 'not_checked') }   # never read (would recall)
            if ((($a -band 0x10) -ne 0) -or -not (Test-SvaSrumFileName $e.Name)) { return (& $rep 'HANDOFF_UNEXPECTED_ENTRY' $null 'not_checked') }
        }
        # R7-C03: protection of the WHOLE record (admin-only by design): reported, never assumed. Every element is read: the
        # acquisition folder, srum_files, both records, each SRUM file, and the parent chain (Test-SvaAncestorAclSafe). One element
        # that cannot be read makes the result 'unknown'; it never counts as protected.
        $items = New-Object System.Collections.Generic.List[object]
        foreach ($fsi in @(@($acqDi, $byName['srum_files'], $byName['acquisition_manifest.json'], $byName['acquisition_sha256.txt']) + $srum)) {
            try {
                $acl = $fsi.GetAccessControl()
                $rules = @(foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) { [pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Allow = ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow); Rights = [int]$r.FileSystemRights } })
                $items.Add([pscustomobject]@{ OwnerSid = [string]$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value; Rules = $rules })
            } catch { $items.Add($null) }
        }
        $ancSafe = $null
        try {
            $anc = New-Object System.Collections.Generic.List[object]; $pa = $acqDi.Parent
            while ($null -ne $pa) {
                $pacl = $pa.GetAccessControl()
                $prules = @(foreach ($r in $pacl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) { [pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Allow = ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow); Rights = [int]$r.FileSystemRights; InheritOnly = (($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) } })
                $anc.Add([pscustomobject]@{ OwnerSid = [string]$pacl.GetOwner([Security.Principal.SecurityIdentifier]).Value; Rules = $prules })
                $pa = $pa.Parent
            }
            $ancSafe = Test-SvaAncestorAclSafe @($anc.ToArray())
        } catch { $ancSafe = $null }
        $prot = Get-SvaRecordProtection @($items.ToArray()) $ancSafe
        # records: each read ONCE; the same bytes are hashed and parsed (B-R19)
        $strict = New-Object Text.UTF8Encoding($false, $true)
        $manBytes = [IO.File]::ReadAllBytes($byName['acquisition_manifest.json'].FullName)
        $hlBytes = [IO.File]::ReadAllBytes($byName['acquisition_sha256.txt'].FullName)
        $hx = [Security.Cryptography.SHA256]::Create(); try { $hlSha = ([BitConverter]::ToString($hx.ComputeHash($hlBytes))).Replace('-', '').ToLowerInvariant() } finally { $hx.Dispose() }
        $manText = $strict.GetString($manBytes); if ($manText.Length -gt 0 -and $manText[0] -eq [char]0xFEFF) { $manText = $manText.Substring(1) }
        $man = ConvertFrom-Json -InputObject $manText
        if (-not ($man -is [pscustomobject])) { return (& $rep 'HANDOFF_MANIFEST_SCHEMA' $null $prot) }
        $lines = @(foreach ($l in $strict.GetString($hlBytes).Split("`n")) { if ($l.Length -gt 0) { $l } })
        $raw = { param($n) $pp = $man.PSObject.Properties[$n]; if ($null -eq $pp) { return $null }; return , $pp.Value }
        # raw JSON types are checked HERE: Get-SvaFact would unroll a one-element array (["COMPLETE"]) into a scalar
        $mStatus = & $raw 'acquisition_status'; if (-not ($mStatus -is [string])) { $mStatus = $null }
        $mSchema = & $raw 'schema'; if (-not ($mSchema -is [string])) { $mSchema = $null }
        $mWritten = & $raw 'hash_list_written'; if (-not ($mWritten -is [bool])) { $mWritten = $null }
        $mSha = & $raw 'hash_list_sha256'; if (-not ($mSha -is [string])) { $mSha = $null }
        $mClean = & $raw 'shadow_cleanup'; if (-not ($mClean -is [string])) { $mClean = $null }
        $mPre = & $raw 'preexisting_shadows_unchanged'; if (-not ($mPre -is [string])) { $mPre = $null }
        $mSide = & $raw 'os_side_effect'; if (-not ($mSide -is [string])) { $mSide = $null }
        $mUn = & $raw 'unidentified_new_shadow_count'; if (($null -ne $mUn) -and -not ($mUn -is [int])) { $mUn = 'invalid' }
        $mFiles = $null; $fr = & $raw 'files'
        if ($fr -is [array]) {
            $ok = $true
            $list = @(foreach ($e in $fr) {
                    if (-not ($e -is [pscustomobject])) { $ok = $false; continue }
                    $en = $e.PSObject.Properties['name']; $ev = $e.PSObject.Properties['verdict']; $es = $e.PSObject.Properties['sha256']
                    if (($null -eq $en) -or ($null -eq $ev) -or ($null -eq $es) -or -not ($en.Value -is [string]) -or -not ($ev.Value -is [string]) -or (($null -ne $es.Value) -and -not ($es.Value -is [string]))) { $ok = $false; continue }
                    [pscustomobject]@{ Name = $en.Value; Verdict = $ev.Value; Sha256 = $es.Value } })
            if ($ok -and ($list.Count -gt 0)) { $mFiles = $list }
        }
        $names = New-Object System.Collections.Generic.List[string]; $re = @{}
        foreach ($e in $srum) { $names.Add($e.Name); $re[$e.Name] = Get-SvaSha256OfFile $e.FullName }
        $code = Test-SvaHandoffFacts ([pscustomobject]@{ IsElevated = [bool]$el; ReparseFound = $false; OfflineFound = $false; UnexpectedEntries = 0
                ManifestSchema = $mSchema; ManifestStatus = $mStatus; ManifestHashListWritten = $mWritten; ManifestHashListSha256 = $mSha; ActualHashListSha256 = $hlSha
                HashListLines = $lines; FolderFiles = @($names.ToArray()); Rehashed = $re; ManifestFiles = $mFiles
                ManifestCleanup = $mClean; ManifestPreexisting = $mPre; ManifestSideEffect = $mSide; ManifestUnidentifiedNew = $mUn })
        $st = $null; if (@('OK', 'OK_PARTIAL', 'HOLD_OWNER_REVIEW') -ccontains $code) { $st = $mStatus }
        return (& $rep $code $st $prot)
    } catch { return (& $rep 'HANDOFF_READ_ERROR' $null 'not_checked') }
}

function Test-SvaHandoffFolder([string]$AcqFolder) {
    # The fixed code of Get-SvaHandoffReport (kept for callers that need the code only).
    return (Get-SvaHandoffReport $AcqFolder).Code
}
