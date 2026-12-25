#Requires -Version 5.1
<#
  NIKKE DFIR - SRE-5: PRODUCT ENTRY of the SRE evaluation (one call for the Launcher, same non-elevated process).
  Invoke-NikkeSreProduct = I/O (Invoke-SreSrumIo with Evaluate) -> adapter -> evaluator -> Japanese report (New-SreReport) ->
  display text + PRIVATE save (the Japanese report and a fixed-key summary) into a NEW folder.

  * No test hook can be used through this entry: it refuses while any I/O test hook is set (and the I/O public entry it
    calls refuses as well); a result marked synthetic (synthetic_test / run_mode synthetic_test_hooks) is neither shown
    nor saved. Marking is no authenticity proof: crafted inputs in the ordinary form cannot be told apart.
  * SRE5-R3 (R02): this distributed module holds NO test replacement of the save path; the protected folder security and
    its check are always applied. (The tests use an isolated, patched COPY of this file in their own temporary area.)
  * SRE5-R3 (R06): the I/O and Report modules are the files next to this one (module objects of Import-Module -PassThru,
    paths checked); their commands are called through those objects only.
  * No argument sets a judgement strength or a run success. The Parser run state stays 'unconfirmed'.
  * L-07 (SRUM A contract v1): the I/O layer reads and checks srum_l4_completion.json (record-only states, never
    'observed'); a recorded Parser failure is never a normal output. A Launcher observation (nikke_launcher_l4_observation_v1)
    is accepted only as an in-process argument; for a run started by the Launcher, an unconfirmed end / exit code / record
    hash / folder or a mismatch with the record re-read by SRE stops before display and save.
  * Private save: local FIXED NTFS only (no Removable, SUBST, network, sync folder), not overlapping the inputs or the
    tool, plain parent chain, a NEW folder (absent, not "unknown"), ACL without access for ordinary other principals
    (SYSTEM / Administrators allowed), FileMode.CreateNew, volume / chain / attribute checks before and after every
    write, read-back of every byte. Nothing is ever deleted; a partial save is reported as failed, never as saved.
  Saved: report text and a summary of fixed keys / closed values / counts. NOT saved: usage rows, paths, SIDs, user
  names, app names, hashes, run_id, the raw Assess input.
#>
Set-StrictMode -Version 2.0

$script:ProductVersion  = '0.2.0-sre6'   # SRE-6 (PM-SRE-RECOVERY-002): recovery_status in the private summary, SA-18 (0.1.0-sre5 before)
$script:ProductContract = 'nikke-sre-product-result/sre5-0.1'
$script:SummaryContract = 'nikke-sre-private-summary/sre6-0.2'   # SRE-6: + recovery_status (sre5-0.1 before)
# SRE-6: the I/O and Report modules this entry was built for. Another version next to this file (old / new modules mixed)
# is refused by Test-SreModuleBinding before any input is read. (The result contract and its 15 keys are unchanged.)
$script:WantIoContract = 'nikke-sre-io-result/sre6-0.7'
$script:WantReportContract = 'nikke-sre-report/sre6-0.6'
$script:ReportFileName  = 'sre_report_private_ja.txt'
$script:SummaryFileName = 'sre_summary_private.json'
# principals that may hold access to the private folder (owner = the current user is added at run time)
$script:AclAllowedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-3-4')
# FileSystemRights bits that count as access (read / write / delete / ACL / owner / generic); Synchronize alone does not
$script:AclAccessMask = [int64](0x1 -bor 0x2 -bor 0x4 -bor 0x8 -bor 0x10 -bor 0x20 -bor 0x40 -bor 0x80 -bor 0x100 -bor 0x10000 -bor 0x20000 -bor 0x40000 -bor 0x80000) -bor [int64]0xF0000000
$script:SyncSegment = '^(onedrive|onedrive - .+|dropbox|dropbox \(.+\)|google drive|googledrive|my drive|icloud ?drive|icloudrive|box|box sync|nextcloud|owncloud|mega|megasync|pcloud drive|マイドライブ)\z'

# SRE5-R3 (R06): bound to the files next to this module (never a module name or a bare command name); a module of the same
# name loaded from another path is neither used nor removed. A wrong binding stops the import.
function Import-SreBound([string]$Name, [string[]]$Need) {
    $p = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot $Name))
    $m = @(Import-Module $p -Global -PassThru -ErrorAction Stop)
    if (($m.Count -ne 1) -or (-not [string]::Equals([System.IO.Path]::GetFullPath([string]$m[0].Path), $p, [StringComparison]::OrdinalIgnoreCase))) { throw ('SRE_PRODUCT_MODULE_BINDING ' + $Name) }
    foreach ($n in $Need) {
        $c = $m[0].ExportedCommands[$n]
        if (($null -eq $c) -or ($null -eq $c.Module) -or (-not [string]::Equals([System.IO.Path]::GetFullPath([string]$c.Module.Path), $p, [StringComparison]::OrdinalIgnoreCase))) { throw ('SRE_PRODUCT_MODULE_BINDING ' + $Name + ' ' + $n) }
    }
    return $m[0]
}
$script:Io = Import-SreBound 'NIKKE-SrumIo.psm1' @('Invoke-SreSrumIo')
$script:Rep = Import-SreBound 'NIKKE-SrumReport.psm1' @('New-SreReport')
$script:IoCmd = $script:Io.ExportedCommands['Invoke-SreSrumIo']
$script:RepCmd = $script:Rep.ExportedCommands['New-SreReport']
function Test-SreModuleBinding {
    # at every call: the commands used are those of the bound module objects (object identity), and those objects are the
    # files next to this module. (A same-named module elsewhere is caught by the I/O layer's per-call check and by the Report.)
    foreach ($pair in @(@($script:Io, $script:IoCmd, 'NIKKE-SrumIo.psm1'), @($script:Rep, $script:RepCmd, 'NIKKE-SrumReport.psm1'))) {
        $want = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot $pair[2]))
        if (($null -eq $pair[0]) -or ($null -eq $pair[1]) -or (-not [object]::ReferenceEquals($pair[1].Module, $pair[0])) -or (-not [string]::Equals([System.IO.Path]::GetFullPath([string]$pair[0].Path), $want, [StringComparison]::OrdinalIgnoreCase))) { return $false }
    }
    # SRE-6: the bound modules state the contracts this entry expects (an older or newer I/O / Report module is never used)
    try {
        $ic = & $script:Io { $script:ResultContract }; $rc = & $script:Rep { $script:ReportContract }
        if (-not (($ic -is [string]) -and ($ic -ceq $script:WantIoContract) -and ($rc -is [string]) -and ($rc -ceq $script:WantReportContract))) { return $false }
    } catch { return $false }
    return $true
}
# SRE5-R3 (R01): principals trusted in the parent chain of the save folder (owner / dangerous rights): the current user
# (added at run time), SYSTEM, Administrators, TrustedInstaller; CREATOR OWNER / OWNER RIGHTS only as rule holders
$script:ChainTrustedOwners = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$script:ChainTrustedRuleSids = $script:ChainTrustedOwners + @('S-1-3-0', 'S-1-3-4')
# rights that let a principal delete / replace the folder or a folder above it, or take over its ACL: DELETE_CHILD 0x40,
# WRITE_DAC 0x40000, WRITE_OWNER 0x80000, GENERIC_ALL 0x10000000 (and DELETE 0x10000 except on the drive root). Read,
# list, execute and create rights of other principals are NOT dangerous here (ordinary Windows folders grant them).
$script:ChainDangerMask = [int64](0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000)

# ---------------------------------------------------------------- pure helpers
function Test-SreSynthetic($Io, $Rep) {
    # known synthetic markers only (no authenticity proof)
    if (($null -ne $Io) -and ($Io.PSObject.Properties['run_mode']) -and ([string]$Io.run_mode -cne 'normal')) { return $true }
    if (($null -ne $Rep) -and ($Rep.PSObject.Properties['synthetic_test']) -and ($true -eq $Rep.synthetic_test)) { return $true }
    if (($null -ne $Rep) -and ($Rep.PSObject.Properties['run_mode']) -and ($null -ne $Rep.run_mode) -and ([string]$Rep.run_mode -cne 'normal')) { return $true }
    return $false
}
function Test-SreAclRules($Rules, [string]$UserSid) {
    # PURE: $Rules = @{ Sid; Allow; Rights }. $null = acceptable; 'acl_too_open' when an ALLOW rule gives access to any
    # principal other than the current user, SYSTEM, Administrators, CREATOR OWNER, OWNER RIGHTS (e.g. Everyone,
    # Authenticated Users, Users, Guests, INTERACTIVE, another user). Deny rules never open access.
    foreach ($r in @($Rules)) {
        if (-not $r.Allow) { continue }
        if (([int64]$r.Rights -band $script:AclAccessMask) -eq 0) { continue }
        if (($r.Sid -ceq $UserSid) -or ($script:AclAllowedSids -ccontains $r.Sid)) { continue }
        return 'acl_too_open'
    }
    return $null
}
function Test-SreUnder([string]$A, [string]$B) {
    # is A equal to or below B (ordinal, case-insensitive, segment-wise)
    $a = $A.TrimEnd('\') + '\'; $b = $B.TrimEnd('\') + '\'
    return $a.StartsWith($b, [StringComparison]::OrdinalIgnoreCase)
}
function Get-SreLongPath([string]$P) {
    # R2 (security M1) / R2b (security N1): the long form of the EXISTING part of a drive path, so that an 8.3 short name
    # ('CASE01~1') cannot pass the overlap / sync checks. NOTHING is looked up before the path form (Test-SioLocalPath: no
    # UNC / device / wildcard incl. the DOS wildcards < > ") and the volume (Test-SioVolume -FixedOnly: local fixed NTFS, no
    # SUBST / alias / network letter) are accepted. Each step descends only into a PLAIN directory: the attributes of the item
    # itself are read (not followed) and a reparse point / offline / recall / pinned / unpinned / device item stops the walk.
    # A '~' segment is looked up in its (plain) parent; a missing segment ends the walk (a missing folder has no 8.3 alias).
    # $null = not accepted / ambiguous / not plain / unreadable (the caller refuses).
    $v = & $script:Io { param($x) Test-SioLocalPath $x } $P
    if (($null -eq $v) -or ($v -cne $P)) { return $null }
    if ($null -ne (& $script:Io { param($x) Test-SioVolume $x -FixedOnly } $P)) { return $null }
    $bad = & $script:Io { $script:DirBadAttr }
    $out = $P.Substring(0, 2); $exists = $true
    foreach ($s in $P.Substring(3).TrimEnd('\').Split('\')) {
        $seg = $s
        if ($exists) {
            try {
                if ($s.Contains('~')) {
                    $m = @([System.IO.Directory]::GetDirectories($out + '\', $s))   # lists $out only: the drive root or a plain directory
                    if ($m.Count -gt 1) { return $null }
                    if ($m.Count -eq 1) { $seg = [System.IO.Path]::GetFileName($m[0]) } else { $exists = $false }
                }
                if ($exists) {
                    $a = & $script:Io { param($y) Get-SioAttr $y } ($out + '\' + $seg)
                    if ($a -ceq 'absent') { $exists = $false }
                    elseif (-not (($a -is [int]) -and (($a -band 0x10) -ne 0) -and (($a -band $bad) -eq 0))) { return $null }
                }
            } catch { return $null }
        }
        $out = $out + '\' + $seg
    }
    return $out
}
function Test-SreSaveTarget([string]$Folder, [string[]]$Exclude, [string[]]$SyncRoots) {
    # path checks before the save: form, volume (local fixed NTFS), 8.3 short names (R2), sync folder (segment names / sync
    # roots: strings on the save letter, the volume table for another letter - SRE002-R09), overlap with the inputs / tool. The overlap uses the long form of the existing part of each path.
    # R2b / R2c: an exclusion on ANOTHER drive letter cannot overlap only when that letter is a real volume letter (fresh
    # Win32_Volume table, identity formable, no alias; the save volume is refused when it has a second letter): then it is
    # compared as a string only and its folders are never looked up; a SUBST / mapped / unlisted letter -> SRE_SAVE_OVERLAP_UNKNOWN.
    # An exclusion on the save letter must pass the same checks as the save target, otherwise SRE_SAVE_OVERLAP_UNKNOWN.
    $p = & $script:Io { param($x) Test-SioLocalPath $x } $Folder
    if (($null -eq $p) -or ($p -cne $Folder)) { return 'SRE_SAVE_PATH_INVALID' }
    if ($null -ne (& $script:Io { param($x) Test-SioVolume $x -FixedOnly } $p)) { return 'SRE_SAVE_VOLUME_REFUSED' }
    $lp = Get-SreLongPath $p
    if ($null -eq $lp) { if ($p.Contains('~')) { return 'SRE_SAVE_SHORT_NAME' }; return 'SRE_SAVE_PARENT_NOT_PLAIN' }
    if ($lp.Contains('~')) { return 'SRE_SAVE_SHORT_NAME' }   # a '~' left = a missing segment or a real '~' name: refused
    foreach ($seg in $lp.Substring(3).Split('\')) { if ($seg.ToLowerInvariant() -match $script:SyncSegment) { return 'SRE_SAVE_SYNC_FOLDER' } }
    foreach ($s in @($SyncRoots)) { if (($s -is [string]) -and ($s.Length -ge 3) -and ((Test-SreUnder $lp $s) -or (Test-SreUnder $p $s))) { return 'SRE_SAVE_SYNC_FOLDER' } }
    # SRE002-R09 (b): a sync root on ANOTHER drive letter is "elsewhere" only when that letter is a real volume letter of the
    # same fresh Win32_Volume table the save volume was accepted with (identity formable, no alias; the save volume itself
    # is refused when it has a second letter). A SUBST / mapped / unlisted letter, or one whose identity cannot be formed,
    # could lead into the save volume -> SRE_SAVE_SYNC_UNKNOWN. Only the table is asked: nothing on that letter is looked up.
    foreach ($s in @($SyncRoots)) {
        if (-not (($s -is [string]) -and ($s.Length -ge 3))) { continue }
        $sl = $s.Substring(0, 2); if ($sl.Equals($p.Substring(0, 2), [StringComparison]::OrdinalIgnoreCase)) { continue }
        $tbl = & $script:Io { Get-SioVolumeLetters }
        if (($null -eq $tbl) -or ($sl -cnotmatch '^[A-Za-z]:\z') -or (-not $tbl.ContainsKey($sl)) -or ($null -eq $tbl[$sl].Id) -or $tbl[$sl].Alias) { return 'SRE_SAVE_SYNC_UNKNOWN' }
    }
    foreach ($x in @($Exclude)) {
        if (-not (($x -is [string]) -and ($x.Length -ge 3))) { continue }
        if ((Test-SreUnder $p $x) -or (Test-SreUnder $x $p) -or (Test-SreUnder $lp $x) -or (Test-SreUnder $x $lp)) { return 'SRE_SAVE_OVERLAP' }
        if (-not $x.Substring(0, 2).Equals($p.Substring(0, 2), [StringComparison]::OrdinalIgnoreCase)) {
            # R2c (security L-b): skipped (string compare only, no lookup) ONLY when that letter is a real volume letter of the
            # fresh Win32_Volume table with a formable identity and no alias; a SUBST / mapped / unlisted letter could point
            # into the save volume -> SRE_SAVE_OVERLAP_UNKNOWN (the save is refused, nothing written)
            $tbl = & $script:Io { Get-SioVolumeLetters }; $xl = $x.Substring(0, 2)
            if (($null -eq $tbl) -or ($xl -cnotmatch '^[A-Za-z]:\z') -or (-not $tbl.ContainsKey($xl)) -or ($null -eq $tbl[$xl].Id) -or $tbl[$xl].Alias) { return 'SRE_SAVE_OVERLAP_UNKNOWN' }
            continue
        }
        $lx = Get-SreLongPath $x; if ($null -eq $lx) { return 'SRE_SAVE_OVERLAP_UNKNOWN' }
        if ((Test-SreUnder $lp $lx) -or (Test-SreUnder $lx $lp)) { return 'SRE_SAVE_OVERLAP' }
    }
    return $null
}

# ---------------------------------------------------------------- SA-18: known sync roots of HKCU (read only)
function Read-SreOneDriveAccountFolders($Hive = $null) {
    # SA-18 (PM-SRE-RECOVERY-002): the raw UserFolder value of every account below
    # HKCU\Software\Microsoft\OneDrive\Accounts. Registry READ only (OpenSubKey without write access; nothing is created or
    # changed). @{ State = 'no_key' | 'ok' | 'unreadable'; Values }. 'no_key' = OneDrive has no account key for this user (a
    # normal state); 'unreadable' = the key or one of its accounts could not be read, or a UserFolder value is not a plain
    # string value (REG_SZ; an expandable or other kind is not taken) - never taken as "no sync root".
    # $Hive: the product always uses HKCU ($null); a test passes a fake key object (same member names) to exercise this code.
    $vals = [System.Collections.Generic.List[object]]::new()
    try {
        if ($null -eq $Hive) { $Hive = [Microsoft.Win32.Registry]::CurrentUser }
        $k = $Hive.OpenSubKey('Software\Microsoft\OneDrive\Accounts', $false)
        if ($null -eq $k) { return @{ State = 'no_key'; Values = @() } }
        try {
            foreach ($n in $k.GetSubKeyNames()) {
                $s = $k.OpenSubKey($n, $false)
                if ($null -eq $s) { return @{ State = 'unreadable'; Values = @() } }   # listed but not openable now: not confirmed
                try {
                    $v = $s.GetValue('UserFolder', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($null -ne $v) { if ([string]$s.GetValueKind('UserFolder') -cne 'String') { return @{ State = 'unreadable'; Values = @() } }; $vals.Add($v) }
                } finally { $s.Close() }
            }
        } finally { $k.Close() }
    } catch { return @{ State = 'unreadable'; Values = @() } }
    return @{ State = 'ok'; Values = @($vals.ToArray()) }
}
function Resolve-SreSyncAccountRoots($Read, $EnvValues = $null) {
    # SRE002-R09 (a): $EnvValues = the raw values of the environment variables OneDrive / OneDriveConsumer /
    # OneDriveCommercial. They pass the SAME form checks and normalisation as the UserFolder values: a variable that is not
    # set ($null) or empty is "no root of that kind"; any other value that cannot be compared -> 'unknown'.
    # PURE (SA-18): the reader's result -> @{ State = 'ok' | 'unknown'; Roots }. Roots are plain drive paths ("X:\..." or
    # "X:\"), normalised as strings only (nothing is looked up). 'unknown' (the private save is refused) when the key was
    # unreadable, a value is not a string, or a non-empty value is not a plain drive path that can be compared (UNC / device
    # form, relative, wildcard or reserved characters, or a '~' segment that may be an 8.3 short name). An account without
    # a folder (no value / empty text) is not a root. The roots are used for the comparison only and never leave this module.
    $unk = @{ State = 'unknown'; Roots = @() }
    if (-not (($Read -is [System.Collections.IDictionary]) -and ($Read['State'] -is [string]))) { return $unk }
    if (@('ok', 'no_key') -cnotcontains $Read['State']) { return $unk }
    $vals = [System.Collections.Generic.List[object]]::new()
    foreach ($v in @($EnvValues)) { if ($null -ne $v) { $vals.Add($v) } }
    if ($Read['State'] -ceq 'ok') { foreach ($v in @($Read['Values'])) { $vals.Add($v) } }
    $roots = [System.Collections.Generic.List[string]]::new()
    foreach ($v in $vals) {
        if (-not ($v -is [string])) { return $unk }
        if ($v.Length -eq 0) { continue }
        if ($v -cnotmatch '^[A-Za-z]:\\') { return $unk }
        foreach ($ch in $v.ToCharArray()) { if (([int]$ch -lt 32) -or ([int]$ch -eq 127)) { return $unk } }
        if (($v.IndexOfAny([char[]]@('<', '>', '"', '|', '?', '*', '/')) -ge 0) -or ($v.IndexOf([char]':', 2) -ge 0)) { return $unk }
        if ($v.Contains('~')) { return $unk }   # SRE002-R09 (review L-1): a possible 8.3 short name is refused BEFORE the normalisation (which may expand an existing short name by a lookup)
        $full = $null; try { $full = [System.IO.Path]::GetFullPath($v) } catch { return $unk }
        if (($full -cnotmatch '^[A-Za-z]:\\') -or $full.Contains('~')) { return $unk }
        $full = $full.TrimEnd('\'); if ($full.Length -eq 2) { $full = $full + '\' }
        if (-not $roots.Contains($full)) { $roots.Add($full) }
    }
    return @{ State = 'ok'; Roots = @($roots.ToArray()) }
}

# ---------------------------------------------------------------- summary (fixed keys only)
function New-SreSummary($Io, $Rep, [string]$State, [string]$L07, [string]$RunState = 'unconfirmed') {
    $o = [ordered]@{ summary_contract = $script:SummaryContract; product_version = $script:ProductVersion; state = $State
        report_contract = $Rep.contract; report_version = $Rep.report_version; report_kind = $Rep.report_kind; io_contract = $Io.contract
        parser_run_state = $RunState; l07_observation = $L07; utc_reading_confirmed = $false; synthetic_test = $false
        io_ok = [bool]$Io.ok; io_error_codes = @(@($Io.errors) | ForEach-Object { [string]$_.code } | Select-Object -Unique)
        # SRE-6 (D-3): always present. A string of the I/O result's recovery.status (not_required | recovered | failed |
        # not_attempted | not_applicable; 'not_recorded' for an analysis result of the old contract whose original database was
        # not clean), or $null when the I/O failed (no unverified fact is saved) or no analysis output was given.
        recovery_status = $null }
    if ($Io.ok) {
        if ($null -ne $Io.recovery) { $o.recovery_status = [string]$Io.recovery.status }
        $c = $Io.adapter.input.completeness
        $o.completeness = [ordered]@{ preservation = $c.preservation; db_read = $c.db_read; attribution = $c.attribution; focus_coverage = $c.focus_coverage; finding_match = $c.finding_match }
        $o.cr1 = [ordered]@{ producer_state = $Io.cr1.producer_state; outputs_check = $Io.cr1.outputs_check; binding = $Io.cr1.binding; working_copy_check = $Io.cr1.working_copy_check; coverage_decision = $Io.coverage.cr1_decision }
        $cats = [ordered]@{}; foreach ($k in @($Io.evaluation.categories)) { $cats[[string]$k.id] = [ordered]@{ established = [bool]$k.established; conditional = [bool]$k.conditional; evaluation_state = [string]$k.evaluation_state } }
        $o.categories = $cats; $o.headline_category = $Io.evaluation.headline_category
        $o.notes = @($Io.notes)
        $l = $Io.l07; $o.l4_completion = [ordered]@{ record_state = $l.record_state; planned_exit_code = $l.planned_exit_code; import_status = $l.import_status; import_external_record = $l.import_external_record
            parser_status = $l.parser_status; parse_status = $l.parse_status; preserved_set_complete = $l.preserved_set_complete; work_area = $l.work_area; result_text_state = $l.result_text_state; launcher_observation = $l.observation }
        $b = $Io.srumb; $o.srumb = [ordered]@{ provided = $b.provided; state = $b.state; acquisition_status = $b.acquisition_status; record_protection = $b.record_protection; effect = $b.effect }
    }
    return $o
}

# ---------------------------------------------------------------- private save
function Test-SreSddlPlain([string]$Sddl) {
    # PURE (R3 internal review S-L1): the .NET rule list does not show conditional (callback) or object ACEs; a DACL that holds
    # any (XA / XD / ZA / XU / OA / OD) cannot be evaluated and is never taken as safe. $true = only plain allow / deny ACEs.
    return (-not [regex]::IsMatch([string]$Sddl, '\((XA|XD|ZA|XU|OA|OD|AU|AL|OU|OL);'))
}
function Test-SreChainRules($Rules, [string]$Owner, [string]$UserSid, [bool]$IsRoot) {
    # PURE (R3-R01): one directory of the save folder's parent chain. $Rules = @{ Sid; Allow; Rights; InheritOnly }.
    # $null = safe; 'owner' = owner not trusted (an owner can rewrite the DACL); 'unsafe' = an ALLOW rule effective on this
    # directory gives an untrusted principal a dangerous right (delete child, delete [not on the root], write DAC / owner,
    # generic all). Inherit-only rules do not apply to the directory itself; deny rules never open access.
    if (-not (($Owner -ceq $UserSid) -or ($script:ChainTrustedOwners -ccontains $Owner))) { return 'owner' }
    $mask = $script:ChainDangerMask; if (-not $IsRoot) { $mask = $mask -bor [int64]0x10000 }
    foreach ($r in @($Rules)) {
        if ((-not $r.Allow) -or $r.InheritOnly) { continue }
        if (($r.Sid -ceq $UserSid) -or ($script:ChainTrustedRuleSids -ccontains $r.Sid)) { continue }
        if (([int64]$r.Rights -band $mask) -ne 0) { return 'unsafe' }
    }
    return $null
}
function Test-SreParentChain([string]$Parent, [string]$UserSid) {
    # R3-R01: every directory from the parent of the save folder up to the drive root (reads only, SIDs only). $null = no
    # untrusted principal can delete / replace the new folder or a folder above it or take over an ACL;
    # 'SRE_SAVE_PARENT_ACL_UNSAFE' | 'SRE_SAVE_PARENT_ACL_UNREADABLE' (a read failure is never taken as safe)
    $d = $Parent
    while (-not [string]::IsNullOrEmpty($d)) {
        $up = [System.IO.Path]::GetDirectoryName($d)
        try {
            $acl = [System.IO.Directory]::GetAccessControl($d)
            if (-not (Test-SreSddlPlain $acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access))) { return 'SRE_SAVE_PARENT_ACL_UNREADABLE' }
            $own = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { @{ Sid = [string]$_.IdentityReference.Value; Allow = ([string]$_.AccessControlType -ceq 'Allow'); Rights = [int64][int]$_.FileSystemRights; InheritOnly = (([int]$_.PropagationFlags -band 2) -ne 0) } })
        } catch { return 'SRE_SAVE_PARENT_ACL_UNREADABLE' }
        if ($null -ne (Test-SreChainRules $rules $own $UserSid ([string]::IsNullOrEmpty($up)))) { return 'SRE_SAVE_PARENT_ACL_UNSAFE' }
        $d = $up
    }
    return $null
}
function Get-SreSecurity([string]$Path) {
    # R2 (security L4): the security descriptor of a folder / file read with SIDs only (no account-name lookup, which could
    # contact a domain controller). Throws when unreadable.
    if ([System.IO.Directory]::Exists($Path)) { return [System.IO.Directory]::GetAccessControl($Path) }
    return [System.IO.File]::GetAccessControl($Path)
}
function Get-SreAclRules([string]$Path) {
    # the DACL of a file / folder as @{ Sid; Allow; Rights }. A missing (null) or empty DACL is "unknown": throws (refused)
    $acl = Get-SreSecurity $Path
    $sddl = $acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if (($sddl -match 'D:(\w*)NO_ACCESS_CONTROL') -or ($rules.Count -eq 0) -or (-not (Test-SreSddlPlain $sddl))) { throw 'SRE_DACL_UNKNOWN' }
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $rules) {
        $out.Add(@{ Sid = [string]$r.IdentityReference.Value; Allow = ([string]$r.AccessControlType -ceq 'Allow'); Rights = [int64][int]$r.FileSystemRights })
    }
    return , $out
}
function Test-SreProtected([string]$Path) {
    # R2 (security M2): the NEW private folder must not inherit from its parent: protected DACL and no inherited rule
    try { $acl = Get-SreSecurity $Path } catch { return 'SRE_SAVE_ACL_UNREADABLE' }
    if (-not $acl.AreAccessRulesProtected) { return 'SRE_SAVE_NOT_PROTECTED' }
    if (@($acl.GetAccessRules($false, $true, [System.Security.Principal.SecurityIdentifier])).Count -ne 0) { return 'SRE_SAVE_NOT_PROTECTED' }
    return $null
}
function New-SrePrivateDirSecurity([string]$UserSid) {
    # PURE (F04): the security of a NEW private folder - inheritance disabled (protected), FullControl inherited to the
    # contents for the current user, SYSTEM and Administrators only. Applied only at creation; existing ACLs are never changed.
    $ds = [System.Security.AccessControl.DirectorySecurity]::new()
    $ds.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($s in @($UserSid, 'S-1-5-18', 'S-1-5-32-544')) {
        $id = [System.Security.Principal.SecurityIdentifier]::new($s)
        $ds.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($id, [System.Security.AccessControl.FileSystemRights]::FullControl, $inh, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow))
    }
    return $ds
}
function New-SrePrivateDir([string]$Path, [string]$UserSid) {
    # SRE5-R3 (R02): the ONLY creation of the private folder - the protected security is set at creation (no replacement)
    [void][System.IO.Directory]::CreateDirectory($Path, (New-SrePrivateDirSecurity $UserSid))
}
function Test-SreOwner([string]$Path, [string]$User) {
    # the owner of the new folder must be the current (non-elevated) user; unreadable -> refused. R2 (security L6):
    # Administrators as owner is no longer accepted (a non-elevated creation never produces it).
    try { $o = (Get-SreSecurity $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value } catch { return 'SRE_SAVE_OWNER_UNKNOWN' }
    if ($o -ceq $User) { return $null }
    return 'SRE_SAVE_OWNER_UNEXPECTED'
}
function Test-SreAclOf([string]$Path, [string]$User) {
    # $null = acceptable; 'SRE_SAVE_ACL_TOO_OPEN' | 'SRE_SAVE_ACL_UNREADABLE' (read failure / unknown DACL is never accepted)
    try { $r = Test-SreAclRules (Get-SreAclRules $Path) $User } catch { return 'SRE_SAVE_ACL_UNREADABLE' }
    if ($r -ceq 'acl_too_open') { return 'SRE_SAVE_ACL_TOO_OPEN' }
    if ($null -ne $r) { return 'SRE_SAVE_ACL_UNREADABLE' }
    return $null
}
function Write-SreNewFile([string]$Path, [byte[]]$Bytes) {
    # CreateNew (never overwrites) and flushed to disk; the read-back is done by the caller after the safety checks
    $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
}
function Save-SrePrivate([string]$Folder, [string]$ReportText, $Summary, [string[]]$Exclude) {
    # @{ Ok; Code; Files; Created } - R3-R01: an unexpected exception is never an unhandled error or a "saved":
    # SRE_SAVE_INTERNAL_ERROR, with what was done so far (nothing deleted)
    $track = @{ Created = $false; Files = [System.Collections.Generic.List[string]]::new() }
    try { return (Save-SrePrivateCore $Folder $ReportText $Summary $Exclude $track) }
    catch { return @{ Ok = $false; Code = 'SRE_SAVE_INTERNAL_ERROR'; Files = @($track.Files); Created = [bool]$track.Created } }
}
function Save-SrePrivateCore([string]$Folder, [string]$ReportText, $Summary, [string[]]$Exclude, $Track) {
    # Ok only when every file was written, re-checked (volume, chain, attributes, cap, owner, ACL) and read back byte for
    # byte. Created = the folder was (possibly) made (files may remain after a failure; nothing deleted).
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent(); try { $user = $me.User.Value } finally { $me.Dispose() }
    $sync = @('OneDrive', 'OneDriveConsumer', 'OneDriveCommercial') | ForEach-Object { [Environment]::GetEnvironmentVariable($_) }   # raw values ($null = not set); checked by Resolve-SreSyncAccountRoots
    $done = $Track.Files
    $fail = { param($c, $created) return @{ Ok = $false; Code = $c; Files = @($done); Created = $created } }
    # R2c (security L-a): a FRESH volume table / identities for the save checks (nothing left over from the I/O call)
    & $script:Io { $script:SioVolumeLetters = $null; $script:SioVolumeId = @{}; $script:SioRemovable = @{} }
    # SA-18: + the OneDrive account folders of HKCU (read only), which the environment variables do not always show. The save
    # is refused when the folder is one of these roots or below one (SRE_SAVE_SYNC_FOLDER), and also when the roots could not
    # be established (SRE_SAVE_SYNC_UNKNOWN: unreadable key, unusable value) - "could not check" is never "not a sync folder".
    # Only the save is refused; the evaluation shown to the user is kept. Other sync services are not recognised by this check.
    # SRE002-R09: the environment values go through the same checks (not compared as raw text any more); a root on another
    # drive letter is checked against the volume table in Test-SreSaveTarget.
    $acct = Resolve-SreSyncAccountRoots (Read-SreOneDriveAccountFolders) @($sync)
    $code = Test-SreSaveTarget $Folder $Exclude @($acct.Roots)
    if ($null -ne $code) { return (& $fail $code $false) }
    if ($acct.State -cne 'ok') { return (& $fail 'SRE_SAVE_SYNC_UNKNOWN' $false) }
    # R3-R01: the formal place - a new per-run folder BELOW the user profile (trusted path from the Windows API, long form)
    $lprof = Get-SreLongPath ([Environment]::GetFolderPath('UserProfile')); $lp = Get-SreLongPath $Folder
    if (($null -eq $lprof) -or ($null -eq $lp) -or (-not (Test-SreUnder $lp $lprof)) -or ($lp.TrimEnd('\').Length -le $lprof.TrimEnd('\').Length)) { return (& $fail 'SRE_SAVE_NOT_UNDER_PROFILE' $false) }
    $v = & $script:Io { param($x) Test-SioVolume $x -FixedOnly } $Folder
    if ($null -ne $v) { return (& $fail 'SRE_SAVE_VOLUME_REFUSED' $false) }
    $parent = [System.IO.Path]::GetDirectoryName($Folder); $letter = $Folder.Substring(0, 2)
    $still = { (& $script:Io { param($l) Test-SioVolumeStill $l } $letter) }
    $chain = { param($d) (& $script:Io { param($x) Test-SioDirChain $x } $d) }
    $state = { param($x) (& $script:Io { param($y) Get-SioAttr $y } $x) }
    if ((& $chain $parent) -cne 'ok') { return (& $fail 'SRE_SAVE_PARENT_NOT_PLAIN' $false) }
    # R3-R01: no untrusted principal may delete / replace the new folder or a folder above it (parent chain ACLs, reads only)
    $pa = Test-SreParentChain $parent $user; if ($null -ne $pa) { return (& $fail $pa $false) }
    $st = & $state $Folder
    if ($st -is [int]) { return (& $fail 'SRE_SAVE_EXISTS' $false) }
    if ($st -cne 'absent') { return (& $fail 'SRE_SAVE_STATE_UNKNOWN' $false) }
    # right before the creation: volume, parent chain and "not found" once more
    if ($null -ne (& $still)) { return (& $fail 'SRE_SAVE_VOLUME_CHANGED' $false) }
    if ((& $chain $parent) -cne 'ok') { return (& $fail 'SRE_SAVE_PARENT_NOT_PLAIN' $false) }
    if ((& $state $Folder) -cne 'absent') { return (& $fail 'SRE_SAVE_EXISTS' $false) }
    $Track.Created = $true
    try { New-SrePrivateDir $Folder $user } catch { return (& $fail 'SRE_SAVE_CREATE_FAILED' $true) }
    if (((& $chain $Folder) -cne 'ok') -or (@([System.IO.Directory]::GetFileSystemEntries($Folder)).Count -ne 0)) { return (& $fail 'SRE_SAVE_NOT_NEW' $true) }
    $ow = Test-SreOwner $Folder $user; if ($null -ne $ow) { return (& $fail $ow $true) }
    $ac = Test-SreAclOf $Folder $user; if ($null -ne $ac) { return (& $fail $ac $true) }
    # the folder must really be protected (no inheritance) - always (R3-R02: no test replacement in this module)
    $pc = Test-SreProtected $Folder; if ($null -ne $pc) { return (& $fail $pc $true) }
    $enc = [System.Text.UTF8Encoding]::new($true); $plain = [System.Text.UTF8Encoding]::new($false)
    $items = [ordered]@{}
    $items[$script:ReportFileName] = [byte[]]($enc.GetPreamble() + $enc.GetBytes($ReportText))
    $items[$script:SummaryFileName] = $plain.GetBytes((ConvertTo-Json -InputObject $Summary -Depth 6))
    foreach ($n in $items.Keys) {
        $p = [System.IO.Path]::Combine($Folder, $n)
        if ($null -ne (& $still)) { return (& $fail 'SRE_SAVE_VOLUME_CHANGED' $true) }
        if ((& $chain $Folder) -cne 'ok') { return (& $fail 'SRE_SAVE_PARENT_NOT_PLAIN' $true) }
        if ((& $state $p) -cne 'absent') { return (& $fail 'SRE_SAVE_EXISTS' $true) }
        $ac = Test-SreAclOf $Folder $user; if ($null -ne $ac) { return (& $fail $ac $true) }   # before every write
        try { Write-SreNewFile $p $items[$n] } catch { return (& $fail 'SRE_SAVE_WRITE_FAILED' $true) }
        # after the write and BEFORE the read-back: volume, chain; the read-back itself goes through the I/O layer's
        # Read-SioFile (plain-file attributes, byte cap, change detection, chain again)
        if ($null -ne (& $still)) { return (& $fail 'SRE_SAVE_VOLUME_CHANGED' $true) }
        if ((& $chain $Folder) -cne 'ok') { return (& $fail 'SRE_SAVE_PARENT_NOT_PLAIN' $true) }
        $rb = & $script:Io { param($d, $nm, $mx) $e = New-SioErr; $f = Read-SioFile $d $nm $mx 'save_readback' $e; return @{ F = $f; Codes = @($e.list | ForEach-Object { $_.code }) } } $Folder $n ([long]16777216)
        if ($rb.F.State -cne 'ok') { $c = 'SRE_SAVE_READBACK_FAILED'; if (@($rb.Codes) -ccontains 'SRE_IO_FILE_ATTRIBUTES') { $c = 'SRE_SAVE_ATTRIBUTES' }; return (& $fail $c $true) }
        $back = $rb.F.Bytes; $same = ($back.Length -eq $items[$n].Length)
        if ($same) { for ($i = 0; $i -lt $back.Length; $i++) { if ($back[$i] -ne $items[$n][$i]) { $same = $false; break } } }
        if (-not $same) { return (& $fail 'SRE_SAVE_READBACK_MISMATCH' $true) }
        # R3-R01: the written file: owner = the current user, ACL without access for other principals
        $fo = Test-SreOwner $p $user; if ($null -ne $fo) { return (& $fail $fo $true) }
        $ac = Test-SreAclOf $p $user; if ($null -ne $ac) { return (& $fail $ac $true) }
        $done.Add($n)
    }
    if ($null -ne (& $still)) { return (& $fail 'SRE_SAVE_VOLUME_CHANGED' $true) }   # final volume check of the save target
    return @{ Ok = $true; Code = $null; Files = @($done); Created = $true }
}
# ---------------------------------------------------------------- entry
function Invoke-SreProductCore([hashtable]$A) {
    $script:SaveStarted = $false   # R3 review: lets the entry's last-resort catch report a possibly made folder honestly
    $res = [ordered]@{ contract = $script:ProductContract; product_version = $script:ProductVersion; privacy = 'private_local_only'
        ok = $false; state = $null; report_kind = $null; parser_run_state = 'unconfirmed'; l07_observation = $null; srumb_effect = $null
        saved = $false; save_code = $null; saved_files = @(); save_folder_created = $false; io_error_codes = @(); display_text = $null }
    $stopTxt = 'SREの評価・保存を行いませんでした。感染なし・通信なしという意味ではありません。'
    # SRE-5 (F02): non-elevated only - an elevated or unknown token stops before any input is touched
    $elev = $true; try { $elev = [bool](& $script:Io { Test-SioElevated }) } catch { $elev = $true }
    if ($elev) { $res.state = 'refused_elevated_or_unknown'; $res.display_text = ('管理者権限で実行されている（または権限を確認できない）ため、' + $stopTxt); return [pscustomobject]$res }
    # SRE-5d: no product run while any I/O test hook is set
    if (& $script:Io { Test-SioTestHookActive }) { $res.state = 'refused_test_hooks'; $res.display_text = ('試験用の機能が有効になっているため、' + $stopTxt); return [pscustomobject]$res }
    # SRE5-R3 (R06): the bound I/O / Report modules are still the files next to this module (else a safety stop, not saved)
    if (-not (Test-SreModuleBinding)) { $res.state = 'stopped_safety'; $res.io_error_codes = @('SRE_IO_MODULE_BINDING'); $res.display_text = ('SREのモジュールの参照先を確認できなかったため（理由コード：SRE_IO_MODULE_BINDING）、' + $stopTxt); return [pscustomobject]$res }
    $obs = $A.LauncherObservation
    # R2 (contract L2): an observation 'not_started' (later analysis of existing outputs) is record-only, not an observed run
    $obsKind = 'none'
    if ($null -ne $obs) { $obsKind = 'given'; $ls = $null; try { $ls = & $script:Io { param($o) Get-SioField2 $o 'l4_started' } $obs } catch { $ls = $null }; if ($ls -ceq 'not_started') { $obsKind = 'not_started' } }
    $res.l07_observation = $obsKind
    # SRE-5 (F01): the I/O layer checks the L-07 record and the observation BEFORE CR-1, the outputs, the adapter and the
    # evaluator; a mismatch or an unconfirmed run never reaches the evaluator
    $io = & $script:IoCmd -AnalysisFolder $A.AnalysisFolder -CaseFolder $A.CaseFolder -FocusStartUtc $A.FocusStartUtc -FocusEndUtc $A.FocusEndUtc -AssessResult $A.AssessResult -UserReportedSameDevice $A.UserReportedSameDevice -LauncherObservation $obs -SrumBOutcome $A.SrumBOutcome -Evaluate
    $codes = @(@($io.errors) | ForEach-Object { [string]$_.code } | Select-Object -Unique); $res.io_error_codes = $codes
    # SRE-5 (F02): stops that are never saved automatically: safety stops of the I/O layer (path, volume, attributes, changed /
    # unreadable files, hooks, elevation, module binding), R2 (security L3): an internal error of the I/O layer, L-07 record /
    # observation problems, SRUM B outcomes not handed to an evaluation
    $safety = @(& $script:Io { $script:SafetyStopCodes }) + @('SRE_IO_INTERNAL_ERROR')
    $l07Stop = @('SRE_IO_L07_RECORD_INVALID', 'SRE_IO_L07_RECORD_MISMATCH', 'SRE_IO_L07_RECORD_INCONSISTENT', 'SRE_IO_L07_OBSERVATION_MISMATCH', 'SRE_IO_L07_OBSERVATION_UNCONFIRMED', 'SRE_IO_OBSERVATION_INVALID')
    $sbStop = @('SRE_IO_SRUMB_INVALID', 'SRE_IO_SRUMB_NOT_ACQUIRED')
    if (-not $io.ok) {
        $hit = { param($set) @($codes | Where-Object { $set -ccontains $_ }).Count -gt 0 }
        if (& $hit $safety) { $res.state = 'stopped_safety'; $res.display_text = ('入力の安全性を確認できなかったため（理由コード：' + ($codes -join '、') + '）、' + $stopTxt); return [pscustomobject]$res }
        if (& $hit $l07Stop) { $res.state = 'stopped_l07'; $res.display_text = ('L4の完了記録、またはLauncherの観測を確認できない・一致しないため（理由コード：' + ($codes -join '、') + '）、' + $stopTxt); return [pscustomobject]$res }
        if (& $hit $sbStop) { $res.state = 'stopped_srumb'; $res.display_text = ('SRUM Bの取得が完了・一部のどちらでもない、または取得状態の形式が正しくないため（理由コード：' + ($codes -join '、') + '）、' + $stopTxt); return [pscustomobject]$res }
        if ($obsKind -ceq 'given') { $res.state = 'stopped_l07_unverified'; $res.display_text = ('今回のL4の観測を、L4の完了記録と照合できる前に入力の検証が失敗したため（理由コード：' + ($codes -join '、') + '）、' + $stopTxt); if ($codes -cnotcontains 'SRE_IO_L07_PARSER_FAILED_RECORDED') { return [pscustomobject]$res } }
    }
    $rep = & $script:RepCmd -IoResult $io
    if (Test-SreSynthetic $io $rep) { $res.state = 'refused_synthetic'; $res.display_text = 'SREの結果を表示・保存しませんでした（合成試験の結果です）。'; return [pscustomobject]$res }
    if (-not $rep.ok) { $res.state = 'report_contract_failed'; $res.display_text = ('SREの評価結果を作成できませんでした（契約の検証に失敗：' + ((@($rep.errors)) -join '、') + '）。感染なし・通信なしという意味ではありません。'); return [pscustomobject]$res }
    $res.report_kind = $rep.report_kind
    if ($io.ok) {
        $res.parser_run_state = [string]$io.cr1.parser_run_state
        if ($io.l07.observation -ceq 'matched') { $res.parser_run_state = $(if ($io.cr1.parser_run_state -ceq 'recorded_completed_unobserved') { 'launcher_observed_completed' } else { 'launcher_observed_completed_work_area_left' }) }
        $res.srumb_effect = [string]$io.srumb.effect
    }
    if ((-not $io.ok) -and ($codes -ccontains 'SRE_IO_L07_PARSER_FAILED_RECORDED')) { $state = 'parser_failed_recorded' }   # D3: shown, never a normal output
    elseif (-not $io.ok) { $state = 'io_failed' }
    elseif ($rep.report_kind -ceq 'not_evaluable') { $state = 'not_evaluable' }
    elseif ((@('partially_parsed') -ccontains $io.adapter.input.completeness.db_read) -or (($null -ne $io.source_state) -and ($io.source_state.sre_scope.usage_read -ceq 'some_rows_unreadable_or_unknown'))) { $state = 'evaluated_partial' }
    else { $state = 'evaluated' }
    $res.state = $state
    # the Japanese report is complete BEFORE the save (F04): the L-07 observation line and the recorded-failure line are part
    # of the report text that is saved; only the save outcome line is added afterwards (display only)
    $text = $rep.text
    if ($state -ceq 'parser_failed_recorded') { $text = $text + '【L4の完了記録】L4はParserの失敗を記録しています。正常な解析成果物として評価していません。' + "`r`n" }
    $summary = New-SreSummary $io $rep $state $res.l07_observation $res.parser_run_state
    # the save folder must not overlap the inputs (analysis output, B0 case, <case>_srum) or the WHOLE tool (the kit root:
    # <root>\srum\evaluation -> <root>; otherwise the module folder's parent)
    $toolRoot = Split-Path -Parent $PSScriptRoot; if ((Split-Path -Leaf $PSScriptRoot) -ieq 'evaluation' -and (Split-Path -Leaf $toolRoot) -ieq 'srum') { $toolRoot = Split-Path -Parent $toolRoot }
    $ex = @($A.AnalysisFolder, $PSScriptRoot, $toolRoot); if ($A.CaseFolder.Length -gt 0) { $ex += $A.CaseFolder; $ex += ($A.CaseFolder.TrimEnd('\') + '_srum') }
    $script:SaveStarted = $true
    try { $sv = Save-SrePrivate $A.SaveFolder $text $summary $ex } catch { $sv = @{ Ok = $false; Code = 'SRE_SAVE_INTERNAL_ERROR'; Files = @(); Created = $true } }   # R3-R01: never unhandled
    $res.saved = [bool]$sv.Ok; $res.save_code = $sv.Code; $res.saved_files = @($sv.Files); $res.save_folder_created = [bool]$sv.Created
    if ($sv.Ok) { $tail = '【保存】private保存：完了（2つのファイル：日本語のレポートと固定項目の要約。共有しないでください）' }
    elseif ($sv.Created) { $tail = '【保存】private保存：失敗（理由コード：' + $sv.Code + '）。保存は完了していません。保存先のフォルダに、作りかけのファイルが残っている可能性があります（削除していません。完全な保存結果として扱わないでください）。' }
    else { $tail = '【保存】private保存：失敗（理由コード：' + $sv.Code + '）。保存先には何も作成していません。この結果は保存されていません。' }
    $res.display_text = $text + $tail + "`r`n"
    $res.ok = [bool]$sv.Ok
    if (-not $sv.Ok) { $res.state = $state + '_save_failed' }
    return [pscustomobject]$res
}
function Invoke-NikkeSreProduct {
    <#
      .SYNOPSIS  Product entry for the Launcher (same NON-ELEVATED process). Evaluates the SRUM A outputs (+ optional case
                 folder, optional in-memory Assess result), returns the Japanese display text and saves it privately into
                 a NEW folder below the user profile. Result 'nikke-sre-product-result/sre5-0.1'. No judgement strength or
                 run success can be set.
      .PARAMETER LauncherObservation  In-process only: nikke_launcher_l4_observation_v1 of THIS run (L-07); omit for a
                 later analysis of existing outputs (record-only states, never "observed").
      .PARAMETER SrumBOutcome  In-process only: exactly [ordered]@{ srumb_state; srumb_acquisition_status;
                 srumb_record_protection } built by the Launcher from its own result (no other key); omit for the
                 Import-only route.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$AnalysisFolder, [string]$CaseFolder = '', [Parameter(Mandatory = $true)][string]$FocusStartUtc,
        [Parameter(Mandatory = $true)][string]$FocusEndUtc, [AllowNull()]$AssessResult = $null, [bool]$UserReportedSameDevice = $false,
        [Parameter(Mandatory = $true)][string]$SaveFolder, [AllowNull()]$LauncherObservation = $null, [AllowNull()]$SrumBOutcome = $null
    )
    $a = @{ AnalysisFolder = $AnalysisFolder; CaseFolder = $CaseFolder; FocusStartUtc = $FocusStartUtc; FocusEndUtc = $FocusEndUtc; AssessResult = $AssessResult
        UserReportedSameDevice = $UserReportedSameDevice; SaveFolder = $SaveFolder; LauncherObservation = $LauncherObservation; SrumBOutcome = $SrumBOutcome }
    # R3 internal review S-L3: an unexpected exception anywhere in the entry is never passed to the Launcher as an unhandled
    # error: a fixed safety stop (nothing more is saved; a save already reported by the core is not claimed here)
    try { return (Invoke-SreProductCore $a) }
    catch {
        $started = ($true -eq $script:SaveStarted)
        $txt = '内部のエラーのため（理由コード：SRE_PRODUCT_INTERNAL_ERROR）、SREの評価・保存を完了できませんでした。感染なし・通信なしという意味ではありません。'
        if ($started) { $txt = $txt + '保存の処理は始まっていたため、保存先のフォルダに作りかけのファイルが残っている可能性があります（削除していません。完全な保存結果として扱わないでください）。' }
        return [pscustomobject][ordered]@{ contract = $script:ProductContract; product_version = $script:ProductVersion; privacy = 'private_local_only'
            ok = $false; state = 'stopped_safety'; report_kind = $null; parser_run_state = 'unconfirmed'; l07_observation = $null; srumb_effect = $null
            saved = $false; save_code = $null; saved_files = @(); save_folder_created = $started; io_error_codes = @('SRE_PRODUCT_INTERNAL_ERROR')
            display_text = $txt }
    }
}
Export-ModuleMember -Function Invoke-NikkeSreProduct
