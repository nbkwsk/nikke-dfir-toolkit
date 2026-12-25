#Requires -Version 5.1
# NIKKE-B0-SrumPreserve.ps1 -- SRUM preservation module (EX-SRUM-01), Sprint B1 + B2 stages 1-2 + B3 stage 1 scope ONLY.
#
# Contents of this version (five groups of functions, kept apart):
#   A. PURE functions: string checks and decisions over synthetic "facts" (no file system, OS, WMI/CIM,
#      VSS, registry, network, process or privilege access). Unit-tested on the dev PC via the AST.
#   B. READ-ONLY OS functions (Get-Srum*Facts, Get-SrumCanonicalComponents, Get-SrumImportEntries,
#      Get-SrumDosDeviceTarget, Test-SrumLocationsOnDisk): gather drive/attribute/ACL/listing facts and pass
#      them to the pure decisions. NOT executed on the dev PC (EX-SRUM-01); NOT verified on Windows yet.
#      They never create, change or delete anything; any error or unknown value fails closed.
#   C. B2 stage 1 PURE record-side decisions (end of file): copy_status, shadow_cleanup, case_link_mismatch,
#      hash-list targets/exclusions, hash-list line order and self-reference refusal, over synthetic facts.
#      Same purity rules as A; unit-tested via the AST. Stage 2 adds pure helpers (write names, path budget,
#      output ACL, manifest object, JSON / hash-list text) for D.
#   D. B2 stage 2 FILE I/O for Import mode (end of file): output folder creation, .partial-* copy with SHA-256,
#      re-read and compare, rename on match, output listing, manifest and hash list, hash-list SHA-256 returned.
#      Written and statically checked only: NOT executed anywhere, NOT verified on Windows. Refuses an elevated
#      token (TOCTOU limits, see section D). Preserve mode (VSS) is refused.
#   E. B3 stage 1 PURE bootstrap preparation (end of file): expected-hash check, UTF-16LE Base64 of path strings,
#      Base64 slot check, fixed template filled with checked values only. Text only: nothing is run, the template
#      has no load / verify / run step and ends in a fixed throw. Unit-tested via the AST. Unchanged by F.
#   F. Gate 4, LIMITED to the UNELEVATED Import path (ledger row 33): two PURE text functions that turn a B3
#      Import text into the Import run text (the B3 fixed throw is replaced only on an exact match), and the
#      Import-only entry Invoke-SrumImportEntry (refuses elevation, Mode Import only, B1 checks, then the
#      unchanged Save-SrumEvidenceSet). Written and statically / unit-tested only: NOT run anywhere yet.
# Running this FILE directly still stops at the guard below before any function is defined. The only way to
# use the functions is the Import run text (section F): it reads the module once as bytes, checks their
# SHA-256, decodes the same bytes, parses them and defines only the allowlisted function definitions; the
# top level (including this guard) is never executed. Preserve, VSS, elevation, UAC, the L4 launcher and
# <case>_srum_verification.txt are NOT implemented here (privileged Preserve is deferred, ledger row 32).
#
# Sources: SRUM design v0.4 r1 sec. 4 (case id, ACL), sec. 5.3 (arguments / paths / Import);
#          sec. 2.1, 3.3, 4.1, 4.2 (B2 records);
#          v0.2 sec. 5.1 (file name allowlist); docs/plan/SRUM_Implementation_Plan_v0.1.md sec. 4.3 (B1, B2);
#          collector/NIKKE-B0-Collect.ps1 rc2 (Test-LocalReadyDrive, Check-NoReparse, Test-CaseAcl) as reference.
#
# A string-level "Ok" from the pure path checks is never a complete safety decision on its own; the on-disk
# checks (type B) are required, and they are point-in-time only; B2 file I/O (section D) re-checks paths
# point-in-time only as well and does NOT open files through verified safe handles.

Set-StrictMode -Version 2.0

throw 'NIKKE-B0-SrumPreserve: no entry point in this build (B1 validation, B2 decision, B2 file I/O and B3 bootstrap-text functions only). Nothing was done.'

function New-SrumResult([bool]$Ok, [string]$Code, $Value) {
    # Fixed result shape. Failure codes are fixed strings; the rejected input is never echoed back.
    return [pscustomobject]@{ Ok = $Ok; Code = $Code; Value = $Value }
}

function Test-SrumMode($Mode) {
    # v0.4 sec. 5.3: only Preserve or Import, exact (case-sensitive) match. Cleanup was abolished (SR-01).
    if ($null -eq $Mode -or -not ($Mode -is [string])) { return (New-SrumResult $false 'MODE_MISSING' $null) }
    if ($Mode -ceq 'Preserve') { return (New-SrumResult $true 'OK' 'Preserve') }
    if ($Mode -ceq 'Import') { return (New-SrumResult $true 'OK' 'Import') }
    if ($Mode -ieq 'Cleanup') { return (New-SrumResult $false 'MODE_CLEANUP_ABOLISHED' $null) }
    return (New-SrumResult $false 'MODE_NOT_ALLOWED' $null)
}

function Test-SrumCaseId($Name) {
    # v0.4 sec. 4: b0_case_id format.
    if ($null -eq $Name -or -not ($Name -is [string])) { return (New-SrumResult $false 'CASEID_MISSING' $null) }
    if ($Name -cmatch '^NIKKE_B0_\d{8}T\d{6}Z_[0-9a-f]{8}$') { return (New-SrumResult $true 'OK' $Name) }
    return (New-SrumResult $false 'CASEID_FORMAT' $null)
}

function Test-SrumPathSyntax($Path) {
    # String-only syntax check for a user-supplied local folder path (v0.4 sec. 5.3).
    # Accepts only "X:\segment\segment..." with no relative, device, UNC or ambiguous forms.
    # This does NOT prove the path is local/fixed/non-reparse; see the header for what is left to B1.
    if ($null -eq $Path -or -not ($Path -is [string]) -or $Path.Length -eq 0 -or $Path.Trim().Length -eq 0) {
        return (New-SrumResult $false 'PATH_EMPTY' $null)
    }
    if ($Path.StartsWith('\\?\') -or $Path.StartsWith('\\.\') -or $Path.StartsWith('\??\') -or
        $Path.StartsWith('//?/') -or $Path.StartsWith('//./')) {
        return (New-SrumResult $false 'PATH_DEVICE' $null)
    }
    if ($Path.Length -ge 2 -and (($Path[0] -eq '\' -or $Path[0] -eq '/') -and ($Path[1] -eq '\' -or $Path[1] -eq '/'))) {
        return (New-SrumResult $false 'PATH_UNC' $null)
    }
    foreach ($ch in $Path.ToCharArray()) {
        if ([int]$ch -lt 32 -or [int]$ch -eq 127) { return (New-SrumResult $false 'PATH_INVALID_CHAR' $null) }
    }
    if ($Path.IndexOfAny([char[]]@('<', '>', '"', '|', '?', '*')) -ge 0) {
        return (New-SrumResult $false 'PATH_INVALID_CHAR' $null)
    }
    if ($Path.IndexOf('/') -ge 0) { return (New-SrumResult $false 'PATH_FORWARD_SLASH' $null) }
    if ($Path -cnotmatch '^[A-Za-z]:\\') { return (New-SrumResult $false 'PATH_NOT_ABSOLUTE_DRIVE' $null) }
    if ($Path.IndexOf(':', 2) -ge 0) { return (New-SrumResult $false 'PATH_COLON' $null) }
    # Conservative length limit: .NET Framework (Windows PowerShell 5.1) directory paths stay below 248 chars.
    if ($Path.Length -ge 248) { return (New-SrumResult $false 'PATH_TOO_LONG' $null) }
    $rest = $Path.Substring(3)
    if ($rest.Length -eq 0) { return (New-SrumResult $true 'OK' $Path) }   # drive root, e.g. "D:\"
    if ($rest.EndsWith('\')) { $rest = $rest.Substring(0, $rest.Length - 1) }
    foreach ($seg in $rest.Split('\')) {
        if ($seg.Length -eq 0) { return (New-SrumResult $false 'PATH_EMPTY_SEGMENT' $null) }
        if ($seg -eq '.' -or $seg -eq '..') { return (New-SrumResult $false 'PATH_DOT_SEGMENT' $null) }
        if ($seg.EndsWith('.') -or $seg.EndsWith(' ') -or $seg.StartsWith(' ')) {
            return (New-SrumResult $false 'PATH_SEGMENT_EDGE' $null)
        }
        $stem = $seg.Split('.')[0]
        # Reserved device names, incl. superscript digits 1-3 (U+00B9, U+00B2, U+00B3) and CONIN$/CONOUT$.
        if ($stem -imatch '^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³])$') {
            return (New-SrumResult $false 'PATH_RESERVED_NAME' $null)
        }
    }
    return (New-SrumResult $true 'OK' ($Path.Substring(0, 3) + $rest))
}

function Get-SrumLeafName([string]$NormalizedPath) {
    # Last segment of a path already accepted by Test-SrumPathSyntax ('' for a drive root).
    if ($NormalizedPath.Length -le 3) { return '' }
    $i = $NormalizedPath.LastIndexOf('\')
    return $NormalizedPath.Substring($i + 1)
}

function Test-SrumPathAtOrBelow([string]$Child, [string]$Parent) {
    # String containment of two normalized paths (ordinal, case-insensitive). Not junction/8.3 aware.
    if ($Child.Equals($Parent, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $p = $Parent
    if (-not $p.EndsWith('\')) { $p = $p + '\' }
    return $Child.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)
}

function Test-SrumCaseFolderSyntax($CaseFolder) {
    # Path syntax + the leaf must be a valid b0_case_id (v0.4 sec. 4 / 5.3).
    $p = Test-SrumPathSyntax $CaseFolder
    if (-not $p.Ok) { return (New-SrumResult $false ('CASEFOLDER_' + $p.Code) $null) }
    $leaf = Get-SrumLeafName $p.Value
    if ($leaf.Length -eq 0) { return (New-SrumResult $false 'CASEFOLDER_IS_ROOT' $null) }
    $id = Test-SrumCaseId $leaf
    if (-not $id.Ok) { return (New-SrumResult $false 'CASEFOLDER_CASEID_FORMAT' $null) }
    return (New-SrumResult $true 'OK' $p.Value)
}

function Get-SrumOutputFolder($CaseFolder) {
    # v0.4 sec. 5.3: the output folder is never an argument; it is always "<CaseFolder>_srum".
    $c = Test-SrumCaseFolderSyntax $CaseFolder
    if (-not $c.Ok) { return $c }
    # The derived path must itself satisfy the same syntax/length limits (B1-R02). Paths of files inside
    # the output folder are checked in B1 remaining work.
    $o = Test-SrumPathSyntax ($c.Value + '_srum')
    if (-not $o.Ok) { return (New-SrumResult $false ('OUTPUT_' + $o.Code) $null) }
    return (New-SrumResult $true 'OK' $o.Value)
}

function Test-SrumImportFolderSyntax($ImportFolder, $CaseFolder) {
    # v0.4 sec. 5.3: ImportFolder must not be the case folder, inside it, or inside "<case>_srum".
    $i = Test-SrumPathSyntax $ImportFolder
    if (-not $i.Ok) { return (New-SrumResult $false ('IMPORTFOLDER_' + $i.Code) $null) }
    $c = Test-SrumCaseFolderSyntax $CaseFolder
    if (-not $c.Ok) { return $c }
    if (Test-SrumPathAtOrBelow $i.Value $c.Value) { return (New-SrumResult $false 'IMPORTFOLDER_IN_CASE' $null) }
    if (Test-SrumPathAtOrBelow $i.Value ($c.Value + '_srum')) { return (New-SrumResult $false 'IMPORTFOLDER_IN_SRUM_OUTPUT' $null) }
    return (New-SrumResult $true 'OK' $i.Value)
}

function Test-SrumImportFileName($Name) {
    # File name allowlist (v0.2 sec. 5.1): SRUDB.dat, SRU.chk, SRU.log, SRU*.log, SRUtmp.log, SRU*.jrs, SRUDB.jfm.
    # "*" is interpreted narrowly as letters/digits only. A bare name only: no separators, no stream (":").
    if ($null -eq $Name -or -not ($Name -is [string]) -or $Name.Length -eq 0) { return (New-SrumResult $false 'IMPORTNAME_EMPTY' $null) }
    if ($Name.IndexOfAny([char[]]@('\', '/', ':')) -ge 0) { return (New-SrumResult $false 'IMPORTNAME_NOT_BARE' $null) }
    $allowed = @('^SRUDB\.dat$', '^SRU\.chk$', '^SRU[A-Za-z0-9]*\.log$', '^SRU[A-Za-z0-9]*\.jrs$', '^SRUDB\.jfm$')
    foreach ($re in $allowed) {
        if ($Name -imatch $re) { return (New-SrumResult $true 'OK' $Name) }
    }
    return (New-SrumResult $false 'IMPORTNAME_NOT_ALLOWED' $null)
}

function Select-SrumImportEntries($Entries) {
    # File-system-independent selection over already-enumerated entries {Name; Kind}. Kind must be one of
    # 'File', 'Directory', 'Other' (how Kind is determined from the real file system is B1 remaining work).
    # Directories are never descended into (no recursion); only Kind 'File' with an allowlisted name is kept.
    $keep = [System.Collections.Generic.List[string]]::new()
    $skipped = [System.Collections.Generic.List[string]]::new()
    foreach ($e in @($Entries)) {
        if ($null -eq $e) { $skipped.Add('IMPORT_SKIP_INVALID_ENTRY'); continue }
        $names = @(foreach ($pp in $e.PSObject.Properties) { $pp.Name })
        if (($names -notcontains 'Name') -or ($names -notcontains 'Kind')) { $skipped.Add('IMPORT_SKIP_INVALID_ENTRY'); continue }
        if ($e.Kind -ceq 'Directory') { $skipped.Add('IMPORT_SKIP_DIRECTORY'); continue }
        if ($e.Kind -cne 'File') { $skipped.Add('IMPORT_SKIP_NOT_REGULAR'); continue }
        $n = Test-SrumImportFileName $e.Name
        if (-not $n.Ok) { $skipped.Add('IMPORT_SKIP_NAME'); continue }
        $keep.Add($n.Value)
    }
    return [pscustomobject]@{ Selected = @($keep.ToArray()); SkippedCodes = @($skipped.ToArray()) }
}

function Test-SrumArgumentSet($Bound) {
    # v0.4 sec. 5.3 argument allowlist: -Mode Preserve|Import, -CaseFolder, -ImportFolder (Import only).
    # No other argument, and the output folder is derived, never supplied.
    if ($null -eq $Bound -or -not ($Bound -is [System.Collections.IDictionary])) { return (New-SrumResult $false 'ARG_INVALID' $null) }
    foreach ($k in @($Bound.Keys)) {
        if (-not ($k -is [string]) -or (@('Mode', 'CaseFolder', 'ImportFolder') -cnotcontains $k)) {
            return (New-SrumResult $false 'ARG_UNKNOWN' $null)
        }
    }
    if (-not $Bound.Contains('Mode')) { return (New-SrumResult $false 'MODE_MISSING' $null) }
    $m = Test-SrumMode $Bound['Mode']
    if (-not $m.Ok) { return $m }
    if (-not $Bound.Contains('CaseFolder')) { return (New-SrumResult $false 'CASEFOLDER_MISSING' $null) }
    $out = Get-SrumOutputFolder $Bound['CaseFolder']
    if (-not $out.Ok) { return $out }
    $case = (Test-SrumCaseFolderSyntax $Bound['CaseFolder']).Value
    $import = $null
    if ($m.Value -ceq 'Import') {
        if (-not $Bound.Contains('ImportFolder')) { return (New-SrumResult $false 'IMPORTFOLDER_MISSING' $null) }
        $i = Test-SrumImportFolderSyntax $Bound['ImportFolder'] $Bound['CaseFolder']
        if (-not $i.Ok) { return $i }
        $import = $i.Value
    } elseif ($Bound.Contains('ImportFolder')) {
        return (New-SrumResult $false 'IMPORTFOLDER_NOT_ALLOWED' $null)
    }
    return (New-SrumResult $true 'OK' ([pscustomobject]@{ Mode = $m.Value; CaseFolder = $case; ImportFolder = $import; OutputFolder = $out.Value }))
}

# ======================================================================================================
# A (continued). PURE decisions over facts. Facts are plain objects produced by the type-B functions below
# (or synthetic objects in unit tests). Missing or unexpected values always fail closed.
# ======================================================================================================

function Get-SrumFact($Facts, [string]$Name) {
    # Value of a property of a facts object, or $null when the object or the property is missing.
    if ($null -eq $Facts) { return $null }
    $p = $Facts.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Get-SrumEntryKind($Attributes) {
    # File attribute bits -> 'File' | 'Directory' | 'Other'. Reparse points (0x400) and devices (0x40) are
    # never 'File' or 'Directory'. Anything that is not an int (unknown) is 'Other'.
    if (-not ($Attributes -is [int])) { return 'Other' }
    if (($Attributes -band 0x400) -ne 0 -or ($Attributes -band 0x40) -ne 0) { return 'Other' }
    if (($Attributes -band 0x10) -ne 0) { return 'Directory' }
    return 'File'
}

function Test-SrumDriveFacts($Facts) {
    # Facts: DriveType (string), IsReady (bool), DriveFormat (string), DosDevice (QueryDosDevice target).
    # Only a ready Fixed/Removable NTFS/ReFS drive whose letter maps to "\Device\HarddiskVolumeN" passes.
    # SUBST letters map to "\??\..." (N-3); network/mapped letters are not Fixed/Removable or map to a
    # redirector; an unknown device target is a failure, never "not SUBST".
    $type = Get-SrumFact $Facts 'DriveType'
    if (-not ($type -is [string]) -or (@('Fixed', 'Removable') -cnotcontains $type)) { return (New-SrumResult $false 'DRIVE_NOT_FIXED_OR_REMOVABLE' $null) }
    $ready = Get-SrumFact $Facts 'IsReady'
    if (-not (($ready -is [bool]) -and $ready)) { return (New-SrumResult $false 'DRIVE_NOT_READY' $null) }
    $fmt = Get-SrumFact $Facts 'DriveFormat'
    if (-not ($fmt -is [string]) -or -not (($fmt -ieq 'NTFS') -or ($fmt -ieq 'ReFS'))) { return (New-SrumResult $false 'DRIVE_FS_NOT_NTFS_REFS' $null) }
    $dev = Get-SrumFact $Facts 'DosDevice'
    if (-not ($dev -is [string]) -or $dev.Length -eq 0) { return (New-SrumResult $false 'DRIVE_DEVICE_UNKNOWN' $null) }
    if ($dev.StartsWith('\??\')) { return (New-SrumResult $false 'DRIVE_SUBST' $null) }
    if ($dev -cnotmatch '^\\Device\\HarddiskVolume[0-9]+$') { return (New-SrumResult $false 'DRIVE_DEVICE_NOT_VOLUME' $null) }
    return (New-SrumResult $true 'OK' $dev)
}

function Test-SrumComponentIdentity($Requested, $Actual) {
    # B1-R03: a listing hit is accepted only if its real name IS the requested segment (ordinal, ignoring
    # letter case as NTFS/ReFS do). An 8.3 short name never equals the long name it matched, so short-name
    # spellings are refused instead of being "resolved"; any other mismatch is refused too.
    if (-not ($Requested -is [string]) -or -not ($Actual -is [string]) -or $Requested.Length -eq 0 -or $Actual.Length -eq 0) {
        return (New-SrumResult $false 'PATH_COMPONENT_IDENTITY' $null)
    }
    if ([string]::Equals($Requested, $Actual, [StringComparison]::OrdinalIgnoreCase)) { return (New-SrumResult $true 'OK' $Actual) }
    return (New-SrumResult $false 'PATH_COMPONENT_IDENTITY' $null)
}

function Test-SrumComponentFacts($Components, [string]$Purpose) {
    # Per path segment (below the drive root): Name, Exists (bool), Attributes (int), Ambiguous (bool),
    # NameMatches (bool, from Test-SrumComponentIdentity; required to be $true for every existing segment).
    # Purpose 'Existing': every segment exists, is a directory and is not a reparse point.
    # Purpose 'NewLeaf' : same for all but the last segment; the last segment must NOT exist yet.
    if (@('Existing', 'NewLeaf') -cnotcontains $Purpose) { return (New-SrumResult $false 'ARG_INVALID' $null) }
    $list = @($Components)
    if ($list.Count -eq 0) { return (New-SrumResult $false 'PATH_NO_COMPONENTS' $null) }
    for ($i = 0; $i -lt $list.Count; $i++) {
        $c = $list[$i]
        $isLast = ($i -eq ($list.Count - 1))
        if ((Get-SrumFact $c 'Ambiguous') -eq $true) { return (New-SrumResult $false 'PATH_COMPONENT_AMBIGUOUS' $null) }
        $exists = Get-SrumFact $c 'Exists'
        if (-not ($exists -is [bool])) { return (New-SrumResult $false 'PATH_COMPONENT_UNKNOWN' $null) }
        if (-not $exists) {
            if ($isLast -and $Purpose -ceq 'NewLeaf') { continue }
            return (New-SrumResult $false 'PATH_NOT_FOUND' $null)
        }
        if ($isLast -and $Purpose -ceq 'NewLeaf') { return (New-SrumResult $false 'OUTPUT_EXISTS' $null) }
        if ((Get-SrumFact $c 'NameMatches') -ne $true -or -not ((Get-SrumFact $c 'NameMatches') -is [bool])) {
            return (New-SrumResult $false 'PATH_COMPONENT_IDENTITY' $null)
        }
        $attrs = Get-SrumFact $c 'Attributes'
        if (-not ($attrs -is [int])) { return (New-SrumResult $false 'PATH_COMPONENT_UNKNOWN' $null) }
        if (($attrs -band 0x400) -ne 0) { return (New-SrumResult $false 'PATH_REPARSE_POINT' $null) }
        if (($attrs -band 0x10) -eq 0) { return (New-SrumResult $false 'PATH_NOT_DIRECTORY' $null) }
    }
    return (New-SrumResult $true 'OK' $null)
}

function Join-SrumCanonicalPath($Root, $Components) {
    # "X:\" + canonical segment names (as returned by the file system: long names, real letter case).
    if (-not ($Root -is [string]) -or $Root -cnotmatch '^[A-Z]:\\$') { return (New-SrumResult $false 'PATH_COMPONENT_UNKNOWN' $null) }
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @($Components)) {
        $n = Get-SrumFact $c 'Name'
        if (-not ($n -is [string]) -or $n.Length -eq 0) { return (New-SrumResult $false 'PATH_COMPONENT_UNKNOWN' $null) }
        $names.Add($n)
    }
    return (New-SrumResult $true 'OK' ($Root + ($names.ToArray() -join '\')))
}

function Test-SrumCaseFilesFacts($Facts) {
    # Facts: SummaryAttributes, PrivateAttributes, IndexAttributes (int, or $null when absent/unknown).
    # SUMMARY_SAFE_TO_SHARE.json and private\case_index_sha256.txt must be regular files; private a directory.
    $s = Get-SrumFact $Facts 'SummaryAttributes'
    if (-not ($s -is [int])) { return (New-SrumResult $false 'CASE_SUMMARY_MISSING' $null) }
    if ((Get-SrumEntryKind $s) -cne 'File') { return (New-SrumResult $false 'CASE_SUMMARY_NOT_REGULAR' $null) }
    $p = Get-SrumFact $Facts 'PrivateAttributes'
    if (-not ($p -is [int])) { return (New-SrumResult $false 'CASE_PRIVATE_MISSING' $null) }
    if ((Get-SrumEntryKind $p) -cne 'Directory') { return (New-SrumResult $false 'CASE_PRIVATE_NOT_DIRECTORY' $null) }
    $x = Get-SrumFact $Facts 'IndexAttributes'
    if (-not ($x -is [int])) { return (New-SrumResult $false 'CASE_INDEX_MISSING' $null) }
    if ((Get-SrumEntryKind $x) -cne 'File') { return (New-SrumResult $false 'CASE_INDEX_NOT_REGULAR' $null) }
    return (New-SrumResult $true 'OK' $null)
}

function Test-SrumCaseAclFacts($Facts) {
    # v0.4 sec. 4 / collector Test-CaseAcl: protected DACL with exactly three explicit, non-inherited
    # FullControl Allow rules (ContainerInherit+ObjectInherit, no propagation flags) for the case owner,
    # SYSTEM and Administrators. The owner SID comes from the case ACL (never from input) and is returned.
    $owner = Get-SrumFact $Facts 'OwnerSid'
    if (-not ($owner -is [string]) -or $owner -cnotmatch '^S-1-[0-9]+(-[0-9]+)+$') { return (New-SrumResult $false 'ACL_OWNER_UNKNOWN' $null) }
    if ($owner -ceq 'S-1-5-18' -or $owner -ceq 'S-1-5-32-544') { return (New-SrumResult $false 'ACL_OWNER_NOT_USER' $null) }
    $prot = Get-SrumFact $Facts 'Protected'
    if (-not (($prot -is [bool]) -and $prot)) { return (New-SrumResult $false 'ACL_NOT_PROTECTED' $null) }
    $want = @($owner, 'S-1-5-18', 'S-1-5-32-544')
    $rules = @(Get-SrumFact $Facts 'Rules')
    if ($rules.Count -ne 3) { return (New-SrumResult $false 'ACL_RULE_SET' $null) }
    $seen = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $rules) {
        $sid = Get-SrumFact $r 'Sid'
        $inh = Get-SrumFact $r 'IsInherited'
        if (-not ($sid -is [string]) -or ($want -cnotcontains $sid) -or $seen.Contains($sid)) { return (New-SrumResult $false 'ACL_RULE_SET' $null) }
        if (-not ($inh -is [bool]) -or $inh) { return (New-SrumResult $false 'ACL_RULE_SET' $null) }
        if ((Get-SrumFact $r 'AccessControlType') -cne 'Allow') { return (New-SrumResult $false 'ACL_RULE_SET' $null) }
        if ((Get-SrumFact $r 'FileSystemRights') -cne 'FullControl') { return (New-SrumResult $false 'ACL_RULE_SET' $null) }
        if ((Get-SrumFact $r 'InheritanceFlags') -cne 'ContainerInherit, ObjectInherit') { return (New-SrumResult $false 'ACL_RULE_SET' $null) }
        if ((Get-SrumFact $r 'PropagationFlags') -cne 'None') { return (New-SrumResult $false 'ACL_RULE_SET' $null) }
        $seen.Add($sid)
    }
    return (New-SrumResult $true 'OK' $owner)
}

function Test-SrumOutputPathBudget($CaseFolder, $ExtraFileNames) {
    # The fixed output folder "<CaseFolder>_srum" (< 248 chars, see Get-SrumOutputFolder), the fixed files
    # inside it and the launcher's "<CaseFolder>_srum_verification.txt" must stay below 260 chars.
    # ExtraFileNames: allowlisted SRUM file names (e.g. the Import selection) placed under srum_files\.
    # B2 must re-check with its real temporary (.partial-*) names.
    $o = Get-SrumOutputFolder $CaseFolder
    if (-not $o.Ok) { return $o }
    $children = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @('srum_manifest.json', 'srum_index_sha256.txt', 'vss_intent.json', 'vss_created.json', 'vss_deleted.json',
            'srum_files\SRUDB.dat', 'srum_files\SRUDB.jfm', 'srum_files\SRU.chk', 'srum_files\SRUtmp.log')) { $children.Add($n) }
    foreach ($e in @($ExtraFileNames)) {
        if ($null -eq $e) { continue }
        $v = Test-SrumImportFileName $e
        if (-not $v.Ok) { return (New-SrumResult $false 'ARG_INVALID' $null) }
        $children.Add('srum_files\' + $v.Value)
    }
    foreach ($c in $children) {
        if (($o.Value + '\' + $c).Length -ge 260) { return (New-SrumResult $false 'OUTPUT_CHILD_PATH_TOO_LONG' $null) }
    }
    $case = (Test-SrumCaseFolderSyntax $CaseFolder).Value
    if (($case + '_srum_verification.txt').Length -ge 260) { return (New-SrumResult $false 'VERIFICATION_PATH_TOO_LONG' $null) }
    return (New-SrumResult $true 'OK' $o.Value)
}

function Test-SrumImportLocationFacts($Facts) {
    # Containment on CANONICAL paths (long names, no reparse component, SUBST already refused), plus a
    # refusal when the case and the import folder are on the same volume under two different letters.
    $case = Get-SrumFact $Facts 'CaseCanonical'
    $imp = Get-SrumFact $Facts 'ImportCanonical'
    $cdev = Get-SrumFact $Facts 'CaseDevice'
    $idev = Get-SrumFact $Facts 'ImportDevice'
    foreach ($v in @($case, $imp, $cdev, $idev)) {
        if (-not ($v -is [string]) -or $v.Length -eq 0) { return (New-SrumResult $false 'IMPORT_LOCATION_UNKNOWN' $null) }
    }
    if ($case.Length -lt 4 -or $imp.Length -lt 3) { return (New-SrumResult $false 'IMPORT_LOCATION_UNKNOWN' $null) }
    if (Test-SrumPathAtOrBelow $imp $case) { return (New-SrumResult $false 'IMPORTFOLDER_IN_CASE' $null) }
    if (Test-SrumPathAtOrBelow $imp ($case + '_srum')) { return (New-SrumResult $false 'IMPORTFOLDER_IN_SRUM_OUTPUT' $null) }
    if (($cdev -ceq $idev) -and -not ($case.Substring(0, 1) -ieq $imp.Substring(0, 1))) { return (New-SrumResult $false 'IMPORT_VOLUME_ALIAS' $null) }
    return (New-SrumResult $true 'OK' $imp)
}

# ======================================================================================================
# B. READ-ONLY OS FACT GATHERING. Not pure. NOT executed on the dev PC (EX-SRUM-01) and NOT yet verified on
# Windows. Nothing here creates, changes or deletes anything. Only Test-SrumLocationsOnDisk is meant to be
# called (by a future entry point); it catches every error and fails closed.
# ======================================================================================================

function Get-SrumDosDeviceTarget([string]$DriveLetterColon) {
    # N-3: QueryDosDevice("X:") from kernel32 (no privilege, read-only, local). A volume letter maps to
    # "\Device\HarddiskVolumeN", a SUBST letter to "\??\...". Returns $null when unavailable (for example
    # Add-Type refused under constrained language mode); the caller treats $null as unknown = failure.
    if ($DriveLetterColon -cnotmatch '^[A-Za-z]:$') { return $null }
    try {
        if (-not ('NikkeSrum.DosDevice' -as [type])) {
            Add-Type -Namespace 'NikkeSrum' -Name 'DosDevice' -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
public static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);
'@
        }
        $sb = New-Object System.Text.StringBuilder 1024
        $n = [NikkeSrum.DosDevice]::QueryDosDevice($DriveLetterColon, $sb, $sb.Capacity)
        if ($n -eq 0) { return $null }
        return $sb.ToString()
    } catch { return $null }
}

function Get-SrumDriveFacts([string]$NormalizedPath) {
    # Drive facts for "X:\...". Like collector rc2 Test-LocalReadyDrive, IsReady/DriveFormat and the device
    # target are only queried for Fixed/Removable drives (a network drive is never queried).
    $root = $NormalizedPath.Substring(0, 3)
    $d = [IO.DriveInfo]::new($root)
    $type = [string]$d.DriveType
    $ready = $false; $fmt = $null; $dev = $null
    if (@('Fixed', 'Removable') -contains $type) {
        $ready = [bool]$d.IsReady
        if ($ready) { $fmt = [string]$d.DriveFormat }
        $dev = Get-SrumDosDeviceTarget $root.Substring(0, 2)
    }
    return [pscustomobject]@{ DriveType = $type; IsReady = $ready; DriveFormat = $fmt; DosDevice = $dev }
}

function Get-SrumCanonicalComponents([string]$NormalizedPath) {
    # Walks the path one segment at a time by listing the parent with the segment as the search pattern.
    # A hit is used only when Test-SrumComponentIdentity confirms its real name IS the requested segment
    # (B1-R03): pattern matches on 8.3 short names or other spellings are recorded as NameMatches=$false
    # (refused by Test-SrumComponentFacts) and the walk stops there. The walk also stops at the first missing,
    # ambiguous or reparse-point segment and never descends through a reparse point.
    $root = $NormalizedPath.Substring(0, 3).ToUpperInvariant()
    $list = [System.Collections.Generic.List[object]]::new()
    $cur = $root
    $stop = $false
    if ($NormalizedPath.Length -gt 3) {
        foreach ($seg in $NormalizedPath.Substring(3).Split('\')) {
            if ($stop) { $list.Add([pscustomobject]@{ Name = $seg; Exists = $false; Attributes = $null; Ambiguous = $false; NameMatches = $false }); continue }
            $hits = @([IO.DirectoryInfo]::new($cur).GetFileSystemInfos($seg))
            if ($hits.Count -eq 0) {
                $list.Add([pscustomobject]@{ Name = $seg; Exists = $false; Attributes = $null; Ambiguous = $false; NameMatches = $false }); $stop = $true; continue
            }
            if ($hits.Count -gt 1) {
                $list.Add([pscustomobject]@{ Name = $seg; Exists = $true; Attributes = $null; Ambiguous = $true; NameMatches = $false }); break
            }
            $attrs = [int]$hits[0].Attributes
            $id = Test-SrumComponentIdentity $seg ([string]$hits[0].Name)
            if (-not $id.Ok) {
                $list.Add([pscustomobject]@{ Name = $seg; Exists = $true; Attributes = $attrs; Ambiguous = $false; NameMatches = $false }); break
            }
            $list.Add([pscustomobject]@{ Name = $id.Value; Exists = $true; Attributes = $attrs; Ambiguous = $false; NameMatches = $true })
            if (($attrs -band 0x400) -ne 0) { break }
            $cur = [IO.Path]::Combine($cur, $id.Value)
        }
    }
    return [pscustomobject]@{ Root = $root; Components = @($list.ToArray()) }
}

function Get-SrumCaseFilesFacts([string]$CaseCanonical) {
    # Attributes of the required case files, or $null when the item does not exist / cannot be seen.
    $summary = [IO.Path]::Combine($CaseCanonical, 'SUMMARY_SAFE_TO_SHARE.json')
    $private = [IO.Path]::Combine($CaseCanonical, 'private')
    $index = [IO.Path]::Combine($private, 'case_index_sha256.txt')
    $out = @{}
    foreach ($pair in @(@('SummaryAttributes', $summary), @('PrivateAttributes', $private), @('IndexAttributes', $index))) {
        $p = $pair[1]
        if ([IO.File]::Exists($p) -or [IO.Directory]::Exists($p)) { $out[$pair[0]] = [int][IO.File]::GetAttributes($p) } else { $out[$pair[0]] = $null }
    }
    return [pscustomobject]@{ SummaryAttributes = $out['SummaryAttributes']; PrivateAttributes = $out['PrivateAttributes']; IndexAttributes = $out['IndexAttributes'] }
}

function Get-SrumCaseAclFacts([string]$CaseCanonical) {
    # Reads (never changes) the case folder's owner and explicit/inherited access rules.
    $sec = [IO.Directory]::GetAccessControl($CaseCanonical)
    $owner = $sec.GetOwner([Security.Principal.SecurityIdentifier])
    $rules = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $sec.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $rules.Add([pscustomobject]@{
                Sid = [string]$r.IdentityReference.Value; IsInherited = [bool]$r.IsInherited
                AccessControlType = [string]$r.AccessControlType; FileSystemRights = [string]$r.FileSystemRights
                InheritanceFlags = [string]$r.InheritanceFlags; PropagationFlags = [string]$r.PropagationFlags
            })
    }
    $ownerSid = $null
    if ($null -ne $owner) { $ownerSid = [string]$owner.Value }
    return [pscustomobject]@{ OwnerSid = $ownerSid; Protected = [bool]$sec.AreAccessRulesProtected; Rules = @($rules.ToArray()) }
}

function Get-SrumImportEntries([string]$ImportCanonical) {
    # Top-level listing only (no recursion). Each entry -> {Name; Kind} for Select-SrumImportEntries.
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($i in [IO.DirectoryInfo]::new($ImportCanonical).GetFileSystemInfos()) {
        $entries.Add([pscustomobject]@{ Name = [string]$i.Name; Kind = (Get-SrumEntryKind ([int]$i.Attributes)) })
    }
    return @($entries.ToArray())
}

function Test-SrumLocationsOnDisk($Validated) {
    # On-disk B1 checks for the value returned by Test-SrumArgumentSet. Read-only; makes no folder or file.
    # Returns canonical paths, the case owner SID (from the ACL) and the Import selection for later steps.
    try {
        $mode = Get-SrumFact $Validated 'Mode'
        $caseIn = Get-SrumFact $Validated 'CaseFolder'
        if (-not ($mode -is [string]) -or -not ($caseIn -is [string])) { return (New-SrumResult $false 'ARG_INVALID' $null) }
        $syn = Test-SrumCaseFolderSyntax $caseIn
        if (-not $syn.Ok) { return $syn }

        $caseDrive = Get-SrumDriveFacts $syn.Value
        $d = Test-SrumDriveFacts $caseDrive
        if (-not $d.Ok) { return (New-SrumResult $false ('CASE_' + $d.Code) $null) }
        $cc = Get-SrumCanonicalComponents $syn.Value
        $r = Test-SrumComponentFacts $cc.Components 'Existing'
        if (-not $r.Ok) { return (New-SrumResult $false ('CASEFOLDER_' + $r.Code) $null) }
        $j = Join-SrumCanonicalPath $cc.Root $cc.Components
        if (-not $j.Ok) { return $j }
        $canon = Test-SrumCaseFolderSyntax $j.Value
        if (-not $canon.Ok) { return $canon }
        $case = $canon.Value

        $f = Test-SrumCaseFilesFacts (Get-SrumCaseFilesFacts $case)
        if (-not $f.Ok) { return $f }
        $acl = Test-SrumCaseAclFacts (Get-SrumCaseAclFacts $case)
        if (-not $acl.Ok) { return $acl }

        $out = $case + '_srum'
        $oc = Get-SrumCanonicalComponents $out
        $o = Test-SrumComponentFacts $oc.Components 'NewLeaf'
        if (-not $o.Ok) {
            if ($o.Code -ceq 'OUTPUT_EXISTS') { return $o }
            return (New-SrumResult $false ('OUTPUT_' + $o.Code) $null)
        }
        $b = Test-SrumOutputPathBudget $case $null
        if (-not $b.Ok) { return $b }

        $importCanon = $null; $files = @(); $skipped = @()
        if ($mode -ceq 'Import') {
            $impIn = Get-SrumFact $Validated 'ImportFolder'
            $isyn = Test-SrumImportFolderSyntax $impIn $case
            if (-not $isyn.Ok) { return $isyn }
            $impDrive = Get-SrumDriveFacts $isyn.Value
            $id = Test-SrumDriveFacts $impDrive
            if (-not $id.Ok) { return (New-SrumResult $false ('IMPORT_' + $id.Code) $null) }
            $ic = Get-SrumCanonicalComponents $isyn.Value
            $ir = Test-SrumComponentFacts $ic.Components 'Existing'
            if (-not $ir.Ok) { return (New-SrumResult $false ('IMPORTFOLDER_' + $ir.Code) $null) }
            $ij = Join-SrumCanonicalPath $ic.Root $ic.Components
            if (-not $ij.Ok) { return $ij }
            $loc = Test-SrumImportLocationFacts ([pscustomobject]@{ CaseCanonical = $case; ImportCanonical = $ij.Value; CaseDevice = $d.Value; ImportDevice = $id.Value })
            if (-not $loc.Ok) { return $loc }
            $sel = Select-SrumImportEntries (Get-SrumImportEntries $ij.Value)
            if (@($sel.Selected).Count -eq 0) { return (New-SrumResult $false 'IMPORT_NO_ALLOWED_FILES' $null) }
            $b2 = Test-SrumOutputPathBudget $case $sel.Selected
            if (-not $b2.Ok) { return $b2 }
            $importCanon = $ij.Value; $files = @($sel.Selected); $skipped = @($sel.SkippedCodes)
        } elseif ($mode -cne 'Preserve') {
            return (New-SrumResult $false 'MODE_NOT_ALLOWED' $null)
        }
        return (New-SrumResult $true 'OK' ([pscustomobject]@{
                    Mode = $mode; CaseFolder = $case; OutputFolder = $out; CaseOwnerSid = $acl.Value
                    ImportFolder = $importCanon; ImportFiles = $files; ImportSkippedCodes = $skipped
                }))
    } catch {
        return (New-SrumResult $false 'FS_CHECK_ERROR' $null)
    }
}

# ======================================================================================================
# C. Sprint B2 stage 1: PURE record-side decisions (design v0.4 r1 sec. 2.1, 3.3, 4, 4.1, 4.2; plan sec. 4.3 B2).
# Separate from the B1 functions above: they do not call any type-B function and B1 does not call them.
# Input is synthetic "facts" only. Nothing here copies, creates, renames, deletes, hashes or writes a file;
# the B2 file I/O stage (not approved yet) must gather the facts and act on these decisions.
# These are the preserving side's own records. They never replace the Parser's independent verification
# of the preserved set (design sec. 4.2 "Parser complete conditions", plan sec. 4.4).
# ======================================================================================================

function Test-SrumSha256Hex($Value) {
    # A lower-case 64-digit hex SHA-256 string (the form the collector and this module write). "\z", not "$",
    # so a trailing line break is refused. Anything else (upper case, wrong length, non-string) is $false.
    return (($Value -is [string]) -and ($Value -cmatch '^[0-9a-f]{64}\z'))
}

function Test-SrumIndexRelPath($RelPath) {
    # A path relative to <case>_srum\ in hash-list form (sec. 4.1): "/"-separated plain segments of
    # [A-Za-z0-9_.-]; no empty segment, no leading or trailing "/", no "\", no segment ending in "."
    # (this also refuses "." and "..").
    if (-not ($RelPath -is [string])) { return $false }
    if ($RelPath -cnotmatch '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*\z') { return $false }
    foreach ($s in $RelPath.Split('/')) {
        if ($s.EndsWith('.')) { return $false }
    }
    return $true
}

function Get-SrumOrdinalSorted($Items) {
    # Strings in ordinal (culture-independent) order, as sec. 4.1 requires for the hash list.
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($s in @($Items)) {
        $i = $out.Count
        while (($i -gt 0) -and ([string]::CompareOrdinal($out[$i - 1], $s) -gt 0)) { $i-- }
        $out.Insert($i, $s)
    }
    return $out.ToArray()
}

function Get-SrumOutputEntryClass($Entry, $CopyNames) {
    # One observed entry of <case>_srum\ {RelPath ("/"-separated, see Test-SrumIndexRelPath); Kind 'File' |
    # 'Directory' | 'Other'} -> one fixed class (sec. 4.1):
    #   'Container'  the srum_files directory itself                       (not a hash-list target)
    #   'SrumFile'   srum_files/<name>, <name> an allowed copy target       (hash-list target)
    #   'VssRecord'  vss_intent.json / vss_created.json / vss_deleted.json  (hash-list target when present)
    #   'Manifest'   srum_manifest.json                                     (hash-list target)
    #   'IndexSelf'  srum_index_sha256.txt                                  (never a target: no self-reference)
    #   'Partial'    a file whose last segment starts with ".partial-"     (not a target; blocks complete)
    #   'Unexpected' anything else: unknown names, deeper paths, other letter case, non-regular kinds,
    #                invalid entries or paths                               (not a target; blocks complete)
    # CopyNames: the allowlisted file names that were present at the copy source in this run (exact case).
    $rel = Get-SrumFact $Entry 'RelPath'
    $kind = Get-SrumFact $Entry 'Kind'
    if (-not (Test-SrumIndexRelPath $rel)) { return 'Unexpected' }
    if (-not ($kind -is [string])) { return 'Unexpected' }
    if ($kind -ceq 'Directory') {
        if ($rel -ceq 'srum_files') { return 'Container' }
        return 'Unexpected'
    }
    if ($kind -cne 'File') { return 'Unexpected' }
    $segs = $rel.Split('/')
    if ($segs[$segs.Count - 1].StartsWith('.partial-', [StringComparison]::OrdinalIgnoreCase)) { return 'Partial' }
    if ($segs.Count -eq 1) {
        if ($rel -ceq 'srum_manifest.json') { return 'Manifest' }
        if ($rel -ceq 'srum_index_sha256.txt') { return 'IndexSelf' }
        if (@('vss_intent.json', 'vss_created.json', 'vss_deleted.json') -ccontains $rel) { return 'VssRecord' }
        return 'Unexpected'
    }
    if (($segs.Count -eq 2) -and ($segs[0] -ceq 'srum_files')) {
        $n = Test-SrumImportFileName $segs[1]
        if ($n.Ok -and (@($CopyNames) -ccontains $segs[1])) { return 'SrumFile' }
    }
    return 'Unexpected'
}

function Get-SrumOutputInventory($Entries, $CopyNames) {
    # Classifies every observed entry of <case>_srum\ (Get-SrumOutputEntryClass) and lists the hash-list
    # targets (SrumFile, VssRecord, Manifest) in ordinal order. A path seen twice (ignoring letter case) is
    # Unexpected the second time. $null Entries (no listing) or invalid CopyNames fail closed.
    if ($null -eq $Entries) { return (New-SrumResult $false 'OUTPUT_ENTRIES_UNKNOWN' $null) }
    if ($null -eq $CopyNames) { return (New-SrumResult $false 'COPY_NAMES_INVALID' $null) }
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @($CopyNames)) {
        $v = Test-SrumImportFileName $c
        if (-not $v.Ok) { return (New-SrumResult $false 'COPY_NAMES_INVALID' $null) }
        foreach ($x in $names) {
            if ([string]::Equals($x, $v.Value, [StringComparison]::OrdinalIgnoreCase)) { return (New-SrumResult $false 'COPY_NAMES_INVALID' $null) }
        }
        $names.Add($v.Value)
    }
    $seen = [System.Collections.Generic.List[string]]::new()
    $targets = [System.Collections.Generic.List[string]]::new()
    $srumFiles = [System.Collections.Generic.List[string]]::new()
    $vss = [System.Collections.Generic.List[string]]::new()
    $manifest = $false; $indexSelf = $false; $partial = 0; $unexpected = 0
    foreach ($e in @($Entries)) {
        $class = Get-SrumOutputEntryClass $e $names.ToArray()
        $rel = $null
        if ($class -cne 'Unexpected') {
            $rel = Get-SrumFact $e 'RelPath'
            foreach ($s in $seen) {
                if ([string]::Equals($s, $rel, [StringComparison]::OrdinalIgnoreCase)) { $class = 'Unexpected'; break }
            }
            if ($class -cne 'Unexpected') { $seen.Add($rel) }
        }
        if ($class -ceq 'SrumFile') { $targets.Add($rel); $srumFiles.Add($rel.Split('/')[1]) }
        elseif ($class -ceq 'VssRecord') { $targets.Add($rel); $vss.Add($rel) }
        elseif ($class -ceq 'Manifest') { $targets.Add($rel); $manifest = $true }
        elseif ($class -ceq 'IndexSelf') { $indexSelf = $true }
        elseif ($class -ceq 'Partial') { $partial++ }
        elseif ($class -ceq 'Unexpected') { $unexpected++ }
    }
    return (New-SrumResult $true 'OK' ([pscustomobject]@{
                IndexTargets = @(Get-SrumOrdinalSorted $targets.ToArray()); SrumFiles = @($srumFiles.ToArray())
                VssRecords = @($vss.ToArray()); ManifestPresent = $manifest; IndexSelfPresent = $indexSelf
                PartialCount = $partial; UnexpectedCount = $unexpected
            }))
}

function Get-SrumCopyStatus($Facts) {
    # copy_status (sec. 2.1 item 1; final rule sec. 4.2 step 3). Facts:
    #   Interrupted  bool: an interruption was observed in this run
    #   Targets      one item per allowlisted copy target: Name; InSource (bool); FinalPresent (bool);
    #                SourceSha256 (computed while reading the source); DestSha256 (re-read after writing)
    #   Entries      the observed entries of <case>_srum\ at decision time (before manifest and hash list)
    # 'complete' ONLY if at least one target was at the source, every target at the source is final (and seen
    # in Entries) with valid, equal hashes, no .partial-* / unexpected file is left, the manifest and hash list
    # do not exist yet, and there was no interruption. Otherwise: 'interrupted' if interrupted, 'partial' if
    # some target was verified, else 'failed'. Invalid facts give 'failed'. shadow_cleanup is NOT an input.
    $reasons = [System.Collections.Generic.List[string]]::new()
    $invalid = [pscustomobject]@{ CopyStatus = 'failed'; Reasons = @('COPY_FACTS_INVALID'); SourceCount = 0; VerifiedCount = 0 }
    $interrupted = Get-SrumFact $Facts 'Interrupted'
    $targets = Get-SrumFact $Facts 'Targets'
    $entries = Get-SrumFact $Facts 'Entries'
    if (-not ($interrupted -is [bool]) -or ($null -eq $targets) -or ($null -eq $entries)) { return $invalid }
    $inSource = [System.Collections.Generic.List[string]]::new()
    $all = [System.Collections.Generic.List[string]]::new()
    foreach ($t in @($targets)) {
        $n = Test-SrumImportFileName (Get-SrumFact $t 'Name')
        if (-not $n.Ok) { return $invalid }
        foreach ($x in $all) {
            if ([string]::Equals($x, $n.Value, [StringComparison]::OrdinalIgnoreCase)) { return $invalid }
        }
        $all.Add($n.Value)
        $src = Get-SrumFact $t 'InSource'
        $fin = Get-SrumFact $t 'FinalPresent'
        if (-not ($src -is [bool]) -or -not ($fin -is [bool])) { return $invalid }
        if ($src) { $inSource.Add($n.Value) }
    }
    $inv = Get-SrumOutputInventory $entries $inSource.ToArray()
    if (-not $inv.Ok) { return $invalid }
    $verified = 0
    foreach ($t in @($targets)) {
        if (-not (Get-SrumFact $t 'InSource')) { continue }
        $name = Get-SrumFact $t 'Name'
        $fin = Get-SrumFact $t 'FinalPresent'
        $seenFinal = (@($inv.Value.SrumFiles) -ccontains $name)
        if ($fin -ne $seenFinal) { if (-not $reasons.Contains('COPY_FACTS_INCONSISTENT')) { $reasons.Add('COPY_FACTS_INCONSISTENT') } }
        if (-not ($fin -and $seenFinal)) {
            if (-not $reasons.Contains('COPY_TARGET_MISSING')) { $reasons.Add('COPY_TARGET_MISSING') }
            continue
        }
        $s = Get-SrumFact $t 'SourceSha256'
        $d = Get-SrumFact $t 'DestSha256'
        if (-not (Test-SrumSha256Hex $s) -or -not (Test-SrumSha256Hex $d)) {
            if (-not $reasons.Contains('COPY_HASH_UNKNOWN')) { $reasons.Add('COPY_HASH_UNKNOWN') }
            continue
        }
        if ($s -cne $d) {
            if (-not $reasons.Contains('COPY_HASH_MISMATCH')) { $reasons.Add('COPY_HASH_MISMATCH') }
            continue
        }
        $verified++
    }
    if ($inSource.Count -eq 0) { $reasons.Add('COPY_NO_SOURCE_FILES') }
    if ($inv.Value.PartialCount -gt 0) { $reasons.Add('COPY_PARTIAL_PRESENT') }
    if ($inv.Value.UnexpectedCount -gt 0) { $reasons.Add('COPY_UNEXPECTED_PRESENT') }
    if ($inv.Value.ManifestPresent -or $inv.Value.IndexSelfPresent) { $reasons.Add('COPY_RECORD_ORDER') }
    if ($interrupted) { $reasons.Add('COPY_INTERRUPTED') }
    $status = 'failed'
    if ($interrupted) { $status = 'interrupted' }
    elseif (($reasons.Count -eq 0) -and ($verified -eq $inSource.Count)) { $status = 'complete' }
    elseif ($verified -gt 0) { $status = 'partial' }
    return [pscustomobject]@{ CopyStatus = $status; Reasons = @($reasons.ToArray()); SourceCount = $inSource.Count; VerifiedCount = $verified }
}

function Get-SrumShadowCleanup($Facts) {
    # shadow_cleanup (sec. 4.2 step 2): 'deleted' | 'failed' | 'not_created'. Recorded apart from copy_status;
    # it is never an input to Get-SrumCopyStatus and reads no copy fact. Facts:
    #   ShadowCreated    bool: this run created a shadow (Import mode: $false)
    #   DeleteSucceeded  bool: the in-process deletion of the in-memory ShadowID succeeded (sec. 3.3 step 11)
    # Unknown or inconsistent facts give 'failed', because a shadow may remain (user guidance, sec. 3.3 step 14).
    $created = Get-SrumFact $Facts 'ShadowCreated'
    $deleted = Get-SrumFact $Facts 'DeleteSucceeded'
    if (-not ($created -is [bool])) { return [pscustomobject]@{ ShadowCleanup = 'failed'; Reason = 'SHADOW_FACTS_UNKNOWN' } }
    if (-not $created) {
        if (($null -eq $deleted) -or (($deleted -is [bool]) -and -not $deleted)) { return [pscustomobject]@{ ShadowCleanup = 'not_created'; Reason = 'OK' } }
        return [pscustomobject]@{ ShadowCleanup = 'failed'; Reason = 'SHADOW_FACTS_INCONSISTENT' }
    }
    if (($deleted -is [bool]) -and $deleted) { return [pscustomobject]@{ ShadowCleanup = 'deleted'; Reason = 'OK' } }
    if ($deleted -is [bool]) { return [pscustomobject]@{ ShadowCleanup = 'failed'; Reason = 'SHADOW_DELETE_FAILED' } }
    return [pscustomobject]@{ ShadowCleanup = 'failed'; Reason = 'SHADOW_FACTS_UNKNOWN' }
}

function Get-SrumCaseLink($Facts) {
    # case_link_mismatch (sec. 4): FromSummary = b0_case_index_sha256_from_summary, Recomputed =
    # b0_case_index_sha256_recomputed. $false ONLY when both are valid lower-case SHA-256 strings and equal;
    # a missing or malformed value is never a match. Preservation continues either way (the caller records it
    # for Assess). Only valid hash values are passed on; anything else is not echoed.
    $sum = Get-SrumFact $Facts 'FromSummary'
    $rec = Get-SrumFact $Facts 'Recomputed'
    $sumOk = Test-SrumSha256Hex $sum
    $recOk = Test-SrumSha256Hex $rec
    $reason = 'OK'
    if (($null -eq $sum) -or (($sum -is [string]) -and ($sum.Length -eq 0))) { $reason = 'CASE_LINK_SUMMARY_MISSING' }
    elseif (($null -eq $rec) -or (($rec -is [string]) -and ($rec.Length -eq 0))) { $reason = 'CASE_LINK_RECOMPUTED_MISSING' }
    elseif ((-not $sumOk) -or (-not $recOk)) { $reason = 'CASE_LINK_FORMAT' }
    elseif ($sum -cne $rec) { $reason = 'CASE_LINK_DIFFERENT' }
    $sumOut = $null; if ($sumOk) { $sumOut = $sum }
    $recOut = $null; if ($recOk) { $recOut = $rec }
    return [pscustomobject]@{ CaseLinkMismatch = ($reason -cne 'OK'); Reason = $reason; FromSummary = $sumOut; Recomputed = $recOut }
}

function Get-SrumIndexLines($Inventory, $Hashes) {
    # Lines "<sha256>  <relpath>" of srum_index_sha256.txt (sec. 4.1) for the inventory's IndexTargets, in
    # ordinal order. Hashes: IDictionary relpath -> lower-case SHA-256 re-read by the file I/O stage
    # (sec. 4.2 step 5). Order rule (sec. 4.2 steps 4-5): the manifest must already be final and the hash list
    # must not exist yet. Self-reference rule: a hash for srum_index_sha256.txt, a .partial-* or any other
    # non-target is refused. Returns the lines only; joining, encoding and writing belong to B2 file I/O.
    $targets = Get-SrumFact $Inventory 'IndexTargets'
    $man = Get-SrumFact $Inventory 'ManifestPresent'
    $self = Get-SrumFact $Inventory 'IndexSelfPresent'
    if (($null -eq $targets) -or -not ($man -is [bool]) -or -not ($self -is [bool])) { return (New-SrumResult $false 'INDEX_INVENTORY_INVALID' $null) }
    if (-not ($Hashes -is [System.Collections.IDictionary])) { return (New-SrumResult $false 'INDEX_HASHES_INVALID' $null) }
    if (-not $man) { return (New-SrumResult $false 'INDEX_MANIFEST_NOT_FINAL' $null) }
    if ($self) { return (New-SrumResult $false 'INDEX_ALREADY_PRESENT' $null) }
    foreach ($k in @($Hashes.Keys)) {
        if (-not ($k -is [string]) -or (@($targets) -cnotcontains $k)) { return (New-SrumResult $false 'INDEX_HASH_UNEXPECTED' $null) }
    }
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($rel in @(Get-SrumOrdinalSorted @($targets))) {
        if (-not $Hashes.Contains($rel)) { return (New-SrumResult $false 'INDEX_HASH_MISSING' $null) }
        if (-not (Test-SrumSha256Hex $Hashes[$rel])) { return (New-SrumResult $false 'INDEX_HASH_INVALID' $null) }
        $lines.Add($Hashes[$rel] + '  ' + $rel)
    }
    $chk = Test-SrumIndexLines $lines.ToArray()
    if (-not $chk.Ok) { return $chk }
    return (New-SrumResult $true 'OK' @($lines.ToArray()))
}

function Test-SrumIndexLines($Lines) {
    # Independent check of hash-list lines (sec. 4.1): "<lower-case sha256><two spaces><relpath>"; relpath in
    # hash-list form and one of srum_files/<allowlisted name>, vss_intent/created/deleted.json,
    # srum_manifest.json; never srum_index_sha256.txt (self-reference) or a .partial-*; strictly ascending
    # ordinal order, no duplicate (ignoring letter case); the manifest must be listed.
    $prev = [System.Collections.Generic.List[string]]::new()
    $manifest = $false
    foreach ($l in @($Lines)) {
        if (-not ($l -is [string]) -or ($l -cnotmatch '^[0-9a-f]{64}  (.+)\z')) { return (New-SrumResult $false 'INDEX_LINE_FORMAT' $null) }
        $rel = $l.Substring(66)
        if (-not (Test-SrumIndexRelPath $rel)) { return (New-SrumResult $false 'INDEX_LINE_FORMAT' $null) }
        $segs = $rel.Split('/')
        if ($rel -ieq 'srum_index_sha256.txt') { return (New-SrumResult $false 'INDEX_SELF_REFERENCE' $null) }
        if ($segs[$segs.Count - 1].StartsWith('.partial-', [StringComparison]::OrdinalIgnoreCase)) { return (New-SrumResult $false 'INDEX_PARTIAL_LISTED' $null) }
        $allowed = (@('srum_manifest.json', 'vss_intent.json', 'vss_created.json', 'vss_deleted.json') -ccontains $rel)
        if (($segs.Count -eq 2) -and ($segs[0] -ceq 'srum_files') -and (Test-SrumImportFileName $segs[1]).Ok) { $allowed = $true }
        if (-not $allowed) { return (New-SrumResult $false 'INDEX_PATH_NOT_ALLOWED' $null) }
        foreach ($p in $prev) {
            if ([string]::Equals($p, $rel, [StringComparison]::OrdinalIgnoreCase)) { return (New-SrumResult $false 'INDEX_DUPLICATE' $null) }
        }
        if (($prev.Count -gt 0) -and ([string]::CompareOrdinal($prev[$prev.Count - 1], $rel) -ge 0)) { return (New-SrumResult $false 'INDEX_ORDER' $null) }
        if ($rel -ceq 'srum_manifest.json') { $manifest = $true }
        $prev.Add($rel)
    }
    if (-not $manifest) { return (New-SrumResult $false 'INDEX_MANIFEST_NOT_LISTED' $null) }
    return (New-SrumResult $true 'OK' $prev.Count)
}

function New-SrumStatusRecord($CopyResult, $CleanupResult, $CaseLinkResult) {
    # The three independent record fields side by side for the manifest: copy_status (sec. 2.1 item 1),
    # shadow_cleanup (sec. 4.2 step 2), case_link_mismatch (sec. 4). Each is checked against its fixed set and
    # copied as is; no field is derived from another. The preserving side's record only (see section C note).
    $cs = Get-SrumFact $CopyResult 'CopyStatus'
    $sc = Get-SrumFact $CleanupResult 'ShadowCleanup'
    $cl = Get-SrumFact $CaseLinkResult 'CaseLinkMismatch'
    if (-not ($cs -is [string]) -or (@('complete', 'partial', 'failed', 'interrupted') -cnotcontains $cs)) { return (New-SrumResult $false 'STATUS_RECORD_INVALID' $null) }
    if (-not ($sc -is [string]) -or (@('deleted', 'failed', 'not_created') -cnotcontains $sc)) { return (New-SrumResult $false 'STATUS_RECORD_INVALID' $null) }
    if (-not ($cl -is [bool])) { return (New-SrumResult $false 'STATUS_RECORD_INVALID' $null) }
    return (New-SrumResult $true 'OK' ([pscustomobject]@{ copy_status = $cs; shadow_cleanup = $sc; case_link_mismatch = $cl }))
}

# ------------------------------------------------------------------------------------------------------
# C (continued). B2 stage 2 PURE helpers for the file I/O section D (write names, path budget, record
# content). Same purity rules; unit-tested via the AST with synthetic input.
# ------------------------------------------------------------------------------------------------------

function Test-SrumHashPairMatch($SourceSha256, $DestSha256) {
    # Rename gate for one copied file (sec. 4.2 step 1): both are valid lower-case SHA-256 strings and equal.
    return ((Test-SrumSha256Hex $SourceSha256) -and (Test-SrumSha256Hex $DestSha256) -and ($SourceSha256 -ceq $DestSha256))
}

function Get-SrumPartialRelPath($FinalRel) {
    # The only final names B2 writes in this stage: srum_files/<allowlisted SRUM name>, srum_manifest.json and
    # srum_index_sha256.txt. Each is first written as ".partial-<leaf>" in the same folder. VSS records are not
    # written in this stage (Preserve mode / VSS is not approved). Any other name fails.
    if (-not (Test-SrumIndexRelPath $FinalRel)) { return (New-SrumResult $false 'WRITE_NAME_NOT_ALLOWED' $null) }
    if (@('srum_manifest.json', 'srum_index_sha256.txt') -ccontains $FinalRel) { return (New-SrumResult $true 'OK' ('.partial-' + $FinalRel)) }
    $segs = $FinalRel.Split('/')
    if (($segs.Count -eq 2) -and ($segs[0] -ceq 'srum_files') -and (Test-SrumImportFileName $segs[1]).Ok) {
        return (New-SrumResult $true 'OK' ('srum_files/.partial-' + $segs[1]))
    }
    return (New-SrumResult $false 'WRITE_NAME_NOT_ALLOWED' $null)
}

function Get-SrumFinalRelPath($PartialRel) {
    # Inverse of Get-SrumPartialRelPath: only an exact ".partial-" name of an allowed final name passes.
    if (-not (Test-SrumIndexRelPath $PartialRel)) { return (New-SrumResult $false 'WRITE_NAME_NOT_ALLOWED' $null) }
    $segs = $PartialRel.Split('/')
    $leaf = $segs[$segs.Count - 1]
    if (-not $leaf.StartsWith('.partial-', [StringComparison]::Ordinal) -or ($leaf.Length -le 9)) { return (New-SrumResult $false 'WRITE_NAME_NOT_ALLOWED' $null) }
    $final = $leaf.Substring(9)
    if ($segs.Count -eq 2) { $final = $segs[0] + '/' + $final } elseif ($segs.Count -ne 1) { return (New-SrumResult $false 'WRITE_NAME_NOT_ALLOWED' $null) }
    $p = Get-SrumPartialRelPath $final
    if ((-not $p.Ok) -or ($p.Value -cne $PartialRel)) { return (New-SrumResult $false 'WRITE_NAME_NOT_ALLOWED' $null) }
    return (New-SrumResult $true 'OK' $final)
}

function Join-SrumOutputRelPath($OutputFolder, $RelPath) {
    # "<CaseFolder>_srum" + "\" + relpath ("/" -> "\"), for a relpath in hash-list form only.
    if (-not ($OutputFolder -is [string]) -or ($OutputFolder.Length -lt 8) -or -not $OutputFolder.EndsWith('_srum', [StringComparison]::Ordinal)) {
        return (New-SrumResult $false 'ARG_INVALID' $null)
    }
    if (-not (Test-SrumIndexRelPath $RelPath)) { return (New-SrumResult $false 'REL_PATH_INVALID' $null) }
    return (New-SrumResult $true 'OK' ($OutputFolder + '\' + $RelPath.Replace('/', '\')))
}

function Test-SrumWritePathBudget($OutputFolder, $FinalRels) {
    # Every path B2 writes, final and ".partial-" name alike, must stay below 260 characters
    # (Test-SrumOutputPathBudget checks the final names only).
    foreach ($f in @($FinalRels)) {
        $p = Get-SrumPartialRelPath $f
        if (-not $p.Ok) { return $p }
        foreach ($rel in @($f, $p.Value)) {
            $j = Join-SrumOutputRelPath $OutputFolder $rel
            if (-not $j.Ok) { return $j }
            if ($j.Value.Length -ge 260) { return (New-SrumResult $false 'OUTPUT_CHILD_PATH_TOO_LONG' $null) }
        }
    }
    return (New-SrumResult $true 'OK' $null)
}

function Test-SrumOutputAclFacts($Facts, $CaseOwnerSid) {
    # v0.4 sec. 4: the output folder ACL follows the case rule (Test-SrumCaseAclFacts, with the case owner SID
    # that B1 read from the case ACL), except that the folder owner may be that user or Administrators.
    if (-not ($CaseOwnerSid -is [string])) { return (New-SrumResult $false 'OUTPUT_ACL_OWNER_UNKNOWN' $null) }
    $owner = Get-SrumFact $Facts 'OwnerSid'
    if (-not ($owner -is [string]) -or (@($CaseOwnerSid, 'S-1-5-32-544') -cnotcontains $owner)) { return (New-SrumResult $false 'OUTPUT_ACL_OWNER' $null) }
    $r = Test-SrumCaseAclFacts ([pscustomobject]@{ OwnerSid = $CaseOwnerSid; Protected = (Get-SrumFact $Facts 'Protected'); Rules = (Get-SrumFact $Facts 'Rules') })
    if (-not $r.Ok) { return (New-SrumResult $false ('OUTPUT_' + $r.Code) $null) }
    return (New-SrumResult $true 'OK' $CaseOwnerSid)
}

function ConvertTo-SrumJsonText($Value, [int]$Depth) {
    # Minimal deterministic JSON for the manifest: $null, bool, int, long, string, lists and PSCustomObject
    # (property order kept). Output is pure ASCII: '"', '\', control and non-ASCII characters are escaped
    # (\uXXXX). Indentation two spaces, line break LF, no trailing line break. Any other type, or nesting
    # deeper than 8 levels, gives $null (the caller fails closed).
    if ($Depth -gt 8) { return $null }
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) {
        if ($Value) { return 'true' }
        return 'false'
    }
    if (($Value -is [int]) -or ($Value -is [long])) { return [string]$Value }
    if ($Value -is [string]) {
        $sb = [System.Collections.Generic.List[string]]::new()
        foreach ($ch in $Value.ToCharArray()) {
            $c = [int]$ch
            if ($c -eq 0x22) { $sb.Add('\"') }
            elseif ($c -eq 0x5C) { $sb.Add('\\') }
            elseif (($c -lt 0x20) -or ($c -gt 0x7E)) { $sb.Add('\u' + $c.ToString('x4')) }
            else { $sb.Add([string]$ch) }
        }
        return ('"' + ($sb -join '') + '"')
    }
    $pad = '  ' * ($Depth + 1)
    $end = '  ' * $Depth
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Value -is [System.Collections.IList]) {
        if ($Value.Count -eq 0) { return '[]' }
        foreach ($v in $Value) {
            $t = ConvertTo-SrumJsonText $v ($Depth + 1)
            if ($null -eq $t) { return $null }
            $parts.Add($pad + $t)
        }
        return ("[`n" + ($parts -join ",`n") + "`n" + $end + ']')
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $props = @($Value.PSObject.Properties)
        if ($props.Count -eq 0) { return '{}' }
        foreach ($p in $props) {
            $t = ConvertTo-SrumJsonText $p.Value ($Depth + 1)
            if ($null -eq $t) { return $null }
            $parts.Add($pad + (ConvertTo-SrumJsonText ([string]$p.Name) 0) + ': ' + $t)
        }
        return ("{`n" + ($parts -join ",`n") + "`n" + $end + '}')
    }
    return $null
}

function ConvertTo-SrumIndexText($Lines) {
    # Content of srum_index_sha256.txt: lines that pass Test-SrumIndexLines, joined with LF, plus a final LF.
    # ASCII only by construction (written as UTF-8 without BOM by section D).
    $chk = Test-SrumIndexLines $Lines
    if (-not $chk.Ok) { return $chk }
    return (New-SrumResult $true 'OK' ((@($Lines) -join "`n") + "`n"))
}

function New-SrumManifestObject($Facts) {
    # srum_manifest.json content (sec. 2.1 items 1-2, sec. 4, sec. 4.2 step 4). Allowlist by construction:
    # fixed keys, fixed codes, allowlisted file names, lower-case hashes, integers and UTC time stamps only;
    # no path, user name, SID or host name is copied in. It never holds the hash of the hash list (the list is
    # made after the manifest). copy_status / shadow_cleanup / case_link_mismatch come from
    # New-SrumStatusRecord over the section C results. Facts:
    #   Mode 'Import' | 'Preserve'; CaseId; CopyResult; CleanupResult; CaseLinkResult;
    #   Targets (as for Get-SrumCopyStatus, plus SourceSize int/long and SourceLastWriteUtc, each or $null);
    #   VssRecords (names); SnapshotSource; PreexistingShadowsUnchanged ('true'|'false'|'unknown', or $null =
    #   not applicable); OsBuild (int or $null); ModuleSha256 (required lower-case hex, B2-R03); ImportSkippedCodes.
    $bad = (New-SrumResult $false 'MANIFEST_FACTS_INVALID' $null)
    $mode = Get-SrumFact $Facts 'Mode'
    if (-not ($mode -is [string]) -or (@('Import', 'Preserve') -cnotcontains $mode)) { return $bad }
    $id = Test-SrumCaseId (Get-SrumFact $Facts 'CaseId')
    if (-not $id.Ok) { return $bad }
    $copy = Get-SrumFact $Facts 'CopyResult'
    $link = Get-SrumFact $Facts 'CaseLinkResult'
    $rec = New-SrumStatusRecord $copy (Get-SrumFact $Facts 'CleanupResult') $link
    if (-not $rec.Ok) { return $bad }
    $reasons = @(Get-SrumFact $copy 'Reasons')
    foreach ($r in $reasons) { if (-not ($r -is [string]) -or ($r -cnotmatch '^COPY_[A-Z_]+\z')) { return $bad } }
    $linkReason = Get-SrumFact $link 'Reason'
    if (-not ($linkReason -is [string]) -or ($linkReason -cnotmatch '^(OK|CASE_LINK_[A-Z_]+)\z')) { return $bad }
    $sum = Get-SrumFact $link 'FromSummary'
    $recomp = Get-SrumFact $link 'Recomputed'
    foreach ($h in @($sum, $recomp)) { if (($null -ne $h) -and -not (Test-SrumSha256Hex $h)) { return $bad } }
    $snap = Get-SrumFact $Facts 'SnapshotSource'
    $pre = Get-SrumFact $Facts 'PreexistingShadowsUnchanged'
    if ($mode -ceq 'Import') {
        if (($snap -cne 'imported_unknown') -or ($null -ne $pre)) { return $bad }
    } else {
        if (-not ($snap -is [string]) -or (@('single_snapshot', 'none') -cnotcontains $snap)) { return $bad }
        if (-not ($pre -is [string]) -or (@('true', 'false', 'unknown') -cnotcontains $pre)) { return $bad }
    }
    $files = [System.Collections.Generic.List[object]]::new()
    $names = [System.Collections.Generic.List[string]]::new()
    $srudb = $false; $chk = $false
    foreach ($t in @(Get-SrumFact $Facts 'Targets')) {
        $n = Test-SrumImportFileName (Get-SrumFact $t 'Name')
        if (-not $n.Ok) { return $bad }
        foreach ($x in $names) { if ([string]::Equals($x, $n.Value, [StringComparison]::OrdinalIgnoreCase)) { return $bad } }
        $names.Add($n.Value)
        $src = Get-SrumFact $t 'InSource'; $fin = Get-SrumFact $t 'FinalPresent'
        if (-not ($src -is [bool]) -or -not ($fin -is [bool])) { return $bad }
        $size = Get-SrumFact $t 'SourceSize'
        if (($null -ne $size) -and -not ((($size -is [int]) -or ($size -is [long])) -and ($size -ge 0))) { return $bad }
        $lw = Get-SrumFact $t 'SourceLastWriteUtc'
        if (($null -ne $lw) -and -not (($lw -is [string]) -and ($lw -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z\z'))) { return $bad }
        $sh = Get-SrumFact $t 'SourceSha256'; $dh = Get-SrumFact $t 'DestSha256'
        foreach ($h in @($sh, $dh)) { if (($null -ne $h) -and -not (Test-SrumSha256Hex $h)) { return $bad } }
        if ($fin -and ($n.Value -ieq 'SRUDB.dat')) { $srudb = $true }
        if ($fin -and ($n.Value -ieq 'SRU.chk')) { $chk = $true }
        $files.Add([pscustomobject]@{
                name = $n.Value; in_source = $src; final_present = $fin; source_size = $size
                source_last_write_utc = $lw; source_sha256 = $sh; dest_sha256 = $dh
            })
    }
    $vss = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @(Get-SrumFact $Facts 'VssRecords')) {
        if (-not ($v -is [string]) -or (@('vss_intent.json', 'vss_created.json', 'vss_deleted.json') -cnotcontains $v) -or $vss.Contains($v)) { return $bad }
        $vss.Add($v)
    }
    if (($mode -ceq 'Import') -and ($vss.Count -gt 0)) { return $bad }
    $os = Get-SrumFact $Facts 'OsBuild'
    if (($null -ne $os) -and -not (($os -is [int]) -and ($os -gt 0))) { return $bad }
    $mod = Get-SrumFact $Facts 'ModuleSha256'
    if (-not (Test-SrumSha256Hex $mod)) { return $bad }
    $skips = [System.Collections.Generic.List[string]]::new()
    foreach ($s in @(Get-SrumFact $Facts 'ImportSkippedCodes')) {
        if ($null -eq $s) { continue }
        if (-not ($s -is [string]) -or ($s -cnotmatch '^IMPORT_SKIP_[A-Z_]+\z')) { return $bad }
        $skips.Add($s)
    }
    return (New-SrumResult $true 'OK' ([pscustomobject]@{
                manifest_version = 'nikke_srum_manifest_v1'
                mode = $mode
                b0_case_id = $id.Value
                b0_case_index_sha256_from_summary = $sum
                b0_case_index_sha256_recomputed = $recomp
                case_link_mismatch = $rec.Value.case_link_mismatch
                case_link_reason = $linkReason
                copy_status = $rec.Value.copy_status
                copy_status_reasons = @($reasons)
                shadow_cleanup = $rec.Value.shadow_cleanup
                snapshot_source = $snap
                preexisting_shadows_unchanged = $pre
                files = @($files.ToArray())
                vss_records = @($vss.ToArray())
                file_set_observation = [pscustomobject]@{ observation_only = $true; srudb_dat_final_present = $srudb; sru_chk_final_present = $chk }
                os_build = $os
                volume_device_map = $null
                module_sha256 = $mod
                import_skipped_codes = @($skips.ToArray())
                parser_must_verify_independently = $true
            }))
}

function New-SrumSaveResult([string]$Code, [bool]$Finalized, $CopyResult, $CleanupResult, $CaseLinkResult, $IndexSha256) {
    # Fixed result shape of Save-SrumEvidenceSet: codes and values only, never a path. IndexSha256 is passed
    # on only when it is a valid hash and the records were finalized.
    $idx = $null
    if ($Finalized -and (Test-SrumSha256Hex $IndexSha256)) { $idx = $IndexSha256 }
    return [pscustomobject]@{
        Code = $Code; RecordsFinalized = ($Finalized -and ($null -ne $idx))
        CopyStatus = (Get-SrumFact $CopyResult 'CopyStatus'); ShadowCleanup = (Get-SrumFact $CleanupResult 'ShadowCleanup')
        CaseLinkMismatch = (Get-SrumFact $CaseLinkResult 'CaseLinkMismatch'); IndexSha256 = $idx
    }
}

function Test-SrumImportSelectionMatch($Expected, $Actual) {
    # B2-R01: the Import files B1 validated (ImportFiles) and the selection B2 re-lists right before copying
    # must be the same set. Only the order may differ. Refused: a missing, added or renamed file, another
    # letter case of a name (names are compared exactly, ordinal), a duplicate ignoring case (as NTFS/ReFS
    # names), and any name that fails Test-SrumImportFileName.
    if (($null -eq $Expected) -or ($null -eq $Actual)) { return (New-SrumResult $false 'IMPORT_SELECTION_INVALID' $null) }
    $exp = [System.Collections.Generic.List[string]]::new()
    foreach ($e in @($Expected)) {
        $n = Test-SrumImportFileName $e
        if (-not $n.Ok) { return (New-SrumResult $false 'IMPORT_SELECTION_INVALID' $null) }
        foreach ($x in $exp) { if ([string]::Equals($x, $n.Value, [StringComparison]::OrdinalIgnoreCase)) { return (New-SrumResult $false 'IMPORT_SELECTION_DUPLICATE' $null) } }
        $exp.Add($n.Value)
    }
    $act = [System.Collections.Generic.List[string]]::new()
    foreach ($a in @($Actual)) {
        $n = Test-SrumImportFileName $a
        if (-not $n.Ok) { return (New-SrumResult $false 'IMPORT_SELECTION_INVALID' $null) }
        foreach ($x in $act) { if ([string]::Equals($x, $n.Value, [StringComparison]::OrdinalIgnoreCase)) { return (New-SrumResult $false 'IMPORT_SELECTION_DUPLICATE' $null) } }
        $act.Add($n.Value)
    }
    if ($exp.Count -ne $act.Count) { return (New-SrumResult $false 'IMPORT_SELECTION_CHANGED' $null) }
    foreach ($x in $exp) { if (-not $act.Contains($x)) { return (New-SrumResult $false 'IMPORT_SELECTION_CHANGED' $null) } }
    return (New-SrumResult $true 'OK' $exp.Count)
}

function Test-SrumCaseAclRecheck($Facts, $CaseOwnerSid) {
    # B2-R02: re-check of the case ACL right before B2's first write, with the same rule as B1
    # (Test-SrumCaseAclFacts) and the same owner SID that B1 returned (CaseOwnerSid). Point-in-time only:
    # it narrows the B1-to-B2 gap, it does not solve TOCTOU.
    if (-not ($CaseOwnerSid -is [string]) -or ($CaseOwnerSid.Length -eq 0)) { return (New-SrumResult $false 'CASE_ACL_OWNER_UNKNOWN' $null) }
    $r = Test-SrumCaseAclFacts $Facts
    if (-not $r.Ok) { return (New-SrumResult $false ('CASE_' + $r.Code) $null) }
    if ($r.Value -cne $CaseOwnerSid) { return (New-SrumResult $false 'CASE_OWNER_CHANGED' $null) }
    return (New-SrumResult $true 'OK' $r.Value)
}

# ======================================================================================================
# D. Sprint B2 stage 2: FILE I/O for Import-mode preservation (design v0.4 r1 sec. 4, 4.1, 4.2).
# NOT executed anywhere (not on the dev PC, not on Windows at all); synthetic file I/O tests need a separate
# owner approval. Only Save-SrumEvidenceSet is meant to be called (by a future entry point) with the value
# returned by Test-SrumLocationsOnDisk. Every status decision is made by the section C functions.
# Write rules: a new file is created ONLY by Open-SrumNewPartialStream (FileMode.CreateNew, never an
# overwrite) under a ".partial-" name inside <CaseFolder>_srum\ (never inside the case), flushed to disk,
# closed, re-read and hashed, and renamed ONLY by Complete-SrumPartialFile (File.Move, fails if the final
# name exists). Nothing is deleted, truncated, repaired or retried automatically; leftovers stay and keep
# copy_status from being 'complete'.
# TOCTOU limits (unresolved, see the B2 report): without P/Invoke, .NET Framework here cannot open a file
# without following reparse points, cannot create a file relative to a directory handle and cannot read the
# identity / final path of an opened handle. The path checks before and after each open, create and rename
# are point-in-time only: a swap of a folder or file in between is detected at best afterwards, never
# prevented. Because that would let a user redirect an elevated process's reads and writes, this stage
# refuses to run with an elevated token (Save-SrumEvidenceSet).
# ======================================================================================================

function Get-SrumIsElevated {
    # $true when the current token is an elevated administrator token.
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { return ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    finally { $id.Dispose() }
}

function Get-SrumPathAttributes([string]$Path) {
    # Attributes of the item itself (GetFileAttributesEx: a reparse point is reported, not followed), or $null
    # when nothing exists under that name. Any other error is thrown to the caller, which fails closed.
    try { return [int][System.IO.File]::GetAttributes($Path) }
    catch {
        $e = $_.Exception
        if (($e -is [System.Management.Automation.MethodInvocationException]) -and ($null -ne $e.InnerException)) { $e = $e.InnerException }
        if (($e -is [System.IO.FileNotFoundException]) -or ($e -is [System.IO.DirectoryNotFoundException])) { return $null }
        throw
    }
}

function Test-SrumPlainDirectoryChain([string]$Path) {
    # Point-in-time: every component of the canonical path below the drive root is an existing plain directory
    # (not a reparse point, not a file). $false on anything else.
    if (($Path.Length -lt 4) -or ($Path.Substring(1, 2) -cne ':\')) { return $false }
    $cur = $Path.Substring(0, 3)
    foreach ($seg in $Path.Substring(3).Split('\')) {
        if ($seg.Length -eq 0) { return $false }
        $cur = [System.IO.Path]::Combine($cur, $seg)
        if ((Get-SrumEntryKind (Get-SrumPathAttributes $cur)) -cne 'Directory') { return $false }
    }
    return $true
}

function ConvertTo-SrumHexString([byte[]]$Bytes) {
    # Lower-case hex of a hash value.
    return [System.BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant()
}

function Open-SrumReadStream([string]$Path) {
    # Opens an existing regular file for reading with FileShare.Read (no other writer or deleter while open).
    # The kind is checked on the path before and after the open; the open itself follows reparse points and
    # the opened handle's identity is NOT verified (section D note).
    $before = Get-SrumPathAttributes $Path
    if ((Get-SrumEntryKind $before) -cne 'File') { throw 'SRUM_READ_NOT_REGULAR' }
    $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read, 1048576, [System.IO.FileOptions]::SequentialScan)
    $ok = $false
    try {
        $after = Get-SrumPathAttributes $Path
        if (($after -ne $before) -or ((Get-SrumEntryKind $after) -cne 'File')) { throw 'SRUM_READ_CHANGED' }
        $ok = $true
        return $fs
    } finally {
        if (-not $ok) { $fs.Dispose() }
    }
}

function Get-SrumFileSha256([string]$Path) {
    # SHA-256 (lower-case hex) of a regular file, read through Open-SrumReadStream.
    $fs = Open-SrumReadStream $Path
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { return (ConvertTo-SrumHexString ($sha.ComputeHash($fs))) } finally { $sha.Dispose() }
    } finally { $fs.Dispose() }
}

function Open-SrumNewPartialStream([string]$OutputFolder, [string]$PartialRel) {
    # The ONLY place that creates a file: FileMode.CreateNew (fails if any item of that name exists, a link
    # included; never overwrites), FileAccess.Write, FileShare.None, and only for a ".partial-" name accepted
    # by Get-SrumFinalRelPath inside <CaseFolder>_srum\. The containing folders are checked before and after
    # the creation (point-in-time; section D note).
    $fin = Get-SrumFinalRelPath $PartialRel
    if (-not $fin.Ok) { throw 'SRUM_WRITE_NAME' }
    $j = Join-SrumOutputRelPath $OutputFolder $PartialRel
    if (-not $j.Ok) { throw 'SRUM_WRITE_NAME' }
    $dir = $OutputFolder
    if ($PartialRel.Contains('/')) { $dir = $OutputFolder + '\srum_files' }
    if (-not (Test-SrumPlainDirectoryChain $dir)) { throw 'SRUM_OUTPUT_CHANGED' }
    $fs = [System.IO.FileStream]::new($j.Value, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 1048576, [System.IO.FileOptions]::None)
    $ok = $false
    try {
        if (-not (Test-SrumPlainDirectoryChain $dir)) { throw 'SRUM_OUTPUT_CHANGED' }
        if ((Get-SrumEntryKind (Get-SrumPathAttributes $j.Value)) -cne 'File') { throw 'SRUM_OUTPUT_CHANGED' }
        $ok = $true
        return $fs
    } finally {
        if (-not $ok) { $fs.Dispose() }
    }
}

function Complete-SrumPartialFile([string]$OutputFolder, [string]$PartialRel) {
    # The ONLY rename: ".partial-<leaf>" -> "<leaf>" in the same folder with File.Move, which fails if the final
    # name exists (no overwrite). Before: folder chain plain, partial a regular file, final name absent. After:
    # final a regular file, partial gone, chain plain; otherwise SRUM_OUTPUT_CHANGED (point-in-time checks).
    $fin = Get-SrumFinalRelPath $PartialRel
    if (-not $fin.Ok) { throw 'SRUM_WRITE_NAME' }
    $pj = Join-SrumOutputRelPath $OutputFolder $PartialRel
    $fj = Join-SrumOutputRelPath $OutputFolder $fin.Value
    if ((-not $pj.Ok) -or (-not $fj.Ok)) { throw 'SRUM_WRITE_NAME' }
    $dir = $OutputFolder
    if ($PartialRel.Contains('/')) { $dir = $OutputFolder + '\srum_files' }
    if (-not (Test-SrumPlainDirectoryChain $dir)) { throw 'SRUM_OUTPUT_CHANGED' }
    if ((Get-SrumEntryKind (Get-SrumPathAttributes $pj.Value)) -cne 'File') { throw 'SRUM_OUTPUT_CHANGED' }
    if ($null -ne (Get-SrumPathAttributes $fj.Value)) { throw 'SRUM_FINAL_EXISTS' }
    [System.IO.File]::Move($pj.Value, $fj.Value)
    if (-not (Test-SrumPlainDirectoryChain $dir)) { throw 'SRUM_OUTPUT_CHANGED' }
    if ((Get-SrumEntryKind (Get-SrumPathAttributes $fj.Value)) -cne 'File') { throw 'SRUM_OUTPUT_CHANGED' }
    if ($null -ne (Get-SrumPathAttributes $pj.Value)) { throw 'SRUM_OUTPUT_CHANGED' }
    return $fin.Value
}

function Write-SrumPartialCopy([string]$SourceFolder, [string]$Name, [string]$OutputFolder) {
    # Copies one allowlisted file to srum_files\.partial-<Name> (sec. 4.2 step 1). The source SHA-256 is
    # computed from the bytes as they are read; the destination is flushed to disk (Flush($true)), closed,
    # re-opened and hashed from disk. Never renames; the caller decides with Test-SrumHashPairMatch.
    $n = Test-SrumImportFileName $Name
    if (-not $n.Ok) { throw 'SRUM_COPY_NAME' }
    $p = Get-SrumPartialRelPath ('srum_files/' + $n.Value)
    if (-not $p.Ok) { throw 'SRUM_COPY_NAME' }
    $src = [System.IO.Path]::Combine($SourceFolder, $n.Value)
    $size = [long]0
    $lastWrite = $null
    $srcHash = $null
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $in = Open-SrumReadStream $src
        try {
            $lastWrite = [System.IO.File]::GetLastWriteTimeUtc($src).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
            $out = Open-SrumNewPartialStream $OutputFolder $p.Value
            try {
                $buf = [byte[]]::new(1048576)
                while ($true) {
                    $r = $in.Read($buf, 0, $buf.Length)
                    if ($r -le 0) { break }
                    [void]$sha.TransformBlock($buf, 0, $r, $null, 0)
                    $out.Write($buf, 0, $r)
                    $size += $r
                }
                [void]$sha.TransformFinalBlock($buf, 0, 0)
                $out.Flush($true)
            } finally { $out.Dispose() }
        } finally { $in.Dispose() }
        $srcHash = ConvertTo-SrumHexString $sha.Hash
    } finally { $sha.Dispose() }
    $pj = Join-SrumOutputRelPath $OutputFolder $p.Value
    $destHash = Get-SrumFileSha256 $pj.Value
    return [pscustomobject]@{ PartialRel = $p.Value; SourceSha256 = $srcHash; DestSha256 = $destHash; SourceSize = $size; SourceLastWriteUtc = $lastWrite }
}

function Write-SrumRecordFile([string]$OutputFolder, [string]$FinalRel, [byte[]]$Bytes) {
    # srum_manifest.json / srum_index_sha256.txt (sec. 4.2 steps 4-5): CreateNew ".partial-" file, write, flush
    # to disk, close, re-read and compare its SHA-256 with the bytes in memory, rename, re-read the final file.
    # Returns the verified SHA-256 or throws (the partial file then stays).
    if (@('srum_manifest.json', 'srum_index_sha256.txt') -cnotcontains $FinalRel) { throw 'SRUM_WRITE_NAME' }
    $p = Get-SrumPartialRelPath $FinalRel
    if (-not $p.Ok) { throw 'SRUM_WRITE_NAME' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $want = ConvertTo-SrumHexString ($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() }
    $fs = Open-SrumNewPartialStream $OutputFolder $p.Value
    try {
        $fs.Write($Bytes, 0, $Bytes.Length)
        $fs.Flush($true)
    } finally { $fs.Dispose() }
    if ((Get-SrumFileSha256 (Join-SrumOutputRelPath $OutputFolder $p.Value).Value) -cne $want) { throw 'SRUM_RECORD_VERIFY' }
    [void](Complete-SrumPartialFile $OutputFolder $p.Value)
    if ((Get-SrumFileSha256 (Join-SrumOutputRelPath $OutputFolder $FinalRel).Value) -cne $want) { throw 'SRUM_RECORD_VERIFY' }
    return $want
}

function Get-SrumOutputEntries([string]$OutputFolder) {
    # Observed entries of <CaseFolder>_srum\ for the section C decisions: the top level, plus the direct
    # children of srum_files only when it is listed as a plain directory (never deeper, never through a
    # reparse point). Names are reported as found; Get-SrumOutputEntryClass decides what they are.
    if (-not (Test-SrumPlainDirectoryChain $OutputFolder)) { throw 'SRUM_OUTPUT_CHANGED' }
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($i in [System.IO.DirectoryInfo]::new($OutputFolder).GetFileSystemInfos()) {
        $kind = Get-SrumEntryKind ([int]$i.Attributes)
        $list.Add([pscustomobject]@{ RelPath = [string]$i.Name; Kind = $kind })
        if (([string]$i.Name -ceq 'srum_files') -and ($kind -ceq 'Directory')) {
            foreach ($c in [System.IO.DirectoryInfo]::new($OutputFolder + '\srum_files').GetFileSystemInfos()) {
                $list.Add([pscustomobject]@{ RelPath = ('srum_files/' + [string]$c.Name); Kind = (Get-SrumEntryKind ([int]$c.Attributes)) })
            }
        }
    }
    return @($list.ToArray())
}

function Get-SrumCaseLinkFacts([string]$CaseFolder) {
    # Read-only (sec. 4): case_index_sha256 from SUMMARY_SAFE_TO_SHARE.json (at most 4 MiB, strict UTF-8) and a
    # fresh SHA-256 of private\case_index_sha256.txt, both through Open-SrumReadStream (FileShare.Read). Never
    # writes to the case. A missing, oversized or unreadable value becomes $null; Get-SrumCaseLink then records
    # case_link_mismatch=true. The summary value is not trusted here (Get-SrumCaseLink checks its form).
    $sum = $null
    $rec = $null
    try {
        $fs = Open-SrumReadStream ([System.IO.Path]::Combine($CaseFolder, 'SUMMARY_SAFE_TO_SHARE.json'))
        try {
            if ($fs.Length -le 4194304) {
                $buf = [byte[]]::new([int]$fs.Length)
                $off = 0
                while ($off -lt $buf.Length) {
                    $r = $fs.Read($buf, $off, $buf.Length - $off)
                    if ($r -le 0) { break }
                    $off += $r
                }
                if ($off -eq $buf.Length) {
                    $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($buf)
                    if (($text.Length -gt 0) -and ([int]$text[0] -eq 0xFEFF)) { $text = $text.Substring(1) }
                    $v = Get-SrumFact (ConvertFrom-Json -InputObject $text) 'case_index_sha256'
                    if ($v -is [string]) { $sum = $v }
                }
            }
        } finally { $fs.Dispose() }
    } catch { $sum = $null }
    try { $rec = Get-SrumFileSha256 ([System.IO.Path]::Combine($CaseFolder, 'private\case_index_sha256.txt')) } catch { $rec = $null }
    return [pscustomobject]@{ FromSummary = $sum; Recomputed = $rec }
}

function New-SrumOutputDirectory([string]$CaseFolder, [string]$OutputFolder, [string]$OwnerSid) {
    # Creates <CaseFolder>_srum with a protected DACL (FullControl, inherited by children, for the case owner
    # SID that B1 read from the case ACL, SYSTEM and Administrators) and srum_files below it. .NET Framework's
    # CreateDirectory does not fail on an existing folder, so the name must be absent (not even a link) right
    # before, and afterwards each folder must be a plain empty directory; the output folder's ACL must pass
    # Test-SrumOutputAclFacts. A folder made by someone else in between with the same ACL cannot be told apart
    # (point-in-time; section D note). Nothing is removed on failure.
    $o = Get-SrumOutputFolder $CaseFolder
    if ((-not $o.Ok) -or ($o.Value -cne $OutputFolder)) { return (New-SrumResult $false 'ARG_INVALID' $null) }
    if (-not (Test-SrumPlainDirectoryChain $CaseFolder)) { return (New-SrumResult $false 'LOCATION_CHANGED' $null) }
    if ($null -ne (Get-SrumPathAttributes $OutputFolder)) { return (New-SrumResult $false 'OUTPUT_EXISTS' $null) }
    $sec = [System.Security.AccessControl.DirectorySecurity]::new()
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($OwnerSid, 'S-1-5-18', 'S-1-5-32-544')) {
        $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                [System.Security.Principal.SecurityIdentifier]::new($sid),
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                ([System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'),
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow))
    }
    [void][System.IO.Directory]::CreateDirectory($OutputFolder, $sec)
    if (-not (Test-SrumPlainDirectoryChain $OutputFolder)) { return (New-SrumResult $false 'OUTPUT_CHANGED' $null) }
    if (@([System.IO.Directory]::EnumerateFileSystemEntries($OutputFolder)).Count -ne 0) { return (New-SrumResult $false 'OUTPUT_NOT_EMPTY' $null) }
    $acl = Test-SrumOutputAclFacts (Get-SrumCaseAclFacts $OutputFolder) $OwnerSid
    if (-not $acl.Ok) { return $acl }
    $sf = $OutputFolder + '\srum_files'
    if ($null -ne (Get-SrumPathAttributes $sf)) { return (New-SrumResult $false 'OUTPUT_CHANGED' $null) }
    [void][System.IO.Directory]::CreateDirectory($sf)
    if (-not (Test-SrumPlainDirectoryChain $sf)) { return (New-SrumResult $false 'OUTPUT_CHANGED' $null) }
    if (@([System.IO.Directory]::EnumerateFileSystemEntries($sf)).Count -ne 0) { return (New-SrumResult $false 'OUTPUT_NOT_EMPTY' $null) }
    return (New-SrumResult $true 'OK' $null)
}

function Save-SrumEvidenceSet($Validated, $ModuleSha256) {
    # Import-mode preservation into <CaseFolder>_srum\ (sec. 4.2 steps 1, 3, 4, 5) for the value returned by
    # Test-SrumLocationsOnDisk. Order: refuse an elevated token -> require ModuleSha256 (B2-R03) -> re-check
    # the B1 value -> case link facts (read-only) -> re-list the import folder (top level only) and require the
    # same file set as B1 (B2-R01) -> re-check the case ACL and owner SID (B2-R02) -> create the output folders
    # (nothing is written before this point) -> per file:
    # ".partial-" copy with the source hash, flush, re-read hash, rename only on a match -> list the output and
    # decide copy_status (section C) -> shadow_cleanup (Import: not_created) -> manifest (".partial-", flush,
    # verify, rename) -> list again -> hash list over the section C targets (".partial-", flush, verify, rename)
    # -> return the hash list's SHA-256 as a value (for L4's <case>_srum_verification.txt, not written here).
    # Preserve mode needs VSS (gate 4+) and is refused. Returns fixed codes and values only (no path).
    $copy = $null; $cleanup = $null; $link = $null
    try {
        if (Get-SrumIsElevated) { return (New-SrumSaveResult 'IO_ELEVATED_REFUSED' $false $null $null $null $null) }
        $mode = Get-SrumFact $Validated 'Mode'
        if ($mode -ceq 'Preserve') { return (New-SrumSaveResult 'PRESERVE_SOURCE_NOT_IMPLEMENTED' $false $null $null $null $null) }
        if ($mode -cne 'Import') { return (New-SrumSaveResult 'ARG_INVALID' $false $null $null $null $null) }
        # B2-R03: the module hash is required for the manifest. Its identity with the running code is NOT
        # proven here (bootstrap / trust anchor work, B3 and later).
        if (-not (Test-SrumSha256Hex $ModuleSha256)) { return (New-SrumSaveResult 'MODULE_SHA256_INVALID' $false $null $null $null $null) }
        $case = Get-SrumFact $Validated 'CaseFolder'
        $out = Get-SrumFact $Validated 'OutputFolder'
        $owner = Get-SrumFact $Validated 'CaseOwnerSid'
        $imp = Get-SrumFact $Validated 'ImportFolder'
        $cs = Test-SrumCaseFolderSyntax $case
        $os = Get-SrumOutputFolder $case
        $is = Test-SrumImportFolderSyntax $imp $case
        if ((-not $cs.Ok) -or ($cs.Value -cne $case) -or (-not $os.Ok) -or ($os.Value -cne $out) -or (-not $is.Ok) -or ($is.Value -cne $imp)) {
            return (New-SrumSaveResult 'ARG_INVALID' $false $null $null $null $null)
        }
        if (-not ($owner -is [string]) -or ($owner -cnotmatch '^S-1-[0-9]+(-[0-9]+)+\z')) { return (New-SrumSaveResult 'ARG_INVALID' $false $null $null $null $null) }
        $names = [System.Collections.Generic.List[string]]::new()
        $finalRels = [System.Collections.Generic.List[string]]::new()
        foreach ($f in @(Get-SrumFact $Validated 'ImportFiles')) {
            $n = Test-SrumImportFileName $f
            if (-not $n.Ok) { return (New-SrumSaveResult 'ARG_INVALID' $false $null $null $null $null) }
            foreach ($x in $names) {
                if ([string]::Equals($x, $n.Value, [StringComparison]::OrdinalIgnoreCase)) { return (New-SrumSaveResult 'ARG_INVALID' $false $null $null $null $null) }
            }
            $names.Add($n.Value)
            $finalRels.Add('srum_files/' + $n.Value)
        }
        if ($names.Count -eq 0) { return (New-SrumSaveResult 'IMPORT_NO_ALLOWED_FILES' $false $null $null $null $null) }
        $finalRels.Add('srum_manifest.json')
        $finalRels.Add('srum_index_sha256.txt')
        $b = Test-SrumWritePathBudget $out $finalRels.ToArray()
        if (-not $b.Ok) { return (New-SrumSaveResult $b.Code $false $null $null $null $null) }
        if ((-not (Test-SrumPlainDirectoryChain $case)) -or (-not (Test-SrumPlainDirectoryChain $imp))) { return (New-SrumSaveResult 'LOCATION_CHANGED' $false $null $null $null $null) }

        $link = Get-SrumCaseLink (Get-SrumCaseLinkFacts $case)
        $sel = Select-SrumImportEntries (Get-SrumImportEntries $imp)
        # B2-R01: the re-listed selection must be exactly B1's ImportFiles (order aside); no partial set.
        $same = Test-SrumImportSelectionMatch $names.ToArray() @($sel.Selected)
        if (-not $same.Ok) { return (New-SrumSaveResult $same.Code $false $null $null $link $null) }
        # B2-R02: case ACL and owner SID re-checked right before the first write (point-in-time only).
        $caseAcl = Test-SrumCaseAclRecheck (Get-SrumCaseAclFacts $case) $owner
        if (-not $caseAcl.Ok) { return (New-SrumSaveResult $caseAcl.Code $false $null $null $link $null) }

        $d = New-SrumOutputDirectory $case $out $owner
        if (-not $d.Ok) { return (New-SrumSaveResult $d.Code $false $null $null $link $null) }

        $targets = [System.Collections.Generic.List[object]]::new()
        $inSource = [System.Collections.Generic.List[string]]::new()
        $interrupted = $false
        try {
            foreach ($n in $names) {
                $t = [pscustomobject]@{ Name = $n; InSource = (@($sel.Selected) -ccontains $n); FinalPresent = $false; SourceSha256 = $null; DestSha256 = $null; SourceSize = $null; SourceLastWriteUtc = $null }
                $targets.Add($t)
                if (-not $t.InSource) { continue }
                $inSource.Add($n)
                try {
                    $c = Write-SrumPartialCopy $imp $n $out
                    $t.SourceSha256 = $c.SourceSha256
                    $t.DestSha256 = $c.DestSha256
                    $t.SourceSize = $c.SourceSize
                    $t.SourceLastWriteUtc = $c.SourceLastWriteUtc
                    if (Test-SrumHashPairMatch $c.SourceSha256 $c.DestSha256) {
                        [void](Complete-SrumPartialFile $out $c.PartialRel)
                        $t.FinalPresent = $true
                    }
                } catch {
                    # The file stays not final (its .partial-* may remain). A changed output location stops all writes.
                    if (-not (Test-SrumPlainDirectoryChain ($out + '\srum_files'))) { return (New-SrumSaveResult 'OUTPUT_CHANGED_STOPPED' $false $null $null $link $null) }
                }
            }
        } catch {
            $interrupted = $true
        }

        $copy = Get-SrumCopyStatus ([pscustomobject]@{ Interrupted = $interrupted; Targets = @($targets.ToArray()); Entries = @(Get-SrumOutputEntries $out) })
        $cleanup = Get-SrumShadowCleanup ([pscustomobject]@{ ShadowCreated = $false; DeleteSucceeded = $null })
        $m = New-SrumManifestObject ([pscustomobject]@{
                Mode = 'Import'; CaseId = (Get-SrumLeafName $case); CopyResult = $copy; CleanupResult = $cleanup; CaseLinkResult = $link
                Targets = @($targets.ToArray()); VssRecords = @(); SnapshotSource = 'imported_unknown'; PreexistingShadowsUnchanged = $null
                OsBuild = [int][System.Environment]::OSVersion.Version.Build; ModuleSha256 = $ModuleSha256; ImportSkippedCodes = @($sel.SkippedCodes)
            })
        if (-not $m.Ok) { return (New-SrumSaveResult $m.Code $false $copy $cleanup $link $null) }
        $json = ConvertTo-SrumJsonText $m.Value 0
        if ($null -eq $json) { return (New-SrumSaveResult 'MANIFEST_FACTS_INVALID' $false $copy $cleanup $link $null) }
        [void](Write-SrumRecordFile $out 'srum_manifest.json' ([System.Text.UTF8Encoding]::new($false).GetBytes($json + "`n")))

        $inv = Get-SrumOutputInventory @(Get-SrumOutputEntries $out) $inSource.ToArray()
        if (-not $inv.Ok) { return (New-SrumSaveResult $inv.Code $false $copy $cleanup $link $null) }
        $hashes = @{}
        foreach ($rel in @($inv.Value.IndexTargets)) {
            $j = Join-SrumOutputRelPath $out $rel
            if (-not $j.Ok) { return (New-SrumSaveResult $j.Code $false $copy $cleanup $link $null) }
            $hashes[$rel] = Get-SrumFileSha256 $j.Value
        }
        $lines = Get-SrumIndexLines $inv.Value $hashes
        if (-not $lines.Ok) { return (New-SrumSaveResult $lines.Code $false $copy $cleanup $link $null) }
        $text = ConvertTo-SrumIndexText $lines.Value
        if (-not $text.Ok) { return (New-SrumSaveResult $text.Code $false $copy $cleanup $link $null) }
        $indexSha = Write-SrumRecordFile $out 'srum_index_sha256.txt' ([System.Text.UTF8Encoding]::new($false).GetBytes($text.Value))
        return (New-SrumSaveResult 'OK' $true $copy $cleanup $link $indexSha)
    } catch {
        return (New-SrumSaveResult 'IO_ERROR' $false $copy $cleanup $link $null)
    }
}

# ======================================================================================================
# E. Sprint B3 stage 1: PURE bootstrap preparation (design v0.4 r1 sec. 5.2 item 3; plan sec. 4.3 B3).
# Builds TEXT only: a fixed template plus three kinds of checked values (the expected module SHA-256, the Mode
# literal chosen through the allowlist, Base64 of UTF-16LE path strings). Nothing here starts a process, reads or
# hashes a file, or runs code. The template itself has no execution step: it assigns the decoded values and then
# stops with a fixed message. Loading, hash-checking and running the module (elevated or not) is gate 4 and is
# not implemented. N-2 (whether Import runs unelevated) is NOT decided here: the same data builder serves both
# Modes and says nothing about which process or token would use the text.
# ======================================================================================================

function Test-SrumBootstrapHash($Value) {
    # Expected module SHA-256 for the bootstrap: exactly 64 lower-case hex digits (sec. 5.2 item 3,
    # "^[0-9a-f]{64}$", checked with "\z" so a trailing line break is refused too).
    if (($null -eq $Value) -or (($Value -is [string]) -and ($Value.Length -eq 0))) { return (New-SrumResult $false 'BOOT_HASH_MISSING' $null) }
    if (-not (Test-SrumSha256Hex $Value)) { return (New-SrumResult $false 'BOOT_HASH_FORMAT' $null) }
    return (New-SrumResult $true 'OK' $Value)
}

function ConvertTo-SrumBase64Path($Text) {
    # Base64 of the UTF-16LE bytes ([Text.Encoding]::Unicode) of a non-empty string (sec. 5.2 item 3). The result
    # is decoded again and must give back exactly the same string (ordinal), so no character is lost; an unpaired
    # surrogate, which the encoder would replace, is refused. Whether the string is an acceptable PATH is not
    # decided here (New-SrumBootstrapPlan uses the unchanged B1 checks first).
    if (-not ($Text -is [string]) -or ($Text.Length -eq 0)) { return (New-SrumResult $false 'BOOT_B64_INPUT_INVALID' $null) }
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Text))
    $back = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))
    if (-not [string]::Equals($back, $Text, [StringComparison]::Ordinal)) { return (New-SrumResult $false 'BOOT_B64_LOSSY' $null) }
    return (New-SrumResult $true 'OK' $b64)
}

function Test-SrumBase64Value($Value) {
    # A value for a Base64 slot of the template: non-empty, length a multiple of 4, only A-Z a-z 0-9 + / with at
    # most two "=" at the end, decoding to whole UTF-16 code units. Such a value cannot hold a quote, ";", "$",
    # a space or a line break, so it cannot leave its single-quoted literal.
    if (-not ($Value -is [string]) -or ($Value.Length -eq 0) -or (($Value.Length % 4) -ne 0)) { return (New-SrumResult $false 'BOOT_B64_FORMAT' $null) }
    if ($Value -cnotmatch '^[A-Za-z0-9+/]+={0,2}\z') { return (New-SrumResult $false 'BOOT_B64_FORMAT' $null) }
    $n = 0
    try { $n = [Convert]::FromBase64String($Value).Length } catch { return (New-SrumResult $false 'BOOT_B64_FORMAT' $null) }
    if (($n -eq 0) -or (($n % 2) -ne 0)) { return (New-SrumResult $false 'BOOT_B64_FORMAT' $null) }
    return (New-SrumResult $true 'OK' $Value)
}

function New-SrumBootstrapText($ExpectedSha256, $Mode, $ModulePathB64, $CaseFolderB64, $ImportFolderB64) {
    # Fills the FIXED template at its value slots and returns the text (it is never run here). The template is
    # one line of statements separated by "; ", uses single-quoted literals only and no double quote. Checks:
    # hash by Test-SrumBootstrapHash; Mode by Test-SrumMode, and the slot receives the literal that function
    # returns, never the input; paths by Test-SrumBase64Value. ImportFolder is required for Import and must be
    # $null for Preserve (its slot then holds $null). The only operations in the template are the Base64 /
    # UTF-16 decoding of the path values and a final fixed throw.
    $h = Test-SrumBootstrapHash $ExpectedSha256
    if (-not $h.Ok) { return $h }
    $m = Test-SrumMode $Mode
    if (-not $m.Ok) { return $m }
    foreach ($b in @($ModulePathB64, $CaseFolderB64)) {
        $v = Test-SrumBase64Value $b
        if (-not $v.Ok) { return $v }
    }
    $dec1 = '[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('''
    $dec2 = '''))'
    $importExpr = '$null'
    if ($m.Value -ceq 'Import') {
        $v = Test-SrumBase64Value $ImportFolderB64
        if (-not $v.Ok) { return $v }
        $importExpr = $dec1 + $ImportFolderB64 + $dec2
    } elseif ($null -ne $ImportFolderB64) {
        return (New-SrumResult $false 'BOOT_IMPORTFOLDER_NOT_ALLOWED' $null)
    }
    $parts = @(
        '$ErrorActionPreference = ''Stop''',
        ('$nikkeSrumExpectedSha256 = ''' + $h.Value + ''''),
        ('$nikkeSrumMode = ''' + $m.Value + ''''),
        ('$nikkeSrumModulePath = ' + $dec1 + $ModulePathB64 + $dec2),
        ('$nikkeSrumCaseFolder = ' + $dec1 + $CaseFolderB64 + $dec2),
        ('$nikkeSrumImportFolder = ' + $importExpr),
        'throw ''NIKKE-SRUM-BOOTSTRAP: the load / verify / run stage is not implemented (gate 4 not approved). Nothing was run.'''
    )
    return (New-SrumResult $true 'OK' ($parts -join '; '))
}

function New-SrumBootstrapPlan($Request) {
    # Request (IDictionary) with exactly these keys: Mode, CaseFolder, ImportFolder (Import only), ModulePath,
    # ExpectedSha256. Mode / CaseFolder / ImportFolder go through the unchanged B1 Test-SrumArgumentSet, ModulePath
    # through the B1 Test-SrumPathSyntax, the hash through Test-SrumBootstrapHash. Only the normalised values
    # that pass are Base64-encoded and placed in the template, so no path appears in clear in the text.
    # Returns {Text; Mode; OutputFolder}: data only. Nothing is run, and which process or token would use the
    # text is not decided (N-2).
    if (($null -eq $Request) -or -not ($Request -is [System.Collections.IDictionary])) { return (New-SrumResult $false 'ARG_INVALID' $null) }
    foreach ($k in @($Request.Keys)) {
        if (-not ($k -is [string]) -or (@('Mode', 'CaseFolder', 'ImportFolder', 'ModulePath', 'ExpectedSha256') -cnotcontains $k)) {
            return (New-SrumResult $false 'ARG_UNKNOWN' $null)
        }
    }
    $h = Test-SrumBootstrapHash $Request['ExpectedSha256']
    if (-not $h.Ok) { return $h }
    $argSet = @{}
    foreach ($k in @('Mode', 'CaseFolder', 'ImportFolder')) {
        if ($Request.Contains($k)) { $argSet[$k] = $Request[$k] }
    }
    $a = Test-SrumArgumentSet $argSet
    if (-not $a.Ok) { return $a }
    $mp = Test-SrumPathSyntax $Request['ModulePath']
    if (-not $mp.Ok) { return (New-SrumResult $false ('MODULEPATH_' + $mp.Code) $null) }
    $mb = ConvertTo-SrumBase64Path $mp.Value
    if (-not $mb.Ok) { return $mb }
    $cb = ConvertTo-SrumBase64Path $a.Value.CaseFolder
    if (-not $cb.Ok) { return $cb }
    $ib = $null
    if ($a.Value.Mode -ceq 'Import') {
        $ir = ConvertTo-SrumBase64Path $a.Value.ImportFolder
        if (-not $ir.Ok) { return $ir }
        $ib = $ir.Value
    }
    $t = New-SrumBootstrapText $h.Value $a.Value.Mode $mb.Value $cb.Value $ib
    if (-not $t.Ok) { return $t }
    return (New-SrumResult $true 'OK' ([pscustomobject]@{ Text = $t.Value; Mode = $a.Value.Mode; OutputFolder = $a.Value.OutputFolder }))
}

# ======================================================================================================
# F. Gate 4, LIMITED (ledger row 33): the UNELEVATED Import-only execution path. Privileged Preserve, VSS,
# UAC and elevation stay deferred (ledger row 32); nothing here reaches WMI, VSS, a shadow path or a process
# start. Get-SrumImportRunSuffix / New-SrumImportRunText are PURE (text only, unit-tested via the AST). G4-I01
# (ledger row 34): New-SrumImportRunText takes a REQUEST, never text; the unchanged B3 New-SrumBootstrapPlan
# re-validates it and generates the canonical Import text, whose fixed throw alone is replaced by the run suffix.
# The run suffix (never run by the tests) then, in a fresh unelevated Windows PowerShell 5.1 process:
#   stops unless Mode is Import, the language mode is FullLanguage and the token is NOT elevated;
#   turns module auto-loading off and sets Set-StrictMode -Version 2.0 itself (the module's top-level
#   Set-StrictMode is never executed, because the top level is never executed);
#   reads the module ONCE into a byte array (size-capped, FileShare.Read, end of file confirmed), computes the
#   SHA-256 of THOSE bytes and compares it with the expected value; requires the UTF-8 BOM and decodes the SAME
#   bytes as strict UTF-8 (invalid bytes throw); parses the text; requires no parse error, no param/begin/
#   process/dynamicparam block, exactly two non-function top-level statements and exactly the allowlisted
#   function names once each (no nested function definition); defines ONLY those function definitions
#   (their text is taken from the parsed, hash-checked string; the file is never read again), loads
#   Microsoft.PowerShell.Utility from the System32 module path only, calls Invoke-SrumImportEntry with the
#   checked hash, and writes the fixed result as JSON (codes and values only, no path).
# Invoke-SrumImportEntry is the Import-only entry: elevated token -> IO_ELEVATED_REFUSED; Mode other than
# Import -> ENTRY_MODE_NOT_IMPORT; then the unchanged B1 checks and the unchanged Save-SrumEvidenceSet.
# ======================================================================================================

function Get-SrumImportRunSuffix {
    # The FIXED run suffix (one line of statements joined by "; ", single-quoted literals only, no double quote).
    # Only this function holds the dynamic-definition step; it takes no input, so no value reaches it.
    $names = @(
        'New-SrumResult', 'Test-SrumMode', 'Test-SrumCaseId', 'Test-SrumPathSyntax', 'Get-SrumLeafName',
        'Test-SrumPathAtOrBelow', 'Test-SrumCaseFolderSyntax', 'Get-SrumOutputFolder', 'Test-SrumImportFolderSyntax',
        'Test-SrumImportFileName', 'Select-SrumImportEntries', 'Test-SrumArgumentSet', 'Get-SrumFact',
        'Get-SrumEntryKind', 'Test-SrumDriveFacts', 'Test-SrumComponentIdentity', 'Test-SrumComponentFacts',
        'Join-SrumCanonicalPath', 'Test-SrumCaseFilesFacts', 'Test-SrumCaseAclFacts', 'Test-SrumOutputPathBudget',
        'Test-SrumImportLocationFacts', 'Get-SrumDosDeviceTarget', 'Get-SrumDriveFacts',
        'Get-SrumCanonicalComponents', 'Get-SrumCaseFilesFacts', 'Get-SrumCaseAclFacts', 'Get-SrumImportEntries',
        'Test-SrumLocationsOnDisk', 'Test-SrumSha256Hex', 'Test-SrumIndexRelPath', 'Get-SrumOrdinalSorted',
        'Get-SrumOutputEntryClass', 'Get-SrumOutputInventory', 'Get-SrumCopyStatus', 'Get-SrumShadowCleanup',
        'Get-SrumCaseLink', 'Get-SrumIndexLines', 'Test-SrumIndexLines', 'New-SrumStatusRecord',
        'Test-SrumHashPairMatch', 'Get-SrumPartialRelPath', 'Get-SrumFinalRelPath', 'Join-SrumOutputRelPath',
        'Test-SrumWritePathBudget', 'Test-SrumOutputAclFacts', 'ConvertTo-SrumJsonText', 'ConvertTo-SrumIndexText',
        'New-SrumManifestObject', 'New-SrumSaveResult', 'Test-SrumImportSelectionMatch', 'Test-SrumCaseAclRecheck',
        'Get-SrumIsElevated', 'Get-SrumPathAttributes', 'Test-SrumPlainDirectoryChain', 'ConvertTo-SrumHexString',
        'Open-SrumReadStream', 'Get-SrumFileSha256', 'Open-SrumNewPartialStream', 'Complete-SrumPartialFile',
        'Write-SrumPartialCopy', 'Write-SrumRecordFile', 'Get-SrumOutputEntries', 'Get-SrumCaseLinkFacts',
        'New-SrumOutputDirectory', 'Save-SrumEvidenceSet', 'Test-SrumBootstrapHash', 'ConvertTo-SrumBase64Path',
        'Test-SrumBase64Value', 'New-SrumBootstrapText', 'New-SrumBootstrapPlan', 'Get-SrumImportRunSuffix',
        'New-SrumImportRunText', 'Invoke-SrumImportEntry'
    )
    $q = [string][char]39
    $allowed = $q + ($names -join ($q + ', ' + $q)) + $q
    $parts = @(
        '$PSModuleAutoLoadingPreference = ''None''',
        'Microsoft.PowerShell.Core\Set-StrictMode -Version 2.0',
        'if ($nikkeSrumMode -cne ''Import'') { throw ''NIKKE-SRUM-IMPORT: MODE_NOT_IMPORT. Nothing was run.'' }',
        'if ([string]$ExecutionContext.SessionState.LanguageMode -cne ''FullLanguage'') { throw ''NIKKE-SRUM-IMPORT: LANGUAGE_MODE_REFUSED. Nothing was run.'' }',
        '$nikkeSrumId = [Security.Principal.WindowsIdentity]::GetCurrent()',
        'try { $nikkeSrumElevated = ([Security.Principal.WindowsPrincipal]::new($nikkeSrumId)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $nikkeSrumId.Dispose() }',
        'if ($nikkeSrumElevated) { throw ''NIKKE-SRUM-IMPORT: IO_ELEVATED_REFUSED. Nothing was run.'' }',
        '$nikkeSrumStream = [IO.FileStream]::new($nikkeSrumModulePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)',
        'try { $nikkeSrumLength = $nikkeSrumStream.Length; if (($nikkeSrumLength -lt 4) -or ($nikkeSrumLength -gt 4194304)) { throw ''NIKKE-SRUM-IMPORT: MODULE_SIZE'' }; $nikkeSrumBytes = [byte[]]::new([int]$nikkeSrumLength); $nikkeSrumRead = 0; while ($nikkeSrumRead -lt $nikkeSrumBytes.Length) { $nikkeSrumChunk = $nikkeSrumStream.Read($nikkeSrumBytes, $nikkeSrumRead, $nikkeSrumBytes.Length - $nikkeSrumRead); if ($nikkeSrumChunk -le 0) { throw ''NIKKE-SRUM-IMPORT: MODULE_SHORT_READ'' }; $nikkeSrumRead += $nikkeSrumChunk }; if ($nikkeSrumStream.ReadByte() -ne -1) { throw ''NIKKE-SRUM-IMPORT: MODULE_CHANGED'' } } finally { $nikkeSrumStream.Dispose() }',
        '$nikkeSrumSha = [Security.Cryptography.SHA256]::Create()',
        'try { $nikkeSrumHash = [BitConverter]::ToString($nikkeSrumSha.ComputeHash($nikkeSrumBytes)).Replace(''-'', '''').ToLowerInvariant() } finally { $nikkeSrumSha.Dispose() }',
        'if ($nikkeSrumHash -cne $nikkeSrumExpectedSha256) { throw ''NIKKE-SRUM-IMPORT: MODULE_HASH_MISMATCH. Nothing was run.'' }',
        'if (($nikkeSrumBytes[0] -ne 0xEF) -or ($nikkeSrumBytes[1] -ne 0xBB) -or ($nikkeSrumBytes[2] -ne 0xBF)) { throw ''NIKKE-SRUM-IMPORT: MODULE_BOM_MISSING'' }',
        '$nikkeSrumText = [Text.UTF8Encoding]::new($false, $true).GetString($nikkeSrumBytes, 3, $nikkeSrumBytes.Length - 3)',
        'if (($nikkeSrumText.Length -gt 0) -and ([int]$nikkeSrumText[0] -eq 0xFEFF)) { throw ''NIKKE-SRUM-IMPORT: MODULE_BOM_REPEATED'' }',
        '$nikkeSrumTokens = $null',
        '$nikkeSrumErrors = $null',
        '$nikkeSrumAst = [Management.Automation.Language.Parser]::ParseInput($nikkeSrumText, [ref]$nikkeSrumTokens, [ref]$nikkeSrumErrors)',
        'if (@($nikkeSrumErrors).Count -ne 0) { throw ''NIKKE-SRUM-IMPORT: MODULE_PARSE_ERROR'' }',
        'if (($null -ne $nikkeSrumAst.ParamBlock) -or ($null -ne $nikkeSrumAst.BeginBlock) -or ($null -ne $nikkeSrumAst.ProcessBlock) -or ($null -ne $nikkeSrumAst.DynamicParamBlock)) { throw ''NIKKE-SRUM-IMPORT: MODULE_SHAPE'' }',
        ('$nikkeSrumAllowed = @(' + $allowed + ')'),
        '$nikkeSrumSeen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)',
        '$nikkeSrumDefs = [Collections.Generic.List[string]]::new()',
        '$nikkeSrumOther = 0',
        'foreach ($nikkeSrumStmt in $nikkeSrumAst.EndBlock.Statements) { if ($nikkeSrumStmt -is [Management.Automation.Language.FunctionDefinitionAst]) { if ($nikkeSrumStmt.IsFilter -or $nikkeSrumStmt.IsWorkflow -or ($nikkeSrumAllowed -cnotcontains $nikkeSrumStmt.Name) -or (-not $nikkeSrumSeen.Add($nikkeSrumStmt.Name))) { throw ''NIKKE-SRUM-IMPORT: MODULE_FUNCTION_NOT_ALLOWED'' }; $nikkeSrumDefs.Add($nikkeSrumStmt.Extent.Text) } else { $nikkeSrumOther++ } }',
        'if (($nikkeSrumOther -ne 2) -or ($nikkeSrumSeen.Count -ne $nikkeSrumAllowed.Count)) { throw ''NIKKE-SRUM-IMPORT: MODULE_SHAPE'' }',
        'if (@($nikkeSrumAst.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)).Count -ne $nikkeSrumAllowed.Count) { throw ''NIKKE-SRUM-IMPORT: MODULE_NESTED_FUNCTION'' }',
        'Microsoft.PowerShell.Core\Import-Module -Name ([IO.Path]::Combine([Environment]::SystemDirectory, ''WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1'')) -ErrorAction Stop',
        '. ([ScriptBlock]::Create([string]::Join([string][char]10, $nikkeSrumDefs)))',
        '$nikkeSrumResult = Invoke-SrumImportEntry ''Import'' $nikkeSrumCaseFolder $nikkeSrumImportFolder $nikkeSrumHash',
        '$nikkeSrumJson = ConvertTo-SrumJsonText $nikkeSrumResult 0',
        'if ($null -eq $nikkeSrumJson) { throw ''NIKKE-SRUM-IMPORT: RESULT_INVALID'' }',
        '[Console]::Out.WriteLine($nikkeSrumJson)'
    )
    return ($parts -join '; ')
}

function New-SrumImportRunText($Request) {
    # Import run text from a REQUEST, never from caller-supplied text (G4-I01, ledger row 34). The Request is the
    # same dictionary New-SrumBootstrapPlan takes (Mode, CaseFolder, ImportFolder, ModulePath, ExpectedSha256). It
    # goes through the unchanged B3 New-SrumBootstrapPlan, which re-checks every value with the B1 / B3 rules and
    # generates the canonical B3 text; only that generated text is used, so nothing can be added to, removed from
    # or changed in it. Mode must be Import (Preserve is refused, so the B3 stop stays for it). The generated text
    # must end with the B3 fixed throw exactly once; only that throw is replaced by the fixed run suffix.
    $guard = '; throw ''NIKKE-SRUM-BOOTSTRAP: the load / verify / run stage is not implemented (gate 4 not approved). Nothing was run.'''
    $p = New-SrumBootstrapPlan $Request
    if (-not $p.Ok) { return $p }
    if ($p.Value.Mode -cne 'Import') { return (New-SrumResult $false 'RUN_TEXT_NOT_IMPORT' $null) }
    $text = $p.Value.Text
    if (-not ($text -is [string]) -or ($text.Length -le $guard.Length)) { return (New-SrumResult $false 'RUN_TEXT_INVALID' $null) }
    if (($text.IndexOf([char]34) -ge 0) -or ($text.IndexOf([char]10) -ge 0) -or ($text.IndexOf([char]13) -ge 0)) { return (New-SrumResult $false 'RUN_TEXT_INVALID' $null) }
    if ((-not $text.EndsWith($guard, [StringComparison]::Ordinal)) -or ($text.IndexOf($guard, [StringComparison]::Ordinal) -ne ($text.Length - $guard.Length))) {
        return (New-SrumResult $false 'RUN_TEXT_GUARD_MISMATCH' $null)
    }
    return (New-SrumResult $true 'OK' ($text.Substring(0, $text.Length - $guard.Length) + '; ' + (Get-SrumImportRunSuffix)))
}

function Invoke-SrumImportEntry($Mode, $CaseFolder, $ImportFolder, $ModuleSha256) {
    # Import-only entry, called only by the Import run text with the SHA-256 of the bytes it checked and ran.
    # Order: elevated token refused -> Mode must be exactly Import -> module hash form -> B1 argument allowlist
    # (Test-SrumArgumentSet) -> B1 on-disk checks (Test-SrumLocationsOnDisk) -> the unchanged
    # Save-SrumEvidenceSet, which refuses elevation again. Returns the fixed Save-SrumEvidenceSet result shape
    # (codes and values only, never a path). No Preserve, VSS, WMI, UAC or process start is reachable from here.
    try {
        if (Get-SrumIsElevated) { return (New-SrumSaveResult 'IO_ELEVATED_REFUSED' $false $null $null $null $null) }
        if (-not ($Mode -is [string]) -or ($Mode -cne 'Import')) { return (New-SrumSaveResult 'ENTRY_MODE_NOT_IMPORT' $false $null $null $null $null) }
        if (-not (Test-SrumSha256Hex $ModuleSha256)) { return (New-SrumSaveResult 'MODULE_SHA256_INVALID' $false $null $null $null $null) }
        $a = Test-SrumArgumentSet @{ Mode = 'Import'; CaseFolder = $CaseFolder; ImportFolder = $ImportFolder }
        if (-not $a.Ok) { return (New-SrumSaveResult $a.Code $false $null $null $null $null) }
        $loc = Test-SrumLocationsOnDisk $a.Value
        if (-not $loc.Ok) { return (New-SrumSaveResult $loc.Code $false $null $null $null $null) }
        if ((Get-SrumFact $loc.Value 'Mode') -cne 'Import') { return (New-SrumSaveResult 'ENTRY_MODE_NOT_IMPORT' $false $null $null $null $null) }
        return (Save-SrumEvidenceSet $loc.Value $ModuleSha256)
    } catch {
        return (New-SrumSaveResult 'ENTRY_ERROR' $false $null $null $null $null)
    }
}
