#requires -Version 5.1
<#
NIKKE B0 Evidence Collector v0.2.1-rc3 (release candidate) / rc2: drive type is checked before any volume query (no
query to network drives); network-located profile/source paths are refused before access. rc1 is kept as tag b0-collector-v0.2.1-rc1.
rc3: long destinations (short temporary name, length checks, own issue code), copies re-checked when the case is closed, smaller files are
still copied after one that does not fit, the profile Temp folder is listed also when the tool runs with another TEMP.
v0.2.1-review: review fixes (see REVIEW_v0.2.1.md). Not approved for distribution.
Acquisition only: no malware execution, cleanup, registry mutation, persistence changes,
network requests, VSS creation, SRUM DB bypass, or memory dumping.
Only writes to newly created case folder under approved local NTFS/ReFS destination.
Raw collected data can contain passwords, browser tokens and personal information.
A LIVE Windows collection is not an atomic forensic disk image.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$DestinationRoot,
    [string[]]$LauncherDir=@(),
    [switch]$IncludeFullTbsCache,
    [switch]$IncludeOtherProfiles,
    [switch]$IncludeSecurityLog,
    [switch]$CaptureSensitiveTempFiles,
    [switch]$CaptureAdvancedMetadata,
    [string]$ExistingSrumCopy,
    [switch]$SkipEventLogExport,
    [switch]$AllowSystemVolumeDestination,
    [Parameter(Mandatory=$true)][switch]$IUnderstandSensitiveData,
    [ValidateRange(1,4096)][int]$MaxSingleFileMiB=128,
    [ValidateRange(64,16384)][int]$MaxTotalMiB=3072,
    [ValidateRange(100,40000)][int]$MaxFiles=10000,
    [ValidateRange(120,7200)][int]$MaxSeconds=900,
    [ValidateRange(10,180)][int]$EventExportTimeoutSeconds=90,
    [ValidateRange(16,2048)][int]$MaxEventLogMiB=512,
    # debug.log is append-only across launches and is the primary evidence: separate, larger cap.
    [ValidateRange(16,8192)][int]$MaxLauncherLogMiB=2048,
    # Separate time cap for hashing the whole case at the end (P-B1); runs even after -MaxSeconds is reached.
    [ValidateRange(30,7200)][int]$MaxIndexSeconds=600,
    # Collection normally refuses to start while launcher/tbs_browser/Chrome are running.
    [switch]$AllowRunningTargets
)

# Until Assert-TrustedSession has run, top-level code uses only module-qualified cmdlets and .NET APIs,
# so a function planted in a calling session cannot run before the shadowing check.
Microsoft.PowerShell.Core\Set-StrictMode -Version 2.0
$ErrorActionPreference='Stop'
# Fail safe before any write if AppLocker/WDAC put this session in Constrained Language Mode. Never bypass it.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    throw 'PowerShell is not in FullLanguage mode (CLM/AppLocker/WDAC). Nothing was collected; do not attempt to bypass.'
}
# Trusted system locations come from Windows APIs, never from (user-overridable) environment variables.
$script:winDir=[Environment]::GetFolderPath('Windows')
$script:sysDir=[Environment]::SystemDirectory
$script:sysRoot=[IO.Path]::GetPathRoot($script:winDir)
$script:pf64=[Environment]::GetFolderPath('ProgramFiles')
$script:pf86=[Environment]::GetFolderPath('ProgramFilesX86')
# Restrict module auto-loading to Windows-owned module folders for this process only (restored at exit).
$script:origModulePath=$env:PSModulePath
$script:trustedModuleRoots=@([IO.Path]::Combine($PSHOME,'Modules'), [IO.Path]::Combine($script:pf64,'WindowsPowerShell','Modules'))
$env:PSModulePath=($script:trustedModuleRoots -join ';')
$script:catCopied=@{}
$script:seenSources=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:fatal=$false
$script:completedNormally=$false
$script:avBlocked=0
$script:spaceExhausted=$false
$script:spaceLow=$false
$script:spaceReserve=[long]64 * 1MB
# C2a-01: the file APIs of Windows PowerShell 5.1 fail from 260 characters (files) / 248 characters (folders) on. The longest fixed-layout
# path below the destination is \NIKKE_B0_<16>_<8>\evidence_files\chrome_suspect\current\<64 hex>\platform_experience_helper.dll.old = 173.
$script:MaxFilePath=259
$script:MaxFolderPath=247
$script:MaxDestinationLength=86
$script:pathTooLong=0
$script:closeLost=0
$script:closeUnverified=0
$script:closeChromeLost=0
$script:closeCheck='not_completed'
$script:tempLocations=0
$script:tempNotScanned=0
$script:begin=[DateTime]::UtcNow
$script:sw=[Diagnostics.Stopwatch]::StartNew()
$script:caseRoot=$null
$script:items=[System.Collections.ArrayList]::new()
$script:issues=[System.Collections.ArrayList]::new()
$script:coverage=[ordered]@{}
$script:copiedCount=0
$script:copiedBytes=[long]0
$script:skippedCount=0
$script:budgetSkipped=0
$script:treeTruncConfirmed=$false
$script:issuesFrozen=$false
$script:lateIssues=0
$script:runtimePhases=[System.Collections.ArrayList]::new()
$script:runtimeChildren=[System.Collections.ArrayList]::new()
$script:runtimeGaps=[System.Collections.ArrayList]::new()
$script:regMatched=0
$script:regAccepted=0
$script:regRejected=0
$script:unstableCount=0
$script:failedCount=0
$script:totalBudget=[long]$MaxTotalMiB * 1MB
$script:fileBudget=[long]$MaxSingleFileMiB * 1MB
$script:budgetReached=$false
$script:isAdmin=$false
$script:profileRows=@()
$script:launcherFound=0
$script:logCopies=0
$script:eventBytes=[long]0
$script:eventTotalBudget=[long]1024 * 1MB

function Add-Issue([string]$Code,[string]$Scope,[string]$Detail) {
    # After collection_issues.json is final (P-B1 step F4) nothing may be added, or issues_count would disagree with it.
    if ($script:issuesFrozen) { $script:lateIssues++; return }
    [void]$script:issues.Add([pscustomobject]@{
        code=$Code; scope=$Scope; detail=$Detail; recorded_utc=[DateTime]::UtcNow.ToString('o')
    })
}
function Save-Json([string]$Relative,[object]$Value) {
    $path=[IO.Path]::Combine($script:caseRoot,'private',$Relative)
    $dir=[IO.Path]::GetDirectoryName($path)
    if (-not [IO.Directory]::Exists($dir)) { [IO.Directory]::CreateDirectory($dir)|Out-Null }
    $json=ConvertTo-Json -InputObject $Value -Depth 14
    [IO.File]::WriteAllText($path,$json, ([System.Text.UTF8Encoding]::new($false)))
}
function Normalize-Local([string]$Value,[string]$Label) {
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -notmatch '^[a-zA-Z]:\\') {
        throw "$Label must be an absolute drive-letter path"
    }
    $p=[IO.Path]::GetFullPath($Value)
    if ($p.StartsWith('\\') -or $p.StartsWith('//')) { throw "$Label is not local" }
    if ($p.Length -gt 3) { $p=$p.TrimEnd('\') }
    return $p
}
function Test-LocalReadyDrive($Drive) {
    # rc2 (B1): DriveType comes from GetDriveType and does not contact a remote server. Only Fixed/Removable drives are
    # then asked IsReady (a volume query); Network, CDRom etc. are never queried.
    try {
        if (@('Fixed','Removable') -notcontains [string]$Drive.DriveType) { return $false }
        return [bool]$Drive.IsReady
    } catch { return $false }
}
function Test-LocalPathString([string]$Path) {
    # rc2 (I3): string + drive type only; the path itself is NOT accessed. True only for X:\... on a Fixed/Removable drive.
    # UNC, \\?\ device paths, relative paths, mapped network letters and unknown letters are false.
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^[A-Za-z]:\\') { return $false }
    try { return (@('Fixed','Removable') -contains [string]([IO.DriveInfo]::new($Path.Substring(0,3)).DriveType)) }
    catch { return $false }
}
function Below([string]$Child,[string]$Parent) {
    $c=$Child.TrimEnd('\'); $p=$Parent.TrimEnd('\')
    return $c.Equals($p,[StringComparison]::OrdinalIgnoreCase) -or
        $c.StartsWith($p+'\',[StringComparison]::OrdinalIgnoreCase)
}
function Check-NoReparse([string]$FullPath) {
    $full=[IO.Path]::GetFullPath($FullPath)
    $cur=[IO.Path]::GetPathRoot($full)
    foreach($part in ($full.Substring($cur.Length) -split '\\')) {
        if (-not $part) { continue }
        $cur=[IO.Path]::Combine($cur,$part)
        if ([IO.File]::Exists($cur) -or [IO.Directory]::Exists($cur)) {
            $attrs=[IO.File]::GetAttributes($cur)
            if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'Reparse point encountered (refused)'
            }
        }
    }
}
function Get-Sha256Hex([string]$Path) {
    # Read-only hash with permissive sharing (does not fail just because another process has the file open).
    $fs=$null; $h=$null
    try {
        $fs=[IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,
            ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete),131072,[IO.FileOptions]::SequentialScan)
        $h=[Security.Cryptography.SHA256]::Create()
        return ([BitConverter]::ToString($h.ComputeHash($fs))).Replace('-','')
    } finally {
        if ($null -ne $h) { $h.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }
}
function Test-SecurityProductBlock([object]$ErrorRecord) {
    # ERROR_VIRUS_INFECTED (0x800700E1) / ERROR_VIRUS_DELETED (0x800700E2)
    $ex=$ErrorRecord.Exception
    while ($null -ne $ex) {
        if ($ex.HResult -eq -2147024671 -or $ex.HResult -eq -2147024670) { return $true }
        $ex=$ex.InnerException
    }
    return $false
}
function Test-PathTooLongError([object]$ErrorRecord) {
    $ex=$ErrorRecord.Exception
    while ($null -ne $ex) { if ($ex -is [IO.PathTooLongException]) { return $true }; $ex=$ex.InnerException }
    return $false
}
function Add-CategoryCopy([string]$Category) {
    if ($script:catCopied.ContainsKey($Category)) { $script:catCopied[$Category]++ } else { $script:catCopied[$Category]=1 }
}
function Get-CategoryCopies([string]$Prefix) {
    $sum=0
    foreach($k in @($script:catCopied.Keys)) { if ($k.StartsWith($Prefix,[StringComparison]::Ordinal)) { $sum+=$script:catCopied[$k] } }
    return $sum
}
function Get-RunningTargets {
    # Read-only process name check via .NET (no module needed). Nothing is stopped.
    $names=@('nikke_launcher','nikke_launcher_hmt','nikke_launcher_google','tbs_browser','intl_service','chrome')
    $hits=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach($p in [Diagnostics.Process]::GetProcesses()) {
        try { if ($names -contains $p.ProcessName) { [void]$hits.Add($p.ProcessName.ToLowerInvariant()) } }
        catch {}
        finally { $p.Dispose() }
    }
    # Emit each name (callers wrap with @()); a comma-wrapped array would nest under @().
    foreach($h in $hits) { $h }
}
function Assert-TrustedSession {
    # Refuse to run if commands used by this script are shadowed by aliases/functions (e.g. a planted profile),
    # or if modules from user-writable locations are already loaded into this session.
    $critical=@('Select-Object','ConvertTo-Json','Get-CimInstance','Get-WinEvent','Get-DnsClientCache',
        'Get-NetTCPConnection','Get-NetUDPEndpoint','Get-ScheduledTask','New-Object','Out-Null',
        'Write-Host','Write-Warning','Set-StrictMode','ForEach-Object')
    # These are legitimately Functions: Windows ships them as CDXML modules under $PSHOME\Modules.
    # A Function with such a name is accepted only from exactly that module loaded from a trusted root.
    $cdxml=@{'Get-DnsClientCache'='DnsClient'; 'Get-NetTCPConnection'='NetTCPIP'; 'Get-NetUDPEndpoint'='NetTCPIP'; 'Get-ScheduledTask'='ScheduledTasks'}
    # Inspect only what is ALREADY defined (alias:/function: drives, which include filters). Get-Command would
    # auto-import the CDXML modules, whose generated code would call any planted function before this check ends.
    $items=$ExecutionContext.InvokeProvider.Item
    foreach($c in $critical) {
        if ($items.Exists(('alias:\'+$c),$false,$true)) { throw ('Command shadowing detected ('+$c+'). Start a new process: powershell.exe -NoProfile -File ...') }
        if (-not $items.Exists(('function:\'+$c),$false,$true)) { continue }
        foreach($s in @($items.Get(('function:\'+$c),$false,$true))) {
            $ok=$false
            if ($s.CommandType -eq [Management.Automation.CommandTypes]::Function -and $cdxml.ContainsKey($c) -and
                $null -ne $s.Module -and $s.Module.Name -eq $cdxml[$c] -and -not [string]::IsNullOrEmpty($s.Module.Path)) {
                $mp=[IO.Path]::GetFullPath($s.Module.Path)
                foreach($r in $script:trustedModuleRoots) { if (Below $mp $r) { $ok=$true } }
            }
            if (-not $ok) { throw ('Command shadowing detected ('+$c+'). Start a new process: powershell.exe -NoProfile -File ...') }
        }
    }
    foreach($m in @(Microsoft.PowerShell.Core\Get-Module)) {
        # No name-based exception: the real Microsoft.PowerShell.Core is a snap-in and never appears in Get-Module,
        # while a module with that name can be imported from any folder.
        $trusted=$false
        if (-not [string]::IsNullOrEmpty($m.Path)) {
            $mp=[IO.Path]::GetFullPath($m.Path)
            foreach($r in $script:trustedModuleRoots) { if (Below $mp $r) { $trusted=$true } }
            # Binary modules shipped with Windows (e.g. CimCmdlets): manifest folder is under $PSHOME\Modules,
            # but Path points to the Windows-owned GAC. Accept only that exact combination.
            if (-not $trusted -and -not [string]::IsNullOrEmpty($m.ModuleBase) -and
                (Below $mp ([IO.Path]::Combine($script:winDir,'Microsoft.NET','assembly')))) {
                $mb=[IO.Path]::GetFullPath($m.ModuleBase)
                foreach($r in $script:trustedModuleRoots) { if (Below $mb $r) { $trusted=$true } }
            }
        }
        if (-not $trusted) { throw ('Module loaded from an untrusted location ('+$m.Name+'). Start a new process: powershell.exe -NoProfile -File ...') }
    }
}
function Start-Phase([string]$Name) {
    # P-B7: facts only (phase name and UTC times). An unfinished phase keeps end_utc=null / not_completed.
    [void]$script:runtimePhases.Add([pscustomobject]@{name=$Name; start_utc=[DateTime]::UtcNow.ToString('o'); end_utc=$null; status='not_completed'})
}
function Complete-Phase {
    $p=$script:runtimePhases[$script:runtimePhases.Count-1]
    $p.end_utc=[DateTime]::UtcNow.ToString('o'); $p.status='completed'
}
function Get-RuntimeInfo {
    # Facts about this collector process for STEP 2 correlation. No paths, user names or command lines.
    # A value that cannot be read is left null and the gap is listed; nothing is guessed.
    $pidv=$null; $startv=$null
    try {
        $cp=[Diagnostics.Process]::GetCurrentProcess()
        try {
            $pidv=$cp.Id
            try { $startv=$cp.StartTime.ToUniversalTime().ToString('o') } catch { [void]$script:runtimeGaps.Add('collector_process_start_unavailable: '+$_.Exception.GetType().Name) }
        } finally { $cp.Dispose() }
    } catch { [void]$script:runtimeGaps.Add('collector_process_unavailable: '+$_.Exception.GetType().Name) }
    return [ordered]@{schema='nikke-b0-runtime-v1'; collector_pid=$pidv; collector_process_start_utc=$startv;
        script_start_utc=$script:begin.ToString('o'); finalize_start_utc=[DateTime]::UtcNow.ToString('o');
        phases=@($script:runtimePhases.ToArray()); child_processes=@($script:runtimeChildren.ToArray()); missing=@($script:runtimeGaps.ToArray())}
}
function Remaining-Time { return $script:sw.Elapsed.TotalSeconds -lt $MaxSeconds }
function Can-Copy {
    if ($script:spaceExhausted -or -not (Remaining-Time) -or $script:copiedCount -ge $MaxFiles -or
        $script:copiedBytes -ge $script:totalBudget) {
        $script:budgetReached=$true
        return $false
    }
    return $true
}
function Get-DestinationFree {
    # Free bytes on the volume of the case folder (one place, so that the low-space branch can be tested without filling a drive).
    return [long]([IO.DriveInfo]::new([IO.Path]::GetPathRoot($script:caseRoot)).AvailableFreeSpace)
}
function Test-DestinationLength([string]$Dest) {
    # C2a-01 (pure): $true when every fixed-layout path below $Dest fits. Checked before anything is written.
    return ($Dest.TrimEnd('\').Length -le $script:MaxDestinationLength)
}
function Check-Destination {
    $dest=Normalize-Local $DestinationRoot 'DestinationRoot'
    $root=[IO.Path]::GetPathRoot($dest)
    if ($dest.TrimEnd('\').Equals($root.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)) {
        throw 'DestinationRoot cannot be the volume root'
    }
    if (-not (Test-DestinationLength $dest)) {
        throw ('DestinationRoot path is too long ('+$dest.TrimEnd('\').Length+' characters; at most '+$script:MaxDestinationLength+'). Choose a shorter folder such as <drive>:\NIKKE_IR. Nothing was written.')
    }
    # Refuse folders nested in common game-data or Windows user profile roots.
    # The output must not be placed inside a source installation even if -LauncherDir is omitted.
    if ($dest -match '(?i)\\(?:NIKKE|NIKKE_GOOGLE|NIKKE_HMT|nikke_launcher|nikke_launcher_google|nikke_launcher_hmt)(?:\\|$)' -or
        $dest -match '(?i)\\Users\\[^\\]+\\') {
        throw 'Destination is inside a potential source installation or user profile (refused)'
    }
    foreach($deny in @($env:USERPROFILE,$env:APPDATA,$env:LOCALAPPDATA,$script:winDir,$script:pf64,$script:pf86)) {
        if (-not [string]::IsNullOrWhiteSpace($deny)) {
            $d=[IO.Path]::GetFullPath($deny)
            if (Below $dest $d) { throw 'Destination within protected/system/user directory is refused' }
        }
    }
    $drive=[IO.DriveInfo]::new($root)
    # rc2 (B1): drive type first; nothing on a non-local drive is touched (no reparse walk, no IsReady).
    if (@('Fixed','Removable') -notcontains [string]$drive.DriveType) { throw 'Destination must be local' }
    Check-NoReparse $dest
    if (-not $drive.IsReady) { throw 'Destination volume is not ready' }
    if ($drive.DriveFormat -notin @('NTFS','ReFS')) { throw 'NTFS/ReFS is required for ACL control' }
    # SUBST/virtual drive letters can alias a folder inside a user profile or the system volume.
    # A real volume letter is listed by Win32_Volume; a SUBST letter is not.
    $volumeLetters=$null
    # Fail closed: without this check a SUBST letter could redirect writes into a source profile.
    try { $volumeLetters=@(Get-CimInstance Win32_Volume -ErrorAction Stop | ForEach-Object { [string]$_.DriveLetter }) }
    catch { throw 'Destination volume check (Win32_Volume) failed; SUBST/mapped letters cannot be excluded. Nothing was written.' }
    if (-not ($volumeLetters -contains $root.Substring(0,2))) {
        throw 'Destination drive letter is not a mounted volume (SUBST or mapping refused).'
    }
    if ($root.Equals($script:sysRoot,[StringComparison]::OrdinalIgnoreCase) -and
        -not $AllowSystemVolumeDestination) {
        throw 'The Windows system volume is refused by default. Use an external NTFS volume, or explicit -AllowSystemVolumeDestination after reviewing USN impact.'
    }
    if ($root.Equals($script:sysRoot,[StringComparison]::OrdinalIgnoreCase)) {
        Add-Issue 'system_volume_destination' 'destination' 'Collection writes may wrap NTFS USN evidence on this same volume.'
    }
    foreach($value in @($LauncherDir)) {
        if (-not [string]::IsNullOrWhiteSpace($value) -and $value -match '^[a-zA-Z]:\\' -and
            [IO.Path]::GetPathRoot($value).Equals($root,[StringComparison]::OrdinalIgnoreCase)) {
            Add-Issue 'destination_on_source_volume' 'destination' 'Destination shares a volume with a Launcher source; USN history on that volume may be overwritten.'
        }
    }
    if ($drive.AvailableFreeSpace -lt [Math]::Min([long]512MB,[long]$MaxTotalMiB*1MB)) {
        Add-Issue 'low_free_space' 'destination' 'Available space may be insufficient for evidence.'
    }
    [IO.Directory]::CreateDirectory($dest)|Out-Null
    Check-NoReparse $dest
    return $dest
}
function Get-CaseAclSids([Security.Principal.SecurityIdentifier]$Who) {
    return @($Who, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'), [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
}
function Test-CaseAcl([string]$Path,[Security.Principal.SecurityIdentifier]$Who) {
    # Re-read and verify: owner is the current user, DACL protected, exactly the 3 expected explicit FullControl allows.
    $sec=[IO.Directory]::GetAccessControl($Path)
    $owner=$sec.GetOwner([Security.Principal.SecurityIdentifier])
    if ($null -eq $owner -or -not $owner.Equals($Who) -or -not $sec.AreAccessRulesProtected) { return $false }
    $rules=@($sec.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    $want=@(Get-CaseAclSids $Who | ForEach-Object { $_.Value })
    if ($rules.Count -ne $want.Count) { return $false }
    $seen=@{}
    $inh=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($r in $rules) {
        if ($r.IsInherited -or $r.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { return $false }
        if ($r.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) { return $false }
        if ($r.InheritanceFlags -ne $inh -or $r.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None) { return $false }
        $v=$r.IdentityReference.Value
        if ($want -notcontains $v -or $seen.ContainsKey($v)) { return $false }
        $seen[$v]=$true
    }
    return $true
}
function New-Case([string]$Dest) {
    $name='NIKKE_B0_{0}_{1}' -f [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'),([Guid]::NewGuid().ToString('N').Substring(0,8))
    $path=[IO.Path]::Combine($Dest,$name)
    if ([IO.Directory]::Exists($path) -or [IO.File]::Exists($path)) { throw 'Case folder name already exists; no evidence collected.' }
    $who=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $created=$false
    try {
        $acl=[System.Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        foreach($sid in (Get-CaseAclSids $who)) {
            $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
                $sid,[Security.AccessControl.FileSystemRights]::FullControl,
                ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),
                [Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
            $acl.AddAccessRule($rule)
        }
        # The protected DACL is applied atomically at creation: the folder never exists with inherited permissions.
        [IO.Directory]::CreateDirectory($path,$acl)|Out-Null
        $created=$true
        # Writing the owner needs WRITE_OWNER, which a standard user often lacks; rewrite it only if it is not
        # already the current user (e.g. elevated tokens may default the owner to BUILTIN\Administrators).
        $curOwner=[IO.Directory]::GetAccessControl($path,[Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier])
        if ($null -eq $curOwner -or -not $curOwner.Equals($who)) {
            $own=[System.Security.AccessControl.DirectorySecurity]::new()
            $own.SetOwner($who)
            [IO.Directory]::SetAccessControl($path,$own)
        }
        if (-not (Test-CaseAcl $path $who)) { throw 'case ACL verification failed' }
    } catch {
        if ($created) { try { [IO.Directory]::Delete($path,$true) } catch {} }
        throw 'Unable to set restricted case directory ACL; no evidence collected.'
    }
    foreach($sub in @('private','evidence_files')) { [IO.Directory]::CreateDirectory([IO.Path]::Combine($path,$sub))|Out-Null }
    return $path
}
function Get-CollectorTokenFacts {
    # E-RC1 P-2: facts of THIS process token (read only). WindowsIdentity.Groups lists ENABLED groups only: in a filtered
    # (non-elevated) token the privileged groups are deny-only and absent, so mere membership is not treated as elevation.
    $id=$null
    try {
        $id=[Security.Principal.WindowsIdentity]::GetCurrent()
        $sid=$null; if ($null -ne $id.User) { $sid=[string]$id.User.Value }
        $svc=$false; $priv=$false
        foreach($g in @($id.Groups)) {
            if ($null -eq $g) { continue }; $gv=[string]$g.Value
            if ($gv -ceq 'S-1-5-6') { $svc=$true }
            if (@('S-1-5-32-544','S-1-5-32-547','S-1-5-32-548','S-1-5-32-549','S-1-5-32-550','S-1-5-32-551','S-1-5-32-556') -ccontains $gv) { $priv=$true }
        }
        $adm=(New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        return [pscustomobject]@{sid=$sid; admin=([bool]$adm -or $priv); service=[bool]$svc}
    } catch { return $null }
    finally { if ($null -ne $id) { $id.Dispose() } }
}
function Test-CollectorLaunchToken($Facts,[bool]$PrivilegedContract) {
    # E-RC1 P-2 (pure): '' = allowed, otherwise a fixed refusal code. Unknown token -> refused. A normal start (no privileged
    # option) must not be elevated, SYSTEM or a service. The EXISTING explicit privileged contract (-IncludeOtherProfiles /
    # -IncludeSecurityLog) is left as it was (its SYSTEM / service handling is an owner decision, not changed here).
    if ($null -eq $Facts) { return 'token_unknown' }
    $sid=[string]$Facts.sid
    if ($sid -cnotmatch '^S-1-\d+(-\d+)+$' -or -not ($Facts.admin -is [bool]) -or -not ($Facts.service -is [bool])) { return 'token_unknown' }
    if ($PrivilegedContract) { return '' }
    if ($Facts.service -or $sid -cmatch '^S-1-5-(18|19|20)$' -or $sid -cmatch '^S-1-5-(80|82|83|90|96)-') { return 'service_account' }
    if ($Facts.admin) { return 'elevated' }
    return ''
}
function Is-Admin {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Store-File([string]$Source,[string]$Relative,[string]$Category,[long]$FileCap=0) {
    # Emits nothing to the pipeline. Success is recorded via counters/manifest only.
    if (-not (Can-Copy)) {
        # Budget used up: record the skip (it used to vanish silently). Only an existing, not yet copied file counts;
        # a candidate that does not exist is not "left uncopied".
        if (-not $script:seenSources.Contains($Source) -and [IO.File]::Exists($Source)) {
            $script:skippedCount++; $script:budgetSkipped++
            Add-Issue 'budget_skip' $Category $Source
        }
        return
    }
    $part=$null
    $cap=if($FileCap -gt 0){$FileCap}else{$script:fileBudget}
    try {
        $Source=Normalize-Local $Source 'Source'
        if ($script:seenSources.Contains($Source)) { return }
        Check-NoReparse $Source
        if (Below $Source $script:caseRoot) { throw 'Evidence source points into case folder' }
        $fi=[IO.FileInfo]::new($Source)
        if (-not $fi.Exists) { Add-Issue 'missing' $Category $Source; $script:skippedCount++; return }
        if (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse file refused' }
        $beforeSize=[long]$fi.Length
        $beforeModified=$fi.LastWriteTimeUtc
        $beforeCreation=$fi.CreationTimeUtc
        if ($beforeSize -gt $cap -or $beforeSize -gt ($script:totalBudget-$script:copiedBytes)) {
            Add-Issue 'file_size_budget' $Category $Source
            $script:skippedCount++
            return
        }
        $free=Get-DestinationFree
        if ($free -lt ($beforeSize + $script:spaceReserve)) {
            # C2a-02: only THIS file does not fit; smaller files are still tried (each one passes this same check, so the reserve is never
            # used). Copying stops for good only when less than 1 MiB above the reserve is left.
            if (($free - $script:spaceReserve) -lt [long]1MB) { $script:spaceExhausted=$true }
            $script:spaceLow=$true; $script:budgetReached=$true
            Add-Issue 'destination_space_low' $Category $Source
            $script:skippedCount++
            return
        }
        $evRoot=[IO.Path]::Combine($script:caseRoot,'evidence_files')+'\'
        $dst=[IO.Path]::GetFullPath([IO.Path]::Combine($evRoot,$Relative))
        # copy_relative is what STEP 2 uses for a moved case; the copy must never be written outside evidence_files.
        if (-not $dst.StartsWith($evRoot,[StringComparison]::OrdinalIgnoreCase) -or $dst.Length -le $evRoot.Length) { throw 'Copy destination escapes evidence_files (refused)' }
        $copyRel=$dst.Substring($evRoot.Length)
        $parent=$dst.Substring(0,$dst.LastIndexOf('\'))
        # C2a-01: a path that cannot be written is recorded as such (not mixed up with an access failure); nothing is created for it.
        if ($dst.Length -gt $script:MaxFilePath -or $parent.Length -gt $script:MaxFolderPath) {
            $script:failedCount++; $script:pathTooLong++
            Add-Issue 'copy_path_too_long' $Category $Source
            return
        }
        [IO.Directory]::CreateDirectory($parent)|Out-Null
        # C2a-01: the temporary copy is made directly below evidence_files with a short fixed-length name (it used to repeat the final name and
        # added 41 characters to the longest path, so copies failed although the final path fitted). Same volume: the Move stays a rename.
        $part=$evRoot+'.partial-'+[Guid]::NewGuid().ToString('N')
        $srcStream=$null; $dstStream=$null; $sha=$null
        $copied=[long]0
        try {
            $srcStream=[IO.FileStream]::new($Source,[IO.FileMode]::Open,[IO.FileAccess]::Read,
                ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete),131072,[IO.FileOptions]::SequentialScan)
            $dstStream=[IO.FileStream]::new($part,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,131072)
            $sha=[Security.Cryptography.SHA256]::Create()
            $buffer=New-Object byte[] 131072
            while (($n=$srcStream.Read($buffer,0,$buffer.Length)) -gt 0) {
                if (-not (Remaining-Time) -or ($copied+$n) -gt $cap -or
                    ($copied+$script:copiedBytes+$n) -gt $script:totalBudget) {
                    $script:budgetReached=$true
                    throw 'Copy time or byte limit exceeded'
                }
                $dstStream.Write($buffer,0,$n)
                [void]$sha.TransformBlock($buffer,0,$n,$buffer,0)
                $copied+=$n
            }
            [void]$sha.TransformFinalBlock((New-Object byte[] 0),0,0)
            $streamHash=([BitConverter]::ToString($sha.Hash)).Replace('-','')
            $dstStream.Flush()
        } finally {
            if ($null -ne $dstStream) { $dstStream.Dispose() }
            if ($null -ne $srcStream) { $srcStream.Dispose() }
            if ($null -ne $sha) { $sha.Dispose() }
        }
        $dstHash=Get-Sha256Hex $part
        if ($streamHash -ne $dstHash -or $copied -ne ([IO.FileInfo]::new($part)).Length) {
            throw 'Destination hash/length differs from copied source byte stream'
        }
        $fi.Refresh()
        $changed=($fi.Length -ne $beforeSize -or $fi.LastWriteTimeUtc -ne $beforeModified -or $copied -ne $beforeSize)
        $afterHash=$null
        if (-not $changed) {
            try { $afterHash=Get-Sha256Hex $Source }
            catch { Add-Issue 'source_rehash_unavailable' $Category $Source }
            if ($null -ne $afterHash -and $afterHash -ne $streamHash) { $changed=$true }
        }
        if ($changed) {
            $script:unstableCount++
            Add-Issue 'source_changed_during_collection' $Category $Source
        }
        [IO.File]::Move($part,$dst)
        $part=$null
        try {
            [IO.File]::SetCreationTimeUtc($dst,$beforeCreation)
            [IO.File]::SetLastWriteTimeUtc($dst,$beforeModified)
        } catch { Add-Issue 'copied_timestamp_preservation_failed' $Category $_.Exception.Message }
        $script:copiedCount++
        $script:copiedBytes+=$copied
        [void]$script:seenSources.Add($Source)
        Add-CategoryCopy $Category
        [void]$script:items.Add([pscustomobject]@{
            type='file'; category=$Category; source=$Source; copy=$dst; copy_relative=$copyRel;
            bytes=$copied; source_size_at_start=$beforeSize;
            source_created_utc=$beforeCreation.ToString('o'); source_modified_utc=$beforeModified.ToString('o');
            acquisition_stream_sha256=$streamHash; copy_sha256=$dstHash;
            source_rehash_sha256=$afterHash; source_changed_or_unstable=$changed;
            rehash_available=($null -ne $afterHash)
        })
    } catch {
        $script:failedCount++
        if (Test-SecurityProductBlock $_) {
            $script:avBlocked++
            Add-Issue 'blocked_by_security_product' $Category $Source
        } elseif (Test-PathTooLongError $_) {
            $script:pathTooLong++
            Add-Issue 'copy_path_too_long' $Category $Source
        } else {
            Add-Issue 'copy_failed' $Category ($Source+' : '+$_.Exception.Message)
        }
    } finally {
        if ($null -ne $part -and [IO.File]::Exists($part)) {
            try { [IO.File]::Delete($part) }
            catch { Add-Issue 'partial_cleanup_failed' $Category $part }
        }
    }
}
function Store-Tree([string]$Root,[string]$Rel,[string]$Category,[int]$MaxDepth=7) {
    if ($script:caseRoot -and (Below $script:caseRoot $Root)) {
        Add-Issue 'source_contains_evidence_destination' $Category $Root
        $script:coverage[$Category]='unsafe_overlap'
        return
    }
    if (-not [IO.Directory]::Exists($Root)) { $script:coverage[$Category]='missing'; return }
    try { Check-NoReparse $Root }
    catch { $script:coverage[$Category]='unsafe_path'; Add-Issue 'reparse_source' $Category $Root; return }
    $script:coverage[$Category]='attempted'
    $queue=New-Object 'System.Collections.Generic.Queue[object]'
    $queue.Enqueue([pscustomobject]@{path=$Root; rel=$Rel; depth=0})
    while ($queue.Count -gt 0) {
        if (-not (Can-Copy)) { $script:coverage[$Category]='partial_budget'; break }
        $q=$queue.Dequeue()
        if ($q.depth -gt $MaxDepth) { Add-Issue 'depth_limit' $Category $q.path; $script:coverage[$Category]='partial_depth'; continue }
        try { $children=[IO.Directory]::EnumerateFileSystemEntries($q.path) }
        catch { Add-Issue 'directory_unreadable' $Category $q.path; $script:coverage[$Category]='partial_unreadable'; continue }
        try {
            $looked=0
            foreach($child in $children) {
                if (-not (Can-Copy)) {
                    # Limit reached. Truncation is CONFIRMED only if a regular file is actually left in this folder
                    # (bounded look-ahead, nothing is copied). Pending sub-folders alone may be empty: not confirmed.
                    $script:coverage[$Category]='partial_budget'
                    try {
                        $a=[IO.File]::GetAttributes($child)
                        if (($a -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) -eq 0) { $script:treeTruncConfirmed=$true; break }
                    } catch {}
                    $looked++
                    if ($looked -ge 1000) { break }
                    continue
                }
                try {
                    $att=[IO.File]::GetAttributes($child)
                    if (($att -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                        Add-Issue 'reparse_entry_skipped' $Category $child
                        $script:skippedCount++
                        continue
                    }
                    $next=[IO.Path]::Combine($q.rel,[IO.Path]::GetFileName($child))
                    if (($att -band [IO.FileAttributes]::Directory) -ne 0) {
                        $queue.Enqueue([pscustomobject]@{path=$child; rel=$next; depth=$q.depth+1})
                    } else { Store-File $child $next $Category }
                } catch { Add-Issue 'entry_access_failed' $Category $child; $script:failedCount++ }
            }
        } catch { Add-Issue 'enumeration_failed' $Category $q.path; $script:coverage[$Category]='partial_unreadable' }
    }
}
function Collect-ProfileIndex {
    $list=New-Object System.Collections.ArrayList
    try {
        $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
        try {
            $h=$base.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList',$false)
            if ($null -ne $h) {
                try {
                    foreach($sid in @($h.GetSubKeyNames() | Select-Object -First 256)) {
                        if ($sid -notmatch '^S-1-5-21-') { continue }
                        $key=$h.OpenSubKey($sid,$false)
                        if ($null -eq $key) { continue }
                        try {
                            $p=[string]$key.GetValue('ProfileImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                            # Do not expand user-specific variables using the collector's environment.
                            if ($p -match '^%SystemDrive%\\') { $p=$script:sysRoot.TrimEnd('\')+$p.Substring('%SystemDrive%'.Length) }
                            [void]$list.Add([pscustomobject]@{sid=$sid; profile_path=$p; logged_on_sid=($sid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)})
                        } finally { $key.Dispose() }
                    }
                } finally { $h.Dispose() }
            }
        } finally { $base.Dispose() }
        $script:coverage['profile_index']='captured'
    } catch { Add-Issue 'profile_index_failed' 'profile_index' $_.Exception.Message; $script:coverage['profile_index']='unavailable' }
    $script:profileRows=@($list.ToArray())
    Save-Json 'profiles.json' $script:profileRows
}
function Get-RegistrySnapshot([string]$Hive,[string]$KeyPath) {
    $rows=New-Object System.Collections.ArrayList
    foreach($view in @([Microsoft.Win32.RegistryView]::Registry64,[Microsoft.Win32.RegistryView]::Registry32)) {
        $entry=[ordered]@{hive=$Hive; key=$KeyPath; view=$view.ToString(); exists=$false; values=@(); status='unknown'}
        try {
            $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey(([System.Enum]::Parse([Microsoft.Win32.RegistryHive],$Hive)),$view)
            try {
                $key=$base.OpenSubKey($KeyPath,$false)
                if ($null -ne $key) {
                    try {
                        $entry.exists=$true
                        $valueRows=New-Object System.Collections.ArrayList
                        foreach($name in $key.GetValueNames()) {
                            $raw=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                            $v=if($raw -is [byte[]]){'[binary not exported]'} elseif($raw -is [string[]]){@($raw)} else {[string]$raw}
                            [void]$valueRows.Add([pscustomobject]@{name=$name; kind=$key.GetValueKind($name).ToString(); data=$v})
                        }
                        $entry.values=@($valueRows.ToArray())
                    } finally { $key.Dispose() }
                }
                $entry.status='read'
            } finally { $base.Dispose() }
        } catch { $entry.status='unavailable'; Add-Issue 'registry_read_failed' 'com_registry' ($Hive+':'+$view+':'+$_.Exception.Message) }
        [void]$rows.Add([pscustomobject]$entry)
    }
    return $rows.ToArray()
}
function Capture-Registry {
    $CLSID='{E77CC89B-7401-4C04-8CED-149DB35ADD04}'
    $out=New-Object System.Collections.ArrayList
    foreach($h in @('CurrentUser','LocalMachine')) {
        foreach($suffix in @('','\InprocServer32')) {
            foreach($item in @(Get-RegistrySnapshot $h ('Software\Classes\CLSID\'+$CLSID+$suffix))) {
                [void]$out.Add($item)
            }
        }
    }
    if ($IncludeOtherProfiles -and $script:isAdmin) {
        $sidCount=0
        foreach($p in $script:profileRows) {
            if ($sidCount -ge 24) { Add-Issue 'sid_count_limit' 'com_registry' 'Other user registry cap 24'; break }
            $sidCount++
            foreach($suffix in @('','\InprocServer32')) {
                foreach($item in @(Get-RegistrySnapshot 'Users' ($p.sid+'\Software\Classes\CLSID\'+$CLSID+$suffix))) {
                    [void]$out.Add($item)
                }
            }
        }
    }
    Save-Json 'com_registry.json' @($out.ToArray())
    $script:coverage['com_registry']='captured_attempted_loaded_hives_only'
}
function Save-Snapshot([string]$Relative,[object[]]$Rows,[int]$Limit,[string]$Key) {
    # Callers request Limit+1 rows. More than Limit proves the source had more (truncation confirmed);
    # Limit or fewer means nothing was cut off.
    $all=@($Rows)
    if ($all.Count -gt $Limit) {
        $all=@($all[0..($Limit-1)])
        $script:coverage[$Key]='captured_truncated'
        Add-Issue ($Key+'_truncated') $Key ('limit='+$Limit)
    } else { $script:coverage[$Key]='captured' }
    Save-Json $Relative $all
}
function Capture-Live {
    try {
        $dns=@(Get-DnsClientCache -ErrorAction Stop | Select-Object -First 20001 Entry,Name,Type,Status,Section,TimeToLive,Data)
        Save-Snapshot 'dns_cache.json' $dns 20000 'dns_cache'
    } catch { Add-Issue 'dns_unavailable' 'dns_cache' $_.Exception.Message; $script:coverage['dns_cache']='unavailable' }
    try {
        $proc=@(Get-CimInstance Win32_Process -ErrorAction Stop |
            Select-Object -First 5001 Name,ProcessId,ParentProcessId,ExecutablePath,CreationDate)
        Save-Snapshot 'process_metadata.json' $proc 5000 'processes'
    } catch { Add-Issue 'process_unavailable' 'processes' $_.Exception.Message; $script:coverage['processes']='unavailable' }
    try {
        $tcp=@(Get-NetTCPConnection -ErrorAction Stop | Select-Object -First 12001 State,LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess,CreationTime)
        Save-Snapshot 'tcp_snapshot.json' $tcp 12000 'tcp'
    } catch { Add-Issue 'tcp_unavailable' 'tcp' $_.Exception.Message; $script:coverage['tcp']='unavailable' }
    try {
        $udp=@(Get-NetUDPEndpoint -ErrorAction Stop | Select-Object -First 12001 LocalAddress,LocalPort,OwningProcess)
        Save-Snapshot 'udp_snapshot.json' $udp 12000 'udp'
    } catch { Add-Issue 'udp_unavailable' 'udp' $_.Exception.Message; $script:coverage['udp']='unavailable' }
    try {
        $hosts=[IO.Path]::Combine($script:sysDir,'drivers','etc','hosts')
        if ([IO.File]::Exists($hosts)) { Store-File $hosts ([IO.Path]::Combine('windows_live','hosts')) 'hosts' }
    } catch { Add-Issue 'hosts_unavailable' 'hosts' $_.Exception.Message }
}
function Capture-PersistenceMetadata {
    try {
        $svcs=@(Get-CimInstance Win32_Service -ErrorAction Stop |
            Select-Object -First 3001 Name,State,StartMode,PathName,StartName)
        Save-Snapshot 'service_metadata.json' $svcs 3000 'services'
    } catch { Add-Issue 'services_unavailable' 'services' $_.Exception.Message; $script:coverage['services']='unavailable' }
    try {
        $tasks=@(Get-ScheduledTask -ErrorAction Stop |
            Select-Object -First 4001 TaskName,TaskPath,State)
        Save-Snapshot 'scheduled_task_metadata.json' $tasks 4000 'scheduled_tasks'
    } catch { Add-Issue 'tasks_unavailable' 'scheduled_tasks' $_.Exception.Message; $script:coverage['scheduled_tasks']='unavailable' }
}
function Get-UserTempSetting {
    # The TEMP and TMP values of the signed-in user's own settings (HKCU\Environment), unexpanded; $null when absent. Read only. Throws when unreadable.
    # Both: Windows itself (GetTempPath) looks at TMP first.
    $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$false)
    if ($null -eq $k) { return $null }
    try {
        foreach($n in @('TEMP','TMP')) { $v=$k.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); if ($v -is [string] -and $v.Trim().Length -gt 0) { $v.Trim() } }
    } finally { $k.Dispose() }
}
function Resolve-TempCandidates([string]$LocalAppData,[string]$UserProfile,[string[]]$ProcessTemp,$UserSetting) {
    # C2b-03 (pure): the Temp folders of the signed-in user, without repeats: <LocalAppData>\Temp (standard), the user's own TEMP / TMP settings and
    # the TEMP / TMP of this process. A starter that gives this tool a TEMP of its own no longer hides the user's Temp folder. Only %USERPROFILE% and
    # %LOCALAPPDATA% at the beginning of the setting are replaced; any other variable is left unresolved (unresolved=$true) and never guessed.
    $out=New-Object System.Collections.ArrayList; $seen=@{}; $unresolved=$false
    $sets=New-Object System.Collections.ArrayList
    foreach($u in @($UserSetting)) {
        if (-not ($u -is [string])) { continue }
        $set=$u
        if ($set -match '^(?i)%USERPROFILE%(\\|$)') { $set=$UserProfile.TrimEnd('\')+$set.Substring(13) }
        elseif ($set -match '^(?i)%LOCALAPPDATA%(\\|$)') { $set=$LocalAppData.TrimEnd('\')+$set.Substring(14) }
        if ($set.Contains('%')) { $unresolved=$true } else { [void]$sets.Add($set) }
    }
    foreach($c in (@([IO.Path]::Combine($LocalAppData,'Temp'))+@($sets.ToArray())+@($ProcessTemp))) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $p=$null
        if ($c.Contains('~')) {
            # M-R03: GetFullPath of .NET Framework looks up 8.3 names (LONGNA~1) on the disk. That must not happen before the drive and link checks, so such a
            # value is only checked as text here; Resolve-TempFolder puts it into its long form later, element by element.
            if ($c -notmatch '^[A-Za-z]:\\[^/:*?"<>|\x00-\x1F]+$' -or $c -match '\\\\|\\\.{1,2}(\\|$)|[. ](\\|$)') { $unresolved=$true; continue }
            $p=$c.TrimEnd('\')
        } else { try { $p=Normalize-Local $c 'Temp' } catch { $unresolved=$true; continue } }
        $k=$p.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k]=$true; [void]$out.Add($p)
    }
    return [pscustomobject]@{paths=@($out.ToArray()); unresolved=$unresolved}
}
function Get-ItemAttributes([string]$Path) { return [int][IO.File]::GetAttributes($Path) }   # the item itself; a link is not followed
function Find-ChildFolder([string]$Parent,[string]$Name) { return @([IO.Directory]::GetDirectories($Parent,$Name)) }
function Get-FolderOwnerSid([string]$Path) { return [string][IO.Directory]::GetAccessControl($Path,[Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier]).Value }
function Resolve-TempFolder([string]$Path) {
    # M-R03: looks at a Temp path from the drive root down, one element at a time, BEFORE anything in it is listed. An element is looked at by its
    # attributes only; the walk stops at the first reparse point, so nothing behind a link / junction is ever touched. An 8.3 element
    # (LONGNA~1) is put into its long form by a look-up in its parent, which has passed the same check. Local drive paths only (the caller).
    # state: ok (path = long form) | missing (an element does not exist) | unsafe (reparse point / not a folder / drive root) | unreadable.
    $r={ param($s,$p) [pscustomobject]@{state=$s; path=$p} }
    try {
        if ($Path -notmatch '^[A-Za-z]:\\') { return (& $r 'unsafe' $Path) }
        $cur=$Path.Substring(0,3); $n=0
        foreach($part in ($Path.Substring(3) -split '\\')) {
            if (-not $part) { continue }
            if ($part.IndexOfAny([char[]]'*?:') -ge 0) { return (& $r 'unsafe' $Path) }
            $next=[IO.Path]::Combine($cur,$part); $at=0
            try { $at=Get-ItemAttributes $next }
            catch { $e=$_.Exception.GetBaseException(); if ($e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]) { return (& $r 'missing' $Path) }; return (& $r 'unreadable' $Path) }
            if (($at -band [int][IO.FileAttributes]::ReparsePoint) -ne 0 -or ($at -band [int][IO.FileAttributes]::Directory) -eq 0) { return (& $r 'unsafe' $Path) }
            if ($part -match '~[0-9]') { $hit=@(Find-ChildFolder $cur $part); if ($hit.Count -eq 1) { $next=[IO.Path]::Combine($cur,[IO.Path]::GetFileName([string]$hit[0])) } }
            $cur=$next; $n++
        }
        if ($n -eq 0) { return (& $r 'unsafe' $Path) }
        return (& $r 'ok' $cur)
    } catch { return (& $r 'unreadable' $Path) }
}
function Get-CurrentTempFolders([string]$LocalAppData) {
    # Folders for alias 'current'. Not taken into the search, and recorded (temp_location_not_scanned: the search is never shown as complete):
    # a setting that cannot be read or resolved, a path that is not on a local drive, a drive root, and a folder outside the user's own
    # profile that does not belong to the signed-in user (a shared or foreign folder says nothing about this user). A folder that is
    # missing / behind a link / unreadable is passed on as it is; Capture-Temp tells these apart and never lists them.
    $set=$null; $bad=$false
    try { $set=Get-UserTempSetting } catch { $bad=$true }
    $r=Resolve-TempCandidates $LocalAppData ([string]$env:USERPROFILE) @([string]$env:TEMP,[string]$env:TMP) $set
    $own=New-Object System.Collections.ArrayList
    foreach($h in @($LocalAppData,[string]$env:USERPROFILE)) { if ($h -match '^[A-Za-z]:\\[^\\]') { [void]$own.Add($h); if (Test-LocalPathString $h) { $w=Resolve-TempFolder $h; if ($w.state -ceq 'ok') { [void]$own.Add([string]$w.path) } } } }
    $ok=New-Object System.Collections.ArrayList; $seen=@{}
    foreach($p in @($r.paths)) {
        if (-not (Test-LocalPathString $p) -or $p.Length -le 3) { $bad=$true; continue }
        $w=Resolve-TempFolder $p; $s=[string]$w.path
        if ($w.state -ceq 'ok' -and @($own.ToArray() | Where-Object { Below $s ([string]$_) }).Count -eq 0) {
            $mine=$false; try { $mine=((Get-FolderOwnerSid $s) -ceq [string][Security.Principal.WindowsIdentity]::GetCurrent().User.Value) } catch { $mine=$false }
            if (-not $mine) { $bad=$true; continue }
        }
        $k=$s.ToLowerInvariant(); if ($seen.ContainsKey($k)) { continue }; $seen[$k]=$true; [void]$ok.Add($s)
    }
    if ($bad -or $r.unresolved) { $script:tempNotScanned++; Add-Issue 'temp_location_not_scanned' 'temp_current' 'A Temp folder setting could not be read, resolved or used (not scanned).' }
    return @($ok.ToArray())
}
function Capture-Temp([string[]]$TempPaths,[string]$Alias) {
    $rows=New-Object System.Collections.ArrayList
    $key='temp_'+$Alias
    # $scanned = folders listed to the end; $begun = folders whose listing was started (also when a limit ended it); $failed = existing but not searched
    $count=0; $scanned=0; $begun=0; $failed=0; $stop=$false
    foreach($tp in @($TempPaths)) {
      if ([string]::IsNullOrEmpty($tp)) { continue }
      $w=Resolve-TempFolder $tp   # M-R03: no listing and no look into the folder before its whole path is known to be free of links
      if ($w.state -ceq 'missing') { continue }
      if ($w.state -cne 'ok') { $failed++; Add-Issue 'temp_directory_failed' $key $(if($w.state -ceq 'unsafe'){'Reparse point or not a plain folder (refused, not listed)'}else{'Folder could not be read (not listed)'}); continue }
      if ($stop) { $failed++; continue }   # a limit was reached before (it has its own issue)
      $TempPath=[string]$w.path; $n0=$count
      try {
        $begun++
        foreach($file in [IO.Directory]::EnumerateFiles($TempPath,'*',[IO.SearchOption]::TopDirectoryOnly)) {
            $count++
            if ($count -gt 40000) { Add-Issue 'temp_scan_limit' $key 'Maximum enumerated files reached'; $stop=$true; break }
            $name=[IO.Path]::GetFileName($file)
            if ($name -notmatch '^(?i:k2f-bcreds-|k2f_screen_|k2f-keyscan-)') {continue}
            if ($rows.Count -ge 1000) { Add-Issue 'temp_hit_limit' $key 'Maximum matching files reached'; $stop=$true; break }
            try {
                Check-NoReparse $file
                $fi=[IO.FileInfo]::new($file)
                [void]$rows.Add([pscustomobject]@{name=$fi.Name; size=$fi.Length; created_utc=$fi.CreationTimeUtc.ToString('o'); modified_utc=$fi.LastWriteTimeUtc.ToString('o')})
                if ($CaptureSensitiveTempFiles) {
                    Store-File $file ([IO.Path]::Combine('temp_sensitive',$Alias,$name)) ('temp_content_'+$Alias)
                }
            } catch { Add-Issue 'temp_metadata_failed' $key $name }
        }
        if (-not $stop) { $scanned++ }
      } catch { if ($count -eq $n0) { $begun-- }; $failed++; Add-Issue 'temp_directory_failed' $key $_.Exception.Message }   # nothing could be listed: not begun
    }
    # SUMMARY (temp_folder_not_scanned): also when an existing folder was refused / unreadable or a limit ended the search, not only for a setting that was left out
    if ($Alias -eq 'current') { $script:tempLocations=$scanned; if ($failed -gt 0 -or $stop) { $script:tempNotScanned++ } }
    # 'missing' only when nothing was there and nothing was left out. Any folder that failed or was left out has its own issue, so a search that
    # covers only some of the folders is never complete.
    if ($begun -eq 0 -and $failed -eq 0 -and -not ($Alias -eq 'current' -and $script:tempNotScanned -gt 0)) { $script:coverage[$key]='missing'; return }
    $script:coverage[$key]=if($begun -gt 0){'captured_attempted'}else{'unavailable'}
    Save-Json ('temp_'+$Alias+'.json') @($rows.ToArray())
}
function Collect-ChromeArtifacts([string]$LocalAppData,[string]$Alias) {
    $base=[IO.Path]::Combine($LocalAppData,'Google','Chrome','User Data','PlatformExperienceHelper')
    $key='chrome_artifacts_'+$Alias
    if (-not [IO.Directory]::Exists($base)) { $script:coverage[$key]='missing'; return }
    try { Check-NoReparse $base }
    catch { Add-Issue 'chrome_reparse' $key $base; $script:coverage[$key]='unsafe_path'; return }
    $script:coverage[$key]='attempted'
    try {
        $entries=0
        foreach($dir in [IO.Directory]::EnumerateDirectories($base)) {
            $entries++
            if ($entries -gt 1000) { Add-Issue 'chrome_directory_limit' $key $base; $script:coverage[$key]='partial_budget'; break }
            if ([IO.Path]::GetFileName($dir) -notmatch '^[0-9a-fA-F]{64}$') {continue}
            try { Check-NoReparse $dir }
            catch { Add-Issue 'chrome_child_reparse' $key $dir; continue }
            foreach($name in @('platform_experience_helper.dll','platform_experience_helper.dll.old','old-clsid.txt')) {
                $f=[IO.Path]::Combine($dir,$name)
                if ([IO.File]::Exists($f)) { Store-File $f ([IO.Path]::Combine('chrome_suspect',$Alias,[IO.Path]::GetFileName($dir),$name)) $key }
            }
        }
    } catch { Add-Issue 'chrome_discovery_failed' $key $_.Exception.Message; $script:coverage[$key]='partial_unreadable' }
}
function Collect-ChromeApplicationRemnants([string]$Local,[string]$Alias) {
    # Specific known remnant filenames only. Never crawl browsing profiles or copy arbitrary Chrome DLLs.
    $roots=New-Object System.Collections.ArrayList
    [void]$roots.Add([IO.Path]::Combine($Local,'Google','Chrome','Application'))
    foreach($pf in @($script:pf64,$script:pf86)) {
        if (-not [string]::IsNullOrWhiteSpace($pf)) {
            [void]$roots.Add([IO.Path]::Combine($pf,'Google','Chrome','Application'))
        }
    }
    $n=0
    foreach($root in $roots) {
        $n++
        if (-not [IO.Directory]::Exists($root)) {continue}
        try { Check-NoReparse $root }
        catch {Add-Issue 'chrome_application_reparse' 'chrome_remnants' $root; continue}
        $dirs=@($root)
        try {
            $seen=0
            foreach($dir in [IO.Directory]::EnumerateDirectories($root)) {
                $seen++
                if ($seen -gt 50) {Add-Issue 'chrome_application_dir_limit' 'chrome_remnants' $root; break}
                $leaf=[IO.Path]::GetFileName($dir)
                if ($leaf -match '^\d+\.\d+\.\d+\.\d+$') {
                    $dirs+=@($dir)
                    $peh=[IO.Path]::Combine($dir,'PlatformExperienceHelper')
                    if ([IO.Directory]::Exists($peh)) { $dirs+=@($peh) }
                } elseif ($leaf -ieq 'PlatformExperienceHelper') { $dirs+=@($dir) }
            }
        } catch {Add-Issue 'chrome_application_list_failed' 'chrome_remnants' $root}
        foreach($dir in $dirs) {
            try { Check-NoReparse $dir }
            catch {continue}
            # The legitimate component is platform_experience_helper.exe; a .dll/.dll.old/old-clsid.txt here is a
            # reported remnant of the agent's chrome_install/chrome_cleanup. The .exe is never copied.
            foreach($name in @('old-clsid.txt','platform_experience_helper.dll','platform_experience_helper.dll.old')) {
                $f=[IO.Path]::Combine($dir,$name)
                if ([IO.File]::Exists($f)) {
                    $relDir=$dir.Substring($root.Length).TrimStart('\')
                    if ([string]::IsNullOrEmpty($relDir)) { $relDir='_root' }
                    Store-File $f ([IO.Path]::Combine('chrome_remnants',$Alias,('root_'+$n),$relDir,$name)) 'chrome_remnants'
                }
            }
        }
    }
}
function Collect-ProfileArtifacts([string]$Roaming,[string]$Local,[string]$Alias,[string]$Phase) {
    # Phase 'priority': small, high-specificity artifacts first (HSTS, LevelDB, Code Cache, Chrome persistence, Temp names).
    # Phase 'bulk'    : large HTTP cache (or full tbs_cache) after event logs, so it cannot starve the budget.
    foreach($variant in @('nikke_launcher_google','nikke_launcher','nikke_launcher_hmt')) {
        $tbs=[IO.Path]::Combine($Roaming,$variant,'tbs_cache')
        $category=$Alias+'_'+$variant
        if ($Phase -eq 'priority') {
            $hsts=[IO.Path]::Combine($tbs,'TransportSecurity')
            if ([IO.File]::Exists($hsts)) { Store-File $hsts ([IO.Path]::Combine('profiles',$Alias,$variant,'tbs_cache','TransportSecurity')) ($category+'_hsts') }
            else { $script:coverage[($category+'_hsts')]='missing' }
            foreach($sub in @('Local Storage\leveldb','Code Cache\js')) {
                Store-Tree ([IO.Path]::Combine($tbs,$sub)) ([IO.Path]::Combine('profiles',$Alias,$variant,'tbs_cache',$sub)) ($category+'_'+($sub -replace '[\\ ]','_')) 7
            }
        } elseif ($IncludeFullTbsCache) {
            # Files already captured in the priority phase are skipped (seenSources), not re-copied.
            Store-Tree $tbs ([IO.Path]::Combine('profiles',$Alias,$variant,'tbs_cache')) ($category+'_full_tbs_cache') 8
        } else {
            Store-Tree ([IO.Path]::Combine($tbs,'Cache')) ([IO.Path]::Combine('profiles',$Alias,$variant,'tbs_cache','Cache')) ($category+'_Cache') 7
        }
    }
    if ($Phase -eq 'priority') {
        Collect-ChromeArtifacts $Local $Alias
        Collect-ChromeApplicationRemnants $Local $Alias
        $tempForUser=if($Alias -eq 'current'){@(Get-CurrentTempFolders $Local)}else{@([IO.Path]::Combine($Local,'Temp'))}
        Capture-Temp $tempForUser $Alias
    }
}
function Get-UninstallEntries {
    # Read-only (OpenSubKey(...,$false)); values are read unexpanded and only as strings. Nothing found here is
    # executed, resolved or opened. Other users' hives only if already loaded (admin + -IncludeOtherProfiles; no reg load).
    $rows=New-Object System.Collections.ArrayList; $truncated=$false; $failed=0
    $rel='SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $targets=New-Object System.Collections.ArrayList
    foreach($h in @('LocalMachine','CurrentUser')) {
        foreach($v in @([Microsoft.Win32.RegistryView]::Registry64,[Microsoft.Win32.RegistryView]::Registry32)) { [void]$targets.Add(@($h,$v,$rel)) }
    }
    if ($IncludeOtherProfiles -and $script:isAdmin) {
        foreach($p in @($script:profileRows)) { if (-not $p.logged_on_sid) { [void]$targets.Add(@('Users',[Microsoft.Win32.RegistryView]::Registry64,($p.sid+'\'+$rel))) } }
    }
    foreach($tg in $targets) {
        try {
            $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey(([System.Enum]::Parse([Microsoft.Win32.RegistryHive],$tg[0])),$tg[1])
            try {
                $k=$base.OpenSubKey($tg[2],$false)
                if ($null -ne $k) {
                    try {
                        $names=@($k.GetSubKeyNames())
                        if ($names.Count -gt 2000) { $truncated=$true; $names=@($names[0..1999]) }
                        foreach($n in $names) {
                            $sk=$null
                            try { $sk=$k.OpenSubKey($n,$false) } catch { $failed++ }
                            if ($null -eq $sk) { continue }
                            try {
                                $vals=@{}
                                foreach($vn in @('DisplayName','Publisher','InstallLocation','UninstallString','DisplayIcon')) {
                                    $x=$sk.GetValue($vn,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                                    $vals[$vn]=if($x -is [string]){$x}else{$null}
                                }
                                [void]$rows.Add([pscustomobject]@{hive=$tg[0]; view=$tg[1].ToString(); key=$n; display_name=$vals['DisplayName']; publisher=$vals['Publisher'];
                                    install_location=$vals['InstallLocation']; uninstall_string=$vals['UninstallString']; display_icon=$vals['DisplayIcon']})
                            } catch { $failed++ } finally { $sk.Dispose() }
                        }
                    } finally { $k.Dispose() }
                }
            } finally { $base.Dispose() }
        } catch { $failed++ }
    }
    return [pscustomobject]@{rows=@($rows.ToArray()); truncated=$truncated; failed=$failed}
}
function Test-RegistryLauncherLocation([string]$Location) {
    # String checks first (no file system access for UNC/device/relative/unexpanded values), then local checks only.
    if ([string]::IsNullOrWhiteSpace($Location)) { return @('rejected_no_location',$null) }
    $v=$Location.Trim().Trim('"').Trim()
    $v=[regex]::Replace($v,'(?i)%ProgramFiles\(x86\)%',([string]$script:pf86).Replace('$','$$'))
    $v=[regex]::Replace($v,'(?i)%ProgramFiles%',$script:pf64.Replace('$','$$'))
    $v=[regex]::Replace($v,'(?i)%SystemDrive%',$script:sysRoot.TrimEnd('\').Replace('$','$$'))
    if ($v.Contains('%')) { return @('rejected_unexpanded_variable',$null) }
    if ($v.StartsWith('\\') -or $v.StartsWith('//')) { return @('rejected_unc',$null) }
    if ($v -notmatch '^[A-Za-z]:\\') { return @('rejected_not_local',$null) }
    try { if ([IO.DriveInfo]::new($v.Substring(0,3)).DriveType -ne [IO.DriveType]::Fixed) { return @('rejected_not_local',$null) } }
    catch { return @('rejected_not_local',$null) }
    $n=$null
    try { $n=Normalize-Local $v 'RegistryInstallLocation' } catch { return @('rejected_not_local',$null) }
    foreach($cand in @([IO.Path]::Combine($n,'Launcher'),$n)) {
        try { Check-NoReparse $cand } catch { return @('rejected_reparse',$null) }
        if ([IO.Directory]::Exists([IO.Path]::Combine($cand,'intl_service')) -or [IO.Directory]::Exists([IO.Path]::Combine($cand,'log','tinyget'))) { return @('accepted',$cand) }
    }
    return @('rejected_no_launcher_layout',$null)
}
function Get-RegistryLauncherCandidates {
    # Returns discovery rows (private only). Matching entries are verified by the Launcher folder layout, never by name alone.
    $out=New-Object System.Collections.ArrayList
    $res=$null
    try { $res=Get-UninstallEntries }
    catch { $script:coverage['launcher_discovery_registry']='unavailable'; Add-Issue 'launcher_registry_unavailable' 'launcher' $_.Exception.Message; return @() }
    $script:coverage['launcher_discovery_registry']=if($res.truncated){'captured_truncated'}else{'captured'}
    if ($res.truncated) { Add-Issue 'uninstall_scan_truncated' 'launcher' 'limit=2000 subkeys per view' }
    if ($res.failed -gt 0) { Add-Issue 'uninstall_entry_unreadable' 'launcher' ('count='+$res.failed) }
    foreach($r in @($res.rows)) {
        if ((([string]$r.display_name)+' '+([string]$r.publisher)) -notmatch '(?i)NIKKE|Level Infinite|Proxima Beta|SHIFT UP') { continue }
        $loc=[string]$r.install_location; $from='install_location'
        if ([string]::IsNullOrWhiteSpace($loc)) {
            $loc=$null; $from='none'
            foreach($pair in @(@('uninstall_string',[string]$r.uninstall_string),@('display_icon',[string]$r.display_icon))) {
                # Cut the executable path out of the string; it is never executed or resolved.
                $m=[regex]::Match($pair[1],'^\s*"([^"]+)"')
                if (-not $m.Success) { $m=[regex]::Match($pair[1],'^\s*(.+?\.exe)(?=$|[\s,])','IgnoreCase') }
                if ($m.Success) { try { $loc=[IO.Path]::GetDirectoryName($m.Groups[1].Value); $from=$pair[0]; break } catch {} }
            }
        }
        $t=Test-RegistryLauncherLocation $loc
        [void]$out.Add([pscustomobject]@{hive=$r.hive; view=$r.view; key=$r.key; display_name=$r.display_name; publisher=$r.publisher;
            location_raw=$loc; derived_from=$from; result=$t[0]; launcher_dir=$t[1]})
    }
    return @($out.ToArray())
}
function Resolve-LauncherDirs {
    $out=New-Object System.Collections.ArrayList
    foreach($raw in @($LauncherDir)) {
        $candidate=Normalize-Local $raw 'LauncherDir'
        # rc2 (I3): a -LauncherDir on a network/unknown drive is skipped before any access.
        if (-not (Test-LocalPathString $candidate)) { Add-Issue 'launcher_path_not_local' 'launcher' $candidate; continue }
        if ([IO.Directory]::Exists([IO.Path]::Combine($candidate,'Launcher'))) { $candidate=[IO.Path]::Combine($candidate,'Launcher') }
        try { Check-NoReparse $candidate; if ([IO.Directory]::Exists($candidate)) { [void]$out.Add($candidate) } else { Add-Issue 'launcher_path_missing' 'launcher' $candidate } }
        catch { Add-Issue 'launcher_path_unsafe' 'launcher' $candidate }
    }
    # Bounded, explicit, common installation locations ONLY. No whole-disk traversal.
    foreach($drive in [IO.DriveInfo]::GetDrives()) {
        if (-not (Test-LocalReadyDrive $drive)) { continue }
        $r=$drive.RootDirectory.FullName
        foreach($relative in @('NIKKE\Launcher','NIKKE_GOOGLE\Launcher','NIKKE_HMT\Launcher',
                                'Games\NIKKE\Launcher','Games\NIKKE_GOOGLE\Launcher',
                                'Program Files\NIKKE\Launcher','Program Files (x86)\NIKKE\Launcher')) {
            $candidate=[IO.Path]::Combine($r,$relative)
            if ([IO.Directory]::Exists($candidate)) {
                try { Check-NoReparse $candidate; [void]$out.Add($candidate) }
                catch { Add-Issue 'launcher_discovery_unsafe' 'launcher' $candidate }
            }
        }
    }
    $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $uniq=New-Object System.Collections.ArrayList
    foreach($d in $out) { if ($seen.Add([string]$d)) { [void]$uniq.Add([string]$d) } }
    # P-B2: Uninstall registry entries add locations the fixed list misses (e.g. a custom drive or a second variant).
    $disc=@(Get-RegistryLauncherCandidates)
    foreach($row in $disc) {
        if ($row.result -ne 'accepted') { continue }
        if ($seen.Add([string]$row.launcher_dir)) { [void]$uniq.Add([string]$row.launcher_dir) } else { $row.result='duplicate_of_existing_root' }
    }
    $script:regMatched=$disc.Count
    $script:regAccepted=@($disc | Where-Object { $_.result -eq 'accepted' -or $_.result -eq 'duplicate_of_existing_root' }).Count
    $script:regRejected=$script:regMatched-$script:regAccepted
    if ($script:regMatched -gt 0 -and $script:regAccepted -eq 0) {
        Add-Issue 'launcher_registry_location_unusable' 'launcher' 'A NIKKE uninstall entry exists but no Launcher folder could be verified from it. Provide -LauncherDir.'
    }
    Save-Json 'launcher_discovery.json' $disc
    return $uniq.ToArray()
}
function Capture-LauncherLogs {
    $roots=@(Resolve-LauncherDirs)
    $script:launcherFound=$roots.Count
    if ($roots.Count -eq 0) {
        $script:coverage['launcher_logs']='NOT_COLLECTED_LAUNCHER_PATH_UNKNOWN'
        Add-Issue 'launcher_root_unresolved' 'launcher_logs' 'Provide -LauncherDir with actual Launcher directory. Launcher logs are NOT preserved.'
        return
    }
    $n=0
    foreach($root in $roots) {
        $n++
        if ($n -gt 16) { Add-Issue 'launcher_roots_limit' 'launcher_logs' 'Too many launcher roots'; break }
        $prefix='launcher_'+$n
        $debug=[IO.Path]::Combine($root,'intl_service','debug.log')
        if ([IO.File]::Exists($debug)) {
            Store-File $debug ([IO.Path]::Combine('launchers',$prefix,'intl_service','debug.log')) 'launcher_debug' ([long]$MaxLauncherLogMiB * 1MB)
        } else { Add-Issue 'launcher_debug_missing' 'launcher_debug' $root }
        $tiny=[IO.Path]::Combine($root,'log','tinyget')
        if ([IO.Directory]::Exists($tiny)) {
            Store-Tree $tiny ([IO.Path]::Combine('launchers',$prefix,'log','tinyget')) 'launcher_tinyget' 3
        } else { Add-Issue 'launcher_tinyget_missing' 'launcher_tinyget' $root }
    }
    # Count only SUCCESSFUL copies (v0.2 counted attempts, which could report success after a failed copy).
    $script:logCopies=0
    if ((Get-CategoryCopies 'launcher_debug') -gt 0) { $script:logCopies++ }
    if ((Get-CategoryCopies 'launcher_tinyget') -gt 0) { $script:logCopies++ }
    $script:coverage['launcher_logs']=if($script:logCopies -eq 0){'MISSING_DEBUG_AND_TINYGET'}elseif((Get-CategoryCopies 'launcher_debug') -eq 0){'DEBUG_LOG_NOT_COPIED'}else{'copied_see_manifest'}
}
function Run-WevtutilExport([string]$Log,[string]$Dest,[int]$TimeoutSec) {
    $exe=[IO.Path]::Combine($script:sysDir,'wevtutil.exe')
    if (-not [IO.File]::Exists($exe)) { return 'tool_missing' }
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$exe
    $psi.Arguments='epl "'+$Log+'" "'+$Dest+'"'
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $psi.RedirectStandardOutput=$false
    $psi.RedirectStandardError=$false
    $proc=New-Object Diagnostics.Process
    $proc.StartInfo=$psi
    $kid=$null
    try {
        if (-not $proc.Start()) { return 'could_not_start' }
        # P-B7: child process facts (no arguments: they contain the case path).
        $kid=[pscustomobject]@{tool='wevtutil.exe'; purpose='event_log_export'; log=$Log; pid=$null; start_utc=$null; exit_utc=$null; exit_code=$null}
        [void]$script:runtimeChildren.Add($kid)
        try { $kid.pid=$proc.Id } catch { [void]$script:runtimeGaps.Add('wevtutil_pid_unavailable: '+$Log) }
        try { $kid.start_utc=$proc.StartTime.ToUniversalTime().ToString('o') } catch { [void]$script:runtimeGaps.Add('wevtutil_start_unavailable: '+$Log) }
        $ok=$proc.WaitForExit($TimeoutSec*1000)
        if (-not $ok) {
            try { $proc.Kill(); [void]$proc.WaitForExit(5000) } catch {}
            return 'timeout_killed'
        }
        if ($proc.ExitCode -ne 0) { return 'exit_'+$proc.ExitCode }
        if (-not [IO.File]::Exists($Dest)) { return 'no_output' }
        return 'saved'
    } catch { return 'process_error' }
    finally {
        # On abort (e.g. Ctrl+C) do not leave an orphaned exporter writing into the case folder.
        try { if (-not $proc.HasExited) { $proc.Kill(); [void]$proc.WaitForExit(5000) } } catch {}
        if ($null -ne $kid) {
            try { if ($proc.HasExited) { $kid.exit_utc=$proc.ExitTime.ToUniversalTime().ToString('o'); $kid.exit_code=$proc.ExitCode } else { [void]$script:runtimeGaps.Add('wevtutil_still_running: '+$Log) } }
            catch { [void]$script:runtimeGaps.Add('wevtutil_exit_unavailable: '+$Log) }
        }
        $proc.Dispose()
    }
}
function Capture-EventLogs {
    # DNS-Client/Operational is disabled by default; when an owner had enabled it, it holds past name resolutions.
    $logNames=@('System','Application','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-PowerShell/Operational','Windows PowerShell','Microsoft-Windows-DNS-Client/Operational')
    if ($IncludeSecurityLog) { $logNames+= 'Security' }
    $meta=New-Object System.Collections.ArrayList
    $idx=0
    foreach($log in $logNames) {
        $idx++
        if (-not (Remaining-Time)) { Add-Issue 'total_time_limit' 'event_logs' 'Skipped remaining event logs'; $script:budgetReached=$true; break }
        $row=[ordered]@{name=$log; accessible=$false; enabled=$null; count=$null; file_bytes=$null;
            oldest_utc=$null; newest_utc=$null; raw_export='not_attempted'; export_sha256=$null; export_bytes=0}
        try {
            $cfg=Get-WinEvent -ListLog $log -ErrorAction Stop
            $row.accessible=$true
            $row.enabled=[bool]$cfg.IsEnabled
            $row.count=$cfg.RecordCount
            $row.file_bytes=$cfg.FileSize
            if ($cfg.IsEnabled -and $cfg.RecordCount -gt 0) {
                try {
                    $o=Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop
                    $n=Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop
                    if ($o.TimeCreated) {$row.oldest_utc=$o.TimeCreated.ToUniversalTime().ToString('o')}
                    if ($n.TimeCreated) {$row.newest_utc=$n.TimeCreated.ToUniversalTime().ToString('o')}
                } catch { Add-Issue 'event_range_unavailable' 'event_logs' $log }
            }
            if ($SkipEventLogExport) { $row.raw_export='opted_out' }
            elseif (-not $cfg.IsEnabled) { $row.raw_export='disabled' }
            elseif ($cfg.FileSize -gt ([long]$MaxEventLogMiB*1MB) -or
                     ($script:eventBytes+[long]$cfg.FileSize) -gt $script:eventTotalBudget) {
                $row.raw_export='size_cap'; Add-Issue 'event_export_size_cap' 'event_logs' $log
            } elseif ((Get-DestinationFree) -lt ([long]$cfg.FileSize + $script:spaceReserve)) {
                $row.raw_export='destination_space_low'; Add-Issue 'event_export_space_low' 'event_logs' $log
            } else {
                $out=[IO.Path]::Combine($script:caseRoot,'private',('eventlog_'+$idx+'.evtx'))
                $status=Run-WevtutilExport $log $out ([Math]::Min($EventExportTimeoutSeconds,[int][Math]::Max(10,$MaxSeconds-$script:sw.Elapsed.TotalSeconds)))
                if ($status -eq 'saved') {
                    $f=[IO.FileInfo]::new($out)
                    if ($f.Length -gt ([long]$MaxEventLogMiB*1MB) -or
                        ($script:eventBytes+$f.Length) -gt $script:eventTotalBudget) {
                        $row.raw_export='actual_size_cap';
                        Add-Issue 'event_export_size_cap_actual' 'event_logs' $log
                        [IO.File]::Delete($out)
                    } else {
                        $row.raw_export='saved'; $row.export_bytes=$f.Length
                        $script:eventBytes+=$f.Length
                        $row.export_sha256=Get-Sha256Hex $out
                    }
                } else {
                    $row.raw_export=$status
                    Add-Issue 'event_export_failed' 'event_logs' ($log+' : '+$status)
                    if ([IO.File]::Exists($out)) {
                        try {[IO.File]::Delete($out)} catch {Add-Issue 'partial_event_cleanup_failed' 'event_logs' $log}
                    }
                }
            }
        } catch { Add-Issue 'event_log_unavailable' 'event_logs' ($log+' : '+$_.Exception.Message) }
        [void]$meta.Add([pscustomobject]$row)
    }
    Save-Json 'event_log_coverage.json' @($meta.ToArray())
    $script:coverage['event_logs']='captured_attempted'
}
function Capture-Advanced {
    if (-not $CaptureAdvancedMetadata) { return }
    if (-not $script:isAdmin) {
        $script:coverage['advanced_metadata']='requires_admin'
        Add-Issue 'advanced_requires_admin' 'advanced_metadata' 'No automatic privilege escalation is performed.'
        return
    }
    # Preserve relevant Prefetch filenames/files if accessible; do not decompress or execute anything.
    # Note: POWERSHELL*.pf and WEVTUTIL.EXE-*.pf are updated by this collector's own execution.
    $pf=[IO.Path]::Combine($script:winDir,'Prefetch')
    if ([IO.Directory]::Exists($pf)) {
        try {
            $n=0
            foreach($f in [IO.Directory]::EnumerateFiles($pf,'*.pf',[IO.SearchOption]::TopDirectoryOnly)) {
                if ([IO.Path]::GetFileName($f) -notmatch '^(?i:NIKKE|TBS_BROWSER|INTL_SERVICE|CHROME|POWERSHELL|PWSH|CMD\.EXE|CURL\.EXE|CERTUTIL\.EXE|BITSADMIN\.EXE).*\.pf$') {continue}
                $n++
                if ($n -gt 100) {Add-Issue 'prefetch_file_limit' 'prefetch' 'Limit 100'; break}
                Store-File $f ([IO.Path]::Combine('windows_advanced','prefetch',[IO.Path]::GetFileName($f))) 'prefetch'
            }
            $script:coverage['prefetch']='captured_attempted'
        } catch {Add-Issue 'prefetch_unavailable' 'prefetch' $_.Exception.Message; $script:coverage['prefetch']='unavailable'}
    }
    # Queryjournal is metadata only; do not attempt unbounded USN journal reads.
    foreach($drive in [IO.DriveInfo]::GetDrives()) {
        try {
            if (-not (Test-LocalReadyDrive $drive) -or $drive.DriveFormat -ne 'NTFS') { continue }
            # Avoid collecting an unbounded journal. Availability is recorded only.
            $script:coverage[('usn_'+$drive.Name.TrimEnd('\'))]='not_collected_expert_required'
        } catch {}
    }
    # Running SRUDB.dat is frequently locked. No VSS, raw volume, or ESE bypass attempted.
    $script:coverage['srum_live']='not_collected_locked_or_expert_required'
}
function Build-CaseIndexEntries {
    # P-B1 step F3: SHA-256 of every case file EXCEPT SUMMARY, the index (and its .tmp) and collection_issues.json
    # (hashed in F5, after it is final). Relative paths use '/'. Problems become issues (still allowed here).
    $root=$script:caseRoot
    $skip=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($x in @('SUMMARY_SAFE_TO_SHARE.json','SUMMARY_SAFE_TO_SHARE.json.tmp','private\case_index_sha256.txt','private\case_index_sha256.txt.tmp','private\collection_issues.json')) { [void]$skip.Add([IO.Path]::Combine($root,$x)) }
    $entries=[System.Collections.ArrayList]::new(); $status='complete'
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $stack=[System.Collections.Generic.Stack[string]]::new(); $stack.Push($root)
    :walk while ($stack.Count -gt 0) {
        $dir=$stack.Pop()
        $children=@()
        try { $children=@([IO.Directory]::GetFileSystemEntries($dir)) }
        catch {
            [void]$entries.Add([pscustomobject]@{rel=($dir.Substring($root.Length).TrimStart('\').Replace('\','/')+'/'); hash='UNREADABLE'})
            Add-Issue 'case_index_unreadable' 'case_index' ('directory: '+$_.Exception.GetType().Name); $status='partial'; continue
        }
        foreach($c in $children) {
            if ($skip.Contains($c)) { continue }
            $rel=$c.Substring($root.Length).TrimStart('\').Replace('\','/')
            # C2a-06: an entry that disappeared after the folder was listed is recorded like any other unreadable entry (the index is still made).
            $a=$null
            try { $a=[IO.File]::GetAttributes($c) }
            catch { [void]$entries.Add([pscustomobject]@{rel=$rel; hash='UNREADABLE'}); Add-Issue 'case_index_unreadable' 'case_index' ($rel+' : '+$_.Exception.GetType().Name); $status='partial'; continue }
            if (($a -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                [void]$entries.Add([pscustomobject]@{rel=$rel; hash='UNREADABLE'}); Add-Issue 'case_index_unreadable' 'case_index' ('reparse point: '+$rel); $status='partial'; continue
            }
            if (($a -band [IO.FileAttributes]::Directory) -ne 0) { $stack.Push($c); continue }
            if ($timer.Elapsed.TotalSeconds -ge $MaxIndexSeconds) {
                Add-Issue 'case_index_partial' 'case_index' ('time limit '+$MaxIndexSeconds+'s reached; remaining files not hashed'); $status='partial'; break walk
            }
            try {
                $fi=[IO.FileInfo]::new($c); $len=$fi.Length; $mt=$fi.LastWriteTimeUtc
                $h=(Get-Sha256Hex $c).ToLowerInvariant()
                $fi.Refresh()
                if (-not $fi.Exists -or $fi.Length -ne $len -or $fi.LastWriteTimeUtc -ne $mt) {
                    [void]$entries.Add([pscustomobject]@{rel=$rel; hash='UNREADABLE'}); Add-Issue 'case_index_changed' 'case_index' ('changed while hashing: '+$rel); $status='partial'
                } else { [void]$entries.Add([pscustomobject]@{rel=$rel; hash=$h}) }
            } catch {
                [void]$entries.Add([pscustomobject]@{rel=$rel; hash='UNREADABLE'}); Add-Issue 'case_index_unreadable' 'case_index' ($rel+' : '+$_.Exception.GetType().Name); $status='partial'
            }
        }
    }
    return [pscustomobject]@{entries=$entries; status=$status}
}
function Confirm-StoredCopies([object]$Index) {
    # C2a-03 / C2a-06 / M-R05: for every copy of the manifest, (1) the SHA-256 that was read from the file when the case index was made is compared with
    # the SHA-256 of the copy at its acquisition, and (2) the presence and the length of the file are looked at once more, now. The content is NOT read
    # again here: a change of the same length between (1) and now is not seen. Acquisition and check are not one atomic step, and nothing
    # here prevents a later change. The manifest (what was acquired) is never changed; a difference is recorded separately:
    #   lost / changed -> issue copy_lost_or_changed (category scope); present but not comparable (index without this file) -> counted only.
    # The Parser reads and hashes the copies again when the case is analysed.
    $by=@{}
    if ($null -ne $Index) { foreach($e in @($Index.entries.ToArray())) { $by[([string]$e.rel).ToLowerInvariant()]=[string]$e.hash } }
    foreach($it in @($script:items.ToArray())) {
        $rel=('evidence_files/'+([string]$it.copy_relative).Replace('\','/')).ToLowerInvariant()
        $bad=$false; $unknown=$false
        try {
            $fi=[IO.FileInfo]::new([string]$it.copy)
            if (-not $fi.Exists -or $fi.Length -ne [long]$it.bytes) { $bad=$true }
            elseif (-not $by.ContainsKey($rel) -or $by[$rel] -eq 'UNREADABLE') { $unknown=$true }
            elseif ($by[$rel] -ne ([string]$it.copy_sha256).ToLowerInvariant()) { $bad=$true }
        } catch { $unknown=$true }
        if ($bad) {
            $script:closeLost++
            if (([string]$it.category) -match '^chrome_(artifacts_|remnants)') { $script:closeChromeLost++ }
            Add-Issue 'copy_lost_or_changed' ([string]$it.category) ([string]$it.source)
        } elseif ($unknown) { $script:closeUnverified++ }
    }
    $script:closeCheck=if($script:closeLost -gt 0){'problem_found'}elseif($script:closeUnverified -gt 0){'partly_checked'}else{'ok'}
}
function Write-CaseIndex([object]$Index) {
    # P-B1 step F5: add collection_issues.json (final now), write the canonical index via .tmp + Move, return its SHA-256.
    # Any failure removes both files and returns $null (status failed; no issue can be added any more).
    $root=$script:caseRoot
    $final=[IO.Path]::Combine($root,'private','case_index_sha256.txt'); $tmp=$final+'.tmp'
    try {
        $iss=[IO.Path]::Combine($root,'private','collection_issues.json')
        # The issues file is frozen, so a hash failure here cannot be recorded as an issue (a 'partial' index would
        # break I4). It is a failure of the whole index: the outer catch removes any file and returns $null (I3).
        [void]$Index.entries.Add([pscustomobject]@{rel='private/collection_issues.json'; hash=(Get-Sha256Hex $iss).ToLowerInvariant()})
        # Canonical order: relative path compared as UTF-8 bytes (uppercase hex of the bytes, ordinal).
        # (Array.Sort(keys,items,comparer) binds to an overload that leaves 'items' unsorted in PS 5.1: use an explicit Comparison.)
        $list=[System.Collections.Generic.List[object]]::new()
        foreach($e in @($Index.entries.ToArray())) { $list.Add([pscustomobject]@{k=[BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($e.rel)).Replace('-',''); e=$e}) }
        $list.Sort([Comparison[object]]{ param($x,$y) [string]::CompareOrdinal($x.k,$y.k) })
        $items=@($list | ForEach-Object { $_.e })
        $sb=[Text.StringBuilder]::new(); [void]$sb.Append("# NIKKE-B0 case index v1`n")
        foreach($e in $items) { [void]$sb.Append($e.hash+'  '+$e.rel+"`n") }
        [IO.File]::WriteAllText($tmp,$sb.ToString(),([System.Text.UTF8Encoding]::new($false)))
        [IO.File]::Move($tmp,$final)
        $sha=(Get-Sha256Hex $final).ToLowerInvariant()
        return [pscustomobject]@{sha=$sha; files=$items.Count}
    } catch {
        foreach($f in @($tmp,$final)) { try { if ([IO.File]::Exists($f)) { [IO.File]::Delete($f) } } catch {} }
        return $null
    }
}
function Finalize-Case {
    $script:sw.Stop()
    # A pipeline stop (Ctrl+C, host Stop()) skips catch blocks but runs finally: without this, such a run
    # would be summarised as collection_aborted=false.
    if (-not $script:completedNormally -and -not $script:fatal) {
        $script:fatal=$true
        Add-Issue 'collection_interrupted' 'collector' 'Stopped before completion (e.g. Ctrl+C); later steps were NOT collected.'
    }
    try {
        # F2: manifest and runtime facts are final from here on.
        Save-Json 'manifest.json' @($script:items.ToArray())
        try { Save-Json 'collector_runtime.json' (Get-RuntimeInfo) } catch { Add-Issue 'runtime_info_failed' 'collector' $_.Exception.Message }
        # F3: hash the case (issues may still be added for problems found here).
        $index=$null; $indexStatus='failed'
        try { $index=Build-CaseIndexEntries; $indexStatus=$index.status }
        catch { $index=$null; $indexStatus='failed'; Add-Issue 'case_index_failed' 'case_index' $_.Exception.GetType().Name }
        try { Confirm-StoredCopies $index } catch { $script:closeCheck='not_completed' }
        # F4: issues are final; Add-Issue is disabled from here on.
        Save-Json 'collection_issues.json' @($script:issues.ToArray())
        $script:issuesFrozen=$true
        # F5: close the index.
        $indexSha=$null; $indexFiles=0
        if ($null -ne $index) {
            $w=Write-CaseIndex $index
            if ($null -eq $w) { $indexStatus='failed' } else { $indexSha=$w.sha; $indexFiles=$w.files; $indexStatus=$index.status }
        }
        $sh=$null
        try {if ($PSCommandPath -and [IO.File]::Exists($PSCommandPath)) {$sh=Get-Sha256Hex $PSCommandPath}} catch{}
        $debugCopied=Get-CategoryCopies 'launcher_debug'
        # Limit reached (budget_reached) vs. truncation confirmed: something was actually left uncopied.
        $truncConfirmed=($script:budgetSkipped -gt 0) -or $script:treeTruncConfirmed -or $script:spaceLow
        # An incomplete case index (partial/failed) means integrity cannot be fully verified later: review required.
        # This is separate from collection_aborted, which only says whether the collection steps ran to the end.
        $risk=if($indexStatus -ne 'complete' -or $script:closeCheck -ne 'ok' -or $script:issues.Count -gt 0 -or $script:budgetReached -or $script:unstableCount -gt 0 -or $script:failedCount -gt 0 -or $script:launcherFound -eq 0 -or $debugCopied -eq 0){'PARTIAL_OR_REVIEW_REQUIRED'}else{'BEST_EFFORT_COMPLETED_NOT_FORENSIC_IMAGE'}
        # SUMMARY contains ONLY fixed keys, counters, booleans and fixed status strings (allowlist by construction).
        $summary=[ordered]@{
            collector_version='0.2.1-rc3'; collection_utc=$script:begin.ToString('o');
            end_utc=[DateTime]::UtcNow.ToString('o'); duration_seconds=[Math]::Round($script:sw.Elapsed.TotalSeconds,2);
            windows_powershell_version=$PSVersionTable.PSVersion.ToString(); ps_64bit=[Environment]::Is64BitProcess;
            is_admin=$script:isAdmin; other_profiles_requested=[bool]$IncludeOtherProfiles;
            files_copied=$script:copiedCount; file_bytes_copied=$script:copiedBytes;
            skipped_files=$script:skippedCount; failed_files=$script:failedCount;
            unstable_sources=$script:unstableCount; budget_reached=$script:budgetReached;
            budget_skipped_files=$script:budgetSkipped; budget_truncation_confirmed=[bool]$truncConfirmed;
            issues_count=$script:issues.Count; launcher_roots_found=$script:launcherFound;
            launcher_registry_entries_matched=$script:regMatched; launcher_registry_candidates_accepted=$script:regAccepted;
            launcher_registry_candidates_rejected=$script:regRejected;
            launcher_log_source_types_found=$script:logCopies;
            launcher_debug_logs_copied=$debugCopied;
            launcher_tinyget_files_copied=(Get-CategoryCopies 'launcher_tinyget');
            chrome_persistence_files_copied=((Get-CategoryCopies 'chrome_artifacts_')+(Get-CategoryCopies 'chrome_remnants'));
            security_product_blocked_files=$script:avBlocked;
            destination_space_exhausted=[bool]($script:spaceExhausted -or $script:spaceLow);
            path_too_long_files=$script:pathTooLong;
            close_check=$script:closeCheck; copies_lost_or_changed=$script:closeLost; copies_not_checked=$script:closeUnverified;
            chrome_persistence_files_lost_or_changed=$script:closeChromeLost;
            temp_folders_scanned=$script:tempLocations; temp_folder_not_scanned=[bool]($script:tempNotScanned -gt 0);
            running_targets_override=[bool]$AllowRunningTargets;
            collection_aborted=[bool]$script:fatal;
            event_export_bytes=$script:eventBytes; risk_status=$risk;
            coverage=$script:coverage; tool_sha256=$sh;
            case_index_status=$indexStatus; case_index_sha256=$indexSha; case_index_files=$indexFiles;
            source_data_may_contain_secrets=$true;
            raw_evidence_is_private=$true; data_collection_is_not_atomic=$true;
            not_collected_by_design=@('full_RAM_image','full_disk_image','complete_USN','locked_live_SRUM','unloaded_user_hives','unbounded_windows_event_logs')
        }
        # F6: SUMMARY via .tmp + Move (an absent SUMMARY means an incomplete case).
        $out=[IO.Path]::Combine($script:caseRoot,'SUMMARY_SAFE_TO_SHARE.json')
        $json=ConvertTo-Json -InputObject $summary -Depth 12
        [IO.File]::WriteAllText($out+'.tmp',$json,([System.Text.UTF8Encoding]::new($false)))
        [IO.File]::Move($out+'.tmp',$out)
        # F7: both hashes go to the console so they can be recorded OUTSIDE the case.
        $sumSha=$null; try { $sumSha=(Get-Sha256Hex $out).ToLowerInvariant() } catch {}
        Write-Host ('ROOT HASH (record outside the case): case_index_sha256={0} summary_sha256={1}' -f $(if($indexSha){$indexSha}else{'none'}),$(if($sumSha){$sumSha}else{'none'}))
        Write-Host 'Record both hashes outside this case now (photo, separate message or paper): they prove later that the case was not changed.'
        if ($indexStatus -ne 'complete') { Write-Warning ('Case index is '+$indexStatus+': some case files could not be hashed. See private/collection_issues.json.') }
        Write-Host ('B0 v0.2.1-rc3 (release candidate): saved files={0}, unstable={1}, failed={2}, issues={3}' -f $script:copiedCount,$script:unstableCount,$script:failedCount,$script:issues.Count)
        Write-Host ('debug.log copied={0}, tinyget files copied={1}, blocked by security product={2}' -f $debugCopied,(Get-CategoryCopies 'launcher_tinyget'),$script:avBlocked)
        Write-Host ('Collection status: '+$risk)
        Write-Host 'Private evidence is confidential. Review summary before sharing; never share raw evidence or private folder.'
        if ($script:fatal) { Write-Warning 'COLLECTION ABORTED BEFORE COMPLETION. Later steps were NOT collected. See private/collection_issues.json.' }
        if ($script:launcherFound -eq 0) { Write-Warning 'NO LAUNCHER ROOT FOUND. debug.log and tinyget NOT PRESERVED. Provide actual -LauncherDir.' }
        elseif ($debugCopied -eq 0) { Write-Warning 'Launcher root found but debug.log was NOT copied. See private/collection_issues.json.' }
        if ($script:regMatched -gt 0 -and $script:regAccepted -eq 0) { Write-Warning 'A NIKKE uninstall entry exists but its Launcher folder could not be verified. Provide the actual -LauncherDir.' }
        if ($script:closeLost -gt 0) { Write-Warning ('{0} saved file(s) were missing or changed in the case folder when it was closed. The case is NOT a complete copy. Check the history of your security product; do not delete anything.' -f $script:closeLost) }
        elseif ($script:closeCheck -ne 'ok') { Write-Warning 'The saved files could not all be checked when the case was closed.' }
        if ($script:pathTooLong -gt 0) { Write-Warning ('{0} file(s) could not be saved because the path was too long. Choose a shorter destination folder.' -f $script:pathTooLong) }
        if ($script:avBlocked -gt 0) { Write-Warning 'A security product blocked one or more files. The ORIGINAL may have been quarantined; check Defender/AV history.' }
        if ($script:issues.Count -gt 0) { Write-Warning 'Review private/collection_issues.json locally: one or more sources could not be collected.' }
    } catch {
        Write-Warning 'Unable to finalize manifest. Treat ALL evidence as incomplete.'
        throw
    }
}

# Main: validate environmental safety before opening any evidence.
try {
    if (-not $IUnderstandSensitiveData) { throw 'You must acknowledge sensitive evidence collection.' }
    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell 5.1.' }
    if (-not [Environment]::Is64BitOperatingSystem) { throw '64-bit Windows is required for this release.' }
    if (-not [Environment]::OSVersion.Platform.ToString().Equals('Win32NT')) { throw 'Windows is required.' }
    Assert-TrustedSession
    # E-RC1 P-2: before any process listing, HKCU, %APPDATA%, destination check or case creation
    $tokCode=Test-CollectorLaunchToken (Get-CollectorTokenFacts) ([bool]($IncludeOtherProfiles -or $IncludeSecurityLog))
    if ($tokCode -ne '') { throw ('Collector refused before collection ('+$tokCode+'): start it normally (not "Run as administrator") as the Windows user who uses NIKKE. Nothing was collected; no source was accessed.') }
    $running=@(Get-RunningTargets)
    if ($running.Count -gt 0 -and -not $AllowRunningTargets) {
        throw ('Close these programs before collection (nothing was stopped by this tool): '+($running -join ', '))
    }
    if ($running.Count -gt 0) { Add-Issue 'running_targets_override' 'preflight' ('Collection ran while targets were running: '+($running -join ', ')) }
    # rc2 (I3): the current user's source folders must be on a local drive. Checked from the strings only, before any access.
    foreach($src in @(@('APPDATA',$env:APPDATA),@('LOCALAPPDATA',$env:LOCALAPPDATA),@('TEMP',$env:TEMP))) {
        if (-not (Test-LocalPathString $src[1])) { throw ('The '+$src[0]+' folder is not on a local drive (network or unknown location). Collection was not started; no source was accessed.') }
    }
    $script:isAdmin=Is-Admin
    if ($IncludeOtherProfiles -and -not $script:isAdmin) { throw 'IncludeOtherProfiles requires running as an authorized administrator; no automatic escalation.' }
    if ($IncludeSecurityLog -and -not $script:isAdmin) { Add-Issue 'security_access_uncertain' 'event_logs' 'Security log requested without admin; access may fail.' }
    $destination=Check-Destination
    foreach($value in @($LauncherDir)) {
        $l=Normalize-Local $value 'LauncherDir'
        if (Below $destination $l) { throw 'Destination cannot be inside the specified Launcher source.' }
    }
    if (-not [string]::IsNullOrWhiteSpace($ExistingSrumCopy)) {
        $ExistingSrumCopy=Normalize-Local $ExistingSrumCopy 'ExistingSrumCopy'
        if (-not (Test-LocalPathString $ExistingSrumCopy)) { throw 'ExistingSrumCopy is not on a local drive (not accessed).' }
        if (Below $ExistingSrumCopy $destination) { throw 'ExistingSrumCopy cannot be inside destination.' }
        Check-NoReparse $ExistingSrumCopy
    }
    $script:caseRoot=New-Case $destination
    try {
        # 1. Volatile snapshots (no external connections are made).
        Start-Phase 'capture_live'; Capture-Live; Complete-Phase
        Start-Phase 'profile_index'; Collect-ProfileIndex; Complete-Phase
        Start-Phase 'registry'; Capture-Registry; Complete-Phase
        # 2. Primary evidence first: launcher debug.log / tinyget, then small high-specificity profile artifacts.
        Start-Phase 'launcher_logs'; Capture-LauncherLogs; Complete-Phase
        Start-Phase 'profile_priority'; Collect-ProfileArtifacts $env:APPDATA $env:LOCALAPPDATA 'current' 'priority'; Complete-Phase
        # 3. Event logs and metadata.
        Start-Phase 'event_logs'; Capture-EventLogs; Complete-Phase
        Start-Phase 'persistence_metadata'; Capture-PersistenceMetadata; Complete-Phase
        # 4. Other profiles (opt-in, admin), priority phase for all before any bulk copy.
        Start-Phase 'other_profiles'
        $others=New-Object System.Collections.ArrayList
        if ($IncludeOtherProfiles -and $script:isAdmin) {
            $i=0
            foreach($p in $script:profileRows) {
                if ($p.logged_on_sid) {continue}
                $i++
                if ($i -gt 24) { Add-Issue 'profile_count_limit' 'profiles' 'Only 24 additional profiles attempted'; break }
                try {
                    $profPath=Normalize-Local $p.profile_path 'OtherUserProfile'
                    if (-not (Test-LocalPathString $profPath)) { throw 'Profile path is not on a local drive (not accessed).' }
                    Check-NoReparse $profPath
                    $o=[pscustomobject]@{roaming=[IO.Path]::Combine($profPath,'AppData','Roaming'); local=[IO.Path]::Combine($profPath,'AppData','Local'); alias=('sid_'+$i)}
                    [void]$others.Add($o)
                    Collect-ProfileArtifacts $o.roaming $o.local $o.alias 'priority'
                } catch { Add-Issue 'profile_unavailable' 'profiles' ('Index '+$i+' : '+$_.Exception.Message) }
            }
        } else { $script:coverage['other_profiles']='not_collected_default' }
        Complete-Phase
        # 5. Bulk caches last.
        Start-Phase 'bulk'
        Collect-ProfileArtifacts $env:APPDATA $env:LOCALAPPDATA 'current' 'bulk'
        foreach($o in $others) {
            try { Collect-ProfileArtifacts $o.roaming $o.local $o.alias 'bulk' }
            catch { Add-Issue 'profile_bulk_unavailable' 'profiles' ($o.alias+' : '+$_.Exception.Message) }
        }
        Complete-Phase
        Start-Phase 'advanced'; Capture-Advanced; Complete-Phase
        if (-not [string]::IsNullOrWhiteSpace($ExistingSrumCopy)) {
            if ([IO.File]::Exists($ExistingSrumCopy)) {
                Store-File $ExistingSrumCopy ([IO.Path]::Combine('user_supplied','SRUDB.dat')) 'existing_srum_copy'
            } else { Add-Issue 'srum_copy_missing' 'existing_srum_copy' 'Specified preserved SRUM file does not exist.' }
        }
        $script:completedNormally=$true
    } catch {
        # Collection was interrupted: keep what was preserved, write the summary, then exit non-zero (below).
        $script:fatal=$true
        Add-Issue 'unhandled_top_level_exception' 'collector' $_.Exception.Message
    }
    finally { Finalize-Case }
} finally {
    # Restore this process's module path (non-persistent change only).
    $env:PSModulePath=$script:origModulePath
}
# Exit codes: 0 = collection ran to the end (still check risk_status; PARTIAL is normal on a live system);
# 1 = refused before collection, or collection aborted midway (collection_aborted=true in the summary).
if ($script:fatal) { exit 1 }
exit 0
