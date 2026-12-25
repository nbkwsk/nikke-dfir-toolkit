#Requires -Version 5.1
# Test-B0RemoteSigned-Synthetic.ps1 -- G8-B2: does Windows PowerShell 5.1 with -ExecutionPolicy RemoteSigned run an
# unsigned LOCAL script and refuse the same unsigned script with Mark of the Web (ZoneId=3), for -File and -Command?
# (The B0 start path uses RemoteSigned since G8-B1.) SYNTHETIC ONLY.
#
# It never starts the B0 Collector, the starter .cmd, Start-NikkeB0.ps1, Test-B0Launcher.ps1 or Test-B0Collector.ps1
# (both internal development tests, not in the public set),
# never reads evidence, event logs, NIKKE / Chrome data or the registry, uses no network, changes no policy or setting.
# It creates ONE new folder <temp>\nikke-b0rs-<GUID>\ holding two synthetic one-line scripts (one gets a
# Zone.Identifier stream with ZoneId=3), starts <SystemDirectory>\WindowsPowerShell\v1.0\powershell.exe four times
# with -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned (never Bypass), and deletes only the files and the
# folder it created (non-recursive). Unblock-File is never used; no existing file is touched.
# Prints fixed keys and enumerated values only (no path, no raw stdout / stderr).
#
# Result: pass | fail | inconclusive_environment (a Group Policy execution policy is set: RemoteSigned cannot be
# evaluated) | incomplete (stopped before all four cases were judged) ; cleanup: CLEANED | cleanup_incomplete.
# Exit codes: 0 pass; 1 fail; 3 inconclusive_environment; 4 incomplete; 5 cleanup_incomplete; 2 refused.
# A timed-out child is NOT killed (result incomplete; the work folder is kept).
# Run ONLY on a test PC you control (Windows PowerShell 5.1 x64, standard user). The switch is a deliberate confirmation;
# without it the test refuses (exit 2):
#   powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\collector\tests\Test-B0RemoteSigned-Synthetic.ps1 -IHaveOwnerApprovalForB0RemoteSignedSynthetic

[CmdletBinding(PositionalBinding = $false)]
param([switch]$IHaveOwnerApprovalForB0RemoteSignedSynthetic)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Out-Key([string]$Key, [string]$Value) { Write-Host ($Key + '=' + $Value) }
function Stop-Refused([string]$Code) { Out-Key 'B0RS_REFUSED' $Code; exit 2 }

# ---------------------------------------------------------------- preconditions (nothing is created before these pass)
if (-not $IHaveOwnerApprovalForB0RemoteSignedSynthetic) { Stop-Refused 'APPROVAL_SWITCH_MISSING' }
$psv = $PSVersionTable.PSVersion
if (-not (($psv.Major -eq 5) -and ($psv.Minor -eq 1))) { Stop-Refused 'NOT_WINDOWS_POWERSHELL_51' }
if ([string]$PSVersionTable.PSEdition -cne 'Desktop') { Stop-Refused 'NOT_DESKTOP_EDITION' }
if (-not [Environment]::Is64BitProcess) { Stop-Refused 'NOT_64BIT' }
if ([string]$ExecutionContext.SessionState.LanguageMode -cne 'FullLanguage') { Stop-Refused 'NOT_FULLLANGUAGE' }
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $elevated = (New-Object Security.Principal.WindowsPrincipal $me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $me.Dispose() }
if ($elevated) { Stop-Refused 'ELEVATED' }

$psExe = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
if (-not [IO.File]::Exists($psExe)) { Stop-Refused 'POWERSHELL_EXE_MISSING' }
$marker = 'NIKKE_B0RS_SYNTHETIC_OK'
$scriptText = "Write-Output '" + $marker + "'`r`n"   # the whole synthetic script: one fixed line, nothing else
$zoneText = "[ZoneTransfer]`r`nZoneId=3`r`n"

# Group Policy scopes override -ExecutionPolicy: if either is set, RemoteSigned cannot be evaluated here.
$pol = @{}
foreach ($p in @(Get-ExecutionPolicy -List)) { $pol[[string]$p.Scope] = [string]$p.ExecutionPolicy }
$gpo = @(@('MachinePolicy', 'UserPolicy') | Where-Object { $pol.ContainsKey($_) -and ($pol[$_] -cne 'Undefined') })
if (-not ($pol.ContainsKey('MachinePolicy') -and $pol.ContainsKey('UserPolicy'))) { $gpo = @('unknown') }
if ($gpo.Count -gt 0) {
    Out-Key 'B0RS_POLICY_GPO_SET' 'True'
    Out-Key 'B0RS_RESULT' 'inconclusive_environment'
    Out-Key 'B0RS_CLEANUP' 'NOT_NEEDED'
    exit 3
}
Out-Key 'B0RS_POLICY_GPO_SET' 'False'

# Work folder: new, under the user's temp folder, on a local fixed NTFS drive, no reparse point on the way.
$tempRoot = [IO.Path]::GetTempPath()
if (-not ($tempRoot -match '^[A-Za-z]:\\') -or ($tempRoot.IndexOfAny([char[]]@("'", '"')) -ge 0)) { Stop-Refused 'TEMP_PATH_UNSUPPORTED' }
$drive = New-Object IO.DriveInfo ($tempRoot.Substring(0, 1))
if (([string]$drive.DriveType -cne 'Fixed') -or (-not $drive.IsReady) -or ([string]$drive.DriveFormat -cne 'NTFS')) { Stop-Refused 'TEMP_NOT_LOCAL_FIXED_NTFS' }
$chk = $tempRoot.TrimEnd('\')
while ($chk.Length -gt 3) {
    if (([IO.File]::GetAttributes($chk) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { Stop-Refused 'TEMP_REPARSE_POINT' }
    $chk = [IO.Path]::GetDirectoryName($chk)
}
$work = [IO.Path]::Combine($tempRoot, ('nikke-b0rs-' + [guid]::NewGuid().ToString('N')))
if ([IO.Directory]::Exists($work) -or [IO.File]::Exists($work)) { Stop-Refused 'WORK_FOLDER_EXISTS' }
$plain = [IO.Path]::Combine($work, 'synthetic_plain.ps1')
$motw = [IO.Path]::Combine($work, 'synthetic_motw.ps1')

# The four children (built and checked BEFORE anything is created).
$cases = @(
    [pscustomobject]@{ Id = 'GB2-01'; Mode = 'File'; Motw = $false; Expect = 'executed'; Args = ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $plain + '"') },
    [pscustomobject]@{ Id = 'GB2-02'; Mode = 'File'; Motw = $true; Expect = 'refused'; Args = ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $motw + '"') },
    [pscustomobject]@{ Id = 'GB2-03'; Mode = 'Command'; Motw = $false; Expect = 'executed'; Args = ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command "& ''' + $plain + '''"') },
    [pscustomobject]@{ Id = 'GB2-04'; Mode = 'Command'; Motw = $true; Expect = 'refused'; Args = ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -Command "& ''' + $motw + '''"') })
foreach ($c in $cases) {
    $target = $plain; if ($c.Motw) { $target = $motw }
    $ok = $c.Args.StartsWith('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned ', [StringComparison]::Ordinal) -and
        ($c.Args.IndexOf('Bypass', [StringComparison]::OrdinalIgnoreCase) -lt 0) -and ($c.Args.IndexOf('Unrestricted', [StringComparison]::OrdinalIgnoreCase) -lt 0) -and
        ($c.Args.IndexOf($target, [StringComparison]::Ordinal) -ge 0) -and ($c.Args.IndexOf('-EncodedCommand', [StringComparison]::OrdinalIgnoreCase) -lt 0)
    if (-not $ok) { Stop-Refused 'CHILD_ARGUMENTS_UNEXPECTED' }
}

# ---------------------------------------------------------------- create the synthetic area (recorded for cleanup)
$created = New-Object 'System.Collections.Generic.List[string]'
$result = 'incomplete'; $verdicts = [ordered]@{}; $timedOut = $false
try {
    [void][IO.Directory]::CreateDirectory($work)
    if (([IO.File]::GetAttributes($work) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'B0RS_WORK_REPARSE' }
    if (@([IO.Directory]::GetFileSystemEntries($work)).Count -ne 0) { throw 'B0RS_WORK_NOT_EMPTY' }
    $enc = New-Object Text.UTF8Encoding($true)
    foreach ($f in @($plain, $motw)) {
        $fs = [IO.File]::Open($f, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $b = [byte[]]($enc.GetPreamble() + $enc.GetBytes($scriptText)); $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
        $created.Add($f)
    }
    # Mark of the Web on the NEW synthetic file only (the FileSystem provider writes the alternate data stream).
    Set-Content -LiteralPath $motw -Stream 'Zone.Identifier' -Value $zoneText -Encoding Ascii -NoNewline
    $zoneBack = Get-Content -LiteralPath $motw -Stream 'Zone.Identifier' -Raw
    if ($zoneBack -cne $zoneText) { throw 'B0RS_ZONE_NOT_SET' }
    $plainStreams = @(Get-Item -LiteralPath $plain -Stream * | Where-Object { $_.Stream -cne ':$DATA' })
    if ($plainStreams.Count -ne 0) { throw 'B0RS_PLAIN_HAS_STREAM' }

    # ---------------------------------------------------------------- run the four cases (each exactly once)
    foreach ($c in $cases) {
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = $psExe; $psi.Arguments = $c.Args; $psi.WorkingDirectory = $work
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        $p = [Diagnostics.Process]::Start($psi)
        $to = $p.StandardOutput.ReadToEndAsync(); $te = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(60000)) { $timedOut = $true; $verdicts[$c.Id] = 'timeout'; break }   # never killed
        $p.WaitForExit()
        $out = ''; $err = ''
        if ($to.Wait(10000)) { $out = $to.Result }
        if ($te.Wait(10000)) { $err = $te.Result }
        $code = $p.ExitCode; $p.Dispose()
        $ran = ($out.Split([string[]]@("`r`n", "`n"), [StringSplitOptions]::RemoveEmptyEntries) -ccontains $marker)
        $policyRefusal = ($err.IndexOf('UnauthorizedAccess', [StringComparison]::Ordinal) -ge 0)   # FullyQualifiedErrorId (not localized)
        $v = 'unexpected'
        if ($ran -and ($code -eq 0) -and (-not $policyRefusal)) { $v = 'executed' }
        elseif ((-not $ran) -and ($code -ne 0) -and $policyRefusal) { $v = 'refused' }
        $verdicts[$c.Id] = $v
        # stdout / stderr are only matched above; they are never printed or stored.
    }
    if (-not $timedOut) {
        $result = 'pass'
        foreach ($c in $cases) { if ($verdicts[$c.Id] -cne $c.Expect) { $result = 'fail' } }
    }
} catch {
    $result = 'incomplete'
    $msg = [string]$_.Exception.Message
    if ($msg -cmatch '^B0RS_[A-Z_]+$') { Out-Key 'B0RS_STOP' $msg.Substring(5) } else { Out-Key 'B0RS_STOP' 'UNEXPECTED_ERROR' }
}

foreach ($c in $cases) {
    $v = 'not_run'; if ($verdicts.Contains($c.Id)) { $v = [string]$verdicts[$c.Id] }
    Out-Key ($c.Id + '_' + $c.Mode.ToUpperInvariant() + '_MOTW_' + $(if ($c.Motw) { 'ZONE3' } else { 'NONE' })) ($v + ' (expected ' + $c.Expect + ')')
}

# ---------------------------------------------------------------- cleanup: only what this run created; kept if a child may still run
$cleanup = 'CLEANED'
if ($timedOut) { $cleanup = 'cleanup_incomplete' }
else {
    foreach ($f in @($created.ToArray())) {
        try { if (([IO.File]::GetAttributes($f) -band [IO.FileAttributes]::ReparsePoint) -eq 0) { [IO.File]::Delete($f) } else { $cleanup = 'cleanup_incomplete' } } catch { $cleanup = 'cleanup_incomplete' }
    }
    if ([IO.Directory]::Exists($work)) {
        try { if (@([IO.Directory]::GetFileSystemEntries($work)).Count -eq 0) { [IO.Directory]::Delete($work, $false) } else { $cleanup = 'cleanup_incomplete' } } catch { $cleanup = 'cleanup_incomplete' }
    }
    if ([IO.Directory]::Exists($work)) { $cleanup = 'cleanup_incomplete' }
}
Out-Key 'B0RS_RESULT' $result
Out-Key 'B0RS_CLEANUP' $cleanup
if ($cleanup -cne 'CLEANED') { exit 5 }
switch ($result) { 'pass' { exit 0 } 'fail' { exit 1 } default { exit 4 } }
