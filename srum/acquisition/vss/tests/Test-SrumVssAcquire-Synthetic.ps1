#Requires -Version 5.1
# Test-SrumVssAcquire-Synthetic.ps1 -- synthetic tests of the SRUM B VSS acquisition MVP. NO real VSS / CIM / elevation:
# the orchestrator gets a FAKE provider. Real provider members run only on SYNTHETIC files in the test area (J2-R*, J3-R*), and
# J3-R04 runs Invoke-SvaNativePreparation (Add-Type of the read-only helper) in a NON-elevated child process (no VSS call).
# Writes only under <this folder>\area\<timestamp>\ (synthetic files). Kept afterwards (not deleted).
# J-005 PORTABLE adaptation (PM-PORTABLE-001): phase C/D use KitFolder + GetKitFileFacts + GetPathChainFacts (fake); the J5-*
# block at the end covers Test-SvaKitPathText, Test-SvaKitFileFacts, phase D, Invoke-SvaEnsureOutputRoot, the entry wiring and
# FIX-R04 (invariant culture for every written date text). Installer-only tests are reported as SKIP (Skip-Retired).
param([switch]$ConfirmSyntheticRun)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $ConfirmSyntheticRun) { Write-Output 'NOT_CONFIRMED'; exit 3 }

$mvp = Split-Path -Parent $PSScriptRoot
$modulePath = [IO.Path]::Combine($mvp, 'NIKKE-SrumVssAcquire.ps1')
$script:pass = 0; $script:fail = 0; $script:skip = 0; $script:retired = 0
function Assert-T([string]$Name, [bool]$Ok, [string]$Detail = '') { if ($Ok) { $script:pass++; Write-Output ('PASS ' + $Name) } else { $script:fail++; Write-Output ('FAIL ' + $Name + ' ' + $Detail) } }
# J-005 (PM-PORTABLE-001): tests of the RETIRED installer (Install-SrumBBin.ps1 is no longer part of the kit) are kept here as
# named SKIPs, never deleted silently; $script:retired counts them.
function Skip-Retired([string]$Name) { $script:skip++; $script:retired++; Write-Output ('SKIP ' + $Name + ' installer retired (PM-PORTABLE-001); last PASS in jacc2 run') }

# ---------------- S: static checks on the module text / AST ----------------
$raw = [IO.File]::ReadAllBytes($modulePath)
Assert-T 'S00-utf8-bom' (($raw.Length -ge 3) -and ($raw[0] -eq 0xEF) -and ($raw[1] -eq 0xBB) -and ($raw[2] -eq 0xBF))
$text = (New-Object Text.UTF8Encoding($false)).GetString($raw).Substring(1)
$tk = $null; $pe = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tk, [ref]$pe)
Assert-T 'S01-parses' (@($pe).Count -eq 0)
$top = @($ast.EndBlock.Statements)
$firstNonFn = @($top | Where-Object { -not ($_ -is [System.Management.Automation.Language.FunctionDefinitionAst]) })
Assert-T 'S02-only-strictmode-and-guard-at-top' (($firstNonFn.Count -eq 2) -and ($firstNonFn[0].Extent.Text -match 'Set-StrictMode') -and ($firstNonFn[1].Extent.Text -match '^throw '))
Assert-T 'S03-guard-before-functions' ($top.IndexOf($firstNonFn[1]) -lt @($top | ForEach-Object { $_ } | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $top.IndexOf($_) } | Measure-Object -Minimum).Minimum)
$fns = @{}; foreach ($f in @($top | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })) { $fns[$f.Name] = $f }
function Get-FnCmds([string]$Name) { @($fns[$Name].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique) }
$cimCmds = @('Get-CimInstance', 'Invoke-CimMethod', 'Remove-CimInstance', 'Add-Type', 'Get-CimAssociatedInstance')
# r7 (B-R18): New-SvaRealPrecheckProvider holds the read-only CIM queries moved from the r6 procedure; it is a real provider too.
$offenders = @(foreach ($k in $fns.Keys) { if (@('New-SvaRealProvider', 'New-SvaRealPrecheckProvider', 'Initialize-SvaNative') -ccontains $k) { continue }; foreach ($c in (Get-FnCmds $k)) { if ($cimCmds -ccontains $c) { $k + ':' + $c } } })
Assert-T 'S04-cim-and-addtype-only-in-real-provider' ($offenders.Count -eq 0) ($offenders -join ',')
# code tokens only (comments excluded): the header comments name forbidden tools on purpose
function Get-CodeText([int]$Start, [int]$End) { (@($tk | Where-Object { ($_.Kind -ne 'Comment') -and ($_.Extent.StartOffset -ge $Start) -and ($_.Extent.EndOffset -le $End) } | ForEach-Object { $_.Text }) -join ' ') }
# r7 (B-R18): the read-only "vssadmin list writers" moved from the r6 procedure into New-SvaRealPrecheckProvider. S05 checks the
# rest of the module; S05b allows vssadmin there ONLY as the System32 path with the "list writers" arguments.
$ppe = $fns['New-SvaRealPrecheckProvider'].Extent
$codeOnly = (Get-CodeText 0 $ppe.StartOffset) + ' ' + (Get-CodeText $ppe.EndOffset $text.Length)
$ppCode = Get-CodeText $ppe.StartOffset $ppe.EndOffset
Assert-T 'S05b-vssadmin-only-list-writers-in-precheck-provider' (([regex]::Matches($ppCode, '(?i)vssadmin').Count -eq 1) -and ($ppe.Text -cmatch "\[Environment\]::SystemDirectory, 'vssadmin\.exe'") -and ([regex]::Matches($ppe.Text, '& \$exe').Count -eq 1) -and ($ppe.Text -cmatch '& \$exe list writers 2>\$null') -and ($ppCode -cnotmatch '(?i)esentutl|diskshadow|wmic|Remove-|Invoke-CimMethod|Set-'))
Assert-T 'S05-no-forbidden-tools' ($codeOnly -cnotmatch '(?i)esentutl|vssadmin|diskshadow|wmic|Stop-Service|Start-Service|Set-Service|Restart-Service|Set-ItemProperty|New-ItemProperty|Remove-Item|\]::Delete\(|Unblock-File|Set-ExecutionPolicy|Invoke-WebRequest|Invoke-RestMethod|Start-Process')
$oe = $fns['Invoke-SvaAcquisition'].Extent
$orch = Get-CodeText $oe.StartOffset $oe.EndOffset
Assert-T 'S06-orchestrator-no-live-path-fallback' ($orch -cnotmatch '(?i)System32|SystemRoot|SystemDirectory\)|File\]::Copy|Copy-Item|GetFolderPath')
$orchRaw = $oe.Text
Assert-T 'S07-remove-only-under-DELETE_OWN' (([regex]::Matches($orchRaw, 'Provider\.RemoveShadow')).Count -eq 1 -and ($orchRaw -cmatch "if \(\`$dec\.Decision -ceq 'DELETE_OWN'\) \{\s*try \{ \`$removeCalled = \`$true; \`$calls\.Add\('RemoveShadow:' \+ \`$createdId\); \`$removeOk = \[bool\]\(& \`$Provider\.RemoveShadow \`$createdId\)"))
Assert-T 'S08-create-called-once' (([regex]::Matches($orchRaw, '\$Provider\.CreateShadow')).Count -eq 1)
Assert-T 'S09-native-no-write-api' ($fns['Initialize-SvaNative'].Extent.Text -cnotmatch 'WriteFile|DeleteFile|MoveFile|0x40000000|DeviceIoControl|SetFile')
Assert-T 'S10-createnew-only-for-writes' (($text -cnotmatch 'FileMode\]::(Create|OpenOrCreate|Truncate|Append)\b') -and ($text -cnotmatch "FileMode\]::Open, \[IO\.FileAccess\]::(Write|ReadWrite)"))
Assert-T 'S11-real-provider-remove-requires-unique-id' ($fns['New-SvaRealProvider'].Extent.Text -cmatch "if \(\`$s\.Count -ne 1\) \{ throw 'SVA_REMOVE_NOT_UNIQUE' \}")
$nat = $fns['Initialize-SvaNative'].Extent.Text
Assert-T 'S12-R04-enumeration-end-checked' (($nat -cmatch 'const int ERROR_NO_MORE_FILES = 18;') -and ($nat -cmatch 'if \(err != ERROR_NO_MORE_FILES\) \{ throw ') -and ($nat -cnotmatch 'while \(FindNextFileW'))
Assert-T 'S13-R02-identity-gate-before-enumeration-and-copy' (($orchRaw.IndexOf('Test-SvaShadowIdentity') -ge 0) -and ($orchRaw.IndexOf('Test-SvaShadowIdentity') -lt $orchRaw.IndexOf('$Provider.ListSnapshotEntries')) -and ($orchRaw.IndexOf('Test-SvaShadowIdentity') -lt $orchRaw.IndexOf('$Provider.OpenSnapshotRead')))
Assert-T 'S14-R01-hash-list-before-manifest-no-status-downgrade' (($orchRaw.IndexOf("'acquisition_sha256.txt'") -lt $orchRaw.IndexOf("'acquisition_manifest.json'")) -and ($orchRaw -cnotmatch "\`$status = 'PARTIAL'"))
Assert-T 'S15-R05-real-provider-reports-owner-and-acl' (($fns['New-SvaRealProvider'].Extent.Text -cmatch 'RootOwnerSid = \$owner') -and ($fns['New-SvaRealProvider'].Extent.Text -cmatch 'RootWritableByNonAdmin = \$writable'))

foreach ($k in $fns.Keys) { . ([ScriptBlock]::Create($fns[$k].Extent.Text)) }

# ---------------- P: pure functions ----------------
function New-Hdr([int]$State) { $b = New-Object byte[] 4096; [BitConverter]::GetBytes([uint32]2309737967).CopyTo($b, 4); [BitConverter]::GetBytes([uint32]$State).CopyTo($b, 52); [BitConverter]::GetBytes([uint32]4096).CopyTo($b, 236); return , $b }
Assert-T 'P01-ese-clean' ((ConvertFrom-SvaEseHeader (New-Hdr 3)).EseState -ceq 'clean')
Assert-T 'P02-ese-dirty' ((ConvertFrom-SvaEseHeader (New-Hdr 2)).EseState -ceq 'dirty')
Assert-T 'P03-ese-other-unknown' (((ConvertFrom-SvaEseHeader (New-Hdr 5)).EseState -ceq 'unknown') -and ((ConvertFrom-SvaEseHeader (New-Hdr 5)).DbStateValue -eq 5))
$bad = New-Hdr 3; $bad[4] = 0
Assert-T 'P04-ese-bad-signature' ((ConvertFrom-SvaEseHeader $bad).EseState -ceq 'unreadable_header')
Assert-T 'P05-ese-short' ((ConvertFrom-SvaEseHeader ([byte[]]@(1, 2, 3))).EseState -ceq 'unreadable_header')
$envOk = [pscustomobject]@{ PsMajor = 5; PsMinor = 1; PsEdition = 'Desktop'; Is64BitProcess = $true; Is64BitOs = $true; OsBuild = 19045; LanguageMode = 'FullLanguage'; IsElevated = $true; EnvNames = @('PATH', 'TEMP', 'DOTNET_CLI_TELEMETRY_OPTOUT') }
function With-Env($k, $v) { $o = [ordered]@{}; foreach ($p in $envOk.PSObject.Properties) { $o[$p.Name] = $p.Value }; $o[$k] = $v; return [pscustomobject]$o }
Assert-T 'P06-env-ok' ((Get-SvaEnvironmentDecision $envOk) -ceq 'OK')
Assert-T 'P07-env-ps7' ((Get-SvaEnvironmentDecision (With-Env 'PsEdition' 'Core')) -ceq 'ENV_NOT_PS51_DESKTOP')
Assert-T 'P08-env-32bit' ((Get-SvaEnvironmentDecision (With-Env 'Is64BitProcess' $false)) -ceq 'ENV_NOT_64BIT')
Assert-T 'P09-env-clm' ((Get-SvaEnvironmentDecision (With-Env 'LanguageMode' 'ConstrainedLanguage')) -ceq 'ENV_LANGUAGE_MODE')
Assert-T 'P10-env-not-elevated' ((Get-SvaEnvironmentDecision (With-Env 'IsElevated' $false)) -ceq 'ENV_NOT_ELEVATED')
Assert-T 'P11-env-elevation-unknown' ((Get-SvaEnvironmentDecision (With-Env 'IsElevated' $null)) -ceq 'ENV_ELEVATION_UNKNOWN')
Assert-T 'P12-env-old-os' ((Get-SvaEnvironmentDecision (With-Env 'OsBuild' 9600)) -ceq 'ENV_OS_UNSUPPORTED')
$sp = Get-SvaSourcePlan 'C:\Windows\system32'
Assert-T 'P13-source-plan' ($sp.Ok -and ($sp.Value.Volume -ceq 'C:\') -and ($sp.Value.SrumRelative -ceq 'Windows\system32\sru'))
Assert-T 'P14-source-plan-refuses-odd' ((-not (Get-SvaSourcePlan '\\server\share\x').Ok) -and (-not (Get-SvaSourcePlan 'C:\Windows').Ok))
$sel = Select-SvaTargets @([pscustomobject]@{ Name = 'SRUDB.dat'; Kind = 'File' }, [pscustomobject]@{ Name = 'SRU.log'; Kind = 'File' }, [pscustomobject]@{ Name = 'evil.exe'; Kind = 'File' }, [pscustomobject]@{ Name = 'SRU001.log'; Kind = 'Directory' }, [pscustomobject]@{ Name = 'srudb.dat'; Kind = 'File' }, [pscustomobject]@{ Name = 'SRUx.jrs'; Kind = 'Other' })
Assert-T 'P15-select-targets' ((@($sel.Selected) -join ',') -ceq 'SRU.log,SRUDB.dat' -and $sel.HasSrudb -and (@($sel.Skipped) -join ',') -ceq 'SKIP_NAME,SKIP_NOT_FILE,SKIP_DUPLICATE,SKIP_NOT_FILE')
Assert-T 'P16-verdicts' (((Get-SvaFileVerdict ([pscustomobject]@{ Attempted = $true; SourceSha256 = ('a' * 64); DestSha256 = ('a' * 64); Error = $null })) -ceq 'verified') -and ((Get-SvaFileVerdict ([pscustomobject]@{ Attempted = $true; SourceSha256 = ('a' * 64); DestSha256 = ('b' * 64); Error = $null })) -ceq 'hash_mismatch') -and ((Get-SvaFileVerdict ([pscustomobject]@{ Attempted = $true; SourceSha256 = $null; DestSha256 = ('b' * 64); Error = $null })) -ceq 'hash_unknown') -and ((Get-SvaFileVerdict ([pscustomobject]@{ Attempted = $true; Error = 'COPY_ERROR' })) -ceq 'copy_failed') -and ((Get-SvaFileVerdict ([pscustomobject]@{ Attempted = $false })) -ceq 'not_attempted'))
$okc = { param($n) [pscustomobject]@{ Name = $n; Attempted = $true; SourceSha256 = ('c' * 64); DestSha256 = ('c' * 64); Error = $null } }
$mm = { param($n) [pscustomobject]@{ Name = $n; Attempted = $true; SourceSha256 = ('c' * 64); DestSha256 = ('d' * 64); Error = $null } }
$s1 = Get-SvaAcquisitionStatus ([pscustomobject]@{ Started = $true; SnapshotCreated = $true; Interrupted = $false; Targets = @('SRU.log', 'SRUDB.dat'); Copies = @((& $okc 'SRU.log'), (& $mm 'SRUDB.dat')); StopCode = $null })
Assert-T 'P17-status-hash-mismatch-not-complete' (($s1.Status -ceq 'PARTIAL') -and (@($s1.Reasons) -ccontains 'FILE_HASH_MISMATCH'))
$s2 = Get-SvaAcquisitionStatus ([pscustomobject]@{ Started = $true; SnapshotCreated = $true; Interrupted = $false; Targets = @('SRU.log', 'SRUDB.dat'); Copies = @((& $okc 'SRU.log'), (& $okc 'SRUDB.dat')); StopCode = $null })
Assert-T 'P18-status-complete' ($s2.Status -ceq 'COMPLETE')
$s3 = Get-SvaAcquisitionStatus ([pscustomobject]@{ Started = $true; SnapshotCreated = $true; Interrupted = $true; Targets = @('SRUDB.dat'); Copies = @((& $okc 'SRUDB.dat')); StopCode = $null })
Assert-T 'P19-status-interrupted-not-complete' ($s3.Status -ceq 'PARTIAL')
Assert-T 'P20-status-invalid-facts' ((Get-SvaAcquisitionStatus ([pscustomobject]@{ Started = 'yes' })).Status -ceq 'UNKNOWN')
$t0 = [DateTime]::UtcNow
$gid = '{11111111-2222-3333-4444-555555555555}'
$q = [pscustomobject]@{ Id = $gid; VolumeName = '\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\'; InstallDateUtc = $t0.AddSeconds(5); DeviceObject = '\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7' }
$cd = { param($o) Get-SvaCleanupDecision ([pscustomobject]$o) }
$base = @{ CreatedId = $gid; Requeried = $q; PreexistingIds = @('{99999999-2222-3333-4444-555555555555}'); ExpectedVolumeName = '\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\'; RunStartUtc = $t0; NowUtc = $t0.AddSeconds(30); CreateAttempted = $true }
function With-Base($k, $v) { $h = @{}; foreach ($x in $base.Keys) { $h[$x] = $base[$x] }; $h[$k] = $v; return $h }
Assert-T 'P21-cleanup-delete-own' ((& $cd $base).Decision -ceq 'DELETE_OWN')
$nc = With-Base 'CreatedId' $null; $nc['CreateAttempted'] = $false
Assert-T 'P22-cleanup-not-created-only-when-create-never-called' ((& $cd $nc).Decision -ceq 'NOT_CREATED')
Assert-T 'P22b-R08-create-called-no-id-unknown-creation' (((& $cd (With-Base 'CreatedId' $null)).Decision -ceq 'KEEP_UNKNOWN_CREATION') -and ((& $cd (With-Base 'CreatedId' $null)).Reason -ceq 'CREATE_RESULT_UNKNOWN'))
$nu = With-Base 'CreatedId' $null; $nu.Remove('CreateAttempted')
Assert-T 'P22c-R08-create-attempt-unknown-not-not_created' ((& $cd $nu).Decision -ceq 'KEEP_UNKNOWN_CREATION')
Assert-T 'P23-cleanup-preexisting-id-kept' ((& $cd (With-Base 'PreexistingIds' @($gid))).Reason -ceq 'ID_WAS_PREEXISTING')
Assert-T 'P24-cleanup-preexisting-unknown-kept' ((& $cd (With-Base 'PreexistingIds' $null)).Reason -ceq 'PREEXISTING_UNKNOWN')
Assert-T 'P25-cleanup-requery-null-kept' ((& $cd (With-Base 'Requeried' $null)).Reason -ceq 'REQUERY_FAILED')
Assert-T 'P26-cleanup-volume-mismatch-kept' ((& $cd (With-Base 'ExpectedVolumeName' '\\?\Volume{ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee}\')).Reason -ceq 'VOLUME_MISMATCH_OR_UNKNOWN')
$qOld = [pscustomobject]@{ Id = $gid; VolumeName = $q.VolumeName; InstallDateUtc = $t0.AddHours(-1); DeviceObject = $q.DeviceObject }
Assert-T 'P27-cleanup-old-install-kept' ((& $cd (With-Base 'Requeried' $qOld)).Reason -ceq 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN')
$qOther = [pscustomobject]@{ Id = '{22222222-2222-3333-4444-555555555555}'; VolumeName = $q.VolumeName; InstallDateUtc = $t0; DeviceObject = $q.DeviceObject }
Assert-T 'P28-cleanup-id-mismatch-kept' ((& $cd (With-Base 'Requeried' $qOther)).Reason -ceq 'REQUERY_ID_MISMATCH')
Assert-T 'P29-cleanup-bad-id-format-kept' ((& $cd (With-Base 'CreatedId' 'not-a-guid')).Reason -ceq 'ID_FORMAT')
Assert-T 'P30-cleanup-codes' (((Get-SvaShadowCleanupCode 'DELETE_OWN' $true $true $false) -ceq 'deleted') -and ((Get-SvaShadowCleanupCode 'DELETE_OWN' $true $true $true) -ceq 'failed') -and ((Get-SvaShadowCleanupCode 'DELETE_OWN' $true $false $null) -ceq 'failed') -and ((Get-SvaShadowCleanupCode 'KEEP_UNCERTAIN' $false $false $true) -ceq 'kept_uncertain') -and ((Get-SvaShadowCleanupCode 'NOT_CREATED' $false $false $null) -ceq 'not_created'))
Assert-T 'P31b-R01-R03-exit-codes' (((Get-SvaExitCode 'COMPLETE' 'deleted' 'hash_list_only' 'true') -eq 6) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'false') -eq 7) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'unknown') -eq 7) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true' 'NONE_OBSERVED') -eq 0) -and ((Get-SvaExitCode 'COMPLETE' 'kept_uncertain' 'complete' 'true' 'OWN_SHADOW_MAY_REMAIN') -eq 3))
Assert-T 'P31j-R11-side-effect-blocks-exit0' (((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true' 'UNIDENTIFIED_NEW_SHADOW_LISTED') -eq 7) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true' 'NEW_SHADOW_STATE_UNKNOWN') -eq 7) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true' 'CREATE_RESULT_UNKNOWN') -eq 7) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true' '') -eq 7) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true' 'none_observed') -eq 7) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true') -eq 7) -and ((Get-SvaExitCode 'COMPLETE' 'deleted') -eq 7) -and ((Get-SvaExitCode 'FAILED' 'deleted' 'complete' 'true' 'UNIDENTIFIED_NEW_SHADOW_LISTED') -eq 1) -and ((Get-SvaExitCode 'PARTIAL' 'deleted' 'complete' 'true' 'NONE_OBSERVED') -eq 4))
Assert-T 'P31c-record-status' (((Get-SvaRecordStatus $true $true) -ceq 'complete') -and ((Get-SvaRecordStatus $true $false) -ceq 'hash_list_only') -and ((Get-SvaRecordStatus $false $true) -ceq 'manifest_only') -and ((Get-SvaRecordStatus $false $false) -ceq 'none'))
Assert-T 'P31d-side-effect-codes' (((Get-SvaSideEffectCode 'deleted' 'false') -ceq 'PREEXISTING_SHADOW_VANISHED') -and ((Get-SvaSideEffectCode 'deleted' 'unknown') -ceq 'PREEXISTING_STATE_UNKNOWN') -and ((Get-SvaSideEffectCode 'failed' 'true') -ceq 'OWN_SHADOW_MAY_REMAIN') -and ((Get-SvaSideEffectCode 'deleted' 'true') -ceq 'NONE_OBSERVED'))
$idb = @{ CreatedId = $gid; Requeried = $q; PreexistingIds = @('{99999999-2222-3333-4444-555555555555}'); ExpectedVolumeName = '\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\'; RunStartUtc = $t0; NowUtc = $t0.AddSeconds(30) }
function With-Id($k, $v) { $h = @{}; foreach ($x in $idb.Keys) { $h[$x] = $idb[$x] }; $h[$k] = $v; return [pscustomobject]$h }
Assert-T 'P31e-R02-identity' (((Test-SvaShadowIdentity ([pscustomobject]$idb)) -ceq 'OK') -and ((Test-SvaShadowIdentity (With-Id 'ExpectedVolumeName' '')) -ceq 'VOLUME_MISMATCH_OR_UNKNOWN') -and ((Test-SvaShadowIdentity (With-Id 'PreexistingIds' @($gid))) -ceq 'ID_WAS_PREEXISTING') -and ((Test-SvaShadowIdentity (With-Id 'Requeried' ([pscustomobject]@{ Id = $gid; VolumeName = $null; DeviceObject = $q.DeviceObject }))) -ceq 'VOLUME_MISMATCH_OR_UNKNOWN') -and ((Test-SvaShadowIdentity (With-Id 'Requeried' ([pscustomobject]@{ Id = $gid; VolumeName = $q.VolumeName; DeviceObject = '\\?\GLOBALROOT\Device\HarddiskVolume3' }))) -ceq 'DEVICE_FORMAT'))
$qT = { param($t) [pscustomobject]@{ Id = $gid; VolumeName = $q.VolumeName; InstallDateUtc = $t; DeviceObject = $q.DeviceObject } }
Assert-T 'P31g-R07-identity-time-window' (((Test-SvaShadowIdentity (With-Id 'Requeried' (& $qT $null))) -ceq 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN') -and ((Test-SvaShadowIdentity (With-Id 'Requeried' (& $qT '2026-11-26T00:00:00Z'))) -ceq 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN') -and ((Test-SvaShadowIdentity (With-Id 'Requeried' (& $qT $t0.AddMinutes(-3)))) -ceq 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN') -and ((Test-SvaShadowIdentity (With-Id 'Requeried' (& $qT $t0.AddMinutes(10)))) -ceq 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN') -and ((Test-SvaShadowIdentity (With-Id 'Requeried' (& $qT $t0.AddMinutes(-1)))) -ceq 'OK') -and ((Test-SvaShadowIdentity (With-Id 'RunStartUtc' $null)) -ceq 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN') -and ((Test-SvaShadowIdentity (With-Id 'NowUtc' $null)) -ceq 'INSTALL_TIME_OUT_OF_RANGE_OR_UNKNOWN'))
Assert-T 'P31h-R08-cleanup-and-side-effect-codes' (((Get-SvaShadowCleanupCode 'KEEP_UNKNOWN_CREATION' $false $false $null) -ceq 'creation_unknown') -and ((Get-SvaSideEffectCode 'creation_unknown' 'true' 0) -ceq 'CREATE_RESULT_UNKNOWN') -and ((Get-SvaSideEffectCode 'creation_unknown' 'true' 1) -ceq 'UNIDENTIFIED_NEW_SHADOW_LISTED') -and ((Get-SvaSideEffectCode 'creation_unknown' 'unknown' $null) -ceq 'PREEXISTING_STATE_UNKNOWN') -and ((Get-SvaSideEffectCode 'deleted' 'true' $null) -ceq 'NEW_SHADOW_STATE_UNKNOWN') -and ((Get-SvaSideEffectCode 'deleted' 'true' 0) -ceq 'NONE_OBSERVED'))
Assert-T 'P31i-R08-unidentified-count' (((Get-SvaUnidentifiedNewCount @('{a}') @('{a}', '{b}') $null) -eq 1) -and ((Get-SvaUnidentifiedNewCount @('{a}') @('{a}', '{b}') '{b}') -eq 0) -and ($null -eq (Get-SvaUnidentifiedNewCount @('{a}') $null $null)) -and ((Get-SvaUnidentifiedNewCount @() @() $null) -eq 0))
Assert-T 'P31f-R05-acl-writable' (((Test-SvaAclWritableByNonAdmin @([pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Rights = 2032127 }, [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1001'; Allow = $true; Rights = 1179817 })) -eq $false) -and ((Test-SvaAclWritableByNonAdmin @([pscustomobject]@{ Sid = 'S-1-5-11'; Allow = $true; Rights = 1245631 })) -eq $true) -and ((Test-SvaAclWritableByNonAdmin @([pscustomobject]@{ Sid = 'S-1-5-32-545'; Allow = $true; Rights = 4 })) -eq $true) -and ((Test-SvaAclWritableByNonAdmin @([pscustomobject]@{ Sid = 'S-1-1-0'; Allow = $false; Rights = 2032127 })) -eq $false) -and ($null -eq (Test-SvaAclWritableByNonAdmin @([pscustomobject]@{ Sid = 5; Allow = $true; Rights = 1 }))))
Assert-T 'P31-exit-codes' (((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true' 'NONE_OBSERVED') -eq 0) -and ((Get-SvaExitCode 'COMPLETE' 'kept_uncertain') -eq 3) -and ((Get-SvaExitCode 'PARTIAL' 'deleted') -eq 4) -and ((Get-SvaExitCode 'FAILED' 'not_created') -eq 1) -and ((Get-SvaExitCode 'NOT_RUN' 'not_created') -eq 2) -and ((Get-SvaExitCode 'UNKNOWN' 'x') -eq 1))
Assert-T 'P32-preexisting-check' (((Get-SvaPreexistingCheck @('{a}') @('{a}', '{b}') '{b}') -ceq 'true') -and ((Get-SvaPreexistingCheck @('{a}') @('{b}') '{b}') -ceq 'false') -and ((Get-SvaPreexistingCheck $null @() '') -ceq 'unknown'))
$dOk = [pscustomobject]@{ Root = 'C:\acq'; RootExists = $true; RootIsPlainChain = $true; RootDriveType = 'Fixed'; RootFileSystem = 'NTFS'; RootLooksCloudSynced = $false; RootOwnerSid = 'S-1-5-32-544'; RootWritableByNonAdmin = $false; RootParentChainSafe = $true; AcqFolderExists = $false }   # r6: RootParentChainSafe added (C1-05)
function With-D($k, $v) { $o = [ordered]@{}; foreach ($p in $dOk.PSObject.Properties) { $o[$p.Name] = $p.Value }; $o[$k] = $v; return [pscustomobject]$o }
Assert-T 'P33-dest-ok' ((Test-SvaDestinationFacts $dOk) -ceq 'OK')
Assert-T 'P34-dest-refusals' (((Test-SvaDestinationFacts (With-D 'Root' '\\srv\x')) -ceq 'DEST_PATH_INVALID') -and ((Test-SvaDestinationFacts (With-D 'RootDriveType' 'Removable')) -ceq 'DEST_NOT_FIXED') -and ((Test-SvaDestinationFacts (With-D 'RootFileSystem' 'FAT32')) -ceq 'DEST_NOT_NTFS') -and ((Test-SvaDestinationFacts (With-D 'RootLooksCloudSynced' $null)) -ceq 'DEST_CLOUD_OR_UNKNOWN') -and ((Test-SvaDestinationFacts (With-D 'AcqFolderExists' $true)) -ceq 'DEST_EXISTS') -and ((Test-SvaDestinationFacts (With-D 'RootIsPlainChain' $false)) -ceq 'DEST_NOT_PLAIN'))
Assert-T 'P34b-R05-dest-owner-and-acl' (((Test-SvaDestinationFacts (With-D 'RootOwnerSid' 'S-1-5-21-1-2-3-1001')) -ceq 'DEST_ROOT_OWNER_NOT_ADMIN') -and ((Test-SvaDestinationFacts (With-D 'RootOwnerSid' $null)) -ceq 'DEST_ROOT_OWNER_NOT_ADMIN') -and ((Test-SvaDestinationFacts (With-D 'RootWritableByNonAdmin' $true)) -ceq 'DEST_ROOT_USER_WRITABLE_OR_UNKNOWN') -and ((Test-SvaDestinationFacts (With-D 'RootWritableByNonAdmin' $null)) -ceq 'DEST_ROOT_USER_WRITABLE_OR_UNKNOWN') -and ((Test-SvaDestinationFacts (With-D 'RootOwnerSid' 'S-1-5-18')) -ceq 'OK'))
Assert-T 'P35-cloud-names' ((Test-SvaCloudLikePath 'C:\Users\u\OneDrive\acq') -and (Test-SvaCloudLikePath 'C:\Users\u\OneDrive - Contoso\x') -and (Test-SvaCloudLikePath 'D:\Dropbox') -and -not (Test-SvaCloudLikePath 'D:\NIKKE_ACQ'))
$hl = @((('1' * 64) + '  srum_files/SRUDB.dat'), (('2' * 64) + '  srum_files/SRU.log'))   # parentheses: ',' binds tighter than '+'
$hf = { param($o) Test-SvaHandoffFacts ([pscustomobject]$o) }
$hb = @{ IsElevated = $false; ManifestStatus = 'COMPLETE'; HashListLines = $hl; FolderFiles = @('SRUDB.dat', 'SRU.log'); Rehashed = @{ 'SRUDB.dat' = ('1' * 64); 'SRU.log' = ('2' * 64) }; UnexpectedEntries = 0; ReparseFound = $false; ManifestHashListWritten = $true; ManifestHashListSha256 = ('e' * 64); ActualHashListSha256 = ('e' * 64); ManifestSchema = 'nikke_srum_vss_acquisition_v1'; OfflineFound = $false
    # r7 (B-R19 / B-R20): manifest files[] and side-effect facts are required; they agree with $hl here
    ManifestFiles = @([pscustomobject]@{ Name = 'SRUDB.dat'; Verdict = 'verified'; Sha256 = ('1' * 64) }, [pscustomobject]@{ Name = 'SRU.log'; Verdict = 'verified'; Sha256 = ('2' * 64) })
    ManifestCleanup = 'deleted'; ManifestPreexisting = 'true'; ManifestSideEffect = 'NONE_OBSERVED'; ManifestUnidentifiedNew = 0 }
function With-H($k, $v) { $h = @{}; foreach ($x in $hb.Keys) { $h[$x] = $hb[$x] }; $h[$k] = $v; return $h }
Assert-T 'P36-handoff-ok' ((& $hf $hb) -ceq 'OK')
Assert-T 'P37-handoff-elevated-refused' ((& $hf (With-H 'IsElevated' $true)) -ceq 'HANDOFF_ELEVATED_REFUSED')
Assert-T 'P38-handoff-hash-mismatch' ((& $hf (With-H 'Rehashed' @{ 'SRUDB.dat' = ('9' * 64); 'SRU.log' = ('2' * 64) })) -ceq 'HANDOFF_HASH_MISMATCH')
Assert-T 'P39-handoff-extra-file' ((& $hf (With-H 'FolderFiles' @('SRUDB.dat', 'SRU.log', 'SRU2.log'))) -ceq 'HANDOFF_FILE_SET_MISMATCH')
$hbP = With-H 'ManifestStatus' 'PARTIAL'; $hbP['ManifestFiles'] = @($hb.ManifestFiles) + [pscustomobject]@{ Name = 'SRU.chk'; Verdict = 'copy_failed'; Sha256 = $null }   # r7: PARTIAL needs a non-verified entry
Assert-T 'P40-handoff-partial' ((& $hf $hbP) -ceq 'OK_PARTIAL')
Assert-T 'P41-handoff-failed-status' ((& $hf (With-H 'ManifestStatus' 'FAILED')) -ceq 'HANDOFF_STATUS_NOT_USABLE')
Assert-T 'P42-handoff-no-srudb' ((& $hf @{ IsElevated = $false; ManifestStatus = 'PARTIAL'; HashListLines = @(('2' * 64) + '  srum_files/SRU.log'); FolderFiles = @('SRU.log'); Rehashed = @{ 'SRU.log' = ('2' * 64) }; UnexpectedEntries = 0; ReparseFound = $false; ManifestHashListWritten = $true; ManifestHashListSha256 = ('e' * 64); ActualHashListSha256 = ('e' * 64); ManifestSchema = 'nikke_srum_vss_acquisition_v1'; OfflineFound = $false }) -ceq 'HANDOFF_NO_SRUDB')
Assert-T 'P44-R01-handoff-record-incomplete' (((& $hf (With-H 'ManifestHashListWritten' $false)) -ceq 'HANDOFF_RECORD_INCOMPLETE') -and ((& $hf (With-H 'ActualHashListSha256' ('f' * 64))) -ceq 'HANDOFF_RECORD_INCOMPLETE') -and ((& $hf (With-H 'ManifestHashListSha256' $null)) -ceq 'HANDOFF_RECORD_INCOMPLETE'))
Assert-T 'P43-handoff-unexpected-entry' ((& $hf (With-H 'UnexpectedEntries' 1)) -ceq 'HANDOFF_UNEXPECTED_ENTRY')

# ---------------- I: orchestration with a FAKE provider ----------------
$area = [IO.Path]::Combine($PSScriptRoot, 'area', (Get-Date).ToString('yyyyMMdd_HHmmss_fff'))
[void][IO.Directory]::CreateDirectory($area)
$src = [IO.Path]::Combine($area, 'fake_shadow_sru'); [void][IO.Directory]::CreateDirectory($src)
[IO.File]::WriteAllBytes([IO.Path]::Combine($src, 'SRUDB.dat'), (New-Hdr 2))
foreach ($n in 'SRU.chk', 'SRU.log', 'SRU0001A.log', 'SRUtmp.log', 'SRUres00001.jrs', 'SRUDB.jfm', 'notes.txt') { [IO.File]::WriteAllText([IO.Path]::Combine($src, $n), ('synthetic ' + $n)) }
$volName = '\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\'
$preId = '{99999999-2222-3333-4444-555555555555}'
$script:caseNo = 0
function New-FakeProvider($Cfg) {
    $st = [pscustomobject]@{ Shadows = (New-Object System.Collections.Generic.List[string]); Removed = (New-Object System.Collections.Generic.List[string]); NewId = ('{' + [Guid]::NewGuid().ToString() + '}'); Cfg = $Cfg }
    foreach ($p in @($Cfg.Pre)) { $st.Shadows.Add($p) }
    $script:caseNo++
    $root = [IO.Path]::Combine($area, ('out' + $script:caseNo)); if (-not $Cfg.ContainsKey('NoRoot')) { [void][IO.Directory]::CreateDirectory($root) }
    $p = [ordered]@{ State = $st; Root = $root }
    $p.GetEnvironmentFacts = { $e = [ordered]@{ PsMajor = 5; PsMinor = 1; PsEdition = 'Desktop'; Is64BitProcess = $true; Is64BitOs = $true; OsBuild = 19045; LanguageMode = 'FullLanguage'; IsElevated = (-not $st.Cfg.ContainsKey('NotElevated')); SystemDirectory = 'C:\Windows\system32'; EnvNames = $(if ($st.Cfg.ContainsKey('ClrVar')) { @('PATH', $st.Cfg.ClrVar) } else { @('PATH') }) }; [pscustomobject]$e }.GetNewClosure()
    $p.GetDestinationFacts = { param($r, $n) $own = 'S-1-5-32-544'; if ($st.Cfg.ContainsKey('OwnerUser')) { $own = 'S-1-5-21-1111111111-2222222222-3333333333-1001' }; [pscustomobject]@{ Root = $r; RootExists = [IO.Directory]::Exists($r); RootIsPlainChain = $true; RootDriveType = 'Fixed'; RootFileSystem = 'NTFS'; RootLooksCloudSynced = $st.Cfg.ContainsKey('Cloud'); RootOwnerSid = $own; RootWritableByNonAdmin = $st.Cfg.ContainsKey('UserWritable'); RootParentChainSafe = $(if ($st.Cfg.ContainsKey('ParentUnsafe')) { $st.Cfg.ParentUnsafe } else { $true }); AcqFolderExists = $st.Cfg.ContainsKey('AcqExists') } }.GetNewClosure()
    $p.GetVolumeName = { param($v) $volName }.GetNewClosure()
    $p.ListShadowIds = { if ($st.Cfg.ContainsKey('ListThrows')) { throw 'access denied' }; if ($st.Cfg.ContainsKey('PostListThrows') -and $st.Cfg.ContainsKey('Created')) { throw 'access denied after' }; if ($st.Cfg.ContainsKey('VanishPreAfterCreate') -and $st.Cfg.ContainsKey('Created')) { [void]$st.Shadows.Remove($st.Cfg.Pre[0]) }; @($st.Shadows.ToArray()) }.GetNewClosure()
    $p.CreateShadow = { param($v) $st.Cfg['Created'] = 1; if ($st.Cfg.ContainsKey('CreateThrows')) { throw 'create error' }; if ($st.Cfg.ContainsKey('CreateNonZero')) { if ($st.Cfg.ContainsKey('LeakShadow')) { $st.Shadows.Add($st.NewId) }; return [pscustomobject]@{ ReturnValue = 5; ShadowId = $null } }; if ($st.Cfg.ContainsKey('BadId')) { $st.Shadows.Add($st.NewId); return [pscustomobject]@{ ReturnValue = 0; ShadowId = 'not-a-guid' } }; if ($st.Cfg.ContainsKey('ForeignNewShadow')) { $st.Cfg['ForeignId'] = ('{' + [Guid]::NewGuid().ToString() + '}'); $st.Shadows.Add($st.Cfg.ForeignId) }; $id = $st.NewId; if ($st.Cfg.ContainsKey('CreateReturnsPre')) { $id = $st.Cfg.Pre[0] } else { $st.Shadows.Add($id) }; [pscustomobject]@{ ReturnValue = 0; ShadowId = $id } }.GetNewClosure()
    $p.GetShadow = { param($id) if ($st.Cfg.ContainsKey('GetShadowNull')) { return $null }; $vn = $volName; if ($st.Cfg.ContainsKey('WrongVolume')) { $vn = '\\?\Volume{ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee}\' }; if ($st.Cfg.ContainsKey('NoVolumeName')) { $vn = $null }; $t = [DateTime]::UtcNow; if ($st.Cfg.ContainsKey('OldInstall')) { $t = $t.AddDays(-3) }; if ($st.Cfg.ContainsKey('NoInstall')) { $t = $null }; if ($st.Cfg.ContainsKey('InstallText')) { $t = '20261126000000.000000+540' }; if ($st.Cfg.ContainsKey('FutureInstall')) { $t = $t.AddHours(2) }; [pscustomobject]@{ Id = $id; VolumeName = $vn; InstallDateUtc = $t; DeviceObject = '\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy42' } }.GetNewClosure()
    $p.ListSnapshotEntries = { param($d, $rel) if ($st.Cfg.ContainsKey('EnumThrows')) { throw 'enumeration incomplete 21' }; @(Get-ChildItem -LiteralPath $src | Where-Object { -not ($st.Cfg.ContainsKey('NoSrudb') -and $_.Name -eq 'SRUDB.dat') } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Kind = 'File'; LastWriteUtc = $_.LastWriteTimeUtc; Size = $_.Length } }) }.GetNewClosure()
    $p.OpenSnapshotRead = { param($d, $rel, $n) if ($st.Cfg.ContainsKey('OpenFails') -and ($st.Cfg.OpenFails -contains $n)) { throw 'read error' }
        $fs = [IO.File]::Open([IO.Path]::Combine($src, $n), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        # r7.1 (B-R23): ReadFailsMid = first read returns 4 bytes, the second throws (a part-written file stays in srum_files);
        # TamperAfterCopy = after the copy, one byte is appended to the destination before it is re-hashed (hash_mismatch).
        if ($st.Cfg.ContainsKey('ReadFailsMid') -and ($st.Cfg.ReadFailsMid -contains $n)) {
            $o = [pscustomobject]@{ Inner = $fs; N = 0 }
            $o | Add-Member -MemberType ScriptMethod -Name Read -Value { param($b, $off, $cnt) $this.N++; if ($this.N -gt 1) { throw 'mid read error' }; return $this.Inner.Read($b, $off, [Math]::Min($cnt, 4)) }
            $o | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.Inner.Dispose() }
            return $o
        }
        if ($st.Cfg.ContainsKey('TamperAfterCopy') -and ($st.Cfg.TamperAfterCopy -contains $n)) {
            $o = [pscustomobject]@{ Inner = $fs; Dest = [IO.Path]::Combine($st.Cfg.Acq, 'srum_files', $n) }
            $o | Add-Member -MemberType ScriptMethod -Name Read -Value { param($b, $off, $cnt) return $this.Inner.Read($b, $off, $cnt) }
            $o | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.Inner.Dispose(); $x = [IO.File]::Open($this.Dest, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::None); try { $x.WriteByte(0x58) } finally { $x.Dispose() } }
            return $o
        }
        $fs }.GetNewClosure()
    $p.NewAcquisitionFolder = { param($r, $n, $sid)
        # J-003: the compile folder (NIKKE_SRUM_TMP_*) uses the same provider call; its own switches (TmpFolderThrows / TmpFacts)
        if ($n -like 'NIKKE_SRUM_TMP_*') { if ($st.Cfg.ContainsKey('TmpFolderThrows')) { throw 'acl error' }; $x = [IO.Path]::Combine($r, $n); if ([IO.Directory]::Exists($x)) { throw 'exists' }; [void][IO.Directory]::CreateDirectory($x); $st.Cfg['Tmp'] = $x; return $x }
        if ($st.Cfg.ContainsKey('AcqFolderThrows')) { throw 'acl error' }; $x = [IO.Path]::Combine($r, $n); if ([IO.Directory]::Exists($x)) { throw 'exists' }; [void][IO.Directory]::CreateDirectory($x); $st.Cfg['Acq'] = $x; if ($st.Cfg.ContainsKey('BlockRecord')) { [IO.File]::WriteAllText([IO.Path]::Combine($x, $st.Cfg.BlockRecord), 'BLOCKER') }; $x }.GetNewClosure()
    # r6 (C1-06): facts as the real provider reads them right after creation. BlockRecord models a LATER write failure, so the
    # facts describe the folder at check time (empty); AcqFacts overrides single facts to model an unsafe folder.
    $p.GetAcqFolderFacts = { param($x, $hsid) $o = [ordered]@{ Exists = [IO.Directory]::Exists($x); Attributes = 0x10; OwnerSid = 'S-1-5-32-544'; DaclProtected = $true
            Rules = @([pscustomobject]@{ Sid = 'S-1-5-18'; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = $hsid; Allow = $true; Rights = 1179817; Inherited = $false })
            EntryCount = 0; HandoffSid = $hsid }
        $fk = $(if ([IO.Path]::GetFileName($x) -like 'NIKKE_SRUM_TMP_*') { 'TmpFacts' } else { 'AcqFacts' })
        if (($fk -ceq 'TmpFacts') -and $st.Cfg.ContainsKey('TmpFactsThrows')) { throw 'acl read error' }
        if ($st.Cfg.ContainsKey($fk)) { foreach ($k in $st.Cfg[$fk].Keys) { $o[$k] = $st.Cfg[$fk][$k] } }
        [pscustomobject]$o }.GetNewClosure()
    $p.RemoveShadow = { param($id) $st.Removed.Add($id); if ($st.Cfg.ContainsKey('RemoveThrows')) { throw 'remove error' }; if (-not $st.Cfg.ContainsKey('RemoveNoEffect')) { [void]$st.Shadows.Remove($id) }; $true }.GetNewClosure()
    # J-003: another administrator by default (AccountFacts overrides, e.g. ElevatedSid = the hand-off SID for a same-account
    # elevation); AccountThrows models a token read error.
    $p.GetAccountFacts = { param($hsid) if ($st.Cfg.ContainsKey('AccountThrows')) { throw 'token error' }
        $o = [ordered]@{ ElevatedSid = 'S-1-5-21-1111111111-2222222222-3333333333-1002'; HandoffSid = $hsid; TokenOwnerSid = 'S-1-5-32-544' }
        if ($st.Cfg.ContainsKey('AccountFacts')) { foreach ($k in $st.Cfg.AccountFacts.Keys) { $o[$k] = $st.Cfg.AccountFacts[$k] } }
        [pscustomobject]$o }.GetNewClosure()
    # J-003: PrepareNative(compileFolder) records the folder and returns NativeCode (default 'OK'); NativeThrows models a compile exception.
    $p.PrepareNative = { param($folder) $st.Cfg['NativeFolder'] = $folder; if ($st.Cfg.ContainsKey('NativeThrows')) { throw 'csc error' }; if ($st.Cfg.ContainsKey('NativeCode')) { return $st.Cfg.NativeCode }; 'OK' }.GetNewClosure()
    return [pscustomobject]$p
}
$sid ='S-1-5-21-1111111111-2222222222-3333333333-1001'
function Invoke-Case($Cfg, [bool]$Approved = $true) {
    if (-not $Cfg.ContainsKey('Pre')) { $Cfg.Pre = @($preId) }
    $fp = New-FakeProvider $Cfg
    $r = Invoke-SvaAcquisition ([pscustomobject]@{ OutputRoot = $fp.Root; HandoffUserSid = $sid; Approved = $Approved }) $fp
    return [pscustomobject]@{ R = $r; P = $fp }
}
function Test-NoForeignRemove($c) { return (@($c.P.State.Removed | Where-Object { $_ -ne $c.P.State.NewId }).Count -eq 0) }

$c = Invoke-Case @{}
$r = $c.R
Assert-T 'I01-happy-complete-exit0' (($r.Status -ceq 'COMPLETE') -and ($r.ExitCode -eq 0) -and ($r.Cleanup -ceq 'deleted') -and $r.RecordWritten -and ($r.RecordStatus -ceq 'complete') -and ($r.SideEffect -ceq 'NONE_OBSERVED'))
Assert-T 'I01-manifest-records-hash-list' (($r.Manifest.hash_list_written -eq $true) -and ($r.Manifest.hash_list_sha256 -ceq (Get-SvaSha256OfFile ([IO.Path]::Combine($r.AcqFolder, 'acquisition_sha256.txt')))) -and ($r.Manifest.os_side_effect -ceq 'NONE_OBSERVED'))
Assert-T 'I01-only-own-shadow-removed-once' (($c.P.State.Removed.Count -eq 1) -and ($c.P.State.Removed[0] -ceq $c.P.State.NewId) -and $c.P.State.Shadows.Contains($preId))
Assert-T 'I01-seven-allowlisted-files-verified' ((@($r.Manifest.files | Where-Object { $_.verdict -ceq 'verified' }).Count -eq 7) -and (@($r.Manifest.skipped_codes) -ccontains 'SKIP_NAME'))
Assert-T 'I01-ese-dirty-reported' (($r.Manifest.ese_state -ceq 'dirty') -and ($r.Manifest.ese_db_state_value -eq 2))
Assert-T 'I01-preexisting-unchanged' ($r.Manifest.preexisting_shadows_unchanged -ceq 'true')
$hlText = [IO.File]::ReadAllText([IO.Path]::Combine($r.AcqFolder, 'acquisition_sha256.txt'))
$srcSha = (Get-SvaSha256OfFile ([IO.Path]::Combine($src, 'SRUDB.dat')))
Assert-T 'I01-hash-list-matches-source' ($hlText.Contains($srcSha + '  srum_files/SRUDB.dat') -and (@($hlText.Split("`n") | Where-Object { $_ }).Count -eq 7))
$mj = [IO.File]::ReadAllText([IO.Path]::Combine($r.AcqFolder, 'acquisition_manifest.json'))
Assert-T 'I01-manifest-no-local-path-or-user' (($mj -cnotmatch [regex]::Escape($area)) -and ($mj -cnotmatch [regex]::Escape([Environment]::UserName)) -and ($mj -cnotmatch 'S-1-5-21'))
Assert-T 'I01-call-order' ((($r.Calls -join '>') -cmatch '^GetEnvironmentFacts>GetAccountFacts>GetDestinationFacts>GetVolumeName>ListShadowIds>NewCompileFolder>GetCompileFolderFacts>PrepareNative>CreateShadow>GetShadow>ListSnapshotEntries>NewAcquisitionFolder>GetAcqFolderFacts>(OpenSnapshotRead:[^>]+>){7}RemoveShadow:\{[^}]+\}>ListShadowIds$'))
Assert-T 'I01-handoff-verifier-ok' ((Test-SvaHandoffFolder $r.AcqFolder) -ceq 'OK')
[IO.File]::AppendAllText([IO.Path]::Combine($r.AcqFolder, 'srum_files\SRU.log'), 'x')
Assert-T 'I01-handoff-detects-tamper' ((Test-SvaHandoffFolder $r.AcqFolder) -ceq 'HANDOFF_HASH_MISMATCH')

$c = Invoke-Case @{} $false
Assert-T 'I02-not-approved-no-provider-call' (($c.R.Status -ceq 'NOT_RUN') -and ($c.R.ExitCode -eq 2) -and (@($c.R.Calls).Count -eq 0))
$c = Invoke-Case @{ NotElevated = 1 }
Assert-T 'I03-not-elevated-refused-before-vss' (($c.R.StopCode -ceq 'ENV_NOT_ELEVATED') -and (@($c.R.Calls | Where-Object { $_ -match 'Shadow' }).Count -eq 0) -and ($c.R.ExitCode -eq 2))
$c = Invoke-Case @{ ListThrows = 1 }
Assert-T 'I04-preexisting-unknown-no-create' (($c.R.StopCode -ceq 'PREEXISTING_UNKNOWN') -and (@($c.R.Calls) -cnotcontains 'CreateShadow') -and ($c.R.ExitCode -eq 2))
$c = Invoke-Case @{ CreateNonZero = 1 }
Assert-T 'I05-create-failed-stops-no-copy-no-fallback' (($c.R.Status -ceq 'FAILED') -and ($c.R.ExitCode -eq 1) -and (@($c.R.Calls | Where-Object { $_ -match 'OpenSnapshotRead|NewAcquisitionFolder|RemoveShadow' }).Count -eq 0) -and ($c.R.Cleanup -ceq 'creation_unknown') -and ($c.R.StopCode -ceq 'SNAPSHOT_CREATE_FAILED') -and ($c.R.SideEffect -ceq 'CREATE_RESULT_UNKNOWN') -and ($c.R.Manifest.unidentified_new_shadow_count -eq 0))
$c = Invoke-Case @{ CreateThrows = 1 }
Assert-T 'I06-R08-create-error-unknown-not-not_created' (($c.R.Status -ceq 'FAILED') -and ($c.R.StopCode -ceq 'SNAPSHOT_CREATE_ERROR') -and ($c.P.State.Removed.Count -eq 0) -and ($c.R.Cleanup -ceq 'creation_unknown') -and ($c.R.SideEffect -ceq 'CREATE_RESULT_UNKNOWN') -and (@($c.R.Calls | Where-Object { $_ -ceq 'CreateShadow' }).Count -eq 1))
$c = Invoke-Case @{ CreateNonZero = 1; LeakShadow = 1 }
Assert-T 'I06b-R08-nonzero-but-new-shadow-listed-reported-never-removed' (($c.R.Status -ceq 'FAILED') -and ($c.R.Cleanup -ceq 'creation_unknown') -and ($c.R.SideEffect -ceq 'UNIDENTIFIED_NEW_SHADOW_LISTED') -and ($c.R.Manifest.unidentified_new_shadow_count -eq 1) -and ($c.P.State.Removed.Count -eq 0) -and $c.P.State.Shadows.Contains($c.P.State.NewId) -and (@($c.R.Calls | Where-Object { $_ -ceq 'CreateShadow' }).Count -eq 1))
$c = Invoke-Case @{ BadId = 1 }
Assert-T 'I06c-R08-bad-id-unknown-never-removed' (($c.R.Status -ceq 'FAILED') -and ($c.R.Cleanup -ceq 'creation_unknown') -and ($c.R.SideEffect -ceq 'UNIDENTIFIED_NEW_SHADOW_LISTED') -and ($c.P.State.Removed.Count -eq 0) -and (@($c.R.Calls | Where-Object { $_ -match 'GetShadow|OpenSnapshotRead|NewAcquisitionFolder' }).Count -eq 0))
$c = Invoke-Case @{ GetShadowNull = 1 }
Assert-T 'I07-not-identified-kept-no-remove' (($c.R.Status -ceq 'FAILED') -and ($c.R.Cleanup -ceq 'kept_uncertain') -and ($c.P.State.Removed.Count -eq 0) -and ($c.R.StopCode -ceq 'SNAPSHOT_NOT_IDENTIFIED'))
$c = Invoke-Case @{ WrongVolume = 1 }
Assert-T 'I08-R02-volume-mismatch-no-copy-kept' (($c.R.Status -ceq 'FAILED') -and ($c.R.StopCode -ceq 'SNAPSHOT_VOLUME_MISMATCH') -and (@($c.R.Calls | Where-Object { $_ -match 'ListSnapshotEntries|OpenSnapshotRead|NewAcquisitionFolder' }).Count -eq 0) -and ($c.R.Cleanup -ceq 'kept_uncertain') -and ($c.R.ExitCode -eq 1) -and ($c.P.State.Removed.Count -eq 0))
$c = Invoke-Case @{ NoVolumeName = 1 }
Assert-T 'I08b-R02-volume-unknown-no-copy' (($c.R.StopCode -ceq 'SNAPSHOT_VOLUME_MISMATCH') -and (@($c.R.Calls | Where-Object { $_ -match 'OpenSnapshotRead' }).Count -eq 0) -and ($c.P.State.Removed.Count -eq 0))
$c = Invoke-Case @{ CreateReturnsPre = 1 }
Assert-T 'I09-R02-returned-id-preexisting-no-copy-never-removed' (($c.R.StopCode -ceq 'SNAPSHOT_ID_PREEXISTING') -and (@($c.R.Calls | Where-Object { $_ -match 'OpenSnapshotRead' }).Count -eq 0) -and ($c.R.Cleanup -ceq 'kept_uncertain') -and ($c.P.State.Removed.Count -eq 0) -and $c.P.State.Shadows.Contains($preId))
foreach ($k in 'OldInstall', 'NoInstall', 'InstallText', 'FutureInstall') {
    $c = Invoke-Case @{ $k = 1 }
    Assert-T ('I10-R07-' + $k + '-no-copy-no-folder-kept') (($c.R.Status -ceq 'FAILED') -and ($c.R.StopCode -ceq 'SNAPSHOT_TIME_UNVERIFIED') -and (@($c.R.Calls | Where-Object { $_ -match 'ListSnapshotEntries|OpenSnapshotRead|NewAcquisitionFolder' }).Count -eq 0) -and ($c.R.Cleanup -ceq 'kept_uncertain') -and ($c.P.State.Removed.Count -eq 0) -and ($null -eq $c.R.AcqFolder))
}
$c = Invoke-Case @{ OpenFails = @('SRU.log') }
Assert-T 'I11-one-log-fails-partial-exit4' (($c.R.Status -ceq 'PARTIAL') -and ($c.R.ExitCode -eq 4) -and ($c.R.Cleanup -ceq 'deleted') -and (@($c.R.Manifest.files | Where-Object { $_.verdict -ceq 'copy_failed' }).Count -eq 1))
Assert-T 'I11-hash-list-verified-only' ((@(([IO.File]::ReadAllText([IO.Path]::Combine($c.R.AcqFolder, 'acquisition_sha256.txt'))).Split("`n") | Where-Object { $_ }).Count -eq 6))
Assert-T 'I11-handoff-ok-partial' ((Test-SvaHandoffFolder $c.R.AcqFolder) -ceq 'OK_PARTIAL')
$c = Invoke-Case @{ OpenFails = @('SRUDB.dat') }
Assert-T 'I12-srudb-fails-not-complete-handoff-refused' (($c.R.Status -ne 'COMPLETE') -and ($c.R.ExitCode -ne 0) -and ((Test-SvaHandoffFolder $c.R.AcqFolder) -cmatch '^HANDOFF_'))
$c = Invoke-Case @{ NoSrudb = 1 }
Assert-T 'I13-no-srudb-in-snapshot-not-complete' (($c.R.Status -ne 'COMPLETE') -and (@($c.R.Manifest.status_reasons) -ccontains 'SRUDB_NOT_SELECTED'))
$c = Invoke-Case @{ RemoveThrows = 1 }
Assert-T 'I14-remove-error-cleanup-failed-exit3' (($c.R.Status -ceq 'COMPLETE') -and ($c.R.Cleanup -ceq 'failed') -and ($c.R.ExitCode -eq 3) -and ($c.R.Manifest.cleanup_reason -ceq 'REMOVE_ERROR'))
$c = Invoke-Case @{ RemoveNoEffect = 1 }
Assert-T 'I15-remove-not-confirmed-exit3' (($c.R.Cleanup -ceq 'failed') -and ($c.R.ExitCode -eq 3) -and ($c.R.Manifest.cleanup_reason -ceq 'REMOVE_NOT_CONFIRMED'))
$c = Invoke-Case @{ VanishPreAfterCreate = 1 }
Assert-T 'I16-R03-preexisting-vanished-exit7-not-0' (($c.R.Status -ceq 'COMPLETE') -and ($c.R.RecordStatus -ceq 'complete') -and ($c.R.ExitCode -eq 7) -and ($c.R.SideEffect -ceq 'PREEXISTING_SHADOW_VANISHED') -and ($c.R.Manifest.preexisting_shadows_unchanged -ceq 'false') -and ($c.R.Manifest.os_side_effect -ceq 'PREEXISTING_SHADOW_VANISHED') -and (Test-NoForeignRemove $c) -and (@($c.R.Calls | Where-Object { $_ -ceq 'CreateShadow' }).Count -eq 1))
$c = Invoke-Case @{ ForeignNewShadow = 1 }
Assert-T 'I16c-R11-unidentified-new-shadow-blocks-exit0-never-removed' (($c.R.Status -ceq 'COMPLETE') -and ($c.R.RecordStatus -ceq 'complete') -and ($c.R.Cleanup -ceq 'deleted') -and ($c.R.PreexistingUnchanged -ceq 'true') -and ($c.R.SideEffect -ceq 'UNIDENTIFIED_NEW_SHADOW_LISTED') -and ($c.R.ExitCode -eq 7) -and ($c.R.Manifest.unidentified_new_shadow_count -eq 1) -and ($c.P.State.Removed.Count -eq 1) -and ($c.P.State.Removed[0] -ceq $c.P.State.NewId) -and $c.P.State.Shadows.Contains($c.P.State.Cfg.ForeignId) -and (@($c.R.Calls | Where-Object { $_ -ceq 'CreateShadow' }).Count -eq 1))
$c = Invoke-Case @{ PostListThrows = 1 }
Assert-T 'I16b-R03-post-list-unreadable-exit7' (($c.R.ExitCode -eq 7) -and ($c.R.SideEffect -ceq 'PREEXISTING_STATE_UNKNOWN') -and ($c.R.Cleanup -ceq 'failed'))
$c = Invoke-Case @{ EnumThrows = 1 }
Assert-T 'I22-R04-enumeration-error-no-copy-not-complete' (($c.R.Status -ceq 'FAILED') -and ($c.R.StopCode -ceq 'ENUMERATION_INCOMPLETE') -and (@($c.R.Calls | Where-Object { $_ -match 'OpenSnapshotRead|NewAcquisitionFolder' }).Count -eq 0) -and ($c.R.Cleanup -ceq 'deleted'))
$c = Invoke-Case @{ BlockRecord = 'acquisition_manifest.json' }
$blk = [IO.Path]::Combine($c.R.AcqFolder, 'acquisition_manifest.json')
Assert-T 'I23-R01-manifest-write-fails-record-incomplete-exit6' (($c.R.Status -ceq 'COMPLETE') -and ($c.R.RecordStatus -ceq 'hash_list_only') -and ($c.R.ExitCode -eq 6) -and (-not $c.R.RecordWritten) -and ([IO.File]::ReadAllText($blk) -ceq 'BLOCKER'))
Assert-T 'I23-R01-handoff-refuses' ((Test-SvaHandoffFolder $c.R.AcqFolder) -cmatch '^HANDOFF_')
$c = Invoke-Case @{ BlockRecord = 'acquisition_sha256.txt' }
$mjb = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText([IO.Path]::Combine($c.R.AcqFolder, 'acquisition_manifest.json')))
Assert-T 'I24-R01-hashlist-write-fails-manifest-says-so-exit6' (($c.R.RecordStatus -ceq 'manifest_only') -and ($c.R.ExitCode -eq 6) -and ($mjb.hash_list_written -eq $false) -and ($null -eq $mjb.hash_list_sha256) -and ([IO.File]::ReadAllText([IO.Path]::Combine($c.R.AcqFolder, 'acquisition_sha256.txt')) -ceq 'BLOCKER'))
Assert-T 'I24-R01-handoff-record-incomplete' ((Test-SvaHandoffFolder $c.R.AcqFolder) -ceq 'HANDOFF_RECORD_INCOMPLETE')
$c = Invoke-Case @{ OwnerUser = 1 }
Assert-T 'I25-R05-dest-owner-not-admin-refused-before-vss' (($c.R.StopCode -ceq 'DEST_ROOT_OWNER_NOT_ADMIN') -and (@($c.R.Calls) -cnotcontains 'CreateShadow'))
$c = Invoke-Case @{ UserWritable = 1 }
Assert-T 'I26-R05-dest-user-writable-refused-before-vss' (($c.R.StopCode -ceq 'DEST_ROOT_USER_WRITABLE_OR_UNKNOWN') -and (@($c.R.Calls) -cnotcontains 'CreateShadow'))
$c = Invoke-Case @{ Cloud = 1 }
Assert-T 'I17-cloud-dest-refused-before-vss' (($c.R.StopCode -ceq 'DEST_CLOUD_OR_UNKNOWN') -and (@($c.R.Calls) -cnotcontains 'CreateShadow'))
$c = Invoke-Case @{ AcqExists = 1 }
Assert-T 'I18-dest-exists-refused' ($c.R.StopCode -ceq 'DEST_EXISTS')
$c = Invoke-Case @{ AcqFolderThrows = 1 }
Assert-T 'I19-acq-folder-error-interrupted-cleanup-still-runs' (($c.R.Status -ceq 'FAILED') -and ($c.R.StopCode -ceq 'COPY_STAGE_ERROR') -and ($c.R.Cleanup -ceq 'deleted') -and (-not $c.R.RecordWritten) -and ($c.R.RecordStatus -ceq 'none'))
$c = Invoke-Case @{ NoRoot = 1 }
Assert-T 'I20-dest-root-missing-refused' ($c.R.StopCode -ceq 'DEST_ROOT_MISSING')
$fp = New-FakeProvider @{ Pre = @($preId) }
$rr = Invoke-SvaAcquisition ([pscustomobject]@{ OutputRoot = $fp.Root; HandoffUserSid = 'Administrator'; Approved = $true }) $fp
Assert-T 'I21-bad-handoff-sid-refused' (($rr.StopCode -ceq 'HANDOFF_SID_INVALID') -and (@($rr.Calls) -cnotcontains 'CreateShadow'))

# ---------------- R6: r6 candidate fixes (C1-05 / C1-06 / C3-01 / C3-02 / B-R15 / B-R16) ----------------
$ti = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$u = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
function New-Ace($s, $r, [bool]$io = $false, [bool]$al = $true) { [pscustomobject]@{ Sid = $s; Allow = $al; Rights = [int]$r; InheritOnly = $io } }
# A typical C:\ : SYSTEM / Administrators full, Users read, Authenticated Users "create folders" (this folder only) and
# Modify inherit-only, CREATOR OWNER inherit-only.
$cRoot = [pscustomobject]@{ OwnerSid = $ti; Rules = @((New-Ace 'S-1-5-18' 2032127), (New-Ace 'S-1-5-32-544' 2032127), (New-Ace 'S-1-5-32-545' 1179817), (New-Ace 'S-1-5-11' 4), (New-Ace 'S-1-5-11' -536805376 $true), (New-Ace 'S-1-3-0' 268435456 $true)) }
Assert-T 'R6-01-C105-ancestor-typical-c-root-safe' ((Test-SvaAncestorAclSafe @($cRoot)) -eq $true)
$bad = @{ 'delete' = 0x10000; 'delete_child' = 0x40; 'write_dac' = 0x40000; 'write_owner' = 0x80000; 'generic_all' = 0x10000000 }
$wrongA = @(foreach ($k in $bad.Keys) { $a = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @((New-Ace $u $bad[$k])) }; if ((Test-SvaAncestorAclSafe @($cRoot, $a)) -ne $false) { $k } })
Assert-T 'R6-02-C105-ancestor-user-delete-deletechild-dac-owner-genericall-unsafe' ($wrongA.Count -eq 0) ($wrongA -join ',')
Assert-T 'R6-03-C105-ancestor-owner-user-unsafe' ((Test-SvaAncestorAclSafe @([pscustomobject]@{ OwnerSid = $u; Rules = @() })) -eq $false)
Assert-T 'R6-04-C105-ancestor-inherit-only-and-deny-not-credited' (((Test-SvaAncestorAclSafe @([pscustomobject]@{ OwnerSid = 'S-1-5-18'; Rules = @((New-Ace $u 0x10000 $true)) })) -eq $true) -and ((Test-SvaAncestorAclSafe @([pscustomobject]@{ OwnerSid = 'S-1-5-18'; Rules = @((New-Ace $u 0x10000 $false $false), (New-Ace $u 0x10000)) })) -eq $false))
Assert-T 'R6-05-C105-ancestor-unknown-is-null' (($null -eq (Test-SvaAncestorAclSafe @())) -and ($null -eq (Test-SvaAncestorAclSafe $null)) -and ($null -eq (Test-SvaAncestorAclSafe @([pscustomobject]@{ OwnerSid = $null; Rules = @() }))) -and ($null -eq (Test-SvaAncestorAclSafe @([pscustomobject]@{ OwnerSid = 'S-1-5-18'; Rules = @([pscustomobject]@{ Sid = $u; Allow = 'yes'; Rights = 1; InheritOnly = $false }) }))))
Assert-T 'R6-06-B-R15-dest-parent-unsafe-or-unknown-refused' (((Test-SvaDestinationFacts (With-D 'RootParentChainSafe' $false)) -ceq 'DEST_PARENT_UNSAFE_OR_UNKNOWN') -and ((Test-SvaDestinationFacts (With-D 'RootParentChainSafe' $null)) -ceq 'DEST_PARENT_UNSAFE_OR_UNKNOWN') -and ((Test-SvaDestinationFacts (With-D 'RootParentChainSafe' 'True')) -ceq 'DEST_PARENT_UNSAFE_OR_UNKNOWN') -and ((Test-SvaDestinationFacts ([pscustomobject]@{ Root = 'C:\acq'; RootExists = $true; RootIsPlainChain = $true; RootDriveType = 'Fixed'; RootFileSystem = 'NTFS'; RootLooksCloudSynced = $false; RootOwnerSid = 'S-1-5-32-544'; RootWritableByNonAdmin = $false; AcqFolderExists = $false })) -ceq 'DEST_PARENT_UNSAFE_OR_UNKNOWN') -and ((Test-SvaDestinationFacts $dOk) -ceq 'OK'))
$afOk = [ordered]@{ Exists = $true; Attributes = 0x10; OwnerSid = 'S-1-5-32-544'; DaclProtected = $true; EntryCount = 0; HandoffSid = $u
    Rules = @([pscustomobject]@{ Sid = 'S-1-5-18'; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 1179817; Inherited = $false }) }
function With-AF($k, $v) { $o = [ordered]@{}; foreach ($x in $afOk.Keys) { $o[$x] = $afOk[$x] }; $o[$k] = $v; return [pscustomobject]$o }
Assert-T 'R6-07-C106-acq-folder-ok' ((Test-SvaAcqFolderFacts ([pscustomobject]$afOk)) -ceq 'OK')
$afCases = [ordered]@{
    'missing' = @('Exists', $false, 'ACQ_FOLDER_MISSING'); 'reparse' = @('Attributes', 0x410, 'ACQ_FOLDER_REPARSE_OR_OFFLINE'); 'offline' = @('Attributes', 0x1010, 'ACQ_FOLDER_REPARSE_OR_OFFLINE')
    'recall' = @('Attributes', 0x400010, 'ACQ_FOLDER_REPARSE_OR_OFFLINE'); 'attr_unknown' = @('Attributes', $null, 'ACQ_FOLDER_FACTS_INVALID'); 'owner_user' = @('OwnerSid', $u, 'ACQ_FOLDER_OWNER_UNEXPECTED')
    'owner_system' = @('OwnerSid', 'S-1-5-18', 'ACQ_FOLDER_OWNER_UNEXPECTED'); 'not_protected' = @('DaclProtected', $false, 'ACQ_FOLDER_DACL_NOT_PROTECTED'); 'protected_unknown' = @('DaclProtected', $null, 'ACQ_FOLDER_DACL_NOT_PROTECTED'); 'protected_string' = @('DaclProtected', 'True', 'ACQ_FOLDER_DACL_NOT_PROTECTED'); 'exists_string' = @('Exists', 'True', 'ACQ_FOLDER_MISSING')
    'not_empty' = @('EntryCount', 1, 'ACQ_FOLDER_NOT_EMPTY'); 'count_unknown' = @('EntryCount', $null, 'ACQ_FOLDER_NOT_EMPTY'); 'rules_unknown' = @('Rules', $null, 'ACQ_FOLDER_FACTS_INVALID')
    'inherited' = @('Rules', @([pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Rights = 2032127; Inherited = $true }, [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 1179817; Inherited = $false }), 'ACQ_FOLDER_DACL_UNEXPECTED')
    'extra_sid' = @('Rules', @([pscustomobject]@{ Sid = 'S-1-1-0'; Allow = $true; Rights = 1179817; Inherited = $false }, [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 1179817; Inherited = $false }), 'ACQ_FOLDER_DACL_UNEXPECTED')
    'handoff_write' = @('Rules', @([pscustomobject]@{ Sid = $u; Allow = $true; Rights = 1245631; Inherited = $false }), 'ACQ_FOLDER_DACL_UNEXPECTED')
    'deny_ace' = @('Rules', @([pscustomobject]@{ Sid = $u; Allow = $false; Rights = 2; Inherited = $false }, [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 1179817; Inherited = $false }), 'ACQ_FOLDER_DACL_UNEXPECTED')
    'handoff_no_read' = @('Rules', @([pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Rights = 2032127; Inherited = $false }), 'ACQ_FOLDER_HANDOFF_CANNOT_READ')
    'bad_handoff_sid' = @('HandoffSid', 'nobody', 'ACQ_FOLDER_FACTS_INVALID') }
$wrongF = @(foreach ($k in $afCases.Keys) { $g = Test-SvaAcqFolderFacts (With-AF $afCases[$k][0] $afCases[$k][1]); if ($g -cne $afCases[$k][2]) { $k + '=' + $g } })
Assert-T ('R6-08-C106-acq-folder-refusals (' + $afCases.Count + ' cases, unknown never OK)') ($wrongF.Count -eq 0) ($wrongF -join ',')
$manDb = [ordered]@{ files = @([ordered]@{ name = 'SRUDB.dat'; verdict = 'verified' }, [ordered]@{ name = 'SRU.log'; verdict = 'copy_error' }) }
$ns = { param($s, $r, $c, $p, $e) Get-SvaNextStep ([pscustomobject]@{ Status = $s; RecordStatus = $r; Cleanup = $c; PreexistingUnchanged = $p; SideEffect = $e; Manifest = $manDb }) }
Assert-T 'R6-09b-C302-no-verified-srudb-no-handoff' (((Get-SvaNextStep ([pscustomobject]@{ Status = 'PARTIAL'; RecordStatus = 'complete'; Cleanup = 'deleted'; PreexistingUnchanged = 'true'; SideEffect = 'NONE_OBSERVED'; Manifest = [ordered]@{ files = @([ordered]@{ name = 'SRUDB.dat'; verdict = 'copy_error' }) } })) -ceq 'NO_HANDOFF') -and ((Get-SvaNextStep ([pscustomobject]@{ Status = 'COMPLETE'; RecordStatus = 'complete'; Cleanup = 'deleted'; PreexistingUnchanged = 'true'; SideEffect = 'NONE_OBSERVED'; Manifest = $null })) -ceq 'NO_HANDOFF'))
$nsCases = @(
    @('COMPLETE', 'complete', 'deleted', 'true', 'NONE_OBSERVED', 'HANDOFF_COMPLETE'), @('PARTIAL', 'complete', 'deleted', 'true', 'NONE_OBSERVED', 'HANDOFF_PARTIAL'),
    @('COMPLETE', 'complete', 'deleted', 'false', 'PREEXISTING_SHADOW_VANISHED', 'HOLD_OWNER_REVIEW'), @('COMPLETE', 'complete', 'deleted', 'unknown', 'PREEXISTING_STATE_UNKNOWN', 'HOLD_OWNER_REVIEW'),
    @('COMPLETE', 'complete', 'failed', 'true', 'OWN_SHADOW_MAY_REMAIN', 'HOLD_OWNER_REVIEW'), @('COMPLETE', 'complete', 'kept_uncertain', 'true', 'OWN_SHADOW_MAY_REMAIN', 'HOLD_OWNER_REVIEW'),
    @('PARTIAL', 'complete', 'deleted', 'true', 'UNIDENTIFIED_NEW_SHADOW_LISTED', 'HOLD_OWNER_REVIEW'), @('COMPLETE', 'complete', 'deleted', 'true', 'NOT_CHECKED', 'HOLD_OWNER_REVIEW'),
    @('COMPLETE', 'complete', 'deleted', 'true', $null, 'HOLD_OWNER_REVIEW'), @('COMPLETE', 'hash_list_only', 'deleted', 'true', 'NONE_OBSERVED', 'NO_HANDOFF'),
    @('COMPLETE', 'none', 'deleted', 'true', 'NONE_OBSERVED', 'NO_HANDOFF'), @('FAILED', 'complete', 'deleted', 'true', 'NONE_OBSERVED', 'NO_HANDOFF'),
    @('UNKNOWN', 'complete', 'deleted', 'true', 'NONE_OBSERVED', 'NO_HANDOFF'), @('NOT_RUN', 'none', 'not_created', 'not_checked', 'NOT_CHECKED', 'NO_HANDOFF'), @($null, $null, $null, $null, $null, 'NO_HANDOFF'))
$wrongN = @(foreach ($x in $nsCases) { $g = & $ns $x[0] $x[1] $x[2] $x[3] $x[4]; if ($g -cne $x[5]) { ([string]$x[0]) + '/' + ([string]$x[1]) + '/' + ([string]$x[2]) + '/' + ([string]$x[4]) + '=' + $g } })
Assert-T ('R6-09-C302-next-step-matrix (' + $nsCases.Count + ' cases)') ($wrongN.Count -eq 0) ($wrongN -join ',')
$hfR6 = [ordered]@{ 'schema_missing' = @('ManifestSchema', $null, 'HANDOFF_MANIFEST_SCHEMA'); 'schema_other' = @('ManifestSchema', 'nikke_srum_vss_acquisition_v2', 'HANDOFF_MANIFEST_SCHEMA')
    'offline' = @('OfflineFound', $true, 'HANDOFF_OFFLINE_OR_PLACEHOLDER'); 'offline_unknown' = @('OfflineFound', $null, 'HANDOFF_OFFLINE_OR_PLACEHOLDER'); 'status_int' = @('ManifestStatus', 1, 'HANDOFF_STATUS_NOT_USABLE')
    'status_lower' = @('ManifestStatus', 'complete', 'HANDOFF_STATUS_NOT_USABLE'); 'status_unknown' = @('ManifestStatus', 'UNKNOWN', 'HANDOFF_STATUS_NOT_USABLE'); 'written_string' = @('ManifestHashListWritten', 'True', 'HANDOFF_RECORD_INCOMPLETE')
    'written_int' = @('ManifestHashListWritten', 1, 'HANDOFF_RECORD_INCOMPLETE'); 'actual_null' = @('ActualHashListSha256', $null, 'HANDOFF_RECORD_INCOMPLETE'); 'unexpected_string' = @('UnexpectedEntries', '0', 'HANDOFF_UNEXPECTED_ENTRY')
    'unexpected_null' = @('UnexpectedEntries', $null, 'HANDOFF_UNEXPECTED_ENTRY'); 'reparse_unknown' = @('ReparseFound', $null, 'HANDOFF_REPARSE'); 'reparse_string' = @('ReparseFound', 'False', 'HANDOFF_REPARSE'); 'offline_string' = @('OfflineFound', 'False', 'HANDOFF_OFFLINE_OR_PLACEHOLDER')
    'dup' = @('HashListLines', @((('1' * 64) + '  srum_files/SRUDB.dat'), (('1' * 64) + '  srum_files/srudb.dat')), 'HANDOFF_HASHLIST_DUPLICATE') }
$wrongH = @(foreach ($k in $hfR6.Keys) { $g = & $hf (With-H $hfR6[$k][0] $hfR6[$k][1]); if ($g -cne $hfR6[$k][2]) { $k + '=' + $g } })
Assert-T ('R6-10-B-R16-handoff-facts-types-schema-offline (' + $hfR6.Count + ' cases)') ($wrongH.Count -eq 0) ($wrongH -join ',')
Assert-T 'R6-11-C301-exit-code-per-status' (((Get-SvaExitCode 'NOT_RUN' 'not_created' 'none' 'not_checked' 'NOT_CHECKED') -eq 2) -and ((Get-SvaExitCode 'UNKNOWN' 'deleted' 'complete' 'true' 'NONE_OBSERVED') -eq 1) -and ((Get-SvaExitCode 'FAILED' 'deleted' 'complete' 'true' 'NONE_OBSERVED') -eq 1) -and ((Get-SvaExitCode 'PARTIAL' 'deleted' 'complete' 'true' 'NONE_OBSERVED') -eq 4) -and ((Get-SvaExitCode 'COMPLETE' 'deleted' 'complete' 'true' 'NOT_CHECKED') -eq 7))
# orchestration
$fields = @('Status', 'ExitCode', 'RecordStatus', 'SideEffect', 'Cleanup', 'PreexistingUnchanged', 'RecordWritten', 'StopCode', 'AcqFolder', 'Manifest', 'Calls')
$refCases = [ordered]@{ 'not_approved' = @(@{}, $false); 'not_elevated' = @(@{ NotElevated = 1 }, $true); 'list_unreadable' = @(@{ ListThrows = 1 }, $true); 'parent_unsafe' = @(@{ ParentUnsafe = $null }, $true); 'owner_user' = @(@{ OwnerUser = 1 }, $true) }
$wrongR = @(foreach ($k in $refCases.Keys) {
        $c = Invoke-Case $refCases[$k][0] $refCases[$k][1]; $r = $c.R
        $miss = @($fields | Where-Object { $null -eq $r.PSObject.Properties[$_] })
        $ok = ($miss.Count -eq 0) -and ($r.Status -ceq 'NOT_RUN') -and ($r.ExitCode -eq 2) -and ($r.RecordStatus -ceq 'none') -and ($r.SideEffect -ceq 'NOT_CHECKED') -and ($r.PreexistingUnchanged -ceq 'not_checked') -and ($r.Cleanup -ceq 'not_created') -and ($r.RecordWritten -eq $false) -and ((Get-SvaNextStep $r) -ceq 'NO_HANDOFF') -and (@($r.Calls) -cnotcontains 'CreateShadow')
        if (-not $ok) { $k + ':' + ($miss -join '+') + ':' + $r.SideEffect + '/' + $r.PreexistingUnchanged }
    })
Assert-T 'R6-12-C301-refusals-full-field-set-not-checked-never-none-observed' ($wrongR.Count -eq 0) ($wrongR -join ',')
$c = Invoke-Case @{ ParentUnsafe = $false }
Assert-T 'R6-13-B-R15-parent-unsafe-refused-before-vss' (($c.R.StopCode -ceq 'DEST_PARENT_UNSAFE_OR_UNKNOWN') -and (@($c.R.Calls) -cnotcontains 'CreateShadow') -and ($c.R.ExitCode -eq 2))
$afWrong = @(foreach ($k in @('owner_user', 'not_protected', 'not_empty', 'reparse', 'extra_sid')) {
        $c = Invoke-Case @{ AcqFacts = @{ $afCases[$k][0] = $afCases[$k][1] } }; $r = $c.R
        $filesDir = $(if ($r.AcqFolder) { [IO.Path]::Combine($r.AcqFolder, 'srum_files') } else { '' })
        $written = $(if ($r.AcqFolder) { @([IO.Directory]::GetFileSystemEntries($r.AcqFolder)).Count } else { -1 })
        $ok = ($r.Status -ceq 'FAILED') -and ($r.ExitCode -eq 1) -and ($r.StopCode -ceq $afCases[$k][2]) -and ($r.RecordStatus -ceq 'none') -and ($written -eq 0) -and -not [IO.Directory]::Exists($filesDir) -and (@($r.Calls | Where-Object { $_ -like 'OpenSnapshotRead:*' }).Count -eq 0) -and ($r.Cleanup -ceq 'deleted') -and (Test-NoForeignRemove $c) -and ((Get-SvaNextStep $r) -ceq 'NO_HANDOFF')
        if (-not $ok) { $k + ':' + $r.Status + '/' + $r.StopCode + '/' + $r.RecordStatus + '/' + $written }
    })
Assert-T 'R6-14-C106-unsafe-acq-folder-nothing-written-own-shadow-still-cleaned' ($afWrong.Count -eq 0) ($afWrong -join ',')
$c = Invoke-Case @{}
Assert-T 'R6-15-C302-happy-next-step-complete' ((Get-SvaNextStep $c.R) -ceq 'HANDOFF_COMPLETE')
$happyAcq = $c.R.AcqFolder
$c = Invoke-Case @{ OpenFails = @('SRU.log') }
Assert-T 'R6-16-C302-partial-next-step-partial-stays-partial' (((Get-SvaNextStep $c.R) -ceq 'HANDOFF_PARTIAL') -and ($c.R.Status -ceq 'PARTIAL') -and ($c.R.Manifest.acquisition_status -ceq 'PARTIAL'))
$holdWrong = @(foreach ($cfg in @(@{ VanishPreAfterCreate = 1 }, @{ RemoveThrows = 1 }, @{ ForeignNewShadow = 1 }, @{ PostListThrows = 1 })) { $c = Invoke-Case $cfg; $g = Get-SvaNextStep $c.R; if (($g -cne 'HOLD_OWNER_REVIEW') -or ($null -eq $c.R.AcqFolder)) { ($cfg.Keys -join '') + '=' + $g } })
Assert-T 'R6-17-C302-side-effect-or-cleanup-unknown-hold-files-kept' ($holdWrong.Count -eq 0) ($holdWrong -join ',')
$noWrong = @(foreach ($cfg in @(@{ CreateNonZero = 1 }, @{ EnumThrows = 1 }, @{ BlockRecord = 'acquisition_manifest.json' }, @{ OpenFails = @('SRUDB.dat') })) { $c = Invoke-Case $cfg; $g = Get-SvaNextStep $c.R; if ($g -cne 'NO_HANDOFF') { ($cfg.Keys -join '') + '=' + $g } })
Assert-T 'R6-18-C302-failed-or-record-incomplete-no-handoff' ($noWrong.Count -eq 0) ($noWrong -join ',')
$c = Invoke-Case @{ CreateNonZero = 1 }
Assert-T 'R6-19-no-retry-create-once-on-failure' ((@($c.R.Calls | Where-Object { $_ -ceq 'CreateShadow' }).Count -eq 1) -and ($c.P.State.Removed.Count -eq 0))
# hand-off folder (real files in the synthetic area)
Assert-T 'R6-20-B-R16-handoff-happy-ok' ((Test-SvaHandoffFolder $happyAcq) -ceq 'OK')
$c = Invoke-Case @{}; $hx = $c.R.AcqFolder
[IO.File]::SetAttributes([IO.Path]::Combine($hx, 'srum_files', 'SRU.log'), [IO.FileAttributes]::Offline)
Assert-T 'R6-21-B-R16-handoff-offline-file-refused-not-read' ((Test-SvaHandoffFolder $hx) -ceq 'HANDOFF_OFFLINE_OR_PLACEHOLDER')
[IO.File]::SetAttributes([IO.Path]::Combine($hx, 'srum_files', 'SRU.log'), [IO.FileAttributes]::Normal)
$c = Invoke-Case @{}; $hm = $c.R.AcqFolder; $mp = [IO.Path]::Combine($hm, 'acquisition_manifest.json')
$mtxt = [IO.File]::ReadAllText($mp); [IO.File]::WriteAllText($mp, $mtxt.Replace('nikke_srum_vss_acquisition_v1', 'nikke_srum_vss_acquisition_vX'), (New-Object Text.UTF8Encoding($false)))
Assert-T 'R6-22-B-R16-handoff-manifest-schema-refused' ((Test-SvaHandoffFolder $hm) -ceq 'HANDOFF_MANIFEST_SCHEMA')
# raw JSON types: a one-element array status / a string "true" must not pass (Get-SvaFact would unroll / coerce them)
$jWrong = @(foreach ($pair in @(@('"acquisition_status":  "COMPLETE"', '"acquisition_status":  ["COMPLETE"]', 'HANDOFF_STATUS_NOT_USABLE'), @('"hash_list_written":  true', '"hash_list_written":  "true"', 'HANDOFF_RECORD_INCOMPLETE'))) {
        $c = Invoke-Case @{}; $jp = [IO.Path]::Combine($c.R.AcqFolder, 'acquisition_manifest.json'); $jt = [IO.File]::ReadAllText($jp)
        if ($jt.IndexOf($pair[0]) -lt 0) { 'pattern_missing:' + $pair[0]; continue }
        [IO.File]::WriteAllText($jp, $jt.Replace($pair[0], $pair[1]), (New-Object Text.UTF8Encoding($false)))
        $g = Test-SvaHandoffFolder $c.R.AcqFolder; if ($g -cne $pair[2]) { $pair[1] + '=' + $g } })
Assert-T 'R6-22b-B-R16-handoff-raw-json-types' ($jWrong.Count -eq 0) ($jWrong -join ',')
$c = Invoke-Case @{}; $hj = $c.R.AcqFolder; $jn = [IO.Path]::Combine($area, 'junction_to_acq')
$null = & ([IO.Path]::Combine([Environment]::SystemDirectory, 'cmd.exe')) /d /c mklink /J "$jn" "$hj"
$jok = [IO.Directory]::Exists($jn) -and (([IO.File]::GetAttributes($jn) -band [IO.FileAttributes]::ReparsePoint) -ne 0)
Assert-T 'R6-23-B-R16-handoff-via-junction-refused' ($jok -and ((Test-SvaHandoffFolder $jn) -ceq 'HANDOFF_REPARSE')) ('junction=' + $jok)
if ($jok) { [IO.Directory]::Delete($jn, $false) }   # removes the link only
Assert-T 'R6-24-B-R16-handoff-missing-folder-read-error' ((Test-SvaHandoffFolder ([IO.Path]::Combine($area, 'no_such_acq'))) -ceq 'HANDOFF_READ_ERROR')
$hfText = $fns['Get-SvaHandoffReport'].Extent.Text   # r7: the check lives in Get-SvaHandoffReport (Test-SvaHandoffFolder wraps it)
$elLine = "if (`$el) { return (& `$rep 'HANDOFF_ELEVATED_REFUSED'"
Assert-T 'R6-25-B-R16-handoff-non-elevated-checked-in-code-first' (($hfText -cmatch 'IsInRole\(\[Security\.Principal\.WindowsBuiltInRole\]::Administrator\)') -and ($hfText.IndexOf($elLine) -ge 0) -and ($hfText.IndexOf($elLine) -lt $hfText.IndexOf('GetFileSystemInfos')) -and ($hfText.IndexOf($elLine) -lt $hfText.IndexOf('.Attributes')))
$orchRaw2 = $fns['Invoke-SvaAcquisition'].Extent.Text
Assert-T 'R6-26-C106-folder-check-before-first-write' (($orchRaw2.IndexOf('Test-SvaAcqFolderFacts') -gt $orchRaw2.IndexOf('$Provider.NewAcquisitionFolder')) -and ($orchRaw2.IndexOf('Test-SvaAcqFolderFacts') -lt $orchRaw2.IndexOf("[IO.Path]::Combine(`$acq, 'srum_files')")) -and ($orchRaw2.IndexOf('Test-SvaAcqFolderFacts') -lt $orchRaw2.IndexOf('IO.FileMode]::CreateNew')))

# ---------------- R7: r7 candidate fixes (B-R17 .. B-R22) ----------------
$vA = '\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\'; $vF = '\\?\Volume{ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee}\'
$wOk = @("Writer name: 'System Writer'", '   Writer Id: {e8132975-6f93-4464-a53e-1050253ae220}', '   Writer Instance Id: {2a40fd15-dfca-4aa8-a654-1f8c654603f6}', '   State: [1] Stable', '   Last error: No error')
$okRules = @([pscustomobject]@{ Sid = 'S-1-5-18'; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 1179817; Inherited = $false })
$fileRules = @([pscustomobject]@{ Sid = 'S-1-5-18'; Allow = $true; Rights = 2032127; Inherited = $true }, [pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Rights = 2032127; Inherited = $true }, [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 1179817; Inherited = $true })
$names4 = @('NIKKE-SrumVssAcquire.ps1', 'Start-SrumVssAcquire.ps1', 'Test-SrumVssHandoff.ps1', 'Invoke-SrumVssPrecheck.ps1')
# J-002: the expected values are the SHA-256 of synthetic source bytes (the preparation now hashes the bytes it read).
$src4 = @{}; $exp4 = [ordered]@{}; foreach ($n in $names4) { $src4[$n] = (New-Object Text.UTF8Encoding($false)).GetBytes('synthetic source ' + $n); $exp4[$n] = Get-SvaSha256OfBytes $src4[$n] }
# R7-01/02: shared admin-folder rule and file rule
$afN = [ordered]@{ Exists = $true; Attributes = 0x10; OwnerSid = 'S-1-5-32-544'; DaclProtected = $true; Rules = $okRules; EntryCount = 4; HandoffSid = $u; Names = $names4 }
function With-N($k, $v) { $o = [ordered]@{}; foreach ($x in $afN.Keys) { $o[$x] = $afN[$x] }; $o[$k] = $v; return [pscustomobject]$o }
Assert-T 'R7-01-B-R17-admin-folder-rule-names-any-empty' (((Test-SvaAdminFolderFacts ([pscustomobject]$afN) $names4 'names') -ceq 'OK') -and ((Test-SvaAdminFolderFacts (With-N 'Names' @($names4 + 'extra.ps1')) $names4 'names') -ceq 'ACQ_FOLDER_UNEXPECTED_CONTENT') -and ((Test-SvaAdminFolderFacts (With-N 'Names' @($names4[0..2] + 'other.ps1')) $names4 'names') -ceq 'ACQ_FOLDER_UNEXPECTED_CONTENT') -and ((Test-SvaAdminFolderFacts ([pscustomobject]$afN) $null 'any') -ceq 'OK') -and ((Test-SvaAdminFolderFacts ([pscustomobject]$afN) $null 'empty') -ceq 'ACQ_FOLDER_NOT_EMPTY') -and ((Test-SvaAdminFolderFacts (With-N 'OwnerSid' $u) $null 'any') -ceq 'ACQ_FOLDER_OWNER_UNEXPECTED') -and ((Test-SvaAdminFolderFacts (With-N 'Attributes' 0x20) $null 'any') -ceq 'ACQ_FOLDER_REPARSE_OR_OFFLINE') -and ((Test-SvaAdminFolderFacts (With-N 'Attributes' ([int]-1)) $null 'any') -ceq 'ACQ_FOLDER_REPARSE_OR_OFFLINE') -and ((Test-SvaAdminFolderFacts (With-N 'Attributes' '16') $null 'any') -ceq 'ACQ_FOLDER_FACTS_INVALID') -and ((Test-SvaAdminFolderFacts ([pscustomobject]$afN) $null 'other') -ceq 'ACQ_FOLDER_FACTS_INVALID'))
$ffOk = [ordered]@{ Exists = $true; Attributes = 0x20; OwnerSid = 'S-1-5-32-544'; Rules = $fileRules; Sha256 = ('1' * 64); HasZoneIdentifier = $false }   # J-002: MOTW fact
function With-F($k, $v) { $o = [ordered]@{}; foreach ($x in $ffOk.Keys) { $o[$x] = $ffOk[$x] }; $o[$k] = $v; return [pscustomobject]$o }
$fCases = [ordered]@{ 'missing' = @('Exists', $false, 'FILE_MISSING'); 'dir' = @('Attributes', 0x10, 'FILE_ATTRIBUTES'); 'reparse' = @('Attributes', 0x420, 'FILE_ATTRIBUTES'); 'offline' = @('Attributes', 0x1020, 'FILE_ATTRIBUTES'); 'attr_unknown' = @('Attributes', $null, 'FILE_ATTRIBUTES')
    'owner_user' = @('OwnerSid', $u, 'FILE_OWNER'); 'user_write' = @('Rules', @([pscustomobject]@{ Sid = $u; Allow = $true; Rights = 0x2; Inherited = $false }), 'FILE_WRITABLE_BY_NON_ADMIN_OR_UNKNOWN'); 'rules_none' = @('Rules', $null, 'FILE_WRITABLE_BY_NON_ADMIN_OR_UNKNOWN'); 'sha' = @('Sha256', ('9' * 64), 'FILE_SHA_MISMATCH'); 'sha_null' = @('Sha256', $null, 'FILE_SHA_MISMATCH')
    'motw' = @('HasZoneIdentifier', $true, 'FILE_MOTW_PRESENT'); 'motw_unknown' = @('HasZoneIdentifier', $null, 'FILE_MOTW_UNKNOWN') }
$wrongFF = @(foreach ($k in $fCases.Keys) { $g = @(Test-SvaFileFacts (With-F $fCases[$k][0] $fCases[$k][1]) ('1' * 64)); if (($g.Count -ne 1) -or ($g[0] -cne $fCases[$k][2])) { $k + '=' + ($g -join '+') } })
Assert-T ('R7-02-B-R17-file-rule (' + $fCases.Count + ' cases + ok)') (($wrongFF.Count -eq 0) -and (@(Test-SvaFileFacts ([pscustomobject]$ffOk) ('1' * 64)).Count -eq 0) -and (@(Test-SvaFileFacts ([pscustomobject]$ffOk) $null).Count -eq 0)) ($wrongFF -join ',')
# R7-03: preparation path text / target facts
$cAnc = @($cRoot)
Assert-T 'R7-03-B-R17-prep-path-and-target' (((Test-SvaPrepPathText 'C:\NIKKE_SRUM_BIN_R7') -ceq 'OK') -and ((Test-SvaPrepPathText 'C:\a\b') -ceq 'PREP_PATH_INVALID') -and ((Test-SvaPrepPathText 'C:\') -ceq 'PREP_PATH_INVALID') -and ((Test-SvaPrepPathText '\\srv\x') -ceq 'PREP_PATH_INVALID') -and ((Test-SvaPrepPathText 'C:\CON') -ceq 'PREP_PATH_INVALID') -and ((Test-SvaPrepPathText 'C:\x.') -ceq 'PREP_PATH_INVALID') -and ((Test-SvaPrepPathText 'C:\..') -ceq 'PREP_PATH_INVALID') -and ((Test-SvaPrepPathText $null) -ceq 'PREP_PATH_INVALID') -and
    ((Test-SvaPrepTargetFacts ([pscustomobject]@{ Exists = $false; ChainReparse = $false; DriveType = 'Fixed'; FileSystem = 'NTFS'; Ancestors = $cAnc })) -ceq 'OK') -and ((Test-SvaPrepTargetFacts ([pscustomobject]@{ Exists = $true; ChainReparse = $false; DriveType = 'Fixed'; FileSystem = 'NTFS'; Ancestors = $cAnc })) -ceq 'PREP_TARGET_EXISTS') -and ((Test-SvaPrepTargetFacts ([pscustomobject]@{ Exists = $null; ChainReparse = $false; DriveType = 'Fixed'; FileSystem = 'NTFS'; Ancestors = $cAnc })) -ceq 'PREP_TARGET_UNKNOWN') -and
    ((Test-SvaPrepTargetFacts ([pscustomobject]@{ Exists = $false; ChainReparse = $true; DriveType = 'Fixed'; FileSystem = 'NTFS'; Ancestors = $cAnc })) -ceq 'PREP_CHAIN_REPARSE_OR_UNKNOWN') -and ((Test-SvaPrepTargetFacts ([pscustomobject]@{ Exists = $false; ChainReparse = $false; DriveType = 'Removable'; FileSystem = 'NTFS'; Ancestors = $cAnc })) -ceq 'PREP_NOT_FIXED_NTFS') -and ((Test-SvaPrepTargetFacts ([pscustomobject]@{ Exists = $false; ChainReparse = $false; DriveType = 'Fixed'; FileSystem = 'NTFS'; Ancestors = @([pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @((New-Ace $u 0x40)) }) })) -ceq 'PREP_PARENT_UNSAFE_OR_UNKNOWN'))
# R7-04: launch contract (B-R18)
$sd = 'C:\Windows\system32'; $px = 'C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe'
$la = { param($a, $p) @(Test-SvaLaunchArgs $a $p $sd) -join ',' }
Assert-T 'R7-04-B-R18-launch-contract' (((& $la @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', 'x.ps1') $px) -ceq '') -and ((& $la @($px, '-nop', '-noni', '-ep', 'remotesigned', '-file', 'x.ps1', '-Phase', 'A') $px) -ceq '') -and ((& $la @($px, '-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', 'x.ps1', '-NonInteractive') $px) -ceq 'LAUNCH_NOT_NONINTERACTIVE') -and ((& $la @($px, '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', 'x.ps1') $px) -ceq 'LAUNCH_NOT_NOPROFILE') -and ((& $la @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-Command', 'x') $px) -ceq 'LAUNCH_NOT_FILE,LAUNCH_COMMAND_MODE') -and ((& $la @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', 'x.ps1') 'C:\Users\x\powershell.exe') -ceq 'LAUNCH_NOT_SYSTEM_POWERSHELL') -and ((& $la @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', 'x.ps1') ($px -replace 'v1\.0', 'v1.0x')) -ceq 'LAUNCH_NOT_SYSTEM_POWERSHELL') -and ((& $la $null $null) -ceq 'LAUNCH_NOT_SYSTEM_POWERSHELL,LAUNCH_NOT_FILE,LAUNCH_NOT_NOPROFILE,LAUNCH_NOT_NONINTERACTIVE,LAUNCH_NOT_REMOTESIGNED'))
# J-002 R1 CT-02: -ExecutionPolicy RemoteSigned (exactly one, before -File) is part of the start contract
# J-005-R1 (S, owner policy D-P1 candidate): a single '-ExecutionPolicy Bypass' before -File is now ACCEPTED (J5R1-L01 matrix);
# the former 'bypass' refusal case is removed here, every other refusal is kept.
$epCases = [ordered]@{ 'missing' = @($px, '-NoProfile', '-NonInteractive', '-File', 'x.ps1')
    'unrestricted_abbrev' = @($px, '-nop', '-noni', '-ex', 'Unrestricted', '-file', 'x.ps1'); 'twice' = @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-ExecutionPolicy', 'Bypass', '-File', 'x.ps1')
    'after_file' = @($px, '-NoProfile', '-NonInteractive', '-File', 'x.ps1', '-ExecutionPolicy', 'RemoteSigned'); 'no_value' = @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', '-File', 'x.ps1') }
$epW = @(foreach ($k in $epCases.Keys) { $g = & $la $epCases[$k] $px; if ($g -cne 'LAUNCH_NOT_REMOTESIGNED') { $k + '=' + $g } })
Assert-T 'J2-L01-J005R1-launch-requires-one-allowed-policy-before-file (5 cases)' (($epW.Count -eq 0) -and ((& $la @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'remotesigned', '-File', 'x.ps1') $px) -ceq '')) ($epW -join ' ; ')
# R7-05/06: policy and storage (source-volume) rules
Assert-T 'R7-05-policy-codes' (((@(Get-SvaPolicyCodes @{ MachinePolicy = 'Undefined'; UserPolicy = 'Undefined' })).Count -eq 0) -and ((@(Get-SvaPolicyCodes @{ MachinePolicy = 'AllSigned'; UserPolicy = 'Undefined' }) -join ',') -ceq 'MACHINE_POLICY_SET_OR_UNKNOWN') -and ((@(Get-SvaPolicyCodes @{ UserPolicy = 'Undefined' }) -join ',') -ceq 'MACHINE_POLICY_SET_OR_UNKNOWN') -and ((@(Get-SvaPolicyCodes $null) -join ',') -ceq 'POLICY_UNKNOWN'))
$stA = [pscustomobject]@{ Volume = 'Win32_Volume.DeviceID="\\\\?\\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\\"'; MaxSpace = [uint64]100GB; UsedSpace = [uint64]1GB }
$stF = [pscustomobject]@{ Volume = 'Win32_Volume.DeviceID="\\\\?\\Volume{ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee}\\"'; MaxSpace = [uint64]100GB; UsedSpace = [uint64]1GB }
$sc = { param($e, $v, $n) @((Get-SvaStorageCodes $e $v $n).Codes) -join ',' }
Assert-T 'R7-06-B-R22-storage-only-for-source-volume' (((& $sc @($stA, $stF) $vA 1) -ceq '') -and ((& $sc @($stF) $vA 1) -ceq 'STORAGE_MISSING_WITH_SHADOWS') -and ((& $sc @($stF) $vA 0) -ceq '') -and ((& $sc @($stA, $stA) $vA 1) -ceq 'STORAGE_AMBIGUOUS') -and ((& $sc $null $vA 0) -ceq 'STORAGE_LIST_FAILED') -and ((& $sc @([pscustomobject]@{ Volume = 'C:\'; MaxSpace = 1; UsedSpace = 0 }) $vA 0) -ceq 'STORAGE_VOLUME_UNIDENTIFIED') -and ((& $sc @([pscustomobject]@{ Volume = $stA.Volume; MaxSpace = [uint64]2GB; UsedSpace = [uint64]1.5GB }) $vA 1) -ceq 'STORAGE_HEADROOM_LOW'))
# R7-07: Invoke-SvaPrecheck with a fake read-only provider
function New-FakePre($Cfg) {
    $st = [pscustomobject]@{ Cfg = $Cfg; Calls = (New-Object System.Collections.Generic.List[string]) }
    $p = [ordered]@{ State = $st }
    $p.GetEnvironmentFacts = { [pscustomobject]@{ PsMajor = 5; PsMinor = 1; PsEdition = 'Desktop'; Is64BitProcess = $true; Is64BitOs = $true; OsBuild = 19045; LanguageMode = 'FullLanguage'; IsElevated = (-not $st.Cfg.ContainsKey('NotElevated')); SystemDirectory = $(if ($st.Cfg.ContainsKey('SysDir')) { $st.Cfg.SysDir } else { $sd }); EnvNames = $(if ($st.Cfg.ContainsKey('ClrVar')) { @('PATH', $st.Cfg.ClrVar) } else { @('PATH') }) } }.GetNewClosure()
    $p.GetVolumeName = { param($v) $st.Calls.Add('GetVolumeName:' + $v); if ($st.Cfg.ContainsKey('VolUnknown')) { return $null }; $vA }.GetNewClosure()
    $p.GetExecutionPolicies = { $st.Calls.Add('Policies'); $m = @{ MachinePolicy = 'Undefined'; UserPolicy = 'Undefined' }; if ($st.Cfg.ContainsKey('Gpo')) { $m.MachinePolicy = 'AllSigned' }; $m }.GetNewClosure()
    $p.ListShadowVolumes = { $st.Calls.Add('ListShadowVolumes'); @([pscustomobject]@{ Id = '{1}'; VolumeName = $vA }, [pscustomobject]@{ Id = '{2}'; VolumeName = $vF }) }.GetNewClosure()
    $p.GetShadowStorage = { $st.Calls.Add('GetShadowStorage'); if ($st.Cfg.ContainsKey('StorageOther')) { @($stF) } else { @($stA) } }.GetNewClosure()
    $p.GetWriters = { $st.Calls.Add('GetWriters'); if ($st.Cfg.ContainsKey('WritersJa')) { [pscustomobject]@{ Lines = @($wOk[0..3] + '   最後のエラー: エラーなし'); ExitCode = 0 } } else { [pscustomobject]@{ Lines = $wOk; ExitCode = 0 } } }.GetNewClosure()
    $p.GetDestinationFacts = { param($r, $n) $st.Calls.Add('GetDestinationFacts:' + $r); [pscustomobject]@{ Root = $r; RootExists = $true; RootIsPlainChain = $true; RootDriveType = 'Fixed'; RootFileSystem = 'NTFS'; RootLooksCloudSynced = $false; RootOwnerSid = 'S-1-5-32-544'; RootWritableByNonAdmin = $false; RootParentChainSafe = (-not ($st.Cfg.ContainsKey('BinParentUnsafe') -and ($r -like '*BIN*'))); AcqFolderExists = $false } }.GetNewClosure()
    $p.GetAcqFolderFacts = { param($x, $hsid) $st.Calls.Add('GetAcqFolderFacts:' + $x); $nm = $(if ($x -like '*BIN*') { $(if ($st.Cfg.ContainsKey('BinExtra')) { @($names4 + $(if ($st.Cfg.BinExtra -is [string]) { $st.Cfg.BinExtra } else { 'evil.ps1' })) } else { $names4 }) } else { @('NIKKE_SRUM_ACQ_old') })
        [pscustomobject]@{ Exists = $true; Attributes = 0x10; OwnerSid = $(if ($st.Cfg.ContainsKey('OutOwnerUser') -and ($x -notlike '*BIN*')) { $u } else { 'S-1-5-32-544' }); DaclProtected = $true; Rules = $okRules; EntryCount = @($nm).Count; HandoffSid = $hsid; Names = $nm } }.GetNewClosure()
    $p.GetFileFacts = { param($f) $st.Calls.Add('GetFileFacts:' + [IO.Path]::GetFileName($f)); $leaf = [IO.Path]::GetFileName($f); $sha = $exp4[$leaf]; if ($st.Cfg.ContainsKey('ShaBad') -and ($st.Cfg.ShaBad -eq $leaf)) { $sha = ('9' * 64) }
        [pscustomobject]@{ Exists = $true; Attributes = 0x20; OwnerSid = $(if ($st.Cfg.ContainsKey('FileOwnerUser')) { $u } else { 'S-1-5-32-544' }); Rules = $fileRules; Sha256 = $sha; HasZoneIdentifier = ($st.Cfg.ContainsKey('BinMotw') -and ($st.Cfg.BinMotw -eq $leaf)) } }.GetNewClosure()
    # J-003: another administrator by default; AccountFacts overrides single facts; AccountThrows models a token read error.
    $p.GetAccountFacts = { param($hsid) $st.Calls.Add('GetAccountFacts'); if ($st.Cfg.ContainsKey('AccountThrows')) { throw 'token error' }; $o = [ordered]@{ ElevatedSid = 'S-1-5-21-1111111111-2222222222-3333333333-1002'; HandoffSid = $hsid; TokenOwnerSid = 'S-1-5-32-544' }
        if ($st.Cfg.ContainsKey('AccountFacts')) { foreach ($k in $st.Cfg.AccountFacts.Keys) { $o[$k] = $st.Cfg.AccountFacts[$k] } }
        [pscustomobject]$o }.GetNewClosure()
    # J-005 (PM-PORTABLE-001): kit file facts. By default every kit file looks like a file the daily account extracted from a
    # downloaded ZIP: owned by the user, user-writable, with a Zone.Identifier and a reparse bit allowed (hydrated cloud file
    # style 0x420 only when KitReparse) -- none of these may be a refusal reason. Switches: ShaBad / KitMissing (file name),
    # KitAttr (value for every file, or for KitAttrFile only), KitThrows. KitPaths records the full paths asked for.
    $st | Add-Member -NotePropertyName KitPaths -NotePropertyValue (New-Object System.Collections.Generic.List[string])
    $p.GetKitFileFacts = { param($f) $leaf = [IO.Path]::GetFileName($f); $st.Calls.Add('GetKitFileFacts:' + $leaf); $st.KitPaths.Add([string]$f)
        if ($st.Cfg.ContainsKey('KitThrows')) { throw 'kit read error' }
        if ($st.Cfg.ContainsKey('KitMissing') -and ($st.Cfg.KitMissing -eq $leaf)) { return [pscustomobject]@{ Exists = $false } }
        $sha = $exp4[$leaf]; if ($st.Cfg.ContainsKey('ShaBad') -and ($st.Cfg.ShaBad -eq $leaf)) { $sha = ('9' * 64) }
        $a = $(if ($st.Cfg.ContainsKey('KitReparse')) { 0x420 } else { 0x20 })
        if ($st.Cfg.ContainsKey('KitAttr') -and ((-not $st.Cfg.ContainsKey('KitAttrFile')) -or ($st.Cfg.KitAttrFile -eq $leaf))) { $a = $st.Cfg.KitAttr }
        [pscustomobject]@{ Exists = $true; Attributes = $a; Sha256 = $sha; OwnerSid = $u; Rules = @([pscustomobject]@{ Sid = $u; Allow = $true; Rights = 2032127; Inherited = $true }); HasZoneIdentifier = $true } }.GetNewClosure()
    # J-005: output root path chain. Default: the root exists. OutMissing: it does not exist; OutExistsValue: any other Exists value;
    # OutChainReparse / OutNotFixed / OutParentUnsafe: chain facts; OutChainThrows: read error.
    # J-005-R1-CLOSEOUT (PR-C loop 1): the precheck asks the KIT folder chain through GetKitChainFacts (attributes only; logged here
    # as 'KitChain:<path>'). Default: exists, no reparse point. KitChainReparse / KitChainValue (any ChainReparse value) /
    # KitExistsValue / KitChainThrows model the refusals. $st.KitPath (set by Invoke-Pre) lets tests prove the output-root reader
    # GetPathChainFacts is never asked for the kit.
    $st | Add-Member -NotePropertyName KitPath -NotePropertyValue $null
    $p.GetKitChainFacts = { param($path) $st.Calls.Add('KitChain:' + $path); if ($st.Cfg.ContainsKey('KitChainThrows')) { throw 'kit chain read error' }
        $kex = $true; if ($st.Cfg.ContainsKey('KitExistsValue')) { $kex = $st.Cfg.KitExistsValue }; $krp = $st.Cfg.ContainsKey('KitChainReparse'); if ($st.Cfg.ContainsKey('KitChainValue')) { $krp = $st.Cfg.KitChainValue }
        [pscustomobject]@{ Exists = $kex; ChainReparse = $krp } }.GetNewClosure()
    $p.GetPathChainFacts = { param($path) $st.Calls.Add('GetPathChainFacts:' + $path); if ($st.Cfg.ContainsKey('OutChainThrows')) { throw 'chain read error' }
        $ex = (-not $st.Cfg.ContainsKey('OutMissing')); if ($st.Cfg.ContainsKey('OutExistsValue')) { $ex = $st.Cfg.OutExistsValue }
        $anc = $(if ($st.Cfg.ContainsKey('OutParentUnsafe')) { @([pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @((New-Ace $u 0x10000)) }) } else { @($cRoot) })
        [pscustomobject]@{ Exists = $ex; ChainReparse = $st.Cfg.ContainsKey('OutChainReparse'); Ancestors = $anc; DriveType = $(if ($st.Cfg.ContainsKey('OutNotFixed')) { 'Removable' } else { 'Fixed' }); FileSystem = 'NTFS' } }.GetNewClosure()
    # J-005 loop 1: drive type of the kit folder (default 'Fixed'); KitDrive sets any value, KitDriveThrows models a read error.
    $p.GetDriveType = { param($path) $st.Calls.Add('GetDriveType:' + $path); if ($st.Cfg.ContainsKey('KitDriveThrows')) { throw 'drive read error' }; if ($st.Cfg.ContainsKey('KitDrive')) { return $st.Cfg.KitDrive }; 'Fixed' }.GetNewClosure()
    # J-005: an existing root whose destination facts are unsafe (OutDestOwnerUser) or unreadable (DestThrows).
    $gdf = $p.GetDestinationFacts
    $p.GetDestinationFacts = { param($r, $n) if ($st.Cfg.ContainsKey('DestThrows')) { $st.Calls.Add('GetDestinationFacts:' + $r); throw 'dest read error' }; $o = & $gdf $r $n; if ($st.Cfg.ContainsKey('OutDestOwnerUser')) { $o.RootOwnerSid = $u }; $o }.GetNewClosure()
    return [pscustomobject]$p
}
$goodLaunch = @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', 'x.ps1')
# J-005: KitFolder (was BinFolder) = a user-writable folder with Japanese characters and spaces; $Over replaces request fields.
$kitDefault = 'C:\Users\山田 太郎\Downloads\NIKKE キット\srumb'
function Invoke-Pre($Cfg, [string]$Phase = 'A', $Launch = $goodLaunch, [string]$Proc = $px, $Over = @{}) {
    $fp = New-FakePre $Cfg
    $rq = [ordered]@{ Phase = $Phase; LaunchArgs = $Launch; ProcessPath = $Proc; KitFolder = $kitDefault; OutputRoot = 'C:\NIKKE_SRUM_ACQ'; HandoffUserSid = $u; ExpectedFiles = $exp4 }
    foreach ($k in $Over.Keys) { $rq[$k] = $Over[$k] }
    $fp.State.KitPath = [string]$rq['KitFolder']
    $r = Invoke-SvaPrecheck ([pscustomobject]$rq) $fp
    return [pscustomobject]@{ R = $r; Calls = @($fp.State.Calls.ToArray()); KitPaths = @($fp.State.KitPaths.ToArray()) }
}
$x = Invoke-Pre @{}
Assert-T 'R7-07a-B-R18-precheck-A-pass-and-source-volume-noted' ($x.R.Pass -and ($x.R.SourceVolume -ceq 'C:\') -and (@($x.R.Notes) -match 'source_volume=C:\\').Count -ge 1 -and (@($x.R.Notes) -ccontains 'shadows_total=2 shadows_on_source=1') -and (@($x.R.Notes) -ccontains 'writers=1')) (@($x.R.Codes) -join ',')
$x = Invoke-Pre @{ NotElevated = 1 }
Assert-T 'R7-07b-B-R18-not-elevated-stops-before-any-cim-or-writer-read' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'ENV_NOT_ELEVATED') -and ($x.Calls.Count -eq 0) -and ((@($x.R.Calls) -join ',') -ceq 'GetEnvironmentFacts'))
$x = Invoke-Pre @{} 'A' @($px, '-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', 'x.ps1')
Assert-T 'R7-07c-B-R18-interactive-start-stops-before-reads' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'LAUNCH_NOT_NONINTERACTIVE') -and ($x.Calls.Count -eq 0))
$x = Invoke-Pre @{ SysDir = 'D:\Windows\system32' } 'A' $goodLaunch 'D:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe'
Assert-T 'R7-07d-B-R22-checks-follow-the-system-volume' ($x.R.Pass -and ($x.R.SourceVolume -ceq 'D:\') -and (@($x.Calls) -ccontains 'GetVolumeName:D:\') -and (@($x.Calls | Where-Object { $_ -like 'GetVolumeName:*' }).Count -eq 1) -and ((Get-SvaSourcePlan 'D:\Windows\system32').Value.Volume -ceq $x.R.SourceVolume))
$x = Invoke-Pre @{ SysDir = '\\srv\share\Windows\system32' }
Assert-T 'R7-07e-B-R22-unplanned-system-dir-stops' ((-not $x.R.Pass) -and (@($x.R.Codes) -ccontains 'SOURCE_SYSDIR_UNEXPECTED') -and ($x.Calls.Count -eq 0))
$x = Invoke-Pre @{ VolUnknown = 1 }
Assert-T 'R7-07f-B-R22-volume-unknown-stops' ((-not $x.R.Pass) -and (@($x.R.Codes) -ccontains 'VOLUME_UNKNOWN') -and (@($x.Calls) -cnotcontains 'GetShadowStorage'))
$x = Invoke-Pre @{ StorageOther = 1 }
Assert-T 'R7-07g-B-R22-storage-of-other-volume-not-accepted' ((-not $x.R.Pass) -and (@($x.R.Codes) -ccontains 'STORAGE_MISSING_WITH_SHADOWS'))
$x = Invoke-Pre @{ WritersJa = 1 }
# r7.2-ja (kept by J-002): the Japanese Writer lines are parsed, so a Japanese 'no error' line passes (was a stop in r7.1).
Assert-T 'R7-07h-r72ja-japanese-writer-line-accepted' ($x.R.Pass) (@($x.R.Codes) -join ',')
$x = Invoke-Pre @{ Gpo = 1 }
Assert-T 'R7-07i-gpo-policy-stops' ((-not $x.R.Pass) -and (@($x.R.Codes) -ccontains 'MACHINE_POLICY_SET_OR_UNKNOWN'))
$x = Invoke-Pre @{} 'C'
# J-005 (S): the four kit files are checked with GetKitFileFacts (was GetFileFacts on the bin); an existing output root keeps the
# destination + admin-folder 'any' checks, now after GetPathChainFacts.
Assert-T 'R7-07j-J005-phase-C-pass-checks-kit-files-and-output' ($x.R.Pass -and (@($x.Calls | Where-Object { $_ -like 'GetKitFileFacts:*' }).Count -eq 4) -and (@($x.Calls | Where-Object { $_ -like 'GetFileFacts:*' }).Count -eq 0) -and (@($x.Calls) -ccontains 'GetPathChainFacts:C:\NIKKE_SRUM_ACQ') -and (@($x.Calls) -ccontains 'GetDestinationFacts:C:\NIKKE_SRUM_ACQ') -and (@($x.Calls) -ccontains 'GetAcqFolderFacts:C:\NIKKE_SRUM_ACQ')) (@($x.R.Codes) -join ',')
# J-005 (S): BIN_FILE_SHA_MISMATCH -> KIT_FILE_SHA_MISMATCH (no prefix); the output-root refusal is unchanged. BIN_FOLDER_UNEXPECTED_CONTENT,
# BIN_DEST_PARENT_UNSAFE_OR_UNKNOWN and BIN_FILE_OWNER have no successor (folder content / parent ACL / owner of the kit are no
# longer conditions; J5-P01 proves they are NOT refusals); replaced by the remaining kit refusals (missing / not local) and an
# unsafe existing root.
$cWrong = @(foreach ($cfg in @(@(@{ ShaBad = 'Start-SrumVssAcquire.ps1' }, 'KIT_FILE_SHA_MISMATCH:Start-SrumVssAcquire.ps1'), @(@{ KitMissing = 'Invoke-SrumVssPrecheck.ps1' }, 'KIT_FILE_MISSING:Invoke-SrumVssPrecheck.ps1'),
            @(@{ KitAttr = 0x1020; KitAttrFile = 'NIKKE-SrumVssAcquire.ps1' }, 'KIT_FILE_NOT_LOCAL:NIKKE-SrumVssAcquire.ps1'), @(@{ OutOwnerUser = 1 }, 'DEST_FOLDER_OWNER_UNEXPECTED'), @(@{ OutDestOwnerUser = 1 }, 'DEST_ROOT_OWNER_NOT_ADMIN'))) {
        $x = Invoke-Pre $cfg[0] 'C'; if ($x.R.Pass -or (@($x.R.Codes) -cnotcontains $cfg[1])) { $cfg[1] + '=' + (@($x.R.Codes) -join '+') } })
Assert-T 'R7-07k-J005-phase-C-kit-and-output-refusals (5 cases)' ($cWrong.Count -eq 0) ($cWrong -join ' ; ')
$x = Invoke-Pre @{} 'X'
Assert-T 'R7-07l-phase-invalid' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'PHASE_INVALID') -and ($x.Calls.Count -eq 0))
# R7-08: Invoke-SvaPrepareFolders with an in-memory fake provider (no real folder is created)
# J-005 note (K): Invoke-SvaPrepareFolders is still shipped in the module (kept for the retired installer, not called by the
# portable kit: J5-E04 / PC09). Its tests below need no installer file, still pass and also exercise Test-SvaPrepPathText /
# Test-SvaPrepTargetFacts, which Invoke-SvaEnsureOutputRoot now uses, so they are kept running (not skipped).
# J-003: the source is the folder the installer runs from (C:\src; the kit's srumb folder in practice, NOT a trust anchor); each
# source is read ONCE (ReadSourceOnce, size cap) and only the verified bytes are written (WriteNewFileBytes); GetFileFacts is used
# for the bin files only (J-REVIEW-01); the fake bin GetFileFacts hashes the bytes that were really written.
function New-FakePrep($Cfg) {
    $st = [pscustomobject]@{ Cfg = $Cfg; Calls = (New-Object System.Collections.Generic.List[string]); Dirs = @{ 'C:\src' = $true }; Files = @{}; Swapped = $false }
    if ($Cfg.ContainsKey('OutExists')) { $st.Dirs['C:\NIKKE_SRUM_ACQ'] = $true }
    if ($Cfg.ContainsKey('BinExists')) { $st.Dirs['C:\NIKKE_SRUM_BIN_R7'] = $true }
    $p = [ordered]@{ State = $st }
    $p.GetAccountFacts = { param($hsid) $st.Calls.Add('GetAccountFacts'); if ($st.Cfg.ContainsKey('AccountThrows')) { throw 'token error' }
        $o = [ordered]@{ ElevatedSid = 'S-1-5-21-1111111111-2222222222-3333333333-1002'; HandoffSid = $hsid; TokenOwnerSid = 'S-1-5-32-544' }
        if ($st.Cfg.ContainsKey('SameAccount')) { $o.ElevatedSid = $hsid }; if ($st.Cfg.ContainsKey('OwnerHandoff')) { $o.TokenOwnerSid = $hsid }
        [pscustomobject]$o }.GetNewClosure()
    $p.GetFileFacts = { param($f) $leaf = [IO.Path]::GetFileName($f); $st.Calls.Add('GetFileFacts:' + $f)
        if ($f.StartsWith('C:\src\')) { return [pscustomobject]@{ Exists = $true; Attributes = 0x20; OwnerSid = $(if ($st.Cfg.ContainsKey('SourceOwnerUser')) { $u } else { 'S-1-5-32-544' }); Rules = $(if ($st.Cfg.ContainsKey('SourceUserWrite')) { @($fileRules + [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 0x2; Inherited = $false }) } else { $fileRules }); Sha256 = $null; HasZoneIdentifier = $st.Cfg.ContainsKey('SourceMotw') } }
        if (-not $st.Files.ContainsKey($f)) { return [pscustomobject]@{ Exists = $false } }
        $sha = Get-SvaSha256OfBytes ([byte[]]$st.Files[$f]); if ($st.Cfg.ContainsKey('CopyBad') -and ($st.Cfg.CopyBad -eq $leaf)) { $sha = ('9' * 64) }
        $mz = $false; if ($st.Cfg.ContainsKey('BinMotw') -and ($st.Cfg.BinMotw -eq $leaf)) { $mz = $true }; if ($st.Cfg.ContainsKey('BinMotwUnknown')) { $mz = $null }
        [pscustomobject]@{ Exists = $true; Attributes = 0x20; OwnerSid = $(if ($st.Cfg.ContainsKey('CopyOwnerUser')) { $u } else { 'S-1-5-32-544' }); Rules = $fileRules; Sha256 = $sha; HasZoneIdentifier = $mz } }.GetNewClosure()
    $p.ReadSourceOnce = { param($f, $max) $leaf = [IO.Path]::GetFileName($f); $st.Calls.Add('ReadSourceOnce:' + $f)
        if ($st.Cfg.ContainsKey('ReadThrows')) { throw 'read error' }
        if ($st.Cfg.ContainsKey('ReadMissing')) { return [pscustomobject]@{ Exists = $false } }
        if ($st.Cfg.ContainsKey('ReadNoBytes')) { return [pscustomobject]@{ Exists = $true; Attributes = 0x20; Bytes = $null } }
        $b = [byte[]]$src4[$leaf]
        if ($st.Cfg.ContainsKey('SourceBad') -and ($st.Cfg.SourceBad -eq $leaf)) { $b = (New-Object Text.UTF8Encoding($false)).GetBytes('tampered') }
        if ($st.Cfg.ContainsKey('SourceTooBig')) { $b = New-Object byte[] ([int]$max + 1) }
        $a = 0x20; if ($st.Cfg.ContainsKey('SourceReparse')) { $a = 0x420 }
        if ($st.Cfg.ContainsKey('SwapAfterRead')) { $st.Swapped = $true }   # the file on disk changes AFTER the one read (SA-22)
        [pscustomobject]@{ Exists = $true; Attributes = $a; Bytes = $b } }.GetNewClosure()
    $p.GetPathChainFacts = { param($path) $st.Calls.Add('GetPathChainFacts:' + $path); $isSrc = ($path -ceq 'C:\src')
        $anc = $(if ($st.Cfg.ContainsKey('ParentUnsafe') -and -not $isSrc) { @([pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @((New-Ace $u 0x10000)) }) } else { @($cRoot) })
        $rp = ($st.Cfg.ContainsKey('ChainReparse') -and -not $isSrc); $fsN = 'NTFS'
        [pscustomobject]@{ Exists = $st.Dirs.ContainsKey($path); ChainReparse = $rp; Ancestors = $anc; DriveType = 'Fixed'; FileSystem = $fsN } }.GetNewClosure()
    $p.GetDestinationFacts = { param($r, $n) $st.Calls.Add('GetDestinationFacts:' + $r); [pscustomobject]@{ Root = $r; RootExists = $true; RootIsPlainChain = $true; RootDriveType = 'Fixed'; RootFileSystem = 'NTFS'; RootLooksCloudSynced = $false; RootOwnerSid = $(if ($st.Cfg.ContainsKey('OutUnsafe')) { $u } else { 'S-1-5-32-544' }); RootWritableByNonAdmin = $false; RootParentChainSafe = $true; AcqFolderExists = $false } }.GetNewClosure()
    $p.NewAcquisitionFolder = { param($root, $name, $hsid) $path = $root + $name; $st.Calls.Add('NewAcquisitionFolder:' + $path); if ($st.Dirs.ContainsKey($path)) { throw 'SVA_ACQ_EXISTS' }; $st.Dirs[$path] = $true; $path }.GetNewClosure()
    $p.GetAcqFolderFacts = { param($path, $hsid) $st.Calls.Add('GetAcqFolderFacts:' + $path)
        $nm = @(foreach ($k in @($st.Files.Keys)) { if ($k.StartsWith($path + '\')) { [IO.Path]::GetFileName($k) } })
        $own = 'S-1-5-32-544'; if ($st.Cfg.ContainsKey('CreatedOwnerUser') -and ($path -like '*BIN*')) { $own = $u }
        [pscustomobject]@{ Exists = $st.Dirs.ContainsKey($path); Attributes = 0x10; OwnerSid = $own; DaclProtected = $true; Rules = $okRules; EntryCount = $nm.Count; HandoffSid = $hsid; Names = $nm } }.GetNewClosure()
    $p.WriteNewFileBytes = { param($to, $bytes) $st.Calls.Add('Write:' + [IO.Path]::GetFileName($to)); if ($st.Cfg.ContainsKey('WriteThrows')) { throw 'write error' }; if ($st.Files.ContainsKey($to)) { throw 'exists' }; $st.Files[$to] = [byte[]]$bytes }.GetNewClosure()
    return [pscustomobject]$p
}
function Invoke-Prep($Cfg, $Over = @{}) {
    $fp = New-FakePrep $Cfg
    $rq = [ordered]@{ Approved = $true; SourceFolder = 'C:\src'; BinFolder = 'C:\NIKKE_SRUM_BIN_R7'; OutputRoot = 'C:\NIKKE_SRUM_ACQ'; HandoffUserSid = $u; ExpectedFiles = $exp4 }
    foreach ($k in $Over.Keys) { $rq[$k] = $Over[$k] }
    $r = Invoke-SvaPrepareFolders ([pscustomobject]$rq) $fp
    return [pscustomobject]@{ R = $r; Calls = @($fp.State.Calls.ToArray()); Copies = @($fp.State.Calls | Where-Object { $_ -like 'Write:*' }).Count; Created = @($fp.State.Calls | Where-Object { $_ -like 'NewAcquisitionFolder:*' }); State = $fp.State }
}
$x = Invoke-Prep @{}
$order = @($x.Calls | ForEach-Object { ($_ -split ':')[0] }) -join '>'
Assert-T 'R7-08a-B-R17-J003-prepare-happy-order-no-source-facts-read' ($x.R.Pass -and ($x.Copies -eq 4) -and ($order -cmatch '^GetAccountFacts>(ReadSourceOnce>){4}GetPathChainFacts>NewAcquisitionFolder>GetAcqFolderFacts>GetPathChainFacts>NewAcquisitionFolder>GetAcqFolderFacts>(Write>GetFileFacts>){4}GetAcqFolderFacts$') -and (@($x.Calls | Where-Object { $_ -like 'GetFileFacts:C:\src\*' }).Count -eq 0) -and (@($x.R.Steps) -ccontains 'BIN_CREATED_OK') -and (@($x.R.Steps) -ccontains 'DEST_CREATED_OK')) ($order + ' / ' + (@($x.R.Codes) -join ','))
Assert-T 'J2-P01-written-bytes-are-the-verified-source-bytes' ((@($names4 | Where-Object { (Get-SvaSha256OfBytes ([byte[]]$x.State.Files['C:\NIKKE_SRUM_BIN_R7\' + $_])) -cne $exp4[$_] }).Count -eq 0) -and (@($x.Calls | Where-Object { $_ -like 'ReadSourceOnce:*' }).Count -eq 4))
$pWrong = @(foreach ($c in @(
            @(@{ BinExists = 1 }, @{}, 'BIN_PREP_TARGET_EXISTS', 0, 1), @(@{ ParentUnsafe = 1 }, @{}, 'DEST_PREP_PARENT_UNSAFE_OR_UNKNOWN', 0, 0), @(@{ ChainReparse = 1 }, @{}, 'DEST_PREP_CHAIN_REPARSE_OR_UNKNOWN', 0, 0),
            @(@{ CreatedOwnerUser = 1 }, @{}, 'BIN_FOLDER_OWNER_UNEXPECTED', 0, 2), @(@{ SourceBad = 'Test-SrumVssHandoff.ps1' }, @{}, 'PREP_SOURCE_SHA_MISMATCH:Test-SrumVssHandoff.ps1', 0, 0),
            @(@{ CopyBad = 'Start-SrumVssAcquire.ps1' }, @{}, 'BIN_FILE_SHA_MISMATCH:Start-SrumVssAcquire.ps1', 2, 2), @(@{ CopyOwnerUser = 1 }, @{}, 'BIN_FILE_OWNER:NIKKE-SrumVssAcquire.ps1', 1, 2),
            @(@{ OutExists = 1; OutUnsafe = 1 }, @{}, 'DEST_ROOT_OWNER_NOT_ADMIN', 0, 0), @(@{}, @{ Approved = $false }, 'PREP_NOT_APPROVED', 0, 0), @(@{}, @{ BinFolder = 'C:\a\b' }, 'BIN_PREP_PATH_INVALID', 0, 0),
            @(@{}, @{ BinFolder = 'C:\NIKKE_SRUM_ACQ' }, 'PREP_BIN_EQUALS_DEST', 0, 0), @(@{}, @{ HandoffUserSid = 'x' }, 'PREP_HANDOFF_SID_INVALID', 0, 0))) {
        $x = Invoke-Prep $c[0] $c[1]
        if ($x.R.Pass -or (@($x.R.Codes) -cnotcontains $c[2]) -or ($x.Copies -ne $c[3]) -or (@($x.Created).Count -ne $c[4])) { $c[2] + '=' + (@($x.R.Codes) -join '+') + '/copies=' + $x.Copies + '/created=' + @($x.Created).Count } })
Assert-T 'R7-08b-B-R17-prepare-refusals-stop-before-further-writes (12 cases)' ($pWrong.Count -eq 0) ($pWrong -join ' ; ')
$x = Invoke-Prep @{ OutExists = 1 }
Assert-T 'R7-08c-B-R17-existing-output-root-reused-only-if-safe-never-recreated' ($x.R.Pass -and (@($x.Created).Count -eq 1) -and (@($x.Created)[0] -ceq 'NewAcquisitionFolder:C:\NIKKE_SRUM_BIN_R7') -and (@($x.R.Steps) -ccontains 'DEST_EXISTING_OK'))
# J-003 preparation refusals: account facts, source read, bin MOTW, request shape. Nothing created / written before the stage that fails.
$jWrong = @(foreach ($c in @(
            @(@{ AccountThrows = 1 }, @{}, 'PREP_ACCOUNT_FACTS_INVALID', 0, 0), @(@{ SameAccount = 1; OwnerHandoff = 1 }, @{}, 'PREP_ACCOUNT_TOKEN_OWNER_UNSAFE', 0, 0), @(@{ SourceTooBig = 1 }, @{}, 'PREP_SOURCE_READ_INVALID:NIKKE-SrumVssAcquire.ps1', 0, 0),
            @(@{ SourceReparse = 1 }, @{}, 'PREP_SOURCE_FILE_ATTRIBUTES:NIKKE-SrumVssAcquire.ps1', 0, 0), @(@{ BinMotw = 'Test-SrumVssHandoff.ps1' }, @{}, 'BIN_FILE_MOTW_PRESENT:Test-SrumVssHandoff.ps1', 3, 2),
            @(@{ BinMotwUnknown = 1 }, @{}, 'BIN_FILE_MOTW_UNKNOWN:NIKKE-SrumVssAcquire.ps1', 1, 2), @(@{}, @{ SourceFolder = 'C:\NIKKE_SRUM_BIN_R7' }, 'PREP_SOURCE_EQUALS_BIN', 0, 0),
            @(@{}, @{ SourceFolder = 'C:\NIKKE_SRUM_BIN_R7\sub' }, 'PREP_SOURCE_EQUALS_BIN', 0, 0), @(@{}, @{ SourceFolder = 'C:\NIKKE_SRUM_ACQ\x' }, 'PREP_SOURCE_EQUALS_DEST', 0, 0),
            @(@{}, @{ SourceFolder = '\\srv\share\src' }, 'PREP_SOURCE_PATH_INVALID', 0, 0))) {
        $x = Invoke-Prep $c[0] $c[1]
        if ($x.R.Pass -or (@($x.R.Codes) -cnotcontains $c[2]) -or ($x.Copies -ne $c[3]) -or (@($x.Created).Count -ne $c[4])) { $c[2] + '=' + (@($x.R.Codes) -join '+') + '/copies=' + $x.Copies + '/created=' + @($x.Created).Count } })
Assert-T 'J3-P02-prepare-refusals (10 cases)' ($jWrong.Count -eq 0) ($jWrong -join ' ; ')
# J3-R01 / J3-R04: a same-account elevation and a kit folder owned / writable by the daily account are NOT stops any more (owner
# policy 2026-12-04); the placed bytes are still exactly the verified ones.
$x = Invoke-Prep @{ SameAccount = 1 }
Assert-T 'J3-P01-same-account-preparation-passes' ($x.R.Pass -and ($x.Copies -eq 4)) (@($x.R.Codes) -join ',')
$x = Invoke-Prep @{} @{ SourceFolder = 'C:\Users\daily\Downloads\NIKKE_kit\srumb' }
Assert-T 'J3-P06-kit-folder-source-accepted-bytes-verified' ($x.R.Pass -and ($x.Copies -eq 4) -and (@($names4 | Where-Object { (Get-SvaSha256OfBytes ([byte[]]$x.State.Files['C:\NIKKE_SRUM_BIN_R7\' + $_])) -cne $exp4[$_] }).Count -eq 0)) (@($x.R.Codes) -join ',')
$x = Invoke-Prep @{ SwapAfterRead = 1 }
Assert-T 'J2-P03-SA22-change-after-the-one-read-is-not-written' ($x.R.Pass -and $x.State.Swapped -and (@($x.Calls | Where-Object { $_ -like 'ReadSourceOnce:*' }).Count -eq 4) -and (@($names4 | Where-Object { (Get-SvaSha256OfBytes ([byte[]]$x.State.Files['C:\NIKKE_SRUM_BIN_R7\' + $_])) -cne $exp4[$_] }).Count -eq 0))
$x = Invoke-Prep @{ SourceMotw = 1 }
# R1 CT-05 / J-003: the source facts are no longer read at all, so a source MOTW cannot be a stop (the bin side without a stream is
# shown with real files in J2-R03)
Assert-T 'J2-P04-SA33-source-motw-is-not-a-stop' ($x.R.Pass -and ($x.Copies -eq 4) -and (@($x.R.Codes).Count -eq 0))
# R1 CT-06 / J-003: further preparation refusals (reads / writes / request shape)
$kWrong = @(foreach ($c in @(
            @(@{ ReadThrows = 1 }, @{}, 'PREP_SOURCE_READ_FAILED:NIKKE-SrumVssAcquire.ps1', 0, 0), @(@{ ReadMissing = 1 }, @{}, 'PREP_SOURCE_FILE_MISSING:NIKKE-SrumVssAcquire.ps1', 0, 0),
            @(@{ ReadNoBytes = 1 }, @{}, 'PREP_SOURCE_READ_INVALID:NIKKE-SrumVssAcquire.ps1', 0, 0), @(@{ WriteThrows = 1 }, @{}, 'BIN_WRITE_FAILED:NIKKE-SrumVssAcquire.ps1', 1, 2),
            @(@{}, @{ SourceFolder = 'C:\NIKKE_SRUM_ACQ' }, 'PREP_SOURCE_EQUALS_DEST', 0, 0))) {
        $x = Invoke-Prep $c[0] $c[1]
        if ($x.R.Pass -or (@($x.R.Codes) -cnotcontains $c[2]) -or ($x.Copies -ne $c[3]) -or (@($x.Created).Count -ne $c[4])) { $c[2] + '=' + (@($x.R.Codes) -join '+') + '/copies=' + $x.Copies + '/created=' + @($x.Created).Count } })
Assert-T 'J3-P05-more-prepare-refusals (5 cases)' ($kWrong.Count -eq 0) ($kWrong -join ' ; ')
# R3-01: the installer's exit-4 rule (taken verbatim from Install-SrumBBin.ps1) on real call lists of the preparation.
# J-005 RETIRED (R): Install-SrumBBin.ps1 is not in the kit any more (copy in cand\retired, not run). The J-005 successor of the
# "something was created" signal is Invoke-SvaEnsureOutputRoot's Created flag (J5-EN*).
Skip-Retired 'J2-P07-R3-01-installer-exit4-rule-on-real-call-lists'
# R7-09/10: manifest integrity (B-R19) and HOLD (B-R20) at the facts level
function With-H2($kv) { $h = @{}; foreach ($k in $hb.Keys) { $h[$k] = $hb[$k] }; foreach ($k in $kv.Keys) { $h[$k] = $kv[$k] }; return $h }
$mfV = { param($n, $v, $s) [pscustomobject]@{ Name = $n; Verdict = $v; Sha256 = $s } }
$h10 = [ordered]@{
    'files_missing' = @(@{ ManifestFiles = $null }, 'HANDOFF_MANIFEST_FILES')
    'files_dup_case' = @(@{ ManifestFiles = @((& $mfV 'SRUDB.dat' 'verified' ('1' * 64)), (& $mfV 'SRU.log' 'verified' ('2' * 64)), (& $mfV 'srudb.dat' 'copy_failed' $null)) }, 'HANDOFF_MANIFEST_DUPLICATE')
    'files_extra_verified' = @(@{ ManifestFiles = @((& $mfV 'SRUDB.dat' 'verified' ('1' * 64)), (& $mfV 'SRU.log' 'verified' ('2' * 64)), (& $mfV 'SRU.chk' 'verified' ('3' * 64))) }, 'HANDOFF_MANIFEST_HASHLIST_MISMATCH')
    'files_sha_differs' = @(@{ ManifestFiles = @((& $mfV 'SRUDB.dat' 'verified' ('1' * 64)), (& $mfV 'SRU.log' 'verified' ('7' * 64))) }, 'HANDOFF_MANIFEST_HASHLIST_MISMATCH')
    'files_one_missing' = @(@{ ManifestFiles = @((& $mfV 'SRUDB.dat' 'verified' ('1' * 64))) }, 'HANDOFF_MANIFEST_HASHLIST_MISMATCH')
    'complete_with_unverified' = @(@{ ManifestFiles = @((& $mfV 'SRUDB.dat' 'verified' ('1' * 64)), (& $mfV 'SRU.log' 'verified' ('2' * 64)), (& $mfV 'SRU.chk' 'copy_failed' $null)) }, 'HANDOFF_MANIFEST_STATUS_INCONSISTENT')
    'partial_all_verified' = @(@{ ManifestStatus = 'PARTIAL' }, 'HANDOFF_MANIFEST_STATUS_INCONSISTENT')
    'verdict_unknown' = @(@{ ManifestFiles = @((& $mfV 'SRUDB.dat' 'verified' ('1' * 64)), (& $mfV 'SRU.log' 'maybe' ('2' * 64))) }, 'HANDOFF_MANIFEST_FILES')
    'verified_without_sha' = @(@{ ManifestFiles = @((& $mfV 'SRUDB.dat' 'verified' ('1' * 64)), (& $mfV 'SRU.log' 'verified' $null)) }, 'HANDOFF_MANIFEST_FILES')
    'name_not_allowed' = @(@{ ManifestFiles = @((& $mfV 'SRUDB.dat' 'verified' ('1' * 64)), (& $mfV 'SRU.log' 'verified' ('2' * 64)), (& $mfV 'notes.txt' 'copy_failed' $null)) }, 'HANDOFF_MANIFEST_FILES')
    'side_fields_missing' = @(@{ ManifestSideEffect = $null }, 'HANDOFF_MANIFEST_FIELDS')
    'unidentified_string' = @(@{ ManifestUnidentifiedNew = '0' }, 'HANDOFF_MANIFEST_FIELDS')
    'side_inconsistent' = @(@{ ManifestSideEffect = 'NONE_OBSERVED'; ManifestPreexisting = 'false' }, 'HANDOFF_MANIFEST_INCONSISTENT')
    'hold_vanished' = @(@{ ManifestSideEffect = 'PREEXISTING_SHADOW_VANISHED'; ManifestPreexisting = 'false' }, 'HOLD_OWNER_REVIEW')
    'hold_own_may_remain' = @(@{ ManifestSideEffect = 'OWN_SHADOW_MAY_REMAIN'; ManifestCleanup = 'failed' }, 'HOLD_OWNER_REVIEW')
    'hold_unidentified' = @(@{ ManifestSideEffect = 'UNIDENTIFIED_NEW_SHADOW_LISTED'; ManifestUnidentifiedNew = 1 }, 'HOLD_OWNER_REVIEW')
    'hold_unknown_list' = @(@{ ManifestSideEffect = 'NEW_SHADOW_STATE_UNKNOWN'; ManifestUnidentifiedNew = $null }, 'HOLD_OWNER_REVIEW')
    'hold_partial' = @(@{ ManifestStatus = 'PARTIAL'; ManifestFiles = @($hb.ManifestFiles) + (& $mfV 'SRU.chk' 'copy_failed' $null); ManifestSideEffect = 'PREEXISTING_STATE_UNKNOWN'; ManifestPreexisting = 'unknown' }, 'HOLD_OWNER_REVIEW') }
$w10 = @(foreach ($k in $h10.Keys) { $g = & $hf (With-H2 $h10[$k][0]); if ($g -cne $h10[$k][1]) { $k + '=' + $g } })
Assert-T ('R7-09-B-R19-B-R20-manifest-integrity-and-hold (' + $h10.Count + ' cases)') ($w10.Count -eq 0) ($w10 -join ' ; ')
Assert-T 'R7-10-B-R19-ok-and-partial-still-ok' (((& $hf $hb) -ceq 'OK') -and ((& $hf $hbP) -ceq 'OK_PARTIAL'))
# R7-11: HOLD through the real record of an orchestrated run (Get-SvaNextStep and the hand-off agree)
$holdW = @(foreach ($cfg in @(@{ VanishPreAfterCreate = 1 }, @{ RemoveThrows = 1 }, @{ ForeignNewShadow = 1 })) { $c = Invoke-Case $cfg; $g = Get-SvaHandoffReport $c.R.AcqFolder; if (($g.Code -cne 'HOLD_OWNER_REVIEW') -or ((Get-SvaNextStep $c.R) -cne 'HOLD_OWNER_REVIEW') -or ($g.AcquisitionStatus -cne 'COMPLETE')) { ($cfg.Keys -join '') + '=' + $g.Code } })
Assert-T 'R7-11-B-R20-hold-record-never-ok-through-handoff' ($holdW.Count -eq 0) ($holdW -join ',')
$c = Invoke-Case @{}; $g = Get-SvaHandoffReport $c.R.AcqFolder
Assert-T 'R7-11b-real-manifest-format-ok-with-protection-reported' (($g.Code -ceq 'OK') -and ($g.AcquisitionStatus -ceq 'COMPLETE') -and (@('user_modifiable', 'unknown') -ccontains $g.Protection))
# R7-12: B-R21 order: a dangerous attribute is found before any record content is read
$c = Invoke-Case @{}; $ro = $c.R.AcqFolder
[IO.File]::WriteAllText([IO.Path]::Combine($ro, 'acquisition_manifest.json'), '{ this is not json', (New-Object Text.UTF8Encoding($false)))
[IO.File]::SetAttributes([IO.Path]::Combine($ro, 'srum_files', 'SRUDB.dat'), [IO.FileAttributes]::Offline)
$g1 = Test-SvaHandoffFolder $ro
[IO.File]::SetAttributes([IO.Path]::Combine($ro, 'srum_files', 'SRUDB.dat'), [IO.FileAttributes]::Normal)
$g2 = Test-SvaHandoffFolder $ro
Assert-T 'R7-12-B-R21-offline-found-before-reading-records' (($g1 -ceq 'HANDOFF_OFFLINE_OR_PLACEHOLDER') -and (@('HANDOFF_READ_ERROR', 'HANDOFF_MANIFEST_SCHEMA') -ccontains $g2)) ("$g1 / $g2")
$c = Invoke-Case @{}; $jsrc = $c.R.AcqFolder; $jy = [IO.Path]::Combine($area, 'acq_with_junction_srum_files'); [void][IO.Directory]::CreateDirectory($jy)
foreach ($n in 'acquisition_manifest.json', 'acquisition_sha256.txt') { [IO.File]::Copy([IO.Path]::Combine($jsrc, $n), [IO.Path]::Combine($jy, $n)) }
$jl = [IO.Path]::Combine($jy, 'srum_files'); $null = & ([IO.Path]::Combine([Environment]::SystemDirectory, 'cmd.exe')) /d /c mklink /J "$jl" ([IO.Path]::Combine($jsrc, 'srum_files'))
if ([IO.Directory]::Exists($jl)) { Assert-T 'R7-12b-B-R21-srum_files-junction-refused' ((Test-SvaHandoffFolder $jy) -ceq 'HANDOFF_REPARSE'); [IO.Directory]::Delete($jl, $false) } else { Assert-T 'R7-12b-B-R21-srum_files-junction-refused (junction not created)' $false }
$rf = $fns['Get-SvaHandoffReport'].Extent.Text
$iChain = $rf.IndexOf('foreach ($d in $chain)'); $iList = $rf.IndexOf('$acqDi.GetFileSystemInfos()'); $iSrum = $rf.IndexOf("`$byName['srum_files'].GetFileSystemInfos()"); $iRead = $rf.IndexOf('ReadAllBytes'); $iHash = $rf.IndexOf('Get-SvaSha256OfFile')
Assert-T 'R7-13-B-R21-B-R19-static-order-and-single-read' (($iChain -gt 0) -and ($iList -gt $iChain) -and ($iSrum -gt $iList) -and ($iRead -gt $iSrum) -and ($iHash -gt $iRead) -and ([regex]::Matches($rf, 'ReadAllBytes').Count -eq 2) -and ($rf -cmatch 'ComputeHash\(\$hlBytes\)') -and ($rf -cmatch 'GetString\(\$hlBytes\)') -and ($rf -cnotmatch 'ReadAllText') -and ($rf -cnotmatch 'Get-SvaSha256OfFile \$hlPath'))
Assert-T 'R7-14-no-retry-and-delete-only-own-kept' ((([regex]::Matches($fns['Invoke-SvaAcquisition'].Extent.Text, '\$Provider\.CreateShadow')).Count -eq 1) -and (([regex]::Matches($fns['Invoke-SvaAcquisition'].Extent.Text, 'Provider\.RemoveShadow')).Count -eq 1) -and ($fns['Invoke-SvaPrecheck'].Extent.Text -cnotmatch 'CreateShadow|RemoveShadow|NewAcquisitionFolder|CopyFile') -and ($fns['Invoke-SvaPrepareFolders'].Extent.Text -cnotmatch 'CreateShadow|RemoveShadow|Delete|Remove-'))

# R7-15 (R7-C03): record protection over EVERY element + the parent chain; unreadable never counts as protected
$pAdm = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @([pscustomobject]@{ Sid = 'S-1-5-18'; Allow = $true; Rights = 2032127 }, [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 1179817 }) }
$pUsrOwn = [pscustomobject]@{ OwnerSid = $u; Rules = @($pAdm.Rules) }
$pUsrW = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @([pscustomobject]@{ Sid = $u; Allow = $true; Rights = 0x2 }) }
$pBad = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @([pscustomobject]@{ Sid = $u; Allow = 'yes'; Rights = 1 }) }
$pc15 = [ordered]@{ 'all_admin' = @(@($pAdm, $pAdm, $pAdm, $pAdm, $pAdm), $true, 'admin_only'); 'one_file_user_owned' = @(@($pAdm, $pAdm, $pAdm, $pAdm, $pUsrOwn), $true, 'user_modifiable')
    'one_record_user_writable' = @(@($pAdm, $pAdm, $pUsrW, $pAdm), $true, 'user_modifiable'); 'parent_unsafe' = @(@($pAdm, $pAdm), $false, 'user_modifiable')
    'one_unreadable' = @(@($pAdm, $null, $pAdm), $true, 'unknown'); 'parent_unknown' = @(@($pAdm, $pAdm), $null, 'unknown'); 'malformed_rule' = @(@($pAdm, $pBad), $true, 'unknown')
    'no_items' = @(@(), $true, 'unknown'); 'unreadable_and_user' = @(@($null, $pUsrOwn), $true, 'user_modifiable'); 'parent_string' = @(@($pAdm), 'True', 'unknown') }
$w15 = @(foreach ($k in $pc15.Keys) { $g = Get-SvaRecordProtection $pc15[$k][0] $pc15[$k][1]; if ($g -cne $pc15[$k][2]) { $k + '=' + $g } })
Assert-T ('R7-15-R7-C03-record-protection-every-element-and-parents (' + $pc15.Count + ' cases)') ($w15.Count -eq 0) ($w15 -join ',')
$rp = $fns['Get-SvaHandoffReport'].Extent.Text
Assert-T 'R7-15b-R7-C03-report-reads-records-and-each-file-and-parents' (($rp -cmatch "\`$byName\['acquisition_manifest\.json'\], \`$byName\['acquisition_sha256\.txt'\]\) \+ \`$srum\)") -and ($rp -cmatch 'Test-SvaAncestorAclSafe') -and ($rp -cmatch 'Get-SvaRecordProtection'))

# ======================= r7.1 (B-R23 / B-R24 / B-R25) =======================
# R71-01 (B-R23): partial acquisition -> what stays in srum_files -> what the acquisition guidance and the hand-off check say.
# The hand-off refusal is NOT relaxed; nothing written is deleted / moved / repaired (the same bytes are still there afterwards).
$b23 = [ordered]@{
    'open_fails_before_copy_no_file'  = @(@{ OpenFails = @('SRU.chk') }, 'SRU.chk', 'copy_failed', $false, 'HANDOFF_PARTIAL', 'OK_PARTIAL')
    'copy_fails_part_way_file_kept'   = @(@{ ReadFailsMid = @('SRU.log') }, 'SRU.log', 'copy_failed', $true, 'HANDOFF_PARTIAL', 'HANDOFF_FILE_SET_MISMATCH')
    'hash_mismatch_after_copy_kept'   = @(@{ TamperAfterCopy = @('SRU.chk') }, 'SRU.chk', 'hash_mismatch', $true, 'HANDOFF_PARTIAL', 'HANDOFF_FILE_SET_MISMATCH')
    'srudb_open_fails_no_verified_db' = @(@{ OpenFails = @('SRUDB.dat') }, 'SRUDB.dat', 'copy_failed', $false, 'NO_HANDOFF', 'HANDOFF_NO_SRUDB')
    'srudb_part_way_no_verified_db'   = @(@{ ReadFailsMid = @('SRUDB.dat') }, 'SRUDB.dat', 'copy_failed', $true, 'NO_HANDOFF', 'HANDOFF_FILE_SET_MISMATCH') }
$w23 = New-Object System.Collections.Generic.List[string]
foreach ($k in $b23.Keys) {
    $cs = $b23[$k]; $c = Invoke-Case $cs[0]; $r = $c.R
    $fp = [IO.Path]::Combine([string]$r.AcqFolder, 'srum_files', $cs[1])
    $vd = @($r.Manifest.files | Where-Object { $_.name -ceq $cs[1] } | ForEach-Object { $_.verdict })
    $exists = [IO.File]::Exists($fp); $before = $null; if ($exists) { $before = Get-SvaSha256OfFile $fp }
    $ns23 = Get-SvaNextStep $r; $g = Get-SvaHandoffReport ([string]$r.AcqFolder)
    $after = $null; if ([IO.File]::Exists($fp)) { $after = Get-SvaSha256OfFile $fp }
    $ok = ($r.RecordStatus -ceq 'complete') -and ($vd.Count -eq 1) -and ($vd[0] -ceq $cs[2]) -and ($exists -eq $cs[3]) -and ($ns23 -ceq $cs[4]) -and ($g.Code -ceq $cs[5]) -and ($before -ceq $after)
    if ($cs[4] -ceq 'HANDOFF_PARTIAL') { $ok = $ok -and ($r.Status -ceq 'PARTIAL') -and ($r.Manifest.acquisition_status -ceq 'PARTIAL') }
    if ($cs[5] -ceq 'OK_PARTIAL') { $ok = $ok -and ($g.AcquisitionStatus -ceq 'PARTIAL') } else { $ok = $ok -and ($null -eq $g.AcquisitionStatus) }
    if ($k -ceq 'copy_fails_part_way_file_kept') { $ok = $ok -and ((New-Object IO.FileInfo($fp)).Length -eq 4) }
    if (-not $ok) { $w23.Add($k + '=' + $r.Status + '/' + ($vd -join '|') + '/exists=' + $exists + '/' + $ns23 + '/' + $g.Code) }
}
Assert-T ('R71-01-B-R23-partial-acquisition-vs-handoff (' + $b23.Count + ' cases; refusal kept, files untouched)') ($w23.Count -eq 0) ($w23 -join ' ; ')
$startText = [IO.File]::ReadAllText([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'Start-SrumVssAcquire.ps1'))
$pl = @($startText.Split("`n") | Where-Object { $_ -cmatch "^\s*'HANDOFF_PARTIAL' \{" })
Assert-T 'R71-02-B-R23-partial-guidance-does-not-promise-a-pass' (($pl.Count -eq 1) -and ($pl[0] -cmatch 'Passing is NOT guaranteed') -and ($pl[0] -cmatch 'HANDOFF=HANDOFF_FILE_SET_MISMATCH') -and ($pl[0] -cmatch 'Do not delete, move or repair') -and ($pl[0] -cnotmatch '\(expect HANDOFF=OK_PARTIAL'))

# R71-03 (B-R24): only a non-negative [int] is a count of unidentified new shadows
$se24 = [ordered]@{ 'minus_one' = @(([int]-1), 'NEW_SHADOW_STATE_UNKNOWN'); 'int_min' = @([int]::MinValue, 'NEW_SHADOW_STATE_UNKNOWN'); 'null' = @($null, 'NEW_SHADOW_STATE_UNKNOWN')
    'string_zero' = @('0', 'NEW_SHADOW_STATE_UNKNOWN'); 'long_zero' = @([long]0, 'NEW_SHADOW_STATE_UNKNOWN'); 'double_zero' = @([double]0, 'NEW_SHADOW_STATE_UNKNOWN'); 'bool_false' = @($false, 'NEW_SHADOW_STATE_UNKNOWN')
    'zero' = @(([int]0), 'NONE_OBSERVED'); 'two' = @(([int]2), 'UNIDENTIFIED_NEW_SHADOW_LISTED') }
$w24 = @(foreach ($k in $se24.Keys) { $g = Get-SvaSideEffectCode 'deleted' 'true' $se24[$k][0]; if ($g -cne $se24[$k][1]) { $k + '=' + $g } })
$neg = Get-SvaSideEffectCode 'failed' 'true' ([int]-1); $negC = Get-SvaSideEffectCode 'creation_unknown' 'true' ([int]-1)
Assert-T ('R71-03-B-R24-side-effect-count-non-negative-int-only (' + $se24.Count + ' cases)') (($w24.Count -eq 0) -and ($neg -cne 'NONE_OBSERVED') -and ($negC -ceq 'CREATE_RESULT_UNKNOWN')) (($w24 -join ',') + " / $neg / $negC")
$h24 = [ordered]@{ 'neg_claims_none' = @(@{ ManifestUnidentifiedNew = ([int]-1) }, 'HANDOFF_MANIFEST_FIELDS'); 'neg_claims_unknown' = @(@{ ManifestUnidentifiedNew = ([int]-1); ManifestSideEffect = 'NEW_SHADOW_STATE_UNKNOWN' }, 'HANDOFF_MANIFEST_FIELDS')
    'int_min' = @(@{ ManifestUnidentifiedNew = [int]::MinValue }, 'HANDOFF_MANIFEST_FIELDS'); 'zero_ok' = @(@{ ManifestUnidentifiedNew = ([int]0) }, 'OK'); 'null_hold' = @(@{ ManifestUnidentifiedNew = $null; ManifestSideEffect = 'NEW_SHADOW_STATE_UNKNOWN' }, 'HOLD_OWNER_REVIEW') }
$w24h = @(foreach ($k in $h24.Keys) { $g = & $hf (With-H2 $h24[$k][0]); if ($g -cne $h24[$k][1]) { $k + '=' + $g } })
Assert-T ('R71-04-B-R24-handoff-negative-count-is-malformed (' + $h24.Count + ' cases)') ($w24h.Count -eq 0) ($w24h -join ',')
$c = Invoke-Case @{}; $mp = [IO.Path]::Combine($c.R.AcqFolder, 'acquisition_manifest.json'); $mt = [IO.File]::ReadAllText($mp)
$mt2 = [regex]::Replace($mt, '("unidentified_new_shadow_count":\s*)0', '${1}-1'); [IO.File]::WriteAllText($mp, $mt2, (New-Object Text.UTF8Encoding($false)))
$g24 = Get-SvaHandoffReport $c.R.AcqFolder
Assert-T 'R71-05-B-R24-real-record-with-negative-count-refused' (($c.R.SideEffect -ceq 'NONE_OBSERVED') -and ($c.R.Manifest.unidentified_new_shadow_count -eq 0) -and ($mt2 -cne $mt) -and ($g24.Code -ceq 'HANDOFF_MANIFEST_FIELDS') -and ($null -eq $g24.AcquisitionStatus)) $g24.Code

# R71-06 (B-R25): missing / empty / malformed ACL rules are never protection; user_modifiable > unknown > admin_only
$pEmpty = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @() }
$pNoRules = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544' }
$pNullRules = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = $null }
$pNullEntry = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @($null) }
$pHashEmpty = @{ OwnerSid = 'S-1-5-32-544'; Rules = @() }
$pEveryone = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @([pscustomobject]@{ Sid = 'S-1-1-0'; Allow = $true; Rights = 2032127 }) }
$pc25 = [ordered]@{ 'empty_dacl' = @(@($pAdm, $pEmpty, $pAdm, $pAdm), $true, 'unknown'); 'rules_missing' = @(@($pAdm, $pNoRules), $true, 'unknown')
    'rules_null' = @(@($pAdm, $pNullRules), $true, 'unknown'); 'rules_null_entry' = @(@($pAdm, $pNullEntry), $true, 'unknown'); 'hashtable_empty_rules' = @(@($pHashEmpty), $true, 'unknown')
    'only_empty_items' = @(@($pEmpty, $pEmpty), $true, 'unknown'); 'null_dacl_as_everyone_allow_all' = @(@($pAdm, $pEveryone), $true, 'user_modifiable')
    'empty_then_user_writable' = @(@($pEmpty, $pUsrW), $true, 'user_modifiable'); 'empty_and_parent_unsafe' = @(@($pEmpty, $pAdm), $false, 'user_modifiable')
    'empty_and_parent_unknown' = @(@($pEmpty, $pAdm), $null, 'unknown'); 'all_admin_still_admin_only' = @(@($pAdm, $pAdm, $pAdm, $pAdm), $true, 'admin_only') }
$w25 = @(foreach ($k in $pc25.Keys) { $g = Get-SvaRecordProtection $pc25[$k][0] $pc25[$k][1]; if ($g -cne $pc25[$k][2]) { $k + '=' + $g } })
$wEmpty = Test-SvaAclWritableByNonAdmin @(); $wNull = Test-SvaAclWritableByNonAdmin $null
Assert-T ('R71-06-B-R25-record-protection-needs-rules (' + $pc25.Count + ' cases)') (($w25.Count -eq 0) -and ($null -eq $wEmpty) -and ($null -eq $wNull)) (($w25 -join ',') + " / empty=$wEmpty null=$wNull")
$wR715 = @(foreach ($k in $pc15.Keys) { $g = Get-SvaRecordProtection $pc15[$k][0] $pc15[$k][1]; if ($g -cne $pc15[$k][2]) { $k } })
Assert-T 'R71-07-B-R25-r7-15-expectations-unchanged-incl-unreadable-and-user' (($wR715.Count -eq 0) -and ((Get-SvaRecordProtection @($null, $pUsrOwn) $true) -ceq 'user_modifiable') -and ((Get-SvaRecordProtection @($pEmpty, $pUsrOwn) $null) -ceq 'user_modifiable'))
$dEmpty = Test-SvaDestinationFacts (With-D 'RootWritableByNonAdmin' (Test-SvaAclWritableByNonAdmin @()))
Assert-T 'R71-08-B-R25-empty-root-acl-refused-as-unknown' ($dEmpty -ceq 'DEST_ROOT_USER_WRITABLE_OR_UNKNOWN') $dEmpty

Write-Output ('INFO synthetic area kept: area\' + (Split-Path -Leaf $area))
# ---------------- J2: J-002 candidate (R7-C01 / SA-19 / SA-22 / SA-33 / SA-34) ----------------
$eS = 'S-1-5-21-1111111111-2222222222-3333333333-1002'
# J3-U01 (J3-R01): both UAC forms pass; only unreadable / malformed SIDs stop (replaces J2-U01; J2-U02 / J2-U03 / J2-U05 tested
# functions that J-003 removed: Get-SvaAdminMembership, Test-SvaCompileTempFacts, Test-SvaSetupFolderFacts)
function New-Acc($kv) { $o = [ordered]@{ ElevatedSid = $eS; HandoffSid = $u; TokenOwnerSid = 'S-1-5-32-544' }; foreach ($k in $kv.Keys) { $o[$k] = $kv[$k] }; [pscustomobject]$o }
$accCases = [ordered]@{ 'other_admin' = @(@{}, ''); 'same_account' = @(@{ ElevatedSid = $u }, ''); 'builtin_admin_500' = @(@{ ElevatedSid = 'S-1-5-21-1111111111-2222222222-3333333333-500' }, '')
    'elevated_system' = @(@{ ElevatedSid = 'S-1-5-18' }, 'ACCOUNT_FACTS_INVALID'); 'elevated_null' = @(@{ ElevatedSid = $null }, 'ACCOUNT_FACTS_INVALID'); 'handoff_bad' = @(@{ HandoffSid = 'x' }, 'ACCOUNT_FACTS_INVALID')
    'handoff_azuread' = @(@{ HandoffSid = 'S-1-12-1-1111111111-2222222222-3333333333-4444444444' }, 'ACCOUNT_FACTS_INVALID'); 'elevated_number' = @(@{ ElevatedSid = 5 }, 'ACCOUNT_FACTS_INVALID')
    'owner_other_admin_self_rid500' = @(@{ ElevatedSid = 'S-1-5-21-1111111111-2222222222-3333333333-500'; TokenOwnerSid = 'S-1-5-21-1111111111-2222222222-3333333333-500' }, '')
    'owner_same_account_user' = @(@{ ElevatedSid = $u; TokenOwnerSid = $u }, 'ACCOUNT_TOKEN_OWNER_UNSAFE'); 'owner_handoff_other_elevated' = @(@{ TokenOwnerSid = $u }, 'ACCOUNT_TOKEN_OWNER_UNSAFE')
    'owner_third_user' = @(@{ TokenOwnerSid = 'S-1-5-21-1111111111-2222222222-3333333333-1777' }, 'ACCOUNT_TOKEN_OWNER_UNSAFE'); 'owner_null' = @(@{ TokenOwnerSid = $null }, 'ACCOUNT_TOKEN_OWNER_UNSAFE')
    'owner_system' = @(@{ TokenOwnerSid = 'S-1-5-18' }, 'ACCOUNT_TOKEN_OWNER_UNSAFE') }
$w2 = @(foreach ($k in $accCases.Keys) { $g = @(Test-SvaAccountFacts (New-Acc $accCases[$k][0])) -join ','; if ($g -cne $accCases[$k][1]) { $k + '=' + $g } })
Assert-T ('J3-U01-account-facts-both-uac-forms-and-token-owner (' + $accCases.Count + ' cases)') ($w2.Count -eq 0) ($w2 -join ' ; ')
$cn = @(Get-SvaClrOverrideNames @('COR_ENABLE_PROFILING', 'cor_profiler', 'COR_PROFILER_PATH', 'COR_PROFILER_PATH_64', 'COMPLUS_ZapDisable', 'APPDOMAIN_MANAGER_ASM', 'appdomain_manager_type', 'DOTNET_EnableEventPipe', 'DOTNET_CLI_TELEMETRY_OPTOUT', 'CORECLR_PROFILER', 'PATH', 'TEMP', 'TMP', 'PSModulePath', 'COR_PROFILERX', 'XCOMPLUS_A', 5, $null)) -join ','
Assert-T 'J3-U04-WR3-01-PB3-04-clr-override-names-framework-only' ($cn -ceq 'COR_ENABLE_PROFILING,cor_profiler,COR_PROFILER_PATH,COR_PROFILER_PATH_64,COMPLUS_ZapDisable,APPDOMAIN_MANAGER_ASM,appdomain_manager_type') $cn
# J3-E01 (PB3-01 / PB3-02; a real process always has variables, so an empty name list is unknown = stop): the environment decision refuses CLR overrides and a non-Administrators token owner (every elevated entry)
$eCases = [ordered]@{ 'ok_dotnet_sdk_vars' = @((With-Env 'EnvNames' @('DOTNET_ROOT', 'CORECLR_X')), 'OK'); 'profiler' = @((With-Env 'EnvNames' @('PATH', 'COR_PROFILER')), 'ENV_CLR_OVERRIDE_PRESENT')
    'complus' = @((With-Env 'EnvNames' @('COMPlus_ETWEnabled')), 'ENV_CLR_OVERRIDE_PRESENT'); 'appdomain' = @((With-Env 'EnvNames' @('APPDOMAIN_MANAGER_TYPE')), 'ENV_CLR_OVERRIDE_PRESENT')
    'names_missing' = @((With-Env 'EnvNames' $null), 'ENV_CLR_OVERRIDE_UNKNOWN'); 'names_number' = @((With-Env 'EnvNames' 5), 'ENV_CLR_OVERRIDE_UNKNOWN'); 'names_empty_fails_closed' = @((With-Env 'EnvNames' @()), 'ENV_CLR_OVERRIDE_UNKNOWN')
    'not_elevated_first' = @((Get-SvaEnvironmentDecision ([pscustomobject]@{ PsMajor = 5; PsMinor = 1; PsEdition = 'Desktop'; Is64BitProcess = $true; Is64BitOs = $true; OsBuild = 19045; LanguageMode = 'FullLanguage'; IsElevated = $false; EnvNames = @('COR_PROFILER') })), 'ENV_NOT_ELEVATED') }
$eW = @(foreach ($k in $eCases.Keys) { $g = $eCases[$k][0]; if ($g -isnot [string]) { $g = Get-SvaEnvironmentDecision $g }; if ($g -cne $eCases[$k][1]) { $k + '=' + $g } })
Assert-T ('J3-E01-environment-clr-override (' + $eCases.Count + ' cases)') ($eW.Count -eq 0) ($eW -join ' ; ')
$cc = Invoke-Case @{ ClrVar = 'COR_PROFILER' }; $cc2 = Invoke-Case @{ AccountFacts = @{ ElevatedSid = $sid; TokenOwnerSid = $sid } }
Assert-T 'J3-E02-PB3-05-acquisition-env-and-owner-refusal-before-any-folder-or-vss' (($cc.R.StopCode -ceq 'ENV_CLR_OVERRIDE_PRESENT') -and ((@($cc.R.Calls) -join '>') -ceq 'GetEnvironmentFacts') -and ($cc2.R.StopCode -ceq 'ACCOUNT_TOKEN_OWNER_UNSAFE') -and ((@($cc2.R.Calls) -join '>') -ceq 'GetEnvironmentFacts>GetAccountFacts') -and ($null -eq $cc.P.State.Cfg['Tmp'])) ($cc.R.StopCode + '/' + $cc2.R.StopCode)
$x = Invoke-Pre @{ ClrVar = 'COMPLUS_X' } 'A'; $x2 = Invoke-Pre @{ ClrVar = 'COMPLUS_X' } 'C'
Assert-T 'J3-E03-CT3-02-precheck-A-and-C-refuse-clr-override-before-reads' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'ENV_CLR_OVERRIDE_PRESENT') -and ($x.Calls.Count -eq 0) -and (-not $x2.R.Pass) -and ($x2.Calls.Count -eq 0))
# J3-A01: account facts, the compile folder (SA-19) and the native preparation are all decided before any VSS call
$okTmpRules = @([pscustomobject]@{ Sid = 'S-1-5-18'; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = $sid; Allow = $true; Rights = 1179817; Inherited = $false })
$jA = @(foreach ($c in @(@(@{ AccountFacts = @{ ElevatedSid = 'S-1-5-18' } }, 'ACCOUNT_FACTS_INVALID', $false, $false), @(@{ AccountThrows = 1 }, 'ACCOUNT_FACTS_INVALID', $false, $false),
            @(@{ TmpFolderThrows = 1 }, 'NATIVE_TEMP_FOLDER_FAILED', $false, $true), @(@{ TmpFacts = @{ OwnerSid = $sid } }, 'NATIVE_TEMP_FOLDER_OWNER_UNEXPECTED', $false, $true),
            @(@{ TmpFacts = @{ DaclProtected = $false } }, 'NATIVE_TEMP_FOLDER_DACL_NOT_PROTECTED', $false, $true), @(@{ TmpFacts = @{ EntryCount = 1 } }, 'NATIVE_TEMP_FOLDER_NOT_EMPTY', $false, $true),
            @(@{ TmpFacts = @{ Rules = @($okTmpRules + [pscustomobject]@{ Sid = $sid; Allow = $true; Rights = 0x6; Inherited = $false }) } }, 'NATIVE_TEMP_FOLDER_DACL_UNEXPECTED', $false, $true),
            @(@{ TmpFacts = @{ Rules = @($okTmpRules + [pscustomobject]@{ Sid = 'S-1-5-32-545'; Allow = $true; Rights = 1179817; Inherited = $false }) } }, 'NATIVE_TEMP_FOLDER_DACL_UNEXPECTED', $false, $true),
            @(@{ TmpFacts = @{ Attributes = 0x410 } }, 'NATIVE_TEMP_FOLDER_REPARSE_OR_OFFLINE', $false, $true), @(@{ TmpFacts = @{ Exists = $false } }, 'NATIVE_TEMP_FOLDER_MISSING', $false, $true),
            @(@{ TmpFacts = @{ Rules = @($okTmpRules[0], $okTmpRules[1]) } }, 'NATIVE_TEMP_FOLDER_HANDOFF_CANNOT_READ', $false, $true), @(@{ TmpFactsThrows = 1 }, 'NATIVE_TEMP_FOLDER_FAILED', $false, $true),
            @(@{ NativeCode = 'NATIVE_ENV_CLR_OVERRIDE_PRESENT' }, 'NATIVE_ENV_CLR_OVERRIDE_PRESENT', $true, $true), @(@{ NativeCode = 'NATIVE_TEMP_NOT_SET' }, 'NATIVE_TEMP_NOT_SET', $true, $true),
            @(@{ NativeThrows = 1 }, 'NATIVE_COMPILE_FAILED', $true, $true), @(@{ NativeCode = 'ok' }, 'NATIVE_COMPILE_FAILED', $true, $true), @(@{ NativeCode = $null }, 'NATIVE_COMPILE_FAILED', $true, $true))) {
        $cc = Invoke-Case $c[0]; $r = $cc.R; $nat = (@($r.Calls) -ccontains 'PrepareNative'); $tmpMade = (@($r.Calls) -ccontains 'NewCompileFolder')
        if (($r.StopCode -cne $c[1]) -or ($r.ExitCode -ne 2) -or ($r.Status -cne 'NOT_RUN') -or (@($r.Calls | Where-Object { $_ -match 'Shadow|NewAcquisitionFolder|OpenSnapshotRead' -and $_ -cne 'ListShadowIds' }).Count -ne 0) -or ($nat -ne $c[2]) -or ($tmpMade -ne $c[3]) -or ($r.SideEffect -cne 'NOT_CHECKED') -or ($null -ne $r.AcqFolder)) { $c[1] + '=' + $r.StopCode + '/' + $r.ExitCode + '/' + (@($r.Calls) -join '>') } })
Assert-T 'J3-A01-SA19-account-compile-folder-native-refused-before-any-vss-call (17 cases)' ($jA.Count -eq 0) ($jA -join ' ; ')
$cc = Invoke-Case @{ AccountFacts = @{ ElevatedSid = $null } }
Assert-T 'J3-A03-invalid-account-refused-before-destination-and-native' ((@($cc.R.Calls) -join '>') -ceq 'GetEnvironmentFacts>GetAccountFacts')
# J3-A02 (J3-R01 / SA-19): a same-account elevation runs; the helper is compiled in the NEW folder below the output root (same run
# id as the acquisition folder), created and read back before PrepareNative and before CreateShadow; never the profile TEMP.
$cc = Invoke-Case @{ AccountFacts = @{ ElevatedSid = $sid } }; $r = $cc.R; $calls = @($r.Calls)
$tmpExp = $null; if ($null -ne $r.AcqFolder) { $tmpExp = [IO.Path]::Combine($cc.P.Root, ([IO.Path]::GetFileName($r.AcqFolder)).Replace('NIKKE_SRUM_ACQ_', 'NIKKE_SRUM_TMP_')) }
Assert-T 'J3-A02-same-account-runs-compile-folder-below-output-root' (($r.Status -ceq 'COMPLETE') -and ($r.ExitCode -eq 0) -and ($null -ne $tmpExp) -and ([string]$cc.P.State.Cfg['NativeFolder'] -ceq $tmpExp) -and ([string]$cc.P.State.Cfg['Tmp'] -ceq $tmpExp) -and ([Array]::IndexOf($calls, 'NewCompileFolder') -lt [Array]::IndexOf($calls, 'GetCompileFolderFacts')) -and ([Array]::IndexOf($calls, 'GetCompileFolderFacts') -lt [Array]::IndexOf($calls, 'PrepareNative')) -and ([Array]::IndexOf($calls, 'PrepareNative') -lt [Array]::IndexOf($calls, 'CreateShadow')) -and ((Test-SvaHandoffFolder $r.AcqFolder) -ceq 'OK')) ($r.Status + '/' + [string]$cc.P.State.Cfg['NativeFolder'])
$x = Invoke-Pre @{ AccountFacts = @{ ElevatedSid = $u } } 'C'
Assert-T 'J3-C01-precheck-same-account-passes' ($x.R.Pass) (@($x.R.Codes) -join ',')
$x = Invoke-Pre @{ AccountFacts = @{ ElevatedSid = $null } } 'A'
Assert-T 'J3-C02-precheck-account-facts-invalid-stops-before-any-other-read' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'ACCOUNT_FACTS_INVALID') -and ($x.Calls.Count -eq 1) -and ($x.Calls[0] -ceq 'GetAccountFacts'))
# J-005 (S): SA-33 for the bin is replaced by PM-PORTABLE-001: a mark of the web on a kit file is NOT a condition (every default
# fake kit file carries HasZoneIdentifier = $true) and no stream / owner / ACL fact is read (no GetFileFacts call at all).
$x = Invoke-Pre @{} 'C'
Assert-T 'J2-C03-J005-phase-C-kit-motw-not-a-condition-no-stream-read' ($x.R.Pass -and (@($x.R.Codes | Where-Object { $_ -like '*MOTW*' }).Count -eq 0) -and (@($x.Calls | Where-Object { $_ -like 'GetFileFacts:*' }).Count -eq 0)) (@($x.R.Codes) -join ',')
$x = Invoke-Pre @{ AccountFacts = @{ ElevatedSid = $u } } 'D'; $x2 = Invoke-Pre @{ AccountThrows = 1 } 'D'
Assert-T 'J3-C04-phase-D-same-account-passes-token-error-stops' ($x.R.Pass -and (-not $x2.R.Pass) -and ((@($x2.R.Codes) -join ',') -ceq 'ACCOUNT_FACTS_INVALID') -and ($x2.Calls.Count -eq 1)) ((@($x.R.Codes) -join ',') + ' / ' + (@($x2.R.Codes) -join ','))
# J-005 (S): the exact-content rule of the bin (CT-06: an installer copy in the bin was refused) is gone with the bin: the kit
# folder is never listed (only the expected names are looked up), so its other content cannot be a refusal reason.
$x = Invoke-Pre @{} 'C'
Assert-T 'J2-C05-J005-kit-folder-not-listed-only-expected-names-looked-up' ($x.R.Pass -and (@($x.Calls | Where-Object { ($_ -like 'GetAcqFolderFacts:*' -or $_ -like 'GetDestinationFacts:*' -or $_ -like 'GetPathChainFacts:*') -and ($_ -notlike '*:C:\NIKKE_SRUM_ACQ') }).Count -eq 0) -and ((@($x.KitPaths) -join '|') -ceq (@($names4 | ForEach-Object { [IO.Path]::Combine($kitDefault, $_) }) -join '|'))) ((@($x.Calls) -join ',') + ' / ' + (@($x.R.Codes) -join ','))
$fpB = New-FakePre @{}; $xB = Invoke-SvaPrecheck ([pscustomobject]@{ Phase = 'C'; LaunchArgs = $goodLaunch; ProcessPath = $px; KitFolder = $kitDefault; OutputRoot = 'C:\NIKKE_SRUM_ACQ'; HandoffUserSid = 'S-1-5-18'; ExpectedFiles = $exp4 }) $fpB
Assert-T 'J2-C06-CT03-bad-handoff-sid-diagnosed-before-any-read' ((-not $xB.Pass) -and ((@($xB.Codes) -join ',') -ceq 'HANDOFF_SID_INVALID') -and ($fpB.State.Calls.Count -eq 0) -and ((@($xB.Calls) -join ',') -ceq 'GetEnvironmentFacts'))
$npT = $fns['Invoke-SvaNativePreparation'].Extent.Text
$lcEc = (@(Test-SvaLaunchArgs @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-ec', 'AAAA') $px $sd) -join ',')
Assert-T 'J2-L02-encodedcommand-alias-ec-is-command-mode' ($lcEc -ceq 'LAUNCH_NOT_FILE,LAUNCH_COMMAND_MODE') $lcEc
Assert-T 'J3-S04-native-clr-refusal-temp-and-cwd-guards-present' (($npT -cmatch "return 'NATIVE_ENV_CLR_OVERRIDE_PRESENT'") -and ($npT.IndexOf('Get-SvaClrOverrideNames') -lt $npT.IndexOf('SetEnvironmentVariable')) -and ($npT -cmatch "return 'NATIVE_TEMP_NOT_SET'") -and ($npT -cmatch '\[IO\.Path\]::GetTempPath\(\)') -and ($npT -cnotmatch 'SetEnvironmentVariable\(\[string\]\$n, \$null') -and ($npT -cmatch '\[Environment\]::CurrentDirectory = \[Environment\]::SystemDirectory') -and ($npT.IndexOf('CurrentDirectory') -lt $npT.IndexOf('Initialize-SvaNative')))
# static: native compile only via the guarded preparation; no file copy in the module; order inside the orchestrator
$npT = $fns['Invoke-SvaNativePreparation'].Extent.Text; $rpT = $fns['New-SvaRealProvider'].Extent.Text
$initCallers = @(foreach ($k in $fns.Keys) { if ($k -cne 'Initialize-SvaNative') { if (@(Get-FnCmds $k) -ccontains 'Initialize-SvaNative') { $k } } })
Assert-T 'J3-S01-SA19-add-type-only-after-clr-check-and-temp-redirect' ((($initCallers -join ',') -ceq 'Invoke-SvaNativePreparation') -and ($npT.IndexOf('Get-SvaClrOverrideNames') -lt $npT.IndexOf('SetEnvironmentVariable')) -and ($npT.IndexOf('SetEnvironmentVariable') -lt $npT.IndexOf('Initialize-SvaNative')) -and ($rpT -cmatch "throw 'SVA_NATIVE_NOT_PREPARED'") -and ($rpT -cmatch 'PrepareNative = \{')) ($initCallers -join ',')
$modCode = Get-CodeText 0 $text.Length
Assert-T 'J2-S02-SA22-SA33-no-file-copy-in-module' (($modCode -cnotmatch 'File\]::Copy|Copy-Item|CopyFileNoOverwrite|CopyTo\(') -and ($fns['New-SvaRealPrecheckProvider'].Extent.Text -cmatch 'WriteNewFileBytes = \{ param\(\$to, \$bytes\) Write-SvaNewFile'))
Assert-T 'J3-S03-orchestrator-order-account-compile-folder-native-before-create' (($orchRaw.IndexOf('$Provider.GetAccountFacts') -lt $orchRaw.IndexOf('$Provider.GetDestinationFacts')) -and ($orchRaw.IndexOf('$Provider.ListShadowIds') -lt $orchRaw.IndexOf('$Provider.NewAcquisitionFolder $outRoot $tmpName')) -and ($orchRaw.IndexOf('$Provider.NewAcquisitionFolder $outRoot $tmpName') -lt $orchRaw.IndexOf("Test-SvaAdminFolderFacts (& `$Provider.GetAcqFolderFacts `$tmpPath")) -and ($orchRaw.IndexOf("Test-SvaAdminFolderFacts (& `$Provider.GetAcqFolderFacts `$tmpPath") -lt $orchRaw.IndexOf('$Provider.PrepareNative')) -and ($orchRaw.IndexOf('$Provider.PrepareNative') -lt $orchRaw.IndexOf('$Provider.CreateShadow')))
# real provider members on SYNTHETIC files only (read / CreateNew in the test area; no ACL change, no OS-wide change)
$rp = New-SvaRealPrecheckProvider (New-SvaRealProvider)
$rArea = [IO.Path]::Combine($area, 'j2_real'); [void][IO.Directory]::CreateDirectory($rArea)
$f1 = [IO.Path]::Combine($rArea, 'a.ps1'); [IO.File]::WriteAllBytes($f1, $src4[$names4[0]])
$rd = & $rp.ReadSourceOnce $f1 4194304
$rb = $rd.PSObject.Properties['Bytes'].Value
Assert-T 'J2-R01-SA22-real-ReadSourceOnce-exact-bytes-and-cap' (($rb -is [byte[]]) -and ((Get-SvaSha256OfBytes $rb) -ceq $exp4[$names4[0]]) -and ($null -eq (Get-SvaFact (& $rp.ReadSourceOnce $f1 5) 'Bytes')) -and ($null -eq (Get-SvaFact (& $rp.ReadSourceOnce $rArea 4194304) 'Bytes')) -and ((Get-SvaFact (& $rp.ReadSourceOnce ([IO.Path]::Combine($rArea, 'none.ps1')) 10) 'Exists') -eq $false))
$f2 = [IO.Path]::Combine($rArea, 'b.ps1'); & $rp.WriteNewFileBytes $f2 $rb
$again = $false; try { & $rp.WriteNewFileBytes $f2 $rb } catch { $again = $true }
Assert-T 'J2-R02-real-WriteNewFileBytes-createnew-no-overwrite' (((Get-SvaSha256OfFile $f2) -ceq $exp4[$names4[0]]) -and $again)
Set-Content -LiteralPath $f1 -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3" -Encoding Ascii   # synthetic fixture on a test file only
$rd3 = & $rp.ReadSourceOnce $f1 4194304; $b3 = $rd3.PSObject.Properties['Bytes'].Value
$f3 = [IO.Path]::Combine($rArea, 'c.ps1'); & $rp.WriteNewFileBytes $f3 $b3
$g1 = & $rp.GetFileFacts $f1; $g3 = & $rp.GetFileFacts $f3
Assert-T 'J2-R03-SA33-real-read-once-and-write-drops-the-zone-identifier' (($g1.HasZoneIdentifier -eq $true) -and ($g3.HasZoneIdentifier -eq $false) -and ((Get-SvaSha256OfBytes $b3) -ceq $exp4[$names4[0]]) -and ($g3.Sha256 -ceq $exp4[$names4[0]]) -and (@(Test-SvaFileFacts $g1 $null) -ccontains 'FILE_MOTW_PRESENT') -and (@(Test-SvaFileFacts $g3 $null) -cnotcontains 'FILE_MOTW_PRESENT'))
# ---------------- J3-R: J-REVIEW-01 bounded single read and SA-19 native preparation on REAL synthetic files ----------------
$cap = 4194304
$fs1 = [IO.Path]::Combine($rArea, 'small.ps1'); [IO.File]::WriteAllBytes($fs1, $src4[$names4[1]])
$fB = [IO.Path]::Combine($rArea, 'big.ps1'); $fsB = [IO.File]::Open($fB, [IO.FileMode]::CreateNew); try { $fsB.SetLength($cap + 1) } finally { $fsB.Dispose() }
$fE = [IO.Path]::Combine($rArea, 'empty.ps1'); [IO.File]::WriteAllBytes($fE, (New-Object byte[] 0))
$fX = [IO.Path]::Combine($rArea, 'exact.ps1'); [IO.File]::WriteAllBytes($fX, (New-Object byte[] 64))
$bS = Read-SvaFileBounded $fs1 $cap
Assert-T 'J3-R01-read-bounded-exact-bytes-cap-boundary-empty-and-too-large' (($bS -is [byte[]]) -and ((Get-SvaSha256OfBytes $bS) -ceq $exp4[$names4[1]]) -and ($null -eq (Read-SvaFileBounded $fB $cap)) -and ($null -eq (Read-SvaFileBounded $fE $cap)) -and ((Read-SvaFileBounded $fX 64).Length -eq 64) -and ($null -eq (Read-SvaFileBounded $fX 63)))
$gB = & $rp.GetFileFacts $fB; $gS = & $rp.GetFileFacts $fs1; $rB = & $rp.ReadSourceOnce $fB $cap
Assert-T 'J3-R02-J-REVIEW-01-real-file-facts-hash-bounded-and-source-read-capped' (($null -eq $gB.Sha256) -and (@(Test-SvaFileFacts $gB ('0' * 64)) -ccontains 'FILE_SHA_MISMATCH') -and ($gS.Sha256 -ceq $exp4[$names4[1]]) -and ($rB.Exists -eq $true) -and ($null -eq $rB.PSObject.Properties['Bytes'].Value) -and ((Get-SvaSha256OfFileBounded $fB $cap) -eq $null) -and ((Get-SvaSha256OfFileBounded $fs1 $cap) -ceq $exp4[$names4[1]]))
# hybrid: the preparation with the REAL ReadSourceOnce on a real synthetic kit folder (everything else fake: nothing real is created)
$kit = [IO.Path]::Combine($rArea, 'kit', 'srumb'); [void][IO.Directory]::CreateDirectory($kit); foreach ($n in $names4) { [IO.File]::WriteAllBytes([IO.Path]::Combine($kit, $n), $src4[$n]) }
$kitBig = [IO.Path]::Combine($rArea, 'kitbig', 'srumb'); [void][IO.Directory]::CreateDirectory($kitBig); foreach ($n in $names4) { [IO.File]::WriteAllBytes([IO.Path]::Combine($kitBig, $n), $src4[$n]) }
$fsK = [IO.File]::Open([IO.Path]::Combine($kitBig, $names4[2]), [IO.FileMode]::Open); try { $fsK.SetLength($cap + 1) } finally { $fsK.Dispose() }
$kitMiss = [IO.Path]::Combine($rArea, 'kitmiss', 'srumb'); [void][IO.Directory]::CreateDirectory($kitMiss); foreach ($n in $names4[0..2]) { [IO.File]::WriteAllBytes([IO.Path]::Combine($kitMiss, $n), $src4[$n]) }
function Invoke-HybridPrep([string]$Kit) { $fp = New-FakePrep @{}; $fp.ReadSourceOnce = $rp.ReadSourceOnce; $r = Invoke-SvaPrepareFolders ([pscustomobject]@{ Approved = $true; SourceFolder = $Kit; BinFolder = 'C:\NIKKE_SRUM_BIN_R7'; OutputRoot = 'C:\NIKKE_SRUM_ACQ'; HandoffUserSid = $u; ExpectedFiles = $exp4 }) $fp; [pscustomobject]@{ R = $r; State = $fp.State; Created = @($fp.State.Calls | Where-Object { $_ -like 'NewAcquisitionFolder:*' }).Count } }
$hOk = Invoke-HybridPrep $kit; $hBig = Invoke-HybridPrep $kitBig; $hMiss = Invoke-HybridPrep $kitMiss
Assert-T 'J3-R03-hybrid-real-source-read-verified-bytes-only-oversize-and-missing-stop-before-creation' ($hOk.R.Pass -and (@($names4 | Where-Object { (Get-SvaSha256OfBytes ([byte[]]$hOk.State.Files['C:\NIKKE_SRUM_BIN_R7\' + $_])) -cne $exp4[$_] }).Count -eq 0) -and (-not $hBig.R.Pass) -and (@($hBig.R.Codes) -ccontains ('PREP_SOURCE_READ_INVALID:' + $names4[2])) -and ($hBig.Created -eq 0) -and (-not $hMiss.R.Pass) -and (@($hMiss.R.Codes) -ccontains ('PREP_SOURCE_FILE_MISSING:' + $names4[3])) -and ($hMiss.Created -eq 0)) ((@($hOk.R.Codes) + @($hBig.R.Codes) + @($hMiss.R.Codes)) -join ',')
$prepT = $fns['Invoke-SvaPrepareFolders'].Extent.Text; $rppT = $fns['New-SvaRealPrecheckProvider'].Extent.Text
$preT = [IO.File]::ReadAllText([IO.Path]::Combine($mvp, 'Invoke-SrumVssPrecheck.ps1'))
# J-005 (S): the installer clauses ($instT) are retired (file not in the kit); every remaining clause is kept, and the new kit
# file reader (GetKitFileFacts) must hash bounded too and read no owner / ACL / stream.
$kffM = [regex]::Match($rppT, '(?s)\$p\.GetKitFileFacts = \{.*?\n    \}'); $kffT = $kffM.Value
Assert-T 'J3-S05-J005-J-REVIEW-01-no-source-facts-read-and-every-script-hash-bounded-incl-kit-reader' (($prepT -cnotmatch 'Provider\.GetFileFacts \$sp') -and ($prepT -cnotmatch "GetFileFacts:source") -and ($rppT -cmatch 'Sha256OfFileBounded \$path 4194304') -and ($rppT -cnotmatch 'Get-SvaSha256OfFile \$path') -and ($rppT -cmatch 'Read-SvaFileBounded \$path') -and ($preT -cmatch 'Get-SvaSha256OfFileBounded \$PSCommandPath 4194304') -and
    $kffM.Success -and ($kffT -cmatch 'Get-SvaSha256OfFileBounded \$path 4194304') -and ($kffT -cnotmatch 'GetAccessControl|-Stream|Get-SvaSha256OfFile \$path|ReadAllBytes') -and ($kffT -cmatch "\(\`$a -band \(0x10 -bor 0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000\)\) -eq 0\) \{ \`$sha = ")) $kffT
Skip-Retired 'J3-S05-installer-part-installer-self-hash-bounded'
# J3-R04 (SA-19): the REAL Invoke-SvaNativePreparation in a NON-elevated child Windows PowerShell (Add-Type of the read-only helper;
# no VSS / CIM call): TMP / TEMP point at the new folder and csc writes there; a CLR override variable is refused; a folder
# without the run-name pattern is refused. Only the folder's existence is used here (its ACL rule is J3-A01).
$probe = [IO.Path]::Combine($rArea, 'native_probe.ps1')
[IO.File]::WriteAllText($probe, @'
param([string]$Mod, [string]$Dir)
Set-StrictMode -Version 2.0
$t = [IO.File]::ReadAllText($Mod); $a = [System.Management.Automation.Language.Parser]::ParseInput($t, [ref]$null, [ref]$null)
foreach ($f in @($a.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })) { . ([ScriptBlock]::Create($f.Extent.Text)) }
$seen = New-Object System.Collections.ArrayList; $w = $null
if ([IO.Directory]::Exists($Dir)) { $w = New-Object IO.FileSystemWatcher($Dir); $w.EnableRaisingEvents = $true; $null = Register-ObjectEvent $w Created -Action { [void]$Event.MessageData.Add($EventArgs.Name) } -MessageData $seen }
$code = Invoke-SvaNativePreparation $Dir
Start-Sleep -Milliseconds 300
'CODE=' + $code; 'TYPE=' + [bool]('NikkeSva.Native' -as [type]); 'TEMP=' + [string]::Equals([IO.Path]::GetTempPath(), ($Dir + '\'), [StringComparison]::OrdinalIgnoreCase); 'CREATED=' + $seen.Count
'@, (New-Object Text.UTF8Encoding($true)))
$psExe = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
$runProbe = { param($d) @(& $psExe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $probe -Mod $modulePath -Dir $d 2>&1 | ForEach-Object { [string]$_ }) -join ' ' }
$nd = [IO.Path]::Combine($rArea, 'NIKKE_SRUM_TMP_20261204T000000Z_0123abcd'); [void][IO.Directory]::CreateDirectory($nd)
$o1 = & $runProbe $nd
$nd2 = [IO.Path]::Combine($rArea, 'NIKKE_SRUM_TMP_20261204T000001Z_0123abcd'); [void][IO.Directory]::CreateDirectory($nd2)
[Environment]::SetEnvironmentVariable('COMPlus_J3SyntheticMarker', '1', [EnvironmentVariableTarget]::Process)
try { $o2 = & $runProbe $nd2 } finally { [Environment]::SetEnvironmentVariable('COMPlus_J3SyntheticMarker', $null, [EnvironmentVariableTarget]::Process) }
$nd3 = [IO.Path]::Combine($rArea, 'not_a_run_folder'); [void][IO.Directory]::CreateDirectory($nd3)
$o3 = & $runProbe $nd3
$o4 = & $runProbe ([IO.Path]::Combine($rArea, 'NIKKE_SRUM_TMP_20261204T000002Z_0123abcd'))   # not created
$long = [IO.Path]::Combine($rArea, ('L' * [Math]::Max(1, 200 - $rArea.Length)), 'NIKKE_SRUM_TMP_20261204T000003Z_0123abcd'); $o5 = 'skipped'
if ($long.Length -lt 248) { [void][IO.Directory]::CreateDirectory($long); $o5 = & $runProbe $long }
Assert-T 'J3-R04-SA19-real-native-preparation-redirects-csc-and-refuses-clr-override-and-bad-folder' (($o1 -cmatch 'CODE=OK TYPE=True TEMP=True CREATED=[1-9]') -and ($o2 -cmatch 'CODE=NATIVE_ENV_CLR_OVERRIDE_PRESENT TYPE=False') -and ($o3 -cmatch 'CODE=NATIVE_TEMP_PATH_INVALID TYPE=False') -and ($o4 -cmatch 'CODE=NATIVE_TEMP_PATH_INVALID TYPE=False') -and ($o5 -cmatch 'CODE=NATIVE_TEMP_PATH_INVALID TYPE=False')) ('[' + $o1 + '] [' + $o2 + '] [' + $o3 + '] [' + $o4 + '] [' + $o5 + ']')
Write-Output ('INFO J3-R04 non-elevated child: ' + $o1)

# ======================= J5: J-005 PORTABLE (PM-PORTABLE-001) and FIX-R04 =======================
$rootA = 'C:\NIKKE_SRUM_ACQ'
function New-J5Path([int]$Len) {
    # a realistic user path (Japanese, spaces, many levels) of exactly $Len characters
    $p = 'C:\Users\山田 太郎\Documents\NIKKE キット'; $i = 0
    while ($p.Length -lt $Len) { $i++; $p += '\階層 ' + $i.ToString('00', [Globalization.CultureInfo]::InvariantCulture) }
    if ($p.Length -gt $Len) { $p = $p.Substring(0, $Len).TrimEnd('\', ' '); while ($p.Length -lt $Len) { $p += 'x' } }
    return $p
}
$p190 = New-J5Path 190; $p200 = New-J5Path 200; $p201 = New-J5Path 201; $p260 = New-J5Path 260
# --- J5-K: Test-SvaKitPathText ---
$kOk = @('D:\調査ツール\NIKKE キット\srumb', 'C:\Users\山田 太郎\Desktop\NIKKE kit\srumb', 'C:\Users\yamada\Downloads\NIKKE_kit (1)\srumb', 'C:\Users\yamada\Documents\ツール\srumb',
    'E:\kit\srumb', 'z:\k', 'F:\NIKKE SRUM\キット\srumb', $p190, $p200)
$kW = @(foreach ($k in $kOk) { $g = Test-SvaKitPathText $k $rootA; if ($g -cne 'OK') { [string]$k.Length + ':' + $k + '=' + $g } })
$kNoRoot = @((Test-SvaKitPathText 'D:\調査ツール\srumb' $null), (Test-SvaKitPathText 'D:\調査ツール\srumb' ''), (Test-SvaKitPathText 'C:\x' 'C:'))
Assert-T ('J5-K01-kit-path-user-folders-japanese-spaces-other-drives-deep-ok (' + $kOk.Count + ' paths; lengths 190/200)') (($kW.Count -eq 0) -and ($p190.Length -eq 190) -and ($p200.Length -eq 200) -and ((@($kNoRoot) -join ',') -ceq 'OK,OK,OK')) (($kW -join ' ; ') + ' / ' + (@($kNoRoot) -join ','))
$kLong = @((Test-SvaKitPathText $p201 $rootA), (Test-SvaKitPathText $p260 $rootA))
Assert-T 'J5-K02-kit-path-201-and-260-chars-too-long' (($p201.Length -eq 201) -and ((@($kLong) -join ',') -ceq 'KIT_PATH_TOO_LONG,KIT_PATH_TOO_LONG')) (@($kLong) -join ',')
$kBad = @('\\server\share\x', '\\?\C:\x', '\\.\C:\x', ('\\server\share\' + ('a' * 250)), 'C:relative\x', 'srumb', '.\srumb', '', $null, 5, 'C:/kit/srumb', '/c/kit', 'C:\a*b', 'C:\a?b', 'C:\a"b', 'C:\a<b', 'C:\a>b', 'C:\a|b',
    'C:\kit\file.ps1:stream', 'C:\kit:x', '1:\x', 'CC:\x', '\\server\share\NIKKE_SRUM_ACQ')
$kbW = @(for ($i = 0; $i -lt $kBad.Count; $i++) { $g = Test-SvaKitPathText $kBad[$i] $rootA; if ($g -cne 'KIT_PATH_UNSUPPORTED') { [string]$i + '=' + $g } })
Assert-T ('J5-K03-kit-path-unc-device-relative-invalid-chars-unsupported (' + $kBad.Count + ' cases)') ($kbW.Count -eq 0) ($kbW -join ' ; ')
$kOv = @(@('C:\NIKKE_SRUM_ACQ', 'C:\NIKKE_SRUM_ACQ', 'KIT_OUTPUT_OVERLAP'), @('C:\NIKKE_SRUM_ACQ\', 'C:\NIKKE_SRUM_ACQ', 'KIT_OUTPUT_OVERLAP'), @('C:\NIKKE_SRUM_ACQ', 'C:\NIKKE_SRUM_ACQ\', 'KIT_OUTPUT_OVERLAP'),
    @('c:\nikke_srum_acq', 'C:\NIKKE_SRUM_ACQ', 'KIT_OUTPUT_OVERLAP'), @('C:\NIKKE_SRUM_ACQ\kit\srumb', 'C:\NIKKE_SRUM_ACQ', 'KIT_OUTPUT_OVERLAP'), @('C:\nikke_srum_acq\キット', 'C:\NIKKE_SRUM_ACQ', 'KIT_OUTPUT_OVERLAP'),
    @('C:\', 'C:\NIKKE_SRUM_ACQ', 'KIT_OUTPUT_OVERLAP'), @('D:\Tools', 'd:\tools\OUT', 'KIT_OUTPUT_OVERLAP'),
    @('C:\NIKKE_SRUM_ACQ_X2', 'C:\NIKKE_SRUM_ACQ_X', 'OK'), @('C:\NIKKE_SRUM_ACQ_X2\srumb', 'C:\NIKKE_SRUM_ACQ_X', 'OK'), @('C:\NIKKE_SRUM_ACQ_X', 'C:\NIKKE_SRUM_ACQ_X2', 'OK'),
    @('D:\NIKKE_SRUM_ACQ', 'C:\NIKKE_SRUM_ACQ', 'OK'), @('C:\NIKKE_SRUM_ACQ.kit', 'C:\NIKKE_SRUM_ACQ', 'OK'))
$ovW = @(foreach ($c in $kOv) { $g = Test-SvaKitPathText $c[0] $c[1]; if ($g -cne $c[2]) { $c[0] + ' vs ' + $c[1] + '=' + $g } })
Assert-T ('J5-K04-kit-output-overlap-equal-child-parent-case-insensitive-prefix-not-child-ok (' + $kOv.Count + ' cases)') ($ovW.Count -eq 0) ($ovW -join ' ; ')
# --- J5-F: Test-SvaKitFileFacts ---
$shaK = ('a' * 64)
function New-KF($kv) { $o = [ordered]@{ Exists = $true; Attributes = 0x20; Sha256 = $shaK }; foreach ($k in $kv.Keys) { $o[$k] = $kv[$k] }; [pscustomobject]$o }
$userRules = @([pscustomobject]@{ Sid = $u; Allow = $true; Rights = 2032127; Inherited = $false }, [pscustomobject]@{ Sid = 'S-1-1-0'; Allow = $true; Rights = 1245631; Inherited = $true })
$fOk = [ordered]@{ 'plain' = @{}; 'user_owner_user_writable_motw' = @{ OwnerSid = $u; Rules = $userRules; HasZoneIdentifier = $true }; 'motw_unknown' = @{ HasZoneIdentifier = $null; OwnerSid = $null; Rules = $null }
    'readonly_archive' = @{ Attributes = 0x21 }; 'hidden_system' = @{ Attributes = 0x26 }; 'normal_0x80' = @{ Attributes = 0x80 } }
$fOkW = @(foreach ($k in $fOk.Keys) { $g = @(Test-SvaKitFileFacts (New-KF $fOk[$k]) $shaK); if ($g.Count -ne 0) { $k + '=' + ($g -join '+') } })
# J-005-R1-CLOSEOUT (S, J-R1-01): the hydrated-reparse 0x420 OK case moved to J5-F02 as KIT_FILE_REPARSE.
Assert-T ('J5-F01-kit-file-ok-even-with-user-owner-user-writable-acl-motw (' + $fOk.Count + ' cases)') ($fOkW.Count -eq 0) ($fOkW -join ' ; ')
$fBad = [ordered]@{ 'missing' = @((New-KF @{ Exists = $false }), $shaK, 'KIT_FILE_MISSING'); 'exists_null' = @((New-KF @{ Exists = $null }), $shaK, 'KIT_FILE_MISSING'); 'exists_string' = @((New-KF @{ Exists = 'True' }), $shaK, 'KIT_FILE_MISSING')
    'facts_null' = @($null, $shaK, 'KIT_FILE_MISSING'); 'directory' = @((New-KF @{ Attributes = 0x10 }), $shaK, 'KIT_FILE_NOT_LOCAL'); 'offline' = @((New-KF @{ Attributes = 0x1020 }), $shaK, 'KIT_FILE_NOT_LOCAL')
    'recall_on_open' = @((New-KF @{ Attributes = 0x40020 }), $shaK, 'KIT_FILE_NOT_LOCAL'); 'recall_on_data_access' = @((New-KF @{ Attributes = 0x400020 }), $shaK, 'KIT_FILE_NOT_LOCAL')
    # J-005-R1-CLOSEOUT (J-R1-01): any reparse bit is KIT_FILE_REPARSE, checked before the directory / offline / recall bits
    'reparse_hydrated_0x420' = @((New-KF @{ Attributes = 0x420 }), $shaK, 'KIT_FILE_REPARSE'); 'reparse_dir_0x410' = @((New-KF @{ Attributes = 0x410 }), $shaK, 'KIT_FILE_REPARSE'); 'reparse_offline_0x1420' = @((New-KF @{ Attributes = 0x1420 }), $shaK, 'KIT_FILE_REPARSE')
    'reparse_recall_0x400420' = @((New-KF @{ Attributes = 0x400420 }), $shaK, 'KIT_FILE_REPARSE'); 'reparse_with_good_sha_motw_user' = @((New-KF @{ Attributes = 0x400; OwnerSid = $u; HasZoneIdentifier = $true }), $shaK, 'KIT_FILE_REPARSE'); 'attr_minus_one' = @((New-KF @{ Attributes = -1 }), $shaK, 'KIT_FILE_NOT_LOCAL')
    'attr_string' = @((New-KF @{ Attributes = '32' }), $shaK, 'KIT_FILE_NOT_LOCAL'); 'attr_null' = @((New-KF @{ Attributes = $null }), $shaK, 'KIT_FILE_NOT_LOCAL'); 'attr_long' = @((New-KF @{ Attributes = [long]32 }), $shaK, 'KIT_FILE_NOT_LOCAL')
    'sha_mismatch' = @((New-KF @{ Sha256 = ('b' * 64) }), $shaK, 'KIT_FILE_SHA_MISMATCH'); 'sha_upper' = @((New-KF @{ Sha256 = ('A' * 64) }), $shaK, 'KIT_FILE_SHA_MISMATCH'); 'sha_null' = @((New-KF @{ Sha256 = $null }), $shaK, 'KIT_FILE_SHA_MISMATCH')
    'expected_malformed' = @((New-KF @{ Sha256 = 'xyz' }), 'xyz', 'KIT_FILE_SHA_MISMATCH'); 'expected_upper' = @((New-KF @{ Sha256 = ('A' * 64) }), ('A' * 64), 'KIT_FILE_SHA_MISMATCH'); 'expected_null' = @((New-KF @{}), $null, 'KIT_FILE_SHA_MISMATCH')
    'expected_short' = @((New-KF @{ Sha256 = ('a' * 63) }), ('a' * 63), 'KIT_FILE_SHA_MISMATCH') }
$fBadW = @(foreach ($k in $fBad.Keys) { $g = @(Test-SvaKitFileFacts $fBad[$k][0] $fBad[$k][1]); if (($g.Count -ne 1) -or ($g[0] -cne $fBad[$k][2])) { $k + '=' + ($g -join '+') } })
Assert-T ('J5-F02-kit-file-missing-not-local-reparse-sha-refusals-one-code-each (' + $fBad.Count + ' cases; expected sha never optional)') ($fBadW.Count -eq 0) ($fBadW -join ' ; ')
# --- J5-P: Invoke-SvaPrecheck phase C / D with the fake provider ---
$x = Invoke-Pre @{} 'D'
Assert-T 'J5-P01-phase-D-kit-in-user-writable-japanese-path-passes-only-kit-reader-used' ($x.R.Pass -and (@($x.Calls | Where-Object { $_ -like 'GetKitFileFacts:*' }).Count -eq 4) -and (@($x.Calls | Where-Object { $_ -like 'GetFileFacts:*' }).Count -eq 0) -and ((@($x.KitPaths) -join '|') -ceq (@($names4 | ForEach-Object { $kitDefault + '\' + $_ }) -join '|')) -and (@($x.R.Notes) -cnotcontains 'dest_root=missing_will_be_created') -and ([Array]::IndexOf(@($x.R.Calls), 'GetDriveType:kit') -ge 0) -and ([Array]::IndexOf(@($x.R.Calls), 'GetDriveType:kit') -lt [Array]::IndexOf(@($x.R.Calls), 'GetKitChainFacts:kit')) -and ([Array]::IndexOf(@($x.R.Calls), 'GetKitChainFacts:kit') -lt [Array]::IndexOf(@($x.R.Calls), 'GetKitFileFacts:NIKKE-SrumVssAcquire.ps1')) -and (@($x.Calls) -ccontains ('GetDriveType:' + $kitDefault)) -and (@($x.Calls) -ccontains ('KitChain:' + $kitDefault)) -and (@($x.Calls) -cnotcontains ('GetPathChainFacts:' + $kitDefault))) ((@($x.R.Codes) -join ',') + ' / ' + (@($x.R.Calls) -join ','))
$x = Invoke-Pre @{ ShaBad = 'Test-SrumVssHandoff.ps1' } 'D'
Assert-T 'J5-P02-phase-D-one-sha-mismatch-named-stop' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'KIT_FILE_SHA_MISMATCH:Test-SrumVssHandoff.ps1')) (@($x.R.Codes) -join ',')
$x = Invoke-Pre @{ KitMissing = 'Start-SrumVssAcquire.ps1' } 'D'; $x2 = Invoke-Pre @{ KitAttr = 0x400020; KitAttrFile = 'Invoke-SrumVssPrecheck.ps1' } 'D'; $x3 = Invoke-Pre @{ KitReparse = 1 } 'D'
# J-005-R1-CLOSEOUT (S, J-R1-01): the hydrated-reparse kit (0x420 on every file) now stops with KIT_FILE_REPARSE for each file (was a PASS)
$rpExp = (@($names4 | ForEach-Object { 'KIT_FILE_REPARSE:' + $_ }) -join ',')
Assert-T 'J5-P03-phase-D-missing-placeholder-and-reparse-kit-files-stop' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'KIT_FILE_MISSING:Start-SrumVssAcquire.ps1') -and (-not $x2.R.Pass) -and ((@($x2.R.Codes) -join ',') -ceq 'KIT_FILE_NOT_LOCAL:Invoke-SrumVssPrecheck.ps1') -and (-not $x3.R.Pass) -and ((@($x3.R.Codes) -join ',') -ceq $rpExp)) ((@($x.R.Codes) -join ',') + ' / ' + (@($x2.R.Codes) -join ',') + ' / ' + (@($x3.R.Codes) -join ','))
$x = Invoke-Pre @{ OutMissing = 1 } 'D'
Assert-T 'J5-P04-phase-D-missing-root-passes-with-note-no-destination-reads' ($x.R.Pass -and (@($x.R.Notes) -ccontains 'dest_root=missing_will_be_created') -and (@($x.Calls) -ccontains 'GetPathChainFacts:C:\NIKKE_SRUM_ACQ') -and (@($x.Calls | Where-Object { $_ -like 'GetDestinationFacts:*' -or $_ -like 'GetAcqFolderFacts:*' }).Count -eq 0)) ((@($x.R.Codes) -join ',') + ' / ' + (@($x.Calls) -join ','))
$mrW = @(foreach ($c in @(@(@{ OutMissing = 1; OutChainReparse = 1 }, 'DEST_CHAIN_REPARSE_OR_UNKNOWN'), @(@{ OutMissing = 1; OutNotFixed = 1 }, 'DEST_NOT_FIXED_NTFS'), @(@{ OutMissing = 1; OutParentUnsafe = 1 }, 'DEST_PARENT_UNSAFE_OR_UNKNOWN'),
            @(@{ OutExistsValue = $null }, 'DEST_CHECK_FAILED'), @(@{ OutExistsValue = 'maybe' }, 'DEST_CHECK_FAILED'),
            # J-005 loop 1 (S, extended): Exists must be [bool]; 'True' / 1 / 'False' / 0 are no longer read as exists / missing
            @(@{ OutExistsValue = 'True' }, 'DEST_CHECK_FAILED'), @(@{ OutExistsValue = 1 }, 'DEST_CHECK_FAILED'), @(@{ OutExistsValue = 'False' }, 'DEST_CHECK_FAILED'), @(@{ OutExistsValue = 0 }, 'DEST_CHECK_FAILED'))) {
        $x = Invoke-Pre $c[0] 'D'; if ($x.R.Pass -or ((@($x.R.Codes) -join ',') -cne $c[1]) -or (@($x.R.Notes) -ccontains 'dest_root=missing_will_be_created') -or (@($x.Calls | Where-Object { $_ -like 'GetDestinationFacts:*' }).Count -ne 0)) { $c[1] + '=' + (@($x.R.Codes) -join '+') } })
Assert-T 'J5-P05-phase-D-missing-root-unsafe-chain-or-non-bool-existence-stops (9 cases)' ($mrW.Count -eq 0) ($mrW -join ' ; ')
# J-005 loop 1: a missing root with a cloud-sync-like name is refused (after the chain facts passed), never "will be created"
$clW = @(foreach ($rt in @('C:\OneDrive', 'C:\Dropbox', 'C:\Box', 'D:\GoogleDrive', 'C:\iCloudDrive', 'C:\pCloudDrive', 'c:\onedrive')) {
        $x = Invoke-Pre @{ OutMissing = 1 } 'D' $goodLaunch $px @{ OutputRoot = $rt }; if ($x.R.Pass -or ((@($x.R.Codes) -join ',') -cne 'DEST_CLOUD_OR_UNKNOWN') -or (@($x.R.Notes) -ccontains 'dest_root=missing_will_be_created')) { $rt + '=' + (@($x.R.Codes) -join '+') } })
$x = Invoke-Pre @{ OutMissing = 1; OutParentUnsafe = 1 } 'D' $goodLaunch $px @{ OutputRoot = 'C:\OneDrive' }; $x2 = Invoke-Pre @{ OutMissing = 1 } 'D' $goodLaunch $px @{ OutputRoot = 'C:\BoxOut' }
Assert-T 'J5-P05b-phase-D-missing-cloud-named-root-refused-chain-checked-first-box-prefix-ok (7 cases)' (($clW.Count -eq 0) -and ((@($x.R.Codes) -join ',') -ceq 'DEST_PARENT_UNSAFE_OR_UNKNOWN') -and $x2.R.Pass -and (@($x2.R.Notes) -ccontains 'dest_root=missing_will_be_created')) (($clW -join ' ; ') + ' / ' + (@($x.R.Codes) -join ',') + ' / ' + (@($x2.R.Codes) -join ','))
# J-005 loop 1: the kit drive type (after the path text passed) must be Fixed or Removable; anything else is KIT_PATH_UNSUPPORTED with no kit read
$dtOk = Invoke-Pre @{ KitDrive = 'Removable' } 'D'
$dtW = @(foreach ($dv in @('Network', 'CDRom', 'Unknown', 'NoRootDirectory', 'Ram', 'fixed', '', $null, 'THROW')) {
        $cf = $(if ($dv -ceq 'THROW') { @{ KitDriveThrows = 1 } } else { @{ KitDrive = $dv } }); $x = Invoke-Pre $cf 'D'
        if ($x.R.Pass -or ((@($x.R.Codes) -join ',') -cne 'KIT_PATH_UNSUPPORTED') -or (@($x.Calls | Where-Object { $_ -like 'GetKitFileFacts:*' }).Count -ne 0) -or (@($x.R.Calls) -cnotcontains 'GetDriveType:kit')) { [string]$dv + '=' + (@($x.R.Codes) -join '+') } })
$x = Invoke-Pre @{} 'D' $goodLaunch $px @{ KitFolder = '\\server\share\srumb' }; $x2 = Invoke-Pre @{} 'C' $goodLaunch $px @{ KitFolder = 'C:\NIKKE_SRUM_ACQ\kit' }
Assert-T 'J5-P12-kit-drive-type-removable-ok-network-cdrom-unknown-null-throw-refused-no-kit-read (9 cases)' ($dtOk.R.Pass -and ($dtW.Count -eq 0) -and (@($x.Calls | Where-Object { $_ -like 'GetDriveType:*' }).Count -eq 0) -and (@($x2.Calls | Where-Object { $_ -like 'GetDriveType:*' }).Count -eq 0)) ((@($dtOk.R.Codes) -join ',') + ' / ' + ($dtW -join ' ; '))
$x = Invoke-Pre @{ OutOwnerUser = 1 } 'D'; $x2 = Invoke-Pre @{ OutDestOwnerUser = 1 } 'D'
Assert-T 'J5-P06-phase-D-existing-root-non-admin-owner-still-stops' ((-not $x.R.Pass) -and (@($x.R.Codes) -ccontains 'DEST_FOLDER_OWNER_UNEXPECTED') -and (-not $x2.R.Pass) -and (@($x2.R.Codes) -ccontains 'DEST_ROOT_OWNER_NOT_ADMIN')) ((@($x.R.Codes) -join ',') + ' / ' + (@($x2.R.Codes) -join ','))
$ptW = @(foreach ($rt in @('C:\a\b', '\\srv\x', 'C:\', 'C:\CON', '', $null)) { $x = Invoke-Pre @{} 'D' $goodLaunch $px @{ OutputRoot = $rt }; if ($x.R.Pass -or (@($x.R.Codes) -cnotcontains 'DEST_PATH_INVALID') -or (@($x.Calls | Where-Object { $_ -like 'GetPathChainFacts:*' }).Count -ne 0)) { [string]$rt + '=' + (@($x.R.Codes) -join '+') } })
Assert-T 'J5-P07-phase-D-invalid-root-text-dest-path-invalid-before-any-root-read (6 cases)' ($ptW.Count -eq 0) ($ptW -join ' ; ')
$x = Invoke-Pre @{} 'D' $goodLaunch $px @{ KitFolder = 'C:\NIKKE_SRUM_ACQ\kit\srumb' }; $x2 = Invoke-Pre @{} 'D' $goodLaunch $px @{ KitFolder = '\\server\share\srumb' }
Assert-T 'J5-P08-phase-D-kit-overlap-or-unc-stops-before-kit-reads' ((-not $x.R.Pass) -and (@($x.R.Codes) -ccontains 'KIT_OUTPUT_OVERLAP') -and (@($x.Calls | Where-Object { $_ -like 'GetKitFileFacts:*' }).Count -eq 0) -and (-not $x2.R.Pass) -and (@($x2.R.Codes) -ccontains 'KIT_PATH_UNSUPPORTED') -and (@($x2.Calls | Where-Object { $_ -like 'GetKitFileFacts:*' }).Count -eq 0)) ((@($x.R.Codes) -join ',') + ' / ' + (@($x2.R.Codes) -join ','))
$expBad = [ordered]@{}; foreach ($k in $exp4.Keys) { $expBad[$k] = $exp4[$k] }; $expBad['..\evil.ps1'] = ('1' * 64); $expBad['sub\x.ps1'] = ('1' * 64); $expBad['notes.txt'] = ('1' * 64)
$x = Invoke-Pre @{} 'D' $goodLaunch $px @{ ExpectedFiles = $expBad }; $x2 = Invoke-Pre @{} 'D' $goodLaunch $px @{ ExpectedFiles = [ordered]@{} }; $x3 = Invoke-Pre @{} 'D' $goodLaunch $px @{ ExpectedFiles = $null }
Assert-T 'J5-P09-phase-D-malformed-expected-name-invalid-never-looked-up-empty-missing' ((-not $x.R.Pass) -and (@($x.R.Codes | Where-Object { $_ -ceq 'EXPECTED_FILES_INVALID' }).Count -eq 3) -and (@($x.KitPaths | Where-Object { $_ -match 'evil|sub|notes' }).Count -eq 0) -and (@($x.Calls | Where-Object { $_ -like 'GetKitFileFacts:*' }).Count -eq 4) -and ((@($x2.R.Codes) -join ',') -ceq 'EXPECTED_FILES_MISSING') -and ((@($x3.R.Codes) -join ',') -ceq 'EXPECTED_FILES_MISSING')) ((@($x.R.Codes) -join ',') + ' / ' + (@($x2.R.Codes) -join ',') + ' / ' + (@($x3.R.Codes) -join ','))
$expNull = [ordered]@{}; foreach ($k in $exp4.Keys) { $expNull[$k] = $exp4[$k] }; $expNull['Test-SrumVssHandoff.ps1'] = $null
$x = Invoke-Pre @{} 'D' $goodLaunch $px @{ ExpectedFiles = $expNull }
Assert-T 'J5-P09b-phase-D-null-expected-sha-is-a-mismatch-not-a-skip' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'KIT_FILE_SHA_MISMATCH:Test-SrumVssHandoff.ps1')) (@($x.R.Codes) -join ',')
$x = Invoke-Pre @{ KitThrows = 1 } 'D'; $x2 = Invoke-Pre @{ OutChainThrows = 1 } 'D'; $x3 = Invoke-Pre @{ DestThrows = 1 } 'D'
Assert-T 'J5-P10-phase-D-provider-errors-kit-check-failed-dest-check-failed' ((-not $x.R.Pass) -and ((@($x.R.Codes) -join ',') -ceq 'KIT_CHECK_FAILED') -and (-not $x2.R.Pass) -and ((@($x2.R.Codes) -join ',') -ceq 'DEST_CHECK_FAILED') -and (-not $x3.R.Pass) -and ((@($x3.R.Codes) -join ',') -ceq 'DEST_CHECK_FAILED')) ((@($x.R.Codes) -join ',') + ' / ' + (@($x2.R.Codes) -join ',') + ' / ' + (@($x3.R.Codes) -join ','))
$x = Invoke-Pre @{ OutMissing = 1 } 'A'
Assert-T 'J5-P11-phase-A-reads-neither-kit-nor-output-root' ($x.R.Pass -and (@($x.Calls | Where-Object { $_ -like 'GetKitFileFacts:*' -or $_ -like 'KitChain:*' -or $_ -like 'GetDriveType:*' -or $_ -like 'GetPathChainFacts:*' -or $_ -like 'GetDestinationFacts:*' -or $_ -like 'GetAcqFolderFacts:*' }).Count -eq 0)) (@($x.Calls) -join ',')
# J5C-P13 (J-005-R1-CLOSEOUT + PR-C loop 1): after the drive type passed, GetKitChainFacts (attributes only) must report an existing
# kit chain with no reparse point. ChainReparse $true / Exists $false -> KIT_PATH_REPARSE; a read error or non-bool facts ->
# KIT_CHECK_FAILED (not a reparse claim). No kit file is read in either case; the output root is unaffected.
$kcW = @(foreach ($c in @(@(@{ KitChainReparse = 1 }, 'KIT_PATH_REPARSE'), @(@{ KitExistsValue = $false }, 'KIT_PATH_REPARSE'), @(@{ KitExistsValue = $false; KitChainReparse = 1 }, 'KIT_PATH_REPARSE'),
            @(@{ KitChainThrows = 1 }, 'KIT_CHECK_FAILED'), @(@{ KitChainValue = $null }, 'KIT_CHECK_FAILED'), @(@{ KitChainValue = 'maybe' }, 'KIT_CHECK_FAILED'), @(@{ KitExistsValue = $null }, 'KIT_CHECK_FAILED'), @(@{ KitExistsValue = 'maybe' }, 'KIT_CHECK_FAILED'))) {
        $x = Invoke-Pre $c[0] 'D'; if ($x.R.Pass -or ((@($x.R.Codes) -join ',') -cne $c[1]) -or (@($x.Calls | Where-Object { $_ -like 'GetKitFileFacts:*' }).Count -ne 0) -or (@($x.R.Calls) -cnotcontains 'GetKitChainFacts:kit') -or (@($x.Calls) -ccontains ('GetPathChainFacts:' + $kitDefault))) { (@($c[0].Keys) -join '+') + '->' + (@($x.R.Codes) -join '+') } })
$x = Invoke-Pre @{ KitDrive = 'Network' } 'D'; $x2 = Invoke-Pre @{ KitChainReparse = 1; OutMissing = 1 } 'C'; $x3 = Invoke-Pre @{ OutMissing = 1 } 'D'
Assert-T 'J5C-P13-kit-chain-reparse-or-missing-kit-path-reparse-error-or-unknown-kit-check-failed-no-kit-read (8 cases; drive type first)' (($kcW.Count -eq 0) -and ((@($x.R.Codes) -join ',') -ceq 'KIT_PATH_UNSUPPORTED') -and (@($x.Calls | Where-Object { $_ -like 'KitChain:*' }).Count -eq 0) -and ((@($x2.R.Codes) -join ',') -ceq 'KIT_PATH_REPARSE') -and (@($x2.R.Notes) -ccontains 'dest_root=missing_will_be_created') -and $x3.R.Pass -and (@($x3.Calls) -ccontains ('KitChain:' + $kitDefault))) (($kcW -join ' ; ') + ' / ' + (@($x.R.Codes) -join ',') + ' / ' + (@($x2.R.Codes) -join ','))
# J5C-P13b: NON-BOOL chain facts ('True' / 1 / 'False' / 0, which PowerShell's -ne would equate with the bools) -> KIT_CHECK_FAILED
# (j5v1 FAIL against the previous '-ne' code; PR-C loop 1 uses -is [bool]).
$kbW = @(foreach ($c in @(@{ KitExistsValue = 'True' }, @{ KitExistsValue = 1 }, @{ KitChainValue = 'False' }, @{ KitChainValue = 0 })) {
        $x = Invoke-Pre $c 'D'; if ($x.R.Pass -or ((@($x.R.Codes) -join ',') -cne 'KIT_CHECK_FAILED')) { (@($c.Keys) -join '') + '=' + [string]@($c.Values)[0] + '->pass=' + $x.R.Pass + '/' + (@($x.R.Codes) -join '+') } })
Assert-T 'J5C-P13b-kit-chain-non-bool-facts-kit-check-failed (4 cases)' ($kbW.Count -eq 0) ($kbW -join ' ; ')
# --- J5-EN: Invoke-SvaEnsureOutputRoot with an in-memory fake (nothing real is created) ---
function New-FakeEnsure($Cfg) {
    $st = [pscustomobject]@{ Cfg = $Cfg; Calls = (New-Object System.Collections.Generic.List[string]); Dirs = @{} }
    if ($Cfg.ContainsKey('Exists')) { foreach ($d in @($Cfg.Exists)) { $st.Dirs[$d] = $true } }
    $p = [ordered]@{ State = $st }
    $p.GetPathChainFacts = { param($path) $st.Calls.Add('GetPathChainFacts:' + $path); if ($st.Cfg.ContainsKey('ChainThrows')) { throw 'chain read error' }
        $ex = $st.Dirs.ContainsKey($path); if ($st.Cfg.ContainsKey('ExistsValue')) { $ex = $st.Cfg.ExistsValue }
        $anc = $(if ($st.Cfg.ContainsKey('ParentUnsafe')) { @([pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; Rules = @((New-Ace $u 0x10000)) }) } else { @($cRoot) })
        [pscustomobject]@{ Exists = $ex; ChainReparse = $st.Cfg.ContainsKey('ChainReparse'); Ancestors = $anc; DriveType = $(if ($st.Cfg.ContainsKey('NotFixed')) { 'Removable' } else { 'Fixed' }); FileSystem = $(if ($st.Cfg.ContainsKey('Fat')) { 'FAT32' } else { 'NTFS' }) } }.GetNewClosure()
    # RaceBeforeCreate: another process creates the folder (owned by a user) between the check and this call; CreateNewSemantics:
    # the provider refuses an existing folder (as the real one does with SVA_ACQ_EXISTS).
    $p.NewAcquisitionFolder = { param($root, $name, $hsid) $path = $root + $name; $st.Calls.Add('NewAcquisitionFolder:' + $root + '|' + $name + '|' + $hsid)
        if ($st.Cfg.ContainsKey('RaceBeforeCreate')) { $st.Dirs[$path] = $true; $st.Cfg['ForeignOwner'] = 1 }
        if ($st.Cfg.ContainsKey('CreateThrows')) { throw 'create error' }
        if ($st.Dirs.ContainsKey($path) -and $st.Cfg.ContainsKey('CreateNewSemantics')) { throw 'SVA_ACQ_EXISTS' }
        $st.Dirs[$path] = $true; $path }.GetNewClosure()
    $p.GetAcqFolderFacts = { param($path, $hsid) $st.Calls.Add('GetAcqFolderFacts:' + $path); if ($st.Cfg.ContainsKey('FactsThrows')) { throw 'acl read error' }
        $o = [ordered]@{ Exists = $st.Dirs.ContainsKey($path); Attributes = 0x10; OwnerSid = $(if ($st.Cfg.ContainsKey('ForeignOwner')) { $u } else { 'S-1-5-32-544' }); DaclProtected = $true; Rules = $okRules; EntryCount = 0; HandoffSid = $hsid }
        if ($st.Cfg.ContainsKey('Facts')) { foreach ($k in $st.Cfg.Facts.Keys) { $o[$k] = $st.Cfg.Facts[$k] } }
        [pscustomobject]$o }.GetNewClosure()
    # J-005 loop 1: destination facts of an EXISTING root (re-check). Default safe; DestFacts overrides single facts; DestThrows.
    # RootLooksCloudSynced follows the module's name rule unless overridden.
    $p.GetDestinationFacts = { param($r, $n) $st.Calls.Add('GetDestinationFacts:' + $r); if ($st.Cfg.ContainsKey('DestThrows')) { throw 'dest read error' }
        $o = [ordered]@{ Root = $r; RootExists = $st.Dirs.ContainsKey($r); RootIsPlainChain = $true; RootDriveType = 'Fixed'; RootFileSystem = 'NTFS'; RootLooksCloudSynced = (Test-SvaCloudLikePath $r); RootOwnerSid = 'S-1-5-32-544'; RootWritableByNonAdmin = $false; RootParentChainSafe = $true; AcqFolderExists = $false }
        if ($st.Cfg.ContainsKey('DestFacts')) { foreach ($k in $st.Cfg.DestFacts.Keys) { $o[$k] = $st.Cfg.DestFacts[$k] } }
        [pscustomobject]$o }.GetNewClosure()
    foreach ($m in 'CreateShadow', 'RemoveShadow', 'WriteNewFileBytes', 'GetKitFileFacts', 'ReadSourceOnce') { $mn = $m; $p[$m] = { $st.Calls.Add('FORBIDDEN:' + $mn) }.GetNewClosure() }
    return [pscustomobject]$p
}
$script:ensForbidden = 0
function Invoke-Ens($Cfg, $Root = 'C:\NIKKE_SRUM_ACQ', $Sid = $u, $Fake = $null) {
    $fe = $(if ($null -ne $Fake) { $Fake } else { New-FakeEnsure $Cfg })
    $r = Invoke-SvaEnsureOutputRoot ([pscustomobject]@{ OutputRoot = $Root; HandoffUserSid = $Sid }) $fe
    $cl = @($fe.State.Calls.ToArray()); $script:ensForbidden += @($cl | Where-Object { $_ -like 'FORBIDDEN:*' }).Count
    return [pscustomobject]@{ R = $r; Calls = $cl; F = $fe; Made = @($cl | Where-Object { $_ -like 'NewAcquisitionFolder:*' }).Count }
}
function Test-EnsShape($R) { return (($null -ne $R) -and ($R.Code -is [string]) -and ($R.Created -is [bool])) }
$enW = @(foreach ($s in @('x', $null, 'S-1-5-18', 5, 'S-1-12-1-1-2-3-4')) { $e = Invoke-Ens @{} 'C:\NIKKE_SRUM_ACQ' $s; if (-not (Test-EnsShape $e.R) -or ($e.R.Code -cne 'HANDOFF_SID_INVALID') -or $e.R.Created -or ($e.Calls.Count -ne 0)) { [string]$s + '=' + $e.R.Code } })
Assert-T 'J5-EN01-ensure-invalid-handoff-sid-no-provider-call (5 cases)' ($enW.Count -eq 0) ($enW -join ' ; ')
$enW = @(foreach ($rt in @('C:\a\b', '\\srv\x', 'C:\', 'C:\CON', $null, 'C:\x.', 'C:\..', 'C:\NIKKE SRUM')) { $e = Invoke-Ens @{} $rt; if (-not (Test-EnsShape $e.R) -or ($e.R.Code -cne 'DEST_PATH_INVALID') -or $e.R.Created -or ($e.Calls.Count -ne 0)) { [string]$rt + '=' + $e.R.Code } })
Assert-T 'J5-EN02-ensure-invalid-root-text-no-provider-call (8 cases)' ($enW.Count -eq 0) ($enW -join ' ; ')
$e = Invoke-Ens @{ Exists = 'C:\NIKKE_SRUM_ACQ' }
# J-005 loop 1 (S, review PR-A 6): an existing root is now RE-CHECKED (destination facts, then admin-folder 'any'), never re-created
Assert-T 'J5-EN03-ensure-existing-root-re-checked-ok-not-created-never-recreated' ((Test-EnsShape $e.R) -and ($e.R.Code -ceq 'OK') -and (-not $e.R.Created) -and ((@($e.Calls) -join '>') -ceq 'GetPathChainFacts:C:\NIKKE_SRUM_ACQ>GetDestinationFacts:C:\NIKKE_SRUM_ACQ>GetAcqFolderFacts:C:\NIKKE_SRUM_ACQ')) ((@($e.Calls) -join '>') + ' / ' + $e.R.Code)
$enW = @(foreach ($c in @(@(@{ DestFacts = @{ RootOwnerSid = $u } }, 'DEST_ROOT_OWNER_NOT_ADMIN'), @(@{ DestFacts = @{ RootWritableByNonAdmin = $true } }, 'DEST_ROOT_USER_WRITABLE_OR_UNKNOWN'), @(@{ DestFacts = @{ RootLooksCloudSynced = $true } }, 'DEST_CLOUD_OR_UNKNOWN'),
            @(@{ DestFacts = @{ RootParentChainSafe = $null } }, 'DEST_PARENT_UNSAFE_OR_UNKNOWN'), @(@{ DestFacts = @{ RootIsPlainChain = $false } }, 'DEST_NOT_PLAIN'), @(@{ DestThrows = 1 }, 'DEST_CHECK_FAILED'),
            @(@{ Facts = @{ OwnerSid = $u } }, 'DEST_FOLDER_OWNER_UNEXPECTED'), @(@{ Facts = @{ DaclProtected = $false } }, 'DEST_FOLDER_DACL_NOT_PROTECTED'), @(@{ FactsThrows = 1 }, 'DEST_FOLDER_FACTS_INVALID'),
            @(@{ Facts = @{ Rules = @($okRules + [pscustomobject]@{ Sid = 'S-1-5-11'; Allow = $true; Rights = 0x6; Inherited = $false }) } }, 'DEST_FOLDER_DACL_UNEXPECTED'), @(@{ Facts = @{ EntryCount = 5 } }, 'OK'))) {
        $cf = $c[0]; $cf['Exists'] = 'C:\NIKKE_SRUM_ACQ'; $e = Invoke-Ens $cf
        if (-not (Test-EnsShape $e.R) -or ($e.R.Code -cne $c[1]) -or $e.R.Created -or ($e.Made -ne 0)) { $c[1] + '=' + $e.R.Code + '/made=' + $e.Made } })
$e = Invoke-Ens @{ Exists = 'C:\NIKKE_SRUM_ACQ'; DestFacts = @{ RootOwnerSid = $u } }
Assert-T 'J5-EN03b-ensure-existing-root-unsafe-refused-not-created-folder-facts-not-read-after-dest-refusal (11 cases)' (($enW.Count -eq 0) -and (@($e.Calls | Where-Object { $_ -like 'GetAcqFolderFacts:*' }).Count -eq 0)) ($enW -join ' ; ')
$e = Invoke-Ens @{ Exists = 'C:\OneDrive' } 'C:\OneDrive'
$clW = @(foreach ($rt in @('C:\OneDrive', 'C:\Dropbox', 'C:\Box', 'D:\GoogleDrive', 'E:\iCloudDrive')) { $e2 = Invoke-Ens @{} $rt; if (($e2.R.Code -cne 'DEST_CLOUD_OR_UNKNOWN') -or $e2.R.Created -or ($e2.Made -ne 0) -or (@($e2.Calls | Where-Object { $_ -like 'GetAcqFolderFacts:*' }).Count -ne 0)) { $rt + '=' + $e2.R.Code } })
Assert-T 'J5-EN05b-ensure-cloud-named-root-missing-or-existing-refused-nothing-created (6 cases)' (($clW.Count -eq 0) -and ($e.R.Code -ceq 'DEST_CLOUD_OR_UNKNOWN') -and (-not $e.R.Created) -and ($e.Made -eq 0)) (($clW -join ' ; ') + ' / ' + $e.R.Code)
$e = Invoke-Ens @{}
Assert-T 'J5-EN04-ensure-missing-root-created-at-drive-root-then-read-back-empty' ((Test-EnsShape $e.R) -and ($e.R.Code -ceq 'OK') -and $e.R.Created -and ((@($e.Calls) -join '>') -ceq ('GetPathChainFacts:C:\NIKKE_SRUM_ACQ>NewAcquisitionFolder:C:\|NIKKE_SRUM_ACQ|' + $u + '>GetAcqFolderFacts:C:\NIKKE_SRUM_ACQ')) -and $e.F.State.Dirs.ContainsKey('C:\NIKKE_SRUM_ACQ')) ((@($e.Calls) -join '>') + ' / ' + $e.R.Code)
$enW = @(foreach ($c in @(@(@{ ChainReparse = 1 }, 'DEST_CHAIN_REPARSE_OR_UNKNOWN'), @(@{ NotFixed = 1 }, 'DEST_NOT_FIXED_NTFS'), @(@{ Fat = 1 }, 'DEST_NOT_FIXED_NTFS'), @(@{ ParentUnsafe = 1 }, 'DEST_PARENT_UNSAFE_OR_UNKNOWN'),
            @(@{ ChainThrows = 1 }, 'DEST_CHECK_FAILED'), @(@{ ExistsValue = $null }, 'DEST_CHECK_FAILED'), @(@{ ExistsValue = 'maybe' }, 'DEST_CHECK_FAILED'),
            # J-005 loop 1 (S): a non-bool Exists is DEST_CHECK_FAILED ('False' was DEST_TARGET_UNKNOWN; 'True' / 1 were read as "exists")
            @(@{ ExistsValue = 'False' }, 'DEST_CHECK_FAILED'), @(@{ ExistsValue = 'True' }, 'DEST_CHECK_FAILED'), @(@{ ExistsValue = 1 }, 'DEST_CHECK_FAILED'), @(@{ ExistsValue = 0 }, 'DEST_CHECK_FAILED'))) {
        $e = Invoke-Ens $c[0]; if (-not (Test-EnsShape $e.R) -or ($e.R.Code -cne $c[1]) -or $e.R.Created -or ($e.Made -ne 0) -or (@($e.Calls | Where-Object { $_ -like 'GetAcqFolderFacts:*' -or $_ -like 'GetDestinationFacts:*' }).Count -ne 0)) { $c[1] + '=' + $e.R.Code + '/made=' + $e.Made } })
Assert-T 'J5-EN05-ensure-missing-root-chain-refusals-and-non-bool-existence-nothing-created (11 cases)' ($enW.Count -eq 0) ($enW -join ' ; ')
$e = Invoke-Ens @{ CreateThrows = 1 }
Assert-T 'J5-EN06-ensure-create-error-dest-root-create-failed-no-read-back' ((Test-EnsShape $e.R) -and ($e.R.Code -ceq 'DEST_ROOT_CREATE_FAILED') -and (-not $e.R.Created) -and ($e.Made -eq 1) -and (@($e.Calls | Where-Object { $_ -like 'GetAcqFolderFacts:*' }).Count -eq 0)) ((@($e.Calls) -join '>') + ' / ' + $e.R.Code)
$e = Invoke-Ens @{ RaceBeforeCreate = 1 }; $e2 = Invoke-Ens @{ RaceBeforeCreate = 1; CreateNewSemantics = 1 }
Assert-T 'J5-EN07-ensure-root-pre-created-by-someone-else-between-check-and-create-refused' ((Test-EnsShape $e.R) -and ($e.R.Code -ceq 'DEST_FOLDER_OWNER_UNEXPECTED') -and $e.R.Created -and (Test-EnsShape $e2.R) -and ($e2.R.Code -ceq 'DEST_ROOT_CREATE_FAILED') -and (-not $e2.R.Created) -and (@($e2.Calls | Where-Object { $_ -like 'GetAcqFolderFacts:*' }).Count -eq 0)) ($e.R.Code + '/' + $e.R.Created + ' ; ' + $e2.R.Code + '/' + $e2.R.Created)
$enW = @(foreach ($c in @(@(@{ Facts = @{ OwnerSid = $u } }, 'DEST_FOLDER_OWNER_UNEXPECTED'), @(@{ Facts = @{ DaclProtected = $false } }, 'DEST_FOLDER_DACL_NOT_PROTECTED'), @(@{ Facts = @{ EntryCount = 1 } }, 'DEST_FOLDER_NOT_EMPTY'),
            @(@{ Facts = @{ Rules = @($okRules + [pscustomobject]@{ Sid = $u; Allow = $true; Rights = 0x6; Inherited = $false }) } }, 'DEST_FOLDER_DACL_UNEXPECTED'), @(@{ Facts = @{ Rules = @($okRules + [pscustomobject]@{ Sid = 'S-1-5-32-545'; Allow = $true; Rights = 1179817; Inherited = $false }) } }, 'DEST_FOLDER_DACL_UNEXPECTED'),
            @(@{ Facts = @{ Attributes = 0x410 } }, 'DEST_FOLDER_REPARSE_OR_OFFLINE'), @(@{ Facts = @{ Exists = $false } }, 'DEST_FOLDER_MISSING'), @(@{ FactsThrows = 1 }, 'DEST_FOLDER_FACTS_INVALID'),
            @(@{ Facts = @{ Rules = @($okRules[0], $okRules[1]) } }, 'DEST_FOLDER_HANDOFF_CANNOT_READ'), @(@{ Facts = @{ Rules = @([pscustomobject]@{ Sid = 'S-1-5-18'; Allow = $true; Rights = 2032127; Inherited = $true }) } }, 'DEST_FOLDER_DACL_UNEXPECTED'))) {
        $e = Invoke-Ens $c[0]; if (-not (Test-EnsShape $e.R) -or ($e.R.Code -cne $c[1]) -or (-not $e.R.Created) -or ($e.Made -ne 1)) { $c[1] + '=' + $e.R.Code + '/created=' + $e.R.Created } })
Assert-T 'J5-EN08-ensure-created-root-read-back-refusals-reported-as-created (10 cases)' ($enW.Count -eq 0) ($enW -join ' ; ')
$e = Invoke-Ens @{} 'E:\NIKKE_OUT'
Assert-T 'J5-EN09-ensure-other-drive-root-split-into-drive-root-and-leaf' (($e.R.Code -ceq 'OK') -and $e.R.Created -and (@($e.Calls) -ccontains ('NewAcquisitionFolder:E:\|NIKKE_OUT|' + $u))) (@($e.Calls) -join '>')
$fe = New-FakeEnsure @{}; $e = Invoke-Ens @{} 'C:\NIKKE_SRUM_ACQ' $u $fe; $e2 = Invoke-Ens @{} 'C:\NIKKE_SRUM_ACQ' $u $fe
Assert-T 'J5-EN10-ensure-second-call-re-checks-existing-root-no-second-create' (($e.R.Code -ceq 'OK') -and $e.R.Created -and ($e2.R.Code -ceq 'OK') -and (-not $e2.R.Created) -and (@($e2.Calls | Where-Object { $_ -like 'NewAcquisitionFolder:*' }).Count -eq 1) -and ((@($e2.Calls)[-2..-1] -join '>') -ceq 'GetDestinationFacts:C:\NIKKE_SRUM_ACQ>GetAcqFolderFacts:C:\NIKKE_SRUM_ACQ')) (@($e2.Calls) -join '>')
$ensT = $fns['Invoke-SvaEnsureOutputRoot'].Extent.Text
$ensMembers = @([regex]::Matches($ensT, '\$Provider\.([A-Za-z]+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) -join ','
Assert-T 'J5-EN11-ensure-uses-only-chain-destination-create-readback-members-no-forbidden-call' (($ensMembers -ceq 'GetAcqFolderFacts,GetDestinationFacts,GetPathChainFacts,NewAcquisitionFolder') -and ($script:ensForbidden -eq 0) -and ($ensT -cnotmatch 'Remove-|Delete|SetAccessControl|Set-Acl|CreateShadow|RemoveShadow')) ($ensMembers + ' forbidden=' + $script:ensForbidden)
# --- J5-E: entry wiring (Start-SrumVssAcquire.ps1, static AST + the real gated block run with fakes) ---
$entPath = [IO.Path]::Combine($mvp, 'Start-SrumVssAcquire.ps1'); $hoPath = [IO.Path]::Combine($mvp, 'Test-SrumVssHandoff.ps1')
$entT = ([IO.File]::ReadAllText($entPath)).TrimStart([char]0xFEFF); $etk = $null; $epe = $null
$entAst = [System.Management.Automation.Language.Parser]::ParseInput($entT, [ref]$etk, [ref]$epe)
function Find-EntCmd([string]$Name) { @($entAst.FindAll({ param($n) ($n -is [System.Management.Automation.Language.CommandAst]) -and ($n.GetCommandName() -ceq $Name) }.GetNewClosure(), $true)) }
$preCalls = @(Find-EntCmd 'Invoke-SvaPrecheck'); $ensCalls = @(Find-EntCmd 'Invoke-SvaEnsureOutputRoot'); $acqCalls = @(Find-EntCmd 'Invoke-SvaAcquisition'); $nrCalls = @(Find-EntCmd 'New-SvaNotRunResult')
Assert-T 'J5-E01-entry-phase-D-kit-folder-is-own-folder' ((@($epe).Count -eq 0) -and ($preCalls.Count -eq 1) -and ($preCalls[0].Extent.Text -cmatch "Phase = 'D'") -and ($preCalls[0].Extent.Text -cmatch 'KitFolder = \$PSScriptRoot;') -and ($preCalls[0].Extent.Text -cnotmatch 'BinFolder')) $(if ($preCalls.Count -eq 1) { $preCalls[0].Extent.Text } else { [string]$preCalls.Count })
function Test-UnderIf($Node, [string]$Cond, [string]$Part) {
    # $Part 'then' = inside the first clause body; 'else' = inside the else clause
    $c = $Node; while ($null -ne $c.Parent) {
        $pa = $c.Parent
        if (($pa -is [System.Management.Automation.Language.IfStatementAst]) -and ($pa.Clauses[0].Item1.Extent.Text -ceq $Cond)) {
            if (($Part -ceq 'then') -and [object]::ReferenceEquals($pa.Clauses[0].Item2, $c)) { return $true }
            if (($Part -ceq 'else') -and [object]::ReferenceEquals($pa.ElseClause, $c)) { return $true }
        }
        $c = $pa
    }
    return $false
}
$iPassLine = $entT.IndexOf("Write-Output 'PRECHECK_D=PASS'")
$ensOk = ($ensCalls.Count -eq 1) -and ($acqCalls.Count -eq 1) -and ($iPassLine -gt 0) -and ($iPassLine -lt $ensCalls[0].Extent.StartOffset) -and ($ensCalls[0].Extent.StartOffset -lt $acqCalls[0].Extent.StartOffset)
$ensOk = $ensOk -and ($ensCalls[0].Extent.Text -cmatch 'OutputRoot = \$OutputRoot; HandoffUserSid = \$HandoffUserSid') -and ($ensCalls[0].Extent.Text -cmatch '\$provider\z') -and (Test-UnderIf $ensCalls[0] '$pc.Pass' 'then') -and (Test-UnderIf $acqCalls[0] '$pc.Pass' 'then')
$nrEns = @($nrCalls | Where-Object { ($_.Extent.Text -cmatch '\[string\]\$er\.Code') -and (Test-UnderIf $_ "`$er.Code -cne 'OK'" 'then') })
$ensOk = $ensOk -and (Test-UnderIf $acqCalls[0] "`$er.Code -cne 'OK'" 'else') -and ($nrEns.Count -eq 1)
# J-005 loop 1: the ensure refusal line is 'DEST_ROOT=STOP: <code>' (no second PRECHECK_D line) and the created notice is printed only on OK
$ensOk = $ensOk -and ($entT.Contains("Write-Output ('DEST_ROOT=STOP: ' + `$er.Code)")) -and (-not $entT.Contains("Write-Output ('PRECHECK_D=STOP: ' + `$er.Code)")) -and ([regex]::Matches($entT, "'PRECHECK_D=STOP: '").Count -eq 1)
Assert-T 'J5-E02-entry-ensure-after-precheck-D-pass-before-acquisition-non-ok-not-run' $ensOk ("pass=$iPassLine ens=" + $(if ($ensCalls.Count) { $ensCalls[0].Extent.StartOffset }) + ' acq=' + $(if ($acqCalls.Count) { $acqCalls[0].Extent.StartOffset }) + ' nr=' + $nrEns.Count)
# the REAL gated block of the entry (the 'if ($pc.Pass) { ... }' statement, taken by AST) run with a fake ensure provider and a
# stub acquisition that only counts calls: the acquisition runs only when the ensure step said OK.
$passIf = $entAst.Find({ param($n) ($n -is [System.Management.Automation.Language.IfStatementAst]) -and ($n.Clauses[0].Item1.Extent.Text -ceq '$pc.Pass') }, $true)
function Invoke-J5EntryBlock($Cfg, [string]$Root) {
    $script:j5Acq = 0; $fpE = New-FakeEnsure $Cfg; $blk = $passIf.Extent.Text
    $all = @(& {
            function Invoke-SvaAcquisition($Request, $Provider) { $script:j5Acq++; [pscustomobject]@{ Status = 'COMPLETE'; ExitCode = 0; StopCode = $null } }
            $pc = [pscustomobject]@{ Pass = $true; Codes = @(); Calls = @('GetEnvironmentFacts', 'GetKitFileFacts:x') }
            $OutputRoot = $Root; $HandoffUserSid = $u; $provider = $fpE; $res = $null
            . ([ScriptBlock]::Create($blk))
            [pscustomobject]@{ J5Res = $res }
        })
    return [pscustomobject]@{ Lines = @($all | Where-Object { $_ -is [string] }); Res = @($all | Where-Object { $_ -isnot [string] })[-1].J5Res; Acq = $script:j5Acq; Calls = @($fpE.State.Calls.ToArray()) }
}
$b1 = Invoke-J5EntryBlock @{ CreateThrows = 1 } 'C:\NIKKE_SRUM_ACQ'; $b2 = Invoke-J5EntryBlock @{ Facts = @{ OwnerSid = $u } } 'C:\NIKKE_SRUM_ACQ'; $b3 = Invoke-J5EntryBlock @{} 'C:\NIKKE_SRUM_ACQ'; $b4 = Invoke-J5EntryBlock @{ Exists = 'C:\NIKKE_SRUM_ACQ' } 'C:\NIKKE_SRUM_ACQ'
$b5 = Invoke-J5EntryBlock @{ Exists = 'C:\NIKKE_SRUM_ACQ'; DestFacts = @{ RootOwnerSid = $u } } 'C:\NIKKE_SRUM_ACQ'
$infoC = 'INFO dest_root=created (new admin-only output root, checked)'
function Test-NoInfoNoPd($B) { return ((@($B.Lines | Where-Object { $_ -like 'INFO dest_root=created*' -or $_ -like 'PRECHECK_D=STOP*' }).Count -eq 0)) }
# J-005 loop 1 (S): 'DEST_ROOT=STOP: <code>' replaces the second PRECHECK_D line; no created notice when the ensure step refused (b2)
$bOk = ($b1.Acq -eq 0) -and ($b1.Res.Status -ceq 'NOT_RUN') -and ($b1.Res.ExitCode -eq 2) -and ($b1.Res.StopCode -ceq 'DEST_ROOT_CREATE_FAILED') -and ($b1.Lines -ccontains 'DEST_ROOT=STOP: DEST_ROOT_CREATE_FAILED') -and (Test-NoInfoNoPd $b1)
$bOk = $bOk -and ($b2.Acq -eq 0) -and ($b2.Res.StopCode -ceq 'DEST_FOLDER_OWNER_UNEXPECTED') -and ($b2.Res.ExitCode -eq 2) -and ($b2.Lines -ccontains 'DEST_ROOT=STOP: DEST_FOLDER_OWNER_UNEXPECTED') -and (Test-NoInfoNoPd $b2)
$bOk = $bOk -and ($b3.Acq -eq 1) -and ($b3.Res.Status -ceq 'COMPLETE') -and ($b3.Lines -ccontains $infoC) -and ($b4.Acq -eq 1) -and (@($b4.Lines | Where-Object { $_ -like 'INFO dest_root=created*' }).Count -eq 0) -and (@($b4.Calls | Where-Object { $_ -like 'NewAcquisitionFolder:*' }).Count -eq 0) -and (@($b4.Calls) -ccontains 'GetDestinationFacts:C:\NIKKE_SRUM_ACQ')
$bOk = $bOk -and ($b5.Acq -eq 0) -and ($b5.Res.StopCode -ceq 'DEST_ROOT_OWNER_NOT_ADMIN') -and ($b5.Res.ExitCode -eq 2) -and ($b5.Lines -ccontains 'DEST_ROOT=STOP: DEST_ROOT_OWNER_NOT_ADMIN') -and (Test-NoInfoNoPd $b5) -and (@($b5.Calls | Where-Object { $_ -like 'NewAcquisitionFolder:*' }).Count -eq 0)
Assert-T 'J5-E03-entry-gated-block-run-with-fakes-acquisition-only-after-ensure-ok-dest-root-stop-line' $bOk ('b1=' + $b1.Acq + '/' + $b1.Res.StopCode + '/' + ($b1.Lines -join '|') + ' b2=' + $b2.Acq + '/' + ($b2.Lines -join '|') + ' b3=' + $b3.Acq + '/' + ($b3.Lines -join '|') + ' b4=' + $b4.Acq + ' b5=' + $b5.Acq + '/' + ($b5.Lines -join '|'))
# J-005 loop 1: the REAL PlanOnly destination block of the entry (the 'if ($OutputRoot) { ... }' inside 'if ($PlanOnly)', taken by
# AST) run with the fake ensure provider: bad text -> 'DEST_<code>' with no provider call; missing -> MISSING_WOULD_BE_CREATED /
# MISSING_REFUSED (<code>); existing -> the destination check result. Nothing is ever created.
$planIf = $entAst.Find({ param($n) ($n -is [System.Management.Automation.Language.IfStatementAst]) -and ($n.Clauses[0].Item1.Extent.Text -ceq '$PlanOnly') }, $true)
$destIf = $null; if ($null -ne $planIf) { $destIf = $planIf.Find({ param($n) ($n -is [System.Management.Automation.Language.IfStatementAst]) -and ($n.Clauses[0].Item1.Extent.Text -ceq '$OutputRoot') }, $true) }
function Invoke-J5PlanDest($Cfg, [string]$Root) {
    $fpE = New-FakeEnsure $Cfg; $blk = $destIf.Extent.Text
    $d = & { $OutputRoot = $Root; $provider = $fpE; $dest = 'NOT_GIVEN'; . ([ScriptBlock]::Create($blk)); $dest }
    return [pscustomobject]@{ Dest = [string]$d; Calls = @($fpE.State.Calls.ToArray()) }
}
$pdW = New-Object System.Collections.Generic.List[string]
if ($null -eq $destIf) { $pdW.Add('planonly_block_not_found') } else {
    foreach ($c in @(@(@{}, 'C:\a\b', 'DEST_PATH_INVALID', 0), @(@{}, 'C:\NIKKE SRUM', 'DEST_PATH_INVALID', 0), @(@{}, 'C:\NIKKE_SRUM_ACQ', 'MISSING_WOULD_BE_CREATED', -1),
            @(@{}, 'C:\OneDrive', 'MISSING_REFUSED (DEST_CLOUD_OR_UNKNOWN)', -1), @(@{ ParentUnsafe = 1 }, 'C:\NIKKE_SRUM_ACQ', 'MISSING_REFUSED (DEST_PARENT_UNSAFE_OR_UNKNOWN)', -1),
            @(@{ ChainReparse = 1 }, 'C:\NIKKE_SRUM_ACQ', 'MISSING_REFUSED (DEST_CHAIN_REPARSE_OR_UNKNOWN)', -1), @(@{ Exists = 'C:\NIKKE_SRUM_ACQ' }, 'C:\NIKKE_SRUM_ACQ', 'OK', -1),
            @(@{ Exists = 'C:\NIKKE_SRUM_ACQ'; DestFacts = @{ RootOwnerSid = $u } }, 'C:\NIKKE_SRUM_ACQ', 'DEST_ROOT_OWNER_NOT_ADMIN', -1))) {
        $g = Invoke-J5PlanDest $c[0] $c[1]
        $bad = ($g.Dest -cne $c[2]) -or (@($g.Calls | Where-Object { $_ -like 'NewAcquisitionFolder:*' -or $_ -like 'FORBIDDEN:*' }).Count -ne 0) -or (($c[3] -eq 0) -and ($g.Calls.Count -ne 0))
        if ($bad) { $pdW.Add($c[1] + '=' + $g.Dest + '/' + (@($g.Calls) -join '>')) }
    }
}
Assert-T 'J5-E06-entry-planonly-destination-texts-real-block-with-fakes-nothing-created (8 cases)' ($pdW.Count -eq 0) ($pdW -join ' ; ')
function Get-J5CodeTokens([string]$Path) { $t = ([IO.File]::ReadAllText($Path)).TrimStart([char]0xFEFF); $tt = $null; $ee = $null; $null = [System.Management.Automation.Language.Parser]::ParseInput($t, [ref]$tt, [ref]$ee); @($tt | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ' }
$entCode = Get-J5CodeTokens $entPath; $hoCode = Get-J5CodeTokens $hoPath; $preCode = Get-J5CodeTokens ([IO.Path]::Combine($mvp, 'Invoke-SrumVssPrecheck.ps1'))
Assert-T 'J5-E04-no-bin-folder-or-installer-reference-in-entry-and-handoff-code' (($entCode -cnotmatch '(?i)BinFolder|Install-SrumBBin|Invoke-SvaPrepareFolders|NIKKE_SRUM_BIN') -and ($hoCode -cnotmatch '(?i)BinFolder|Install-SrumBBin|Invoke-SvaPrepareFolders|NIKKE_SRUM_BIN') -and ($preCode -cnotmatch 'Invoke-SvaPrepareFolders|BinFolder =|PRECHECK_NOT_RUN_FROM_BIN') -and -not [IO.File]::Exists([IO.Path]::Combine($mvp, 'Install-SrumBBin.ps1')))
# J-005 loop 1 (S): fix loop 1 edited a COMMENT inside Test-SvaLaunchArgs, so the pin is now over its CODE tokens (comments and
# new lines excluded, joined by one space): 82418de3... = the same value for the jacc2 (J-003 acc2) module, computed 2026-12-04.
$laE = $fns['Test-SvaLaunchArgs'].Extent
$laT = @($tk | Where-Object { ($_.Kind -ne 'Comment') -and ($_.Kind -ne 'NewLine') -and ($_.Extent.StartOffset -ge $laE.StartOffset) -and ($_.Extent.EndOffset -le $laE.EndOffset) } | ForEach-Object { $_.Text }) -join ' '
$laSha = Get-SvaSha256OfBytes ((New-Object Text.UTF8Encoding($false)).GetBytes($laT))
$iLa = $entT.IndexOf('$launch = @(Test-SvaLaunchArgs ([Environment]::GetCommandLineArgs())'); $iLaRef = $entT.IndexOf("if (`$launch.Count -ne 0) { Write-Output ('REFUSED ' + (`$launch -join ',')); exit 2 }"); $iProvE = $entT.IndexOf('$provider = New-SvaRealPrecheckProvider (New-SvaRealProvider)')
$laBy = (@(Test-SvaLaunchArgs @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', 'x.ps1') $px $sd) -join ','); $laUn = (@(Test-SvaLaunchArgs @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Unrestricted', '-File', 'x.ps1') $px $sd) -join ',')
$laJp = (@(Test-SvaLaunchArgs @($px, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', ($kitDefault + '\Start-SrumVssAcquire.ps1')) $px $sd) -join ',')
# J-005-R1 (S): re-pinned over the NEW code tokens (cfe1f60a..., computed 2026-12-04). The ONLY token difference to jacc2 is the
# policy regex literal: replacing it by the jacc2 literal must give the jacc2 token pin 82418de3... again, and the literal occurs once.
$laNewLit = "'^(?i:RemoteSigned|Bypass)$'"; $laOldLit = "'^(?i:RemoteSigned)$'"
$laBackSha = Get-SvaSha256OfBytes ((New-Object Text.UTF8Encoding($false)).GetBytes($laT.Replace($laNewLit, $laOldLit)))
$laLitN = [regex]::Matches($laT, [regex]::Escape($laNewLit)).Count
Assert-T 'J5-E05-J005R1-launch-contract-only-diff-vs-jacc2-is-policy-literal-bypass-accepted-unrestricted-refused' (($laSha -ceq 'cfe1f60a0588e599885e89dfd1dd973339952296950db3b67ece82365f7df535') -and ($laBackSha -ceq '82418de3653402595398ee288b76c388ed6ea6c2dbe851eec1596ba17bcb2717') -and ($laLitN -eq 1) -and ($iLa -gt 0) -and ($iLaRef -gt $iLa) -and ($iProvE -gt $iLaRef) -and ($laBy -ceq '') -and ($laUn -ceq 'LAUNCH_NOT_REMOTESIGNED') -and ($laJp -ceq '')) ("sha=$laSha back=$laBackSha lit=$laLitN la=$iLa ref=$iLaRef prov=$iProvE by=$laBy un=$laUn jp=$laJp")
# J5R1-L01: the accept / refuse matrix of the start contract (synthetic argument arrays only; no process is ever started with Bypass)
$lmOk = [ordered]@{ 'remotesigned' = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', 'x.ps1'); 'bypass' = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', 'x.ps1')
    'slash_ep_bypass' = @('/nop', '/noni', '/ep', 'bypass', '/file', 'x.ps1'); 'ex_BYPASS' = @('-nop', '-noni', '-ex', 'BYPASS', '-file', 'x.ps1'); 'exec_ByPaSs' = @('-NoProfile', '-NonInteractive', '-exec', 'ByPaSs', '-File', 'x.ps1')
    'executionpolicy_full_lower' = @('-noprofile', '-noninteractive', '-executionpolicy', 'remotesigned', '-file', 'x.ps1'); 'bypass_then_args_after_file' = @('-NoProfile', '-NonInteractive', '-ep', 'Bypass', '-File', 'x.ps1', '-ExecutionPolicy', 'Unrestricted')
    'bypass_before_noprofile' = @('-ep', 'Bypass', '-NoProfile', '-NonInteractive', '-File', 'x.ps1') }
$lmBad = [ordered]@{ 'unrestricted' = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Unrestricted', '-File', 'x.ps1'); 'allsigned' = @('-NoProfile', '-NonInteractive', '-ep', 'AllSigned', '-File', 'x.ps1')
    'default' = @('-NoProfile', '-NonInteractive', '-ep', 'Default', '-File', 'x.ps1'); 'undefined' = @('-NoProfile', '-NonInteractive', '-ep', 'Undefined', '-File', 'x.ps1'); 'restricted' = @('-NoProfile', '-NonInteractive', '-ep', 'Restricted', '-File', 'x.ps1')
    'remotesignedx' = @('-NoProfile', '-NonInteractive', '-ep', 'RemoteSignedX', '-File', 'x.ps1'); 'bypassx' = @('-NoProfile', '-NonInteractive', '-ep', 'BypassX', '-File', 'x.ps1'); 'by_pass_space' = @('-NoProfile', '-NonInteractive', '-ep', 'By pass', '-File', 'x.ps1')
    'empty_value' = @('-NoProfile', '-NonInteractive', '-ep', '', '-File', 'x.ps1'); 'missing_value' = @('-NoProfile', '-NonInteractive', '-ep', '-File', 'x.ps1'); 'missing_switch' = @('-NoProfile', '-NonInteractive', '-File', 'x.ps1')
    'bypass_only_after_file' = @('-NoProfile', '-NonInteractive', '-File', 'x.ps1', '-ExecutionPolicy', 'Bypass'); 'two_ep_bypass_bypass' = @('-NoProfile', '-NonInteractive', '-ep', 'Bypass', '-ep', 'Bypass', '-File', 'x.ps1')
    'two_ep_rs_bypass' = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '/ep', 'Bypass', '-File', 'x.ps1'); 'two_ep_bypass_unrestricted' = @('-NoProfile', '-NonInteractive', '-ex', 'Bypass', '-ExecutionPolicy', 'Unrestricted', '-File', 'x.ps1')
    'colon_form' = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy:Bypass', '-File', 'x.ps1') }
$lmW = New-Object System.Collections.Generic.List[string]
foreach ($k in $lmOk.Keys) { $g = (@(Test-SvaLaunchArgs (@($px) + $lmOk[$k]) $px $sd) -join ','); if ($g -cne '') { $lmW.Add('ok:' + $k + '=' + $g) } }
foreach ($k in $lmBad.Keys) { $g = (@(Test-SvaLaunchArgs (@($px) + $lmBad[$k]) $px $sd) -join ','); if ($g -cne 'LAUNCH_NOT_REMOTESIGNED') { $lmW.Add('bad:' + $k + '=' + $g) } }
Assert-T ('J5R1-L01-execution-policy-matrix (' + $lmOk.Count + ' accepted incl. /ep bypass, -ex BYPASS; ' + $lmBad.Count + ' refused incl. Bypass after -File, two switches)') ($lmW.Count -eq 0) ($lmW -join ' ; ')
# J5R1-L02: Bypass does not relax any other launch rule, and the entry still refuses a group-policy execution policy (Get-SvaPolicyCodes)
$l2 = @((@(Test-SvaLaunchArgs @($px, '-NonInteractive', '-ep', 'Bypass', '-File', 'x.ps1') $px $sd) -join ','), (@(Test-SvaLaunchArgs @($px, '-NoProfile', '-ep', 'Bypass', '-File', 'x.ps1') $px $sd) -join ','),
    (@(Test-SvaLaunchArgs @($px, '-NoProfile', '-NonInteractive', '-ep', 'Bypass', '-Command', 'x') $px $sd) -join ','), (@(Test-SvaLaunchArgs @($px, '-NoProfile', '-NonInteractive', '-ep', 'Bypass', '-File', 'x.ps1') 'C:\Users\x\powershell.exe' $sd) -join ','),
    (@(Test-SvaLaunchArgs @($px, '-NoProfile', '-NonInteractive', '-ep', 'Bypass', '-ec', 'AAAA') $px $sd) -join ','))
Assert-T 'J5R1-L02-bypass-keeps-noprofile-noninteractive-file-system-powershell-and-gpo-rules' ((($l2 -join ' | ') -ceq 'LAUNCH_NOT_NOPROFILE | LAUNCH_NOT_NONINTERACTIVE | LAUNCH_NOT_FILE,LAUNCH_COMMAND_MODE | LAUNCH_NOT_SYSTEM_POWERSHELL | LAUNCH_NOT_FILE,LAUNCH_COMMAND_MODE') -and ((@(Get-SvaPolicyCodes @{ MachinePolicy = 'Bypass'; UserPolicy = 'Undefined' }) -join ',') -ceq 'MACHINE_POLICY_SET_OR_UNKNOWN') -and ((@(Get-SvaPolicyCodes @{ MachinePolicy = 'Undefined'; UserPolicy = 'Bypass' }) -join ',') -cne '')) ($l2 -join ' | ')
# --- J5-R: real provider static check (never called by these tests) ---
$pcfT = [regex]::Match($rppT, '(?s)\$p\.GetPathChainFacts = \{.*?\n    \}').Value; $gdtT = [regex]::Match($rppT, '\$p\.GetDriveType = \{[^\r\n]*').Value
Assert-T 'J5-R01-real-path-chain-exists-covers-a-file-at-the-root-path-and-drive-type-reader-read-only' (($pcfT -cmatch '\$ex = \(\$di\.Exists -or \[IO\.File\]::Exists\(\$path\)\)') -and ($gdtT -cmatch 'IO\.DriveInfo') -and ($gdtT -cmatch '\.DriveType') -and ($gdtT -cnotmatch 'Set-|Remove-|Create|Delete|Write')) $gdtT
# J5C-R02 (PR-C loop 1): the real GetKitChainFacts is attributes-only (no ACL / owner read; works on FAT / exFAT), walks to the root,
# and treats -1 or 0x400 as a reparse chain.
$kcfT = [regex]::Match($rppT, '(?s)\$p\.GetKitChainFacts = \{.*?\n    \}').Value
Assert-T 'J5C-R02-real-kit-chain-reader-attributes-only-walks-to-root-no-acl-or-owner-read' (($kcfT.Length -gt 0) -and ($kcfT -cnotmatch 'GetAccessControl|GetOwner|GetAccessRules|Get-Acl') -and ($kcfT -cmatch '\.Attributes') -and ($kcfT -cmatch '\(\$a -eq -1\) -or \(\(\$a -band 0x400\) -ne 0\)') -and ($kcfT -cmatch '\$cur = \$cur\.Parent') -and ($kcfT -cmatch 'Exists = \[bool\]\$di\.Exists; ChainReparse = \$rp') -and ($kcfT -cnotmatch 'Set-|Remove-|Create|Delete|Write|Open\(')) $kcfT
# --- J5-H: ConvertTo-SvaHashListText ordinal order, independent of the thread culture ---
$hn = @('sru_x.log', 'SRUtmp.log', 'SRUa.log', 'SRU-a.log', 'SRUDB.dat', 'SRU_b.log', 'SRU00001.log', 'SRU.chk')
$hFiles = @(for ($i = 0; $i -lt $hn.Count; $i++) { [pscustomobject]@{ Name = $hn[$i]; Verdict = 'verified'; DestSha256 = ([string][char](97 + $i) * 64) } }) + [pscustomobject]@{ Name = 'SRU.log'; Verdict = 'copy_failed'; DestSha256 = $null }
$ordExp = [string[]]$hn.Clone(); [Array]::Sort($ordExp, [StringComparer]::Ordinal)
$hOut = [ordered]@{}; $cultOrder = [ordered]@{}
foreach ($cn in @('en-US', 'ja-JP', 'th-TH')) {
    $ci = New-Object Globalization.CultureInfo $cn
    $o = & {
        $th = [Threading.Thread]::CurrentThread; $oc = $th.CurrentCulture
        try { $th.CurrentCulture = $ci; [pscustomobject]@{ Seen = [Globalization.CultureInfo]::CurrentCulture.Name; Text = (ConvertTo-SvaHashListText $hFiles); Culture = (@($hn | Sort-Object -CaseSensitive) -join ',') } } finally { $th.CurrentCulture = $oc }
    }
    $hOut[$cn] = $o; $cultOrder[$cn] = $o.Culture
}
$names0 = @(([string]$hOut['en-US'].Text).Split("`n") | Where-Object { $_ } | ForEach-Object { $_.Substring(64 + 2 + 11) })
$hOk = (($hOut.Keys | ForEach-Object { $hOut[$_].Seen }) -join ',') -ceq 'en-US,ja-JP,th-TH'
$hOk = $hOk -and (($names0 -join ',') -ceq ($ordExp -join ',')) -and ($cultOrder['en-US'] -cne ($ordExp -join ',')) -and ($hOut['en-US'].Text -ceq $hOut['ja-JP'].Text) -and ($hOut['en-US'].Text -ceq $hOut['th-TH'].Text)
$hOk = $hOk -and ([string]$hOut['en-US'].Text).EndsWith("`n") -and (([string]$hOut['en-US'].Text) -cnotmatch "`r") -and (([string]$hOut['en-US'].Text) -cnotmatch 'SRU\.log') -and ((ConvertTo-SvaHashListText @()) -ceq '') -and ((ConvertTo-SvaHashListText @($hFiles[0])) -ceq (('a' * 64) + "  srum_files/sru_x.log`n"))
Assert-T 'J5-H01-hash-list-ordinal-order-identical-under-en-US-ja-JP-th-TH-differs-from-culture-sort' $hOk ('ordinal=' + ($ordExp -join ',') + ' got=' + ($names0 -join ',') + ' culture=' + $cultOrder['en-US'])
# --- J5-C: FIX-R04 invariant date texts under foreign cultures (thread culture only; OS settings untouched) ---
$inv = [Globalization.CultureInfo]::InvariantCulture
$utcStyle = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
function Test-J5Leaf([string]$Leaf, [string]$Prefix, $From, $To) {
    $m = [regex]::Match([string]$Leaf, ('^' + $Prefix + '([0-9]{8}T[0-9]{6})Z_[0-9a-f]{8}\z')); if (-not $m.Success) { return $false }
    $d = [DateTime]::MinValue; if (-not [DateTime]::TryParseExact($m.Groups[1].Value, 'yyyyMMdd\THHmmss', $inv, $utcStyle, [ref]$d)) { return $false }
    if (($d.Year -lt 2020) -or ($d.Year -gt 2100)) { return $false }
    if (($null -ne $From) -and (($d -lt $From) -or ($d -gt $To))) { return $false }
    return $true
}
function Test-J5Iso($Text, $From, $To) {
    if (-not ($Text -is [string]) -or ($Text -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z')) { return $false }
    $d = [DateTime]::MinValue; if (-not [DateTime]::TryParseExact($Text, 'yyyy-MM-dd\THH\:mm\:ss\Z', $inv, $utcStyle, [ref]$d)) { return $false }
    if (($d.Year -lt 2020) -or ($d.Year -gt 2100)) { return $false }
    if (($null -ne $From) -and (($d -lt $From) -or ($d -gt $To))) { return $false }
    return $true
}
function Get-J5JsonValues([string]$Json, [string]$Key) { @([regex]::Matches($Json, ('"' + $Key + '":\s*(null|"([^"]*)")')) | ForEach-Object { if ($_.Groups[1].Value -ceq 'null') { $null } else { $_.Groups[2].Value } }) }
$fixD = New-Object DateTime 2026, 12, 4, 1, 2, 3, ([DateTimeKind]::Utc)
$j5Cul = [ordered]@{
    'ja-JP' = @({ New-Object Globalization.CultureInfo 'ja-JP' }, 'ja-JP', 'GregorianCalendar', ':')
    'en-US' = @({ New-Object Globalization.CultureInfo 'en-US' }, 'en-US', 'GregorianCalendar', ':')
    'th-TH' = @({ New-Object Globalization.CultureInfo 'th-TH' }, 'th-TH', 'ThaiBuddhistCalendar', ':')
    'ar-SA' = @({ New-Object Globalization.CultureInfo 'ar-SA' }, 'ar-SA', 'UmAlQuraCalendar', ':')
    'en-US-dot-time-dash-date' = @({ $c = (New-Object Globalization.CultureInfo 'en-US').Clone(); $c.DateTimeFormat.TimeSeparator = '.'; $c.DateTimeFormat.DateSeparator = '-'; $c }, 'en-US', 'GregorianCalendar', '.') }
$negInfo = New-Object System.Collections.Generic.List[string]; $negOk = $true; $negTh = $false; $negDot = $false
foreach ($cn in $j5Cul.Keys) {
    $spec = $j5Cul[$cn]; $ci = $null; try { $ci = & $spec[0] } catch { $ci = $null }
    if ($null -eq $ci) { $script:skip++; Write-Output ('SKIP J5-C-' + $cn + ' culture not constructible on this system'); continue }
    # culture set, used and checked INSIDE this one script block (PS 5.1 may reset the thread culture between pipelines); restored in finally
    $o = & {
        $th = [Threading.Thread]::CurrentThread; $oc = $th.CurrentCulture; $ou = $th.CurrentUICulture
        try {
            $th.CurrentCulture = $ci; $th.CurrentUICulture = $ci
            $cb = [Globalization.CultureInfo]::CurrentCulture; $seenB = $cb.Name + '|' + $cb.Calendar.GetType().Name + '|' + $cb.DateTimeFormat.TimeSeparator
            $t0 = [DateTime]::UtcNow; $c = Invoke-Case @{}; $t1 = [DateTime]::UtcNow
            $ca = [Globalization.CultureInfo]::CurrentCulture; $seenA = $ca.Name + '|' + $ca.Calendar.GetType().Name + '|' + $ca.DateTimeFormat.TimeSeparator
            $mj = $null; $ho = $null; if ($null -ne $c.R.AcqFolder) { $mj = [IO.File]::ReadAllText([IO.Path]::Combine($c.R.AcqFolder, 'acquisition_manifest.json')); $ho = Test-SvaHandoffFolder $c.R.AcqFolder }
            # negative control: the OLD (pre FIX-R04) expressions under this culture vs the invariant text
            $neg = [pscustomobject]@{ OldF = $fixD.ToString('yyyyMMddTHHmmssZ'); OldM = $fixD.ToString('yyyy-MM-ddTHH:mm:ssZ'); NewF = $fixD.ToString('yyyyMMdd\THHmmss\Z', $inv); NewM = $fixD.ToString('yyyy-MM-dd\THH\:mm\:ss\Z', $inv)
                SeenN = ([Globalization.CultureInfo]::CurrentCulture.Name + '|' + [Globalization.CultureInfo]::CurrentCulture.Calendar.GetType().Name + '|' + [Globalization.CultureInfo]::CurrentCulture.DateTimeFormat.TimeSeparator) }
            [pscustomobject]@{ C = $c; T0 = $t0; T1 = $t1; SeenB = $seenB; SeenA = $seenA; MJ = $mj; HO = $ho; Neg = $neg }
        } finally { $th.CurrentCulture = $oc; $th.CurrentUICulture = $ou }
    }
    $want = $spec[1] + '|' + $spec[2] + '|' + $spec[3]
    $from = $o.T0.AddTicks(-($o.T0.Ticks % [TimeSpan]::TicksPerSecond)).AddSeconds(-1); $to = $o.T1.AddSeconds(1)
    $r = $o.C.R; $m = $r.Manifest; $why = New-Object System.Collections.Generic.List[string]
    if (($o.SeenB -cne $want) -or ($o.SeenA -cne $want) -or ($o.Neg.SeenN -cne $want)) { $why.Add('culture_not_active:' + $o.SeenB + '/' + $o.SeenA) }
    if (($r.Status -cne 'COMPLETE') -or ($r.ExitCode -ne 0) -or ($o.HO -cne 'OK')) { $why.Add('run:' + $r.Status + '/' + $r.ExitCode + '/' + $o.HO + '/' + $r.StopCode) }
    $leaf = [IO.Path]::GetFileName([string]$r.AcqFolder); if (-not (Test-J5Leaf $leaf 'NIKKE_SRUM_ACQ_' $from $to)) { $why.Add('folder:' + $leaf) }
    $tmpLeaf = [IO.Path]::GetFileName([string]$o.C.P.State.Cfg['Tmp']); if ((-not (Test-J5Leaf $tmpLeaf 'NIKKE_SRUM_TMP_' $from $to)) -or ($tmpLeaf.Replace('NIKKE_SRUM_TMP_', '') -cne $leaf.Replace('NIKKE_SRUM_ACQ_', ''))) { $why.Add('tmp:' + $tmpLeaf) }
    if ($null -ne $m) {
        foreach ($kv in @(@('run_start_utc', $m.run_start_utc), @('run_end_utc', $m.run_end_utc), @('install_date_utc', $m.snapshot.install_date_utc))) { if (-not (Test-J5Iso $kv[1] $from $to)) { $why.Add($kv[0] + ':' + [string]$kv[1]) } }
        $slw = @($m.files | ForEach-Object { $_.snapshot_last_write_utc }); if (($slw.Count -ne 7) -or (@($slw | Where-Object { -not (Test-J5Iso $_ $null $null) }).Count -ne 0)) { $why.Add('snapshot_last_write_utc:' + ($slw -join ',')) }
        $js = @(Get-J5JsonValues ([string]$o.MJ) 'run_start_utc') + @(Get-J5JsonValues ([string]$o.MJ) 'run_end_utc') + @(Get-J5JsonValues ([string]$o.MJ) 'install_date_utc')
        if ((($js -join ',') -cne (@($m.run_start_utc, $m.run_end_utc, $m.snapshot.install_date_utc) -join ',')) -or ((@(Get-J5JsonValues ([string]$o.MJ) 'snapshot_last_write_utc') -join ',') -cne ($slw -join ','))) { $why.Add('json_differs:' + ($js -join ',')) }
    } else { $why.Add('no_manifest') }
    Assert-T ('J5-C-' + $cn + '-acquisition-folder-and-manifest-times-invariant (' + $want + ')') ($why.Count -eq 0) ($why -join ' ; ')
    # negative control bookkeeping (the new expressions must ALWAYS equal the invariant text)
    $n = $o.Neg; $negInfo.Add($cn + ': old_folder=' + $n.OldF + ' old_manifest=' + $n.OldM)
    if (($n.NewF -cne '20261204T010203Z') -or ($n.NewM -cne '2026-12-04T01:02:03Z')) { $negOk = $false }
    if ($cn -ceq 'th-TH') { $negTh = ($n.OldF -cne $n.NewF) -and ($n.OldM -cne $n.NewM) -and (-not (Test-J5Leaf ('NIKKE_SRUM_ACQ_' + $n.OldF + '_0123abcd') 'NIKKE_SRUM_ACQ_' $null $null)) -and (-not (Test-J5Iso $n.OldM $null $null)) -and (Test-J5Leaf ('NIKKE_SRUM_ACQ_' + $n.NewF + '_0123abcd') 'NIKKE_SRUM_ACQ_' $null $null) -and (Test-J5Iso $n.NewM $null $null) }
    if ($cn -ceq 'en-US-dot-time-dash-date') { $negDot = ($n.OldM -cne $n.NewM) -and (-not (Test-J5Iso $n.OldM $null $null)) -and ($n.OldF -ceq $n.NewF) }
}
Assert-T 'J5-C06-negative-control-old-expressions-differ-and-are-rejected-under-th-TH-and-dot-separator' ($negOk -and $negTh -and $negDot) ($negInfo -join ' ; ')
foreach ($ni in $negInfo) { Write-Output ('INFO J5-C06 ' + $ni + ' (invariant: 20261204T010203Z / 2026-12-04T01:02:03Z)') }
Write-Output ('INFO retired installer tests reported as SKIP: ' + $script:retired)

Write-Output ('SUMMARY PASS=' + $script:pass + ' FAIL=' + $script:fail + ' SKIP=' + $script:skip)
if ($script:fail -eq 0) { exit 0 } else { exit 1 }
