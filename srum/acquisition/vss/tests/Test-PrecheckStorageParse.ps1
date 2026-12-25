#Requires -Version 5.1
# Test-PrecheckStorageParse.ps1 -- VSS-R12: synthetic check of the shadow-storage volume reference parser.
# r7 (B-R18): the parser moved unchanged from the r6 procedure (Get-PcStorageVolumeId) into the pinned module
# (Get-SvaStorageVolumeId, used by Invoke-SvaPrecheck). The 10 cases below are unchanged; only the source of the function changed
# (module AST instead of the procedure's code block). Inputs are LOCAL objects only: New-CimInstance -ClientOnly (no WMI / CIM
# call) and plain strings. Writes nothing.
param([switch]$ConfirmSyntheticRun)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $ConfirmSyntheticRun) { Write-Output 'NOT_CONFIRMED'; exit 3 }
$mod = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'NIKKE-SrumVssAcquire.ps1')
$tk = $null; $pe = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput(([IO.File]::ReadAllText($mod)).TrimStart([char]0xFEFF), [ref]$tk, [ref]$pe)
$found = 0
foreach ($want in 'Get-SvaFact', 'Get-SvaStorageVolumeId') {
    $f = $ast.Find({ param($n) ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($n.Name -eq $want) }.GetNewClosure(), $true)
    if ($null -ne $f) { . ([ScriptBlock]::Create($f.Extent.Text)); $found++ }
}
if ($found -ne 2) { Write-Output 'STOP function not found'; exit 2 }
function Get-PcStorageVolumeId($Entry) { return (Get-SvaStorageVolumeId $Entry) }
$script:pass = 0; $script:fail = 0
function Assert-T([string]$Name, [bool]$Ok) { if ($Ok) { $script:pass++; Write-Output ('PASS ' + $Name) } else { $script:fail++; Write-Output ('FAIL ' + $Name) } }
$id = '\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\'
$ci = New-CimInstance -ClassName Win32_Volume -Namespace root/cimv2 -Property @{ DeviceID = $id } -ClientOnly
$ciOther = New-CimInstance -ClassName Win32_DiskDrive -Namespace root/cimv2 -Property @{ DeviceID = $id } -ClientOnly
$ciBad = New-CimInstance -ClassName Win32_Volume -Namespace root/cimv2 -Property @{ DeviceID = 'C:\' } -ClientOnly
$ciNoKey = New-CimInstance -ClassName Win32_Volume -Namespace root/cimv2 -Property @{ Name = 'x' } -ClientOnly
$e = { param($v) [pscustomobject]@{ Volume = $v } }
Assert-T 'R12-01-cim-reference' ((Get-PcStorageVolumeId (& $e $ci)) -ceq $id)
Assert-T 'R12-02-cim-wrong-class' ($null -eq (Get-PcStorageVolumeId (& $e $ciOther)))
Assert-T 'R12-03-cim-bad-deviceid' ($null -eq (Get-PcStorageVolumeId (& $e $ciBad)))
Assert-T 'R12-04-cim-no-deviceid' ($null -eq (Get-PcStorageVolumeId (& $e $ciNoKey)))
Assert-T 'R12-05-wmi-path-string' ((Get-PcStorageVolumeId (& $e 'Win32_Volume.DeviceID="\\\\?\\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\\"')) -ceq $id)
Assert-T 'R12-06-wmi-full-path-string' ((Get-PcStorageVolumeId (& $e '\\HOST\root\cimv2:Win32_Volume.DeviceID="\\\\?\\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\\"')) -ceq $id)
Assert-T 'R12-07-other-class-string' ($null -eq (Get-PcStorageVolumeId (& $e 'Win32_DiskDrive.DeviceID="\\\\.\\PHYSICALDRIVE0"')))
Assert-T 'R12-08-unescaped-string' ($null -eq (Get-PcStorageVolumeId (& $e 'Win32_Volume.DeviceID="C:\"')))
Assert-T 'R12-09-null' ($null -eq (Get-PcStorageVolumeId (& $e $null)))
Assert-T 'R12-10-number' ($null -eq (Get-PcStorageVolumeId (& $e 5)))
Write-Output ('SUMMARY PASS=' + $script:pass + ' FAIL=' + $script:fail)
if ($script:fail -eq 0) { exit 0 } else { exit 1 }
