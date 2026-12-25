#Requires -Version 5.1
# Test-SrumPreserve.ps1 -- Sprint B1 + Sprint B2 stage 1 (T-a) unit tests for srum/NIKKE-B0-SrumPreserve.ps1.
#
# Scope: only allowlisted PURE functions, extracted via the AST, executed with
# synthetic input as a standard user. This script never runs the module's entry point / top level, never
# dot-sources the module file, and never calls WMI/CIM, VSS, registry, network or process APIs.
# It does not touch the file system except reading the module file to parse it. No result file is written.
#
# Gate 4 limited: the section F text functions are unit-tested here; the Import entry and the
# Import run text are checked statically only (the run text is parsed, never run; the entry is never defined).
#
# Run: powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\srum\tests\Test-SrumPreserve.ps1

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if ((New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'REFUSED: run these tests as a standard (non-elevated) user.'
    exit 2
}

$modulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'NIKKE-B0-SrumPreserve.ps1'
$script:pass = 0; $script:fail = 0; $script:failed = New-Object 'System.Collections.Generic.List[string]'
function Check([string]$TestId, [bool]$Condition) {
    if ($Condition) { $script:pass++ } else { $script:fail++; $script:failed.Add($TestId) }
}
function CheckRes([string]$TestId, $Res, [bool]$Ok, [string]$Code) {
    Check $TestId (($Res.Ok -eq $Ok) -and ($Res.Code -ceq $Code))
}

# ---------------------------------------------------------------- static checks (AST, no execution)
# PURE functions: the only ones ever loaded and executed by this script.
$allow = @('New-SrumResult', 'Test-SrumMode', 'Test-SrumCaseId', 'Test-SrumPathSyntax', 'Get-SrumLeafName',
    'Test-SrumPathAtOrBelow', 'Test-SrumCaseFolderSyntax', 'Get-SrumOutputFolder', 'Test-SrumImportFolderSyntax',
    'Test-SrumImportFileName', 'Select-SrumImportEntries', 'Test-SrumArgumentSet',
    'Get-SrumFact', 'Get-SrumEntryKind', 'Test-SrumDriveFacts', 'Test-SrumComponentIdentity', 'Test-SrumComponentFacts', 'Join-SrumCanonicalPath',
    'Test-SrumCaseFilesFacts', 'Test-SrumCaseAclFacts', 'Test-SrumOutputPathBudget', 'Test-SrumImportLocationFacts')
# B2 stage 1 PURE record-side decisions (module section C). Same purity checks as the B1 pure functions.
$allowB2 = @('Test-SrumSha256Hex', 'Test-SrumIndexRelPath', 'Get-SrumOrdinalSorted', 'Get-SrumOutputEntryClass',
    'Get-SrumOutputInventory', 'Get-SrumCopyStatus', 'Get-SrumShadowCleanup', 'Get-SrumCaseLink',
    'Get-SrumIndexLines', 'Test-SrumIndexLines', 'New-SrumStatusRecord',
    # B2 stage 2 pure helpers (module section C, continued)
    'Test-SrumHashPairMatch', 'Get-SrumPartialRelPath', 'Get-SrumFinalRelPath', 'Join-SrumOutputRelPath',
    'Test-SrumWritePathBudget', 'Test-SrumOutputAclFacts', 'ConvertTo-SrumJsonText', 'ConvertTo-SrumIndexText',
    'New-SrumManifestObject', 'New-SrumSaveResult',
    # B2 stage 2 review fixes (B2-R01, B2-R02)
    'Test-SrumImportSelectionMatch', 'Test-SrumCaseAclRecheck')
# B3 stage 1 PURE bootstrap preparation (module section E).
$allowB3 = @('Test-SrumBootstrapHash', 'ConvertTo-SrumBase64Path', 'Test-SrumBase64Value', 'New-SrumBootstrapText', 'New-SrumBootstrapPlan')
# Gate 4 limited, module section F: PURE text functions (unit-tested) and the Import entry (static only).
$allowF = @('Get-SrumImportRunSuffix', 'New-SrumImportRunText')
$entryOnly = @('Invoke-SrumImportEntry')
$allowB1 = @($allow)
$allow = @($allow + $allowB2 + $allowB3)
# B2 stage 2 FILE I/O functions (module section D): parsed and statically checked only; NEVER defined or
# executed here (B2 file I/O execution is not approved).
$ioOnly = @('Get-SrumIsElevated', 'Get-SrumPathAttributes', 'Test-SrumPlainDirectoryChain', 'ConvertTo-SrumHexString',
    'Open-SrumReadStream', 'Get-SrumFileSha256', 'Open-SrumNewPartialStream', 'Complete-SrumPartialFile',
    'Write-SrumPartialCopy', 'Write-SrumRecordFile', 'Get-SrumOutputEntries', 'Get-SrumCaseLinkFacts',
    'New-SrumOutputDirectory', 'Save-SrumEvidenceSet')
# READ-ONLY OS functions: parsed and statically checked only; NEVER defined or executed here (EX-SRUM-01).
$osOnly = @('Get-SrumDosDeviceTarget', 'Get-SrumDriveFacts', 'Get-SrumCanonicalComponents', 'Get-SrumCaseFilesFacts',
    'Get-SrumCaseAclFacts', 'Get-SrumImportEntries', 'Test-SrumLocationsOnDisk')
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($modulePath, [ref]$tokens, [ref]$errors)
Check 'S01 module parses without errors' ($errors.Count -eq 0)
Check 'S02 module has no param block' ($null -eq $ast.ParamBlock)

$top = @($ast.EndBlock.Statements)
$allFuncs = @($top | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })
$others = @($top | Where-Object { -not ($_ -is [System.Management.Automation.Language.FunctionDefinitionAst]) })
$names = @($allFuncs | ForEach-Object { $_.Name })
$expected = @($allow + $osOnly + $ioOnly + $allowF + $entryOnly)
$uniqueNames = @($names | Sort-Object -Unique)
Check 'S03 top-level functions == pure allowlist + OS list (no extra, no duplicate)' ((@(Compare-Object $names $expected).Count -eq 0) -and ($names.Count -eq $expected.Count) -and ($uniqueNames.Count -eq $names.Count))
$funcs = @($allFuncs | Where-Object { $allow -ccontains $_.Name })        # pure only
$osFuncs = @($allFuncs | Where-Object { $osOnly -ccontains $_.Name })
# Only two non-function top-level statements: Set-StrictMode and the guard "throw", in that order, before any function.
$okTop = ($others.Count -eq 2) -and ($others[0].Extent.Text -ceq 'Set-StrictMode -Version 2.0') -and
    ($others[1] -is [System.Management.Automation.Language.ThrowStatementAst])
Check 'S04 top level = Set-StrictMode + guard throw only' $okTop
$firstFunc = ($allFuncs | ForEach-Object { $_.Extent.StartOffset } | Measure-Object -Minimum).Minimum
Check 'S05 guard throw precedes every function definition' ($okTop -and ($others[1].Extent.EndOffset -lt $firstFunc))
Check 'S06 no begin/process/dynamicparam blocks' (($null -eq $ast.BeginBlock) -and ($null -eq $ast.ProcessBlock) -and ($null -eq $ast.DynamicParamBlock))

# Purity: inside the functions, the only commands are the module's own allowlisted functions.
$cmds = @($funcs | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) })
$badCmd = @($cmds | Where-Object { $allow -cnotcontains $_.GetCommandName() })
Check 'S07 functions call no cmdlet/external command (own functions only)' ($badCmd.Count -eq 0)
# Purity: type literals restricted to plain data types (no IO, Environment, WMI, Registry, ScriptBlock, Process ...).
$typeAllow = @('pscustomobject', 'string', 'char[]', 'int', 'bool', 'StringComparison',
    'System.Collections.IDictionary', 'System.Collections.Generic.List[string]',
    'long', 'System.Collections.IList', 'System.Management.Automation.PSCustomObject', 'System.Collections.Generic.List[object]',
    'Convert', 'Text.Encoding')
$typeNodes = @($funcs | ForEach-Object { $_.FindAll({ param($n) ($n -is [System.Management.Automation.Language.TypeExpressionAst]) -or ($n -is [System.Management.Automation.Language.TypeConstraintAst]) -or ($n -is [System.Management.Automation.Language.ConvertExpressionAst]) }, $true) })
$badType = @($typeNodes | ForEach-Object {
        if ($_ -is [System.Management.Automation.Language.ConvertExpressionAst]) { $_.Type.TypeName.FullName } else { $_.TypeName.FullName }
    } | Where-Object { $typeAllow -cnotcontains $_ })
Check 'S08 functions use only plain data type literals' ($badType.Count -eq 0)
# Belt and braces on the raw text of the functions (comments excluded by using function extents only).
$fnText = ($funcs | ForEach-Object { $_.Extent.Text }) -join "`n"
$forbidden = @('GLOBALROOT', 'Win32_', 'Cim', 'Wmi', 'ScriptBlock', 'Invoke-', 'Start-Process', 'Add-Type', '[IO.',
    '[System.IO', 'Registry', 'Environment', 'Remove-', 'Copy-', 'Set-Acl', 'Get-Acl', 'Get-ChildItem', 'Test-Path',
    'Get-Item', 'New-Item', 'Out-File', 'Delete(', 'RunAs', 'esentutl', 'vssadmin')
$hit = @($forbidden | Where-Object { $fnText.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
Check 'S09 no forbidden API names in function bodies' ($hit.Count -eq 0)

# Read-only OS functions: no write / delete / ACL change / network / WMI-CIM / VSS / process / dynamic code.
$osText = ($osFuncs | ForEach-Object { $_.Extent.Text }) -join "`n"
$osForbidden = @('Set-Acl', 'SetAccessControl', 'SetOwner', 'AddAccessRule', 'Create', 'Delete', 'MoveTo', 'Move(', 'Copy',
    'Write', 'Append', 'Remove-', 'New-Item', 'Set-Item', 'Set-Content', 'Out-File', 'Rename', 'Open(', 'FileStream',
    'Registry', 'Start-Process', 'Invoke-', 'ScriptBlock', 'Cim', 'Wmi', 'Win32_', 'GLOBALROOT', 'Web', 'Socket', 'Dns',
    'Net.', 'RunAs', 'esentutl', 'vssadmin', 'DefineDosDevice', 'Environment', 'Shadow')
$osHit = @($osForbidden | Where-Object { $osText.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
Check 'S10 OS functions use no write/ACL-change/network/WMI/VSS/process/dynamic-code API' ($osHit.Count -eq 0)
$addType = @($allFuncs | Where-Object { $_.Extent.Text.IndexOf('Add-Type', [StringComparison]::OrdinalIgnoreCase) -ge 0 })
Check 'S11 Add-Type appears only in Get-SrumDosDeviceTarget' (($addType.Count -eq 1) -and ($addType[0].Name -ceq 'Get-SrumDosDeviceTarget'))
# Pure functions must not call OS functions (S07 covers it); OS functions are reachable only via Test-SrumLocationsOnDisk.
$osCallers = @($allFuncs | ForEach-Object {
        $fn = $_
        @($fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) |
            Where-Object { ($osOnly -ccontains $_.GetCommandName()) -and ($allow -ccontains $fn.Name) }
    })
Check 'S12 no pure function calls an OS function' ($osCallers.Count -eq 0)
# B1-R03: the canonical walk must confirm identity before using a listing hit; only one place marks NameMatches=$true.
$walk = @($osFuncs | Where-Object { $_.Name -ceq 'Get-SrumCanonicalComponents' })
$walkText = if ($walk.Count -eq 1) { $walk[0].Extent.Text } else { '' }
$walkCalls = @($walk | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) } | ForEach-Object { $_.GetCommandName() })
$trueMarks = ([regex]::Matches($walkText, 'NameMatches = \$true')).Count
Check 'S14 canonical walk checks identity (Test-SrumComponentIdentity) and sets NameMatches=$true in one place only' (($walkCalls -ccontains 'Test-SrumComponentIdentity') -and ($trueMarks -eq 1))
# B2 separation: B2 pure functions sit after every B1/OS function, and no B1 or OS function calls a B2 function.
$b2Funcs = @($allFuncs | Where-Object { $allowB2 -ccontains $_.Name })
$b1Funcs = @($allFuncs | Where-Object { ($allowB1 -ccontains $_.Name) -or ($osOnly -ccontains $_.Name) })
$lastB1 = ($b1Funcs | ForEach-Object { $_.Extent.EndOffset } | Measure-Object -Maximum).Maximum
$firstB2 = ($b2Funcs | ForEach-Object { $_.Extent.StartOffset } | Measure-Object -Minimum).Minimum
$b1CallsB2 = @($b1Funcs | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) } |
        Where-Object { $allowB2 -ccontains $_.GetCommandName() })
Check 'S15 B2 functions form a separate trailing section; B1/OS functions do not call them' (($b2Funcs.Count -eq $allowB2.Count) -and ($firstB2 -gt $lastB1) -and ($b1CallsB2.Count -eq 0))
# copy_status and shadow_cleanup are decided independently: neither decision reads the other's facts.
$csText = (@($b2Funcs | Where-Object { $_.Name -ceq 'Get-SrumCopyStatus' }) | ForEach-Object { $_.Body.Extent.Text }) -join ''
$scText = (@($b2Funcs | Where-Object { $_.Name -ceq 'Get-SrumShadowCleanup' }) | ForEach-Object { $_.Body.Extent.Text }) -join ''
$csCode = [regex]::Replace($csText, '#[^\n]*', '')
$scCode = [regex]::Replace($scText, '#[^\n]*', '')
Check 'S16 Get-SrumCopyStatus code does not read shadow facts' (($csCode.Length -gt 0) -and ($csCode -notmatch 'Shadow|Delete|Cleanup'))
Check 'S17 Get-SrumShadowCleanup code does not read copy/hash facts' (($scCode.Length -gt 0) -and ($scCode -notmatch 'Copy|Sha256|Target|Entries|Interrupted'))

# ---------------------------------------------------------------- B2 stage 2 FILE I/O: static checks only (never loaded)
$ioFuncs = @($allFuncs | Where-Object { $ioOnly -ccontains $_.Name })
function Get-CodeText($FuncAst) {
    # Function text with comments blanked (from the parser's tokens), so prose never hides or fakes a match.
    $s = $FuncAst.Extent.StartOffset; $e = $FuncAst.Extent.EndOffset
    $chars = $FuncAst.Extent.Text.ToCharArray()
    foreach ($tk in $tokens) {
        if (($tk.Kind -eq 'Comment') -and ($tk.Extent.StartOffset -ge $s) -and ($tk.Extent.EndOffset -le $e)) {
            for ($i = $tk.Extent.StartOffset - $s; $i -lt $tk.Extent.EndOffset - $s; $i++) { $chars[$i] = ' ' }
        }
    }
    return (-join $chars)
}
$ioCode = @{}
foreach ($f in $ioFuncs) { $ioCode[$f.Name] = Get-CodeText $f }
$ioAll = ($ioFuncs | ForEach-Object { $ioCode[$_.Name] }) -join "`n"
$lastB2 = ($b2Funcs | ForEach-Object { $_.Extent.EndOffset } | Measure-Object -Maximum).Maximum
$firstIo = ($ioFuncs | ForEach-Object { $_.Extent.StartOffset } | Measure-Object -Minimum).Minimum
Check 'IO01 all I/O functions present, as a separate section after the B2 pure functions' (($ioFuncs.Count -eq $ioOnly.Count) -and ($firstIo -gt $lastB2))
$ioCallAllow = @($allow + $ioOnly + @('Get-SrumImportEntries', 'Get-SrumCaseAclFacts', 'ConvertFrom-Json'))
$ioBadCalls = @($ioFuncs | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) } |
        Where-Object { $ioCallAllow -cnotcontains $_.GetCommandName() })
Check 'IO02 I/O calls only module pure/I/O functions, the T-b-run Get-SrumImportEntries/Get-SrumCaseAclFacts and ConvertFrom-Json' ($ioBadCalls.Count -eq 0)
$ioForbidden = @('Delete', 'Remove-', 'Move-Item', 'Copy-Item', 'Rename-Item', 'Set-Acl', 'SetAccessControl', 'SetOwner', 'Registry',
    'Invoke-', 'Start-Process', 'ScriptBlock', 'Cim', 'Wmi', 'Win32_', 'GLOBALROOT', 'WebClient', 'WebRequest', 'System.Net', 'Socket',
    'Dns', 'RunAs', 'esentutl', 'vssadmin', 'DefineDosDevice', 'Add-Type', 'WriteAll', 'AppendAll', 'AppendText', 'OpenOrCreate',
    'Truncate', 'File]::Replace', 'File]::Copy', 'CopyTo(', 'MoveTo(', 'SetAttributes', 'SetCreationTime', 'SetLastWriteTime',
    'SetLastAccessTime', 'File]::Open', 'File]::Create', 'OpenWrite', 'StreamWriter', 'Out-File', 'Set-Content', 'Add-Content',
    'New-Item', 'New-Object', 'Encrypt', 'Decrypt', 'ReadWrite')
# The shadow_cleanup fact name DeleteSucceeded is the only allowed occurrence of "Delete" (no delete API).
$ioScan = $ioAll.Replace("DeleteSucceeded", "FactName")
$ioHit = @($ioForbidden | Where-Object { $ioScan.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
Check 'IO03 I/O code uses no delete/overwrite/ACL-change/network/WMI/VSS/process/dynamic-code API' ($ioHit.Count -eq 0)
function Get-EnumUses([string]$Enum) {
    @($ioFuncs | ForEach-Object { $fn = $_.Name; foreach ($m in [regex]::Matches($ioCode[$fn], [regex]::Escape($Enum) + '\]::([A-Za-z]+)')) { [pscustomobject]@{ Fn = $fn; V = $m.Groups[1].Value } } })
}
$modes = @(Get-EnumUses 'FileMode'); $acc = @(Get-EnumUses 'FileAccess'); $share = @(Get-EnumUses 'FileShare')
$cn = @($modes | Where-Object { $_.V -ceq 'CreateNew' })
Check 'IO04 FileMode only Open/CreateNew; CreateNew once, only in Open-SrumNewPartialStream' ((@($modes | Where-Object { @('Open', 'CreateNew') -cnotcontains $_.V }).Count -eq 0) -and ($cn.Count -eq 1) -and ($cn[0].Fn -ceq 'Open-SrumNewPartialStream'))
$wr = @($acc | Where-Object { $_.V -ceq 'Write' })
Check 'IO05 FileAccess only Read/Write (Write only in Open-SrumNewPartialStream); FileShare only Read/None' ((@($acc | Where-Object { @('Read', 'Write') -cnotcontains $_.V }).Count -eq 0) -and ($wr.Count -eq 1) -and ($wr[0].Fn -ceq 'Open-SrumNewPartialStream') -and ($share.Count -ge 2) -and (@($share | Where-Object { @('Read', 'None') -cnotcontains $_.V }).Count -eq 0))
$fsNew = @($ioFuncs | Where-Object { $ioCode[$_.Name].Contains('FileStream]::new(') } | ForEach-Object { $_.Name })
$fsCount = ([regex]::Matches($ioAll, 'FileStream\]::new\(')).Count
Check 'IO06 FileStream is constructed only in Open-SrumReadStream and Open-SrumNewPartialStream (once each)' (($fsCount -eq 2) -and (($fsNew -join '|') -ceq 'Open-SrumReadStream|Open-SrumNewPartialStream'))
$mv = @($ioFuncs | Where-Object { $ioCode[$_.Name].Contains('::Move(') } | ForEach-Object { $_.Name })
Check 'IO07 the only rename (::Move) is in Complete-SrumPartialFile, once' ((([regex]::Matches($ioAll, '::Move\(')).Count -eq 1) -and (($mv -join '|') -ceq 'Complete-SrumPartialFile'))
$cd = @($ioFuncs | Where-Object { $ioCode[$_.Name].Contains('CreateDirectory(') } | ForEach-Object { $_.Name })
Check 'IO08 CreateDirectory only in New-SrumOutputDirectory' ((($cd -join '|') -ceq 'New-SrumOutputDirectory') -and (([regex]::Matches($ioAll, 'CreateDirectory\(')).Count -eq 2))
function Get-Calls($Name) { @(@($ioFuncs | Where-Object { $_.Name -ceq $Name }) | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) } | ForEach-Object { $_.GetCommandName() }) }
$npCalls = Get-Calls 'Open-SrumNewPartialStream'; $cpCalls = Get-Calls 'Complete-SrumPartialFile'
Check 'IO09 file creation and rename accept only .partial- names inside <case>_srum (Get-SrumFinalRelPath + Join-SrumOutputRelPath)' (($npCalls -ccontains 'Get-SrumFinalRelPath') -and ($npCalls -ccontains 'Join-SrumOutputRelPath') -and ($cpCalls -ccontains 'Get-SrumFinalRelPath') -and ($cpCalls -ccontains 'Join-SrumOutputRelPath'))
$saveCalls = Get-Calls 'Save-SrumEvidenceSet'
$saveCode = $ioCode['Save-SrumEvidenceSet']
$needSave = @('Get-SrumCopyStatus', 'Get-SrumShadowCleanup', 'Get-SrumCaseLink', 'New-SrumManifestObject', 'Get-SrumOutputInventory', 'Get-SrumIndexLines', 'ConvertTo-SrumIndexText', 'Test-SrumHashPairMatch', 'New-SrumOutputDirectory')
Check 'IO10 Save-SrumEvidenceSet: elevation refused first, Preserve refused, decisions taken from section C' (($saveCalls.Count -gt 0) -and ($saveCalls[0] -ceq 'Get-SrumIsElevated') -and $saveCode.Contains("'IO_ELEVATED_REFUSED'") -and $saveCode.Contains("'PRESERVE_SOURCE_NOT_IMPLEMENTED'") -and (@($needSave | Where-Object { $saveCalls -cnotcontains $_ }).Count -eq 0))
$ioStatusLit = @(@("'complete'", "'partial'", "'failed'", "'interrupted'", "'deleted'", "'not_created'") | Where-Object { $ioAll.Contains($_) })
Check 'IO11 I/O code holds no copy_status / shadow_cleanup value of its own (no duplicated status logic)' ($ioStatusLit.Count -eq 0)
$callsIo = @($allFuncs | Where-Object { ($ioOnly -cnotcontains $_.Name) -and ($entryOnly -cnotcontains $_.Name) } | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) } | Where-Object { $ioOnly -ccontains $_.GetCommandName() })
Check 'IO12 no pure or B1 OS function calls an I/O function (only the section F Import entry may)' ($callsIo.Count -eq 0)
$ci = $saveCode.IndexOf('Get-SrumCopyStatus')
$mi = $saveCode.IndexOf("Write-SrumRecordFile `$out 'srum_manifest.json'")
$ii = $saveCode.IndexOf("Write-SrumRecordFile `$out 'srum_index_sha256.txt'")
Check 'IO13 order in Save-SrumEvidenceSet: copy_status, then manifest, then hash list' (($ci -gt 0) -and ($mi -gt $ci) -and ($ii -gt $mi))
# ---------------------------------------------------------------- B3 stage 1: separation and no execution path (static)
$b3Funcs = @($allFuncs | Where-Object { $allowB3 -ccontains $_.Name })
$lastIo = ($ioFuncs | ForEach-Object { $_.Extent.EndOffset } | Measure-Object -Maximum).Maximum
$firstB3 = ($b3Funcs | ForEach-Object { $_.Extent.StartOffset } | Measure-Object -Minimum).Minimum
# G4-I01: the one allowed caller is New-SrumImportRunText -> New-SrumBootstrapPlan (canonical text from a request).
$callsB3 = @($allFuncs | Where-Object { $allowB3 -cnotcontains $_.Name } | ForEach-Object { $fn = $_.Name; $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | Where-Object { ($allowB3 -ccontains $_.GetCommandName()) -and -not (($fn -ceq 'New-SrumImportRunText') -and ($_.GetCommandName() -ceq 'New-SrumBootstrapPlan')) } })
Check 'S18 B3 functions form a separate section after section D; no B1/B2/I/O function calls them (only New-SrumImportRunText -> New-SrumBootstrapPlan)' (($b3Funcs.Count -eq $allowB3.Count) -and ($firstB3 -gt $lastIo) -and ($callsB3.Count -eq 0))
$b3Code = ($b3Funcs | ForEach-Object { Get-CodeText $_ }) -join "`n"
$b3Forbidden = @('Start-Process', 'Invoke-', 'iex', 'ScriptBlock', '::Create(', 'EncodedCommand', 'powershell', 'Bypass', 'Get-Content',
    'ReadAll', 'FileStream', 'Get-FileHash', 'Cryptography', 'ComputeHash', 'Add-Type', 'Win32_', 'Cim', 'Wmi', 'GLOBALROOT', 'Shadow', 'RunAs', 'Verb')
Check 'S19 B3 code has no process start, dynamic execution, file read, hashing or privileged API' (@($b3Forbidden | Where-Object { $b3Code.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -eq 0)
$b3Calls = @($b3Funcs | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) } | ForEach-Object { $_.GetCommandName() } | Sort-Object -Unique)
Check 'S20 B3 reuses the B1 checks (Test-SrumMode, Test-SrumArgumentSet, Test-SrumPathSyntax) instead of new path / Mode rules' (@(@('Test-SrumMode', 'Test-SrumArgumentSet', 'Test-SrumPathSyntax') | Where-Object { $b3Calls -cnotcontains $_ }).Count -eq 0)
# B2-R01..R03: all three checks come before the output folder is created (the first write) and fail closed.
$elev = $saveCode.IndexOf('Get-SrumIsElevated')
$modChk = $saveCode.IndexOf('if (-not (Test-SrumSha256Hex $ModuleSha256)) { return (New-SrumSaveResult ''MODULE_SHA256_INVALID''')
$selChk = $saveCode.IndexOf('$same = Test-SrumImportSelectionMatch $names.ToArray() @($sel.Selected)')
$selRet = $saveCode.IndexOf('if (-not $same.Ok) { return')
$aclChk = $saveCode.IndexOf('$caseAcl = Test-SrumCaseAclRecheck (Get-SrumCaseAclFacts $case) $owner')
$aclRet = $saveCode.IndexOf('if (-not $caseAcl.Ok) { return')
$mkDir = $saveCode.IndexOf('New-SrumOutputDirectory $case $out $owner')
$mkDirCount = ([regex]::Matches($saveCode, 'New-SrumOutputDirectory')).Count
Check 'IO14 B2-R03 ModuleSha256 required right after the elevation/mode checks, before any read or write' (($elev -ge 0) -and ($modChk -gt $elev) -and ($modChk -lt $saveCode.IndexOf('Get-SrumCaseLinkFacts')) -and ($modChk -lt $mkDir))
Check 'IO15 B2-R01 selection compared with B1 ImportFiles and refused before the output folder' (($selChk -gt 0) -and ($selRet -gt $selChk) -and ($mkDir -gt $selRet) -and ($mkDirCount -eq 1))
Check 'IO16 B2-R02 case ACL re-read and owner SID compared before the output folder' (($aclChk -gt 0) -and ($aclRet -gt $aclChk) -and ($mkDir -gt $aclRet))
Check 'IO17 Save-SrumEvidenceSet derives InSource from the re-listed selection only (no partial set)' ($saveCode.Contains('InSource = (@($sel.Selected) -ccontains $n)') -and ($selRet -lt $saveCode.IndexOf('InSource = ')))

# ---------------------------------------------------------------- Gate 4 limited: section F static checks
$fFuncs = @($allFuncs | Where-Object { $allowF -ccontains $_.Name })
$entryFuncs = @($allFuncs | Where-Object { $entryOnly -ccontains $_.Name })
$sectionF = @($allFuncs | Where-Object { ($allowF -ccontains $_.Name) -or ($entryOnly -ccontains $_.Name) })
$lastB3 = ($b3Funcs | ForEach-Object { $_.Extent.EndOffset } | Measure-Object -Maximum).Maximum
$firstF = ($sectionF | ForEach-Object { $_.Extent.StartOffset } | Measure-Object -Minimum).Minimum
$afterB3 = @($allFuncs | Where-Object { $_.Extent.StartOffset -gt $lastB3 } | ForEach-Object { $_.Name })
Check 'F01 section F = 2 pure text functions + the Import entry, as a separate trailing section after B3' (($fFuncs.Count -eq $allowF.Count) -and ($entryFuncs.Count -eq 1) -and ($firstF -gt $lastB3) -and (($afterB3 -join '|') -ceq (@($allowF + $entryOnly) -join '|')))
$sbFuncs = @($allFuncs | Where-Object { (Get-CodeText $_).IndexOf('ScriptBlock', [StringComparison]::OrdinalIgnoreCase) -ge 0 } | ForEach-Object { $_.Name })
$dynAny = @($allFuncs | Where-Object { $c = Get-CodeText $_; ($c -match '(?i)Invoke-Expression|\biex\b|\.InvokeScript\(|NewScriptBlock|EncodedCommand') } | ForEach-Object { $_.Name })
Check 'F02 ScriptBlock appears only in Get-SrumImportRunSuffix; no Invoke-Expression / iex / InvokeScript / EncodedCommand anywhere' ((($sbFuncs -join '|') -ceq 'Get-SrumImportRunSuffix') -and ($dynAny.Count -eq 0))
$fCmds = @($fFuncs | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) } | ForEach-Object { $_.GetCommandName() } | Sort-Object -Unique)
$fTypes = @($fFuncs | ForEach-Object { $_.FindAll({ param($n) ($n -is [System.Management.Automation.Language.TypeExpressionAst]) -or ($n -is [System.Management.Automation.Language.TypeConstraintAst]) -or ($n -is [System.Management.Automation.Language.ConvertExpressionAst]) }, $true) } | ForEach-Object {
        if ($_ -is [System.Management.Automation.Language.ConvertExpressionAst]) { $_.Type.TypeName.FullName } else { $_.TypeName.FullName } } | Sort-Object -Unique)
Check 'F03 section F text functions are pure: calls only New-SrumResult / Get-SrumImportRunSuffix / New-SrumBootstrapPlan, types only string / char / StringComparison' ((($fCmds -join '|') -ceq 'Get-SrumImportRunSuffix|New-SrumBootstrapPlan|New-SrumResult') -and (@($fTypes | Where-Object { @('string', 'char', 'StringComparison') -cnotcontains $_ }).Count -eq 0))
$callersOf = { param($Target) @($allFuncs | Where-Object { @($_.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | Where-Object { $_.GetCommandName() -ceq $Target }).Count -gt 0 } | ForEach-Object { $_.Name }) }
Check 'F04 only New-SrumImportRunText uses the suffix; nothing in the module calls New-SrumImportRunText or Invoke-SrumImportEntry' ((((& $callersOf 'Get-SrumImportRunSuffix') -join '|') -ceq 'New-SrumImportRunText') -and (@(& $callersOf 'New-SrumImportRunText').Count -eq 0) -and (@(& $callersOf 'Invoke-SrumImportEntry').Count -eq 0))
$entryCode = Get-CodeText $entryFuncs[0]
$entryCalls = @($entryFuncs[0].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
$eOrder = @('Get-SrumIsElevated', "-cne 'Import'", 'Test-SrumSha256Hex $ModuleSha256', 'Test-SrumArgumentSet @{', 'Test-SrumLocationsOnDisk $a.Value', 'Save-SrumEvidenceSet $loc.Value $ModuleSha256') | ForEach-Object { $entryCode.IndexOf($_) }
$eSorted = (($eOrder -join ',') -ceq ((@($eOrder) | Sort-Object { [int]$_ }) -join ',')) -and (@($eOrder | Where-Object { $_ -lt 0 }).Count -eq 0)
Check 'F05 entry: elevation refused first (IO_ELEVATED_REFUSED), Import only, then B1 checks, then the unchanged Save-SrumEvidenceSet once' (($entryCalls[0] -ceq 'Get-SrumIsElevated') -and $entryCode.Contains("'IO_ELEVATED_REFUSED'") -and $entryCode.Contains("'ENTRY_MODE_NOT_IMPORT'") -and $eSorted -and (@($entryCalls | Where-Object { $_ -ceq 'Save-SrumEvidenceSet' }).Count -eq 1) -and (@($entryCalls | Where-Object { @('Get-SrumIsElevated', 'New-SrumSaveResult', 'Test-SrumSha256Hex', 'Test-SrumArgumentSet', 'Test-SrumLocationsOnDisk', 'Get-SrumFact', 'Save-SrumEvidenceSet') -cnotcontains $_ }).Count -eq 0))
$entryForbidden = @('Preserve', 'Win32_', 'Cim', 'Wmi', 'GLOBALROOT', 'Shadow', 'Vss', 'RunAs', 'Verb', 'Start-Process', 'Add-Type', 'ScriptBlock', 'Invoke-Expression',
    'FileStream', 'File]::', 'Directory]::', 'Registry', 'Remove-', 'Delete', 'esentutl', 'vssadmin', 'Bootstrap')
Check 'F06 entry reaches no Preserve / WMI / VSS / UAC / process / file / dynamic-code API and no B3 function' (@($entryForbidden | Where-Object { $entryCode.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -eq 0)
$rtFn = @($fFuncs | Where-Object { $_.Name -ceq 'New-SrumImportRunText' })[0]
$rtParams = @($rtFn.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
$rtCalls = @($rtFn.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.Extent.Text })
$rtCode = Get-CodeText $rtFn
$f07a = (($rtParams -join '|') -ceq 'Request')
$f07b = (@($rtCalls | Where-Object { $_ -like 'New-SrumBootstrapPlan*' }).Count -eq 1) -and ($rtCalls -ccontains 'New-SrumBootstrapPlan $Request')
$f07c = $rtCode.Contains('$text = $p.Value.Text') -and (([regex]::Matches($rtCode, '\$text = ')).Count -eq 1)
$f07d = ($rtCode.IndexOf('New-SrumBootstrapText') -lt 0) -and ($rtCode.IndexOf('BootstrapText') -lt 0)
Check 'F07 G4-I01: New-SrumImportRunText takes only a Request, calls New-SrumBootstrapPlan once with it, and uses only that result''s Text' ($f07a -and $f07b -and $f07c -and $f07d)

if ($script:fail -gt 0) {
    Write-Host ('STATIC CHECKS FAILED: ' + ($script:failed -join '; '))
    Write-Host 'Functions were NOT loaded; unit tests not run.'
    exit 1
}

# ---------------------------------------------------------------- load ONLY the allowlisted function definitions
foreach ($f in @($funcs + $fFuncs)) { . ([scriptblock]::Create($f.Extent.Text)) }
$osLoaded = @(@($osOnly + $ioOnly + $entryOnly) | Where-Object { $null -ne (Get-Command -Name $_ -CommandType Function -ErrorAction SilentlyContinue) })
Check 'S13 OS, I/O and Import entry functions are NOT defined in the test session' ($osLoaded.Count -eq 0)

$case = 'NIKKE_B0_20261108T123456Z_0a1b2c3d'
$caseDir = 'D:\NIKKE_IR\' + $case

# ---------------------------------------------------------------- Mode
CheckRes 'M01 Preserve' (Test-SrumMode 'Preserve') $true 'OK'
CheckRes 'M02 Import' (Test-SrumMode 'Import') $true 'OK'
CheckRes 'M03 lower-case preserve' (Test-SrumMode 'preserve') $false 'MODE_NOT_ALLOWED'
CheckRes 'M04 Cleanup' (Test-SrumMode 'Cleanup') $false 'MODE_CLEANUP_ABOLISHED'
CheckRes 'M05 cleanup' (Test-SrumMode 'cleanup') $false 'MODE_CLEANUP_ABOLISHED'
CheckRes 'M06 empty' (Test-SrumMode '') $false 'MODE_NOT_ALLOWED'
CheckRes 'M07 null' (Test-SrumMode $null) $false 'MODE_MISSING'
CheckRes 'M08 non-string' (Test-SrumMode 123) $false 'MODE_MISSING'
CheckRes 'M09 trailing space' (Test-SrumMode 'Preserve ') $false 'MODE_NOT_ALLOWED'
CheckRes 'M10 injection text' (Test-SrumMode "Import;Remove-Item x") $false 'MODE_NOT_ALLOWED'
Check 'M11 failure does not echo input' ($null -eq (Test-SrumMode 'Bogus').Value)

# ---------------------------------------------------------------- Case ID
CheckRes 'C01 valid' (Test-SrumCaseId $case) $true 'OK'
CheckRes 'C02 upper-case hex' (Test-SrumCaseId 'NIKKE_B0_20261108T123456Z_0A1B2C3D') $false 'CASEID_FORMAT'
CheckRes 'C03 missing Z' (Test-SrumCaseId 'NIKKE_B0_20261108T123456_0a1b2c3d') $false 'CASEID_FORMAT'
CheckRes 'C04 suffix' (Test-SrumCaseId ($case + '_x')) $false 'CASEID_FORMAT'
CheckRes 'C05 leading space' (Test-SrumCaseId (' ' + $case)) $false 'CASEID_FORMAT'
CheckRes 'C06 short hex' (Test-SrumCaseId 'NIKKE_B0_20261108T123456Z_0a1b2c3') $false 'CASEID_FORMAT'
CheckRes 'C07 japanese' (Test-SrumCaseId 'NIKKE_B0_調査') $false 'CASEID_FORMAT'
CheckRes 'C08 null' (Test-SrumCaseId $null) $false 'CASEID_MISSING'
CheckRes 'C09 lower-case prefix' (Test-SrumCaseId 'nikke_b0_20261108T123456Z_0a1b2c3d') $false 'CASEID_FORMAT'

# ---------------------------------------------------------------- Path syntax
CheckRes 'P01 plain' (Test-SrumPathSyntax 'D:\NIKKE_IR') $true 'OK'
$r = Test-SrumPathSyntax 'D:\'; Check 'P02 drive root' ($r.Ok -and $r.Value -ceq 'D:\')
$r = Test-SrumPathSyntax 'D:\a\'; Check 'P03 trailing backslash normalized' ($r.Ok -and $r.Value -ceq 'D:\a')
CheckRes 'P04 UNC' (Test-SrumPathSyntax '\\server\share') $false 'PATH_UNC'
CheckRes 'P05 UNC forward' (Test-SrumPathSyntax '//server/share') $false 'PATH_UNC'
CheckRes 'P06 UNC mixed' (Test-SrumPathSyntax '\/server\share') $false 'PATH_UNC'
CheckRes 'P07 \\?\ device' (Test-SrumPathSyntax '\\?\C:\x') $false 'PATH_DEVICE'
CheckRes 'P08 \\.\ device' (Test-SrumPathSyntax '\\.\C:') $false 'PATH_DEVICE'
CheckRes 'P09 \??\ device' (Test-SrumPathSyntax '\??\C:\x') $false 'PATH_DEVICE'
CheckRes 'P10 GLOBALROOT from user' (Test-SrumPathSyntax '\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1') $false 'PATH_DEVICE'
CheckRes 'P11 drive-relative' (Test-SrumPathSyntax 'C:relative') $false 'PATH_NOT_ABSOLUTE_DRIVE'
CheckRes 'P12 relative' (Test-SrumPathSyntax 'relative\x') $false 'PATH_NOT_ABSOLUTE_DRIVE'
CheckRes 'P13 root-relative' (Test-SrumPathSyntax '\rooted') $false 'PATH_NOT_ABSOLUTE_DRIVE'
CheckRes 'P14 forward slash' (Test-SrumPathSyntax 'C:/x') $false 'PATH_FORWARD_SLASH'
CheckRes 'P15 dot-dot' (Test-SrumPathSyntax 'C:\a\..\b') $false 'PATH_DOT_SEGMENT'
CheckRes 'P16 dot' (Test-SrumPathSyntax 'C:\a\.\b') $false 'PATH_DOT_SEGMENT'
CheckRes 'P17 empty segment' (Test-SrumPathSyntax 'C:\a\\b') $false 'PATH_EMPTY_SEGMENT'
CheckRes 'P18 stream colon' (Test-SrumPathSyntax 'C:\a\b:stream') $false 'PATH_COLON'
CheckRes 'P19 double quote' (Test-SrumPathSyntax 'C:\a"b') $false 'PATH_INVALID_CHAR'
CheckRes 'P20 wildcard' (Test-SrumPathSyntax 'C:\a*b') $false 'PATH_INVALID_CHAR'
CheckRes 'P21 newline' (Test-SrumPathSyntax "C:\a`nb") $false 'PATH_INVALID_CHAR'
CheckRes 'P22 reserved CON' (Test-SrumPathSyntax 'C:\CON') $false 'PATH_RESERVED_NAME'
CheckRes 'P23 reserved nul.txt' (Test-SrumPathSyntax 'C:\x\nul.txt') $false 'PATH_RESERVED_NAME'
CheckRes 'P24 trailing dot' (Test-SrumPathSyntax 'C:\a.') $false 'PATH_SEGMENT_EDGE'
CheckRes 'P25 trailing space' (Test-SrumPathSyntax 'C:\a ') $false 'PATH_SEGMENT_EDGE'
CheckRes 'P26 leading space' (Test-SrumPathSyntax 'C:\ a') $false 'PATH_SEGMENT_EDGE'
CheckRes 'P27 too long' (Test-SrumPathSyntax ('C:\' + ('a' * 300))) $false 'PATH_TOO_LONG'
CheckRes 'P28 empty' (Test-SrumPathSyntax '') $false 'PATH_EMPTY'
CheckRes 'P29 whitespace' (Test-SrumPathSyntax '   ') $false 'PATH_EMPTY'
CheckRes 'P30 null' (Test-SrumPathSyntax $null) $false 'PATH_EMPTY'
$jp = 'D:\調査\ケース'
$r = Test-SrumPathSyntax $jp; Check 'P31 japanese accepted unchanged' ($r.Ok -and $r.Value -ceq $jp)
$sym = "D:\it's;`$(x)&{y}#%"
$r = Test-SrumPathSyntax $sym; Check 'P32 quote/symbols accepted unchanged (not interpreted)' ($r.Ok -and $r.Value -ceq $sym)
CheckRes 'P33 non-string' (Test-SrumPathSyntax 42) $false 'PATH_EMPTY'
CheckRes 'P34 lone drive "C:"' (Test-SrumPathSyntax 'C:') $false 'PATH_NOT_ABSOLUTE_DRIVE'
CheckRes 'P35 tab char' (Test-SrumPathSyntax "C:\a`tb") $false 'PATH_INVALID_CHAR'
# B1-R01: superscript-digit COM/LPT names and CONIN$/CONOUT$ (superscripts built from code points).
$sup1 = [string][char]0x00B9; $sup2 = [string][char]0x00B2; $sup3 = [string][char]0x00B3
CheckRes 'R01a COM superscript 1' (Test-SrumPathSyntax ('C:\COM' + $sup1)) $false 'PATH_RESERVED_NAME'
CheckRes 'R01b COM superscript 2 with ext' (Test-SrumPathSyntax ('C:\x\COM' + $sup2 + '.txt')) $false 'PATH_RESERVED_NAME'
CheckRes 'R01c COM superscript 3' (Test-SrumPathSyntax ('C:\com' + $sup3)) $false 'PATH_RESERVED_NAME'
CheckRes 'R01d LPT superscript 1' (Test-SrumPathSyntax ('C:\LPT' + $sup1)) $false 'PATH_RESERVED_NAME'
CheckRes 'R01e LPT superscript 2' (Test-SrumPathSyntax ('C:\LPT' + $sup2)) $false 'PATH_RESERVED_NAME'
CheckRes 'R01f LPT superscript 3 with ext' (Test-SrumPathSyntax ('C:\x\lpt' + $sup3 + '.log')) $false 'PATH_RESERVED_NAME'
CheckRes 'R01g CONIN$' (Test-SrumPathSyntax 'C:\CONIN$') $false 'PATH_RESERVED_NAME'
CheckRes 'R01h CONOUT$ with ext' (Test-SrumPathSyntax 'C:\x\conout$.txt') $false 'PATH_RESERVED_NAME'
CheckRes 'R01i CONIN (no $) is not reserved' (Test-SrumPathSyntax 'C:\CONIN') $true 'OK'
CheckRes 'R01j COM superscript 4 is not in the list' (Test-SrumPathSyntax ('C:\COM' + [string][char]0x2074)) $true 'OK'

# ---------------------------------------------------------------- CaseFolder / output folder
$r = Test-SrumCaseFolderSyntax $caseDir; Check 'F01 valid case folder' ($r.Ok -and $r.Value -ceq $caseDir)
$r = Test-SrumCaseFolderSyntax ($caseDir + '\'); Check 'F02 trailing backslash' ($r.Ok -and $r.Value -ceq $caseDir)
CheckRes 'F03 drive root' (Test-SrumCaseFolderSyntax 'D:\') $false 'CASEFOLDER_IS_ROOT'
CheckRes 'F04 wrong leaf' (Test-SrumCaseFolderSyntax 'D:\NIKKE_IR\case1') $false 'CASEFOLDER_CASEID_FORMAT'
CheckRes 'F05 UNC case folder' (Test-SrumCaseFolderSyntax ('\\srv\s\' + $case)) $false 'CASEFOLDER_PATH_UNC'
CheckRes 'F06 dot-dot case folder' (Test-SrumCaseFolderSyntax ('D:\x\..\' + $case)) $false 'CASEFOLDER_PATH_DOT_SEGMENT'
$r = Get-SrumOutputFolder $caseDir; Check 'O01 output = <case>_srum' ($r.Ok -and $r.Value -ceq ($caseDir + '_srum'))
$r = Get-SrumOutputFolder ($caseDir + '\'); Check 'O02 output from trailing-backslash input' ($r.Ok -and $r.Value -ceq ($caseDir + '_srum'))
$r = Get-SrumOutputFolder 'D:\NIKKE_IR\notacase'; Check 'O03 invalid case -> no output path' ((-not $r.Ok) -and ($null -eq $r.Value))
$r = Get-SrumOutputFolder ('D:\調査\' + $case); Check 'O04 japanese parent' ($r.Ok -and $r.Value -ceq ('D:\調査\' + $case + '_srum'))
# B1-R02: the derived "<CaseFolder>_srum" must stay below the 248-char limit even when CaseFolder itself is accepted.
$longCase = 'D:\' + ('a' * 207) + '\' + $case          # 245 chars -> output 250 chars
Check 'R02a long case folder itself accepted' ((Test-SrumCaseFolderSyntax $longCase).Ok -and $longCase.Length -eq 245)
$r = Get-SrumOutputFolder $longCase
Check 'R02b output too long -> failure, no value' ((-not $r.Ok) -and $r.Code -ceq 'OUTPUT_PATH_TOO_LONG' -and $null -eq $r.Value)
$edgeCase = 'D:\' + ('a' * 204) + '\' + $case          # 242 chars -> output 247 chars
$r = Get-SrumOutputFolder $edgeCase
Check 'R02c output of 247 chars accepted' ($r.Ok -and $r.Value.Length -eq 247)
CheckRes 'R02d argument set propagates output failure' (Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = $longCase }) $false 'OUTPUT_PATH_TOO_LONG'

# ---------------------------------------------------------------- ImportFolder
CheckRes 'I01 separate folder' (Test-SrumImportFolderSyntax 'E:\export' $caseDir) $true 'OK'
CheckRes 'I02 equals case' (Test-SrumImportFolderSyntax $caseDir $caseDir) $false 'IMPORTFOLDER_IN_CASE'
CheckRes 'I03 inside case' (Test-SrumImportFolderSyntax ($caseDir + '\private') $caseDir) $false 'IMPORTFOLDER_IN_CASE'
CheckRes 'I04 inside case, other letter case' (Test-SrumImportFolderSyntax ('d:\nikke_ir\' + $case + '\x') $caseDir) $false 'IMPORTFOLDER_IN_CASE'
CheckRes 'I05 equals srum output' (Test-SrumImportFolderSyntax ($caseDir + '_srum') $caseDir) $false 'IMPORTFOLDER_IN_SRUM_OUTPUT'
CheckRes 'I06 inside srum output' (Test-SrumImportFolderSyntax ($caseDir + '_srum\srum_files') $caseDir) $false 'IMPORTFOLDER_IN_SRUM_OUTPUT'
CheckRes 'I07 sibling with longer name' (Test-SrumImportFolderSyntax ($caseDir + '_srumX') $caseDir) $true 'OK'
CheckRes 'I08 sibling prefix of case name' (Test-SrumImportFolderSyntax ($caseDir + 'X') $caseDir) $true 'OK'
CheckRes 'I09 UNC import' (Test-SrumImportFolderSyntax '\\srv\share' $caseDir) $false 'IMPORTFOLDER_PATH_UNC'
CheckRes 'I10 invalid case folder' (Test-SrumImportFolderSyntax 'E:\export' 'D:\bad') $false 'CASEFOLDER_CASEID_FORMAT'
CheckRes 'I11 parent of case is allowed by string rule' (Test-SrumImportFolderSyntax 'D:\NIKKE_IR' $caseDir) $true 'OK'

# ---------------------------------------------------------------- Import file names
foreach ($ok in @('SRUDB.dat', 'srudb.DAT', 'SRU.chk', 'SRU.log', 'SRU00001.log', 'SRUtmp.log', 'SRUres00001.jrs', 'SRUDB.jfm')) {
    CheckRes ('N-ok ' + $ok) (Test-SrumImportFileName $ok) $true 'OK'
}
CheckRes 'N01 stream' (Test-SrumImportFileName 'SRUDB.dat:evil') $false 'IMPORTNAME_NOT_BARE'
CheckRes 'N02 parent ref' (Test-SrumImportFileName '..\SRUDB.dat') $false 'IMPORTNAME_NOT_BARE'
CheckRes 'N03 sub path' (Test-SrumImportFileName 'sub\SRU.log') $false 'IMPORTNAME_NOT_BARE'
CheckRes 'N04 forward slash' (Test-SrumImportFileName 'sub/SRU.log') $false 'IMPORTNAME_NOT_BARE'
CheckRes 'N05 space in wildcard part' (Test-SrumImportFileName 'SRU 1.log') $false 'IMPORTNAME_NOT_ALLOWED'
CheckRes 'N06 extra extension' (Test-SrumImportFileName 'SRU.log.bak') $false 'IMPORTNAME_NOT_ALLOWED'
CheckRes 'N07 other file' (Test-SrumImportFileName 'evil.dll') $false 'IMPORTNAME_NOT_ALLOWED'
CheckRes 'N08 trailing space' (Test-SrumImportFileName 'SRUDB.dat ') $false 'IMPORTNAME_NOT_ALLOWED'
CheckRes 'N09 empty' (Test-SrumImportFileName '') $false 'IMPORTNAME_EMPTY'
CheckRes 'N10 double dot' (Test-SrumImportFileName 'SRU..log') $false 'IMPORTNAME_NOT_ALLOWED'
CheckRes 'N11 SRUDB.dat.partial' (Test-SrumImportFileName 'SRUDB.dat.partial-1') $false 'IMPORTNAME_NOT_ALLOWED'
CheckRes 'N12 null' (Test-SrumImportFileName $null) $false 'IMPORTNAME_EMPTY'

# ---------------------------------------------------------------- Import entry selection (synthetic entries, no file system)
$entries = @(
    [pscustomobject]@{ Name = 'SRUDB.dat'; Kind = 'File' },
    [pscustomobject]@{ Name = 'SRU.chk'; Kind = 'File' },
    [pscustomobject]@{ Name = 'SRU.log'; Kind = 'Directory' },
    [pscustomobject]@{ Name = 'SRUtmp.log'; Kind = 'Other' },
    [pscustomobject]@{ Name = 'notes.txt'; Kind = 'File' },
    [pscustomobject]@{ Name = 'SRU00001.log'; Kind = 'file' },
    [pscustomobject]@{ Name = 'SRUres00001.jrs' },
    $null
)
$sel = Select-SrumImportEntries $entries
Check 'E01 selected = allowlisted regular files only' ((@($sel.Selected) -join '|') -ceq 'SRUDB.dat|SRU.chk')
Check 'E02 directory not descended' (@($sel.SkippedCodes) -ccontains 'IMPORT_SKIP_DIRECTORY')
Check 'E03 non-regular skipped' (@($sel.SkippedCodes | Where-Object { $_ -ceq 'IMPORT_SKIP_NOT_REGULAR' }).Count -eq 2)
Check 'E04 name not allowed skipped' (@($sel.SkippedCodes) -ccontains 'IMPORT_SKIP_NAME')
Check 'E05 malformed entries skipped' (@($sel.SkippedCodes | Where-Object { $_ -ceq 'IMPORT_SKIP_INVALID_ENTRY' }).Count -eq 2)
$sel = Select-SrumImportEntries @()
Check 'E06 empty input' ((@($sel.Selected).Count -eq 0) -and (@($sel.SkippedCodes).Count -eq 0))

# ---------------------------------------------------------------- Argument set
$r = Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = $caseDir }
Check 'A01 Preserve ok' ($r.Ok -and $r.Value.Mode -ceq 'Preserve' -and $null -eq $r.Value.ImportFolder -and $r.Value.OutputFolder -ceq ($caseDir + '_srum'))
$r = Test-SrumArgumentSet @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = 'E:\export' }
Check 'A02 Import ok' ($r.Ok -and $r.Value.ImportFolder -ceq 'E:\export' -and $r.Value.OutputFolder -ceq ($caseDir + '_srum'))
CheckRes 'A03 OutputFolder argument refused' (Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = $caseDir; OutputFolder = 'E:\x' }) $false 'ARG_UNKNOWN'
CheckRes 'A04 ShadowId argument refused' (Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = $caseDir; ShadowId = '{x}' }) $false 'ARG_UNKNOWN'
CheckRes 'A05 key with other letter case refused' (Test-SrumArgumentSet @{ mode = 'Preserve'; CaseFolder = $caseDir }) $false 'ARG_UNKNOWN'
CheckRes 'A06 Preserve + ImportFolder' (Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = $caseDir; ImportFolder = 'E:\export' }) $false 'IMPORTFOLDER_NOT_ALLOWED'
CheckRes 'A07 Import without ImportFolder' (Test-SrumArgumentSet @{ Mode = 'Import'; CaseFolder = $caseDir }) $false 'IMPORTFOLDER_MISSING'
CheckRes 'A08 Cleanup' (Test-SrumArgumentSet @{ Mode = 'Cleanup'; CaseFolder = $caseDir }) $false 'MODE_CLEANUP_ABOLISHED'
CheckRes 'A09 no Mode' (Test-SrumArgumentSet @{ CaseFolder = $caseDir }) $false 'MODE_MISSING'
CheckRes 'A10 no CaseFolder' (Test-SrumArgumentSet @{ Mode = 'Preserve' }) $false 'CASEFOLDER_MISSING'
CheckRes 'A11 not a dictionary' (Test-SrumArgumentSet 'Mode=Preserve') $false 'ARG_INVALID'
CheckRes 'A12 null' (Test-SrumArgumentSet $null) $false 'ARG_INVALID'
CheckRes 'A13 Import into case' (Test-SrumArgumentSet @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = ($caseDir + '\x') }) $false 'IMPORTFOLDER_IN_CASE'
CheckRes 'A14 bad case folder' (Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = '\\srv\s\x' }) $false 'CASEFOLDER_PATH_UNC'
$r = Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = '\\srv\s\x' }
Check 'A15 failure carries no value' ($null -eq $r.Value)

# ---------------------------------------------------------------- B1 remaining work: PURE decisions over synthetic facts
function New-Comp([string]$Name, $Exists, $Attr, $Amb = $false, $Match = $true) { [pscustomobject]@{ Name = $Name; Exists = $Exists; Attributes = $Attr; Ambiguous = $Amb; NameMatches = $Match } }
$DIR = 0x10; $REP = 0x400; $FILE = 0x20

# Entry kind from attribute bits
Check 'K01 file' ((Get-SrumEntryKind $FILE) -ceq 'File')
Check 'K02 directory' ((Get-SrumEntryKind $DIR) -ceq 'Directory')
Check 'K03 reparse directory (junction) is Other' ((Get-SrumEntryKind ($DIR -bor $REP)) -ceq 'Other')
Check 'K04 reparse file (symlink) is Other' ((Get-SrumEntryKind ($FILE -bor $REP)) -ceq 'Other')
Check 'K05 device is Other' ((Get-SrumEntryKind 0x40) -ceq 'Other')
Check 'K06 unknown (null) is Other' ((Get-SrumEntryKind $null) -ceq 'Other')
Check 'K07 non-int is Other' ((Get-SrumEntryKind '32') -ceq 'Other')

# Drive facts (incl. N-3 SUBST)
function New-Drive($t, $r, $f, $d) { [pscustomobject]@{ DriveType = $t; IsReady = $r; DriveFormat = $f; DosDevice = $d } }
$r = Test-SrumDriveFacts (New-Drive 'Fixed' $true 'NTFS' '\Device\HarddiskVolume3'); Check 'D01 fixed NTFS volume' ($r.Ok -and $r.Value -ceq '\Device\HarddiskVolume3')
CheckRes 'D02 removable ReFS volume' (Test-SrumDriveFacts (New-Drive 'Removable' $true 'refs' '\Device\HarddiskVolume12')) $true 'OK'
CheckRes 'D03 network drive' (Test-SrumDriveFacts (New-Drive 'Network' $true 'NTFS' '\Device\HarddiskVolume3')) $false 'DRIVE_NOT_FIXED_OR_REMOVABLE'
CheckRes 'D04 CD-ROM' (Test-SrumDriveFacts (New-Drive 'CDRom' $true 'CDFS' $null)) $false 'DRIVE_NOT_FIXED_OR_REMOVABLE'
CheckRes 'D05 not ready' (Test-SrumDriveFacts (New-Drive 'Fixed' $false $null $null)) $false 'DRIVE_NOT_READY'
CheckRes 'D06 IsReady as string' (Test-SrumDriveFacts (New-Drive 'Fixed' 'True' 'NTFS' '\Device\HarddiskVolume3')) $false 'DRIVE_NOT_READY'
CheckRes 'D07 FAT32' (Test-SrumDriveFacts (New-Drive 'Removable' $true 'FAT32' '\Device\HarddiskVolume5')) $false 'DRIVE_FS_NOT_NTFS_REFS'
CheckRes 'D08 exFAT' (Test-SrumDriveFacts (New-Drive 'Removable' $true 'exFAT' '\Device\HarddiskVolume5')) $false 'DRIVE_FS_NOT_NTFS_REFS'
CheckRes 'D09 SUBST' (Test-SrumDriveFacts (New-Drive 'Fixed' $true 'NTFS' '\??\C:\NIKKE_IR')) $false 'DRIVE_SUBST'
CheckRes 'D10 device unknown (null)' (Test-SrumDriveFacts (New-Drive 'Fixed' $true 'NTFS' $null)) $false 'DRIVE_DEVICE_UNKNOWN'
CheckRes 'D11 device empty' (Test-SrumDriveFacts (New-Drive 'Fixed' $true 'NTFS' '')) $false 'DRIVE_DEVICE_UNKNOWN'
CheckRes 'D12 redirector device' (Test-SrumDriveFacts (New-Drive 'Fixed' $true 'NTFS' '\Device\LanmanRedirector\;Z:0\srv\s')) $false 'DRIVE_DEVICE_NOT_VOLUME'
CheckRes 'D13 volume with suffix' (Test-SrumDriveFacts (New-Drive 'Fixed' $true 'NTFS' '\Device\HarddiskVolume3\x')) $false 'DRIVE_DEVICE_NOT_VOLUME'
CheckRes 'D14 null facts' (Test-SrumDriveFacts $null) $false 'DRIVE_NOT_FIXED_OR_REMOVABLE'
CheckRes 'D15 lower-case drive type' (Test-SrumDriveFacts (New-Drive 'fixed' $true 'NTFS' '\Device\HarddiskVolume3')) $false 'DRIVE_NOT_FIXED_OR_REMOVABLE'

# Path components (reparse / existence / directory)
CheckRes 'W01 existing dirs' (Test-SrumComponentFacts @((New-Comp 'NIKKE_IR' $true $DIR), (New-Comp $case $true $DIR)) 'Existing') $true 'OK'
CheckRes 'W02 junction in the middle' (Test-SrumComponentFacts @((New-Comp 'a' $true ($DIR -bor $REP)), (New-Comp 'b' $true $DIR)) 'Existing') $false 'PATH_REPARSE_POINT'
CheckRes 'W03 symlink leaf' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR), (New-Comp 'b' $true ($DIR -bor $REP))) 'Existing') $false 'PATH_REPARSE_POINT'
CheckRes 'W04 missing' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR), (New-Comp 'b' $false $null)) 'Existing') $false 'PATH_NOT_FOUND'
CheckRes 'W05 leaf is a file' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR), (New-Comp 'b' $true $FILE)) 'Existing') $false 'PATH_NOT_DIRECTORY'
CheckRes 'W06 attributes unknown' (Test-SrumComponentFacts @((New-Comp 'a' $true $null)) 'Existing') $false 'PATH_COMPONENT_UNKNOWN'
CheckRes 'W07 exists unknown' (Test-SrumComponentFacts @((New-Comp 'a' $null $DIR)) 'Existing') $false 'PATH_COMPONENT_UNKNOWN'
CheckRes 'W08 ambiguous' (Test-SrumComponentFacts @((New-Comp 'a' $true $null $true)) 'Existing') $false 'PATH_COMPONENT_AMBIGUOUS'
CheckRes 'W09 no components' (Test-SrumComponentFacts @() 'Existing') $false 'PATH_NO_COMPONENTS'
CheckRes 'W10 new leaf ok' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR), (New-Comp ($case + '_srum') $false $null)) 'NewLeaf') $true 'OK'
CheckRes 'W11 new leaf already exists' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR), (New-Comp ($case + '_srum') $true $DIR)) 'NewLeaf') $false 'OUTPUT_EXISTS'
CheckRes 'W12 new leaf exists as reparse' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR), (New-Comp ($case + '_srum') $true ($DIR -bor $REP))) 'NewLeaf') $false 'OUTPUT_EXISTS'
CheckRes 'W13 new leaf parent missing' (Test-SrumComponentFacts @((New-Comp 'a' $false $null), (New-Comp 'b' $false $null)) 'NewLeaf') $false 'PATH_NOT_FOUND'
CheckRes 'W14 new leaf parent junction' (Test-SrumComponentFacts @((New-Comp 'a' $true ($DIR -bor $REP)), (New-Comp 'b' $false $null)) 'NewLeaf') $false 'PATH_REPARSE_POINT'
CheckRes 'W15 unknown purpose' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR)) 'Anything') $false 'ARG_INVALID'
# B1-R03: identity of each existing segment
CheckRes 'W16 identity not confirmed (e.g. 8.3 hit)' (Test-SrumComponentFacts @((New-Comp 'Program Files' $true $DIR $false $false)) 'Existing') $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'W17 identity missing' (Test-SrumComponentFacts @([pscustomobject]@{ Name = 'a'; Exists = $true; Attributes = $DIR; Ambiguous = $false }) 'Existing') $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'W18 identity as string' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR $false 'True')) 'Existing') $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'W19 new leaf parent identity not confirmed' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR $false $false), (New-Comp 'b' $false $null)) 'NewLeaf') $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'W20 missing new leaf needs no identity' (Test-SrumComponentFacts @((New-Comp 'a' $true $DIR), (New-Comp 'b' $false $null $false $false)) 'NewLeaf') $true 'OK'
$r = Test-SrumComponentIdentity 'nikke_ir' 'NIKKE_IR'; Check 'Y01 letter case only -> accepted, real name returned' ($r.Ok -and $r.Value -ceq 'NIKKE_IR')
CheckRes 'Y02 exact name' (Test-SrumComponentIdentity $case $case) $true 'OK'
CheckRes 'Y03 8.3 short name vs long name' (Test-SrumComponentIdentity 'PROGRA~1' 'Program Files') $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'Y04 short case name vs long case name' (Test-SrumComponentIdentity 'NIKKE_~1' $case) $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'Y05 different name' (Test-SrumComponentIdentity 'export' 'export2') $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'Y06 null actual' (Test-SrumComponentIdentity 'a' $null) $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'Y07 empty requested' (Test-SrumComponentIdentity '' 'a') $false 'PATH_COMPONENT_IDENTITY'
CheckRes 'Y08 non-string' (Test-SrumComponentIdentity 1 '1') $false 'PATH_COMPONENT_IDENTITY'
$r = Test-SrumComponentIdentity '調査' '調査'; Check 'Y09 japanese exact' ($r.Ok -and $r.Value -ceq '調査')

# Canonical join
$r = Join-SrumCanonicalPath 'D:\' @((New-Comp 'Program Files' $true $DIR), (New-Comp $case $true $DIR)); Check 'J01 join long names' ($r.Ok -and $r.Value -ceq ('D:\Program Files\' + $case))
CheckRes 'J02 lower-case root refused' (Join-SrumCanonicalPath 'd:\' @((New-Comp 'a' $true $DIR))) $false 'PATH_COMPONENT_UNKNOWN'
CheckRes 'J03 missing name' (Join-SrumCanonicalPath 'D:\' @([pscustomobject]@{ Exists = $true })) $false 'PATH_COMPONENT_UNKNOWN'

# Case files
function New-CaseFiles($s, $p, $x) { [pscustomobject]@{ SummaryAttributes = $s; PrivateAttributes = $p; IndexAttributes = $x } }
CheckRes 'H01 all present' (Test-SrumCaseFilesFacts (New-CaseFiles $FILE $DIR $FILE)) $true 'OK'
CheckRes 'H02 summary missing' (Test-SrumCaseFilesFacts (New-CaseFiles $null $DIR $FILE)) $false 'CASE_SUMMARY_MISSING'
CheckRes 'H03 summary is a symlink' (Test-SrumCaseFilesFacts (New-CaseFiles ($FILE -bor $REP) $DIR $FILE)) $false 'CASE_SUMMARY_NOT_REGULAR'
CheckRes 'H04 private missing' (Test-SrumCaseFilesFacts (New-CaseFiles $FILE $null $FILE)) $false 'CASE_PRIVATE_MISSING'
CheckRes 'H05 private is a junction' (Test-SrumCaseFilesFacts (New-CaseFiles $FILE ($DIR -bor $REP) $FILE)) $false 'CASE_PRIVATE_NOT_DIRECTORY'
CheckRes 'H06 index missing' (Test-SrumCaseFilesFacts (New-CaseFiles $FILE $DIR $null)) $false 'CASE_INDEX_MISSING'
CheckRes 'H07 index is a directory' (Test-SrumCaseFilesFacts (New-CaseFiles $FILE $DIR $DIR)) $false 'CASE_INDEX_NOT_REGULAR'

# Case ACL (synthetic SIDs only; no real SID)
$own = 'S-1-5-21-1000000000-2000000000-3000000000-1001'
function New-Rule($sid, $inh = $false, $type = 'Allow', $rights = 'FullControl', $if = 'ContainerInherit, ObjectInherit', $pf = 'None') {
    [pscustomobject]@{ Sid = $sid; IsInherited = $inh; AccessControlType = $type; FileSystemRights = $rights; InheritanceFlags = $if; PropagationFlags = $pf }
}
function New-Acl($o, $p, $rules) { [pscustomobject]@{ OwnerSid = $o; Protected = $p; Rules = $rules } }
$good = @((New-Rule $own), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544'))
$r = Test-SrumCaseAclFacts (New-Acl $own $true $good); Check 'L01 valid ACL returns owner SID from ACL' ($r.Ok -and $r.Value -ceq $own)
CheckRes 'L02 not protected' (Test-SrumCaseAclFacts (New-Acl $own $false $good)) $false 'ACL_NOT_PROTECTED'
CheckRes 'L03 owner unknown' (Test-SrumCaseAclFacts (New-Acl $null $true $good)) $false 'ACL_OWNER_UNKNOWN'
CheckRes 'L04 owner malformed' (Test-SrumCaseAclFacts (New-Acl 'BUILTIN\Users' $true $good)) $false 'ACL_OWNER_UNKNOWN'
CheckRes 'L05 owner is Administrators' (Test-SrumCaseAclFacts (New-Acl 'S-1-5-32-544' $true $good)) $false 'ACL_OWNER_NOT_USER'
CheckRes 'L06 extra rule (Everyone)' (Test-SrumCaseAclFacts (New-Acl $own $true @($good + (New-Rule 'S-1-1-0')))) $false 'ACL_RULE_SET'
CheckRes 'L07 missing SYSTEM' (Test-SrumCaseAclFacts (New-Acl $own $true @((New-Rule $own), (New-Rule 'S-1-5-32-544')))) $false 'ACL_RULE_SET'
CheckRes 'L08 other user instead of owner' (Test-SrumCaseAclFacts (New-Acl $own $true @((New-Rule 'S-1-5-21-1-2-3-1002'), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544')))) $false 'ACL_RULE_SET'
CheckRes 'L09 inherited rule' (Test-SrumCaseAclFacts (New-Acl $own $true @((New-Rule $own $true), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544')))) $false 'ACL_RULE_SET'
CheckRes 'L10 deny rule' (Test-SrumCaseAclFacts (New-Acl $own $true @((New-Rule $own $false 'Deny'), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544')))) $false 'ACL_RULE_SET'
CheckRes 'L11 not FullControl' (Test-SrumCaseAclFacts (New-Acl $own $true @((New-Rule $own $false 'Allow' 'Modify, Synchronize'), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544')))) $false 'ACL_RULE_SET'
CheckRes 'L12 wrong inheritance' (Test-SrumCaseAclFacts (New-Acl $own $true @((New-Rule $own $false 'Allow' 'FullControl' 'None'), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544')))) $false 'ACL_RULE_SET'
CheckRes 'L13 propagation flags' (Test-SrumCaseAclFacts (New-Acl $own $true @((New-Rule $own $false 'Allow' 'FullControl' 'ContainerInherit, ObjectInherit' 'InheritOnly'), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544')))) $false 'ACL_RULE_SET'
CheckRes 'L14 duplicate SID' (Test-SrumCaseAclFacts (New-Acl $own $true @((New-Rule $own), (New-Rule $own), (New-Rule 'S-1-5-18')))) $false 'ACL_RULE_SET'
CheckRes 'L15 protected as string' (Test-SrumCaseAclFacts (New-Acl $own 'True' $good)) $false 'ACL_NOT_PROTECTED'
CheckRes 'L16 no rules' (Test-SrumCaseAclFacts (New-Acl $own $true @())) $false 'ACL_RULE_SET'

# Output path budget
$r = Test-SrumOutputPathBudget $caseDir $null; Check 'B01 normal case folder' ($r.Ok -and $r.Value -ceq ($caseDir + '_srum'))
$budgetCase = 'D:\' + ('a' * 200) + '\' + $case        # 238 chars -> output 243 (< 248) but output\srum_index_sha256.txt = 265
Check 'B02 output folder itself still accepted' ((Get-SrumOutputFolder $budgetCase).Ok)
CheckRes 'B03 child file path too long' (Test-SrumOutputPathBudget $budgetCase $null) $false 'OUTPUT_CHILD_PATH_TOO_LONG'
CheckRes 'B04 import names accepted' (Test-SrumOutputPathBudget $caseDir @('SRUDB.dat', 'SRU00001.log')) $true 'OK'
CheckRes 'B05 non-allowlisted extra name' (Test-SrumOutputPathBudget $caseDir @('..\evil.dll')) $false 'ARG_INVALID'
$okCase = 'D:\' + ('a' * 190) + '\' + $case            # 228 -> output 233; longest fixed child 233+1+21 = 255 (< 260)
CheckRes 'B06 just within the child budget' (Test-SrumOutputPathBudget $okCase $null) $true 'OK'
CheckRes 'B07 long import name pushes over budget' (Test-SrumOutputPathBudget $okCase @('SRU' + ('0' * 20) + '.log')) $false 'OUTPUT_CHILD_PATH_TOO_LONG'
CheckRes 'B08 invalid case folder' (Test-SrumOutputPathBudget 'D:\bad' $null) $false 'CASEFOLDER_CASEID_FORMAT'

# Import location on canonical paths
function New-Loc($c, $i, $cd, $id) { [pscustomobject]@{ CaseCanonical = $c; ImportCanonical = $i; CaseDevice = $cd; ImportDevice = $id } }
$v3 = '\Device\HarddiskVolume3'; $v5 = '\Device\HarddiskVolume5'
CheckRes 'G01 separate volume' (Test-SrumImportLocationFacts (New-Loc $caseDir 'E:\export' $v3 $v5)) $true 'OK'
CheckRes 'G02 same volume, other folder' (Test-SrumImportLocationFacts (New-Loc $caseDir 'D:\export' $v3 $v3)) $true 'OK'
CheckRes 'G03 canonical import inside case (e.g. after 8.3 expansion)' (Test-SrumImportLocationFacts (New-Loc $caseDir ($caseDir + '\private') $v3 $v3)) $false 'IMPORTFOLDER_IN_CASE'
CheckRes 'G04 canonical import inside output' (Test-SrumImportLocationFacts (New-Loc $caseDir ($caseDir + '_srum\x') $v3 $v3)) $false 'IMPORTFOLDER_IN_SRUM_OUTPUT'
CheckRes 'G05 same volume under another letter' (Test-SrumImportLocationFacts (New-Loc $caseDir 'F:\export' $v3 $v3)) $false 'IMPORT_VOLUME_ALIAS'
CheckRes 'G06 device unknown' (Test-SrumImportLocationFacts (New-Loc $caseDir 'E:\export' $v3 $null)) $false 'IMPORT_LOCATION_UNKNOWN'
CheckRes 'G07 missing facts' (Test-SrumImportLocationFacts $null) $false 'IMPORT_LOCATION_UNKNOWN'

# Real-listing entries are classified by Get-SrumEntryKind before selection (selection itself unchanged)
$sel = Select-SrumImportEntries @(
    [pscustomobject]@{ Name = 'SRUDB.dat'; Kind = (Get-SrumEntryKind $FILE) },
    [pscustomobject]@{ Name = 'SRU.chk'; Kind = (Get-SrumEntryKind ($FILE -bor $REP)) },
    [pscustomobject]@{ Name = 'SRU.log'; Kind = (Get-SrumEntryKind ($DIR -bor $REP)) })
Check 'E07 symlink/junction entries are not selected' ((@($sel.Selected) -join '|') -ceq 'SRUDB.dat')

# ================================================================ B2 stage 1: record-side pure decisions (synthetic facts)
$h1 = '0123456789abcdef' * 4; $h2 = 'f' * 64; $h3 = 'a' * 64; $h4 = 'b' * 64; $h5 = 'c' * 64; $h6 = 'd' * 64; $h7 = 'e' * 64
function New-Ent($Rel, $Kind = 'File') { [pscustomobject]@{ RelPath = $Rel; Kind = $Kind } }
function New-Tgt($Name, $InSource, $Final, $Src, $Dst) { [pscustomobject]@{ Name = $Name; InSource = $InSource; FinalPresent = $Final; SourceSha256 = $Src; DestSha256 = $Dst } }
function New-CopyFacts($Interrupted, $Targets, $Entries) { [pscustomobject]@{ Interrupted = $Interrupted; Targets = $Targets; Entries = $Entries } }
$copyNames = @('SRUDB.dat', 'SRU.chk', 'SRUtmp.log', 'SRU00001.log')
function New-GoodTargets {
    @((New-Tgt 'SRUDB.dat' $true $true $h1 $h1), (New-Tgt 'SRU.chk' $true $true $h2 $h2), (New-Tgt 'SRUtmp.log' $true $true $h3 $h3),
        (New-Tgt 'SRU00001.log' $true $true $h4 $h4), (New-Tgt 'SRUDB.jfm' $false $false $null $null))
}
function New-GoodEntries {
    @((New-Ent 'srum_files' 'Directory'), (New-Ent 'srum_files/SRUDB.dat'), (New-Ent 'srum_files/SRU.chk'), (New-Ent 'srum_files/SRUtmp.log'),
        (New-Ent 'srum_files/SRU00001.log'), (New-Ent 'vss_intent.json'), (New-Ent 'vss_created.json'), (New-Ent 'vss_deleted.json'))
}
function Get-Codes($CopyResult) { (@($CopyResult.Reasons) -join '|') }

# SHA-256 string form and hash-list relative paths
Check 'H01 lower-case sha256' (Test-SrumSha256Hex $h1)
Check 'H02 upper-case refused' (-not (Test-SrumSha256Hex $h1.ToUpperInvariant()))
Check 'H03 63 digits refused' (-not (Test-SrumSha256Hex ('a' * 63)))
Check 'H04 trailing line break refused' (-not (Test-SrumSha256Hex ($h1 + "`n")))
Check 'H05 non-string refused' ((-not (Test-SrumSha256Hex $null)) -and (-not (Test-SrumSha256Hex 12)))
Check 'P01 srum_files/SRUDB.dat' (Test-SrumIndexRelPath 'srum_files/SRUDB.dat')
Check 'P02 backslash refused' (-not (Test-SrumIndexRelPath 'srum_files\SRUDB.dat'))
Check 'P03 ".." segment refused' (-not (Test-SrumIndexRelPath 'srum_files/../x.json'))
Check 'P04 leading "/" refused' (-not (Test-SrumIndexRelPath '/srum_manifest.json'))
Check 'P05 trailing dot refused' (-not (Test-SrumIndexRelPath 'srum_manifest.json.'))
Check 'P06 empty / non-string refused' ((-not (Test-SrumIndexRelPath '')) -and (-not (Test-SrumIndexRelPath $null)))
Check 'P07 non-ASCII refused' (-not (Test-SrumIndexRelPath 'srum_files/調査.dat'))
$sorted = @(Get-SrumOrdinalSorted @('vss_intent.json', 'srum_manifest.json', 'srum_files/SRUDB.dat', 'srum_files/SRU.chk', 'alpha', 'Zeta'))
Check 'O01 ordinal order (upper case before lower case, "." before letters)' (($sorted -join '|') -ceq 'Zeta|alpha|srum_files/SRU.chk|srum_files/SRUDB.dat|srum_manifest.json|vss_intent.json')

# Classification of observed <case>_srum\ entries (hash-list targets / exclusions)
Check 'K01 srum_files directory = Container' ((Get-SrumOutputEntryClass (New-Ent 'srum_files' 'Directory') $copyNames) -ceq 'Container')
Check 'K02 copied SRUM file = SrumFile' ((Get-SrumOutputEntryClass (New-Ent 'srum_files/SRUDB.dat') $copyNames) -ceq 'SrumFile')
Check 'K03 allowlisted name not copied in this run = Unexpected' ((Get-SrumOutputEntryClass (New-Ent 'srum_files/SRUDB.jfm') $copyNames) -ceq 'Unexpected')
Check 'K04 VSS records = VssRecord' (((@('vss_intent.json', 'vss_created.json', 'vss_deleted.json') | ForEach-Object { Get-SrumOutputEntryClass (New-Ent $_) $copyNames }) -join '|') -ceq 'VssRecord|VssRecord|VssRecord')
Check 'K05 manifest = Manifest' ((Get-SrumOutputEntryClass (New-Ent 'srum_manifest.json') $copyNames) -ceq 'Manifest')
Check 'K06 hash list = IndexSelf (never a target)' ((Get-SrumOutputEntryClass (New-Ent 'srum_index_sha256.txt') $copyNames) -ceq 'IndexSelf')
Check 'K07 top-level .partial-* = Partial' ((Get-SrumOutputEntryClass (New-Ent '.partial-srum_manifest.json') $copyNames) -ceq 'Partial')
Check 'K08 srum_files/.partial-* = Partial' ((Get-SrumOutputEntryClass (New-Ent 'srum_files/.partial-SRUDB.dat') $copyNames) -ceq 'Partial')
Check 'K09 unknown file = Unexpected' ((Get-SrumOutputEntryClass (New-Ent 'notes.txt') $copyNames) -ceq 'Unexpected')
Check 'K10 SRUM name with Kind Other (reparse) = Unexpected' ((Get-SrumOutputEntryClass (New-Ent 'srum_files/SRUDB.dat' 'Other') $copyNames) -ceq 'Unexpected')
Check 'K11 other letter case = Unexpected' ((Get-SrumOutputEntryClass (New-Ent 'SRUM_MANIFEST.JSON') $copyNames) -ceq 'Unexpected')
Check 'K12 deeper path = Unexpected' ((Get-SrumOutputEntryClass (New-Ent 'srum_files/sub/SRUDB.dat') $copyNames) -ceq 'Unexpected')
Check 'K13 backslash path = Unexpected' ((Get-SrumOutputEntryClass (New-Ent 'srum_files\SRUDB.dat') $copyNames) -ceq 'Unexpected')
Check 'K14 null / malformed entry = Unexpected' (((Get-SrumOutputEntryClass $null $copyNames) -ceq 'Unexpected') -and ((Get-SrumOutputEntryClass ([pscustomobject]@{ Name = 'x' }) $copyNames) -ceq 'Unexpected'))
Check 'K15 VSS record name as a directory = Unexpected' ((Get-SrumOutputEntryClass (New-Ent 'vss_intent.json' 'Directory') $copyNames) -ceq 'Unexpected')
Check 'K16 hash list name as a directory = Unexpected' ((Get-SrumOutputEntryClass (New-Ent 'srum_index_sha256.txt' 'Directory') $copyNames) -ceq 'Unexpected')

# Inventory
$inv = Get-SrumOutputInventory (@(New-GoodEntries) + @((New-Ent 'srum_manifest.json'))) $copyNames
$expTargets = 'srum_files/SRU.chk|srum_files/SRU00001.log|srum_files/SRUDB.dat|srum_files/SRUtmp.log|srum_manifest.json|vss_created.json|vss_deleted.json|vss_intent.json'
Check 'I01 targets = SRUM files + VSS records + manifest, ordinal order' ($inv.Ok -and ((@($inv.Value.IndexTargets) -join '|') -ceq $expTargets) -and $inv.Value.ManifestPresent -and (-not $inv.Value.IndexSelfPresent) -and ($inv.Value.PartialCount -eq 0) -and ($inv.Value.UnexpectedCount -eq 0))
$inv = Get-SrumOutputInventory (@(New-GoodEntries) + @((New-Ent 'srum_manifest.json'), (New-Ent 'srum_index_sha256.txt'))) $copyNames
Check 'I02 hash list itself is excluded but noticed' ($inv.Ok -and ((@($inv.Value.IndexTargets) -join '|') -ceq $expTargets) -and $inv.Value.IndexSelfPresent)
$inv = Get-SrumOutputInventory (@(New-GoodEntries) + @((New-Ent 'srum_files/.partial-SRUDB.dat'), (New-Ent 'extra.bin'), (New-Ent 'srum_files/SRUDB.jfm'))) $copyNames
Check 'I03 .partial-* and unexpected files are counted, never targets' ($inv.Ok -and ($inv.Value.PartialCount -eq 1) -and ($inv.Value.UnexpectedCount -eq 2) -and ((@($inv.Value.IndexTargets) -join '|') -notmatch 'partial|extra|jfm'))
$inv = Get-SrumOutputInventory @((New-Ent 'vss_intent.json'), (New-Ent 'VSS_INTENT.json'), (New-Ent 'srum_files/SRUDB.dat'), (New-Ent 'srum_files/SRUDB.dat')) @('SRUDB.dat')
Check 'I04 repeated path (also other case) = Unexpected' ($inv.Ok -and ($inv.Value.UnexpectedCount -eq 2) -and ((@($inv.Value.IndexTargets) -join '|') -ceq 'srum_files/SRUDB.dat|vss_intent.json'))
CheckRes 'I05 no listing' (Get-SrumOutputInventory $null $copyNames) $false 'OUTPUT_ENTRIES_UNKNOWN'
CheckRes 'I06 non-allowlisted copy name' (Get-SrumOutputInventory @() @('evil.dll')) $false 'COPY_NAMES_INVALID'
CheckRes 'I07 duplicate copy names (case)' (Get-SrumOutputInventory @() @('SRUDB.dat', 'srudb.DAT')) $false 'COPY_NAMES_INVALID'
$inv = Get-SrumOutputInventory @((New-Ent 'srum_files' 'Directory'), (New-Ent 'srum_files/SRUDB.dat'), (New-Ent 'vss_intent.json')) @('SRUDB.dat')
Check 'I08 only VSS records that exist are targets' ($inv.Ok -and ((@($inv.Value.VssRecords) -join '|') -ceq 'vss_intent.json') -and (-not $inv.Value.ManifestPresent))

# copy_status (sec. 4.2 step 3)
$r = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) (New-GoodEntries))
Check 'CS01 all verified, nothing left over = complete' (($r.CopyStatus -ceq 'complete') -and (@($r.Reasons).Count -eq 0) -and ($r.SourceCount -eq 4) -and ($r.VerifiedCount -eq 4))
$t = @(New-GoodTargets); $t[0] = New-Tgt 'SRUDB.dat' $true $true $h1 $h2
$r = Get-SrumCopyStatus (New-CopyFacts $false $t (New-GoodEntries))
Check 'CS02 hash mismatch = partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_HASH_MISMATCH') -and ($r.VerifiedCount -eq 3))
$t = @(New-GoodTargets); $t[0] = New-Tgt 'SRUDB.dat' $true $false $h1 $null
$e = @(New-GoodEntries | Where-Object { $_.RelPath -cne 'srum_files/SRUDB.dat' }) + @((New-Ent 'srum_files/.partial-SRUDB.dat'))
$r = Get-SrumCopyStatus (New-CopyFacts $false $t $e)
Check 'CS03 missing final file with .partial-* left = partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_TARGET_MISSING|COPY_PARTIAL_PRESENT'))
$r = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) (@(New-GoodEntries) + @((New-Ent 'srum_files/.partial-x'))))
Check 'CS04 all verified but a .partial-* left = partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_PARTIAL_PRESENT') -and ($r.VerifiedCount -eq 4))
$r = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) (@(New-GoodEntries) + @((New-Ent 'readme.txt'))))
Check 'CS05 all verified but an unexpected file = partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_UNEXPECTED_PRESENT'))
$r = Get-SrumCopyStatus (New-CopyFacts $true (New-GoodTargets) (New-GoodEntries))
Check 'CS06 all verified but interrupted = interrupted' (($r.CopyStatus -ceq 'interrupted') -and ((Get-Codes $r) -ceq 'COPY_INTERRUPTED'))
$t = @(New-GoodTargets | ForEach-Object { New-Tgt $_.Name $_.InSource $false $_.SourceSha256 $null })
$r = Get-SrumCopyStatus (New-CopyFacts $false $t @((New-Ent 'srum_files' 'Directory'), (New-Ent 'vss_intent.json')))
Check 'CS07 nothing copied = failed' (($r.CopyStatus -ceq 'failed') -and ((Get-Codes $r) -ceq 'COPY_TARGET_MISSING') -and ($r.VerifiedCount -eq 0))
$r = Get-SrumCopyStatus (New-CopyFacts $false @((New-Tgt 'SRUDB.dat' $false $false $null $null)) @((New-Ent 'srum_files' 'Directory')))
Check 'CS08 no file at the source = failed' (($r.CopyStatus -ceq 'failed') -and ((Get-Codes $r) -ceq 'COPY_NO_SOURCE_FILES'))
$t = @(New-GoodTargets); $t[1] = New-Tgt 'SRU.chk' $true $true $h2 $null
$r = Get-SrumCopyStatus (New-CopyFacts $false $t (New-GoodEntries))
Check 'CS09 destination hash unknown = partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_HASH_UNKNOWN'))
$t = @(New-GoodTargets); $t[1] = New-Tgt 'SRU.chk' $true $true $h2 $h2.ToUpperInvariant()
$r = Get-SrumCopyStatus (New-CopyFacts $false $t (New-GoodEntries))
Check 'CS10 upper-case hash is not a valid match = partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_HASH_UNKNOWN'))
$r = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) @(New-GoodEntries | Where-Object { $_.RelPath -cne 'srum_files/SRU.chk' }))
Check 'CS11 FinalPresent but not in the listing = partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_FACTS_INCONSISTENT|COPY_TARGET_MISSING'))
$t = @(New-GoodTargets); $t[1] = New-Tgt 'SRU.chk' $true $false $h2 $h2
$r = Get-SrumCopyStatus (New-CopyFacts $false $t (New-GoodEntries))
Check 'CS12 in the listing but FinalPresent false = partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_FACTS_INCONSISTENT|COPY_TARGET_MISSING'))
$r = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) (@(New-GoodEntries) + @((New-Ent 'srum_files/SRUDB.jfm'))))
Check 'CS13 file for a target absent at the source = unexpected, partial' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_UNEXPECTED_PRESENT'))
$r = Get-SrumCopyStatus (New-CopyFacts 'False' (New-GoodTargets) (New-GoodEntries))
Check 'CS14 Interrupted not bool = failed (invalid facts)' (($r.CopyStatus -ceq 'failed') -and ((Get-Codes $r) -ceq 'COPY_FACTS_INVALID'))
$r = Get-SrumCopyStatus $null
Check 'CS15 no facts = failed (invalid facts)' (($r.CopyStatus -ceq 'failed') -and ((Get-Codes $r) -ceq 'COPY_FACTS_INVALID'))
$r = Get-SrumCopyStatus (New-CopyFacts $false (@(New-GoodTargets) + @((New-Tgt 'srudb.dat' $true $true $h1 $h1))) (New-GoodEntries))
Check 'CS16 duplicate target names = failed (invalid facts)' (($r.CopyStatus -ceq 'failed') -and ((Get-Codes $r) -ceq 'COPY_FACTS_INVALID'))
$r = Get-SrumCopyStatus (New-CopyFacts $false (@(New-GoodTargets) + @((New-Tgt 'evil.dll' $true $true $h1 $h1))) (New-GoodEntries))
Check 'CS17 non-allowlisted target name = failed (invalid facts)' (($r.CopyStatus -ceq 'failed') -and ((Get-Codes $r) -ceq 'COPY_FACTS_INVALID'))
$r = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) (@(New-GoodEntries) + @((New-Ent 'srum_index_sha256.txt'))))
Check 'CS18 hash list already present = not complete (order)' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_RECORD_ORDER'))
$r = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) (@(New-GoodEntries) + @((New-Ent 'srum_manifest.json'))))
Check 'CS19 manifest already present = not complete (order)' (($r.CopyStatus -ceq 'partial') -and ((Get-Codes $r) -ceq 'COPY_RECORD_ORDER'))
$f = New-CopyFacts $false (New-GoodTargets) (New-GoodEntries)
$f | Add-Member -NotePropertyName ShadowCleanup -NotePropertyValue 'failed'
$f | Add-Member -NotePropertyName DeleteSucceeded -NotePropertyValue $false
Check 'CS20 shadow facts next to copy facts are ignored (still complete)' ((Get-SrumCopyStatus $f).CopyStatus -ceq 'complete')
$r = Get-SrumCopyStatus (New-CopyFacts $false @((New-Tgt 'SRUDB.dat' $true $true $h1 $h1), (New-Tgt 'SRU00002.log' $true $true $h5 $h5)) @((New-Ent 'srum_files' 'Directory'), (New-Ent 'srum_files/SRUDB.dat'), (New-Ent 'srum_files/SRU00002.log')))
Check 'CS21 Import-style set without VSS records = complete' ($r.CopyStatus -ceq 'complete')
$t = @(New-GoodTargets | ForEach-Object { New-Tgt $_.Name $_.InSource $false $_.SourceSha256 $null })
$r = Get-SrumCopyStatus (New-CopyFacts $true $t @((New-Ent 'srum_files' 'Directory'), (New-Ent 'srum_files/.partial-SRUDB.dat')))
Check 'CS22 interrupted before any file = interrupted' (($r.CopyStatus -ceq 'interrupted') -and ((Get-Codes $r) -ceq 'COPY_TARGET_MISSING|COPY_PARTIAL_PRESENT|COPY_INTERRUPTED'))
$t = @(New-GoodTargets); $t[0] = New-Tgt 'SRUDB.dat' 'True' $true $h1 $h1
$r = Get-SrumCopyStatus (New-CopyFacts $false $t (New-GoodEntries))
Check 'CS23 InSource not bool = failed (invalid facts)' (($r.CopyStatus -ceq 'failed') -and ((Get-Codes $r) -ceq 'COPY_FACTS_INVALID'))
$r = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) $null)
Check 'CS24 no listing = failed (invalid facts)' (($r.CopyStatus -ceq 'failed') -and ((Get-Codes $r) -ceq 'COPY_FACTS_INVALID'))

# shadow_cleanup (sec. 4.2 step 2), independent of copy_status
function New-Sh($Created, $Deleted) { [pscustomobject]@{ ShadowCreated = $Created; DeleteSucceeded = $Deleted } }
function ShRes([string]$TestId, $Res, [string]$Value, [string]$Reason) { Check $TestId (($Res.ShadowCleanup -ceq $Value) -and ($Res.Reason -ceq $Reason)) }
ShRes 'SC01 created and deleted' (Get-SrumShadowCleanup (New-Sh $true $true)) 'deleted' 'OK'
ShRes 'SC02 created, delete failed' (Get-SrumShadowCleanup (New-Sh $true $false)) 'failed' 'SHADOW_DELETE_FAILED'
ShRes 'SC03 created, delete result unknown' (Get-SrumShadowCleanup (New-Sh $true $null)) 'failed' 'SHADOW_FACTS_UNKNOWN'
ShRes 'SC04 not created (e.g. Import)' (Get-SrumShadowCleanup (New-Sh $false $null)) 'not_created' 'OK'
ShRes 'SC05 not created but "deleted" = inconsistent' (Get-SrumShadowCleanup (New-Sh $false $true)) 'failed' 'SHADOW_FACTS_INCONSISTENT'
ShRes 'SC06 creation unknown' (Get-SrumShadowCleanup (New-Sh $null $true)) 'failed' 'SHADOW_FACTS_UNKNOWN'
ShRes 'SC07 no facts' (Get-SrumShadowCleanup $null) 'failed' 'SHADOW_FACTS_UNKNOWN'
ShRes 'SC08 created as string' (Get-SrumShadowCleanup (New-Sh 'True' $true)) 'failed' 'SHADOW_FACTS_UNKNOWN'
ShRes 'SC09 not created, delete $false' (Get-SrumShadowCleanup (New-Sh $false $false)) 'not_created' 'OK'

# case_link_mismatch (sec. 4)
function New-Link($Sum, $Rec) { [pscustomobject]@{ FromSummary = $Sum; Recomputed = $Rec } }
$l = Get-SrumCaseLink (New-Link $h1 $h1)
Check 'CL01 equal = no mismatch' ((-not $l.CaseLinkMismatch) -and ($l.Reason -ceq 'OK') -and ($l.FromSummary -ceq $h1) -and ($l.Recomputed -ceq $h1))
$l = Get-SrumCaseLink (New-Link $h1 $h2)
Check 'CL02 different = mismatch' ($l.CaseLinkMismatch -and ($l.Reason -ceq 'CASE_LINK_DIFFERENT') -and ($l.FromSummary -ceq $h1) -and ($l.Recomputed -ceq $h2))
$l = Get-SrumCaseLink (New-Link $null $h1)
Check 'CL03 summary value missing = mismatch' ($l.CaseLinkMismatch -and ($l.Reason -ceq 'CASE_LINK_SUMMARY_MISSING'))
$l = Get-SrumCaseLink (New-Link $h1 '')
Check 'CL04 recomputed value missing = mismatch' ($l.CaseLinkMismatch -and ($l.Reason -ceq 'CASE_LINK_RECOMPUTED_MISSING'))
$l = Get-SrumCaseLink (New-Link $h1.ToUpperInvariant() $h1)
Check 'CL05 malformed (upper case) = mismatch, not echoed' ($l.CaseLinkMismatch -and ($l.Reason -ceq 'CASE_LINK_FORMAT') -and ($null -eq $l.FromSummary) -and ($l.Recomputed -ceq $h1))
$l = Get-SrumCaseLink $null
Check 'CL06 no facts = mismatch' ($l.CaseLinkMismatch -and ($l.Reason -ceq 'CASE_LINK_SUMMARY_MISSING'))
$l = Get-SrumCaseLink (New-Link 'C:\Users\x' 123)
Check 'CL07 junk values = mismatch, nothing echoed' ($l.CaseLinkMismatch -and ($l.Reason -ceq 'CASE_LINK_FORMAT') -and ($null -eq $l.FromSummary) -and ($null -eq $l.Recomputed))

# Hash-list lines: targets, ordinal order, manifest before index, no self-reference
$invFinal = (Get-SrumOutputInventory (@(New-GoodEntries) + @((New-Ent 'srum_manifest.json'))) $copyNames).Value
function New-GoodHashes {
    @{ 'srum_files/SRUDB.dat' = $h1; 'srum_files/SRU.chk' = $h2; 'srum_files/SRUtmp.log' = $h3; 'srum_files/SRU00001.log' = $h4
        'vss_intent.json' = $h5; 'vss_created.json' = $h6; 'vss_deleted.json' = $h7; 'srum_manifest.json' = $h1 }
}
$x = Get-SrumIndexLines $invFinal (New-GoodHashes)
$expLines = @(($h2 + '  srum_files/SRU.chk'), ($h4 + '  srum_files/SRU00001.log'), ($h1 + '  srum_files/SRUDB.dat'), ($h3 + '  srum_files/SRUtmp.log'),
    ($h1 + '  srum_manifest.json'), ($h6 + '  vss_created.json'), ($h7 + '  vss_deleted.json'), ($h5 + '  vss_intent.json'))
Check 'IX01 lines: two-space format, ordinal order, manifest + VSS records + SRUM files' ($x.Ok -and ((@($x.Value) -join "`n") -ceq ($expLines -join "`n")))
Check 'IX02 hash list never lists itself' ($x.Ok -and ((@($x.Value) -join "`n") -notmatch 'srum_index_sha256'))
$invNoMan = (Get-SrumOutputInventory (New-GoodEntries) $copyNames).Value
CheckRes 'IX03 manifest not final yet' (Get-SrumIndexLines $invNoMan (New-GoodHashes)) $false 'INDEX_MANIFEST_NOT_FINAL'
$invSelf = (Get-SrumOutputInventory (@(New-GoodEntries) + @((New-Ent 'srum_manifest.json'), (New-Ent 'srum_index_sha256.txt'))) $copyNames).Value
CheckRes 'IX04 hash list already exists' (Get-SrumIndexLines $invSelf (New-GoodHashes)) $false 'INDEX_ALREADY_PRESENT'
$hh = New-GoodHashes; $hh.Remove('vss_deleted.json')
CheckRes 'IX05 target without hash' (Get-SrumIndexLines $invFinal $hh) $false 'INDEX_HASH_MISSING'
$hh = New-GoodHashes; $hh['srum_manifest.json'] = 'xyz'
CheckRes 'IX06 malformed hash' (Get-SrumIndexLines $invFinal $hh) $false 'INDEX_HASH_INVALID'
$hh = New-GoodHashes; $hh['srum_index_sha256.txt'] = $h1
CheckRes 'IX07 hash offered for the hash list itself' (Get-SrumIndexLines $invFinal $hh) $false 'INDEX_HASH_UNEXPECTED'
$hh = New-GoodHashes; $hh['srum_files/.partial-SRUDB.dat'] = $h1
CheckRes 'IX08 hash offered for a .partial-*' (Get-SrumIndexLines $invFinal $hh) $false 'INDEX_HASH_UNEXPECTED'
$invDirty = (Get-SrumOutputInventory (@(New-GoodEntries) + @((New-Ent 'srum_manifest.json'), (New-Ent 'srum_files/.partial-x'), (New-Ent 'junk.txt'))) $copyNames).Value
$x = Get-SrumIndexLines $invDirty (New-GoodHashes)
Check 'IX09 .partial-* / unexpected files are left out of the lines' ($x.Ok -and (@($x.Value).Count -eq 8) -and ((@($x.Value) -join "`n") -notmatch 'partial|junk'))
CheckRes 'IX10 hashes not a dictionary' (Get-SrumIndexLines $invFinal @($h1)) $false 'INDEX_HASHES_INVALID'
CheckRes 'IX11 no inventory' (Get-SrumIndexLines $null (New-GoodHashes)) $false 'INDEX_INVENTORY_INVALID'

CheckRes 'TL01 valid lines' (Test-SrumIndexLines $expLines) $true 'OK'
CheckRes 'TL02 self-reference line' (Test-SrumIndexLines (@($expLines) + @($h1 + '  srum_index_sha256.txt'))) $false 'INDEX_SELF_REFERENCE'
CheckRes 'TL03 .partial-* listed' (Test-SrumIndexLines @(($h1 + '  srum_files/.partial-SRUDB.dat'), ($h1 + '  srum_manifest.json'))) $false 'INDEX_PARTIAL_LISTED'
CheckRes 'TL04 out of ordinal order' (Test-SrumIndexLines @(($h1 + '  srum_manifest.json'), ($h1 + '  srum_files/SRUDB.dat'))) $false 'INDEX_ORDER'
CheckRes 'TL05 duplicate line' (Test-SrumIndexLines @(($h1 + '  srum_files/SRUDB.dat'), ($h2 + '  srum_files/SRUDB.dat'), ($h1 + '  srum_manifest.json'))) $false 'INDEX_DUPLICATE'
CheckRes 'TL06 duplicate ignoring case' (Test-SrumIndexLines @(($h1 + '  srum_files/SRUDB.dat'), ($h1 + '  srum_files/srudb.dat'), ($h1 + '  srum_manifest.json'))) $false 'INDEX_DUPLICATE'
CheckRes 'TL07 single space separator' (Test-SrumIndexLines @($h1 + ' srum_manifest.json')) $false 'INDEX_LINE_FORMAT'
CheckRes 'TL08 upper-case hash' (Test-SrumIndexLines @($h1.ToUpperInvariant() + '  srum_manifest.json')) $false 'INDEX_LINE_FORMAT'
CheckRes 'TL09 path outside the target set' (Test-SrumIndexLines @(($h1 + '  notes.txt'), ($h1 + '  srum_manifest.json'))) $false 'INDEX_PATH_NOT_ALLOWED'
CheckRes 'TL10 manifest not listed' (Test-SrumIndexLines @($h1 + '  srum_files/SRUDB.dat')) $false 'INDEX_MANIFEST_NOT_LISTED'
CheckRes 'TL11 empty list' (Test-SrumIndexLines @()) $false 'INDEX_MANIFEST_NOT_LISTED'
CheckRes 'TL12 backslash path' (Test-SrumIndexLines @($h1 + '  srum_files\SRUDB.dat')) $false 'INDEX_LINE_FORMAT'
CheckRes 'TL13 trailing line break' (Test-SrumIndexLines @($h1 + "  srum_manifest.json`n")) $false 'INDEX_LINE_FORMAT'

# The three record fields stay independent (AT-SR09: copy complete while the shadow could not be deleted)
$cs = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) (New-GoodEntries))
$rec = New-SrumStatusRecord $cs (Get-SrumShadowCleanup (New-Sh $true $false)) (Get-SrumCaseLink (New-Link $h1 $h1))
Check 'SR01 copy complete + shadow_cleanup failed recorded side by side' ($rec.Ok -and ($rec.Value.copy_status -ceq 'complete') -and ($rec.Value.shadow_cleanup -ceq 'failed') -and ($rec.Value.case_link_mismatch -eq $false))
$rec = New-SrumStatusRecord $cs (Get-SrumShadowCleanup (New-Sh $true $true)) (Get-SrumCaseLink (New-Link $h1 $h2))
Check 'SR02 case_link_mismatch=true does not change copy_status' ($rec.Ok -and ($rec.Value.copy_status -ceq 'complete') -and ($rec.Value.case_link_mismatch -eq $true))
$csBad = Get-SrumCopyStatus (New-CopyFacts $false (New-GoodTargets) (@(New-GoodEntries) + @((New-Ent 'srum_files/.partial-x'))))
$rec = New-SrumStatusRecord $csBad (Get-SrumShadowCleanup (New-Sh $true $true)) (Get-SrumCaseLink (New-Link $h1 $h1))
Check 'SR03 shadow deleted does not lift copy_status' ($rec.Ok -and ($rec.Value.copy_status -ceq 'partial') -and ($rec.Value.shadow_cleanup -ceq 'deleted'))
CheckRes 'SR04 unknown copy_status value' (New-SrumStatusRecord ([pscustomobject]@{ CopyStatus = 'ok' }) (New-Sh $true $true) (Get-SrumCaseLink (New-Link $h1 $h1))) $false 'STATUS_RECORD_INVALID'
CheckRes 'SR05 unknown shadow_cleanup value' (New-SrumStatusRecord $cs ([pscustomobject]@{ ShadowCleanup = 'shadow_cleanup_failed' }) (Get-SrumCaseLink (New-Link $h1 $h1))) $false 'STATUS_RECORD_INVALID'
CheckRes 'SR06 case_link_mismatch not bool' (New-SrumStatusRecord $cs (Get-SrumShadowCleanup (New-Sh $true $true)) ([pscustomobject]@{ CaseLinkMismatch = 'false' })) $false 'STATUS_RECORD_INVALID'
$rec = New-SrumStatusRecord $cs (Get-SrumShadowCleanup (New-Sh $true $true)) (Get-SrumCaseLink (New-Link $h1 $h1))
Check 'SR07 record has exactly the three fields' ($rec.Ok -and ((@($rec.Value.PSObject.Properties | ForEach-Object { $_.Name }) -join '|') -ceq 'copy_status|shadow_cleanup|case_link_mismatch'))

# ================================================================ B2 stage 2: pure helpers for the (unexecuted) file I/O
# Rename gate
Check 'HP01 equal valid hashes' (Test-SrumHashPairMatch $h1 $h1)
Check 'HP02 different hashes' (-not (Test-SrumHashPairMatch $h1 $h2))
Check 'HP03 missing destination hash' (-not (Test-SrumHashPairMatch $h1 $null))
Check 'HP04 equal but upper case' (-not (Test-SrumHashPairMatch $h1.ToUpperInvariant() $h1.ToUpperInvariant()))

# Write names: only .partial-<allowed final name> in the same folder
$r = Get-SrumPartialRelPath 'srum_files/SRUDB.dat'; Check 'WN01 SRUM file -> srum_files/.partial-' ($r.Ok -and ($r.Value -ceq 'srum_files/.partial-SRUDB.dat'))
$r = Get-SrumPartialRelPath 'srum_manifest.json'; Check 'WN02 manifest -> .partial-srum_manifest.json' ($r.Ok -and ($r.Value -ceq '.partial-srum_manifest.json'))
$r = Get-SrumPartialRelPath 'srum_index_sha256.txt'; Check 'WN03 hash list -> .partial-srum_index_sha256.txt' ($r.Ok -and ($r.Value -ceq '.partial-srum_index_sha256.txt'))
CheckRes 'WN04 VSS record not written in this stage' (Get-SrumPartialRelPath 'vss_intent.json') $false 'WRITE_NAME_NOT_ALLOWED'
CheckRes 'WN05 non-allowlisted SRUM name' (Get-SrumPartialRelPath 'srum_files/evil.dll') $false 'WRITE_NAME_NOT_ALLOWED'
CheckRes 'WN06 traversal' (Get-SrumPartialRelPath 'srum_files/../SRUDB.dat') $false 'WRITE_NAME_NOT_ALLOWED'
CheckRes 'WN07 case folder name' (Get-SrumPartialRelPath 'SUMMARY_SAFE_TO_SHARE.json') $false 'WRITE_NAME_NOT_ALLOWED'
$r = Get-SrumFinalRelPath 'srum_files/.partial-SRU00001.log'; Check 'WN08 partial -> final' ($r.Ok -and ($r.Value -ceq 'srum_files/SRU00001.log'))
$r = Get-SrumFinalRelPath '.partial-srum_manifest.json'; Check 'WN09 partial manifest -> final' ($r.Ok -and ($r.Value -ceq 'srum_manifest.json'))
CheckRes 'WN10 bare .partial-' (Get-SrumFinalRelPath '.partial-') $false 'WRITE_NAME_NOT_ALLOWED'
CheckRes 'WN11 double prefix' (Get-SrumFinalRelPath 'srum_files/.partial-.partial-SRUDB.dat') $false 'WRITE_NAME_NOT_ALLOWED'
CheckRes 'WN12 partial of a non-allowlisted name' (Get-SrumFinalRelPath 'srum_files/.partial-evil.dll') $false 'WRITE_NAME_NOT_ALLOWED'
CheckRes 'WN13 manifest partial in the wrong folder' (Get-SrumFinalRelPath 'srum_files/.partial-srum_manifest.json') $false 'WRITE_NAME_NOT_ALLOWED'
CheckRes 'WN14 final name is not a partial' (Get-SrumFinalRelPath 'srum_files/SRUDB.dat') $false 'WRITE_NAME_NOT_ALLOWED'
CheckRes 'WN15 other letter case of the prefix' (Get-SrumFinalRelPath '.PARTIAL-srum_manifest.json') $false 'WRITE_NAME_NOT_ALLOWED'

# Output paths and write budget
$outDir = $caseDir + '_srum'
$r = Join-SrumOutputRelPath $outDir 'srum_files/SRUDB.dat'; Check 'JP01 join with "\"' ($r.Ok -and ($r.Value -ceq ($outDir + '\srum_files\SRUDB.dat')))
CheckRes 'JP02 folder that is not <case>_srum' (Join-SrumOutputRelPath $caseDir 'srum_manifest.json') $false 'ARG_INVALID'
CheckRes 'JP03 invalid relpath' (Join-SrumOutputRelPath $outDir 'srum_files\SRUDB.dat') $false 'REL_PATH_INVALID'
CheckRes 'WB01 normal budget' (Test-SrumWritePathBudget $outDir @('srum_files/SRUDB.dat', 'srum_manifest.json', 'srum_index_sha256.txt')) $true 'OK'
$longOut = 'D:\' + ('a' * (259 - 3 - 1 - 21 - 5)) + '_srum'   # out\srum_index_sha256.txt = 259 chars; its .partial- name is longer
Check 'WB02 final name still within 260' ((($longOut + '\srum_index_sha256.txt').Length -eq 259))
CheckRes 'WB03 .partial- name pushes over the budget' (Test-SrumWritePathBudget $longOut @('srum_index_sha256.txt')) $false 'OUTPUT_CHILD_PATH_TOO_LONG'
CheckRes 'WB04 not a writable name' (Test-SrumWritePathBudget $outDir @('vss_created.json')) $false 'WRITE_NAME_NOT_ALLOWED'

# Output folder ACL (owner: case user or Administrators; rules as for the case)
CheckRes 'OA01 owner = case user' (Test-SrumOutputAclFacts (New-Acl $own $true $good) $own) $true 'OK'
CheckRes 'OA02 owner = Administrators' (Test-SrumOutputAclFacts (New-Acl 'S-1-5-32-544' $true $good) $own) $true 'OK'
CheckRes 'OA03 owner = another user' (Test-SrumOutputAclFacts (New-Acl 'S-1-5-21-1-2-3-1002' $true $good) $own) $false 'OUTPUT_ACL_OWNER'
CheckRes 'OA04 not protected' (Test-SrumOutputAclFacts (New-Acl $own $false $good) $own) $false 'OUTPUT_ACL_NOT_PROTECTED'
CheckRes 'OA05 rule for another user instead of the case user' (Test-SrumOutputAclFacts (New-Acl 'S-1-5-32-544' $true @((New-Rule 'S-1-5-21-1-2-3-1002'), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544'))) $own) $false 'OUTPUT_ACL_RULE_SET'
CheckRes 'OA06 extra Users rule' (Test-SrumOutputAclFacts (New-Acl $own $true (@($good) + @((New-Rule 'S-1-5-32-545')))) $own) $false 'OUTPUT_ACL_RULE_SET'
CheckRes 'OA07 no case owner SID' (Test-SrumOutputAclFacts (New-Acl $own $true $good) $null) $false 'OUTPUT_ACL_OWNER_UNKNOWN'

# JSON text (manifest format: ASCII, 2-space indent, LF)
Check 'JS01 scalars' (((ConvertTo-SrumJsonText $null 0) -ceq 'null') -and ((ConvertTo-SrumJsonText $true 0) -ceq 'true') -and ((ConvertTo-SrumJsonText $false 0) -ceq 'false') -and ((ConvertTo-SrumJsonText 42 0) -ceq '42') -and ((ConvertTo-SrumJsonText ([long]5000000000) 0) -ceq '5000000000'))
$js = ConvertTo-SrumJsonText ('a"b\c' + "`n`t" + [string][char]0xE9 + [string][char]0x8ABF) 0
Check 'JS02 escaping keeps the output ASCII' (($js -ceq '"a\"b\\c\n\t\u00e9\u8abf"') -or ($js -ceq '"a\"b\\c\u000a\u0009\u00e9\u8abf"'))
Check 'JS03 escapes control characters as \u00XX' ($js -ceq '"a\"b\\c\u000a\u0009\u00e9\u8abf"')
$js = ConvertTo-SrumJsonText ([pscustomobject]@{ a = 1; b = @('x', $null); c = [pscustomobject]@{ d = $false } }) 0
Check 'JS04 nesting, property order, 2-space indent, LF' ($js -ceq ("{`n  " + '"a": 1,' + "`n  " + '"b": [' + "`n    " + '"x",' + "`n    null`n  ],`n  " + '"c": {' + "`n    " + '"d": false' + "`n  }`n}"))
Check 'JS05 empty list / object' (((ConvertTo-SrumJsonText @() 0) -ceq '[]') -and ((ConvertTo-SrumJsonText ([pscustomobject]@{}) 0) -ceq '{}'))
Check 'JS06 hashtable (unordered) refused' ($null -eq (ConvertTo-SrumJsonText @{ a = 1 } 0))
Check 'JS07 unsupported nested value refused' ($null -eq (ConvertTo-SrumJsonText ([pscustomobject]@{ a = @{ b = 1 } }) 0))
$deep = 'x'; for ($i = 0; $i -lt 10; $i++) { $deep = [pscustomobject]@{ n = $deep } }
Check 'JS08 nesting deeper than 8 refused' ($null -eq (ConvertTo-SrumJsonText $deep 0))
Check 'JS09 double refused (only int/long numbers)' ($null -eq (ConvertTo-SrumJsonText 1.5 0))

# Hash-list file text
$r = ConvertTo-SrumIndexText $expLines
Check 'IT01 LF-joined lines plus a final LF' ($r.Ok -and ($r.Value -ceq (($expLines -join "`n") + "`n")) -and ($r.Value.IndexOf("`r") -lt 0))
CheckRes 'IT02 invalid lines are not turned into text' (ConvertTo-SrumIndexText @($h1 + '  srum_index_sha256.txt')) $false 'INDEX_SELF_REFERENCE'

# Manifest object (allowlist by construction)
$tgtM = @((New-Tgt 'SRUDB.dat' $true $true $h1 $h1), (New-Tgt 'SRU.chk' $true $false $h2 $null), (New-Tgt 'SRUDB.jfm' $false $false $null $null))
$tgtM[0] | Add-Member -NotePropertyName SourceSize -NotePropertyValue ([long]1048576)
$tgtM[0] | Add-Member -NotePropertyName SourceLastWriteUtc -NotePropertyValue '2026-11-09T01:02:03.1234567Z'
function New-MFacts($Over) {
    $f = [ordered]@{
        Mode = 'Import'; CaseId = $case; CopyResult = $cs; CleanupResult = (Get-SrumShadowCleanup (New-Sh $false $null)); CaseLinkResult = (Get-SrumCaseLink (New-Link $h1 $h2))
        Targets = $tgtM; VssRecords = @(); SnapshotSource = 'imported_unknown'; PreexistingShadowsUnchanged = $null; OsBuild = 19045; ModuleSha256 = $h3; ImportSkippedCodes = @('IMPORT_SKIP_NAME')
    }
    foreach ($k in @($Over.Keys)) { $f[$k] = $Over[$k] }
    return [pscustomobject]$f
}
$mf = New-SrumManifestObject (New-MFacts @{})
$keys = 'manifest_version|mode|b0_case_id|b0_case_index_sha256_from_summary|b0_case_index_sha256_recomputed|case_link_mismatch|case_link_reason|copy_status|copy_status_reasons|shadow_cleanup|snapshot_source|preexisting_shadows_unchanged|files|vss_records|file_set_observation|os_build|volume_device_map|module_sha256|import_skipped_codes|parser_must_verify_independently'
Check 'MF01 fixed keys in fixed order' ($mf.Ok -and ((@($mf.Value.PSObject.Properties | ForEach-Object { $_.Name }) -join '|') -ceq $keys))
Check 'MF02 records copy_status, shadow_cleanup and case_link_mismatch separately' ($mf.Ok -and ($mf.Value.copy_status -ceq 'complete') -and ($mf.Value.shadow_cleanup -ceq 'not_created') -and ($mf.Value.case_link_mismatch -eq $true) -and ($mf.Value.case_link_reason -ceq 'CASE_LINK_DIFFERENT'))
Check 'MF03 no hash-list hash in the manifest' ($mf.Ok -and (@($mf.Value.PSObject.Properties | Where-Object { $_.Name -match 'srum_index' }).Count -eq 0))
$mj = ConvertTo-SrumJsonText $mf.Value 0
Check 'MF04 manifest JSON is ASCII, LF only, no path separator' (($null -ne $mj) -and ($mj -cmatch '^[\x0A\x20-\x7E]+\z') -and ($mj.IndexOf('\\') -lt 0))
Check 'MF05 per-file facts kept as given (size, time, hashes)' ($mf.Ok -and ($mf.Value.files[0].source_size -eq 1048576) -and ($mf.Value.files[0].source_last_write_utc -ceq '2026-11-09T01:02:03.1234567Z') -and ($null -eq $mf.Value.files[1].dest_sha256) -and ($mf.Value.files[2].in_source -eq $false))
Check 'MF06 SRUDB.dat presence is only an observation' ($mf.Ok -and ($mf.Value.file_set_observation.observation_only -eq $true) -and ($mf.Value.file_set_observation.srudb_dat_final_present -eq $true) -and ($mf.Value.file_set_observation.sru_chk_final_present -eq $false))
$csNoDb = Get-SrumCopyStatus (New-CopyFacts $false @((New-Tgt 'SRUDB.dat' $false $false $null $null), (New-Tgt 'SRU.chk' $true $true $h2 $h2)) @((New-Ent 'srum_files' 'Directory'), (New-Ent 'srum_files/SRU.chk')))
$mf2 = New-SrumManifestObject (New-MFacts @{ CopyResult = $csNoDb; Targets = @((New-Tgt 'SRUDB.dat' $false $false $null $null), (New-Tgt 'SRU.chk' $true $true $h2 $h2)) })
Check 'MF07 no SRUDB.dat at the source: complete is still possible, observation says absent' ($mf2.Ok -and ($mf2.Value.copy_status -ceq 'complete') -and ($mf2.Value.file_set_observation.srudb_dat_final_present -eq $false))
CheckRes 'MF08 VSS record in Import mode' (New-SrumManifestObject (New-MFacts @{ VssRecords = @('vss_intent.json') })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF09 Import with single_snapshot' (New-SrumManifestObject (New-MFacts @{ SnapshotSource = 'single_snapshot' })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF10 Import with preexisting_shadows value' (New-SrumManifestObject (New-MFacts @{ PreexistingShadowsUnchanged = 'true' })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF11 bad case id' (New-SrumManifestObject (New-MFacts @{ CaseId = 'C:\Users\x' })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF12 malformed per-file hash' (New-SrumManifestObject (New-MFacts @{ Targets = @((New-Tgt 'SRUDB.dat' $true $true 'xyz' $h1)) })) $false 'MANIFEST_FACTS_INVALID'
$tBad = New-Tgt 'SRUDB.dat' $true $true $h1 $h1; $tBad | Add-Member -NotePropertyName SourceSize -NotePropertyValue (-1)
CheckRes 'MF13 negative size' (New-SrumManifestObject (New-MFacts @{ Targets = @($tBad) })) $false 'MANIFEST_FACTS_INVALID'
$tBad = New-Tgt 'SRUDB.dat' $true $true $h1 $h1; $tBad | Add-Member -NotePropertyName SourceLastWriteUtc -NotePropertyValue '2026/11/09 1:02'
CheckRes 'MF14 non-ISO time' (New-SrumManifestObject (New-MFacts @{ Targets = @($tBad) })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF15 unknown copy status value' (New-SrumManifestObject (New-MFacts @{ CopyResult = [pscustomobject]@{ CopyStatus = 'ok'; Reasons = @() } })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF16 upper-case module hash' (New-SrumManifestObject (New-MFacts @{ ModuleSha256 = $h3.ToUpperInvariant() })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF17 free text as skip code' (New-SrumManifestObject (New-MFacts @{ ImportSkippedCodes = @('C:\secret') })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF18 duplicate target names' (New-SrumManifestObject (New-MFacts @{ Targets = @((New-Tgt 'SRUDB.dat' $true $true $h1 $h1), (New-Tgt 'srudb.dat' $true $true $h1 $h1)) })) $false 'MANIFEST_FACTS_INVALID'
$mfP = New-SrumManifestObject (New-MFacts @{ Mode = 'Preserve'; SnapshotSource = 'single_snapshot'; PreexistingShadowsUnchanged = 'unknown'; VssRecords = @('vss_intent.json', 'vss_created.json'); CleanupResult = (Get-SrumShadowCleanup (New-Sh $true $false)) })
Check 'MF19 Preserve-shaped facts are accepted (record shape only; Preserve I/O not implemented)' ($mfP.Ok -and ($mfP.Value.shadow_cleanup -ceq 'failed') -and ($mfP.Value.copy_status -ceq 'complete') -and ((@($mfP.Value.vss_records) -join '|') -ceq 'vss_intent.json|vss_created.json'))
CheckRes 'MF20 unknown mode' (New-SrumManifestObject (New-MFacts @{ Mode = 'Cleanup' })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF21 B2-R03 module hash missing' (New-SrumManifestObject (New-MFacts @{ ModuleSha256 = $null })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF22 B2-R03 module hash empty' (New-SrumManifestObject (New-MFacts @{ ModuleSha256 = '' })) $false 'MANIFEST_FACTS_INVALID'
CheckRes 'MF23 B2-R03 module hash 63 digits' (New-SrumManifestObject (New-MFacts @{ ModuleSha256 = ('a' * 63) })) $false 'MANIFEST_FACTS_INVALID'

# B2-R01: B1 ImportFiles vs. B2 re-listed selection
$b1Files = @('SRUDB.dat', 'SRU.chk', 'SRU00001.log')
CheckRes 'IS01 same set, other order' (Test-SrumImportSelectionMatch $b1Files @('SRU00001.log', 'SRUDB.dat', 'SRU.chk')) $true 'OK'
CheckRes 'IS02 identical lists' (Test-SrumImportSelectionMatch $b1Files $b1Files) $true 'OK'
CheckRes 'IS03 one file gone' (Test-SrumImportSelectionMatch $b1Files @('SRUDB.dat', 'SRU.chk')) $false 'IMPORT_SELECTION_CHANGED'
CheckRes 'IS04 allowlisted file added' (Test-SrumImportSelectionMatch $b1Files (@($b1Files) + @('SRU00002.log'))) $false 'IMPORT_SELECTION_CHANGED'
CheckRes 'IS05 file replaced by another allowlisted name' (Test-SrumImportSelectionMatch $b1Files @('SRUDB.dat', 'SRU.chk', 'SRU00002.log')) $false 'IMPORT_SELECTION_CHANGED'
CheckRes 'IS06 other letter case of a name' (Test-SrumImportSelectionMatch $b1Files @('srudb.dat', 'SRU.chk', 'SRU00001.log')) $false 'IMPORT_SELECTION_CHANGED'
CheckRes 'IS07 duplicate in the re-listed selection' (Test-SrumImportSelectionMatch $b1Files @('SRUDB.dat', 'SRU.chk', 'SRU00001.log', 'SRUDB.dat')) $false 'IMPORT_SELECTION_DUPLICATE'
CheckRes 'IS08 duplicate ignoring case in B1 list' (Test-SrumImportSelectionMatch @('SRUDB.dat', 'srudb.DAT') @('SRUDB.dat')) $false 'IMPORT_SELECTION_DUPLICATE'
CheckRes 'IS09 duplicate count hidden by equal sizes' (Test-SrumImportSelectionMatch @('SRUDB.dat', 'SRU.chk') @('SRUDB.dat', 'SRUDB.dat')) $false 'IMPORT_SELECTION_DUPLICATE'
CheckRes 'IS10 non-allowlisted name' (Test-SrumImportSelectionMatch $b1Files @('SRUDB.dat', 'SRU.chk', 'evil.dll')) $false 'IMPORT_SELECTION_INVALID'
CheckRes 'IS11 missing list' (Test-SrumImportSelectionMatch $b1Files $null) $false 'IMPORT_SELECTION_INVALID'

# B2-R02: case ACL re-check with B1's owner SID
CheckRes 'AR01 unchanged ACL and owner' (Test-SrumCaseAclRecheck (New-Acl $own $true $good) $own) $true 'OK'
$other = 'S-1-5-21-1-2-3-1002'
CheckRes 'AR02 owner changed (valid ACL for another user)' (Test-SrumCaseAclRecheck (New-Acl $other $true @((New-Rule $other), (New-Rule 'S-1-5-18'), (New-Rule 'S-1-5-32-544'))) $own) $false 'CASE_OWNER_CHANGED'
CheckRes 'AR03 DACL no longer protected' (Test-SrumCaseAclRecheck (New-Acl $own $false $good) $own) $false 'CASE_ACL_NOT_PROTECTED'
CheckRes 'AR04 extra rule added' (Test-SrumCaseAclRecheck (New-Acl $own $true (@($good) + @((New-Rule 'S-1-5-32-545')))) $own) $false 'CASE_ACL_RULE_SET'
CheckRes 'AR05 owner now Administrators' (Test-SrumCaseAclRecheck (New-Acl 'S-1-5-32-544' $true $good) $own) $false 'CASE_ACL_OWNER_NOT_USER'
CheckRes 'AR06 no B1 owner SID' (Test-SrumCaseAclRecheck (New-Acl $own $true $good) $null) $false 'CASE_ACL_OWNER_UNKNOWN'
CheckRes 'AR07 ACL facts unavailable' (Test-SrumCaseAclRecheck $null $own) $false 'CASE_ACL_OWNER_UNKNOWN'

# Save result shape
$sv = New-SrumSaveResult 'OK' $true $cs (Get-SrumShadowCleanup (New-Sh $false $null)) (Get-SrumCaseLink (New-Link $h1 $h1)) $h4
Check 'SV01 finalized result passes the hash-list SHA-256 as a value' (($sv.Code -ceq 'OK') -and $sv.RecordsFinalized -and ($sv.IndexSha256 -ceq $h4) -and ($sv.CopyStatus -ceq 'complete') -and ($sv.ShadowCleanup -ceq 'not_created') -and ($sv.CaseLinkMismatch -eq $false))
$sv = New-SrumSaveResult 'OK' $true $cs $null $null 'not-a-hash'
Check 'SV02 invalid hash is never passed on' ((-not $sv.RecordsFinalized) -and ($null -eq $sv.IndexSha256))
$sv = New-SrumSaveResult 'IO_ERROR' $false $csBad $null $null $h4
Check 'SV03 failure: no hash, copy status kept' ((-not $sv.RecordsFinalized) -and ($null -eq $sv.IndexSha256) -and ($sv.CopyStatus -ceq 'partial'))
Check 'SV04 result has no path field' ((@($sv.PSObject.Properties | ForEach-Object { $_.Name }) -join '|') -ceq 'Code|RecordsFinalized|CopyStatus|ShadowCleanup|CaseLinkMismatch|IndexSha256')

# ================================================================ B3 stage 1: bootstrap preparation (text only, never run)
# Static view of a bootstrap text: parse it (never run it) and describe its shape.
function Get-BootShape([string]$Text) {
    $tk = $null; $er = $null
    $a = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tk, [ref]$er)
    $kinds = @($tk | ForEach-Object { [string]$_.Kind }) -join ','
    [pscustomobject]@{ Ast = $a; Errors = @($er).Count; Kinds = $kinds }
}
function Get-BootB64Values($Ast) {
    @($Ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and ($n.Member.Value -ceq 'FromBase64String') }, $true) |
        ForEach-Object { $_.Arguments[0].Value })
}
function Decode-Utf16B64([string]$B64) { [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($B64)) }
$hb = '0123456789abcdef' * 4

# Expected module SHA-256
CheckRes 'BH01 64 lower-case hex accepted' (Test-SrumBootstrapHash $hb) $true 'OK'
CheckRes 'BH02 upper case refused' (Test-SrumBootstrapHash $hb.ToUpperInvariant()) $false 'BOOT_HASH_FORMAT'
CheckRes 'BH03 63 digits refused' (Test-SrumBootstrapHash $hb.Substring(1)) $false 'BOOT_HASH_FORMAT'
CheckRes 'BH04 65 digits refused' (Test-SrumBootstrapHash ($hb + 'a')) $false 'BOOT_HASH_FORMAT'
CheckRes 'BH05 non-hex character refused' (Test-SrumBootstrapHash ('g' + $hb.Substring(1))) $false 'BOOT_HASH_FORMAT'
CheckRes 'BH06 empty refused' (Test-SrumBootstrapHash '') $false 'BOOT_HASH_MISSING'
CheckRes 'BH07 null refused' (Test-SrumBootstrapHash $null) $false 'BOOT_HASH_MISSING'
CheckRes 'BH08 trailing line break refused' (Test-SrumBootstrapHash ($hb + "`n")) $false 'BOOT_HASH_FORMAT'
CheckRes 'BH09 quote injection refused' (Test-SrumBootstrapHash ($hb.Substring(0, 62) + "';")) $false 'BOOT_HASH_FORMAT'
CheckRes 'BH10 non-string refused' (Test-SrumBootstrapHash 12) $false 'BOOT_HASH_FORMAT'

# UTF-16LE Base64 of strings: reversible, nothing lost
$r = ConvertTo-SrumBase64Path 'A'; Check 'B601 known vector: "A" -> UTF-16LE 41 00 -> QQA=' ($r.Ok -and ($r.Value -ceq 'QQA='))
$specials = @('D:\NIKKE_IR', "D:\it's", 'D:\a"b', 'D:\a;b', 'D:\$(Remove-Item x)', "D:\a`nb", 'D:\調査\ケース', ("D:\x" + [char]0xD83D + [char]0xDE00), "'`";`$()`r`n調査")
$allRound = $true; $allCharset = $true
foreach ($s in $specials) {
    $e = ConvertTo-SrumBase64Path $s
    $allRound = $allRound -and $e.Ok -and [string]::Equals((Decode-Utf16B64 $e.Value), $s, [StringComparison]::Ordinal)
    $allCharset = $allCharset -and ($e.Value -cmatch '^[A-Za-z0-9+/]+={0,2}\z')
}
Check 'B602 round trip exact for quotes, ";", "$()", line breaks, Japanese and a surrogate pair' $allRound
Check 'B603 output uses only A-Z a-z 0-9 + / =' $allCharset
CheckRes 'B604 unpaired surrogate (would be replaced) refused' (ConvertTo-SrumBase64Path ('D:\x' + [char]0xD800)) $false 'BOOT_B64_LOSSY'
CheckRes 'B605 empty refused' (ConvertTo-SrumBase64Path '') $false 'BOOT_B64_INPUT_INVALID'
CheckRes 'B606 null refused' (ConvertTo-SrumBase64Path $null) $false 'BOOT_B64_INPUT_INVALID'

# Base64 slot values
CheckRes 'BV01 valid value' (Test-SrumBase64Value 'QQA=') $true 'OK'
CheckRes 'BV02 quote inside refused' (Test-SrumBase64Value "QQ'=") $false 'BOOT_B64_FORMAT'
CheckRes 'BV03 length not a multiple of 4 refused' (Test-SrumBase64Value 'QQA') $false 'BOOT_B64_FORMAT'
CheckRes 'BV04 odd byte count (not UTF-16) refused' (Test-SrumBase64Value 'QQ==') $false 'BOOT_B64_FORMAT'
CheckRes 'BV05 space / ";" refused' (Test-SrumBase64Value 'QQ A;') $false 'BOOT_B64_FORMAT'
CheckRes 'BV06 null refused' (Test-SrumBase64Value $null) $false 'BOOT_B64_FORMAT'
CheckRes 'BV07 padding in the middle refused' (Test-SrumBase64Value 'QQ=AQQA=') $false 'BOOT_B64_FORMAT'

# Fixed template
$bM = (ConvertTo-SrumBase64Path 'D:\kit\NIKKE-B0-SrumPreserve.ps1').Value
$bC = (ConvertTo-SrumBase64Path $caseDir).Value
$bI = (ConvertTo-SrumBase64Path 'E:\export').Value
$tp = New-SrumBootstrapText $hb 'Preserve' $bM $bC $null
$ti = New-SrumBootstrapText $hb 'Import' $bM $bC $bI
Check 'BT01 Preserve and Import texts built and parse without errors' ($tp.Ok -and $ti.Ok -and ((Get-BootShape $tp.Value).Errors -eq 0) -and ((Get-BootShape $ti.Value).Errors -eq 0))
$shape = Get-BootShape $ti.Value
$stmts = @($shape.Ast.EndBlock.Statements)
$assigned = @($stmts | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] } | ForEach-Object { $_.Left.Extent.Text })
Check 'BT02 template = 6 fixed assignments then a fixed throw' (($stmts.Count -eq 7) -and (($assigned -join '|') -ceq '$ErrorActionPreference|$nikkeSrumExpectedSha256|$nikkeSrumMode|$nikkeSrumModulePath|$nikkeSrumCaseFolder|$nikkeSrumImportFolder') -and ($stmts[6] -is [System.Management.Automation.Language.ThrowStatementAst]))
$cmdsT = @($shape.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
$membersT = @($shape.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true) | ForEach-Object { $_.Member.Value } | Sort-Object -Unique)
$typesT = @($shape.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeExpressionAst] }, $true) | ForEach-Object { $_.TypeName.FullName } | Sort-Object -Unique)
Check 'BT03 template runs no command; only Base64/UTF-16 decoding (no unapproved execution step)' (($cmdsT.Count -eq 0) -and (($membersT -join '|') -ceq 'FromBase64String|GetString') -and (($typesT -join '|') -ceq 'Convert|Text.Encoding'))
$bootForbidden = @('"', 'ScriptBlock', 'Invoke-', 'iex', 'Start-Process', 'EncodedCommand', 'Get-Content', 'ReadAll', 'FileStream', 'Get-FileHash', 'Cryptography', 'ComputeHash', 'Add-Type', 'Bypass', 'powershell', '&', '.Invoke(')
Check 'BT04 template text has no double quote and no execution / file / hash keyword' (@($bootForbidden | Where-Object { $ti.Value.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -eq 0)
Check 'BT05 values in their slots: hash literal, Mode literal, decodable paths' (($stmts[1].Right.Expression.Value -ceq $hb) -and ($stmts[2].Right.Expression.Value -ceq 'Import') -and
    ((@(Get-BootB64Values $shape.Ast) | ForEach-Object { Decode-Utf16B64 $_ }) -join '|') -ceq ('D:\kit\NIKKE-B0-SrumPreserve.ps1|' + $caseDir + '|E:\export'))
Check 'BT06 Preserve: ImportFolder slot holds $null' ((@((Get-BootShape $tp.Value).Ast.EndBlock.Statements)[5].Right.Extent.Text -ceq '$null'))
# Syntax invariance: whatever string is encoded, the token sequence of the text stays the same.
$ref = (Get-BootShape (New-SrumBootstrapText $hb 'Import' $bM $bC $bI).Value).Kinds
$sameKinds = $true; $decodedOk = $true
foreach ($s in $specials) {
    $b = (ConvertTo-SrumBase64Path $s).Value
    $tx = New-SrumBootstrapText $hb 'Import' $b $b $b
    $sh = Get-BootShape $tx.Value
    $sameKinds = $sameKinds -and $tx.Ok -and ($sh.Errors -eq 0) -and ($sh.Kinds -ceq $ref)
    $decodedOk = $decodedOk -and (@(Get-BootB64Values $sh.Ast | Where-Object { -not [string]::Equals((Decode-Utf16B64 $_), $s, [StringComparison]::Ordinal) }).Count -eq 0)
}
Check 'BT07 quotes, ";", "$()", line breaks, Japanese do not change the template syntax (same token sequence)' $sameKinds
Check 'BT08 each slot decodes back to the original string' $decodedOk
CheckRes 'BT09 Mode Cleanup refused' (New-SrumBootstrapText $hb 'Cleanup' $bM $bC $null) $false 'MODE_CLEANUP_ABOLISHED'
CheckRes 'BT10 Mode "import" (case) refused' (New-SrumBootstrapText $hb 'import' $bM $bC $bI) $false 'MODE_NOT_ALLOWED'
CheckRes 'BT11 Mode with injection text refused' (New-SrumBootstrapText $hb "Import'; Remove-Item x; '" $bM $bC $bI) $false 'MODE_NOT_ALLOWED'
CheckRes 'BT12 Preserve with an ImportFolder value refused' (New-SrumBootstrapText $hb 'Preserve' $bM $bC $bI) $false 'BOOT_IMPORTFOLDER_NOT_ALLOWED'
CheckRes 'BT13 Import without ImportFolder refused' (New-SrumBootstrapText $hb 'Import' $bM $bC $null) $false 'BOOT_B64_FORMAT'
CheckRes 'BT14 raw path (not Base64) in a slot refused' (New-SrumBootstrapText $hb 'Preserve' "D:\x'; Remove-Item y; '" $bC $null) $false 'BOOT_B64_FORMAT'
CheckRes 'BT15 bad hash refused before anything is built' (New-SrumBootstrapText $hb.ToUpperInvariant() 'Preserve' $bM $bC $null) $false 'BOOT_HASH_FORMAT'

# Plan: B1 checks first (unchanged), then encoding and the template
$modPath = 'D:\kit\NIKKE-B0-SrumPreserve.ps1'
$pi = New-SrumBootstrapPlan @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = 'E:\export'; ModulePath = $modPath; ExpectedSha256 = $hb }
$piAst = if ($pi.Ok) { (Get-BootShape $pi.Value.Text).Ast } else { $null }
Check 'BP01 Import plan: text, Mode, output folder; paths only as Base64 that decodes to the B1-normalised values' ($pi.Ok -and ($pi.Value.Mode -ceq 'Import') -and ($pi.Value.OutputFolder -ceq ($caseDir + '_srum')) -and
    ((@(Get-BootB64Values $piAst) | ForEach-Object { Decode-Utf16B64 $_ }) -join '|') -ceq ($modPath + '|' + $caseDir + '|E:\export') -and ($pi.Value.Text.IndexOf($caseDir) -lt 0))
$pp = New-SrumBootstrapPlan @{ Mode = 'Preserve'; CaseFolder = $caseDir; ModulePath = $modPath; ExpectedSha256 = $hb }
Check 'BP02 Preserve plan without ImportFolder' ($pp.Ok -and ($pp.Value.Mode -ceq 'Preserve') -and ((@((Get-BootShape $pp.Value.Text).Ast.EndBlock.Statements)[5].Right.Extent.Text) -ceq '$null'))
$oddCase = "D:\IR it's;`$(x)\" + $case
$oddB1 = Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = $oddCase }
$oddPlan = New-SrumBootstrapPlan @{ Mode = 'Preserve'; CaseFolder = $oddCase; ModulePath = $modPath; ExpectedSha256 = $hb }
Check 'BP03 path with quote / ";" / "$()" that B1 accepts: plan accepts, same template syntax, value decodes back' ($oddB1.Ok -and $oddPlan.Ok -and ((Get-BootShape $oddPlan.Value.Text).Kinds -ceq (Get-BootShape $pp.Value.Text).Kinds) -and
    ((Decode-Utf16B64 (@(Get-BootB64Values (Get-BootShape $oddPlan.Value.Text).Ast))[1]) -ceq $oddCase))
$dq = 'D:\a"b\' + $case
$nl = "D:\a`nb\" + $case
$dqB1 = Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = $dq }
$nlB1 = Test-SrumArgumentSet @{ Mode = 'Preserve'; CaseFolder = $nl }
$dqPlan = New-SrumBootstrapPlan @{ Mode = 'Preserve'; CaseFolder = $dq; ModulePath = $modPath; ExpectedSha256 = $hb }
$nlPlan = New-SrumBootstrapPlan @{ Mode = 'Preserve'; CaseFolder = $nl; ModulePath = $modPath; ExpectedSha256 = $hb }
Check 'BP04 B1 path rules not relaxed: double quote / line break refused with the same B1 code' ((-not $dqB1.Ok) -and (-not $dqPlan.Ok) -and ($dqPlan.Code -ceq $dqB1.Code) -and (-not $nlB1.Ok) -and (-not $nlPlan.Ok) -and ($nlPlan.Code -ceq $nlB1.Code))
CheckRes 'BP05 unknown key refused' (New-SrumBootstrapPlan @{ Mode = 'Preserve'; CaseFolder = $caseDir; ModulePath = $modPath; ExpectedSha256 = $hb; Script = 'x' }) $false 'ARG_UNKNOWN'
CheckRes 'BP06 Mode Cleanup refused' (New-SrumBootstrapPlan @{ Mode = 'Cleanup'; CaseFolder = $caseDir; ModulePath = $modPath; ExpectedSha256 = $hb }) $false 'MODE_CLEANUP_ABOLISHED'
CheckRes 'BP07 hash missing refused' (New-SrumBootstrapPlan @{ Mode = 'Preserve'; CaseFolder = $caseDir; ModulePath = $modPath }) $false 'BOOT_HASH_MISSING'
CheckRes 'BP08 UNC module path refused' (New-SrumBootstrapPlan @{ Mode = 'Preserve'; CaseFolder = $caseDir; ModulePath = '\\server\share\m.ps1'; ExpectedSha256 = $hb }) $false 'MODULEPATH_PATH_UNC'
CheckRes 'BP09 Preserve with ImportFolder refused (B1 rule)' (New-SrumBootstrapPlan @{ Mode = 'Preserve'; CaseFolder = $caseDir; ImportFolder = 'E:\export'; ModulePath = $modPath; ExpectedSha256 = $hb }) $false 'IMPORTFOLDER_NOT_ALLOWED'
CheckRes 'BP10 Import folder inside the case refused (B1 rule)' (New-SrumBootstrapPlan @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = ($caseDir + '\private'); ModulePath = $modPath; ExpectedSha256 = $hb }) $false (Test-SrumArgumentSet @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = ($caseDir + '\private') }).Code
CheckRes 'BP11 not a dictionary refused' (New-SrumBootstrapPlan 'Mode=Preserve') $false 'ARG_INVALID'

# ================================================================ Gate 4 limited (rows 33, 34): Import run text (text only, NEVER run)
$ipReq = @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = 'E:\export'; ModulePath = $modPath; ExpectedSha256 = $hb }
$ipPlan = New-SrumBootstrapPlan $ipReq
$rt = New-SrumImportRunText $ipReq
$rtShape = Get-BootShape $rt.Value
$guardLit = '; throw ''NIKKE-SRUM-BOOTSTRAP: the load / verify / run stage is not implemented (gate 4 not approved). Nothing was run.'''
Check 'RT01 Import request -> run text; parses without errors; one line; no double quote' ($ipPlan.Ok -and $rt.Ok -and ($rtShape.Errors -eq 0) -and ($rt.Value.IndexOf([char]10) -lt 0) -and ($rt.Value.IndexOf([char]34) -lt 0))
$planStmts = @((Get-BootShape $ipPlan.Value.Text).Ast.EndBlock.Statements)
$rtStmts = @($rtShape.Ast.EndBlock.Statements)
$prefixSame = $true; for ($k = 0; $k -lt 6; $k++) { if ($planStmts[$k].Extent.Text -cne $rtStmts[$k].Extent.Text) { $prefixSame = $false } }
Check 'RT02 the canonical B3 text minus its fixed throw is the exact prefix; the 6 B3 assignments are kept unchanged' ($ipPlan.Value.Text.EndsWith($guardLit, [StringComparison]::Ordinal) -and $prefixSame -and $rt.Value.StartsWith($ipPlan.Value.Text.Substring(0, $ipPlan.Value.Text.Length - $guardLit.Length) + '; ', [StringComparison]::Ordinal) -and ($rt.Value.IndexOf('NIKKE-SRUM-BOOTSTRAP') -lt 0))
$suffixStmts = @((Get-BootShape (Get-SrumImportRunSuffix)).Ast.EndBlock.Statements)
Check 'RT03 G4-I01: no extra statement: run text = the 6 canonical B3 assignments + the fixed suffix, starting with $ErrorActionPreference' (($rtStmts.Count -eq (6 + $suffixStmts.Count)) -and ($rtStmts[0].Extent.Text -ceq '$ErrorActionPreference = ''Stop''') -and ($rtStmts[6].Extent.Text -ceq $suffixStmts[0].Extent.Text) -and $rt.Value.EndsWith((Get-SrumImportRunSuffix), [StringComparison]::Ordinal))
$ppReq = @{ Mode = 'Preserve'; CaseFolder = $caseDir; ModulePath = $modPath; ExpectedSha256 = $hb }
CheckRes 'RT04 Preserve request refused (B3 stop stays for Preserve)' (New-SrumImportRunText $ppReq) $false 'RUN_TEXT_NOT_IMPORT'
# G4-I01 regressions: caller-supplied text is never converted, whatever it contains.
$canon = $ipPlan.Value.Text
$cut = $canon.IndexOf('; $nikkeSrumMode = ')
CheckRes 'RT05 G4-I01: the canonical B3 Import text itself (a string) is refused: text is never an input' (New-SrumImportRunText $canon) $false 'ARG_INVALID'
CheckRes 'RT06 G4-I01: canonical text with a leading assignment refused' (New-SrumImportRunText ('$x = 1; ' + $canon)) $false 'ARG_INVALID'
CheckRes 'RT07 G4-I01: canonical text with an assignment in the middle refused' (New-SrumImportRunText ($canon.Substring(0, $cut) + '; $x = 1' + $canon.Substring($cut))) $false 'ARG_INVALID'
CheckRes 'RT08 G4-I01: canonical text with a changed setting statement refused' (New-SrumImportRunText $canon.Replace('$ErrorActionPreference = ''Stop''', '$ErrorActionPreference = ''Continue''')) $false 'ARG_INVALID'
CheckRes 'RT09 a run text is not accepted again (no re-conversion)' (New-SrumImportRunText $rt.Value) $false 'ARG_INVALID'
CheckRes 'RT10 a plan object is not accepted (only the request dictionary)' (New-SrumImportRunText $ipPlan.Value) $false 'ARG_INVALID'
CheckRes 'RT11 null refused' (New-SrumImportRunText $null) $false 'ARG_INVALID'
CheckRes 'RT12 a text key in the request refused (B3 key allowlist)' (New-SrumImportRunText @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = 'E:\export'; ModulePath = $modPath; ExpectedSha256 = $hb; BootstrapText = $canon }) $false 'ARG_UNKNOWN'
# Every value goes through the B3 / B1 checks: same refusal code as New-SrumBootstrapPlan for the same request.
$badReqs = @(
    @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = 'E:\export'; ModulePath = $modPath; ExpectedSha256 = $hb.ToUpperInvariant() },
    @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = 'E:\export'; ModulePath = '\\server\share\m.ps1'; ExpectedSha256 = $hb },
    @{ Mode = 'Import'; CaseFolder = $caseDir; ImportFolder = ($caseDir + '\private'); ModulePath = $modPath; ExpectedSha256 = $hb },
    @{ Mode = 'Import'; CaseFolder = 'D:\a"b\' + $case; ImportFolder = 'E:\export'; ModulePath = $modPath; ExpectedSha256 = $hb },
    @{ Mode = 'Cleanup'; CaseFolder = $caseDir; ModulePath = $modPath; ExpectedSha256 = $hb },
    @{ Mode = 'import'; CaseFolder = $caseDir; ImportFolder = 'E:\export'; ModulePath = $modPath; ExpectedSha256 = $hb },
    @{ Mode = 'Import'; CaseFolder = $caseDir; ModulePath = $modPath; ExpectedSha256 = $hb })
$sameCodes = $true
foreach ($br in $badReqs) { $a1 = New-SrumImportRunText $br; $a2 = New-SrumBootstrapPlan $br; if ($a1.Ok -or $a2.Ok -or ($a1.Code -cne $a2.Code)) { $sameCodes = $false } }
Check 'RT13 hash / Mode / paths always pass the B3 validation path: 7 bad requests refused with the same code as New-SrumBootstrapPlan' $sameCodes
$rtA = $rtShape.Ast
$creates = @($rtA.FindAll({ param($n) ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and ($n.Member.Value -ceq 'Create') }, $true))
$sbCreate = @($creates | Where-Object { $_.Expression.Extent.Text -ceq '[ScriptBlock]' })
Check 'RT14 exactly one [ScriptBlock]::Create, dot-sourced, over the joined $nikkeSrumDefs only' (($sbCreate.Count -eq 1) -and ($sbCreate[0].Arguments.Count -eq 1) -and ($sbCreate[0].Arguments[0].Extent.Text -ceq '[string]::Join([string][char]10, $nikkeSrumDefs)') -and ($rt.Value.Contains('; . ([ScriptBlock]::Create(')))
$fsNewRt = @($rtA.FindAll({ param($n) ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and ($n.Member.Value -ceq 'new') -and ($n.Expression.Extent.Text -ceq '[IO.FileStream]') }, $true))
$readWords = @('ReadAll', 'Get-Content', 'File]::', 'OpenRead', 'StreamReader', 'ReadToEnd', 'Get-FileHash', 'ParseFile', 'Import-Csv', 'Invoke-Expression', 'iex ')
Check 'RT15 the module is opened once (FileStream Open/Read/FileShare.Read); no other file read, no re-read, ParseInput (not ParseFile)' (($fsNewRt.Count -eq 1) -and ($fsNewRt[0].Arguments[0].Extent.Text -ceq '$nikkeSrumModulePath') -and ((($fsNewRt[0].Arguments | Select-Object -Skip 1 | ForEach-Object { $_.Extent.Text }) -join ',') -ceq '[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read') -and (@($readWords | Where-Object { $rt.Value.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -eq 0) -and (([regex]::Matches($rt.Value, '\$nikkeSrumModulePath')).Count -eq 2))
function Get-RtAssignCount([string]$Var) { @($rtA.FindAll({ param($n) ($n -is [System.Management.Automation.Language.AssignmentStatementAst]) -and ($n.Left.Extent.Text -ceq $Var) }, $true)).Count }
$flow = $rt.Value.Contains('$nikkeSrumSha.ComputeHash($nikkeSrumBytes)') -and $rt.Value.Contains('GetString($nikkeSrumBytes, 3, $nikkeSrumBytes.Length - 3)') -and
    $rt.Value.Contains('ParseInput($nikkeSrumText, [ref]$nikkeSrumTokens, [ref]$nikkeSrumErrors)') -and $rt.Value.Contains('foreach ($nikkeSrumStmt in $nikkeSrumAst.EndBlock.Statements)') -and
    $rt.Value.Contains('$nikkeSrumDefs.Add($nikkeSrumStmt.Extent.Text)') -and $rt.Value.Contains('Invoke-SrumImportEntry ''Import'' $nikkeSrumCaseFolder $nikkeSrumImportFolder $nikkeSrumHash')
$once = @('$nikkeSrumBytes', '$nikkeSrumHash', '$nikkeSrumText', '$nikkeSrumAst', '$nikkeSrumDefs') | Where-Object { (Get-RtAssignCount $_) -ne 1 }
Check 'RT16 same bytes: hash, decode, parse and definitions come from the one byte array; each assigned once; entry gets the checked hash' ($flow -and (@($once).Count -eq 0))
$posRt = @('$PSModuleAutoLoadingPreference = ''None''', 'Microsoft.PowerShell.Core\Set-StrictMode -Version 2.0', 'MODE_NOT_IMPORT', 'LANGUAGE_MODE_REFUSED', 'IO_ELEVATED_REFUSED', '[IO.FileStream]::new(', 'ComputeHash(',
    'MODULE_HASH_MISMATCH', 'MODULE_BOM_MISSING', 'GetString($nikkeSrumBytes', 'ParseInput(', 'MODULE_FUNCTION_NOT_ALLOWED', 'MODULE_NESTED_FUNCTION', 'Import-Module', '[ScriptBlock]::Create(', 'Invoke-SrumImportEntry ''Import''') | ForEach-Object { $rt.Value.IndexOf($_, [StringComparison]::Ordinal) }
Check 'RT17 order: auto-load off, StrictMode, Mode/language/elevation stops, single read, hash compare, BOM, decode, parse, name checks, then define, then entry' ((@($posRt | Where-Object { $_ -lt 0 }).Count -eq 0) -and (($posRt -join ',') -ceq ((@($posRt) | Sort-Object { [int]$_ }) -join ',')))
$listAst = @($rtA.FindAll({ param($n) ($n -is [System.Management.Automation.Language.AssignmentStatementAst]) -and ($n.Left.Extent.Text -ceq '$nikkeSrumAllowed') }, $true))
$listNames = @($listAst | ForEach-Object { $_.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) } | ForEach-Object { $_.Value })
Check 'RT18 allowed function list == every module function, once each (incl. Invoke-SrumImportEntry), exact case' (($listAst.Count -eq 1) -and ($listNames.Count -eq $names.Count) -and (@($listNames | Sort-Object -Unique).Count -eq $listNames.Count) -and (@(Compare-Object -CaseSensitive $listNames $names).Count -eq 0) -and ($listNames -ccontains 'Invoke-SrumImportEntry'))
$rtCmds = @($rtA.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $null -ne $_ } | Sort-Object -Unique)
Check 'RT19 commands in the run text: module-qualified Set-StrictMode / Import-Module, Invoke-SrumImportEntry, ConvertTo-SrumJsonText only' (($rtCmds -join '|') -ceq 'ConvertTo-SrumJsonText|Invoke-SrumImportEntry|Microsoft.PowerShell.Core\Import-Module|Microsoft.PowerShell.Core\Set-StrictMode')
Check 'RT20 Import-Module loads only Microsoft.PowerShell.Utility from [Environment]::SystemDirectory' ($rt.Value.Contains('Import-Module -Name ([IO.Path]::Combine([Environment]::SystemDirectory, ''WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1'')) -ErrorAction Stop') -and (([regex]::Matches($rt.Value, 'Import-Module')).Count -eq 1))
$rtForbidden = @('Win32_', 'Cim', 'Wmi', 'GLOBALROOT', 'Shadow', 'Vss', 'RunAs', 'Verb', 'Start-Process', 'Add-Type', 'EncodedCommand', 'Bypass', 'Invoke-Expression', 'DownloadString', 'WebClient',
    'Registry', 'vssadmin', 'esentutl', 'Remove-', 'Delete', 'Preserve', 'Save-SrumEvidenceSet')
# Scan the fixed suffix only (the B3 prefix holds Base64 values), with the allowed-name list statement taken out.
$rtSuffix = $rt.Value.Substring($ipPlan.Value.Text.Length - $guardLit.Length).Replace($listAst[0].Extent.Text, '')
Check 'RT21 run suffix reaches no WMI / VSS / UAC / process / network / registry / delete API, never names Preserve or calls Save directly' (($rtSuffix.Length -gt 0) -and (@($rtForbidden | Where-Object { $rtSuffix.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -eq 0))
$oddReq = @{ Mode = 'Import'; CaseFolder = $oddCase; ImportFolder = 'E:\exp it''s;$(x)'; ModulePath = $modPath; ExpectedSha256 = $hb }
$oddRt = New-SrumImportRunText $oddReq
Check 'RT22 quotes / ";" / "$()" in paths do not change the run text syntax (same token sequence as the plain case)' ($oddRt.Ok -and ((Get-BootShape $oddRt.Value).Errors -eq 0) -and ((Get-BootShape $oddRt.Value).Kinds -ceq $rtShape.Kinds))

# ---------------------------------------------------------------- summary
Write-Host ('Test-SrumPreserve (B1 + B2 + B3 + F pure functions; B2 file I/O and F Import entry / run text static only): PASS={0} FAIL={1} SKIP=0' -f $script:pass, $script:fail)
if ($script:fail -gt 0) { Write-Host ('FAILED: ' + ($script:failed -join '; ')); exit 1 }
exit 0
