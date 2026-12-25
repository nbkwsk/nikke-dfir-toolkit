#Requires -Version 5.1
<#
  Independent tests for parser/src/TransportSecurity.psm1 (P3). Synthetic in-memory data only; nothing is written.
  -ReferenceModule: absolute local path to the B5 v0.1.2 HstsStructure.psm1 (kept OUTSIDE the repository). Its SHA-256
  is checked against a fixed value BEFORE it is imported (the file is only read); a mismatch or a UNC / relative /
  network-drive path stops the run with exit code 3 and nothing is imported. When the parameter is omitted or the file
  does not exist, the equivalence tests (EQ*) are reported as SKIP.
  A static AST preflight (PF00-PF09, RF01-RF04) runs BEFORE the module is imported or the fixture is dot-sourced; any
  failure stops the run with exit code 2. Not registered in CI (integrator E decides).

  powershell.exe -NoProfile -File .\parser\tests\Test-TransportSecurity.ps1 [-ReferenceModule <path>]
  (Execution policy is the machine owner's decision; this file does not ask for a policy override.)
#>
param([string]$ReferenceModule)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$srcDir = [IO.Path]::Combine((Split-Path -Parent $here), 'src')

$script:Pass = 0; $script:Fail = 0; $script:Pending = 0; $script:Skip = 0
function Check { param([string]$Id, [string]$Name, [bool]$Cond, [string]$Detail = '')
    if ($Cond) { $script:Pass++; Write-Output ('PASS    ' + $Id + ' ' + $Name) } else { $script:Fail++; Write-Output ('FAIL    ' + $Id + ' ' + $Name + ' | ' + $Detail) } }
function Skip { param([string]$Id, [string]$Name) $script:Skip++; Write-Output ('SKIP    ' + $Id + ' ' + $Name) }
function Pending { param([string]$Id, [string]$Name) $script:Pending++; Write-Output ('PENDING ' + $Id + ' ' + $Name) }

# ================================================================= PREFLIGHT (static, before any import / dot-source / test)
# Safety addendum after the B4/B6 incident (a fixture helper named 'Del' resolved to the alias of Remove-Item):
#  PF01 every function DEFINED in the P3 test, fixture and module (PowerShell AST) must not share a name with an existing
#       alias, cmdlet, function or executable of this session;
#  PF02 no dangerous command (file change/delete, process, network, expression) may be CALLED by name or alias, and no
#       write/delete .NET file API may be invoked, in those three files;
#  PF03/PF04 negative controls: the same checks must flag 'function Del {}' and a Remove-Item call in in-memory text that
#       is only parsed (never executed).
#  PF05 no DYNAMIC invocation (review P3-R01): every '&' / '.' call and every command whose name is not a literal must be
#       on the allowlist below (bound to the file, the exact call text and the single assignment of its variable);
#       dynamic member names ($o.$m(), [T]::$m()), scriptblock / pipeline invocation members and $ExecutionContext are
#       refused outright;
#  PF06 no function name is defined twice across the three P3 files (or twice in one file; names compared ignoring case);
#  PF07-PF09 negative controls for PF05 / PF06 (text parsed, never run);
#  RF01-RF04 the -ReferenceModule gate (review P3-R02) on in-memory decisions / read-only hashing of a non-reference file.
# Nothing is executed or imported by the preflight. Any failure stops the run before the module is imported (exit 2).
# Static limits: the AST cannot see commands built at run time inside strings that are later executed by something this
# preflight does not know, a variable re-bound through [ref] / Set-Variable / scope modifiers, or code inside other files;
# PF05 therefore refuses every dynamic form instead of trying to resolve it.
$script:PfDangerCmd = @('Remove-Item', 'Move-Item', 'Copy-Item', 'Rename-Item', 'New-Item', 'Set-Content', 'Add-Content', 'Clear-Content', 'Out-File',
    'Set-Item', 'Clear-Item', 'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty', 'Rename-ItemProperty', 'Move-ItemProperty', 'Copy-ItemProperty', 'Clear-ItemProperty',
    'Invoke-Expression', 'Invoke-Command', 'Start-Process', 'Stop-Process', 'Start-Job', 'Invoke-Item', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Start-BitsTransfer',
    'Export-Csv', 'Export-Clixml', 'Tee-Object', 'Set-Acl', 'New-PSDrive', 'Remove-PSDrive', 'Set-ExecutionPolicy', 'Add-Type')
$script:PfDangerMember = @('Delete', 'Move', 'Copy', 'Replace', 'Create', 'CreateText', 'CreateDirectory', 'AppendAllText', 'AppendAllLines', 'AppendText',
    'WriteAllText', 'WriteAllBytes', 'WriteAllLines', 'SetAttributes', 'SetCreationTime', 'SetLastWriteTime', 'SetLastAccessTime', 'Encrypt', 'Decrypt', 'Start', 'Kill', 'CreateInstance')
$script:PfDangerType = @('File', 'Directory', 'FileInfo', 'DirectoryInfo', 'Process', 'Microsoft.Win32.Registry', 'Registry',
    'ScriptBlock', 'Management.Automation.ScriptBlock', 'PowerShell', 'Management.Automation.PowerShell', 'Activator')
$script:PfInvokeMember = @('Invoke', 'InvokeReturnAsIs', 'InvokeWithContext', 'InvokeScript', 'NewScriptBlock', 'GetSteppablePipeline', 'AddScript', 'AddCommand', 'BeginInvoke')
# PF05 allowlist: the only two dynamic calls in the P3 files, each checked for file, exact call text and target variable
$script:PfDynAllow = @(
    @{ File = 'Test-TransportSecurity.ps1'; Text = '. ([IO.Path]::Combine($here, ''TransportSecurityFixture.ps1''))'; Var = 'here'; Assign = '$PSScriptRoot'
       Use = 'dot-source the synthetic P3 fixture next to this file, after the preflight' },
    @{ File = 'Test-TransportSecurity.ps1'; Text = '& $tsMod { $script:IocDefs.insightjs_com.Host = ''insightjs.co'' }'; Var = 'tsMod'; Assign = 'Get-Module TransportSecurity'
       Use = 'KEY03: test-only tamper of the IOC host table inside the imported P3 module scope (module is re-imported after)' }
)

function Get-TsPfAst {
    param([string]$Path, [string]$Text)
    $tok = $null; $err = $null
    if ($PSBoundParameters.ContainsKey('Text')) { $ast = [Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tok, [ref]$err) }
    else { $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err) }
    return @{ Ast = $ast; Errors = @($err).Count }
}
function Get-TsPfNameClash {
    <# names of functions defined in $Ast that already resolve to an alias / cmdlet / function / executable #>
    param($Ast, [string[]]$OwnFiles = @())
    $defs = @($Ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
    $out = @()
    foreach ($d in ($defs | Sort-Object -Unique)) {
        $hit = @(Get-Alias -Name $d -ErrorAction SilentlyContinue).Count + @(Get-Command -Name $d -CommandType Cmdlet, Application, ExternalScript -ErrorAction SilentlyContinue).Count
        # functions already in the session count too, except the ones this P3 test file itself defined above
        $hit += @(Get-Command -Name $d -CommandType Function -ErrorAction SilentlyContinue | Where-Object { $OwnFiles -notcontains [string]$_.ScriptBlock.File }).Count
        if ($hit -gt 0) { $out += $d }
    }
    return , $out
}
function Get-TsPfDangerCalls {
    <# dangerous command calls (direct name or alias resolving to one) and write/delete .NET static calls #>
    param($Ast)
    $out = @()
    foreach ($c in @($Ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true))) {
        $nm = $c.GetCommandName()
        if ([string]::IsNullOrEmpty($nm)) { continue }
        $target = $nm
        $al = @(Get-Alias -Name $nm -ErrorAction SilentlyContinue)
        if ($al.Count -gt 0) { $target = $al[0].ResolvedCommandName }
        if (($script:PfDangerCmd -contains $nm) -or ($script:PfDangerCmd -contains $target)) { $out += ('cmd:' + $nm) }
    }
    foreach ($m in @($Ast.FindAll({ param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst] }, $true))) {
        if (-not $m.Static) { continue }
        if (-not ($m.Expression -is [Management.Automation.Language.TypeExpressionAst])) { continue }
        $tn = $m.Expression.TypeName.FullName -replace '^System\.', '' -replace '^IO\.', ''
        if (-not ($m.Member -is [Management.Automation.Language.StringConstantExpressionAst])) { continue }   # dynamic member name: refused by PF05
        $mn = [string]$m.Member.Value
        if (($script:PfDangerType -contains $tn) -and ($script:PfDangerMember -contains $mn)) { $out += ('api:' + $tn + '::' + $mn) }
    }
    return , $out
}
function Get-TsPfVarBindings {
    <# every place in $Ast that binds variable $Name: assignments (any operator), foreach variables, parameters #>
    param($Ast, [string]$Name)
    $b = @()
    foreach ($n in @($Ast.FindAll({ param($x) ($x -is [Management.Automation.Language.AssignmentStatementAst]) -or ($x -is [Management.Automation.Language.ForEachStatementAst]) -or ($x -is [Management.Automation.Language.ParameterAst]) }, $true))) {
        $v = $null; $rhs = $null
        if ($n -is [Management.Automation.Language.AssignmentStatementAst]) {
            $v = $n.Left; while ($v -is [Management.Automation.Language.ConvertExpressionAst]) { $v = $v.Child }
            if ($n.Operator -eq [Management.Automation.Language.TokenKind]::Equals) { $rhs = $n.Right.Extent.Text }
        }
        elseif ($n -is [Management.Automation.Language.ForEachStatementAst]) { $v = $n.Variable }
        else { $v = $n.Name }
        if (($v -is [Management.Automation.Language.VariableExpressionAst]) -and (($v.VariablePath.UserPath -replace '^[A-Za-z]+:', '') -ieq $Name)) { $b += , @{ Rhs = $rhs } }
    }
    return , $b
}
function Get-TsPfDynamicCalls {
    <# PF05: dynamic invocations not on the allowlist for this file name #>
    param($Ast, [string]$FileName)
    $out = @()
    foreach ($c in @($Ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true))) {
        $op = [string]$c.InvocationOperator
        $dynamic = ([string]::IsNullOrEmpty($c.GetCommandName())) -or ($op -ceq 'Ampersand') -or ($op -ceq 'Dot')
        if (-not $dynamic) { continue }
        $okCall = $false
        foreach ($a in $script:PfDynAllow) {
            if (($a.File -cne $FileName) -or ($c.Extent.Text -cne $a.Text)) { continue }
            $bind = Get-TsPfVarBindings $Ast $a.Var
            if (($bind.Count -eq 1) -and ($bind[0].Rhs -ceq $a.Assign)) { $okCall = $true }
        }
        if (-not $okCall) { $out += ('dyn:cmd:L' + $c.Extent.StartLineNumber + ':' + $op) }
    }
    foreach ($m in @($Ast.FindAll({ param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst] }, $true))) {
        if (-not ($m.Member -is [Management.Automation.Language.StringConstantExpressionAst])) { $out += ('dyn:member:L' + $m.Extent.StartLineNumber); continue }
        if ($script:PfInvokeMember -contains [string]$m.Member.Value) { $out += ('dyn:invoke:' + [string]$m.Member.Value) }
    }
    foreach ($v in @($Ast.FindAll({ param($n) ($n -is [Management.Automation.Language.VariableExpressionAst]) -and (($n.VariablePath.UserPath -replace '^[A-Za-z]+:', '') -ieq 'ExecutionContext') }, $true))) {
        $out += 'dyn:ExecutionContext'
    }
    return , $out
}
function Get-TsPfCrossDup {
    <# PF06: function names defined more than once across the given ASTs (ignoring case) #>
    param([object[]]$Asts)
    $seen = @{}; $out = @()
    foreach ($a in $Asts) {
        foreach ($d in @($a.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true))) {
            $k = $d.Name.ToLowerInvariant()
            if ($seen.ContainsKey($k)) { if ($out -notcontains $k) { $out += $k } } else { $seen[$k] = 1 }
        }
    }
    return , $out
}

# ---- P3-R02: -ReferenceModule gate. The file is only READ and hashed; it is imported only when the hash is the fixed one.
$script:RefModuleSha256 = '25b8fd0bea8fbf2c1aa08a3c7329309cbb8023916b41fb45ae9fc2a84a392086'   # B5 v0.1.2 HstsStructure.psm1
function Get-TsRefModuleDecision {
    <# not_given | not_found | accepted | rejected_hash | rejected_path (UNC, relative, non-filesystem or network drive:
       refused before the path is touched, so no network access can happen) #>
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return @{ Decision = 'not_given'; Path = $null } }
    if ($Path -cnotmatch '^[A-Za-z]:\\[^\\/]') { return @{ Decision = 'rejected_path'; Path = $null } }
    $drive = New-Object IO.DriveInfo($Path.Substring(0, 1))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { return @{ Decision = 'rejected_path'; Path = $null } }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @{ Decision = 'not_found'; Path = $null } }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $h = ([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path)))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    if ($h -ceq $script:RefModuleSha256) { return @{ Decision = 'accepted'; Path = $Path } }
    return @{ Decision = 'rejected_hash'; Path = $null }
}

$pfFiles = @([IO.Path]::Combine($here, 'Test-TransportSecurity.ps1'), [IO.Path]::Combine($here, 'TransportSecurityFixture.ps1'), [IO.Path]::Combine($srcDir, 'TransportSecurity.psm1'))
$pfClash = @(); $pfDanger = @(); $pfParse = @(); $pfDyn = @(); $pfAsts = @()
foreach ($f in $pfFiles) {
    $pa = Get-TsPfAst -Path $f
    $pfAsts += , $pa.Ast
    if ($pa.Errors -gt 0) { $pfParse += (Split-Path -Leaf $f) }
    $cl = Get-TsPfNameClash $pa.Ast $pfFiles
    foreach ($x in $cl) { $pfClash += ((Split-Path -Leaf $f) + ':' + $x) }
    $dg = Get-TsPfDangerCalls $pa.Ast
    foreach ($x in $dg) { $pfDanger += ((Split-Path -Leaf $f) + ':' + $x) }
    $dy = Get-TsPfDynamicCalls $pa.Ast (Split-Path -Leaf $f)
    foreach ($x in $dy) { $pfDyn += ((Split-Path -Leaf $f) + ':' + $x) }
}
$pfDup = Get-TsPfCrossDup $pfAsts
Check 'PF00' 'preflight: P3 test, fixture and module parse without errors' ($pfParse.Count -eq 0) ($pfParse -join ',')
Check 'PF01' 'preflight: no function defined in the P3 files collides with an alias, cmdlet, function or executable' ($pfClash.Count -eq 0) ($pfClash -join ',')
Check 'PF02' 'preflight: no dangerous command (by name or alias) and no write/delete .NET file/process API is called in the P3 files' ($pfDanger.Count -eq 0) ($pfDanger -join ',')
$negDel = Get-TsPfNameClash (Get-TsPfAst -Text 'function Del { param($K) return $K }').Ast
Check 'PF03' 'preflight negative control: a function named Del (alias of Remove-Item) is detected from the AST (text parsed, never run)' ((@($negDel) -join ',') -ceq 'Del') (@($negDel) -join ',')
$negCall = Get-TsPfDangerCalls (Get-TsPfAst -Text 'Remove-Item -LiteralPath x; del y; ri z; [IO.File]::Delete("w"); [System.IO.Directory]::Move("a","b")').Ast
Check 'PF04' 'preflight negative control: Remove-Item / del / ri and [IO.File]::Delete / Directory::Move are detected (text parsed, never run)' ((@($negCall) -join ',') -ceq 'cmd:Remove-Item,cmd:del,cmd:ri,api:File::Delete,api:Directory::Move') (@($negCall) -join ',')
Check 'PF05' 'preflight: no dynamic invocation in the P3 files except the two allowlisted calls (fixture dot-source, KEY03 module-scope tamper)' ($pfDyn.Count -eq 0) ($pfDyn -join ',')
Check 'PF06' 'preflight: no function name is defined more than once across the P3 test, fixture and module' ($pfDup.Count -eq 0) ($pfDup -join ',')
$negDynText = @('& $x a', '& (''Remove'' + ''-Item'') b', '& "Re$m" c', '. $p', '& ''Remove-Item'' d', '$o.$m()', '[IO.File]::$m(''e'')', '$sb.Invoke()',
    '$ExecutionContext.InvokeCommand.InvokeScript(''f'')', '[ScriptBlock]::Create(''g'')') -join "`n"
$negDynAst = (Get-TsPfAst -Text $negDynText).Ast
$negDynA = Get-TsPfDynamicCalls $negDynAst 'Test-TransportSecurity.ps1'; $negDynB = Get-TsPfDangerCalls $negDynAst
$negDyn = (@($negDynA) + @($negDynB)) -join ','
Check 'PF07' 'preflight negative control: & $var, & (expr), & "string", . $var, & ''name'', $o.$m(), [T]::$m(), .Invoke(), $ExecutionContext / InvokeScript and [ScriptBlock]::Create are all detected (text parsed, never run)' ($negDyn -ceq 'dyn:cmd:L1:Ampersand,dyn:cmd:L2:Ampersand,dyn:cmd:L3:Ampersand,dyn:cmd:L4:Dot,dyn:cmd:L5:Ampersand,dyn:member:L6,dyn:member:L7,dyn:invoke:Invoke,dyn:invoke:InvokeScript,dyn:ExecutionContext,cmd:Remove-Item,api:ScriptBlock::Create') $negDyn
$allowOk = Get-TsPfDynamicCalls (Get-TsPfAst -Text ('$tsMod = Get-Module TransportSecurity' + "`n" + $script:PfDynAllow[1].Text)).Ast 'Test-TransportSecurity.ps1'
$allowRebound = Get-TsPfDynamicCalls (Get-TsPfAst -Text ('$tsMod = { Remove-Item x }' + "`n" + $script:PfDynAllow[1].Text)).Ast 'Test-TransportSecurity.ps1'
$allowTwice = Get-TsPfDynamicCalls (Get-TsPfAst -Text ('$tsMod = Get-Module TransportSecurity' + "`n" + 'foreach ($tsMod in 1) {}' + "`n" + $script:PfDynAllow[1].Text)).Ast 'Test-TransportSecurity.ps1'
$allowOtherFile = Get-TsPfDynamicCalls (Get-TsPfAst -Text ('$tsMod = Get-Module TransportSecurity' + "`n" + $script:PfDynAllow[1].Text)).Ast 'TransportSecurityFixture.ps1'
$allowOtherText = Get-TsPfDynamicCalls (Get-TsPfAst -Text ('$tsMod = Get-Module TransportSecurity' + "`n" + '& $tsMod { Remove-Item x }')).Ast 'Test-TransportSecurity.ps1'
Check 'PF08' 'preflight negative control: the allowlist is bound to file, exact call text and a single assignment (re-bound variable, foreach re-bind, other file, other text are all detected)' ((@($allowOk).Count -eq 0) -and (@($allowRebound).Count -eq 1) -and (@($allowTwice).Count -eq 1) -and (@($allowOtherFile).Count -eq 1) -and (@($allowOtherText).Count -eq 1)) ('{0}/{1}/{2}/{3}/{4}' -f @($allowOk).Count, @($allowRebound).Count, @($allowTwice).Count, @($allowOtherFile).Count, @($allowOtherText).Count)
$negDup = Get-TsPfCrossDup @((Get-TsPfAst -Text 'function Get-TsFoo { 1 }').Ast, (Get-TsPfAst -Text 'function get-tsfoo { 2 }; function Get-TsBar { 3 }').Ast)
Check 'PF09' 'preflight negative control: the same function name in two files (case differs) is detected (text parsed, never run)' ((@($negDup) -join ',') -ceq 'get-tsfoo') (@($negDup) -join ',')
$rfSelf = Get-TsRefModuleDecision ([IO.Path]::Combine($here, 'TransportSecurityFixture.ps1'))
Check 'RF01' 'reference gate: an existing file whose SHA-256 is not the fixed B5 v0.1.2 value is rejected (file only read, never imported)' ($rfSelf.Decision -ceq 'rejected_hash') $rfSelf.Decision
$rfMissing = Get-TsRefModuleDecision ([IO.Path]::Combine($here, 'no-such-reference-module.psm1'))
Check 'RF02' 'reference gate: a missing file is not_found (equivalence tests are then SKIP)' ($rfMissing.Decision -ceq 'not_found') $rfMissing.Decision
$rfPaths = @('\\example.invalid\share\HstsStructure.psm1', '//example.invalid/share/HstsStructure.psm1', 'HstsStructure.psm1', '.\HstsStructure.psm1', 'HKLM:\SOFTWARE\x') | ForEach-Object { (Get-TsRefModuleDecision $_).Decision }
Check 'RF03' 'reference gate: UNC, relative and non-filesystem paths are rejected before the path is touched (no network access)' ((@($rfPaths) -join ',') -ceq 'rejected_path,rejected_path,rejected_path,rejected_path,rejected_path') (@($rfPaths) -join ',')
Check 'RF04' 'reference gate: no -ReferenceModule is not_given' ((Get-TsRefModuleDecision '').Decision -ceq 'not_given')
if ($script:Fail -gt 0) {
    Write-Output ('PREFLIGHT FAILED: the module is not imported and no test is run. PASS={0} FAIL={1}' -f $script:Pass, $script:Fail)
    exit 2
}
$refDecision = Get-TsRefModuleDecision $ReferenceModule
if ($refDecision.Decision -like 'rejected_*') {
    Write-Output ('REFERENCE MODULE REJECTED (' + $refDecision.Decision + '): it is not imported and no test is run (safe stop).')
    exit 3
}

Import-Module ([IO.Path]::Combine($srcDir, 'TransportSecurity.psm1')) -Force -DisableNameChecking
. ([IO.Path]::Combine($here, 'TransportSecurityFixture.ps1'))

$NOW = [double]1800000000          # analysis clock (2027-01-15) for every test
$CU = '2026-01-01T00:00:00Z'        # collection time = 1767225600
function T { param([string]$Json, [switch]$NoRef, [hashtable]$Limits)
    $b = ConvertTo-TsFxBytes $Json
    $a = @{ Bytes = $b; Now = $NOW }
    if (-not $NoRef) { $a.CollectionUtc = $CU }
    if ($null -ne $Limits) { $a.Limits = $Limits }
    return (Get-NikkeTransportSecurityAnalysis @a) }
function TB { param([byte[]]$B) return (Get-NikkeTransportSecurityAnalysis -Bytes $B -Now $NOW -CollectionUtc $CU) }
function Io { param($R, [string]$K) $x = $R.Ioc[$K]; return ('{0}/{1}/{2}/{3}[{4}]' -f $x.Status, $x.Count, $x.CountBasis, $x.Coverage, (@($x.CoverageGaps) -join '+')) }
function J { param($V) return ($V | ConvertTo-Json -Depth 12 -Compress) }

$rk1 = Get-TsFxRandomKey 1; $rk2 = Get-TsFxRandomKey 2; $rk3 = Get-TsFxRandomKey 3
$ok = New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1)), (New-TsFxEntry (Get-TsFxQ $rk2)))
$withCom = New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)))

# ---------------------------------------------------------------- 1. host keys
$hk = @('insightjs.com', 'analytics.insightjs.com', 'insightjs.org') | ForEach-Object { [Convert]::ToBase64String((Get-NikkeTsHostKeyBytes -HostName $_)) }
Check 'KEY01' 'host keys equal the design v1.3.1 A09a vectors (2 public + insightjs.org)' (($hk -join ' ') -ceq (($script:TsFxIoc.com, $script:TsFxIoc.analytics, $script:TsFxIoc.org) -join ' ')) ($hk -join ' ')
$threw = ''; try { [void](Get-NikkeTsHostKeyBytes -HostName 'bad host.com') } catch { $threw = [string]$_.Exception.Message }
Check 'KEY02' 'invalid host label throws P3_HOST_INVALID' ($threw -ceq 'P3_HOST_INVALID') $threw

# fail closed: if a computed IOC key ever differs from the design vector, the analysis refuses to run (test-only tamper
# of the module's host table inside its own scope, then the module is re-imported to restore it)
$tsMod = Get-Module TransportSecurity
& $tsMod { $script:IocDefs.insightjs_com.Host = 'insightjs.co' }
$threw = ''; try { [void](Get-NikkeTransportSecurityAnalysis -Bytes (ConvertTo-TsFxBytes '{}') -Now 1800000000) } catch { $threw = [string]$_.Exception.Message }
Import-Module ([IO.Path]::Combine($srcDir, 'TransportSecurity.psm1')) -Force -DisableNameChecking
Check 'KEY03' 'computed IOC key differing from the design vector: analysis throws P3_IOC_KEY_SELF_CHECK_FAILED (fail closed)' ($threw -ceq 'P3_IOC_KEY_SELF_CHECK_FAILED') $threw

# ---------------------------------------------------------------- 2. normal v2, IOC present / absent
$r = T $ok
$allAbsent = @('insightjs_com', 'analytics_insightjs_com', 'insightjs_org' | Where-Object { ($r.Ioc[$_].Status -ceq 'absent') -and ($r.Ioc[$_].Count -eq 0) -and ($r.Ioc[$_].CountBasis -ceq 'exact') -and ($r.Ioc[$_].Coverage -ceq 'complete') }).Count -eq 3
Check 'V2-01' 'valid v2 without IOC keys: all three absent, Count 0 exact, coverage complete, status completed' ($allAbsent -and ($r.Status -ceq 'completed') -and ($r.Format.format_class -ceq 'v2') -and ($r.Structure.entries_total -eq 2) -and ($r.Structure.entries_examined -eq 2) -and ($r.Structure.entries_structurally_valid_v2 -eq 2)) ((Io $r insightjs_com) + ' ' + $r.Status)
Check 'V2-02' 'absent is never a C2 negative: KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT and NOT_EVIDENCE_OF_C2_OR_EXFILTRATION notes' ((@($r.Notes) -ccontains 'KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT') -and (@($r.Notes) -ccontains 'NOT_EVIDENCE_OF_C2_OR_EXFILTRATION'))
$r = T $withCom
Check 'IOC-01' 'canonical insightjs.com key: present, Count 1 exact, MaxGrade E2, ledger code reference, no finding_status' (($r.Ioc.insightjs_com.Status -ceq 'present') -and ($r.Ioc.insightjs_com.Count -eq 1) -and ($r.Ioc.insightjs_com.CountBasis -ceq 'exact') -and ($r.Ioc.insightjs_com.MaxGrade -ceq 'E2') -and ($r.Ioc.insightjs_com.LedgerCode -ceq 'HSTS_INSIGHTJS_COM') -and (-not $r.Ioc.insightjs_com.Contains('finding_status')) -and ($r.Ioc.analytics_insightjs_com.Status -ceq 'absent')) (Io $r insightjs_com)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics))))
Check 'IOC-02' 'analytics key: present E2 cap (c2_contact proposition is never observed here)' (($r.Ioc.analytics_insightjs_com.Status -ceq 'present') -and ($r.Ioc.analytics_insightjs_com.MaxGrade -ceq 'E2') -and ($r.Ioc.analytics_insightjs_com.LedgerCode -ceq 'HSTS_ANALYTICS_INSIGHTJS_COM')) (Io $r analytics_insightjs_com)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.org))))
Check 'IOC-03' 'insightjs.org key (U-P3-02): diagnostic only - present counted, Role diagnostic_only, no ledger code, no MaxGrade' (($r.Ioc.insightjs_org.Status -ceq 'present') -and ($r.Ioc.insightjs_org.Role -ceq 'diagnostic_only') -and ($null -eq $r.Ioc.insightjs_org.LedgerCode) -and ($null -eq $r.Ioc.insightjs_org.MaxGrade) -and ($r.Ioc.insightjs_org.Candidate -ceq 'unverified_ioc_candidate')) (Io $r insightjs_org)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com) -Inc 'true')))
Check 'IOC-04' 'two entries with the com key: Count 2, matched entries detail counts include_subdomains true/false' (($r.Ioc.insightjs_com.Count -eq 2) -and ($r.Ioc.insightjs_com.MatchedEntries.include_subdomains.true -eq 1) -and ($r.Ioc.insightjs_com.MatchedEntries.include_subdomains.false -eq 1)) (Io $r insightjs_com)

# ---------------------------------------------------------------- 3. non-canonical Base64
$nc = Get-TsFxNonCanonical $script:TsFxIoc.com
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $nc))))
Check 'NC-01' 'non-canonical text decoding to the com key: noncanonical_only, Count 0, NoncanonicalCount 1, no MaxGrade, note' (($r.Ioc.insightjs_com.Status -ceq 'noncanonical_only') -and ($r.Ioc.insightjs_com.Count -eq 0) -and ($r.Ioc.insightjs_com.NoncanonicalCount -eq 1) -and ($null -eq $r.Ioc.insightjs_com.MaxGrade) -and (@($r.Notes) -ccontains 'HOST_KEY_NONCANONICAL')) (Io $r insightjs_com)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $nc)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com))))
Check 'NC-02' 'canonical + non-canonical: present, Count 1 (canonical only), NoncanonicalCount 1' (($r.Ioc.insightjs_com.Status -ceq 'present') -and ($r.Ioc.insightjs_com.Count -eq 1) -and ($r.Ioc.insightjs_com.NoncanonicalCount -eq 1)) (Io $r insightjs_com)

# ---------------------------------------------------------------- 4. F1 / F2 / F3 conservative coverage
$three = New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1)), (New-TsFxEntry (Get-TsFxQ $rk2)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)))
$r = T $three -Limits @{ MaxEntries = 2 }
Check 'F1-01' 'entry limit before the IOC entry: unknown (not absent), Count null, entries_examined 2 of 3, gap ENTRY_LIMIT_REACHED' (($r.Ioc.insightjs_com.Status -ceq 'unknown') -and ($null -eq $r.Ioc.insightjs_com.Count) -and ($r.Ioc.insightjs_com.CountBasis -ceq 'not_available') -and ($r.Structure.entries_total -eq 3) -and ($r.Structure.entries_examined -eq 2) -and (@($r.Ioc.insightjs_com.CoverageGaps) -ccontains 'ENTRY_LIMIT_REACHED') -and ($r.Status -ceq 'completed_with_gaps')) (Io $r insightjs_com)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry (Get-TsFxQ $rk1)), (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)))) -Limits @{ MaxEntries = 2 }
Check 'F1-02' 'entry limit after an IOC entry: present with Count as a LOWER BOUND, coverage partial' (($r.Ioc.insightjs_com.Status -ceq 'present') -and ($r.Ioc.insightjs_com.Count -eq 1) -and ($r.Ioc.insightjs_com.CountBasis -ceq 'lower_bound') -and ($r.Ioc.insightjs_com.Coverage -ceq 'partial')) (Io $r insightjs_com)
$f2 = [ordered]@{
    'missing'    = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1)), (New-TsFxEntry $null)))
    'not_string' = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1)), (New-TsFxEntry '12345')))
    'dup_host'   = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1) -Extra @(('"host":' + (Get-TsFxQ $rk2))))))
    'not_object' = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1)), '"x"'))
}
foreach ($k in $f2.Keys) {
    $r = T $f2[$k]
    Check ('F2-' + $k) ('host ' + $k + ': IOC not absent (unknown), gap HOST_VALUE_INVALID') (($r.Ioc.insightjs_com.Status -ceq 'unknown') -and (@($r.Ioc.insightjs_com.CoverageGaps) -ccontains 'HOST_VALUE_INVALID') -and (@($r.Notes) -ccontains 'IOC_MATCH_INCOMPLETE')) (Io $r insightjs_com)
}
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1) -Extra @('"expiry":1900000001.0'))))
Check 'F2-dupfield' 'duplicate non-host key in an entry: IOC not absent (unknown), gap DUPLICATE_KEYS' (($r.Ioc.insightjs_com.Status -ceq 'unknown') -and (@($r.Ioc.insightjs_com.CoverageGaps) -ccontains 'DUPLICATE_KEYS')) (Io $r insightjs_com)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)), (New-TsFxEntry $null)))
Check 'F2-present' 'IOC present next to an invalid host: present, Count lower bound' (($r.Ioc.insightjs_com.Status -ceq 'present') -and ($r.Ioc.insightjs_com.CountBasis -ceq 'lower_bound')) (Io $r insightjs_com)
foreach ($os in @('insightjs.com', 'not-base64!', ($script:TsFxIoc.com.TrimEnd('=')), 'QUJD')) {
    $r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1)), (New-TsFxEntry (Get-TsFxQ $os))))
    Check ('F3-' + $os.Length) 'host that is another string (plain name / not 32-byte Base64): absent NOT confirmed (unknown), gap HOST_OTHER_STRING' (($r.Ioc.insightjs_com.Status -ceq 'unknown') -and (@($r.Ioc.insightjs_com.CoverageGaps) -ccontains 'HOST_OTHER_STRING') -and ($r.Structure.host_key_shape.other_string -eq 1)) (Io $r insightjs_com)
}

# ---------------------------------------------------------------- 5. legacy / unknown / broken
$r = T (New-TsFxLegacy @($script:TsFxIoc.com, $rk1))
Check 'FMT-legacy' 'unversioned host-keyed dict: legacy_hashed_dict, com present, legacy notes, state legacy_ignored' (($r.Format.format_class -ceq 'legacy_hashed_dict') -and ($r.Ioc.insightjs_com.Status -ceq 'present') -and (@($r.Notes) -ccontains 'LEGACY_FORMAT_IGNORED_BY_CURRENT_CHROMIUM') -and ($r.Structure.hsts_state_at_collection_time.legacy_ignored_by_reference_chromium -eq 2)) (Io $r insightjs_com)
$broken = [ordered]@{
    'parse'     = @('{"version":2,"sts":[', 'parse_failed')
    'array'     = @('[1,2]', 'unknown_structure')
    'ver3'      = @('{"version":3,"sts":[]}', 'version_unsupported')
    'verstr'    = @('{"version":"2","sts":[]}', 'version_invalid')
    'nosts'     = @('{"version":2}', 'v2_without_sts')
    'stsobj'    = @('{"version":2,"sts":{}}', 'v2_sts_not_list')
    'duptop'    = @('{"version":2,"sts":[],"version":2}', 'unknown_structure')
    'empty'     = @('{}', 'empty_object')
    'mixed'     = @('{"a":{},"b":1}', 'unknown_structure')
}
foreach ($k in $broken.Keys) {
    $r = T $broken[$k][0]
    $cls = $r.Format.format_class; if ($k -ceq 'parse') { $cls = $r.Format.json }
    $unk = @('insightjs_com', 'analytics_insightjs_com', 'insightjs_org' | Where-Object { ($r.Ioc[$_].Status -ceq 'unknown') -and ($r.Ioc[$_].Coverage -ceq 'unknown') -and ($null -eq $r.Ioc[$_].Count) }).Count -eq 3
    Check ('FMT-' + $k) ('unrecognised / broken input (' + $broken[$k][1] + '): all IOC unknown, coverage unknown, completed_with_gaps') ($unk -and ($cls -ceq $broken[$k][1]) -and ($r.Status -ceq 'completed_with_gaps')) ($cls + ' ' + (Io $r insightjs_com))
}
foreach ($bk in @(@('empty', (New-Object byte[] 0)), @('utf16_bom', [byte[]](0xFF, 0xFE, 0x7B, 0x00)), @('nul_present', [byte[]](0x7B, 0x00, 0x7D)), @('invalid_utf8', [byte[]](0x7B, 0xC3, 0x28, 0x7D)))) {
    $r = TB $bk[1]
    Check ('ENC-' + $bk[0]) ('encoding ' + $bk[0] + ': not parsed, IOC unknown') (($r.Format.encoding -ceq $bk[0]) -and ($r.Ioc.insightjs_com.Status -ceq 'unknown')) ($r.Format.encoding)
}
$r = TB (ConvertTo-TsFxBytes ([char]0xFEFF + $ok))
Check 'ENC-bom' 'UTF-8 BOM accepted (utf8_bom), parsed normally' (($r.Format.encoding -ceq 'utf8_bom') -and ($r.Ioc.insightjs_com.Status -ceq 'absent')) ($r.Format.encoding)
$deep = ('[' * 70) + (']' * 70)
$r = T $deep
Check 'LIM-depth' 'nesting deeper than MaxDepth: depth_exceeded, IOC unknown, no exception' (($r.Format.json -ceq 'depth_exceeded') -and ($r.Ioc.insightjs_com.Status -ceq 'unknown')) ($r.Format.json)
$r = T $ok -Limits @{ MaxFileBytes = 10 }
Check 'LIM-file' 'file larger than MaxFileBytes: Status limit, IOC unknown with FILE_SIZE_LIMIT' (($r.Status -ceq 'limit') -and ($r.Ioc.insightjs_com.Status -ceq 'unknown') -and (@($r.Ioc.insightjs_com.CoverageGaps) -ccontains 'FILE_SIZE_LIMIT')) ($r.Status)
$limCov = @('insightjs_com', 'analytics_insightjs_com', 'insightjs_org' | ForEach-Object { $r.Ioc[$_].Coverage + '/' + $r.Ioc[$_].Status + '/' + (@($r.Ioc[$_].CoverageGaps) -join '+') }) -join ','
Check 'LIM-file-notes' 'file size limit (early return, P3-R03): Status limit, all IOC coverage unknown, Notes = FILE_SIZE_LIMIT + the two always-present caveat notes' (($r.Status -ceq 'limit') -and ($limCov -ceq 'unknown/unknown/FILE_SIZE_LIMIT,unknown/unknown/FILE_SIZE_LIMIT,unknown/unknown/FILE_SIZE_LIMIT') -and ((@($r.Notes) -join ',') -ceq 'FILE_SIZE_LIMIT,KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT,NOT_EVIDENCE_OF_C2_OR_EXFILTRATION')) ($r.Status + ' ' + $limCov + ' ' + (@($r.Notes) -join ','))
$r = T $ok -Limits @{ MaxItems = 5 }
Check 'LIM-items' 'more JSON items than MaxItems: too_many_items, IOC unknown' (($r.Format.json -ceq 'too_many_items') -and ($r.Ioc.insightjs_com.Status -ceq 'unknown')) ($r.Format.json)

# ---------------------------------------------------------------- 6. effective_candidate and time quality
$tq = New-TsFxV2 @(
    (New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com)),                                   # effective_candidate
    (New-TsFxEntry (Get-TsFxQ $rk1) -Exp '1700000001.0'),                              # expiry < collection -> expired
    (New-TsFxEntry (Get-TsFxQ $rk2) -Mode '"default"'),                                # non_upgrading_mode
    (New-TsFxEntry (Get-TsFxQ $rk3) -Mode '"strict"'),                                 # structurally_invalid (v2 mode)
    (New-TsFxEntry (Get-TsFxQ (Get-TsFxRandomKey 4)) -Exp '1767225600'))               # expiry == collection -> still a candidate
$r = T $tq
$s = $r.Structure.hsts_state_at_collection_time
Check 'TIME-01' 'state at the collection time: effective_candidate 2 (incl. expiry == collection), expired 1, non_upgrading 1, structurally_invalid 1' (($s.effective_candidate -eq 2) -and ($s.expired -eq 1) -and ($s.non_upgrading_mode -eq 1) -and ($s.structurally_invalid -eq 1) -and ($r.ReferenceTime -ceq 'available') -and (@($r.Notes) -ccontains 'HSTS_STATE_IS_REFERENCE_CHROMIUM_RULE_NOT_TARGET_BROWSER')) (J $s)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.com) -Obs '0')))
Check 'TIME-02' 'sts_observed = 0: time anomaly observed_zero only, still structurally valid and effective_candidate' (($r.Structure.entries_structurally_valid_v2 -eq 1) -and ($r.Structure.time_consistency.anomalies.observed_zero -eq 1) -and ($r.Structure.effective_candidate_time_check.anomaly_found -eq 1) -and (@($r.Notes) -ccontains 'EFFECTIVE_CANDIDATE_WITH_TIME_ANOMALY')) (J $r.Structure.time_consistency)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1) -Obs '1790000000.0' -Exp '1795000000.0'), (New-TsFxEntry (Get-TsFxQ $rk2) -Obs '1700000000' -Exp '1700000000'), (New-TsFxEntry (Get-TsFxQ $rk3) -Obs '5')))
$an = $r.Structure.time_consistency.anomalies
Check 'TIME-03' 'observed after collection, expiry <= observed, observed before 2000 are separate anomaly counters' (($an.observed_after_collection -eq 1) -and ($an.expiry_not_after_observed -eq 1) -and ($an.observed_before_2000 -eq 1)) (J $an)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1) -Obs '1790000000.0'))) -NoRef
Check 'TIME-04' 'no collection time: state not evaluated (null), observed-after-collection not checked (null), no_anomaly_found null' (($null -eq $r.Structure.hsts_state_at_collection_time) -and ($null -eq $r.Structure.time_consistency.anomalies.observed_after_collection) -and ($null -eq $r.Structure.time_consistency.no_anomaly_found) -and ($r.ReferenceTime -ceq 'unavailable') -and (@($r.Notes) -ccontains 'HSTS_STATE_NOT_EVALUATED_NO_COLLECTION_TIME')) ($r.ReferenceTime)
$badRefs = [ordered]@{ offset = '2026-01-01T09:00:00+09:00'; future = '2031-01-01T00:00:00Z'; pre2000 = '1999-12-31T23:59:59Z'; notdate = '2026-02-30T00:00:00Z'; number = 1767225600 }
foreach ($k in $badRefs.Keys) {
    $r = Get-NikkeTransportSecurityAnalysis -Bytes (ConvertTo-TsFxBytes $ok) -Now $NOW -CollectionUtc $badRefs[$k]
    Check ('TIME-ref-' + $k) ('collection time ' + $k + ': ReferenceTime invalid, state not evaluated') (($r.ReferenceTime -ceq 'invalid') -and ($null -eq $r.Structure.hsts_state_at_collection_time) -and (@($r.Notes) -ccontains 'HSTS_STATE_NOT_EVALUATED_INVALID_COLLECTION_TIME')) ($r.ReferenceTime)
}
$r = Get-NikkeTransportSecurityAnalysis -Bytes (ConvertTo-TsFxBytes $ok) -Now $NOW -CollectionUtc $CU -CollectionUtcDuplicate
Check 'TIME-ref-dup' 'duplicate collection_utc reported by the caller: ReferenceTime invalid' ($r.ReferenceTime -ceq 'invalid') ($r.ReferenceTime)
$r = T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1) -Obs '1700000000.5'), (New-TsFxEntry (Get-TsFxQ $rk2) -Obs '1700000000')))
Check 'TIME-05' 'time field types / fractional counted (float with fraction 1, int 1); values never returned' (($r.TimeFields.sts_observed.types.float -eq 1) -and ($r.TimeFields.sts_observed.types.int -eq 1) -and ($r.TimeFields.sts_observed.fractional -eq 1)) (J $r.TimeFields.sts_observed)

# ---------------------------------------------------------------- 7. equivalence with B5 v0.1.2
if ($refDecision.Decision -cne 'accepted') {
    Skip 'EQ' ('equivalence with B5 v0.1.2 (reference module ' + $refDecision.Decision + ')')
}
else {
    Import-Module $refDecision.Path -Force -DisableNameChecking     # SHA-256 matched the fixed B5 v0.1.2 value just above
    $refKeys = [ordered]@{}
    foreach ($p in @(@('insightjs_com', 'insightjs.com'), @('analytics_insightjs_com', 'analytics.insightjs.com'), @('insightjs_org', 'insightjs.org'))) { $refKeys[$p[0]] = Get-HstsHostKeyBytes -HostName $p[1] }
    $corpus = [ordered]@{
        ok = $ok; withCom = $withCom; nc = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $nc)))); legacy = (New-TsFxLegacy @($script:TsFxIoc.com, $rk1)); tq = $tq
        missingHost = $f2['missing']; dupHost = $f2['dup_host']; notObj = $f2['not_object']; dupField = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1) -Extra @('"expiry":1.0'))))
        parse = '{"version":2,"sts":['; ver3 = '{"version":3,"sts":[]}'; empty = '{}'; expectct = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1))) -After ',"expect_ct":[]')
        otherStr = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $rk1)), (New-TsFxEntry (Get-TsFxQ 'insightjs.com'))))
        zeroObs = (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ $script:TsFxIoc.analytics) -Obs '0')))
    }
    $diff = @(); $docDiff = @()
    foreach ($withRef in @($true, $false)) {
        foreach ($cn in $corpus.Keys) {
            $b = ConvertTo-TsFxBytes $corpus[$cn]
            if ($withRef) { $rt = Get-HstsReferenceTime -Count 1 -Raw $CU -Now $NOW; $p3 = Get-NikkeTransportSecurityAnalysis -Bytes $b -Now $NOW -CollectionUtc $CU }
            else { $rt = @{ Status = 'unavailable'; Epoch = $null }; $p3 = Get-NikkeTransportSecurityAnalysis -Bytes $b -Now $NOW }
            $v = Invoke-HstsAnalysis -Bytes $b -IocKeys $refKeys -Now $NOW -RefTime $rt.Epoch -RefStatus $rt.Status
            $tag = $cn + '/' + $withRef
            if ((J $p3.Format) -cne (J $v.Format)) { $diff += ($tag + ':Format') }
            if ((J $p3.Structure) -cne (J $v.Structure)) { $diff += ($tag + ':Structure') }
            if ((J $p3.TimeFields) -cne (J $v.TimeFields)) { $diff += ($tag + ':TimeFields') }
            $p3n = @($p3.Notes | Where-Object { @('IOC_MATCH_INCOMPLETE', 'KEY_ABSENCE_IS_NOT_EVIDENCE_OF_NO_PAST_CONTACT') -cnotcontains $_ })
            if (($p3n -join ',') -cne (@($v.Notes) -join ',')) { $diff += ($tag + ':Notes') }
            foreach ($k in $refKeys.Keys) {
                $a = $p3.Ioc[$k]; $o = $v.Ioc[$k]
                $hasA = $a.Contains('MatchedEntries'); $hasO = $o.Contains('matched_entries')
                if ($hasA -ne $hasO) { $diff += ($tag + ':' + $k + ':matched') } elseif ($hasA -and ((J $a.MatchedEntries) -cne (J $o.matched_entries))) { $diff += ($tag + ':' + $k + ':matched') }
                if (($a.Status -ceq $o.status) -and ((J $a.Count) -ceq (J $o.count))) { continue }
                # the only allowed change: v0.1.2 'absent' -> P3 'unknown' when F2 (duplicate keys) / F3 (other_string) applies
                if (($o.status -ceq 'absent') -and ($a.Status -ceq 'unknown') -and ((@($a.CoverageGaps) -ccontains 'HOST_OTHER_STRING') -or (@($a.CoverageGaps) -ccontains 'DUPLICATE_KEYS'))) { $docDiff += ($tag + ':' + $k); continue }
                $diff += ($tag + ':' + $k + ':' + $o.status + '->' + $a.Status)
            }
        }
    }
    Check 'EQ01' ('P3 equals v0.1.2 on Format / Structure / TimeFields / Notes / IOC status+count / matched entries (' + $corpus.Count + ' inputs x with/without collection time)') ($diff.Count -eq 0) ($diff -join ',')
    Check 'EQ02' 'the only status differences are the documented F2/F3 changes (v0.1.2 absent -> P3 unknown for otherStr and dupField)' ((@($docDiff | Where-Object { $_ -notmatch '^(otherStr|dupField)/' }).Count -eq 0) -and ($docDiff.Count -eq 12)) ($docDiff -join ',')
}

# ---------------------------------------------------------------- 8. output allowlist, purity, safety
$top = 'Schema,PortedFrom,Status,ReferenceTime,Format,Structure,TimeFields,Ioc,Notes'
$r = T $withCom
Check 'OUT01' 'result top-level keys are the fixed allowlist' ((@($r.Keys) -join ',') -ceq $top) (@($r.Keys) -join ',')
Check 'OUT02' 'IOC result keys are the fixed allowlist (+ MatchedEntries when matched, + Candidate for the diagnostic key)' ((@($r.Ioc.insightjs_com.Keys) -join ',') -ceq 'Status,Count,CountBasis,NoncanonicalCount,Coverage,CoverageGaps,Role,LedgerCode,MaxGrade,MatchedEntries') (@($r.Ioc.insightjs_com.Keys) -join ',')
$leak = @()
$samples = @((T $withCom), (T $tq), (T (New-TsFxLegacy @($script:TsFxIoc.com, $rk1))), (T $f2['dup_host']), (T (New-TsFxV2 @((New-TsFxEntry (Get-TsFxQ 'secret-host.example') -Extra @('"zz_unknown_field":"SECRETVALUE"'))))))
foreach ($s in $samples) {
    $j = J $s
    foreach ($w in @($script:TsFxIoc.com, $script:TsFxIoc.analytics, $script:TsFxIoc.org, $rk1, $rk2, $rk3, 'insightjs.com', 'secret-host', 'SECRETVALUE', 'zz_unknown_field', '1700000000', '1900000000', '1767225600', '2026-01-01')) {
        if ($j.IndexOf($w, [StringComparison]::Ordinal) -ge 0) { $leak += $w }
    }
    if ($j -match '[A-Za-z0-9+/]{40,}={0,2}') { $leak += 'BASE64_LONG' }
}
Check 'OUT03' 'no host key, host name, unknown field name/value, time value or collection time in any result (JSON scan)' ($leak.Count -eq 0) (($leak | Sort-Object -Unique) -join ',')
$b = ConvertTo-TsFxBytes $tq; $copy = [byte[]]$b.Clone(); [void](TB $copy)
$same = $true; for ($i = 0; $i -lt $b.Length; $i++) { if ($b[$i] -ne $copy[$i]) { $same = $false; break } }
Check 'PURE01' 'input bytes are not modified' $same
Check 'PURE02' 'same input and clock -> identical result' ((J (T $tq)) -ceq (J (T $tq)))
$threw = ''; try { [void](Get-NikkeTransportSecurityAnalysis -Bytes (ConvertTo-TsFxBytes $ok) -Now 0) } catch { $threw = [string]$_.Exception.Message }
Check 'API01' 'analysis clock before 2000 throws P3_NOW_INVALID' ($threw -ceq 'P3_NOW_INVALID') $threw
Pending 'P3-REAL' 'real launcher TransportSecurity format: only the B5 v0.1.2 structure survey ran on one preserved copy; P3 itself has not been run on real evidence'

$forbidden = @('Invoke-WebRequest', 'Invoke-RestMethod', 'Resolve-DnsName', 'Test-Connection', 'Start-Process', 'Invoke-Expression', 'Invoke-Command', 'New-Item', 'Remove-Item', 'Set-Content',
    'Add-Content', 'Out-File', 'Copy-Item', 'Move-Item', 'Rename-Item', 'Set-ItemProperty', 'New-ItemProperty', 'Net.WebClient', 'Net.Http', 'Net.Sockets', 'Microsoft.Win32', 'RegistryKey', 'HKEY_', 'HKLM:', 'HKCU:', 'Get-ItemProperty',
    'File]::Write', 'File]::Append', 'File]::Delete', 'File]::Move', 'File]::Copy', 'File]::Create', 'File]::Set', 'Directory]::Delete', 'Directory]::Move', 'Directory]::Create',
    'FileMode]::Create', 'FileMode]::Append', 'FileMode]::OpenOrCreate', 'FileMode]::Truncate', 'FileAccess]::Write', 'FileAccess]::ReadWrite', 'Diagnostics.Process', 'Process]::Start',
    'GetEnvironmentVariable', '$env:', 'Start-Job', 'Add-Type',
    'FileStream', 'File]::Open', 'File]::Read', 'Get-Content', 'Get-ChildItem', 'Import-Module', 'Directory]::', 'IO.Path', 'Get-Date', 'DateTime]::Now', 'DateTime]::UtcNow', 'DateTimeOffset]::UtcNow', 'DateTimeOffset]::Now')
$tokens = $null; $errs = $null
$modPath = [IO.Path]::Combine($srcDir, 'TransportSecurity.psm1')
[void][Management.Automation.Language.Parser]::ParseFile($modPath, [ref]$tokens, [ref]$errs)
$code = (@($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ')
$hits = @(); foreach ($f in $forbidden) { if ($code.IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits += $f } }
if (@($errs).Count -gt 0) { $hits += 'PARSE_ERROR' }
Check 'SAFE01-P3' 'TransportSecurity.psm1 (comments excluded): no write/delete/network/process/registry/environment/file-open/module-load API and no wall-clock read' ($hits.Count -eq 0) ($hits -join ',')
$bad = @()
foreach ($f in @($modPath, [IO.Path]::Combine($here, 'TransportSecurityFixture.ps1'), [IO.Path]::Combine($here, 'Test-TransportSecurity.ps1'))) {
    $fb = [IO.File]::ReadAllBytes($f)
    if (-not (($fb.Length -ge 3) -and ($fb[0] -eq 0xEF) -and ($fb[1] -eq 0xBB) -and ($fb[2] -eq 0xBF))) { $bad += ((Split-Path -Leaf $f) + ':no_bom') }
    if ([Array]::IndexOf($fb, [byte]13) -ge 0) { $bad += ((Split-Path -Leaf $f) + ':crlf') }
}
Check 'CONV01' 'P3 files are UTF-8 with BOM and LF line endings' ($bad.Count -eq 0) ($bad -join ',')

Write-Output ('RESULT PASS={0} FAIL={1} PENDING={2} SKIP={3} PS={4}' -f $script:Pass, $script:Fail, $script:Pending, $script:Skip, $PSVersionTable.PSVersion)
if ($script:Fail -gt 0) { exit 1 }
exit 0
