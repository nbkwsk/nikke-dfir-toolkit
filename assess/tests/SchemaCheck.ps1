#Requires -Version 5.1
<#
  Minimal JSON-schema checker for the Assess OUTPUT contract (no external package).
  Supports: $ref (#/definitions/x), type (string | array of types), enum, const, pattern,
  minimum/maximum, items, properties, required, oneOf. With -Strict, every key of an object must be
  declared in "properties" (the output is an allowlist projection, so undeclared keys are defects).
  Returns a list of violation strings ("path: problem"); empty = valid. Dot-source this file.
  Also holds the canonical-JSON / SHA-256 helpers shared by Test-Assess.ps1 (internal development test, not in the public set) and Invoke-FuzzCheck.ps1
  (PS 5.1 / 7 comparison of outputs).
#>
Set-StrictMode -Version 2.0

# Schema nodes are compiled once into ordinal dictionaries (fast, case-sensitive lookups).
function ConvertTo-SchemaCompiled {
    param($Node)
    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        $d = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
        foreach ($p in $Node.PSObject.Properties) { $d[$p.Name] = (ConvertTo-SchemaCompiled $p.Value) }
        return , $d
    }
    if (($Node -is [System.Collections.IEnumerable]) -and -not ($Node -is [string])) {
        $l = New-Object 'System.Collections.Generic.List[object]'
        foreach ($i in $Node) { $l.Add((ConvertTo-SchemaCompiled $i)) }
        return , $l.ToArray()
    }
    return $Node
}

function Get-SCProp {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.Generic.Dictionary[string, object]]) {
        $v = $null
        if ($Obj.TryGetValue($Name, [ref]$v)) { return , $v }
        return $null
    }
    $p = $Obj.PSObject.Properties[$Name]
    if (($null -ne $p) -and ($p.Name -ceq $Name)) { return , $p.Value }
    return $null
}

function Test-SCHas {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $false }
    if ($Obj -is [System.Collections.Generic.Dictionary[string, object]]) { return $Obj.ContainsKey($Name) }
    $p = $Obj.PSObject.Properties[$Name]
    return (($null -ne $p) -and ($p.Name -ceq $Name))
}

function Get-SCKind {
    param($Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string]) { return 'string' }
    if ($Value -is [bool]) { return 'boolean' }
    if (($Value -is [int]) -or ($Value -is [long]) -or ($Value -is [int16]) -or ($Value -is [byte])) { return 'integer' }
    if (($Value -is [double]) -or ($Value -is [decimal]) -or ($Value -is [single])) { return 'number' }
    if (($Value -is [System.Collections.IDictionary]) -or ($Value -is [System.Management.Automation.PSCustomObject])) { return 'object' }
    if ($Value -is [System.Collections.IEnumerable]) { return 'array' }
    return ('other:' + $Value.GetType().FullName)
}

function Get-SCKeys {
    param($Value)
    if ($Value -is [System.Collections.IDictionary]) { return , @($Value.Keys | ForEach-Object { [string]$_ }) }
    return , @($Value.PSObject.Properties | ForEach-Object { $_.Name })
}

function Get-SCValue {
    param($Value, [string]$Key)
    if ($Value -is [System.Collections.IDictionary]) { return , $Value[$Key] }
    return , $Value.PSObject.Properties[$Key].Value
}

function Test-SchemaValue {
    param($Value, $Node, $Root, [string]$Path = '$', [switch]$Strict)
    $errs = New-Object 'System.Collections.Generic.List[string]'
    if ($null -eq $Node) { return , $errs }
    $ref = Get-SCProp $Node '$ref'
    if ($null -ne $ref) {
        $name = ([string]$ref) -replace '^#/definitions/', ''
        $def = Get-SCProp (Get-SCProp $Root 'definitions') $name
        if ($null -eq $def) { $errs.Add("${Path}: unresolved ref $ref"); return , $errs }
        foreach ($e in (Test-SchemaValue $Value $def $Root $Path -Strict:$Strict)) { $errs.Add($e) }
        return , $errs
    }
    $oneOf = Get-SCProp $Node 'oneOf'
    if ($null -ne $oneOf) {
        $ok = 0
        foreach ($alt in $oneOf) { if ((Test-SchemaValue $Value $alt $Root $Path -Strict:$Strict).Count -eq 0) { $ok++ } }
        if ($ok -ne 1) { $errs.Add("${Path}: oneOf matched $ok alternatives") }
        return , $errs
    }
    $kind = Get-SCKind $Value
    if (Test-SCHas $Node 'const') {
        $c = Get-SCProp $Node 'const'
        if (-not (($kind -eq 'string') -and ($Value -ceq $c))) { $errs.Add("${Path}: const mismatch") }
    }
    $type = Get-SCProp $Node 'type'
    if ($null -ne $type) {
        $types = @($type)
        $match = ($types -ccontains $kind) -or (($kind -eq 'integer') -and ($types -ccontains 'number'))
        if (-not $match) { $errs.Add("${Path}: type $kind not in [$($types -join ',')]"); return , $errs }
    }
    $enum = Get-SCProp $Node 'enum'
    if (($null -ne $enum) -and (-not (($kind -eq 'string') -and (@($enum) -ccontains $Value)))) { $errs.Add("${Path}: value not in enum") }
    $pattern = Get-SCProp $Node 'pattern'
    if (($null -ne $pattern) -and ($kind -eq 'string') -and (-not ($Value -cmatch $pattern))) { $errs.Add("${Path}: pattern mismatch") }
    $min = Get-SCProp $Node 'minimum'; $max = Get-SCProp $Node 'maximum'
    if (($null -ne $min) -and (@('integer', 'number') -contains $kind) -and ($Value -lt $min)) { $errs.Add("${Path}: below minimum") }
    if (($null -ne $max) -and (@('integer', 'number') -contains $kind) -and ($Value -gt $max)) { $errs.Add("${Path}: above maximum") }
    if ($kind -eq 'array') {
        $items = Get-SCProp $Node 'items'
        $i = 0
        foreach ($v in $Value) {
            foreach ($e in (Test-SchemaValue $v $items $Root "$Path[$i]" -Strict:$Strict)) { $errs.Add($e) }
            $i++
        }
    }
    if ($kind -eq 'object') {
        $props = Get-SCProp $Node 'properties'
        $keys = Get-SCKeys $Value
        $req = Get-SCProp $Node 'required'
        foreach ($r in $req) {
            if (($null -ne $r) -and (-not ($keys -ccontains $r))) { $errs.Add("${Path}: missing required '$r'") }
        }
        foreach ($k in $keys) {
            $pn = $null
            if ($null -ne $props) { $pn = Get-SCProp $props $k }
            if ($null -eq $pn) {
                if ($Strict) { $errs.Add("${Path}: undeclared key '$k'") }
                continue
            }
            foreach ($e in (Test-SchemaValue (Get-SCValue $Value $k) $pn $Root "$Path.$k" -Strict:$Strict)) { $errs.Add($e) }
        }
    }
    return , $errs
}

# Canonical JSON (fixed key order as produced, ASCII escapes) for cross-version digests.
function ConvertTo-CanonicalJson {
    param($O)
    if ($null -eq $O) { return 'null' }
    if ($O -is [bool]) { if ($O) { return 'true' } else { return 'false' } }
    if (($O -is [int]) -or ($O -is [long])) { return ([string]$O) }
    if ($O -is [string]) {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $O.ToCharArray()) {
            $c = [int]$ch
            if ($ch -eq '"') { [void]$sb.Append('\"') }
            elseif ($ch -eq '\') { [void]$sb.Append('\\') }
            elseif (($c -lt 0x20) -or ($c -gt 0x7E)) { [void]$sb.Append(('\u{0:x4}' -f $c)) }
            else { [void]$sb.Append($ch) }
        }
        [void]$sb.Append('"')
        return $sb.ToString()
    }
    if ($O -is [System.Collections.IDictionary]) {
        $parts = New-Object 'System.Collections.Generic.List[string]'
        foreach ($k in @($O.Keys)) { $parts.Add((ConvertTo-CanonicalJson ([string]$k)) + ':' + (ConvertTo-CanonicalJson $O[$k])) }
        return '{' + ($parts.ToArray() -join ',') + '}'
    }
    if ($O -is [System.Collections.IEnumerable]) {
        $parts = New-Object 'System.Collections.Generic.List[string]'
        foreach ($i in $O) { $parts.Add((ConvertTo-CanonicalJson $i)) }
        return '[' + ($parts.ToArray() -join ',') + ']'
    }
    throw "canonical: unsupported type $($O.GetType().FullName)"
}
function Get-Sha256Hex {
    param([string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
    return (($h | ForEach-Object { $_.ToString('x2') }) -join '')
}
