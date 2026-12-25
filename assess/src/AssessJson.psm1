#Requires -Version 5.1
<#
  JSON reader for Assess input (adversarial review ADV-09). Pure: string in, object out. No file,
  registry, network, process or environment access.

  Why: the default ConvertFrom-Json silently turns some strings into [DateTime]:
    - Windows PowerShell 5.1 (JavaScriptSerializer): "\/Date(ms)\/"
    - PowerShell 7 (Newtonsoft): ISO-8601 strings and MS dates
  The engine accepts a UTC [DateTime] (for direct object callers), so such coercion would let a
  non-canonical time bypass the strict "yyyy-MM-ddTHH:mm:ss(.f)Z" string rule, and PS 5.1 and 7
  could disagree on which strings are dates. This reader keeps every date-like value as the
  original string, so the engine applies one rule on both versions.

    - PS 7.5+ : ConvertFrom-Json -DateKind String -NoEnumerate (CC-04: without -NoEnumerate PS 7 unwraps a
                one-element root array to its element and turns [] into $null, so '[{...}]' was accepted on
                PS 7 but rejected as INPUT_NOT_OBJECT on PS 5.1. The root value is now returned unchanged.)
    - PS 5.1  : "\/" escapes (only ever needed to write "/") are rewritten to "/" before parsing,
                so JavaScriptSerializer never sees the "\/Date(...)\/" trigger. A backslash that is
                itself escaped ("\\/") is preserved.
    - PS 6.0-7.4 (no -DateKind): not supported -> throws ASSESS_JSON_DATEKIND_UNSUPPORTED.

  Throws only fixed codes (ASSESS_JSON_EMPTY, ASSESS_JSON_INVALID, ASSESS_JSON_DATEKIND_UNSUPPORTED);
  parser messages, which can quote the input, are never propagated.
#>
Set-StrictMode -Version 2.0

function ConvertFrom-NikkeAssessJson {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [AllowNull()] [string]$Json)
    if ([string]::IsNullOrWhiteSpace($Json)) { throw 'ASSESS_JSON_EMPTY' }
    $useDateKind = $false
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $cfParams = (Get-Command ConvertFrom-Json).Parameters
        if (-not ($cfParams.ContainsKey('DateKind') -and $cfParams.ContainsKey('NoEnumerate'))) { throw 'ASSESS_JSON_DATEKIND_UNSUPPORTED' }
        $useDateKind = $true
    }
    try {
        if ($useDateKind) {
            $o = ConvertFrom-Json -InputObject $Json -DateKind String -NoEnumerate
        }
        else {
            # An even run of backslashes (escaped backslashes) followed by "\/" -> keep the run, drop
            # the escape of "/". Valid JSON only allows "\/" inside strings, so this is lossless.
            $neutral = [regex]::Replace($Json, '(?<!\\)((?:\\\\)*)\\/', '$1/')
            $o = ConvertFrom-Json -InputObject $neutral
        }
    }
    catch { throw 'ASSESS_JSON_INVALID' }
    return , $o
}

Export-ModuleMember -Function ConvertFrom-NikkeAssessJson
