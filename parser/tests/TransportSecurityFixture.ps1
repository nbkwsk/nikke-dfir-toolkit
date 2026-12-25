#Requires -Version 5.1
<#
  Synthetic TransportSecurity JSON for Test-TransportSecurity.ps1 (P3). In-memory text/bytes only; nothing is written.
  Ported from the B5 v0.1.2 fixture (HstsFixture.ps1) without its case-folder builder. INDEPENDENT of the module:
  IOC keys are the design v1.3.1 A09a published vectors typed from the design text; other keys are deterministic
  random bytes (non-IOC). Shapes follow the Chromium persister reference; not claimed to be the launcher's real format.
#>
Set-StrictMode -Version 2.0

$script:TsFxIoc = @{
    com       = 'JeFWywdZy+3jPC93e3P7ACdJ8liQHB7rH+9VHn7kswg='   # insightjs.com
    analytics = 'wxL1BeG57AG6frvPqS7txqpE3NyN0/fSUZHCbEn9NSw='   # analytics.insightjs.com
    org       = '+EQMCXxbp1N4L3mxYGR66hSUD0cvdir6DDtJBLH3wPk='   # insightjs.org
}

function Get-TsFxRandomKey {
    param([int]$Seed)
    $r = New-Object Random($Seed); $b = New-Object byte[] 32; $r.NextBytes($b)
    return [Convert]::ToBase64String($b)
}
function Get-TsFxNonCanonical {
    <# same 32 bytes, different text: flip the lowest unused bit of the last data character #>
    param([string]$B64)
    $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    $idx = $alpha.IndexOf($B64[42])
    return $B64.Substring(0, 42) + $alpha[$idx -bxor 1] + $B64.Substring(43)
}
function New-TsFxEntry {
    <# raw-token entry; pass $null to omit a field; -Extra adds raw "name":token pairs #>
    param($HostTok = $null, $Inc = 'false', $Obs = '1700000000.5', $Exp = '1900000000.25', $Mode = '"force-https"', [string[]]$Extra = @())
    $p = New-Object 'System.Collections.Generic.List[string]'
    if ($null -ne $Exp) { $p.Add('"expiry":' + $Exp) }
    if ($null -ne $HostTok) { $p.Add('"host":' + $HostTok) }
    if ($null -ne $Mode) { $p.Add('"mode":' + $Mode) }
    if ($null -ne $Inc) { $p.Add('"sts_include_subdomains":' + $Inc) }
    if ($null -ne $Obs) { $p.Add('"sts_observed":' + $Obs) }
    foreach ($x in $Extra) { $p.Add($x) }
    return '{' + ($p -join ',') + '}'
}
function Get-TsFxQ { param([string]$S) return '"' + $S + '"' }
function New-TsFxV2 { param([string[]]$Entries = @(), [string]$Before = '', [string]$After = '') return '{' + $Before + '"sts":[' + ($Entries -join ',') + '],"version":2' + $After + '}' }
function New-TsFxLegacy {
    param([string[]]$Keys)
    $p = foreach ($k in $Keys) { '"' + $k + '":{"expiry":1900000000.0,"mode":"strict","sts_include_subdomains":false,"sts_observed":1700000000.0}' }
    return '{' + (@($p) -join ',') + '}'
}
function ConvertTo-TsFxBytes { param([string]$S) return , ((New-Object Text.UTF8Encoding($false)).GetBytes($S)) }
