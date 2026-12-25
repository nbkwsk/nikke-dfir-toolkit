#Requires -Version 5.1
<#
  Report file output (RPT-R03). Used only by report/Invoke-Report.ps1.

  Save-NikkeReportFile -Path <full local .md path> -Text <markdown>
    -> 'OK' | 'REPORT_CLI_OUTPUT_EXISTS' | 'REPORT_CLI_OUTPUT_WRITE_FAILED'   (fixed codes, never throws)

  Procedure (never overwrites, never touches any file it did not create in this call):
    1. Refuse when the final path already exists.
    2. Create a NEW temporary file in the same folder: "<name>.<random 12 hex>.partial" (FileMode.CreateNew), so it
       can never be an existing file and never ends in ".md".
    3. Write UTF-8 BOM + text, flush to disk (Flush(true)), close.
    4. Rename the temporary file to the final name with File.Move, which fails instead of overwriting when the
       final name appeared in the meantime.
    5. On any failure after step 2, delete only that temporary file (created by this call, random name).
  A crash between 2 and 4 can leave a ".partial" file. It is not a ".md" file, and a truncated text also lacks the
  report's completion marker, so it is never taken for a formal report.

  The caller has already checked the path (local, no UNC / reparse point, existing folder, ".md").
#>
Set-StrictMode -Version 2.0

function Save-ROutputCore {
    # $WriteAction: { param($Stream, $Bytes) ... } (test seam for failure injection; product passes the plain writer).
    param([string]$Path, [byte[]]$Bytes, [scriptblock]$WriteAction)
    try {
        if ([System.IO.File]::Exists($Path) -or [System.IO.Directory]::Exists($Path)) { return 'REPORT_CLI_OUTPUT_EXISTS' }
        $dir = [System.IO.Path]::GetDirectoryName($Path)
        $name = [System.IO.Path]::GetFileName($Path)
        if ([string]::IsNullOrEmpty($dir) -or [string]::IsNullOrEmpty($name)) { return 'REPORT_CLI_OUTPUT_WRITE_FAILED' }
        $tmp = [System.IO.Path]::Combine($dir, ($name + '.' + [Guid]::NewGuid().ToString('N').Substring(0, 12) + '.partial'))
    }
    catch { return 'REPORT_CLI_OUTPUT_WRITE_FAILED' }

    $fs = $null
    try { $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None) }
    catch { return 'REPORT_CLI_OUTPUT_WRITE_FAILED' }   # nothing was created by this call

    $code = 'REPORT_CLI_OUTPUT_WRITE_FAILED'
    $written = $false
    try { & $WriteAction $fs $Bytes; $fs.Flush($true); $written = $true }
    catch { $written = $false }
    finally { try { $fs.Dispose() } catch { $written = $false } }

    if ($written) {
        try { [System.IO.File]::Move($tmp, $Path); return 'OK' }
        catch {
            if ([System.IO.File]::Exists($Path) -or [System.IO.Directory]::Exists($Path)) { $code = 'REPORT_CLI_OUTPUT_EXISTS' }
        }
    }
    # Clean up: only the temporary file created above (random name, CreateNew succeeded in this call).
    try { if ([System.IO.File]::Exists($tmp)) { [System.IO.File]::Delete($tmp) } } catch { }
    return $code
}

function Save-NikkeReportFile {
    param([Parameter(Mandatory = $true)] [string]$Path, [Parameter(Mandatory = $true)] [string]$Text)
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $body = $utf8.GetBytes($Text)
    $bytes = New-Object byte[] ($body.Length + 3)
    $bytes[0] = 0xEF; $bytes[1] = 0xBB; $bytes[2] = 0xBF
    [System.Array]::Copy($body, 0, $bytes, 3, $body.Length)
    return Save-ROutputCore -Path $Path -Bytes $bytes -WriteAction { param($Stream, $B) $Stream.Write($B, 0, $B.Length) }
}

Export-ModuleMember -Function Save-NikkeReportFile
