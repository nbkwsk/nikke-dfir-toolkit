"""Static safety/consistency checks for NIKKE-B0-Collect.ps1 (non-executing).

This is NOT a PowerShell parser and does NOT replace
[System.Management.Automation.Language.Parser]::ParseFile on Windows PowerShell 5.1.
It catches a class of defects that need no PowerShell runtime:
  * calls to functions that are not defined and are not known cmdlets
  * duplicate function definitions
  * unbalanced (), {}, [] outside strings/comments
  * use of environment variables for trusted system paths (hijackable)
  * forbidden commands (network, process start, AV/registry/event-log mutation)
Usage: python -I static_check.py <path-to-ps1>
"""
import re
import sys
from pathlib import Path

KNOWN_CMDLETS = {
    'Set-StrictMode', 'Add-Issue', 'ConvertTo-Json', 'Select-Object', 'Write-Host', 'Write-Warning',
    'New-Object', 'Out-Null', 'Get-WinEvent', 'Get-CimInstance', 'Get-DnsClientCache',
    'Get-NetTCPConnection', 'Get-NetUDPEndpoint', 'Get-ScheduledTask', 'Get-Command', 'Get-Module',
    'Where-Object', 'ForEach-Object', 'Sort-Object',
}
FORBIDDEN = [
    r'\bInvoke-WebRequest\b', r'\bInvoke-RestMethod\b', r'\bResolve-DnsName\b', r'\bTest-Connection\b',
    r'\bNew-PSSession\b', r'\bEnter-PSSession\b', r'\bInvoke-Command\b', r'\bStart-Process\b',
    r'\bInvoke-Expression\b', r'\biex\b', r'\brundll32\b', r'\bregsvr32\b', r'\bmshta\b',
    r'\bSet-MpPreference\b', r'\bAdd-MpPreference\b', r'\bStop-Service\b', r'\bDisable-ScheduledTask\b',
    r'\bClear-EventLog\b', r'\bwevtutil\s+cl\b', r'\bSet-ItemProperty\b', r'\bNew-ItemProperty\b',
    r'\bRemove-Item\b', r'\bRemove-ItemProperty\b', r'\bSet-ExecutionPolicy\b', r'\bvssadmin\b',
    r'\bStop-Process\b', r'\bOpenSubKey\([^)]*\$true', r'\bCreateSubKey\b', r'\bSetValue\(',
    r'\bDeleteSubKey', r'\bDeleteValue\(',
]
UNTRUSTED_SYSTEM_ENV = [r'\$env:WINDIR\b', r'\$env:SystemRoot\b', r'\$env:ProgramFiles\b',
                        r'\$\{env:ProgramFiles\(x86\)\}', r'\$env:SystemDrive\b', r'\$env:ComSpec\b']


def strip_code(src: str) -> str:
    """Replace string literal contents and comments with spaces, keep newlines/positions."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith('<#', i):
            j = src.find('#>', i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r'[^\n]', ' ', src[i:j])); i = j; continue
        if c == '#':
            j = src.find('\n', i)
            j = n if j < 0 else j
            out.append(' ' * (j - i)); i = j; continue
        if src.startswith("@'", i) or src.startswith('@"', i):
            q = src[i + 1]
            j = src.find('\n' + q + '@', i + 2)
            j = n if j < 0 else j + 3
            out.append(re.sub(r'[^\n]', ' ', src[i:j])); i = j; continue
        if c == "'":
            j = i + 1
            while j < n:
                if src[j] == "'" and j + 1 < n and src[j + 1] == "'":
                    j += 2; continue
                if src[j] == "'":
                    break
                j += 1
            out.append("'" + re.sub(r'[^\n]', ' ', src[i + 1:j]) + "'"); i = j + 1; continue
        if c == '"':
            j = i + 1
            while j < n:
                if src[j] == '`':
                    j += 2; continue
                if src[j] == '"':
                    break
                j += 1
            out.append('"' + re.sub(r'[^\n]', ' ', src[i + 1:j]) + '"'); i = j + 1; continue
        out.append(c); i += 1
    return ''.join(out)


def check(path: Path, balance_only: bool = False) -> int:
    raw = path.read_bytes()
    src = raw.decode('utf-8-sig')
    code = strip_code(src)
    failures = []

    if not raw.startswith(b'\xef\xbb\xbf'):
        failures.append('file is not UTF-8 with BOM (Windows PowerShell 5.1 would read it as ANSI)')

    # balance
    pairs = {'(': ')', '{': '}', '[': ']'}
    stack = []
    for lineno, line in enumerate(code.split('\n'), 1):
        for ch in line:
            if ch in pairs:
                stack.append((ch, lineno))
            elif ch in pairs.values():
                if not stack or pairs[stack[-1][0]] != ch:
                    failures.append(f'unbalanced {ch!r} at line {lineno}')
                    stack = []
                    break
                stack.pop()
    for ch, lineno in stack:
        failures.append(f'unclosed {ch!r} opened at line {lineno}')

    if balance_only:
        print(f'file: {path.name}  (balance/BOM only)')
        for f in failures:
            print('FAIL', f)
        print(f'RESULT: {len(failures)} problem(s)')
        return 1 if failures else 0

    defined = re.findall(r'(?im)^\s*function\s+([A-Za-z][\w-]*)', code)
    dups = sorted({d for d in defined if defined.count(d) > 1})
    for d in dups:
        failures.append(f'duplicate function definition: {d}')
    defined_set = set(defined)

    # command-position names: Verb-Noun tokens not preceded by '$', '.', or '-' and not inside [type]
    calls = {}
    for lineno, line in enumerate(code.split('\n'), 1):
        for m in re.finditer(r'(?<![\w$.\-\\:])([A-Z][a-zA-Z]+-[A-Z][A-Za-z0-9]+)\b', line):
            name = m.group(1)
            calls.setdefault(name, lineno)
    for name, lineno in sorted(calls.items(), key=lambda kv: kv[1]):
        if name in defined_set or name in KNOWN_CMDLETS:
            continue
        failures.append(f'call to undefined function/unknown command: {name} (first at line {lineno})')

    for pat in FORBIDDEN:
        for m in re.finditer(pat, code, flags=re.I):
            line = code[:m.start()].count('\n') + 1
            failures.append(f'forbidden pattern {pat} at line {line}')
    for pat in UNTRUSTED_SYSTEM_ENV:
        for m in re.finditer(pat, src, flags=re.I):
            line = src[:m.start()].count('\n') + 1
            failures.append(f'trusted system path taken from environment ({pat}) at line {line}')

    # SUMMARY_SAFE_TO_SHARE privacy: the summary block may only use counters/booleans/fixed strings.
    m = re.search(r'\$summary=\[ordered\]@\{(.*?)\n\s*\}\n', src, flags=re.S)
    if not m:
        failures.append('summary block not found')
    else:
        block = m.group(1)
        for bad in [r'\$env:', r'\$script:items', r'\$script:issues(?!\.Count)', r'\$script:profileRows',
                    r'\.Exception', r'\$Source', r'\$_\b', r'\$dest', r'\$caseRoot', r'\$script:caseRoot',
                    r'\$LauncherDir', r'\$DestinationRoot', r'\$ExistingSrumCopy', r'GetCurrent\(']:
            if re.search(bad, block):
                failures.append(f'summary block references a potentially identifying value: {bad}')
    # coverage values must be literal strings (or if-expressions choosing literal strings)
    for mm in re.finditer(r"\$script:coverage\[[^\]]+\]\s*=\s*(.+)", src):
        rhs = mm.group(1).strip()
        line = src[:mm.start()].count('\n') + 1
        if rhs.startswith("'"):
            continue  # a single-quoted literal cannot interpolate; trailing statements are irrelevant
        if not rhs.startswith('if('):
            failures.append(f'coverage value is not a fixed string at line {line}: {rhs[:60]}')
            continue
        # if-expression: every chosen value (inside {...}) must be a single-quoted literal
        for v in re.findall(r"\{([^}]*)\}", rhs):
            if not re.fullmatch(r"\s*'[^']*'\s*", v):
                failures.append(f'coverage value interpolates a variable at line {line}: {v[:40]}')
    # coverage keys may only be built from fixed strings and safe aliases (no paths)
    for mm in re.finditer(r"\$script:coverage\[([^\]]+)\]", src):
        key = mm.group(1)
        line = src[:mm.start()].count('\n') + 1
        for bad in ['$Source', '$Root', '$root', '$path', '$TempPath', '$LocalAppData', '$Local', '$Roaming', '$base', '$dir']:
            if re.search(re.escape(bad) + r'\b', key):
                failures.append(f'coverage key built from a path variable ({bad}) at line {line}')

    print(f'file: {path.name}  functions defined: {len(defined_set)}')
    if failures:
        for f in failures:
            print('FAIL', f)
        print(f'RESULT: {len(failures)} problem(s)')
        return 1
    print('RESULT: 0 problems (static only; Windows PowerShell 5.1 parse/runtime still required)')
    return 0


if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    sys.exit(check(Path(args[0]), balance_only='--balance-only' in sys.argv))
