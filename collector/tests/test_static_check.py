"""Mutation tests for static_check.py: each injected defect MUST be detected,
and the unmodified collector MUST pass. Runs anywhere (Python 3, no PowerShell).
Usage: python -I test_static_check.py
"""
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLLECTOR = HERE.parent / 'NIKKE-B0-Collect.ps1'
CHECKER = HERE / 'static_check.py'


def run(text: str, bom: bool = True) -> int:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / 'NIKKE-B0-Collect.ps1'
        p.write_bytes((b'\xef\xbb\xbf' if bom else b'') + text.encode('utf-8'))
        return subprocess.run([sys.executable, '-I', str(CHECKER), str(p)],
                              capture_output=True, text=True).returncode


def main() -> int:
    base = COLLECTOR.read_bytes().decode('utf-8-sig')
    cases = [
        ('baseline passes', base, True, 0),
        ('undefined function (v0.2 Collect-Temp regression)',
         base.replace('        Capture-Temp $tempForUser $Alias', '        Collect-Temp $tempForUser $Alias'), True, 1),
        ('WINDIR from environment', base.replace("[IO.Path]::Combine($script:sysDir,'wevtutil.exe')",
                                                 "[IO.Path]::Combine($env:WINDIR,'System32','wevtutil.exe')"), True, 1),
        ('network cmdlet', base.replace('function Capture-Live {', 'function Capture-Live {\n    Invoke-WebRequest http://x'), True, 1),
        ('Remove-Item added', base.replace('function Capture-Live {', 'function Capture-Live {\n    Remove-Item x'), True, 1),
        ('registry write', base.replace('function Capture-Live {', "function Capture-Live {\n    $k.SetValue('a','b')"), True, 1),
        ('writable registry open', base.replace("$key=$base.OpenSubKey($KeyPath,$false)", "$key=$base.OpenSubKey($KeyPath,$true)"), True, 1),
        ('path leaked into summary', base.replace("tool_sha256=$sh;", "tool_sha256=$sh; src=$script:items;"), True, 1),
        ('env leaked into summary', base.replace("tool_sha256=$sh;", "tool_sha256=$sh; u=$env:USERNAME;"), True, 1),
        ('coverage value from variable', base.replace("$script:coverage['dns_cache']='unavailable'", "$script:coverage['dns_cache']=$Source"), True, 1),
        ('unbalanced brace', base.replace('function Capture-Live {', 'function Capture-Live {{'), True, 1),
        ('missing BOM', base, False, 1),
        ('duplicate function', base + '\nfunction Below([string]$a,[string]$b) { }\n', True, 1),
    ]
    failed = 0
    for name, text, bom, expected in cases:
        if text == base and expected == 1 and bom:
            print(f'ERROR mutation did not apply: {name}')
            failed += 1
            continue
        rc = run(text, bom)
        ok = (rc == 0) if expected == 0 else (rc != 0)
        print(f"{'PASS' if ok else 'FAIL'} {name} (exit={rc})")
        failed += 0 if ok else 1
    print(f'mutation tests: {len(cases) - failed}/{len(cases)} passed')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
