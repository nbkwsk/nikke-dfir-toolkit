"""Non-executing source policy checks. This is NOT a PowerShell parser or Windows test.
Run as `python VERIFY_STATIC.py` before Windows-specific validation.
"""
from pathlib import Path
import re

root=Path(__file__).resolve().parent
p=root/'NIKKE-B0-Collect.ps1'
raw=p.read_bytes()
s=raw.decode('utf-8-sig')
checks={
 'UTF8_BOM_PowerShell_5_1':raw.startswith(b'\xef\xbb\xbf'),
 'Requires_5_1':'#requires -Version 5.1' in s,
 'No_Network_Cmdlets':not re.search(r'(?i)\b(?:Invoke-WebRequest|Invoke-RestMethod|Resolve-DnsName|Test-Connection|New-PSSession|Enter-PSSession|Invoke-Command)\s',s),
 'No_AV_disabling':not re.search(r'(?i)\b(?:Set-MpPreference|Add-MpPreference|Stop-Service|Disable-ScheduledTask|Clear-EventLog|wevtutil\s+cl|Set-ItemProperty)\b',s),
 'No_Malware_execution':not re.search(r'(?i)\b(?:Start-Process|Invoke-Expression|iex\s|rundll32|regsvr32|mshta)\b',s),
 'Case_ACL_protection':'SetAccessRuleProtection($true,$false)' in s,
 'Explicit_consent':'IUnderstandSensitiveData' in s,
 'Case_partial_cleanup':'partial_cleanup_failed' in s,
 'No_auto_UAC':'IncludeOtherProfiles requires running as an authorized administrator' in s,
 'Launcher_failure_reported':'NO LAUNCHER ROOT FOUND' in s,
 'Chrome_targeted_capture':'PlatformExperienceHelper' in s and 'platform_experience_helper.dll' in s,
 'Raw_events_export':'Run-WevtutilExport' in s and "'System','Application'" in s,
 'Other_profile_opt_in':'IncludeOtherProfiles' in s,
 'Separate_private_and_shareable':"'SUMMARY_SAFE_TO_SHARE.json'" in s and "'private'" in s,
 'USN_RAM_SRUM_limitations':'not_collected_by_design' in s,
 'No_user_broad_sync':"$dest -match '(?i)\\\\Users" in s,
}
for name,ok in checks.items():
 print(f"{'PASS' if ok else 'FAIL'} {name}")
print(f"Static checks: {sum(checks.values())}/{len(checks)} passed")
print('IMPORTANT: does not verify PowerShell parse, Windows APIs, collection safety, or forensic completeness.')
raise SystemExit(0 if all(checks.values()) else 1)
