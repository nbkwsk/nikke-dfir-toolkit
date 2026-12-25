@echo off
rem NIKKE DFIR Toolkit v1.0 RC1 - simple GUI starter (unofficial tool). The CLI starter is the other .cmd in the tool folder.
rem Starts Start-NikkeDfirGui.ps1 only. EXECUTION POLICY (EP-GUI, valid only after its approval): -ExecutionPolicy Bypass
rem for this one PowerShell process (Process scope; its child processes inherit it through PSExecutionPolicyPreference).
rem A policy set by Group Policy still applies and is not worked around; nothing is saved; no mark is removed.
rem -NonInteractive: a policy prompt ends the start with an error instead of waiting in the hidden window.
rem No setting of this PC is changed, no mark is removed, no elevation; Group Policy, AppLocker / WDAC and security
rem products are not worked around (the only exception is the process-only policy above).
rem Placement: <kit>\gui\ (no launcher change needed), or the kit top level only after KitTopAllowed lists this file.
rem Exit code: 0 = GUI closed; 12 = GUI refused this environment (message shown); other = GUI could not run: a visible
rem window shows assets\start_failed_ja.txt (UTF-8, code page 65001) or an English fallback. These are the codes of this
rem starter and the GUI process only; the launcher result is shown on the GUI screen and is never passed on here.
setlocal EnableExtensions DisableDelayedExpansion
set "DFIRDIR=%~dp0"
set "GUIPS1="
if exist "%DFIRDIR%gui\Start-NikkeDfirGui.ps1" set "GUIPS1=%DFIRDIR%gui\Start-NikkeDfirGui.ps1"
rem Placement in <kit>\gui\: the GUI next to this file, and the launcher one folder up.
if not defined GUIPS1 if exist "%DFIRDIR%Start-NikkeDfirGui.ps1" if exist "%DFIRDIR%..\Start-NikkeDfir.ps1" set "GUIPS1=%DFIRDIR%Start-NikkeDfirGui.ps1"
if not defined GUIPS1 goto notextracted
for %%I in ("%GUIPS1%") do set "GUIDIR=%%~dpI"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%GUIPS1%"
set "RC=%errorlevel%"
if "%RC%"=="0" exit /b 0
if "%RC%"=="12" exit /b 12
if not exist "%GUIDIR%assets\start_failed_ja.txt" goto englishmsg
rem Reset ERRORLEVEL first: START does not clear it on success, so only a failed START reaches the English fallback.
(call )
start "NIKKE DFIR Toolkit v1.0 RC1" /d "%GUIDIR%assets" "%SystemRoot%\System32\cmd.exe" /d /c "chcp 65001 >nul & type start_failed_ja.txt & echo  (support: %RC%) & echo. & pause"
if errorlevel 1 goto englishmsg
exit /b %RC%
:englishmsg
start "NIKKE DFIR Toolkit v1.0 RC1" "%SystemRoot%\System32\cmd.exe" /d /c "echo. & echo  The GUI could not start on this PC. & echo  Start the tool with the CLI starter NIKKE_DFIR...cmd in the tool folder instead, not the GUI starter. & echo  (support: %RC%) & echo. & pause"
exit /b %RC%
:notextracted
echo.
echo  ERROR: Start-NikkeDfirGui.ps1 not found. Extract ALL files from the ZIP first, then start again.
echo.
pause
exit /b 2
