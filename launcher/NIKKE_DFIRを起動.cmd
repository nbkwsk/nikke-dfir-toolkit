@echo off
rem NIKKE DFIR Toolkit - integrated starter for general users (integrated launcher v1.0 RC1 PREVIEW (REVIEW-ONLY candidate), base L4).
rem This file only starts the guide script (Start-NikkeDfir.ps1). It does not collect or analyse anything itself.
rem EP-B1-R1 (owner exception 2026-11-23): execution policy Bypass for this PowerShell process (and the PowerShell
rem processes it starts) only; no setting of this PC is changed or saved, no elevation. Group Policy,
rem AppLocker / WDAC and security products are not changed or worked around.
rem Exit code: 0 = ended normally or cancelled by the user; 10 = collection interrupted/failed; 11 = stopped before
rem collection; 12 = environment/kit check stopped; 13 = guide error; 20 = automatic analysis not allowed;
rem 21 = analysis failed; 30/31 = SRUM not started / not confirmed; 1/2 = guide not started.
rem PM-K-001 (K-P05): a negative code (PowerShell host failure, abnormal end) is never passed on as 0: it is shown and reported as 1.
rem PM-EI-GUI-UX-002 (gui-v1): started by the GUI with exactly ONE argument, the fixed token --gui-v1, the guide runs in its GUI mode:
rem the same process-only policy as above (EP-B1-R1, not widened), -NonInteractive (no console input can ever be waited for), no pause and
rem nothing written to stdout by this file (the GUI reads the guide's protocol lines there). Any other argument: the normal console start.
setlocal
title NIKKE DFIR Toolkit
set "DFIRDIR=%~dp0"
set "DFIRGUI="
if "%~1"=="--gui-v1" if "%~2"=="" set "DFIRGUI=1"
if not exist "%DFIRDIR%Start-NikkeDfir.ps1" goto notextracted
if not exist "%DFIRDIR%NIKKE-B0-Collect.ps1" goto notextracted
if not exist "%DFIRDIR%core\Invoke-NikkeCore.ps1" goto notextracted
if defined DFIRGUI goto guimode
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%DFIRDIR%Start-NikkeDfir.ps1"
if errorlevel 10 goto guideresult
if errorlevel 1 goto failed
if not errorlevel 0 goto failed
exit /b 0
:guideresult
rem The guide has already shown the result in Japanese; pass its exit code on.
exit /b %errorlevel%
:guimode
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%DFIRDIR%Start-NikkeDfir.ps1" -GuiProtocol 1
exit /b %errorlevel%
:notextracted
if defined DFIRGUI exit /b 2
echo.
echo  ERROR: Start-NikkeDfir.ps1 / NIKKE-B0-Collect.ps1 / core\Invoke-NikkeCore.ps1 not found next to this file.
echo  Extract ALL files from the ZIP first (right-click the ZIP - Extract All), then start again.
echo  See README_FIRST_JA.txt.
echo.
pause
exit /b 2
:failed
echo.
echo  The guide ended with an error (code %errorlevel%).
echo  If no Japanese message was shown above, PowerShell may have been blocked by a policy or a
echo  security product of this PC. This tool does not work around such protection.
echo  See README_FIRST_JA.txt (section: if the tool does not start).
echo.
pause
exit /b 1
