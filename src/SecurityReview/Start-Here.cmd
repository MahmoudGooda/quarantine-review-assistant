@echo off
REM Quarantine Review Assistant v2 - run this on the HOST PC (double-click).
REM Opens the launcher: PC readiness checks, Defender download guide, Sandbox launch.
REM -ExecutionPolicy Bypass applies to this process only; it does not change machine policy.
REM "start /min" opens PowerShell minimised, so no PowerShell window appears (the launcher hides it from the taskbar too).
setlocal
set "QRA_PS="
if /i "%QRA_USE_PS51%"=="1" goto :use51
if /i "%QRA_USE_PS51%"=="true" goto :use51
if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "QRA_PS=%ProgramFiles%\PowerShell\7\pwsh.exe"
if not defined QRA_PS if exist "%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe" set "QRA_PS=%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe"
if defined QRA_PS goto :run
:use51
if exist "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" set "QRA_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
:run
if not defined QRA_PS (
  echo No supported PowerShell engine was found. Install PowerShell 7.6 or later from the MSI.
  pause
  exit /b 1
)
start "" /min "%QRA_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\Launcher.ps1"
endlocal
