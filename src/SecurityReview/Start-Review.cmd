@echo off
REM Fallback: run INSIDE Windows Sandbox only, if the review window did not open by itself.
REM Shows a console so any error is visible.
setlocal
set "QRA_PS="
if /i "%QRA_USE_PS51%"=="1" goto :use51
if /i "%QRA_USE_PS51%"=="true" goto :use51
if exist "C:\Pwsh\pwsh.exe" set "QRA_PS=C:\Pwsh\pwsh.exe"
if not defined QRA_PS if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "QRA_PS=%ProgramFiles%\PowerShell\7\pwsh.exe"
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
"%QRA_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\QuarantineReview.ps1"
if errorlevel 1 pause
endlocal
