@echo off
rem Double-click wrapper for uninstall.ps1. "uninstall.cmd /purge" (or --purge)
rem also removes account state, device keys and Credential Manager entries;
rem "/yes" (or --yes) skips the confirmation.
rem "-ExecutionPolicy Bypass" applies to this one PowerShell process only.
setlocal
set "PURGE="
set "YES="
for %%A in (%*) do (
  if /i "%%~A"=="/purge" set "PURGE=-Purge"
  if /i "%%~A"=="--purge" set "PURGE=-Purge"
  if /i "%%~A"=="-purge" set "PURGE=-Purge"
  if /i "%%~A"=="/yes" set "YES=-Yes"
  if /i "%%~A"=="--yes" set "YES=-Yes"
  if /i "%%~A"=="-yes" set "YES=-Yes"
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" -NoPause %PURGE% %YES%
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
