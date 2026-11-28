@echo off
rem Double-click wrapper for install.ps1. "-ExecutionPolicy Bypass" applies to
rem this one PowerShell process only; it does not change any system setting.
rem Options are passed on, for example: install.cmd -Yes -Browsers brave,edge
rem (-NoOpen, -NoWait: see install.ps1).
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -NoPause %*
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
