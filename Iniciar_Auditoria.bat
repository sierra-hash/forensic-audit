@echo off
setlocal
powershell.exe -NoLogo -NoProfile -File "%~dp0Auditoria.ps1"
echo.
pause
