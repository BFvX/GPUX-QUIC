@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -File "%~dp0GPUX.ps1" -Action Status
if errorlevel 1 pause
