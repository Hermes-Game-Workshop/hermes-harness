@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "%~dp0Setup.ps1" -Mode Prove
if errorlevel 1 echo Setup stopped. Do not sign in to the worker account.
pause
