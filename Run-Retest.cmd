@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "%~dp0Retest.ps1"
set "proofResult=%errorlevel%"
if not "%proofResult%"=="0" echo Test failed or incomplete. Do not rerun. Keep the evidence.
pause
exit /b %proofResult%
