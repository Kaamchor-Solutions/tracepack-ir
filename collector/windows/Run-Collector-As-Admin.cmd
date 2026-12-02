@echo off
setlocal
title TracePack IR Windows Collector
echo TracePack IR Windows Collector
echo.
echo Authorized collection only. This tool does not clean malware.
echo It writes evidence only to the output path you provide.
echo.
net session >nul 2>&1
if not "%errorlevel%"=="0" (
  echo WARNING: This console does not appear to be elevated. Collection will continue, but some evidence may be unavailable.
  echo Close this window and choose "Run as administrator" for best results.
  echo.
)
set /p CASEID=Enter case ID: 
set /p OUTROOT=Enter evidence output root path: 
if "%CASEID%"=="" (
  echo Case ID is required.
  exit /b 2
)
if "%OUTROOT%"=="" (
  echo Output path is required.
  exit /b 2
)
set PROFILE=%~dp0collection_profile.standard.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0collect_windows.ps1" -CaseId "%CASEID%" -OutputRoot "%OUTROOT%" -Profile "%PROFILE%"
set EXITCODE=%errorlevel%
echo.
echo Collector exit code: %EXITCODE%
pause
exit /b %EXITCODE%
