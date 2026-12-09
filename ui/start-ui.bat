@echo off
setlocal
set "APP_EXE=%~dp0..\MeowSec-App\MeowSec.exe"
if exist "%APP_EXE%" (
  start "" "%APP_EXE%"
  exit /b 0
)
set "ALT_EXE=%~dp0..\..\MeowSec-App\MeowSec.exe"
if exist "%ALT_EXE%" (
  start "" "%ALT_EXE%"
  exit /b 0
)
cd /d "%~dp0"
npx electron .
