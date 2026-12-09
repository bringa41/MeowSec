@echo off
setlocal
title MeowSec 98 — Windows Desktop App Installer
echo ============================================================
echo   MeowSec 98 — Installing Standalone Windows Desktop App
echo ============================================================
echo.

where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js is required to build from source.
  echo Download Node.js LTS from https://nodejs.org/ or grab the
  echo pre-built MeowSec-98-Windows-x64.zip from GitHub Releases.
  pause
  exit /b 1
)

cd /d "%~dp0ui"

echo [1/4] Installing UI & Electron dependencies...
call npm install
if errorlevel 1 (
  echo [ERROR] npm install failed.
  pause
  exit /b 1
)

if not exist "node_modules\electron\dist\electron.exe" (
  echo [2/4] Downloading Electron Windows desktop runtime...
  node node_modules\electron\install.js
  if errorlevel 1 (
    echo [ERROR] Failed to download Electron runtime.
    pause
    exit /b 1
  )
)

echo [3/4] Packaging standalone MeowSec.exe desktop app...
call npm run desktop:package
if errorlevel 1 (
  echo [ERROR] Packaging MeowSec.exe failed.
  pause
  exit /b 1
)

set "APP_EXE=%~dp0MeowSec-App\MeowSec.exe"
set "APP_ICO=%~dp0MeowSec-App\resources\app\electron\icon.ico"

if not exist "%APP_EXE%" (
  echo [ERROR] MeowSec.exe was not found at "%APP_EXE%".
  pause
  exit /b 1
)

echo [4/4] Adding MeowSec 98 to Desktop and Start Menu...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; " ^
  "foreach ($p in @((Join-Path ([Environment]::GetFolderPath('Desktop')) 'MeowSec 98.lnk'), (Join-Path ([Environment]::GetFolderPath('Programs')) 'MeowSec 98.lnk'))) { " ^
  "  $l = $ws.CreateShortcut($p); " ^
  "  $l.TargetPath = '%APP_EXE%'; " ^
  "  $l.WorkingDirectory = Split-Path '%APP_EXE%'; " ^
  "  $l.IconLocation = '%APP_ICO%'; " ^
  "  $l.Description = 'MeowSec 98 - Digital Forensics Desktop App'; " ^
  "  $l.Save(); " ^
  "}"

echo.
echo [DONE] MeowSec 98 is installed on your PC! Launching now...
start "" "%APP_EXE%"
exit /b 0
