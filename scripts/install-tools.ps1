<#
.SYNOPSIS
    Installs the optional external tools ExifTool and YARA.

.DESCRIPTION
    Both tools are OPTIONAL. MeowSec works without them and reports their
    absence honestly. This script downloads the official Windows binaries and
    puts them into the 'tools' folder next to meowsec.exe, which the runtime
    searches in addition to PATH.

    The script needs internet access. It was NOT executed on the build
    machine (the build environment has no network access), so the download
    URLs must be verified by the first user who runs it.

.PARAMETER ExifToolVersion
    Version of ExifTool for Windows, e.g. '13.03'.

.PARAMETER YaraVersion
    Version of the YARA Windows binaries, e.g. '4.5.2'.

.EXAMPLE
    .\scripts\install-tools.ps1
#>
[CmdletBinding()]
param(
    [string]$ExifToolVersion = '13.03',
    [string]$YaraVersion = '4.5.2'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$tools = Join-Path $root 'tools'
New-Item -ItemType Directory -Force -Path $tools | Out-Null

function Get-Archive {
    param([string]$Url, [string]$Destination)
    Write-Host "Downloading $Url" -ForegroundColor Cyan
    $archive = Join-Path $env:TEMP ([System.IO.Path]::GetFileName($Destination))
    Invoke-WebRequest -Uri $Url -OutFile $archive
    Expand-Archive -Path $archive -DestinationPath $Destination -Force
    Remove-Item $archive -Force
}

# --- ExifTool -------------------------------------------------------------
$exifUrl = "https://exiftool.org/ExifTool-$ExifToolVersion_64.zip"
$exifDir = Join-Path $tools 'exiftool'
Get-Archive -Url $exifUrl -Destination $exifDir
$exifExe = Get-ChildItem -Path $exifDir -Filter 'exiftool.exe' -Recurse | Select-Object -First 1
if ($null -eq $exifExe) {
    throw "exiftool.exe was not found inside the extracted archive"
}
Write-Host "ExifTool installed: $($exifExe.FullName)" -ForegroundColor Green

# --- YARA -----------------------------------------------------------------
$yaraUrl = "https://github.com/VirusTotal/yara/releases/download/v$YaraVersion/yara-v$YaraVersion-win64.zip"
$yaraDir = Join-Path $tools 'yara'
Get-Archive -Url $yaraUrl -Destination $yaraDir
$yaraExe = Get-ChildItem -Path $yaraDir -Filter 'yara64.exe' -Recurse | Select-Object -First 1
if ($null -eq $yaraExe) {
    throw "yara64.exe was not found inside the extracted archive"
}
Write-Host "YARA installed: $($yaraExe.FullName)" -ForegroundColor Green

Write-Host ""
Write-Host "The runtime finds the tools next to meowsec.exe (tools folder) or via PATH." -ForegroundColor Cyan
Write-Host "Verify with: meowsec.exe deps"
