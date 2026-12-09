<#
.SYNOPSIS
    Configures and builds MeowSec (Release, x64) with the vcpkg manifest.

.DESCRIPTION
    The pinned dependencies (see vcpkg.json) are installed by the vcpkg
    toolchain. The vcpkg root is taken from the environment variable
    VCPKG_ROOT, otherwise the default location C:\vcpkg is used.

.EXAMPLE
    .\scripts\build.ps1
    .\scripts\build.ps1 -Configuration Debug
    .\scripts\build.ps1 -BuildDirectory build-x64
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [string]$BuildDirectory = 'build',

    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$buildDir = Join-Path $root $BuildDirectory

$vcpkgRoot = $env:VCPKG_ROOT
if ([string]::IsNullOrWhiteSpace($vcpkgRoot)) {
    $vcpkgRoot = 'C:\vcpkg'
}
$toolchain = Join-Path $vcpkgRoot 'scripts\buildsystems\vcpkg.cmake'
if (-not (Test-Path $toolchain)) {
    throw "the vcpkg toolchain was not found at $toolchain - set VCPKG_ROOT or install vcpkg"
}

$overlayPorts = Join-Path $root 'third_party\ports'
Write-Host "== MeowSec build ($Configuration) ==" -ForegroundColor Cyan
Write-Host "vcpkg root: $vcpkgRoot"
Write-Host "vcpkg overlay ports: $overlayPorts"

cmake -S $root -B $buildDir -G 'Visual Studio 17 2022' -A x64 "-DCMAKE_TOOLCHAIN_FILE=$toolchain" "-DVCPKG_OVERLAY_PORTS=$overlayPorts"
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed with exit code $LASTEXITCODE" }

cmake --build $buildDir --config $Configuration
if ($LASTEXITCODE -ne 0) { throw "cmake build failed with exit code $LASTEXITCODE" }

$exe = Join-Path $buildDir "$Configuration\meowsec.exe"
if (Test-Path $exe) {
    Write-Host "Built: $exe" -ForegroundColor Green
    Write-Host "The runtime libraries next to the executable are part of the portable distribution:"
    Get-ChildItem (Join-Path $buildDir $Configuration) -Filter *.dll | ForEach-Object {
        Write-Host "  $($_.Name)"
    }
    & $exe version
}

if (-not $SkipTests) {
    ctest --test-dir $buildDir -C $Configuration --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw "the test suite failed with exit code $LASTEXITCODE" }
}
