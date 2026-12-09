<#
.SYNOPSIS
    Runs the MeowSec test suite (CTest) and prints the summary.

.EXAMPLE
    .\scripts\run-tests.ps1
    .\scripts\run-tests.ps1 -Verbose
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [string]$Filter = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$buildDir = Join-Path $root 'build'

if (-not (Test-Path $buildDir)) {
    throw "the build directory does not exist - run scripts\build.ps1 first"
}

$arguments = @('--test-dir', $buildDir, '-C', $Configuration, '--output-on-failure')
if ($Filter -ne '') {
    $arguments += @('-R', $Filter)
}

ctest @arguments
exit $LASTEXITCODE
