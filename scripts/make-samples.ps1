<#
.SYNOPSIS
    Creates the harmless demonstration evidence in samples\evidence.

.DESCRIPTION
    The generated files are intentionally synthetic and harmless:
      * photo.jpg        - PNG bytes with a .jpg name (extension mismatch demo)
      * notes.txt        - a plain text file
      * notes-copy.txt   - a byte identical copy of notes.txt (duplicate demo)
      * invoice.pdf.exe  - a double extension demo
      * empty.dat        - an empty file

.EXAMPLE
    .\scripts\make-samples.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$evidence = Join-Path $root 'samples\evidence'
$sub = Join-Path $evidence 'sub'

New-Item -ItemType Directory -Force -Path $evidence, $sub | Out-Null

# PNG signature followed by harmless text.
$pseudoPng = [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) +
             [System.Text.Encoding]::ASCII.GetBytes('harmless MeowSec demonstration payload')
[System.IO.File]::WriteAllBytes((Join-Path $evidence 'photo.jpg'), $pseudoPng)

$notes = "Hello MeowSec, this is a harmless demonstration file.`r`n"
[System.IO.File]::WriteAllText((Join-Path $evidence 'notes.txt'), $notes)
[System.IO.File]::WriteAllText((Join-Path $sub 'notes-copy.txt'), $notes)

[System.IO.File]::WriteAllText((Join-Path $evidence 'invoice.pdf.exe'), "harmless demo payload`r`n")
[System.IO.File]::WriteAllBytes((Join-Path $evidence 'empty.dat'), [byte[]]@())

Write-Host "Sample evidence created in $evidence" -ForegroundColor Green
Write-Host "Run: meowsec.exe batch `"$evidence`""
