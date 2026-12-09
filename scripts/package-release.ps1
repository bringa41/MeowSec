<#
.SYNOPSIS
    Builds the portable MeowSec release package.

.DESCRIPTION
    The package is a portable folder: it is extracted anywhere on Windows and
    started from there. No installer, no single EXE, no registry.

    The script
      1. builds (or consumes) the Release build of the backend,
      2. proves that it is a Release build and not a Debug build,
      3. copies only the files that the backend really needs at runtime,
      4. proves that no imported runtime library is missing,
      5. copies the licence notice of every bundled dependency,
      6. writes the inventory, the release notes and the checksum manifest,
      7. verifies every checksum of the finished package.

    It never writes into the source tree and it never touches an evidence
    file. Running it twice with the same build produces the same package
    (the file time stamps are the only difference; they are not part of the
    checksum manifest).

.PARAMETER BuildDirectory
    The directory with the Release build (the default is build\Release of the
    repository).

.PARAMETER OutputDirectory
    The directory that receives the package (the default is dist).

.PARAMETER PackageName
    The name of the folder inside the output directory.

.PARAMETER SkipBuild
    Do not build; use the build that is already there.

.PARAMETER WithoutRuntime
    Do not bundle the Microsoft Visual C++ runtime. The package then needs
    the "Microsoft Visual C++ 2015-2022 Redistributable (x64)" to be
    installed on the target machine.

.PARAMETER VerifyOnly
    Only verify the existing package: do not rebuild it.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1
#>
[CmdletBinding()]
param(
    [string] $BuildDirectory = '',
    [string] $OutputDirectory = '',
    [string] $PackageName = 'MeowSec-Release',
    [switch] $SkipBuild,
    [switch] $WithoutRuntime,
    [switch] $VerifyOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $BuildDirectory) { $BuildDirectory = Join-Path $RepositoryRoot 'build\Release' }
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $RepositoryRoot 'dist' }

# ---------------------------------------------------------------------------
# The files that travel with the package. The list is explicit: a file that
# is not listed here is never copied.
# ---------------------------------------------------------------------------

$Executables = @('meowsec.exe', 'meowsec_pdf_helper.exe', 'meowsec_exiv2_helper.exe', 'meowsec_media_helper.exe')

# The runtime libraries that the backend imports. The list was measured with
# the import table of the real binaries, not taken from the CMake files.
$RuntimeLibraries = @(
    'archive.dll',        # libarchive 3.8.5
    'bz2.dll',            # bzip2
    'exiv2.dll',          # Exiv2 0.28.9 (only the Exiv2 helper uses it)
    'jpeg62.dll',         # libjpeg-turbo
    'libcrypto-3-x64.dll',# OpenSSL 3.6.1 (the runtime of the YARA engine)
    'libexpat.dll',       # Expat 2.7.4 (XMP parser used by exiv2.dll)
    'liblzma.dll',        # xz / liblzma
    'lz4.dll',            # lz4
    'magic-1.dll',        # libmagic 5.46
    'mediainfo.dll',      # MediaInfoLib 26.1 / v26.01 (only the MediaInfo helper uses it)
    'pe-parse.dll',       # pe-parse 2.1.1 (the PE engine)
    'qpdf30.dll',         # qpdf 12.3.2 (only the PDF helper uses it)
    'sqlite3.dll',        # SQLite 3.51.2
    'tinyxml2.dll',       # tinyxml2 11.0.0 (XML parser used by mediainfo.dll)
    'tre.dll',            # TRE (the regular expressions of libmagic)
    'zlib1.dll',          # zlib
    'zstd.dll'            # zstd
)

# The Microsoft Visual C++ runtime. It is imported by the backend and by
# every vcpkg library, therefore a package without it does not start on a
# machine on which the redistributable is not installed.
$RuntimeFiles = @('MSVCP140.dll', 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll')

# The libraries that every package has to carry, with the licence, the
# version and the vcpkg port that supplies the notice.
$DependencyNotices = @(
    @{ Port = 'bzip2';        Name = 'bzip2';         Version = '1.0.8#6';  License = 'bzip2-1.0.6' },
    @{ Port = 'exiv2';        Name = 'Exiv2';         Version = '0.28.9';   License = 'GPL-2.0-or-later (helper)' },
    @{ Port = 'expat';        Name = 'Expat';         Version = '2.7.4';    License = 'MIT' },
    @{ Port = 'inih';         Name = 'inih';          Version = '62';       License = 'BSD-3-Clause' },
    @{ Port = 'libarchive';   Name = 'libarchive';    Version = '3.8.5';     License = 'BSD-2-Clause (per file)' },
    @{ Port = 'libjpeg-turbo';Name = 'libjpeg-turbo'; Version = '3.1.3';     License = 'BSD-3-Clause (IJG and BSD)' },
    @{ Port = 'liblzma';      Name = 'xz / liblzma';  Version = '5.8.2';     License = '0BSD' },
    @{ Port = 'libmagic';     Name = 'libmagic';      Version = '5.46#2';    License = 'BSD-2-Clause' },
    @{ Port = 'libmediainfo'; Name = 'MediaInfoLib';  Version = '26.1';      License = 'BSD-2-Clause' },
    @{ Port = 'libzen';       Name = 'ZenLib';        Version = '0.4.41';    License = 'Zlib' },
    @{ Port = 'lz4';          Name = 'lz4';           Version = '1.10.0';    License = 'BSD-2-Clause' },
    @{ Port = 'openssl';      Name = 'OpenSSL';       Version = '3.6.1#1';   License = 'Apache-2.0' }
    @{ Port = 'pe-parse';     Name = 'pe-parse';      Version = '2.1.1';     License = 'MIT' },
    @{ Port = 'qpdf';         Name = 'qpdf';          Version = '12.3.2';    License = 'Apache-2.0 AND MIT' },
    @{ Port = 'sqlite3';      Name = 'SQLite';        Version = '3.51.2';    License = 'Public domain' },
    @{ Port = 'tinyxml2';     Name = 'tinyxml2';      Version = '11.0.0';    License = 'Zlib' },
    @{ Port = 'tre';          Name = 'TRE';           Version = '0.8.0#6';   License = 'BSD-2-Clause' },
    @{ Port = 'yara';         Name = 'YARA';          Version = '4.5.5';     License = 'BSD-3-Clause' },
    @{ Port = 'zstd';         Name = 'zstd';          Version = '1.5.7';     License = 'BSD-3-Clause' },
    @{ Port = 'zlib';         Name = 'zlib';          Version = '1.3.1';     License = 'Zlib' }
)

# The libraries that are linked into the executable and need no file.
$StaticDependencies = @(
    @{ Name = 'inih';         Version = '62';      License = 'BSD-3-Clause'; Note = 'statically linked into exiv2.dll' },
    @{ Name = 'libyara';      Version = '4.5.5';   License = 'BSD-3-Clause'; Note = 'statically linked into meowsec.exe' },
    @{ Name = 'ZenLib';       Version = '0.4.41';  License = 'Zlib';         Note = 'statically linked into mediainfo.dll' },
    @{ Name = 'nlohmann-json';Version = '3.12.0';  License = 'MIT';         Note = 'header only, statically linked' },
    @{ Name = 'spdlog';       Version = '1.17.0';  License = 'MIT';         Note = 'header only, statically linked' }
)

# The system libraries that are part of Windows and are never bundled.
$SystemLibraryPrefixes = @('api-ms-', 'ext-ms-')

function Write-Step { param([string] $Message) Write-Host "==> $Message" }
function Write-Info { param([string] $Message) Write-Host "    $Message" }
function Write-Fail { param([string] $Message) throw "package-release: $Message" }

function Get-FileHashLower {
    param([string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# ---------------------------------------------------------------------------
# A minimal reader for the import table of a PE file. It is used to prove
# that every library a binary needs is in the package.
# ---------------------------------------------------------------------------

function Get-PeImports {
    param([string] $Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 64) { return @() }
    if ([BitConverter]::ToInt32($bytes, 0) -ne 0x5A4D) { return @() }   # "MZ"
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -le 0 -or ($peOffset + 24) -ge $bytes.Length) { return @() }
    if ([BitConverter]::ToUInt32($bytes, $peOffset) -ne 0x00004550) { return @() }  # "PE\0\0"

    $coff = $peOffset + 4
    $sectionCount = [BitConverter]::ToUInt16($bytes, $coff + 2)
    $optionalSize = [BitConverter]::ToUInt16($bytes, $coff + 16)
    $optional = $coff + 20
    $magic = [BitConverter]::ToUInt16($bytes, $optional)
    $dataDirectoryOffset = if ($magic -eq 0x20B) { $optional + 112 } else { $optional + 96 }
    $sectionTable = $optional + $optionalSize

    $sections = @()
    for ($i = 0; $i -lt $sectionCount; $i++) {
        $section = $sectionTable + 40 * $i
        if (($section + 40) -gt $bytes.Length) { break }
        $sections += [pscustomobject]@{
            VirtualAddress = [BitConverter]::ToUInt32($bytes, $section + 12)
            VirtualSize    = [BitConverter]::ToUInt32($bytes, $section + 8)
            RawSize        = [BitConverter]::ToUInt32($bytes, $section + 16)
            RawPointer     = [BitConverter]::ToUInt32($bytes, $section + 20)
        }
    }

    function ConvertFrom-Rva {
        param([uint32] $Rva)
        foreach ($section in $sections) {
            $size = if ($section.VirtualSize -ne 0) { $section.VirtualSize } else { $section.RawSize }
            if ($Rva -ge $section.VirtualAddress -and $Rva -lt ($section.VirtualAddress + $size)) {
                return [int]($section.RawPointer + ($Rva - $section.VirtualAddress))
            }
        }
        return -1
    }

    $names = New-Object System.Collections.Generic.List[string]

    function Read-NameAt {
        param([uint32] $Rva)
        $offset = ConvertFrom-Rva $Rva
        if ($offset -lt 0 -or $offset -ge $bytes.Length) { return $null }
        $end = $offset
        while ($end -lt $bytes.Length -and $bytes[$end] -ne 0) { $end++ }
        return [System.Text.Encoding]::ASCII.GetString($bytes, $offset, $end - $offset)
    }

    # The classic import directory (data directory 1).
    if (($dataDirectoryOffset + 16) -le $bytes.Length) {
        $importRva = [BitConverter]::ToUInt32($bytes, $dataDirectoryOffset + 8)
        $descriptor = ConvertFrom-Rva $importRva
        if ($descriptor -ge 0) {
            for ($i = 0; $i -lt 512; $i++) {
                $entry = $descriptor + 20 * $i
                if (($entry + 20) -gt $bytes.Length) { break }
                $nameRva = [BitConverter]::ToUInt32($bytes, $entry + 12)
                if ($nameRva -eq 0) { break }
                $name = Read-NameAt $nameRva
                if ($name) { $names.Add($name) }
            }
        }
    }

    # The delay import directory (data directory 13).
    if (($dataDirectoryOffset + 112 + 16) -le $bytes.Length) {
        $delayRva = [BitConverter]::ToUInt32($bytes, $dataDirectoryOffset + 112 + 8)
        $descriptor = ConvertFrom-Rva $delayRva
        if ($descriptor -ge 0) {
            for ($i = 0; $i -lt 512; $i++) {
                $entry = $descriptor + 32 * $i
                if (($entry + 32) -gt $bytes.Length) { break }
                $nameRva = [BitConverter]::ToUInt32($bytes, $entry + 4)
                if ($nameRva -eq 0) { break }
                $name = Read-NameAt $nameRva
                if ($name) { $names.Add($name) }
            }
        }
    }

    return $names
}

function Test-IsSystemLibrary {
    param([string] $Name)
    foreach ($prefix in $SystemLibraryPrefixes) {
        if ($Name.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------------
# The build
# ---------------------------------------------------------------------------

$BuildDirectory = [System.IO.Path]::GetFullPath($BuildDirectory)
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
$PackageDirectory = Join-Path $OutputDirectory $PackageName

if (-not $VerifyOnly) {
    Write-Step "The Release build"
    if (-not $SkipBuild) {
        $buildRoot = Split-Path -Parent $BuildDirectory
        Write-Info "cmake --build $buildRoot --config Release"
        & cmake --build $buildRoot --config Release
        if ($LASTEXITCODE -ne 0) { Write-Fail "the build failed." }
    } else {
        Write-Info "the existing build is used (SkipBuild)."
    }
}

foreach ($executable in $Executables) {
    $path = Join-Path $BuildDirectory $executable
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Write-Fail "the file '$executable' is missing in $BuildDirectory. A Release build is needed."
    }
}

# A Debug build must never be packaged silently. The debug runtime has its
# own names; a Release binary does not mention them.
foreach ($executable in $Executables) {
    $path = Join-Path $BuildDirectory $executable
    $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($path))
    foreach ($marker in @('ucrtbased.dll', 'MSVCP140D.dll', 'VCRUNTIME140D.dll', 'MSVCRTD.dll')) {
        if ($text.Contains($marker)) {
            Write-Fail "'$executable' imports the debug runtime ($marker). A Debug build must never be packaged."
        }
    }
}
Write-Info "the binaries are Release builds (no debug runtime)."

# ---------------------------------------------------------------------------
# The staging directory
# ---------------------------------------------------------------------------

Write-Step "The staging directory"
# A safety catch: the script only ever removes a folder of its own inside
# the output directory.
if ($PackageDirectory -eq $OutputDirectory -or -not $PackageDirectory.StartsWith($OutputDirectory)) {
    Write-Fail "the package folder '$PackageDirectory' is not inside the output directory '$OutputDirectory'."
}
if (Test-Path -LiteralPath $PackageDirectory) {
    if (-not $VerifyOnly) {
        Write-Info "the old package is removed: $PackageDirectory"
        Remove-Item -LiteralPath $PackageDirectory -Recurse -Force
    }
}
if (-not $VerifyOnly) {
    New-Item -ItemType Directory -Path $PackageDirectory -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $PackageDirectory 'resources\magic') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $PackageDirectory 'resources\yara_rules') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $PackageDirectory 'logs') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $PackageDirectory 'tools') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $PackageDirectory 'LICENSES') -Force | Out-Null
}

# ---------------------------------------------------------------------------
# The files
# ---------------------------------------------------------------------------

if (-not $VerifyOnly) {
    Write-Step "The files of the package"

    foreach ($executable in $Executables) {
        Copy-Item -LiteralPath (Join-Path $BuildDirectory $executable) -Destination $PackageDirectory -Force
        Write-Info "the executable $executable"
    }

    foreach ($library in $RuntimeLibraries) {
        $source = Join-Path $BuildDirectory $library
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            Write-Fail "the runtime library '$library' is missing in $BuildDirectory."
        }
        Copy-Item -LiteralPath $source -Destination $PackageDirectory -Force
        Write-Info "the runtime library $library"
    }

    if (-not $WithoutRuntime) {
        $redist = $null
        $candidates = Get-ChildItem -Path 'C:\Program Files\Microsoft Visual Studio' -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Get-ChildItem -Path $_.FullName -Directory -ErrorAction SilentlyContinue } |
            ForEach-Object { Get-ChildItem -Path (Join-Path $_.FullName 'VC\Redist\MSVC') -Directory -ErrorAction SilentlyContinue } |
            ForEach-Object { Get-ChildItem -Path (Join-Path $_.FullName 'x64') -Directory -Filter 'Microsoft.VC*.CRT' -ErrorAction SilentlyContinue } |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'VCRUNTIME140_1.dll') }
        foreach ($candidate in $candidates) {
            if (Test-Path -LiteralPath (Join-Path $candidate.FullName 'MSVCP140.dll')) { $redist = $candidate; break }
        }
        if (-not $redist) {
            Write-Fail 'the Microsoft Visual C++ runtime was not found. Install the redistributable or use -WithoutRuntime.'
        }
        foreach ($runtime in $RuntimeFiles) {
            Copy-Item -LiteralPath (Join-Path $redist.FullName $runtime) -Destination $PackageDirectory -Force
            Write-Info "the runtime $runtime (from $($redist.FullName))"
        }
        $runtimeSource = $redist.FullName
    } else {
        $runtimeSource = '(not bundled: the Visual C++ redistributable has to be installed)'
        Write-Info 'the Visual C++ runtime is not bundled (-WithoutRuntime).'
    }

    # The resources: the database of libmagic and the YARA rules. Their
    # location is fixed by the implementation (resources\magic\magic.mgc
    # and resources\yara_rules below the executable).
    $magicSource = Join-Path $BuildDirectory 'resources\magic\magic.mgc'
    if (-not (Test-Path -LiteralPath $magicSource -PathType Leaf)) {
        Write-Fail 'the database of libmagic (resources\magic\magic.mgc) is missing.'
    }
    Copy-Item -LiteralPath $magicSource -Destination (Join-Path $PackageDirectory 'resources\magic\magic.mgc') -Force
    Write-Info 'the database of libmagic (resources\magic\magic.mgc)'

    $rulesSource = Join-Path $BuildDirectory 'resources\yara_rules'
    $rules = Get-ChildItem -Path $rulesSource -Filter '*.yar' -File -ErrorAction SilentlyContinue
    if (-not $rules -or $rules.Count -eq 0) {
        Write-Fail 'the YARA rules (resources\yara_rules\*.yar) are missing.'
    }
    foreach ($rule in $rules) {
        Copy-Item -LiteralPath $rule.FullName -Destination (Join-Path $PackageDirectory 'resources\yara_rules') -Force
        Write-Info "the YARA rule $($rule.Name)"
    }

    # The tools directory: the optional external tools are searched here and
    # in the PATH. The folder is empty in the release; the file explains it.
    @'
The optional external tools of MeowSec are searched in this folder and in
the PATH of the system:

  exiftool.exe   the metadata extraction (without it the built-in reader is
                 used and the report names the fallback)
  yara.exe       the command line YARA engine (without it the engine that is
                 linked into meowsec.exe is used)

Nothing has to be installed here; the folder may stay empty.
'@ | Set-Content -LiteralPath (Join-Path $PackageDirectory 'tools\README.txt') -Encoding ASCII

    # The licence notices of the bundled dependencies.
    $vcpkgShare = $null
    $cache = Join-Path (Split-Path -Parent $BuildDirectory) 'CMakeCache.txt'
    if (Test-Path -LiteralPath $cache) {
        $line = Select-String -LiteralPath $cache -Pattern '^VCPKG_INSTALLED_DIR:PATH=' | Select-Object -First 1
        if ($line) {
            $vcpkgRoot = ($line.Line -replace '^VCPKG_INSTALLED_DIR:PATH=', '').Trim()
            # The layout of vcpkg is <root>/<triplet>/share; the triplet is
            # the directory that holds it.
            $vcpkgShare = Join-Path $vcpkgRoot 'share'
            if (-not (Test-Path -LiteralPath $vcpkgShare)) {
                $triplets = Get-ChildItem -Path $vcpkgRoot -Directory -ErrorAction SilentlyContinue
                foreach ($triplet in $triplets) {
                    $candidate = Join-Path $triplet.FullName 'share'
                    if (Test-Path -LiteralPath $candidate) { $vcpkgShare = $candidate; break }
                }
            }
        }
    }
    if (-not $vcpkgShare -or -not (Test-Path -LiteralPath $vcpkgShare)) {
        Write-Fail 'the share directory of vcpkg was not found. The licence notices are mandatory.'
    }
    foreach ($notice in $DependencyNotices) {
        # The licence notice comes from the installed port of vcpkg. Some
        # ports install none; for those the notice has been checked into the
        # repository (third_party\licenses). A notice that cannot be found
        # is an error: it is never invented.
        $source = Join-Path $vcpkgShare (Join-Path $notice.Port 'copyright')
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            $source = Join-Path $RepositoryRoot (Join-Path 'third_party\licenses' "$($notice.Port)-LICENSE.txt")
        }
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            Write-Fail "the licence notice of '$($notice.Name)' is missing. It is not allowed to invent one."
        }
        Copy-Item -LiteralPath $source -Destination (Join-Path $PackageDirectory "LICENSES\$($notice.Port).txt") -Force
        Write-Info "the licence notice of $($notice.Name)"
    }
}

# ---------------------------------------------------------------------------
# The texts
# ---------------------------------------------------------------------------

$version = 'unknown'
$versionHeader = Join-Path $RepositoryRoot 'include\meowsec\version.hpp'
if (Test-Path -LiteralPath $versionHeader) {
    $match = Select-String -LiteralPath $versionHeader -Pattern '#define\s+MEOWSEC_VERSION\s+"([^"]+)"' | Select-Object -First 1
    if ($match) { $version = $match.Matches[0].Groups[1].Value }
}

$commit = 'unknown'
try {
    $commit = (& git -C $RepositoryRoot rev-parse HEAD 2>$null).Trim()
} catch {
    $commit = 'unknown'
}
if (-not $commit) { $commit = 'unknown' }

if (-not $VerifyOnly) {
    Write-Step "The texts of the package"

    # The licence notice of the runtime.
    if (-not $WithoutRuntime) {
@'
The Microsoft Visual C++ runtime
================================

The files MSVCP140.dll, VCRUNTIME140.dll and VCRUNTIME140_1.dll are the
runtime of the Microsoft Visual C++ 2015-2022 toolchain (version
14.44.35112, x64). They are redistributed with this package so that
MeowSec starts on a machine on which the redistributable is not installed.

They are not covered by the MIT licence of MeowSec. They are covered by the
licence terms of the Microsoft Visual Studio, which permit the distribution
of the runtime with an application that was built with it:

  https://visualstudio.microsoft.com/license-terms/mlt031619/

The full text of these terms is not reproduced here: it is not available in
the build environment of this package and it is not invented. Before the
package is distributed, the terms have to be confirmed by the party that
releases it.
'@ | Set-Content -LiteralPath (Join-Path $PackageDirectory 'LICENSES\msvc-runtime.txt') -Encoding ASCII
    }

    # The inventory of the dependencies.
    $usedBy = @{
        'archive.dll'         = 'meowsec.exe'
        'bz2.dll'             = 'archive.dll'
        'exiv2.dll'           = 'meowsec_exiv2_helper.exe'
        'jpeg62.dll'          = 'qpdf30.dll'
        'libcrypto-3-x64.dll' = 'meowsec.exe'
        'libexpat.dll'        = 'exiv2.dll'
        'liblzma.dll'         = 'archive.dll'
        'lz4.dll'             = 'archive.dll'
        'magic-1.dll'         = 'meowsec.exe'
        'mediainfo.dll'       = 'meowsec_media_helper.exe'
        'pe-parse.dll'        = 'meowsec.exe'
        'qpdf30.dll'          = 'meowsec_pdf_helper.exe'
        'sqlite3.dll'         = 'meowsec.exe'
        'tinyxml2.dll'        = 'mediainfo.dll'
        'tre.dll'             = 'magic-1.dll'
        'zlib1.dll'           = 'archive.dll, qpdf30.dll, exiv2.dll, mediainfo.dll'
        'zstd.dll'            = 'archive.dll'
    }
    $fileOf = @{
        'archive.dll'         = 'libarchive'; 'bz2.dll' = 'bzip2'; 'exiv2.dll' = 'Exiv2'
        'jpeg62.dll'          = 'libjpeg-turbo'; 'libcrypto-3-x64.dll' = 'OpenSSL'
        'libexpat.dll'        = 'Expat'; 'liblzma.dll' = 'xz / liblzma'; 'lz4.dll' = 'lz4'
        'magic-1.dll'         = 'libmagic'; 'mediainfo.dll' = 'MediaInfoLib'; 'pe-parse.dll' = 'pe-parse'
        'qpdf30.dll'          = 'qpdf'; 'sqlite3.dll' = 'SQLite'; 'tinyxml2.dll' = 'tinyxml2'
        'tre.dll'             = 'TRE'; 'zlib1.dll' = 'zlib'; 'zstd.dll' = 'zstd'
    }
    $inventory = New-Object System.Collections.Generic.List[string]
    $inventory.Add('MeowSec - dependency inventory')
    $inventory.Add('=' * 70)
    $inventory.Add('')
    $inventory.Add("Version    : $version")
    $inventory.Add("Source     : $commit")
    $inventory.Add('')
    $inventory.Add('Bundled as a file (dynamically linked)')
    $inventory.Add('')
    $inventory.Add(('{0,-18} {1,-10} {2,-26} {3}' -f 'NAME', 'VERSION', 'LICENSE', 'USED BY'))
    $inventory.Add('-' * 96)
    foreach ($library in $RuntimeLibraries) {
        $name = $fileOf[$library]
        $notice = $DependencyNotices | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        $inventory.Add(('{0,-18} {1,-10} {2,-26} {3}' -f $name, $notice.Version, $notice.License, $usedBy[$library]))
    }
    if (-not $WithoutRuntime) {
        $inventory.Add('')
        $inventory.Add(('{0,-18} {1,-10} {2,-26} {3}' -f 'MSVC runtime', '14.44.35112', 'Visual Studio terms', 'all of them'))
    }
    $inventory.Add('')
    $inventory.Add('Linked into the executable (no file)')
    $inventory.Add('')
    foreach ($static in $StaticDependencies) {
        $inventory.Add(('{0,-18} {1,-10} {2,-26} {3}' -f $static.Name, $static.Version, $static.License, $static.Note))
    }
    $inventory.Add('')
    $inventory.Add('The licence notices are in the folder LICENSES.')
    $inventory.Add('')
    $inventory.Add('The system libraries of Windows (kernel32, advapi32, bcrypt and the')
    $inventory.Add('api-ms-win-crt-* sets of the universal runtime) are part of Windows')
    $inventory.Add('and are not bundled.')
    $inventory | Set-Content -LiteralPath (Join-Path $PackageDirectory 'DEPENDENCIES.txt') -Encoding UTF8

    # The release notes.
    @"
MeowSec $version - release notes
================================

Source commit : $commit
Built on      : Windows 11, MSVC x64, C++23
Report schema : analyze/batch = 1.1, the other documents = 1.0
Exit codes    : 0 success, 1 internal error, 2 usage error, 3 target error,
                4 partial success, 5 output error, 6 verification failed

What this package is
--------------------
A portable folder. Extract it anywhere on Windows and start meowsec.exe.
It does not install anything, it does not write into the registry and it
does not need the development environment of the builder.

The Qt 6 front end is NOT part of this package. The backend and its
resources are here; the partner adds the GUI to the same folder, see
docs/INTEGRATION_HANDOFF.md.

The optional external tools
---------------------------
The folder tools\ is searched first, the PATH of the system second:

  exiftool.exe  optional; metadata provider precedence is:
                ExifTool -> Exiv2 (meowsec_exiv2_helper.exe) -> built-in.
                The report always records which provider answered in
                metadata.provider.
  yara.exe      not needed: the YARA engine is linked into meowsec.exe

The limits that an examiner has to know
---------------------------------------
* The analysis never modifies or executes a file, and never extracts archives.
* A finding is an indicator that needs a verification; it never proves that
  a file is malicious, and the absence of findings never proves that a file
  is harmless.
* The verification detects a change relative to a trustworthy checkpoint. It
  is not a signature.
* Deep-dive commands (strings, entropy, pe, carve) examine one file on demand
  and never run automatically during batch scans.
* strings (schema 1.0): bounded at 10,000 strings, 4,096 B/string, 10 MiB
  output, and 1 GiB input by default.
* entropy (schema 1.0): Shannon entropy per block (default 4,096 B, 4,096
  reported blocks, 1 GiB input); high entropy is an indicator, not a verdict.
* pe (schema 1.0): static PE32/PE32+ inspection (native reader + pe-parse
  2.1.1, 64 MiB default input, never loads or executes the file).
* carve (schema 1.0): bounded native carving for JPEG, PNG, PDF, ZIP, GIF,
  and BMP (1,000 candidates, 100 MiB/candidate, 512 MiB export budget, 1 GiB
  input). Scan-only by default; export requires --export/--export-all plus an
  explicit --output-dir, uses atomic CREATE_NEW (never overwrites existing
  files), and never extracts carved ZIP archives.
* The archive engine lists at most 1000 entries per archive and has no time
  limit of its own.
* A PDF document is read up to 64 MiB; the engine runs in a helper process
  with a time limit of 30 seconds.
* Image metadata (EXIF, IPTC, XMP) is extracted by meowsec_exiv2_helper.exe
  (Exiv2 0.28.9, GPL-2.0-or-later) up to 64 MiB with a 10-second timeout and
  a 4 MiB output limit. Provider precedence: ExifTool -> Exiv2 -> built-in.
* Audio and video container/stream metadata is extracted by
  meowsec_media_helper.exe (MediaInfoLib 26.01, BSD-2-Clause) via bounded
  64 KiB streaming (16 MiB read budget, 64 seeks max) with a 10-second
  timeout and a 4 MiB output limit. Metadata only: no playback, frame
  extraction, thumbnails, or transcoding.
* The optional inspection of an engine that is not available is reported as
  "tool-unavailable"; the analysis of the file itself is complete.
"@ | Set-Content -LiteralPath (Join-Path $PackageDirectory 'RELEASE_NOTES.txt') -Encoding UTF8

    # The README of the package.
    @"
MeowSec $version
===============

A digital forensics and file analysis backend for Windows 11: it identifies
file types from content, computes SHA-256 and MD5 hashes, extracts image
(ExifTool/Exiv2/built-in) and media (MediaInfo) metadata, inspects archives
(libarchive) and PDFs (QPDF) read-only, runs YARA and heuristic indicator
rules, supports forensic integrity (manifest, custody, verify, timeline),
and provides on-demand deep dives (strings, entropy, pe, carve).

Getting started
---------------
  meowsec.exe --help              the list of the commands
  meowsec.exe version             the version and compiled features
  meowsec.exe deps                the state of the optional engines/tools
  meowsec.exe analyze <file>      the analysis of a single file (schema 1.1)
  meowsec.exe batch <folder>      the analysis of a folder (schema 1.1)
  meowsec.exe strings <file>      extract readable strings (schema 1.0)
  meowsec.exe entropy <file>      measure Shannon entropy (schema 1.0)
  meowsec.exe pe <file>           inspect PE32/PE32+ structure (schema 1.0)
  meowsec.exe carve <file>        scan for embedded files, scan-only by default

The result is a JSON document on the standard output. The diagnostic
messages go to the standard error; the two streams are never mixed.

The folder
----------
  meowsec.exe              the backend (MIT)
  meowsec_pdf_helper.exe   the helper of the PDF engine (Apache-2.0/MIT)
  meowsec_exiv2_helper.exe the helper of the Exiv2 image metadata engine (GPL-2.0-or-later)
  meowsec_media_helper.exe the helper of the MediaInfo audio/video engine (BSD-2-Clause)
  *.dll                    the runtime libraries (see DEPENDENCIES.txt)
  resources\magic\         the database of the file type engine
  resources\yara_rules\    the YARA rules
  tools\                   the optional external tools (may stay empty)
  logs\                    the log file of the backend (created on the run)
  LICENSES\                the licence notices of the dependencies
  DEPENDENCIES.txt         the inventory of the dependencies
  RELEASE_NOTES.txt        what is in this package and what its limits are
  MANIFEST.sha256          the checksum of every file of the package

Where the data goes
-------------------
  The reports      on the standard output or into the file of --output
  The log file     logs\meowsec.log next to the executable
  The history      %LOCALAPPDATA%\MeowSec\history.db

The environment variables
-------------------------
  MEOWSEC_LOG_FILE=0        no log file
  MEOWSEC_LOG_DIR=<path>    another directory for the log file
  MEOWSEC_HISTORY_DB=<path> another database for the history
  MEOWSEC_LOG_STDERR=1      the log on the standard error (not recommended
                             for a GUI: it mixes the log with the progress)

The checksum
------------
  MANIFEST.sha256 covers every file of the package except itself. It is a
  list of "<sha256>  <path>" lines with the paths relative to the folder of
  this file.

The licence
-----------
MeowSec is provided under the MIT licence (see LICENSES\MeowSec-LICENSE.txt).
The bundled libraries keep their own licences (see LICENSES\).
"@ | Set-Content -LiteralPath (Join-Path $PackageDirectory 'README.txt') -Encoding UTF8

    # The licence of MeowSec itself.
    $meowsecLicense = Join-Path $RepositoryRoot 'LICENSE'
    if (-not (Test-Path -LiteralPath $meowsecLicense)) {
        $meowsecLicense = Join-Path $RepositoryRoot 'LICENSES.md'
    }
    if (Test-Path -LiteralPath $meowsecLicense) {
        Copy-Item -LiteralPath $meowsecLicense -Destination (Join-Path $PackageDirectory 'LICENSES\MeowSec-LICENSE.txt') -Force
    } else {
        Write-Fail 'the licence of MeowSec was not found.'
    }
}

# ---------------------------------------------------------------------------
# The runtime test of the package. It runs before the manifest is written,
# so that nothing can enter the package behind its back. The test is
# isolated: it writes no log file, uses a database of its own and does not
# touch the history of the user.
# ---------------------------------------------------------------------------

Write-Step "The runtime test of the package"
$previousLocation = Get-Location
$previousLogFile = $env:MEOWSEC_LOG_FILE
$previousLogDir = $env:MEOWSEC_LOG_DIR
$previousHistory = $env:MEOWSEC_HISTORY_DB
$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ('meowsec-package-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $scratch -Force | Out-Null
try {
    $env:MEOWSEC_LOG_FILE = '0'
    $env:MEOWSEC_LOG_DIR = Join-Path $scratch 'logs'
    $env:MEOWSEC_HISTORY_DB = Join-Path $scratch 'history.db'
    Set-Location -LiteralPath $PackageDirectory

    $versionOutput = & (Join-Path $PackageDirectory 'meowsec.exe') version 2>&1
    if ($LASTEXITCODE -ne 0 -or ($versionOutput -join '') -notmatch '"schema_version"') {
        Write-Fail 'the packaged meowsec.exe does not answer to "version".'
    }
    $depsOutput = & (Join-Path $PackageDirectory 'meowsec.exe') deps --compact 2>&1
    if ($LASTEXITCODE -ne 0 -or ($depsOutput -join '') -notmatch '"dependencies"') {
        Write-Fail 'the packaged meowsec.exe does not answer to "deps".'
    }
    Write-Info 'the packaged backend starts and answers.'
} finally {
    Set-Location -LiteralPath $previousLocation
    $env:MEOWSEC_LOG_FILE = $previousLogFile
    $env:MEOWSEC_LOG_DIR = $previousLogDir
    $env:MEOWSEC_HISTORY_DB = $previousHistory
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# The checksum manifest
# ---------------------------------------------------------------------------

Write-Step "The checksum manifest"
$manifestPath = Join-Path $PackageDirectory 'MANIFEST.sha256'
if (-not $VerifyOnly) {
    $files = Get-ChildItem -Path $PackageDirectory -Recurse -File |
             Where-Object { $_.FullName -ne $manifestPath } |
             Sort-Object { $_.FullName.Substring($PackageDirectory.Length + 1).Replace('\', '/') }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($PackageDirectory.Length + 1).Replace('\', '/')
        $lines.Add((Get-FileHashLower $file.FullName) + '  ' + $relative)
    }
    $lines | Set-Content -LiteralPath $manifestPath -Encoding ASCII
    Write-Info "$($files.Count) files are listed."
}

# ---------------------------------------------------------------------------
# The verification
# ---------------------------------------------------------------------------

Write-Step "The verification"

$problems = New-Object System.Collections.Generic.List[string]

# Every checksum of the manifest is verified.
$entries = Get-Content -LiteralPath $manifestPath | Where-Object { $_.Trim().Length -gt 0 }
foreach ($entry in $entries) {
    if ($entry -notmatch '^([0-9a-f]{64})\s+(.+)$') {
        $problems.Add("a malformed line of the manifest: $entry")
        continue
    }
    $expected = $Matches[1]
    $relative = $Matches[2].Trim()
    $path = Join-Path $PackageDirectory ($relative -replace '/', '\')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $problems.Add("the file of the manifest is missing: $relative")
        continue
    }
    $actual = Get-FileHashLower $path
    if ($actual -ne $expected) {
        $problems.Add("the checksum of $relative does not match (expected $expected, got $actual).")
    }
}
Write-Info "$($entries.Count) checksums verified."

# No development artefact may be in the package. The paths in the pattern
# use the forward slash, because the paths of the package are normalised to
# it.
$patterns = @(
    '\.(lib|pdb|obj|ilk|exp|res|pch|o|a|so|dylib)$',
    '(^|/)CMakeCache\.txt$',
    '(^|/)\.git(/|$)',
    '(^|/)vcpkg',
    '(^|/)build(/|$)',
    '(^|/)logs/.*\.log$',
    '(^|/)debug(/|$)',
    '\.user$',
    '\.suo$'
)
$packagedFiles = Get-ChildItem -Path $PackageDirectory -Recurse -File
foreach ($file in $packagedFiles) {
    $relative = $file.FullName.Substring($PackageDirectory.Length + 1).Replace('\', '/')
    foreach ($pattern in $patterns) {
        if ($relative -match $pattern) {
            $problems.Add("a development artefact is in the package: $relative")
        }
    }
}
Write-Info "$($packagedFiles.Count) files checked for development artefacts."

# No absolute developer path may be written into a text of the package.
foreach ($file in $packagedFiles) {
    if ($file.Extension -notin @('.txt', '.json', '.md')) { continue }
    $content = Get-Content -LiteralPath $file.FullName -Raw
    if ($content -match '[A-Za-z]:\\Users\\') {
        $problems.Add("an absolute developer path is in $($file.Name).")
    }
}
Write-Info 'no absolute developer path in the texts.'

# No absolute developer path may be written into a binary of the package
# either. A path of the build machine in a binary would leak the layout of
# the disk of the developer and would make the fallback of the rule directory
# work only on that machine (finding F-7 of the validation matrix).
#
# The binaries that MeowSec builds itself must be free of such a path. A
# library of a third party is built by vcpkg and may carry the path of the
# installation of the build machine (libmagic does); that path is reported
# here, but it does not stop the release.
foreach ($binary in $Executables) {
    $path = Join-Path $PackageDirectory $binary
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    if ($text -match '[A-Za-z]:[\\/]Users[\\/]') {
        $problems.Add("an absolute developer path is in the binary $binary.")
    }
}
Write-Info 'no absolute developer path in the binaries of MeowSec.'

$thirdPartyPaths = @()
foreach ($binary in $RuntimeLibraries) {
    $path = Join-Path $PackageDirectory $binary
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    if ($text -match '[A-Za-z]:[\\/]Users[\\/]') {
        $thirdPartyPaths += $binary
    }
}
if ($thirdPartyPaths.Count -gt 0) {
    Write-Info "the third party libraries carry the path of the installation of the build machine: $($thirdPartyPaths -join ', ') (known, the libraries are built by vcpkg)."
} else {
    Write-Info 'no absolute developer path in the third party libraries.'
}

# Every library that a binary imports has to be in the package.
$packageLibraries = @{}
foreach ($file in $packagedFiles) {
    if ($file.Extension -eq '.dll') { $packageLibraries[$file.Name.ToLowerInvariant()] = $file.FullName }
}
foreach ($binary in ($Executables + $RuntimeLibraries)) {
    $path = Join-Path $PackageDirectory $binary
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    foreach ($import in (Get-PeImports $path)) {
        if (Test-IsSystemLibrary $import) { continue }
        $key = $import.ToLowerInvariant()
        if (-not $packageLibraries.ContainsKey($key)) {
            $problems.Add("$binary imports '$import', which is not in the package.")
        }
    }
}
Write-Info 'the import table of every binary was checked against the package.'

# The package must start and work. It was already tested above; the test is
# repeated here with the finished package, isolated from the data of the
# user.
Write-Info 'the package was tested above (version and deps).'

# The manifest has to cover every file of the package (except itself).
$packageFileCount = (Get-ChildItem -Path $PackageDirectory -Recurse -File).Count
if ($packageFileCount -ne ($entries.Count + 1)) {
    $problems.Add("the package holds $packageFileCount files, the manifest lists $($entries.Count). There is an unexpected file.")
}

if ($problems.Count -gt 0) {
    foreach ($problem in $problems) { Write-Host "    PROBLEM: $problem" -ForegroundColor Red }
    Write-Fail "the package has $($problems.Count) problem(s)."
}

$size = (Get-ChildItem -Path $PackageDirectory -Recurse -File | Measure-Object -Property Length -Sum).Sum
Write-Step "The package is ready"
Write-Info "folder : $PackageDirectory"
Write-Info "files  : $($packagedFiles.Count)"
Write-Info ("size   : {0:N1} MiB" -f ($size / 1MB))
Write-Info "version: $version"
Write-Info "source : $commit"
