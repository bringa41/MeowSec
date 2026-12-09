# Licenses and third party components

## 1. MeowSec

MeowSec itself is licensed under the MIT License.

```
MIT License

Copyright (c) 2026 The MeowSec authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## 2. Components used

| Component | Version / source | License | How it is used | Required? |
| --- | --- | --- | --- | --- |
| Microsoft Windows CNG (`bcrypt.dll`) | Windows 11, part of the operating system | Windows EULA (Microsoft) | SHA-256 and MD5 hashing, random/BCrypt API | yes (OS component) |
| Microsoft Win32 API | Windows 11 | Windows EULA | file metadata, NTFS attributes, alternate data streams, owner resolution, process creation | yes (OS component) |
| SQLite | 3.51.2, pinned through the vcpkg manifest (`vcpkg.json`) | Public domain ("blessing" in the vcpkg port) | investigation history | yes, linked (`sqlite3.dll` ships with the portable distribution) |
| nlohmann/json | 3.12.0, pinned through the vcpkg manifest (`vcpkg.json`) | MIT | JSON parsing and serialisation of the reports | yes, header only |
| YARA (libyara) | 4.5.5, pinned through the vcpkg manifest (`vcpkg.json`) | BSD-3-Clause | pattern matching (the native engine, linked statically into the executable) | yes (the built-in engine is only a fallback) |
| libmagic (`file`) | 5.46, pinned through the vcpkg manifest (`vcpkg.json`) | **BSD-2-Clause** | file type identification from the content (the native engine) | yes (the built-in signature table is only a fallback) |
| the magic database (`magic.mgc`) | 5.46, built from the `magic/Magdir` sources of the same distribution | **BSD-2-Clause** | the rules of the file type identification | yes, it is deployed with the application (`resources/magic/magic.mgc`) |
| `dirent` (Windows, dependency of libmagic) | 1.26 | MIT | POSIX directory functions for the libmagic build | yes, as a runtime library of libmagic |
| `tre` (Windows, dependency of libmagic) | 0.8.0 | BSD-2-Clause | the regular expression engine of libmagic | yes, as a runtime library of libmagic |
| OpenSSL | 3.6.1, pulled in by the YARA port | Apache-2.0 | the hash module of YARA (`md5`, `sha1`, `sha256` inside rules) | yes, as a runtime library (`libcrypto-3-x64.dll` ships with the portable distribution) |
| spdlog | 1.17.0, pinned through the vcpkg manifest (`vcpkg.json`) | MIT | the logging of the application and of the audit trail (the header only variant, no runtime library) | yes, header only |
| libarchive | 3.8.5, pinned through the vcpkg manifest (`vcpkg.json`) | **BSD-2-Clause** | the read only listing of the entries of an archive (the archive engine) | yes (the engine is optional at build time, the runtime library ships with the portable distribution) |
| bzip2 | 1.0.8 (licence `bzip2-1.0.6`), dependency of the libarchive port | bzip2-1.0.6 | the bzip2 compression filter of the archive engine | yes, as a runtime library of libarchive (`bz2.dll`) |
| xz / liblzma | 5.8.2, dependency of the libarchive port | public domain (XZ Utils licence) | the lzma compression filter of the archive engine | yes, as a runtime library of libarchive (`liblzma.dll`) |
| lz4 | 1.10.0, dependency of the libarchive port | BSD-2-Clause | the lz4 compression filter of the archive engine | yes, as a runtime library of libarchive (`lz4.dll`) |
| zstd | 1.5.7, dependency of the libarchive port | BSD-3-Clause OR GPL-2.0-only (the BSD-3-Clause option is used) | the zstd compression filter of the archive engine | yes, as a runtime library of libarchive (`zstd.dll`) |
| pe-parse | 2.1.1, pinned through the vcpkg manifest (`vcpkg.json`) | **MIT** | the deep structures of a PE file (the imports, the exports, the resources, the Rich header); it is linked into `meowsec.exe` | yes, as a runtime library (`pe-parse.dll` ships with the portable distribution) |
| QPDF (libqpdf) | 12.3.2, pinned through the vcpkg manifest (`vcpkg.json`) | **Apache-2.0 AND MIT** | the structural inspection of PDF documents; it is **linked into the helper process** `meowsec_pdf_helper.exe`, not into `meowsec.exe` | yes, as a runtime library of the helper (`qpdf30.dll` ships with the portable distribution) |
| Exiv2 | 0.28.9, scoped overlay port `third_party/ports/exiv2/` (SHA-512 verified) | **GPL-2.0-or-later** | image metadata extraction (EXIF, IPTC, XMP); **linked only into the isolated helper process** `meowsec_exiv2_helper.exe`, never into `meowsec.exe` | optional at runtime (`exiv2.dll` ships with the portable distribution; falls back to built-in if absent) |
| Expat | 2.7.4, dependency of Exiv2 (`xmp` feature) | MIT | XML parser for Exiv2 XMP support (`libexpat.dll`, used by `exiv2.dll`) | with the Exiv2 helper |
| inih | 62, dependency of Exiv2 | BSD-3-Clause | INI parser statically linked into `exiv2.dll` | with the Exiv2 helper |
| MediaInfoLib | 26.1 (`v26.01`), pinned through the vcpkg manifest (`vcpkg.json`, `curl` OFF) | **BSD-2-Clause** | audio/video container and stream metadata; **linked only into the isolated helper process** `meowsec_media_helper.exe`, never into `meowsec.exe` | optional at runtime (`mediainfo.dll` ships with the portable distribution; reports `tool-unavailable` if absent) |
| ZenLib (`libzen`) | 0.4.41, dependency of MediaInfoLib | Zlib | utility library statically linked into `mediainfo.dll` | with the MediaInfo helper |
| tinyxml2 | 11.0.0, dependency of MediaInfoLib | Zlib | XML parser (`tinyxml2.dll`, used by `mediainfo.dll`) | with the MediaInfo helper |
| the Rijndael implementation of QPDF | part of QPDF 12.3.2 | public domain | the AES support of QPDF | with the helper |
| sphlib (the embedded SHA-2 code of QPDF) | 3.0, part of QPDF 12.3.2 | MIT style | the SHA-256 support of QPDF | with the helper |
| ExifTool | not installed on the build machine | GPL-1.0-or-later (Perl distribution) | metadata extraction | optional, external process |
| YARA (command line tool) | not installed on the build machine | BSD-3-Clause | pattern matching | optional, external process (only used if the build does not contain libyara) |

Nothing from the optional tools is linked or embedded; MeowSec only starts them
as separate processes when they are present on the machine. No additional
license obligation arises from their use.

### The PDF helper process

QPDF is linked into `meowsec_pdf_helper.exe`, a separate program that is
delivered next to `meowsec.exe`. **The reason is security containment and not
the licence**: QPDF is Apache-2.0 and could be linked into the MIT binary
without any licence issue. The separation keeps a fault of the PDF parser away
from the analysis and makes a hard time limit possible.

The Apache License 2.0 requires that the licence text and the attribution
notices of QPDF are reproduced when the work is redistributed. The upstream
`NOTICE.md` of QPDF 12.3.2 is reproduced below; the licence text itself is
part of the QPDF source and is available with the pinned port.

```
qpdf is copyright (c) 2005-2021 Jay Berkenbilt, 2022-2026 Jay Berkenbilt and Manfred Holger

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.

Versions of qpdf prior to version 7 were released under the terms of version 2.0 of the Artistic License. At your option, you may continue to consider qpdf to be licensed under those terms.

The qpdf distribution includes a copy of qtest, which is released under the terms of the version 2.0 of the Artistic license. qtest is not compiled into the library and is not part of the helper.

The Rijndael encryption implementation used as the basis for AES encryption and decryption support comes from Philip J. Erdelsky's public domain implementation. The files libqpdf/rijndael.cc and libqpdf/qpdf/rijndael.h remain in the public domain.

The embedded sha2 code comes from sphlib 3.0 (http://www.saphir2.com/sphlib/), which is distributed under the following terms:

  Copyright (c) 2007-2011 Projet RNRT SAPHIR

  Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

The runtime libraries of QPDF that belong to the helper are `qpdf30.dll`
(QPDF itself), `jpeg62.dll` and `turbojpeg.dll` (libjpeg-turbo 3.1.3,
BSD-3-Clause) and `zlib1.dll` (zlib 1.3.1).

### The Exiv2 helper process

Exiv2 0.28.9 is licensed under **GNU General Public License v2.0 or later
(GPL-2.0-or-later)**. It is linked **only** into the separate helper executable
`meowsec_exiv2_helper.exe` (never into `meowsec.exe`), which communicates with
`meowsec.exe` over stdout JSON via `CreateProcessW`.

* `meowsec.exe` stays MIT-licensed and does not link or import `exiv2.dll` or
  `libexpat.dll`.
* `meowsec_exiv2_helper.exe` and `exiv2.dll` are distributed under
  **GPL-2.0-or-later**. When redistributing the portable package containing the
  Exiv2 helper, the full GPL-2.0-or-later license text (`LICENSES\exiv2.txt`,
  sourced from Exiv2 0.28.9 `COPYING`) and the corresponding source / written
  offer obligations apply to the helper executable and `exiv2.dll`.
* Transitive dependencies of `exiv2.dll`: Expat 2.7.4 (MIT, `libexpat.dll`,
  notice in `LICENSES\expat.txt`), inih 62 (BSD-3-Clause, statically linked into
  `exiv2.dll`, notice in `LICENSES\inih.txt`), and zlib 1.3.1 (Zlib, `zlib1.dll`).

### The MediaInfo helper process

MediaInfoLib 26.1 (`v26.01`) is licensed under **BSD-2-Clause**, and its
transitive dependencies ZenLib (`0.4.41`, statically linked into
`mediainfo.dll`), tinyxml2 (`11.0.0`, `tinyxml2.dll`), and zlib (`1.3.1`,
`zlib1.dll`) are licensed under **Zlib**. All of them are permissive licenses
with no copyleft obligation.

* MediaInfoLib is linked **only** into `meowsec_media_helper.exe` (never into
  `meowsec.exe` or `meowsec_core.lib`) for fault/timeout containment and
  bounded streaming isolation.
* Redistribution requires retaining the copyright and disclaimer notices
  bundled in `LICENSES\libmediainfo.txt`, `LICENSES\libzen.txt`,
  `LICENSES\tinyxml2.txt`, and `LICENSES\zlib.txt`.

SQLite is in the public domain, so the pinned `sqlite3.dll` of the portable
distribution does not add any license obligation to the MIT licensed tool. The
exact version and the sources are documented in `vcpkg.json` and can be
reproduced with `vcpkg install --triplet x64-windows` in the project root.

## 3. Code that was written for this project

The following components are original work and are covered by the MIT license
of this repository:

* `src/detection/mini_yara.cpp` - an original engine for a documented subset
  of the YARA rule language (ADR-0005).

The own JSON implementation (`src/json/json.cpp`) existed only because no
JSON library could be fetched at the time (ADR-0003). It was replaced by
nlohmann/json in phase M2 (ADR-0012) and is no longer part of the project.

The own MD5 implementation (`src/analyzers/md5.cpp`) existed because the
Windows CNG was believed to have no MD5 provider. That belief was wrong
(ADR-0002); the implementation was removed in phase M3 after a differential
test proved that the CNG produces the same digests.

The architecture audit assumed that libmagic is GPL-2.0-or-later and
recommended keeping it out of the executable. The licence was checked at the
pinned vcpkg baseline before the integration: libmagic (the `file` project)
is **BSD-2-Clause**, the magic database belongs to the same licence, and the
Windows dependencies (`dirent`, MIT; `tre`, BSD-2-Clause) are permissive as
well (ADR-0015). The library is therefore linked into the executable and the
MIT binary stays MIT.

The logging uses spdlog (MIT). Only the header only variant is used, so the
portable distribution does not grow by a runtime library and no additional
licence obligation arises. The `fmt` feature of the port is switched off: the
formatting uses `std::format` of the C++ standard library, therefore the
`fmt` library is not part of the dependency tree at all (ADR-0016).

## 4. Trademarks

"Microsoft", "Windows", "Windows NT" and "ExifTool" are trademarks of their
respective owners. MeowSec is an independent project and is not affiliated
with them.
