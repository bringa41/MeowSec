# MeowSec — Professor Demonstration Guide (Case 2026-M17)

This guide presents a complete, reproducible, 5-to-8-minute forensic triage
demonstration of **MeowSec 0.1.0** using only harmless synthetic fixtures in
[`samples/demo_case/evidence/`](../samples/demo_case/evidence/).

You can run every step manually from PowerShell or execute the automated
verifier:

```powershell
python scripts\run-demo.py --package dist\MeowSec-Release
```

---

## 1. Investigation Objective

An examiner receives a suspect drop folder (`samples\demo_case\evidence\`)
containing nine files of mixed types. The objective is to:

1. Establish intake integrity (hashing, evidence manifest, hash-chained custody
   ledger, MACB timestamps) without altering a single byte of source evidence.
2. Triage the folder in one pass (`batch`) to surface disguised file types,
   duplicate artifacts, YARA markers, archive path-traversal flags, image EXIF
   metadata, audio container metadata, and PE headers.
3. Perform targeted single-file deep dives (`strings`, `entropy`, `pe`, `carve`)
   on artifacts of interest.
4. Safely carve embedded files into a separate case output folder without
   overwriting existing files or extracting carved archives.
5. Verify post-examination integrity against the intake manifest and custody
   checkpoint.

---

## 2. Synthetic Demonstration Dataset

All nine files are committed in `samples/demo_case/evidence/` and can be
deterministically regenerated with `python scripts/make-demo-case.py`. They
contain **zero real personal data, zero malware, and zero harmful executable
payloads**.

| File | Construction | Capability demonstrated | Expected finding / observation |
| --- | --- | --- | --- |
| `readme_intake.txt` | UTF-8 note containing `MEOWSEC_TEST_MARKER` | Identification, SHA-256/MD5, YARA, MACB timeline | `type.id: "text"`, YARA `MeowSec_Demo_Text_Marker` (`info`), 4 MACB timestamps |
| `subfolder/copy_readme.txt` | Byte-identical copy of `readme_intake.txt` | `batch` duplicate detection | Duplicate group reported (`groups >= 1`, `redundant_bytes > 0`) |
| `receipt_scan.jpg` | Valid minimal PNG bytes named `.jpg` | Content identification + extension mismatch (`MS-EXT-001`) | `type.id: "png"`, `extension_mismatch.mismatched: true` (`high` indicator) |
| `camera_evidence.jpg` | Minimal JPEG with synthetic EXIF + GPS (`48°51'24"N, 2°21'7"E`) | Isolated **Exiv2** image metadata helper (M13) | `metadata.provider: "exiv2"`, `Camera.Make: "MeowCam"`, `Camera.Model: "Forensic-1"`, `GPS.Latitude` |
| `voice_memo.wav` | 0.1 s silent stereo 16-bit 44.1 kHz PCM WAV | Isolated **MediaInfoLib** audio helper (M14) | `format_extraction.engine: "mediainfo"`, `status: "ok"`, `audio_streams[0].format: "PCM"` |
| `case_bundle.zip` | Stored ZIP containing `notes.txt` and `../escape_demo.txt` | Read-only **libarchive** inspection (never extracts) | `format_extraction.engine: "libarchive"`, `traversal_path: true`, 0 files extracted |
| `statement.pdf` | Valid 1-page synthetic PDF | Isolated **QPDF** PDF helper | `format_extraction.engine: "qpdf"`, `page_count: 1`, `status: "ok"` |
| `utility_stub.bin` | Minimal synthetic PE32 structure (harmless zeroed `.text`) | Static **`pe`** deep dive (M12) + built-in PE metadata (M12.1) | `meowsec-pe`: `PE32`, `0x014C`, 1 section; `analyze` populates `PE.Machine` |
| `memory_slice.bin` | 4 KiB zero block + ASCII/UTF-16LE tokens + embedded PNG, stored ZIP (`../never_extracted_carve.txt`), and PDF | **`strings`** & **`entropy`** (M11) + **`carve`** (M15) | `strings` recovers both tokens; `entropy` shows `0.0` block; `carve` recovers 3 valid files safely without overwriting or extracting ZIPs |

---

## 3. Step-by-Step Investigation Walkthrough

Set a disposable history database and case output folder before running manual
commands so the examiner's personal `%LOCALAPPDATA%\MeowSec\history.db` is
never modified:

```powershell
$caseDir = Join-Path $env:TEMP "meowsec-demo-live"
New-Item -ItemType Directory -Force -Path $caseDir | Out-Null
$env:MEOWSEC_HISTORY_DB = Join-Path $caseDir "demo-history.db"
$exe = ".\dist\MeowSec-Release\meowsec.exe"
$ev  = ".\samples\demo_case\evidence"
```

### Steps 1–3: Intake, Manifest, Chain of Custody & Timeline
```powershell
& $exe version
& $exe deps --compact
& $exe manifest "$ev\memory_slice.bin" --actor "examiner-demo" --output "$caseDir\memory_slice.manifest.json" --compact
# Capture evidence_id from the manifest JSON, then append the intake event:
& $exe custody "$caseDir\custody.jsonl" --event registered --evidence "<EV-ID>" --actor "examiner-demo" --operation "demo intake" --outcome "success" --compact
& $exe timeline "$ev\readme_intake.txt" --compact
```
* **Interpretation**: Intake records cryptographic SHA-256/MD5 digests and
  Windows MACB file timestamps before any analysis begins.

### Step 4: Folder Triage (`batch`)
```powershell
& $exe batch "$ev" --output "$caseDir\batch-triage.json" --compact --quiet
```
* **Expected observations**: Schema `1.1` report with `files_analyzed: 9`,
  `files_failed: 0`, duplicate group (`readme_intake.txt` / `copy_readme.txt`),
  `MS-EXT-001` extension mismatch on `receipt_scan.jpg`, YARA marker on
  `readme_intake.txt`, Exiv2 EXIF on `camera_evidence.jpg`, MediaInfo PCM on
  `voice_memo.wav`, libarchive `traversal_path: true` on `case_bundle.zip`,
  QPDF 1-page PDF on `statement.pdf`, and M12.1 `PE.Machine` on
  `utility_stub.bin`. Notice `batch` does **not** run deep dives (`strings`,
  `entropy`, `pe`, `carve`).

### Step 5: Targeted Strings & Entropy Analysis
```powershell
& $exe strings "$ev\memory_slice.bin" --compact
& $exe entropy "$ev\memory_slice.bin" --compact
```
* **Interpretation**: Recovers both `MeowSecCase2026Ascii` (`ascii`) and
  `MeowSecCase2026Wide` (`utf-16le`) without duplicating regions, and shows a
  `0.0` bits/byte first block followed by higher-entropy embedded data. Strings
  and entropy are **indicators**, never proof of encryption or malware.

### Step 6: Static PE Inspection
```powershell
& $exe pe "$ev\utility_stub.bin" --compact
```
* **Interpretation**: Produces `meowsec-pe` (schema `1.0`) statically (`PE32`,
  machine `0x014C`, `.text` section) without ever loading or executing the file.

### Steps 7–8: Isolated Image, Audio, Archive & PDF Inspection
```powershell
& $exe analyze "$ev\camera_evidence.jpg" --compact
& $exe analyze "$ev\voice_memo.wav" --compact
& $exe analyze "$ev\case_bundle.zip" --compact
& $exe analyze "$ev\statement.pdf" --compact
```
* **Interpretation**: Image metadata uses `ExifTool → Exiv2 → built-in`
  precedence; PDF, Exiv2, and MediaInfo run in separate helper processes with
  hard timeouts and output caps; ZIP inspection never extracts entries.

### Steps 9–11: Bounded File Carving (Scan-Only → Export → Non-Overwrite)
```powershell
# 9. Scan-only default (writes nothing)
& $exe carve "$ev\memory_slice.bin" --compact

# 10a. Export without --output-dir is refused (exit code 2)
& $exe carve "$ev\memory_slice.bin" --export-all

# 10b. Explicit opt-in export (carved ZIP is exported raw, never extracted)
& $exe carve "$ev\memory_slice.bin" --export-all --output-dir "$caseDir\carved" --compact

# 11. Re-running into the same directory triggers CREATE_NEW protection (exit 4, already-exists)
& $exe carve "$ev\memory_slice.bin" --export-all --output-dir "$caseDir\carved" --compact
```

### Step 12: Post-Examination Integrity Verification
```powershell
& $exe verify --manifest "$caseDir\memory_slice.manifest.json" --ledger "$caseDir\custody.jsonl" --expect-hash "<HEAD-HASH>" --compact
& $exe custody-verify "$caseDir\custody.jsonl" --expect-hash "<HEAD-HASH>" --compact
```
* **Expected result**: `status: "verified"` (exit `0`) and `custody_chain.valid: true`
  (exit `0`), confirming zero source evidence modification across the entire run.

---

## 4. Limitations to State Honestly During Presentation

1. **Indicators are not verdicts**: A YARA match or extension mismatch (`MS-EXT-001`) requires human verification; absence of findings never proves a file is safe.
2. **Truncated PDF recovery (F-3)**: QPDF may reconstruct a truncated PDF and return `status: "ok"` with parser warning notes — `ok` means helper inspection finished, not structural perfection.
3. **Partial files in `batch` (F-5)**: When a file is locked/unreadable during an otherwise complete directory walk, `batch` exits `0` while reporting `summary.files_partial` and entry `status: "partial"`.
4. **Carving scope**: Detects contiguous boundaries for 6 formats only (JPEG, PNG, PDF, ZIP, GIF, BMP); fragmented files cannot be reliably recovered, PDF `%%EOF` boundaries are heuristic, and carved ZIPs are never extracted.
5. **Custody chain**: Hash chaining detects modification relative to a trusted checkpoint; it is not a cryptographic digital signature or trusted timestamp authority.
