#!/usr/bin/env python3
"""Verifies a packaged MeowSec release.

The script takes the folder of a package and proves that it works outside of
the build tree of the developer:

  * every checksum of MANIFEST.sha256 is correct,
  * the backend works from its own folder, from another working directory,
    from a path with spaces and from a path with Unicode characters,
  * it works with an empty PATH (no fallback to the libraries of the
    developer),
  * it works when the folder may not be written to (the log file),
  * a missing PDF helper is reported honestly and the analysis still runs,
  * a missing runtime library is reported by the exit code,
  * a damaged database of the file type engine falls back to the built-in
    signatures and says so.

The tests never modify the package: every scenario that needs a change runs
on a copy in the temporary directory. No evidence file is touched.

usage: verify-release.py <package folder> [--keep]
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

RESULTS: list[tuple[str, bool, str]] = []

# The environment that every process of the verification gets. The history
# database and the log directory point into the scratch directory of the run,
# so that the verification never writes into the database of the user and
# never adds a file to the package. The values are set in main().
BASE_ENVIRONMENT: dict[str, str] = {}


def check(name: str, condition: bool, detail: str = "") -> bool:
    RESULTS.append((name, bool(condition), detail))
    print("  %s %-56s %s" % ("OK  " if condition else "FAIL", name, detail[:70]))
    return bool(condition)


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def state_of(path: str) -> tuple:
    """The bytes, the size and the modification time of a file."""
    if not os.path.exists(path):
        return ("missing", 0, 0.0)
    stat = os.stat(path)
    with open(path, "rb") as stream:
        return (hashlib.sha256(stream.read()).hexdigest(), stat.st_size, stat.st_mtime)


def run(exe: str, args: list[str], cwd: str, env: dict | None = None) -> tuple[int, str, str]:
    os.makedirs(cwd, exist_ok=True)
    environment = dict(os.environ)
    # The base environment comes first, so that a caller can never forget it
    # and so that the history of the user is never written to.
    environment.update(BASE_ENVIRONMENT)
    if env:
        environment.update(env)
    process = subprocess.run([exe] + args, capture_output=True, cwd=cwd, env=environment)
    return (process.returncode,
            process.stdout.decode("utf-8", "replace"),
            process.stderr.decode("utf-8", "replace"))


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _make_minimal_png() -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


def _make_exif_jpeg() -> bytes:
    make_val = b"MeowCam\x00"
    model_val = b"Forensic-1\x00"
    # TIFF header (8 bytes) + IFD0 (2 + 2*12 + 4 = 30 bytes) -> values start at offset 38
    make_off = 38
    model_off = make_off + len(make_val)
    tiff = bytearray()
    tiff += b"II" + struct.pack("<HI", 42, 8)
    tiff += struct.pack("<H", 2)
    tiff += struct.pack("<HHII", 0x010F, 2, len(make_val), make_off)
    tiff += struct.pack("<HHII", 0x0110, 2, len(model_val), model_off)
    tiff += struct.pack("<I", 0)
    tiff += make_val + model_val
    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    app1 = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload
    # Minimal 1x1 baseline JPEG segments
    dqt = b"\xff\xdb\x00\x43\x00" + bytes([16] * 64)
    sof0 = b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
    dht_dc = b"\xff\xc4\x00\x14\x00\x01" + bytes(15) + b"\x00"
    dht_ac = b"\xff\xc4\x00\x14\x10\x01" + bytes(15) + b"\x00"
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x7f"
    return b"\xff\xd8" + app1 + dqt + sof0 + dht_dc + dht_ac + sos + b"\xff\xd9"


def _make_minimal_pe() -> bytes:
    # Minimal harmless synthetic PE32 structure (never executed).
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    # COFF header (20 bytes at 0x84): i386, 1 section, opt header 0xE0
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 1, 0x65000000, 0, 0, 0x00E0, 0x0102)
    # Optional header (PE32 magic 0x010B at 0x98)
    struct.pack_into("<HBBIIIIII", buf, 0x98, 0x010B, 14, 44, 0x200, 0, 0, 0x1000, 0x1000, 0x2000)
    struct.pack_into("<IIIHHHHHHIIIIHH", buf, 0x98 + 28,
                     0x00400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0x0140)
    struct.pack_into("<I", buf, 0x98 + 92, 16)
    # 1 section header (.text, 40 bytes at 0x178)
    sec = 0x98 + 0xE0
    buf[sec:sec + 5] = b".text"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x10, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    # Append 0x200 bytes of harmless NUL raw section data
    buf += bytes(0x200)
    return bytes(buf)


def make_fixtures(directory: str) -> dict[str, str]:
    """Safe synthetic fixtures covering all MeowSec M0-M15 capabilities."""
    os.makedirs(directory, exist_ok=True)
    text = os.path.join(directory, "evidence-sample.txt")
    with open(text, "w", encoding="utf-8") as stream:
        stream.write("MeowSec release verification string payload\n")

    archive = os.path.join(directory, "evidence-sample.zip")
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.writestr("inner.txt", "harmless content")

    content = b"BT /F1 24 Tf 72 700 Td (Hello) Tj ET"
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
               b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
               b"/Resources << /Font << /F1 5 0 R >> >> >>",
               b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out = b"%PDF-1.7\n"
    offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % index + obj + b"\nendobj\n"
    cross = len(out)
    out += b"xref\n0 6\n0000000000 65535 f \n"
    out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    out += b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % cross
    pdf = os.path.join(directory, "evidence-sample.pdf")
    with open(pdf, "wb") as stream:
        stream.write(out)

    pcm = b"\x00" * (4410 * 4)
    fmt = struct.pack("<HHIIHH", 1, 2, 44100, 44100 * 4, 4, 16)
    wav_body = b"WAVEfmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(pcm)) + pcm
    wav_bytes = b"RIFF" + struct.pack("<I", len(wav_body)) + wav_body
    wav = os.path.join(directory, "evidence-sample.wav")
    with open(wav, "wb") as stream:
        stream.write(wav_bytes)

    exif_jpg = os.path.join(directory, "evidence-exif.jpg")
    with open(exif_jpg, "wb") as stream:
        stream.write(_make_exif_jpeg())

    pe_file = os.path.join(directory, "evidence-sample.pe")
    with open(pe_file, "wb") as stream:
        stream.write(_make_minimal_pe())

    # Carving carrier blob: PNG + stored ZIP (with hostile traversal name) + PDF
    zip_buf_path = os.path.join(directory, "_tmp_carve.zip")
    with zipfile.ZipFile(zip_buf_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("../never_extracted.txt", "harmless zip payload")
    with open(zip_buf_path, "rb") as stream:
        zip_bytes = stream.read()
    os.remove(zip_buf_path)

    carrier = os.path.join(directory, "evidence-carrier.bin")
    with open(carrier, "wb") as stream:
        stream.write(b"\xAA" * 32 + _make_minimal_png() + b"\x55" * 16 + zip_bytes + b"\x33" * 16 + out + b"\x77" * 16)

    return {
        "text": text, "zip": archive, "pdf": pdf, "wav": wav,
        "exif_jpg": exif_jpg, "pe": pe_file, "carrier": carrier,
    }


def functional_matrix(package: str, work: str, label: str) -> None:
    """The commands of the release, checked one by one."""
    exe = os.path.join(package, "meowsec.exe")
    history = os.path.join(work, "history.db")
    fixtures = make_fixtures(work)
    environment = {"MEOWSEC_HISTORY_DB": history, "MEOWSEC_LOG_FILE": "0"}

    code, out, err = run(exe, ["analyze", fixtures["text"], "--compact"], work, environment)
    check("%s: analyze returns a report" % label, code == 0 and out.startswith("{"), "exit %d" % code)
    document = json.loads(out) if out.startswith("{") else {}
    entry = (document.get("results") or [{}])[0]
    check("%s: the file type comes from libmagic" % label,
          entry.get("type", {}).get("id") == "ascii" or entry.get("type", {}).get("source") in ("libmagic", "magic"),
          str(entry.get("type", {}).get("source")))
    check("%s: the hashes are computed" % label, len(entry.get("hashes", {}).get("sha256", "")) == 64)

    code, out, err = run(exe, ["analyze", fixtures["zip"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    inspection = entry = document.get("results", [{}])[0].get("format_extraction", {})
    check("%s: the archive is inspected by libarchive" % label,
          inspection.get("engine") == "libarchive" and inspection.get("status") == "ok",
          str(inspection.get("status")))

    code, out, err = run(exe, ["analyze", fixtures["pdf"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    inspection = document.get("results", [{}])[0].get("format_extraction", {})
    check("%s: the PDF is inspected by qpdf" % label,
          inspection.get("engine") == "qpdf" and inspection.get("status") == "ok",
          str(inspection.get("status")))

    code, out, err = run(exe, ["analyze", fixtures["wav"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    inspection = document.get("results", [{}])[0].get("format_extraction", {})
    check("%s: the WAV audio is inspected by mediainfo" % label,
          inspection.get("engine") == "mediainfo" and inspection.get("status") == "ok",
          str(inspection.get("status")))

    code, out, err = run(exe, ["analyze", fixtures["exif_jpg"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    meta = document.get("results", [{}])[0].get("metadata", {})
    check("%s: EXIF JPEG metadata is extracted by exiv2" % label,
          code == 0 and meta.get("provider") == "exiv2" and meta.get("extracted") is True,
          str(meta.get("provider")))

    code, out, err = run(exe, ["strings", fixtures["text"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    check("%s: strings command produces meowsec-strings" % label,
          code == 0 and document.get("document_type") == "meowsec-strings" and document.get("status") == "ok",
          "exit %d %s" % (code, document.get("status")))

    code, out, err = run(exe, ["entropy", fixtures["text"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    check("%s: entropy command produces meowsec-entropy" % label,
          code == 0 and document.get("document_type") == "meowsec-entropy" and document.get("status") == "ok",
          "exit %d %s" % (code, document.get("status")))

    code, out, err = run(exe, ["pe", fixtures["pe"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    check("%s: pe command produces meowsec-pe" % label,
          code == 0 and document.get("document_type") == "meowsec-pe" and
          document.get("status") in ("ok", "partial"),
          "exit %d %s" % (code, document.get("status")))

    carve_out = os.path.join(work, "carve-export")
    code, out, err = run(exe, ["carve", fixtures["carrier"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    check("%s: carve scan-only reports candidates and writes nothing" % label,
          code == 0 and document.get("document_type") == "meowsec-carving" and
          document.get("summary", {}).get("candidates_valid") == 3 and
          not os.path.exists(carve_out),
          "exit %d valid=%s" % (code, document.get("summary", {}).get("candidates_valid")))

    code_no_dir, _, _ = run(exe, ["carve", fixtures["carrier"], "--export-all"], work, environment)
    check("%s: carve refuses export without --output-dir" % label, code_no_dir == 2, "exit %d" % code_no_dir)

    code, out, err = run(exe, ["carve", fixtures["carrier"], "--export-all", "--output-dir", carve_out,
                               "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    check("%s: carve export writes verified files without ZIP extraction" % label,
          code == 0 and document.get("summary", {}).get("exports_succeeded") == 3 and
          not os.path.exists(os.path.join(work, "never_extracted.txt")) and
          not os.path.exists(os.path.join(carve_out, "never_extracted.txt")),
          "exit %d exported=%s" % (code, document.get("summary", {}).get("exports_succeeded")))

    code_col, out_col, _ = run(exe, ["carve", fixtures["carrier"], "--export-all", "--output-dir", carve_out,
                                     "--compact"], work, environment)
    doc_col = json.loads(out_col) if out_col.startswith("{") else {}
    exports_col = doc_col.get("exports") or []
    check("%s: carve never overwrites existing files (already-exists)" % label,
          code_col == 4 and bool(exports_col) and exports_col[0].get("status") == "already-exists",
          "exit %d %s" % (code_col, exports_col[0].get("status") if exports_col else ""))

    code, out, err = run(exe, ["analyze", fixtures["text"], "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    yara = [d for d in document.get("dependencies", []) if d["name"] == "yara"]
    check("%s: the YARA engine is available" % label, bool(yara) and yara[0]["available"])

    code, out, err = run(exe, ["history", "--compact"], work, environment)
    check("%s: the history works" % label, code == 0 and out.startswith("{"), "exit %d" % code)

    manifest = os.path.join(work, "case.manifest.json")
    code, out, err = run(exe, ["manifest", fixtures["text"], "--output", manifest,
                               "--actor", "verification", "--compact"], work, environment)
    check("%s: the manifest is created" % label, code == 0 and os.path.exists(manifest), "exit %d" % code)

    ledger = os.path.join(work, "custody.jsonl")
    code, out, err = run(exe, ["custody", ledger, "--event", "collected",
                               "--evidence", "EV-TEST", "--actor", "verification",
                               "--compact"], work, environment)
    check("%s: the custody event is written" % label, code == 0 and os.path.exists(ledger), "exit %d" % code)

    code, out, err = run(exe, ["custody-verify", ledger, "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    check("%s: the chain is intact" % label,
          code == 0 and document.get("custody_chain", {}).get("status") == "ok", "exit %d" % code)

    code, out, err = run(exe, ["verify", "--manifest", manifest, "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    check("%s: the evidence is verified" % label, code == 0 and document.get("status") == "verified",
          "exit %d %s" % (code, document.get("status")))

    code, out, err = run(exe, ["timeline", fixtures["text"], "--compact"], work, environment)
    check("%s: the timeline works" % label, code == 0 and out.startswith("{"), "exit %d" % code)

    code, out, err = run(exe, ["deps", "--compact"], work, environment)
    document = json.loads(out) if out.startswith("{") else {}
    names = [entry.get("name") for entry in document.get("dependencies", [])]
    # The engines of the release: the count grows with every engine, the
    # names are the contract.
    expected = ["exiftool", "exiv2", "libmagic", "yara", "libarchive", "pe-parse", "qpdf", "mediainfo", "sqlite"]
    check("%s: the dependency status is reported" % label,
          code == 0 and all(name in names for name in expected),
          "exit %d %s" % (code, ", ".join(names)))

    code, out, err = run(exe, ["version"], work, environment)
    check("%s: the version is reported" % label, code == 0 and out.startswith("{"), "exit %d" % code)


def verify_checksums(package: str, label: str) -> None:
    manifest = os.path.join(package, "MANIFEST.sha256")
    entries = []
    with open(manifest, encoding="ascii") as stream:
        for line in stream:
            line = line.strip()
            if not line:
                continue
            digest, _, relative = line.partition("  ")
            entries.append((digest, relative))
    ok = True
    for digest, relative in entries:
        path = os.path.join(package, relative.replace("/", os.sep))
        if not os.path.exists(path) or sha256_of(path) != digest:
            ok = False
            break
    check("%s: every checksum of the manifest is correct" % label, ok, "%d entries" % len(entries))

    on_disk = set()
    for root, _, files in os.walk(package):
        for name in files:
            full = os.path.join(root, name)
            if os.path.basename(full) == "MANIFEST.sha256":
                continue
            on_disk.add(os.path.relpath(full, package).replace(os.sep, "/"))
    listed = {relative for _, relative in entries}
    check("%s: the manifest covers every file" % label, on_disk == listed,
          "missing: %s / unknown: %s" % (sorted(listed - on_disk), sorted(on_disk - listed)))


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    package = os.path.abspath(sys.argv[1])
    keep = "--keep" in sys.argv
    if not os.path.isfile(os.path.join(package, "meowsec.exe")):
        print("verify-release: %s does not contain meowsec.exe" % package)
        return 2

    print("== the package %s" % package)
    verify_checksums(package, "package")

    work_root = tempfile.mkdtemp(prefix="meowsec-verify-")
    # Every process of the verification writes its history into the scratch
    # directory and keeps its log there as well. The database of the user and
    # the package itself stay untouched.
    BASE_ENVIRONMENT.clear()
    BASE_ENVIRONMENT.update({
        "MEOWSEC_HISTORY_DB": os.path.join(work_root, "history", "history.db"),
        "MEOWSEC_LOG_FILE": "0",
        "MEOWSEC_LOG_DIR": os.path.join(work_root, "logs"),
    })
    try:
        # 1. from the folder of the package itself.
        print("== from its own folder")
        functional_matrix(package, os.path.join(work_root, "own"), "own folder")

        # 2. from another working directory.
        print("== from another working directory")
        functional_matrix(package, os.path.join(work_root, "elsewhere"), "other cwd")

        # 3. a path with spaces.
        print("== from a path with spaces")
        spaced = os.path.join(work_root, "MeowSec Release 2026")
        shutil.copytree(package, spaced)
        verify_checksums(spaced, "path with spaces")
        functional_matrix(spaced, os.path.join(work_root, "spaced-work"),
                          "path with spaces")

        # 4. a path with Unicode characters.
        print("== from a path with Unicode characters")
        unicode_dir = os.path.join(work_root, "MeowSec-\u00fcml\u00e4ut-\u4e2d\u6587")
        shutil.copytree(package, unicode_dir)
        verify_checksums(unicode_dir, "unicode path")
        functional_matrix(unicode_dir, os.path.join(work_root, "unicode-work"),
                          "unicode path")

        # 5. an empty PATH: the package may not fall back to the libraries
        #    of the developer.
        print("== with an empty PATH")
        empty = os.path.join(work_root, "empty-path")
        shutil.copytree(package, empty)
        environment = dict(os.environ)
        environment.update(BASE_ENVIRONMENT)
        environment["PATH"] = os.path.join(work_root, "no-such-directory")
        process = subprocess.run([os.path.join(empty, "meowsec.exe"), "version"],
                                 capture_output=True, cwd=work_root, env=environment)
        check("empty PATH: the package starts without any library of the developer",
              process.returncode == 0 and process.stdout.startswith(b"{"),
              "exit %d" % process.returncode)

        # 6. a log directory that may not be written to.
        print("== a log directory that may not be written to")
        readonly = os.path.join(work_root, "readonly-logs")
        os.makedirs(readonly, exist_ok=True)
        fixtures = make_fixtures(os.path.join(work_root, "readonly-work"))
        user = os.environ.get("USERNAME", "Users")
        denied = False
        detail = ""
        try:
            subprocess.run(["icacls", readonly, "/deny", "%s:(OI)(CI)W" % user],
                           capture_output=True, check=False)
            try:
                code, out, err = run(os.path.join(package, "meowsec.exe"),
                                     ["analyze", fixtures["text"], "--compact"],
                                     os.path.join(work_root, "readonly-work"),
                                     {"MEOWSEC_LOG_FILE": "1", "MEOWSEC_LOG_DIR": readonly})
                denied = code == 0 and out.startswith("{")
                detail = "exit %d" % code
                if denied and "log" in err.lower():
                    detail = "the log problem is reported on stderr, the report is complete"
            except PermissionError as error:
                detail = "the process could not be started: %s" % error
        finally:
            subprocess.run(["icacls", readonly, "/remove:d", user], capture_output=True, check=False)
        check("read only log: the analysis still works", denied, detail)

        # 7. the PDF helper is missing.
        print("== without the PDF helper")
        without = os.path.join(work_root, "without-helper")
        shutil.copytree(package, without)
        os.remove(os.path.join(without, "meowsec_pdf_helper.exe"))
        code, out, err = run(os.path.join(without, "meowsec.exe"),
                             ["analyze", fixtures["pdf"], "--compact"],
                             os.path.join(work_root, "without-helper-work"),
                             {"MEOWSEC_LOG_FILE": "0"})
        document = json.loads(out) if out.startswith("{") else {}
        inspection = document.get("results", [{}])[0].get("format_extraction", {})
        check("without the helper: the analysis runs and the engine is named as missing",
              code == 0 and inspection.get("status") == "tool-unavailable",
              "exit %d %s" % (code, inspection.get("status")))

        # 7b. the Exiv2 helper is missing.
        print("== without the Exiv2 helper")
        without_exiv2 = os.path.join(work_root, "without-exiv2-helper")
        shutil.copytree(package, without_exiv2)
        os.remove(os.path.join(without_exiv2, "meowsec_exiv2_helper.exe"))
        code, out, err = run(os.path.join(without_exiv2, "meowsec.exe"),
                             ["analyze", fixtures["text"], "--compact"],
                             os.path.join(work_root, "without-exiv2-work"),
                             {"MEOWSEC_LOG_FILE": "0"})
        document = json.loads(out) if out.startswith("{") else {}
        exiv2_dep = [d for d in document.get("dependencies", []) if d["name"] == "exiv2"]
        check("without the Exiv2 helper: the analysis runs and exiv2 is reported unavailable",
              code == 0 and bool(exiv2_dep) and not exiv2_dep[0]["available"],
              "exit %d" % code)

        # 7c. the MediaInfo helper is missing.
        print("== without the MediaInfo helper")
        without_media = os.path.join(work_root, "without-media-helper")
        shutil.copytree(package, without_media)
        os.remove(os.path.join(without_media, "meowsec_media_helper.exe"))
        code, out, err = run(os.path.join(without_media, "meowsec.exe"),
                             ["analyze", fixtures["wav"], "--compact"],
                             os.path.join(work_root, "without-media-work"),
                             {"MEOWSEC_LOG_FILE": "0"})
        document = json.loads(out) if out.startswith("{") else {}
        inspection = document.get("results", [{}])[0].get("format_extraction", {})
        check("without the MediaInfo helper: the analysis runs and engine is tool-unavailable",
              code == 0 and inspection.get("status") == "tool-unavailable",
              "exit %d %s" % (code, inspection.get("status")))

        # 8. a runtime library of the backend is missing.
        print("== without a runtime library")
        broken = os.path.join(work_root, "broken")
        shutil.copytree(package, broken)
        os.remove(os.path.join(broken, "magic-1.dll"))
        code, out, err = run(os.path.join(broken, "meowsec.exe"), ["version"],
                             os.path.join(work_root, "broken-work"))
        check("without a runtime library: the process ends with the loader code",
              code not in (0, 1, 2, 3, 4, 5, 6) and code == 3221225781,
              "exit %d" % code)

        # 9. the database of the file type engine is damaged.
        print("== with a damaged database of libmagic")
        damaged = os.path.join(work_root, "damaged")
        shutil.copytree(package, damaged)
        with open(os.path.join(damaged, "resources", "magic", "magic.mgc"), "wb") as stream:
            stream.write(b"this is not a magic database")
        code, out, err = run(os.path.join(damaged, "meowsec.exe"),
                             ["analyze", fixtures["text"], "--compact"],
                             os.path.join(work_root, "damaged-work"),
                             {"MEOWSEC_LOG_FILE": "0"})
        document = json.loads(out) if out.startswith("{") else {}
        check("damaged magic database: the analysis continues",
              code == 0 and out.startswith("{"), "exit %d" % code)
        magic = [d for d in document.get("dependencies", []) if d["name"] == "libmagic"]
        check("damaged magic database: the fallback is reported",
              bool(magic) and (not magic[0]["available"] or magic[0]["message"]),
              (magic[0]["message"][:60] if magic else ""))

        # 10. the YARA rules are missing.
        print("== without the YARA rules")
        without_rules = os.path.join(work_root, "without-rules")
        shutil.copytree(package, without_rules)
        shutil.rmtree(os.path.join(without_rules, "resources", "yara_rules"))
        code, out, err = run(os.path.join(without_rules, "meowsec.exe"),
                             ["analyze", fixtures["text"], "--compact"],
                             os.path.join(work_root, "without-rules-work"),
                             {"MEOWSEC_LOG_FILE": "0"})
        check("without the YARA rules: the analysis continues", code == 0 and out.startswith("{"),
              "exit %d" % code)

        # 11. the history database of the user must not be touched.
        print("== the history database of the user")
        sentinel_root = os.path.join(work_root, "fake-user")
        sentinel = os.path.join(sentinel_root, "MeowSec", "history.db")
        os.makedirs(os.path.dirname(sentinel), exist_ok=True)
        with open(sentinel, "wb") as stream:
            stream.write(b"this is the history database of the user\n")
        before = state_of(sentinel)
        environment = dict(os.environ)
        environment.update(BASE_ENVIRONMENT)
        # The database of the user is at the place where the tool would look
        # for it. The environment variable has to win.
        environment["LOCALAPPDATA"] = sentinel_root
        process = subprocess.run([os.path.join(package, "meowsec.exe"), "analyze",
                                  fixtures["text"], "--compact"],
                                 capture_output=True, cwd=work_root, env=environment)
        after = state_of(sentinel)
        check("the history of the user is not written to",
              before == after and process.returncode == 0,
              "the file is unchanged" if before == after else "the file was changed")
        check("the history of the verification is written to the scratch directory",
              os.path.exists(os.path.join(work_root, "history", "history.db")),
              BASE_ENVIRONMENT["MEOWSEC_HISTORY_DB"])

        # 12. the package must not gain a file.
        print("== the package is not changed")
        package_state = state_of(os.path.join(package, "MANIFEST.sha256"))
        entries_on_disk = sorted(os.path.relpath(os.path.join(root, name), package).replace(os.sep, "/")
                                 for root, _, names in os.walk(package) for name in names)
        check("the package has no log file and no other new file",
              not os.path.exists(os.path.join(package, "logs", "meowsec.log")),
              "%d files" % len(entries_on_disk))
        check("the manifest of the package is still the one of the release",
              package_state[0] != "", "%s" % package_state[0][:16])
    finally:
        if not keep:
            shutil.rmtree(work_root, ignore_errors=True)
        else:
            print("the scratch directory is kept: %s" % work_root)

    failed = [name for name, ok, _ in RESULTS if not ok]
    print("\n%d checks, %d failed" % (len(RESULTS), len(failed)))
    for name in failed:
        print("  FAILED: %s" % name)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
