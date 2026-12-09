#!/usr/bin/env python3
"""The safe fixtures of the forensic validation matrix.

Every fixture is generated here, deterministically, from bytes that are
written in this file. Nothing is downloaded, nothing is copied from a real
case, nothing is executable and nothing contains personal data.

The fixtures are written into a scratch directory that is **not** part of
the repository and **not** part of the release package. The directory is
recreated on every run, so a run always starts from a known state.

usage: fixtures.py <target directory>
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import zipfile

# --- the bytes of the fixtures ------------------------------------------------

TEXT_UTF8 = "MeowSec validation fixture\nZeile mit Umlaut: äöü\n" * 4
TEXT_ASCII = "plain ascii fixture for the validation matrix\n" * 8
TEXT_MARKER = "MEOWSEC_TEST_MARKER\nthis file carries a harmless demo marker\n"

# A PNG of 1x1 pixel, built from its parts (no base64 blob in the source).
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def png_bytes() -> bytes:
    """A valid 1x1 pixel PNG, assembled from the chunks of the format."""
    import zlib

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))

    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)   # 1x1, 8 bit, truecolour
    pixels = b"\x00\x00\x00"                                 # one black pixel
    return (PNG_SIGNATURE
            + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(pixels))
            + chunk(b"IEND", b""))


def pdf_bytes(pages: int = 1, title: bytes = b"MeowSec validation") -> bytes:
    """A minimal but valid PDF with the given number of pages."""
    objects: list[bytes] = []
    kids = " ".join("%d 0 R" % (3 + index) for index in range(pages))
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, pages)).encode("ascii"))
    for _ in range(pages):
        content = b"BT /F1 24 Tf 72 700 Td (Hello) Tj ET"
        objects.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                       b"/Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> >>"
                       % (3 + pages + 1, 3 + pages + 2))
        objects.append(b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(("<< /Title (%s) >>" % title.decode("ascii")).encode("ascii"))

    out = b"%PDF-1.7\n"
    offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % index + obj + b"\nendobj\n"
    cross = len(out)
    out += b"xref\n0 %d\n" % (len(objects) + 1)
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, cross)
    return out


def raw_zip(entries: list[tuple[bytes, bytes]], utf8_flag: bool = True,
            encrypted: bool = False) -> bytes:
    """A ZIP archive written byte by byte.

    It allows the names that the standard library refuses or normalises:
    a name with "../", an absolute name, a drive letter, a UNC path and a
    name with a byte that is not valid UTF-8.
    """
    out = bytearray()
    central = bytearray()
    count = 0
    for raw_name, payload in entries:
        flags = 0
        if utf8_flag:
            flags |= 0x800
        if encrypted:
            flags |= 0x1
        crc = zipfile.crc32(payload) & 0xFFFFFFFF
        offset = len(out)
        name = raw_name
        out += b"PK\x03\x04"
        out += struct.pack("<HHHHHIIIHH", 20, flags, 0, 0, 0, crc,
                           len(payload), len(payload), len(name), 0)
        out += name + payload
        central += b"PK\x01\x02"
        central += struct.pack("<HHHHHHIIIHHHHHII", 20, 20, flags, 0, 0, 0,
                               crc, len(payload), len(payload), len(name), 0, 0, 0, 0, 0, offset)
        central += name
        count += 1
    central_offset = len(out)
    out += central
    out += b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, count, count,
                                       len(central), central_offset, 0)
    return bytes(out)


def build(target: str) -> dict[str, str]:
    """Creates every fixture and returns the map name -> path."""
    os.makedirs(target, exist_ok=True)
    files: dict[str, str] = {}

    def write(name: str, data: bytes) -> str:
        path = os.path.join(target, name)
        with open(path, "wb") as stream:
            stream.write(data)
        files[name] = path
        return path

    def add(zipped: zipfile.ZipFile, name: str, data: str) -> None:
        """Adds an entry with a fixed time stamp, so that the archive is
        byte identical on every run."""
        info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
        info.compress_type = zipped.compression
        info.external_attr = 0o600 << 16
        zipped.writestr(info, data)

    write("text-utf8.txt", TEXT_UTF8.encode("utf-8"))
    write("text-ascii.txt", TEXT_ASCII.encode("ascii"))
    write("marker.txt", TEXT_MARKER.encode("ascii"))
    write("image.png", png_bytes())
    write("document.pdf", pdf_bytes())
    write("unknown.bin", bytes(range(256)) * 4)
    write("empty.bin", b"")
    write("mismatch.jpg", png_bytes())            # a PNG with the name .jpg
    write("name with spaces & (special) #1.txt", TEXT_ASCII.encode("ascii"))
    write("bild-\u00e4\u00f6\u00fc-\u4e2d\u6587.txt", TEXT_UTF8.encode("utf-8"))

    # The archives.
    with zipfile.ZipFile(os.path.join(target, "archive-valid.zip"), "w", zipfile.ZIP_DEFLATED) as zipped:
        add(zipped, "readme.txt", "a harmless entry\n")
        add(zipped, "nested/dir/inner.txt", "a harmless nested entry\n")
    files["archive-valid.zip"] = os.path.join(target, "archive-valid.zip")

    with zipfile.ZipFile(os.path.join(target, "archive-empty.zip"), "w") as zipped:
        pass
    files["archive-empty.zip"] = os.path.join(target, "archive-empty.zip")

    write("archive-malformed.zip", b"PK\x03\x04 this is not a real archive " + bytes(range(64)))

    # The truncation is cut at three different places, because the position of
    # the cut decides whether the damage is detected:
    #   data    - the cut is inside the stored data of an entry
    #   nocentral - the central directory is missing
    #   central - the cut is inside the central directory
    large_entries = [(("payload-%d.bin" % index).encode("ascii"),
                      bytes((index * 37 + step * 11) % 251 for step in range(4096)))
                     for index in range(2)]
    large = raw_zip(large_entries)
    write("archive-large.zip", large)
    central = large.find(b"PK\x01\x02")
    write("archive-truncated-data.zip", large[: central // 2])
    write("archive-truncated-nocentral.zip", large[:central])
    write("archive-truncated-central.zip", large[:central + 20])

    # The payload of a stored entry is modified after the archive was written:
    # the structure is intact, the content of the entry is not.
    with zipfile.ZipFile(os.path.join(target, "archive-stored.zip"), "w", zipfile.ZIP_STORED) as zipped:
        add(zipped, "payload.txt", "A" * 200)
    stored = bytearray(open(os.path.join(target, "archive-stored.zip"), "rb").read())
    payload_at = stored.find(b"payload.txt") + len("payload.txt")
    stored[payload_at + 10] ^= 0xFF
    write("archive-corrupt-payload.zip", bytes(stored))

    write("archive-traversal.zip",
          raw_zip([(b"../escape.txt", b"harmless content")]))
    write("archive-absolute.zip",
          raw_zip([(b"/absolute/path.txt", b"harmless content")]))
    write("archive-drive.zip",
          raw_zip([(b"C:/Windows/System32/cmd.txt", b"harmless content")]))
    write("archive-unc.zip",
          raw_zip([(b"\\\\server\\share\\file.txt", b"harmless content")]))
    write("archive-hidden.zip",
          raw_zip([(b".hidden/config.txt", b"harmless content")]))
    write("archive-invalid-utf8.zip",
          raw_zip([(b"bad\xff\xfename.txt", b"harmless content")], utf8_flag=False))
    write("archive-encrypted.zip",
          raw_zip([(b"secret.txt", b"harmless content")], encrypted=True))

    # 1001 entries: one more than the limit of the engine.
    entries = [(("file-%04d.txt" % index).encode("ascii"), b"x") for index in range(1001)]
    write("archive-1001-entries.zip", raw_zip(entries))

    # The PDF fixtures.
    write("pdf-malformed.pdf", b"%PDF-1.7\nthis is not a valid document\n")
    truncated = pdf_bytes()
    write("pdf-truncated.pdf", truncated[:len(truncated) // 2])
    write("pdf-not-a-pdf.txt", b"this is plain text, not a document\n")

    # A file that is larger than the limit of the PDF engine (64 MiB).
    with open(os.path.join(target, "pdf-too-large.pdf"), "wb") as stream:
        stream.write(b"%PDF-1.7\n")
        stream.write(b"%" + b"filler " * 11_500_000)
    files["pdf-too-large.pdf"] = os.path.join(target, "pdf-too-large.pdf")

    # A broken YARA rule.
    write("broken-rule.yar",
          b"rule Broken_Rule\n{\n    strings:\n        $a = \n    condition:\n        $a\n")

    # The manifest that is not a manifest.
    write("invalid-manifest.json", b"{ this is not json ]")

    # ------------------------------------------------------------------
    # M11-M15 expansion fixtures (synthetic, harmless, deterministic)
    # ------------------------------------------------------------------
    # M11: strings (ASCII + UTF-16LE separated by non-NUL control bytes so
    # UTF-16LE is not preceded by a zero byte, per STRINGS_AND_ENTROPY.md §4.1)
    write("strings-sample.bin",
          b"\x00\x00\x00\x00MeowSecAsciiToken\x01\x02\x03" +
          "MeowWideToken".encode("utf-16le") + b"\x00\x00\xff\xfe")
    write("entropy-zero.bin", b"\x00" * 4096)

    # M12 / M12.1: minimal harmless synthetic PE32 structure (never executed)
    pe = bytearray(0x200)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x014C, 1, 0x65000000, 0, 0, 0x00E0, 0x0102)
    struct.pack_into("<HBBIIIIII", pe, 0x98, 0x010B, 14, 44, 0x200, 0, 0, 0x1000, 0x1000, 0x2000)
    struct.pack_into("<IIIHHHHHHIIIIHH", pe, 0x98 + 28,
                     0x00400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0x0140)
    struct.pack_into("<I", pe, 0x98 + 92, 16)
    sec = 0x98 + 0xE0
    pe[sec:sec + 5] = b".text"
    struct.pack_into("<IIIIIIHHI", pe, sec + 8, 0x10, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    pe += bytes(0x200)
    write("sample-pe32.bin", bytes(pe))

    # M13: minimal valid JPEG with EXIF Make/Model
    make_val = b"MeowCam\x00"
    model_val = b"Forensic-1\x00"
    tiff = bytearray()
    tiff += b"II" + struct.pack("<HI", 42, 8)
    tiff += struct.pack("<H", 2)
    tiff += struct.pack("<HHII", 0x010F, 2, len(make_val), 38)
    tiff += struct.pack("<HHII", 0x0110, 2, len(model_val), 38 + len(make_val))
    tiff += struct.pack("<I", 0) + make_val + model_val
    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    app1 = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload
    exif_jpg = (b"\xff\xd8" + app1 +
                b"\xff\xdb\x00\x43\x00" + bytes([16] * 64) +
                b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00" +
                b"\xff\xc4\x00\x14\x00\x01" + bytes(15) + b"\x00" +
                b"\xff\xc4\x00\x14\x10\x01" + bytes(15) + b"\x00" +
                b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x7f\xff\xd9")
    write("exif-photo.jpg", exif_jpg)

    # M14: minimal valid stereo 16-bit 44.1 kHz PCM WAV
    pcm = b"\x00" * (4410 * 4)
    fmt = struct.pack("<HHIIHH", 1, 2, 44100, 44100 * 4, 4, 16)
    wav_body = b"WAVEfmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(pcm)) + pcm
    write("audio-pcm.wav", b"RIFF" + struct.pack("<I", len(wav_body)) + wav_body)

    # M15: carving carrier blob (valid PNG + deterministic stored ZIP with
    # traversal member name + valid PDF) and truncated PNG
    png_data = open(os.path.join(target, "image.png"), "rb").read()
    carve_zip = raw_zip([(b"../escape_carve.txt", b"harmless carved zip entry")])
    carve_pdf = pdf_bytes()
    write("carve-carrier.bin",
          b"\xAA" * 32 + png_data + b"\x55" * 16 + carve_zip + b"\x33" * 16 + carve_pdf + b"\x77" * 16)
    write("carve-trunc.bin", png_data[:-8])

    return files


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    target = os.path.abspath(sys.argv[1])
    files = build(target)
    inventory = {}
    for name in sorted(files):
        path = files[name]
        inventory[name] = {"path": path,
                           "size_bytes": os.path.getsize(path),
                           "sha256": sha256_of(path)}
    # The console of Windows uses a code page that cannot show every name.
    text = json.dumps(inventory, indent=1, ensure_ascii=True)
    sys.stdout.write(text.encode("ascii", "backslashreplace").decode("ascii"))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
