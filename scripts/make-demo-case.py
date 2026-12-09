#!/usr/bin/env python3
"""Deterministically generates the synthetic M17 demonstration dataset.

All nine generated fixtures are 100% synthetic, harmless, small, and
reproducible (identical SHA-256 checksums across runs). They contain no real
personal information, no malware, and no harmful executable payloads.

Legacy samples/evidence/ is never touched.

Usage:
  python scripts/make-demo-case.py [--output <dir>] [--json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import zlib


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _make_minimal_png() -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00", level=9)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


def _make_raw_zip(entries: list[tuple[bytes, bytes]]) -> bytes:
    """Deterministic stored ZIP with fixed zero DOS timestamps and exact CRC32."""
    local_parts = []
    central_parts = []
    offset = 0
    for name, payload in entries:
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        size = len(payload)
        local = (
            struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, 0, 0, crc, size, size, len(name), 0)
            + name
            + payload
        )
        central = (
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 20, 20, 0x0800, 0, 0, 0, crc, size, size, len(name), 0, 0, 0, 0, 0, offset,
            )
            + name
        )
        local_parts.append(local)
        central_parts.append(central)
        offset += len(local)
    cd = b"".join(central_parts)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(cd), offset, 0)
    return b"".join(local_parts) + cd + eocd


def _make_minimal_pdf() -> bytes:
    content = b"BT /F1 18 Tf 72 720 Td (MeowSec Case 2026-M17 Statement) Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = b"%PDF-1.7\n"
    offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % index + obj + b"\nendobj\n"
    xref_off = len(out)
    out += b"xref\n0 6\n0000000000 65535 f \n"
    out += b"".join(b"%010d 00000 n \n" % off for off in offsets)
    out += b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref_off
    return out


def _make_exif_jpeg() -> bytes:
    """Minimal valid baseline JPEG with synthetic EXIF Make, Model, DateTime, and GPS."""
    make_val = b"MeowCam\x00"
    model_val = b"Forensic-1\x00"
    dt_val = b"2026:11:15 09:30:00\x00"

    # Little-endian TIFF layout:
    # 0..7   : TIFF header ("II", 42, IFD0 offset = 8)
    # 8..61  : IFD0 (4 entries: Make, Model, ExifIFD, GPSIFD -> 2 + 4*12 + 4 = 54 bytes)
    # 62..   : IFD0 string values (make_val, model_val)
    # Next   : ExifIFD (1 entry: DateTimeOriginal 0x9003 -> 2 + 12 + 4 = 18 bytes) + dt_val
    # Next   : GPSIFD (4 entries: LatRef, Lat, LonRef, Lon -> 2 + 4*12 + 4 = 54 bytes) + 2*24 rationals
    ifd0_len = 2 + 4 * 12 + 4
    make_off = 8 + ifd0_len
    model_off = make_off + len(make_val)
    exif_ifd_off = model_off + len(model_val)
    if exif_ifd_off % 2 != 0:
        exif_ifd_off += 1
    dt_off = exif_ifd_off + (2 + 1 * 12 + 4)
    gps_ifd_off = dt_off + len(dt_val)
    if gps_ifd_off % 2 != 0:
        gps_ifd_off += 1
    lat_off = gps_ifd_off + (2 + 4 * 12 + 4)
    lon_off = lat_off + 24

    tiff = bytearray()
    tiff += b"II" + struct.pack("<HI", 42, 8)
    # IFD0
    tiff += struct.pack("<H", 4)
    tiff += struct.pack("<HHII", 0x010F, 2, len(make_val), make_off)       # Make
    tiff += struct.pack("<HHII", 0x0110, 2, len(model_val), model_off)     # Model
    tiff += struct.pack("<HHII", 0x8769, 4, 1, exif_ifd_off)               # ExifIFDPointer
    tiff += struct.pack("<HHII", 0x8825, 4, 1, gps_ifd_off)                # GPSInfoIFDPointer
    tiff += struct.pack("<I", 0)
    tiff += make_val + model_val
    while len(tiff) < exif_ifd_off:
        tiff.append(0)
    # ExifIFD
    tiff += struct.pack("<H", 1)
    tiff += struct.pack("<HHII", 0x9003, 2, len(dt_val), dt_off)           # DateTimeOriginal
    tiff += struct.pack("<I", 0)
    tiff += dt_val
    while len(tiff) < gps_ifd_off:
        tiff.append(0)
    # GPSIFD (48 deg 51 min 24 sec N, 2 deg 21 min 7 sec E)
    tiff += struct.pack("<H", 4)
    tiff += struct.pack("<HHI", 0x0001, 2, 2) + b"N\x00\x00\x00"           # GPSLatitudeRef
    tiff += struct.pack("<HHII", 0x0002, 5, 3, lat_off)                    # GPSLatitude
    tiff += struct.pack("<HHI", 0x0003, 2, 2) + b"E\x00\x00\x00"           # GPSLongitudeRef
    tiff += struct.pack("<HHII", 0x0004, 5, 3, lon_off)                    # GPSLongitude
    tiff += struct.pack("<I", 0)
    tiff += struct.pack("<IIIIII", 48, 1, 51, 1, 24, 1)
    tiff += struct.pack("<IIIIII", 2, 1, 21, 1, 7, 1)

    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    app1 = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload
    dqt = b"\xff\xdb\x00\x43\x00" + bytes([16] * 64)
    sof0 = b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
    dht_dc = b"\xff\xc4\x00\x14\x00\x01" + bytes(15) + b"\x00"
    dht_ac = b"\xff\xc4\x00\x14\x10\x01" + bytes(15) + b"\x00"
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x7f"
    return b"\xff\xd8" + app1 + dqt + sof0 + dht_dc + dht_ac + sos + b"\xff\xd9"


def _make_minimal_wav() -> bytes:
    """0.1 s silent stereo 16-bit 44.1 kHz PCM WAV."""
    pcm = b"\x00" * (4410 * 4)
    fmt = struct.pack("<HHIIHH", 1, 2, 44100, 44100 * 4, 4, 16)
    body = b"WAVEfmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(pcm)) + pcm
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _make_harmless_pe32() -> bytes:
    """Minimal structurally valid PE32 binary with zero executable payload (harmless NUL section)."""
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    # COFF header (i386, 1 section, fixed timestamp, 0xE0 optional header)
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 1, 0x65000000, 0, 0, 0x00E0, 0x0102)
    # PE32 optional header
    struct.pack_into("<HBBIIIIII", buf, 0x98, 0x010B, 14, 44, 0x200, 0, 0, 0x1000, 0x1000, 0x2000)
    struct.pack_into("<IIIHHHHHHIIIIHH", buf, 0x98 + 28,
                     0x00400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0x0140)
    struct.pack_into("<I", buf, 0x98 + 92, 16)
    # Single .text section header
    sec = 0x98 + 0xE0
    buf[sec:sec + 5] = b".text"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x10, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    # 512 harmless zero bytes as raw section content
    buf += bytes(0x200)
    return bytes(buf)


def build_dataset(target_dir: str) -> dict[str, dict]:
    os.makedirs(target_dir, exist_ok=True)
    os.makedirs(os.path.join(target_dir, "subfolder"), exist_ok=True)

    intake_bytes = (
        "MeowSec Case 2026-M17 — Synthetic Demonstration Evidence\n"
        "Ticket: INC-2026-DEMO (100% synthetic, harmless university dataset)\n"
        "Reference marker: MEOWSEC_TEST_MARKER\n"
    ).encode("utf-8")

    png_bytes = _make_minimal_png()
    exif_jpg_bytes = _make_exif_jpeg()
    wav_bytes = _make_minimal_wav()
    bundle_zip_bytes = _make_raw_zip([
        (b"notes.txt", b"Synthetic archive member for read-only listing.\n"),
        (b"../escape_demo.txt", b"Harmless traversal-flag demonstration entry.\n"),
    ])
    pdf_bytes = _make_minimal_pdf()
    pe32_bytes = _make_harmless_pe32()

    carve_zip_bytes = _make_raw_zip([
        (b"../never_extracted_carve.txt", b"Harmless carved ZIP payload (never extracted).\n"),
    ])
    memory_slice_bytes = (
        b"\x00" * 4096                                         # zero-entropy block
        + b"\x01\x02MeowSecCase2026Ascii\x01\x02\x03"          # ASCII + non-NUL separator
        + "MeowSecCase2026Wide".encode("utf-16le")             # UTF-16LE string
        + b"\x00\x00" + b"\xAA" * 32
        + png_bytes + b"\x55" * 16                             # embedded PNG
        + carve_zip_bytes + b"\x33" * 16                       # embedded ZIP
        + pdf_bytes + b"\x77" * 16                             # embedded PDF
    )

    spec = {
        "readme_intake.txt": intake_bytes,
        "subfolder/copy_readme.txt": intake_bytes,
        "receipt_scan.jpg": png_bytes,
        "camera_evidence.jpg": exif_jpg_bytes,
        "voice_memo.wav": wav_bytes,
        "case_bundle.zip": bundle_zip_bytes,
        "statement.pdf": pdf_bytes,
        "utility_stub.bin": pe32_bytes,
        "memory_slice.bin": memory_slice_bytes,
    }

    inventory: dict[str, dict] = {}
    for rel, data in sorted(spec.items()):
        full = os.path.join(target_dir, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as stream:
            stream.write(data)
        inventory[rel] = {"size_bytes": len(data), "sha256": _sha256(data)}
    return inventory


def main() -> int:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_out = os.path.join(repo_root, "samples", "demo_case", "evidence")
    parser = argparse.ArgumentParser(description="Generate the deterministic M17 MeowSec demo dataset.")
    parser.add_argument("--output", default=default_out, help="Destination evidence folder")
    parser.add_argument("--json", action="store_true", help="Print inventory as JSON")
    args = parser.parse_args()

    inventory = build_dataset(os.path.abspath(args.output))
    if args.json:
        print(json.dumps(inventory, indent=2))
    else:
        print("Generated %d deterministic synthetic demo fixtures in %s:" % (len(inventory), os.path.abspath(args.output)))
        for rel, meta in inventory.items():
            print("  %-28s %6d bytes  %s" % (rel, meta["size_bytes"], meta["sha256"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
