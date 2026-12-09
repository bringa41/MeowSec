#!/usr/bin/env python3
"""End-to-end 12-step professor demonstration runner for MeowSec (M17).

Executes the documented forensic investigation workflow against the portable
release package (dist/MeowSec-Release) using the committed synthetic dataset
in samples/demo_case/evidence/.

Safety guarantees:
  * Every MeowSec subprocess uses a disposable MEOWSEC_HISTORY_DB and private
    log directory inside an isolated temporary folder.
  * Source evidence SHA-256 digests are measured before and after the run and
    must remain byte-identical.
  * Verifies carved ZIP archives are never extracted and existing files are
    never overwritten (CREATE_NEW collision protection).
  * Cleans only its own temporary directory unless --keep is passed.

Usage:
  python scripts/run-demo.py [--package dist/MeowSec-Release] [--evidence samples/demo_case/evidence] [--keep]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_tree(root: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            result[rel] = sha256_file(full)
    return result


def run_meowsec(exe: str, args: list[str], env: dict[str, str], cwd: str) -> tuple[int, dict | None, str, str]:
    proc = subprocess.run([exe] + args, capture_output=True, cwd=cwd, env=env)
    stdout_text = proc.stdout.decode("utf-8", "replace")
    stderr_text = proc.stderr.decode("utf-8", "replace")
    doc = None
    if stdout_text.lstrip().startswith("{"):
        try:
            doc = json.loads(stdout_text)
        except json.JSONDecodeError:
            doc = None
    return proc.returncode, doc, stdout_text, stderr_text


def main() -> int:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parser = argparse.ArgumentParser(description="Run the 12-step M17 MeowSec demonstration workflow.")
    parser.add_argument("--package", default=os.path.join(repo_root, "dist", "MeowSec-Release"))
    parser.add_argument("--evidence", default=os.path.join(repo_root, "samples", "demo_case", "evidence"))
    parser.add_argument("--keep", action="store_true", help="Keep the isolated temporary case directory")
    args = parser.parse_args()

    package_dir = os.path.abspath(args.package)
    evidence_dir = os.path.abspath(args.evidence)
    exe = os.path.join(package_dir, "meowsec.exe")
    if not os.path.isfile(exe):
        print("ERROR: meowsec.exe not found in %s" % package_dir, file=sys.stderr)
        return 2
    if not os.path.isdir(evidence_dir):
        print("ERROR: demo evidence folder not found: %s" % evidence_dir, file=sys.stderr)
        return 2

    def E(rel: str) -> str:
        return os.path.join(evidence_dir, rel.replace("/", os.sep))

    before_hashes = snapshot_tree(evidence_dir)
    if len(before_hashes) < 9:
        print("ERROR: expected 9 synthetic fixtures in %s, found %d" % (evidence_dir, len(before_hashes)),
              file=sys.stderr)
        return 2

    case_root = tempfile.mkdtemp(prefix="meowsec-m17-demo-")
    env = dict(os.environ)
    env["MEOWSEC_HISTORY_DB"] = os.path.join(case_root, "history", "demo-history.db")
    env["MEOWSEC_LOG_FILE"] = "0"
    env["MEOWSEC_LOG_DIR"] = os.path.join(case_root, "logs")

    failures: list[str] = []

    def check(step: str, condition: bool, detail: str = "") -> None:
        tag = "PASS" if condition else "FAIL"
        print("[%s] %-58s %s" % (tag, step, detail))
        if not condition:
            failures.append("%s (%s)" % (step, detail))

    try:
        # Step 1: Intake & evidence hashing (version, deps, manifest)
        code, doc, _, _ = run_meowsec(exe, ["version"], env, case_root)
        check("1a. Intake: meowsec version", code == 0 and doc is not None and "file-carving" in (doc.get("features") or []),
              "exit=%d" % code)

        code, doc, _, _ = run_meowsec(exe, ["deps", "--compact"], env, case_root)
        dep_map = {d["name"]: d for d in (doc or {}).get("dependencies", [])}
        check("1b. Intake: dependencies available",
              code == 0 and all(dep_map.get(k, {}).get("available") for k in
                                ("libmagic", "yara", "libarchive", "pe-parse", "qpdf", "exiv2", "mediainfo", "sqlite")),
              "exit=%d" % code)

        manifest_path = os.path.join(case_root, "memory_slice.manifest.json")
        code, doc, _, _ = run_meowsec(
            exe,
            ["manifest", E("memory_slice.bin"), "--actor", "examiner-demo",
             "--output", manifest_path, "--compact"],
            env, case_root,
        )
        ev_id = (doc or {}).get("registration", {}).get("evidence_id", "")
        ev_sha = (doc or {}).get("evidence", {}).get("hashes", {}).get("sha256", "")
        check("1c. Intake: create manifest & verify SHA-256",
              code == 0 and bool(ev_id) and ev_sha == before_hashes["memory_slice.bin"] and os.path.isfile(manifest_path),
              "exit=%d id=%s" % (code, ev_id))

        # Step 2: Custody registration
        ledger_path = os.path.join(case_root, "custody.jsonl")
        code, doc, _, _ = run_meowsec(
            exe,
            ["custody", ledger_path, "--event", "registered", "--evidence", ev_id,
             "--actor", "examiner-demo", "--operation", "demo intake", "--outcome", "success", "--compact"],
            env, case_root,
        )
        head_hash = (doc or {}).get("event", {}).get("event_hash", "")
        check("2. Custody: append hash-chained intake event",
              code == 0 and (doc or {}).get("event", {}).get("sequence") == 1 and len(head_hash) == 64,
              "exit=%d seq=1" % code)

        # Step 3: Timeline generation
        code, doc, _, _ = run_meowsec(exe, ["timeline", E("readme_intake.txt"), "--compact"], env, case_root)
        entries = (doc or {}).get("timeline", {}).get("entries", [])
        check("3. Timeline: MACB timestamps collected",
              code == 0 and len(entries) == 4,
              "exit=%d entries=%d" % (code, len(entries)))

        # Step 4: Batch triage (schema 1.1, duplicates, mismatch, YARA, no deep dives)
        batch_report = os.path.join(case_root, "batch-triage.json")
        code, doc, _, _ = run_meowsec(
            exe,
            ["batch", evidence_dir, "--output", batch_report, "--compact", "--quiet"],
            env, case_root,
        )
        summary = (doc or {}).get("summary", {})
        by_name = {os.path.basename(r.get("path", "")): r for r in (doc or {}).get("results", [])}
        check("4a. Batch triage: 9 files scanned under schema 1.1",
              code == 0 and (doc or {}).get("schema_version") == "1.1" and
              summary.get("files_analyzed") == 9 and summary.get("files_failed") == 0 and
              "document_type" not in (doc or {}) and "candidates" not in (doc or {}),
              "exit=%d files=%s" % (code, summary.get("files_analyzed")))
        check("4b. Batch triage: duplicate group & extension mismatch detected",
              summary.get("duplicates", {}).get("groups", 0) >= 1 and
              by_name.get("receipt_scan.jpg", {}).get("extension_mismatch", {}).get("mismatched") is True and
              by_name.get("receipt_scan.jpg", {}).get("type", {}).get("id") == "png",
              "dup_groups=%s" % summary.get("duplicates", {}).get("groups"))
        readme_rules = [f.get("rule_id") for f in by_name.get("readme_intake.txt", {}).get("findings", [])]
        check("4c. Batch triage: YARA marker matched on readme_intake.txt",
              "YARA-MeowSec_Demo_Text_Marker" in readme_rules,
              "rules=%s" % readme_rules)

        # Step 5: Targeted strings & entropy deep dives
        code, doc, _, _ = run_meowsec(exe, ["strings", E("memory_slice.bin"), "--compact"], env, case_root)
        str_texts = [s.get("text") for s in (doc or {}).get("strings", [])]
        check("5a. Strings: ASCII & UTF-16LE tokens extracted",
              code == 0 and (doc or {}).get("document_type") == "meowsec-strings" and
              "MeowSecCase2026Ascii" in str_texts and "MeowSecCase2026Wide" in str_texts,
              "exit=%d total=%d" % (code, len(str_texts)))

        code, doc, _, _ = run_meowsec(exe, ["entropy", E("memory_slice.bin"), "--compact"], env, case_root)
        blocks = (doc or {}).get("blocks", [])
        check("5b. Entropy: zero-entropy block & whole-file entropy measured",
              code == 0 and (doc or {}).get("document_type") == "meowsec-entropy" and
              bool(blocks) and blocks[0].get("entropy") == 0.0,
              "exit=%d whole=%s" % (code, (doc or {}).get("whole_file", {}).get("entropy")))

        # Step 6: PE inspection (static, read-only)
        code, doc, _, _ = run_meowsec(exe, ["pe", E("utility_stub.bin"), "--compact"], env, case_root)
        check("6. PE inspection: static PE32 structure parsed",
              code == 0 and (doc or {}).get("document_type") == "meowsec-pe" and
              (doc or {}).get("coff_header", {}).get("machine") == "0x014C" and
              (doc or {}).get("optional_header", {}).get("format") == "PE32" and
              (doc or {}).get("sections", {}).get("count") == 1,
              "exit=%d format=%s" % (code, (doc or {}).get("optional_header", {}).get("format")))

        # Step 7: Image (Exiv2) & audio (MediaInfo) metadata inspection
        code, doc, _, _ = run_meowsec(exe, ["analyze", E("camera_evidence.jpg"), "--compact"], env, case_root)
        meta = ((doc or {}).get("results") or [{}])[0].get("metadata", {})
        fields = meta.get("fields", {})
        check("7a. Image metadata: Exiv2 extracts EXIF camera & GPS",
              code == 0 and meta.get("provider") == "exiv2" and
              fields.get("Camera.Make") == "MeowCam" and fields.get("Camera.Model") == "Forensic-1" and
              "GPS.Latitude" in fields,
              "provider=%s make=%s" % (meta.get("provider"), fields.get("Camera.Make")))

        code, doc, _, _ = run_meowsec(exe, ["analyze", E("voice_memo.wav"), "--compact"], env, case_root)
        fe = ((doc or {}).get("results") or [{}])[0].get("format_extraction", {})
        audio_streams = (fe.get("result") or {}).get("audio_streams") or []
        check("7b. Audio metadata: MediaInfo inspects WAV PCM stream",
              code == 0 and fe.get("engine") == "mediainfo" and fe.get("status") == "ok" and
              bool(audio_streams) and audio_streams[0].get("format") == "PCM",
              "engine=%s status=%s" % (fe.get("engine"), fe.get("status")))

        # Step 8: Archive (libarchive) & PDF (QPDF) inspection
        code, doc, _, _ = run_meowsec(exe, ["analyze", E("case_bundle.zip"), "--compact"], env, case_root)
        fe_zip = ((doc or {}).get("results") or [{}])[0].get("format_extraction", {})
        zip_entries = (fe_zip.get("result") or {}).get("entries") or []
        saw_traversal = any(e.get("flags", {}).get("traversal_path") for e in zip_entries)
        check("8a. Archive inspection: traversal flagged, nothing extracted",
              code == 0 and fe_zip.get("engine") == "libarchive" and fe_zip.get("status") == "ok" and
              saw_traversal and not os.path.exists(os.path.join(case_root, "escape_demo.txt")),
              "entries=%d traversal=%s" % (len(zip_entries), saw_traversal))

        code, doc, _, _ = run_meowsec(exe, ["analyze", E("statement.pdf"), "--compact"], env, case_root)
        fe_pdf = ((doc or {}).get("results") or [{}])[0].get("format_extraction", {})
        check("8b. PDF inspection: QPDF parses 1-page PDF",
              code == 0 and fe_pdf.get("engine") == "qpdf" and fe_pdf.get("status") == "ok" and
              (fe_pdf.get("result") or {}).get("page_count") == 1,
              "engine=%s pages=%s" % (fe_pdf.get("engine"), (fe_pdf.get("result") or {}).get("page_count")))

        # Step 9: Carving scan-only mode
        carve_out = os.path.join(case_root, "carved")
        code, doc, _, _ = run_meowsec(exe, ["carve", E("memory_slice.bin"), "--compact"], env, case_root)
        check("9. Carving scan-only: detects PNG, ZIP, PDF; writes nothing",
              code == 0 and (doc or {}).get("document_type") == "meowsec-carving" and
              (doc or {}).get("summary", {}).get("candidates_valid") == 3 and
              (doc or {}).get("exports") == [] and not os.path.exists(carve_out),
              "exit=%d valid=%s" % (code, (doc or {}).get("summary", {}).get("candidates_valid")))

        # Step 10: Explicit carving export (without ZIP extraction)
        code_refuse, _, _, _ = run_meowsec(exe, ["carve", E("memory_slice.bin"), "--export-all"], env, case_root)
        check("10a. Carving export gate: refuses export without --output-dir",
              code_refuse == 2, "exit=%d" % code_refuse)

        code, doc, _, _ = run_meowsec(
            exe,
            ["carve", E("memory_slice.bin"), "--export-all", "--output-dir", carve_out, "--compact"],
            env, case_root,
        )
        exports = (doc or {}).get("exports") or []
        exported_paths = [e.get("output_path") for e in exports if e.get("status") == "exported"]
        check("10b. Carving export: 3 files exported, carved ZIP never extracted",
              code == 0 and len(exported_paths) == 3 and
              all(os.path.isfile(p) for p in exported_paths) and
              not os.path.exists(os.path.join(carve_out, "never_extracted_carve.txt")) and
              not os.path.exists(os.path.join(case_root, "never_extracted_carve.txt")),
              "exit=%d exported=%d" % (code, len(exported_paths)))

        # Step 11: Non-overwrite protection (CREATE_NEW -> already-exists, exit 4)
        sentinel_file = exported_paths[0]
        sentinel_before = sha256_file(sentinel_file)
        code, doc, _, _ = run_meowsec(
            exe,
            ["carve", E("memory_slice.bin"), "--export-all", "--output-dir", carve_out, "--compact"],
            env, case_root,
        )
        col_exports = (doc or {}).get("exports") or []
        check("11. Carving non-overwrite: collision exit 4, file untouched",
              code == 4 and (doc or {}).get("status") == "partial" and
              bool(col_exports) and all(e.get("status") == "already-exists" for e in col_exports) and
              sha256_file(sentinel_file) == sentinel_before,
              "exit=%d collisions=%d" % (code, len(col_exports)))

        # Step 12: Final evidence & custody verification + source immutability
        code, doc, _, _ = run_meowsec(
            exe,
            ["verify", "--manifest", manifest_path, "--ledger", ledger_path,
             "--expect-hash", head_hash, "--compact"],
            env, case_root,
        )
        check("12a. Final verification: manifest + custody chain verified",
              code == 0 and (doc or {}).get("status") == "verified",
              "exit=%d status=%s" % (code, (doc or {}).get("status")))

        code, doc, _, _ = run_meowsec(
            exe,
            ["custody-verify", ledger_path, "--expect-hash", head_hash, "--compact"],
            env, case_root,
        )
        check("12b. Custody verify: chain intact against checkpoint",
              code == 0 and (doc or {}).get("custody_chain", {}).get("valid") is True,
              "exit=%d" % code)

        after_hashes = snapshot_tree(evidence_dir)
        check("12c. Evidence integrity: all 9 source fixtures byte-identical",
              after_hashes == before_hashes,
              "%d/%d unchanged" % (sum(1 for k in before_hashes if after_hashes.get(k) == before_hashes[k]),
                                   len(before_hashes)))

    finally:
        if args.keep:
            print("Demo scratch directory kept at: %s" % case_root)
        else:
            shutil.rmtree(case_root, ignore_errors=True)

    print("\nSummary: %d failures" % len(failures))
    if failures:
        for item in failures:
            print("  FAILED: %s" % item)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
