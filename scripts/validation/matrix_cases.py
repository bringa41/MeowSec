#!/usr/bin/env python3
"""The cases of the forensic validation matrix.

Every case states what the documentation promises and what the tool has to
answer. The runner compares the promise with the answer; a difference is a
failure and is reported as a finding, never corrected in the code.

The expectations come from:
  docs/CLI_REFERENCE.md      the command line contract
  docs/FORMAT_INSPECTION.md  the statuses of the format inspection
  docs/FORENSIC_INTEGRITY.md the manifest, the chain of custody, the timeline
  docs/FINAL_RELEASE_AUDIT.md the release requirements
"""
from __future__ import annotations

import json
import os


def register(runner, fixture_dir: str) -> None:
    fix = runner.fixtures
    add = runner.add
    work = runner.work

    def F(name: str) -> str:
        return fix[name]

    # ------------------------------------------------------------------
    # A. The identification of a file and its hashes
    # ------------------------------------------------------------------
    add("A-01", "A Identification and hashing", "Deployment",
        "A UTF-8 text file is recognised as text",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "text",
                  "results[0].type.source": "libmagic",
                  "results[0].status": "ok",
                  "results[0].hashes.sha256": "@sha256:text-utf8.txt",
                  "results[0].hashes.md5": "@md5:text-utf8.txt",
                  "results[0].hashes.algorithm": "!exists",
                  "results[0].size_bytes": 208}},
        "The SHA-256 and the MD5 of the report are compared with the values "
        "that Python hashlib computes on the same file.",
        fixture="text-utf8.txt")

    add("A-02", "A Identification and hashing", "Deployment",
        "An ASCII text file is recognised",
        ["analyze", F("text-ascii.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "text",
                  "results[0].hashes.sha256": "@sha256:text-ascii.txt",
                  "results[0].hashes.md5": "@md5:text-ascii.txt"}},
        fixture="text-ascii.txt")

    add("A-03", "A Identification and hashing", "Deployment",
        "A PNG file is recognised from its content",
        ["analyze", F("image.png"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "png",
                  "results[0].type.source": "libmagic",
                  "results[0].hashes.sha256": "@sha256:image.png"}},
        fixture="image.png")

    add("A-04", "A Identification and hashing", "Deployment",
        "A PDF file is recognised",
        ["analyze", F("document.pdf"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "pdf",
                  "results[0].hashes.sha256": "@sha256:document.pdf"}},
        fixture="document.pdf")

    add("A-05", "A Identification and hashing", "Deployment",
        "A ZIP file is recognised",
        ["analyze", F("archive-valid.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "zip",
                  "results[0].hashes.sha256": "@sha256:archive-valid.zip"}},
        fixture="archive-valid.zip")

    add("A-06", "A Identification and hashing", "Deployment",
        "An unknown binary file is identified by libmagic and not by the extension",
        ["analyze", F("unknown.bin"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok",
                  "results[0].type.id": "libmagic:image/x-tga",
                  "results[0].type.source": "libmagic"}},
        "The identifier of a type that the built-in table does not know "
        "carries the prefix 'libmagic:', so that the caller sees that the "
        "answer comes from the magic database.",
        fixture="unknown.bin")

    add("A-07", "A Identification and hashing", "Deployment",
        "An empty file is reported as empty and not as an error",
        ["analyze", F("empty.bin"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "empty",
                  "results[0].status": "ok",
                  "results[0].hashes.sha256": "@sha256:empty.bin",
                  "results[0].hashes.md5": "@md5:empty.bin"}},
        "The empty file is also reported by the rule MS-EMP-001.",
        fixture="empty.bin")

    add("A-08", "A Identification and hashing", "Deployment",
        "A missing file: exit code 3 and no report on stdout",
        ["analyze", os.path.join(fixture_dir, "does-not-exist.txt"), "--compact"],
        {"exit": 3, "stdout_is_json": False,
         "stderr_contains": {"does not exist": "stderr"}},
        "The rule of the CLI reference: the target does not exist, the "
        "exit code is 3 and stdout stays empty.",
        fixture=None)

    add("A-09", "A Identification and hashing", "Deployment",
        "A directory instead of a file: exit code 3 with a complete report",
        ["analyze", fixture_dir, "--compact"],
        {"exit": 3, "stdout_is_json": True,
         "json": {"results[0].status": "failed"}},
        "The report exists and states that the target could not be analysed; "
        "the exit code is 3. A GUI must read stdout first.",
        fixture=None)

    add("A-10", "A Identification and hashing", "Deployment",
        "An extension that does not match the content is reported",
        ["analyze", F("mismatch.jpg"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "png",
                  "results[0].verdict": "highly-suspicious",
                  "results[0].findings[0].rule_id": "MS-EXT-001",
                  "results[0].findings[0].severity": "high",
                  "results[0].findings[0].category": "extension-mismatch"}},
        "The content is a PNG, the name says .jpg.",
        fixture="mismatch.jpg")

    add("A-11", "A Identification and hashing", "Deployment",
        "A file name with spaces and special characters",
        ["analyze", F("name with spaces & (special) #1.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "text",
                  "results[0].hashes.sha256": "@sha256:name with spaces & (special) #1.txt"}},
        fixture="name with spaces & (special) #1.txt")

    add("A-12", "A Identification and hashing", "Deployment",
        "A file name with non ASCII characters",
        ["analyze", F("bild-äöü-中文.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "text",
                  "results[0].hashes.sha256": "@sha256:bild-äöü-中文.txt"}},
        fixture="bild-äöü-中文.txt")

    add("A-13", "A Identification and hashing", "Integration",
        "The build tree and the release package calculate the same hashes",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].hashes.sha256": "@sha256:text-utf8.txt",
                  "results[0].hashes.md5": "@md5:text-utf8.txt"}},
        "The same command against build/Release/meowsec.exe.",
        fixture="text-utf8.txt",
        executable=os.path.join(runner.build or "", "Release", "meowsec.exe"))

    add("A-14", "A Identification and hashing", "Integration",
        "The manifest calculates the same hashes as the analysis",
        ["manifest", F("text-utf8.txt")],
        {"exit": 0, "stdout_is_json": True,
         "json": {"evidence.hashes.sha256": "@sha256:text-utf8.txt",
                  "evidence.hashes.md5": "@md5:text-utf8.txt",
                  "evidence.hashes.computed": True}},
        "The manifest has its own path in the code; the values have to be the "
        "same.",
        fixture="text-utf8.txt",
        executable=os.path.join(runner.build or "", "Release", "meowsec.exe"))

    # ------------------------------------------------------------------
    # B. The detection with YARA
    # ------------------------------------------------------------------
    add("B-01", "B Detection with YARA", "Deployment",
        "A file with a marker of the demo rules is reported",
        ["analyze", F("marker.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].findings[0].rule_id": "YARA-MeowSec_Demo_Text_Marker",
                  "results[0].findings[0].category": "yara",
                  "results[0].findings[0].severity": "info",
                  "results[0].status": "ok"}},
        "The finding names the engine that matched the rule.",
        fixture="marker.txt")

    add("B-02", "B Detection with YARA", "Deployment",
        "A file without a marker produces no finding",
        ["analyze", F("text-ascii.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].findings": []}},
        fixture="text-ascii.txt")

    add("B-03", "B Detection with YARA", "Deployment",
        "The engine that matched is named in the evidence of the finding",
        ["analyze", F("marker.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].findings[0].evidence": "@contains:meowsec-libyara"}},
        "The evidence names the engine and the rule file. It does not copy "
        "the content of the file into the report.",
        fixture="marker.txt")

    add("B-04", "B Detection with YARA", "Deployment",
        "The dependency report names the native YARA engine and its version",
        ["deps"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"dependencies[name=yara].name": "yara",
                  "dependencies[name=yara].available": True,
                  "dependencies[name=yara].version": "4.5.5"}},
        "The native engine (libyara) is linked into the executable. This is "
        "not the command line tool YARA. Looked up by dependency name.")

    add("B-05", "B Detection with YARA", "Deployment",
        "A broken rule file is reported as a warning, the tool keeps working",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok",
                  "warnings": "@contains:syntax error"}},
        "The rule 'broken-rule.yar' is placed in the rule directory of a copy "
        "of the package; the report has to show the warning and the analysis "
        "has to continue.",
        fixture="text-utf8.txt",
        executable="{package_copy}/meowsec.exe",
        work_setup=lambda runner: _copy_package_with_broken_rule(runner))

    add("B-06", "B Detection with YARA", "Deployment",
        "A package without a rule directory still starts and reports",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok"}},
        "A copy of the package without resources/yara_rules. On this machine "
        "the rules of the build tree are found through the compiled in path; "
        "see finding F-3.",
        fixture="text-utf8.txt",
        executable="{package_copy}/meowsec.exe",
        work_setup=lambda runner: _copy_package_without_rules(runner))

    if runner.fallback_build:
        add("B-07", "B Detection with YARA", "Integration",
            "The reduced fallback engine finds the marker and names itself",
            ["analyze", F("marker.txt"), "--compact"],
            {"exit": 0, "stdout_is_json": True,
             "json": {"results[0].findings[0].rule_id": "YARA-MeowSec_Demo_Text_Marker",
                      "results[0].findings[0].evidence": "@contains:meowsec-builtin-yara"}},
            "A build without libyara: the built-in engine, which supports a "
            "reduced subset of the YARA language, does the work.",
            fixture="marker.txt",
            executable=os.path.join(runner.fallback_build, "meowsec.exe"))
    else:
        add("B-07", "B Detection with YARA", "Integration",
            "The reduced fallback engine finds the marker and names itself",
            ["analyze", F("marker.txt"), "--compact"],
            None,
            "Not run: separate fallback build without libyara is not created in M16 "
            "(owner decision #4); standard Release build links libyara 4.5.5. "
            "Fallback engine logic is verified in unit suite test_mini_yara / test_yara_scanner.",
            fixture="marker.txt",
            blocked_state="NOT TESTED")

    if runner.fallback_build_without_rules:
        add("B-08", "B Detection with YARA", "Integration",
            "A build without any rule reports that no rule was loaded",
            ["analyze", F("marker.txt"), "--compact"],
            {"exit": 0, "stdout_is_json": True,
             "json": {"results[0].findings": [],
                      "warnings": "@contains:no YARA rules loaded"}},
            "The same build without a rule directory: the tool says that no rule "
            "was loaded instead of pretending that the file is clean.",
            fixture="marker.txt",
            executable=os.path.join(runner.fallback_build_without_rules, "meowsec.exe"))
    else:
        add("B-08", "B Detection with YARA", "Integration",
            "A build without any rule reports that no rule was loaded",
            ["analyze", F("marker.txt"), "--compact"],
            None,
            "Not run: separate fallback build without libyara is not created in M16 "
            "(owner decision #4); missing rule directory on the Release package is tested in B-06.",
            fixture="marker.txt",
            blocked_state="NOT TESTED")

    if runner.fallback_build:
        add("B-09", "B Detection with YARA", "Integration",
            "The dependency report admits that the native engine is missing",
            ["deps"],
            {"exit": 0, "stdout_is_json": True,
             "json": {"dependencies[name=yara].name": "yara",
                      "dependencies[name=yara].available": False,
                      "dependencies[name=yara].message": "@contains:reduced subset"}},
            "The build without libyara. Looked up by dependency name.",
            executable=os.path.join(runner.fallback_build, "meowsec.exe"))
    else:
        add("B-09", "B Detection with YARA", "Integration",
            "The dependency report admits that the native engine is missing",
            ["deps"],
            None,
            "Not run: separate fallback build without libyara is not created in M16 "
            "(owner decision #4); standard Release build links libyara 4.5.5.",
            blocked_state="NOT TESTED")

    # ------------------------------------------------------------------
    # C. The inspection of an archive
    # ------------------------------------------------------------------
    add("C-01", "C Archive inspection", "Deployment",
        "A valid archive is listed completely",
        ["analyze", F("archive-valid.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "ok",
                  "results[0].format_extraction.engine": "libarchive",
                  "results[0].format_extraction.result.entry_count": 2,
                  "results[0].format_extraction.result.entries_truncated": False}},
        fixture="archive-valid.zip")

    add("C-02", "C Archive inspection", "Deployment",
        "An empty archive is valid and has no entries",
        ["analyze", F("archive-empty.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "ok",
                  "results[0].format_extraction.result.entry_count": 0}},
        fixture="archive-empty.zip")

    add("C-03", "C Archive inspection", "Deployment",
        "A damaged archive is reported as malformed",
        ["analyze", F("archive-malformed.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "malformed"}},
        "The documentation: 'malformed - the format was recognised but the "
        "file is damaged or truncated'.",
        fixture="archive-malformed.zip")

    add("C-04", "C Archive inspection", "Deployment",
        "An archive that is cut inside the data of an entry is malformed",
        ["analyze", F("archive-truncated-data.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "malformed",
                  "results[0].format_extraction.result.entry_count": 1}},
        fixture="archive-truncated-data.zip")

    add("C-05", "C Archive inspection", "Deployment",
        "An archive without a central directory is malformed",
        ["analyze", F("archive-truncated-nocentral.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "malformed"}},
        fixture="archive-truncated-nocentral.zip")

    add("C-06", "C Archive inspection", "Deployment",
        "An archive that is cut inside the central directory",
        ["analyze", F("archive-truncated-central.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "partial",
                  "results[0].format_extraction.notes": "@contains:end-of-central-directory"}},
        "The expectation was corrected in phase 3.1 (finding F-1). The cut of "
        "this fixture falls into the central directory: the reader lists the "
        "entries of the file headers and does not fail, so the archive is not "
        "proven to be damaged. The inspection is incomplete and the status "
        "says so.",
        fixture="archive-truncated-central.zip")

    add("C-07", "C Archive inspection", "Deployment",
        "An archive with a name that leaves the directory is flagged",
        ["analyze", F("archive-traversal.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "ok",
                  "results[0].format_extraction.result.entries[0].flags.traversal_path": True}},
        "The name is reported as it is and is only flagged, never used.",
        fixture="archive-traversal.zip")

    add("C-08", "C Archive inspection", "Deployment",
        "An archive with an absolute name is flagged",
        ["analyze", F("archive-absolute.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.result.entries[0].flags.absolute_path": True}},
        fixture="archive-absolute.zip")

    add("C-09", "C Archive inspection", "Deployment",
        "An archive with a drive letter is flagged",
        ["analyze", F("archive-drive.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.result.entries[0].flags.absolute_path": True}},
        fixture="archive-drive.zip")

    add("C-10", "C Archive inspection", "Deployment",
        "An archive with a UNC path is flagged",
        ["analyze", F("archive-unc.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.result.entries[0].flags.absolute_path": True}},
        fixture="archive-unc.zip")

    add("C-11", "C Archive inspection", "Deployment",
        "An archive with a hidden name is flagged",
        ["analyze", F("archive-hidden.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.result.entries[0].flags.hidden_name": True}},
        fixture="archive-hidden.zip")

    add("C-12", "C Archive inspection", "Deployment",
        "An archive with a name that is not valid UTF-8 is sanitised and flagged",
        ["analyze", F("archive-invalid-utf8.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.result.entries[0].flags.name_sanitized": True,
                  "results[0].format_extraction.result.entries[0].flags.unusual_path": True,
                  "results[0].format_extraction.result.entries[0].unusual_reasons[0]":
                      "name-is-not-valid-utf8"}},
        fixture="archive-invalid-utf8.zip")

    add("C-13", "C Archive inspection", "Deployment",
        "An archive with an encrypted entry is reported as encrypted",
        ["analyze", F("archive-encrypted.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.result.entries[0].encrypted": True}},
        "The encryption bit of the entry header is reported. The content of "
        "the fixture is not really encrypted: the case tests the reporting "
        "of the bit, not a decryption.",
        fixture="archive-encrypted.zip")

    add("C-14", "C Archive inspection", "Deployment",
        "An archive with more entries than the limit is truncated",
        ["analyze", F("archive-1001-entries.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.result.entry_count": 1000,
                  "results[0].format_extraction.result.entries_truncated": True}},
        "The limit of the engine is 1000 entries. The state of the limit has "
        "to be visible; the status of the inspection is examined in the "
        "finding below.",
        fixture="archive-1001-entries.zip")

    add("C-15", "C Archive inspection", "Deployment",
        "The inspection of an archive writes nothing to the disk",
        ["analyze", F("archive-valid.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "work_dir_unchanged": True},
        "The working directory is compared before and after the command: no "
        "entry may be extracted.",
        fixture="archive-valid.zip",
        snapshot_dir=work)

    add("C-16", "C Archive inspection", "Deployment",
        "The inspection of an archive writes nothing to the temporary directory",
        ["analyze", F("archive-traversal.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "temp_dir_unchanged": True},
        "No copy of the archive may be written to the temporary directory.",
        fixture="archive-traversal.zip")

    add("C-17", "C Archive inspection", "Deployment",
        "The status of an archive that is larger than the entry limit",
        ["analyze", F("archive-1001-entries.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "partial",
                  "results[0].format_extraction.errors": [],
                  "results[0].format_extraction.result.reported_entry_count": 1001}},
        "The archive is intact; the engine stopped at its limit of 1000 "
        "entries. The status has to describe that, not the file. See finding "
        "F-2 (corrected in phase 3.1).",
        fixture="archive-1001-entries.zip")

    add("C-18", "C Archive inspection", "Deployment",
        "An archive whose payload was changed after it was written",
        ["analyze", F("archive-corrupt-payload.zip"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "ok"}},
        "The inspection reads the structure of the archive, never the content "
        "of the entries: the checksum of an entry is not verified. The "
        "checksum of the archive itself is in the report.",
        fixture="archive-corrupt-payload.zip")

    # ------------------------------------------------------------------
    # D. The inspection of a PDF
    # ------------------------------------------------------------------
    add("D-01", "D PDF inspection", "Deployment",
        "A valid PDF is inspected",
        ["analyze", F("document.pdf"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "ok",
                  "results[0].format_extraction.engine": "qpdf",
                  "results[0].format_extraction.engine_version": "12.3.2",
                  "results[0].format_extraction.result.page_count": 1}},
        fixture="document.pdf")

    add("D-02", "D PDF inspection", "Deployment",
        "A damaged PDF is reported as malformed",
        ["analyze", F("pdf-malformed.pdf"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "malformed"}},
        fixture="pdf-malformed.pdf")

    add("D-03", "D PDF inspection", "Deployment",
        "A truncated PDF is reported as malformed",
        ["analyze", F("pdf-truncated.pdf"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "malformed"}},
        "The documentation says that a truncated document is 'malformed'. The "
        "helper recovers the document with qpdf; the damage is reported in "
        "the notes of the inspection.",
        fixture="pdf-truncated.pdf")

    add("D-04", "D PDF inspection", "Deployment",
        "A file that is not a PDF is not handed to the PDF engine",
        ["analyze", F("pdf-not-a-pdf.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "text",
                  "results[0].format_extraction": "!exists"}},
        "The engine is only used when the content is a PDF.",
        fixture="pdf-not-a-pdf.txt")

    add("D-05", "D PDF inspection", "Deployment",
        "A PDF that is larger than the limit of the engine",
        ["analyze", F("pdf-too-large.pdf"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "size-limit-exceeded"}},
        "The limit is 64 MiB; the file is 73 MiB. The engine must not even be "
        "started.",
        fixture="pdf-too-large.pdf")

    add("D-06", "D PDF inspection", "Deployment",
        "A PDF without the helper reports tool-unavailable",
        ["analyze", F("document.pdf"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "tool-unavailable"}},
        "A copy of the package without meowsec_pdf_helper.exe.",
        fixture="document.pdf",
        executable="{package_copy}/meowsec.exe",
        work_setup=lambda runner: _copy_package_without(runner, "meowsec_pdf_helper.exe"))

    add("D-07", "D PDF inspection", "Deployment",
        "A PDF with a helper without its runtime library reports tool-unavailable",
        ["analyze", F("document.pdf"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].format_extraction.status": "tool-unavailable"}},
        "A copy of the package without qpdf30.dll: the helper cannot start.",
        fixture="document.pdf",
        executable="{package_copy}/meowsec.exe",
        work_setup=lambda runner: _copy_package_without(runner, "qpdf30.dll"))

    add("D-08", "D PDF inspection", "Deployment",
        "The main program does not load the PDF library",
        ["version"],
        {"exit": 0, "stdout_is_json": True,
         "binary_must_not_contain": {"meowsec.exe": "qpdf30.dll"},
         "binary_must_contain": {"meowsec_pdf_helper.exe": "qpdf30.dll"}},
        "The import table of meowsec.exe does not name qpdf30.dll; the import "
        "table of meowsec_pdf_helper.exe does. The name is searched in the "
        "binary; dumpbin gives the same result.")

    add("D-09", "D PDF inspection", "Deployment",
        "The inspection of a PDF writes nothing to the temporary directory",
        ["analyze", F("document.pdf"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "temp_dir_unchanged": True},
        "The helper reads the file into the memory and writes no copy.",
        fixture="document.pdf")

    add("D-10", "D PDF inspection", "Deployment",
        "A PDF that makes the helper exceed the time limit",
        ["analyze", F("document.pdf"), "--compact"],
        None,
        "NOT TESTED. A document that needs more than 30 seconds cannot be "
        "produced safely here; the time limit is covered by the unit suite "
        "with a helper that waits (tests/test_pdf_inspector.cpp).",
        fixture="document.pdf",
        blocked_state="NOT TESTED")

    add("D-11", "D PDF inspection", "Deployment",
        "An encrypted PDF",
        ["analyze", F("document.pdf"), "--compact"],
        None,
        "NOT TESTED. An encrypted document cannot be produced without the "
        "command line tool of QPDF, which is not installed. The path of the "
        "helper for an encrypted document ('partial' with the code "
        "'document_encrypted') is covered by the unit suite.",
        fixture="document.pdf",
        blocked_state="NOT TESTED")

    # ------------------------------------------------------------------
    # E. The integrity of the evidence and the chain of custody
    # ------------------------------------------------------------------
    add("E-01", "E Evidence integrity and custody", "Deployment",
        "The analysis of the evidence",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok"}},
        fixture="text-utf8.txt")

    add("E-02", "E Evidence integrity and custody", "Deployment",
        "The manifest of the evidence is created and the chain is started",
        ["manifest", F("text-utf8.txt"), "--output", "{work}/manifest.json",
         "--ledger", "{work}/ledger.jsonl", "--actor", "validation"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"manifest_type": "meowsec-evidence-manifest",
                  "manifest_version": "1.0",
                  "evidence.hashes.sha256": "@sha256:text-utf8.txt",
                  "evidence.hashes.md5": "@md5:text-utf8.txt",
                  "evidence.hashes.computed": True,
                  "evidence.type.mime_type": "text/plain",
                  "evidence.type.identified": True,
                  "evidence.type.confidence": "!exists",
                  "evidence.file_system": "NTFS",
                  "timeline.entries[0].kind": "mtime"}},
        "The manifest uses mime_type and identified, the analysis report uses "
        "mime and confidence. The registration is also written into the "
        "ledger.",
        fixture="text-utf8.txt",
        capture=[{"path": "registration.evidence_id", "as": "evidence_id"}])

    add("E-03", "E Evidence integrity and custody", "Deployment",
        "A checkpoint is appended to the chain",
        ["custody", "{work}/ledger.jsonl", "--event", "checkpoint",
         "--evidence", "{evidence_id}", "--actor", "validation",
         "--operation", "checkpoint of the validation matrix"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"event.sequence": 2,
                  "event.event_type": "meowsec-custody-event",
                  "event.event_category": "checkpoint",
                  "event.actor": "validation",
                  "event.evidence_ids[0]": "{evidence_id}"}},
        "The expectation was corrected in phase 3.1 (finding F-4): the type "
        "of the document is in event.event_type, the type of the event (the "
        "value of --event) is in event.event_category.")

    add("E-04", "E Evidence integrity and custody", "Deployment",
        "The chain of custody is intact",
        ["custody-verify", "{work}/ledger.jsonl"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"custody_chain.valid": True,
                  "custody_chain.status": "ok",
                  "custody_chain.event_count": 2,
                  "custody_chain.problems": []}},
        "The checkpoint of the previous case is the head of the chain.")

    add("E-05", "E Evidence integrity and custody", "Deployment",
        "The unchanged evidence is verified against the manifest",
        ["verify", "--manifest", "{work}/manifest.json",
         "--evidence", F("text-utf8.txt"), "--ledger", "{work}/ledger.jsonl"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"document_type": "meowsec-verification",
                  "manifest.valid": True,
                  "status": "verified",
                  "custody_chain.valid": True}},
        "The evidence is verified against the checkpoint of the manifest and "
        "against the chain.",
        fixture="text-utf8.txt")

    add("E-06", "E Evidence integrity and custody", "Deployment",
        "A modified copy of the evidence is detected",
        ["verify", "--manifest", "{work}/manifest.json",
         "--evidence", "{work}/evidence-modified.txt"],
        {"exit": 6, "stdout_is_json": True,
         "json": {"status": "changed"}},
        "The copy has the content of the evidence with one byte changed.",
        work_setup=lambda runner: _write_modified_copy(runner))

    add("E-07", "E Evidence integrity and custody", "Deployment",
        "Missing evidence is reported",
        ["verify", "--manifest", "{work}/manifest.json",
         "--evidence", "{work}/evidence-gone.txt"],
        {"exit": 3, "stdout_is_json": True,
         "json": {"status": "missing"}})

    add("E-08", "E Evidence integrity and custody", "Deployment",
        "A manifest that is not a manifest is refused",
        ["verify", "--manifest", F("invalid-manifest.json")],
        {"exit": 6, "stdout_is_json": True,
         "json": {"manifest.valid": False,
                  "status": "invalid-manifest"}},
        fixture="invalid-manifest.json")

    add("E-09", "E Evidence integrity and custody", "Deployment",
        "The chain with a broken link is refused",
        ["custody-verify", "{work}/ledger-broken.jsonl"],
        {"exit": 6, "stdout_is_json": True,
         "json": {"custody_chain.valid": False}},
        "The link of the second event is replaced by another hash; the chain "
        "must not verify.",
        work_setup=lambda runner: _write_broken_ledger(runner))

    add("E-10", "E Evidence integrity and custody", "Deployment",
        "The evidence is not changed by the workflow",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].hashes.sha256": "@sha256:text-utf8.txt"},
         "fixture_unchanged": ["text-utf8.txt", "archive-valid.zip", "document.pdf"]},
        "The runner verifies the checksum of every fixture before and after "
        "the whole run.",
        fixture="text-utf8.txt")

    add("E-11", "E Evidence integrity and custody", "Deployment",
        "The evidence is not changed by the verification either",
        ["verify", "--manifest", "{work}/manifest.json",
         "--evidence", F("text-utf8.txt")],
        {"exit": 0, "stdout_is_json": True,
         "json": {"status": "verified"},
         "fixture_unchanged": ["text-utf8.txt"]},
        "The verification reads the evidence and never writes to it.",
        fixture="text-utf8.txt")

    # ------------------------------------------------------------------
    # F. The timeline
    # ------------------------------------------------------------------
    add("F-01", "F Timeline", "Deployment",
        "The timeline of a file with a known modification time",
        ["timeline", F("text-utf8.txt")],
        {"exit": 0, "stdout_is_json": True,
         "json": {"timeline.file_system": "NTFS",
                  "timeline.timestamps_are_utc": True}},
        "The runner sets the modification time of the fixture to a known "
        "value before the command and compares it with the report.",
        fixture="text-utf8.txt",
        work_setup=lambda runner: _set_known_time(runner))

    add("F-02", "F Timeline", "Deployment",
        "The four timestamps of a file are present and named",
        ["timeline", F("text-utf8.txt")],
        {"exit": 0, "stdout_is_json": True,
         "json": {"timeline.entries[0].kind": "mtime",
                  "timeline.entries[0].confidence": "high",
                  "timeline.entries[0].source": "@contains:GetFileInformationByHandleEx",
                  "timeline.entries[0].available": True}},
        "The source of the value is named in the report: the Windows API "
        "that produced it.",
        fixture="text-utf8.txt")

    add("F-03", "F Timeline", "Deployment",
        "The timeline of a folder is the timeline of the directory entry",
        ["timeline", fixture_dir],
        {"exit": 0, "stdout_is_json": True,
         "json": {"timeline.file_system": "NTFS",
                  "timeline.entries[0].kind": "mtime",
                  "timeline.entries[0].available": True}},
        "A directory has timestamps of its own; the tool reports them.",
        fixture=None)

    # ------------------------------------------------------------------
    # G. The history and the database
    # ------------------------------------------------------------------
    add("G-01", "G History and SQLite", "Deployment",
        "The history records the analysis in a disposable database",
        ["history"],
        {"exit": 0, "stdout_is_json": True},
        "The database is the disposable one of the runner "
        "(MEOWSEC_HISTORY_DB), never the database of the user.")

    add("G-02", "G History and SQLite", "Deployment",
        "The history of a fresh database is empty and does not fail",
        ["history", "--clear"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"schema_version": "1.0"}},
        "The database is emptied first, so the result does not depend on the "
        "run order.")

    add("G-03", "G History and SQLite", "Deployment",
        "A damaged database is reported and does not crash the tool",
        ["history"],
        {"exit": 0, "stdout_is_json": True},
        "The runner copies the disposable database, damages the copy and "
        "points the tool at it.",
        work_setup=lambda runner: _damage_database(runner))

    add("G-04", "G History and SQLite", "Deployment",
        "The real database of the user is not touched",
        ["history"],
        {"exit": 0, "stdout_is_json": True},
        "The runner records the checksum and the modification time of "
        "%LOCALAPPDATA%\\MeowSec\\history.db before and after the whole run.")

    add("G-05", "G History and SQLite", "Deployment",
        "The metadata of a file with ExifTool",
        ["analyze", F("image.png"), "--compact"],
        None,
        "NOT TESTED. ExifTool is not installed on this machine. The report "
        "states the fallback in every run (the warnings of the cases above).",
        fixture="image.png",
        blocked_state="NOT TESTED")

    # ------------------------------------------------------------------
    # H. The analysis of a folder
    # ------------------------------------------------------------------
    add("H-01", "H Batch analysis", "Deployment",
        "A folder of ordinary files is analysed completely",
        ["batch", "{work}/batch", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok", "summary.files_analyzed": 3,
                  "summary.files_failed": 0, "truncated": False}},
        "Three harmless files.",
        work_setup=lambda runner: _make_batch_folder(runner))

    add("H-02", "H Batch analysis", "Deployment",
        "A folder with an archive and a PDF",
        ["batch", "{work}/batch-mixed", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"summary.files_analyzed": 2, "summary.files_failed": 0}},
        "An archive and a PDF in the same folder.",
        work_setup=lambda runner: _make_mixed_folder(runner))

    add("H-03", "H Batch analysis", "Deployment",
        "The limit of the number of files is reported",
        ["batch", "{work}/batch", "--max-files", "2", "--compact"],
        {"exit": 4, "stdout_is_json": True,
         "json": {"summary.files_analyzed": 2, "truncated": True}},
        "The exit code 4 states that the result is partial.",
        work_setup=lambda runner: _make_batch_folder(runner))

    add("H-04", "H Batch analysis", "Deployment",
        "A folder with a name with spaces and non ASCII characters",
        ["batch", "{work}/batch-unicode", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"summary.files_analyzed": 2, "summary.files_failed": 0}},
        "The folder and the files carry spaces, an umlaut and Chinese "
        "characters.",
        work_setup=lambda runner: _make_unicode_folder(runner))

    add("H-05", "H Batch analysis", "Deployment",
        "A missing folder is a target error",
        ["batch", "{work}/no-such-folder", "--compact"],
        {"exit": 3, "stdout_is_json": False,
         "stderr_contains": {"does not exist": "stderr"}},
        fixture=None)

    add("H-06", "H Batch analysis", "Deployment",
        "A file that cannot be read does not stop the scan",
        ["batch", "{work}/batch-locked", "--compact"],
        {"exit": 4, "stdout_is_json": True,
         "json": {"summary.files_partial": 1,
                  "results[0].status": "partial",
                  "results[0].status_message": "@contains:cannot open file"}},
        "One of the two files is held open by another process with a share "
        "mode that denies the reading. The scan has to continue, the file has "
        "to be visible in the report as partial, and the exit code has to be "
        "4 (the scan is partial). See finding F-5.",
        work_setup=lambda runner: _make_locked_folder(runner))

    add("H-07", "H Batch analysis", "Deployment",
        "A large report is written to stdout in one piece",
        ["batch", "{work}/batch-large", "--compact"],
        {"exit": 0, "min_stdout_bytes": 10_000_000},
        "Twenty archives with a thousand entries each. The report is about "
        "57 MiB. The case does not parse the report: a GUI must not load a "
        "report of that size into the memory of the interface.",
        parse=False,
        work_setup=lambda runner: _make_large_folder(runner))

    # ------------------------------------------------------------------
    # I. The deployment of the portable package
    # ------------------------------------------------------------------
    add("I-01", "I Deployment", "Deployment",
        "The package works when it is started from its own directory",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].hashes.sha256": "@sha256:text-utf8.txt"}},
        "The working directory is the package itself.",
        fixture="text-utf8.txt",
        cwd=runner.package)

    add("I-02", "I Deployment", "Deployment",
        "The package works from a foreign working directory",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].type.id": "text"}},
        "The working directory is the scratch directory.",
        fixture="text-utf8.txt")

    add("I-03", "I Deployment", "Deployment",
        "The package works from a path with spaces",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok"}},
        "The package is copied into a directory with spaces.",
        fixture="text-utf8.txt",
        executable="{package_copy}/meowsec.exe",
        work_setup=lambda runner: _copy_package_to(runner, "with spaces"))

    add("I-04", "I Deployment", "Deployment",
        "The package works from a path with non ASCII characters",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok"}},
        "The package is copied into a directory with an umlaut and Chinese "
        "characters.",
        fixture="text-utf8.txt",
        executable="{package_copy}/meowsec.exe",
        work_setup=lambda runner: _copy_package_to(runner, "paket-äöü-中文"))

    add("I-05", "I Deployment", "Deployment",
        "The package works with an empty PATH",
        ["analyze", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok"}},
        "The PATH is empty: the tool must not need a development library of "
        "the build machine.",
        fixture="text-utf8.txt",
        env={"PATH": ""})

    add("I-06", "I Deployment", "Deployment",
        "The package does not contain a development file",
        ["version"],
        {"exit": 0, "stdout_is_json": True},
        "The package contains no .lib, .pdb, no object file, no cache and no "
        "temporary file. Checked by scripts/verify-release.py.",
        work_setup=lambda runner: _scan_package(runner))

    add("I-07", "I Deployment", "Deployment",
        "Every checksum of the manifest of the package is correct",
        ["version"],
        {"exit": 0, "stdout_is_json": True, "manifest_check": True},
        "The runner hashes every file of the package and compares it with "
        "MANIFEST.sha256.")

    # ------------------------------------------------------------------
    # J. Content analysis: strings & entropy (phase M11)
    # ------------------------------------------------------------------
    add("J-01", "J Content analysis", "Deployment",
        "strings extracts ASCII and UTF-16LE runs with exact offsets",
        ["strings", F("strings-sample.bin"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "fixture_unchanged": ["strings-sample.bin"],
         "temp_dir_unchanged": True,
         "json": {"document_type": "meowsec-strings",
                  "schema_version": "1.0",
                  "status": "ok",
                  "target.sha256": "@sha256:strings-sample.bin",
                  "strings[0].text": "MeowSecAsciiToken",
                  "strings[0].offset": 4,
                  "strings[0].encoding": "ascii",
                  "encoding_counts.utf-16le": 1}},
        "Read-only streaming string extraction; no region duplicated across encodings.",
        fixture="strings-sample.bin")

    add("J-02", "J Content analysis", "Deployment",
        "strings reports partial status when --max-strings is reached",
        ["strings", F("strings-sample.bin"), "--max-strings", "1", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"document_type": "meowsec-strings",
                  "status": "partial",
                  "truncated": True,
                  "summary.total_strings": 1}},
        "Truncation is a complete command (exit 0) with status 'partial'.",
        fixture="strings-sample.bin")

    add("J-03", "J Content analysis", "Deployment",
        "entropy measures exact 0.0 bits/byte for a uniform zero file",
        ["entropy", F("entropy-zero.bin"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "fixture_unchanged": ["entropy-zero.bin"],
         "temp_dir_unchanged": True,
         "json": {"document_type": "meowsec-entropy",
                  "schema_version": "1.0",
                  "status": "ok",
                  "target.sha256": "@sha256:entropy-zero.bin",
                  "whole_file.entropy": 0.0,
                  "summary.total_blocks": 1}},
        "Shannon entropy is an indicator, never a verdict.",
        fixture="entropy-zero.bin")

    add("J-04", "J Content analysis", "Deployment",
        "entropy reports size-limit-exceeded when --max-file-bytes is smaller than input",
        ["entropy", F("entropy-zero.bin"), "--max-file-bytes", "1024", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"document_type": "meowsec-entropy",
                  "status": "size-limit-exceeded"}},
        "Input cap is reported honestly in status.",
        fixture="entropy-zero.bin")

    # ------------------------------------------------------------------
    # K. PE inspection & built-in PE metadata (phase M12 / M12.1)
    # ------------------------------------------------------------------
    add("K-01", "K PE inspection", "Deployment",
        "pe inspects a synthetic PE32 image statically without loading or executing",
        ["pe", F("sample-pe32.bin"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "fixture_unchanged": ["sample-pe32.bin"],
         "temp_dir_unchanged": True,
         "json": {"document_type": "meowsec-pe",
                  "schema_version": "1.0",
                  "target.sha256": "@sha256:sample-pe32.bin",
                  "coff_header.machine": "0x014C",
                  "optional_header.format": "PE32",
                  "sections.count": 1}},
        "Static read-only PE inspection (native reader + pe-parse 2.1.1).",
        fixture="sample-pe32.bin")

    add("K-02", "K PE inspection", "Deployment",
        "pe reports unsupported (exit 0) for a non-PE text file",
        ["pe", F("text-utf8.txt"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"document_type": "meowsec-pe",
                  "status": "unsupported"}},
        "A non-PE file is a normal result (exit 0) with status 'unsupported'.",
        fixture="text-utf8.txt")

    add("K-03", "K PE inspection", "Deployment",
        "analyze populates PE metadata via M12.1 built-in reader with schema 1.1 unchanged",
        ["analyze", F("sample-pe32.bin"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "fixture_unchanged": ["sample-pe32.bin"],
         "json": {"schema_version": "1.1",
                  "results[0].status": "ok",
                  "results[0].metadata.provider": "builtin",
                  "results[0].metadata.extracted": True,
                  "results[0].metadata.fields.PE.Machine": "0x014C"}},
        "Verifies the M12.1 four-byte PE signature fix inside analyze schema 1.1.",
        fixture="sample-pe32.bin")

    add("K-04", "K PE inspection", "Deployment",
        "deps reports pe-parse 2.1.1 available by name",
        ["deps", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"dependencies[name=pe-parse].available": True,
                  "dependencies[name=pe-parse].version": "2.1.1"}},
        "Name-based dependency check for pe-parse.")

    # ------------------------------------------------------------------
    # L. Exiv2 image metadata helper (phase M13)
    # ------------------------------------------------------------------
    add("L-01", "L Exiv2 image metadata", "Deployment",
        "analyze extracts EXIF camera make and model via isolated exiv2 helper",
        ["analyze", F("exif-photo.jpg"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "fixture_unchanged": ["exif-photo.jpg"],
         "temp_dir_unchanged": True,
         "json": {"schema_version": "1.1",
                  "results[0].status": "ok",
                  "results[0].metadata.provider": "exiv2",
                  "results[0].metadata.extracted": True,
                  "results[0].metadata.fields.Camera.Make": "MeowCam",
                  "results[0].metadata.fields.Camera.Model": "Forensic-1"}},
        "Provider precedence ExifTool -> Exiv2 -> built-in inside existing metadata key.",
        fixture="exif-photo.jpg")

    add("L-02", "L Exiv2 image metadata", "Deployment",
        "deps reports exiv2 0.28.9 available by name",
        ["deps", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"dependencies[name=exiv2].available": True,
                  "dependencies[name=exiv2].version": "0.28.9"}},
        "Exiv2 0.28.9 runs exclusively in meowsec_exiv2_helper.exe (never linked into meowsec.exe).")

    add("L-03", "L Exiv2 image metadata", "Deployment",
        "missing meowsec_exiv2_helper.exe falls back to built-in reader cleanly",
        ["analyze", F("exif-photo.jpg"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok",
                  "results[0].metadata.provider": "builtin",
                  "dependencies[name=exiv2].available": False}},
        "Deleting the Exiv2 helper in a package copy degrades gracefully without breaking analyze.",
        fixture="exif-photo.jpg",
        executable="{package_copy}/meowsec.exe",
        work_setup=lambda runner: _copy_package_without(runner, "meowsec_exiv2_helper.exe"))

    # ------------------------------------------------------------------
    # M. MediaInfo audio/video format inspection (phase M14)
    # ------------------------------------------------------------------
    add("M-01", "M MediaInfo media inspection", "Deployment",
        "analyze inspects WAV audio via isolated mediainfo helper under format_extraction",
        ["analyze", F("audio-pcm.wav"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "fixture_unchanged": ["audio-pcm.wav"],
         "temp_dir_unchanged": True,
         "json": {"schema_version": "1.1",
                  "results[0].status": "ok",
                  "results[0].format_extraction.engine": "mediainfo",
                  "results[0].format_extraction.engine_version": "26.01",
                  "results[0].format_extraction.status": "ok"}},
        "Bounded MediaInfo_Open_Buffer_* streaming in meowsec_media_helper.exe.",
        fixture="audio-pcm.wav")

    add("M-02", "M MediaInfo media inspection", "Deployment",
        "deps reports mediainfo 26.01 available by name",
        ["deps", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"dependencies[name=mediainfo].available": True,
                  "dependencies[name=mediainfo].version": "26.01"}},
        "MediaInfoLib 26.01 runs exclusively in meowsec_media_helper.exe.")

    add("M-03", "M MediaInfo media inspection", "Deployment",
        "missing meowsec_media_helper.exe reports tool-unavailable with exit 0",
        ["analyze", F("audio-pcm.wav"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"results[0].status": "ok",
                  "results[0].format_extraction.status": "tool-unavailable",
                  "dependencies[name=mediainfo].available": False}},
        "Deleting the MediaInfo helper in a package copy leaves analyze complete.",
        fixture="audio-pcm.wav",
        executable="{package_copy}/meowsec.exe",
        work_setup=lambda runner: _copy_package_without(runner, "meowsec_media_helper.exe"))

    # ------------------------------------------------------------------
    # N. Bounded file carving & cross-capability regression (phase M15 / M16)
    # ------------------------------------------------------------------
    add("N-01", "N File carving & integration", "Deployment",
        "carve scan-only detects PNG, ZIP, and PDF and writes nothing",
        ["carve", F("carve-carrier.bin"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "fixture_unchanged": ["carve-carrier.bin"],
         "work_dir_unchanged": True,
         "temp_dir_unchanged": True,
         "json": {"document_type": "meowsec-carving",
                  "schema_version": "1.0",
                  "status": "ok",
                  "target.sha256": "@sha256:carve-carrier.bin",
                  "summary.candidates_valid": 3,
                  "exports": []}},
        "Default mode is strictly scan-only.",
        fixture="carve-carrier.bin",
        snapshot_dir="{work}/carve-scan-only")

    add("N-02", "N File carving & integration", "Deployment",
        "carve reports truncated PNG as incomplete with end_marker_found=false",
        ["carve", F("carve-trunc.bin"), "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"document_type": "meowsec-carving",
                  "candidates[0].validation_status": "incomplete",
                  "candidates[0].end_marker_found": False}},
        "Truncated candidates are explicitly flagged and never exported.",
        fixture="carve-trunc.bin")

    add("N-03", "N File carving & integration", "Deployment",
        "carve refuses --export-all without an explicit --output-dir (exit 2)",
        ["carve", F("carve-carrier.bin"), "--export-all"],
        {"exit": 2, "stdout_is_json": False,
         "stderr_contains": {"--output-dir": "stderr"}},
        "Mandatory write-path guardrail.",
        fixture="carve-carrier.bin")

    add("N-04", "N File carving & integration", "Deployment",
        "carve exports valid candidates to explicit directory without extracting ZIP",
        ["carve", F("carve-carrier.bin"), "--export-all", "--output-dir", "{work}/carve-exports", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "fixture_unchanged": ["carve-carrier.bin"],
         "json": {"document_type": "meowsec-carving",
                  "status": "ok",
                  "summary.exports_succeeded": 3,
                  "summary.exports_failed": 0,
                  "exports[0].status": "exported"}},
        "Carved files use safe generated ASCII names and carved ZIPs are never extracted.",
        fixture="carve-carrier.bin")

    add("N-05", "N File carving & integration", "Deployment",
        "carve never overwrites existing files (already-exists, exit 4)",
        ["carve", F("carve-carrier.bin"), "--export-all", "--output-dir", "{work}/carve-exports", "--compact"],
        {"exit": 4, "stdout_is_json": True,
         "json": {"document_type": "meowsec-carving",
                  "status": "partial",
                  "summary.exports_succeeded": 0,
                  "summary.exports_failed": 3,
                  "exports[0].status": "already-exists"}},
        "Atomic CREATE_NEW prevents overwriting pre-existing exports.",
        fixture="carve-carrier.bin")

    add("N-06", "N File carving & integration", "Deployment",
        "carve enforces --max-candidates limit and reports partial status",
        ["carve", F("carve-carrier.bin"), "--max-candidates", "1", "--compact"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"document_type": "meowsec-carving",
                  "status": "partial",
                  "summary.candidates_total": 1,
                  "summary.candidate_limit_reached": True}},
        "Candidate cap stops scanning early and reports it honestly.",
        fixture="carve-carrier.bin")

    add("N-07", "N File carving & integration", "Deployment",
        "batch preserves schema 1.1 and never invokes deep-dive engines by default",
        ["batch", "{work}/batch-m16", "--compact", "--quiet"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"schema_version": "1.1",
                  "document_type": "!exists",
                  "candidates": "!exists",
                  "strings": "!exists",
                  "whole_file": "!exists",
                  "summary.files_analyzed": 4,
                  "summary.files_failed": 0}},
        "Mixed folder (PE, EXIF JPEG, WAV, carving carrier) scanned under schema 1.1 without deep-dive keys.",
        work_setup=lambda runner: _make_m16_mixed_folder(runner))

    add("N-08", "N File carving & integration", "Deployment",
        "version preserves existing M0 features and adds M7-M15 feature tags",
        ["version"],
        {"exit": 0, "stdout_is_json": True,
         "json": {"schema_version": "1.0",
                  "features": "@contains:file-carving"}},
        "Additive feature tags in meowsec version (owner decision #2).")


def _write_modified_copy(runner) -> None:
    """A copy of the evidence with one byte changed."""
    source = runner.fixtures["text-utf8.txt"]
    target = os.path.join(runner.work, "evidence-modified.txt")
    with open(source, "rb") as stream:
        data = bytearray(stream.read())
    data[0] ^= 0xFF
    with open(target, "wb") as stream:
        stream.write(bytes(data))


def _write_broken_ledger(runner) -> None:
    """A ledger whose second event does not link to the first one."""
    source = os.path.join(runner.work, "ledger.jsonl")
    target = os.path.join(runner.work, "ledger-broken.jsonl")
    if not os.path.exists(source):
        return
    with open(source, "r", encoding="utf-8") as stream:
        lines = [line for line in stream.read().splitlines() if line.strip()]
    if len(lines) < 2:
        return
    event = json.loads(lines[1])
    event["previous_hash"] = "0" * 64
    lines[1] = json.dumps(event)
    with open(target, "w", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")


def _set_known_time(runner) -> None:
    """Sets the modification time of the fixture to a known value."""
    import datetime
    path = runner.fixtures["text-utf8.txt"]
    moment = datetime.datetime(2021, 3, 4, 5, 6, 7, tzinfo=datetime.timezone.utc)
    stamp = moment.timestamp()
    os.utime(path, (stamp, stamp))


def _damage_database(runner) -> None:
    """A copy of the disposable database whose pages are damaged."""
    import shutil
    source = os.path.join(runner.work, "history.db")
    target = os.path.join(runner.work, "history-damaged.db")
    if not os.path.exists(source):
        with open(target, "wb") as stream:
            stream.write(b"SQLite format 3\x00" + b"\x00" * 4096)
        return
    shutil.copyfile(source, target)
    with open(target, "r+b") as stream:
        stream.seek(0)
        stream.write(b"damaged by the validation matrix")


def _make_batch_folder(runner) -> None:
    folder = os.path.join(runner.work, "batch")
    os.makedirs(folder, exist_ok=True)
    for index, name in enumerate(("one.txt", "two.txt", "three.txt")):
        with open(os.path.join(folder, name), "w", encoding="utf-8") as stream:
            stream.write("batch fixture %d\n" % index)


def _make_mixed_folder(runner) -> None:
    folder = os.path.join(runner.work, "batch-mixed")
    os.makedirs(folder, exist_ok=True)
    import shutil
    shutil.copyfile(runner.fixtures["archive-valid.zip"], os.path.join(folder, "archive.zip"))
    shutil.copyfile(runner.fixtures["document.pdf"], os.path.join(folder, "document.pdf"))


def _make_m16_mixed_folder(runner) -> None:
    folder = os.path.join(runner.work, "batch-m16")
    os.makedirs(folder, exist_ok=True)
    import shutil
    shutil.copyfile(runner.fixtures["sample-pe32.bin"], os.path.join(folder, "sample.pe"))
    shutil.copyfile(runner.fixtures["exif-photo.jpg"], os.path.join(folder, "photo.jpg"))
    shutil.copyfile(runner.fixtures["audio-pcm.wav"], os.path.join(folder, "clip.wav"))
    shutil.copyfile(runner.fixtures["carve-carrier.bin"], os.path.join(folder, "carrier.bin"))


def _make_locked_folder(runner) -> None:
    """A folder with a file that is held open without the right to share."""
    import ctypes
    folder = os.path.join(runner.work, "batch-locked")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "readable.txt"), "w", encoding="utf-8") as stream:
        stream.write("this file can be read\n")
    locked = os.path.join(folder, "locked.txt")
    with open(locked, "w", encoding="utf-8") as stream:
        stream.write("this file cannot be read\n")
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                     ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                                     ctypes.c_void_p]
    handle = kernel32.CreateFileW(locked, 0x80000000, 0, None, 3, 0x80, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise RuntimeError("the file could not be locked")
    # The handle stays open until the process ends, so the file cannot be
    # read while the batch runs.
    runner.variables["locked_handle"] = str(handle)


def _make_large_folder(runner) -> None:
    """A folder with twenty archives with a thousand entries each."""
    import zipfile
    folder = os.path.join(runner.work, "batch-large")
    os.makedirs(folder, exist_ok=True)
    name = ("a" * 240) + "/" + ("b" * 240) + "/entry.txt"
    for index in range(20):
        path = os.path.join(folder, "archive-%02d.zip" % index)
        with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archived:
            for entry in range(1000):
                archived.writestr("%s-%04d.txt" % (name, entry), "x" * 16)


def _make_unicode_folder(runner) -> None:
    folder = os.path.join(runner.work, "batch-unicode")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "datei mit leerzeichen.txt"), "w", encoding="utf-8") as stream:
        stream.write("unicode fixture\n")
    with open(os.path.join(folder, "日期-文件.txt"), "w", encoding="utf-8") as stream:
        stream.write("unicode fixture\n")


def _copy_package_to(runner, name: str) -> None:
    """Copies the package into a directory with a special name."""
    import shutil
    target = os.path.join(runner.work, name)
    if os.path.isdir(target):
        shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(runner.package, target)
    runner.variables["package_copy"] = target


def _copy_package_without(runner, name: str) -> None:
    """Copies the package and removes one file of it."""
    import shutil
    target = os.path.join(runner.work, "package-without")
    if os.path.isdir(target):
        shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(runner.package, target)
    victim = os.path.join(target, name)
    if os.path.exists(victim):
        os.remove(victim)
    runner.variables["package_copy"] = target


def _copy_package_with_broken_rule(runner) -> None:
    """Copies the package and adds a rule that cannot be compiled."""
    import shutil
    target = os.path.join(runner.work, "package-broken-rule")
    if os.path.isdir(target):
        shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(runner.package, target)
    rules = os.path.join(target, "resources", "yara_rules")
    shutil.copyfile(runner.fixtures["broken-rule.yar"], os.path.join(rules, "broken-rule.yar"))
    runner.variables["package_copy"] = target


def _copy_package_without_rules(runner) -> None:
    """Copies the package and removes its rule directory."""
    import shutil
    target = os.path.join(runner.work, "package-without-rules")
    if os.path.isdir(target):
        shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(runner.package, target)
    rules = os.path.join(target, "resources", "yara_rules")
    if os.path.isdir(rules):
        shutil.rmtree(rules, ignore_errors=True)
    runner.variables["package_copy"] = target


def _scan_package(runner) -> None:
    """Records the files of the package that must not be there."""
    import re
    forbidden = re.compile(r"\.(lib|pdb|ilk|obj|exp|ilk|manifest|pch)$|vcpkg|__pycache__|\.tmp$",
                           re.IGNORECASE)
    found = []
    for root, _, files in os.walk(runner.package):
        for name in files:
            if forbidden.search(name):
                found.append(os.path.join(root, name))
    runner.variables["forbidden_files"] = str(found)
