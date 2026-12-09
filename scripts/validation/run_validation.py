#!/usr/bin/env python3
"""Runs the forensic validation matrix of MeowSec.

The matrix is executed against the **portable release package** (the
deployment level) and, where it is about a single module, against the build
tree. Every case records the expected and the observed behaviour, the exact
exit code, the observed JSON values and the checksum of the fixture that was
used.

The runner never modifies a fixture: the fixtures are rebuilt on every run
and the checksum of every file is verified before and after the run.

usage:
  run_validation.py --package <folder> [--build <folder>] [--out <file>]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixtures as fixture_module                      # noqa: E402

SCRATCH = os.path.join(os.environ.get("TEMP", "/tmp"), "meowsec-validation")


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def md5_of(path: str) -> str:
    digest = hashlib.md5()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def dig(document, path: str):
    """Reads a value out of a JSON document.

    Supports positional array indexes ('results[0].type.id'), key=value
    object selectors ('dependencies[name=yara].available'), and literal
    dotted keys inside objects ('results[0].metadata.fields.PE.Machine').
    """
    current = document
    parts = [p for p in path.replace("[", ".[").split(".") if p]
    for idx, part in enumerate(parts):
        if part.startswith("[") and part.endswith("]"):
            selector = part[1:-1]
            if not isinstance(current, list):
                return None
            if "=" in selector:
                key, wanted = selector.split("=", 1)
                matched = None
                for item in current:
                    if isinstance(item, dict) and str(item.get(key)) == wanted:
                        matched = item
                        break
                if matched is None:
                    return None
                current = matched
            else:
                index = int(selector)
                if index < 0 or index >= len(current):
                    return None
                current = current[index]
        else:
            if not isinstance(current, dict):
                return None
            if part in current:
                current = current[part]
            else:
                # Check if the remaining dotted suffix is a literal key
                # (for example "PE.Machine" or "Camera.Make" in metadata.fields).
                remaining = ".".join(parts[idx:])
                if remaining in current:
                    return current[remaining]
                return None
    return current


class Runner:
    def __init__(self, package: str, build: str | None,
                 fallback_build: str | None = None,
                 fallback_build_without_rules: str | None = None):
        self.package = package
        self.build = build
        self.fallback_build = fallback_build
        self.fallback_build_without_rules = fallback_build_without_rules
        self.exe = os.path.join(package, "meowsec.exe")
        self.helper = os.path.join(package, "meowsec_pdf_helper.exe")
        self.fixtures: dict[str, str] = {}
        self.inventory: dict[str, dict] = {}
        self.cases: list[dict] = []
        self.variables: dict[str, str] = {}
        self.work = os.path.join(SCRATCH, "work")
        self.environment = {
            "MEOWSEC_LOG_FILE": "0",
            "MEOWSEC_HISTORY_DB": os.path.join(self.work, "history.db"),
            "MEOWSEC_LOG_DIR": os.path.join(self.work, "logs"),
        }

    # -- the execution -----------------------------------------------------

    def run(self, arguments: list[str], cwd: str | None = None,
            env: dict | None = None, executable: str | None = None) -> tuple[int, str, str]:
        environment = dict(os.environ)
        environment.update(self.environment)
        if env:
            environment.update(env)
        process = subprocess.run([executable or self.exe] + arguments,
                                 capture_output=True, cwd=cwd or self.work, env=environment)
        return (process.returncode,
                process.stdout.decode("utf-8", "replace"),
                process.stderr.decode("utf-8", "replace"))

    def check_manifest(self) -> list[str]:
        """Verifies the manifest of the package against the files."""
        problems = []
        manifest = os.path.join(self.package, "MANIFEST.sha256")
        if not os.path.exists(manifest):
            return ["the package has no MANIFEST.sha256"]
        with open(manifest, "r", encoding="utf-8") as stream:
            for line in stream:
                line = line.strip()
                if not line:
                    continue
                parts = line.split("  ", 1)
                if len(parts) != 2:
                    problems.append("the manifest line %r is malformed" % line)
                    continue
                expected, relative = parts
                path = os.path.join(self.package, relative.replace("/", os.sep))
                if not os.path.exists(path):
                    problems.append("%s is missing from the package" % relative)
                    continue
                if sha256_of(path) != expected:
                    problems.append("the checksum of %s does not match" % relative)
        return problems

    def snapshot(self, directory: str | None) -> set[str]:
        """The names of the files of a directory, for the checks that prove
        that nothing was written."""
        if not directory or not os.path.isdir(directory):
            return set()
        names = set()
        for root, _, files in os.walk(directory):
            for name in files:
                names.add(os.path.join(root, name))
        return names

    def expand(self, template: str) -> str:
        return (template.replace("{fix}", self.fixtures["_dir"])
                       .replace("{work}", self.work)
                       .replace("{pkg}", self.package))

    def resolve(self, template: str) -> str:
        """Replaces the {name} placeholders with the values that an earlier
        case has captured."""
        for name, value in self.variables.items():
            template = template.replace("{%s}" % name, value)
        return template

    def add(self, case_id: str, category: str, level: str, title: str,
            arguments: list[str], expected: dict, notes: str = "",
            fixture: str | None = None, cwd: str | None = None,
            env: dict | None = None, executable: str | None = None,
            work_setup: str | None = None, snapshot_dir: str | None = None,
            capture: list[dict] | None = None, parse: bool = True,
            blocked_state: str = "NOT TESTED") -> None:
        self.cases.append({
            "id": case_id, "category": category, "level": level, "title": title,
            "arguments": [self.expand(a) for a in arguments],
            "expected": expected, "notes": notes, "fixture": fixture,
            "cwd": cwd, "env": env, "executable": executable,
            "work_setup": work_setup, "snapshot_dir": snapshot_dir,
            "capture": capture or [], "parse": parse, "blocked_state": blocked_state,
        })

    # -- the evaluation ----------------------------------------------------

    def evaluate(self) -> list[dict]:
        results = []
        for case in self.cases:
            cwd = self.resolve(case["cwd"]) if case["cwd"] else self.work
            os.makedirs(cwd, exist_ok=True)
            if case["work_setup"]:
                case["work_setup"](self)
            if case["expected"] is None:
                # A case that cannot be run here is reported, never counted
                # as a success.
                results.append({
                    "id": case["id"], "category": case["category"], "level": case["level"],
                    "title": case["title"], "command": "meowsec.exe " + " ".join(case["arguments"]),
                    "cwd": cwd, "exit_code": None, "stdout_json": False, "observed": {},
                    "duration_s": 0.0, "result": case.get("blocked_state", "NOT TESTED"),
                    "failures": [], "notes": case["notes"], "fixture": case["fixture"],
                    "stderr_first_line": "", "stdout_bytes": 0,
                })
                continue
            started = time.time()
            # Every case gets a private, empty temporary directory. The child
            # process writes its temporary files there, so that the check
            # "the temporary directory gained nothing" is about MeowSec and
            # not about the other programs of the machine.
            private_temp = os.path.join(SCRATCH, "temp", case["id"])
            if os.path.isdir(private_temp):
                shutil.rmtree(private_temp, ignore_errors=True)
            os.makedirs(private_temp, exist_ok=True)
            environment = dict(case["env"] or {})
            environment.update({"TEMP": private_temp, "TMP": private_temp})
            work_before = self.snapshot(case["snapshot_dir"])
            temp_before = self.snapshot(private_temp)
            code, out, err = self.run([self.resolve(a) for a in case["arguments"]],
                                      cwd=cwd, env=environment,
                                      executable=self.resolve(case["executable"])
                                      if case["executable"] else None)
            duration = time.time() - started
            work_after = self.snapshot(case["snapshot_dir"])
            temp_after = self.snapshot(private_temp)
            document = None
            if case.get("parse", True) and out.lstrip().startswith("{"):
                try:
                    document = json.loads(out)
                except json.JSONDecodeError:
                    document = None
            observed = {}
            failures = []
            expected = case["expected"]
            if "exit" in expected and expected["exit"] != code:
                failures.append("the exit code is %d, expected %d" % (code, expected["exit"]))
            if "stdout_is_json" in expected:
                is_json = document is not None
                if is_json != expected["stdout_is_json"]:
                    failures.append("stdout is %sJSON" % ("not " if not is_json else ""))
            for path, wanted in (expected.get("json") or {}).items():
                if isinstance(wanted, str) and wanted.startswith("{") and wanted.endswith("}"):
                    wanted = self.variables.get(wanted[1:-1], wanted)
                value = dig(document, path) if document is not None else None
                observed[path] = value
                if wanted == "!exists":
                    if dig(document, path) is not None:
                        failures.append("%s exists, it should not" % path)
                elif isinstance(wanted, str) and wanted.startswith("@"):
                    # A sentinel: the value is compared with an independent
                    # calculation on the fixture file.
                    if wanted.startswith("@contains:"):
                        needle = wanted[len("@contains:"):]
                        haystack = value if isinstance(value, str) else json.dumps(value)
                        if needle not in haystack:
                            failures.append("%s is %r, it does not contain %r"
                                             % (path, value, needle))
                    elif wanted.startswith("@sha256:") or wanted.startswith("@md5:"):
                        algorithm, name = wanted[1:].split(":", 1)
                        reference = self.inventory.get(name)
                        if reference is None:
                            failures.append("the fixture %s is unknown" % name)
                        elif value != reference[algorithm]:
                            failures.append("%s is %r, expected %r (computed with hashlib)"
                                             % (path, value, reference[algorithm]))
                    else:
                        failures.append("unknown sentinel %s" % wanted)
                elif isinstance(wanted, list):
                    if not isinstance(value, list) or value != wanted:
                        failures.append("%s is %r, expected %r" % (path, value, wanted))
                elif value != wanted:
                    failures.append("%s is %r, expected %r" % (path, value, wanted))
            for needle, where in (expected.get("stdout_contains") or {}).items():
                haystack = out if where == "stdout" else err
                if needle not in haystack:
                    failures.append("the %s does not contain %r" % (where, needle))
            for needle, where in (expected.get("stderr_contains") or {}).items():
                haystack = out if where == "stdout" else err
                if needle not in haystack:
                    failures.append("the %s does not contain %r" % (where, needle))
            for needle in (expected.get("stderr_empty") or []):
                if needle in err:
                    failures.append("the stderr contains %r, it should not" % needle)
            if expected.get("work_dir_unchanged"):
                added = sorted(set(work_after) - set(work_before))
                if added:
                    failures.append("the working directory gained the file(s) %s" % added)
            if expected.get("temp_dir_unchanged"):
                added = sorted(set(temp_after) - set(temp_before))
                if added:
                    failures.append("the temporary directory gained the file(s) %s" % added[:5])
            if "min_stdout_bytes" in expected:
                size = len(out.encode("utf-8", "replace"))
                if size < expected["min_stdout_bytes"]:
                    failures.append("the output is %d bytes, expected at least %d"
                                     % (size, expected["min_stdout_bytes"]))
            if expected.get("fixture_unchanged"):
                for name in expected["fixture_unchanged"]:
                    path = self.fixtures.get(name)
                    reference = self.inventory.get(name)
                    if path is None or reference is None:
                        failures.append("the fixture %s is unknown" % name)
                    elif sha256_of(path) != reference["sha256"]:
                        failures.append("the fixture %s was modified" % name)
            if expected.get("manifest_check"):
                failures.extend(self.check_manifest())
            for name, needle in (expected.get("binary_must_not_contain") or {}).items():
                path = os.path.join(self.package, name)
                if not os.path.exists(path):
                    failures.append("%s is not in the package" % name)
                    continue
                with open(path, "rb") as stream:
                    data = stream.read()
                if needle.encode("utf-8") in data:
                    failures.append("%s contains the name %s" % (name, needle))
            for name, needle in (expected.get("binary_must_contain") or {}).items():
                path = os.path.join(self.package, name)
                if not os.path.exists(path):
                    failures.append("%s is not in the package" % name)
                    continue
                with open(path, "rb") as stream:
                    data = stream.read()
                if needle.encode("utf-8") not in data:
                    failures.append("%s does not contain %s" % (name, needle))
            verdict = "PASS" if not failures else "FAIL"
            for capture in case["capture"]:
                value = dig(document, capture["path"]) if document is not None else None
                if value is not None:
                    self.variables[capture["as"]] = str(value)
            results.append({
                "id": case["id"], "category": case["category"], "level": case["level"],
                "title": case["title"],
                "command": "meowsec.exe " + " ".join(self.resolve(a) for a in case["arguments"]),
                "cwd": cwd, "exit_code": code, "stdout_json": document is not None,
                "observed": observed, "duration_s": round(duration, 3),
                "result": verdict, "failures": failures, "notes": case["notes"],
                "expected": case["expected"],
                "fixture": case["fixture"], "stderr_first_line": err.strip().splitlines()[0][:200] if err.strip() else "",
                "stdout_bytes": len(out.encode("utf-8", "replace")),
            })
        return results


def _state_of(path: str) -> dict:
    """The state of a file: whether it exists, its size and its checksum."""
    if not os.path.exists(path):
        return {"exists": False}
    return {"exists": True, "size_bytes": os.path.getsize(path),
            "mtime": os.path.getmtime(path), "sha256": sha256_of(path)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", required=True)
    parser.add_argument("--build", default="")
    parser.add_argument("--fallback-build", default="")
    parser.add_argument("--fallback-build-without-rules", default="")
    parser.add_argument("--out", default="")
    arguments = parser.parse_args()

    package = os.path.abspath(arguments.package)
    runner = Runner(package, arguments.build or None,
                    arguments.fallback_build or None,
                    arguments.fallback_build_without_rules or None)

    fixture_dir = os.path.join(SCRATCH, "fixtures")
    shutil.rmtree(fixture_dir, ignore_errors=True)
    os.makedirs(fixture_dir, exist_ok=True)
    runner.fixtures = fixture_module.build(fixture_dir)
    runner.fixtures["_dir"] = fixture_dir
    shutil.rmtree(runner.work, ignore_errors=True)
    os.makedirs(runner.work, exist_ok=True)

    # The database of the user must not be touched by the run.
    user_database = os.path.join(os.environ.get("LOCALAPPDATA", ""), "MeowSec", "history.db")
    user_state_before = _state_of(user_database)

    # The inventory of the fixtures with their independent checksums.
    inventory = {}
    for name, path in sorted(runner.fixtures.items()):
        if name.startswith("_"):
            continue
        inventory[name] = {"size_bytes": os.path.getsize(path), "sha256": sha256_of(path),
                           "md5": md5_of(path)}
    runner.inventory = inventory

    import matrix_cases                                  # noqa: E402
    matrix_cases.register(runner, fixture_dir)

    results = runner.evaluate()

    # The fixtures must be unchanged by the whole run.
    changed = []
    for name, path in runner.fixtures.items():
        if name.startswith("_"):
            continue
        if sha256_of(path) != inventory[name]["sha256"]:
            changed.append(name)

    report = {
        "package": package,
        "package_version": "0.1.0",
        "fixture_inventory": inventory,
        "fixtures_changed_during_the_run": changed,
        "user_history_database": {
            "path": user_database,
            "before": user_state_before,
            "after": _state_of(user_database),
            "unchanged": _state_of(user_database) == user_state_before,
        },
        "cases": results,
        "counts": {},
    }
    for result in results:
        report["counts"][result["result"]] = report["counts"].get(result["result"], 0) + 1
    report["counts"]["total"] = len(results)

    out_path = arguments.out or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                             "results", "validation_results.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=1, ensure_ascii=False)

    for result in results:
        print("%-6s %-12s %-52s exit=%s %s" % (
            result["id"], result["result"], result["title"][:52], result["exit_code"],
            (result["failures"][0][:60] if result["failures"] else "")))
    print("\n%d cases: %s" % (len(results), report["counts"]))
    if changed:
        print("THE FIXTURES WERE MODIFIED: %s" % changed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
