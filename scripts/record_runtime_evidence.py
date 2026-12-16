"""Collect source-bound local runtime evidence after the CI acceptance commands.

This is an unsigned observation record, not release authorization or a trust root.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    ci = ROOT / "dist/ci"
    source = json.loads((ci / "source.json").read_text())
    tests = json.loads((ci / "engine-tests.json").read_text())
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip()
    if (source.get("passed") is not True or source.get("commit") != head
            or source.get("git_tree") != tree or tests.get("passed") is not True
            or tests.get("exit_code") != 0 or not tests.get("outcomes")):
        raise SystemExit("Missing or stale runtime/source evidence")
    paths = sorted((ROOT / "tests/fixtures/flowweft").glob("C[0-9][0-9]/*"))
    fixtures = [{"path": p.relative_to(ROOT).as_posix(), "bytes": p.stat().st_size,
                 "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                for p in paths if p.is_file()]
    if not any(p["path"].endswith("/C06/runtime-cases.json") for p in fixtures):
        raise SystemExit("Missing C06 fixture")
    record = {
        "schema_version": 1, "scope": "clean checkout runtime tests only",
        "commit": head, "tree": tree, "source_identity": source["current_source_identity"],
        "python": platform.python_version(), "platform": platform.platform(),
        "node": subprocess.check_output(["node", "--version"], text=True).strip(),
        "npm": subprocess.check_output(["npm", "--version"], text=True).strip(),
        "uv": subprocess.check_output(["uv", "--version"], text=True).strip(),
        "providers": {name: importlib.metadata.version(name)
                      for name in ("duckdb", "pyarrow", "fastapi", "uvicorn", "pytest")},
        "fixtures": fixtures, "fixture_license": "CC0-1.0",
        "required_test_counts": tests["counts"], "required_test_outcomes": tests["outcomes"],
        "hardware": "runner resources are not the measured C28 hardware acceptance",
        "signed_release": False, "core_ready": False,
    }
    (ci / "runtime.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in record.items() if k not in ("fixtures", "required_test_outcomes")}))


if __name__ == "__main__":
    main()
