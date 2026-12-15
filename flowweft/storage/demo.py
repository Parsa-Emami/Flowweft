"""Explicit synthetic local engine workflow; no HTTP mutation or user data."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/flowweft"


def synthetic_batch():
    descriptor = json.loads((FIXTURES / "C04/positive.json").read_text(encoding="utf-8"))
    original = json.loads((FIXTURES / "C01/expected-output.json").read_text(encoding="utf-8"))
    rows = original["positive_csv"]["observations"]
    keys = ("workspace_id", "data_source_id", "batch_id", "input_digest_sha256",
            "mapping_version", "parser_version")
    lineage = {key: descriptor[key] for key in keys}
    result = {
        "schema_version": 1, "kind": "batch-result", **lineage,
        "source_format": descriptor["source_format"], "received_row_count": 3,
        "accepted_row_count": 3, "duplicate_row_count": 0, "quarantined_row_count": 0,
        "observations": [{**row, **lineage, "source_row_number": i}
                         for i, row in enumerate(rows, 1)],
        "duplicate_source_rows": [], "quarantine": [],
    }
    source = (FIXTURES / "C01/flows.csv").read_bytes()
    return descriptor, result, source


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("commit", "recover"))
    parser.add_argument("--root", required=True, type=Path, help="Existing private (0700) demo directory")
    args = parser.parse_args()
    descriptor, result, source = synthetic_batch()
    workspace = descriptor["workspace_id"]
    authority = LocalAuthority()
    store = MetadataStore(args.root, workspace, authority)
    try:
        if args.action == "commit":
            operation = "op-c05-synthetic"
            output = store.commit(authority.issue(workspace, operation, "commit"), operation,
                                  descriptor, result, source)
        else:
            output = store.recover(authority.issue(workspace, "recover", "recover"))
    except StorageError as error:
        print(json.dumps({"schema_version": 1, "status": "rejected", "error_code": error.code}))
        return 1
    print(json.dumps(output, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
