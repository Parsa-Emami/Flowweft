from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from flowweft.contracts import Budget, ContractError
from flowweft.core.quarantine import coverage_report
from flowweft.http.upload import UploadError
from flowweft.importers.identity_batch import build_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
DESC = json.loads((FIXTURES / "C04/positive.json").read_text())
CASES = json.loads((FIXTURES / "C11/cases.json").read_text())["cases"]
CSV = (FIXTURES / "C01/flows.csv").read_bytes()
REORDERED = (FIXTURES / "C01/reordered-duplicate.csv").read_bytes()
INVALID = (FIXTURES / "C01/invalid-row.csv").read_bytes()
lines = CSV.splitlines(keepends=True)
MIXED = lines[0] + lines[1] + lines[1] + lines[2].replace(b",0.050,", b",-0.050,") + lines[3].replace(b",53,udp,", b",65536,udp,")
SOURCES = {"valid": CSV, "reordered": REORDERED, "mixed": MIXED, "all-rejected": INVALID}


def make(source=MIXED, **changes):
    desc = {**DESC, "source_bytes": len(source), "row_count": len(source.splitlines()) - 1,
            "input_digest_sha256": hashlib.sha256(source).hexdigest(), **changes}
    return desc, build_batch(source, desc), source


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["id"])
def test_exact_coverage_and_capture_unknown(case):
    desc, result, _ = make(SOURCES[case["id"]])
    report = coverage_report(result, desc)
    assert report["status"] == case["status"]
    assert report["received_rows"] == case["received"]
    assert report["unique_rows"] == case["unique"]
    assert report["duplicate_rows"] == case["duplicate"]
    assert report["rejected_rows"] == case["rejected"]
    assert report["rejected_fraction"] == {"numerator": case["rejected"], "denominator": case["received"]}
    assert report["valid_fraction"] == {"numerator": case["unique"] + case["duplicate"],
                                        "denominator": case["received"]}
    assert report["reason_counts"] == case["reasons"]
    assert report["capture_coverage"] == "unknown"
    assert report["input_digest_sha256"] == desc["input_digest_sha256"]
    assert all("flow_id" not in row and "attack" not in row for row in report["rejected_examples"])


def test_examples_bounded_and_all_reasons_counted():
    raw = INVALID.splitlines(keepends=True)
    desc, result, _ = make(raw[0] + raw[1]*8)
    report = coverage_report(result, desc)
    assert report["reason_counts"] == {"INVALID_DURATION": 8}
    assert len(report["rejected_examples"]) == 3
    assert [row["source_row_number"] for row in report["rejected_examples"]] == [1, 2, 3]


@pytest.mark.parametrize("mutation", ["count", "missing", "reason", "row", "inference", "lineage"])
def test_malformed_results_never_report_coverage(mutation):
    desc, result, _ = make()
    if mutation == "count":
        result["quarantined_row_count"] = 0
    elif mutation == "missing":
        result.pop("quarantine")
    elif mutation == "reason":
        result["quarantine"][0]["reason_code"] = "ATTACK"
    elif mutation == "row":
        result["quarantine"][0]["source_row_number"] = 1
    elif mutation == "inference":
        result["observations"][0]["attack"] = True
    else:
        result["quarantine"][0]["input_digest_sha256"] = "0"*64
    with pytest.raises(ContractError):
        coverage_report(result, desc)


def test_missing_prerequisite_or_cancelled_source_no_report():
    desc, result, source = make()
    with pytest.raises(ContractError):
        coverage_report(result, {})
    with pytest.raises(ContractError, match="CANCELLED"):
        coverage_report(result, desc, Budget(deadline=10, clock=lambda: 0, cancelled=lambda: True))
    with pytest.raises(UploadError, match="SOURCE_DIGEST_MISMATCH"):
        build_batch(source, {**desc, "input_digest_sha256": "0"*64})


def commit(tmp_path, desc, result, source):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    ws = desc["workspace_id"]
    auth = LocalAuthority()
    store = MetadataStore(root, ws, auth)
    receipt = store.commit(auth.issue(ws, "op", "commit"), "op", desc, result, source)
    return root, ws, auth, store, receipt


def test_committed_coverage_restart_and_scope(tmp_path):
    desc, result, source = make()
    root, ws, auth, store, receipt = commit(tmp_path, desc, result, source)
    batch = desc["batch_id"]
    report = store.batch_coverage(auth.issue(ws, batch, "coverage"), batch)
    assert report["committed"] and report["source_rechecked"]
    assert report["coverage"] == coverage_report(result, desc)
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    proc = subprocess.run([sys.executable, "-m", "flowweft.importers.identity_batch", "coverage",
                           "--store", str(root), "--workspace", ws, "--batch", batch],
                          check=True, capture_output=True, text=True, timeout=20)
    assert json.loads(proc.stdout) == report
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before
    assert report["revision"] == receipt["revision"]
    assert store.commit(auth.issue(ws, "op", "commit"), "op", desc, result, source)["status"] == "replayed"
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.batch_coverage(auth.issue(ws, "other", "coverage"), batch)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.batch_coverage(auth.issue(ws, "recover", "recover"), batch)
    with pytest.raises(StorageError, match="BATCH_NOT_FOUND"):
        store.batch_coverage(auth.issue(ws, "missing", "coverage"), "missing")
    auth.available = False
    with pytest.raises(StorageError, match="IDENTITY_UNAVAILABLE"):
        store.batch_coverage(None, batch)


def test_corrupt_committed_source_fails_closed(tmp_path):
    desc, result, source = make()
    root, ws, auth, store, receipt = commit(tmp_path, desc, result, source)
    (root / ("blob-" + receipt["source_sha256"])).write_bytes(b"corrupt")
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        store.batch_coverage(auth.issue(ws, desc["batch_id"], "coverage"), desc["batch_id"])


def test_typed_but_untruthful_legacy_result_never_claims_coverage(tmp_path):
    desc, result, source = make()
    # C05's low-level port validates typed proposals, not the source extraction.
    result["quarantine"][0]["reason_code"] = "INVALID_IP"
    _, ws, auth, store, _ = commit(tmp_path, desc, result, source)
    with pytest.raises(StorageError, match="SOURCE_RESULT_MISMATCH"):
        store.batch_coverage(auth.issue(ws, desc["batch_id"], "coverage"), desc["batch_id"])


def test_replayed_capability_cannot_return_report(tmp_path):
    desc, result, source = make()
    _, ws, auth, store, _ = commit(tmp_path, desc, result, source)
    token = auth.issue(ws, desc["batch_id"], "coverage")
    store.batch_coverage(token, desc["batch_id"])
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.batch_coverage(token, desc["batch_id"])
