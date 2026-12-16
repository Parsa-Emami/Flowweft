from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys

import pytest

from flowweft.core.lineage import bind_features, SCHEMA_SHA256
from flowweft.detectors import baseline
from flowweft.features.extract import extract_features, feature_schema, SCHEMA_SCOPE
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore
from test_baseline import provision, put, detect, WS, WINDOW, source_rows, DESC

CASES = json.loads((Path(__file__).parent / "fixtures/flowweft/C17/cases.json").read_text())


@pytest.fixture
def committed(tmp_path):
    storage = provision(tmp_path)
    part = put(storage)
    return storage, part


def capture_features(storage):
    _, auth, store = storage
    capture = {}
    receipt = extract_features(store, auth.issue(WS, SCHEMA_SCOPE, "features"), _lineage=capture)
    return receipt, capture


def test_frozen_schema_digest():
    assert digest(canonical(feature_schema())) == SCHEMA_SHA256 == CASES["feature_schema"]["sha256"]


def test_real_inference_sources_resolve_exact_partition_and_row(committed):
    storage, part = committed
    root, _, _ = storage
    before = (root / "manifest.json").read_bytes()
    receipt, capture = capture_features(storage)
    bound = bind_features(receipt, capture, WS)
    out = detect(storage)
    lineage = out["lineage"]
    assert lineage["source_binding_sha256"] == digest(canonical(bound))
    assert lineage["detector_policy_sha256"] == digest(canonical(lineage["detector_policy"]))
    assert lineage["partitions"][0]["partition_id"] == part["partition_id"]
    assert lineage["partitions"][0]["source_sha256"] == part["source_sha256"]
    assert lineage["partitions"][0]["result_sha256"] == part["result_sha256"]
    assert out["finding_count"] == 2
    source, _ = source_rows()
    import csv
    original = list(csv.DictReader(source.decode().splitlines()))
    for finding in out["findings"]:
        ref = lineage["finding_sources"][finding["flow_id"]]
        assert ref == bound["observations"][finding["flow_id"]]
        assert ref["workspace_id"] == WS and ref["batch_id"] == DESC["batch_id"]
        assert ref["mapping_version"] == DESC["mapping_version"] and ref["parser_version"] == DESC["parser_version"]
        raw = original[ref["source_row_number"] - 1]
        assert int(raw[DESC["mapping"]["orig_bytes"]]) + int(raw[DESC["mapping"]["resp_bytes"]]) == int(finding["observed_measurement"])
        assert finding["inference_id"] == digest(canonical({
            "detector_id": out["detector_id"], "version": out["detector_version"],
            "workspace_id": WS, "feature_schema_sha256": out["feature_schema_sha256"],
            "feature_table_sha256": out["feature_table_sha256"], "partition_ids": out["partition_ids"],
            "source_binding_sha256": lineage["source_binding_sha256"],
            "detector_policy_sha256": lineage["detector_policy_sha256"],
            "finding": {k:v for k,v in finding.items() if k != "inference_id"},
        }))
    assert all("inference_id" not in row for row in receipt["rows"])
    assert (root / "manifest.json").read_bytes() == before


@pytest.mark.parametrize("field", ["feature_schema", "feature_schema_id", "feature_schema_version", "feature_schema_sha256"])
def test_missing_schema_prevents_detector_execution(committed, monkeypatch, field):
    storage, _ = committed
    original = baseline.extract_features
    def broken(*args, **kwargs):
        result = original(*args, **kwargs)
        result.pop(field)
        return result
    monkeypatch.setattr(baseline, "extract_features", broken)
    monkeypatch.setattr(baseline, "median", lambda _: pytest.fail("detector ran before schema validation"))
    with pytest.raises(StorageError, match="INFERENCE_SCHEMA_MISSING"):
        detect(storage)


@pytest.mark.parametrize("field,value", [("feature_schema_id", "other"), ("feature_schema_version", 2),
                                        ("feature_schema_version", True), ("feature_schema_sha256", "0"*64)])
def test_wrong_schema_prevents_inference(committed, field, value):
    receipt, capture = capture_features(committed[0])
    receipt[field] = value
    with pytest.raises(StorageError, match="INFERENCE_SCHEMA_MISMATCH"):
        bind_features(receipt, capture, WS)


def test_schema_drift_even_with_recomputed_hash(committed):
    receipt, capture = capture_features(committed[0])
    receipt["feature_schema"]["fields"][0]["definition"] = "changed"
    receipt["feature_schema_sha256"] = digest(canonical(receipt["feature_schema"]))
    with pytest.raises(StorageError, match="INFERENCE_SCHEMA_MISMATCH"):
        bind_features(receipt, capture, WS)


@pytest.mark.parametrize("mutation", ["missing_ref", "wrong_source", "wrong_partition", "wrong_workspace", "wrong_revision"])
def test_lineage_mismatch_fails_closed(committed, mutation):
    receipt, capture = capture_features(committed[0])
    key = receipt["rows"][0]["flow_id"]
    if mutation == "missing_ref":
        capture["observations"].pop(key)
        # Count validation rejects incomplete binding before individual lookup.
    elif mutation == "wrong_source":
        capture["observations"][key]["input_digest_sha256"] = "0"*64
    elif mutation == "wrong_partition":
        capture["observations"][key]["partition_id"] = "0"*64
    elif mutation == "wrong_workspace":
        capture["observations"][key]["workspace_id"] = "other"
    else:
        capture["partitions"][0]["revision"] = 2
    with pytest.raises(StorageError, match="INFERENCE_LINEAGE_MISMATCH"):
        bind_features(receipt, capture, WS)


def test_self_rehashed_feature_tamper_not_authoritative(committed):
    receipt, capture = capture_features(committed[0])
    row = receipt["rows"][0]
    row["orig_bytes"] = str(int(row["orig_bytes"]) + 1)
    row["total_bytes"] = str(int(row["total_bytes"]) + 1)
    receipt["feature_table_sha256"] = digest(canonical({
        "feature_schema_sha256": SCHEMA_SHA256, "rows": receipt["rows"]}))
    with pytest.raises(StorageError, match="INFERENCE_FEATURE_MISMATCH"):
        bind_features(receipt, capture, WS)


def test_missing_capture_and_changed_table_digest(committed):
    receipt, capture = capture_features(committed[0])
    with pytest.raises(StorageError, match="INFERENCE_LINEAGE_MISSING"):
        bind_features(receipt, {}, WS)
    receipt["feature_table_sha256"] = "0"*64
    with pytest.raises(StorageError, match="INFERENCE_FEATURE_MISMATCH"):
        bind_features(receipt, capture, WS)


def test_restart_reproduces_binding_and_inference(committed):
    storage, _ = committed
    root, _, _ = storage
    first = detect(storage)
    auth = LocalAuthority()
    reopened = (root, auth, ParquetStore(root, WS, auth))
    assert detect(reopened) == first
    args = [sys.executable, "-m", "flowweft.importers.identity_batch", "baseline",
            "--store", str(root), "--workspace", WS]
    for key, value in WINDOW.items():
        args += ["--"+key.replace("_", "-"), value]
    assert json.loads(subprocess.run(args, check=True, capture_output=True,
                                    text=True, timeout=20).stdout) == first


def test_missing_and_corrupt_partition_never_produce_inference(committed, tmp_path):
    storage, part = committed
    with pytest.raises(StorageError, match="QUERY_NO_PARTITIONS"):
        detect(provision(tmp_path, "empty"))
    path = storage[0] / ("blob-" + part["partition_id"])
    path.unlink()
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        detect(storage)


def test_provider_unavailable_explicit_error(committed, monkeypatch):
    from flowweft.analytics import query
    def missing():
        raise StorageError("PARTITION_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(query, "_provider", missing)
    with pytest.raises(StorageError, match="PARTITION_PROVIDER_UNAVAILABLE"):
        detect(committed[0])
