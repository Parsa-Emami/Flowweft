from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from threading import Event

import pytest

from flowweft.analytics import query as analytics
from flowweft.features import extract as adapter
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
CASES = json.loads((FIXTURES / "C15/cases.json").read_text())
DESC, RESULT, SOURCE = synthetic_batch()
WS = DESC["workspace_id"]


def provision(tmp_path, name="store"):
    root = tmp_path / name
    root.mkdir(mode=0o700)
    auth = LocalAuthority()
    return root, auth, ParquetStore(root, WS, auth)


@pytest.fixture
def storage(tmp_path):
    return provision(tmp_path)


def put(storage, source=SOURCE, operation="first", **changes):
    _, auth, store = storage
    desc = {**DESC, "source_bytes": len(source), "input_digest_sha256": hashlib.sha256(source).hexdigest(),
            **changes}
    return store.commit_partition(auth.issue(WS, operation, "commit"), operation, desc, source)


def extract(storage, **kwargs):
    _, auth, store = storage
    return adapter.extract_features(store, auth.issue(WS, adapter.SCHEMA_SCOPE, "features"), **kwargs)


def modify_first(**changes):
    lines = list(csv.reader(io.StringIO(SOURCE.decode("utf-8"))))
    for field, value in changes.items():
        lines[1][lines[0].index(DESC["mapping"][field])] = value
    out = io.StringIO(newline="")
    csv.writer(out, lineterminator="\n").writerows(lines)
    return out.getvalue().encode("utf-8")


def test_actual_reference_features_and_schema_hash(storage):
    receipt = put(storage)
    result = extract(storage)
    assert result["kind"] == "derived-feature-receipt" and not result["committed"]
    assert result["partition_ids"] == [receipt["partition_id"]]
    assert result["workspace_id"] == WS and result["revision"] == 1
    assert result["feature_schema_id"] == CASES["feature_schema"]["id"]
    assert result["feature_schema_version"] == CASES["feature_schema"]["version"]
    assert result["feature_schema_sha256"] == digest(canonical(result["feature_schema"]))
    assert result["row_count"] == result["unique_observations"] == 3
    assert result["status"] == "complete"
    rows = {row["flow_id"]: row for row in result["rows"]}
    assert list(rows) == sorted(rows)
    for expected in CASES["reference"]:
        assert {key: rows[expected["flow_id"]][key] for key in expected} == expected
    assert result["feature_table_sha256"] == digest(canonical({
        "feature_schema_sha256": result["feature_schema_sha256"], "rows": result["rows"]}))
    assert all("inference" not in row and "attack" not in row for row in rows.values())


def test_restart_rebuild_exact_receipt_and_unchanged_manifest(storage):
    root, _, _ = storage
    put(storage)
    before = (root / "manifest.json").read_bytes()
    expected = extract(storage)
    auth = LocalAuthority()
    fresh = (root, auth, ParquetStore(root, WS, auth))
    assert extract(fresh) == expected
    assert (root / "manifest.json").read_bytes() == before
    args = [sys.executable, "-m", "flowweft.importers.identity_batch", "features",
            "--store", str(root), "--workspace", WS]
    actual = json.loads(subprocess.run(args, check=True, capture_output=True, text=True, timeout=20).stdout)
    assert actual == expected
    assert (root / "manifest.json").read_bytes() == before


def test_reordered_and_duplicate_inputs_same_semantic_table(storage, tmp_path):
    put(storage)
    first = extract(storage)
    reordered = provision(tmp_path, "reordered")
    put(reordered, (FIXTURES / "C01/reordered-duplicate.csv").read_bytes(), row_count=4)
    second = extract(reordered)
    assert first["rows"] == second["rows"]
    assert first["feature_table_sha256"] == second["feature_table_sha256"]
    assert first["partition_ids"] != second["partition_ids"]
    put(storage, operation="second", batch_id="second")
    repeated = extract(storage)
    assert repeated["input_rows"] == 6 and repeated["duplicate_rows"] == 3
    assert repeated["feature_table_sha256"] == first["feature_table_sha256"]


def test_changed_measurement_changes_table_not_schema(storage, tmp_path):
    put(storage)
    first = extract(storage)
    other = provision(tmp_path, "changed")
    put(other, modify_first(orig_bytes="513"))
    changed = extract(other)
    assert first["feature_schema_sha256"] == changed["feature_schema_sha256"]
    assert first["feature_table_sha256"] != changed["feature_table_sha256"]
    row = next(row for row in changed["rows"] if row["flow_id"] == CASES["reference"][0]["flow_id"])
    assert row["total_bytes"] == "2561"
    assert row["bytes_per_second"] == {"numerator": "2561000", "denominator": "125"}


def test_zero_denominators_are_explicit_null(storage):
    put(storage, modify_first(duration="0", orig_bytes="0", resp_bytes="0",
                              orig_packets="0", resp_packets="0"))
    row = next(row for row in extract(storage)["rows"] if row["flow_id"] == CASES["reference"][0]["flow_id"])
    assert row["duration_ms"] == 0 and row["total_bytes"] == row["total_packets"] == "0"
    assert row["bytes_per_second"] is row["packets_per_second"] is row["response_byte_share"] is None


def test_large_exact_counters_no_float_precision_loss(storage):
    large = "9007199254740991"
    put(storage, modify_first(orig_bytes=large, resp_bytes=large))
    row = next(row for row in extract(storage)["rows"] if row["flow_id"] == CASES["reference"][0]["flow_id"])
    assert row["total_bytes"] == "18014398509481982"
    assert row["bytes_per_second"] == {"numerator": "18014398509481982000", "denominator": "125"}


def test_zero_valid_observations_is_explicit(storage):
    put(storage, (FIXTURES / "C01/invalid-row.csv").read_bytes(), row_count=1)
    result = extract(storage)
    assert result["status"] == "no_valid_observations" and result["rows"] == []
    assert result["row_count"] == 0 and len(result["partition_ids"]) == 1


@pytest.mark.parametrize("kwargs", [{"schema_version": 2}, {"schema_version": True},
                                     {"schema_id": "unsupported"}, {"schema_id": ""}])
def test_unknown_schema_fails_closed(storage, kwargs):
    with pytest.raises(StorageError, match="FEATURE_SCHEMA_UNSUPPORTED"):
        extract(storage, **kwargs)
    assert not list(storage[0].iterdir())


def test_schema_return_is_not_mutable_authority():
    expected = adapter.feature_schema()
    changed = adapter.feature_schema()
    changed["fields"][0]["definition"] = "attack"
    assert adapter.feature_schema() == expected


@pytest.mark.parametrize("mutation", ["inference", "missing", "wrong_id", "invalid_counter"])
def test_invalid_projection_not_accepted(mutation):
    row = {key: RESULT["observations"][0][key] for key in analytics.PROJECTION}
    if mutation == "inference":
        row["inference"] = "attack"
    elif mutation == "missing":
        row.pop("duration_ms")
    elif mutation == "wrong_id":
        row["flow_id"] = "0"*64
    else:
        row["orig_bytes"] = -1
    with pytest.raises(StorageError, match="FEATURE_INVALID_OBSERVATION"):
        adapter.derive_row(row)


def test_no_missing_or_legacy_partition_success(storage):
    _, auth, store = storage
    with pytest.raises(StorageError, match="QUERY_NO_PARTITIONS"):
        extract(storage)
    store.commit(auth.issue(WS, "legacy", "commit"), "legacy", DESC, RESULT, SOURCE)
    with pytest.raises(StorageError, match="QUERY_LEGACY_PARTITIONS"):
        extract(storage)


def test_corrupt_partition_refused(storage):
    root, _, _ = storage
    receipt = put(storage)
    path = root / ("blob-" + receipt["partition_sha256"])
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    before = (root / "manifest.json").read_bytes()
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        extract(storage)
    assert (root / "manifest.json").read_bytes() == before


def test_provider_unavailable_is_error(storage, monkeypatch):
    put(storage)
    def missing():
        raise StorageError("PARTITION_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(analytics, "_provider", missing)
    with pytest.raises(StorageError, match="PARTITION_PROVIDER_UNAVAILABLE"):
        extract(storage)


def test_scoped_one_use_feature_grants(storage):
    put(storage)
    _, auth, store = storage
    for token in (auth.issue("other", adapter.SCHEMA_SCOPE, "features"),
                  auth.issue(WS, "other-schema", "features"),
                  auth.issue(WS, adapter.SCHEMA_SCOPE, "query")):
        with pytest.raises(StorageError, match="ACCESS_DENIED"):
            adapter.extract_features(store, token)
    token = auth.issue(WS, adapter.SCHEMA_SCOPE, "features")
    assert adapter.extract_features(store, token)["row_count"] == 3
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        adapter.extract_features(store, token)


def test_bounds_and_cancellation(storage, monkeypatch):
    put(storage)
    with pytest.raises(StorageError, match="QUERY_INPUT_LIMIT"):
        extract(storage, timeout_ms=0)
    event = Event()
    event.set()
    with pytest.raises(StorageError, match="QUERY_CANCELLED"):
        extract(storage, cancelled=event)
    monkeypatch.setattr(adapter, "MAX_FEATURE_ROWS", 2)
    with pytest.raises(StorageError, match="FEATURE_INPUT_LIMIT"):
        extract(storage)
    monkeypatch.setattr(adapter, "MAX_FEATURE_ROWS", 10_000)
    monkeypatch.setattr(adapter, "MAX_TABLE_BYTES", 1)
    with pytest.raises(StorageError, match="FEATURE_OUTPUT_LIMIT"):
        extract(storage)
