from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from threading import Event

import pytest

from flowweft.analytics import query as analytics
from flowweft.detectors import baseline as adapter
from flowweft.features.extract import extract_features, SCHEMA_SCOPE
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
CASES = json.loads((FIXTURES / "C16/cases.json").read_text())
DESC, RESULT, SOURCE = synthetic_batch()
WS = DESC["workspace_id"]
WINDOW = CASES["window"]
START = int(datetime.fromisoformat(WINDOW["baseline_start"]).timestamp())


def provision(tmp_path, name="store"):
    root = tmp_path / name
    root.mkdir(mode=0o700)
    auth = LocalAuthority()
    return root, auth, ParquetStore(root, WS, auth)


@pytest.fixture
def storage(tmp_path):
    return provision(tmp_path)


def source_rows(history=None, evaluation=None, future=None, extra=(), reverse=False):
    history = CASES["history"] if history is None else history
    evaluation = CASES["evaluation"] if evaluation is None else evaluation
    future = CASES["future"] if future is None else future
    data = [(i, n, "tcp") for i, n in enumerate(history)]
    data += [(10+i, n, "tcp") for i, n in enumerate(evaluation)]
    data += [(20+i, n, "tcp") for i, n in enumerate(future)]
    data += list(extra)
    original = list(csv.reader(io.StringIO(SOURCE.decode("utf-8"))))
    header, template = original[0], original[1]
    rows = []
    for i, (offset, total, transport) in enumerate(data):
        row = template.copy()
        for field, value in {"event_time": str(START+offset), "orig_bytes": str(total),
                             "resp_bytes": "0", "transport": transport}.items():
            row[header.index(DESC["mapping"][field])] = value
        # Unique source port even at identical timestamps.
        row[header.index(DESC["mapping"]["src_port"])] = str(40000+i)
        rows.append(row)
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(reversed(rows) if reverse else rows)
    return out.getvalue().encode("utf-8"), len(rows)


def put(storage, **kwargs):
    _, auth, store = storage
    source, count = source_rows(**kwargs)
    desc = {**DESC, "source_bytes": len(source), "input_digest_sha256": hashlib.sha256(source).hexdigest(),
            "row_count": count}
    return store.commit_partition(auth.issue(WS, "baseline-fixture", "commit"),
                                  "baseline-fixture", desc, source)


def detect(storage, **kwargs):
    _, auth, store = storage
    return adapter.detect(store, auth.issue(WS, adapter.SCOPE, "baseline"), **{**WINDOW, **kwargs})


def test_real_baseline_exact_threshold_and_explanation(storage):
    part = put(storage)
    out = detect(storage)
    assert out["partition_ids"] == [part["partition_id"]]
    assert out["kind"] == "statistical-inference-receipt" and not out["committed"]
    assert out["baseline_sample_count"] == 5 and out["evaluated_count"] == 3
    assert out["excluded_outside_windows"] == 1 and out["finding_count"] == 2
    assert out["status"] == "complete"
    assert [int(f["observed_measurement"]) for f in out["findings"]] == CASES["expected"]["findings"]
    for f, score in zip(out["findings"], CASES["expected"]["scores"]):
        assert f["threshold"] == {"numerator": "115", "denominator": "1"}
        assert f["baseline"]["median"] == {"numerator": "100", "denominator": "1"}
        assert f["baseline"]["mad"] == {"numerator": "5", "denominator": "1"}
        assert f["baseline"]["baseline_start"] == WINDOW["baseline_start"]
        assert f["baseline"]["baseline_end"] == WINDOW["baseline_end"]
        assert f["baseline"]["sample_count"] == 5 and f["score"] == score
        assert f["kind"] == "statistical-anomaly" and "not a confirmed attack" in f["explanation"]
    assert out["inference_sha256"] == digest(canonical({k:v for k,v in out.items() if k != "inference_sha256"}))


def test_future_rows_never_influence_threshold(storage, tmp_path):
    put(storage, future=[10])
    other = provision(tmp_path, "future")
    put(other, future=[1000000000])
    a, b = detect(storage), detect(other)
    assert a["feature_table_sha256"] != b["feature_table_sha256"]
    for x, y in zip(a["findings"], b["findings"]):
        assert x["baseline"] == y["baseline"] and x["threshold"] == y["threshold"]
        assert x["observed_measurement"] == y["observed_measurement"] and x["score"] == y["score"]


def test_restart_cli_and_unchanged_authority(storage):
    root, _, _ = storage
    put(storage)
    before = (root / "manifest.json").read_bytes()
    first = detect(storage)
    auth = LocalAuthority()
    assert detect((root, auth, ParquetStore(root, WS, auth))) == first
    args = [sys.executable, "-m", "flowweft.importers.identity_batch", "baseline",
            "--store", str(root), "--workspace", WS]
    for key, value in WINDOW.items():
        args += ["--"+key.replace("_", "-"), value]
    assert json.loads(subprocess.run(args, check=True, capture_output=True,
                                    text=True, timeout=20).stdout) == first
    assert (root / "manifest.json").read_bytes() == before


def test_reordered_observations_same_semantics(storage, tmp_path):
    put(storage)
    other = provision(tmp_path, "reordered")
    put(other, reverse=True)
    a, b = detect(storage), detect(other)
    assert a["feature_table_sha256"] == b["feature_table_sha256"]
    assert [{k:v for k,v in f.items() if k != "inference_id"} for f in a["findings"]] == [
        {k:v for k,v in f.items() if k != "inference_id"} for f in b["findings"]]


def test_zero_mad_and_strict_threshold(storage):
    put(storage, history=[100]*5, evaluation=[103,104])
    out = detect(storage)
    assert out["finding_count"] == 1
    assert out["findings"][0]["threshold"] == {"numerator": "103", "denominator": "1"}
    assert out["findings"][0]["observed_measurement"] == "104"
    assert out["findings"][0]["baseline"]["mad"] == {"numerator": "0", "denominator": "1"}


def test_partial_group_and_no_inference_in_features(storage):
    put(storage, extra=[(11, 5000, "udp")])
    out = detect(storage)
    assert out["status"] == "partial" and out["skipped_insufficient_history"] == {"udp": 1}
    assert all(f["transport"] == "tcp" for f in out["findings"])
    _, auth, store = storage
    features = extract_features(store, auth.issue(WS, SCHEMA_SCOPE, "features"))
    assert all("inference_id" not in row and "threshold" not in row for row in features["rows"])


def test_insufficient_history(storage):
    put(storage, history=[100]*4)
    with pytest.raises(StorageError, match="BASELINE_INSUFFICIENT_HISTORY"):
        detect(storage)


def test_no_evaluation(storage):
    put(storage, evaluation=[])
    with pytest.raises(StorageError, match="BASELINE_NO_EVALUATION"):
        detect(storage)


def test_no_anomaly_is_valid_evaluation(storage):
    put(storage, evaluation=[100,115])
    out = detect(storage)
    assert out["status"] == "complete" and out["evaluated_count"] == 2 and out["findings"] == []


@pytest.mark.parametrize("kwargs", [
    {"baseline_start": "bad"},
    {"baseline_end": WINDOW["baseline_start"]},
    {"evaluation_end": WINDOW["baseline_end"]},
    {"baseline_start": "2024-01-01T00:00:00.000Z"},
    {"detector_version": 2},
    {"detector_version": True},
])
def test_invalid_window_or_version(storage, kwargs):
    code = "DETECTOR_VERSION_UNSUPPORTED" if "detector_version" in kwargs else "BASELINE_INVALID_WINDOW"
    with pytest.raises(StorageError, match=code):
        detect(storage, **kwargs)
    assert not list(storage[0].iterdir())


def test_missing_legacy_corrupt_and_provider(storage, tmp_path, monkeypatch):
    with pytest.raises(StorageError, match="QUERY_NO_PARTITIONS"):
        detect(storage)
    legacy = provision(tmp_path, "legacy")
    _, auth, store = legacy
    store.commit(auth.issue(WS, "legacy", "commit"), "legacy", DESC, RESULT, SOURCE)
    with pytest.raises(StorageError, match="QUERY_LEGACY_PARTITIONS"):
        detect(legacy)
    part = put(storage)
    path = storage[0] / ("blob-" + part["partition_id"])
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes([raw[-1]^1]))
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        detect(storage)
    path.write_bytes(raw)
    def missing():
        raise StorageError("PARTITION_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(analytics, "_provider", missing)
    with pytest.raises(StorageError, match="PARTITION_PROVIDER_UNAVAILABLE"):
        detect(storage)


def test_scope_cancellation_and_output_limit(storage, monkeypatch):
    put(storage)
    _, auth, store = storage
    for token in (auth.issue("other", adapter.SCOPE, "baseline"),
                  auth.issue(WS, adapter.SCOPE, "features")):
        with pytest.raises(StorageError, match="ACCESS_DENIED"):
            adapter.detect(store, token, **WINDOW)
    token = auth.issue(WS, adapter.SCOPE, "baseline")
    adapter.detect(store, token, **WINDOW)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        adapter.detect(store, token, **WINDOW)
    event = Event()
    event.set()
    with pytest.raises(StorageError, match="QUERY_CANCELLED"):
        detect(storage, cancelled=event)
    monkeypatch.setattr(adapter, "MAX_FINDINGS", 1)
    with pytest.raises(StorageError, match="BASELINE_OUTPUT_LIMIT"):
        detect(storage)


def test_even_history_exact_fraction_and_boundary(storage):
    # median 100.5, MAD 1.5, threshold 105 exactly
    put(storage, history=[98,99,100,101,102,103], evaluation=[105,106])
    out = detect(storage)
    assert out["evaluated_count"] == 2 and out["finding_count"] == 1
    finding = out["findings"][0]
    assert finding["baseline"]["median"] == {"numerator": "201", "denominator": "2"}
    assert finding["baseline"]["mad"] == {"numerator": "3", "denominator": "2"}
    assert finding["threshold"] == {"numerator": "105", "denominator": "1"}
    assert finding["observed_measurement"] == "106"
    assert finding["score"] == {"numerator": "11", "denominator": "3"}


def test_baseline_models_are_protocol_specific(storage):
    extra = [(i, 1000+i*10, "udp") for i in range(5)] + [(12, 1081, "udp")]
    put(storage, extra=extra)
    out = detect(storage)
    udp = [f for f in out["findings"] if f["transport"] == "udp"]
    assert len(udp) == 1
    assert udp[0]["threshold"] == {"numerator": "1050", "denominator": "1"}
    assert udp[0]["baseline"]["sample_count"] == 5
    assert out["baseline_sample_count"] == 10 and out["evaluated_count"] == 4
