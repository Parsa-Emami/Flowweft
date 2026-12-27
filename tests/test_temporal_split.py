"""C25 synthetic batches exercise storage, feature binding, the actual detector and CLI."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from threading import Event

import pytest

from benchmarks import evaluate as harness
from flowweft.detectors import baseline
from flowweft.features.extract import SCHEMA_SCOPE, extract_features
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore

ROOT = Path(__file__).parent / "fixtures/flowweft/C25"
CASES = json.loads((ROOT / "cases.json").read_bytes())
DESC = json.loads((ROOT / "descriptor.json").read_bytes())
WS = DESC["workspace_id"]
SOURCE = (ROOT / "flows.csv").read_bytes()


def store_at(path, source=SOURCE):
    path.mkdir(mode=0o700)
    auth = LocalAuthority()
    store = ParquetStore(path, WS, auth)
    desc = {**DESC, "source_bytes": len(source), "input_digest_sha256": digest(source)}
    store.commit_partition(auth.issue(WS, "fixture", "commit"), "fixture", desc, source)
    return store


@pytest.fixture
def store(tmp_path):
    return store_at(tmp_path / "store")


@pytest.fixture
def ref():
    return json.loads((ROOT / "reference.json").read_bytes())


def feature_table(store):
    return extract_features(store, store.authority.issue(WS, SCHEMA_SCOPE, "features"))


def score(store, ref, **kwargs):
    return harness.evaluate(store, store.authority.issue(WS, SCHEMA_SCOPE, "features"),
                            store.authority.issue(WS, baseline.SCOPE, "baseline"),
                            ref if isinstance(ref, bytes) else canonical(ref), **kwargs)


def cli(store, raw):
    return subprocess.run([sys.executable, "-m", "benchmarks.evaluate", "--store",
                           str(store.root), "--workspace", WS], input=raw,
                          capture_output=True, timeout=30)


def test_quality_and_immutable_observations(store, ref):
    before = (store.root / "manifest.json").read_bytes()
    features = feature_table(store)
    out = score(store, ref)
    assert out["status"] == "complete" and not out["committed"] and out["limitations"]
    assert out["provenance"]["feature_table_sha256"] == ref["feature_table_sha256"]
    assert out["provenance"]["detector_id"] == baseline.DETECTOR_ID
    for key in ("history_rows", "held_out_rows", "excluded_rows", "history_sessions", "held_out_sessions"):
        assert out["split"][key] == CASES[key]
    q = out["quality"]
    assert q["held_out_classes"] == CASES["held_out_classes"] and q["confusion"] == CASES["confusion"]
    assert q["precision"] == q["recall"] == q["specificity"] == {"numerator": 1, "denominator": 2}
    assert q["f1"] == {"numerator": 2, "denominator": 4}
    assert q["scored_rows"] == 4
    assert not {"rows", "findings", "session_id", "label"}.intersection(out)
    assert (store.root / "manifest.json").read_bytes() == before and feature_table(store) == features


def test_cli_restart_grants_and_private_errors(store, ref):
    raw = canonical(ref)
    first, second = cli(store, raw), cli(store, raw)
    assert first.returncode == second.returncode == 0
    assert first.stdout == second.stdout == canonical(score(store, ref)) + b"\n"
    assert not first.stderr and not second.stderr
    ref["rows"][5]["session_id"] = ref["rows"][0]["session_id"]
    bad = cli(store, canonical(ref))
    assert bad.returncode == 1 and not bad.stdout
    assert json.loads(bad.stderr)["error_code"] == CASES["negative"]["training_session_in_holdout"]
    assert b"flow_id" not in bad.stderr


def test_reorder_preserves_scores_and_keeps_source_provenance(store, tmp_path, ref):
    first = score(store, ref)
    ref["rows"].reverse()
    assert score(store, ref) == first
    head, *rows = SOURCE.splitlines()
    other = store_at(tmp_path / "reverse", b"\n".join([head, *reversed(rows)]) + b"\n")
    second = score(other, ref)
    assert first["quality"] == second["quality"] and first["split"] == second["split"]
    assert first["provenance"]["reference_sha256"] == second["provenance"]["reference_sha256"]
    assert first["provenance"]["partition_ids"] != second["provenance"]["partition_ids"]


def test_changed_fact_crosses_strict_threshold(store, tmp_path, ref):
    first = score(store, ref)
    assert CASES["threshold_bytes"] == 115
    other = store_at(tmp_path / "changed", SOURCE.replace(b",115,0,", b",116,0,"))
    with pytest.raises(StorageError, match=CASES["negative"]["stale_snapshot"]):
        score(other, ref)
    ref["feature_table_sha256"] = feature_table(other)["feature_table_sha256"]
    second = score(other, ref)
    assert first["quality"]["confusion"]["false_negative"] == 1
    assert second["quality"]["confusion"]["false_negative"] == 0
    assert second["quality"]["confusion"]["true_positive"] == 2
    assert first["provenance"]["policy_sha256"] == second["provenance"]["policy_sha256"]


def test_future_measurement_does_not_affect_held_out_metrics(store, tmp_path, ref):
    first = score(store, ref)
    other = store_at(tmp_path / "future", SOURCE.replace(b",1000000,0,", b",1,0,"))
    ref["feature_table_sha256"] = feature_table(other)["feature_table_sha256"]
    second = score(other, ref)
    assert first["quality"] == second["quality"] and first["split"] == second["split"]


def test_missing_reference_classes_never_imputed(store, ref):
    for item in ref["rows"][5:]:
        item["label"] = None
    with pytest.raises(StorageError, match=CASES["negative"]["empty_labels"]):
        score(store, ref)
    ref["rows"][5]["label"] = "negative"
    out = score(store, ref)
    q = out["quality"]
    assert out["status"] == "partial" and q["scored_rows"] == 1 and q["excluded_unlabelled"] == 3
    assert q["recall"] is q["precision"] is q["f1"] is None
    assert q["specificity"] == {"numerator": 1, "denominator": 1}


def test_unsupported_transport_is_never_a_negative(tmp_path, ref):
    source = SOURCE.replace(b"40008,198.51.100.20,443,tcp", b"40008,198.51.100.20,443,udp")
    store = store_at(tmp_path / "mixed", source)
    table = feature_table(store)
    ref["feature_table_sha256"] = table["feature_table_sha256"]
    ref["rows"][-1]["flow_id"] = next(r["flow_id"] for r in table["rows"] if r["transport"] == "udp")
    out = score(store, ref)
    assert out["status"] == "partial"
    assert out["quality"]["excluded_insufficient_history"] == {"udp": 1}
    assert out["quality"]["scored_rows"] == 3 and out["quality"]["confusion"]["true_negative"] == 0


@pytest.mark.parametrize("mutation,error", [
    (lambda r: r["rows"].append(r["rows"][0]), "EVALUATION_DUPLICATE_FLOW"),
    (lambda r: r["rows"].pop(), "EVALUATION_REFERENCE_MISMATCH"),
    (lambda r: r["rows"][0].update(label="negative"), "EVALUATION_TRAINING_LABEL"),
    (lambda r: r["rows"][1].update(label=True), "EVALUATION_INVALID_REFERENCE"),
    (lambda r: r["rows"][5].update(session_id="a"), "EVALUATION_SESSION_LEAKAGE"),
    (lambda r: r["rows"][6].update(session_id=["cycle"]), "EVALUATION_INVALID_REFERENCE"),
    (lambda r: r.update(workspace_id="foreign"), "ACCESS_DENIED"),
    (lambda r: r.update(schema_version=True), "EVALUATION_INVALID_REFERENCE"),
    (lambda r: r["window"].update(baseline_end=r["window"]["baseline_start"]), "BASELINE_INVALID_WINDOW"),
])
def test_bad_reference(store, ref, mutation, error):
    mutation(ref)
    with pytest.raises(StorageError, match=error):
        score(store, ref)


@pytest.mark.parametrize("index", [4, 8])
def test_flow_duration_may_not_cross_cutoff(tmp_path, ref, index):
    lines = SOURCE.splitlines()
    lines[index + 1] = lines[index + 1].replace(b",0.125,", b",7.001,")
    store = store_at(tmp_path / "overlap", b"\n".join(lines) + b"\n")
    ref["feature_table_sha256"] = feature_table(store)["feature_table_sha256"]
    with pytest.raises(StorageError, match=CASES["negative"]["overlap"]):
        score(store, ref)


def test_cancelled_or_expired_budget(store, ref, monkeypatch):
    cancelled = Event()
    cancelled.set()
    with pytest.raises(StorageError, match="QUERY_CANCELLED"):
        score(store, ref, cancelled=cancelled)
    monkeypatch.setattr(harness, "monotonic", lambda: 0.0)
    with pytest.raises(StorageError, match="QUERY_DEADLINE_EXCEEDED"):
        score(store, ref, timeout_ms=1)


def test_high_degree_and_byte_caps_have_explicit_cli_status(store, ref):
    ref["rows"] = [{"flow_id": f"{i:064x}", "session_id": "hub", "label": None}
                   for i in range(harness.MAX_SESSION_ROWS + 1)]
    for raw, error in ((canonical(ref), "EVALUATION_SESSION_LIMIT"),
                       (b"x" * (harness.MAX_REFERENCE_BYTES + 1), "EVALUATION_INPUT_LIMIT")):
        result = cli(store, raw)
        assert result.returncode == 1 and not result.stdout
        assert json.loads(result.stderr) == {"schema_version": 1, "status": "truncated", "error_code": error}


@pytest.mark.parametrize("raw", [b'{"rows":[],"rows":[]}', b"[" * 4000 + b"]" * 4000, b"\xff"])
def test_invalid_wire_input(store, raw):
    with pytest.raises(StorageError, match="EVALUATION_INVALID_REFERENCE"):
        score(store, raw)


def test_no_cross_revision_join(store, ref, monkeypatch):
    real = baseline.detect
    def new_revision(*args, **kwargs):
        # Commit a real replay under a distinct batch between the two reads.
        store.commit_partition(store.authority.issue(WS, "later", "commit"),
                               "later", {**DESC, "batch_id": "later"}, SOURCE)
        return real(*args, **kwargs)
    monkeypatch.setattr(baseline, "detect", new_revision)
    with pytest.raises(StorageError, match="EVALUATION_SNAPSHOT_MISMATCH"):
        score(store, ref)


def test_existing_grants_are_required_and_consumed(store, ref):
    auth = store.authority
    token = auth.issue(WS, SCHEMA_SCOPE, "features")
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        harness.evaluate(store, token, auth.issue("foreign", baseline.SCOPE, "baseline"), canonical(ref))
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        harness.evaluate(store, token, auth.issue(WS, baseline.SCOPE, "baseline"), canonical(ref))


def test_changing_only_labels_changes_scores_without_changing_predictions(store, ref):
    first = score(store, ref)
    ref["rows"][6]["label"] = "positive"
    second = score(store, ref)
    assert first["provenance"]["reference_sha256"] != second["provenance"]["reference_sha256"]
    assert first["provenance"]["feature_table_sha256"] == second["provenance"]["feature_table_sha256"]
    assert first["quality"]["predicted_positive_rows"] == second["quality"]["predicted_positive_rows"] == 2
    assert first["quality"]["confusion"]["false_positive"] == 1
    assert second["quality"]["confusion"]["false_positive"] == 0
    assert second["quality"]["confusion"]["true_positive"] == 2


def test_total_row_cap_before_scoring(store, ref):
    ref["rows"] = [ref["rows"][0]] * (harness.MAX_ROWS + 1)
    with pytest.raises(StorageError, match="EVALUATION_INPUT_LIMIT"):
        score(store, ref)


def test_wrong_or_empty_window(store, ref):
    ref["window"]["evaluation_end"] = "2025-10-09T08:53:30.000Z"
    with pytest.raises(StorageError, match="BASELINE_INVALID_WINDOW"):
        score(store, ref)


@pytest.mark.parametrize("timeout", [True, 0, harness.MAX_TIMEOUT_MS + 1])
def test_budget_validation(store, ref, timeout):
    with pytest.raises(StorageError, match="QUERY_INPUT_LIMIT"):
        score(store, ref, timeout_ms=timeout)
