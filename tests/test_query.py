from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from threading import Event, Timer
from time import monotonic

import pytest

from flowweft.analytics import query as adapter
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, StorageError
from flowweft.storage.parquet import ParquetStore

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
CASES = json.loads((FIXTURES / "C14/cases.json").read_text())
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


def ask(storage, shape="summary", **kwargs):
    _, auth, store = storage
    return adapter.query(store, auth.issue(WS, shape, "query"), shape, **kwargs)


def test_actual_duckdb_totals_and_provenance(storage):
    receipt = put(storage)
    out = ask(storage)
    assert out["rows"] == [CASES["summary"]]
    assert out["partition_ids"] == [receipt["partition_id"]]
    assert out["workspace_id"] == WS and out["revision"] == 1
    assert out["unique_observations"] == out["input_rows"] == 3
    assert out["status"] == "complete" and not out["committed"] and not out["truncated"]
    assert "inference" not in json.dumps(out)


def test_groups_deterministic_and_truncation(storage):
    put(storage)
    assert ask(storage, "by-transport")["rows"] == CASES["by_transport"]
    out = ask(storage, "top-endpoint-pairs", limit=1)
    assert out["status"] == "truncated" and out["truncated"] and len(out["rows"]) == 1
    assert out["rows"][0]["src_ip"] == "192.0.2.10"
    assert ask(storage, "top-endpoint-pairs", limit=3)["status"] == "complete"


def test_cross_batch_duplicate_not_counted_twice(storage):
    put(storage)
    put(storage, operation="second", batch_id="second")
    result = ask(storage)
    assert result["rows"] == [CASES["summary"]]
    assert result["input_rows"] == 6 and result["duplicate_rows"] == 3
    assert len(result["partition_ids"]) == 2


def test_reordered_semantics_and_changed_measurement(storage, tmp_path):
    put(storage)
    other = provision(tmp_path, "other")
    reordered = (FIXTURES / "C01/reordered-duplicate.csv").read_bytes()
    put(other, reordered, row_count=4)
    assert ask(other)["rows"] == ask(storage)["rows"]
    assert ask(other, "top-endpoint-pairs")["rows"] == ask(storage, "top-endpoint-pairs")["rows"]
    changed = provision(tmp_path, "changed")
    modified = SOURCE.replace(b",512,2048,", b",513,2048,")
    assert modified != SOURCE
    put(changed, modified)
    assert ask(changed)["rows"] == [{**CASES["summary"], "orig_bytes": "833"}]


def test_all_rejected_is_zero_not_inference(storage):
    raw = (FIXTURES / "C01/invalid-row.csv").read_bytes()
    put(storage, raw, row_count=1)
    assert ask(storage)["rows"] == [{"flow_count": 0, "orig_bytes": "0", "resp_bytes": "0"}]
    assert ask(storage, "by-transport")["rows"] == []


@pytest.mark.parametrize("shape", ["SELECT * FROM observed", "read_csv('/etc/passwd')", "unknown"])
def test_allowlist_rejects_user_sql(storage, shape):
    root, _, store = storage
    with pytest.raises(StorageError, match="QUERY_SHAPE_NOT_ALLOWED"):
        adapter.query(store, None, shape)
    assert not list(root.iterdir())


@pytest.mark.parametrize("kwargs", [{"limit": 0}, {"limit": 101}, {"limit": True},
                                     {"timeout_ms": 0}, {"timeout_ms": 10001}])
def test_bounded_parameters(storage, kwargs):
    with pytest.raises(StorageError, match="QUERY_INPUT_LIMIT"):
        ask(storage, **kwargs)


def test_authorization_and_no_reuse(storage):
    put(storage)
    _, auth, store = storage
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        adapter.query(store, auth.issue("other", "summary", "query"), "summary")
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        adapter.query(store, auth.issue(WS, "by-transport", "query"), "summary")
    token = auth.issue(WS, "summary", "query")
    assert adapter.query(store, token, "summary")["unique_observations"] == 3
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        adapter.query(store, token, "summary")


def test_no_legacy_or_empty_false_success(storage):
    root, auth, store = storage
    with pytest.raises(StorageError, match="QUERY_NO_PARTITIONS"):
        ask(storage)
    assert not (root / "manifest.json").exists()
    store.commit(auth.issue(WS, "legacy", "commit"), "legacy", DESC, RESULT, SOURCE)
    with pytest.raises(StorageError, match="QUERY_LEGACY_PARTITIONS"):
        ask(storage)


def test_corrupt_partition_and_unchanged_authority(storage):
    root, _, _ = storage
    receipt = put(storage)
    before = (root / "manifest.json").read_bytes()
    path = root / ("blob-" + receipt["partition_id"])
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        ask(storage)
    assert (root / "manifest.json").read_bytes() == before


def test_provider_failure_and_over_limit(storage, monkeypatch):
    put(storage)
    monkeypatch.setattr(adapter, "MAX_INPUT_ROWS", 2)
    with pytest.raises(StorageError, match="QUERY_INPUT_LIMIT"):
        ask(storage)
    def unavailable():
        raise StorageError("QUERY_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(adapter, "_duckdb", unavailable)
    with pytest.raises(StorageError, match="QUERY_PROVIDER_UNAVAILABLE"):
        ask(storage)


def test_precancel_and_expired_budget(storage):
    root, _, _ = storage
    put(storage)
    before = (root / "manifest.json").read_bytes()
    event = Event()
    event.set()
    with pytest.raises(StorageError, match="QUERY_CANCELLED"):
        ask(storage, cancelled=event)
    with pytest.raises(StorageError, match="QUERY_DEADLINE_EXCEEDED"):
        adapter.QueryBudget(monotonic() - 1, Event()).check()
    assert (root / "manifest.json").read_bytes() == before


@pytest.mark.parametrize("mode", ["deadline", "cancel"])
def test_real_duckdb_interrupt(mode):
    # Internal test-only expensive finite query exercises native interruption;
    # no such arbitrary SQL is reachable through the public allowlist.
    db = adapter._duckdb()
    conn = adapter._connect(db)
    event = Event()
    timer = Timer(0.03, event.set) if mode == "cancel" else None
    budget = adapter.QueryBudget(monotonic() + (5 if timer else 0.03), event)
    if timer:
        timer.start()
    try:
        expected = "QUERY_CANCELLED" if timer else "QUERY_DEADLINE_EXCEEDED"
        with pytest.raises(StorageError, match=expected):
            adapter._execute(conn, db, "SELECT sum(a.i*b.i) FROM range(50000) a(i), range(50000) b(i)", [], budget)
    finally:
        if timer:
            timer.cancel()
            timer.join()
        conn.close()


def test_actual_duckdb_external_access_disabled(tmp_path):
    db = adapter._duckdb()
    conn = adapter._connect(db)
    try:
        settings = conn.execute("SELECT current_setting('enable_external_access'), current_setting('threads')").fetchone()
        assert settings == (False, 1)
        source = tmp_path / "private.csv"
        source.write_text("value\n123\n")
        with pytest.raises(db.Error):
            conn.execute("SELECT * FROM read_csv(?)", [str(source)])
    finally:
        conn.close()


def test_cli_fresh_process_read_only(storage):
    root, _, _ = storage
    put(storage)
    before = (root / "manifest.json").read_bytes()
    args = [sys.executable, "-m", "flowweft.importers.identity_batch", "query",
            "--store", str(root), "--workspace", WS, "--query", "summary"]
    result = json.loads(subprocess.run(args, check=True, capture_output=True,
                                       text=True, timeout=20).stdout)
    assert result["rows"] == [CASES["summary"]]
    assert (root / "manifest.json").read_bytes() == before


def test_actual_high_degree_and_cyclic_input_terminates(storage):
    import csv
    import io
    original = list(csv.reader(io.StringIO(SOURCE.decode("utf-8"))))
    header, template = original[0], original[1]
    src_col = header.index(DESC["mapping"]["src_ip"])
    dst_col = header.index(DESC["mapping"]["dst_ip"])
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(header)
    for number in range(1, 121):
        peer = f"198.51.100.{number}"
        for src, dst in (("192.0.2.10", peer), (peer, "192.0.2.10")):
            row = template.copy()
            row[src_col], row[dst_col] = src, dst
            writer.writerow(row)
    put(storage, output.getvalue().encode("utf-8"), row_count=240)
    out = ask(storage, "top-endpoint-pairs", limit=100)
    assert out["input_rows"] == out["unique_observations"] == 240
    assert out["status"] == "truncated" and len(out["rows"]) == 100
    assert all(row["flow_count"] == 1 for row in out["rows"])
    assert out["rows"] == ask(storage, "top-endpoint-pairs", limit=100)["rows"]
