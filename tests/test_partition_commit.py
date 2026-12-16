from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from flowweft.importers.identity_batch import build_batch
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError, canonical
from flowweft.storage.parquet import ParquetStore, encode_partition, verify_partition

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
CASES = json.loads((FIXTURES / "C12/cases.json").read_text())
DESC, _, SOURCE = synthetic_batch()
WS = DESC["workspace_id"]


@pytest.fixture
def storage(tmp_path):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    auth = LocalAuthority()
    return root, auth, ParquetStore(root, WS, auth)


def descriptor(source=SOURCE, **changes):
    return {**DESC, "source_bytes": len(source), "input_digest_sha256": hashlib.sha256(source).hexdigest(),
            **changes}


def commit(store, auth, operation="op-first", batch=None, source=SOURCE):
    return store.commit_partition(auth.issue(WS, operation, "commit"), operation,
                                  DESC if batch is None else batch, source)


def summary(store, auth):
    return store.partition_summary(auth.issue(WS, "recover", "recover"))


def read(store, auth, batch=DESC["batch_id"]):
    return store.read_partition(auth.issue(WS, batch, "partition-read"), batch)


def test_actual_partition_typed_values_and_duckdb_query(storage):
    root, auth, store = storage
    receipt = commit(store, auth)
    assert receipt["partition_rows"] == CASES["valid"]["rows"]
    assert receipt["partition_format"] == CASES["format"]
    raw = read(store, auth)
    assert receipt["partition_id"] == receipt["partition_sha256"] == hashlib.sha256(raw).hexdigest()
    table = pq.read_table(pa.BufferReader(raw))
    assert table.schema.field("orig_bytes").type == pa.int64()
    assert table.schema.field("service").nullable
    assert table.to_pylist() == build_batch(SOURCE, DESC)["observations"]
    with duckdb.connect(":memory:") as db:
        db.register("observed", table)
        assert db.execute("SELECT count(*), sum(orig_bytes), sum(resp_bytes) FROM observed").fetchone() == (
            3, CASES["valid"]["orig_bytes"], CASES["valid"]["resp_bytes"])
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["schema_version"] == CASES["valid"]["manifest_version"]
    assert len(list(root.glob("blob-*"))) == 3
    assert "inference" not in table.column_names and "attack" not in table.column_names


def test_replay_new_process_and_legacy_reader(storage):
    root, auth, store = storage
    first = commit(store, auth)
    before = (root / "manifest.json").read_bytes()
    new_auth = LocalAuthority()
    reopened = ParquetStore(root, WS, new_auth)
    replay = commit(reopened, new_auth)
    assert replay["status"] == "replayed" and replay["partition_id"] == first["partition_id"]
    assert (root / "manifest.json").read_bytes() == before
    assert MetadataStore(root, WS, new_auth).recover(new_auth.issue(WS, "recover", "recover"))["revision"] == 1
    assert summary(reopened, new_auth)["partition_count"] == 1
    assert len(list(root.glob("blob-*"))) == 3


def test_compatible_v1_store_and_no_silent_promotion(storage):
    root, auth, store = storage
    old = MetadataStore(root, WS, auth)
    old.commit(auth.issue(WS, "legacy", "commit"), "legacy", *synthetic_batch())
    assert json.loads((root / "manifest.json").read_text())["schema_version"] == 1
    assert summary(store, auth)["legacy_batches"] == 1
    with pytest.raises(StorageError, match="IDEMPOTENCY_CONFLICT"):
        commit(store, auth, "legacy")
    commit(store, auth, "new", descriptor(batch_id="new-batch"))
    manifest = summary(store, auth)
    assert manifest["revision"] == 2 and manifest["legacy_batches"] == 1
    assert manifest["partition_count"] == 1


def test_empty_observation_partition_keeps_typed_schema(storage):
    _, auth, store = storage
    raw = (FIXTURES / "C01/invalid-row.csv").read_bytes()
    desc = descriptor(raw, row_count=1)
    receipt = commit(store, auth, batch=desc, source=raw)
    assert receipt["partition_rows"] == 0
    table = pq.read_table(pa.BufferReader(read(store, auth)))
    assert table.num_rows == 0 and table.schema.field("src_port").type == pa.int64()
    assert store.batch_coverage(auth.issue(WS, desc["batch_id"], "coverage"), desc["batch_id"])["coverage"]["rejected_rows"] == 1


@pytest.mark.parametrize("point,revision", CASES["crash_points"])
def test_real_kill_at_partition_manifest_boundary(storage, point, revision):
    root, auth, store = storage
    first = commit(store, auth)
    prior = (root / "manifest.json").read_bytes()
    code = """
import os, signal, sys
from pathlib import Path
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority
from flowweft.storage.parquet import ParquetStore
root, point = Path(sys.argv[1]), sys.argv[2]
desc, _, source = synthetic_batch()
desc['batch_id'] = 'second'
auth = LocalAuthority()
def checkpoint(name):
    if name == point:
        os.kill(os.getpid(), signal.SIGKILL)
store = ParquetStore(root, desc['workspace_id'], auth, checkpoint=checkpoint)
store.commit_partition(auth.issue(desc['workspace_id'], 'op-second', 'commit'), 'op-second', desc, source)
"""
    child = subprocess.run([sys.executable, "-c", code, str(root), point],
                           capture_output=True, timeout=20)
    assert child.returncode == -signal.SIGKILL, child.stderr
    if revision == 1:
        assert (root / "manifest.json").read_bytes() == prior
    fresh = LocalAuthority()
    reopened = ParquetStore(root, WS, fresh)
    recovered = summary(reopened, fresh)
    assert recovered["revision"] == recovered["partition_count"] == revision
    assert not list(root.glob("stage-*"))
    assert len(list(root.glob("blob-*"))) == (3 if revision == 1 else 5)
    assert hashlib.sha256(read(reopened, fresh)).hexdigest() == first["partition_id"]
    receipt = commit(reopened, fresh, "op-second", descriptor(batch_id="second"))
    assert receipt["revision"] == 2
    assert receipt["status"] == ("committed" if revision == 1 else "replayed")


@pytest.mark.parametrize("damage", ["missing", "modified", "wrong_schema", "symlink"])
def test_invalid_partition_fails_closed(storage, tmp_path, damage):
    root, auth, store = storage
    receipt = commit(store, auth)
    target = root / ("blob-" + receipt["partition_sha256"])
    if damage == "missing":
        target.unlink()
    elif damage == "modified":
        raw = target.read_bytes()
        target.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    elif damage == "symlink":
        raw = target.read_bytes()
        external = tmp_path / "external"
        external.write_bytes(raw)
        target.unlink()
        target.symlink_to(external)
    else:
        sink = pa.BufferOutputStream()
        pq.write_table(pa.table({"wrong": [1, 2, 3]}), sink)
        raw = sink.getvalue().to_pybytes()
        key = hashlib.sha256(raw).hexdigest()
        other = root / ("blob-" + key)
        other.write_bytes(raw)
        other.chmod(0o600)
        manifest = json.loads((root / "manifest.json").read_text())
        manifest["operations"]["op-first"].update(partition_sha256=key, partition_size=len(raw))
        (root / "manifest.json").write_bytes(canonical(manifest))
    with pytest.raises(StorageError, match="STORAGE_CORRUPT|UNSAFE_STORAGE_PATH"):
        summary(store, auth)
    if damage == "symlink":
        assert external.read_bytes() == raw


def test_scope_provider_and_invalid_source_no_publication(storage, monkeypatch):
    root, auth, store = storage
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.commit_partition(auth.issue("other", "op", "commit"), "op", DESC, SOURCE)
    with pytest.raises(StorageError, match="SOURCE_DIGEST_MISMATCH"):
        commit(store, auth, batch={**DESC, "input_digest_sha256": "0"*64})
    assert not list(root.iterdir())
    import flowweft.storage.parquet as adapter
    def unavailable():
        raise StorageError("PARTITION_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(adapter, "_provider", unavailable)
    with pytest.raises(StorageError, match="PARTITION_PROVIDER_UNAVAILABLE"):
        commit(store, auth)
    assert not list(root.iterdir())


def test_unauthorized_read_and_replay_grant(storage):
    _, auth, store = storage
    commit(store, auth)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.read_partition(auth.issue(WS, "other", "partition-read"), DESC["batch_id"])
    with pytest.raises(StorageError, match="PARTITION_NOT_FOUND"):
        store.read_partition(auth.issue(WS, "missing", "partition-read"), "missing")
    token = auth.issue(WS, DESC["batch_id"], "partition-read")
    store.read_partition(token, DESC["batch_id"])
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.read_partition(token, DESC["batch_id"])


def test_exact_repeat_bytes_and_no_inference_fields():
    rows = build_batch(SOURCE, DESC)["observations"]
    assert encode_partition(rows) == encode_partition(rows)
    with pytest.raises(StorageError, match="INVALID_CONTRACT"):
        encode_partition([{**rows[0], "inference": "attack"}])
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        verify_partition(encode_partition(rows), rows[:-1])


def test_real_cli_commit_summary_and_retry(storage, tmp_path):
    root, _, _ = storage
    (tmp_path / "source.csv").write_bytes(SOURCE)
    (tmp_path / "descriptor.json").write_text(json.dumps(DESC))
    base = [sys.executable, "-m", "flowweft.importers.identity_batch"]
    common = ["--store", str(root), "--workspace", WS]
    args = ["--input-root", str(tmp_path), "--source", "source.csv", "--descriptor", "descriptor.json"]
    def invoke(action, extra=()):
        p = subprocess.run([*base, action, *common, *extra], capture_output=True,
                           text=True, timeout=20, check=True)
        return json.loads(p.stdout)
    first = invoke("partition-commit", args)
    repeat = invoke("partition-commit", args)
    assert first["partition_id"] == repeat["partition_id"]
    assert repeat["status"] == "replayed"
    assert invoke("partition-summary")["partition_count"] == 1
