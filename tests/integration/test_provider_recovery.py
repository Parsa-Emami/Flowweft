"""Actual local storage -> PyArrow/Parquet -> DuckDB projection tests.

The projection is a test-only rebuildable view, not a production import pipeline.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import subprocess
import sys

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError

FIXTURE = json.loads((Path(__file__).resolve().parents[1] /
                     "fixtures/flowweft/C06/runtime-cases.json").read_text())
EXPECTED = FIXTURE["expected"]


@pytest.fixture
def stored(tmp_path):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    descriptor, result, source = synthetic_batch()
    workspace = descriptor["workspace_id"]
    auth = LocalAuthority()
    store = MetadataStore(root, workspace, auth)
    operation = "c06-integration"
    receipt = store.commit(auth.issue(workspace, operation, "commit"), operation,
                           descriptor, result, source)
    return root, workspace, receipt


def recover_and_read(root, workspace, receipt):
    auth = LocalAuthority()
    store = MetadataStore(root, workspace, auth)
    recovered = store.recover(auth.issue(workspace, "recover", "recover"))
    assert recovered["revision"] == receipt["revision"]
    raw = (root / ("blob-" + receipt["result_sha256"])).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == receipt["result_sha256"]
    return json.loads(raw)["result"]["observations"]


def project(observations, target):
    table = pa.Table.from_pylist(observations)
    pq.write_table(table, target, version=EXPECTED["parquet_version"])
    return hashlib.sha256(target.read_bytes()).hexdigest()


def inspect_projection(path, expected_hash):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected_hash:
        raise ValueError("PROJECTION_DIGEST_MISMATCH")
    connection = duckdb.connect(":memory:")
    try:
        return connection.execute(
            "SELECT count(*), sum(orig_bytes), sum(resp_bytes), count(DISTINCT flow_id) "
            "FROM read_parquet(?)", [str(path)]
        ).fetchone()
    finally:
        connection.close()


def test_real_locked_provider_versions():
    assert {name: importlib.metadata.version(name) for name in ("duckdb", "pyarrow")} == FIXTURE["provider_versions"]


def test_actual_parquet_projection_and_duckdb_query(stored, tmp_path):
    root, workspace, receipt = stored
    observations = recover_and_read(root, workspace, receipt)
    target = tmp_path / "projection.parquet"
    sha = project(observations, target)
    assert pq.read_table(target).to_pylist() == observations
    count, orig, resp, unique = inspect_projection(target, sha)
    assert (count, orig, resp, unique) == (EXPECTED["observations"], EXPECTED["total_orig_bytes"],
                                          EXPECTED["total_resp_bytes"], EXPECTED["observations"])
    assert all("inference" not in row and "attack" not in row for row in observations)


def test_projection_rebuild_after_fresh_process_recovery(stored, tmp_path):
    root, workspace, receipt = stored
    before = tmp_path / "before.parquet"
    observations = recover_and_read(root, workspace, receipt)
    before_sha = project(observations, before)
    # A separate Python process opens the committed store with a fresh authority.
    code = """
import json, sys
from pathlib import Path
from flowweft.storage.metadata import LocalAuthority, MetadataStore
root, workspace = Path(sys.argv[1]), sys.argv[2]
authority = LocalAuthority()
store = MetadataStore(root, workspace, authority)
print(json.dumps(store.recover(authority.issue(workspace, 'recover', 'recover'))))
"""
    process = subprocess.run([sys.executable, "-c", code, str(root), workspace],
                             capture_output=True, text=True, timeout=15, check=True)
    assert json.loads(process.stdout)["revision"] == EXPECTED["revision"]
    rebuilt = tmp_path / "rebuilt.parquet"
    rebuilt_sha = project(recover_and_read(root, workspace, receipt), rebuilt)
    assert inspect_projection(before, before_sha) == inspect_projection(rebuilt, rebuilt_sha)
    assert pq.read_table(before).to_pylist() == pq.read_table(rebuilt).to_pylist()


def test_modified_projection_is_rejected_and_rebuildable(stored, tmp_path):
    root, workspace, receipt = stored
    target = tmp_path / "projection.parquet"
    sha = project(recover_and_read(root, workspace, receipt), target)
    raw = target.read_bytes()
    target.write_bytes(raw[:20] + bytes([raw[20] ^ 1]) + raw[21:])
    with pytest.raises(ValueError, match="PROJECTION_DIGEST_MISMATCH"):
        inspect_projection(target, sha)
    rebuilt_sha = project(recover_and_read(root, workspace, receipt), target)
    assert inspect_projection(target, rebuilt_sha)[0] == EXPECTED["observations"]


@pytest.mark.parametrize("damage", ["modified", "missing"])
def test_invalid_authority_cannot_rebuild_projection(stored, tmp_path, damage):
    root, workspace, receipt = stored
    path = root / ("blob-" + receipt["result_sha256"])
    if damage == "missing":
        path.unlink()
    else:
        raw = path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    target = tmp_path / "must-not-exist.parquet"
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        project(recover_and_read(root, workspace, receipt), target)
    assert not target.exists()
