from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

import pytest

from flowweft.storage import retention
from flowweft.storage.metadata import LocalAuthority, StorageError, digest, canonical
from flowweft.storage.parquet import ParquetStore
from test_baseline import provision, put, WS

CASES = json.loads((Path(__file__).parent/"fixtures/flowweft/C24/cases.json").read_text())
NOW = 1800000000
OP = "retire-fixture"


@pytest.fixture
def stored(tmp_path):
    storage = provision(tmp_path)
    put(storage)
    return storage


def expire(storage, revision=1, deadline=NOW, op=OP, clock=lambda: NOW):
    _, auth, store = storage
    return retention.RetentionService(store, clock=clock).expire(
        auth.issue(WS, op, "retention-expire"), op,
        expected_revision=revision, expires_at=deadline)


def reopen(root):
    auth = LocalAuthority()
    return root, auth, ParquetStore(root, WS, auth)


def recover(storage):
    _, auth, store = storage
    return retention.RetentionService(store).recover(auth.issue(WS, retention.SCOPE, "retention-recover"))


def assert_retired(root):
    assert set(p.name for p in root.iterdir()) == {"manifest.json", "writer.lock"}
    _, auth, store = reopen(root)
    with pytest.raises(StorageError, match="WORKSPACE_RETIRED"):
        store.partition_summary(auth.issue(WS, "recover", "recover"))


def test_actual_partition_and_source_expire(stored):
    root, _, _ = stored
    old = (root/"manifest.json").read_bytes()
    blobs = list(root.glob("blob-*"))
    total = sum(p.stat().st_size for p in blobs)
    receipt = expire(stored)
    assert receipt["prior_manifest_sha256"] == digest(old)
    assert receipt["expired_batches"] == receipt["expired_partitions"] == 1
    assert receipt["blob_count"] == len(blobs) and receipt["blob_bytes"] == total
    assert receipt["status"] == "retired"
    assert_retired(root)


def test_restart_replay_lost_ack(stored):
    root = stored[0]
    receipt = expire(stored)
    assert expire(reopen(root)) == receipt == recover(reopen(root))
    assert_retired(root)


@pytest.mark.parametrize("revision,deadline,error", [(0,NOW,"RETENTION_STALE_REVISION"),
    (1,NOW+1,"RETENTION_NOT_DUE"), (-1,NOW,"RETENTION_INVALID_POLICY")])
def test_invalid_policy_preserves_state(stored, revision, deadline, error):
    root = stored[0]
    old = (root/"manifest.json").read_bytes()
    with pytest.raises(StorageError, match=error):
        expire(stored, revision, deadline)
    assert (root/"manifest.json").read_bytes() == old
    assert list(root.glob("blob-*"))


def test_conflicting_replay(stored):
    expire(stored)
    for kwargs in ({"op":"another"}, {"deadline":NOW-1}, {"revision":0}):
        with pytest.raises(StorageError, match="RETENTION_CONFLICT"):
            expire(reopen(stored[0]), **kwargs)
    assert_retired(stored[0])


def test_wrong_grant_cannot_expire(stored):
    _, auth, store = stored
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        retention.RetentionService(store).expire(auth.issue(WS, OP, "commit"), OP,
                                                  expected_revision=1, expires_at=NOW)


def test_no_reimport_after_retirement(stored):
    expire(stored)
    with pytest.raises(StorageError, match="WORKSPACE_RETIRED"):
        put(reopen(stored[0]))


def test_no_recover_before_retirement(stored):
    with pytest.raises(StorageError, match="RETENTION_NOT_RETIRED"):
        recover(stored)


@pytest.mark.parametrize("point,retired", CASES["crash_points"])
def test_real_sigkill_boundary(stored, point, retired):
    root = stored[0]
    old = (root/"manifest.json").read_bytes()
    code = """
import os, signal, sys
from pathlib import Path
from flowweft.storage.metadata import LocalAuthority
from flowweft.storage.parquet import ParquetStore
from flowweft.storage.retention import RetentionService
root, ws, op, point, now = sys.argv[1:]
def stop(name):
    if name == point: os.kill(os.getpid(), signal.SIGKILL)
a = LocalAuthority()
s = ParquetStore(Path(root), ws, a, checkpoint=stop)
RetentionService(s, clock=lambda:int(now)).expire(a.issue(ws,op,"retention-expire"),op,
    expected_revision=1,expires_at=int(now))
"""
    child = subprocess.run([sys.executable, "-c", code, str(root), WS, OP, point, str(NOW)],
                           capture_output=True, timeout=30)
    assert child.returncode == -signal.SIGKILL, child.stderr
    fresh = reopen(root)
    if retired:
        assert json.loads((root/"manifest.json").read_bytes())["kind"] == "retired-workspace"
        assert recover(fresh)["status"] == "retired"
    else:
        assert (root/"manifest.json").read_bytes() == old
        assert fresh[2].partition_summary(fresh[1].issue(WS,"recover","recover"))["partition_count"] == 1
        expire(fresh)
    assert_retired(root)


def test_disk_full_at_stage_preserves_authority(stored, monkeypatch):
    root, _, store = stored
    old = (root/"manifest.json").read_bytes()
    def full(*args):
        raise OSError(errno.ENOSPC, "synthetic ENOSPC")
    monkeypatch.setattr(store, "_stage", full)
    with pytest.raises(StorageError, match="STORAGE_FULL"):
        expire(stored)
    assert (root/"manifest.json").read_bytes() == old
    assert list(root.glob("blob-*"))


def test_unknown_file_never_deleted(stored):
    root = stored[0]
    sentinel = root/"unrelated.txt"
    sentinel.write_text("keep")
    with pytest.raises(StorageError, match="UNSAFE_STORAGE_PATH"):
        expire(stored)
    assert sentinel.read_text() == "keep"
    assert list(root.glob("blob-*"))


def test_cli_explicit_confirmation_and_recovery(stored):
    root = stored[0]
    args = [sys.executable, "-m", "flowweft.storage.retention", "expire",
            "--workspace", WS, "--store", str(root), "--operation", OP,
            "--expected-revision", "1", "--expires-at", "1"]
    result = subprocess.run(args, capture_output=True, timeout=30)
    assert result.returncode == 1 and not result.stdout
    assert json.loads(result.stderr)["error_code"] == "RETENTION_CONFIRMATION_REQUIRED"
    receipt = json.loads(subprocess.check_output(args+["--confirm-retirement"], timeout=30))
    assert receipt["status"] == "retired"
    recovered = subprocess.check_output([sys.executable, "-m", "flowweft.storage.retention",
        "recover", "--workspace", WS, "--store", str(root)], timeout=30)
    assert json.loads(recovered) == receipt
    assert_retired(root)
