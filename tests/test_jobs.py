from __future__ import annotations

import errno
import fcntl
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys

import pytest

from flowweft.importers.identity_batch import build_batch
from flowweft.jobs.worker import CHECKPOINT, JobWorker, read_job_key
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore, encode_partition

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
CASES = json.loads((FIXTURES / "C13/cases.json").read_text())
DESC, _, SOURCE = synthetic_batch()
WS = DESC["workspace_id"]
OP = "checkpoint-test"


@pytest.fixture
def setup(tmp_path):
    root, jobs, keys = [tmp_path / name for name in ("store", "jobs", "keys")]
    for path in (root, jobs, keys):
        path.mkdir(mode=0o700)
    key = keys / "key"
    key.write_bytes(secrets.token_bytes(32))
    key.chmod(0o600)
    auth = LocalAuthority()
    store = ParquetStore(root, WS, auth)
    return root, jobs, key, auth, store


def worker(setup, **kwargs):
    _, jobs, key, _, store = setup
    return JobWorker(store, jobs, read_job_key(key), **kwargs)


def run(setup, instance, *, resume=False, operation=OP, desc=DESC, source=SOURCE):
    _, _, _, auth, _ = setup
    return instance.run(auth.issue(WS, operation, "commit"), operation, desc, source, resume=resume)


def revision(setup):
    _, _, _, auth, store = setup
    return store.partition_summary(auth.issue(WS, "recover", "recover"))["revision"]


def stop_after_checkpoint(name):
    if name == "after_checkpoint_sync":
        raise StorageError("TEST_INTERRUPT")


def pending(setup, **kwargs):
    with pytest.raises(StorageError, match="TEST_INTERRUPT"):
        run(setup, worker(setup, checkpoint=stop_after_checkpoint, **kwargs))


def test_real_commit_replay_and_no_secret_in_receipt(setup):
    _, jobs, key, _, _ = setup
    first = run(setup, worker(setup))
    assert first["partition_id"] == digest(encode_partition(build_batch(SOURCE, DESC)["observations"]))
    assert first["revision"] == 1 and first["partition_rows"] == 3
    assert first["checkpoint_cleared"] and not (jobs / CHECKPOINT).exists()
    assert key.read_bytes().hex() not in json.dumps(first)
    replay = run(setup, worker(setup))
    assert replay["status"] == "replayed" and replay["partition_id"] == first["partition_id"]
    assert revision(setup) == 1


@pytest.mark.parametrize("point,has_checkpoint,prior", CASES["crash_points"])
def test_actual_process_kill_resume_same_hash(setup, point, has_checkpoint, prior):
    root, jobs, key, _, _ = setup
    code = """
import os, signal, sys
from pathlib import Path
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority
from flowweft.storage.parquet import ParquetStore
from flowweft.jobs.worker import JobWorker, read_job_key
root, jobs, key = map(Path, sys.argv[1:4])
point = sys.argv[4]
desc, _, source = synthetic_batch()
auth = LocalAuthority()
def stop(name):
    if name == point:
        os.kill(os.getpid(), signal.SIGKILL)
store = ParquetStore(root, desc['workspace_id'], auth, checkpoint=stop)
worker = JobWorker(store, jobs, read_job_key(key), checkpoint=stop)
worker.run(auth.issue(desc['workspace_id'], 'checkpoint-test', 'commit'), 'checkpoint-test', desc, source)
"""
    child = subprocess.run([sys.executable, "-c", code, str(root), str(jobs), str(key), point],
                           capture_output=True, timeout=30)
    assert child.returncode == -signal.SIGKILL, child.stderr
    assert (jobs / CHECKPOINT).exists() == has_checkpoint
    assert revision(setup) == prior
    fresh = LocalAuthority()
    reopened = ParquetStore(root, WS, fresh)
    fresh_setup = (root, jobs, key, fresh, reopened)
    receipt = run(fresh_setup, worker(fresh_setup), resume=has_checkpoint)
    assert receipt["partition_id"] == digest(encode_partition(build_batch(SOURCE, DESC)["observations"]))
    assert receipt["revision"] == 1
    assert receipt["status"] == ("replayed" if prior else "committed")
    assert not list(jobs.glob("stage-*")) and not (jobs / CHECKPOINT).exists()
    assert revision(fresh_setup) == 1


def test_resume_does_not_renormalize(setup, monkeypatch):
    pending(setup)
    import flowweft.importers.identity_batch as importer
    def unexpected(*args, **kwargs):
        raise AssertionError("resume must not normalize again")
    monkeypatch.setattr(importer, "build_batch", unexpected)
    assert run(setup, worker(setup), resume=True)["checkpoint_resumed"]


@pytest.mark.parametrize("damage", ["byte", "missing", "wrong_signer", "changed_input", "expired"])
def test_untrusted_checkpoint_never_commits(setup, damage):
    root, jobs, key, _, store = setup
    pending(setup, clock=lambda: 1000)
    path = jobs / CHECKPOINT
    instance = worker(setup, clock=lambda: 1001)
    expected = "JOB_CHECKPOINT_UNTRUSTED"
    source = SOURCE
    desc = DESC
    if damage == "byte":
        record = json.loads(path.read_bytes())
        record["body"]["partition_sha256"] = "0"*64
        path.write_bytes(canonical(record))
    elif damage == "missing":
        path.unlink()
        expected = "JOB_CHECKPOINT_MISSING"
    elif damage == "wrong_signer":
        instance = JobWorker(store, jobs, secrets.token_bytes(32), clock=lambda: 1001)
    elif damage == "changed_input":
        desc = {**DESC, "batch_id": "different"}
    elif damage == "expired":
        instance = worker(setup, clock=lambda: 4600)
        expected = "JOB_CHECKPOINT_EXPIRED"
    with pytest.raises(StorageError, match=expected):
        run(setup, instance, resume=True, desc=desc, source=source)
    assert revision(setup) == 0
    assert not list(root.glob("blob-*"))


def test_stale_revision_cannot_replace_authority(setup):
    root, jobs, _, auth, store = setup
    pending(setup)
    other = {**DESC, "batch_id": "other-batch"}
    store.commit_partition(auth.issue(WS, "other", "commit"), "other", other, SOURCE)
    before = (root / "manifest.json").read_bytes()
    with pytest.raises(StorageError, match="JOB_STALE_REVISION"):
        run(setup, worker(setup), resume=True)
    assert (root / "manifest.json").read_bytes() == before
    assert (jobs / CHECKPOINT).exists() and revision(setup) == 1


def test_pending_and_wrong_scope(setup):
    root, jobs, _, auth, _ = setup
    pending(setup)
    before = (jobs / CHECKPOINT).read_bytes()
    with pytest.raises(StorageError, match="JOB_PENDING"):
        run(setup, worker(setup))
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        worker(setup).run(auth.issue("other", OP, "commit"), OP, DESC, SOURCE, resume=True)
    with pytest.raises(StorageError, match="JOB_CHECKPOINT_UNTRUSTED"):
        run(setup, worker(setup), resume=True, operation="other")
    assert (jobs / CHECKPOINT).read_bytes() == before and revision(setup) == 0


def test_single_writer_lock_and_private_key(setup):
    _, jobs, key, _, _ = setup
    pending(setup)
    with (jobs / "writer.lock").open("r+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(StorageError, match="STORAGE_BUSY"):
            run(setup, worker(setup), resume=True)
    key.chmod(0o644)
    with pytest.raises(StorageError, match="UNSAFE_STORAGE_PATH"):
        read_job_key(key)
    key.chmod(0o600)
    assert run(setup, worker(setup), resume=True)["revision"] == 1


def test_storage_full_preserves_checkpoint_for_resume(setup):
    root, jobs, key, auth, _ = setup
    def fail(name):
        if name == "before_manifest_replace":
            raise OSError(errno.ENOSPC, "fault at publication")
    store = ParquetStore(root, WS, auth, checkpoint=fail)
    with pytest.raises(StorageError, match="STORAGE_FULL"):
        run(setup, JobWorker(store, jobs, read_job_key(key)))
    assert (jobs / CHECKPOINT).exists()
    assert revision(setup) == 0
    assert run(setup, worker(setup), resume=True)["revision"] == 1


def test_checkpoint_no_inference_and_invalid_source(setup):
    _, jobs, _, _, _ = setup
    with pytest.raises(StorageError, match="SOURCE_DIGEST_MISMATCH"):
        run(setup, worker(setup), source=SOURCE + b"x")
    assert not list(jobs.iterdir())
    pending(setup)
    record = json.loads((jobs / CHECKPOINT).read_bytes())
    assert all("inference" not in row and "attack" not in row
               for row in record["body"]["result"]["observations"])
    assert run(setup, worker(setup), resume=True)["revision"] == 1


def test_cli_fresh_process_job_start_and_retry(setup, tmp_path):
    root, jobs, key, _, _ = setup
    (tmp_path / "source.csv").write_bytes(SOURCE)
    (tmp_path / "descriptor.json").write_text(json.dumps(DESC))
    args = [sys.executable, "-m", "flowweft.importers.identity_batch", "job-start",
            "--store", str(root), "--workspace", WS, "--jobs", str(jobs),
            "--job-key", str(key), "--input-root", str(tmp_path),
            "--source", "source.csv", "--descriptor", "descriptor.json"]
    def invoke():
        return json.loads(subprocess.run(args, check=True, capture_output=True,
                                         text=True, timeout=30).stdout)
    first, second = invoke(), invoke()
    assert first["partition_id"] == second["partition_id"]
    assert first["status"] == "committed" and second["status"] == "replayed"
    assert revision(setup) == 1
