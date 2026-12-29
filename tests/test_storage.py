from copy import deepcopy
import errno
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

import pytest

from flowweft.contracts import Budget
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError

CASES = json.loads((Path(__file__).resolve().parent /
    "fixtures/flowweft/C05/storage-cases.json").read_text())
WS = CASES["workspace"]
OP = CASES["operation"]
EXPECTED = {v["id"]: v for v in CASES["cases"]}


@pytest.fixture
def storage(tmp_path):
    path = tmp_path / "private"
    path.mkdir(mode=0o700)
    authority = LocalAuthority()
    return path, authority, MetadataStore(path, WS, authority)


def commit(store, authority, operation=OP, batch=None):
    return store.commit(authority.issue(WS, operation, "commit"), operation,
                        *(batch or synthetic_batch()))


def recover(store, authority):
    return store.recover(authority.issue(WS, "recover", "recover"))


@pytest.mark.parametrize("reason", ["TIME_LIMIT_EXCEEDED", "CANCELLED"])
def test_interrupted_validation_keeps_valid_storage_recoverable(storage, monkeypatch, reason):
    path, authority, store = storage
    commit(store, authority)
    before = {file.name: file.read_bytes() for file in path.iterdir()}
    with monkeypatch.context() as patch:
        patch.setattr(Budget, "start", classmethod(
            lambda cls: cls(deadline=0, clock=lambda: 1, cancelled=lambda: reason == "CANCELLED")))
        with pytest.raises(StorageError) as caught:
            recover(store, authority)
        assert caught.value.code == reason
    assert {file.name: file.read_bytes() for file in path.iterdir()} == before
    assert recover(store, authority)["revision"] == 1


def test_real_filesystem_commit_retry_and_reopen(storage):
    path, authority, store = storage
    first = commit(store, authority)
    assert first["status"] == EXPECTED["first-write"]["status"]
    assert first["revision"] == 1
    restarted = LocalAuthority()
    reopened = MetadataStore(path, WS, restarted)
    second = commit(reopened, restarted)
    assert second["status"] == EXPECTED["retry-new-grant"]["status"]
    assert second["revision"] == first["revision"]
    assert second["result_sha256"] == first["result_sha256"]
    assert recover(reopened, restarted)["committed_operations"] == 1
    assert len(list(path.glob("blob-*"))) == 2


def test_source_and_result_bound_before_any_files(storage):
    path, authority, store = storage
    descriptor, result, source = synthetic_batch()
    with pytest.raises(StorageError, match="SOURCE_DIGEST_MISMATCH"):
        commit(store, authority, batch=(descriptor, result, source + b"x"))
    result["observations"][0]["inference"] = "attack"
    with pytest.raises(StorageError, match="INVALID_CONTRACT"):
        commit(store, authority, batch=(descriptor, result, source))
    assert list(path.iterdir()) == []


def test_conflicting_operation_and_batch_are_not_overwritten(storage):
    path, authority, store = storage
    commit(store, authority)
    before = (path / "manifest.json").read_bytes()
    descriptor, result, source = synthetic_batch()
    result["observations"][0]["service"] = "different"
    with pytest.raises(StorageError, match="IDEMPOTENCY_CONFLICT"):
        commit(store, authority, batch=(descriptor, result, source))
    with pytest.raises(StorageError, match="BATCH_CONFLICT"):
        commit(store, authority, operation="other-op")
    assert (path / "manifest.json").read_bytes() == before


@pytest.mark.parametrize("point,revision", [
    ("after_blobs_sync", 0), ("before_manifest_replace", 0),
    ("after_manifest_replace", 1), ("after_manifest_sync", 1),
])
def test_real_process_kill_and_restart(storage, point, revision):
    path, authority, store = storage
    assert recover(store, authority)["revision"] == 0
    pid = os.fork()
    if pid == 0:
        try:
            child_auth = LocalAuthority()
            def stop_at(name):
                if name == point:
                    os.kill(os.getpid(), signal.SIGKILL)
            child = MetadataStore(path, WS, child_auth, checkpoint=stop_at)
            commit(child, child_auth)
        finally:
            os._exit(99)
    _, status = os.waitpid(pid, 0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
    restarted = LocalAuthority()
    reopened = MetadataStore(path, WS, restarted)
    assert recover(reopened, restarted)["revision"] == revision
    assert not list(path.glob("stage-*"))
    assert len(list(path.glob("blob-*"))) == (2 if revision else 0)
    receipt = commit(reopened, restarted)
    assert receipt["revision"] == 1
    assert receipt["status"] == ("replayed" if revision else "committed")


def test_enospc_injection_does_not_publish_and_recovery_cleans(storage):
    path, authority, store = storage
    recover(store, authority)
    def fail(point):
        if point == "before_manifest_replace":
            raise OSError(errno.ENOSPC, "synthetic disk-full at publication")
    failing = MetadataStore(path, WS, authority, checkpoint=fail)
    with pytest.raises(StorageError, match="STORAGE_FULL"):
        commit(failing, authority)
    assert recover(store, authority)["revision"] == 0
    assert not list(path.glob("stage-*"))
    assert not list(path.glob("blob-*"))
    assert commit(store, authority)["revision"] == 1


def test_real_lock_contention(storage):
    path, authority, store = storage
    recover(store, authority)
    with (path / "writer.lock").open("r+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(StorageError, match="STORAGE_BUSY"):
            commit(store, authority)
    assert recover(store, authority)["revision"] == 0


@pytest.mark.parametrize("damage", ["modified", "missing", "manifest_missing"])
def test_corrupt_committed_state_fails_closed(storage, damage):
    path, authority, store = storage
    receipt = commit(store, authority)
    blob = path / ("blob-" + receipt["source_sha256"])
    if damage == "modified":
        data = blob.read_bytes()
        blob.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    elif damage == "missing":
        blob.unlink()
    else:
        (path / "manifest.json").unlink()
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        recover(store, authority)


def test_missing_forged_expired_replayed_scope_and_provider(storage):
    path, authority, store = storage
    batch = synthetic_batch()
    for token in (None, "x-forwarded-user: owner", "0"*64,
                  authority.issue("other-workspace", OP, "commit"),
                  authority.issue(WS, "other-op", "commit"),
                  authority.issue(WS, OP, "recover")):
        with pytest.raises(StorageError, match="ACCESS_DENIED"):
            store.commit(token, OP, *batch)
    now = [0.0]
    clock_authority = LocalAuthority(clock=lambda: now[0])
    clock_store = MetadataStore(path, WS, clock_authority)
    expired = clock_authority.issue(WS, OP, "commit", ttl=1)
    now[0] = 2
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        clock_store.commit(expired, OP, *batch)
    token = authority.issue(WS, OP, "commit")
    authority.available = False
    with pytest.raises(StorageError, match="IDENTITY_UNAVAILABLE"):
        store.commit(token, OP, *batch)
    authority.available = True
    assert list(path.iterdir()) == []
    assert store.commit(token, OP, *batch)["revision"] == 1
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.commit(token, OP, *batch)


def test_cross_workspace_and_symlink_or_wide_permissions(storage, tmp_path):
    path, authority, store = storage
    descriptor, result, source = synthetic_batch()
    descriptor["workspace_id"] = "other"
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        commit(store, authority, batch=(descriptor, result, source))
    assert list(path.iterdir()) == []
    link = tmp_path / "link"
    link.symlink_to(path, target_is_directory=True)
    with pytest.raises(StorageError, match="UNSAFE_STORAGE_PATH"):
        commit(MetadataStore(link, WS, authority), authority)
    path.chmod(0o755)
    with pytest.raises(StorageError, match="UNSAFE_STORAGE_PATH"):
        commit(store, authority)
    path.chmod(0o700)
    commit(store, authority)
    wrong = MetadataStore(path, "other", authority)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        wrong.recover(authority.issue("other", "recover", "recover"))
    assert recover(store, authority)["revision"] == 1


def test_manifest_and_blob_names_never_follow_symlinks(storage, tmp_path):
    path, authority, store = storage
    recover(store, authority)
    external = tmp_path / "outside"
    external.write_text("do not touch")
    (path / ("stage-" + "a"*32)).symlink_to(external)
    with pytest.raises(StorageError, match="UNSAFE_STORAGE_PATH"):
        recover(store, authority)
    assert external.read_text() == "do not touch"


def test_real_cli_roundtrip_in_fresh_processes(storage):
    path, _, _ = storage
    def invoke(action):
        process = subprocess.run([sys.executable, "-m", "flowweft.storage.demo", action,
                                  "--root", str(path)], capture_output=True, text=True, timeout=10)
        assert process.returncode == 0, process.stderr + process.stdout
        return json.loads(process.stdout)
    assert invoke("commit")["status"] == "committed"
    assert invoke("recover")["revision"] == 1
    assert invoke("commit")["status"] == "replayed"
