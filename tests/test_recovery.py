"""C26. Bound faults to a disposable writer and reopen through the actual readers."""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys

import pytest

from flowweft.analytics.query import query
from flowweft.detectors import baseline
from flowweft.features.extract import SCHEMA_SCOPE, extract_features
from flowweft.http import api
from flowweft.storage.metadata import LocalAuthority, StorageError, digest
from flowweft.storage.parquet import ParquetStore

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft/C26"
CASES = json.loads((FIXTURES / "cases.json").read_bytes())
WS = CASES["descriptor"]["workspace_id"]


def commit(store, operation="next"):
    source = (FIXTURES / f"{operation}.csv").read_bytes()
    descriptor = {**CASES["descriptor"], **CASES["batches"][operation]}
    token = store.authority.issue(WS, operation, "commit")
    return store.commit_partition(token, operation, descriptor, source)


@pytest.fixture
def root(tmp_path):
    path = tmp_path / "store"
    path.mkdir(mode=0o700)
    first = commit(ParquetStore(path, WS, LocalAuthority()), "initial")
    assert first["status"] == "committed" and first["revision"] == 1
    return path


def recover(store):
    return store.partition_summary(store.authority.issue(WS, "recover", "recover"))


def observed(store):
    return query(store, store.authority.issue(WS, "summary", "query"), "summary")


def inferred(store):
    return baseline.detect(store, store.authority.issue(WS, baseline.SCOPE, "baseline"),
                           **CASES["window"])


def check_snapshot(root, revision):
    """Detect orphan visibility, lost rows, repeated rows and stale inference separately."""
    store = ParquetStore(root, WS, LocalAuthority())
    manifest = (root / "manifest.json").read_bytes()
    expected = CASES["states"][str(revision)]
    state = recover(store)
    assert state["revision"] == state["partition_count"] == revision
    assert state["partition_rows"] == expected["flow_count"]
    ids = [item["partition_id"] for item in state["partitions"]]
    assert len(set(ids)) == revision
    assert not list(root.glob("stage-*"))
    blobs = {item[key + "_sha256"] for item in state["partitions"]
             for key in ("source", "result", "partition")}
    assert len(blobs) == 3 * revision
    assert {path.name for path in root.glob("blob-*")} == {"blob-" + sha for sha in blobs}

    facts = observed(store)
    assert facts["kind"] == "observed-query-receipt"
    assert facts["input_rows"] == facts["unique_observations"] == expected["flow_count"]
    assert facts["duplicate_rows"] == 0 and "findings" not in facts
    assert facts["rows"] == [{k: expected[k] for k in ("flow_count", "orig_bytes", "resp_bytes")}]
    analysis = inferred(store)
    assert analysis["kind"] == "statistical-inference-receipt"
    assert analysis["baseline_sample_count"] == 5
    assert analysis["evaluated_count"] == expected["evaluated_count"]
    assert analysis["finding_count"] == len(expected["findings"])
    assert sorted(int(f["observed_measurement"]) for f in analysis["findings"]) == expected["findings"]
    for finding in analysis["findings"]:
        assert finding["kind"] == "statistical-anomaly"
        assert "not a confirmed attack" in finding["explanation"]
    for result in (facts, analysis):
        assert result["partition_ids"] == ids and result["revision"] == revision
        assert result["status"] == "complete" and result["committed"] is False
    assert (root / "manifest.json").read_bytes() == manifest
    return facts, analysis


def private_read(root, grants, view, revision):
    from test_api import invoke

    scope = {"view": view, "revision": revision, "batch_id": None,
             "offset": 0, "limit": 1 if view == "summary" else 2,
             "window": CASES["window"] if view == "findings" else None}
    return invoke({"grant": api.issue(root, grants, WS, scope)})


@pytest.fixture
def grants(root, monkeypatch):
    path = root.parent / "grants"
    path.mkdir(mode=0o700)
    monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT", str(root))
    monkeypatch.setenv("FLOWWEFT_PRIVATE_GRANTS", str(path))
    monkeypatch.setenv("FLOWWEFT_PRIVATE_WORKSPACE", WS)
    return path


def test_intact_batches_and_private_read_views(root, grants):
    assert CASES["schema_version"] == 1 and CASES["license"] == "CC0-1.0"
    check_snapshot(root, 1)
    assert commit(ParquetStore(root, WS, LocalAuthority()))["status"] == "committed"
    facts, analysis = check_snapshot(root, 2)
    status, summary = private_read(root, grants, "summary", 2)
    assert status == 200 and summary["data_kind"] == "observed-summary"
    assert summary["items"] == facts["rows"] and "inference_sha256" not in summary
    status, findings = private_read(root, grants, "findings", 2)
    assert status == 200 and findings["data_kind"] == "statistical-inference"
    assert findings["items"] == analysis["findings"]
    assert findings["inference_sha256"] == analysis["inference_sha256"]


@pytest.mark.parametrize("batch", ["initial", "next"])
@pytest.mark.parametrize("damage", CASES["corruption"])
def test_damaged_partition_blocks_analysis_and_replay(root, grants, batch, damage):
    store = ParquetStore(root, WS, LocalAuthority())
    commit(store)
    manifest = (root / "manifest.json").read_bytes()
    records = json.loads(manifest)["operations"]
    target = root / ("blob-" + records[batch]["partition_sha256"])
    raw = target.read_bytes()
    assert raw.startswith(b"PAR1") and digest(raw) == records[batch]["partition_sha256"]
    if damage == "missing":
        target.unlink()
    elif damage == "truncated":
        target.write_bytes(raw[:-8])
    elif damage == "bit-flip":
        i = len(raw) // 2
        target.write_bytes(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:])
    else:
        assert damage == "wrong-partition"
        other = records["next" if batch == "initial" else "initial"]
        target.write_bytes((root / ("blob-" + other["partition_sha256"])).read_bytes())

    def features(reader):
        return extract_features(reader, reader.authority.issue(WS, SCHEMA_SCOPE, "features"))

    for action in (recover, observed, features, inferred, commit):
        with pytest.raises(StorageError) as err:
            action(ParquetStore(root, WS, LocalAuthority()))
        assert err.value.code == CASES["error_codes"]["corruption"]
    for view in ("summary", "findings"):
        status, body = private_read(root, grants, view, 2)
        assert status == 422
        assert body == {"schema_version": 1, "kind": "private-api-error", "status": "rejected",
                        "error_code": "STORAGE_CORRUPT", "committed": False}
    assert (root / "manifest.json").read_bytes() == manifest


def write_under_fault(root, fault):
    """Called only in a fresh interpreter. Never limit or signal the test runner."""
    limit = CASES["pressure"].get(fault, {}).get("limit_bytes")

    def cap_file_size():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    def checkpoint(point):
        if point == fault:
            os.kill(os.getpid(), signal.SIGKILL)
        if fault == "limit-manifest" and point == "after_blobs_sync":
            cap_file_size()
        if (fault, point) in {("full-before-publish", "after_partition_sync"),
                              ("full-after-sync", "after_manifest_sync")}:
            fd = os.open("/dev/full", os.O_WRONLY | os.O_NOFOLLOW)
            try:
                os.write(fd, b"x")
            finally:
                os.close(fd)

    if limit and fault != "limit-manifest":
        cap_file_size()
    try:
        receipt = commit(ParquetStore(root, WS, LocalAuthority(), checkpoint=checkpoint))
    except StorageError as error:
        print(json.dumps({"code": error.code, "errno": errno.errorcode[error.__context__.errno]}),
              file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps(receipt))


def interrupt(root, fault):
    return subprocess.run(
        [sys.executable, "-B", "-c",
         "import sys; from pathlib import Path; sys.path.insert(0, 'tests'); "
         "from test_recovery import write_under_fault; write_under_fault(Path(sys.argv[1]), sys.argv[2])",
         str(root), fault],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=20,
    )


def restart_and_replay(root, grants, prior, revision):
    manifest = root / "manifest.json"
    after_fault = manifest.read_bytes()
    assert (after_fault == prior) == (revision == 1)
    recovered = check_snapshot(root, revision)
    # A refresh bound to the other revision must never masquerade as the requested batch.
    status, body = private_read(root, grants, "summary", 3 - revision)
    assert status == 409 and body["error_code"] == "API_STALE_REVISION" and "items" not in body
    status, body = private_read(root, grants, "summary", revision)
    assert status == 200 and body["items"] == recovered[0]["rows"]
    store = ParquetStore(root, WS, LocalAuthority())
    receipt = commit(store)
    assert receipt["status"] == ("committed" if revision == 1 else "replayed")
    assert receipt["revision"] == 2 and receipt["operation_id"] == "next"
    accepted = manifest.read_bytes()
    final = check_snapshot(root, 2)
    if revision == 2:
        assert accepted == after_fault and recovered == final
    assert commit(store) == {**receipt, "status": "replayed"}
    assert manifest.read_bytes() == accepted
    assert check_snapshot(root, 2) == final


@pytest.mark.parametrize("point,revision", CASES["crashes"].items())
def test_killed_writer_restart(root, grants, point, revision):
    prior = (root / "manifest.json").read_bytes()
    child = interrupt(root, point)
    assert child.returncode == -signal.SIGKILL, child.stderr
    assert not child.stdout
    if point == "before_manifest_replace":
        stage, = root.glob("stage-*")
        assert json.loads(stage.read_bytes())["revision"] == 2
    restart_and_replay(root, grants, prior, revision)


@pytest.mark.parametrize("fault", CASES["pressure"])
def test_bounded_disk_failure(root, grants, fault):
    prior = (root / "manifest.json").read_bytes()
    case = CASES["pressure"][fault]
    original = resource.getrlimit(resource.RLIMIT_FSIZE)
    child = interrupt(root, fault)
    assert resource.getrlimit(resource.RLIMIT_FSIZE) == original
    assert child.returncode == 1 and not child.stdout
    assert json.loads(child.stderr) == {"code": CASES["error_codes"]["pressure"], "errno": case["errno"]}
    if case["limit_bytes"]:
        stage, = root.glob("stage-*")
        raw = stage.read_bytes()
        assert len(raw) == case["limit_bytes"]
        prefix = {"limit-source": b"ts,uid,", "limit-result": b'{"descriptor":',
                  "limit-partition": b"PAR1", "limit-manifest": b'{"operations":'}
        assert raw.startswith(prefix[fault])
    restart_and_replay(root, grants, prior, case["revision"])
