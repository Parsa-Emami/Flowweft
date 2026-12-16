from __future__ import annotations

import copy
import errno
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

import pytest

from flowweft.labels import service as adapter
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore
from test_baseline import provision, put, detect, WS

CASES = json.loads((Path(__file__).parent / "fixtures/flowweft/C18/cases.json").read_text())


@pytest.fixture
def setup(tmp_path):
    storage = provision(tmp_path)
    put(storage)
    flow = detect(storage)["findings"][0]["flow_id"]
    labels = tmp_path / "labels"
    labels.mkdir(mode=0o700)
    # Sentinel stands for separately managed split metadata. C18 creates
    # neither a train/test split nor a mutation interface for one.
    split = tmp_path / "split.json"
    split.write_bytes(b'{"train":["a"],"test":["b"]}')
    return storage, labels, flow, split


def service(setup, **kwargs):
    storage, labels, _, _ = setup
    return adapter.LabelService(storage[2], labels, **kwargs)


def record(setup, instance=None, operation="op-first", classification="suspicious", previous=None, **extra):
    storage, _, flow, _ = setup
    value = {"flow_id": flow, "classification": classification, "previous_label_id": previous, **extra}
    return (instance or service(setup)).record(storage[1].issue(WS, operation, "label-write"), operation, value)


def history(setup):
    storage, _, _, _ = setup
    return service(setup).list_labels(storage[1].issue(WS, adapter.LIST_SCOPE, "label-read"))


def facts(setup):
    root = setup[0][0]
    return {p.name: p.read_bytes() for p in root.iterdir() if p.name == "manifest.json" or p.name.startswith("blob-")}


def test_real_label_preserves_observations_inference_and_split(setup):
    before = facts(setup)
    split = setup[3].read_bytes()
    inference = detect(setup[0])
    out = record(setup, classification="confirmed_attack")
    event = out["label"]
    assert out["label_committed"] and not out["observations_committed"] and not out["split_metadata_changed"]
    assert event["kind"] == "analyst-classification" and event["analyst_uid"] == os.geteuid()
    assert event["request"]["classification"] == "confirmed_attack"
    assert event["source"] == inference["lineage"]["finding_sources"][setup[2]]
    assert event["label_id"] == digest(canonical({k:v for k,v in event.items() if k != "label_id"}))
    assert facts(setup) == before and setup[3].read_bytes() == split
    assert detect(setup[0]) == inference
    assert history(setup)["current_labels"] == {setup[2]: event["label_id"]}


def test_history_cas_and_idempotent_retry(setup):
    first = record(setup)
    label = first["label"]["label_id"]
    replay = record(setup)
    assert replay["status"] == "replayed" and replay["label"] == first["label"]
    with pytest.raises(StorageError, match="IDEMPOTENCY_CONFLICT"):
        record(setup, classification="benign")
    with pytest.raises(StorageError, match="LABEL_STALE_REVISION"):
        record(setup, operation="op-second", classification="benign")
    second = record(setup, operation="op-second", classification="benign", previous=label)
    assert second["label_revision"] == 2 and second["label"]["previous_event_id"] == label
    assert history(setup)["events"] == [first["label"], second["label"]]


@pytest.mark.parametrize("classification", CASES["classes"])
def test_closed_analyst_classes(setup, classification):
    assert record(setup, classification=classification)["label"]["request"]["classification"] == classification


@pytest.mark.parametrize("extra", [{"train_split":"test"}, {"split_metadata":{}}, {"observed_measurement":"0"},
                                  {"inference_id":"0"*64}, {"analyst_uid":0}, {"classification":"automatic_attack"}])
def test_mutation_fields_and_unknown_class_rejected(setup, extra):
    before = facts(setup)
    with pytest.raises(StorageError, match="LABEL_INVALID_REQUEST"):
        record(setup, **extra)
    assert facts(setup) == before and not (setup[1] / adapter.JOURNAL).exists()


def test_unknown_flow_and_cross_workspace_grants(setup):
    storage, _, flow, _ = setup
    value = {"flow_id": flow, "classification":"unknown", "previous_label_id":None}
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        service(setup).record(storage[1].issue("other", "op-first", "label-write"), "op-first", value)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        service(setup).record(storage[1].issue(WS, "other", "label-write"), "op-first", value)
    with pytest.raises(StorageError, match="LABEL_FLOW_NOT_FOUND"):
        record(setup, flow_id="0"*64)
    token = storage[1].issue(WS, adapter.LIST_SCOPE, "label-read")
    assert service(setup).list_labels(token)["events"] == []
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        service(setup).list_labels(token)


def test_separate_roots_and_private_storage(setup, tmp_path):
    storage, labels, _, _ = setup
    for root in (storage[0], storage[0] / "labels"):
        with pytest.raises(StorageError, match="UNSAFE_STORAGE_PATH"):
            record(setup, adapter.LabelService(storage[2], root))
    labels.chmod(0o755)
    with pytest.raises(StorageError, match="UNSAFE_STORAGE_PATH"):
        record(setup)
    labels.chmod(0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(labels, target_is_directory=True)
    with pytest.raises(StorageError, match="UNSAFE_STORAGE_PATH"):
        record(setup, adapter.LabelService(storage[2], alias))


@pytest.mark.parametrize("point,revision", CASES["crash_points"])
def test_real_process_kill_and_idempotent_recovery(setup, point, revision):
    storage, labels, flow, _ = setup
    before = facts(setup)
    code = """
import os, signal, sys
from pathlib import Path
from flowweft.storage.metadata import LocalAuthority
from flowweft.storage.parquet import ParquetStore
from flowweft.labels.service import LabelService
root, labels, ws, flow, point = sys.argv[1:]
auth = LocalAuthority()
def stop(name):
    if name == point:
        os.kill(os.getpid(), signal.SIGKILL)
service = LabelService(ParquetStore(Path(root), ws, auth), Path(labels), checkpoint=stop)
service.record(auth.issue(ws, 'op-first', 'label-write'), 'op-first',
               {'flow_id':flow,'classification':'suspicious','previous_label_id':None})
"""
    child = subprocess.run([sys.executable, "-c", code, str(storage[0]), str(labels), WS, flow, point],
                           capture_output=True, timeout=20)
    assert child.returncode == -signal.SIGKILL, child.stderr
    auth = LocalAuthority()
    fresh = ((storage[0], auth, ParquetStore(storage[0], WS, auth)), labels, flow, setup[3])
    assert history(fresh)["label_revision"] == revision
    out = record(fresh)
    assert out["status"] == ("replayed" if revision else "committed")
    assert history(fresh)["label_revision"] == 1 and not list(labels.glob("stage-*"))
    assert facts(fresh) == before


def test_lock_and_disk_full_preserve_prior_history(setup):
    first = record(setup)
    journal = setup[1] / adapter.JOURNAL
    prior = journal.read_bytes()
    before = facts(setup)
    with (setup[1] / "writer.lock").open("r+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(StorageError, match="STORAGE_BUSY"):
            history(setup)
    def fail(name):
        if name == "before_label_replace":
            raise OSError(errno.ENOSPC, "synthetic fault")
    with pytest.raises(StorageError, match="STORAGE_FULL"):
        record(setup, service(setup, checkpoint=fail), operation="second",
               previous=first["label"]["label_id"])
    assert journal.read_bytes() == prior and facts(setup) == before
    assert history(setup)["label_revision"] == 1
    assert record(setup, operation="second", previous=first["label"]["label_id"])["label_revision"] == 2


@pytest.mark.parametrize("damage", ["hash", "source", "symlink"])
def test_corrupt_journal_rejected_without_observation_changes(setup, tmp_path, damage):
    record(setup)
    path = setup[1] / adapter.JOURNAL
    before = facts(setup)
    state = json.loads(path.read_bytes())
    event = state["events"][0]
    if damage == "hash":
        event["request"]["classification"] = "benign"
        path.write_bytes(canonical(state))
    elif damage == "source":
        event["source"]["source_row_number"] += 1
        event["label_id"] = digest(canonical({k:v for k,v in event.items() if k != "label_id"}))
        path.write_bytes(canonical(state))
    else:
        external = tmp_path / "external.json"
        external.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(external)
    with pytest.raises(StorageError, match="LABEL_JOURNAL_CORRUPT|LABEL_SOURCE_MISMATCH|UNSAFE_STORAGE_PATH"):
        history(setup)
    assert facts(setup) == before


def test_missing_provider_and_limits(setup, monkeypatch):
    from flowweft.analytics import query
    monkeypatch.setattr(adapter, "MAX_LABELS", 0)
    with pytest.raises(StorageError, match="LABEL_LIMIT"):
        record(setup)
    def missing():
        raise StorageError("PARTITION_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(query, "_provider", missing)
    with pytest.raises(StorageError, match="PARTITION_PROVIDER_UNAVAILABLE"):
        record(setup)
    assert not (setup[1] / adapter.JOURNAL).exists()


def test_cli_restart_and_read_history(setup):
    storage, labels, flow, _ = setup
    args = [sys.executable, "-m", "flowweft.importers.identity_batch"]
    common = ["--store", str(storage[0]), "--workspace", WS, "--labels", str(labels)]
    def invoke(action, extra=()):
        return json.loads(subprocess.run([*args, action, *common, *extra], check=True,
                                        capture_output=True, text=True, timeout=20).stdout)
    first = invoke("label-record", ["--label-operation", "cli-op", "--flow-id", flow,
                                    "--classification", "benign"])
    out = invoke("label-list")
    assert out["events"] == [first["label"]] and out == history(setup)


def test_missing_observation_partition_fails_closed(setup):
    record(setup)
    store = setup[0][0]
    state = json.loads((store / "manifest.json").read_bytes())
    part = next(iter(state["operations"].values()))["partition_sha256"]
    (store / ("blob-" + part)).unlink()
    with pytest.raises(StorageError, match="STORAGE_CORRUPT"):
        history(setup)
