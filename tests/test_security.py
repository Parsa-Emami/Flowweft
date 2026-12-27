"""C27: owner permissions and separation of evidence on a real local snapshot."""
import json
from pathlib import Path

import pytest

from flowweft.export import bundle
from flowweft.http import api
from flowweft.labels.service import LabelService
from flowweft.privacy import redact
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical
from flowweft.storage.parquet import ParquetStore
from test_api import invoke

FIXTURES = Path(__file__).parent / "fixtures/flowweft/C27"
CASES = json.loads((FIXTURES / "cases.json").read_bytes())
DESC = json.loads((FIXTURES / CASES["descriptor"]).read_bytes())
SOURCE = (FIXTURES / CASES["source"]).read_bytes()
WS, OTHER, OP = CASES["owner"], CASES["other_owner"], CASES["operation"]


def snapshot(root):
    return {p.name: (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes()) for p in root.iterdir()}


@pytest.mark.parametrize("case,code", CASES["denied_writes"].items())
def test_denied_commit_creates_no_storage_files(tmp_path, case, code):
    now = 0
    authority = LocalAuthority(clock=lambda: now)
    store = ParquetStore(tmp_path, WS, authority)
    issuer = LocalAuthority() if case == "another_issuer" else authority
    owner = OTHER if case == "wrong_owner" else WS
    operation = "other-operation" if case == "different_operation" else OP
    action = "partition-read" if case == "read_only" else "commit"
    token = None if case == "missing" else issuer.issue(owner, operation, action, ttl=1)
    descriptor = {**DESC, "workspace_id": OTHER} if case == "descriptor_owner" else DESC
    if case == "expired":
        now = 1
    if case == "authority_unavailable":
        authority.available = False
    with pytest.raises(StorageError) as error:
        store.commit_partition(token, OP, descriptor, SOURCE)
    assert error.value.code == code
    assert not list(tmp_path.iterdir())


@pytest.fixture
def local(tmp_path, monkeypatch):
    assert CASES["schema_version"] == 1 and CASES["license"] == "CC0-1.0"
    root, grants, labels = (tmp_path / name for name in ("store", "grants", "labels"))
    for path in (root, grants, labels):
        path.mkdir(mode=0o700)
    for name, value in (("ROOT", root), ("GRANTS", grants), ("WORKSPACE", WS), ("LABELS", labels)):
        monkeypatch.setenv("FLOWWEFT_PRIVATE_" + name, str(value))
    store = ParquetStore(root, WS, LocalAuthority())
    token = store.authority.issue(WS, OP, "commit")
    receipt = store.commit_partition(token, OP, DESC, SOURCE)
    assert {k: receipt[k] for k in CASES["commit"]} == CASES["commit"]
    before = snapshot(root)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.commit_partition(token, OP, DESC, SOURCE)
    assert snapshot(root) == before
    return ParquetStore(root, WS, LocalAuthority()), grants, labels


def grant(local, view="batch", *, workspace=WS, expired=False, **changes):
    store, grants, labels = local
    scope = {"view": view, "revision": 1, "offset": 0, "limit": 1,
             "batch_id": DESC["batch_id"] if view == "batch" else None,
             "window": CASES["window"] if view in ("review", "findings") else None}
    if view == "review":
        info = labels.stat()
        scope.update(label_binding=[info.st_dev, info.st_ino], label_revision=1, limit=2)
    kwargs = {"clock": lambda: 0} if expired else {}
    return api.issue(store.root, grants, workspace, scope | changes, labels=labels, **kwargs)


def rejected(request, expected="denied"):
    status, code = CASES["private_errors"][expected]
    assert invoke(request) == (status, {"schema_version": 1, "kind": "private-api-error",
        "status": "rejected", "error_code": code, "committed": False})


def read(token, kind):
    status, receipt = invoke({"grant": token})
    assert status == 200 and receipt["data_kind"] == kind
    assert receipt["workspace_id"] == WS and receipt["revision"] == 1
    assert receipt["committed"] is False and token not in json.dumps(receipt)
    rejected({"grant": token})
    return receipt


def test_single_use_grant_cannot_authorize_writes_or_wider_reads(local, monkeypatch):
    store, grants, labels = local
    token = grant(local)
    before = snapshot(store.root), snapshot(grants)
    rejected({})
    for extra in CASES["request_overrides"]:
        rejected({"grant": token, **extra})
    with monkeypatch.context() as env:
        env.delenv("FLOWWEFT_PRIVATE_GRANTS")
        rejected({"grant": token}, "disabled")
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        store.commit_partition(token, OP, DESC, SOURCE)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        LabelService(store, labels).record(token, OP, {
            "flow_id": CASES["evaluation"][0]["flow_id"], "classification": "benign", "previous_label_id": None})
    assert (snapshot(store.root), snapshot(grants)) == before
    assert not list(labels.iterdir())
    receipt = read(token, "observed-batch-metadata")
    assert [r["batch_id"] for r in receipt["items"]] == [DESC["batch_id"]]
    assert not (grants / api.GRANT_FILE).exists() and snapshot(store.root) == before[0]


@pytest.mark.parametrize("case", ["expired", "revoked", "wrong_manifest_owner", "missing_object", "stale"])
def test_private_rejections_never_return_partial_data(local, monkeypatch, case):
    store, grants, _ = local
    before = snapshot(store.root)
    workspace = OTHER if case == "wrong_manifest_owner" else WS
    monkeypatch.setenv("FLOWWEFT_PRIVATE_WORKSPACE", workspace)
    token = grant(local, workspace=workspace, expired=case == "expired",
                  batch_id=CASES["other_batch"] if case == "missing_object" else DESC["batch_id"],
                  revision=2 if case == "stale" else 1)
    if case == "revoked":
        api.revoke(store.root, grants, WS)
    rejected({"grant": token}, case if case in ("missing_object", "stale") else "denied")
    rejected({"grant": token})
    assert snapshot(store.root) == before


def test_read_requires_private_grant_directory(local):
    store, grants, _ = local
    token = grant(local, "summary")
    before = snapshot(store.root), snapshot(grants)
    grants.chmod(0o750)
    try:
        rejected({"grant": token}, "unsafe")
        assert (snapshot(store.root), snapshot(grants)) == before
    finally:
        grants.chmod(0o700)
    assert read(token, "observed-summary")["items"] == [CASES["summary"]]
    assert snapshot(store.root) == before[0]


def test_review_separates_measurement_inference_and_analyst_identity(local):
    store, _, labels = local
    before = snapshot(store.root)
    expected = CASES["evaluation"]
    summary = read(grant(local, "summary"), "observed-summary")
    assert summary["items"] == [CASES["summary"]] and "inference_sha256" not in summary
    inference = read(grant(local, "findings"), "statistical-inference")
    assert inference["evaluated_count"] == 2 and inference["total"] == 1
    finding, = inference["items"]
    assert finding["flow_id"] == expected[1]["flow_id"]
    assert finding["observed_measurement"] == expected[1]["orig_bytes"]
    assert "not a confirmed attack" in finding["explanation"]
    event = LabelService(store, labels).record(store.authority.issue(WS, OP, "label-write"), OP, {
        "flow_id": expected[0]["flow_id"], "classification": expected[0]["classification"],
        "previous_label_id": None})
    assert event["label_revision"] == 1 and event["observations_committed"] is False
    label_state = snapshot(labels)
    review = read(grant(local, "review"), "flow-review")
    assert review["inference_sha256"] == inference["inference_sha256"]
    assert "analyst_uid" not in json.dumps(review) and "source_base64" not in json.dumps(review)
    for item, row in zip(review["items"], expected, strict=True):
        observed = item["observed"]
        assert (observed["flow_id"], observed["orig_bytes"]) == (row["flow_id"], row["orig_bytes"])
        assert not {"classification", "analyst_label", "inference_id", "inference"} & observed.keys()
        assert item["inference_status"] == row["inference_status"]
        assert (item["analyst_label"] or {}).get("classification") == row["classification"]
    assert [item["inference"] for item in review["items"]] == [None, finding]
    assert snapshot(store.root) == before and snapshot(labels) == label_state


def test_private_report_requires_its_own_permission_and_verified_export(local):
    store, _, _ = local
    before = snapshot(store.root)
    read_token = grant(local, "summary")
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        bundle.build_report(store, read_token, window=CASES["window"])
    token = store.authority.issue(WS, bundle.REPORT_SCOPE, "report-build")
    report = bundle.build_report(store, token, window=CASES["window"])
    key = bytes(range(32))
    with pytest.raises(StorageError) as error:
        redact.export_private(canonical(report), b"synthetic", WS, key, now=1)
    assert error.value.code == CASES["privacy"]["unsigned"]
    with pytest.raises(StorageError) as error:
        redact.Pseudonymizer(key[:-1], WS)
    assert error.value.code == CASES["privacy"]["short_key"]
    summary = read(read_token, "observed-summary")
    assert summary["items"] == [CASES["summary"]]
    assert all(field not in json.dumps(summary) for field in ("source_base64", "src_ip", "dst_ip", "flow_id"))
    assert snapshot(store.root) == before
