from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from flowweft.contracts import Budget, ContractError, canonical_flow_id
from flowweft.core import identity
from flowweft.core.identity import FlowIndex, IdentityError, stable_flow_id, observation_facts
from flowweft.http.app import app
from flowweft.http.upload import UploadError
from flowweft.importers.identity_batch import build_batch, read_private_input
from flowweft.importers.schema import SchemaError
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
EXPECTED = json.loads((FIXTURES / "C10/cases.json").read_text())["expected"]
DESC = json.loads((FIXTURES / "C04/positive.json").read_text())
CSV = (FIXTURES / "C01/flows.csv").read_bytes()
ZEEK = (FIXTURES / "C01/conn.log").read_bytes()
REORDERED = (FIXTURES / "C01/reordered-duplicate.csv").read_bytes()


def descriptor(source, **changes):
    return {**DESC, "source_bytes": len(source), "input_digest_sha256": hashlib.sha256(source).hexdigest(),
            **changes}


def batch(source=CSV, **changes):
    desc = descriptor(source, **changes)
    return desc, build_batch(source, desc), source


def ids(result):
    return sorted(row["flow_id"] for row in result["observations"])


def test_frozen_ids_csv_zeek_and_reordered():
    for source, config in [(CSV, {}), (ZEEK, {"source_format": "zeek-conn-log"}),
                           (REORDERED, {"row_count": 4})]:
        _, result, _ = batch(source, **config)
        assert ids(result) == sorted(EXPECTED["ids"])
        assert result["accepted_row_count"] == 3
        assert result["duplicate_row_count"] == (1 if source == REORDERED else 0)
        assert result["quarantined_row_count"] == 0
        for row in result["observations"]:
            assert canonical_flow_id(row) == stable_flow_id(observation_facts(row))


def test_invalid_row_keeps_reason_not_observation():
    source = (FIXTURES / "C01/invalid-row.csv").read_bytes()
    _, result, _ = batch(source, row_count=1)
    assert result["accepted_row_count"] == 0
    assert result["quarantined_row_count"] == 1
    assert result["quarantine"][0]["reason_code"] == "INVALID_DURATION"


def test_same_identity_different_measurement_fails_entire_batch():
    lines = CSV.splitlines(keepends=True)
    raw = lines[0] + lines[1] + lines[1].replace(b",512,2048,", b",513,2048,")
    with pytest.raises(IdentityError, match="FLOW_FACT_CONFLICT"):
        batch(raw, row_count=2)


def test_collision_fail_closed(monkeypatch):
    _, result, _ = batch()
    a, b = map(observation_facts, result["observations"][:2])
    monkeypatch.setattr(identity, "stable_flow_id", lambda _: "a"*64)
    index = FlowIndex()
    index.add(a)
    with pytest.raises(IdentityError, match="FLOW_ID_COLLISION"):
        index.add(b)
    assert index.count == 1


def test_forged_id_and_inference_and_limit():
    _, result, _ = batch()
    a, b = result["observations"][:2]
    index = FlowIndex(limit=1)
    with pytest.raises(IdentityError, match="FLOW_ID_MISMATCH"):
        index.add_observation({**a, "flow_id": "a"*64})
    with pytest.raises(IdentityError, match="INVALID_OBSERVED_FACT"):
        index.add_observation({**a, "attack": "true"})
    index.add_observation(a)
    assert index.add_observation(a)[1] is False
    with pytest.raises(IdentityError, match="IDENTITY_LIMIT_EXCEEDED"):
        index.add_observation(b)
    assert index.count == 1


def test_distinct_workspace_summary_after_restart_and_reordered_commit(tmp_path):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    desc, result, source = batch()
    ws = desc["workspace_id"]
    auth = LocalAuthority()
    store = MetadataStore(root, ws, auth)
    first = store.commit(auth.issue(ws, "op-a", "commit"), "op-a", desc, result, source)
    assert first["revision"] == 1
    new_auth = LocalAuthority()
    restarted = MetadataStore(root, ws, new_auth)
    replay = restarted.commit(new_auth.issue(ws, "op-a", "commit"), "op-a", desc, result, source)
    assert replay["status"] == "replayed" and replay["revision"] == 1
    desc2, result2, source2 = batch(REORDERED, row_count=4, batch_id="reordered")
    restarted.commit(new_auth.issue(ws, "op-b", "commit"), "op-b", desc2, result2, source2)
    summary = restarted.identity_summary(new_auth.issue(ws, "recover", "recover"))
    assert summary["unique_observations"] == 3
    assert summary["cross_batch_duplicates"] == 3
    assert summary["within_batch_duplicates"] == 1
    assert summary["revision"] == 2
    assert summary["flow_id_examples"] == sorted(EXPECTED["ids"])
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        restarted.identity_summary(new_auth.issue("other", "recover", "recover"))
    wrong = MetadataStore(root, "other", new_auth)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        wrong.identity_summary(new_auth.issue("other", "recover", "recover"))


def test_cross_batch_conflict_preserves_previous_commit(tmp_path):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    desc, result, source = batch()
    ws = desc["workspace_id"]
    auth = LocalAuthority()
    store = MetadataStore(root, ws, auth)
    store.commit(auth.issue(ws, "op-a", "commit"), "op-a", desc, result, source)
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    different = CSV.replace(b",512,2048,", b",513,2048,")
    desc2, result2, source2 = batch(different, batch_id="different")
    with pytest.raises(StorageError, match="FLOW_FACT_CONFLICT"):
        store.commit(auth.issue(ws, "op-b", "commit"), "op-b", desc2, result2, source2)
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before


def test_invalid_sources_mapping_and_cancellation():
    with pytest.raises(UploadError, match="SOURCE_DIGEST_MISMATCH"):
        build_batch(CSV, descriptor(CSV, input_digest_sha256="0"*64))
    with pytest.raises(ContractError, match="UNSUPPORTED_SCHEMA_VERSION"):
        build_batch(CSV, descriptor(CSV, schema_version=2))
    invalid = (FIXTURES / "C01/invalid-mapping.csv").read_bytes()
    with pytest.raises(SchemaError, match="FLOW_SCHEMA_MAPPING_REQUIRED"):
        batch(invalid, row_count=1)
    with pytest.raises(ContractError, match="CANCELLED"):
        build_batch(CSV, descriptor(CSV), Budget(deadline=10, clock=lambda: 0, cancelled=lambda: True))


def test_local_input_rejects_traversal_symlink_and_oversize(tmp_path):
    (tmp_path / "source.csv").write_bytes(CSV)
    (tmp_path / "link.csv").symlink_to(tmp_path / "source.csv")
    for name in ("../source.csv", "link.csv", "/source.csv"):
        with pytest.raises(UploadError, match="UNSAFE_SOURCE_PATH"):
            read_private_input(tmp_path, name, len(CSV))
    with pytest.raises(UploadError, match="SIZE_LIMIT_EXCEEDED"):
        read_private_input(tmp_path, "source.csv", len(CSV)-1)
    assert read_private_input(tmp_path, "source.csv", len(CSV)) == CSV


def test_actual_cli_commit_and_fresh_process_replay(tmp_path):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    source = tmp_path / "source.csv"
    source.write_bytes(CSV)
    (tmp_path / "descriptor.json").write_text(json.dumps(descriptor(CSV)))
    args = [sys.executable, "-m", "flowweft.importers.identity_batch"]
    common = ["--store", str(root), "--workspace", DESC["workspace_id"]]
    inputs = ["--input-root", str(tmp_path), "--source", source.name, "--descriptor", "descriptor.json"]
    def invoke(action, extra=()):
        proc = subprocess.run([*args, action, *common, *extra], capture_output=True,
                              text=True, timeout=20, check=True)
        return json.loads(proc.stdout)
    assert invoke("commit", inputs)["status"] == "committed"
    assert invoke("commit", inputs)["status"] == "replayed"
    assert invoke("summary")["unique_observations"] == 3
    assert invoke("summary")["revision"] == 1


def test_actual_asgi_identity_preview():
    raw = REORDERED
    desc = descriptor(raw, row_count=4)
    messages = []
    chunks = [raw[:31], raw[31:]]
    async def receive():
        if chunks:
            return {"type": "http.request", "body": chunks.pop(0), "more_body": bool(chunks)}
        await asyncio.sleep(3600)
    async def send(message):
        messages.append(message)
    encoded = base64.urlsafe_b64encode(json.dumps(desc).encode()).rstrip(b"=")
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
             "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": "/api/v1/import/identity", "raw_path": b"/api/v1/import/identity",
             "query_string": b"", "headers": [(b"host", b"127.0.0.1"),
                (b"content-type", b"application/octet-stream"), (b"x-flowweft-descriptor", encoded)],
             "client": ("127.0.0.1", 40000), "server": ("127.0.0.1", 4174)}
    asyncio.run(app(scope, receive, send))
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    result = json.loads(b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body"))
    assert status == 200, result
    assert result["unique_count"] == 3 and result["duplicate_count"] == 1
    assert result["flow_id_examples"] == sorted(EXPECTED["ids"])
    assert result["committed"] is result["retained"] is False
