# SPDX-License-Identifier: Apache-2.0
"""C29. Probe real local providers and a private committed store without recovering it."""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import pytest

from flowweft.http import api, app as engine
from flowweft.storage import metadata
from flowweft.storage.parquet import ParquetStore
from test_engine_runtime import asgi_get, parse_runtime_fixture

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/flowweft"
CASES = parse_runtime_fixture((FIXTURES / "C29/cases.json").read_text())
BATCH = CASES["batch"]
WS = BATCH["workspace_id"]
MARKER = CASES["sentinel"]
ROUTE = "/api/v1/readiness"


@pytest.fixture(autouse=True)
def preview(monkeypatch):
    for key in ("ROOT", "GRANTS", "WORKSPACE", "LABELS"):
        monkeypatch.delenv("FLOWWEFT_PRIVATE_" + key, raising=False)


@pytest.fixture
def configured(tmp_path, monkeypatch):
    root, grants = tmp_path / MARKER, tmp_path / "grants"
    root.mkdir(mode=0o700)
    grants.mkdir(mode=0o700)
    for name, value in (("ROOT", root), ("GRANTS", grants), ("WORKSPACE", WS)):
        monkeypatch.setenv("FLOWWEFT_PRIVATE_" + name, str(value))
    return ParquetStore(root, WS, metadata.LocalAuthority()), grants


@pytest.fixture
def committed(configured):
    store, grants = configured
    desc = json.loads((FIXTURES / BATCH["descriptor"]).read_bytes())
    source = (FIXTURES / BATCH["source"]).read_bytes()
    assert sha256(source).hexdigest() == BATCH["source_sha256"]
    token = store.authority.issue(WS, "c29-commit", "commit")
    receipt = store.commit_partition(token, "c29-commit", desc, source)
    assert receipt["status"] == "committed" and receipt["partition_rows"] == BATCH["rows"]
    return store, grants, store.root / ("blob-" + receipt["partition_id"])


def snapshot(*roots):
    return {p: (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes()) for root in roots for p in root.iterdir()}


def expected(name):
    case = CASES[name]
    return case["http_status"], {"schema_version": 1, "kind": "local-readiness", "engine": "ready",
                                 "providers": case["providers"], "storage": case["storage"]}


def probe(name):
    assert asgi_get(ROUTE, no_store=True) == expected(name)


def test_closed_schema_in_process_and_preview():
    docs = engine.app.openapi()
    route = docs["paths"][ROUTE]
    assert set(route) == {"get"}
    responses = route["get"]["responses"]
    for status in ("200", "503"):
        assert responses[status]["content"]["application/json"]["schema"]["$ref"].endswith("/ReadinessResponse")
    schema = docs["components"]["schemas"]["ReadinessResponse"]
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == set(expected("preview")[1])
    probe("preview")


@pytest.mark.parametrize("key,value", [("ROOT", ""), ("ROOT", "/absent"), ("GRANTS", "relative"), ("WORKSPACE", WS)])
def test_partial_configuration_is_unavailable(key, value, monkeypatch):
    monkeypatch.setenv("FLOWWEFT_PRIVATE_" + key, value)
    probe("storage_unavailable")


def test_no_initialization_or_lock_creation(configured):
    store, grants = configured
    probe("storage_unavailable")
    assert snapshot(store.root, grants) == {}
    with store._locked():
        pass
    before = snapshot(store.root, grants)
    probe("storage_unavailable")
    assert snapshot(store.root, grants) == before


def test_ready_without_consuming_grants_or_disclosing_observations(committed, caplog, capsys):
    store, grants, _ = committed
    scope = {"view": "summary", "revision": 1, "batch_id": None, "window": None, "offset": 0, "limit": 1}
    token = api.issue(store.root, grants, WS, scope)
    before = snapshot(store.root, grants)
    probe("ready")
    assert snapshot(store.root, grants) == before
    assert api.consume(store.root, grants, WS, token) == scope
    captured = capsys.readouterr()
    for private in (token, MARKER, WS, str(grants), BATCH["source_sha256"]):
        assert private not in caplog.text + captured.out + captured.err


@pytest.mark.parametrize("change", ["root_mode", "grants_mode", "alias", "nested", "symlink", "workspace",
                                    "missing_lock", "missing_manifest", "missing_partition", "private_mode"])
def test_unavailable_owner_or_storage_never_falls_back_to_preview(committed, monkeypatch, change):
    store, grants, partition = committed
    if change == "root_mode":
        store.root.chmod(0o755)
    elif change == "grants_mode":
        grants.chmod(0o755)
    elif change == "alias":
        monkeypatch.setenv("FLOWWEFT_PRIVATE_GRANTS", str(store.root))
    elif change == "nested":
        nested = grants / "nested"
        nested.mkdir(mode=0o700)
        monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT", str(nested))
    elif change == "symlink":
        link = store.root.parent / "linked"
        link.symlink_to(store.root, target_is_directory=True)
        monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT", str(link))
    elif change == "workspace":
        monkeypatch.setenv("FLOWWEFT_PRIVATE_WORKSPACE", "another-owner")
    elif change == "missing_lock":
        (store.root / metadata.LOCKFILE).unlink()
    elif change == "missing_manifest":
        (store.root / metadata.MANIFEST).unlink()
    elif change == "missing_partition":
        partition.unlink()
    else:
        partition.chmod(0o644)
    before = snapshot(store.root)
    probe("storage_unavailable")
    assert snapshot(store.root) == before


@pytest.mark.parametrize("orphan", ["stage-" + "e" * 32, "blob-" + "d" * 64])
def test_pending_recovery_remains_an_owner_operation(committed, orphan):
    store, grants, _ = committed
    staged = store.root / orphan
    staged.write_bytes(MARKER.encode())
    staged.chmod(0o600)
    before = snapshot(store.root, grants)
    probe("storage_unavailable")
    assert snapshot(store.root, grants) == before
    recovered = store.partition_summary(store.authority.issue(WS, "recover", "recover"))
    assert recovered["revision"] == 1 and not staged.exists()
    probe("ready")


def test_current_provider_failure_is_independent_of_healthy_storage(committed, monkeypatch):
    probe("ready")
    with monkeypatch.context() as patch:
        patch.setitem(sys.modules, "duckdb", None)
        probe("providers_unavailable")
        assert asgi_get("/healthz")[0] == 200
    probe("ready")


def test_preview_provider_mismatch_and_no_private_errors(monkeypatch, caplog, capsys):
    monkeypatch.setitem(engine.EXPECTED_PROVIDERS, "pyarrow", MARKER)
    probe("preview_unavailable")
    captured = capsys.readouterr()
    assert MARKER not in captured.out + captured.err + caplog.text


def test_concurrent_probes_and_busy_writer_fail_closed(committed):
    store, _, _ = committed
    with store._locked():
        probe("storage_unavailable")
    with engine.READINESS_LOCK:
        probe("both_unavailable")
    probe("ready")


def test_bounded_probe_expires_without_writing(committed, monkeypatch):
    store, _, _ = committed
    before = snapshot(store.root)
    clock = iter([0, 2])
    monkeypatch.setattr(metadata, "monotonic", lambda: next(clock))
    probe("storage_unavailable")
    assert snapshot(store.root) == before


def test_reject_request_configuration_before_probe(monkeypatch, caplog):
    monkeypatch.setattr(engine, "probe_providers", lambda: pytest.fail("unexpected probe"))
    for options in ({"query": f"workspace={MARKER}".encode()}, {"headers": ((b"content-length", b"3"),)},
                    {"headers": ((b"transfer-encoding", b"chunked"),)}):
        assert asgi_get(ROUTE, no_store=True, **options) == (400, {"detail": {"code": "INVALID_REQUEST"}})
    assert asgi_get(ROUTE, method="POST")[0] == 405
    assert asgi_get(ROUTE, host="invalid.example")[0] == 400
    assert MARKER not in caplog.text


def test_restart_detects_corruption_and_rechecks_owner_restored_bytes(committed):
    store, grants, partition = committed
    original = partition.read_bytes()
    probe("ready")
    command = ("import json,sys; sys.path.insert(0,'tests'); from test_engine_runtime import asgi_get; "
               "print(json.dumps(asgi_get('/api/v1/readiness', no_store=True)))")
    for contents, result in ((original[:-1] + bytes([original[-1] ^ 1]), "storage_unavailable"), (original, "ready")):
        partition.write_bytes(contents)
        before = snapshot(store.root, grants)
        run = subprocess.run([sys.executable, "-c", command], cwd=ROOT, capture_output=True,
                             text=True, timeout=15, check=True)
        assert tuple(json.loads(run.stdout)) == expected(result)
        assert not run.stderr and MARKER not in run.stdout
        assert snapshot(store.root, grants) == before
