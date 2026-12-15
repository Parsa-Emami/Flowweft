from __future__ import annotations

import asyncio
import fcntl
import os
import json
from pathlib import Path

import pytest

from flowweft.http.app import app
from flowweft.storage.browser_demo import GRANT, OPERATION, WORKSPACE, issue, revoke
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError


@pytest.fixture
def roots(tmp_path, monkeypatch):
    root, grants = tmp_path / "store", tmp_path / "grants"
    root.mkdir(mode=0o700)
    grants.mkdir(mode=0o700)
    monkeypatch.setenv("FLOWWEFT_DEMO_ROOT", str(root))
    monkeypatch.setenv("FLOWWEFT_DEMO_GRANTS", str(grants))
    return root, grants


def invoke(value, *, origin=b"http://127.0.0.1", query=b"", raw=None):
    messages = []
    parts = [json.dumps(value).encode() if raw is None else raw]
    async def receive():
        if parts:
            return {"type": "http.request", "body": parts.pop(), "more_body": False}
        await asyncio.sleep(3600)
    async def send(message):
        messages.append(message)
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
             "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": "/api/v1/storage/demo/commit", "raw_path": b"/api/v1/storage/demo/commit",
             "query_string": query, "headers": [(b"host", b"127.0.0.1"),
                 (b"content-type", b"application/json"), (b"origin", origin)],
             "client": ("127.0.0.1", 41000), "server": ("127.0.0.1", 4174)}
    asyncio.run(app(scope, receive, send))
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    result = json.loads(b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body"))
    return status, result


def test_default_disabled_and_no_storage_side_effect(roots, monkeypatch):
    root, grants = roots
    token = issue(root, grants)
    monkeypatch.delenv("FLOWWEFT_DEMO_ROOT")
    assert invoke({"grant": token})[0] == 503
    assert not list(root.iterdir())
    assert (grants / GRANT).exists()


def test_actual_authorized_write_replay_and_redaction(roots):
    root, grants = roots
    token = issue(root, grants)
    assert token not in (grants / GRANT).read_text()
    status, receipt = invoke({"grant": token})
    assert status == 200 and receipt["status"] == "committed" and receipt["revision"] == 1
    assert token not in json.dumps(receipt)
    assert not (grants / GRANT).exists()
    assert invoke({"grant": token})[0] == 403
    fresh = issue(root, grants)
    assert invoke({"grant": fresh})[1]["status"] == "replayed"
    auth = LocalAuthority()
    assert MetadataStore(root, WORKSPACE, auth).recover(auth.issue(WORKSPACE, "recover", "recover"))["revision"] == 1


@pytest.mark.parametrize("value,origin,query", [
    ({"grant": "a"*64}, b"http://127.0.0.1", b""),
    ({"grant": "valid", "path": "../other"}, b"http://127.0.0.1", b""),
    ({"grant": "valid", "workspace_id": "other"}, b"http://127.0.0.1", b""),
    ({"grant": "valid", "operation_id": "other"}, b"http://127.0.0.1", b""),
    ({"grant": "valid"}, b"https://other.invalid", b""),
    ({"grant": "valid"}, b"http://127.0.0.1", b"path=../other"),
])
def test_wrong_identity_scope_origin_and_path(roots, value, origin, query):
    root, grants = roots
    token = issue(root, grants)
    if value["grant"] == "valid":
        value = {**value, "grant": token}
    assert invoke(value, origin=origin, query=query)[0] == 403
    assert not list(root.iterdir())
    assert (grants / GRANT).exists()


def test_expiry_revocation_and_wrong_store(roots, monkeypatch, tmp_path):
    root, grants = roots
    expired = issue(root, grants, clock=lambda: 0)
    assert invoke({"grant": expired})[0] == 403
    revoke(grants)
    token = issue(root, grants)
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    monkeypatch.setenv("FLOWWEFT_DEMO_ROOT", str(other))
    assert invoke({"grant": token})[0] == 403
    monkeypatch.setenv("FLOWWEFT_DEMO_ROOT", str(root))
    revoke(grants)
    assert invoke({"grant": token})[0] == 403
    assert not list(root.iterdir()) and not list(other.iterdir())


def test_private_grant_provider_and_size(roots):
    root, grants = roots
    token = issue(root, grants)
    with pytest.raises(StorageError, match="GRANT_ALREADY_EXISTS"):
        issue(root, grants)
    assert invoke({}, raw=b"x"*257)[0] == 413
    (grants / GRANT).chmod(0o644)
    assert invoke({"grant": token})[0] == 403
    assert not list(root.iterdir())
    (grants / GRANT).chmod(0o600)
    revoke(grants)
    external = root.parent / "external"
    external.write_text("do not touch")
    (grants / GRANT).symlink_to(external)
    assert invoke({"grant": token})[0] >= 400
    assert external.read_text() == "do not touch" and not list(root.iterdir())

def test_grant_contention_returns_busy_without_consuming(roots):
    root, grants = roots
    token = issue(root, grants)
    fd = os.open(grants, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        status, result = invoke({"grant": token})
        assert status == 409 and result["error_code"] == "STORAGE_BUSY"
        assert (grants / GRANT).exists() and not list(root.iterdir())
    finally:
        os.close(fd)
    assert invoke({"grant": token})[0] == 200
