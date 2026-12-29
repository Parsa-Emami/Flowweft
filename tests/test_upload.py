from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import threading
from time import monotonic

import pytest

from flowweft.http.app import app
from flowweft.http import upload as engine
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
EXPECTED = json.loads((FIXTURES / "C08/upload-cases.json").read_text())
CSV = (FIXTURES / "C01/flows.csv").read_bytes()
ZEEK = (FIXTURES / "C01/conn.log").read_bytes()
DESCRIPTOR = json.loads((FIXTURES / "C04/positive.json").read_text())


def descriptor(source, **updates):
    return {**DESCRIPTOR, "source_bytes": len(source),
            "input_digest_sha256": hashlib.sha256(source).hexdigest(), **updates}


def header(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


def invoke(source, value=None, *, chunks=None, disconnect=False, extra=None,
           query=b"", encoded=None, route="/api/v1/import/upload"):
    value = descriptor(source) if value is None else value
    messages = []
    parts = list(chunks if chunks is not None else [source])
    headers = [(b"host", b"127.0.0.1"), (b"content-type", b"application/octet-stream"),
               (b"x-flowweft-descriptor", (encoded if encoded is not None else header(value)).encode())]
    headers.extend(extra or [])
    async def receive():
        if parts:
            body = parts.pop(0)
            return {"type": "http.request", "body": body, "more_body": bool(parts) or disconnect}
        if disconnect:
            return {"type": "http.disconnect"}
        await asyncio.sleep(3600)
    async def send(message):
        messages.append(message)
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
             "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": route, "raw_path": route.encode(),
             "query_string": query, "headers": headers,
             "client": ("127.0.0.1", 40000), "server": ("127.0.0.1", 4174)}
    asyncio.run(app(scope, receive, send))
    start = next(item for item in messages if item["type"] == "http.response.start")
    payload = json.loads(b"".join(item.get("body", b"") for item in messages
                                  if item["type"] == "http.response.body"))
    return start["status"], payload


def test_actual_chunked_csv_and_zeek_receipts():
    for raw, fmt in [(CSV, "csv-flow"), (ZEEK, "zeek-conn-log")]:
        status, result = invoke(raw, descriptor(raw, source_format=fmt),
                                chunks=[raw[i:i+7] for i in range(0, len(raw), 7)])
        assert status == 200, result
        assert result["row_count"] == EXPECTED["expected"]["rows"]
        assert result["source_bytes"] == len(raw)
        assert result["input_digest_sha256"] == hashlib.sha256(raw).hexdigest()
        assert result["status"] == "received_verified"
        assert result["committed"] is result["retained"] is False


@pytest.mark.parametrize("updates,code", [
    ({"schema_version": 2}, "UNSUPPORTED_SCHEMA_VERSION"),
    ({"source_bytes": len(CSV)+1}, "INCOMPLETE_UPLOAD"),
    ({"source_bytes": len(CSV)-1}, "SOURCE_SIZE_MISMATCH"),
    ({"input_digest_sha256": "0"*64}, "SOURCE_DIGEST_MISMATCH"),
    ({"row_count": 4}, "ROW_COUNT_MISMATCH"),
    ({"row_count": 2}, "ROW_COUNT_MISMATCH"),
    ({"path": "../private"}, "INVALID_CONTRACT"),
])
def test_descriptor_and_integrity_fail_closed(updates, code):
    status, result = invoke(CSV, descriptor(CSV, **updates))
    assert status >= 400
    assert result["error_code"] == code
    assert result["committed"] is result["retained"] is False


@pytest.mark.parametrize("raw", [CSV[:-1], CSV.replace(b"tcp,ssl", b"tcp,ssl,extra"),
                                b"\xff\n", CSV + b'a,"broken\n'])
def test_malformed_source_rejected(raw):
    status, result = invoke(raw)
    assert status == 422
    assert result["error_code"] == "MALFORMED_SOURCE_SCHEMA"


def test_zeek_requires_complete_close():
    raw = ZEEK[:ZEEK.index(b"#close")]
    status, result = invoke(raw, descriptor(raw, source_format="zeek-conn-log"))
    assert status == 422
    assert result["error_code"] == "INCOMPLETE_UPLOAD"


def test_oversized_and_unsafe_http_metadata():
    status, result = invoke(CSV, extra=[(b"content-length", str(engine.MAX_UPLOAD_BYTES+1).encode())])
    assert (status, result["error_code"]) == (413, "SIZE_LIMIT_EXCEEDED")
    for extra, query, encoded, code in [
        ([(b"content-disposition", b'attachment; filename="../../secret"')], b"", None, "INVALID_UPLOAD_REQUEST"),
        ([], b"path=../secret", None, "INVALID_UPLOAD_REQUEST"),
        ([], b"", "../secret", "INVALID_UPLOAD_DESCRIPTOR"),
        ([(b"origin", b"https://untrusted.invalid")], b"", None, "INVALID_ORIGIN"),
    ]:
        status, result = invoke(CSV, extra=extra, query=query, encoded=encoded)
        assert status >= 400
        assert result["error_code"] == code


def test_real_tempfile_cleanup_disconnect_and_retry(monkeypatch, tmp_path):
    opened = []
    original = tempfile.TemporaryFile
    def track(*args, **kwargs):
        handle = original(*args, dir=tmp_path, **kwargs)
        opened.append(handle)
        return handle
    monkeypatch.setattr(engine.tempfile, "TemporaryFile", track)
    status, result = invoke(CSV, descriptor(CSV), chunks=[CSV[:20]], disconnect=True)
    assert (status, result["error_code"]) == (408, "CANCELLED")
    assert opened and all(item.closed for item in opened)
    assert list(tmp_path.iterdir()) == []
    assert invoke(CSV)[0] == 200
    assert all(item.closed for item in opened)
    assert list(tmp_path.iterdir()) == []


def test_interrupted_upload_keeps_authoritative_data_unchanged(tmp_path):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    batch, result, source = synthetic_batch()
    workspace = batch["workspace_id"]
    auth = LocalAuthority()
    store = MetadataStore(root, workspace, auth)
    store.commit(auth.issue(workspace, "op-c08", "commit"), "op-c08", batch, result, source)
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    assert invoke(CSV, descriptor(CSV), chunks=[CSV[:20]], disconnect=True)[0] == 408
    assert invoke(CSV)[1]["committed"] is False
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before
    assert store.recover(auth.issue(workspace, "recover", "recover"))["revision"] == 1


def test_packet_shape_and_inference_not_accepted_as_mapping():
    raw = b"frame.number,frame.len\n1,60\n"
    status, result = invoke(raw, descriptor(raw, row_count=1))
    assert (status, result["error_code"]) == (422, "PACKET_FLOW_MISMATCH")
    bad = descriptor(CSV, mapping={**DESCRIPTOR["mapping"], "attack": "service"})
    assert invoke(CSV, bad)[1]["error_code"] == "FLOW_SCHEMA_MAPPING_REQUIRED"


def test_busy_admission_does_not_open_tempfile(monkeypatch):
    monkeypatch.setattr(engine, "_active", engine.MAX_ACTIVE_UPLOADS)
    status, result = invoke(CSV)
    assert (status, result["error_code"]) == (429, "UPLOAD_BUSY")


@pytest.mark.parametrize("cancel", [False, True])
def test_staged_inspection_yields_to_loop_and_joins_on_cancel(monkeypatch, cancel):
    async def scenario():
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        resume = threading.Event()
        finished = threading.Event()
        real_inspect = engine.inspect_staged

        def paused(stream, batch, budget, preview):
            try:
                loop.call_soon_threadsafe(entered.set)
                assert resume.wait(5)
                assert not stream.closed
                return real_inspect(stream, batch, budget, preview)
            finally:
                finished.set()

        monkeypatch.setattr(engine, "inspect_staged", paused)
        with tempfile.TemporaryFile(mode="w+b") as staged:
            staged.write(CSV)
            staged.flush()
            pending = asyncio.create_task(
                engine._inspect_upload(staged, descriptor(CSV), monotonic() + 12, None, False))
            try:
                await asyncio.wait_for(entered.wait(), 5)
                assert not pending.done() and not finished.is_set()
                if cancel:
                    pending.cancel()
                    await asyncio.sleep(0)
                    assert not pending.done()
            finally:
                resume.set()
            if cancel:
                with pytest.raises(asyncio.CancelledError):
                    await pending
            else:
                assert await pending == (3, None)
            assert finished.is_set()

    asyncio.run(scenario())
