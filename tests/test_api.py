from __future__ import annotations

import asyncio
import json
from pathlib import Path
import subprocess
import sys

import pytest

from flowweft.http.app import app
from flowweft.http import api
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, StorageError
from flowweft.storage.parquet import ParquetStore
from test_baseline import provision, put, WS, WINDOW, DESC


@pytest.fixture
def setup(tmp_path, monkeypatch):
    storage = provision(tmp_path)
    put(storage)
    grants = tmp_path / "grants"
    grants.mkdir(mode=0o700)
    monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT", str(storage[0]))
    monkeypatch.setenv("FLOWWEFT_PRIVATE_GRANTS", str(grants))
    monkeypatch.setenv("FLOWWEFT_PRIVATE_WORKSPACE", WS)
    return storage, grants


def scope(view="batches", **kw):
    return {"view": view, "revision": 1, "batch_id": DESC["batch_id"] if view == "batch" else None,
            "offset": 0, "limit": 1, "window": WINDOW if view == "findings" else None, **kw}


def grant(setup, value=None, **kw):
    return api.issue(setup[0][0], setup[1], WS, value or scope(), **kw)


def invoke(value, *, origin=b"http://127.0.0.1", query=b"", raw=None):
    messages = []
    parts = [json.dumps(value).encode() if raw is None else raw]
    async def receive():
        if parts:
            return {"type":"http.request","body":parts.pop(),"more_body":False}
        await asyncio.sleep(3600)
    async def send(message):
        messages.append(message)
    path = "/api/v1/private/read"
    asgi = {"type":"http","asgi":{"version":"3.0","spec_version":"2.3"},"http_version":"1.1",
            "method":"POST","scheme":"http","path":path,"raw_path":path.encode(),
            "query_string":query,"headers":[(b"host",b"127.0.0.1"),(b"content-type",b"application/json"),(b"origin",origin)],
            "client":("127.0.0.1",41000),"server":("127.0.0.1",4174)}
    asyncio.run(app(asgi,receive,send))
    start = next(m for m in messages if m["type"]=="http.response.start")
    assert (b"cache-control",b"no-store") in start["headers"]
    body = json.loads(b"".join(m.get("body",b"") for m in messages if m["type"]=="http.response.body"))
    return start["status"],body


def ask(setup, value=None):
    token=grant(setup,value)
    status,body=invoke({"grant":token})
    assert token not in json.dumps(body)
    return status,body


def test_real_batch_and_summary_and_no_mutation(setup):
    root=setup[0][0]
    before=(root/"manifest.json").read_bytes()
    status,body=ask(setup,scope("batch"))
    assert status==200 and body["data_kind"]=="observed-batch-metadata"
    assert body["items"][0]["batch_id"]==DESC["batch_id"] and body["total"]==1
    status,body=ask(setup,scope("summary"))
    assert status==200 and body["data_kind"]=="observed-summary"
    assert body["items"][0]["flow_count"]==9 and not body["committed"]
    assert (root/"manifest.json").read_bytes()==before


def test_revision_bound_pagination_and_object_scope(setup):
    storage,_=setup
    desc,_,raw=synthetic_batch()
    desc={**desc,"batch_id":"second"}
    storage[2].commit_partition(storage[1].issue(WS,"second","commit"),"second",desc,raw)
    a=ask(setup,scope(revision=2))[1]
    b=ask(setup,scope(revision=2,offset=a["next_offset"]))[1]
    assert a["total"]==b["total"]==2 and a["items"][0]["batch_id"]!=b["items"][0]["batch_id"]
    assert b["next_offset"] is None
    code,body=ask(setup,scope("batch",revision=2,batch_id="second"))
    assert code==200 and body["items"][0]["batch_id"]=="second"
    assert ask(setup,scope("batch",revision=2,batch_id="missing"))[0]==404
    assert ask(setup,scope(revision=2,offset=3))[1]["error_code"]=="API_PAGE_OUT_OF_RANGE"
    assert ask(setup,scope(revision=1))[0]==409


def test_findings_page_separate_from_observed(setup):
    status,a=ask(setup,scope("findings"))
    assert status==200 and a["data_kind"]=="statistical-inference" and a["total"]==2
    assert a["items"][0]["kind"]=="statistical-anomaly" and a["next_offset"]==1
    assert list(a["finding_sources"])==[a["items"][0]["flow_id"]]
    status,b=ask(setup,scope("findings",offset=1))
    assert status==200 and b["next_offset"] is None
    assert a["inference_sha256"]==b["inference_sha256"] and a["items"]!=b["items"]


@pytest.mark.parametrize("extra", [{"sql":"SELECT 1"},{"path":"../private"},{"workspace_id":"other"},
                                  {"batch_id":"other"},{"offset":1},{"view":"summary"}])
def test_request_cannot_expand_grant(setup,extra):
    token=grant(setup,scope("batch"))
    assert invoke({"grant":token,**extra})[0]==403
    assert invoke({"grant":token})[0]==200
    assert invoke({"grant":token})[0]==403


@pytest.mark.parametrize("change", [{"view":"raw-sql"},{"limit":51},{"offset":-1},{"revision":True},
                                      {"batch_id":"../file"},{"window":{}}])
def test_invalid_scope_not_issued(setup,change):
    with pytest.raises(StorageError,match="API_INVALID_SCOPE"):
        grant(setup,scope(**change))
    assert not (setup[1]/api.GRANT_FILE).exists()


def test_disabled_wrong_workspace_expiry_and_revocation(setup,monkeypatch):
    token=grant(setup)
    assert token not in (setup[1]/api.GRANT_FILE).read_text()
    monkeypatch.delenv("FLOWWEFT_PRIVATE_ROOT")
    assert invoke({"grant":token})[0]==503
    monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT",str(setup[0][0]))
    monkeypatch.setenv("FLOWWEFT_PRIVATE_WORKSPACE","other")
    assert invoke({"grant":token})[0]==403
    monkeypatch.setenv("FLOWWEFT_PRIVATE_WORKSPACE",WS)
    api.revoke(setup[0][0],setup[1],WS)
    assert invoke({"grant":token})[0]==403
    expired=grant(setup,clock=lambda:0)
    assert invoke({"grant":expired})[0]==403


def test_origin_query_size_and_replay(setup):
    token=grant(setup)
    assert invoke({"grant":token},origin=b"http://evil.invalid")[0]==403
    assert invoke({"grant":token},query=b"path=x")[0]==403
    assert invoke({},raw=b"x"*257)[0]==413
    assert invoke({"grant":"0"*64})[0]==403
    assert invoke({"grant":token})[0]==200
    assert invoke({"grant":token})[0]==403


def test_wrong_root_and_grant_permissions(setup,monkeypatch,tmp_path):
    token=grant(setup)
    other=tmp_path/"other"
    other.mkdir(mode=0o700)
    monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT",str(other))
    assert invoke({"grant":token})[0]==403
    monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT",str(setup[0][0]))
    path=setup[1]/api.GRANT_FILE
    path.chmod(0o644)
    assert invoke({"grant":token})[0]==403
    path.chmod(0o600)
    assert invoke({"grant":token})[0]==200
    assert not list(other.iterdir())


def test_missing_and_corrupt_observations_explicit_error(setup,monkeypatch,tmp_path):
    empty=tmp_path/"empty"
    empty.mkdir(mode=0o700)
    monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT",str(empty))
    token=api.issue(empty,setup[1],WS,scope())
    assert invoke({"grant":token})[1]["error_code"]=="QUERY_NO_PARTITIONS"
    monkeypatch.setenv("FLOWWEFT_PRIVATE_ROOT",str(setup[0][0]))
    state=json.loads((setup[0][0]/"manifest.json").read_bytes())
    key=next(iter(state["operations"].values()))["partition_sha256"]
    (setup[0][0]/("blob-"+key)).unlink()
    assert ask(setup,scope("summary"))[1]["error_code"]=="STORAGE_CORRUPT"


def test_provider_unavailable_and_no_placeholder(setup,monkeypatch):
    from flowweft.analytics import query
    def missing():
        raise StorageError("QUERY_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(query,"_duckdb",missing)
    assert ask(setup,scope("summary"))[0]==503


def test_fresh_process_grant_and_durable_consumption(setup):
    args=[sys.executable,"-m","flowweft.http.api","grant","--store",str(setup[0][0]),
          "--grants",str(setup[1]),"--workspace",WS,"--view","batch","--revision","1","--batch",DESC["batch_id"]]
    token=subprocess.run(args,check=True,capture_output=True,text=True,timeout=20).stdout.strip()
    first=invoke({"grant":token})
    assert first[0]==200
    assert invoke({"grant":token})[0]==403
    # A grant can be issued without loading the installed HTTP stack.
    isolated = [sys.executable, "-S", *args[1:]]
    fresh = subprocess.run(isolated, check=True, capture_output=True, text=True, timeout=20).stdout.strip()
    assert invoke({"grant": fresh}) == first
