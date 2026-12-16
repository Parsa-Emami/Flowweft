from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowweft.http import api
from flowweft.labels.service import LabelService
from flowweft.storage.metadata import StorageError, canonical
from test_api import invoke
from test_baseline import provision, put, detect, WS, WINDOW

@pytest.fixture
def setup(tmp_path, monkeypatch):
    storage=provision(tmp_path)
    put(storage)
    grants=tmp_path/"grants"; grants.mkdir(mode=0o700)
    labels=tmp_path/"labels"; labels.mkdir(mode=0o700)
    for key,value in {"ROOT":storage[0],"GRANTS":grants,"WORKSPACE":WS,"LABELS":labels}.items():
        monkeypatch.setenv("FLOWWEFT_PRIVATE_"+key,str(value))
    return storage,grants,labels

def scope(setup, **kw):
    return {"view":"review","revision":1,"batch_id":None,"offset":0,"limit":50,"window":WINDOW,
            "label_revision":0,"label_binding":list(api._directory(setup[2])),**kw}

def grant(setup, **kw):
    return api.issue(setup[0][0],setup[1],WS,scope(setup,**kw),labels=setup[2])

def label(setup, flow, operation="review-label", classification="confirmed_attack"):
    storage,_,labels=setup
    return LabelService(storage[2],labels).record(storage[1].issue(WS,operation,"label-write"),operation,
        {"flow_id":flow,"classification":classification,"previous_label_id":None})

def test_real_independent_inference_and_analyst_label(setup):
    storage,_,labels=setup
    before=(storage[0]/"manifest.json").read_bytes()
    inference=detect(storage)
    first=invoke({"grant":grant(setup)})[1]
    normal=next(x for x in first["items"] if x["inference_status"]=="no-statistical-finding")
    label(setup,normal["observed"]["flow_id"])
    status,result=invoke({"grant":grant(setup,label_revision=1)})
    assert status==200 and result["data_kind"]=="flow-review" and result["total"]==3
    assert result["inference_sha256"]==inference["inference_sha256"]
    assert sum(x["inference_status"]=="statistical-anomaly" for x in result["items"])==2
    confirmed=[x for x in result["items"] if x["analyst_label"]]
    assert len(confirmed)==1 and confirmed[0]["analyst_label"]["classification"]=="confirmed_attack"
    assert confirmed[0]["inference"] is None and confirmed[0]["inference_status"]=="no-statistical-finding"
    for row in result["items"]:
        assert "classification" not in row["observed"] and "inference_id" not in row["observed"]
        if row["inference"]:
            assert row["analyst_label"] is None
            assert row["finding_source"]==inference["lineage"]["finding_sources"][row["observed"]["flow_id"]]
    assert (storage[0]/"manifest.json").read_bytes()==before

def test_grant_exact_label_revision_and_page(setup):
    initial=invoke({"grant":grant(setup,limit=1)})[1]
    assert initial["next_offset"]==1 and len(initial["items"])==1
    second=invoke({"grant":grant(setup,limit=1,offset=1)})[1]
    assert second["items"]!=initial["items"] and second["inference_sha256"]==initial["inference_sha256"]
    stale=grant(setup)
    label(setup,initial["items"][0]["observed"]["flow_id"])
    assert invoke({"grant":stale})[1]["error_code"]=="API_STALE_REVISION"
    assert invoke({"grant":stale})[0]==403

def test_wrong_label_root_and_missing_configuration(setup,monkeypatch,tmp_path):
    token=grant(setup)
    other=tmp_path/"other"; other.mkdir(mode=0o700)
    monkeypatch.setenv("FLOWWEFT_PRIVATE_LABELS",str(other))
    assert invoke({"grant":token})[0]==403
    monkeypatch.delenv("FLOWWEFT_PRIVATE_LABELS")
    assert invoke({"grant":grant(setup)})[0]==503

def test_scope_cannot_be_expanded_and_old_grant_no_labels(setup):
    token=grant(setup)
    assert invoke({"grant":token,"label_revision":1})[0]==403
    assert invoke({"grant":token})[0]==200
    s={"view":"findings","revision":1,"batch_id":None,"offset":0,"limit":1,"window":WINDOW}
    token=api.issue(setup[0][0],setup[1],WS,s)
    result=invoke({"grant":token})[1]
    assert result["data_kind"]=="statistical-inference" and "label_revision" not in result

@pytest.mark.parametrize("history,evaluation,expected", [([100]*4,[500],"BASELINE_INSUFFICIENT_HISTORY"),([100]*5,[],"BASELINE_NO_EVALUATION")])
def test_missing_history_or_evaluation_explicit(tmp_path,monkeypatch,history,evaluation,expected):
    storage=provision(tmp_path)
    put(storage,history=history,evaluation=evaluation,future=[])
    grants=tmp_path/"grants"; grants.mkdir(mode=0o700)
    labels=tmp_path/"labels"; labels.mkdir(mode=0o700)
    for k,v in {"ROOT":storage[0],"GRANTS":grants,"WORKSPACE":WS,"LABELS":labels}.items():
        monkeypatch.setenv("FLOWWEFT_PRIVATE_"+k,str(v))
    setup=storage,grants,labels
    status,out=invoke({"grant":grant(setup)})
    assert status==200 and out["evaluation_status"]==expected and out["inference_sha256"] is None
    assert all(x["inference_status"]=="not-evaluated" for x in out["items"])

def test_provider_failure_and_corrupt_label_no_partial_success(setup,monkeypatch):
    storage,_,labels=setup
    out=invoke({"grant":grant(setup)})[1]
    label(setup,out["items"][0]["observed"]["flow_id"])
    journal=labels/"labels.json"; original=journal.read_bytes()
    state=json.loads(original); state["events"][0]["request"]["classification"]="benign"
    journal.write_bytes(canonical(state))
    assert invoke({"grant":grant(setup,label_revision=1)})[1]["error_code"]=="LABEL_JOURNAL_CORRUPT"
    journal.write_bytes(original)
    from flowweft.analytics import query
    def unavailable():
        raise StorageError("PARTITION_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(query,"_provider",unavailable)
    assert invoke({"grant":grant(setup,label_revision=1)})[0]==503
