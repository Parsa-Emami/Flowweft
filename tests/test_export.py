from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

import pytest

from flowweft.export import bundle as adapter
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore
from flowweft.storage.demo import synthetic_batch
from test_baseline import provision, put, WS, WINDOW

CASES = json.loads((Path(__file__).parent/"fixtures/flowweft/C22/cases.json").read_text())
NOW = 1_800_000_000


def keys():
    raw = subprocess.check_output(["node", "-e", """
const c=require('node:crypto');
const k=c.generateKeyPairSync('ed25519');
console.log(JSON.stringify([k.privateKey.export({format:'der',type:'pkcs8'}).toString('hex'),
 k.publicKey.export({format:'der',type:'spki'}).toString('hex')]));
"""], timeout=5)
    return tuple(bytes.fromhex(x) for x in json.loads(raw))


def report(storage, revision=None):
    _, auth, store = storage
    return adapter.build_report(store, auth.issue(WS, adapter.REPORT_SCOPE, "report-build"),
                                window=WINDOW, revision=revision)


def signed(value, key, issued=NOW, expires=NOW+3600):
    return adapter.sign_report(value, key, issued_at=issued, expires_at=expires)


@pytest.fixture
def setup(tmp_path):
    storage=provision(tmp_path)
    put(storage)
    private, public=keys()
    root=tmp_path/"accepted";root.mkdir(mode=0o700)
    value=report(storage)
    return storage,private,public,root,value


def next_report(setup):
    storage=setup[0]
    desc,_,raw=synthetic_batch()
    desc={**desc,"batch_id":"second"}
    storage[2].commit_partition(storage[1].issue(WS,"second","commit"),"second",desc,raw)
    return report(storage,2)


def test_actual_report_reproducible_and_offline_verified(setup):
    storage,private,public,_,value=setup
    root,_,_=storage
    before=(root/"manifest.json").read_bytes()
    assert value["revision"]==1 and len(value["batches"])==1
    batch=value["batches"][0]
    assert batch["descriptor"]["mapping"] and batch["descriptor"]["parser_version"]
    assert batch["record"]["source_sha256"]==batch["descriptor"]["input_digest_sha256"]
    assert batch["record"]["result_sha256"]==digest(canonical({"descriptor":batch["descriptor"],"result":batch["observed_result"]}))
    assert batch["coverage"]["received_rows"]==CASES["observed"]
    assert value["derived_features"]["feature_schema_version"]==1
    assert value["statistical_inference"]["detector_version"]==1
    assert value["statistical_inference"]["finding_count"]==CASES["findings"]
    assert all("inference_id" not in r for r in batch["observed_result"]["observations"])
    assert all("classification" not in f for f in value["statistical_inference"]["findings"])
    assert value["limitations"]
    auth=LocalAuthority()
    assert report((root,auth,ParquetStore(root,WS,auth)))==value
    raw=signed(value,private)
    assert raw==signed(value,private)
    receipt=adapter.verify(raw,public,WS,now=NOW)
    assert receipt["reproduced"] and not receipt["accepted"]
    assert receipt["report_sha256"]==digest(canonical(value))
    assert (root/"manifest.json").read_bytes()==before
    assert private.hex().encode() not in raw


def test_one_modified_byte_and_self_rehash_rejected(setup):
    _,private,public,_,value=setup
    raw=signed(value,private)
    data=json.loads(raw)
    original=data["body"]["report"]["limitations"][0]
    data["body"]["report"]["limitations"][0]="X"+original[1:]
    tampered=canonical(data)
    assert len(tampered)==len(raw) and sum(x!=y for x,y in zip(tampered,raw))==1
    with pytest.raises(StorageError,match="REPORT_HASH_MISMATCH"):
        adapter.verify(tampered,public,WS,now=NOW)
    data["body"]["report_sha256"]=digest(canonical(data["body"]["report"]))
    with pytest.raises(StorageError,match="REPORT_SIGNATURE_INVALID"):
        adapter.verify(canonical(data),public,WS,now=NOW)


@pytest.mark.parametrize("field",["batches","derived_features","statistical_inference","limitations"])
def test_missing_evidence_even_with_trusted_signature(setup,field):
    _,private,public,_,value=setup
    value.pop(field)
    with pytest.raises(StorageError,match="REPORT_EVIDENCE_MISSING"):
        adapter.verify(signed(value,private),public,WS,now=NOW)


@pytest.mark.parametrize("damage",["source","mapping","partition","inference","coverage"])
def test_signed_false_evidence_cannot_reproduce(setup,damage):
    _,private,public,_,value=setup
    b=value["batches"][0]
    if damage=="source":
        b["source_base64"]="AA=="
    elif damage=="mapping":
        b["descriptor"]["mapping"]["src_ip"]="not_a_column"
    elif damage=="partition":
        b["record"]["partition_sha256"]="0"*64
    elif damage=="inference":
        value["statistical_inference"]["findings"][0]["observed_measurement"]="999"
    else:
        b["coverage"]["received_rows"]=1
    with pytest.raises(StorageError,match="REPORT_REPRODUCTION_MISMATCH|SOURCE_SIZE_MISMATCH|SOURCE_DIGEST_MISMATCH|FLOW_SCHEMA_MAPPING_REQUIRED"):
        adapter.verify(signed(value,private),public,WS,now=NOW)


def test_wrong_signer_and_workspace(setup):
    _,private,public,_,value=setup
    other,other_pub=keys()
    with pytest.raises(StorageError,match="REPORT_UNTRUSTED_SIGNER"):
        adapter.verify(signed(value,other),public,WS,now=NOW)
    with pytest.raises(StorageError,match="REPORT_UNTRUSTED_SIGNER"):
        adapter.verify(signed(value,private),other_pub,WS,now=NOW)
    with pytest.raises(StorageError,match="ACCESS_DENIED"):
        adapter.verify(signed(value,private),public,"other",now=NOW)


@pytest.mark.parametrize("issued,expires",[(NOW-10,NOW),(NOW+1,NOW+100)])
def test_expired_and_future_not_accepted(setup,issued,expires):
    _,private,public,root,value=setup
    with pytest.raises(StorageError,match="REPORT_EXPIRED_OR_FUTURE"):
        adapter.ReportAuthority(root,WS,public,clock=lambda:NOW).accept(signed(value,private,issued,expires))
    assert not (root/adapter.ACCEPTED).exists()


def test_revision_authority_survives_restart_and_rejects_replay(setup):
    _,private,public,root,value=setup
    first=signed(value,private)
    authority=adapter.ReportAuthority(root,WS,public,clock=lambda:NOW)
    assert authority.accept(first)["revision"]==1
    path=root/adapter.ACCEPTED
    assert path.read_bytes()==first
    newer=signed(next_report(setup),private, NOW+4000,NOW+5000)
    fresh=adapter.ReportAuthority(root,WS,public,clock=lambda:NOW+4000)
    assert fresh.accept(newer)["revision"]==2
    # Re-sign old report with a new validity interval; it is still stale.
    for raw in (newer,signed(value,private,NOW+4000,NOW+5000),first):
        with pytest.raises(StorageError,match="REPORT_STALE_OR_REPLAYED|REPORT_EXPIRED_OR_FUTURE"):
            fresh.accept(raw)
        assert path.read_bytes()==newer


@pytest.mark.parametrize("point,revision",CASES["crash_points"])
def test_real_sigkill_atomic_report_acceptance(setup,tmp_path,point,revision):
    _,private,public,root,value=setup
    first=signed(value,private)
    adapter.ReportAuthority(root,WS,public,clock=lambda:NOW).accept(first)
    second=signed(next_report(setup),private)
    path=tmp_path/"incoming.json";path.write_bytes(second);path.chmod(0o600)
    key=tmp_path/"trust.der";key.write_bytes(public);key.chmod(0o600)
    code="""
import os,signal,sys
from pathlib import Path
from flowweft.export.bundle import ReportAuthority
root,key,path,ws,point,now=sys.argv[1:]
def stop(name):
    if name==point: os.kill(os.getpid(),signal.SIGKILL)
ReportAuthority(Path(root),ws,Path(key).read_bytes(),clock=lambda:int(now),checkpoint=stop).accept(Path(path).read_bytes())
"""
    child=subprocess.run([sys.executable,"-c",code,str(root),str(key),str(path),WS,point,str(NOW)],
                         capture_output=True,timeout=30)
    assert child.returncode==-signal.SIGKILL,child.stderr
    current=(root/adapter.ACCEPTED).read_bytes()
    assert current==(first if revision==1 else second)
    fresh=adapter.ReportAuthority(root,WS,public,clock=lambda:NOW)
    if revision==1:
        assert fresh.accept(second)["revision"]==2
    else:
        with pytest.raises(StorageError,match="REPORT_STALE_OR_REPLAYED"):
            fresh.accept(second)
    assert (root/adapter.ACCEPTED).read_bytes()==second


def test_build_grants_and_missing_provider(setup,monkeypatch):
    storage=setup[0]
    _,auth,store=storage
    token=auth.issue("other",adapter.REPORT_SCOPE,"report-build")
    with pytest.raises(StorageError,match="ACCESS_DENIED"):
        adapter.build_report(store,token,window=WINDOW)
    with pytest.raises(StorageError,match="API_STALE_REVISION"):
        report(storage,2)
    from flowweft.analytics import query
    def missing():
        raise StorageError("PARTITION_PROVIDER_UNAVAILABLE")
    monkeypatch.setattr(query,"_provider",missing)
    with pytest.raises(StorageError,match="PARTITION_PROVIDER_UNAVAILABLE"):
        report(storage)


def test_real_cli_build_verify_accept(setup,tmp_path):
    storage,private,public,root,value=setup
    from time import time
    now=int(time())
    key=tmp_path/"key.der";key.write_bytes(private);key.chmod(0o600)
    trust=tmp_path/"public.der";trust.write_bytes(public);trust.chmod(0o600)
    args=[sys.executable,"-m","flowweft.export.bundle"]
    build=[*args,"build","--workspace",WS,"--store",str(storage[0]),"--private-key",str(key),
           "--revision","1","--issued-at",str(now),"--expires-at",str(now+300)]
    for k,v in WINDOW.items():
        build += ["--"+k.replace("_","-"),v]
    raw=subprocess.check_output(build,timeout=30)
    assert raw==signed(value,private,now,now+300)
    path=tmp_path/"bundle.json";path.write_bytes(raw);path.chmod(0o600)
    common=["--workspace",WS,"--trusted-key",str(trust),"--bundle",str(path)]
    assert json.loads(subprocess.check_output([*args,"verify",*common],timeout=30))["reproduced"]
    assert json.loads(subprocess.check_output([*args,"accept",*common,"--accepted-root",str(root)],timeout=30))["accepted"]
    assert (root/adapter.ACCEPTED).read_bytes()==raw


def test_newer_signed_fork_cannot_replace_accepted_history(setup,tmp_path):
    _,private,public,root,value=setup
    original=signed(value,private)
    authority=adapter.ReportAuthority(root,WS,public,clock=lambda:NOW)
    authority.accept(original)
    other=provision(tmp_path,"fork")
    put(other,history=[91,95,100,105,110])
    desc,_,raw=synthetic_batch()
    other[2].commit_partition(other[1].issue(WS,"second","commit"),"second",{**desc,"batch_id":"second"},raw)
    fork=signed(report(other,2),private)
    assert adapter.verify(fork,public,WS,now=NOW)["reproduced"]
    with pytest.raises(StorageError,match="REPORT_HISTORY_CONFLICT"):
        authority.accept(fork)
    assert (root/adapter.ACCEPTED).read_bytes()==original


def test_missing_and_unsafe_key_files_are_not_accepted(tmp_path):
    with pytest.raises(StorageError,match="REPORT_EVIDENCE_MISSING"):
        adapter.read_private_file(tmp_path/"missing.der",adapter.MAX_KEY)
    private,_=keys()
    key=tmp_path/"key.der";key.write_bytes(private);key.chmod(0o644)
    with pytest.raises(StorageError,match="UNSAFE_STORAGE_PATH"):
        adapter.read_private_file(key,adapter.MAX_KEY)
    key.chmod(0o600)
    alias=tmp_path/"alias.der";alias.symlink_to(key)
    with pytest.raises(StorageError,match="REPORT_EVIDENCE_MISSING"):
        adapter.read_private_file(alias,adapter.MAX_KEY)
    assert adapter.read_private_file(key,adapter.MAX_KEY)==private
