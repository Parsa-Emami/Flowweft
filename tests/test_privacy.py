from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from time import time

import pytest

from flowweft.privacy import redact
from flowweft.storage.metadata import StorageError
from test_export import setup, signed, next_report, keys, NOW, WS

CASES = json.loads((Path(__file__).parent/"fixtures/flowweft/C23/cases.json").read_text())
KEY = bytes(range(32))


def export(setup, key=KEY):
    _, private, public, _, value = setup
    return redact.export_private(signed(value, private), public, WS, key, now=NOW)


def test_actual_signed_export_and_join(setup):
    raw = export(setup)
    obj = json.loads(raw)
    assert obj["kind"] == "pseudonymous-flow-export"
    assert len(obj["observed"]) == CASES["observed"]
    assert len(obj["statistical_inference"]) == CASES["findings"]
    ids = {x["flow_token"] for x in obj["observed"]}
    assert ids == {x["flow_token"] for x in obj["derived_features"]}
    assert all(x["flow_token"] in ids for x in obj["statistical_inference"])
    assert all("finding_token" not in x for x in obj["observed"])
    assert obj["coverage"]["received_rows"] == CASES["observed"]


def test_closed_projection_omits_sensitive_content(setup):
    raw = export(setup)
    value = setup[-1]
    for batch in value["batches"]:
        assert batch["source_base64"].encode() not in raw
        assert batch["record"]["source_sha256"].encode() not in raw
        for row in batch["observed_result"]["observations"]:
            for field in ("src_ip", "dst_ip", "flow_id", "event_time_utc"):
                assert row[field].encode() not in raw
    obj = json.loads(raw)
    assert set(obj) == {"schema_version", "kind", "workspace_token", "revision", "observed",
                        "derived_features", "statistical_inference", "coverage", "limitations"}
    assert all(set(row) == {"flow_token", "src_token", "dst_token", "transport", *redact.COUNTERS}
               for row in obj["observed"])
    assert KEY.hex().encode() not in raw
    assert setup[1].hex().encode() not in raw
    assert b'"source_base64"' not in raw and b'"signer_sha256"' not in raw


def test_restart_and_revision_join(setup):
    first = json.loads(export(setup))
    assert export(setup) == export(setup)
    _, private, public, _, _ = setup
    second = json.loads(redact.export_private(signed(next_report(setup), private), public, WS, KEY, now=NOW))
    assert {x["flow_token"] for x in first["observed"]} <= {x["flow_token"] for x in second["observed"]}


def test_key_and_workspace_separation(setup):
    a = redact.Pseudonymizer(KEY, WS)
    b = redact.Pseudonymizer(KEY, "other")
    c = redact.Pseudonymizer(bytes(reversed(KEY)), WS)
    assert len({p.address("192.0.2.1") for p in (a,b,c)}) == 3
    assert a.scope() != b.scope()
    assert export(setup) != export(setup, bytes(reversed(KEY)))


def test_ipv6_canonical_and_family():
    p = redact.Pseudonymizer(KEY, WS)
    assert p.address("2001:0DB8:0:0:0:0:0:1") == p.address("2001:db8::1")
    assert p.address("192.0.2.1") != p.address("::ffff:192.0.2.1")
    assert p.address("192.0.2.1") != p.address("192.0.2.2")


@pytest.mark.parametrize("value", ["invalid", "fe80::1%eth0", "192.0.2.1/24", "192.0.2.1:80", 1])
def test_bad_addresses(value):
    with pytest.raises(StorageError, match="PRIVACY_INVALID_ADDRESS"):
        redact.Pseudonymizer(KEY, WS).address(value)


@pytest.mark.parametrize("key", [b"", b"x"*31, b"x"*33, "x"*32])
def test_bad_key(key):
    with pytest.raises(StorageError, match="PRIVACY_KEY_INVALID"):
        redact.Pseudonymizer(key, WS)


def test_tampering_and_expiry_fail_closed(setup):
    _, private, public, _, value = setup
    raw = signed(value, private)
    with pytest.raises(StorageError):
        redact.export_private(raw[:-1], public, WS, KEY, now=NOW)
    with pytest.raises(StorageError, match="REPORT_EXPIRED_OR_FUTURE"):
        redact.export_private(raw, public, WS, KEY, now=NOW+3600)
    with pytest.raises(StorageError, match="ACCESS_DENIED"):
        redact.export_private(raw, public, "other", KEY, now=NOW)
    with pytest.raises(StorageError, match="REPORT_UNTRUSTED_SIGNER"):
        redact.export_private(raw, keys()[1], WS, KEY, now=NOW)


def test_signed_false_report_rejected(setup):
    _, private, public, _, value = setup
    value["batches"][0]["source_base64"] = "AA=="
    with pytest.raises(StorageError):
        redact.export_private(signed(value, private), public, WS, KEY, now=NOW)


def test_real_cli_restart_and_key_permissions(setup, tmp_path):
    _, private, public, _, value = setup
    now = int(time())
    paths = [tmp_path/name for name in ("report.json", "trust.der", "privacy.key")]
    for path, data in zip(paths, (signed(value, private, now, now+300), public, KEY)):
        path.write_bytes(data)
        path.chmod(0o600)
    args = [sys.executable, "-m", "flowweft.privacy.redact", "--workspace", WS,
            "--bundle", str(paths[0]), "--trusted-key", str(paths[1]), "--privacy-key", str(paths[2])]
    a = subprocess.check_output(args, timeout=30)
    assert a == subprocess.check_output(args, timeout=30)
    for mode in (0o644,):
        paths[2].chmod(mode)
        failed = subprocess.run(args, capture_output=True, timeout=30)
        assert failed.returncode == 1 and not failed.stdout
        assert json.loads(failed.stderr)["error_code"] == "UNSAFE_STORAGE_PATH"
    paths[2].unlink()
    failed = subprocess.run(args, capture_output=True, timeout=30)
    assert failed.returncode == 1 and not failed.stdout
    assert json.loads(failed.stderr)["error_code"] == "REPORT_EVIDENCE_MISSING"


def test_projection_does_not_modify_private_store(setup):
    root = setup[0][0]
    before = (root/"manifest.json").read_bytes()
    export(setup)
    assert (root/"manifest.json").read_bytes() == before
