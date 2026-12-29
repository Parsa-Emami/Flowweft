# SPDX-License-Identifier: Apache-2.0
"""C33 verifies a real C32 synthetic export at its recorded issue time."""
import json
from pathlib import Path

import pytest

from flowweft.export import bundle
from flowweft.storage.metadata import StorageError, canonical, digest


FIXTURES = Path(__file__).parent / "fixtures" / "flowweft" / "C33"


def test_previous_export_reproduces_and_preserves_last_accepted_report(tmp_path):
    cases = json.loads((FIXTURES / "cases.json").read_bytes())
    assert cases["license"] == "CC0-1.0" and cases["schema_version"] == 1
    raw = (FIXTURES / "previous-report.json").read_bytes()
    assert digest(raw) == cases["envelope_sha256"]
    public = bytes.fromhex(cases["public_key_der_hex"])
    now = cases["issued_at"]
    ws = cases["workspace_id"]
    expected = cases["expected"]
    verified = bundle.verify(raw, public, ws, now=now)
    assert verified["reproduced"] and verified["report_sha256"] == expected["report_sha256"]
    assert verified["revision"] == expected["revision"]
    body = json.loads(raw)["body"]
    report = body["report"]
    assert len(report["batches"]) == expected["partition_count"]
    assert report["derived_features"]["feature_table_sha256"] == expected["feature_table_sha256"]
    assert report["statistical_inference"]["inference_sha256"] == expected["inference_sha256"]
    assert report["statistical_inference"]["finding_count"] == expected["finding_count"]

    accepted = tmp_path / "accepted"
    accepted.mkdir(mode=0o700)
    authority = bundle.ReportAuthority(accepted, ws, public, clock=lambda: now)
    assert authority.accept(raw)["accepted"]
    previous = (accepted / bundle.ACCEPTED).read_bytes()
    changed = raw.replace(b'"revision":5', b'"revision":6', 1)
    assert sum(a != b for a, b in zip(changed, raw, strict=True)) == 1
    missing = json.loads(raw)
    del missing["body"]["report"]
    errors = cases["errors"]
    for payload, code in ((raw, errors["replay"]), (changed, errors["modified"]),
                          (canonical(missing), "REPORT_INVALID_ENVELOPE")):
        with pytest.raises(StorageError) as caught:
            authority.accept(payload)
        assert caught.value.code == code
        assert (accepted / bundle.ACCEPTED).read_bytes() == previous
    with pytest.raises(StorageError) as caught:
        bundle.verify(raw, public, ws, now=body["expires_at"])
    assert caught.value.code == errors["expired"]
    with pytest.raises(StorageError) as caught:
        bundle.verify(raw, public[:-1] + bytes([public[-1] ^ 1]), ws, now=now)
    assert caught.value.code == errors["wrong_key"]
