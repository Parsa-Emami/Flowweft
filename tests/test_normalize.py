from __future__ import annotations

import asyncio
import base64
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path

import pytest

from flowweft.contracts import Budget, ContractError
from flowweft.core.normalize import normalize_row, NormalizationPreview, RowError
from flowweft.http.app import app
from flowweft.http.upload import inspect_staged
from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore

FIXTURES = Path(__file__).resolve().parent / "fixtures/flowweft"
CASES = json.loads((FIXTURES / "C09/cases.json").read_text())
DESC = json.loads((FIXTURES / "C04/positive.json").read_text())
CSV = (FIXTURES / "C01/flows.csv").read_bytes()
ZEEK = (FIXTURES / "C01/conn.log").read_bytes()


def normalize(values, timestamp_unit="unix_seconds", duration_unit="seconds"):
    return normalize_row(values, 1, timestamp_unit=timestamp_unit, duration_unit=duration_unit)


def descriptor(source, **updates):
    return {**DESC, "source_bytes": len(source),
            "input_digest_sha256": hashlib.sha256(source).hexdigest(), **updates}


def invoke(raw, desc=None, disconnect=False):
    desc = descriptor(raw) if desc is None else desc
    encoded = base64.urlsafe_b64encode(json.dumps(desc).encode()).rstrip(b"=")
    messages = []
    parts = [raw[:23], raw[23:]] if not disconnect else [raw[:23]]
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
             "path": "/api/v1/import/normalize", "raw_path": b"/api/v1/import/normalize",
             "query_string": b"", "headers": [(b"host", b"127.0.0.1"),
                (b"content-type", b"application/octet-stream"), (b"x-flowweft-descriptor", encoded)],
             "client": ("127.0.0.1", 40000), "server": ("127.0.0.1", 4174)}
    asyncio.run(app(scope, receive, send))
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    result = json.loads(b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body"))
    return status, result


def test_exact_normalization_and_original_values():
    values = deepcopy(CASES["valid"])
    result = normalize(values)
    assert result["normalized"] == CASES["expected"]
    assert result["original"] == values
    assert result["timestamp_unit"] == "unix_seconds"
    assert result["duration_unit"] == "seconds"
    assert result["status"] == "normalized"
    assert "flow_id" not in result["normalized"]
    assert values == CASES["valid"]


def test_millisecond_units_and_pre_epoch_floor():
    values = {**CASES["valid"], "event_time": "1760000000125.999", "duration": "125.999"}
    assert normalize(values, "utc_milliseconds", "milliseconds")["normalized"] == CASES["expected"]
    values["event_time"] = "-0.1"
    assert normalize(values, "utc_milliseconds", "milliseconds")["normalized"]["event_time_utc"] == "1969-12-31T23:59:59.999Z"


@pytest.mark.parametrize("field,value,code,ambiguous", CASES["negative"])
def test_negative_row_preserves_original(field, value, code, ambiguous):
    values = {**CASES["valid"], field: value}
    row = normalize(values)
    assert row["status"] == "rejected"
    assert row["normalized"] is None
    assert row["reason_code"] == code
    assert row["invalid_field"] == field
    assert row["timezone_ambiguous"] is ambiguous
    assert row["original"] == values


def test_inference_fields_not_admitted():
    with pytest.raises(RowError, match="INVALID_ROW"):
        normalize({**CASES["valid"], "attack": "true"})


def test_actual_csv_zeek_observed_values_match_c01():
    expected = json.loads((FIXTURES / "C01/expected-output.json").read_text())["positive_csv"]["observations"]
    expected = [{k: v for k, v in row.items() if k != "flow_id"} for row in expected]
    for source, fmt in [(CSV, "csv-flow"), (ZEEK, "zeek-conn-log")]:
        status, receipt = invoke(source, descriptor(source, source_format=fmt))
        assert status == 200, receipt
        assert receipt["scope"] == "normalization-only"
        assert receipt["normalized_count"] == receipt["row_count"] == 3
        assert receipt["rejected_count"] == 0
        assert receipt["committed"] is receipt["retained"] is False
        assert [r["normalized"] for r in receipt["normalized_examples"]] == expected


def test_preview_counts_and_ambiguous_source_time():
    source = CSV.replace(b"1760000000.125", b"2025-10-09T08:53:20").replace(b"0.050,256", b"-0.050,256")
    status, result = invoke(source)
    assert status == 200, result
    assert result["normalized_count"] == 1
    assert result["rejected_count"] == 2
    assert result["timezone_ambiguous_count"] == 1
    assert result["reason_counts"] == {"INVALID_TIMESTAMP": 1, "INVALID_DURATION": 1}
    assert result["rejected_examples"][0]["original"]["event_time"] == "2025-10-09T08:53:20"


def test_preview_examples_bounded_but_counts_complete():
    lines = CSV.splitlines(keepends=True)
    source = lines[0] + lines[1] * 10
    status, result = invoke(source, descriptor(source, row_count=10))
    assert status == 200, result
    assert result["normalized_count"] == 10
    assert len(result["normalized_examples"]) == 3


@pytest.mark.parametrize("updates,code", [
    ({"schema_version": 2}, "UNSUPPORTED_SCHEMA_VERSION"),
    ({"input_digest_sha256": "0"*64}, "SOURCE_DIGEST_MISMATCH"),
    ({"source_bytes": 16777217}, "INVALID_CONTRACT"),
    ({"path": "../private"}, "INVALID_CONTRACT"),
])
def test_invalid_batch_has_no_normalization_receipt(updates, code):
    status, result = invoke(CSV, descriptor(CSV, **updates))
    assert status >= 400, result
    assert result["kind"] == "normalization-error"
    assert result["error_code"] == code
    assert result["committed"] is False


def test_cancelled_preview_preserves_existing_authority(tmp_path):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    batch, result, source = synthetic_batch()
    ws = batch["workspace_id"]
    auth = LocalAuthority()
    store = MetadataStore(root, ws, auth)
    store.commit(auth.issue(ws, "op-c09", "commit"), "op-c09", batch, result, source)
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    assert invoke(CSV, disconnect=True)[1]["error_code"] == "CANCELLED"
    with pytest.raises(ContractError, match="CANCELLED"):
        inspect_staged(io.BytesIO(CSV), descriptor(CSV),
            Budget(deadline=10, clock=lambda: 0, cancelled=lambda: True),
            NormalizationPreview(descriptor(CSV)))
    assert invoke(CSV)[1]["normalized_count"] == 3
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before
    assert store.recover(auth.issue(ws, "recover", "recover"))["revision"] == 1
