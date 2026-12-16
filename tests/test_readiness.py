from datetime import datetime, timezone
import importlib
import io
from pathlib import Path

import pytest

from flowweft.contracts import Budget
from flowweft.core.identity import BatchIdentity
from flowweft.core.readiness import readiness_report
from flowweft.http.upload import inspect_staged
from test_upload import CSV, ZEEK, descriptor, invoke, FIXTURES

ROUTE = "/api/v1/import/readiness"


def ask(source=CSV, value=None, **kw):
    return invoke(source, descriptor(source) if value is None else value, route=ROUTE, **kw)


def test_real_full_source_and_units():
    status, result = ask()
    assert status == 200 and result["kind"] == "readiness-receipt"
    assert result["scope"] == "readiness-only" and result["retained"] is result["committed"] is False
    q = result["quality"]
    assert q["mapping"] == descriptor(CSV)["mapping"] and q["status"] == "ready_for_review"
    assert q["units"]["timestamp_input"] == "unix_seconds" and q["units"]["duration_input"] == "seconds"
    assert q["freshness"]["earliest_event_utc"] == "2025-10-09T08:53:20.125Z"
    assert q["freshness"]["latest_event_utc"] == "2025-10-09T08:53:22.500Z"
    assert q["processing_authorized"] is False and q["capture_coverage"] == "unknown"
    assert result["coverage"]["rejected_rows"] == 0
    assert "inference" not in q and "attack" not in q


def test_zeek_and_csv_same_observed_time():
    code, result = ask(ZEEK, descriptor(ZEEK, source_format="zeek-conn-log"))
    assert code == 200
    assert result["quality"]["freshness"]["latest_event_utc"] == ask()[1]["quality"]["freshness"]["latest_event_utc"]


def test_exact_age_and_future_from_fixed_clock():
    d = descriptor(CSV)
    preview = BatchIdentity(d)
    count = inspect_staged(io.BytesIO(CSV), d, Budget.start(), preview)
    def at(value):
        return readiness_report(preview, count, Budget.start(), clock=lambda: datetime.fromisoformat(value))
    result = at("2025-10-09T08:53:30.000Z")
    assert result["quality"]["freshness"]["age_ms"] == 7500
    future = at("2025-10-09T08:53:20.000Z")
    assert future["quality"]["status"] == "review_future_timestamp"
    assert future["quality"]["freshness"]["age_ms"] == -2500


def test_rejected_latest_does_not_influence_age():
    source = CSV.replace(b",0.010,64,", b",-0.010,64,")
    code, result = ask(source)
    assert code == 200
    assert result["quality"]["status"] == "review_rejections"
    assert result["quality"]["freshness"]["latest_event_utc"] == "2025-10-09T08:53:21.250Z"
    assert result["coverage"]["rejected_examples"] == [{"source_row_number": 3, "reason_code": "INVALID_DURATION"}]


def test_all_rejected_reports_unknown_age():
    source = (FIXTURES/"C01/invalid-row.csv").read_bytes()
    code, result = ask(source, descriptor(source, row_count=1))
    assert code == 200 and result["quality"]["status"] == "no_valid_rows"
    assert result["quality"]["freshness"]["age_ms"] is None
    assert result["quality"]["freshness"]["latest_event_utc"] is None
    assert result["coverage"]["rejected_rows"] == 1


def test_reordered_duplicates_keep_range():
    source = (FIXTURES/"C01/reordered-duplicate.csv").read_bytes()
    code, result = ask(source, descriptor(source,row_count=4))
    assert code == 200 and result["duplicate_count"] == 1 and result["unique_count"] == 3
    assert result["quality"]["freshness"]["latest_event_utc"] == ask()[1]["quality"]["freshness"]["latest_event_utc"]


@pytest.mark.parametrize("change, expected", [
    ({"input_digest_sha256": "0"*64}, "SOURCE_DIGEST_MISMATCH"),
    ({"row_count": 4}, "ROW_COUNT_MISMATCH"),
    ({"duration_unit": "guess"}, "FLOW_SCHEMA_MAPPING_REQUIRED"),
])
def test_invalid_source_no_readiness(change, expected):
    code, result = ask(CSV, descriptor(CSV, **change))
    assert code >= 400 and result["kind"] == "readiness-error"
    assert result["error_code"] == expected and "quality" not in result


def test_interrupt_has_no_preview():
    code, result = ask(chunks=[CSV[:20]], disconnect=True)
    assert code == 408 and result["error_code"] == "CANCELLED" and "quality" not in result


def test_provider_unavailable_is_explicit(monkeypatch):
    module = importlib.import_module("flowweft.http.app")
    monkeypatch.setattr(module, "probe_providers", lambda: (False,"ENGINE_PROVIDER_UNAVAILABLE"))
    code, result = ask()
    assert code == 503 and result["error_code"] == "ENGINE_PROVIDER_UNAVAILABLE" and "quality" not in result


def test_mapping_sentinel_is_literal_and_no_inference():
    sentinel = "<img src=x onerror=alert(1)>"
    source = CSV.replace(b",service,", (","+sentinel+",").encode())
    mapping = {**descriptor(source)["mapping"], "service": sentinel}
    code, result = ask(source, descriptor(source,mapping=mapping))
    assert code == 200 and result["quality"]["mapping"]["service"] == sentinel
