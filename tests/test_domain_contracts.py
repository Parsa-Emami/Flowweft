from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from flowweft.contracts import (
    Budget, ContractError, canonical_flow_id, validate_batch_result,
    validate_descriptor, validate_input,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/flowweft"


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def descriptor():
    return fixture("C04/positive.json")


def batch_result():
    batch = descriptor()
    original = fixture("C01/expected-output.json")["positive_csv"]["observations"]
    keys = ("workspace_id", "data_source_id", "batch_id", "input_digest_sha256",
            "mapping_version", "parser_version")
    lineage = {key: batch[key] for key in keys}
    observations = [{**row, **lineage, "source_row_number": index}
                    for index, row in enumerate(original, 1)]
    return {
        "schema_version": 1, "kind": "batch-result", **lineage,
        "source_format": batch["source_format"], "received_row_count": 3,
        "accepted_row_count": 3, "duplicate_row_count": 0, "quarantined_row_count": 0,
        "observations": observations, "duplicate_source_rows": [], "quarantine": [],
    }


def test_fixture_bytes_and_digest_are_real():
    data = (FIXTURES / "C01/flows.csv").read_bytes()
    assert len(data) == descriptor()["source_bytes"]
    assert hashlib.sha256(data).hexdigest() == descriptor()["input_digest_sha256"]


@pytest.mark.parametrize("character", ["\x00", "\x1f", "\x7f", "\ud800", "\udfff"])
def test_control_and_surrogate_boundaries_remain_invalid(character):
    value = batch_result()
    value["observations"][0]["service"] = "dns" + character + "v1"
    with pytest.raises(ContractError, match="INVALID_CONTRACT"):
        validate_batch_result(value, descriptor())


def test_printable_unicode_and_spaces_remain_valid():
    value = batch_result()
    value["observations"][0]["service"] = "dns سرویس 🌍"
    validate_batch_result(value, descriptor())


def test_result_uses_c01_stable_identity_and_row_accounting():
    value = batch_result()
    for flow in value["observations"]:
        assert canonical_flow_id(flow) == flow["flow_id"]
    validate_batch_result(value, descriptor())
    value["observations"].reverse()
    validate_batch_result(value, descriptor())


@pytest.mark.parametrize("mutator", [
    lambda v: v.update(accepted_row_count=2),
    lambda v: v["observations"][0].update(workspace_id="other"),
    lambda v: v["observations"][0].update(source_row_number=2),
    lambda v: v["observations"][0].update(flow_id="0"*64),
    lambda v: v["observations"][0].update(src_ip="invalid"),
    lambda v: v["observations"][0].update(event_time_utc="2025-99-99T00:00:00.000Z"),
    lambda v: v["observations"][0].update(src_port=65536),
    lambda v: v["observations"][0].update(duration_ms=-1),
    lambda v: v["observations"][0].update(orig_bytes=True),
    lambda v: v["observations"][0].update(inference="attack"),
    lambda v: v.update(inferences=[]),
])
def test_invalid_result_fails_closed(mutator):
    value = batch_result()
    mutator(value)
    with pytest.raises(ContractError, match="INVALID_CONTRACT"):
        validate_batch_result(value, descriptor())


def test_quarantine_and_duplicate_rows_are_distinct():
    value = batch_result()
    second, third = value["observations"][1:]
    value["observations"] = value["observations"][:1]
    value.update(accepted_row_count=1, duplicate_row_count=1, quarantined_row_count=1)
    value["duplicate_source_rows"] = [second["source_row_number"]]
    keys = ("workspace_id", "data_source_id", "batch_id", "input_digest_sha256",
            "mapping_version", "parser_version", "source_row_number")
    value["quarantine"] = [{**{key: third[key] for key in keys}, "reason_code": "INVALID_DURATION"}]
    validate_batch_result(value, descriptor())
    value["duplicate_source_rows"] = [third["source_row_number"]]
    with pytest.raises(ContractError, match="INVALID_CONTRACT"):
        validate_batch_result(value, descriptor())


def test_budget_and_cancellation_fail_before_returning_receipt():
    raw = json.dumps(descriptor()).encode()
    with pytest.raises(ContractError, match="TIME_LIMIT_EXCEEDED"):
        validate_descriptor(raw, Budget(deadline=1, clock=lambda: 1))
    with pytest.raises(ContractError, match="CANCELLED"):
        validate_descriptor(raw, Budget(deadline=10, clock=lambda: 0, cancelled=lambda: True))
    calls = iter([False, False, False, True])
    with pytest.raises(ContractError, match="CANCELLED"):
        validate_descriptor(raw, Budget(deadline=10, clock=lambda: 0, cancelled=lambda: next(calls)))


def test_bounded_and_strict_wire():
    for raw in (b"\xff", b'{"x": NaN}', b'{"schema_version":1,"schema_version":1}'):
        with pytest.raises(ContractError, match="MALFORMED_JSON"):
            validate_descriptor(raw)
    with pytest.raises(ContractError, match="SIZE_LIMIT_EXCEEDED"):
        validate_descriptor(b" " * 65537)
    with pytest.raises(ContractError, match="UNSUPPORTED_SCHEMA_VERSION"):
        validate_input({**descriptor(), "schema_version": True})
