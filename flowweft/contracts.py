"""Closed, versioned flow-batch validation. No ingestion or storage side effects."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from time import monotonic
from typing import Callable, Literal, TypedDict, cast

MAX_DESCRIPTOR_BYTES = 65_536
VALIDATION_SECONDS = 1.0
_KEYWORDS = frozenset({
    "$schema", "$id", "title", "type", "const", "enum", "properties",
    "required", "additionalProperties", "minLength", "maxLength",
    "pattern", "minimum", "maximum", "items", "maxItems",
})
_VALUE_TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}
_INVALID_TEXT = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
ROOT = Path(__file__).resolve().parents[1]
INPUT_SCHEMA = json.loads((ROOT / "contracts/input.schema.json").read_text(encoding="utf-8"))
RESULT_SCHEMAS = {
    item["properties"]["kind"]["const"]: item
    for item in json.loads((ROOT / "contracts/result.schema.json").read_text(encoding="utf-8"))["oneOf"]
}

ErrorCode = Literal[
    "MALFORMED_JSON", "INVALID_CONTRACT", "UNSUPPORTED_SCHEMA_VERSION",
    "FLOW_SCHEMA_MAPPING_REQUIRED", "SIZE_LIMIT_EXCEEDED", "TIME_LIMIT_EXCEEDED",
    "CANCELLED", "ENGINE_UNAVAILABLE", "INVALID_MEDIA_TYPE", "INVALID_ORIGIN",
]


class ContractError(ValueError):
    def __init__(self, code: ErrorCode):
        self.code = code
        super().__init__(code)


class Identity(TypedDict):
    workspace_id: str
    data_source_id: str
    batch_id: str
    input_digest_sha256: str
    mapping_version: str
    parser_version: str


class FlowBatch(Identity):
    schema_version: Literal[1]
    kind: Literal["flow-batch"]
    source_format: Literal["csv-flow", "zeek-conn-log"]
    source_bytes: int
    row_count: int
    mapping: dict[str, str]
    timestamp_unit: Literal["unix_seconds", "utc_milliseconds"]
    duration_unit: Literal["seconds", "milliseconds"]


class ValidationReceipt(Identity):
    schema_version: Literal[1]
    kind: Literal["validation-receipt"]
    status: Literal["validated"]
    row_count: int
    source_format: Literal["csv-flow", "zeek-conn-log"]
    scope: Literal["contract-only"]
    committed: Literal[False]


class ValidationError(TypedDict):
    schema_version: Literal[1]
    kind: Literal["validation-error"]
    status: Literal["rejected"]
    error_code: ErrorCode
    scope: Literal["contract-only"]
    committed: Literal[False]


@dataclass
class Budget:
    deadline: float
    cancelled: Callable[[], bool] = lambda: False
    clock: Callable[[], float] = monotonic

    @classmethod
    def start(cls) -> Budget:
        return cls(monotonic() + VALIDATION_SECONDS)

    def check(self) -> None:
        if self.cancelled():
            raise ContractError("CANCELLED")
        if self.clock() >= self.deadline:
            raise ContractError("TIME_LIMIT_EXCEEDED")


def _check(value: object, schema: dict, budget: Budget, mapping: bool = False) -> None:
    """Validate the deliberately small, closed schema vocabulary used by v1."""
    budget.check()
    code: ErrorCode = "FLOW_SCHEMA_MAPPING_REQUIRED" if mapping else "INVALID_CONTRACT"
    if not _KEYWORDS.issuperset(schema):
        raise RuntimeError("Unsupported contract schema keyword")
    kind = schema["type"]
    expected = _VALUE_TYPES[kind]
    if type(value) is not expected:
        raise ContractError(code)
    if "const" in schema and value != schema["const"]:
        raise ContractError(code)
    if "enum" in schema and value not in schema["enum"]:
        raise ContractError(code)
    if kind == "object":
        assert isinstance(value, dict)
        properties = schema["properties"]
        missing = set(schema["required"]) - value.keys()
        if missing:
            raise ContractError("FLOW_SCHEMA_MAPPING_REQUIRED" if mapping or "mapping" in missing else code)
        if schema["additionalProperties"] is not False or value.keys() - properties.keys():
            raise ContractError(code)
        for key, item in value.items():
            _check(item, properties[key], budget, mapping or key == "mapping")
    elif kind == "array":
        assert isinstance(value, list)
        if len(value) > schema["maxItems"]:
            raise ContractError("SIZE_LIMIT_EXCEEDED")
        for item in value:
            _check(item, schema["items"], budget, mapping)
    elif kind == "string":
        assert isinstance(value, str)
        if not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", 1_000_000):
            raise ContractError(code)
        if _INVALID_TEXT.search(value):
            raise ContractError(code)
        if "pattern" in schema and re.fullmatch(schema["pattern"], value) is None:
            raise ContractError(code)
    elif kind == "integer":
        assert type(value) is int
        if not schema.get("minimum", value) <= value <= schema.get("maximum", value):
            raise ContractError(code)


def _version(value: object) -> None:
    if not isinstance(value, dict):
        raise ContractError("INVALID_CONTRACT")
    if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        raise ContractError("UNSUPPORTED_SCHEMA_VERSION")


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("MALFORMED_JSON")
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    raise ContractError("MALFORMED_JSON")


def decode_descriptor(raw: bytes, budget: Budget) -> object:
    budget.check()
    if len(raw) > MAX_DESCRIPTOR_BYTES:
        raise ContractError("SIZE_LIMIT_EXCEEDED")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                           parse_constant=_invalid_constant)
    except ContractError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise ContractError("MALFORMED_JSON") from None
    budget.check()
    return value


def validate_input(value: object, budget: Budget | None = None) -> FlowBatch:
    budget = budget or Budget.start()
    budget.check()
    _version(value)
    _check(value, INPUT_SCHEMA, budget)
    batch = cast(FlowBatch, value)
    columns = list(batch["mapping"].values())
    if len(set(columns)) != len(columns) or any(not col.strip() or col != col.strip() for col in columns):
        raise ContractError("FLOW_SCHEMA_MAPPING_REQUIRED")
    budget.check()
    return batch


def rejected(code: ErrorCode) -> ValidationError:
    return {"schema_version": 1, "kind": "validation-error", "status": "rejected",
            "error_code": code, "scope": "contract-only", "committed": False}


IDENTITY_FIELDS = ("workspace_id", "data_source_id", "batch_id", "input_digest_sha256",
                   "mapping_version", "parser_version")


def validate_descriptor(raw: bytes, budget: Budget | None = None) -> ValidationReceipt:
    budget = budget or Budget.start()
    batch = validate_input(decode_descriptor(raw, budget), budget)
    receipt = cast(ValidationReceipt, {
        "schema_version": 1, "kind": "validation-receipt", "status": "validated",
        **{key: batch[key] for key in IDENTITY_FIELDS},
        "source_format": batch["source_format"], "row_count": batch["row_count"],
        "scope": "contract-only", "committed": False,
    })
    _check(receipt, RESULT_SCHEMAS["validation-receipt"], budget)
    budget.check()
    return receipt


def canonical_flow_id(observation: dict) -> str:
    try:
        datetime.strptime(observation["event_time_utc"], "%Y-%m-%dT%H:%M:%S.%fZ")
        for key in ("src_ip", "dst_ip"):
            address = ipaddress.ip_address(observation[key])
            if "%" in observation[key] or str(address) != observation[key]:
                raise ValueError("noncanonical IP")
    except ValueError:
        raise ContractError("INVALID_CONTRACT") from None
    parts = (observation[key] for key in ("event_time_utc", "src_ip", "src_port",
                                         "dst_ip", "dst_port", "transport"))
    return hashlib.sha256(("flowweft:flow:v1|" + "|".join(map(str, parts))).encode("utf-8")).hexdigest()


def validate_batch_result(value: object, descriptor: object, budget: Budget | None = None) -> None:
    """Validate a proposed result, not its persistence or source authenticity."""
    budget = budget or Budget.start()
    batch = validate_input(descriptor, budget)
    _version(value)
    _check(value, RESULT_SCHEMAS["batch-result"], budget)
    assert isinstance(value, dict)
    if any(value[key] != batch[key] for key in (*IDENTITY_FIELDS, "source_format")):
        raise ContractError("INVALID_CONTRACT")
    if value["received_row_count"] != batch["row_count"]:
        raise ContractError("INVALID_CONTRACT")
    groups = (("observations", "accepted_row_count"), ("duplicate_source_rows", "duplicate_row_count"),
              ("quarantine", "quarantined_row_count"))
    if any(len(value[group]) != value[count] for group, count in groups):
        raise ContractError("INVALID_CONTRACT")
    seen_rows: set[int] = set()
    seen_flows: set[str] = set()
    for group, _ in groups:
        for item in value[group]:
            budget.check()
            if group == "duplicate_source_rows":
                number = item
            else:
                if any(item[key] != batch[key] for key in IDENTITY_FIELDS):
                    raise ContractError("INVALID_CONTRACT")
                number = item["source_row_number"]
                if group == "observations":
                    if item["flow_id"] != canonical_flow_id(item) or item["flow_id"] in seen_flows:
                        raise ContractError("INVALID_CONTRACT")
                    seen_flows.add(item["flow_id"])
            if number in seen_rows or number > batch["row_count"]:
                raise ContractError("INVALID_CONTRACT")
            seen_rows.add(number)
    if len(seen_rows) != batch["row_count"]:
        raise ContractError("INVALID_CONTRACT")
    budget.check()


def main() -> None:
    try:
        outcome = validate_descriptor(sys.stdin.buffer.read(MAX_DESCRIPTOR_BYTES + 1))
    except ContractError as error:
        outcome = rejected(error.code)
    print(json.dumps(outcome, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
