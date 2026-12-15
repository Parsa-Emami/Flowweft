"""C09: deterministic normalization of explicitly mapped observed flow rows.

No flow identity, deduplication, inference, persistence or guessed time zone.
Raw source text and units accompany each row outcome, including rejections.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_FLOOR, localcontext
import ipaddress
import re
from typing import Literal, TypedDict

from flowweft.contracts import Budget, IDENTITY_FIELDS
from flowweft.importers.schema import REQUIRED_FIELDS, OPTIONAL_FIELDS

MAX_INTEGER = 9007199254740991
MAX_PREVIEW = 3
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
NUMERIC = re.compile(r"-?[0-9]{1,20}(?:\.[0-9]{1,12})?\Z", re.ASCII)
UNSIGNED = re.compile(r"[0-9]{1,20}\Z", re.ASCII)
TRANSPORTS = {"tcp", "udp", "icmp", "icmpv6", "sctp"}


class RowError(ValueError):
    def __init__(self, code: str, field: str, *, timezone_ambiguous: bool = False):
        self.code = code
        self.field = field
        self.timezone_ambiguous = timezone_ambiguous
        super().__init__(code)


class RowOutcome(TypedDict):
    source_row_number: int
    status: Literal["normalized", "rejected"]
    original: dict[str, str]
    timestamp_unit: str
    duration_unit: str
    timezone_ambiguous: bool
    normalized: dict[str, str | int] | None
    reason_code: str | None
    invalid_field: str | None


def _numeric(value: str, code: str, field: str) -> Decimal:
    if not isinstance(value, str) or not NUMERIC.fullmatch(value):
        raise RowError(code, field)
    return Decimal(value)


def _milliseconds(value: str, multiplier: int, code: str, field: str) -> int:
    # Precision is explicit; avoid binary floating-point and global decimal context.
    with localcontext() as ctx:
        ctx.prec = 48
        number = _numeric(value, code, field)
        if field == "duration" and number < 0:
            raise RowError(code, field)
        integer = int((number * multiplier).to_integral_value(rounding=ROUND_FLOOR))
    if abs(integer) > MAX_INTEGER:
        raise RowError(code, field)
    return integer


def _timestamp(value: str, unit: str) -> str:
    if not NUMERIC.fullmatch(value):
        # A recognizable naive civil timestamp is ambiguous, never assumed UTC.
        ambiguous = False
        if len(value) <= 64:
            try:
                parsed = datetime.fromisoformat(value)
                ambiguous = parsed.tzinfo is None and ("T" in value or " " in value)
            except ValueError:
                pass
        raise RowError("INVALID_TIMESTAMP", "event_time", timezone_ambiguous=ambiguous)
    if unit not in ("unix_seconds", "utc_milliseconds"):
        raise RowError("INVALID_TIMESTAMP", "event_time")
    ms = _milliseconds(value, 1000 if unit == "unix_seconds" else 1,
                       "INVALID_TIMESTAMP", "event_time")
    try:
        return (EPOCH + timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError):
        raise RowError("INVALID_TIMESTAMP", "event_time") from None


def _address(value: str, field: str) -> str:
    try:
        if "%" in value:
            raise ValueError("scoped IP")
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise RowError("INVALID_IP", field) from None


def _uint(value: str, field: str, maximum: int, code: str) -> int:
    if not UNSIGNED.fullmatch(value):
        raise RowError(code, field)
    result = int(value)
    if result > maximum:
        raise RowError(code, field)
    return result


def normalize_row(values: dict[str, str], row_number: int, *,
                  timestamp_unit: str, duration_unit: str) -> RowOutcome:
    """Normalize semantic field names, with an explicit per-row result."""
    # Raw values are the mapped decoded cells, not the serialized source bytes.
    # The original source digest remains at the batch boundary.
    if (not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values())
            or values.keys() - set(REQUIRED_FIELDS + OPTIONAL_FIELDS)
            or not set(REQUIRED_FIELDS).issubset(values)
            or type(row_number) is not int or not 1 <= row_number <= 10000):
        raise RowError("INVALID_ROW", "row")
    outcome: RowOutcome = {
        "source_row_number": row_number, "status": "rejected",
        "original": dict(values), "timestamp_unit": timestamp_unit,
        "duration_unit": duration_unit, "timezone_ambiguous": False,
        "normalized": None, "reason_code": None, "invalid_field": None,
    }
    try:
        timestamp = _timestamp(values["event_time"], timestamp_unit)
        src = _address(values["src_ip"], "src_ip")
        dst = _address(values["dst_ip"], "dst_ip")
        src_port = _uint(values["src_port"], "src_port", 65535, "INVALID_PORT")
        dst_port = _uint(values["dst_port"], "dst_port", 65535, "INVALID_PORT")
        transport = values["transport"].lower()
        if transport not in TRANSPORTS:
            raise RowError("INVALID_TRANSPORT", "transport")
        if duration_unit not in ("seconds", "milliseconds"):
            raise RowError("INVALID_DURATION", "duration")
        duration = _milliseconds(values["duration"], 1000 if duration_unit == "seconds" else 1,
                                 "INVALID_DURATION", "duration")
        facts: dict[str, str | int] = {
            "event_time_utc": timestamp, "src_ip": src, "dst_ip": dst,
            "src_port": src_port, "dst_port": dst_port, "transport": transport,
            "duration_ms": duration,
        }
        for field in ("orig_bytes", "resp_bytes", "orig_packets", "resp_packets"):
            facts[field] = _uint(values[field], field, MAX_INTEGER, "INVALID_COUNTER")
        if "service" in values and values["service"] not in ("", "-", "(empty)"):
            service = values["service"]
            if len(service) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in service):
                raise RowError("INVALID_ROW", "service")
            facts["service"] = service
        outcome["status"] = "normalized"
        outcome["normalized"] = facts
    except RowError as error:
        outcome["reason_code"] = error.code
        outcome["invalid_field"] = error.field
        outcome["timezone_ambiguous"] = error.timezone_ambiguous
    return outcome


class NormalizationPreview:
    """Bounded aggregation of all row outcomes, with first three of each class."""
    def __init__(self, descriptor: dict):
        self.descriptor = descriptor
        self.normalized_count = 0
        self.rejected_count = 0
        self.ambiguous_count = 0
        self.reason_counts: dict[str, int] = {}
        self.normalized_examples: list[RowOutcome] = []
        self.rejected_examples: list[RowOutcome] = []

    def accept(self, columns: list[str], row: list[str], number: int, budget: Budget) -> None:
        budget.check()
        cells = dict(zip(columns, row))
        values = {field: cells[column] for field, column in self.descriptor["mapping"].items()}
        result = normalize_row(values, number, timestamp_unit=self.descriptor["timestamp_unit"],
                               duration_unit=self.descriptor["duration_unit"])
        if result["status"] == "normalized":
            self.normalized_count += 1
            if len(self.normalized_examples) < MAX_PREVIEW:
                self.normalized_examples.append(result)
        else:
            self.rejected_count += 1
            self.ambiguous_count += int(result["timezone_ambiguous"])
            reason = result["reason_code"]
            assert reason is not None
            self.reason_counts[reason] = self.reason_counts.get(reason, 0) + 1
            if len(self.rejected_examples) < MAX_PREVIEW:
                self.rejected_examples.append(result)
        budget.check()

    def receipt(self, count: int) -> dict:
        if count != self.normalized_count + self.rejected_count:
            raise RuntimeError("NORMALIZATION_ROW_ACCOUNTING_FAILED")
        return {
            "schema_version": 1, "kind": "normalization-receipt", "status": "preview_complete",
            "scope": "normalization-only", "committed": False, "retained": False,
            **{key: self.descriptor[key] for key in IDENTITY_FIELDS},
            "source_format": self.descriptor["source_format"],
            "source_bytes": self.descriptor["source_bytes"], "row_count": count,
            "normalized_count": self.normalized_count, "rejected_count": self.rejected_count,
            "timezone_ambiguous_count": self.ambiguous_count,
            "reason_counts": self.reason_counts,
            "normalized_examples": self.normalized_examples, "rejected_examples": self.rejected_examples,
            "examples_per_class_limit": MAX_PREVIEW,
        }
