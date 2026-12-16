"""Stable observed identity, independent of transport and storage.

The C01/C04 canonical formula is unchanged. A repeated identical fact
is counted once; differing facts under one identity fail closed.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import ipaddress
import re
from typing import Literal, TypedDict

from flowweft.contracts import Budget, IDENTITY_FIELDS, validate_input, validate_batch_result
from flowweft.core.normalize import normalize_row, MAX_INTEGER, TRANSPORTS, MAX_PREVIEW
from flowweft.core.quarantine import Coverage, coverage_report

KEY_FIELDS = ("event_time_utc", "src_ip", "src_port", "dst_ip", "dst_port", "transport")
VALUE_FIELDS = ("duration_ms", "orig_bytes", "resp_bytes", "orig_packets", "resp_packets")
REQUIRED = set(KEY_FIELDS + VALUE_FIELDS)
MAX_WORKSPACE_IDENTITIES = 100_000
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\Z")


class IdentityError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def canonical_identity(facts: dict) -> bytes:
    if not isinstance(facts, dict) or not REQUIRED.issubset(facts) or facts.keys() - (REQUIRED | {"service"}):
        raise IdentityError("INVALID_OBSERVED_FACT")
    try:
        timestamp = facts["event_time_utc"]
        if not isinstance(timestamp, str) or not TIMESTAMP.fullmatch(timestamp):
            raise ValueError
        datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%S.%fZ")
        for field in ("src_ip", "dst_ip"):
            address = facts[field]
            if not isinstance(address, str) or "%" in address or str(ipaddress.ip_address(address)) != address:
                raise ValueError
        for field in ("src_port", "dst_port", *VALUE_FIELDS):
            value = facts[field]
            if type(value) is not int or not 0 <= value <= (65535 if field.endswith("_port") else MAX_INTEGER):
                raise ValueError
        transport = facts["transport"]
        if not isinstance(transport, str) or transport not in TRANSPORTS:
            raise ValueError
        if "service" in facts:
            service = facts["service"]
            if not isinstance(service, str) or not 1 <= len(service) <= 128 or any(
                    ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in service):
                raise ValueError
    except (ValueError, TypeError, OverflowError):
        raise IdentityError("INVALID_OBSERVED_FACT") from None
    return ("flowweft:flow:v1|" + "|".join(str(facts[field]) for field in KEY_FIELDS)).encode("utf-8")


def stable_flow_id(facts: dict) -> str:
    return hashlib.sha256(canonical_identity(facts)).hexdigest()


def observation_facts(observation: dict) -> dict:
    """Remove only known lineage fields, rejecting unknown inference fields."""
    if not isinstance(observation, dict):
        raise IdentityError("INVALID_OBSERVED_FACT")
    return {key: value for key, value in observation.items()
            if key not in (*IDENTITY_FIELDS, "source_row_number", "flow_id")}


@dataclass(frozen=True)
class IndexedFact:
    canonical: bytes
    values: tuple


class FlowIndex:
    """One workspace's bounded exact identity index; not an authority itself."""
    def __init__(self, *, limit: int = MAX_WORKSPACE_IDENTITIES):
        self.limit = limit
        self._entries: dict[str, IndexedFact] = {}
        self.duplicates = 0

    @property
    def count(self) -> int:
        return len(self._entries)

    def ids(self) -> list[str]:
        return sorted(self._entries)

    def add(self, facts: dict, claimed_id: str | None = None) -> tuple[str, bool]:
        canonical = canonical_identity(facts)
        flow_id = stable_flow_id(facts)
        if claimed_id is not None and claimed_id != flow_id:
            raise IdentityError("FLOW_ID_MISMATCH")
        values = tuple(facts.get(key) for key in (*VALUE_FIELDS, "service"))
        previous = self._entries.get(flow_id)
        if previous is not None:
            if previous.canonical != canonical:
                raise IdentityError("FLOW_ID_COLLISION")
            if previous.values != values:
                raise IdentityError("FLOW_FACT_CONFLICT")
            self.duplicates += 1
            return flow_id, False
        if self.count >= self.limit:
            raise IdentityError("IDENTITY_LIMIT_EXCEEDED")
        self._entries[flow_id] = IndexedFact(canonical, values)
        return flow_id, True

    def add_observation(self, observation: dict) -> tuple[str, bool]:
        if not isinstance(observation.get("flow_id"), str):
            raise IdentityError("FLOW_ID_MISMATCH")
        return self.add(observation_facts(observation), observation["flow_id"])


class IdentityReceipt(TypedDict):
    schema_version: Literal[1]
    kind: Literal["identity-receipt"]
    status: Literal["preview_complete"]
    scope: Literal["identity-only"]
    committed: Literal[False]
    retained: Literal[False]
    batch_id: str
    source_bytes: int
    row_count: int
    unique_count: int
    duplicate_count: int
    rejected_count: int
    flow_id_examples: list[str]
    duplicate_row_examples: list[int]
    coverage: Coverage


class BatchIdentity:
    """Consume C08's verified row stream, producing a closed C04 batch result."""
    def __init__(self, descriptor: dict):
        self.descriptor = validate_input(descriptor)
        self.lineage = {field: descriptor[field] for field in IDENTITY_FIELDS}
        self.index = FlowIndex(limit=descriptor["row_count"])
        self.observations: list[dict] = []
        self.duplicates: list[int] = []
        self.quarantine: list[dict] = []
        self.next_row = 1

    def accept(self, columns: list[str], row: list[str], number: int, budget: Budget) -> None:
        budget.check()
        if number != self.next_row or number > self.descriptor["row_count"] or len(columns) != len(row):
            raise IdentityError("IDENTITY_ROW_ACCOUNTING_FAILED")
        self.next_row += 1
        cells = dict(zip(columns, row))
        try:
            values = {field: cells[column] for field, column in self.descriptor["mapping"].items()}
        except KeyError:
            raise IdentityError("FLOW_SCHEMA_MAPPING_REQUIRED") from None
        outcome = normalize_row(values, number, timestamp_unit=self.descriptor["timestamp_unit"],
                                duration_unit=self.descriptor["duration_unit"])
        lineage = {**self.lineage, "source_row_number": number}
        if outcome["status"] == "rejected":
            self.quarantine.append({**lineage, "reason_code": outcome["reason_code"]})
        else:
            facts = outcome["normalized"]
            assert facts is not None
            flow_id, unique = self.index.add(facts)
            if unique:
                self.observations.append({**lineage, **facts, "flow_id": flow_id})
            else:
                self.duplicates.append(number)
        budget.check()

    def batch_result(self, count: int, budget: Budget | None = None) -> dict:
        if count != self.descriptor["row_count"] or count != self.next_row - 1:
            raise IdentityError("IDENTITY_ROW_ACCOUNTING_FAILED")
        result = {
            "schema_version": 1, "kind": "batch-result", **self.lineage,
            "source_format": self.descriptor["source_format"], "received_row_count": count,
            "accepted_row_count": len(self.observations), "duplicate_row_count": len(self.duplicates),
            "quarantined_row_count": len(self.quarantine), "observations": self.observations,
            "duplicate_source_rows": self.duplicates, "quarantine": self.quarantine,
        }
        validate_batch_result(result, self.descriptor, budget)
        return result

    def receipt(self, count: int, budget: Budget | None = None) -> IdentityReceipt:
        result = self.batch_result(count, budget)
        return {
            "schema_version": 1, "kind": "identity-receipt", "status": "preview_complete",
            "scope": "identity-only", "committed": False, "retained": False,
            "batch_id": self.descriptor["batch_id"], "source_bytes": self.descriptor["source_bytes"],
            "row_count": count, "unique_count": result["accepted_row_count"],
            "duplicate_count": result["duplicate_row_count"], "rejected_count": result["quarantined_row_count"],
            "flow_id_examples": self.index.ids()[:MAX_PREVIEW],
            "duplicate_row_examples": self.duplicates[:MAX_PREVIEW],
            "coverage": coverage_report(result, self.descriptor, budget),
        }
