"""C15: versioned, deterministic features from the validated C14 snapshot.

The feature table is derived data, not an authoritative observed batch or an
inference result. Its content hash is independent of row and import order.
"""
from __future__ import annotations

from threading import Event
from time import monotonic
from typing import TypedDict

from flowweft.analytics import query as analytics
from flowweft.core.identity import IdentityError, stable_flow_id
from flowweft.storage.metadata import StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore

SCHEMA_ID = "flowweft-observed-flow"
SCHEMA_VERSION = 1
SCHEMA_SCOPE = SCHEMA_ID + ".v1"
MAX_FEATURE_ROWS = 10_000
MAX_TABLE_BYTES = 8 * 1024 * 1024

# This layout and its arithmetic are immutable for v1. A semantic change
# requires a new version, not a mutable field or a runtime expression.
_FIELDS = (
    ("flow_id", "sha256", "observed identity reference"),
    ("event_time_utc", "utc-milliseconds", "observed timestamp reference"),
    ("src_ip", "canonical-ip", "observed source endpoint reference"),
    ("src_port", "integer", "observed source port reference"),
    ("dst_ip", "canonical-ip", "observed destination endpoint reference"),
    ("dst_port", "integer", "observed destination port reference"),
    ("transport", "string", "observed transport reference"),
    ("duration_ms", "integer", "observed duration in milliseconds"),
    ("orig_bytes", "decimal-string", "observed original direction bytes"),
    ("resp_bytes", "decimal-string", "observed response direction bytes"),
    ("orig_packets", "decimal-string", "observed original direction packets"),
    ("resp_packets", "decimal-string", "observed response direction packets"),
    ("total_bytes", "decimal-string", "orig_bytes + resp_bytes"),
    ("total_packets", "decimal-string", "orig_packets + resp_packets"),
    ("bytes_per_second", "nullable-rational", "total_bytes * 1000 / duration_ms"),
    ("packets_per_second", "nullable-rational", "total_packets * 1000 / duration_ms"),
    ("response_byte_share", "nullable-rational", "resp_bytes / total_bytes"),
)


class Ratio(TypedDict):
    numerator: str
    denominator: str


class FeatureRow(TypedDict):
    flow_id: str
    event_time_utc: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    transport: str
    duration_ms: int
    orig_bytes: str
    resp_bytes: str
    orig_packets: str
    resp_packets: str
    total_bytes: str
    total_packets: str
    bytes_per_second: Ratio | None
    packets_per_second: Ratio | None
    response_byte_share: Ratio | None


class FeatureReceipt(TypedDict):
    schema_version: int
    kind: str
    workspace_id: str
    revision: int
    partition_ids: list[str]
    input_rows: int
    unique_observations: int
    duplicate_rows: int
    feature_schema_id: str
    feature_schema_version: int
    feature_schema_sha256: str
    feature_table_sha256: str
    feature_schema: dict
    rows: list[FeatureRow]
    row_count: int
    status: str
    committed: bool


def feature_schema(schema_id: str = SCHEMA_ID, version: int = SCHEMA_VERSION) -> dict:
    if schema_id != SCHEMA_ID or type(version) is not int or version != SCHEMA_VERSION:
        raise StorageError("FEATURE_SCHEMA_UNSUPPORTED")
    return {
        "id": SCHEMA_ID, "version": SCHEMA_VERSION, "kind": "derived-flow-features",
        "order": "flow_id ascending", "cardinality": "one row per unique observed flow",
        "arithmetic": "exact nonnegative integers; decimal strings for counters and rational components",
        "rational_encoding": "unreduced numerator/denominator decimal strings; null if denominator is zero",
        "fields": [{"name": name, "type": field_type, "definition": definition}
                   for name, field_type, definition in _FIELDS],
    }


def _ratio(numerator: int, denominator: int) -> Ratio | None:
    return None if denominator == 0 else {"numerator": str(numerator), "denominator": str(denominator)}


def derive_row(observed: dict) -> FeatureRow:
    if not isinstance(observed, dict) or set(observed) != set(analytics.PROJECTION):
        raise StorageError("FEATURE_INVALID_OBSERVATION")
    try:
        if stable_flow_id({key: value for key, value in observed.items() if key != "flow_id"}) != observed["flow_id"]:
            raise StorageError("FEATURE_INVALID_OBSERVATION")
    except IdentityError:
        raise StorageError("FEATURE_INVALID_OBSERVATION") from None
    duration = observed["duration_ms"]
    total_bytes = observed["orig_bytes"] + observed["resp_bytes"]
    total_packets = observed["orig_packets"] + observed["resp_packets"]
    return {
        **{key: observed[key] for key in (
            "flow_id", "event_time_utc", "src_ip", "src_port", "dst_ip", "dst_port", "transport", "duration_ms")},
        **{key: str(observed[key]) for key in ("orig_bytes", "resp_bytes", "orig_packets", "resp_packets")},
        "total_bytes": str(total_bytes),
        "total_packets": str(total_packets),
        "bytes_per_second": _ratio(total_bytes * 1000, duration),
        "packets_per_second": _ratio(total_packets * 1000, duration),
        "response_byte_share": _ratio(observed["resp_bytes"], total_bytes),
    }


def extract_features(store: ParquetStore, token: str | None, *,
                     schema_id: str = SCHEMA_ID, schema_version: int = SCHEMA_VERSION,
                     timeout_ms: int = analytics.MAX_TIMEOUT_MS,
                     cancelled: Event | None = None, _lineage: dict | None = None) -> FeatureReceipt:
    schema = feature_schema(schema_id, schema_version)
    store.authority.consume(token, store.workspace, SCHEMA_SCOPE, "features")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= analytics.MAX_TIMEOUT_MS:
        raise StorageError("QUERY_INPUT_LIMIT")
    budget = analytics.QueryBudget(monotonic() + timeout_ms / 1000, cancelled or Event())
    budget.check()
    # This uses C14's verified, bounded Parquet snapshot. It never reads a
    # caller-controlled file or SQL string, or treats a projection as authority.
    table, revision, ids, input_rows, unique, duplicates = analytics._snapshot(store, budget, lineage=_lineage)
    if unique > MAX_FEATURE_ROWS:
        raise StorageError("FEATURE_INPUT_LIMIT")
    schema_hash = digest(canonical(schema))
    rows: list[FeatureRow] = []
    encoded_bytes = 0
    for observed in table.to_pylist():
        budget.check()
        row = derive_row(observed)
        encoded_bytes += len(canonical(row)) + 1
        if encoded_bytes > MAX_TABLE_BYTES:
            raise StorageError("FEATURE_OUTPUT_LIMIT")
        rows.append(row)
    rows.sort(key=lambda row: row["flow_id"])
    budget.check()
    if len(rows) != unique or len({row["flow_id"] for row in rows}) != unique:
        raise StorageError("STORAGE_CORRUPT")
    # The semantic table is independent of input partition order and workspace;
    # provenance remains in the receipt and is deliberately not erased.
    payload = canonical({"feature_schema_sha256": schema_hash, "rows": rows})
    if len(payload) > MAX_TABLE_BYTES:
        raise StorageError("FEATURE_OUTPUT_LIMIT")
    table_hash = digest(payload)
    budget.check()
    return {
        "schema_version": 1, "kind": "derived-feature-receipt",
        "workspace_id": store.workspace, "revision": revision,
        "partition_ids": ids, "input_rows": input_rows,
        "unique_observations": unique, "duplicate_rows": duplicates,
        "feature_schema_id": SCHEMA_ID, "feature_schema_version": SCHEMA_VERSION,
        "feature_schema_sha256": schema_hash, "feature_table_sha256": table_hash,
        "feature_schema": schema, "rows": rows, "row_count": len(rows),
        "status": "complete" if rows else "no_valid_observations", "committed": False,
    }
