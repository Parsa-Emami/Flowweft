"""C14 read-only, allowlisted DuckDB queries over one committed snapshot.

The source of truth is C12's manifest, not DuckDB. No user SQL, extension,
file scan, arbitrary expression, remote access or persisted database.
"""
from __future__ import annotations

from dataclasses import dataclass
import importlib.metadata
from threading import Event, Thread
from time import monotonic
from typing import TypedDict

from flowweft.core.identity import FlowIndex, IdentityError
from flowweft.storage.metadata import MANIFEST, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore, MAX_PARTITION, _provider

DUCKDB_VERSION = "2.0.1"
MAX_INPUT_ROWS = 50_000
MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_PARTITIONS = 32
MAX_LIMIT = 100
MAX_TIMEOUT_MS = 10_000
MEMORY_LIMIT = "64MB"
PROJECTION = (
    "flow_id", "event_time_utc", "src_ip", "src_port", "dst_ip", "dst_port",
    "transport", "duration_ms", "orig_bytes", "resp_bytes", "orig_packets", "resp_packets",
)
# Values bound as parameters; no interpolation from an untrusted request.
# Exact integer sums are strings on the JSON boundary to preserve >2**53.
TOTALS = ("count(*) AS flow_count, coalesce(sum(orig_bytes), 0)::VARCHAR AS orig_bytes, "
          "coalesce(sum(resp_bytes), 0)::VARCHAR AS resp_bytes")
SHAPES = {
    "summary": ("SELECT " + TOTALS + " FROM observed", ()),
    "by-transport": ("SELECT transport, " + TOTALS + " FROM observed GROUP BY transport "
                     "ORDER BY flow_count DESC, transport ASC LIMIT ?", ("transport",)),
    "top-endpoint-pairs": (
        "SELECT src_ip, dst_ip, " + TOTALS + " FROM observed GROUP BY src_ip, dst_ip "
        "ORDER BY flow_count DESC, src_ip ASC, dst_ip ASC LIMIT ?", ("src_ip", "dst_ip")),
}


class QueryReceipt(TypedDict):
    schema_version: int
    kind: str
    workspace_id: str
    revision: int
    query: str
    partition_ids: list[str]
    input_rows: int
    unique_observations: int
    duplicate_rows: int
    rows: list[dict]
    status: str
    truncated: bool
    committed: bool


@dataclass
class QueryBudget:
    deadline: float
    cancelled: Event

    def reason(self) -> str | None:
        if self.cancelled.is_set():
            return "QUERY_CANCELLED"
        if monotonic() >= self.deadline:
            return "QUERY_DEADLINE_EXCEEDED"
        return None

    def check(self) -> None:
        reason = self.reason()
        if reason:
            raise StorageError(reason)


def _duckdb():
    try:
        import duckdb
        if importlib.metadata.version("duckdb") != DUCKDB_VERSION:
            raise StorageError("QUERY_PROVIDER_VERSION_MISMATCH")
        return duckdb
    except (ImportError, importlib.metadata.PackageNotFoundError):
        raise StorageError("QUERY_PROVIDER_UNAVAILABLE") from None


def _connect(duckdb):
    return duckdb.connect(":memory:", config={
        "threads": "1", "memory_limit": MEMORY_LIMIT,
        "enable_external_access": "false", "autoload_known_extensions": "false",
        "autoinstall_known_extensions": "false", "max_temp_directory_size": "0B",
    })


def _execute(connection, duckdb, sql: str, params: list, budget: QueryBudget):
    """Watch the actual DuckDB operation; always join before closing connection.

    This private function receives only fixed SQL from SHAPES in production.
    Interrupt is cooperative; the bounded Arrow/manifest reads check deadlines
    between files and decode steps rather than claiming a hard real-time bound.
    """
    budget.check()
    done = Event()
    interrupted = []

    def monitor():
        while not done.wait(0.005):
            reason = budget.reason()
            if reason:
                interrupted.append(reason)
                connection.interrupt()
                return

    thread = Thread(target=monitor, name="flowweft-query-watchdog", daemon=True)
    thread.start()
    try:
        cursor = connection.execute(sql, params)
        names = [item[0] for item in cursor.description]
        rows = [dict(zip(names, values)) for values in cursor.fetchall()]
    except duckdb.Error as error:
        reason = budget.reason()
        if reason or interrupted:
            raise StorageError(reason or interrupted[0]) from None
        if isinstance(error, duckdb.OutOfMemoryException):
            raise StorageError("QUERY_MEMORY_LIMIT") from None
        raise StorageError("QUERY_EXECUTION_FAILED") from None
    finally:
        done.set()
        thread.join()
    if interrupted:
        raise StorageError(interrupted[0])
    budget.check()
    return rows


def _snapshot(store: ParquetStore, budget: QueryBudget, *, lineage: dict | None = None):
    """Capture immutable data and provenance under one existing writer lock."""
    pa, pq = _provider()
    index = FlowIndex(limit=MAX_INPUT_ROWS)
    facts = []
    partition_ids = []
    if lineage is not None:
        lineage.clear()
        lineage.update(partitions=[], observations={})
    with store._locked() as fd:
        budget.check()
        import os
        if MANIFEST not in os.listdir(fd):
            raise StorageError("QUERY_NO_PARTITIONS")
        state = store._manifest(fd, check=budget.check)
        records = sorted(state["operations"].values(), key=lambda row: row["revision"])
        if not records:
            raise StorageError("QUERY_NO_PARTITIONS")
        if any("partition_sha256" not in row for row in records):
            raise StorageError("QUERY_LEGACY_PARTITIONS")
        # Bounds apply to the entire workspace snapshot, before query execution.
        input_rows = sum(row["partition_rows"] for row in records)
        if (len(records) > MAX_PARTITIONS or input_rows > MAX_INPUT_ROWS
                or sum(row["partition_size"] for row in records) > MAX_INPUT_BYTES):
            raise StorageError("QUERY_INPUT_LIMIT")
        for record in records:
            budget.check()
            key = record["partition_sha256"]
            raw = store._read(fd, "blob-" + key, MAX_PARTITION)
            if len(raw) != record["partition_size"] or digest(raw) != key:
                raise StorageError("STORAGE_CORRUPT")
            partition_ids.append(key)
            if lineage is not None:
                lineage["partitions"].append({"partition_id": key, **{field: record[field] for field in (
                    "batch_id", "revision", "source_sha256", "result_sha256", "partition_rows")}})
            table = pq.ParquetFile(pa.BufferReader(raw)).read(use_threads=False)
            budget.check()
            for row in table.to_pylist():
                budget.check()
                # Nullable Arrow service means absent in the C04 contract.
                if row.get("service") is None:
                    row.pop("service", None)
                if row["workspace_id"] != store.workspace:
                    raise StorageError("ACCESS_DENIED")
                try:
                    _, unique = index.add_observation(row)
                except IdentityError as error:
                    raise StorageError(error.code) from None
                if unique:
                    observed = {key: row[key] for key in PROJECTION}
                    facts.append(observed)
                    if lineage is not None:
                        lineage["observations"][row["flow_id"]] = {
                            **{field: row[field] for field in ("workspace_id", "data_source_id", "batch_id",
                                "input_digest_sha256", "mapping_version", "parser_version", "source_row_number")},
                            "partition_id": record["partition_sha256"], "result_sha256": record["result_sha256"],
                            "observed_fact_sha256": digest(canonical(observed)),
                        }
        if index.count + index.duplicates != input_rows:
            raise StorageError("STORAGE_CORRUPT")
        revision = state["revision"]
    budget.check()
    schema = pa.schema([(key, pa.string() if key in (
        "flow_id", "event_time_utc", "src_ip", "dst_ip", "transport") else pa.int64())
                        for key in PROJECTION])
    return (pa.Table.from_pylist(facts, schema=schema), revision,
            partition_ids, input_rows, index.count, index.duplicates)


def query(store: ParquetStore, token: str | None, shape: str, *, limit: int = 20,
          timeout_ms: int = MAX_TIMEOUT_MS, cancelled: Event | None = None) -> QueryReceipt:
    """Trusted local caller; one-use read capability is scoped to query shape."""
    if not isinstance(shape, str) or shape not in SHAPES:
        raise StorageError("QUERY_SHAPE_NOT_ALLOWED")
    store.authority.consume(token, store.workspace, shape, "query")
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise StorageError("QUERY_INPUT_LIMIT")
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= MAX_TIMEOUT_MS:
        raise StorageError("QUERY_INPUT_LIMIT")
    budget = QueryBudget(monotonic() + timeout_ms / 1000, cancelled or Event())
    budget.check()
    duckdb = _duckdb()
    table, revision, ids, input_rows, unique, duplicates = _snapshot(store, budget)
    budget.check()
    connection = None
    try:
        connection = _connect(duckdb)
        connection.register("observed", table)
        sql, grouping = SHAPES[shape]
        rows = _execute(connection, duckdb, sql, [limit + 1] if grouping else [], budget)
    except duckdb.Error as error:
        reason = budget.reason()
        if reason:
            raise StorageError(reason) from None
        if isinstance(error, duckdb.OutOfMemoryException):
            raise StorageError("QUERY_MEMORY_LIMIT") from None
        raise StorageError("QUERY_EXECUTION_FAILED") from None
    finally:
        if connection is not None:
            connection.close()
    truncated = bool(grouping and len(rows) > limit)
    budget.check()
    return {"schema_version": 1, "kind": "observed-query-receipt",
            "workspace_id": store.workspace, "revision": revision, "query": shape,
            "partition_ids": ids, "input_rows": input_rows,
            "unique_observations": unique, "duplicate_rows": duplicates,
            "rows": rows[:limit], "status": "truncated" if truncated else "complete",
            "truncated": truncated, "committed": False}
