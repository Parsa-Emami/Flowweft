"""C12 immutable, typed observed-flow partitions on the existing local authority.

Source, result and partition blobs share a single versioned manifest publication.
No database migration, query projection authority, or browser mutation is added.
"""
from __future__ import annotations

import importlib.metadata
from typing import TypedDict

from flowweft.contracts import ContractError, validate_input
from flowweft.storage.metadata import MetadataStore, StorageError, digest, _id

MAX_PARTITION = 16 * 1024 * 1024
MAX_ROWS = 10_000
FORMAT = "parquet-v1"
PROVIDER_VERSION = "26.0.1"
TEXT = ("flow_id", "workspace_id", "data_source_id", "batch_id",
        "input_digest_sha256", "mapping_version", "parser_version",
        "event_time_utc", "src_ip", "dst_ip", "transport")
INTEGERS = ("source_row_number", "src_port", "dst_port", "duration_ms",
            "orig_bytes", "resp_bytes", "orig_packets", "resp_packets")


class PartitionReceipt(TypedDict):
    schema_version: int
    status: str
    workspace_id: str
    operation_id: str
    batch_id: str
    revision: int
    source_sha256: str
    result_sha256: str
    partition_id: str
    partition_sha256: str
    partition_rows: int
    partition_format: str


def _provider():
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
        if importlib.metadata.version("pyarrow") != PROVIDER_VERSION:
            raise StorageError("PARTITION_PROVIDER_VERSION_MISMATCH")
        return pa, pq
    except (ImportError, importlib.metadata.PackageNotFoundError):
        raise StorageError("PARTITION_PROVIDER_UNAVAILABLE") from None


def _table(pa, rows: list[dict]):
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise StorageError("STORAGE_LIMIT")
    # Explicit v1 Arrow schema: even all-quarantined batches and absent service
    # retain a stable, typed schema. Only validated C04 observations enter it.
    schema = pa.schema(
        [pa.field(key, pa.string(), nullable=False) for key in TEXT]
        + [pa.field(key, pa.int64(), nullable=False) for key in INTEGERS]
        + [pa.field("service", pa.string(), nullable=True)]
    )
    required = set(TEXT + INTEGERS)
    for row in rows:
        if (not isinstance(row, dict) or not required.issubset(row)
                or row.keys() - (required | {"service"})):
            raise StorageError("INVALID_CONTRACT")
    return pa.Table.from_pylist(rows, schema=schema)


def encode_partition(rows: list[dict]) -> bytes:
    pa, pq = _provider()
    try:
        table = _table(pa, rows)
        if table.nbytes > MAX_PARTITION:
            raise StorageError("STORAGE_LIMIT")
        sink = pa.BufferOutputStream()
        pq.write_table(table, sink, version="2.6", compression="NONE",
                       use_dictionary=False, row_group_size=1024, write_statistics=True)
        raw = sink.getvalue().to_pybytes()
        if not 1 <= len(raw) <= MAX_PARTITION:
            raise StorageError("STORAGE_LIMIT")
        verify_partition(raw, rows)
        return raw
    except StorageError:
        raise
    except (pa.ArrowException, ValueError, TypeError, OSError):
        raise StorageError("PARTITION_ENCODE_FAILED") from None


def verify_partition(raw: bytes, rows: list[dict]) -> None:
    """Check bytes, schema, row count and every observed value before visibility.

    Hash checking belongs to the manifest adapter; this additionally rejects
    correct-hash but wrong-schema/lineage payloads. Read only bounded in-memory
    bytes from the already private, hash-checked blob, never a caller path.
    """
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_PARTITION:
        raise StorageError("STORAGE_CORRUPT")
    pa, pq = _provider()
    try:
        expected = _table(pa, rows)
        file = pq.ParquetFile(pa.BufferReader(raw))
        metadata = file.metadata
        if (metadata.num_rows != len(rows) or metadata.num_row_groups > 10
                or not file.schema_arrow.equals(expected.schema, check_metadata=True)):
            raise StorageError("STORAGE_CORRUPT")
        # Reject unexpectedly expansive or externally referenced column chunks.
        total = 0
        for index in range(metadata.num_row_groups):
            group = metadata.row_group(index)
            if group.num_rows > 1024:
                raise StorageError("STORAGE_CORRUPT")
            for column in range(group.num_columns):
                chunk = group.column(column)
                if chunk.file_path or chunk.total_uncompressed_size < 0:
                    raise StorageError("STORAGE_CORRUPT")
                total += chunk.total_uncompressed_size
        if total > 2 * MAX_PARTITION:
            raise StorageError("STORAGE_CORRUPT")
        actual = file.read(use_threads=False)
        if not actual.equals(expected, check_metadata=True):
            raise StorageError("STORAGE_CORRUPT")
    except StorageError:
        raise
    except (pa.ArrowException, ValueError, TypeError, OSError):
        raise StorageError("STORAGE_CORRUPT") from None


class ParquetStore(MetadataStore):
    """Trusted local owner path. New batches are source-derived, never proposals."""

    def commit_partition(self, token: str | None, operation_id: str,
                         descriptor: object, source: bytes) -> PartitionReceipt:
        # Consume before processing any source, including failed provider calls.
        self.authority.consume(token, self.workspace, operation_id, "commit")
        from flowweft.importers.identity_batch import build_batch
        from flowweft.core.identity import IdentityError
        from flowweft.core.normalize import RowError
        from flowweft.http.upload import UploadError
        from flowweft.importers.schema import SchemaError
        try:
            batch = validate_input(descriptor)
            if batch["workspace_id"] != self.workspace:
                raise StorageError("ACCESS_DENIED")
            result = build_batch(source, batch)
        except (ContractError, IdentityError, RowError, UploadError, SchemaError) as error:
            raise StorageError(error.code) from None
        partition = encode_partition(result["observations"])
        return self._commit(operation_id, batch, result, source, partition=partition)

    def partition_summary(self, token: str | None) -> dict:
        self.authority.consume(token, self.workspace, "recover", "recover")
        with self._locked() as fd:
            state = self._manifest(fd)
            records = sorted(state["operations"].values(), key=lambda row: row["revision"])
            partitions = [
                {"partition_id": row["partition_sha256"], "partition_sha256": row["partition_sha256"],
                 "partition_format": FORMAT, "partition_rows": row["partition_rows"],
                 "batch_id": row["batch_id"], "revision": row["revision"],
                 "source_sha256": row["source_sha256"], "result_sha256": row["result_sha256"]}
                for row in records if "partition_sha256" in row
            ]
            return {"schema_version": 1, "kind": "partition-manifest-receipt",
                    "workspace_id": self.workspace, "revision": state["revision"],
                    "partition_count": len(partitions),
                    "legacy_batches": len(records) - len(partitions),
                    "partition_rows": sum(row["partition_rows"] for row in partitions),
                    "partitions": partitions, "status": "recovered"}

    def read_partition(self, token: str | None, batch_id: str) -> bytes:
        self.authority.consume(token, self.workspace, batch_id, "partition-read")
        if not _id(batch_id):
            raise StorageError("ACCESS_DENIED")
        with self._locked() as fd:
            state = self._manifest(fd)
            record = next((row for row in state["operations"].values()
                           if row["batch_id"] == batch_id and "partition_sha256" in row), None)
            if record is None:
                raise StorageError("PARTITION_NOT_FOUND")
            raw = self._read(fd, "blob-" + record["partition_sha256"], record["partition_size"])
            if len(raw) != record["partition_size"] or digest(raw) != record["partition_sha256"]:
                raise StorageError("STORAGE_CORRUPT")
            return raw
