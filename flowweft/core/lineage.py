"""C17: fail-closed feature schema and exact immutable inference lineage.

No caller-provided feature table is an authority. The capture is produced by
the same locked C14 snapshot that constructs the C15 feature receipt.
"""
from __future__ import annotations

from typing import Callable, TypedDict

from flowweft.analytics.query import PROJECTION
from flowweft.features.extract import derive_row, MAX_FEATURE_ROWS, MAX_TABLE_BYTES
from flowweft.storage.metadata import StorageError, canonical, digest, _hash, _id

# Frozen independently of the current feature_schema() implementation.
# Changing the schema or arithmetic contract requires a new detector version.
SCHEMA_ID = "flowweft-observed-flow"
SCHEMA_VERSION = 1
SCHEMA_SHA256 = "d5f1fc88ced074d669dee866907f171a2016c14d9288e216e77877e72f23271a"
COUNTERS = ("orig_bytes", "resp_bytes", "orig_packets", "resp_packets")


class SourceReference(TypedDict):
    workspace_id: str
    data_source_id: str
    batch_id: str
    input_digest_sha256: str
    mapping_version: str
    parser_version: str
    source_row_number: int
    partition_id: str
    result_sha256: str
    observed_fact_sha256: str


class SourceBinding(TypedDict):
    schema_version: int
    workspace_id: str
    revision: int
    feature_schema_sha256: str
    feature_table_sha256: str
    partitions: list[dict]
    observations: dict[str, SourceReference]


def bind_features(receipt: object, capture: object, workspace: str, *,
                  check: Callable[[], None] = lambda: None) -> SourceBinding:
    """Validate the exact trusted feature receipt before any detector evaluation."""
    check()
    if not isinstance(receipt, dict) or any(key not in receipt for key in (
            "feature_schema", "feature_schema_id", "feature_schema_version",
            "feature_schema_sha256")):
        raise StorageError("INFERENCE_SCHEMA_MISSING")
    if (receipt["feature_schema_id"] != SCHEMA_ID
            or type(receipt["feature_schema_version"]) is not int
            or receipt["feature_schema_version"] != SCHEMA_VERSION
            or receipt["feature_schema_sha256"] != SCHEMA_SHA256
            or digest(canonical(receipt["feature_schema"])) != SCHEMA_SHA256):
        raise StorageError("INFERENCE_SCHEMA_MISMATCH")
    if (receipt.get("kind") != "derived-feature-receipt"
            or type(receipt.get("schema_version")) is not int or receipt["schema_version"] != 1
            or receipt.get("workspace_id") != workspace or receipt.get("committed") is not False):
        raise StorageError("INFERENCE_LINEAGE_MISMATCH")
    rows = receipt.get("rows")
    if not isinstance(rows, list) or len(rows) > MAX_FEATURE_ROWS:
        raise StorageError("INFERENCE_FEATURE_INVALID")
    check()
    payload = canonical({"feature_schema_sha256": SCHEMA_SHA256, "rows": rows})
    if len(payload) > MAX_TABLE_BYTES or digest(payload) != receipt.get("feature_table_sha256"):
        raise StorageError("INFERENCE_FEATURE_MISMATCH")
    if (not isinstance(capture, dict) or set(capture) != {"partitions", "observations"}
            or not isinstance(capture["partitions"], list) or not isinstance(capture["observations"], dict)):
        raise StorageError("INFERENCE_LINEAGE_MISSING")
    partitions, refs = capture["partitions"], capture["observations"]
    revision = receipt.get("revision")
    if type(revision) is not int or revision < 1 or len(partitions) != revision:
        raise StorageError("INFERENCE_LINEAGE_MISMATCH")
    by_id = {}
    for ordinal, part in enumerate(partitions, 1):
        check()
        if (not isinstance(part, dict) or set(part) != {
                "partition_id", "batch_id", "revision", "source_sha256", "result_sha256", "partition_rows"}
                or not all(_hash(part[k]) for k in ("partition_id", "source_sha256", "result_sha256"))
                or not _id(part["batch_id"]) or type(part["revision"]) is not int
                or part["revision"] != ordinal or part["partition_id"] in by_id
                or type(part["partition_rows"]) is not int or not 0 <= part["partition_rows"] <= 10_000):
            raise StorageError("INFERENCE_LINEAGE_MISMATCH")
        by_id[part["partition_id"]] = part
    if (receipt.get("partition_ids") != list(by_id)
            or type(receipt.get("row_count")) is not int or receipt["row_count"] != len(rows)
            or type(receipt.get("unique_observations")) is not int or receipt["unique_observations"] != len(rows)
            or type(receipt.get("input_rows")) is not int
            or receipt["input_rows"] != sum(p["partition_rows"] for p in partitions)
            or type(receipt.get("duplicate_rows")) is not int
            or receipt["duplicate_rows"] != receipt["input_rows"] - len(rows)
            or receipt["duplicate_rows"] < 0 or len(refs) != len(rows)
            or receipt.get("status") != ("complete" if rows else "no_valid_observations")):
        raise StorageError("INFERENCE_LINEAGE_MISMATCH")
    previous = ""
    for row in rows:
        check()
        if not isinstance(row, dict) or not _hash(row.get("flow_id")) or row["flow_id"] <= previous:
            raise StorageError("INFERENCE_FEATURE_INVALID")
        flow_id = row["flow_id"]
        previous = flow_id
        ref = refs.get(flow_id)
        if not isinstance(ref, dict) or set(ref) != set(SourceReference.__annotations__):
            raise StorageError("INFERENCE_LINEAGE_MISSING")
        if not _hash(ref["partition_id"]):
            raise StorageError("INFERENCE_LINEAGE_MISMATCH")
        part = by_id.get(ref["partition_id"])
        if (part is None or ref["workspace_id"] != workspace
                or ref["batch_id"] != part["batch_id"]
                or ref["input_digest_sha256"] != part["source_sha256"]
                or ref["result_sha256"] != part["result_sha256"]
                or not all(_id(ref[k]) for k in ("data_source_id", "mapping_version", "parser_version"))
                or not _hash(ref["observed_fact_sha256"])
                or type(ref["source_row_number"]) is not int or not 1 <= ref["source_row_number"] <= 10_000):
            raise StorageError("INFERENCE_LINEAGE_MISMATCH")
        # Re-derive every feature from its observed projection; a valid-looking
        # self-rehashed table with modified measurements is not accepted.
        try:
            observed = {key: row[key] for key in PROJECTION}
            for field in COUNTERS:
                value = observed[field]
                if not isinstance(value, str) or len(value) > 16 or not value.isascii() or not value.isdecimal():
                    raise ValueError
                observed[field] = int(value)
            expected = derive_row(observed)
        except (KeyError, ValueError, StorageError):
            raise StorageError("INFERENCE_FEATURE_INVALID") from None
        if canonical(expected) != canonical(row) or digest(canonical(observed)) != ref["observed_fact_sha256"]:
            raise StorageError("INFERENCE_FEATURE_MISMATCH")
    check()
    return {"schema_version": 1, "workspace_id": workspace, "revision": revision,
            "feature_schema_sha256": SCHEMA_SHA256, "feature_table_sha256": receipt["feature_table_sha256"],
            "partitions": partitions, "observations": refs}
