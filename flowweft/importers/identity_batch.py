"""Trusted local owner workflow: exact source -> normalized identity -> C05 commit.

No HTTP write route, no automatic import, no arbitrary external filesystem access.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
from time import monotonic

from flowweft.contracts import Budget, ContractError, MAX_DESCRIPTOR_BYTES, decode_descriptor, validate_input
from flowweft.core.identity import BatchIdentity, IdentityError
from flowweft.core.normalize import RowError
from flowweft.http.upload import MAX_UPLOAD_BYTES, UploadError, inspect_staged
from flowweft.importers.schema import SAFE_NAME, SchemaError
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError, canonical


def read_private_input(root: Path, name: str, maximum: int) -> bytes:
    if not isinstance(name, str) or not SAFE_NAME.fullmatch(name):
        raise UploadError("UNSAFE_SOURCE_PATH")
    directory = fd = None
    try:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise UploadError("UNSAFE_SOURCE_PATH")
        if not 1 <= info.st_size <= maximum:
            raise UploadError("SIZE_LIMIT_EXCEEDED")
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(maximum + 1)
        if len(data) != info.st_size or len(data) > maximum:
            raise UploadError("SOURCE_SIZE_MISMATCH")
        return data
    except OSError:
        raise UploadError("UNSAFE_SOURCE_PATH") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


def build_batch(source: bytes, descriptor: object, budget: Budget | None = None) -> dict:
    budget = budget or Budget(monotonic() + 12)
    batch = validate_input(descriptor, budget)
    if type(source) is not bytes or not 1 <= len(source) <= MAX_UPLOAD_BYTES:
        raise UploadError("SIZE_LIMIT_EXCEEDED")
    if len(source) != batch["source_bytes"]:
        raise UploadError("SOURCE_SIZE_MISMATCH")
    if hashlib.sha256(source).hexdigest() != batch["input_digest_sha256"]:
        raise UploadError("SOURCE_DIGEST_MISMATCH")
    collector = BatchIdentity(batch)
    count = inspect_staged(io.BytesIO(source), batch, budget, collector)
    return collector.batch_result(count, budget)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("commit", "summary", "coverage", "partition-commit", "partition-summary", "job-start", "job-resume", "query", "features", "baseline", "label-record", "label-list"))
    parser.add_argument("--store", type=Path, required=True, help="Existing private 0700 store")
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--input-root", type=Path)
    parser.add_argument("--source")
    parser.add_argument("--descriptor")
    parser.add_argument("--batch", help="Committed batch ID for coverage")
    parser.add_argument("--jobs", type=Path, help="Existing separate private job directory")
    parser.add_argument("--job-key", type=Path, help="Separate private owner-provisioned 32-byte HMAC key")
    parser.add_argument("--query", choices=("summary", "by-transport", "top-endpoint-pairs"))
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--timeout-ms", type=int, default=10000)
    parser.add_argument("--feature-schema")
    parser.add_argument("--feature-version", type=int, default=1)
    parser.add_argument("--baseline-start")
    parser.add_argument("--baseline-end")
    parser.add_argument("--evaluation-end")
    parser.add_argument("--detector-version", type=int, default=1)
    parser.add_argument("--labels", type=Path, help="Existing separate private label directory")
    parser.add_argument("--label-operation")
    parser.add_argument("--flow-id")
    parser.add_argument("--classification", choices=("benign", "suspicious", "confirmed_attack", "unknown"))
    parser.add_argument("--previous-label-id")
    args = parser.parse_args()
    try:
        authority = LocalAuthority()
        from flowweft.storage.parquet import ParquetStore
        store = ParquetStore(args.store, args.workspace, authority)
        if args.action in ("label-record", "label-list"):
            if args.labels is None:
                raise UploadError("MISSING_INPUT")
            from flowweft.labels.service import LabelService, LIST_SCOPE
            service = LabelService(store, args.labels)
            if args.action == "label-list":
                receipt = service.list_labels(authority.issue(args.workspace, LIST_SCOPE, "label-read"))
            else:
                if None in (args.label_operation, args.flow_id, args.classification):
                    raise UploadError("MISSING_INPUT")
                receipt = service.record(authority.issue(args.workspace, args.label_operation, "label-write"),
                                         args.label_operation, {"flow_id": args.flow_id,
                                             "classification": args.classification,
                                             "previous_label_id": args.previous_label_id})
        elif args.action == "baseline":
            if None in (args.baseline_start, args.baseline_end, args.evaluation_end):
                raise UploadError("MISSING_INPUT")
            from flowweft.detectors.baseline import detect, SCOPE
            receipt = detect(store, authority.issue(args.workspace, SCOPE, "baseline"),
                             baseline_start=args.baseline_start, baseline_end=args.baseline_end,
                             evaluation_end=args.evaluation_end, detector_version=args.detector_version,
                             timeout_ms=args.timeout_ms)
        elif args.action == "features":
            from flowweft.features.extract import extract_features, SCHEMA_ID, SCHEMA_SCOPE
            receipt = extract_features(store, authority.issue(args.workspace, SCHEMA_SCOPE, "features"),
                                       schema_id=SCHEMA_ID if args.feature_schema is None else args.feature_schema,
                                       schema_version=args.feature_version, timeout_ms=args.timeout_ms)
        elif args.action == "query":
            if not args.query:
                raise UploadError("MISSING_INPUT")
            from flowweft.analytics.query import query
            receipt = query(store, authority.issue(args.workspace, args.query, "query"), args.query,
                            limit=args.limit, timeout_ms=args.timeout_ms)
        elif args.action == "partition-summary":
            receipt = store.partition_summary(authority.issue(args.workspace, "recover", "recover"))
        elif args.action == "summary":
            receipt = store.identity_summary(authority.issue(args.workspace, "recover", "recover"))
        elif args.action == "coverage":
            if not args.batch:
                raise UploadError("MISSING_INPUT")
            receipt = store.batch_coverage(authority.issue(args.workspace, args.batch, "coverage"), args.batch)
        else:
            if args.input_root is None or not args.source or not args.descriptor:
                raise UploadError("MISSING_INPUT")
            raw_descriptor = read_private_input(args.input_root, args.descriptor, MAX_DESCRIPTOR_BYTES)
            descriptor = validate_input(decode_descriptor(raw_descriptor, Budget.start()))
            if descriptor["workspace_id"] != args.workspace:
                raise StorageError("ACCESS_DENIED")
            source = read_private_input(args.input_root, args.source, MAX_UPLOAD_BYTES)
            operation = "identity-" + hashlib.sha256(canonical(descriptor)).hexdigest()
            if args.action in ("job-start", "job-resume"):
                if args.jobs is None or args.job_key is None:
                    raise UploadError("MISSING_INPUT")
                from flowweft.jobs.worker import JobWorker, read_job_key
                worker = JobWorker(store, args.jobs, read_job_key(args.job_key))
                receipt = worker.run(authority.issue(args.workspace, operation, "commit"),
                                     operation, descriptor, source, resume=args.action == "job-resume")
            elif args.action == "partition-commit":
                receipt = store.commit_partition(authority.issue(args.workspace, operation, "commit"),
                                                 operation, descriptor, source)
            else:
                result = build_batch(source, descriptor)
                receipt = store.commit(authority.issue(args.workspace, operation, "commit"), operation,
                                       descriptor, result, source)
        print(json.dumps(receipt, sort_keys=True))
        return 0
    except KeyboardInterrupt:
        print(json.dumps({"schema_version": 1, "status": "rejected",
                          "error_code": "QUERY_CANCELLED" if args.action in ("query", "features", "baseline") else "CANCELLED"}))
        return 1
    except (ContractError, IdentityError, RowError, UploadError, SchemaError, StorageError) as error:
        print(json.dumps({"schema_version": 1, "status": "rejected", "error_code": error.code}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
