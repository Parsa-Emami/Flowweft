"""C24 candidate: explicit, terminal workspace retention under the C05 lock.

Expire a complete workspace epoch, not individual batches: C17/C22 require
continuous immutable history. No automatic scheduler or remote delete.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from time import time
from typing import Callable, TypedDict

from flowweft.storage.metadata import (
    BLOB, STAGE, LOCKFILE, MANIFEST, MAX_MANIFEST, MAX_OPERATIONS, MAX_TOTAL,
    NOFOLLOW, LocalAuthority, MetadataStore, StorageError, _decode, _hash,
    _id, canonical, digest,
)

VERSION = 3
SCOPE = "retention-v1"
MAX_TIME = 2**53 - 1


class RetentionReceipt(TypedDict):
    schema_version: int
    kind: str
    status: str
    workspace_id: str
    operation_id: str
    prior_revision: int
    prior_manifest_sha256: str
    expires_at: int
    retired_at: int
    expired_batches: int
    expired_partitions: int
    blob_count: int
    blob_bytes: int


def _uint(value: object, maximum: int = MAX_TIME) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _validate(value: object, workspace: str) -> dict:
    if (not isinstance(value, dict)
            or set(value) != {"schema_version", "workspace_id", "kind", "operation_id",
                              "prior_revision", "prior_manifest_sha256", "expires_at",
                              "retired_at", "expired_batches", "expired_partitions",
                              "blob_count", "blob_bytes"}
            or type(value["schema_version"]) is not int or value["schema_version"] != VERSION
            or value["kind"] != "retired-workspace"
            or not _id(value["workspace_id"]) or not _id(value["operation_id"])
            or not _hash(value["prior_manifest_sha256"])
            or not _uint(value["prior_revision"], MAX_OPERATIONS)
            or not _uint(value["expired_batches"], MAX_OPERATIONS)
            or value["expired_batches"] != value["prior_revision"]
            or not _uint(value["expired_partitions"], value["expired_batches"])
            or not _uint(value["blob_count"], 3 * value["expired_batches"])
            or not _uint(value["blob_bytes"], MAX_TOTAL)
            or not _uint(value["expires_at"]) or not _uint(value["retired_at"])
            or value["retired_at"] < value["expires_at"]):
        raise StorageError("STORAGE_CORRUPT")
    if value["workspace_id"] != workspace:
        raise StorageError("ACCESS_DENIED")
    return value


class RetentionService:
    def __init__(self, store: MetadataStore, *, clock: Callable[[], float] = time):
        self.store = store
        self.clock = clock

    def _state(self, fd: int) -> dict | None:
        if MANIFEST not in os.listdir(fd):
            return None
        state = _decode(self.store._read(fd, MANIFEST, MAX_MANIFEST))
        if isinstance(state, dict) and state.get("schema_version") == VERSION:
            return _validate(state, self.store.workspace)
        return None

    def _cleanup(self, fd: int) -> None:
        names = sorted(os.listdir(fd))
        if any(n not in (MANIFEST, LOCKFILE) and not BLOB.fullmatch(n)
               and not STAGE.fullmatch(n) for n in names):
            raise StorageError("UNSAFE_STORAGE_PATH")
        targets = [n for n in names if BLOB.fullmatch(n) or STAGE.fullmatch(n)]
        for name in targets:
            item = os.open(name, os.O_RDONLY | NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                self.store._private(item)
            finally:
                os.close(item)
        # If the previous writer died just after rename, make the terminal
        # manifest durable BEFORE deleting any of the old referenced bytes.
        os.fsync(fd)
        for name in targets:
            os.unlink(name, dir_fd=fd)
            self.store.checkpoint("after_retention_unlink")
        os.fsync(fd)
        self.store.checkpoint("after_retention_cleanup_sync")
        if set(os.listdir(fd)) != {MANIFEST, LOCKFILE}:
            raise StorageError("UNSAFE_STORAGE_PATH")

    @staticmethod
    def _receipt(state: dict) -> RetentionReceipt:
        return {**state, "schema_version": 1, "kind": "retention-receipt",
                "status": "retired"}

    def expire(self, token: str | None, operation_id: str, *,
               expected_revision: int, expires_at: int) -> RetentionReceipt:
        self.store.authority.consume(token, self.store.workspace, operation_id, "retention-expire")
        if not _id(operation_id) or not _uint(expected_revision, MAX_OPERATIONS) or not _uint(expires_at):
            raise StorageError("RETENTION_INVALID_POLICY")
        with self.store._locked() as fd:
            prior = self._state(fd)
            if prior is not None:
                if (prior["operation_id"], prior["prior_revision"], prior["expires_at"]) != (
                        operation_id, expected_revision, expires_at):
                    raise StorageError("RETENTION_CONFLICT")
                self._cleanup(fd)
                return self._receipt(prior)
            if MANIFEST not in os.listdir(fd):
                raise StorageError("RETENTION_NO_WORKSPACE")
            now = int(self.clock())
            if not _uint(now) or now < expires_at:
                raise StorageError("RETENTION_NOT_DUE")
            state = self.store._manifest(fd)
            if state["revision"] != expected_revision:
                raise StorageError("RETENTION_STALE_REVISION")
            if not state["operations"]:
                raise StorageError("RETENTION_NO_WORKSPACE")
            sizes = {record[k + "_sha256"]: record[k + "_size"]
                     for record in state["operations"].values()
                     for k in ("source", "result", "partition") if k + "_sha256" in record}
            terminal = {"schema_version": VERSION, "workspace_id": self.store.workspace,
                        "kind": "retired-workspace", "operation_id": operation_id,
                        "prior_revision": state["revision"], "prior_manifest_sha256": digest(canonical(state)),
                        "expires_at": expires_at, "retired_at": now,
                        "expired_batches": len(state["operations"]),
                        "expired_partitions": sum("partition_sha256" in x for x in state["operations"].values()),
                        "blob_count": len(sizes), "blob_bytes": sum(sizes.values())}
            _validate(terminal, self.store.workspace)
            # Atomic terminal authority first, garbage collection second.
            self.store._publish_manifest(fd, terminal)
            self._cleanup(fd)
            return self._receipt(terminal)

    def recover(self, token: str | None) -> RetentionReceipt:
        self.store.authority.consume(token, self.store.workspace, SCOPE, "retention-recover")
        with self.store._locked() as fd:
            prior = self._state(fd)
            if prior is None:
                raise StorageError("RETENTION_NOT_RETIRED")
            self._cleanup(fd)
            return self._receipt(prior)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("expire", "recover"))
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--store", required=True, type=Path)
    parser.add_argument("--operation")
    parser.add_argument("--expected-revision", type=int)
    parser.add_argument("--expires-at", type=int)
    parser.add_argument("--confirm-retirement", action="store_true")
    args = parser.parse_args()
    try:
        auth = LocalAuthority()
        store = MetadataStore(args.store, args.workspace, auth)
        service = RetentionService(store)
        if args.action == "expire":
            if not args.confirm_retirement or None in (args.operation, args.expected_revision, args.expires_at):
                raise StorageError("RETENTION_CONFIRMATION_REQUIRED")
            receipt = service.expire(auth.issue(args.workspace, args.operation, "retention-expire"),
                                     args.operation, expected_revision=args.expected_revision,
                                     expires_at=args.expires_at)
        else:
            receipt = service.recover(auth.issue(args.workspace, SCOPE, "retention-recover"))
        print(json.dumps(receipt, sort_keys=True))
        return 0
    except StorageError as error:
        print(json.dumps({"schema_version": 1, "status": "rejected", "error_code": error.code}), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('{"schema_version":1,"status":"rejected","error_code":"CANCELLED"}', file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
