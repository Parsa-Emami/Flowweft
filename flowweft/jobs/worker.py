"""C13: authenticated, bounded checkpoint and single-writer job execution.

A local owner supplies a separate private HMAC key; no HTTP grants or
remote signer trust are introduced. The C12 manifest remains sole authority.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
from time import time
from typing import Callable

from flowweft.contracts import ContractError, validate_input, validate_batch_result
from flowweft.core.identity import IdentityError
from flowweft.core.normalize import RowError
from flowweft.http.upload import UploadError
from flowweft.importers.schema import SchemaError
from flowweft.storage.metadata import (
    MetadataStore, StorageError, MAX_RESULT, MAX_SOURCE, LOCKFILE, STAGE, NOFOLLOW,
    _decode, _hash, _id, canonical, digest,
)
from flowweft.storage.parquet import ParquetStore, encode_partition, FORMAT, PROVIDER_VERSION

CHECKPOINT = "checkpoint.json"
MAX_CHECKPOINT = MAX_RESULT + 128 * 1024
TTL = 3600
DOMAIN = b"flowweft:local-job-checkpoint:v1\0"


def _binding(path: Path) -> list[int]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW)
        try:
            MetadataStore._private(fd, directory=True)
            info = os.fstat(fd)
            return [info.st_dev, info.st_ino]
        finally:
            os.close(fd)
    except OSError:
        raise StorageError("UNSAFE_STORAGE_PATH") from None


def read_job_key(path: Path) -> bytes:
    """Read a separately provisioned owner-only 32-byte secret, never an HTTP value."""
    directory = fd = None
    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW)
        MetadataStore._private(directory, directory=True)
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=directory)
        MetadataStore._private(fd)
        if os.fstat(fd).st_size != 32:
            raise StorageError("JOB_SIGNER_UNAVAILABLE")
        key = os.read(fd, 33)
        if len(key) != 32:
            raise StorageError("JOB_SIGNER_UNAVAILABLE")
        return key
    except OSError:
        raise StorageError("JOB_SIGNER_UNAVAILABLE") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


class JobWorker:
    def __init__(self, store: ParquetStore, jobs: Path, key: bytes, *,
                 clock: Callable[[], float] = time,
                 checkpoint: Callable[[str], None] = lambda _: None):
        if type(key) is not bytes or len(key) != 32:
            raise StorageError("JOB_SIGNER_UNAVAILABLE")
        self.store = store
        self.jobs = Path(jobs)
        self.key = key
        self.clock = clock
        self.checkpoint = checkpoint
        self.journal = MetadataStore(self.jobs, store.workspace, store.authority)

    def _tag(self, body: dict) -> str:
        return hmac.new(self.key, DOMAIN + canonical(body), hashlib.sha256).hexdigest()

    def _roots(self):
        store_binding = _binding(self.store.root)
        job_binding = _binding(self.jobs)
        if job_binding == store_binding:
            raise StorageError("UNSAFE_STORAGE_PATH")
        return store_binding, job_binding

    def _cleanup_stages(self, fd: int) -> None:
        names = set(os.listdir(fd))
        if any(name not in (LOCKFILE, CHECKPOINT) and not STAGE.fullmatch(name) for name in names):
            raise StorageError("UNSAFE_STORAGE_PATH")
        stages = [name for name in names if STAGE.fullmatch(name)]
        for name in stages:
            item = os.open(name, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=fd)
            try:
                self.journal._private(item)
            finally:
                os.close(item)
        for name in stages:
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)

    def _read_checkpoint(self, fd: int) -> dict:
        try:
            record = _decode(self.journal._read(fd, CHECKPOINT, MAX_CHECKPOINT))
        except FileNotFoundError:
            raise StorageError("JOB_CHECKPOINT_MISSING") from None
        if (not isinstance(record, dict) or set(record) != {"body", "tag"}
                or not isinstance(record["body"], dict) or not _hash(record["tag"])
                or not hmac.compare_digest(record["tag"], self._tag(record["body"]))):
            raise StorageError("JOB_CHECKPOINT_UNTRUSTED")
        return record["body"]

    def _write_checkpoint(self, fd: int, body: dict) -> None:
        raw = canonical({"body": body, "tag": self._tag(body)})
        if len(raw) > MAX_CHECKPOINT:
            raise StorageError("STORAGE_LIMIT")
        stage = self.journal._stage(fd, raw)
        self.checkpoint("before_checkpoint_publish")
        os.replace(stage, CHECKPOINT, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
        self.checkpoint("after_checkpoint_sync")

    def _input(self, operation: str, descriptor: object, source: bytes) -> dict:
        if not _id(operation):
            raise StorageError("ACCESS_DENIED")
        try:
            batch = validate_input(descriptor)
        except ContractError as error:
            raise StorageError(error.code) from None
        if batch["workspace_id"] != self.store.workspace:
            raise StorageError("ACCESS_DENIED")
        if type(source) is not bytes or not 1 <= len(source) <= MAX_SOURCE:
            raise StorageError("STORAGE_LIMIT")
        if len(source) != batch["source_bytes"] or digest(source) != batch["input_digest_sha256"]:
            raise StorageError("SOURCE_DIGEST_MISMATCH")
        return batch

    def run(self, token: str | None, operation: str, descriptor: object,
            source: bytes, *, resume: bool = False) -> dict:
        # Grants are one-use and scoped; no caller-supplied result or signer in HTTP.
        self.store.authority.consume(token, self.store.workspace, operation, "commit")
        batch = self._input(operation, descriptor, source)
        binding, job_binding = self._roots()
        with self.journal._locked() as fd:
            info = os.fstat(fd)
            if [info.st_dev, info.st_ino] != job_binding:
                raise StorageError("UNSAFE_STORAGE_PATH")
            self._cleanup_stages(fd)
            if resume:
                body = self._read_checkpoint(fd)
            else:
                if CHECKPOINT in os.listdir(fd):
                    raise StorageError("JOB_PENDING")
                # Snapshot authority revision under the existing C05 writer lock.
                with self.store._locked() as storefd:
                    info = os.fstat(storefd)
                    if [info.st_dev, info.st_ino] != binding:
                        raise StorageError("UNSAFE_STORAGE_PATH")
                    revision = self.store._manifest(storefd)["revision"]
                from flowweft.importers.identity_batch import build_batch
                try:
                    result = build_batch(source, batch)
                except (ContractError, IdentityError, RowError, UploadError, SchemaError) as error:
                    raise StorageError(error.code) from None
                partition = encode_partition(result["observations"])
                now = int(self.clock())
                body = {"schema_version": 1, "kind": "normalized-checkpoint",
                        "workspace_id": self.store.workspace, "operation_id": operation,
                        "store_binding": binding, "job_binding": job_binding,
                        "base_revision": revision, "created_at": now, "expires_at": now + TTL,
                        "descriptor_sha256": digest(canonical(batch)),
                        "source_sha256": digest(source), "format": FORMAT,
                        "provider_version": PROVIDER_VERSION,
                        "result": result, "partition_sha256": digest(partition)}
                self._write_checkpoint(fd, body)

            fields = {"schema_version", "kind", "workspace_id", "operation_id",
                      "store_binding", "job_binding", "base_revision", "created_at", "expires_at",
                      "descriptor_sha256", "source_sha256", "format", "provider_version",
                      "result", "partition_sha256"}
            if (set(body) != fields or type(body["schema_version"]) is not int
                    or body["schema_version"] != 1 or body["kind"] != "normalized-checkpoint"
                    or body["workspace_id"] != self.store.workspace or body["operation_id"] != operation
                    or body["store_binding"] != binding or body["job_binding"] != job_binding
                    or body["descriptor_sha256"] != digest(canonical(batch))
                    or body["source_sha256"] != digest(source)
                    or body["format"] != FORMAT or body["provider_version"] != PROVIDER_VERSION
                    or not _hash(body["partition_sha256"])
                    or type(body["base_revision"]) is not int or body["base_revision"] < 0
                    or type(body["created_at"]) is not int or type(body["expires_at"]) is not int
                    or body["expires_at"] - body["created_at"] != TTL):
                raise StorageError("JOB_CHECKPOINT_UNTRUSTED")
            now = self.clock()
            if not body["created_at"] <= now < body["expires_at"]:
                raise StorageError("JOB_CHECKPOINT_EXPIRED")
            result = body["result"]
            try:
                validate_batch_result(result, batch)
            except ContractError as error:
                raise StorageError(error.code) from None
            # The checkpoint skips normalization on resume. Re-encode and verify
            # the exact pinned provider bytes before attempting publication.
            partition = encode_partition(result["observations"])
            if digest(partition) != body["partition_sha256"]:
                raise StorageError("JOB_CHECKPOINT_UNTRUSTED")
            self.checkpoint("before_job_commit")
            receipt = self.store._commit(operation, batch, result, source,
                                         partition=partition, expected_revision=body["base_revision"],
                                         expected_binding=binding)
            self.checkpoint("after_job_commit")
            os.unlink(CHECKPOINT, dir_fd=fd)
            os.fsync(fd)
            return {**receipt, "kind": "checkpointed-job-receipt",
                    "checkpoint_resumed": resume, "checkpoint_cleared": True}
