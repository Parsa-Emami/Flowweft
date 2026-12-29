"""Bounded Linux single-writer immutable-file metadata port (C05).

Trusted in-process callers only. The manifest is the sole visibility boundary;
the adapter never treats a staged blob as an accepted batch.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Lock
from time import monotonic
from typing import Callable, Literal, TypedDict

from flowweft.contracts import ContractError, validate_input, validate_batch_result

MAX_SOURCE = 16 * 1024 * 1024
MAX_RESULT = 12 * 1024 * 1024
MAX_MANIFEST = 512 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_OPERATIONS = 128
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
BLOB = re.compile(r"blob-[a-f0-9]{64}\Z")
STAGE = re.compile(r"stage-[a-f0-9]{32}\Z")
MANIFEST = "manifest.json"
LOCKFILE = "writer.lock"
NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC


class StorageError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class Receipt(TypedDict):
    schema_version: Literal[1]
    status: Literal["committed", "replayed"]
    workspace_id: str
    operation_id: str
    batch_id: str
    revision: int
    source_sha256: str
    result_sha256: str


def _id(value: object) -> bool:
    return isinstance(value, str) and ID.fullmatch(value) is not None


def _hash(value: object) -> bool:
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("ascii")
    except (ValueError, TypeError, RecursionError):
        raise StorageError("INVALID_CONTRACT") from None


def _pairs(items):
    output = {}
    for key, val in items:
        if key in output:
            raise StorageError("STORAGE_CORRUPT")
        output[key] = val
    return output


def _decode(raw: bytes):
    try:
        value = json.loads(raw, object_pairs_hook=_pairs)
        if canonical(value) != raw:
            raise StorageError("STORAGE_CORRUPT")
        return value
    except (UnicodeError, ValueError, RecursionError, StorageError):
        raise StorageError("STORAGE_CORRUPT") from None


@dataclass(frozen=True)
class Grant:
    workspace: str
    operation: str
    action: str
    expires: float


class LocalAuthority:
    """One-use, short-lived capabilities issued only by a trusted local process.

    No header, user-supplied identity string or browser can issue a grant.
    The local OS user is the trust boundary, not a multi-user identity provider.
    """
    def __init__(self, *, clock: Callable[[], float] = monotonic):
        self._clock = clock
        self._uid = os.geteuid()
        self._grants: dict[str, Grant] = {}
        self._lock = Lock()
        self.available = True

    def issue(self, workspace: str, operation: str, action: str, *, ttl: float = 30) -> str:
        if not self.available or os.geteuid() != self._uid:
            raise StorageError("IDENTITY_UNAVAILABLE")
        if not _id(workspace) or not _id(operation) or action not in ("commit", "recover", "coverage", "partition-read", "query", "features", "baseline", "label-write", "label-read", "report-build", "retention-expire", "retention-recover"):
            raise StorageError("ACCESS_DENIED")
        if not 0 < ttl <= 60:
            raise StorageError("ACCESS_DENIED")
        with self._lock:
            now = self._clock()
            self._grants = {k: v for k, v in self._grants.items() if v.expires > now}
            if len(self._grants) >= 256:
                raise StorageError("IDENTITY_UNAVAILABLE")
            token = secrets.token_hex(32)
            self._grants[token] = Grant(workspace, operation, action, now + ttl)
            return token

    def consume(self, token: str | None, workspace: str, operation: str, action: str) -> None:
        if not self.available or os.geteuid() != self._uid:
            raise StorageError("IDENTITY_UNAVAILABLE")
        if not isinstance(token, str) or not HASH.fullmatch(token):
            raise StorageError("ACCESS_DENIED")
        with self._lock:
            grant = self._grants.pop(token, None)
            if grant is None or grant.expires <= self._clock():
                raise StorageError("ACCESS_DENIED")
            if (grant.workspace, grant.operation, grant.action) != (workspace, operation, action):
                raise StorageError("ACCESS_DENIED")


class MetadataStore:
    def __init__(self, root: Path, workspace_id: str, authority: LocalAuthority,
                 *, checkpoint: Callable[[str], None] = lambda _: None):
        if not _id(workspace_id):
            raise StorageError("ACCESS_DENIED")
        self.root = Path(root)
        self.workspace = workspace_id
        self.authority = authority
        self.checkpoint = checkpoint  # trusted process-only fault injection seam

    @staticmethod
    def _private(fd: int, *, directory: bool = False) -> None:
        info = os.fstat(fd)
        valid_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        if (not valid_type or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or (not directory and info.st_nlink != 1)):
            raise StorageError("UNSAFE_STORAGE_PATH")

    @contextmanager
    def _locked(self, *, inspect_only: bool = False):
        rootfd = lockfd = None
        try:
            # Root must already be a private directory provisioned by the local owner.
            rootfd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW)
            self._private(rootfd, directory=True)
            flags = os.O_RDONLY if inspect_only else os.O_RDWR | os.O_CREAT
            lockfd = os.open(LOCKFILE, flags | NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=rootfd)
            self._private(lockfd)
            try:
                mode = fcntl.LOCK_SH if inspect_only else fcntl.LOCK_EX
                fcntl.flock(lockfd, mode | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StorageError("STORAGE_BUSY") from None
            yield rootfd
        except OSError as error:
            code = {
                errno.ENOSPC: "STORAGE_FULL", errno.EDQUOT: "STORAGE_FULL",
                errno.EFBIG: "STORAGE_FULL", errno.ELOOP: "UNSAFE_STORAGE_PATH",
                errno.ENOTDIR: "UNSAFE_STORAGE_PATH", errno.EACCES: "UNSAFE_STORAGE_PATH",
            }.get(error.errno, "STORAGE_IO_FAILURE")
            raise StorageError(code) from None
        finally:
            if lockfd is not None:
                os.close(lockfd)
            if rootfd is not None:
                os.close(rootfd)

    def _read(self, fd: int, name: str, limit: int) -> bytes:
        item = os.open(name, os.O_RDONLY | NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            self._private(item)
            size = os.fstat(item).st_size
            if size > limit:
                raise StorageError("STORAGE_CORRUPT")
            with os.fdopen(os.dup(item), "rb") as stream:
                data = stream.read(limit + 1)
            if len(data) != size or len(data) > limit:
                raise StorageError("STORAGE_CORRUPT")
            return data
        finally:
            os.close(item)

    def _stage(self, fd: int, data: bytes) -> str:
        name = "stage-" + secrets.token_hex(16)
        item = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW,
                       0o600, dir_fd=fd)
        try:
            with os.fdopen(os.dup(item), "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(item)
        if digest(self._read(fd, name, len(data))) != digest(data):
            raise StorageError("STORAGE_CORRUPT")
        return name

    def _publish_manifest(self, fd: int, state: dict, *, checkpoint: bool = True) -> None:
        data = canonical(state)
        if len(data) > MAX_MANIFEST:
            raise StorageError("STORAGE_LIMIT")
        stage = self._stage(fd, data)
        if checkpoint:
            self.checkpoint("before_manifest_replace")
        os.replace(stage, MANIFEST, src_dir_fd=fd, dst_dir_fd=fd)
        if checkpoint:
            self.checkpoint("after_manifest_replace")
        os.fsync(fd)
        if checkpoint:
            self.checkpoint("after_manifest_sync")

    def _ensure_blob(self, fd: int, raw: bytes) -> str:
        key = digest(raw)
        name = "blob-" + key
        try:
            existing = self._read(fd, name, len(raw))
        except FileNotFoundError:
            stage = self._stage(fd, raw)
            # Single locked writer, private root: never overwrite a named blob.
            os.rename(stage, name, src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
            return key
        if existing != raw:
            raise StorageError("STORAGE_CORRUPT")
        return key

    def check_readiness(self, binding: list[int]) -> None:
        """Verify an existing owner-bound snapshot without publishing, repairing or serving it."""
        deadline = monotonic() + 1.5

        def check():
            if monotonic() >= deadline:
                raise StorageError("STORAGE_CHECK_TIMEOUT")

        with self._locked(inspect_only=True) as fd:
            info = os.fstat(fd)
            if [info.st_dev, info.st_ino] != binding:
                raise StorageError("UNSAFE_STORAGE_PATH")
            self._manifest(fd, check=check, inspect_only=True)

    def _manifest(self, fd: int, *, check: Callable[[], None] = lambda: None,
                  inspect_only: bool = False) -> dict:
        check()
        if inspect_only:
            names = set()
            with os.scandir(fd) as entries:
                for entry in entries:
                    check()
                    names.add(entry.name)
                    if len(names) > 2 + 3 * MAX_OPERATIONS:
                        raise StorageError("STORAGE_LIMIT")
            if MANIFEST not in names or LOCKFILE not in names:
                raise StorageError("STORAGE_UNAVAILABLE")
        else:
            names = set(os.listdir(fd))
        if any(n not in (LOCKFILE, MANIFEST) and not BLOB.fullmatch(n)
               and not STAGE.fullmatch(n) for n in names):
            raise StorageError("UNSAFE_STORAGE_PATH")
        if MANIFEST not in names:
            # Absence of a manifest with published data is never an empty reset.
            if any(BLOB.fullmatch(n) for n in names):
                raise StorageError("STORAGE_CORRUPT")
            state = {"schema_version": 1, "workspace_id": self.workspace,
                     "revision": 0, "operations": {}}
            self._publish_manifest(fd, state, checkpoint=False)
            names.add(MANIFEST)
        state = _decode(self._read(fd, MANIFEST, MAX_MANIFEST))
        if isinstance(state, dict) and state.get("schema_version") == 3:
            from flowweft.storage.retention import _validate
            _validate(state, self.workspace)
            raise StorageError("WORKSPACE_RETIRED")
        if (not isinstance(state, dict) or set(state) != {"schema_version", "workspace_id",
                                                         "revision", "operations"}
                or type(state["schema_version"]) is not int or state["schema_version"] not in (1, 2)
                or type(state["revision"]) is not int or not isinstance(state["operations"], dict)):
            raise StorageError("STORAGE_CORRUPT")
        if state["workspace_id"] != self.workspace:
            raise StorageError("ACCESS_DENIED")
        ops = state["operations"]
        if not 0 <= state["revision"] == len(ops) <= MAX_OPERATIONS:
            raise StorageError("STORAGE_CORRUPT")
        referenced: dict[str, int] = {}
        batches = set()
        revisions = set()
        base_fields = {"batch_id", "revision", "source_sha256", "source_size",
                       "result_sha256", "result_size", "job_status"}
        partition_fields = {"partition_sha256", "partition_size", "partition_rows", "partition_format"}
        partitioned = 0
        for key, record in ops.items():
            check()
            if (not _id(key) or not isinstance(record, dict)
                    or set(record) not in (base_fields, base_fields | partition_fields)
                    or not _id(record["batch_id"]) or record["batch_id"] in batches
                    or type(record["revision"]) is not int
                    or not 1 <= record["revision"] <= state["revision"]
                    or record["revision"] in revisions or record["job_status"] != "committed"):
                raise StorageError("STORAGE_CORRUPT")
            batches.add(record["batch_id"])
            revisions.add(record["revision"])
            kinds = [("source", MAX_SOURCE), ("result", MAX_RESULT)]
            if "partition_sha256" in record:
                from flowweft.storage.parquet import FORMAT, MAX_PARTITION, MAX_ROWS
                if (state["schema_version"] != 2 or record["partition_format"] != FORMAT
                        or type(record["partition_rows"]) is not int
                        or not 0 <= record["partition_rows"] <= MAX_ROWS):
                    raise StorageError("STORAGE_CORRUPT")
                partitioned += 1
                kinds.append(("partition", MAX_PARTITION))
            for kind, limit in kinds:
                sha, size = record[kind + "_sha256"], record[kind + "_size"]
                if not _hash(sha) or type(size) is not int or not 1 <= size <= limit:
                    raise StorageError("STORAGE_CORRUPT")
                if sha in referenced and referenced[sha] != size:
                    raise StorageError("STORAGE_CORRUPT")
                referenced[sha] = size
        if state["schema_version"] == 2 and partitioned == 0:
            raise StorageError("STORAGE_CORRUPT")
        if sum(referenced.values()) > MAX_TOTAL:
            raise StorageError("STORAGE_CORRUPT")
        # Check all referenced bytes before touching orphan files or acknowledging.
        for sha, size in referenced.items():
            check()
            try:
                raw = self._read(fd, "blob-" + sha, size)
            except FileNotFoundError:
                raise StorageError("STORAGE_CORRUPT") from None
            if len(raw) != size or digest(raw) != sha:
                raise StorageError("STORAGE_CORRUPT")
        for record in ops.values():
            check()
            envelope = _decode(self._read(fd, "blob-" + record["result_sha256"], record["result_size"]))
            if not isinstance(envelope, dict) or set(envelope) != {"descriptor", "result"}:
                raise StorageError("STORAGE_CORRUPT")
            try:
                descriptor = validate_input(envelope["descriptor"])
                validate_batch_result(envelope["result"], descriptor)
            except ContractError as error:
                # A bounded check may stop before it reaches a verdict on the stored bytes.
                if error.code in ("CANCELLED", "TIME_LIMIT_EXCEEDED"):
                    raise StorageError(error.code) from None
                raise StorageError("STORAGE_CORRUPT") from None
            if (descriptor["workspace_id"] != self.workspace
                    or descriptor["batch_id"] != record["batch_id"]
                    or descriptor["input_digest_sha256"] != record["source_sha256"]
                    or descriptor["source_bytes"] != record["source_size"]):
                raise StorageError("STORAGE_CORRUPT")
            if "partition_sha256" in record:
                from flowweft.storage.parquet import verify_partition
                rows = envelope["result"]["observations"]
                if record["partition_rows"] != len(rows):
                    raise StorageError("STORAGE_CORRUPT")
                verify_partition(self._read(fd, "blob-" + record["partition_sha256"],
                                            record["partition_size"]), rows)
        check()
        # Validate orphan file type/owner before cleanup. Never delete arbitrary names.
        orphans = [n for n in names if STAGE.fullmatch(n) or
                   (BLOB.fullmatch(n) and n[5:] not in referenced)]
        if inspect_only:
            if orphans:
                raise StorageError("STORAGE_RECOVERY_REQUIRED")
            return state
        for name in orphans:
            item = os.open(name, os.O_RDONLY | NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                self._private(item)
            finally:
                os.close(item)
        for name in orphans:
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)
        return state

    def recover(self, token: str | None) -> dict:
        self.authority.consume(token, self.workspace, "recover", "recover")
        with self._locked() as fd:
            state = self._manifest(fd)
            return {"schema_version": 1, "workspace_id": self.workspace,
                    "revision": state["revision"], "committed_operations": len(state["operations"]),
                    "status": "recovered"}

    def _identity_index(self, fd: int, state: dict):
        """Rebuild from hash-checked committed results under the same writer lock."""
        from flowweft.core.identity import FlowIndex, IdentityError
        index = FlowIndex()
        within_batch_duplicates = 0
        try:
            for record in sorted(state["operations"].values(), key=lambda value: value["revision"]):
                envelope = _decode(self._read(fd, "blob-" + record["result_sha256"], record["result_size"]))
                result = envelope["result"]
                within_batch_duplicates += result["duplicate_row_count"]
                for observation in result["observations"]:
                    index.add_observation(observation)
        except IdentityError as error:
            raise StorageError(error.code) from None
        return index, within_batch_duplicates

    def identity_summary(self, token: str | None) -> dict:
        """Authorized local read, rebuilt after restart; never trust a cache."""
        self.authority.consume(token, self.workspace, "recover", "recover")
        with self._locked() as fd:
            state = self._manifest(fd)
            index, within_batch = self._identity_index(fd, state)
            return {"schema_version": 1, "workspace_id": self.workspace, "revision": state["revision"],
                    "unique_observations": index.count,
                    "within_batch_duplicates": within_batch,
                    "cross_batch_duplicates": index.duplicates,
                    "flow_id_examples": index.ids()[:3]}

    def batch_coverage(self, token: str | None, batch_id: str) -> dict:
        """Authorized per-batch report rebuilt from the original committed bytes.

        The C05 port historically accepted a typed proposed result; C11 must
        not present such a result as source-derived without checking it.
        """
        self.authority.consume(token, self.workspace, batch_id, "coverage")
        from flowweft.core.identity import IdentityError
        from flowweft.core.normalize import RowError
        from flowweft.core.quarantine import coverage_report
        from flowweft.http.upload import UploadError
        from flowweft.importers.identity_batch import build_batch
        from flowweft.importers.schema import SchemaError
        with self._locked() as fd:
            if MANIFEST not in os.listdir(fd):
                raise StorageError("BATCH_NOT_FOUND")
            state = self._manifest(fd)
            record = next((item for item in state["operations"].values()
                           if item["batch_id"] == batch_id), None)
            if record is None:
                raise StorageError("BATCH_NOT_FOUND")
            envelope = _decode(self._read(fd, "blob-" + record["result_sha256"], record["result_size"]))
            source = self._read(fd, "blob-" + record["source_sha256"], record["source_size"])
            descriptor = envelope["descriptor"]
            try:
                rebuilt = build_batch(source, descriptor)
                if canonical(rebuilt) != canonical(envelope["result"]):
                    raise StorageError("SOURCE_RESULT_MISMATCH")
                report = coverage_report(rebuilt, descriptor)
            except (ContractError, IdentityError, RowError, UploadError, SchemaError) as error:
                raise StorageError(error.code) from None
            return {"schema_version": 1, "kind": "committed-batch-coverage",
                    "workspace_id": self.workspace, "batch_id": batch_id,
                    "revision": record["revision"], "source_sha256": record["source_sha256"],
                    "result_sha256": record["result_sha256"], "committed": True,
                    "source_rechecked": True, "coverage": report}

    def commit(self, token: str | None, operation_id: str, descriptor: object,
               result: object, source: bytes) -> Receipt:
        self.authority.consume(token, self.workspace, operation_id, "commit")
        return self._commit(operation_id, descriptor, result, source)

    def _commit(self, operation_id: str, descriptor: object, result: object,
                source: bytes, *, partition: bytes | None = None,
                expected_revision: int | None = None,
                expected_binding: list[int] | None = None) -> Receipt:
        """Internal trusted path: caller has already consumed the scoped grant."""
        if not _id(operation_id):
            raise StorageError("ACCESS_DENIED")
        try:
            batch = validate_input(descriptor)
            if batch["workspace_id"] != self.workspace:
                raise StorageError("ACCESS_DENIED")
            validate_batch_result(result, batch)
        except ContractError as error:
            raise StorageError(error.code) from None
        if type(source) is not bytes or not 1 <= len(source) <= MAX_SOURCE:
            raise StorageError("STORAGE_LIMIT")
        if len(source) != batch["source_bytes"] or digest(source) != batch["input_digest_sha256"]:
            raise StorageError("SOURCE_DIGEST_MISMATCH")
        envelope = canonical({"descriptor": batch, "result": result})
        if len(envelope) > MAX_RESULT:
            raise StorageError("STORAGE_LIMIT")
        source_sha, result_sha = digest(source), digest(envelope)
        partition_sha = None
        if partition is not None:
            from flowweft.storage.parquet import FORMAT, MAX_PARTITION, verify_partition
            if type(partition) is not bytes or not 1 <= len(partition) <= MAX_PARTITION:
                raise StorageError("STORAGE_LIMIT")
            verify_partition(partition, result["observations"])
            partition_sha = digest(partition)
        with self._locked() as fd:
            if expected_binding is not None:
                info = os.fstat(fd)
                if [info.st_dev, info.st_ino] != expected_binding:
                    raise StorageError("UNSAFE_STORAGE_PATH")
            state = self._manifest(fd)
            ops = state["operations"]
            previous = ops.get(operation_id)
            if previous is not None:
                if (previous["source_sha256"], previous["result_sha256"], previous.get("partition_sha256")) != (
                        source_sha, result_sha, partition_sha):
                    raise StorageError("IDEMPOTENCY_CONFLICT")
                return self._receipt(operation_id, previous, "replayed")
            if expected_revision is not None and state["revision"] != expected_revision:
                raise StorageError("JOB_STALE_REVISION")
            if any(v["batch_id"] == batch["batch_id"] for v in ops.values()):
                raise StorageError("BATCH_CONFLICT")
            if len(ops) >= MAX_OPERATIONS:
                raise StorageError("STORAGE_LIMIT")
            sizes = {v[k + "_sha256"]: v[k + "_size"] for v in ops.values()
                     for k in ("source", "result", "partition") if k + "_sha256" in v}
            sizes.update({source_sha: len(source), result_sha: len(envelope)})
            if partition_sha is not None:
                sizes[partition_sha] = len(partition)
            if sum(sizes.values()) > MAX_TOTAL:
                raise StorageError("STORAGE_LIMIT")
            # A new batch must not introduce conflicting observed facts under an existing ID.
            from flowweft.core.identity import IdentityError
            index, _ = self._identity_index(fd, state)
            try:
                for observation in result["observations"]:
                    index.add_observation(observation)
            except IdentityError as error:
                raise StorageError(error.code) from None
            self._ensure_blob(fd, source)
            self._ensure_blob(fd, envelope)
            if partition_sha is not None:
                if self._ensure_blob(fd, partition) != partition_sha:
                    raise StorageError("STORAGE_CORRUPT")
                self.checkpoint("after_partition_sync")
            self.checkpoint("after_blobs_sync")
            revision = state["revision"] + 1
            record = {"batch_id": batch["batch_id"], "revision": revision,
                      "source_sha256": source_sha, "source_size": len(source),
                      "result_sha256": result_sha, "result_size": len(envelope),
                      "job_status": "committed"}
            if partition_sha is not None:
                record.update(partition_sha256=partition_sha, partition_size=len(partition),
                              partition_rows=len(result["observations"]), partition_format=FORMAT)
                state["schema_version"] = 2
            ops[operation_id] = record
            state["revision"] = revision
            self._publish_manifest(fd, state)
            return self._receipt(operation_id, record, "committed")

    def _receipt(self, operation_id: str, record: dict,
                 status: Literal["committed", "replayed"]) -> Receipt:
        receipt = {"schema_version": 1, "status": status, "workspace_id": self.workspace,
                   "operation_id": operation_id, "batch_id": record["batch_id"],
                   "revision": record["revision"], "source_sha256": record["source_sha256"],
                   "result_sha256": record["result_sha256"]}
        if "partition_sha256" in record:
            receipt.update(partition_id=record["partition_sha256"],
                           partition_sha256=record["partition_sha256"],
                           partition_rows=record["partition_rows"],
                           partition_format=record["partition_format"])
        return receipt
