"""C19 opt-in, read-only owner API. No browser-issued credentials or SQL.

Each one-use grant authorizes exactly one workspace, committed revision,
view, object (if any), window and page. The request carries only the grant.
"""
from __future__ import annotations

import argparse
import asyncio
import hmac
import os
from pathlib import Path
import secrets
import sys
from threading import Lock
from time import time
from typing import TypedDict

from flowweft.contracts import Budget, ContractError, decode_descriptor
from flowweft.analytics.query import query
from flowweft.detectors.baseline import detect, SCOPE, _window
from flowweft.storage.metadata import (
    LocalAuthority, MetadataStore, StorageError, MANIFEST, LOCKFILE, STAGE,
    NOFOLLOW, _decode, _hash, _id, canonical, digest,
)
from flowweft.storage.parquet import ParquetStore
from flowweft.labels.service import _directory

# The grant CLI starts a fresh process for each private page. It does not
# need the web framework to issue or revoke a local scope.
if __name__ != "__main__":
    from fastapi import APIRouter, Request
    from fastapi.responses import JSONResponse
    from starlette.requests import ClientDisconnect

    router = APIRouter()

GRANT_FILE = "private-api-grant.json"
TTL = 120
MAX_BODY = 256
MAX_GRANT = 4096
MAX_PAGE = 50
MAX_OFFSET = 1000
READ_LOCK = Lock()
VIEWS = ("batches", "batch", "summary", "findings", "review")


class ReadScope(TypedDict):
    view: str
    revision: int
    batch_id: str | None
    offset: int
    limit: int
    window: dict | None


def validate_scope(value: object) -> ReadScope:
    extra = {"label_revision", "label_binding"} if isinstance(value, dict) and value.get("view") == "review" else set()
    if (not isinstance(value, dict) or set(value) != set(ReadScope.__annotations__) | extra
            or not isinstance(value["view"], str) or value["view"] not in VIEWS
            or type(value["revision"]) is not int or not 1 <= value["revision"] <= 128
            or type(value["offset"]) is not int or not 0 <= value["offset"] <= MAX_OFFSET
            or type(value["limit"]) is not int or not 1 <= value["limit"] <= MAX_PAGE):
        raise StorageError("API_INVALID_SCOPE")
    view = value["view"]
    if view == "batch":
        if not _id(value["batch_id"]) or value["offset"] != 0 or value["limit"] != 1:
            raise StorageError("API_INVALID_SCOPE")
    elif value["batch_id"] is not None:
        raise StorageError("API_INVALID_SCOPE")
    if view == "summary" and (value["offset"] != 0 or value["limit"] != 1):
        raise StorageError("API_INVALID_SCOPE")
    if view == "review":
        binding = value["label_binding"]
        if (type(value["label_revision"]) is not int or not 0 <= value["label_revision"] <= 256
                or not isinstance(binding, list) or len(binding) != 2
                or any(type(v) is not int or v < 0 for v in binding)):
            raise StorageError("API_INVALID_SCOPE")
    if view in ("findings", "review"):
        window = value["window"]
        if not isinstance(window, dict) or set(window) != {"baseline_start", "baseline_end", "evaluation_end"}:
            raise StorageError("API_INVALID_SCOPE")
        _window(window["baseline_start"], window["baseline_end"], window["evaluation_end"])
    elif value["window"] is not None:
        raise StorageError("API_INVALID_SCOPE")
    return value


def _bindings(root: Path, grants: Path):
    if not root.is_absolute() or not grants.is_absolute():
        raise StorageError("IDENTITY_UNAVAILABLE")
    a, b = root.resolve(), grants.resolve()
    store_id, grant_id = list(_directory(root)), list(_directory(grants))
    if store_id == grant_id or a in b.parents or b in a.parents:
        raise StorageError("UNSAFE_STORAGE_PATH")
    return store_id, grant_id


def _grant_state(port: MetadataStore, fd: int, binding: list[int]):
    info = os.fstat(fd)
    if [info.st_dev, info.st_ino] != binding:
        raise StorageError("UNSAFE_STORAGE_PATH")
    names = set(os.listdir(fd))
    if any(n not in (LOCKFILE, GRANT_FILE) and not STAGE.fullmatch(n) for n in names):
        raise StorageError("UNSAFE_STORAGE_PATH")
    for name in sorted(n for n in names if STAGE.fullmatch(n)):
        item = os.open(name, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=fd)
        try:
            port._private(item)
        finally:
            os.close(item)
        os.unlink(name, dir_fd=fd)
    os.fsync(fd)
    return names


def issue(root: Path, grants: Path, workspace: str, scope: object, *, clock=time, labels: Path | None = None) -> str:
    scope = validate_scope(scope)
    if not _id(workspace):
        raise StorageError("ACCESS_DENIED")
    store_id, grant_id = _bindings(root, grants)
    if scope["view"] == "review":
        if labels is None or not labels.is_absolute():
            raise StorageError("IDENTITY_UNAVAILABLE")
        _bindings(root, labels)
        _bindings(grants, labels)
        if list(_directory(labels)) != scope["label_binding"]:
            raise StorageError("ACCESS_DENIED")
    token = secrets.token_hex(32)
    record = {"schema_version": 1, "workspace_id": workspace, "scope": scope,
              "store_binding": store_id, "grant_binding": grant_id,
              "expires": int(clock()) + TTL, "sha256": digest(token.encode("ascii"))}
    port = MetadataStore(grants, workspace, LocalAuthority())
    with port._locked() as fd:
        if GRANT_FILE in _grant_state(port, fd, grant_id):
            raise StorageError("GRANT_ALREADY_EXISTS")
        stage = port._stage(fd, canonical(record))
        os.replace(stage, GRANT_FILE, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    return token


def revoke(root: Path, grants: Path, workspace: str):
    _, grant_id = _bindings(root, grants)
    port = MetadataStore(grants, workspace, LocalAuthority())
    with port._locked() as fd:
        if GRANT_FILE in _grant_state(port, fd, grant_id):
            os.unlink(GRANT_FILE, dir_fd=fd)
            os.fsync(fd)


def consume(root: Path, grants: Path, workspace: str, token: object, *, clock=time) -> ReadScope:
    if not _hash(token):
        raise StorageError("ACCESS_DENIED")
    store_id, grant_id = _bindings(root, grants)
    port = MetadataStore(grants, workspace, LocalAuthority())
    with port._locked() as fd:
        if GRANT_FILE not in _grant_state(port, fd, grant_id):
            raise StorageError("ACCESS_DENIED")
        try:
            record = _decode(port._read(fd, GRANT_FILE, MAX_GRANT))
        except StorageError:
            raise StorageError("ACCESS_DENIED") from None
        if (not isinstance(record, dict) or set(record) != {
                "schema_version", "workspace_id", "scope", "store_binding", "grant_binding", "expires", "sha256"}
                or type(record["schema_version"]) is not int or record["schema_version"] != 1
                or record["workspace_id"] != workspace or record["store_binding"] != store_id
                or record["grant_binding"] != grant_id or type(record["expires"]) is not int
                or not 0 < record["expires"] - clock() <= TTL
                or not _hash(record["sha256"])
                or not hmac.compare_digest(record["sha256"], digest(token.encode("ascii")))):
            raise StorageError("ACCESS_DENIED")
        scope = validate_scope(record["scope"])
        os.unlink(GRANT_FILE, dir_fd=fd)
        os.fsync(fd)
    return scope


def _revision(actual: int, scope: ReadScope):
    if actual != scope["revision"]:
        raise StorageError("API_STALE_REVISION")


def _page(rows: list, scope: ReadScope) -> dict:
    offset, limit = scope["offset"], scope["limit"]
    if offset > len(rows):
        raise StorageError("API_PAGE_OUT_OF_RANGE")
    next_offset = offset + limit if offset + limit < len(rows) else None
    return {"items": rows[offset:offset+limit], "total": len(rows),
            "offset": offset, "limit": limit, "next_offset": next_offset}


def read_scope(store: ParquetStore, scope: ReadScope, *, labels: Path | None = None) -> dict:
    # Trusted in-process delegation after the external grant is consumed.
    view = scope["view"]
    base = {"schema_version": 1, "kind": "private-api-receipt",
            "workspace_id": store.workspace, "revision": scope["revision"],
            "view": view, "committed": False}
    if view == "review":
        if labels is None or not labels.is_absolute():
            raise StorageError("IDENTITY_UNAVAILABLE")
        from flowweft.analytics.review import review
        data = review(store, labels, scope)
        rows = data.pop("rows")
        return {**base, "data_kind": "flow-review", **data, **_page(rows, scope)}
    if view in ("batch", "batches"):
        with store._locked() as fd:
            if MANIFEST not in os.listdir(fd):
                raise StorageError("QUERY_NO_PARTITIONS")
            state = store._manifest(fd)
            _revision(state["revision"], scope)
            rows = []
            for record in sorted(state["operations"].values(), key=lambda r: r["revision"]):
                if view == "batch" and record["batch_id"] != scope["batch_id"]:
                    continue
                rows.append({key: record[key] for key in (
                    "batch_id", "revision", "source_sha256", "source_size", "result_sha256", "job_status")}
                    | {"partition_id": record.get("partition_sha256"),
                       "observed_rows": record.get("partition_rows")})
            if view == "batch" and not rows:
                raise StorageError("API_OBJECT_NOT_FOUND")
            return {**base, "data_kind": "observed-batch-metadata", **_page(rows, scope)}
    if view == "summary":
        result = query(store, store.authority.issue(store.workspace, "summary", "query"), "summary", timeout_ms=8000)
        _revision(result["revision"], scope)
        return {**base, "data_kind": "observed-summary", "partition_ids": result["partition_ids"],
                "input_rows": result["input_rows"], "duplicate_rows": result["duplicate_rows"],
                **_page(result["rows"], scope)}
    result = detect(store, store.authority.issue(store.workspace, SCOPE, "baseline"),
                    **scope["window"], timeout_ms=8000)
    _revision(result["revision"], scope)
    page = _page(result["findings"], scope)
    return {**base, "data_kind": "statistical-inference", **page,
            "evaluation_status": result["status"], "evaluated_count": result["evaluated_count"],
            "skipped_insufficient_history": result["skipped_insufficient_history"],
            "detector_id": result["detector_id"], "detector_version": result["detector_version"],
            "window": result["window"], "inference_sha256": result["inference_sha256"],
            "partition_ids": result["partition_ids"],
            "finding_sources": {f["flow_id"]: result["lineage"]["finding_sources"][f["flow_id"]]
                                for f in page["items"]}}


def execute(root: Path, grants: Path, workspace: str, token: object, labels: Path | None = None):
    if not READ_LOCK.acquire(blocking=False):
        raise StorageError("STORAGE_BUSY")
    try:
        scope = consume(root, grants, workspace, token)
        # Only owner-provisioned paths enter the actual provider.
        store = ParquetStore(root, workspace, LocalAuthority())
        if scope["view"] == "review" and labels is not None:
            _bindings(root, labels)
            _bindings(grants, labels)
        return read_scope(store, scope, labels=labels)
    finally:
        READ_LOCK.release()


def failure(code: str, status: int):
    return JSONResponse({"schema_version": 1, "kind": "private-api-error",
                         "status": "rejected", "error_code": code, "committed": False},
                        status_code=status, headers={"Cache-Control": "no-store"})


async def private_read(request: Request):
    root = os.environ.get("FLOWWEFT_PRIVATE_ROOT")
    grants = os.environ.get("FLOWWEFT_PRIVATE_GRANTS")
    workspace = os.environ.get("FLOWWEFT_PRIVATE_WORKSPACE")
    if not root or not grants or not _id(workspace) or not Path(root).is_absolute() or not Path(grants).is_absolute():
        return failure("IDENTITY_UNAVAILABLE", 503)
    if request.url.query or request.headers.get("origin") != f"http://{request.headers.get('host', '')}":
        return failure("ACCESS_DENIED", 403)
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return failure("INVALID_MEDIA_TYPE", 415)
    if request.headers.get("content-encoding") or request.headers.get("content-disposition"):
        return failure("API_INVALID_REQUEST", 400)
    length = request.headers.get("content-length")
    if length is not None and (not length.isascii() or not length.isdecimal() or len(length) > 4 or int(length) > MAX_BODY):
        return failure("SIZE_LIMIT_EXCEEDED", 413)
    raw = bytearray()
    try:
        async with asyncio.timeout(2):
            async for chunk in request.stream():
                if len(raw) + len(chunk) > MAX_BODY:
                    return failure("SIZE_LIMIT_EXCEEDED", 413)
                raw.extend(chunk)
            if await request.is_disconnected():
                return failure("CANCELLED", 408)
        value = decode_descriptor(bytes(raw), Budget.start())
        if not isinstance(value, dict) or set(value) != {"grant"}:
            return failure("ACCESS_DENIED", 403)
        labels = os.environ.get("FLOWWEFT_PRIVATE_LABELS")
        result = await asyncio.to_thread(execute, Path(root), Path(grants), workspace, value["grant"],
                                         Path(labels) if labels else None)
        return JSONResponse(result, headers={"Cache-Control": "no-store"})
    except (ClientDisconnect, TimeoutError):
        return failure("CANCELLED", 408)
    except ContractError as error:
        return failure(error.code, 400)
    except StorageError as error:
        code = error.code
        status = {"ACCESS_DENIED": 403, "UNSAFE_STORAGE_PATH": 403, "API_OBJECT_NOT_FOUND": 404,
                  "API_STALE_REVISION": 409, "STORAGE_BUSY": 409, "STORAGE_FULL": 507,
                  "IDENTITY_UNAVAILABLE": 503, "QUERY_PROVIDER_UNAVAILABLE": 503,
                  "PARTITION_PROVIDER_UNAVAILABLE": 503, "QUERY_DEADLINE_EXCEEDED": 408}.get(code, 422)
        return failure(code, status)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("grant", "revoke"))
    parser.add_argument("--store", type=Path, required=True)
    parser.add_argument("--grants", type=Path, required=True)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--view", choices=VIEWS)
    parser.add_argument("--revision", type=int)
    parser.add_argument("--batch")
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--baseline-start")
    parser.add_argument("--baseline-end")
    parser.add_argument("--evaluation-end")
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--label-revision", type=int)
    args = parser.parse_args()
    try:
        if args.action == "revoke":
            revoke(args.store, args.grants, args.workspace)
            print("revoked")
        else:
            window = None
            if any(x is not None for x in (args.baseline_start, args.baseline_end, args.evaluation_end)):
                window = {"baseline_start": args.baseline_start, "baseline_end": args.baseline_end,
                          "evaluation_end": args.evaluation_end}
            scope = {"view": args.view, "revision": args.revision, "batch_id": args.batch,
                     "offset": args.offset, "limit": args.limit if args.limit is not None else (
                         1 if args.view in ("summary", "batch") else 20), "window": window}
            if args.view == "review":
                if args.labels is None or args.label_revision is None:
                    raise StorageError("API_INVALID_SCOPE")
                scope.update(label_revision=args.label_revision, label_binding=list(_directory(args.labels)))
            print(issue(args.store, args.grants, args.workspace, scope, labels=args.labels))
        return 0
    except StorageError as error:
        print(error.code, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
else:
    router.post("/api/v1/private/read")(private_read)
