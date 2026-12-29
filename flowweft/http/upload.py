"""Bounded loopback source receipt, using anonymous temporary storage.

No user path, durable publication or authentication claim is introduced.
Optional C09 preview uses the same validated stream. The only returned success describes the bytes checked in this
request; the temporary file is closed before the receipt is returned.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import csv
import errno
import hashlib
import io
import re
import tempfile
from threading import Event
from time import monotonic
from typing import BinaryIO, Literal, TypedDict

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from flowweft.contracts import Budget, ContractError, decode_descriptor, validate_input
from flowweft.core.normalize import NormalizationPreview
from flowweft.core.identity import BatchIdentity, IdentityError
from flowweft.core.readiness import readiness_report
from flowweft.importers.schema import MAX_LINE_BYTES, MAX_SAMPLE_BYTES, SchemaError, map_schema

MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_DESCRIPTOR_HEADER = 8192
MAX_UPLOAD_SECONDS = 12
MAX_ACTIVE_UPLOADS = 2
CHUNK_BYTES = 64 * 1024
router = APIRouter()
_active = 0


class UploadError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class UploadReceipt(TypedDict):
    schema_version: Literal[1]
    kind: Literal["upload-receipt"]
    status: Literal["received_verified"]
    scope: Literal["upload-only"]
    committed: Literal[False]
    retained: Literal[False]
    batch_id: str
    source_format: str
    source_bytes: int
    input_digest_sha256: str
    row_count: int


def rejection(code: str) -> dict:
    return {"schema_version": 1, "kind": "upload-error", "status": "rejected",
            "scope": "upload-only", "committed": False, "retained": False,
            "error_code": code}


def descriptor_from_header(value: str | None) -> dict:
    if not value or len(value) > MAX_DESCRIPTOR_HEADER or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise UploadError("INVALID_UPLOAD_DESCRIPTOR")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise UploadError("INVALID_UPLOAD_DESCRIPTOR") from None
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != value:
        raise UploadError("INVALID_UPLOAD_DESCRIPTOR")
    return validate_input(decode_descriptor(raw, Budget.start()))


def _lines(source: BinaryIO, budget: Budget):
    """Yield bounded complete UTF-8 physical lines; never allocate a giant record."""
    while True:
        budget.check()
        raw = source.readline(MAX_LINE_BYTES + 2)
        if not raw:
            return
        if not raw.endswith(b"\n") or len(raw.rstrip(b"\r\n")) > MAX_LINE_BYTES or b"\x00" in raw:
            raise UploadError("MALFORMED_SOURCE_SCHEMA")
        try:
            line = raw.decode("utf-8", errors="strict")
        except UnicodeError:
            raise UploadError("MALFORMED_SOURCE_SCHEMA") from None
        if any(ord(c) < 32 and c not in "\t\r\n" for c in line):
            raise UploadError("MALFORMED_SOURCE_SCHEMA")
        yield line


def inspect_staged(source: BinaryIO, descriptor: dict, budget: Budget,
                   preview: NormalizationPreview | BatchIdentity | None = None) -> int:
    """Check complete file shape and mapping, not the semantics of cell values."""
    config = {
        "schema_version": 1, "source_format": descriptor["source_format"],
        "record_kind": "flow", "mapping_version": descriptor["mapping_version"],
        "mapping": descriptor["mapping"], "timestamp_unit": descriptor["timestamp_unit"],
        "duration_unit": descriptor["duration_unit"],
    }
    source.seek(0)
    lines = iter(_lines(source, budget))
    count = 0
    if descriptor["source_format"] == "csv-flow":
        header = next(lines, "")
        mapped = map_schema(config, header.encode("utf-8"), budget)
        width = len(mapped["columns"])
        for line in lines:
            # C08 supports a single physical line per record; reject multiline CSV
            # instead of accepting an unbounded logical field.
            try:
                row = next(csv.reader([line], strict=True))
            except (csv.Error, StopIteration):
                raise UploadError("MALFORMED_SOURCE_SCHEMA") from None
            if len(row) != width:
                raise UploadError("MALFORMED_SOURCE_SCHEMA")
            count += 1
            if count > descriptor["row_count"]:
                raise UploadError("ROW_COUNT_MISMATCH")
            if preview is not None:
                preview.accept(mapped["columns"], row, count, budget)
    else:
        headers = bytearray()
        first_row = None
        for line in lines:
            if not line.startswith("#"):
                first_row = line
                break
            if line.startswith("#close"):
                raise UploadError("MALFORMED_SOURCE_SCHEMA")
            headers.extend(line.encode("utf-8"))
            if len(headers) > MAX_SAMPLE_BYTES:
                raise UploadError("SIZE_LIMIT_EXCEEDED")
        mapped = map_schema(config, bytes(headers), budget)
        width = len(mapped["columns"])
        closed = False

        def remaining():
            if first_row is not None:
                yield first_row
            yield from lines

        for line in remaining():
            if closed:
                raise UploadError("MALFORMED_SOURCE_SCHEMA")
            if line.startswith(("#close ", "#close\t")):
                if not line.strip().partition(" ")[2] and not line.strip().partition("\t")[2]:
                    raise UploadError("MALFORMED_SOURCE_SCHEMA")
                closed = True
                continue
            if line.startswith("#") or len(line.rstrip("\r\n").split("\t")) != width:
                raise UploadError("MALFORMED_SOURCE_SCHEMA")
            count += 1
            if count > descriptor["row_count"]:
                raise UploadError("ROW_COUNT_MISMATCH")
            if preview is not None:
                preview.accept(mapped["columns"], line.rstrip("\r\n").split("\t"), count, budget)
        if not closed:
            raise UploadError("INCOMPLETE_UPLOAD")
    if count != descriptor["row_count"]:
        raise UploadError("ROW_COUNT_MISMATCH")
    budget.check()
    return count


async def _inspect_upload(staged, descriptor, deadline, preview, readiness):
    """Keep loopback health/version requests responsive during bounded parsing."""
    stop = Event()

    def inspect():
        budget = Budget(deadline, cancelled=stop.is_set)
        count = inspect_staged(staged, descriptor, budget, preview)
        receipt = None
        if isinstance(preview, BatchIdentity):
            receipt = readiness_report(preview, count, budget) if readiness else preview.receipt(count, budget)
        return count, receipt

    worker = asyncio.create_task(asyncio.to_thread(inspect))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        # Do not close the anonymous staging file or release the admission slot
        # while a worker still has access to the staged bytes.
        stop.set()
        await asyncio.gather(worker, return_exceptions=True)
        raise


async def receive_upload(request: Request, descriptor: dict, *, normalize: bool = False, identify: bool = False, readiness: bool = False) -> UploadReceipt | dict:
    """Stream to a private anonymous/unlinked temporary file on Linux."""
    preview = BatchIdentity(descriptor) if identify or readiness else NormalizationPreview(descriptor) if normalize else None
    total = 0
    digest = hashlib.sha256()
    deadline = monotonic() + MAX_UPLOAD_SECONDS
    try:
        async with asyncio.timeout(MAX_UPLOAD_SECONDS):
            with tempfile.TemporaryFile(mode="w+b") as staged:
                async for chunk in request.stream():
                    if monotonic() >= deadline:
                        raise UploadError("TIME_LIMIT_EXCEEDED")
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        raise UploadError("SIZE_LIMIT_EXCEEDED")
                    if total > descriptor["source_bytes"]:
                        raise UploadError("SOURCE_SIZE_MISMATCH")
                    for offset in range(0, len(chunk), CHUNK_BYTES):
                        part = chunk[offset:offset + CHUNK_BYTES]
                        if staged.write(part) != len(part):
                            raise UploadError("STORAGE_IO_FAILURE")
                        digest.update(part)
                if total != descriptor["source_bytes"]:
                    raise UploadError("INCOMPLETE_UPLOAD")
                if digest.hexdigest() != descriptor["input_digest_sha256"]:
                    raise UploadError("SOURCE_DIGEST_MISMATCH")
                staged.flush()
                count, identity_receipt = await _inspect_upload(staged, descriptor, deadline, preview, readiness)
                if await request.is_disconnected():
                    raise UploadError("CANCELLED")
                if monotonic() >= deadline:
                    raise UploadError("TIME_LIMIT_EXCEEDED")
    except ClientDisconnect:
        raise UploadError("CANCELLED") from None
    except TimeoutError:
        raise UploadError("TIME_LIMIT_EXCEEDED") from None
    except OSError as error:
        code = "STORAGE_FULL" if error.errno in (errno.ENOSPC, errno.EDQUOT, errno.EFBIG) else "STORAGE_IO_FAILURE"
        raise UploadError(code) from None
    if identity_receipt is not None:
        return identity_receipt
    if preview is not None:
        return preview.receipt(count)
    return {
        "schema_version": 1, "kind": "upload-receipt", "status": "received_verified",
        "scope": "upload-only", "committed": False, "retained": False,
        "batch_id": descriptor["batch_id"], "source_format": descriptor["source_format"],
        "source_bytes": total, "input_digest_sha256": digest.hexdigest(), "row_count": count,
    }


@router.post("/api/v1/import/readiness")
@router.post("/api/v1/import/identity")
@router.post("/api/v1/import/normalize")
@router.post("/api/v1/import/upload")
async def upload(request: Request) -> JSONResponse:
    global _active
    normalize = request.url.path == "/api/v1/import/normalize"
    identify = request.url.path == "/api/v1/import/identity"
    readiness = request.url.path == "/api/v1/import/readiness"

    def fail(code, status):
        result = rejection(code)
        if readiness:
            result.update(kind="readiness-error", scope="readiness-only")
        elif identify:
            result.update(kind="identity-error", scope="identity-only")
        elif normalize:
            result.update(kind="normalization-error", scope="normalization-only")
        return JSONResponse(result, status_code=status,
                            headers={"Cache-Control": "no-store"})

    # No cookies, filesystem names, query paths, compression or multipart.
    if request.url.query or request.headers.get("content-encoding") or request.headers.get("content-disposition"):
        return fail("INVALID_UPLOAD_REQUEST", 400)
    origin = request.headers.get("origin")
    if origin is not None and origin != f"http://{request.headers.get('host', '')}":
        return fail("INVALID_ORIGIN", 403)
    if request.headers.get("content-type", "").lower() != "application/octet-stream":
        return fail("INVALID_MEDIA_TYPE", 415)
    length = request.headers.get("content-length")
    if length is not None:
        if not length.isascii() or not length.isdecimal() or len(length) > 10:
            return fail("INVALID_UPLOAD_REQUEST", 400)
        if int(length) > MAX_UPLOAD_BYTES:
            return fail("SIZE_LIMIT_EXCEEDED", 413)
    try:
        descriptor = descriptor_from_header(request.headers.get("x-flowweft-descriptor"))
    except (ContractError, UploadError) as error:
        return fail(error.code, 422)
    if length is not None and int(length) != descriptor["source_bytes"]:
        return fail("SOURCE_SIZE_MISMATCH", 422)
    if _active >= MAX_ACTIVE_UPLOADS:
        return fail("UPLOAD_BUSY", 429)
    # No await between check and increment; one Uvicorn worker is the C03 profile.
    _active += 1
    try:
        receipt = await receive_upload(request, descriptor, normalize=normalize, identify=identify, readiness=readiness)
        if readiness:
            # Preview arithmetic does not depend on DuckDB, but readiness must
            # not imply the processing providers are available when they are not.
            from flowweft.http.app import probe_providers
            try:
                async with asyncio.timeout(3):
                    ready, code = await asyncio.to_thread(probe_providers)
            except TimeoutError:
                return fail("ENGINE_PROVIDER_UNAVAILABLE", 503)
            if not ready:
                return fail(code or "ENGINE_PROVIDER_UNAVAILABLE", 503)
            if await request.is_disconnected():
                return fail("CANCELLED", 408)
        return JSONResponse(receipt, headers={"Cache-Control": "no-store"})
    except (UploadError, SchemaError, ContractError, IdentityError) as error:
        status = {
            "SIZE_LIMIT_EXCEEDED": 413, "TIME_LIMIT_EXCEEDED": 408,
            "CANCELLED": 408, "INCOMPLETE_UPLOAD": 422, "STORAGE_FULL": 507,
            "STORAGE_IO_FAILURE": 503,
        }.get(error.code, 422)
        return fail(error.code, status)
    finally:
        _active -= 1
