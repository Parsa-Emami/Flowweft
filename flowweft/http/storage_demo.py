"""Fixed synthetic write route, disabled unless an owner provisions both roots."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from flowweft.contracts import Budget, ContractError, decode_descriptor
from flowweft.storage.browser_demo import commit_demo
from flowweft.storage.metadata import StorageError

router = APIRouter()
MAX_BODY = 256


@router.post("/api/v1/storage/demo/commit")
async def commit_synthetic(request: Request) -> JSONResponse:
    def failure(code: str, status: int):
        return JSONResponse({"schema_version": 1, "kind": "storage-demo-error",
                             "status": "rejected", "error_code": code, "committed": False},
                            status_code=status, headers={"Cache-Control": "no-store"})

    root, grants = os.environ.get("FLOWWEFT_DEMO_ROOT"), os.environ.get("FLOWWEFT_DEMO_GRANTS")
    if not root or not grants or not Path(root).is_absolute() or not Path(grants).is_absolute():
        return failure("IDENTITY_UNAVAILABLE", 503)
    if request.url.query or request.headers.get("origin") != f"http://{request.headers.get('host', '')}":
        return failure("ACCESS_DENIED", 403)
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return failure("INVALID_MEDIA_TYPE", 415)
    length = request.headers.get("content-length")
    if length is not None and (not length.isascii() or not length.isdecimal() or
                               len(length) > 4 or int(length) > MAX_BODY):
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
        # No await between consumption and the synchronous, locked storage call.
        receipt = commit_demo(Path(root), Path(grants), value["grant"])
        return JSONResponse({"kind": "storage-demo-receipt", "committed": True, **receipt},
                            headers={"Cache-Control": "no-store"})
    except (TimeoutError, ClientDisconnect):
        return failure("CANCELLED", 408)
    except ContractError as error:
        return failure(error.code, 422)
    except StorageError as error:
        status = {"ACCESS_DENIED": 403, "IDENTITY_UNAVAILABLE": 503, "UNSAFE_STORAGE_PATH": 403,
                  "STORAGE_BUSY": 409, "STORAGE_FULL": 507}.get(error.code, 422)
        return failure(error.code, status)
