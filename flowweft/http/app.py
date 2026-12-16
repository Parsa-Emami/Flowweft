"""Loopback-only runtime probes; no domain workflow is implemented in C03."""

from __future__ import annotations

import asyncio
import importlib.metadata
import sys
from typing import Literal

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, ConfigDict

from flowweft import __version__
from flowweft.http.storage_demo import router as storage_demo_router
from flowweft.http.api import router as private_api_router
from flowweft.contracts import ContractError, MAX_DESCRIPTOR_BYTES, rejected, validate_descriptor
from flowweft.importers.schema import SchemaError, map_wire, rejected as mapping_rejected
from flowweft.http.upload import router as upload_router

EXPECTED_PROVIDERS = {
    "fastapi": "0.166.0",
    "uvicorn": "0.56.0",
    "duckdb": "2.0.1",
    "pyarrow": "26.0.1",
}


class ProviderVersions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fastapi: str
    uvicorn: str
    duckdb: str
    pyarrow: str


class VersionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    service: Literal["flowweft-engine"] = "flowweft-engine"
    version: str
    api_version: Literal["v1"] = "v1"
    python_version: str
    providers: ProviderVersions
    capabilities: list[Literal["health", "version"]]
    domain_workflow: Literal["not_implemented"] = "not_implemented"


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    service: Literal["flowweft-engine"] = "flowweft-engine"
    status: Literal["ready"]
    domain_workflow: Literal["not_implemented"] = "not_implemented"


def runtime_versions() -> dict[str, str]:
    """Return installed provider metadata without exposing filesystem details."""
    return {
        "fastapi": importlib.metadata.version("fastapi"),
        "uvicorn": importlib.metadata.version("uvicorn"),
        "duckdb": importlib.metadata.version("duckdb"),
        "pyarrow": importlib.metadata.version("pyarrow"),
    }


def probe_providers() -> tuple[bool, str | None]:
    """Exercise the selected local providers and return a stable public error code."""
    try:
        observed = runtime_versions()
        if observed != EXPECTED_PROVIDERS:
            return False, "ENGINE_PROVIDER_VERSION_MISMATCH"

        arrow_table = pa.table({"probe_value": [1]})
        sink = pa.BufferOutputStream()
        pq.write_table(arrow_table, sink, version="2.6")
        restored = pq.read_table(pa.BufferReader(sink.getvalue()))
        if restored.to_pylist() != arrow_table.to_pylist():
            return False, "ENGINE_PROVIDER_INTEROP_FAILED"

        connection = duckdb.connect(":memory:")
        try:
            connection.register("flowweft_probe", restored)
            rows = connection.execute(
                "SELECT probe_value FROM flowweft_probe"
            ).fetchall()
        finally:
            connection.close()
        if rows != [(1,)]:
            return False, "ENGINE_PROVIDER_INTEROP_FAILED"
    except importlib.metadata.PackageNotFoundError:
        return False, "ENGINE_PROVIDER_UNAVAILABLE"
    except Exception:
        return False, "ENGINE_PROVIDER_UNAVAILABLE"
    return True, None


app = FastAPI(
    title="FlowWeft local engine",
    version=__version__,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    debug=False,
)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["127.0.0.1", "localhost"],
)
app.include_router(storage_demo_router)
app.include_router(private_api_router)
app.include_router(upload_router)


@app.get("/healthz")
def liveness() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "flowweft-engine",
        "scope": "liveness",
        "domain_workflow": "not_implemented",
    }


@app.get("/readyz")
def readiness() -> dict[str, str]:
    ready, error_code = probe_providers()
    if not ready:
        raise HTTPException(
            status_code=503,
            detail={"code": error_code or "ENGINE_PROVIDER_UNAVAILABLE"},
        )
    return {
        "status": "ready",
        "service": "flowweft-engine",
        "scope": "runtime-providers",
        "domain_workflow": "not_implemented",
    }


@app.get("/api/v1/health", response_model=HealthResponse)
def api_health() -> HealthResponse:
    ready, error_code = probe_providers()
    if not ready:
        raise HTTPException(
            status_code=503,
            detail={"code": error_code or "ENGINE_PROVIDER_UNAVAILABLE"},
        )
    return HealthResponse(status="ready")


@app.get("/api/v1/version", response_model=VersionResponse)
def api_version() -> VersionResponse:
    try:
        providers = runtime_versions()
    except importlib.metadata.PackageNotFoundError:
        raise HTTPException(
            status_code=503,
            detail={"code": "ENGINE_PROVIDER_UNAVAILABLE"},
        ) from None
    return VersionResponse(
        version=__version__,
        python_version=sys.version.split()[0],
        providers=ProviderVersions(**providers),
        capabilities=["health", "version"],
    )


@app.post("/api/v1/contracts/validate")
async def validate_flow_contract(request: Request) -> JSONResponse:
    """Validate only a bounded descriptor; never import or persist traffic."""
    def fail(code, status):
        return JSONResponse(rejected(code), status_code=status)

    if request.url.query:
        return fail("INVALID_CONTRACT", 400)
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return fail("INVALID_MEDIA_TYPE", 415)
    length = request.headers.get("content-length")
    if length is not None:
        if not length.isascii() or not length.isdecimal() or len(length) > 10:
            return fail("INVALID_CONTRACT", 400)
        if int(length) > MAX_DESCRIPTOR_BYTES:
            return fail("SIZE_LIMIT_EXCEEDED", 413)
    raw = bytearray()
    try:
        async with asyncio.timeout(2):
            async for chunk in request.stream():
                if len(raw) + len(chunk) > MAX_DESCRIPTOR_BYTES:
                    return fail("SIZE_LIMIT_EXCEEDED", 413)
                raw.extend(chunk)
            if await request.is_disconnected():
                return fail("CANCELLED", 408)
        return JSONResponse(validate_descriptor(bytes(raw)))
    except ClientDisconnect:
        return fail("CANCELLED", 408)
    except TimeoutError:
        return fail("TIME_LIMIT_EXCEEDED", 408)
    except ContractError as error:
        status = {"SIZE_LIMIT_EXCEEDED": 413, "TIME_LIMIT_EXCEEDED": 408,
                  "CANCELLED": 408, "MALFORMED_JSON": 400}.get(error.code, 422)
        return fail(error.code, status)


@app.post("/api/v1/import/schema")
async def map_flow_schema(request: Request) -> JSONResponse:
    """Bounded schema-only preview; never accepts file paths or publishes a batch."""
    def fail(code, status, fields=()):
        return JSONResponse(mapping_rejected(code, fields), status_code=status)

    if request.url.query:
        return fail("INVALID_MAPPING_REQUEST", 400)
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return fail("INVALID_MEDIA_TYPE", 415)
    length = request.headers.get("content-length")
    if length is not None:
        if not length.isascii() or not length.isdecimal() or len(length) > 10:
            return fail("INVALID_MAPPING_REQUEST", 400)
        if int(length) > MAX_DESCRIPTOR_BYTES:
            return fail("SIZE_LIMIT_EXCEEDED", 413)
    raw = bytearray()
    try:
        async with asyncio.timeout(2):
            async for chunk in request.stream():
                if len(raw) + len(chunk) > MAX_DESCRIPTOR_BYTES:
                    return fail("SIZE_LIMIT_EXCEEDED", 413)
                raw.extend(chunk)
            if await request.is_disconnected():
                return fail("CANCELLED", 408)
        return JSONResponse(map_wire(bytes(raw)))
    except ClientDisconnect:
        return fail("CANCELLED", 408)
    except TimeoutError:
        return fail("TIME_LIMIT_EXCEEDED", 408)
    except (ContractError, SchemaError) as error:
        status = {"SIZE_LIMIT_EXCEEDED": 413, "TIME_LIMIT_EXCEEDED": 408,
                  "CANCELLED": 408, "MALFORMED_JSON": 400}.get(error.code, 422)
        return fail(error.code, status, getattr(error, "fields", ()))
