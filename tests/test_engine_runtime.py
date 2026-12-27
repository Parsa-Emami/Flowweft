from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from flowweft.http import app as engine


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "flowweft" / "C03"


def parse_runtime_fixture(raw: str) -> dict:
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("FLOWWEFT_RUNTIME_FIXTURE_INVALID") from exc
    if not isinstance(value, dict) or value.get("schema_version") != 1 or value.get("license") != "CC0-1.0":
        raise ValueError("FLOWWEFT_RUNTIME_FIXTURE_INVALID")
    return value


def read_runtime_fixture(path: Path) -> dict:
    return parse_runtime_fixture(path.read_text())


def asgi_get(path: str, host: str = "127.0.0.1", method: str = "GET", *,
             query: bytes = b"", headers: tuple = (), no_store: bool = False) -> tuple[int, dict]:
    messages: list[dict] = []

    async def receive() -> dict:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict) -> None:
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query,
        "headers": [(b"host", host.encode()), *headers],
        "client": ("127.0.0.1", 40000),
        "server": ("127.0.0.1", 4174),
    }
    asyncio.run(engine.app(scope, receive, send))
    start = next(message for message in messages if message["type"] == "http.response.start")
    if no_store:
        assert (b"cache-control", b"no-store") in start["headers"]
    body = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
    try:
        payload = json.loads(body or b"{}")
    except json.JSONDecodeError:
        payload = {"raw": body.decode("utf-8", errors="replace")}
    return start["status"], payload


def test_runtime_contract_fixture_matches_real_engine_endpoints() -> None:
    fixture = read_runtime_fixture(FIXTURES / "runtime-contract.json")
    assert fixture["schema_version"] == 1
    assert fixture["license"] == "CC0-1.0"
    expected = fixture["expected"]

    status, health = asgi_get("/healthz")
    assert status == expected["liveness"]["http_status"]
    assert health["status"] == expected["liveness"]["status"]
    assert health["scope"] == expected["liveness"]["scope"]
    assert health["domain_workflow"] == "not_implemented"

    status, readiness = asgi_get("/readyz")
    assert status == expected["readiness"]["http_status"]
    assert readiness["status"] == expected["readiness"]["status"]
    assert readiness["scope"] == expected["readiness"]["scope"]

    status, version = asgi_get("/api/v1/version")
    assert status == expected["version"]["http_status"]
    for key in ("schema_version", "service", "api_version", "capabilities", "domain_workflow"):
        assert version[key] == expected["version"][key]
    assert version["python_version"] == "3.15.3"
    assert version["providers"] == {
        "fastapi": "0.166.0",
        "uvicorn": "0.56.0",
        "duckdb": "2.0.1",
        "pyarrow": "26.0.1",
    }


def test_provider_unavailability_is_an_explicit_readiness_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine, "probe_providers", lambda: (False, "ENGINE_PROVIDER_UNAVAILABLE"))
    status, payload = asgi_get("/readyz")
    assert status == 503
    assert payload["detail"] == {"code": "ENGINE_PROVIDER_UNAVAILABLE"}
    status, payload = asgi_get("/api/v1/health")
    assert status == 503
    assert payload["detail"] == {"code": "ENGINE_PROVIDER_UNAVAILABLE"}


def test_provider_version_mismatch_is_not_reported_as_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine, "probe_providers", lambda: (False, "ENGINE_PROVIDER_VERSION_MISMATCH"))
    status, payload = asgi_get("/readyz")
    assert status == 503
    assert payload["detail"]["code"] == "ENGINE_PROVIDER_VERSION_MISMATCH"


def test_host_and_route_boundaries_fail_closed() -> None:
    status, _ = asgi_get("/healthz", host="attacker.example")
    assert status == 400
    status, _ = asgi_get("/api/v1/not-implemented")
    assert status == 404
    status, _ = asgi_get("/healthz", method="POST")
    assert status == 405


def test_negative_runtime_fixture_is_versioned_and_has_stable_expected_outcomes() -> None:
    fixture = read_runtime_fixture(FIXTURES / "negative-runtime-cases.json")
    assert fixture["schema_version"] == 1
    assert fixture["license"] == "CC0-1.0"
    cases = {case["id"]: case["expected"] for case in fixture["cases"]}
    assert len(cases) == len(fixture["cases"])
    assert cases["missing-provider"]["error_code"] == "ENGINE_PROVIDER_UNAVAILABLE"
    assert cases["provider-version-mismatch"]["error_code"] == "ENGINE_PROVIDER_VERSION_MISMATCH"
    assert cases["untrusted-host-header"]["http_status"] == 400
    assert cases["unsupported-method"]["http_status"] == 405
    assert cases["unsupported-api-route"]["http_status"] == 404
    assert cases["occupied-web-port"]["engine_process_terminated"] is True
    assert cases["engine-child-crash"]["web_process_terminated"] is True
    assert cases["sigterm"]["all_children_terminated"] is True
    assert cases["startup-cancelled"]["supervisor_exit"] == 0
    assert cases["startup-cancelled"]["engine_process_terminated"] is True
    assert cases["restart"]["second_start"] == "ready"


def test_docs_and_openapi_are_not_exposed_by_the_local_engine() -> None:
    assert engine.app.docs_url is None
    assert engine.app.redoc_url is None
    assert engine.app.openapi_url is None


def test_malformed_runtime_fixture_is_rejected_with_a_stable_error() -> None:
    with pytest.raises(ValueError, match="FLOWWEFT_RUNTIME_FIXTURE_INVALID"):
        parse_runtime_fixture('{"schema_version":')


def test_c27_documented_engine_operations_have_a_reviewed_access_class():
    """Require an explicit decision for each new documented path or method."""
    matrix = parse_runtime_fixture((FIXTURES.parent / "C27" / "surfaces.json").read_text())
    public = matrix["public_get"]
    previews = matrix["preview_post"]
    granted = matrix["grant_post"]
    paths = public + previews + granted
    assert len(paths) == len(set(paths))
    assert set(granted) == {"/api/v1/storage/demo/commit", "/api/v1/private/read"}
    expected = {path: {"get"} for path in public} | {path: {"post"} for path in previews + granted}
    # Generate in process. The local server still exposes no schema endpoint.
    documented = engine.app.openapi()["paths"]
    assert {path: set(operations) for path, operations in documented.items()} == expected
