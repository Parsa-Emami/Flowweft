# SPDX-License-Identifier: Apache-2.0
"""C32. Exercise the prepared loopback UI, gateway and real local engine twice."""
from contextlib import contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests/fixtures/flowweft"
CASES = json.loads((DATA / "C32/cases.json").read_bytes())
DESCRIPTOR = json.loads((DATA / "C04/positive.json").read_bytes())


def exchange(port, path, expected, *, origin=None, payload=None, method="GET"):
    client = HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Origin": origin} if origin is not None else {}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload)
    try:
        client.request(method, path, body, headers)
        result = client.getresponse()
        data = result.read()
        assert result.status == expected, (path, result.status)
        assert result.getheader("Cache-Control") == "no-store"
        assert result.getheader("Access-Control-Allow-Origin") is None
        if method == "HEAD":
            assert not data and result.getheader("Allow") == "GET"
            return
        return json.loads(data)
    finally:
        client.close()


@contextmanager
def supervised():
    with socket.socket() as web, socket.socket() as engine:
        web.bind(("127.0.0.1", 0))
        engine.bind(("127.0.0.1", 0))
        port, target = web.getsockname()[1], engine.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("FLOWWEFT_")}
    proc = subprocess.Popen(["node", "scripts/start-local.mjs", "--web-port", str(port),
                             "--engine-port", str(target)], cwd=ROOT, env=env,
                            start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 30
        while proc.poll() is None:
            try:
                assert exchange(port, "/readyz", 200)["status"] == "ready"
                break
            except ConnectionRefusedError:
                assert time.monotonic() < deadline, "Local gateway startup timed out"
                time.sleep(0.1)
        assert proc.poll() is None, "The local supervisor exited before readiness"
        yield port
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise
        assert proc.returncode == 0


def test_launch_restart_and_typed_contract_with_real_engine():
    for _ in range(2):
        with supervised() as port:
            origin = f"http://127.0.0.1:{port}"
            foreign = CASES["unrelated_origin"]
            for path in CASES["read_routes"]:
                denied = exchange(port, path, 403, origin=foreign)
                assert denied == {"error": CASES["expected_errors"]["origin"]}
                exchange(port, path, 200, origin=origin)
                exchange(port, path, 405, origin=origin, method="HEAD")
            assert exchange(port, "/api/v1/readiness", 200)["providers"] == "ready"
            path = "/api/v1/contracts/validate"
            for source, descriptor, status, code in (
                (foreign, DESCRIPTOR, 403, "INVALID_ORIGIN"),
                (origin, CASES["malformed_descriptor"], 422, "UNSUPPORTED_SCHEMA_VERSION"),
                (origin, CASES["invalid_envelope"], 422, "INVALID_CONTRACT"),
                (origin, DESCRIPTOR, 200, None),
            ):
                result = exchange(port, path, status, origin=source, payload=descriptor, method="POST")
                assert result["committed"] is False
                assert "observations" not in result and "findings" not in result
                if code:
                    assert result["error_code"] == code
                else:
                    assert result["kind"] == "validation-receipt"
                    assert result["scope"] == "contract-only" and result["row_count"] == 3
