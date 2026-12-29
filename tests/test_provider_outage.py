# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual readiness probe with one provider absent in a disposable import tree."""
import json
import os
from pathlib import Path
import subprocess
import sys
import sysconfig

import pytest


PROBE = """
import importlib.util, json, sys
sys.path[:0] = sys.argv[1:3]
from flowweft.http.app import Request, Response, local_readiness, probe_providers
assert importlib.util.find_spec(sys.argv[3]) is None
request = Request({"type": "http", "query_string": b"", "headers": []})
response = Response()
receipt = local_readiness(request, response)
print(json.dumps([probe_providers(), response.status_code, receipt.providers, receipt.storage]))
"""


@pytest.mark.parametrize("missing", ["duckdb", "pyarrow"])
def test_unavailable_provider_reports_service_failure_and_recovers(tmp_path, missing):
    site = Path(sysconfig.get_path("purelib"))
    root = Path(__file__).resolve().parents[1]
    # Do not change the installed providers or patch the app. Each subprocess
    # sees the standard library and an isolated view of this project's venv.
    for entry in site.iterdir():
        if entry.name != missing:
            (tmp_path / entry.name).symlink_to(entry, target_is_directory=entry.is_dir())
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", PROBE, str(root), str(tmp_path), missing],
        env={k: v for k, v in os.environ.items() if not k.startswith("FLOWWEFT_PRIVATE_")},
        capture_output=True, text=True, check=True, timeout=30)
    assert json.loads(result.stdout) == [[False, "ENGINE_PROVIDER_UNAVAILABLE"], 503, "unavailable", "unconfigured"]
    from flowweft.http.app import probe_providers
    assert probe_providers() == (True, None)
