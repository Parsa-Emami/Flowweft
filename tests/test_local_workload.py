# SPDX-License-Identifier: Apache-2.0
from hashlib import sha256
from importlib import metadata
import json
import platform
import re
import subprocess
import sys

import pytest

from benchmarks import local_workload as workload
from flowweft.storage.metadata import StorageError


def test_real_cli_commit_rejections_and_fresh_replay():
    run = subprocess.run([sys.executable, "-m", "benchmarks.local_workload"], cwd=workload.ROOT,
                         text=True, capture_output=True, timeout=90)
    assert run.returncode == 0, run.stderr
    assert not run.stderr and len(run.stdout.splitlines()) == 1
    assert str(workload.ROOT) not in run.stdout and "flowweft-c28-" not in run.stdout
    result = json.loads(run.stdout)
    assert (result["schema_version"], result["kind"], result["status"]) == (1, "local-workload", "complete")
    assert re.fullmatch("sha256:[0-9a-f]{64}", result["source_identity"])
    assert result["fixture_license"] == "CC0-1.0"
    assert result["versions"] == {"python": platform.python_version(), "duckdb": metadata.version("duckdb"),
                                  "pyarrow": metadata.version("pyarrow")}
    hardware = result["hardware"]
    assert hardware["system"] == "Linux" and hardware["release"] and hardware["machine"]
    assert all(hardware[k] > 0 for k in ("logical_cpus", "physical_memory_bytes", "free_disk_bytes"))
    target, replay = result["target"], result["restart"]
    assert target["rows"] == 2000 and target["revision"] == 1 and target["status"] == "committed"
    assert target["source_sha256"] == result["fixture_identity"]
    assert target["observed"] == {"kind": "observed-query-receipt", "flow_count": 2000,
                                  "orig_bytes": "200143", "resp_bytes": "0"}
    assert target["inference"]["kind"] == "statistical-inference-receipt"
    assert target["inference"]["finding_count"] == 1
    assert target["inference"]["observed_measurement"] == "240"
    assert re.fullmatch("[0-9a-f]{64}", target["inference"]["inference_sha256"])
    assert replay["status"] == "replayed"
    for key in ("partition_id", "revision", "source_sha256", "observed", "inference", "disk_bytes"):
        assert target[key] == replay[key]
    for outcomes, success in ((result, target), (replay, replay)):
        assert outcomes["over_limit"]["rows"] == 10001
        for key, code in (("over_limit", "INVALID_CONTRACT"), ("cancellation", "QUERY_CANCELLED"),
                          ("saturation", "STORAGE_BUSY")):
            rejected = outcomes[key]
            assert rejected["status"] == "rejected" and rejected["error_code"] == code
            assert rejected["disk_bytes"] == success["disk_bytes"]
        for measurement in (success, outcomes["over_limit"], outcomes["cancellation"], outcomes["saturation"]):
            for field in ("wall_ns", "cpu_ns", "peak_rss_bytes", "disk_bytes", "allocated_disk_bytes"):
                assert type(measurement[field]) is int and measurement[field] > 0


@pytest.mark.parametrize("name", ["target", "over_limit"])
def test_generated_batch_contents(name):
    expected = json.loads(workload.CASES.read_bytes())[name]
    desc, source = workload.generate_batch(expected["rows"])
    assert desc["source_bytes"] == len(source) == expected["source_bytes"]
    assert desc["input_digest_sha256"] == sha256(source).hexdigest() == expected["source_sha256"]
    assert desc["row_count"] == len(source.splitlines()) - 1 == len(set(source.splitlines()[1:]))


@pytest.mark.parametrize("rows", [0, True, 10_002, 1.5])
def test_generator_refuses_out_of_bounds(rows):
    with pytest.raises(ValueError, match="INVALID_WORKLOAD_SIZE"):
        workload.generate_batch(rows)


@pytest.mark.parametrize("name,raw,code", [
    ("CASES", None, "FIXTURE_UNAVAILABLE"),
    ("CASES", b'{"schema_version":1,"schema_version":1}', "INVALID_FIXTURE"),
    ("SCENARIO", b"{", "INVALID_FIXTURE"),
    ("SCENARIO", b"{}" + b" " * 8192, "INVALID_FIXTURE"),
])
def test_invalid_fixture_before_engine_work(monkeypatch, tmp_path, name, raw, code):
    path = tmp_path / "case.json"
    if raw is not None:
        path.write_bytes(raw)
    monkeypatch.setattr(workload, name, path)
    with pytest.raises(StorageError, match=code):
        workload._inputs()


@pytest.mark.parametrize("change", ["digest", "license", "size", "window"])
def test_tampered_inputs(monkeypatch, tmp_path, change):
    name = "CASES" if change in ("digest", "license") else "SCENARIO"
    obj = json.loads(getattr(workload, name).read_bytes())
    if change == "digest":
        obj["target"]["source_sha256"] = "0" * 64
    elif change == "license":
        obj["license"] = "unknown"
    elif change == "size":
        obj["target_rows"] = 10_002
    else:
        obj["window"]["baseline_end"] = obj["window"]["baseline_start"]
    path = tmp_path / "case.json"
    path.write_text(json.dumps(obj))
    monkeypatch.setattr(workload, name, path)
    with pytest.raises(StorageError, match="INVALID_FIXTURE"):
        workload._inputs()


@pytest.mark.parametrize("module,code", [
    ("pyarrow", "PARTITION_PROVIDER_UNAVAILABLE"),
    ("duckdb", "QUERY_PROVIDER_UNAVAILABLE"),
])
def test_required_provider_failure_is_explicit(monkeypatch, capsys, module, code):
    monkeypatch.setattr(sys, "argv", ["local_workload"])
    monkeypatch.setitem(sys.modules, module, None)
    assert workload.main() == 2
    output = capsys.readouterr()
    assert not output.out
    assert json.loads(output.err) == {"schema_version": 1, "status": "error", "error_code": code}


def test_missing_source_prerequisite_fails_without_private_details(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["local_workload"])
    monkeypatch.setattr(workload, "ROOT", tmp_path)
    assert workload.main() == 2
    output = capsys.readouterr()
    assert not output.out and str(tmp_path) not in output.err
    assert json.loads(output.err)["error_code"] == "SOURCE_UNAVAILABLE"


def test_disk_guard_rejects_before_allocating(monkeypatch):
    usage = workload.shutil.disk_usage(workload.ROOT)
    monkeypatch.setattr(workload.shutil, "disk_usage", lambda path: usage._replace(free=0))
    with pytest.raises(StorageError, match="INSUFFICIENT_DISK"):
        workload._hardware()


def test_cli_refuses_caller_paths(tmp_path):
    run = subprocess.run([sys.executable, "-m", "benchmarks.local_workload", str(tmp_path)],
                         cwd=workload.ROOT, text=True, capture_output=True, timeout=10)
    assert run.returncode == 2 and not run.stdout
    assert json.loads(run.stderr) == {"schema_version": 1, "status": "error", "error_code": "INVALID_ARGUMENTS"}
    assert not list(tmp_path.iterdir())
