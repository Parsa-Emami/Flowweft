# SPDX-License-Identifier: Apache-2.0
"""C28 local, synthetic workload. No caller-supplied sources or store paths."""
from __future__ import annotations

from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import subprocess
import sys
import tempfile
from threading import Event, Timer
from time import perf_counter_ns, process_time_ns

from flowweft.analytics.query import query
from flowweft.contracts import INPUT_SCHEMA
from flowweft.detectors import baseline
from flowweft.storage.metadata import LocalAuthority, StorageError, _pairs, canonical
from flowweft.storage.parquet import MAX_ROWS, ParquetStore

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = ROOT / "tests/scenarios/target-workload.json"
CASES = ROOT / "tests/fixtures/flowweft/C28/cases.json"
WORKSPACE = "ws-c27-browser"
OPERATION = "ingest-c28"
ROW_LIMIT = 10_000


def generate_batch(rows: int) -> tuple[dict, bytes]:
    """Return CC0-1.0 CSV with unique observations and its matching descriptor."""
    if type(rows) is not int or not 3 <= rows <= ROW_LIMIT + 1:
        raise ValueError("INVALID_WORKLOAD_SIZE")
    mapping = {
        "event_time": "time", "src_ip": "client", "src_port": "from_port",
        "dst_ip": "server", "dst_port": "to_port", "transport": "protocol",
        "service": "service", "duration": "seconds", "orig_bytes": "sent",
        "resp_bytes": "received", "orig_packets": "out_pkts", "resp_packets": "in_pkts",
    }
    lines = [",".join(mapping.values())]
    for index in range(rows):
        # History is flat. The two evaluation flows are on and above the threshold.
        timestamp, sent = ((1775001600, 100) if index < rows - 2 else
                           (1775001610, 103) if index == rows - 2 else (1775001611, 240))
        lines.append(f"{timestamp},192.0.2.28,{40000 + index},203.0.113.28,443,tcp,ssl,0.2,{sent},0,2,1")
    source = ("\n".join(lines) + "\n").encode("ascii")
    return {
        "schema_version": 1, "kind": "flow-batch", "workspace_id": WORKSPACE,
        "data_source_id": "c28-workload", "batch_id": f"c28-rows-{rows}",
        "input_digest_sha256": sha256(source).hexdigest(), "source_bytes": len(source),
        "row_count": rows, "mapping": mapping, "mapping_version": "mapping-v1",
        "parser_version": "parser-v1", "source_format": "csv-flow",
        "timestamp_unit": "unix_seconds", "duration_unit": "seconds",
    }, source


def _fixture(path: Path) -> dict:
    try:
        with path.open("rb") as stream:
            raw = stream.read(8193)
        obj = json.loads(raw, object_pairs_hook=_pairs)
        if (len(raw) > 8192 or type(obj) is not dict
                or type(obj.get("schema_version")) is not int or obj["schema_version"] != 1):
            raise ValueError
        return obj
    except OSError:
        raise StorageError("FIXTURE_UNAVAILABLE") from None
    except (ValueError, RecursionError, StorageError):
        raise StorageError("INVALID_FIXTURE") from None


def _inputs():
    scenario, cases = _fixture(SCENARIO), _fixture(CASES)
    if MAX_ROWS != ROW_LIMIT or INPUT_SCHEMA["properties"]["row_count"]["maximum"] != ROW_LIMIT:
        raise StorageError("ROW_LIMIT_MISMATCH")
    window = scenario.pop("window", None)
    profile = {"schema_version": 1, "scenario_id": "flowweft.local-workload.v1",
               "descriptor_row_limit": ROW_LIMIT, "target_rows": 2000, "over_limit_rows": ROW_LIMIT + 1}
    if (canonical(scenario) != canonical(profile)
            or set(cases) != {"schema_version", "license", "provenance", "target",
                              "over_limit", "cancellation", "saturation", "restart"}
            or cases["license"] != "CC0-1.0" or not isinstance(cases["provenance"], str)
            or not cases["provenance"].strip()
            or canonical(cases["restart"]) != canonical({"status": "replayed", "revision": 1})):
        raise StorageError("INVALID_FIXTURE")
    if not isinstance(window, dict) or set(window) != {"baseline_start", "baseline_end", "evaluation_end"}:
        raise StorageError("INVALID_FIXTURE")
    try:
        baseline._window(
            window["baseline_start"], window["baseline_end"], window["evaluation_end"])
    except (TypeError, StorageError):
        raise StorageError("INVALID_FIXTURE") from None
    batches = {}
    for name in ("target", "over_limit"):
        descriptor, source = generate_batch(scenario[name + "_rows"])
        case = cases.get(name)
        if (not isinstance(case, dict) or case.get("rows") != descriptor["row_count"]
                or case.get("source_bytes") != len(source)
                or case.get("source_sha256") != descriptor["input_digest_sha256"]):
            raise StorageError("INVALID_FIXTURE")
        batches[name] = descriptor, source
    return cases, window, batches


def _hardware() -> dict:
    free = shutil.disk_usage(tempfile.gettempdir()).free
    if free < 64 * 1024 * 1024:
        raise StorageError("INSUFFICIENT_DISK")
    return {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
            "logical_cpus": os.process_cpu_count(), "free_disk_bytes": free,
            "physical_memory_bytes": os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")}


def _source_identity() -> str:
    run = subprocess.run([sys.executable, "scripts/source_identity.py"], cwd=ROOT,
                         capture_output=True, text=True, timeout=15)
    identity = run.stdout.strip()
    if run.returncode or not re.fullmatch(r"sha256:[a-f0-9]{64}", identity):
        raise StorageError("SOURCE_UNAVAILABLE")
    return identity


def _measure(store, action):
    start = perf_counter_ns()
    cpu = process_time_ns()
    result = action()
    used = process_time_ns() - cpu
    wall = perf_counter_ns() - start
    # Linux ru_maxrss is the process high-water mark in KiB. Disk is post-operation.
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    files = [p.stat() for p in store.root.iterdir()]
    return {**result, "wall_ns": wall, "cpu_ns": used, "peak_rss_bytes": peak,
            "disk_bytes": sum(f.st_size for f in files),
            "allocated_disk_bytes": sum(f.st_blocks * 512 for f in files)}


def _commit(store, batch):
    token = store.authority.issue(WORKSPACE, OPERATION, "commit")
    return store.commit_partition(token, OPERATION, *batch)


def _summary(store, cancelled=None):
    token = store.authority.issue(WORKSPACE, "summary", "query")
    return query(store, token, "summary", cancelled=cancelled)


def _roundtrip(store, batch, window):
    commit = _commit(store, batch)
    recovered = store.partition_summary(store.authority.issue(WORKSPACE, "recover", "recover"))
    facts = _summary(store)
    token = store.authority.issue(WORKSPACE, baseline.SCOPE, "baseline")
    analysis = baseline.detect(store, token, **window)
    rows = commit["partition_rows"]
    if (recovered["status"] != "recovered" or recovered["partition_count"] != 1
            or recovered["partition_rows"] != rows
            or recovered["revision"] != commit["revision"]
            or recovered["partitions"][0]["partition_id"] != commit["partition_id"]
            or facts["input_rows"] != facts["unique_observations"] or facts["input_rows"] != rows
            or len(facts["rows"]) != 1 or len(analysis["findings"]) != 1
            or analysis["findings"][0]["kind"] != "statistical-anomaly"):
        raise StorageError("SNAPSHOT_MISMATCH")
    for receipt in (facts, analysis):
        if (receipt["status"] != "complete" or receipt["committed"] is not False
                or receipt["partition_ids"] != [commit["partition_id"]]
                or receipt["revision"] != commit["revision"]):
            raise StorageError("SNAPSHOT_MISMATCH")
    return {"status": commit["status"], "revision": commit["revision"],
            "source_sha256": commit["source_sha256"], "source_bytes": len(batch[1]),
            "partition_id": commit["partition_id"], "rows": rows,
            "observed": {"kind": facts["kind"], **facts["rows"][0]},
            "inference": {**{k: analysis[k] for k in ("kind", "baseline_sample_count", "evaluated_count",
                                                      "finding_count", "inference_sha256")},
                          "observed_measurement": analysis["findings"][0]["observed_measurement"]}}


def _reject(action):
    try:
        action()
    except StorageError as exc:
        return {"status": "rejected", "error_code": exc.code}
    raise StorageError("EXPECTED_REJECTION")


def _cancel(store):
    event = Event()
    timer = Timer(0.005, event.set)
    timer.start()
    try:
        return _reject(lambda: _summary(store, event))
    finally:
        timer.cancel()
        timer.join()


def _contents(root: Path) -> dict:
    return {p.name: sha256(p.read_bytes()).hexdigest() for p in root.iterdir()}


def _trial(root: Path, *, replay: bool) -> dict:
    cases, window, batches = _inputs()
    store = ParquetStore(root, WORKSPACE, LocalAuthority())
    target = _measure(store, lambda: _roundtrip(store, batches["target"], window))
    before = _contents(root)
    descriptor, source = batches["over_limit"]
    over = _measure(store, lambda: _reject(lambda: _commit(store, batches["over_limit"])))
    over.update(rows=descriptor["row_count"], source_bytes=len(source),
                source_sha256=descriptor["input_digest_sha256"])
    cancellation = _measure(store, lambda: _cancel(store))
    with store._locked():
        saturation = _measure(store, lambda: _reject(lambda: _summary(store)))
    if _contents(root) != before:
        raise StorageError("UNEXPECTED_WRITE")
    results = {"target": target, "over_limit": over, "cancellation": cancellation, "saturation": saturation}
    metrics = {"wall_ns", "cpu_ns", "peak_rss_bytes", "disk_bytes", "allocated_disk_bytes"}
    for name, result in results.items():
        expected = cases[name]
        actual = {k: v for k, v in result.items() if k not in metrics}
        if name == "target":
            if replay:
                expected = {**expected, **cases["restart"]}
            actual.pop("partition_id")
            actual["inference"] = {k: v for k, v in actual["inference"].items() if k != "inference_sha256"}
        if canonical(actual) != canonical(expected):
            raise StorageError("OUTCOME_MISMATCH")
    return results


def _restart(root: Path) -> dict:
    # A new interpreter, new authority and new provider connections reopen the same private store.
    command = ("import sys, json; from pathlib import Path; from benchmarks.local_workload import _trial; "
               "print(json.dumps(_trial(Path(sys.stdin.read()), replay=True)))")
    child = subprocess.run([sys.executable, "-c", command], cwd=ROOT, text=True,
                           input=str(root), capture_output=True, timeout=45)
    if child.returncode:
        raise StorageError("RESTART_FAILED")
    return json.loads(child.stdout)


def benchmark() -> dict:
    if sys.platform != "linux":
        raise StorageError("UNSUPPORTED_PROFILE")
    hardware = _hardware()
    identity = _source_identity()
    with tempfile.TemporaryDirectory(prefix="flowweft-c28-") as private:
        root = Path(private)
        results = _trial(root, replay=False)
        before = _contents(root)
        repeated = _restart(root)
        target = results["target"]
        restart = repeated["target"]
        if (_contents(root) != before or restart["status"] != "replayed"
                or any(target[k] != restart[k] for k in ("revision", "partition_id", "rows", "source_sha256",
                                                         "observed", "inference", "disk_bytes"))):
            raise StorageError("RESTART_MISMATCH")
    return {"schema_version": 1, "kind": "local-workload", "status": "complete",
            "source_identity": identity, "fixture_license": "CC0-1.0",
            "fixture_identity": target["source_sha256"], "hardware": hardware,
            "versions": {"python": platform.python_version(), "duckdb": version("duckdb"),
                         "pyarrow": version("pyarrow")},
            **results, "restart": {**restart, **{k: v for k, v in repeated.items() if k != "target"}}}


def main() -> int:
    try:
        if len(sys.argv) != 1:
            raise StorageError("INVALID_ARGUMENTS")
        result = benchmark()
    except StorageError as exc:
        code = exc.code
    except subprocess.TimeoutExpired:
        code = "WORKLOAD_TIMEOUT"
    except (ImportError, OSError):
        code = "PREREQUISITE_UNAVAILABLE"
    except (ValueError, TypeError, KeyError, RecursionError):
        code = "INVALID_FIXTURE"
    else:
        print(json.dumps(result, sort_keys=True))
        return 0
    print(json.dumps({"schema_version": 1, "status": "error", "error_code": code}), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
