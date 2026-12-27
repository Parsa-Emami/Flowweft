# SPDX-License-Identifier: Apache-2.0
"""C30 owner-side acceptance driver for a disposable test directory, never a user store."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
from time import time

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from flowweft.analytics.query import query
from flowweft.detectors import baseline
from flowweft.export import bundle
from flowweft.features.extract import SCHEMA_SCOPE, extract_features
from flowweft.storage.metadata import LocalAuthority, StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore

FIXTURES = REPO / "tests/fixtures/flowweft"
WS = "ws-c01-synthetic"
ROWS = {"flows.csv": 3, "conn.log": 3, "reordered-duplicate.csv": 4,
        "invalid-row.csv": 1, "invalid-mapping.csv": 1, "history.csv": 10}
REVISION = 5
MARKER = b"flowweft.synthetic.clone.v1"


def require(condition, code):
    if not condition:
        raise StorageError(code)


def expect_error(code, action):
    try:
        action()
    except StorageError as error:
        require(error.code == code, "UNEXPECTED_FAILURE")
    else:
        raise StorageError("EXPECTED_REJECTION")


def private_dir(path):
    info = path.lstat()
    require(path.is_absolute() and path == path.resolve(strict=True) and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "INVALID_TEST_DIRECTORY")


def write_once(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)


def load_cases():
    cases = json.loads((FIXTURES / "C30/cases.json").read_bytes())
    scenario = json.loads((REPO / "tests/scenarios/clone-to-value.json").read_bytes())
    require(cases["schema_version"] == 1 and cases["license"] == "CC0-1.0"
            and cases["workspace_id"] == WS, "INVALID_FIXTURE")
    hashes = {Path(f["path"]).name: f["sha256"] for f in scenario["fixtures"] if f["license"] == "CC0-1.0"}
    for name in {*ROWS, "expected-output.json"} - {"history.csv"}:
        require(digest((FIXTURES / "C01" / name).read_bytes()) == hashes[name], "FIXTURE_HASH_MISMATCH")
    require(digest((FIXTURES / "C30/history.csv").read_bytes()) == cases["history_sha256"],
            "FIXTURE_HASH_MISMATCH")
    return cases, json.loads((FIXTURES / "C01/expected-output.json").read_bytes())


def inputs(root):
    template = json.loads((FIXTURES / "C04/positive.json").read_bytes())
    for name, count in ROWS.items():
        source = (FIXTURES / ("C30" if name == "history.csv" else "C01") / name).read_bytes()
        desc = {**template, "workspace_id": WS, "data_source_id": "c30-local", "batch_id": "c30-" + name,
                "row_count": count, "source_bytes": len(source), "input_digest_sha256": digest(source),
                "source_format": "zeek-conn-log" if name == "conn.log" else "csv-flow"}
        write_once(root / "input" / name, source)
        write_once(root / "input" / (name + ".json"), canonical(desc))


def commit(root, name, error=None):
    proc = subprocess.run([sys.executable, "-m", "flowweft.importers.identity_batch", "partition-commit",
                           "--workspace", WS, "--store", root / "store", "--input-root", root / "input",
                           "--source", name, "--descriptor", name + ".json"],
                          cwd=REPO, timeout=20, capture_output=True)
    result = json.loads(proc.stdout)
    if error:
        require(proc.returncode == 1 and result["status"] == "rejected" and result["error_code"] == error,
                "EXPECTED_REJECTION")
    else:
        require(proc.returncode == 0 and result["status"] in ("committed", "replayed"), "IMPORT_FAILED")
    return result


def inspect_batches(report, expected):
    """Reconcile original C01 facts against independently reproduced signed batch results."""
    original = {row["flow_id"]: row for row in expected["positive_csv"]["observations"]}
    batches = report["batches"]
    require(len(batches) == REVISION, "MISSING_BATCH")
    for batch, name in zip(batches, (n for n in ROWS if n != "invalid-mapping.csv"), strict=True):
        observed = batch["observed_result"]
        record = batch["record"]
        require(set(expected["lineage"]["required_batch_fields"]) <= observed.keys()
                and observed["workspace_id"] == WS and observed["batch_id"] == "c30-" + name
                and observed["input_digest_sha256"] == record["source_sha256"]
                and observed["received_row_count"] == ROWS[name]
                and observed["mapping_version"] == "mapping-v1" and observed["parser_version"] == "parser-v1",
                "BATCH_MISMATCH")
        if name == "reordered-duplicate.csv":
            replay = expected["reordered_duplicate_replay"]
            require(batch["coverage"]["valid_rows"] == replay["accepted_rows"]
                    and batch["coverage"]["duplicate_rows"] == replay["duplicate_rows_suppressed"],
                    "REPLAY_MISMATCH")
        if name == "invalid-row.csv":
            require(not observed["observations"] and len(observed["quarantine"]) == 1, "QUARANTINE_MISMATCH")
            rejected = observed["quarantine"][0]
            require(rejected["reason_code"] == expected["invalid_row"]["reason_code"]
                    and rejected["source_row_number"] == 1
                    and rejected["input_digest_sha256"] == record["source_sha256"], "QUARANTINE_MISMATCH")
        elif name != "history.csv":
            rows = observed["observations"]
            require(len(rows) == len(original) and {r["flow_id"] for r in rows} == original.keys()
                    and observed["duplicate_row_count"] == int(name == "reordered-duplicate.csv"), "ID_MISMATCH")
            for row in rows:
                frozen = original[row["flow_id"]]
                require(set(expected["lineage"]["required_observation_fields"]) <= row.keys()
                        and {k: row[k] for k in frozen} == frozen
                        and row["batch_id"] == record["batch_id"]
                        and row["input_digest_sha256"] == record["source_sha256"], "OBSERVATION_MISMATCH")


def provision_signer(root):
    keygen = """
        const keys = require('node:crypto').generateKeyPairSync('ed25519');
        for (const [name, key, type] of [['sign.der', keys.privateKey, 'pkcs8'], ['trust.der', keys.publicKey, 'spki']])
          require('node:fs').writeFileSync(name, key.export({format:'der', type}), {mode:0o600, flag:'wx'});
    """
    subprocess.run(["node", "-e", keygen], cwd=root, timeout=10, capture_output=True, check=True)


def token(store, scope, action):
    return store.authority.issue(WS, scope, action)


def snapshot(store):
    return store.partition_summary(token(store, "recover", "recover"))


def analyze(store, window):
    return baseline.detect(store, token(store, baseline.SCOPE, "baseline"), **window)


def verify_results(root, store, cases, expected, *, initial=False):
    state = snapshot(store)
    partitions = state["partitions"]
    ids = [p["partition_id"] for p in partitions]
    facts = query(store, token(store, "summary", "query"), "summary")
    features = extract_features(store, token(store, SCHEMA_SCOPE, "features"))
    inference = analyze(store, cases["window"])
    require(state["revision"] == state["partition_count"] == REVISION and len(set(ids)) == REVISION,
            "REVISION_MISMATCH")
    for result in (facts, features, inference):
        require(result["partition_ids"] == ids and result["revision"] == REVISION
                and result["status"] == "complete" and result["committed"] is False, "SNAPSHOT_MISMATCH")
    require(facts["kind"] == "observed-query-receipt" and facts["rows"] == [cases["observed"]]
            and facts["duplicate_rows"] == 6 and "findings" not in facts, "OBSERVED_MISMATCH")
    require(features["row_count"] == facts["unique_observations"] == 13
            and features["feature_table_sha256"] == inference["feature_table_sha256"]
            and features["feature_schema_sha256"] == inference["feature_schema_sha256"], "FEATURE_MISMATCH")
    require(inference["kind"] == "statistical-inference-receipt" and inference["finding_count"] == 1
            and inference["evaluated_count"] == cases["evaluated_count"]
            and inference["baseline_sample_count"] == cases["baseline_sample_count"], "INFERENCE_MISMATCH")
    finding = inference["findings"][0]
    lineage = inference["lineage"]["finding_sources"][finding["flow_id"]]
    require({k: finding[k] for k in cases["finding"]} == cases["finding"]
            and "not a confirmed attack" in finding["explanation"]
            and lineage["partition_id"] == ids[0] and lineage["source_row_number"] == 1
            and lineage["input_digest_sha256"] == partitions[0]["source_sha256"], "LINEAGE_MISMATCH")

    report = bundle.build_report(store, token(store, bundle.REPORT_SCOPE, "report-build"),
                                 window=cases["window"], revision=REVISION)
    require(report["derived_features"] == features and report["statistical_inference"] == inference
            and report["limitations"], "REPORT_MISMATCH")
    inspect_batches(report, expected)
    saved = root / "report.json"
    issued = int(time()) if initial else json.loads(saved.read_bytes())["body"]["issued_at"]
    signing = bundle.read_private_file(root / "sign.der", bundle.MAX_KEY)
    trusted = bundle.read_private_file(root / "trust.der", bundle.MAX_KEY)
    raw = bundle.sign_report(report, signing, issued_at=issued, expires_at=issued + 3600)
    if initial:
        write_once(saved, raw)
    require(saved.read_bytes() == raw, "REPORT_NOT_REPRODUCIBLE")
    verified = bundle.verify(raw, trusted, WS, now=int(time()))
    require(verified["status"] == "verified" and verified["reproduced"], "REPORT_NOT_VERIFIED")
    if initial:
        sink = bundle.ReportAuthority(root / "accepted", WS, trusted)
        require(sink.accept(raw)["accepted"], "REPORT_NOT_ACCEPTED")
        expect_error(cases["errors"]["report_replay"], lambda: sink.accept(raw))
        bad = json.loads(raw)
        bad["body"]["report"]["limitations"] = []
        expect_error(cases["errors"]["report_tamper"], lambda: bundle.verify(canonical(bad), trusted, WS, now=int(time())))
    return {"observed": facts["rows"][0], "partition_count": state["partition_count"],
            "feature_table_sha256": features["feature_table_sha256"], "finding_count": inference["finding_count"],
            "inference_sha256": inference["inference_sha256"], "report_sha256": verified["report_sha256"]}


def archive_files(store):
    files = {"manifest.json", "writer.lock"}
    for partition in snapshot(store)["partitions"]:
        for kind in ("source", "partition", "result"):
            files.add("blob-" + partition[kind + "_sha256"])
    require(files == {p.name for p in store.root.iterdir()}, "UNEXPECTED_FILES")
    return files


def prepare(root, store, cases, expected):
    require(not any(root.iterdir()), "NONEMPTY_TEST_DIRECTORY")
    require(shutil.which("node"), "REPORT_SIGNER_UNAVAILABLE")
    for name in ("store", "input", "grants", "accepted", "backup"):
        (root / name).mkdir(mode=0o700)
    inputs(root)
    errors = cases["errors"]
    commit(root, "invalid-mapping.csv", errors["invalid_mapping"])
    require(not any(store.root.iterdir()), "INVALID_MAPPING_PUBLISHED")
    for revision, name in enumerate(("flows.csv", "conn.log", "reordered-duplicate.csv", "invalid-row.csv"), 1):
        receipt = commit(root, name)
        require(receipt["revision"] == revision and receipt["status"] == "committed", "IMPORT_FAILED")
    summary = store.identity_summary(token(store, "recover", "recover"))
    original = expected["positive_csv"]["observations"]
    require(summary["unique_observations"] == 3 and summary["cross_batch_duplicates"] == 6
            and summary["within_batch_duplicates"] == 1
            and summary["flow_id_examples"] == sorted(row["flow_id"] for row in original), "REPLAY_MISMATCH")
    batch = "c30-invalid-row.csv"
    coverage = store.batch_coverage(token(store, batch, "coverage"), batch)
    require(coverage["source_rechecked"] and coverage["coverage"]["reason_counts"] == {errors["quarantine"]: 1},
            "QUARANTINE_MISMATCH")
    expect_error(errors["missing_history"], lambda: analyze(store, cases["window"]))
    history = commit(root, "history.csv")
    require(history["revision"] == REVISION and commit(root, "history.csv") == {**history, "status": "replayed"},
            "REPLAY_MISMATCH")
    expect_error(errors["wrong_schema"], lambda: extract_features(
        store, token(store, SCHEMA_SCOPE, "features"), schema_version=2))
    expect_error(errors["wrong_workspace"], lambda: snapshot(ParquetStore(store.root, "other", LocalAuthority())))
    provision_signer(root)
    verified = verify_results(root, store, cases, expected, initial=True)
    for name in archive_files(store):
        write_once(root / "backup" / name, (store.root / name).read_bytes())
    write_once(root / "c30.marker", MARKER)
    return verified


def isolated_writer(root):
    def checkpoint(name):
        if name == "after_partition_sync":
            os.kill(os.getpid(), signal.SIGKILL)

    store = ParquetStore(root / "store", WS, LocalAuthority(), checkpoint=checkpoint)
    desc = json.loads((root / "input/flows.csv.json").read_bytes())
    desc["batch_id"] = "c30-interrupted"
    store.commit_partition(token(store, "interrupt", "commit"), "interrupt", desc,
                           (root / "input/flows.csv").read_bytes())


def interrupt(root, store):
    before = archive_files(store)
    writer = ("import sys; from pathlib import Path; sys.path.insert(0, 'tests'); "
              "from clone_workflow import isolated_writer; isolated_writer(Path(sys.stdin.read()))")
    child = subprocess.run([sys.executable, "-B", "-c", writer], cwd=REPO, input=str(root),
                           text=True, timeout=20, capture_output=True)
    require(child.returncode == -signal.SIGKILL and not child.stdout, "INTERRUPT_FAILED")
    require((store.root / "manifest.json").read_bytes() == (root / "backup/manifest.json").read_bytes(),
            "UNPUBLISHED_REVISION_VISIBLE")
    added = {p.name for p in store.root.iterdir()} - before
    require(any((store.root / name).read_bytes().startswith(b"PAR1") for name in added), "PARTITION_NOT_STAGED")
    return {"checkpoint": "after_partition_sync", "writer_signal": "SIGKILL"}


def restore(root, store, cases):
    store.root.mkdir(mode=0o700)
    (root / "restore-grants").mkdir(mode=0o700)
    backup = root / "backup"
    info = backup.stat()
    ParquetStore(backup, WS, LocalAuthority()).check_readiness([info.st_dev, info.st_ino])
    manifest = (backup / "manifest.json").read_bytes()
    records = json.loads(manifest)["operations"].values()
    require(len(records) == REVISION, "INCOMPLETE_BACKUP")
    missing = "blob-" + next(iter(records))["partition_sha256"]
    for entry in backup.iterdir():
        if entry.name not in ("manifest.json", missing):
            write_once(store.root / entry.name, entry.read_bytes())
    # A partial directory with no manifest, then a manifest with a missing blob.
    expect_error(cases["errors"]["incomplete_restore"], lambda: snapshot(store))
    require(not (store.root / "manifest.json").exists(), "UNEXPECTED_MANIFEST")
    write_once(store.root / "manifest.json", manifest)
    expect_error(cases["errors"]["incomplete_restore"], lambda: snapshot(store))
    write_once(store.root / missing, (backup / missing).read_bytes())


def restored_partition(root, store, cases, *, damage):
    backup = root / "backup"
    manifest = json.loads((backup / "manifest.json").read_bytes())
    first, = [op for op in manifest["operations"].values() if op["revision"] == 1]
    require(first["batch_id"] == "c30-flows.csv" and first["source_sha256"] == digest(
        (FIXTURES / "C01/flows.csv").read_bytes()), "UNEXPECTED_BACKUP")
    name = "blob-" + first["partition_sha256"]
    original = bundle.read_private_file(backup / name, 1024 * 1024)
    require(digest(original) == first["partition_sha256"], "UNEXPECTED_BACKUP")
    damaged = original[:-1] + bytes([original[-1] ^ 1])
    target = store.root / name
    require(bundle.read_private_file(target, 1024 * 1024) == (original if damage else damaged),
            "UNEXPECTED_PARTITION")
    staged = store.root / "stage-00000000000000000000000000000030"
    write_once(staged, damaged if damage else original)
    os.replace(staged, target)
    if damage:
        expect_error(cases["errors"]["damaged_partition"], lambda: snapshot(store))
        expect_error(cases["errors"]["damaged_partition"], lambda: analyze(store, cases["window"]))


def execute(action, root):
    private_dir(root)
    cases, expected = load_cases()
    store = ParquetStore(root / ("restored" if action in ("restore", "damage", "repair") else "store"),
                         WS, LocalAuthority())
    if action == "prepare":
        return prepare(root, store, cases, expected)
    marker = root / "c30.marker"
    require(marker.is_file() and bundle.read_private_file(marker, 128) == MARKER, "INVALID_TEST_DIRECTORY")
    private_dir(root / "backup")
    if action == "restore":
        restore(root, store, cases)
    private_dir(store.root)
    if action == "interrupt":
        return interrupt(root, store)
    if action in ("damage", "repair"):
        restored_partition(root, store, cases, damage=action == "damage")
        if action == "damage":
            return {"error_code": cases["errors"]["damaged_partition"]}
    files = archive_files(store)
    require(files == {p.name for p in (root / "backup").iterdir()}
            and all((store.root / name).read_bytes() == (root / "backup" / name).read_bytes() for name in files),
            "RESTORED_BYTES_MISMATCH")
    return verify_results(root, store, cases, expected)


def main():
    os.umask(0o077)
    try:
        require(len(sys.argv) == 3 and sys.argv[1] in ("prepare", "interrupt", "recover", "restore", "damage", "repair"),
                "INVALID_ARGUMENTS")
        action = sys.argv[1]
        result = execute(action, Path(sys.argv[2]))
    except StorageError as exc:
        code = exc.code
    except (OSError, subprocess.SubprocessError):
        code = "LOCAL_PREREQUISITE_FAILURE"
    except (ValueError, TypeError, KeyError, IndexError, RecursionError):
        code = "INVALID_ACCEPTANCE_DATA"
    else:
        print(json.dumps({"schema_version": 1, "status": "complete", "revision": REVISION,
                          "action": action, **result}, sort_keys=True))
        return 0
    print(json.dumps({"schema_version": 1, "status": "rejected", "error_code": code}), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
