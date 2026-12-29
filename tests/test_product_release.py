# SPDX-License-Identifier: Apache-2.0
"""Exercise C31 on the staged source in a disposable repository, with real engine providers."""
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((ROOT / "tests/fixtures/flowweft/C31/cases.json").read_bytes())
FILES = {"LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "flowweft-source.tar.gz",
         "flowweft-runtime.tar.gz", "provenance.json", "sbom.cdx.json"}
INTERRUPT = """
import {packageSource} from './scripts/package-source.mjs';
await packageSource({output:process.argv[1], checkpoint: phase => {
  if (phase === process.argv[2]) process.kill(process.pid, 'SIGKILL');
}});
"""


def run(cwd, *args, code=0):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "FLOWWEFT_", "PYTHONPATH"))}
    result = subprocess.run(args, cwd=cwd, text=True, capture_output=True, env=env, timeout=120)
    assert result.returncode == code, (result.returncode, result.stderr[-1200:], result.stdout[-400:])
    return result.stdout.strip()


def commit(repo):
    run(repo, "git", "commit", "-q", "-m", "Synthetic release")
    return run(repo, "git", "rev-parse", "HEAD")


@pytest.fixture
def checkout(tmp_path):
    repo = tmp_path / "checkout with spaces"
    repo.mkdir()
    run(ROOT, "git", "checkout-index", "--all", f"--prefix={repo}/")
    run(repo, "git", "init", "-q")
    run(repo, "git", "config", "user.name", "Synthetic test")
    run(repo, "git", "config", "user.email", "packing@example.invalid")
    run(repo, "git", "add", "--force", "--all")
    commit(repo)
    for tool in ("node_modules", ".venv"):
        (repo / tool).symlink_to(ROOT / tool, target_is_directory=True)
    fake_web = repo / "dist/web"
    fake_web.mkdir(parents=True)
    (fake_web / "unexpected.js").write_text("stale")
    return repo


def inspect(output, repo, expected):
    manifest = json.loads((output / "current.json").read_bytes())
    assert manifest["schema_version"] == 1 and manifest["source_commit"] == expected
    assert manifest["source_tree"] == run(repo, "git", "rev-parse", f"{expected}^{{tree}}")
    release = output / "releases" / manifest["id"]
    checks = (release / "SHA256SUMS.txt").read_bytes()
    assert manifest["id"] == sha256(checks).hexdigest()
    assert {f.name for f in release.iterdir()} == FILES | {"SHA256SUMS.txt"}
    lines = checks.decode().splitlines()
    assert len(lines) == len(FILES)
    assert set(lines) == {sha256((release / name).read_bytes()).hexdigest() + "  " + name for name in FILES}
    return release


def build(repo, output, *args, code=0):
    return run(repo, "bash", "scripts/package.sh", "--output", output, *args, code=code)


def test_reproducible_distribution_and_unpacked_flow_analysis(checkout, tmp_path):
    revision = run(checkout, "git", "rev-parse", "HEAD")
    left, right = tmp_path / "left", tmp_path / "right"
    build(checkout, left)
    first = inspect(left, checkout, revision)
    run(checkout, "node", "scripts/package-source.mjs", "--output", right)
    assert inspect(right, checkout, revision).name == first.name
    sbom = json.loads((first / "sbom.cdx.json").read_bytes())
    assert sbom["bomFormat"] == "CycloneDX"
    assert {"duckdb", "pyarrow", "react", "react-dom"} <= {c["name"] for c in sbom["components"]}
    assert revision in (first / "provenance.json").read_text()
    with tarfile.open(first / "flowweft-source.tar.gz") as source:
        files = {item.name.removeprefix("flowweft/") for item in source if item.isfile()}
        assert {"scripts/package.sh", "apps/web/index.html", "flowweft/__main__.py", "uv.lock"} <= files
        assert not any(name.startswith((".git/", "dist/", ".venv/", "node_modules/")) for name in files)
    with tarfile.open(first / "flowweft-runtime.tar.gz") as archive:
        archive.extractall(tmp_path / "installed", filter="data")
    runtime = tmp_path / "installed/flowweft"
    assert (runtime / "dist/web/index.html").is_file()
    assert not (runtime / "dist/web/unexpected.js").exists()
    for name in ("sbom.cdx.json", "THIRD_PARTY_NOTICES.md"):
        assert (runtime / name).read_bytes() == (first / name).read_bytes()
    failed, valid = tmp_path / "failed", tmp_path / "valid"
    failed.mkdir(mode=0o700)
    valid.mkdir(mode=0o700)
    cmd = [sys.executable, "-I", "tests/clone_workflow.py", "prepare"]
    report = json.loads(run(runtime, *cmd, valid))
    assert report["observed"] == CASES["observed"]
    assert report["finding_count"] == CASES["statistical_findings"]
    assert report["inference_sha256"] != report["report_sha256"]
    (runtime / "tests/fixtures/flowweft/C30/history.csv").write_text(CASES["bad_history"])
    bad = subprocess.run([*cmd, failed], cwd=runtime, capture_output=True, timeout=60)
    assert bad.returncode == 1 and not bad.stdout
    assert json.loads(bad.stderr)["error_code"] == CASES["bad_history_error"]
    assert not list(failed.iterdir())


def test_crash_quota_and_lost_ack_keep_one_complete_generation(checkout, tmp_path):
    output = tmp_path / "product"
    initial = run(checkout, "git", "rev-parse", "HEAD")
    build(checkout, output)
    previous = inspect(output, checkout, initial)
    before = (output / "current.json").read_bytes()
    with (checkout / "README.md").open("a") as text:
        text.write("\nUpdated synthetic release.\n")
    build(checkout, output, code=1)
    run(checkout, "git", "add", "README.md")
    updated = commit(checkout)
    build(checkout, output, "--max-bytes", str(CASES["quota_bytes"]), code=1)
    assert (output / "current.json").read_bytes() == before
    node = ["node", "--input-type=module", "-e", INTERRUPT, output]
    run(checkout, *node, "staged", code=-signal.SIGKILL)
    assert (output / "current.json").read_bytes() == before
    assert inspect(output, checkout, initial) == previous
    run(checkout, *node, "published", code=-signal.SIGKILL)
    next_release = inspect(output, checkout, updated)
    assert next_release != previous
    after = (output / "current.json").read_bytes()
    build(checkout, output)
    assert (output / "current.json").read_bytes() == after
    assert inspect(output, checkout, updated) == next_release
    assert set((output / "releases").iterdir()) == {previous, next_release}
    (next_release / "NOTICE").write_text("corrupted")
    build(checkout, output, code=1)
    assert (output / "current.json").read_bytes() == after
    assert (previous / "NOTICE").read_bytes() == (checkout / "NOTICE").read_bytes()


def test_unreviewed_runtime_license_cannot_ship(checkout, tmp_path):
    path = checkout / "package-lock.json"
    lock = json.loads(path.read_bytes())
    lock["packages"]["node_modules/react"]["license"] = "LicenseRef-Unreviewed"
    path.write_text(json.dumps(lock))
    run(checkout, "git", "add", path)
    commit(checkout)
    output = tmp_path / "invalid"
    build(checkout, output, code=1)
    assert not (output / "current.json").exists()


def test_refuse_contended_writer_and_shared_output(checkout, tmp_path):
    output = tmp_path / "reserved"
    output.mkdir()
    handle = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        build(checkout, output, code=1)
        assert not list(output.iterdir())
    finally:
        os.close(handle)
    unrelated = output / "existing.txt"
    unrelated.write_bytes(b"preserve")
    build(checkout, output, code=1)
    alias = tmp_path / "alias"
    alias.symlink_to(output, target_is_directory=True)
    build(checkout, alias, code=1)
    assert list(output.iterdir()) == [unrelated]
    assert unrelated.read_bytes() == b"preserve"


def test_verified_upgrade_and_older_reader_preserve_newer_data(checkout, tmp_path):
    """Two C31 archives with the same supported format, signed only by an isolated test key."""
    output = tmp_path / "product"
    build(checkout, output)
    prior = inspect(output, checkout, run(checkout, "git", "rev-parse", "HEAD"))
    with (checkout / "README.md").open("a") as text:
        text.write("\nSecond build for a compatible update.\n")
    run(checkout, "git", "add", "README.md")
    updated = commit(checkout)
    build(checkout, output)
    later = inspect(output, checkout, updated)
    proof = json.loads(run(checkout, "node", "tests/release/upgrade-recovery.mjs", prior, later))
    expected = json.loads((checkout / "tests/fixtures/flowweft/C35/cases.json").read_bytes())["acceptance"]
    assert proof == {"synthetic": True, "verified_revisions": expected["revisions"]}

    def install(directory, name):
        with tarfile.open(directory / "flowweft-runtime.tar.gz") as package:
            package.extractall(tmp_path / name, filter="data")
        return tmp_path / name / "flowweft"

    older = install(prior, "first")
    newer = install(later, "second")
    owner = tmp_path / "private-owner"
    owner.mkdir(mode=0o700)
    report = json.loads(run(older, sys.executable, "-I", "tests/clone_workflow.py", "prepare", owner))
    assert report["revision"] == 5 and report["observed"] == CASES["observed"]
    source = owner / "input"
    workspace = owner / "store"
    batch = json.loads((source / "flows.csv.json").read_bytes())
    update = (newer / "tests/fixtures/flowweft/C35/update.csv").read_bytes()
    assert sha256(update).hexdigest() == expected["update_sha256"]
    (source / "update.csv").write_bytes(update)
    batch.update(batch_id="compatible-c35", row_count=1, source_bytes=len(update),
                 input_digest_sha256=expected["update_sha256"])
    (source / "update.json").write_text(json.dumps(batch))

    def command(runtime, action, *args):
        return json.loads(run(runtime, sys.executable, "-m", "flowweft.importers.identity_batch", action,
                              "--store", workspace, "--workspace", batch["workspace_id"], *args))

    receipt = command(newer, "partition-commit", "--input-root", source,
                      "--source", "update.csv", "--descriptor", "update.json")
    assert receipt["status"] == "committed" and receipt["revision"] == 6
    snapshot = {file.name: file.read_bytes() for file in workspace.iterdir()}
    window = json.loads((older / "tests/fixtures/flowweft/C30/cases.json").read_bytes())["window"]
    for runtime in (newer, older):
        data = command(runtime, "query", "--query", "summary")
        findings = command(runtime, "baseline", "--baseline-start", window["baseline_start"],
                           "--baseline-end", window["baseline_end"], "--evaluation-end", window["evaluation_end"])
        assert data["revision"] == findings["revision"] == expected["last_workspace_revision"]
        assert data["rows"] == [expected["observed"]] and "findings" not in data
        assert findings["kind"] == "statistical-inference-receipt"
        assert findings["finding_count"] == expected["statistical_findings"]
        assert {file.name: file.read_bytes() for file in workspace.iterdir()} == snapshot
