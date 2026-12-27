# SPDX-License-Identifier: Apache-2.0
"""C30 acceptance boundaries and cross-process proof on a disposable synthetic store."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

import clone_workflow as workflow

ROOT = Path(__file__).resolve().parents[1]


def drive(root, action, *, error=None):
    result = subprocess.run([sys.executable, "tests/clone_workflow.py", action, root],
                            cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert str(root) not in result.stderr + result.stdout
    if error:
        assert result.returncode == 1 and not result.stdout
        assert json.loads(result.stderr) == {"schema_version": 1, "status": "rejected", "error_code": error}
        return
    assert result.returncode == 0, result.stderr
    assert not result.stderr and len(result.stdout) < 768
    public = json.loads(result.stdout)
    assert public.pop("action") == action and public.pop("status") == "complete"
    assert public.pop("revision") == 5 and public.pop("schema_version") == 1
    return public


def test_reference_commit_crash_replay_restore_and_repair(tmp_path, monkeypatch):
    cases, expected = workflow.load_cases()
    prepared = drive(tmp_path, "prepare")
    assert set(prepared) == {"partition_count", "observed", "finding_count", "feature_table_sha256",
                             "inference_sha256", "report_sha256"}
    assert prepared["observed"] == cases["observed"] and prepared["finding_count"] == 1
    original = tmp_path / "store"
    manifest = (original / "manifest.json").read_bytes()
    signed = (tmp_path / "report.json").read_bytes()
    assert (tmp_path / "accepted/accepted-report.json").read_bytes() == signed
    assert not (tmp_path / "sign.der").stat().st_mode & 0o077
    assert prepared["report_sha256"] == json.loads(signed)["body"]["report_sha256"]
    assert drive(tmp_path, "interrupt") == {"writer_signal": "SIGKILL", "checkpoint": "after_partition_sync"}
    assert (original / "manifest.json").read_bytes() == manifest
    assert drive(tmp_path, "recover") == prepared
    assert drive(tmp_path, "restore") == prepared
    restored = tmp_path / "restored"
    assert (restored / "manifest.json").read_bytes() == manifest
    assert not (original / "manifest.json").samefile(restored / "manifest.json")
    assert drive(tmp_path, "damage") == {"error_code": "STORAGE_CORRUPT"}
    assert (original / "manifest.json").read_bytes() == manifest
    assert drive(tmp_path, "repair") == prepared
    assert (tmp_path / "report.json").read_bytes() == signed
    assert {p.name: p.read_bytes() for p in restored.iterdir()} == {p.name: p.read_bytes() for p in original.iterdir()}
    for name in ("grants", "restore-grants"):
        assert not list((tmp_path / name).iterdir())
    store = workflow.ParquetStore(restored, workflow.WS, workflow.LocalAuthority())
    monkeypatch.setitem(sys.modules, "duckdb", None)
    with pytest.raises(workflow.StorageError, match="QUERY_PROVIDER_UNAVAILABLE"):
        workflow.verify_results(tmp_path, store, cases, expected)


@pytest.mark.parametrize("name", ["C01/conn.log", "C30/history.csv"])
def test_reference_rejects_changed_source_before_publication(tmp_path, name, monkeypatch):
    for source in ("C01", "C30"):
        shutil.copytree(workflow.FIXTURES / source, tmp_path / source)
    (tmp_path / name).write_bytes(b"invalid fixture\n")
    monkeypatch.setattr(workflow, "FIXTURES", tmp_path)
    with pytest.raises(workflow.StorageError, match="FIXTURE_HASH_MISMATCH"):
        workflow.load_cases()


def test_missing_signer_fails_before_initialization(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", "")
    drive(tmp_path, "prepare", error="REPORT_SIGNER_UNAVAILABLE")
    assert not list(tmp_path.iterdir())


def test_refuses_nonempty_shared_and_linked_directories(tmp_path):
    occupied = tmp_path / "existing"
    occupied.mkdir(mode=0o700)
    sentinel = occupied / "owner-file"
    sentinel.write_bytes(b"untouched")
    drive(occupied, "prepare", error="NONEMPTY_TEST_DIRECTORY")
    linked = tmp_path / "link"
    linked.symlink_to(occupied, target_is_directory=True)
    drive(linked, "prepare", error="INVALID_TEST_DIRECTORY")
    occupied.chmod(0o755)
    drive(occupied, "prepare", error="INVALID_TEST_DIRECTORY")
    assert list(occupied.iterdir()) == [sentinel] and sentinel.read_bytes() == b"untouched"


def test_unprepared_damage_is_rejected_without_changing_anything(tmp_path):
    target = tmp_path / "restored"
    target.mkdir(mode=0o700)
    drive(tmp_path, "damage", error="INVALID_TEST_DIRECTORY")
    assert not list(target.iterdir())
