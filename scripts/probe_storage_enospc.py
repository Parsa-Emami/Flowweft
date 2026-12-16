"""Exercise actual ENOSPC on an isolated, small, owner-controlled tmpfs.

Run only on a dedicated mount provisioned by the CI step. Never fill the host disk.
"""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError


def main() -> None:
    mount = Path(sys.argv[1]).resolve(strict=True)
    if not os.path.ismount(mount):
        raise SystemExit("Refuse to fill a non-mount directory")
    if subprocess.check_output(["findmnt", "-n", "-o", "FSTYPE", "--mountpoint", str(mount)],
                               text=True).strip() != "tmpfs":
        raise SystemExit("Refuse to fill a non-tmpfs filesystem")
    fs = os.statvfs(mount)
    if not 0 < fs.f_blocks * fs.f_frsize <= 2 * 1024 * 1024 or any(mount.iterdir()):
        raise SystemExit("Refuse to fill a nonempty or oversized filesystem")
    root = mount / "private"
    root.mkdir(mode=0o700)
    batch, result, source = synthetic_batch()
    ws = batch["workspace_id"]
    auth = LocalAuthority()
    partitioned = sys.argv[2:] == ["--parquet"]
    if sys.argv[2:] not in ([], ["--parquet"]):
        raise SystemExit("Unknown probe mode")
    if partitioned:
        from flowweft.storage.parquet import ParquetStore
        store_type = ParquetStore
    else:
        store_type = MetadataStore
    store = store_type(root, ws, auth)

    def commit(operation, descriptor, output):
        if partitioned:
            return store.commit_partition(auth.issue(ws, operation, "commit"), operation, descriptor, source)
        return store.commit(auth.issue(ws, operation, "commit"), operation, descriptor, output, source)

    first = commit("enospc-first", batch, result)
    before = (root / "manifest.json").read_bytes()
    batch["batch_id"] = result["batch_id"] = "enospc-second"
    for group in ("observations", "quarantine"):
        for row in result[group]:
            row["batch_id"] = batch["batch_id"]
    filler = mount / "filler"
    written = 0
    try:
        with filler.open("xb", buffering=0) as handle:
            while written <= 2 * 1024 * 1024:
                try:
                    n = handle.write(b"x" * fs.f_frsize)
                    if n <= 0:
                        raise RuntimeError("no write progress")
                    written += n
                except OSError as error:
                    if error.errno != errno.ENOSPC:
                        raise
                    break
            else:
                raise RuntimeError("isolated filesystem did not return ENOSPC")
        if os.statvfs(mount).f_bavail != 0:
            raise RuntimeError("isolated filesystem still has available blocks")
        try:
            commit("enospc-second", batch, result)
        except StorageError as error:
            if error.code != "STORAGE_FULL":
                raise
        else:
            raise RuntimeError("commit unexpectedly succeeded on full filesystem")
        assert (root / "manifest.json").read_bytes() == before
    finally:
        filler.unlink(missing_ok=True)
    fresh = LocalAuthority()
    reopened = store_type(root, ws, fresh)
    recovered = reopened.recover(fresh.issue(ws, "recover", "recover"))
    assert recovered["revision"] == first["revision"] == 1
    assert not list(root.glob("stage-*"))
    def retry():
        grant = fresh.issue(ws, "enospc-second", "commit")
        if partitioned:
            return reopened.commit_partition(grant, "enospc-second", batch, source)
        return reopened.commit(grant, "enospc-second", batch, result, source)
    receipt = retry()
    assert receipt["revision"] == 2
    replay = retry()
    if partitioned:
        assert reopened.partition_summary(fresh.issue(ws, "recover", "recover"))["partition_count"] == 2
        assert replay["partition_id"] == receipt["partition_id"]
    assert replay["status"] == "replayed" and replay["revision"] == 2
    print(json.dumps({"probe": "C12_REAL_ENOSPC" if partitioned else "C05_REAL_ENOSPC", "passed": True, "filesystem": "isolated-tmpfs",
                      "capacity_bytes": fs.f_blocks * fs.f_frsize, "filled_bytes": written,
                      "kernel_errno": "ENOSPC", "failed_commit": "STORAGE_FULL",
                      "prior_revision": 1, "recovered_revision": 1, "retry_revision": 2,
                      "replay_revision": 2}))


if __name__ == "__main__":
    main()
