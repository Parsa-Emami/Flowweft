"""Opt-in owner-authorized synthetic C05 browser write.

Only the trusted local OS owner can mint a grant. HTTP has no grant issuer,
arbitrary source, directory, workspace, operation, or result selector.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time

from flowweft.storage.demo import synthetic_batch
from flowweft.storage.metadata import LocalAuthority, MetadataStore, StorageError

GRANT = "browser-demo-grant.json"
OPERATION = "op-c05-synthetic"
WORKSPACE = "ws-c04-synthetic"
TTL = 120
TOKEN = re.compile(r"[0-9a-f]{64}\Z")
FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC


@contextmanager
def private_dir(path: Path):
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | FLAGS)
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise StorageError("UNSAFE_STORAGE_PATH")
        yield fd, info
    except OSError:
        raise StorageError("IDENTITY_UNAVAILABLE") from None
    finally:
        if fd is not None:
            os.close(fd)


def _lock_grants(directory: int) -> None:
    # Never block the engine event loop on a competing owner process.
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise StorageError("STORAGE_BUSY") from None


def _store_binding(root: Path) -> list[int]:
    with private_dir(root) as (_, info):
        return [info.st_dev, info.st_ino]


def issue(root: Path, grants: Path, *, clock=time.time) -> str:
    binding = _store_binding(root)
    token = secrets.token_hex(32)
    record = {
        "schema_version": 1, "workspace_id": WORKSPACE, "operation_id": OPERATION,
        "action": "commit", "store_binding": binding, "expires": int(clock()) + TTL,
        "sha256": hashlib.sha256(token.encode("ascii")).hexdigest(),
    }
    with private_dir(grants) as (directory, info):
        if [info.st_dev, info.st_ino] == binding:
            raise StorageError("UNSAFE_STORAGE_PATH")
        _lock_grants(directory)
        try:
            # Existing grant must be explicitly revoked before minting another.
            fd = os.open(GRANT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FLAGS,
                         0o600, dir_fd=directory)
        except FileExistsError:
            raise StorageError("GRANT_ALREADY_EXISTS") from None
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(json.dumps(record, sort_keys=True).encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(directory)
        except OSError:
            os.unlink(GRANT, dir_fd=directory)
            raise
    return token


def revoke(grants: Path) -> None:
    with private_dir(grants) as (directory, _):
        _lock_grants(directory)
        try:
            os.unlink(GRANT, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.fsync(directory)


def consume(root: Path, grants: Path, token: object, *, clock=time.time) -> None:
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise StorageError("ACCESS_DENIED")
    binding = _store_binding(root)
    with private_dir(grants) as (directory, info):
        if [info.st_dev, info.st_ino] == binding:
            raise StorageError("UNSAFE_STORAGE_PATH")
        _lock_grants(directory)
        try:
            fd = os.open(GRANT, os.O_RDONLY | os.O_NONBLOCK | FLAGS, dir_fd=directory)
        except FileNotFoundError:
            raise StorageError("ACCESS_DENIED") from None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1 or not 1 <= info.st_size <= 1024):
                raise StorageError("ACCESS_DENIED")
            with os.fdopen(os.dup(fd), "rb") as stream:
                raw = stream.read(1025)
            try:
                record = json.loads(raw)
            except (ValueError, UnicodeError):
                raise StorageError("ACCESS_DENIED") from None
            if (not isinstance(record, dict) or set(record) != {
                    "schema_version", "workspace_id", "operation_id", "action",
                    "store_binding", "expires", "sha256"}
                    or type(record["schema_version"]) is not int or record["schema_version"] != 1
                    or record["workspace_id"] != WORKSPACE or record["operation_id"] != OPERATION
                    or record["action"] != "commit" or record["store_binding"] != binding
                    or type(record["expires"]) is not int or not 0 < record["expires"] - clock() <= TTL
                    or not isinstance(record["sha256"], str) or not TOKEN.fullmatch(record["sha256"])
                    or not hmac.compare_digest(record["sha256"], hashlib.sha256(token.encode("ascii")).hexdigest())):
                raise StorageError("ACCESS_DENIED")
            # Durable consumption precedes any store write. Restart cannot reuse it.
            os.unlink(GRANT, dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(fd)


def commit_demo(root: Path, grants: Path, token: object) -> dict:
    consume(root, grants, token)
    descriptor, result, source = synthetic_batch()
    if descriptor["workspace_id"] != WORKSPACE:
        raise StorageError("INVALID_CONTRACT")
    authority = LocalAuthority()
    store = MetadataStore(root, WORKSPACE, authority)
    return store.commit(authority.issue(WORKSPACE, OPERATION, "commit"), OPERATION,
                        descriptor, result, source)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("grant", "revoke"))
    parser.add_argument("--store", type=Path, required=True)
    parser.add_argument("--grants", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "grant":
            # Only the owner's terminal receives the secret; never include it in receipts.
            print(issue(args.store, args.grants))
        else:
            revoke(args.grants)
            print("revoked")
        return 0
    except StorageError as error:
        print(error.code, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
