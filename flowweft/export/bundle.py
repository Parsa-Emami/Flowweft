"""C22: bounded reproducible report bundles and independent Ed25519 acceptance.

The report includes private source bytes for offline reproduction. It is not
a redacted/public export. Only the local owner can build or accept a report.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import time
from typing import Callable

from flowweft.contracts import ContractError, validate_input
from flowweft.core.identity import IdentityError
from flowweft.core.normalize import RowError
from flowweft.core.quarantine import coverage_report
from flowweft.detectors.baseline import detect, SCOPE, _window
from flowweft.features.extract import extract_features, SCHEMA_SCOPE
from flowweft.http.upload import UploadError
from flowweft.importers.identity_batch import build_batch
from flowweft.importers.schema import SchemaError
from flowweft.jobs.worker import _binding
from flowweft.storage.metadata import (
    LocalAuthority, MetadataStore, StorageError, MANIFEST, LOCKFILE, STAGE,
    NOFOLLOW, _decode, _hash, _id, canonical, digest,
)
from flowweft.storage.parquet import ParquetStore, FORMAT, PROVIDER_VERSION

REPORT_SCOPE = "report-v1"
ACCEPTED = "accepted-report.json"
MAX_BUNDLE = 32 * 1024 * 1024
MAX_SOURCE_TOTAL = 8 * 1024 * 1024
MAX_BATCHES = 16
MAX_SOURCE_ROWS = 10_000
MAX_KEY = 256
MAX_TTL = 86400
DOMAIN = "flowweft:report-envelope:v1"
LIMITATIONS = [
    "Private source bytes and network addresses are included; do not publish this bundle.",
    "Declared source coverage is not network capture completeness.",
    "Statistical anomaly is not confirmed attack; fixed heuristic is uncalibrated.",
    "Analyst classifications are not included in this detector report.",
    "Reproduction requires the matching local engine and pinned provider versions.",
]
# The pinned Node runtime is already part of C02. No new crypto dependency,
# external network, arbitrary command, key path or caller-controlled code.
_NODE = r"""
const c = require('node:crypto');
const fs = require('node:fs');
try {
  const a = JSON.parse(fs.readFileSync(0, 'utf8'));
  const key = Buffer.from(a.key, 'hex');
  const message = Buffer.from(a.message, 'ascii');
  if (a.action === 'sign') {
    const privateKey = c.createPrivateKey({key, format:'der', type:'pkcs8'});
    if (privateKey.asymmetricKeyType !== 'ed25519' ||
        !privateKey.export({format:'der',type:'pkcs8'}).equals(key)) throw Error();
    const pub = c.createPublicKey(privateKey).export({format:'der',type:'spki'});
    process.stdout.write(JSON.stringify({public_key:pub.toString('hex'),
      signature:c.sign(null,message,privateKey).toString('hex')}));
  } else if (a.action === 'verify') {
    const publicKey = c.createPublicKey({key, format:'der',type:'spki'});
    if (publicKey.asymmetricKeyType !== 'ed25519' ||
        !publicKey.export({format:'der',type:'spki'}).equals(key)) throw Error();
    process.stdout.write(JSON.stringify({valid:c.verify(null,message,publicKey,Buffer.from(a.signature,'hex'))}));
  } else throw Error();
} catch { process.exitCode=1; }
"""


def _crypto(action: str, key: bytes, message: str, signature: str = "") -> dict:
    if type(key) is not bytes or not 1 <= len(key) <= MAX_KEY:
        raise StorageError("REPORT_SIGNER_INVALID")
    try:
        proc = subprocess.run(["node", "-e", _NODE], input=canonical({
            "action": action, "key": key.hex(), "message": message, "signature": signature,
        }), capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise StorageError("REPORT_SIGNER_UNAVAILABLE") from None
    if proc.returncode or len(proc.stdout) > 2048:
        raise StorageError("REPORT_SIGNER_INVALID")
    try:
        return json.loads(proc.stdout)
    except (ValueError, UnicodeError):
        raise StorageError("REPORT_SIGNER_INVALID") from None


def read_private_file(path: Path, limit: int) -> bytes:
    directory = fd = None
    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW)
        MetadataStore._private(directory, directory=True)
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=directory)
        MetadataStore._private(fd)
        size = os.fstat(fd).st_size
        if not 1 <= size <= limit:
            raise StorageError("REPORT_INPUT_LIMIT")
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(limit + 1)
        if len(data) != size:
            raise StorageError("REPORT_INPUT_LIMIT")
        return data
    except OSError:
        raise StorageError("REPORT_EVIDENCE_MISSING") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


def _build(store: ParquetStore, window: dict, revision: int | None = None) -> dict:
    if not isinstance(window, dict) or set(window) != {"baseline_start", "baseline_end", "evaluation_end"}:
        raise StorageError("BASELINE_INVALID_WINDOW")
    _window(window['baseline_start'], window['baseline_end'], window['evaluation_end'])
    with store._locked() as fd:
        if MANIFEST not in os.listdir(fd):
            raise StorageError("REPORT_EVIDENCE_MISSING")
        state = store._manifest(fd)
        if not state["operations"]:
            raise StorageError("REPORT_EVIDENCE_MISSING")
        if revision is not None and state["revision"] != revision:
            raise StorageError("API_STALE_REVISION")
        records = sorted(state["operations"].items(), key=lambda p: p[1]["revision"])
        if (len(records) > MAX_BATCHES or sum(r["source_size"] for _, r in records) > MAX_SOURCE_TOTAL):
            raise StorageError("REPORT_INPUT_LIMIT")
        batches = []
        total_rows = 0
        for operation, record in records:
            if "partition_sha256" not in record:
                raise StorageError("QUERY_LEGACY_PARTITIONS")
            envelope = _decode(store._read(fd, "blob-" + record["result_sha256"], record["result_size"]))
            descriptor = envelope["descriptor"]
            total_rows += descriptor["row_count"]
            if total_rows > MAX_SOURCE_ROWS:
                raise StorageError("REPORT_INPUT_LIMIT")
            raw = store._read(fd, "blob-" + record["source_sha256"], record["source_size"])
            try:
                rebuilt = build_batch(raw, descriptor)
                if canonical(rebuilt) != canonical(envelope["result"]):
                    raise StorageError("SOURCE_RESULT_MISMATCH")
                coverage = coverage_report(rebuilt, descriptor)
            except (ContractError, IdentityError, RowError, UploadError, SchemaError) as error:
                raise StorageError(error.code) from None
            batches.append({"operation_id": operation, "record": record,
                            "descriptor": descriptor, "source_base64": base64.b64encode(raw).decode("ascii"),
                            "observed_result": rebuilt, "coverage": coverage})
        snapshot = state["revision"]
    features = extract_features(store, store.authority.issue(store.workspace, SCHEMA_SCOPE, "features"))
    inference = detect(store, store.authority.issue(store.workspace, SCOPE, "baseline"), **window)
    ids = [b["record"]["partition_sha256"] for b in batches]
    if (features["revision"] != snapshot or inference["revision"] != snapshot
            or features["partition_ids"] != ids or inference["partition_ids"] != ids
            or inference["feature_table_sha256"] != features["feature_table_sha256"]
            or inference["feature_schema_sha256"] != features["feature_schema_sha256"]):
        raise StorageError("API_STALE_REVISION")
    report = {"schema_version": 1, "kind": "reproducible-flow-report",
              "workspace_id": store.workspace, "revision": snapshot, "window": window,
              "partition_format": FORMAT, "parquet_provider_version": PROVIDER_VERSION,
              "batches": batches, "derived_features": features, "statistical_inference": inference,
              "limitations": list(LIMITATIONS)}
    if len(canonical(report)) > MAX_BUNDLE - 4096:
        raise StorageError("REPORT_OUTPUT_LIMIT")
    return report


def build_report(store: ParquetStore, token: str | None, *, window: dict,
                 revision: int | None = None) -> dict:
    store.authority.consume(token, store.workspace, REPORT_SCOPE, "report-build")
    if revision is not None and (type(revision) is not int or revision < 1):
        raise StorageError("API_STALE_REVISION")
    return _build(store, window, revision)


def _message(body: dict) -> str:
    return DOMAIN + ":" + digest(canonical(body))


def sign_report(report: dict, private_key: bytes, *, issued_at: int, expires_at: int) -> bytes:
    if (type(issued_at) is not int or type(expires_at) is not int or issued_at < 0
            or not 0 < expires_at - issued_at <= MAX_TTL):
        raise StorageError("REPORT_INVALID_TIME")
    body = {"schema_version": 1, "kind": "signed-flow-report", "algorithm": "Ed25519",
            "issued_at": issued_at, "expires_at": expires_at, "report": report,
            "report_sha256": digest(canonical(report))}
    # The public-key fingerprint is part of the signed body. The first call
    # obtains the canonical public key from the private key, never from input.
    pub = _crypto("sign", private_key, DOMAIN + ":key")["public_key"]
    body["signer_sha256"] = digest(bytes.fromhex(pub))
    sig = _crypto("sign", private_key, _message(body))["signature"]
    raw = canonical({"body": body, "signature": sig})
    if len(raw) > MAX_BUNDLE:
        raise StorageError("REPORT_OUTPUT_LIMIT")
    return raw


def _authenticate(raw: bytes, trusted_key: bytes, workspace: str, *, now: int | None) -> dict:
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BUNDLE:
        raise StorageError("REPORT_INPUT_LIMIT")
    try:
        envelope = _decode(raw)
    except StorageError:
        raise StorageError("REPORT_INVALID_ENVELOPE") from None
    if (not isinstance(envelope, dict) or set(envelope) != {"body", "signature"}
            or not isinstance(envelope["body"], dict)
            or not isinstance(envelope["signature"], str)
            or len(envelope["signature"]) != 128
            or any(c not in "0123456789abcdef" for c in envelope["signature"])):
        raise StorageError("REPORT_INVALID_ENVELOPE")
    body = envelope["body"]
    if (set(body) != {"schema_version", "kind", "algorithm", "issued_at", "expires_at",
                      "report", "report_sha256", "signer_sha256"}
            or type(body["schema_version"]) is not int or body["schema_version"] != 1
            or body["kind"] != "signed-flow-report" or body["algorithm"] != "Ed25519"
            or not _hash(body["report_sha256"]) or not _hash(body["signer_sha256"])):
        raise StorageError("REPORT_INVALID_ENVELOPE")
    if type(trusted_key) is not bytes or not 1 <= len(trusted_key) <= MAX_KEY:
        raise StorageError("REPORT_SIGNER_INVALID")
    if body["signer_sha256"] != digest(trusted_key):
        raise StorageError("REPORT_UNTRUSTED_SIGNER")
    if digest(canonical(body["report"])) != body["report_sha256"]:
        raise StorageError("REPORT_HASH_MISMATCH")
    if not _crypto("verify", trusted_key, _message(body), envelope["signature"]).get("valid"):
        raise StorageError("REPORT_SIGNATURE_INVALID")
    issued, expires = body["issued_at"], body["expires_at"]
    if type(issued) is not int or type(expires) is not int or issued < 0 or not 0 < expires-issued <= MAX_TTL:
        raise StorageError("REPORT_INVALID_TIME")
    if now is not None and (type(now) is not int or not issued <= now < expires):
        raise StorageError("REPORT_EXPIRED_OR_FUTURE")
    report = body["report"]
    if (not isinstance(report, dict) or set(report) != {"schema_version", "kind", "workspace_id", "revision",
            "window", "partition_format", "parquet_provider_version", "batches", "derived_features",
            "statistical_inference", "limitations"} or type(report["schema_version"]) is not int
            or report["schema_version"] != 1 or report["kind"] != "reproducible-flow-report"
            or not _id(report["workspace_id"]) or type(report["revision"]) is not int
            or not 1 <= report["revision"] <= MAX_BATCHES):
        raise StorageError("REPORT_EVIDENCE_MISSING")
    if report["workspace_id"] != workspace:
        raise StorageError("ACCESS_DENIED")
    return body


def _reproduce(report: dict):
    batches = report["batches"]
    if not isinstance(batches, list) or len(batches) != report["revision"]:
        raise StorageError("REPORT_EVIDENCE_MISSING")
    if report["partition_format"] != FORMAT or report["parquet_provider_version"] != PROVIDER_VERSION:
        raise StorageError("REPORT_VERSION_UNSUPPORTED")
    total = rows = 0
    # Authenticate first, then rebuild from the enclosed source bytes using
    # the real parser, Parquet provider, feature and detector implementation.
    with TemporaryDirectory(prefix="flowweft-report-") as root:
        auth = LocalAuthority()
        store = ParquetStore(Path(root), report["workspace_id"], auth)
        for revision, batch in enumerate(batches, 1):
            if (not isinstance(batch, dict) or set(batch) != {"operation_id", "record", "descriptor",
                    "source_base64", "observed_result", "coverage"} or not _id(batch["operation_id"])
                    or not isinstance(batch["record"], dict) or batch["record"].get("revision") != revision
                    or not isinstance(batch["source_base64"], str)
                    or len(batch["source_base64"]) > 4 * ((MAX_SOURCE_TOTAL + 2)//3)):
                raise StorageError("REPORT_EVIDENCE_MISSING")
            try:
                raw = base64.b64decode(batch["source_base64"], validate=True)
                descriptor = validate_input(batch["descriptor"])
            except (ValueError, binascii.Error, ContractError):
                raise StorageError("REPORT_EVIDENCE_INVALID") from None
            total += len(raw)
            rows += descriptor["row_count"]
            if total > MAX_SOURCE_TOTAL or rows > MAX_SOURCE_ROWS:
                raise StorageError("REPORT_INPUT_LIMIT")
            op = batch["operation_id"]
            store.commit_partition(auth.issue(store.workspace, op, "commit"), op, descriptor, raw)
        rebuilt = _build(store, report["window"], report["revision"])
        if canonical(rebuilt) != canonical(report):
            raise StorageError("REPORT_REPRODUCTION_MISMATCH")


def verify(raw: bytes, trusted_key: bytes, workspace: str, *, now: int) -> dict:
    body = _authenticate(raw, trusted_key, workspace, now=now)
    _reproduce(body["report"])
    return {"schema_version": 1, "kind": "report-verification", "status": "verified",
            "workspace_id": workspace, "revision": body["report"]["revision"],
            "report_sha256": body["report_sha256"], "signer_sha256": body["signer_sha256"],
            "reproduced": True, "accepted": False}


class ReportAuthority:
    """One private accepted report stream per workspace and pinned signer."""
    def __init__(self, root: Path, workspace: str, trusted_key: bytes, *,
                 clock: Callable[[], float] = time, checkpoint: Callable[[str], None] = lambda _: None):
        self.root = Path(root)
        self.workspace = workspace
        self.key = trusted_key
        self.clock = clock
        self.checkpoint = checkpoint
        self.port = MetadataStore(self.root, workspace, LocalAuthority())

    def accept(self, raw: bytes) -> dict:
        binding = _binding(self.root)
        result = verify(raw, self.key, self.workspace, now=int(self.clock()))
        with self.port._locked() as fd:
            info = os.fstat(fd)
            if [info.st_dev, info.st_ino] != binding:
                raise StorageError("UNSAFE_STORAGE_PATH")
            names = set(os.listdir(fd))
            if any(n not in (LOCKFILE, ACCEPTED) and not STAGE.fullmatch(n) for n in names):
                raise StorageError("UNSAFE_STORAGE_PATH")
            if ACCEPTED in names:
                # The previous report may now be expired; it remains the
                # accepted high-water mark and must still authenticate.
                previous = _authenticate(self.port._read(fd, ACCEPTED, MAX_BUNDLE),
                                         self.key, self.workspace, now=None)
                if result["revision"] <= previous["report"]["revision"]:
                    raise StorageError("REPORT_STALE_OR_REPLAYED")
                incoming = _authenticate(raw, self.key, self.workspace, now=int(self.clock()))
                prior = previous["report"]["batches"]
                if not isinstance(prior, list) or len(prior) != previous["report"]["revision"]:
                    raise StorageError("REPORT_EVIDENCE_MISSING")
                if canonical(incoming["report"]["batches"][:len(prior)]) != canonical(prior):
                    raise StorageError("REPORT_HISTORY_CONFLICT")
            else:
                _authenticate(raw, self.key, self.workspace, now=int(self.clock()))
            stages = [n for n in names if STAGE.fullmatch(n)]
            for name in stages:
                item = os.open(name, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=fd)
                try:
                    self.port._private(item)
                finally:
                    os.close(item)
            for name in stages:
                os.unlink(name, dir_fd=fd)
            stage = self.port._stage(fd, raw)
            self.checkpoint("before_report_replace")
            os.replace(stage, ACCEPTED, src_dir_fd=fd, dst_dir_fd=fd)
            self.checkpoint("after_report_replace")
            os.fsync(fd)
            self.checkpoint("after_report_sync")
        return {**result, "kind": "report-acceptance", "status": "accepted", "accepted": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "verify", "accept"))
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--store", type=Path)
    parser.add_argument("--private-key", type=Path)
    parser.add_argument("--trusted-key", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--accepted-root", type=Path)
    parser.add_argument("--revision", type=int)
    parser.add_argument("--baseline-start")
    parser.add_argument("--baseline-end")
    parser.add_argument("--evaluation-end")
    parser.add_argument("--issued-at", type=int)
    parser.add_argument("--expires-at", type=int)
    args = parser.parse_args()
    try:
        if args.action == "build":
            if any(v is None for v in (args.store, args.private_key, args.revision,
                    args.baseline_start, args.baseline_end, args.evaluation_end,
                    args.issued_at, args.expires_at)):
                raise StorageError("REPORT_EVIDENCE_MISSING")
            auth = LocalAuthority()
            store = ParquetStore(args.store, args.workspace, auth)
            report = build_report(store, auth.issue(args.workspace, REPORT_SCOPE, "report-build"),
                                  revision=args.revision, window={"baseline_start": args.baseline_start,
                                      "baseline_end": args.baseline_end, "evaluation_end": args.evaluation_end})
            raw = sign_report(report, read_private_file(args.private_key, MAX_KEY),
                              issued_at=args.issued_at, expires_at=args.expires_at)
            sys.stdout.buffer.write(raw)
        else:
            if args.bundle is None or args.trusted_key is None:
                raise StorageError("REPORT_EVIDENCE_MISSING")
            raw = read_private_file(args.bundle, MAX_BUNDLE)
            key = read_private_file(args.trusted_key, MAX_KEY)
            if args.action == "accept":
                if args.accepted_root is None:
                    raise StorageError("REPORT_EVIDENCE_MISSING")
                root = args.accepted_root.resolve()
                for path in (args.bundle, args.trusted_key):
                    if root == path.resolve() or root in path.resolve().parents:
                        raise StorageError("UNSAFE_STORAGE_PATH")
                receipt = ReportAuthority(args.accepted_root, args.workspace, key).accept(raw)
            else:
                receipt = verify(raw, key, args.workspace, now=int(time()))
            print(json.dumps(receipt, sort_keys=True))
        return 0
    except (StorageError, ContractError, IdentityError, RowError, UploadError, SchemaError) as error:
        print(json.dumps({"schema_version": 1, "status": "rejected", "error_code": error.code}), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('{"schema_version":1,"status":"rejected","error_code":"CANCELLED"}', file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
