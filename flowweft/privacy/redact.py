"""C23: local, deliberately lossy privacy export of a verified C22 bundle."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import sys
from time import time
from typing import TypedDict

from flowweft.core.identity import IdentityError
from flowweft.core.normalize import RowError
from flowweft.contracts import ContractError
from flowweft.export import bundle
from flowweft.http.upload import UploadError
from flowweft.importers.schema import SchemaError
from flowweft.storage.metadata import StorageError, canonical

DOMAIN = "flowweft:privacy:v1"
KEY_BYTES = 32
MAX_OUTPUT = bundle.MAX_BUNDLE
TRANSPORTS = frozenset(("tcp", "udp", "icmp", "icmpv6", "sctp"))
COUNTERS = ("duration_ms", "orig_bytes", "resp_bytes", "orig_packets", "resp_packets")
FEATURE_COUNTERS = ("total_bytes", "total_packets")
COVERAGE = ("received_rows", "unique_rows", "duplicate_rows", "rejected_rows")


class PrivacyExport(TypedDict):
    schema_version: int
    kind: str
    workspace_token: str
    revision: int
    observed: list[dict]
    derived_features: list[dict]
    statistical_inference: list[dict]
    coverage: dict
    limitations: list[str]


class Pseudonymizer:
    """HMAC over length-safe canonical tuples; no reversible mapping is kept."""
    def __init__(self, key: bytes, workspace: str):
        if type(key) is not bytes or len(key) != KEY_BYTES:
            raise StorageError("PRIVACY_KEY_INVALID")
        if not isinstance(workspace, str) or not workspace:
            raise StorageError("PRIVACY_SCOPE_INVALID")
        self._key = key
        self._workspace = workspace

    def _token(self, kind: str, value: str) -> str:
        msg = canonical([DOMAIN, self._workspace, kind, value])
        return kind + "_" + hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def address(self, value: str) -> str:
        if not isinstance(value, str) or "%" in value:
            raise StorageError("PRIVACY_INVALID_ADDRESS")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise StorageError("PRIVACY_INVALID_ADDRESS") from None
        # Family is part of the identity: IPv4-mapped IPv6 is distinct.
        return self._token("ip", str(address.version) + ":" + address.packed.hex())

    def identity(self, kind: str, value: str) -> str:
        if kind not in ("flow", "finding") or not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise StorageError("PRIVACY_INVALID_IDENTITY")
        return self._token(kind, value)

    def scope(self) -> str:
        return self._token("workspace", "")


def _integer(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 2 * (2**53 - 1):
        raise StorageError("PRIVACY_INVALID_VALUE")
    return value


def _decimal(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 17 or any(c not in "0123456789" for c in value):
        raise StorageError("PRIVACY_INVALID_VALUE")
    number = _integer(int(value))
    if str(number) != value:
        raise StorageError("PRIVACY_INVALID_VALUE")
    return value


def _transport(value: object) -> str:
    if not isinstance(value, str) or value not in TRANSPORTS:
        raise StorageError("PRIVACY_INVALID_VALUE")
    return value


def _project(report: dict, p: Pseudonymizer) -> PrivacyExport:
    # Construct a new closed projection, never copy or recursively redact
    # arbitrary strings, source bytes, mappings, hashes, or metadata.
    observed = {}
    totals = dict.fromkeys(COVERAGE, 0)
    for batch in report["batches"]:
        for name in COVERAGE:
            totals[name] += _integer(batch["coverage"][name])
        for row in batch["observed_result"]["observations"]:
            token = p.identity("flow", row["flow_id"])
            item = {"flow_token": token, "src_token": p.address(row["src_ip"]),
                    "dst_token": p.address(row["dst_ip"]),
                    "transport": _transport(row["transport"]),
                    **{name: _integer(row[name]) for name in COUNTERS}}
            if token in observed and observed[token] != item:
                raise StorageError("PRIVACY_JOIN_CONFLICT")
            observed[token] = item
    features = {}
    for row in report["derived_features"]["rows"]:
        token = p.identity("flow", row["flow_id"])
        if token not in observed or token in features:
            raise StorageError("PRIVACY_JOIN_CONFLICT")
        if (p.address(row["src_ip"]) != observed[token]["src_token"]
                or p.address(row["dst_ip"]) != observed[token]["dst_token"]
                or _transport(row["transport"]) != observed[token]["transport"]):
            raise StorageError("PRIVACY_JOIN_CONFLICT")
        features[token] = {"flow_token": token,
                           **{name: _decimal(row[name]) for name in FEATURE_COUNTERS}}
    if set(features) != set(observed):
        raise StorageError("PRIVACY_JOIN_CONFLICT")
    findings = {}
    for row in report["statistical_inference"]["findings"]:
        token = p.identity("flow", row["flow_id"])
        finding = p.identity("finding", row["inference_id"])
        if token not in observed or finding in findings or row["kind"] != "statistical-anomaly":
            raise StorageError("PRIVACY_JOIN_CONFLICT")
        findings[finding] = {"finding_token": finding, "flow_token": token,
                             "kind": "statistical-anomaly",
                             "observed_measurement": _decimal(row["observed_measurement"])}
    return {"schema_version": 1, "kind": "pseudonymous-flow-export",
            "workspace_token": p.scope(), "revision": _integer(report["revision"]),
            "observed": [observed[k] for k in sorted(observed)],
            "derived_features": [features[k] for k in sorted(features)],
            "statistical_inference": [findings[k] for k in sorted(findings)],
            "coverage": totals,
            "limitations": [
                "Pseudonymous, not anonymous: repeated endpoints, flow links and counters can enable correlation.",
                "No source bytes, original identifiers, ports, timestamps, raw hashes or reversible mapping.",
                "Statistical anomaly is not a confirmed attack.",
                "Not a C22 signed or reproducible report; do not use this projection as acceptance evidence.",
            ]}


def export_private(raw: bytes, trusted_key: bytes, workspace: str, key: bytes, *, now: int) -> bytes:
    """Authenticate and reproduce first, then project; never emit partial output."""
    p = Pseudonymizer(key, workspace)
    bundle.verify(raw, trusted_key, workspace, now=now)
    try:
        report = json.loads(raw)["body"]["report"]
        output = canonical(_project(report, p))
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        if isinstance(error, StorageError):
            raise
        raise StorageError("PRIVACY_INVALID_REPORT") from None
    if len(output) > MAX_OUTPUT:
        raise StorageError("PRIVACY_OUTPUT_LIMIT")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--trusted-key", type=Path, required=True)
    parser.add_argument("--privacy-key", type=Path, required=True)
    args = parser.parse_args()
    try:
        if len({p.resolve() for p in (args.bundle, args.trusted_key, args.privacy_key)}) != 3:
            raise StorageError("PRIVACY_KEY_PATH_CONFLICT")
        key = bundle.read_private_file(args.privacy_key, KEY_BYTES)
        raw = bundle.read_private_file(args.bundle, bundle.MAX_BUNDLE)
        trust = bundle.read_private_file(args.trusted_key, bundle.MAX_KEY)
        output = export_private(raw, trust, args.workspace, key, now=int(time()))
        sys.stdout.buffer.write(output)
        return 0
    except (StorageError, ContractError, IdentityError, RowError, UploadError, SchemaError) as error:
        print(json.dumps({"schema_version": 1, "status": "rejected", "error_code": error.code}), file=sys.stderr)
        return 1
    except (OSError, RuntimeError):
        print('{"schema_version":1,"status":"rejected","error_code":"PRIVACY_IO_ERROR"}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('{"schema_version":1,"status":"rejected","error_code":"CANCELLED"}', file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
