"""C16: explainable, time-separated robust upper-tail byte-volume baseline."""
from __future__ import annotations

from datetime import datetime
from fractions import Fraction
import re
from statistics import median
from threading import Event
from time import monotonic
from typing import TypedDict

from flowweft.analytics import query as analytics
from flowweft.features.extract import extract_features, SCHEMA_SCOPE
from flowweft.core.lineage import bind_features
from flowweft.storage.metadata import StorageError, canonical, digest
from flowweft.storage.parquet import ParquetStore

DETECTOR_ID = "flowweft-byte-volume-mad"
VERSION = 1
SCOPE = DETECTOR_ID + ".v1"
MIN_SAMPLES = 5
MAX_FINDINGS = 1000
MAX_WINDOW_MS = 31 * 24 * 3600 * 1000
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\Z")
COUNTER = re.compile(r"(?:0|[1-9][0-9]{0,16})\Z")


class Finding(TypedDict):
    inference_id: str
    kind: str
    flow_id: str
    event_time_utc: str
    transport: str
    metric: str
    observed_measurement: str
    threshold: dict
    baseline: dict
    score: dict
    explanation: str


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise StorageError("BASELINE_INVALID_WINDOW")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        raise StorageError("BASELINE_INVALID_WINDOW") from None


def _window(start: str, end: str, evaluation_end: str) -> dict:
    a, b, c = map(_timestamp, (start, end, evaluation_end))
    if not a < b < c or any((y-x).total_seconds()*1000 > MAX_WINDOW_MS
                             for x, y in ((a, b), (b, c))):
        raise StorageError("BASELINE_INVALID_WINDOW")
    return {"baseline_start": start, "baseline_end": end,
            "evaluation_start": end, "evaluation_end": evaluation_end,
            "interval": "start-inclusive/end-exclusive"}


def _rational(value: Fraction) -> dict:
    return {"numerator": str(value.numerator), "denominator": str(value.denominator)}


def _measurement(row: dict) -> int:
    value = row.get("total_bytes")
    if not isinstance(value, str) or not COUNTER.fullmatch(value):
        raise StorageError("BASELINE_INVALID_FEATURE")
    number = int(value)
    if number > 2 * (2**53 - 1):
        raise StorageError("BASELINE_INVALID_FEATURE")
    return number


def detect(store: ParquetStore, token: str | None, *, baseline_start: str,
           baseline_end: str, evaluation_end: str, detector_version: int = VERSION,
           timeout_ms: int = analytics.MAX_TIMEOUT_MS,
           cancelled: Event | None = None) -> dict:
    """Only the local owner can evaluate a committed immutable snapshot.

    Baseline [start,end) and evaluation [end,evaluation_end) never overlap.
    The versioned policy is fixed: per-transport median + 3*max(MAD, 1 byte),
    at least five historical observations, strict greater-than comparison.
    No attack classification or calibration claim is implied.
    """
    if type(detector_version) is not int or detector_version != VERSION:
        raise StorageError("DETECTOR_VERSION_UNSUPPORTED")
    store.authority.consume(token, store.workspace, SCOPE, "baseline")
    window = _window(baseline_start, baseline_end, evaluation_end)
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= analytics.MAX_TIMEOUT_MS:
        raise StorageError("QUERY_INPUT_LIMIT")
    budget = analytics.QueryBudget(monotonic() + timeout_ms / 1000, cancelled or Event())
    budget.check()
    # Trusted in-process delegation occurs only after the detector grant is consumed.
    capture: dict = {}
    features = extract_features(
        store, store.authority.issue(store.workspace, SCHEMA_SCOPE, "features"),
        timeout_ms=timeout_ms, cancelled=budget.cancelled, _lineage=capture,
    )
    binding = bind_features(features, capture, store.workspace, check=budget.check)
    binding_hash = digest(canonical(binding))
    policy = {"detector_id": DETECTOR_ID, "detector_version": VERSION, "metric": "total_bytes",
              "grouping": "transport", "center": "median", "deviation": "MAD",
              "multiplier": 3, "scale_floor_bytes": 1, "minimum_samples": MIN_SAMPLES,
              "comparison": "strict-greater-than", "window": "adjacent-half-open"}
    policy_hash = digest(canonical(policy))
    budget.check()
    groups: dict[str, list[int]] = {}
    evaluation = []
    excluded = 0
    for row in features["rows"]:
        budget.check()
        ts = row["event_time_utc"]
        _timestamp(ts)
        if baseline_start <= ts < baseline_end:
            groups.setdefault(row["transport"], []).append(_measurement(row))
        elif baseline_end <= ts < evaluation_end:
            evaluation.append(row)
        else:
            excluded += 1
    if not evaluation:
        raise StorageError("BASELINE_NO_EVALUATION")
    models = {}
    for transport, samples in sorted(groups.items()):
        budget.check()
        if len(samples) < MIN_SAMPLES:
            continue
        center = median([Fraction(n) for n in samples])
        mad = median([abs(Fraction(n) - center) for n in samples])
        scale = max(mad, Fraction(1))
        models[transport] = (center, mad, scale, center + 3 * scale, len(samples))
    if not models or not any(row["transport"] in models for row in evaluation):
        raise StorageError("BASELINE_INSUFFICIENT_HISTORY")
    findings: list[Finding] = []
    skipped: dict[str, int] = {}
    evaluated = 0
    for row in sorted(evaluation, key=lambda value: (value["event_time_utc"], value["flow_id"])):
        budget.check()
        transport = row["transport"]
        if transport not in models:
            skipped[transport] = skipped.get(transport, 0) + 1
            continue
        evaluated += 1
        center, mad, scale, threshold, count = models[transport]
        measured = _measurement(row)
        if measured <= threshold:
            continue
        baseline = {**window, "sample_count": count, "transport": transport,
                    "median": _rational(center), "mad": _rational(mad),
                    "scale": _rational(scale), "multiplier": 3, "scale_floor_bytes": 1}
        finding = {
            "kind": "statistical-anomaly", "flow_id": row["flow_id"],
            "event_time_utc": row["event_time_utc"], "transport": transport,
            "metric": "total_bytes", "observed_measurement": str(measured),
            "threshold": _rational(threshold), "baseline": baseline,
            "score": _rational((Fraction(measured) - center) / scale),
            "explanation": "Observed total bytes exceed the historical transport-specific median plus three robust scale units; this is not a confirmed attack.",
        }
        # Bind every inference to exact schema, source snapshot, detector and window.
        identity = digest(canonical({"detector_id": DETECTOR_ID, "version": VERSION,
                                     "workspace_id": store.workspace,
                                     "feature_schema_sha256": features["feature_schema_sha256"],
                                     "feature_table_sha256": features["feature_table_sha256"],
                                     "partition_ids": features["partition_ids"],
                                     "source_binding_sha256": binding_hash,
                                     "detector_policy_sha256": policy_hash,
                                     "finding": finding}))
        if len(findings) >= MAX_FINDINGS:
            raise StorageError("BASELINE_OUTPUT_LIMIT")
        findings.append({"inference_id": identity, **finding})
    budget.check()
    receipt = {
        "schema_version": 1, "kind": "statistical-inference-receipt",
        "detector_id": DETECTOR_ID, "detector_version": VERSION,
        "workspace_id": store.workspace, "revision": features["revision"],
        "partition_ids": features["partition_ids"],
        "feature_schema_sha256": features["feature_schema_sha256"],
        "feature_table_sha256": features["feature_table_sha256"],
        "lineage": {"schema_version": 1, "source_binding_sha256": binding_hash,
                    "detector_policy_sha256": policy_hash, "detector_policy": policy,
                    "partitions": binding["partitions"],
                    "finding_sources": {f["flow_id"]: binding["observations"][f["flow_id"]] for f in findings}},
        "window": window, "minimum_samples": MIN_SAMPLES,
        "baseline_sample_count": sum(map(len, groups.values())),
        "evaluated_count": evaluated, "skipped_insufficient_history": skipped,
        "excluded_outside_windows": excluded,
        "finding_count": len(findings), "findings": findings,
        "status": "partial" if skipped else "complete",
        "committed": False,
    }
    receipt["inference_sha256"] = digest(canonical(receipt))
    budget.check()
    return receipt
