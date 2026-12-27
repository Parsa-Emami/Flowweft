"""Evaluate the existing byte-volume baseline against a private, held-out reference on stdin."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import timedelta
import json
from math import ceil
from pathlib import Path
import sys
from threading import Event
from time import monotonic
from typing import TypedDict

from flowweft.analytics.query import MAX_TIMEOUT_MS, QueryBudget
from flowweft.detectors import baseline
from flowweft.features.extract import SCHEMA_SCOPE, extract_features
from flowweft.storage.metadata import (
    LocalAuthority, StorageError, _hash, _id, _pairs, canonical, digest,
)
from flowweft.storage.parquet import ParquetStore

MAX_ROWS = 10_000
MAX_SESSION_ROWS = 256
MAX_REFERENCE_BYTES = 3 * 1024 * 1024


class QualityReport(TypedDict):
    schema_version: int
    kind: str
    status: str
    provenance: dict
    split: dict
    quality: dict
    limitations: list[str]
    committed: bool


def _reference(raw: bytes, workspace: str, budget: QueryBudget) -> tuple[dict, dict]:
    if type(raw) is not bytes or len(raw) > MAX_REFERENCE_BYTES:
        raise StorageError("EVALUATION_INPUT_LIMIT")
    try:
        ref = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except (ValueError, RecursionError, StorageError):
        raise StorageError("EVALUATION_INVALID_REFERENCE") from None
    if (not isinstance(ref, dict) or set(ref) != {
            "schema_version", "workspace_id", "feature_table_sha256", "window", "rows"}
            or type(ref["schema_version"]) is not int or ref["schema_version"] != 1
            or not _id(ref["workspace_id"]) or not _hash(ref["feature_table_sha256"])
            or not isinstance(ref["window"], dict)
            or set(ref["window"]) != {"baseline_start", "baseline_end", "evaluation_end"}
            or not isinstance(ref["rows"], list)):
        raise StorageError("EVALUATION_INVALID_REFERENCE")
    if ref["workspace_id"] != workspace:
        raise StorageError("ACCESS_DENIED")
    if len(ref["rows"]) > MAX_ROWS:
        raise StorageError("EVALUATION_INPUT_LIMIT")
    window = ref["window"]
    baseline._window(window["baseline_start"], window["baseline_end"], window["evaluation_end"])
    entries = {}
    degrees = Counter()
    for row in ref["rows"]:
        budget.check()
        if (not isinstance(row, dict) or set(row) != {"flow_id", "session_id", "label"}
                or not _hash(row["flow_id"]) or not _id(row["session_id"])
                or row["label"] not in (None, "positive", "negative")):
            raise StorageError("EVALUATION_INVALID_REFERENCE")
        if row["flow_id"] in entries:
            raise StorageError("EVALUATION_DUPLICATE_FLOW")
        entries[row["flow_id"]] = row
        degrees[row["session_id"]] += 1
        if degrees[row["session_id"]] > MAX_SESSION_ROWS:
            raise StorageError("EVALUATION_SESSION_LIMIT")
    # Normalise the reference independently of its row and key order.
    ref["rows"] = [entries[k] for k in sorted(entries)]
    return ref, entries


def _split(rows: list, entries: dict, window: dict, budget: QueryBudget) -> tuple[dict, list]:
    history, held = set(), set()
    evaluation = []
    start, cutoff, end = (baseline._timestamp(window[k])
                          for k in ("baseline_start", "baseline_end", "evaluation_end"))
    count = 0
    for row in rows:
        budget.check()
        ts = baseline._timestamp(row["event_time_utc"])
        if not start <= ts < end:
            continue
        item = entries.get(row["flow_id"])
        if item is None:
            raise StorageError("EVALUATION_REFERENCE_MISMATCH")
        # A training counter must already be observable at the cut. A timestamp
        # alone is insufficient if the flow's duration spans the split.
        boundary = cutoff if ts < cutoff else end
        if row["duration_ms"] > (boundary - ts) // timedelta(milliseconds=1):
            raise StorageError("EVALUATION_CROSSES_BOUNDARY")
        if ts < cutoff:
            if item["label"] is not None:
                raise StorageError("EVALUATION_TRAINING_LABEL")
            history.add(item["session_id"])
            count += 1
        else:
            held.add(item["session_id"])
            evaluation.append((row["flow_id"], row["transport"], item["label"]))
    if count + len(evaluation) != len(entries):
        raise StorageError("EVALUATION_REFERENCE_MISMATCH")
    if history & held:
        raise StorageError("EVALUATION_SESSION_LEAKAGE")
    return {"history_rows": count, "history_sessions": len(history),
            "held_out_rows": len(evaluation), "held_out_sessions": len(held),
            "excluded_rows": len(rows) - count - len(evaluation)}, evaluation


def _fraction(n: int, d: int) -> dict | None:
    return {"numerator": n, "denominator": d} if d else None


def _score(evaluation: list, inference: dict, budget: QueryBudget) -> dict:
    predictions = {f["flow_id"] for f in inference["findings"]}
    skipped = Counter()
    classes = {"positive": 0, "negative": 0, "unlabelled": 0}
    tp = fp = tn = fn = unlabelled = 0
    for flow_id, transport, label in evaluation:
        budget.check()
        classes[label or "unlabelled"] += 1
        if transport in inference["skipped_insufficient_history"]:
            skipped[transport] += 1
        elif label is None:
            unlabelled += 1
        elif flow_id in predictions:
            if label == "positive":
                tp += 1
            else:
                fp += 1
        elif label == "positive":
            fn += 1
        else:
            tn += 1
    scored = tp + fp + tn + fn
    if (dict(skipped) != inference["skipped_insufficient_history"]
            or scored + unlabelled != inference["evaluated_count"]):
        raise StorageError("EVALUATION_SNAPSHOT_MISMATCH")
    if not scored:
        raise StorageError("EVALUATION_NO_SCORED_LABELS")
    return {"held_out_classes": classes, "scored_rows": scored,
            "predicted_positive_rows": len(predictions), "evaluated_rows": inference["evaluated_count"],
            "excluded_insufficient_history": dict(skipped), "excluded_unlabelled": unlabelled,
            "confusion": {"true_positive": tp, "false_positive": fp,
                          "true_negative": tn, "false_negative": fn},
            "precision": _fraction(tp, tp + fp), "recall": _fraction(tp, tp + fn),
            "specificity": _fraction(tn, tn + fp), "f1": _fraction(2 * tp, 2 * tp + fp + fn)}


def evaluate(store: ParquetStore, feature_token: str, baseline_token: str, reference: bytes,
             *, timeout_ms: int = MAX_TIMEOUT_MS, cancelled: Event | None = None) -> QualityReport:
    """Use one-use C15/C16 grants. Labels never enter detector training or inference."""
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= MAX_TIMEOUT_MS:
        raise StorageError("QUERY_INPUT_LIMIT")
    budget = QueryBudget(monotonic() + timeout_ms / 1000, cancelled or Event())

    def remaining() -> int:
        budget.check()
        return max(1, min(timeout_ms, ceil(1000 * (budget.deadline - monotonic()))))

    budget.check()
    ref, entries = _reference(reference, store.workspace, budget)
    features = extract_features(store, feature_token, timeout_ms=remaining(), cancelled=budget.cancelled)
    if features["feature_table_sha256"] != ref["feature_table_sha256"]:
        raise StorageError("EVALUATION_STALE_REFERENCE")
    split, held = _split(features["rows"], entries, ref["window"], budget)
    inference = baseline.detect(store, baseline_token, **ref["window"],
                                timeout_ms=remaining(), cancelled=budget.cancelled)
    fields = ("workspace_id", "revision", "feature_table_sha256", "feature_schema_sha256", "partition_ids")
    if (any(features[k] != inference[k] for k in fields)
            or split["history_rows"] != inference["baseline_sample_count"]
            or split["excluded_rows"] != inference["excluded_outside_windows"]):
        raise StorageError("EVALUATION_SNAPSHOT_MISMATCH")
    quality = _score(held, inference, budget)
    provenance = {**{k: features[k] for k in fields}, "reference_sha256": digest(canonical(ref)),
                  "detector_id": inference["detector_id"], "detector_version": inference["detector_version"],
                  "policy_sha256": inference["lineage"]["detector_policy_sha256"]}
    budget.check()
    return {"schema_version": 1, "kind": "held-out-baseline-quality", "committed": False,
            "status": "complete" if quality["scored_rows"] == len(held) else "partial",
            "provenance": provenance, "split": {**split, "window": inference["window"]},
            "quality": quality,
            "limitations": [
                "Reference labels and session boundaries are supplied by the evaluator and may be biased.",
                "Only labelled, supported held-out flows are scored. Undefined ratios are null.",
                "A statistical finding is a prediction. This report cannot confirm attacks or generalisation.",
            ]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--store", required=True, type=Path)
    parser.add_argument("--timeout-ms", type=int, default=MAX_TIMEOUT_MS)
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(MAX_REFERENCE_BYTES + 1)
        authority = LocalAuthority()
        store = ParquetStore(args.store, args.workspace, authority)
        result = evaluate(store, authority.issue(args.workspace, SCHEMA_SCOPE, "features"),
                          authority.issue(args.workspace, baseline.SCOPE, "baseline"), raw,
                          timeout_ms=args.timeout_ms)
        sys.stdout.buffer.write(canonical(result) + b"\n")
        return 0
    except StorageError as error:
        code = error.code
    except KeyboardInterrupt:
        code = "QUERY_CANCELLED"
    except OSError:
        code = "EVALUATION_IO_ERROR"
    status = {"QUERY_CANCELLED": "cancelled", "QUERY_DEADLINE_EXCEEDED": "deadline_exceeded"}.get(
        code, "truncated" if code.endswith("_LIMIT") else "rejected")
    print(json.dumps({"schema_version": 1, "status": status, "error_code": code}), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
