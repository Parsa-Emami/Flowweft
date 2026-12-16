"""C21 bounded, read-only review of observed flows and independent assertions."""
from __future__ import annotations

from pathlib import Path

from flowweft.detectors.baseline import detect, SCOPE
from flowweft.features.extract import extract_features, SCHEMA_SCOPE
from flowweft.labels.service import LabelService, LIST_SCOPE, _directory
from flowweft.storage.metadata import StorageError
from flowweft.storage.parquet import ParquetStore

MAX_REVIEW_ROWS = 1000
OBSERVED_FIELDS = ("flow_id", "event_time_utc", "src_ip", "src_port", "dst_ip", "dst_port",
                   "transport", "duration_ms", "orig_bytes", "resp_bytes", "orig_packets", "resp_packets")


def review(store: ParquetStore, labels: Path, scope: dict) -> dict:
    if list(_directory(labels)) != scope["label_binding"]:
        raise StorageError("ACCESS_DENIED")
    features = extract_features(store, store.authority.issue(store.workspace, SCHEMA_SCOPE, "features"))
    if features["revision"] != scope["revision"]:
        raise StorageError("API_STALE_REVISION")
    window = scope["window"]
    rows = [row for row in features["rows"]
            if window["baseline_end"] <= row["event_time_utc"] < window["evaluation_end"]]
    if len(rows) > MAX_REVIEW_ROWS:
        raise StorageError("API_REVIEW_LIMIT")
    result = None
    try:
        result = detect(store, store.authority.issue(store.workspace, SCOPE, "baseline"),
                        **window, timeout_ms=8000)
    except StorageError as error:
        # Expected absence is explicit, not a successful detector run.
        if error.code not in ("BASELINE_NO_EVALUATION", "BASELINE_INSUFFICIENT_HISTORY"):
            raise
        evaluation_status = error.code
    else:
        if (result["revision"] != features["revision"]
                or result["feature_table_sha256"] != features["feature_table_sha256"]
                or result["partition_ids"] != features["partition_ids"]):
            raise StorageError("API_STALE_REVISION")
        evaluation_status = result["status"]
    history = LabelService(store, labels).list_labels(
        store.authority.issue(store.workspace, LIST_SCOPE, "label-read"))
    if (history["observation_revision"] != scope["revision"]
            or history["label_revision"] != scope["label_revision"]):
        raise StorageError("API_STALE_REVISION")
    if list(_directory(labels)) != scope["label_binding"]:
        raise StorageError("ACCESS_DENIED")
    latest = {event["request"]["flow_id"]: event for event in history["events"]}
    findings = {f["flow_id"]: f for f in result["findings"]} if result else {}
    skipped = result["skipped_insufficient_history"] if result else {}
    items = []
    for row in sorted(rows, key=lambda v: (v["event_time_utc"], v["flow_id"])):
        flow = row["flow_id"]
        finding = findings.get(flow)
        event = latest.get(flow)
        inference_status = ("statistical-anomaly" if finding else
                            "not-evaluated" if result is None or row["transport"] in skipped
                            else "no-statistical-finding")
        items.append({"observed": {k: row[k] for k in OBSERVED_FIELDS},
                      "inference_status": inference_status,
                      "inference": finding,
                      "finding_source": result["lineage"]["finding_sources"][flow] if finding else None,
                      "analyst_label": {"kind": "analyst-classification", "label_id": event["label_id"],
                                        "classification": event["request"]["classification"],
                                        "sequence": event["sequence"]} if event else None})
    return {"rows": items, "evaluation_status": evaluation_status,
            "label_revision": history["label_revision"], "window": window,
            "partition_ids": features["partition_ids"],
            "feature_table_sha256": features["feature_table_sha256"],
            "inference_sha256": result["inference_sha256"] if result else None}
