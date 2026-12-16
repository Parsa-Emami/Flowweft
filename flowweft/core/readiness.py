"""C20 pre-processing report over the entire verified source, never a sample."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from flowweft.contracts import Budget
from flowweft.core.identity import BatchIdentity


def _utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def readiness_report(preview: BatchIdentity, count: int, budget: Budget, *,
                     clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> dict:
    receipt = preview.receipt(count, budget)
    descriptor = preview.descriptor
    earliest = latest = None
    for row in preview.observations:
        budget.check()
        timestamp = row["event_time_utc"]
        earliest = timestamp if earliest is None else min(earliest, timestamp)
        latest = timestamp if latest is None else max(latest, timestamp)
    checked = _utc(clock())
    age_ms = None
    if latest is not None:
        delta = datetime.fromisoformat(checked) - datetime.fromisoformat(latest)
        age_ms = delta.days * 86400000 + delta.seconds * 1000 + delta.microseconds // 1000
    status = ("no_valid_rows" if latest is None else "review_future_timestamp" if age_ms < 0
              else "review_rejections" if receipt["rejected_count"] else "ready_for_review")
    budget.check()
    return {**receipt, "kind": "readiness-receipt", "scope": "readiness-only",
            "quality": {"schema_version": 1, "status": status,
                        "source_format": descriptor["source_format"],
                        "mapping_version": descriptor["mapping_version"],
                        "input_digest_sha256": descriptor["input_digest_sha256"],
                        "mapping": dict(descriptor["mapping"]),
                        "units": {"timestamp_input": descriptor["timestamp_unit"],
                                  "duration_input": descriptor["duration_unit"],
                                  "timestamp_output": "UTC milliseconds", "duration_output": "milliseconds",
                                  "bytes": "bytes", "packets": "packets"},
                        "freshness": {"basis": "latest-valid-observed-event",
                                      "earliest_event_utc": earliest, "latest_event_utc": latest,
                                      "checked_at_utc": checked, "age_ms": age_ms},
                        "capture_coverage": "unknown", "processing_authorized": False}}
