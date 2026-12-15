"""C11: exact, source-scoped quality accounting, not inference or capture coverage."""
from __future__ import annotations

from collections import Counter
from typing import Literal, TypedDict

from flowweft.contracts import Budget, IDENTITY_FIELDS, validate_batch_result

MAX_EXAMPLES = 3


class Fraction(TypedDict):
    numerator: int
    denominator: int


class Rejection(TypedDict):
    source_row_number: int
    reason_code: str


class Coverage(TypedDict):
    schema_version: Literal[1]
    kind: Literal["batch-coverage"]
    scope: Literal["declared-source-rows"]
    workspace_id: str
    data_source_id: str
    batch_id: str
    input_digest_sha256: str
    mapping_version: str
    parser_version: str
    received_rows: int
    unique_rows: int
    duplicate_rows: int
    rejected_rows: int
    valid_rows: int
    rejected_fraction: Fraction
    valid_fraction: Fraction
    status: Literal["all_rows_valid", "partial", "no_valid_rows"]
    capture_coverage: Literal["unknown"]
    reason_counts: dict[str, int]
    rejected_examples: list[Rejection]
    examples_limit: int


def coverage_report(result: dict, descriptor: dict, budget: Budget | None = None) -> Coverage:
    """Recheck the closed C04 contract and exact row partition before reporting.

    Valid duplicate rows count in the valid fraction, never as extra unique
    observations. Even all_rows_valid concerns this source only: external
    capture completeness cannot be inferred from a CSV or conn.log.
    """
    budget = budget or Budget.start()
    validate_batch_result(result, descriptor, budget)
    received = result["received_row_count"]
    unique = result["accepted_row_count"]
    duplicates = result["duplicate_row_count"]
    rejected = result["quarantined_row_count"]
    valid = unique + duplicates
    reasons = Counter()
    examples: list[Rejection] = []
    for row in sorted(result["quarantine"], key=lambda item: item["source_row_number"]):
        budget.check()
        reasons[row["reason_code"]] += 1
        if len(examples) < MAX_EXAMPLES:
            examples.append({"source_row_number": row["source_row_number"],
                             "reason_code": row["reason_code"]})
    status = "all_rows_valid" if rejected == 0 else "no_valid_rows" if valid == 0 else "partial"
    budget.check()
    return {
        "schema_version": 1, "kind": "batch-coverage", "scope": "declared-source-rows",
        **{field: descriptor[field] for field in IDENTITY_FIELDS},
        "received_rows": received, "unique_rows": unique, "duplicate_rows": duplicates,
        "rejected_rows": rejected, "valid_rows": valid,
        "rejected_fraction": {"numerator": rejected, "denominator": received},
        "valid_fraction": {"numerator": valid, "denominator": received},
        "status": status, "capture_coverage": "unknown",
        "reason_counts": dict(sorted(reasons.items())),
        "rejected_examples": examples, "examples_limit": MAX_EXAMPLES,
    }
