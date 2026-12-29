"""Run full pytest discovery and reject absent or skipped core engine coverage."""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
# uv uses package=false; script invocation must match python -m pytest's import root.
sys.path.insert(0, str(ROOT))
REQUIRED = {
    "tests/test_engine_runtime.py",
    "tests/test_domain_contracts.py",
    "tests/test_storage.py",
    "tests/test_storage_browser.py",
    "tests/integration/test_provider_recovery.py",
    "tests/test_schema.py",
    "tests/test_upload.py",
    "tests/test_normalize.py",
    "tests/test_identity.py",
    "tests/test_quarantine.py",
    "tests/test_partition_commit.py",
    "tests/test_jobs.py",
    "tests/test_query.py",
    "tests/test_features.py",
    "tests/test_baseline.py",
    "tests/test_lineage.py",
    "tests/test_labels.py",
    "tests/test_api.py",
    "tests/test_readiness.py",
    "tests/test_review.py",
    "tests/test_export.py",
    "tests/test_privacy.py",
    "tests/test_retention.py",
    "tests/test_temporal_split.py",
    "tests/test_recovery.py",
    "tests/test_security.py",
    "tests/test_local_workload.py",
    "tests/test_operations_readiness.py",
    "tests/test_clone_workflow.py",
    "tests/test_product_release.py",
    "tests/test_network_boundaries.py",
    "tests/test_previous_export.py",
    "tests/test_provider_outage.py",
}
MINIMUM = {
    "tests/test_engine_runtime.py": 8,
    "tests/test_domain_contracts.py": 22,
    "tests/test_storage.py": 17,
    "tests/test_storage_browser.py": 11,
    "tests/integration/test_provider_recovery.py": 5,
    "tests/test_schema.py": 15,
    "tests/test_upload.py": 17,
    "tests/test_normalize.py": 20,
    "tests/test_identity.py": 11,
    "tests/test_quarantine.py": 16,
    "tests/test_partition_commit.py": 16,
    "tests/test_jobs.py": 16,
    "tests/test_query.py": 23,
    "tests/test_features.py": 21,
    "tests/test_baseline.py": 19,
    "tests/test_lineage.py": 21,
    "tests/test_labels.py": 24,
    "tests/test_api.py": 21,
    "tests/test_readiness.py": 12,
    "tests/test_review.py": 7,
    "tests/test_export.py": 22,
    "tests/test_privacy.py": 18,
    "tests/test_retention.py": 17,
    "tests/test_temporal_split.py": 31,
    "tests/test_recovery.py": 20,
    "tests/test_security.py": 17,
    "tests/test_local_workload.py": 20,
    "tests/test_operations_readiness.py": 25,
    "tests/test_clone_workflow.py": 6,
    "tests/test_product_release.py": 5,
    "tests/test_network_boundaries.py": 1,
    "tests/test_previous_export.py": 1,
    "tests/test_provider_outage.py": 2,
}


class CoverageGate:
    def __init__(self):
        self.counts = {name: 0 for name in REQUIRED}
        self.outcomes = {}
        self.invalid = []

    def pytest_collection_finish(self, session):
        for item in session.items:
            name = item.path.resolve().relative_to(ROOT).as_posix()
            if name in REQUIRED:
                self.counts[name] += 1
        missing = [name for name in sorted(REQUIRED) if self.counts[name] < MINIMUM[name]]
        if missing:
            self.invalid.append("Missing required collected tests: " + ", ".join(missing))

    def pytest_runtest_logreport(self, report):
        name = report.nodeid.split("::", 1)[0]
        if name in REQUIRED:
            if report.skipped or getattr(report, "wasxfail", None):
                self.invalid.append("Required test skipped or xfailed: " + report.nodeid)
            if report.when == "call":
                self.outcomes[report.nodeid] = report.outcome

    def pytest_sessionfinish(self, session, exitstatus):
        if sum(self.counts.values()) != len(self.outcomes):
            self.invalid.append("Required test collection/execution counts differ")
        if any(value != "passed" for value in self.outcomes.values()):
            self.invalid.append("Required test did not pass")
        if self.invalid:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
        output = ROOT / "dist/ci/engine-tests.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps({
            "schema_version": 1,
            "passed": not self.invalid and int(session.exitstatus) == 0,
            "counts": self.counts,
            "outcomes": self.outcomes,
            "errors": self.invalid,
            "exit_code": int(session.exitstatus),
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        for message in self.invalid:
            print(message, file=sys.stderr)


if __name__ == "__main__":
    sys.exit(pytest.main(["-ra", "--strict-config", "--strict-markers", "tests"], plugins=[CoverageGate()]))
