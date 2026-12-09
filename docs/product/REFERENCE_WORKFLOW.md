# FlowWeft: clone-to-value reference workflow

**Contract:** `flowweft.clone-to-value.v1`  
**Status:** specification frozen; domain execution is not implemented or verified by C01.  
**Profile:** private, local, offline batch analysis.

## Product outcome

An analyst imports a bounded CSV flow export or Zeek `conn.log`, explicitly maps its fields, reviews coverage, and produces a reproducible report whose findings link back to immutable observations and source bytes. The same workspace can reopen committed data after restart and rebuild derived query projections from authoritative manifests and partitions.

This is offline flow analysis, not live packet capture/injection, active scanning, real-time distributed NDR/SIEM or intrusion prevention. Machine-learning promotion follows a deterministic statistical baseline. C01 implements neither engine.

## Frozen workflow

The machine-readable contract is `tests/scenarios/clone-to-value.json`. Original synthetic fixtures are in `tests/fixtures/flowweft/C01/`, released under CC0-1.0. They use fixed timestamps and RFC 5737 documentation IP ranges; no real traffic or third-party corpus is included.

| Step | Operation | Required result | Failure boundary |
|---|---|---|---|
| 1 | Map CSV/Zeek fields | Explicit versioned mapping and required-field report | Missing/ambiguous fields fail before batch publication |
| 2 | Ingest bounded batch | Immutable manifest bound to source digest, parser and mapping versions | Interrupted/failed batch is not accepted |
| 3 | Normalize and quarantine | UTC timestamps, explicit units, normalized flows and row accounting | Invalid rows retain provenance and stable rejection codes |
| 4 | Verify lineage | Workspace, source, batch, digest, source row and feature-schema provenance | Missing, mismatched or cross-workspace lineage is rejected |
| 5 | Run statistical baseline | Versioned result with input partitions, window, thresholds and findings | Missing schema or incomplete partition blocks evaluation |
| 6 | Explain findings | Links to observed flows, measurement, threshold, score and explanation | An anomaly is never labelled a confirmed attack |
| 7 | Export report | Reproducible bundle with hashes, versions, coverage, quarantine and limits | Incomplete/mismatched report cannot be marked reproducible |
| 8 | Restart and restore | Committed state reopens; derived projections can be rebuilt | Corruption/incomplete restore fails closed |

Baseline algorithm and calibrated thresholds are deferred to C15-C16. C01 freezes required output and provenance, not detector effectiveness or runtime behavior.

## Domain identifiers and ownership

Opaque IDs identify `workspace_id`, `data_source_id`, `batch_id`, `flow_id`, `partition_id`, `feature_schema_id/version`, `detector_id/version`, `inference_id` and `report_id`. Every source, batch, observation, partition, inference and report belongs to one local workspace. An identifier is not an authorization credential: later API/service layers must re-check workspace ownership after object lookup. Observed facts are immutable; corrections create a new batch/version.

## Stable flow identity

C01 freezes this UTF-8 canonical identity input:

```text
flowweft:flow:v1|<event_time_utc_milliseconds>|<src_ip>|<src_port>|<dst_ip>|<dst_port>|<lowercase_transport>
```

`flow_id` is the lowercase SHA-256 hex digest of that string. Timestamp precision is exactly milliseconds in UTC; ports are integers; transport is lowercase. File name, batch ID, row number/order, service and byte counters are excluded, so reorder/replay does not change identity. If one digest maps to different canonical bytes, ingestion fails as an integrity error. Expected digests are contract fixtures, not engine output.

## Invariants

1. Observed source facts are immutable and separate from features, detector output, inference and analyst labels.
2. Every observation binds to workspace, source, batch, digest, source row, parser and mapping version; derived results bind to feature-schema version and source partitions.
3. Stable identity prevents replay from double-counting observations.
4. Inference requires the exact immutable feature-schema version.
5. Evaluation is time/session aware; future observations cannot influence past windows.
6. Workspace ownership is enforced after object lookup; IDs never bypass authorization.

## Negative and recovery cases

- Missing `id.resp_p` returns `FLOW_SCHEMA_MAPPING_REQUIRED`; no batch or observation is committed.
- Negative duration returns `INVALID_DURATION`; the row is quarantined with source row and digest.
- Reordered replay preserves three flow IDs and suppresses one duplicate.
- Invalid timestamps, ports, counters, unsupported formats, partial uploads and ambiguous packet-versus-flow inputs fail explicitly; no silent coercion or guessed mapping.
- Missing schema, mismatched provenance, corrupt partition, disk pressure, process kill or incomplete restore never return placeholder success.

Exports carry source digests, mapping/parser versions, partition hashes, feature/detector versions, explanations, coverage/quarantine summary and limitations. Identical immutable inputs and processing versions reproduce identical report content.

The C30 recovery drill kills the process after partition bytes are staged but before manifest publication. After restart, incomplete staging is not accepted; committed manifests remain readable. Derived projections rebuild from committed manifests/partitions and report hashes are rechecked. Recovery failure is explicit.

## Execution status and gates

C01 verifies only the workflow contract, synthetic fixtures, fixture digests and metadata validator. It does **not** verify parsing, persistence, queries, detection, explanations, export or crash recovery.

- C03 introduces the real local engine runtime.
- C06 verifies engine and integration tests.
- C30 is full clean-clone workflow, restart and restore acceptance.
- C40 is the complete published open-source v1 gate.

No paid/cloud account, public domain, sibling clone or customer-pilot count is required. Market validation remains separate and unvalidated.
