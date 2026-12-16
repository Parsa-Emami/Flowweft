# C14 — bounded observed analytics (candidate)

The local owner uses the existing engine CLI with a one-use workspace-and-query-shape capability. The query adapter captures a consistent C12 manifest snapshot under the existing writer lock, verifies all references and reads only immutable partition bytes. A query cannot silently omit legacy nonpartitioned batches; it reports QUERY_LEGACY_PARTITIONS or QUERY_NO_PARTITIONS. The C10 FlowIndex deduplicates repeated observations across batches and rejects conflicting facts. Partition hashes, workspace, revision and exact input/unique/duplicate counts are returned. There is no persistent DuckDB database or second authority.

Three fixed SQL shapes: summary; by-transport; top-endpoint-pairs. Grouped results sort by descending count with lexical tie-breakers. They fetch limit+1 and explicitly report truncation. The result contains observed counts and byte totals, never inferred attacks. Exact byte sums are decimal strings to avoid JSON consumer integer precision loss. All limits are validated; there is no user SQL, path, expression, extension or remote-access interface.

Defaults: 10s maximum deadline, 100 maximum result groups, 50,000 input rows, 32 partitions and 32 MiB of partition bytes. DuckDB 2.0.1 uses a 64 MB internal memory limit, one thread, no external access, automatic extension install/load disabled, and no temporary spill budget. These are bounded workload and provider settings, not a hard cap on whole-process RSS. A watchdog interrupts active DuckDB execution on deadline or cancellation and joins before closing the connection. Snapshot processing checks the same deadline between bounded file/partition operations; native decoding is cooperative, not a hard real-time kill. Errors do not return partial success. No graph traversal is implemented; cyclic or high-degree inputs remain finite groups and are subject to limits and truncation. The projection is reconstructed on every invocation, not persisted. A successful query does not commit data; existing recovery may remove recognized orphan stages.

```sh
uv run --frozen python -m flowweft.importers.identity_batch query --store /private/store --workspace ws-c04-synthetic --query summary
uv run --frozen python -m flowweft.importers.identity_batch query --store /private/store --workspace ws-c04-synthetic --query top-endpoint-pairs --limit 10 --timeout-ms 5000
uv run --frozen python -m pytest tests/test_query.py
```

Use a workspace whose batches were committed through C12/C13. Local owner only; no browser analytics endpoint or general public user SQL in C14. Tests cover real DuckDB totals, reordered and changed measurements, cross-batch duplicate suppression, zero rows, deterministic limits, unauthorized scope, corrupted partition, provider failure, actual native cancellation/deadline and fresh process read-only CLI. C13 evidence is recorded, merge and C14 exact CI pending. C28 owns the measured hardware gate.
