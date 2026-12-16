# C17 — exact source, feature and detector lineage (candidate)

Every C16 baseline invocation now passes through the C17 schema gate before any statistical model is computed. The detector pins the independently frozen C15 v1 schema SHA-256. A missing schema, unknown version, changed schema content or self-rehashed incompatible schema fails closed. The feature table hash and every derived row are checked against the original observed projection captured during the same locked C14 snapshot. No external feature receipt is accepted as authority.

The snapshot records all committed partition IDs, source/result digests, batch IDs and revisions. Each unique flow has a representative exact observed source row (first committed partition by revision), workspace, data-source, batch, source digest, parser/mapping versions and projection hash. Duplicate occurrences do not increase the feature row count. All partitions remain bound; the representative is not a claim that other duplicate source rows do not exist. The gate rejects incomplete/mismatched lineage, row accounting, source/detector binding and unsupported schema. The local UID is the trust boundary; hashes are content identities, not signatures or independent evidence against a hostile owner.

The inference receipt includes a canonical binding hash for all source references and the exact feature table, the versioned detector policy and policy hash, and explicit source references for each finding. Inference IDs bind these hashes and the finding; restart on identical committed input reproduces them. These are derived read-only results, not authoritative observations or confirmed attacks. No schema migration, persisted inference store or public API is added. CLI baseline uses the gate automatically. C15/C16 acceptance evidence is retained; their final main merge and C17 exact CI are required before C17 verification.

```sh
uv run --frozen python -m pytest tests/test_lineage.py
```

The tests exercise actual committed Parquet and exact source-row lookup, missing/mismatched schema (including a recomputed hash), malformed lineage, self-rehashed feature tamper, restart, unavailable provider and missing/corrupt partition. The existing C16 regression suite remains required.
