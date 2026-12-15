# C10 — stable observed flow identity (candidate)

The frozen C01/C04 SHA-256 identity formula is unchanged. C09 supplies canonical observed facts. C10 checks the exact millisecond UTC timestamp, canonical IP literals, bounded ports/counters and lowercase transport. Identity excludes row number, order, batch, source name, service and counters. An exact repeated fact is suppressed in a batch; matching identity with different canonical bytes is a collision; matching canonical bytes with different measurements or service is a conflict. Both failures reject the candidate, rather than selecting an arbitrary row or silently changing an observation. The batch collector returns C04's closed validated batch result, accounting for unique, duplicate and rejected rows. Quarantine retains source row and reason; C11 owns coverage and richer quarantine reporting.

The fixed same-origin POST /api/v1/import/identity reuses C08 streaming and C09 normalization. It produces a nonpersistent receipt with exact per-batch counts and up to three sorted stable IDs. No browser write route is enabled. Source integrity and mapping are checked before returning any receipt.

The trusted local owner can explicitly commit the real normalized identity result through C05, with a stable operation ID derived from the canonical descriptor. Use an existing 0700 store and a trusted local input root containing the descriptor and source as literal basenames. The CLI reads bounded regular files without following symlinks; no path from HTTP is accepted. Example (new empty store):

```sh
mkdir -p -m 700 .local-data
mkdir -m 700 .local-data/identity
uv run --frozen python -m flowweft.importers.identity_batch commit --store .local-data/identity --workspace ws-c04-synthetic --input-root tests/fixtures/flowweft/C01 --source flows.csv --descriptor descriptor.json
uv run --frozen python -m flowweft.importers.identity_batch summary --store .local-data/identity --workspace ws-c04-synthetic
```

Before the example, put the matching C04 positive descriptor and source together in a private owner-selected input directory; replace --input-root accordingly. Do not modify original fixtures. Repeating the identical commit returns the original revision. Across separately committed batches, the workspace identity index is reconstructed from validated immutable manifest/blob results under C05's existing writer lock; conflicting facts fail before new blob publication. A reordered batch retains its own provenance but the workspace summary counts identical observations once. The index is bounded to 100,000 unique identities, not a production query benchmark. Existing corrupted or conflicting authority fails closed; no migration or rewrite of historical state.

The local UID is still the trusted boundary, not multi-user authentication. This is not a production import pipeline or cross-workspace global index. Tests include the frozen C01 known answers, CSV/Zeek/reorder equivalence, exact duplicate and conflict handling, simulated hash collision (test seam), real local commits/replay across fresh processes, workspace scope, invalid input/path/cancellation and actual browser preview. No additional provider is required for pure identity; the dedicated CI still tests pinned DuckDB/PyArrow. C05-C09 acceptance and C10 exact CI remain required. No protected file changes.
