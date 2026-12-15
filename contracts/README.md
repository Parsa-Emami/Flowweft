# FlowWeft flow-batch contracts — v1 (C04 candidate)

The closed JSON schemas in this directory define the private local flow-batch boundary. The engine's `flowweft.contracts` validates the supported schema vocabulary and domain relationships; no runtime dependency is added. These are version 1 of the internal contract, not a published OSS API or a claim of ingestion. The previous version-0 planning drafts are not accepted, and unknown versions/fields fail closed. A breaking change requires a new version and explicit compatibility fixtures; never silently reinterpret v1.

## Input and results

- `flow-batch`: workspace/source/batch IDs, SHA-256 of source bytes, format, exact versioned mapping and parser IDs, source bytes/row count, explicit time/duration units. The mapping must be complete and unambiguous (one source column per semantic field); service is optional. No filename, path, arbitrary nested data or inferred fields.
- `validation-receipt`: actual engine structural and mapping validation, with `scope: contract-only` and `committed: false`. It does **not** assert that source bytes, row counts, caller identity or provider state were verified. No data is stored.
- `validation-error`: stable, non-sensitive error code; no partial acceptance.
- `batch-result`: typed future observation, quarantine and duplicate-row accounting, validated by the engine against its input descriptor; not an ingestion endpoint. Each row has immutable provenance; observations have canonical UTC milliseconds, IPs, ports, counters, and the C01 SHA-256 flow identity. All row categories reconcile to the declared count; duplicate row indices and flow IDs are forbidden in the respective accepted sets. Inference/attack labels and arbitrary fields are rejected, not silently accepted. Authorization, source-byte verification, persistent uniqueness and crash-safe commits belong to later stages; a caller-provided identifier is never a credential.

## Boundaries

Descriptor JSON: 65,536 UTF-8 bytes; source declaration: 16 MiB and 10,000 logical rows. IDs: ASCII opaque 1–128 characters; counters: nonnegative safe JSON integers; ports: 0–65535. A source row is a 1-based logical record, not a physical file line. Contract validation uses a cooperative monotonic 1-second budget and a cancellation callback; HTTP body receive deadline 2 seconds, browser deadline 5 seconds. Pure validation is stateless, deterministic after restart, and has no provider writes. A missing engine is an explicit 503, not a synthetic successful receipt. Contract validation does not certify provider readiness (the C03 readiness endpoint does).

POST `/api/v1/contracts/validate` accepts only application/json, is explicitly invoked by the user in the local workspace, and returns a bounded receipt or typed error. The web proxy restricts the route and same-origin browser requests. No automatic uploads; the existing generic preview stays in the tab. Durable recovery is deferred to C05/C30.

Run `npm run test:contracts` and `npm run test:engine` after setup. Tests use synthetic CC0 fixtures only.
