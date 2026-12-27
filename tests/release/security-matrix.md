# Local security acceptance matrix

Run from a clean checkout after `npm run setup`. Use synthetic data only.
The [C27 fixture](../fixtures/flowweft/C27/surfaces.json) lists the documented
engine operations by access class. The runtime test compares methods and paths
with the in-process FastAPI schema. The web test starts a real gateway without
an engine. The browser suite then checks the running gateway and engine with
temporary owner-controlled storage.

| Surface | Expected behavior | Coverage under tests/ |
| --- | --- | --- |
| Health, readiness and version | Report provider and storage failures without exposing owner data. Restrict hosts and keep schema endpoints closed. | test_engine_runtime.py, test_operations_readiness.py, web/engine-readiness.test.mjs |
| All eight POST routes | Reject wrong methods, query strings and foreign origins. Fail explicitly when the engine is absent. Both grant routes require an origin. | web/access-boundaries.test.mjs |
| Descriptor validation and schema mapping | Reject ambiguous, oversized or malformed inputs before publication. Preserve literal text. | test_domain_contracts.py, test_schema.py, browser/security.spec.ts |
| Upload, normalization, identity and readiness | Bind bytes to the descriptor, reject a mismatch and preserve accepted history on interruption. Keep measurements separate from inference. | test_upload.py, test_normalize.py, test_identity.py, test_readiness.py, browser/security.spec.ts |
| Synthetic demo write | Deny without configuration. Require the correct live grant, storage root and origin. Confirm replay cannot cause a second write. | test_storage_browser.py, browser/storage-demo.spec.ts |
| Private batches, objects, summary, findings and review | Bind grants to workspace, view, revision and scope. Deny replay, revoked or expired grants and wrong directory permissions. Return no placeholder data on provider loss. | test_security.py, test_api.py, test_review.py, browser/private-api.spec.ts, browser/security.spec.ts |
| Storage, partition jobs, retention and queries | Preserve acknowledged data across failed writes and retries. Reject unrelated authorities, stale revisions and unapproved query shapes. | test_storage.py, test_partition_commit.py, test_jobs.py, test_recovery.py, test_retention.py, test_query.py |
| Labels, lineage, baseline and temporal evaluation | Preserve observed bytes. Bind derived results to their inputs and keep analyst labels out of measurements. | test_labels.py, test_lineage.py, test_features.py, test_baseline.py, test_temporal_split.py |
| Report acceptance and privacy projection | Reject missing provenance, wrong signer, expired or conflicting history. Keep private fields out of shared views. | test_export.py, test_privacy.py |

## Reproduction

- `npm run validate:plan` checks roadmap consistency.
- `npm run test:runtime` runs pytest and checks required suite counts and outcomes.
- `npm test` runs the gateway, configuration, rendering and launch checks.
- `npm run test:browser` runs the Chromium workflows, including seven original
  synthetic observations with a literal formatting tag in a CSV header.
- `npm run test:clone` checks setup, launch and shutdown separately.

A skipped required engine test, an unauthorized result, a changed private
snapshot after a read, or active markup from a data field blocks acceptance.
See the [profile limits](../../docs/security/THREAT_MODEL.md) before reusing
the results. Only the current documented local profile is covered.
