# C06 — clean-checkout engine test gate (candidate)

The dedicated [runtime workflow](../../.github/workflows/runtime.yml) runs on pull requests and main pushes on ubuntu-26.04. It uses the existing SHA-pinned actions, pinned Node/npm, Python and uv, verifies the uv binary digest, the frozen lock and exact checkout. No new runtime dependency, external account or secret is required.

## Run from a clean checkout

```sh
npm run setup
npm run validate:plan
uv run --frozen python -m pytest tests/test_engine_runtime.py tests/test_domain_contracts.py tests/test_storage.py
npm run test:contracts
npm run test:runtime-evidence
npm run test:runtime
npx --no-install playwright install chromium
npm run test:browser
npm run test:clone
python3 scripts/verify_ci_source.py
uv run --frozen python scripts/record_runtime_evidence.py
```

The discovery gate runs the full tests/ tree and requires minimum collected and actually executed core tests from C03, C04, C05 and C06. Missing, skipped, xfailed, or unexecuted required tests make it fail. No original baseline tests are removed. The runtime workflow publishes the ignored dist/ci/ source inventory, collected outcomes and runtime record for the exact tested commit only.

## Integration boundary

C06 exercises the actual C05 local manifest/blob store with synthetic C01/C04 input, reads verified committed observations, writes real PyArrow Parquet, and queries it through DuckDB. A fresh Python process checks recovery; derived projection content is rebuilt, and corrupt or missing authoritative bytes must prevent rebuild. The projection is intentionally test-only: no claim is made about production partition persistence or live traffic parsing. The existing browser contract and clean-clone tests are also run. No browser storage writes are enabled.

Signed evidence negative cases exercise actual Ed25519 with Node's built-in crypto and ephemeral test-only keys. An in-memory gate rejects missing, changed, wrong-signer, wrong-source, expired, stale and replayed records before advancing a revision. This is a test of the acceptance rule, not a deployed release-signing or production trust policy; no public-key registry or signer identity is invented. The runtime CI artifact is an **unsigned** observation record and must never substitute for an authorized signed release. Actual C05 acceptance, physical disk exhaustion and end-to-end authenticated browser writes are not certified by C06 preparation.

Fixtures are CC0-1.0 and contain no real traffic or secrets. C06 remains in progress pending C05 acceptance and exact-commit CI.
