# C11 — invalid-row quarantine and source coverage (candidate)

The C10 result partitions every declared source row into a unique observation, valid duplicate or quarantined row. C11 validates the entire closed C04 result and descriptor again before producing a typed per-batch coverage report. Rejected fraction is exact rejected/received (integer numerator and denominator); valid fraction is (unique + duplicate)/received. Counts by stable rejection reason sum to rejected rows. Three examples, ordered by source row, are returned without raw cell content. The immutable C05 result retains every quarantine row and reason with workspace/source/batch/digest/parser/mapping provenance; the immutable source blob retains original bytes. No inference label becomes an observed fact.

Statuses: all_rows_valid, partial, no_valid_rows. Any rejected row prohibits all_rows_valid. These describe only the supplied source, never completeness of the real network capture. Capture coverage is always unknown. Structural/mapping/digest errors and incomplete transfers reject the request, not a falsely complete report. Duplicate rows do not inflate unique counts.

The existing same-origin identity preview includes the typed coverage result; browser checks counts, fractions, status and reasons before rendering. No HTTP publication or persistent quarantine read is added. A local owner can explicitly request committed coverage through a new single-use workspace-and-batch-scoped capability. The storage adapter reopens validated manifest/blob data under the existing lock, reprocesses the original source and compares the complete reconstructed result against the committed result. A typed but source-inconsistent C05 proposal returns SOURCE_RESULT_MISMATCH; missing/corrupt authority is rejected. No database migration or persisted report format is introduced. Report rebuilding does not mutate committed data.

```sh
uv run --frozen python -m flowweft.importers.identity_batch coverage --store .local-data/identity --workspace ws-c04-synthetic --batch batch-c04
uv run --frozen python -m pytest tests/test_quarantine.py
npm run test:runtime
npm run test:browser
```

Use an existing committed batch created via the trusted C10 owner CLI. C11 reports per batch, not workspace-global capture coverage or production detector readiness. The C06 runtime evidence collector now includes all committed Cxx fixture folders, not just C01–C06. Tests cover complete, partial and zero-valid inputs, duplicates, exact fractions, invalid or fabricated results, capability replay, source corruption, fresh process recovery and browser presentation. C05–C10 formal acceptance and exact C11 CI remain required.
