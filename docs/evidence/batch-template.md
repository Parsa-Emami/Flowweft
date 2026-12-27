# Batch recovery drill

Use a fresh checkout with the locked toolchain on Linux and the [C26 synthetic fixture](../../tests/fixtures/flowweft/C26/README.md). The test provisions private temporary directories. Never run a fault drill against an existing workspace. The child writer limits its own file size or writes one byte to the Linux full device. No volume needs to be filled.

```sh
npm run validate:plan
uv run --frozen python -m pytest tests/test_recovery.py -q
uv run --frozen python -m pytest
npm run test:runtime
```

Record the commit, tree, source identity, fixture version, license and SHA-256 digests, provider versions, host, exact commands, exits and observed outputs. Keep the values below as expectations until an actual run verifies them.

| Fault | Writer or reader outcome | Expected first read after restart |
| --- | --- | --- |
| SIGKILL after the partition or all blobs sync, or before manifest replacement | Child dies without a receipt | Revision 1 |
| SIGKILL after manifest replacement or after directory sync | Child dies without a receipt | Revision 2 |
| File-size cap during source, result, Parquet or manifest staging | EFBIG maps to STORAGE_FULL | Revision 1 |
| Linux full device at the partition checkpoint | ENOSPC maps to STORAGE_FULL | Revision 1 |
| Linux full device after manifest sync | ENOSPC maps to STORAGE_FULL despite publication | Revision 2 |
| Missing, shortened, changed or substituted committed Parquet bytes | STORAGE_CORRUPT through recovery, query, feature extraction, detection and replay | Private summary and findings reject the read with HTTP 422 |

For each interrupted write, record the visible revision and partition IDs. Check that the store reclaims orphan files and rejects a stale revision with HTTP 409. Compare observed counts and bytes with the fixture separately from detector measurements. Reissue the same operation once with a fresh grant. It commits from revision 1 or replays from revision 2. A second replay must preserve the receipt, manifest bytes, aggregate and inference. Each writer has a 20-second deadline. Stop on any unexpected result and preserve the failing evidence.

Report process interruption and kernel error handling within that scope. A file-size limit bounds a single staged file. The Linux full device supplies ENOSPC at a trusted checkpoint. Neither measures filesystem-wide quota exhaustion, power loss or drive durability. Suspected corruption in a real workspace requires preservation and a separate recovery decision.
