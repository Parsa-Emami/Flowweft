# Review a synthetic flow batch locally

Use one Linux x86_64 machine with glibc 2.28 or newer. FlowWeft runs a browser UI and a Python engine on loopback. No cloud account, license key, external database or paid service is required. Keep the example separate from any real store.

## Build the checkout

Install Git, Node.js 24.19.0 with npm 11.17.0, CPython 3.15.3 as `python3.15`, and uv 0.13.13. See the [pinned resources and source builds](../engineering/RESOURCE_BUILD.md). Setup needs access to the locked packages or populated local caches.

```sh
git clone https://github.com/Parsa-Emami/Flowweft.git
cd Flowweft
npm run setup
npm run doctor
npm start
```

For an existing review checkout, start at `npm run setup`. Setup installs the locked dependency graphs into `node_modules/` and `.venv/` and builds `dist/web/`. Wait for `flowweft_ready`, then open [the local UI](http://127.0.0.1:4173). The Python listener uses port 4174. For a conflict, stop your instance and use `npm start -- --web-port 4301 --engine-port 4302`. Open port 4301 in that case.

## Preview three observations

1. Wait for **Local engine online**. In **Bounded private upload**, use Tab to reach **Choose full flow source** and select `tests/fixtures/flowweft/C01/flows.csv`.
2. For **Choose matching descriptor**, select `tests/fixtures/flowweft/C04/positive.json`. It binds the CSV bytes, row count, parser and column mapping.
3. Press Enter on **Review import readiness**. The **Validated mapping** table should include `id.resp_p`. Look for **Rejected rows: 0/3**. Choose **Preview unique flows** to check that three observations remain.
4. Try `tests/fixtures/flowweft/C01/invalid-mapping.csv` with the same descriptor. Press **Review import readiness** again. The engine returns `SOURCE_SIZE_MISMATCH`. Re-select the original CSV and retry. For a column-specific error use the [explicit mapping walkthrough](../engineering/CLONE_TO_RUN.md#try-the-synthetic-csv-preview).

A preview stages bytes temporarily without committing a batch. The upload limit is 16 MiB, the descriptor limit is 6,144 bytes, and a preview can cover up to 10,000 rows. Durable performance was measured separately on 2,000 rows. See [capacity testing](../../README.md#measure-local-capacity).

## Complete the owner workflow

Stop the services with Ctrl+C. The following check creates a private, disposable workspace and uses the actual owner commands, embedded providers and Chromium. It runs in a fresh clone of your Git index, including any staged changes. Inspect the index first. Use a clean checkout for a reproducible run.

```sh
git diff --cached --stat
npx --no-install playwright install chromium
npm run test:clone
```

Use a prepared host with Chromium libraries and the pinned browser already installed if downloads are unavailable. Look for `"domainWorkflow":"local-owner-verified"` and all four checkpoints in the final JSON.

| Checkpoint | What to verify |
| --- | --- |
| `C30_PREVIEWS_OK` | CSV and Zeek inputs agree. Repeated rows keep their original IDs. A bad mapping fails and an invalid duration is quarantined. |
| `C30_INTERRUPT_RECOVERY_OK` | An interrupted write leaves revision 5 authoritative. Recovery restores readiness. |
| `C30_RESTART_OK` | After restart the 360 px view reproduces the earlier 1440 px review. |
| `C30_RESTORE_REPAIR_OK` | A restore to a new root reproduces the report. The reader detects a damaged partition and accepts the repaired copy. |

Expect **13 observed flows** across five partitions, including ten historical observations. The detector evaluates three observations and produces **one statistical finding**. Its 2,560-byte measurement exceeds a 1,283-byte threshold. This inference establishes neither intent nor a confirmed attack. Analyst labels are separate.

For a closer look, run `npm run test:journey` in the prepared checkout. See the [owner check](../engineering/PRIVATE_INSTALL.md) for how the scoped grants, backup and disposable store work. In a configured owner session use **Private read grant** and **Read authorized page**. Expand **Inspect flow** or **Explain finding** with Enter. **Clear private results** returns focus to the grant field. Request a fresh one-use grant for each page. The default preview session has no private store configured.

## Run owner steps individually on a busy machine

If the combined browser test reaches its deadline, keep the failed result for diagnosis. After the interactive preview, stop both services. From the prepared checkout, run the same owner driver one step at a time. The following subshell uses a new private temporary directory and synthetic inputs only. Never substitute a real workspace. The interruption and damage operations deliberately exercise a disposable writer and a restored test copy.

```sh
(
  set -eu
  umask 077
  demo=$(mktemp -d /tmp/flowweft-guide.XXXXXXXX)
  printf 'Private synthetic directory %s\n' "$demo"
  for step in prepare interrupt recover restore damage repair; do
    .venv/bin/python tests/clone_workflow.py "$step" "$demo"
  done
)
```

Compare the four receipts for preparation, recovery, restore and repair. Each must show revision 5, five partitions, 13 observed flows, one finding and the same report, feature and inference hashes. The interruption checkpoint is `after_partition_sync`. The damage receipt reports `STORAGE_CORRUPT`. Preserve the printed directory for diagnosis if a step fails. It contains disposable test signing material. Keep it private and remove only this synthetic directory when finished. This checks the owner path separately from the browser and clean-clone checks.

## Troubleshoot without losing evidence

| Symptom | Next action |
| --- | --- |
| `EMPTY_SOURCE` or `EMPTY_DESCRIPTOR` | Choose a nonempty file for the indicated picker. |
| `SOURCE_SIZE_MISMATCH` or `SOURCE_DIGEST_MISMATCH` | Restore the original file and its matching descriptor. Recheck the input origin before making a new descriptor. |
| `CANCELLED` | Escape inside the upload panel cancels an active transfer. Focus returns to the source picker. Retry when ready. |
| `ENGINE_UNAVAILABLE` or `ENGINE_PROVIDER_UNAVAILABLE` | Stop the services. Run `npm run doctor` and `npm run setup` with the pinned tools, then restart. Check [readiness](../../ops/diagnostics.md). |
| `STORAGE_CORRUPT` | Stop writes. Preserve the current store and validate a complete backup in a separate private directory before any recovery. Never overwrite a newer accepted revision with an older backup. |

Keep source files, workspace data, labels, exports, grants, signing keys and backups outside the repository and private to the OS owner. The owner controls retention of those files. Clearing a result only clears the browser view. Treat reports and derived data as sensitive. Read the [trust model](../security/THREAT_MODEL.md) before using any private source.

## Support and licensing

For reproducible non-sensitive problems, [open an issue](https://github.com/Parsa-Emami/Flowweft/issues) with the Git commit, platform, pinned tool versions, command and error code. Use synthetic inputs and omit raw logs, paths, tokens and real traffic. For vulnerabilities follow the [private reporting policy](../../SECURITY.md). Community support has no guaranteed response time.

FlowWeft source uses [Apache-2.0](../../LICENSE). The tutorial uses repository-authored CC0-1.0 fixtures. See [third-party notices](../../THIRD_PARTY_NOTICES.md), [contribution steps](../../CONTRIBUTING.md) and [local archive verification](ARTIFACTS.md). Local archive checks do not establish publisher identity.
