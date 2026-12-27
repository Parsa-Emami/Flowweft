# Local health and readiness

Use `npm start` after setup. Open the local workspace and refresh the
readiness panel when checking a repair. To inspect the same snapshot directly,
run `curl -i http://127.0.0.1:4173/api/v1/readiness` with the configured web
port. The request takes no query string, body or grant.

| Check | What it establishes |
| --- | --- |
| Web `/healthz` | The web process can respond. |
| Web `/readyz` | The web workspace has an index file. |
| Engine `/healthz` | The loopback Python service is alive. |
| Engine `/readyz` | The pinned providers can exchange an in-memory Parquet table and query it through DuckDB. |
| Web `/api/v1/readiness` | The engine returned a validated status for providers and the owner-configured store. |

## Interpret a result

HTTP 200 means the enabled checks succeeded. The `unconfigured` storage
state means preview mode with no owner store selected. It cannot establish
private data availability. Only `storage: ready` confirms that the existing
manifest and referenced files passed the read-only check at that moment.
The check issues no read grants and returns no records or inference.

HTTP 503 means a required check failed or could not finish. The gateway
reports all three checks unavailable if it cannot validate an engine reply.
A provider failure can coexist with a running engine. A private store can
be unavailable while providers still work. A busy writer can make the check
temporarily unavailable. Never infer data loss from a single failed probe.

1. Check that both local processes are running. Verify the selected ports
   and run `npm run doctor` to check the pinned dependencies.
2. If a private store is intended, check the owner configuration for the
   workspace, store and grant directories. Only the local server sets them.
   Keep paths private and check directory ownership and permissions.
3. Let active writes finish and refresh. If the check still fails, preserve
   the latest acknowledged snapshot. Follow the owner recovery procedure
   separately before retrying. This endpoint never initializes a store,
   publishes a new manifest or removes orphan files.
4. Recheck after restart. Use the ordinary scoped read workflow separately
   to confirm the intended view.

## Limits and logging

The engine admits one readiness probe at a time. Store inspection uses
a nonblocking lock and a cooperative 1.5-second deadline. The gateway
allows five seconds and at most 1,024 response bytes. Its diagnostic event
contains only the three enumerated states and a fixed event name. It logs
changes only, up to 24 events per web process. The cap does not stop checks.
Response bodies, query strings, owner paths, account names and raw exceptions
do not belong in diagnostic logs. Record the status and the code version
when reporting an issue. Do not paste tokens or private data.

Run `node --test tests/web/engine-readiness.test.mjs` after setup,
`uv run --frozen python -m pytest tests/test_operations_readiness.py` and
`npm run test:browser -- tests/browser/diagnostics.spec.ts` to reproduce.
The results apply to the single-owner loopback profile.
