# C03 local engine launch and process contract

## Process topology

```text
npm start
  └─ scripts/start-local.mjs (supervisor)
      ├─ .venv/bin/python -m flowweft
      │    └─ Uvicorn / FastAPI on 127.0.0.1:4174
      └─ node scripts/serve-web.mjs
           └─ static React workspace on 127.0.0.1:4173
                └─ allowlisted same-origin GET proxy to 127.0.0.1:4174
```

The supervisor is the only supported integrated start command. It validates the prepared venv and built web artifact, checks the engine port, starts the engine first, waits for provider readiness, checks the web port, starts the web process and validates the same-origin version response. It does not run a shell command or accept a configurable external upstream.

## Fixed endpoints

| URL | Contract |
|---|---|
| `127.0.0.1:4174/healthz` | Engine liveness |
| `127.0.0.1:4174/readyz` | Exact provider versions and local DuckDB/Arrow probe |
| `127.0.0.1:4174/api/v1/health` | Typed provider readiness |
| `127.0.0.1:4174/api/v1/version` | Runtime/provider version response |
| `127.0.0.1:4173/healthz` | Web liveness |
| `127.0.0.1:4173/readyz` | Web static asset readiness |
| `127.0.0.1:4173/api/v1/health` | Same-origin health proxy |
| `127.0.0.1:4173/api/v1/version` | Same-origin version proxy |

Only the two documented GET API routes are proxied. Unknown routes return 404; unsupported methods return 405; queries are rejected; an unavailable engine returns 503. The web server validates the upstream as plain HTTP on the literal IPv4 loopback address with a valid explicit port. It never forwards cookies, authorization headers, arbitrary request bodies or client-selected upstreams.

## Security and readiness boundary

- Engine binds to 127.0.0.1 only; the CLI rejects non-loopback hosts.
- FastAPI TrustedHost middleware allows only 127.0.0.1 and localhost.
- Interactive docs, ReDoc and OpenAPI are disabled.
- No CORS middleware or upload/analysis routes are enabled.
- The browser reads only same-origin runtime metadata and displays provider state.
- Domain operations remain disabled; `domain_workflow=not_implemented` is returned explicitly.
- Liveness does not imply provider readiness; web readiness does not imply engine readiness.
- C03 does not implement authentication, filesystem sandboxing, data retention, batch processing or production service deployment.

## Failure and shutdown

- Engine port occupied: fail before spawning children.
- Engine process cannot start or fails provider readiness: stop startup and exit nonzero.
- Web port occupied after engine startup: terminate the already-started engine and exit nonzero.
- Child exits unexpectedly: mark supervisor failed, terminate sibling, exit nonzero.
- SIGINT/SIGTERM: send SIGTERM to each directly supervised child, wait up to three seconds per child, then SIGKILL with a one-second bounded fallback. The web and engine are direct children; neither spawns a secondary worker process. A forced kill on a normal shutdown is treated as an operational failure.
- Startup readiness deadline: fail and clean up started children.
- Repeated start after clean shutdown: same versioned runtime contract, no state mutation.

Use `npm start -- --web-port 4301 --engine-port 4302` to select ports while preserving loopback binding. The old `npm run dev` is frontend-only; `npm run package:web` produces a web-only artifact and does not bundle this engine.
