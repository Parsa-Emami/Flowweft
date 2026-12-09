# FlowWeft web and local-engine runbook

## Supported local profile

The integrated C03 engine target is Linux x86_64 with glibc 2.28 or newer. Required tools: Node.js 24.19.0 or newer within Node 24, npm 11.17.0, CPython 3.15.3 and uv 0.13.13. A supported Linux distribution under WSL2 is acceptable. Native Windows, macOS and musl are not certified for the engine runtime yet.

## Setup and integrated launch

```sh
npm run setup
npm start
```

Setup validates the exact tools and platform, installs web dependencies with lifecycle scripts disabled, installs the committed Python dependency graph using `uv sync --frozen`, verifies provider imports/versions and builds the browser workspace. The Python virtual environment is project-local at `.venv/`. No global runtime install, trust-store change or user-data deletion occurs.

The supervisor starts:
- Web process: 127.0.0.1:4173.
- Engine process: 127.0.0.1:4174.

The engine starts first. The supervisor waits for its provider readiness, starts the web server with a fixed loopback upstream, verifies web readiness and the same-origin engine version response, then emits a single `flowweft_ready` record. If either child exits unexpectedly, the sibling is terminated and the supervisor exits nonzero. An occupied engine port fails before child startup; an occupied web port after engine startup causes the engine to be cleaned up. SIGINT/SIGTERM signals each directly supervised child; each child has a three-second graceful window and a one-second SIGKILL fallback. The current web and engine processes do not spawn secondary workers. A forced kill during an otherwise normal shutdown fails the supervisor.

Ports may be changed without changing the bind address:

```sh
npm start -- --web-port 4301 --engine-port 4302
npm run doctor
```

`npm run doctor` verifies the committed Python lock, exact toolchain and installed providers, then probes whether the web service, engine and same-origin version route are currently running. It accepts only loopback diagnostic overrides (`FLOWWEFT_WEB_URL`, `FLOWWEFT_ENGINE_URL`). Stopped services are reported as `stopped` without being confused with a broken installation; domain readiness remains `not_implemented` and `coreReady` remains false.

Do not expose the engine port through a public interface or bind it to 0.0.0.0. The web server accepts loopback Host values only and proxies exactly two read-only endpoints to a validated `http://127.0.0.1:<port>` target.

## Endpoint contract

| Service | Endpoint | Meaning |
|---|---|---|
| Web | `GET /healthz` | Web process liveness only |
| Web | `GET /readyz` | Built web assets and configuration readiness only |
| Web proxy | `GET /api/v1/health` | Provider-backed engine health |
| Web proxy | `GET /api/v1/version` | Typed runtime/provider versions |
| Engine | `GET /healthz` | Process liveness |
| Engine | `GET /readyz` | FastAPI/Uvicorn/DuckDB/PyArrow version and provider probes |
| Engine | `GET /api/v1/health` | Provider readiness |
| Engine | `GET /api/v1/version` | Runtime and provider metadata |

Only the two documented API routes are proxied. Unsupported API paths return 404, unavailable upstream returns 503, non-GET methods return 405 and query parameters are rejected. No CORS policy or arbitrary reverse-proxy path is enabled. FastAPI docs, ReDoc and OpenAPI routes are disabled. The engine Host allowlist is 127.0.0.1/localhost.

The `engineEnabled` public config field remains false: it gates domain operations and cannot enable business behavior from the browser. Runtime health/version availability is not domain-engine readiness.

## Development and packaging

`npm run dev` runs only Vite on port 5173. It is frontend-only and does not start the Python engine. Use `npm start` for the integrated workflow.

`npm run package:web` creates a web-only static artifact in `dist/release`. It does not bundle the Python engine and must not be deployed as a complete engine runtime. The existing `ops/web/service.systemd` unit is likewise a web-only serving unit until a separately reviewed private-engine deployment task adds an engine service and data lifecycle.

## Verification

```sh
npm run check
npx --no-install playwright install chromium
npm run test:browser
npm run test:clone
npm run doctor
```

The checks include frozen dependency lock validation, Python unit/ASGI tests, Node regressions, actual child-process startup/shutdown, occupied ports, child crash cleanup, browser same-origin engine status and a real clean Git clone. They do not certify CSV/Zeek parsing, flow-batch semantics, analysis quality, durable storage, multi-user authorization, backup/restore or production deployment.

## Current product boundary

C03 provides only local lifecycle, provider readiness and typed runtime metadata. The UI explicitly reports that domain flow analysis is not implemented. C04 defines typed flow-batch input/results. Later tasks implement parsing, domain operations, storage, isolation, bounded resource use, recovery and production operations.

## Private hosting boundary

Do not use the old web-only systemd unit as a complete engine deployment. A future private-engine deployment task must define the unprivileged engine service, managed data paths, TLS proxy, authentication/authorization, secrets, retention, backup/restore and rollback. No domain, host, certificate or credentials are provisioned by this source change.

## Evidence

Run `python3 scripts/source_identity.py --check` for the historical OSS source proof. C03 runtime evidence is recorded separately in `docs/evidence/C03.json`; passing it does not change `core_ready: false`.
