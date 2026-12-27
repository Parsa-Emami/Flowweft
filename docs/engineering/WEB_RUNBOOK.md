# FlowWeft local operations

Choose the instructions for the files you have.

| Layout | Use |
| --- | --- |
| Git checkout or extracted source | Run setup and start the integrated workspace below. |
| Extracted `flowweft-runtime.tar.gz` with `dist/web/` | Follow `docs/release/ARTIFACTS.md` for verification and the prebuilt launch. |
| Web-only package with `web/` and `release.json` | Use the optional web service at the end of this guide. It has no Python engine. |

## Start the local owner workspace

Use Linux x86_64 with glibc 2.28 or newer, including a supported Linux distribution on WSL2. The source build uses Node.js 24.19.0 or newer within Node 24, npm 11.17.0, CPython 3.15.3 as `python3.15` and uv 0.13.13. Native Windows, macOS and musl lack engine certification.

From the source root, run

```sh
npm run setup
npm start
```

Setup validates the toolchain, installs locked npm dependencies with lifecycle scripts disabled, runs `uv sync --frozen` into `.venv/`, checks provider versions and builds the browser assets. The first setup needs access to the dependencies or populated local caches. `npm run dev` starts only Vite on port 5173.

Wait for `flowweft_ready` and open http://127.0.0.1:4173. The supervisor starts the engine on 127.0.0.1:4174, waits for provider readiness, starts the web gateway and verifies the same-origin version route. A busy port, startup failure or unexpected child exit stops the supervisor and any running sibling. Ctrl+C or SIGTERM requests shutdown. Each child gets three seconds to stop before a forced kill, which the supervisor reports as a failure.

Keep both processes on loopback. To use different ports, start the supervisor with `npm start -- --web-port 4301 --engine-port 4302`. Check that instance from another terminal with

```sh
FLOWWEFT_WEB_URL=http://127.0.0.1:4301 FLOWWEFT_ENGINE_URL=http://127.0.0.1:4302 npm run doctor
```

## Check readiness

At the default ports use `npm run doctor` from the prepared source tree and `curl -i http://127.0.0.1:4173/api/v1/readiness` while running.

| GET request | Meaning |
| --- | --- |
| Web `/healthz` and `/readyz` | Web process liveness and availability of the web index, respectively |
| Engine `/healthz` and `/readyz` | Process liveness and FastAPI, Uvicorn, DuckDB and PyArrow checks |
| `/api/v1/health` and `/api/v1/version` | Provider health and runtime versions, also available via the gateway |
| `/api/v1/readiness` | Separate engine, provider and read-only owner storage status |

A 200 response with `storage: unconfigured` means preview mode. Only `storage: ready` confirms a successful check of the selected owner snapshot. On 503, check both processes, dependencies, owner configuration and writer activity before considering recovery. See `ops/diagnostics.md` in the source tree. The launcher and doctor retain historical `domainWorkflow: not_implemented` and doctor `coreReady: false` fields. Use the source-bound C30 evidence for the tested owner workflow.

## Local data boundaries

The gateway accepts only loopback hosts and fixed routes. Its POST allowlist under `/api/v1/` includes `contracts/validate`, `import/schema`, `import/upload`, `import/normalize`, `import/identity`, `import/readiness`, `storage/demo/commit` and `private/read`. API requests reject query strings. The demo write and private read require a matching origin, explicit owner configuration and a scoped grant. Leave public `engineEnabled` set to false. Public settings cannot confer access.

CSV and Zeek previews leave the authoritative workspace unchanged. Use the local owner tools for durable operations. Keep observed records, statistical inferences and analyst labels separate. Keep private workspaces, grants, backups and signing material outside the source and artifact directories. See `tests/release/security-matrix.md` and `docs/security/THREAT_MODEL.md` in the checkout.

## Verify a checkout

```sh
npm run check
npx --no-install playwright install chromium
npm run test:browser
npm run test:clone
npm run doctor
```

The clone check uses Git and the staged tree. It exercises the synthetic owner journey, including restart and restore. See `docs/engineering/PRIVATE_INSTALL.md` for its scope. No hosted service or published release follows from these checks.

## Optional web-only service

In a clean checkout after setup, `npm run package:web` creates `dist/release/`. Verify its separate checksum list inside the package with `sha256sum --check --strict SHA256SUMS.txt` and compare `release.json` with the expected source commit. Use an independently trusted copy of the checksums. From that directory, run a local smoke check with Node 24 using

```sh
node scripts/serve-web.mjs --root web --port 4308 --config ops/web/runtime-config.json --host 127.0.0.1
```

Expect HTTP 200 on `http://127.0.0.1:4308/readyz` and HTTP 503 on `/api/v1/readiness`. The service has no engine upstream. Never point it at owner data or add an engine URL to the unit.

For a reviewed private installation, the `ops/web/service.systemd` template assumes the verified web-only tree at `/srv/flowweft/current`, Node at `/usr/bin/node` and an unprivileged `flowweft-web` user and group with read access. Keep the prior verified web tree for rollback. Stop the smoke process before starting a unit on the same port.

The optional `ops/web/nginx.conf.template` targets only 127.0.0.1:4308. In a separate copy set the owned hostname and TLS certificate and key paths, leave external access denied by default, and validate with `nginx -t` before use. The proxy strips cookies and authorization headers. Never forward requests to ports 4173 or 4174. The package provisions no domain, certificate, account or private engine deployment.
