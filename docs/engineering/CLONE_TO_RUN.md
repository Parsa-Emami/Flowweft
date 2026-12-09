# FlowWeft: clone to run

## Supported local profile

C03's integrated engine target is Linux x86_64 with glibc 2.28 or newer (including a supported Linux distribution under WSL2). Install Git, Node.js 24.19.0 or newer within Node 24 with npm 11.17.0, CPython 3.15.3 and uv 0.13.13. macOS, native Windows and musl are not certified for the engine runtime yet.

## One-command setup and start

```sh
git clone https://github.com/Parsa-Emami/Flowweft.git
cd Flowweft
npm run setup
npm start
```

Open http://127.0.0.1:4173. Setup performs:

1. Exact Node/npm/Python/uv/platform checks.
2. `npm ci --ignore-scripts` against package-lock.json.
3. `uv sync --frozen` against the committed Python graph into the project-local .venv.
4. A real import/version/provider probe for FastAPI, Uvicorn, DuckDB and PyArrow.
5. The production web build.

No second hidden terminal is required after the documented prerequisites are installed. Setup is idempotent and safe to rerun. It does not install runtimes globally, change the system trust store or delete user files. A partial failure is explicit; fix the reported prerequisite and rerun `npm run setup`.

## Supervised local services

- Web shell: 127.0.0.1:4173.
- Python ASGI engine: 127.0.0.1:4174.
- Same-origin API proxy: only `GET /api/v1/health` and `GET /api/v1/version`.
- Web health: `/healthz`, `/readyz`.
- Engine health: `/healthz`, `/readyz` on port 4174.

`npm start` starts the engine first, waits for provider readiness, starts the web process, verifies the same-origin version route, and supervises both children. An occupied port, child crash or startup timeout fails closed and terminates any sibling process already started. Ctrl+C/SIGTERM gracefully stops both processes, with a bounded SIGKILL fallback.

```sh
npm start -- --web-port 4301 --engine-port 4302
npm run doctor
```

`npm run doctor` reports the actual selected toolchain, project-local environment, web build and engine preparation. It always reports `coreReady: false` until later product acceptance.

## Current product boundary

C03 implements local process lifecycle, runtime metadata and provider readiness. The UI reports whether the engine is online but explicitly states that domain flow analysis is not implemented. There is no flow-batch ingestion, parser, statistical analysis, report generation, durable storage or authentication in C03. C04 owns typed flow-batch inputs/results; later tasks add domain workflows, storage, isolation and recovery.

`npm run dev` is frontend-only and does not supervise the Python engine. `npm run package:web` remains a web-only artifact and does not bundle the engine. Do not deploy that static artifact as a full engine service.

## Verification

```sh
npm run check
npx --no-install playwright install chromium
npm run test:browser
npm run test:clone
npm run doctor
```

The clone smoke test creates an actual Git clone of the staged/committed source, runs the same setup command, starts both services, calls the same-origin engine API and verifies clean shutdown. It does not certify domain analysis or production isolation.

## Full-product endpoint

C30 proves clone-to-value and restart/restore for the complete supported workflow. C40 proves published OSS v1. Hardware planning target remains 2 vCPU / 4096 MiB RAM / 20480 MiB free disk and is not measured until C28. See each task contract and [runtime requirements](../../ops/runtime-requirements.json).
