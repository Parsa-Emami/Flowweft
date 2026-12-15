# C03 bootstrap contract

This document describes the setup procedure; measured command results belong in `docs/evidence/C03.json`.

## Required host

- Linux x86_64 with glibc 2.28 or newer.
- Node.js 24.19.0 or newer within major 24.
- npm 11.17.0.
- CPython 3.15.3.
- uv 0.13.13.
- Git.

CPython and uv are explicit prerequisites. The bootstrap does not install system runtimes, use a floating download, alter certificates, elevate privileges or delete user data.

## Single setup entrypoint

`npm run setup` performs the following ordered operations and stops on the first failure:

1. Validate Node/npm, Python/uv, Linux architecture and glibc.
2. Validate that pyproject.toml and uv.lock are present.
3. Install the web dependency graph using `npm ci --ignore-scripts --no-fund`.
4. Install the Python graph into the project-local `.venv` using `uv sync --frozen --python <verified-python>`.
5. Run a real Python/provider metadata probe through `uv run --frozen`.
6. Build the browser workspace.

There is no fallback to an unpinned resolver, system-wide pip, arbitrary shell script or silent dependency downgrade. A failure is nonzero and names the failing stage; after correcting the environment, rerun the same command. Setup is idempotent.

Options:

- `npm run setup -- --check`: validate prerequisites and show planned commands without mutating the environment.
- `npm run setup -- --skip-install`: build only when both node_modules and .venv already exist.
- `npm run doctor`: inspect the actual prerequisites, installed provider versions, built web assets and project readiness. It does not claim domain readiness.

## Local state and cleanup

- npm packages: `node_modules/` (ignored).
- Python packages: `.venv/` (ignored).
- Web build: `dist/` (ignored).
- pytest caches and bytecode: ignored.
- Source lockfiles: package-lock.json and uv.lock (committed).

The setup command does not remove the venv or user files. To deliberately recreate the local Python environment, the operator may remove `.venv/` manually and rerun setup. No database or user data exists in this C03 runtime smoke.

## CI reproduction

CI installs the pinned CPython using the version file and downloads the exact uv release asset from the C02 resource lock, verifies its SHA-256, then runs:

```sh
uv lock --check
npm run setup
npm run check
npm run test:browser
npm run test:clone
npm run package:web
```

The lock is never regenerated during normal setup or verification. A dependency update must be reviewed, regenerated with the pinned uv version, committed and re-tested.

The doctor command also verifies the committed Python lock with `uv lock --check` and probes the default loopback web/engine endpoints. For non-default local ports, set `FLOWWEFT_WEB_URL` and `FLOWWEFT_ENGINE_URL` to explicit `http://127.0.0.1:<port>` origins; arbitrary hosts are ignored. A stopped service is reported as `stopped` but does not fail an otherwise prepared development environment. A ready service is reported separately from the domain workflow, which remains `not_implemented`.


## C03 acceptance result — 2026-12-09

The measured acceptance record is [`docs/evidence/C03.json`](../evidence/C03.json). The exact tested source identity is `sha256:292d619fe6fcc2fa7ef39dbebca6c102d1f3ca66135112720778ca1333d3ea81`.

- Node regression: **41/41 passed**.
- Python engine tests: **13/13 passed**.
- Playwright: **2/2 passed**.
- Clean-clone setup, integrated startup and shutdown: **passed**.
- `npm run setup`, `npm run check`, `npm run doctor` and web-only packaging: **passed**.
- Repository contracts, plan consistency and resource-lock workflows: **passed**.

The verified readiness level is `ENGINE_RUNTIME_SMOKE`, not product readiness. The domain workflow remains `not_implemented`, and `core_ready` remains `false`. C04 is the next task.
