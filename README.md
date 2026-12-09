# FlowWeft

[![Source](https://github.com/Parsa-Emami/Flowweft/actions/workflows/contracts.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Flowweft/actions/workflows/contracts.yml?query=branch%3Amain) [![Plan](https://github.com/Parsa-Emami/Flowweft/actions/workflows/plan.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Flowweft/actions/workflows/plan.yml?query=branch%3Amain) [![Web](https://github.com/Parsa-Emami/Flowweft/actions/workflows/web.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Flowweft/actions/workflows/web.yml?query=branch%3Amain)

Open-source local-first web application under [Apache-2.0](LICENSE).

**Current capability:** integrated local web + Python runtime smoke (health/version/provider readiness). **Domain flow parsing, ingestion, analysis and durable storage are not implemented yet.** Passing runtime checks is not a product-readiness claim.

## Requirements

- Linux x86_64 with glibc 2.28 or newer (WSL2 with a supported Linux distribution is acceptable).
- Git.
- Node.js 24.19.0 or newer within Node 24, with npm 11.17.0.
- CPython 3.15.3.
- uv 0.13.13.

Other operating systems and architectures are not certified for the full engine runtime yet. The Python interpreter and uv are explicit prerequisites; setup does not silently install global runtimes, alter system trust or delete user data.

## Clone, prepare and run

```sh
git clone https://github.com/Parsa-Emami/Flowweft.git
cd Flowweft
npm run setup
npm start
```

Open http://127.0.0.1:4173. One setup command installs the committed npm and Python dependency graphs, verifies the exact runtime/provider versions and builds the browser workspace. Start supervises both local services and stops both on Ctrl+C/SIGTERM.

- Web shell: http://127.0.0.1:4173
- Engine loopback: http://127.0.0.1:4174
- Same-origin engine status: http://127.0.0.1:4173/api/v1/version
- Web liveness/readiness: `/healthz` and `/readyz`
- Engine liveness/readiness: `/healthz` and `/readyz` on port 4174

Change ports with `npm start -- --web-port 4301 --engine-port 4302`. `npm run doctor` checks the prepared toolchain and local environment. `npm run dev` runs the frontend-only Vite development server; use `npm start` for the integrated engine workflow.

## Checks

```sh
npm run check
npx --no-install playwright install chromium
npm run test:browser
npm run test:clone
npm run doctor
```

The Python dependency graph is committed in `uv.lock` and installed with `uv sync --frozen`. The engine binds only to loopback; the web proxy allows only read-only `GET /api/v1/health` and `GET /api/v1/version`. There is no arbitrary proxy, public engine bind, upload route or domain operation.

## Product roadmap

The first full locally usable product is gated by [C30](plans/commits/C30.md). Complete published OSS v1 is gated by [C40](plans/commits/C40.md). These are future evidence gates, not current capability claims.

- [Commit roadmap](plans/COMMIT_ROADMAP.md)
- [Clone-to-run guide](docs/engineering/CLONE_TO_RUN.md)
- [Engine lifecycle](docs/engineering/ENGINE_LAUNCH.md)
- [Web operations](docs/engineering/WEB_RUNBOOK.md)
- [Runtime resource lock](docs/engineering/toolchain-lock.json)
- [Third-party inventory](THIRD_PARTY_NOTICES.md)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Open-source contract](OPEN_SOURCE.md)

No database schema, migration, .env file or Dockerfile is changed by C03.
