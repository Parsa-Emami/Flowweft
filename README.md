# FlowWeft

[![Source](https://github.com/Parsa-Emami/Flowweft/actions/workflows/contracts.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Flowweft/actions/workflows/contracts.yml?query=branch%3Amain) [![Plan](https://github.com/Parsa-Emami/Flowweft/actions/workflows/plan.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Flowweft/actions/workflows/plan.yml?query=branch%3Amain) [![Web](https://github.com/Parsa-Emami/Flowweft/actions/workflows/web.yml/badge.svg?branch=main)](https://github.com/Parsa-Emami/Flowweft/actions/workflows/web.yml?query=branch%3Amain)

Open-source local-first web application under [Apache-2.0](LICENSE).

The browser previews bounded CSV and Zeek batches, including field mapping, row counts and provenance. The local Python engine supports owner-scoped Parquet storage, DuckDB queries and statistical analysis. Private reads use one-use grants. The [clean clone check](docs/engineering/PRIVATE_INSTALL.md) exercises this local workflow. Public release has separate requirements.

[Follow the local owner tutorial](docs/release/USER_GUIDE.md) to preview three synthetic flows, run the complete import and recovery check, and distinguish observations from a statistical finding. For help see [support](docs/release/USER_GUIDE.md#support-and-licensing) or [private security reporting](SECURITY.md).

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

Stop the running services first. Review staged changes before the clean clone.

```sh
npm run check
npx --no-install playwright install chromium
npm run test:browser
npm run test:clone
npm run doctor
```

The engine uses the committed Python dependency graph in `uv.lock` and binds to loopback. The gateway allows status reads and specific POST operations. See the [access matrix](tests/release/security-matrix.md) and [local trust model](docs/security/THREAT_MODEL.md) before enabling private reads.

## Measure local capacity

After setup, run `npm run --silent benchmark:local` on Linux x86-64. The command creates a temporary synthetic workspace and writes a JSON report to standard output. It accepts no traffic captures, network targets or workspace arguments. Keep the output outside the checkout when comparing source identities.

The workload checks a 2,000-row commit, query, statistical result and replay after restart. It also measures rejection of a 10,001-row input, cancellation and a busy writer. The [browser test](tests/browser/workload.spec.ts) checks a separate 10,000-row readiness preview. A preview does not persist data. See the [scenario](tests/scenarios/target-workload.json) for the measurement scope. Run the benchmark on the intended host before choosing a batch size.

## Build a local distribution

From a clean checkout after setup, run `bash scripts/package.sh`. Follow the [artifact guide](docs/release/ARTIFACTS.md) to verify and unpack the source and runtime archives. Each release candidate includes the Python engine, the browser UI, synthetic examples, dependency locks, notices and an inventory. Install the locked Python dependencies on the target host. The separate `npm run package:web` command builds only the web shell.

## Product roadmap

The [local-owner check](plans/commits/C30.md) covers one Linux machine. The [public OSS release](plans/commits/C40.md) also requires published artifacts and a clean installed workflow. Use `npm run plan -- status` for the current evidence count.

- [Commit roadmap](plans/COMMIT_ROADMAP.md)
- [Clone-to-run guide](docs/engineering/CLONE_TO_RUN.md)
- [Engine lifecycle](docs/engineering/ENGINE_LAUNCH.md)
- [Web operations](docs/engineering/WEB_RUNBOOK.md)
- [Runtime resource lock](docs/engineering/toolchain-lock.json)
- [Third-party inventory](THIRD_PARTY_NOTICES.md)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Open-source contract](OPEN_SOURCE.md)

No database schema, migration, .env file or Dockerfile is changed by C03.
