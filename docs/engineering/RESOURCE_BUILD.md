# FlowWeft resource and source-build guide

This guide is the human-readable companion to `toolchain-lock.json`. The lock file is authoritative for exact versions, source revisions, licenses, artifact URLs and integrity digests.

## Verified profile

- Web runtime: Node.js 24.19.0 with its bundled npm 11.17.0.
- Engine runtime target: CPython 3.15.3 on Linux x86_64 with glibc 2.28 or newer.
- Python tooling: uv 0.13.13.
- Local API framework: FastAPI 0.166.0.
- Embedded analytical store: DuckDB 2.0.1.
- Arrow/Parquet: PyArrow 26.0.1, Parquet specification release 2.14.0, writer compatibility argument 2.6.
- Native source-build tools: GCC 15.2.0, CMake 4.5.1 and Ninja 1.13.2. Rust 1.100.1 is needed only when rebuilding uv from source.

The verified engine platform is Linux x86_64. PyArrow's selected wheel requires glibc 2.28 or newer. CI uses the explicit `ubuntu-26.04` runner label rather than `ubuntu-latest`; GitHub still manages patch-level hosted-runner image revisions, so the hosted OS image itself is not claimed to be immutable. Other operating systems and architectures need their own pinned artifacts and acceptance evidence before they are declared supported for the full engine.

## Integrity and version probes

Run the metadata-only check on a clean clone:

```sh
npm ci --ignore-scripts
npm run verify:resources
```

Run the full Linux resource probe in an environment with `tar`, `unzip`, GCC, GNU make and the CPython build headers/libraries installed:

```sh
npm run verify:resources:full
```

The full probe downloads only pinned artifacts, checks each digest against the independently published upstream checksum, builds CPython 3.15.3 from its verified source archive, runs Node/npm/Python/uv/CMake/Ninja version probes, installs the pinned Python wheels without transitive dependency resolution, and exercises a small local DuckDB ↔ PyArrow Parquet round trip. It does not execute the FlowWeft domain engine.

C02 does not create `uv.lock`: the Python engine package manifest is introduced by C03. C03 must add a committed `pyproject.toml` and `uv.lock`, then use `uv sync --frozen` in CI. Until then, C02 records and probes the exact primary Python runtime artifacts without claiming a complete transitive Python dependency lock.

## Source-build routes

- Node.js: verify `node-v24.19.0.tar.gz`, then use the upstream `./configure` and `make -j2` build flow. The C02 CI verifies the official Linux binary rather than rebuilding Node.
- CPython: verify `Python-3.15.3.tar.xz`, then run `./configure --prefix=<prefix> --with-ensurepip=install`, `make -j2`, and `make install`. This route is exercised in C02 CI.
- uv: verify the pinned source archive and build with Rust 1.100.1 using `cargo build --release --locked`. C02 CI verifies the official prebuilt binary.
- DuckDB: verify the pinned PyPI source distribution and build a wheel with `python -m pip wheel --no-deps --no-binary=duckdb duckdb==2.0.1`; use the pinned GCC/CMake/Ninja toolchain.
- PyArrow: verify the Apache Arrow 26.0.1 source release and follow the official Arrow Python build instructions to build Arrow C++ and PyArrow with the pinned GCC/CMake/Ninja toolchain.
- FastAPI: verify the pinned PyPI source distribution and build with `python -m pip wheel --no-deps --no-binary=fastapi fastapi==0.166.0`; no native compiler is required.

Do not replace a pinned version with `latest`, a range, an unverified mirror or a floating container image. Any version update must update the official source URL, digest, license evidence, platform support, probes and regression fixtures together.

## Architecture and scope boundaries

The runtime remains local-first: DuckDB is embedded, Parquet is stored locally, and the local API is intended to bind to loopback. No cloud provider, managed database, paid report importer or container image is required. Filesystem/network privilege enforcement belongs to later runtime/security acceptance tasks. The 2 vCPU / 4 GiB RAM / 20 GiB free-disk values remain unmeasured planning targets until C28.

The engine is not implemented by C02. C02 locks its prerequisites; engine execution, parser correctness, tenant/workspace isolation, resource limits and recovery are accepted by later tasks.


The resource validator accepts only the SPDX expressions listed in the lock's approved-license policy and requires an explicit redistribution obligation for every runtime and build resource. Unknown or restricted required-resource licenses are blockers. C02 uses a real `package-lock.json`; the complete Python transitive lock (`pyproject.toml` and `uv.lock`) is introduced in C03 alongside the actual engine package manifest.


## C03 local engine runtime

- ASGI server: Uvicorn 0.56.0, immutable source revision and BSD-3-Clause license recorded in the resource lock.
- Test runner: pytest 9.2.0 (development-only; not shipped as a runtime service).
- Python dependencies are fully resolved in `uv.lock`; use only `uv sync --frozen` and `uv run --frozen` for repository workflows.
- `npm run setup` verifies Node/npm, CPython, uv and Linux/glibc support, runs `npm ci --ignore-scripts`, performs `uv sync --frozen`, probes the installed providers and builds the web workspace.
- `npm start` supervises the local Python engine on 127.0.0.1:4174 and the web shell on 127.0.0.1:4173. Both are local-only; the web process proxies only the explicit read-only health/version routes.
- C03 does not implement flow parsing, batch ingestion, durable storage, analytics, user authentication or production deployment. Those capabilities remain later acceptance tasks.
