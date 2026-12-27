# FlowWeft third-party notices

FlowWeft source, including its parsers and statistical detector, is distributed under Apache-2.0. See `LICENSE` and `NOTICE`. The synthetic examples under `tests/fixtures/flowweft` carry CC0-1.0 declarations. The release uses no third-party dataset or rule pack.

This source index accompanies the locked build recipes. The packaged copy of `THIRD_PARTY_NOTICES.md` appends the license and notice files from the prepared Linux x86-64 checkout, including PyArrow's LICENSE and NOTICE. The same copy and `sbom.cdx.json` accompany the runtime archive and appear inside it. The source archive retains this index.

## Bundled browser code

The web assets contain React 19.3.1, React DOM 19.3.1 and Scheduler 0.28.0. Generated helpers include the Vite 8.3.4 module preload code and Rolldown 1.2.14 wrapper. Each package declares MIT. The packaged notices include all five license files and Rolldown's THIRD-PARTY-LICENSE.

## Python packages

Install the locked wheels separately with `uv sync --frozen`. The archives omit installed environments and package caches. The SBOM records distribution URLs and SHA-256 hashes from `uv.lock` for the installed wheel tags. License declarations come from wheel metadata. DuckDB supplies a LICENSE file and its MIT declaration comes from the reviewed toolchain lock. The Windows-only pytest dependency Colorama is outside this Linux inventory.

| Resource | Version | License | Role |
|---|---:|---|---|
| `annotated-doc` | 0.0.7 | MIT | Runtime |
| `annotated-types` | 0.8.0 | MIT | Runtime |
| `anyio` | 4.16.0 | MIT | Runtime |
| `click` | 8.5.1 | BSD-3-Clause | Runtime |
| `duckdb` | 2.0.1 | MIT | Runtime |
| `fastapi` | 0.166.0 | MIT | Runtime |
| `h11` | 0.16.0 | MIT | Runtime |
| `idna` | 3.21 | BSD-3-Clause | Runtime |
| `iniconfig` | 2.3.1 | MIT | Test |
| `opentelemetry-api` | 1.46.1 | Apache-2.0 | Runtime |
| `packaging` | 26.4 | Apache-2.0 OR BSD-2-Clause | Test |
| `pluggy` | 1.7.0 | MIT | Test |
| `pyarrow` | 26.0.1 | Apache-2.0 | Runtime |
| `pydantic` | 2.14.4 | MIT | Runtime |
| `pydantic-core` | 2.50.5 | MIT | Runtime |
| `pygments` | 2.21.0 | BSD-2-Clause | Test |
| `pytest` | 9.2.0 | MIT | Test |
| `starlette` | 1.10.0 | BSD-3-Clause | Runtime |
| `typing-extensions` | 4.16.0 | PSF-2.0 | Runtime |
| `typing-inspection` | 0.4.5 | MIT | Runtime |
| `uvicorn` | 0.56.0 | BSD-3-Clause | Runtime |

## Host and source-build resources

The archives omit host binaries. The Parquet entries describe the specification and writer compatibility setting. See `docs/engineering/toolchain-lock.json` for pinned sources, license references and obligations, and `docs/engineering/RESOURCE_BUILD.md` for source-build options.

| Resource | Version | License | Role / provenance |
|---|---:|---|---|
| Node.js | 24.19.0 | MIT | Web runtime. official Node release and signed SHASUMS |
| npm | 11.17.0 | Artistic-2.0 | Bundled with the pinned Node.js release |
| CPython | 3.15.3 | PSF-2.0 | Engine runtime. Python.org source release with SHA-256 and Sigstore metadata |
| uv | 0.13.13 | MIT OR Apache-2.0 | Python dependency/toolchain manager. signed upstream release and artifact digest |
| Parquet format spec | 2.14.0 | Apache-2.0 | Immutable upstream source revision. separate from the writer compatibility level |
| Parquet writer compatibility | 2.6 | Apache-2.0 | PyArrow writer compatibility argument. not the Parquet specification release number |
| GCC | 15.2.0 | GPL-3.0-or-later WITH GCC-exception-3.1 | Native source-build compiler. official GNU source digest recorded |
| CMake | 4.5.1 | BSD-3-Clause | Native source-build system. official release binary digest recorded |
| Ninja | 1.13.2 | Apache-2.0 | Native build executor. official release binary digest recorded |
| Rust | 1.100.1 | MIT OR Apache-2.0 | Optional uv source-build compiler. immutable source revision recorded |

## Dependency review

The packaging step verifies the three lock digests and the per-file SHA-256 values in `scripts/release-licenses.json` against locally installed materials. Review changed upstream licenses, notices and bundled helpers before updating these pins and this index. Required components must satisfy the approved license policy. The SBOM marks test and build-only packages as excluded from runtime scope.

## npm lock inventory

`package-lock.json` records the following declarations, including optional packages for other platforms. Only the five packages listed under bundled browser code contribute browser code to this release.

| Resource | Version | Declared license |
|---|---|---|
| `@oxc-project/types` | 0.154.0 | MIT |
| `@playwright/test` | 1.64.1 | Apache-2.0 |
| `@rolldown/binding-android-arm-eabi` | 1.2.14 | MIT |
| `@rolldown/binding-android-arm64` | 1.2.14 | MIT |
| `@rolldown/binding-darwin-arm64` | 1.2.14 | MIT |
| `@rolldown/binding-darwin-x64` | 1.2.14 | MIT |
| `@rolldown/binding-freebsd-x64` | 1.2.14 | MIT |
| `@rolldown/binding-linux-arm-gnueabihf` | 1.2.14 | MIT |
| `@rolldown/binding-linux-arm64-gnu` | 1.2.14 | MIT |
| `@rolldown/binding-linux-arm64-musl` | 1.2.14 | MIT |
| `@rolldown/binding-linux-ppc64-gnu` | 1.2.14 | MIT |
| `@rolldown/binding-linux-s390x-gnu` | 1.2.14 | MIT |
| `@rolldown/binding-linux-x64-gnu` | 1.2.14 | MIT |
| `@rolldown/binding-linux-x64-musl` | 1.2.14 | MIT |
| `@rolldown/binding-openharmony-arm64` | 1.2.14 | MIT |
| `@rolldown/binding-win32-arm64-msvc` | 1.2.14 | MIT |
| `@rolldown/binding-win32-x64-msvc` | 1.2.14 | MIT |
| `@rolldown/pluginutils` | 1.0.1 | MIT |
| `@types/react` | 19.3.0 | MIT |
| `@types/react-dom` | 19.3.0 | MIT |
| `@typescript/typescript-aix-ppc64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-darwin-arm64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-darwin-x64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-freebsd-arm64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-freebsd-x64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-linux-arm` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-linux-arm64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-linux-loong64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-linux-mips64el` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-linux-ppc64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-linux-riscv64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-linux-s390x` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-linux-x64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-netbsd-arm64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-netbsd-x64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-openbsd-arm64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-openbsd-x64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-sunos-x64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-win32-arm64` | 7.0.2 | Apache-2.0 |
| `@typescript/typescript-win32-x64` | 7.0.2 | Apache-2.0 |
| `csstype` | 3.2.3 | MIT |
| `detect-libc` | 2.1.2 | Apache-2.0 |
| `fdir` | 6.5.0 | MIT |
| `fsevents` | 2.3.3 | MIT |
| `lightningcss` | 1.33.0 | MPL-2.0 |
| `lightningcss-android-arm64` | 1.33.0 | MPL-2.0 |
| `lightningcss-darwin-arm64` | 1.33.0 | MPL-2.0 |
| `lightningcss-darwin-x64` | 1.33.0 | MPL-2.0 |
| `lightningcss-freebsd-x64` | 1.33.0 | MPL-2.0 |
| `lightningcss-linux-arm-gnueabihf` | 1.33.0 | MPL-2.0 |
| `lightningcss-linux-arm64-gnu` | 1.33.0 | MPL-2.0 |
| `lightningcss-linux-arm64-musl` | 1.33.0 | MPL-2.0 |
| `lightningcss-linux-x64-gnu` | 1.33.0 | MPL-2.0 |
| `lightningcss-linux-x64-musl` | 1.33.0 | MPL-2.0 |
| `lightningcss-win32-arm64-msvc` | 1.33.0 | MPL-2.0 |
| `lightningcss-win32-x64-msvc` | 1.33.0 | MPL-2.0 |
| `nanoid` | 3.3.20 | MIT |
| `picocolors` | 1.1.1 | ISC |
| `picomatch` | 4.0.7 | MIT |
| `playwright` | 1.64.1 | Apache-2.0 |
| `playwright-core` | 1.64.1 | Apache-2.0 |
| `postcss` | 8.5.30 | MIT |
| `react` | 19.3.1 | MIT |
| `react-dom` | 19.3.1 | MIT |
| `rolldown` | 1.2.14 | MIT |
| `scheduler` | 0.28.0 | MIT |
| `source-map-js` | 1.2.2 | BSD-3-Clause |
| `tinyglobby` | 0.2.17 | MIT |
| `typescript` | 7.0.2 | Apache-2.0 |
| `vite` | 8.3.4 | MIT |
