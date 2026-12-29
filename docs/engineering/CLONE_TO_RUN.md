# Run FlowWeft on one Linux machine

The owner workspace runs on loopback. You need no domain, TLS certificate, paid account, external database or sibling repository. For an existing local archive, start with [verify and unpack](../release/ARTIFACTS.md) instead.

Use the [owner tutorial](../release/USER_GUIDE.md) for a three-row preview, the complete synthetic workflow, recovery checks and support. Report vulnerabilities [privately](../../SECURITY.md).

## Prepare the checkout

Use Linux x86_64 with glibc 2.28 or newer, including a supported Linux distribution under WSL2. Install Git, Node.js 24.19.0 or newer within Node 24, npm 11.17.0, CPython 3.15.3 as `python3.15` and uv 0.13.13. The [resource guide](RESOURCE_BUILD.md) lists the pinned tools. Native Windows, macOS and musl lack full engine certification.

```sh
git clone https://github.com/Parsa-Emami/Flowweft.git
cd Flowweft
npm run setup
npm start
```

Setup checks the platform and toolchain, installs locked npm dependencies with lifecycle scripts disabled, runs `uv sync --frozen` into `.venv/`, checks provider versions and builds the UI. Provide package access or populated caches for setup. Resolve missing prerequisites and rerun setup on failure.

Wait for `flowweft_ready` and open **http://127.0.0.1:4173**. The supervisor starts the Python engine at 127.0.0.1:4174, waits for provider readiness and verifies the web gateway and its version route. Ctrl+C stops both services. A busy port, timeout or unexpected child exit triggers cleanup. For different ports, use `npm start -- --web-port 4301 --engine-port 4302` and open the new web address. Keep both listeners on loopback.

## Try the synthetic CSV preview

1. Confirm **Local engine online**. Under **Explicit schema mapping**, choose `tests/fixtures/flowweft/C01/flows.csv`.
2. Paste the contents of `tests/fixtures/flowweft/C07/mapping.json` into **Explicit mapping JSON** and select **Validate schema mapping**. Expect a validated mapping with no committed data.
3. Select `tests/fixtures/flowweft/C01/invalid-mapping.csv` with the same mapping and validate again. Expect `FLOW_SCHEMA_MAPPING_REQUIRED: dst_port`.

Previewing leaves the private store unchanged. The owner workflow uses separate local tools to commit observations and grant access to private views. A statistical finding is an inference. Keep it distinct from source records and analyst labels.

## Check readiness and recovery

With the default ports running, use another terminal in the checkout.

```sh
npm run doctor
curl -i http://127.0.0.1:4173/api/v1/readiness
```

`storage: unconfigured` is expected in preview mode. Only `storage: ready` indicates a successful check of the selected owner store. For HTTP 503, inspect the [diagnostic checks](../../ops/diagnostics.md) and resolve missing providers or inaccessible storage before retrying. Doctor retains the historical `coreReady: false` flag. Check the [owner workflow evidence](../evidence/C30.json) for the tested scope.

Stop the services before running the checkout checks.

```sh
npm run check
npx --no-install playwright install chromium
npm run test:browser
npm run test:clone
```

The [C30 check](PRIVATE_INSTALL.md) clones the staged Git tree into a disposable directory. It exercises CSV and Zeek handling, scoped browser reads, 13 distinct synthetic observations and one separate inference. It checks an interrupted write, restart, restore to a different root, corruption rejection and repair. Use only its disposable test data.

## Choose a package

From a clean prepared Git checkout, run `bash scripts/package.sh` and follow the [C31 guide](../release/ARTIFACTS.md) to verify the unsigned source and runtime archives under `dist/product/`. The runtime includes the browser build. In its extracted `flowweft/` directory, run `uv sync --frozen --python python3.15` and then `npm start`.

`npm run dev` serves only the Vite frontend. `npm run package:web` creates the separate web-only tree in `dist/release/`. See [network boundaries and optional private TLS](../../infra/deployment.md) before considering any ingress. Publication and clean installation of a public OSS release remain separate C40 requirements.

## Keyboard import and review

Use Tab to reach the full source and matching descriptor pickers. Choose both files, then press Enter on **Review import readiness**. An empty file identifies which input to replace. During an active upload, use Escape inside the upload panel or activate **Cancel transfer** to return to the source picker. A provider error clears the previous preview. Retry after the owners have restored the local providers. A preview never commits a batch.

In the private review table, expand **Inspect flow** or **Explain finding** with Enter. **Clear private results** removes the table and returns focus to the grant field. Request a new grant for the next read.

The C33 compatibility check reopens a synthetic C32 report at its recorded issue time and compares reproduced feature and inference data. Its included public key is test-only. Run `uv run --frozen python -m pytest tests/test_previous_export.py`, `npm run test:browser -- full-workflow-accessibility` and `npm run test:journey` after setup. Browser fault injection checks the provider error display separately from the real local engine and storage recovery tests.
