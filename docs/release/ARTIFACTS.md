# Build and verify a local FlowWeft distribution

C31 packages the Linux single-owner workflow. It creates files locally. Public OSS v1 still requires the C39 review, maintainer-authorized publication and a clean installed workflow at C40. The separate `npm run package:web` output in `dist/release/` serves only the web workspace.

For a signed distribution with a separately authenticated key, follow [offline release verification](VERIFY_RELEASE.md) before extracting anything. Local builds do not include a release signature.

## Build from a clean checkout

Use Linux x86_64 with glibc 2.28 or newer, Git, Bash, GNU tar, `flock` and `sha256sum`. For a repeatable build use Node.js 24.19.0, npm 11.17.0, CPython 3.15.3 and uv 0.13.13. See the [resource guide](../engineering/RESOURCE_BUILD.md) for upstream pins and build recipes. Keep private data, credentials and operator configuration out of the checkout.

```sh
npm run setup
git status --short
bash scripts/package.sh
```

Setup installs locked npm and Python dependencies. Resolve any uncommitted changes before packaging. The packager builds fresh web assets from committed source in a temporary directory.

- Output defaults to `dist/product`. Use `--output DIR` for a dedicated directory under `dist/` or outside the checkout. Avoid symlinks.
- `--max-bytes N` limits one release including the checksum list and pointer. Allow additional space for staging and retained versions.

## Verify the selected files

Read `current.json` once. Schema 1 records the Git `source_commit`, `source_tree` and `id`, the SHA-256 of the exact bytes of `SHA256SUMS.txt`. Only `releases/<id>/` selected by this pointer is current.

| File in the selected directory | Purpose |
| --- | --- |
| `flowweft-source.tar.gz` | Committed source, manifests, locks, build recipes, tests and synthetic fixtures |
| `flowweft-runtime.tar.gz` | Source including the Python engine, offline rules and resources, launch scripts, built `dist/web/`, inventory and notices |
| `sbom.cdx.json` | CycloneDX software inventory |
| `THIRD_PARTY_NOTICES.md`, `LICENSE`, `NOTICE` | Upstream attribution and project terms |
| `provenance.json` | Build and source identity for comparison with the expected checkout |
| `SHA256SUMS.txt` | SHA-256 checksums of the other seven files |

For a local build, compare the source fields with `git rev-parse HEAD` and `git rev-parse 'HEAD^{tree}'`. When receiving files from someone else, obtain the expected ID from an independently trusted source before using the checksum list. A matching checksum alone cannot authenticate the publisher. Stop on any mismatch.

Run the following in Bash from the build root, changing `out` for a custom output. Use the checksum list inside the selected directory. The historical repository-root list has a different scope.

```bash
set -eu
out=dist/product
id=$(node -e '
  const p = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"))
  if (p.schema_version !== 1 || typeof p.id !== "string" || !/^[a-f0-9]{64}$/.test(p.id)) process.exit(1)
  process.stdout.write(p.id)
' "$out/current.json")
release="$out/releases/$id"
(
  cd "$release"
  printf '%s  SHA256SUMS.txt\n' "$id" | sha256sum --check --strict
  sha256sum --check --strict SHA256SUMS.txt
)
```

To check reproducibility with the same commit and tools, build to a fresh directory with the equivalent Node entry point. Matching pointers require matching checksum lists. Verify both sets of bytes.

```bash
node scripts/package-source.mjs --output dist/second
cmp "$out/current.json" dist/second/current.json
(
  cd "dist/second/releases/$id"
  printf '%s  SHA256SUMS.txt\n' "$id" | sha256sum --check --strict
  sha256sum --check --strict SHA256SUMS.txt
)
```

## Run the verified runtime

Both archives unpack under `flowweft/`. Use a fresh private directory per archive. They exclude Git metadata, installed dependencies, interpreters and caches. The runtime already contains the browser build. Provide the pinned tools and access to the locked Python packages or a populated uv cache. Offline analysis does not require an online account.

Continue in the same shell after verification.

```sh
install_dir=$(mktemp -d "$HOME/flowweft.XXXXXXXX")
tar --no-same-owner -xzf "$release/flowweft-runtime.tar.gz" -C "$install_dir"
cd "$install_dir/flowweft"
uv sync --frozen --python python3.15
npm start
```

Wait for `flowweft_ready`, then open http://127.0.0.1:4173. Check the [runbook](../engineering/WEB_RUNBOOK.md) for readiness and shutdown. For a source build, extract the source archive separately and run `npm run setup` followed by `npm start` in its root. Repackaging and the clean-clone check require a Git checkout.

To exercise the unpacked engine after stopping the supervisor, run this synthetic check in the prepared runtime root. Use a new disposable directory each time.

```sh
sample=$(mktemp -d)
.venv/bin/python -I tests/clone_workflow.py prepare "$sample"
```

The [C31 fixture](../../tests/fixtures/flowweft/C31/cases.json) expects 13 observed flows and one separate statistical finding. An inference does not establish hostile activity. This check uses synthetic records and disposable test material only.

## Interrupted builds and recovery

The writer stages a complete release before atomically replacing `current.json`. If a build stops or runs out of space, check the pointer and verify its selected bytes. A missing pointer means there is no selected release. Never install from a staging area or choose by modification time.

After correcting a failure or losing the success message, rerun the same build once. An identical intact release can be reused. If verification fails, preserve the suspect files for inspection and rebuild from trusted source in a fresh output directory. Keep the last known-good version available. Reverting application files must never overwrite newer workspace data.

From a prepared Git checkout, `uv run --frozen python -m pytest tests/test_product_release.py` exercises the release boundary. Use the [owner installation check](../engineering/PRIVATE_INSTALL.md) for the separate browser, restart and restore workflow.
