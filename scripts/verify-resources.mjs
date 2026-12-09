#!/usr/bin/env node
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFile, mkdir, mkdtemp, writeFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const LOCK_PATH = join(ROOT, "docs/engineering/toolchain-lock.json");
const APPROVED_LICENSES = new Set(["MIT", "Artistic-2.0", "PSF-2.0", "MIT OR Apache-2.0", "Apache-2.0", "GPL-3.0-or-later WITH GCC-exception-3.1", "BSD-3-Clause"]);
const OFFICIAL_HOSTS = new Set([
  "nodejs.org", "registry.npmjs.org", "www.python.org", "python.org", "docs.python.org",
  "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "files.pythonhosted.org", "pypi.org", "gcc.gnu.org",
  "cmake.org", "ninja-build.org", "arrow.apache.org", "parquet.apache.org",
  "duckdb.org", "fastapi.tiangolo.com", "blog.rust-lang.org"
]);

function isOfficialHttps(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && OFFICIAL_HOSTS.has(url.hostname);
  } catch {
    return false;
  }
}

function isExactVersion(value) {
  return typeof value === "string" &&
    /^\d+(?:\.\d+){0,2}(?:[.-][0-9A-Za-z]+)*$/.test(value) &&
    !/(^|[^\w])(?:latest|next|stable|canary|nightly)(?:$|[^\w])/i.test(value);
}

function digestIsValid(algorithm, digest) {
  if (typeof digest !== "string") return false;
  if (algorithm === "sha256") return /^[a-f0-9]{64}$/.test(digest);
  if (algorithm === "sha512") return /^[a-f0-9]{128}$/.test(digest);
  if (algorithm === "git-commit-sha1") return /^[a-f0-9]{40}$/.test(digest);
  return false;
}

export function verifyArtifactBytes(artifact, bytes) {
  if (!artifact || !Buffer.isBuffer(bytes)) return false;
  if (!["sha256", "sha512"].includes(artifact.digest_algorithm)) return false;
  if (!digestIsValid(artifact.digest_algorithm, artifact.digest)) return false;
  return createHash(artifact.digest_algorithm).update(bytes).digest("hex") === artifact.digest;
}

export function validateResourceLock(lock, context) {
  const errors = [];
  const fail = (message) => errors.push(message);
  if (!lock || lock.schema_version !== 1) fail("schema_version must be 1");
  if (!context?.packageJson || !context?.packageLock) fail("package.json and package-lock.json are required");
  if (!isExactVersion(lock?.policy?.package_manager?.replace(/^npm@/, ""))) fail("policy.package_manager must be an exact npm version");
  if (lock?.policy?.web_lockfile !== "package-lock.json" || lock?.policy?.web_lockfile_version !== 3) fail("web lockfile contract must remain package-lock.json v3");
  if (lock?.policy?.web_install_command !== "npm ci --ignore-scripts") fail("web install must use npm ci --ignore-scripts");
  if (context?.nodeVersion?.trim() !== lock?.components?.find((item) => item.id === "node")?.version) fail(".nvmrc does not match the locked Node version");
  if (context?.pythonVersion?.trim() !== lock?.components?.find((item) => item.id === "python")?.version) fail(".python-version does not match the locked Python version");
  const packageManager = context?.packageJson?.packageManager;
  if (packageManager !== lock?.policy?.package_manager) fail("package.json packageManager does not match the npm lock");
  if (context?.packageLock?.lockfileVersion !== lock?.policy?.web_lockfile_version) fail("package-lock version does not match the lock policy");

  const components = Array.isArray(lock?.components) ? lock.components : [];
  const artifacts = Array.isArray(lock?.artifacts) ? lock.artifacts : [];
  const componentIds = new Set();
  const artifactIds = new Set();
  for (const artifact of artifacts) {
    if (!artifact?.id || artifactIds.has(artifact.id)) fail("artifact id is missing or duplicated");
    artifactIds.add(artifact?.id);
    if (!isOfficialHttps(artifact?.url)) fail("artifact URL is not an approved official HTTPS source: " + artifact?.id);
    if (!isOfficialHttps(artifact?.digest_source_url)) fail("artifact digest source is missing or not official: " + artifact?.id);
    if (!digestIsValid(artifact?.digest_algorithm, artifact?.digest)) fail("artifact digest is malformed: " + artifact?.id);
    if (!Number.isSafeInteger(artifact?.max_bytes) || artifact.max_bytes < 1) fail("artifact max_bytes is invalid: " + artifact?.id);
    if (typeof artifact?.verify_in_ci !== "boolean") fail("artifact verify_in_ci must be boolean: " + artifact?.id);
  }
  for (const component of components) {
    if (!component?.id || componentIds.has(component.id)) fail("component id is missing or duplicated");
    componentIds.add(component?.id);
    if (!isExactVersion(component?.version)) fail("component version is missing or mutable: " + component?.id);
    if (typeof component?.license !== "string" || !component.license.trim()) fail("component license is missing: " + component?.id);
    if (!APPROVED_LICENSES.has(component?.license)) fail("required component license is not approved: " + component?.id);
    if (typeof component?.redistribution_obligations !== "string" || component.redistribution_obligations.length < 20) fail("component redistribution obligations are missing: " + component?.id);
    if (!isOfficialHttps(component?.license_source)) fail("component license source is missing or not official: " + component?.id);
    if (!isOfficialHttps(component?.source_url)) fail("component source URL is missing or not official: " + component?.id);
    if (component?.artifact_id && !artifactIds.has(component.artifact_id) && !artifacts.some((item) => item.id === component.artifact_id)) fail("component artifact is not declared: " + component?.id);
    if (!component?.artifact_id && !(component?.source_revision && component?.digest_algorithm && digestIsValid(component.digest_algorithm, component.digest))) fail("component has no immutable artifact or source revision: " + component?.id);
    if (component?.source_revision && !/^[a-f0-9]{40}$/.test(component.source_revision)) fail("component source revision is not immutable: " + component?.id);
    if (component?.required === true && !["all", "any", "bundled-with-node"].includes(component?.platform) && !String(component?.platform).includes("linux-x64")) fail("required component has no supported Linux x64 platform: " + component?.id);
  }
  for (const tool of lock?.build_tools ?? []) {
    if (!isExactVersion(tool?.version)) fail("build tool version is not exact: " + tool?.id);
    if (!tool?.license || !APPROVED_LICENSES.has(tool.license) || !isOfficialHttps(tool?.license_source) || !isOfficialHttps(tool?.source_url)) fail("build tool source/license evidence is incomplete or unapproved: " + tool?.id);
    if (typeof tool?.redistribution_obligations !== "string" || tool.redistribution_obligations.length < 20) fail("build tool redistribution obligations are missing: " + tool?.id);
    if (tool?.artifact_id && !artifacts.some((item) => item.id === tool.artifact_id)) fail("build tool artifact is not declared: " + tool?.id);
    if (!tool?.artifact_id && !(tool?.source_revision && digestIsValid(tool?.digest_algorithm, tool?.digest))) fail("build tool has no immutable source or artifact: " + tool?.id);
  }
  if (lock?.fixtures?.license !== "CC0-1.0" || !Array.isArray(lock?.fixtures?.files) || lock.fixtures.files.length < 2) fail("C02 fixture license and digest inventory are required");
  for (const fixture of lock?.fixtures?.files ?? []) {
    if (typeof fixture.path !== "string" || fixture.path.startsWith("/") || fixture.path.includes("..")) fail("fixture path is unsafe");
    if (!/^[a-f0-9]{64}$/.test(fixture.sha256 ?? "")) fail("fixture SHA-256 is malformed: " + fixture.path);
  }
  const routes = Array.isArray(lock?.source_build_routes) ? lock.source_build_routes : [];
  if (routes.length < 5) fail("source-build routes are incomplete");
  for (const route of routes) {
    if (!artifactIds.has(route?.source_artifact_id)) fail("source-build route references an unknown source artifact: " + route?.component);
    if (!Array.isArray(route?.steps) || route.steps.length === 0) fail("source-build route has no steps: " + route?.component);
  }
  const requiredNA = ["container-image", "external-provider-image", "parser-grammar", "rule-pack"];
  for (const id of requiredNA) {
    if (!(lock?.not_applicable ?? []).some((item) => item.id === id && typeof item.reason === "string" && item.reason.length > 15)) fail("explicit not-applicable reason missing: " + id);
  }
  for (const tool of lock?.optional_tools ?? []) {
    if (tool.required !== false) fail("optional tool must not become a required dependency: " + tool.id);
    if (tool.paid_or_cloud_account_required !== false) fail("optional tool must not require paid/cloud access: " + tool.id);
  }
  if (!Array.isArray(lock?.license_policy?.approved_spdx) || lock.license_policy.unknown_required_resources_block_release !== true) fail("unknown or restricted required-resource license policy is missing");
  for (const license of APPROVED_LICENSES) if (!lock.license_policy.approved_spdx.includes(license)) fail("approved SPDX license is absent from the declared policy: " + license);
  if (!Array.isArray(lock?.policy?.supported_engine_platforms) || !lock.policy.supported_engine_platforms.includes("linux-x64-glibc-2.28+")) fail("required engine platform is not explicitly supported");
  if (lock?.engine_status !== "not_implemented; C02 locks prerequisites only") fail("C02 must not claim engine implementation");

  const packageJson = context?.packageJson ?? {};
  const packageLock = context?.packageLock ?? {};
  const direct = { ...(packageJson.dependencies ?? {}), ...(packageJson.devDependencies ?? {}) };
  const lockedDirect = { ...(packageLock.packages?.[""]?.dependencies ?? {}), ...(packageLock.packages?.[""]?.devDependencies ?? {}) };
  for (const [name, version] of Object.entries(direct)) {
    if (!isExactVersion(version)) fail("package.json dependency is not exact: " + name);
    if (lockedDirect[name] !== version) fail("package-lock root dependency drift: " + name);
  }
  for (const [name, item] of Object.entries(packageLock.packages ?? {})) {
    if (!name || !item?.resolved) continue;
    if (!isOfficialHttps(item.resolved) || !new URL(item.resolved).hostname.endsWith("npmjs.org")) fail("npm package resolved from an unapproved registry: " + name);
    if (typeof item.integrity !== "string" || !/^sha512-[A-Za-z0-9+/]+=*$/.test(item.integrity)) fail("npm package is missing a SHA-512 integrity value: " + name);
    if (item.version && !isExactVersion(item.version)) fail("npm lock contains a mutable package version: " + name);
  }
  return errors;
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd,
    env: { ...process.env, ...(options.env ?? {}) },
    encoding: "utf8",
    stdio: options.inherit ? "inherit" : "pipe",
    maxBuffer: 64 * 1024 * 1024,
    timeout: options.timeout ?? 20 * 60 * 1000
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(command + " " + args.join(" ") + " failed (" + result.status + "): " + (result.stderr ?? ""));
  }
  return (result.stdout ?? "").trim();
}

async function findFile(directory, name) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isFile() && entry.name === name) return path;
    if (entry.isDirectory()) {
      const found = await findFile(path, name);
      if (found) return found;
    }
  }
  return null;
}

async function downloadArtifact(artifact, directory) {
  const response = await fetch(artifact.url, { redirect: "follow", signal: AbortSignal.timeout(180000) });
  if (!response.ok) throw new Error("Download failed for " + artifact.id + ": HTTP " + response.status);
  if (!isOfficialHttps(response.url)) throw new Error("Artifact redirected to an unapproved host: " + artifact.id);
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > artifact.max_bytes) throw new Error("Artifact exceeds max_bytes: " + artifact.id);
  if (!verifyArtifactBytes(artifact, bytes)) throw new Error("SHA-256/SHA-512 mismatch for " + artifact.id);
  const filePath = join(directory, artifact.url.split("/").at(-1).split("?")[0]);
  await writeFile(filePath, bytes, { mode: 0o600 });
  return { path: filePath, bytes: bytes.length, digest: artifact.digest };
}

async function fullProbe(lock) {
  const artifacts = new Map(lock.artifacts.map((item) => [item.id, item]));
  const temporary = await mkdtemp(join(tmpdir(), "flowweft-c02-"));
  const downloaded = {};
  for (const artifact of lock.artifacts.filter((item) => item.verify_in_ci)) {
    downloaded[artifact.id] = await downloadArtifact(artifact, temporary);
    console.log("verified artifact " + artifact.id + " sha256=" + artifact.digest);
  }

  const nodeArchive = downloaded["node-linux-x64"].path;
  run("tar", ["-xJf", nodeArchive, "-C", temporary], { inherit: true });
  const nodeRoot = join(temporary, "node-v24.19.0-linux-x64");
  const nodeBinary = join(nodeRoot, "bin", "node");
  const npmCli = join(nodeRoot, "lib", "node_modules", "npm", "bin", "npm-cli.js");
  const nodeVersion = run(nodeBinary, ["--version"]);
  const npmVersion = run(nodeBinary, [npmCli, "--version"]);
  if (nodeVersion !== "v" + lock.components.find((item) => item.id === "node").version) throw new Error("Downloaded Node version mismatch: " + nodeVersion);
  if (npmVersion !== lock.components.find((item) => item.id === "npm").version) throw new Error("Downloaded npm version mismatch: " + npmVersion);

  const gccVersion = run("gcc", ["-dumpfullversion", "-dumpversion"]);
  const gxxVersion = run("g++", ["-dumpfullversion", "-dumpversion"]);
  const expectedGcc = lock.build_tools.find((item) => item.id === "gcc").version;
  if (gccVersion !== expectedGcc || gxxVersion !== expectedGcc) throw new Error("GCC/G++ version mismatch; expected " + expectedGcc + ", observed " + gccVersion + "/" + gxxVersion);

  const pythonArchive = downloaded["python-source"].path;
  run("tar", ["-xJf", pythonArchive, "-C", temporary], { inherit: true });
  const pythonSource = join(temporary, "Python-3.15.3");
  const pythonPrefix = join(temporary, "python-3.15.3");
  run("./configure", ["--prefix=" + pythonPrefix, "--with-ensurepip=install"], { cwd: pythonSource, inherit: true, timeout: 5 * 60 * 1000 });
  run("make", ["-j2"], { cwd: pythonSource, inherit: true, timeout: 18 * 60 * 1000 });
  run("make", ["install"], { cwd: pythonSource, inherit: true, timeout: 5 * 60 * 1000 });
  const python = join(pythonPrefix, "bin", "python3.15");
  const pythonVersion = run(python, ["--version"]);
  if (pythonVersion !== "Python " + lock.components.find((item) => item.id === "python").version) throw new Error("CPython source-build version mismatch: " + pythonVersion);

  const uvArchive = downloaded["uv-linux-x64"].path;
  run("tar", ["-xzf", uvArchive, "-C", temporary], { inherit: true });
  const uvBinary = join(temporary, "uv-x86_64-unknown-linux-gnu", "uv");
  if (!uvBinary) throw new Error("uv executable was not found in the verified release archive");
  const uvVersion = run(uvBinary, ["--version"]);
  if (!uvVersion.startsWith("uv " + lock.components.find((item) => item.id === "uv").version + " ")) throw new Error("uv version mismatch: " + uvVersion);

  const cmakeArchive = downloaded["cmake-linux-x64"].path;
  run("tar", ["-xzf", cmakeArchive, "-C", temporary], { inherit: true });
  const cmakeBinary = join(temporary, "cmake-4.5.1-linux-x86_64", "bin", "cmake");
  if (!cmakeBinary) throw new Error("CMake executable was not found in the verified release archive");
  const cmakeVersionOutput = run(cmakeBinary, ["--version"]);
  const cmakeVersion = cmakeVersionOutput.split(/\r?\n/)[0].replace("cmake version ", "");
  if (cmakeVersion !== lock.build_tools.find((item) => item.id === "cmake").version) throw new Error("CMake version mismatch: " + cmakeVersion);

  const ninjaArchive = downloaded["ninja-linux-x64"].path;
  const ninjaDirectory = join(temporary, "ninja");
  await mkdir(ninjaDirectory, { recursive: true });
  run("unzip", ["-q", "-o", ninjaArchive, "-d", ninjaDirectory], { inherit: true });
  const ninjaBinary = join(ninjaDirectory, "ninja");
  if (!ninjaBinary) throw new Error("Ninja executable was not found in the verified release archive");
  const ninjaVersion = run(ninjaBinary, ["--version"]);
  if (ninjaVersion !== lock.build_tools.find((item) => item.id === "ninja").version) throw new Error("Ninja version mismatch: " + ninjaVersion);

  const site = join(temporary, "python-site");
  await mkdir(site, { recursive: true });
  for (const id of ["fastapi-wheel", "duckdb-wheel", "pyarrow-wheel"]) {
    run(python, ["-m", "pip", "install", "--no-index", "--no-deps", "--no-compile", "--target", site, downloaded[id].path], { inherit: true, timeout: 5 * 60 * 1000 });
  }
  const probeCode = [
    "import importlib.metadata as md",
    "import duckdb",
    "import pyarrow as pa",
    "import pyarrow.parquet as pq",
    "from pathlib import Path",
    "import tempfile",
    "assert md.version('fastapi') == '0.166.0'",
    "assert duckdb.__version__ == '2.0.1'",
    "assert pa.__version__ == '26.0.1'",
    "with tempfile.TemporaryDirectory() as directory:",
    "    arrow_path = Path(directory) / 'arrow-written.parquet'",
    "    duckdb_path = Path(directory) / 'duckdb-written.parquet'",
    "    table = pa.table({'flow_id': ['synthetic-c02-1'], 'bytes': [42]})",
    "    pq.write_table(table, arrow_path, version='2.6')",
    "    with duckdb.connect(':memory:') as connection:",
    "        rows = connection.execute('SELECT flow_id, bytes FROM read_parquet(?)', [str(arrow_path)]).fetchall()",
    "        assert rows == [('synthetic-c02-1', 42)]",
    "        escaped = str(duckdb_path).replace(\"'\", \"''\")",
    "        connection.execute(\"COPY (SELECT 'synthetic-c02-2' AS flow_id, 84::BIGINT AS bytes) TO '\" + escaped + \"' (FORMAT PARQUET)\")",
    "    assert pq.read_table(duckdb_path).to_pylist() == [{'flow_id': 'synthetic-c02-2', 'bytes': 84}]",
    "print('fastapi=' + md.version('fastapi'))",
    "print('duckdb=' + duckdb.__version__)",
    "print('pyarrow=' + pa.__version__)",
    "print('parquet_writer_compatibility=2.6')",
    "print('duckdb_pyarrow_roundtrip=PASS')"
  ].join("\n");
  const providerOutput = run(python, ["-c", probeCode], { env: { PYTHONPATH: site } });
  const pipVersion = run(python, ["-m", "pip", "--version"]);
  const result = {
    schema_version: 1,
    passed: true,
    scope: "C02 pinned resource artifacts and toolchain probes only; FlowWeft domain engine not executed.",
    platform: run("uname", ["-sm"]),
    versions: {
      node: nodeVersion,
      npm: npmVersion,
      python: pythonVersion,
      pip: pipVersion,
      uv: uvVersion,
      gcc: gccVersion,
      gxx: gxxVersion,
      cmake: cmakeVersion,
      ninja: ninjaVersion
    },
    provider_probe: providerOutput.split(/\r?\n/),
    artifacts: Object.fromEntries(Object.entries(downloaded).map(([id, item]) => [id, { bytes: item.bytes, sha256: item.digest }])),
    python_source_build: "passed",
    runtime_engine: "not implemented; not certified",
    core_ready: false
  };
  const outputPath = join(ROOT, "dist", "ci", "resource-probes.json");
  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, JSON.stringify(result, null, 2) + "\n");
  console.log(JSON.stringify(result, null, 2));
}

async function main() {
  const [packageJson, packageLock, nodeVersion, pythonVersion, lock] = await Promise.all([
    readFile(join(ROOT, "package.json"), "utf8").then(JSON.parse),
    readFile(join(ROOT, "package-lock.json"), "utf8").then(JSON.parse),
    readFile(join(ROOT, ".nvmrc"), "utf8"),
    readFile(join(ROOT, ".python-version"), "utf8"),
    readFile(LOCK_PATH, "utf8").then(JSON.parse)
  ]);
  const errors = validateResourceLock(lock, { packageJson, packageLock, nodeVersion, pythonVersion });
  for (const fixture of lock.fixtures?.files ?? []) {
    try {
      const bytes = await readFile(resolve(ROOT, fixture.path));
      const actual = createHash("sha256").update(bytes).digest("hex");
      if (actual !== fixture.sha256) errors.push("fixture digest mismatch: " + fixture.path);
    } catch {
      errors.push("fixture file missing: " + fixture.path);
    }
  }
  if (errors.length) {
    console.error("RESOURCE LOCK INVALID");
    for (const error of errors) console.error(" - " + error);
    process.exitCode = 1;
    return;
  }
  const node = process.version.replace(/^v/, "");
  const npm = run("npm", ["--version"]);
  if (node !== lock.components.find((item) => item.id === "node").version) throw new Error("Current Node version mismatch: " + node);
  if (npm !== lock.components.find((item) => item.id === "npm").version) throw new Error("Current npm version mismatch: " + npm);
  console.log("RESOURCE LOCK VALID");
  console.log("Node " + node + " / npm " + npm);
  console.log("Pinned components: " + lock.components.length + "; integrity artifacts: " + lock.artifacts.length);
  console.log("Web lockfile: npm ci --ignore-scripts; package-lock integrity verified.");
  console.log("Engine implementation: not claimed by C02.");
  if (process.argv.includes("--download") || process.argv.includes("--probe")) {
    if (!process.argv.includes("--download") || !process.argv.includes("--probe")) throw new Error("Use both --download and --probe for the full resource acceptance run.");
    await fullProbe(lock);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error("RESOURCE VERIFICATION FAILED: " + (error?.stack ?? error));
    process.exitCode = 1;
  });
}
