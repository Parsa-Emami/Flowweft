import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { validateResourceLock, verifyArtifactBytes } from "../../scripts/verify-resources.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const [lock, packageJson, packageLock, nodeVersion, pythonVersion, fixture] = await Promise.all([
  readFile(resolve(ROOT, "docs/engineering/toolchain-lock.json"), "utf8").then(JSON.parse),
  readFile(resolve(ROOT, "package.json"), "utf8").then(JSON.parse),
  readFile(resolve(ROOT, "package-lock.json"), "utf8").then(JSON.parse),
  readFile(resolve(ROOT, ".nvmrc"), "utf8"),
  readFile(resolve(ROOT, ".python-version"), "utf8"),
  readFile(resolve(ROOT, "tests/fixtures/flowweft/C02/resource-contract.json"), "utf8").then(JSON.parse)
]);

const context = { packageJson, packageLock, nodeVersion, pythonVersion };
const copy = () => structuredClone(lock);
const errorsFor = (changedLock = copy(), changedContext = context) =>
  validateResourceLock(changedLock, changedContext);

test("C02 valid resource lock passes all metadata and lockfile contracts", () => {
  assert.equal(fixture.license, "CC0-1.0");
  assert.deepEqual(errorsFor(), []);
  assert.equal(fixture.expected_outcomes.valid_lock, "pass");
});

test("floating versions and mutable tags are rejected", () => {
  const candidate = copy();
  candidate.components.find((item) => item.id === "duckdb").version = "latest";
  assert.ok(errorsFor(candidate).some((item) => item.includes("mutable")));
  assert.equal(fixture.expected_outcomes.floating_version, "fail");
});

test("unknown or restricted required licenses are rejected", () => {
  const candidate = copy();
  candidate.components.find((item) => item.id === "fastapi").license = "LicenseRef-Unknown";
  assert.ok(errorsFor(candidate).some((item) => item.includes("license is not approved")));
  assert.equal(fixture.expected_outcomes.unknown_license, "fail");
});

test("missing redistribution obligations are rejected", () => {
  const candidate = copy();
  delete candidate.components.find((item) => item.id === "fastapi").redistribution_obligations;
  assert.ok(errorsFor(candidate).some((item) => item.includes("redistribution obligations are missing")));
  assert.equal(fixture.expected_outcomes.missing_redistribution_obligations, "fail");
});

test("missing license evidence is rejected", () => {
  const candidate = copy();
  delete candidate.components.find((item) => item.id === "fastapi").license;
  assert.ok(errorsFor(candidate).some((item) => item.includes("license is missing")));
  assert.equal(fixture.expected_outcomes.missing_license, "fail");
});

test("unapproved or missing upstream source is rejected", () => {
  const candidate = copy();
  candidate.components.find((item) => item.id === "fastapi").source_url = "https://example.invalid/fastapi";
  assert.ok(errorsFor(candidate).some((item) => item.includes("source URL")));
  assert.equal(fixture.expected_outcomes.missing_official_source, "fail");
});

test("malformed integrity digests are rejected", () => {
  const candidate = copy();
  candidate.artifacts.find((item) => item.id === "pyarrow-wheel").digest = "deadbeef";
  assert.ok(errorsFor(candidate).some((item) => item.includes("digest is malformed")));
  assert.equal(fixture.expected_outcomes.malformed_digest, "fail");
});

test("artifact bytes that do not match the pinned SHA-256 are rejected", () => {
  const artifact = copy().artifacts.find((item) => item.id === "node-linux-x64");
  assert.equal(verifyArtifactBytes(artifact, Buffer.from("tampered payload")), false);
  assert.equal(fixture.expected_outcomes.checksum_mismatch, "fail");
});

test("required platform gaps are rejected explicitly", () => {
  const candidate = copy();
  candidate.components.find((item) => item.id === "pyarrow").platform = "win32-x64";
  assert.ok(errorsFor(candidate).some((item) => item.includes("supported Linux x64 platform")));
  assert.equal(fixture.expected_outcomes.unsupported_required_platform, "fail");
});

test("npm packages without SHA-512 lock integrity are rejected", () => {
  const candidateLock = structuredClone(packageLock);
  const entry = Object.values(candidateLock.packages).find((item) => item?.resolved);
  assert.ok(entry);
  delete entry.integrity;
  assert.ok(errorsFor(copy(), { ...context, packageLock: candidateLock }).some((item) => item.includes("SHA-512 integrity")));
  assert.equal(fixture.expected_outcomes.missing_npm_integrity, "fail");
});

test("an optional report importer remains optional and does not require cloud or paid access", () => {
  assert.equal(fixture.expected_outcomes.optional_report_importer, "pass");
  assert.deepEqual(errorsFor(), []);
});

test("an optional report importer cannot be promoted into a paid or mandatory prerequisite", () => {
  const candidate = copy();
  candidate.optional_tools[0].required = true;
  candidate.optional_tools[0].paid_or_cloud_account_required = true;
  const errors = errorsFor(candidate);
  assert.ok(errors.some((item) => item.includes("must not become a required dependency")));
  assert.ok(errors.some((item) => item.includes("must not require paid/cloud access")));
  assert.equal(fixture.expected_outcomes.mandatory_paid_report_importer, "fail");
});

test("package manager drift is rejected", () => {
  const candidate = copy();
  candidate.policy.package_manager = "npm@11.16.0";
  assert.ok(errorsFor(candidate).some((item) => item.includes("packageManager")));
});

test("Node and Python version files must match the resource lock", () => {
  assert.ok(errorsFor(copy(), { ...context, nodeVersion: "25.0.0" }).some((item) => item.includes(".nvmrc")));
  assert.ok(errorsFor(copy(), { ...context, pythonVersion: "3.14.0" }).some((item) => item.includes(".python-version")));
});

test("container images, parser grammars and rule packs have explicit non-applicability reasons", () => {
  const candidate = copy();
  candidate.not_applicable = candidate.not_applicable.filter((item) => item.id !== "parser-grammar");
  assert.ok(errorsFor(candidate).some((item) => item.includes("parser-grammar")));
});

test("C02 never reports the domain engine as implemented or core-ready", () => {
  const candidate = copy();
  candidate.engine_status = "implemented";
  assert.ok(errorsFor(candidate).some((item) => item.includes("must not claim engine implementation")));
  assert.equal(lock.status, "locked-prerequisites-only");
});
