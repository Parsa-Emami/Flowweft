import test from 'node:test';
import assert from 'node:assert/strict';
import { cp, mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateReference } from '../../scripts/verify-reference.mjs';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const scenarioPath = join(root, 'tests/scenarios/clone-to-value.json');
const scenario = JSON.parse(await readFile(scenarioPath, 'utf8'));
const copy = value => structuredClone(value);

test('C01 reference workflow and every synthetic fixture digest validate', async () => {
  const result = await validateReference({ root, scenario });
  assert.deepEqual(result, { valid: true, errors: [], checkedFixtures: 6 });
});

test('validator rejects a missing workflow action', async () => {
  const candidate = copy(scenario);
  candidate.workflow = candidate.workflow.filter(step => step.id !== 'export-report');
  const result = await validateReference({ root, scenario: candidate });
  assert.ok(result.errors.some(error => error.includes('Missing required workflow step: export-report')));
});

test('validator rejects a missing expected result', async () => {
  const candidate = copy(scenario);
  candidate.workflow.find(step => step.id === 'ingest-batch').expected_outputs = [];
  const result = await validateReference({ root, scenario: candidate });
  assert.ok(result.errors.some(error => error.includes('expected outputs are required')));
});

test('validator rejects a missing invariant and unresolved invariant reference', async () => {
  const candidate = copy(scenario);
  candidate.invariants = candidate.invariants.filter(item => item.id !== 'NO_TEMPORAL_LEAKAGE');
  const result = await validateReference({ root, scenario: candidate });
  assert.ok(result.errors.some(error => error.includes('Missing required invariant: NO_TEMPORAL_LEAKAGE')));
});

test('validator rejects fixture metadata without repository provenance or SPDX license', async () => {
  const candidate = copy(scenario);
  candidate.fixtures[0].license = '';
  candidate.fixtures[0].provenance = 'unknown external data';
  const result = await validateReference({ root, scenario: candidate });
  assert.ok(result.errors.some(error => error.includes('missing or invalid SPDX license')));
  assert.ok(result.errors.some(error => error.includes('repository-authored synthetic data')));
});

test('validator rejects unknown fixture references and incomplete negative cases', async () => {
  const candidate = copy(scenario);
  candidate.workflow[0].input_fixture_ids.push('missing-fixture');
  candidate.negative_cases[0].expected_error_code = '';
  const result = await validateReference({ root, scenario: candidate });
  assert.ok(result.errors.some(error => error.includes('unknown fixture reference missing-fixture')));
  assert.ok(result.errors.some(error => error.includes('Every negative case needs')));
});

test('validator rejects traversal, unsupported versions and false runtime success claims', async () => {
  const unsafe = copy(scenario);
  unsafe.fixtures[0].path = '../outside.csv';
  const unsafeResult = await validateReference({ root, scenario: unsafe });
  assert.ok(unsafeResult.errors.some(error => error.includes('unsafe or non-repository fixture path')));

  const version = copy(scenario);
  version.schema_version = 99;
  const versionResult = await validateReference({ root, scenario: version });
  assert.ok(versionResult.errors.some(error => error.includes('Unsupported scenario schema_version')));

  const falseClaim = copy(scenario);
  falseClaim.execution.domain_execution_verified = true;
  const falseResult = await validateReference({ root, scenario: falseClaim });
  assert.ok(falseResult.errors.some(error => error.includes('not implemented or verified')));
});

test('validator rejects modified fixture bytes even when the path is safe', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'flowweft-c01-digest-'));
  try {
    await cp(join(root, 'tests/fixtures/flowweft/C01'), join(temp, 'tests/fixtures/flowweft/C01'), { recursive: true });
    const fixturePath = join(temp, scenario.fixtures[0].path);
    await writeFile(fixturePath, (await readFile(fixturePath, 'utf8')) + '# tampered\n');
    const result = await validateReference({ root: temp, scenario });
    assert.ok(result.errors.some(error => error.includes('SHA-256 mismatch')));
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('validator rejects symlinked fixture paths', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'flowweft-c01-symlink-'));
  try {
    const fixtureDir = join(temp, 'tests/fixtures/flowweft/C01');
    await mkdir(fixtureDir, { recursive: true });
    await cp(join(root, 'tests/fixtures/flowweft/C01'), fixtureDir, { recursive: true });
    const outside = join(temp, 'outside.csv');
    await writeFile(outside, await readFile(join(fixtureDir, 'flows.csv')));
    const linked = join(fixtureDir, 'linked.csv');
    await symlink(outside, linked);
    const candidate = copy(scenario);
    candidate.fixtures[0].path = 'tests/fixtures/flowweft/C01/linked.csv';
    const result = await validateReference({ root: temp, scenario: candidate });
    assert.ok(result.errors.some(error => error.includes('regular, non-symlink file')));
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
