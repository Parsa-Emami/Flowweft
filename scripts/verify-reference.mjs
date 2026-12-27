#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { lstat, readFile, realpath } from 'node:fs/promises';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const REQUIRED_STEPS = [
  'map-input', 'ingest-batch', 'normalize-and-quarantine', 'verify-lineage',
  'run-statistical-baseline', 'inspect-explanation', 'export-report', 'restart-and-restore',
];
const REQUIRED_INVARIANTS = [
  'OBSERVED_SEPARATE_FROM_INFERENCE', 'IMMUTABLE_PROVENANCE', 'STABLE_OBSERVATION_IDENTITY',
  'FEATURE_SCHEMA_BOUND', 'NO_TEMPORAL_LEAKAGE', 'WORKSPACE_OWNERSHIP',
];
const SPDX_LIKE = /^[A-Za-z0-9][A-Za-z0-9.+-]*$/;
const SHA256 = /^[a-f0-9]{64}$/;

function within(parent, child) {
  const rel = relative(parent, child);
  return rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`));
}

function unsafeRelativePath(value) {
  return typeof value !== 'string' || value.length === 0 || value.includes('\0')
    || value.includes('\\') || value.startsWith('/') || /^[A-Za-z]:/.test(value)
    || value.split('/').some(part => part === '..' || part === '' || part === '.');
}

/** Validate the C01 specification and its repository-owned fixtures, not the future engine. */
export async function validateReference({ root, scenario }) {
  const errors = [];
  const fail = message => errors.push(message);
  let rootReal;
  try { rootReal = await realpath(root); }
  catch { return { valid: false, errors: ['Repository root does not exist.'], checkedFixtures: 0 }; }
  if (!scenario || typeof scenario !== 'object' || Array.isArray(scenario)) {
    return { valid: false, errors: ['Scenario must be a JSON object.'], checkedFixtures: 0 };
  }

  if (scenario.schema_version !== 1) fail('Unsupported scenario schema_version; expected 1.');
  if (scenario.scenario_id !== 'flowweft.clone-to-value.v1') fail('Unexpected scenario_id.');
  if (scenario.project !== 'FlowWeft') fail('Scenario project must be FlowWeft.');
  if (scenario.contract_status !== 'specification_only') fail('Scenario must remain specification_only.');
  const execution = scenario.execution;
  if (!execution || execution.status !== 'not_implemented' || execution.engine_available !== false
      || execution.domain_execution_verified !== false || execution.runtime_tests_executed !== false) {
    fail('Execution status must explicitly state that the domain engine is not implemented or verified.');
  }
  if (execution?.evidence_path !== null) fail('C01 specification must not point to fabricated runtime evidence.');

  const local = scenario.local_acceptance;
  if (local?.phase !== 'C30' || local.command !== 'npm run test:clone' ||
      local.journey !== 'tests/browser/clone-to-value.spec.ts' || local.engine_checks !== 'tests/clone_workflow.py' ||
      local.profile !== 'local-owner' || local.evidence_required !== 'docs/evidence/private-install.json' ||
      JSON.stringify(local.requires) !== JSON.stringify([
        'C30_PREVIEWS_OK', 'C30_INTERRUPT_RECOVERY_OK', 'C30_RESTART_OK', 'C30_RESTORE_REPAIR_OK',
      ])) fail('Missing or invalid C30 local acceptance contract.');

  const fixtures = Array.isArray(scenario.fixtures) ? scenario.fixtures : [];
  const fixtureById = new Map();
  const seenPaths = new Set();
  if (fixtures.length < 4) fail('At least four positive, negative and expected-output fixtures are required.');
  for (const fixture of fixtures) {
    if (!fixture || typeof fixture !== 'object') { fail('Fixture entries must be objects.'); continue; }
    const { id, path, format, role, sha256, license, provenance } = fixture;
    if (typeof id !== 'string' || !id.trim() || fixtureById.has(id)) fail('Fixture IDs must be non-empty and unique.');
    else fixtureById.set(id, fixture);
    if (unsafeRelativePath(path)) { fail(`${id || 'fixture'}: unsafe or non-repository fixture path.`); continue; }
    if (seenPaths.has(path)) fail(`${id}: duplicate fixture path.`);
    seenPaths.add(path);
    if (typeof format !== 'string' || !format.trim()) fail(`${id}: missing fixture format.`);
    if (!['positive', 'replay', 'invalid', 'expected-output'].includes(role)) fail(`${id}: unsupported fixture role.`);
    if (!SHA256.test(sha256 ?? '')) fail(`${id}: missing or invalid SHA-256 digest.`);
    if (!SPDX_LIKE.test(license ?? '')) fail(`${id}: missing or invalid SPDX license identifier.`);
    if (typeof provenance !== 'string' || !provenance.toLowerCase().includes('repository-authored')) {
      fail(`${id}: provenance must identify repository-authored synthetic data.`);
    }
    const absolute = resolve(rootReal, path);
    if (!within(rootReal, absolute)) { fail(`${id}: fixture path escapes the repository.`); continue; }
    try {
      const info = await lstat(absolute);
      if (info.isSymbolicLink() || !info.isFile()) { fail(`${id}: fixture must be a regular, non-symlink file.`); continue; }
      const actual = await realpath(absolute);
      if (!within(rootReal, actual)) { fail(`${id}: resolved fixture path escapes the repository.`); continue; }
      const digest = createHash('sha256').update(await readFile(actual)).digest('hex');
      if (digest !== sha256) fail(`${id}: fixture SHA-256 mismatch.`);
    } catch { fail(`${id}: fixture file is missing or unreadable.`); }
  }

  const workflow = Array.isArray(scenario.workflow) ? scenario.workflow : [];
  const stepById = new Map(workflow.map(step => [step?.id, step]));
  for (const id of REQUIRED_STEPS) if (!stepById.has(id)) fail(`Missing required workflow step: ${id}.`);
  if (workflow.length !== REQUIRED_STEPS.length) fail('Workflow must contain exactly the eight frozen reference steps.');
  for (const step of workflow) {
    if (!step || typeof step !== 'object') { fail('Workflow steps must be objects.'); continue; }
    if (typeof step.id !== 'string' || !step.id.trim()) fail('Workflow step is missing an ID.');
    if (typeof step.action !== 'string' || !step.action.trim()) fail(`${step.id || 'step'}: missing action.`);
    if (!Array.isArray(step.input_fixture_ids) || step.input_fixture_ids.length === 0) fail(`${step.id || 'step'}: missing fixture references.`);
    else for (const id of step.input_fixture_ids) if (!fixtureById.has(id)) fail(`${step.id}: unknown fixture reference ${id}.`);
    if (!Array.isArray(step.expected_outputs) || step.expected_outputs.length === 0) fail(`${step.id || 'step'}: expected outputs are required.`);
    else for (const output of step.expected_outputs) {
      if (!output || typeof output.name !== 'string' || !output.name.trim()
          || typeof output.observable !== 'string' || !output.observable.trim()) {
        fail(`${step.id}: every expected output needs a name and observable result.`);
      }
    }
    if (typeof step.failure_behavior !== 'string' || !step.failure_behavior.trim()) fail(`${step.id || 'step'}: explicit failure behavior is required.`);
    if (!Array.isArray(step.invariant_ids) || step.invariant_ids.length === 0) fail(`${step.id || 'step'}: invariant references are required.`);
  }

  const invariants = Array.isArray(scenario.invariants) ? scenario.invariants : [];
  const invariantIds = new Set();
  for (const invariant of invariants) {
    if (!invariant || typeof invariant.id !== 'string' || !invariant.id.trim()
        || typeof invariant.description !== 'string' || !invariant.description.trim()) {
      fail('Every invariant needs a unique ID and description.'); continue;
    }
    if (invariantIds.has(invariant.id)) fail(`Duplicate invariant ID: ${invariant.id}.`);
    invariantIds.add(invariant.id);
  }
  for (const id of REQUIRED_INVARIANTS) if (!invariantIds.has(id)) fail(`Missing required invariant: ${id}.`);
  for (const step of workflow) for (const id of step?.invariant_ids ?? []) {
    if (!invariantIds.has(id)) fail(`${step.id}: unknown invariant reference ${id}.`);
  }

  const expectedFixture = fixtureById.get(scenario.expected_output_fixture_id);
  if (!expectedFixture || expectedFixture.role !== 'expected-output') fail('expected_output_fixture_id must reference an expected-output fixture.');
  else if (!unsafeRelativePath(expectedFixture.path)) {
    try {
      const expected = JSON.parse(await readFile(resolve(rootReal, expectedFixture.path), 'utf8'));
      if (expected.schema_version !== 1 || typeof expected.fixture_scope !== 'string'
          || !expected.fixture_scope.includes('not produced by an implemented engine')) {
        fail('Expected-output fixture must declare its schema and specification-only scope.');
      }
    } catch { fail('Expected-output fixture must contain valid JSON.'); }
  }
  if (!scenario.expected_results || typeof scenario.expected_results !== 'object'
      || Object.keys(scenario.expected_results).length === 0) fail('Expected positive and negative results are required.');

  const negativeCases = Array.isArray(scenario.negative_cases) ? scenario.negative_cases : [];
  if (negativeCases.length < 2) fail('At least two negative cases are required.');
  const negativeIds = new Set();
  for (const item of negativeCases) {
    if (!item || typeof item.id !== 'string' || !item.id.trim()
        || typeof item.expected_error_code !== 'string' || !item.expected_error_code.trim()
        || typeof item.expected_behavior !== 'string' || !item.expected_behavior.trim()) {
      fail('Every negative case needs an ID, expected error code and expected behavior.'); continue;
    }
    if (negativeIds.has(item.id)) fail(`Duplicate negative case ID: ${item.id}.`);
    negativeIds.add(item.id);
    if (!fixtureById.has(item.fixture_id)) fail(`${item.id}: unknown negative fixture ${item.fixture_id}.`);
  }
  if (typeof scenario.identity?.canonical_format !== 'string'
      || !scenario.identity.canonical_format.startsWith('flowweft:flow:v1|')) fail('Stable flow identity canonical format is required.');
  if (scenario.recovery?.status !== 'required_at_C30_not_executed'
      || typeof scenario.recovery?.kill_point !== 'string'
      || typeof scenario.recovery?.expected_after_restart !== 'string'
      || typeof scenario.recovery?.restore !== 'string') {
    fail('Restart and restore acceptance must be specified and explicitly marked unexecuted.');
  }
  if (!Array.isArray(scenario.clean_host?.commands) || scenario.clean_host.commands.length < 4
      || scenario.clean_host.full_workflow_gate !== 'C30') fail('Clean-host commands and the C30 full-workflow gate are required.');

  return { valid: errors.length === 0, errors, checkedFixtures: fixtures.length };
}

async function main() {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const scenarioPath = resolve(root, 'tests/scenarios/clone-to-value.json');
  let scenario;
  try { scenario = JSON.parse(await readFile(scenarioPath, 'utf8')); }
  catch (error) {
    console.error(`REFERENCE CONTRACT INVALID: unable to read scenario: ${error.message}`);
    process.exitCode = 1; return;
  }
  const result = await validateReference({ root, scenario });
  if (!result.valid) {
    console.error('REFERENCE CONTRACT INVALID');
    for (const error of result.errors) console.error(`- ${error}`);
    process.exitCode = 1; return;
  }
  console.log(`REFERENCE CONTRACT VALID — ${result.checkedFixtures} fixture digests and the C01 specification checked; no domain runtime execution certified.`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
