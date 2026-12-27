import assert from 'node:assert/strict';
import test from 'node:test';
import { validateJourney } from '../../scripts/check-clone-result.mjs';
import { validateReference } from '../../scripts/verify-reference.mjs';
import scenario from '../scenarios/clone-to-value.json' with { type: 'json' };

function report() {
  const stdout = scenario.local_acceptance.requires.map(text => ({ text: text + '\n' }));
  const run = { status: 'passed', retry: 0, errors: [], stdout };
  const result = { expectedStatus: 'passed', status: 'expected', results: [run] };
  const spec = { file: 'clone-to-value.spec.ts', ok: true, tests: [result] };
  return { errors: [], stats: { expected: 1, skipped: 0, flaky: 0, unexpected: 0 }, suites: [{ specs: [spec] }] };
}

test('clean install requires every stage from one passing browser journey', () => {
  assert.deepEqual(validateJourney(report()).stages, scenario.local_acceptance.requires);
  for (const mutate of [
    (r, run) => run.stdout.pop(),
    (r, run) => run.stdout.reverse(),
    (r, run) => run.stdout.push(run.stdout[0]),
    (r, run) => { run.status = 'skipped'; },
    (r, run) => { run.retry = 1; },
    (r, run) => run.errors.push({}),
    r => { r.stats.flaky++; },
    r => { r.suites[0].specs[0].file = 'unrelated.spec.ts'; },
    r => { r.suites[0].specs[0].tests[0].expectedStatus = 'failed'; },
    r => { r.errors.push({}); },
  ]) {
    const r = report();
    mutate(r, r.suites[0].specs[0].tests[0].results[0]);
    assert.throws(() => validateJourney(r), /did not complete/);
  }
});

test('a C01 specification cannot substitute for the staged C30 workflow', async () => {
  const candidate = structuredClone(scenario);
  candidate.local_acceptance.requires.pop();
  const result = await validateReference({ root: process.cwd(), scenario: candidate });
  assert.ok(result.errors.some(e => e.includes('C30 local acceptance')));
});
