import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { validMeasurement } from '../../scripts/benchmark-local.mjs';

test('benchmark rejects unexpected arguments without emitting a partial result', () => {
  const run = spawnSync(process.execPath, ['scripts/benchmark-local.mjs', '--unexpected'], { encoding: 'utf8' });
  assert.equal(run.status, 2);
  assert.equal(run.stdout, '');
  assert.deepEqual(JSON.parse(run.stderr), { schema_version: 1, status: 'error', error_code: 'INVALID_ARGUMENTS' });
});

test('replayed observations, rejection codes and resource counters bind the benchmark result', () => {
  const run = spawnSync(process.execPath, ['scripts/benchmark-local.mjs'], {
    encoding: 'utf8', timeout: 140_000,
  });
  assert.equal(run.status, 0, run.stderr);
  const result = JSON.parse(run.stdout);
  assert.equal(validMeasurement(result, result.source_identity), true);
  assert.equal(validMeasurement(result, 'sha256:' + '0'.repeat(64)), false);
  for (const mutate of [
    r => { r.restart.observed.flow_count--; },
    r => { r.restart.inference.inference_sha256 = ''; },
    r => { r.saturation.error_code = 'UNKNOWN'; },
    r => { r.over_limit.status = 'committed'; },
    r => { r.target.inference.finding_count = 0; },
    r => { r.cancellation.peak_rss_bytes = 0; },
    r => { delete r.target.wall_ns; },
    r => { delete r.restart.saturation; },
  ]) {
    const changed = structuredClone(result);
    mutate(changed);
    assert.equal(validMeasurement(changed, result.source_identity), false);
  }
});
