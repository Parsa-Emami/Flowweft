import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const root = fileURLToPath(new URL('../../', import.meta.url));
const fixture = name => JSON.parse(readFileSync(join(root, 'tests/fixtures/flowweft/C04', name), 'utf8'));
const positive = fixture('positive.json');
function validate(raw) {
  const result = spawnSync(join(root, '.venv/bin/python'), ['-m', 'flowweft.contracts'], {
    cwd: root, input: raw, encoding: 'utf8', timeout: 5000, maxBuffer: 65536,
  });
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  return JSON.parse(result.stdout);
}
test('actual engine validates the versioned descriptor identically across fresh processes', () => {
  const first = validate(JSON.stringify(positive));
  assert.equal(first.status, 'validated');
  assert.equal(first.scope, 'contract-only');
  assert.equal(first.committed, false);
  assert.equal(first.input_digest_sha256, positive.input_digest_sha256);
  assert.deepEqual(validate(JSON.stringify(positive)), first);
});
test('actual engine rejects every compatibility and mapping fixture', () => {
  for (const item of fixture('negative.json')) {
    const value = structuredClone(positive);
    Object.assign(value, item.patch ?? {});
    if (item.remove) delete value[item.remove];
    if (item.remove_mapping) delete value.mapping[item.remove_mapping];
    Object.assign(value.mapping ?? {}, item.mapping_patch ?? {});
    const outcome = validate(JSON.stringify(value));
    assert.equal(outcome.status, 'rejected', item.name);
    assert.equal(outcome.error_code, item.expected, item.name);
    assert.equal(outcome.committed, false, item.name);
  }
});
test('malformed, duplicate-key, deeply nested and oversized wire input fail closed', () => {
  for (const raw of ['{', '{"schema_version":1,"schema_version":1}', '{"x":NaN}', '['.repeat(1500)]) {
    assert.equal(validate(raw).error_code, 'MALFORMED_JSON');
  }
  assert.equal(validate(' '.repeat(65537)).error_code, 'SIZE_LIMIT_EXCEEDED');
});
