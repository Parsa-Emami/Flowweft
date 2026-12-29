// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import test from 'node:test';

const read = path => readFileSync(path, 'utf8');
const json = path => JSON.parse(read(path));
const guidePath = 'docs/release/USER_GUIDE.md';
const guide = read(guidePath);
const cases = json('tests/fixtures/flowweft/C34/cases.json');
const owner = json('tests/fixtures/flowweft/C33/cases.json').expected;

test('the public guide links to usable files, pinned commands and the private advisory form', () => {
  for (const path of [guidePath, 'README.md', 'SECURITY.md', 'OPEN_SOURCE.md', 'CONTRIBUTING.md', 'docs/engineering/CLONE_TO_RUN.md']) {
    for (const [, link] of read(path).matchAll(/\]\(([^)]+)\)/g)) {
      if (link.startsWith('#') || /^https?:/.test(link)) continue;
      const target = resolve(dirname(path), link.split('#')[0]);
      assert.ok(statSync(target).isFile(), path + ' -> ' + link);
    }
  }
  assert.ok(read('SECURITY.md').includes('https://github.com/Parsa-Emami/Flowweft/security/advisories/new'));
  const manifest = json('package.json');
  for (const pin of [read('.nvmrc').trim().replace(/^v/, ''), read('.python-version').trim(), manifest.packageManager.split('@')[1]]) {
    assert.ok(guide.includes(pin), pin);
  }
  for (const name of ['setup', 'doctor', 'test:clone', 'test:journey']) {
    assert.ok(manifest.scripts[name] && guide.includes('npm run ' + name), name);
  }
});

test('the tutorial inputs match the descriptor and previous owner observations', () => {
  assert.equal(cases.schema_version, 1);
  assert.equal(cases.license, 'CC0-1.0');
  const source = readFileSync(cases.source);
  const descriptor = json(cases.descriptor);
  assert.equal(source.length, descriptor.source_bytes);
  assert.equal(createHash('sha256').update(source).digest('hex'), descriptor.input_digest_sha256);
  assert.notEqual(readFileSync(cases.invalid).length, descriptor.source_bytes);
  assert.equal(cases.expected.owner_flows, owner.observed.flow_count);
  assert.equal(cases.expected.owner_partitions, owner.partition_count);
  assert.equal(cases.expected.statistical_findings, owner.finding_count);
  const errors = json('tests/fixtures/flowweft/C33/cases.json').errors;
  const stages = json('tests/scenarios/clone-to-value.json').local_acceptance.requires;
  assert.match(guide, /demo=\$\(mktemp -d \/tmp\/flowweft-guide\.X{8}\)/);
  assert.ok(guide.includes('for step in prepare interrupt recover restore damage repair'));
  assert.ok(guide.includes('tests/clone_workflow.py "$step" "$demo"'));
  for (const phrase of [cases.source, cases.descriptor, cases.invalid, cases.expected.mapping, cases.expected.rows,
    cases.expected.invalid, cases.expected.edited, errors.empty_source, errors.empty_descriptor, errors.interrupted,
    errors.provider_outage, owner.observed.flow_count + ' observed flows', ...stages]) {
    assert.ok(guide.includes(phrase), phrase);
  }
});
