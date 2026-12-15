import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { setup, supportedNode } from '../../scripts/oss-bootstrap.mjs';
import { validateEngineToolchain } from '../../scripts/engine-preflight.mjs';
import { parseStartOptions, validatePreparedRuntime } from '../../scripts/start-local.mjs';
import { validate } from '../../scripts/roadmap.mjs';

const validToolchain = {
  nodeVersion: 'v24.19.0',
  npmVersion: '11.17.0',
  pythonVersion: '3.15.3',
  pythonExecutable: '/usr/bin/python3.15',
  uvVersion: 'uv 0.13.13 (x86_64-unknown-linux-gnu)',
  platform: 'linux',
  arch: 'x64',
  glibcVersion: '2.39',
};

test('setup validates the exact toolchain and stops at the first failed install', () => {
  assert.equal(supportedNode('v24.19.0'), true);
  assert.equal(supportedNode('v24.20.1'), true);
  assert.equal(supportedNode('v25.1.0'), false);
  assert.deepEqual(validateEngineToolchain(validToolchain), []);
  assert.ok(validateEngineToolchain({ ...validToolchain, pythonVersion: '3.14.9' }).some(error => error.includes('CPython 3.15.3')));
  assert.ok(validateEngineToolchain({ ...validToolchain, uvVersion: 'uv 0.10.0' }).some(error => error.includes('uv 0.13.13')));
  assert.ok(validateEngineToolchain({ ...validToolchain, platform: 'win32', arch: 'x64' }).some(error => error.includes('Linux x86_64')));
  assert.ok(validateEngineToolchain({ ...validToolchain, npmVersion: undefined }).some(error => error.includes('npm 11.17.0')));
  assert.ok(validateEngineToolchain(null).length > 0);
  assert.throws(() => validatePreparedRuntime({ pythonPath: '/missing/.venv/bin/python', webPath: '/missing/dist/web/index.html' }), /not prepared/);
  assert.throws(() => setup(['--unknown']), /options/);
  const environment = { npm_execpath: '/pinned/npm/bin/npm-cli.js' };
  const calls = [];
  const failAtUvSync = (command, args) => {
    calls.push({ command, args });
    return { status: command === 'uv' && args[0] === 'sync' ? 1 : 0 };
  };
  assert.throws(() => setup([], failAtUvSync, 'v24.19.0', environment, validToolchain), /failed/);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].command, process.execPath);
  assert.equal(calls[1].command, 'uv');
  const checked = setup(['--check'], () => { throw new Error('must not execute'); }, 'v24.19.0', environment, validToolchain);
  assert.equal(checked.executed, false);
  assert.equal(checked.capability, 'local-engine-runtime-smoke');
});

test('start options are loopback-only and validate independent ports', () => {
  assert.deepEqual(parseStartOptions(['--port', '4301', '--engine-port', '4302']), { webPort: 4301, enginePort: 4302 });
  assert.throws(() => parseStartOptions(['--web-port', '0']), /between 1 and 65535/);
  assert.throws(() => parseStartOptions(['--web-port', '4173', '--engine-port', '4173']), /different/);
  assert.throws(() => parseStartOptions(['--host', '0.0.0.0']), /Supported options/);
});

test('roadmap rejects absent resources, escaping paths and unproved completion', async () => {
  const read = async path => JSON.parse(await readFile(new URL('../../' + path, import.meta.url), 'utf8'));
  const values = await Promise.all(['plans/roadmap.json', 'plans/progress.json', 'plans/requirements.json', 'plans/release-gates.json'].map(read));
  assert.deepEqual(validate(...values), []);
  const missing = structuredClone(values); delete missing[0].commits[6].resources.fixture;
  assert.ok(validate(...missing).some(e => e.includes('resources')));
  const unsafe = structuredClone(values); unsafe[0].commits[6].deliverables.push('../escape'); assert.ok(validate(...unsafe).some(e => e.includes('unsafe')));
  const circular = structuredClone(values); circular[0].commits[0].verification_commands[1].introduced_by = 'C06'; assert.ok(validate(...circular).some(e => e.includes('future task')));
  const unsafeFixture = structuredClone(values); unsafeFixture[0].commits[6].resources.fixture.path = '../escape'; assert.ok(validate(...unsafeFixture).some(e => e.includes('unsafe')));
  // Construct an invalid verification independently of live roadmap progress.
  const fake = structuredClone(values);
  Object.assign(fake[1].commits[6], { status: 'verified', evidence: [], source_identity: null });
  assert.ok(validate(...fake).some(e => e.includes('C07: unproved completion')));
  const missingDependency = structuredClone(values);
  missingDependency[1].commits[5].status = 'planned';
  Object.assign(missingDependency[1].commits[6], {
    status: 'verified', evidence: ['docs/evidence/C07.json'], source_identity: 'sha256:' + 'a'.repeat(64),
  });
  assert.ok(validate(...missingDependency).some(e => e.includes('C07: unproved completion')));
});
