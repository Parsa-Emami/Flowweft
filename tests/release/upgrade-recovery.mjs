// SPDX-License-Identifier: Apache-2.0
// Run only against two disposable C31 builds. Keys exist in memory for this process alone.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { json, sha256 } from '../../scripts/release-source.mjs';

const [previous, next] = process.argv.slice(2);
const cases = JSON.parse(await readFile('tests/fixtures/flowweft/C35/cases.json', 'utf8'));
assert.equal(cases.license, 'CC0-1.0');
const root = await mkdtemp(join(tmpdir(), 'flowweft-release-test-'));
const state = join(root, 'receipts');
const revisions = [];
const accepted = join(state, 'accepted-release.json');
const keyFile = join(root, 'trust.der');
const proof = join(root, 'proof.json');
const signer = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const der = signer.publicKey.export({ format: 'der', type: 'spki' });
const pin = sha256(der);
const now = Math.floor(Date.now() / 1000);

async function envelope(directory, revision, overrides = {}, key = signer.privateKey) {
  const { source_commit, source_tree } = JSON.parse(await readFile(join(directory, 'provenance.json'), 'utf8'));
  const record = {
    schema_version: 1, kind: 'flowweft-distribution', key_sha256: pin,
    revision, issued_at: now - 60, expires_at: now + 3600,
    release_id: sha256(await readFile(join(directory, 'SHA256SUMS.txt'))),
    source_commit, source_tree, ...overrides,
  };
  return json({ record, signature: sign(null, Buffer.from(json(record)), key).toString('base64') });
}

async function check(directory, contents, expected, { trusted = pin, floor = '1' } = {}) {
  const before = await readFile(accepted).catch(error => { if (error.code !== 'ENOENT') throw error; });
  if (contents === null) await rm(proof, { force: true });
  else await writeFile(proof, contents);
  const result = spawnSync(process.execPath,
    ['scripts/verify-release.mjs', directory, proof, keyFile, trusted, floor, state],
    { encoding: 'utf8', timeout: 10_000 });
  if (typeof expected === 'number') {
    assert.equal(result.status, 0, result.stderr);
    const receipt = JSON.parse(result.stdout);
    assert.equal(receipt.accepted, true);
    assert.equal(receipt.revision, expected);
    revisions.push(receipt.revision);
    assert.equal(await readFile(accepted, 'utf8'), contents);
  } else {
    assert.equal(result.status, 1, result.stdout);
    assert.equal(result.stdout, '');
    assert.deepEqual(JSON.parse(result.stderr), { accepted: false, reason: expected });
    assert.deepEqual(await readFile(accepted), before);
  }
}

try {
  await mkdir(state, { mode: 0o700 });
  await writeFile(keyFile, der);
  const original = await envelope(previous, 1);
  const update = await envelope(next, 2);
  await check(previous, original, 1);
  await check(previous, original, cases.stale);
  await check(next, null, cases.missing);
  await check(next, update, cases.untrusted, { trusted: '0'.repeat(64) });
  await check(next, await envelope(next, 2, {}, other.privateKey), cases.signer);
  await check(next, await envelope(next, 2, { expires_at: now - 1 }), cases.expired);
  await check(next, update, cases.floor, { floor: '3' });
  await check(next, await envelope(next, 2, { source_commit: '0'.repeat(40) }), cases.source);
  const copy = join(root, 'candidate');
  await cp(next, copy, { recursive: true });
  const target = join(copy, 'flowweft-runtime.tar.gz');
  const altered = await readFile(target);
  altered[0] ^= 1;
  await writeFile(target, altered);
  await check(copy, update, cases.altered);
  await check(next, await envelope(next, 2, { issued_at: now + 60 }), cases.expired);
  await check(next, update, 2);
  await check(previous, original, cases.stale);
  await check(next, update, cases.stale);
  // A deliberate binary rollback requires a new authorization rather than replaying the old one.
  await check(previous, await envelope(previous, 3), 3);
  await check(next, update, cases.stale);
  assert.deepEqual(revisions, cases.acceptance.revisions);
  console.log(JSON.stringify({ synthetic: true, verified_revisions: revisions }));
} finally {
  await rm(root, { recursive: true, force: true });
}
