// SPDX-License-Identifier: Apache-2.0
// Trust comes from an external Ed25519 public key and a release floor supplied by the owner.
import { spawnSync } from 'node:child_process';
import { createPublicKey, randomUUID, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { open, readdir, realpath, rename, unlink } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { verifyDistribution } from './release-publish.mjs';
import { json, sha256 } from './release-source.mjs';

const filename = 'accepted-release.json';
const digest = /^[a-f0-9]{64}$/;
const objectId = /^[a-f0-9]{40}$/;
const safeInt = n => Number.isSafeInteger(n) && n > 0;
const invalid = code => { throw new Error(code); };

async function readSmall(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size < 1 || stat.size > 8192) invalid('INVALID_EVIDENCE');
    const bytes = Buffer.alloc(stat.size + 1);
    const { bytesRead } = await handle.read(bytes);
    if (bytesRead !== stat.size) invalid('INVALID_EVIDENCE');
    return bytes.subarray(0, bytesRead);
  } finally { await handle.close(); }
}

function authenticate(bytes, key, fingerprint) {
  const { record, signature } = JSON.parse(bytes);
  const { revision, issued_at, expires_at, release_id, source_commit, source_tree } = record;
  const expected = {
    schema_version: 1, kind: 'flowweft-distribution', key_sha256: fingerprint,
    revision, issued_at, expires_at, release_id, source_commit, source_tree,
  };
  if (!safeInt(revision) || !safeInt(issued_at) || !safeInt(expires_at) || expires_at <= issued_at ||
      typeof release_id !== 'string' || !digest.test(release_id) ||
      typeof source_commit !== 'string' || !objectId.test(source_commit) ||
      typeof source_tree !== 'string' || !objectId.test(source_tree) ||
      typeof signature !== 'string' || !bytes.equals(Buffer.from(json({ record: expected, signature })))) {
    invalid('INVALID_EVIDENCE');
  }
  const sig = Buffer.from(signature, 'base64');
  if (sig.length !== 64 || sig.toString('base64') !== signature ||
      !verify(null, Buffer.from(json(expected)), key, sig)) invalid('SIGNATURE_REJECTED');
  return expected;
}

async function accept(state, record, raw, key, pin) {
  const directory = await open(state, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    const stat = await directory.stat();
    if (stat.uid !== process.geteuid() || (stat.mode & 0o777) !== 0o700) invalid('PRIVATE_DIRECTORY_REQUIRED');
    const lock = spawnSync('flock', ['--nonblock', '3'], { stdio: ['ignore', 'ignore', 'ignore', directory.fd] });
    if (lock.status !== 0) invalid('RELEASE_BUSY');
    const entries = await readdir(state);
    if (entries.some(name => name !== filename)) invalid('DEDICATED_DIRECTORY_REQUIRED');
    const target = join(state, filename);
    if (entries.includes(filename)) {
      // Even an expired receipt continues to define the last accepted revision.
      const prior = authenticate(await readSmall(target), key, pin);
      if (record.revision <= prior.revision) invalid('STALE_OR_REPLAYED');
    }
    const temp = join(state, '.pending-' + randomUUID());
    const handle = await open(temp, 'wx', 0o600);
    try {
      await handle.writeFile(raw);
      await handle.sync();
      const now = Math.floor(Date.now() / 1000);
      if (now < record.issued_at || now >= record.expires_at) invalid('EXPIRED_OR_FUTURE');
      await rename(temp, target);
      await directory.sync();
    } finally {
      await handle.close();
      await unlink(temp).catch(error => { if (error.code !== 'ENOENT') throw error; });
    }
  } finally { await directory.close(); }
}

async function main(args) {
  if (args.length === 1 && args[0] === '--help') {
    console.log('node scripts/verify-release.mjs RELEASE_DIR PROOF_JSON TRUSTED_DER KEY_SHA256 MIN_REVISION RECEIPTS');
    return;
  }
  if (args.length !== 6) invalid('USAGE');
  const [directory, proofPath, keyPath, pin, floor, state] = args;
  if (!digest.test(pin) || !safeInt(Number(floor)) || String(Number(floor)) !== floor) invalid('INVALID_POLICY');
  const requested = [directory, proofPath, keyPath, state].map(path => resolve(path));
  const paths = await Promise.all(requested.map(path => realpath(path)));
  const [release, proofFile, trustedKey, ledger] = paths;
  if (paths.some((path, i) => path !== requested[i]) || new Set(paths).size !== paths.length ||
      [proofFile, trustedKey, ledger].some(path => path.startsWith(release + sep))) {
    invalid('EXTERNAL_TRUST_REQUIRED');
  }
  const der = await readSmall(trustedKey);
  if (sha256(der) !== pin) invalid('UNTRUSTED_KEY');
  const key = createPublicKey({ format: 'der', type: 'spki', key: der });
  if (key.asymmetricKeyType !== 'ed25519' || !key.export({ format: 'der', type: 'spki' }).equals(der)) invalid('INVALID_KEY');
  const raw = await readSmall(proofFile);
  const record = authenticate(raw, key, pin);
  if (record.revision < Number(floor)) invalid('BELOW_RELEASE_FLOOR');
  const candidate = await verifyDistribution(release, record.release_id);
  if (candidate.source_commit !== record.source_commit || candidate.source_tree !== record.source_tree) {
    invalid('WRONG_SOURCE');
  }
  await accept(ledger, record, raw, key, pin);
  console.log(JSON.stringify({ accepted: true, ...record }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { await main(process.argv.slice(2)); }
  catch (error) {
    const reason = /^[A-Z_]+$/.test(error.message) ? error.message : 'VERIFICATION_FAILED';
    console.error(JSON.stringify({ accepted: false, reason }));
    process.exitCode = 1;
  }
}
