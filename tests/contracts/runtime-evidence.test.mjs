import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify, createHash } from 'node:crypto';

// C06 test-only acceptance gate: real Ed25519, ephemeral keys, no production trust.
// This intentionally does not issue signed release or runtime evidence.
const bytes = value => Buffer.from(JSON.stringify(value), 'utf8');
const sha = value => createHash('sha256').update(value).digest('hex');
const root = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const source = Buffer.from('synthetic C06 source');
const digest = sha(source);
const fixture = {
  schema_version: 1, source_sha256: digest, revision: 2,
  issued_at: 100, expires_at: 200,
};
const envelope = (value = fixture, key = root.privateKey) => {
  const payload = bytes(value);
  return { payload, signature: sign(null, payload, key) };
};

function accept(candidate, trustedPublicKey, expectedSource, lastRevision, now) {
  if (!candidate || !Buffer.isBuffer(candidate.payload) ||
      !Buffer.isBuffer(candidate.signature) || candidate.payload.length > 4096 ||
      candidate.signature.length !== 64 ||
      !verify(null, candidate.payload, trustedPublicKey, candidate.signature)) {
    throw new Error('UNTRUSTED_EVIDENCE');
  }
  const value = JSON.parse(candidate.payload.toString('utf8'));
  const fields = ['schema_version', 'source_sha256', 'revision', 'issued_at', 'expires_at'];
  if (!value || typeof value !== 'object' || Object.keys(value).length !== fields.length ||
      !fields.every(key => Object.hasOwn(value, key)) || value.schema_version !== 1 ||
      value.source_sha256 !== expectedSource ||
      !Number.isSafeInteger(value.revision) || value.revision < 1 ||
      !Number.isSafeInteger(value.issued_at) || !Number.isSafeInteger(value.expires_at) ||
      value.expires_at <= value.issued_at || value.issued_at > now || value.expires_at <= now ||
      value.revision <= lastRevision) {
    throw new Error('INVALID_OR_STALE_EVIDENCE');
  }
  return value.revision;
}

test('trusted synthetic signer and exact source may advance a revision', () => {
  assert.equal(accept(envelope(), root.publicKey, digest, 1, 150), 2);
});

test('missing, modified and wrong-signer evidence fail before advancing authority', () => {
  let revision = 1;
  const original = envelope();
  const modified = Buffer.from(original.payload);
  modified[10] ^= 1;
  for (const candidate of [undefined, { payload: original.payload }, { ...original, payload: modified },
    envelope(fixture, other.privateKey)]) {
    assert.throws(() => { revision = accept(candidate, root.publicKey, digest, revision, 150); }, /UNTRUSTED_EVIDENCE/);
    assert.equal(revision, 1);
  }
});

test('valid signatures cannot authorize missing source binding, expiry or stale/replayed revisions', () => {
  let revision = 1;
  const missing = { ...fixture };
  delete missing.source_sha256;
  for (const value of [missing, { ...fixture, source_sha256: sha(Buffer.from('different')) },
    { ...fixture, expires_at: 150 }, { ...fixture, issued_at: 151 }, { ...fixture, revision: 1 }]) {
    assert.throws(() => { revision = accept(envelope(value), root.publicKey, digest, revision, 150); }, /INVALID_OR_STALE_EVIDENCE/);
    assert.equal(revision, 1);
  }
  revision = accept(envelope(), root.publicKey, digest, revision, 150);
  assert.throws(() => accept(envelope(), root.publicKey, digest, revision, 150), /INVALID_OR_STALE_EVIDENCE/);
  assert.equal(revision, 2);
});
