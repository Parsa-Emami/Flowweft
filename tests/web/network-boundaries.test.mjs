// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createWebServer } from '../../scripts/serve-web.mjs';
import cases from '../fixtures/flowweft/C32/cases.json' with { type: 'json' };

const config = JSON.parse(await readFile('ops/web/runtime-config.json', 'utf8'));

async function gateway(t, engineBaseUrl = null) {
  const temp = await mkdtemp(join(tmpdir(), 'flowweft-c32-'));
  const root = join(temp, 'web');
  await mkdir(join(root, 'assets'), { recursive: true });
  const server = createWebServer({ root, config, projectId: config.projectId, engineBaseUrl });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    await rm(temp, { recursive: true, force: true });
  });
  const port = server.address().port;
  return { base: 'http://127.0.0.1:' + port, port, root, temp };
}

async function check(url, status, options = {}, cache = 'no-store') {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(8000) });
  const text = await response.text();
  assert.equal(response.status, status, url);
  assert.equal(response.headers.get('cache-control'), cache, url);
  assert.equal(response.headers.get('access-control-allow-origin'), null);
  if (options.method === 'HEAD') assert.equal(text, '');
  return text;
}

function localGet(url, headers, body = '') {
  return new Promise((resolve, reject) => {
    const req = request(url, { headers, agent: false, signal: AbortSignal.timeout(8000) }, res => {
      let raw = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { raw += chunk; });
      res.once('error', reject);
      res.once('end', () => resolve([res.statusCode, res.headers['cache-control'], raw]));
    });
    req.once('error', reject);
    req.end(body);
  });
}

test('the effective Host port must belong to this listener', async t => {
  const { base, port } = await gateway(t);
  for (const host of ['localhost', '127.0.0.1', '[::1]']) {
    const accepted = await localGet(base + '/healthz', { host: host + ':' + port });
    assert.equal(accepted[0], 200);
    for (const value of [host, host + ':' + (port === 4100 ? 4101 : 4100)]) {
      const [status, cache, raw] = await localGet(base + '/healthz', { host: value });
      assert.deepEqual([status, cache, JSON.parse(raw)], [403, 'no-store', { error: cases.expected_errors.host }]);
    }
  }
});

test('the shell rejects foreign read origins even without an engine', async t => {
  const { base } = await gateway(t);
  for (const path of cases.read_routes) {
    const foreign = { headers: { origin: cases.unrelated_origin } };
    const denied = JSON.parse(await check(base + path, 403, foreign));
    assert.deepEqual(denied, { error: cases.expected_errors.origin });
    await check(base + path, 403, { ...foreign, method: 'HEAD' });
    await check(base + path, 503, { headers: { origin: base } });
  }
});

test('body-bearing API reads fail before the engine is consulted', async t => {
  const { base } = await gateway(t);
  for (const path of cases.read_routes) {
    const [status, cache, raw] = await localGet(base + path, { 'content-length': '2' }, '{}');
    assert.deepEqual([status, cache, JSON.parse(raw)], [400, 'no-store', { error: cases.expected_errors.body }]);
  }
});

test('readiness tracks a usable local entry and recovers without restart', async t => {
  const { base, root, temp } = await gateway(t);
  const entry = join(root, 'index.html');
  await writeFile(join(temp, 'outside'), 'unrelated');
  for (const create of [() => mkdir(entry), () => writeFile(entry, ''), () => symlink(join(temp, 'outside'), entry)]) {
    await create();
    await check(base + '/readyz', 503);
    await check(base + '/', 404);
    await rm(entry, { recursive: true });
  }
  await writeFile(entry, '<html>Ready</html>');
  await check(base + '/readyz', 200);
  assert.equal(await check(base + '/', 200), '<html>Ready</html>');
  await rm(entry);
  await check(base + '/readyz', 503);
  await check(base + '/healthz', 200);
});

test('only versioned browser bundles are eligible for long-term caching', async t => {
  const { base, root } = await gateway(t);
  for (const name of [...cases.mutable_assets, ...cases.hashed_assets]) {
    const cache = cases.hashed_assets.includes(name) ? 'public, max-age=31536000, immutable' : 'no-store';
    await writeFile(join(root, 'assets', name), 'asset');
    for (const method of ['GET', 'HEAD']) await check(base + '/assets/' + name, 200, { method }, cache);
  }
  await check(base + '/assets/absent-B4rb9dwQ.js', 404);
  await check(base + '/runtime-config.json', 200);
});
