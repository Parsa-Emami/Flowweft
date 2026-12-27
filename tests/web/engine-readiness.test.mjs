import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request } from 'node:http';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { readFile } from 'node:fs/promises';
import { createWebServer } from '../../scripts/serve-web.mjs';

const config = JSON.parse(await readFile('ops/web/runtime-config.json', 'utf8'));
const route = '/api/v1/readiness';
const sentinel = 'SYNTHETIC_C29_VALUE';
const preview = {
  schema_version: 1, kind: 'local-readiness', engine: 'ready', providers: 'ready', storage: 'unconfigured',
};
const offline = { ...preview, engine: 'unavailable', providers: 'unavailable', storage: 'unavailable' };
const options = { root: 'dist/web', config, projectId: 'flowweft' };

async function listen(t, server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
  return 'http://127.0.0.1:' + server.address().port;
}

async function check(url, status, expected) {
  const res = await fetch(url + route);
  assert.equal(res.status, status);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await res.json(), expected);
}

test('configuration cannot select another diagnostic target', () => {
  assert.equal(config.readinessPath, route);
  for (const readinessPath of [null, '/api/v1/private/read', 'https://example.invalid', route + '?debug']) {
    assert.throws(() => createWebServer({ ...options, config: { ...config, readinessPath } }), /readiness/);
  }
});

test('a healthy static shell never implies engine availability', async t => {
  const base = await listen(t, createWebServer(options));
  assert.equal((await fetch(base + '/healthz')).status, 200);
  assert.equal((await fetch(base + '/readyz')).status, 200);
  await check(base, 503, offline);
  assert.equal((await fetch(base + route + '?token=' + sentinel)).status, 400);
  assert.equal((await fetch(base + route, { method: 'POST' })).status, 405);
  const withBody = request(base + route, { method: 'GET', headers: { 'content-length': sentinel.length } });
  const response = once(withBody, 'response');
  withBody.end(sentinel);
  const [message] = await response;
  message.resume();
  assert.equal(message.statusCode, 400);
});

test('gateway rejects untrusted diagnostic data and bounds its event stream', async t => {
  const events = [];
  const requests = [];
  let body = '', status = 200;
  const upstream = await listen(t, createServer((req, res) => {
    requests.push([req.url, req.headers.authorization, req.headers.cookie]);
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(body);
  }));
  const base = await listen(t, createWebServer({ ...options, engineBaseUrl: upstream, logReadiness: s => events.push(s) }));
  for (body of [sentinel, JSON.stringify({ ...preview, secret: sentinel }),
    JSON.stringify({ ...preview, providers: sentinel }), JSON.stringify(preview) + ' '.repeat(1024)]) {
    await check(base, 503, offline);
  }
  body = JSON.stringify(preview);
  status = 503;
  await check(base, 503, offline);
  assert.equal(events.length, 1);
  for (let i = 0; i < 32; i++) {
    status = i % 2 ? 503 : 200;
    body = JSON.stringify({ ...preview, storage: status === 200 ? 'ready' : 'unavailable' });
    const res = await fetch(base + route, { headers: { authorization: 'Bearer ' + sentinel, cookie: 'test=' + sentinel } });
    assert.equal(res.status, status);
    assert.deepEqual(await res.json(), JSON.parse(body));
  }
  assert.equal(events.length, 24);
  for (const entry of events) {
    assert.ok(entry.length < 160 && !entry.includes(sentinel));
    assert.equal(JSON.parse(entry).event, 'local_readiness');
  }
  for (const request of requests) assert.deepEqual(request, [route, undefined, undefined]);
});

test('real engine probes DuckDB and Parquet, then becomes unavailable independently of the web process',
  { timeout: 30_000 }, async t => {
    const env = { ...process.env };
    for (const name of Object.keys(env)) if (name.startsWith('FLOWWEFT_PRIVATE_')) delete env[name];
    const child = spawn('.venv/bin/python', ['-u', '-c', [
      'import socket, uvicorn',
      'from flowweft.http.app import app',
      'with socket.socket() as listener:',
      '    listener.bind(("127.0.0.1", 0))',
      '    print(listener.getsockname()[1], flush=True)',
      '    uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="warning")).run(sockets=[listener])',
    ].join('\n')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const exited = once(child, 'exit');
    t.after(async () => { child.kill(); await exited; });
    const lines = createInterface({ input: child.stdout });
    const first = await Promise.race([once(lines, 'line'), exited.then(() => [])]);
    assert.match(first[0] ?? '', /^[0-9]{1,5}$/);
    const url = 'http://127.0.0.1:' + first[0];
    const deadline = Date.now() + 10_000;
    while (!(await fetch(url + '/healthz').then(r => r.ok, () => false))) {
      assert.ok(Date.now() < deadline, 'Engine did not start');
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    const base = await listen(t, createWebServer({ ...options, engineBaseUrl: url }));
    await check(base, 200, preview);
    child.kill('SIGTERM');
    await exited;
    await check(base, 503, offline);
    assert.equal((await fetch(base + '/healthz')).status, 200);
  });
