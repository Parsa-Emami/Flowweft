import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createWebServer } from '../../scripts/serve-web.mjs';
import matrix from '../fixtures/flowweft/C27/surfaces.json' with { type: 'json' };

test('the loopback gateway enforces the C27 request policy even without an engine', async t => {
  const config = { projectId: 'flowweft', apiBasePath: '/api', engineEnabled: false, maxPreviewBytes: 1048576 };
  const server = createWebServer({ root: '.', config, projectId: config.projectId });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  const post = { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' };

  async function denied(path, options, status, code) {
    const res = await fetch(base + path, options);
    assert.equal(res.status, status, path);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('access-control-allow-origin'), null);
    const result = await res.json();
    assert.equal(result.committed, false, path);
    assert.equal(result.error_code, code, path);
    assert.equal('items' in result, false);
    if ('retained' in result) assert.equal(result.retained, false);
  }

  for (const path of [...matrix.preview_post, ...matrix.grant_post]) {
    await denied(path, {}, 405, 'INVALID_CONTRACT');
    await denied(path + '?view=summary', post, 400, 'INVALID_CONTRACT');
    await denied(path, { ...post, headers: { ...post.headers, origin: 'https://example.invalid' } },
      403, 'INVALID_ORIGIN');
    await denied(path, { ...post, headers: { ...post.headers, origin: base } }, 503, 'ENGINE_UNAVAILABLE');
  }
  for (const path of matrix.grant_post) {
    await denied(path, post, 403, 'INVALID_ORIGIN');
  }
});
