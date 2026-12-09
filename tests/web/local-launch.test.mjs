import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import net from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { parseStartOptions, supervise } from '../../scripts/start-local.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const supervisor = join(root, 'scripts', 'start-local.mjs');

async function listen(port = 0) {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return { server, port: server.address().port };
}

async function closed(port) {
  await delay(100);
  return await new Promise(resolve => {
    const socket = net.connect({ host: '127.0.0.1', port });
    socket.setTimeout(500);
    socket.once('connect', () => { socket.destroy(); resolve(false); });
    socket.once('error', () => resolve(true));
    socket.once('timeout', () => { socket.destroy(); resolve(true); });
  });
}

function start(webPort, enginePort) {
  const child = spawn(process.execPath, [supervisor, '--web-port', String(webPort), '--engine-port', String(enginePort)], {
    cwd: root,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', value => { stdout += value; });
  child.stderr.on('data', value => { stderr += value; });
  return { child, output: () => ({ stdout, stderr }) };
}

async function waitForReady(instance, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const output = instance.output();
    const ready = output.stdout.split(/\r?\n/).map(line => {
      try { return JSON.parse(line); } catch { return null; }
    }).find(item => item?.event === 'flowweft_ready');
    if (ready) return ready;
    if (instance.child.exitCode !== null) throw new Error('Supervisor exited early: ' + output.stderr + output.stdout);
    await delay(100);
  }
  instance.child.kill('SIGKILL');
  throw new Error('Supervisor startup timed out: ' + instance.output().stderr);
}

async function waitForExit(child, timeoutMs = 15000) {
  if (child.exitCode !== null) return child.exitCode;
  const result = await Promise.race([
    new Promise(resolve => child.once('exit', code => resolve(code))),
    delay(timeoutMs).then(() => null),
  ]);
  if (result === null) {
    child.kill('SIGKILL');
    throw new Error('Supervisor did not stop within its shutdown deadline.');
  }
  return result;
}

test('supervisor starts both services, proxies typed runtime status and supports repeatable clean shutdown', async t => {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const web = await listen();
    const engine = await listen();
    await new Promise(resolve => web.server.close(resolve));
    await new Promise(resolve => engine.server.close(resolve));
    const instance = start(web.port, engine.port);
    t.after(async () => { if (instance.child.exitCode === null) { instance.child.kill('SIGTERM'); await waitForExit(instance.child); } });
    const ready = await waitForReady(instance);
    assert.equal(ready.domainWorkflow, 'not_implemented');
    const doctor = spawnSync(process.execPath, [join(root, 'scripts', 'oss-bootstrap.mjs'), 'doctor'], {
      cwd: root,
      encoding: 'utf8',
      env: {
        ...process.env,
        FLOWWEFT_WEB_URL: 'http://127.0.0.1:' + web.port,
        FLOWWEFT_ENGINE_URL: 'http://127.0.0.1:' + engine.port,
      },
    });
    assert.equal(doctor.status, 0, doctor.stderr);
    const doctorReport = JSON.parse(doctor.stdout);
    assert.equal(doctorReport.pythonLockValid, true);
    assert.equal(doctorReport.engineDependenciesReady, true);
    assert.equal(doctorReport.services.web.status, 'ready');
    assert.equal(doctorReport.services.engine.status, 'ready');
    assert.equal(doctorReport.services.sameOriginEngineApi.status, 'ready');
    assert.equal(doctorReport.coreReady, false);
    const versionResponse = await fetch('http://127.0.0.1:' + web.port + '/api/v1/version');
    assert.equal(versionResponse.status, 200);
    const version = await versionResponse.json();
    assert.equal(version.service, 'flowweft-engine');
    assert.equal(version.api_version, 'v1');
    assert.equal(version.python_version, '3.15.3');
    assert.equal(version.providers.duckdb, '2.0.1');
    assert.equal(version.providers.pyarrow, '26.0.1');
    assert.equal(version.domain_workflow, 'not_implemented');
    assert.equal((await fetch('http://127.0.0.1:' + web.port + '/api/v1/health')).status, 200);
    assert.equal((await fetch('http://127.0.0.1:' + web.port + '/healthz')).status, 200);
    assert.equal((await fetch('http://127.0.0.1:' + web.port + '/readyz')).status, 200);
    const shutdownStarted = Date.now();
    instance.child.kill('SIGTERM');
    assert.equal(await waitForExit(instance.child), 0);
    assert.ok(Date.now() - shutdownStarted < 5000, 'normal shutdown must not fall back to forced termination');
    assert.equal(await closed(web.port), true);
    assert.equal(await closed(engine.port), true);
  }
});

test('an occupied engine port fails before starting either service', async t => {
  const occupied = await listen();
  t.after(() => new Promise(resolve => occupied.server.close(resolve)));
  const web = await listen();
  await new Promise(resolve => web.server.close(resolve));
  const instance = start(web.port, occupied.port);
  t.after(async () => { if (instance.child.exitCode === null) { instance.child.kill('SIGTERM'); await waitForExit(instance.child); } });
  assert.equal(await waitForExit(instance.child), 1);
  assert.match(instance.output().stderr + instance.output().stdout, /engine port .* unavailable/i);
  assert.equal(await closed(web.port), true);
});

test('an occupied web port terminates the engine after partial startup', async t => {
  const occupied = await listen();
  const engine = await listen();
  await new Promise(resolve => engine.server.close(resolve));
  const instance = start(occupied.port, engine.port);
  t.after(async () => {
    if (instance.child.exitCode === null) { instance.child.kill('SIGTERM'); await waitForExit(instance.child); }
    await new Promise(resolve => occupied.server.close(resolve));
  });
  assert.equal(await waitForExit(instance.child), 1);
  assert.match(instance.output().stderr + instance.output().stdout, /web port .* unavailable/i);
  assert.equal(await closed(engine.port), true);
});

test('an engine child crash terminates its web sibling and fails the supervisor', async t => {
  const web = await listen();
  const engine = await listen();
  await new Promise(resolve => web.server.close(resolve));
  await new Promise(resolve => engine.server.close(resolve));
  const instance = start(web.port, engine.port);
  t.after(async () => { if (instance.child.exitCode === null) { instance.child.kill('SIGTERM'); await waitForExit(instance.child); } });
  const ready = await waitForReady(instance);
  process.kill(ready.enginePid, 'SIGKILL');
  assert.equal(await waitForExit(instance.child), 1);
  assert.equal(await closed(web.port), true);
  assert.equal(await closed(engine.port), true);
});

test('start option parser rejects invalid ports and identical service ports', () => {
  assert.deepEqual(parseStartOptions(['--port', '4301', '--engine-port', '4302']), { webPort: 4301, enginePort: 4302 });
  assert.throws(() => parseStartOptions(['--web-port', '0']), /between 1 and 65535/);
  assert.throws(() => parseStartOptions(['--web-port', '4173', '--engine-port', '4173']), /different/);
  assert.throws(() => parseStartOptions(['--host', '0.0.0.0']), /Supported options/);
});

test('engine readiness startup timeout terminates the partially started engine', async () => {
  const web = await listen();
  const engine = await listen();
  await new Promise(resolve => web.server.close(resolve));
  await new Promise(resolve => engine.server.close(resolve));
  await assert.rejects(
    supervise(
      { webPort: web.port, enginePort: engine.port },
      { startupTimeoutMs: 300, fetch: async () => ({ ok: false, status: 503 }) },
    ),
    /Engine did not become ready before the startup deadline/,
  );
  assert.equal(await closed(engine.port), true);
  assert.equal(await closed(web.port), true);
});

test('SIGTERM during engine startup cancels launch and cleans the partial runtime', async () => {
  const web = await listen();
  const engine = await listen();
  await new Promise(resolve => web.server.close(resolve));
  await new Promise(resolve => engine.server.close(resolve));
  const moduleUrl = pathToFileURL(supervisor).href;
  const source = [
    `import { supervise } from ${JSON.stringify(moduleUrl)};`,
    'let sent = false;',
    `const result = await supervise({ webPort: ${web.port}, enginePort: ${engine.port} }, {`,
    '  startupTimeoutMs: 3000,',
    '  fetch: async () => {',
    "    if (!sent) { sent = true; process.kill(process.pid, 'SIGTERM'); }",
    '    return { ok: false, status: 503 };',
    '  },',
    '});',
    'console.log(JSON.stringify(result));',
  ].join('\n');
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', source], {
    cwd: root,
    encoding: 'utf8',
    timeout: 10000,
  });
  assert.equal(child.status, 0, child.stderr || child.stdout);
  const result = JSON.parse(child.stdout.trim().split(/\r?\n/).at(-1));
  assert.equal(result.stopped, true);
  assert.equal(result.signal, 'SIGTERM');
  assert.equal(result.forcedShutdowns, 0);
  assert.equal(await closed(engine.port), true);
  assert.equal(await closed(web.port), true);
});
