import { spawn, spawnSync } from 'node:child_process';
import { accessSync as fsAccessSync, constants as fsConstants } from 'node:fs';
import net from 'node:net';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';
import { probeEngineEnvironment } from './engine-preflight.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const python = join(root, '.venv', 'bin', 'python');
const webEntry = join(root, 'scripts', 'serve-web.mjs');
const webAssets = join(root, 'dist', 'web', 'index.html');

export function parseStartOptions(args = []) {
  const options = { webPort: 4173, enginePort: 4174 };
  for (let index = 0; index < args.length; index += 1) {
    const token = args[index];
    if (token === '--port' || token === '--web-port') {
      options.webPort = Number(args[++index]);
    } else if (token === '--engine-port') {
      options.enginePort = Number(args[++index]);
    } else if (token === '--help') {
      options.help = true;
    } else {
      throw new Error('Supported options: --port|--web-port <1..65535>, --engine-port <1..65535>, --help');
    }
  }
  if (options.help) return options;
  for (const [name, value] of Object.entries({ webPort: options.webPort, enginePort: options.enginePort })) {
    if (!Number.isInteger(value) || value < 1 || value > 65535) throw new Error(name + ' must be an integer between 1 and 65535.');
  }
  if (options.webPort === options.enginePort) throw new Error('Web and engine ports must be different.');
  return options;
}

export function validatePreparedRuntime({ pythonPath, webPath, run = spawnSync, cwd = root }) {
  try {
    fsAccessSync(pythonPath, fsConstants.X_OK);
    fsAccessSync(webPath, fsConstants.R_OK);
  } catch {
    throw new Error('Local engine is not prepared. Run npm run setup before npm start.');
  }
  const glibc = process.report?.getReport?.().header?.glibcVersionRuntime ?? '';
  const match = /^(\d+)\.(\d+)/.exec(glibc);
  if (process.platform !== 'linux' || process.arch !== 'x64' || !match ||
      Number(match[1]) < 2 || (Number(match[1]) === 2 && Number(match[2]) < 28)) {
    throw new Error('The C03 engine target requires Linux x86_64 with glibc 2.28 or newer.');
  }
  const result = probeEngineEnvironment(pythonPath, run, cwd);
  if (!result.ok) throw new Error('Local engine environment is invalid (' + result.error + '). Run npm run setup again.');
  return result.observed;
}

async function assertPortAvailable(port, label) {
  const server = net.createServer();
  await new Promise((resolvePromise, reject) => {
    server.once('error', error => reject(new Error('The ' + label + ' port ' + port + ' is unavailable: ' + error.code)));
    server.listen(port, '127.0.0.1', () => server.close(error => error ? reject(error) : resolvePromise()));
  });
}

function isChildExited(child) {
  return child.exitCode !== null || child.signalCode !== null;
}

function signalChildGroup(child, signal) {
  if (!child || child.pid === undefined) return;
  if (process.platform !== 'win32') {
    try {
      process.kill(-child.pid, signal);
      return;
    } catch (error) {
      if (error.code === 'ESRCH') return;
    }
  }
  try { child.kill(signal); } catch {}
}

async function terminateChild(child, graceMs = 3000) {
  if (!child || child.pid === undefined || isChildExited(child)) return false;
  const exited = once(child, 'exit').catch(() => []);
  signalChildGroup(child, 'SIGTERM');
  const graceful = await Promise.race([exited.then(() => true), delay(graceMs).then(() => false)]);
  if (graceful || isChildExited(child)) return false;
  const killed = once(child, 'exit').catch(() => []);
  signalChildGroup(child, 'SIGKILL');
  await Promise.race([killed, delay(1000)]);
  return true;
}

async function waitForJson(url, child, predicate, deadline, serviceName, getFailure, fetchImpl = fetch) {
  while (Date.now() < deadline) {
    const failure = getFailure();
    if (failure) throw failure;
    if (isChildExited(child)) throw new Error(serviceName + ' process exited before becoming ready.');
    try {
      const response = await fetchImpl(url, { cache: 'no-store', signal: AbortSignal.timeout(1000) });
      if (response.ok) {
        const payload = await response.json();
        if (predicate(payload)) return payload;
      }
    } catch {}
    await delay(100);
  }
  throw new Error(serviceName + ' did not become ready before the startup deadline.');
}

export async function supervise(options, dependencies = {}) {
  const spawnProcess = dependencies.spawn ?? spawn;
  const fetchImpl = dependencies.fetch ?? fetch;
  const startupTimeoutMs = Number.isInteger(dependencies.startupTimeoutMs) && dependencies.startupTimeoutMs >= 100 ? dependencies.startupTimeoutMs : 20000;
  const children = [];
  let stopping = false;
  let requestedSignal = null;
  let failure = null;
  let wakeExit;
  const exitSignal = new Promise(resolvePromise => { wakeExit = resolvePromise; });
  const onSignal = signal => {
    if (!requestedSignal) requestedSignal = signal;
    wakeExit();
  };
  const onSigInt = () => onSignal('SIGINT');
  const onSigTerm = () => onSignal('SIGTERM');
  const onChildExit = (name, code, signal) => {
    if (!stopping && !failure) {
      failure = new Error(name + ' exited unexpectedly (code=' + code + ', signal=' + signal + ').');
      wakeExit();
    }
  };
  const attach = (name, child) => {
    child.once('error', error => {
      if (!stopping && !failure) {
        failure = new Error(name + ' could not start: ' + error.message);
        wakeExit();
      }
    });
    child.once('exit', (code, signal) => onChildExit(name, code, signal));
  };

  process.once('SIGINT', onSigInt);
  process.once('SIGTERM', onSigTerm);
  try {
    validatePreparedRuntime({ pythonPath: python, webPath: webAssets, run: dependencies.spawnSync ?? spawnSync, cwd: root });
    const engineUrl = 'http://127.0.0.1:' + options.enginePort;
    const webUrl = 'http://127.0.0.1:' + options.webPort;
    await assertPortAvailable(options.enginePort, 'engine');

    const engine = spawnProcess(python, ['-m', 'flowweft', '--host', '127.0.0.1', '--port', String(options.enginePort)], {
      cwd: root,
      env: { ...process.env, PYTHONUNBUFFERED: '1', PYTHONDONTWRITEBYTECODE: '1' },
      stdio: 'inherit',
      detached: process.platform !== 'win32',
    });
    children.push(engine);
    attach('engine', engine);
    await waitForJson(
      engineUrl + '/readyz',
      engine,
      value => value.status === 'ready' && value.service === 'flowweft-engine',
      Date.now() + startupTimeoutMs,
      'Engine',
      () => failure || (requestedSignal ? new Error('Startup cancelled by ' + requestedSignal + '.') : null),
      fetchImpl,
    );
    console.log(JSON.stringify({ event: 'service_ready', service: 'engine', pid: engine.pid, url: engineUrl }));

    await assertPortAvailable(options.webPort, 'web');
    const web = spawnProcess(process.execPath, [
      webEntry,
      '--host', '127.0.0.1',
      '--port', String(options.webPort),
      '--root', 'dist/web',
      '--config', 'ops/web/runtime-config.json',
      '--engine-url', engineUrl,
    ], {
      cwd: root,
      env: process.env,
      stdio: 'inherit',
      detached: process.platform !== 'win32',
    });
    children.push(web);
    attach('web', web);
    await waitForJson(
      webUrl + '/readyz',
      web,
      value => value.status === 'ready' && value.scope === 'web-workspace',
      Date.now() + Math.min(startupTimeoutMs, 15000),
      'Web workspace',
      () => failure || (requestedSignal ? new Error('Startup cancelled by ' + requestedSignal + '.') : null),
      fetchImpl,
    );
    const version = await waitForJson(
      webUrl + '/api/v1/version',
      web,
      value => value.service === 'flowweft-engine' && value.api_version === 'v1' && value.domain_workflow === 'not_implemented',
      Date.now() + Math.min(startupTimeoutMs, 5000),
      'Same-origin engine route',
      () => failure || (requestedSignal ? new Error('Startup cancelled by ' + requestedSignal + '.') : null),
      fetchImpl,
    );
    console.log(JSON.stringify({
      event: 'flowweft_ready',
      web: webUrl,
      engine: engineUrl,
      webPid: web.pid,
      enginePid: engine.pid,
      engineVersion: version.version,
      domainWorkflow: 'not_implemented',
    }));
    await exitSignal;
  } catch (error) {
    if (!failure && !requestedSignal) failure = error;
  } finally {
    stopping = true;
    process.removeListener('SIGINT', onSigInt);
    process.removeListener('SIGTERM', onSigTerm);
    let forcedShutdowns = 0;
    for (const child of children.reverse()) if (await terminateChild(child)) forcedShutdowns += 1;
    if (forcedShutdowns > 0) {
      console.error(JSON.stringify({ event: 'forced_shutdown', children: forcedShutdowns }));
      if (!failure) failure = new Error('A child process required forced termination.');
    }
  }
  if (failure) throw failure;
  return { stopped: true, signal: requestedSignal, forcedShutdowns: 0 };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const options = parseStartOptions(process.argv.slice(2));
    if (options.help) {
      console.log('Usage: npm start -- [--port|--web-port 4173] [--engine-port 4174]');
    } else {
      await supervise(options);
    }
  } catch (error) {
    console.error(JSON.stringify({ event: 'startup_failed', error: error.message }));
    process.exitCode = 1;
  }
}
