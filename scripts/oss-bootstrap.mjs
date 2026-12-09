import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';
import {
  ENGINE_PROBE_CODE,
  probeEngineEnvironment,
  probeEngineToolchain,
  validateEngineToolchain,
} from './engine-preflight.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const venvPython = join(root, '.venv', 'bin', 'python');
export const supportedNode = version => {
  const [major, minor] = version.replace(/^v/, '').split('.').map(Number);
  return major === 24 && minor >= 19;
};

export function setup(args = [], run = spawnSync, version = process.version, environment = process.env, toolchainOverride = null) {
  if (!supportedNode(version)) throw new Error('Use Node 24.19.0 or a newer Node 24 release.');
  if (args.some(arg => !['--check', '--skip-install'].includes(arg))) {
    throw new Error('Supported setup options: --check, --skip-install');
  }
  const toolchain = toolchainOverride ?? probeEngineToolchain(run, { nodeVersion: version });
  const errors = validateEngineToolchain(toolchain);
  if (errors.length) throw new Error('Engine setup prerequisites failed: ' + errors.join(' '));
  if (!environment.npm_execpath) throw new Error('Run this command through npm run setup.');
  if (!existsSync(join(root, 'pyproject.toml')) || !existsSync(join(root, 'uv.lock'))) {
    throw new Error('The committed pyproject.toml and uv.lock are required. Restore the repository lockfiles before setup.');
  }

  const skipInstall = args.includes('--skip-install');
  if (skipInstall && (!existsSync(join(root, 'node_modules', '.bin', 'vite')) || !existsSync(venvPython))) {
    throw new Error('--skip-install requires existing node_modules and .venv; run npm run setup without this option first.');
  }
  const steps = skipInstall
    ? [['npm', 'run', 'build']]
    : [
        ['npm', 'ci', '--ignore-scripts', '--no-fund'],
        ['uv', 'sync', '--frozen', '--python', toolchain.pythonExecutable],
        ['uv', 'run', '--frozen', 'python', '-c', ENGINE_PROBE_CODE],
        ['npm', 'run', 'build'],
      ];
  if (args.includes('--check')) {
    return { executed: false, steps, capability: 'local-engine-runtime-smoke', enginePrepared: false, prerequisites: toolchain };
  }

  for (const step of steps) {
    let command;
    let commandArgs;
    if (step[0] === 'npm') {
      command = process.execPath;
      commandArgs = [environment.npm_execpath, ...step.slice(1)];
    } else {
      command = step[0];
      commandArgs = step.slice(1);
    }
    const result = run(command, commandArgs, {
      cwd: root,
      stdio: 'inherit',
      timeout: 20 * 60 * 1000,
    });
    if (result.error || result.status !== 0) {
      throw new Error('Setup failed at ' + step.join(' ') + '; correct the reported issue and rerun npm run setup.');
    }
  }
  return { executed: true, steps, capability: 'local-engine-runtime-smoke', enginePrepared: true, domainWorkflow: 'not_implemented' };
}

async function probeService(url) {
  try {
    const response = await fetch(url, { cache: 'no-store', signal: AbortSignal.timeout(750) });
    let payload = null;
    try { payload = await response.json(); } catch {}
    return { status: response.ok ? 'ready' : 'not_ready', httpStatus: response.status, payload };
  } catch {
    return { status: 'stopped' };
  }
}

async async function probeService(url) {
  try {
    const response = await fetch(url, { cache: 'no-store', signal: AbortSignal.timeout(750) });
    let payload = null;
    try { payload = await response.json(); } catch {}
    return { status: response.ok ? 'ready' : 'not_ready', httpStatus: response.status, payload };
  } catch {
    return { status: 'stopped' };
  }
}

async function doctor() {
  let toolchain;
  let prerequisiteErrors = [];
  try {
    toolchain = probeEngineToolchain(spawnSync);
    prerequisiteErrors = validateEngineToolchain(toolchain);
  } catch (error) {
    prerequisiteErrors = [error.message];
  }
  const engine = existsSync(venvPython)
    ? probeEngineEnvironment(venvPython, spawnSync, root)
    : { ok: false, error: 'ENGINE_ENVIRONMENT_NOT_PREPARED' };
  const lockCheck = spawnSync('uv', ['lock', '--check'], { cwd: root, encoding: 'utf8', timeout: 60000 });
  const pythonLockValid = !lockCheck.error && lockCheck.status === 0;
  const webAssetsBuilt = existsSync(join(root, 'dist', 'web', 'index.html'));
  let projectState = {};
  try { projectState = JSON.parse(readFileSync(join(root, 'plans', 'project-state.json'), 'utf8')); } catch {}
  const localOrigin = (value, fallback) => {
    try {
      const url = new URL(value);
      if (url.protocol === 'http:' && url.hostname === '127.0.0.1' && url.port) return url.origin;
    } catch {}
    return fallback;
  };
  const webOrigin = localOrigin(process.env.FLOWWEFT_WEB_URL ?? '', 'http://127.0.0.1:4173');
  const engineOrigin = localOrigin(process.env.FLOWWEFT_ENGINE_URL ?? '', 'http://127.0.0.1:4174');
  const [webService, engineService, sameOriginApi] = await Promise.all([
    probeService(webOrigin + '/readyz'),
    probeService(engineOrigin + '/readyz'),
    probeService(webOrigin + '/api/v1/version'),
  ]);
  const report = {
    nodeSupported: supportedNode(process.version),
    prerequisites: { ok: prerequisiteErrors.length === 0, errors: prerequisiteErrors, observed: toolchain ?? null },
    pythonLockValid,
    webAssetsBuilt,
    engineDependenciesReady: engine.ok,
    engineEnvironment: engine.observed ?? null,
    services: { web: webService, engine: engineService, sameOriginEngineApi: sameOriginApi },
    domainWorkflow: 'not_implemented',
    readiness: projectState.readiness ?? 'unknown',
    coreReady: false,
    start: 'npm start',
    next: 'npm run plan -- next',
  };
  console.log(JSON.stringify(report, null, 2));
  if (!report.nodeSupported || prerequisiteErrors.length || !pythonLockValid || !webAssetsBuilt || !engine.ok) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv[2] === 'doctor') await doctor();
    else if (process.argv[2] === 'setup') {
      const result = setup(process.argv.slice(3));
      console.log(JSON.stringify({
        ...result,
        start: 'npm start',
        note: 'C03 provides local runtime health/version only; domain parsing and analysis remain future work.',
      }, null, 2));
    } else throw new Error('Usage: npm run setup [-- --check|--skip-install] or npm run doctor');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
