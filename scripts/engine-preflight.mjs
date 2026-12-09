import { spawnSync } from 'node:child_process';

export const ENGINE_VERSIONS = Object.freeze({
  node: '24.19.0',
  npm: '11.17.0',
  python: '3.15.3',
  uv: '0.13.13',
  fastapi: '0.166.0',
  uvicorn: '0.56.0',
  duckdb: '2.0.1',
  pyarrow: '26.0.1',
});

export const ENGINE_PROBE_CODE = [
  'import importlib.metadata as metadata',
  'import json, platform',
  'names = ("fastapi", "uvicorn", "duckdb", "pyarrow")',
  'print(json.dumps({"python": platform.python_version(), "providers": {name: metadata.version(name) for name in names}}))',
].join('; ');

function successfulOutput(run, command, args, cwd) {
  const result = run(command, args, { encoding: 'utf8', timeout: 15000, cwd });
  if (result.error || result.status !== 0) return null;
  return String(result.stdout ?? '').trim();
}

export function validateEngineToolchain(value) {
  const errors = [];
  if (!value || typeof value !== 'object') return ['Toolchain probe did not return a result.'];
  const node = String(value.nodeVersion ?? '').replace(/^v/, '');
  const nodeParts = node.split('.').map(Number);
  if (nodeParts[0] !== 24 || nodeParts[1] < 19) errors.push('Node 24.19.0 or newer within Node 24 is required.');
  if (value.npmVersion !== ENGINE_VERSIONS.npm) errors.push('npm 11.17.0 is required.');
  if (value.pythonVersion !== ENGINE_VERSIONS.python) errors.push('CPython 3.15.3 is required.');
  if (!String(value.uvVersion ?? '').startsWith('uv ' + ENGINE_VERSIONS.uv + ' ')) errors.push('uv 0.13.13 is required.');
  if (value.platform !== 'linux' || value.arch !== 'x64') errors.push('The C03 engine target is Linux x86_64; use a supported Linux or WSL2 environment.');
  const glibc = String(value.glibcVersion ?? '');
  const match = /^(\d+)\.(\d+)/.exec(glibc);
  if (!match || Number(match[1]) < 2 || (Number(match[1]) === 2 && Number(match[2]) < 28)) {
    errors.push('glibc 2.28 or newer is required; musl and other libc targets are not certified.');
  }
  return errors;
}

export function probeEngineToolchain(run = spawnSync, overrides = {}) {
  const nodeVersion = overrides.nodeVersion ?? process.version;
  const npmVersion = successfulOutput(run, 'npm', ['--version']);
  const pythonOutput = successfulOutput(run, 'python3.15', [
    '-c',
    'import platform,sys; print(platform.python_version()); print(sys.executable)',
  ]);
  const uvVersion = successfulOutput(run, 'uv', ['--version']);
  const pythonLines = (pythonOutput ?? '').split(/\r?\n/);
  const glibcVersion = overrides.glibcVersion ??
    process.report?.getReport?.().header?.glibcVersionRuntime ??
    '';
  return {
    nodeVersion,
    npmVersion,
    pythonVersion: pythonLines[0] ?? '',
    pythonExecutable: pythonLines[1] ?? 'python3.15',
    uvVersion: uvVersion ?? '',
    platform: overrides.platform ?? process.platform,
    arch: overrides.arch ?? process.arch,
    glibcVersion,
  };
}

export function probeEngineEnvironment(pythonPath, run = spawnSync, cwd = process.cwd()) {
  const output = successfulOutput(run, pythonPath, ['-c', ENGINE_PROBE_CODE], cwd);
  if (!output) return { ok: false, error: 'ENGINE_ENVIRONMENT_UNAVAILABLE' };
  try {
    const observed = JSON.parse(output);
    const expectedProviders = {
      fastapi: ENGINE_VERSIONS.fastapi,
      uvicorn: ENGINE_VERSIONS.uvicorn,
      duckdb: ENGINE_VERSIONS.duckdb,
      pyarrow: ENGINE_VERSIONS.pyarrow,
    };
    if (observed.python !== ENGINE_VERSIONS.python) return { ok: false, error: 'PYTHON_VERSION_MISMATCH', observed };
    if (JSON.stringify(observed.providers) !== JSON.stringify(expectedProviders)) {
      return { ok: false, error: 'ENGINE_PROVIDER_VERSION_MISMATCH', observed };
    }
    return { ok: true, observed };
  } catch {
    return { ok: false, error: 'ENGINE_ENVIRONMENT_INVALID' };
  }
}
