import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import net from 'node:net';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const root = fileURLToPath(new URL('../', import.meta.url));
const temp = await mkdtemp(join(tmpdir(), 'oss-clone-'));
let supervisor;

function run(command, args, cwd, options = {}) {
  const result = spawnSync(command, args, {
    cwd, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024, ...options,
  });
  if (result.status !== 0) {
    throw new Error(`${command} failed: ${result.stdout ?? ''}${result.stderr ?? result.error?.message ?? ''}`);
  }
  return result.stdout.trim();
}

async function freePort() {
  const server = net.createServer();
  await new Promise((resolvePromise, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolvePromise);
  });
  const port = server.address().port;
  await new Promise(resolvePromise => server.close(resolvePromise));
  return port;
}

async function waitForReady(child, readOutput) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const output = readOutput();
    const ready = output.stdout.split(/\r?\n/).map(line => {
      try { return JSON.parse(line); } catch { return null; }
    }).find(item => item?.event === 'flowweft_ready');
    if (ready) return ready;
    if (child.exitCode !== null) throw new Error('Supervisor exited early: ' + output.stderr + output.stdout);
    await delay(100);
  }
  throw new Error('Clean clone engine startup timed out: ' + readOutput().stderr);
}

async function stop(child) {
  if (child.exitCode !== null) return child.exitCode;
  const exited = new Promise(resolvePromise => child.once('exit', resolvePromise));
  child.kill('SIGTERM');
  const code = await Promise.race([exited, delay(15000).then(() => null)]);
  if (code === null) { child.kill('SIGKILL'); throw new Error('Clean clone supervisor did not stop.'); }
  return code;
}

try {
  // Test the index so contributors can verify a proposed commit before pushing.
  const tree = run('git', ['write-tree'], root);
  const identity = {
    ...process.env,
    GIT_AUTHOR_NAME: 'Clone smoke', GIT_AUTHOR_EMAIL: 'clone@example.invalid',
    GIT_COMMITTER_NAME: 'Clone smoke', GIT_COMMITTER_EMAIL: 'clone@example.invalid',
  };
  const commit = run('git', ['commit-tree', tree, '-m', 'temporary staged source proof'], root, { env: identity });

  // Advertise the snapshot from an isolated repository. No source refs change.
  const source = join(temp, 'source.git');
  run('git', ['init', '--bare', '--quiet', source], temp);
  const objects = resolve(root, run('git', ['rev-parse', '--git-path', 'objects'], root));
  await mkdir(join(source, 'objects', 'info'), { recursive: true });
  await writeFile(join(source, 'objects', 'info', 'alternates'), objects + '\n');
  run('git', ['--git-dir=' + source, 'update-ref', 'refs/heads/snapshot', commit], temp);
  const checkout = join(temp, 'checkout');
  run('git', ['clone', '--quiet', '--no-local', '--branch', 'snapshot', source, checkout], temp);
  if (run('git', ['rev-parse', 'HEAD^{tree}'], checkout) !== tree) throw new Error('Cloned tree differs from index');
  if (!process.env.npm_execpath) throw new Error('Invoke through npm run test:clone.');
  run(process.execPath, [process.env.npm_execpath, 'run', 'setup'], checkout);

  const webPort = await freePort();
  let enginePort = await freePort();
  while (enginePort === webPort) enginePort = await freePort();
  supervisor = spawn(process.execPath, [
    process.env.npm_execpath, 'start', '--',
    '--web-port', String(webPort), '--engine-port', String(enginePort),
  ], { cwd: checkout, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '';
  let stderr = '';
  supervisor.stdout.setEncoding('utf8'); supervisor.stderr.setEncoding('utf8');
  supervisor.stdout.on('data', value => { stdout += value; });
  supervisor.stderr.on('data', value => { stderr += value; });
  const ready = await waitForReady(supervisor, () => ({ stdout, stderr }));
  const base = 'http://127.0.0.1:' + webPort;
  const webReady = await fetch(base + '/readyz');
  if (!webReady.ok) throw new Error('Web workspace readiness failed.');
  const versionResponse = await fetch(base + '/api/v1/version');
  if (!versionResponse.ok) throw new Error('Same-origin engine route failed.');
  const version = await versionResponse.json();
  if (version.service !== 'flowweft-engine' || version.domain_workflow !== 'not_implemented') {
    throw new Error('Unexpected local engine contract.');
  }
  if (ready.domainWorkflow !== 'not_implemented') throw new Error('Supervisor claimed domain workflow readiness.');
  const exitCode = await stop(supervisor);
  supervisor = null;
  if (exitCode !== 0) throw new Error('Supervisor did not shut down cleanly.');
  console.log(JSON.stringify({
    passed: true,
    stagedTree: tree,
    proof: 'real git clone -> npm run setup -> supervised web+engine -> clean shutdown',
    domainWorkflow: 'not_implemented',
    coreReady: false,
  }));
} finally {
  if (supervisor && supervisor.exitCode === null) await stop(supervisor);
  await rm(temp, { recursive: true, force: true });
}
