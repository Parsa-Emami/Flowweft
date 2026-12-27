// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process';
import { cp, mkdir, readFile, realpath, symlink, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { gzipSync } from 'node:zlib';
import { probeEngineEnvironment, probeEngineToolchain, validateEngineToolchain } from './engine-preflight.mjs';
import { writeInventory } from './release-inventory.mjs';
import { publish } from './release-publish.mjs';
import { cleanRevision, json, root, sha256, withWebBuild } from './release-source.mjs';

function archive(source) {
  // Fixed paths, modes and timestamps keep archive bytes independent of the
  // checkout location, uid, umask, clock and filesystem enumeration order.
  const tar = execFileSync('tar', [
    '--format=gnu', '--sort=name', '--mtime=@0', '--owner=0', '--group=0',
    '--numeric-owner', '--mode=u+rwX,go+rX,go-w', '-cf', '-', 'flowweft',
  ], {
    cwd: dirname(source), env: { PATH: process.env.PATH, LC_ALL: 'C', TZ: 'UTC' },
    timeout: 30000, maxBuffer: 64 * 1024 * 1024,
  });
  return gzipSync(tar, { level: 9 });
}

async function prepare(revision) {
  const tools = probeEngineToolchain();
  const errors = validateEngineToolchain(tools);
  if (errors.length) throw new Error(errors.join(' '));
  return withWebBuild(revision, async ({ source, build, web }) => {
    await symlink(await realpath(join(root, '.venv')), join(build, '.venv'), 'dir');
    const engine = probeEngineEnvironment(join(build, '.venv/bin/python'));
    if (!engine.ok) throw new Error(engine.error);
    const inventory = join(dirname(source), 'inventory');
    await mkdir(inventory);
    await writeInventory(build, inventory);
    const files = {
      LICENSE: await readFile(join(source, 'LICENSE')),
      NOTICE: await readFile(join(source, 'NOTICE')),
      'flowweft-source.tar.gz': archive(source),
    };
    for (const name of ['sbom.cdx.json', 'THIRD_PARTY_NOTICES.md']) {
      files[name] = await readFile(join(inventory, name));
      await writeFile(join(source, name), files[name]);
    }
    await cp(web, join(source, 'dist/web'), { recursive: true });
    files['flowweft-runtime.tar.gz'] = archive(source);
    files['provenance.json'] = json({
      schema_version: 1,
      kind: 'flowweft-local-distribution',
      ...revision,
      build: {
        command: 'bash scripts/package.sh',
        web: 'npm run build',
        node: process.versions.node, npm: tools.npmVersion, uv: tools.uvVersion.split(' ')[1],
        ...engine.observed,
        platform: tools.platform, arch: tools.arch,
        tar: execFileSync('tar', ['--version'], { encoding: 'utf8', env: { PATH: process.env.PATH, LC_ALL: 'C' } }).split('\n')[0],
        zlib: process.versions.zlib,
        source_date_epoch: 0,
      },
      lock_sha256: {
        'package-lock.json': sha256(await readFile(join(source, 'package-lock.json'))),
        'uv.lock': sha256(await readFile(join(source, 'uv.lock'))),
      },
      runtime: {
        includes: ['tracked source', 'dist/web', 'sbom.cdx.json', 'THIRD_PARTY_NOTICES.md'],
        external: ['Node.js', 'npm', 'CPython', 'uv', 'Python packages in uv.lock'],
        prepare: 'uv sync --frozen --python python3.15',
        start: 'npm start',
      },
      artifacts: Object.entries(files).map(([name, bytes]) => ({
        name, bytes: bytes.length, sha256: sha256(bytes),
      })),
    });
    return files;
  });
}

export async function packageSource({
  output = join(root, 'dist/product'), maxBytes = Number.MAX_SAFE_INTEGER, checkpoint = () => {},
} = {}) {
  if (typeof output !== 'string' || !output.trim() || !Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new Error('Expected a release directory and a positive integer byte limit.');
  }
  const revision = cleanRevision();
  return publish({ output, maxBytes, checkpoint, revision, prepare: () => prepare(revision) });
}

function options(args) {
  const result = {};
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i], value = args[i + 1];
    if (flag === '--output' && value && !value.startsWith('--') && !result.output) result.output = value;
    else if (flag === '--max-bytes' && /^[1-9]\d*$/.test(value) && !result.maxBytes) result.maxBytes = Number(value);
    else throw new Error('Usage: bash scripts/package.sh [--output DIR] [--max-bytes N]');
  }
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    console.log(JSON.stringify(await packageSource(options(process.argv.slice(2)))));
  } catch (error) {
    console.error('Packaging failed: ' + error.message);
    process.exitCode = 1;
  }
}
