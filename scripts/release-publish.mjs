// SPDX-License-Identifier: Apache-2.0
import { spawnSync } from 'node:child_process';
import { lstat, mkdir, open, readFile, readdir, rename, rm } from 'node:fs/promises';
import { dirname, join, resolve, sep } from 'node:path';
import { checksums, json, root, sha256 } from './release-source.mjs';

const sums = 'SHA256SUMS.txt';
const payload = ['LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md', 'flowweft-source.tar.gz',
  'flowweft-runtime.tar.gz', 'provenance.json', 'sbom.cdx.json'];
const digest = /^[a-f0-9]{64}$/;

function requireValid(condition) {
  if (!condition) throw new Error('Unexpected or damaged release contents. Refusing publication.');
}

async function stat(path) {
  try { return await lstat(path); }
  catch (error) {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  }
}

async function flush(path) {
  const file = await open(path, 'r');
  try { await file.sync(); } finally { await file.close(); }
}

async function ensureDirectory(path) {
  const entry = await stat(path);
  if (entry) return requireValid(entry.isDirectory());
  await mkdir(path, { mode: 0o700 });
  await flush(dirname(path));
}

async function bytes(path) {
  const entry = await lstat(path);
  requireValid(entry.isFile() && entry.nlink === 1 && entry.size <= 70 * 1024 * 1024);
  return readFile(path);
}

export async function verifyDistribution(directory, id) {
  requireValid(digest.test(id) && (await lstat(directory)).isDirectory());
  requireValid((await readdir(directory)).length === payload.length + 1);
  const manifest = await bytes(join(directory, sums));
  requireValid(sha256(manifest) === id);
  const files = {};
  for (const name of payload) files[name] = await bytes(join(directory, name));
  requireValid(checksums(files) === manifest.toString());
  const { schema_version, kind, source_commit, source_tree } = JSON.parse(files['provenance.json']);
  requireValid(schema_version === 1 && kind === 'flowweft-local-distribution');
  return { schema_version: 1, id, source_commit, source_tree };
}

async function readCurrent(path, releases) {
  if (!await stat(path)) return null;
  const contents = await bytes(path);
  const { id } = JSON.parse(contents);
  requireValid(typeof id === 'string' && digest.test(id));
  const pointer = await verifyDistribution(join(releases, id), id);
  requireValid(json(pointer) === contents.toString());
  return pointer;
}

// The output directory is dedicated to this publisher. Under its exclusive
// lock, discard only recognized, unreferenced files left by a killed writer.
async function clearStage(stage) {
  const entry = await stat(stage);
  if (!entry) return;
  requireValid(entry.isDirectory());
  for (const item of await readdir(stage, { withFileTypes: true })) {
    requireValid(item.isFile() && (payload.includes(item.name) || item.name === sums));
  }
  await rm(stage, { recursive: true });
}

async function stageAndPublish(output, revision, files, previous, maxBytes, checkpoint) {
  const release = join(output, 'releases');
  const stage = join(output, '.flowweft-stage');
  const pending = join(output, '.flowweft-current');
  const current = join(output, 'current.json');
  const manifest = checksums(files);
  const id = sha256(manifest);
  const pointer = { schema_version: 1, id, ...revision };
  const destination = join(release, id);
  if (previous?.source_commit === revision.source_commit) {
    requireValid(json(previous) === json(pointer));
    // A previous rename may have succeeded even if the last fsync or ACK failed.
    await flush(output);
    return previous;
  }
  async function write(path, value) {
    maxBytes -= Buffer.byteLength(value);
    if (maxBytes < 0) throw new Error('Release byte quota exceeded.');
    const handle = await open(path, 'wx', 0o600);
    try {
      await handle.writeFile(value);
      await handle.sync();
    } finally { await handle.close(); }
  }
  await mkdir(stage, { mode: 0o700 });
  try {
    for (const name of payload) await write(join(stage, name), files[name]);
    await write(join(stage, sums), manifest);
    await flush(stage);
    requireValid(json(await verifyDistribution(stage, id)) === json(pointer));
    await write(pending, json(pointer));
    await flush(output);
    await checkpoint('staged');
    if (await stat(destination)) {
      requireValid(json(await verifyDistribution(destination, id)) === json(pointer));
    } else {
      await rename(stage, destination);
    }
    await flush(release);
    await rename(pending, current);
    await flush(output);
    await checkpoint('published');
    return pointer;
  } finally {
    await clearStage(stage);
    await rm(pending, { force: true });
  }
}

export async function publish({ output, revision, maxBytes, checkpoint, prepare }) {
  output = resolve(output);
  if (output === sep || output === root || (output.startsWith(root + sep) &&
      !output.startsWith(join(root, 'dist') + sep))) {
    throw new Error('Choose a dedicated release directory outside the checkout or inside dist/.');
  }
  const directories = [];
  for (let path = output; path !== sep; path = dirname(path)) directories.unshift(path);
  for (const directory of directories) await ensureDirectory(directory);

  // Linux flock(1) locks the shared open file description. Node retains
  // ownership after the helper exits and the kernel releases it on SIGKILL.
  const lock = await open(output, 'r');
  try {
    const result = spawnSync('flock', ['--nonblock', '3'], {
      stdio: ['ignore', 'ignore', 'ignore', lock.fd],
    });
    if (result.status !== 0) throw new Error('Cannot acquire the local release writer lock.');
    const pending = join(output, '.flowweft-current');
    const releases = join(output, 'releases');
    for (const name of await readdir(output)) {
      requireValid(['releases', 'current.json', '.flowweft-stage', '.flowweft-current'].includes(name));
    }
    await ensureDirectory(releases);
    const previous = await readCurrent(join(output, 'current.json'), releases);
    await clearStage(join(output, '.flowweft-stage'));
    if (await stat(pending)) {
      requireValid((await lstat(pending)).isFile());
      await rm(pending);
    }
    const files = await prepare();
    return await stageAndPublish(output, revision, files, previous, maxBytes, checkpoint);
  } finally {
    await lock.close();
  }
}
