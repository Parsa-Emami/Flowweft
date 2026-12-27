// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const root = dirname(dirname(fileURLToPath(import.meta.url)));
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const json = value => JSON.stringify(value, null, 2) + '\n';
export const checksums = files => Object.keys(files).sort().map(
  name => sha256(files[name]) + '  ' + name + '\n',
).join('');

function git(...args) {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8', timeout: 15000 });
}

export function cleanRevision() {
  // A disposable checkout may link its two installed dependency directories.
  const changes = git('status', '--porcelain', '--untracked-files=normal', '--', '.',
    ':(exclude)node_modules', ':(exclude).venv');
  if (changes) throw new Error('Refusing to package from a dirty source tree.');
  const [source_commit, source_tree] = git('rev-parse', 'HEAD', 'HEAD^{tree}').trim().split('\n');
  return { source_commit, source_tree };
}

// Never traverse ignored checkout contents, including a previous dist/web build.
// Verify the committed blob bytes even with skip-worktree or local Git filters.
async function copySource(destination, tree) {
  const records = git('ls-tree', '-r', '-z', tree).split('\0').filter(Boolean);
  for (const record of records) {
    const match = /^(100644|100755) blob ([a-f0-9]+)\t([^\r\n\t]+)$/.exec(record);
    if (!match) throw new Error('Release sources must be regular tracked files.');
    const [, mode, oid, name] = match;
    const path = join(root, name);
    if (/(^|\/)(\.\.?|\.git|node_modules|\.venv|__pycache__|dist|secrets)(\/|$)/.test(name) ||
        /(^|\/)\.env(?!\.example$)(\.|$)|\.(pem|key|p12|pfx|pyc|sqlite\d*)$/.test(name) ||
        await realpath(path) !== path || !(await lstat(path)).isFile()) {
      throw new Error('Unexpected tracked release input.');
    }
    const bytes = await readFile(path);
    const hash = createHash(oid.length === 40 ? 'sha1' : 'sha256')
      .update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
    if (hash !== oid) throw new Error('Source file differs from the committed blob: ' + name);
    const target = join(destination, name);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, bytes, { mode: mode === '100755' ? 0o755 : 0o644, flag: 'wx' });
  }
}

export async function regularFiles(directory, prefix = '') {
  const files = {};
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    const key = prefix + entry.name;
    if (/[\r\n\\]/.test(key)) throw new Error('Unsupported release filename.');
    if (entry.isDirectory()) Object.assign(files, await regularFiles(path, key + '/'));
    else if (entry.isFile()) files[key] = await readFile(path);
    else throw new Error('Expected regular files in the release.');
  }
  return files;
}

export async function withWebBuild(revision, consume) {
  const temp = await mkdtemp(join(tmpdir(), 'flowweft-build-'));
  try {
    const source = join(temp, 'flowweft');
    const build = join(temp, 'build');
    await copySource(source, revision.source_tree);
    await cp(source, build, { recursive: true });
    await symlink(await realpath(join(root, 'node_modules')), join(build, 'node_modules'), 'dir');
    execFileSync('npm', ['run', 'build'], {
      cwd: build, timeout: 120000,
      env: {
        PATH: process.env.PATH, HOME: temp, LC_ALL: 'C', TZ: 'UTC',
        NODE_ENV: 'production', npm_config_offline: 'true', SOURCE_DATE_EPOCH: '0',
      },
    });
    const web = join(build, 'dist', 'web');
    const assets = await regularFiles(web);
    if (!assets['index.html']?.length || !Object.keys(assets).some(key => key.endsWith('.js'))) {
      throw new Error('Incomplete built web application.');
    }
    const result = await consume({ source, build, web });
    if (cleanRevision().source_commit !== revision.source_commit) {
      throw new Error('Checkout changed during packaging.');
    }
    return result;
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}
