import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(new URL('..', import.meta.url).pathname);
const pyproject = await readFile(resolve(root, 'pyproject.toml'), 'utf8');
const lock = await readFile(resolve(root, 'uv.lock'), 'utf8');
const errors = [];
const expected = new Map([
  ['duckdb', '2.0.1'],
  ['fastapi', '0.166.0'],
  ['pyarrow', '26.0.1'],
  ['uvicorn', '0.56.0'],
  ['pytest', '9.2.0'],
]);

if (!pyproject.includes('requires-python = "==3.15.*"')) errors.push('pyproject must require CPython 3.15.x only.');
if (!pyproject.includes('required-version = "==0.13.13"')) errors.push('pyproject must require uv 0.13.13.');
if (!lock.includes('requires-python = "==3.15.*"')) errors.push('uv.lock Python target does not match pyproject.');
const blocks = lock.split(/^\[\[package\]\]\s*$/m).slice(1);
const observed = new Map();
for (const block of blocks) {
  const name = /^name = "([^"]+)"/m.exec(block)?.[1];
  const version = /^version = "([^"]+)"/m.exec(block)?.[1];
  if (!name || !version) { errors.push('A uv.lock package entry is missing name/version.'); continue; }
  if (name === 'flowweft') {
    if (version !== '0.0.1' || !block.includes('source = { virtual = "." }')) errors.push('The local project entry must remain the expected non-published virtual root.');
    continue;
  }
  observed.set(name, version);
  if (!/^sha256:[a-f0-9]{64}$/.test([...block.matchAll(/hash = "(sha256:[a-f0-9]{64})"/g)][0]?.[1] ?? '')) {
    errors.push(name + ' ' + version + ' has no SHA-256 artifact hash.');
  }
  if (block.includes('git = ') || block.includes('path = ') || block.includes('editable = true')) {
    errors.push(name + ' uses a mutable or local source.');
  }
  for (const match of block.matchAll(/url = "([^"]+)"/g)) {
    let url;
    try { url = new URL(match[1]); } catch { errors.push(name + ' has an invalid artifact URL.'); continue; }
    if (url.protocol !== 'https:' || !['files.pythonhosted.org', 'pypi.org'].includes(url.hostname)) {
      errors.push(name + ' resolves from an unapproved Python package host.');
    }
  }
}
for (const [name, version] of expected) {
  if (observed.get(name) !== version) errors.push(name + ' must be locked at ' + version + '.');
}
if (blocks.length < 10) errors.push('uv.lock is missing the transitive dependency graph.');
if (errors.length) {
  console.error('ENGINE LOCK INVALID');
  for (const error of errors) console.error(' - ' + error);
  process.exitCode = 1;
} else {
  console.log('ENGINE LOCK VALID');
  console.log('Pinned direct packages: ' + [...expected].map(([name, version]) => name + '@' + version).join(', '));
  console.log('Transitive package entries: ' + blocks.length);
}
