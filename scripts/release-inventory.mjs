// SPDX-License-Identifier: Apache-2.0
// Offline inventory for the supported Linux checkout. Read installed notices,
// but never import a dependency to discover its license or execute its hooks.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { validateResourceLock } from './verify-resources.mjs';

function check(ok, message) {
  if (!ok) throw new Error('Release inventory: ' + message);
}
const sha = data => createHash('sha256').update(data).digest('hex');
const hashes = (content, alg = 'SHA-256') => [{ alg, content }];
const license = id => id.includes(' ') ? [{ expression: id }] : [{ license: { id } }];
const delivery = value => [{ name: 'flowweft:delivery', value }];
const ref = (eco, name, version) => 'pkg:' + eco + '/' + name.replace(/^@/, '%40') + '@' + version;
const order = (a, b) => a['bom-ref'] < b['bom-ref'] ? -1 : a['bom-ref'] > b['bom-ref'] ? 1 : 0;

async function bytes(root, name) {
  const path = join(root, name);
  check((await lstat(path)).isFile(), 'regular file required: ' + name);
  return readFile(path);
}

function notice(texts, name, pin, file, data) {
  check(sha(data) === pin.files[file], 'license or notice mismatch for ' + name + '/' + file);
  const heading = name + ' ' + pin.version + ' / ' + file;
  texts.push(['### ' + heading, '', '~~~~~text', data.toString('utf8'), '~~~~~'].join('\n'));
}

// tomllib and importlib.metadata are from the pinned CPython standard library.
// Match the installed wheel tags, including wheels with several platform tags.
const pythonInventory = `
import base64, importlib.metadata as md, itertools, json, pathlib, tomllib
def load(name):
    return tomllib.loads(pathlib.Path(name).read_text(encoding='utf-8'))
def matches(wheel, tags):
    suffix = wheel['url'].removesuffix('.whl').rsplit('-', 3)[1:]
    return {'-'.join(item) for item in itertools.product(*(v.split('.') for v in suffix))} == tags
packages = load('uv.lock')['package']
for entry in packages:
    name = entry['name']
    if name in ('flowweft', 'colorama'):
        continue
    dist = md.distribution(name)
    tags = {line[5:] for line in dist.read_text('WHEEL').splitlines() if line.startswith('Tag: ')}
    wheel, = [w for w in entry['wheels'] if matches(w, tags)]
    files = {}
    for path in dist.files:
        if '.dist-info/licenses/' in str(path):
            key = str(path).split('.dist-info/licenses/')[1]
            files[key] = base64.b64encode(path.read_binary()).decode('ascii')
    entry['installed'] = dict(version=dist.version, wheel=wheel, files=files,
        license=dist.metadata.get('License-Expression') or dist.metadata.get('License'))
print(json.dumps(dict(project=load('pyproject.toml')['project'], packages=packages)))
`;

function addPython(root, pins, tools, components, dependencies, texts) {
  const data = JSON.parse(execFileSync(join(root, '.venv/bin/python'), ['-IB', '-c', pythonInventory],
    { cwd: root, encoding: 'utf8', maxBuffer: 2 * 1024 * 1024, timeout: 20000, stdio: ['ignore', 'pipe', 'pipe'] }));
  const graph = new Map(data.packages.map(p => [p.name, p]));
  const project = graph.get('flowweft');
  const children = p => (p.dependencies ?? []).map(d => d.name);
  const direct = children(project);
  check(project.version === data.project.version && data.project.name === project.name &&
    isDeepStrictEqual(data.project.dependencies.toSorted(), direct.map(n => n + '==' + graph.get(n).version).sort()),
    'Python dependency pins do not match the project');
  const runtime = new Set(direct);
  for (const name of runtime) for (const dependency of children(graph.get(name))) runtime.add(dependency);
  const id = name => ref('pypi', name, graph.get(name).version);
  for (const { name, version, installed, ...entry } of data.packages) {
    // The reviewed lock restricts colorama to pytest on Windows.
    if (name === 'flowweft' || (name === 'colorama' && !runtime.has(name))) continue;
    const pin = pins.pypi[name];
    const upstream = tools.components.find(item => item.id === name);
    // DuckDB's wheel carries LICENSE, but no License-Expression field.
    const declared = installed.license ?? (name === 'duckdb' && upstream?.license);
    check(pin && pin.version === version && installed.version === version && declared === pin.license &&
      (!upstream || (upstream.version === version && upstream.license === declared)) &&
      (!runtime.has(name) || tools.license_policy.approved_spdx.includes(declared)),
      'unsupported Python license or version: ' + name);
    check(isDeepStrictEqual(Object.keys(installed.files).sort(), Object.keys(pin.files).sort()) &&
      Object.keys(pin.files).length > 0, 'missing Python license text: ' + name);
    for (const file of Object.keys(pin.files).sort()) {
      notice(texts, name, pin, file, Buffer.from(installed.files[file], 'base64'));
    }
    const { url, hash } = installed.wheel;
    check(/^sha256:[a-f0-9]{64}$/.test(hash), 'missing wheel digest: ' + name);
    components.push({ type: 'library', 'bom-ref': id(name), name, version, purl: id(name),
      scope: runtime.has(name) ? 'required' : 'excluded', licenses: license(declared),
      hashes: hashes(hash.slice(7)), externalReferences: [{ type: 'distribution', url }],
      properties: delivery(runtime.has(name) ? 'installed by uv sync' : 'test dependency') });
    dependencies.push({ ref: id(name), dependsOn: children(entry).filter(n => n !== 'colorama').map(id).sort() });
  }
  return direct.map(id);
}

async function addWeb(root, pins, npm, tools, components, dependencies, texts) {
  const shipped = [];
  const id = name => ref('npm', name, npm.packages['node_modules/' + name].version);
  for (const [path, pkg] of Object.entries(npm.packages)) {
    if (!path) continue;
    const name = path.slice('node_modules/'.length);
    const pin = pins.npm[name];
    const helper = name === 'vite' || name === 'rolldown';
    check(pkg.license && (pkg.dev || pin), 'unreviewed npm license: ' + name);
    if (pin) {
      const installed = JSON.parse(await bytes(root, path + '/package.json'));
      check(installed.name === name && installed.version === pin.version && pkg.version === pin.version &&
        installed.license === pin.license && pkg.license === pin.license &&
        tools.license_policy.approved_spdx.includes(pin.license), 'npm license or version mismatch: ' + name);
      for (const file of Object.keys(pin.files).sort()) {
        notice(texts, name, pin, file, await bytes(root, path + '/' + file));
      }
      shipped.push(id(name));
    }
    const digest = Buffer.from(pkg.integrity.slice('sha512-'.length), 'base64');
    check(digest.length === 64, 'missing npm integrity: ' + name);
    components.push({ type: 'library', 'bom-ref': id(name), name, version: pkg.version, purl: id(name),
      scope: pin ? 'required' : 'excluded', licenses: license(pkg.license),
      hashes: hashes(digest.toString('hex'), 'SHA-512'),
      externalReferences: [{ type: 'distribution', url: pkg.resolved }],
      properties: delivery(helper ? 'generated web helper' : pin ? 'web bundle' : 'build or test lock only') });
    const children = Object.keys({ ...pkg.dependencies, ...pkg.peerDependencies })
      .filter(n => pins.npm[n] && !helper);
    if (pin) dependencies.push({ ref: id(name), dependsOn: children.map(id).sort() });
  }
  check(shipped.length === Object.keys(pins.npm).length, 'incomplete bundled npm license inventory');
  return shipped;
}

async function addFiles(root, directory, components) {
  const files = [];
  const fixtureGroups = new Set(), declaredGroups = new Set();
  for (const name of (await readdir(join(root, directory), { recursive: true })).sort()) {
    if (name.split('/').includes('__pycache__') || name.endsWith('.pyc')) continue;
    const path = directory + '/' + name;
    const info = await lstat(join(root, path));
    if (info.isDirectory()) continue;
    const data = await bytes(root, path);
    const entry = { type: 'file', 'bom-ref': 'file:' + path, name: path, hashes: hashes(sha(data)) };
    if (directory === 'tests/fixtures/flowweft') {
      check(/^C\d{2}\/[^/]+$/.test(name), 'unexpected fixture location: ' + path);
      const group = name.split('/')[0];
      fixtureGroups.add(group);
      entry.licenses = license('CC0-1.0');
      if (name.endsWith('/README.md') && data.includes('CC0-1.0')) declaredGroups.add(group);
      if (name.endsWith('.json')) {
        const declared = JSON.parse(data).license;
        check(declared === undefined || declared === 'CC0-1.0', 'unexpected fixture license: ' + path);
        if (declared) declaredGroups.add(group);
      }
    }
    components.push(entry);
    files.push(entry['bom-ref']);
  }
  for (const group of fixtureGroups) check(declaredGroups.has(group), 'missing fixture license: ' + group);
  check(files.length > 0, 'empty release resource: ' + directory);
  return files;
}

export async function writeInventory(root, output) {
  const read = async path => JSON.parse(await bytes(root, path));
  const pins = await read('scripts/release-licenses.json');
  const tools = await read('docs/engineering/toolchain-lock.json');
  const npm = await read('package-lock.json');
  const project = await read('package.json');
  check(pins.schema_version === 1 && isDeepStrictEqual(Object.keys(pins.lock_sha256).sort(),
    ['docs/engineering/toolchain-lock.json', 'package-lock.json', 'uv.lock']), 'incomplete license review');
  check(isDeepStrictEqual(project.dependencies, npm.packages[''].dependencies) &&
    isDeepStrictEqual(project.devDependencies, npm.packages[''].devDependencies), 'npm dependency role mismatch');
  for (const [name, digest] of Object.entries(pins.lock_sha256)) {
    check(sha(await bytes(root, name)) === digest, 'license review required for changed lock: ' + name);
  }
  const errors = validateResourceLock(tools, { packageJson: project, packageLock: npm,
    nodeVersion: String(await bytes(root, '.nvmrc')), pythonVersion: String(await bytes(root, '.python-version')) });
  check(!errors.length, 'resource or license lock invalid: ' + errors.join(', '));
  check(project.license === 'Apache-2.0' && project.version === npm.version, 'invalid project license or version');
  const components = [], dependencies = [], texts = [];
  const python = addPython(root, pins, tools, components, dependencies, texts);
  const web = await addWeb(root, pins, npm, tools, components, dependencies, texts);
  for (const item of [...tools.components, ...tools.build_tools]) {
    if (pins.pypi[item.id]) continue;
    if (item.id.startsWith('parquet-')) {
      const arrow = components.find(component => component.name === 'pyarrow');
      arrow.properties.push({ name: 'flowweft:' + item.id, value: item.version });
      continue;
    }
    const runtime = ['node', 'python'].includes(item.id);
    const id = 'host:' + item.id;
    components.push({ type: 'application', 'bom-ref': id, name: item.id, version: item.version,
      licenses: license(item.license), scope: runtime ? 'required' : 'excluded',
      externalReferences: [{ type: 'website', url: item.source_url }, { type: 'license', url: item.license_source }],
      properties: delivery(item.role) });
    if (runtime) (item.id === 'node' ? web : python).push(id);
  }
  const fixtures = await addFiles(root, 'tests/fixtures/flowweft', components);
  const application = name => ({ type: 'application', 'bom-ref': name, name, version: project.version,
    licenses: license(project.license) });
  components.push(application('flowweft-engine'), application('flowweft-web'));
  for (const directory of ['flowweft', 'contracts', 'benchmarks']) {
    python.push(...await addFiles(root, directory, components));
  }
  web.push(...await addFiles(root, 'dist/web', components));
  const source = await addFiles(root, 'scripts', components);
  for (const name of ['LICENSE', 'NOTICE', 'package.json', 'package-lock.json', 'pyproject.toml',
    'uv.lock', 'docs/engineering/toolchain-lock.json']) {
    components.push({ type: 'file', name, 'bom-ref': 'file:' + name, hashes: hashes(sha(await bytes(root, name))) });
    source.push('file:' + name);
  }
  dependencies.push({ ref: 'flowweft-engine', dependsOn: python.sort() },
    { ref: 'flowweft-web', dependsOn: web.sort() },
    { ref: 'FlowWeft', dependsOn: ['flowweft-engine', 'flowweft-web', ...fixtures, ...source].sort() });
  const sbom = { bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
    metadata: { component: application('FlowWeft') }, components: components.sort(order),
    dependencies: dependencies.sort((a, b) => a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0) };
  const index = (await bytes(root, 'THIRD_PARTY_NOTICES.md')).toString('utf8').trimEnd();
  const notices = [index, '## License and notice texts from the prepared checkout', ...texts].join('\n\n') + '\n';
  await mkdir(output, { recursive: true });
  await writeFile(join(output, 'sbom.cdx.json'), JSON.stringify(sbom, null, 2) + '\n', { flag: 'wx' });
  await writeFile(join(output, 'THIRD_PARTY_NOTICES.md'), notices, { flag: 'wx' });
}
