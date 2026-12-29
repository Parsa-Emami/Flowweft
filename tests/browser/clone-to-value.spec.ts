// SPDX-License-Identifier: Apache-2.0
import { expect, test, type Page } from '@playwright/test';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

const scenario = JSON.parse(readFileSync('tests/scenarios/clone-to-value.json', 'utf8'));
const frozen = JSON.parse(readFileSync('tests/fixtures/flowweft/C01/expected-output.json', 'utf8'));
const cases = JSON.parse(readFileSync('tests/fixtures/flowweft/C30/cases.json', 'utf8'));
const workspace = frozen.workspace.workspace_id;
const windowArgs = ['--baseline-start', cases.window.baseline_start, '--baseline-end', cases.window.baseline_end,
  '--evaluation-end', cases.window.evaluation_end];
type Owner = { store: string; grants: string; labels: string };
type Action = 'prepare' | 'interrupt' | 'recover' | 'restore' | 'damage' | 'repair';

function python(args: string[]) {
  const result = spawnSync('.venv/bin/python', args, {
    encoding: 'utf8', timeout: 60_000, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
  });
  if (result.status !== 0) throw new Error('Owner command failed: ' + (args[0] === '-m' ? 'grant' : args[1]));
  return result.stdout.trim();
}

function workflow(root: string, action: Action) {
  const receipt = JSON.parse(python(['tests/clone_workflow.py', action, root]));
  expect(receipt).toMatchObject({ schema_version: 1, action, status: 'complete', revision: 5 });
  if (action === 'interrupt') {
    expect(receipt).toMatchObject({ checkpoint: 'after_partition_sync', writer_signal: 'SIGKILL' });
    return;
  }
  if (action === 'damage') {
    expect(receipt.error_code).toBe(cases.errors.damaged_partition);
    return;
  }
  expect(receipt).toMatchObject({ observed: cases.observed, finding_count: 1, partition_count: 5 });
  const { report_sha256, feature_table_sha256, inference_sha256 } = receipt;
  for (const hash of [report_sha256, feature_table_sha256, inference_sha256]) expect(hash).toMatch(/^[a-f0-9]{64}$/);
  return { report_sha256, feature_table_sha256, inference_sha256 };
}
type Digests = NonNullable<ReturnType<typeof workflow>>;

async function localPort(port = 0) {
  const listener = createServer().listen(port, '127.0.0.1');
  await once(listener, 'listening');
  const address = listener.address();
  listener.close();
  await once(listener, 'close');
  if (!address || typeof address === 'string') throw new Error('No loopback port available.');
  return address.port;
}

async function withWorkspace(owner: Owner, run: (url: string) => Promise<void>) {
  const [web, engine] = await Promise.all([localPort(), localPort()]);
  expect(web).not.toBe(engine);
  const url = 'http://127.0.0.1:' + web;
  const server = spawn('npm', ['start', '--', '--web-port', String(web), '--engine-port', String(engine)], {
    detached: true, stdio: ['ignore', 'pipe', 'ignore'],
    env: { ...process.env, FLOWWEFT_PRIVATE_ROOT: owner.store, FLOWWEFT_PRIVATE_GRANTS: owner.grants,
      FLOWWEFT_PRIVATE_LABELS: owner.labels, FLOWWEFT_PRIVATE_WORKSPACE: workspace },
  });
  await once(server, 'spawn');
  const group = -server.pid!;
  let ready = false, closed = false;
  server.once('close', () => { closed = true; });
  const lines = createInterface({ input: server.stdout! });
  lines.on('line', line => {
    if (!line.startsWith('{')) return;
    let event;
    try { event = JSON.parse(line); } catch { return; }
    if (event.event === 'flowweft_ready' && event.web === url && event.engine === 'http://127.0.0.1:' + engine) ready = true;
  });
  try {
    await expect.poll(() => ready || closed, { timeout: 30_000 }).toBe(true);
    expect(ready && !closed).toBe(true);
    await run(url);
    expect(closed).toBe(false);
  } finally {
    // This detached group contains only this test's npm process, supervisor and services.
    if (!closed) process.kill(group, 'SIGTERM');
    try {
      await expect.poll(() => closed, { timeout: 15_000 }).toBe(true);
    } finally {
      if (!closed) process.kill(group, 'SIGKILL');
      lines.close();
    }
    expect(server.signalCode === 'SIGTERM' || server.exitCode === 0).toBe(true);
    await Promise.all([localPort(web), localPort(engine)]);
  }
}

async function readiness(page: Page, storage: 'ready' | 'unavailable', url?: string) {
  const refresh = page.getByRole('button', { name: 'Refresh readiness' });
  const pending = page.waitForResponse('**/api/v1/readiness');
  if (url) await page.goto(url);
  else await refresh.press('Enter');
  const response = await pending;
  expect(response.status()).toBe(storage === 'ready' ? 200 : 503);
  expect(await response.json()).toEqual({
    schema_version: 1, kind: 'local-readiness', engine: 'ready', providers: 'ready', storage,
  });
  await expect(refresh).toBeEnabled();
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const checks = page.getByRole('status', { name: 'Service checks' });
  for (const text of ['Web: online', 'Engine: ready', 'Providers: ready', 'Storage: ' + storage]) {
    await expect(checks.getByText(text, { exact: true })).toBeVisible();
  }
}

async function previews(page: Page, root: string) {
  const panel = page.getByLabel('Bounded private upload');
  const ids = frozen.positive_csv.observations.map((row: { flow_id: string }) => row.flow_id).sort();
  for (const id of ['positive-csv', 'positive-zeek', 'reordered-replay', 'invalid-mapping', 'invalid-row']) {
    const fixture = scenario.fixtures.find((item: { id: string }) => item.id === id);
    const source = join(root, 'input', basename(fixture.path));
    await panel.getByLabel('Choose full flow source').setInputFiles(source);
    await panel.getByLabel('Choose matching descriptor').setInputFiles(source + '.json');
    if (id === 'positive-csv' || id === 'positive-zeek') {
      await panel.getByRole('button', { name: 'Review import readiness' }).press('Enter');
      const report = panel.getByLabel('Import readiness report');
      await expect(report).toContainText(fixture.sha256);
      await expect(report.getByRole('table', { name: 'Validated mapping' })).toContainText('id.resp_p');
      await expect(report).toContainText('Rejected rows: 0/3');
    }
    const pending = page.waitForResponse('**/api/v1/import/identity');
    await panel.getByRole('button', { name: 'Preview unique flows' }).press('Enter');
    const response = await pending;
    expect(response.headers()['cache-control']).toContain('no-store');
    if (id === 'invalid-mapping') {
      expect(response.status()).toBe(422);
      await expect(panel.getByRole('alert')).toHaveText(frozen.invalid_mapping.error_code);
      await expect(panel.getByLabel('Flow identity examples')).toHaveCount(0);
      continue;
    }
    expect(response.status()).toBe(200);
    const status = panel.getByRole('status');
    await expect(status).toContainText('Preview only; no batch committed.');
    if (id === 'invalid-row') {
      await expect(status).toContainText('Unique observations: 0; duplicates: 0; rejected: 1');
      await expect(panel.getByLabel('Flow identity examples').locator('code')).toHaveCount(0);
      await expect(panel.getByLabel('Quarantined row examples')).toHaveText('Row 1: ' + frozen.invalid_row.reason_code);
    } else {
      const duplicates = id === 'reordered-replay' ? 1 : 0;
      await expect(status).toContainText('Unique observations: 3; duplicates: ' + duplicates + '; rejected: 0');
      await expect(panel.getByLabel('Source coverage')).toContainText('Rejected rows: 0/' + (3 + duplicates));
      expect((await panel.getByLabel('Flow identity examples').locator('code').allTextContents()).sort()).toEqual(ids);
    }
  }
}

async function read(page: Page, owner: Owner, view: 'summary' | 'findings' | 'review', damaged = false) {
  const panel = page.getByLabel('Private committed data');
  const token = python(['-m', 'flowweft.http.api', 'grant', '--store', owner.store, '--grants', owner.grants,
    '--workspace', workspace, '--revision', '5', '--view', view, ...(view === 'summary' ? [] : windowArgs),
    ...(view === 'review' ? ['--labels', owner.labels, '--label-revision', '0'] : [])]);
  const input = panel.getByLabel('Private read grant');
  await input.fill(token);
  const pending = page.waitForResponse('**/api/v1/private/read');
  await panel.getByRole('button', { name: 'Read authorized page' }).press('Enter');
  const response = await pending;
  expect(response.status()).toBe(damaged ? 422 : 200);
  expect(response.headers()['cache-control']).toContain('no-store');
  const body = await response.json();
  expect(JSON.stringify(body).includes(token)).toBe(false);
  expect(await input.inputValue() === '').toBe(true);
  if (damaged) {
    expect(body).toMatchObject({ kind: 'private-api-error', status: 'rejected', error_code: 'STORAGE_CORRUPT' });
    await expect(panel.getByRole('alert')).toHaveText('STORAGE_CORRUPT');
    await expect(panel.locator('.preview')).toHaveCount(0);
  } else {
    expect(body).toMatchObject({ kind: 'private-api-receipt', workspace_id: workspace, revision: 5, committed: false, view });
    await expect(panel.getByRole('status')).toContainText('Revision 5');
  }
  return body;
}

async function inspect(page: Page, owner: Owner, digests: Digests) {
  const panel = page.getByLabel('Private committed data');
  const summary = await read(page, owner, 'summary');
  expect(summary.data_kind).toBe('observed-summary');
  expect(summary.items).toEqual([cases.observed]);
  expect(summary.duplicate_rows).toBe(6);
  expect(summary.partition_ids).toHaveLength(5);
  await expect(panel).toContainText('13 flows · 2432 origin bytes · 8960 response bytes');
  await expect(panel).not.toContainText('statistical anomaly');

  const findings = await read(page, owner, 'findings');
  const first = frozen.positive_csv.observations[0];
  expect(findings).toMatchObject({
    data_kind: 'statistical-inference', detector_version: 1, evaluated_count: cases.evaluated_count, evaluation_status: 'complete',
    total: 1, inference_sha256: digests.inference_sha256, partition_ids: summary.partition_ids,
    items: [cases.finding],
  });
  const source = scenario.fixtures.find((fixture: { id: string }) => fixture.id === 'positive-csv');
  expect(findings.finding_sources[first.flow_id]).toMatchObject({
    input_digest_sha256: source.sha256, partition_id: summary.partition_ids[0], source_row_number: 1,
  });
  await expect(panel).toContainText('2560 observed bytes · statistical anomaly · ' + first.flow_id);
  await expect(panel).toContainText('Statistical anomalies are not confirmed attacks.');
  await expect(panel).not.toContainText('13 flows');

  const review = await read(page, owner, 'review');
  expect(review).toMatchObject({ data_kind: 'flow-review', total: 3, label_revision: 0,
    feature_table_sha256: digests.feature_table_sha256, inference_sha256: digests.inference_sha256 });
  const table = panel.getByRole('table', { name: 'Flow review table' });
  const anomaly = table.getByRole('row').filter({ hasText: 'Statistical anomaly' });
  await expect(anomaly).toHaveCount(1);
  await expect(anomaly).toContainText('Unlabelled');
  await anomaly.getByText('Explain finding', { exact: true }).press('Enter');
  await expect(anomaly.getByText('Measurement: 2560 bytes; threshold: 1283 bytes; score: 1280')).toBeVisible();
  await expect(anomaly.getByText('Inference: ' + findings.items[0].inference_id)).toBeVisible();
  await expect(anomaly.getByText('source SHA-256 ' + source.sha256)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await panel.getByRole('button', { name: 'Clear private results' }).press('Enter');
  await expect(panel.getByLabel('Private read grant')).toBeFocused();
  await expect(table).toHaveCount(0);
}

test('C30 local browser and owner workflow survives interruption, restart and restore', async ({ page }) => {
  test.setTimeout(180_000);
  const root = mkdtempSync(join(resolve(tmpdir()), 'flowweft-c30-'));
  const owner = { store: join(root, 'store'), grants: join(root, 'grants'), labels: join(root, 'labels') };
  const restored = { store: join(root, 'restored'), grants: join(root, 'restore-grants'), labels: join(root, 'restore-labels') };
  try {
    await page.setViewportSize({ width: 1440, height: 900 });
    const digests = workflow(root, 'prepare')!;
    mkdirSync(owner.labels, { mode: 0o700 });
    await withWorkspace(owner, async url => {
      await readiness(page, 'ready', url);
      await previews(page, root);
      await inspect(page, owner, digests);
      console.log('C30_PREVIEWS_OK');
      workflow(root, 'interrupt');
      await readiness(page, 'unavailable');
      expect(workflow(root, 'recover')).toEqual(digests);
      await readiness(page, 'ready');
    });
    console.log('C30_INTERRUPT_RECOVERY_OK');
    await page.setViewportSize({ width: 360, height: 800 });
    await withWorkspace(owner, async url => {
      await readiness(page, 'ready', url);
      await previews(page, root);
      await inspect(page, owner, digests);
    });
    console.log('C30_RESTART_OK');
    expect(workflow(root, 'restore')).toEqual(digests);
    mkdirSync(restored.labels, { mode: 0o700 });
    await withWorkspace(restored, async url => {
      await readiness(page, 'ready', url);
      await inspect(page, restored, digests);
      workflow(root, 'damage');
      await readiness(page, 'unavailable');
      await read(page, restored, 'summary', true);
      expect(workflow(root, 'repair')).toEqual(digests);
      await readiness(page, 'ready');
      await inspect(page, restored, digests);
    });
    console.log('C30_RESTORE_REPAIR_OK');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
