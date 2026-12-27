// SPDX-License-Identifier: Apache-2.0
import { expect, test, type Page } from '@playwright/test';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const endpoint = '**/api/v1/readiness';
const panel = (page: Page) => page.getByRole('region', { name: 'Local readiness' });
const refresh = (page: Page) => panel(page).getByRole('button', { name: 'Refresh readiness' });

// Isolate the probe from other concurrent browser workers and any ambient private store.
async function withServer(config: Record<string, string>, run: (url: string) => Promise<void>) {
  const env = { ...process.env };
  for (const key of ['ROOT', 'GRANTS', 'WORKSPACE']) delete env['FLOWWEFT_PRIVATE_' + key];
  const port = 4209 + 2 * test.info().parallelIndex;
  const url = 'http://127.0.0.1:' + port;
  const server = spawn(process.execPath, [
    'scripts/start-local.mjs', '--web-port', String(port), '--engine-port', String(port + 1),
  ], { env: { ...env, ...config }, stdio: 'ignore' });
  const exited = once(server, 'exit');
  try {
    await expect.poll(async () => {
      try { return (await fetch(url + '/readyz')).ok; } catch { return false; }
    }, { timeout: 20_000 }).toBe(true);
    await run(url);
  } finally {
    server.kill('SIGTERM');
    await exited;
  }
}

async function check(page: Page, storage: 'ready' | 'unconfigured' | 'unavailable', url?: string) {
  const pending = page.waitForResponse(endpoint);
  if (url) await page.goto(url);
  else await refresh(page).press('Enter');
  const response = await pending;
  expect(response.request().method()).toBe('GET');
  expect(response.status()).toBe(storage === 'unavailable' ? 503 : 200);
  expect(response.headers()['cache-control']).toContain('no-store');
  expect(await response.json()).toEqual({
    schema_version: 1, kind: 'local-readiness', engine: 'ready', providers: 'ready', storage,
  });
  const checks = panel(page).getByRole('status', { name: 'Service checks' });
  for (const text of ['Web: online', 'Engine: ready', 'Providers: ready', 'Storage: ' + storage]) {
    await expect(checks.getByText(text, { exact: true })).toBeVisible();
  }
  await expect(panel(page).getByLabel('Engine status')).toContainText('Local engine online');
  await expect(refresh(page)).toBeEnabled();
}

test('a workspace without private storage reports it as unconfigured', async ({ page }) => {
  await withServer({}, async url => {
    await page.setViewportSize({ width: 360, height: 800 });
    await check(page, 'unconfigured', url);
    await check(page, 'unconfigured');
    expect(await panel(page).evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  });
});

test('a corrupt partition changes only storage readiness and repair restores it', async ({ page }) => {
  test.setTimeout(60_000);
  const temp = mkdtempSync(join(tmpdir(), 'flowweft-c29-'));
  const store = join(temp, 'store');
  const grants = join(temp, 'grants');
  const workspace = 'ws-c27-browser';
  try {
    for (const path of [store, grants]) mkdirSync(path, { mode: 0o700 });
    const receipt = JSON.parse(execFileSync('.venv/bin/python', [
      '-m', 'flowweft.importers.identity_batch', 'partition-commit', '--store', store,
      '--workspace', workspace, '--input-root', 'tests/fixtures/flowweft/C27',
      '--source', 'browser.csv', '--descriptor', 'browser-descriptor.json',
    ], { encoding: 'utf8', timeout: 20_000 }));
    expect(receipt.status).toBe('committed');
    const partition = join(store, 'blob-' + receipt.partition_sha256);
    const original = readFileSync(partition);
    const manifest = readFileSync(join(store, 'manifest.json'));
    await withServer({
      FLOWWEFT_PRIVATE_ROOT: store, FLOWWEFT_PRIVATE_GRANTS: grants, FLOWWEFT_PRIVATE_WORKSPACE: workspace,
    }, async url => {
      await check(page, 'ready', url);
      const corrupt = Buffer.from(original);
      corrupt[0] ^= 1;
      writeFileSync(partition, corrupt);
      await check(page, 'unavailable');
      expect(readFileSync(partition)).toEqual(corrupt);
      for (const value of [temp, workspace, receipt.batch_id, receipt.partition_sha256]) {
        await expect(panel(page)).not.toContainText(value);
      }
      writeFileSync(partition, original);
      await check(page, 'ready');
      expect(readFileSync(join(store, 'manifest.json'))).toEqual(manifest);
    });
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test('a pending or malformed response cannot display prior readiness or extra fields', async ({ page }) => {
  await page.goto('/');
  await expect(refresh(page)).toBeEnabled();
  const checks = panel(page).getByRole('status', { name: 'Service checks' });
  await expect(checks).toContainText('Storage:');
  const gate = Promise.withResolvers<void>();
  await page.route(endpoint, async route => {
    await gate.promise;
    await route.fulfill({ status: 200, json: {
      schema_version: 1, kind: 'local-readiness', engine: 'ready', providers: 'ready',
      storage: 'ready', detail: 'synthetic-hidden-field',
    } });
  });
  try {
    await refresh(page).press('Enter');
    await expect(refresh(page)).toBeDisabled();
    await expect(checks).toContainText('Checking readiness');
    await expect(checks).not.toContainText(/Storage:|Engine:|Providers:/);
  } finally {
    gate.resolve();
  }
  await expect(checks).toContainText('Readiness could not be verified');
  await expect(checks).not.toContainText(/synthetic-hidden-field|Storage:|Engine:|Providers:/);
  await expect(refresh(page)).toBeEnabled();
});
