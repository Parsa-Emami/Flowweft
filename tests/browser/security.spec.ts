// SPDX-License-Identifier: Apache-2.0
import { expect, test, type Page } from '@playwright/test';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const fixtures = 'tests/fixtures/flowweft/C27';
const source = join(fixtures, 'browser.csv');
const descriptor = join(fixtures, 'browser-descriptor.json');
const batch = JSON.parse(readFileSync(descriptor, 'utf8'));
const cases = JSON.parse(readFileSync(join(fixtures, 'browser-cases.json'), 'utf8'));

async function openWorkspace(page: Page, url: string) {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto(url);
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
}

test('a literal CSV heading stays text and an invalid import clears the previous review', async ({ page }) => {
  await openWorkspace(page, '/');
  const panel = page.getByLabel('Bounded private upload');
  const review = panel.getByLabel('Import readiness report');
  const button = panel.getByRole('button', { name: 'Review import readiness' });
  async function submit(status: number) {
    const pending = page.waitForResponse('**/api/v1/import/readiness');
    await button.press('Enter');
    const response = await pending;
    expect(response.status()).toBe(status);
    expect(response.headers()['cache-control']).toContain('no-store');
  }

  await panel.getByLabel('Choose full flow source').setInputFiles(source);
  await panel.getByLabel('Choose matching descriptor').setInputFiles(descriptor);
  await submit(200);
  await expect(panel.getByRole('status')).toContainText('no batch committed');
  await expect(review).toContainText(batch.input_digest_sha256);
  const mapping = review.getByRole('table', { name: 'Validated mapping' });
  await expect(mapping.getByRole('cell', { name: batch.mapping.service, exact: true })).toBeVisible();
  await expect(mapping.locator('mark')).toHaveCount(0);
  await expect(review).toContainText('Rejected rows: 0/7');

  // A same-length edit to one measured counter no longer matches the selected descriptor.
  const changed = readFileSync(source, 'utf8').replace(',240,0,', ',241,0,');
  await panel.getByLabel('Choose full flow source').setInputFiles({
    name: 'browser-edited.csv', mimeType: 'text/csv', buffer: Buffer.from(changed),
  });
  await expect(review).toHaveCount(0);
  await submit(422);
  await expect(panel.getByRole('alert')).toHaveText(cases.negative.import_error);
  await expect(review).toHaveCount(0);
  await expect(panel).not.toContainText(batch.mapping.service);
});

function python(...args: string[]) {
  return execFileSync('.venv/bin/python', args, { encoding: 'utf8', timeout: 10_000 }).trim();
}

test('private reads show only the authorized view and clear results on denial', async ({ page }) => {
  test.setTimeout(60_000);
  const dir = mkdtempSync(join(tmpdir(), 'flowweft-c27-'));
  const store = join(dir, 'store');
  const grants = join(dir, 'grants');
  const peer = join(dir, 'peer');
  const workspace = batch.workspace_id;
  const owner = ['--store', store, '--grants', grants, '--workspace', workspace];
  const issue = (...scope: string[]) => python('-m', 'flowweft.http.api', 'grant', ...owner, ...scope);

  try {
    for (const path of [store, grants, peer]) mkdirSync(path, { mode: 0o700 });
    python('-c', [
      'import json, sys', 'from pathlib import Path',
      'from flowweft.storage.metadata import LocalAuthority',
      'from flowweft.storage.parquet import ParquetStore',
      'd = json.loads(Path(sys.argv[1]).read_bytes())',
      'auth = LocalAuthority()',
      'store = ParquetStore(Path(sys.argv[3]), d["workspace_id"], auth)',
      'token = auth.issue(d["workspace_id"], "browser", "commit")',
      'store.commit_partition(token, "browser", d, Path(sys.argv[2]).read_bytes())',
    ].join('\n'), descriptor, source, store);
    const manifest = join(store, 'manifest.json');
    const before = readFileSync(manifest);
    const url = 'http://127.0.0.1:4199';
    const server = spawn(process.execPath, [
      'scripts/start-local.mjs', '--web-port', '4199', '--engine-port', '4200',
    ], {
      stdio: 'ignore',
      env: { ...process.env, FLOWWEFT_PRIVATE_ROOT: store, FLOWWEFT_PRIVATE_GRANTS: grants,
        FLOWWEFT_PRIVATE_WORKSPACE: workspace },
    });
    const exited = once(server, 'exit');
    try {
      await expect.poll(async () => {
        try { return (await fetch(url + '/readyz')).ok; } catch { return false; }
      }, { timeout: 20_000 }).toBe(true);
      await openWorkspace(page, url);
      const panel = page.getByLabel('Private committed data');
      const input = panel.getByLabel('Private read grant');
      const read = panel.getByRole('button', { name: 'Read authorized page' });
      const result = panel.getByRole('list');
      async function submit(token: string, status: number) {
        await input.fill(token);
        const pending = page.waitForResponse('**/api/v1/private/read');
        await read.click();
        const response = await pending;
        expect(response.status()).toBe(status);
        expect(response.headers()['cache-control']).toContain('no-store');
        const body = await response.json();
        expect(JSON.stringify(body).includes(token)).toBe(false);
        await expect(input).toHaveValue('');
        return body;
      }
      async function denied(token: string, status: number, code: string) {
        expect(await submit(token, status)).toEqual({
          schema_version: 1, kind: 'private-api-error', status: 'rejected', committed: false, error_code: code,
        });
        await expect(panel.getByRole('alert')).toHaveText(code);
        await expect(result).toHaveCount(0);
        await expect(panel.getByRole('status')).toHaveCount(0);
        await expect(panel.getByRole('button', { name: 'Clear private results' })).toHaveCount(0);
        for (const text of [batch.batch_id, cases.summary, cases.finding]) await expect(panel).not.toContainText(text);
      }

      await read.click();
      await expect(panel.getByRole('alert')).toHaveText(cases.negative.denied);
      const token = issue('--view', 'batch', '--batch', batch.batch_id, '--revision', '1');
      const owned = await submit(token, 200);
      expect(owned.data_kind).toBe('observed-batch-metadata');
      expect(owned.items).toHaveLength(1);
      await expect(result).toContainText('Batch ' + batch.batch_id);
      await denied(token, 403, cases.negative.denied);
      await denied(issue('--view', 'batch', '--batch', 'browser-absent', '--revision', '1'),
        404, cases.negative.missing_batch);

      const summary = issue('--view', 'summary', '--revision', '1');
      expect((await submit(summary, 200)).data_kind).toBe('observed-summary');
      await expect(result).toContainText(cases.summary);
      await expect(panel).not.toContainText(cases.finding);
      await denied(issue('--view', 'summary', '--revision', '2'), 409, cases.negative.stale_revision);

      const window = cases.window;
      const findings = issue('--view', 'findings', '--revision', '1', '--baseline-start', window.baseline_start,
        '--baseline-end', window.baseline_end, '--evaluation-end', window.evaluation_end);
      expect((await submit(findings, 200)).data_kind).toBe('statistical-inference');
      await expect(result).toContainText(cases.finding);
      await expect(panel).toContainText('Statistical anomalies are not confirmed attacks.');
      await expect(panel).not.toContainText(cases.summary);
      const revoked = issue('--view', 'summary', '--revision', '1');
      python('-m', 'flowweft.http.api', 'revoke', ...owner);
      await denied(revoked, 403, cases.negative.denied);

      // A genuine grant for a different private store cannot open this workspace.
      const other = python('-m', 'flowweft.http.api', 'grant', '--store', peer,
        '--grants', grants, '--workspace', 'ws-c27-peer', '--view', 'summary', '--revision', '1');
      await denied(other, 403, cases.negative.denied);
      expect(readFileSync(manifest)).toEqual(before);
    } finally {
      server.kill('SIGTERM');
      await exited;
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
