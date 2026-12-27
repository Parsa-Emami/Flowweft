// SPDX-License-Identifier: Apache-2.0
import { expect, test } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

type BatchCase = {
  row_count: number;
  source_bytes: number;
  input_digest_sha256: string;
  http_status: number;
  error_code?: string;
};
const cases = JSON.parse(readFileSync('tests/fixtures/flowweft/C28/browser-workload.json', 'utf8'));

// Generate the benchmark's actual source, including the extra row in the rejected case.
function generate(input: BatchCase) {
  const raw = execFileSync('.venv/bin/python', ['-c', [
    'import json, sys',
    'from benchmarks.local_workload import generate_batch',
    'descriptor, source = generate_batch(int(sys.argv[1]))',
    'print(json.dumps([descriptor, source.decode("utf-8")]))',
  ].join('\n'), String(input.row_count)], { encoding: 'utf8', timeout: 10_000, maxBuffer: 4 * 1024 * 1024 });
  const [descriptor, csv] = JSON.parse(raw);
  const source = Buffer.from(csv);
  expect(csv.trimEnd().split('\n')).toHaveLength(input.row_count + 1);
  expect(source.length).toBe(input.source_bytes);
  expect(createHash('sha256').update(source).digest('hex')).toBe(input.input_digest_sha256);
  expect(descriptor).toMatchObject({
    row_count: input.row_count, source_bytes: input.source_bytes, input_digest_sha256: input.input_digest_sha256,
  });
  return { source, descriptor: Buffer.from(JSON.stringify(descriptor)) };
}

test('readiness accepts the row limit, rejects one extra row and recovers without a reload', async ({ page }) => {
  test.setTimeout(60_000);
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const uploads: string[] = [];
  page.on('request', request => {
    if (request.method() === 'POST') uploads.push(new URL(request.url()).pathname);
  });
  const panel = page.getByLabel('Bounded private upload');
  const report = panel.getByLabel('Import readiness report');
  const button = panel.getByRole('button', { name: 'Review import readiness' });
  const endpoint = '/api/v1/import/readiness';

  async function preview(input: BatchCase) {
    const files = generate(input);
    await panel.getByLabel('Choose full flow source').setInputFiles({
      name: 'batch.csv', mimeType: 'text/csv', buffer: files.source,
    });
    await panel.getByLabel('Choose matching descriptor').setInputFiles({
      name: 'descriptor.json', mimeType: 'application/json', buffer: files.descriptor,
    });
    await expect(report).toHaveCount(0);
    const pending = page.waitForResponse('**' + endpoint);
    await button.click();
    const response = await pending;
    expect(response.status()).toBe(input.http_status);
    expect(response.headers()['cache-control']).toContain('no-store');
    await expect(button).toBeEnabled();
    if (input.error_code) {
      await expect(panel.getByRole('alert')).toHaveText(input.error_code);
      await expect(report).toHaveCount(0);
      await expect(panel.getByRole('status')).toHaveCount(0);
      return;
    }
    await expect(panel.getByRole('alert')).toHaveCount(0);
    await expect(panel.getByRole('status')).toContainText('no batch committed');
    await expect(report).toContainText(input.input_digest_sha256);
    await expect(report).toContainText('All supplied rows valid');
    await expect(report).toContainText(
      'Received: ' + input.row_count + ' · Unique observations: ' + input.row_count + ' · Duplicates: 0',
    );
    await expect(report).toContainText('Rejected rows: 0/' + input.row_count);
    await expect(report).toContainText('Network capture coverage: unknown');
    await expect(report).toContainText('does not authorize processing, persist data or infer attacks');
    await expect(report).not.toContainText('statistical anomaly');
  }

  await preview(cases.target);
  await preview(cases.over_limit);
  await expect(panel).not.toContainText(cases.target.input_digest_sha256);
  await preview(cases.recovery);
  await expect(panel).not.toContainText(cases.target.input_digest_sha256);
  expect(uploads).toEqual([endpoint, endpoint, endpoint]);
});
