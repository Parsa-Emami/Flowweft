// SPDX-License-Identifier: Apache-2.0
import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

const guide = JSON.parse(readFileSync('tests/fixtures/flowweft/C34/cases.json', 'utf8'));

test('the guide preview renders filenames as text and recovers from a mismatched source', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel = page.getByLabel('Bounded private upload');
  const source = panel.getByLabel('Choose full flow source');
  const report = panel.getByLabel('Import readiness report');
  const bytes = readFileSync(guide.source);
  const file = { name: guide.filename, mimeType: 'text/csv', buffer: bytes };
  await source.setInputFiles(file);
  await expect(panel).toContainText(guide.filename);
  await expect(panel.locator('mark')).toHaveCount(0);
  await panel.getByLabel('Choose matching descriptor').setInputFiles(guide.descriptor);
  async function review(status: number) {
    const pending = page.waitForResponse('**/api/v1/import/readiness');
    await panel.getByRole('button', { name: 'Review import readiness' }).press('Enter');
    expect((await pending).status()).toBe(status);
  }
  await review(200);
  await expect(report.getByRole('table', { name: 'Validated mapping' })).toContainText(guide.expected.mapping);
  await expect(report).toContainText(guide.expected.rows);
  await panel.getByRole('button', { name: 'Preview unique flows' }).press('Enter');
  await expect(panel.getByRole('status')).toContainText(guide.expected.identity);

  const edited = Buffer.from(bytes);
  edited[0] ^= 1;
  for (const [input, error] of [[guide.invalid, guide.expected.invalid],
    [{ ...file, buffer: edited }, guide.expected.edited]] as const) {
    await source.setInputFiles(input);
    await review(422);
    await expect(panel.getByRole('alert')).toHaveText(error);
    await expect(report).toHaveCount(0);
    await expect(panel.getByLabel('Flow identity examples')).toHaveCount(0);
  }
  await source.setInputFiles(guide.source);
  await review(200);
  await expect(report).toContainText(guide.expected.rows);
  await expect(panel.getByRole('alert')).toHaveCount(0);
});
