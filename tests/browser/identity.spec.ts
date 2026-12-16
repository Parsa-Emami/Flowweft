import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

test('reordered duplicate source yields three stable flow IDs', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel = page.getByLabel('Bounded private upload');
  const path = 'tests/fixtures/flowweft/C01/reordered-duplicate.csv';
  const bytes = readFileSync(path);
  const descriptor = JSON.parse(readFileSync('tests/fixtures/flowweft/C04/positive.json', 'utf8'));
  Object.assign(descriptor, { row_count: 4, source_bytes: bytes.length,
    input_digest_sha256: createHash('sha256').update(bytes).digest('hex') });
  await panel.getByLabel('Choose full flow source').setInputFiles(path);
  await panel.getByLabel('Choose matching descriptor').setInputFiles({
    name: 'descriptor.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(descriptor)),
  });
  await panel.getByRole('button', { name: 'Preview unique flows' }).click();
  await expect(panel.getByRole('status')).toContainText('Unique observations: 3; duplicates: 1; rejected: 0');
  await expect(panel.getByLabel('Flow identity examples').locator('li')).toHaveCount(3);
  await expect(panel.getByRole('status')).toContainText('no batch committed');
});
