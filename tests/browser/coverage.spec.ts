import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

test('mixed flow batch explicitly reports partial source coverage', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel = page.getByLabel('Bounded private upload');
  const raw = readFileSync('tests/fixtures/flowweft/C01/flows.csv', 'utf8');
  const bytes = Buffer.from(raw.replace(',0.050,256,', ',-0.050,256,'));
  const descriptor = JSON.parse(readFileSync('tests/fixtures/flowweft/C04/positive.json', 'utf8'));
  Object.assign(descriptor, { source_bytes: bytes.length,
    input_digest_sha256: createHash('sha256').update(bytes).digest('hex') });
  await panel.getByLabel('Choose full flow source').setInputFiles({
    name: 'mixed.csv', mimeType: 'text/csv', buffer: bytes,
  });
  await panel.getByLabel('Choose matching descriptor').setInputFiles({
    name: 'descriptor.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(descriptor)),
  });
  await panel.getByRole('button', { name: 'Preview unique flows' }).click();
  const coverage = panel.getByLabel('Source coverage');
  await expect(coverage).toContainText('Partial source coverage');
  await expect(coverage).toContainText('Rejected rows: 1/3 (33.33%)');
  await expect(coverage).toContainText('Network capture coverage: unknown');
  await expect(coverage.getByLabel('Rejection reason counts')).toContainText('INVALID_DURATION: 1');
  await expect(coverage.getByLabel('Quarantined row examples')).toContainText('Row 2: INVALID_DURATION');
  await expect(panel.getByRole('status')).toContainText('no batch committed');
});
