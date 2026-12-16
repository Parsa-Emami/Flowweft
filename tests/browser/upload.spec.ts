import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

test('full private transfer is explicit and nonpersistent', async ({ page }) => {
  const posts: string[] = [];
  page.on('request', request => { if (request.method() === 'POST') posts.push(request.url()); });
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel = page.getByLabel('Bounded private upload');
  await panel.getByLabel('Choose full flow source').setInputFiles('tests/fixtures/flowweft/C01/flows.csv');
  await panel.getByLabel('Choose matching descriptor').setInputFiles('tests/fixtures/flowweft/C04/positive.json');
  expect(posts).toEqual([]);
  await panel.getByRole('button', { name: 'Verify full transfer' }).click();
  await expect(panel.getByRole('status')).toContainText('Received and verified 3 rows');
  await expect(panel.getByRole('status')).toContainText('no batch committed');
  expect(posts).toHaveLength(1);
  const descriptor = JSON.parse(readFileSync('tests/fixtures/flowweft/C04/positive.json', 'utf8'));
  descriptor.input_digest_sha256 = '0'.repeat(64);
  await panel.getByLabel('Choose matching descriptor').setInputFiles({
    name: 'wrong.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(descriptor)),
  });
  await panel.getByRole('button', { name: 'Verify full transfer' }).click();
  await expect(panel.getByRole('alert')).toHaveText('SOURCE_DIGEST_MISMATCH');
});
