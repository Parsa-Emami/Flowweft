import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

test('explicit CSV mapping is validated by engine only after user action', async ({ page }) => {
  const posts: string[] = [];
  page.on('request', request => { if (request.method() === 'POST') posts.push(request.url()); });
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel = page.getByLabel('Explicit schema mapping');
  const config = readFileSync('tests/fixtures/flowweft/C07/mapping.json', 'utf8');
  await panel.getByLabel('Choose flow source sample').setInputFiles('tests/fixtures/flowweft/C01/flows.csv');
  await panel.getByLabel('Explicit mapping JSON').fill(config);
  expect(posts).toEqual([]);
  await panel.getByRole('button', { name: 'Validate schema mapping' }).click();
  await expect(panel.getByRole('status')).toContainText('Explicit schema mapping validated. No data committed.');
  expect(posts).toHaveLength(1);
  await panel.getByLabel('Choose flow source sample').setInputFiles('tests/fixtures/flowweft/C01/invalid-mapping.csv');
  await panel.getByRole('button', { name: 'Validate schema mapping' }).click();
  await expect(panel.getByRole('alert')).toContainText('FLOW_SCHEMA_MAPPING_REQUIRED: dst_port');
});
