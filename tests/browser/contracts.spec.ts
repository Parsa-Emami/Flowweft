import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

test('descriptor validation is explicit, typed and does not commit data', async ({ page }) => {
  const data = readFileSync('tests/fixtures/flowweft/C04/positive.json');
  const requests: string[] = [];
  page.on('request', request => { if (request.method() === 'POST') requests.push(request.url()); });
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel = page.getByLabel('Flow-batch contract validation');
  await panel.getByLabel('Choose flow-batch descriptor').setInputFiles({ name: 'positive.json', mimeType: 'application/json', buffer: data });
  expect(requests).toEqual([]);
  await panel.getByRole('button', { name: 'Validate contract' }).click();
  await expect(panel.getByRole('status')).toContainText('Contract validated: 3 declared rows. No data committed.');
  expect(requests).toHaveLength(1);
  const invalid = JSON.parse(data.toString());
  invalid.schema_version = 2;
  await panel.getByLabel('Choose flow-batch descriptor').setInputFiles({ name: 'invalid.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(invalid)) });
  await panel.getByRole('button', { name: 'Validate contract' }).click();
  await expect(panel.getByRole('alert')).toHaveText('UNSUPPORTED_SCHEMA_VERSION');
  await page.reload();
  await expect(panel.getByRole('button', { name: 'Validate contract' })).toBeDisabled();
});
