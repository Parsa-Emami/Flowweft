import { test, expect } from '@playwright/test';

test('explicit normalization preview shows source values and UTC without persistence', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel = page.getByLabel('Bounded private upload');
  await panel.getByLabel('Choose full flow source').setInputFiles('tests/fixtures/flowweft/C01/flows.csv');
  await panel.getByLabel('Choose matching descriptor').setInputFiles('tests/fixtures/flowweft/C04/positive.json');
  await panel.getByRole('button', { name: 'Preview normalized flows' }).click();
  await expect(panel.getByRole('status')).toContainText('Normalized 3 of 3 rows; rejected 0');
  await expect(panel.getByRole('status')).toContainText('no batch committed');
  await panel.getByText('Row 1: normalized', { exact: true }).click();
  await expect(panel.getByLabel('Normalization examples')).toContainText('1760000000.125');
  await expect(panel.getByLabel('Normalization examples')).toContainText('2025-10-09T08:53:20.125Z');
});
