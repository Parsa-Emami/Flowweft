// SPDX-License-Identifier: Apache-2.0
import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

const cases = JSON.parse(readFileSync('tests/fixtures/flowweft/C33/cases.json', 'utf8'));
const source = 'tests/fixtures/flowweft/C01/flows.csv';
const descriptor = 'tests/fixtures/flowweft/C04/positive.json';
const endpoint = '**/api/v1/import/readiness';

for (const viewport of cases.viewports) {
  test('C33 keyboard import, cancellation and recovery at ' + viewport.width + 'px', async ({ page }) => {
    test.setTimeout(60_000);
    await page.setViewportSize(viewport);
    await page.goto('/');
    await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
    const panel = page.getByLabel('Bounded private upload');
    const select = panel.getByLabel('Choose full flow source');
    const mapping = panel.getByLabel('Choose matching descriptor');
    const submit = panel.getByRole('button', { name: 'Review import readiness' });
    const report = panel.getByLabel('Import readiness report');
    const alert = panel.getByRole('alert');
    let requests = 0;
    page.on('request', request => {
      if (request.url().endsWith('/api/v1/import/readiness')) requests++;
    });
    // Native file dialogs are supplied with synthetic files. Reach controls with Tab.
    await expect(submit).toBeDisabled();
    for (let i = 0; i < 40 && !await select.evaluate(el => el === document.activeElement); i++) {
      await page.keyboard.press('Tab');
    }
    await expect(select).toBeFocused();
    await select.setInputFiles({ name: 'empty.csv', mimeType: 'text/csv', buffer: Buffer.alloc(0) });
    await page.keyboard.press('Tab');
    await expect(mapping).toBeFocused();
    await mapping.setInputFiles(descriptor);
    await page.keyboard.press('Tab');
    await expect(submit).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(alert).toHaveText(cases.errors.empty_source);
    await select.setInputFiles(source);
    await mapping.setInputFiles({ name: 'empty.json', mimeType: 'application/json', buffer: Buffer.alloc(0) });
    await submit.press('Enter');
    await expect(alert).toHaveText(cases.errors.empty_descriptor);
    expect(requests).toBe(0);

    await mapping.setInputFiles(descriptor);
    async function successfulRead() {
      const pending = page.waitForResponse(endpoint);
      await submit.press('Enter');
      expect((await pending).status()).toBe(200);
      await expect(report.getByRole('table', { name: 'Validated mapping' })).toContainText('id.resp_p');
      await expect(report).toContainText('Rejected rows: 0/3');
      await expect(alert).toHaveCount(0);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    }
    await successfulRead();

    // Freeze only the in-flight request. A stale completion must never restore the old report.
    const release = Promise.withResolvers<void>();
    await page.route(endpoint, async route => {
      await release.promise;
      await route.abort();
    }, { times: 1 });
    try {
      const started = page.waitForRequest(endpoint);
      await submit.press('Enter');
      await started;
      await expect(report).toHaveCount(0);
      const cancel = panel.getByRole('button', { name: 'Cancel transfer' });
      await expect(cancel).toBeVisible();
      await cancel.press('Escape');
      await expect(select).toBeFocused();
      await expect(alert).toHaveText(cases.errors.interrupted);
    } finally { release.resolve(); }

    // Model the response at the UI boundary. Positive requests use the running engine.
    await page.route(endpoint, route => route.fulfill({ status: 503, json: {
      schema_version: 1, kind: 'readiness-error', status: 'rejected', scope: 'readiness-only',
      committed: false, retained: false, error_code: cases.errors.provider_outage,
    }}), { times: 1 });
    await submit.press('Enter');
    await expect(alert).toHaveText(cases.errors.provider_outage);
    await expect(report).toHaveCount(0);
    await successfulRead();
  });
}
