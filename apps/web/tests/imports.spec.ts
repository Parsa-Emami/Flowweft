import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
const original = readFileSync('tests/fixtures/flowweft/C01/flows.csv','utf8');
const originalDescriptor = JSON.parse(readFileSync('tests/fixtures/flowweft/C04/positive.json','utf8'));
async function choose(page: Page, raw: string, changes: Record<string,unknown> = {}) {
  const panel = page.getByLabel('Bounded private upload');
  const bytes = Buffer.from(raw);
  const descriptor = {...originalDescriptor, source_bytes: bytes.length,
    input_digest_sha256:createHash('sha256').update(bytes).digest('hex'), ...changes};
  await panel.getByLabel('Choose full flow source').setInputFiles({name:'source.csv',mimeType:'text/csv',buffer:bytes});
  await panel.getByLabel('Choose matching descriptor').setInputFiles({name:'descriptor.json',mimeType:'application/json',
    buffer:Buffer.from(JSON.stringify(descriptor))});
  return panel;
}
test('360px keyboard review of real mapping, age, units and rejected rows; HTML inert', async ({page}) => {
  await page.setViewportSize({width:360,height:800});
  await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel = page.getByLabel('Bounded private upload');
  await expect(panel.getByRole('button',{name:'Review import readiness'})).toBeDisabled();
  const sentinel = '<img src=x onerror=alert(1)>';
  let dialogs=0; page.on('dialog', async d => {dialogs++; await d.dismiss();});
  await choose(page,original.replace(',service,',','+sentinel+',').replace(',0.050,256,',',-0.050,256,'),
    {mapping:{...originalDescriptor.mapping,service:sentinel}});
  const button=panel.getByRole('button',{name:'Review import readiness'});
  await button.focus(); await button.press('Enter');
  const report=panel.getByLabel('Import readiness report');
  await expect(report).toContainText('Review required — rejected rows present');
  await expect(report).toContainText('unix_seconds → UTC milliseconds');
  await expect(report).toContainText('seconds → milliseconds');
  await expect(report).toContainText('Latest valid event');
  await expect(report).toContainText('2025-10-09T08:53:22.500Z');
  await expect(report).toContainText('Data age');
  await expect(report).toContainText('Rejected rows: 1/3 (33.33%)');
  await expect(report.getByRole('table',{name:'Validated mapping'})).toContainText(sentinel);
  await expect(report.getByRole('table',{name:'Rejected row examples'})).toContainText('INVALID_DURATION');
  await expect(report.locator('img')).toHaveCount(0);
  expect(dialogs).toBe(0);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await expect(panel.getByRole('status')).toContainText('no batch committed');
});
test('empty valid dataset, invalid descriptor and interrupted request are explicit', async ({page})=>{
  await page.setViewportSize({width:360,height:800}); await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel=await choose(page,readFileSync('tests/fixtures/flowweft/C01/invalid-row.csv','utf8'),{row_count:1});
  const button=panel.getByRole('button',{name:'Review import readiness'});
  await button.click();
  await expect(panel.getByLabel('Import readiness report')).toContainText('No valid observations');
  await expect(panel.getByLabel('Import readiness report')).toContainText('Unavailable — no valid observed timestamp');
  await choose(page,original,{input_digest_sha256:'0'.repeat(64)});
  await expect(panel.getByLabel('Import readiness report')).toHaveCount(0);
  await button.click(); await expect(panel.getByRole('alert')).toHaveText('SOURCE_DIGEST_MISMATCH');
  await choose(page,original);
  await page.route('**/api/v1/import/readiness', async route => {
    await new Promise(resolve=>setTimeout(resolve,1000));
    await route.abort().catch(()=>{});
  });
  await button.click();
  await panel.getByRole('button',{name:'Cancel transfer'}).click();
  await expect(panel.getByRole('alert')).toHaveText('CANCELLED');
  await expect(panel.getByLabel('Import readiness report')).toHaveCount(0);
});
test('unavailable provider and unavailable engine fail explicitly at 360px',async ({page})=>{
  await page.setViewportSize({width:360,height:800}); await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel=await choose(page,original);
  await page.route('**/api/v1/import/readiness',route=>route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({
    schema_version:1,kind:'readiness-error',scope:'readiness-only',status:'rejected',committed:false,retained:false,error_code:'ENGINE_PROVIDER_UNAVAILABLE'
  })}));
  await panel.getByRole('button',{name:'Review import readiness'}).click();
  await expect(panel.getByRole('alert')).toHaveText('ENGINE_PROVIDER_UNAVAILABLE');
  await page.unroute('**/api/v1/import/readiness');
  await page.route('**/api/v1/version',route=>route.abort());
  await page.reload();
  await expect(page.getByLabel('Engine status')).toContainText('Local engine unavailable');
  await expect(panel).toContainText('Local engine unavailable — pre-processing review');
  await expect(panel.getByRole('button',{name:'Review import readiness'})).toBeDisabled();
});
