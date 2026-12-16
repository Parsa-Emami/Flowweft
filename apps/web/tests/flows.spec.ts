import { test, expect } from '@playwright/test';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';

test('real 360px review keeps analyst labels and statistical findings separate', async ({page})=>{
  test.setTimeout(60000);
  const dir=mkdtempSync(join(tmpdir(),'flowweft-c21-'));
  const store=join(dir,'store'),grants=join(dir,'grants'),labels=join(dir,'labels');
  mkdirSync(grants,{mode:0o700});mkdirSync(labels,{mode:0o700});
  execFileSync('.venv/bin/python',['-c',[
    'import sys','from pathlib import Path','sys.path.insert(0,"tests")',
    'from test_baseline import provision, put, WS, WINDOW',
    'from flowweft.labels.service import LabelService',
    'from flowweft.features.extract import extract_features, SCHEMA_SCOPE',
    's=provision(Path(sys.argv[1])); put(s)',
    'rows=extract_features(s[2],s[1].issue(WS,SCHEMA_SCOPE,"features"))["rows"]',
    'normal=next(r for r in rows if r["event_time_utc"]==WINDOW["baseline_end"])',
    'LabelService(s[2],Path(sys.argv[2])).record(s[1].issue(WS,"review-label","label-write"),"review-label",{"flow_id":normal["flow_id"],"classification":"confirmed_attack","previous_label_id":None})'
  ].join('\n'),dir,labels]);
  const before=readFileSync(join(store,'manifest.json'),'utf8');
  const child=spawn(process.execPath,['scripts/start-local.mjs','--port','4197','--engine-port','4198'],{
    env:{...process.env,FLOWWEFT_PRIVATE_ROOT:store,FLOWWEFT_PRIVATE_GRANTS:grants,FLOWWEFT_PRIVATE_LABELS:labels,FLOWWEFT_PRIVATE_WORKSPACE:'ws-c04-synthetic'},stdio:'ignore'
  }); const exited=once(child,'exit');
  const mint=()=>execFileSync('.venv/bin/python',['-m','flowweft.http.api','grant','--store',store,'--grants',grants,
    '--workspace','ws-c04-synthetic','--view','review','--revision','1','--labels',labels,'--label-revision','1',
    '--baseline-start','2025-10-09T08:53:20.000Z','--baseline-end','2025-10-09T08:53:30.000Z','--evaluation-end','2025-10-09T08:53:40.000Z'],{encoding:'utf8'}).trim();
  try{
    await expect.poll(async()=>{try{return (await fetch('http://127.0.0.1:4197/readyz')).ok;}catch{return false;}},{timeout:15000}).toBe(true);
    await page.setViewportSize({width:360,height:800});await page.goto('http://127.0.0.1:4197/');
    await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
    const panel=page.getByLabel('Private committed data');
    await panel.getByLabel('Private read grant').fill(mint());
    const button=panel.getByRole('button',{name:'Read authorized page'});await button.focus();await button.press('Enter');
    const review=panel.getByRole('region',{name:'Flow review',exact:true});
    await expect(review.getByLabel('Statistical inference counts')).toContainText('Statistical anomaly: 2');
    await expect(review.getByLabel('Analyst classification counts')).toContainText('Confirmed attack (analyst): 1');
    const table=review.getByRole('table',{name:'Flow review table'});
    const confirmed=table.getByRole('row').filter({hasText:'Confirmed attack (analyst)'});
    await expect(confirmed).toContainText('No statistical finding');
    const anomaly=table.getByRole('row').filter({hasText:'Statistical anomaly'}).first();
    await expect(anomaly).toContainText('Unlabelled');
    const detail=anomaly.getByText('Explain finding',{exact:true});await detail.focus();await detail.press('Enter');
    await expect(anomaly).toContainText('threshold: 115 bytes');await expect(anomaly).toContainText('source row');
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    expect(readFileSync(join(store,'manifest.json'),'utf8')).toBe(before);
    // Mutate only the displayed explanation in a real response. It must remain inert text.
    const sentinel='<img src=x onerror=alert(1)>';let dialogs=0;page.on('dialog',async d=>{dialogs++;await d.dismiss();});
    await page.route('**/api/v1/private/read',async route=>{
      const response=await route.fetch();const data=await response.json();
      data.items.find((x:any)=>x.inference).inference.explanation=sentinel;
      await route.fulfill({response,json:data});
    });
    await panel.getByLabel('Private read grant').fill(mint());await button.click();
    const explanation=review.getByText('Explain finding',{exact:true}).first();await explanation.click();
    await expect(review.getByText(sentinel,{exact:true})).toBeVisible();await expect(review.locator('img')).toHaveCount(0);expect(dialogs).toBe(0);
  }finally{child.kill('SIGTERM');await exited;rmSync(dir,{recursive:true,force:true});}
});

test('private review failures and cancellation do not retain data at 360px',async({page})=>{
  await page.setViewportSize({width:360,height:800});await page.goto('/');
  await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
  const panel=page.getByLabel('Private committed data'),button=panel.getByRole('button',{name:'Read authorized page'});
  const token=panel.getByLabel('Private read grant');
  await token.fill('bad');await button.click();await expect(panel.getByRole('alert')).toHaveText('ACCESS_DENIED');
  await page.route('**/api/v1/private/read',route=>route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({kind:'private-api-error',error_code:'PARTITION_PROVIDER_UNAVAILABLE'})}));
  await token.fill('a'.repeat(64));await button.click();await expect(panel.getByRole('alert')).toHaveText('PARTITION_PROVIDER_UNAVAILABLE');
  await page.unroute('**/api/v1/private/read');
  await page.route('**/api/v1/private/read',async route=>{await new Promise(resolve=>setTimeout(resolve,1000));await route.abort().catch(()=>{});});
  await token.fill('a'.repeat(64));await button.click();await panel.getByRole('button',{name:'Cancel private read'}).click();
  await expect(panel.getByRole('alert')).toContainText('CANCELLED');await expect(panel.getByRole('region',{name:'Flow review',exact:true})).toHaveCount(0);
  await page.route('**/api/v1/version',route=>route.abort());await page.reload();
  await expect(panel).toContainText('Local engine unavailable');await expect(button).toBeDisabled();
});
