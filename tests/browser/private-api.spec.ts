import { test, expect } from '@playwright/test';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';

test('owner-scoped private read uses real engine and rejects replay', async ({ page }) => {
  test.setTimeout(45000);
  const dir = mkdtempSync(join(tmpdir(), 'flowweft-c19-browser-'));
  const store = join(dir,'store'), grants = join(dir,'grants');
  mkdirSync(store,{mode:0o700}); mkdirSync(grants,{mode:0o700});
  execFileSync('.venv/bin/python',['-c', [
    'import sys', 'from pathlib import Path', 'from flowweft.storage.demo import synthetic_batch',
    'from flowweft.storage.metadata import LocalAuthority', 'from flowweft.storage.parquet import ParquetStore',
    'd,_,raw=synthetic_batch()', 'a=LocalAuthority()', 's=ParquetStore(Path(sys.argv[1]),d["workspace_id"],a)',
    's.commit_partition(a.issue(d["workspace_id"],"browser","commit"),"browser",d,raw)'
  ].join('\n'),store]);
  const before=readFileSync(join(store,'manifest.json'),'utf8');
  const child=spawn(process.execPath,['scripts/start-local.mjs','--port','4195','--engine-port','4196'],{
    env:{...process.env,FLOWWEFT_PRIVATE_ROOT:store,FLOWWEFT_PRIVATE_GRANTS:grants,FLOWWEFT_PRIVATE_WORKSPACE:'ws-c04-synthetic'},stdio:'ignore'
  });
  const exited=once(child,'exit');
  try {
    await expect.poll(async()=>{try{return (await fetch('http://127.0.0.1:4195/readyz')).ok;}catch{return false;}},{timeout:15000}).toBe(true);
    await page.goto('http://127.0.0.1:4195/');
    await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
    const panel=page.getByLabel('Private committed data');
    const mint=(view:string)=>execFileSync('.venv/bin/python',['-m','flowweft.http.api','grant','--store',store,'--grants',grants,
      '--workspace','ws-c04-synthetic','--view',view,'--revision','1'],{encoding:'utf8'}).trim();
    const token=mint('batches');
    await panel.getByLabel('Private read grant').fill(token);
    await panel.getByRole('button',{name:'Read authorized page'}).click();
    await expect(panel.getByRole('status')).toContainText('Revision 1');
    await expect(panel).toContainText('Batch batch-c04');
    await expect(panel.getByLabel('Private read grant')).toHaveValue('');
    await panel.getByLabel('Private read grant').fill(token);
    await panel.getByRole('button',{name:'Read authorized page'}).click();
    await expect(panel.getByRole('alert')).toHaveText('ACCESS_DENIED');
    await panel.getByLabel('Private read grant').fill(mint('summary'));
    await panel.getByRole('button',{name:'Read authorized page'}).click();
    await expect(panel).toContainText('3 flows');
    expect(readFileSync(join(store,'manifest.json'),'utf8')).toBe(before);
  } finally { child.kill('SIGTERM'); await exited; rmSync(dir,{recursive:true,force:true}); }
});
