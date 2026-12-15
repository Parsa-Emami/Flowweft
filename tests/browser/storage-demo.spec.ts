import { test, expect } from '@playwright/test';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';

test('owner grant permits actual synthetic storage only once through the browser', async ({ page }) => {
  const dir = mkdtempSync(join(tmpdir(), 'flowweft-c05-browser-'));
  const store = join(dir, 'store'), grants = join(dir, 'grants');
  mkdirSync(store, { mode: 0o700 }); mkdirSync(grants, { mode: 0o700 });
  const child = spawn(process.execPath, ['scripts/start-local.mjs', '--port', '4193', '--engine-port', '4194'], {
    env: { ...process.env, FLOWWEFT_DEMO_ROOT: store, FLOWWEFT_DEMO_GRANTS: grants }, stdio: 'ignore',
  });
  const exited = once(child, 'exit');
  try {
    await expect.poll(async () => {
      try { return (await fetch('http://127.0.0.1:4193/readyz')).ok; } catch { return false; }
    }, { timeout: 15000 }).toBe(true);
    await page.goto('http://127.0.0.1:4193/');
    await expect(page.getByLabel('Engine status')).toContainText('Local engine online');
    const panel = page.getByLabel('Owner-authorized storage demo');
    const grant = () => execFileSync('.venv/bin/python', ['-m', 'flowweft.storage.browser_demo', 'grant',
      '--store', store, '--grants', grants], { encoding: 'utf8' }).trim();
    const token = grant();
    await panel.getByLabel('One-time owner grant').fill(token);
    await panel.getByRole('button', { name: 'Commit synthetic batch' }).click();
    await expect(panel.getByRole('status')).toContainText('Synthetic batch committed at revision 1.');
    await expect(panel.getByLabel('One-time owner grant')).toHaveValue('');
    await panel.getByLabel('One-time owner grant').fill(token);
    await panel.getByRole('button', { name: 'Commit synthetic batch' }).click();
    await expect(panel.getByRole('alert')).toHaveText('ACCESS_DENIED');
    await panel.getByLabel('One-time owner grant').fill(grant());
    await panel.getByRole('button', { name: 'Commit synthetic batch' }).click();
    await expect(panel.getByRole('status')).toContainText('Synthetic batch replayed at revision 1.');
    expect(JSON.parse(readFileSync(join(store, 'manifest.json'), 'utf8')).revision).toBe(1);
  } finally {
    child.kill('SIGTERM');
    await exited;
    rmSync(dir, { recursive: true, force: true });
  }
});
