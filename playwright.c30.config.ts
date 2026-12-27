import { defineConfig } from '@playwright/test';

// The C30 journey starts and stops the actual owner-configured services itself.
export default defineConfig({
  testDir: './tests/browser',
  testMatch: 'clone-to-value.spec.ts',
  timeout: 180_000,
  workers: 1,
  retries: 0,
  forbidOnly: true,
  use: {
    browserName: 'chromium',
    headless: true,
    launchOptions: process.env.WEB_TEST_CHROMIUM
      ? { executablePath: process.env.WEB_TEST_CHROMIUM, args: ['--no-sandbox'] } : {},
  },
  reporter: 'list',
});
