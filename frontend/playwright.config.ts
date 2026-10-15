import { defineConfig, devices } from '@playwright/test'
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
export default defineConfig({
  testDir: './e2e',
  outputDir: './test-results',
  globalSetup: './e2e/global-setup.ts',
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  timeout: 45000,
  expect: { timeout: 15000 },
  reporter: 'list',
  use: {
    ...devices['Desktop Chrome'],
    viewport: { width: 1440, height: 1050 },
    colorScheme: 'light',
    screenshot: 'only-on-failure',
    trace: 'off',
    video: 'off',
    launchOptions: executablePath ? { executablePath } : {},
  },
  webServer: [
    {
      command: 'npm run dev:console',
      url: 'http://localhost:5173',
      reuseExistingServer: !process.env.CI,
      timeout: 30000,
    },
    { command: 'npm run dev:demo', url: 'http://localhost:5174', reuseExistingServer: !process.env.CI, timeout: 30000 },
  ],
})
