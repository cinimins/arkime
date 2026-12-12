// Playwright config for the Arkime render tests
module.exports = {
  testDir: '.',
  timeout: 60000,
  workers: 1,
  retries: 0,
  reporter: [['list'], ['junit', { outputFile: 'results/junit.xml' }], ['html', { outputFolder: 'results/html', open: 'never' }]],
  outputDir: 'results/artifacts',
  use: {
    baseURL: process.env.BASE_URL || 'http://localhost:8005',
    httpCredentials: { username: 'admin', password: 'admin' },
    viewport: { width: 1280, height: 900 },
    deviceScaleFactor: 1,
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
    navigationTimeout: 15000,
    actionTimeout: 10000
  }
};
