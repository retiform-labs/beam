import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 60000,
  retries: 0,
  use: {
    headless: true,
    // CI runs under Xvfb + dbus-run-session (see justfile test-wasm).
    // executablePath pins a FULL chromium build, never the
    // chrome-headless-shell that Playwright downloads by default: the
    // headless-shell silently kills pages running wasm async runtimes ~1s
    // after init() (CFT 151 did; the pinned build does not), with no JS
    // error and no crash event.
    //
    // The pin is upgraded deliberately, not carried: this was build 1148
    // (green at v0.17.0) and that build is no longer on disk. 1234 is the
    // build Playwright 1.62.1 resolves for chromium. If the suite starts
    // failing at page-death with no error, the pin is the first suspect.
    // --disable-gpu keeps the run deterministic (software compositing).
    launchOptions: {
      executablePath: '/home/guan/.cache/ms-playwright/chromium-1234/chrome-linux64/chrome',
      args: ['--disable-gpu', '--no-sandbox'],
    },
  },
  projects: [
    {
      name: 'chromium',
      use: { browserName: 'chromium' },
    },
  ],
  // ⚠️ PORT 8137, NOT 8080 — and `reuseExistingServer` is FALSE on purpose.
  //
  // 8080 is held on this host by the Proton mail bridge (`ferroxide`), which
  // answers every request with `ERR_INVALID_AUTH_CREDENTIALS`. With
  // `reuseExistingServer: true` Playwright adopted it as its web server and
  // all five specs failed at `page.goto` with an auth error that reads like a
  // broken page rather than a port collision. MEASURED 2026-11-28.
  //
  // False is the correct setting regardless: a test server that silently
  // borrows whatever already owns the port is not the server under test, so a
  // green run could come from code we never started.
  webServer: {
    command: 'npx http-server browser-test -p 8137 --cors',
    port: 8137,
    reuseExistingServer: false,
    timeout: 15000,
  },
});
