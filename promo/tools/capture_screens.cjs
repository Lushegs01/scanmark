// Capture reference screens of the real ScanMark UI from a local demo server.
const { chromium, devices } = require('playwright');
const OUT = process.argv[2];
const BASE = 'http://127.0.0.1:8100';
async function login(page, email) {
  await page.goto(BASE + '/login');
  await page.fill('input[name=email]', email);
  await page.fill('input[name=password]', 'demo-pass-123');
  await Promise.all([page.waitForNavigation(), page.click('button[type=submit]')]);
}
(async () => {
  const b = await chromium.launch();
  for (const theme of ['light', 'dark']) {
    const ctx = await b.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, colorScheme: theme });
    const p = await ctx.newPage();
    await p.goto(BASE + '/login'); await p.screenshot({ path: `${OUT}/login-${theme}.png` });
    await login(p, 'o.adeyemi@staff.funaab.edu.ng');
    await p.waitForTimeout(800);
    await p.screenshot({ path: `${OUT}/lecturer-dashboard-${theme}.png`, fullPage: true });
    await p.goto(BASE + '/session/1/qr'); await p.waitForTimeout(1500);
    await p.screenshot({ path: `${OUT}/qr-screen-${theme}.png`, fullPage: true });
    await p.goto(BASE + '/session/1/live'); await p.waitForTimeout(1500);
    await p.screenshot({ path: `${OUT}/live-${theme}.png`, fullPage: true });
    await p.goto(BASE + '/session/1/attendance'); await p.waitForTimeout(800);
    await p.screenshot({ path: `${OUT}/session-attendance-${theme}.png`, fullPage: true });
    await ctx.close();
    const m = await b.newContext({ ...devices['iPhone 13'], colorScheme: theme });
    const mp = await m.newPage();
    await login(mp, 's0@student.funaab.edu.ng'); await mp.waitForTimeout(800);
    await mp.screenshot({ path: `${OUT}/student-dashboard-${theme}.png`, fullPage: true });
    await m.close();
  }
  await b.close();
})();
