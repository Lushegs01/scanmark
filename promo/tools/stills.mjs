// Render review stills from one bundle:  node tools/stills.mjs <CompositionId> <outDir> frame [frame...]
import { bundle } from '@remotion/bundler';
import { renderStill, selectComposition, openBrowser } from '@remotion/renderer';
import fs from 'fs';
import path from 'path';

const [comp, outDir, ...frames] = process.argv.slice(2);
const shell = '/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell';
const browserExecutable = fs.existsSync(shell) ? shell : null;
const inputProps = { audio: 'none', captions: comp === 'ScanMarkVertical', ctaUrl: process.env.CTA_URL || '' };
fs.mkdirSync(outDir, { recursive: true });
const serveUrl = await bundle({ entryPoint: path.resolve('src/index.ts') });
const browser = await openBrowser('chrome', { browserExecutable });
const composition = await selectComposition({ serveUrl, id: comp, inputProps, puppeteerInstance: browser });
for (const fr of frames.map(Number)) {
  const output = path.join(outDir, `${comp}-${String(fr).padStart(4, '0')}.png`);
  await renderStill({ serveUrl, composition, frame: fr, output, inputProps, puppeteerInstance: browser, scale: Number(process.env.SCALE || 1) });
  console.log(output);
}
await browser.close({ silent: true });
