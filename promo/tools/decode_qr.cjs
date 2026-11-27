// Decode QR codes from rendered frames with jsQR — the decoder ScanMark's own scanner ships.
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');
const jsqr = fs.readFileSync(path.resolve(__dirname, '../../ScanMark/static/vendor/jsQR.min.js'), 'utf8');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage();
  await p.addScriptTag({ content: jsqr });
  for (const f of process.argv.slice(2)) {
    const data = 'data:image/png;base64,' + fs.readFileSync(f).toString('base64');
    const out = await p.evaluate(async (src) => {
      const img = new Image(); img.src = src; await img.decode();
      const c = document.createElement('canvas'); c.width = img.width; c.height = img.height;
      const x = c.getContext('2d'); x.drawImage(img, 0, 0);
      const d = x.getImageData(0, 0, c.width, c.height);
      const r = jsQR(d.data, d.width, d.height);
      return r ? r.data : null;
    }, data);
    console.log(path.basename(f), '→', out);
  }
  await b.close();
})();
