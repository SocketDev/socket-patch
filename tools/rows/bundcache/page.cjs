// usage: node page.cjs <url> ; prints the text of #out as a browser renders it
const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage();
  const errs = [];
  p.on('pageerror', e => errs.push(String(e).slice(0, 200)));
  try {
    await p.goto(process.argv[2], { waitUntil: 'load', timeout: 30000 });
    await p.waitForFunction(() => document.getElementById('out') && document.getElementById('out').textContent.length > 0, null, { timeout: 15000 });
    console.log(await p.textContent('#out'));
  } catch (e) { console.log('NO-RENDER ' + String(e).split('\n')[0].slice(0, 160) + ' ' + errs.join(' | ')); }
  await b.close();
})();
