// Phase-3 verification capture of the REAL dashboard (production redesign in progress).
// Usage: OP_TOKEN=<token> node phase3-capture.js [label] [vp]
//   label → subfolder under screenshots/phase3/<label>/
const { chromium } = require('playwright');
const fs = require('fs'); const path = require('path');
const BASE = 'http://127.0.0.1:7777';
const OP = process.env.OP_TOKEN;
const LABEL = process.argv[2] || 'foundation';
const OUT = path.resolve(__dirname, '..', 'screenshots', 'phase3', LABEL);
fs.mkdirSync(OUT, { recursive: true });

const VPS = (process.argv[3] ? [process.argv[3]] : ['1440x900'])
  .map(s => { const [w, h] = s.split('x').map(Number); return { name: s, w, h }; });
const PLATFORM = ['home', 'sessions', 'apps'];
const SCAN = ['findings', 'coverage', 'world-model'];

async function ctx(browser, token, vp) {
  const c = await browser.newContext({ viewport: { width: vp.w, height: vp.h }, deviceScaleFactor: 1, hasTouch: vp.w <= 820, isMobile: vp.w <= 430 });
  await c.addInitScript(t => { try { sessionStorage.setItem('smith_dash_token', t); } catch (e) {} }, token);
  return c;
}
async function shoot(page, tab, vp, dir) {
  try { await page.evaluate(t => { try { switchTab(t); } catch (e) {} }, tab); } catch (e) {}
  await page.waitForTimeout(tab === 'world-model' ? 2000 : 1100);
  try { await page.screenshot({ path: path.join(dir, `${tab}__${vp.name}.png`), fullPage: true }); return true; } catch (e) { return false; }
}
(async () => {
  const browser = await chromium.launch();
  const log = { captured: [], overflow: [], errors: [] };
  // resolve a run token
  let runToken = OP, runId = '';
  try {
    const a = await ctx(browser, OP, { name: 'x', w: 1440, h: 900 }); const p = await a.newPage();
    await p.goto(BASE + '/', { waitUntil: 'domcontentloaded' });
    const runs = await p.evaluate(async () => (await fetch('/api/runs').then(r => r.json())).map(r => ({ id: r.run_id, status: r.status })));
    const live = runs.find(r => ['running', 'idle', 'starting', 'intervention_required'].includes(r.status)) || runs[0];
    if (live) { runId = live.id; runToken = await p.evaluate(async id => (await fetch('/api/runs/' + id + '/token', { method: 'POST' }).then(r => r.json())).token, runId); }
    await a.close();
  } catch (e) { log.errors.push('run token: ' + e.message); }
  for (const vp of VPS) {
    try {
      const c = await ctx(browser, OP, vp); const p = await c.newPage();
      await p.goto(BASE + '/', { waitUntil: 'networkidle' }).catch(() => {});
      for (const t of PLATFORM) if (await shoot(p, t, vp, OUT)) log.captured.push(`${t}__${vp.name}`);
      const ov = await p.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth }));
      if (ov.sw > ov.iw + 2) log.overflow.push(`home ${vp.name}: ${ov.sw}>${ov.iw}`);
      await c.close();
    } catch (e) { log.errors.push(`platform ${vp.name}: ${e.message}`); }
    if (runId) try {
      const c = await ctx(browser, runToken, vp); const p = await c.newPage();
      await p.goto(BASE + '/', { waitUntil: 'networkidle' }).catch(() => {});
      await p.evaluate(() => { try { switchTab('findings'); } catch (e) {} }); await p.waitForTimeout(700);
      for (const t of SCAN) if (await shoot(p, t, vp, OUT)) log.captured.push(`${t}__${vp.name}`);
      const ov = await p.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth }));
      if (ov.sw > ov.iw + 2) log.overflow.push(`scan ${vp.name}: ${ov.sw}>${ov.iw}`);
      await c.close();
    } catch (e) { log.errors.push(`scan ${vp.name}: ${e.message}`); }
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, '_report.json'), JSON.stringify(log, null, 2));
  console.log('PHASE3', LABEL, '| captured', log.captured.length, '| overflow', log.overflow.join('; ') || 'none', '| errors', log.errors.length, log.errors.join(' | '));
})();
