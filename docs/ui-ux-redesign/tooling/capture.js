// Phase-1 baseline capture: screenshots across the 9-viewport matrix + axe accessibility.
// Non-invasive: read-only navigation of the live dashboard. No production source is touched.
// Usage:  OP_TOKEN=<operator-token> node capture.js
const { chromium } = require('playwright');
const AxeBuilder = require('@axe-core/playwright').default;
const fs = require('fs');
const path = require('path');

const BASE = process.env.BASE || 'http://127.0.0.1:7777';
const OP = process.env.OP_TOKEN;
const OUT = path.resolve(__dirname, '..', 'screenshots');
fs.mkdirSync(OUT, { recursive: true });

const VIEWPORTS = [
  { name: '1920x1080-desktop-lg', w: 1920, h: 1080 },
  { name: '1440x900-desktop',     w: 1440, h: 900 },
  { name: '1280x800-laptop',      w: 1280, h: 800 },
  { name: '1024x768-tablet-ls',   w: 1024, h: 768 },
  { name: '768x1024-tablet-pt',   w: 768,  h: 1024 },
  { name: '430x932-phone-lg',     w: 430,  h: 932 },
  { name: '390x844-phone',        w: 390,  h: 844 },
  { name: '360x800-phone-sm',     w: 360,  h: 800 },
  { name: '320x568-min',          w: 320,  h: 568 },
];
const PLATFORM = ['home', 'sessions', 'apps', 'all-findings'];   // operator token
const SCAN     = ['findings', 'coverage', 'world-model'];        // run token

async function ctxFor(browser, token, vp) {
  const ctx = await browser.newContext({
    viewport: { width: vp.w, height: vp.h }, deviceScaleFactor: 1,
    isMobile: vp.w <= 430, hasTouch: vp.w <= 1024,
  });
  await ctx.addInitScript(t => { try { sessionStorage.setItem('smith_dash_token', t); } catch (e) {} }, token);
  return ctx;
}
async function shoot(page, tab, vp) {
  try { await page.evaluate(t => { try { switchTab(t); } catch (e) {} }, tab); } catch (e) {}
  await page.waitForTimeout(tab === 'world-model' ? 2200 : 1100);
  const f = path.join(OUT, `${tab}__${vp.name}.png`);
  try { await page.screenshot({ path: f, fullPage: true }); return true; } catch (e) { return false; }
}

(async () => {
  const browser = await chromium.launch();
  const log = { captured: [], axe: [], errors: [], horizontalOverflow: [] };

  // resolve a live run + its token (for the open-scan pages) + a finding id
  let runId = '', runToken = OP, findingId = '';
  try {
    const api = await ctxFor(browser, OP, { name: 'api', w: 1440, h: 900 });
    const ap = await api.newPage();
    await ap.goto(BASE + '/', { waitUntil: 'domcontentloaded' });
    const runs = await ap.evaluate(async () => (await fetch('/api/runs').then(r => r.json())).map(r => ({ id: r.run_id, status: r.status })));
    const live = runs.find(r => ['running', 'idle', 'starting', 'intervention_required'].includes(r.status)) || runs[0];
    if (live) {
      runId = live.id;
      runToken = await ap.evaluate(async id => (await fetch('/api/runs/' + id + '/token', { method: 'POST' }).then(r => r.json())).token, runId);
      const rapi = await ctxFor(browser, runToken, { name: 'api2', w: 1440, h: 900 });
      const rp = await rapi.newPage();
      await rp.goto(BASE + '/', { waitUntil: 'domcontentloaded' });
      findingId = await rp.evaluate(async () => { const d = await fetch('/api/findings').then(r => r.json()); return (d.findings && d.findings[0] && d.findings[0].id) || ''; });
      await rapi.close();
    }
    await api.close();
  } catch (e) { log.errors.push('run/token resolve: ' + e.message); }
  log.runId = runId; log.findingId = findingId;

  for (const vp of VIEWPORTS) {
    // platform pages (operator token)
    try {
      const ctx = await ctxFor(browser, OP, vp);
      const page = await ctx.newPage();
      await page.goto(BASE + '/', { waitUntil: 'networkidle' }).catch(() => {});
      for (const tab of PLATFORM) { if (await shoot(page, tab, vp)) log.captured.push(`${tab}__${vp.name}`); }
      // horizontal overflow check (body scrollWidth > viewport)
      const ov = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth }));
      if (ov.sw > ov.iw + 2) log.horizontalOverflow.push({ page: 'platform', viewport: vp.name, scrollWidth: ov.sw, innerWidth: ov.iw });
      await ctx.close();
    } catch (e) { log.errors.push(`platform ${vp.name}: ${e.message}`); }

    // open-scan pages (run token)
    if (runId) try {
      const sctx = await ctxFor(browser, runToken, vp);
      const sp = await sctx.newPage();
      await sp.goto(BASE + '/', { waitUntil: 'networkidle' }).catch(() => {});
      await sp.evaluate(() => { try { switchTab('findings'); } catch (e) {} });
      await sp.waitForTimeout(800);
      for (const tab of SCAN) { if (await shoot(sp, tab, vp)) log.captured.push(`${tab}__${vp.name}`); }
      const ov = await sp.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth }));
      if (ov.sw > ov.iw + 2) log.horizontalOverflow.push({ page: 'scan', viewport: vp.name, scrollWidth: ov.sw, innerWidth: ov.iw });
      await sctx.close();
    } catch (e) { log.errors.push(`scan ${vp.name}: ${e.message}`); }
  }

  // finding-detail at 3 representative viewports
  if (findingId) for (const vp of [VIEWPORTS[1], VIEWPORTS[4], VIEWPORTS[6]]) {
    try {
      const ctx = await ctxFor(browser, runToken, vp);
      const page = await ctx.newPage();
      await page.goto(`${BASE}/finding/${encodeURIComponent(findingId)}`, { waitUntil: 'networkidle' }).catch(() => {});
      await page.waitForTimeout(1500);
      await page.screenshot({ path: path.join(OUT, `finding-detail__${vp.name}.png`), fullPage: true }).catch(() => {});
      log.captured.push(`finding-detail__${vp.name}`);
    } catch (e) { log.errors.push(`finding-detail ${vp.name}: ${e.message}`); }
  }

  // axe accessibility on home + findings at desktop + mobile
  const axeTargets = [
    { token: OP, tab: 'home', vp: VIEWPORTS[1] }, { token: OP, tab: 'home', vp: VIEWPORTS[6] },
    { token: runToken, tab: 'findings', vp: VIEWPORTS[1] }, { token: runToken, tab: 'findings', vp: VIEWPORTS[6] },
  ];
  for (const t of axeTargets) {
    try {
      const ctx = await ctxFor(browser, t.token, t.vp);
      const page = await ctx.newPage();
      await page.goto(BASE + '/', { waitUntil: 'networkidle' }).catch(() => {});
      await page.evaluate(tab => { try { switchTab(tab); } catch (e) {} }, t.tab);
      await page.waitForTimeout(1200);
      const res = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
      log.axe.push({ page: t.tab, viewport: t.vp.name, violations: res.violations.map(v => ({ id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.length })) });
      await ctx.close();
    } catch (e) { log.errors.push(`axe ${t.tab} ${t.vp.name}: ${e.message}`); }
  }

  await browser.close();
  fs.writeFileSync(path.join(OUT, '_capture-report.json'), JSON.stringify(log, null, 2));
  console.log('CAPTURED', log.captured.length, 'screenshots | overflow', log.horizontalOverflow.length, '| axe pages', log.axe.length, '| errors', log.errors.length);
})();
