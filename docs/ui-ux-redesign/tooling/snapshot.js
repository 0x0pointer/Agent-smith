// Produce self-contained HTML snapshots of the RENDERED dashboard (real DOM + CSS inlined)
// so a static design linter can analyse the actual rendered structure without a live navigation wait.
// Non-invasive: read-only. Usage: OP_TOKEN=<token> node snapshot.js
const { chromium } = require('playwright');
const fs = require('fs'); const path = require('path');
const BASE = 'http://127.0.0.1:7777'; const OP = process.env.OP_TOKEN;
const OUT = path.resolve(__dirname, '..', 'screenshots');

async function ctx(browser, token) {
  const c = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await c.addInitScript(t => { try { sessionStorage.setItem('smith_dash_token', t); } catch (e) {} }, token);
  return c;
}
async function snap(browser, token, tab, file) {
  const c = await ctx(browser, token); const p = await c.newPage();
  await p.goto(BASE + '/', { waitUntil: 'domcontentloaded' }).catch(() => {});
  await p.evaluate(t => { try { switchTab(t); } catch (e) {} }, tab);
  await p.waitForTimeout(1500);
  const css = await p.evaluate(async () => {
    const links = [...document.querySelectorAll('link[rel=stylesheet]')];
    let out = '';
    for (const l of links) { try { out += '\n/* ' + l.href + ' */\n' + await fetch(l.href).then(r => r.text()); } catch (e) {} }
    for (const s of document.querySelectorAll('style')) out += '\n' + s.textContent;
    return out;
  });
  const body = await p.evaluate(() => document.body.outerHTML);
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><style>${css}</style></head>${body}</html>`;
  fs.writeFileSync(path.join(OUT, file), html);
  console.log('wrote', file, (html.length / 1024).toFixed(0) + 'KB');
  await c.close();
}
(async () => {
  const browser = await chromium.launch();
  // resolve run token for findings
  const c = await ctx(browser, OP); const p = await c.newPage();
  await p.goto(BASE + '/', { waitUntil: 'domcontentloaded' });
  const runs = await p.evaluate(async () => (await fetch('/api/runs').then(r => r.json())).map(r => ({ id: r.run_id, status: r.status })));
  const live = runs.find(r => ['running', 'idle', 'starting', 'intervention_required'].includes(r.status)) || runs[0];
  let runToken = OP;
  if (live) runToken = await p.evaluate(async id => (await fetch('/api/runs/' + id + '/token', { method: 'POST' }).then(r => r.json())).token, live.id);
  await c.close();
  await snap(browser, OP, 'home', 'snapshot-home.html');
  await snap(browser, runToken, 'findings', 'snapshot-findings.html');
  await browser.close();
})();
