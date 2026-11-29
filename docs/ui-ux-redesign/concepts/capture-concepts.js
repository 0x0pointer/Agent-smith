// Capture rendered screenshots of the design concepts across pages, viewports, themes.
// Usage: node capture-concepts.js [concepts] [--pages=a,b] [--vp=desktop,mobile]
//   e.g. node capture-concepts.js a            (just concept A, all pages/viewports)
//        node capture-concepts.js a,b,c
const { chromium } = require('/Users/gibson/agent-smith/docs/ui-ux-redesign/tooling/node_modules/playwright');
const fs = require('fs'); const path = require('path');
const BASE = 'http://127.0.0.1:8900/prototype/';
const OUT = path.resolve(__dirname, 'screenshots');

const CONCEPTS = (process.argv[2] && !process.argv[2].startsWith('--')) ? process.argv[2].split(',') : ['a', 'b', 'c'];
const PAGES = [
  ['overview', '#/overview'], ['scans', '#/scans'], ['findings', '#/findings'],
  ['finding', '#/finding/f-03'], ['coverage', '#/coverage'], ['world', '#/world'],
];
const VPS = [
  ['desktop', 1440, 900], ['tablet', 768, 1024], ['mobile', 390, 844],
];
const THEMES = { a: ['dark', 'light'], b: ['dark', 'light'], c: ['dark'], d: ['dark', 'light'], e: ['dark', 'light'] };

(async () => {
  const browser = await chromium.launch();
  let n = 0, errs = [];
  const overflow = [];
  for (const c of CONCEPTS) {
    const themes = THEMES[c] || ['dark'];
    for (const [pname, hash] of PAGES) {
      for (const [vname, w, hgt] of VPS) {
        // one theme per non-mobile viewport to keep the set manageable; both themes on desktop
        const useThemes = vname === 'desktop' ? themes : [themes[0]];
        for (const theme of useThemes) {
          const ctx = await browser.newContext({ viewport: { width: w, height: hgt }, deviceScaleFactor: 1, hasTouch: w <= 820, isMobile: w <= 430 });
          const page = await ctx.newPage();
          const url = `${BASE}?concept=${c}&theme=${theme}${hash}`;
          try {
            await page.goto(url, { waitUntil: 'networkidle' });
            await page.waitForTimeout(500);
            const dir = path.join(OUT, c, pname); fs.mkdirSync(dir, { recursive: true });
            const suffix = (vname === 'desktop' && themes.length > 1) ? `${vname}-${theme}` : vname;
            await page.screenshot({ path: path.join(dir, `${suffix}.png`), fullPage: true });
            n++;
            const ov = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth }));
            if (ov.sw > ov.iw + 2) overflow.push(`${c}/${pname} ${vname}: ${ov.sw}>${ov.iw}`);
          } catch (e) { errs.push(`${c}/${pname}/${vname}/${theme}: ${e.message}`); }
          await ctx.close();
        }
      }
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, '_concepts-report.json'), JSON.stringify({ captured: n, overflow, errors: errs }, null, 2));
  console.log('CAPTURED', n, '| overflow', overflow.length, overflow.join('; ') || '(none)', '| errors', errs.length);
  if (errs.length) console.log(errs.join('\n'));
})();
