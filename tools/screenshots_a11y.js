// Takes the README screenshots (2x) and runs an axe-core WCAG 2.1 AA audit on 13 pages of the public demo.
//
//   cd server && PUBLIC_DEMO=1 gunicorn app:app -c gunicorn.conf.py --bind 127.0.0.1:5000   # the read-only demo
//   npm install playwright axe-core@4.14.1
//   BASE=http://127.0.0.1:5000 OUT=docs/screenshots node tools/screenshots_a11y.js
//
// Writes <OUT>/<page>.png and <OUT>/a11y.json, and exits 1 if any page has a WCAG A/AA violation.
// The page's strict Content-Security-Policy would block the injected axe script, so the audit tab bypasses CSP.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const base = process.env.BASE || 'http://127.0.0.1:5000';
const out = process.env.OUT || 'docs/screenshots';
const axe = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2,
                                         reducedMotion: 'reduce', bypassCSP: true });
  const page = await ctx.newPage();
  await page.goto(base + '/demo');
  await page.waitForLoadState('networkidle');
  const links = await page.$$eval('a.row-link', as => as.map(a => [a.textContent.trim(), a.getAttribute('href')]));
  const pick = name => (links.find(l => l[0] === name) || links[0])[1];
  const simPath = await page.evaluate(async () => {
    const r = await fetch('/lab/run', { method: 'POST', body: new URLSearchParams({ source: 'preset:student-flask' }),
                                        credentials: 'same-origin' });
    return new URL(r.url).pathname;
  });
  const pages = [['landing', '/'], ['servers', '/servers'], ['report', pick('sample-demo-vps')], ['simulation', simPath],
                 ['lab', '/lab'], ['cves', '/cves'], ['compliance', '/compliance'],
                 ['playbooks', '/playbooks?server_id=' + pick('sample-college-project').split('/').pop()],
                 ['surface', '/surface'], ['alerts', '/alerts'], ['gates', '/gates'], ['learn', '/learn'],
                 ['assistant', '/assistant']];
  const audit = {};
  let failed = 0;
  for (const [name, url] of pages) {
    await page.goto(base + url, { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(out, name + '.png') });
    await page.addScriptTag({ content: axe });
    const res = await page.evaluate(async () => {
      const r = await axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] });
      return { violations: r.violations.map(v => ({ id: v.id, impact: v.impact, nodes: v.nodes.length, help: v.help })),
               passes: r.passes.length };
    });
    audit[name] = res;
    failed += res.violations.length;
    console.log(`${name.padEnd(11)} ${res.violations.length} violations, ${res.passes} rules passed`,
                res.violations.map(v => `${v.id}(${v.nodes})`).join(' '));
  }
  fs.writeFileSync(path.join(out, 'a11y.json'), JSON.stringify(audit, null, 1));
  await browser.close();
  process.exit(failed ? 1 : 0);
})();
