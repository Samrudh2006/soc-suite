/* Two-input check: same entry point, two inputs, and the input's own name must
 * appear in what came back. Usage:
 * node pairs.mjs '[["overmatch","https://samrudh2006.github.io/overmatch/console.html?run=1&example={input}",["weak","strong"]]]'
 */
import { chromium } from 'playwright-core';
import { existsSync } from 'node:fs';
import { marker, reap } from '../scripts/browser_session.mjs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// A browser the lane can find, and one CI has: CHROME_PATH wins, then the usual paths.
const CHROME = [process.env.CHROME_PATH, '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium', '/usr/bin/chromium-browser'].find((p) => p && existsSync(p));
const SHOTS = process.env.SCREENSHOT_DIR || tmpdir();
const slug = (name) => String(name).replace(/[^a-z0-9]+/gi, '_').slice(0, 60);
// The tag is how this run finds its own browser again after the harness dies, and the
// profile directory is what it carries into the tree. scripts/browser_session.mjs reaps
// whatever still carries it, children first, and removes the directory.
const tag = marker();
const browser = await chromium.launch({
  ...(CHROME ? { executablePath: CHROME } : {}),
  // Only the tag: playwright refuses --user-data-dir in launch() and wants
  // launchPersistentContext for it. The tag is enough to find this run's browser, and
  // Chrome's children exit when the browser does.
  args: ['--no-sandbox', '--socsuite-reaper=' + tag],
});
try {
const specs = JSON.parse(process.argv[2]);
const out = [];
for (const [name, tpl, inputs] of specs) {
  const runs = [];
  for (const input of inputs) {
    const url = tpl.replace('{input}', encodeURIComponent(input));
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 1000 } });
    const p = await ctx.newPage();
    const rec = { input, url };
    try {
      await p.goto(url, { waitUntil: 'load', timeout: 32000 });
      await p.waitForTimeout(12000);
      const t = await p.evaluate(() => document.body.innerText.replace(/\s+/g, ' '));
      /* An input whose name is one character, or a word that appears everywhere,
       * proves nothing by appearing in the result. Refuse to score those. */
      const name = String(input);
      rec.nameUsable = name.length >= 4 && !/^\d+$/.test(name);
      rec.named = rec.nameUsable ? t.toLowerCase().includes(name.toLowerCase()) : null;
      rec.values = (t.match(/(\d+\/100[^.]{0,30}|NO SIGNAL \d[^.]{0,20}|findings? \d+[^.]{0,30}|\d+ events[^.]{0,30}|\d+ ATTACKS[^.]{0,30}|\d+ CONFIRMED[^.]{0,20}|verdict candidate[^.]{0,20}|MALICIOUS[^.]{0,20}|FOUND \d+[^.]{0,20})/gi) || []).slice(0, 4);
      rec.len = t.length;
      await p.screenshot({ path: join(SHOTS, 'pair-' + slug(name) + '-' + slug(input) + '.png') });
    } catch (e) { rec.fatal = String(e.message).slice(0, 90); }
    await ctx.close();
    runs.push(rec);
  }
  const differ = runs.length === 2 && (runs[0].len !== runs[1].len || (runs[0].values || []).join('|') !== (runs[1].values || []).join('|'));
  const bothNamed = runs.every((r) => r.named === true);
  const anyUnusable = runs.some((r) => r.nameUsable === false);
  out.push({
    name, runs, differ, bothNamed, anyUnusable,
    verdict: anyUnusable ? 'NOT TESTABLE (an input name is too short or too common to be evidence)'
      : !bothNamed ? 'FAIL (an input is not named in its own result)'
      : differ ? 'PASS (two inputs, two results, both named)'
      : 'FAIL (identical results)',
  });
}
console.log(JSON.stringify(out, null, 1));
} finally {
  // Both: close ends the session, reap takes the process tree and the profile directory.
  // A harness killed at its deadline runs neither, which is why the tag exists.
  await browser.close().catch(() => {});
  reap(tag);
}
