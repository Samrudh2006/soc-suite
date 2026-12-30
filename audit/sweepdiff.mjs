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
const specs = JSON.parse(process.argv[2]); // [[name, regexSource, waitMs], ...]
const out = [];
for (const [name, reSrc, wait] of specs) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1000 } });
  const p = await ctx.newPage();
  const errs = []; p.on('pageerror', (e) => errs.push(String(e.message).slice(0, 70)));
  const rec = { name, errs };
  try {
    await p.goto(`https://samrudh2006.github.io/${name}/`, { waitUntil: 'load', timeout: 32000 });
    await p.waitForTimeout(1500);
    const before = await p.evaluate(() => document.body.innerText.replace(/\s+/g, ' '));
    const cands = await p.evaluate(() => [...document.querySelectorAll('a,button')].map((e, i) => ({ i, t: (e.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 55), href: e.getAttribute('href') || '' })));
    const hit = cands.find((c) => new RegExp(reSrc, 'i').test(c.t));
    rec.clicked = hit ? `"${hit.t}" -> ${hit.href}` : null;
    if (!hit) { rec.verdict = 'NO CONTROL'; }
    else {
      await p.locator('a,button').nth(hit.i).click({ timeout: 8000 }).catch((e) => errs.push('click ' + String(e.message).slice(0, 40)));
      await p.waitForTimeout(wait);
      rec.url = p.url();
      const after = await p.evaluate(() => document.body.innerText.replace(/\s+/g, ' '));
      // rule 1: what is on the page now that was not there before the click
      const words = (s) => new Set(s.toLowerCase().split(/\s+/).filter(Boolean));
      const bw = words(before), aw = words(after);
      const fresh = [...aw].filter((w) => !bw.has(w));
      rec.beforeLen = before.length; rec.afterLen = after.length; rec.newWords = fresh.length;
      rec.delta = after.length - before.length;
      rec.newSample = fresh.slice(0, 12).join(' ');
      const resultish = /(found|malicious|critical|findings?|verdict|score|incident|bypass|wrong|wer|alert|flagged|records|answers?|analysed|analyzed)/i.test(after);
      rec.verdict = (rec.newWords > 15 || rec.delta > 200) && resultish ? 'PASS (page changed)' : 'CHECK (little new text)';
      rec.marks = (after.match(/(FOUND[^.]{0,30}|MALICIOUS[^.]{0,25}|CRITICAL[^.]{0,20}|FINDINGS \d+[^.]{0,30}|\d+ events[^.]{0,30}|INC-\d+[^.]{0,25}|\d+ ATTACKS[^.]{0,25}|bypass rate[^.]{0,25}|\d+\s*\/\s*15[^.]{0,25}|word error rate[^.]{0,25}|no findings[^.]{0,40})/gi) || []).slice(0, 4);
      await p.screenshot({ path: join(SHOTS, 'diff-' + slug(name) + '.png') });
    }
  } catch (e) { rec.fatal = String(e.message).slice(0, 100); rec.verdict = 'ERROR'; }
  await ctx.close();
  out.push(rec);
}
console.log(JSON.stringify(out, null, 1));
} finally {
  // Both: close ends the session, reap takes the process tree and the profile directory.
  // A harness killed at its deadline runs neither, which is why the tag exists.
  await browser.close().catch(() => {});
  reap(tag);
}
