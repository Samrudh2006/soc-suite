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
const urls = JSON.parse(process.argv[2]);
const out = [];
for (const [name, url] of urls) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1000 } });
  const p = await ctx.newPage();
  const rec = { name, url };
  try {
    await p.goto(url, { waitUntil: 'load', timeout: 32000 });
    await p.waitForTimeout(9000);
    const t = await p.evaluate(() => document.body.innerText.replace(/\s+/g, ' '));
    rec.len = t.length;
    rec.marks = (t.match(/(VERDICT[^.]{0,40}|lookup finished[^.]{0,30}|Batch result[^.]{0,40}|scan finished[^.]{0,40}|CRITICAL[^.]{0,30}|findings? \d+[^.]{0,30}|nothing was scanned[^.]{0,30}|ready[^.]{0,20})/gi) || []).slice(0, 5);
    rec.pressNeeded = /(press|click|choose|load|drop|paste|type a|give it)/i.test(t.slice(0, 1200));
    rec.head = t.slice(0, 260);
  } catch (e) { rec.fatal = String(e.message).slice(0, 90); }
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
