/* Use-now audit harness.
 *
 * Two checks per project, in this order:
 *   1. CTA: load the landing page, record the page text, click the landing CTA,
 *      wait, record again. A pass needs the page to CHANGE and to carry a
 *      result-shaped value afterwards. A control that scrolls to a panel which
 *      was already on the page is not a Use now.
 *   2. INPUTS: drive the same entry point twice with two different inputs and
 *      compare the result text. A page that arrives at a run of one canned
 *      input fails: two different inputs must produce two different results.
 *
 * Usage: node harness.mjs '[["ioctrace","^use now$",16000,"https://samrudh2006.github.io/ioctrace/console.html?run=1&i={input}",["8.8.8.8","example.com"]]]'
 * Spec: [name, ctaRegex, waitMs, inputUrlTemplate (optional), [inputA, inputB] (optional)]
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

/* A result has to be a value, not the word: prose that says "the verdict is
 * unverifiable when..." is documentation, and an earlier version of this
 * harness passed a scroll link on exactly that. */
const RESULT_VALUE = /(verdict (intact|altered|candidate|unverifiable|clean|bypass)|\d+\/100|FOUND \d+|NO SIGNAL \d|findings? \d+|\d+ (events|alerts|incidents)|INC-\d+|MALICIOUS \(\d+|VERDICT (intact|altered|tampered|unverifiable|candidate|clean|bypass)|word error rate \d|SCORE \d+|\d+\/\d+ words|\d+ ATTACKS|\d+ CONFIRMED|\d+% bypass|bypass rate \d)/i;
const norm = (s) => s.replace(/\s+/g, ' ').trim();
/* Values live in small elements; marketing paragraphs are long. Matching the
 * whole body scored a real run as WEAK when the landing copy repeated the same
 * numbers, so compare short element texts instead of the document. */
const VALUES_IN_PAGE = () => {
  const out = [];
  for (const el of document.querySelectorAll('*')) {
    if (el.children.length > 2) continue;
    const t = (el.textContent || '').replace(/\s+/g, ' ').trim();
    if (!t || t.length > 220) continue;
    out.push(t);
  }
  return out;
};

const specs = JSON.parse(process.argv[2]);
const out = [];

for (const [name, ctaRe, wait, inputTpl, inputs] of specs) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1000 } });
  const p = await ctx.newPage();
  const errs = [];
  p.on('pageerror', (e) => errs.push(String(e.message).slice(0, 80)));
  const rec = { name, errs };

  try {
    // --- check 1: the landing CTA
    const landing = /^https?:/.test(name) ? name : `https://samrudh2006.github.io/${name}/`;
    await p.goto(landing, { waitUntil: 'load', timeout: 32000 });
    await p.waitForTimeout(1500);
    const before = norm(await p.evaluate(() => document.body.innerText));
    const beforeVals = new Set((await p.evaluate(VALUES_IN_PAGE)).filter((t) => RESULT_VALUE.test(t)).map((t) => t.toLowerCase()));
    /* Some pages print a result as bare numbers in dedicated elements:
     * vajra's recount is <b id="f-pub">52.0%</b> and friends, which no
     * value-shaped regex can tell from a stray "50". Fingerprint those
     * elements separately so a change in them counts as a result. */
    const FIGS = () => [...document.querySelectorAll('[id^=f-], .fig b, [class*=figure] b, [class*=stat] b')].map((e) => (e.textContent || '').trim());
    const beforeFigs = (await p.evaluate(FIGS)).join('|');
    /* Identify the control by where it is, not only by its words: a page can
     * carry a nav "use now" and a hero "Use now", and picking the first match
     * by text has already sent a lane after the wrong element once. Record
     * every candidate with its own href, its box and its section heading, then
     * click the largest visible one and report the whole list. */
    const cands = await p.evaluate(() => {
      const heads = [...document.querySelectorAll('h1,h2,h3')];
      return [...document.querySelectorAll('a,button')].map((e, i) => {
        const r = e.getBoundingClientRect();
        const near = heads.filter((h) => h.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_FOLLOWING).pop();
        return {
          i, tag: e.tagName, t: (e.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 55),
          href: e.getAttribute('href') || '', cls: (e.className || '').toString().slice(0, 40),
          area: Math.round(r.width * r.height), visible: r.width > 0 && r.height > 0,
          section: near ? near.textContent.trim().replace(/\s+/g, ' ').slice(0, 40) : '',
        };
      }).filter((c) => c.visible);
    });
    const matches = cands.filter((c) => new RegExp(ctaRe, 'i').test(c.t));
    rec.candidates = matches.map((c) => `${c.tag} "${c.t}" href=${c.href || '(none)'} area=${c.area} section="${c.section}"`);
    rec.linkNamesInput = matches.map((c) => c.href).some((h) => /[?&](i|input|subject|q|sample|replay)=[^&]+/.test(h) && !/[?&](sample|replay)=1$/.test(h));
    const hit = matches.slice().sort((a, b) => b.area - a.area)[0];
    if (!hit) {
      rec.cta = { verdict: 'NO CONTROL' };
    } else {
      await p.locator('a,button').nth(hit.i).click({ timeout: 8000 }).catch((e) => errs.push('click ' + String(e.message).slice(0, 40)));
      /* Wait for a result VALUE, not for a fixed number of seconds. A fixed
       * sleep scored vajra WEAK twice while a direct load showed its recount
       * in 12 s: the page was fine and the harness was early. Poll until a
       * value appears that was not on the page before, up to a deadline. */
      const beforeValuesEarly = [...beforeVals].join('|');
      const deadline = Date.now() + Math.max(wait, Number(process.env.SWEEP_DEADLINE_MS || 60000));
      let after = '';
      const t0 = Date.now();
      while (Date.now() < deadline) {
        await p.waitForTimeout(1000);
        after = norm(await p.evaluate(() => document.body.innerText));
        /* Two signals, either is enough. Element texts catch a panel whose copy
         * repeats the numbers elsewhere on the page; the body diff catches a
         * panel whose values sit in nested elements and never appear as one
         * short text. Each has produced a false WEAK on its own. */
        const vals = (await p.evaluate(VALUES_IN_PAGE)).filter((t) => RESULT_VALUE.test(t)).map((t) => t.toLowerCase());
        const figsNow = (await p.evaluate(FIGS)).join('|');
        const figNew = figsNow && figsNow !== beforeFigs ? [figsNow.slice(0, 80)] : [];
        const elNew = vals.filter((v) => !beforeVals.has(v));
        const bodyNew = (after.match(RESULT_VALUE) || []).filter(Boolean).map((v) => v.toLowerCase()).filter((v) => !before.includes(v));
        rec.newValues = (elNew.length ? elNew : figNew.length ? figNew : bodyNew).slice(0, 5);
        if (rec.newValues.length) break;
      }
      rec.msToResult = Date.now() - t0;
      const bw = new Set(before.toLowerCase().split(/\s+/));
      const fresh = [...new Set(after.toLowerCase().split(/\s+/))].filter((w) => !bw.has(w));
      const changed = after !== before;
      const afterVals = (await p.evaluate(VALUES_IN_PAGE)).filter((t) => RESULT_VALUE.test(t)).map((t) => t.toLowerCase());
      const afterValues = (rec.newValues || afterVals.filter((v) => !beforeVals.has(v))).join(' | ').slice(0, 160);
      const resultish = (rec.newValues || []).length > 0;
      rec.cta = {
        clicked: `${hit.tag} "${hit.t}" href=${hit.href || '(none)'} area=${hit.area} section="${hit.section}"`, url: p.url(),
        changed, delta: after.length - before.length, newWords: fresh.length,
        /* Three states, never two. PASS is a value the harness saw. FAIL is a
         * positive observation: the click changed nothing at all, which is a
         * statement about the page. COULD NOT READ is a statement about this
         * tool - the page moved but nothing value-shaped was recognised - and
         * it is not a verdict on the page. Six false WEAKs in one night came
         * from reporting the third state as the second. */
        verdict: changed && resultish ? 'PASS'
          : !changed ? 'FAIL (the click changed nothing - anchor only)'
          : 'COULD NOT READ (page changed, no value recognised - needs a human look, not a lane)',
        resultValues: afterValues.slice(0, 120),
        marks: (after.match(/(FOUND[^.]{0,30}|MALICIOUS[^.]{0,25}|CRITICAL[^.]{0,20}|FINDINGS? \d+[^.]{0,30}|\d+ events[^.]{0,30}|NO SIGNAL[^.]{0,20}|INC-\d+[^.]{0,25}|\d+ ATTACKS[^.]{0,25}|verdict[^.]{0,30})/gi) || []).slice(0, 4),
      };
      await p.screenshot({ path: join(SHOTS, slug(name) + '-cta.png') });
    }

    // --- check 2: two inputs through the same entry point
    if (inputTpl && inputs && inputs.length === 2) {
      const runs = [];
      for (const input of inputs) {
        const url = inputTpl.replace('{input}', encodeURIComponent(input));
        const ctx2 = await browser.newContext({ viewport: { width: 1280, height: 1000 } });
        const p2 = await ctx2.newPage();
        await p2.goto(url, { waitUntil: 'load', timeout: 32000 }).catch((e) => errs.push('input nav ' + String(e.message).slice(0, 40)));
        await p2.waitForTimeout(wait);
        const t = norm(await p2.evaluate(() => document.body.innerText));
        const evidence = [...new Set(t.match(/\b\d{1,3}(\.\d{1,3}){3}\b|\bAS\d+\b|[a-z0-9-]+\.[a-z]{2,}\b/gi) || [])].slice(0, 25);
        /* The input has to be visible in what came back, or the page may have
         * ignored it and run its own example twice. Two different results from
         * two runs of the same input is not the property we are testing. */
        const named = t.toLowerCase().includes(String(input).toLowerCase());
        runs.push({ input, url, len: t.length, namedInResult: named, evidence, marks: (t.match(/(NO SIGNAL[^.]{0,20}|FOUND[^.]{0,25}|MALICIOUS[^.]{0,20}|CRITICAL[^.]{0,20})/gi) || []).slice(0, 3) });
        await p2.screenshot({ path: join(SHOTS, slug(name) + '-' + slug(input) + '.png') });
        await ctx2.close();
      }
      const [a, c] = runs;
      const differ = a.len !== c.len || a.evidence.join('|') !== c.evidence.join('|');
      const bothUsed = a.namedInResult && c.namedInResult;
      rec.inputs = {
        runs, differ, bothUsed,
        verdict: !bothUsed ? 'FAIL (an input never appears in its own result - the page may ignore it)'
          : differ ? 'PASS (two inputs, two results, both named in the result)'
          : 'FAIL (same result for both inputs)',
      };
    }
  } catch (e) {
    rec.fatal = String(e.message).slice(0, 110);
  }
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
