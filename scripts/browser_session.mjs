// Every browser this suite opens carries a marker, and every close reaps what is left.
//
// browser.close() ends the session; it does not guarantee the process tree is gone, and
// a run killed at its timeout leaves the tree behind. Those orphans are invisible in the
// repository that made them - the failure lands on whichever lane runs next, as a check
// that hangs and looks broken.
//
// So a unique switch on the browser's command line identifies our browser, and the close
// kills anything still carrying it. Identification is by the marker rather than by name
// or parent pid, because reparenting is exactly what defeats a parent-pid kill: a
// browser whose parent died is now a child of PID 1 and in nobody's process group.
//
//   import { browserProcess, marker, tagged, reap } from './browser_session.mjs';
//   const tag = marker();
//   const chrome = browserProcess(CHROME, ['--headless=new'], tag);
//   try { ... } finally { reap(tag); }
//
// Measured 2026-12-30: seventeen clones, five of them starting a browser inside a check,
// eleven files, none reaping. The box then showed 787 chrome rows and 15 defunct pythons
// - zombies, already dead, which no kill can remove. A count of ps rows is not a leak
// measurement; ask whether any matching process is in state R or S.

import { execFileSync, spawn } from 'node:child_process';
import { readdirSync, readFileSync, rmSync } from 'node:fs';

export function marker() {
  return 'socsuite-reap-' + process.pid + '-' + Date.now();
}

export function profileDir(tag) {
  return `/tmp/socsuite-browser-${tag}`;
}

export function tagged(args, tag) {
  return [...args, '--user-data-dir=' + profileDir(tag), '--socsuite-reaper=' + tag];
}

/** Post-run pass for a gate: the only cover for a harness killed with SIGKILL. */
export function sweep(tag) {
  return reap(tag);
}

export function browserProcess(command, args = [], tag = marker(), options = {}) {
  return spawn(command, tagged(args, tag), { ...options, stdio: options.stdio ?? 'ignore' });
}

/** Pids carrying the tag as their own argument - an exact match, never a substring.
 *
 * pgrep -f matches the tag anywhere in a command line, so a shell that merely mentions
 * the tag matches too and the reap kills it. Comparing whole arguments in
 * /proc/<pid>/cmdline cannot make that mistake.
 */
function matching(tag) {
  const switchArg = Buffer.from('--socsuite-reaper=' + tag);
  const found = [];
  for (const entry of readdirSync('/proc')) {
    if (!/^\d+$/.test(entry)) continue;
    const pid = Number(entry);
    if (pid === process.pid) continue;
    try {
      const argv = readFileSync(`/proc/${entry}/cmdline`).toString().split('\0');
      if (argv.includes(switchArg.toString())) found.push(pid);
    } catch { /* gone between listing and reading */ }
  }
  return found;
}

/** Kill anything still carrying this run's marker, children first. Returns how many. */
export function reap(tag) {
  const pids = matching(tag);
  for (const pid of pids) {
    try { execFileSync('pkill', ['-KILL', '-P', String(pid)]); } catch { /* no children */ }
    try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
  }
  // The profile directory is how the sweep finds the tree, and leaving it behind is how this
  // box reached 261 /tmp/cdp-console-* directories and 34 MB free.
  let removed = false;
  try {
    rmSync(profileDir(tag), { recursive: true, force: true });
    removed = true;
  } catch { /* nothing to remove */ }
  if (pids.length || removed) {
    console.error(`browser_session: reaped ${pids.length} browser process(es) left by ${tag}` +
                  (removed ? '; removed its profile directory' : ''));
  }
  return pids.length;
}
