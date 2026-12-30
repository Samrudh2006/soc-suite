/* Assert that the harness can still reach all three of its states.
 *
 * Runs the three fixtures through harness.mjs and fails unless it gets PASS,
 * FAIL and COULD NOT READ, one from each. A harness that can only say PASS or
 * FAIL has lost the ability to say "I could not read this page", which is the
 * state that keeps FAIL honest.
 *
 * Usage: node selftest/assert_states.mjs [path-to-harness.mjs]
 *
 * The fixture server is torn down in a finally block, on an ephemeral port, and
 * its exit is awaited with a SIGKILL fallback: a CI job that leaks a listener
 * fails the next run for a reason unrelated to the thing it tests.
 */
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import net from 'node:net';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const harness = process.argv[2] || path.join(here, '..', 'harness.mjs');

const freePort = () => new Promise((resolve, reject) => {
  const srv = net.createServer();
  srv.once('error', reject);
  srv.listen(0, '127.0.0.1', () => {
    const { port } = srv.address();
    srv.close(() => resolve(port));
  });
});

const waitForPort = async (port, deadlineMs = 5000) => {
  const until = Date.now() + deadlineMs;
  while (Date.now() < until) {
    const ok = await new Promise((resolve) => {
      const sock = net.connect({ port, host: '127.0.0.1' });
      sock.once('connect', () => { sock.destroy(); resolve(true); });
      sock.once('error', () => { sock.destroy(); resolve(false); });
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
};

const stopServer = async (proc) => {
  if (!proc || proc.exitCode !== null) return;
  proc.kill('SIGTERM');
  const exited = await Promise.race([
    new Promise((r) => proc.once('exit', () => r(true))),
    new Promise((r) => setTimeout(() => r(false), 3000)),
  ]);
  if (!exited) {
    proc.kill('SIGKILL');
    await new Promise((r) => proc.once('exit', r));
  }
};

let server;
let exitCode = 0;
try {
  const port = await freePort();
  server = spawn('python3', ['-m', 'http.server', String(port), '--directory', here], { stdio: 'ignore' });
  if (!(await waitForPort(port))) throw new Error(`fixture server did not come up on port ${port}`);

  const spec = JSON.stringify([
    [`http://127.0.0.1:${port}/pass.html`, 'use now', 3000],
    [`http://127.0.0.1:${port}/fail.html`, 'use now', 3000],
    [`http://127.0.0.1:${port}/unreadable.html`, 'use now', 3000],
  ]);

  const run = spawnSync('node', [harness, spec], {
    encoding: 'utf8',
    env: { ...process.env, SWEEP_DEADLINE_MS: '5000' },
    timeout: 120000,
  });

  /* A timeout or a spawn failure leaves status null and says why in .error;
   * reporting "exited null" at 3am tells nobody anything. */
  if (run.error) {
    console.error('could not run the harness:', run.error.message);
    exitCode = 1;
  } else if (run.status !== 0) {
    console.error('harness exited', run.status, (run.stderr || '').slice(0, 400));
    exitCode = 1;
  } else {
    let rows = null;
    try {
      rows = JSON.parse(run.stdout);
    } catch (e) {
      console.error('harness output was not JSON:', (run.stdout || '').slice(0, 300));
      exitCode = 1;
    }
    if (rows) {
      const want = [
        ['pass.html', /^PASS/],
        ['fail.html', /^FAIL/],
        ['unreadable.html', /^COULD NOT READ/],
      ];
      let bad = 0;
      for (const [file, re] of want) {
        const row = rows.find((r) => (r.name || '').endsWith('/' + file));
        const verdict = (row && row.cta && row.cta.verdict) || '(no verdict - fixture did not run)';
        const ok = re.test(verdict);
        if (!ok) bad++;
        console.log(`${ok ? 'ok  ' : 'FAIL'} ${file.padEnd(16)} ${verdict}`);
      }
      if (bad) {
        console.error(`\n${bad} fixture(s) did not land on the expected state - the harness has collapsed a state`);
        exitCode = 1;
      } else {
        console.log('\nall three states reachable');
      }
    }
  }
} catch (e) {
  console.error('self-test could not run:', e.message);
  exitCode = 1;
} finally {
  await stopServer(server);
}

process.exit(exitCode);
