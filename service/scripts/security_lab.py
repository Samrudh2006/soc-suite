"""Self-breaking security lab.

Each scenario plants a known flaw, runs the guard, and shows that the guard is
what stops the attack: with the flaw in place the lab reports FLAW VISIBLE, and
once the flaw is removed the same attack is blocked again. It only ever runs
against a disposable local database.
"""
from __future__ import annotations

import argparse
import html
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

import psycopg
from psycopg.types.json import Jsonb

from soc_case import netguard
from soc_case.store import Cases

RESULTS = []


def record(scenario, step, guard, detail):
    RESULTS.append({'scenario': scenario, 'step': step, 'guard': guard, 'detail': detail})


def local(dsn):
    if '127.0.0.1' not in dsn:
        raise SystemExit('The lab only runs against a local database.')
    return dsn


class Lab:
    def __init__(self, owner, runtime):
        self.owner, self.runtime = local(owner), local(runtime)
        self.db = Cases(runtime)
        self.workspace_a, self.workspace_b = uuid4(), uuid4()
        self.user_a, self.user_b = uuid4(), uuid4()
        self.case_b = None

    def __enter__(self):
        self.db.pool.open()
        with psycopg.connect(self.owner) as conn:
            for workspace, user, name in ((self.workspace_a, self.user_a, 'Lab A'),
                                          (self.workspace_b, self.user_b, 'Lab B')):
                conn.execute('insert into soc.workspaces(id,name) values (%s,%s)', (workspace, f'Lab {name}'))
                conn.execute('insert into auth.users(id) values (%s)', (user,))
                conn.execute('insert into soc.members(workspace_id,user_id,name,role) values (%s,%s,%s,%s)',
                             (workspace, user, name, 'owner'))
        self.case_b = self.db.add(self.user_b, self.workspace_b, 'phishscope', 'a' * 40,
                                  'Lab case in B', {'verdict': 'benign', 'score': 1})['id']
        return self

    def __exit__(self, *exc):
        self.db.pool.close()
        with psycopg.connect(self.owner) as conn:
            conn.execute('drop policy if exists lab_open on soc.cases')
            conn.execute('drop policy if exists lab_open_ws on soc.workspaces')
            for workspace in (self.workspace_a, self.workspace_b):
                conn.execute('delete from soc.cases where workspace_id=%s', (workspace,))
                conn.execute('delete from soc.audit_chain where workspace_id=%s', (workspace,))
                conn.execute('delete from soc.audit_head where workspace_id=%s', (workspace,))
                conn.execute('delete from soc.idempotency where workspace_id=%s', (workspace,))
                conn.execute('delete from soc.members where workspace_id=%s', (workspace,))
                conn.execute('delete from soc.workspaces where id=%s', (workspace,))
            for user in (self.user_a, self.user_b):
                conn.execute('delete from auth.users where id=%s', (user,))

    def rls(self):
        scenario = 'Row-level isolation'
        blocked = self.db.queue(self.user_a, self.workspace_b, None) is None
        record(scenario, 'A reads B workspace with RLS on', 'held' if blocked else 'FAILED',
               'queue returned None' if blocked else 'A could read B')
        with psycopg.connect(self.owner) as conn:
            # A realistic regression: the tenant filter is dropped from the policies.
            conn.execute('create policy lab_open on soc.cases for select to soc_runtime using (true)')
            conn.execute('create policy lab_open_ws on soc.workspaces for select to soc_runtime using (true)')
        leaked = self.db.queue(self.user_a, self.workspace_b, None)
        record(scenario, 'same read with a permissive policy planted', 'FLAW VISIBLE' if leaked else 'held',
               'A read %d case(s) it must not see' % len(leaked[1]) if leaked else 'still blocked')
        with psycopg.connect(self.owner) as conn:
            conn.execute('drop policy lab_open on soc.cases')
            conn.execute('drop policy lab_open_ws on soc.workspaces')
        closed = self.db.queue(self.user_a, self.workspace_b, None) is None
        record(scenario, 'policy removed again', 'held' if closed else 'FAILED',
               'blocked again' if closed else 'still leaking')

    def audit(self):
        scenario = 'Hash-chained audit log'
        for status in ('in_review', 'closed'):
            case = self.db.detail(self.user_b, self.case_b)['case']
            self.db.update(self.user_b, self.case_b, type('C', (), {'revision': case['revision'],
                                                                    'status': status,
                                                                    'assignee_id': None})())
        clean = self.db.audit_verify(self.user_b, self.workspace_b)
        record(scenario, 'verify untouched chain', 'held' if clean['ok'] else 'FAILED',
               '%d entries verified' % clean['checked'])
        with psycopg.connect(self.owner) as conn:
            seq = conn.execute('select min(seq) from soc.audit_chain where workspace_id=%s',
                               (self.workspace_b,)).fetchone()[0]
            original = conn.execute('select payload::text from soc.audit_chain where workspace_id=%s and seq=%s',
                                    (self.workspace_b, seq)).fetchone()[0]
            if isinstance(original, bytes):
                original = original.decode()
            conn.execute("update soc.audit_chain set payload = payload || '{\"planted\": true}'::jsonb "
                         "where workspace_id=%s and seq=%s", (self.workspace_b, seq))
        tampered = self.db.audit_verify(self.user_b, self.workspace_b)
        record(scenario, 'verify after tampering with an entry', 'FLAW VISIBLE' if not tampered['ok'] else 'FAILED',
               'break reported at entry %s: %s' % (tampered['first_bad_seq'],
                   tampered['reason'].decode() if isinstance(tampered['reason'], bytes) else tampered['reason'])
               if not tampered['ok'] else 'tampering was not detected')
        with psycopg.connect(self.owner) as conn:
            conn.execute('update soc.audit_chain set payload=%s::jsonb where workspace_id=%s and seq=%s',
                         (original, self.workspace_b, seq))
        restored = self.db.audit_verify(self.user_b, self.workspace_b)
        record(scenario, 'entry restored', 'held' if restored['ok'] else 'FAILED',
               'chain verifies again' if restored['ok'] else 'chain still broken')

    def idempotency(self):
        scenario = 'Idempotent writes'
        key = 'lab-key-0001'
        path, digest = '/api/workspaces/lab/cases/phishscope', 'digest-of-one-upload'
        first = self.db.idem(self.workspace_a, key, self.user_a, 'POST', path, digest)
        created = self.db.add(self.user_a, self.workspace_a, 'phishscope', 'a' * 40,
                              'Lab idempotent case', {'verdict': 'benign', 'score': 1})
        self.db.idem_finish(self.workspace_a, key, 201, {'id': str(created['id'])})
        replay = self.db.idem(self.workspace_a, key, self.user_a, 'POST', path, digest)
        with psycopg.connect(self.owner) as conn:
            rows = conn.execute('select count(*) from soc.cases where workspace_id=%s', (self.workspace_a,)).fetchone()[0]
        record(scenario, 'same request twice with one key', 'held' if replay['state'] == 'replay' and rows == 1 else 'FAILED',
               'second call replayed the first response, %d case row' % rows)
        with psycopg.connect(self.owner) as conn:
            conn.execute('delete from soc.idempotency where workspace_id=%s', (self.workspace_a,))
        no_key = self.db.idem(self.workspace_a, key, self.user_a, 'POST', path, digest)
        self.db.add(self.user_a, self.workspace_a, 'phishscope', 'a' * 40,
                    'Lab duplicate case', {'verdict': 'benign', 'score': 1})
        with psycopg.connect(self.owner) as conn:
            rows = conn.execute('select count(*) from soc.cases where workspace_id=%s', (self.workspace_a,)).fetchone()[0]
        record(scenario, 'stored key removed between the two calls', 'FLAW VISIBLE' if no_key['state'] == 'new' and rows == 2 else 'held',
               'the retry created a second case (%d rows)' % rows if rows == 2 else 'still one row')

    def ssrf(self):
        scenario = 'SSRF guard'
        for address, label in (('127.0.0.1', 'loopback'), ('10.0.0.5', 'private'),
                               ('169.254.169.254', 'link-local metadata'), ('::1', 'IPv6 loopback')):
            try:
                netguard.validate('http://inside.example.test/', resolver=lambda h, p, a=address: (a,))
                record(scenario, f'{label} target', 'FAILED', 'the guard allowed it')
            except netguard.Blocked as exc:
                record(scenario, f'{label} target', 'held', str(exc))
        original = netguard._forbidden
        netguard._forbidden = lambda address: None
        try:
            allowed = netguard.validate('http://inside.example.test/', resolver=lambda h, p: ('169.254.169.254',))
            record(scenario, 'same metadata target with the address check disabled',
                   'FLAW VISIBLE' if allowed else 'held', 'guard allowed %s' % (allowed.addresses,))
        except netguard.Blocked as exc:
            record(scenario, 'same metadata target with the address check disabled', 'held', str(exc))
        finally:
            netguard._forbidden = original
        try:
            netguard.validate('http://inside.example.test/', resolver=lambda h, p: ('169.254.169.254',))
            record(scenario, 'check restored', 'FAILED', 'still allowed')
        except netguard.Blocked as exc:
            record(scenario, 'check restored', 'held', str(exc))


def render(results, target):
    rows = ''.join(
        f"<tr class='{r['guard'].lower().replace(' ', '-')}'><td>{html.escape(r['scenario'])}</td>"
        f"<td>{html.escape(r['step'])}</td><td>{html.escape(r['guard'])}</td>"
        f"<td>{html.escape(r['detail'])}</td></tr>" for r in results)
    document = f"""<!doctype html><html><head><meta charset="utf-8"><title>Security lab</title>
<style>
body{{background:#0b1116;color:#dfe7ee;font:14px/1.5 ui-monospace,SFMono-Regular,monospace;margin:0;padding:24px}}
h1{{font:600 20px/1.3 system-ui,sans-serif;margin:0 0 4px}}p.lead{{color:#8ea3b5;margin:0 0 18px}}
table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #1e2a35;vertical-align:top}}
th{{color:#8ea3b5;font-weight:600}}.held td:nth-child(3){{color:#5fd0a0}}.flaw-visible td:nth-child(3){{color:#ff8a7a;font-weight:600}}
.failed td:nth-child(3){{color:#ffd166;font-weight:600}}code{{color:#9fe6ff}}
</style></head><body><h1>Security lab: guards vs planted flaws</h1>
<p class="lead">Each scenario plants a known flaw, runs the same attack, and shows the guard holding before and after.
<span style="color:#ff8a7a">FLAW VISIBLE</span> means the attack succeeded only because the flaw was planted.</p>
<table><thead><tr><th>Scenario</th><th>Step</th><th>Result</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""
    Path(target).write_text(document)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--html', default='/tmp/security-lab.html')
    parser.add_argument('--json', default='')
    args = parser.parse_args()
    owner, runtime = os.environ['SOC_TEST_OWNER_DSN'], os.environ['SOC_TEST_RUNTIME_DSN']
    with Lab(owner, runtime) as lab:
        lab.rls()
        lab.audit()
        lab.idempotency()
        lab.ssrf()
    for row in RESULTS:
        print(f"{row['guard']:<13} {row['scenario']:<26} {row['step']:<52} {row['detail']}")
    held = sum(1 for r in RESULTS if r['guard'] == 'held')
    print(f"\n{held} guard checks held, "
          f"{sum(1 for r in RESULTS if r['guard'] == 'FLAW VISIBLE')} flaws were visible only while planted, "
          f"{sum(1 for r in RESULTS if r['guard'] == 'FAILED')} failures")
    render(RESULTS, args.html)
    if args.json:
        Path(args.json).write_text(json.dumps(RESULTS, indent=2))
    return 0 if all(r['guard'] != 'FAILED' for r in RESULTS) else 1


if __name__ == '__main__':
    sys.exit(main())
