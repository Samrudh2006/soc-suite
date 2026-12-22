"""Warm-loop query benchmark over cases built from the three public fixtures.

Two datasets are measured:
  * 150 cases written through the normal insert path, so the database builds
    every search row from the analyzer report.
  * a larger table (default 1,500 cases across 10 workspaces) whose extra cases
    are copies of the same reports, with their search rows copied set-wise from
    the three originals. Query latency is what this measures, not ingest.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import statistics
import time
from uuid import uuid4

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.types.json import Jsonb

from soc_case.engine import SCANNERS, run_scan
from soc_case.query import FIELDS, parse_query, search_sql
from soc_case.store import Cases

QUERIES = (
    ('phrase', 'tool:phishscope AND text:"no SPF result"'),
    ('wildcard_boolean', 'tool:beaconhunter AND domain:*.sea AND NOT tool:loghawk'),
    ('by_rule', 'tool:loghawk AND kind:alert | stats count by rule'),
    ('by_host', 'tool:beaconhunter AND domain:*.sea | stats count by host'),
    ('by_technique', 'kind:alert AND technique:T1110* | stats count by technique'),
)
SMALL = 150
RUNS = 30
BIG_WORKSPACES = int(os.environ.get('SOC_BENCH_WORKSPACES', '10'))


def local_dsn(env):
    dsn = os.environ[env]
    options = conninfo_to_dict(dsn)
    if options.get('host') != '127.0.0.1' or options.get('hostaddr', '127.0.0.1') != '127.0.0.1':
        raise SystemExit(f'{env} must point to a disposable local database on 127.0.0.1')
    return dsn


def reports_for_benchmark():
    fixtures = {'phishscope': 'PHISHSCOPE_PUBLIC_FIXTURE', 'loghawk': 'LOGHAWK_PUBLIC_FIXTURE',
                'beaconhunter': 'BEACONHUNTER_PUBLIC_FIXTURE'}
    popular = str(Path(os.environ['SOC_BEACON_POPULAR_PATH']).resolve())
    cache = Path('/tmp/soc-benchmark-reports.json')
    if cache.exists():
        return json.loads(cache.read_text())
    reports = {t: run_scan(t, Path(os.environ[name]).read_bytes(), 'auto', popular) for t, name in fixtures.items()}
    cache.write_text(json.dumps(reports))
    return reports


def clear_stale(conn):
    for stale in conn.execute("select id from soc.workspaces where name like 'Local benchmark%'").fetchall():
        conn.execute('delete from soc.cases where workspace_id=%s', stale)
        conn.execute('delete from soc.members where workspace_id=%s', stale)
        conn.execute('delete from soc.workspaces where id=%s', stale)


def seed(conn, reports, workspace, user, cases, template=False):
    conn.execute("insert into soc.workspaces(id,name) values (%s,'Local benchmark')", (workspace,))
    conn.execute('insert into auth.users(id) values (%s)', (user,))
    conn.execute("insert into soc.members values (%s,%s,'Benchmark analyst')", (workspace, user))
    conn.execute("select set_config('soc.actor_id',%s,true)", (str(user),))
    tools = list(reports)
    titles = (lambda t, i: f'Template {t}' if template else f'{SCANNERS[t].label} fixture {i + 1}')
    with conn.cursor() as cur:
        cur.executemany('''insert into soc.cases(workspace_id,created_by,assignee_id,status,tool,
            engine_revision,title,findings) values (%s,%s,%s,%s,%s,%s,%s,%s)''', (
            (workspace, user, user if i % 3 == 0 else None, 'in_review' if i % 3 == 0 else 'open', t,
             SCANNERS[t].revision, titles(t, i), Jsonb(reports[t]))
            for i in range(cases) for t in (tools[i % len(tools)],)))


def expand(conn, reports, workspace, user, cases):
    """Copy one template case per tool into `cases` extra rows, rows copied set-wise."""
    tools = list(reports)
    with conn.cursor() as cur:
        cur.executemany('''insert into soc.cases(workspace_id,created_by,status,tool,engine_revision,title,findings)
            values (%s,%s,'open',%s,%s,%s,%s)''', (
            (workspace, user, t, SCANNERS[t].revision, f'{SCANNERS[t].label} copy {i + 1}', Jsonb(reports[t]))
            for i in range(cases) for t in (tools[i % len(tools)],)))
    conn.execute('''insert into soc.query_rows(workspace_id,case_id,ordinal,kind,document,omitted)
        select c.workspace_id,c.id,r.ordinal,r.kind,r.document,r.omitted
        from soc.cases c
        join soc.cases t on t.workspace_id=c.workspace_id and t.tool=c.tool and t.title like 'Template %%'
        join soc.query_rows r on r.case_id=t.id
        where c.workspace_id=%s and c.title not like 'Template %%' ''', (workspace,))


def measure(db, runtime, user, workspace):
    output = []
    with psycopg.connect(runtime) as conn:
        conn.execute("select set_config('soc.actor_id',%s,false)", (str(user),))
        for name, text in QUERIES:
            query = parse_query(text)
            statement, parameters = search_sql(workspace, query)
            server = [conn.execute('explain (analyze,format json) ' + statement.as_string(), parameters)
                      .fetchone()[0][0]['Execution Time'] for _ in range(5)]
            for _ in range(3):
                assert db.search(user, workspace, query)['matched_rows'] > 0
            times = []
            for _ in range(RUNS):
                start = time.perf_counter_ns()
                result = db.search(user, workspace, query)
                times.append((time.perf_counter_ns() - start) / 1e6)
            output.append({'name': name, 'query': text, 'matched_rows': result['matched_rows'],
                           'matched_cases': result['matched_cases'], 'groups': result.get('group_count'),
                           'min_ms': round(min(times), 2), 'median_ms': round(statistics.median(times), 2),
                           'p95_ms': round(sorted(times)[math.ceil(.95 * RUNS) - 1], 2),
                           'server_min_ms': round(min(server), 1), 'server_median_ms': round(statistics.median(server), 1)})
    return output


def main():
    owner, runtime = local_dsn('SOC_TEST_OWNER_DSN'), local_dsn('SOC_TEST_RUNTIME_DSN')
    reports = reports_for_benchmark()
    db = Cases(runtime)
    try:
        with psycopg.connect(owner) as conn:
            version = conn.execute('show server_version').fetchone()[0]
            if isinstance(version, bytes):
                version = version.decode('ascii')
            clear_stale(conn)
            user, workspace = uuid4(), uuid4()
            seed(conn, reports, workspace, user, SMALL)
            small_rows, omitted = conn.execute(
                'select count(*),sum(omitted) from soc.query_rows where workspace_id=%s', (workspace,)).fetchone()
            used = {r[0].decode() if isinstance(r[0], bytes) else r[0] for r in conn.execute('''
                select distinct key from soc.query_rows r cross join lateral jsonb_each(document) j(key,value)
                where r.workspace_id=%s and jsonb_array_length(value)>0''', (workspace,)).fetchall()}
            used |= {'case', 'title', 'tool', 'status', 'assignee', 'kind'}
            conn.commit()
            db.pool.open()
            small = measure(db, runtime, user, workspace)

            # Larger table: ten workspaces of 150 cases, one of them measured.
            big_user, big_workspace = uuid4(), uuid4()
            started = time.perf_counter()
            seed(conn, reports, big_workspace, big_user, 3, template=True)
            conn.execute('alter table soc.cases disable trigger query_index_after_insert')
            try:
                expand(conn, reports, big_workspace, big_user, SMALL - 3)
                extra = []
                for _ in range(BIG_WORKSPACES - 1):
                    other_user, other = uuid4(), uuid4()
                    conn.execute("insert into soc.workspaces(id,name) values (%s,'Local benchmark')", (other,))
                    conn.execute('insert into auth.users(id) values (%s)', (other_user,))
                    conn.execute("insert into soc.members values (%s,%s,'Benchmark analyst')", (other, other_user))
                    conn.execute("select set_config('soc.actor_id',%s,true)", (str(other_user),))
                    conn.execute('''insert into soc.cases(workspace_id,created_by,status,tool,engine_revision,title,findings)
                        select %s,%s,'open',tool,engine_revision,title,findings from soc.cases
                        where workspace_id=%s''', (other, other_user, big_workspace))
                    conn.execute('''insert into soc.query_rows(workspace_id,case_id,ordinal,kind,document,omitted)
                        select %s,c.id,q.ordinal,q.kind,q.document,q.omitted from soc.cases c
                        join soc.cases t on t.workspace_id=%s and t.tool=c.tool and t.title like 'Template %%'
                        join soc.query_rows q on q.case_id=t.id
                        where c.workspace_id=%s and c.title not like 'Template %%' ''', (other, big_workspace, other))
                    extra.append(other)
            finally:
                conn.execute('alter table soc.cases enable trigger query_index_after_insert')
            big_rows, big_omitted = conn.execute('select count(*),sum(omitted) from soc.query_rows').fetchone()
            conn.execute('analyze soc.cases')
            conn.execute('analyze soc.query_rows')
            conn.commit()
            build_seconds = round(time.perf_counter() - started, 1)
            large = measure(db, runtime, big_user, big_workspace)
        print(json.dumps({
            'environment': f'Local PostgreSQL {version}; warm pooled application-to-DB calls; no HTTP, auth or remote network',
            'timing': ('min/median/p95 are application wall time on a shared 1-vCPU sandbox; '
                       'server_* is PostgreSQL Execution Time from EXPLAIN ANALYZE'),
            'iterations_per_query': RUNS,
            'supported_fields': len(FIELDS),
            'small': {'workload': '150 cases, each search row built by the insert trigger from a real analyzer report',
                      'cases': SMALL, 'indexed_rows': small_rows, 'omitted_rows': omitted,
                      'populated_fields': sorted(used & FIELDS), 'queries': small},
            'large': {'workload': (f'{BIG_WORKSPACES} workspaces x 150 cases; the measured workspace holds 150 cases, '
                                   'the rest are copies of the same reports with copied search rows'),
                      'cases': BIG_WORKSPACES * SMALL, 'indexed_rows': big_rows, 'omitted_rows': big_omitted,
                      'build_seconds': build_seconds, 'queries': large},
        }, indent=2))
    finally:
        db.pool.close()
        with psycopg.connect(owner) as conn:
            clear_stale(conn)


if __name__ == '__main__':
    main()
