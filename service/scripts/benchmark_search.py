"""Warm-loop local query benchmark over 150 cases derived from 3 public fixtures."""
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
N = 150
RUNS = 30


def local_dsn(env):
    dsn = os.environ[env]
    options = conninfo_to_dict(dsn)
    if options.get('host') != '127.0.0.1' or options.get('hostaddr','127.0.0.1') != '127.0.0.1':
        raise SystemExit(f'{env} must point to a disposable local database on 127.0.0.1')
    return dsn


def main():
    owner, runtime = local_dsn('SOC_TEST_OWNER_DSN'), local_dsn('SOC_TEST_RUNTIME_DSN')
    fixtures = {'phishscope':'PHISHSCOPE_PUBLIC_FIXTURE','loghawk':'LOGHAWK_PUBLIC_FIXTURE',
                'beaconhunter':'BEACONHUNTER_PUBLIC_FIXTURE'}
    popular = str(Path(os.environ['SOC_BEACON_POPULAR_PATH']).resolve())
    cache = Path('/tmp/soc-benchmark-reports.json')
    if cache.exists():
        reports = json.loads(cache.read_text())
    else:
        reports = {t: run_scan(t,Path(os.environ[name]).read_bytes(),'auto',popular) for t,name in fixtures.items()}
        cache.write_text(json.dumps(reports))
    uid, workspace = uuid4(), uuid4()
    db = Cases(runtime)
    try:
        with psycopg.connect(owner) as conn:
            for stale in conn.execute("select id from soc.workspaces where name='Local benchmark'").fetchall():
                conn.execute('delete from soc.cases where workspace_id=%s', stale)
                conn.execute('delete from soc.members where workspace_id=%s', stale)
                conn.execute('delete from soc.workspaces where id=%s', stale)
            version = conn.execute('show server_version').fetchone()[0]
            if isinstance(version, bytes):
                version = version.decode('ascii')
            conn.execute('insert into soc.workspaces(id,name) values (%s,%s)', (workspace,'Local benchmark'))
            conn.execute('insert into auth.users(id) values (%s)', (uid,))
            conn.execute('insert into soc.members values (%s,%s,%s)', (workspace,uid,'Benchmark analyst'))
            conn.execute("select set_config('soc.actor_id',%s,true)",(str(uid),))
            tools = list(fixtures)
            with conn.cursor() as cur:
                cur.executemany('''insert into soc.cases(workspace_id,created_by,assignee_id,status,tool,
                    engine_revision,title,findings) values (%s,%s,%s,%s,%s,%s,%s,%s)''', (
                    (workspace,uid,uid if i%3 == 0 else None,'in_review' if i%3 == 0 else 'open',t,
                     SCANNERS[t].revision,f'{SCANNERS[t].label} fixture {i+1}',Jsonb(reports[t]))
                    for i in range(N) for t in (tools[i % len(tools)],)))
            projected, omitted = conn.execute('select count(*),sum(omitted) from soc.query_rows where workspace_id=%s', (workspace,)).fetchone()
            used = {record[0].decode('ascii') if isinstance(record[0],bytes) else record[0]
                    for record in conn.execute('''select distinct key from soc.query_rows r
                cross join lateral jsonb_each(document) j(key,value)
                where r.workspace_id=%s and jsonb_array_length(value)>0''', (workspace,)).fetchall()}
        used |= {'case','title','tool','status','assignee','kind'}
        db.pool.open()
        measurements = []
        for name, text in QUERIES:
            query = parse_query(text)
            for _ in range(3):
                output = db.search(uid, workspace, query)
                assert output and output['matched_rows'] > 0
            times, server = [], []
            statement, parameters = search_sql(workspace, query)
            with psycopg.connect(runtime) as conn:
                conn.execute("select set_config('soc.actor_id',%s,false)", (str(uid),))
                for _ in range(5):
                    plan = conn.execute('explain (analyze,format json) ' + statement.as_string(), parameters).fetchone()
                    server.append(plan[0][0]['Execution Time'])
            for _ in range(RUNS):
                start = time.perf_counter_ns()
                output = db.search(uid, workspace, query)
                times.append((time.perf_counter_ns()-start)/1e6)
            measurements.append({'name':name,'query':text,'matched_rows':output['matched_rows'],
                'matched_cases':output['matched_cases'],'groups':output.get('group_count'),
                'min_ms':round(min(times),2),'median_ms':round(statistics.median(times),2),'p95_ms':round(sorted(times)[math.ceil(.95*RUNS)-1],2),
                'server_min_ms':round(min(server),1),'server_median_ms':round(statistics.median(server),1)})
        print(json.dumps({'environment':f'Local PostgreSQL {version}; warm pooled application-to-DB calls; no HTTP, auth or remote network',
             'workload':'50 copies per public analyzer report, 3 unique input files; not a diverse or worst-case dataset',
             'timing':'min_ms/median_ms/p95_ms are application wall time on a shared 1-vCPU sandbox; server_* is PostgreSQL Execution Time from EXPLAIN ANALYZE',
             'cases':N,'indexed_rows':projected,'omitted_rows':omitted,'iterations_per_query':RUNS,
             'supported_fields':len(FIELDS),'populated_fields':sorted(used & FIELDS),
             'queries':measurements}, indent=2))
    finally:
        db.pool.close()
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id=%s', (workspace,))
            conn.execute('delete from soc.members where workspace_id=%s', (workspace,))
            conn.execute('delete from soc.workspaces where id=%s', (workspace,))
            conn.execute('delete from auth.users where id=%s', (uid,))


if __name__ == '__main__':
    main()
