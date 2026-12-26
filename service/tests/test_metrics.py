"""Workflow metrics: derived from the audit chain, and withheld when n is too small.

Two things are under test here. First, that each figure is reconstructed from the chain
rather than read from a counter: the tests rewrite happened_at on the chain rows and then
check the arithmetic, so an implementation that counted something else would disagree.
Second, that a sample too small to mean anything is withheld and its size stated, rather
than printed as a confident median.

happened_at is not part of an entry's hash (the hash covers the previous hash, the
workspace, the position, the action and the payload), which is what lets these tests move
a case in time without breaking the chain they are testing.
"""
import json
import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app

ORIGIN = 'https://service.example.test'
REVISION = 'c' * 40
CLOSE = ('Source address is a known scanner and no authentication succeeded, '
         'so nothing on the host was compromised.')
REOPEN = 'The same source authenticated successfully two hours later, so the case is open again.'


def loghawk_report(alert_id):
    return {'alerts': [{'alert_id': alert_id, 'rule_id': 'LH-AUTH-001',
                        'title': 'repeated SSH authentication failures', 'severity': 'high',
                        'priority': 'P2', 'risk': 70, 'count': 9}],
            'incidents': [], 'stats': {'alerts': 1, 'incidents': 0, 'events': 120},
            'meta': {'engine': 'loghawk'}}


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    mine, outsider = uuid4(), uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Metrics A') returning id").fetchone()
        other, = conn.execute("insert into soc.workspaces(name) values ('Metrics B') returning id").fetchone()
        for user, workspace, name in [(mine, wid, 'QA Metrics'), (outsider, other, 'QA Elsewhere')]:
            conn.execute('insert into auth.users(id) values (%s)', (user,))
            conn.execute('insert into soc.members values (%s,%s,%s)', (workspace, user, name))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', ORIGIN)
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    app = create_app()
    tokens = {'qa-metrics': mine, 'qa-outsider': outsider}

    async def auth(request):
        if request.url.path == '/auth/v1/token':
            return httpx.Response(200, json={'access_token': 'qa-metrics', 'expires_in': 3600,
                                             'user': {'id': str(mine)}})
        token = request.headers.get('authorization', '').removeprefix('Bearer ')
        return (httpx.Response(200, json={'id': str(tokens[token])}) if token in tokens
                else httpx.Response(401))

    client = TestClient(app, base_url=ORIGIN)
    client.__enter__()
    app.state.auth._transport = httpx.MockTransport(auth)
    client.headers['Authorization'] = 'Bearer qa-metrics'
    try:
        yield client, wid, other, mine, owner, runtime
    finally:
        client.__exit__(None, None, None)
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.ingest_receipts where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.ingest_tokens where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.cases where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.members where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.workspaces where id in (%s,%s)', (wid, other))
            conn.execute('delete from auth.users where id in (%s,%s)', (mine, outsider))


def mint(client, wid):
    made = client.post(f'/api/workspaces/{wid}/ingest-tokens', headers={'Origin': ORIGIN},
                       json={'label': 'loghawk on the sensor host'})
    assert made.status_code == 201, made.text
    return made.json()['token']


def open_case(client, token, alert_id):
    body = {'engine': 'loghawk', 'alert_id': alert_id, 'revision': REVISION,
            'report': loghawk_report(alert_id)}
    posted = client.post('/api/ingest', headers={'Authorization': f'Bearer {token}'},
                         content=json.dumps(body).encode())
    assert posted.status_code == 201, posted.text
    return posted.json()['case_id']


def revision(client, case_id):
    return client.get(f'/api/cases/{case_id}').json()['case']['revision']


def first_action(client, case_id):
    changed = client.patch(f'/api/cases/{case_id}', headers={'Origin': ORIGIN},
                           json={'revision': revision(client, case_id), 'status': 'in_review'})
    assert changed.status_code == 200, changed.text


def close_case(client, case_id):
    changed = client.patch(f'/api/cases/{case_id}', headers={'Origin': ORIGIN},
                           json={'revision': revision(client, case_id), 'status': 'closed',
                                 'disposition': 'true_positive', 'close_reason': CLOSE})
    assert changed.status_code == 200, changed.text


def reopen_case(client, case_id):
    changed = client.patch(f'/api/cases/{case_id}', headers={'Origin': ORIGIN},
                           json={'revision': revision(client, case_id), 'status': 'open',
                                 'reopen_reason': REOPEN})
    assert changed.status_code == 200, changed.text


def move_in_time(owner, wid, case_id, created, acted=None, closed=None):
    """Rewrite when the chain says the case opened, was first worked, and closed."""
    with psycopg.connect(owner) as conn:
        conn.execute("""update soc.audit_chain set happened_at=%s
                         where workspace_id=%s and action='case.created' and payload->>'case'=%s""",
                     (created, wid, str(case_id)))
        if acted is not None:
            conn.execute("""update soc.audit_chain set happened_at=%s
                             where workspace_id=%s and action='case.updated' and payload->>'case'=%s
                               and payload->>'status_from'='open' and payload->>'status_to'='in_review'""",
                         (acted, wid, str(case_id)))
        if closed is not None:
            conn.execute("""update soc.audit_chain set happened_at=%s
                             where workspace_id=%s and action='case.closed' and payload->>'case'=%s""",
                         (closed, wid, str(case_id)))


def metrics(client, wid):
    answer = client.get(f'/api/workspaces/{wid}/metrics')
    assert answer.status_code == 200, answer.text
    return answer.json()


def test_a_workspace_with_no_cases_measures_nothing(system):
    client, wid, *_ = system
    data = metrics(client, wid)
    assert data['cases'] == {'total': 0, 'open': 0, 'closed': 0, 'ingested': 0, 'uploaded': 0}
    assert data['sample_rule'] == {'median_min_n': 5, 'rate_min_n': 10}
    for name in ('mtta', 'time_to_close', 'queue_age', 'reopened'):
        assert data[name]['state'] == 'none', name
    assert data['mtta']['median_seconds'] is None
    assert data['time_to_close']['median_seconds'] is None
    assert data['queue_age']['median_seconds'] is None
    assert data['reopened']['rate'] is None


def test_a_median_over_four_cases_is_withheld(system):
    client, wid, _other, _mine, owner, _runtime = system
    token = mint(client, wid)
    cases = [open_case(client, token, f'LH-small-{index}') for index in range(4)]
    for case_id in cases[:3]:
        first_action(client, case_id)
    for case_id in cases[:2]:
        close_case(client, case_id)

    base = datetime.now(timezone.utc) - timedelta(days=1)
    for index, case_id in enumerate(cases):
        move_in_time(owner, wid, case_id, base,
                     acted=base + timedelta(seconds=60 * (index + 1)) if index < 3 else None,
                     closed=base + timedelta(seconds=600) if index < 2 else None)

    data = metrics(client, wid)
    assert data['cases']['ingested'] == 4 and data['cases']['uploaded'] == 0
    assert data['mtta']['state'] == 'small_sample'
    assert data['mtta']['n'] == 4 and data['mtta']['answered'] == 3
    assert data['mtta']['median_seconds'] is None, 'a median over three cases is not a measurement'
    assert data['time_to_close']['state'] == 'small_sample'
    assert data['time_to_close']['n'] == 2 and data['time_to_close']['median_seconds'] is None
    assert data['queue_age']['state'] == 'small_sample'
    assert data['queue_age']['n'] == 2 and data['queue_age']['median_seconds'] is None
    assert data['queue_age']['oldest_seconds'] >= 86000
    assert data['reopened']['state'] == 'small_sample'
    assert data['reopened']['closed'] == 2 and data['reopened']['rate'] is None


def test_the_medians_are_the_times_the_chain_records(system):
    client, wid, _other, _mine, owner, _runtime = system
    token = mint(client, wid)
    cases = [open_case(client, token, f'LH-exact-{index}') for index in range(6)]
    for case_id in cases:
        first_action(client, case_id)
    for case_id in cases[:5]:
        close_case(client, case_id)

    base = datetime.now(timezone.utc) - timedelta(days=1)
    actions = [60, 120, 180, 240, 300, 360]
    closes = [600, 900, 1200, 1500, 1800]
    for index, case_id in enumerate(cases):
        move_in_time(owner, wid, case_id, base,
                     acted=base + timedelta(seconds=actions[index]),
                     closed=base + timedelta(seconds=closes[index]) if index < 5 else None)

    data = metrics(client, wid)
    assert data['mtta']['state'] == 'ok'
    assert data['mtta']['answered'] == 6 and data['mtta']['n'] == 6
    assert data['mtta']['median_seconds'] == 210, 'median of 60,120,180,240,300,360 is 210'
    assert data['time_to_close']['state'] == 'ok'
    assert data['time_to_close']['n'] == 5
    assert data['time_to_close']['median_seconds'] == 1200, 'median of 600,900,1200,1500,1800 is 1200'
    assert data['queue_age']['n'] == 1 and data['queue_age']['state'] == 'small_sample'
    assert 86000 <= data['queue_age']['oldest_seconds'] <= 86800

    # The same numbers read from the function directly, with no page in between.
    with psycopg.connect(_runtime) as conn:
        conn.execute("select set_config('soc.actor_id', %s, false)", (str(_mine),))
        direct, = conn.execute('select soc.workflow_metrics(%s)', (wid,)).fetchone()
    for name in ('mtta', 'time_to_close', 'queue_age', 'reopened'):
        assert direct[name] == data[name], name


def test_the_reopen_rate_needs_ten_closes(system):
    client, wid, _other, _mine, owner, _runtime = system
    token = mint(client, wid)
    cases = [open_case(client, token, f'LH-reopen-{index}') for index in range(10)]
    for case_id in cases:
        close_case(client, case_id)
    for case_id in cases[:3]:
        reopen_case(client, case_id)

    data = metrics(client, wid)
    assert data['reopened']['state'] == 'ok'
    assert data['reopened']['closed'] == 10 and data['reopened']['reopened'] == 3
    assert data['reopened']['rate'] == 0.3
    assert data['queue_age']['n'] == 3, 'a reopened case is open again'

    # One fewer close, and the rate goes back to being withheld.
    with psycopg.connect(owner) as conn:
        conn.execute('delete from soc.cases where id=%s', (cases[-1],))
    data = metrics(client, wid)
    assert data['reopened']['closed'] == 9
    assert data['reopened']['state'] == 'small_sample' and data['reopened']['rate'] is None


def test_a_playbook_step_counts_as_the_first_action(system):
    client, wid, _other, _mine, owner, _runtime = system
    token = mint(client, wid)
    case_id = open_case(client, token, 'LH-step-1')
    steps = [{'id': 'volume', 'required': True}, {'id': 'verdict', 'required': True},
             {'id': 'response', 'required': True}]
    worked = datetime.now(timezone.utc) - timedelta(hours=2)
    with psycopg.connect(owner) as conn:
        run, = conn.execute("""insert into soc.playbook_runs(workspace_id, case_id, playbook_id,
                                                              playbook_version, steps, started_by)
                               values (%s,%s,'brute-force-triage',1,%s,%s) returning id""",
                            (wid, case_id, json.dumps(steps), str(_mine))).fetchone()
        # A step earlier than the run's own start, so the earliest entry for this case
        # is the step: only the run-to-case join can find it, since a step entry carries
        # the run id and no case id.
        conn.execute("""insert into soc.playbook_steps(run_id, step_id, actor_id, outcome, note,
                                                       evidence, happened_at)
                        values (%s,'volume',%s,'done',
                                'The same address made nine attempts against two accounts.',
                                '{}'::jsonb,%s)""", (run, str(_mine), worked))
        # The chain stamps an entry when it is appended, not when the step happened, so the
        # entry is moved back to the moment of the work it records.
        conn.execute("""update soc.audit_chain set happened_at=%s
                         where workspace_id=%s and action='playbook.step' and payload->>'run'=%s""",
                     (worked, wid, str(run)))
        conn.execute("""update soc.audit_chain set happened_at=%s
                         where workspace_id=%s and action='case.created' and payload->>'case'=%s""",
                     (worked - timedelta(minutes=30), wid, str(case_id)))
        carried, = conn.execute("""select payload->>'case' from soc.audit_chain
                                    where workspace_id=%s and action='playbook.step'
                                      and payload->>'run'=%s""", (wid, str(run))).fetchone()
    assert carried is None, 'a step entry names the run, so only the join can find its case'
    data = metrics(client, wid)
    assert data['mtta']['answered'] == 1, 'the step is the one action this case has had'
    assert data['mtta']['state'] == 'small_sample'
    with psycopg.connect(_runtime) as conn:
        conn.execute("select set_config('soc.actor_id', %s, false)", (str(_mine),))
        row = conn.execute("""select first_action_at, action_seconds from soc.workflow_case_times(%s)
                               where case_id=%s""", (wid, case_id)).fetchone()
    assert row[0] is not None, 'a recorded step is an analyst action even with no status change'
    assert row[1] == 1800, 'half an hour from the case opening to the step'


def test_a_deleted_case_leaves_the_population_but_not_the_chain(system):
    client, wid, _other, _mine, owner, _runtime = system
    token = mint(client, wid)
    kept = open_case(client, token, 'LH-kept')
    gone = open_case(client, token, 'LH-gone')
    assert metrics(client, wid)['cases']['total'] == 2
    with psycopg.connect(owner) as conn:
        conn.execute('delete from soc.cases where id=%s', (gone,))
        left, = conn.execute("""select count(*) from soc.audit_chain
                                 where workspace_id=%s and payload->>'case'=%s""",
                             (wid, str(gone))).fetchone()
    assert left >= 1, 'the chain keeps the record of a case that was deleted'
    data = metrics(client, wid)
    assert data['cases']['total'] == 1
    assert data['cases']['ingested'] == 1
    assert data['queue_age']['n'] == 1


def test_another_workspace_cannot_read_the_metrics(system):
    client, wid, other, _mine, _owner, _runtime = system
    assert client.get(f'/api/workspaces/{other}/metrics').status_code == 404
    client.headers['Authorization'] = 'Bearer qa-outsider'
    assert client.get(f'/api/workspaces/{wid}/metrics').status_code == 404
