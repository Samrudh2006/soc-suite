"""One entity's timeline: engine evidence and the work around it, on one axis.

The point of these tests is the join that makes the timeline more than a findings list:
case and playbook events are recorded against a case, not an entity, so they reach the
timeline only through the cases that name the entity. Everything here is measured on real
stored reports; nothing is seeded.

The second point is what the timeline refuses to fake: a row whose time could not be read
keeps a null time and sorts last, and a time window drops it rather than placing it at a
time it never had, while saying how many it dropped.
"""
import os
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app

NO_ZONE_EMAIL = (b"From: Billing <billing@accounts-example.test>\r\n"
                 b"To: analyst@example.test\r\n"
                 b"Subject: Your invoice is overdue\r\n"
                 b"Date: Wed, 16 Aug 2023 00:30:00\r\n"
                 b"Message-ID: <timeline-nozone@accounts-example.test>\r\n"
                 b"Content-Type: text/plain\r\n\r\n"
                 b"Open https://accounts-example.test/login within 24 hours.\r\n")

NO_DATE_EMAIL = (b"From: Billing <billing@accounts-example.test>\r\n"
                 b"To: analyst@example.test\r\n"
                 b"Subject: Your invoice is overdue\r\n"
                 b"Date: sometime last week\r\n"
                 b"Message-ID: <timeline-nodate@accounts-example.test>\r\n"
                 b"Content-Type: text/plain\r\n\r\n"
                 b"Open https://accounts-example.test/login within 24 hours.\r\n")


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    mine, outsider = uuid4(), uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Timeline A') returning id").fetchone()
        other, = conn.execute("insert into soc.workspaces(name) values ('Timeline B') returning id").fetchone()
        for user, workspace, name in [(mine, wid, 'QA Timeline'), (outsider, other, 'QA Elsewhere')]:
            conn.execute('insert into auth.users(id) values (%s)', (user,))
            conn.execute('insert into soc.members values (%s,%s,%s)', (workspace, user, name))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', 'https://service.example.test')
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    app = create_app()
    tokens = {'qa-timeline': mine, 'qa-outsider': outsider}

    async def auth(request):
        if request.url.path == '/auth/v1/token':
            return httpx.Response(200, json={'access_token': 'qa-timeline', 'expires_in': 3600,
                                             'user': {'id': str(mine)}})
        token = request.headers.get('authorization', '').removeprefix('Bearer ')
        return (httpx.Response(200, json={'id': str(tokens[token])}) if token in tokens
                else httpx.Response(401))

    client = TestClient(app, base_url='https://service.example.test')
    client.__enter__()
    app.state.auth._transport = httpx.MockTransport(auth)
    client.headers['Authorization'] = 'Bearer qa-timeline'
    try:
        yield client, wid, other, mine, owner
    finally:
        client.__exit__(None, None, None)
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.members where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.workspaces where id in (%s,%s)', (wid, other))
            conn.execute('delete from auth.users where id in (%s,%s)', (mine, outsider))


ORIGIN = {'Origin': 'https://service.example.test'}


def upload(client, wid, body):
    made = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                       headers={**ORIGIN, 'Content-Type': 'message/rfc822'}, content=body)
    assert made.status_code == 201, made.text
    return made.json()


def timeline(client, wid, value, **params):
    query = '&'.join(f'{key}={value_}' for key, value_ in params.items())
    answer = client.get(f'/api/workspaces/{wid}/entities/mailbox/{value}' + (f'?{query}' if query else ''))
    assert answer.status_code == 200, answer.text
    return answer.json()


def test_the_case_work_joins_the_evidence_on_one_timeline(system):
    client, wid, _other, _mine, _owner = system
    upload(client, wid, NO_ZONE_EMAIL)
    data = timeline(client, wid, 'billing@accounts-example.test')

    evidence = [row for row in data['rows'] if row['entry'] == 'evidence']
    workflow = [row for row in data['rows'] if row['entry'] == 'workflow']
    assert len(evidence) == 1 and evidence[0]['source'] == 'phishscope'
    assert evidence[0]['detail'] == 'email'
    assert evidence[0]['time_basis'] == 'mail header date without timezone'

    assert len(workflow) == 1, 'opening the case is part of its timeline'
    assert workflow[0]['source'] == 'workflow'
    assert workflow[0]['summary'] == 'Case opened'
    assert workflow[0]['actor'] == 'QA Timeline', 'the chain records who, and the timeline shows it'
    assert workflow[0]['case_title']

    meta = data['meta']
    assert meta['rows'] == len(data['rows'])
    assert meta['evidence'] + meta['workflow'] == meta['rows']
    assert meta['cases'] == 1 and meta['sources'] == {'phishscope': 1, 'workflow': 1}
    assert meta['filtered'] is False


def test_the_source_filter_keeps_one_kind_of_entry(system):
    client, wid, _other, _mine, _owner = system
    upload(client, wid, NO_ZONE_EMAIL)
    only_workflow = timeline(client, wid, 'billing@accounts-example.test', source='workflow')
    assert only_workflow['rows'] and all(row['entry'] == 'workflow' for row in only_workflow['rows'])
    assert only_workflow['meta']['filtered'] is True
    assert only_workflow['meta']['evidence'] == 0

    only_engine = timeline(client, wid, 'billing@accounts-example.test', source='phishscope')
    assert only_engine['rows'] and all(row['entry'] == 'evidence' for row in only_engine['rows'])
    assert only_engine['meta']['workflow'] == 0

    refused = client.get(f'/api/workspaces/{wid}/entities/mailbox/billing@accounts-example.test?source=edr')
    assert refused.status_code == 422


def test_a_window_keeps_what_falls_inside_it(system):
    client, wid, _other, _mine, _owner = system
    upload(client, wid, NO_ZONE_EMAIL)
    # The evidence is from August 2023; the case was opened today. A window that starts
    # after the mail keeps the case event and drops the finding.
    after = timeline(client, wid, 'billing@accounts-example.test', start='2026-01-01T00:00:00')
    assert [row['entry'] for row in after['rows']] == ['workflow']

    # A window that ends before the case was opened keeps the finding and drops the event.
    before = timeline(client, wid, 'billing@accounts-example.test', end='2024-01-01T00:00:00')
    assert [row['entry'] for row in before['rows']] == ['evidence']
    assert datetime.fromisoformat(before['rows'][0]['at']) == datetime(2023, 8, 16, 0, 30, tzinfo=timezone.utc)

    inverted = client.get(f'/api/workspaces/{wid}/entities/mailbox/billing@accounts-example.test'
                          '?start=2026-01-02T00:00:00&end=2026-01-01T00:00:00')
    assert inverted.status_code == 422


def test_a_row_with_no_readable_time_is_kept_last_and_dropped_by_a_window(system):
    client, wid, _other, _mine, _owner = system
    upload(client, wid, NO_DATE_EMAIL)
    data = timeline(client, wid, 'billing@accounts-example.test')
    evidence = [row for row in data['rows'] if row['entry'] == 'evidence']
    assert evidence and evidence[0]['at'] is None, 'an unreadable date is not given a time'
    assert evidence[0]['time_basis'] == 'unreadable mail date'
    assert data['rows'][-1]['entry'] == 'evidence', 'a row that cannot be placed sorts last'
    assert data['meta']['unplaced'] == 1

    windowed = timeline(client, wid, 'billing@accounts-example.test', start='2020-01-01T00:00:00')
    assert all(row['at'] is not None for row in windowed['rows'])
    assert windowed['meta']['unplaced'] == 1, 'the page still says how many the window dropped'


def test_another_workspace_sees_nothing(system):
    client, wid, other, _mine, _owner = system
    upload(client, wid, NO_ZONE_EMAIL)
    assert client.get(f'/api/workspaces/{other}/entities/mailbox/billing@accounts-example.test').status_code == 404
    client.headers['Authorization'] = 'Bearer qa-outsider'
    assert client.get(f'/api/workspaces/{wid}/entities/mailbox/billing@accounts-example.test').status_code == 404
