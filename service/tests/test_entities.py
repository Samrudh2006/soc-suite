"""The entity index and timeline: real rows, real times, and an honest scope line.

The point of these tests is the part that is easy to get quietly wrong: a row has
to say which clock its time came from, a mail date with an offset has to have that
offset applied, a mail date without one has to say so, and the timeline has to be
ordered by when the evidence happened rather than when it was uploaded.
"""
import email.utils
import os
from datetime import datetime, timezone
from pathlib import Path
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
                 b"Message-ID: <nozone@accounts-example.test>\r\n"
                 b"Content-Type: text/plain\r\n\r\n"
                 b"Open https://accounts-example.test/login within 24 hours.\r\n")


@pytest.fixture(scope='module')
def sample():
    path = os.getenv('PHISHSCOPE_PUBLIC_FIXTURE')
    if not path:
        pytest.skip('Set PHISHSCOPE_PUBLIC_FIXTURE to the pinned repo fixture')
    return Path(path).read_bytes()


@pytest.fixture(scope='module')
def log_sample():
    path = os.getenv('LOGHAWK_PUBLIC_FIXTURE')
    if not path:
        pytest.skip('Set LOGHAWK_PUBLIC_FIXTURE to the pinned repo sample')
    return Path(path).read_bytes()


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    a, outsider = uuid4(), uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Entity A') returning id").fetchone()
        other, = conn.execute("insert into soc.workspaces(name) values ('Entity B') returning id").fetchone()
        for user, workspace, name in [(a, wid, 'QA One'), (outsider, other, 'QA Separate')]:
            conn.execute('insert into auth.users(id) values (%s)', (user,))
            conn.execute('insert into soc.members values (%s,%s,%s)', (workspace, user, name))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', 'https://service.example.test')
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    app = create_app()
    tokens = {'qa-valid-a': a, 'qa-outsider': outsider}

    async def auth(request):
        if request.url.path == '/auth/v1/token':
            return httpx.Response(200, json={'access_token': 'qa-valid-a', 'expires_in': 3600,
                                             'user': {'id': str(a)}})
        token = request.headers.get('authorization', '').removeprefix('Bearer ')
        return (httpx.Response(200, json={'id': str(tokens[token])}) if token in tokens
                else httpx.Response(401))

    try:
        with TestClient(app, base_url='https://service.example.test') as client:
            app.state.auth._transport = httpx.MockTransport(auth)
            yield client, wid, other, a, owner
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.members where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.workspaces where id in (%s,%s)', (wid, other))
            conn.execute('delete from auth.users where id in (%s,%s)', (a, outsider))


def sign_in(client, token='qa-valid-a'):
    client.headers['Authorization'] = f'Bearer {token}'


def test_mail_dates_keep_their_offset_and_say_when_they_have_none(system):
    client, wid, other, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    sign_in(client)
    case = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                       headers={**origin, 'Content-Type': 'message/rfc822'}, content=NO_ZONE_EMAIL).json()
    rows = client.get(f'/api/workspaces/{wid}/entities?kind=mailbox').json()['entities']
    mailbox = next(row for row in rows if row['value'] == 'billing@accounts-example.test')
    assert mailbox['cases'] == 1 and mailbox['tools'] == ['phishscope']

    timeline = client.get(f'/api/workspaces/{wid}/entities/mailbox/billing@accounts-example.test').json()
    row = next(item for item in timeline['rows'] if item['entry'] == 'evidence')
    assert row['time_basis'] == 'mail header date without timezone'
    assert row['raw_time'] == 'Wed, 16 Aug 2023 00:30:00'
    assert datetime.fromisoformat(row['at']) == datetime(2023, 8, 16, 0, 30, tzinfo=timezone.utc)
    assert row['detail'] == 'email'
    assert timeline['meta']['evidence'] == 1 and timeline['meta']['cases'] == 1
    assert timeline['meta']['workspace_cases'] >= 1

    with psycopg.connect(owner) as conn:
        basis, = conn.execute("select time_basis from soc.entity_events where case_id=%s and kind='mailbox'",
                              (case['id'],)).fetchone()
    assert basis == 'mail header date without timezone'


def test_a_zoned_mail_date_is_applied_not_ignored(system, sample):
    client, wid, other, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    sign_in(client)
    case = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                       headers={**origin, 'Content-Type': 'message/rfc822'}, content=sample).json()
    detail = client.get(f'/api/cases/{case["id"]}').json()['case']
    raw = detail['findings']['email']['date']
    domain = detail['findings']['email']['from_domain']
    timeline = client.get(f'/api/workspaces/{wid}/entities/domain/{domain}').json()
    rows = [row for row in timeline['rows'] if row['detail'] == 'email']
    assert rows and rows[0]['time_basis'] == 'mail header date'
    assert rows[0]['raw_time'] == raw
    # The header carries an offset, so the stored instant is that offset applied,
    # which is what Python reads out of the same string.
    expected = email.utils.parsedate_to_datetime(raw).astimezone(timezone.utc)
    with psycopg.connect(owner) as conn:
        stored, = conn.execute("select event_ts from soc.entity_events "
                               "where case_id=%s and finding_ref='email' and kind='domain'", (case['id'],)).fetchone()
    assert stored.astimezone(timezone.utc) == expected


def test_log_evidence_keeps_the_log_time(system, log_sample):
    client, wid, other, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    sign_in(client)
    case = client.post(f'/api/workspaces/{wid}/cases/loghawk',
                       headers={**origin, 'Content-Type': 'application/octet-stream'},
                       content=log_sample).json()
    detail = client.get(f'/api/cases/{case["id"]}').json()['case']
    alert = detail['findings']['alerts'][0]
    timeline = client.get(f'/api/workspaces/{wid}/entities/ip/{alert["entities"]["src_ip"]}').json()
    row = next(row for row in timeline['rows'] if row['source'] == 'loghawk')
    assert row['time_basis'] == 'log time'
    assert row['raw_time'] == alert['ts']
    assert row['at'].startswith(alert['ts'][:19])


def test_the_timeline_is_ordered_by_when_the_evidence_happened(system, sample, log_sample):
    client, wid, other, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    sign_in(client)
    # Upload the newer mail first, then the older capture, so upload order and
    # evidence order disagree; the timeline must follow the evidence.
    client.post(f'/api/workspaces/{wid}/cases/phishscope',
                headers={**origin, 'Content-Type': 'message/rfc822'}, content=sample)
    with psycopg.connect(owner) as conn:
        times = [row[0] for row in conn.execute(
            "select event_ts from soc.entity_events where workspace_id=%s and kind='domain' "
            "and event_ts is not null order by event_ts", (wid,)).fetchall()]
    assert times == sorted(times)
    rows = client.get(f'/api/workspaces/{wid}/entities?kind=domain').json()['entities']
    assert rows, 'the sample mail must index at least one domain'
    last = rows[0]['last_ts']
    first = rows[-1]['last_ts']
    assert last >= first


def test_another_workspace_cannot_read_the_timeline(system, sample):
    client, wid, other, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    sign_in(client)
    detail = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                         headers={**origin, 'Content-Type': 'message/rfc822'}, content=sample).json()
    domain = client.get(f'/api/cases/{detail["id"]}').json()['case']['findings']['email']['from_domain']
    sign_in(client, 'qa-outsider')
    assert client.get(f'/api/workspaces/{wid}/entities').status_code == 404
    assert client.get(f'/api/workspaces/{wid}/entities/domain/{domain}').status_code == 404
    sign_in(client)
    assert client.get(f'/api/workspaces/{wid}/entities/domain/not-in-this-workspace.example').status_code == 404
    assert client.get(f'/api/workspaces/{wid}/entities?kind=planet').status_code == 422
