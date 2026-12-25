"""The number in the queue is traceable on the case page.

The page prints, for each analyzer, what the score is out of, which findings produced it
and how they add up. These tests hold the page's arithmetic to the engine's own report, so
the sentence cannot drift from the number it explains.
"""
import os
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app

SAMPLE = (Path(__file__).resolve().parents[1] / 'soc_case' / 'samples' / 'phishscope-sample.eml').read_bytes()


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    a = uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Risk trace') returning id").fetchone()
        conn.execute('insert into auth.users(id) values (%s)', (a,))
        conn.execute('insert into soc.members values (%s,%s,%s)', (wid, a, 'QA Risk'))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', 'https://service.example.test')
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    app = create_app()

    async def auth(request):
        if request.url.path == '/auth/v1/token':
            return httpx.Response(200, json={'access_token': 'qa-valid-a', 'expires_in': 3600,
                                             'user': {'id': str(a)}})
        return (httpx.Response(200, json={'id': str(a)})
                if request.headers.get('authorization') == 'Bearer qa-valid-a' else httpx.Response(401))

    try:
        with TestClient(app, base_url='https://service.example.test') as client:
            app.state.auth._transport = httpx.MockTransport(auth)
            client.headers['Authorization'] = 'Bearer qa-valid-a'
            yield client, wid, owner
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id=%s', (wid,))
            conn.execute('delete from soc.members where workspace_id=%s', (wid,))
            conn.execute('delete from soc.workspaces where id=%s', (wid,))
            conn.execute('delete from auth.users where id=%s', (a,))


def test_the_phishscope_score_is_the_sum_of_what_the_page_lists(system):
    client, wid, _ = system
    origin = {'Origin': 'https://service.example.test'}
    made = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                       headers={**origin, 'Content-Type': 'message/rfc822'}, content=SAMPLE)
    assert made.status_code == 201, made.text
    row = client.get(f"/api/cases/{made.json()['id']}").json()['case']
    report = row['findings']
    detail = report['score_detail']

    # What the page prints: score out of 100, the verdict, the contributions and their total.
    assert isinstance(report['score'], int) and 0 <= report['score'] <= 100
    assert detail['score'] == report['score'] and detail['verdict'] == report['verdict']
    assert detail['model'], 'the page names the model, so the report has to carry it'
    contributions = [float(item.get('contribution') or 0) for item in report['findings']]
    assert contributions and all(value == value for value in contributions), 'the page lists a contribution per finding'
    # The page prints raw_points = intercept + contributions_total, so that identity has to
    # hold in the report, and the contributions it lists have to be that same total.
    assert abs(sum(contributions) - float(detail['contributions_total'])) <= 0.02
    assert abs((float(detail['intercept']) + float(detail['contributions_total']))
               - float(detail['raw_points'])) <= 0.02
    # The page prints the model digest and says DNS is off, so both have to be true of the report.
    import re
    assert re.fullmatch(r'[0-9a-f]{12}', str(detail.get('model_digest'))), detail.get('model_digest')
    assert not [item for item in report['findings'] if str(item.get('code', '')).startswith('dns_')], (
        'this service runs PhishScope offline, so a dns_* finding would mean DNS ran when it should not have')

    # And the queue shows the same number the case page explains.
    listed = {r['id']: r for r in client.get(f'/api/workspaces/{wid}/cases').json()['cases']}
    assert round(float(listed[row['id']]['risk'])) == report['score']


def test_the_loghawk_risk_is_the_highest_alert_risk_the_page_names(system):
    path = os.getenv('LOGHAWK_PUBLIC_FIXTURE')
    if not path:
        pytest.skip('Set LOGHAWK_PUBLIC_FIXTURE to the pinned repo sample')
    client, wid, _ = system
    origin = {'Origin': 'https://service.example.test'}
    made = client.post(f'/api/workspaces/{wid}/cases/loghawk',
                       headers={**origin, 'Content-Type': 'text/plain'}, content=Path(path).read_bytes())
    assert made.status_code == 201, made.text
    row = client.get(f"/api/cases/{made.json()['id']}").json()['case']
    alerts = row['findings']['alerts']
    assert alerts, 'this sample carries alerts, so the page has a risk to explain'
    highest = max(float(alert['risk']) for alert in alerts)
    listed = {r['id']: r for r in client.get(f'/api/workspaces/{wid}/cases').json()['cases']}
    assert round(float(listed[row['id']]['risk'])) == round(highest)
    assert all(0 <= float(alert['risk']) <= 100 for alert in alerts), 'the page says out of 100'


def _session_capture() -> bytes:
    """A capture whose strongest candidate is a session, not a beacon or a DNS tunnel.

    BeaconHunter scores three kinds of candidate and the queue used to take the highest
    of only two of them, leaving sessions out. This capture is the shape that showed the
    fault: one sustained conversation to a non-standard port, no periodic check-in and no
    DNS, so the only candidate above the engine's published line is a session. It is built
    here rather than shipped as a binary, so what it contains is readable and the engine
    that scores it is the real one.
    """
    import random
    import struct

    def frame(payload):
        return b'\x02' * 6 + b'\x04' * 6 + struct.pack('!H', 0x0800) + payload

    def tcp(src, dst, sport, dport, seq, ack, flags, body=b''):
        seg = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, flags, 8192, 0, 0) + body
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(seg), 1, 0, 64, 6, 0,
                         bytes(map(int, src.split('.'))), bytes(map(int, dst.split('.'))))
        return frame(ip + seg)

    client, server, sport, dport = '10.0.0.5', '93.184.216.34', 51000, 4444
    clock = 1_000_000.0
    rows = [(clock, tcp(client, server, sport, dport, 1000, 0, 0x02)),
            (clock + 0.05, tcp(server, client, dport, sport, 5000, 1001, 0x12)),
            (clock + 0.10, tcp(client, server, sport, dport, 1001, 5001, 0x10))]
    clock += 0.6
    seq, ack, rng = 1001, 5001, random.Random(7)
    for index in range(600):
        # The client keeps sending after the first second: a conversation, not a download.
        clock += 0.30 + rng.random() * 0.30
        rows.append((clock, tcp(client, server, sport, dport, seq, ack, 0x18, b'A' * 200)))
        seq += 200
        if index % 4 == 0:
            clock += 0.01
            rows.append((clock, tcp(server, client, dport, sport, ack, seq, 0x18, b'B' * 120)))
            ack += 120
    rows.append((clock + 0.2, tcp(client, server, sport, dport, seq, ack, 0x11)))
    out = bytearray(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for stamp, data in rows:
        second = int(stamp)
        out += struct.pack('<IIII', second, int(round((stamp - second) * 1_000_000)),
                           len(data), len(data)) + data
    return bytes(out)


def test_the_queue_and_the_case_page_carry_one_number_when_a_session_is_on_top(system):
    client, wid, _ = system
    origin = {'Origin': 'https://service.example.test'}
    made = client.post(f'/api/workspaces/{wid}/cases/beaconhunter',
                       headers={**origin, 'Content-Type': 'application/vnd.tcpdump.pcap'},
                       content=_session_capture())
    assert made.status_code == 201, made.text
    row = client.get(f"/api/cases/{made.json()['id']}").json()['case']
    report = row['findings']
    beacons = [float(item['score']) for item in report['beacons']]
    tunnels = [float(item['score']) for item in report['dns_tunnels']]
    sessions = [float(item['score']) for item in report['sessions']]
    # The capture's point, so a change to the engine cannot quietly make this test vacuous:
    # the session is the strongest candidate and it is above the line the engine publishes.
    assert sessions, 'this capture is built to carry a session'
    assert max(sessions) > max(beacons + tunnels + [0]), 'the session has to be the top candidate'
    assert max(sessions) >= 50, 'and above the session flag threshold, so it is the finding that matters'
    best = max(sessions + beacons + tunnels)

    listed = {item['id']: item for item in client.get(f'/api/workspaces/{wid}/cases').json()['cases']}
    # Not "each is within 0 to 100": the same number, from the same rule, in both views.
    assert float(listed[row['id']]['risk']) == best, 'the queue chip and the case page have to agree'
    assert float(row['risk']) == best, 'the case carries the number its page explains'
    assert 'candidate' in row['risk_label'], row['risk_label']
