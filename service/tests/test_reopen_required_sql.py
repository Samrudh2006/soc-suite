"""Migration 011: the second half of the reopen rule, a reason of its own.

011 has to land after the code that sends a reopen reason, so it is tested by applying
it inside a transaction that is rolled back: the requirement is proved, and the rest of
the suite still runs against the database as it is deployed today.
"""
import os
import pathlib
from uuid import uuid4

import psycopg
import pytest

CLOSE = 'Brute force from one source against four accounts; the playbook was dropped on purpose.'
WHY = 'The recipient confirmed the mail was expected, so the verdict was wrong.'
SQL = pathlib.Path(__file__).resolve().parents[1] / 'sql' / '011_reopen_reason_required.sql'


@pytest.fixture
def closed_case():
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    if not owner:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner, 'Use a local disposable database'
    actor = uuid4()
    with psycopg.connect(owner) as conn, conn.transaction():
        wid, = conn.execute("insert into soc.workspaces(name) values ('Reopen B') returning id").fetchone()
        conn.execute('insert into auth.users(id) values (%s)', (actor,))
        conn.execute('insert into soc.members values (%s,%s,%s)', (wid, actor, 'QA Two'))
        conn.execute("select set_config('soc.actor_id', %s, true)", (str(actor),))
        cid, = conn.execute("""insert into soc.cases(workspace_id, created_by, tool, engine_revision, title, findings)
                               values (%s,%s,'loghawk','0000000000000000000000000000000000000000','Case for 011','{}'::jsonb)
                               returning id""", (wid, actor)).fetchone()
        conn.execute("update soc.cases set status='closed', disposition='false_positive', close_reason=%s "
                     'where id=%s', (CLOSE, cid))
    try:
        yield owner, wid, cid, actor
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id=%s', (wid,))
            conn.execute('delete from soc.members where workspace_id=%s', (wid,))
            conn.execute('delete from soc.workspaces where id=%s', (wid,))
            conn.execute('delete from auth.users where id=%s', (actor,))


def test_011_refuses_a_reopen_without_a_reason_and_accepts_one_with_it(closed_case):
    owner, wid, cid, actor = closed_case
    body = SQL.read_text()
    body = body.replace('begin;', '', 1).replace('commit;', '')
    with psycopg.connect(owner) as conn:
        with conn.transaction():
            conn.execute(body)          # apply 011 for the length of this test only
            with pytest.raises(psycopg.errors.InvalidParameterValue) as refused:
                with conn.transaction():
                    conn.execute("select set_config('soc.actor_id', %s, true)", (str(actor),))
                    conn.execute('update soc.cases set status=%s, reopen_reason=%s where id=%s',
                                 ('open', 'too short', cid))
            assert 'needs a written reason' in str(refused.value)
            with conn.transaction():
                conn.execute("select set_config('soc.actor_id', %s, true)", (str(actor),))
                conn.execute('update soc.cases set status=%s, reopen_reason=%s where id=%s', ('open', WHY, cid))
            row = conn.execute('select status, previous_disposition, previous_close_reason from soc.cases '
                               'where id=%s', (cid,)).fetchone()
            assert row == ('open', 'false_positive', CLOSE)
            raise psycopg.Rollback  # leave the deployed function as it was
