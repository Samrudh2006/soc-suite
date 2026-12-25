"""Migration 010: a correction is recorded, and the decision it replaced stays readable.

This test talks to the database directly rather than through the API, because the rules
under test are the ones the database enforces on its own: the previous disposition and
close reason survive a reopen instead of being cleared, and the chain carries both.

010 is deliberately the safe half. It adds the columns and keeps the old decision; it
does not require a reason, because it has to be applied before the code that sends one.
The requirement is 011, and tests/test_reopen_required_sql.py proves that one.
"""
import os
from uuid import uuid4

import psycopg
import pytest

CLOSE = 'Brute force from one source against four accounts; the playbook was dropped on purpose.'
WHY = 'The recipient confirmed the mail was expected, so the verdict was wrong.'


@pytest.fixture
def case_row():
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    if not owner:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner, 'Use a local disposable database'
    actor = uuid4()
    with psycopg.connect(owner) as conn, conn.transaction():
        wid, = conn.execute("insert into soc.workspaces(name) values ('Reopen A') returning id").fetchone()
        conn.execute('insert into auth.users(id) values (%s)', (actor,))
        conn.execute('insert into soc.members values (%s,%s,%s)', (wid, actor, 'QA One'))
        conn.execute("select set_config('soc.actor_id', %s, true)", (str(actor),))
        cid, = conn.execute("""insert into soc.cases(workspace_id, created_by, tool, engine_revision, title, findings)
                               values (%s,%s,'loghawk','0000000000000000000000000000000000000000','Case to reopen','{}'::jsonb) returning id""",
                            (wid, actor)).fetchone()
    try:
        yield owner, wid, cid, actor
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id=%s', (wid,))
            conn.execute('delete from soc.members where workspace_id=%s', (wid,))
            conn.execute('delete from soc.workspaces where id=%s', (wid,))
            conn.execute('delete from auth.users where id=%s', (actor,))


def test_a_reopen_keeps_the_decision_it_replaced_and_the_chain_carries_it(case_row):
    owner, wid, cid, actor = case_row
    with psycopg.connect(owner) as conn, conn.transaction():
        conn.execute("select set_config('soc.actor_id', %s, true)", (str(actor),))
        conn.execute("update soc.cases set status='closed', disposition='true_positive', close_reason=%s "
                     'where id=%s', (CLOSE, cid))

    with psycopg.connect(owner) as conn:
        with conn.transaction():
            conn.execute("select set_config('soc.actor_id', %s, true)", (str(actor),))
            conn.execute('update soc.cases set status=%s, reopen_reason=%s where id=%s', ('open', WHY, cid))
        row = conn.execute('select status, disposition, close_reason, previous_disposition, '
                           'previous_close_reason, reopen_reason from soc.cases where id=%s',
                           (cid,)).fetchone()
        assert row[0] == 'open'
        assert row[1] is None and row[2] is None
        assert row[3] == 'true_positive', 'the disposition it replaced is still on the case'
        assert row[4] == CLOSE
        assert row[5] == WHY

        payload = conn.execute("select payload from soc.audit_chain where workspace_id=%s "
                               "and action='case.updated' order by seq desc limit 1", (wid,)).fetchone()[0]
        assert payload['status_from'] == 'closed' and payload['status_to'] == 'open'
        assert payload['reopen_reason'] == WHY
        assert payload['previous_disposition'] == 'true_positive'
        assert payload['previous_close_reason'] == CLOSE


def test_closing_again_clears_the_correction_and_keeps_the_last_one(case_row):
    owner, wid, cid, actor = case_row
    with psycopg.connect(owner) as conn, conn.transaction():
        conn.execute("select set_config('soc.actor_id', %s, true)", (str(actor),))
        conn.execute("update soc.cases set status='closed', disposition='false_positive', close_reason=%s "
                     'where id=%s', (CLOSE, cid))
        conn.execute('update soc.cases set status=%s, reopen_reason=%s where id=%s', ('open', WHY, cid))
        conn.execute("update soc.cases set status='closed', disposition='true_positive', close_reason=%s "
                     'where id=%s', (CLOSE, cid))
        row = conn.execute('select status, disposition, reopen_reason, previous_disposition '
                           'from soc.cases where id=%s', (cid,)).fetchone()
    assert row[0] == 'closed' and row[1] == 'true_positive'
    assert row[2] is None, 'a fresh close starts with no correction history'
    assert row[3] == 'false_positive', 'what the correction replaced is still readable'
