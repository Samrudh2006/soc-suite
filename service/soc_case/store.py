from __future__ import annotations

import json
from contextlib import contextmanager
from uuid import UUID

from psycopg import errors as pg_errors
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .query import search_sql


# One definition of the risk a case carries, read from the report it holds. The queue
# chip and the case page both print this number, and they used to compute it separately:
# the queue took the highest of DNS and beacons and left sessions out, so a capture whose
# top candidate was a session showed one number in the queue and another on the case.
# Computed here once, in SQL, so there is nothing for the two views to disagree about.
_NUMERIC = r"'^-?[0-9]+(\.[0-9]+)?$'"


def _list(column):
    return f"case when jsonb_typeof(findings->'{column}')='array' then findings->'{column}' else '[]'::jsonb end"


RISK_SQL = (
    "case tool "
    "when 'loghawk' then (select max(case when (a->>'risk') ~ " + _NUMERIC
    + " then (a->>'risk')::numeric end) from jsonb_array_elements(" + _list('alerts') + ") a) "
    "when 'beaconhunter' then (select max(case when (c->>'score') ~ " + _NUMERIC
    + " then (c->>'score')::numeric end) from jsonb_array_elements("
    + _list('dns_tunnels') + " || " + _list('beacons') + " || " + _list('sessions') + ") c) "
    "else (case when (findings->>'score') ~ " + _NUMERIC + " then (findings->>'score')::numeric end) end"
)

# What the number is, in words, for the case page. The queue chip says the same thing
# in the shortest form it can hold.
RISK_LABEL = {
    'loghawk': 'the highest alert risk in this report',
    'beaconhunter': 'the highest candidate score in this capture',
    'phishscope': "this report's own score",
}


class SignupRejected(ValueError):
    """A registration the database refused, with a message safe to show."""



class Cases:
    def __init__(self, dsn, **kwargs):
        self.pool = ConnectionPool(dsn, kwargs={**kwargs, 'row_factory': dict_row},
                                   min_size=0, max_size=3, timeout=4, open=False)

    @contextmanager
    def transaction(self, actor: UUID):
        with self.pool.connection() as conn, conn.transaction():
            conn.execute('set local statement_timeout = 4000')
            conn.execute("select set_config('soc.actor_id', %s, true)", (str(actor),))
            yield conn

    def workspaces(self, actor):
        with self.transaction(actor) as db:
            return db.execute('select id,name from soc.workspaces order by name,id').fetchall()

    def queue(self, actor, workspace, cursor):
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            members = db.execute('select user_id,name from soc.members where workspace_id=%s order by name,user_id',
                                 (workspace,)).fetchall()
            q = """select id,title,tool,status,assignee_id,created_at,updated_at,revision,source,
                           findings->>'verdict' as verdict, findings->>'score' as score,
                           coalesce((findings ? 'sample'), false) as sample,
                           case tool when 'loghawk' then jsonb_build_object(
                             'alerts',findings#>'{stats,alerts}', 'incidents',findings#>'{stats,incidents}',
                             'events',findings#>'{stats,events}')
                           when 'beaconhunter' then jsonb_build_object('packets',findings->'packets_parsed',
                             'beacons',findings->'flagged_beacons','sessions',findings->'flagged_sessions',
                             'dns',findings->'flagged_dns') end as tool_counts,
                           """ + RISK_SQL + """ as risk
                      from soc.cases where workspace_id = %s"""
            args = [workspace]
            if cursor:
                q += ' and (created_at,id) < (%s,%s)'
                args.extend(cursor)
            rows = db.execute(q + ' order by created_at desc,id desc limit 51', args).fetchall()
            return members, rows

    def search(self, actor, workspace, query):
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            statement, parameters = search_sql(workspace, query)
            return db.execute(statement, parameters).fetchone()['result']

    def register(self, email, password, display_name):
        """Create the Auth account, its own workspace and its membership in one call."""
        try:
            with self.pool.connection() as conn, conn.transaction():
                conn.execute('set local statement_timeout = 8000')
                row = conn.execute('select user_id, workspace_id from soc.register_account(%s,%s,%s)',
                                   (email, password, display_name)).fetchone()
        except pg_errors.UniqueViolation as exc:
            raise SignupRejected('An account with this email already exists.') from exc
        except pg_errors.Error as exc:
            state = exc.sqlstate or ''
            message = (exc.diag.message_primary if exc.diag else '') or ''
            if state.startswith('22') or state == '23505':
                raise SignupRejected(message or 'Check the form and try again.') from exc
            raise
        return row['user_id'], row['workspace_id']

    def audit(self, client, email, user, outcome):
        with self.pool.connection() as conn, conn.transaction():
            conn.execute('select soc.record_sign_in(%s,%s,%s,%s,%s)', (client, email, user, outcome, client))

    def add(self, actor, workspace, tool, revision, title, findings):
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            # Serialize the quota check within a workspace. Small caps fit free storage.
            db.execute('select pg_advisory_xact_lock(hashtextextended(%s,0))', (str(workspace),))
            if db.execute('select count(*) as n from soc.cases where workspace_id=%s',
                          (workspace,)).fetchone()['n'] >= 150:
                raise OverflowError
            return db.execute("""insert into soc.cases(workspace_id,created_by,tool,engine_revision,title,findings)
                                  values (%s,%s,%s,%s,%s,%s) returning id""",
                              (workspace, actor, tool, revision, title, Jsonb(findings))).fetchone()

    def sample_case(self, actor, workspace):
        """The sample case already in this workspace, if one was loaded."""
        with self.transaction(actor) as db:
            return db.execute("""select id from soc.cases
                                   where workspace_id=%s and findings->>'sample' = 'true'
                                   order by created_at limit 1""", (workspace,)).fetchone()

    def create_ingest_token(self, actor, workspace, label):
        """Mint a workspace token. The plaintext is in this response and nowhere else."""
        with self.transaction(actor) as db:
            return db.execute('select token, id, created_at from soc.create_ingest_token(%s,%s)',
                              (workspace, label)).fetchone()

    def ingest_tokens(self, actor, workspace):
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            # The hash is not in this select and the runtime role has no grant for it,
            # so a stored token cannot be read back by the application at all.
            return db.execute("""select k.id, k.label, k.created_at, k.last_used_at, k.revoked_at,
                                        (select count(*) from soc.ingest_receipts r
                                          where r.token_id = k.id) as alerts
                                   from soc.ingest_tokens k where k.workspace_id = %s
                                  order by k.created_at desc""", (workspace,)).fetchall()

    def revoke_ingest_token(self, actor, workspace, token_id):
        with self.transaction(actor) as db:
            row = db.execute('select soc.revoke_ingest_token(%s,%s) as at',
                             (workspace, token_id)).fetchone()
        return row['at'] if row else None

    def ingest_alert(self, token, tool, alert_id, revision, title, findings, per_minute):
        """One alert in, one case out, authenticated by the token rather than a session."""
        with self.pool.connection() as conn, conn.transaction():
            conn.execute('set local statement_timeout = 8000')
            return conn.execute('select case_id, duplicate, received_at from soc.ingest_alert'
                                '(%s,%s,%s,%s,%s,%s,%s)',
                                (token, tool, alert_id, revision, title, Jsonb(findings),
                                 per_minute)).fetchone()

    def enrichment_open(self, case_id):
        """Open the pending rows for a case that came in by ingest, and hand back what to ask.

        No actor: this is the alert pipeline asking about the case it just made, and the SQL
        function checks for itself that the case arrived through an ingest token.
        """
        with self.pool.connection() as conn, conn.transaction():
            return conn.execute('select source, kind, value from soc.enrichment_open(%s)',
                                (case_id,)).fetchall()

    def record_enrichment(self, case_id, source, kind, value, state, body):
        with self.pool.connection() as conn, conn.transaction():
            conn.execute('select soc.record_enrichment(%s,%s,%s,%s,%s,%s)',
                         (case_id, source, kind, value, state, Jsonb(body)))

    def case_enrichment(self, actor, case_id):
        with self.transaction(actor) as db:
            return db.execute("""select source, kind, value, state, asked_at, answered_at
                                   from soc.case_enrichment(%s)""", (case_id,)).fetchall()

    def detail(self, actor, case_id):
        with self.transaction(actor) as db:
            case = db.execute('select *, ' + RISK_SQL + ' as risk from soc.cases where id=%s',
                              (case_id,)).fetchone()
            if case is None:
                return None
            # The case page prints this number, and it is the same expression the queue
            # runs, so the two cannot show different risks for one case.
            case['risk_label'] = RISK_LABEL.get(case['tool'])
            # One source for both views: the audit chain, filtered to this case. The case
            # History and the workspace activity feed then cannot drift apart, because
            # there is nothing left for them to read separately.
            history = db.execute("""select a.seq, a.actor, m.name as actor_name, a.action,
                                             a.payload, a.happened_at
              from soc.audit_chain a left join soc.members m
                on m.workspace_id = a.workspace_id and m.user_id = a.actor
              where a.workspace_id = %s and a.payload->>'case' = %s
              order by a.seq desc limit 501""", (case['workspace_id'], str(case_id))).fetchall()
            # A case that arrived by ingest says so on its own page: which engine's alert
            # id it came from, when, and which token carried it. The token is named, never
            # shown - the table keeps only its hash.
            receipt = db.execute("""select r.alert_id, r.tool, r.received_at, k.label
                                     from soc.ingest_receipts r join soc.ingest_tokens k on k.id = r.token_id
                                    where r.case_id = %s""", (case_id,)).fetchone()
            # The audit trail remains in Postgres even when the response is capped.
            return {'case': case, 'history': history[:500], 'more_history': len(history) > 500,
                    'ingest': receipt}

    def update(self, actor, case_id, change):
        with self.transaction(actor) as db:
            case = db.execute('select workspace_id,revision,status from soc.cases where id=%s for update',
                              (case_id,)).fetchone()
            if case is None:
                return None
            if case['revision'] != change.revision:
                return 'conflict'
            if change.assignee_id is not None and not db.execute(
                'select 1 from soc.members where workspace_id=%s and user_id=%s',
                (case['workspace_id'], change.assignee_id),
            ).fetchone():
                return 'assignee'
            # A disposition and a reason belong to a closed case only. The trigger
            # refuses a close without them and clears them when a case reopens.
            closed = change.status == 'closed'
            # A reopen is a decision too: it needs its own reason, and the trigger
            # keeps the disposition and close reason it replaced.
            reopened = case['status'] == 'closed' and not closed
            reason = (change.reopen_reason or '').strip() if reopened else None
            if reopened and len(reason or '') < 15:
                return 'reopen_reason'
            return db.execute('update soc.cases set status=%s,assignee_id=%s,disposition=%s,close_reason=%s,'
                              'reopen_reason=%s where id=%s returning revision',
                              (change.status, change.assignee_id,
                               change.disposition if closed else None,
                               change.close_reason if closed else None,
                               reason, case_id)).fetchone()

    def playbook(self, actor, case_id):
        """The playbook run on one case, with its steps and who recorded them."""
        with self.transaction(actor) as db:
            run = db.execute("""select r.id, r.workspace_id, r.playbook_id, r.playbook_version, r.steps,
                                      r.started_at, r.started_by, m.name as started_by_name,
                                      r.canceled_at, r.canceled_at_step, r.cancel_note,
                                      c.name as canceled_by_name
                               from soc.playbook_runs r
                               left join soc.members m
                                 on m.workspace_id = r.workspace_id and m.user_id = r.started_by
                               left join soc.members c
                                 on c.workspace_id = r.workspace_id and c.user_id = r.canceled_by
                               where r.case_id = %s""", (case_id,)).fetchone()
            if run is None:
                return None
            run['steps'] = run['steps'] if isinstance(run['steps'], list) else json.loads(run['steps'])
            rows = db.execute("""select p.step_id, p.actor_id, m.name as actor, p.outcome, p.choice,
                                        p.note, p.evidence, p.happened_at
                                 from soc.playbook_steps p
                                 left join soc.members m
                                   on m.workspace_id = %s and m.user_id = p.actor_id
                                 where p.run_id = %s order by p.happened_at, p.step_id""",
                              (run['workspace_id'], run['id'])).fetchall()
        for row in rows:
            if isinstance(row.get('evidence'), str):
                row['evidence'] = json.loads(row['evidence'])
        return {'run': run, 'steps': rows}

    def start_playbook(self, actor, case_id, playbook_id, version, steps):
        with self.transaction(actor) as db:
            row = db.execute('select soc.start_playbook(%s,%s,%s,%s) as id',
                             (case_id, playbook_id, version, Jsonb(steps))).fetchone()
        return row['id'] if row else None

    def cancel_playbook(self, actor, case_id, note):
        with self.transaction(actor) as db:
            row = db.execute('select soc.cancel_playbook(%s,%s) as at', (case_id, note)).fetchone()
        return row['at'] if row else None

    def record_step(self, actor, run_id, step_id, outcome, choice, note, evidence):
        with self.transaction(actor) as db:
            row = db.execute('select soc.record_playbook_step(%s,%s,%s,%s,%s,%s) as at',
                             (run_id, step_id, outcome, choice, note, Jsonb(evidence))).fetchone()
        return row['at'] if row else None

    def entities(self, actor, workspace, kind, q, limit=60):
        """The entities this workspace's cases mention, most recently seen first."""
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            return db.execute("""
                select kind, value, count(*) as rows, count(distinct case_id) as cases,
                       min(event_ts) as first_ts, max(event_ts) as last_ts,
                       array_agg(distinct tool order by tool) as tools
                from soc.entity_events
                where workspace_id = %s
                  and (%s::text is null or kind = %s::text)
                  and (%s::text is null or value ilike %s::text)
                group by kind, value
                order by max(event_ts) desc nulls last, kind, value
                limit %s""", (workspace, kind, kind, q, f'%{q}%' if q else None, min(limit, 100))).fetchall()

    def entity_timeline(self, actor, workspace, kind, value, start=None, end=None, source=None):
        """One entity's evidence and the work around it, from one SQL function.

        The rows come back in one order from soc.entity_timeline(): engine findings by the
        time the evidence happened, and the case and playbook events of the cases that name
        the entity, each labelled with which of the two it is. The counts are computed from
        those same rows here rather than by a second query, so a number on the page cannot
        disagree with the list under it.
        """
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            rows = db.execute("""
                select at, source, entry, case_id, case_title, case_status, summary, detail,
                       raw_time, time_basis, actor, ordinal
                from soc.entity_timeline(%s,%s,%s,%s,%s,%s)""",
                              (workspace, kind, value, start, end, source)).fetchall()
            unplaced = db.execute('select soc.entity_timeline_unplaced(%s,%s,%s) as n',
                                  (workspace, kind, value)).fetchone()['n']
            workspace_cases = db.execute('select count(*) as n from soc.cases where workspace_id=%s',
                                         (workspace,)).fetchone()['n']
            related = db.execute("""
                select e2.kind, e2.value, count(*) as shared
                from soc.entity_events e1
                join soc.entity_events e2
                  on e2.case_id = e1.case_id and e2.finding_ref = e1.finding_ref
                 and e2.ordinal <> e1.ordinal
                where e1.workspace_id = %s and e1.kind = %s and lower(e1.value) = lower(%s)
                  and not (e2.kind = %s and lower(e2.value) = lower(%s))
                group by e2.kind, e2.value
                order by count(*) desc, e2.value
                limit 8""", (workspace, kind, value, kind, value)).fetchall()
        by_source = {}
        for row in rows:
            by_source[row['source']] = by_source.get(row['source'], 0) + 1
        timed = [row['at'] for row in rows if row['at'] is not None]
        meta = {
            'rows': len(rows),
            'evidence': sum(1 for row in rows if row['entry'] == 'evidence'),
            'workflow': sum(1 for row in rows if row['entry'] == 'workflow'),
            'cases': len({row['case_id'] for row in rows}),
            'sources': by_source,
            'first_ts': min(timed) if timed else None,
            'last_ts': max(timed) if timed else None,
            'unplaced': unplaced,
            'workspace_cases': workspace_cases,
            'filtered': bool(start or end or source),
        }
        return {'rows': rows, 'meta': meta, 'related': related}

    def workflow_metrics(self, actor, workspace):
        """The workflow figures for one workspace, as the database computes them.

        The numbers are not assembled here. soc.workflow_metrics() derives every one of
        them from the audit chain, and this method returns that object unchanged, so the
        page, the API and anyone holding the connection all read the same computation.
        """
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            row = db.execute('select soc.workflow_metrics(%s) as metrics', (workspace,)).fetchone()
        return row['metrics'] if row else None

    def intel_cached(self, actor, workspace, kind, value):
        """What this workspace already knows about the value, and how old it is."""
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            return db.execute("""
                select source, state, body, fetched_at,
                       extract(epoch from (now() - fetched_at))::integer as age_seconds
                from soc.intel_cache
                where workspace_id = %s and kind = %s and lower(value) = lower(%s)""",
                              (workspace, kind, value)).fetchall()

    def record_intel(self, actor, workspace, source, kind, value, state, body):
        with self.transaction(actor) as db:
            row = db.execute('select soc.record_intel(%s,%s,%s,%s,%s,%s) as at',
                             (workspace, source, kind, value, state, Jsonb(body))).fetchone()
        return row['at'] if row else None

    def idem(self, workspace, key, actor, method, path, body_hash):
        with self.pool.connection() as conn, conn.transaction():
            row = conn.execute('select state, status, response from soc.idem_begin(%s,%s,%s,%s,%s,%s)',
                               (workspace, key, actor, method, path, body_hash)).fetchone()
        if row and isinstance(row['state'], bytes):
            row['state'] = row['state'].decode()
        return row

    def idem_finish(self, workspace, key, status, body):
        with self.pool.connection() as conn, conn.transaction():
            conn.execute('select soc.idem_finish(%s,%s,%s,%s)', (workspace, key, status, Jsonb(body)))

    def audit_entries(self, actor, workspace, limit=100):
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            return db.execute('''select seq, actor, action, payload, prev_hash, hash, happened_at
                                 from soc.audit_chain where workspace_id=%s
                                 order by seq desc limit %s''', (workspace, min(limit, 200))).fetchall()

    def audit_verify(self, actor, workspace):
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            return db.execute('select ok, checked, first_bad_seq, reason from soc.audit_verify(%s)',
                              (workspace,)).fetchone()

    def role(self, actor, workspace):
        with self.transaction(actor) as db:
            row = db.execute('select role from soc.members where workspace_id=%s and user_id=%s',
                             (workspace, actor)).fetchone()
        return row['role'] if row else None

    def findings(self, actor, case_id):
        with self.transaction(actor) as db:
            row = db.execute('select tool, findings from soc.cases where id=%s', (case_id,)).fetchone()
        if row and isinstance(row['tool'], bytes):
            row['tool'] = row['tool'].decode()
        return row

    def console_cases(self, actor, workspace):
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            rows = db.execute("""select c.id,c.external_key,c.title,c.status,c.findings,c.created_at,c.updated_at,
                    (select e.action from soc.audit_chain e
                      where e.workspace_id=c.workspace_id and e.action in ('case.escalated','case.benign')
                        and e.payload->>'case' = c.id::text
                      order by e.seq desc limit 1) as marker
                from soc.cases c where c.workspace_id=%s and c.external_key is not null
                order by c.updated_at desc limit 500""", (workspace,)).fetchall()
        for row in rows:
            for field in ('external_key', 'status', 'marker', 'title'):
                if isinstance(row.get(field), bytes):
                    row[field] = row[field].decode()
        return rows

    def console_open(self, actor, workspace, key, body):
        from .engine import SCANNERS
        with self.transaction(actor) as db:
            if not db.execute('select 1 from soc.workspaces where id=%s', (workspace,)).fetchone():
                return None
            row = db.execute('select id from soc.cases where workspace_id=%s and external_key=%s',
                             (workspace, key)).fetchone()
            if row is None:
                title = (f"{body.get('sensor') or 'capture'}: {body.get('server') or body.get('client') or key}")[:200]
                row = db.execute("""insert into soc.cases(workspace_id,created_by,tool,engine_revision,title,findings,external_key)
                                    values (%s,%s,'beaconhunter',%s,%s,%s,%s) returning id""",
                                 (workspace, actor, SCANNERS['beaconhunter'].revision, title, Jsonb(body), key)).fetchone()
            return row['id']

    def console_mark(self, actor, workspace, key, state, reason, who):
        from . import console_api
        status = console_api.status_for(state)
        with self.transaction(actor) as db:
            row = db.execute("""select id,revision,status from soc.cases where workspace_id=%s and external_key=%s for update""",
                             (workspace, key)).fetchone()
            if row is None:
                return None
            if status == 'closed':
                # The console's benign and closed marks end a case, so they obey
                # the same rule as the case queue: a disposition and a written
                # reason. The console's own words are kept, with where they came
                # from, so the record says who closed it and how.
                if not (reason or '').strip():
                    raise ValueError('A closing mark needs a reason.')
                text = ("Closed from the BeaconHunter console by " + (who or 'the console')
                        + ': ' + reason.strip())[:2000]
                db.execute('update soc.cases set status=%s, disposition=%s, close_reason=%s where id=%s',
                           (status, console_api.DISPOSITION.get(state), text, row['id']))
            elif row['status'] == 'closed':
                # Moving a closed case back out is a reopen, so it carries a reason
                # like any other. The console's own words are used when it gave any;
                # otherwise the record still says who did it and from where.
                text = ('Reopened from the BeaconHunter console by ' + (who or 'the console')
                        + (': ' + reason.strip() if (reason or '').strip()
                           else ' with no note on the mark.'))[:2000]
                db.execute('update soc.cases set status=%s, reopen_reason=%s where id=%s',
                           (status, text, row['id']))
            else:
                db.execute('update soc.cases set status=%s where id=%s', (status, row['id']))
            marker = console_api.MARKER.get(state)
            if marker:
                db.execute("select soc.audit_append(%s,%s,%s,%s)",
                           (workspace, actor, marker, Jsonb({'case': str(row['id']), 'reason': (reason or '')[:200],
                                                             'by': (who or '')[:80]})))
            return row['id']
