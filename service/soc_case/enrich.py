"""Outside sources asked at ingest, so nobody has to click for them.

An alert lands, and the sources that answer for the entities it names are asked once, in
the background, after the case already exists. The rules this module keeps:

    the alert never waits     every (entity, source) row is opened as `pending` before a
                              vendor is called, and a failure is recorded against that row
                              rather than swallowed, so the case can say what is outstanding
    no invented answer        each answer is intel.lookup()'s own state, stored as it came
    one cap                   four entities per alert, because an alert can name a hundred
                              links and a free quota is not a budget for that

The caller passes the store, so this module has no opinion about how rows are written and a
test can hand it a fake.
"""
from __future__ import annotations

from . import intel

# The kinds an outside source can answer for. A mailbox, host or user is not one.
KINDS = ('ip', 'domain', 'url')


def run(store, case_id, lookup=None):
    """Ask the sources for one case's entities. Returns a count by state.

    Never raises: the case exists by the time this runs, and a vendor that is down must not
    turn into a traceback nobody reads. Every exception becomes an `error` row with the
    exception named, which is what the case page then shows as outstanding.
    """
    lookup = lookup or intel.lookup
    tally = {}
    try:
        wanted = store.enrichment_open(case_id)
    except Exception as exc:  # noqa: BLE001 - the case keeps its rows, the run stops
        return {'error': 1, 'reason': f'{type(exc).__name__}: {exc}'[:200]}
    for row in wanted:
        state, body = 'error', {}
        try:
            answer = lookup(row['kind'], row['value'], sources=[row['source']])
            answer = answer[0] if answer else {'state': 'error', 'body': {'reason': 'no answer'}}
            state = answer.get('state') or 'error'
            body = answer.get('body') or {}
        except Exception as exc:  # noqa: BLE001 - the failure is the answer
            body = {'reason': f'{type(exc).__name__}: {exc}'[:200]}
        try:
            store.record_enrichment(case_id, row['source'], row['kind'], row['value'], state, body)
        except Exception as exc:  # noqa: BLE001 - one row failing must not stop the rest
            state = 'error'
            body = {'reason': f'record failed: {type(exc).__name__}: {exc}'[:200]}
        tally[state] = tally.get(state, 0) + 1
    return tally
