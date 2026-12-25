"""The BeaconHunter console's case API, served by the service on its own origin.

The console was written against a small file store that answers three routes:
`GET /api/cases`, `POST /api/cases/open` and `POST /api/cases/mark`. Serving the
console from this service means those three routes have to answer here too, in
the same shapes, with the same states. The mapping below is the only place the
two vocabularies meet.

Console state -> service status -> audit marker kept so nothing is flattened:

    new        -> open      (no marker)
    triaged    -> in_review (no marker)
    escalated  -> in_review + `case.escalated`
    benign     -> closed    + `case.benign`
    closed     -> closed    (no marker)

Reading back, a case's console state is derived from its status and the newest
marker, so an escalated case does not silently become an ordinary triage and a
benign dismissal does not become an ordinary close.
"""
from __future__ import annotations

CONSOLE_STATES = ('new', 'triaged', 'escalated', 'benign', 'closed')

TO_STATUS = {'new': 'open', 'triaged': 'in_review', 'escalated': 'in_review',
             'benign': 'closed', 'closed': 'closed'}

MARKER = {'escalated': 'case.escalated', 'benign': 'case.benign'}

# The two console marks that end a case also carry the disposition the case
# queue requires. "benign" is the console's suppression, so it is benign; a
# console "closed" is a case the analyst worked and closed, so it is a true
# positive. The console's own reason is kept in full, with its origin.
DISPOSITION = {'benign': 'benign', 'closed': 'true_positive'}

MARKER_STATE = {value: key for key, value in MARKER.items()}


def status_for(state: str) -> str:
    if state not in TO_STATUS:
        raise ValueError("unknown state '%s'; expected one of %s" % (state, ', '.join(CONSOLE_STATES)))
    return TO_STATUS[state]


def state_for(status: str, marker: str | None) -> str:
    """The console state a stored case should present."""
    if status == 'open':
        return 'new'
    if status == 'in_review':
        return 'escalated' if marker == MARKER['escalated'] else 'triaged'
    return 'benign' if marker == MARKER['benign'] else 'closed'


def case_row(row, state: str) -> dict:
    """The console's case shape, from a stored case row."""
    findings = row.get('findings') or {}
    return {
        'id': row['external_key'] or str(row['id']),
        'sensor': findings.get('sensor') or 'service',
        'client': findings.get('client') or '',
        'server': findings.get('server') or '',
        'port': findings.get('server_port') or 0,
        'score': float(findings.get('score') or 0),
        'state': state,
        'reason': row.get('title') or '',
        'by': findings.get('by') or 'service',
        'updated': row['updated_at'].isoformat() if row.get('updated_at') else '',
        'created': row['created_at'].isoformat() if row.get('created_at') else '',
        'case_id': str(row['id']),
    }
