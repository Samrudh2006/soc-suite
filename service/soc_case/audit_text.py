"""One description of an audit entry, so two views of the same event cannot disagree.

The case's own History and the workspace's Recent activity read the same audit chain. They
used to be rendered by two different pieces of code from two different shapes - the case
view from soc.case_events, the activity feed from the audit payload - which is how the
activity feed came to show a close reason the case view did not. Both now come through
this function, and a test reads one event from both endpoints and asserts the same words.
"""
from __future__ import annotations

STATUS = {'open': 'Open', 'in_review': 'In review', 'closed': 'Closed'}
DISPOSITION = {'true_positive': 'a true positive', 'false_positive': 'a false positive',
               'benign': 'benign'}


def _status(value):
    return STATUS.get(value, value or 'unknown')


def describe(action, payload):
    """A sentence a reviewer can read, and the detail that belongs beside it."""
    payload = payload or {}
    if action == 'case.created':
        # How the case arrived belongs to the record: an ingested alert was not typed in,
        # and the entry should not read as though someone uploaded it.
        return {'summary': 'opened the case' + (' from an ingested alert'
                                                if payload.get('source') == 'ingest' else ''),
                'detail': None}
    if action == 'case.closed':
        verdict = DISPOSITION.get(payload.get('disposition'), payload.get('disposition') or 'no disposition')
        open_steps = payload.get('open_steps') or []
        parts = [f'closed the case as {verdict}']
        if payload.get('playbook_canceled'):
            parts.append('with the playbook run cancelled')
        if open_steps:
            parts.append(f'{len(open_steps)} required step(s) still open: {", ".join(open_steps)}')
        return {'summary': ' · '.join(parts), 'detail': payload.get('reason')}
    if action == 'case.updated':
        changes = []
        if payload.get('status_from') != payload.get('status_to'):
            changes.append(f'{_status(payload.get("status_from"))} → {_status(payload.get("status_to"))}')
        if payload.get('assignee_from') != payload.get('assignee_to'):
            changes.append('assignee changed')
        if payload.get('reopen_reason'):
            changes.append(f'reopened because {payload["reopen_reason"]}')
        # A reopen keeps the decision it replaced, so the sentence says what that was.
        replaced = DISPOSITION.get(payload.get('previous_disposition'))
        return {'summary': 'changed the case' + (f': {"; ".join(changes)}' if changes else ''),
                'detail': (f'the close it replaced was {replaced}' if replaced
                           else payload.get('reopen_reason') or None)}
    if action == 'case.escalated':
        return {'summary': 'escalated the case', 'detail': payload.get('reason')}
    if action == 'case.benign':
        return {'summary': 'marked the case benign', 'detail': payload.get('reason')}
    if action == 'playbook.started':
        return {'summary': f'started the {payload.get("playbook", "playbook")} run', 'detail': None}
    if action == 'playbook.step':
        return {'summary': f'recorded the step {payload.get("step", "")}'.strip(), 'detail': None}
    if action == 'playbook.canceled':
        stopped = payload.get('stopped_at')
        return {'summary': 'cancelled the playbook run' + (f' at {stopped}' if stopped else ''),
                'detail': payload.get('note')}
    if action == 'intel.lookup':
        # Who asked is part of the record: the alert pipeline asks on its own, and an entry
        # that reads "a former member asked" credits a person who never made the request.
        who = ('the ingest pipeline' if payload.get('trigger') == 'ingest' else None)
        asked = f'asked {payload.get("source", "a source")} about {payload.get("value", "a value")}'
        return {'summary': f'{who} {asked}' if who else asked,
                'detail': ('automatically, when the alert landed' if who else None)}
    return {'summary': action.replace('.', ' '), 'detail': None}


def entry(row):
    """An audit row with the one description both views print."""
    described = describe(row.get('action'), row.get('payload'))
    return {**row, 'summary': described['summary'], 'detail': described['detail']}
