"""The triage playbooks, as data, and the evidence each step puts on the record.

A step is not a checkbox. It names what the analyst is shown, taken from the
engine report that is already stored with the case, and it asks for a written
note; a decision asks for one of the answers it offers. The step list of a run
is copied into the database when the run starts, so changing a playbook here
never rewrites what someone was asked on a case they already worked.

The three playbooks follow the rules and findings the engines actually emit:
LogHawk rule ids from its `rules/` files, PhishScope finding codes from its
scoring, and BeaconHunter's beacon, session and dns_tunnel detectors.
"""
from __future__ import annotations

from typing import Any

VERSION = 1

KINDS = ('check', 'decision', 'action')


def _step(step_id: str, title: str, kind: str, prompt: str,
          evidence: tuple = (), options: tuple = (), required: bool = True) -> dict:
    if kind not in KINDS:
        raise ValueError(f'unknown step kind {kind!r}')
    return {
        'id': step_id,
        'title': title,
        'kind': kind,
        'required': required,
        'prompt': prompt,
        'options': list(options),
        'evidence': [dict(item) for item in evidence],
    }


def _ev(label: str, path: str, field: str | None = None) -> dict:
    item = {'label': label, 'path': path}
    if field:
        item['field'] = field
    return item


PHISHING = {
    'id': 'phishing-triage',
    'version': VERSION,
    'tool': 'phishscope',
    'name': 'Phishing triage',
    'purpose': 'Work a reported email from sender and authentication to a verdict, '
               'then record the response you would take.',
    'steps': [
        _step('sender', 'Confirm who sent it', 'check',
              'Read the From address and domain, then Reply-To and Return-Path. A Return-Path '
              'on a different domain from the From domain is the common spoof, and a display '
              'name that claims a brand is not evidence of that brand.',
              (_ev('From address', 'email.from_address'),
               _ev('From domain', 'email.from_domain'),
               _ev('Display name', 'email.from_display'),
               _ev('Reply-To', 'email.reply_to'),
               _ev('Return-Path', 'email.return_path'),
               _ev('Received hops', 'email.received_hops'))),
        _step('authentication', 'Read the authentication results', 'check',
              'SPF, DKIM and DMARC as the engine parsed them. Record which one failed or was '
              'missing, because "no DMARC record" and "DMARC failed" mean different things.',
              (_ev('SPF result', 'authentication.spf.result'),
               _ev('SPF domain', 'authentication.spf.domain'),
               _ev('DKIM results', 'authentication.dkim', 'result'),
               _ev('DKIM domains', 'authentication.dkim', 'domain'),
               _ev('DMARC result', 'authentication.dmarc.result'),
               _ev('Authentication findings', 'findings', 'code'))),
        _step('links', 'Inspect every link', 'check',
              'Every host the email points at, with the engine score for each. Note shorteners, '
              'redirect parameters and lookalike domains. Do not open a link from a live mailbox '
              'to test it.',
              (_ev('Link hosts', 'urls', 'host'),
               _ev('Flags', 'urls', 'flags'),
               _ev('URL count', 'urls', 'url'))),
        _step('content', 'Read what the message asks for', 'check',
              'Subject, the content findings and the action the engine recommends. Urgency, '
              'credential wording and a single unusual request are what a recipient would act on.',
              (_ev('Subject', 'email.subject'),
               _ev('Engine verdict', 'verdict'),
               _ev('Engine score', 'score'),
               _ev('Recommended action', 'action'),
               _ev('Content findings', 'findings', 'code'))),
        _step('verdict', 'Decide what this is', 'decision',
              'Weigh the sender, the authentication result and the links together. Choose '
              '"needs more evidence" rather than guessing when a check above is inconclusive.',
              (_ev('Engine verdict', 'verdict'), _ev('Engine score', 'score')),
              ('phishing', 'legitimate', 'needs more evidence')),
        _step('response', 'Record the response', 'action',
              'Record what you would do about it. Nothing is executed from this page: the '
              'response is a decision on the record, with your reason beside it.',
              (_ev('Affected recipient', 'email.from_address'),),
              ('report to the security team', 'quarantine the mailbox',
               'delete and warn the recipient', 'no action')),
    ],
}

BEACON = {
    'id': 'beacon-triage',
    'version': VERSION,
    'tool': 'beaconhunter',
    'name': 'Beacon and DNS tunnel triage',
    'purpose': 'Work a flagged capture from the hosts and the detector reasons to a verdict, '
               'then record the containment you would request.',
    'steps': [
        _step('scope', 'Confirm what the capture covers', 'check',
              'Which hosts the capture holds, over what window, and how much of it parsed. A '
              'detector that fired on twenty seconds of traffic is a weaker finding than one '
              'that fired across an hour.',
              (_ev('Hosts', 'hosts', 'host'),
               _ev('Monitored hosts', 'monitored_hosts'),
               _ev('Packets parsed', 'packets_parsed'),
               _ev('Capture start', 'start_ts'),
               _ev('Capture end', 'end_ts'),
               _ev('Duration (s)', 'duration_s'))),
        _step('detector', 'Read why the detector fired', 'check',
              'The engine scores a candidate from timing and naming, and lists its reasons. '
              'Record the reasons rather than the score alone, because the reasons are what a '
              'second analyst can check.',
              (_ev('DNS candidates', 'dns_tunnels', 'domain'),
               _ev('DNS reasons', 'dns_tunnels', 'reasons'),
               _ev('DNS scores', 'dns_tunnels', 'score'),
               _ev('Beacon candidates', 'beacons', 'server'),
               _ev('Session candidates', 'sessions', 'server'),
               _ev('Capture warnings', 'capture_warnings'))),
        _step('destination', 'Identify the destination', 'check',
              'Who owns the address or domain, and is it a service this estate uses? A CDN or '
              'telemetry endpoint with regular timing is the usual false positive.',
              (_ev('Client', 'dns_tunnels', 'client'),
               _ev('Server', 'beacons', 'server'),
               _ev('Domain', 'dns_tunnels', 'domain'),
               _ev('Queries', 'dns_tunnels', 'queries'))),
        _step('verdict', 'Decide what this is', 'decision',
              'Choose from the detector evidence and the destination. "Known service, benign" '
              'needs the service named in your note.',
              (_ev('DNS tier', 'dns_tunnels', 'tier'), _ev('DNS score', 'dns_tunnels', 'score')),
              ('command and control', 'dns tunnelling', 'known service, benign',
               'needs more evidence')),
        _step('response', 'Record the containment', 'action',
              'Record the containment you would request. Nothing is executed from this page.',
              (_ev('Host to contain', 'dns_tunnels', 'client'),),
              ('isolate the host', 'block the domain at the resolver',
               'add the destination to the watchlist', 'no action')),
    ],
}

BRUTE_FORCE = {
    'id': 'brute-force-triage',
    'version': VERSION,
    'tool': 'loghawk',
    'name': 'SSH brute force triage',
    'purpose': 'Work a flagged log from the failure volume to whether anything succeeded, '
               'then record the response you would take.',
    'steps': [
        _step('volume', 'Confirm the volume and the source', 'check',
              'Which rule fired, how many times, from which address, against which accounts. '
              'A burst from one source is guessing; a few failures spread across sources is not.',
              (_ev('Rules that fired', 'alerts', 'rule_id'),
               _ev('Counts', 'alerts', 'count'),
               _ev('Source addresses', 'alerts', 'entities.src_ip'),
               _ev('Target hosts', 'alerts', 'entities.host'),
               _ev('Target users', 'alerts', 'entities.user'),
               _ev('Alerts', 'stats.alerts'),
               _ev('Events parsed', 'stats.events'))),
        _step('success', 'Check whether anything succeeded', 'check',
              'Look for a successful login from the same source after the failures (rule '
              'LH-AUTH-003). If one exists this is a compromise, not an attempt, and the '
              'verdict changes with it.',
              (_ev('Rules that fired', 'alerts', 'rule_id'),
               _ev('Incidents', 'incidents', 'title'),
               _ev('Rule hits', 'stats.rule_hits'))),
        _step('source', 'Decide whether the source is expected', 'check',
              'A jump host retrying with a stale key, or a monitoring probe, produces the same '
              'pattern. Name the host or the owner if you can, or say that you could not.',
              (_ev('Source addresses', 'alerts', 'entities.src_ip'),
               _ev('Hosts', 'stats.by_source'))),
        _step('verdict', 'Decide what this is', 'decision',
              'A success after the failures makes it a compromise. Without one it is an attempt, '
              'unless the source is a known scanner.',
              (_ev('Rules that fired', 'alerts', 'rule_id'),),
              ('compromise', 'attempt only', 'benign scanner or probe', 'needs more evidence')),
        _step('response', 'Record the response', 'action',
              'Record the response you would take. Nothing is executed from this page, and the '
              'rule engine does not act on its own.',
              (_ev('Source to block', 'alerts', 'entities.src_ip'),),
              ('block the source at the edge', 'disable the targeted accounts',
               'rotate the targeted credentials', 'no action')),
    ],
}

PLAYBOOKS = {book['id']: book for book in (PHISHING, BEACON, BRUTE_FORCE)}

LIMIT_TEXT = 400


def for_tool(tool: str) -> list[dict]:
    """The playbooks offered for one analyzer, newest definitions first."""
    return [{'id': book['id'], 'version': book['version'], 'name': book['name'],
             'purpose': book['purpose'], 'tool': book['tool'], 'step_count': len(book['steps'])}
            for book in PLAYBOOKS.values() if book['tool'] == tool]


def get(playbook_id: str) -> dict | None:
    return PLAYBOOKS.get(playbook_id)


def steps_for(playbook_id: str) -> list[dict]:
    book = PLAYBOOKS.get(playbook_id)
    return list(book['steps']) if book else []


def _walk(value: Any, path: str) -> Any:
    for key in path.split('.'):
        if isinstance(value, dict):
            value = value.get(key)
        else:
            return None
        if value is None:
            return None
    return value


def _bounded(value: Any) -> Any:
    """Keep a stored evidence value small enough to read and to store."""
    if isinstance(value, list):
        items = []
        for item in value[:20]:
            if isinstance(item, (dict, list)):
                text = str(item)
                items.append(text[:LIMIT_TEXT] + ('…' if len(text) > LIMIT_TEXT else ''))
            else:
                items.append(item)
        return items
    if isinstance(value, dict):
        text = str(value)
        return text[:LIMIT_TEXT] + ('…' if len(text) > LIMIT_TEXT else '')
    if isinstance(value, str) and len(value) > LIMIT_TEXT:
        return value[:LIMIT_TEXT] + '…'
    return value


def collect(findings: dict, step: dict) -> dict:
    """What the analyst is shown for one step, taken from the stored report.

    Missing fields stay missing: an extractor that finds nothing records null,
    which is the honest answer and is different from an empty string.
    """
    evidence: dict[str, Any] = {}
    for item in step.get('evidence', []):
        value = _walk(findings, item['path'])
        field = item.get('field')
        if field and isinstance(value, list):
            picked = []
            for entry in value:
                inner = _walk(entry, field) if isinstance(entry, dict) else None
                if inner is None:
                    continue
                for candidate in (inner if isinstance(inner, list) else [inner]):
                    if candidate not in picked:
                        picked.append(candidate)
            value = picked
        elif field and isinstance(value, dict):
            value = _walk(value, field)
        evidence[item['label']] = _bounded(value)
    return evidence


def progress(step_specs: list[dict], recorded: list[dict]) -> dict:
    """How many required steps are done, for the panel and for the close check."""
    done = {row['step_id'] for row in recorded if row.get('outcome') == 'done'}
    required = [step for step in step_specs if step.get('required', True)]
    return {'required_total': len(required),
            'required_done': sum(1 for step in required if step['id'] in done),
            'recorded_total': len(recorded),
            'step_total': len(step_specs)}
