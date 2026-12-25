"""Outside sources, called for real, with the ones that need a key saying so.

Two sources work with no credential: RDAP, which answers who registered a domain
and when, and DNS, which answers where a name points right now. Three named
vendors need a key the operator has not supplied: VirusTotal, AbuseIPDB and
URLhaus. A lookup with no key returns state `no_key` and the name of the
environment variable that would turn it on, never a made-up answer.

Every request goes through the same SSRF guard the link checker uses, so a value
cannot be pointed at an internal address.
"""
from __future__ import annotations

import json
import os
import socket
from datetime import datetime, timezone

from .netguard import Blocked, fetch as guarded_fetch

# Two TLS hops (rdap.org then the registry) on a cold connection: five seconds,
# the link checker's budget, was not enough and the failure read like a dead source.
INTEL_TIMEOUT = 15

VENDORS = {
    'virustotal': ('VT_API_KEY', 'VirusTotal'),
    'abuseipdb': ('ABUSEIPDB_API_KEY', 'AbuseIPDB'),
    'urlhaus': ('URLHAUS_API_KEY', 'URLhaus'),
}
SOURCES = ('rdap', 'dns', 'virustotal', 'abuseipdb', 'urlhaus')
KINDS = ('domain', 'ip', 'url')

# A registration belongs to the registered name, not to the subdomain an analyst is
# looking at, so a subdomain is asked about its parent. These are the multi-label
# public suffixes that would otherwise be mistaken for a registered name: without
# them, asking about xyz.co.in would answer with the registration of co.in itself,
# which is a different party and a wrong answer that looks like a right one.
MULTI_LABEL_SUFFIXES = {
    'co.in', 'net.in', 'org.in', 'gen.in', 'firm.in', 'ind.in', 'ac.in', 'edu.in', 'res.in', 'gov.in',
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk',
    'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'co.kr', 'com.br', 'com.cn',
    'com.sg', 'com.tr', 'com.mx', 'co.za', 'com.ar', 'co.il', 'com.hk', 'co.id',
}


def registration_name(value):
    """The name a registration would be filed under, or the value itself."""
    labels = value.strip('.').split('.')
    if len(labels) <= 2:
        return value
    last_two = '.'.join(labels[-2:])
    if last_two in MULTI_LABEL_SUFFIXES:
        return '.'.join(labels[-3:])
    return last_two


def _state(source, kind, state, body):
    return {'source': source, 'kind': kind, 'state': state, 'body': body}


def _fetch(target, requester=None, headers=None):
    """The guarded fetch, keeping its own requester when the caller has none."""
    kwargs = {'requester': requester} if requester else {}
    if headers:
        kwargs['headers'] = headers
    return guarded_fetch(target, timeout=INTEL_TIMEOUT, **kwargs)


def _registration(body):
    for event in body.get('events') or []:
        if isinstance(event, dict) and event.get('eventAction') == 'registration':
            return event.get('eventDate')
    return None


def rdap(kind, value, requester=None):
    """Who registered the name or holds the address, and when."""
    if kind not in ('domain', 'ip'):
        return _state('rdap', kind, 'error', {'reason': 'RDAP answers domains and addresses, not URLs.'})
    asked = value
    target = f'https://rdap.org/{kind}/{asked}'
    try:
        result = _fetch(target, requester)
        if result.get('status') == 404 and kind == 'domain':
            parent = registration_name(value)
            if parent != value:
                asked = parent
                result = _fetch(f'https://rdap.org/domain/{asked}', requester)
    except Blocked as exc:
        return _state('rdap', kind, 'error', {'reason': str(exc)})
    except Exception as exc:  # noqa: BLE001 - the answer is the failure, not a crash
        return _state('rdap', kind, 'error', {'reason': f'{type(exc).__name__}: {exc}'[:200]})
    if result.get('status') == 404:
        return _state('rdap', kind, 'not_found', {'status': 404, 'asked': asked})
    try:
        body = json.loads(result.get('body') or '{}')
    except ValueError:
        return _state('rdap', kind, 'error', {'reason': 'RDAP did not answer with JSON.'})
    if not isinstance(body, dict):
        return _state('rdap', kind, 'error', {'reason': 'RDAP did not answer with JSON.'})
    registered = _registration(body)
    summary = {
        'asked': asked,
        'from': value,
        'handle': body.get('handle'),
        'name': body.get('ldhName') or body.get('name'),
        'registered': registered,
        'status': body.get('status'),
        'nameservers': [ns.get('ldhName') for ns in (body.get('nameservers') or []) if isinstance(ns, dict)][:6],
    }
    if registered:
        try:
            when = datetime.fromisoformat(registered.replace('Z', '+00:00'))
            summary['age_days'] = (datetime.now(timezone.utc) - when).days
        except ValueError:
            summary['age_days'] = None
    return _state('rdap', kind, 'ok', {k: v for k, v in summary.items() if v is not None})


def dns(kind, value, resolver=None):
    """Forward for a name, reverse for an address. No TXT, no zone data."""
    if kind == 'ip':
        reverse = resolver or socket.gethostbyaddr
        try:
            host, aliases, _addresses = reverse(value)
        except (socket.herror, socket.gaierror) as exc:
            return _state('dns', kind, 'not_found', {'reason': str(exc) or 'no reverse record'})
        except Exception as exc:  # noqa: BLE001
            return _state('dns', kind, 'error', {'reason': f'{type(exc).__name__}: {exc}'[:200]})
        return _state('dns', kind, 'ok', {'names': [host, *aliases][:12]})
    if kind != 'domain':
        return _state('dns', kind, 'error', {'reason': 'DNS lookups here answer domains and addresses.'})
    resolver = resolver or socket.getaddrinfo
    try:
        answers = resolver(value, None)
    except socket.gaierror as exc:
        return _state('dns', kind, 'not_found', {'reason': str(exc)})
    except Exception as exc:  # noqa: BLE001
        return _state('dns', kind, 'error', {'reason': f'{type(exc).__name__}: {exc}'[:200]})
    addresses = []
    for answer in answers:
        address = answer[4][0]
        if address not in addresses:
            addresses.append(address)
    return _state('dns', kind, 'ok', {'addresses': addresses[:12]})


def vendor(source, kind, value, requester=None):
    """A key-gated vendor: real when the key is set, `no_key` when it is not."""
    variable, label = VENDORS[source]
    key = os.environ.get(variable, '').strip()
    if not key:
        return _state(source, kind, 'no_key', {'variable': variable, 'label': label})
    if source == 'virustotal':
        if kind not in ('domain', 'ip', 'url'):
            return _state(source, kind, 'error', {'reason': 'VirusTotal needs a domain, address or URL.'})
        path = {'domain': 'domains', 'ip': 'ip_addresses', 'url': 'urls'}[kind]
        target = f'https://www.virustotal.com/api/v3/{path}/{value}'
        headers = {'x-apikey': key}
    elif source == 'abuseipdb':
        if kind != 'ip':
            return _state(source, kind, 'error', {'reason': 'AbuseIPDB answers addresses.'})
        target = f'https://api.abuseipdb.com/api/v2/check?ipAddress={value}&maxAgeInDays=90'
        headers = {'Key': key, 'Accept': 'application/json'}
    else:
        if kind != 'url':
            return _state(source, kind, 'error', {'reason': 'URLhaus answers URLs.'})
        target = 'https://urlhaus-api.abuse.ch/v1/url/'
        headers = {'Auth-Key': key}
    try:
        result = _fetch(target, requester, headers=headers)
    except Blocked as exc:
        return _state(source, kind, 'error', {'reason': str(exc)})
    except Exception as exc:  # noqa: BLE001
        return _state(source, kind, 'error', {'reason': f'{type(exc).__name__}: {exc}'[:200]})
    if result.get('status') in (401, 403):
        return _state(source, kind, 'error', {'reason': 'The key was refused.', 'status': result['status']})
    try:
        body = json.loads(result.get('body') or '{}')
    except ValueError:
        body = {}
    return _state(source, kind, 'ok', {'status': result.get('status'),
                                       'answered': bool(body), 'bytes': result.get('bytes')})


def lookup(kind, value, sources=None, requester=None, resolver=None):
    """Every source that applies to this kind, in one answer."""
    if kind not in KINDS:
        raise ValueError('unknown kind')
    wanted = list(sources or SOURCES)
    answers = []
    for source in wanted:
        if source == 'rdap':
            answers.append(rdap(kind, value, requester=requester))
        elif source == 'dns':
            answers.append(dns(kind, value, resolver=resolver))
        else:
            answers.append(vendor(source, kind, value, requester=requester))
    return answers
