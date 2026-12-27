"""Outside sources, called for real, with the ones that need a key saying so.

Two sources work with no credential: RDAP, which answers who registered a domain or
holds an address range, and DNS, which answers where a name points right now. Three
named vendors need a key the operator supplies: VirusTotal, AbuseIPDB and URLhaus. A
lookup with no key returns state `no_key` and the name of the environment variable that
would turn it on, never a made-up answer.

Three states describe the lookup rather than the value, and none of them is ever cached,
because the answer would change the moment the account or the value's kind changed:

    no_key          no credential is configured
    not_applicable  this source does not answer for this kind of value
    rate_limited    the account's quota refused this request
    error           the source did not answer, or answered something unusable

Every request goes through the same SSRF guard the link checker uses, so a value cannot
be pointed at an internal address.
"""
from __future__ import annotations

import json
import os
import socket
from datetime import datetime, timezone

from .netguard import Blocked, fetch as guarded_fetch

# Two TLS hops (rdap.org then the registry) on a cold connection: five seconds, the link
# checker's budget, was not enough and the failure read like a dead source.
INTEL_TIMEOUT = 15

VENDORS = {
    'virustotal': ('VT_API_KEY', 'VirusTotal'),
    'abuseipdb': ('ABUSEIPDB_API_KEY', 'AbuseIPDB'),
    'urlhaus': ('URLHAUS_API_KEY', 'URLhaus'),
}
SOURCES = ('rdap', 'dns', 'virustotal', 'abuseipdb', 'urlhaus')
KINDS = ('domain', 'ip', 'url')
# Answers about this service, this account or the moment, not about the value: never
# cached, because the next attempt could honestly say something else.
UNCACHED_STATES = ('no_key', 'not_applicable', 'rate_limited', 'error')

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


def _fetch(target, requester=None, headers=None, method='GET', body=None):
    """The guarded fetch, keeping its own requester when the caller has none."""
    kwargs = {}
    if requester:
        kwargs['requester'] = requester
    if headers:
        kwargs['headers'] = headers
    if method != 'GET' or body is not None:
        kwargs['method'] = method
        kwargs['body'] = body
    return guarded_fetch(target, timeout=INTEL_TIMEOUT, **kwargs)


def _json(result):
    try:
        payload = json.loads(result.get('body') or '{}')
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def _epoch_date(stamp):
    if not stamp:
        return None
    try:
        return datetime.fromtimestamp(int(stamp), timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return None


def _registration(body):
    for event in body.get('events') or []:
        if isinstance(event, dict) and event.get('eventAction') == 'registration':
            return event.get('eventDate')
    return None


def rdap(kind, value, requester=None):
    """Who registered the name or holds the address, and when."""
    if kind not in ('domain', 'ip'):
        return _state('rdap', kind, 'not_applicable',
                      {'reason': 'RDAP answers domains and address ranges, not URLs.'})
    asked = value
    try:
        result = _fetch(f'https://rdap.org/{kind}/{asked}', requester)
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
    body = _json(result)
    if body is None:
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
        return _state('dns', kind, 'not_applicable',
                      {'reason': 'DNS answers names and addresses, not URLs.'})
    forward = resolver or socket.getaddrinfo
    try:
        answers = forward(value, None)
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


def _first_address(kind, value, resolver=None):
    """The address a name resolves to, for the sources that only speak addresses."""
    if kind == 'ip':
        return value, None
    answer = dns('domain', value, resolver=resolver)
    if answer['state'] != 'ok':
        return None, answer['state']
    for address in answer['body'].get('addresses', []):
        if ':' not in address:
            return address, None
    return None, 'not_found'


def _rate_limited(source, kind, result, note):
    return _state(source, kind, 'rate_limited',
                  {'status': result.get('status'), 'reason': note,
                   'retry_after': result.get('retry_after')})


def _virustotal(kind, value, key, requester):
    path = {'domain': 'domains', 'ip': 'ip_addresses', 'url': 'urls'}[kind]
    result = _fetch(f'https://www.virustotal.com/api/v3/{path}/{value}', requester,
                    headers={'x-apikey': key})
    status = result.get('status')
    if status == 429:
        return _rate_limited('virustotal', kind, result,
                             'VirusTotal allows 4 lookups a minute and 500 a day on the free tier; '
                             'this one was refused. Try again in a moment.')
    if status in (401, 403):
        return _state('virustotal', kind, 'error', {'status': status, 'reason': 'VirusTotal refused the key.'})
    if status == 404:
        return _state('virustotal', kind, 'not_found', {'status': 404, 'reason': 'VirusTotal has no record of this value.'})
    payload = _json(result)
    if payload is None or not isinstance(payload.get('data'), dict):
        return _state('virustotal', kind, 'error',
                      {'status': status, 'reason': 'VirusTotal did not answer with the record shape it documents.'})
    attributes = payload['data'].get('attributes') or {}
    stats = attributes.get('last_analysis_stats') or {}
    verdict = {
        'malicious': stats.get('malicious'),
        'suspicious': stats.get('suspicious'),
        'harmless': stats.get('harmless'),
        'undetected': stats.get('undetected'),
        'timeout': stats.get('timeout'),
    }
    # The count of engines is the sample every one of those numbers is out of: "0 malicious"
    # on its own reads like a clean file even when two engines answered and forty did not.
    engines = sum(v for v in verdict.values() if isinstance(v, int))
    flagged = sum(verdict[k] for k in ('malicious', 'suspicious') if isinstance(verdict[k], int))
    summary = {
        'status': status,
        'verdict': {k: v for k, v in verdict.items() if v is not None},
        'engines': engines or None,
        'flagged': flagged if engines else None,
        'reputation': attributes.get('reputation'),
        'categories': attributes.get('categories') or {},
        'last_analysis': _epoch_date(attributes.get('last_analysis_date')),
        'as_owner': attributes.get('as_owner'),
        'country': attributes.get('country'),
        'network': attributes.get('network'),
        'registrar': attributes.get('registrar'),
        'whois': attributes.get('whois_date') and _epoch_date(attributes.get('whois_date')),
        'tags': (attributes.get('tags') or [])[:6],
        'link': f"https://www.virustotal.com/gui/{path}/{value}",
    }
    if not summary['verdict']:
        summary['reason'] = 'VirusTotal has the record but has not analysed it yet.'
    return _state('virustotal', kind, 'ok', {k: v for k, v in summary.items() if v not in (None, {}, [])})


def _abuseipdb(kind, value, key, requester, address):
    result = _fetch(f'https://api.abuseipdb.com/api/v2/check?ipAddress={address}&maxAgeInDays=90',
                    requester, headers={'Key': key, 'Accept': 'application/json'})
    status = result.get('status')
    if status == 429:
        return _rate_limited('abuseipdb', kind, result,
                             'AbuseIPDB refused this request for rate; try again later.')
    if status in (401, 403):
        return _state('abuseipdb', kind, 'error', {'status': status, 'reason': 'AbuseIPDB refused the key.'})
    payload = _json(result)
    if status != 200 or payload is None:
        detail = ''
        if isinstance(payload, dict):
            errors = payload.get('errors') or []
            if errors and isinstance(errors[0], dict):
                detail = str(errors[0].get('detail') or errors[0].get('title') or '')[:200]
        return _state('abuseipdb', kind, 'error',
                      {'status': status, 'checked': address,
                       'reason': detail or 'AbuseIPDB did not answer with the shape it documents.'})
    data = payload.get('data') or {}
    reports = data.get('totalReports') or 0
    # Five reports is the floor a confidence score needs to mean anything: a percentage over
    # two reports is not a rate, and a reader who sees 0% beside 2 reports believes the
    # number, not the caveat.
    floor = 5
    score = data.get('abuseConfidenceScore') if reports >= floor else None
    summary = {
        'status': status,
        'checked': address,
        'resolved_from': value if address != value else None,
        'abuse_confidence': score,
        'reports_floor': floor,
        'reports': reports,
        'reporters': data.get('numDistinctUsers'),
        'reports_window_days': 90,
        'country': data.get('countryCode'),
        'usage': data.get('usageType'),
        'isp': data.get('isp'),
        'domain': data.get('domain'),
        'last_reported': data.get('lastReportedAt'),
        'whitelisted': data.get('isWhitelisted'),
        'link': f'https://www.abuseipdb.com/check/{address}',
    }
    if not reports:
        summary['reason'] = 'no abuse reports against this address in the last 90 days'
    elif score is None:
        summary['reason'] = (f'confidence withheld: {reports} '
                             f'{"report is" if reports == 1 else "reports are"} below the {floor} a rate needs')
    return _state('abuseipdb', kind, 'ok', {k: v for k, v in summary.items() if v is not None})


def _urlhaus(kind, value, key, requester):
    if kind == 'url':
        endpoint, field, payload_body = 'url', 'url', value
    else:
        endpoint, field, payload_body = 'host', 'host', value
    form = f'{field}={payload_body}'.encode()
    result = _fetch(f'https://urlhaus-api.abuse.ch/v1/{endpoint}/', requester,
                    headers={'Auth-Key': key, 'Accept': 'application/json',
                             'Content-Type': 'application/x-www-form-urlencoded'},
                    method='POST', body=form)
    status = result.get('status')
    if status == 429:
        return _rate_limited('urlhaus', kind, result,
                             'abuse.ch throttled this request; its fair-use notice allows up to 72 hours '
                             'of throttling after unusually high volume.')
    if status in (401, 403):
        return _state('urlhaus', kind, 'error', {'status': status, 'reason': 'URLhaus refused the Auth-Key.'})
    payload = _json(result)
    if payload is None:
        return _state('urlhaus', kind, 'error',
                      {'status': status, 'reason': 'URLhaus did not answer with JSON.'})
    query = str(payload.get('query_status') or '').lower()
    if query in ('no_results', 'not_found'):
        return _state('urlhaus', kind, 'not_found',
                      {'status': status, 'reason': 'abuse.ch has no record of this value.'})
    if query in ('unknown_auth_key', 'no_auth_key', 'missing_auth_key', 'unauthorized'):
        return _state('urlhaus', kind, 'error', {'status': status, 'reason': 'URLhaus refused the Auth-Key.'})
    if query != 'ok':
        return _state('urlhaus', kind, 'error',
                      {'status': status, 'reason': f"URLhaus answered {query or 'nothing'}."})
    urls = payload.get('urls') or []
    online = [u for u in urls if isinstance(u, dict) and str(u.get('url_status')).lower() == 'online']
    first = (online or [u for u in urls if isinstance(u, dict)] or [{}])[0]
    summary = {
        'status': status,
        'listed': True,
        'query': query,
        'looked_up': endpoint,
        'url_count': len(urls) if urls else payload.get('url_count'),
        'online_count': len(online) if urls else None,
        'threat': first.get('threat') or payload.get('threat'),
        'url_status': first.get('url_status') or payload.get('url_status'),
        'tags': (first.get('tags') or payload.get('tags') or [])[:6],
        'date_added': first.get('date_added') or payload.get('date_added'),
        'blacklists': payload.get('blacklists') or {},
        'link': first.get('urlhaus_reference') or f'https://urlhaus.abuse.ch/host/{value}/',
    }
    return _state('urlhaus', kind, 'ok', {k: v for k, v in summary.items() if v not in (None, {}, [])})


def vendor(source, kind, value, requester=None, resolver=None):
    """A key-gated vendor: real when the key is set, `no_key` when it is not.

    Applicability is settled before the key is looked for: a source that cannot answer
    for this kind of value says so whether or not a credential exists, because the
    answer would be the same either way.
    """
    variable, label = VENDORS[source]
    address = None
    if source == 'abuseipdb':
        if kind == 'url':
            return _state('abuseipdb', kind, 'not_applicable',
                          {'reason': 'AbuseIPDB answers addresses, not URLs.'})
        address, failure = _first_address(kind, value, resolver=resolver)
        if address is None:
            if failure == 'not_found':
                return _state('abuseipdb', kind, 'not_applicable',
                              {'reason': 'AbuseIPDB answers addresses, and this name did not resolve to one.'})
            return _state('abuseipdb', kind, 'error',
                          {'reason': 'The name could not be resolved, so no address could be checked.'})
    key = os.environ.get(variable, '').strip()
    if not key:
        return _state(source, kind, 'no_key', {'variable': variable, 'label': label})
    try:
        if source == 'virustotal':
            return _virustotal(kind, value, key, requester)
        if source == 'abuseipdb':
            return _abuseipdb(kind, value, key, requester, address)
        return _urlhaus(kind, value, key, requester)
    except Blocked as exc:
        return _state(source, kind, 'error', {'reason': str(exc)})
    except Exception as exc:  # noqa: BLE001 - the answer is the failure, not a crash
        return _state(source, kind, 'error', {'reason': f'{type(exc).__name__}: {exc}'[:200]})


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
            answers.append(vendor(source, kind, value, requester=requester, resolver=resolver))
    return answers
