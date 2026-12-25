"""Guarded outbound fetches: refuse anything that could reach the host's own network."""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_BYTES = 64 * 1024
TIMEOUT = 5
MAX_HOPS = 3
ALLOWED_SCHEMES = {'http', 'https'}
# Ports a reviewer would call legitimate for a link check. Anything else is refused
# so the endpoint cannot be used to probe arbitrary services on an allowed host.
ALLOWED_PORTS = {80, 443, 8080, 8443}


class Blocked(ValueError):
    """A URL the guard refuses, with a reason safe to show a user."""


@dataclass(frozen=True)
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    addresses: tuple[str, ...]


def _forbidden(address: str) -> str | None:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _forbidden(str(ip.ipv4_mapped))
    if ip.is_loopback:
        return 'loopback address'
    if ip.is_link_local:
        return 'link-local address'
    if ip.is_unspecified:
        return 'unspecified address'
    if ip.is_multicast:
        return 'multicast address'
    if ip.is_reserved:
        return 'reserved address'
    if ip.is_private:
        return 'private address'
    return None


def resolve(host: str, port: int) -> tuple[str, ...]:
    """Every address the name resolves to. Patched in tests to model each class."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise Blocked('That host name does not resolve.') from exc
    addresses = tuple(dict.fromkeys(info[4][0] for info in infos))
    if not addresses:
        raise Blocked('That host name does not resolve.')
    return addresses


def validate(url: str, resolver=resolve) -> Target:
    if not isinstance(url, str) or len(url) > 2000:
        raise Blocked('Give one http or https URL.')
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise Blocked('Only http and https URLs are checked.')
    if parts.username or parts.password:
        raise Blocked('Remove the user name and password from the URL.')
    host = (parts.hostname or '').strip('.').lower()
    if not host:
        raise Blocked('That URL has no host.')
    if host in {'localhost', 'localhost.localdomain'} or host.endswith('.localhost'):
        raise Blocked('Local host names are not checked.')
    port = parts.port or (443 if parts.scheme.lower() == 'https' else 80)
    if port not in ALLOWED_PORTS:
        raise Blocked('Only ports 80, 443, 8080 and 8443 are checked.')
    try:
        ipaddress.ip_address(host)
        addresses = (host,)
    except ValueError:
        addresses = resolver(host, port)
    for address in addresses:
        reason = _forbidden(address)
        if reason:
            raise Blocked(f'That address is a {reason}, so it is not fetched.')
    # The query string is part of the request: an API asks its question there, and
    # dropping it turned "check this address" into "check nothing" (a 422 from AbuseIPDB).
    path = parts.path or '/'
    if parts.query:
        path = f'{path}?{parts.query}'
    return Target(parts.geturl(), parts.scheme.lower(), host, port, path, tuple(addresses))


def _request(target: Target, headers: dict | None = None, timeout: float = TIMEOUT,
             method: str = 'GET', body: bytes | None = None) -> tuple[int, dict, bytes]:
    connection = (http.client.HTTPSConnection(target.host, target.port, timeout=timeout,
                                              context=ssl.create_default_context())
                  if target.scheme == 'https'
                  else http.client.HTTPConnection(target.host, target.port, timeout=timeout))
    try:
        sent = {'User-Agent': 'soc-suite-linkcheck/1', 'Accept': 'text/html,*/*;q=0.1'}
        if method == 'GET' and body is None:
            # The link checker asks for the first bytes of a page; a POST to an API is a
            # question and wants the whole answer.
            sent['Range'] = f'bytes=0-{MAX_BYTES - 1}'
        sent.update(headers or {})
        connection.request(method, target.path, body=body, headers=sent)
        response = connection.getresponse()
        body = response.read(MAX_BYTES)
        return response.status, dict(response.getheaders()), body
    except TimeoutError as exc:
        raise Blocked(f'That URL did not answer within {timeout:g}s.') from exc
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise Blocked('That URL could not be fetched.') from exc
    finally:
        connection.close()


def fetch(url: str, resolver=resolve, requester=_request, headers: dict | None = None,
          timeout: float = TIMEOUT, method: str = 'GET', body: bytes | None = None) -> dict:
    """Fetch one URL, re-validating every redirect hop and never following a blocked one."""
    hops, seen = [], set()
    current = url
    for _ in range(MAX_HOPS + 1):
        target = validate(current, resolver)
        if target.url in seen:
            raise Blocked('That URL redirects to itself.')
        seen.add(target.url)
        if method != 'GET' or body is not None:
            status, response_headers, raw = (
                requester(target, headers, timeout, method, body) if requester is _request
                else requester(target, headers, method, body))
        elif requester is _request:
            status, response_headers, raw = (requester(target, headers, timeout) if headers
                                             else requester(target, timeout=timeout))
        else:
            status, response_headers, raw = (requester(target, headers) if headers
                                             else requester(target))
        hops.append({'url': target.url, 'status': status})
        if status in {301, 302, 303, 307, 308} and method != 'GET':
            # A redirect on a POST is not something to replay a body into.
            return {'url': target.url, 'status': status, 'bytes': len(raw),
                    'content_type': response_headers.get('Content-Type', ''), 'redirects': hops,
                    'addresses': list(target.addresses), 'retry_after': response_headers.get('Retry-After'),
                    'body': raw.decode('utf-8', 'replace')}
        if status in {301, 302, 303, 307, 308}:
            location = response_headers.get('Location') or response_headers.get('location')
            if not location:
                raise Blocked('That redirect has no destination.')
            current = location if location.startswith(('http://', 'https://')) else \
                f'{target.scheme}://{target.host}{location}'
            continue
        return {'url': target.url, 'status': status, 'bytes': len(raw),
                'content_type': response_headers.get('Content-Type', ''), 'redirects': hops,
                'addresses': list(target.addresses), 'retry_after': response_headers.get('Retry-After'),
                'body': raw.decode('utf-8', 'replace')}
    raise Blocked(f'That URL redirected more than {MAX_HOPS} times.')
