"""Take credentials out of a URL before it is written into a file that travels.

The URL in a reported message is often the most sensitive string in it: a session
token in a query parameter, a password reset code, a signed link that is itself
the credential. PhishScope prints the host in its analyst-facing output, which is
enough to act on and carries none of that. The machine-readable payload is
different: it is built to be copied into a case queue, a SIEM or a file, so it
carried the whole string, query string and all.

This module redacts on the way out. Nothing here touches scoring: the engine sees
the raw URL, groups campaigns on it and de-duplicates on it, and only the
serialised form changes.

What is redacted, and why not more:

- the value of a query parameter whose name names a credential (``token``,
  ``session``, ``password``, ``signature`` ...), matched on the name's own words
  so ``access_token`` and ``X-Amz-Signature`` are caught and ``zipcode`` is not;
- a path segment that has the shape of a token rather than a word: long, mixed
  case, with a digit, or a long hex or base64 run;
- any userinfo in front of the host.

Everything else is kept, on purpose. Redacting ``user=bob`` would destroy the
parameter shape an analyst compares across cases and would teach people to run
with ``--include-raw-urls`` permanently, which protects nobody. Each redaction
carries the length of what it replaced, ``[redacted:11 chars]``, so nobody reads a
shared file and believes the capture contained that literal text.
"""

from __future__ import annotations

import re

# Matched against the words a parameter name is made of, not the whole name:
# "access_token" and "X-Amz-Signature" split into words that hit, "zipcode" does not.
SENSITIVE_WORDS = frozenset({
    "token", "key", "apikey", "auth", "authorization", "session", "sessionid", "sid",
    "password", "passwd", "pwd", "otp", "sig", "signature", "code", "access", "credential",
    "credentials", "creds", "secret", "jwt", "bearer", "nonce", "ticket", "pin", "cookie",
})

SPLIT = re.compile(r"[^A-Za-z0-9]+")
HEX = re.compile(r"^[0-9a-fA-F]+$")


def _marker(value: str) -> str:
    return "[redacted:%d chars]" % len(value)


def _sensitive_name(name: str) -> bool:
    words = [word.lower() for word in SPLIT.split(name) if word]
    if any(word in SENSITIVE_WORDS for word in words):
        return True
    joined = "".join(words)
    return joined in SENSITIVE_WORDS or joined.endswith("token") or joined.endswith("secret")


def _token_shaped(segment: str) -> bool:
    """A path segment that looks like a credential rather than a word."""
    if len(segment) < 16:
        return False
    if HEX.match(segment) and len(segment) >= 24:
        return True
    has_upper = any(char.isupper() for char in segment)
    has_lower = any(char.islower() for char in segment)
    has_digit = any(char.isdigit() for char in segment)
    if has_digit and has_upper and has_lower:
        return True
    return len(segment) >= 24 and (has_digit or "=" in segment or "+" in segment or "/" in segment)


def redact_url(url: str) -> tuple[str, dict]:
    """Return the URL with credential-bearing parts replaced, and what was replaced."""
    counts = {"total": 0, "query_values": 0, "path_segments": 0, "userinfo": 0}
    if not url:
        return url, counts
    rest = url
    scheme = ""
    if "://" in rest:
        scheme, rest = rest.split("://", 1)
        scheme += "://"
    authority, _, tail = rest.partition("/")
    if "@" in authority:
        userinfo, _, host = authority.rpartition("@")
        authority = _marker(userinfo) + "@" + host
        counts["userinfo"] += 1
        counts["total"] += 1
    path, _, query = tail.partition("?")
    if path:
        segments = path.split("/")
        for index, segment in enumerate(segments):
            if _token_shaped(segment):
                segments[index] = _marker(segment)
                counts["path_segments"] += 1
                counts["total"] += 1
        path = "/".join(segments)
    if query:
        parts = []
        for part in query.split("&"):
            if not part:
                parts.append(part)
                continue
            name, sep, value = part.partition("=")
            if sep and value and _sensitive_name(name):
                parts.append(name + "=" + _marker(value))
                counts["query_values"] += 1
                counts["total"] += 1
            else:
                parts.append(part)
        query = "&".join(parts)
    rebuilt = scheme + authority
    if path or tail.startswith("/"):
        rebuilt += "/" + path
    if query:
        rebuilt += "?" + query
    return rebuilt, counts


def redact_payload(payload: dict, raw: bool = False) -> tuple[dict, dict]:
    """Redact every URL in an analysis payload. Returns the payload and the counts.

    The payload is copied rather than mutated, so a caller that wants the raw
    string for its own work still has it.
    """
    total = {"total": 0, "query_values": 0, "path_segments": 0, "userinfo": 0, "urls": 0}
    if raw or not isinstance(payload, dict):
        return payload, total
    urls = payload.get("urls")
    if not isinstance(urls, list):
        return payload, total
    cleaned = []
    for record in urls:
        if not isinstance(record, dict):
            cleaned.append(record)
            continue
        record = dict(record)
        redacted, counts = redact_url(record.get("url") or "")
        if counts["total"]:
            record["url"] = redacted
            total["urls"] += 1
            for key, value in counts.items():
                total[key] += value
        cleaned.append(record)
    out = dict(payload)
    out["urls"] = cleaned
    if total["total"]:
        out["url_redactions"] = total
    return out, total
