"""URL extraction and per-URL analysis.

Every URL in a message is normalised, attributed to where it was found
(anchor, image, form action, plain text, header) and checked against the
offline reputation tables. Each check emits a flag code plus a human note so
the analyst report can explain itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from . import intel
from .eml import ParsedEmail, body_urls
from .htmlscan import HTMLScanResult

_TRAILING = ".,;:!?)]}'\""


@dataclass
class URLRecord:
    raw: str
    source: str
    scheme: str = ""
    host: str = ""
    registrable: str = ""
    path: str = ""
    query: str = ""
    anchor_text: str = ""
    flags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    score: int = 0

    def add(self, flag: str, note: str, points: int) -> None:
        self.flags.append(flag)
        self.notes.append(note)
        self.score += points

    def to_dict(self) -> dict:
        return {
            "url": self.raw,
            "source": self.source,
            "host": self.host,
            "registrable_domain": self.registrable,
            "anchor_text": self.anchor_text,
            "flags": self.flags,
            "notes": self.notes,
            "score": self.score,
        }


def _clean(url: str) -> str:
    url = (url or "").strip().strip("<>").rstrip(_TRAILING)
    return url.replace("\r", "").replace("\n", "")


def _is_http(url: str) -> bool:
    low = url.lower()
    return low.startswith("http://") or low.startswith("https://") or low.startswith("//")


def _brand_hit(label_text: str) -> tuple[str, tuple[str, ...]] | None:
    """Find a brand token in a host label or path segment.

    Two ways to match, and only two: the brand is a token of its own, or it is
    spelled across adjacent tokens because the kit inserted a separator
    ("pay-pal", "micro soft"). The separator tolerance used to be a substring
    search over the joined text, which matched a brand inside any word that
    happened to contain it: "/network/sales/purchase.pxt" on rhn.redhat.com
    carried "chase" and scored as a Chase phish (+9), and a Hotmail theme GIF
    at "/themes/pby/img/mail/mlstar.gif" carried "gmail" across "img"+"mail".
    Six of the seventy hard_ham messages were flagged, and those two were among
    the causes.
    """
    text = re.sub(r"[^a-z0-9]+", " ", label_text.lower()).strip()
    tokens = text.split()
    for brand, domains in intel.BRANDS.items():
        if brand in tokens:
            return brand, domains
        if len(brand) < 5:
            continue
        for i in range(len(tokens)):
            joined = ""
            for j in range(i, min(i + 3, len(tokens))):
                joined += tokens[j]
                if joined == brand:
                    return brand, domains
                if len(joined) >= len(brand):
                    break
    return None


def _skeleton(text: str) -> str:
    """Collapse common homoglyph tricks to ascii lookalikes."""
    table = {
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
        "rn": "m", "vv": "w", "l": "i", "ii": "u",
    }
    out = text.lower()
    for k, v in table.items():
        out = out.replace(k, v)
    return re.sub(r"[^a-z]", "", out)


# Suffixes we accept on a *schemeless* value. Documentation and mailing-list
# HTML is full of anchors whose href is a bare token (``auto.commit.interval.ms``,
# ``client.id``); the last label of such a token often happens to be a real ccTLD
# (``.ms`` Montserrat, ``.id`` Indonesia), so a plain "does it end in a TLD" test
# invents links that nobody can click. A schemeless value is only treated as a
# link when its suffix is one people actually write bare.
COMMON_SUFFIXES = {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "dev", "app", "ai",
    "co", "info", "biz", "xyz", "cloud", "tech", "online", "site", "shop", "store",
    "uk", "de", "fr", "nl", "se", "no", "dk", "fi", "pl", "es", "it", "ch", "at",
    "be", "ie", "pt", "ca", "us", "au", "nz", "jp", "cn", "in", "sg", "hk", "tw",
    "kr", "br", "mx", "ar", "za", "ru", "ua", "tr", "il", "ae", "sa",
}


AMBIGUOUS_UNIT_SUFFIXES = {"ms", "id"}


def looks_like_url(value: str) -> bool:
    """Is this value a link at all, or a bare token that merely contains dots?

    Documentation and mailing-list HTML is full of anchors whose href is a
    configuration key (``http://session.timeout.ms``). Those carry a scheme and
    dotted labels, so neither "starts with http" nor "ends in a TLD" is enough:
    ``.ms`` and ``.id`` are real ccTLDs as well as the last label of a Kafka
    setting. A value counts as a link when it has a path or query, a www. prefix,
    userinfo, or a bare host whose suffix people actually write.
    """
    low = (value or "").strip().lower()
    if not low:
        return False
    for prefix in ("http://", "https://", "//"):
        if low.startswith(prefix):
            low = low[len(prefix):]
            break
    if low.startswith("www."):
        return True
    if "/" in low or "?" in low or "#" in low:
        return True
    head = low.split("/")[0]
    if "@" in head:
        return True
    labels = [label for label in head.split(".") if label]
    if len(labels) < 2:
        return False
    suffix = labels[-1]
    if ".".join(labels[-2:]) in intel.MULTI_LABEL_SUFFIXES:
        return len(labels) <= 3
    if suffix in AMBIGUOUS_UNIT_SUFFIXES:
        return False
    return suffix in COMMON_SUFFIXES


def analyze_url(record: URLRecord, legacy_http: bool = False, own_domains: set[str] | None = None) -> URLRecord:
    raw = record.raw
    low = raw.lower()
    if low.startswith("data:"):
        record.add("data_uri", "data: URI instead of a normal link", 6)
        return record

    if not _is_http(raw):
        return record

    candidate = raw if raw.startswith("http") else "http:" + raw
    try:
        parts = urlsplit(candidate)
    except ValueError:
        record.add("unparseable", "URL could not be parsed", 2)
        return record

    record.scheme = (parts.scheme or "").lower()
    try:
        host = (parts.hostname or "").lower().strip(".")
    except ValueError:
        record.add("unparseable", "URL host could not be parsed", 3)
        return record
    try:
        port = parts.port
    except ValueError:
        port = None
        record.add("unparseable", "URL has a malformed port", 2)
    record.host = host
    record.registrable = intel.registrable_domain(host)
    record.path = unquote(parts.path or "")
    record.query = parts.query or ""

    own = own_domains or set()
    if record.scheme == "http" and not legacy_http and record.registrable not in own:
        # A plain-http link back to the sender's own domain is how ordinary list
        # and documentation mail links to itself; it says nothing about intent.
        record.add("no_tls", "plain http:// link", 3)

    # credentials smuggled into the authority: http://brand.com@evil.tld/
    netloc = parts.netloc or ""
    if "@" in netloc:
        record.add("userinfo", "URL hides the real host behind an @ sign", 12)

    if intel._looks_like_ip(host):
        record.add("ip_literal", "bare IP host", 12)

    if host.startswith("xn--") or ".xn--" in host:
        record.add("punycode", "internationalised (punycode) hostname", 8)

    if record.registrable in intel.URL_SHORTENERS:
        record.add("shortener", "link shortener hides the destination", 5)

    # Free hosting / object storage is checked by host suffix, not by
    # registrable domain: platforms such as vercel.app, pages.dev and
    # workers.dev are treated as public suffixes, so the registrable domain of
    # a tenant is the tenant itself and an equality check never matches.
    free_host = next(
        (d for d in intel.FREE_HOSTING if host == d or host.endswith("." + d)), None
    )
    if free_host:
        record.add("free_host", f"free hosting / file share domain ({free_host})", 7)

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in intel.HIGH_ABUSE_TLDS:
        record.add("suspicious_tld", f"high-abuse TLD .{tld}", 7)
    elif tld in intel.MODERATE_ABUSE_TLDS:
        record.add("moderate_tld", f"frequently abused TLD .{tld}", 3)

    labels = host.split(".") if host else []
    if len(labels) >= 5:
        record.add("deep_subdomain", f"{len(labels)} host labels", 3)

    # brand impersonation: brand appears in the host but the registrable
    # domain is not one the brand owns.
    brand_in_host = _brand_hit(host.replace(".", " "))
    if brand_in_host:
        brand, official = brand_in_host
        if not any(record.registrable == d or record.registrable.endswith("." + d) for d in official):
            record.add(
                "brand_lookalike_host",
                f"host carries the '{brand}' brand but is not a {brand} domain",
                16,
            )

    # homoglyph / typo squatting against a brand (paypa1.com, rnicrosoft.com)
    if record.registrable and brand_in_host is None:
        reg_label = record.registrable.split(".")[0]
        skel = _skeleton(reg_label)
        for brand in intel.BRANDS:
            if len(brand) >= 5 and skel == _skeleton(brand) and reg_label != brand:
                record.add("typosquat", f"'{reg_label}' imitates '{brand}'", 14)
                break

    path_query = (record.path + "?" + record.query).lower()
    tokens = [t for t in intel.CREDENTIAL_URL_TOKENS if t in path_query]
    if tokens:
        record.add(
            "credential_path",
            "credential-harvest wording in path: " + ", ".join(sorted(set(tokens))[:4]),
            5,
        )

    brand_in_path = _brand_hit(record.path.replace("/", " ").replace("-", " ").replace("_", " "))
    if brand_in_path:
        brand, official = brand_in_path
        # Independent of the host check: a tenant host such as
        # <user>.github.io carries "github" as a brand token, which used to
        # suppress the path check for /docusign/ and friends entirely.
        host_brand = brand_in_host[0] if brand_in_host else None
        owned = any(
            record.registrable == d or record.registrable.endswith("." + d) for d in official
        )
        if not owned and host_brand != brand:
            record.add(
                "brand_in_path",
                f"path references '{brand}' on a non-{brand} domain",
                9,
            )

    # Credential wording in a subdomain label: the kit pages behind
    # verification-resource-center.vercel.app carry the lure in the host, not
    # the path, so the path-only check above never sees it.
    sub_labels = labels[:-2] if len(labels) > 2 else []
    if free_host:
        sub_labels = [lb for lb in labels if lb != free_host and not free_host.endswith("." + lb)]
    # Whole-label matching only: "techupdate.zdnet.com" must not read as an
    # "update" lure, while "verification-resource-center.vercel.app" must.
    sub_words = {w for label in sub_labels for w in re.split(r"[^a-z0-9]+", label.lower()) if w}
    if sub_words and not brand_in_host:
        host_tokens = [t for t in intel.CREDENTIAL_URL_TOKENS if t in sub_words]
        if host_tokens:
            record.add(
                "credential_host",
                "credential wording in host: " + ", ".join(sorted(set(host_tokens))[:3]),
                5,
            )

    for key, _value in parse_qsl(record.query, keep_blank_values=True):
        if key.lower() in intel.REDIRECT_PARAMS and _value.lower().startswith(("http", "//")):
            record.add("open_redirect", "link bounces through a redirect parameter", 6)
            break

    if re.search(r"%[0-9a-f]{2}%[0-9a-f]{2}", low) or re.search(r"\\x[0-9a-f]{2}", low):
        record.add("encoded_path", "heavily encoded URL", 3)

    if port and port not in (80, 443):
        record.add("nonstandard_port", f"non-standard port {port}", 5)

    if len(host) > 45:
        record.add("long_host", "unusually long hostname", 2)

    # Random-looking registrable label: phishing infrastructure is often
    # freshly generated (hjrmsdzxasgyxeu.com), while real brands are words.
    reg_label = (record.registrable or "").split(".")[0]
    if len(reg_label) >= 10 and reg_label.isalpha():
        vowels = sum(1 for ch in reg_label if ch in "aeiou")
        if vowels / len(reg_label) < 0.22 or re.search(r"[bcdfghjklmnpqrstvwxz]{5,}", reg_label):
            record.add("random_domain", f"random-looking domain label '{reg_label}'", 6)
    if re.search(r"\d{4,}", reg_label):
        record.add("numeric_domain", f"domain label carries a long number '{reg_label}'", 4)

    # anchor text that shows one domain but links to another
    anchor = (record.anchor_text or "").strip()
    if anchor:
        anchor_urls = re.findall(r"(?:https?://)?([a-z0-9][a-z0-9\-\.]+\.[a-z]{2,})", anchor, re.I)
        for shown in [s for s in anchor_urls if looks_like_url(s)]:
            shown_dom = intel.registrable_domain(shown.lower())
            if shown_dom and record.registrable and shown_dom != record.registrable:
                record.add(
                    "display_mismatch",
                    f"display text {shown_dom} points elsewhere",
                    14,
                )
                break

    return record


def extract_urls(parsed: ParsedEmail, html: HTMLScanResult | None = None,
                 legacy_http: bool = False, own_domains: set[str] | None = None) -> list[URLRecord]:
    """Harvest every URL in the message, de-duplicated by raw value."""
    found: list[URLRecord] = []
    seen: set[str] = set()

    def push(raw: str, source: str, anchor_text: str = "") -> None:
        raw = _clean(raw)
        if not raw or raw.startswith(("#", "mailto:", "tel:", "cid:")):
            return
        if not looks_like_url(raw):
            return
        key = raw.lower()
        if key in seen:
            # keep the richest context for duplicates
            if anchor_text:
                for rec in found:
                    if rec.raw.lower() == key and not rec.anchor_text:
                        rec.anchor_text = anchor_text
            return
        seen.add(key)
        found.append(URLRecord(raw=raw, source=source, anchor_text=anchor_text))

    if html is not None:
        for anchor in html.anchors:
            if anchor.href:
                push(anchor.href, "html_anchor", anchor.text)
        for src in html.images:
            push(src, "html_image")
        for src in html.iframes:
            push(src, "html_iframe")
        for form in html.forms:
            if form.action:
                push(form.action, "html_form")

    for url in body_urls(parsed):
        push(url, "text_body")

    for header in ("List-Unsubscribe", "List-Help", "Content-Base"):
        for value in parsed.header_all(header):
            for url in re.findall(r"https?://[^\s<>]+", value):
                push(url, f"header:{header}")

    for record in found:
        analyze_url(record, legacy_http=legacy_http, own_domains=own_domains)
    return found


def summarize_urls(records: list[URLRecord]) -> dict:
    hosts = {r.registrable for r in records if r.registrable}
    return {
        "count": len(records),
        "unique_hosts": len(hosts),
        "hosts": sorted(hosts)[:40],
        "max_score": max((r.score for r in records), default=0),
        "flagged": [r.to_dict() for r in records if r.flags],
    }
