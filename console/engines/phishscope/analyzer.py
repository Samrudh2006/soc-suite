"""The triage engine: one call turns raw .eml bytes into a full analysis."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import attachments as attachments_mod
from . import intel
from . import auth as auth_mod
from . import content as content_mod
from . import campaign, scoring
from . import urls as urls_mod
from .eml import list_domains, parse_date, parse_email
from .htmlscan import scan_html

__version__ = "1.0.2"


@dataclass
class Analysis:
    source: str
    score: int
    verdict: str
    action: str
    parsed: object
    auth: object
    content: object
    urls: list
    attachments: list
    findings: list
    score_detail: dict
    elapsed_ms: float = 0.0
    version: str = __version__

    # -- serialisation ---------------------------------------------------
    def to_dict(self) -> dict:
        email = self.parsed
        return {
            "tool": {"name": "phishscope", "version": self.version},
            "source": self.source,
            "score": self.score,
            "verdict": self.verdict,
            "action": self.action,
            "email": email.to_dict(),
            "authentication": self.auth.to_dict(),
            "content": self.content.to_dict(),
            "urls": [u.to_dict() for u in self.urls],
            "attachments": self.attachments,
            "campaign": {"keys": campaign.keys(self)},
            "findings": [f.to_dict() for f in self.findings],
            "score_detail": self.score_detail,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }

    @property
    def top_reasons(self) -> list:
        positive = [f for f in self.findings if f.points > 0]
        return positive[:5]


def analyze_bytes(raw: bytes, source: str = "<memory>", live_dns: bool = False) -> Analysis:
    started = time.perf_counter()
    parsed = parse_email(raw)
    html = scan_html(parsed.html_body) if parsed.html_body else None

    auth = auth_mod.assess(parsed, raw=raw, live_dns=live_dns)
    # Mail older than 2016 predates universal TLS; scoring plain http:// there
    # says more about the era than about the sender.
    sent = parse_date(parsed.date)
    legacy_http = bool(sent and sent.year < 2016)
    # Sender of record: the From domain plus any domain the mailing list itself
    # owns. List mail is often posted from a personal address, so without this a
    # list's own links look third-party.
    own_domains = {intel.registrable_domain(parsed.from_domain or "")}
    for host in list_domains(parsed):
        own_domains.add(intel.registrable_domain(host))
    own_domains.discard("")
    url_records = urls_mod.extract_urls(parsed, html, legacy_http=legacy_http, own_domains=own_domains)
    content = content_mod.assess(parsed, html, url_records, own_domains=own_domains)

    att_results = []
    for att in parsed.attachments:
        result = attachments_mod.inspect_attachment(att)
        att_results.append(result)

    score = scoring.combine(auth, content, url_records, att_results)

    return Analysis(
        source=source,
        score=score.score,
        verdict=score.verdict,
        action=score.action,
        parsed=parsed,
        auth=auth,
        content=content,
        urls=url_records,
        attachments=att_results,
        findings=score.findings,
        score_detail=score.to_dict(),
        elapsed_ms=(time.perf_counter() - started) * 1000,
    )


def analyze_file(path: str, live_dns: bool = False) -> Analysis:
    with open(path, "rb") as fh:
        raw = fh.read()
    return analyze_bytes(raw, source=path, live_dns=live_dns)
