"""Human-readable and machine-readable output for one analysis."""

from __future__ import annotations

from .redact import redact_payload

import html
import json
from typing import Any

BAR_WIDTH = 28


def _bar(score: int) -> str:
    filled = int(round(BAR_WIDTH * score / 100))
    return "[" + "#" * filled + "." * (BAR_WIDTH - filled) + "]"


def _fmt(value: Any) -> str:
    if value is None or value == "":
        return "-"
    return str(value)


EVIDENCE_PREVIEW_CHARS = 200


def _width(value, width: int) -> str:
    """A score padded to a width without asserting it is an int.

    ``{:3d}`` raises on a float, and a score that is an int today is one code change
    away from being a float tomorrow. ``:3.0f`` prints an int exactly as ``:3d`` did.
    """
    try:
        return f"{float(value):{width}.0f}"
    except (TypeError, ValueError):
        return str(value)


def _argue(finding, use_contribution: bool) -> str:
    """The number a reader should see beside a finding in its group.

    In a group headed "against the verdict", a ``+2`` reads as a contradiction. The
    static points belong to the code's own scale; the contribution is what the model
    did with it, and that is the number that argues. Without a model every
    contribution is zero, so the static points are the only thing there is.
    """
    if use_contribution:
        return f"{finding.contribution:+.2f}"
    return _points(finding.points)


def _directions(findings):
    """Split findings by the way they argue: for the verdict, against it, or neither.

    A reader who sees one list of signed numbers has to work out for themselves that
    a minus sign means "this evidence argues the message is fine". Grouped, the same
    evidence reads as an argument in both directions, which is what it is.
    """
    for_ = [f for f in findings if f.direction == "for"]
    against = [f for f in findings if f.direction == "against"]
    neutral = [f for f in findings if f.direction == "neutral"]
    for_.sort(key=lambda f: (-f.contribution, -f.points))
    against.sort(key=lambda f: (f.contribution, f.points))
    return for_, against, neutral


def _points(value) -> str:
    """Points as a signed number, with no decimal when there is nothing after it.

    A weighted evidence code can carry a fractional score, and formatting those with
    ``:+d`` raised "Unknown format code 'd' for object of type 'float'" and took the
    whole markdown report down for any message that had one.
    """
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    if number != int(number):
        return f"{number:+.1f}"
    return f"{int(number):+d}"


def _md(value: Any) -> str:
    """Escape a value for a Markdown document that may be rendered as HTML.

    The subject, the display name and every link and attachment name come from
    the message, which is written by whoever sent it. A report pasted into
    GitHub, Confluence or a wiki renders inline HTML, so a subject containing
    <script> has to arrive as text.
    """
    text = html.escape(str(value), quote=False)
    # A newline inside a quoted value ends the line it sits on, and whatever follows
    # starts a new one at document level: a heading, a fence, a table. The value comes
    # from the message, so that would be the sender choosing the document's structure.
    return text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")


def _cell(value: Any) -> str:
    """A value inside a Markdown table cell: no pipe may close the cell early."""
    return _md(value).replace("|", "\\|")


def _clip(text: str, limit: int = EVIDENCE_PREVIEW_CHARS) -> str:
    """One line of evidence, short enough to read.

    A finding can quote something enormous - a tracking URL or a data: URI runs
    to hundreds of kilobytes - and the human report used to print all of it.
    The JSON output keeps the full value; this is only the rendering.
    """
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    return text[:limit] + " ... (%d characters)" % len(text)


def render_text(analysis) -> str:
    email = analysis.parsed
    auth = analysis.auth
    lines: list[str] = []
    lines.append("=" * 74)
    lines.append(f"PhishScope triage  {_width(analysis.score, 3)}/100  {_bar(analysis.score)}  "
                 f"{analysis.verdict.upper()}")
    lines.append("=" * 74)
    lines.append(f"source      : {analysis.source}")
    lines.append(f"from        : {email.from_display} <{email.from_address}>")
    lines.append(f"reply-to    : {', '.join(email.reply_to) or '-'}")
    lines.append(f"return-path : {email.return_path or '-'}")
    lines.append(f"subject     : {email.subject or '-'}")
    lines.append(f"date        : {email.date or '-'}")
    lines.append(f"message-id  : {email.message_id or '-'}")
    lines.append("")

    lines.append("Authentication")
    spf = auth.spf
    dmarc = auth.dmarc
    dkim_pass = [d for d in auth.dkim if d.passed]
    lines.append(f"  SPF   : {_fmt(spf.result if spf else None)}"
                 + (f"  (identity {spf.domain})" if spf and spf.domain else ""))
    lines.append(f"  DKIM  : {'pass' if dkim_pass else ('fail' if auth.dkim else 'none')}"
                 f"  signatures={len(auth.signatures)} aligned={_fmt(auth.dkim_aligned)}")
    lines.append(f"  DMARC : {_fmt(dmarc.result if dmarc else None)}"
                 + (f"  ({dmarc.detail})" if dmarc and dmarc.detail else ""))
    if auth.dns:
        dns = auth.dns
        lines.append(f"  DNS   : spf={'yes' if dns.get('spf_record') else 'no'} "
                     f"dmarc={'yes' if dns.get('dmarc_record') else 'no'} "
                     f"mx={'yes' if dns.get('mx') else 'no'}")
    lines.append("")

    flagged = [u for u in analysis.urls if u.flags]
    lines.append(f"Links ({len(analysis.urls)} total, {len(flagged)} flagged)")
    for record in sorted(flagged, key=lambda r: -r.score)[:10]:
        lines.append(f"  [{record.score:>2}] {_clip(record.host or record.raw, 80)}")
        for note in record.notes[:3]:
            lines.append(f"        - {_clip(note)}")
    if not flagged:
        lines.append("  no link findings")
    lines.append("")

    lines.append(f"Attachments ({len(analysis.attachments)})")
    for att in analysis.attachments:
        marker = "!" if att["flags"] else " "
        lines.append(f" {marker} {att['filename'] or '(unnamed)'}  {att['content_type']}  {att['size']}B")
        for note in att["notes"][:3]:
            lines.append(f"        - {_clip(note)}")
    if not analysis.attachments:
        lines.append("  none")
    lines.append("")

    for_, against, neutral = _directions(analysis.findings)
    argued = any(f.contribution for f in analysis.findings)
    lines.append(f"Evidence for the verdict ({len(for_)} signal(s), strongest first)")
    for finding in for_[:10]:
        lines.append(f"  {_argue(finding, argued):>6}  [{finding.category}] {_clip(finding.note)}")
    if not for_:
        lines.append("  none")
    lines.append("")
    lines.append(f"Evidence against the verdict ({len(against)} signal(s))")
    for finding in against[:10]:
        lines.append(f"  {_argue(finding, argued):>6}  [{finding.category}] {_clip(finding.note)}")
    if not against:
        lines.append("  none: every signal above argues for this verdict")
    if neutral:
        lines.append("")
        lines.append("What the message is, without moving the score")
        for finding in neutral[:5]:
            lines.append(f"  {_argue(finding, argued):>6}  [{finding.category}] {_clip(finding.note)}")
    lines.append("")
    lines.append(f"Verdict: {analysis.verdict.upper()} - {analysis.action}")
    lines.append(f"Analysed in {analysis.elapsed_ms:.1f} ms")
    return "\n".join(lines)


def render_markdown(analysis) -> str:
    email = analysis.parsed
    auth = analysis.auth
    lines = [
        f"# PhishScope report: {analysis.verdict.upper()} ({analysis.score}/100)",
        "",
        f"**Recommended action:** {analysis.action}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| From | {_cell(email.from_display)} `{_cell(email.from_address)}` |",
        f"| Reply-To | {_cell(', '.join(email.reply_to)) or '-'} |",
        f"| Return-Path | {_cell(email.return_path) or '-'} |",
        f"| Subject | {_cell(email.subject) or '-'} |",
        f"| Date | {email.date or '-'} |",
        f"| Message-ID | {_cell(email.message_id) or '-'} |",
        f"| Source | {analysis.source} |",
        "",
        "## Authentication",
        "",
        "| Mechanism | Result | Detail |",
        "| --- | --- | --- |",
    ]
    spf = auth.spf
    dmarc = auth.dmarc
    lines.append(f"| SPF | {_fmt(spf.result if spf else None)} | {_fmt(spf.domain if spf else '')} |")
    dkim_state = "pass" if any(d.passed for d in auth.dkim) else ("fail" if auth.dkim else "none")
    lines.append(f"| DKIM | {dkim_state} | {len(auth.signatures)} signature(s), aligned={_fmt(auth.dkim_aligned)} |")
    lines.append(f"| DMARC | {_fmt(dmarc.result if dmarc else None)} | {_fmt(dmarc.detail if dmarc else '')} |")
    lines.append("")
    if auth.signatures:
        lines.append("DKIM signatures:")
        for sig in auth.signatures:
            lines.append(
                f"- `d={sig['domain']}` selector `{sig['selector']}` {sig['algorithm']} "
                f"body-hash {sig['body_hash_check']}"
            )
        lines.append("")

    lines.append("## Links")
    lines.append("")
    if analysis.urls:
        lines.append("| Score | Host | Flags |")
        lines.append("| --- | --- | --- |")
        for record in sorted(analysis.urls, key=lambda r: -r.score)[:15]:
            flags = ", ".join(record.flags) or "-"
            lines.append(f"| {record.score} | {_cell(_clip(record.host or record.raw, 60))} | {_cell(flags)} |")
    else:
        lines.append("No links found.")
    lines.append("")

    lines.append("## Attachments")
    lines.append("")
    if analysis.attachments:
        lines.append("| File | Type | Size | SHA-256 | Flags |")
        lines.append("| --- | --- | --- | --- | --- |")
        for att in analysis.attachments:
            lines.append(
                f"| {_cell(att['filename'] or '(unnamed)')} | {_cell(att['content_type'])} | {att['size']} | "
                f"`{att['sha256'][:16]}...` | {', '.join(att['flags']) or '-'} |"
            )
    else:
        lines.append("No attachments.")
    lines.append("")

    for_, against, neutral = _directions(analysis.findings)
    argued = any(f.contribution for f in analysis.findings)
    lines.append(f"## Evidence for the verdict ({len(for_)})")
    lines.append("")
    for finding in for_:
        lines.append(f"- **{_argue(finding, argued)}** `{_md(finding.code)}` {_md(_clip(finding.note))}")
    if not for_:
        lines.append("None.")
    lines.append("")
    lines.append(f"## Evidence against the verdict ({len(against)})")
    lines.append("")
    for finding in against:
        lines.append(f"- **{_argue(finding, argued)}** `{_md(finding.code)}` {_md(_clip(finding.note))}")
    if not against:
        lines.append("None: every signal above argues for this verdict.")
    lines.append("")
    if neutral:
        lines.append("## What the message is, without moving the score")
        lines.append("")
        for finding in neutral:
            lines.append(f"- **{_argue(finding, argued)}** `{_md(finding.code)}` {_md(_clip(finding.note))}")
        lines.append("")
    lines.append(f"_Scored in {analysis.elapsed_ms:.1f} ms by PhishScope {analysis.version}._")
    if analysis.urls:
        lines.append("")
        lines.append("_Links are shown as host only. The JSON payload carries each link with the values of "
                     "credential-named query parameters and token-shaped path segments replaced by "
                     "`[redacted:N chars]`, and counts them in `url_redactions`. `--include-raw-urls` writes "
                     "the strings as received._")
    return "\n".join(lines)


def render_json(analysis, indent: int = 2, raw_urls: bool = False) -> str:
    """The machine-readable payload, with credentials taken out of the URLs.

    This is the artefact built to be copied into a case queue, a SIEM or a file, and
    a reported link often carries a live credential in its query string or its path.
    phishscope/redact.py replaces those parts and counts what it replaced; the count
    travels in the payload itself, so a file that moves says what was done to it.
    ``raw_urls`` is the opt-in for a case where someone genuinely needs the string.
    """
    payload, _ = redact_payload(analysis.to_dict(), raw=raw_urls)
    return json.dumps(payload, indent=indent, ensure_ascii=False, default=str)


def render_brief(analysis) -> str:
    """One-line summary used by batch mode."""
    email = analysis.parsed
    return (
        f"{_width(analysis.score, 3)} {analysis.verdict:<10} "
        f"{email.from_address[:38]:<38} {email.subject[:40]}"
    )
