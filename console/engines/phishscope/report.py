"""Human-readable and machine-readable output for one analysis."""

from __future__ import annotations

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


def _md(value: Any) -> str:
    """Escape a value for a Markdown document that may be rendered as HTML.

    The subject, the display name and every link and attachment name come from
    the message, which is written by whoever sent it. A report pasted into
    GitHub, Confluence or a wiki renders inline HTML, so a subject containing
    <script> has to arrive as text.
    """
    return html.escape(str(value), quote=False)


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
    lines.append(f"PhishScope triage  {analysis.score:3d}/100  {_bar(analysis.score)}  {analysis.verdict.upper()}")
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

    lines.append("Evidence")
    for finding in analysis.findings[:12]:
        sign = "+" if finding.points >= 0 else ""
        lines.append(f"  {sign}{finding.points:>3}  [{finding.category}] {_clip(finding.note)}")
    if not analysis.findings:
        lines.append("  no positive findings")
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
        f"| From | {_md(email.from_display)} `{_md(email.from_address)}` |",
        f"| Reply-To | {_md(', '.join(email.reply_to)) or '-'} |",
        f"| Return-Path | {_md(email.return_path) or '-'} |",
        f"| Subject | {_md(email.subject) or '-'} |",
        f"| Date | {email.date or '-'} |",
        f"| Message-ID | {_md(email.message_id) or '-'} |",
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
            lines.append(f"| {record.score} | {_md(_clip(record.host or record.raw, 60))} | {_md(flags)} |")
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
                f"| {_md(att['filename'] or '(unnamed)')} | {_md(att['content_type'])} | {att['size']} | "
                f"`{att['sha256'][:16]}...` | {', '.join(att['flags']) or '-'} |"
            )
    else:
        lines.append("No attachments.")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    for finding in analysis.findings:
        lines.append(f"- **{finding.points:+d}** `{_md(finding.category)}` {_md(_clip(finding.note))}")
    if not analysis.findings:
        lines.append("No findings.")
    lines.append("")
    lines.append(f"_Scored in {analysis.elapsed_ms:.1f} ms by PhishScope {analysis.version}._")
    return "\n".join(lines)


def render_json(analysis, indent: int = 2) -> str:
    return json.dumps(analysis.to_dict(), indent=indent, ensure_ascii=False, default=str)


def render_brief(analysis) -> str:
    """One-line summary used by batch mode."""
    email = analysis.parsed
    return (
        f"{analysis.score:3d} {analysis.verdict:<10} "
        f"{email.from_address[:38]:<38} {email.subject[:40]}"
    )
