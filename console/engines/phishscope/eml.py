"""Robust .eml parsing for triage.

The stdlib header registry raises on some real-world malformed headers, so the
header block is parsed from the raw bytes ourselves (unfolding continuation
lines, keeping duplicates) and the email parser is used only for the body
walk. That keeps triage working on the messy mail a SOC actually sees, and it
is faster than a full policy parse.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime

from .params import EXTRACTION

MAX_TEXT_CHARS = EXTRACTION["max_text_chars"]

_HEADER_LINE = re.compile(rb"^([!-9;-~]+):[ \t]?(.*)$")


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    md5: str
    disposition: str = ""
    is_inline: bool = False
    content_id: str | None = None
    text_preview: str | None = None
    magic: str | None = None
    nested: list[dict] = field(default_factory=list)
    unreadable: str | None = None

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "sha256": self.sha256,
            "md5": self.md5,
            "disposition": self.disposition,
            "is_inline": self.is_inline,
            "content_id": self.content_id,
            "magic": self.magic,
            "nested": self.nested,
            "unreadable": self.unreadable,
        }


@dataclass
class ParsedEmail:
    raw: bytes
    headers: list[tuple[str, str]] = field(default_factory=list)
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to: list[str] = field(default_factory=list)
    return_path: str = ""
    subject: str = ""
    date: str = ""
    message_id: str = ""
    received: list[str] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    attachments: list[Attachment] = field(default_factory=list)
    parse_error: str | None = None

    # -- header helpers -------------------------------------------------
    def header_all(self, name: str) -> list[str]:
        low = name.lower()
        return [v for k, v in self.headers if k.lower() == low]

    def header(self, name: str) -> str:
        vals = self.header_all(name)
        return vals[0] if vals else ""

    def header_names(self) -> list[str]:
        return [k.lower() for k, _ in self.headers]

    def to_dict(self) -> dict:
        return {
            "from_display": self.from_display,
            "from_address": self.from_address,
            "from_domain": self.from_domain,
            "reply_to": self.reply_to,
            "return_path": self.return_path,
            "subject": self.subject,
            "date": self.date,
            "message_id": self.message_id,
            "received_hops": len(self.received),
            "text_bytes": len(self.text_body),
            "html_bytes": len(self.html_body),
            "attachments": [a.to_dict() for a in self.attachments],
            "parse_error": self.parse_error,
        }


# --------------------------------------------------------------------------
# Raw header block handling
# --------------------------------------------------------------------------

def split_headers(raw: bytes) -> tuple[bytes, bytes]:
    """Split raw message bytes at the first blank line."""
    for sep in (b"\r\n\r\n", b"\n\n"):
        idx = raw.find(sep)
        if idx != -1:
            return raw[:idx], raw[idx + len(sep):]
    return raw, b""


def parse_header_block(block: bytes) -> list[tuple[str, str]]:
    """Return ordered (name, value) pairs, unfolding continuation lines."""
    headers: list[tuple[str, str]] = []
    current_name: str | None = None
    current_value: list[str] = []

    def flush() -> None:
        nonlocal current_name, current_value
        if current_name is not None:
            headers.append((current_name, " ".join(current_value).strip()))
        current_name, current_value = None, []

    for line in block.split(b"\n"):
        line = line.rstrip(b"\r")
        if not line:
            continue
        if line[:1] in (b" ", b"\t") and current_name is not None:
            current_value.append(line.strip().decode("latin-1", "replace"))
            continue
        match = _HEADER_LINE.match(line)
        if not match:
            continue
        flush()
        current_name = match.group(1).decode("latin-1", "replace").strip()
        current_value = [match.group(2).decode("latin-1", "replace")]
    flush()
    return headers


def decode_mime(value: str) -> str:
    """Decode RFC 2047 encoded words; return the input when it is plain text."""
    if not value or "=?" not in value:
        return value
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


def _first_address(raw_value: str) -> tuple[str, str]:
    if not raw_value:
        return "", ""
    value = decode_mime(raw_value)
    try:
        pairs = getaddresses([value])
    except Exception:
        pairs = []
    for name, addr in pairs:
        if addr:
            return (name or "").strip(), addr.strip()
    # last resort: pull the addr-spec out with a regex
    match = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", value)
    if match:
        display = value.replace(match.group(0), "").strip(" <>\"'()")
        return display, match.group(0)
    return value.strip(), ""


def address_domain(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().strip(">").lower().rstrip(".")


# --------------------------------------------------------------------------
# Body walk
# --------------------------------------------------------------------------

def _part_bytes(part: Message) -> bytes:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if payload is None:
        try:
            payload = part.get_payload()
        except Exception:
            payload = b""
        if isinstance(payload, str):
            payload = payload.encode("latin-1", "replace")
        elif payload is None:
            payload = b""
    return payload if isinstance(payload, bytes) else b""


def _part_text(part: Message) -> str:
    payload = _part_bytes(part)
    charset = None
    try:
        charset = part.get_content_charset()
    except Exception:
        charset = None
    for candidate in (charset, "utf-8", "latin-1"):
        if not candidate:
            continue
        try:
            return payload.decode(candidate, errors="replace")
        except (LookupError, UnicodeDecodeError):
            continue
    return payload.decode("utf-8", errors="replace")


def _is_attachment(part: Message) -> bool:
    try:
        disp = (part.get_content_disposition() or "").lower()
    except Exception:
        disp = ""
    filename = None
    try:
        filename = part.get_filename()
    except Exception:
        filename = None
    if disp == "attachment":
        return True
    return bool(filename) and disp != "inline"


def _walk_parts(msg: Message, out: list[Attachment], state: dict) -> None:
    for part in msg.walk():
        if part.is_multipart():
            continue
        try:
            ctype = part.get_content_type()
        except Exception:
            ctype = "application/octet-stream"
        payload = _part_bytes(part)

        if _is_attachment(part):
            from .attachments import inspect_archive, sniff

            sha = hashlib.sha256(payload).hexdigest()
            md5 = hashlib.md5(payload).hexdigest()
            try:
                filename = decode_mime(part.get_filename() or "").strip()
            except Exception:
                filename = ""
            preview = None
            if ctype in ("text/html", "text/plain", "text/csv", "message/rfc822"):
                preview = _part_text(part)[:20000]
            try:
                disp = part.get_content_disposition() or ""
            except Exception:
                disp = ""
            att = Attachment(
                filename=filename,
                content_type=ctype,
                size=len(payload),
                sha256=sha,
                md5=md5,
                disposition=disp,
                is_inline=disp == "inline",
                content_id=(part.get("Content-ID") or "").strip("<>") or None,
                text_preview=preview,
                magic=sniff(payload, filename),
            )
            att.nested = inspect_archive(payload, filename)
            out.append(att)
            continue

        if ctype == "text/plain" and not state["text"]:
            state["text"] = _part_text(part)[:MAX_TEXT_CHARS]
        elif ctype == "text/html" and not state["html"]:
            state["html"] = _part_text(part)[:MAX_TEXT_CHARS]


def parse_email(raw: bytes) -> ParsedEmail:
    """Parse raw RFC822 bytes into a ParsedEmail. Never raises."""
    parsed = ParsedEmail(raw=raw)
    header_block, _body = split_headers(raw)
    parsed.headers = parse_header_block(header_block)

    display, addr = _first_address(parsed.header("From"))
    parsed.from_display = display
    parsed.from_address = addr
    parsed.from_domain = address_domain(addr)
    parsed.reply_to = [a for _, a in getaddresses(parsed.header_all("Reply-To")) if a] if parsed.header_all("Reply-To") else []
    parsed.return_path = parsed.header("Return-Path").strip().strip("<>")
    parsed.subject = decode_mime(parsed.header("Subject"))
    parsed.date = parsed.header("Date")
    parsed.message_id = parsed.header("Message-ID")
    parsed.received = parsed.header_all("Received")

    try:
        msg = BytesParser(policy=policy.compat32).parsebytes(raw)
    except Exception as exc:  # pragma: no cover - defensive
        parsed.parse_error = f"parse failed: {exc}"
        return parsed

    state = {"text": "", "html": ""}
    try:
        _walk_parts(msg, parsed.attachments, state)
    except Exception as exc:  # pragma: no cover - defensive
        parsed.parse_error = f"part walk failed: {exc}"
    parsed.text_body = state["text"]
    parsed.html_body = state["html"]

    if not parsed.text_body and not parsed.html_body:
        try:
            if not msg.is_multipart():
                body = _part_text(msg)
                if "<html" in body.lower() or "<body" in body.lower():
                    parsed.html_body = body[:MAX_TEXT_CHARS]
                else:
                    parsed.text_body = body[:MAX_TEXT_CHARS]
        except Exception:
            pass
    return parsed


def parse_date(value: str):
    try:
        return parsedate_to_datetime(value)
    except Exception:
        return None


_LIST_ID_HOST = re.compile(r"<([^>]+)>")


def list_domains(parsed: "ParsedEmail") -> set[str]:
    """Domains the mailing list itself owns, from List-Id and List-Post.

    ``List-Id: <users.flink.apache.org>`` means the list is flink.apache.org and
    ``List-Post: <mailto:users@flink.apache.org>`` names the same host. A message
    posted *by* a gmail user *to* that list legitimately links to flink.apache.org,
    so those domains are a sender of record for link scoring.
    """
    domains: set[str] = set()
    for header in ("List-Id", "List-Post"):
        for value in parsed.header_all(header):
            match = _LIST_ID_HOST.search(value or "")
            host = match.group(1) if match else (value or "")
            host = host.strip().strip("<>").lower()
            if host.startswith("mailto:"):
                host = host.split("@")[-1]
            host = host.split("/")[0].split("?")[0].split(":")[0]
            if "@" in host:
                host = host.split("@")[-1]
            if not host:
                continue
            labels = host.split(".")
            # List-Id puts the list name first: users.flink.apache.org
            if len(labels) >= 3:
                host = ".".join(labels[1:])
            domains.add(host)
    return {d for d in domains if "." in d}


_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"'\)\]\}]+", re.I)


def body_urls(parsed: ParsedEmail) -> list[str]:
    return _URL_IN_TEXT.findall(parsed.text_body or "")
