"""SPF / DKIM / DMARC assessment.

Two layers:

1. **Receiver results** - what the delivering mail server already decided,
   read from ``Authentication-Results`` and ``Received-SPF`` headers. This is
   the same evidence a SOC analyst looks at first, and it is the only layer
   that works offline.
2. **Our own structural checks** - DKIM signature fields (domain alignment,
   signed header list, identity, timestamps), the DKIM body hash recomputed
   locally, and header-identity consistency (From / Return-Path / Reply-To).

Live DNS lookups (SPF record, DMARC policy, MX) are optional and only run with
``--dns``; the evaluation never uses them so the numbers stay reproducible
offline.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field

from . import intel
from .eml import ParsedEmail, parse_date

MECHANISMS = ("spf", "dkim", "dmarc", "compauth", "arc", "iprev", "sender-id")


@dataclass
class Mechanism:
    name: str
    result: str
    detail: str = ""
    domain: str = ""

    @property
    def passed(self) -> bool:
        return self.result == "pass"

    @property
    def failed(self) -> bool:
        return self.result in ("fail", "softfail", "permerror")

    def to_dict(self) -> dict:
        return {"mechanism": self.name, "result": self.result, "domain": self.domain, "detail": self.detail}


@dataclass
class Finding:
    code: str
    note: str
    points: int
    category: str = "auth"

    def to_dict(self) -> dict:
        return {"code": self.code, "note": self.note, "points": self.points, "category": self.category}


@dataclass
class AuthAssessment:
    ar_headers: int = 0
    spf: Mechanism | None = None
    dkim: list[Mechanism] = field(default_factory=list)
    dmarc: Mechanism | None = None
    compauth: str = ""
    received_spf: list[str] = field(default_factory=list)
    signatures: list[dict] = field(default_factory=list)
    spf_aligned: bool | None = None
    dkim_aligned: bool | None = None
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    dns: dict | None = None

    def add(self, code: str, note: str, points: int) -> None:
        self.findings.append(Finding(code=code, note=note, points=points))
        self.score += points

    def to_dict(self) -> dict:
        return {
            "ar_headers": self.ar_headers,
            "spf": self.spf.to_dict() if self.spf else None,
            "dkim": [d.to_dict() for d in self.dkim],
            "dmarc": self.dmarc.to_dict() if self.dmarc else None,
            "compauth": self.compauth,
            "spf_aligned": self.spf_aligned,
            "dkim_aligned": self.dkim_aligned,
            "signatures": self.signatures,
            "findings": [f.to_dict() for f in self.findings],
            "score": self.score,
            "dns": self.dns,
        }


_AR_CLAUSE = re.compile(r"^\s*([a-z0-9\-]+)\s*=\s*([a-z]+)\s*(.*)$", re.I | re.S)
_KV = re.compile(r"(header\.d|header\.i|header\.from|header\.s|smtp\.mailfrom|smtp\.helo|action|reason)\s*=\s*([^\s;]+)", re.I)
_RECEIVED_SPF = re.compile(r"^\s*([a-z]+)\s*(?:\(([^)]*)\))?", re.I)


def _org(domain: str) -> str:
    return intel.registrable_domain(domain or "")


def _relay_orgs(parsed: ParsedEmail) -> set[str]:
    """Registrable domains of mailing lists this message actually came through.

    List-Id and List-Post name the list; a Received header names the hop. Both are
    required, so the exemption cannot be claimed by a header the sender typed.
    """
    from .eml import list_domains

    declared = {_org(host) for host in list_domains(parsed)}
    declared.discard("")
    if not declared:
        return set()
    hops = " ".join(parsed.received or []).lower()
    return {org for org in declared if org and org in hops}


def parse_authentication_results(values: list[str]) -> dict:
    """Parse every Authentication-Results header into mechanism entries."""
    out: dict[str, list[Mechanism]] = {}
    for value in values:
        # the authserv-id may be followed by a semicolon or by the first clause
        clauses = re.split(r";", value)
        for clause in clauses:
            match = _AR_CLAUSE.match(clause)
            if not match:
                continue
            name = match.group(1).lower()
            if name not in MECHANISMS:
                continue
            result = match.group(2).lower()
            rest = match.group(3) or ""
            kv = {k.lower(): v for k, v in _KV.findall(rest)}
            domain = kv.get("header.d") or kv.get("header.from") or kv.get("smtp.mailfrom") or ""
            detail_bits = []
            if kv.get("action"):
                detail_bits.append(f"action={kv['action']}")
            if kv.get("header.s"):
                detail_bits.append(f"selector={kv['header.s']}")
            if kv.get("reason"):
                detail_bits.append(f"reason={kv['reason']}")
            out.setdefault(name, []).append(
                Mechanism(name=name, result=result, detail=" ".join(detail_bits), domain=domain.strip("<>"))
            )
    return out


def parse_dkim_signatures(values: list[str]) -> list[dict]:
    signatures = []
    for value in values:
        fields = {}
        for part in re.split(r";\s*", value):
            if "=" in part:
                k, v = part.split("=", 1)
                fields[k.strip().lower()] = v.strip()
        if not fields:
            continue
        sig = {
            "domain": (fields.get("d") or "").lower(),
            "selector": fields.get("s", ""),
            "algorithm": fields.get("a", ""),
            "canonicalization": fields.get("c", "simple/simple"),
            "signed_headers": [h.strip().lower() for h in (fields.get("h", "") or "").split(":") if h.strip()],
            "identity": (fields.get("i") or "").lower(),
            "body_hash": fields.get("bh", ""),
            "signature": fields.get("b", ""),
            "timestamp": fields.get("t", ""),
            "expiration": fields.get("x", ""),
            "raw": value,
        }
        signatures.append(sig)
    return signatures


# --------------------------------------------------------------------------
# DKIM body hash (RFC 6376 §3.4.3/3.4.4)
# --------------------------------------------------------------------------

def _split_body(raw: bytes) -> bytes:
    for sep in (b"\r\n\r\n", b"\n\n"):
        idx = raw.find(sep)
        if idx != -1:
            return raw[idx + len(sep):]
    return b""


def _canon_body_simple(body: bytes) -> bytes:
    body = body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    body = body.rstrip(b"\r\n")
    return body + b"\r\n" if body else b""


def _canon_body_relaxed(body: bytes) -> bytes:
    body = body.replace(b"\r\n", b"\n")
    lines = [re.sub(rb"[ \t]+", b" ", line).rstrip() for line in body.split(b"\n")]
    while lines and lines[-1] == b"":
        lines.pop()
    return b"\r\n".join(lines) + b"\r\n" if lines else b""


def verify_body_hash(raw: bytes, signature: dict) -> str:
    """Return 'match', 'mismatch' or 'unavailable' for the bh= field."""
    bh = signature.get("body_hash")
    if not bh:
        return "unavailable"
    canon = (signature.get("canonicalization") or "simple/simple").split("/")
    body_canon = canon[-1].strip().lower()
    body = _split_body(raw)
    if body_canon == "relaxed":
        digest = hashlib.sha256(_canon_body_relaxed(body)).digest()
    else:
        digest = hashlib.sha256(_canon_body_simple(body)).digest()
    computed = base64.b64encode(digest).decode()
    return "match" if computed.strip() == bh.strip() else "mismatch"


# --------------------------------------------------------------------------
# Assessment
# --------------------------------------------------------------------------

def assess(parsed: ParsedEmail, raw: bytes | None = None, live_dns: bool = False) -> AuthAssessment:
    raw = raw if raw is not None else parsed.raw
    result = AuthAssessment()
    ar_values = parsed.header_all("Authentication-Results")
    result.ar_headers = len(ar_values)
    parsed_ar = parse_authentication_results(ar_values)

    # The topmost Authentication-Results is the one added last in delivery
    # order, i.e. by the closest receiver. Prefer it, keep the rest visible.
    if parsed_ar.get("spf"):
        result.spf = parsed_ar["spf"][0]
    if parsed_ar.get("dmarc"):
        result.dmarc = parsed_ar["dmarc"][0]
    if parsed_ar.get("dkim"):
        result.dkim = parsed_ar["dkim"]
    if parsed_ar.get("compauth"):
        result.compauth = parsed_ar["compauth"][0].result

    result.received_spf = parsed.header_all("Received-SPF")
    if result.spf is None and result.received_spf:
        match = _RECEIVED_SPF.match(result.received_spf[0])
        if match:
            result.spf = Mechanism(name="spf", result=match.group(1).lower(), detail="from Received-SPF")

    result.signatures = parse_dkim_signatures(parsed.header_all("DKIM-Signature"))
    for sig in result.signatures:
        sig["body_hash_check"] = verify_body_hash(raw, sig)

    from_dom = _org(parsed.from_domain)

    # Authentication absence is only evidence in the era that deploys it. SPF,
    # DKIM and DMARC became standard through the mid-2010s, so a 2002 message
    # with none of them says nothing about the sender; treating it as risk made
    # the score corpus-specific (old corpora scored high simply for being old).
    sent = parse_date(parsed.date)
    modern_era = bool(sent and sent.year >= 2016)
    expect_auth = modern_era or bool(ar_values) or bool(result.received_spf)

    # ---- alignment -----------------------------------------------------
    spf_identity = ""
    if result.spf is not None and result.spf.domain:
        spf_identity = result.spf.domain.split("@")[-1]
    if spf_identity and from_dom:
        result.spf_aligned = _org(spf_identity) == from_dom

    aligned_signature = None
    for sig in result.signatures:
        if sig["domain"] and from_dom and _org(sig["domain"]) == from_dom:
            aligned_signature = sig
            break
    if aligned_signature is not None:
        result.dkim_aligned = True
    elif result.signatures:
        result.dkim_aligned = False
    if result.dmarc is not None and result.dmarc.passed:
        result.dkim_aligned = True

    # ---- scoring -------------------------------------------------------
    spf = result.spf
    dmarc = result.dmarc
    dkim_pass = [d for d in result.dkim if d.passed]
    dkim_fail = [d for d in result.dkim if d.failed]

    if dmarc is not None:
        if dmarc.result == "fail":
            action = dmarc.detail
            result.add("dmarc_fail", f"DMARC failed ({action or 'no action recorded'})", 20)
        elif dmarc.passed:
            result.add("dmarc_pass", "DMARC passed and aligned", -14)
        elif dmarc.result in ("none", "temperror", "permerror"):
            result.add("dmarc_none", f"no DMARC verdict ({dmarc.result})", 2)

    if spf is not None:
        if spf.result == "fail":
            result.add("spf_fail", "SPF failed: sending IP is not authorised", 9)
        elif spf.result == "softfail":
            result.add("spf_softfail", "SPF softfail: sender is suspicious but not rejected", 6)
        elif spf.result in ("neutral", "temperror", "permerror"):
            result.add("spf_neutral", f"SPF {spf.result}", 3)
        elif spf.result == "none":
            result.add("spf_none", "no SPF record result for the envelope sender", 2)
        elif spf.passed and result.spf_aligned is False:
            result.add(
                "spf_unaligned",
                "SPF passes for a different domain than the From header",
                6,
            )
    elif result.received_spf == [] and expect_auth:
        result.add("spf_absent", "no SPF result in the headers", 2)

    if dkim_fail:
        result.add("dkim_fail", "DKIM signature failed verification at the receiver", 8)
    if result.signatures and result.dkim_aligned is False and not dkim_pass:
        result.add(
            "dkim_unaligned",
            "DKIM signs a domain unrelated to the From header",
            6,
        )
    if not result.signatures and not dkim_pass and result.ar_headers:
        result.add("dkim_unsigned", "message carries no DKIM signature", 2)

    if result.compauth == "fail":
        result.add("compauth_fail", "Outlook composite authentication failed", 10)

    if not result.ar_headers and not result.received_spf and expect_auth:
        result.add("no_auth_headers", "no authentication results at all", 8)

    # ---- identity consistency -----------------------------------------
    from_addr = (parsed.from_address or "").lower()
    from_org = _org(parsed.from_domain)
    # A mailing list rewrites the envelope sender to its own bounce address, so a
    # reply that arrived through a list has a Return-Path on the list's domain and a
    # From on the poster's. That is the relay working, not spoofing, and on modern
    # list mail it was the single largest source of false positives. The exemption
    # needs the list's domain in a Received header as well: a message can declare any
    # List-Id it likes, but it cannot put the relay's own hop there without the relay.
    relay_orgs = _relay_orgs(parsed)
    return_path = (parsed.return_path or "").lower()
    if return_path and "@" in return_path:
        rp_org = _org(return_path.split("@")[-1])
        if from_org and rp_org and rp_org != from_org:
            if rp_org in relay_orgs:
                result.add("list_relay_exempt",
                           f"Return-Path on {rp_org}, the domain of the list this message "
                           f"came through, so the envelope rewrite is the relay's", 0)
            else:
                result.add("return_path_mismatch", f"Return-Path domain {rp_org} differs from From domain {from_org}", 5)
    elif parsed.return_path == "" and parsed.header("Return-Path"):
        # empty <> bounce address on a normal message is unusual
        result.add("null_return_path", "empty Return-Path (bounce address) on a user message", 4)

    reply_to_orgs = {_org(a.split("@")[-1]) for a in parsed.reply_to if "@" in a}
    if reply_to_orgs and from_org and from_org not in reply_to_orgs:
        if reply_to_orgs & relay_orgs:
            result.add("list_relay_exempt",
                       "Reply-To points at the list this message came through, not at a "
                       "different sender", 0)
            reply_to_orgs = set()
    if reply_to_orgs and from_org and from_org not in reply_to_orgs:
        result.add("reply_to_mismatch", "Reply-To points to a different domain than From", 7)
        if any(dom in intel.FREE_MAIL_DOMAINS for dom in reply_to_orgs):
            result.add("reply_to_freemail", "replies are routed to a free webmail address", 9)

    from_headers = parsed.header_all("From")
    if len(from_headers) > 1:
        result.add("multiple_from", "more than one From header", 8)

    # signature timestamp sanity: signed long before it was sent
    date = parse_date(parsed.date)
    for sig in result.signatures:
        try:
            t = int(sig.get("timestamp") or 0)
        except ValueError:
            t = 0
        if t and date is not None and date.timestamp() - t > 30 * 86400:
            result.add("stale_signature", "DKIM signature is much older than the message date", 4)
            break
        if "from" not in (sig.get("signed_headers") or []) and sig.get("signed_headers"):
            result.add("unsigned_from", "DKIM signature does not cover the From header", 5)
            break

    if live_dns and parsed.from_domain:
        from .dnsq import domain_auth_records

        result.dns = domain_auth_records(parsed.from_domain)
        dns = result.dns
        if dns.get("spf_record") is None:
            result.add("dns_no_spf", "domain publishes no SPF record", 6)
        elif dns.get("spf_record") == "":
            result.add("dns_empty_spf", "domain publishes a null SPF record", 4)
        if not dns.get("dmarc_record"):
            result.add("dns_no_dmarc", "domain publishes no DMARC record", 6)
        if not dns.get("mx"):
            result.add("dns_no_mx", "domain has no MX record", 8)

    return result
