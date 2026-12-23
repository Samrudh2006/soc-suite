"""Sender-identity and body-content signals."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import intel
from .eml import ParsedEmail
from .htmlscan import HTMLScanResult


@dataclass
class Finding:
    code: str
    note: str
    points: int
    category: str = "content"

    def to_dict(self) -> dict:
        return {"code": self.code, "note": self.note, "points": self.points, "category": self.category}


@dataclass
class ContentAssessment:
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    text: str = ""
    phrases: dict = field(default_factory=dict)

    def add(self, code: str, note: str, points: int, category: str = "content") -> None:
        self.findings.append(Finding(code=code, note=note, points=points, category=category))
        self.score += points

    def to_dict(self) -> dict:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "score": self.score,
            "phrases": self.phrases,
        }


# Words that show up far more often in phishing than in ordinary mail. Used as
# a density signal so plain-text phishing with no HTML or headers still has a
# content-level signal to fire on.
SUSPICIOUS_WORDS = {
    "verify", "verification", "account", "accounts", "password", "login", "logon",
    "credential", "credentials", "suspend", "suspended", "suspension", "deactivate",
    "deactivated", "reactivate", "unlock", "confirm", "confirmation", "update",
    "billing", "invoice", "payment", "refund", "transaction", "transfer", "wire",
    "beneficiary", "lottery", "winner", "prize", "claim", "reward", "bonus",
    "urgent", "immediately", "alert", "warning", "notice", "security", "unauthorized",
    "unusual", "identity", "ssn", "tax", "irs", "hmrc", "customs", "parcel",
    "delivery", "shipment", "tracking", "blocked", "restricted", "limited",
    "expire", "expired", "expiring", "click", "link", "signin", "secure",
}

_WORD = re.compile(r"[a-z]{3,}")

_EMAIL_IN_TEXT = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", re.I)


def _brand_in(text: str) -> str | None:
    low = " " + re.sub(r"[^a-z0-9]+", " ", (text or "").lower()) + " "
    for brand in intel.BRANDS:
        if f" {brand} " in low and len(brand) >= 4:
            return brand
    return None


def _count_phrases(haystack: str, phrases: tuple[str, ...]) -> list[str]:
    low = haystack.lower()
    return [p for p in phrases if p in low]


def assess(parsed: ParsedEmail, html: HTMLScanResult | None, urls,
           own_domains: set[str] | None = None) -> ContentAssessment:
    result = ContentAssessment()
    from_org = intel.registrable_domain(parsed.from_domain)
    body = (html.text if html is not None and html.text else parsed.text_body) or ""
    # Phrase signals read concealed text too: phishing hides the credential
    # request from the reader, not from the filter. Link and length heuristics
    # below still use the visible body only.
    concealed = " ".join(html.hidden_text) if html is not None else ""
    scan = f"{body}\n{concealed}" if concealed else body
    result.text = body

    # ---- display name vs address --------------------------------------
    display = (parsed.from_display or "").strip()
    display_emails = _EMAIL_IN_TEXT.findall(display)
    if display_emails:
        for shown in display_emails:
            if shown.lower() != (parsed.from_address or "").lower():
                result.add(
                    "display_name_email_mismatch",
                    f"display name shows {shown} but the message is from {parsed.from_address}",
                    12,
                    category="identity",
                )
                break
    brand = _brand_in(display)
    # A brand name in the display name is only a spoof signal when the message
    # also behaves like a credential phish; newsletters legitimately write
    # "Apple Core" in a subject line.
    deceptive_body = bool(
        _count_phrases(scan, intel.CREDENTIAL_PHRASES)
        or _count_phrases(scan, intel.URGENCY_PHRASES)
        or (html is not None and html.has_password_field)
    )
    if brand and from_org and deceptive_body:
        official = intel.BRANDS.get(brand, ())
        if not any(from_org == d or from_org.endswith("." + d) for d in official):
            result.add(
                "display_name_brand_spoof",
                f"display name claims '{brand}' from {from_org}, which {brand} does not own",
                14,
                category="identity",
            )
    if parsed.from_domain in intel.FREE_MAIL_DOMAINS and brand:
        result.add(
            "brand_from_freemail",
            f"'{brand}' branding sent from a free webmail account ({parsed.from_domain})",
            10,
            category="identity",
        )

    # ---- subject -------------------------------------------------------
    subject = parsed.subject or ""
    letters = [c for c in subject if c.isalpha()]
    if len(letters) >= 12 and sum(c.isupper() for c in letters) / len(letters) > 0.6:
        result.add("subject_caps", "subject is mostly capital letters", 2)
    if subject.count("!") >= 3:
        result.add("subject_exclaim", "subject uses repeated exclamation marks", 1)
    if re.match(r"^\s*(re|fwd?)\s*:", subject, re.I) and not parsed.header("In-Reply-To") and not parsed.header("References"):
        result.add("fake_reply", "subject claims a reply/forward but the message is not a reply", 3)
    subj_brand = _brand_in(subject) if deceptive_body else None
    if subj_brand and from_org:
        official = intel.BRANDS.get(subj_brand, ())
        if not any(from_org == d or from_org.endswith("." + d) for d in official):
            result.add("subject_brand", f"subject names '{subj_brand}' from an unrelated domain", 4)

    # ---- body phrases --------------------------------------------------
    phrases = {
        "urgency": _count_phrases(scan, intel.URGENCY_PHRASES),
        "reward": _count_phrases(scan, intel.REWARD_PHRASES),
        "credential": _count_phrases(scan, intel.CREDENTIAL_PHRASES),
        "greeting": _count_phrases(scan, intel.GENERIC_GREETINGS),
        "threat": _count_phrases(scan, intel.THREAT_PHRASES),
    }
    result.phrases = {k: v for k, v in phrases.items() if v}

    if phrases["credential"]:
        result.add(
            "credential_request",
            "asks the reader to verify/enter account credentials: " + ", ".join(phrases["credential"][:3]),
            7,
        )
    if phrases["urgency"]:
        result.add("urgency_language", "urgency pressure: " + ", ".join(phrases["urgency"][:3]), 4)
    if phrases["reward"]:
        result.add("reward_language", "reward/lottery framing: " + ", ".join(phrases["reward"][:3]), 5)
    if phrases["threat"]:
        result.add("threat_language", "threat framing: " + ", ".join(phrases["threat"][:3]), 3)
    if phrases["greeting"]:
        result.add("generic_greeting", "generic greeting: " + phrases["greeting"][0], 3)

    words = _WORD.findall(scan.lower())
    if words:
        hits = sum(1 for w in words if w in SUSPICIOUS_WORDS)
        density = hits / max(len(words), 1) * 100
        if density >= 1.2:
            points = 4 if density < 3 else (7 if density < 6 else 10)
            result.add(
                "suspicious_vocabulary",
                f"{hits} phishing-associated words in {len(words)} words ({density:.1f} per 100)",
                points,
            )

    # ---- HTML structure ------------------------------------------------
    if html is not None:
        if html.has_password_field:
            result.add("password_form", "message body contains a password input field", 12)
        for form in html.forms:
            if not form.action or not form.has_password:
                continue
            action_host = intel.host_of(form.action if form.action.startswith("http") else "")
            if action_host:
                action_dom = intel.registrable_domain(action_host)
                if action_dom and from_org and action_dom != from_org:
                    result.add(
                        "form_posts_offsite",
                        f"form submits credentials to {action_dom}",
                        12,
                    )
                    break
        substantial = [t for t in html.hidden_text if len(t) >= 12]
        if substantial:
            sample = substantial[0][:60]
            result.add("hidden_text", f"hidden text in the body (e.g. '{sample}')", 6)
        if html.zero_width_count >= 5:
            result.add("zero_width", f"{html.zero_width_count} zero-width characters used for obfuscation", 5)
        if html.has_obfuscated_js:
            result.add("obfuscated_js", "obfuscated JavaScript in the HTML body", 7)
        if html.meta_refresh:
            result.add("meta_refresh", "meta refresh redirect in the body", 4)
        if html.iframes:
            result.add("iframe", f"{len(html.iframes)} iframe(s) embedded", 2)
        if html.base_href and intel.host_of(html.base_href):
            base_dom = intel.registrable_domain(intel.host_of(html.base_href))
            if base_dom and from_org and base_dom != from_org:
                result.add("base_href_offsite", f"<base href> points to {base_dom}", 8)

    precedence = (parsed.header("Precedence") or "").lower()
    if parsed.header("List-Unsubscribe") or precedence in ("bulk", "list", "junk"):
        result.add(
            "bulk_marketing",
            "bulk-mail markers present (List-Unsubscribe / Precedence)",
            0,
            category="content",
        )

    if parsed.html_body and not parsed.text_body:
        result.add("html_only", "HTML-only message with no plain-text part", 2)
    if not body.strip():
        result.add("empty_body", "message has no readable body", 3)

    # ---- link hygiene --------------------------------------------------
    if urls:
        flagged = [u for u in urls if u.score >= 10]
        if flagged:
            result.add("high_risk_link", f"{len(flagged)} high-risk link(s)", 4)
        if len(urls) > 25:
            result.add("link_flood", f"{len(urls)} links in one message", 2)

        link_hosts = {u.registrable for u in urls if u.registrable}
        deceptive = bool(phrases["credential"] or phrases["urgency"] or (html is not None and html.has_password_field))
        sender_domains = set(own_domains or ())
        if from_org:
            sender_domains.add(from_org)
        if from_org and link_hosts and not (link_hosts & sender_domains) and deceptive:
            result.add(
                "links_off_sender_domain",
                f"none of the {len(link_hosts)} link domains match the sender domain {from_org}",
                7,
            )
        if len(link_hosts) >= 4:
            result.add("many_link_domains", f"links span {len(link_hosts)} domains", 3)
        if len(body.strip()) < 200:
            result.add("link_only_body", "almost no text, the message is essentially just links", 4)

    if deceptive_body:
        body_brand = _brand_in(body[:4000])
        if body_brand and from_org:
            official = intel.BRANDS.get(body_brand, ())
            if not any(from_org == d or from_org.endswith("." + d) for d in official):
                result.add(
                    "brand_in_body_offdomain",
                    f"body talks about '{body_brand}' but the sender domain is {from_org}",
                    8,
                    category="identity",
                )

    return result
