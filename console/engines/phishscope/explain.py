"""Plain language for a verdict, built from the analysis that produced it.

A row says "malicious, 100". Someone who has never triaged a message needs the
paragraph after it: what the message claimed, which signals fired and what each
was worth, which signals argued the other way, what would make this a false
positive, and what to do next.

Everything here is read off the analysis - the signals and their points, the
model's own contribution per signal, the verdict and the action - so the
paragraph cannot drift from the score. A test asserts the text changes when the
score does.
"""
from __future__ import annotations

from typing import List

# What an analyst should do, per verdict. The analysis already carries an action
# string; this adds the steps behind it rather than replacing it.
NEXT_STEPS = {
    "malicious": ("Quarantine the message, then check whether anyone in the mailbox "
                  "opened it or followed a link - a delivered phish is a different incident "
                  "from a blocked one. Report the sender domain to whoever runs the mail "
                  "gateway, and look for the same subject or the same link in other mailboxes."),
    "suspicious": ("Hold it for a person to read rather than delivering it. Check the sender's "
                   "history with the recipient: first contact from this domain is the fact that "
                   "decides it."),
    "benign": ("No action needed. If the message still looks wrong to the recipient, the signals "
               "that did not fire are in the analysis - that is what a second opinion would need."),
}


def _direction(contribution: float) -> str:
    return "raised" if contribution >= 0 else "lowered"


FAILING_AUTH = ("fail", "none", "softfail", "permerror", "temperror")


def auth_result(payload, mechanism: str) -> str:
    """The normalized result for one mechanism, whatever shape the analysis stored.

    The analysis nests each mechanism ({"result": "none", ...}) and stores DKIM as a
    list of signatures. Reading the raw value as a string is how an earlier version
    announced "authentication passed" over a message whose SPF and DMARC both said
    none - so this reads the result field and lowercases it, and returns "" when the
    mechanism is absent.
    """
    value = (payload.get("authentication") or {}).get(mechanism)
    if value is None:
        return ""
    if isinstance(value, list):
        results = [auth_result({"authentication": {mechanism: item}}, mechanism) for item in value]
        results = [item for item in results if item]
        return results[0] if results else ""
    if isinstance(value, dict):
        value = value.get("result", "")
    return str(value).strip().lower()


def doubt_paragraph(payload, verdict: str) -> str:
    """The sentence that tells a reader how far to trust the verdict.

    Three states, not two: authentication that failed, authentication that passed,
    and a message that carries no authentication results at all. Collapsing the
    third into the second is how a message with no SPF, DKIM or DMARC headers got
    called "authentication passed" - nothing had been checked.
    """
    lead = ("What would make this benign" if verdict != "benign"
            else "What would change this verdict")
    failed = [name for name in ("spf", "dkim", "dmarc")
              if auth_result(payload, name) in FAILING_AUTH]
    if failed:
        return ("%s: the %s result(s) would be explained by a forwarding list or a mailing "
                "list that rewrites the envelope, and by a domain that publishes no policy. "
                "Check the sender's own DNS before believing the failure."
                % (lead, ", ".join(name.upper() for name in failed)))
    if any(auth_result(payload, name) for name in ("spf", "dkim", "dmarc")):
        return ("%s: authentication passed, so the remaining signals are about content - a "
                "legitimate bulk sender with marketing language and many links looks like this."
                % lead)
    return ("%s: this message carries no SPF, DKIM or DMARC result, so nothing about the "
            "sender's domain was checked. The score rests on content alone, and a content-only "
            "score is the easiest kind to be wrong about." % lead)


def explain_analysis(payload: dict) -> str:
    detail = payload.get("score_detail") or {}
    findings = payload.get("findings") or []
    email = payload.get("email") or {}
    verdict = payload.get("verdict") or detail.get("verdict") or "unknown"
    score = payload.get("score", detail.get("score", 0))
    action = payload.get("action") or detail.get("action") or ""

    lines: List[str] = []
    sender = email.get("from_address") or email.get("from_domain") or "an unknown sender"
    subject = email.get("subject") or "(no subject)"
    lines.append("Verdict %s, score %s: %s from %s" % (verdict, score, subject, sender))
    if action:
        lines.append("The engine's action: " + action + ".")

    raised = [f for f in findings if float(f.get("contribution", 0)) >= 0]
    lowered = [f for f in findings if float(f.get("contribution", 0)) < 0]
    if raised:
        lines.append("What raised the score (%d signal(s), strongest first):" % len(raised))
        for finding in sorted(raised, key=lambda f: -float(f.get("contribution", 0))):
            lines.append("  - %s (%s, %s point(s), %+.2f to the score): %s"
                         % (finding.get("code"), finding.get("category"),
                            finding.get("points"), float(finding.get("contribution", 0)),
                            finding.get("note", "")))
    if lowered:
        lines.append("What argued the other way (%d signal(s)):" % len(lowered))
        for finding in sorted(lowered, key=lambda f: float(f.get("contribution", 0))):
            lines.append("  - %s (%s): %s, %.2f to the score"
                         % (finding.get("code"), finding.get("category"),
                            finding.get("note", ""), float(finding.get("contribution", 0))))
    if detail.get("raw_points") is not None:
        # The per-finding contributions do not add up to raw_points, and saying they
        # do is what made two reviewers stop and check: the logit is the model's
        # intercept plus the contributions, and the intercept was never shown.
        total = detail.get("contributions_total")
        intercept = detail.get("intercept")
        if total is not None and intercept is not None:
            lines.append("The signals above sum to %+.2f on the %s model. That model's "
                         "intercept is %+.2f, so the logit is %+.2f: intercept %+.2f plus "
                         "%+.2f from the signals. The engine turns that logit into the 0-100 "
                         "score above."
                         % (float(total), detail.get("model", "fitted"), float(intercept),
                            float(detail["raw_points"]), float(intercept), float(total)))
        else:
            lines.append("The signals above sum to %.2f raw points on the %s model, which the "
                         "engine turns into the 0-100 score above."
                         % (float(detail["raw_points"]), detail.get("model", "fitted")))

    lines.append(doubt_paragraph(payload, verdict))
    lines.append("What to do next: " + NEXT_STEPS.get(verdict, NEXT_STEPS["suspicious"]))
    return "\n".join(lines)
