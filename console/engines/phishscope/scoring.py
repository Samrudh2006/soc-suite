"""Evidence aggregation: weighted findings -> 0-100 risk score -> analyst verdict.

Two scoring paths:

* **Fitted model (default).** ``phishscope/weights.json`` holds coefficients
  learned on the dev split by ``scripts/fit_weights.py``. Each evidence code
  contributes ``coefficient * points`` to a logit, squashed to 0-100. The
  coefficients are frozen before the test split is evaluated, and the file
  records exactly which rows produced them.
* **Hand weights (fallback).** Used when no weights file is present, e.g. in a
  fresh checkout before the fit script runs. Same evidence, hand-assigned
  points and category caps.

Either way every point in the score traces to a named finding with a note.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import dataclass, field

WEIGHTS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "weights.json")

VERDICT_MALICIOUS = 70
VERDICT_SUSPICIOUS = 40
SCALE = 52.0

CATEGORY_CAPS = {"auth": 45, "identity": 35, "content": 40, "url": 45, "attachment": 45}


@dataclass
class Finding:
    code: str
    note: str
    points: int
    category: str
    contribution: float = 0.0

    @property
    def direction(self) -> str:
        """Which way this finding argues, in the reader's terms.

        ``contribution`` is what the fitted model did with the code, so it is the
        honest signal when there is a model. Without one, the static points are the
        whole story. A code that carries neither is a label rather than evidence:
        ``advance_fee_fraud`` is written as zero points on purpose, to name a message
        without moving its verdict.
        """
        if self.contribution < 0 or (self.contribution == 0 and self.points < 0):
            return "against"
        if self.contribution == 0 and self.points == 0:
            return "neutral"
        return "for"

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "note": self.note,
            "points": self.points,
            "category": self.category,
            "contribution": round(self.contribution, 3),
            "direction": self.direction,
        }


@dataclass
class Score:
    score: int
    verdict: str
    action: str
    raw: float
    intercept: float = 0.0
    contributions_total: float = 0.0
    categories: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    model: str = "hand"

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "verdict": self.verdict,
            "action": self.action,
            "raw_points": round(self.raw, 3),
            # raw_points is the fitted model's logit, which is the intercept plus
            # the weighted findings. Printing the two parts beside it is what lets
            # a reader add the per-finding contributions up and land on the number
            # the report states, instead of finding a gap nobody explains.
            "intercept": round(self.intercept, 3),
            "contributions_total": round(self.contributions_total, 3),
            # Which model produced these numbers. Two reports that disagree on a
            # contribution are usually two different weights files, and a digest
            # of the file settles that without either side guessing.
            "model_digest": model_digest(),
            "categories": self.categories,
            "model": self.model,
            "findings": [f.to_dict() for f in self.findings],
        }


LOGIT_SPAN = 11.0


def model_digest(path: str = WEIGHTS_PATH) -> str | None:
    """First 12 hex of the weights file, so a report names the model it used."""
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:12]
    except OSError:
        return None


def score_from_logit(z: float) -> int:
    """Map a logit to 0-100 on a linear scale.

    A sigmoid saturates: real mail piles up at 99-100 and the analyst cannot
    rank inside the malicious band. This keeps the ordering (so AUC and every
    threshold comparison are unchanged) but spreads the scores out.
    """
    value = (max(-LOGIT_SPAN, min(LOGIT_SPAN, z)) + LOGIT_SPAN) / (2 * LOGIT_SPAN)
    return int(round(100 * value))


# A malicious verdict needs at least one anchor: evidence that ties the message
# to a false identity, a failed authentication check, a credential ask or a
# dangerous attachment. Marketing mail can look risky on link and wording
# signals alone, and those belong in the suspicious band, not the blocked one.
ANCHOR_CODES = {
    "dmarc_fail", "spf_fail", "spf_softfail", "spf_unaligned", "dkim_fail",
    "dkim_unaligned", "compauth_fail", "reply_to_mismatch", "reply_to_freemail",
    "return_path_mismatch", "display_name_brand_spoof", "display_name_email_mismatch",
    "brand_from_freemail", "credential_request", "password_form", "form_posts_offsite",
    "brand_lookalike_host", "typosquat", "ip_literal", "brand_in_body_offdomain",
    "risky_attachment", "html_attachment_credential_form", "base_href_offsite",
    "links_off_sender_domain", "subject_brand", "unsigned_from",
}


# Advance-fee fraud (419) is language and nothing else: no link, no spoofed
# header, no attachment. The score already escalates a lot of it - 54.4% of a
# 3,332-message corpus reaches the engine's own malicious line - and also
# escalates 6.33% of ordinary 2008 list mail, so what is missing is not reach but
# a name. Both rates are re-measured on every run by
# scripts/external_messages.py into eval/results/external_messages.json. Measured on 3,332 419 messages against 17,312 legitimate messages and
# 251 modern list messages (docs/EXTERNAL.md, eval/results/fraud_separation.json):
# two of the four markers is 45% of the fraud corpus at 0.35% of the legitimate
# mail, precision 0.961 on the half the rule was not fitted on.
FRAUD_MARKERS = {
    "reward_language", "urgency_language", "generic_greeting", "subject_caps",
}


def _name_fraud(findings: list) -> list:
    """Add a zero-point finding that says what the message is.

    Zero points on purpose: the verdict is unchanged, because the score is not
    what was wrong. An analyst reading a 41 needs to know it is advance-fee fraud
    and not a security newsletter, and this is the finding that says so.
    """
    present = {finding.code for finding in findings}
    markers = FRAUD_MARKERS & present
    if len(markers) < 2:
        return findings
    note = ("advance-fee fraud pattern: %d of 4 language markers (%s) and no link "
            "or header evidence required" % (len(markers), ", ".join(sorted(markers))))
    return list(findings) + [Finding("advance_fee_fraud", note, 0.0, "content")]


def finalize_score(codes: set[str], z: float, model: dict | None) -> int:
    score = score_from_logit(z)
    # Only bulk/marketing mail is capped: a newsletter can carry risk-looking
    # links and urgency wording without being a credential phish, while a plain
    # message with no anchors is often exactly the old-style phish we must keep.
    if model and "bulk_marketing" in codes and not (codes & ANCHOR_CODES):
        ceiling = int(model.get("thresholds", {}).get("malicious", VERDICT_MALICIOUS)) - 1
        score = min(score, max(ceiling, 0))
    return score


def load_model(path: str = WEIGHTS_PATH) -> dict | None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            model = json.load(fh)
        if "weights" in model and "intercept" in model:
            return model
    except (OSError, json.JSONDecodeError):
        pass
    return None


# Codes that record the absence of content rather than anything wrong with it.
# A message can be empty for innocent reasons: a calendar reply, a delivery
# bounce, a notification whose text lives in an attachment the sender stripped.
NO_EVIDENCE_CODES = {"empty_body"}


def evidence_ceiling(findings, model: dict | None = None) -> int | None:
    """The highest score the findings can support, or None when they support any.

    The score is a fitted logit whose intercept is already high enough that a
    message with no findings at all scored 37 and read as "suspicious", and a
    message whose only finding was an empty body scored 54 and read as
    "malicious". Both verdicts rest on nothing an analyst could check. A
    verdict has to come from evidence, so:

    * no findings at all - nothing to quarantine on, so stay below suspicious;
    * only the absence of a body - the one thing found is that nothing was
      found, so the message may be held for review but never quarantined.
    """
    malicious, suspicious = VERDICT_MALICIOUS, VERDICT_SUSPICIOUS
    if model and "thresholds" in model:
        malicious = int(model["thresholds"].get("malicious", VERDICT_MALICIOUS))
        suspicious = int(model["thresholds"].get("suspicious", VERDICT_SUSPICIOUS))
    # A finding that carries no weight either way is a label, not evidence: bulk_marketing
    # names a kind of mail, advance_fee_fraud names a pattern, and neither is something an
    # analyst can act on. Counting them as evidence let the fitted intercept - which carries
    # the corpus's phishing-heavy base rate - put a fully authenticated release notice at 41
    # and read it as suspicious. The ceiling looks at what argues, not at what is named.
    # "Suspicious" has to mean that something argues for risk. Evidence that argues against
    # it - a passing DMARC, a signed body, a link on the sender's own domain - is not a
    # reason to hold a message, and a label like bulk_marketing is not evidence at all. So
    # the ceiling applies unless some finding points at the message, which is what a clean
    # authenticated notice and a 41 inherited from the corpus prior had in common.
    substantive = [finding for finding in findings if finding.direction == "for"]
    if not substantive:
        return max(suspicious - 1, 0)
    if all(finding.code in NO_EVIDENCE_CODES for finding in substantive):
        return max(malicious - 1, 0)
    return None


def verdict_for(score: float, model: dict | None = None) -> tuple[str, str]:
    if model and "thresholds" in model:
        malicious = model["thresholds"].get("malicious", VERDICT_MALICIOUS)
        suspicious = model["thresholds"].get("suspicious", VERDICT_SUSPICIOUS)
    else:
        malicious, suspicious = VERDICT_MALICIOUS, VERDICT_SUSPICIOUS
    if score >= malicious:
        return "malicious", "Quarantine and report to the security team"
    if score >= suspicious:
        return "suspicious", "Hold for analyst review; do not click links"
    return "benign", "Deliver with normal filtering"


def _cap(points: float, category: str) -> float:
    cap = CATEGORY_CAPS.get(category, 40)
    return max(-cap, min(cap, points))


def _collect(auth, content, urls, attachment_findings) -> list[Finding]:
    findings: list[Finding] = []
    for f in auth.findings:
        findings.append(Finding(f.code, f.note, f.points, "auth"))
    for f in content.findings:
        findings.append(Finding(f.code, f.note, f.points, f.category))

    if urls:
        strongest = max(urls, key=lambda u: u.score)
        if strongest.score:
            findings.append(
                Finding(
                    "risky_url",
                    f"riskiest link {strongest.host or strongest.raw}: " + "; ".join(strongest.notes[:3]),
                    min(strongest.score, 30),
                    "url",
                )
            )
        flagged = [u for u in urls if u.score >= 10]
        if len(flagged) > 1:
            findings.append(
                Finding("multiple_risky_urls", f"{len(flagged)} links carry risk flags",
                        min(4 * (len(flagged) - 1), 12), "url")
            )

    for att in attachment_findings:
        if att["score"]:
            findings.append(
                Finding(
                    "risky_attachment",
                    f"{att['filename'] or 'unnamed'}: " + "; ".join(att["notes"][:3]),
                    min(att["score"], 35),
                    "attachment",
                )
            )
    return findings


def combine(auth, content, urls, attachment_findings, model: dict | None = None) -> Score:
    model = model if model is not None else load_model()
    findings = _collect(auth, content, urls, attachment_findings)

    if model:
        weights = model["weights"]
        totals: dict[str, float] = {}
        for finding in findings:
            totals[finding.code] = totals.get(finding.code, 0.0) + finding.points
        z = float(model["intercept"])
        contributions = {}
        for code, points in totals.items():
            weight = weights.get(code)
            if weight is None:
                continue
            contributions[code] = weight * points
            z += weight * points
        findings = _name_fraud(findings)
        score = finalize_score({f.code for f in findings}, z, model)
        ceiling = evidence_ceiling(findings, model)
        if ceiling is not None:
            score = min(score, ceiling)
        for finding in findings:
            finding.contribution = contributions.get(finding.code, 0.0)
        findings.sort(key=lambda f: abs(f.contribution), reverse=True)
        verdict, action = verdict_for(score, model)
        return Score(score=score, verdict=verdict, action=action, raw=z,
                     intercept=float(model["intercept"]),
                     contributions_total=sum(contributions.values()),
                     categories={k: round(v, 2) for k, v in contributions.items()},
                     findings=findings, model="fitted")

    findings = _name_fraud(findings)
    categories: dict[str, float] = {}
    for finding in findings:
        categories[finding.category] = categories.get(finding.category, 0) + finding.points
    capped = {cat: _cap(value, cat) for cat, value in categories.items()}
    raw = sum(capped.values())
    score = int(round(100 * (1 - math.exp(-max(raw, 0.0) / SCALE))))
    score = max(0, min(100, score))
    ceiling = evidence_ceiling(findings, None)
    if ceiling is not None:
        score = min(score, ceiling)
    verdict, action = verdict_for(score, None)
    findings.sort(key=lambda f: (abs(f.points), f.code), reverse=True)
    return Score(score=score, verdict=verdict, action=action, raw=raw,
                 intercept=0.0, contributions_total=raw,
                 categories={k: round(v, 1) for k, v in capped.items()},
                 findings=findings, model="hand")
