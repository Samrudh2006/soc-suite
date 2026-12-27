"""Template similarity: a second detection family that is not URL string analysis.

Every other signal in this repository reads a string - a host, a header, a
subject line. Phishing kits are copied, so the same page arrives again with a
different host and the same DOM: the same form, the same field names, the same
button text, the same brand word in the same place.

This module fingerprints the HTML body instead of the URL:

* **structure** - the tag path sequence with depth, which is what a copied
  template keeps and a rewritten one loses;
* **form shape** - number of forms, input types and names, whether the form
  posts off the sender's domain;
* **text skeleton** - the visible text with digits and punctuation collapsed,
  as character shingles, which survives a change of date or reference number.

A message is compared with a bank of known-bad templates. The score is a
weighted blend of the two similarities, and the threshold is fixed in advance
(see ``TEMPLATE_THRESHOLD``) rather than tuned on the evaluation set, because a
threshold chosen on the set it is measured against measures nothing.
``scripts/measure_dom.py`` reports what it does to precision and recall on the
committed gate pack, including a threshold sweep so the reader can see the
sensitivity the single number hides.
"""

from __future__ import annotations

import hashlib
import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

TEMPLATE_THRESHOLD = 0.55
STRUCTURE_WEIGHT = 0.6
TEXT_WEIGHT = 0.4
SKIP_TAGS = {"script", "style", "head", "meta", "link", "noscript"}


class _Walker(HTMLParser):
    """Collects the tag path sequence, form shape and visible text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.path: list[str] = []
        self.stack: list[str] = []
        self.forms: list[dict] = []
        self.text: list[str] = []
        self._in_skip = 0
        self._current_form: dict | None = None

    def handle_starttag(self, tag, attrs):
        if tag in SKIP_TAGS:
            self._in_skip += 1
            return
        self.stack.append(tag)
        self.path.append(f"{'/'.join(self.stack[-4:])}")
        if tag == "form":
            self._current_form = {"action": dict(attrs).get("action", ""), "inputs": []}
            self.forms.append(self._current_form)
        elif tag in ("input", "button", "select", "textarea"):
            values = dict(attrs)
            if self._current_form is not None:
                self._current_form["inputs"].append(
                    f"{tag}:{values.get('type', '')}:{values.get('name', '')}"
                )

    def handle_endtag(self, tag):
        if tag in SKIP_TAGS:
            self._in_skip = max(0, self._in_skip - 1)
            return
        if tag in self.stack:
            while self.stack and self.stack.pop() != tag:
                pass
        if tag == "form":
            self._current_form = None

    def handle_data(self, data):
        if self._in_skip:
            return
        text = data.strip()
        if text:
            self.text.append(text)


def _normalise_text(parts: list[str]) -> str:
    text = " ".join(parts).lower()
    text = re.sub(r"[0-9]+", "#", text)
    text = re.sub(r"[^a-z# ]+", " ", text)
    return " ".join(text.split())


def _shingles(text: str, size: int = 5) -> set[str]:
    words = text.split()
    if len(words) < size:
        return {" ".join(words)} if words else set()
    return {" ".join(words[index:index + size]) for index in range(len(words) - size + 1)}


@dataclass
class Template:
    """The fingerprint of one HTML body."""

    key: str = ""
    structure: set[str] = field(default_factory=set)
    text: set[str] = field(default_factory=set)
    form_shape: set[str] = field(default_factory=set)
    html_bytes: int = 0

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "structure": sorted(self.structure),
            "text": sorted(self.text),
            "form_shape": sorted(self.form_shape),
            "html_bytes": self.html_bytes,
        }

    @classmethod
    def from_dict(cls, row: dict) -> "Template":
        return cls(
            key=row.get("key", ""),
            structure=set(row.get("structure", [])),
            text=set(row.get("text", [])),
            form_shape=set(row.get("form_shape", [])),
            html_bytes=int(row.get("html_bytes", 0)),
        )


def signature(html_body: str) -> Template | None:
    """Fingerprint an HTML body, or None when there is nothing to fingerprint."""
    if not html_body or len(html_body.strip()) < 40:
        return None
    walker = _Walker()
    try:
        walker.feed(html_body)
        walker.close()
    except Exception:  # html.parser raises on genuinely broken markup
        return None
    if not walker.path:
        return None
    text = _normalise_text(walker.text)
    form_shape = {f"form:{len(form['inputs'])}" for form in walker.forms}
    for form in walker.forms:
        form_shape.update(form["inputs"])
    key = hashlib.sha256(("|".join(walker.path) + "||" + text[:2000]).encode()).hexdigest()[:16]
    return Template(
        key=key,
        structure=set(walker.path),
        text=_shingles(text),
        form_shape=form_shape,
        html_bytes=len(html_body),
    )


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    union = left | right
    return len(left & right) / len(union) if union else 0.0


def _containment(left: set[str], right: set[str]) -> float:
    """How much of the smaller set is inside the larger one."""
    if not left or not right:
        return 0.0
    smaller, larger = (left, right) if len(left) <= len(right) else (right, left)
    return len(smaller & larger) / len(smaller)


def similarity(left: Template, right: Template) -> float:
    """A 0-1 score: structure by Jaccard, text by containment of the smaller.

    A template with no visible text is a structural stub, not a page: a real
    newsletter and a real phishing kit both reduce to the same two-tag skeleton
    when the walker finds no text, and structure alone carries 0.6, which is over
    the match threshold. Two stubs therefore score 0 against each other, whatever
    their skeletons have in common. Measured on the committed gate pack: one
    campaign merged a 2002 newsletter with five 2026 phishing kits on exactly that
    collision before this rule existed.
    """
    if not left.text or not right.text:
        return 0.0
    structure = _jaccard(left.structure, right.structure)
    text = _containment(left.text, right.text)
    return round(STRUCTURE_WEIGHT * structure + TEXT_WEIGHT * text, 4)


def form_overlap(left: Template, right: Template) -> float:
    return _jaccard(left.form_shape, right.form_shape)


@dataclass
class Match:
    score: float
    key: str = ""
    form_overlap: float = 0.0

    def to_dict(self) -> dict:
        return {"score": self.score, "key": self.key, "form_overlap": self.form_overlap}


class Bank:
    """Known-bad templates, matched by best similarity."""

    def __init__(self, templates: list[Template] | None = None):
        self.templates = list(templates or [])

    def add(self, template: Template | None) -> None:
        if template and all(existing.key != template.key for existing in self.templates):
            self.templates.append(template)

    def best(self, template: Template | None) -> Match:
        if template is None or not self.templates:
            return Match(0.0)
        best = Match(0.0)
        for candidate in self.templates:
            score = similarity(template, candidate)
            if score > best.score:
                best = Match(score, candidate.key, form_overlap(template, candidate))
        return best

    def is_match(self, template: Template | None, threshold: float = TEMPLATE_THRESHOLD) -> Match | None:
        match = self.best(template)
        return match if match.score >= threshold else None

    def to_dict(self) -> dict:
        return {"threshold": TEMPLATE_THRESHOLD, "templates": [t.to_dict() for t in self.templates]}

    @classmethod
    def from_dict(cls, payload: dict) -> "Bank":
        return cls([Template.from_dict(row) for row in payload.get("templates", [])])


def finding_for(match: Match | None, points: int = 8):
    """The evidence a template match contributes, or None."""
    if not match:
        return None
    return {
        "code": "dom_template_match",
        "note": (
            f"page structure and text match a known-bad template "
            f"({match.score:.2f} similarity, form overlap {match.form_overlap:.2f})"
        ),
        "points": points,
        "category": "content",
    }


def visible_text(html_body: str) -> str:
    walker = _Walker()
    try:
        walker.feed(html_body)
        walker.close()
    except Exception:
        return ""
    return html.unescape(" ".join(walker.text))
