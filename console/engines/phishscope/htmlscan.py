"""Minimal HTML inspection built on the stdlib parser.

Collects the pieces a phishing triage cares about: links with their visible
text, forms and password inputs, hidden blocks, meta refreshes, iframes and
script bodies. No third-party HTML library, so the tool installs with nothing
but the standard library.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"}


@dataclass
class Anchor:
    href: str
    text: str = ""
    title: str = ""


@dataclass
class Form:
    action: str = ""
    method: str = ""
    has_password: bool = False
    inputs: list[str] = field(default_factory=list)


@dataclass
class HTMLScanResult:
    anchors: list[Anchor] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    iframes: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    meta_refresh: list[str] = field(default_factory=list)
    hidden_text: list[str] = field(default_factory=list)
    base_href: str = ""
    text: str = ""
    has_password_field: bool = False
    zero_width_count: int = 0
    uses_display_none: bool = False
    has_obfuscated_js: bool = False

    @property
    def is_html(self) -> bool:
        return bool(self.anchors or self.forms or self.text)


_OBFUSCATION = re.compile(
    r"(eval\s*\(|unescape\s*\(|atob\s*\(|fromCharCode|String\.fromCharCode|"
    r"document\.write\s*\(\s*unescape|\\x[0-9a-f]{2}\\x[0-9a-f]{2}|"
    r"base64_decode|charCodeAt\s*\(\s*0\s*\))",
    re.I,
)

_HIDDEN_STYLE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|em|%)?|"
    r"opacity\s*:\s*0(\.0+)?\s*[;\"']|height\s*:\s*0\s*[;\"']|"
    r"max-height\s*:\s*0|color\s*:\s*#?fff(fff)?\s*[;\"']|"
    r"color\s*:\s*white|position\s*:\s*absolute\s*;\s*left\s*:\s*-\d{3,})",
    re.I,
)
# Concealed text is still text: phishing hides the payload from the reader and
# expects a filter to read it, so the content scan deliberately includes it.
# The *finding* is what needs a size floor - single words and signature
# fragments ("Best,") sit inside height:0 wrappers in ordinary mail.
MIN_HIDDEN_CHARS = 12


VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
             "meta", "param", "source", "track", "wbr"}


class _Scanner(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.result = HTMLScanResult()
        self._text_parts: list[str] = []
        self._hidden_stack: list[bool] = []
        self._current_anchor: Anchor | None = None
        self._anchor_depth = 0
        self._in_script = False
        self._in_style = False
        self._current_form: Form | None = None
        self._form_depth = 0

    # -- tags -----------------------------------------------------------
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        style = a.get("style", "")
        hidden = "hidden" in a or _HIDDEN_STYLE.search(style or "") is not None
        if hidden:
            self.result.uses_display_none = True

        if tag == "a":
            self._current_anchor = Anchor(href=a.get("href", ""), title=a.get("title", ""))
            self._anchor_depth = len(self._hidden_stack)
        elif tag == "img":
            src = a.get("src", "")
            if src:
                self.result.images.append(src)
        elif tag == "iframe":
            src = a.get("src", "")
            if src:
                self.result.iframes.append(src)
        elif tag == "form":
            self._current_form = Form(action=a.get("action", ""), method=a.get("method", ""))
            self._form_depth = len(self._hidden_stack)
        elif tag == "input":
            itype = a.get("type", "").lower()
            name = a.get("name", "") or a.get("id", "")
            if itype == "password":
                self.result.has_password_field = True
                if self._current_form:
                    self._current_form.has_password = True
            if self._current_form and name:
                self._current_form.inputs.append(f"{itype or 'text'}:{name}")
        elif tag == "base":
            self.result.base_href = a.get("href", "")
        elif tag == "meta":
            if a.get("http-equiv", "").lower() == "refresh":
                self.result.meta_refresh.append(a.get("content", ""))
        elif tag == "script":
            self._in_script = True
        elif tag == "style":
            self._in_style = True

        if tag not in VOID_TAGS:
            self._hidden_stack.append(hidden)
        if tag in {"br", "p", "div", "tr", "td", "li", "h1", "h2", "h3"}:
            self._text_parts.append(" ")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag in {"a", "form"}:
            self.handle_endtag(tag)
        if tag in {"script", "style"}:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._current_anchor is not None:
            self._current_anchor.text = re.sub(r"\s+", " ", self._current_anchor.text).strip()
            self.result.anchors.append(self._current_anchor)
            self._current_anchor = None
        elif tag == "form" and self._current_form is not None:
            self.result.forms.append(self._current_form)
            self._current_form = None
        elif tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        if tag not in VOID_TAGS and self._hidden_stack:
            self._hidden_stack.pop()

    # -- text -----------------------------------------------------------
    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self._in_style:
            return
        if self._in_script:
            self.result.scripts.append(data[:5000])
            return
        if self._current_anchor is not None:
            self._current_anchor.text += data
        if any(self._hidden_stack):
            stripped = data.strip()
            if stripped:
                self.result.hidden_text.append(stripped[:300])
            return
        self._text_parts.append(data)


def scan_html(html: str) -> HTMLScanResult:
    scanner = _Scanner()
    try:
        scanner.feed(html or "")
        scanner.close()
    except Exception:
        # HTMLParser is tolerant; a failure here means we still keep what we got.
        pass
    result = scanner.result
    text = "".join(scanner._text_parts)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    result.text = text.strip()
    result.zero_width_count = sum(text.count(ch) for ch in ZERO_WIDTH)
    joined_scripts = " ".join(result.scripts)
    result.has_obfuscated_js = bool(_OBFUSCATION.search(joined_scripts))
    return result
