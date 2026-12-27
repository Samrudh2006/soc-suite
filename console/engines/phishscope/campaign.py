"""Campaign keys: group a queue of reported mail into waves.

A reported-mail queue is not a list of independent messages. One wave sends the
same page, the same attachment or the same subject line from a rotating set of
hosts, so an analyst who triages message by message triages one campaign forty
times. This module derives campaign keys from the evidence the analyser already
produced, and groups the messages that share one.

The keys are evidence, not guesses. Each one has to be specific enough that two
unrelated messages are unlikely to share it:

    kit:<template key>     the same HTML body: tag path, form shape and text
    file:<sha256>          the same attachment bytes
    path:<path template>   the same non-tracker URL path with ids collapsed
    subject:<stem>         the same subject once reply markers, digits, dates
                           and reference numbers are removed

kit, file and path group on their own: each names something that had to be
copied from one wave to the next. The subject stem is weak - "Notification of
Limited Account Access" belongs to more than one wave - so a subject match only
counts when the two messages also agree on the sender's registrable domain.

Nothing here touches the network, and the same message always produces the same
keys, so a queue grouped twice gives the same answer.

    >>> from phishscope.analyzer import analyze_file
    >>> from phishscope import campaign
    >>> row = {"id": "a", "keys": campaign.keys(analyze_file("m.eml"))}
    >>> campaign.cluster([row])[0]["size"]
    1
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

from . import dom

STRONG_KINDS = ("kit", "file", "path")

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# A path segment that is a counter, a pixel or a beacon, not a page: 25 of the
# 150 phishing messages in the committed gate pack carry a /track/ or
# /pixel.gif link, and grouping on those would merge unrelated waves.
_TRACKER_SEGMENT = re.compile(
    r"^(?:track|tracking|trk|click|clicks|open|opens|pixel|pixels|beacon|image|images|img|"
    r"logo|logos|banner|banners|spacer|blank|dot|clear|e|p|o|r|c|t|wf|ss)$",
    re.IGNORECASE,
)
_TRACKER_EXT = re.compile(r"\.(?:gif|png|jpe?g|bmp|css|js|ico|svg)$", re.IGNORECASE)

# Values that change per recipient or per send, collapsed so two copies of one
# page keep the same template: hex ids, uuids, long digit runs, base64 blobs.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_HEX = re.compile(r"\b[0-9a-f]{8,}\b", re.IGNORECASE)
_DIGITS = re.compile(r"\d+")
_B64 = re.compile(r"\b[A-Za-z0-9+_-]{20,}={0,2}\b")

_REPLY_PREFIX = re.compile(r"^\s*(?:(?:re|fw|fwd|aw|sv|vs)\s*(?:\[\d+\])?\s*:\s*)+", re.IGNORECASE)
_TAG_PREFIX = re.compile(r"^\s*(?:\[[^\]]{1,40}\]\s*)+")
_REFERENCE = re.compile(r"\(\s*#?\s*[A-Z0-9][A-Z0-9-]{3,}\s*\)")
_MONTHS = re.compile(
    r"\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\b", re.IGNORECASE
)


def _collapse(text: str) -> str:
    """Replace the parts of a path or subject that change between sends."""
    text = _UUID.sub("<id>", text)
    text = _B64.sub("<id>", text)
    text = _HEX.sub("<id>", text)
    return _DIGITS.sub("<n>", text)


def _is_tracker(path: str) -> bool:
    """A path is a tracker when any segment is a counter, pixel or beacon word.

    One segment is enough: /track/abc123 and /wf/open?u=... are counters even
    when the rest of the path looks like a page.
    """
    if _TRACKER_EXT.search(path):
        return True
    return any(_TRACKER_SEGMENT.match(segment) for segment in path.split("/") if segment)


def path_template(url: str) -> str:
    """The URL path with per-send ids collapsed, or "" when it is not a page.

    A template has to keep enough of the path to name one page: at least three
    letters that survived the collapse, and not a tracker, pixel or static file.
    """
    try:
        path = urlsplit(url).path
    except ValueError:
        return ""
    if not path or path == "/":
        return ""
    path = _collapse(path)
    if _is_tracker(path):
        return ""
    # a template has to name one page, not a whole site: two segments and ten
    # letters, so /login.php or /index does not become a key that groups every
    # unrelated kit that happens to use the same filename
    if len([segment for segment in path.split("/") if segment]) < 2:
        return ""
    if sum(1 for ch in path if ch.isalpha()) < 10:
        return ""
    return path.lower()


def subject_stem(subject: str) -> str:
    """The subject with reply markers, tags, dates and reference numbers gone."""
    text = _REPLY_PREFIX.sub("", subject or "")
    text = _TAG_PREFIX.sub("", text)
    text = _REFERENCE.sub("", text)
    text = _MONTHS.sub("", text)
    text = _collapse(text)
    text = re.sub(r"[^a-z0-9 ]+", " ", text.lower())
    words = " ".join(text.split()[:8]).strip()
    # a stem has to name a message: three words and ten characters
    if len(words) < 10 or len(words.split()) < 3:
        return ""
    return words


def keys(analysis) -> dict:
    """Campaign keys for one analysis, as {kind: value}.

    Empty values are dropped, so a message with no HTML body has no kit key
    rather than an empty one that would group every such message together.
    """
    found: dict[str, str] = {}

    parsed = getattr(analysis, "parsed", None)
    html = getattr(parsed, "html_body", "") or ""
    template = dom.signature(html) if html else None
    # a template has to carry visible text to name a kit: a body whose walker
    # finds no text reduces to a tag skeleton that unrelated mail shares, and
    # keying on it merged 244 messages into one campaign on phishing_pot
    if template is not None and template.html_bytes >= 200 and len(template.text) >= 5:
        found["kit"] = template.key

    for attachment in getattr(analysis, "attachments", []) or []:
        digest = (attachment or {}).get("sha256") or ""
        # the digest of zero bytes is not evidence of the same file: 35 messages
        # on phishing_pot carry an empty part, and the hash grouped all of them
        if digest and digest != EMPTY_SHA256:
            found["file"] = digest
            break

    for url in getattr(analysis, "urls", []) or []:
        candidate = url if isinstance(url, str) else getattr(url, "url", "")
        template_path = path_template(candidate)
        if template_path:
            found["path"] = template_path
            break

    subject = getattr(parsed, "subject", "") or ""
    stem = subject_stem(subject)
    if stem:
        found["subject"] = stem

    sender = (getattr(parsed, "from_domain", "") or "").lower()
    if sender:
        found["sender"] = sender

    return found


def _key_string(kind: str, value: str) -> str:
    return f"{kind}:{value}"


def cluster(items: list[dict], min_size: int = 1) -> list[dict]:
    """Group messages that share campaign evidence.

    ``items`` is a list of ``{"id": str, "keys": dict}``, plus optional ``label``
    and ``score`` which are carried into the summary untouched. Returns the
    campaigns, largest first, each with its members, the evidence it grouped on,
    and the sender domains and labels its members carry.
    """
    parent = list(range(len(items)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[max(a, b)] = min(a, b)

    buckets: dict[tuple[str, str], list[int]] = {}
    for index, item in enumerate(items):
        keyset = item.get("keys") or {}
        for kind in STRONG_KINDS:
            value = keyset.get(kind)
            if value:
                buckets.setdefault((kind, value), []).append(index)
        # the weak key only groups inside one sender domain
        subject = keyset.get("subject")
        sender = keyset.get("sender")
        if subject and sender:
            buckets.setdefault(("subject+sender", f"{subject}|{sender}"), []).append(index)

    for members in buckets.values():
        for other in members[1:]:
            union(members[0], other)

    groups: dict[int, list[int]] = {}
    for index in range(len(items)):
        groups.setdefault(find(index), []).append(index)

    campaigns = []
    for root, members in groups.items():
        if len(members) < min_size:
            continue
        shared: dict[str, str] = {}
        # evidence this campaign actually grouped on: a key whose bucket holds
        # at least two of the members
        for (kind, value), bucket in buckets.items():
            inside = [i for i in bucket if find(i) == root]
            if len(inside) >= 2:
                kind_name = "subject" if kind == "subject+sender" else kind
                shared.setdefault(kind_name, value)
        members_sorted = sorted(members, key=lambda i: str(items[i].get("id", "")))
        anchor = min(_key_string(kind, value) for kind, value in shared.items()) if shared else ""
        if not anchor:
            anchor = f"single:{items[members_sorted[0]].get('id', members_sorted[0])}"
        campaigns.append(
            {
                "id": hashlib.sha1(anchor.encode()).hexdigest()[:10],
                "anchor": anchor,
                "size": len(members_sorted),
                "members": [items[i].get("id") for i in members_sorted],
                "evidence": shared,
                "senders": sorted({(items[i].get("keys") or {}).get("sender", "") for i in members_sorted} - {""}),
                "labels": sorted({str(items[i].get("label", "")) for i in members_sorted} - {""}),
            }
        )

    campaigns.sort(key=lambda c: (-c["size"], c["anchor"]))
    return campaigns
