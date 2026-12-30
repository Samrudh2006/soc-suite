"""An image with a number in it makes a claim about its own vintage.

A PNG cannot be grepped, so a number baked into a screenshot is the one published
surface no check reads: beaconhunter's header SVG carried an old throughput past
every text check it had, and card-loghawk.png still shows P 0.252 and F1 0.403 from
a run two days old.

The fix is not to read the pixels. Each image records what it was built from - the
figures it shows and, for a screenshot of a console, the engine pin it ran - and this
check fails when any of that has moved. The image is then regenerated or cropped,
which is a decision someone makes, rather than drifting quietly.

claims.json lives beside the images. A missing entry for an image that carries
numbers is itself a failure: an unclaimed image is one nobody has said anything
about.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIGURES = os.path.join(ROOT, "figures.json")
CLAIMS = os.path.join(ROOT, "docs", "image-claims.json")
CONSOLE = os.path.join(ROOT, "console", "engines", "manifest.json")


def load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def engine_token(entry: dict) -> str:
    """What the engine is, as the image depends on it: the pinned bytes, not the commit name.

    A console screenshot shows what the engine does. A commit that leaves every pinned file
    byte-identical leaves the image true, so comparing commit names turns a pin move over
    unchanged bytes into a false alarm - loghawk 071a8c2 -> 4d2ce74f on 2026-12-30 was one,
    with engine-bundle.json sha256 90c12b9f... on both sides. Comparing the bytes still fails
    on the move that matters, the one that changes what the engine does.
    """
    files = entry.get("files") or []
    if not files:
        return "commit:" + str(entry.get("commit", ""))
    parts = sorted("%s=%s" % (f.get("path") or f.get("source") or "", f.get("sha256", ""))
                   for f in files)
    return "bytes:" + hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def digest(claims: dict, tools: dict, pins: dict) -> str:
    """What this image says it was built from, as one comparable string."""
    shown = []
    for claim in claims.get("figures") or []:
        tool, name = claim.split(":", 1)
        for prop in tools[tool]["jsonld"]:
            if prop["name"] == name:
                shown.append("%s:%s=%s" % (tool, name, prop["value"]))
                break
        else:
            shown.append("%s:%s=MISSING" % (tool, name))
    engine = claims.get("engine")
    pin = engine_token(pins[engine]) if engine in pins else "unpinned"
    payload = json.dumps({"figures": shown, "engine": engine, "pin": pin}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def main() -> int:
    tools = load_json(FIGURES)["tools"]
    pins = dict(load_json(CONSOLE).items())
    if not os.path.exists(CLAIMS):
        print("no image-claims.json: every image that carries a number is unclaimed")
        return 1
    recorded = load_json(CLAIMS)
    problems = []
    for name, claims in sorted(recorded.items()):
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            problems.append("%s is claimed but not in the repository" % name)
            continue
        want = digest(claims, tools, pins)
        if want != claims.get("digest"):
            why = claims.get("shows") or ", ".join(claims.get("figures") or []) or "its engine pin"
            problems.append("%s no longer matches what it shows (%s); regenerate it or crop "
                            "the numbers out" % (name, why))
        else:
            print("ok      %s" % name)
    for problem in problems:
        print("STALE " + problem)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
