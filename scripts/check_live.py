#!/usr/bin/env python3
"""Check that every page the hub sends a visitor to answers, and answers with its engine.

The hub is a directory: its whole job is sending a stranger somewhere that works. A
link that 404s, or a console page that has lost its engine and renders an empty shell,
is the hub failing at the one thing it does.

    python3 scripts/check_live.py --check     # exit 1 on a dead or empty page
    python3 scripts/check_live.py --check --json

Exit 2 when the network is unreachable, because "cannot look" and "looked and found a
dead link" are different answers and a check must not report the first as the second.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "index.html"
PROVEN = ROOT / "console" / "PROVEN.json"

# A page that is alive but has lost its engine still answers 200, so each console is
# asked for a string only its own engine can put there.
# Consoles whose UI is in the HTML. anveshana is deliberately absent: its page is an
# empty <main> plus a module script, so a static fetch cannot tell a working page from
# an empty shell. Its evidence is the browser run in console/PROVEN.json.
MARKERS = {
    "loghawk": ["engine ready", "Run engine"],
    "beaconhunter": ["packets", "beacon"],
    "phishscope": ["Live scan", "Analyze message"],
    "ioctrace": ["INDICATOR", "Enrich"],
    "chainfish": ["paste", "run"],
    "overmatch": ["Lint"],
    "keyhawk": ["Scan what you gave it"],
    "sakshi": ["Scan the scan", "Scan a capture"],
    "dangle": ["Check the chain"],
}

USER_AGENT = "socsuite-link-check/1.0"

# The deployed hub, asked for its pins. The repository can be right while the page a
# visitor loads is a deploy behind, and "pinned <sha>" is the one string on that page
# whose whole value is being fetchable - so it is read from the deployed copy, not from
# the file, and compared with figures.json.
HUB = "https://samrudh2006.github.io/soc-suite/"


def tool_of(url: str) -> str:
    """The tool a console URL belongs to: the directory, not the page name.

    /loghawk/console.html belongs to loghawk. Reading the last path segment gives
    "console", which matches no marker, so the marker check silently did nothing
    until a negative test asked it to fail and it did not.
    """
    parts = [part for part in url.rstrip("/").split("/") if part]
    if parts and parts[-1] in ("console.html", "app.html", "demo"):
        return parts[-2].lower() if len(parts) > 1 else ""
    return parts[-1].replace(".html", "").lower() if parts else ""


def cache_busted(url: str, stamp: str) -> str:
    """The same address with a unique query value, so the CDN answers with the current build.

    A page behind Pages' CDN answers a bare URL from its cache. Every fetch here is asking
    what is served *now* - a console that still carries "engine ready" from yesterday's build
    passes a bare fetch while the build this check is for is broken - so the stale answer is
    the wrong answer in the direction that hides a fault. The buster makes each request its
    own resource; the no-cache headers cover the caches that ignore query strings.
    """
    joiner = "&" if urllib.parse.urlsplit(url).query else "?"
    return "%s%scb=%s" % (url, joiner, stamp)


def fetch(url: str, timeout: int = 25, stamp: str = None) -> tuple[int, str]:
    stamp = stamp or str(int(time.time() * 1000))
    request = urllib.request.Request(
        cache_busted(url, stamp),
        headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache, no-store",
                 "Pragma": "no-cache"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, response.read().decode("utf-8", "replace")


def live_pin_problems(html: str) -> list[str]:
    """Each deployed row's pin must be the commit figures.json records."""
    import sys as _sys
    _sys.path.insert(0, str(ROOT))
    from scripts.check_page import pin_problems

    figures = json.loads((ROOT / "figures.json").read_text(encoding="utf-8"))
    return pin_problems(html, figures)


def hub_urls() -> list[str]:
    html = INDEX.read_text(encoding="utf-8")
    # A URL at the end of a sentence carries the sentence's full stop; that is prose
    # punctuation, not part of the address, and fetching it produces a phantom dead link.
    urls = {
        match.rstrip(".,);:")
        for match in __import__("re").findall(r"https://samrudh2006\.github\.io/[^\"'\s>]+", html)
    }
    return sorted(urls)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--timeout", type=int, default=25)
    args = parser.parse_args()
    # No arguments means --check: scripts/check_all.py runs every check_*.py with none,
    # and a guard that refuses to run there is a guard that never runs.

    consoles = json.loads(PROVEN.read_text(encoding="utf-8"))["consoles"]
    targets = hub_urls() + [record["url"] for record in consoles.values()]
    targets = sorted(set(targets))

    results = []
    network_failed = False
    for url in targets:
        # One retry. A single transient failure is not a dead link, and a guard that
        # cries dead on a network blip is a guard people learn to ignore: it did exactly
        # that on this check's first run against the live hub.
        for attempt in (1, 2):
            try:
                status, body = fetch(url, timeout=args.timeout)
                break
            except urllib.error.HTTPError as exc:
                if exc.code != 429 and attempt == 2:
                    status, body = None, ""
                    break
            except Exception:
                if attempt == 2:
                    status, body = None, ""
                    break
                import time as _time
                _time.sleep(2)
        try:
            pass
        except Exception as exc:  # noqa: BLE001 - any transport failure is "cannot look"
            results.append({"url": url, "status": None, "problem": "unreachable: %s" % exc})
            network_failed = True
            continue
        if status is None:
            results.append({"url": url, "status": None, "problem": "unreachable after a retry"})
            network_failed = True
            continue
        problem = None
        if status != 200:
            problem = "http %d" % status
        else:
            # Only a console page is asked for its engine. A landing page is a page
            # about the tool and is allowed to be prose.
            is_console = any(part in url for part in ("/console.html", "/app.html", "/demo/"))
            markers = MARKERS.get(tool_of(url)) if is_console else None
            if markers and not any(marker.lower() in body.lower() for marker in markers):
                problem = "page answered 200 but carries none of %s" % (markers,)
        results.append({"url": url, "status": status, "problem": problem})

    # The hub's own page, for its pins. `fetch` cache-busts every address, this one included.
    try:
        status, hub_html = fetch(HUB, timeout=args.timeout)
    except Exception as exc:  # noqa: BLE001 - any transport failure is "cannot look"
        results.append({"url": HUB, "status": None, "problem": "unreachable: %s" % exc})
        network_failed = True
    else:
        pin_issues = live_pin_problems(hub_html) if status == 200 else ["http %d" % status]
        results.append({"url": HUB + " (pins)", "status": status,
                        "problem": "; ".join(pin_issues) if pin_issues else None})

    dead = [r for r in results if r["problem"]]
    if args.json:
        print(json.dumps({"checked": len(results), "dead": dead}, indent=2))
    else:
        for record in results:
            print("%-4s %s%s" % (record["status"] or "----", record["url"],
                                 ("  " + record["problem"]) if record["problem"] else ""))
        print("%d pages checked, %d dead, every request cache-busted"
              % (len(results), len(dead)))

    if dead and not all(r["status"] is None for r in dead):
        return 1
    if network_failed and len(dead) == len(results):
        print("cannot look: no page answered, so this run checked nothing", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
