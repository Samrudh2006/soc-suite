"""Draw the README's three SVGs from the figures the suite already publishes.

    python3 scripts/build_readme_assets.py --write   # regenerate docs/charts/*.svg
    python3 scripts/build_readme_assets.py --check   # fail when a file on disk differs

Every asset is drawn at 440 px wide and nothing on it is smaller than 16 px type.
GitHub scales the image to the width of the reader's column, which is about 324 px
on a 390 px phone, so the smallest label lands at 11.8 px there: readable without
zooming, which a 940 px drawing at 3.9 px was not. That is why the chart stacks the three tools instead of putting
them side by side, and why the diagram is a vertical flow rather than three columns.

The numbers in `results.svg` come from `figures.json` (the `contrast` block), not
from this file, so the chart cannot say something the hub does not. Nothing here
carries a timestamp: the same figures always produce the same bytes.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CHARTS = os.path.join(ROOT, "docs", "charts")

W = 440

FONT = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,DejaVu Sans Mono,monospace"

BG = "#0b0c0e"
PANEL = "#111316"
LINE = "#22262c"
TEXT = "#e9ecf1"
MUTED = "#a7b0bc"
LH = "#f0a726"
BH = "#2dd4bf"
PS = "#e9e2d2"


def esc(text):
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace('"', "&quot;"))


def text(x, y, body, size=16, fill=TEXT, weight=None, anchor=None, family=FONT,
         spacing=None):
    attrs = [f'x="{x}"', f'y="{y}"', f'font-size="{size}"', f'fill="{fill}"',
             f'font-family="{family}"']
    if weight:
        attrs.append(f'font-weight="{weight}"')
    if anchor:
        attrs.append(f'text-anchor="{anchor}"')
    if spacing:
        attrs.append(f'letter-spacing="{spacing}"')
    return f'<text {" ".join(attrs)}>{esc(body)}</text>'


def rect(x, y, w, h, fill, stroke=None, rx=0, opacity=None):
    attrs = [f'x="{x}"', f'y="{y}"', f'width="{w}"', f'height="{h}"', f'rx="{rx}"',
             f'fill="{fill}"']
    if stroke:
        attrs.append(f'stroke="{stroke}"')
    if opacity:
        attrs.append(f'opacity="{opacity}"')
    return f'<rect {" ".join(attrs)}/>'


def line(x1, y1, x2, y2, stroke=LINE, width=1):
    return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
            f'stroke="{stroke}" stroke-width="{width}"/>')


def arrow_down(cx, y1, y2):
    return (f'<path d="M{cx} {y1} V{y2}" stroke="{LINE}" stroke-width="2" '
            f'marker-end="url(#ar)"/>')


ARROW_DEF = (f'<defs><marker id="ar" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" '
             f'markerHeight="8" orient="auto"><path d="M0 0 L8 4 L0 8 z" fill="{MUTED}"/>'
             f'</marker></defs>')


def svg(width, height, label, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" role="img" aria-label="{esc(label)}" '
            f'font-family="{FONT}">\n' + "\n".join(body) + "\n</svg>\n")


def shield_mark(x, y, size):
    """The suite mark: one shield, three tools, in the tools' own colours."""
    s = size / 64.0
    return (f'<g transform="translate({x},{y}) scale({s:.4f})">'
            f'<defs><clipPath id="m{int(x)}{int(y)}">'
            f'<path d="M32 5 L57 14 V32 C57 47 45 57 32 61 C19 57 7 47 7 32 V14 Z"/></clipPath></defs>'
            f'<g clip-path="url(#m{int(x)}{int(y)})">'
            f'<rect x="7" y="0" width="16.7" height="64" fill="{LH}"/>'
            f'<rect x="23.7" y="0" width="16.7" height="64" fill="{BH}"/>'
            f'<rect x="40.4" y="0" width="17" height="64" fill="#8fa0b5"/>'
            f'</g></g>')


def header():
    h = 168
    body = [
        rect(0.5, 0.5, W - 1, h - 1, BG, LINE, 16),
        shield_mark(26, 26, 46),
        text(88, 56, "SOC Analyst Suite", 28, TEXT, "700"),
        text(89, 80, "three SOC tools, one workspace, measured", 16, MUTED),
        line(26, 104, W - 26, 104),
    ]

    typed = "triage a log · find C2 · score phish"
    x0, y0, step = 26, 140, 10.1
    chars = len(typed)
    full = round(step * chars + 20, 1)
    body += [
        f'<defs><clipPath id="typing"><rect x="{x0}" y="{y0 - 20}" width="{full}" height="30">'
        f'<animate attributeName="width" values="0;' + ";".join(
            f"{step * i:.1f}" for i in range(1, chars + 1)) + f';{full}"'
        f' keyTimes="0;' + ";".join(f"{i / (chars + 1):.4f}" for i in range(1, chars + 1))
        + ';1" calcMode="discrete" dur="6.00s" begin="1.00s" repeatCount="indefinite"/>'
        '</rect></clipPath></defs>',
        text(x0, y0, "$", 16, LH, family=MONO),
        f'<g clip-path="url(#typing)">'
        + text(x0 + 17, y0, typed, 16, "#d7dde6", family=MONO) + "</g>",
        rect(min(x0 + 17 + step * chars + 6, W - 22), y0 - 13, 9, 17, LH, rx=1, opacity="0.85"),
    ]
    return svg(W, h, "SOC Analyst Suite: LogHawk, BeaconHunter and PhishScope", body)


def results(contrast):
    row_h, top = 148, 96
    h = top + row_h * len(contrast) + 46
    body = [
        rect(0.5, 0.5, W - 1, h - 1, BG, LINE, 16),
        text(26, 40, "Own corpus, then outside data", 20, TEXT, "700"),
        text(26, 64, "Each pair is the number a reader quotes first,", 16, MUTED),
        text(26, 84, "and the number that keeps it honest.", 16, MUTED),
    ]
    accents = {"loghawk": LH, "beaconhunter": BH, "phishscope": PS}
    for i, tool in enumerate(contrast):
        y = top + i * row_h
        accent = accents[tool["id"]]
        body.append(rect(26, y, W - 52, row_h - 14, PANEL, LINE, 12))
        body.append(text(42, y + 28, tool["name"], 18, accent, "700"))
        body.append(text(42, y + 50, tool["measure"], 16, MUTED))
        for j, bar in enumerate(tool["bars"]):
            # A bar must name the figure it draws. Without a claim the chart was free to print
            # a number it had computed itself - "0 of 11", "0.413" - and a reader had no way to
            # tell which numbers were measured and which were arithmetic on the way past. Three
            # of the six bars were the chart's own; two were removed on 2026-12-30 and one waits
            # on its lane's answer, and this line is what stops the next one appearing.
            if not bar.get("claim"):
                raise SystemExit("results.svg: the bar %r has no claim naming its figure"
                                 % bar.get("label"))
            by = y + 72 + j * 34
            body.append(text(42, by, bar["label"], 16, MUTED))
            body.append(text(W - 42, by, bar["display"], 16, TEXT, "600", anchor="end",
                             family=MONO))
            body.append(rect(42, by + 8, W - 84, 8, "#181b20", rx=3))
            width = max((W - 84) * bar["value"] / 100.0, 2)
            body.append(rect(42, by + 8, round(width, 1), 8, accent, rx=3, opacity="0.9"))
    body.append(text(26, h - 20, "A bar at zero is a measured miss, not missing data.",
                     16, MUTED))
    return svg(W, h, "Measured results for each tool on its own corpus and on outside data", body)


def architecture():
    boxes = [
        ("Your file", "a log, a packet capture, an .eml", None),
        ("The engine for it", "LogHawk · BeaconHunter · PhishScope", None),
        ("Where it runs", "command line · console in the tab · workspace", None),
        ("The published numbers", "figures.json → hub, facts, llms.txt", None),
    ]
    box_h, gap, top = 74, 34, 92
    h = top + len(boxes) * box_h + (len(boxes) - 1) * gap + 26
    body = [
        rect(0.5, 0.5, W - 1, h - 1, BG, LINE, 16),
        ARROW_DEF,
        text(26, 40, "How the three tools fit together", 20, TEXT, "700"),
        text(26, 64, "One engine per tool, the same code in three places.", 16, MUTED),
    ]
    accents = [MUTED, LH, MUTED, MUTED]
    for i, (title, detail, _) in enumerate(boxes):
        y = top + i * (box_h + gap)
        body.append(rect(26, y, W - 52, box_h, PANEL, LINE, 12))
        body.append(rect(26, y, 4, box_h, accents[i], rx=2))
        body.append(text(46, y + 32, title, 18, TEXT, "600"))
        body.append(text(46, y + 55, detail, 16, MUTED))
        if i < len(boxes) - 1:
            body.append(arrow_down(W / 2, y + box_h + 4, y + box_h + gap - 6))
    return svg(W, h, "Your file, the engine, where it runs, and the published numbers", body)


def build():
    with open(os.path.join(ROOT, "figures.json"), encoding="utf-8") as fh:
        figures = json.load(fh)
    return {
        "header.svg": header(),
        "results.svg": results(figures["contrast"]),
        "architecture.svg": architecture(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not (args.write or args.check):
        parser.error("pass --write or --check")

    files = build()
    os.makedirs(CHARTS, exist_ok=True)
    if args.write:
        for name, content in files.items():
            with open(os.path.join(CHARTS, name), "w", encoding="utf-8") as fh:
                fh.write(content)
        print(f"wrote {len(files)} charts to docs/charts: {', '.join(sorted(files))}")

    if args.check:
        problems = []
        for name, content in files.items():
            path = os.path.join(CHARTS, name)
            if not os.path.exists(path):
                problems.append(f"docs/charts/{name} is missing")
                continue
            with open(path, encoding="utf-8") as fh:
                if fh.read() != content:
                    problems.append(f"docs/charts/{name} does not match figures.json")
        if problems:
            print("chart drift:")
            for p in problems:
                print("  -", p)
            return 1
        print("charts match figures.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
