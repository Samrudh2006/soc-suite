"""Draw the README's three SVGs from the figures the suite already publishes.

    python3 scripts/build_readme_assets.py --write   # regenerate docs/charts/*.svg
    python3 scripts/build_readme_assets.py --check   # fail when a file on disk differs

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

FONT = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,DejaVu Sans Mono,monospace"

BG = "#0b0c0e"
PANEL = "#111316"
LINE = "#22262c"
TEXT = "#e9ecf1"
MUTED = "#98a1ad"
LH = "#f0a726"
BH = "#2dd4bf"
PS = "#e9e2d2"


def esc(text):
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace('"', "&quot;"))


def text(x, y, body, size=12, fill=TEXT, weight=None, anchor=None, family=FONT,
         opacity=None, spacing=None):
    attrs = [f'x="{x}"', f'y="{y}"', f'font-size="{size}"', f'fill="{fill}"',
             f'font-family="{family}"']
    if weight:
        attrs.append(f'font-weight="{weight}"')
    if anchor:
        attrs.append(f'text-anchor="{anchor}"')
    if opacity:
        attrs.append(f'opacity="{opacity}"')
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


def svg(width, height, label, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" role="img" aria-label="{esc(label)}" '
            f'font-family="{FONT}">\n' + "\n".join(body) + "\n</svg>\n")


def header():
    w, h = 940, 236
    body = [
        rect(0.5, 0.5, w - 1, h - 1, BG, LINE, 16),
        rect(40, 34, 64, 64, PANEL, LINE, 15),
        # the mark: three bars, one per tool, in that tool's accent
        rect(54, 58, 8, 26, LH, rx=4),
        rect(68, 50, 8, 34, BH, rx=4),
        rect(82, 62, 8, 22, PS, rx=4),
        text(126, 72, "SOC Analyst Suite", 38, TEXT, "700"),
        text(128, 95, "three SOC tools, one live workspace, every number measured on public data",
             13, MUTED),
        line(40, 122, 900, 122),
    ]

    # typewriter line, the same discrete-clip trick the tool headers use
    typed = ("loghawk triage auth.log  ·  beaconhunter analyze capture.pcap  "
             "·  phishscope scan mail.eml")
    x0, y0 = 44, 168
    step = 8.75  # one monospace advance at 14.5px, plus a little slack
    chars = len(typed)
    full = round(step * chars + 12, 1)
    # The rect carries the full width as its static state, so the line still reads
    # when animation is off or a screenshot lands before the first frame.
    body += [
        f'<defs><clipPath id="typing"><rect x="{x0}" y="{y0 - 20}" width="{full}" height="30">'
        f'<animate attributeName="width" values="0;' + ";".join(
            f"{step * i:.1f}" for i in range(1, chars + 1)) + f';{full}"'
        f' keyTimes="0;' + ";".join(f"{i / (chars + 1):.4f}" for i in range(1, chars + 1))
        + ';1" calcMode="discrete" dur="7.00s" begin="1.20s" repeatCount="indefinite"/>'
        '</rect></clipPath></defs>',
        text(x0, y0, "$", 14.5, LH, family=MONO),
        f'<g clip-path="url(#typing)">'
        + text(x0 + 18, y0, typed, 14.5, "#d7dde6", family=MONO) + "</g>",
        rect(x0 + 18 + step * chars + 3, y0 - 12, 8, 15, LH, rx=1, opacity="0.85"),
        line(40, 190, 900, 190),
        rect(44, 203, 7, 7, LH, rx=2),
        text(58, 211, "LogHawk · log triage", 11.5, MUTED),
        rect(226, 203, 7, 7, BH, rx=2),
        text(240, 211, "BeaconHunter · network", 11.5, MUTED),
        rect(428, 203, 7, 7, PS, rx=2),
        text(442, 211, "PhishScope · mail", 11.5, MUTED),
        text(900, 211, "MIT · Python 3.9+ · no third-party runtime dependencies",
             11.5, MUTED, anchor="end"),
    ]
    return svg(w, h, "SOC Analyst Suite: LogHawk, BeaconHunter and PhishScope", body)


def results(contrast):
    w, h = 940, 372
    body = [
        rect(0.5, 0.5, w - 1, h - 1, BG, LINE, 16),
        text(40, 46, "The same tool, on its own corpus and on data from outside it",
             17.5, TEXT, "700"),
        text(40, 68, "Each pair is the number a reader quotes first, and the number that "
                     "keeps it honest.", 12, MUTED),
        text(40, 86, "Values, and the file each one is read from, are in figures.json.",
             12, MUTED),
    ]
    panel_w, gap, top = 272, 22, 106
    bar_x_off, bar_w = 16, 196
    for i, tool in enumerate(contrast):
        x = 40 + i * (panel_w + gap)
        accent = {"loghawk": LH, "beaconhunter": BH, "phishscope": PS}[tool["id"]]
        body.append(rect(x, top, panel_w, 214, PANEL, LINE, 12))
        body.append(text(x + bar_x_off, top + 26, tool["name"], 15, accent, "700"))
        body.append(text(x + bar_x_off, top + 46, tool["measure"], 11.5, MUTED))
        for j, bar in enumerate(tool["bars"]):
            by = top + 66 + j * 52
            body.append(text(x + bar_x_off, by, bar["label"], 10.5, MUTED))
            body.append(text(x + panel_w - bar_x_off, by, bar["display"], 11.5, TEXT,
                             "600", anchor="end", family=MONO))
            body.append(rect(x + bar_x_off, by + 7, bar_w, 12, "#181b20", rx=3))
            fill_w = max(bar_w * bar["value"] / 100.0, 2)
            body.append(rect(x + bar_x_off, by + 7, round(fill_w, 1), 12, accent, rx=3,
                             opacity="0.9"))
        for k, part in enumerate(tool["source"].split("\n")):
            body.append(text(x + bar_x_off, top + 186 + k * 15, part, 10, MUTED,
                             family=MONO))
    body.append(text(40, 348, "Bars are scaled to the largest value in each pair. "
                              "A bar at zero is a measured miss, not missing data.",
                     11, MUTED))
    return svg(w, h, "Measured results on tuned and unseen data, per tool", body)


def architecture():
    w, h = 940, 404
    body = [
        rect(0.5, 0.5, w - 1, h - 1, BG, LINE, 16),
        text(40, 44, "How the three tools and the workspace fit together", 17.5, TEXT, "700"),
        text(40, 66, "One engine per tool, written against the Python standard library. "
                     "The same code runs from a command line, in the browser tab and on the "
                     "workspace server.", 12, MUTED),
    ]
    col = [(40, "Input", "a file you already have"),
           (338, "Engine", "Python 3.9+, standard library only"),
           (636, "Where it runs", "same code, three ways to reach it")]
    for x, title, sub in col:
        body.append(text(x, 100, title.upper(), 10.5, MUTED, "600", spacing="1.6"))
        body.append(text(x, 116, sub, 11, MUTED, opacity="0.8"))

    inputs = ["log file: sshd, syslog, web, Windows XML, auditd",
              "packet capture: pcap, pcapng",
              "email: .eml with headers and body"]
    engines = [("LogHawk", LH, "parse → 48 rules → score → correlate → ticket"),
               ("BeaconHunter", BH, "pcap → flows → beacon, session, DNS, JA3"),
               ("PhishScope", PS, "auth → links → attachments → explained verdict")]
    runs = [("Command line", "python -m … → markdown, JSON, CSV"),
            ("Console in the tab", "the same engine as Pyodide/JS, nothing uploaded"),
            ("Live workspace", "upload → run → saved case → queue, query, ticket")]
    for i in range(3):
        y = 132 + i * 62
        body.append(rect(40, y, 262, 50, PANEL, LINE, 10))
        body.append(text(52, y + 21, inputs[i].split(":")[0], 12.5, TEXT, "600"))
        body.append(text(52, y + 38, inputs[i].split(":", 1)[1].strip(), 10.5, MUTED))
        body.append(rect(338, y, 262, 50, PANEL, LINE, 10))
        body.append(rect(338, y, 3, 50, engines[i][1], rx=1.5))
        body.append(text(352, y + 21, engines[i][0], 12.5, engines[i][1], "700"))
        body.append(text(352, y + 38, engines[i][2], 10.5, MUTED))
        body.append(rect(636, y, 264, 50, PANEL, LINE, 10))
        body.append(text(648, y + 21, runs[i][0], 12.5, TEXT, "600"))
        body.append(text(648, y + 38, runs[i][1], 10.5, MUTED))
        body.append(f'<path d="M302 {y + 25} H330" stroke="{LINE}" stroke-width="1.5" '
                    f'marker-end="url(#arrow)"/>')
        body.append(f'<path d="M600 {y + 25} H628" stroke="{LINE}" stroke-width="1.5" '
                    f'marker-end="url(#arrow)"/>')
    body.append(f'<defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" '
                f'markerWidth="7" markerHeight="7" orient="auto">'
                f'<path d="M0 0 L8 4 L0 8 z" fill="{MUTED}"/></marker></defs>')
    body.append(line(40, 330, 900, 330))
    body.append(text(40, 352, "Published surfaces", 10.5, MUTED, "600", spacing="1.6"))
    body.append(text(40, 374, "hub index.html · facts.html · llms.txt · three report PDFs  "
                              "— every figure generated or checked from figures.json",
                     12, TEXT))
    body.append(text(900, 374, "scripts/sync_figures.py --check", 11, MUTED,
                     anchor="end", family=MONO))
    return svg(w, h, "How inputs, engines and the published surfaces connect", body)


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
