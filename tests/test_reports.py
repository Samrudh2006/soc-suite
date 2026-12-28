"""The technical report PDFs are generated, and a stale one fails.

They used to be hand-made snapshots: nine pages of prose with numbers typed into them,
dated 2026-12-23 and written from that week's run. Nothing read them - a guard cannot
grep a page image - so they would have stayed wrong for as long as the site existed.
These tests hold the two properties that make a generated report worth having: it
carries the figures figures.json states, and it says when it is out of date.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts import build_reports  # noqa: E402


def test_every_published_figure_appears_in_its_report():
    tools = build_reports.load()
    for tool in ("loghawk", "beaconhunter", "phishscope"):
        table = build_reports.rows(tool, tools[tool])
        names = {row[0] for row in table}
        for prop in tools[tool]["jsonld"]:
            assert prop["name"] in names, "%s is not in the %s report" % (prop["name"], tool)
        for figure in tools[tool].get("withheld") or []:
            assert figure["name"] in names, "a withheld figure must be named, not dropped silently"


def test_a_withheld_figure_appears_as_withheld_with_its_reason():
    tools = build_reports.load()
    rows = {row[0]: row for row in build_reports.rows("kapala", tools["kapala"])}
    assert rows["Built-in cases passing"][1] == "withheld"
    assert "no file states it" in rows["Built-in cases passing"][2]


def test_the_digest_moves_when_a_figure_moves():
    tools = build_reports.load()
    before = build_reports.digest("loghawk", tools["loghawk"])
    tools["loghawk"]["jsonld"][0]["value"] = "0"
    assert build_reports.digest("loghawk", tools["loghawk"]) != before


def test_the_gate_check_runs_without_reportlab():
    """--check compares digests and a sha256; it must not need the PDF library."""
    import subprocess
    result = subprocess.run([sys.executable, "-c",
                             "import sys; sys.modules['reportlab'] = None; "
                             "import scripts.build_reports as b; "
                             "print(b.digest('loghawk', b.load()['loghawk'])[:8])"],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_an_image_claim_fails_when_the_figure_it_shows_moves():
    from scripts import check_image_claims as claims
    tools = claims.load_json(claims.FIGURES)["tools"]
    pins = {t: e["commit"] for t, e in claims.load_json(claims.CONSOLE).items()}
    claim = {"figures": ["loghawk:Web recall"], "engine": None}
    before = claims.digest(claim, tools, pins)
    assert claims.digest(claim, tools, pins) == before
    tools["loghawk"]["jsonld"][2]["value"] = "0.1111"   # Web recall, moved
    assert claims.digest(claim, tools, pins) != before


def test_the_report_carries_its_own_digest_so_the_manifest_cannot_vouch_for_itself():
    import json
    import hashlib
    manifest = json.load(open(os.path.join(ROOT, "docs", "reports", "manifest.json"),
                              encoding="utf-8"))
    for name, entry in manifest.items():
        data = open(os.path.join(ROOT, "docs", "reports", name), "rb").read()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"], name
        assert entry["digest"][:32].encode() in data, (
            "%s does not state the digest of the figures it was built from" % name)
