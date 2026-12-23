"""The hub's numbers come from figures.json, and every surface must agree with it."""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts.sync_figures import check_local, jsonld_props, load  # noqa: E402


def test_surfaces_match_figures_json():
    problems = []
    check_local(load(), problems)
    assert not problems, "figure drift:\n" + "\n".join(problems)


def test_jsonld_block_parses_and_carries_all_three_tools():
    import json
    import re
    html = open(os.path.join(ROOT, "index.html"), encoding="utf-8").read()
    block = re.search(r'<script[^>]*application/ld\+json[^>]*>(.*?)</script>', html, re.S)
    assert block, "index.html has no JSON-LD block"
    data = json.loads(block.group(1))
    names = {node.get("name") for node in data.get("@graph")}
    assert {"LogHawk", "BeaconHunter", "PhishScope"} <= names
    assert len(jsonld_props(html)) == 3
