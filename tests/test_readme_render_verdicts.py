"""A link that is gone and a link that could not be reached are different findings.

Until 2027-01-02 check_readme_render reported both as exit 1, so a runner whose fetch answered 503
turned a landing red for a reason that was not the landing, and the only way through would have
been a standing waiver in land_skip.json. Gone is a failure (1); unreachable is cannot-decide (3),
which land.py permits and names without ever calling it green.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "scripts", "check_readme_render.py")
SPEC = importlib.util.spec_from_file_location("readme_render", TOOL)
readme_render = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(readme_render)


def test_a_dead_link_is_gone() -> None:
    assert readme_render.verdict_for(404) == "gone"
    assert readme_render.verdict_for(410) == "gone"


def test_a_rate_limit_or_a_server_error_is_unreachable() -> None:
    for code in (429, 500, 503, 504):
        assert readme_render.verdict_for(code) == "unreachable", code


def test_no_answer_is_unreachable() -> None:
    assert readme_render.verdict_for(None) == "unreachable"


def test_a_name_that_does_not_resolve_is_a_wrong_link() -> None:
    # Deterministic: the name will not exist next time either, so it is a link to fix, not a fetch
    # to retry. A dead domain that exits 3 sits in UNDECIDED forever, which is a permanent
    # exception wearing cannot-decide's clothes.
    assert readme_render.verdict_for("nxdomain") == "wrong"


def test_a_live_link_is_ok() -> None:
    assert readme_render.verdict_for(200) == "ok"
    assert readme_render.verdict_for(301) == "ok"


def test_an_unresolvable_host_exits_one(tmp_path) -> None:
    page = tmp_path / "README.md"
    page.write_text("| a | b |\n| --- | --- |\n| x | y |\n\n![](http://host.invalid/x.png)\n",
                    encoding="utf-8")
    done = subprocess.run([sys.executable, TOOL, "--readme", str(page)],
                          capture_output=True, text=True)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "does not resolve" in done.stdout


def test_a_refused_connection_exits_three(tmp_path) -> None:
    # Port 9 on loopback refuses at once: a host that answers, a fetch that could not be made.
    page = tmp_path / "README.md"
    page.write_text("| a | b |\n| --- | --- |\n| x | y |\n\n![](http://127.0.0.1:9/x.png)\n",
                    encoding="utf-8")
    done = subprocess.run([sys.executable, TOOL, "--readme", str(page)],
                          capture_output=True, text=True)
    assert done.returncode == 3, done.stdout + done.stderr
    assert "cannot decide" in done.stdout
