"""A page on disk is a whole page, not a prefix of one.

Measured in beaconhunter on 2026-12-30: a plain open(path, "w") leaves a prefix of the new
text when the run is killed between the truncate and the fill (5 of 5 rounds), and the same
write through scripts/atomic_io.py is intact (5 of 5). The state that ships is not the empty
file - it is the page that still draws its header and has lost its footer.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import check_page_complete as guard  # noqa: E402


def tree(tmp_path, page="<html><body>whole</body></html>\n", writer="atomic_io.write_text(x, y)"):
    """A checkout with one whole page and one writer, small enough to inspect by eye."""
    (tmp_path / "docs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    padded = page.replace("</html>", "<!-- %s --></html>" % ("pad " * 5000))
    (tmp_path / "docs.html").write_text(padded, encoding="utf-8")
    for name in guard.WRITERS:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(writer + "\n", encoding="utf-8")
    return str(tmp_path)


def test_a_whole_page_and_an_atomic_writer_pass(tmp_path):
    assert guard.problems(tree(tmp_path)) == []


def test_a_page_that_lost_its_tail_fails(tmp_path):
    # Long enough to clear the floor, so the tail check is what fires - a short page
    # fails the floor first and would pass this test for the wrong reason.
    root = tree(tmp_path, page="<html><body>" + "half " * 5000)
    found = guard.problems(root)
    assert any("does not end with </html>" in line for line in found), found


def test_a_page_below_its_floor_fails_even_if_it_ends_correctly(tmp_path):
    root = tree(tmp_path)
    with open(os.path.join(root, "docs.html"), "w", encoding="utf-8") as handle:
        handle.write("</html>")
    found = guard.problems(root)
    assert any("floor is 20000" in line for line in found), found


def test_a_writer_that_does_not_use_atomic_io_is_named(tmp_path):
    root = tree(tmp_path, writer='open(p, "w").write(t)')
    found = guard.problems(root)
    assert any("without atomic_io.write_text" in line for line in found), found


def test_a_truncated_json_page_fails(tmp_path):
    root = tree(tmp_path)
    (tmp_path / "results").mkdir(exist_ok=True)
    with open(os.path.join(root, "results", "figures.json"), "w", encoding="utf-8") as handle:
        handle.write('{"tools": {"loghawk": {"figures": [' + " " * 3000)
    found = guard.problems(root)
    assert any("does not parse" in line for line in found), found
