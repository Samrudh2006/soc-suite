import json
import os
import subprocess
import sys
import tempfile
import unittest


class VisibleFigureTests(unittest.TestCase):
    """The guard must fail when a figure a reader sees stops matching figures.json."""

    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.page_path = os.path.join(self.root, "index.html")
        self.page = open(self.page_path, encoding="utf-8").read()

    def guard(self, page=None):
        cmd = [sys.executable, os.path.join(self.root, "scripts", "check_page.py")]
        if page:
            cmd += ["--page", page]
        return subprocess.run(cmd, cwd=self.root, capture_output=True, text=True)

    def broken_page(self, broken):
        self.assertNotEqual(broken, self.page, "the break changed nothing: the check is untested")
        handle = tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8")
        with handle:
            handle.write(broken)
        try:
            return self.guard(handle.name)
        finally:
            os.unlink(handle.name)

    def assert_fails(self, broken, expected):
        result = self.broken_page(broken)
        self.assertNotEqual(result.returncode, 0, "a broken page passed: " + expected)
        self.assertIn(expected, result.stdout + result.stderr)

    def test_the_visible_figures_match(self):
        result = self.guard()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_guard_fails_when_a_shown_figure_moves(self):
        """loghawk's web recall is 0.2804; the JSON-LD check cannot see the visible cell."""
        self.assertIn("0.2804", self.page)
        self.assert_fails(self.page.replace("0.2804", "0.2521"), "figures.json records")

    def test_the_guard_fails_when_a_pin_is_not_the_recorded_commit(self):
        """Nine rows carried a sha no clone of the tool had; nothing compared the two."""
        # The pin is read out of figures.json rather than written into the test: a
        # hardcoded sha fails on every re-pin, and the first fix anyone reaches for
        # is editing the test.
        with open(os.path.join(self.root, "figures.json"), encoding="utf-8") as handle:
            recorded = json.load(handle)["tools"]["beaconhunter"]["source"]["commit"]
        self.assertIn("pinned " + recorded, self.page)
        self.assert_fails(self.page.replace("pinned " + recorded, "pinned 45ed03a"),
                          "figures.json records")

    def test_the_guard_fails_when_a_row_loses_its_pin(self):
        self.assertIn('<span class="pin">pinned 73b41e1</span>', self.page)
        self.assert_fails(self.page.replace('<span class="pin">pinned 73b41e1</span>', ""),
                          "shows no pin")

    def test_the_guard_fails_when_a_label_disappears(self):
        self.assertIn("Web recall", self.page)
        self.assert_fails(self.page.replace("Web recall", "Web"), "no longer shows the figure labelled")


if __name__ == "__main__":
    unittest.main()
