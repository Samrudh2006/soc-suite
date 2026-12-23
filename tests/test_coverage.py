"""coverage.html is generated from the three committed matrices, and checked."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_coverage  # noqa: E402

REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)
HAVE_ALL = all(os.path.isdir(os.path.join(REPOS, name))
               for name in ("loghawk", "beaconhunter", "PhishScope"))


class CoverageTests(unittest.TestCase):
    def test_the_page_is_what_the_generator_writes(self):
        if not HAVE_ALL:
            self.skipTest("the three repositories are not cloned here")
        run = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "build_coverage.py"),
                              "--check"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_it_reads_all_three_heading_shapes(self):
        # LogHawk says "Deliberately not covered", the other two say "Not covered", and
        # LogHawk links each technique id. One parser has to read all three.
        if not HAVE_ALL:
            self.skipTest("the three repositories are not cloned here")
        loghawk = build_coverage.read_matrix("loghawk")
        beacon = build_coverage.read_matrix("beaconhunter")
        phish = build_coverage.read_matrix("PhishScope")
        for data in (loghawk, beacon, phish):
            self.assertFalse(data["missing"])
            self.assertTrue(data["covered"], data)
        self.assertTrue(loghawk["not covered"], "LogHawk's held-out section is a gap list")
        self.assertIn("T1071.004", beacon["covered"])
        self.assertIn("T1566.002", phish["covered"])

    def test_a_missing_matrix_is_named_not_silently_empty(self):
        tools = [("nope", "NoTool", "logs", "https://example.invalid", "https://example.invalid",
                  {"missing": True, "path": "/nowhere"})]
        page = build_coverage.render(tools)
        self.assertIn("matrix missing in this build", page)

    def test_the_page_prints_not_covered_cells(self):
        if not HAVE_ALL:
            self.skipTest("the three repositories are not cloned here")
        with open(build_coverage.OUT, encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("not covered", page)
        self.assertIn("ATT&amp;CK coverage across the three tools", page)


if __name__ == "__main__":
    unittest.main()
