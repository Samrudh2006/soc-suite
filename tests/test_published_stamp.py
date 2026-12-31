"""The stamp names the newest commit that changed a published file - not itself.

soc-suite writes the tag into the artifact at deploy, so a committed stamp is unusual here; but
anveshana commits its stamp, and the two paths must agree on the answer or the fleet has two
definitions of one word. The rule is a diff test rather than a path list: a stamp commit changes
the tag line in a page and build.json, and inserting the tag also rewrites the line it goes into.

Two cases are the whole rule. The first is the one that fails silently without it.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import published  # noqa: E402


class StampNamesTheRealChange(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        subprocess.run(["git", "-C", self.repo, "init", "-q"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.name", "t"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.email", "t@example.com"],
                       check=True)
        self.write("index.html", "<html><head></head><body>one</body></html>\n")
        self.commit("first")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def commit(self, message):
        subprocess.run(["git", "-C", self.repo, "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-q", "-m", message], check=True,
                       capture_output=True)
        return subprocess.run(["git", "-C", self.repo, "rev-parse", "HEAD"], capture_output=True,
                              text=True).stdout.strip()

    def test_a_stamp_only_commit_does_not_move_the_name(self):
        self.write("index.html", "<html><head></head><body>two</body></html>\n")
        real = self.commit("a real change to a published page")
        published.write(real, root=self.repo)
        stamp_commit = self.commit("stamp")
        self.assertNotEqual(stamp_commit, real)
        self.assertEqual(published.newest_published_commit(root=self.repo), real,
                         "the stamp commit named itself instead of the change it describes")

    def test_a_real_published_change_moves_the_name(self):
        self.write("index.html", "<html><head></head><body>two</body></html>\n")
        real = self.commit("a real change")
        self.assertEqual(published.newest_published_commit(root=self.repo), real)
        self.write("index.html", "<html><head></head><body>three</body></html>\n")
        newer = self.commit("another real change")
        self.assertEqual(published.newest_published_commit(root=self.repo), newer)


if __name__ == "__main__":
    unittest.main()
