"""The console runs the engines those repositories ship, pinned and hashed."""
import hashlib
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "console", "engines", "manifest.json")


class ConsoleAssetTests(unittest.TestCase):
    def setUp(self):
        with open(MANIFEST, encoding="utf-8") as handle:
            self.manifest = json.load(handle)

    def test_all_three_engines_are_pinned(self):
        self.assertEqual(sorted(self.manifest), ["beaconhunter", "loghawk", "phishscope"])
        for tool, entry in self.manifest.items():
            self.assertTrue(entry["files"], tool)
            self.assertRegex(entry["commit"], r"^[0-9a-f]{7,40}$", tool)

    def test_every_copied_file_matches_its_recorded_hash(self):
        # The hash is the whole point: a copy that drifts from its pin would run
        # an engine the repository does not ship, and the page would look like
        # the suite working while measuring something else.
        for tool, entry in self.manifest.items():
            for item in entry["files"]:
                path = os.path.join(ROOT, "console", "engines", item["path"])
                with open(path, "rb") as handle:
                    digest = hashlib.sha256(handle.read()).hexdigest()
                self.assertEqual(digest, item["sha256"], "%s: %s" % (tool, item["path"]))

    def test_the_build_check_passes(self):
        run = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "build_console.py"), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_the_page_loads_one_worker_and_names_the_download(self):
        with open(os.path.join(ROOT, "console.html"), encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("console/app.js", page)
        # One runtime, loaded once: the note has to say so, because a page that
        # looks frozen for fifteen seconds is worse than one that explains it.
        self.assertIn("load once", page)
        with open(os.path.join(ROOT, "console", "worker.js"), encoding="utf-8") as handle:
            worker = handle.read()
        self.assertEqual(worker.count("loadPyodide("), 1)


if __name__ == "__main__":
    unittest.main()
