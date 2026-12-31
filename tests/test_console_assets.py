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

    def test_the_build_check_either_passes_or_says_it_cannot_look(self):
        # This check needs the three repositories. In CI they are cloned and
        # SOCSUITE_REPOS points at them, so a pass here means the copies really do
        # match their pins. Without them the check must say so and exit 2 - a
        # check that cannot run must never look like one that passed, and this
        # test used to fail every CI run because it assumed the local layout.
        repos = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)
        have_all = repos and all(os.path.isdir(os.path.join(repos, name))
                                 for name in ("loghawk", "beaconhunter", "PhishScope"))
        run = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "build_console.py"), "--check"],
                             capture_output=True, text=True)
        if have_all:
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("match their pins", run.stdout)
        else:
            # 3, not 2: a missing clone is "cannot decide", and 2 belongs to argparse alone
            # (fleet standard, 2026-12-31).
            self.assertEqual(run.returncode, 3, run.stdout + run.stderr)
            self.assertIn("cannot verify the pins", run.stderr)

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

    def test_a_stale_artefact_inside_the_pin_is_caught(self):
        # The bug this check exists for: BeaconHunter's demo zip was committed before
        # the explainer was fixed, so the console kept printing arithmetic that
        # contradicted the score. The pin was honest - the zip at that commit was the
        # zip - and every hash matched. Comparing the zip's contents with the source
        # at the same commit is what catches it.
        import subprocess
        import sys
        repo = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)
        bh = os.path.join(repo, "beaconhunter")
        if not os.path.isdir(bh):
            self.skipTest("beaconhunter is not cloned here")
        stale = subprocess.run(["git", "-C", bh, "show", "a25bd4d:docs/demo/beaconhunter.zip"],
                               capture_output=True).stdout
        if not stale:
            self.skipTest("the stale artefact is not in this clone")
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import build_console
        problems = build_console.artefact_problems("beaconhunter", bh, "a25bd4d", stale)
        self.assertTrue(any("explain.py" in p for p in problems), problems)

    def test_the_manifest_commits_are_the_pins_in_the_build_script(self):
        # These two live in different files and drifted once: the manifest was
        # rebuilt with new pins while build_console.py still held the old ones, so
        # --check reported "manifest pins X, this build pins Y" in CI and the page
        # was committed in a state that could not reproduce itself.
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "build_console_under_test", os.path.join(ROOT, "scripts", "build_console.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for tool, (_, commit, _) in module.PINS.items():
            self.assertEqual(self.manifest[tool]["commit"], commit,
                             "%s: manifest %s, build script %s"
                             % (tool, self.manifest[tool]["commit"], commit))


if __name__ == "__main__":
    unittest.main()


def test_a_link_can_carry_the_whole_demonstration():
    """console.html?sample=loghawk must fill the sample and run it.

    The hub's "Use now" used to cost three clicks - open the console, load the
    sample, press run - which is two more than a reader deciding whether to
    bother will spend. This checks the wiring is there; the live page is what
    proves it works.
    """
    import re
    with open(os.path.join(ROOT, "console", "app.js"), encoding="utf-8") as handle:
        app = handle.read()
    assert 'new URLSearchParams(location.search).get("sample")' in app
    assert re.search(r"loadSample\(asked\)\.then\(\(ok\) => \{ if \(ok\) runCurrent\(\)", app)
    with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as handle:
        hub = handle.read()
    assert 'href="./console.html?sample=loghawk"' in hub
