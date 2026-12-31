"""docs.html is generated from the three repositories, and checked.

The unit tests run anywhere; the page check needs the three clones, because a
check that silently passes when it cannot see its sources is the failure this
whole script exists to prevent.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_docs  # noqa: E402

REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)
HAVE_ALL = all(os.path.isdir(os.path.join(REPOS, name))
               for name in ("loghawk", "beaconhunter", "PhishScope"))


class DocsPageTests(unittest.TestCase):
    def test_the_page_is_what_the_generator_writes(self):
        if not HAVE_ALL:
            self.skipTest("the three repositories are not cloned here")
        run = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "build_docs.py"),
                              "--check"], capture_output=True, text=True,
                             env=dict(os.environ, SOCSUITE_REPOS=REPOS))
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_the_page_carries_the_hub_install_line(self):
        # The hub's own README is read from this repository. Reading it from a
        # sibling directory called "hub" worked locally and dropped the row in CI,
        # where the clones live somewhere else - the page was then stale there and
        # this check failed on a page that was right. This is that regression.
        if not HAVE_ALL:
            self.skipTest("the three repositories are not cloned here")
        page, record = build_docs.build()
        self.assertIn("pip install socsuite", page)
        self.assertIn("hub", record)

    def test_it_refuses_to_build_without_its_sources(self):
        # A missing clone must be exit 3 - "cannot decide" - not a page with the sections
        # quietly dropped: an empty section reads as "this tool documents nothing". 2 is
        # argparse's alone (fleet standard, 2026-12-31).
        run = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "build_docs.py"),
                              "--check"], capture_output=True, text=True,
                             env=dict(os.environ, SOCSUITE_REPOS="/nonexistent"))
        self.assertEqual(run.returncode, 3, run.stdout + run.stderr)
        self.assertIn("SOCSUITE_REPOS", run.stderr)


class MarkdownTests(unittest.TestCase):
    def test_headings_are_shifted_past_the_page_sections(self):
        page = build_docs.md_to_html("# Title\n\n## Sub", shift=2)
        self.assertIn("<h3>Title</h3>", page)
        self.assertIn("<h4>Sub</h4>", page)

    def test_a_table_becomes_a_table(self):
        page = build_docs.md_to_html("| a | b |\n| --- | --- |\n| 1 | 2 |")
        self.assertIn("<th>a</th>", page)
        self.assertIn("<td>1</td>", page)

    def test_a_pipe_inside_a_fence_stays_literal(self):
        # A ticket printed inside a code block is output, not a table.
        page = build_docs.md_to_html("```\n| Field | Value |\n| --- | --- |\n```")
        self.assertIn("<pre><code>", page)
        self.assertNotIn("<table>", page)

    def test_relative_links_go_to_the_pinned_commit(self):
        # These files write `samples/x.txt` meaning the repository root, so the
        # resolver checks the tree before falling back to the file's own directory.
        original = build_docs.repo_paths
        build_docs.repo_paths = lambda directory, commit: {"samples/openssh-sample.txt"}
        try:
            rewrite = build_docs.link_rewriter("loghawk", "abc1234", "docs/WALKTHROUGH.md")
            page = build_docs.md_to_html("[sample](samples/openssh-sample.txt)", rewrite)
        finally:
            build_docs.repo_paths = original
        self.assertIn("https://github.com/Samrudh2006/loghawk/blob/abc1234/samples/openssh-sample.txt",
                      page)

    def test_a_heading_link_stays_on_the_page(self):
        rewrite = build_docs.link_rewriter("loghawk", "abc1234", "docs/WALKTHROUGH.md")
        self.assertEqual(rewrite("#install"), "#install")

    def test_install_line_prefers_the_package_over_an_extra_or_a_container(self):
        readme = ("# Install\n\n```\ndocker run --rm loghawk demo\n```\n\n"
                  "## Ion\n\n```\npip install \"loghawk[ion]\"\n```\n\n"
                  "## Plain\n\n```\npip install loghawk\n```\n")
        self.assertEqual(build_docs.install_lines(readme), ["pip install loghawk"])

    def test_a_readme_with_no_install_block_yields_nothing(self):
        self.assertEqual(build_docs.install_lines("# Tool\n\nNo commands here.\n"), [])


if __name__ == "__main__":
    unittest.main()
