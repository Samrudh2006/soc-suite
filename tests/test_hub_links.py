"""The hub may link a console only where the console has been driven.

index.html's own note says "a console link exists only where the tool runs in the
tab". That was prose until this test: console/PROVEN.json records, for each linked
console, the two inputs and the two different results that were actually obtained
from the page, and these tests refuse a link that has no such record, a record
with no evidence, and a record that the hub does not link.

Offline on purpose. The network check that the pages answer is scripts/check_live.py.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "index.html"
PROVEN = ROOT / "console" / "PROVEN.json"

# A console is any page that runs an engine on visitor input: the per-tool console,
# anveshana's app page, beaconhunter's demo.
CONSOLE_PATTERNS = (
    r"https://samrudh2006\.github\.io/([A-Za-z0-9]+)/console\.html",
    r"https://samrudh2006\.github\.io/([A-Za-z0-9]+)/app\.html",
    r"https://samrudh2006\.github\.io/([A-Za-z0-9]+)/demo/",
)


def linked_consoles() -> dict[str, str]:
    html = INDEX.read_text(encoding="utf-8")
    found: dict[str, str] = {}
    for pattern in CONSOLE_PATTERNS:
        for match in re.finditer(pattern, html):
            found.setdefault(match.group(1).lower(), match.group(0))
    return found


def proven() -> dict:
    document = json.loads(PROVEN.read_text(encoding="utf-8"))
    return document["consoles"]


class HubConsoleLinkTests(unittest.TestCase):
    def test_every_linked_console_has_a_proven_record(self):
        records = {key.lower() for key in proven()}
        withdrawn = set(json.loads(PROVEN.read_text(encoding="utf-8")).get("withdrawn_consoles") or {})
        for tool, url in linked_consoles().items():
            if tool in withdrawn:
                continue
            self.assertIn(tool, records,
                          "%s links %s, but console/PROVEN.json has no run behind it" % (tool, url))

    def test_every_proven_console_is_linked(self):
        linked = {tool: url for tool, url in linked_consoles().items()}
        for key, record in proven().items():
            self.assertIn(key.lower(), linked,
                          "%s is proven but the hub does not link its console" % key)
            self.assertEqual(record["url"], linked[key.lower()],
                             "%s: the proven URL and the linked URL disagree" % key)

    def test_a_record_whose_page_needs_a_step_says_which_step(self):
        """vajra's oracle answers with no verdict until the minted canary is pasted in.

        That looked like a defect for an hour tonight and was a missing step in the
        harness. The record carries the step, so the next person reads it instead of
        rediscovering it, and this fails if the explanation is deleted.
        """
        note = proven()["vajra"].get("note", "")
        self.assertIn("planted-secret", note, "the vajra record no longer names the field "
                                              "the oracle needs filled before it will judge")

    def test_every_record_carries_two_inputs_and_two_results(self):
        for key, record in proven().items():
            inputs = record.get("inputs") or []
            results = record.get("results") or []
            self.assertGreaterEqual(len(inputs), 2, "%s: one input is not a demo" % key)
            self.assertGreaterEqual(len(results), 2, "%s: one result is not a demo" % key)
            self.assertNotEqual(results[0].strip(), results[1].strip(),
                                "%s: the two inputs produced the same result" % key)
            self.assertRegex(record.get("proven", ""), r"^\d{4}-\d{2}-\d{2}$",
                             "%s: a run with no date is a claim with no provenance" % key)

    def test_every_record_names_the_commit_it_was_measured_at(self):
        """A recorded run that names no commit is a run of unknown code.

        For the three engines the hub console runs, the commit has to be the copy the
        console actually serves - read from console/engines/manifest.json - so a re-pin
        that forgets this record fails here instead of going quiet. For the rest, the
        record names the repository head observed when the run was written, and says so
        in commit_kind, because that is what was actually known.
        """
        manifest = json.loads((ROOT / "console" / "engines" / "manifest.json").read_text(encoding="utf-8"))
        for key, record in proven().items():
            commit = record.get("commit", "")
            self.assertRegex(commit, r"^[0-9a-f]{7,40}$",
                             "%s: the recorded run names no commit" % key)
            self.assertTrue(record.get("commit_kind", "").strip(),
                            "%s: a commit with no stated kind is a commit of unknown code" % key)
            if key in manifest:
                self.assertTrue(commit.startswith(manifest[key]["commit"][:7]),
                                "%s: the record names %s but the console serves %s - re-pin the record"
                                % (key, commit[:12], manifest[key]["commit"][:12]))

    def test_records_are_https_on_his_own_host(self):
        for key, record in proven().items():
            self.assertTrue(record["url"].startswith("https://samrudh2006.github.io/"),
                            "%s: %s is not on the published host" % (key, record["url"]))


if __name__ == "__main__":
    unittest.main()
