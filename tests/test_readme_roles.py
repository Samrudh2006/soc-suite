"""A number can be present in the source and still be in the wrong role.

On 2026-12-30 a README row stated "precision 0.9500 / recall 0.9404 ... against 0.9562 /
0.9334". Every one of those numbers existed at some pin, so the guard that asks "does this
number appear" passed it - and the row had swapped a precision for a recall, an F1 for a
recall, and printed three numbers that no single run produced. These tests build the smallest
repository that reproduces that shape and prove the guard now refuses it.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_readme_row_numbers as guard  # noqa: E402

METRICS = """{
 "test_pooled": {"n": 5112, "threshold": 51, "precision": 0.9667, "recall": 0.9186, "f1": 0.942}
}
"""

ROW_OK = ("| The cutoff is a choice | held-out precision **0.9667** / recall **0.9186** / "
          "F1 **0.942** at the shipped cutoff of **51** on **5,112** held-out messages | "
          "51 ships | `eval/results/metrics.json` |\n")
ROW_SWAPPED = ("| The cutoff is a choice | held-out recall **0.9667** / precision **0.9186** / "
               "F1 **0.9186** at the shipped cutoff of **51** on **5,112** held-out messages | "
               "51 ships | `eval/results/metrics.json` |\n")


def _repo(tmp_path, row):
    repo = tmp_path / "repo"
    (repo / "eval" / "results").mkdir(parents=True)
    (repo / "eval" / "results" / "metrics.json").write_text(METRICS, encoding="utf-8")
    (repo / "README.md").write_text(
        "# t\n\n| Row | What | Why | Source |\n|---|---|---|---|\n" + row, encoding="utf-8")
    (repo / "figures.json").write_text('{"tools": {}}', encoding="utf-8")
    for command in (["init", "-q"], ["add", "-A"],
                    ["-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "one"]):
        subprocess.run(["git", "-C", str(repo)] + command, check=True,
                       capture_output=True, text=True)
    return str(repo)


def test_a_correct_row_passes(tmp_path):
    problems, rows, checked = guard.check(_repo(tmp_path, ROW_OK))
    assert checked >= 3, (problems, rows, checked)
    assert [p for p in problems if not p.startswith("NOTE")] == [], problems


def test_a_swapped_label_is_a_role_problem(tmp_path):
    problems, _rows, _checked = guard.check(_repo(tmp_path, ROW_SWAPPED))
    roles = [p for p in problems if p.startswith("ROLE")]
    assert len(roles) == 3, problems
    assert "states 0.9667 as a recall" in roles[0]


def test_an_f1_the_other_two_do_not_imply_is_a_problem(tmp_path):
    problems, _rows, _checked = guard.check(_repo(tmp_path, ROW_SWAPPED))
    f1 = [p for p in problems if p.startswith("F1")]
    assert len(f1) == 1, problems
    assert "imply 0.9420" in f1[0]


def test_a_number_is_mapped_to_the_field_it_is_stored_under():
    roles = guard.numbers_with_keys({"test_pooled": {"precision": 0.9667, "recall": 0.9186}})
    assert roles["0.9667"] == {"precision"}
    assert roles["0.9186"] == {"recall"}


def test_the_rows_are_read_at_the_commit_under_test_not_at_the_branch(tmp_path):
    """A commit that fixes a stale row must pass the guard that checks it.

    Reading the rows at origin/main meant the fix was invisible until it had been pushed, and
    the guard failed for the thing the commit was about to correct (2026-12-30, fleet audit).
    """
    repo = _repo(tmp_path, ROW_SWAPPED)          # the stale row, on the base branch
    base = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()
    (os.path.join(repo, "README.md"))
    with open(os.path.join(repo, "README.md"), "w", encoding="utf-8") as fh:
        fh.write("# t\n\n| Row | What | Why | Source |\n|---|---|---|---|\n" + ROW_OK)
    subprocess.run(["git", "-C", repo, "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@e",
                    "commit", "-qm", "fix the row"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo, "update-ref", "refs/remotes/origin/main", base],
                   check=True, capture_output=True)
    problems, _rows, checked = guard.check(repo)
    assert checked >= 3
    assert [p for p in problems if not p.startswith("NOTE")] == [], problems
