"""A README row is a claim with a footnote; these tests pin how each kind of wrong is worded.

The four failures are deliberately apart because they are different defects: a stale number is
a run that moved, an unowned one is a row nobody chose a file for, a column error is a real
number under the wrong header, and a unit error is the right number written as a percentage
where the file stores a fraction. A report that blurred them would be read as noise.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "scripts", "check_readme_row_numbers.py")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)


def make_repo(tmp_path, readme, files, claims=None):
    repo = str(tmp_path / "r")
    os.makedirs(os.path.join(repo, "docs"))
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@example.com")
    git(repo, "config", "user.name", "t")
    for path, content in files.items():
        full = os.path.join(repo, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        if isinstance(content, str):
            open(full, "w").write(content)
        else:
            json.dump(content, open(full, "w"))
    open(os.path.join(repo, "README.md"), "w").write(readme)
    if claims is not None:
        json.dump(claims, open(os.path.join(repo, "docs", "readme-claims.json"), "w"))
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "one")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    return repo


def run(repo):
    return subprocess.run([sys.executable, SCRIPT, "--repo", repo], capture_output=True, text=True)


def table(result_cell, source_cell="`eval/results.json` -> `suite`"):
    return ("# Results\n\n| Row | Result | Read from |\n| --- | --- | --- |\n"
            "| Web requests | %s | %s |\n" % (result_cell, source_cell))


def test_a_number_the_named_source_does_not_carry_is_stale(tmp_path):
    repo = make_repo(tmp_path, table("precision **0.9628**"),
                     {"eval/results.json": {"suite": {"precision": 0.9412}}})
    out = run(repo)
    assert "STALE" in out.stdout
    assert "0.9628" in out.stdout


def test_a_row_with_numbers_and_no_source_is_unowned(tmp_path):
    repo = make_repo(tmp_path, table("precision **0.9628**", source_cell="as measured"),
                     {"eval/results.json": {"suite": {"precision": 0.9628}}})
    out = run(repo)
    assert "UNOWNED" in out.stdout


def test_a_real_number_under_another_rows_source_is_a_column_error(tmp_path):
    readme = ("# Results\n\n| Row | Result | Read from |\n| --- | --- | --- |\n"
              "| Web requests | precision **0.9628** | `eval/results.json` -> `web` |\n"
              "| Log blocks | recall **0.6602** | `eval/results.json` -> `logs` |\n")
    repo = make_repo(tmp_path, readme,
                     {"eval/results.json": {"web": {"precision": 0.9412},
                                            "logs": {"recall": 0.6602, "f1": 0.9628}}})
    out = run(repo)
    assert "RIGHT NUMBER, WRONG COLUMN" in out.stdout
    assert "Log blocks" in out.stdout


def test_a_percentage_where_the_file_stores_a_fraction_is_a_unit_error(tmp_path):
    repo = make_repo(tmp_path, table("recall **54.33%**"),
                     {"eval/results.json": {"suite": {"recall": 0.5433}}})
    out = run(repo)
    assert "UNIT" in out.stdout
    assert "0.5433" in out.stdout


def test_a_path_that_repeats_the_repository_resolves(tmp_path):
    repo = make_repo(tmp_path, table("precision **0.9628**", source_cell="`r/eval/results.json` -> `suite`"),
                     {"eval/results.json": {"suite": {"precision": 0.9628}}})
    out = run(repo)
    assert "STALE" not in out.stdout, out.stdout
    assert "UNOWNED" not in out.stdout, out.stdout


def test_a_run_that_checks_nothing_is_not_a_pass(tmp_path):
    repo = make_repo(tmp_path, "# Results\n\nNo table here.\n", {"eval/results.json": {"suite": {}}})
    out = run(repo)
    assert out.returncode != 0
    assert "EXAMINED NOTHING" in out.stdout


def test_the_pass_line_states_how_many_numbers_it_checked(tmp_path):
    repo = make_repo(tmp_path, table("precision **0.9628**"),
                     {"eval/results.json": {"suite": {"precision": 0.9628}}})
    out = run(repo)
    assert out.returncode == 0, out.stdout
    assert "number(s) checked" in out.stdout
    assert " 0 number(s) checked" not in out.stdout


def test_a_row_declared_not_a_detection_figure_is_a_note_not_a_failure(tmp_path):
    # ioctrace's README states a self-test count "25 of 25"; a resolver that cannot tell that
    # from a detection figure would fail it and push the lane to reword a correct sentence.
    readme = ("# Results\n\n| Row | Result | Read from |\n| --- | --- | --- |\n"
              "| Web requests | precision **0.9628** | `eval/results.json` -> `web` |\n"
              "| Generator cases | 25 of 25 | `eval/results.json` -> `suite` |\n")
    repo = make_repo(tmp_path, readme,
                     {"eval/results.json": {"web": {"precision": 0.9628}, "suite": {"cases": 0}}},
                     {"not_detection_figures": {"generator cases": "self-test case count, not a result"}})
    out = run(repo)
    assert "NOTE" in out.stdout
    assert "STALE" not in out.stdout, out.stdout
    assert out.returncode == 0, out.stdout


def test_a_clone_without_origin_main_reads_head_instead(tmp_path):
    # A fresh or shallow clone has no origin/main. Every row then failed to resolve against a
    # file that was right there at HEAD, and the whole table read as UNOWNED.
    repo = make_repo(tmp_path, table("precision **0.9628**"),
                     {"eval/results.json": {"suite": {"precision": 0.9628}}})
    git(repo, "update-ref", "-d", "refs/remotes/origin/main")
    out = run(repo)
    assert "UNOWNED" not in out.stdout, out.stdout
    assert "STALE" not in out.stdout, out.stdout
    assert "number(s) checked" in out.stdout
