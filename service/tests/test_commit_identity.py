"""The identity check itself: his name and email on every commit, no agent.

The rule and the script live together so a broken commit is caught by the same
suite that runs the case tests, and the script can also be run by hand or from a
pre-commit hook. The unit tests below fix the judgements the script makes; the
last test reads this repository's own history.
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_script():
    spec = importlib.util.spec_from_file_location('check_commit_identity',
                                                  ROOT / 'scripts' / 'check_commit_identity.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load_script()


def test_his_identity_passes():
    assert check.identity_problems(check.NAME, check.EMAIL, 'author') == []
    assert check.identity_problems('Samrudh2006', check.EMAIL, 'committer') == []


def test_another_email_fails_in_either_field():
    for role in ('author', 'committer'):
        problems = check.identity_problems(check.NAME, 'someone@example.com', role)
        assert problems and 'must be' in problems[0]


def test_an_agent_name_fails_even_with_his_email():
    for name in ('Instinct Agent', 'copilot-swe-agent', 'Claude', 'openai helper', 'dependabot bot'):
        assert check.identity_problems(name, check.EMAIL, 'committer'), name


def test_a_stranger_name_fails_without_being_an_agent():
    assert check.identity_problems('Jane Doe', check.EMAIL, 'author')


def test_a_browser_merge_is_allowed_as_committer_only():
    assert check.identity_problems(*check.MERGE_COMMITTER, 'committer') == []
    assert check.identity_problems(*check.MERGE_COMMITTER, 'author')


def test_this_repositorys_own_history():
    assert check.check_history(50) == []
