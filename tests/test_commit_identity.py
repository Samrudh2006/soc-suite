"""The identity rule must refuse an agent name, and the refusal has to be proven.

The rule is his: no AI name on any commit in his repositories, author or committer. The
guard for it has existed since a fresh clone committed as "Instinct Agent", and until now
nothing had ever asked it to reject that name - a check that has only ever passed. These
tests ask it, using the same function the guard uses on real history.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts.check_commit_identity import (  # noqa: E402
    EMAIL,
    NAME,
    check_history,
    identity_problems,
)


def problems(name, email, role="author"):
    return identity_problems(name, email, role)


def test_his_own_identity_passes():
    assert problems(NAME, EMAIL) == []
    assert problems(NAME, EMAIL, "committer") == []


def test_the_exact_commit_that_started_this_fails():
    """kapala's first commit tonight: authored "Instinct Agent", right address."""
    found = problems("Instinct Agent", EMAIL)
    assert found, "an agent name on the author line must be refused"
    assert "Instinct Agent" in found[0]


def test_an_agent_name_as_committer_fails_too():
    """The committer line is the one a fresh clone gets wrong, so it is checked the same."""
    assert problems("Instinct Agent", EMAIL, "committer"), "the committer line must be refused"


def test_other_tool_names_fail():
    for name in ("Claude", "GitHub Copilot", "openai", "an LLM", "the bot"):
        assert problems(name, EMAIL), f"{name!r} names a tool and must be refused"


def test_his_first_name_with_his_address_is_allowed():
    """Documented allowance: seven commits on 25 Dec used it, all with his address."""
    assert problems("Samrudh", EMAIL) == []
    assert problems("Samrudh2006", EMAIL) == []


def test_his_name_with_another_address_fails():
    assert problems(NAME, "someone@example.com"), "the address check is unconditional"


def test_githubs_merge_identity_is_allowed_only_as_committer():
    assert problems("GitHub", "noreply@github.com", "committer") == []
    assert problems("GitHub", "noreply@github.com", "author"), "a merge identity must not author"


def test_a_plain_foreign_name_fails():
    assert problems("Jane Doe", "jane@example.com")


def test_this_repositorys_history_is_clean():
    """The guard's own answer on the real history, so a bad commit here is a test failure."""
    assert check_history(50) == []
