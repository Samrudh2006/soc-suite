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


def problems(name, email, role="author", when=0):
    return identity_problems(name, email, role, when=when)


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


def test_his_first_name_is_allowed_only_on_the_commits_that_already_carry_it():
    """Seven commits on 25 Dec used his first name with his address.

    The allowance is for those commits, not for the name: it is granted by the commit time, so a
    new commit cannot claim it. Rewriting the seven to remove the name would erase shas other
    repositories pin, which is a worse change than grandfathering them.
    """
    assert problems("Samrudh", EMAIL, when=1766000000) == [], "a 25 Dec commit keeps its name"
    assert problems("Samrudh", EMAIL), "a new commit with his first name must be refused"
    assert problems("Samrudh", EMAIL, when=0), "an identity not yet committed cannot claim it"


def test_the_handle_with_his_gmail_fails_and_with_a_noreply_address_passes():
    """The pair push.sh refuses is the pair this guard must refuse.

    Three kavacham deltas arrived as "Samrudh2006 <samrudhdwivedula12@gmail.com>" on 2027-01-01 and
    this guard passed all three while push.sh refused them - a clone whose user.name is the handle.
    The web editor writes the handle with a noreply address, and that pair is still his.
    """
    assert problems("Samrudh2006", EMAIL), "the handle with his gmail is a misconfigured clone"
    assert problems("Samrudh2006", "Samrudh2006@users.noreply.github.com") == []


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


def test_a_shallow_clone_is_refused_rather_than_summarised():
    """A guard that reads history must say when it cannot see it.

    On 2026-12-31 four lanes found a checkout at the default depth running a history
    guard: it read one commit and printed a green line. The number was true and the
    claim a reader took from it was not. This builds a real shallow clone of a real
    repository and asks the guard which one it is looking at.
    """
    import subprocess
    import tempfile
    from scripts.check_commit_identity import shallow_clone

    with tempfile.TemporaryDirectory() as tmp:
        origin = os.path.join(tmp, "origin")
        os.makedirs(origin)
        env = dict(os.environ, GIT_AUTHOR_NAME="A", GIT_AUTHOR_EMAIL="a@example.com",
                   GIT_COMMITTER_NAME="A", GIT_COMMITTER_EMAIL="a@example.com")
        subprocess.run(["git", "init", "-q", origin], check=True, env=env)
        for n in range(3):
            with open(os.path.join(origin, "f.txt"), "a", encoding="utf-8") as fh:
                fh.write("%d\n" % n)
            subprocess.run(["git", "-C", origin, "add", "f.txt"], check=True, env=env)
            subprocess.run(["git", "-C", origin, "commit", "-q", "-m", "c%d" % n], check=True, env=env)
        shallow = os.path.join(tmp, "shallow")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + origin, shallow],
                       check=True, env=env)
        full = os.path.join(tmp, "full")
        subprocess.run(["git", "clone", "-q", "file://" + origin, full], check=True, env=env)
        assert shallow_clone(shallow) is True
        assert shallow_clone(full) is False
