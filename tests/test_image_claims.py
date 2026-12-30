"""An image's claim is about the engine it shows, and a commit is not the engine.

The digest used to include the pinned commit name, so moving a pin over byte-identical
engine files - loghawk 071a8c2 -> 4d2ce74f on 2026-12-30, bundle 90c12b9f... both sides -
marked two correct screenshots stale. The digest now includes the pinned files' hashes, which
is what an image actually shows.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_image_claims as cic  # noqa: E402


def entry(commit, sha="a" * 64):
    return {"commit": commit,
            "files": [{"path": "loghawk/engine-bundle.json", "sha256": sha}]}


def test_a_commit_only_move_keeps_the_same_engine_token():
    assert cic.engine_token(entry("071a8c2")) == cic.engine_token(entry("4d2ce74f"))


def test_a_changed_engine_file_changes_the_token():
    assert cic.engine_token(entry("071a8c2")) != cic.engine_token(entry("071a8c2", "b" * 64))


def test_a_missing_file_list_falls_back_to_the_commit():
    assert cic.engine_token({"commit": "071a8c2"}) == "commit:071a8c2"


def test_every_recorded_image_claim_holds_against_the_repository():
    result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_image_claims.py")],
                            capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0, result.stdout + result.stderr
