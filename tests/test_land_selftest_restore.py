"""A planted fault must be restorable without the process finishing.

loghawk's cannot-decide case was cut at 110 s by the sandbox's command cap on 2027-01-01 and left
its planted stub in scripts/check_quantity_phrases.py; it was put back by hand, which is not a
control. These cases pin the three properties that make it one: a signal puts the tree back, a
leftover is refused rather than inherited, and the marker is what tells the two apart.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import pytest  # noqa: E402

import land_selftest as selftest  # noqa: E402


def targets(tmp_path, monkeypatch):
    break_file = tmp_path / "test_break.py"
    guard = tmp_path / "check_table_scroll.py"
    skip = tmp_path / "land_skip.json"
    guard.write_text("#!/usr/bin/env python3\nprint('the real guard')\n")
    skip.write_text('{"_note": "a real skip file"}\n')
    monkeypatch.setattr(selftest, "BREAK", str(break_file))
    monkeypatch.setattr(selftest, "GUARD", str(guard))
    monkeypatch.setattr(selftest, "SKIP", str(skip))
    selftest._PLANTED.clear()
    return break_file, guard, skip


def test_a_signal_puts_the_planted_file_back(tmp_path, monkeypatch):
    _, guard, _ = targets(tmp_path, monkeypatch)
    before = open(guard, encoding="utf-8").read()
    selftest.plant(str(guard), '"""Planted by scripts/land_selftest.py: a stub."""\n')
    assert "Planted by" in open(guard, encoding="utf-8").read()
    with pytest.raises(SystemExit) as stop:
        selftest._on_signal(15, None)
    assert stop.value.code == 128 + 15
    assert open(guard, encoding="utf-8").read() == before


def test_a_created_file_is_removed_again(tmp_path, monkeypatch):
    break_file, _, _ = targets(tmp_path, monkeypatch)
    selftest.plant(str(break_file), '"""Planted by scripts/land_selftest.py."""\n')
    assert break_file.exists()
    selftest.restore_all()
    assert not break_file.exists()


def test_a_leftover_is_found_by_its_marker(tmp_path, monkeypatch):
    break_file, guard, skip = targets(tmp_path, monkeypatch)
    assert selftest.leftover() == []
    guard.write_text('#!/usr/bin/env python3\n"""Planted by scripts/land_selftest.py: a stub."""\n')
    skip.write_text('{"_planted_by": "scripts/land_selftest.py", "check_staged.py": "x"}\n')
    break_file.write_text('"""Planted by scripts/land_selftest.py."""\n')
    found = selftest.leftover()
    assert str(guard) in found and str(skip) in found and str(break_file) in found


def test_a_real_skip_file_is_not_a_leftover(tmp_path, monkeypatch):
    targets(tmp_path, monkeypatch)
    assert selftest.leftover() == []


def test_the_run_refuses_on_a_leftover_and_says_how_to_clear_it(tmp_path, monkeypatch, capsys):
    _, guard, _ = targets(tmp_path, monkeypatch)
    guard.write_text('#!/usr/bin/env python3\n"""Planted by scripts/land_selftest.py: a stub."""\n')
    monkeypatch.setattr(sys, "argv", ["land_selftest.py"])
    assert selftest.main() == 3
    err = capsys.readouterr().err
    assert "REFUSED" in err and "git checkout --" in err, err
