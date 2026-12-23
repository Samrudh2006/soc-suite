"""The dispatcher's contract: which verb runs which engine, and with what argv."""
import sys
import types

import pytest

from socsuite import cli


def fake_engine(monkeypatch, name, subcommands, calls):
    """A stand-in engine module that records the argv it was handed."""
    module = types.ModuleType(name)

    def main(argv=None):
        calls.append(list(argv or []))
        return 0

    module.main = main
    module.__version__ = "9.9.9"
    module.build_parser = lambda: _parser_with(subcommands)
    monkeypatch.setitem(sys.modules, name, module)
    return module


def _parser_with(subcommands):
    import argparse

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    for name in subcommands:
        sub.add_parser(name)
    return parser


@pytest.fixture
def engines(monkeypatch):
    calls = {}
    for verb, (_, module_name, _, _) in cli.ENGINES.items():
        calls[verb] = []
        fake_engine(monkeypatch, module_name, {"explain", "scan", "scan-dir", "analyze", "aggregate"}, calls[verb])
    return calls


def test_three_verbs_and_their_engines():
    assert set(cli.ENGINES) == {"hawk", "hunt", "phish"}
    assert cli.ENGINES["hawk"][0] == "loghawk"
    assert cli.ENGINES["hunt"][0] == "beaconhunter"
    assert cli.ENGINES["phish"][0] == "phishscope"


def test_a_bare_file_gets_the_engines_default_action(engines):
    cli.main(["hawk", "auth.log"])
    cli.main(["hunt", "capture.pcap"])
    cli.main(["phish", "reported.eml"])
    # LogHawk's triage takes --input; the other two take the path positionally.
    assert engines["hawk"] == [["triage", "--input", "auth.log"]]
    assert engines["hunt"] == [["analyze", "capture.pcap"]]
    assert engines["phish"] == [["scan", "reported.eml"]]


def test_a_real_subcommand_is_passed_through_untouched(engines):
    cli.main(["hawk", "explain", "incident.log"])
    cli.main(["phish", "scan-dir", "mailbox/", "--format", "json"])
    assert engines["hawk"] == [["explain", "incident.log"]]
    assert engines["phish"] == [["scan-dir", "mailbox/", "--format", "json"]]


def test_the_flag_form_is_handed_over_untouched(engines):
    # `socsuite hawk --help` must be loghawk triage's help, not an error about a
    # missing file, so nothing is injected in front of a flag.
    cli.main(["hawk", "--help"])
    cli.main(["hawk", "--format", "sshd", "auth.log"])
    assert engines["hawk"] == [["triage", "--help"], ["triage", "--format", "sshd", "auth.log"]]


def test_each_verb_declares_how_its_engine_takes_a_file():
    # This table is the only place that knows, and it is checked against the real
    # engines' parsers by the install proof rather than by this test.
    assert cli.ENGINES["hawk"][3] == ["--input"]
    assert cli.ENGINES["hunt"][3] == []
    assert cli.ENGINES["phish"][3] == []


def test_the_subcommand_list_comes_from_the_engine_not_from_us(engines, monkeypatch):
    # An engine that adds a verb must work through socsuite the day it ships.
    calls = []
    fake_engine(monkeypatch, "phishscope.cli", {"scan", "quarantine-report"}, calls)
    cli.main(["phish", "quarantine-report", "--since", "monday"])
    assert calls == [["quarantine-report", "--since", "monday"]]


def test_an_unknown_verb_is_a_usage_error_not_a_traceback(engines, capsys):
    code = cli.main(["fish", "x.eml"])
    assert code == 2
    assert "unknown command 'fish'" in capsys.readouterr().err


def test_help_and_version_need_no_engine(monkeypatch, capsys):
    for verb, (_, module_name, _, _) in cli.ENGINES.items():
        monkeypatch.delitem(sys.modules, module_name, raising=False)
    assert cli.main(["--help"]) == 0
    text = capsys.readouterr().out
    for verb in ("hawk", "hunt", "phish"):
        assert verb in text
    assert cli.main(["--version"]) == 0
    assert "socsuite" in capsys.readouterr().out


def test_a_missing_engine_says_what_to_install(monkeypatch, capsys):
    monkeypatch.delitem(sys.modules, "loghawk.cli", raising=False)

    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "loghawk.cli" or name.startswith("loghawk"):
            raise ImportError("No module named 'loghawk'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(SystemExit) as caught:
        cli.main(["hawk", "auth.log"])
    message = str(caught.value)
    assert "loghawk is not installed" in message
    assert "pip install loghawk" in message
