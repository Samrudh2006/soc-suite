"""`socsuite` - dispatch a verb to the engine that owns it.

Three verbs, one per artefact an analyst is handed:

    hawk   a log file      -> loghawk
    hunt   a packet capture -> beaconhunter
    phish  an email        -> phishscope

Everything after the verb is passed to that engine's own command line, so
`socsuite hawk explain incident.log` is `loghawk explain incident.log` and the
help text you get is the engine's real help, not a copy that can drift. When the
first argument is not one of the engine's subcommands, the engine's default
action is supplied: `socsuite hawk auth.log` runs `loghawk triage auth.log`,
because triage is what someone handing you a log file wants.

This module deliberately does not import the engines at startup. `socsuite
--help` must work on a machine where one of them failed to install, and it must
say which one is missing and what to run, rather than dying with an ImportError.
"""
from __future__ import annotations

import importlib
import sys

from . import __version__

# verb -> (distribution name, CLI module, default subcommand, how a bare file
# reaches the default action). The fourth field exists because the engines do not
# agree on how a file arrives: LogHawk's triage takes `--input PATH`, while
# BeaconHunter's analyze and PhishScope's scan take the path positionally. A
# dispatcher that guessed would fail on the first tool and look like a bug in it.
ENGINES = {
    "hawk": ("loghawk", "loghawk.cli", "triage", ["--input"]),
    "hunt": ("beaconhunter", "beaconhunter.cli", "analyze", []),
    "phish": ("phishscope", "phishscope.cli", "scan", []),
}

VERB_HELP = """socsuite - one command for LogHawk, BeaconHunter and PhishScope

usage:
  socsuite hawk  <log file> [engine arguments]    log triage      (loghawk)
  socsuite hunt  <pcap>     [engine arguments]    network         (beaconhunter)
  socsuite phish <email>    [engine arguments]    reported mail   (phishscope)
  socsuite doctor                                 which engines are installed
  socsuite --version

Arguments after the verb go to the engine unchanged, so the engine's own
subcommands work: `socsuite hawk explain incident.log`, `socsuite phish scan-dir
mailbox/`, `socsuite hunt aggregate --results a.json b.json`.

Without a subcommand the engine's default action runs: hawk triages, hunt
analyses, phish scans.
"""


def _module(verb: str):
    """Import an engine's CLI module, or explain how to install it."""
    distribution, module_name = ENGINES[verb][:2]
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise SystemExit(
            "socsuite: %s is not installed (%s).\n"
            "Install it with:  pip install %s\n"
            "Or install the whole suite:  pip install \"socsuite[all]\""
            % (distribution, exc, distribution)
        )


def engine_argv(verb: str, args: list) -> list:
    """The argv to hand the engine: its default subcommand when none was given."""
    _, _, default, file_prefix = ENGINES[verb]
    known = _subcommands(verb)
    if not args:
        return [default, "--help"]
    if args[0] in known:
        return list(args)
    if args[0].startswith("-"):
        # The caller is using the engine's own flags (`--help`, `--format`), so
        # nothing is injected; the engine parses its own arguments.
        return [default] + list(args)
    return [default] + list(file_prefix) + list(args)


def _subcommands(verb: str) -> set:
    """The engine's own subcommands, read off its parser rather than hard-coded."""
    module = _module(verb)
    parser = getattr(module, "build_parser", None)
    if parser is None:
        return set()
    try:
        actions = [a for a in parser()._actions if a.dest == "command"]
    except Exception:  # pragma: no cover - a parser we do not recognise
        return set()
    if not actions:
        return set()
    return {choice for choice in getattr(actions[0], "choices", {}) or {}}


def _versions() -> str:
    lines = ["socsuite %s" % __version__]
    for verb, (distribution, module_name) in ((v, e[:2]) for v, e in ENGINES.items()):
        try:
            module = importlib.import_module(module_name.split(".")[0])
            version = getattr(module, "__version__", "unknown")
        except ImportError:
            version = "not installed"
        lines.append("  %-6s %-12s %s" % (verb, distribution, version))
    return "\n".join(lines)


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    if not args or args[0] in ("-h", "--help", "help"):
        print(VERB_HELP, end="")
        return 0
    if args[0] in ("-V", "--version", "version"):
        print(_versions())
        return 0
    if args[0] == "doctor":
        print(_versions())
        missing = [v for v, e in ENGINES.items() if _missing(e[1])]
        if missing:
            print("\nMissing: %s" % ", ".join(missing))
            return 1
        print("\nAll three engines import.")
        return 0

    verb, rest = args[0], args[1:]
    if verb not in ENGINES:
        sys.stderr.write("socsuite: unknown command %r\n\n%s" % (verb, VERB_HELP))
        return 2

    module = _module(verb)
    # Every engine's main() takes its own argv, so this hands the list over
    # rather than rewriting sys.argv behind its back: one call, no global state,
    # and a test can call main() twice in a row.
    return int(module.main(engine_argv(verb, rest)) or 0)


def _missing(module_name: str) -> bool:
    try:
        importlib.import_module(module_name.split(".")[0])
    except ImportError:
        return True
    return False


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
