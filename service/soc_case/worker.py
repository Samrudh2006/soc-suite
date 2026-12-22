"""Use the upstream engines in a resource-limited offline child process."""
import json
import resource
import sys


def loghawk(path: str, format_name: str) -> int:
    from loghawk import __version__, engine, parsers, scoring
    from loghawk.cli import DEFAULT_RULES
    from loghawk.rules import load_rules

    rules = load_rules([DEFAULT_RULES])
    if not rules:
        raise RuntimeError('No LogHawk rules installed')
    try:
        chosen = parsers.sniff(path) if format_name == 'auto' else format_name
        if chosen is None or chosen not in parsers.available() or chosen == 'evtx':
            return 3
        run = engine.triage_files([path], rules, fmt=chosen,
                                  asset_weights=dict(scoring.DEFAULT_ASSET_WEIGHTS))
    except parsers.UnknownFormat:
        return 3
    if run.events == 0:
        return 3
    # The same serializers as LogHawk's CLI run.json; no scoring in the adapter.
    print(json.dumps({
        'meta': {'tool':'loghawk', 'version':__version__, 'format':chosen, 'rules':len(rules), 'inputs':[path]},
        'stats': run.stats(), 'alerts': [alert.to_dict() for alert in run.alerts],
        'incidents': [incident.to_dict() for incident in run.incidents],
    }, allow_nan=False))
    return 0


def beaconhunter(path: str, popular_path: str) -> int:
    from beaconhunter.cli import main as cli
    # Use the browser console's candidate cutoff; upstream still sets its own
    # flagged counts. The list is bundled at build time, not fetched per upload.
    return cli(['analyze', path, '--json', '-', '--popular', popular_path, '--min-score', '45'])


def main() -> int:
    resource.setrlimit(resource.RLIMIT_AS, (224 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024,) * 2)
    if len(sys.argv) == 1:
        from phishscope.cli import main as cli
        return cli(['scan', '-', '--format', 'json'])
    tool, path, format_name, popular_path = sys.argv[1:]
    if tool == 'loghawk':
        return loghawk(path, format_name)
    if tool == 'beaconhunter':
        return beaconhunter(path, popular_path)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
