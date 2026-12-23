"""Vendored from the BeaconHunter lane: beaconhunter/detector.py at b94096c.

Copied unchanged apart from this header, so the JSON detector language has one
implementation. BeaconHunter keeps its CLI and console use of it; this service
exposes the same validate/run over the cases it stores.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Iterable, Optional

# Fields a spec may test, taken from what analyze_capture emits per flow and
# per finding. A spec that names anything else is refused rather than silently
# matching nothing.
FIELDS = {
    "server_port": int,
    "client_port": int,
    "proto": str,
    "packets": int,
    "bytes": int,
    "client_bytes": int,
    "server_bytes": int,
    "duration_s": float,
    "score": float,
    "interval_median": float,
    "jitter_pct": float,
    "events": int,
    "server": str,
    "client": str,
    "sni": str,
    "method": str,
}

OPERATORS = ("eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "matches",
             "is_null", "is_not_null")

SEVERITIES = ("low", "medium", "high", "critical")
NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")


def _is_type(value, expected) -> bool:
    """JSON does not distinguish 15 from 15.0, so a float field takes an int."""
    if isinstance(value, bool):
        return False
    if expected is float:
        return isinstance(value, (int, float))
    return isinstance(value, expected)


def validate(spec: dict) -> list[str]:
    """Problems with a detector spec. An empty list means it can run."""
    problems: list[str] = []
    name = spec.get("name")
    if not name or not NAME_PATTERN.match(str(name)):
        problems.append("name must be 3-64 characters of lowercase letters, digits and dashes")
    if not spec.get("description"):
        problems.append("description is required: a rule with no reason cannot be reviewed")
    if spec.get("severity") not in SEVERITIES:
        problems.append("severity must be one of %s" % ", ".join(SEVERITIES))
    if spec.get("match", "all") not in ("all", "any"):
        problems.append("match must be 'all' or 'any'")
    conditions = spec.get("conditions")
    if not isinstance(conditions, list) or not conditions:
        problems.append("conditions must be a non-empty list")
        return problems
    for index, condition in enumerate(conditions):
        where = "condition %d" % (index + 1)
        field = condition.get("field")
        if field not in FIELDS:
            problems.append("%s: unknown field %r (known: %s)"
                            % (where, field, ", ".join(sorted(FIELDS))))
            continue
        operator = condition.get("op")
        if operator not in OPERATORS:
            problems.append("%s: unknown operator %r" % (where, operator))
            continue
        if operator in ("is_null", "is_not_null"):
            continue
        value = condition.get("value")
        expected = FIELDS[field]
        if operator in ("in", "not_in"):
            if not isinstance(value, list) or not value:
                problems.append("%s: %s needs a non-empty list" % (where, operator))
            elif not all(_is_type(v, expected) for v in value):
                problems.append("%s: every value must be %s" % (where, expected.__name__))
        elif operator == "matches":
            if expected is not str:
                problems.append("%s: matches only applies to text fields" % where)
            else:
                try:
                    re.compile(str(value))
                except re.error as exc:
                    problems.append("%s: pattern does not compile: %s" % (where, exc))
        elif not _is_type(value, expected):
            problems.append("%s: value must be %s, got %s"
                            % (where, expected.__name__, type(value).__name__))
    return problems


def _condition_matches(condition: dict, row: dict) -> bool:
    field, operator = condition["field"], condition["op"]
    actual = row.get(field)
    if operator == "is_null":
        return actual is None
    if operator == "is_not_null":
        return actual is not None
    if actual is None:
        return False
    value = condition.get("value")
    if operator == "eq":
        return actual == value
    if operator == "ne":
        return actual != value
    if operator == "gt":
        return actual > value
    if operator == "gte":
        return actual >= value
    if operator == "lt":
        return actual < value
    if operator == "lte":
        return actual <= value
    if operator == "in":
        return actual in value
    if operator == "not_in":
        return actual not in value
    if operator == "matches":
        return re.search(str(value), str(actual)) is not None
    raise ValueError("unknown operator %r" % operator)


def matches(spec: dict, row: dict) -> bool:
    """Does one row satisfy the spec? 'all' requires every condition, 'any' one."""
    results = (_condition_matches(condition, row) for condition in spec["conditions"])
    return all(results) if spec.get("match", "all") == "all" else any(results)


def run(spec: dict, rows: Iterable[dict]) -> dict:
    """Evaluate a validated spec over the rows of a capture result."""
    problems = validate(spec)
    if problems:
        raise ValueError("invalid detector spec: %s" % "; ".join(problems))
    hits = [row for row in rows if matches(spec, row)]
    return {
        "detector": spec["name"],
        "severity": spec["severity"],
        "rows_evaluated": len(rows) if isinstance(rows, list) else None,
        "matches": len(hits),
        "hits": hits[:200],
    }


def rows_from_result(result: dict) -> list[dict]:
    """The rows a spec is evaluated against: findings first, then raw candidates."""
    rows: list[dict] = []
    for key in ("beacons", "sessions", "dns_tunnels"):
        for row in result.get(key) or []:
            rows.append({**row, "method": row.get("method") or key.rstrip("s")})
    return rows


def install(spec: dict, directory: str = "detectors") -> dict:
    """Write a validated spec into the repository and return the commit command.

    The file is written, not committed: the console has no write credential and
    the analyst's own git does the commit, so the change lands with a name and a
    review attached to it.
    """
    problems = validate(spec)
    if problems:
        raise ValueError("invalid detector spec: %s" % "; ".join(problems))
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "%s.json" % spec["name"])
    payload = {
        "version": 1,
        "written": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        **spec,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return {
        "path": path,
        "command": "git add %s && git commit -m %s" % (
            path, _shell_quote("feat(detectors): add %s" % spec["name"])),
    }


def _shell_quote(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def load(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        spec = json.load(fh)
    problems = validate(spec)
    if problems:
        raise ValueError("%s: %s" % (path, "; ".join(problems)))
    return spec


EXAMPLE = {
    "name": "smb-from-a-new-host",
    "description": ("A host contacting SMB on 445 with a repeatable interval is worth a look: "
                    "SMB is lateral movement, not a check-in, and a periodic one is a scheduled "
                    "task talking."),
    "severity": "medium",
    "match": "all",
    "conditions": [
        {"field": "server_port", "op": "eq", "value": 445},
        {"field": "events", "op": "gte", "value": 4},
    ],
}
