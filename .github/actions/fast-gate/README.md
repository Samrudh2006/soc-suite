# fast-gate

Runs a repository's declared fast guards inside a budget. It is **not** the full gate: it is what a
lane runs before pushing, so a broken landing is caught in the lane rather than in CI.

## Versions

| tag | state | what it is |
| --- | --- | --- |
| `v1.4` | current | the --check probe reads the script's parser (an add_argument naming --check, or a comparison against argv) instead of the file's text, so a docstring mentioning --check no longer earns an argument the script refuses |
| `v1.3` | superseded | the guard's pass line names the repository it checked |
| `v1.2` | superseded | the creep check has a 0.25 s floor, and a guard whose input is absent is skipped by name rather than counted as a pass |
| `v1.1` | superseded | fetch into an ordinary repository; `git init`, `fetch --depth 1`, `checkout FETCH_HEAD -- <paths>` |
| `v1` | **known broken, do not pin** | created the fetch repository with `git init --bare` and then ran a paths checkout against it, so every run failed at the action's own step with `fatal: this operation must be run in a work tree`, exit 128 |

A tag that moves is not a tag, so `v1` stays at `9dccb05` and the fix has its own tag. If you find
`v1` in a log, you are looking at a retired tag rather than a fault in your repository.

## Using it

```yaml
      - uses: actions/checkout@v4
      - uses: Samrudh2006/soc-suite/.github/actions/fast-gate@v1.1
        with:
          version: "1.1"                 # the version this repository declares
          ref: v1.1                      # a tag or a full sha; a branch is refused
          declaration: gate-declaration.json
```

The repository's `gate-declaration.json` carries `fast_gate_version`, every guard with its measured
`cost_seconds`, a `fast` flag and a reason. A run whose declared version is not the one that
resolved stops by name before any guard runs:

```
REFUSED: this repository declares fast-gate v9 and the action resolved v1.1. Bump the pin and
update gate-declaration.json in the same landing, or point at the version you meant - the diff is
the record of which fast gate this repository runs.
```

`ref` must be a tag (`v1.1`) or a full 40-character sha. A branch is refused because it moves
underneath the caller, and the version check cannot see a change that did not bump the version. An
abbreviated sha is refused too: it is unambiguous today and not necessarily tomorrow.

## What it does not run

Generated into each adopting repository by `scripts/fast_gate.py --write-docs` from its own
declaration, so the list cannot drift from the set.
