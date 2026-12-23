"""One command for the three tools: `socsuite hawk`, `hunt`, `phish`.

The engines are separate packages with separate release cycles, and that is
deliberate: a change to PhishScope's URL engine should not require a new
BeaconHunter release. This package is the thin layer that knows which verb runs
which engine, so a new analyst has one thing to install and one thing to
remember.
"""
__version__ = "1.0.0"
