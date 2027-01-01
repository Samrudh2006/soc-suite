"""The engine's extraction parameters, in one object.

These decide which evidence a message can produce at all: how much of a body is read, how
many redirects are followed, how much a stream adjustment may move a score, how many
domains and senders the stream keeps. Until now each lived as a module-level constant in
the module that used it, which is fine for reading and useless for a fingerprint: the
engine hash covered source text, so a comment moved it and a changed cap was covered only
by accident of being in the same file.

One object means the question "is every extraction parameter in the hash" can be asked.
tests/test_engine_params.py asks it in both directions: every key here appears in the
fingerprint input, and changing a value changes the fingerprint.

The module constants stay, as aliases to these values, so the modules that read them keep
working and there is still one place to change them.
"""

from __future__ import annotations

EXTRACTION = {
    # How much of a text or HTML body is parsed. Longer bodies are truncated, so a finding
    # that only appears past this cap cannot be produced.
    "max_text_chars": 400_000,
    # Redirect hops followed when a URL is resolved for the link evidence.
    "max_redirects": 3,
    # The largest score adjustment a stream may apply to a message.
    "max_adjustment": 12,
    # How many domains and senders the stream keeps in its tables before evicting.
    "max_domains": 50_000,
    "max_senders": 50_000,
}
