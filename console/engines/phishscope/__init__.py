"""PhishScope - phishing email triage.

The version lives in ``analyzer.py``, where it is stamped into every analysis
the engine produces, and it is re-exported here so ``phishscope.__version__``
is the same number the report carries. ``pyproject.toml`` reads it through
``[tool.setuptools.dynamic]``.
"""
from .analyzer import Analysis, __version__, analyze_bytes, analyze_file  # noqa: F401
