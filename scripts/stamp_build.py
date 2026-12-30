#!/usr/bin/env python3
"""Write the commit being deployed into the served pages, so a measurement can name its build.

GitHub Pages serves HTML with max-age=600: a crawl inside ten minutes of a deploy reads the
previous page, and nobody can say which build it saw. This runs in the deploy job only and
writes the commit into a meta tag on each page and into build.txt, in the artifact - the repo
keeps its own index.html, which is why this is a script and not an edit.
"""

import os
import pathlib
import re

try:                                     # run as a script, or imported as a module
    import atomic_io
except ImportError:                      # imported from the repository root
    import sys as _sys, os as _os
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    import atomic_io

PAGES = ["index.html", "docs.html", "coverage.html", "facts.html", "console.html"]


def main() -> int:
    sha = os.environ.get("GITHUB_SHA", "unknown")
    stamped = 0
    for name in PAGES:
        path = pathlib.Path(name)
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        tag = '<meta name="build" content="%s">' % sha
        if 'name="build"' in text:
            text = re.sub(r'<meta name="build" content="[^"]*">', tag, text)
        elif "<head>" in text:
            text = text.replace("<head>", "<head>\n" + tag, 1)
        else:
            continue
        atomic_io.write_text(str(path), text)
        stamped += 1
    atomic_io.write_text("build.txt", sha + "\n")
    print("%d page(s) stamped with build %s" % (stamped, sha))
    return 0 if stamped else 1


if __name__ == "__main__":
    raise SystemExit(main())
