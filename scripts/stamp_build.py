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
        path.write_text(text, encoding="utf-8")
        stamped += 1
    pathlib.Path("build.txt").write_text(sha + "\n", encoding="utf-8")
    print("%d page(s) stamped with build %s" % (stamped, sha))
    return 0 if stamped else 1


if __name__ == "__main__":
    raise SystemExit(main())
