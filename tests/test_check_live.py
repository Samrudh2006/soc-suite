"""The deployed hub's pins must be the ones figures.json records.

The repository can be right while the page a visitor loads is a deploy behind, and the pin
is the one string on that page whose whole value is being fetchable. So the live check reads
it from the deployed copy. These tests prove it reads it at all.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts.check_live import live_pin_problems  # noqa: E402


def figures():
    return json.load(open(os.path.join(ROOT, "figures.json"), encoding="utf-8"))


def row(name, pin):
    return ('<td class="nm"><b>%s</b></td><td>what it does</td>'
            '<td class="fg"><span class="f"><b>1</b> something</span>'
            '<span class="pin">pinned %s</span></td>' % (name, pin))


def test_the_repositorys_own_page_passes():
    html = open(os.path.join(ROOT, "index.html"), encoding="utf-8").read()
    assert live_pin_problems(html) == []


def test_a_deployed_page_one_deploy_behind_fails():
    """A page still serving an older pin is the case this exists for."""
    fig = figures()
    old = fig["tools"]["loghawk"]["source"]["commit"]
    html = row("LogHawk", "0a1c0de")
    problems = live_pin_problems(html)
    assert problems, "a deployed pin that is not the recorded commit must fail"
    loghawk = [p for p in problems if "loghawk" in p.lower()]
    assert loghawk and old in loghawk[0], loghawk or problems


def test_a_deployed_page_with_no_pin_at_all_fails():
    html = '<td class="nm"><b>LogHawk</b></td><td>what it does</td><td class="fg">no pin here</td>'
    assert live_pin_problems(html), "a row with no pin on the deployed page must fail"


def test_the_whole_page_missing_every_row_fails():
    assert live_pin_problems("<html><body>an error page</body></html>")


def _served_copy_of_one_page():
    """A local stand-in for Pages' CDN: a bare URL gets the cache, a busted one gets the build.

    This is the shape the real CDN has. dastavej found it on 2027-01-01: `web_fetch` on a
    Pages URL with no cache-buster returned an older headline and markup from before the
    build, while the browser and a `?cb=` fetch showed the current one. A live check that
    reads the cached copy passes on a build that is no longer served, which is the wrong
    direction for a check whose whole job is "what is served now answers with its engine".

    The stand-in keys on the query string alone, so the buster is proved on its own; the
    headers are proved separately below, because they cover the caches that ignore a query.
    """
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        seen = []

        def do_GET(self):  # noqa: N802 - the name http.server calls
            Handler.seen.append(dict(self.headers))
            body = (FRESH if "cb=" in (self.path or "") else STALE).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # keep the test's output clean
            pass

    Handler.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d/console.html" % server.server_address[1], Handler


FRESH = '<html><body>engine ready: the build this check is for</body></html>'
STALE = '<html><body>engine ready: the build before it</body></html>'


def test_fetch_reads_the_served_build_and_not_the_cached_copy():
    from scripts import check_live

    server, url, handler = _served_copy_of_one_page()
    try:
        status, body = check_live.fetch(url)
    finally:
        server.shutdown()
        server.server_close()
    assert status == 200
    assert "the build this check is for" in body, body


def test_without_the_buster_the_same_fetch_reads_the_stale_copy():
    """The planted fault: drop the buster and the test above must stop passing.

    Without this case the buster is a line nobody has seen matter, and a later edit that
    removed it would keep the suite green while the live check verified yesterday's page.
    """
    from scripts import check_live

    server, url, handler = _served_copy_of_one_page()
    real = check_live.cache_busted
    try:
        check_live.cache_busted = lambda u, stamp: u
        status, body = check_live.fetch(url)
    finally:
        check_live.cache_busted = real
        server.shutdown()
        server.server_close()
    assert status == 200
    assert "the build before it" in body, body


def test_every_request_also_asks_the_caches_to_skip_themselves():
    """The query string is not the only mechanism: a cache that ignores it reads the headers."""
    from scripts import check_live

    server, url, handler = _served_copy_of_one_page()
    try:
        check_live.fetch(url)
    finally:
        server.shutdown()
        server.server_close()
    assert handler.seen, "no request reached the stand-in, so this test proves nothing"
    headers = {k.lower(): v for k, v in handler.seen[-1].items()}
    assert "no-cache" in headers.get("cache-control", ""), headers
    assert "no-cache" in headers.get("pragma", ""), headers
