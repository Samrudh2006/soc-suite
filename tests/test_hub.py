import unittest



class RouteEntryPointTests(unittest.TestCase):
    """The hub's one entry point must route by file type and never guess."""

    def setUp(self):
        with open("index.html", encoding="utf-8") as fh:
            self.page = fh.read()

    def test_the_route_section_exists(self):
        self.assertIn('id="route"', self.page)
        self.assertIn("One place to start", self.page)

    def test_each_tool_is_routed_by_extension(self):
        for ext in (".log", ".eml", ".pcap"):
            self.assertIn(ext, self.page)

    def test_the_limits_match_the_consoles(self):
        # LogHawk 6 MB, PhishScope 1 MiB, BeaconHunter 8 MiB, as each console states.
        for limit in ("6 * 1024 * 1024", "1 * 1024 * 1024", "8 * 1024 * 1024"):
            self.assertIn(limit, self.page)

    def test_an_unknown_file_is_refused_rather_than_guessed(self):
        self.assertIn("it will not guess", self.page)
        self.assertIn("stored corpus", self.page)
