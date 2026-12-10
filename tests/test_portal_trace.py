"""Privacy and diagnostics coverage for portal captures."""

import json
import unittest
import sqlite3
import tempfile
from pathlib import Path

from tools.portal_trace import chrome, daemon_event, describe, launch_event


class PortalTraceTest(unittest.TestCase):
    def test_landing_page_records_target_origins(self):
        response = (
            b"HTTP/1.0 200 OK\nSet-Cookie: session=private\n\n"
            b"<script>window.location.replace('http://192.168.1.2/private?t=private')</script>"
            b"<meta http-equiv=refresh content='0; URL=https://portal.example/private'>"
            b"<form action='https://user:private@portal.example/'></form>"
        )
        event = describe(response)
        self.assertEqual(event["separator"], "\n\n")
        self.assertIn(("script-location", "http://192.168.1.2"), event["targets"])
        self.assertIn(("meta-refresh", "https://portal.example"), event["targets"])
        self.assertNotIn("private", json.dumps(event))
        self.assertNotIn("form", dict(event["targets"]))

    def test_redirect_and_incomplete_response(self):
        response = b"HTTP/1.1 302 Found\r\nLocation: /private?code=private\r\n\r\n"
        self.assertEqual(
            describe(response)["targets"], [("http-location", "http://captive.apple.com")]
        )
        self.assertEqual(describe(response[:-2])["framing"], "incomplete")

    def test_chrome_reads_only_matching_visits(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            profile = base / "Default"
            profile.mkdir()
            with sqlite3.connect(profile / "History") as db:
                db.executescript("""
                    CREATE TABLE urls(id INTEGER, url TEXT);
                    CREATE TABLE visits(url INTEGER, visit_time INTEGER);
                    INSERT INTO urls VALUES (1, 'https://portal.example/private'),
                                            (2, 'http://unrelated.example/');
                    INSERT INTO visits VALUES (1, 11644473601000000), (2, 11644473602000000);
                """)
            result = chrome(0, {"portal.example"}, base)
            self.assertEqual(result, {"visits": [(1.0, "https://portal.example")], "errors": []})

    def test_logs_exclude_url_paths_and_unrelated_activity(self):
        prefix = "2026-12-10 21:43:21 UTC "
        line = prefix + "portal browser launch failed: https://example.com/private"
        self.assertEqual(daemon_event(line), prefix + "portal browser launch failed")
        self.assertIsNone(daemon_event(prefix + "example.com resolved"))
        self.assertIsNone(launch_event('{"eventMessage":"another app"}'))
