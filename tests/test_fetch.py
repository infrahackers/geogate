import contextlib
import datetime as dt
import gzip
import io
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest import mock

from geogate import geoip
from geogate.geoip import DatabaseError, HttpsOnly
from tests.mmdb import write_mmdb

# The addresses geoip.check() expects, so a download passes the check.
GOOD = {"8.8.8.0/24": "US", "193.0.6.0/24": "NL", "2001:67c:2e8::/48": "NL"}


class FetchTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.path = os.path.join(self.dir, "country.mmdb")
        write_mmdb(os.path.join(self.dir, "good.mmdb"), GOOD)
        with open(os.path.join(self.dir, "good.mmdb"), "rb") as f:
            self.good = gzip.compress(f.read())
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def serve(self, files):
        """open_url that answers with files[month] (bytes) or a 404, and records the months asked."""
        self.asked = []

        def open_url(request, timeout):
            month = request.full_url.rsplit("lite-", 1)[1].split(".")[0]
            self.asked.append(month)
            if month not in files:
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
            return io.BytesIO(files[month])

        return mock.patch.object(geoip, "open_url", open_url)

    def leftovers(self):
        return [name for name in os.listdir(self.dir) if name.startswith(geoip.TEMP_PREFIX)]

    def test_a_month(self):
        with self.serve({"2026-12": self.good}):
            self.assertEqual(geoip.fetch(self.path, "2026-12"), "2026-12")
        self.assertEqual(geoip.GeoIP(self.path).country("193.0.6.139"), "NL")

    def test_the_month_before_when_this_one_isnt_out(self):
        today = dt.datetime.now(dt.UTC).date()
        before = (today.replace(day=1) - dt.timedelta(days=1)).strftime("%Y-%m")
        with self.serve({before: self.good}):
            self.assertEqual(geoip.fetch(self.path), before)
        self.assertEqual(self.asked, [today.strftime("%Y-%m"), before])

    def test_bad_downloads_leave_nothing(self):
        write_mmdb(os.path.join(self.dir, "wrong.mmdb"), {"8.8.8.0/24": "NL"})
        with open(os.path.join(self.dir, "wrong.mmdb"), "rb") as f:
            wrong = gzip.compress(f.read())
        cases = {
            "not gzip": b"not gzip at all",
            "cut off": self.good[: len(self.good) // 2],
            "broken": self.good[:20] + b"\xff" * 40 + self.good[60:],
            "fails the check": wrong,
        }
        for name, data in cases.items():
            with self.serve({"2026-12": data}), self.assertRaises(DatabaseError, msg=name):
                geoip.fetch(self.path, "2026-12")
            self.assertFalse(os.path.exists(self.path), name)
            self.assertEqual(self.leftovers(), [], name)

    def test_size_limits(self):
        bomb = gzip.compress(bytes(2 * 1024 * 1024))
        with (
            mock.patch.object(geoip, "MAX_DATABASE", 1024 * 1024),
            self.serve({"2026-12": bomb}),
            self.assertRaisesRegex(DatabaseError, "larger than expected unpacked"),
        ):
            geoip.fetch(self.path, "2026-12")
        with (
            mock.patch.object(geoip, "MAX_DOWNLOAD", 10),
            self.serve({"2026-12": self.good}),
            self.assertRaisesRegex(DatabaseError, "larger than expected"),
        ):
            geoip.fetch(self.path, "2026-12")
        self.assertEqual(self.leftovers(), [])

    def test_time_limit(self):
        with (
            mock.patch.object(geoip, "DOWNLOAD_SECONDS", -1),
            self.serve({"2026-12": self.good}),
            self.assertRaisesRegex(DatabaseError, "took more than"),
        ):
            geoip.fetch(self.path, "2026-12")

    def test_redirects_only_to_https(self):
        handler = HttpsOnly()
        request = urllib.request.Request("https://download.db-ip.com/x")
        with self.assertRaises(DatabaseError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://example.com/x")
        self.assertIsNotNone(handler.redirect_request(request, None, 302, "Found", {}, "https://example.com/x"))


if __name__ == "__main__":
    unittest.main()
