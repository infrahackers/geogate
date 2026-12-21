import os
import tempfile
import time
import unittest

from geogate.geoip import DatabaseError, GeoIP
from tests.mmdb import mmdb_value, write_mmdb


class GeoIPTest(unittest.TestCase):
    NETWORKS = {"192.0.2.0/24": "NL", "198.51.100.128/25": "US", "2001:db8::/32": "DE", "203.0.113.7/32": "JP"}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_lookups(self):
        for record_size in (24, 28, 32):
            path = os.path.join(self.tmp.name, f"{record_size}.mmdb")
            write_mmdb(path, self.NETWORKS, record_size)
            geo = GeoIP(path)
            found = {
                address: geo.country(address)
                for address in (
                    "192.0.2.1",
                    "192.0.2.255",
                    "198.51.100.200",
                    "198.51.100.1",
                    "2001:db8:1::5",
                    "2001:db9::1",
                    "203.0.113.7",
                    "203.0.113.8",
                    "::ffff:192.0.2.9",
                    "127.0.0.1",
                    "not an address",
                    "",
                )
            }
            self.assertEqual(
                found,
                {
                    "192.0.2.1": "NL",
                    "192.0.2.255": "NL",
                    "198.51.100.200": "US",
                    "198.51.100.1": None,
                    "2001:db8:1::5": "DE",
                    "2001:db9::1": None,
                    "203.0.113.7": "JP",
                    "203.0.113.8": None,
                    "::ffff:192.0.2.9": "NL",
                    "127.0.0.1": None,
                    "not an address": None,
                    "": None,
                },
                record_size,
            )

    def test_ipv4_database(self):
        path = os.path.join(self.tmp.name, "v4.mmdb")
        write_mmdb(path, {"192.0.2.0/24": "NL"}, ip_version=4)
        geo = GeoIP(path)
        self.assertEqual((geo.country("192.0.2.3"), geo.country("2001:db8::1")), ("NL", None))

    def test_damaged_files(self):
        path = os.path.join(self.tmp.name, "x.mmdb")
        for contents in (b"", b"not a database", b"\xab\xcd\xefMaxMind.com\xe0"):
            with open(path, "wb") as f:
                f.write(contents)
            with self.assertRaises(DatabaseError, msg=contents):
                GeoIP(path)
        write_mmdb(path, self.NETWORKS)
        with open(path, "rb") as f:
            data = bytearray(f.read())
        start, end = data.index(bytes(16)) + 16, data.rindex(b"\xab\xcd\xefMaxMind.com")
        data[start:end] = b"\xff" * (end - start)  # values that make no sense
        with open(path, "wb") as f:
            f.write(data)
        geo = GeoIP(path)
        for address in ("192.0.2.1", "198.51.100.200", "2001:db8::1"):
            self.assertIsNone(geo.country(address))

    def test_nested_pointers_take_little_time(self):
        """250 pointers to 250 pointers to 250 pointers to a string: 15 million values, unless the lookup
        stops early."""

        def array(target):
            pointer = bytes([1 << 5 | target >> 8, target & 0xFF])
            return bytes([29, 11 - 7, 250 - 29]) + pointer * 250

        data = b"\x41x"  # the string "x" at 0
        for _ in range(3):
            target = len(data) - (503 if len(data) > 2 else 2)
            data += array(target)
        tree = (17 + len(data) - 503).to_bytes(3) * 2  # one node; both halves point to the last array
        metadata = {"node_count": 1, "record_size": 24, "ip_version": 4, "database_type": "test"}
        path = os.path.join(self.tmp.name, "nested.mmdb")
        with open(path, "wb") as f:
            f.write(tree + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + mmdb_value(metadata))
        geo = GeoIP(path)
        started = time.monotonic()
        self.assertIsNone(geo.country("192.0.2.1"))
        self.assertLess(time.monotonic() - started, 1)
