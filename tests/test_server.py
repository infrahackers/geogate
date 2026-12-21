import contextlib
import datetime as dt
import http.client
import io
import ipaddress
import os
import socket
import tempfile
import threading
import unittest
from unittest import mock

from geogate import server
from geogate.geoip import DatabaseError
from geogate.server import Database, Refusals, Server, allowed, make_handler, parse_networks, visitor_address
from tests.mmdb import write_mmdb

NETWORKS = {"192.0.2.0/24": "NL", "198.51.100.0/24": "RU", "203.0.113.0/24": "CN", "2001:db8::/32": "RU"}


class PartsTest(unittest.TestCase):
    def test_visitor_address_is_the_last_one(self):
        cases = {
            "192.0.2.1": "192.0.2.1",
            "198.51.100.7, 192.0.2.1": "192.0.2.1",  # an earlier entry is the client's word, not Traefik's
            " 2001:db8::1 ": "2001:db8::1",
            "::ffff:192.0.2.9": "192.0.2.9",
            "192.0.2.1, nonsense": None,
            "": None,
            None: None,
        }
        for header, expected in cases.items():
            found = visitor_address(header)
            self.assertEqual(str(found) if found else None, expected, header)

    def test_rules(self):
        countries = frozenset({"RU", "CN"})
        self.assertFalse(allowed("block", countries, "RU"))
        self.assertTrue(allowed("block", countries, "NL"))
        self.assertTrue(allowed("allow", countries, "CN"))
        self.assertFalse(allowed("allow", countries, "NL"))
        for kind in ("block", "allow"):
            self.assertTrue(allowed(kind, countries, None), kind)  # unknown: let through

    def test_networks(self):
        self.assertEqual(parse_networks(""), [])
        found = parse_networks("192.0.2.1, 2001:db8::/32,")
        self.assertEqual([str(n) for n in found], ["192.0.2.1/32", "2001:db8::/32"])
        with self.assertRaises(ValueError):
            parse_networks("192.0.2.1, example.com")


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = os.path.join(self.tmp.name, "data")
        self.image = os.path.join(self.tmp.name, "image")
        os.makedirs(self.data)
        os.makedirs(self.image)
        self.builtin = os.path.join(self.image, "country.mmdb")
        self.logs = io.StringIO()
        self.enterContext(contextlib.redirect_stderr(self.logs))

    def builtin_of(self, month, networks=None):
        write_mmdb(self.builtin, networks or {"192.0.2.0/24": "NL"})
        with open(os.path.join(self.image, "month.txt"), "w") as f:
            f.write(month)

    def test_newest_database_is_used(self):
        self.builtin_of("2026-11")
        write_mmdb(os.path.join(self.data, "country-2026-12.mmdb"), {"192.0.2.0/24": "BE"})
        write_mmdb(os.path.join(self.data, "country-2026-10.mmdb"), {"192.0.2.0/24": "DE"})
        database = Database(self.data, self.builtin)
        self.assertEqual((database.month, database.country(ipaddress.ip_address("192.0.2.1"))), ("2026-12", "BE"))

    def test_a_damaged_database_is_skipped(self):
        self.builtin_of("2026-11")
        with open(os.path.join(self.data, "country-2026-12.mmdb"), "wb") as f:
            f.write(b"not a database")
        database = Database(self.data, self.builtin)
        self.assertEqual(database.month, "2026-11")
        self.assertIn("can't use", self.logs.getvalue())

    def test_without_a_database_everyone_gets_through(self):
        database = Database(None, self.builtin)
        self.assertIsNone(database.geo)
        self.assertIsNone(database.country(ipaddress.ip_address("198.51.100.1")))

    def test_refresh_downloads_a_new_month_once_and_removes_the_old(self):
        self.builtin_of("2026-11")
        old = os.path.join(self.data, "country-2026-10.mmdb")
        write_mmdb(old, {"192.0.2.0/24": "DE"})
        calls = []

        def fetch(path, month):
            calls.append(month)
            write_mmdb(path, {"192.0.2.0/24": "BE"})
            return month

        database = Database(self.data, self.builtin)
        december = dt.datetime(2026, 12, 3, tzinfo=dt.UTC)
        with mock.patch("geogate.geoip.fetch", fetch):
            database.refresh(december)
            database.refresh(december)
        self.assertEqual(calls, ["2026-12"])
        self.assertEqual((database.month, database.country(ipaddress.ip_address("192.0.2.1"))), ("2026-12", "BE"))
        self.assertFalse(os.path.exists(old))

    def test_a_failed_download_keeps_the_database_and_waits(self):
        self.builtin_of("2026-11")
        calls = []

        def fetch(path, month):
            calls.append(month)
            raise DatabaseError("no GeoIP database: 404")

        database = Database(self.data, self.builtin)
        with mock.patch("geogate.geoip.fetch", fetch):
            database.refresh(dt.datetime(2026, 12, 1, tzinfo=dt.UTC))
            database.refresh(dt.datetime(2026, 12, 1, 1, tzinfo=dt.UTC))  # within RETRY_SECONDS
        self.assertEqual((calls, database.month), (["2026-12"], "2026-11"))
        self.assertIn("still 2026-11", self.logs.getvalue())

    def test_interrupted_downloads_are_removed(self):
        self.builtin_of("2026-11")
        leftover = os.path.join(self.data, "download-abc123")
        with open(leftover, "wb") as f:
            f.write(b"half")
        Database(self.data, self.builtin)
        self.assertFalse(os.path.exists(leftover))

    def test_no_download_without_a_data_folder_or_when_current(self):
        self.builtin_of("2026-12")
        with mock.patch("geogate.geoip.fetch", side_effect=AssertionError("downloaded")):
            Database(None, self.builtin).refresh(dt.datetime(2027, 1, 5, tzinfo=dt.UTC))
            Database(self.data, self.builtin).refresh(dt.datetime(2026, 12, 20, tzinfo=dt.UTC))


class ServerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "country.mmdb")
        write_mmdb(path, NETWORKS)
        with open(os.path.join(tmp.name, "month.txt"), "w") as f:
            f.write("2026-12")
        self.logs = io.StringIO()
        self.enterContext(contextlib.redirect_stderr(self.logs))
        database = Database(None, path)
        always = parse_networks("198.51.100.200, 2001:db8:1::/48")
        self.refusals = Refusals()
        self.server = Server(
            ("127.0.0.1", 0), make_handler(database, always, self.refusals, "1.2.3"), max_connections=4
        )
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, path, address=None, method="GET", headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            headers = dict(headers or {})
            if address:
                headers["X-Forwarded-For"] = address
            connection.request(method, path, headers=headers)
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()  # the server allows 4 at a time here

    def test_block(self):
        self.assertEqual(self.ask("/block/RU,CN", "198.51.100.1")[0], 403)
        self.assertEqual(self.ask("/block/RU,CN", "203.0.113.5")[0], 403)
        self.assertEqual(self.ask("/block/RU,CN", "2001:db8::5")[0], 403)
        self.assertEqual(self.ask("/block/RU,CN", "192.0.2.1")[0], 204)
        self.assertEqual(self.ask("/block/RU,CN", "10.0.0.1")[0], 204)  # not in the database

    def test_allow(self):
        self.assertEqual(self.ask("/allow/NL", "192.0.2.1")[0], 204)
        self.assertEqual(self.ask("/allow/NL", "198.51.100.1")[0], 403)
        self.assertEqual(self.ask("/allow/NL", "127.0.0.1")[0], 204)  # not in the database

    def test_empty_refusal_and_log(self):
        for _ in range(3):
            status, body = self.ask("/block/RU", "198.51.100.1", headers={"X-Forwarded-Host": "shop.example<x>"})
        self.ask("/block/RU,CN", "203.0.113.1")
        self.assertEqual(status, 403)
        self.assertEqual(body, "")
        self.assertEqual(self.logs.getvalue().count("refused"), 0)  # counted, not logged one by one
        self.refusals.report()
        self.assertIn("refused CN -: 1\nrefused RU shop.examplex: 3\n", self.logs.getvalue())
        self.assertNotIn("198.51.100.1", self.logs.getvalue())
        self.refusals.report()
        self.assertEqual(self.logs.getvalue().count("refused"), 2)  # nothing new

    def test_only_the_last_forwarded_address_counts(self):
        self.assertEqual(self.ask("/block/RU", "192.0.2.1, 198.51.100.1")[0], 403)
        self.assertEqual(self.ask("/block/RU", "198.51.100.1, 192.0.2.1")[0], 204)

    def raw(self, data, timeout=5):
        """What the server answers to these bytes, until it closes the connection or goes quiet."""
        with socket.create_connection(self.server.server_address, timeout=timeout) as connection:
            connection.sendall(data)
            answer = b""
            try:
                while chunk := connection.recv(65536):
                    answer += chunk
            except TimeoutError:
                pass
        return answer.decode()

    def test_no_server_header(self):
        refused = self.raw(b"GET /block/RU HTTP/1.1\r\nX-Forwarded-For: 198.51.100.1\r\nConnection: close\r\n\r\n")
        self.assertIn("HTTP/1.1 403", refused)
        bad = self.raw(b"NONSENSE\r\n\r\n")
        self.assertIn(" 400 ", bad)
        for answer in (refused, bad):
            self.assertNotIn("server:", answer.lower())
            self.assertNotIn("python", answer.lower())

    def test_the_last_header_line_counts(self):
        answer = self.raw(
            b"GET /block/RU HTTP/1.1\r\nX-Forwarded-For: 198.51.100.1\r\n"
            b"X-Forwarded-For: 192.0.2.1\r\nConnection: close\r\n\r\n"
        )
        self.assertTrue(answer.startswith("HTTP/1.1 204"), answer)

    def test_a_body_is_not_taken_for_a_request(self):
        smuggled = b"GET /block/RU HTTP/1.1\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n"
        answer = self.raw(
            b"POST /block/RU HTTP/1.1\r\nX-Forwarded-For: 198.51.100.1\r\nContent-Length: "
            + str(len(smuggled)).encode()
            + b"\r\n\r\n"
            + smuggled
        )
        self.assertEqual(answer.count("HTTP/1.1 "), 1, answer)
        self.assertIn("HTTP/1.1 403", answer)
        self.assertIn("Connection: close", answer)

    def test_http_10_keep_alive_is_answered(self):
        answer = self.raw(
            b"GET /block/RU HTTP/1.0\r\nConnection: keep-alive\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n", timeout=0.5
        )
        self.assertIn("Connection: keep-alive", answer)

    def test_busy(self):
        held = [socket.create_connection(self.server.server_address) for _ in range(4)]
        for connection in held:
            self.addCleanup(connection.close)
        # Nothing sent: the 503 comes at once, and a request it didn't read would make the close a reset.
        answer = self.raw(b"")
        self.assertTrue(answer.startswith("HTTP/1.1 503"), answer)
        for connection in held:
            connection.close()

    def test_always_allowed_addresses(self):
        self.assertEqual(self.ask("/block/RU", "198.51.100.200")[0], 204)
        self.assertEqual(self.ask("/block/RU", "2001:db8:1::9")[0], 204)
        self.assertEqual(self.ask("/block/RU", "2001:db8:2::9")[0], 403)

    def test_without_an_address_everyone_gets_through(self):
        self.assertEqual(self.ask("/block/RU")[0], 204)
        self.assertEqual(self.ask("/block/RU", "not an address")[0], 204)

    def test_every_method_and_a_query(self):
        for method in ("HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            self.assertEqual(self.ask("/block/RU", "198.51.100.1", method)[0], 403, method)
        self.assertEqual(self.ask("/block/RU?x=1", "198.51.100.1")[0], 403)

    def test_bad_rules(self):
        for path in ("/", "/block/", "/block/ru", "/block/RU,", "/block/RUS", "/deny/RU", "/block/RU/x"):
            self.assertEqual(self.ask(path, "198.51.100.1")[0], 500, path)

    def test_health(self):
        self.assertEqual(self.ask("/healthz"), (200, "ok 2026-12 1.2.3\n"))


class MainTest(unittest.TestCase):
    def test_bad_allow_addresses_stop_the_start(self):
        with mock.patch.dict(os.environ, {"ALLOW_ADDRESSES": "example.com"}), self.assertRaises(SystemExit) as e:
            server.main()
        self.assertIn("ALLOW_ADDRESSES", str(e.exception))


if __name__ == "__main__":
    unittest.main()
