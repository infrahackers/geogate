"""geogate: a ForwardAuth service for Traefik that lets a request through or refuses it by the country of the
visitor's address.

Traefik asks for every request of a route that uses it, at a path that holds the rule of that route:

    GET /block/RU,CN     refuse visitors from these countries, let the rest through
    GET /allow/NL,BE     let only visitors from these countries through
    GET /healthz         200 with the month of the country database in use and the version

The answer is 204 (let through) or an empty 403 (refused, which Traefik passes on to the visitor). The visitor's
address is the last entry of X-Forwarded-For: Traefik's forwardAuth sets it from the connection's own address.

An address that isn't in the database (private networks, new ranges), a missing or broken database, and a
request without an address are let through: geogate keeps out the bulk of a country's traffic, it doesn't guard
anything. Addresses in ALLOW_ADDRESSES are always let through, such as an uptime monitor abroad.

The country database is DB-IP's free "IP to Country Lite" (https://db-ip.com, CC BY 4.0). The image has the one
of the month it was built; with a writable DATA_DIR, geogate downloads each new month's itself and switches to it
without a restart. Settings (environment): PORT (8080), DATA_DIR (/data), BUILTIN_DB
(/app/geoip/country.mmdb), ALLOW_ADDRESSES (comma-separated addresses or networks).
"""

import datetime as dt
import glob
import ipaddress
import os
import re
import socket
import sys
import threading
import time
from collections import Counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from geogate import geoip
from geogate.geoip import DatabaseError, GeoIP

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

RULE_RE = re.compile(r"/(block|allow)/([A-Z]{2}(?:,[A-Z]{2}){0,249})")
DATA_FILE_RE = re.compile(r"country-(\d{4}-\d{2})\.mmdb")
MONTH_RE = re.compile(r"\d{4}-\d{2}")
# How often a missing month's database is tried again, and how often geogate looks whether one is due.
RETRY_SECONDS = 6 * 3600
CHECK_SECONDS = 3600
# Refusals are logged as a count per country and host this often, not one line each.
REPORT_SECONDS = 60
# Connections served at a time; more get 503 at once, instead of a thread each until the container can't start
# more (pids_limit in the compose file). Traefik opens a connection per request it asks at the same time.
MAX_CONNECTIONS = 200
# Seconds a connection may stay silent: Traefik asks at once, so a silent one only holds a thread.
TIMEOUT = 30


def say(message: str) -> None:
    """A log line in one write: print() writes the newline separately, and with unbuffered output (as in the
    image) lines from the server's threads would run together."""
    sys.stderr.write(message + "\n")
    sys.stderr.flush()


def parse_networks(text: str) -> list[Network]:
    """The networks of a comma-separated list of addresses and networks; ValueError for one that isn't."""
    return [ipaddress.ip_network(part.strip(), strict=False) for part in text.split(",") if part.strip()]


def visitor_address(forwarded_for: str | None) -> Address | None:
    """The last address in X-Forwarded-For, the one Traefik adds itself; None when there's none."""
    if not forwarded_for:
        return None
    try:
        address = ipaddress.ip_address(forwarded_for.rsplit(",", 1)[-1].strip())
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def allowed(kind: str, countries: frozenset[str], country: str | None) -> bool:
    """Whether a visitor from `country` (None: unknown) gets through a rule."""
    if country is None:
        return True
    return country not in countries if kind == "block" else country in countries


class Refusals:
    """Counts refusals per country and host, for one log line each per REPORT_SECONDS: a flood from a refused
    country would otherwise fill the log, and push the lines that matter out of it."""

    def __init__(self) -> None:
        self.counts: Counter[tuple[str, str]] = Counter()
        self.lock = threading.Lock()

    def add(self, country: str, host: str) -> None:
        with self.lock:
            self.counts[country, host] += 1

    def report(self) -> None:
        with self.lock:
            counts, self.counts = self.counts, Counter()
        for (country, host), count in sorted(counts.items()):
            say(f"refused {country} {host or '-'}: {count}")

    def keep_reporting(self) -> None:
        while True:
            time.sleep(REPORT_SECONDS)
            self.report()


class Database:
    """The country database in use: the newest month of the one in the image and those downloaded to the data
    folder. refresh() downloads the current month's when it isn't in use yet; lookups go on meanwhile. Only the
    thread of keep_current() calls it."""

    def __init__(self, data_dir: str | None, builtin: str) -> None:
        self.data_dir = data_dir
        self.builtin = builtin
        self.geo: GeoIP | None = None
        self.month: str | None = None
        self.last_try = 0.0
        self.remove_leftovers()
        self.load()

    def remove_leftovers(self) -> None:
        """Remove downloads that a kill interrupted."""
        if self.data_dir:
            for path in glob.glob(os.path.join(self.data_dir, geoip.TEMP_PREFIX + "*")):
                try:
                    os.remove(path)
                except OSError as e:
                    say(f"can't remove {path}: {e}")

    def candidates(self) -> list[tuple[str, str]]:
        """(month, path) of every database there is, newest first."""
        found = []
        if self.data_dir:
            for path in glob.glob(os.path.join(self.data_dir, "country-*.mmdb")):
                match = DATA_FILE_RE.fullmatch(os.path.basename(path))
                if match:
                    found.append((match.group(1), path))
        if os.path.exists(self.builtin):
            try:
                with open(os.path.join(os.path.dirname(self.builtin), "month.txt")) as f:
                    month = f.read().strip()
            except OSError:
                month = ""
            found.append((month if MONTH_RE.fullmatch(month) else "0000-00", self.builtin))
        return sorted(found, reverse=True)

    def load(self) -> None:
        for month, path in self.candidates():
            try:
                self.geo, self.month = GeoIP(path), month
            except (OSError, DatabaseError) as e:
                say(f"can't use {path}: {e}")
                continue
            say(f"country database of {month}: {path}")
            return
        say("no country database: every visitor is let through")

    def country(self, address: Address) -> str | None:
        geo = self.geo
        return geo.country(address) if geo else None

    def refresh(self, now: dt.datetime | None = None) -> None:
        """Download this month's database to the data folder, unless it's in use already or was tried less than
        RETRY_SECONDS ago, then use it and remove the older ones there."""
        if not self.data_dir:
            return
        now = now or dt.datetime.now(dt.UTC)
        month = now.strftime("%Y-%m")
        if self.month is not None and self.month >= month:
            return
        if self.last_try and time.monotonic() - self.last_try < RETRY_SECONDS:
            return
        self.last_try = time.monotonic()
        path = os.path.join(self.data_dir, f"country-{month}.mmdb")
        try:
            geoip.fetch(path, month)
            self.geo, self.month = GeoIP(path), month
        except (OSError, DatabaseError) as e:
            say(f"no country database of {month} yet, still {self.month}: {e}")
            return
        say(f"country database of {month}: {path}")
        for old in glob.glob(os.path.join(self.data_dir, "country-*.mmdb")):
            if old != path:
                try:
                    os.remove(old)
                except OSError as e:
                    say(f"can't remove {old}: {e}")

    def keep_current(self) -> None:
        while True:
            try:
                self.refresh()
            except Exception as e:  # the thread must go on, and lookups too
                say(f"refreshing the country database failed: {e!r}")
            time.sleep(CHECK_SECONDS)


def make_handler(
    database: Database, always: list[Network], refusals: Refusals, version: str = "dev"
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        # Keep-alive: Traefik reuses its connections instead of opening one, and a thread, per request.
        protocol_version = "HTTP/1.1"
        # TCP_NODELAY: on a kept-alive connection the body, written after the headers, would otherwise wait for
        # the client's delayed acknowledgement, 40 ms on Linux.
        disable_nagle_algorithm = True
        timeout = TIMEOUT

        def send_response(self, code: int, message: str | None = None) -> None:
            # As BaseHTTPRequestHandler's, without the Server header: Traefik passes a refusal's headers on to the
            # visitor, who has no need to know what refused them. Also for its own errors, such as a bad request.
            self.send_response_only(code, message)
            self.send_header("Date", self.date_time_string())

        def reply(self, status: HTTPStatus, body: str = "") -> None:
            data = body.encode()
            self.send_response(status)
            if self.close_connection:
                self.send_header("Connection", "close")
            elif self.request_version == "HTTP/1.0":  # it asked to keep the connection; say that we do
                self.send_header("Connection", "keep-alive")
            self.send_header("Cache-Control", "no-store")
            if data:
                self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if data and self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self) -> None:
            # Traefik sends no body (unless forwardBody is set, which it mustn't be). One that isn't read would be
            # taken for the next request on this connection, and its answer for that of the next visitor.
            if "Content-Length" in self.headers or "Transfer-Encoding" in self.headers:
                self.close_connection = True
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                return self.reply(HTTPStatus.OK, f"ok {database.month or 'no database'} {version}\n")
            rule = RULE_RE.fullmatch(path)
            if not rule:
                # A mistake in Traefik's configuration: refuse, so it shows up at once.
                say(f"no rule in {path[:100]!r}")
                return self.reply(HTTPStatus.INTERNAL_SERVER_ERROR, "geogate: no rule in the address\n")
            # Every line of the header: Traefik sets one, but a proxy in front could add another.
            address = visitor_address(", ".join(self.headers.get_all("X-Forwarded-For", [])))
            if address is None or any(address in network for network in always):
                return self.reply(HTTPStatus.NO_CONTENT)
            country = database.country(address)
            if allowed(rule.group(1), frozenset(rule.group(2).split(",")), country):
                return self.reply(HTTPStatus.NO_CONTENT)
            # No address in the log: the country and the site are enough to see what's refused.
            refusals.add(country, re.sub(r"[^A-Za-z0-9.:-]", "", self.headers.get("X-Forwarded-Host", ""))[:100])
            # Empty: the visitor learns only that they're refused, not why or by what.
            return self.reply(HTTPStatus.FORBIDDEN)

        # Traefik asks with GET unless preserveRequestMethod is set; the answer is the same for every method.
        do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_GET

        def log_message(self, fmt: str, *args: object) -> None:
            pass  # every request would be Traefik's own address; refusals are counted above

    return Handler


class Server(ThreadingHTTPServer):
    # Python's default of 5 waiting connections drops new ones in a burst, and the client only tries again after
    # a second.
    request_queue_size = 128
    BUSY = (
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Length: 5\r\nRetry-After: 5\r\nConnection: close\r\n\r\nBusy\n"
    )

    def __init__(
        self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], max_connections: int = MAX_CONNECTIONS
    ) -> None:
        super().__init__(address, handler)
        self.slots = threading.BoundedSemaphore(max_connections)

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        """Serve the connection in a thread of its own, or answer 503 when all slots are taken."""
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)  # the answer fits in the socket's buffer; don't wait for the client
                request.sendall(self.BUSY)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main() -> None:
    try:
        always = parse_networks(os.environ.get("ALLOW_ADDRESSES", ""))
    except ValueError as e:
        raise SystemExit(f"ALLOW_ADDRESSES: {e}") from e
    data_dir = os.environ.get("DATA_DIR", "/data") or None
    if data_dir and not os.access(data_dir, os.W_OK):
        say(f"{data_dir} isn't writable: no new country databases")
        data_dir = None
    try:
        with open("/app/version.txt") as f:
            version = f.read().strip() or "dev"
    except OSError:
        version = "dev"
    database = Database(data_dir, os.environ.get("BUILTIN_DB", "/app/geoip/country.mmdb"))
    refusals = Refusals()
    threading.Thread(target=database.keep_current, daemon=True).start()
    threading.Thread(target=refusals.keep_reporting, daemon=True).start()
    server = Server(("", int(os.environ.get("PORT", "8080"))), make_handler(database, always, refusals, version))
    say(f"geogate {version} listening on port {server.server_address[1]}")
    server.serve_forever()


if __name__ == "__main__":
    main()
