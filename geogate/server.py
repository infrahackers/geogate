"""geogate: a ForwardAuth service for Traefik that lets a request through or refuses it by the country of the
visitor's address.

Traefik asks for every request of a route that uses it, at a path that holds the rule of that route:

    GET /block/RU,CN     refuse visitors from these countries, let the rest through
    GET /allow/NL,BE     let only visitors from these countries through
    GET /healthz         200 with the month of the country database in use

The answer is 204 (let through) or 403 (refused, with a short text that Traefik shows the visitor). The visitor's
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
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from geogate import geoip
from geogate.geoip import DatabaseError, GeoIP

RULE_RE = re.compile(r"/(block|allow)/([A-Z]{2}(?:,[A-Z]{2}){0,249})")
DATA_FILE_RE = re.compile(r"country-(\d{4}-\d{2})\.mmdb")
REFUSED = "Deze website is niet beschikbaar in jouw land.\nThis website is not available in your country.\n"
# How often a missing month's database is tried again, and how often geogate looks whether one is due.
RETRY_SECONDS = 6 * 3600
CHECK_SECONDS = 3600


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def parse_networks(text: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The networks of a comma-separated list of addresses and networks; ValueError for one that isn't."""
    return [ipaddress.ip_network(part.strip(), strict=False) for part in text.split(",") if part.strip()]


def visitor_address(forwarded_for: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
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


class Database:
    """The country database in use: the newest month of the one in the image and those downloaded to the data
    folder. refresh() downloads the current month's when it isn't in use yet; lookups go on meanwhile."""

    def __init__(self, data_dir: str | None, builtin: str) -> None:
        self.data_dir = data_dir
        self.builtin = builtin
        self.geo: GeoIP | None = None
        self.month: str | None = None
        self.last_try = 0.0
        self.lock = threading.Lock()  # one refresh at a time
        self.load()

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
            found.append((month if re.fullmatch(r"\d{4}-\d{2}", month) else "0000-00", self.builtin))
        return sorted(found, reverse=True)

    def load(self) -> None:
        for month, path in self.candidates():
            try:
                self.geo, self.month = GeoIP(path), month
            except (OSError, DatabaseError) as e:
                log(f"can't use {path}: {e}")
                continue
            log(f"country database of {month}: {path}")
            return
        log("no country database: every visitor is let through")

    def country(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        geo = self.geo
        return geo.country(str(address)) if geo else None

    def refresh(self, now: dt.datetime | None = None) -> None:
        """Download this month's database to the data folder, unless it's in use already or was tried less than
        RETRY_SECONDS ago, then use it and remove the older ones there."""
        if not self.data_dir:
            return
        now = now or dt.datetime.now(dt.UTC)
        month = now.strftime("%Y-%m")
        with self.lock:
            if self.month is not None and self.month >= month:
                return
            if self.last_try and time.monotonic() - self.last_try < RETRY_SECONDS:
                return
            self.last_try = time.monotonic()
            path = os.path.join(self.data_dir, f"country-{month}.mmdb")
            try:
                geoip.fetch(path, month)
                self.geo, self.month = GeoIP(path), month
            except (SystemExit, OSError, DatabaseError) as e:  # fetch() ends with SystemExit when no download works
                log(f"no country database of {month} yet, still {self.month}: {e}")
                return
            log(f"country database of {month}: {path}")
            for old in glob.glob(os.path.join(self.data_dir, "country-*.mmdb")):
                if old != path:
                    try:
                        os.remove(old)
                    except OSError as e:
                        log(f"can't remove {old}: {e}")

    def keep_current(self) -> None:
        while True:
            try:
                self.refresh()
            except Exception as e:  # noqa: BLE001 - the thread must go on, and lookups too
                log(f"refreshing the country database failed: {e!r}")
            time.sleep(CHECK_SECONDS)


def make_handler(database: Database, always: list) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "geogate"
        sys_version = ""

        def reply(self, status: int, body: str = "") -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Cache-Control", "no-store")
            if data:
                self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if data and self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                return self.reply(200, f"ok {database.month or 'no database'}\n")
            rule = RULE_RE.fullmatch(path)
            if not rule:
                # A mistake in Traefik's configuration: refuse, so it shows up at once.
                log(f"no rule in {path[:100]!r}")
                return self.reply(500, "geogate: no rule in the address\n")
            address = visitor_address(self.headers.get("X-Forwarded-For"))
            if address is None or any(address in network for network in always):
                return self.reply(204)
            country = database.country(address)
            if allowed(rule.group(1), frozenset(rule.group(2).split(",")), country):
                return self.reply(204)
            # No address in the log: the country and the site are enough to see what's refused.
            host = re.sub(r"[^A-Za-z0-9.:-]", "", self.headers.get("X-Forwarded-Host", ""))[:100]
            log(f"refused {country} {host}")
            return self.reply(403, REFUSED)

        # Traefik asks with GET unless preserveRequestMethod is set; the answer is the same for every method.
        do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_GET

        def log_message(self, format: str, *args) -> None:  # noqa: A002 - http.server's name
            pass  # every request would be Traefik's own address; refusals are logged above

    return Handler


def main() -> None:
    try:
        always = parse_networks(os.environ.get("ALLOW_ADDRESSES", ""))
    except ValueError as e:
        raise SystemExit(f"ALLOW_ADDRESSES: {e}") from e
    data_dir = os.environ.get("DATA_DIR", "/data") or None
    if data_dir and not os.access(data_dir, os.W_OK):
        log(f"{data_dir} isn't writable: no new country databases")
        data_dir = None
    database = Database(data_dir, os.environ.get("BUILTIN_DB", "/app/geoip/country.mmdb"))
    threading.Thread(target=database.keep_current, daemon=True).start()
    server = ThreadingHTTPServer(("", int(os.environ.get("PORT", "8080"))), make_handler(database, always))
    server.daemon_threads = True
    log(f"geogate listening on port {server.server_address[1]}")
    server.serve_forever()


if __name__ == "__main__":
    main()
