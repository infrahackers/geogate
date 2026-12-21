"""The country of an IP address, from a MaxMind DB file (.mmdb) such as DB-IP's free "IP to Country Lite"
(https://db-ip.com, CC BY 4.0). Standard library only: the file is memory-mapped, so forked processes share it.
The reader comes from infrahackers/magpie; the download here is streamed, with lower limits, and says its month.

    python3 -m geogate.geoip fetch <path> [<month>]    download that month's DB-IP database (default: this
                                                     month, else the one before), check it and print its month
    python3 -m geogate.geoip <path> <address>...      look up addresses
"""

import datetime as dt
import ipaddress
import mmap
import os
import re
import sys
import tempfile
import time
import urllib.request
import zlib
from typing import BinaryIO

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
URL = "https://download.db-ip.com/free/dbip-country-lite-{month}.mmdb.gz"
# The largest download: DB-IP's compressed country database is about 4 MB.
MAX_DOWNLOAD = 16 * 1024 * 1024
USER_AGENT = "geogate (+https://github.com/infrahackers/geogate)"
COUNTRY_RE = re.compile(r"[A-Z]{2}")
# The most entries a map or array may have: a country's has a few dozen (its name in a few languages).
MAX_ITEMS = 1000
# The most values one lookup may decode, pointers included: a country's record needs fewer than 100.
MAX_DECODED = 10000
# The largest database to unpack: DB-IP's country database is about 8 MB.
MAX_DATABASE = 64 * 1024 * 1024
# How long a download may take in all, and may wait for the next part; and the size of a part.
DOWNLOAD_SECONDS = 300
READ_TIMEOUT = 30
CHUNK = 64 * 1024
# The prefix of the file a download goes to until it's checked, so one that a kill left behind can be found.
TEMP_PREFIX = "download-"
# Addresses whose country every database knows, to check a download.
CHECKS = {"8.8.8.8": "US", "193.0.6.139": "NL", "2001:67c:2e8::2": "NL"}  # Google DNS; RIPE NCC


class DatabaseError(Exception):
    pass


class GeoIP:
    """Looks up addresses in a MaxMind DB file: a binary search tree on the address bits, whose leaves point
    into a data section of typed values (https://maxmind.github.io/MaxMind-DB/). Every offset is checked, so
    a damaged file gives DatabaseError or no country, not a crash."""

    def __init__(self, path: str) -> None:
        with open(path, "rb") as f:
            try:
                self.data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError as e:  # an empty file
                raise DatabaseError(f"{path}: {e}") from e
        start = self.data.rfind(METADATA_MARKER)
        if start < 0:
            raise DatabaseError(f"{path} is not a MaxMind DB file")
        try:
            metadata, _ = self.decode(start + len(METADATA_MARKER), start + len(METADATA_MARKER))
            self.node_count = int(metadata["node_count"])
            self.record_size = int(metadata["record_size"])
            self.ip_version = int(metadata["ip_version"])
        except (KeyError, TypeError, ValueError, IndexError) as e:
            raise DatabaseError(f"{path} has no usable metadata: {e!r}") from e
        if self.record_size not in (24, 28, 32) or self.ip_version not in (4, 6):
            raise DatabaseError(f"{path}: record size {self.record_size}, IP version {self.ip_version}")
        self.node_bytes = self.record_size // 4
        self.tree_size = self.node_count * self.node_bytes
        if self.tree_size + 16 > start:
            raise DatabaseError(f"{path} is cut off")
        self.data_end = start
        self.cache: dict[int, str | None] = {}  # data offset -> country
        # IPv4 addresses are in an IPv6 tree as ::a.b.c.d: the node after 96 zero bits.
        self.ipv4_start = 0
        if self.ip_version == 6:
            for _ in range(96):
                if self.ipv4_start >= self.node_count:
                    break
                self.ipv4_start = self.record(self.ipv4_start, 0)

    def record(self, node: int, bit: int) -> int:
        b = self.data[node * self.node_bytes : (node + 1) * self.node_bytes]
        if self.record_size == 24:
            return int.from_bytes(b[3:6] if bit else b[0:3])
        if self.record_size == 28:
            if bit:
                return ((b[3] & 0x0F) << 24) | int.from_bytes(b[4:7])
            return ((b[3] & 0xF0) << 20) | int.from_bytes(b[0:3])
        return int.from_bytes(b[4:8] if bit else b[0:4])

    def country(self, address: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        """The ISO code of the address's country, or None if it isn't in the database (or isn't an address)."""
        if isinstance(address, str):
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                return None
        else:
            ip = address
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.version == 6 and self.ip_version == 4:
            return None
        node = self.ipv4_start if ip.version == 4 else 0
        bits = int(ip)
        for i in range(ip.max_prefixlen - 1, -1, -1):
            if node >= self.node_count:
                break
            node = self.record(node, (bits >> i) & 1)
        if node <= self.node_count:  # not found (== node_count), or the tree is too short
            return None
        offset = node - self.node_count + self.tree_size
        if offset not in self.cache:
            try:
                value, _ = self.decode(offset, self.tree_size + 16)
                code = value.get("country", {}).get("iso_code") if isinstance(value, dict) else None
            except (DatabaseError, AttributeError, IndexError, TypeError, ValueError):
                code = None
            self.cache[offset] = code if isinstance(code, str) and COUNTRY_RE.fullmatch(code) else None
        return self.cache[offset]

    def decode(self, offset: int, base: int, depth: int = 0, budget: list[int] | None = None) -> tuple[object, int]:
        """The value at `offset` and the offset after it; pointers are relative to `base`. `budget` holds the
        number of values that may still be decoded, so that pointers into nested arrays can't make a lookup
        take ages."""
        if budget is None:
            budget = [MAX_DECODED]
        budget[0] -= 1
        if depth > 32 or offset >= len(self.data) or budget[0] < 0:
            raise DatabaseError(f"bad value at {offset}")
        control = self.data[offset]
        offset += 1
        kind = control >> 5
        if kind == 1:  # pointer
            size = (control >> 3) & 3
            extra = self.data[offset : offset + size + 1]
            if size == 0:
                target = ((control & 7) << 8) | extra[0]
            elif size == 1:
                target = (((control & 7) << 16) | int.from_bytes(extra[:2])) + 2048
            elif size == 2:
                target = (((control & 7) << 24) | int.from_bytes(extra[:3])) + 526336
            else:
                target = int.from_bytes(extra[:4])
            value, _ = self.decode(base + target, base, depth + 1, budget)
            return value, offset + size + 1
        if kind == 0:  # extended
            kind = 7 + self.data[offset]
            offset += 1
        size = control & 0x1F
        if size >= 29:
            n = size - 28
            size = [0, 29, 285, 65821][n] + int.from_bytes(self.data[offset : offset + n])
            offset += n
        end = offset + size
        if kind == 2:  # UTF-8 string
            return self.data[offset:end].decode("utf-8", "replace"), end
        if kind in (5, 6, 9, 10):  # unsigned integers
            return int.from_bytes(self.data[offset:end]), end
        if kind == 8:  # int32
            return int.from_bytes(self.data[offset:end], signed=size == 4), end
        if kind in (3, 4, 15):  # double, bytes, float: not needed here
            return None, end
        if kind == 14:  # boolean: the size is the value
            return bool(size), offset
        if kind in (7, 11):  # map, array
            if size > MAX_ITEMS:
                raise DatabaseError(f"{size} items at {offset}")
            items = []
            for _ in range(size * (2 if kind == 7 else 1)):
                item, offset = self.decode(offset, base, depth + 1, budget)
                items.append(item)
            if kind == 11:
                return items, offset
            return dict(zip(items[::2], items[1::2], strict=True)), offset
        raise DatabaseError(f"unknown type {kind} at {offset - 1}")


def check(path: str) -> None:
    geo = GeoIP(path)
    for address, expected in CHECKS.items():
        if geo.country(address) != expected:
            raise DatabaseError(f"{path}: {address} is in {geo.country(address)}, not {expected}")


class HttpsOnly(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to another https:// address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise DatabaseError(f"redirected to {newurl[:100]!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


open_url = urllib.request.build_opener(HttpsOnly).open


def download(url: str, out: BinaryIO) -> None:
    """Unpack the gzip file at `url` into `out` as it arrives, within the size and time limits."""
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    # DB-IP refuses Python's own user agent.
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with open_url(request, timeout=READ_TIMEOUT) as response:
        unpack = zlib.decompressobj(wbits=31)  # gzip
        received = written = 0
        while chunk := response.read(CHUNK):
            received += len(chunk)
            if received > MAX_DOWNLOAD:
                raise DatabaseError("larger than expected")
            if time.monotonic() > deadline:
                raise DatabaseError(f"took more than {DOWNLOAD_SECONDS} seconds")
            # At most a part's size unpacked at a time, so a file that unpacks to much more is stopped in time.
            while chunk:
                part = unpack.decompress(chunk, CHUNK)
                written += len(part)
                if written > MAX_DATABASE:
                    raise DatabaseError("larger than expected unpacked")
                out.write(part)
                chunk = unpack.unconsumed_tail
        if not unpack.eof:
            raise DatabaseError("cut off")


def fetch(path: str, month: str | None = None) -> str:
    """Download DB-IP's country database of `month` (this month by default, else the month before: a month's
    file appears on its first days) to `path`, check it, and return the month it is of."""
    today = dt.datetime.now(dt.UTC).date()
    before = today.replace(day=1) - dt.timedelta(days=1)
    months = [month] if month else [today.strftime("%Y-%m"), before.strftime("%Y-%m")]
    folder = os.path.dirname(path) or "."
    os.makedirs(folder, exist_ok=True)
    errors = []
    for m in months:
        url = URL.format(month=m)
        try:
            fd, tmp = tempfile.mkstemp(dir=folder, prefix=TEMP_PREFIX)
            try:
                with os.fdopen(fd, "wb") as out:
                    download(url, out)
                check(tmp)
                os.chmod(tmp, 0o644)
                os.replace(tmp, path)
            except BaseException:
                os.unlink(tmp)
                raise
            sys.stderr.write(f"{url}: {os.path.getsize(path)} bytes in {path}\n")
            return m
        except (OSError, zlib.error, DatabaseError) as e:
            errors.append(f"{url}: {e}")
    raise DatabaseError("no GeoIP database: " + "; ".join(errors))


if __name__ == "__main__":
    if len(sys.argv) in (3, 4) and sys.argv[1] == "fetch":
        try:
            print(fetch(sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else None))
        except DatabaseError as e:
            raise SystemExit(str(e)) from e
    elif len(sys.argv) >= 3:
        geo = GeoIP(sys.argv[1])
        for address in sys.argv[2:]:
            print(address, geo.country(address))
    else:
        raise SystemExit(__doc__)
