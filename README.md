# geogate

A ForwardAuth service for Traefik that refuses visitors by the country of their address. Made for our own app
servers, where a route gets it with `blocked_countries` or `allowed_countries` in the Ansible repository; the server
runs it as the project `geogate`.

Python standard library only. The country database is DB-IP's free
[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) (CC BY 4.0, "IP Geolocation by DB-IP");
the reader is the one from `infrahackers/magpie`.

## How it works

Traefik's `forwardAuth` asks geogate for every request of the route, at an address that holds the rule:

| Request | Answer |
| --- | --- |
| `GET /block/RU,CN` | `403` for a visitor from one of these countries, `204` for the rest |
| `GET /allow/NL,BE` | `204` only for a visitor from these countries, `403` for the rest |
| `GET /healthz` | `200` with the month of the database in use and the version |

Traefik passes a `204` on to the app, and an empty `403` on to the visitor: no text and no `Server` header. Any
other path gives a `500`, so a mistake in the configuration shows at once.

- **The visitor's address** is the last entry of `X-Forwarded-For` (over all its lines), which Traefik sets from the
  connection itself. Set `trustForwardHeader: false` on the middleware, so a visitor's own `X-Forwarded-For` doesn't
  reach geogate. That address is the visitor's only while Traefik takes connections straight from the internet:
  behind a CDN or load balancer, geogate would judge the proxy's country.
- **No `forwardBody`:** Traefik must send no request body. geogate doesn't read one, so it closes such a connection;
  a body it read as the next request could answer for another visitor.
- **Let through:** an address the database doesn't know (private networks, new ranges), every visitor while there's no
  database, a request without an address, and the addresses and networks in `ALLOW_ADDRESSES`. geogate keeps out the
  bulk of a country's traffic; VPNs get past it, and it guards nothing.
- **The log** has a line per minute for every country and host with refusals, with their number, not the
  addresses. Requests that get through aren't logged.
- **The database:** the image has the one of the month it was built. With a writable `DATA_DIR`, geogate downloads the
  new month's there (DB-IP publishes it on the first of the month), checks it, switches to it without a restart and
  removes the old one. A failed download is tried again after six hours; meanwhile the last database stays in use.
  A download may be 16 MB, 64 MB unpacked, and take 5 minutes.
- **Load:** up to 200 connections at a time, each in a thread of its own; more get `503` at once. A connection that
  stays silent for 30 seconds is closed. On a route, put Traefik's per-address limits before geogate, so a flood is
  stopped before it reaches geogate.

Settings, in the environment:

| Variable | Default | |
| --- | --- | --- |
| `PORT` | `8080` | |
| `DATA_DIR` | `/data` | where the monthly databases go; not writable or empty: no downloads |
| `BUILTIN_DB` | `/app/geoip/country.mmdb` | the database in the image |
| `ALLOW_ADDRESSES` | | comma-separated addresses and networks that are always let through |

A Traefik middleware, in the file provider:

```yaml
http:
  middlewares:
    shop-countries:
      forwardAuth:
        address: "http://127.0.0.1:16300/block/RU,CN"
        trustForwardHeader: false
        maxResponseBodySize: 4096
        authRequestHeaders:
          - X-Forwarded-For
          - X-Forwarded-Host
```

While geogate is down, the routes that use it give an error. Docker restarts the container when it stops, but not when
it hangs: the health check then only marks it unhealthy, and Traefik waits 30 seconds per request before its error.
Restart it by hand then.

## The country database

DB-IP's IP to Country Lite is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which asks for
credit to DB-IP: this README and the code give it, and the image has the database with `NOTICE` next to it
(`/app/geoip/NOTICE`). The refusal shows the visitor no data from it, only an empty `403`. The data comes as is: DB-IP
calls the Lite database less accurate than its paid one, so a visitor can now and then get the wrong country.

## Development

```sh
python3 -m unittest discover -s tests -t .      # the tests
ruff check .                                    # the linter (requirements-dev.txt)
ruff format .                                   # the layout; the CI checks it with --check
python3 -m geogate.geoip fetch <temp>/country.mmdb
DATA_DIR= BUILTIN_DB=<temp>/country.mmdb PORT=8080 python3 -m geogate.server
curl -i -H "X-Forwarded-For: 8.8.8.8" http://127.0.0.1:8080/block/US
```

`docker build --target test .` runs the tests in the image's own Python, `docker build --target lint .` ruff (check
and format). The CI does both: pull requests on GitHub's runner, main and releases on the organisation's own runners.

## Releases

A tag `vX.Y.Z` on a commit of `main` publishes `ghcr.io/infrahackers/geogate:X.Y.Z` (`.github/workflows/release.yml`),
after the linter and the tests. A tag elsewhere, or a version that exists already, fails: a published version is never
replaced. The server pins that version in its compose file, and Renovate there proposes a newer one. There's no
`latest`. A new month's database needs no release; it is downloaded on the server.

## License

The code is MIT, see [LICENSE](LICENSE). The country database in the image is DB-IP's, under CC BY 4.0 (see
"The country database" and `NOTICE`). Report a vulnerability privately, see [SECURITY.md](SECURITY.md).
