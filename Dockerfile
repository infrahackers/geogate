FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY geogate /app/geogate

# The tests, in the image's own Python: docker build --target test .
FROM base AS test
COPY tests /app/tests
USER 65534:65534
RUN python3 -m unittest discover -s tests -t .

# ruff, in the image's own Python too, so a runner needs nothing but Docker: docker build --target lint .
FROM base AS lint
COPY requirements-dev.txt pyproject.toml /app/
RUN pip install --no-cache-dir --quiet --require-hashes -r requirements-dev.txt
COPY tests /app/tests
USER 65534:65534
RUN ruff check --no-cache . && ruff format --no-cache --check .

# DB-IP's free country database (CC BY 4.0), downloaded and checked, so a new container works before it downloads
# a newer one: this month's, or the month before's while this month's isn't out yet. month.txt gets the month it
# is of. A new GEOIP_FRESH (the release sets the run's id) makes Docker download again instead of using its cache.
FROM base AS geoip
ARG GEOIP_FRESH=
RUN mkdir /app/geoip && python3 -m geogate.geoip fetch /app/geoip/country.mmdb > /app/geoip/month.txt

FROM base
COPY --from=geoip /app/geoip /app/geoip
COPY NOTICE /app/geoip/NOTICE
ARG APP_VERSION=dev
RUN echo "$APP_VERSION" > /app/version.txt
# Any user: the compose file sets the project's.
USER 65534:65534
EXPOSE 8080
# Docker only marks a hanging container unhealthy; it doesn't restart it.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python3", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT', '8080'), timeout=4)"]
CMD ["python3", "-m", "geogate.server"]
