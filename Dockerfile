FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY geogate /app/geogate

# The tests, in the image's own Python: docker build --target test .
FROM base AS test
COPY tests /app/tests
USER 65534:65534
RUN python3 -m unittest discover -s tests -t .

# DB-IP's free country database (CC BY 4.0) of the month of the build, downloaded and checked, so a new container
# works before it downloads a newer one. GEOIP_MONTH (YYYY-MM) picks the month and makes Docker download again
# instead of using its cache.
FROM base AS geoip
ARG GEOIP_MONTH=
RUN python3 -m geogate.geoip fetch /app/geoip/country.mmdb $GEOIP_MONTH \
 && python3 -c 'import datetime, sys; print(sys.argv[1] or datetime.datetime.now(datetime.UTC).strftime("%Y-%m"))' \
    "$GEOIP_MONTH" > /app/geoip/month.txt

FROM base
COPY --from=geoip /app/geoip /app/geoip
ARG APP_VERSION=dev
RUN echo "$APP_VERSION" > /app/version.txt
# Any user: the compose file sets the project's.
USER 65534:65534
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"]
CMD ["python3", "-m", "geogate.server"]
