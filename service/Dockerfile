FROM python:3.12-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt
RUN python -c "import hashlib,pathlib,urllib.request; url='https://raw.githubusercontent.com/Samrudh2006/beaconhunter/3f6cd0b6cba68e63461749ccfc20247682ffc841/data/popular-domains-top100k.csv'; data=urllib.request.urlopen(url,timeout=25).read(3000000); assert hashlib.sha256(data).hexdigest()=='1968570be8a5c984fd7351b828733c490232ad1ba282301f1210854d453b51fa'; pathlib.Path('/build/popular-domains-top100k.csv').write_bytes(data)"

FROM python:3.12-slim
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY --from=build /build/popular-domains-top100k.csv ./assets/popular-domains-top100k.csv
COPY soc_case ./soc_case
COPY certs ./certs
USER 10001:10001
CMD ["sh", "-c", "exec uvicorn soc_case.app:create_app --factory --host 0.0.0.0 --port \"${PORT:-10000}\" --limit-concurrency 24 --no-access-log"]
