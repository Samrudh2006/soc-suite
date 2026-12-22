FROM python:3.12-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY soc_case ./soc_case
COPY certs ./certs
USER 10001:10001
CMD ["sh", "-c", "exec uvicorn soc_case.app:create_app --factory --host 0.0.0.0 --port \"${PORT:-10000}\" --limit-concurrency 24 --no-access-log"]
