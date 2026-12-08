# syntax=docker/dockerfile:1.6

# ---- dependencies -----------------------------------------------------------
FROM python:3.12-slim AS deps

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /install

COPY requirements.txt .
RUN pip install --prefix=/install -r requirements.txt \
    && find /install -name "*.pyc" -delete

# ---- runtime ----------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    IAC_DATABASE_URL=sqlite:////app/data/iac_auditor.db

RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --create-home app \
    && mkdir -p /app/data \
    && chown -R app:app /app

WORKDIR /app

COPY --from=deps /install /usr/local
COPY --chown=app:app pyproject.toml README.md ./
COPY --chown=app:app src ./src

USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "iac_auditor.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
