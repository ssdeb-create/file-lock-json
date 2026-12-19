FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends libreoffice-writer \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

RUN addgroup --system appgrp && adduser --system --ingroup appgrp appuser

COPY --chown=appuser:appgrp app.py /app/app.py
COPY --chown=appuser:appgrp db.py /app/db.py
COPY --chown=appuser:appgrp mailer.py /app/mailer.py
COPY --chown=appuser:appgrp auth_service.py /app/auth_service.py
COPY --chown=appuser:appgrp static /app/static

RUN mkdir -p /app/jobs && chown -R appuser:appgrp /app/jobs

USER appuser

EXPOSE 8765

CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8765} --workers 1 --proxy-headers --forwarded-allow-ips=* --no-access-log --no-server-header"]
