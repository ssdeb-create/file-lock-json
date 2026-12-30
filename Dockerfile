FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    LFC_SQLITE_PATH=/app/data/local_studio.db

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
COPY --chown=appuser:appgrp vault_storage.py /app/vault_storage.py
COPY --chown=appuser:appgrp ai_sorter.py /app/ai_sorter.py
COPY --chown=appuser:appgrp vault_service.py /app/vault_service.py
COPY --chown=appuser:appgrp backup_service.py /app/backup_service.py
COPY --chown=appuser:appgrp file_lock.py /app/file_lock.py
COPY --chown=appuser:appgrp remote_mcp.py /app/remote_mcp.py
COPY --chown=appuser:appgrp mcp_oauth.py /app/mcp_oauth.py
COPY --chown=appuser:appgrp scanner_bridge.py /app/scanner_bridge.py
COPY --chown=appuser:appgrp Start-ScannerBridge.bat /app/Start-ScannerBridge.bat
COPY --chown=appuser:appgrp lfc_core /app/lfc_core
COPY --chown=appuser:appgrp routes /app/routes
COPY --chown=appuser:appgrp static /app/static
COPY --chown=appuser:appgrp releases /app/releases

RUN mkdir -p /app/jobs /app/data && chown -R appuser:appgrp /app/jobs /app/data

USER appuser

EXPOSE 8765

CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8765} --workers 1 --proxy-headers --forwarded-allow-ips=* --no-access-log --no-server-header"]
