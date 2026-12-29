FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    ORCHESTRATOR_AUTH_MODE=session \
    ORCHESTRATOR_TRUST_PROXY_HOST=true \
    ORCHESTRATOR_BACKUP_DIR=/app/backups \
    LOG_LEVEL=INFO

WORKDIR /app

# Create non-root user matching CISO Assistant containers (UID/GID 1001)
RUN groupadd --gid 1001 orchestrator \
    && useradd --uid 1001 --gid 1001 --home-dir /tmp --shell /sbin/nologin orchestrator

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code, frameworks, and reference profiles
COPY classes ./classes
COPY web ./web
COPY YML ./YML
COPY test_data ./test_data
COPY tests/test_application_scenarios.py ./tests/test_application_scenarios.py
COPY wsgi.py web_app.py main.py manage_framework_snapshots.py import_entity_assessment_model.py ./

RUN mkdir -p /app/backups \
    && chown -R 1001:1001 /app

USER 1001:1001

EXPOSE 5000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)" || exit 1

# Single worker + threads keeps in-memory BackgroundTaskManager & SSE queues consistent;
# --timeout 0 prevents Gunicorn from killing long-lived SSE log streams.
CMD ["gunicorn", "--workers", "1", "--threads", "8", "--timeout", "0", "--worker-tmp-dir", "/tmp", "--bind", "0.0.0.0:5000", "--access-logfile", "-", "--error-logfile", "-", "wsgi:app"]
