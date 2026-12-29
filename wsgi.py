"""Production WSGI entrypoint for the CISO Assistant Orchestrator Web UI.

Run with a single Gunicorn worker and multiple threads so the in-memory
BackgroundTaskManager and SSE log streams share state across requests:

    gunicorn --workers 1 --threads 8 --timeout 0 --worker-tmp-dir /tmp \
        --bind 0.0.0.0:5000 wsgi:app
"""

from web import create_app

app = create_app()
